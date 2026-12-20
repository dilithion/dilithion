// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// NETH-4 (FORK-CANCEL-CLEARS-IN-FLIGHT-PRE-POW): a fork is cancelled, and its
// in-flight download state cleared, only by evidence that costs work.
//
// INVARIANT UNDER TEST. ProcessNewBlock PHASE 1.5:
//   (a) a PreValidateBlock failure cancels the active fork ONLY when the failing
//       block is hash-matched to an expected hash (the expected block itself is
//       invalid: honest-impossible). A block accepted by height alone (no
//       expected hashes) that fails is dropped; the fork stays.
//   (b) a hash MISMATCH is counted toward MAX_HASH_MISMATCHES only after the
//       expected hash is refreshed and re-compared, and only if the block
//       passed the full work section (ForkManager::PassesWorkGate).
//   (c) the cancel clears in-flight state by the fork's expected hashes when it
//       has them (never another block's request), by height only when it has none.
// Every arm drives the real ProcessNewBlock. Each arm is paired with a control
// that must still cancel (a hash-matched invalid block; ten work-bearing
// mismatches), so a green run cannot be a harness that never cancels.
//
// Fold R1 (red-team F-1..F-5 + panel R1): the R1_* arms below.
//
// Mutation arms: the NETH mutation record (M-4a .. M-4d); fold R1 mutants in
// the NETH-4 implementation record (Fold R1).

#include <boost/test/unit_test.hpp>
#include <test/reward_shape_fixture.h>

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <api/metrics.h>
#include <core/node_context.h>
#include <node/block_index.h>
#include <node/block_processing.h>
#include <node/blockchain_storage.h>
#include <node/genesis.h>
#include <node/fork_manager.h>
#include <node/ibd_coordinator.h>
#include <dfmp/dfmp.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <amount.h>
#include <util/logging.h>
#include <test/scoped_chain_params.h>

#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/blockencodings.h>
#include <net/connman.h>
#include <net/headers_manager.h>
#include <net/net.h>
#include <net/orphan_manager.h>
#include <net/port/sync_coordinator.h>
#include <net/peers.h>
#include <net/socket.h>
#include <node/block_validation_queue.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

extern CChainState g_chainstate;

// Defined in fdset_guard_tests.cpp: a CNode (no socket) registered in the connection manager.
CNode* NethAddNode(CConnman& c, int id);

// R5: ClearInFlightState is private to ForkManager (only the transitions call it);
// the two arms that pin its height-keyed branch reach it through this friend.
struct ForkManagerTestAccess {
    static void ClearInFlight(ForkManager& fm, NodeContext& ctx, int32_t point, const ForkCandidate* fork) {
        fm.ClearInFlightState(ctx, point, fork);
    }
    static std::mutex& PublishMutex(ForkManager& fm) { return fm.m_publishMutex; }
    // Fold R6 part B: the cooldown record is private; the hash-keying arm reads whether it is set.
    static bool CooldownSet(ForkManager& fm) {
        std::lock_guard<ForkStageMutex> g(fm.m_stageMutex);
        return fm.m_cooldown.set;
    }
    // Fold R6 (Q11 policy a): the mining pause needs a PREVALIDATED block above our tip. Tests that
    // exercise the flag's lifecycle (not the prevalidation path) put the candidate in that state.
    // Fold R7 (A5): the pause bit fails OPEN on unknown, so ForcePause also supplies the knowledge that is
    // missing (a huge claim, a zero tip): it forces ONLY what the test did not set. ForcePauseRaw forces the
    // prevalidated height alone, for the arms that test the unknown cases themselves.
    static void ForcePause(ForkManager& fm) {
        std::lock_guard<std::mutex> g(fm.m_publishMutex);
        if (fm.m_stagedActive && !fm.m_claimedKnown) {
            fm.m_claimedKnown = true;
            std::memset(fm.m_claimedWork.data, 0xFF, 32);
            fm.m_claimedWork.data[31] = 0x7F;
        }
        if (!fm.m_tipKnown) {
            fm.m_tipKnown = true;
            fm.m_tipWork = uint256();
            fm.m_tipHeight = 0;
        }
        fm.m_prevalidatedHeight = 1 << 20;
        fm.PublishLocked();
    }
    // Fold R7 (A4): the tip height the pause machinery currently knows (-1 if unknown).
    static int32_t TipHeight(ForkManager& fm) {
        std::lock_guard<std::mutex> g(fm.m_publishMutex);
        return fm.m_tipKnown ? fm.m_tipHeight : -1;
    }
    static void ForcePauseRaw(ForkManager& fm) {
        std::lock_guard<std::mutex> g(fm.m_publishMutex);
        fm.m_prevalidatedHeight = 1 << 20;
        fm.PublishLocked();
    }
};

// Fold R7 (U1, A1 residual): drives the private re-feed body of the IBD coordinator (friend declared in ibd_coordinator.h).
struct IbdRefeedTestAccess {
    static void Refeed(CIbdCoordinator& c, const uint256& hash, int height) { c.RefeedDbResidentForkBlock(hash, height); }
    static bool Prevalidate(CIbdCoordinator& c, const std::shared_ptr<ForkCandidate>& f, int height, CBlockchainDB& db) {
        return c.PrevalidateStagedForkBlock(f, height, db, std::nullopt);
    }
};

// Fold R7d: drives the private per-tick fork-timeout helper (friend declared in ibd_coordinator.h).
struct IbdForkTimeoutTestAccess {
    static void Check(CIbdCoordinator& c) { c.CheckActiveForkTimeout(); }
};

// Fold R6 part B (F7): ages / inspects CHeadersManager::m_pendingParentRequests (friend declared in headers_manager.h).
struct ForkParentRequestTestAccess {
    static size_t Count(CHeadersManager& hm) {
        std::lock_guard<std::mutex> g(hm.cs_headers);
        return hm.m_pendingParentRequests.size();
    }
    static bool Has(CHeadersManager& hm, const uint256& parent) {
        std::lock_guard<std::mutex> g(hm.cs_headers);
        return hm.m_pendingParentRequests.count(parent) != 0;
    }
    static void Age(CHeadersManager& hm, int secs) {
        std::lock_guard<std::mutex> g(hm.cs_headers);
        for (auto& kv : hm.m_pendingParentRequests) kv.second -= std::chrono::seconds(secs);
    }
};

namespace {
uint256 Hx(uint8_t tag) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = tag;
    h.data[1] = 0xA7;
    h.data[31] = 0x3C;
    return h;
}

std::string Fmt(const std::map<int, NodeId>& m) {
    std::ostringstream o;
    o << "{";
    bool first = true;
    for (const auto& [h, p] : m) {
        if (!first) o << ",";
        first = false;
        o << h << ":" << p;
    }
    o << "}";
    return o.str();
}

CTransactionRef MakeCoinbaseLikeTx(uint8_t fill) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 nullPrev;
    std::vector<uint8_t> sig{0xCB, fill};
    tx.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, sig, CTxIn::SEQUENCE_FINAL));
    std::vector<uint8_t> scriptPubKey(20, fill);
    AddRewardOutputs(tx, 1, scriptPubKey);
    return MakeTransactionRef(std::move(tx));
}

CTransactionRef MakeInputlessTx(uint8_t fill, uint64_t amount = 10 * COIN) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    std::vector<uint8_t> scriptPubKey(20, fill);
    tx.vout.push_back(CTxOut(amount, scriptPubKey));
    return MakeTransactionRef(std::move(tx));
}

void WriteCompactSizeInline(std::vector<uint8_t>& data, uint64_t size) {
    if (size < 253) {
        data.push_back(static_cast<uint8_t>(size));
    } else if (size <= 0xFFFF) {
        data.push_back(253);
        data.push_back(static_cast<uint8_t>(size & 0xFF));
        data.push_back(static_cast<uint8_t>((size >> 8) & 0xFF));
    } else {
        data.push_back(254);
        for (int i = 0; i < 4; ++i) data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
    }
}

std::vector<uint8_t> SerializeTxs(const std::vector<CTransactionRef>& txs) {
    std::vector<uint8_t> vtx;
    WriteCompactSizeInline(vtx, txs.size());
    for (const auto& tx : txs) {
        auto data = tx->Serialize();
        vtx.insert(vtx.end(), data.begin(), data.end());
    }
    return vtx;
}

// A legacy (nVersion=1) child of `parent` with a real merkle root and the live
// expected nBits.
CBlock MakeChildBlock(const CBlockIndex* parent, const std::vector<CTransactionRef>& txs, uint32_t nonce) {
    CBlockValidator v;
    CBlock b;
    b.nVersion = 1;
    b.hashPrevBlock = parent->GetBlockHash();
    b.hashMerkleRoot = v.BuildMerkleRoot(txs);
    b.nTime = parent->nTime + 60;
    b.nBits = GetNextWorkRequired(parent, static_cast<int64_t>(b.nTime));
    b.nNonce = nonce;
    b.vtx = SerializeTxs(txs);
    return b;
}

// Hashes for the precomputed-hash (Phase 2 live) mode: below / above any target.
uint256 SmallHash(uint8_t tag) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = tag;
    h.data[1] = 0x42;
    return h;
}
uint256 HugeHash(uint8_t tag) {
    uint256 h;
    std::memset(h.data, 0xFF, 32);
    h.data[0] = tag;
    return h;
}

// Distinct above-any-target identities (HugeHash only has 256 tags).
uint256 HugeHashN(uint32_t n) {
    uint256 h;
    std::memset(h.data, 0xFF, 32);
    h.data[0] = static_cast<uint8_t>(n);
    h.data[1] = static_cast<uint8_t>(n >> 8);
    h.data[2] = static_cast<uint8_t>(n >> 16);
    h.data[3] = static_cast<uint8_t>(n >> 24);
    return h;
}

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& tag) {
        std::random_device rd;
        std::ostringstream oss;
        oss << "dilithion-lane-t-" << tag << "-" << rd();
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

enum class Shape {
    Testnet,   // legacy chain, Phase 2 PoW live, DFMP out of the picture
    Regtest,   // fixed-nBits chain (PHASE 1.4 judges nBits for every block)
    MikLive,   // legacy chain with DFMP + MIK enforced from height 1 (Step 3 can fail)
};

// A real temp CBlockchainDB, the real g_chainstate with a real genesis, and the
// real ProcessNewBlock. Same recipe as block_release_hash_match_tests.
struct ForkHarness {
    Dilithion::ChainParams params;
    dilithion_test::ChainParamsRestorer paramsRestore;
    struct GlobalTrackerRestorer {
        std::unique_ptr<CBlockTracker> saved{std::move(g_node_context.block_tracker)};
        ~GlobalTrackerRestorer() { g_node_context.block_tracker = std::move(saved); }
    } trackerRestore;
    TempDir dir;
    CBlockchainDB db;
    NodeContext ctx;
    struct TrackerAlias {
        NodeContext& c;
        ~TrackerAlias() { (void)c.block_tracker.release(); }
    } alias{ctx};
    std::unique_ptr<CNetMessageProcessor> processor;
    CBlock genesis;
    uint256 genesisHash;
    CBlockIndex* pGenesis{nullptr};

    ForkHarness(const std::string& tag, Shape shape)
        : params(Dilithion::ChainParams::Regtest()), dir(tag)
    {
        params.vdfActivationHeight = 999999999;
        params.vdfExclusiveHeight = 999999999;
        params.timestampValidationHeight = 999999999;
        params.dfmpActivationHeight = 0;
        params.dfmpAssumeValidHeight = 1000;
        params.checkpoints.clear();
        if (shape != Shape::Regtest) {
            params.network = Dilithion::TESTNET;
            params.blockTime = 60;
            params.dfmpActivationHeight = 999999999;
        }
        if (shape == Shape::Regtest) {
            params.nBitsConnectInvariantHeight = 1;
            params.dfmpActivationHeight = 999999999;
        }
        if (shape == Shape::MikLive) {
            params.dfmpActivationHeight = 0;
            params.dfmpAssumeValidHeight = 0;
        }
        Dilithion::g_chainParams = &params;
        g_node_context.headers_chain_invalid.store(false);
        // Leave no fork from an earlier suite in the process-wide manager.
        // R5: the cooldown / failed-point ledger lives in the process-wide ForkManager now, so the reset clears it too.
        ForkManager::GetInstance().OperatorReset(g_node_context, "fork_cancel_work_gate_tests: harness reset");
        BOOST_REQUIRE_MESSAGE(!ForkManager::GetInstance().HasActiveFork(),
                              "harness precondition: no active fork in the process-wide ForkManager");

        BOOST_REQUIRE_MESSAGE(db.Open(dir.str(), true), "temp CBlockchainDB must open");
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(&db);
        g_chainstate.SetTestConnectTipOverride([](CBlockIndex* p, const CBlock&) {
            p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            if (p->pprev) p->pprev->pnext = p;
            return true;
        });
        g_chainstate.SetTestDisconnectTipOverride([](CBlockIndex* p) {
            p->nStatus &= ~static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_CHAIN);
            if (p->pprev) p->pprev->pnext = nullptr;
            return true;
        });

        genesis = Genesis::CreateGenesisBlockForChain();
        BOOST_REQUIRE_NO_THROW(genesisHash = Genesis::GetGenesisHash());
        BOOST_REQUIRE(db.WriteBlock(genesisHash, genesis));
        {
            auto pidx = std::make_unique<CBlockIndex>(genesis);
            pidx->phashBlock = genesisHash;
            pidx->pprev = nullptr;
            pidx->nHeight = 0;
            pidx->nChainWork = pidx->GetBlockProof();
            pidx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(db.WriteBlockIndex(genesisHash, *pidx));
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(genesisHash, std::move(pidx)));
        }
        pGenesis = g_chainstate.GetBlockIndex(genesisHash);
        BOOST_REQUIRE(pGenesis != nullptr);
        bool reorg = false;
        BOOST_REQUIRE(g_chainstate.ActivateBestChain(pGenesis, genesis, reorg));
        BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 0);

        ctx.chainstate = &g_chainstate;
        ctx.blockchain_db = &db;
        ctx.peer_manager = std::make_unique<CPeerManager>("");
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
        ctx.block_tracker.reset(g_node_context.block_tracker.get());  // alias, released by TrackerAlias
        ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
        ctx.orphan_manager = std::make_unique<COrphanManager>();
        ctx.connman = std::make_unique<CConnman>();  // never started
        processor = std::make_unique<CNetMessageProcessor>(*ctx.peer_manager);
        ctx.message_processor = processor.get();
        ctx.headers_manager = std::make_unique<CHeadersManager>();
    }

    ~ForkHarness() {
        ForkManager::GetInstance().OperatorReset(ctx, "fork_cancel_work_gate_tests: harness teardown");
        ctx.message_processor = nullptr;
        processor.reset();
        ctx.connman.reset();
        ctx.orphan_manager.reset();
        ctx.headers_manager.reset();
        ctx.block_fetcher.reset();
        ctx.peer_manager.reset();
        (void)ctx.block_tracker.release();
        g_node_context.block_tracker.reset();
        g_chainstate.SetTestConnectTipOverride(nullptr);
        g_chainstate.SetTestDisconnectTipOverride(nullptr);
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.Cleanup();
        db.Close();
        g_node_context.fork_detected.store(false);
        g_node_context.headers_chain_invalid.store(false);
        Dilithion::g_chainParams = paramsRestore.saved();
    }

    CBlockTracker& tracker() { return *g_node_context.block_tracker; }
    CBlockFetcher& fetcher() { return *ctx.block_fetcher; }

    int AddPeer(uint8_t octet) {
        NetProtocol::CAddress addr;
        addr.SetIPv4(0x0A010200u | octet);
        addr.port = 19444;
        auto peer = ctx.peer_manager->AddPeer(addr);
        BOOST_REQUIRE(peer != nullptr);
        return peer->id;
    }

    // Files the block's header under a synthetic identity (the record a headers
    // sync leaves) so ProcessNewBlock adopts `id` as the block's hash.
    void FileIdentity(const CBlock& b, const uint256& id) {
        ctx.headers_manager->OnBlockActivated(b, id);
        CBlockHeader stored;
        BOOST_REQUIRE_MESSAGE(ctx.headers_manager->GetHeader(id, stored) &&
                                  stored.hashMerkleRoot == b.hashMerkleRoot && stored.nNonce == b.nNonce,
                              "setup: the header must be filed under its synthetic identity");
    }

    // A child of genesis (height 1).
    CBlock MakeAt1(uint8_t salt, uint32_t nonce) {
        return MakeChildBlock(pGenesis, {MakeCoinbaseLikeTx(salt), MakeInputlessTx(static_cast<uint8_t>(salt + 1))}, nonce);
    }

    BlockProcessResult Deliver(const CBlock& b, const uint256& id, int peer) {
        FileIdentity(b, id);
        return ProcessNewBlock(ctx, db, peer, b, &id);
    }

    // Delivery under the block's OWN hash (no filed identity): for a block the
    // header store would refuse to file (a fixed-nBits chain, altered nBits).
    BlockProcessResult DeliverOwnHash(const CBlock& b, int peer) {
        return ProcessNewBlock(ctx, db, peer, b);
    }

    // Starts a fork over heights 1..tip off genesis. `hashes[i]` is the
    // expected hash at height i+1; an empty list means no expected hashes
    // (height-only acceptance).
    std::shared_ptr<ForkCandidate> StartFork(int tip, const std::vector<uint256>& hashes) {
        std::map<int32_t, uint256> expected;
        for (size_t i = 0; i < hashes.size(); ++i) expected[static_cast<int32_t>(i) + 1] = hashes[i];
        // R5: the transition itself publishes the mining-pause flag; the harness no longer writes it.
        auto f = ForkManager::GetInstance().CreateForkCandidate(ctx, Hx(0xF0), 0, 0, tip, expected).fork;
        BOOST_REQUIRE_MESSAGE(f != nullptr, "setup: CreateForkCandidate must succeed");
        return f;
    }
};

bool ForkActive() { return ForkManager::GetInstance().HasActiveFork(); }

// Installs the stored-bytes pause seam for one scope (R3). The seam exists only
// in this binary's block_processing object (DILITHION_TEST_HOOKS, Makefile).
struct StagePauseGuard {
    explicit StagePauseGuard(std::function<void(const char*)> f) { SetTestStoredBytesPause(std::move(f)); }
    ~StagePauseGuard() { SetTestStoredBytesPause(nullptr); }
};

}  // namespace

// PR8.6-RT-MEDIUM-1: SetLastBlockTimeForTest is [[deprecated]] to keep it out of
// production code; this test TU is the sanctioned caller.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

BOOST_AUTO_TEST_SUITE(fork_cancel_work_gate_tests)

// A-4.1 (RT-P2): a fork WITHOUT expected hashes accepts any block in its height
// range. One zero-work block must neither cancel the fork nor clear anyone's
// request.
BOOST_AUTO_TEST_CASE(A41_no_expected_hashes_zero_work_block_keeps_fork_and_tracker) {
    ForkHarness h("a41a", Shape::Testnet);
    auto fork = h.StartFork(3, {});
    const int PA = h.AddPeer(1), PB = h.AddPeer(2);
    const uint256 X = Hx(0x31);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 3, X));
    const std::string before = Fmt(h.tracker().GetTrackedHeights());

    CBlock junk = h.MakeAt1(0xE1, 7);
    BlockProcessResult r = h.Deliver(junk, HugeHash(0xE1), PB);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::INVALID_POW,
                        "A-4.1a: zero-work block must be INVALID_POW (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(ForkActive(), "A-4.1a: one zero-work block must NOT cancel the fork");
    BOOST_CHECK_MESSAGE(Fmt(h.tracker().GetTrackedHeights()) == before,
                        "A-4.1a: PA's request must survive; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
    BOOST_CHECK_MESSAGE(!fork->HasBlockAtHeight(1),
                        "A-4.1a: the dropped block must not squat the fork's height-1 slot");
}

// A-4.1 (RT-P1): a fork WITH expected hashes: twelve zero-work blocks that
// mismatch the expected hash must not cancel the fork, must not be counted, and
// must leave the tracker unchanged.
BOOST_AUTO_TEST_CASE(A41_twelve_mismatching_zero_work_blocks_neither_count_nor_cancel) {
    ForkHarness h("a41b", Shape::Testnet);
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    const int PA = h.AddPeer(1), PB = h.AddPeer(2);
    // Anchor: a work-bearing block that becomes the headers manager's best header
    // at height 1, so the expected hash refresh settles on it and the zero-work
    // blocks below all still MISMATCH after the refresh (without an anchor the
    // refresh follows the newest filed zero-work header and nothing mismatches).
    CBlock anchor = h.MakeAt1(0x08, 90);
    BOOST_REQUIRE(h.Deliver(anchor, SmallHash(0x3F), PB) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 2, Hx(0xA2)));
    const std::string before = Fmt(h.tracker().GetTrackedHeights());
    for (int i = 0; i < 12; ++i) {
        CBlock junk = h.MakeAt1(static_cast<uint8_t>(0x10 + 2 * i), 100 + i);
        BlockProcessResult r = h.Deliver(junk, HugeHash(static_cast<uint8_t>(0x40 + i)), PB);
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::INVALID_POW, "A-4.1b: block " << i << " must be INVALID_POW");
        BOOST_REQUIRE_MESSAGE(ForkActive(), "A-4.1b: fork cancelled by zero-work block " << i);
        BOOST_REQUIRE_MESSAGE(Fmt(h.tracker().GetTrackedHeights()) == before,
                              "A-4.1b: tracker changed after zero-work block " << i);
    }
    BOOST_CHECK_MESSAGE(fork->GetHashMismatchCount() == 0,
                        "A-4.1b: zero-work mismatches must not be counted (got " << fork->GetHashMismatchCount() << ")");
}

// A-4.2 (honest control): a hash-matched expected block that fails MIK (Step 3)
// still cancels the fork, and the clear is hash-keyed: it releases exactly the
// fork's expected hashes and leaves an unrelated request above the fork point.
BOOST_AUTO_TEST_CASE(A42_hash_matched_mik_failure_cancels_and_clears_by_hash) {
    ForkHarness h("a42a", Shape::MikLive);
    const uint256 E1 = SmallHash(0xB1);
    h.StartFork(3, {E1, Hx(0xB2), Hx(0xB3)});
    const int PA = h.AddPeer(1), PC = h.AddPeer(3), PB = h.AddPeer(2);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 2, Hx(0xB2)));  // expected hash of the fork
    const uint256 Z = Hx(0xCC);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PC, 5, Z));         // unrelated, above the fork point

    CBlock b = h.MakeAt1(0xB1, 5);  // MIK-less coinbase: fails Step 3 once DFMP/MIK is enforced
    BlockProcessResult r = h.Deliver(b, E1, PB);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::INVALID_POW,
                        "A-4.2: matched invalid block must be INVALID_POW (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!ForkActive(), "A-4.2: a hash-matched invalid expected block MUST cancel the fork");
    auto tracked = h.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(h.tracker().GetHeightForHash(Hx(0xB2)) == -1,
                        "A-4.2: the fork's own expected-hash request must be cleared; tracked=" << Fmt(tracked));
    BOOST_CHECK_MESSAGE(tracked.count(5) && tracked[5] == PC && h.tracker().GetHeightForHash(Z) == 5,
                        "A-4.2: an unrelated request above the fork point must survive the hash-keyed clear; tracked=" << Fmt(tracked));
}

// A-4.2 control 2: a hash-matched zero-work expected block is the expected block
// itself failing PoW: cancels too.
BOOST_AUTO_TEST_CASE(A42_hash_matched_zero_work_cancels) {
    ForkHarness h("a42b", Shape::Testnet);
    const uint256 E1 = HugeHash(0xB5);
    h.StartFork(3, {E1, Hx(0xB6), Hx(0xB7)});
    const int PB = h.AddPeer(2);
    CBlock b = h.MakeAt1(0xB5, 6);
    (void)h.Deliver(b, E1, PB);
    BOOST_CHECK_MESSAGE(!ForkActive(), "A-4.2b: a hash-matched invalid-PoW expected block MUST cancel the fork");
}

// No expected hashes: the clear is by height only (nothing identifies the
// fork's blocks). Control for the hash-keyed / height-keyed split.
BOOST_AUTO_TEST_CASE(A42_hashless_fork_clear_is_height_keyed) {
    ForkHarness h("a42c", Shape::Testnet);
    auto fork = h.StartFork(3, {});
    const int PA = h.AddPeer(1);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 2, Hx(0xC2)));
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 1, Hx(0xC1)));
    ForkManagerTestAccess::ClearInFlight(ForkManager::GetInstance(), h.ctx, 1, fork.get());
    auto tracked = h.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(tracked.count(1) == 1 && tracked.count(2) == 0,
                        "A-4.2c: height-keyed clear drops heights above the fork point only; tracked=" << Fmt(tracked));
}

// A-4.3 (BUG #261): work-bearing mismatches after refresh. Block 0 is the
// headers manager's own best header at height 1 (refresh makes it the expected
// hash: NOT a mismatch, not counted). Then nine work-bearing mismatches leave
// the fork alive with count 9, and the tenth cancels.
BOOST_AUTO_TEST_CASE(A43_nine_work_bearing_mismatches_do_not_cancel_tenth_does) {
    ForkHarness h("a43", Shape::Testnet);
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    const int PB = h.AddPeer(2);

    CBlock first = h.MakeAt1(0x20, 200);
    BlockProcessResult r0 = h.Deliver(first, SmallHash(0x50), PB);
    BOOST_REQUIRE_MESSAGE(r0 == BlockProcessResult::ACCEPTED,
                          "setup: block 0 must be ACCEPTED (got " << BlockProcessResultToString(r0) << ")");
    BOOST_CHECK_MESSAGE(fork->GetHashMismatchCount() == 0,
                        "A-4.3: a block whose hash equals the REFRESHED expected hash must not be counted (got "
                            << fork->GetHashMismatchCount() << ")");
    for (int i = 1; i <= 9; ++i) {
        CBlock b = h.MakeAt1(static_cast<uint8_t>(0x20 + 2 * i), 200 + i);
        (void)h.Deliver(b, SmallHash(static_cast<uint8_t>(0x50 + i)), PB);
        BOOST_CHECK_MESSAGE(fork->GetHashMismatchCount() == i,
                            "A-4.3: count after " << i << " mismatches = " << fork->GetHashMismatchCount());
    }
    BOOST_CHECK_MESSAGE(ForkActive(), "A-4.3: nine counted mismatches must NOT cancel");
    CBlock tenth = h.MakeAt1(0x60, 300);
    (void)h.Deliver(tenth, SmallHash(0x6A), PB);
    BOOST_CHECK_MESSAGE(!ForkActive(), "A-4.3: the tenth counted mismatch MUST cancel the fork");
}

// A-4.4: the work gate carries the fixed-nBits rule. A VDF block whose proof
// passes (here: the assume-valid shortcut stands in for a replayed honest
// proof, which does not bind nBits) but whose nBits is not genesisNBits fails
// the gate; with the right nBits it passes.
BOOST_AUTO_TEST_CASE(A44_gate_rejects_vdf_block_with_altered_nbits) {
    Dilithion::ChainParams p = Dilithion::ChainParams::DilV();
    dilithion_test::ChainParamsRestorer restore;
    p.nBitsConnectInvariantHeight = 1;
    p.vdfAssumeValidHeight = 1000;
    Dilithion::g_chainParams = &p;
    CBlock b;
    b.nVersion = 4;
    b.hashPrevBlock = Hx(0x44);
    b.nTime = 1700000000;
    b.nBits = p.genesisNBits;
    BOOST_REQUIRE_MESSAGE(b.IsVDFBlock(), "setup: block must be a VDF block");
    const uint256 id = Hx(0x45);
    BOOST_CHECK_MESSAGE(ForkManager::GetInstance().PassesWorkGate(b, id, 5),
                        "A-4.4: control, honest nBits must pass the gate");
    CBlock altered = b;
    altered.nBits = p.genesisNBits - 1;  // a valid, harder target encoding, but not genesisNBits
    BOOST_REQUIRE(altered.nBits != p.genesisNBits);
    BOOST_CHECK_MESSAGE(!ForkManager::GetInstance().PassesWorkGate(altered, id, 5),
                        "A-4.4: altered nBits must fail the gate");
}

// A-4.4 (end to end, fixed-nBits chain): blocks with altered nBits at an
// in-range height neither cancel nor count, and the fork timeout still fires
// on silence.
BOOST_AUTO_TEST_CASE(A44_altered_nbits_block_neither_cancels_nor_counts_and_timeout_fires) {
    ForkHarness h("a44b", Shape::Regtest);
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    const int PB = h.AddPeer(2);
    for (int i = 0; i < 12; ++i) {
        CBlock b = h.MakeAt1(static_cast<uint8_t>(0x70 + 2 * i), 400 + i);
        b.nBits ^= 0x00010000u;  // not genesisNBits
        BlockProcessResult r = h.DeliverOwnHash(b, PB);
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::INVALID_POW, "A-4.4: altered-nBits block " << i << " must be INVALID_POW");
        BOOST_REQUIRE_MESSAGE(ForkActive(), "A-4.4: altered-nBits block " << i << " cancelled the fork");
    }
    BOOST_CHECK_MESSAGE(fork->GetHashMismatchCount() == 0, "A-4.4: altered-nBits blocks must not be counted");
    fork->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(fork->GetTimeoutSeconds() + 1));
    BOOST_CHECK_MESSAGE(fork->IsTimedOut(), "A-4.4: the fork timeout must still fire on silence");
}

// Junk dropped from a hash-less fork must not postpone the timeout (the
// liveness backstop). Fold R1 (F-3): staging never touches the stamp at all;
// only a block that passes pre-validation does.
BOOST_AUTO_TEST_CASE(A44_dropped_junk_does_not_postpone_the_timeout) {
    ForkHarness h("a44c", Shape::Testnet);
    auto fork = h.StartFork(3, {});
    const int PB = h.AddPeer(2);
    fork->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(fork->GetTimeoutSeconds() + 1));
    CBlock junk = h.MakeAt1(0xE5, 9);
    (void)h.Deliver(junk, HugeHash(0xE5), PB);
    BOOST_REQUIRE_MESSAGE(ForkActive(), "setup: fork must survive the junk block");
    BOOST_CHECK_MESSAGE(fork->IsTimedOut(),
                        "A-4.4: a dropped junk block must not reset the fork timeout");
}

// ---------------------------------------------------------------------------
// Fold R1
// ---------------------------------------------------------------------------

// F-2(a): re-sending the node's OWN indexed blocks is not evidence of stale
// expected hashes. Ten distinct indexed siblings, sent twice, must not count
// and must not cancel. (Distinct blocks, so the per-hash dedupe cannot mask the
// missing index check.)
BOOST_AUTO_TEST_CASE(R1_resending_indexed_blocks_does_not_count_or_cancel) {
    ForkHarness h("r1a", Shape::Testnet);
    const int PB = h.AddPeer(2);
    // Anchor first: the best header at height 1 (first-seen wins ties), so every
    // sibling below still MISMATCHES after the refresh.
    CBlock anchor = h.MakeAt1(0x7E, 599);
    BOOST_REQUIRE(h.Deliver(anchor, SmallHash(0xA0), PB) == BlockProcessResult::ACCEPTED);
    std::vector<CBlock> own;
    std::vector<uint256> ids;
    for (int i = 0; i < 10; ++i) {
        own.push_back(h.MakeAt1(static_cast<uint8_t>(0x80 + 2 * i), 500 + i));
        ids.push_back(SmallHash(static_cast<uint8_t>(0x90 + i)));
        (void)h.Deliver(own[i], ids[i], PB);
        BOOST_REQUIRE_MESSAGE(g_chainstate.GetBlockIndex(ids[i]) != nullptr,
                              "setup: sibling " << i << " must be in the block index");
    }
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    for (int pass = 0; pass < 2; ++pass) {
        for (int i = 0; i < 10; ++i) {
            (void)h.Deliver(own[i], ids[i], PB);
            BOOST_REQUIRE_MESSAGE(ForkActive(), "R1a: re-sending indexed block " << i << " (pass " << pass << ") cancelled the fork");
        }
    }
    BOOST_CHECK_MESSAGE(fork->GetHashMismatchCount() == 0,
                        "R1a: indexed blocks must never be counted (got " << fork->GetHashMismatchCount() << ")");
}

// F-2(b): one work-bearing hash counts once per fork, however often it is sent.
BOOST_AUTO_TEST_CASE(R1_same_hash_counts_once) {
    ForkHarness h("r1b", Shape::Testnet);
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    BOOST_CHECK_EQUAL(fork->RecordHashMismatch(Hx(0x01)), 1);
    for (int i = 0; i < 9; ++i) {
        BOOST_CHECK_MESSAGE(fork->RecordHashMismatch(Hx(0x01)) == 0, "R1b: a counted hash must not count again");
    }
    BOOST_CHECK_MESSAGE(fork->IsMismatchCounted(Hx(0x01)) && !fork->IsMismatchCounted(Hx(0x02)), "R1b: counted-set membership");
    BOOST_CHECK_EQUAL(fork->GetHashMismatchCount(), 1);
    BOOST_CHECK_EQUAL(fork->RecordHashMismatch(Hx(0x02)), 2);
    BOOST_CHECK_MESSAGE(!fork->HasExcessiveHashMismatches(), "R1b: two distinct hashes are nowhere near the threshold");
}

// F-2(b) end to end: the same work-bearing junk hash, sent ten times through the
// real ProcessNewBlock, counts once and never cancels. MikLive: the junk passes
// the work gate but is refused by the connect-side checks, so it is NOT indexed
// (otherwise the index check, not the dedupe, would be what stops the count).
BOOST_AUTO_TEST_CASE(R1_same_work_bearing_junk_ten_times_counts_once) {
    ForkHarness h("r1c", Shape::MikLive);
    const int PB = h.AddPeer(2);
    CBlock anchor = h.MakeAt1(0x7C, 601);
    // Header only (never processed, so never invalidated): the best header at height 1.
    h.FileIdentity(anchor, SmallHash(0xA0));
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    CBlock junk = h.MakeAt1(0x7A, 602);
    const uint256 jid = SmallHash(0xA1);
    for (int i = 0; i < 10; ++i) {
        (void)h.Deliver(junk, jid, PB);
        BOOST_REQUIRE_MESSAGE(ForkActive(), "R1c: the same junk hash cancelled the fork on send " << i);
    }
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(jid) == nullptr, "R1c: precondition, the junk must not be indexed");
    BOOST_CHECK_MESSAGE(fork->GetHashMismatchCount() == 1,
                        "R1c: one hash must count once (got " << fork->GetHashMismatchCount() << ")");
}

// F-3: two OVERLAPPING junk stagings, dropped in either order, must not move the
// timeout stamp (the single-slot undo they used to defeat).
BOOST_AUTO_TEST_CASE(R1_overlapping_junk_does_not_postpone_the_timeout) {
    ForkHarness h("r1d", Shape::Testnet);
    auto fork = h.StartFork(3, {});
    fork->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(fork->GetTimeoutSeconds() + 1));
    CBlock a = h.MakeAt1(0xD1, 11), b = h.MakeAt1(0xD3, 12);
    BOOST_REQUIRE(fork->AddBlock(a, HugeHash(0xD1), 1));
    BOOST_REQUIRE(fork->AddBlock(b, HugeHash(0xD3), 2));  // overlaps: a still staged
    BOOST_REQUIRE(fork->RemoveBlockIfHash(2, HugeHash(0xD3)));
    BOOST_REQUIRE(fork->RemoveBlockIfHash(1, HugeHash(0xD1)));
    BOOST_CHECK_MESSAGE(fork->IsTimedOut(), "R1d: overlapping dropped junk must not postpone the fork timeout");
}

// F-3 control: a block that PASSES pre-validation is real activity and does
// refresh the stamp (so the stamp is not simply dead).
BOOST_AUTO_TEST_CASE(R1_prevalidated_block_refreshes_the_timeout) {
    ForkHarness h("r1e", Shape::Testnet);
    auto fork = h.StartFork(3, {});
    const int PB = h.AddPeer(2);
    fork->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(fork->GetTimeoutSeconds() + 1));
    BOOST_REQUIRE(fork->IsTimedOut());
    CBlock good = h.MakeAt1(0x21, 77);
    (void)h.Deliver(good, SmallHash(0x51), PB);
    BOOST_REQUIRE_MESSAGE(fork->GetBlockStatus(1) == ForkBlockStatus::PREVALIDATED,
                          "setup: the work-bearing block must be PREVALIDATED in the fork");
    BOOST_CHECK_MESSAGE(!fork->IsTimedOut(), "R1e: a pre-validated block must refresh the activity stamp");
}

// F-5: a request for a hash the refresh SUPERSEDED is released by the cancel's
// hash-keyed clear, not left holding its height slot.
BOOST_AUTO_TEST_CASE(R1_superseded_old_hash_request_is_cleared_on_cancel) {
    ForkHarness h("r1f", Shape::Testnet);
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    const int PA = h.AddPeer(1), PB = h.AddPeer(2);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 1, Hx(0xA1)));  // the fork's request for the OLD expected hash
    CBlock first = h.MakeAt1(0x20, 200);
    BOOST_REQUIRE(h.Deliver(first, SmallHash(0x50), PB) == BlockProcessResult::ACCEPTED);  // refresh retires Hx(0xA1)
    BOOST_REQUIRE_MESSAGE(h.tracker().GetHeightForHash(Hx(0xA1)) == 1,
                          "setup: the superseded request must still be in flight; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
    for (int i = 1; i <= 10; ++i) {
        CBlock b = h.MakeAt1(static_cast<uint8_t>(0x20 + 2 * i), 200 + i);
        (void)h.Deliver(b, SmallHash(static_cast<uint8_t>(0x50 + i)), PB);
    }
    BOOST_REQUIRE_MESSAGE(!ForkActive(), "setup: ten counted mismatches must cancel");
    BOOST_CHECK_MESSAGE(h.tracker().GetHeightForHash(Hx(0xA1)) == -1,
                        "R1f: the superseded old-hash request must be released on cancel; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
}

// F-4 re-keyed to the D5 contract (COORD T1 ruling, combined-r1): completed state is a
// HASH-keyed memo (AlreadyHave, COMPLETED_TTL), not a height mark. A cancelled fork's
// bookkeeping never blocks the honest re-fetch: (i) a different hash at a height above
// the fork point is admitted and not AlreadyHave; (ii) a received fork hash keeps its
// memo until COMPLETED_TTL (as after an E17 reorg) and is schedulable after it.
BOOST_AUTO_TEST_CASE(R1_completed_heights_above_the_fork_point_are_released) {
    ForkHarness h("r1g", Shape::MikLive);
    const uint256 E1 = SmallHash(0xB1);
    const uint256 received = Hx(0xB3);
    h.StartFork(3, {E1, Hx(0xB2), received});
    const int PB = h.AddPeer(2), PC = h.AddPeer(3);
    h.tracker().FreezeClockForTest();
    h.tracker().MarkCompleted(received, 3);   // a fork block we already received
    BOOST_REQUIRE(h.tracker().AlreadyHave(received));
    CBlock b = h.MakeAt1(0xB1, 5);
    (void)h.Deliver(b, E1, PB);  // hash-matched MIK failure: cancels, hash-keyed clear
    BOOST_REQUIRE_MESSAGE(!ForkActive(), "setup: the hash-matched failure must cancel");
    // (i) a different hash at the received block's height, and at another height above the fork point
    const uint256 other3 = Hx(0xD3), other2 = Hx(0xD2);
    BOOST_CHECK_MESSAGE(!h.tracker().AlreadyHave(other3) && !h.tracker().AlreadyHave(other2),
                        "R1g(i): another hash at a fork height must not be AlreadyHave");
    BOOST_CHECK_MESSAGE(h.tracker().AddBlock(3, other3, PC) && h.tracker().AddBlock(2, other2, PC),
                        "R1g(i): a different hash above the fork point must be admitted after the cancel; tracked="
                            << Fmt(h.tracker().GetTrackedHeights()));
    // (ii) the received fork hash keeps its memo before the TTL, and not after it
    BOOST_CHECK_MESSAGE(h.tracker().AlreadyHave(received), "R1g(ii): a received fork hash keeps its memo before COMPLETED_TTL");
    BOOST_REQUIRE(h.tracker().AdvanceClockForTest(std::chrono::seconds(CPeerDownloadClock::COMPLETED_TTL_SECONDS + 1)));
    BOOST_CHECK_MESSAGE(!h.tracker().AlreadyHave(received), "R1g(ii): the memo must age out after COMPLETED_TTL");
}

// T2 (COORD ruling, combined-r1): the hash-keyed fork-cancel clear is a WITHDRAW (live
// entry -> row, no memo, no relief), never a receipt.
// (a) every expected hash is released: entry gone, and NOT AlreadyHave.
BOOST_AUTO_TEST_CASE(T2_fork_cancel_withdraws_without_a_receipt) {
    ForkHarness h("t2a", Shape::Testnet);
    auto fork = h.StartFork(3, {Hx(0xE1), Hx(0xE2), Hx(0xE3)});
    const int PA = h.AddPeer(1), PB = h.AddPeer(2);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 1, Hx(0xE1)));
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PB, 2, Hx(0xE2)));
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 3, Hx(0xE3)));
    ForkManagerTestAccess::ClearInFlight(ForkManager::GetInstance(), h.ctx, 0, fork.get());
    for (int ht = 1; ht <= 3; ++ht)
        BOOST_CHECK_MESSAGE(!h.tracker().IsTracked(ht), "T2a: the fork's entry at height " << ht << " must be gone");
    for (uint8_t s : {0xE1, 0xE2, 0xE3})
        BOOST_CHECK_MESSAGE(!h.tracker().AlreadyHave(Hx(s)),
                            "T2a: a cancelled, never-received fork hash must not be AlreadyHave (no receipt memo)");
}

// (b) a request for a hash NOT in the fork's list survives, even above the fork point (D-4(c)).
BOOST_AUTO_TEST_CASE(T2_fork_cancel_leaves_other_hashes_alone) {
    ForkHarness h("t2b", Shape::Testnet);
    auto fork = h.StartFork(3, {Hx(0xE1), Hx(0xE2), Hx(0xE3)});
    const int PA = h.AddPeer(1), PC = h.AddPeer(3);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 2, Hx(0xE2)));
    const uint256 honest = Hx(0xF5);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PC, 5, honest));
    ForkManagerTestAccess::ClearInFlight(ForkManager::GetInstance(), h.ctx, 0, fork.get());
    BOOST_CHECK(!h.tracker().IsTracked(2));
    BOOST_CHECK_MESSAGE(h.tracker().IsTracked(5) && h.tracker().GetHeightForHash(honest) == 5,
                        "T2b: an honest request above the fork point must survive; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
}

// (c) one expected hash in flight at two heights is withdrawn at both.
BOOST_AUTO_TEST_CASE(T2_fork_cancel_withdraws_a_hash_in_flight_at_two_heights) {
    ForkHarness h("t2c", Shape::Testnet);
    const uint256 X = Hx(0xE2);
    auto fork = h.StartFork(3, {Hx(0xE1), X, Hx(0xE3)});
    const int PA = h.AddPeer(1), PB = h.AddPeer(2);
    BOOST_REQUIRE(h.tracker().AddBlock(2, X, PA));
    BOOST_REQUIRE(h.tracker().AddBlock(4, X, PB));
    BOOST_REQUIRE_MESSAGE(h.tracker().IsTracked(2) && h.tracker().IsTracked(4), "setup: both heights in flight");
    ForkManagerTestAccess::ClearInFlight(ForkManager::GetInstance(), h.ctx, 0, fork.get());
    BOOST_CHECK_MESSAGE(!h.tracker().IsTracked(2) && !h.tracker().IsTracked(4),
                        "T2c: the hash must be withdrawn at both heights; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
}

// ---- Seam panel R1 fold (K1-K3): the OWED-row half of Withdraw, schedulability, the real cancel path ----
namespace {
using ClkState = CPeerDownloadClock::State;
// Two fork-expected requests (one dormant/unannounced, one announced), a third dormant one on the first peer, and an
// unrelated honest request, all under a frozen clock with distinct anchors. Withdraw must turn each fork request into
// an OWED row of the SAME (peer, hash) that keeps its seq, anchor and height, and must discharge nothing else.
struct OwedRig {
    ForkHarness& h;
    std::shared_ptr<ForkCandidate> fork;
    int PA, PB;
    uint256 E1 = Hx(0xE1), E2 = Hx(0xE2), E3 = Hx(0xE3), F = Hx(0xF5), G = Hx(0xF6);
    CPeerDownloadClock::SlotView p1, p2, p3, pf, pg;
    explicit OwedRig(ForkHarness& hh) : h(hh) {
        fork = h.StartFork(3, {E1, E2, E3});
        PA = h.AddPeer(1);
        PB = h.AddPeer(2);
        h.tracker().FreezeClockForTest();
        // seam re-read K1: an unrelated ANNOUNCED obligation on the SAME peer, older than every withdrawn request.
        BOOST_REQUIRE(h.tracker().AdmitBlock(6, G, PA, nullptr, nullptr, true) == CPeerDownloadClock::Admission::ADMITTED);
        BOOST_REQUIRE(h.tracker().AdvanceClockForTest(std::chrono::seconds(1)));
        BOOST_REQUIRE(h.tracker().AddBlock(1, E1, PA));                                   // dormant (unannounced)
        BOOST_REQUIRE(h.tracker().AdvanceClockForTest(std::chrono::seconds(1)));
        BOOST_REQUIRE(h.tracker().AdmitBlock(2, E2, PB, nullptr, nullptr, true) == CPeerDownloadClock::Admission::ADMITTED);  // announced
        BOOST_REQUIRE(h.tracker().AdvanceClockForTest(std::chrono::seconds(1)));
        BOOST_REQUIRE(h.tracker().AddBlock(3, E3, PA));                                   // dormant
        BOOST_REQUIRE(h.tracker().AdvanceClockForTest(std::chrono::seconds(1)));
        BOOST_REQUIRE(h.tracker().AdmitBlock(5, F, PA, nullptr, nullptr, true) == CPeerDownloadClock::Admission::ADMITTED);  // honest, announced
        p1 = clk().PreRead(PA, E1); p2 = clk().PreRead(PB, E2); p3 = clk().PreRead(PA, E3); pf = clk().PreRead(PA, F); pg = clk().PreRead(PA, G);
        BOOST_REQUIRE(pg.state == ClkState::S3 && pg.seq < p1.seq && pg.anchor != p1.anchor && clk().Owes(PA, G));
        BOOST_REQUIRE(p1.state == ClkState::S1 && p2.state == ClkState::S3 && p3.state == ClkState::S1 && pf.state == ClkState::S3);
        BOOST_REQUIRE(p1.anchor != p2.anchor && p2.anchor != p3.anchor);
    }
    CPeerDownloadClock& clk() { return *h.tracker().DownloadClock(); }
    void Cancel() { ForkManagerTestAccess::ClearInFlight(ForkManager::GetInstance(), h.ctx, 0, fork.get()); }
    // seam re-read K1: the older unrelated announced obligation on the withdrawing peer is exactly as it was.
    bool OlderIntact() {
        const auto g = clk().PreRead(PA, G);
        return g.state == pg.state && g.seq == pg.seq && g.anchor == pg.anchor && g.height == pg.height && clk().Owes(PA, G) &&
               h.tracker().IsTracked(6) && !h.tracker().AlreadyHave(G);
    }
    size_t Rows() { return clk().Count(PA, CPeerDownloadClock::Origin::FETCH) + clk().Count(PB, CPeerDownloadClock::Origin::FETCH); }
};
bool SameRow(const CPeerDownloadClock::SlotView& pre, const CPeerDownloadClock::SlotView& post, ClkState want) {
    return post.state == want && post.seq == pre.seq && post.anchor == pre.anchor && post.height == pre.height;
}
}  // namespace

// K1(a): the fork cancel leaves an OWED row per withdrawn (peer, hash): seq/anchor/height preserved, announced stays
// announced (S3 -> S7) and dormant stays dormant (S1 -> S5), the obligation is still owed, nothing else is discharged.
BOOST_AUTO_TEST_CASE(K1_fork_cancel_leaves_owed_rows_with_seq_anchor_preserved) {
    ForkHarness h("k1a", Shape::Testnet);
    OwedRig r(h);
    r.Cancel();
    BOOST_CHECK_MESSAGE(SameRow(r.p1, r.clk().PreRead(r.PA, r.E1), ClkState::S5), "K1a: E1 must be a DORMANT row with its seq/anchor/height kept");
    BOOST_CHECK_MESSAGE(SameRow(r.p2, r.clk().PreRead(r.PB, r.E2), ClkState::S7), "K1a: E2 must be an ANNOUNCED OWED row with its seq/anchor/height kept");
    BOOST_CHECK_MESSAGE(SameRow(r.p3, r.clk().PreRead(r.PA, r.E3), ClkState::S5), "K1a: E3 must be a DORMANT row with its seq/anchor/height kept");
    BOOST_CHECK(r.clk().Owes(r.PA, r.E1) && r.clk().Owes(r.PB, r.E2) && r.clk().Owes(r.PA, r.E3));
    for (const uint256& x : {r.E1, r.E2, r.E3}) BOOST_CHECK_MESSAGE(!r.h.tracker().AlreadyHave(x), "K1a: a withdraw leaves no memo");
    BOOST_CHECK_MESSAGE(r.h.tracker().GetTrackedHeights().size() == 2 && r.h.tracker().IsTracked(5) && r.h.tracker().IsTracked(6),
                        "K1a: only the honest and the older unrelated entries stay live; tracked=" << Fmt(r.h.tracker().GetTrackedHeights()));
    const auto f = r.clk().PreRead(r.PA, r.F);
    BOOST_CHECK_MESSAGE(f.state == r.pf.state && f.seq == r.pf.seq && f.anchor == r.pf.anchor && r.clk().Owes(r.PA, r.F),
                        "K1a: the honest request's obligation is untouched");
    BOOST_CHECK_MESSAGE(r.OlderIntact(), "K1a: the peer's OLDER announced obligation (state, seq, anchor, Owes) is unchanged by the cancel");
    BOOST_CHECK_EQUAL(r.Rows(), 5u);   // 3 rows + the honest live slot + the older announced live slot
}

// K1(b): a late receipt of a withdrawn hash from the peer that owed it discharges that peer's row and records the memo;
// another peer's row for the same hash is not discharged by it (rows stand).
BOOST_AUTO_TEST_CASE(K1_late_receipt_of_a_withdrawn_hash_discharges_only_its_own_row) {
    ForkHarness h("k1b", Shape::Testnet);
    OwedRig r(h);
    r.Cancel();
    (void)r.h.tracker().OnBlockReceived(r.E1, r.PA);
    BOOST_CHECK_MESSAGE(r.clk().PreRead(r.PA, r.E1).state == ClkState::S0 && !r.clk().Owes(r.PA, r.E1), "K1b: the receiving peer's row for E1 is discharged");
    BOOST_CHECK_MESSAGE(r.h.tracker().AlreadyHave(r.E1), "K1b: the receipt records the memo");
    BOOST_CHECK_MESSAGE(r.clk().Owes(r.PA, r.E3) && r.clk().Owes(r.PB, r.E2), "K1b: other withdrawn rows stay owed");
    (void)r.h.tracker().OnBlockReceived(r.E2, r.PA);   // PA never held E2; PB's row for it must stand
    BOOST_CHECK_MESSAGE(SameRow(r.p2, r.clk().PreRead(r.PB, r.E2), ClkState::S7), "K1b: another peer's receipt does not discharge PB's E2 row");
}

// K1(c): a disconnect garbage-collects that peer's rows (and its other slots) and nobody else's.
BOOST_AUTO_TEST_CASE(K1_disconnect_collects_the_withdrawn_rows) {
    ForkHarness h("k1c", Shape::Testnet);
    OwedRig r(h);
    r.Cancel();
    (void)r.h.tracker().OnPeerDisconnected(r.PA);
    BOOST_CHECK_MESSAGE(r.clk().PreRead(r.PA, r.E1).state == ClkState::S0 && r.clk().PreRead(r.PA, r.E3).state == ClkState::S0,
                        "K1c: PA's rows must be collected on disconnect");
    BOOST_CHECK_EQUAL(r.clk().Count(r.PA, CPeerDownloadClock::Origin::FETCH), 0u);
    BOOST_CHECK_MESSAGE(SameRow(r.p2, r.clk().PreRead(r.PB, r.E2), ClkState::S7), "K1c: PB's row survives PA's disconnect");
}

// K1(d): a reorg above the rows' height erases the rows above it; a row at or below the fork point stays.
BOOST_AUTO_TEST_CASE(K1_reorg_above_the_rows_erases_them) {
    ForkHarness h("k1d", Shape::Testnet);
    OwedRig r(h);
    r.Cancel();
    (void)r.h.tracker().ClearAboveHeight(1);
    BOOST_CHECK_MESSAGE(r.clk().PreRead(r.PB, r.E2).state == ClkState::S0 && r.clk().PreRead(r.PA, r.E3).state == ClkState::S0,
                        "K1d: rows above the reorg point (heights 2, 3) are erased");
    BOOST_CHECK_MESSAGE(SameRow(r.p1, r.clk().PreRead(r.PA, r.E1), ClkState::S5), "K1d: the row at height 1 is at the reorg point and stays");
}

// K1(e): repeated cancels (and a hash listed twice) add no row and move no seq: the row population is bounded by the
// distinct (peer, hash) pairs withdrawn.
BOOST_AUTO_TEST_CASE(K1_repeated_cancels_do_not_grow_the_rows) {
    ForkHarness h("k1e", Shape::Testnet);
    OwedRig r(h);
    r.Cancel();
    const size_t rows = r.Rows();
    r.Cancel();
    r.Cancel();
    BOOST_CHECK_EQUAL(r.h.tracker().WithdrawByHashes({r.E1, r.E1, r.E2, r.E3}), 0);
    BOOST_CHECK_EQUAL(r.Rows(), rows);
    BOOST_CHECK_MESSAGE(SameRow(r.p1, r.clk().PreRead(r.PA, r.E1), ClkState::S5) && SameRow(r.p2, r.clk().PreRead(r.PB, r.E2), ClkState::S7) &&
                            SameRow(r.p3, r.clk().PreRead(r.PA, r.E3), ClkState::S5),
                        "K1e: a repeated cancel leaves each row exactly as the first one made it");
    BOOST_CHECK_MESSAGE(r.OlderIntact(), "K1e: repeated cancels leave the older announced obligation unchanged");
}

// K1(f): one hash in flight on two peers at two heights is one row per (peer, hash), and a second withdraw adds none.
BOOST_AUTO_TEST_CASE(K1_one_hash_two_peers_is_one_row_each) {
    ForkHarness h("k1f", Shape::Testnet);
    h.StartFork(3, {Hx(0xE1), Hx(0xE2), Hx(0xE3)});
    const int P1 = h.AddPeer(1), P2 = h.AddPeer(2);
    BOOST_REQUIRE(h.tracker().AddBlock(2, Hx(0xE2), P1) && h.tracker().AddBlock(4, Hx(0xE2), P2));
    BOOST_CHECK_EQUAL(h.tracker().WithdrawByHashes({Hx(0xE2)}), 2);
    BOOST_CHECK_EQUAL(h.tracker().WithdrawByHashes({Hx(0xE2)}), 0);
    auto& c = *h.tracker().DownloadClock();
    BOOST_CHECK(c.Count(P1, CPeerDownloadClock::Origin::FETCH) == 1 && c.Count(P2, CPeerDownloadClock::Origin::FETCH) == 1);
    BOOST_CHECK(c.PreRead(P1, Hx(0xE2)).state == ClkState::S5 && c.PreRead(P2, Hx(0xE2)).state == ClkState::S5);
}

// K2: a received fork hash becomes SCHEDULABLE through the fetcher's scheduling path once the memo ages out, with no
// further receipt. Boundary: the memo still holds at exactly COMPLETED_TTL and is gone one second past it.
BOOST_AUTO_TEST_CASE(R1_received_fork_hash_is_schedulable_after_the_ttl) {
    ForkHarness h("r1k2", Shape::MikLive);
    const uint256 E1 = SmallHash(0xB1);
    const uint256 received = Hx(0xB3);
    h.StartFork(3, {E1, Hx(0xB2), received});
    const int PB = h.AddPeer(2), PC = h.AddPeer(3);
    h.tracker().FreezeClockForTest();
    h.tracker().MarkCompleted(received, 3);
    CBlock b = h.MakeAt1(0xB1, 5);
    (void)h.Deliver(b, E1, PB);
    BOOST_REQUIRE_MESSAGE(!ForkActive(), "setup: the hash-matched failure must cancel");
    const std::function<uint256(int)> hash_at = [&](int ht) { return ht == 3 ? received : uint256(); };
    auto sched = [&] { return h.fetcher().GetNextBlocksToRequest(10, 0, 3, hash_at); };
    auto has3 = [&](const std::vector<int>& v) { return std::find(v.begin(), v.end(), 3) != v.end(); };
    BOOST_CHECK_MESSAGE(!has3(sched()), "K2: before the TTL the received hash is not scheduled");
    BOOST_REQUIRE(h.tracker().AdvanceClockForTest(std::chrono::seconds(CPeerDownloadClock::COMPLETED_TTL_SECONDS)));
    BOOST_CHECK_MESSAGE(!has3(sched()) && h.tracker().AlreadyHave(received), "K2: at exactly COMPLETED_TTL the memo still holds");
    BOOST_CHECK_MESSAGE(!h.fetcher().RequestBlockFromPeer(PC, 3, received), "K2: at exactly COMPLETED_TTL a request for it is refused");
    BOOST_REQUIRE(h.tracker().AdvanceClockForTest(std::chrono::seconds(1)));
    BOOST_CHECK_MESSAGE(!h.tracker().AlreadyHave(received), "K2: one second past COMPLETED_TTL the received hash is not AlreadyHave");
    const auto after = sched();
    BOOST_CHECK_MESSAGE(has3(after) && std::count(after.begin(), after.end(), 1) == 1 && std::count(after.begin(), after.end(), 2) == 1,
                        "K2: one second past COMPLETED_TTL height 3 is scheduled again (with the withdrawn heights 1 and 2), no receipt needed");
    BOOST_CHECK_MESSAGE(h.fetcher().RequestBlockFromPeer(PC, 3, received) && h.tracker().IsTracked(3),
                        "K2: and the request for it is admitted");
}

// K3(a): the REAL cancel path. A hash-matched MIK failure drives ProcessNewBlock -> ForkManager cancel ->
// ClearInFlightState -> ClearByHashes -> WithdrawByHashes, with live fork requests (dormant and announced) and an
// unrelated honest request. Tracking, memo and row outcomes.
BOOST_AUTO_TEST_CASE(K3_real_cancel_withdraws_live_fork_requests_and_spares_the_honest_one) {
    ForkHarness h("k3a", Shape::MikLive);
    const uint256 E1 = SmallHash(0xB1), B2 = Hx(0xB2), B3 = Hx(0xB3), Z = Hx(0xCC);
    h.StartFork(3, {E1, B2, B3});
    const int PA = h.AddPeer(1), PC = h.AddPeer(3), PB = h.AddPeer(2);
    h.tracker().FreezeClockForTest();
    BOOST_REQUIRE(h.tracker().AddBlock(2, B2, PA));                                                                      // dormant
    BOOST_REQUIRE(h.tracker().AdmitBlock(3, B3, PA, nullptr, nullptr, true) == CPeerDownloadClock::Admission::ADMITTED);  // announced
    BOOST_REQUIRE(h.tracker().AdmitBlock(5, Z, PC, nullptr, nullptr, true) == CPeerDownloadClock::Admission::ADMITTED);   // honest
    auto& clk = *h.tracker().DownloadClock();
    const auto b2 = clk.PreRead(PA, B2), b3 = clk.PreRead(PA, B3), z = clk.PreRead(PC, Z);
    BOOST_REQUIRE(b2.state == ClkState::S1 && b3.state == ClkState::S3 && z.state == ClkState::S3);
    CBlock b = h.MakeAt1(0xB1, 5);
    BOOST_REQUIRE(h.Deliver(b, E1, PB) == BlockProcessResult::INVALID_POW);
    BOOST_REQUIRE_MESSAGE(!ForkActive(), "setup: the hash-matched failure must cancel");
    BOOST_CHECK_MESSAGE(h.tracker().GetHeightForHash(B2) == -1 && h.tracker().GetHeightForHash(B3) == -1 && h.tracker().GetHeightForHash(Z) == 5,
                        "K3a: fork requests released, honest kept; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
    BOOST_CHECK_MESSAGE(SameRow(b2, clk.PreRead(PA, B2), ClkState::S5) && SameRow(b3, clk.PreRead(PA, B3), ClkState::S7),
                        "K3a: both withdrawn fork requests are OWED rows, announced vs dormant preserved");
    BOOST_CHECK_MESSAGE(!h.tracker().AlreadyHave(B2) && !h.tracker().AlreadyHave(B3), "K3a: no memo for a withdrawn request");
    const auto z2 = clk.PreRead(PC, Z);
    BOOST_CHECK_MESSAGE(z2.state == z.state && z2.seq == z.seq && z2.anchor == z.anchor, "K3a: the honest request is untouched");
}

// K3(b): the real cancel with a SUPERSEDED request (the refresh retired it) next to a live expected request and an
// honest one: the superseded request becomes a row too, nothing is memoised, the honest request is untouched.
BOOST_AUTO_TEST_CASE(K3_real_cancel_withdraws_a_superseded_request_to_a_row) {
    ForkHarness h("k3b", Shape::Testnet);
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    const int PA = h.AddPeer(1), PB = h.AddPeer(2), PC = h.AddPeer(3);
    h.tracker().FreezeClockForTest();
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 1, Hx(0xA1)));   // will be superseded
    BOOST_REQUIRE(h.tracker().AdmitBlock(3, Hx(0xA3), PA, nullptr, nullptr, true) == CPeerDownloadClock::Admission::ADMITTED);
    BOOST_REQUIRE(h.tracker().AdmitBlock(5, Hx(0xF5), PC, nullptr, nullptr, true) == CPeerDownloadClock::Admission::ADMITTED);
    auto& clk = *h.tracker().DownloadClock();
    const auto a1 = clk.PreRead(PA, Hx(0xA1)), a3 = clk.PreRead(PA, Hx(0xA3)), f = clk.PreRead(PC, Hx(0xF5));
    CBlock first = h.MakeAt1(0x20, 200);
    BOOST_REQUIRE(h.Deliver(first, SmallHash(0x50), PB) == BlockProcessResult::ACCEPTED);   // refresh retires 0xA1
    BOOST_REQUIRE(h.tracker().GetHeightForHash(Hx(0xA1)) == 1);
    // seam re-read K3b (boundary form): the precondition is re-asserted immediately before EACH delivery, so it holds at
    // the delivery that actually cancels, not only before the loop: A1 is SUPERSEDED (requested but no longer expected),
    // A3 is a CURRENT expected request, the honest request is live, and the fork is still active.
    auto assertBoundary = [&](int i) {
        auto cur = fork->GetExpectedHashesSnapshot();
        auto req = fork->GetRequestedHashesSnapshot();
        auto isCur = [&](const uint256& x) { for (const auto& kv : cur) if (kv.second == x) return true; return false; };
        auto isReq = [&](const uint256& x) { return std::find(req.begin(), req.end(), x) != req.end(); };
        BOOST_REQUIRE_MESSAGE(isReq(Hx(0xA1)) && !isCur(Hx(0xA1)), "K3b boundary (delivery " << i << "): A1 must be superseded (requested, not in the current expected set)");
        BOOST_REQUIRE_MESSAGE(cur.count(1) && cur.at(1) != Hx(0xA1), "K3b boundary (delivery " << i << "): the current expected hash at height 1 is a replacement");
        BOOST_REQUIRE_MESSAGE(isCur(Hx(0xA3)) && h.tracker().GetHeightForHash(Hx(0xA3)) == 3 && h.tracker().GetHeightForHash(Hx(0xF5)) == 5,
                              "K3b boundary (delivery " << i << "): a current expected request and the honest request are live");
        BOOST_REQUIRE_MESSAGE(ForkActive(), "K3b boundary (delivery " << i << "): the fork is active right before the delivery");
    };
    assertBoundary(0);
    int cancelled_at = 0;
    for (int i = 1; i <= 10; ++i) {
        assertBoundary(i);   // active before this delivery
        CBlock x = h.MakeAt1(static_cast<uint8_t>(0x20 + 2 * i), 200 + i);
        (void)h.Deliver(x, SmallHash(static_cast<uint8_t>(0x50 + i)), PB);
        if (!ForkActive()) { cancelled_at = i; break; }   // cancelled right after this delivery
    }
    BOOST_REQUIRE_MESSAGE(cancelled_at != 0, "K3b transition: the fork must go active -> cancelled within the ten deliveries");
    BOOST_REQUIRE_MESSAGE(!ForkActive(), "setup: counted mismatches must cancel (cancelled at delivery " << cancelled_at << ")");
    BOOST_CHECK_MESSAGE(h.tracker().GetHeightForHash(Hx(0xA1)) == -1 && h.tracker().GetHeightForHash(Hx(0xA3)) == -1 && h.tracker().GetHeightForHash(Hx(0xF5)) == 5,
                        "K3b: tracking; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
    BOOST_CHECK_MESSAGE(SameRow(a1, clk.PreRead(PA, Hx(0xA1)), ClkState::S5) && SameRow(a3, clk.PreRead(PA, Hx(0xA3)), ClkState::S7),
                        "K3b: superseded and live expected requests are OWED rows");
    BOOST_CHECK_MESSAGE(!h.tracker().AlreadyHave(Hx(0xA1)) && !h.tracker().AlreadyHave(Hx(0xA3)), "K3b: no memo");
    const auto f2 = clk.PreRead(PC, Hx(0xF5));
    BOOST_CHECK_MESSAGE(f2.state == f.state && f2.seq == f.seq && f2.anchor == f.anchor, "K3b: the honest request is untouched");
}

// E (wrong-block case): a duplicate arriving over a staged block at the same
// height. The STAGED block is what pre-validation judges, so the drop must act
// on the staged block's hash, not the incoming duplicate's, or the junk squats.
BOOST_AUTO_TEST_CASE(R1_duplicate_over_staged_junk_drops_the_staged_block) {
    ForkHarness h("r1h", Shape::Testnet);
    auto fork = h.StartFork(3, {});
    const int PB = h.AddPeer(2);
    CBlock staged = h.MakeAt1(0xD5, 21);
    BOOST_REQUIRE(fork->AddBlock(staged, HugeHash(0xD5), 1));  // PENDING, never validated
    CBlock dup = h.MakeAt1(0xD7, 22);
    (void)h.Deliver(dup, HugeHash(0xD7), PB);
    BOOST_CHECK_MESSAGE(ForkActive(), "R1h: junk must not cancel the hash-less fork");
    BOOST_CHECK_MESSAGE(!fork->HasBlockAtHeight(1),
                        "R1h: the failed STAGED block must be dropped, not left squatting the slot");
}

// F-1 (deterministic): PHASE 1.5 runs under the fork staging lock.
// R3 (5.1): no 300 ms sleep decides the mutant. The worker parks at the
// "fork-stage-enter" seam (immediately BEFORE the stage guard, no lock held) so
// the test controls exactly when it proceeds; the lock-held verdict is the
// owner-tracker probe (ForkStageMutex::HeldByThisThread) read INSIDE the
// section by the "fork-stage-held" and "fork-stage-end" seams, so it is exact,
// not timing-dependent. NOTE: HasActiveFork()/GetActiveFork() take the same
// lock now, so "the delivery cannot finish while the lock is held" holds even
// with the guard removed; the probe is what kills M-R3h (guard removed).
// Mutant M-R3h: delete the PHASE 1.5 StageGuard -> held-probe reads 0 -> RED.
BOOST_AUTO_TEST_CASE(R1_phase_1_5_runs_under_the_stage_lock) {
    ForkHarness h("r1i", Shape::Testnet);
    h.StartFork(3, {});
    const int PB = h.AddPeer(2);
    CBlock junk = h.MakeAt1(0xE3, 31);
    const uint256 id = HugeHash(0xE3);
    h.FileIdentity(junk, id);
    std::atomic<bool> done{false};
    std::atomic<int> arrived{0}, go{0}, heldFired{0}, heldOwned{0}, endFired{0}, endOwned{0};
    StagePauseGuard seam([&](const char* point) {
        const std::string p(point);
        const bool owned = ForkManager::GetInstance().StageMutex().HeldByThisThread();
        if (p == "fork-stage-enter") {
            arrived.fetch_add(1);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (!go.load() && std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
        } else if (p == "fork-stage-held") {
            heldFired.fetch_add(1);
            if (owned) heldOwned.fetch_add(1);
        } else if (p == "fork-stage-end") {
            endFired.fetch_add(1);
            if (owned) endOwned.fetch_add(1);
        }
    });
    std::thread t([&] {
        (void)ProcessNewBlock(h.ctx, h.db, PB, junk, &id);
        done.store(true);
    });
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (arrived.load() < 1 && std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
    }
    if (arrived.load() != 1) { go.store(1); t.join(); }
    BOOST_REQUIRE_MESSAGE(arrived.load() == 1, "R1i: the worker never reached the fork-stage seam (10 s)");
    {
        StageGuard held(ForkManager::GetInstance().StageMutex());
        go.store(1);   // the worker proceeds toward the guard while this thread holds the lock
        // Negative observation only (a quiet period; the mutant is killed by the probe below).
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        BOOST_CHECK_MESSAGE(!done.load() && heldFired.load() == 0,
                            "R1i: a fork-section delivery progressed while the stage lock was held elsewhere");
    }
    t.join();
    BOOST_CHECK_MESSAGE(done.load(), "R1i: the delivery must complete once the stage lock is released");
    BOOST_CHECK_MESSAGE(heldFired.load() == 1 && heldOwned.load() == 1,
                        "R1i: PHASE 1.5 must run with the stage lock held by the processing thread (fired="
                            << heldFired.load() << " owned=" << heldOwned.load() << ")");
    BOOST_CHECK_MESSAGE(endFired.load() == 1 && endOwned.load() == 1,
                        "R1i: the stage lock must still be held at the END of the section (fired="
                            << endFired.load() << " owned=" << endOwned.load() << ")");
}

// F-1 (stress, for TSan/ASan): two threads deliver same-height junk through the
// real ProcessNewBlock, released together each round. Without the stage lock the
// loser sees the winner's staged node (AddBlock "duplicate") while the winner
// validates and then erases it: a data race on ForkBlock::status / a
// use-after-free. Deterministic in structure (fixed blocks, fixed rendezvous);
// the sanitizer supplies the verdict. The plain-build verdicts: every delivery
// is INVALID_POW, the hash-less fork survives, and no slot is left behind.
BOOST_AUTO_TEST_CASE(R1_two_threads_same_height_junk_is_race_free) {
    ForkHarness h("r1j", Shape::Testnet);
    auto fork = h.StartFork(3, {});
    const int P0 = h.AddPeer(1), P1 = h.AddPeer(2);
    constexpr int N = 150;
    std::vector<CBlock> blocks(2 * N);
    std::vector<uint256> ids(2 * N);
    for (int i = 0; i < 2 * N; ++i) {
        blocks[i] = h.MakeAt1(static_cast<uint8_t>(i), 1000 + i);
        ids[i] = HugeHashN(1000 + i);
        h.FileIdentity(blocks[i], ids[i]);
    }
    std::atomic<int> arrived{0};
    std::atomic<int> gen{0};
    auto rendezvous = [&] {
        const int g = gen.load();
        if (arrived.fetch_add(1) + 1 == 2) {
            arrived.store(0);
            gen.fetch_add(1);
        } else {
            while (gen.load() == g) std::this_thread::yield();
        }
    };
    std::vector<int> bad(2, 0);
    auto worker = [&](int t, int peer) {
        for (int i = 0; i < N; ++i) {
            rendezvous();
            const int k = 2 * i + t;
            BlockProcessResult r = ProcessNewBlock(h.ctx, h.db, peer, blocks[k], &ids[k]);
            if (r != BlockProcessResult::INVALID_POW) ++bad[t];
        }
    };
    std::thread a(worker, 0, P0), b(worker, 1, P1);
    a.join();
    b.join();
    BOOST_CHECK_EQUAL(bad[0] + bad[1], 0);
    BOOST_CHECK_MESSAGE(ForkActive(), "R1j: junk must not cancel the hash-less fork");
    BOOST_CHECK_MESSAGE(!fork->HasBlockAtHeight(1), "R1j: no junk may be left squatting the slot");
}

// ===== Fold R2: PassesWorkGate prices the count at the REQUIRED difficulty
// (Core bad-diffbits). DIL (non-fixed-nBits) shape = Shape::Testnet. =====

namespace {
// A valid target encoding that is NOT `required` (easier when the mantissa
// allows it, else harder): work-bearing under SmallHash either way.
uint32_t WrongValidNBits(uint32_t required) {
    for (uint32_t cand : {required + 1, required - 1, required + 0x100, required - 0x100}) {
        uint256 t;
        if (cand != required && IsValidPoWTarget(cand, t)) return cand;
    }
    BOOST_FAIL("setup: no valid wrong nBits found");
    return required;
}
}  // namespace

// R2(a): ten distinct work-bearing junk blocks (valid PoW against their OWN
// nBits) whose nBits differ from the required next-work neither count nor cancel.
BOOST_AUTO_TEST_CASE(R2_ten_wrong_nbits_work_bearing_blocks_do_not_cancel) {
    ForkHarness h("r2a", Shape::Testnet);
    const int PB = h.AddPeer(2);
    CBlock anchor = h.MakeAt1(0x7E, 699);
    BOOST_REQUIRE(h.Deliver(anchor, SmallHash(0xA0), PB) == BlockProcessResult::ACCEPTED);
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    for (int i = 0; i < 12; ++i) {
        CBlock b = h.MakeAt1(static_cast<uint8_t>(0x20 + 2 * i), 700 + i);
        b.nBits = WrongValidNBits(b.nBits);
        const uint256 id = SmallHash(static_cast<uint8_t>(0xB0 + i));
        BOOST_REQUIRE_MESSAGE(ForkManager::GetInstance().PassesWorkGate(b, id, 1) == false,
                              "R2a: a wrong-nBits block must fail the work gate (i=" << i << ")");
        (void)h.Deliver(b, id, PB);
        BOOST_REQUIRE_MESSAGE(ForkActive(), "R2a: wrong-nBits block " << i << " cancelled the fork");
    }
    BOOST_CHECK_MESSAGE(fork->GetHashMismatchCount() == 0,
                        "R2a: wrong-nBits blocks must not be counted (got " << fork->GetHashMismatchCount() << ")");
}

// R2(b): a block whose parent is unknown does not count (the control, same
// block re-parented on genesis with the required nBits, does).
BOOST_AUTO_TEST_CASE(R2_unknown_parent_block_does_not_count) {
    ForkHarness h("r2b", Shape::Testnet);
    CBlock good = h.MakeAt1(0x30, 710);
    const uint256 id = SmallHash(0xC0);
    BOOST_CHECK_MESSAGE(ForkManager::GetInstance().PassesWorkGate(good, id, 1),
                        "R2b: control, known parent + required nBits passes the gate");
    CBlock orphan = good;
    orphan.hashPrevBlock = Hx(0x99);   // not in the block index
    BOOST_CHECK_MESSAGE(!ForkManager::GetInstance().PassesWorkGate(orphan, id, 1),
                        "R2b: an unknown-parent block must not pass the gate");
}

// R2(c): BUG #261 honest control. Ten work-bearing mismatches carrying the
// CORRECT contextual nBits still cancel at the tenth.
BOOST_AUTO_TEST_CASE(R2_correct_nbits_mismatches_still_cancel_at_the_tenth) {
    ForkHarness h("r2c", Shape::Testnet);
    const int PB = h.AddPeer(2);
    CBlock anchor = h.MakeAt1(0x7E, 719);
    BOOST_REQUIRE(h.Deliver(anchor, SmallHash(0xA0), PB) == BlockProcessResult::ACCEPTED);
    auto fork = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    for (int i = 0; i < 9; ++i) {
        CBlock b = h.MakeAt1(static_cast<uint8_t>(0x20 + 2 * i), 720 + i);
        (void)h.Deliver(b, SmallHash(static_cast<uint8_t>(0xD0 + i)), PB);
        BOOST_REQUIRE_MESSAGE(fork->GetHashMismatchCount() == i + 1,
                              "R2c: count after " << i + 1 << " = " << fork->GetHashMismatchCount());
    }
    BOOST_CHECK_MESSAGE(ForkActive(), "R2c: nine honest mismatches must not cancel");
    CBlock tenth = h.MakeAt1(0x60, 730);
    (void)h.Deliver(tenth, SmallHash(0xDA), PB);
    BOOST_CHECK_MESSAGE(!ForkActive(), "R2c: the tenth honest mismatch MUST cancel the fork");
}


// ===== Fold R3: ONE fork lock (stage), lock-then-snapshot, identity-checked
// transitions, no pointer escapes, no mixed-fork. =====

namespace r3 {
uint256 SmallHashN(uint32_t n) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = static_cast<uint8_t>(n);
    h.data[1] = static_cast<uint8_t>(n >> 8);
    h.data[2] = static_cast<uint8_t>(n >> 16);
    h.data[3] = 0x42;
    return h;
}

bool SpinUntil(const std::function<bool()>& pred, int ms = 10000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (!pred()) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::yield();
    }
    return true;
}
}  // namespace r3

// 5.2 (R3a/R3b) -- identity race. A delivery has not yet read the active fork
// (it is parked before the stage guard) when the fork it WOULD have snapshotted
// is cancelled and replaced. Lock-then-snapshot makes it act on the
// replacement; the junk is staged into, validated against, and dropped from the
// replacement (hash-less: junk is never hash-matched), and the stale candidate
// is never touched. A cancel that names the stale candidate is a no-op.
// Mutant M-R3a: snapshot GetActiveFork() moved ABOVE the guard (and the seam)
//   -> the stale snapshot acts on the cancelled fork A -> RED.
// Mutant M-R3b: CancelFork ignores `expected` -> the stale cancel kills B -> RED.
BOOST_AUTO_TEST_CASE(R3_stale_snapshot_cannot_touch_the_replacement_fork) {
    ForkHarness h("r3a", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int PB = h.AddPeer(2);
    CBlock junk = h.MakeAt1(0xE1, 7);
    const uint256 jid = HugeHash(0xE1);
    h.FileIdentity(junk, jid);
    // A is hash-mapped with the junk's own hash at height 1, so acting on A would
    // be a HASH-MATCHED failure (cancel path) rather than a plain drop.
    auto A = h.StartFork(3, {jid, Hx(0xA2), Hx(0xA3)});
    std::atomic<int> arrived{0}, go{0};
    StagePauseGuard seam([&](const char* point) {
        if (std::string(point) == "fork-stage-enter") {
            arrived.fetch_add(1);
            r3::SpinUntil([&] { return go.load() != 0; });
        }
    });
    std::atomic<int> result{-1};
    std::thread t([&] { result.store(static_cast<int>(ProcessNewBlock(h.ctx, h.db, PB, junk, &jid))); });
    const bool reached = r3::SpinUntil([&] { return arrived.load() >= 1; });
    if (!reached) { go.store(1); t.join(); }
    BOOST_REQUIRE_MESSAGE(reached, "R3a: delivery never reached the seam");
    // The swap, while the delivery is parked with no lock.
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r3a: swap").Cancelled());
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF1), 0, 0, 3, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    go.store(1);
    t.join();
    BOOST_CHECK_MESSAGE(static_cast<BlockProcessResult>(result.load()) == BlockProcessResult::INVALID_POW,
                        "R3a: junk is INVALID_POW; got " << static_cast<int>(result.load()));
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B, "R3a: the replacement fork is still the active one");
    BOOST_CHECK_MESSAGE(!A->HasBlockAtHeight(1), "R3a: the stale candidate was never staged into");
    BOOST_CHECK_MESSAGE(!B->HasBlockAtHeight(1), "R3a: the replacement holds no junk (staged, failed, dropped)");
    // R3b: a cancel naming the stale candidate must no-op.
    BOOST_CHECK_MESSAGE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r3b: stale cancel").outcome == ForkOutcome::Stale, "R3b: a stale cancel is Stale");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B, "R3b: a stale cancel leaves the replacement active");
    BOOST_CHECK_MESSAGE(fm.CancelFork(h.ctx, nullptr, CancelReason::Operator, "r3b: null cancel").outcome == ForkOutcome::Stale, "R3b: a null cancel is Stale");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B, "R3b: a null cancel leaves the replacement active");
}

// 5.2 (R3c) -- TriggerChainSwitch's post-activation reset names its candidate.
// The switch runs unlocked through ActivateBestChain; while it is parked inside
// ConnectTip the fork is cancelled and replaced. The reset must leave the
// replacement alone. Mutant M-R3c: the reset ignores `expected` -> B is reset -> RED.
BOOST_AUTO_TEST_CASE(R3_switch_reset_is_identity_checked) {
    ForkHarness h("r3c", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int PB = h.AddPeer(2);
    auto A = h.StartFork(1, {});
    CBlock good = h.MakeAt1(0x21, 77);
    const uint256 gid = SmallHash(0x51);
    h.FileIdentity(good, gid);
    std::atomic<int> inConnect{0}, release{0};
    g_chainstate.SetTestConnectTipOverride([&](CBlockIndex* p, const CBlock&) {
        inConnect.fetch_add(1);
        r3::SpinUntil([&] { return release.load() != 0; });
        p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        if (p->pprev) p->pprev->pnext = p;
        return true;
    });
    std::thread t([&] { (void)ProcessNewBlock(h.ctx, h.db, PB, good, &gid); });
    const bool reached = r3::SpinUntil([&] { return inConnect.load() >= 1; });
    if (!reached) { release.store(1); t.join(); }
    BOOST_REQUIRE_MESSAGE(reached, "R3c: setup -- the pre-validated block must trigger the chain switch");
    // The switch is parked inside ActivateBestChain and holds NO stage lock, so these do not block.
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::PrevalidationFailure, "r3c: cancel during activation").Cancelled());
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF2), 0, 0, 3, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    release.store(1);
    t.join();
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B, "R3c: the post-switch reset must not clear the replacement fork");
}

// 5.2 (R3l) -- the stage lock is NOT held across ActivateBestChain. The probe
// is ForkStageMutex::HeldByThisThread read inside the ConnectTip override.
// Mutant M-R3l: AssertStageNotHeld removed and a hold added across
// ActivateBestChain in TriggerChainSwitch -> probe reads 1 -> RED.
BOOST_AUTO_TEST_CASE(R3_switch_releases_the_stage_lock_across_activation) {
    ForkHarness h("r3l", Shape::Testnet);
    const int PB = h.AddPeer(2);
    h.StartFork(1, {});
    CBlock good = h.MakeAt1(0x21, 78);
    const uint256 gid = SmallHash(0x52);
    h.FileIdentity(good, gid);
    std::atomic<int> connects{0}, heldDuring{0};
    g_chainstate.SetTestConnectTipOverride([&](CBlockIndex* p, const CBlock&) {
        connects.fetch_add(1);
        if (ForkManager::GetInstance().StageMutex().HeldByThisThread()) heldDuring.fetch_add(1);
        p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        if (p->pprev) p->pprev->pnext = p;
        return true;
    });
    (void)ProcessNewBlock(h.ctx, h.db, PB, good, &gid);
    BOOST_REQUIRE_MESSAGE(connects.load() >= 1, "R3l: setup -- the chain switch must reach ConnectTip");
    BOOST_CHECK_MESSAGE(heldDuring.load() == 0,
                        "R3l: the stage lock must not be held across ActivateBestChain (held in "
                            << heldDuring.load() << " of " << connects.load() << " ConnectTip calls)");
    BOOST_CHECK_MESSAGE(!ForkManager::GetInstance().StageMutex().HeldByThisThread(),
                        "R3l: and nothing leaks it after the switch");
}

// 5.3 -- status write vs readiness read, for TSan. W delivers a junk block and a
// pre-validating block per round through the real ProcessNewBlock (replacing the
// fork each round); R hammers every state-reading accessor, including the ones
// that used to read without the writer's lock. PLAIN BUILD verdict: no crash,
// junk is always INVALID_POW -- a plain build is not the judge of a race. The
// verdict is `make TSAN=1`; controls the sanitizer can see: M-R3d
// (SetBlockVerdict without the lock), M-R3g (HasExpectedHashes unlocked),
// M-R3i (GetActiveFork unlocked) must each REPORT.
BOOST_AUTO_TEST_CASE(R3_status_write_and_readiness_read_are_ordered) {
    ForkHarness h("r3s", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int PB = h.AddPeer(2);
    constexpr int N = 150;
    std::vector<CBlock> junk(N), good(N);
    std::vector<uint256> jid(N), gid(N);
    for (int i = 0; i < N; ++i) {
        junk[i] = h.MakeAt1(0x80, 5000 + 2 * i);
        jid[i] = HugeHashN(5000 + 2 * i);
        good[i] = h.MakeAt1(0x81, 5001 + 2 * i);
        gid[i] = r3::SmallHashN(5001 + 2 * i);
        h.FileIdentity(junk[i], jid[i]);
        h.FileIdentity(good[i], gid[i]);
    }
    std::atomic<bool> stop{false};
    std::atomic<long> reads{0};
    std::thread reader([&] {
        while (!stop.load()) {
            auto f = fm.GetActiveFork();
            if (f) {
                (void)f->AllReceivedBlocksPrevalidated();
                (void)f->GetHighestPrevalidatedHeight();
                (void)f->GetStats();
                (void)f->HasExpectedHashes();
                (void)f->IsExpectedBlock(Hx(1), 1);
                (void)f->GetReceivedBlockCount();
                (void)f->GetBlockStatus(1);
            }
            (void)fm.HasActiveFork();
            (void)fm.GetStats();
            reads.fetch_add(1);
        }
    });
    int badJunk = 0;
    for (int i = 0; i < N; ++i) {
        fm.CancelActive(h.ctx, CancelReason::Operator, "r3s: round");
        auto f = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}).fork;
        if (!f) { ++badJunk; continue; }
        if (ProcessNewBlock(h.ctx, h.db, PB, junk[i], &jid[i]) != BlockProcessResult::INVALID_POW) ++badJunk;
        (void)ProcessNewBlock(h.ctx, h.db, PB, good[i], &gid[i]);
    }
    stop.store(true);
    reader.join();
    BOOST_CHECK_EQUAL(badJunk, 0);
    BOOST_CHECK_MESSAGE(reads.load() > 0, "R3s: the reader thread did work");
}

// 5.5 -- the mixed-fork invariant: a fork is fully hash-mapped over its WHOLE
// range or hash-less. Mutant M-R3f(ctor): the ctor normalisation removed ->
// a partial map survives -> RED.
BOOST_AUTO_TEST_CASE(R3_ctor_drops_a_partial_map) {
    ForkHarness h("r3p", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto make = [&](const std::map<int32_t, uint256>& m) {
        fm.CancelActive(h.ctx, CancelReason::Operator, "r3p: next");
        auto f = fm.CreateForkCandidate(h.ctx, Hx(0xF3), 0, 0, 3, m).fork;
        BOOST_REQUIRE(f != nullptr);
        return f;
    };
    BOOST_CHECK_MESSAGE(make({{1, Hx(1)}, {2, Hx(2)}, {3, Hx(3)}})->HasExpectedHashes(),
                        "R3p control: a COMPLETE map is kept");
    BOOST_CHECK_MESSAGE(!make({{2, Hx(2)}, {3, Hx(3)}})->HasExpectedHashes(), "R3p: a map missing height 1 is dropped");
    BOOST_CHECK_MESSAGE(!make({{1, Hx(1)}, {2, Hx(2)}})->HasExpectedHashes(), "R3p: a map missing height 3 is dropped");
    BOOST_CHECK_MESSAGE(!make({{1, Hx(1)}, {3, Hx(3)}})->HasExpectedHashes(), "R3p: a map with a hole at 2 is dropped");
    BOOST_CHECK_MESSAGE(!make({{2, Hx(2)}, {3, Hx(3)}, {4, Hx(4)}})->HasExpectedHashes(),
                        "R3p: a right-sized map over the wrong heights is dropped");
}

// 5.5 -- a mapped fork accepts only mapped hashes, and IsExpectedBlock agrees
// with HashMatchesExpected at every in-range height; a hash-less fork's
// height-only acceptance is unchanged (the A-25 oracle's route).
// Mutant M-R3e: the IsExpectedBlock no-entry fallback reverted to true.
BOOST_AUTO_TEST_CASE(R3_mapped_fork_membership_agrees_with_hash_match) {
    ForkHarness h("r3m", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto mapped = h.StartFork(3, {Hx(0xA1), Hx(0xA2), Hx(0xA3)});
    for (int32_t ht = 1; ht <= 3; ++ht) {
        const uint256 right = Hx(static_cast<uint8_t>(0xA0 + ht));
        BOOST_CHECK_MESSAGE(mapped->IsExpectedBlock(right, ht) && mapped->HashMatchesExpected(right, ht),
                            "R3m: the mapped hash is a member at " << ht);
        BOOST_CHECK_MESSAGE(!mapped->IsExpectedBlock(Hx(0x77), ht) && !mapped->HashMatchesExpected(Hx(0x77), ht),
                            "R3m: a foreign hash is not a member at " << ht);
    }
    BOOST_CHECK_MESSAGE(!mapped->IsExpectedBlock(Hx(0xA1), 0) && !mapped->IsExpectedBlock(Hx(0xA3), 4),
                        "R3m: out of range is never a member");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, mapped, CancelReason::Operator, "r3m: next").Cancelled());
    auto bare = h.StartFork(3, {});
    BOOST_CHECK_MESSAGE(bare->IsExpectedBlock(Hx(0x77), 1) && bare->IsExpectedBlock(Hx(0x78), 3),
                        "R3m: a hash-less fork accepts any in-range block by height (unchanged)");
    BOOST_CHECK_MESSAGE(!bare->IsExpectedBlock(Hx(0x77), 4) && !bare->IsExpectedBlock(Hx(0x77), 0),
                        "R3m: a hash-less fork still refuses out-of-range heights");
}

// 5.5 -- BuildForkAncestryHashes is all-or-nothing: a gap in the header chain
// leaves NO partial map behind. Mutant M-R3f(hm): the clear-on-failure removed
// -> the map keeps the tip's entry -> RED (alone; the ctor normalisation and the
// coordinator's clear are separate layers, recorded as masked-by-design).
BOOST_AUTO_TEST_CASE(R3_failed_ancestry_leaves_no_partial_map) {
    ForkHarness h("r3h", Shape::Testnet);
    CBlock b1 = h.MakeAt1(0x41, 9001);
    const uint256 id1 = Hx(0x91);
    h.FileIdentity(b1, id1);
    CBlock b3 = b1;
    b3.hashPrevBlock = Hx(0x92);   // the parent (height 2) was never filed: a gap
    b3.nNonce = 9003;
    const uint256 id3 = Hx(0x93);
    h.ctx.headers_manager->OnBlockActivated(b3, id3);
    std::map<int32_t, uint256> out;
    out[99] = Hx(0x99);   // stale content the call must not leave behind either
    const bool ok = h.ctx.headers_manager->BuildForkAncestryHashes(id3, 0, out);
    BOOST_CHECK_MESSAGE(!ok, "R3h: a broken ancestry reports failure");
    BOOST_CHECK_MESSAGE(out.empty(), "R3h: and leaves no partial map behind (" << out.size() << " entries)");
}

// 5.2 / M-R3j -- the activity stamp follows the block, not "whatever is active".
// A block staged in fork A is pre-validated AFTER A was cancelled and replaced
// by B (the swap a stale-snapshot caller can hit). The PREVALIDATED stamp must
// land on A (the candidate that holds the block); B's timeout is untouched.
// Mutant M-R3j: the stamp left in PreValidateBlock (touches m_activeFork) ->
// B is refreshed -> RED.
BOOST_AUTO_TEST_CASE(R3_prevalidated_stamp_lands_on_the_holding_candidate) {
    ForkHarness h("r3j", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    CBlock good = h.MakeAt1(0x21, 79);
    const uint256 gid = SmallHash(0x53);
    BOOST_REQUIRE(A->AddBlock(good, gid, 1));
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r3j: swap").Cancelled());
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF4), 0, 0, 3, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    const auto old = std::chrono::steady_clock::now() - std::chrono::seconds(B->GetTimeoutSeconds() + 1);
    B->SetLastBlockTimeForTest(old);
    A->SetLastBlockTimeForTest(old);
    BOOST_REQUIRE(B->IsTimedOut() && A->IsTimedOut());
    uint256 stagedHash;
    std::string why;
    BOOST_REQUIRE_MESSAGE((fm.PreValidateStagedBlock(A, 1, h.db, stagedHash, why) == StagedVerdict::Passed), "setup: the block must pre-validate: " << why);
    BOOST_REQUIRE(A->GetBlockStatus(1) == ForkBlockStatus::PREVALIDATED);
    BOOST_CHECK_MESSAGE(!A->IsTimedOut(), "R3j: the holding candidate's stamp is refreshed");
    BOOST_CHECK_MESSAGE(B->IsTimedOut(), "R3j: the replacement's timeout must NOT be refreshed by A's block");
}

// ===== Fold R4: the CALLERS complete the one-lock discipline. =====
// Authority: Will 2026-10-08 test grant ("you have my permission to edit seed,
// edit test, and key tests. That's part of the testing infrastructure ..."),
// D-DIL-2026-10-09-6 "all yes".

namespace r4 {
namespace fs = std::filesystem;

std::string ReadSrc(const char* rel) {
    std::error_code ec;
    fs::path cwd = fs::current_path(ec);
    for (int up = 0; up < 9 && !cwd.empty(); ++up) {
        const fs::path cand = cwd / rel;
        if (fs::exists(cand, ec)) {
            std::ifstream f(cand, std::ios::binary);
            std::ostringstream ss;
            ss << f.rdbuf();
            return ss.str();
        }
        if (!cwd.has_parent_path() || cwd.parent_path() == cwd) break;
        cwd = cwd.parent_path();
    }
    return std::string();
}

// Comments blanked to spaces (newlines kept); string contents are skipped, not blanked.
std::string StripComments(const std::string& s) {
    std::string o = s;
    enum { CODE, LINE, BLOCK, STR, CHR } st = CODE;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        const char n = (i + 1 < s.size()) ? s[i + 1] : '\0';
        switch (st) {
            case CODE:
                if (c == '/' && n == '/') { o[i] = o[i + 1] = ' '; ++i; st = LINE; }
                else if (c == '/' && n == '*') { o[i] = o[i + 1] = ' '; ++i; st = BLOCK; }
                else if (c == '"') st = STR;
                else if (c == '\'') st = CHR;
                break;
            case LINE: if (c == '\n') st = CODE; else o[i] = ' '; break;
            case BLOCK:
                if (c == '*' && n == '/') { o[i] = o[i + 1] = ' '; ++i; st = CODE; }
                else if (c != '\n') o[i] = ' ';
                break;
            case STR: if (c == '\\') ++i; else if (c == '"') st = CODE; break;
            case CHR: if (c == '\\') ++i; else if (c == '\'') st = CODE; break;
        }
    }
    return o;
}

struct Src { const char* rel; std::string text; };
std::vector<Src> CallerSources() {
    std::vector<Src> v;
    for (const char* rel : {"src/node/ibd_coordinator.cpp", "src/node/block_processing.cpp",
                            "src/consensus/port/chain_selector_impl.cpp"}) {
        v.push_back({rel, StripComments(ReadSrc(rel))});
    }
    return v;
}

// Every call of `name(` on a receiver (`x.name(` / `x->name(`): the argument
// text, and the non-space char that precedes the receiver expression.
struct Call { std::string args; char before; };
std::vector<Call> FindCalls(const std::string& t, const std::string& name) {
    std::vector<Call> out;
    const std::string needle = name + "(";
    for (size_t pos = t.find(needle); pos != std::string::npos; pos = t.find(needle, pos + 1)) {
        if (pos == 0) continue;
        size_t r = pos;
        if (t[r - 1] == '.') r -= 1;
        else if (r >= 2 && t[r - 2] == '-' && t[r - 1] == '>') r -= 2;
        else continue;  // a definition / unqualified use, not a call on a receiver
        while (r > 0 && (std::isalnum(static_cast<unsigned char>(t[r - 1])) || t[r - 1] == '_')) --r;
        size_t k = r;
        while (k > 0 && std::isspace(static_cast<unsigned char>(t[k - 1]))) --k;
        Call c;
        c.before = k > 0 ? t[k - 1] : ';';
        int depth = 1;
        size_t i = pos + needle.size();
        const size_t start = i;
        for (; i < t.size() && depth > 0; ++i) {
            if (t[i] == '(') ++depth;
            else if (t[i] == ')') --depth;
        }
        c.args = t.substr(start, i - start - 1);
        out.push_back(c);
    }
    return out;
}

int TopLevelCommas(const std::string& args) {
    int depth = 0, n = 0;
    for (char ch : args) {
        if (ch == '(' || ch == '{' || ch == '[') ++depth;
        else if (ch == ')' || ch == '}' || ch == ']') --depth;
        else if (ch == ',' && depth == 0) ++n;
    }
    return n;
}

// 2^128 - 1: a tip work whose little-endian memcmp order disagrees with the
// big-endian order against (itself + a small proof).
uint256 LowFfWork() {
    uint256 w;
    std::memset(w.data, 0, 32);
    std::memset(w.data, 0xFF, 16);
    return w;
}
}  // namespace r4

// R4 item 1 -- CancelIfTimedOut is ONE hold.
// M-R4a: the timeout test removed (cancels any fork) -> the fresh-fork arm goes RED.
// M-R4b: returns the fork without cancelling it -> the timed-out arm goes RED.
BOOST_AUTO_TEST_CASE(R4_cancel_if_timed_out_is_check_and_cancel_in_one_hold) {
    ForkHarness h("r4a", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    BOOST_CHECK_MESSAGE(fm.CancelIfTimedOut(h.ctx).outcome == ForkOutcome::Stale, "R4a: no fork -> Stale (nothing timed out)");
    auto A = h.StartFork(3, {});
    BOOST_CHECK_MESSAGE(fm.CancelIfTimedOut(h.ctx).outcome == ForkOutcome::Stale, "R4a: a fresh fork is not cancelled");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R4a: the fresh fork stays active");
    // The refresh variant: a block lands (refreshing A) -> not timed out -> not cancelled.
    A->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(A->GetTimeoutSeconds() + 1));
    A->TouchLastBlockTime();
    BOOST_CHECK_MESSAGE(fm.CancelIfTimedOut(h.ctx).outcome == ForkOutcome::Stale && fm.GetActiveFork() == A,
                        "R4a: a refreshed fork is not cancelled");
    A->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(A->GetTimeoutSeconds() + 1));
    const ForkTransition got = fm.CancelIfTimedOut(h.ctx);
    BOOST_CHECK_MESSAGE(got.Cancelled() && got.fork == A, "R4a: the timed-out fork is returned");
    BOOST_CHECK_MESSAGE(!fm.HasActiveFork(), "R4a: and it is cancelled in the same call");
    // A replacement created afterwards is never touched by a second call. (Point 1: the timed-out
    // zero-received fork started a cooldown at point 0, which Create now refuses -- see R5 C-3.)
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF7), 1, 1, 3, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    BOOST_CHECK_MESSAGE(fm.CancelIfTimedOut(h.ctx).outcome == ForkOutcome::Stale && fm.GetActiveFork() == B,
                        "R4a: the replacement fork is untouched");
}

// R4 items 1,4,5 (source census), re-based by fold R5 -- the CALLER discipline over the
// three caller files (comments stripped). Each rule has a mutant that violates it.
// Rule 2 of R4 (a CancelFork bool must gate the bookkeeping) is MOOT: CancelFork now returns a
// ForkTransition and commits the ledger/flags itself; the R5 census arm pins the absence of any
// caller-side bookkeeping instead.
// M-R4c2: a CheckTimeout() timeout site restored (or a 2nd CancelIfTimedOut) in ibd_coordinator.cpp -> rule 1 RED.
// M-R4c3: a ClearInFlightState( call restored outside fork_manager.cpp -> rule 4 RED.
// M-R4c4: one raw `nChainWork <` comparison restored in ibd_coordinator.cpp -> rule 5 RED.
BOOST_AUTO_TEST_CASE(R4_caller_census_cancel_gated_clear_keyed_comparator_canonical) {
    const auto srcs = r4::CallerSources();
    int timeoutSites = 0;
    for (const auto& s : srcs) {
        BOOST_REQUIRE_MESSAGE(!s.text.empty(), "R4 census: could not read " << s.rel);
        // Rule 4 (R5): ClearInFlightState is private to ForkManager; no caller names it.
        BOOST_CHECK_MESSAGE(s.text.find("ClearInFlightState(") == std::string::npos,
                            "R4 rule 4: ClearInFlightState( outside fork_manager.cpp in " << s.rel);
        // Rule 5: no raw `nChainWork <` ordering (uint256 operator< is little-endian memcmp).
        for (size_t p = s.text.find("nChainWork"); p != std::string::npos; p = s.text.find("nChainWork", p + 1)) {
            size_t q = p + 10;
            while (q < s.text.size() && std::isspace(static_cast<unsigned char>(s.text[q]))) ++q;
            const bool rawLess = q < s.text.size() && s.text[q] == '<' &&
                                 (q + 1 >= s.text.size() || (s.text[q + 1] != '<' && s.text[q + 1] != '='));
            BOOST_CHECK_MESSAGE(!rawLess, "R4 rule 5: a raw `nChainWork <` comparison in " << s.rel);
        }
        // Rule 1: zero CheckTimeout( anywhere; exactly one CancelIfTimedOut in ibd.
        BOOST_CHECK_MESSAGE(r4::FindCalls(s.text, "CheckTimeout").empty(),
                            "R4 rule 1: " << s.rel << " checks the timeout and cancels in separate holds");
        if (std::string(s.rel).find("ibd_coordinator") != std::string::npos) {
            timeoutSites = static_cast<int>(r4::FindCalls(s.text, "CancelIfTimedOut").size());
        }
    }
    BOOST_CHECK_MESSAGE(timeoutSites == 1, "R4 rule 1: the ONE T3 timeout site uses CancelIfTimedOut (found " << timeoutSites << ")");
}

// R4 item 3 -- the tri-state switch: Stale (a different fork is active), NotReady
// (nothing pre-validated), Failed (ActivateBestChain refuses), Switched.
// M-R4d: the stale-identity return gives Failed instead of Stale -> RED.
// M-R4e: the not-ready return gives Failed instead of NotReady -> RED.
BOOST_AUTO_TEST_CASE(R4_trigger_chain_switch_is_tri_state) {
    ForkHarness h("r4c", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    BOOST_CHECK_MESSAGE(fm.TriggerChainSwitch(h.ctx, h.db, A).outcome == ForkOutcome::NotReady,
                        "R4c: nothing pre-validated -> NotReady");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R4c: NotReady leaves the fork alone");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r4c: swap").Cancelled());
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF8), 0, 0, 3, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    BOOST_CHECK_MESSAGE(fm.TriggerChainSwitch(h.ctx, h.db, A).outcome == ForkOutcome::Stale,
                        "R4c: a stale candidate -> Stale");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B, "R4c: Stale leaves the replacement alone");
    BOOST_CHECK_MESSAGE(fm.TriggerChainSwitch(h.ctx, h.db, nullptr).outcome == ForkOutcome::Stale,
                        "R4c: a null candidate -> Stale");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, B, CancelReason::Operator, "r4c: reset").Cancelled());
    BOOST_CHECK_MESSAGE(fm.TriggerChainSwitch(h.ctx, h.db, B).outcome == ForkOutcome::Stale,
                        "R4c: no active fork -> Stale");
    // Failed: a pre-validated block whose ConnectTip is refused.
    CBlock good = h.MakeAt1(0x21, 91);
    const uint256 gid = SmallHash(0x61);
    {
        auto pi = std::make_unique<CBlockIndex>(good);
        pi->phashBlock = gid;
        pi->pprev = h.pGenesis;
        pi->nHeight = 1;
        pi->nChainWork = r4::LowFfWork();  // far above genesis
        pi->nStatus = CBlockIndex::BLOCK_VALID_HEADER;
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(gid, std::move(pi)));
    }
    uint256 sh;
    std::string why;
    auto C = h.StartFork(1, {});
    BOOST_REQUIRE(C->AddBlock(good, gid, 1));
    BOOST_REQUIRE_MESSAGE((fm.PreValidateStagedBlock(C, 1, h.db, sh, why) == StagedVerdict::Passed), "setup: " << why);
    g_chainstate.SetTestConnectTipOverride([](CBlockIndex*, const CBlock&) { return false; });
    BOOST_CHECK_MESSAGE(fm.TriggerChainSwitch(h.ctx, h.db, C).outcome == ForkOutcome::Failed,
                        "R4c: ActivateBestChain refusing the tip -> Failed");
    BOOST_CHECK_MESSAGE(!fm.HasActiveFork(), "R4c: a Failed switch clears our fork");
    auto D = h.StartFork(1, {});
    BOOST_REQUIRE(D->AddBlock(good, gid, 1));
    BOOST_REQUIRE((fm.PreValidateStagedBlock(D, 1, h.db, sh, why) == StagedVerdict::Passed));
    g_chainstate.SetTestConnectTipOverride([](CBlockIndex* p, const CBlock&) {
        p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        if (p->pprev) p->pprev->pnext = p;
        return true;
    });
    BOOST_CHECK_MESSAGE(fm.TriggerChainSwitch(h.ctx, h.db, D).outcome == ForkOutcome::Switched,
                        "R4c: an accepted tip -> Switched");
}

// R4 item 3 (IBD attribution), re-based by fold R5: the permanently-invalid branch no longer
// computes a failed fork point at all; TriggerChainSwitch records the TRIED fork's own point in
// the ForkManager ledger (arm R5_create_refuses_a_failed_fork_point_until_the_chain_passes_it
// pins the behaviour). This arm pins that the IBD caller holds no copy of it and still branches
// on the tri-state. Mutant M-R4f (failedForkPoint read from m_fork_point) is MOOT: both are deleted.
BOOST_AUTO_TEST_CASE(R4_failed_switch_is_attributed_to_the_tried_fork) {
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    BOOST_REQUIRE(!t.empty());
    BOOST_CHECK_MESSAGE(t.find("failedForkPoint") == std::string::npos && t.find("m_fork_point") == std::string::npos,
                        "R4f: the IBD caller must not carry its own failed-fork-point copy");
    BOOST_CHECK_MESSAGE(t.find("outcome == ForkOutcome::Failed") != std::string::npos,
                        "R4f: Stale / NotReady must be excluded from the permanently-invalid branch");
}

// R4 item 5 -- chainwork comparator, behavioural. tip = 2^128-1 (LE bytes 0xFF..),
// fork = tip + proof (LE low byte proof-1, byte 16 = 1): big-endian order says the
// fork has MORE work; little-endian memcmp (operator<) says the TIP is greater.
// The honest more-work fork must switch.
// M-R4g: block_processing.cpp restores `currentTip->nChainWork < forkIndex->nChainWork` -> RED.
BOOST_AUTO_TEST_CASE(R4_more_work_fork_switches_when_memcmp_order_disagrees) {
    ForkHarness h("r4g", Shape::Testnet);
    const int PB = h.AddPeer(2);
    h.StartFork(1, {});
    h.pGenesis->nChainWork = r4::LowFfWork();
    CBlock good = h.MakeAt1(0x21, 92);
    const uint256 gid = SmallHash(0x62);
    h.FileIdentity(good, gid);
    (void)ProcessNewBlock(h.ctx, h.db, PB, good, &gid);
    CBlockIndex* idx = g_chainstate.GetBlockIndex(gid);
    BOOST_REQUIRE_MESSAGE(idx != nullptr, "R4g: setup -- the fork block must be indexed");
    BOOST_REQUIRE_MESSAGE(ChainWorkGreaterThan(idx->nChainWork, r4::LowFfWork()),
                          "R4g: setup -- big-endian order: the fork has more work");
    BOOST_REQUIRE_MESSAGE(!(r4::LowFfWork() < idx->nChainWork),
                          "R4g: setup -- little-endian memcmp order disagrees (tip looks greater)");
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1,
                        "R4g: the more-work fork must have switched (height " << g_chainstate.GetHeight() << ")");
}

// R4 item 6 -- the own-work verdict is computed OUTSIDE the stage hold, and the
// gate's verdict is identical whether it is supplied or recomputed.
// M-R4h: PassesWorkGate ignores a supplied ownWork (always recomputes) -> the
//        injected-false arm goes RED.
// M-R4i: ProcessNewBlock computes OwnWorkVerdict after the stage guard -> census RED.
BOOST_AUTO_TEST_CASE(R4_own_work_verdict_precomputed_outside_the_hold_and_gate_unchanged) {
    Dilithion::ChainParams p = Dilithion::ChainParams::DilV();
    dilithion_test::ChainParamsRestorer restore;
    p.nBitsConnectInvariantHeight = 1;
    p.vdfAssumeValidHeight = 1000;
    Dilithion::g_chainParams = &p;
    CBlock b;
    b.nVersion = 4;
    b.hashPrevBlock = Hx(0x44);
    b.nTime = 1700000000;
    b.nBits = p.genesisNBits;
    CBlock altered = b;
    altered.nBits = p.genesisNBits - 1;
    const uint256 id = Hx(0x45);
    ForkManager& fm = ForkManager::GetInstance();
    for (const CBlock* blk : {&b, &altered}) {
        const bool own = ForkManager::OwnWorkVerdict(*blk, id, 5);
        const bool plain = fm.PassesWorkGate(*blk, id, 5);
        BOOST_CHECK_MESSAGE(plain == fm.PassesWorkGate(*blk, id, 5, own),
                            "R4h: a precomputed verdict gives the same gate verdict as a recomputed one");
    }
    BOOST_CHECK_MESSAGE(ForkManager::OwnWorkVerdict(b, id, 5) && !ForkManager::OwnWorkVerdict(altered, id, 5),
                        "R4h: the pure verdict itself (honest passes, altered nBits fails)");
    BOOST_CHECK_MESSAGE(fm.PassesWorkGate(b, id, 5, std::optional<bool>(true)), "R4h: supplied true, honest block passes");
    BOOST_CHECK_MESSAGE(!fm.PassesWorkGate(b, id, 5, std::optional<bool>(false)),
                        "R4h: a supplied false is the verdict (the gate does not recompute it)");
    // Source order: the pure verdict is computed before the stage guard in ProcessNewBlock.
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/block_processing.cpp"));
    const size_t own = t.find("ForkManager::OwnWorkVerdict(");
    const size_t guard = t.find("StageGuard stageLock(forkMgr.StageMutex());");
    BOOST_REQUIRE_MESSAGE(own != std::string::npos && guard != std::string::npos, "R4i: census anchors not found");
    BOOST_CHECK_MESSAGE(own < guard, "R4i: OwnWorkVerdict is computed BEFORE the stage guard");
    BOOST_CHECK_MESSAGE(t.find("PassesWorkGate(block, blockHash, blockHeight, ownWorkVerdict)") != std::string::npos,
                        "R4i: the precomputed verdict is passed into the gate");
}

// R4 item 7 -- GetForkId returns by value: no reference into fork state escapes.
// M-R4j: GetForkId returns `const uint256&` again -> the static_assert (build) goes RED.
static_assert(!std::is_reference<decltype(std::declval<const ForkCandidate&>().GetForkId())>::value,
              "R4j: ForkCandidate::GetForkId must return by value");
BOOST_AUTO_TEST_CASE(R4_get_fork_id_returns_by_value) {
    BOOST_CHECK_EQUAL(ForkManager::GetInstance().HasActiveFork() ? 1 : 0, ForkActive() ? 1 : 0);
}

// ===== R4 item 9 (COORD scope): TSan arms that KILL the unlocked-accessor mutants.
// The R3 arm (R3_status_write_and_readiness_read_are_ordered) interleaves each
// unlocked write with a LOCKED operation on the same thread before the reader's
// locked read, so the release/acquire pair orders them and TSan sees nothing.
// These arms keep the writer's loop free of any other synchronisation and start
// both threads behind an arrival barrier. PLAIN BUILD verdict: terminates, final
// state is coherent; the verdict is `make TSAN=1` (COORD runs it in WSL).

namespace r4 {
// Both threads announce arrival and run concurrently from the same instant.
struct Barrier {
    std::atomic<int> arrived{0};
    void Arrive(int n) {
        arrived.fetch_add(1);
        while (arrived.load() < n) std::this_thread::yield();
    }
};
}  // namespace r4

// TSan arm 1. Writer A: UpdateExpectedHash (locked) in a tight loop. Reader B:
// GetExpectedHashAtHeight / IsExpectedBlock / HasExpectedHashes in a tight loop.
// Mutant M-R4k: GetExpectedHashAtHeight without its lock -> it reads
//   m_expectedHashes[h]->second while A writes it -> TSan REPORTS.
// Mutant M-R3g (HasExpectedHashes unlocked): an EQUIVALENT mutant under TSan.
//   It reads only the map's size, and the map's key set is immutable after the
//   ctor (UpdateExpectedHash assigns values only), so no write ever touches what
//   it reads. This arm still drives it (reach), but cannot make it report.
BOOST_AUTO_TEST_CASE(R4_tsan_expected_hash_reader_vs_refresh_writer) {
    ForkHarness h("r4t1", Shape::Testnet);
    auto A = h.StartFork(3, {HugeHash(0x71), HugeHash(0x72), HugeHash(0x73)});
    BOOST_REQUIRE(A->HasExpectedHashes());
    constexpr int N = 20000;
    r4::Barrier bar;
    std::atomic<long> seen{0};
    std::thread writer([&] {
        bar.Arrive(2);
        for (int i = 0; i < N; ++i) A->UpdateExpectedHash(1 + (i % 3), HugeHashN(9000 + i));
    });
    std::thread reader([&] {
        bar.Arrive(2);
        for (int i = 0; i < N; ++i) {
            if (!A->GetExpectedHashAtHeight(1 + (i % 3)).IsNull()) seen.fetch_add(1);
            (void)A->IsExpectedBlock(Hx(1), 1 + (i % 3));
            (void)A->HasExpectedHashes();
        }
    });
    writer.join();
    reader.join();
    BOOST_CHECK_MESSAGE(seen.load() == N, "R4t1: every read saw a non-null expected hash (" << seen.load() << "/" << N << ")");
    BOOST_CHECK_MESSAGE(A->HasExpectedHashes(), "R4t1: the fork is still hash-mapped");
}

// TSan arm 2. Writer A ONLY calls SetBlockVerdict, in a tight loop (no other
// locked operation on its thread). Reader B ONLY calls GetBlockStatus (locked).
// Mutant M-R3d: SetBlockVerdict without its lock -> A's write of status /
//   invalidReason / m_lastBlockTime has no happens-before with B's locked read
//   -> TSan REPORTS.
BOOST_AUTO_TEST_CASE(R4_tsan_verdict_writer_vs_status_reader) {
    ForkHarness h("r4t2", Shape::Testnet);
    auto A = h.StartFork(3, {});
    CBlock good = h.MakeAt1(0x21, 93);
    const uint256 gid = SmallHash(0x63);
    BOOST_REQUIRE(A->AddBlock(good, gid, 1));
    constexpr int N = 20000;
    r4::Barrier bar;
    std::atomic<long> reads{0};
    std::thread writer([&] {
        bar.Arrive(2);
        for (int i = 0; i < N; ++i) {
            (void)A->SetBlockVerdict(1, gid, (i & 1) ? ForkBlockStatus::PREVALIDATED : ForkBlockStatus::PENDING, "r4t2");
        }
    });
    std::thread reader([&] {
        bar.Arrive(2);
        for (int i = 0; i < N; ++i) {
            if (A->GetBlockStatus(1)) reads.fetch_add(1);
        }
    });
    writer.join();
    reader.join();
    BOOST_CHECK_MESSAGE(reads.load() == N, "R4t2: the staged block was always visible (" << reads.load() << "/" << N << ")");
    BOOST_CHECK_MESSAGE(A->GetBlockStatus(1) == ForkBlockStatus::PREVALIDATED, "R4t2: last committed verdict is visible");
}

// ===========================================================================
// Fold R5 -- fork bookkeeping owned by the transition (design: the NETH-4 R5 bookkeeping note,
// section 4 arms C-1..C-19 + COORD amendments A-1 / A-2). Every arm header names its mutant;
// the mutants are run and restored by sha256 byte-compare (scratchpad neth4_r5/mutation_log.txt,
// the NETH-4 implementation record, "Fold R5").
// ===========================================================================

namespace r5 {

bool Flag() { return g_node_context.fork_detected.load(); }
bool Gauge() { return g_metrics.fork_detected.load() != 0; }

void AddIndex(const CBlock& b, const uint256& id, CBlockIndex* parent, const uint256& work) {
    auto pi = std::make_unique<CBlockIndex>(b);
    pi->phashBlock = id;
    pi->pprev = parent;
    pi->nHeight = 1;
    pi->nChainWork = work;
    pi->nStatus = CBlockIndex::BLOCK_VALID_HEADER;
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(id, std::move(pi)));
}

// AddBlock + the production pre-validation entry point; true iff the verdict is Passed.
bool Stage(ForkHarness& h, const std::shared_ptr<ForkCandidate>& f, const CBlock& b, const uint256& id, int height) {
    BOOST_REQUIRE(f->AddBlock(b, id, height));
    uint256 sh;
    std::string why;
    return ForkManager::GetInstance().PreValidateStagedBlock(f, height, h.db, sh, why) == StagedVerdict::Passed;
}

// A fork at `point` (>= 1) whose pre-validated, indexed block makes ActivateBestChain refuse:
// the one Failed transition. Returns the transition.
ForkTransition DriveFailedSwitch(ForkHarness& h, int point, uint8_t tag) {
    ForkManager& fm = ForkManager::GetInstance();
    CBlock good = h.MakeAt1(tag, 200u + tag);
    const uint256 gid = SmallHash(tag);
    AddIndex(good, gid, h.pGenesis, r4::LowFfWork());
    auto C = fm.CreateForkCandidate(h.ctx, Hx(0xF0), point, point, point + 2, {}).fork;
    BOOST_REQUIRE_MESSAGE(C != nullptr, "setup: a fork at point " << point);
    BOOST_REQUIRE_MESSAGE(Stage(h, C, good, gid, point + 1), "setup: the staged block must pre-validate");
    g_chainstate.SetTestConnectTipOverride([](CBlockIndex*, const CBlock&) { return false; });
    return fm.TriggerChainSwitch(h.ctx, h.db, C);
}

void AcceptingConnectOverride() {
    g_chainstate.SetTestConnectTipOverride([](CBlockIndex* p, const CBlock&) {
        p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        if (p->pprev) p->pprev->pnext = p;
        return true;
    });
}

// Comment-stripped sources of every production file the fork bookkeeping used to leak into.
std::vector<r4::Src> OwnershipSources() {
    std::vector<r4::Src> v;
    for (const char* rel : {"src/node/ibd_coordinator.h", "src/node/ibd_coordinator.cpp", "src/node/block_processing.cpp",
                            "src/consensus/port/chain_selector_impl.cpp", "src/net/headers_manager.cpp",
                            "src/rpc/server.cpp"}) {
        v.push_back({rel, r4::StripComments(r4::ReadSrc(rel))});
    }
    return v;
}
}  // namespace r5

// ===========================================================================
// Fold R6 part B helpers (Will's test grant; D-DIL-2026-10-11-1).
// ===========================================================================
namespace r6 {

// Exit code of the deadlock watchdog. A hook or a thread that cannot finish ends the whole process with
// this named rc and a line on stderr, so a deadlock is a deterministic, attributable failure and never
// a bare timeout kill (rc 137) or a sanitizer report that appears only some of the time.
constexpr int kDeadlockRc = 97;

// Waits for `done`; on expiry names `what`, and exits the process with kDeadlockRc.
void WaitOrDie(std::future<void>& done, int secs, const char* what) {
    if (done.wait_for(std::chrono::seconds(secs)) != std::future_status::ready) {
        std::cerr << "[fork-cancel-tests] DEADLOCK-WATCHDOG: " << what << " did not finish within " << secs
                  << "s; exiting with rc " << kDeadlockRc << std::endl;
        std::cerr.flush();
        std::_Exit(kDeadlockRc);
    }
}

// The body of a supersession: replaces the active fork `A` by a new candidate. It takes the STAGE LOCK
// ONLY (on its own thread) and never touches cs_main-holding state of the caller.
void SupersedeBody(ForkHarness* h, std::shared_ptr<ForkCandidate> A, std::shared_ptr<ForkCandidate>* B,
                   std::promise<void>* done) {
    ForkManager& fm = ForkManager::GetInstance();
    {
        StageGuard stage(fm.StageMutex());   // this thread holds ONLY the stage lock
        fm.CancelFork(h->ctx, A, CancelReason::PrevalidationFailure, "r6: replaced during activation");
        *B = fm.CreateForkCandidate(h->ctx, Hx(0xF9), 0, 1, 4, {}).fork;
        ForkManagerTestAccess::ForcePause(fm);
    }
    done->set_value();
}

// Called from a ConnectTip hook (cs_main held by the calling thread): runs SupersedeBody on a second
// thread and JOINS it. The body must be finishable without cs_main; if it is not, the watchdog fires.
void RunSupersedeOnOtherThread(ForkHarness& h, const std::shared_ptr<ForkCandidate>& A,
                               std::shared_ptr<ForkCandidate>* B) {
    std::promise<void> done;
    std::future<void> fut = done.get_future();
    std::thread t(SupersedeBody, &h, A, B, &done);
    WaitOrDie(fut, 30, "supersession thread (stage lock only)");
    t.join();
}

// A work value that orders the same under big- and little-endian comparison: only byte 0 differs.
uint256 Work(uint8_t n) {
    uint256 w;
    std::memset(w.data, 0, 32);
    w.data[0] = n;
    return w;
}
// Chain-level work above r4::LowFfWork() (2^128 - 1) by n * 2^128.
uint256 WorkBig(uint8_t n) {
    uint256 w = r4::LowFfWork();
    w.data[16] = n;
    return w;
}

// A header-synced node, so ProcessHeaders' unknown-parent branch raises the header-level signal.
class SyncedStub : public dilithion::net::port::ISyncCoordinator {
public:
    bool IsInitialBlockDownload() const override { return false; }
    bool IsSynced() const override { return true; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
};

// Replaces the global peer manager, sync coordinator, connection manager and message processor for one scope
// (restored by the destructor). NETH-2: ProcessHeaders records an unknown parent as requested only when its
// GETHEADERS was queued, so the arms that read the pending-parent map need a live connection manager, a message
// processor and a node for each peer (NewPeer adds it). Without a node the push is refused and nothing is recorded.
struct SyncedScope {
    std::unique_ptr<CPeerManager> pm{std::move(g_node_context.peer_manager)};
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync{std::move(g_node_context.sync_coordinator)};
    std::unique_ptr<CConnman> cm{std::move(g_node_context.connman)};
    CNetMessageProcessor* proc{g_message_processor.exchange(nullptr)};
    std::unique_ptr<CNetMessageProcessor> mine;
    SyncedScope() {
        g_node_context.peer_manager = std::make_unique<CPeerManager>("");
        g_node_context.sync_coordinator = std::make_unique<SyncedStub>();
        g_node_context.connman = std::make_unique<CConnman>();   // never started
        mine = std::make_unique<CNetMessageProcessor>(*g_node_context.peer_manager);
        g_message_processor.store(mine.get());
    }
    ~SyncedScope() {
        g_message_processor.store(proc);
        mine.reset();   // before the peer manager it refers to is replaced
        g_node_context.connman = std::move(cm);
        g_node_context.peer_manager = std::move(pm);
        g_node_context.sync_coordinator = std::move(sync);
    }
    SyncedScope(const SyncedScope&) = delete;
    SyncedScope& operator=(const SyncedScope&) = delete;
    int NewPeer(uint8_t octet) {
        NetProtocol::CAddress addr;
        addr.SetIPv4(0x0A020300u | octet);
        addr.port = 19444;
        auto p = g_node_context.peer_manager->AddPeer(addr);
        BOOST_REQUIRE(p != nullptr);
        BOOST_REQUIRE(NethAddNode(*g_node_context.connman, p->id) != nullptr);
        return p->id;
    }
};

CBlockHeader UnknownParentHeader(uint32_t n, uint32_t nBits) {
    CBlockHeader x;
    x.nVersion = 1;
    std::memset(x.hashPrevBlock.data, 0, 32);
    x.hashPrevBlock.data[0] = static_cast<uint8_t>(n);
    x.hashPrevBlock.data[1] = static_cast<uint8_t>(n >> 8);
    x.hashPrevBlock.data[31] = 0x6E;   // never in any store
    x.nTime = static_cast<uint32_t>(std::time(nullptr)) - 300;
    x.nBits = nBits;
    x.nNonce = n;
    return x;
}

// An index entry at parent->nHeight + 1 (r5::AddIndex pins height 1).
CBlockIndex* AddIndexAt(const CBlock& b, const uint256& id, CBlockIndex* parent, const uint256& work) {
    auto pi = std::make_unique<CBlockIndex>(b);
    pi->phashBlock = id;
    pi->pprev = parent;
    pi->nHeight = parent->nHeight + 1;
    pi->nChainWork = work;
    pi->nStatus = CBlockIndex::BLOCK_VALID_HEADER;
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(id, std::move(pi)));
    return g_chainstate.GetBlockIndex(id);
}

// Fork at `point` carrying ONE prevalidated, indexed block at point + 1; triggers the switch.
ForkTransition SwitchTo(ForkHarness& h, int point, const CBlock& blk, const uint256& id, CBlockIndex* parent,
                        const uint256& work, uint8_t forkTag) {
    ForkManager& fm = ForkManager::GetInstance();
    AddIndexAt(blk, id, parent, work);
    // A later reorg disconnects this block, and DisconnectTip's pre-validation reads its body from the DB.
    BOOST_REQUIRE_MESSAGE(h.db.WriteBlock(id, blk), "setup: the block body must be stored for a later disconnect");
    auto C = fm.CreateForkCandidate(h.ctx, Hx(forkTag), point, point, point + 1, {}).fork;
    BOOST_REQUIRE_MESSAGE(C != nullptr, "setup: a fork at point " << point);
    BOOST_REQUIRE_MESSAGE(r5::Stage(h, C, blk, id, point + 1), "setup: the staged block must pre-validate");
    r5::AcceptingConnectOverride();
    return fm.TriggerChainSwitch(h.ctx, h.db, C);
}

// Comment-stripped function-body-ish slice: from the first `anchor` to the first `endAnchor` after it.
std::string Slice(const std::string& t, const std::string& anchor, const std::string& endAnchor) {
    const size_t a = t.find(anchor);
    if (a == std::string::npos) return std::string();
    const size_t e = t.find(endAnchor, a + anchor.size());
    return t.substr(a, (e == std::string::npos ? t.size() : e) - a);
}

// The balanced-paren argument text of every `needle(` in `t`.
std::vector<std::string> CallArgs(const std::string& t, const std::string& needle) {
    std::vector<std::string> out;
    for (size_t pos = t.find(needle + "("); pos != std::string::npos; pos = t.find(needle + "(", pos + 1)) {
        int depth = 1;
        size_t i = pos + needle.size() + 1;
        const size_t start = i;
        for (; i < t.size() && depth > 0; ++i) {
            if (t[i] == '(') ++depth;
            else if (t[i] == ')') --depth;
        }
        out.push_back(t.substr(start, i - start));
    }
    return out;
}

}  // namespace r6

// C-1. Ownership census. Zero fork bookkeeping outside ForkManager (comments stripped):
// no raw flag/metrics writes, no ClearInFlightState, none of the deleted members, no CheckTimeout,
// no AddBlockToFork; exactly one CancelIfTimedOut and one CreateForkCandidate in ibd_coordinator.cpp
// and exactly two FlagChainRebuild (the belt + the BUG#273 depth cancel).
// Mutant M-R5a: restore one raw `g_node_context.fork_detected.store(false)` at the P2P cancel site.
BOOST_AUTO_TEST_CASE(R5_census_no_fork_bookkeeping_outside_fork_manager) {
    const auto srcs = r5::OwnershipSources();
    const char* const banned[] = {"fork_detected.store(", "SetForkDetected(", "ClearForkDetected(", "ClearInFlightState(",
                                  "m_fork_detected", "m_fork_point", "m_last_cancelled_fork_point",
                                  "m_last_failed_fork_point", "m_fork_cancel_time", "CheckTimeout(", "AddBlockToFork("};
    for (const auto& s : srcs) {
        BOOST_REQUIRE_MESSAGE(!s.text.empty(), "R5 census: could not read " << s.rel);
        for (const char* b : banned) {
            BOOST_CHECK_MESSAGE(s.text.find(b) == std::string::npos, "R5 census: `" << b << "` found in " << s.rel);
        }
    }
    for (const auto& s : srcs) {
        if (std::string(s.rel) != "src/node/ibd_coordinator.cpp") continue;
        BOOST_CHECK_EQUAL(r4::FindCalls(s.text, "CancelIfTimedOut").size(), 1u);
        BOOST_CHECK_EQUAL(r4::FindCalls(s.text, "CreateForkCandidate").size(), 1u);
        size_t n = 0;
        for (size_t p = s.text.find("FlagChainRebuild("); p != std::string::npos; p = s.text.find("FlagChainRebuild(", p + 1)) ++n;
        BOOST_CHECK_EQUAL(n, 2u);
    }
}

// C-2. Cancel commits the ledger, the flag and the in-flight clear in ONE stage hold. The cancel is
// parked INSIDE its publication (the test holds the leaf publish mutex); a probe that needs the stage
// lock must stay blocked behind it, i.e. the publication happens before the hold ends.
// Mutant M-R5b: SetStagedActive(false) moved outside the hold -> the probe completes while the
// cancel is still parked -> RED.
BOOST_AUTO_TEST_CASE(R5_cancel_commits_flags_and_in_flight_state_in_one_hold) {
    ForkHarness h("r5c2", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto fork = h.StartFork(3, {});
    const int PA = h.AddPeer(1);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 2, Hx(0xC2)));
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 1, Hx(0xC1)));
    ForkManagerTestAccess::ForcePause(fm);
    BOOST_REQUIRE(r5::Flag());
    ForkTransition r;
    std::atomic<bool> started{false}, cancelDone{false}, probeDone{false};
    std::thread canceller, probe;
    {
        std::unique_lock<std::mutex> pub(ForkManagerTestAccess::PublishMutex(fm));   // park the cancel inside its publication
        canceller = std::thread([&] {
            started.store(true);
            r = fm.CancelFork(h.ctx, fork, CancelReason::PrevalidationFailure, "r5c2");
            cancelDone.store(true);
        });
        BOOST_REQUIRE(r3::SpinUntil([&] { return started.load(); }));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        probe = std::thread([&] { (void)fm.HasActiveFork(); probeDone.store(true); });   // needs the stage lock
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        BOOST_CHECK_MESSAGE(!cancelDone.load() && !probeDone.load() && r5::Flag(),
                            "R5c2: the stage lock must be held until the flag is published (cancelDone="
                                << cancelDone.load() << " probeDone=" << probeDone.load() << ")");
    }
    canceller.join();
    probe.join();
    BOOST_CHECK_MESSAGE(r.Cancelled() && r.forkPoint == 0, "R5c2: the transition carries the cancelled fork's own point");
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R5c2: the flag is cleared by the cancel");
    BOOST_CHECK_MESSAGE(h.tracker().GetTrackedHeights().empty(), "R5c2: the in-flight state is cleared by the cancel; tracked="
                                                                     << Fmt(h.tracker().GetTrackedHeights()));
}

// C-3 (F4). The cooldown is keyed on the CANCELLED fork's own point and the policy is the ledger's:
// ExcessiveMismatches always; Timeout only when nothing was received.
// Mutant M-R5c: cooldown taken from a caller-supplied height (build break counts).
// Mutant M-R5c2: the Timeout cooldown is unconditional -> the received-1 arm goes RED.
BOOST_AUTO_TEST_CASE(R5_cooldown_is_keyed_on_the_cancelled_forks_point) {
    ForkHarness h("r5c3", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 5, 5, 8, {}).fork;
    BOOST_REQUIRE(A != nullptr);
    const ForkTransition c = fm.CancelFork(h.ctx, A, CancelReason::ExcessiveMismatches, "r5c3");
    BOOST_CHECK_MESSAGE(c.Cancelled() && c.cooldownStarted && c.forkPoint == 5, "R5c3: mismatches start a cooldown at the fork's point");
    BOOST_CHECK_MESSAGE(fm.CreateForkCandidate(h.ctx, Hx(0xF0), 5, 5, 8, {}).outcome == ForkOutcome::Refused,
                        "R5c3: point 5 is in cooldown");
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 7, 7, 9, {}).fork;
    BOOST_CHECK_MESSAGE(B != nullptr, "R5c3: point 7 is not suppressed by the cooldown at 5");
    // Timeout, nothing received -> cooldown at ITS point.
    BOOST_REQUIRE(fm.CancelFork(h.ctx, B, CancelReason::Operator, "r5c3: next").Cancelled());
    auto T0 = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 3, 3, 6, {}).fork;
    BOOST_REQUIRE(T0 != nullptr);
    T0->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(T0->GetTimeoutSeconds() + 1));
    const ForkTransition t0 = fm.CancelIfTimedOut(h.ctx);
    BOOST_CHECK_MESSAGE(t0.Cancelled() && t0.cooldownStarted && t0.forkPoint == 3, "R5c3: a silent timeout starts a cooldown at point 3");
    BOOST_CHECK_MESSAGE(fm.CreateForkCandidate(h.ctx, Hx(0xF0), 3, 3, 6, {}).outcome == ForkOutcome::Refused, "R5c3: point 3 is in cooldown");
    // Timeout with one block received -> NO cooldown.
    auto T1 = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 4, 4, 7, {}).fork;
    BOOST_REQUIRE(T1 != nullptr);
    CBlock junk = h.MakeAt1(0xE1, 7);
    BOOST_REQUIRE(T1->AddBlock(junk, HugeHash(0xE1), 5));
    T1->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(T1->GetTimeoutSeconds() + 1));
    const ForkTransition t1 = fm.CancelIfTimedOut(h.ctx);
    BOOST_CHECK_MESSAGE(t1.Cancelled() && !t1.cooldownStarted && t1.receivedCount == 1,
                        "R5c3: a timeout with a received block starts no cooldown (received=" << t1.receivedCount << ")");
    BOOST_CHECK_MESSAGE(fm.CreateForkCandidate(h.ctx, Hx(0xF0), 4, 4, 7, {}).fork != nullptr, "R5c3: point 4 is free");
}

// C-4 (BUG #278 inside the transition). A failed switch records its fork's point; Create refuses it
// until the chain passes it.
// Mutant M-R5d: the failed-point check dropped from Create -> RED.
BOOST_AUTO_TEST_CASE(R5_create_refuses_a_failed_fork_point_until_the_chain_passes_it) {
    ForkHarness h("r5c4", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const ForkTransition f = r5::DriveFailedSwitch(h, 1, 0x61);
    BOOST_REQUIRE_MESSAGE(f.outcome == ForkOutcome::Failed, "setup: the switch must Fail");
    BOOST_CHECK_MESSAGE(!fm.HasActiveFork() && !r5::Flag(), "R5c4: a Failed switch clears the fork and the flag");
    BOOST_CHECK_MESSAGE(fm.ForkPointSuppressed(1), "R5c4: the failed point is suppressed");
    BOOST_CHECK_MESSAGE(fm.CreateForkCandidate(h.ctx, Hx(0xF0), 1, 1, 3, {}).outcome == ForkOutcome::Refused,
                        "R5c4: Create refuses the failed fork point");
    {
        // Fold R6 (F5): progress is hash-verified against the REAL tip, so put a tip above the point.
        CBlock c2 = h.MakeAt1(0x63, 12);
        const uint256 id2 = SmallHash(0x63);
        auto t2 = std::make_unique<CBlockIndex>(c2);
        t2->phashBlock = id2;
        t2->pprev = g_chainstate.GetBlockIndex(SmallHash(0x61));
        BOOST_REQUIRE(t2->pprev != nullptr);
        t2->nHeight = 2;
        t2->nChainWork = r4::LowFfWork();
        t2->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw2 = t2.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(id2, std::move(t2)));
        g_chainstate.SetTipForTest(raw2);
    }
    fm.OnChainAdvanced(h.ctx, 2);
    BOOST_CHECK_MESSAGE(fm.CreateForkCandidate(h.ctx, Hx(0xF0), 1, 1, 3, {}).outcome == ForkOutcome::Created,
                        "R5c4: once the chain passes the point the record is gone");
}

// C-5 (F2). The switch tip is the highest INDEXED + PREVALIDATED block.
// Mutant M-R5e: tip = highest prevalidated regardless of index -> tipHeight 2 / NotReady at the wrong height -> RED.
BOOST_AUTO_TEST_CASE(R5_switch_picks_the_highest_indexed_prevalidated_tip) {
    ForkHarness h("r5c5", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CBlock b1 = h.MakeAt1(0x21, 91), b2 = h.MakeAt1(0x23, 92);
    const uint256 id1 = SmallHash(0x61), id2 = SmallHash(0x62);
    r5::AddIndex(b1, id1, h.pGenesis, r4::LowFfWork());   // only h1 is indexed
    {   // h2's header extends h1 (its contextual nBits are judged against h1 once h1 is our tip)
        CBlockIndex* p1 = g_chainstate.GetBlockIndex(id1);
        BOOST_REQUIRE(p1 != nullptr);
        b2.hashPrevBlock = id1;
        b2.nTime = p1->nTime + 60;
        b2.nBits = GetNextWorkRequired(p1, static_cast<int64_t>(b2.nTime));
    }
    auto A = h.StartFork(2, {});
    BOOST_REQUIRE(r5::Stage(h, A, b1, id1, 1));
    BOOST_REQUIRE(r5::Stage(h, A, b2, id2, 2));
    r5::AcceptingConnectOverride();
    const ForkTransition s1 = fm.TriggerChainSwitch(h.ctx, h.db, A);
    BOOST_CHECK_MESSAGE(s1.outcome == ForkOutcome::Switched && s1.tipHeight == 1,
                        "R5c5: h2 is prevalidated but unindexed -> the switch tip is h1 (outcome="
                            << static_cast<int>(s1.outcome) << " tip=" << s1.tipHeight << ")");
    // Now index h2 as well: the next fork's switch reaches height 2.
    CBlockIndex* i1 = g_chainstate.GetBlockIndex(id1);
    BOOST_REQUIRE(i1 != nullptr);
    {
        auto pi = std::make_unique<CBlockIndex>(b2);
        pi->phashBlock = id2;
        pi->pprev = i1;
        pi->nHeight = 2;
        pi->nChainWork = r4::LowFfWork();
        pi->nChainWork.data[16] = 1;   // above h1's work
        pi->nStatus = CBlockIndex::BLOCK_VALID_HEADER;
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(id2, std::move(pi)));
    }
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 1, 1, 3, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    BOOST_REQUIRE(r5::Stage(h, B, b2, id2, 2));
    g_chainstate.SetTestConnectTipOverride([](CBlockIndex*, const CBlock&) { return false; });   // observe the chosen tip only
    const ForkTransition s2 = fm.TriggerChainSwitch(h.ctx, h.db, B);
    BOOST_CHECK_MESSAGE(s2.tipHeight == 2, "R5c5: with h2 indexed the switch tip is h2 (tip=" << s2.tipHeight << ")");
    // Only an unindexed prevalidated block: NotReady, fork intact, no failed record.
    fm.OperatorReset(h.ctx, "r5: next section");
    auto C = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 2, 2, 4, {}).fork;
    BOOST_REQUIRE(C != nullptr);
    CBlock b3 = h.MakeAt1(0x25, 93);
    BOOST_REQUIRE(r5::Stage(h, C, b3, SmallHash(0x63), 3));   // never indexed
    const ForkTransition s3 = fm.TriggerChainSwitch(h.ctx, h.db, C);
    BOOST_CHECK_MESSAGE(s3.outcome == ForkOutcome::NotReady && fm.GetActiveFork() == C && !fm.ForkPointSuppressed(2),
                        "R5c5: an unindexed prevalidated block alone is NotReady, not Failed");
}

// C-6 (F2 interleaving). Thread W runs the real ProcessNewBlock for a staged block and parks at the
// "fork-indexing-pending" seam (PREVALIDATED, not yet indexed). The switch trigger sees NotReady and
// leaves the fork alone; once W is released its own Phase 7 performs the switch.
// Mutant M-R5e (same as C-5) and M-R5f: NotReady -> Failed for the no-index case -> RED.
BOOST_AUTO_TEST_CASE(R5_interleaving_prevalidated_but_unindexed_tip_is_not_failed) {
    ForkHarness h("r5c6", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int PB = h.AddPeer(2);
    auto A = h.StartFork(1, {});
    CBlock good = h.MakeAt1(0x21, 177);
    const uint256 gid = SmallHash(0x57);
    h.FileIdentity(good, gid);
    std::atomic<int> parked{0}, release{0}, result{-1};
    StagePauseGuard seam([&](const char* point) {
        if (std::string(point) != "fork-indexing-pending") return;
        parked.fetch_add(1);
        r3::SpinUntil([&] { return release.load() != 0; });
    });
    std::thread w([&] { result.store(static_cast<int>(ProcessNewBlock(h.ctx, h.db, PB, good, &gid))); });
    const bool reached = r3::SpinUntil([&] { return parked.load() >= 1; });
    if (!reached) { release.store(1); w.join(); }
    BOOST_REQUIRE_MESSAGE(reached, "R5c6: the worker never reached the fork-indexing-pending seam");
    BOOST_CHECK_MESSAGE(A->GetHighestPrevalidatedHeight() == 1, "R5c6: the block is PREVALIDATED but not indexed");
    const ForkTransition tr = fm.TriggerChainSwitch(h.ctx, h.db, A);
    BOOST_CHECK_MESSAGE(tr.outcome == ForkOutcome::NotReady,
                        "R5c6: prevalidated-but-unindexed is NotReady (got " << static_cast<int>(tr.outcome) << ")");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A && !fm.ForkPointSuppressed(1), "R5c6: the fork is intact and nothing is recorded as failed");
    release.store(1);
    w.join();
    BOOST_CHECK_MESSAGE(static_cast<BlockProcessResult>(result.load()) == BlockProcessResult::ACCEPTED,
                        "R5c6: the released worker's own Phase 7 switch is ACCEPTED (got " << result.load() << ")");
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && !fm.HasActiveFork() && !r5::Flag(),
                        "R5c6: the switch happened and cleared the flag");
}

// C-7 (F2b). A rejection AFTER phase 1.5 reaches the candidate: a hash-matched definitive rejection
// cancels; a non-matching one only drops the slot; ORPHAN / other results leave the slot PREVALIDATED.
// Mutant M-R5g: the hook classifies ORPHAN as a rejection -> RED.
// Mutant M-R5g2: the hook (OnStagedBlockProcessed call in the wrapper) deleted -> RED.
BOOST_AUTO_TEST_CASE(R5_phase_2_to_6_rejection_reaches_the_candidate) {
    ForkHarness h("r5c7", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int PB = h.AddPeer(2);
    // End to end: the staged, hash-matched block passes PHASE 1.5 and then fails PHASE 2.25 for a
    // DEFINITIVE reason (its timestamp is not after the parent's median time past).
    h.params.timestampValidationHeight = 1;
    h.params.dfmpAssumeValidHeight = 0;
    const uint256 id = SmallHash(0x71);
    auto A = h.StartFork(3, {id, Hx(0xA2), Hx(0xA3)});
    CBlock bad = h.MakeAt1(0x31, 41);
    bad.nTime = h.pGenesis->nTime;
    const BlockProcessResult r = h.Deliver(bad, id, PB);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
                        "R5c7: setup -- PHASE 2.25 rejects the early timestamp (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!fm.HasActiveFork() && !r5::Flag(),
                        "R5c7: a hash-matched DEFINITIVE rejection by a later phase cancels the fork");
    // Direct hook: ORPHAN leaves a PREVALIDATED slot and the fork alone.
    fm.OperatorReset(h.ctx, "r5: next section");
    CBlock good = h.MakeAt1(0x21, 42);
    const uint256 gid = SmallHash(0x72);
    auto B = h.StartFork(3, {gid, Hx(0xA2), Hx(0xA3)});
    BOOST_REQUIRE(r5::Stage(h, B, good, gid, 1));
    fm.OnStagedBlockProcessed(h.ctx, B, 1, gid, BlockProcessResult::ORPHAN, false);
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B && B->GetBlockStatus(1) == ForkBlockStatus::PREVALIDATED,
                        "R5c7: ORPHAN leaves the slot PREVALIDATED and the fork active");
    fm.OnStagedBlockProcessed(h.ctx, B, 1, gid, BlockProcessResult::ALREADY_HAVE, false);
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B && B->GetBlockStatus(1) == ForkBlockStatus::PREVALIDATED,
                        "R5c7: ALREADY_HAVE leaves the slot alone");
    // A rejection whose hash is not the staged one is not ours to act on.
    fm.OnStagedBlockProcessed(h.ctx, B, 1, SmallHash(0x73), BlockProcessResult::VALIDATION_ERROR, true);
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B && B->GetBlockStatus(1) == ForkBlockStatus::PREVALIDATED,
                        "R5c7: a rejection for another hash does not touch the staged block");
    fm.OnStagedBlockProcessed(h.ctx, B, 1, gid, BlockProcessResult::VALIDATION_ERROR, true);   // block-intrinsic (definitive)
    BOOST_CHECK_MESSAGE(!fm.HasActiveFork(), "R5c7: the hash-matched VALIDATION_ERROR cancels");
}

// C-8 (F3). A switch whose fork was replaced inside the unlocked ActivateBestChain window is
// Superseded and leaves the replacement's flag and metrics alone.
// Mutant M-R5h: Superseded replaced by Switched when m_activeFork != expected -> RED.
// Mutant M-R5h2: Superseded publishes SetStagedActive(false) -> the flag drops -> RED.
BOOST_AUTO_TEST_CASE(R5_superseded_switch_does_not_touch_the_replacements_flags) {
    ForkHarness h("r5c8", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CBlock good = h.MakeAt1(0x21, 91);
    const uint256 gid = SmallHash(0x61);
    r5::AddIndex(good, gid, h.pGenesis, r4::LowFfWork());
    auto A = h.StartFork(1, {});
    BOOST_REQUIRE(r5::Stage(h, A, good, gid, 1));
    std::shared_ptr<ForkCandidate> B;
    g_chainstate.SetTestConnectTipOverride([&](CBlockIndex* p, const CBlock&) {
        // Inside ActivateBestChain (cs_main held by THIS thread, the stage lock not held by the switch). Fold R6
        // (item 12): the supersession runs on a SECOND thread that holds only the stage lock; the hook starts it
        // and joins it. A direct transition here would be the cs_main -> stage edge that closed the CI TSan cycle.
        r6::RunSupersedeOnOtherThread(h, A, &B);
        p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        if (p->pprev) p->pprev->pnext = p;
        return true;
    });
    const ForkTransition r = fm.TriggerChainSwitch(h.ctx, h.db, A);
    BOOST_REQUIRE_MESSAGE(B != nullptr, "setup: the replacement was created inside the window");
    BOOST_CHECK_MESSAGE(r.outcome == ForkOutcome::Superseded && r.activated, "R5c8: Superseded with activated=true (outcome="
                                                                                << static_cast<int>(r.outcome) << ")");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B, "R5c8: the replacement is still the active fork");
    BOOST_CHECK_MESSAGE(r5::Flag(), "R5c8: the replacement's mining pause is untouched");
    BOOST_CHECK_MESSAGE(g_metrics.fork_point_height.load() == 1, "R5c8: the metrics still describe the replacement (point="
                                                                     << g_metrics.fork_point_height.load() << ")");
}

// C-9 (F3, P2P path). Real ProcessNewBlock reaches Phase 7; while ActivateBestChain is parked the fork
// is cancelled and replaced. The worker returns ACCEPTED and the replacement keeps mining paused.
// Mutant M-R5h (same as C-8).
BOOST_AUTO_TEST_CASE(R5_interleaving_fork_replaced_during_activation_keeps_mining_paused) {
    ForkHarness h("r5c9", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int PB = h.AddPeer(2);
    auto A = h.StartFork(1, {});
    CBlock good = h.MakeAt1(0x21, 78);
    const uint256 gid = SmallHash(0x52);
    h.FileIdentity(good, gid);
    std::atomic<int> inConnect{0}, release{0}, result{-1};
    g_chainstate.SetTestConnectTipOverride([&](CBlockIndex* p, const CBlock&) {
        inConnect.fetch_add(1);
        r3::SpinUntil([&] { return release.load() != 0; });
        p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        if (p->pprev) p->pprev->pnext = p;
        return true;
    });
    std::thread t([&] { result.store(static_cast<int>(ProcessNewBlock(h.ctx, h.db, PB, good, &gid))); });
    const bool reached = r3::SpinUntil([&] { return inConnect.load() >= 1; });
    if (!reached) { release.store(1); t.join(); }
    BOOST_REQUIRE_MESSAGE(reached, "R5c9: setup -- the pre-validated block must trigger the chain switch");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::PrevalidationFailure, "r5c9: cancel during activation").Cancelled());
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF2), 0, 1, 4, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    ForkManagerTestAccess::ForcePause(fm);
    release.store(1);
    t.join();
    BOOST_CHECK_MESSAGE(static_cast<BlockProcessResult>(result.load()) == BlockProcessResult::ACCEPTED,
                        "R5c9: the worker returns ACCEPTED (got " << result.load() << ")");
    BOOST_CHECK_MESSAGE(r5::Flag() && fm.GetActiveFork() == B,
                        "R5c9: the replacement is active and mining stays paused");
}

// C-10 (F1 belt gate). The BUG#273 depth belt flags a rebuild ONLY for a fork it cancelled, and its
// cycle counter is keyed to the fork id. The tick is not drivable here (it is the middle of
// CIbdCoordinator::FetchBlocks), so this arm pins (a) the behavioural half -- a stale cancel is not
// "Cancelled()", the value the belt gates on -- and (b) the source shape of the gate and the key.
// Mutant M-R5i: FlagChainRebuild hoisted above the cancel -> the source pin goes RED.
// Mutant M-R5i2: the cycle counter not keyed to the fork id -> the source pin goes RED.
BOOST_AUTO_TEST_CASE(R5_depth_belt_flags_rebuild_only_for_a_fork_it_cancelled) {
    ForkHarness h("r5c10", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r5c10").Cancelled());
    auto B = h.StartFork(3, {});
    BOOST_CHECK_MESSAGE(!fm.CancelFork(h.ctx, A, CancelReason::DepthCap, "r5c10: stale").Cancelled() && fm.GetActiveFork() == B,
                        "R5c10: a stale depth cancel is not Cancelled() (so no rebuild flag) and leaves B alone");
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    const size_t cancel = t.find("const ForkTransition depthCancel = forkMgr.CancelFork(");
    const size_t gate = t.find("if (depthCancel.Cancelled())");
    const size_t flag = t.find("FlagChainRebuild(", gate == std::string::npos ? 0 : gate);
    BOOST_REQUIRE_MESSAGE(cancel != std::string::npos && gate != std::string::npos && flag != std::string::npos,
                          "R5c10: census anchors not found");
    BOOST_CHECK_MESSAGE(cancel < gate && gate < flag && flag - gate < 400,
                        "R5c10: FlagChainRebuild sits inside the `depthCancel.Cancelled()` gate");
    BOOST_CHECK_MESSAGE(t.find("m_fork_all_in_db_fork_id != bugSnap->forkId") != std::string::npos &&
                            t.find("m_fork_all_in_db_cycles = 0", t.find("m_fork_all_in_db_fork_id != bugSnap->forkId")) <
                                t.find("m_fork_all_in_db_cycles++"),
                        "R5c10: the BUG#273 cycle counter resets when the fork id changes");
}

// C-11. The tick cancels a candidate the chain has advanced onto (Resolved): no cooldown, flag false.
// The tick itself is not drivable (see C-10); this arm pins the transition's behaviour and the
// source shape of the tick call.
// Mutant M-R5j: the tick's Resolved CancelFork call deleted -> the source pin goes RED.
BOOST_AUTO_TEST_CASE(R5_chain_advanced_onto_the_header_chain_cancels_the_candidate) {
    ForkHarness h("r5c11", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 2, 2, 5, {}).fork;
    BOOST_REQUIRE(A != nullptr);
    ForkManagerTestAccess::ForcePause(fm);
    BOOST_REQUIRE(r5::Flag());
    const ForkTransition r = fm.CancelFork(h.ctx, A, CancelReason::Resolved, "r5c11");
    BOOST_CHECK_MESSAGE(r.Cancelled() && !r.cooldownStarted && !r5::Flag(), "R5c11: Resolved cancels, starts no cooldown, clears the flag");
    BOOST_CHECK_MESSAGE(fm.CreateForkCandidate(h.ctx, Hx(0xF0), 2, 2, 5, {}).outcome == ForkOutcome::Created,
                        "R5c11: the point is immediately reusable");
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    BOOST_CHECK_MESSAGE(t.find("activeSnap->fork, CancelReason::Resolved") != std::string::npos,
                        "R5c11: the tick cancels the snapshot's fork with CancelReason::Resolved");
}

// C-12 (W-AH / W-AJ). A producer's clear cannot wipe the other producer's bit.
// Mutant M-R5k: SetHeaderForkPending writes the flag directly -> RED.
BOOST_AUTO_TEST_CASE(R5_header_signal_clear_does_not_unpause_a_staged_fork) {
    ForkHarness h("r5c12", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    ForkManagerTestAccess::ForcePause(fm);
    BOOST_REQUIRE(r5::Flag());
    fm.SetHeaderForkPending(true);
    fm.SetHeaderForkPending(false);
    BOOST_CHECK_MESSAGE(r5::Flag(), "R5c12: clearing the header bit leaves a staged candidate's pause in force");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r5c12").Cancelled());
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R5c12: the cancel clears the pause (no header bit pending)");
    fm.SetHeaderForkPending(true);
    // Fold R6 (Q11 policy a): the header signal feeds the metrics gauge only, never the mining pause.
    BOOST_CHECK_MESSAGE(!r5::Flag() && r5::Gauge(), "R5c12: the header bit raises the gauge on its own, not the pause");
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    BOOST_REQUIRE(fm.CancelFork(h.ctx, B, CancelReason::Operator, "r5c12: b").Cancelled());
    BOOST_CHECK_MESSAGE(r5::Gauge(), "R5c12: a cancel does not wipe the header bit");
    fm.SetHeaderForkPending(false);
    BOOST_CHECK_MESSAGE(!r5::Gauge() && !r5::Flag(), "R5c12: and clearing it ends the gauge");
}

// C-13. Operator reset: cancels the candidate, drops both records and the header bit.
// Mutant M-R5l: OperatorReset leaves the failed record -> RED.
BOOST_AUTO_TEST_CASE(R5_operator_reset_cancels_and_clears_records) {
    ForkHarness h("r5c13", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const ForkTransition f = r5::DriveFailedSwitch(h, 1, 0x62);   // failed record at 1
    BOOST_REQUIRE(f.outcome == ForkOutcome::Failed);
    auto C = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 6, 6, 9, {}).fork;   // a cooldown at 6 after this cancel
    BOOST_REQUIRE(C != nullptr);
    BOOST_REQUIRE(fm.CancelFork(h.ctx, C, CancelReason::ExcessiveMismatches, "r5c13").cooldownStarted);
    auto D = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 8, 8, 11, {}).fork;   // an active candidate
    BOOST_REQUIRE(D != nullptr);
    fm.SetHeaderForkPending(true);
    BOOST_REQUIRE(fm.ForkPointSuppressed(1) && fm.ForkPointSuppressed(6));
    fm.OperatorReset(h.ctx, "r5c13");
    BOOST_CHECK_MESSAGE(!fm.HasActiveFork() && !fm.ForkPointSuppressed(1) && !fm.ForkPointSuppressed(6) && !r5::Flag(),
                        "R5c13: OperatorReset leaves no candidate, no failed record, no cooldown, no header bit");
}

// C-14 (F5). A precomputed own-work verdict is used only for the staged block's own hash and only for
// Steps 2 / 2a. A supplied verdict that CONTRADICTS the truth proves which branch ran.
// Mutant M-R5m: the binding ignores the hash -> the {otherHash,false} arm goes RED.
// Mutant M-R5m2: the supplied verdict also skips Step 2b (contextual nBits) -> the wrong-nBits arm goes RED.
BOOST_AUTO_TEST_CASE(R5_bound_own_work_verdict_is_used_only_for_the_staged_hash) {
    ForkHarness h("r5c14", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    const uint256 gid = SmallHash(0x64), other = SmallHash(0x65);
    auto verdictFor = [&](CBlock& b, const uint256& id, std::optional<std::pair<uint256, bool>> own) {
        BOOST_REQUIRE(A->AddBlock(b, id, 1));
        uint256 sh;
        std::string why;
        const StagedVerdict v = fm.PreValidateStagedBlock(A, 1, h.db, sh, why, own);
        BOOST_REQUIRE(A->RemoveBlockIfHash(1, id));
        return v;
    };
    CBlock honest = h.MakeAt1(0x21, 51);
    BOOST_CHECK_MESSAGE(verdictFor(honest, gid, std::nullopt) == StagedVerdict::Passed, "R5c14: control -- honest passes unbound");
    BOOST_CHECK_MESSAGE(verdictFor(honest, gid, std::make_pair(gid, true)) == StagedVerdict::Passed, "R5c14: bound true passes");
    BOOST_CHECK_MESSAGE(verdictFor(honest, gid, std::make_pair(gid, false)) == StagedVerdict::Rejected,
                        "R5c14: a bound false is the verdict (the kernel does not recompute it)");
    BOOST_CHECK_MESSAGE(verdictFor(honest, gid, std::make_pair(other, false)) == StagedVerdict::Passed,
                        "R5c14: a verdict bound to ANOTHER hash is ignored and recomputed");
    // Zero-work block + a (wrong) bound true: the bound verdict is what Step 2 reads.
    CBlock junk = h.MakeAt1(0x31, 52);
    const uint256 jid = HugeHash(0x66);
    BOOST_CHECK_MESSAGE(verdictFor(junk, jid, std::nullopt) == StagedVerdict::Rejected, "R5c14: control -- zero-work is rejected unbound");
    BOOST_CHECK_MESSAGE(verdictFor(junk, jid, std::make_pair(jid, true)) == StagedVerdict::Passed,
                        "R5c14: a bound true replaces Step 2 for the staged hash");
    // Step 2b is never covered by the verdict: a wrong contextual nBits still rejects.
    CBlock wrong = h.MakeAt1(0x41, 53);
    wrong.nBits = WrongValidNBits(GetNextWorkRequired(h.pGenesis, static_cast<int64_t>(wrong.nTime)));
    BOOST_CHECK_MESSAGE(verdictFor(wrong, gid, std::make_pair(gid, true)) == StagedVerdict::Rejected,
                        "R5c14: a bound true does not skip the contextual nBits check (Step 2b)");
}

// C-15 (F5, re-feed path). The CON-20 re-feed computes the own-work verdict BEFORE it takes the stage
// lock. The re-feed is the middle of FetchBlocks (not drivable), so this is a source-order pin.
// Mutant M-R5n: the verdict computed inside the guard -> RED.
BOOST_AUTO_TEST_CASE(R5_refeed_computes_the_verdict_before_the_hold) {
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    const size_t verdict = t.find("ForkManager::OwnWorkVerdict(refeedBlock");
    const size_t guard = t.find("StageGuard stageLock(forkMgr2.StageMutex());");
    BOOST_REQUIRE_MESSAGE(verdict != std::string::npos && guard != std::string::npos, "R5c15: census anchors not found");
    BOOST_CHECK_MESSAGE(verdict < guard, "R5c15: the re-feed verdict is computed BEFORE the stage guard");
    // No stage guard of ANY name may sit between the start of the re-feed region and the verdict.
    const size_t region = t.find("ForkManager& forkMgr2 = ForkManager::GetInstance();");
    BOOST_REQUIRE_MESSAGE(region != std::string::npos && region < verdict, "R5c15: region anchor not found");
    BOOST_CHECK_MESSAGE(t.substr(region, verdict - region).find("StageGuard") == std::string::npos &&
                            t.substr(region, verdict - region).find("StageMutex") == std::string::npos,
                        "R5c15: no stage guard, under any name, is taken before the verdict is computed");
    BOOST_CHECK_MESSAGE(t.find("fork2->AddBlock(") != std::string::npos, "R5c15: the re-feed stages through the candidate's checked AddBlock");
}

// C-16. TriggerChainSwitch refuses (release build too) when the calling thread already holds the stage
// lock: ConnectTip must never run under it.
// Mutant M-R5o: the refusal removed -> ConnectTip runs under the hold (heldDuring > 0) -> RED.
BOOST_AUTO_TEST_CASE(R5_switch_under_the_stage_lock_is_refused) {
    ForkHarness h("r5c16", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CBlock good = h.MakeAt1(0x21, 91);
    const uint256 gid = SmallHash(0x61);
    r5::AddIndex(good, gid, h.pGenesis, r4::LowFfWork());
    auto A = h.StartFork(1, {});
    BOOST_REQUIRE(r5::Stage(h, A, good, gid, 1));
    std::atomic<int> connects{0}, heldDuring{0};
    g_chainstate.SetTestConnectTipOverride([&](CBlockIndex* p, const CBlock&) {
        connects.fetch_add(1);
        if (fm.StageMutex().HeldByThisThread()) heldDuring.fetch_add(1);
        p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        if (p->pprev) p->pprev->pnext = p;
        return true;
    });
    ForkTransition r;
    {
        StageGuard held(fm.StageMutex());
        r = fm.TriggerChainSwitch(h.ctx, h.db, A);
    }
    BOOST_CHECK_MESSAGE(r.outcome == ForkOutcome::Refused && connects.load() == 0 && heldDuring.load() == 0,
                        "R5c16: a switch under the stage lock is Refused and never connects (outcome="
                            << static_cast<int>(r.outcome) << " connects=" << connects.load() << " heldDuring=" << heldDuring.load() << ")");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R5c16: the fork is intact after the refusal");
    const ForkTransition ok = fm.TriggerChainSwitch(h.ctx, h.db, A);
    BOOST_CHECK_MESSAGE(ok.outcome == ForkOutcome::Switched && heldDuring.load() == 0, "R5c16: control -- unheld, the same fork switches");
}

// C-17. The kernel reads the PASSED candidate, never the active one. Candidate X (fork point 1) and a
// different active fork Y (point 0) disagree on whether the contextual nBits gate applies to a height-2
// block whose parent is our tip.
// Mutant M-R5p: the kernel reads m_activeFork again -> X's verdict follows Y's -> RED.
BOOST_AUTO_TEST_CASE(R5_prevalidate_kernel_reads_the_passed_candidate) {
    ForkHarness h("r5c17", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    // Our tip becomes a height-1 block.
    CBlock b1 = h.MakeAt1(0x21, 61);
    const uint256 id1 = SmallHash(0x67);
    r5::AddIndex(b1, id1, h.pGenesis, r4::LowFfWork());
    auto F = h.StartFork(1, {});
    BOOST_REQUIRE(r5::Stage(h, F, b1, id1, 1));
    r5::AcceptingConnectOverride();
    BOOST_REQUIRE(fm.TriggerChainSwitch(h.ctx, h.db, F).outcome == ForkOutcome::Switched);
    BOOST_REQUIRE(g_chainstate.GetHeight() == 1);
    CBlockIndex* tip = g_chainstate.GetTip();
    // A height-2 block (parent = our tip) with a wrong contextual nBits.
    CBlock b2;
    b2.nVersion = 1;
    b2.hashPrevBlock = tip->GetBlockHash();
    b2.nTime = tip->nTime + 60;
    b2.nBits = WrongValidNBits(GetNextWorkRequired(tip, static_cast<int64_t>(b2.nTime)));
    b2.vtx = b1.vtx;
    b2.hashMerkleRoot = b1.hashMerkleRoot;   // fold R7e: the body must commit to the header (same txs)
    const uint256 id2 = SmallHash(0x68);
    auto Y = h.StartFork(3, {});                                   // active: fork point 0 (gate skipped at height 2)
    ForkCandidate X(fm.StageMutex(), Hx(0xF5), 1, 3);              // passed: fork point 1 (gate applies at height 2)
    ForkBlock fbX(b2, id2, 2), fbY(b2, id2, 2);
    const bool okX = fm.PreValidateBlock(fbX, h.db, X);
    const bool okY = fm.PreValidateBlock(fbY, h.db, *Y);
    BOOST_CHECK_MESSAGE(!okX, "R5c17: candidate X's fork point puts height 2 under the contextual nBits gate -> rejected");
    BOOST_CHECK_MESSAGE(okY, "R5c17: control -- the active fork's own point (0) skips the gate for the same block");
}

// C-18. Skipped is not Passed: a slot that is not PENDING yields Skipped, and the callers branch on
// Rejected / RejectedTransient / Passed explicitly (never "!= Passed").
// Mutant M-R5q: Skipped -> Passed (and a caller that cancels on `!= Passed`) -> RED.
BOOST_AUTO_TEST_CASE(R5_skipped_is_not_passed) {
    ForkHarness h("r5c18", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    uint256 sh;
    std::string why;
    BOOST_CHECK_MESSAGE(fm.PreValidateStagedBlock(A, 1, h.db, sh, why) == StagedVerdict::Skipped, "R5c18: an empty slot is Skipped");
    CBlock good = h.MakeAt1(0x21, 71);
    const uint256 gid = SmallHash(0x69);
    BOOST_REQUIRE(r5::Stage(h, A, good, gid, 1));
    BOOST_CHECK_MESSAGE(fm.PreValidateStagedBlock(A, 1, h.db, sh, why) == StagedVerdict::Skipped,
                        "R5c18: an already-PREVALIDATED slot is Skipped, not Passed");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R5c18: Skipped cancels nothing");
    BOOST_CHECK_MESSAGE(fm.PreValidateStagedBlock(nullptr, 1, h.db, sh, why) == StagedVerdict::Skipped, "R5c18: a null fork is Skipped");
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    BOOST_CHECK_MESSAGE(t.find("ClassifyStagedVerdict(sv)") != std::string::npos && t.find("RejectionClass::NoOp") != std::string::npos &&
                            t.find("!= StagedVerdict::Passed") == std::string::npos,
                        "R5c18: the IBD caller classifies the verdict (Passed / Skipped are NoOp, never a failure)");
    // The PHASE 1.5 hook: a staged block counts as prevalidated only on Passed (mutant M-R5q2 -> RED).
    const std::string bp = r4::StripComments(r4::ReadSrc("src/node/block_processing.cpp"));
    BOOST_CHECK_MESSAGE(bp.find("sv == StagedVerdict::Passed)") != std::string::npos && bp.find("StagedVerdict::Skipped") == std::string::npos,
                        "R5c18: block_processing treats only Passed as prevalidated (Skipped is not)");
}

// A-1 (COORD). The mining pause must not outlive the candidate's work advantage: created -> paused; our
// tip advances to >= the claimed work -> un-paused while STILL staged; cancel -> stays un-paused; the
// header bit still pauses on its own.
// Mutant M-A1: OnTipAdvanced a no-op -> the flag stays set -> RED.
// Mutant M-A1b: PublishLocked ignores the claimed work (bit = active) -> RED.
BOOST_AUTO_TEST_CASE(R5_A1_pause_ends_when_our_tip_reaches_the_claimed_work) {
    ForkHarness h("r5a1", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const uint256 claimed = r4::LowFfWork();
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}, claimed).fork;
    BOOST_REQUIRE(A != nullptr);
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R5A1: creation alone does not pause mining (policy a: needs a prevalidated block above the tip)");
    fm.OnTipAdvanced(r6::Work(1), 0);   // our (known, low) tip
    ForkManagerTestAccess::ForcePause(fm);   // a prevalidated block above our tip
    BOOST_CHECK_MESSAGE(r5::Flag(), "R5A1: a candidate with more claimed work than our tip and a prevalidated block above it pauses mining");
    uint256 below = claimed;
    below.data[0] = 0;   // 2^128 - 256: still below the claim
    below.data[1] = 0xFE;
    fm.OnTipAdvanced(below, 0);
    BOOST_CHECK_MESSAGE(r5::Flag(), "R5A1: a tip still below the claimed work keeps the pause");
    fm.OnTipAdvanced(claimed, 0);
    BOOST_CHECK_MESSAGE(!r5::Flag() && fm.GetActiveFork() == A,
                        "R5A1: our tip reaching the claimed work un-pauses mining while the candidate is still staged");
    fm.SetHeaderForkPending(true);
    BOOST_CHECK_MESSAGE(!r5::Flag() && r5::Gauge(), "R5A1: the header bit raises the gauge independently, never the pause");
    fm.SetHeaderForkPending(false);
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r5a1").Cancelled());
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R5A1: cancel leaves mining un-paused");
    // Fold R7 (A5): unknown claimed work fails OPEN (policy (a): unknown is not "more").
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    ForkManagerTestAccess::ForcePauseRaw(fm);
    fm.OnTipAdvanced(r6::Work(1), 0);   // lower than what we already know: dropped, tip stays `claimed`
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R5A1: a candidate without a claimed work (unknown) never pauses, whatever the tip");
}

// A-1 (COORD), connect path. An honest block extending our tip re-evaluates the staged-candidate pause
// from the connect path: SetHeaderForkPending(false) and OnTipAdvanced(tip work) sit together in the
// ACCEPTED branch of ProcessNewBlockImpl. Driving a full tip-extending accept needs a mined block, so
// this is a source pin (the publish itself is behavioural in R5_A1_*).
// Mutant M-A1c: the OnTipAdvanced call removed from the connect path -> RED.
BOOST_AUTO_TEST_CASE(R5_A1_connect_path_republishes_tip_work) {
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/block_processing.cpp"));
    const size_t clear = t.find("ForkManager::GetInstance().SetHeaderForkPending(false);");
    BOOST_REQUIRE_MESSAGE(clear != std::string::npos, "R5A1c: anchor not found");
    const size_t tip = t.find("PublishTipFromChainstate(", clear);
    BOOST_CHECK_MESSAGE(tip != std::string::npos && tip - clear < 300,
                        "R5A1c: the connect path publishes the tip (under cs_main) right after clearing the header bit");
    // Fold R6 part B: the other connect path, TriggerChainSwitch, republishes the tip after ActivateBestChain
    // (it is the only place a SUPERSEDED fork's replacement learns the new tip). Mutant M-A1c2 -> RED.
    const std::string fm = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    const std::string tcs = r6::Slice(fm, "ForkTransition ForkManager::TriggerChainSwitch(", "\nForkTransition ForkManager::");
    const size_t act = tcs.find("ActivateBestChain(");
    BOOST_CHECK_MESSAGE(act != std::string::npos && tcs.find("PublishTipFromChainstate(", act) != std::string::npos,
                        "R5A1c: TriggerChainSwitch publishes the tip after ActivateBestChain");
}

// A-2 (COORD), part 1. A hash-matched staged block with a future timestamp (kernel structure check) is
// a NON-cacheable rejection: the block is dropped, the fork lives.
// Mutant M-A2a: the transient classification removed (the kernel returns Rejected) -> the fork is cancelled -> RED.
BOOST_AUTO_TEST_CASE(R5_A2_future_timestamp_rejection_keeps_the_fork_and_drops_the_block) {
    ForkHarness h("r5a2a", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int PB = h.AddPeer(2);
    const uint256 id = SmallHash(0x74);
    auto A = h.StartFork(3, {id, Hx(0xA2), Hx(0xA3)});
    CBlock late = h.MakeAt1(0x21, 81);
    late.nTime = static_cast<uint32_t>(std::time(nullptr)) + 8000;   // beyond the kernel's 2 h structure bound
    // Direct: the production entry point classifies it.
    BOOST_REQUIRE(A->AddBlock(late, id, 1));
    uint256 sh;
    std::string why;
    BOOST_CHECK_MESSAGE(fm.PreValidateStagedBlock(A, 1, h.db, sh, why) == StagedVerdict::RejectedTransient,
                        "R5A2a: a future-timestamp rejection is RejectedTransient (why=" << why << ")");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A && !A->HasBlockAtHeight(1), "R5A2a: the block is dropped, the fork kept");
    // End to end through the real ProcessNewBlock.
    (void)h.Deliver(late, id, PB);
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A && !A->HasBlockAtHeight(1),
                        "R5A2a: a delivered hash-matched future-timestamp block neither cancels the fork nor squats the slot");
}

// A-2 part 2. The same through the LATER-phase rejection (PHASE 2.25 CheckBlockTimestamp): the block
// passes the kernel (within 2 h) but not the 10-minute consensus bound.
// Mutant M-A2b: PHASE 2.25 does not mark the staged ref non-cacheable -> the fork is cancelled -> RED.
BOOST_AUTO_TEST_CASE(R5_A2_phase_2_25_timestamp_rejection_keeps_the_fork) {
    ForkHarness h("r5a2b", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    h.params.timestampValidationHeight = 1;
    h.params.dfmpAssumeValidHeight = 0;
    const int PB = h.AddPeer(2);
    const uint256 id = SmallHash(0x75);
    auto A = h.StartFork(3, {id, Hx(0xA2), Hx(0xA3)});
    CBlock late = h.MakeAt1(0x21, 82);
    late.nTime = static_cast<uint32_t>(std::time(nullptr)) + 700;   // < 2 h, > 10 min
    const BlockProcessResult r = h.Deliver(late, id, PB);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, "R5A2b: setup -- PHASE 2.25 rejects (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R5A2b: a non-cacheable later-phase rejection does not cancel the fork");
    BOOST_CHECK_MESSAGE(!A->HasBlockAtHeight(1), "R5A2b: ... and the block is dropped so it can be re-fetched");
    // Direct hook: the same result with nonCacheable=false is the definitive path (control).
    CBlock good = h.MakeAt1(0x31, 83);
    const uint256 gid = SmallHash(0x76);
    fm.OperatorReset(h.ctx, "r5: next section");
    auto B = h.StartFork(3, {gid, Hx(0xA2), Hx(0xA3)});
    BOOST_REQUIRE(r5::Stage(h, B, good, gid, 1));
    fm.OnStagedBlockProcessed(h.ctx, B, 1, gid, BlockProcessResult::VALIDATION_ERROR, false);   // not block-intrinsic (transient)
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B && !B->HasBlockAtHeight(1), "R5A2b: a transient rejection drops the slot and keeps the fork");
    BOOST_REQUIRE(r5::Stage(h, B, good, gid, 1));
    fm.OnStagedBlockProcessed(h.ctx, B, 1, gid, BlockProcessResult::VALIDATION_ERROR, true);
    BOOST_CHECK_MESSAGE(!fm.HasActiveFork(), "R5A2b: control -- a definitive hash-matched rejection cancels");
}

// ===========================================================================
// Fold R6 part B -- one arm per item 1-12 (design: the NETH-4 R5 panel record, "COORD fold design R6").
// Every arm header names its mutants; they are run and restored by sha256 byte-compare
// (the NETH-4 implementation record, "Fold R6 part B").
// ===========================================================================

// R6-1 (Q11 policy a). The mining pause needs ALL of: an active candidate, a PREVALIDATED block above
// our tip height, claimed work beyond our tip work. Walks the truth table in tip-monotone order.
// Mutant M-R6a : PublishLocked ignores the prevalidated condition (pause = active AND ahead) -> RED at the
//                PENDING and headers-only steps.
// Mutant M-R6a2: prevalidatedAboveTip ignores the tip HEIGHT (true while any block is prevalidated) -> RED when
//                our tip reaches the prevalidated height.
// Mutant M-R6a3: the header signal also sets the pause bit -> RED at the headers-only step.
BOOST_AUTO_TEST_CASE(R6_policy_a_truth_table) {
    ForkHarness h("r6p1", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const uint256 claimed = r6::Work(50), low = r6::Work(10);
    fm.OnTipAdvanced(low, 0);
    // No candidate: the header signal alone is gauge-only.
    fm.SetHeaderForkPending(true);
    BOOST_CHECK_MESSAGE(!r5::Flag() && r5::Gauge(), "R6p1: a header signal with no candidate raises the gauge, never the pause");
    fm.SetHeaderForkPending(false);
    BOOST_CHECK_MESSAGE(!r5::Flag() && !r5::Gauge(), "R6p1: ... and clears");
    // Active, claim ahead, nothing prevalidated.
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}, claimed).fork;
    BOOST_REQUIRE(A != nullptr);
    BOOST_CHECK_MESSAGE(!r5::Flag() && r5::Gauge(), "R6p1: a candidate with a heavier claim and no prevalidated block raises the gauge only");
    // A staged but PENDING block at height 2 does not count.
    CBlock pending = h.MakeAt1(0x41, 71);
    BOOST_REQUIRE(A->AddBlock(pending, SmallHash(0x71), 2));
    fm.SetHeaderForkPending(true);
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p1: a PENDING staged block and a header signal still do not pause mining");
    fm.SetHeaderForkPending(false);
    // A prevalidated block at height 1 (> our tip height 0), claim ahead: PAUSE.
    CBlock good = h.MakeAt1(0x21, 72);
    const uint256 gid = SmallHash(0x72);
    BOOST_REQUIRE(r5::Stage(h, A, good, gid, 1));
    BOOST_CHECK_MESSAGE(r5::Flag(), "R6p1: a prevalidated block above our tip with a heavier claim pauses mining");
    // Our tip height reaches the prevalidated height (work still below the claim): the pause drops.
    fm.OnTipAdvanced(low, 1);
    BOOST_CHECK_MESSAGE(!r5::Flag() && fm.GetActiveFork() == A,
                        "R6p1: our tip reaching the prevalidated height ends the pause while the candidate stays staged");
    // Work-ahead false: no pause either.
    fm.OnTipAdvanced(claimed, 0);
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p1: our tip work reaching the claim ends the pause");
    // Cancel: nothing left.
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r6p1").Cancelled());
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p1: a cancelled candidate leaves mining un-paused");
    // Fold R7 (A5): an unknown tip fails OPEN (positive-evidence rule: unknown is not "more").
    fm.OperatorReset(h.ctx, "r6p1: forget the tip");
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}, claimed).fork;
    BOOST_REQUIRE(B != nullptr);
    CBlock good2 = h.MakeAt1(0x23, 73);
    const uint256 gid2 = SmallHash(0x73);
    BOOST_REQUIRE(r5::Stage(h, B, good2, gid2, 1));
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p1/R7: an unknown tip (height and work) never pauses");
    fm.OnTipAdvanced(low, 0);
    BOOST_CHECK_MESSAGE(r5::Flag(), "R6p1/R7: once the tip is known and behind the claim, the pause starts");
    fm.OnTipAdvanced(r6::Work(90), 5);
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p1: once the tip is known and ahead, the pause ends");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, B, CancelReason::Operator, "r6p1: b").Cancelled());
    // Fold R7 (A5): an unknown CLAIM never pauses either.
    fm.OperatorReset(h.ctx, "r6p1: forget the tip again");
    fm.OnTipAdvanced(low, 0);
    auto C = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}).fork;
    BOOST_REQUIRE(C != nullptr);
    ForkManagerTestAccess::ForcePauseRaw(fm);
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p1/R7: an unknown claimed work never pauses (known tip, prevalidated block above it)");
}

// R6-1b. A prevalidated block that is later DROPPED (transient rejection) takes the pause with it.
// Mutant M-R6b: ApplyStagedRejection's Transient branch skips RefreshPrevalidatedLocked -> the flag stays -> RED.
BOOST_AUTO_TEST_CASE(R6_dropping_the_prevalidated_block_ends_the_pause) {
    ForkHarness h("r6p1b", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    fm.OnTipAdvanced(r6::Work(10), 0);
    const uint256 id = SmallHash(0x74);
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {{1, id}, {2, Hx(0xA2)}, {3, Hx(0xA3)}}, r6::Work(50)).fork;
    BOOST_REQUIRE(A != nullptr);
    CBlock good = h.MakeAt1(0x21, 74);
    BOOST_REQUIRE(r5::Stage(h, A, good, id, 1));
    BOOST_REQUIRE_MESSAGE(r5::Flag(), "setup: the prevalidated block above our tip with a heavier claim pauses mining");
    fm.OnStagedBlockProcessed(h.ctx, A, 1, id, BlockProcessResult::VALIDATION_ERROR, false);   // transient: drop the slot
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A && !A->HasBlockAtHeight(1) && !r5::Flag(),
                        "R6p1b: dropping the only prevalidated block un-pauses mining; the fork is kept");
}

// R6-1c. HEADERS-ONLY heavier fork: a candidate whose claim beats our tip, with only headers (no block
// prevalidated), never pauses mining.
// Mutant M-R6a (as above).
BOOST_AUTO_TEST_CASE(R6_headers_only_heavier_fork_does_not_pause) {
    ForkHarness h("r6p1c", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    fm.OnTipAdvanced(r6::Work(10), 3);
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 8, {}, r6::Work(200)).fork;
    BOOST_REQUIRE(A != nullptr);
    fm.SetHeaderForkPending(true);
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p1c: a headers-only fork far heavier than our tip does not pause mining");
    BOOST_CHECK_MESSAGE(r5::Gauge(), "R6p1c: ... the metrics gauge reports it");
}

// R6-2 (F7). A WITHHELD parent: headers arrive, the parent never does. Mining is NOT paused; the metrics
// gauge is set; it clears only after FORK_PARENT_REQUEST_TIMEOUT_SECS (120 s); the set is capped at 64 with
// oldest-first eviction. Records parents through RecordUnknownParentRequest (the live recorder); ages the stamps through the test access.
// Mutant M-R6c : ExpirePendingParentRequests expires nothing -> the gauge never clears -> RED.
// Mutant M-R6c2: the cap check removed -> 65 entries -> RED.
// Mutant M-R6c3: eviction takes the NEWEST instead of the oldest -> RED.
// Mutant M-R6c4: expiry ignores the timeout (erases everything on any call) -> RED at the 60 s step.
BOOST_AUTO_TEST_CASE(R6_withheld_parent_never_pauses_and_the_gauge_expires) {
    ForkHarness h("r6p2", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    r6::SyncedScope sc;
    const int pid = sc.NewPeer(5);
    CHeadersManager& hm = *h.ctx.headers_manager;
    const uint32_t bits = h.params.genesisNBits;
    (void)pid;
    // The parent is recorded the way the orphan-block path records it (the one live recorder); ProcessHeaders no longer does.
    hm.RecordUnknownParentRequest(r6::UnknownParentHeader(1, bits).hashPrevBlock);
    BOOST_REQUIRE_MESSAGE(ForkParentRequestTestAccess::Count(hm) == 1,
                          "setup: the parent is pending (" << ForkParentRequestTestAccess::Count(hm) << ")");
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p2: a withheld parent does not pause mining");
    BOOST_CHECK_MESSAGE(r5::Gauge(), "R6p2: ... it raises the metrics gauge");
    ForkParentRequestTestAccess::Age(hm, 60);
    BOOST_CHECK_MESSAGE(hm.ExpirePendingParentRequests() == 0 && r5::Gauge(), "R6p2: at 60 s the request has not expired; the gauge holds");
    ForkParentRequestTestAccess::Age(hm, 61);
    BOOST_CHECK_MESSAGE(hm.ExpirePendingParentRequests() == 1, "R6p2: at 121 s the request expires");
    BOOST_CHECK_MESSAGE(!r5::Gauge() && !r5::Flag(), "R6p2: ... and the gauge clears with it (never a pause)");
    // A staged fork's pause is NOT touched by the expiry (gauge-only).
    fm.OnTipAdvanced(r6::Work(10), 0);
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}, r6::Work(50)).fork;
    BOOST_REQUIRE(A != nullptr);
    hm.RecordUnknownParentRequest(r6::UnknownParentHeader(2, bits).hashPrevBlock);
    ForkManagerTestAccess::ForcePause(fm);
    ForkParentRequestTestAccess::Age(hm, 500);
    (void)hm.ExpirePendingParentRequests();
    BOOST_CHECK_MESSAGE(r5::Flag(), "R6p2: expiring the header signal does not unpause a staged fork");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r6p2").Cancelled());
    // The cap.
    fm.OperatorReset(h.ctx, "r6p2: cap section");
    const size_t cap = CHeadersManager::MAX_PENDING_PARENT_REQUESTS;
    std::vector<uint256> parents;
    for (uint32_t n = 100; n < 100 + cap + 1; ++n) {
        const CBlockHeader x = r6::UnknownParentHeader(n, bits);
        parents.push_back(x.hashPrevBlock);
        hm.RecordUnknownParentRequest(x.hashPrevBlock);
        ForkParentRequestTestAccess::Age(hm, 1);   // strictly increasing ages: entry 0 is the oldest
    }
    BOOST_CHECK_MESSAGE(ForkParentRequestTestAccess::Count(hm) == cap,
                        "R6p2: the pending set is capped at " << cap << " (got " << ForkParentRequestTestAccess::Count(hm) << ")");
    BOOST_CHECK_MESSAGE(!ForkParentRequestTestAccess::Has(hm, parents.front()) && ForkParentRequestTestAccess::Has(hm, parents.back()),
                        "R6p2: eviction takes the OLDEST entry and keeps the newest");
}

// R6-3 (F2). The tip state has ONE writer, monotone. Creation reads and writes no tip state.
// Mutant M-R6d : SetStagedActive forgets the tip (m_tipKnown = false) -> a candidate created while our tip is ahead of
//                its claim pauses (fail closed) -> RED.
// Mutant M-R6d2: OnTipAdvanced accepts a LOWER-work snapshot -> the stale snapshot re-pauses -> RED.
BOOST_AUTO_TEST_CASE(R6_tip_state_has_one_monotone_writer) {
    ForkHarness h("r6p3", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    fm.OnTipAdvanced(r6::Work(90), 5);
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}, r6::Work(50)).fork;
    BOOST_REQUIRE(A != nullptr);
    ForkManagerTestAccess::ForcePause(fm);
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p3: creating a candidate leaves our known tip (ahead of its claim) alone");
    fm.OnTipAdvanced(r6::Work(10), 0);   // a stale snapshot taken before the advance
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p3: a lower-work snapshot is dropped; the pause bit does not roll back");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r6p3").Cancelled());
}

// R6-3b (F2 interleaving). Creation races OnTipAdvanced: after both threads finish, the tip knowledge is the
// maximum written, so a candidate with a claim equal to it is not ahead. Also the TSan-visible shape.
// Mutant M-R6d (as above) -> the race leaves the tip forgotten -> RED.
BOOST_AUTO_TEST_CASE(R6_creation_racing_tip_advance_keeps_the_newest_tip) {
    ForkHarness h("r6p3b", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int N = 200;
    std::atomic<int> go{0};
    std::thread tipper([&] {
        r3::SpinUntil([&] { return go.load() != 0; });
        for (int i = 1; i <= N; ++i) fm.OnTipAdvanced(r6::Work(static_cast<uint8_t>(i)), i);
    });
    std::thread creator([&] {
        r3::SpinUntil([&] { return go.load() != 0; });
        for (int i = 0; i < N; ++i) {
            auto f = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}, r6::Work(static_cast<uint8_t>(N))).fork;
            if (f) fm.CancelFork(h.ctx, f, CancelReason::Operator, "r6p3b");
        }
    });
    go.store(1);
    tipper.join();
    creator.join();
    // The tipper's last write was Work(N) at height N; creation never touched it. A candidate whose claim
    // equals our tip work is not ahead, so a prevalidated block above the tip does not pause.
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}, r6::Work(static_cast<uint8_t>(N))).fork;
    BOOST_REQUIRE(A != nullptr);
    ForkManagerTestAccess::ForcePause(fm);
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R6p3b: after the race our tip work is the newest written; a claim equal to it is not ahead");
}

// R6-4 (F1). OnDeepRollback is the single home of the post-disconnect clears: it clears the cooldown record
// and forgets the tip knowledge (a prevalidated block then pauses, fail closed).
// Mutant M-R6e : OnDeepRollback no longer clears the cooldown -> RED.
// Mutant M-R6e2: OnDeepRollback no longer forgets the tip -> RED.
BOOST_AUTO_TEST_CASE(R6_deep_rollback_clears_the_cooldown_and_forgets_the_tip) {
    ForkHarness h("r6p4", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::ExcessiveMismatches, "r6p4").Cancelled());
    std::string why;
    BOOST_REQUIRE_MESSAGE(fm.ForkPointSuppressed(0, &why), "setup: the cancel left a cooldown at point 0");
    fm.OnTipAdvanced(r6::WorkBig(1), 5);   // a (stale, high) tip above the claim
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 1, 3, {}, r4::LowFfWork()).fork;
    BOOST_REQUIRE(B != nullptr);
    ForkManagerTestAccess::ForcePause(fm);
    BOOST_REQUIRE_MESSAGE(!r5::Flag(), "setup: with a known, ahead tip there is no pause");
    fm.OnDeepRollback(h.ctx, 0, h.genesisHash);
    BOOST_CHECK_MESSAGE(!fm.ForkPointSuppressed(0, &why), "R6p4: the deep rollback cleared the cooldown record");
    // Fold R7 (A4): the rollback forgets the old (higher) tip knowledge AND republishes the real tip under
    // cs_main in the same hold: the chain is back at genesis, below the claim, so the pause starts.
    BOOST_CHECK_MESSAGE(r5::Flag(), "R6p4: ... forgot the stale high tip and republished the real (lower) one: a prevalidated block now pauses");
}

// R6-4b. Census (F1): the fork bookkeeping has one owner. ClearCooldown( appears in no caller file. The
// fetcher clear is reached only through OnDeepRollback (and the two rpc/server.cpp operator rollbacks, which
// are PINNED here, not removed). The remaining ibd_coordinator ClearAboveHeight( sites are the BUG #260/#278
// stall repairs and the invalid-block header resync; none is a fork-cancel post-clear.
// Mutant M-R6f : a `ClearCooldown()` call restored in ibd_coordinator.cpp -> RED.
// Mutant M-R6f2: a `block_fetcher->ClearAboveHeight(` restored in ibd_coordinator.cpp -> RED.
BOOST_AUTO_TEST_CASE(R6_census_post_clears_have_one_owner) {
    const auto srcs = r5::OwnershipSources();
    for (const auto& s : srcs) {
        BOOST_REQUIRE_MESSAGE(!s.text.empty(), "R6 census: could not read " << s.rel);
        BOOST_CHECK_MESSAGE(s.text.find("ClearCooldown(") == std::string::npos, "R6 census: ClearCooldown( found in " << s.rel);
        const std::string rel = s.rel;
        if (rel == "src/rpc/server.cpp") {
            // Reported, not deleted: the two operator rollbacks clear after THEIR OWN disconnect.
            BOOST_CHECK_EQUAL(r6::CallArgs(s.text, "block_fetcher->ClearAboveHeight").size(), 2u);
            BOOST_CHECK_EQUAL(r6::CallArgs(s.text, "headers_manager->ClearAboveHeight").size(), 2u);
            BOOST_CHECK_EQUAL(r6::CallArgs(s.text, "block_tracker->ClearAboveHeight").size(), 2u);
        } else {
            BOOST_CHECK_MESSAGE(s.text.find("block_fetcher->ClearAboveHeight(") == std::string::npos &&
                                    s.text.find("block_fetcher.ClearAboveHeight(") == std::string::npos,
                                "R6 census: a fetcher ClearAboveHeight( call outside ForkManager in " << s.rel);
        }
        if (rel == "src/node/ibd_coordinator.cpp") {
            BOOST_CHECK_EQUAL(r4::FindCalls(s.text, "OnDeepRollback").size(), 2u);
            BOOST_CHECK_EQUAL(r6::CallArgs(s.text, "headers_manager->ClearAboveHeight").size(), 2u);   // BUG #260/#278 stall repairs
            BOOST_CHECK_EQUAL(r6::CallArgs(s.text, "block_tracker->ClearAboveHeight").size(), 2u);
        } else if (rel != "src/rpc/server.cpp" && rel != "src/net/headers_manager.cpp") {
            BOOST_CHECK_MESSAGE(r6::CallArgs(s.text, "ClearAboveHeight").empty(), "R6 census: ClearAboveHeight( found in " << s.rel);
        }
    }
}

// R6-5 (F3). The chainwork go/no-go lives in TriggerChainSwitch: a fork that does not beat our tip is
// NotReady, and nothing is switched. Source pins: the recheck sits between the stage-lock release and
// ActivateBestChain; the three callers carry no gate.
// Mutant M-R6g : the go/no-go removed from TriggerChainSwitch -> RED (behaviour).
// Mutant M-R6g2: the pre-ActivateBestChain recheck removed -> RED (pin).
// Mutant M-R6g3: a caller-side `nChainWork` gate restored before block_processing.cpp's TriggerChainSwitch call -> RED (pin).
BOOST_AUTO_TEST_CASE(R6_switch_decides_readiness_and_chainwork_itself) {
    ForkHarness h("r6p5", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CBlock weak = h.MakeAt1(0x21, 75);
    const uint256 wid = SmallHash(0x75);
    r5::AddIndex(weak, wid, h.pGenesis, uint256());   // zero chainwork: cannot beat the genesis tip
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 1, {}).fork;
    BOOST_REQUIRE(A != nullptr);
    BOOST_REQUIRE(r5::Stage(h, A, weak, wid, 1));
    r5::AcceptingConnectOverride();
    const ForkTransition r = fm.TriggerChainSwitch(h.ctx, h.db, A);
    BOOST_CHECK_MESSAGE(r.outcome == ForkOutcome::NotReady, "R6p5: a fork that does not beat our tip is NotReady (outcome=" << static_cast<int>(r.outcome) << ")");
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 0 && fm.GetActiveFork() == A, "R6p5: ... the chain is unchanged and the fork is kept");

    const std::string fmSrc = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    const std::string body = r6::Slice(fmSrc, "ForkTransition ForkManager::TriggerChainSwitch(", "\nForkTransition ForkManager::");
    BOOST_REQUIRE_MESSAGE(!body.empty(), "R6p5: TriggerChainSwitch body not found");
    const size_t act = body.find("ActivateBestChain(");
    BOOST_REQUIRE_MESSAGE(act != std::string::npos, "R6p5: ActivateBestChain( not found in TriggerChainSwitch");
    size_t gates = 0;
    for (size_t p = body.find("ChainWorkGreaterThan("); p != std::string::npos && p < act; p = body.find("ChainWorkGreaterThan(", p + 1)) ++gates;
    BOOST_CHECK_MESSAGE(gates >= 2, "R6p5: the go/no-go AND the pre-activation recheck are both before ActivateBestChain (found " << gates << ")");
    // The two gates are behaviourally redundant for a static tip (same condition), so the token count alone cannot
    // tell a LIVE gate from a disabled one (`if (false && ...ChainWorkGreaterThan(`). Each must sit in a plain `if (`
    // whose condition has no constant-false guard. Mutants M-R6g / M-R6g2 (go/no-go / recheck disabled) -> RED.
    size_t liveGates = 0;
    for (size_t p = body.find("ChainWorkGreaterThan("); p != std::string::npos && p < act; p = body.find("ChainWorkGreaterThan(", p + 1)) {
        const size_t ifp = body.rfind("if (", p);
        if (ifp == std::string::npos || p - ifp > 120) continue;
        const std::string cond = body.substr(ifp, p - ifp);
        if (cond.find("false") == std::string::npos && cond.find("0 &&") == std::string::npos) ++liveGates;
    }
    BOOST_CHECK_MESSAGE(liveGates >= 2, "R6p5: both chainwork gates are live conditions, not disabled (live=" << liveGates << ")");
    const size_t lastGate = body.rfind("ChainWorkGreaterThan(", act);
    BOOST_REQUIRE(lastGate != std::string::npos);
    BOOST_CHECK_MESSAGE(body.rfind("MainLockGuard", lastGate) != std::string::npos && lastGate - body.rfind("MainLockGuard", lastGate) < 400,
                        "R6p5: the recheck runs under cs_main");
    BOOST_CHECK_MESSAGE(body.find("StageGuard", lastGate) == std::string::npos || body.find("StageGuard", lastGate) > act,
                        "R6p5: no stage lock is taken between the recheck and ActivateBestChain");

    // Callers: no chainwork gate in the window before the TriggerChainSwitch call.
    for (const char* rel : {"src/node/block_processing.cpp", "src/node/ibd_coordinator.cpp", "src/consensus/port/chain_selector_impl.cpp"}) {
        const std::string t = r4::StripComments(r4::ReadSrc(rel));
        const size_t call = t.find("TriggerChainSwitch(");
        BOOST_REQUIRE_MESSAGE(call != std::string::npos, "R6p5: no TriggerChainSwitch call in " << rel);
        const std::string window = t.substr(call > 900 ? call - 900 : 0, call > 900 ? 900 : call);
        BOOST_CHECK_MESSAGE(window.find("nChainWork") == std::string::npos && window.find("ChainWorkGreaterThan") == std::string::npos,
                            "R6p5: a caller-side chainwork gate precedes TriggerChainSwitch in " << rel);
    }
}

// R6-6 (F4). `activated` is carried through Superseded, and a Superseded switch that did NOT activate is a
// failure at the P2P caller. (a) transition level, (b) real ProcessNewBlock, (c) the adapter's `ok`.
// Mutant M-R6h : Superseded always reports activated = true -> RED (a).
// Mutant M-R6h2: ProcessNewBlock accepts Superseded without `activated` -> RED (b).
// Mutant M-R6h3: the adapter returns true for Superseded -> RED (c, pin).
BOOST_AUTO_TEST_CASE(R6_superseded_with_a_failed_activation_is_not_a_success) {
    {
        ForkHarness h("r6p6a", Shape::Testnet);
        ForkManager& fm = ForkManager::GetInstance();
        CBlock good = h.MakeAt1(0x21, 76);
        const uint256 gid = SmallHash(0x76);
        r5::AddIndex(good, gid, h.pGenesis, r4::LowFfWork());
        auto A = h.StartFork(1, {});
        BOOST_REQUIRE(r5::Stage(h, A, good, gid, 1));
        std::shared_ptr<ForkCandidate> B;
        g_chainstate.SetTestConnectTipOverride([&](CBlockIndex*, const CBlock&) {
            r6::RunSupersedeOnOtherThread(h, A, &B);
            return false;   // ActivateBestChain fails
        });
        const ForkTransition r = fm.TriggerChainSwitch(h.ctx, h.db, A);
        BOOST_REQUIRE_MESSAGE(B != nullptr, "setup: the replacement was created inside the window");
        BOOST_CHECK_MESSAGE(r.outcome == ForkOutcome::Superseded && !r.activated,
                            "R6p6a: Superseded with activated=false (outcome=" << static_cast<int>(r.outcome) << " activated=" << r.activated << ")");
    }
    {
        ForkHarness h("r6p6b", Shape::Testnet);
        ForkManager& fm = ForkManager::GetInstance();
        const int PB = h.AddPeer(2);
        auto A = h.StartFork(1, {});
        CBlock good = h.MakeAt1(0x21, 77);
        const uint256 gid = SmallHash(0x77);
        h.FileIdentity(good, gid);
        std::atomic<int> inConnect{0}, release{0}, result{-1};
        g_chainstate.SetTestConnectTipOverride([&](CBlockIndex*, const CBlock&) {
            inConnect.fetch_add(1);
            r3::SpinUntil([&] { return release.load() != 0; });
            return false;   // activation fails
        });
        std::thread t([&] { result.store(static_cast<int>(ProcessNewBlock(h.ctx, h.db, PB, good, &gid))); });
        const bool reached = r3::SpinUntil([&] { return inConnect.load() >= 1; });
        if (!reached) { release.store(1); t.join(); }
        BOOST_REQUIRE_MESSAGE(reached, "R6p6b: setup -- the pre-validated block must trigger the chain switch");
        BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::PrevalidationFailure, "r6p6b: cancel during activation").Cancelled());
        auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF2), 0, 1, 4, {}).fork;
        BOOST_REQUIRE(B != nullptr);
        release.store(1);
        t.join();
        BOOST_CHECK_MESSAGE(static_cast<BlockProcessResult>(result.load()) == BlockProcessResult::VALIDATION_ERROR,
                            "R6p6b: a Superseded switch whose activation failed is not ACCEPTED (got " << result.load() << ")");
    }
    const std::string cs = r4::StripComments(r4::ReadSrc("src/consensus/port/chain_selector_impl.cpp"));
    const size_t sw = cs.find("TriggerChainSwitch(");
    BOOST_REQUIRE(sw != std::string::npos);
    const std::string tail = cs.substr(sw, 900);
    BOOST_CHECK_MESSAGE(tail.find("return sw.activated;") != std::string::npos && tail.find("triggered_reorg") != std::string::npos,
                        "R6p6c: the adapter's ok is `activated` for Switched/Superseded/Failed");
}

// R6-7 (F5). A cooldown / failed record is keyed by the fork-point block's HASH. Same height reached through a
// DIFFERENT branch neither suppresses nor counts as progress; hash-verified progress clears.
// Mutant M-R6i : RecordRelevant always true (height-keyed suppression) -> RED.
// Mutant M-R6i2: RecordProgressed clears on height alone (drops the ancestor-hash comparison) -> RED.
BOOST_AUTO_TEST_CASE(R6_records_are_keyed_by_hash_not_height) {
    ForkHarness h("r6p7", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CBlock a1 = h.MakeAt1(0x21, 78);
    const uint256 ida1 = SmallHash(0x78);
    BOOST_REQUIRE(r6::SwitchTo(h, 0, a1, ida1, h.pGenesis, r4::LowFfWork(), 0xF0).outcome == ForkOutcome::Switched);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 1);
    // A cooldown at point 1, keyed on A1's hash.
    auto F = fm.CreateForkCandidate(h.ctx, Hx(0xF1), 1, 1, 3, {}).fork;
    BOOST_REQUIRE(F != nullptr);
    BOOST_REQUIRE(fm.CancelFork(h.ctx, F, CancelReason::ExcessiveMismatches, "r6p7").Cancelled());
    std::string why;
    BOOST_REQUIRE_MESSAGE(fm.ForkPointSuppressed(1, &why), "setup: the cooldown suppresses point 1 while A1 is our block there");
    // Reorg to B1 (same height, different hash, more work).
    CBlock b1 = h.MakeAt1(0x31, 79);
    const uint256 idb1 = SmallHash(0x79);
    const ForkTransition toB1 = r6::SwitchTo(h, 0, b1, idb1, h.pGenesis, r6::WorkBig(1), 0xF2);
    BOOST_REQUIRE_MESSAGE(toB1.outcome == ForkOutcome::Switched, "setup: reorg A1 -> B1 (outcome=" << static_cast<int>(toB1.outcome) << ")");
    BOOST_CHECK_MESSAGE(!fm.ForkPointSuppressed(1, &why), "R6p7: the record keyed on A1 does not suppress point 1 once B1 is our block there");
    // Progress through B (B2 above the recorded height): bare height, wrong hash -> the record survives.
    CBlockIndex* pB1 = g_chainstate.GetBlockIndex(idb1);
    BOOST_REQUIRE(pB1 != nullptr);
    CBlock b2 = MakeChildBlock(pB1, {MakeCoinbaseLikeTx(0x33), MakeInputlessTx(0x34)}, 80);
    const uint256 idb2 = SmallHash(0x7A);
    const ForkTransition toB2 = r6::SwitchTo(h, 1, b2, idb2, pB1, r6::WorkBig(2), 0xF3);
    BOOST_REQUIRE_MESSAGE(toB2.outcome == ForkOutcome::Switched && g_chainstate.GetHeight() == 2,
                          "setup: B2 extends B1 (outcome=" << static_cast<int>(toB2.outcome) << " height=" << g_chainstate.GetHeight() << ")");
    fm.OnChainAdvanced(h.ctx, g_chainstate.GetHeight());
    BOOST_CHECK_MESSAGE(ForkManagerTestAccess::CooldownSet(fm),
                        "R6p7: a same-height-different-hash branch above the recorded point is NOT hash-verified progress; the record stays");
    // Control: a record keyed on B1 clears on progress above it.
    fm.OperatorReset(h.ctx, "r6p7: control");
    auto G = fm.CreateForkCandidate(h.ctx, Hx(0xF4), 2, 1, 3, {}).fork;
    BOOST_REQUIRE(G != nullptr);
    BOOST_REQUIRE(fm.CancelFork(h.ctx, G, CancelReason::ExcessiveMismatches, "r6p7 control").Cancelled());
    BOOST_REQUIRE(ForkManagerTestAccess::CooldownSet(fm));
    // Fold R7 (A3): the record is tip-keyed: a tick with no chain movement clears nothing...
    fm.OnChainAdvanced(h.ctx, g_chainstate.GetHeight());
    BOOST_CHECK_MESSAGE(ForkManagerTestAccess::CooldownSet(fm), "R6p7/R7: a tick with no chain movement leaves the record");
    // ...and our chain EXTENDING from the recorded tip (B3 on B2) clears it.
    CBlockIndex* pB2 = g_chainstate.GetBlockIndex(idb2);
    BOOST_REQUIRE(pB2 != nullptr);
    CBlock b3 = MakeChildBlock(pB2, {MakeCoinbaseLikeTx(0x35), MakeInputlessTx(0x36)}, 81);
    const ForkTransition toB3 = r6::SwitchTo(h, 2, b3, SmallHash(0x7B), pB2, r6::WorkBig(3), 0xF5);
    BOOST_REQUIRE_MESSAGE(toB3.outcome == ForkOutcome::Switched && g_chainstate.GetHeight() == 3,
                          "setup: B3 extends B2 (outcome=" << static_cast<int>(toB3.outcome) << ")");
    fm.OnChainAdvanced(h.ctx, g_chainstate.GetHeight());
    BOOST_CHECK_MESSAGE(!ForkManagerTestAccess::CooldownSet(fm), "R6p7: control -- our chain extended from the recorded tip (B2 -> B3): the record clears");
}

// R6-8/9 (seats B and C). The ONE classifier: the full BlockProcessResult x blockIntrinsic table, the staged
// verdict map, and the transition that applies it (hash-matched definitive cancels; an unmatched definitive
// drops only the slot; transient drops the slot; no-op changes nothing).
// Mutant M-R6j : ClassifyBlockResult ignores blockIntrinsic (Definitive for every INVALID_POW / VALIDATION_ERROR) -> RED.
// Mutant M-R6j2: ApplyStagedRejection cancels without HashMatchesExpected -> RED.
// Mutant M-R6j3: ClassifyBlockResult treats REJECTED_TRANSIENT as a rejection -> RED.
// Mutant M-R6j4: one `staged.blockIntrinsic = true` site removed -> RED (site-count pin).
BOOST_AUTO_TEST_CASE(R6_one_classifier_for_every_rejection_path) {
    using R = BlockProcessResult;
    const R all[] = {R::ACCEPTED, R::ACCEPTED_ASYNC, R::ALREADY_HAVE, R::INVALID_POW, R::ORPHAN,
                     R::DB_ERROR, R::CHAINSTATE_ERROR, R::VALIDATION_ERROR, R::REJECTED_TRANSIENT};
    for (R r : all) {
        for (bool intrinsic : {false, true}) {
            const RejectionClass want = (r == R::INVALID_POW || r == R::VALIDATION_ERROR)
                                            ? (intrinsic ? RejectionClass::Definitive : RejectionClass::Transient)
                                            : RejectionClass::NoOp;
            BOOST_CHECK_MESSAGE(ForkManager::ClassifyBlockResult(r, intrinsic) == want,
                                "R6p8: classify(" << BlockProcessResultToString(r) << ", intrinsic=" << intrinsic << ")");
        }
    }
    BOOST_CHECK(ForkManager::ClassifyStagedVerdict(StagedVerdict::Rejected) == RejectionClass::Definitive);
    BOOST_CHECK(ForkManager::ClassifyStagedVerdict(StagedVerdict::RejectedTransient) == RejectionClass::Transient);
    BOOST_CHECK(ForkManager::ClassifyStagedVerdict(StagedVerdict::Passed) == RejectionClass::NoOp);
    BOOST_CHECK(ForkManager::ClassifyStagedVerdict(StagedVerdict::Skipped) == RejectionClass::NoOp);

    ForkHarness h("r6p8", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const uint256 expectId = SmallHash(0x7B), otherId = SmallHash(0x7C);
    CBlock blk = h.MakeAt1(0x21, 81);
    // Definitive + hash-matched: cancels.
    auto A = h.StartFork(3, {expectId, Hx(0xA2), Hx(0xA3)});
    BOOST_REQUIRE(r5::Stage(h, A, blk, expectId, 1));
    BOOST_CHECK(fm.ApplyStagedRejection(h.ctx, A, 1, expectId, RejectionClass::Definitive, "r6p8").Cancelled());
    // Definitive but NOT the expected hash at that height: drop the slot, keep the fork.
    auto B = h.StartFork(3, {expectId, Hx(0xA2), Hx(0xA3)});
    BOOST_REQUIRE(r5::Stage(h, B, blk, otherId, 1));
    const ForkTransition u = fm.ApplyStagedRejection(h.ctx, B, 1, otherId, RejectionClass::Definitive, "r6p8 unmatched");
    BOOST_CHECK_MESSAGE(!u.Cancelled() && fm.GetActiveFork() == B && !B->HasBlockAtHeight(1),
                        "R6p8: an unmatched definitive rejection drops only the slot (seat B)");
    // Transient: drop the slot, keep the fork.
    BOOST_REQUIRE(r5::Stage(h, B, blk, expectId, 1));
    const ForkTransition t = fm.ApplyStagedRejection(h.ctx, B, 1, expectId, RejectionClass::Transient, "r6p8 transient");
    BOOST_CHECK_MESSAGE(!t.Cancelled() && fm.GetActiveFork() == B && !B->HasBlockAtHeight(1), "R6p8: a transient rejection drops the slot and keeps the fork");
    // NoOp: nothing changes.
    BOOST_REQUIRE(r5::Stage(h, B, blk, expectId, 1));
    (void)fm.ApplyStagedRejection(h.ctx, B, 1, expectId, RejectionClass::NoOp, "r6p8 noop");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B && B->HasBlockAtHeight(1), "R6p8: a no-op changes nothing");

    // Source pins: the eleven block-intrinsic sites plus the split timestamp site; the adapter and the hook share the classifier.
    // The tenth is the reward shape, first check on arrival (CBlockValidator::CheckRewardShape with the parent indexed): the
    // height is certain and the shape is read from the block alone, so a block refused there can never be valid.
    // The eleventh is a block whose parent was refused that way (RefuseChildOfUnscored): it can never be valid either.
    const std::string bp = r4::StripComments(r4::ReadSrc("src/node/block_processing.cpp"));
    size_t sites = 0;
    for (size_t p = bp.find("staged.blockIntrinsic = true"); p != std::string::npos; p = bp.find("staged.blockIntrinsic = true", p + 1)) ++sites;
    BOOST_CHECK_MESSAGE(sites == 11, "R6p9: eleven block-intrinsic rejection sites (nine + the reward shape, first check on arrival + a block on one refused for it) (found " << sites << ")");
    const std::string shapeSite = r6::Slice(bp, "CheckRewardShape(*shapeTxs[0], static_cast<uint32_t>(pParent->nHeight + 1), shapeErr)", "int dfmpActivationHeight =");
    const size_t shapeMark = shapeSite.find("staged.blockIntrinsic = true"), shapeReturn = shapeSite.find("return BlockProcessResult::");
    BOOST_CHECK_MESSAGE(shapeMark != std::string::npos && shapeReturn != std::string::npos && shapeMark < shapeReturn,
                        "R6p9: the reward shape site says blockIntrinsic before it returns");
    BOOST_CHECK_MESSAGE(bp.find("staged.blockIntrinsic = !(static_cast<int64_t>(block.nTime) >") != std::string::npos,
                        "R6p9: the timestamp site splits future (transient) from too-early (definitive)");
    BOOST_CHECK_MESSAGE(bp.find("staged.blockIntrinsic);") != std::string::npos, "R6p9: the later-phase hook passes the site's classification");
    const std::string cs = r4::StripComments(r4::ReadSrc("src/consensus/port/chain_selector_impl.cpp"));
    BOOST_CHECK_MESSAGE(cs.find("ApplyStagedRejection(") != std::string::npos && cs.find("ClassifyStagedVerdict(") != std::string::npos &&
                            cs.find("CancelFork(") == std::string::npos,
                        "R6p8: the adapter applies the shared classifier and never cancels by itself");
}

// R6-10. REJECTED_TRANSIENT end to end: a hash-matched future-timestamp staged block returns REJECTED_TRANSIENT
// (never INVALID_POW), and the peer takes NO misbehaviour score. Pins: PHASE 1.5 parent lookup under cs_main; the
// publication lock-order comment names the metrics edge.
// Mutant M-R6k : the transient return replaced by INVALID_POW -> RED.
// Mutant M-R6k2: the PHASE 1.5 cs_main hold removed (bare GetBlockIndex) -> RED (pin).
BOOST_AUTO_TEST_CASE(R6_rejected_transient_costs_the_peer_nothing) {
    ForkHarness h("r6p10", Shape::Testnet);
    const int PB = h.AddPeer(2);
    const uint256 id = SmallHash(0x7D);
    auto A = h.StartFork(3, {id, Hx(0xA2), Hx(0xA3)});
    CBlock late = h.MakeAt1(0x21, 82);
    late.nTime = static_cast<uint32_t>(std::time(nullptr)) + 8000;
    const int before = h.ctx.peer_manager->GetMisbehaviorScore(PB);
    const BlockProcessResult r = h.Deliver(late, id, PB);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::REJECTED_TRANSIENT, "R6p10: the result is REJECTED_TRANSIENT (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(PB) == before, "R6p10: the delivering peer's score is unchanged");
    BOOST_CHECK_MESSAGE(ForkManager::GetInstance().GetActiveFork() == A, "R6p10: the fork is kept");

    const std::string bp = r4::StripComments(r4::ReadSrc("src/node/block_processing.cpp"));
    const size_t p15 = bp.find("blockHeight = currentChainHeight + 1;");
    BOOST_REQUIRE(p15 != std::string::npos);
    const std::string win = bp.substr(p15, 1600);   // comments are blanked, not removed, so the window is wide
    const size_t g = win.find("MainLockGuard");
    const size_t gb = win.find("GetBlockIndex(block.hashPrevBlock)");
    BOOST_CHECK_MESSAGE(g != std::string::npos && gb != std::string::npos && g < gb, "R6p10: PHASE 1.5 reads the parent index under a cs_main hold");
    const std::string raw = r4::ReadSrc("src/node/fork_manager.cpp");
    BOOST_CHECK_MESSAGE(raw.find("PublishLocked -> metrics") != std::string::npos,
                        "R6p10: the lock-order comment names the PublishLocked -> metrics edge");
}

// R6-10b. The composed path of a transiently refused delivery: the delivering peer's slot ends by hash when the block
// arrives (the receipt that runs before the handler), ProcessNewBlock then returns REJECTED_TRANSIENT, and the handler's
// release runs last. Pins the slot and memo state as they are today: the slot is already ended and the memo is written
// by the receipt, so the release finds no slot (no tombstone, no clock violation, nothing live), and the same hash is
// not admissible again for this peer until the memo expires.
BOOST_AUTO_TEST_CASE(R6_transient_refusal_composed_delivery_leaves_a_memo_and_no_slot) {
    ForkHarness h("r6p10b", Shape::Testnet);
    const int PB = h.AddPeer(3);
    const uint256 id = SmallHash(0x7E);
    h.ctx.block_tracker->AttachCmpctSide(h.ctx.cs_cmpct_in_flight,
        [&h](const std::vector<CPeerDownloadClock::Delta>& d) { h.ctx.ApplyCmpctDeltasLocked(d); });
    BOOST_REQUIRE(h.ctx.block_tracker->AttachDownloadClock(h.ctx.download_clock));
    auto A = h.StartFork(3, {id, Hx(0xB2), Hx(0xB3)});
    CBlock late = h.MakeAt1(0x23, 84);
    late.nTime = static_cast<uint32_t>(std::time(nullptr)) + 8000;
    // The fetch slot, and the frame stamp the socket thread issues for the delivery.
    BOOST_REQUIRE(h.tracker().AddBlock(1, id, PB));
    CPeerDownloadClock::FrameObs o;
    o.kind = CPeerDownloadClock::Kind::BLOCK; o.prefix_now_visible = true; o.hash = id; o.grew = true; o.complete = true;
    const CPeerDownloadClock::Stamp st = h.ctx.download_clock->OnFrame(PB, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
    BOOST_REQUIRE(st.matched);
    BOOST_REQUIRE(h.ctx.download_clock->PreRead(PB, id).state != CPeerDownloadClock::State::S0);
    BOOST_REQUIRE(h.fetcher().MarkBlockReceived(PB, id));   // the delivery's by-hash end, before the handler
    const BlockProcessResult r = h.Deliver(late, id, PB);
    BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::REJECTED_TRANSIENT, "the delivery is refused as transient (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(h.ctx, h.db, PB, id, r, st));
    BOOST_CHECK_MESSAGE(h.ctx.download_clock->PreRead(PB, id).state == CPeerDownloadClock::State::S0, "the slot is ended");
    BOOST_CHECK_EQUAL(h.ctx.download_clock->TombstoneCount(PB), 0u);
    BOOST_CHECK_MESSAGE(h.ctx.download_clock->AlreadyHave(id), "the receipt wrote the completed memo for the refused block");
    BOOST_CHECK_MESSAGE(!h.tracker().AddBlock(1, id, PB), "the memo refuses a new fetch of the same hash for now");
    BOOST_CHECK_MESSAGE(h.ctx.download_clock->ContractViolationsForTest() == 0u,
                        "no clock violation (" << h.ctx.download_clock->LastViolationForTest() << ")");
    BOOST_CHECK_MESSAGE(ForkManager::GetInstance().GetActiveFork() == A, "the fork is kept");
}

// R6-11 (F6). The fail-closed VDF commitment check. ForkManager::ValidatePoW holds NO assert( (NDEBUG is never
// defined here, so an assert would abort the node on a peer-controlled block); a VDF-version block with null
// commitments is rejected, and the post-CheckVDFProof null check is present.
// Mutant M-R6l : the fail-closed check removed from ValidatePoW -> RED (pin).
// Mutant M-R6l2: an assert( restored in ValidatePoW -> RED (pin).
// Mutant M-R6l3: CheckVDFProof's null-field rejections AND the fail-closed check removed -> RED (behaviour).
BOOST_AUTO_TEST_CASE(R6_validate_pow_fails_closed_on_a_null_vdf_commitment) {
    ForkHarness h("r6p11", Shape::Testnet);
    CBlock b = h.MakeAt1(0x21, 83);
    b.nVersion = 4;   // a VDF block (IsVDFBlock)
    BOOST_REQUIRE(b.IsVDFBlock());
    BOOST_CHECK_MESSAGE(!ForkManager::OwnWorkVerdict(b, SmallHash(0x7E), 5), "R6p11: a VDF block with null vdfOutput / vdfProofHash fails the work verdict");
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    const std::string body = r6::Slice(t, "bool ForkManager::ValidatePoW(", "\nbool ForkManager::");
    BOOST_REQUIRE_MESSAGE(!body.empty(), "R6p11: ValidatePoW body not found");
    BOOST_CHECK_MESSAGE(body.find("assert(") == std::string::npos, "R6p11: no assert( in ForkManager::ValidatePoW");
    const size_t chk = body.find("CheckVDFProof(");
    const size_t nul = body.find("vdfOutput.IsNull() || block.vdfProofHash.IsNull()");
    BOOST_CHECK_MESSAGE(chk != std::string::npos && nul != std::string::npos && nul > chk, "R6p11: the null-commitment check follows CheckVDFProof");
    BOOST_CHECK_MESSAGE(nul != std::string::npos && body.find("return false;", nul) < body.find("return true;", nul), "R6p11: ... and fails closed (return false)");
}

// R6-12. SOURCE GUARD: no test hook installed into ConnectTip / DisconnectTip (they run inside ActivateBestChain,
// under cs_main) calls a ForkManager transition, takes the stage lock, or names the stage mutex. Such a call is the
// M1 -> M0 edge that closed the CI TSan cycle (run 38055843575). A hook that needs a transition starts a SECOND
// thread (r6::RunSupersedeOnOtherThread) whose body lives outside the hook text.
// Mutant M-R6m: the R5 C-8 hook body restored (a direct fm.CancelFork inside the hook) -> RED.
BOOST_AUTO_TEST_CASE(R6_no_connect_tip_hook_calls_a_fork_transition) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path root = fs::current_path(ec);
    for (int up = 0; up < 9 && !fs::exists(root / "src" / "test", ec); ++up) {
        if (!root.has_parent_path() || root.parent_path() == root) break;
        root = root.parent_path();
    }
    BOOST_REQUIRE_MESSAGE(fs::exists(root / "src" / "test", ec), "R6p12: cannot find src/test from " << fs::current_path(ec).string());
    const char* const banned[] = {"CancelFork(", "CancelActive(", "CancelIfTimedOut(", "CreateForkCandidate(", "TriggerChainSwitch(",
                                  "OperatorReset(", "OnDeepRollback(", "ApplyStagedRejection(", "OnStagedBlockProcessed(",
                                  "PreValidateStagedBlock(", "StageMutex(", "StageGuard", "ForcePause("};
    size_t hooks = 0, files = 0;
    for (const auto& e : fs::directory_iterator(root / "src" / "test")) {
        if (e.path().extension() != ".cpp") continue;
        std::ifstream f(e.path(), std::ios::binary);
        std::ostringstream ss;
        ss << f.rdbuf();
        const std::string t = r4::StripComments(ss.str());
        ++files;
        for (const char* install : {"SetTestConnectTipOverride", "SetTestDisconnectTipOverride"}) {
            for (std::string args : r6::CallArgs(t, install)) {
                ++hooks;
                // Observing the lock (`StageMutex().HeldByThisThread()`) takes nothing and runs no transition.
                const std::string probe = "StageMutex().HeldByThisThread()";
                for (size_t q = args.find(probe); q != std::string::npos; q = args.find(probe)) args.erase(q, probe.size());
                for (const char* b : banned) {
                    BOOST_CHECK_MESSAGE(args.find(b) == std::string::npos,
                                        "R6p12: a " << install << " hook in " << e.path().filename().string() << " names `" << b << "`");
                }
            }
        }
    }
    BOOST_CHECK_MESSAGE(files > 50 && hooks > 5, "R6p12: the guard scanned " << files << " files and " << hooks << " hook installs (inert scan?)");
}

// ===========================================================================
// Fold R7 (D-DIL-2026-10-11-1; Will's test grant). Each arm names its mutant (spec_r7.py / MUTANTS_NETH4_R7.txt).
// ===========================================================================
namespace r7 {

// A legacy child of genesis whose coinbase carries a MIK REFERENCE scriptSig (0xDF 0x02 + identity + signature).
CBlock MakeMikRefBlock(ForkHarness& h, uint8_t salt, uint32_t nonce) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    std::vector<uint8_t> sig{0x01, 0x01, 0xDF, 0x02};
    sig.insert(sig.end(), 20, static_cast<uint8_t>(0xAB));
    sig.insert(sig.end(), 3309, static_cast<uint8_t>(0x5A));
    tx.vin.push_back(CTxIn(uint256(), 0xFFFFFFFFu, sig, CTxIn::SEQUENCE_FINAL));
    AddRewardOutputs(tx, 1, std::vector<uint8_t>(20, salt));
    return MakeChildBlock(h.pGenesis, {MakeTransactionRef(std::move(tx)), MakeInputlessTx(static_cast<uint8_t>(salt + 1))}, nonce);
}

struct IdentityDbNull {
    decltype(DFMP::g_identityDb) saved{DFMP::g_identityDb};
    IdentityDbNull() { DFMP::g_identityDb = nullptr; }
    ~IdentityDbNull() { DFMP::g_identityDb = saved; }
};

size_t Count(const std::string& t, const std::string& needle) {
    size_t n = 0;
    for (size_t p = t.find(needle); p != std::string::npos; p = t.find(needle, p + needle.size())) ++n;
    return n;
}

}  // namespace r7

// R7-1 (U1). The IBD pre-validation of a staged fork block goes through the ONE classifier and transition
// (ApplyStagedRejection), as the other two callers do. Drives the real re-feed body (RefeedDbResidentForkBlock).
// A hash-LESS candidate's junk rejection drops only the slot and keeps the fork; a rejection of the EXPECTED hash
// cancels; a good block is prevalidated; and no caller outside ForkManager cancels with PrevalidationFailure.
// Mutant M-R7a : PrevalidateStagedForkBlock cancels on every Rejected again (CancelFork PrevalidationFailure) -> RED.
// Mutant M-R7a2: PrevalidateStagedForkBlock returns true after a Definitive hash-matched cancel -> RED.
// Mutant M-R7a3: a CancelReason::PrevalidationFailure caller restored in ibd_coordinator.cpp -> RED (census).
BOOST_AUTO_TEST_CASE(R7_ibd_prevalidation_rejection_goes_through_the_one_transition) {
    ForkHarness h("r7u1", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CIbdCoordinator ibd(g_chainstate, h.ctx);
    // (1) Hash-less candidate, junk (zero-work) block in the DB under a huge hash: the fork survives, the slot is dropped.
    {
        auto A = h.StartFork(3, {});
        CBlock junk = h.MakeAt1(0x21, 91);
        const uint256 jid = HugeHash(0x91);
        BOOST_REQUIRE(h.db.WriteBlock(jid, junk));
        IbdRefeedTestAccess::Refeed(ibd, jid, 1);
        BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A && !A->HasBlockAtHeight(1),
                            "R7u1: a hash-less candidate's junk neither cancels the fork nor squats the slot");
        BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r7u1 (1)").Cancelled());
    }
    // (2) The EXPECTED hash fails its own work check: the fork is cancelled.
    {
        const uint256 jid = HugeHash(0x92);
        auto B = h.StartFork(3, {jid, Hx(0xA2), Hx(0xA3)});
        CBlock junk = h.MakeAt1(0x23, 92);
        BOOST_REQUIRE(h.db.WriteBlock(jid, junk));
        IbdRefeedTestAccess::Refeed(ibd, jid, 1);
        BOOST_CHECK_MESSAGE(!ForkActive(), "R7u1: a hash-matched definitive rejection cancels the fork");
    }
    // (2b) The return value: false only when the fork was cancelled.
    {
        const uint256 jid = HugeHash(0x96);
        auto D = h.StartFork(3, {jid, Hx(0xA2), Hx(0xA3)});
        CBlock junk = h.MakeAt1(0x29, 96);
        BOOST_REQUIRE(D->AddBlock(junk, jid, 1));
        BOOST_CHECK_MESSAGE(!IbdRefeedTestAccess::Prevalidate(ibd, D, 1, h.db), "R7u1: a cancelling rejection returns false");
        BOOST_CHECK_MESSAGE(!ForkActive(), "R7u1: ... and the fork is cancelled");
        auto E = h.StartFork(3, {});
        const uint256 kid = HugeHash(0x97);
        BOOST_REQUIRE(E->AddBlock(junk, kid, 1));
        BOOST_CHECK_MESSAGE(IbdRefeedTestAccess::Prevalidate(ibd, E, 1, h.db), "R7u1: an unmatched rejection (fork kept) returns true");
        BOOST_REQUIRE(fm.CancelFork(h.ctx, E, CancelReason::Operator, "r7u1 (2b)").Cancelled());
    }
    // (3) Control: a good block under its expected hash is prevalidated and the fork stays.
    {
        const uint256 gid = SmallHash(0x93);
        auto C = h.StartFork(3, {gid, Hx(0xA2), Hx(0xA3)});
        CBlock good = h.MakeAt1(0x25, 93);
        BOOST_REQUIRE(h.db.WriteBlock(gid, good));
        IbdRefeedTestAccess::Refeed(ibd, gid, 1);
        const auto st = C->GetBlockStatus(1);
        BOOST_CHECK_MESSAGE(fm.GetActiveFork() == C && st && *st == ForkBlockStatus::PREVALIDATED,
                            "R7u1: control -- a good expected block is prevalidated and the fork is kept");
    }
    // Census: the only production site that cancels with PrevalidationFailure is ForkManager itself.
    for (const auto& s : r5::OwnershipSources()) {
        BOOST_CHECK_MESSAGE(s.text.find("CancelReason::PrevalidationFailure") == std::string::npos,
                            "R7u1 census: CancelReason::PrevalidationFailure named in " << s.rel);
    }
    const std::string ibdSrc = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    const std::string body = r6::Slice(ibdSrc, "bool CIbdCoordinator::PrevalidateStagedForkBlock(", "\nvoid CIbdCoordinator::");
    BOOST_CHECK_MESSAGE(!body.empty() && body.find("ApplyStagedRejection(") != std::string::npos && body.find("ClassifyStagedVerdict(") != std::string::npos &&
                            body.find("CancelFork(") == std::string::npos,
                        "R7u1: PrevalidateStagedForkBlock classifies and applies through ApplyStagedRejection, never CancelFork");
}

// R7-2 (A1 residual). The IBD re-feed of a DB-resident fork block checks that the stored bytes COMMIT to their
// header BEFORE anything is staged or judged; failing bytes are evicted (not a verdict on the header: no cancel).
// A debug-build log-only binding check sits in AddBlock (its source is pinned).
// Mutant M-R7b : the gate removed from the re-feed (bytes staged unchecked) -> RED.
// Mutant M-R7b2: the eviction removed (gate refuses but leaves the bytes) -> RED.
// Mutant M-R7b3: the gate runs AFTER OwnWorkVerdict -> RED (order pin).
// Mutant M-R7b4: the AddBlock debug check removed -> RED (pin).
BOOST_AUTO_TEST_CASE(R7_refeed_gate_rejects_and_evicts_unbound_bytes) {
    ForkHarness h("r7gate", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CIbdCoordinator ibd(g_chainstate, h.ctx);
    const uint256 gid = SmallHash(0x94);
    CBlock good = h.MakeAt1(0x27, 94);
    CBlock bad = good;
    bad.vtx.clear();   // the header is unchanged; the body no longer commits to it
    {
        std::string err;
        BOOST_REQUIRE_MESSAGE(BlockBodyCommitsToItsHeader(good, err), "setup: the good body commits (" << err << ")");
        BOOST_REQUIRE_MESSAGE(!BlockBodyCommitsToItsHeader(bad, err), "setup: the emptied body does not commit");
    }
    r5::AddIndex(good, gid, h.pGenesis, r4::LowFfWork());
    CBlockIndex* pidx = g_chainstate.GetBlockIndex(gid);
    BOOST_REQUIRE(pidx != nullptr);
    pidx->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    BOOST_REQUIRE(h.db.WriteBlock(gid, bad));
    auto A = h.StartFork(3, {gid, Hx(0xA2), Hx(0xA3)});
    IbdRefeedTestAccess::Refeed(ibd, gid, 1);
    CBlock after;
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R7gate: unbound bytes are not a verdict on the header: the fork is not cancelled");
    BOOST_CHECK_MESSAGE(!A->HasBlockAtHeight(1), "R7gate: nothing was staged from the unbound bytes");
    BOOST_CHECK_MESSAGE(!h.db.ReadBlock(gid, after), "R7gate: the unbound bytes are evicted so the block is re-requested");
    BOOST_CHECK_MESSAGE((pidx->nStatus & CBlockIndex::BLOCK_HAVE_DATA) == 0, "R7gate: HAVE_DATA is dropped with the bytes");
    // Control: a committing body is staged and prevalidated.
    BOOST_REQUIRE(h.db.WriteBlock(gid, good));
    IbdRefeedTestAccess::Refeed(ibd, gid, 1);
    const auto st = A->GetBlockStatus(1);
    BOOST_CHECK_MESSAGE(st && *st == ForkBlockStatus::PREVALIDATED, "R7gate: control -- a committing body is staged and prevalidated");

    // Order pin: in the re-feed the gate runs before the own-work verdict.
    const std::string ibdSrc = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    const std::string refeed = r6::Slice(ibdSrc, "void CIbdCoordinator::RefeedDbResidentForkBlock(", "\nbool CIbdCoordinator::FetchBlocks(");
    const size_t gate = refeed.find("BlockBodyCommitsToItsHeader(");
    const size_t evict = refeed.find("EvictFailingReFeed(");
    const size_t verdict = refeed.find("OwnWorkVerdict(");
    BOOST_CHECK_MESSAGE(gate != std::string::npos && evict != std::string::npos && verdict != std::string::npos && gate < evict && evict < verdict,
                        "R7gate: gate, then evict, then the own-work verdict");
    const std::string fm_src = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    const std::string add = r6::Slice(fm_src, "bool ForkCandidate::AddBlock(", "\nbool ForkCandidate::");
    BOOST_CHECK_MESSAGE(!add.empty() && add.find("#ifndef NDEBUG") != std::string::npos && add.find("BlockBodyCommitsToItsHeader(") != std::string::npos,
                        "R7gate: AddBlock carries the debug binding check");
}

// R7-3a (A2a). The identity database being down is node state, not a verdict on the block: a MIK-reference block
// with g_identityDb == nullptr is RejectedTransient (slot dropped, fork kept, nothing cancelled).
// Mutant M-R7c : ValidateMIK does not set transientOut on the null identity DB -> RED.
// Mutant M-R7c2: PreValidateBlock ignores mikTransient (Definitive) -> RED.
BOOST_AUTO_TEST_CASE(R7_identity_db_down_is_a_transient_rejection) {
    ForkHarness h("r7a2a", Shape::MikLive);
    ForkManager& fm = ForkManager::GetInstance();
    r7::IdentityDbNull noDb;
    const uint256 id = SmallHash(0x95);
    auto A = h.StartFork(3, {id, Hx(0xA2), Hx(0xA3)});
    CBlock b = r7::MakeMikRefBlock(h, 0x31, 95);
    BOOST_REQUIRE(A->AddBlock(b, id, 1));
    uint256 sh;
    std::string why;
    const StagedVerdict v = fm.PreValidateStagedBlock(A, 1, h.db, sh, why);
    BOOST_CHECK_MESSAGE(v == StagedVerdict::RejectedTransient, "R7a2a: identity DB down is RejectedTransient (verdict=" << static_cast<int>(v) << " why=" << why << ")");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A && !A->HasBlockAtHeight(1), "R7a2a: the slot is dropped, the fork kept");
    // Control: a MIK-LESS block is a definitive rejection (Step 3 fails on the block itself).
    CBlock mikless = h.MakeAt1(0x41, 96);
    BOOST_REQUIRE(A->AddBlock(mikless, id, 1));
    BOOST_CHECK_MESSAGE(fm.PreValidateStagedBlock(A, 1, h.db, sh, why) == StagedVerdict::Rejected, "R7a2a: control -- a MIK-less block is Rejected (definitive)");
}

// R7-3b (A2b). Step 2b reads our tip under cs_main and treats a missing difficulty anchor as NOT judged
// (PassesWorkGate's rule): with the anchor missing a wrong-nBits block is not rejected; with it present it is.
// Mutant M-R7d : Step 2b ignores anchorMissing (judges the fallback nBits) -> RED.
// Mutant M-R7d2: the MainLockGuard removed from Step 2b -> RED (pin).
// Mutant M-R7d3: one kernel rejection site loses its rejectKind assignment -> RED (site-count pin).
BOOST_AUTO_TEST_CASE(R7_missing_difficulty_anchor_is_not_a_verdict) {
    ForkHarness h("r7a2b", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    // Control: anchor present (legacy retarget branch): a wrong-nBits child of the tip is rejected.
    {
        CBlock wrong = h.MakeAt1(0x21, 97);
        wrong.nBits = WrongValidNBits(GetNextWorkRequired(h.pGenesis, static_cast<int64_t>(wrong.nTime)));
        const uint256 id = SmallHash(0x97);
        auto A = h.StartFork(3, {});
        BOOST_REQUIRE(A->AddBlock(wrong, id, 1));
        uint256 sh;
        std::string why;
        BOOST_CHECK_MESSAGE(fm.PreValidateStagedBlock(A, 1, h.db, sh, why) == StagedVerdict::Rejected,
                            "R7a2b: control -- with the anchor present a wrong-nBits block is rejected (why=" << why << ")");
        BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r7a2b control").Cancelled());
    }
    // Anchor missing: the ASERT-v2 anchor height (2) is not an ancestor of a tip at height 5 with no parent.
    h.params.timestampValidationHeight = 3;
    h.pGenesis->nHeight = 5;
    {
        bool missing = false;
        (void)GetNextWorkRequired(h.pGenesis, 1700000000, &missing);
        BOOST_REQUIRE_MESSAGE(missing, "setup: the difficulty anchor is reported missing");
    }
    CBlock wrong = h.MakeAt1(0x23, 98);
    wrong.nBits = WrongValidNBits(h.pGenesis->header.nBits);
    const uint256 id = SmallHash(0x98);
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 5, 5, 7, {}).fork;
    BOOST_REQUIRE_MESSAGE(B != nullptr, "setup: a fork at point 5");
    BOOST_REQUIRE(B->AddBlock(wrong, id, 6));
    uint256 sh;
    std::string why;
    const StagedVerdict v = fm.PreValidateStagedBlock(B, 6, h.db, sh, why);
    BOOST_CHECK_MESSAGE(v == StagedVerdict::Passed, "R7a2b: an unavailable difficulty anchor is not judged (verdict=" << static_cast<int>(v) << " why=" << why << ")");
    h.pGenesis->nHeight = 0;

    const std::string t = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    const std::string step = r6::Slice(t, "const int forkPointHeight = fork.GetForkPointHeight();", "forkBlock.status = ForkBlockStatus::POW_VALID;");
    const size_t lk = step.find("MainLockGuard");
    const size_t tip = step.find("GetBlockIndex(forkBlock.block.hashPrevBlock)");
    BOOST_CHECK_MESSAGE(lk != std::string::npos && tip != std::string::npos && lk < tip && step.find("&anchorMissing") != std::string::npos,
                        "R7a2b: Step 2b takes cs_main before reading the parent from the index and passes the anchorMissing out-param");
    // Every rejection site of the kernel sets its class.
    const std::string kernel = r6::Slice(t, "bool ForkManager::PreValidateBlock(", "\nStagedVerdict ForkManager::PreValidateStagedBlock(");
    BOOST_CHECK_MESSAGE(r7::Count(kernel, "forkBlock.invalidReason =") == 9 && r7::Count(kernel, "forkBlock.rejectKind =") == 9,
                        "R7a2: all nine kernel rejection sites (seven + the R7e body binding + the reward shape) set invalidReason AND rejectKind ("
                            << r7::Count(kernel, "forkBlock.invalidReason =") << "/" << r7::Count(kernel, "forkBlock.rejectKind =") << ")");
}

// R7b-H1. Step 2b judges the first fork block against ITS OWN parent (hashPrevBlock), as Core judges against
// pindexPrev, never against GetTip()->GetAncestor(height-1). Our block at the fork point is replaced (a sibling
// with different nBits is active); the honest fork's real parent P is in the index but off the active chain.
// (a) the block with the correct nBits for P is NOT rejected; (b) wrong nBits for P is still Definitive;
// (c) a parent absent from the index is a TRANSIENT refusal (fold R7c: slot dropped, fork kept, header not
// invalidated); (d) no-expected-hashes mode: the parent arrives later and the re-fed block is then JUDGED.
// Mutant M-R7b1: Step 2b reverts to the height-based ancestor of the tip -> (a) RED.
// Mutant M-R7b2: an absent parent is rated Definitive -> (c) RED.
// Mutant M-R7c1: the absent parent passes again (R7b behaviour) -> (c)/(d) RED.
// Mutant M-R7c2: the absent parent is Definitive -> (c) RED.
// Mutant M-R7c3: the nBits-mismatch site is Transient instead of Definitive -> (b) RED.
// Mutant M-R7b3: the nBits comparison is dropped -> (b) RED.
BOOST_AUTO_TEST_CASE(R7b_first_fork_block_is_judged_against_its_own_parent) {
    ForkHarness h("r7b1", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const int peer = h.AddPeer(61);
    // Our active block R at height 1.
    CBlock R = h.MakeAt1(0x61, 601);
    BOOST_REQUIRE(h.Deliver(R, SmallHash(0xB1), peer) != BlockProcessResult::INVALID_POW);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 1);
    // The fork's real parent P: a different height-1 block, in the index, off the active chain, other nBits.
    CBlock pb = h.MakeAt1(0x63, 602);
    pb.nBits = WrongValidNBits(R.nBits);
    const uint256 pid = SmallHash(0xB2);
    {
        auto idx = std::make_unique<CBlockIndex>(pb);
        idx->phashBlock = pid;
        idx->pprev = h.pGenesis;
        idx->nHeight = 1;
        idx->nChainWork = h.pGenesis->nChainWork;
        idx->nStatus = CBlockIndex::BLOCK_VALID_HEADER;
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(pid, std::move(idx)));
    }
    CBlockIndex* pP = g_chainstate.GetBlockIndex(pid);
    BOOST_REQUIRE(pP != nullptr && g_chainstate.GetTip() != pP);
    CBlock F = MakeChildBlock(pP, {MakeCoinbaseLikeTx(0x65), MakeInputlessTx(0x66)}, 603);
    {
        CBlockIndex* tip = g_chainstate.GetTip();
        BOOST_REQUIRE_MESSAGE(GetNextWorkRequired(tip, static_cast<int64_t>(F.nTime)) != F.nBits,
                              "setup: the tip's expected nBits differs from the real parent's");
    }
    auto A = fm.CreateForkCandidate(h.ctx, pid, 1, 1, 3, {}).fork;
    BOOST_REQUIRE_MESSAGE(A != nullptr, "setup: a fork at point 1");
    uint256 sh;
    std::string why;
    // (a)
    BOOST_REQUIRE(A->AddBlock(F, SmallHash(0xB3), 2));
    StagedVerdict v = fm.PreValidateStagedBlock(A, 2, h.db, sh, why);
    BOOST_CHECK_MESSAGE(v == StagedVerdict::Passed, "R7b(a): correct nBits for the REAL parent is kept (verdict=" << static_cast<int>(v) << " why=" << why << ")");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R7b(a): the fork is not cancelled");
    // (b)  (a fresh candidate: the slot at height 2 is taken)
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r7b b").Cancelled());
    A = fm.CreateForkCandidate(h.ctx, pid, 1, 1, 3, {}).fork;
    BOOST_REQUIRE(A != nullptr);
    CBlock Fw = F;
    Fw.nNonce = 604;
    Fw.nBits = WrongValidNBits(F.nBits);
    BOOST_REQUIRE(A->AddBlock(Fw, SmallHash(0xB4), 2));
    v = fm.PreValidateStagedBlock(A, 2, h.db, sh, why);
    BOOST_CHECK_MESSAGE(v == StagedVerdict::Rejected, "R7b(b): wrong nBits for the real parent is still a definitive rejection (verdict=" << static_cast<int>(v) << ")");
    BOOST_CHECK_MESSAGE(ForkManager::ClassifyStagedVerdict(v) == RejectionClass::Definitive, "R7b(b): ... and its reject kind is Definitive");
    // (c)
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r7b c").Cancelled());
    A = fm.CreateForkCandidate(h.ctx, pid, 1, 1, 3, {}).fork;
    BOOST_REQUIRE(A != nullptr);
    CBlock Fa = F;
    Fa.nNonce = 605;
    Fa.hashPrevBlock = SmallHash(0xB5);
    Fa.nBits = WrongValidNBits(F.nBits);
    BOOST_REQUIRE(A->AddBlock(Fa, SmallHash(0xB6), 2));
    v = fm.PreValidateStagedBlock(A, 2, h.db, sh, why);
    BOOST_CHECK_MESSAGE(v == StagedVerdict::RejectedTransient, "R7c(c): a parent absent from the index is a transient refusal (verdict=" << static_cast<int>(v) << " why=" << why << ")");
    BOOST_CHECK_MESSAGE(ForkManager::ClassifyStagedVerdict(v) == RejectionClass::Transient, "R7c(c): ... classed Transient (no InvalidateHeader, no penalty)");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A && !A->HasBlockAtHeight(2), "R7c(c): the fork is kept, the slot is dropped");
    // (d) no-expected-hashes mode: F staged with its parent absent -> Transient; P enters the index; F re-fed -> JUDGED.
    {
        auto addParent = [&](uint32_t nonce, const uint256& id) {
            CBlock pb2 = pb;
            pb2.nNonce = nonce;
            auto idx = std::make_unique<CBlockIndex>(pb2);
            idx->phashBlock = id;
            idx->pprev = h.pGenesis;
            idx->nHeight = 1;
            idx->nChainWork = h.pGenesis->nChainWork;
            idx->nStatus = CBlockIndex::BLOCK_VALID_HEADER;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(id, std::move(idx)));
        };
        // (d1) wrong nBits
        const uint256 pid2 = SmallHash(0xB7);
        CBlock Fd = F;
        Fd.nNonce = 606;
        Fd.hashPrevBlock = pid2;
        Fd.nBits = WrongValidNBits(F.nBits);
        BOOST_REQUIRE(A->AddBlock(Fd, SmallHash(0xB8), 2));
        v = fm.PreValidateStagedBlock(A, 2, h.db, sh, why);
        BOOST_CHECK_MESSAGE(v == StagedVerdict::RejectedTransient, "R7c(d1): parent absent -> RejectedTransient (verdict=" << static_cast<int>(v) << ")");
        BOOST_CHECK_MESSAGE(!A->HasBlockAtHeight(2), "R7c(d1): slot dropped");
        addParent(702, pid2);
        BOOST_REQUIRE(A->AddBlock(Fd, SmallHash(0xB8), 2));   // the re-feed
        v = fm.PreValidateStagedBlock(A, 2, h.db, sh, why);
        BOOST_CHECK_MESSAGE(v == StagedVerdict::Rejected, "R7c(d1): parent arrived -> wrong nBits is now Rejected (verdict=" << static_cast<int>(v) << " why=" << why << ")");
        BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r7c d").Cancelled());
        // (d2) correct nBits
        A = fm.CreateForkCandidate(h.ctx, pid, 1, 1, 3, {}).fork;
        BOOST_REQUIRE(A != nullptr);
        const uint256 pid3 = SmallHash(0xB9);
        CBlock Fg = F;
        Fg.nNonce = 607;
        Fg.hashPrevBlock = pid3;
        BOOST_REQUIRE(A->AddBlock(Fg, SmallHash(0xBA), 2));
        v = fm.PreValidateStagedBlock(A, 2, h.db, sh, why);
        BOOST_CHECK_MESSAGE(v == StagedVerdict::RejectedTransient, "R7c(d2): parent absent -> RejectedTransient (verdict=" << static_cast<int>(v) << ")");
        addParent(703, pid3);
        {
            CBlockIndex* p3 = g_chainstate.GetBlockIndex(pid3);
            BOOST_REQUIRE_MESSAGE(p3 && GetNextWorkRequired(p3, static_cast<int64_t>(Fg.nTime)) == Fg.nBits, "setup: Fg carries the correct nBits for the arrived parent");
        }
        BOOST_REQUIRE(A->AddBlock(Fg, SmallHash(0xBA), 2));
        v = fm.PreValidateStagedBlock(A, 2, h.db, sh, why);
        BOOST_CHECK_MESSAGE(v == StagedVerdict::Passed, "R7c(d2): parent arrived -> correct nBits Passes (verdict=" << static_cast<int>(v) << " why=" << why << ")");
    }
    // Pin: no height-based tip ancestor in Step 2b.
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    const std::string step = r6::Slice(t, "const int forkPointHeight = fork.GetForkPointHeight();", "forkBlock.status = ForkBlockStatus::POW_VALID;");
    BOOST_CHECK_MESSAGE(step.find("GetAncestor(") == std::string::npos && step.find("GetTip()") == std::string::npos,
                        "R7b: Step 2b does not read the tip or a height-based ancestor");
}

// R7-4 (A3). The records are TIP-keyed. Progress means OUR chain EXTENDED from the tip recorded with the record
// (not "the point is in our chain", which is true at creation for a point below the tip). The failed record is
// keyed by the candidate's tip too: a DIFFERENT tip at the same point is new evidence.
// Mutant M-R7e : RecordProgressed compares the POINT again (tip height > point and the point hash matches) -> RED.
// Mutant M-R7e2: RecordRelevant restores the null-hash fallback -> RED.
// Mutant M-R7e3: ForkPointSuppressed ignores the candidate tip -> RED.
// Mutant M-R7e4: the failed record is not keyed by the candidate tip (MakeRecord without candTip) -> RED.
BOOST_AUTO_TEST_CASE(R7_records_are_tip_keyed) {
    ForkHarness h("r7a3", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CBlock a1 = h.MakeAt1(0x21, 101);
    const uint256 ida1 = SmallHash(0xA1);
    BOOST_REQUIRE(r6::SwitchTo(h, 0, a1, ida1, h.pGenesis, r4::LowFfWork(), 0xF0).outcome == ForkOutcome::Switched);
    CBlockIndex* pA1 = g_chainstate.GetBlockIndex(ida1);
    BOOST_REQUIRE(pA1 != nullptr);
    CBlock a2 = MakeChildBlock(pA1, {MakeCoinbaseLikeTx(0x35), MakeInputlessTx(0x36)}, 103);
    const uint256 ida2 = SmallHash(0xA2);
    BOOST_REQUIRE(r6::SwitchTo(h, 1, a2, ida2, pA1, r6::WorkBig(2), 0xF1).outcome == ForkOutcome::Switched);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 2);
    // A competing B2 (a child of A1) with more work, whose connect FAILS: the Failed transition at point 1 (below our tip 2).
    CBlock b2 = MakeChildBlock(pA1, {MakeCoinbaseLikeTx(0x37), MakeInputlessTx(0x38)}, 104);
    const uint256 idb2 = SmallHash(0xB2);
    r6::AddIndexAt(b2, idb2, pA1, r6::WorkBig(3));
    auto C = fm.CreateForkCandidate(h.ctx, Hx(0xC1), 1, 1, 2, {}).fork;
    BOOST_REQUIRE(C != nullptr);
    BOOST_REQUIRE(r5::Stage(h, C, b2, idb2, 2));
    g_chainstate.SetTestConnectTipOverride([idb2](CBlockIndex* p, const CBlock&) {
        if (p->GetBlockHash() == idb2) return false;
        p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        if (p->pprev) p->pprev->pnext = p;
        return true;
    });
    const ForkTransition f = fm.TriggerChainSwitch(h.ctx, h.db, C);
    r5::AcceptingConnectOverride();
    BOOST_REQUIRE_MESSAGE(f.outcome == ForkOutcome::Failed, "setup: the switch must Fail (outcome=" << static_cast<int>(f.outcome) << ")");
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetTip() != nullptr && g_chainstate.GetTip()->GetBlockHash() == ida2,
                          "setup: our tip is A2 after the failed switch (height=" << g_chainstate.GetHeight() << ")");
    std::string why;
    BOOST_CHECK_MESSAGE(fm.ForkPointSuppressed(1, &why), "R7a3: the failed point 1 is suppressed");
    BOOST_CHECK_MESSAGE(fm.ForkPointSuppressed(1, &why, Hx(0xC1)), "R7a3: ... for the SAME candidate tip");
    BOOST_CHECK_MESSAGE(!fm.ForkPointSuppressed(1, &why, Hx(0xC2)), "R7a3: ... but a DIFFERENT candidate tip at the same point is not suppressed");
    BOOST_CHECK_MESSAGE(fm.CreateForkCandidate(h.ctx, Hx(0xC1), 1, 1, 2, {}).outcome == ForkOutcome::Refused, "R7a3: Create refuses the same failed candidate");
    // A quiet tick (point 1 is IN our chain below the tip, but our chain has not moved) clears nothing.
    fm.OnChainAdvanced(h.ctx, g_chainstate.GetHeight());
    BOOST_CHECK_MESSAGE(fm.ForkPointSuppressed(1, &why, Hx(0xC1)), "R7a3: a tick with no movement of our chain leaves the failed record");
    // Our chain EXTENDING from the recorded tip clears it.
    CBlockIndex* pA2 = g_chainstate.GetBlockIndex(ida2);
    BOOST_REQUIRE(pA2 != nullptr);
    CBlock a3 = MakeChildBlock(pA2, {MakeCoinbaseLikeTx(0x39), MakeInputlessTx(0x3A)}, 105);
    BOOST_REQUIRE(r6::SwitchTo(h, 2, a3, SmallHash(0xA3), pA2, r6::WorkBig(4), 0xF2).outcome == ForkOutcome::Switched);
    fm.OnChainAdvanced(h.ctx, g_chainstate.GetHeight());
    BOOST_CHECK_MESSAGE(!fm.ForkPointSuppressed(1, &why, Hx(0xC1)), "R7a3: our chain extended from the recorded tip (A2 -> A3): the record clears");
    // The early read in AttemptForkRecovery and the creation path both pass the candidate's tip.
    const std::string ibdSrc = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    const std::string fmSrc = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    BOOST_CHECK_MESSAGE(ibdSrc.find("ForkPointSuppressed(fork_point, &suppressWhy, earlyCandidateTip)") != std::string::npos,
                        "R7a3: the IBD early suppression read passes the candidate tip");
    BOOST_CHECK_MESSAGE(fmSrc.find("ForkPointSuppressed(forkPointHeight, &why, forkTipHash)") != std::string::npos,
                        "R7a3: the creation path passes the candidate tip");
}

// R7-4b (A3). A record taken when the point was BEYOND our tip (null point hash) applies only while we still have
// no block there: the null-hash fallback ("always relevant") is gone.
// Mutant M-R7e2: RecordRelevant restores `if (rec.pointHash.IsNull()) return true;` -> RED.
BOOST_AUTO_TEST_CASE(R7_record_beyond_our_tip_lapses_once_we_have_a_block_there) {
    ForkHarness h("r7a3b", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    const ForkTransition f = r5::DriveFailedSwitch(h, 1, 0x61);   // our tip is genesis: point 1 is beyond it
    BOOST_REQUIRE_MESSAGE(f.outcome == ForkOutcome::Failed, "setup: the switch must Fail");
    std::string why;
    BOOST_REQUIRE_MESSAGE(fm.ForkPointSuppressed(1, &why), "setup: point 1 is suppressed while we have no block there");
    CBlock c1 = h.MakeAt1(0x63, 12);
    const uint256 id1 = SmallHash(0x63);
    auto t1 = std::make_unique<CBlockIndex>(c1);
    t1->phashBlock = id1;
    t1->pprev = h.pGenesis;
    t1->nHeight = 1;
    t1->nChainWork = r4::LowFfWork();
    t1->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
    CBlockIndex* raw1 = t1.get();
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(id1, std::move(t1)));
    g_chainstate.SetTipForTest(raw1);
    BOOST_CHECK_MESSAGE(!fm.ForkPointSuppressed(1, &why),
                        "R7a3b: once our chain has its own block at the point the null-hash record no longer applies");
}

// R7-5 (A4). The tip is read AND published under cs_main (PublishTipFromChainstate), so a rollback that
// republishes under the same lock is totally ordered against every other publisher. Behavioural: a publisher
// started while another thread holds cs_main does not complete until it is released, and then publishes the
// CURRENT tip. Source: the sites use it; no caller outside fork_manager.cpp calls OnTipAdvanced.
// Mutant M-R7f : PublishTipFromChainstate without the MainLockGuard -> RED.
// Mutant M-R7f2: OnDeepRollback's republish dropped -> RED.
// Mutant M-R7f3: a connect-path site restored to GetTip() + OnTipAdvanced( -> RED (census).
BOOST_AUTO_TEST_CASE(R7_tip_is_read_and_published_under_cs_main) {
    ForkHarness h("r7a4", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    CBlock a1 = h.MakeAt1(0x21, 111);
    BOOST_REQUIRE(r6::SwitchTo(h, 0, a1, SmallHash(0xD1), h.pGenesis, r4::LowFfWork(), 0xF0).outcome == ForkOutcome::Switched);
    fm.PublishTipFromChainstate();
    BOOST_REQUIRE_EQUAL(ForkManagerTestAccess::TipHeight(fm), 1);
    std::atomic<bool> finished{false};
    std::promise<void> done;
    std::future<void> fut = done.get_future();
    std::thread t;
    {
        CChainState::MainLockGuard main_lock(g_chainstate);
        t = std::thread([&] {
            fm.PublishTipFromChainstate();
            finished.store(true);
            done.set_value();
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        BOOST_CHECK_MESSAGE(!finished.load(), "R7a4: a publisher waits for cs_main (the tip read and the publish are one hold)");
        // No stage-lock-taking call is made while cs_main is held: the lock order is stage mutex, then cs_main.
        BOOST_CHECK_EQUAL(ForkManagerTestAccess::TipHeight(fm), 1);
    }
    r6::WaitOrDie(fut, 30, "R7a4 publisher");
    t.join();
    BOOST_CHECK_MESSAGE(ForkManagerTestAccess::TipHeight(fm) == 1, "R7a4: the waiting publisher completed once cs_main was released and published the current tip");

    const std::string fmSrc = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    const std::string pub = r6::Slice(fmSrc, "void ForkManager::PublishTipFromChainstate()", "\nvoid ForkManager::");
    const size_t lk = pub.find("MainLockGuard");
    const size_t gt = pub.find("GetTip()");
    BOOST_CHECK_MESSAGE(lk != std::string::npos && gt != std::string::npos && lk < gt, "R7a4: PublishTipFromChainstate takes cs_main before it reads the tip");
    const std::string roll = r6::Slice(fmSrc, "void ForkManager::OnDeepRollback(", "\nvoid ForkManager::");
    BOOST_CHECK_MESSAGE(roll.find("ForgetTipKnowledge()") != std::string::npos && roll.find("PublishTipFromChainstate()") != std::string::npos &&
                            roll.find("ForgetTipKnowledge()") < roll.find("PublishTipFromChainstate()"),
                        "R7a4: OnDeepRollback forgets then republishes the real tip");
    BOOST_CHECK_MESSAGE(r7::Count(fmSrc, "PublishTipFromChainstate()") >= 3, "R7a4: TriggerChainSwitch, OnDeepRollback and the definition use it");
    for (const auto& s : r5::OwnershipSources()) {
        BOOST_CHECK_MESSAGE(s.text.find("OnTipAdvanced(") == std::string::npos, "R7a4 census: a raw OnTipAdvanced( publish in " << s.rel);
    }
    const std::string bp = r4::StripComments(r4::ReadSrc("src/node/block_processing.cpp"));
    const std::string ibdSrc = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
    BOOST_CHECK_MESSAGE(bp.find("PublishTipFromChainstate()") != std::string::npos, "R7a4: the connect path publishes through it");
    BOOST_CHECK_MESSAGE(ibdSrc.find("PublishTipFromChainstate()") != std::string::npos, "R7a4: the IBD tick publishes through it");
}

// R7-6 (A5). Unknown fails OPEN: the truth-table arm (R6_policy_a_truth_table) pins the unknown tip and the unknown
// claim; this arm pins the source form so the gauge's fail-closed reading cannot leak back into the pause bit.
// Mutant M-R7g : the pause bit's claimAhead reads unknown as ahead again (the old aheadByWork) -> RED (behaviour: truth table + pin).
// Mutant M-R7g2: prevalidatedAboveTip reads an unknown tip as above -> RED (behaviour: truth table + pin).
BOOST_AUTO_TEST_CASE(R7_pause_bit_reads_unknown_as_not_ahead) {
    const std::string t = r4::StripComments(r4::ReadSrc("src/node/fork_manager.cpp"));
    const std::string pl = r6::Slice(t, "void ForkManager::PublishLocked()", "\nvoid ForkManager::");
    BOOST_REQUIRE(!pl.empty());
    BOOST_CHECK_MESSAGE(pl.find("m_claimedKnown && m_tipKnown && ChainWorkGreaterThan") != std::string::npos,
                        "R7a5: the pause bit needs a KNOWN claim and a KNOWN tip");
    BOOST_CHECK_MESSAGE(pl.find("(m_tipKnown && m_prevalidatedHeight > m_tipHeight)") != std::string::npos,
                        "R7a5: the prevalidated-above-tip condition needs a KNOWN tip");
    BOOST_CHECK_MESSAGE(pl.find("!m_claimedKnown || !m_tipKnown") != std::string::npos,
                        "R7a5: the metrics gauge keeps the fail-closed reading (observability only)");
}

// R7-7 (A6). The ProcessNewBlock unknown-parent producer inserts a TIMESTAMPED pending-parent entry (and does not
// refresh an existing one), so the gauge it raises expires through ExpirePendingParentRequests.
// Mutant M-R7h : the producer sets the gauge only (the bare SetHeaderForkPending(true)) -> RED.
// Mutant M-R7h2: RecordUnknownParentRequest refreshes the timestamp of an existing entry -> RED.
BOOST_AUTO_TEST_CASE(R7_unknown_parent_block_producer_expires) {
    ForkHarness h("r7a6", Shape::Testnet);
    r6::SyncedScope sc;
    const int pid = h.AddPeer(2);
    // The producer records the parent only when its GETHEADERS was queued, so the peer needs a node in the
    // connection manager the request is pushed through (SyncedScope installed it); without one the push is refused.
    BOOST_REQUIRE(NethAddNode(*g_node_context.connman, pid) != nullptr);
    CHeadersManager& hm = *h.ctx.headers_manager;
    CBlock orphan = h.MakeAt1(0x51, 121);
    orphan.hashPrevBlock = Hx(0x98);   // not in any store
    const BlockProcessResult r = h.Deliver(orphan, SmallHash(0xE1), pid);
    BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ORPHAN, "setup: the unknown-parent block is an orphan (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(ForkParentRequestTestAccess::Has(hm, Hx(0x98)), "R7a6: the unknown parent is recorded in the pending set");
    BOOST_CHECK_MESSAGE(r5::Gauge() && !r5::Flag(), "R7a6: the gauge is set, mining is not paused");
    ForkParentRequestTestAccess::Age(hm, 100);
    // A second child of the same parent does not refresh the entry.
    CBlock orphan2 = h.MakeAt1(0x53, 122);
    orphan2.hashPrevBlock = Hx(0x98);
    (void)h.Deliver(orphan2, SmallHash(0xE2), pid);
    ForkParentRequestTestAccess::Age(hm, 30);
    BOOST_CHECK_MESSAGE(hm.ExpirePendingParentRequests() == 1, "R7a6: the entry expires 130 s after the FIRST sighting (a re-send does not refresh it)");
    BOOST_CHECK_MESSAGE(!r5::Gauge() && !r5::Flag(), "R7a6: ... and the gauge clears with it");
}

// P-5. The competing-fork path of ProcessNewBlock records an unknown parent (and so raises the header fork
// signal) only when its GETHEADERS was queued. The push can be refused (the peer is gone, or its send queue is at
// the hard cap, or there is no message processor to build the request); a parent recorded without a request in
// flight would make ProcessHeaders skip its own request for that parent, from every peer, until the entry expires.
// Each arm delivers a block whose parent is unknown to a synced node, then reads the pending-parent map, the header
// signal (through the metrics gauge) and the peer's send queue. The clock is not touched: the pending entries are
// aged through the test access, and nothing runs on a thread.
// Mutant M-P5a: RecordUnknownParentRequest called whatever the request returned (the pre-fix behaviour) -> the refused arms go RED.
// Mutant M-P5b: RequestHeaders returns true on a refused push -> the refused arms go RED.
// Mutant M-P5c: the is_synced test dropped -> the not-synced arm goes RED.
// RecordForkBlock (the per-peer fork-block count) is not asserted: its counter is process-wide and decays on a
// 300 s steady clock the arm cannot set, so no arm can read it deterministically.
namespace p5 {

// Every command queued on `node`, in order; the queue is emptied.
std::vector<std::string> Drain(CNode* node) {
    std::vector<std::string> cmds;
    while (const CSerializedNetMsg* m = node->GetSendMsg()) {
        cmds.push_back(m->command);
        node->MarkBytesSent(m->data.size() - node->GetSendOffset());
    }
    return cmds;
}

size_t Count(const std::vector<std::string>& v, const char* cmd) {
    return static_cast<size_t>(std::count(v.begin(), v.end(), std::string(cmd)));
}

// Restores the process-wide send and receive bounds.
struct LimitsRestore {
    size_t send = NetBackpressure::SendBufferMaxBytes();
    size_t recv = NetBackpressure::ReceiveFloodBytes();
    ~LimitsRestore() { NetBackpressure::SetLimitsBytes(send, recv); }
};

// Queues one message charged exactly the hard cap H on `node`, so any further push is refused.
// The caller sets small bounds first, which keeps H at about 12.7 MB.
void FillToHardCap(CNode* node) {
    const size_t cap = NetBackpressure::SendHardCapBytes();
    const size_t fixed = CNode::SendMsgMemUsage(CSerializedNetMsg("x", {}));
    CSerializedNetMsg filler("x", std::vector<uint8_t>(cap - fixed, 0));
    BOOST_REQUIRE(node->PushSendMsg(std::move(filler)));
    BOOST_REQUIRE_EQUAL(node->GetSendMemUsage(), cap);
}

// The header signal lives in the process-wide ForkManager: start and end every test with it clear.
struct HeaderSignalScope {
    HeaderSignalScope() { ForkManager::GetInstance().SetHeaderForkPending(false); }
    ~HeaderSignalScope() { ForkManager::GetInstance().SetHeaderForkPending(false); }
    HeaderSignalScope(const HeaderSignalScope&) = delete;
    HeaderSignalScope& operator=(const HeaderSignalScope&) = delete;
};

// Takes the global message processor out for one scope (no request can be built) and puts it back.
struct NoMessageProcessor {
    CNetMessageProcessor* saved{g_message_processor.exchange(nullptr)};
    ~NoMessageProcessor() { g_message_processor.store(saved); }
};

// Takes the global sync coordinator out for one scope (the node is not synced) and puts it back.
struct NotSynced {
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> kept{std::move(g_node_context.sync_coordinator)};
    ~NotSynced() { g_node_context.sync_coordinator = std::move(kept); }
};

// A fresh header store (so no pending parent carries over), and the header signal cleared.
CHeadersManager& FreshHeaders(ForkHarness& h) {
    h.ctx.headers_manager = std::make_unique<CHeadersManager>();
    ForkManager::GetInstance().SetHeaderForkPending(false);
    return *h.ctx.headers_manager;
}

// Delivers a block whose parent is `parent`, an unknown hash, from `pid`.
BlockProcessResult DeliverOrphan(ForkHarness& h, const uint256& parent, uint8_t tag, int pid) {
    CBlock orphan = h.MakeAt1(tag, 300u + tag);
    orphan.hashPrevBlock = parent;
    return h.Deliver(orphan, SmallHash(tag), pid);
}

}  // namespace p5

BOOST_AUTO_TEST_CASE(P5_a_refused_parent_request_is_not_recorded) {
    ForkHarness h("p5ref", Shape::Testnet);
    r6::SyncedScope sc;
    p5::HeaderSignalScope sig;
    const uint32_t bits = h.params.genesisNBits;

    // Instrument control: the gauge follows the header signal, and starts clear.
    ForkManager::GetInstance().SetHeaderForkPending(true);
    BOOST_REQUIRE_MESSAGE(r5::Gauge(), "instrument control: raising the header signal raises the gauge");
    ForkManager::GetInstance().SetHeaderForkPending(false);
    BOOST_REQUIRE_MESSAGE(!r5::Gauge() && !r5::Flag(), "instrument control: clearing the header signal clears the gauge");

    // After a refusal, the same parent delivered by a live peer's orphan block is requested and recorded:
    // the refused request left nothing recorded to suppress it.
    auto live_peer_is_not_suppressed = [&](CHeadersManager& hm, const CBlockHeader& hdr, uint8_t octet, uint8_t tag, const char* arm) {
        const int live = sc.NewPeer(octet);
        auto node = g_node_context.connman->GetNode(live);
        BOOST_REQUIRE(static_cast<bool>(node));
        const BlockProcessResult lr = p5::DeliverOrphan(h, hdr.hashPrevBlock, tag, live);
        BOOST_REQUIRE_MESSAGE(lr == BlockProcessResult::ORPHAN, arm << ": live-peer setup, an orphan (got " << BlockProcessResultToString(lr) << ")");
        BOOST_CHECK_MESSAGE(p5::Count(p5::Drain(&*node), "getheaders") == 1u,
                            arm << ": a live peer's orphan block queues exactly one request for the parent");
        BOOST_CHECK_MESSAGE(ForkParentRequestTestAccess::Has(hm, hdr.hashPrevBlock),
                            arm << ": ... and records the parent it requested");
    };

    // (a) The delivering peer has no node: the push finds none and is refused.
    {
        CHeadersManager& hm = p5::FreshHeaders(h);
        const CBlockHeader hdr = r6::UnknownParentHeader(31, bits);
        const int pid = h.AddPeer(2);
        const BlockProcessResult r = p5::DeliverOrphan(h, hdr.hashPrevBlock, 0x61, pid);
        BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ORPHAN, "P5(a): setup, an orphan (got " << BlockProcessResultToString(r) << ")");
        BOOST_CHECK_MESSAGE(!ForkParentRequestTestAccess::Has(hm, hdr.hashPrevBlock), "P5(a): a refused request (no node) leaves the parent unrecorded");
        BOOST_CHECK_EQUAL(ForkParentRequestTestAccess::Count(hm), 0u);
        BOOST_CHECK_MESSAGE(!r5::Gauge() && !r5::Flag(), "P5(a): ... and the header fork signal clear");
        live_peer_is_not_suppressed(hm, hdr, 9, 0x64, "P5(a)");
    }

    // (b) The delivering peer's send queue is at the hard cap: the push is refused and the peer marked for disconnect.
    {
        p5::LimitsRestore limits;
        NetBackpressure::SetLimitsBytes(1000, 1000);
        CHeadersManager& hm = p5::FreshHeaders(h);
        const CBlockHeader hdr = r6::UnknownParentHeader(32, bits);
        const int pid = h.AddPeer(3);
        CNode* node = NethAddNode(*g_node_context.connman, pid);
        BOOST_REQUIRE(node != nullptr);
        p5::FillToHardCap(node);
        const BlockProcessResult r = p5::DeliverOrphan(h, hdr.hashPrevBlock, 0x62, pid);
        BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ORPHAN, "P5(b): setup, an orphan (got " << BlockProcessResultToString(r) << ")");
        BOOST_CHECK_MESSAGE(node->fDisconnect.load(), "P5(b): the push past the hard cap was attempted and refused");
        BOOST_CHECK_MESSAGE(!ForkParentRequestTestAccess::Has(hm, hdr.hashPrevBlock), "P5(b): a request refused by the hard cap leaves the parent unrecorded");
        BOOST_CHECK_EQUAL(ForkParentRequestTestAccess::Count(hm), 0u);
        BOOST_CHECK_MESSAGE(!r5::Gauge() && !r5::Flag(), "P5(b): ... and the header fork signal clear");
        BOOST_CHECK_EQUAL(p5::Count(p5::Drain(node), "getheaders"), 0u);
        live_peer_is_not_suppressed(hm, hdr, 10, 0x65, "P5(b)");
    }

    // (c) No message processor: no request can be built, so none is queued and none is recorded.
    {
        CHeadersManager& hm = p5::FreshHeaders(h);
        const CBlockHeader hdr = r6::UnknownParentHeader(33, bits);
        const int pid = h.AddPeer(4);
        CNode* node = NethAddNode(*g_node_context.connman, pid);
        BOOST_REQUIRE(node != nullptr);
        BlockProcessResult r;
        {
            p5::NoMessageProcessor none;
            r = p5::DeliverOrphan(h, hdr.hashPrevBlock, 0x63, pid);
        }
        BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ORPHAN, "P5(c): setup, an orphan (got " << BlockProcessResultToString(r) << ")");
        BOOST_CHECK_EQUAL(p5::Count(p5::Drain(node), "getheaders"), 0u);
        BOOST_CHECK_MESSAGE(!ForkParentRequestTestAccess::Has(hm, hdr.hashPrevBlock), "P5(c): with no request built the parent is unrecorded");
        BOOST_CHECK_MESSAGE(!r5::Gauge() && !r5::Flag(), "P5(c): ... and the header fork signal clear");
    }
}

BOOST_AUTO_TEST_CASE(P5_a_queued_parent_request_is_recorded_and_expires) {
    ForkHarness h("p5que", Shape::Testnet);
    r6::SyncedScope sc;
    p5::HeaderSignalScope sig;
    const uint32_t bits = h.params.genesisNBits;
    BOOST_REQUIRE_MESSAGE(!r5::Gauge() && !r5::Flag(), "setup: the header signal starts clear");

    // (a) A live send path on a synced node: the GETHEADERS is queued, the parent recorded, the signal raised, and
    // the expiry after the timeout clears both.
    {
        CHeadersManager& hm = p5::FreshHeaders(h);
        const CBlockHeader hdr = r6::UnknownParentHeader(41, bits);
        const int pid = h.AddPeer(2);
        CNode* node = NethAddNode(*g_node_context.connman, pid);
        BOOST_REQUIRE(node != nullptr);
        const BlockProcessResult r = p5::DeliverOrphan(h, hdr.hashPrevBlock, 0x71, pid);
        BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ORPHAN, "P5(a): setup, an orphan (got " << BlockProcessResultToString(r) << ")");
        BOOST_CHECK_EQUAL(p5::Count(p5::Drain(node), "getheaders"), 1u);
        BOOST_CHECK_MESSAGE(ForkParentRequestTestAccess::Has(hm, hdr.hashPrevBlock), "P5q(a): a queued request records the parent");
        BOOST_CHECK_EQUAL(ForkParentRequestTestAccess::Count(hm), 1u);
        BOOST_CHECK_MESSAGE(r5::Gauge() && !r5::Flag(), "P5q(a): ... raises the header signal (the gauge), and never pauses mining");

        ForkParentRequestTestAccess::Age(hm, CHeadersManager::FORK_PARENT_REQUEST_TIMEOUT_SECS - 10);
        BOOST_CHECK_EQUAL(hm.ExpirePendingParentRequests(), 0u);
        BOOST_CHECK_EQUAL(ForkParentRequestTestAccess::Count(hm), 1u);
        BOOST_CHECK_MESSAGE(r5::Gauge(), "P5q(a): before the timeout the entry and the signal stay");
        ForkParentRequestTestAccess::Age(hm, 20);
        BOOST_CHECK_EQUAL(hm.ExpirePendingParentRequests(), 1u);
        BOOST_CHECK_EQUAL(ForkParentRequestTestAccess::Count(hm), 0u);
        BOOST_CHECK_MESSAGE(!r5::Gauge() && !r5::Flag(), "P5q(a): after the timeout the expiry clears the map and the signal");
    }

    // (b) A node that is not synced queues the request but records nothing: startup orphans are not a fork.
    {
        CHeadersManager& hm = p5::FreshHeaders(h);
        const CBlockHeader hdr = r6::UnknownParentHeader(42, bits);
        const int pid = h.AddPeer(3);
        CNode* node = NethAddNode(*g_node_context.connman, pid);
        BOOST_REQUIRE(node != nullptr);
        p5::NotSynced notSynced;
        const BlockProcessResult r = p5::DeliverOrphan(h, hdr.hashPrevBlock, 0x72, pid);
        BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ORPHAN, "P5(b): setup, an orphan (got " << BlockProcessResultToString(r) << ")");
        BOOST_CHECK_MESSAGE(p5::Count(p5::Drain(node), "getheaders") == 1u, "P5q(b): the request is still queued while not synced");
        BOOST_CHECK_MESSAGE(!ForkParentRequestTestAccess::Has(hm, hdr.hashPrevBlock), "P5q(b): ... but a node that is not synced records no parent");
        BOOST_CHECK_MESSAGE(!r5::Gauge() && !r5::Flag(), "P5q(b): ... and raises no signal");
    }
}

// R7-8 (B). OnDeepRollback clears only a cooldown AT OR ABOVE the rollback target; one at a lower point is about
// a fork our chain keeps.
// Mutant M-R7i : the clear is unconditional again -> RED.
// Mutant M-R7i2: the bound is inverted (point <= forkPoint) -> RED.
BOOST_AUTO_TEST_CASE(R7_deep_rollback_clears_only_cooldowns_at_or_above_the_target) {
    ForkHarness h("r7b", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::ExcessiveMismatches, "r7b point 0").Cancelled());
    BOOST_REQUIRE(ForkManagerTestAccess::CooldownSet(fm));
    fm.OnDeepRollback(h.ctx, 1, Hx(0x71));   // target point 1 > cooldown point 0
    BOOST_CHECK_MESSAGE(ForkManagerTestAccess::CooldownSet(fm), "R7b: a cooldown BELOW the rollback target survives");
    fm.OnDeepRollback(h.ctx, 0, h.genesisHash);   // target point 0 == cooldown point 0
    BOOST_CHECK_MESSAGE(!ForkManagerTestAccess::CooldownSet(fm), "R7b: a cooldown AT the rollback target is cleared");
    auto B = fm.CreateForkCandidate(h.ctx, Hx(0xF3), 2, 2, 4, {}).fork;
    BOOST_REQUIRE(B != nullptr);
    BOOST_REQUIRE(fm.CancelFork(h.ctx, B, CancelReason::ExcessiveMismatches, "r7b point 2").Cancelled());
    BOOST_REQUIRE(ForkManagerTestAccess::CooldownSet(fm));
    fm.OnDeepRollback(h.ctx, 1, Hx(0x71));   // target point 1 < cooldown point 2
    BOOST_CHECK_MESSAGE(!ForkManagerTestAccess::CooldownSet(fm), "R7b: a cooldown ABOVE the rollback target is cleared");
}

// Fold R7d -- the fork timeout is the liveness backstop of the mining pause, so it must run on EVERY Tick,
// ahead of every early return (zero peers, headers not ahead, backoff, initial header request).
// The helper is the cancel; Tick calls it once, first. Arms: (a) the helper cancels a timed-out candidate
// and leaves a fresh one; (b) a real Tick() in the "headers not ahead" state cancels it; (c) a real Tick()
// in the "zero peers" state (headers ahead, no peer manager) cancels it; (d) source pin: the call sits in
// Tick() before the first `return;`, and is NOT in DownloadBlocks.
// Mutant M-R7d1: the call moved back into DownloadBlocks -> (b),(c),(d) RED.
// Mutant M-R7d2: the call deleted -> (a)... (b),(c),(d) RED.
BOOST_AUTO_TEST_CASE(R7d_fork_timeout_runs_every_tick_ahead_of_early_returns) {
    ForkHarness h("r7d", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    h.ctx.headers_manager = std::make_unique<CHeadersManager>();
    h.ctx.block_fetcher = std::make_unique<CBlockFetcher>(h.ctx.peer_manager.get());
    CIbdCoordinator ibd(g_chainstate, h.ctx);
    auto age = [](const std::shared_ptr<ForkCandidate>& f) {
        f->SetLastBlockTimeForTest(std::chrono::steady_clock::now() - std::chrono::seconds(f->GetTimeoutSeconds() + 1));
    };

    // (a) the helper itself.
    {
        auto A = h.StartFork(3, {});
        IbdForkTimeoutTestAccess::Check(ibd);
        BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R7d(a): a fresh candidate is not cancelled by the helper");
        age(A);
        IbdForkTimeoutTestAccess::Check(ibd);
        BOOST_CHECK_MESSAGE(!ForkActive(), "R7d(a): a timed-out candidate is cancelled by the helper");
        fm.OperatorReset(h.ctx, "r7d (a)");
    }
    // (b) Tick in the "headers not ahead of the chain" early-return state (empty header store, header 0 <= chain).
    {
        BOOST_REQUIRE(h.ctx.headers_manager->GetBestHeight() <= g_chainstate.GetHeight());
        auto B = h.StartFork(3, {});
        BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B, "R7d(b): precondition, the candidate is active");
        ibd.Tick();
        BOOST_CHECK_MESSAGE(fm.GetActiveFork() == B, "R7d(b): a fresh candidate survives a Tick");
        age(B);
        ibd.Tick();
        BOOST_CHECK_MESSAGE(!ForkActive(), "R7d(b): a timed-out candidate is cancelled by a Tick with header_height <= chain_height");
        fm.OperatorReset(h.ctx, "r7d (b)");
    }
    // (c) Tick in the "zero peers" early-return state: headers ahead of the chain, no connected peer.
    {
        // A checkpoint above height 1 lets the header store file a PoW-less header below it (as block_release_hash_match_tests does).
        { uint256 sentinel; std::memset(sentinel.data, 0xEE, 32); h.params.checkpoints.emplace_back(100, sentinel); }
        CBlock b1 = h.MakeAt1(0x71, 7101);
        BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {b1}), "R7d(c): header at height 1 accepted");
        BOOST_REQUIRE(h.ctx.headers_manager->GetBestHeight() > g_chainstate.GetHeight());
        BOOST_REQUIRE(!h.ctx.peer_manager || h.ctx.peer_manager->GetConnectionCount() == 0);
        auto C = h.StartFork(3, {});
        age(C);
        ibd.Tick();
        BOOST_CHECK_MESSAGE(!ForkActive(), "R7d(c): a timed-out candidate is cancelled by a Tick with zero peers");
        fm.OperatorReset(h.ctx, "r7d (c)");
    }
    // (d) source pin.
    {
        const std::string t = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
        const std::string tick = r6::Slice(t, "void CIbdCoordinator::Tick()", "\nvoid CIbdCoordinator::");
        const std::string dl = r6::Slice(t, "void CIbdCoordinator::DownloadBlocks(", "\nbool CIbdCoordinator::FetchBlocks(");
        BOOST_REQUIRE_MESSAGE(!tick.empty() && !dl.empty(), "R7d(d): could not slice Tick / DownloadBlocks");
        const size_t call = tick.find("CheckActiveForkTimeout()");
        BOOST_CHECK_MESSAGE(call != std::string::npos, "R7d(d): Tick calls CheckActiveForkTimeout");
        // The only `return;` ahead of the call is the "no headers_manager / block_fetcher" guard the helper depends on.
        size_t retsBefore = 0;
        for (size_t p = tick.find("return;"); p != std::string::npos && p < call; p = tick.find("return;", p + 1)) ++retsBefore;
        BOOST_CHECK_MESSAGE(call != std::string::npos && retsBefore == 1 && tick.find("!m_node_context.block_fetcher") < call,
                            "R7d(d): the Tick call is past the component guard and ahead of every other return; (returns before it: " << retsBefore << ")");
        size_t occurrences = 0;
        for (size_t p = t.find("CheckActiveForkTimeout()"); p != std::string::npos; p = t.find("CheckActiveForkTimeout()", p + 1)) ++occurrences;
        BOOST_CHECK_MESSAGE(occurrences == 2, "R7d(d): exactly one call site plus the definition (found " << occurrences << ")");
        BOOST_CHECK_MESSAGE(dl.find("CancelIfTimedOut") == std::string::npos &&
                            dl.find("CheckActiveForkTimeout") == std::string::npos,
                            "R7d(d): DownloadBlocks no longer runs the timeout");
    }
}

// Fold R7e (Q2 + Q5) -- the tick's tip republish and the F7 expiry run on EVERY Tick, ahead of every early
// return. Arms: (a) a real Tick() with header_height <= chain_height republishes a tip that moved at a
// non-publishing site (the stale pause drops); (b) the same state expires a withheld parent request;
// (c) source pin: both calls sit in Tick() after the fork-timeout call and before the first DownloadBlocks
// call, and DownloadBlocks no longer names them.
// Mutant M-R7e1: the two calls moved back into DownloadBlocks -> (a),(b),(c) RED.
BOOST_AUTO_TEST_CASE(R7e_tip_republish_and_f7_expiry_run_every_tick) {
    ForkHarness h("r7e1", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    r6::SyncedScope sc;
    h.ctx.headers_manager = std::make_unique<CHeadersManager>();
    h.ctx.block_fetcher = std::make_unique<CBlockFetcher>(h.ctx.peer_manager.get());
    CIbdCoordinator ibd(g_chainstate, h.ctx);
    // (a) a staged candidate pauses mining on a stale (height 0) tip; the real tip then moves with no publish.
    fm.OnTipAdvanced(r6::Work(10), 0);
    auto A = fm.CreateForkCandidate(h.ctx, Hx(0xF0), 0, 0, 3, {}, r6::Work(50)).fork;
    BOOST_REQUIRE(A != nullptr);
    CBlock good = h.MakeAt1(0x21, 7501);
    BOOST_REQUIRE(r5::Stage(h, A, good, SmallHash(0x75), 1));
    BOOST_REQUIRE_MESSAGE(r5::Flag(), "R7e(a): precondition, the prevalidated block above the tip pauses mining");
    {
        CBlock moved = h.MakeAt1(0x23, 7502);
        auto t1 = std::make_unique<CBlockIndex>(moved);
        t1->phashBlock = SmallHash(0x76);
        t1->pprev = h.pGenesis;
        t1->nHeight = 1;
        t1->nChainWork = r6::Work(20);
        t1->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw1 = t1.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(SmallHash(0x76), std::move(t1)));
        g_chainstate.SetTipForTest(raw1);   // the tip moves; nothing publishes
    }
    BOOST_CHECK_MESSAGE(r5::Flag(), "R7e(a): the pause is stale until something republishes");
    BOOST_REQUIRE(h.ctx.headers_manager->GetBestHeight() <= g_chainstate.GetHeight());
    ibd.Tick();
    BOOST_CHECK_MESSAGE(!r5::Flag(), "R7e(a): a Tick with header_height <= chain_height republishes the tip (pause drops)");
    BOOST_REQUIRE(fm.CancelFork(h.ctx, A, CancelReason::Operator, "r7e(a)").Cancelled());
    // (b) the F7 expiry runs in the same state.
    const int pid = sc.NewPeer(7);
    CHeadersManager& hm = *h.ctx.headers_manager;
    (void)pid;
    hm.RecordUnknownParentRequest(r6::UnknownParentHeader(1, h.params.genesisNBits).hashPrevBlock);
    BOOST_REQUIRE_MESSAGE(ForkParentRequestTestAccess::Count(hm) == 1, "R7e(b): precondition, one pending parent request");
    BOOST_REQUIRE(hm.GetBestHeight() <= g_chainstate.GetHeight());
    ForkParentRequestTestAccess::Age(hm, 121);
    ibd.Tick();
    BOOST_CHECK_MESSAGE(ForkParentRequestTestAccess::Count(hm) == 0, "R7e(b): a Tick with header_height <= chain_height expires the stale parent request");
    // (c) source pin.
    {
        const std::string t = r4::StripComments(r4::ReadSrc("src/node/ibd_coordinator.cpp"));
        const std::string tick = r6::Slice(t, "void CIbdCoordinator::Tick()", "\nvoid CIbdCoordinator::");
        const std::string dl = r6::Slice(t, "void CIbdCoordinator::DownloadBlocks(", "\nbool CIbdCoordinator::FetchBlocks(");
        BOOST_REQUIRE_MESSAGE(!tick.empty() && !dl.empty(), "R7e(c): could not slice Tick / DownloadBlocks");
        const size_t to = tick.find("CheckActiveForkTimeout()");
        const size_t pub = tick.find("PublishTipFromChainstate()");
        const size_t exp = tick.find("ExpirePendingParentRequests()");
        const size_t dlcall = tick.find("DownloadBlocks(");
        BOOST_CHECK_MESSAGE(to != std::string::npos && pub != std::string::npos && exp != std::string::npos && to < pub && pub < exp,
                            "R7e(c): Tick runs timeout, then publish, then expiry");
        size_t retsBetween = 0;
        if (to != std::string::npos && exp != std::string::npos)
            for (size_t p = tick.find("return;", to); p != std::string::npos && p < exp; p = tick.find("return;", p + 1)) ++retsBetween;
        BOOST_CHECK_MESSAGE(retsBetween == 0 && (dlcall == std::string::npos || exp < dlcall),
                            "R7e(c): no return and no DownloadBlocks call between the timeout and the expiry (returns: " << retsBetween << ")");
        BOOST_CHECK_MESSAGE(dl.find("PublishTipFromChainstate") == std::string::npos && dl.find("ExpirePendingParentRequests") == std::string::npos,
                            "R7e(c): DownloadBlocks no longer republishes or expires");
        size_t pubCalls = 0, expCalls = 0;
        for (size_t p = t.find("PublishTipFromChainstate()"); p != std::string::npos; p = t.find("PublishTipFromChainstate()", p + 1)) ++pubCalls;
        for (size_t p = t.find("ExpirePendingParentRequests()"); p != std::string::npos; p = t.find("ExpirePendingParentRequests()", p + 1)) ++expCalls;
        BOOST_CHECK_MESSAGE(pubCalls == 1 && expCalls == 1, "R7e(c): exactly one call of each (" << pubCalls << "," << expCalls << ")");
    }
}

// Fold R7e (Q4c) -- a hash-matched header with a body that does not commit to it is refused BEFORE any
// verdict is written: no PREVALIDATED commit, no stamp refresh, the slot is dropped (Transient). A body
// that commits is the positive control.
// Mutant M-R7e2: the body-binding check deleted -> the junk body commits and stamps -> RED.
// Mutant M-R7e3: the check inverted -> the matching body is refused -> RED at the control.
BOOST_AUTO_TEST_CASE(R7e_junk_body_neither_commits_nor_refreshes_the_stamp) {
    ForkHarness h("r7e2", Shape::Testnet);
    ForkManager& fm = ForkManager::GetInstance();
    auto A = h.StartFork(3, {});
    const auto old = std::chrono::steady_clock::now() - std::chrono::seconds(A->GetTimeoutSeconds() + 1);
    A->SetLastBlockTimeForTest(old);
    BOOST_REQUIRE(A->IsTimedOut());
    CBlock junk = h.MakeAt1(0x21, 7601);
    junk.hashMerkleRoot.data[0] ^= 0x01;   // the header no longer commits to the body
    {
        std::string err;
        BOOST_REQUIRE_MESSAGE(!BlockBodyCommitsToItsHeader(junk, err), "setup: the mismatched body does not commit");
    }
    BOOST_REQUIRE(A->AddBlock(junk, SmallHash(0x77), 1));
    uint256 sh;
    std::string why;
    const StagedVerdict v = fm.PreValidateStagedBlock(A, 1, h.db, sh, why);
    BOOST_CHECK_MESSAGE(v == StagedVerdict::RejectedTransient, "R7e(q4c): a junk body is a Transient refusal");
    BOOST_CHECK_MESSAGE(!A->HasBlockAtHeight(1), "R7e(q4c): the junk slot is dropped");
    BOOST_CHECK_MESSAGE(A->GetBlockStatus(1) != ForkBlockStatus::PREVALIDATED, "R7e(q4c): nothing is committed PREVALIDATED");
    BOOST_CHECK_MESSAGE(A->IsTimedOut(), "R7e(q4c): the junk body did not refresh the timeout stamp");
    BOOST_CHECK_MESSAGE(fm.GetActiveFork() == A, "R7e(q4c): the candidate itself survives");
    // Positive control: a body that commits is committed and stamps.
    CBlock good = h.MakeAt1(0x23, 7602);
    BOOST_REQUIRE(A->AddBlock(good, SmallHash(0x78), 1));
    BOOST_CHECK_MESSAGE(fm.PreValidateStagedBlock(A, 1, h.db, sh, why) == StagedVerdict::Passed, "R7e(q4c): a committing body pre-validates: " << why);
    BOOST_CHECK_MESSAGE(A->GetBlockStatus(1) == ForkBlockStatus::PREVALIDATED && !A->IsTimedOut(),
                        "R7e(q4c): ... is committed PREVALIDATED and refreshes the stamp");
}

BOOST_AUTO_TEST_SUITE_END()
#pragma GCC diagnostic pop
