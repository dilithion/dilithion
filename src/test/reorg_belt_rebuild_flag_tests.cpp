// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// F-2 FOLD KAT — the reorg-depth belt in the AUTOMATIC IBD/fork-recovery path
// must route a refused >cap fork to the CONSUMED rebuild flow.
//
// Background (SECURITY-ecosystem-2026-08 FINAL_PASS §F-2): the belt in
// CIbdCoordinator::AttemptForkRecovery refused a fork deeper than
// Consensus::MAX_REORG_DEPTH and set a coordinator-local `m_requires_reindex`
// flag whose getter had ZERO production callers — every production
// RequiresReindex() reader is g_chainstate's (CChainState::m_requiresReindex),
// a DIFFERENT flag. So the belt's "route to the operator-gated rebuild flow"
// was a phantom: the node stayed on its shorter chain with no automatic
// recovery. The fix routes the refusal through the SAME consumed mechanism the
// in-band ActivateBestChain depth-cap site uses:
// m_chainstate.FlagChainRebuild(DepthRejection), which sets
// CChainState::m_chain_needs_rebuild — polled every main-loop tick by
// Dilithion::MaybeTriggerChainRebuild. (The suspenders — DisconnectToHeight's
// allowDeep=false cap — remain the load-bearing defense and are NOT touched.)
//
// These KATs drive the REAL private belt end-to-end (via the test-only
// IbdReorgBeltTestAccess friend) and assert on the flag PRODUCTION reads.
//
// Mutation control (verify-the-verifier): revert the belt's
//   m_chainstate.FlagChainRebuild(CChainState::ChainRebuildReason::DepthRejection)
// back to the old write-only `m_requires_reindex = true` and
// `belt_deep_fork_flags_depth_rejection` REDDENS — NeedsChainRebuild() stays
// false. The negative-control case (`no_belt_no_flag_when_fork_point_invalid`)
// proves the positive assertion is not green-by-construction: when the belt
// never runs, the flag is never set.

#include <boost/test/unit_test.hpp>
#include <test/slot_clock_violation_fixture.h>

#include <consensus/chain.h>
#include <consensus/params.h>        // Consensus::MAX_REORG_DEPTH
#include <core/chainparams.h>
#include <core/node_context.h>
#include <node/block_index.h>
#include <node/ibd_coordinator.h>
#include <primitives/block.h>
#include <uint256.h>

// NodeContext holds unique_ptr members whose complete types are needed wherever
// a NodeContext is default-constructed/destructed. Mirror the include set that
// ibd_coordinator_tests.cpp uses to construct one, plus blockencodings.h for the
// PartiallyDownloadedBlock held inside NodeContext::partial_blocks.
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
#include <node/blockchain_storage.h>   // default_verifier_* cases: a real CBlockchainDB
#include <consensus/pow.h>             // GetNextWorkRequired / CheckProofOfWork / IsValidPoWTarget

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <random>
#include <sstream>

// TEST-ONLY accessor. Friended by BOTH CIbdCoordinator (to call the private
// AttemptForkRecovery deep-fork belt) and CHeadersManager (to seed the private
// height index so FindForkPoint yields a deeper-than-cap fork). Declared at
// global scope to match the `friend struct IbdReorgBeltTestAccess;` in each
// production header. No production code names this struct.
struct IbdReorgBeltTestAccess {
    static bool DriveForkRecovery(CIbdCoordinator& c, int chain_height,
                                  int header_height, ForkRecoveryReason reason) {
        return c.AttemptForkRecovery(chain_height, header_height, reason);
    }
    static void SeedHeightIndex(CHeadersManager& hm, const uint256& hash, int height) {
        hm.AddToHeightIndex(hash, height);
    }
    // 2026-09-02 (R2-1): inject the backing-block verifier. The belt's LOGIC is what a
    // unit test can pin ("every height off-chain, non-invalid, data-backed AND verified");
    // the real verifier (CheckVDFProof / CheckProofOfWork on stored bytes) is exercised
    // by the from-genesis runtime sync and the twin-block probe, not here.
    static void SetVerifier(CIbdCoordinator& c, std::function<bool(CBlockIndex*)> fn) {
        c.m_backing_block_verifier = std::move(fn);
    }
    // The REAL check (no seam) and the memoised entry point, for the
    // default_verifier_* / verifier_memo_* cases below.
    static bool DefaultVerify(CIbdCoordinator& c, CBlockIndex* p) { return c.DefaultVerifyBackingBlock(p); }
    static bool Verify(CIbdCoordinator& c, CBlockIndex* p) { return c.VerifyBackingBlock(p); }
};

namespace {

// Distinct non-null block hash per height (tag byte 0xC0 keeps it non-genesis-null
// and distinct from the divergent-hash tag below).
uint256 HashForHeight(int h) {
    uint256 x;
    std::memset(x.data, 0, 32);
    x.data[0] = static_cast<uint8_t>(h & 0xFF);
    x.data[1] = static_cast<uint8_t>((h >> 8) & 0xFF);
    x.data[2] = 0xC0;
    return x;
}

// A single header at a height that is guaranteed NOT to equal HashForHeight(h)
// (different tag byte) — used to inject the divergence FindForkPoint detects.
uint256 DivergentHashForHeight(int h) {
    uint256 x = HashForHeight(h);
    x.data[2] = 0xDD;  // != 0xC0 => never equal to any HashForHeight(*)
    return x;
}

// Build an in-memory validated active chain of heights 0..N on `cs`. Height 0 is
// `genesisHash` (so it can match — or, for the negative control, deliberately
// mismatch — the headers manager's seeded genesis); heights >=1 use
// HashForHeight. NO CBlockchainDB is required: the belt returns before any
// disconnect, and FindForkPoint / GetChainSnapshot walk the in-memory index only.
bool BuildInMemoryChain(CChainState& cs, int N, const uint256& genesisHash) {
    CBlockIndex* parent = nullptr;
    for (int h = 0; h <= N; ++h) {
        const uint256 hh = (h == 0) ? genesisHash : HashForHeight(h);

        auto idx = std::make_unique<CBlockIndex>();
        idx->pprev = parent;
        idx->nHeight = h;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        idx->phashBlock = hh;
        std::memset(idx->nChainWork.data, 0, 32);
        idx->nChainWork.data[0] = static_cast<uint8_t>(h & 0xFF);
        idx->nChainWork.data[1] = static_cast<uint8_t>((h >> 8) & 0xFF);

        if (!cs.AddBlockIndex(hh, std::move(idx))) return false;
        parent = cs.GetBlockIndex(hh);
        if (parent == nullptr) return false;
    }
    cs.SetTip(parent);
    return true;
}

// 2026-09-02 (audit P2P-1 / CON-3): seed a COMPETING branch that we have actually
// received and stored — heights `from+1 .. to`, each with an OFF-CHAIN, data-backed,
// non-invalid CBlockIndex entry (hash = DivergentHashForHeight(h)) chained from the
// fork-point block, AND the matching header in the headers manager's height index so
// FindForkPoint still sees the divergence. Off-chain means: pnext == nullptr, not the
// tip, and IsOnMainChain() false. The fork-point block's own pnext is re-asserted to
// the LOCAL successor afterwards in case AddBlockIndex wires parent->pnext.
void SeedBlockBackedCompetingBranch(CChainState& cs, CHeadersManager& hm, int from, int to) {
    CBlockIndex* localFork = cs.GetBlockIndex(HashForHeight(from));
    CBlockIndex* localNext = cs.GetBlockIndex(HashForHeight(from + 1));
    BOOST_REQUIRE_MESSAGE(localFork != nullptr, "fork-point block must exist on the local chain");
    CBlockIndex* parent = localFork;
    for (int h = from + 1; h <= to; ++h) {
        const uint256 hh = DivergentHashForHeight(h);
        auto idx = std::make_unique<CBlockIndex>();
        idx->pprev = parent;
        idx->pnext = nullptr;
        idx->nHeight = h;
        idx->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS | CBlockIndex::BLOCK_HAVE_DATA;
        idx->phashBlock = hh;
        std::memset(idx->nChainWork.data, 0, 32);
        idx->nChainWork.data[0] = static_cast<uint8_t>(h & 0xFF);
        idx->nChainWork.data[1] = static_cast<uint8_t>((h >> 8) & 0xFF);
        idx->nChainWork.data[2] = 0xDD;   // distinct from the local chain's work
        BOOST_REQUIRE_MESSAGE(cs.AddBlockIndex(hh, std::move(idx)),
                              "AddBlockIndex must accept the off-chain entry at height " << h);
        parent = cs.GetBlockIndex(hh);
        BOOST_REQUIRE(parent != nullptr);
        parent->pnext = nullptr;                    // stays OFF the active chain
        IbdReorgBeltTestAccess::SeedHeightIndex(hm, hh, h);
    }
    // The local chain must still be the local chain.
    localFork->pnext = localNext;
}

// Checkpoint-free Regtest params installed as g_chainParams, auto-restored. The
// headers manager reads g_chainParams at construction (to seed its genesis), so
// this fixture must be live BEFORE the manager is built in each test body.
struct BeltParamsFixture {
    Dilithion::ChainParams params;
    Dilithion::ChainParams* saved{nullptr};
    BeltParamsFixture() : params(Dilithion::ChainParams::Regtest()) {
        params.checkpoints.clear();
        saved = Dilithion::g_chainParams;
        Dilithion::g_chainParams = &params;
    }
    ~BeltParamsFixture() { Dilithion::g_chainParams = saved; }
};

constexpr int kTip = 200;
constexpr int kForkPoint = 100;  // fork_depth = kTip - kForkPoint = 100 (> cap 60)

}  // namespace

BOOST_FIXTURE_TEST_SUITE(reorg_belt_rebuild_flag_tests, SlotClockViolationFixture)

// PRIMARY (F-2): a > MAX_REORG_DEPTH fork refused by the AttemptForkRecovery belt
// must set the CONSUMED rebuild flag (NeedsChainRebuild) with cause DepthRejection
// — the flag the node main loop actually polls. Mutation control: revert the belt
// to the write-only m_requires_reindex and this REDDENS.
BOOST_FIXTURE_TEST_CASE(belt_deep_fork_flags_depth_rejection, BeltParamsFixture) {
    NodeContext ctx;
    ctx.headers_manager = std::make_unique<CHeadersManager>();

    // Match the manager's seeded genesis so FindForkPoint's Step-1 genesis check
    // passes and last_common_height can advance to the fork point.
    auto genesis = ctx.headers_manager->GetHeadersAtHeight(0);
    BOOST_REQUIRE_MESSAGE(!genesis.empty(),
        "headers manager must seed a genesis at height 0");
    const uint256 genesisHash = genesis[0];

    CChainState cs;
    ctx.chainstate = &cs;
    BOOST_REQUIRE(BuildInMemoryChain(cs, kTip, genesisHash));
    BOOST_REQUIRE_EQUAL(cs.GetHeight(), kTip);

    // Seed a MATCHING single header at the fork point and a DIVERGENT header at every
    // height above it through the full claimed depth => FindForkPoint returns
    // kForkPoint, so fork_depth = kTip - kForkPoint = 100 (> MAX_REORG_DEPTH).
    IbdReorgBeltTestAccess::SeedHeightIndex(
        *ctx.headers_manager, HashForHeight(kForkPoint), kForkPoint);
    // 2026-09-02 (audit P2P-1 / CON-3): the belt now requires BLOCK evidence for the
    // whole depth beyond the cap before it will flag a rebuild — a competing branch
    // that exists only as headers may not trigger a chain-state wipe. So the
    // legitimate deep fork this test models must be one we have actually received
    // and stored: give every height kForkPoint+1 .. kForkPoint+MAX_REORG_DEPTH+1 an
    // OFF-CHAIN, data-backed, non-invalid block-index entry (pnext == nullptr, so
    // IsOnMainChain() is false; not the tip; BLOCK_HAVE_DATA set).
    SeedBlockBackedCompetingBranch(cs, *ctx.headers_manager,
                                   kForkPoint, kForkPoint + Consensus::MAX_REORG_DEPTH + 1);

    CIbdCoordinator coordinator(cs, ctx);
    // These synthetic index entries have no bytes in any db; the stub says "verified"
    // so this case tests the belt's routing with fully-verified evidence.
    IbdReorgBeltTestAccess::SetVerifier(coordinator, [](CBlockIndex*) { return true; });

    // Precondition: a fresh chainstate is NOT flagged (guards green-by-absence —
    // the assertion below can only pass because the belt set the flag).
    BOOST_REQUIRE(!cs.NeedsChainRebuild());

    const bool proceeded = IbdReorgBeltTestAccess::DriveForkRecovery(
        coordinator, kTip, kTip, ForkRecoveryReason::LAYER1_TIP_MISMATCH);

    // The belt refuses the deep disconnect (returns false) ...
    BOOST_CHECK_MESSAGE(!proceeded,
        "a > MAX_REORG_DEPTH fork must be REFUSED by the belt (return false)");
    // ... and routes to the CONSUMED rebuild path — the flag production reads.
    BOOST_CHECK_MESSAGE(cs.NeedsChainRebuild(),
        "a BLOCK-BACKED refused deep fork must set the CONSUMED rebuild flag "
        "(NeedsChainRebuild), not the removed write-only phantom");
    BOOST_CHECK_MESSAGE(
        cs.GetChainRebuildReason() == CChainState::ChainRebuildReason::DepthRejection,
        "rebuild cause must be DepthRejection (legitimate deep fork); got "
        << static_cast<uint32_t>(cs.GetChainRebuildReason()));
}

// 2026-09-02 (audit P2P-1 / CON-3) — the case the guard exists for. Same deep fork,
// but the competing branch is HEADERS ONLY: nothing above the fork point has a
// stored block. Until this change the belt flagged a rebuild here — and the flag
// is consumed by the main loop as a chain-state wipe on the next start, with no
// consent gate. Header evidence is peer-supplied and (on VDF) unverified at the
// header layer, so a branch we have not downloaded a single block of must NOT be
// allowed to cost the node its chain. Mutation control: remove the block-evidence
// guard in AttemptForkRecovery and this REDDENS (NeedsChainRebuild becomes true).
BOOST_FIXTURE_TEST_CASE(belt_deep_fork_on_header_only_evidence_does_not_flag, BeltParamsFixture) {
    NodeContext ctx;
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    auto genesis = ctx.headers_manager->GetHeadersAtHeight(0);
    BOOST_REQUIRE(!genesis.empty());
    const uint256 genesisHash = genesis[0];

    CChainState cs;
    ctx.chainstate = &cs;
    BOOST_REQUIRE(BuildInMemoryChain(cs, kTip, genesisHash));

    // Exactly the pre-change fixture: a matching header at the fork point and a
    // divergent header one above it. No block-index entry for the divergent side.
    IbdReorgBeltTestAccess::SeedHeightIndex(
        *ctx.headers_manager, HashForHeight(kForkPoint), kForkPoint);
    IbdReorgBeltTestAccess::SeedHeightIndex(
        *ctx.headers_manager, DivergentHashForHeight(kForkPoint + 1), kForkPoint + 1);

    CIbdCoordinator coordinator(cs, ctx);
    BOOST_REQUIRE(!cs.NeedsChainRebuild());

    const bool proceeded = IbdReorgBeltTestAccess::DriveForkRecovery(
        coordinator, kTip, kTip, ForkRecoveryReason::LAYER1_TIP_MISMATCH);

    BOOST_CHECK_MESSAGE(!proceeded,
        "the belt must still refuse the deep disconnect (return false)");
    BOOST_CHECK_MESSAGE(!cs.NeedsChainRebuild(),
        "a deep fork known ONLY from headers must NOT flag a chain-state rebuild — "
        "the node keeps its chain and keeps fetching blocks");
}

// 2026-09-02 — DISCRIMINATOR for "full depth", not "any one block". A single stored
// side-block at fork_point+1 with forged headers above it must not satisfy the guard;
// the first cut of the guard accepted any one data-backed block at any scanned height
// (and, worse, was satisfied by the node's OWN block at that height). Mutation
// control: weaken the guard to "any one height backed" and this REDDENS.
BOOST_FIXTURE_TEST_CASE(belt_partially_backed_branch_does_not_flag, BeltParamsFixture) {
    NodeContext ctx;
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    auto genesis = ctx.headers_manager->GetHeadersAtHeight(0);
    BOOST_REQUIRE(!genesis.empty());
    const uint256 genesisHash = genesis[0];

    CChainState cs;
    ctx.chainstate = &cs;
    BOOST_REQUIRE(BuildInMemoryChain(cs, kTip, genesisHash));

    IbdReorgBeltTestAccess::SeedHeightIndex(
        *ctx.headers_manager, HashForHeight(kForkPoint), kForkPoint);
    // ONE real off-chain block at fork_point+1 ...
    SeedBlockBackedCompetingBranch(cs, *ctx.headers_manager, kForkPoint, kForkPoint + 1);
    // ... and headers only for the rest of the claimed depth.
    for (int h = kForkPoint + 2; h <= kForkPoint + Consensus::MAX_REORG_DEPTH + 1; ++h) {
        IbdReorgBeltTestAccess::SeedHeightIndex(*ctx.headers_manager, DivergentHashForHeight(h), h);
    }

    CIbdCoordinator coordinator(cs, ctx);
    IbdReorgBeltTestAccess::SetVerifier(coordinator, [](CBlockIndex*) { return true; });
    BOOST_REQUIRE(!cs.NeedsChainRebuild());

    const bool proceeded = IbdReorgBeltTestAccess::DriveForkRecovery(
        coordinator, kTip, kTip, ForkRecoveryReason::LAYER1_TIP_MISMATCH);

    BOOST_CHECK_MESSAGE(!proceeded, "the belt must still refuse (return false)");
    BOOST_CHECK_MESSAGE(!cs.NeedsChainRebuild(),
        "one stored side-block plus forged headers must NOT flag a rebuild — block "
        "evidence is required for the FULL depth beyond the cap");
}

// 2026-09-02 (review R2, test lens F) — the ALL-BUT-ONE discriminator. The
// partially-backed case above only distinguishes "any one block" from "full depth";
// a guard weakened to "at least k blocks, 2<=k<=60" would pass it. This case backs
// every height except the LAST one in the scanned range: exactly full-depth minus
// one. Mutation control: weaken the guard to any k<=60 and this REDDENS.
BOOST_FIXTURE_TEST_CASE(belt_all_but_one_height_backed_does_not_flag, BeltParamsFixture) {
    NodeContext ctx;
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    auto genesis = ctx.headers_manager->GetHeadersAtHeight(0);
    BOOST_REQUIRE(!genesis.empty());
    const uint256 genesisHash = genesis[0];

    CChainState cs;
    ctx.chainstate = &cs;
    BOOST_REQUIRE(BuildInMemoryChain(cs, kTip, genesisHash));

    IbdReorgBeltTestAccess::SeedHeightIndex(
        *ctx.headers_manager, HashForHeight(kForkPoint), kForkPoint);
    // Backed for fork_point+1 .. fork_point+MAX_REORG_DEPTH (60 heights) ...
    SeedBlockBackedCompetingBranch(cs, *ctx.headers_manager, kForkPoint, kForkPoint + Consensus::MAX_REORG_DEPTH);
    // ... and a header only at the 61st.
    IbdReorgBeltTestAccess::SeedHeightIndex(*ctx.headers_manager,
        DivergentHashForHeight(kForkPoint + Consensus::MAX_REORG_DEPTH + 1),
        kForkPoint + Consensus::MAX_REORG_DEPTH + 1);

    CIbdCoordinator coordinator(cs, ctx);
    IbdReorgBeltTestAccess::SetVerifier(coordinator, [](CBlockIndex*) { return true; });
    BOOST_REQUIRE(!cs.NeedsChainRebuild());

    const bool proceeded = IbdReorgBeltTestAccess::DriveForkRecovery(
        coordinator, kTip, kTip, ForkRecoveryReason::LAYER1_TIP_MISMATCH);

    BOOST_CHECK_MESSAGE(!proceeded, "the belt must still refuse (return false)");
    BOOST_CHECK_MESSAGE(!cs.NeedsChainRebuild(),
        "60 of 61 heights backed must NOT flag — the guard requires every height in the "
        "scanned range, not merely most of them");
}

// 2026-09-02 (review R2-1) — the case this round exists for. The competing branch is
// fully data-backed for the whole depth, but NONE of it verifies: a block whose parent
// is off the active chain gets no proof check at arrival and is stored anyway, so
// "stored" is a receipt, not evidence. One real block plus sixty junk ones must not
// cost the node its chain. Mutation control: drop the VerifyBackingBlock() term from
// the guard (or make VerifyBackingBlock return true unconditionally) and this REDDENS.
BOOST_FIXTURE_TEST_CASE(belt_backed_but_unverified_blocks_do_not_flag, BeltParamsFixture) {
    NodeContext ctx;
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    auto genesis = ctx.headers_manager->GetHeadersAtHeight(0);
    BOOST_REQUIRE(!genesis.empty());
    const uint256 genesisHash = genesis[0];

    CChainState cs;
    ctx.chainstate = &cs;
    BOOST_REQUIRE(BuildInMemoryChain(cs, kTip, genesisHash));

    IbdReorgBeltTestAccess::SeedHeightIndex(
        *ctx.headers_manager, HashForHeight(kForkPoint), kForkPoint);
    // Fully backed — identical fixture to the PRIMARY case ...
    SeedBlockBackedCompetingBranch(cs, *ctx.headers_manager,
                                   kForkPoint, kForkPoint + Consensus::MAX_REORG_DEPTH + 1);

    CIbdCoordinator coordinator(cs, ctx);
    // ... but the proofs do not verify.
    int verifier_calls = 0;
    IbdReorgBeltTestAccess::SetVerifier(coordinator, [&](CBlockIndex*) { ++verifier_calls; return false; });
    BOOST_REQUIRE(!cs.NeedsChainRebuild());

    const bool proceeded = IbdReorgBeltTestAccess::DriveForkRecovery(
        coordinator, kTip, kTip, ForkRecoveryReason::LAYER1_TIP_MISMATCH);

    BOOST_CHECK_MESSAGE(!proceeded, "the belt must still refuse (return false)");
    BOOST_CHECK_MESSAGE(!cs.NeedsChainRebuild(),
        "a fully data-backed branch whose proofs do NOT verify must not flag a rebuild — "
        "receipt is not evidence");
    // Non-vacuity: the guard actually consulted the verifier (it was not short-circuited
    // by some earlier condition), so the refusal is attributable to verification.
    BOOST_CHECK_MESSAGE(verifier_calls > 0,
        "the verifier must have been consulted; got " << verifier_calls << " calls");
}

// DISCRIMINATOR (anti-vacuity): when FindForkPoint does not yield a deep fork the
// belt never runs, so the consumed flag stays false. Here the chainstate genesis
// deliberately MISMATCHES the headers-manager genesis => FindForkPoint returns 0
// => AttemptForkRecovery bails at the invalid-fork-point guard BEFORE the belt.
// This proves the PRIMARY case's "flag true" is caused by the belt, not by the
// harness merely constructing a flagged chainstate.
BOOST_FIXTURE_TEST_CASE(no_belt_no_flag_when_fork_point_invalid, BeltParamsFixture) {
    NodeContext ctx;
    ctx.headers_manager = std::make_unique<CHeadersManager>();

    const uint256 mismatchedGenesis = HashForHeight(0);
    auto genesis = ctx.headers_manager->GetHeadersAtHeight(0);
    BOOST_REQUIRE(!genesis.empty());
    BOOST_REQUIRE_MESSAGE(genesis[0] != mismatchedGenesis,
        "test needs the manager's genesis to differ from the synthetic one");

    CChainState cs;
    ctx.chainstate = &cs;
    BOOST_REQUIRE(BuildInMemoryChain(cs, kTip, mismatchedGenesis));
    BOOST_REQUIRE_EQUAL(cs.GetHeight(), kTip);

    CIbdCoordinator coordinator(cs, ctx);
    BOOST_REQUIRE(!cs.NeedsChainRebuild());

    const bool proceeded = IbdReorgBeltTestAccess::DriveForkRecovery(
        coordinator, kTip, kTip, ForkRecoveryReason::LAYER1_TIP_MISMATCH);

    BOOST_CHECK_MESSAGE(!proceeded, "an invalid fork point must return false");
    BOOST_CHECK_MESSAGE(!cs.NeedsChainRebuild(),
        "no belt fired => the consumed rebuild flag must remain unset");
}

// =============================================================================
// DefaultVerifyBackingBlock — the REAL proof check behind the seam (review r3
// F-1: it had zero execution coverage, and the comment claiming the from-genesis
// sync exercised it was false — that sync never enters the >MAX_REORG_DEPTH
// branch). PoW arm only: a real VDF proof is not a unit test; the VDF arm's
// execution check is the deep-fork probe on a regtest node.
// =============================================================================
namespace {

struct VerifierTempDb {
    std::filesystem::path path;
    CBlockchainDB db;
    VerifierTempDb() {
        std::random_device rd;
        std::ostringstream oss;
        oss << "dilithion-belt-verifier-" << rd();
        path = std::filesystem::temp_directory_path() / oss.str();
        std::error_code ec;
        std::filesystem::create_directories(path, ec);
        BOOST_REQUIRE_MESSAGE(db.Open(path.string(), true), "temp CBlockchainDB must open");
    }
    ~VerifierTempDb() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

// A legacy (PoW) block whose header names `parent` and carries `nBits`. The
// index hashes this file synthesises are tiny in big-endian order (data[31]==0),
// so any valid target accepts them — the nBits equality is what discriminates.
CBlock MakeLegacyBlockUnder(const CBlockIndex* parent, uint32_t nBits) {
    CBlock b;
    b.nVersion = 1;
    b.hashPrevBlock = parent->GetBlockHash();
    b.hashMerkleRoot = uint256();
    b.nTime = 1000;
    b.nBits = nBits;
    b.nNonce = 0;
    return b;
}

// Chain of kTip, one data-backed competing block at kForkPoint+1, db wired in.
struct VerifierCase {
    NodeContext ctx;
    CChainState cs;
    VerifierTempDb tmp;
    CBlockIndex* pidx{nullptr};
    uint32_t expectedNBits{0};

    VerifierCase() {
        ctx.headers_manager = std::make_unique<CHeadersManager>();
        auto genesis = ctx.headers_manager->GetHeadersAtHeight(0);
        BOOST_REQUIRE(!genesis.empty());
        ctx.chainstate = &cs;
        ctx.blockchain_db = &tmp.db;
        BOOST_REQUIRE(BuildInMemoryChain(cs, kTip, genesis[0]));
        SeedBlockBackedCompetingBranch(cs, *ctx.headers_manager, kForkPoint, kForkPoint + 1);
        pidx = cs.GetBlockIndex(DivergentHashForHeight(kForkPoint + 1));
        BOOST_REQUIRE(pidx != nullptr && pidx->pprev != nullptr);
        expectedNBits = GetNextWorkRequired(pidx->pprev, 1000);
        // Non-vacuity of the positive control: the required target must be a
        // valid one and the synthetic hash must satisfy it — otherwise the
        // "accepts" case below could only fail for fixture reasons.
        uint256 target;
        BOOST_REQUIRE_MESSAGE(IsValidPoWTarget(expectedNBits, target),
            "fixture: GetNextWorkRequired must yield a valid target on regtest");
        BOOST_REQUIRE_MESSAGE(CheckProofOfWork(pidx->GetBlockHash(), expectedNBits),
            "fixture: the synthetic index hash must satisfy the required target");
    }
    void Store(uint32_t nBits) {
        BOOST_REQUIRE(tmp.db.WriteBlock(pidx->GetBlockHash(), MakeLegacyBlockUnder(pidx->pprev, nBits)));
    }
};

}  // namespace

// Positive control: stored bytes carrying exactly the nBits the retarget rule
// demands, with a hash under that target, VERIFY — and earn no stamp.
BOOST_FIXTURE_TEST_CASE(default_verifier_pow_arm_accepts_a_proof_under_the_required_nbits, BeltParamsFixture) {
    VerifierCase c;
    c.Store(c.expectedNBits);
    CIbdCoordinator coordinator(c.cs, c.ctx);
    BOOST_CHECK_MESSAGE(IbdReorgBeltTestAccess::DefaultVerify(coordinator, c.pidx),
        "a stored block with the required nBits and a hash under target must verify");
    BOOST_CHECK_MESSAGE(!(c.pidx->nStatus & CBlockIndex::BLOCK_FAILED_VALID),
        "a verifying block must not be stamped");
}

// The discriminator: same bytes, nBits off by one from what the rule demands
// — the hash still satisfies the (equally easy) target, so ONLY the nBits
// equality can reject it. It must be rejected AND stamped so it never counts
// as evidence again. Mutation control: drop `stored.nBits == expected` from
// DefaultVerifyBackingBlock and this REDDENS.
BOOST_FIXTURE_TEST_CASE(default_verifier_pow_arm_stamps_a_proof_under_the_wrong_nbits, BeltParamsFixture) {
    VerifierCase c;
    const uint32_t wrong = c.expectedNBits + 1;
    uint256 target;
    BOOST_REQUIRE_MESSAGE(IsValidPoWTarget(wrong, target) && CheckProofOfWork(c.pidx->GetBlockHash(), wrong),
        "fixture: the wrong nBits must still be a satisfiable target, so only the equality discriminates");
    c.Store(wrong);
    CIbdCoordinator coordinator(c.cs, c.ctx);
    BOOST_CHECK_MESSAGE(!IbdReorgBeltTestAccess::DefaultVerify(coordinator, c.pidx),
        "a stored block whose nBits is not the one the retarget rule demands must NOT verify");
    BOOST_CHECK_MESSAGE(c.pidx->nStatus & CBlockIndex::BLOCK_FAILED_VALID,
        "a failing backing block must be stamped BLOCK_FAILED_VALID");
    // No bytes on disk at all is also a refusal (not a crash, not a pass).
    CBlockIndex* pidxNoBytes = c.cs.GetBlockIndex(HashForHeight(kForkPoint));
    BOOST_REQUIRE(pidxNoBytes != nullptr);
    BOOST_CHECK_MESSAGE(!IbdReorgBeltTestAccess::DefaultVerify(coordinator, pidxNoBytes),
        "an index with no stored bytes must not verify");
}

// v4.6.0 activation discipline (D-DIL-2026-09-24-7, tier G7 on DIL): this arm
// STAMPS BLOCK_FAILED_VALID, so its nBits equality reads the SAME gate as
// ConnectTip (nBitsConnectInvariantHeight, coupled to v460ActivationHeight on
// DIL). One block below the gate a wrong-nBits backing block is judged as
// connect judges it there (verifies, no stamp); at the gate it is refused and
// stamped. Mutation: drop the `equalityInForce` gate (always judge) => the
// below arm REDDENS; drop the equality => the at arm REDDENS.
BOOST_FIXTURE_TEST_CASE(default_verifier_nbits_equality_follows_the_connect_gate, BeltParamsFixture) {
    for (int offset : {1, 0}) {   // gate = height + 1 (block below it), gate = height (at it)
        VerifierCase c;
        params.nBitsConnectInvariantHeight = c.pidx->nHeight + offset;
        const uint32_t wrong = c.expectedNBits + 1;
        uint256 target;
        BOOST_REQUIRE_MESSAGE(IsValidPoWTarget(wrong, target) && CheckProofOfWork(c.pidx->GetBlockHash(), wrong),
            "fixture: only the nBits equality can discriminate");
        c.Store(wrong);
        CIbdCoordinator coordinator(c.cs, c.ctx);
        const bool ok = IbdReorgBeltTestAccess::DefaultVerify(coordinator, c.pidx);
        const bool stamped = (c.pidx->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
        if (offset == 1) {
            BOOST_CHECK_MESSAGE(ok, "below the gate a wrong-nBits backing block verifies, as connect accepts it");
            BOOST_CHECK_MESSAGE(!stamped, "below the gate it must not be stamped");
        } else {
            BOOST_CHECK_MESSAGE(!ok, "at the gate a wrong-nBits backing block must not verify");
            BOOST_CHECK_MESSAGE(stamped, "at the gate it must be stamped BLOCK_FAILED_VALID");
        }
    }
    {   // gate 0 = off (testnet): the equality is never judged
        VerifierCase c;
        params.nBitsConnectInvariantHeight = 0;
        c.Store(c.expectedNBits + 1);
        CIbdCoordinator coordinator(c.cs, c.ctx);
        BOOST_CHECK(IbdReorgBeltTestAccess::DefaultVerify(coordinator, c.pidx));
    }
    {   // the ungated target check still refuses an over-easy nBits below the gate
        VerifierCase c;
        params.nBitsConnectInvariantHeight = c.pidx->nHeight + 1;
        c.Store(0x2000ffff);
        CIbdCoordinator coordinator(c.cs, c.ctx);
        BOOST_CHECK_MESSAGE(!IbdReorgBeltTestAccess::DefaultVerify(coordinator, c.pidx),
            "the powLimit bound is not gated: 0x2000ffff never verifies");
    }
}

// Fold round 3 (P2): ONE predicate for the connect-time equality and this
// stamping arm (ChainParams::NBitsConnectEqualityInForce, read by ConnectTip's
// work belt and by DefaultVerifyBackingBlock). Over every gate that matters
// around the block (off, at genesis-side 1, the block's height, one above),
// the verifier stamps a wrong-nBits block EXACTLY when the connect predicate
// says the equality is in force; and with no params loaded it judges nothing
// and stamps nothing (state unavailable is not a verdict). Mutations: change
// the predicate's `> 0` or `>=` (both suites redden: ag_g7_* at connect and
// this case), or drop the verifier's null guard (this case crashes).
BOOST_FIXTURE_TEST_CASE(default_verifier_nbits_gate_is_the_connect_predicate, BeltParamsFixture) {
    int checked = 0;
    for (int gateOffset : {-1000000, 1, 0, 1000000}) {   // sentinels: 0 (off) and far below/above
        VerifierCase c;
        const int h = c.pidx->nHeight;
        const int gate = gateOffset == -1000000 ? 0
                       : gateOffset == 1000000 ? h + 1
                       : gateOffset == 1 ? 1 : h;
        params.nBitsConnectInvariantHeight = gate;
        const bool inForce = params.NBitsConnectEqualityInForce(h);
        c.Store(c.expectedNBits + 1);
        CIbdCoordinator coordinator(c.cs, c.ctx);
        const bool ok = IbdReorgBeltTestAccess::DefaultVerify(coordinator, c.pidx);
        const bool stamped = (c.pidx->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
        BOOST_CHECK_MESSAGE(ok == !inForce && stamped == inForce,
            "gate " << gate << " at height " << h << ": connect predicate says "
            << (inForce ? "IN FORCE" : "not in force") << ", verifier ok=" << ok << " stamped=" << stamped);
        ++checked;
    }
    BOOST_CHECK_EQUAL(checked, 4);
    // the predicate itself, at the boundary and at the testnet/off sentinel
    params.nBitsConnectInvariantHeight = 0;
    BOOST_CHECK(!params.NBitsConnectEqualityInForce(0) && !params.NBitsConnectEqualityInForce(1000000));
    params.nBitsConnectInvariantHeight = 50;
    BOOST_CHECK(!params.NBitsConnectEqualityInForce(49) && params.NBitsConnectEqualityInForce(50));
    // shipped: DIL at H_act, DilV and regtest from 1, testnet never
    const auto dil = Dilithion::ChainParams::Mainnet();
    BOOST_CHECK(!dil.NBitsConnectEqualityInForce(dil.v460ActivationHeight - 1));
    BOOST_CHECK(dil.NBitsConnectEqualityInForce(dil.v460ActivationHeight));
    BOOST_CHECK(Dilithion::ChainParams::DilV().NBitsConnectEqualityInForce(1));
    BOOST_CHECK(Dilithion::ChainParams::Regtest().NBitsConnectEqualityInForce(1));
    BOOST_CHECK(!Dilithion::ChainParams::Testnet().NBitsConnectEqualityInForce(1000000));
    {   // no params loaded: nothing judged, nothing stamped
        VerifierCase c;
        c.Store(c.expectedNBits + 1);
        CIbdCoordinator coordinator(c.cs, c.ctx);
        Dilithion::ChainParams* keep = Dilithion::g_chainParams;
        Dilithion::g_chainParams = nullptr;
        const bool ok = IbdReorgBeltTestAccess::DefaultVerify(coordinator, c.pidx);
        Dilithion::g_chainParams = keep;
        BOOST_CHECK_MESSAGE(!ok, "no params: the block is not counted as evidence");
        BOOST_CHECK_MESSAGE((c.pidx->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
            "no params: nothing may be stamped");
    }
}

// Review C-1: a proof that verified once is not re-verified on every belt tick.
// Pinned by CONSTRUCTION: verify (true), then replace the stored bytes with a
// failing block under the same hash — the memoised entry still says true
// (never re-read), while a fresh coordinator with no memo reads the new bytes
// and says false. Mutation control: remove the memo and the second call reads
// the failing bytes => this REDDENS.
BOOST_FIXTURE_TEST_CASE(verifier_memo_skips_reverification_of_a_proof_that_passed, BeltParamsFixture) {
    VerifierCase c;
    c.Store(c.expectedNBits);
    CIbdCoordinator coordinator(c.cs, c.ctx);
    BOOST_REQUIRE(IbdReorgBeltTestAccess::Verify(coordinator, c.pidx));

    c.Store(c.expectedNBits + 1);   // now failing bytes under the same hash
    BOOST_CHECK_MESSAGE(IbdReorgBeltTestAccess::Verify(coordinator, c.pidx),
        "a proof that verified once must be served from the memo, not re-read");
    BOOST_CHECK_MESSAGE(!(c.pidx->nStatus & CBlockIndex::BLOCK_FAILED_VALID),
        "the memo hit must not stamp anything");

    CIbdCoordinator fresh(c.cs, c.ctx);
    BOOST_CHECK_MESSAGE(!IbdReorgBeltTestAccess::Verify(fresh, c.pidx),
        "a coordinator with no memo must read the failing bytes and refuse them");
}

BOOST_AUTO_TEST_SUITE_END()
