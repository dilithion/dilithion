// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Phase 7 PR7.2 (+ PR8.5 deferred-finding cleanup) —
// Fork-staging state-machine regression tests.
//
// Goal (per the port's Phase 7 implementation plan v0.3):
//   Lock ForkManager + ForkCandidate state-machine behavior under regression
//   test, so future port consolidation cannot silently regress the legacy
//   block-receive path's fork-staging machinery.
//
// Test scope (deliberate, documented):
//   * ForkCandidate state machine (AddBlock, status transitions,
//     AllReceivedBlocksPrevalidated, GetHighestPrevalidatedHeight,
//     RecordHashMismatch, HasExcessiveHashMismatches, IsExpectedBlock,
//     IsTimedOut, orphan-style out-of-order delivery).
//   * ForkManager singleton invariants (CreateForkCandidate uniqueness,
//     CancelFork resets, AddBlockToFork dispatches, HasActiveFork +
//     GetActiveFork agree under all transitions).
//
// End-to-end paths NOT covered by this unit-level suite, by design:
//   The following are exercised AT THE INTEGRATION LEVEL by Phase 8's
//   bash harness `scripts/four_node_local.sh` (test-of-record for the
//   integration outcome; see the work queue's PR8.2/PR8.3 + four_node_local.sh
//   stress scenario). Splitting this way is intentional: this file owns
//   the state-machine; the bash harness owns the system-integration
//   outcome surface.
//
//   PR8.6-RT-MEDIUM-3 honesty correction: the harness asserts on the
//   integration OUTCOME (convergence + getchaintips agreement + reorg
//   depth ≤ 1 + UndoBlock GREP) but does NOT in general isolate which
//   code MECHANISM produced the outcome. A regression in any of the
//   below paths that left convergence intact through some other route
//   would not be caught by harness greps alone. The "exercised by"
//   wording below is therefore "OUTCOME-level coverage" not "MECHANISM-
//   level coverage" — direct mechanism isolation deferred to Phase 9+.
//
//   * PreValidateBlock end-to-end — requires block.vtx coinbase +
//     pindexParent ancestry + GetNextWorkRequired evaluation. Exercised
//     at outcome-level when miners produce real-PoW blocks under multi-
//     miner race. Mechanism isolation requires either a unit test with
//     real-PoW + ancestry fixture infra (Phase 9+) or a PreValidateBlock-
//     specific log grep added to the harness (Phase 9+ telemetry).
//   * TriggerChainSwitch / ActivateBestChain end-to-end — exercised at
//     outcome-level via stress scenario reorg events (stress 6: reorg
//     depth ≤ 1). Mechanism isolation: same options as above.
//   * block_processing::ProcessNewBlock end-to-end — exercised at
//     outcome-level by every mined block under the harness (full
//     NodeContext active in dilv-node binaries). 9 ProcessNewBlock call
//     sites enumerated per the port's Phase 7 implementation plan v0.3.
//   * block_fetcher.cpp:109-124 fork-bias path — INDIRECTLY exercised
//     by stress scenario outbound-request behavior between competing
//     miners. PR8.6-RT-MEDIUM-3 explicitly flagged this as outcome-only
//     coverage; a regression in the fork-bias path that left convergence
//     intact would not be caught. Recommended Phase 9+ enhancement: add
//     fork-bias-path-specific log line + harness grep alongside PR9.3
//     telemetry helpers.
//
// PR8.5 deferred-finding cleanup (PR7.2-RT-MEDIUM-1 + INFO-1 + INFO-2):
//   Cases 1-3 in their original form had both "scaffolding consistency"
//   readback assertions (e.g. `assert(fb->status == PREVALIDATED)`
//   immediately after `fb->status = PREVALIDATED`) AND "load-bearing
//   behavioral" assertions (gate functions, counters, hash-matching).
//   The readback assertions were tautological with the synthetic
//   field-set and did NOT exercise production state-machine logic.
//   This file's PR8.5 revision drops those readbacks and restructures
//   cases 1-3 along Case 4's pattern (load-bearing observables only).
//   See the Phase 7 deferred findings, PR7.2-RT-INFO-2, for the full
//   rationale.
//
//   Singleton-reset hardening (PR7.2-RT-INFO-1): ResetForkManagerState
//   asserts BOTH HasActiveFork == false AND GetActiveFork == nullptr,
//   so a regression that desyncs the two observables fails the assert.
//
// Why the load-bearing-observable pattern is sufficient regression
// protection: block_processing::ProcessNewBlock at line 457-1450 calls
// into ForkManager's public API across 22 distinct method calls (per
// the port's Phase 7 implementation plan v0.3 §"ForkManager surface").
// Every method call locked by THIS suite produces an observable side
// effect that the suite asserts on (gate function returns, counter
// increments, singleton state transitions). If a port-side change
// regresses any of those, the assert fires; the synthetic transitions
// are scaffolding to drive the assertions, not the assertions themselves.
//
// Cases:
//   1. test_legacy_happy_fork_path
//      — 3-block fork; PREVALIDATED transitions drive
//        AllReceivedBlocksPrevalidated false -> true;
//        GetHighestPrevalidatedHeight returns fork tip; CancelFork
//        leaves singleton in clean ground state.
//
//   2. test_legacy_pre_validation_failure
//      — 3-block fork; one PREVALIDATED + one INVALID staged.
//        AllReceivedBlocksPrevalidated returns false (proves the
//        gate distinguishes statuses); GetHighestPrevalidatedHeight
//        returns the PREVALIDATED block's height (proves the iteration
//        filters by status); orphaned ForkCandidate handle survives
//        CancelFork (used by the post-switch orphan sweep at
//        block_processing.cpp:1386).
//
//   3. test_legacy_out_of_order_arrival
//      — 4-block fork delivered as [1, 3, 4, 2]. Counter monotonically
//        increases through out-of-order delivery (proves stager indexes
//        by height, not arrival order). Post-PREVALIDATION,
//        AllReceivedBlocksPrevalidated == true and
//        GetHighestPrevalidatedHeight == fork tip.
//
//   4. test_legacy_excessive_hash_mismatch (Cursor v0.2.1 CONCERN #4)
//      — RecordHashMismatch counter monotonicity +
//        HasExcessiveHashMismatches threshold flip false -> true.
//
//   5. test_legacy_fork_timeout (PR8.5 — Phase 7 deferred case 5)
//      — SetLastBlockTimeForTest backdates m_lastBlockTime; IsTimedOut
//        false -> true at the GetTimeoutSeconds threshold (60s floor
//        for small forks); CancelFork mirrors the production Tick
//        handler's behavior on timeout.
//
//   6-8. REAL PreValidateBlock, VDF PoW arm.
//      These three cases drive the production PreValidateBlock (not a
//      synthetic status write) with a v4 VDF block whose coinbase carries
//      a genuine or an invalid Wesolowski proof, so the ValidatePoW VDF
//      arm is exercised at MECHANISM level (the "PreValidateBlock end-to-
//      end NOT covered" caveat above no longer applies to that arm).
//      6. test_legacy_vdf_garbage_proof_rejected — invalid proof with
//         both commitments recomputed (reaches the class-group verify) and
//         a high-work nBits claim -> status INVALID, invalidReason "Invalid proof of
//         work"; a zero nBits with an HONEST proof is rejected the same
//         way (IsValidPoWTarget conjunct). Mutant `return true` -> RED.
//      7. test_legacy_vdf_honest_proof_accepted — positive control: a real
//         vdf::compute proof at the fixture iteration count -> PREVALIDATED,
//         AllReceivedBlocksPrevalidated true (the check is not a
//         constant-false either).
//      8. test_legacy_vdf_assumevalid_gate — the historical skip is keyed to
//         vdfAssumeValidHeight (the connect path's dedicated knob): the same
//         invalid-proof block passes the PoW arm AT the boundary and is rejected
//         at boundary+1.

#include <node/fork_manager.h>
#include <node/fork_candidate.h>
#include <node/blockchain_storage.h>   // CBlockchainDB (PreValidateBlock db arg)
#include <node/ibd_coordinator.h>      // CON-20: CIbdCoordinator::PrevalidateStagedForkBlock
#include <consensus/chain.h>           // CChainState (CIbdCoordinator ctor arg)
#include <consensus/validation.h>      // CBlockValidator (BuildMerkleRoot)
#include <consensus/vdf_validation.h>  // ComputeVDFChallenge
#include <core/chainparams.h>
#include <core/node_context.h>         // NodeContext (CIbdCoordinator ctor arg)
#include <crypto/sha3.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <vdf/vdf.h>
#include <vdf/coinbase_vdf.h>
#include <uint256.h>

// CON-20: NodeContext holds unique_ptr members whose complete types are
// needed wherever a NodeContext is default-constructed/destructed, even
// though this test leaves every one of them null. Mirrors the include set
// ibd_coordinator_tests.cpp / reorg_belt_rebuild_flag_tests.cpp use for the
// same reason.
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

#include <array>
#include <cassert>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// TEST-ONLY (CON-20). Friended by CIbdCoordinator (see
// `friend struct IbdForkPrevalidateTestAccess;` in ibd_coordinator.h) to call
// the private PrevalidateStagedForkBlock cancel-on-failure path directly, the
// same seam IbdReorgBeltTestAccess uses for AttemptForkRecovery. No
// production code names this struct.
struct IbdForkPrevalidateTestAccess {
    static bool Drive(CIbdCoordinator& c, const std::shared_ptr<ForkCandidate>& fork, int32_t height,
                      CBlockchainDB& db) {
        return c.PrevalidateStagedForkBlock(fork, height, db);
    }
};

// PR8.6-RT-MEDIUM-1: ForkCandidate::SetLastBlockTimeForTest is annotated
// [[deprecated]] in production headers as a foot-gun mitigation. This test
// file is the legitimate caller; silence the warning locally rather than
// at the call site (cleaner than per-line #pragma push/pop).
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

namespace {

// Build a synthetic CBlock with a controllable hash. The CBlock body is
// minimal — only fields ForkCandidate / ForkManager state machine reads.
// Real PoW / merkle / transactions are NOT populated; this is the
// chain_selector_tests.cpp synthetic-block pattern.
CBlock MakeSyntheticBlock(uint8_t prev_hash_seed, int64_t time_offset)
{
    CBlock block;
    // Set hashPrevBlock to a controllable value for orphan-path testing
    std::memset(block.hashPrevBlock.data, 0, 32);
    block.hashPrevBlock.data[0] = prev_hash_seed;
    block.nTime = static_cast<uint32_t>(1700000000 + time_offset);
    block.nBits = 0x207fffff;  // regtest min-difficulty (placeholder)
    block.nNonce = 0;
    block.nVersion = 1;
    return block;
}

// Synthesize a deterministic block hash from a seed byte (matches
// chain_selector_tests.cpp::MakeGenesisLikeIndex pattern).
uint256 MakeHash(uint8_t seed)
{
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = seed;
    return h;
}

// Build expected-hashes map for a fork candidate covering [forkPoint+1 ..
// expectedTip] heights, using deterministic hash seeds.
std::map<int32_t, uint256> MakeExpectedHashes(int32_t forkPoint,
                                              int32_t expectedTip,
                                              uint8_t hash_base = 0xA0)
{
    std::map<int32_t, uint256> hashes;
    for (int32_t h = forkPoint + 1; h <= expectedTip; ++h) {
        hashes[h] = MakeHash(hash_base + static_cast<uint8_t>(h - forkPoint));
    }
    return hashes;
}

// Reset the singleton's state so each test starts clean. ForkManager
// is a process-level singleton (instance() returns a function-local
// static), so tests sharing a binary share the singleton; CancelFork
// returns it to the no-active-fork state.
//
// PR7.2-RT-INFO-1 hardening (PR8.5):
//   The previous version asserted only !HasActiveFork(). That left a
//   subtle order-dependence trap: a future case that mutates singleton
//   internal state without going through CancelFork (e.g. setting
//   m_validationFailed on an orphaned ForkCandidate) could leave
//   residual state that the next case depends on by accident. We now
//   assert ALL singleton-observable state is the no-active-fork
//   ground truth — both pointer identity and HasActiveFork()
//   bool — so a regression in either side fails the assert.
void ResetForkManagerState()
{
    auto& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) {
        fm.CancelActive(g_node_context, CancelReason::Operator, "test reset");
    }
    // Hardened singleton-reset checks (PR7.2-RT-INFO-1):
    //   - HasActiveFork() returns false.
    //   - GetActiveFork() returns nullptr.
    // Both must agree; a divergence between them indicates singleton
    // corruption that no later assert in the test can catch.
    assert(!fm.HasActiveFork());
    assert(fm.GetActiveFork() == nullptr);
}

// ----------------------------------------------------------------------------
// VDF-block helpers. Same construction as vdf_connect_tests.cpp
// (MakeVDFBlock / ComputeHonest / FORGE-A) so the two suites agree on what an
// honest and a forged v4 block look like.
// ----------------------------------------------------------------------------

// Small iteration count keeps each vdf::compute in the low-ms range while
// still producing a genuine Wesolowski proof that vdf::verify accepts. The
// fixture pins g_chainParams->vdfIterations to the SAME value so
// CheckVDFProof verifies at the count the honest proof was computed at.
constexpr uint64_t kTestVdfIters = 1000;

// Installs a DilV ChainParams copy for the case's lifetime:
//   * vdfIterations        = kTestVdfIters (fast honest proof)
//   * vdfAssumeValidHeight = caller's choice (0 => verify from height 1)
//   * dfmpActivationHeight = far above any test height, so ValidateMIK's
//     pre-activation early-return keeps the MIK step (separately covered,
//     needs an identity DB) out of this PoW-arm test. Nothing else changes.
struct VDFStagingParamsFixture {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    explicit VDFStagingParamsFixture(int vdfAssumeValidHeight) {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
        owned->vdfIterations = kTestVdfIters;
        owned->vdfAssumeValidHeight = vdfAssumeValidHeight;
        owned->dfmpActivationHeight = 1000000000;
        Dilithion::g_chainParams = owned;
        const bool vdfReady = vdf::init();
        assert(vdfReady);
        (void)vdfReady;
    }
    ~VDFStagingParamsFixture() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

void WriteCompactSize(std::vector<uint8_t>& d, uint64_t s) {
    if (s < 253) { d.push_back((uint8_t)s); }
    else if (s <= 0xFFFF) { d.push_back(253); d.push_back(s & 0xFF); d.push_back((s >> 8) & 0xFF); }
    else { d.push_back(254); for (int i = 0; i < 4; i++) d.push_back((s >> (i * 8)) & 0xFF); }
}

std::vector<uint8_t> P2PKH(const std::array<uint8_t, 20>& a) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), a.begin(), a.end());
    spk.push_back(0x88); spk.push_back(0xac);
    return spk;
}

// Build a v4 VDF block whose coinbase pays to `minerAddr` (so
// ExtractCoinbaseAddress recovers it and the challenge derivation is
// symmetric) and whose coinbase scriptSig embeds `proof`. Header VDF fields
// are caller-supplied so honest and forged variants can be modelled precisely.
CBlock MakeVDFBlock(const uint256& prevHash,
                    const std::array<uint8_t, 20>& minerAddr,
                    const std::vector<uint8_t>& proof,
                    const uint256& vdfOutput,
                    const uint256& vdfProofHash) {
    CTransaction cb;
    cb.nVersion = 1; cb.nLockTime = 0;
    std::vector<uint8_t> ss = {0x04, 0x01, 0x02, 0x03, 0x04};
    CTxIn cbIn(COutPoint(), ss);
    CoinbaseVDF::EmbedProof(cbIn, proof);
    cb.vin.push_back(cbIn);
    cb.vout.push_back(CTxOut(5000000000ULL, P2PKH(minerAddr)));
    CTransactionRef cbRef = MakeTransactionRef(cb);

    CBlock block;
    block.nVersion = CBlockHeader::VDF_VERSION;
    block.nTime = 1700000000;
    block.nBits = 0x1d00ffff;
    block.nNonce = 0;
    block.hashPrevBlock = prevHash;
    block.vdfOutput = vdfOutput;
    block.vdfProofHash = vdfProofHash;

    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    std::vector<uint8_t> td = cbRef->Serialize();
    vtx.insert(vtx.end(), td.begin(), td.end());
    block.vtx = vtx;

    CBlockValidator v;
    block.hashMerkleRoot = v.BuildMerkleRoot(std::vector<CTransactionRef>{cbRef});
    return block;
}

uint256 MakePrev(uint8_t fill) { uint256 h; std::memset(h.data, fill, 32); return h; }

// Genuine VDF proof for (prevHash, height, minerAddr) at kTestVdfIters.
vdf::VDFResult ComputeHonest(const uint256& prevHash, int height,
                             const std::array<uint8_t, 20>& minerAddr) {
    std::array<uint8_t, 32> challenge = ComputeVDFChallenge(prevHash, height, minerAddr);
    return vdf::compute(challenge, kTestVdfIters);
}

CBlock MakeHonestVDFBlock(const uint256& prev, int height,
                          const std::array<uint8_t, 20>& minerAddr) {
    vdf::VDFResult r = ComputeHonest(prev, height, minerAddr);
    assert(!r.proof.empty());
    uint256 out; std::memcpy(out.data, r.output.data(), 32);
    uint256 ph = CoinbaseVDF::ComputeProofHash(r.proof);
    return MakeVDFBlock(prev, minerAddr, r.proof, out, ph);
}

// FORGE-A (vdf_connect_tests): fabricated proof bytes of the honest length,
// with BOTH commitments recomputed so every cheap check passes and the block
// reaches the class-group Wesolowski step — the only thing that can reject it.
CBlock MakeForgedVDFBlock(const uint256& prev, int height,
                          const std::array<uint8_t, 20>& minerAddr) {
    vdf::VDFResult r = ComputeHonest(prev, height, minerAddr);
    assert(!r.proof.empty());
    const size_t proofLen = r.proof.size();
    const size_t formSize = proofLen / 2;
    std::vector<uint8_t> fproof(proofLen);
    for (size_t i = 0; i < proofLen; ++i) fproof[i] = (uint8_t)((i * 7u + 1u) & 0xFF);
    uint256 fph = CoinbaseVDF::ComputeProofHash(fproof);          // commitment OK
    uint256 fout; SHA3_256(fproof.data(), formSize, fout.data);   // output-consistency OK
    return MakeVDFBlock(prev, minerAddr, fproof, fout, fph);
}

// Stage exactly one block at `height` in a fresh single-block fork and run the
// PRODUCTION PreValidateBlock on it. The caller inspects status /
// invalidReason and cancels the fork.
struct StagedResult {
    std::shared_ptr<ForkCandidate> fork;
    std::optional<ForkBlock> fb;   // R3: a VALUE COPY (re-read after the verdict), never a pointer
    bool prevalidated{false};
};

// R3: the tests used to write `fb->status = ...` through a raw pointer. The
// pointer accessors are gone; a synthetic verdict goes through the one writer.
static void ForceVerdict(const std::shared_ptr<ForkCandidate>& fork, int32_t h, ForkBlockStatus st,
                         const std::string& reason = std::string()) {
    uint256 hh;
    bool ok = fork->GetBlockHashAtHeight(h, hh);
    assert(ok);
    ok = fork->SetBlockVerdict(h, hh, st, reason);
    assert(ok);
    (void)ok;
}

StagedResult StageAndPrevalidate(const CBlock& block, int32_t height, uint8_t hashSeed) {
    auto& fm = ForkManager::GetInstance();
    ResetForkManagerState();
    const int32_t forkPoint = height - 1;
    std::map<int32_t, uint256> expected;
    expected[height] = MakeHash(hashSeed);
    StagedResult r;
    r.fork = fm.CreateForkCandidate(g_node_context, expected[height], /*currentChainHeight=*/forkPoint,
                                    forkPoint, /*expectedTip=*/height, expected).fork;
    assert(r.fork != nullptr);
    const bool added = r.fork->AddBlock(block, expected[height], height);
    assert(added);
    (void)added;
    r.fb = r.fork->CopyForkBlockAtHeight(height);
    assert(r.fb.has_value());
    assert(r.fb->status == ForkBlockStatus::PENDING);
    CBlockchainDB db;  // never opened: the MIK step is out of scope (see fixture)
    uint256 stagedHash;
    std::string stagedReason;
    r.prevalidated = (fm.PreValidateStagedBlock(r.fork, height, db, stagedHash, stagedReason) == StagedVerdict::Passed);
    r.fb = r.fork->CopyForkBlockAtHeight(height);   // the committed verdict
    assert(r.fb.has_value());
    return r;
}

}  // anonymous namespace

// ============================================================================
// Case 1: legacy happy fork path
// ============================================================================
//
// Models block_processing.cpp:457-528 happy path under fork detection:
//   - HasActiveFork() flips true after CreateForkCandidate.
//   - For each fork block: AddBlockToFork stages it (status starts PENDING).
//   - PreValidateBlock transitions status PENDING -> PREVALIDATED. Real
//     PreValidateBlock is exercised end-to-end by Phase 8's bash harness
//     (`scripts/four_node_local.sh`); this unit test transitions the
//     status field synthetically to drive downstream gate logic.
//   - Once all received blocks are PREVALIDATED, fork->AllReceivedBlocksPrevalidated()
//     returns true (gate for TriggerChainSwitch at block_processing.cpp:1343).
//
// Load-bearing behavioral observables (per PR7.2-RT-INFO-2 cleanup —
// dropped per-block status field readbacks; only gate functions / counter
// returns / singleton state transitions remain):
//   * AddBlockToFork returns true on each call (singleton plumbing).
//   * IsExpectedBlock returns true for each (hash-matching against m_expectedHashes).
//   * GetReceivedBlockCount monotonically increases.
//   * AllReceivedBlocksPrevalidated transitions false -> true mid-test
//     (proves the gate is real, not a constant-true).
//   * GetHighestPrevalidatedHeight returns expected tip height (proves
//     the iteration logic).
//   * HasAllBlocks returns true.
//   * Singleton HasActiveFork/GetActiveFork transition through the
//     full lifecycle (false -> true post-create, true through staging,
//     false post-cancel).
void test_legacy_happy_fork_path()
{
    std::cout << "  test_legacy_happy_fork_path..." << std::flush;
    ResetForkManagerState();

    auto& fm = ForkManager::GetInstance();

    // Synthetic 3-block fork: heights 11..13 (forkPoint=10, expectedTip=13).
    constexpr int32_t kForkPoint = 10;
    constexpr int32_t kExpectedTip = 13;
    constexpr int32_t kCurrentChainHeight = 12;  // we're behind the fork tip

    auto expectedHashes = MakeExpectedHashes(kForkPoint, kExpectedTip);
    uint256 forkTipHash = expectedHashes[kExpectedTip];

    // Pre-condition: no active fork.
    assert(!fm.HasActiveFork());
    assert(fm.GetActiveFork() == nullptr);

    // Create fork candidate (mirrors fork_manager.cpp:CreateForkCandidate
    // call from ibd_coordinator.cpp:2676 in production).
    auto fork = fm.CreateForkCandidate(g_node_context, forkTipHash, kCurrentChainHeight,
                                       kForkPoint, kExpectedTip,
                                       expectedHashes).fork;
    assert(fork != nullptr);

    // Singleton state observable: fork is now active.
    assert(fm.HasActiveFork());
    assert(fm.GetActiveFork().get() == fork.get());
    assert(fork->GetForkPointHeight() == kForkPoint);
    assert(fork->GetExpectedTipHeight() == kExpectedTip);
    assert(fork->GetBlockCount() == 3);  // expectedTip - forkPoint == 3
    assert(fork->GetReceivedBlockCount() == 0);
    assert(!fork->HasAllBlocks());

    // Stage each fork block (mirrors block_processing.cpp:495 AddBlockToFork
    // call after IsExpectedBlock check).
    int32_t expected_received = 0;
    for (int32_t h = kForkPoint + 1; h <= kExpectedTip; ++h) {
        const uint8_t prev_seed =
            (h == kForkPoint + 1) ? 0x00  // fork point parent (synthetic)
                                  : static_cast<uint8_t>(0xA0 + (h - 1 - kForkPoint));
        CBlock blk = MakeSyntheticBlock(prev_seed, /*time_offset=*/h);
        uint256 hash = expectedHashes[h];

        // Load-bearing: IsExpectedBlock walks m_expectedHashes (production
        // hash-matching logic, not a field readback).
        assert(fork->IsExpectedBlock(hash, h));

        // Load-bearing: AddBlockToFork return + receive-count monotonic.
        assert(fork->AddBlock(blk, hash, h));
        ++expected_received;
        assert(fork->GetReceivedBlockCount() == expected_received);
    }

    // Mid-test gate: with all blocks staged but none transitioned,
    // AllReceivedBlocksPrevalidated() must be false. Proves the gate
    // is real (iterates m_blocks + checks status), not a constant.
    assert(!fork->AllReceivedBlocksPrevalidated());
    assert(fork->HasAllBlocks());  // count gate is independent of status gate

    // Synthetic prevalidation: transition each block PENDING -> PREVALIDATED.
    // Real PreValidateBlock pipeline (PoW + nBits + MIK) is exercised by
    // Phase 8's bash harness (scripts/four_node_local.sh stress scenario
    // produces real-PoW blocks across the fork-staging path); this unit
    // test models its successful outcome via direct status assignment.
    for (int32_t h = kForkPoint + 1; h <= kExpectedTip; ++h) {
        assert(fork->HasBlockAtHeight(h));
        ForceVerdict(fork, h, ForkBlockStatus::PREVALIDATED);
    }

    // Load-bearing: gate function transitions false -> true after the
    // synthetic transitions. If any synthetic transition didn't take,
    // this returns false.
    assert(fork->AllReceivedBlocksPrevalidated());

    // Load-bearing: production iteration logic returns the maximum
    // PREVALIDATED height (used at block_processing.cpp:1344 to compute
    // the chain-switch tip).
    assert(fork->GetHighestPrevalidatedHeight() == kExpectedTip);

    // Singleton state: fork stays active until explicit CancelFork
    // (we don't call TriggerChainSwitch — out of scope for this test).
    assert(fm.HasActiveFork());

    // Explicit cancel; mirrors block_processing.cpp:507 etc.
    fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");

    // Singleton-reset observables: post-cancel state fully cleared.
    assert(!fm.HasActiveFork());
    assert(fm.GetActiveFork() == nullptr);

    std::cout << " OK\n";
}

// ============================================================================
// Case 2: legacy pre-validation failure
// ============================================================================
//
// Models block_processing.cpp:501-524 failure path:
//   - PreValidateBlock returns false (modeled by direct status = INVALID
//     + invalidReason set; real PreValidateBlock failure modes are
//     exercised by Phase 8's bash harness).
//   - CancelFork fires with the invalid reason embedded.
//   - HasActiveFork() flips back to false.
//   - block_processing.cpp:524 returns BlockProcessResult::INVALID_POW;
//     this test exercises the state-machine effects, not the return value.
//
// Load-bearing behavioral observables (per PR7.2-RT-INFO-2 cleanup):
//   * AllReceivedBlocksPrevalidated returns false with one PREVALIDATED
//     and one INVALID staged (proves the gate distinguishes statuses).
//   * Singleton HasActiveFork/GetActiveFork transition through the
//     full lifecycle, with explicit observability of the orphaned
//     ForkCandidate handle post-cancel (used by the post-switch
//     orphan sweep at block_processing.cpp:1386).
void test_legacy_pre_validation_failure()
{
    std::cout << "  test_legacy_pre_validation_failure..." << std::flush;
    ResetForkManagerState();

    auto& fm = ForkManager::GetInstance();

    constexpr int32_t kForkPoint = 20;
    constexpr int32_t kExpectedTip = 23;
    constexpr int32_t kCurrentChainHeight = 22;

    auto expectedHashes = MakeExpectedHashes(kForkPoint, kExpectedTip,
                                             /*hash_base=*/0xB0);
    uint256 forkTipHash = expectedHashes[kExpectedTip];

    auto fork = fm.CreateForkCandidate(g_node_context, forkTipHash, kCurrentChainHeight,
                                       kForkPoint, kExpectedTip,
                                       expectedHashes).fork;
    assert(fork != nullptr);
    assert(fm.HasActiveFork());

    // Stage block 1 — model passing pre-validation.
    {
        CBlock blk = MakeSyntheticBlock(0x00, kForkPoint + 1);
        uint256 hash = expectedHashes[kForkPoint + 1];
        assert(fork->AddBlock(blk, hash, kForkPoint + 1));
        assert(fork->HasBlockAtHeight(kForkPoint + 1));
        ForceVerdict(fork, kForkPoint + 1, ForkBlockStatus::PREVALIDATED);
    }

    // Stage block 2 — model PreValidateBlock failure with invalidReason set
    // (mirrors fork_manager.cpp:405-406 ValidatePoW false branch).
    int32_t kBadHeight = kForkPoint + 2;
    {
        CBlock blk = MakeSyntheticBlock(0xB1, kBadHeight);
        uint256 hash = expectedHashes[kBadHeight];
        assert(fork->AddBlock(blk, hash, kBadHeight));
        assert(fork->HasBlockAtHeight(kBadHeight));
        ForceVerdict(fork, kBadHeight, ForkBlockStatus::INVALID, "Invalid proof of work");
    }

    // Load-bearing observable: 2 blocks received, 1 PREVALIDATED, 1 INVALID
    // → AllReceivedBlocksPrevalidated returns FALSE (the gate distinguishes
    // statuses; if it returned constant-true, this would also pass and
    // the gate would be useless).
    assert(fork->GetReceivedBlockCount() == 2);
    assert(!fork->AllReceivedBlocksPrevalidated());

    // Load-bearing observable: GetHighestPrevalidatedHeight returns the
    // height of the PREVALIDATED block (kForkPoint+1), NOT the INVALID
    // one (kForkPoint+2). Proves the iterator filters by status.
    assert(fork->GetHighestPrevalidatedHeight() == kForkPoint + 1);

    // Cancel the fork (mirrors block_processing.cpp:507).
    fm.CancelActive(g_node_context, CancelReason::Operator, "Block failed pre-validation: Invalid proof of work");

    // Singleton-reset observables: post-cancel state fully cleared.
    assert(!fm.HasActiveFork());
    assert(fm.GetActiveFork() == nullptr);

    // Local `fork` shared_ptr keeps the orphaned ForkCandidate alive — a
    // property leveraged by block_processing.cpp:1386 for the post-switch
    // orphan sweep. Confirm orphaned-handle observability:
    assert(fork != nullptr);
    assert(fork->GetForkPointHeight() == kForkPoint);
    assert(fork->GetReceivedBlockCount() == 2);  // count survives cancel

    std::cout << " OK\n";
}

// ============================================================================
// Case 3: legacy out-of-order arrival
// ============================================================================
//
// Models the orphan-path interaction with fork-staging that
// block_processing.cpp:1431 ResolveOrphanChildren depends on:
//   - Fork blocks arrive in order [1, 3, 4, 2] (block 2 last).
//   - AddBlockToFork must succeed for each (the stager doesn't enforce
//     in-order arrival; orphan handling is upstream).
//   - Once all 4 are staged + PREVALIDATED, AllReceivedBlocksPrevalidated()
//     and GetHighestPrevalidatedHeight() return the expected values.
//
// Load-bearing behavioral observables (per PR7.2-RT-INFO-2 cleanup +
// PR8.6-RT-LOW-1 attribution fix):
//   * GetBlockAtHeight(h) returns non-null for each h post-delivery.
//     This is the actual proof of HEIGHT-INDEXED storage: under arrival-
//     order indexing, GetBlockAtHeight(34) (third delivered) would search
//     a different storage slot than (h=34) and return nullptr. The
//     non-null retrievability across the [31..34] heights after out-of-
//     order [31, 33, 34, 32] delivery is the height-indexing assertion.
//   * GetReceivedBlockCount monotonically increases through delivery
//     (proves no duplicate-collision or delivery-drop, but is consistent
//     with either height OR arrival-order indexing — see above).
//   * Mid-state: AllReceivedBlocksPrevalidated == false with all PENDING.
//   * Post-transition: AllReceivedBlocksPrevalidated == true.
//   * GetHighestPrevalidatedHeight returns fork tip (34), NOT block 33
//     (the highest delivered before block 32). Proves the gate iterates
//     by stored height, not delivery sequence.
void test_legacy_out_of_order_arrival()
{
    std::cout << "  test_legacy_out_of_order_arrival..." << std::flush;
    ResetForkManagerState();

    auto& fm = ForkManager::GetInstance();

    constexpr int32_t kForkPoint = 30;
    constexpr int32_t kExpectedTip = 34;  // 4 blocks: 31..34
    constexpr int32_t kCurrentChainHeight = 33;

    auto expectedHashes = MakeExpectedHashes(kForkPoint, kExpectedTip,
                                             /*hash_base=*/0xC0);
    uint256 forkTipHash = expectedHashes[kExpectedTip];

    auto fork = fm.CreateForkCandidate(g_node_context, forkTipHash, kCurrentChainHeight,
                                       kForkPoint, kExpectedTip,
                                       expectedHashes).fork;
    assert(fork != nullptr);
    assert(fork->GetBlockCount() == 4);
    assert(fork->GetReceivedBlockCount() == 0);

    // Out-of-order delivery: heights [31, 33, 34, 32].
    const int32_t delivery_order[] = {kForkPoint + 1, kForkPoint + 3,
                                      kForkPoint + 4, kForkPoint + 2};

    int32_t expected_received = 0;
    for (int32_t h : delivery_order) {
        CBlock blk = MakeSyntheticBlock(static_cast<uint8_t>(h), h);
        uint256 hash = expectedHashes[h];

        // Load-bearing: hash-matching against m_expectedHashes succeeds
        // regardless of delivery order.
        assert(fork->IsExpectedBlock(hash, h));

        // Load-bearing: stager accepts out-of-order arrivals; counter
        // increases on each AddBlockToFork (consistent with height-
        // indexed OR arrival-order-indexed storage).
        assert(fork->AddBlock(blk, hash, h));
        ++expected_received;
        assert(fork->GetReceivedBlockCount() == expected_received);
    }

    assert(fork->GetReceivedBlockCount() == 4);
    assert(fork->HasAllBlocks());

    // PR8.6-RT-LOW-1: explicit height-indexing proof.
    //   Under arrival-order indexing, GetBlockAtHeight(34) (delivered
    //   third) would search storage slot 2 vs the height-keyed map's
    //   key=34, and return nullptr. The non-null retrievability across
    //   ALL [forkPoint+1 .. expectedTip] heights after out-of-order
    //   delivery is the height-indexing assertion.
    for (int32_t h = kForkPoint + 1; h <= kExpectedTip; ++h) {
        auto fb = fork->CopyForkBlockAtHeight(h);
        assert(fb.has_value());  // height-indexed retrievability
        assert(fb->height == h);  // stored height matches retrieval key
    }

    // Mid-state observable: with all 4 PENDING, AllReceivedBlocksPrevalidated
    // is false. Proves the gate is real (not constant-true).
    assert(!fork->AllReceivedBlocksPrevalidated());

    // Synthetic prevalidation in delivery order (the orphan path's
    // model: each block is pre-validated when it arrives + parent is
    // present).
    for (int32_t h : delivery_order) {
        assert(fork->HasBlockAtHeight(h));
        ForceVerdict(fork, h, ForkBlockStatus::PREVALIDATED);
    }

    // Load-bearing: gate function transitions false -> true post-
    // prevalidation across all 4 blocks. Crucially, this would FAIL
    // if the stager indexed by arrival order (block 32 would be at
    // a different storage slot than its height suggests, and the
    // gate would not see it).
    assert(fork->AllReceivedBlocksPrevalidated());

    // Load-bearing: GetHighestPrevalidatedHeight returns the fork tip
    // (height 34), NOT the highest height delivered before the last
    // (block 33). Proves the gate iterates by stored height, NOT
    // by delivery sequence.
    assert(fork->GetHighestPrevalidatedHeight() == kExpectedTip);

    fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");
    assert(!fm.HasActiveFork());
    assert(fm.GetActiveFork() == nullptr);

    std::cout << " OK\n";
}

// ============================================================================
// Case 4 (optional, schedule-permitting per Cursor v0.2.1 CONCERN #4):
// excessive hash-mismatch cancel
// ============================================================================
//
// Models block_processing.cpp:556-566 hash-mismatch path:
//   - Block arrives in fork's height range with wrong hash
//   - fork->RecordHashMismatch() increments counter
//   - After threshold, fork->HasExcessiveHashMismatches() returns true
//   - CancelFork fires
//
// Anti-vacuous observables:
//   * RecordHashMismatch returns the new count (proves it incremented).
//   * HasExcessiveHashMismatches() flips false -> true at threshold.
void test_legacy_excessive_hash_mismatch()
{
    std::cout << "  test_legacy_excessive_hash_mismatch..." << std::flush;
    ResetForkManagerState();

    auto& fm = ForkManager::GetInstance();

    constexpr int32_t kForkPoint = 40;
    constexpr int32_t kExpectedTip = 42;
    auto expectedHashes = MakeExpectedHashes(kForkPoint, kExpectedTip,
                                             /*hash_base=*/0xD0);

    auto fork = fm.CreateForkCandidate(g_node_context, expectedHashes[kExpectedTip],
                                       /*currentChainHeight=*/41,
                                       kForkPoint, kExpectedTip,
                                       expectedHashes).fork;
    assert(fork != nullptr);

    // Pre-threshold: HasExcessiveHashMismatches() == false.
    assert(!fork->HasExcessiveHashMismatches());

    // Iterate RecordHashMismatch up to and just past the threshold. The
    // public threshold constant (MAX_HASH_MISMATCHES) lives in
    // fork_candidate.h:271 as a private static constexpr; we don't depend
    // on its exact value. We iterate enough times to exceed any reasonable
    // threshold + verify the predicate becomes true at SOME point.
    int observed_count = 0;
    for (int i = 0; i < 50; ++i) {
        // R3: the no-arg back door is deleted; count through the hash overload
        // (a distinct hash per iteration, so each one counts).
        observed_count = fork->RecordHashMismatch(MakeHash(static_cast<uint8_t>(i + 1)));
        // Observable: counter monotonically increases (not stuck).
        assert(observed_count == i + 1);
        if (fork->HasExcessiveHashMismatches()) break;
    }

    // Threshold was reached within 50 iterations.
    assert(fork->HasExcessiveHashMismatches());

    fm.CancelActive(g_node_context, CancelReason::Operator, "Excessive hash mismatches");
    assert(!fm.HasActiveFork());

    std::cout << " OK\n";
}

// ============================================================================
// Case 5 (PR8.5 — Phase 7 deferred test case 5): fork timeout
// ============================================================================
//
// Models the timeout path that ibd_coordinator surfaces via Tick() when a
// fork stalls (no new blocks arrive within ForkCandidate::GetTimeoutSeconds()
// of the most recent block). Production logs at fork_manager.cpp:757
// "[ForkManager] Fork timed out (...)" and CancelFork fires.
//
// Test infrastructure: SetLastBlockTimeForTest backdates m_lastBlockTime
// without sleeping. Real wall-clock waits would make the suite minutes-
// long (timeout floor is 60s); the seam is justified per the PR7.2-style
// synthetic-block pattern — production observers (IsTimedOut +
// GetTimeoutSeconds) compute on the same field the seam writes.
//
// Load-bearing behavioral observables:
//   * GetTimeoutSeconds returns a positive deterministic value
//     (computed from blocks_needed; not a constant).
//   * IsTimedOut transitions false -> true after backdating beyond
//     GetTimeoutSeconds (proves the comparison is real, not stuck).
//   * IsTimedOut returns false when backdated short of the threshold
//     (proves the comparison's other branch).
//   * Singleton lifecycle observable: cancel-after-timeout matches
//     the production Tick handler's behavior.
void test_legacy_fork_timeout()
{
    std::cout << "  test_legacy_fork_timeout..." << std::flush;
    ResetForkManagerState();

    auto& fm = ForkManager::GetInstance();

    // Small fork: blocks_needed=2 → GetTimeoutSeconds returns 60s
    // (the floor for any fork; computed via 60 + (2/10)*5 = 60).
    constexpr int32_t kForkPoint = 50;
    constexpr int32_t kExpectedTip = 52;
    constexpr int32_t kCurrentChainHeight = 51;

    auto expectedHashes = MakeExpectedHashes(kForkPoint, kExpectedTip,
                                             /*hash_base=*/0xE0);

    auto fork = fm.CreateForkCandidate(g_node_context, expectedHashes[kExpectedTip],
                                       kCurrentChainHeight,
                                       kForkPoint, kExpectedTip,
                                       expectedHashes).fork;
    assert(fork != nullptr);

    // Load-bearing: GetTimeoutSeconds returns the floor for a small fork.
    const int timeout_s = fork->GetTimeoutSeconds();
    assert(timeout_s == 60);  // 60 + (2/10)*5 = 60 exactly for kBlocksNeeded=2

    // Pre-condition: a freshly-created fork with m_lastBlockTime = now
    // is NOT timed out.
    assert(!fork->IsTimedOut());

    // Backdate by less than the threshold (30s of a 60s timeout).
    auto now = std::chrono::steady_clock::now();
    fork->SetLastBlockTimeForTest(now - std::chrono::seconds(30));

    // Load-bearing: IsTimedOut returns false short of the threshold
    // (proves the comparison's negative branch).
    assert(!fork->IsTimedOut());

    // Backdate by more than the threshold (90s of a 60s timeout).
    fork->SetLastBlockTimeForTest(now - std::chrono::seconds(90));

    // Load-bearing: IsTimedOut transitions false -> true at the threshold.
    assert(fork->IsTimedOut());

    // Cancel as the production Tick handler would (mirrors fork_manager.cpp:757
    // "[ForkManager] Fork timed out" + CancelFork).
    fm.CancelActive(g_node_context, CancelReason::Operator, "Fork timeout");
    assert(!fm.HasActiveFork());
    assert(fm.GetActiveFork() == nullptr);

    std::cout << " OK\n";
}

// ============================================================================
// Case 6: an invalid VDF proof with a high-work nBits claim is REJECTED
// ============================================================================
//
// The rule: ForkManager::ValidatePoW must verify the proof of every
// IsVDFBlock() block (above the assume-valid height); an invalid proof must
// never reach PREVALIDATED or drive TriggerChainSwitch.
//
// Load-bearing observables (all against the PRODUCTION PreValidateBlock):
//   * PreValidateBlock returns false.
//   * status == INVALID and invalidReason == "Invalid proof of work" — i.e.
//     the rejection came from the PoW step, not structure (step 1) and not
//     MIK (step 3, disabled by the fixture).
//   * AllReceivedBlocksPrevalidated() is false (TriggerChainSwitch's gate).
//   * Second arm: an HONEST proof with nBits == 0 is rejected with the same
//     reason — pins the IsValidPoWTarget conjunct independently of the
//     Wesolowski conjunct.
// Mutation: restore `if (block.IsVDFBlock()) return true;` -> both arms RED.
void test_legacy_vdf_garbage_proof_rejected()
{
    std::cout << "  test_legacy_vdf_garbage_proof_rejected..." << std::flush;
    VDFStagingParamsFixture fx(/*vdfAssumeValidHeight=*/0);
    auto& fm = ForkManager::GetInstance();

    const uint256 prev = MakePrev(0xAB);
    const int32_t height = 100;
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x11);

    // Arm 1: fabricated proof (reaches the class-group verify) + inflated nBits.
    {
        CBlock forged = MakeForgedVDFBlock(prev, height, minerAddr);
        forged.nBits = 0x1a00ffff;  // claims far more work than the honest block
        StagedResult r = StageAndPrevalidate(forged, height, 0xC1);
        assert(!r.prevalidated);
        assert(r.fb->status == ForkBlockStatus::INVALID);
        assert(r.fb->invalidReason == "Invalid proof of work");
        assert(!r.fork->AllReceivedBlocksPrevalidated());
        assert(r.fork->GetHighestPrevalidatedHeight() < height);
        fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");
    }

    // Arm 2: honest proof, but nBits expands to a ZERO target.
    {
        CBlock honest = MakeHonestVDFBlock(prev, height, minerAddr);
        honest.nBits = 0;
        StagedResult r = StageAndPrevalidate(honest, height, 0xC2);
        assert(!r.prevalidated);
        assert(r.fb->status == ForkBlockStatus::INVALID);
        assert(r.fb->invalidReason == "Invalid proof of work");
        fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");
    }

    assert(!fm.HasActiveFork());
    std::cout << " OK\n";
}

// ============================================================================
// Case 7: positive control: honest VDF proof is ACCEPTED
// ============================================================================
//
// Proves case 6 is not a constant-false: a genuine vdf::compute proof at the
// fixture iteration count, sane nBits, passes the PoW arm and (MIK disabled
// by the fixture) the whole PreValidateBlock pipeline -> PREVALIDATED, and
// the TriggerChainSwitch gate opens.
void test_legacy_vdf_honest_proof_accepted()
{
    std::cout << "  test_legacy_vdf_honest_proof_accepted..." << std::flush;
    VDFStagingParamsFixture fx(/*vdfAssumeValidHeight=*/0);
    auto& fm = ForkManager::GetInstance();

    const uint256 prev = MakePrev(0xCD);
    const int32_t height = 250;
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x22);

    CBlock honest = MakeHonestVDFBlock(prev, height, minerAddr);
    StagedResult r = StageAndPrevalidate(honest, height, 0xC3);
    assert(r.prevalidated);
    assert(r.fb->status == ForkBlockStatus::PREVALIDATED);
    assert(r.fb->invalidReason.empty());
    assert(r.fork->AllReceivedBlocksPrevalidated());
    assert(r.fork->GetHighestPrevalidatedHeight() == height);

    fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");
    assert(!fm.HasActiveFork());
    std::cout << " OK\n";
}

// ============================================================================
// Case 8: historical skip is keyed to vdfAssumeValidHeight
// ============================================================================
//
// The staging PoW arm mirrors the connect path's dedicated VDF assume-valid
// knob (ConnectPathVerifyVDF), not dfmpAssumeValidHeight: at/below the
// checkpoint-pinned boundary the Wesolowski verify is skipped (pre-boundary
// DilV blocks were never proof-verified on a fresh sync, TS-2), at boundary+1
// it runs. Same forged block, two heights, opposite outcomes.
void test_legacy_vdf_assumevalid_gate()
{
    std::cout << "  test_legacy_vdf_assumevalid_gate..." << std::flush;
    constexpr int kAVH = 1000;
    VDFStagingParamsFixture fx(/*vdfAssumeValidHeight=*/kAVH);
    auto& fm = ForkManager::GetInstance();

    const uint256 prev = MakePrev(0xEF);
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x33);

    // AT the boundary: skipped (historical, checkpoint-anchored).
    {
        CBlock forged = MakeForgedVDFBlock(prev, kAVH, minerAddr);
        StagedResult r = StageAndPrevalidate(forged, kAVH, 0xC4);
        assert(r.prevalidated);
        assert(r.fb->status == ForkBlockStatus::PREVALIDATED);
        fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");
    }

    // ONE above the boundary: verified and rejected.
    {
        CBlock forged = MakeForgedVDFBlock(prev, kAVH + 1, minerAddr);
        StagedResult r = StageAndPrevalidate(forged, kAVH + 1, 0xC5);
        assert(!r.prevalidated);
        assert(r.fb->status == ForkBlockStatus::INVALID);
        assert(r.fb->invalidReason == "Invalid proof of work");
        fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");
    }

    assert(!fm.HasActiveFork());
    std::cout << " OK\n";
}

// ============================================================================
// Case 9: CON-20 — IBD-coordinator's DB-resident-fork-block re-feed path
//         cancels the fork on a failed pre-validation
// ============================================================================
//
// The rule (register CON-20): CIbdCoordinator::FetchBlocks()'s "fork block
// already in DB, re-stage it during the orphan re-scan" path
// (ibd_coordinator.cpp) must act on ForkManager::PreValidateBlock's return
// value, as the other PreValidateBlock callers (block_processing.cpp,
// chain_selector_impl.cpp) do: on a false return the fork candidate is
// cancelled rather than left active in staging.
//
// The decision is extracted into the private
// CIbdCoordinator::PrevalidateStagedForkBlock. This test drives that REAL
// production method end-to-end via the CON-20 test-only friend accessor
// (IbdForkPrevalidateTestAccess — the same seam IbdReorgBeltTestAccess uses
// for AttemptForkRecovery in reorg_belt_rebuild_flag_tests.cpp), with a real
// ForkManager fork candidate and a real v4 VDF block (same FORGE-A / honest-
// proof construction as cases 6-8). CIbdCoordinator needs only a default
// CChainState + NodeContext — PrevalidateStagedForkBlock touches neither's
// unset members beyond ClearInFlightState's null-guarded block_fetcher check.
//
// Load-bearing observables:
//   * Arm 1: an invalid proof is rejected (false, INVALID) AND the fork is
//     fully released (HasActiveFork() false, GetActiveFork() null).
//   * Arm 2 (positive control): an honest proof is accepted (true,
//     PREVALIDATED) and the fork stays staged (HasActiveFork() true) —
//     proves arm 1's cancellation isn't a constant-cancel.
//
// Mutation: revert PrevalidateStagedForkBlock to
// "ForkManager::GetInstance().PreValidateBlock(forkBlock, db); return true;"
// (discarding the result) -> arm 1's
// "!fm.HasActiveFork()" assertion goes RED (the block is still
// rejected, but the fork is never released).
void test_ibd_prevalidate_cancels_fork_on_failure()
{
    std::cout << "  test_ibd_prevalidate_cancels_fork_on_failure..." << std::flush;
    VDFStagingParamsFixture fx(/*vdfAssumeValidHeight=*/0);
    auto& fm = ForkManager::GetInstance();

    CChainState cs;
    NodeContext ctx;  // every component left null; PrevalidateStagedForkBlock
                      // only touches ctx via ClearInFlightState's null-guarded
                      // block_fetcher check.
    CIbdCoordinator coordinator(cs, ctx);

    const uint256 prev = MakePrev(0x77);
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x44);

    // Arm 1: invalid proof -- must be rejected AND must not leave an active fork.
    {
        const int32_t height = 500;
        ResetForkManagerState();
        const int32_t forkPoint = height - 1;
        std::map<int32_t, uint256> expected;
        expected[height] = MakeHash(0xF1);
        auto fork = fm.CreateForkCandidate(g_node_context, expected[height], forkPoint, forkPoint,
                                           height, expected).fork;
        assert(fork != nullptr);
        assert(fm.HasActiveFork());

        CBlock forged = MakeForgedVDFBlock(prev, height, minerAddr);
        forged.nBits = 0x1a00ffff;  // claims far more work than the honest block
        assert(fork->AddBlock(forged, expected[height], height));
        assert(fork->GetBlockStatus(height) == ForkBlockStatus::PENDING);

        CBlockchainDB db;  // never opened -- MIK step out of scope, per fixture
        const bool prevalidated =
            IbdForkPrevalidateTestAccess::Drive(coordinator, fork, height, db);

        assert(!prevalidated);
        assert(fork->GetBlockStatus(height) == ForkBlockStatus::INVALID);
        // Load-bearing: the fork must be released after a failed pre-validation.
        assert(!fm.HasActiveFork());
        assert(fm.GetActiveFork() == nullptr);
    }

    // Arm 2 (positive control): honest proof -- accepted, fork stays staged.
    {
        const int32_t height = 501;
        ResetForkManagerState();
        const int32_t forkPoint = height - 1;
        std::map<int32_t, uint256> expected;
        expected[height] = MakeHash(0xF2);
        auto fork = fm.CreateForkCandidate(g_node_context, expected[height], forkPoint, forkPoint,
                                           height, expected).fork;
        assert(fork != nullptr);

        CBlock honest = MakeHonestVDFBlock(prev, height, minerAddr);
        assert(fork->AddBlock(honest, expected[height], height));
        assert(fork->GetBlockStatus(height) == ForkBlockStatus::PENDING);

        CBlockchainDB db;
        const bool prevalidated =
            IbdForkPrevalidateTestAccess::Drive(coordinator, fork, height, db);

        assert(prevalidated);
        assert(fork->GetBlockStatus(height) == ForkBlockStatus::PREVALIDATED);
        // Load-bearing: NOT cancelled -- still staged, proving arm 1's
        // cancellation is conditional on failure, not unconditional.
        assert(fm.HasActiveFork());
        fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");
    }

    assert(!fm.HasActiveFork());
    std::cout << " OK\n";
}

// ============================================================================
int main()
{
    std::cout << "Phase 7 PR7.2 (+ PR8.5 deferred-finding cleanup) —\n";
    std::cout << "  Fork-staging legacy-path regression tests\n";
    std::cout << "  (state-machine-level; PreValidateBlock + TriggerChainSwitch +\n";
    std::cout << "   ProcessNewBlock end-to-end exercised by Phase 8 bash harness\n";
    std::cout << "   `scripts/four_node_local.sh` — see file header)\n\n";

    try {
        test_legacy_happy_fork_path();
        test_legacy_pre_validation_failure();
        test_legacy_out_of_order_arrival();
        test_legacy_excessive_hash_mismatch();
        test_legacy_fork_timeout();
        test_legacy_vdf_garbage_proof_rejected();
        test_legacy_vdf_honest_proof_accepted();
        test_legacy_vdf_assumevalid_gate();
        test_ibd_prevalidate_cancels_fork_on_failure();
    } catch (const std::exception& e) {
        std::cerr << "\nFAILED: " << e.what() << "\n";
        return 1;
    }

    std::cout << "\nAll fork-staging legacy-path regression tests passed.\n";
    std::cout << "  9 cases: happy / failure / out-of-order / hash-mismatch / timeout /\n";
    std::cout << "           vdf-garbage-proof-rejected / vdf-honest-accepted / vdf-avh-gate /\n";
    std::cout << "           ibd-coordinator-prevalidate-cancels-fork (CON-20).\n";
    return 0;
}

#pragma GCC diagnostic pop  // PR8.6-RT-MEDIUM-1 deprecated-decl scope close
