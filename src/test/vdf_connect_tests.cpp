// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * VDF connect-path wiring KATs.
 *
 * CheckVDFProof() verifies a DilV v4 block's Wesolowski VDF proof AND its
 * coinbase commitment. It must run on every accept path, so it is wired onto
 * the connect path via the VdfGatePasses() seam, gated for IBD by a dedicated
 * vdfAssumeValidHeight.
 *
 * These KATs hit that seam as a (near-)pure function of
 * (block, height, prevHash, fInitialBlockDownload) + g_chainParams — the same
 * approach connect_checks_tests.cpp uses to prove the C-R3 connect validator is
 * enforced and load-bearing without constructing a full PoW/MIK/attestation
 * block to reach the real ConnectTip. The connect site calls ConnectPathCheckVDF
 * UNCONDITIONALLY in ConnectTip's reorg-safe region (outside every
 * `if (!skipValidation)`), so the seam's verdict is the connect-path verdict for
 * both normal AND reorg/fork-activation connects.
 *
 * Anti-vacuity (mutation corroboration): the honest v4 block is the positive
 * control for the FORGE-A rejection. FORGE-A satisfies BOTH cheap checks
 * (vdfProofHash == SHA3(proof) AND vdfOutput == SHA3(proof[0:formSize])) so it
 * reaches the expensive class-group Wesolowski step — and is rejected there
 * while the honest block is accepted. If the Wesolowski verify were a no-op both
 * would pass; only a live, discriminating verify yields ACCEPT(honest) +
 * REJECT(forged). And the gate KATs redden under a skip-when-should-verify
 * mutation.
 */

#include <boost/test/unit_test.hpp>

#include <consensus/connect_checks.h>
#include <consensus/vdf_validation.h>
#include <consensus/validation.h>   // CBlockValidator (BuildMerkleRoot)
#include <consensus/chain.h>        // CChainState / ConnectTip (integration test)
#include <node/block_index.h>       // CBlockIndex (integration test)
#include <core/node_context.h>      // g_node_context (integration test)
#include <vdf/vdf.h>
#include <test/dilv_params_fixture.h>
#include <test/slot_clock_violation_fixture.h>   // D5: an undeclared clock contract violation fails the test
#include <vdf/coinbase_vdf.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <core/chainparams.h>
#include <crypto/sha3.h>
#include <uint256.h>

#include <memory>

#include <array>
#include <vector>
#include <string>
#include <cstring>

// ===== L1 PR-1: v4.5.3 port (includes) =====
// Headers for the ported v4.5.3 cases below. They sit here, at file scope,
// because the suite body is a namespace and a standard header must not be
// first included inside one.
#include <consensus/pow.h>            // GetNextWorkRequired, ChainWorkGreaterThan, IsValidPoWTarget
#include <consensus/reorg_wal.h>      // CReorgWAL (restart-safety check)
#include <node/blockchain_storage.h>  // CBlockchainDB
#include <node/mempool.h>             // CTxMemPool
#include <node/utxo_set.h>            // CUTXOSet
#include <consensus/params.h>         // mining-tax constants (Phase 2.5 coinbase rule)
#include <net/headers_manager.h>      // CHeadersManager
#include <test/pollgap_test_access.h>   // POLLGAP: send recorder, QueueForTest, PollGapTestAccess
#include <net/orphan_manager.h>       // COrphanManager
#include <node/block_processing.h>    // ProcessNewBlock, BlockProcessResult
#include <node/fork_manager.h>        // ForkManager
#include <util/logging.h>             // g_verbose
#include <net/blockencodings.h>       // PartiallyDownloadedBlock
#include <net/block_fetcher.h>
#include <future>
#include <thread>
#include <net/block_tracker.h>
#include <node/ibd_coordinator.h>
#include <node/startup_rejudge.h>   // HOSTLOOP C5
#include <net/connman.h>       // CConnman: NETH-2 arms install a live one
#include <net/net.h>
#include <net/node.h>           // CNode, NetBackpressure
#include <net/peers.h>
#include <net/socket.h>
#include <node/block_validation_queue.h>
#include <node/genesis.h>             // Genesis::GetGenesisHash (process-wide cache)
#include <test/scoped_chain_params.h> // ChainParamsRestorer
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <streambuf>
#include <type_traits>
#include <utility>

extern CChainState g_chainstate;      // ProcessNewBlock is wired to the global chainstate
// ===== L1 PR-1: v4.5.3 port (includes end) =====

// CON-23: ConnectPathCheckVDF now returns a tri-state ConnectGateVerdict.
// These cases were written against the boolean contract and their assertions
// are unchanged in meaning: PASS is the old true, anything else the old false.
// The STATE_UNAVAILABLE arm — the whole point of CON-23 — is asserted
// separately below, because a shim that collapses it to false would hide it.
static bool VdfGatePasses(const CBlock& block,
                          int nHeight,
                          const uint256& prevHash,
                          bool fInitialBlockDownload,
                          std::string& error) {
    return ConnectPathCheckVDF(block, nHeight, prevHash,
                               fInitialBlockDownload, error)
           == ConnectGateVerdict::PASS;
}


// Hex into a local buffer (test diagnostics): the L1 diff adds no stream
// format manipulator line anywhere (contract A-21).
static std::string TestHex(unsigned long long v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%llx", v);
    return buf;
}
static std::string TestHexPad(unsigned long long v, int width) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%0*llx", width, v);
    return buf;
}

// Defined only in test_dilithion's DILITHION_TEST_HOOKS object of
// block_processing.cpp; the header declares them only under that macro, and this
// translation unit is not compiled with it, so declare them here.
uint64_t TestOnlyCmpctDecodeCount();
uint64_t TestOnlyCmpctGetHeadersCount();
uint64_t TestOnlyCmpctGetDataCount();
uint64_t TestOnlyCmpctRegisterCount();
void TestOnlyForceCmpctInitStatus(int status);
uint64_t TestOnlyCmpctGetBlockTxnCount();
void TestOnlyCmpctSetGonePeer(int peer_id);
void TestOnlyCmpctForceSendFailure(bool fail);
void TestOnlyCmpctSetBetweenAcquisitionsHook(std::function<void()> hook);
void TestOnlyCmpctSetAfterFallbackHook(std::function<void()> hook);
// Defined in fdset_guard_tests.cpp (D5 fold 8): one whole wire frame through the real receive loop (ReceiveMsgBytes).
bool NethDeliverFrameViaRecv(int peer_id, const std::string& cmd, const std::vector<uint8_t>& payload, bool& stamp_matched);

// Friend of CHeadersManager (headers_manager.h): the pending-parent record readers. (The per-peer GETHEADERS
// entries are read and written through PollGapTestAccess, pollgap_test_access.h.)
struct CmpctPregateTestAccess {
    // NETH-2: the parents ProcessHeaders has requested (m_pendingParentRequests), and the
    // global header-request time RequestHeaders stamps, as the push-refusal arms read them.
    static size_t PendingParentCount(CHeadersManager& hm) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        return hm.m_pendingParentRequests.size();
    }
    static bool IsParentPending(CHeadersManager& hm, const uint256& parent) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        return hm.m_pendingParentRequests.count(parent) != 0;
    }
    // NETH-4 fold R6 (F7): the pending parents are timestamped, so an arm ages them instead of waiting.
    static void AgePendingParents(CHeadersManager& hm, int secs) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        for (auto& kv : hm.m_pendingParentRequests) kv.second -= std::chrono::seconds(secs);
    }
};

// Defined in fdset_guard_tests.cpp: a CNode (no socket) registered in the connection manager.
CNode* NethAddNode(CConnman& c, int id);

BOOST_AUTO_TEST_SUITE(vdf_connect_tests)

namespace {

// DilVParamsFixture and TEST_VDF_ITERS live in test/dilv_params_fixture.h (lifted
// for v4.6.0 lane D5 so a second suite can run under DilV parameters).
using dilithion_test::DilVParamsFixture;
constexpr uint64_t TEST_VDF_ITERS = dilithion_test::TEST_VDF_ITERS;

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
// ExtractCoinbaseAddress recovers it and the challenge derivation is symmetric)
// and whose coinbase scriptSig embeds `proof`. The header VDF fields are caller-
// supplied so honest and forged variants can be modelled precisely.
CBlock MakeVDFBlock(const uint256& prevHash,
                    const std::array<uint8_t, 20>& minerAddr,
                    const std::vector<uint8_t>& proof,
                    const uint256& vdfOutput,
                    const uint256& vdfProofHash,
                    int32_t nVersion = CBlockHeader::VDF_VERSION) {
    CTransaction cb;
    cb.nVersion = 1; cb.nLockTime = 0;
    // Leading coinbase scriptSig filler (height push / extranonce); ExtractProof
    // scans for the VDF_TAG so the exact prefix is irrelevant.
    std::vector<uint8_t> ss = {0x04, 0x01, 0x02, 0x03, 0x04};
    CTxIn cbIn(COutPoint(), ss);
    CoinbaseVDF::EmbedProof(cbIn, proof);
    cb.vin.push_back(cbIn);
    cb.vout.push_back(CTxOut(5000000000ULL, P2PKH(minerAddr)));
    CTransactionRef cbRef = MakeTransactionRef(cb);

    CBlock block;
    block.nVersion = nVersion;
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

// Compute a genuine VDF proof for (prevHash, height, minerAddr) at TEST_VDF_ITERS.
vdf::VDFResult ComputeHonest(const uint256& prevHash, int height,
                             const std::array<uint8_t, 20>& minerAddr) {
    std::array<uint8_t, 32> challenge = ComputeVDFChallenge(prevHash, height, minerAddr);
    return vdf::compute(challenge, TEST_VDF_ITERS);
}

}  // namespace

// ============================================================================
// GATE HELPER — pure-function KATs (ConnectPathMaySkipVDFVerify / VerifyVDF)
// Mutation target: a skip-when-should-verify flip reddens these directly.
// ============================================================================

BOOST_AUTO_TEST_CASE(vdf_gate_default_zero_always_verifies) {
    // vdfAssumeValidHeight == 0 (the default on every network/relaunch, and the
    // null-params fail-safe) => NEVER skip, at ANY height, in or out of IBD.
    BOOST_CHECK(!ConnectPathMaySkipVDFVerify(1,     0, /*IBD=*/true));
    BOOST_CHECK(!ConnectPathMaySkipVDFVerify(1,     0, /*IBD=*/false));
    BOOST_CHECK(!ConnectPathMaySkipVDFVerify(100000, 0, /*IBD=*/true));
    BOOST_CHECK(!ConnectPathMaySkipVDFVerify(1,    -1, /*IBD=*/true));
    // ConnectPathVerifyVDF returns TRUE (must verify) for all of the above.
    BOOST_CHECK( ConnectPathVerifyVDF(nullptr, 100, /*IBD=*/true));   // fail-safe
    BOOST_CHECK( ConnectPathVerifyVDF(nullptr, 100, /*IBD=*/false));
}

BOOST_AUTO_TEST_CASE(vdf_gate_configured_height_semantics) {
    const int AVH = 1000;
    // Skip ONLY when configured (>0) AND at/below the height AND still in IBD.
    BOOST_CHECK( ConnectPathMaySkipVDFVerify(100,  AVH, /*IBD=*/true));   // below, IBD
    BOOST_CHECK( ConnectPathMaySkipVDFVerify(1000, AVH, /*IBD=*/true));   // boundary
    BOOST_CHECK(!ConnectPathMaySkipVDFVerify(1001, AVH, /*IBD=*/true));   // above
    BOOST_CHECK(!ConnectPathMaySkipVDFVerify(100,  AVH, /*IBD=*/false));  // tip: never skip
}

namespace {
// PROFILE-AWARE invariant (replaces every `vdfAssumeValidHeight == 0` literal).
// Two shipped profiles must both pass:
//   * RELAUNCH profile: vdfAssumeValidHeight == 0 on every network.
//   * DEPLOY-GRANDFATHER profile (DilV 218800 / DIL 84931): a positive
//     vdfAssumeValidHeight that MUST be pinned by a hash-anchored checkpoint at
//     exactly that height (unpinned boundary == VDF-proof-skip theft window).
void RequireVDFAVHInvariant(const Dilithion::ChainParams& p, const char* who) {
    const int avh = p.vdfAssumeValidHeight;
    if (avh > 0) {
        BOOST_REQUIRE_MESSAGE(p.HasCheckpointAtHeight(avh),
            who << ": vdfAssumeValidHeight=" << avh
                << " is > 0 but has NO hash-anchored checkpoint at that exact height");
    }
    std::string err;
    BOOST_REQUIRE_MESSAGE(p.ValidateAssumeValidCheckpoints(err), who << ": " << err);
}
}  // namespace

// Every shipped network satisfies the invariant; the non-production networks
// (Regtest / Testnet) carry NO VDF assume-valid boundary at all.
BOOST_AUTO_TEST_CASE(vdf_profile_avh_invariant_all_networks) {
    RequireVDFAVHInvariant(Dilithion::ChainParams::DilV(),    "DilV");
    RequireVDFAVHInvariant(Dilithion::ChainParams::Mainnet(), "Mainnet");
    RequireVDFAVHInvariant(Dilithion::ChainParams::Testnet(), "Testnet");
    RequireVDFAVHInvariant(Dilithion::ChainParams::Regtest(), "Regtest");
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::Regtest().vdfAssumeValidHeight, 0);
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::Testnet().vdfAssumeValidHeight, 0);
    // Discriminating: an unpinned positive boundary is caught.
    Dilithion::ChainParams bad = Dilithion::ChainParams::DilV();
    bad.vdfAssumeValidHeight = 77777;   // no checkpoint at 77777
    BOOST_CHECK(!bad.HasCheckpointAtHeight(77777));
    std::string err;
    BOOST_CHECK(!bad.ValidateAssumeValidCheckpoints(err));
}

BOOST_FIXTURE_TEST_CASE(vdf_gate_dilv_params_default_verify_all_heights, DilVParamsFixture) {
    // Profile-aware: under the relaunch profile (AVH==0) every DilV block
    // verifies its VDF proof at every height, in IBD or not. Under the
    // deploy-grandfather profile (AVH pinned by a checkpoint) the tip ALWAYS
    // verifies at every height, and IBD verifies every height ABOVE the boundary.
    RequireVDFAVHInvariant(*Dilithion::g_chainParams, "fixture(DilV)");
    const int avh = Dilithion::g_chainParams->vdfAssumeValidHeight;
    for (int h : {1, 100, 44233, 200000, 218801, 500000}) {
        // Tip (post-IBD): never skipped, whatever the profile.
        BOOST_CHECK_MESSAGE(ConnectPathVerifyVDF(Dilithion::g_chainParams, h, /*IBD=*/false),
                            "DilV must verify VDF at the tip at height " << h);
        // IBD: verified iff above the (possibly zero) boundary.
        const bool expectVerify = (avh <= 0) || (h > avh);
        BOOST_CHECK_MESSAGE(ConnectPathVerifyVDF(Dilithion::g_chainParams, h, /*IBD=*/true) == expectVerify,
                            "DilV vdfAssumeValidHeight=" << avh << " IBD verify at height " << h
                            << " expected " << expectVerify);
    }
    // Relaunch profile modelled explicitly on the fixture-owned copy: AVH=0 =>
    // verify everywhere, in IBD too.
    Dilithion::g_chainParams->vdfAssumeValidHeight = 0;
    for (int h : {1, 100, 44233, 200000, 500000}) {
        BOOST_CHECK(ConnectPathVerifyVDF(Dilithion::g_chainParams, h, /*IBD=*/true));
        BOOST_CHECK(ConnectPathVerifyVDF(Dilithion::g_chainParams, h, /*IBD=*/false));
    }
}

// ============================================================================
// The ARRIVAL-time preflight must NOT re-run the expensive Wesolowski verify
// for a block we ALREADY have; repeated delivery of a known-valid v4 block
// must not cost a full verify per message.
//
// ShouldRunVDFArrivalPreflight is the single decision point ProcessNewBlock uses
// to gate the arrival preflight. Returning false == the expensive
// ConnectPathCheckVDF is skipped. Pure fn => directly mutation-provable.
//
// Mutation target: deleting the `&& !alreadyHaveBlockData` term (the fix) flips
// the "known block => skip" assertion from false to true => this test reddens.
// ============================================================================

BOOST_AUTO_TEST_CASE(vdf_medium2_known_block_skips_arrival_preflight) {
    // FRESH unknown v4 block on the authoritative path, outside IBD => RUN.
    // (Positive control: proves the guard is not "always skip" / always-false.)
    BOOST_CHECK(ShouldRunVDFArrivalPreflight(/*isVDF=*/true, /*parentActive=*/true,
                                             /*alreadyHave=*/false, /*IBD=*/false));

    // THE FIX: the SAME block once we already hold its data => SKIP. This is the
    // replayed-known-valid-tip case — no second expensive verify.
    BOOST_CHECK(!ShouldRunVDFArrivalPreflight(/*isVDF=*/true, /*parentActive=*/true,
                                              /*alreadyHave=*/true, /*IBD=*/false));

    // A FRESH FORGED block is never "already have" (its data is never stored; the
    // reject path only sets BLOCK_FAILED_VALID on an already-indexed entry), so it
    // still RUNS the preflight => still rejected + peer scored. The dedup gate does
    // NOT weaken forgery rejection.
    BOOST_CHECK(ShouldRunVDFArrivalPreflight(/*isVDF=*/true, /*parentActive=*/true,
                                             /*alreadyHave=*/false, /*IBD=*/false));

    // IBD exemption preserved: never preflight while our own sync is behind.
    BOOST_CHECK(!ShouldRunVDFArrivalPreflight(/*isVDF=*/true, /*parentActive=*/true,
                                              /*alreadyHave=*/false, /*IBD=*/true));

    // Orphan / competing-fork (parent NOT on active chain): never preflighted /
    // scored — height was guessed (BUG #246 chain-mismatch discipline).
    BOOST_CHECK(!ShouldRunVDFArrivalPreflight(/*isVDF=*/true, /*parentActive=*/false,
                                              /*alreadyHave=*/false, /*IBD=*/false));

    // Non-VDF (pre-v4 / DIL PoW) block: no VDF proof to verify => never preflight.
    BOOST_CHECK(!ShouldRunVDFArrivalPreflight(/*isVDF=*/false, /*parentActive=*/true,
                                              /*alreadyHave=*/false, /*IBD=*/false));

    // Belt-and-braces: a known block is skipped regardless of IBD/orphan state —
    // the dedup term dominates. Any of these turning true under the delete-the-term
    // mutation reddens the test.
    BOOST_CHECK(!ShouldRunVDFArrivalPreflight(/*isVDF=*/true, /*parentActive=*/true,
                                              /*alreadyHave=*/true, /*IBD=*/true));
}

// ============================================================================
// CONNECT-PATH SEAM — honest ACCEPT / forged REJECT (the security property)
// ============================================================================

BOOST_FIXTURE_TEST_CASE(vdf_connect_honest_block_accepted, DilVParamsFixture) {
    const uint256 prev = MakePrev(0xAB);
    const int height = 100;
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x11);

    vdf::VDFResult r = ComputeHonest(prev, height, minerAddr);
    BOOST_REQUIRE(!r.proof.empty());  // compute produced a real proof

    uint256 out; std::memcpy(out.data, r.output.data(), 32);
    uint256 ph = CoinbaseVDF::ComputeProofHash(r.proof);
    CBlock honest = MakeVDFBlock(prev, minerAddr, r.proof, out, ph);

    // Positive control through the connect-path seam (post-IBD tip connect).
    std::string err;
    BOOST_CHECK_MESSAGE(VdfGatePasses(honest, height, prev, /*IBD=*/false, err),
                        "honest v4 block must be ACCEPTED on the connect path; err=" << err);
    // And directly through CheckVDFProof at the same iteration count.
    std::string err2;
    BOOST_CHECK(CheckVDFProof(honest, height, prev, TEST_VDF_ITERS, err2));
}

BOOST_FIXTURE_TEST_CASE(vdf_connect_forged_proof_rejected, DilVParamsFixture) {
    const uint256 prev = MakePrev(0xAB);
    const int height = 100;
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x11);

    // Establish the honest proof size (200 = 2*formSize) from a real compute so
    // FORGE-A matches the length verify() requires.
    vdf::VDFResult r = ComputeHonest(prev, height, minerAddr);
    BOOST_REQUIRE(!r.proof.empty());
    const size_t proofLen = r.proof.size();
    const size_t formSize = proofLen / 2;

    // FORGE-A: fabricated proof bytes, with BOTH commitments recomputed so every
    // cheap check passes and the block reaches the class-group Wesolowski step.
    std::vector<uint8_t> fproof(proofLen);
    for (size_t i = 0; i < proofLen; ++i) fproof[i] = (uint8_t)((i * 7u + 1u) & 0xFF);
    uint256 fph = CoinbaseVDF::ComputeProofHash(fproof);            // step-5 commitment OK
    uint256 fout; SHA3_256(fproof.data(), formSize, fout.data);     // verify() output-consistency OK
    CBlock forged = MakeVDFBlock(prev, minerAddr, fproof, fout, fph);

    // Rejected on the connect path (default vdfAssumeValidHeight=0 => verify).
    std::string err;
    BOOST_CHECK_MESSAGE(!VdfGatePasses(forged, height, prev, /*IBD=*/false, err),
                        "FORGE-A must be REJECTED on the connect path");
    BOOST_CHECK_MESSAGE(err.find("Wesolowski") != std::string::npos,
                        "rejection must come from the class-group verify, got: " << err);

    // Also rejected when IBD=true. Profile-aware: under the relaunch profile
    // (vdfAssumeValidHeight==0, no dormant skip window) that holds at THIS
    // height; under the deploy-grandfather profile the skip window is
    // checkpoint-pinned (invariant asserted) and ends at the boundary, so the
    // same forged block is still rejected in IBD at boundary+1.
    RequireVDFAVHInvariant(*Dilithion::g_chainParams, "fixture(DilV)");
    const int avh = Dilithion::g_chainParams->vdfAssumeValidHeight;
    const int ibdHeight = (avh > 0) ? avh + 1 : height;
    std::string errIbd;
    BOOST_CHECK_MESSAGE(!VdfGatePasses(forged, ibdHeight, prev, /*IBD=*/true, errIbd),
                        "forged block must be REJECTED in IBD at height " << ibdHeight
                        << " (vdfAssumeValidHeight=" << avh << ")");
    // Relaunch profile modelled explicitly: AVH=0 => rejected in IBD at the low height too.
    Dilithion::g_chainParams->vdfAssumeValidHeight = 0;
    std::string errIbd0;
    BOOST_CHECK(!VdfGatePasses(forged, height, prev, /*IBD=*/true, errIbd0));
}

BOOST_FIXTURE_TEST_CASE(vdf_connect_commitment_tamper_rejected, DilVParamsFixture) {
    // N2: honest proof but a flipped header vdfProofHash => rejected at the cheap
    // commitment step (proves step-5 commitment is on the connect path too).
    const uint256 prev = MakePrev(0xCD);
    const int height = 250;
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x22);

    vdf::VDFResult r = ComputeHonest(prev, height, minerAddr);
    BOOST_REQUIRE(!r.proof.empty());
    uint256 out; std::memcpy(out.data, r.output.data(), 32);
    uint256 ph = CoinbaseVDF::ComputeProofHash(r.proof);
    ph.data[0] ^= 0xFF;  // tamper the commitment

    CBlock tampered = MakeVDFBlock(prev, minerAddr, r.proof, out, ph);
    std::string err;
    BOOST_CHECK(!VdfGatePasses(tampered, height, prev, /*IBD=*/false, err));
    BOOST_CHECK_MESSAGE(err.find("commitment") != std::string::npos ||
                        err.find("mismatch") != std::string::npos,
                        "expected commitment-mismatch rejection, got: " << err);
}

// ============================================================================
// GATE WIRING through the seam — the SAME forged block is skipped ONLY under a
// configured vdfAssumeValidHeight + IBD + at/below boundary, and verified
// otherwise. Proves the assume-valid gate is actually wired into the seam.
// ============================================================================

BOOST_FIXTURE_TEST_CASE(vdf_connect_assumevalid_gate_wired, DilVParamsFixture) {
    const uint256 prev = MakePrev(0xAB);
    const int height = 100;
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x11);

    vdf::VDFResult r = ComputeHonest(prev, height, minerAddr);
    BOOST_REQUIRE(!r.proof.empty());
    std::vector<uint8_t> fproof(r.proof.size());
    for (size_t i = 0; i < fproof.size(); ++i) fproof[i] = (uint8_t)((i * 7u + 1u) & 0xFF);
    uint256 fph = CoinbaseVDF::ComputeProofHash(fproof);
    uint256 fout; SHA3_256(fproof.data(), fproof.size() / 2, fout.data);
    CBlock forged = MakeVDFBlock(prev, minerAddr, fproof, fout, fph);

    // Configure a positive assume-valid height above the block height.
    Dilithion::g_chainParams->vdfAssumeValidHeight = 1000;

    std::string err;
    // IBD + at/below boundary => SKIP => forged block is (wrongly, but by design)
    // ACCEPTED — this is the assume-valid IBD optimisation firing.
    BOOST_CHECK_MESSAGE(VdfGatePasses(forged, height, prev, /*IBD=*/true, err),
                        "assume-valid+IBD+below-boundary must SKIP the verify; err=" << err);
    // Same block at the tip (post-IBD) => never skipped => REJECTED.
    BOOST_CHECK(!VdfGatePasses(forged, height, prev, /*IBD=*/false, err));
    // Same block above the boundary in IBD => not skipped => REJECTED.
    BOOST_CHECK(!VdfGatePasses(forged, /*height=*/2000, prev, /*IBD=*/true, err));
}

// ============================================================================
// EXEMPTIONS — non-VDF (pre-v4) blocks and genesis are unaffected.
// ============================================================================

BOOST_FIXTURE_TEST_CASE(vdf_connect_non_vdf_and_genesis_exempt, DilVParamsFixture) {
    const uint256 prev = MakePrev(0xEF);
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x33);

    // A pre-v4 block (nVersion=1) is not a VDF block: seam returns true regardless
    // of the (here empty/garbage) VDF header fields.
    std::vector<uint8_t> junk(200, 0x00);
    CBlock legacy = MakeVDFBlock(prev, minerAddr, junk, MakePrev(0x01), MakePrev(0x02),
                                 /*nVersion=*/1);
    std::string err;
    BOOST_CHECK(VdfGatePasses(legacy, 100, prev, /*IBD=*/false, err));

    // Genesis (height 0) is exempt even for a v4 block.
    CBlock v4 = MakeVDFBlock(prev, minerAddr, junk, MakePrev(0x01), MakePrev(0x02));
    BOOST_CHECK(VdfGatePasses(v4, /*height=*/0, prev, /*IBD=*/false, err));
}

// ============================================================================
// LOW-1 — assume-valid boundary MUST be pinned by a checkpoint at that exact
// height. Mutation target: dropping either clause of
// ValidateAssumeValidCheckpoints reddens the "unpinned => unsafe" assertions.
// ============================================================================

BOOST_AUTO_TEST_CASE(vdf_low1_assumevalid_requires_checkpoint_at_height) {
    Dilithion::ChainParams p = Dilithion::ChainParams::DilV();
    std::string err;

    // Shipped params: SAFE under either profile — relaunch (both boundaries 0 =>
    // skip unreachable) or deploy-grandfather (each positive boundary pinned by
    // a checkpoint at exactly that height). Assert the invariant, not a literal.
    RequireVDFAVHInvariant(p, "DilV shipped");
    if (p.scriptAssumeValidHeight > 0) {
        BOOST_REQUIRE(p.HasCheckpointAtHeight(p.scriptAssumeValidHeight));
    }
    BOOST_CHECK(p.ValidateAssumeValidCheckpoints(err));

    // vdfAssumeValidHeight > 0 with NO checkpoint at that height => UNSAFE.
    p.vdfAssumeValidHeight = 50000;
    BOOST_CHECK_MESSAGE(!p.ValidateAssumeValidCheckpoints(err),
                        "unpinned vdfAssumeValidHeight must be rejected");
    BOOST_CHECK(err.find("vdfAssumeValidHeight") != std::string::npos);

    // Pin it with a hash-anchored checkpoint at exactly that height => SAFE.
    p.checkpoints.emplace_back(50000, MakePrev(0x7A));
    BOOST_CHECK_MESSAGE(p.ValidateAssumeValidCheckpoints(err),
                        "a checkpoint at the exact boundary makes it safe; err=" << err);

    // A checkpoint at a DIFFERENT height does not pin the boundary => UNSAFE.
    p.vdfAssumeValidHeight = 60000;   // no checkpoint at 60000
    BOOST_CHECK(!p.ValidateAssumeValidCheckpoints(err));

    // The same rule holds for the script signature-skip boundary.
    Dilithion::ChainParams s = Dilithion::ChainParams::DilV();
    s.scriptAssumeValidHeight = 12345;
    BOOST_CHECK(!s.ValidateAssumeValidCheckpoints(err));
    BOOST_CHECK(err.find("scriptAssumeValidHeight") != std::string::npos);
    s.checkpoints.emplace_back(12345, MakePrev(0x3B));
    BOOST_CHECK(s.ValidateAssumeValidCheckpoints(err));

    // HasCheckpointAtHeight is exact-match only (not at-or-before).
    BOOST_CHECK(s.HasCheckpointAtHeight(12345));
    BOOST_CHECK(!s.HasCheckpointAtHeight(12344));
}

// ============================================================================
// REGRESSION LOCK — full ConnectTip on the reorg / fork-activation connect path
// (skipValidation=true) MUST still reject a forged v4 block. This is the gap the
// implementer flagged: placement (the VDF call sits OUTSIDE every
// `if (!skipValidation)`) is correct now, but only an end-to-end skipValidation
// connect proves the call actually fires there. If a future refactor slides the
// VDF check back inside a `!skipValidation` guard, this test flips from
// REJECT(false + BLOCK_FAILED_VALID) to ACCEPT(true + BLOCK_VALID_CHAIN).
// ============================================================================

namespace {
// Restore the g_node_context consensus deps this test neutralises.
struct NodeContextGuard {
    CCooldownTracker* tracker;
    std::unique_ptr<digital_dna::DNARegistryDB> dna;
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync;
    NodeContextGuard() {
        tracker = g_node_context.cooldown_tracker;
        dna = std::move(g_node_context.dna_registry);
        sync = std::move(g_node_context.sync_coordinator);
        g_node_context.cooldown_tracker = nullptr;      // skip cooldown/consec/cap
        // dna_registry / sync_coordinator are now null (moved out) => DNA check
        // skipped and fInitialBlockDownload=false.
    }
    ~NodeContextGuard() {
        g_node_context.cooldown_tracker = tracker;
        g_node_context.dna_registry = std::move(dna);
        g_node_context.sync_coordinator = std::move(sync);
    }
};
}  // namespace

BOOST_FIXTURE_TEST_CASE(vdf_connecttip_forged_rejected_on_skipvalidation_reorg, DilVParamsFixture) {
    NodeContextGuard ncGuard;  // neutralise DNA/cooldown/sync deps; auto-restore

    const uint256 prev = MakePrev(0xAB);
    const int height = 100;   // <= DilV dfmpAssumeValidHeight => reorg-safe MIK/
                              // attestation checks are assume-valid-skipped, leaving
                              // the VDF gate as the decisive check.
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x11);

    // FORGE-A forged block: both commitments recomputed so it clears every cheap
    // check and reaches the class-group Wesolowski verify.
    vdf::VDFResult r = ComputeHonest(prev, height, minerAddr);
    BOOST_REQUIRE(!r.proof.empty());
    const size_t proofLen = r.proof.size();
    const size_t formSize = proofLen / 2;
    std::vector<uint8_t> fproof(proofLen);
    for (size_t i = 0; i < proofLen; ++i) fproof[i] = (uint8_t)((i * 7u + 1u) & 0xFF);
    uint256 fph = CoinbaseVDF::ComputeProofHash(fproof);
    uint256 fout; SHA3_256(fproof.data(), formSize, fout.data);
    CBlock forged = MakeVDFBlock(prev, minerAddr, fproof, fout, fph);

    // Minimal chainstate: no DB, no UTXO set, no mempool. With those null, the
    // ONLY consensus gate between ConnectTip entry and `return true` is the VDF
    // check — so a pass here would connect the block (non-vacuous: removing/moving
    // the VDF check flips this test green→accept).
    CChainState cs;
    CBlockIndex idx;              // default ctor: pprev=null, nStatus=0
    idx.nHeight = height;
    idx.nVersion = forged.nVersion;
    idx.phashBlock = MakePrev(0x5A);   // GetBlockHash() returns this (non-null)

    // skipValidation=true => the reorg / fork-activation connect path.
    const bool connected = cs.ConnectTip(&idx, forged, /*skipValidation=*/true);

    BOOST_CHECK_MESSAGE(!connected,
        "forged v4 block MUST be rejected on the skipValidation=true reorg-connect path");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0,
        "rejected forged block must be marked BLOCK_FAILED_VALID");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0,
        "forged block must NOT be marked connected");
}


// ============================================================================
// CON-23 — chainparams absent is a statement about OUR NODE, not a verdict
// ============================================================================

BOOST_FIXTURE_TEST_CASE(con23_null_chainparams_yields_state_unavailable_not_reject,
                        DilVParamsFixture) {
    // An HONEST block: with chainparams present this PASSES (asserted first, so
    // the case cannot pass vacuously on a block that was going to fail anyway).
    const uint256 prev = MakePrev(0xC2);
    const int height = 100;
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x23);

    vdf::VDFResult r = ComputeHonest(prev, height, minerAddr);
    BOOST_REQUIRE(!r.proof.empty());
    uint256 out; std::memcpy(out.data, r.output.data(), 32);
    uint256 ph = CoinbaseVDF::ComputeProofHash(r.proof);
    CBlock honest = MakeVDFBlock(prev, minerAddr, r.proof, out, ph);

    std::string errWith;
    BOOST_REQUIRE_MESSAGE(
        ConnectPathCheckVDF(honest, height, prev, /*IBD=*/false, errWith)
            == ConnectGateVerdict::PASS,
        "PRECONDITION: this block must PASS with chainparams present, or the "
        "STATE_UNAVAILABLE assertion below proves nothing; err=" << errWith);

    // Now remove the node's chainparams. The BLOCK is unchanged and still honest.
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;
    std::string errNull;
    const ConnectGateVerdict verdict =
        ConnectPathCheckVDF(honest, height, prev, /*IBD=*/false, errNull);
    Dilithion::g_chainParams = saved;   // restore before any assertion can throw

    BOOST_CHECK_MESSAGE(verdict == ConnectGateVerdict::STATE_UNAVAILABLE,
        "CON-23: with g_chainParams == nullptr the VDF gate MUST return "
        "STATE_UNAVAILABLE — the iteration count is unknowable, so the gate "
        "cannot reach a verdict about the block; err=" << errNull);

    // The load-bearing half: it must NOT be a verdict. Pre-CON-23 this returned
    // false (iters = 0 verified an honest proof and failed), and the call site
    // stamped BLOCK_FAILED_VALID — permanently exiling a valid block for a
    // node-local condition, the CON-11 defect class.
    BOOST_CHECK_MESSAGE(verdict != ConnectGateVerdict::REJECT,
        "CON-23: absent chainparams must NEVER be reported as REJECT — that "
        "writes a node-local condition into the block's permanent record");
}

// ---------------------------------------------------------------------------
// CON-23 ROUTING — exhaustive census, not a sample.
//
// The residual recorded against CON-23 was that its ARRIVAL-preflight routing
// was ARGUED from source rather than MEASURED, because measuring it appeared to
// need a ProcessNewBlock-level fixture (peer manager, headers manager, metrics,
// block fetcher). A confirmation review then declined to sign the "correct
// over all inputs" statement, which fired the acceptance condition.
//
// Extracting the decision into a pure total function collapses that problem.
// The routing's input domain is a three-valued enum, so these cases are a
// CENSUS of every input that can ever reach it — which is a STRONGER result
// than a fixture, not a weaker substitute for one: a fixture would have
// exercised whichever verdicts its scenarios happened to produce, and this
// covers all of them by construction.
//
// The property being pinned is the one CON-23 exists for:
//   punishing the sender is reserved for a verdict about the BLOCK.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(con23_routing_census_only_reject_may_punish) {
    // Every declared verdict, enumerated explicitly.
    //
    // ⚠️ An earlier version of this comment claimed the count assertion below
    // stops the census going stale if a verdict is added to ConnectGateVerdict
    // and not added here. IT DOES NOT, and the distinction matters: a count of
    // how many listed verdicts punish cannot detect a verdict that was never
    // listed. Nothing in a test can — the array is the census, so an unlisted
    // value is invisible to it by construction.
    //
    // The real guard is at the implementation, not here: ClassifyVDFPreflightVerdict
    // switches with no default label under `#pragma GCC diagnostic error
    // "-Wswitch"`, so a new enumerator fails the BUILD. That is measured, not
    // assumed — adding a fourth verdict produces
    //   error: enumeration value '...' not handled in switch [-Werror=switch]
    // and the object does not compile. The pragma is local precisely because
    // this tree sets no -Werror globally (Makefile:33), so relying on -Wswitch
    // alone would have been a guard nothing enforced.
    const ConnectGateVerdict kAllVerdicts[] = {
        ConnectGateVerdict::PASS,
        ConnectGateVerdict::STATE_UNAVAILABLE,
        ConnectGateVerdict::REJECT,
    };

    int punishCount = 0;
    for (const ConnectGateVerdict v : kAllVerdicts) {
        const VDFPreflightAction action = ClassifyVDFPreflightVerdict(v);
        if (action == VDFPreflightAction::PUNISH) {
            ++punishCount;
            BOOST_CHECK_MESSAGE(
                v == ConnectGateVerdict::REJECT,
                "CON-23: only REJECT — a verdict about the BLOCK — may punish the "
                "sender. Any other verdict punishing a peer is the CON-11 defect: "
                "harming an honest peer for OUR node's state.");
        }
    }

    // NON-VACUITY: if the loop punished nothing, the check above would pass
    // trivially and this test would certify nothing at all. This is what the
    // count is genuinely for — it guards the LOOP, not the enum.
    BOOST_CHECK_MESSAGE(punishCount == 1,
        "control: exactly one of the listed verdicts must map to PUNISH — zero "
        "would make the only-REJECT check vacuous, more than one means a "
        "non-verdict punishes.");
}

BOOST_AUTO_TEST_CASE(con23_routing_each_verdict_maps_exactly) {
    // The full mapping, pinned per-input. Stated as equalities so a silent
    // re-map in either direction is caught, not just the punish edge.
    BOOST_CHECK(ClassifyVDFPreflightVerdict(ConnectGateVerdict::PASS)
                == VDFPreflightAction::PROCEED);
    BOOST_CHECK(ClassifyVDFPreflightVerdict(ConnectGateVerdict::REJECT)
                == VDFPreflightAction::PUNISH);

    // The CON-23 arm itself: our own missing state must never reach the ladder.
    BOOST_CHECK_MESSAGE(
        ClassifyVDFPreflightVerdict(ConnectGateVerdict::STATE_UNAVAILABLE)
            == VDFPreflightAction::REPORT_ONLY,
        "CON-23: chainparams absent means WE could not evaluate the rule. The "
        "sender did nothing wrong, so: no ban, no InvalidateHeader, no "
        "RecordInvalidBlock, no BLOCK_FAILED_VALID.");
}

BOOST_AUTO_TEST_CASE(con23_routing_unknown_verdict_fails_safe) {
    // Defence in depth against a future widening of the enum. A value outside
    // the declared range must not punish. This is the arm that makes "any
    // future verdict we do not understand is REPORT_ONLY" a measured claim
    // rather than a comment.
    const ConnectGateVerdict bogus = static_cast<ConnectGateVerdict>(99);
    BOOST_CHECK_MESSAGE(
        ClassifyVDFPreflightVerdict(bogus) != VDFPreflightAction::PUNISH,
        "CON-23: an unrecognised verdict must fail SAFE. Punishing on a value we "
        "cannot interpret would let a future enum addition silently recreate the "
        "CON-11 defect.");
}

// ===== L1 PR-1: v4.5.3 port (begin) =====
// Cases ported from the v4.5.3 hotfix suite onto this tree (lane L1, PR-1).
// Where this tree's own behaviour differs from the v4.5.3 base, the case keeps
// its intent and asserts the same property through this tree's mechanics; each
// such adaptation is marked "ADAPTED (e18)" at the case. Helpers live in
// anonymous namespaces inside this section so later sections can reuse them.
namespace {
// BulkLoadHeaders takes the active chain by value on this tree
// (std::vector<ActiveChainHeader>, chain.h), not std::vector<CBlockIndex*>.
std::vector<ActiveChainHeader> ActiveHeaders(const std::vector<CBlockIndex*>& chain) {
    std::vector<ActiveChainHeader> out;
    out.reserve(chain.size());
    for (const CBlockIndex* p : chain) {
        ActiveChainHeader e;
        e.hash = p->GetBlockHash();
        e.header = p->header;
        e.height = p->nHeight;
        out.push_back(std::move(e));
    }
    return out;
}

// This tree pins the genesis hash in chainparams and refuses a recompute that
// does not match the pin (node/genesis.cpp GetGenesisHash). Under the unit-test
// RandomX key the DIL (RandomX) genesis recompute does not match its pin, so
// the first CHeadersManager built under DIL params would throw. The cache is
// process-wide and set once. Priming it under DilV params (a SHA3 genesis that
// matches its pin) gives a DIL case the state it has when it runs after the
// DilV cases in suite order. A later call is a no-op.
void PrimeGenesisCacheUnderDilV() {
    dilithion_test::ScopedChainParams dilv(Dilithion::ChainParams::DilV());
    (void)Genesis::GetGenesisHash();
}

// The context ProcessNewBlock receives. The v4.5.3 cases built a local
// NodeContext; on this tree a TU that constructs one must see CConnman's
// complete type, and every connman.h includer in test_dilithion is fenced by
// the FDSET seam build check (Makefile FDSET_SEAM_ODR_CHECK). So the ported
// cases hand ProcessNewBlock the global g_node_context instead, with every
// member ProcessNewBlock reads through `ctx.` cleared for the case and
// restored after it. A case then sets exactly the members its v4.5.3 local
// context set. g_node_context.connman cannot be saved here (incomplete type),
// so the case requires it to be empty rather than assuming it.
struct PnbCtxGuard {
    std::unique_ptr<CHeadersManager> headers_manager;
    std::unique_ptr<COrphanManager> orphan_manager;
    std::unique_ptr<CPeerManager> peer_manager;
    std::unique_ptr<CBlockFetcher> block_fetcher;
    std::unique_ptr<CBlockValidationQueue> validation_queue;
    CNetMessageProcessor* message_processor{nullptr};
    CAsyncBroadcaster* async_broadcaster{nullptr};
    CPeerMIKTracker* peer_mik_tracker{nullptr};
    CBlockchainDB* blockchain_db{nullptr};
    CIbdCoordinator* ibd_coordinator{nullptr};
    PnbCtxGuard() {
        NodeContext& g = g_node_context;
        BOOST_REQUIRE_MESSAGE(g.connman.get() == nullptr,
            "precondition: g_node_context.connman must be empty for the ProcessNewBlock cases");
        headers_manager = std::move(g.headers_manager);
        orphan_manager = std::move(g.orphan_manager);
        peer_manager = std::move(g.peer_manager);
        block_fetcher = std::move(g.block_fetcher);
        validation_queue = std::move(g.validation_queue);
        message_processor = g.message_processor; g.message_processor = nullptr;
        async_broadcaster = g.async_broadcaster; g.async_broadcaster = nullptr;
        peer_mik_tracker = g.peer_mik_tracker; g.peer_mik_tracker = nullptr;
        blockchain_db = g.blockchain_db; g.blockchain_db = nullptr;
        ibd_coordinator = g.ibd_coordinator; g.ibd_coordinator = nullptr;
    }
    ~PnbCtxGuard() {
        NodeContext& g = g_node_context;
        g.validation_queue = std::move(validation_queue);
        g.block_fetcher = std::move(block_fetcher);
        g.peer_manager = std::move(peer_manager);
        g.orphan_manager = std::move(orphan_manager);
        g.headers_manager = std::move(headers_manager);
        g.message_processor = message_processor;
        g.async_broadcaster = async_broadcaster;
        g.peer_mik_tracker = peer_mik_tracker;
        g.blockchain_db = blockchain_db;
        g.ibd_coordinator = ibd_coordinator;
    }
};
}  // namespace

// ============================================================================
// v4.5.3 HOTFIX (DilV) - connect-time WORK gate, regression + mutation locks.
//
// The gate (chain.cpp ConnectTip, outside every `if (!skipValidation)`):
//   (i)  IsValidPoWTarget(block.nBits) unconditional (every height > 0);
//   (ii) block.nBits == GetNextWorkRequired(pprev, nTime) for heights at/above
//        nBitsConnectInvariantHeight (DilV 1).
// Each case below names the mutant it kills. All use a GENUINE Wesolowski
// proof, so the VDF gate (which runs after the work gate) passes and the only
// thing that can reject the block is the work gate under test.
// ============================================================================
namespace {
struct HotfixVDFBlock {
    CBlock block;
    uint256 prev;
    int height;
};
HotfixVDFBlock MakeGenuineVDFBlock(uint32_t nBits, int height = 100) {
    HotfixVDFBlock b;
    b.prev = MakePrev(0xAB);
    b.height = height;
    std::array<uint8_t, 20> minerAddr; minerAddr.fill(0x11);
    vdf::VDFResult r = ComputeHonest(b.prev, height, minerAddr);
    BOOST_REQUIRE(!r.proof.empty());
    uint256 out; std::memcpy(out.data, r.output.data(), 32);
    uint256 ph = CoinbaseVDF::ComputeProofHash(r.proof);
    b.block = MakeVDFBlock(b.prev, minerAddr, r.proof, out, ph);
    b.block.nBits = nBits;   // set AFTER construction; the proof does not bind nBits
    std::string vdfErr;
    BOOST_REQUIRE_MESSAGE(VdfGatePasses(b.block, height, b.prev, /*IBD=*/false, vdfErr),
                          "precondition: the genuine VDF proof must verify at nBits 0x"
                          << TestHex(static_cast<unsigned long long>(nBits)) << "; err=" << vdfErr);
    return b;
}
// Connect through the REAL CChainState::ConnectTip with a minimal chainstate
// (no DB / UTXO / mempool), the same isolation the REGRESSION LOCK test uses.
struct ConnectResult { bool connected; bool failedValid; bool validChain; };
ConnectResult ConnectMinimal(const HotfixVDFBlock& b, bool skipValidation, uint8_t idxFill) {
    CChainState cs;
    CBlockIndex idx;               // pprev = nullptr
    idx.nHeight = b.height;
    idx.nVersion = b.block.nVersion;
    idx.nBits = b.block.nBits;
    idx.phashBlock = MakePrev(idxFill);
    ConnectResult res;
    res.connected = cs.ConnectTip(&idx, b.block, skipValidation);
    res.failedValid = (idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
    res.validChain = (idx.nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0;
    return res;
}
void RequireRejected(const ConnectResult& r, const char* what) {
    BOOST_CHECK_MESSAGE(!r.connected, what << ": must be REJECTED by ConnectTip");
    BOOST_CHECK_MESSAGE(r.failedValid, what << ": must be marked BLOCK_FAILED_VALID");
    BOOST_CHECK_MESSAGE(!r.validChain, what << ": must NOT be marked connected");
}
void RequireConnected(const ConnectResult& r, const char* what) {
    BOOST_CHECK_MESSAGE(r.connected, what << ": must CONNECT");
    BOOST_CHECK_MESSAGE(!r.failedValid, what << ": must NOT be marked failed");
    BOOST_CHECK_MESSAGE(r.validChain, what << ": must be marked BLOCK_VALID_CHAIN");
}
}  // namespace

// The 2026-09-24 incident class, as a regression lock: genuine proof + forged
// zero-mantissa nBits on the skipValidation=true reorg path is REJECTED.
// Kills: gate moved inside !skipValidation; whole gate deleted.
BOOST_FIXTURE_TEST_CASE(hotfix_v453_forged_zero_mantissa_nbits_rejected_on_reorg, DilVParamsFixture) {
    NodeContextGuard ncGuard;
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->nBitsConnectInvariantHeight, 1);
    HotfixVDFBlock b = MakeGenuineVDFBlock(0x1e000000u);
    RequireRejected(ConnectMinimal(b, /*skipValidation=*/true, 0x5B), "forged 0x1e000000 [reorg path]");
    RequireRejected(ConnectMinimal(b, /*skipValidation=*/false, 0x5C), "forged 0x1e000000 [normal path]");
}

// Positive control: the SAME construction with the honest DilV nBits connects
// on both paths (the gate rejects nothing honest; also makes the reject cases
// above non-vacuous - the harness CAN connect a block).
BOOST_FIXTURE_TEST_CASE(hotfix_v453_honest_nbits_connects_both_paths, DilVParamsFixture) {
    NodeContextGuard ncGuard;
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->genesisNBits, 0x1d00ffffu);
    HotfixVDFBlock b = MakeGenuineVDFBlock(0x1d00ffffu);
    RequireConnected(ConnectMinimal(b, /*skipValidation=*/true, 0x5D), "honest 0x1d00ffff [reorg path]");
    RequireConnected(ConnectMinimal(b, /*skipValidation=*/false, 0x5E), "honest 0x1d00ffff [normal path]");
}

// The inflation class IsValidPoWTarget alone does NOT close: a VALID encoding
// with a tiny target (0x03000001 => target 1 => ~2^255 work) and merely
// harder/easier ones. Only the equality rejects these.
// Kills: equality never rejects; expected := block.nBits; DilV knob set to 0;
//        gate moved inside !skipValidation.
BOOST_FIXTURE_TEST_CASE(hotfix_v453_valid_encoding_wrong_nbits_rejected_by_equality, DilVParamsFixture) {
    NodeContextGuard ncGuard;
    for (uint32_t bits : {0x03000001u, 0x1c00ffffu, 0x1d00fffeu, 0x1e00ffffu}) {
        uint256 t;
        BOOST_REQUIRE_MESSAGE(IsValidPoWTarget(bits, t),
            "precondition: 0x" << TestHex(static_cast<unsigned long long>(bits)) << " must be a VALID encoding, so only the equality can reject it");
        HotfixVDFBlock b = MakeGenuineVDFBlock(bits);
        RequireRejected(ConnectMinimal(b, /*skipValidation=*/true, 0x61), "valid-but-wrong nBits [reorg path]");
        RequireRejected(ConnectMinimal(b, /*skipValidation=*/false, 0x62), "valid-but-wrong nBits [normal path]");
    }
}

// Target sanity is UNCONDITIONAL: with the equality switched off (knob 0) or
// the block below the activation height, an invalid encoding is still rejected
// and a valid-but-wrong one connects (the gate is load-bearing both ways).
// Kills: IsValidPoWTarget check deleted; its powLimit arm deleted; the
//        `height >= gate` term dropped.
BOOST_FIXTURE_TEST_CASE(hotfix_v453_target_sanity_unconditional_equality_gated, DilVParamsFixture) {
    NodeContextGuard ncGuard;
    const int height = 100;
    for (int gate : {0, height + 1}) {
        owned->nBitsConnectInvariantHeight = gate;
        // zero mantissa, size > 32 overflow, over-easy (> powLimit 0x1f0fffff)
        for (uint32_t bad : {0x1e000000u, 0x21000001u, 0x2000ffffu, 0x1f100000u}) {
            uint256 t;
            BOOST_REQUIRE(!IsValidPoWTarget(bad, t));
            HotfixVDFBlock b = MakeGenuineVDFBlock(bad, height);
            RequireRejected(ConnectMinimal(b, /*skipValidation=*/true, 0x71), "invalid encoding, equality off [reorg path]");
        }
        HotfixVDFBlock ok = MakeGenuineVDFBlock(0x1c00ffffu, height);
        RequireConnected(ConnectMinimal(ok, /*skipValidation=*/true, 0x72), "valid-but-wrong nBits with equality OFF/below gate");
    }
    owned->nBitsConnectInvariantHeight = 1;
}

// Pins: the per-network knob values this tree ships, the fixed-nBits
// retarget answer on DilV, and the IsValidPoWTarget boundaries.
// ADAPTED (e18): the knob values are this tree's (chainparams.cpp): DIL
// 114,000, testnet 0, DilV 1, regtest 1. The v4.5.3 values had DIL at 0.
// Lane L1 never retargets this pin; a DIL knob change is lane L5's, in its own
// commit. RETARGETED by lane L5 (v4.6.0 activation discipline,
// D-DIL-2026-09-24-7): DIL's knob moved 24,500 -> 114,000, coupled to
// v460ActivationHeight (refused at startup otherwise); a re-pin moves this
// literal with it.
// Kills: DilV knob changed; powLimit arm deleted; zero check deleted.
BOOST_AUTO_TEST_CASE(hotfix_v453_params_and_predicate_pins) {
    dilithion_test::ChainParamsRestorer paramsRestorer;
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::DilV().nBitsConnectInvariantHeight, 1);
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::Regtest().nBitsConnectInvariantHeight, 1);
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::Mainnet().nBitsConnectInvariantHeight, 145000);
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::Mainnet().nBitsConnectInvariantHeight,
                      Dilithion::ChainParams::Mainnet().v460ActivationHeight);
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::Testnet().nBitsConnectInvariantHeight, 0);

    uint256 t;
    BOOST_CHECK( IsValidPoWTarget(0x1d00ffffu, t));   // DilV canonical
    BOOST_CHECK( IsValidPoWTarget(0x1f0fffffu, t));   // == powLimit (boundary, inclusive)
    BOOST_CHECK( IsValidPoWTarget(0x03000001u, t));   // tiny but valid: the equality rejects it
    BOOST_CHECK(!IsValidPoWTarget(0x00000000u, t));
    BOOST_CHECK(!IsValidPoWTarget(0x1e000000u, t));   // zero mantissa
    BOOST_CHECK(!IsValidPoWTarget(0x21000001u, t));   // size > 32
    BOOST_CHECK(!IsValidPoWTarget(0x1f100000u, t));   // just over powLimit
    BOOST_CHECK(!IsValidPoWTarget(0x2000ffffu, t));   // over-easy

    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    Dilithion::g_chainParams = &dilv;
    bool missing = true;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(nullptr, 1700000000, &missing), 0x1d00ffffu);
    BOOST_CHECK(!missing);
    CBlockIndex parent;
    parent.nHeight = 250000;
    parent.nBits = 0x1c00ffffu;
    parent.header.nBits = 0x1c00ffffu;
    missing = true;
    // the parent's own nBits is irrelevant on DilV (fixed-nBits branch)
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&parent, 1700000000, &missing), 0x1d00ffffu);
    BOOST_CHECK(!missing);
    Dilithion::g_chainParams = saved;
}

// ============================================================================
// v4.5.3 HOTFIX - END-TO-END: the LEGACY Case 3 reorg-then-rollback path.
//
// Every hotfix case above drives CChainState::ConnectTip directly on a lone
// CBlockIndex (ConnectMinimal). None drives the full reorg path:
//   * ActivateBestChain Case 3 compares a competing branch's PRE-CONNECT
//     nChainWork against the tip.
//   * A reorg disconnects blocks back to the fork point, connects the
//     competing branch with ConnectTip(skipValidation=true), and on failure
//     marks the remaining connect blocks BLOCK_FAILED_CHILD, disconnects what
//     it connected and reconnects the original blocks with
//     ConnectTip(skipValidation=true). A failed reconnect logs
//     "CRITICAL: ConnectTip failed during rollback! Chain state corrupted!".
// So safety rests on the connect-time work gate firing INSIDE that loop and
// the rollback restoring the original state exactly.
//
// Harness: the LEGACY selector (DILITHION_USE_NEW_CHAIN_SELECTOR unset, which
// is how every seed process runs), a real CBlockchainDB, CUTXOSet, CTxMemPool
// and reorg WAL in a fresh directory, real SHA3 VDF-block hashes, and a
// genuine Wesolowski proof on every block. The honest chain is built by the
// production entry point (ActivateBestChain Case 1, then Case 2 per block).
// Each competing block is staged the way ProcessNewBlock Phases 4/5 stage it
// (WriteBlock, MarkBlockReceived, pprev/nHeight, BuildChainWork,
// WriteBlockIndex, AddBlockIndex) and then handed to ActivateBestChain.
//
// Competing branch (why two blocks): arrival-time nBits checking depends on
// whether the parent is on the ACTIVE chain, so the fixture uses:
//   a1 = honest nBits, genuine proof, forks F blocks back (different miner);
//   a2 = child of a1, genuine proof, invalid nBits (0x1e000000: zero mantissa).
// The v4.5.3 churn fix now refuses a2 at arrival too (see
// hotfix_v453_e2e_churn_rejected_at_arrival_f59_k20, which drives the real
// ProcessNewBlock). These cases stage a2 directly and hand it to
// ActivateBestChain, so they measure the ConnectTip BACKSTOP that remains for
// any path that does not pass the arrival check.
// ============================================================================
namespace {

class E2ETeeBuf : public std::streambuf {
public:
    E2ETeeBuf(std::streambuf* orig, std::string* cap, std::mutex* mu)
        : m_orig(orig), m_cap(cap), m_mu(mu) {}
protected:
    int overflow(int c) override {
        if (c == traits_type::eof()) return traits_type::not_eof(c);
        std::lock_guard<std::mutex> g(*m_mu);
        m_cap->push_back(static_cast<char>(c));
        return m_orig->sputc(static_cast<char>(c));
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        std::lock_guard<std::mutex> g(*m_mu);
        m_cap->append(s, static_cast<size_t>(n));
        return m_orig->sputn(s, n);
    }
    int sync() override { return m_orig->pubsync(); }
private:
    std::streambuf* m_orig;
    std::string* m_cap;
    std::mutex* m_mu;
};

// Captures everything written to std::cout and std::cerr (the node's log
// streams) while still forwarding it, so the run's own output is unchanged.
struct E2ELogCapture {
    std::string text;
    std::mutex mu;
    E2ETeeBuf outTee;
    E2ETeeBuf errTee;
    std::streambuf* outOrig{nullptr};
    std::streambuf* errOrig{nullptr};
    E2ELogCapture()
        : outTee(std::cout.rdbuf(), &text, &mu), errTee(std::cerr.rdbuf(), &text, &mu) {
        outOrig = std::cout.rdbuf(&outTee);
        errOrig = std::cerr.rdbuf(&errTee);
    }
    ~E2ELogCapture() {
        std::cout.flush();
        std::cerr.flush();
        std::cout.rdbuf(outOrig);
        std::cerr.rdbuf(errOrig);
    }
    size_t Mark() { std::lock_guard<std::mutex> g(mu); return text.size(); }
    std::string Since(size_t mark) { std::lock_guard<std::mutex> g(mu); return text.substr(mark); }
};

// Counts node log lines holding `needle`. ADAPTED (e18): the run protocol
// uses --log_level=all, which makes Boost print every passed check, message
// text included, to the same stream the capture reads; a check message such
// as "no CRITICAL line" would otherwise count as a node CRITICAL line. Boost's
// own lines carry this source file's name and are skipped.
size_t E2ECountLines(const std::string& s, const char* needle) {
    size_t n = 0;
    std::istringstream is(s);
    std::string line;
    while (std::getline(is, line)) {
        if (line.find("vdf_connect_tests.cpp(") != std::string::npos) continue;   // Boost's own log line
        if (line.find(needle) != std::string::npos) ++n;
    }
    return n;
}

using E2EUtxoSnap = std::map<std::string, std::string>;

// Full content of the on-disk UTXO set (ApplyBlock/UndoBlock write through a
// leveldb batch, so iterating the DB sees every committed change).
E2EUtxoSnap E2ESnapshotUTXO(const CUTXOSet& u) {
    E2EUtxoSnap m;
    u.ForEach([&m](const COutPoint& op, const CUTXOEntry& e) {
        std::ostringstream k;
        k << op.hash.GetHex() << ":" << op.n;
        std::ostringstream v;
        v << e.out.nValue << "|" << e.nHeight << "|" << (e.fCoinBase ? 1 : 0) << "|";
        for (uint8_t b : e.out.scriptPubKey) v << TestHexPad(b, 2);
        m[k.str()] = v.str();
        return true;
    });
    return m;
}

bool E2ESaturated(const uint256& w) {
    for (int i = 0; i < 32; ++i) {
        if (static_cast<unsigned char>(w.data[i]) != 0xFF) return false;
    }
    return true;
}

std::string E2EHex32(uint32_t v) {
    std::ostringstream o;
    o << "0x" << TestHexPad(v, 8);
    return o.str();
}

std::string E2EFlags(uint32_t s) {
    std::ostringstream o;
    o << E2EHex32(s) << "[";
    if (s & CBlockIndex::BLOCK_VALID_CHAIN) o << " VALID_CHAIN(bit)";
    if (s & CBlockIndex::BLOCK_HAVE_DATA) o << " HAVE_DATA";
    if (s & CBlockIndex::BLOCK_FAILED_VALID) o << " FAILED_VALID";
    if (s & CBlockIndex::BLOCK_FAILED_CHILD) o << " FAILED_CHILD";
    o << " ]";
    return o.str();
}

// Genuine VDF block with a rule-conformant DilV coinbase: vout[0] pays the
// miner (the VDF challenge's address), vout[1] / vout[2] the Dev Fund and Dev
// Reward shares. `reuse` lets several blocks share ONE proof (the churn case).
CBlock E2EMakeTaxedBlock(const uint256& prev, int height,
                         const std::array<uint8_t, 20>& miner, uint32_t nBits,
                         const vdf::VDFResult* reuse = nullptr) {
    vdf::VDFResult own;
    if (reuse == nullptr) {
        own = ComputeHonest(prev, height, miner);
        reuse = &own;
    }
    BOOST_REQUIRE(!reuse->proof.empty());
    uint256 out;
    std::memcpy(out.data, reuse->output.data(), 32);
    const uint256 ph = CoinbaseVDF::ComputeProofHash(reuse->proof);

    const uint64_t subsidy = CBlockValidator::CalculateBlockSubsidy(static_cast<uint32_t>(height));
    const uint64_t tax = (subsidy * Consensus::MINING_TAX_PERCENT) / 100;
    const uint64_t devFund = (tax * Consensus::DEV_FUND_SHARE) / 100;
    const uint64_t devReward = tax - devFund;
    std::array<uint8_t, 20> fundAddr, rewardAddr;
    std::memcpy(fundAddr.data(), Consensus::DEV_FUND_PUBKEY_HASH, 20);
    std::memcpy(rewardAddr.data(), Consensus::DEV_REWARD_PUBKEY_HASH, 20);

    CTransaction cb;
    cb.nVersion = 1; cb.nLockTime = 0;
    std::vector<uint8_t> ss = {0x04, 0x01, 0x02, 0x03, 0x04};
    CTxIn cbIn(COutPoint(), ss);
    CoinbaseVDF::EmbedProof(cbIn, reuse->proof);
    cb.vin.push_back(cbIn);
    cb.vout.push_back(CTxOut(subsidy - tax, P2PKH(miner)));
    cb.vout.push_back(CTxOut(devFund, P2PKH(fundAddr)));
    cb.vout.push_back(CTxOut(devReward, P2PKH(rewardAddr)));
    CTransactionRef cbRef = MakeTransactionRef(cb);

    CBlock block;
    block.nVersion = CBlockHeader::VDF_VERSION;
    block.nTime = 1700000000;
    block.nBits = nBits;          // set before the hash is ever computed
    block.nNonce = 0;
    block.hashPrevBlock = prev;
    block.vdfOutput = out;
    block.vdfProofHash = ph;
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    std::vector<uint8_t> td = cbRef->Serialize();
    vtx.insert(vtx.end(), td.begin(), td.end());
    block.vtx = vtx;
    CBlockValidator v;
    block.hashMerkleRoot = v.BuildMerkleRoot(std::vector<CTransactionRef>{cbRef});
    return block;
}

// Genuine VDF block for (prev, height, miner). nBits is set BEFORE the block's
// hash is ever computed (CBlockHeader caches its hash).
// ADAPTED (e18): the coinbase carries the Dev Fund / Dev Reward outputs. This
// tree's connect-path validator (ConnectBlockChecks) enforces the mining-tax
// coinbase at ConnectTip, so the v4.5.3 single-output coinbase no longer
// connects; with the taxed coinbase every block here is valid except for the
// field a case deliberately forges.
CBlock E2EMakeBlock(const uint256& prev, int height,
                    const std::array<uint8_t, 20>& miner, uint32_t nBits) {
    return E2EMakeTaxedBlock(prev, height, miner, nBits);
}

// Removes the node directory LAST: declared first in E2ENode, so it is
// destroyed after the chainstate, mempool, UTXO set and block DB have closed.
struct E2EDirGuard {
    std::filesystem::path dir;
    ~E2EDirGuard() {
        if (dir.empty()) return;
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

// A real node's chainstate: block DB, UTXO set, mempool and reorg WAL, all in
// a fresh directory, with connect/disconnect callbacks counting every
// successful ConnectTip / DisconnectTip.
//
// bindGlobalChainstate: use g_chainstate instead of a private CChainState, for
// cases that drive the REAL arrival entry point (ProcessNewBlock is wired to
// g_chainstate). The global is Cleanup()'d on entry and exit and its DB / UTXO
// / mempool pointers are detached on exit. No reorg WAL is attached to it: a
// CChainState's WAL cannot be detached, and this directory is deleted on exit.
struct E2ENode {
    E2EDirGuard dirGuard;
    std::filesystem::path dir;
    CBlockchainDB db;
    CUTXOSet utxo;
    CTxMemPool mempool;
    std::unique_ptr<CChainState> ownedCs;  // null when bound to g_chainstate
    CChainState& cs;
    int connects{0};
    int disconnects{0};
    std::vector<CBlockIndex*> honest;  // honest[h] = the honest block at height h
    std::vector<CBlock> honestBlocks;

    explicit E2ENode(const std::string& tag, bool bindGlobalChainstate = false)
        : ownedCs(bindGlobalChainstate ? nullptr : std::make_unique<CChainState>()),
          cs(bindGlobalChainstate ? g_chainstate : *ownedCs) {
        namespace fs = std::filesystem;
        const char* dd = std::getenv("DILITHION_DATADIR");
        fs::path base = (dd && *dd) ? fs::path(dd) : fs::temp_directory_path();
        base /= "v453_e2e_reorg";
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = base / (tag + "_" + std::to_string(stamp));
        dirGuard.dir = dir;
        fs::create_directories(dir / "blocks");
        fs::create_directories(dir / "chainstate");
        BOOST_REQUIRE(db.Open((dir / "blocks").string(), true));
        BOOST_REQUIRE(utxo.Open((dir / "chainstate").string(), true));
        if (!ownedCs) cs.Cleanup();   // the global may hold another case's index
        cs.SetDatabase(&db);
        cs.SetUTXOSet(&utxo);
        cs.SetMemPool(&mempool);
        if (ownedCs) BOOST_REQUIRE(cs.InitializeWAL(dir.string()));
        cs.RegisterBlockConnectCallback([this](const CBlock&, int, const uint256&) { ++connects; });
        cs.RegisterBlockDisconnectCallback([this](const CBlock&, int, const uint256&) { ++disconnects; });
    }
    ~E2ENode() {
        cs.Cleanup();   // also drops the callbacks that capture `this`
        if (!ownedCs) {
            cs.SetDatabase(nullptr);
            cs.SetUTXOSet(nullptr);
            cs.SetMemPool(nullptr);
        }
    }

    // ProcessNewBlock Phases 4/5: persist the block, build and persist its index.
    CBlockIndex* Stage(const CBlock& blk, CBlockIndex* parent) {
        const uint256 hash = blk.GetHash();
        BOOST_REQUIRE(db.WriteBlock(hash, blk));
        auto idx = std::make_unique<CBlockIndex>(blk);
        idx->phashBlock = hash;
        idx->MarkBlockReceived();
        idx->pprev = parent;
        idx->nHeight = parent ? parent->nHeight + 1 : 0;
        idx->BuildChainWork();
        BOOST_REQUIRE(db.WriteBlockIndex(hash, *idx));
        BOOST_REQUIRE(cs.AddBlockIndex(hash, std::move(idx)));
        CBlockIndex* p = cs.GetBlockIndex(hash);
        BOOST_REQUIRE(p != nullptr);
        return p;
    }

    // Honest chain 0..H through the production entry point (Case 1, then Case 2).
    void BuildHonest(int H, const std::array<uint8_t, 20>& miner) {
        CBlockIndex* parent = nullptr;
        for (int h = 0; h <= H; ++h) {
            const uint256 prev = parent ? parent->GetBlockHash() : uint256();
            // The honest nBits is exactly what the retarget rule requires.
            const uint32_t bits = GetNextWorkRequired(parent, 1700000000);
            CBlock blk = E2EMakeBlock(prev, h, miner, bits);
            CBlockIndex* p = Stage(blk, parent);
            bool reorg = false;
            BOOST_REQUIRE_MESSAGE(cs.ActivateBestChain(p, blk, reorg),
                "honest block " << h << " must connect through ActivateBestChain");
            BOOST_REQUIRE_MESSAGE(cs.GetTip() == p, "honest block " << h << " must become the tip");
            honest.push_back(p);
            honestBlocks.push_back(blk);
            parent = p;
        }
        BOOST_REQUIRE_EQUAL(cs.GetHeight(), H);
    }
};

struct E2EState {
    uint256 tipHash;
    int height{-1};
    uint256 work;
    uint256 bestBlock;
    E2EUtxoSnap utxo;
    uint64_t nUTXOs{0};
    uint64_t total{0};
};

E2EState E2ECapture(E2ENode& n) {
    E2EState s;
    CBlockIndex* tip = n.cs.GetTip();
    BOOST_REQUIRE(tip != nullptr);
    s.tipHash = tip->GetBlockHash();
    s.height = n.cs.GetHeight();
    s.work = tip->nChainWork;
    BOOST_REQUIRE(n.db.ReadBestBlock(s.bestBlock));
    s.utxo = E2ESnapshotUTXO(n.utxo);
    s.nUTXOs = n.utxo.GetUTXOCount();
    s.total = n.utxo.GetTotalAmount();
    return s;
}

// The honest state must be restored EXACTLY: tip, height, chain work, the
// persisted best block, and the full UTXO set content.
void E2ERequireUnchanged(E2ENode& n, const E2EState& before, const std::string& what) {
    E2EState after = E2ECapture(n);
    BOOST_CHECK_MESSAGE(after.tipHash == before.tipHash,
        "TIP SWITCHED (" << what << "): tip " << after.tipHash.GetHex().substr(0, 16)
        << " height " << after.height << ", expected honest tip "
        << before.tipHash.GetHex().substr(0, 16) << " height " << before.height);
    BOOST_CHECK_MESSAGE(after.height == before.height,
        what << ": height " << after.height << " != " << before.height);
    BOOST_CHECK_MESSAGE(std::memcmp(after.work.data, before.work.data, 32) == 0,
        what << ": tip chain work changed (" << after.work.GetHex() << " vs " << before.work.GetHex() << ")");
    BOOST_CHECK_MESSAGE(after.bestBlock == before.bestBlock,
        what << ": persisted best block changed to " << after.bestBlock.GetHex().substr(0, 16));
    BOOST_CHECK_MESSAGE(after.utxo == before.utxo,
        what << ": UTXO set content changed (" << after.utxo.size() << " entries vs "
        << before.utxo.size() << ")");
    BOOST_CHECK_MESSAGE(after.nUTXOs == before.nUTXOs && after.total == before.total,
        what << ": UTXO stats changed (count " << after.nUTXOs << " vs " << before.nUTXOs
        << ", amount " << after.total << " vs " << before.total << ")");
}

uint32_t E2EPersistedStatus(E2ENode& n, const uint256& hash) {
    CBlockIndex disk;
    if (!n.db.ReadBlockIndex(hash, disk)) return 0xFFFFFFFFu;
    return disk.nStatus;
}

}  // namespace

// Fork depths 1, 10 and 59 (all within Consensus::MAX_REORG_DEPTH = 60).
// Kills: the connect-time work gate deleted or moved inside !skipValidation
// (the tip switches: see the inverse control on 11a3d085); a rollback that
// fails to restore the UTXO set, the tip, or the persisted best block.
BOOST_FIXTURE_TEST_CASE(hotfix_v453_e2e_legacy_case3_forged_nbits_rolled_back, DilVParamsFixture) {
    BOOST_REQUIRE_MESSAGE(std::getenv("DILITHION_USE_NEW_CHAIN_SELECTOR") == nullptr,
        "this case pins the LEGACY Case 3 selector (the production path on every seed): "
        "DILITHION_USE_NEW_CHAIN_SELECTOR must be unset");
    E2ELogCapture log;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 70;
    const uint32_t kForged = 0x1e000000u;

    for (int F : {1, 10, 59}) {
        NodeContextGuard ncGuard;  // no cooldown tracker / DNA registry / sync coordinator (not IBD)
        const size_t runMark = log.Mark();
        E2ENode n("f" + std::to_string(F));
        n.BuildHonest(H, honestMiner);
        const E2EState before = E2ECapture(n);
        BOOST_REQUIRE_MESSAGE(before.utxo.size() >= static_cast<size_t>(H),
            "non-vacuity: the honest chain must have populated the UTXO set; got " << before.utxo.size());

        const int forkHeight = H - F;
        CBlockIndex* forkIdx = n.honest[forkHeight];
        CBlock b1 = E2EMakeBlock(forkIdx->GetBlockHash(), forkHeight + 1, attackMiner,
                                 GetNextWorkRequired(forkIdx, 1700000000));
        CBlockIndex* a1 = n.Stage(b1, forkIdx);
        CBlock b2 = E2EMakeBlock(a1->GetBlockHash(), forkHeight + 2, attackMiner, kForged);
        CBlockIndex* a2 = n.Stage(b2, a1);

        // Premise: the forged branch WINS the pre-connect work comparison.
        BOOST_REQUIRE_MESSAGE(E2ESaturated(a2->nChainWork),
            "premise: forged block chain work must saturate to 0xFF..FF; F=" << F);
        BOOST_REQUIRE_MESSAGE(ChainWorkGreaterThan(a2->nChainWork, n.cs.GetTip()->nChainWork),
            "premise: forged branch must out-weigh the honest tip; F=" << F);
        BOOST_REQUIRE(a1->pprev == forkIdx && a2->pprev == a1);

        const size_t mark = log.Mark();
        const int c0 = n.connects, d0 = n.disconnects;
        bool reorg = false;
        const auto t0 = std::chrono::steady_clock::now();
        const bool ok = n.cs.ActivateBestChain(a2, b2, reorg);
        const auto t1 = std::chrono::steady_clock::now();
        const std::string attackLog = log.Since(mark);
        const int dConn = n.connects - c0, dDisc = n.disconnects - d0;
        const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

        std::cout << "E2E_RESULT F=" << F << " abc_return=" << ok << " reorgOccurred=" << reorg
                  << " tip_height=" << n.cs.GetHeight()
                  << " tip_is_honest=" << (n.cs.GetTip() == n.honest[H])
                  << " tip_is_forged=" << (n.cs.GetTip() == a2)
                  << " disconnects=" << dDisc << " connects=" << dConn
                  << " a1=" << E2EFlags(a1->nStatus) << " a2=" << E2EFlags(a2->nStatus)
                  << " a2_persisted=" << E2EFlags(E2EPersistedStatus(n, a2->GetBlockHash()))
                  << " critical_lines=" << E2ECountLines(attackLog, "CRITICAL")
                  << " wall_ms=" << ms << std::endl;

        // 1. Safety: the honest state is restored exactly.
        E2ERequireUnchanged(n, before, "F=" + std::to_string(F));
        BOOST_CHECK_MESSAGE(n.cs.GetTip() != a2, "the tip must never be the forged block; F=" << F);
        BOOST_CHECK_MESSAGE((n.honest[H]->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0,
            "the honest tip must be connected again; F=" << F);
        for (int h = forkHeight + 1; h <= H; ++h) {
            BOOST_CHECK_MESSAGE((n.honest[h]->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0 &&
                                !n.honest[h]->IsInvalid(),
                "honest block " << h << " must be reconnected and not failed; F=" << F
                << " status=" << E2EFlags(n.honest[h]->nStatus));
        }
        BOOST_CHECK_MESSAGE(!reorg, "reorgOccurred must be false; F=" << F);
        BOOST_CHECK_MESSAGE(!ok, "ActivateBestChain returns false after an aborted reorg; F=" << F);

        // 2. The forged block is marked BLOCK_FAILED_VALID, in memory and on disk.
        BOOST_CHECK_MESSAGE((a2->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0,
            "forged block must carry BLOCK_FAILED_VALID; F=" << F << " got " << E2EFlags(a2->nStatus));
        BOOST_CHECK_MESSAGE((a2->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0,
            "forged block must not be marked connected; F=" << F);
        BOOST_CHECK_MESSAGE((E2EPersistedStatus(n, a2->GetBlockHash()) & CBlockIndex::BLOCK_FAILED_VALID) != 0,
            "BLOCK_FAILED_VALID must be persisted for the forged block; F=" << F);
        // a1 is a VALID block (honest nBits, genuine proof): it is disconnected
        // again but must not be marked failed.
        BOOST_CHECK_MESSAGE(!a1->IsInvalid() && (a1->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0,
            "a1 must be disconnected and not failed; F=" << F << " got " << E2EFlags(a1->nStatus));

        // 3. Non-vacuity: the rollback path really ran. F honest blocks and a1
        //    were disconnected; a1 and the F honest blocks were connected.
        BOOST_CHECK_MESSAGE(dDisc == F + 1, "expected " << F + 1 << " disconnects, got " << dDisc << "; F=" << F);
        BOOST_CHECK_MESSAGE(dConn == F + 1, "expected " << F + 1 << " connects, got " << dConn << "; F=" << F);
        BOOST_CHECK_MESSAGE(E2ECountLines(attackLog, "[reorg path]") >= 1,
            "the work gate must have fired on the reorg connect path; F=" << F);
        BOOST_CHECK_MESSAGE(E2ECountLines(attackLog, "Rollback complete. Reorg aborted.") == 1,
            "the legacy Case 3 rollback must have completed once; F=" << F);

        // 4. Zero CRITICAL lines (a failed rollback reconnect logs one).
        const std::string runLog = log.Since(runMark);
        BOOST_CHECK_MESSAGE(E2ECountLines(runLog, "CRITICAL") == 0,
            "no CRITICAL log line may appear; F=" << F << " count=" << E2ECountLines(runLog, "CRITICAL"));
        // ADAPTED (e18): NeedsUTXORebuild was removed from this tree
        // (chain.h); NeedsChainRebuild is its surviving rebuild flag.
        BOOST_CHECK_MESSAGE(!n.cs.RequiresReindex() && !n.cs.NeedsChainRebuild(),
            "no reindex / UTXO rebuild may be requested; F=" << F);
        {
            CReorgWAL wal(n.dir.string());
            BOOST_CHECK_MESSAGE(!wal.HasIncompleteReorg(),
                "the reorg WAL must be closed out (a restart must not demand -reindex); F=" << F);
        }
    }
}

// ConnectTip BACKSTOP behaviour. The variants are staged
// directly (arrival bypassed), so this records what reaches ActivateBestChain
// when nothing refuses a variant earlier; with the v4.5.3 fix the real
// arrival path refuses every variant (the _rejected_at_arrival_ sibling).
// A failed block is keyed by HASH. K = 20 variants of a2 differ ONLY in nBits
// (the VDF challenge is (prevHash, height, minerAddr), so one proof serves all
// 20). Half are zero-mantissa (rejected
// by the target-sanity check), half are valid-but-absurdly-hard encodings
// (rejected by the nBits equality). Safety is asserted after every attempt;
// the per-attempt disconnect / connect counts and wall time are RECORDED
// (printed as E2E_CHURN lines), not pinned.
BOOST_FIXTURE_TEST_CASE(hotfix_v453_e2e_churn_residual_f59_k20, DilVParamsFixture) {
    BOOST_REQUIRE(std::getenv("DILITHION_USE_NEW_CHAIN_SELECTOR") == nullptr);
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 70, F = 59, K = 20;
    const size_t runMark = log.Mark();

    E2ENode n("churn");
    n.BuildHonest(H, honestMiner);
    const E2EState before = E2ECapture(n);

    const int forkHeight = H - F;
    CBlockIndex* forkIdx = n.honest[forkHeight];
    CBlock b1 = E2EMakeBlock(forkIdx->GetBlockHash(), forkHeight + 1, attackMiner,
                             GetNextWorkRequired(forkIdx, 1700000000));
    CBlockIndex* a1 = n.Stage(b1, forkIdx);

    // One genuine proof for (a1, forkHeight + 2, attackMiner), reused by every variant.
    vdf::VDFResult r2 = ComputeHonest(a1->GetBlockHash(), forkHeight + 2, attackMiner);
    BOOST_REQUIRE(!r2.proof.empty());

    std::vector<uint32_t> variants;
    for (int k = 0; k < K / 2; ++k) variants.push_back(static_cast<uint32_t>(0x1e - k) << 24);          // 0x1e000000..0x15000000
    for (int k = 0; k < K / 2; ++k) variants.push_back((static_cast<uint32_t>(0x03 + k) << 24) | 1u);  // 0x03000001..0x0c000001

    std::vector<CBlockIndex*> forged;
    std::vector<CBlock> forgedBlocks;
    long long totalMs = 0;
    int attempts = 0, totalDisc = 0, totalConn = 0;
    for (int k = 0; k < K; ++k) {
        // ADAPTED (e18): the taxed coinbase (see E2EMakeBlock), so the work
        // rule is the only thing a variant fails. nBits is the ONLY field that
        // differs between variants; all share one proof.
        CBlock bk = E2EMakeTaxedBlock(a1->GetBlockHash(), forkHeight + 2, attackMiner, variants[k], &r2);
        CBlockIndex* ak = n.Stage(bk, a1);
        for (CBlockIndex* prior : forged) {
            BOOST_REQUIRE_MESSAGE(prior->GetBlockHash() != ak->GetBlockHash(), "variants must be distinct blocks");
        }
        BOOST_REQUIRE_MESSAGE(ChainWorkGreaterThan(ak->nChainWork, n.cs.GetTip()->nChainWork),
            "premise: variant " << k << " (" << E2EHex32(variants[k]) << ") must out-weigh the honest tip");
        forged.push_back(ak);
        forgedBlocks.push_back(bk);

        const size_t mark = log.Mark();
        const int c0 = n.connects, d0 = n.disconnects;
        bool reorg = false;
        const auto t0 = std::chrono::steady_clock::now();
        const bool ok = n.cs.ActivateBestChain(ak, bk, reorg);
        const auto t1 = std::chrono::steady_clock::now();
        const std::string attemptLog = log.Since(mark);
        const int dDisc = n.disconnects - d0, dConn = n.connects - c0;
        const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        totalMs += ms; totalDisc += dDisc; totalConn += dConn;
        if (dDisc > 0) ++attempts;

        std::cout << "E2E_CHURN k=" << k << " nBits=" << E2EHex32(variants[k])
                  << " saturated=" << E2ESaturated(ak->nChainWork)
                  << " abc_return=" << ok << " reorg_started=" << (dDisc > 0)
                  << " disconnects=" << dDisc << " connects=" << dConn
                  << " failed_reorg_connects=" << E2ECountLines(attemptLog, "Failed to connect block during reorg")
                  << " rollbacks=" << E2ECountLines(attemptLog, "Rollback complete. Reorg aborted.")
                  << " gate=" << (E2ECountLines(attemptLog, "invalid PoW target encoding") ? "target-sanity"
                                 : E2ECountLines(attemptLog, "fails the work rule") ? "nbits-equality" : "NONE")
                  << " variant=" << E2EFlags(ak->nStatus)
                  << " variant_persisted=" << E2EFlags(E2EPersistedStatus(n, ak->GetBlockHash()))
                  << " a1=" << E2EFlags(a1->nStatus)
                  << " critical_lines=" << E2ECountLines(attemptLog, "CRITICAL")
                  << " wall_ms=" << ms << std::endl;

        E2ERequireUnchanged(n, before, "churn k=" + std::to_string(k));
        BOOST_CHECK_MESSAGE((ak->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0,
            "variant " << k << " must carry BLOCK_FAILED_VALID; got " << E2EFlags(ak->nStatus));
        BOOST_CHECK_MESSAGE(E2ECountLines(attemptLog, "CRITICAL") == 0, "no CRITICAL line; k=" << k);
    }

    // Re-feeding an ALREADY-failed variant: the Case 3 invalid-block skip fires
    // before any disconnect.
    {
        const int c0 = n.connects, d0 = n.disconnects;
        bool reorg = false;
        const bool ok = n.cs.ActivateBestChain(forged[0], forgedBlocks[0], reorg);
        std::cout << "E2E_CHURN_REFEED k=0 abc_return=" << ok << " disconnects=" << (n.disconnects - d0)
                  << " connects=" << (n.connects - c0) << std::endl;
        BOOST_CHECK_MESSAGE(n.disconnects == d0 && n.connects == c0,
            "a re-fed failed variant must not start a reorg");
        E2ERequireUnchanged(n, before, "churn refeed");
    }

    // The node still advances: the next honest block extends the honest tip.
    {
        CBlockIndex* tip = n.cs.GetTip();
        CBlock next = E2EMakeBlock(tip->GetBlockHash(), H + 1, honestMiner,
                                   GetNextWorkRequired(tip, 1700000000));
        CBlockIndex* pn = n.Stage(next, tip);
        bool reorg = false;
        const bool ok = n.cs.ActivateBestChain(pn, next, reorg);
        std::cout << "E2E_CHURN_ADVANCE abc_return=" << ok << " tip_height=" << n.cs.GetHeight()
                  << " tip_is_next=" << (n.cs.GetTip() == pn)
                  << " utxo_entries=" << E2ESnapshotUTXO(n.utxo).size() << std::endl;
        BOOST_CHECK_MESSAGE(ok && n.cs.GetTip() == pn && n.cs.GetHeight() == H + 1,
            "the next honest block must extend the honest tip after the churn");
        // ADAPTED (e18): the taxed coinbase adds three outputs (miner, Dev Fund,
        // Dev Reward), not one.
        BOOST_CHECK_EQUAL(E2ESnapshotUTXO(n.utxo).size(), before.utxo.size() + 3);
    }

    int failedValid = 0;
    for (CBlockIndex* p : forged) {
        if ((p->nStatus & CBlockIndex::BLOCK_FAILED_VALID) &&
            (E2EPersistedStatus(n, p->GetBlockHash()) & CBlockIndex::BLOCK_FAILED_VALID)) ++failedValid;
    }
    std::cout << "E2E_CHURN_SUMMARY F=" << F << " K=" << K << " reorg_attempts=" << attempts
              << " total_disconnects=" << totalDisc << " total_connects=" << totalConn
              << " total_wall_ms=" << totalMs
              << " variants_failed_valid_mem_and_disk=" << failedValid
              << " a1_invalidated=" << a1->IsInvalid() << " a1=" << E2EFlags(a1->nStatus)
              << " a1_persisted=" << E2EFlags(E2EPersistedStatus(n, a1->GetBlockHash()))
              << " critical_lines_whole_run=" << E2ECountLines(log.Since(runMark), "CRITICAL")
              << std::endl;
    BOOST_CHECK_EQUAL(failedValid, K);
    BOOST_CHECK_EQUAL(E2ECountLines(log.Since(runMark), "CRITICAL"), 0u);
}

// ============================================================================
// v4.5.3 HOTFIX (DilV) - CHURN RESIDUAL CLOSED AT ARRIVAL.
//
// The cases above stage the competing blocks directly. These drive the REAL
// arrival entry point, block_processing ProcessNewBlock, on the global
// chainstate, the way a synced seed receives a block: checkpoints cleared (a
// seed is above every checkpoint, so skipPoWCheck is false), no fork staging,
// and a fresh NodeContext with no headers manager, fetcher, validation queue
// or orphan manager (the synchronous path; Phase 6 never routes to the queue).
// Blocks carry a coinbase that satisfies the Phase 2.5 mining-tax rule, so a
// block that passes Phase 2 really does go on to be staged and activated.
// ============================================================================
namespace {

// (E2EMakeTaxedBlock is defined with the E2E helpers above.)

// The chain work ProcessNewBlock Phase 5 would give `b` on top of `parent`.
uint256 E2EClaimedWork(const CBlock& b, CBlockIndex* parent) {
    CBlockIndex idx(b);
    idx.pprev = parent;
    idx.nHeight = parent->nHeight + 1;
    idx.BuildChainWork();
    return idx.nChainWork;
}

// Log needle of the arrival check under test (both of its reject lines).
constexpr const char* kArrivalReject = "fails the work rule at arrival";

void E2EArrivalPreconditions() {
    BOOST_REQUIRE_MESSAGE(std::getenv("DILITHION_USE_NEW_CHAIN_SELECTOR") == nullptr,
        "these cases pin the LEGACY selector (the production path on every seed)");
    BOOST_REQUIRE_MESSAGE(!ForkManager::GetInstance().HasActiveFork(),
        "precondition: no fork staging active (the fork path skips Phase 2)");
    Dilithion::g_chainParams->checkpoints.clear();   // fixture-owned copy
    BOOST_REQUIRE_MESSAGE(Dilithion::g_chainParams->GetHighestCheckpointHeight() <= 0,
        "precondition: no checkpoint, so ProcessNewBlock runs Phase 2 (skipPoWCheck=false)");
}

struct DILMainnetParamsFixture {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    DILMainnetParamsFixture() {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        Dilithion::g_chainParams = owned;
    }
    ~DILMainnetParamsFixture() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// D5: every case below that drives the download clock (the tracker / compact-block rigs) runs under the
// violation fixture, so an undeclared contract violation fails it. No case here declares a violation.
struct DILMainnetViolationFixture : DILMainnetParamsFixture, SlotClockViolationFixture {};
struct DilVParamsViolationFixture : dilithion_test::DilVParamsFixture, SlotClockViolationFixture {};

// Legacy (RandomX) DIL block: nVersion 1, a single-output coinbase (so the
// Phase 2.5 mining-tax rule refuses it: a clean stop BEFORE any staging).
CBlock E2EMakeDILBlock(const uint256& prev, uint32_t nBits, uint32_t nonce) {
    CTransaction cb;
    cb.nVersion = 1; cb.nLockTime = 0;
    std::vector<uint8_t> ss = {0x04, 0x0a, 0x0b, 0x0c, 0x0d};
    cb.vin.push_back(CTxIn(COutPoint(), ss));
    std::array<uint8_t, 20> miner; miner.fill(0x33);
    cb.vout.push_back(CTxOut(5000000000ULL, P2PKH(miner)));
    CTransactionRef cbRef = MakeTransactionRef(cb);
    CBlock block;
    block.nVersion = 1;
    block.nTime = 1700000000;
    block.nBits = nBits;
    block.nNonce = nonce;
    block.hashPrevBlock = prev;
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    std::vector<uint8_t> td = cbRef->Serialize();
    vtx.insert(vtx.end(), td.begin(), td.end());
    block.vtx = vtx;
    CBlockValidator v;
    block.hashMerkleRoot = v.BuildMerkleRoot(std::vector<CTransactionRef>{cbRef});
    return block;
}

}  // namespace

// THE CHURN RESIDUAL, closed at arrival. Same attack as the backstop case
// above (F = 59, K = 20 variants of a2 that differ only in nBits and share one
// proof), but every block goes through ProcessNewBlock. With the fix each
// variant is refused in Phase 2 (INVALID_POW) before it is written or indexed:
// 0 reorg attempts, 0 disconnects, 0 reconnects, honest state untouched.
// Kills: the arrival check deleted (every variant is staged, wins the Case 3
// work comparison and forces a 60-block reorg + rollback).
BOOST_FIXTURE_TEST_CASE(hotfix_v453_e2e_churn_rejected_at_arrival_f59_k20, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->nBitsConnectInvariantHeight, 1);
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 70, F = 59, K = 20;
    const size_t runMark = log.Mark();

    E2ENode n("arrival_churn", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, honestMiner);
    BOOST_REQUIRE(g_chainstate.GetTip() == n.honest[H]);
    const E2EState before = E2ECapture(n);

    const int forkHeight = H - F;
    CBlockIndex* forkIdx = n.honest[forkHeight];

    // a1: honest nBits, genuine proof, forks F back. Its parent is on the
    // active chain, so the pre-existing arrival arm judges it; it is staged
    // on a competing branch (less work than the tip).
    CBlock b1 = E2EMakeTaxedBlock(forkIdx->GetBlockHash(), forkHeight + 1, attackMiner,
                                  GetNextWorkRequired(forkIdx, 1700000000));
    const BlockProcessResult r1 = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b1);
    CBlockIndex* a1 = g_chainstate.GetBlockIndex(b1.GetHash());
    BOOST_REQUIRE_MESSAGE(r1 != BlockProcessResult::INVALID_POW && a1 != nullptr &&
                          a1->HaveData() && !a1->IsInvalid(),
        "premise: honest a1 arrives and is staged; result=" << BlockProcessResultToString(r1));
    BOOST_REQUIRE(a1->pprev == forkIdx);
    BOOST_REQUIRE_MESSAGE((a1->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0,
        "premise: a1 is on a competing branch, so its children take the shouldSkipDFMP arm");
    E2ERequireUnchanged(n, before, "after a1");

    // One genuine proof for (a1, forkHeight + 2, attackMiner), reused by every variant.
    vdf::VDFResult r2 = ComputeHonest(a1->GetBlockHash(), forkHeight + 2, attackMiner);
    BOOST_REQUIRE(!r2.proof.empty());

    std::vector<uint32_t> variants;
    for (int k = 0; k < K / 2; ++k) variants.push_back(static_cast<uint32_t>(0x1e - k) << 24);          // 0x1e000000..0x15000000
    for (int k = 0; k < K / 2; ++k) variants.push_back((static_cast<uint32_t>(0x03 + k) << 24) | 1u);  // 0x03000001..0x0c000001

    std::vector<uint256> seen;
    long long totalMs = 0;
    int attempts = 0, totalDisc = 0, totalConn = 0, rejectedAtArrival = 0;
    for (int k = 0; k < K; ++k) {
        CBlock bk = E2EMakeTaxedBlock(a1->GetBlockHash(), forkHeight + 2, attackMiner, variants[k], &r2);
        const uint256 hk = bk.GetHash();
        for (const uint256& prior : seen) {
            BOOST_REQUIRE_MESSAGE(prior != hk, "variants must be distinct blocks");
        }
        seen.push_back(hk);
        // Non-vacuity: staged, this variant would out-weigh the honest tip.
        BOOST_REQUIRE_MESSAGE(ChainWorkGreaterThan(E2EClaimedWork(bk, a1), g_chainstate.GetTip()->nChainWork),
            "premise: variant " << k << " (" << E2EHex32(variants[k]) << ") must claim more work than the tip");

        const size_t mark = log.Mark();
        const int c0 = n.connects, d0 = n.disconnects;
        const auto t0 = std::chrono::steady_clock::now();
        const BlockProcessResult rk = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, bk);
        const auto t1 = std::chrono::steady_clock::now();
        const std::string attemptLog = log.Since(mark);
        const int dDisc = n.disconnects - d0, dConn = n.connects - c0;
        const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        totalMs += ms; totalDisc += dDisc; totalConn += dConn;
        if (dDisc > 0) ++attempts;
        const size_t arrivalLines = E2ECountLines(attemptLog, kArrivalReject);
        CBlockIndex* ik = g_chainstate.GetBlockIndex(hk);
        // Behavioural count: refused with INVALID_POW, nothing indexed or
        // written, no reorg attempt. The arrival log line is checked
        // separately below as secondary evidence of which rule refused it.
        if (rk == BlockProcessResult::INVALID_POW && ik == nullptr && !n.db.BlockExists(hk) && dDisc == 0)
            ++rejectedAtArrival;

        std::cout << "E2E_ARRIVAL k=" << k << " nBits=" << E2EHex32(variants[k])
                  << " result=" << BlockProcessResultToString(rk)
                  << " arrival_reject_lines=" << arrivalLines
                  << " reorg_started=" << (dDisc > 0)
                  << " disconnects=" << dDisc << " connects=" << dConn
                  << " indexed=" << (ik != nullptr) << " in_db=" << n.db.BlockExists(hk)
                  << " rollbacks=" << E2ECountLines(attemptLog, "Rollback complete. Reorg aborted.")
                  << " critical_lines=" << E2ECountLines(attemptLog, "CRITICAL")
                  << " wall_ms=" << ms << std::endl;

        BOOST_CHECK_MESSAGE(rk == BlockProcessResult::INVALID_POW,
            "variant " << k << " must be refused at arrival with INVALID_POW; got " << BlockProcessResultToString(rk));
        BOOST_CHECK_MESSAGE(arrivalLines == 1, "variant " << k << ": the arrival work rule must be what refused it");
        BOOST_CHECK_MESSAGE(dDisc == 0 && dConn == 0,
            "variant " << k << " must cause no disconnect / connect; got " << dDisc << " / " << dConn);
        BOOST_CHECK_MESSAGE(ik == nullptr && !n.db.BlockExists(hk),
            "variant " << k << " must be neither indexed nor written");
        BOOST_CHECK_MESSAGE(E2ECountLines(attemptLog, "CRITICAL") == 0, "no CRITICAL line; k=" << k);
        E2ERequireUnchanged(n, before, "arrival k=" + std::to_string(k));
    }

    // Re-feeding a refused variant is refused again, at the same cheap point.
    {
        CBlock again = E2EMakeTaxedBlock(a1->GetBlockHash(), forkHeight + 2, attackMiner, variants[0], &r2);
        const size_t mark = log.Mark();
        const int c0 = n.connects, d0 = n.disconnects;
        const BlockProcessResult rr = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, again);
        std::cout << "E2E_ARRIVAL_REFEED k=0 result=" << BlockProcessResultToString(rr)
                  << " disconnects=" << (n.disconnects - d0) << " connects=" << (n.connects - c0) << std::endl;
        BOOST_CHECK(rr == BlockProcessResult::INVALID_POW);
        BOOST_CHECK_EQUAL(E2ECountLines(log.Since(mark), kArrivalReject), 1u);
        BOOST_CHECK(n.disconnects == d0 && n.connects == c0);
        E2ERequireUnchanged(n, before, "arrival refeed");
    }

    // The node still advances through the real path.
    {
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlock next = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, honestMiner,
                                        GetNextWorkRequired(tip, 1700000000));
        const BlockProcessResult rn = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, next);
        CBlockIndex* pn = g_chainstate.GetBlockIndex(next.GetHash());
        std::cout << "E2E_ARRIVAL_ADVANCE result=" << BlockProcessResultToString(rn)
                  << " tip_height=" << g_chainstate.GetHeight()
                  << " tip_is_next=" << (pn != nullptr && g_chainstate.GetTip() == pn)
                  << " utxo_entries=" << E2ESnapshotUTXO(n.utxo).size() << std::endl;
        BOOST_CHECK_MESSAGE(rn == BlockProcessResult::ACCEPTED && pn != nullptr &&
                            g_chainstate.GetTip() == pn && g_chainstate.GetHeight() == H + 1,
            "the next honest block must arrive and extend the honest tip; got " << BlockProcessResultToString(rn));
        BOOST_CHECK_EQUAL(E2ESnapshotUTXO(n.utxo).size(), before.utxo.size() + 3);   // miner + 2 tax outputs
    }

    std::cout << "E2E_ARRIVAL_SUMMARY F=" << F << " K=" << K << " reorg_attempts=" << attempts
              << " total_disconnects=" << totalDisc << " total_connects=" << totalConn
              << " rejected_at_arrival=" << rejectedAtArrival
              << " total_wall_ms=" << totalMs
              << " a1_invalidated=" << a1->IsInvalid() << " a1=" << E2EFlags(a1->nStatus)
              << " critical_lines_whole_run=" << E2ECountLines(log.Since(runMark), "CRITICAL")
              << std::endl;
    BOOST_CHECK_EQUAL(attempts, 0);
    BOOST_CHECK_EQUAL(totalDisc, 0);
    BOOST_CHECK_EQUAL(totalConn, 0);
    BOOST_CHECK_EQUAL(rejectedAtArrival, K);
    BOOST_CHECK_MESSAGE(!a1->IsInvalid(), "a1 is a valid block and must not be failed");
    BOOST_CHECK_EQUAL(E2ECountLines(log.Since(runMark), "CRITICAL"), 0u);
}

// HONEST CONTROLS on DilV, through the real ProcessNewBlock:
//  (1) a block whose parent is on a COMPETING branch and whose nBits is
//      correct is NOT refused at arrival (b2 and b3 below take exactly the
//      arm under test, with parents off the active chain);
//  (2) an honest reorg with real extra work still switches the tip.
// Fork at H-3: b1 (parent active), b2, b3 (parents on the competing branch),
// b4 (height H+1, the heavier tip). Whatever the equal-height VDF tie-break
// does at b3, the sequence ends with 3 honest disconnects and 4 connects.
// Kills: an arrival check that refuses a correct-nBits block off the active
// chain (e.g. an inverted comparison or a wrong expected value).
BOOST_FIXTURE_TEST_CASE(hotfix_v453_arrival_honest_competing_branch_and_reorg, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> otherMiner; otherMiner.fill(0x44);
    const int H = 12;
    const size_t runMark = log.Mark();

    E2ENode n("arrival_honest", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, honestMiner);
    const E2EState before = E2ECapture(n);
    const int c0 = n.connects, d0 = n.disconnects;

    CBlockIndex* parent = n.honest[H - 3];
    std::vector<CBlockIndex*> branch;
    for (int i = 1; i <= 4; ++i) {
        const int h = H - 3 + i;
        CBlock b = E2EMakeTaxedBlock(parent->GetBlockHash(), h, otherMiner,
                                     GetNextWorkRequired(parent, 1700000000));
        const bool parentActive = (parent->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0;
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b);
        const std::string attemptLog = log.Since(mark);
        CBlockIndex* p = g_chainstate.GetBlockIndex(b.GetHash());
        std::cout << "E2E_ARRIVAL_HONEST b" << i << " height=" << h
                  << " parent_active=" << parentActive
                  << " result=" << BlockProcessResultToString(r)
                  << " arrival_reject_lines=" << E2ECountLines(attemptLog, kArrivalReject)
                  << " tip_height=" << g_chainstate.GetHeight()
                  << " status=" << (p ? E2EFlags(p->nStatus) : std::string("<not indexed>")) << std::endl;
        BOOST_CHECK_MESSAGE(r != BlockProcessResult::INVALID_POW,
            "honest b" << i << " (correct nBits) must not be refused at arrival; got " << BlockProcessResultToString(r));
        BOOST_CHECK_EQUAL(E2ECountLines(attemptLog, kArrivalReject), 0u);
        BOOST_REQUIRE_MESSAGE(p != nullptr && p->HaveData() && !p->IsInvalid(),
            "honest b" << i << " must be staged and not failed");
        if (i == 2) {
            // b2's parent b1 is on a competing branch: the arm under test ran.
            BOOST_CHECK_MESSAGE(!parentActive, "premise: b2's parent is NOT on the active chain");
            // b2 (height H-1) has less work than the tip: nothing switched yet.
            E2ERequireUnchanged(n, before, "after honest b2");
        }
        if (i == 3) BOOST_CHECK_MESSAGE(!parentActive, "premise: b3's parent is NOT on the active chain");
        branch.push_back(p);
        parent = p;
    }

    const int dDisc = n.disconnects - d0, dConn = n.connects - c0;
    std::cout << "E2E_ARRIVAL_HONEST_REORG tip_height=" << g_chainstate.GetHeight()
              << " tip_is_b4=" << (g_chainstate.GetTip() == branch[3])
              << " disconnects=" << dDisc << " connects=" << dConn << std::endl;
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == branch[3] && g_chainstate.GetHeight() == H + 1,
        "an honest heavier branch must become the tip");
    BOOST_CHECK_EQUAL(dDisc, 3);
    BOOST_CHECK_EQUAL(dConn, 4);
    for (int h = H - 2; h <= H; ++h) {
        BOOST_CHECK_MESSAGE((n.honest[h]->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0 && !n.honest[h]->IsInvalid(),
            "honest block " << h << " must be disconnected and not failed");
    }
    for (CBlockIndex* p : branch) {
        BOOST_CHECK((p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0);
    }
    BOOST_CHECK_EQUAL(E2ECountLines(log.Since(runMark), "CRITICAL"), 0u);
}

// ORPHANS on a fixed-nBits chain. The only orphan-pool entry point is below
// the arrival check, and the async queue's orphan resolution indexes and
// queues children with no nBits check, so a forged orphan must be refused at
// arrival. On DilV the required nBits does not depend on the parent
// (GetNextWorkRequired's fixed branch), so it is judged with the parent
// unknown. An honest orphan is still stored.
// Kills: the orphan arm dropped (a valid-encoding forged orphan is stored).
BOOST_FIXTURE_TEST_CASE(hotfix_v453_arrival_orphan_judged_on_fixed_nbits_chain, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 3;

    auto nHeap = std::make_unique<E2ENode>("arrival_orphan", /*bindGlobalChainstate=*/true);  // heap: a stack slot reused by a later test aliases the CBlockchainDB lock in TSan
    E2ENode& n = *nHeap;
    n.BuildHonest(H, honestMiner);   // a seed has a chain: the guessed orphan height is H+1
    const E2EState before = E2ECapture(n);
    const uint256 unknownParent = MakePrev(0x99);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(unknownParent) == nullptr);
    vdf::VDFResult ro = ComputeHonest(unknownParent, H + 1, attackMiner);

    struct Arm { uint32_t nBits; BlockProcessResult expect; size_t arrivalLines; const char* what; };
    const Arm arms[] = {
        {0x03000001u, BlockProcessResult::INVALID_POW, 1, "valid encoding, wrong value (equality arm)"},
        {0x1d00fffeu, BlockProcessResult::INVALID_POW, 1, "one below genesisNBits (equality arm)"},
        {0x1e000000u, BlockProcessResult::INVALID_POW, 1, "zero mantissa (target sanity)"},
        {0x1d00ffffu, BlockProcessResult::ORPHAN,      0, "honest nBits: stored as an orphan"},
    };
    for (const Arm& a : arms) {
        CBlock b = E2EMakeTaxedBlock(unknownParent, H + 1, attackMiner, a.nBits, &ro);
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b);
        const std::string attemptLog = log.Since(mark);
        CBlock pooledBlock;
        const bool pooled = ctx.orphan_manager->GetOrphanBlock(b.GetHash(), pooledBlock);
        std::cout << "E2E_ARRIVAL_ORPHAN nBits=" << E2EHex32(a.nBits) << " result=" << BlockProcessResultToString(r)
                  << " arrival_reject_lines=" << E2ECountLines(attemptLog, kArrivalReject)
                  << " orphan_line=" << E2ECountLines(attemptLog, "[orphan]")
                  << " pooled=" << pooled << std::endl;
        BOOST_CHECK_MESSAGE(r == a.expect, a.what << ": got " << BlockProcessResultToString(r));
        BOOST_CHECK_MESSAGE(E2ECountLines(attemptLog, kArrivalReject) == a.arrivalLines, a.what << ": arrival reject lines");
        BOOST_CHECK_MESSAGE(pooled == (a.expect == BlockProcessResult::ORPHAN), a.what << ": orphan-pool membership");
        E2ERequireUnchanged(n, before, a.what);
    }
}

// DIL IS UNTOUCHED: a DIL block whose parent is on a competing branch takes
// exactly this tree's own arrival path, whatever its nBits.
//  D1  a valid encoding (0x1f0fffff, the easiest target) that a searched nonce
//      satisfies: it passes Phase 2's basic PoW and stops at the Phase 2.5
//      coinbase rule (VALIDATION_ERROR), before anything is staged.
//  D2  nBits 0x1e000000: the basic-PoW line refuses it (INVALID_POW).
// ADAPTED (e18): this case asserts this tree's own verdict and message for each
// block, so it gives the same result before and after lane L1 (which adds no
// DIL work rule). Two differences from the v4.5.3 base: (1) the DIL knob is
// above height 2 here (114,000, coupled to v460ActivationHeight by lane L5;
// 24,500 when L1 wrote this), not 0; both blocks sit at height 2, below it.
// (2) This tree's
// CheckProofOfWork refuses an invalid encoding itself (it shares
// IsValidPoWTarget), so v4.5.3's D1 (0x207fffff, which only an arrival work
// rule refused) cannot pass basic PoW here; D1 uses a valid encoding instead.
// The DIL work pin at a height at or above the knob is a separate, new arm.
// Kills: the gate dropped so the arrival check also runs on DIL (D1 becomes
// INVALID_POW from the arrival check; D2's reject line changes).
BOOST_FIXTURE_TEST_CASE(hotfix_v453_arrival_dil_competing_branch_unchanged, DILMainnetViolationFixture) {
    E2EArrivalPreconditions();
    BOOST_REQUIRE_GT(Dilithion::g_chainParams->nBitsConnectInvariantHeight, 2);   // both blocks below the knob
    BOOST_REQUIRE(!Dilithion::g_chainParams->IsDilV() && !Dilithion::g_chainParams->IsRegtest());
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;

    E2ENode n("arrival_dil", /*bindGlobalChainstate=*/true);
    // A competing-branch parent: indexed, NOT on the active chain. AddBlockIndex
    // requires a parentless entry to be height 0, so root it at G (height 0).
    const uint256 gHash = MakePrev(0x76);
    const uint256 pHash = MakePrev(0x77);
    {
        auto g = std::make_unique<CBlockIndex>();
        g->phashBlock = gHash;
        g->nHeight = 0;
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(gHash, std::move(g)));
        auto p = std::make_unique<CBlockIndex>();
        p->phashBlock = pHash;
        p->pprev = g_chainstate.GetBlockIndex(gHash);
        p->nHeight = 1;
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(pHash, std::move(p)));
    }
    CBlockIndex* pParent = g_chainstate.GetBlockIndex(pHash);
    BOOST_REQUIRE(pParent != nullptr && (pParent->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0);

    const char* kOldBasicPoW = "invalid basic PoW (parent not on active chain)";

    BOOST_REQUIRE(pParent->nHeight + 1 < Dilithion::g_chainParams->nBitsConnectInvariantHeight);

    // D1: a block whose basic PoW passes; the old path stops it at Phase 2.5.
    uint256 t;
    BOOST_REQUIRE(IsValidPoWTarget(0x1f0fffffu, t));
    // The block's content is fixed, so its nonce is too; the hint is the
    // answer this search found (the target admits about 1 hash in 4,096).
    constexpr uint32_t kD1NonceHint = 619;
    CBlock d1;
    bool found = false;
    for (uint32_t tries = 0, nonce = kD1NonceHint; tries < 65536 && !found; ++tries, ++nonce) {
        d1 = E2EMakeDILBlock(pHash, 0x1f0fffffu, nonce);
        found = CheckProofOfWork(d1.GetHash(), d1.nBits);
    }
    BOOST_REQUIRE_MESSAGE(found, "a nonce under the 0x1f0fffff target must exist in 65,536 tries");
    {
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, d1);
        const std::string l = log.Since(mark);
        std::cout << "E2E_ARRIVAL_DIL D1 nBits=0x1f0fffff nonce=" << d1.nNonce
                  << " result=" << BlockProcessResultToString(r)
                  << " arrival_reject_lines=" << E2ECountLines(l, kArrivalReject)
                  << " coinbase_line=" << E2ECountLines(l, "Coinbase validation failed") << std::endl;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
            "D1 must pass Phase 2 and stop at the coinbase rule; got " << BlockProcessResultToString(r));
        BOOST_CHECK_EQUAL(E2ECountLines(l, kArrivalReject), 0u);
        BOOST_CHECK_EQUAL(E2ECountLines(l, "Coinbase validation failed"), 1u);
        BOOST_CHECK(g_chainstate.GetBlockIndex(d1.GetHash()) == nullptr);
    }
    // D2: the old basic-PoW refusal, not the arrival check.
    {
        CBlock d2 = E2EMakeDILBlock(pHash, 0x1e000000u, 0);
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, d2);
        const std::string l = log.Since(mark);
        std::cout << "E2E_ARRIVAL_DIL D2 nBits=0x1e000000 result=" << BlockProcessResultToString(r)
                  << " arrival_reject_lines=" << E2ECountLines(l, kArrivalReject)
                  << " old_basic_pow_line=" << E2ECountLines(l, kOldBasicPoW) << std::endl;
        BOOST_CHECK(r == BlockProcessResult::INVALID_POW);
        BOOST_CHECK_EQUAL(E2ECountLines(l, kArrivalReject), 0u);
        BOOST_CHECK_EQUAL(E2ECountLines(l, kOldBasicPoW), 1u);
    }
}

// ============================================================================
// v4.5.3 FOLD (external review round 1): the work rule BEFORE both Phase 2
// skip flags (forkPreValidated, skipPoWCheck) - ProcessNewBlock PHASE 1.4 and
// ForkManager::PreValidateBlock Step 2a.
// ============================================================================
namespace {

// Cancels any fork a case staged, on every exit path, so the next case's
// "no active fork" precondition holds.
struct E2EForkGuard {
    ~E2EForkGuard() {
        ForkManager& fm = ForkManager::GetInstance();
        if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "test cleanup");
    }
};

// Log needle unique to PHASE 1.4.
constexpr const char* kPhase14Reject = "fixed-nBits chain, before fork staging / checkpoint skip";

}  // namespace

// FORK ROUTE. While a fork is staged, a block ForkManager pre-validates skips
// Phase 2 (forkPreValidated), and Step 2b judges nBits only for the FIRST fork
// block. So a forged child of the first fork block was PREVALIDATED, indexed
// with the work its nBits claims, and TriggerChainSwitch ran the reorg +
// rollback. Each variant gets a fresh fork (a failed switch clears it), as an
// a repeated trigger would. With the fix each variant is refused in
// PHASE 1.4 and never reaches ForkManager; the staged fork is untouched.
// The honest control drives a real fork switch through the same route.
// Kills: PHASE 1.4 deleted (the variant reaches ForkManager: Step 2a cancels the
// fork instead; with Step 2a also gone, the 60-block churn returns).
BOOST_FIXTURE_TEST_CASE(hotfix_v453_fold_fork_route_forged_nbits_refused_before_staging, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    E2EForkGuard forkGuard;
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    ForkManager& fm = ForkManager::GetInstance();
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    std::array<uint8_t, 20> otherMiner; otherMiner.fill(0x44);
    const int H = 70, F = 59;
    const size_t runMark = log.Mark();

    E2ENode n("fold_fork_route", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, honestMiner);
    const E2EState before = E2ECapture(n);
    const int forkHeight = H - F;
    CBlockIndex* forkIdx = n.honest[forkHeight];

    // a1: honest nBits, genuine proof, forks F back; staged on a competing branch.
    CBlock b1 = E2EMakeTaxedBlock(forkIdx->GetBlockHash(), forkHeight + 1, attackMiner,
                                  GetNextWorkRequired(forkIdx, 1700000000));
    const BlockProcessResult r1 = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b1);
    CBlockIndex* a1 = g_chainstate.GetBlockIndex(b1.GetHash());
    BOOST_REQUIRE_MESSAGE(r1 != BlockProcessResult::INVALID_POW && a1 != nullptr &&
                          a1->HaveData() && !a1->IsInvalid(),
        "premise: honest a1 is staged; result=" << BlockProcessResultToString(r1));
    E2ERequireUnchanged(n, before, "fork route: after a1");

    vdf::VDFResult r2 = ComputeHonest(a1->GetBlockHash(), forkHeight + 2, attackMiner);
    BOOST_REQUIRE(!r2.proof.empty());
    const uint32_t variants[] = {0x1e000000u, 0x1d000000u, 0x03000001u, 0x04000001u};
    int totalDisc = 0, totalConn = 0, refused = 0;
    for (uint32_t bits : variants) {
        auto fork = fm.CreateForkCandidate(g_node_context, MakePrev(0xF1), H, forkHeight, forkHeight + 2).fork;
        BOOST_REQUIRE(fork != nullptr);
        // a1 re-announced: it becomes the pre-validated FIRST fork block, so a
        // child of it is a LATER fork block, which Step 2b does not judge.
        (void)ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b1);
        const auto fa1Status = fork->GetBlockStatus(forkHeight + 1);
        BOOST_REQUIRE_MESSAGE(fa1Status && *fa1Status == ForkBlockStatus::PREVALIDATED,
            "premise: a1 is a pre-validated fork member");

        CBlock bk = E2EMakeTaxedBlock(a1->GetBlockHash(), forkHeight + 2, attackMiner, bits, &r2);
        BOOST_REQUIRE_MESSAGE(ChainWorkGreaterThan(E2EClaimedWork(bk, a1), g_chainstate.GetTip()->nChainWork),
            "premise: staged, variant " << E2EHex32(bits) << " would out-weigh the honest tip");
        BOOST_REQUIRE_MESSAGE(fork->IsExpectedBlock(bk.GetHash(), forkHeight + 2),
            "premise: the variant is a member of the staged fork");

        const size_t mark = log.Mark();
        const int c0 = n.connects, d0 = n.disconnects;
        const BlockProcessResult rk = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, bk);
        const std::string l = log.Since(mark);
        const int dDisc = n.disconnects - d0, dConn = n.connects - c0;
        totalDisc += dDisc; totalConn += dConn;
        const bool forkIntact = fm.HasActiveFork() && fm.GetActiveFork() == fork;
        const bool reachedForkManager = fork->HasBlockAtHeight(forkHeight + 2);
        const bool indexed = g_chainstate.GetBlockIndex(bk.GetHash()) != nullptr;
        std::cout << "FOLD_FORK_ROUTE nBits=" << E2EHex32(bits)
                  << " result=" << BlockProcessResultToString(rk)
                  << " phase14_lines=" << E2ECountLines(l, kPhase14Reject)
                  << " reached_forkmanager=" << reachedForkManager << " fork_intact=" << forkIntact
                  << " chain_switch_lines=" << E2ECountLines(l, "Triggering chain switch")
                  << " disconnects=" << dDisc << " connects=" << dConn
                  << " indexed=" << indexed << " in_db=" << n.db.BlockExists(bk.GetHash()) << std::endl;
        // Behavioural count: refused, never staged in ForkManager, nothing
        // indexed. The PHASE 1.4 log line is checked separately, as secondary
        // evidence of which rule refused it.
        if (rk == BlockProcessResult::INVALID_POW && !reachedForkManager && forkIntact && !indexed) ++refused;
        BOOST_CHECK_MESSAGE(rk == BlockProcessResult::INVALID_POW,
            E2EHex32(bits) << " must be refused with INVALID_POW; got " << BlockProcessResultToString(rk));
        BOOST_CHECK_MESSAGE(E2ECountLines(l, kPhase14Reject) == 1, E2EHex32(bits) << ": PHASE 1.4 must be what refused it");
        BOOST_CHECK_MESSAGE(!reachedForkManager && forkIntact,
            E2EHex32(bits) << " must never reach ForkManager; the staged fork must be untouched");
        BOOST_CHECK_MESSAGE(dDisc == 0 && dConn == 0,
            E2EHex32(bits) << " must cause no disconnect / connect; got " << dDisc << " / " << dConn);
        BOOST_CHECK_MESSAGE(!indexed && !n.db.BlockExists(bk.GetHash()), E2EHex32(bits) << " must be neither indexed nor written");
        E2ERequireUnchanged(n, before, "fork route " + E2EHex32(bits));
        fm.CancelActive(g_node_context, CancelReason::Operator, "fold test: next variant");
    }
    std::cout << "FOLD_FORK_ROUTE_SUMMARY variants=4 refused_in_phase14=" << refused
              << " total_disconnects=" << totalDisc << " total_connects=" << totalConn << std::endl;
    BOOST_CHECK_EQUAL(refused, 4);
    BOOST_CHECK_EQUAL(totalDisc, 0);
    BOOST_CHECK_EQUAL(totalConn, 0);

    // HONEST CONTROL through the fork route: a heavier honest branch staged as a
    // fork is pre-validated and switched to by TriggerChainSwitch.
    {
        BOOST_REQUIRE(!fm.HasActiveFork());
        CBlockIndex* parent = n.honest[H - 3];
        auto fork = fm.CreateForkCandidate(g_node_context, MakePrev(0xF2), H, H - 3, H + 1).fork;
        BOOST_REQUIRE(fork != nullptr);
        const int c0 = n.connects, d0 = n.disconnects;
        const size_t mark = log.Mark();
        std::vector<CBlockIndex*> branch;
        for (int i = 1; i <= 4; ++i) {
            const int h = H - 3 + i;
            CBlock b = E2EMakeTaxedBlock(parent->GetBlockHash(), h, otherMiner,
                                         GetNextWorkRequired(parent, 1700000000));
            const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b);
            CBlockIndex* p = g_chainstate.GetBlockIndex(b.GetHash());
            BOOST_CHECK_MESSAGE(r != BlockProcessResult::INVALID_POW,
                "honest fork block b" << i << " must not be refused; got " << BlockProcessResultToString(r));
            BOOST_REQUIRE_MESSAGE(p != nullptr && p->HaveData() && !p->IsInvalid(),
                "honest fork block b" << i << " must be staged and not failed");
            branch.push_back(p);
            parent = p;
        }
        const std::string l = log.Since(mark);
        const int dDisc = n.disconnects - d0, dConn = n.connects - c0;
        std::cout << "FOLD_FORK_ROUTE_HONEST tip_height=" << g_chainstate.GetHeight()
                  << " tip_is_b4=" << (g_chainstate.GetTip() == branch[3])
                  << " prevalidated_lines=" << E2ECountLines(l, "pre-validated successfully")
                  << " chain_switch_ok_lines=" << E2ECountLines(l, "Chain switch successful")
                  << " phase14_lines=" << E2ECountLines(l, kPhase14Reject)
                  << " disconnects=" << dDisc << " connects=" << dConn << std::endl;
        BOOST_CHECK_EQUAL(E2ECountLines(l, kPhase14Reject), 0u);
        BOOST_CHECK_MESSAGE(E2ECountLines(l, "Chain switch successful") == 1,
            "the switch must go through ForkManager::TriggerChainSwitch");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == branch[3] && g_chainstate.GetHeight() == H + 1,
            "the heavier honest fork must become the tip");
        BOOST_CHECK_EQUAL(dDisc, 3);
        BOOST_CHECK_EQUAL(dConn, 4);
    }
    BOOST_CHECK_EQUAL(E2ECountLines(log.Since(runMark), "CRITICAL"), 0u);
}

// FORKMANAGER'S OWN VERDICT: on a fixed-nBits chain a forged-nBits block is
// never PREVALIDATED, at any height. DilV's own checkpoints are kept, so the
// block (height 100 < 218,800) is one Step 2b never judges. DIL is untouched:
// the same forged VDF-shaped block is pre-validated there exactly as before.
// ADAPTED (e18): the DIL knob is not 0 on this tree, so the DIL control runs
// AT the knob height: there only the chain gate keeps the work rule off DIL
// (at height 100 the height term alone would). The premises that made height
// 100 a no-verdict height on DIL (below the highest checkpoint, at or below the
// DFMP and VDF assume-valid heights) are required at the knob. RETARGETED by
// lane L5 (D-DIL-2026-09-24-7): the knob moved 24,500 -> 114,000 (coupled to
// v460ActivationHeight), above DIL's shipped checkpoints and assume-valid
// heights, so the control's own params copy is given those premises at the
// knob (a synthetic checkpoint one block above it, both assume-valid heights
// at it): the knob height, and the chain gate as the only thing keeping the
// rule off, are what this control is about.
// Kills: Step 2a deleted (the forged blocks are PREVALIDATED); its chain gate
// dropped (the DIL control is refused).
BOOST_FIXTURE_TEST_CASE(hotfix_v453_fold_forkmanager_never_prevalidates_forged_nbits, DilVParamsViolationFixture) {
    E2EForkGuard forkGuard;
    ForkManager& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "test reset");
    const int height = 100;
    BOOST_REQUIRE(Dilithion::g_chainParams->GetHighestCheckpointHeight() > height);
    std::array<uint8_t, 20> miner; miner.fill(0x55);
    const uint256 prev = MakePrev(0x61);
    vdf::VDFResult r = ComputeHonest(prev, height, miner);
    BOOST_REQUIRE(!r.proof.empty());
    CBlockchainDB db;   // PreValidateBlock does not use it
    auto runAt = [&](uint32_t bits, const char* chain, int atHeight) {
        CBlock b = E2EMakeTaxedBlock(prev, atHeight, miner, bits, &r);
        ForkBlock fb(b, b.GetHash(), atHeight);
        ForkCandidate kernelFork(fm.StageMutex(), b.GetHash(), atHeight - 1, atHeight);
        const bool ok = fm.PreValidateBlock(fb, db, kernelFork);
        std::cout << "FOLD_FORKMGR chain=" << chain << " nBits=" << E2EHex32(bits) << " ok=" << ok
                  << " height=" << atHeight << " status=" << ForkBlockStatusToString(fb.status)
                  << " reason=\"" << fb.invalidReason << "\"" << std::endl;
        return fb;
    };
    auto run = [&](uint32_t bits, const char* chain) { return runAt(bits, chain, height); };
    const ForkBlock honest = run(Dilithion::g_chainParams->genesisNBits, "DilV");
    BOOST_CHECK_MESSAGE(honest.status == ForkBlockStatus::PREVALIDATED, "honest control must be PREVALIDATED");
    for (uint32_t bits : {0x1e000000u, 0x03000001u, 0x1d00fffeu, 0x1f0fffffu}) {
        const ForkBlock fb = run(bits, "DilV");
        BOOST_CHECK_MESSAGE(fb.status == ForkBlockStatus::INVALID, E2EHex32(bits) << " must not be pre-validated");
        BOOST_CHECK_EQUAL(fb.invalidReason, std::string("Wrong difficulty (nBits != fixed genesisNBits)"));
    }
    {
        Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
        Dilithion::ChainParams* saved = Dilithion::g_chainParams;
        Dilithion::g_chainParams = &dil;
        const int dilHeight = dil.nBitsConnectInvariantHeight;
        BOOST_REQUIRE(dilHeight == dil.v460ActivationHeight && dilHeight > 24500);
        uint256 cpHash; std::memset(cpHash.data, 0x6C, 32);
        dil.checkpoints.emplace_back(dilHeight + 1, cpHash);
        dil.dfmpAssumeValidHeight = std::max(dil.dfmpAssumeValidHeight, dilHeight);
        dil.vdfAssumeValidHeight = std::max(dil.vdfAssumeValidHeight, dilHeight);
        BOOST_REQUIRE(dil.GetHighestCheckpointHeight() > dilHeight &&
                      dil.dfmpAssumeValidHeight >= dilHeight && dil.vdfAssumeValidHeight >= dilHeight);
        const ForkBlock fb = runAt(0x1e000000u, "DIL", dilHeight);
        Dilithion::g_chainParams = saved;
        BOOST_CHECK_MESSAGE(fb.status == ForkBlockStatus::PREVALIDATED,
            "DIL (knob 0) must pre-validate the VDF-shaped block exactly as before");
    }
}

// BELOW THE HIGHEST CHECKPOINT. While the chain is below it, ProcessNewBlock
// skips Phase 2 for EVERY block (skipPoWCheck), so no arrival arm ran. Every
// node syncing from scratch is below its checkpoints for most of IBD.
// Kills: PHASE 1.4 deleted, or gated by !skipPoWCheck (each variant is staged
// and forces the reorg + rollback; the forged child of the tip is written).
BOOST_FIXTURE_TEST_CASE(hotfix_v453_fold_below_checkpoint_forged_nbits_refused, DilVParamsViolationFixture) {
    BOOST_REQUIRE(std::getenv("DILITHION_USE_NEW_CHAIN_SELECTOR") == nullptr);
    BOOST_REQUIRE(!ForkManager::GetInstance().HasActiveFork());
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 70, F = 59;
    const size_t runMark = log.Mark();

    Dilithion::g_chainParams->checkpoints.clear();   // fixture-owned copy
    E2ENode n("fold_below_cp", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, honestMiner);
    // A checkpoint far above the tip: ProcessNewBlock now runs with skipPoWCheck.
    Dilithion::g_chainParams->checkpoints.emplace_back(5000, MakePrev(0xCD));
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->GetHighestCheckpointHeight(), 5000);
    BOOST_REQUIRE(g_chainstate.GetHeight() < 5000);
    const E2EState before = E2ECapture(n);
    const int forkHeight = H - F;
    CBlockIndex* forkIdx = n.honest[forkHeight];

    CBlock b1 = E2EMakeTaxedBlock(forkIdx->GetBlockHash(), forkHeight + 1, attackMiner,
                                  GetNextWorkRequired(forkIdx, 1700000000));
    const BlockProcessResult r1 = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b1);
    CBlockIndex* a1 = g_chainstate.GetBlockIndex(b1.GetHash());
    BOOST_REQUIRE_MESSAGE(r1 != BlockProcessResult::INVALID_POW && a1 != nullptr && a1->HaveData(),
        "premise: honest a1 is staged below the checkpoint; result=" << BlockProcessResultToString(r1));
    E2ERequireUnchanged(n, before, "below checkpoint: after a1");
    vdf::VDFResult r2 = ComputeHonest(a1->GetBlockHash(), forkHeight + 2, attackMiner);
    BOOST_REQUIRE(!r2.proof.empty());

    int totalDisc = 0, totalConn = 0, refused = 0;
    for (uint32_t bits : {0x1e000000u, 0x1d000000u, 0x03000001u, 0x04000001u}) {
        CBlock bk = E2EMakeTaxedBlock(a1->GetBlockHash(), forkHeight + 2, attackMiner, bits, &r2);
        BOOST_REQUIRE(ChainWorkGreaterThan(E2EClaimedWork(bk, a1), g_chainstate.GetTip()->nChainWork));
        // ADAPTED (e18): the premise "skipPoWCheck was set" is asserted from its
        // own inputs (ProcessNewBlock sets it iff the highest checkpoint is
        // above the chain height), not from a log tag this tree does not print.
        const bool skipPoWCheckPremise =
            Dilithion::g_chainParams->GetHighestCheckpointHeight() > 0 &&
            g_chainstate.GetHeight() < Dilithion::g_chainParams->GetHighestCheckpointHeight();
        BOOST_CHECK_MESSAGE(skipPoWCheckPremise, "premise: skipPoWCheck is set for this arrival");
        const size_t mark = log.Mark();
        const int c0 = n.connects, d0 = n.disconnects;
        const BlockProcessResult rk = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, bk);
        const std::string l = log.Since(mark);
        const int dDisc = n.disconnects - d0, dConn = n.connects - c0;
        totalDisc += dDisc; totalConn += dConn;
        const bool indexed = g_chainstate.GetBlockIndex(bk.GetHash()) != nullptr;
        const bool inDb = n.db.BlockExists(bk.GetHash());
        std::cout << "FOLD_BELOW_CP nBits=" << E2EHex32(bits) << " result=" << BlockProcessResultToString(rk)
                  << " phase14_lines=" << E2ECountLines(l, kPhase14Reject)
                  << " skip_pow_check=" << skipPoWCheckPremise
                  << " disconnects=" << dDisc << " connects=" << dConn
                  << " indexed=" << indexed << " in_db=" << inDb << std::endl;
        // Behavioural: with Phase 2 skipped, an INVALID_POW that leaves nothing
        // indexed or written can only come from the arrival work rule.
        if (rk == BlockProcessResult::INVALID_POW && !indexed && !inDb) ++refused;
        BOOST_CHECK(rk == BlockProcessResult::INVALID_POW);
        BOOST_CHECK_EQUAL(E2ECountLines(l, kPhase14Reject), 1u);   // secondary evidence (log)
        BOOST_CHECK(dDisc == 0 && dConn == 0);
        BOOST_CHECK(!indexed && !n.db.BlockExists(bk.GetHash()));
        E2ERequireUnchanged(n, before, "below checkpoint " + E2EHex32(bits));
    }
    // A forged child of the ACTIVE tip: refused at arrival, never written.
    {
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlock bt = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, attackMiner, 0x1e000000u);
        const size_t mark = log.Mark();
        const BlockProcessResult rt = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, bt);
        const std::string l = log.Since(mark);
        const bool indexed = g_chainstate.GetBlockIndex(bt.GetHash()) != nullptr;
        std::cout << "FOLD_BELOW_CP_TIP_CHILD result=" << BlockProcessResultToString(rt)
                  << " phase14_lines=" << E2ECountLines(l, kPhase14Reject)
                  << " indexed=" << indexed << " in_db=" << n.db.BlockExists(bt.GetHash()) << std::endl;
        BOOST_CHECK(rt == BlockProcessResult::INVALID_POW);
        BOOST_CHECK_EQUAL(E2ECountLines(l, kPhase14Reject), 1u);
        BOOST_CHECK(!indexed && !n.db.BlockExists(bt.GetHash()));
        E2ERequireUnchanged(n, before, "below checkpoint tip child");
    }
    std::cout << "FOLD_BELOW_CP_SUMMARY refused_in_phase14=" << refused
              << " total_disconnects=" << totalDisc << " total_connects=" << totalConn << std::endl;
    BOOST_CHECK_EQUAL(refused, 4);
    BOOST_CHECK_EQUAL(totalDisc, 0);
    BOOST_CHECK_EQUAL(totalConn, 0);
    // HONEST CONTROL below the checkpoint: the next honest block extends the tip.
    {
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlock next = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, honestMiner,
                                        GetNextWorkRequired(tip, 1700000000));
        const size_t mark = log.Mark();
        const BlockProcessResult rn = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, next);
        CBlockIndex* pn = g_chainstate.GetBlockIndex(next.GetHash());
        std::cout << "FOLD_BELOW_CP_ADVANCE result=" << BlockProcessResultToString(rn)
                  << " tip_height=" << g_chainstate.GetHeight() << std::endl;
        BOOST_CHECK_EQUAL(E2ECountLines(log.Since(mark), kPhase14Reject), 0u);
        BOOST_CHECK_MESSAGE(rn == BlockProcessResult::ACCEPTED && pn != nullptr && g_chainstate.GetTip() == pn,
            "the next honest block must extend the tip below the checkpoint; got " << BlockProcessResultToString(rn));
    }
    BOOST_CHECK_EQUAL(E2ECountLines(log.Since(runMark), "CRITICAL"), 0u);
}

// (b) HEADER DOOR: on a fixed-nBits chain a header must carry genesisNBits,
// whatever version it claims. DIL and testnet headers are judged exactly as
// before.
// ADAPTED (e18): asserted at the HEADER STORE, not at QuickValidateHeader.
// Lane L1 leaves QuickValidateHeader untouched (its non-VDF arm is lane L5-B's);
// L1's rule lives at the store (AdmitHeader). So each header goes through two
// doors that write the store and, on this tree, apply no nBits check of their
// own: ProcessHeaders FAST PATH 1 (below the highest checkpoint) and
// OnBlockActivated. A synthetic checkpoint at height 1000 puts the header
// (height 1: its parent is unknown) below the checkpoint on every chain. The
// case then reads the store: HaveHeader.
// Kills: the store rule removed (every forged DilV / regtest header is stored
// again); the chain gate widened to every chain (the DIL / testnet pins).
BOOST_AUTO_TEST_CASE(hotfix_v453_header_door_vdf_nbits_pinned_on_fixed_nbits_chains) {
    dilithion_test::ChainParamsRestorer paramsRestorer;
    PrimeGenesisCacheUnderDilV();
    auto hdr = [](int32_t version, uint32_t bits) {
        CBlockHeader h;
        h.nVersion = version;
        h.nBits = bits;
        h.nTime = 1700000000;
        h.hashPrevBlock = MakePrev(0x42);
        return h;
    };
    enum class StoreDoor { SyncBelowCp, OnBlockActivated };
    struct Row { int32_t version; uint32_t bits; bool expectStored; };
    auto runChain = [&](const char* chain, Dilithion::ChainParams params, const std::vector<Row>& rows) {
        params.checkpoints.clear();
        params.checkpoints.emplace_back(1000, MakePrev(0xC1));
        Dilithion::g_chainParams = &params;
        BOOST_REQUIRE_EQUAL(params.GetHighestCheckpointHeight(), 1000);
        for (const Row& row : rows) {
            for (StoreDoor door : {StoreDoor::SyncBelowCp, StoreDoor::OnBlockActivated}) {
                const CBlockHeader h = hdr(row.version, row.bits);
                CHeadersManager hm;
                const size_t sizeBefore = hm.HaveHeader(h.GetHash()) ? 1u : 0u;
                if (door == StoreDoor::SyncBelowCp) {
                    (void)hm.ProcessHeaders(/*peer=*/9, std::vector<CBlockHeader>{h});
                } else {
                    hm.OnBlockActivated(h, h.GetHash());
                }
                const bool stored = hm.HaveHeader(h.GetHash());
                const bool best = hm.GetBestHeaderHash() == h.GetHash();
                std::cout << "HEADER_DOOR_STORE chain=" << chain
                          << " door=" << (door == StoreDoor::SyncBelowCp ? "ProcessHeaders-below-cp" : "OnBlockActivated")
                          << " version=" << row.version << " nBits=" << E2EHex32(row.bits)
                          << " stored=" << stored << " best=" << best << " expect_stored=" << row.expectStored
                          << std::endl;
                BOOST_CHECK_EQUAL(sizeBefore, 0u);
                BOOST_CHECK_MESSAGE(stored == row.expectStored,
                    chain << " header version " << row.version << " nBits " << E2EHex32(row.bits)
                          << (row.expectStored ? " must be stored" : " must NOT be stored"));
                if (!row.expectStored) {
                    BOOST_CHECK_MESSAGE(!best, chain << ": a refused header never becomes the best header");
                }
            }
        }
        Dilithion::g_chainParams = paramsRestorer.saved();
    };
    const int32_t V = CBlockHeader::VDF_VERSION;
    {
        const Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
        BOOST_REQUIRE_EQUAL(dilv.genesisNBits, 0x1d00ffffu);
        std::vector<Row> rows = {{V, 0x1d00ffffu, true}};
        for (uint32_t b : {0x1e000000u, 0x03000001u, 0x1d00fffeu, 0x1c00ffffu, 0x1f0fffffu, 0x1d01ffffu}) {
            rows.push_back({V, b, false});
        }
        // A header claiming a non-VDF version gets no exemption on a
        // fixed-nBits chain.
        rows.push_back({1, 0x1e000000u, false});
        rows.push_back({1, 0x03000001u, false});
        rows.push_back({1, 0x1d00ffffu, true});
        rows.push_back({V, 0u, false});
        runChain("DilV", dilv, rows);
    }
    {
        const Dilithion::ChainParams regtest = Dilithion::ChainParams::Regtest();
        runChain("regtest", regtest, {{V, regtest.genesisNBits, true},
                                      {V, 0x1e000000u, false},
                                      {V, 0x03000001u, false}});
    }
    {
        // DIL is untouched: the store admits these exactly as before.
        const Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
        runChain("DIL", dil, {{V, 0x1e000000u, true}, {1, 0x03000001u, true}, {1, 0u, true}});
    }
    {
        // Testnet retargets (not a fixed-nBits chain): untouched.
        const Dilithion::ChainParams testnet = Dilithion::ChainParams::Testnet();
        runChain("testnet", testnet, {{V, 0x1e000000u, true}});
    }
}

// ============================================================================
// v4.5.3 FOLD: the fixed-nBits header rule at EVERY peer door, driven through
// the real entry points. Placed after the header-door case for the same
// genesis-hash-cache reason.
// ============================================================================
namespace {

CBlockHeader FoldHdr(const uint256& prev, uint32_t bits, uint32_t t,
                     int32_t version = CBlockHeader::VDF_VERSION) {
    CBlockHeader h;
    h.nVersion = version;
    h.hashPrevBlock = prev;
    h.hashMerkleRoot = MakePrev(0x3A);
    h.nTime = t;
    h.nBits = bits;
    h.nNonce = 0;
    if (version >= CBlockHeader::VDF_VERSION) {
        h.vdfOutput = MakePrev(0x3B);
        h.vdfProofHash = MakePrev(0x3C);
    }
    return h;
}

// [h1 honest, h2 carrying bits2]. h1's parent is null, which every door treats
// as "parent is genesis" (height 1), whichever genesis the process cached.
std::vector<CBlockHeader> FoldBatch(uint32_t honestBits, uint32_t bits2,
                                    int32_t version2 = CBlockHeader::VDF_VERSION) {
    const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 600;
    std::vector<CBlockHeader> v;
    v.push_back(FoldHdr(uint256(), honestBits, t));
    const uint256 h1 = v[0].GetHash();
    v.push_back(FoldHdr(h1, bits2, t + 1, version2));
    return v;
}

enum class FoldDoor { SyncBelowCp, SyncSlowPath, AsyncBelowCp, AsyncAboveCp };

const char* FoldDoorName(FoldDoor d) {
    switch (d) {
        case FoldDoor::SyncBelowCp:  return "ProcessHeaders FAST PATH 1 (below cp)";
        case FoldDoor::SyncSlowPath: return "ProcessHeaders slow path (ValidateHeader)";
        case FoldDoor::AsyncBelowCp: return "QueueHeadersForValidation below cp";
        case FoldDoor::AsyncAboveCp: return "QueueHeadersForValidation above cp (QuickValidateHeader)";
    }
    return "?";
}

struct FoldDoorResult { bool ok{false}; bool h1Stored{false}; bool h2Stored{false}; bool bestIsH2{false}; int bestHeight{-1}; };

// One batch through one door on a fresh CHeadersManager under the CURRENT
// g_chainParams; the caller's checkpoints decide below / above.
FoldDoorResult FoldRunDoor(FoldDoor door, const std::vector<CBlockHeader>& batch) {
    CHeadersManager hm;
    FoldDoorResult r;
    if (door == FoldDoor::AsyncBelowCp || door == FoldDoor::AsyncAboveCp) {
        BOOST_REQUIRE(hm.StartValidationThread());
        r.ok = QueueForTest(hm, /*peer=*/9, batch, nullptr, /*from_headers=*/true);
        hm.StopValidationThread();
    } else {
        r.ok = hm.ProcessHeaders(/*peer=*/9, batch);
    }
    r.h1Stored = hm.HaveHeader(batch[0].GetHash());
    r.h2Stored = hm.HaveHeader(batch[1].GetHash());
    r.bestIsH2 = hm.GetBestHeaderHash() == batch[1].GetHash();
    r.bestHeight = hm.GetBestHeight();
    return r;
}

void FoldPrint(const char* chain, FoldDoor door, uint32_t bits, int32_t version, const FoldDoorResult& r) {
    std::cout << "FOLD_HEADER_DOOR chain=" << chain << " door=\"" << FoldDoorName(door) << "\""
              << " h2_nBits=" << E2EHex32(bits) << " h2_version=" << version
              << " ok=" << r.ok << " h1_stored=" << r.h1Stored << " h2_stored=" << r.h2Stored
              << " best_is_h2=" << r.bestIsH2 << " best_height=" << r.bestHeight << std::endl;
}

// Forged h2 refused at `door`: the batch fails, honest h1 is kept, h2 is never
// stored and never becomes the best header.
void FoldRequireRefused(const char* chain, FoldDoor door, uint32_t honestBits, uint32_t bits,
                        int32_t version = CBlockHeader::VDF_VERSION) {
    const FoldDoorResult r = FoldRunDoor(door, FoldBatch(honestBits, bits, version));
    FoldPrint(chain, door, bits, version, r);
    BOOST_CHECK_MESSAGE(!r.ok && r.h1Stored && !r.h2Stored && !r.bestIsH2,
        chain << " " << FoldDoorName(door) << ": forged h2 " << E2EHex32(bits) << " (version " << version
        << ") must be refused before it is stored");
}

// h2 admitted at `door`, as before this hotfix (or as an honest header).
void FoldRequireAdmitted(const char* chain, FoldDoor door, uint32_t honestBits, uint32_t bits) {
    const FoldDoorResult r = FoldRunDoor(door, FoldBatch(honestBits, bits));
    FoldPrint(chain, door, bits, CBlockHeader::VDF_VERSION, r);
    BOOST_CHECK_MESSAGE(r.ok && r.h1Stored && r.h2Stored && r.bestIsH2,
        chain << " " << FoldDoorName(door) << ": h2 " << E2EHex32(bits) << " must be admitted and become best");
}

}  // namespace

// Every peer door on DilV and regtest refuses a forged-nBits header before it
// is stored, below the highest checkpoint included; honest headers are
// admitted at every door; DIL and testnet header acceptance is unchanged.
// Kills (one door each): site 1 removed (sync below cp), ValidateHeader's
// check removed (sync slow path + the direct calls), site 4 removed (async
// below cp), rule 2b's call removed (async above cp); the chain gate widened
// (the DIL / testnet pins).
BOOST_AUTO_TEST_CASE(hotfix_v453_fold_header_doors_refuse_forged_nbits_on_fixed_chains) {
    dilithion_test::ChainParamsRestorer paramsRestorer;
    PrimeGenesisCacheUnderDilV();
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    const FoldDoor allDoors[] = {FoldDoor::SyncBelowCp, FoldDoor::SyncSlowPath,
                                 FoldDoor::AsyncBelowCp, FoldDoor::AsyncAboveCp};
    {
        Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
        Dilithion::g_chainParams = &dilv;
        const uint32_t g = dilv.genesisNBits;
        BOOST_REQUIRE(dilv.GetHighestCheckpointHeight() >= 2);   // DilV's own checkpoints
        for (FoldDoor d : allDoors) {
            const bool below = (d == FoldDoor::SyncBelowCp || d == FoldDoor::AsyncBelowCp);
            dilv.checkpoints = Dilithion::ChainParams::DilV().checkpoints;
            if (!below) dilv.checkpoints.clear();
            BOOST_REQUIRE_EQUAL(dilv.GetHighestCheckpointHeight() >= 2, below);
            FoldRequireAdmitted("DilV", d, g, g);
            FoldRequireRefused("DilV", d, g, 0x1e000000u);   // zero mantissa: saturating work
            FoldRequireRefused("DilV", d, g, 0x03000001u);   // canonical, target 1: ~2^255 work
            FoldRequireRefused("DilV", d, g, 0x1d00fffeu);   // one below genesisNBits
            // A header claiming a non-VDF version gets no exemption. Sync doors
            // only: the async door hashes a v1 header with RandomX on worker
            // threads (the QuickValidateHeader arm is pinned by the case above).
            if (d == FoldDoor::SyncBelowCp || d == FoldDoor::SyncSlowPath) {
                FoldRequireRefused("DilV", d, g, 0x1e000000u, /*version=*/1);
            }
        }
        // ValidateHeader called directly, with DilV's checkpoints in place: the
        // rule runs ahead of its early `return true` for a parentless header.
        dilv.checkpoints = Dilithion::ChainParams::DilV().checkpoints;
        CHeadersManager hm;
        const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 600;
        BOOST_CHECK(hm.ValidateHeader(FoldHdr(uint256(), g, t), nullptr, /*height=*/1));
        BOOST_CHECK(!hm.ValidateHeader(FoldHdr(uint256(), 0x1e000000u, t), nullptr, /*height=*/1));
        BOOST_CHECK(!hm.ValidateHeader(FoldHdr(uint256(), 0x03000001u, t), nullptr, /*height=*/1));
        BOOST_CHECK(!hm.ValidateHeader(FoldHdr(uint256(), 0x1e000000u, t, /*version=*/1), nullptr, /*height=*/1));
    }
    {
        Dilithion::ChainParams regtest = Dilithion::ChainParams::Regtest();
        Dilithion::g_chainParams = &regtest;
        BOOST_REQUIRE(regtest.GetHighestCheckpointHeight() < 1);   // regtest: no checkpoints
        for (FoldDoor d : {FoldDoor::SyncSlowPath, FoldDoor::AsyncAboveCp}) {
            FoldRequireAdmitted("regtest", d, regtest.genesisNBits, regtest.genesisNBits);
            FoldRequireRefused("regtest", d, regtest.genesisNBits, 0x1e000000u);
            FoldRequireRefused("regtest", d, regtest.genesisNBits, 0x03000001u);
        }
    }
    {
        // DIL: untouched. A VDF-version header with any nonzero nBits is stored
        // below the checkpoint, exactly as before.
        // ADAPTED (e18): on this tree ValidateHeader refuses a VDF-version header
        // wherever VDF is not active (DIL VDF activation is not yet in force), so the
        // v4.5.3 slow-path and direct-call pins ("admitted", "true") do not hold
        // here. They pin this tree's own verdict instead: the whole VDF-version
        // batch is refused by that version rule, before and after lane L1. The
        // FAST PATH 1 pin above is the one that catches the chain gate widened.
        Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
        Dilithion::g_chainParams = &dil;
        BOOST_REQUIRE(dil.GetHighestCheckpointHeight() >= 2);
        FoldRequireAdmitted("DIL", FoldDoor::SyncBelowCp, dil.genesisNBits, 0x1e000000u);
        dil.checkpoints.clear();
        {
            const FoldDoorResult r = FoldRunDoor(FoldDoor::SyncSlowPath, FoldBatch(dil.genesisNBits, 0x1e000000u));
            FoldPrint("DIL", FoldDoor::SyncSlowPath, 0x1e000000u, CBlockHeader::VDF_VERSION, r);
            BOOST_CHECK_MESSAGE(!r.ok && !r.h1Stored && !r.h2Stored,
                "DIL slow path: this tree's version rule refuses the VDF-version batch at its first header");
        }
        CHeadersManager hm;
        const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 600;
        BOOST_CHECK(!hm.ValidateHeader(FoldHdr(uint256(), 0x1e000000u, t), nullptr, /*height=*/1));
    }
    {
        // Testnet retargets (not a fixed-nBits chain): untouched.
        // ADAPTED (e18): on the slow path this tree's ValidateHeader already
        // refuses a zero-mantissa nBits on every chain (NBitsUsableForWork), so
        // the slow-path pin uses a valid encoding that is not testnet's
        // genesisNBits; the below-checkpoint pin keeps 0x1e000000.
        Dilithion::ChainParams testnet = Dilithion::ChainParams::Testnet();
        Dilithion::g_chainParams = &testnet;
        BOOST_REQUIRE(testnet.GetHighestCheckpointHeight() >= 2);
        FoldRequireAdmitted("testnet", FoldDoor::SyncBelowCp, testnet.genesisNBits, 0x1e000000u);
        testnet.checkpoints.clear();
        const uint32_t notGenesis = (testnet.genesisNBits == 0x1d00fffeu) ? 0x1d00fffdu : 0x1d00fffeu;
        uint256 tgt;
        BOOST_REQUIRE(IsValidPoWTarget(notGenesis, tgt) && notGenesis != testnet.genesisNBits);
        FoldRequireAdmitted("testnet", FoldDoor::SyncSlowPath, testnet.genesisNBits, notGenesis);
    }
    Dilithion::g_chainParams = saved;
}

// NOT MIRRORED, ON PURPOSE: PHASE 1.4 does not call InvalidateHeader. When no
// hash is passed (the P2P block handler passes none) ProcessNewBlock takes
// `blockHash` from the best header chain BY HEIGHT, so for a sibling of
// an honest block it names the HONEST block. A verbatim mirror of the DFMP
// path (InvalidateHeader(blockHash)) would attribute the verdict to the
// honest header.
// Kills: InvalidateHeader(blockHash) added to PHASE 1.4's reject.
BOOST_FIXTURE_TEST_CASE(hotfix_v453_fold_forged_sibling_leaves_honest_header, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 6;

    E2ENode n("fold_sibling", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, honestMiner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));   // the header chain = the honest chain
    CHeadersManager& hm = *ctx.headers_manager;
    const uint256 honestTip = n.honest[H]->GetBlockHash();
    BOOST_REQUIRE(hm.GetBestHeaderHash() == honestTip);
    BOOST_REQUIRE_MESSAGE(hm.GetRandomXHashAtHeight(H) == honestTip,
        "premise: Phase 1's by-height lookup names the honest block");

    CBlock forged = E2EMakeTaxedBlock(n.honest[H - 1]->GetBlockHash(), H, attackMiner, 0x1e000000u);
    BOOST_REQUIRE(forged.GetHash() != honestTip);
    const size_t mark = log.Mark();
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, forged);   // no hash, as P2P
    const std::string l = log.Since(mark);
    std::cout << "FOLD_SIBLING result=" << BlockProcessResultToString(r)
              << " phase14_lines=" << E2ECountLines(l, kPhase14Reject)
              << " honest_header_kept=" << hm.HaveHeader(honestTip)
              << " honest_rejected=" << hm.IsHashRejected(honestTip)
              << " best_is_honest=" << (hm.GetBestHeaderHash() == honestTip)
              << " best_height=" << hm.GetBestHeight()
              << " honest_status=" << E2EFlags(n.honest[H]->nStatus) << std::endl;
    // ADAPTED (e18): class E. Which rule refuses the sibling differs by tree
    // (this tree: Phase 2's nBits equality, the parent being active; lane L1:
    // PHASE 1.4), so the PHASE 1.4 log line is printed above, not asserted.
    // The property is the same on both: the refusal leaves the honest block's
    // header and index untouched.
    BOOST_CHECK(r == BlockProcessResult::INVALID_POW);
    BOOST_CHECK(g_chainstate.GetBlockIndex(forged.GetHash()) == nullptr && !n.db.BlockExists(forged.GetHash()));
    BOOST_CHECK(hm.HaveHeader(honestTip));
    BOOST_CHECK(!hm.IsHashRejected(honestTip));
    BOOST_CHECK(hm.GetBestHeaderHash() == honestTip);
    BOOST_CHECK_EQUAL(hm.GetBestHeight(), H);
    BOOST_CHECK(!n.honest[H]->IsInvalid());
}

// ============================================================================
// v4.5.3 HOTFIX (IDENT, 2026-09-25): a block's identity is never BORROWED from
// the header chain unchecked. ProcessNewBlock, with no precomputed hash (the
// P2P block handler passes none), looked up the by-height hash from the header
// chain and attributed EVERY later verdict to it. For a sibling of an
// active block that hash names the HONEST block, so the verdict must land on
// the sibling's own hash instead. The rule borrows the by-height hash ONLY when
// the header stored under it IS this block's header (SerializeHeader() equality,
// which includes the v4 VDF fields); otherwise it uses the block's own hash.
// Backport of the v4.6.0 CON-10 fix (commit 2a192857), already on that line.
// ============================================================================
namespace {

// Persisted block-index status read straight from a (reopened) DB — the exact
// bytes the warm-start reload's ReadBlockIndex sees. 0xFFFFFFFF if absent.
uint32_t E2EPersistedStatusReload(CBlockchainDB& db, const uint256& hash) {
    CBlockIndex disk;
    if (!db.ReadBlockIndex(hash, disk)) return 0xFFFFFFFFu;
    return disk.nStatus;
}

// Lines of the identity check's "not borrowing this identity" log. This tree
// prints "is not the header behind best-chain hash"; the v4.5.3 base printed
// "belongs to a DIFFERENT header". Secondary evidence only; either counts.
size_t IdentMismatchLines(const std::string& l) {
    return E2ECountLines(l, "is not the header behind best-chain hash") +
           E2ECountLines(l, "belongs to a DIFFERENT header");
}

// Mirror of the production warm-start reload (dilithion-node.cpp main(),
// "[2/6] Loading chain state from database", ~lines 2825-3060, and the
// byte-identical dilv-node.cpp path). The reload is inline in main() and not a
// callable unit, so this helper drives the SAME production primitives in the
// SAME order against a freshly-reopened DB: ReadBestBlock -> backward walk via
// ReadBlockIndex/hashPrevBlock -> forward AddBlockIndex + BuildChainWork + pnext
// -> SetTip -> RecomputeCandidates -> the BUG #270 "set BLOCK_VALID_CHAIN on the
// active chain" loop. It re-validates NOTHING (neither does main()), so a
// persisted BLOCK_FAILED_VALID is loaded exactly as stored. Returns true if the
// chain loaded; out-params report the reloaded tip and the reloaded status of a
// probe block. g_chainstate must already be bound to `db` and cleaned.
struct E2EReloadResult {
    bool loaded{false};
    uint256 tipHash;
    int tipHeight{-1};
    uint32_t probeStatusAfterReload{0xFFFFFFFFu};
    int validChainFixups{0};
};

E2EReloadResult E2EReloadFromDB(CBlockchainDB& db, const uint256& genesisHash,
                                const uint256& probeHash) {
    E2EReloadResult r;
    g_chainstate.Cleanup();
    g_chainstate.SetDatabase(&db);

    // Genesis index (main() loads it first).
    CBlockIndex genesisIdx;
    if (!db.ReadBlockIndex(genesisHash, genesisIdx)) return r;
    {
        auto pg = std::make_unique<CBlockIndex>(genesisIdx);
        pg->phashBlock = genesisHash;
        pg->pprev = nullptr;
        g_chainstate.AddBlockIndex(genesisHash, std::move(pg));
    }

    uint256 hashBestBlock;
    if (!db.ReadBestBlock(hashBestBlock)) return r;

    if (hashBestBlock == genesisHash) {
        CBlockIndex* pg = g_chainstate.GetBlockIndex(genesisHash);
        if (!pg) return r;
        g_chainstate.SetTip(pg);
        g_chainstate.RecomputeCandidates();
        r.loaded = true;
        r.tipHash = genesisHash;
        r.tipHeight = 0;
        r.probeStatusAfterReload = E2EPersistedStatusReload(db, probeHash);
        return r;
    }

    // Backward walk best -> genesis via each index's hashPrevBlock.
    std::vector<uint256> chainHashes;
    uint256 currentHash = hashBestBlock;
    while (!(currentHash == genesisHash)) {
        chainHashes.push_back(currentHash);
        CBlockIndex idx;
        if (!db.ReadBlockIndex(currentHash, idx)) return r;   // missing parent -> demand reindex
        if (idx.header.hashPrevBlock.IsNull()) break;
        currentHash = idx.header.hashPrevBlock;
    }

    // Forward: genesis -> tip, rebuilding the in-memory index (no re-validation).
    for (auto it = chainHashes.rbegin(); it != chainHashes.rend(); ++it) {
        const uint256& h = *it;
        CBlockIndex idx;
        if (!db.ReadBlockIndex(h, idx)) return r;
        auto pidx = std::make_unique<CBlockIndex>(idx);
        pidx->phashBlock = h;
        pidx->pprev = g_chainstate.GetBlockIndex(pidx->header.hashPrevBlock);
        if (pidx->pprev == nullptr && !(h == genesisHash)) return r;  // corrupt: missing parent
        if (pidx->pprev != nullptr) pidx->pprev->pnext = pidx.get();
        pidx->BuildChainWork();
        if (!g_chainstate.AddBlockIndex(h, std::move(pidx))) return r;
        CBlockIndex* p = g_chainstate.GetBlockIndex(h);
        if (p->pprev != nullptr) p->pprev->pnext = p;
    }

    CBlockIndex* pindexTip = g_chainstate.GetBlockIndex(hashBestBlock);
    if (pindexTip == nullptr) return r;
    g_chainstate.SetTip(pindexTip);
    g_chainstate.RecomputeCandidates();

    // BUG #270 loop: set BLOCK_VALID_CHAIN on the active chain (does NOT clear
    // BLOCK_FAILED_VALID — so any FAILED_VALID persisted by the attack survives).
    for (CBlockIndex* w = pindexTip; w != nullptr; w = w->pprev) {
        if (!(w->nStatus & CBlockIndex::BLOCK_VALID_CHAIN)) {
            w->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN;
            r.validChainFixups++;
        }
    }

    r.loaded = true;
    r.tipHash = pindexTip->GetBlockHash();
    r.tipHeight = pindexTip->nHeight;
    r.probeStatusAfterReload = E2EPersistedStatusReload(db, probeHash);
    return r;
}

}  // namespace

// TEST 3a: DFMP-failure branch. A non-VDF sibling of the ACTIVE DilV block at
// height k (k < tip), correct nBits, reaches the Phase-2 DFMP reject. With the
// fix its verdict lands on its OWN hash: the honest block's status is unchanged
// in memory AND on disk, its header is kept and remains best, headers_chain_invalid
// is not set.
// Kills: the borrow header-equality check removed; the headers_chain_invalid gate removed.
BOOST_FIXTURE_TEST_CASE(ident_dfmp_forged_sibling_attributed_to_own_hash, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 6;
    const bool savedHci = g_node_context.headers_chain_invalid.load();
    g_node_context.headers_chain_invalid.store(false);

    E2ENode n("ident_z1", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, honestMiner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.blockchain_db = &n.db;   // as production wires it (so FAILED_VALID would persist)
    CHeadersManager& hm = *ctx.headers_manager;

    const int k = H - 2;   // 4
    const uint256 victim = n.honest[k]->GetBlockHash();
    const uint32_t victimStatusMemBefore = n.honest[k]->nStatus;
    const uint32_t victimStatusDiskBefore = E2EPersistedStatus(n, victim);
    BOOST_REQUIRE(hm.GetRandomXHashAtHeight(k) == victim);  // premise: by-height names the honest block

    // A legacy (non-VDF) sibling of honest[k]: correct nBits (passes PHASE 1.4),
    // rejected by CheckProofOfWorkDFMP (legacy after vdfExclusiveHeight 0).
    CBlock s = E2EMakeDILBlock(n.honest[k - 1]->GetBlockHash(),
                               Dilithion::g_chainParams->genesisNBits, 0);
    const uint256 attackerOwnHash = s.GetHash();
    BOOST_REQUIRE(attackerOwnHash != victim);

    const uint256 tipBefore = g_chainstate.GetTip()->GetBlockHash();
    // ADAPTED (e18): this tree's arrival DFMP verdict is advisory
    // (block_processing.cpp CON-1), so the sibling is refused at a stateless
    // Phase 2 site instead (basic PoW, or the version rule). The identity
    // property is unchanged: whichever site refuses, it names the sibling's
    // OWN hash and leaves the honest block untouched. The site is recorded.
    E2ELogCapture log;
    const size_t mark = log.Mark();
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, s);
    const std::string l = log.Since(mark);
    const std::string ownPrefix = attackerOwnHash.GetHex().substr(0, 16);
    const std::string victimPrefix = victim.GetHex().substr(0, 16);
    std::cout << "IDENT_Z1 site: basic_pow_lines=" << E2ECountLines(l, "invalid basic PoW at height")
              << " version_rule_lines=" << E2ECountLines(l, "block version is invalid at height")
              << " dfmp_advisory_lines=" << E2ECountLines(l, "DFMP arrival check failed")
              << " names_own_hash=" << E2ECountLines(l, ownPrefix.c_str())
              << " names_victim_hash=" << E2ECountLines(l, victimPrefix.c_str()) << std::endl;

    std::cout << "IDENT_Z1 result=" << BlockProcessResultToString(r)
              << " victim_status_mem=" << E2EFlags(n.honest[k]->nStatus)
              << " victim_status_disk=" << E2EFlags(E2EPersistedStatus(n, victim))
              << " victim_header_kept=" << hm.HaveHeader(victim)
              << " victim_rejected=" << hm.IsHashRejected(victim)
              << " hdr_best_height=" << hm.GetBestHeight()
              << " headers_chain_invalid=" << g_node_context.headers_chain_invalid.load()
              << " attacker_own_indexed=" << (g_chainstate.GetBlockIndex(attackerOwnHash) != nullptr)
              << " tip_unchanged=" << (g_chainstate.GetTip()->GetBlockHash() == tipBefore) << std::endl;

    BOOST_CHECK(r == BlockProcessResult::INVALID_POW);
    // The honest victim is untouched, in memory AND on disk.
    BOOST_CHECK_EQUAL(n.honest[k]->nStatus, victimStatusMemBefore);
    BOOST_CHECK((n.honest[k]->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0);
    BOOST_CHECK_EQUAL(E2EPersistedStatus(n, victim), victimStatusDiskBefore);
    BOOST_CHECK((E2EPersistedStatus(n, victim) & CBlockIndex::BLOCK_FAILED_VALID) == 0);
    BOOST_CHECK(hm.HaveHeader(victim));
    BOOST_CHECK(!hm.IsHashRejected(victim));
    BOOST_CHECK(hm.GetBestHeaderHash() == n.honest[H]->GetBlockHash());
    BOOST_CHECK_EQUAL(hm.GetBestHeight(), H);
    BOOST_CHECK(!g_node_context.headers_chain_invalid.load());
    // The sibling's own hash is the one refused (never indexed as a valid block).
    BOOST_CHECK(g_chainstate.GetBlockIndex(attackerOwnHash) == nullptr ||
                g_chainstate.GetBlockIndex(attackerOwnHash)->IsInvalid());
    BOOST_CHECK(g_chainstate.GetTip()->GetBlockHash() == tipBefore);

    // The next honest block still connects on the (uncorrupted) active chain.
    CBlockIndex* tip = g_chainstate.GetTip();
    CBlock next = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, honestMiner,
                                    Dilithion::g_chainParams->genesisNBits);
    const BlockProcessResult rn = ProcessNewBlock(ctx, n.db, /*peer_id=*/8, next);
    BOOST_CHECK(rn == BlockProcessResult::ACCEPTED);
    BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), H + 1);

    ctx.blockchain_db = nullptr;
    g_node_context.headers_chain_invalid.store(savedHci);
}

// TEST 3b: VDF-preflight branch. Honest header H+1 known (headers-first), its
// block not yet here; a forged VDF sibling with correct nBits and a proof for a
// DIFFERENT challenge arrives first. With the fix the preflight reject lands on
// the sibling's own hash: the honest header is kept and not rejected, best is
// unchanged. The honest block then arrives and connects.
// Kills: the borrow header-equality check removed (preflight would InvalidateHeader the honest header).
BOOST_FIXTURE_TEST_CASE(ident_vdf_preflight_forged_sibling_attributed_to_own_hash, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 6;

    E2ENode n("ident_z2", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, honestMiner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;

    CBlockIndex* tip = n.honest[H];
    CBlock honestNext = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, honestMiner,
                                          Dilithion::g_chainParams->genesisNBits);
    const uint256 victim = honestNext.GetHash();
    hm.OnBlockActivated(honestNext, victim);   // header known, block not yet
    BOOST_REQUIRE(hm.GetRandomXHashAtHeight(H + 1) == victim);  // premise: by-height names the honest next block

    // Forged sibling at H+1 with a proof for a DIFFERENT challenge.
    vdf::VDFResult other = ComputeHonest(MakePrev(0x77), H + 1, attackMiner);
    CBlock s = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, attackMiner,
                                 Dilithion::g_chainParams->genesisNBits, &other);
    const uint256 attackerOwnHash = s.GetHash();
    BOOST_REQUIRE(attackerOwnHash != victim);

    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, s);
    std::cout << "IDENT_Z2 result=" << BlockProcessResultToString(r)
              << " victim_header_kept=" << hm.HaveHeader(victim)
              << " victim_rejected=" << hm.IsHashRejected(victim)
              << " hdr_best_height=" << hm.GetBestHeight()
              << " attacker_indexed=" << (g_chainstate.GetBlockIndex(attackerOwnHash) != nullptr) << std::endl;

    BOOST_CHECK(r == BlockProcessResult::INVALID_POW);
    BOOST_CHECK(hm.HaveHeader(victim));
    BOOST_CHECK(!hm.IsHashRejected(victim));
    BOOST_CHECK(hm.GetRandomXHashAtHeight(H + 1) == victim);
    BOOST_CHECK(g_chainstate.GetBlockIndex(attackerOwnHash) == nullptr ||
                g_chainstate.GetBlockIndex(attackerOwnHash)->IsInvalid());

    // The honest block then arrives and connects.
    const BlockProcessResult rh = ProcessNewBlock(ctx, n.db, /*peer_id=*/8, honestNext);
    BOOST_CHECK(rh == BlockProcessResult::ACCEPTED);
    BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), H + 1);

    ctx.blockchain_db = nullptr;
}

// TEST 3c: DIL control. On DIL params the borrow/fallback decision is isolated
// via the verbose log: an honest block whose header IS stored at its height
// takes the borrow FAST PATH (no RandomX fallback); a decode-fail sibling whose
// header differs falls back to the block's OWN hash (one RandomX compute). This
// proves the borrowed-hash branch is taken for honest blocks and the own-hash
// branch for siblings on the RandomX chain too.
// Kills: the borrow header-equality check removed (the sibling would borrow the honest hash).
BOOST_FIXTURE_TEST_CASE(ident_dil_control_fast_path_and_sibling_own_hash, DILMainnetViolationFixture) {
    // Bind + clean g_chainstate and get a throwaway DB (no chain built: the
    // borrow/fallback decision is a Phase-1 property, judged before any connect).
    // Both blocks land in the orphan pool (parent not in chainstate); orphan_manager
    // lets ProcessNewBlock complete cleanly after the Phase-1 borrow decision.
    // ADAPTED (e18): (1) the genesis-hash cache is primed under DilV first (see
    // PrimeGenesisCacheUnderDilV). (2) This tree logs "Hash from headers" when
    // the by-height lookup FINDS a hash, before the CON-10 identity check, and
    // logs its own mismatch line unconditionally; so for the sibling the case
    // asserts the own-hash fallback (one RandomX compute) and accepts either
    // tree's mismatch line, and does not assert the lookup line's count.
    PrimeGenesisCacheUnderDilV();
    NodeContextGuard ncGuard;
    E2ENode n("ident_dil", /*bindGlobalChainstate=*/true);
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    CHeadersManager& hm = *ctx.headers_manager;

    const bool savedVerbose = g_verbose.load();
    g_verbose.store(true);
    E2ELogCapture log;

    // Seed a genesis-rooted "parent" header (height 0) and an honest DIL block
    // (height 1) into the manager, so the by-height lookup at 1 names the honest
    // block and expectedHeight resolves to 1.
    const uint256 parentHash = MakePrev(0x51);
    CBlockHeader parentHdr;
    parentHdr.nVersion = 1; parentHdr.nTime = 1700000000; parentHdr.nBits = 0x1d00ffff;
    parentHdr.nNonce = 1; parentHdr.hashPrevBlock = uint256();   // null -> treated as height 0
    parentHdr.hashMerkleRoot = MakePrev(0x5a);
    hm.OnBlockActivated(parentHdr, parentHash);

    CBlock honest = E2EMakeDILBlock(parentHash, 0x1d00ffffu, 7);
    const uint256 honestHash = honest.GetHash();
    hm.OnBlockActivated(honest, honestHash);
    BOOST_REQUIRE_EQUAL(hm.GetHeightForHash(parentHash), 0);
    BOOST_REQUIRE_EQUAL(hm.GetHeightForHash(honestHash), 1);
    BOOST_REQUIRE(hm.GetRandomXHashAtHeight(1) == honestHash);

    // (i) Honest block, header matches -> borrow fast path, no RandomX fallback.
    {
        const size_t mark = log.Mark();
        ProcessNewBlock(ctx, n.db, /*peer_id=*/7, honest);
        const std::string l = log.Since(mark);
        std::cout << "IDENT_DIL honest borrow_lines=" << E2ECountLines(l, "Hash from headers (height")
                  << " randomx_fallback_lines=" << E2ECountLines(l, "Computing block hash (RandomX)")
                  << " different_header_lines=" << IdentMismatchLines(l) << std::endl;
        BOOST_CHECK_EQUAL(E2ECountLines(l, "Hash from headers (height"), 1u);   // borrow taken
        BOOST_CHECK_EQUAL(E2ECountLines(l, "Computing block hash (RandomX)"), 0u);  // no fallback
        BOOST_CHECK_EQUAL(IdentMismatchLines(l), 0u);
    }

    // (ii) A decode-fail sibling at height 1 with a DIFFERENT header -> fallback
    // to its OWN hash (one RandomX compute), not the honest hash.
    {
        CBlock sib = E2EMakeDILBlock(parentHash, 0x1d00ffffu, 999);  // different nonce -> different header
        sib.vtx = std::vector<uint8_t>{0x01, 0xff, 0xff};            // junk body: fails to decode
        BOOST_REQUIRE(sib.GetHash() != honestHash);
        const size_t mark = log.Mark();
        ProcessNewBlock(ctx, n.db, /*peer_id=*/7, sib);
        const std::string l = log.Since(mark);
        std::cout << "IDENT_DIL sibling borrow_lines=" << E2ECountLines(l, "Hash from headers (height")
                  << " randomx_fallback_lines=" << E2ECountLines(l, "Computing block hash (RandomX)")
                  << " different_header_lines=" << IdentMismatchLines(l) << std::endl;
        BOOST_CHECK_EQUAL(IdentMismatchLines(l), 1u);                              // secondary (log)
        BOOST_CHECK_EQUAL(E2ECountLines(l, "Computing block hash (RandomX)"), 1u);  // own-hash fallback fired
        // The honest header at height 1 is untouched by the sibling.
        BOOST_CHECK(hm.HaveHeader(honestHash));
        BOOST_CHECK(!hm.IsHashRejected(honestHash));
    }

    g_verbose.store(savedVerbose);
}

// TEST 3d: restart consequence. After a forged sibling is refused, restart the
// node (production warm-start reload) and confirm it loads normally: tip
// unchanged at the honest tip, and the honest mid-chain block loads WITHOUT
// BLOCK_FAILED_VALID (the refusal never wrote it). This is the deploy-safety
// check: every seed restarts during a rolling deploy.
// (The persisted probe status must remain clean across the restart.)
BOOST_FIXTURE_TEST_CASE(ident_restart_reload_after_forged_sibling_is_clean, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    const bool savedHci = g_node_context.headers_chain_invalid.load();
    g_node_context.headers_chain_invalid.store(false);

    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int H = 6;
    const int k = H - 2;

    namespace fs = std::filesystem;
    const char* dd = std::getenv("DILITHION_DATADIR");
    fs::path base = (dd && *dd) ? fs::path(dd) : fs::temp_directory_path();
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    fs::path dir = base / ("ident_restart_" + std::to_string(stamp));
    E2EDirGuard dirGuard;   // removes `dir` (created here) on every exit, an aborted check included
    dirGuard.dir = dir;
    fs::create_directories(dir / "blocks");
    fs::create_directories(dir / "chainstate");

    uint256 victim, genesisHash, honestTip;
    uint32_t victimDiskAfterAttack = 0xFFFFFFFFu;
    {
        CBlockchainDB db;
        CUTXOSet utxo;
        CTxMemPool mempool;
        BOOST_REQUIRE(db.Open((dir / "blocks").string(), true));
        BOOST_REQUIRE(utxo.Open((dir / "chainstate").string(), true));
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(&db);
        g_chainstate.SetUTXOSet(&utxo);
        g_chainstate.SetMemPool(&mempool);

        // Honest chain 0..H (persisted), like E2ENode::BuildHonest.
        std::vector<CBlockIndex*> honest;
        CBlockIndex* parent = nullptr;
        for (int h = 0; h <= H; ++h) {
            const uint256 prev = parent ? parent->GetBlockHash() : uint256();
            const uint32_t bits = GetNextWorkRequired(parent, 1700000000);
            CBlock blk = E2EMakeBlock(prev, h, honestMiner, bits);
            const uint256 hh = blk.GetHash();
            BOOST_REQUIRE(db.WriteBlock(hh, blk));
            auto idx = std::make_unique<CBlockIndex>(blk);
            idx->phashBlock = hh; idx->MarkBlockReceived();
            idx->pprev = parent; idx->nHeight = h; idx->BuildChainWork();
            BOOST_REQUIRE(db.WriteBlockIndex(hh, *idx));
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
            CBlockIndex* p = g_chainstate.GetBlockIndex(hh);
            bool reorg = false;
            BOOST_REQUIRE(g_chainstate.ActivateBestChain(p, blk, reorg));
            honest.push_back(p);
            parent = p;
        }
        genesisHash = honest[0]->GetBlockHash();
        honestTip = honest[H]->GetBlockHash();
        victim = honest[k]->GetBlockHash();

        PnbCtxGuard pnbCtxGuard;
        NodeContext& ctx = g_node_context;
        ctx.headers_manager = std::make_unique<CHeadersManager>();
        ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(honest));
        ctx.blockchain_db = &db;

        CBlock s = E2EMakeDILBlock(honest[k - 1]->GetBlockHash(),
                                   Dilithion::g_chainParams->genesisNBits, 0);
        ProcessNewBlock(ctx, db, /*peer_id=*/7, s);
        victimDiskAfterAttack = E2EPersistedStatusReload(db, victim);
        std::cout << "IDENT_RESTART victim_disk_after_attack=" << E2EFlags(victimDiskAfterAttack)
                  << " bestblock_is_honest_tip=" << [&]{ uint256 bb; db.ReadBestBlock(bb); return bb == honestTip; }()
                  << std::endl;

        // Close the chainstate + DBs (simulate shutdown) before reopening.
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.SetUTXOSet(nullptr);
        g_chainstate.SetMemPool(nullptr);
        db.Close();
        utxo.Close();
    }

    // Restart: reopen the SAME directory and drive the production reload.
    E2EReloadResult rr;
    {
        CBlockchainDB db2;
        CUTXOSet utxo2;
        CTxMemPool mempool2;
        BOOST_REQUIRE(db2.Open((dir / "blocks").string(), true));
        BOOST_REQUIRE(utxo2.Open((dir / "chainstate").string(), true));
        g_chainstate.SetUTXOSet(&utxo2);
        g_chainstate.SetMemPool(&mempool2);
        rr = E2EReloadFromDB(db2, genesisHash, victim);
        std::cout << "IDENT_RESTART reload loaded=" << rr.loaded
                  << " tip_height=" << rr.tipHeight
                  << " tip_is_honest=" << (rr.tipHash == honestTip)
                  << " victim_status_after_reload=" << E2EFlags(rr.probeStatusAfterReload)
                  << " valid_chain_fixups=" << rr.validChainFixups << std::endl;
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.SetUTXOSet(nullptr);
        g_chainstate.SetMemPool(nullptr);
        db2.Close();
        utxo2.Close();
    }
    std::error_code ec; fs::remove_all(dir, ec);

    // Post-fix: the attack never wrote FAILED_VALID, so the reload is clean.
    BOOST_CHECK((victimDiskAfterAttack & CBlockIndex::BLOCK_FAILED_VALID) == 0);
    BOOST_CHECK(rr.loaded);
    BOOST_CHECK_EQUAL(rr.tipHeight, H);
    BOOST_CHECK(rr.tipHash == honestTip);
    BOOST_CHECK((rr.probeStatusAfterReload & CBlockIndex::BLOCK_FAILED_VALID) == 0);

    g_node_context.headers_chain_invalid.store(savedHci);
}

// TEST (mutant-2 killer): the borrow header-equality is VDF-field-sensitive. Two
// blocks that share every LEGACY header field but differ in vdfOutput/vdfProofHash
// are DIFFERENT blocks (different hash preimage). A variant that tampers only the
// header VDF fields must NOT borrow the honest by-height hash — it falls back to
// its own. Kills: a comparison that drops the VDF fields (compares only the 80
// legacy bytes), which would let the VDF-swapped variant borrow the honest hash.
BOOST_FIXTURE_TEST_CASE(ident_borrow_is_vdf_field_sensitive, DilVParamsViolationFixture) {
    NodeContextGuard ncGuard;
    E2ENode n("ident_vdffield", /*bindGlobalChainstate=*/true);
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    CHeadersManager& hm = *ctx.headers_manager;

    const bool savedVerbose = g_verbose.load();
    g_verbose.store(true);
    E2ELogCapture log;

    std::array<uint8_t, 20> miner; miner.fill(0x11);
    const uint256 parentHash = MakePrev(0x61);
    CBlockHeader parentHdr;
    parentHdr.nVersion = CBlockHeader::VDF_VERSION; parentHdr.nTime = 1700000000;
    parentHdr.nBits = Dilithion::g_chainParams->genesisNBits; parentHdr.nNonce = 0;
    parentHdr.hashPrevBlock = uint256();   // null -> height 0
    parentHdr.hashMerkleRoot = MakePrev(0x6a);
    parentHdr.vdfOutput = MakePrev(0x6b); parentHdr.vdfProofHash = MakePrev(0x6c);
    hm.OnBlockActivated(parentHdr, parentHash);

    CBlock honest = E2EMakeTaxedBlock(parentHash, 1, miner, Dilithion::g_chainParams->genesisNBits);
    const uint256 honestHash = honest.GetHash();
    hm.OnBlockActivated(honest, honestHash);
    BOOST_REQUIRE(hm.GetRandomXHashAtHeight(1) == honestHash);

    // Variant: identical legacy header + identical merkle (coinbase), only the
    // header VDF fields tampered. A different block; must not borrow.
    CBlock variant = honest;
    variant.vdfOutput = MakePrev(0xEE);
    variant.vdfProofHash = MakePrev(0xEF);
    variant.InvalidateCache();
    BOOST_REQUIRE(variant.hashMerkleRoot == honest.hashMerkleRoot);   // legacy identity shared
    BOOST_REQUIRE(variant.nNonce == honest.nNonce && variant.nTime == honest.nTime
                  && variant.nBits == honest.nBits);
    BOOST_REQUIRE(variant.GetHash() != honestHash);                   // but a different block

    // ADAPTED (e18): this tree logs "Hash from headers" when the by-height
    // lookup FINDS a hash, before the identity check, so that line's count is
    // printed, not asserted. The decision is asserted by the own-hash fallback
    // (one RandomX compute) and by behaviour: the variant's bytes (it commits
    // to its header, so they are stored) never land under the honest hash.
    const size_t mark = log.Mark();
    const BlockProcessResult rv = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, variant);
    const std::string l = log.Since(mark);
    std::cout << "IDENT_VDFFIELD variant result=" << BlockProcessResultToString(rv)
              << " borrow_lines=" << E2ECountLines(l, "Hash from headers (height")
              << " randomx_fallback_lines=" << E2ECountLines(l, "Computing block hash (RandomX)")
              << " different_header_lines=" << IdentMismatchLines(l)
              << " stored_under_honest=" << n.db.BlockExists(honestHash)
              << " stored_under_own=" << n.db.BlockExists(variant.GetHash()) << std::endl;
    BOOST_CHECK_EQUAL(E2ECountLines(l, "Computing block hash (RandomX)"), 1u);   // own-hash fallback fired
    BOOST_CHECK_EQUAL(IdentMismatchLines(l), 1u);                                // secondary (log)
    BOOST_CHECK_MESSAGE(!n.db.BlockExists(honestHash), "nothing is stored under the honest block's hash");
    BOOST_CHECK(hm.HaveHeader(honestHash));
    BOOST_CHECK(!hm.IsHashRejected(honestHash));

    g_verbose.store(savedVerbose);
}

// ============================================================================
// v4.5.3 HOTFIX (fold 2, external round 2): STRUCTURAL CHOKE POINTS.
//  1. Every insertion into the header store passes the fixed-nBits rule
//     (CHeadersManager::AdmitHeader), the DoS-protected redownload (P5),
//     OnBlockActivated (P6) and BulkLoadHeaders (P7) included.
//  2. A body that does not commit to its header is refused before ANY
//     persistent effect, and nothing is recorded under the borrowed hash.
//  3. headers_chain_invalid only for the BEST header chain's block.
//  4. A precomputed hash is adopted only if it names this block's header.
// ============================================================================
namespace {

const char* const kFold2BodyReject = "block body does not commit to its header";

// Lines of a refusal on the body's content before anything is written: lane
// L1's arrival body gate (the v4.5.3 line above), or, on this tree, PHASE 2.75
// ("REJECTED before persist") or PHASE 2.5's coinbase decode / structure check,
// whichever meets the body first. Secondary evidence only; the cases assert
// the behaviour itself (result, nothing indexed or stored, header kept).
size_t Fold2BodyRefusalLines(const std::string& l) {
    return E2ECountLines(l, kFold2BodyReject) + E2ECountLines(l, "REJECTED before persist") +
           E2ECountLines(l, "Failed to deserialize transactions for coinbase check") +
           E2ECountLines(l, "Coinbase validation failed");
}

std::vector<uint8_t> Fold2Vtx(const std::vector<CTransactionRef>& txs) {
    std::vector<uint8_t> v;
    WriteCompactSize(v, txs.size());
    for (const auto& t : txs) {
        const std::vector<uint8_t> d = t->Serialize();
        v.insert(v.end(), d.begin(), d.end());
    }
    return v;
}

std::vector<CTransactionRef> Fold2Decode(const CBlock& b) {
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    std::string err;
    BOOST_REQUIRE_MESSAGE(v.DeserializeBlockTransactions(b, txs, err), "decode: " << err);
    return txs;
}

// A fresh (uncached-hash) copy of a transaction.
CTransaction Fold2CopyTx(const CTransaction& t) {
    CTransaction c;
    c.nVersion = t.nVersion;
    c.vin = t.vin;
    c.vout = t.vout;
    c.nLockTime = t.nLockTime;
    return c;
}

enum class Fold2Mut { EmptyVin, Garbage, MerkleDiffers };
const Fold2Mut kFold2Muts[] = {Fold2Mut::EmptyVin, Fold2Mut::Garbage, Fold2Mut::MerkleDiffers};
const char* Fold2MutName(Fold2Mut m) {
    switch (m) {
        case Fold2Mut::EmptyVin:      return "empty-vin";
        case Fold2Mut::Garbage:       return "decode-garbage";
        case Fold2Mut::MerkleDiffers: return "merkle-differs";
    }
    return "?";
}

// The honest block's HEADER with a different BODY. The header (and so the
// block hash) is unchanged: this is the arrival that used to borrow the honest
// hash.
CBlock Fold2Mutate(const CBlock& honest, Fold2Mut m) {
    CBlock b = honest;
    switch (m) {
        case Fold2Mut::EmptyVin: {
            CTransaction t;
            t.nVersion = 1; t.nLockTime = 0;
            std::array<uint8_t, 20> a; a.fill(0x44);
            t.vout.push_back(CTxOut(1000, P2PKH(a)));   // no inputs at all
            b.vtx = Fold2Vtx({MakeTransactionRef(t)});
            break;
        }
        case Fold2Mut::Garbage:
            b.vtx = std::vector<uint8_t>{0x01, 0xff, 0xff};
            break;
        case Fold2Mut::MerkleDiffers: {
            std::vector<CTransactionRef> txs = Fold2Decode(honest);
            CTransaction cb = Fold2CopyTx(*txs[0]);
            cb.vout[0].nValue -= 1;             // still well-formed and coinbase-form
            txs[0] = MakeTransactionRef(cb);
            b.vtx = Fold2Vtx(txs);
            break;
        }
    }
    BOOST_REQUIRE(b.SerializeHeader() == honest.SerializeHeader());
    BOOST_REQUIRE(b.vtx != honest.vtx);
    return b;
}

// Legacy (RandomX) DIL block with a rule-conformant coinbase (miner, Dev
// Fund, Dev Reward), so it passes Phase 2.5 and ConnectBlockChecks.
CBlock Fold2MakeDILTaxedBlock(const uint256& prev, int height, uint32_t nBits, uint32_t nTime) {
    const uint64_t subsidy = CBlockValidator::CalculateBlockSubsidy(static_cast<uint32_t>(height));
    const uint64_t tax = (subsidy * Consensus::MINING_TAX_PERCENT) / 100;
    const uint64_t devFund = (tax * Consensus::DEV_FUND_SHARE) / 100;
    const uint64_t devReward = tax - devFund;
    std::array<uint8_t, 20> miner, fundAddr, rewardAddr;
    miner.fill(0x33);
    std::memcpy(fundAddr.data(), Consensus::DEV_FUND_PUBKEY_HASH, 20);
    std::memcpy(rewardAddr.data(), Consensus::DEV_REWARD_PUBKEY_HASH, 20);
    CTransaction cb;
    cb.nVersion = 1; cb.nLockTime = 0;
    std::vector<uint8_t> ss = {0x04, static_cast<uint8_t>(height), 0x0a, 0x0b, 0x0c};
    cb.vin.push_back(CTxIn(COutPoint(), ss));
    cb.vout.push_back(CTxOut(subsidy - tax, P2PKH(miner)));
    cb.vout.push_back(CTxOut(devFund, P2PKH(fundAddr)));
    cb.vout.push_back(CTxOut(devReward, P2PKH(rewardAddr)));
    CTransactionRef cbRef = MakeTransactionRef(cb);
    CBlock block;
    block.nVersion = 1;
    block.nTime = nTime;
    block.nBits = nBits;
    block.nNonce = 0;
    block.hashPrevBlock = prev;
    block.vtx = Fold2Vtx({cbRef});
    CBlockValidator v;
    block.hashMerkleRoot = v.BuildMerkleRoot(std::vector<CTransactionRef>{cbRef});
    return block;
}

// Real RandomX PoW (test key) to the block's own nBits. The content is fixed,
// so the nonce is too; `hint` is the known answer (found by this search).
void Fold2MineDIL(CBlock& b, uint32_t hint) {
    const auto t0 = std::chrono::steady_clock::now();
    uint64_t tries = 0;
    for (uint32_t nonce = hint; tries < 4000000; ++nonce, ++tries) {
        b.nNonce = nonce;
        b.InvalidateCache();
        if (CheckProofOfWork(b.GetHash(), b.nBits)) {
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            std::cout << "FOLD2_DIL_MINED nonce=" << nonce << " tries=" << (tries + 1)
                      << " ms=" << ms << std::endl;
            return;
        }
    }
    BOOST_FAIL("could not mine the DIL test block");
}
constexpr uint32_t kFold2DILNonceHint = 1562;   // found by the search above (21 s from 0)

// Status of `h` in the in-memory index (0xFFFFFFFF if not indexed).
uint32_t Fold2MemStatus(const uint256& h) {
    CBlockIndex* p = g_chainstate.GetBlockIndex(h);
    return p ? p->nStatus : 0xFFFFFFFFu;
}

// The mutated-body scenario, for the chain whose params are installed.
// `chain` = honest blocks 0..T (connected here), `next` = honest block T+1,
// whose header is known (the best header) and whose block has not arrived.
//  1. (a) empty-vin, (b) decode-garbage, (c) merkle-differs bodies under
//     next's header arrive, each with no hash (the P2P handler) and with
//     next's hash precomputed (the compact / re-feed paths). Each is refused
//     by the body check and changes nothing: next is not indexed in memory
//     or on disk, no block is stored under its hash, it is not in the orphan
//     pool, its header is kept, not rejected and still best,
//     headers_chain_invalid is unset, the tip is unchanged.
//  2. The honest block then arrives and connects; its stored body is its own.
//  3. The mutated bodies arrive again (next now ACTIVE): its status is
//     unchanged in memory AND on disk, its stored body is still its own.
//  4. Restart through the committed reload test's production path: the node
//     loads with next as the tip and next's persisted status clean.
void Fold2MutatedBodyScenario(const std::string& tag, bool belowCheckpoint,
                              const std::vector<CBlock>& chain, const CBlock& next) {
    namespace fs = std::filesystem;
    E2EArrivalPreconditions();              // legacy selector, no fork, no checkpoint
    PrimeGenesisCacheUnderDilV();           // ADAPTED (e18): see PrimeGenesisCacheUnderDilV
    NodeContextGuard ncGuard;
    E2ELogCapture log;
    const bool savedHci = g_node_context.headers_chain_invalid.load();
    g_node_context.headers_chain_invalid.store(false);

    const char* dd = std::getenv("DILITHION_DATADIR");
    fs::path base = (dd && *dd) ? fs::path(dd) : fs::temp_directory_path();
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    fs::path dir = base / ("fold2_mut_" + tag + "_" + std::to_string(stamp));
    E2EDirGuard dirGuard;   // removes `dir` (created here) on every exit, an aborted check included
    dirGuard.dir = dir;
    fs::create_directories(dir / "blocks");
    fs::create_directories(dir / "chainstate");

    const int T = static_cast<int>(chain.size()) - 1;
    const uint256 genesisHash = chain[0].GetHash();
    const uint256 nextHash = next.GetHash();
    BOOST_REQUIRE(next.hashPrevBlock == chain[T].GetHash());
    uint32_t nextDiskAfterConnect = 0xFFFFFFFFu;
    {
        CBlockchainDB db;
        CUTXOSet utxo;
        CTxMemPool mempool;
        BOOST_REQUIRE(db.Open((dir / "blocks").string(), true));
        BOOST_REQUIRE(utxo.Open((dir / "chainstate").string(), true));
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(&db);
        g_chainstate.SetUTXOSet(&utxo);
        g_chainstate.SetMemPool(&mempool);

        // Honest chain 0..T, persisted and connected.
        std::vector<CBlockIndex*> idx;
        CBlockIndex* parent = nullptr;
        for (const CBlock& blk : chain) {
            const uint256 hh = blk.GetHash();
            BOOST_REQUIRE(db.WriteBlock(hh, blk));
            auto p = std::make_unique<CBlockIndex>(blk);
            p->phashBlock = hh; p->MarkBlockReceived();
            p->pprev = parent; p->nHeight = parent ? parent->nHeight + 1 : 0; p->BuildChainWork();
            BOOST_REQUIRE(db.WriteBlockIndex(hh, *p));
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(p)));
            CBlockIndex* pi = g_chainstate.GetBlockIndex(hh);
            bool reorg = false;
            BOOST_REQUIRE_MESSAGE(g_chainstate.ActivateBestChain(pi, blk, reorg),
                                  tag << ": honest block " << pi->nHeight << " must connect");
            idx.push_back(pi);
            parent = pi;
        }
        BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), T);

        PnbCtxGuard pnbCtxGuard;
        NodeContext& ctx = g_node_context;
        ctx.headers_manager = std::make_unique<CHeadersManager>();
        ctx.orphan_manager = std::make_unique<COrphanManager>();
        ctx.blockchain_db = &db;
        CHeadersManager& hm = *ctx.headers_manager;
        hm.BulkLoadHeaders(ActiveHeaders(idx));
        hm.OnBlockActivated(next, nextHash);   // header-first: next is the best header
        BOOST_REQUIRE(hm.GetBestHeaderHash() == nextHash);
        BOOST_REQUIRE(hm.GetRandomXHashAtHeight(T + 1) == nextHash);

        if (belowCheckpoint) {
            // IBD shape: a checkpoint above the tip, so Phase 2 / 2.5 are skipped.
            Dilithion::g_chainParams->checkpoints.push_back(Dilithion::CCheckpoint(T + 10, MakePrev(0x9C)));
        }
        const int cp = Dilithion::g_chainParams->GetHighestCheckpointHeight();
        BOOST_REQUIRE_EQUAL(cp > T, belowCheckpoint);

        const uint256 tipBefore = g_chainstate.GetTip()->GetBlockHash();
        const bool savedVerbose = g_verbose.load();
        g_verbose.store(false);

        // 1. Mutated bodies before the honest block.
        for (Fold2Mut m : kFold2Muts) {
            for (bool withHash : {false, true}) {
                const CBlock mb = Fold2Mutate(next, m);
                const size_t mark = log.Mark();
                const BlockProcessResult r =
                    ProcessNewBlock(ctx, db, /*peer_id=*/7, mb, withHash ? &nextHash : nullptr);
                const std::string l = log.Since(mark);
                std::cout << "FOLD2_MUT " << tag << " body=" << Fold2MutName(m) << " hash="
                          << (withHash ? "precomputed" : "none") << " result=" << BlockProcessResultToString(r)
                          << " body_reject_lines=" << Fold2BodyRefusalLines(l)
                          << " next_mem=" << E2EFlags(Fold2MemStatus(nextHash))
                          << " next_disk=" << E2EFlags(E2EPersistedStatusReload(db, nextHash))
                          << " block_stored=" << db.BlockExists(nextHash)
                          << " orphan=" << ctx.orphan_manager->HaveOrphanBlock(nextHash)
                          << " header_kept=" << hm.HaveHeader(nextHash)
                          << " rejected=" << hm.IsHashRejected(nextHash)
                          << " best_is_next=" << (hm.GetBestHeaderHash() == nextHash)
                          << " hci=" << g_node_context.headers_chain_invalid.load() << std::endl;
                const std::string what = tag + " " + Fold2MutName(m) + (withHash ? " [precomputed]" : " [no hash]");
                BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, what << ": refused");
                BOOST_CHECK_MESSAGE(Fold2BodyRefusalLines(l) == 1u, what << ": refused BY the body check");
                BOOST_CHECK_MESSAGE(Fold2MemStatus(nextHash) == 0xFFFFFFFFu, what << ": next must not be indexed");
                BOOST_CHECK_MESSAGE(E2EPersistedStatusReload(db, nextHash) == 0xFFFFFFFFu, what << ": no index on disk");
                BOOST_CHECK_MESSAGE(!db.BlockExists(nextHash), what << ": nothing stored under next's hash");
                BOOST_CHECK_MESSAGE(!ctx.orphan_manager->HaveOrphanBlock(nextHash), what << ": not in the orphan pool");
                BOOST_CHECK_MESSAGE(hm.HaveHeader(nextHash) && !hm.IsHashRejected(nextHash),
                                    what << ": next's header kept, not rejected");
                BOOST_CHECK_MESSAGE(hm.GetBestHeaderHash() == nextHash && hm.GetBestHeight() == T + 1,
                                    what << ": next's header still best");
                BOOST_CHECK_MESSAGE(!g_node_context.headers_chain_invalid.load(), what << ": no resync flag");
                BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == tipBefore, what << ": tip unchanged");
                g_node_context.headers_chain_invalid.store(false);
            }
        }

        // 2. The honest block arrives and connects.
        const BlockProcessResult rh = ProcessNewBlock(ctx, db, /*peer_id=*/8, next);
        std::cout << "FOLD2_MUT " << tag << " honest result=" << BlockProcessResultToString(rh)
                  << " tip_height=" << g_chainstate.GetHeight() << std::endl;
        BOOST_CHECK_MESSAGE(rh == BlockProcessResult::ACCEPTED, tag << ": the honest block connects");
        BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), T + 1);
        BOOST_REQUIRE(g_chainstate.GetTip()->GetBlockHash() == nextHash);
        {
            CBlock stored;
            BOOST_REQUIRE(db.ReadBlock(nextHash, stored));
            BOOST_CHECK_MESSAGE(stored.vtx == next.vtx, tag << ": the stored body is the honest body");
        }
        const uint32_t memAfterConnect = Fold2MemStatus(nextHash);
        nextDiskAfterConnect = E2EPersistedStatusReload(db, nextHash);
        BOOST_CHECK((memAfterConnect & CBlockIndex::BLOCK_FAILED_MASK) == 0);
        BOOST_CHECK((nextDiskAfterConnect & CBlockIndex::BLOCK_FAILED_MASK) == 0);

        // 3. Mutated bodies again, now against the ACTIVE honest block.
        for (Fold2Mut m : kFold2Muts) {
            const CBlock mb = Fold2Mutate(next, m);
            const size_t mark = log.Mark();
            const BlockProcessResult r = ProcessNewBlock(ctx, db, /*peer_id=*/7, mb);
            const std::string l = log.Since(mark);
            const std::string what = tag + " active " + Fold2MutName(m);
            std::cout << "FOLD2_MUT " << what << " result=" << BlockProcessResultToString(r)
                      << " next_mem=" << E2EFlags(Fold2MemStatus(nextHash))
                      << " next_disk=" << E2EFlags(E2EPersistedStatusReload(db, nextHash))
                      << " hci=" << g_node_context.headers_chain_invalid.load() << std::endl;
            BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, what << ": refused");
            BOOST_CHECK_MESSAGE(Fold2BodyRefusalLines(l) == 1u, what << ": refused BY the body check");
            BOOST_CHECK_MESSAGE(Fold2MemStatus(nextHash) == memAfterConnect, what << ": status unchanged in memory");
            BOOST_CHECK_MESSAGE(E2EPersistedStatusReload(db, nextHash) == nextDiskAfterConnect,
                                what << ": status unchanged on disk");
            BOOST_CHECK_MESSAGE(hm.HaveHeader(nextHash) && !hm.IsHashRejected(nextHash) &&
                                hm.GetBestHeaderHash() == nextHash, what << ": header kept and best");
            BOOST_CHECK_MESSAGE(!g_node_context.headers_chain_invalid.load(), what << ": no resync flag");
            BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == nextHash, what << ": tip unchanged");
            CBlock stored;
            BOOST_REQUIRE(db.ReadBlock(nextHash, stored));
            BOOST_CHECK_MESSAGE(stored.vtx == next.vtx, what << ": the stored body is still the honest body");
            g_node_context.headers_chain_invalid.store(false);
        }
        g_verbose.store(savedVerbose);

        if (belowCheckpoint) Dilithion::g_chainParams->checkpoints.clear();
        ctx.blockchain_db = nullptr;
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.SetUTXOSet(nullptr);
        g_chainstate.SetMemPool(nullptr);
        db.Close();
        utxo.Close();
    }

    // 4. Restart: reopen the same directory and drive the production reload.
    E2EReloadResult rr;
    {
        CBlockchainDB db2;
        CUTXOSet utxo2;
        CTxMemPool mempool2;
        BOOST_REQUIRE(db2.Open((dir / "blocks").string(), true));
        BOOST_REQUIRE(utxo2.Open((dir / "chainstate").string(), true));
        g_chainstate.SetUTXOSet(&utxo2);
        g_chainstate.SetMemPool(&mempool2);
        rr = E2EReloadFromDB(db2, genesisHash, nextHash);
        std::cout << "FOLD2_MUT " << tag << " restart loaded=" << rr.loaded << " tip_height=" << rr.tipHeight
                  << " tip_is_next=" << (rr.tipHash == nextHash)
                  << " next_status_after_reload=" << E2EFlags(rr.probeStatusAfterReload) << std::endl;
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.SetUTXOSet(nullptr);
        g_chainstate.SetMemPool(nullptr);
        db2.Close();
        utxo2.Close();
    }
    std::error_code ec; fs::remove_all(dir, ec);
    BOOST_CHECK(rr.loaded);
    BOOST_CHECK_EQUAL(rr.tipHeight, T + 1);
    BOOST_CHECK(rr.tipHash == nextHash);
    BOOST_CHECK_EQUAL(rr.probeStatusAfterReload, nextDiskAfterConnect);
    BOOST_CHECK((rr.probeStatusAfterReload & CBlockIndex::BLOCK_FAILED_MASK) == 0);
    g_node_context.headers_chain_invalid.store(savedHci);
}

// DilV honest chain 0..T (genuine VDF blocks) and the honest taxed block T+1.
void Fold2DilVChain(int T, std::vector<CBlock>& chain, CBlock& next) {
    std::array<uint8_t, 20> miner; miner.fill(0x11);
    uint256 prev;
    for (int h = 0; h <= T; ++h) {
        chain.push_back(E2EMakeBlock(prev, h, miner, Dilithion::g_chainParams->genesisNBits));
        prev = chain.back().GetHash();
    }
    next = E2EMakeTaxedBlock(prev, T + 1, miner, Dilithion::g_chainParams->genesisNBits);
}

// DIL: a height-0 parent and the honest height-1 block, mined for real.
void Fold2DILChain(std::vector<CBlock>& chain, CBlock& next) {
    const uint32_t bits = MAX_DIFFICULTY_BITS;   // the easiest target the connect gate allows
    chain.push_back(Fold2MakeDILTaxedBlock(uint256(), 0, bits, 1700000000u));
    next = Fold2MakeDILTaxedBlock(chain[0].GetHash(), 1, bits, 1700000060u);
    Fold2MineDIL(next, kFold2DILNonceHint);
}

}  // namespace

// ITEM 2 (DilV, above the checkpoint). Pre-fold: the VDF arrival preflight
// decoded the swapped coinbase, failed, and InvalidateHeader()'d the HONEST
// header (evicting it; its hash rejected).
// Kills: the body-commitment check removed.
BOOST_FIXTURE_TEST_CASE(fold2_mutated_body_dilv_above_checkpoint, DilVParamsViolationFixture) {
    std::vector<CBlock> chain; CBlock next;
    Fold2DilVChain(4, chain, next);
    Fold2MutatedBodyScenario("dilv_above", /*belowCheckpoint=*/false, chain, next);
}

// ITEM 2 (DilV, below the checkpoint: IBD). Pre-fold: Phase 2 is skipped, so
// the swapped body was WRITTEN under the honest hash, indexed, and its
// connect failure persisted BLOCK_FAILED_VALID on the honest index.
// Kills: the body-commitment check removed.
BOOST_FIXTURE_TEST_CASE(fold2_mutated_body_dilv_below_checkpoint, DilVParamsViolationFixture) {
    std::vector<CBlock> chain; CBlock next;
    Fold2DilVChain(4, chain, next);
    Fold2MutatedBodyScenario("dilv_below", /*belowCheckpoint=*/true, chain, next);
}

// ITEM 2 (DIL, above the checkpoint). Pre-fold: CheckProofOfWorkDFMP decoded
// the swapped body and failed; the reject path InvalidateHeader()'d the honest
// header and set headers_chain_invalid (and, once the block was active,
// persisted BLOCK_FAILED_VALID on the ACTIVE honest block).
// Kills: the body-commitment check removed.
BOOST_FIXTURE_TEST_CASE(fold2_mutated_body_dil_above_checkpoint, DILMainnetViolationFixture) {
    // ADAPTED (e18): this tree's ConnectTip validates the coinbase MIK from
    // dfmpActivationHeight (DIL: 0), so the MIK-less honest height-1 block no
    // longer connects. The fixture's own params copy moves DIL's
    // dfmpActivationHeight to 2, so height 1 is a pre-DFMP block, as early DIL
    // blocks were. The mutated-body arrivals are unaffected.
    owned->dfmpActivationHeight = 2;
    std::vector<CBlock> chain; CBlock next;
    Fold2DILChain(chain, next);
    Fold2MutatedBodyScenario("dil_above", /*belowCheckpoint=*/false, chain, next);
}

// ITEM 2 (DIL, below the checkpoint: IBD). Pre-fold: stored + indexed under the
// honest hash, connect failure persisted BLOCK_FAILED_VALID.
// Kills: the body-commitment check removed.
BOOST_FIXTURE_TEST_CASE(fold2_mutated_body_dil_below_checkpoint, DILMainnetViolationFixture) {
    // ADAPTED (e18): this tree's ConnectTip validates the coinbase MIK from
    // dfmpActivationHeight (DIL: 0), so the MIK-less honest height-1 block no
    // longer connects. The fixture's own params copy moves DIL's
    // dfmpActivationHeight to 2, so height 1 is a pre-DFMP block, as early DIL
    // blocks were. The mutated-body arrivals are unaffected.
    owned->dfmpActivationHeight = 2;
    std::vector<CBlock> chain; CBlock next;
    Fold2DILChain(chain, next);
    Fold2MutatedBodyScenario("dil_below", /*belowCheckpoint=*/true, chain, next);
}

// ITEM 2, duplicate-subtree merkle. This tree's BuildMerkleRoot has NO "mutated" flag:
// it pairs an odd level's last node with itself, so [cb, t1, t2] and
// [cb, t1, t2, t2] have the SAME root (asserted as a premise below). The
// duplicate-txid check is what refuses the duplicate tail, before any state.
// Kills: the body-commitment check removed (pre-fold the duplicate body was
// stored and indexed under the honest hash).
BOOST_FIXTURE_TEST_CASE(fold2_cve_2012_2459_duplicate_tail_refused_before_any_state, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    E2ELogCapture log;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner; miner.fill(0x11);
    const int H = 3;
    E2ENode n("fold2_cve", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, miner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    hm.BulkLoadHeaders(ActiveHeaders(n.honest));

    // X = [cb, t1, t2] at H+1 (genuine VDF coinbase); the mutation duplicates t2.
    CBlock base = E2EMakeTaxedBlock(n.honest[H]->GetBlockHash(), H + 1, miner,
                                    Dilithion::g_chainParams->genesisNBits);
    std::vector<CTransactionRef> txs = Fold2Decode(base);
    for (uint8_t k : {uint8_t(0xA1), uint8_t(0xA2)}) {
        CTransaction t;
        t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(COutPoint(MakePrev(k), 0), std::vector<uint8_t>{0x01, k}));
        std::array<uint8_t, 20> a; a.fill(k);
        t.vout.push_back(CTxOut(1000, P2PKH(a)));
        txs.push_back(MakeTransactionRef(t));
    }
    BOOST_REQUIRE_EQUAL(txs.size(), 3u);
    CBlockValidator v;
    CBlock X = base;
    X.vtx = Fold2Vtx(txs);
    X.hashMerkleRoot = v.BuildMerkleRoot(txs);
    X.InvalidateCache();
    std::vector<CTransactionRef> dup = txs;
    dup.push_back(txs[2]);
    BOOST_REQUIRE_MESSAGE(v.BuildMerkleRoot(dup) == X.hashMerkleRoot,
        "premise: this tree's BuildMerkleRoot gives [cb,t1,t2,t2] the root of [cb,t1,t2]");
    CBlock Xm = X;
    Xm.vtx = Fold2Vtx(dup);
    const uint256 xHash = X.GetHash();
    BOOST_REQUIRE(Xm.GetHash() == xHash);
    hm.OnBlockActivated(X, xHash);
    BOOST_REQUIRE(hm.GetBestHeaderHash() == xHash);

    const size_t mark = log.Mark();
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, Xm);
    const std::string l = log.Since(mark);
    std::cout << "FOLD2_CVE result=" << BlockProcessResultToString(r)
              << " body_reject_lines=" << Fold2BodyRefusalLines(l)
              << " duplicate_lines=" << E2ECountLines(l, "Duplicate transaction in block")
              << " x_indexed=" << (g_chainstate.GetBlockIndex(xHash) != nullptr)
              << " x_stored=" << n.db.BlockExists(xHash)
              << " header_kept=" << hm.HaveHeader(xHash) << " rejected=" << hm.IsHashRejected(xHash) << std::endl;
    BOOST_CHECK(r == BlockProcessResult::VALIDATION_ERROR);
    BOOST_CHECK_EQUAL(Fold2BodyRefusalLines(l), 1u);
    BOOST_CHECK_EQUAL(E2ECountLines(l, "Duplicate transaction in block"), 1u);
    BOOST_CHECK(g_chainstate.GetBlockIndex(xHash) == nullptr);
    BOOST_CHECK(!n.db.BlockExists(xHash));
    BOOST_CHECK(hm.HaveHeader(xHash) && !hm.IsHashRejected(xHash));
    BOOST_CHECK(hm.GetBestHeaderHash() == xHash);
    // Control: the committed [cb, t1, t2] body PASSES the body check (it is
    // refused later, on its own merits: t1/t2 spend nothing that exists).
    const size_t mark2 = log.Mark();
    const BlockProcessResult r2 = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, X);
    BOOST_CHECK(r2 != BlockProcessResult::ACCEPTED);
    BOOST_CHECK_EQUAL(Fold2BodyRefusalLines(log.Since(mark2)), 0u);
    ctx.blockchain_db = nullptr;
}

// ITEM 2, cost. One decode + one merkle computation + one txid set per block,
// the same work ConnectBlockChecks does again at connect. MEASURED here.
BOOST_AUTO_TEST_CASE(fold2_body_commitment_cost_measured) {
    CBlockValidator v;
    for (size_t n : {size_t(1), size_t(100), size_t(2000)}) {
        std::vector<CTransactionRef> txs;
        CTransaction cb;
        cb.nVersion = 1; cb.nLockTime = 0;
        cb.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, 0x01, 0x02, 0x03}));
        std::array<uint8_t, 20> a; a.fill(0x55);
        cb.vout.push_back(CTxOut(5000, P2PKH(a)));
        txs.push_back(MakeTransactionRef(cb));
        for (size_t i = 1; i < n; ++i) {
            CTransaction t;
            t.nVersion = 1; t.nLockTime = 0;
            uint256 prev = MakePrev(static_cast<uint8_t>(i & 0xFF));
            prev.data[1] = static_cast<uint8_t>(i >> 8);
            t.vin.push_back(CTxIn(COutPoint(prev, 0), std::vector<uint8_t>(100, 0x01)));
            t.vout.push_back(CTxOut(1000, P2PKH(a)));
            txs.push_back(MakeTransactionRef(t));
        }
        CBlock b;
        b.vtx = Fold2Vtx(txs);
        b.hashMerkleRoot = v.BuildMerkleRoot(txs);
        const int reps = (n >= 2000) ? 20 : 200;
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < reps; ++i) {
            std::vector<CTransactionRef> d;
            std::string err;
            BOOST_REQUIRE(v.DeserializeBlockTransactions(b, d, err));
            BOOST_REQUIRE(v.VerifyMerkleRoot(b, d, err));
            BOOST_REQUIRE(v.CheckNoDuplicateTransactions(d, err));
        }
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0).count();
        std::cout << "FOLD2_COST txs=" << n << " body_bytes=" << b.vtx.size()
                  << " us_per_block=" << (us / reps) << std::endl;
    }
}

// ITEM 1, P5. The DoS-protected redownload stores pow_validated_headers
// straight into the header store. It has no production caller in this tree
// (MEASURED: grep and the linked binaries), but it now stores only through
// AdmitHeader. Driven here through the real HeadersSyncState two-phase:
// PRESYNC (stores nothing: proves the batch took P5's route, not the
// ProcessHeaders fallback), then REDOWNLOAD (the batch returns validated and
// reaches P5's store). The headers P5 stores are HeadersSyncState's
// reconstructions (CompressedHeader::GetFullHeader), which carry no VDF
// fields, so they are keyed here by those reconstructions' hashes.
// ADAPTED (e18): on this tree HeadersSyncState's DilV proof checker
// (VDFHeaderProofChecker) already refuses a header whose nBits is not
// genesisNBits in PRESYNC, one step before P5's store. So a forged batch may
// be refused in PRESYNC instead of at P5. The case accepts either refusal
// point and asserts the property both give: the forged header is never stored
// and never becomes best. The honest batch must still take P5's route (PRESYNC
// accepts it and stores nothing, REDOWNLOAD stores it), which proves the route
// is live. Which point refused each forged batch is printed.
// Kills: the check removed from the choke; P5 writing mapHeaders directly.
BOOST_AUTO_TEST_CASE(fold2_choke_p5_dos_protected_redownload) {
    dilithion_test::ChainParamsRestorer paramsRestorer;
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    dilv.checkpoints.clear();
    Dilithion::g_chainParams = &dilv;
    const uint32_t g = dilv.genesisNBits;
    for (uint32_t bits2 : {g, 0x1e000000u, 0x03000001u}) {
        CHeadersManager hm;                     // DilV: VDFHeaderProofChecker
        const uint256 start = hm.GetBestHeaderHash();
        BOOST_REQUIRE(!start.IsNull());
        const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 600;
        std::vector<CBlockHeader> batch;
        batch.push_back(FoldHdr(start, g, t));
        batch.push_back(FoldHdr(batch[0].GetHash(), bits2, t + 1));
        // What P5's store receives: the production reconstruction.
        const CBlockHeader r1 = CompressedHeader(batch[0]).GetFullHeader(start);
        const CBlockHeader r2 = CompressedHeader(batch[1]).GetFullHeader(r1.GetHash());
        const uint256 h1 = r1.GetHash(), h2 = r2.GetHash();
        BOOST_REQUIRE_EQUAL(r2.nBits, bits2);
        BOOST_REQUIRE(hm.InitializeDoSProtectedSync(/*peer=*/9, uint256()));
        BOOST_REQUIRE(hm.ShouldUseDoSProtection(9));
        const bool presyncOk = hm.ProcessHeadersWithDoSProtection(9, batch);   // PRESYNC
        BOOST_REQUIRE_MESSAGE(!hm.HaveHeader(h1) && !hm.HaveHeader(h2) &&
                              !hm.HaveHeader(batch[0].GetHash()) && !hm.HaveHeader(batch[1].GetHash()),
            "premise: PRESYNC stores nothing (the batch is on P5's route)");
        bool ok = false;
        if (presyncOk) {
            ok = hm.ProcessHeadersWithDoSProtection(9, batch);                  // REDOWNLOAD -> P5 store
        }
        std::cout << "FOLD2_P5 h2_nBits=" << E2EHex32(bits2) << " presync_ok=" << presyncOk
                  << " refused_at=" << (!presyncOk ? "PRESYNC" : (ok ? "none" : "P5"))
                  << " ok=" << ok
                  << " h1_stored=" << hm.HaveHeader(h1) << " h2_stored=" << hm.HaveHeader(h2)
                  << " best_is_h2=" << (hm.GetBestHeaderHash() == h2)
                  << " peer_h1_stored=" << hm.HaveHeader(batch[0].GetHash()) << std::endl;
        if (bits2 == g) {
            BOOST_CHECK_MESSAGE(presyncOk, "the honest batch takes P5's route (PRESYNC accepts it)");
            BOOST_CHECK(ok && hm.HaveHeader(h1) && hm.HaveHeader(h2) && hm.GetBestHeaderHash() == h2);
        } else {
            BOOST_CHECK_MESSAGE(!ok && !hm.HaveHeader(h2) && !hm.HaveHeader(batch[1].GetHash()) &&
                                hm.GetBestHeaderHash() != h2,
                "forged h2 " << E2EHex32(bits2) << " must be refused before it is stored");
            if (presyncOk) {
                BOOST_CHECK_MESSAGE(hm.HaveHeader(h1), "at P5, the honest prefix h1 is kept");
            }
        }
    }
    Dilithion::g_chainParams = saved;
}

// ITEM 1, P6. OnBlockActivated stores through AdmitHeader: a forged header is
// not stored and does not become best; an honest one is. DIL: untouched.
// Kills: the check removed from the choke.
BOOST_AUTO_TEST_CASE(fold2_choke_p6_on_block_activated) {
    dilithion_test::ChainParamsRestorer paramsRestorer;
    PrimeGenesisCacheUnderDilV();
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 600;
    {
        Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
        Dilithion::g_chainParams = &dilv;
        CHeadersManager hm;
        const uint256 start = hm.GetBestHeaderHash();
        const CBlockHeader forged = FoldHdr(start, 0x1e000000u, t);
        const CBlockHeader honest = FoldHdr(start, dilv.genesisNBits, t + 1);
        hm.OnBlockActivated(forged, forged.GetHash());
        std::cout << "FOLD2_P6 DilV forged_stored=" << hm.HaveHeader(forged.GetHash())
                  << " best_height=" << hm.GetBestHeight() << std::endl;
        BOOST_CHECK(!hm.HaveHeader(forged.GetHash()));
        BOOST_CHECK(hm.GetBestHeaderHash() == start);
        hm.OnBlockActivated(honest, honest.GetHash());
        BOOST_CHECK(hm.HaveHeader(honest.GetHash()));
        BOOST_CHECK(hm.GetBestHeaderHash() == honest.GetHash());
    }
    {
        Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
        Dilithion::g_chainParams = &dil;
        CHeadersManager hm;
        const CBlockHeader other = FoldHdr(hm.GetBestHeaderHash(), 0x1e000000u, t);
        hm.OnBlockActivated(other, other.GetHash());
        BOOST_CHECK(hm.HaveHeader(other.GetHash()));   // DIL header acceptance unchanged
    }
    Dilithion::g_chainParams = saved;
}

// ITEM 1, P7. BulkLoadHeaders replays the persisted active chain through
// AdmitHeader and STOPS at the first header that fails the rule (on DilV only
// a block activated before the rule existed): the header chain ends at the
// last admitted header, loudly. Honest chains load whole; DIL is untouched.
// Kills: the check removed from the choke.
BOOST_AUTO_TEST_CASE(fold2_choke_p7_bulk_load_stops_at_forged) {
    dilithion_test::ChainParamsRestorer paramsRestorer;
    PrimeGenesisCacheUnderDilV();
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    E2ELogCapture log;
    const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 6000;
    auto build = [&](uint32_t honestBits, int forgedAt, std::vector<std::unique_ptr<CBlockIndex>>& own) {
        std::vector<CBlockIndex*> chain;
        uint256 prev;
        for (int h = 0; h <= 4; ++h) {
            const CBlockHeader hdr = FoldHdr(prev, h == forgedAt ? 0x1e000000u : honestBits,
                                             t + static_cast<uint32_t>(h));
            own.push_back(std::make_unique<CBlockIndex>(hdr));
            own.back()->phashBlock = hdr.GetHash();
            own.back()->nHeight = h;
            chain.push_back(own.back().get());
            prev = hdr.GetHash();
        }
        return chain;
    };
    {
        Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
        Dilithion::g_chainParams = &dilv;
        for (int forgedAt : {-1, 2}) {
            std::vector<std::unique_ptr<CBlockIndex>> own;
            std::vector<CBlockIndex*> chain = build(dilv.genesisNBits, forgedAt, own);
            CHeadersManager hm;
            const size_t mark = log.Mark();
            hm.BulkLoadHeaders(ActiveHeaders(chain));
            const size_t critical = E2ECountLines(log.Since(mark), "CRITICAL: the persisted active chain holds a header");
            int stored = 0;
            for (auto* p : chain) stored += hm.HaveHeader(p->GetBlockHash()) ? 1 : 0;
            std::cout << "FOLD2_P7 DilV forged_at=" << forgedAt << " stored=" << stored
                      << " best_height=" << hm.GetBestHeight() << " critical_lines=" << critical << std::endl;
            if (forgedAt < 0) {
                BOOST_CHECK_EQUAL(stored, 5);
                BOOST_CHECK(hm.GetBestHeaderHash() == chain[4]->GetBlockHash());
                BOOST_CHECK_EQUAL(critical, 0u);
            } else {
                BOOST_CHECK_EQUAL(stored, 2);                     // heights 0, 1
                BOOST_CHECK(!hm.HaveHeader(chain[2]->GetBlockHash()));
                BOOST_CHECK(hm.GetBestHeaderHash() == chain[1]->GetBlockHash());
                BOOST_CHECK_EQUAL(hm.GetBestHeight(), 1);
                BOOST_CHECK_EQUAL(critical, 1u);
            }
        }
    }
    {
        Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
        Dilithion::g_chainParams = &dil;
        std::vector<std::unique_ptr<CBlockIndex>> own;
        std::vector<CBlockIndex*> chain = build(dil.genesisNBits, 2, own);
        CHeadersManager hm;
        hm.BulkLoadHeaders(ActiveHeaders(chain));
        BOOST_CHECK(hm.GetBestHeaderHash() == chain[4]->GetBlockHash());   // DIL unchanged
    }
    Dilithion::g_chainParams = saved;
}

// ITEM 4. A precomputed hash that does not name the block's header is
// ignored: a legacy sibling of the ACTIVE honest[k], passed with honest[k]'s
// hash, gets its verdict on its OWN hash; honest[k] is untouched in memory and
// on disk. Control: a correct precomputed hash is adopted and the block connects.
// Kills: the precomputed hash adopted unchecked.
BOOST_FIXTURE_TEST_CASE(fold2_wrong_precomputed_hash_not_attributed, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    E2ELogCapture log;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner; miner.fill(0x11);
    const int H = 6, k = 4;
    const bool savedHci = g_node_context.headers_chain_invalid.load();
    g_node_context.headers_chain_invalid.store(false);
    const bool savedVerbose = g_verbose.load();
    g_verbose.store(true);

    E2ENode n("fold2_pre", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, miner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    hm.BulkLoadHeaders(ActiveHeaders(n.honest));
    const uint256 victim = n.honest[k]->GetBlockHash();
    const uint32_t victimMem = n.honest[k]->nStatus;
    const uint32_t victimDisk = E2EPersistedStatus(n, victim);

    CBlock f = E2EMakeDILBlock(n.honest[k - 1]->GetBlockHash(), Dilithion::g_chainParams->genesisNBits, 0);
    BOOST_REQUIRE(f.GetHash() != victim);
    const size_t mark = log.Mark();
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, f, &victim);
    const std::string l = log.Since(mark);
    std::cout << "FOLD2_PRE wrong result=" << BlockProcessResultToString(r)
              << " not_adopted_lines=" << E2ECountLines(l, "does not name this block's header")
              << " victim_mem=" << E2EFlags(n.honest[k]->nStatus)
              << " victim_disk=" << E2EFlags(E2EPersistedStatus(n, victim))
              << " victim_header_kept=" << hm.HaveHeader(victim)
              << " hdr_best_height=" << hm.GetBestHeight() << std::endl;
    BOOST_CHECK(r == BlockProcessResult::INVALID_POW);
    BOOST_CHECK_EQUAL(E2ECountLines(l, "does not name this block's header"), 1u);
    BOOST_CHECK_EQUAL(E2ECountLines(l, "Using precomputed hash"), 0u);
    BOOST_CHECK_EQUAL(n.honest[k]->nStatus, victimMem);
    BOOST_CHECK_EQUAL(E2EPersistedStatus(n, victim), victimDisk);
    BOOST_CHECK(hm.HaveHeader(victim) && !hm.IsHashRejected(victim));
    BOOST_CHECK_EQUAL(hm.GetBestHeight(), H);
    BOOST_CHECK(!g_node_context.headers_chain_invalid.load());

    // Control: the honest next block with its own (correct) hash precomputed.
    CBlock next = E2EMakeTaxedBlock(n.honest[H]->GetBlockHash(), H + 1, miner,
                                    Dilithion::g_chainParams->genesisNBits);
    const uint256 nextHash = next.GetHash();
    hm.OnBlockActivated(next, nextHash);
    const size_t mark2 = log.Mark();
    const BlockProcessResult rn = ProcessNewBlock(ctx, n.db, /*peer_id=*/8, next, &nextHash);
    const std::string l2 = log.Since(mark2);
    BOOST_CHECK_EQUAL(E2ECountLines(l2, "Using precomputed hash"), 1u);
    BOOST_CHECK_EQUAL(E2ECountLines(l2, "does not name this block's header"), 0u);
    BOOST_CHECK(rn == BlockProcessResult::ACCEPTED);
    BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), H + 1);

    g_verbose.store(savedVerbose);
    ctx.blockchain_db = nullptr;
    g_node_context.headers_chain_invalid.store(savedHci);
}


// ============================================================================
// v4.5.3 HOTFIX fold 3 (external round 3, 2026-09-25)
// ============================================================================
//  R3-1  the body gate never penalises the sender; the compact routes cannot
//        bring an honest sender's non-committing body to it.
//  R3-3  ProcessHeaders' unknown-parent branch runs only after the header rule.
//  R3-6  the BulkLoadHeaders summary reports the count admitted.
//  R3-7  the header store is written only by AdmitHeader (a CI source guard).
// ============================================================================
namespace {

CTransaction Fold3Spend(uint8_t k) {
    CTransaction t;
    t.nVersion = 1; t.nLockTime = 0;
    t.vin.push_back(CTxIn(COutPoint(MakePrev(k), 0), std::vector<uint8_t>{0x01, k}));
    std::array<uint8_t, 20> a; a.fill(k);
    t.vout.push_back(CTxOut(1000, P2PKH(a)));
    return t;
}

// The body gate's predicate (block_processing.cpp BlockBodyCommitsToHeader).
bool Fold3BodyGatePasses(const CBlock& b) {
    CBlockValidator v;
    std::vector<CTransactionRef> d;
    std::string err;
    return v.DeserializeBlockTransactions(b, d, err) && v.VerifyMerkleRoot(b, d, err) &&
           v.CheckNoDuplicateTransactions(d, err);
}

// ---- R3-7 source guard -----------------------------------------------------

std::string Fold3ReadFile(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Comments and the CONTENTS of string / char literals blanked to spaces
// (newlines kept), so a pattern inside either never counts.
std::string Fold3StripCommentsAndStrings(const std::string& s) {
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
            case LINE:
                if (c == '\n') st = CODE; else o[i] = ' ';
                break;
            case BLOCK:
                if (c == '*' && n == '/') { o[i] = o[i + 1] = ' '; ++i; st = CODE; }
                else if (c != '\n') o[i] = ' ';
                break;
            case STR:
            case CHR: {
                const char q = (st == STR) ? '"' : '\'';
                if (c == '\\') { o[i] = ' '; if (i + 1 < s.size() && n != '\n') o[i + 1] = ' '; ++i; }
                else if (c == q) st = CODE;
                else if (c != '\n') o[i] = ' ';
                break;
            }
        }
    }
    return o;
}

// [open brace, close brace] of the body of the definition that starts with `sig`.
std::pair<size_t, size_t> Fold3BodyOf(const std::string& code, const std::string& sig) {
    const size_t at = code.find(sig);
    if (at == std::string::npos) return {std::string::npos, std::string::npos};
    const size_t open = code.find('{', at);
    int depth = 0;
    for (size_t i = open; i != std::string::npos && i < code.size(); ++i) {
        if (code[i] == '{') ++depth;
        else if (code[i] == '}' && --depth == 0) return {open, i};
    }
    return {std::string::npos, std::string::npos};
}

std::string Fold3Collapse(const std::string& s) {
    std::string o;
    bool space = false;
    for (char c : s) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { space = !o.empty(); continue; }
        if (space) { o += ' '; space = false; }
        o += c;
    }
    return o;
}

// ---- Header-store guard, extended (contract A-11, register row 375) -----------
//
// ADAPTED (e18) and EXTENDED. v4.5.3 scanned for four patterns (subscript, the
// insert family, whole-map assign, free swap) in .cpp/.h/.hpp. This version:
//   * adds the row-375 patterns, each with the lookahead that keeps it off the
//     healthy reads: `&mapHeaders` not followed by `[`; `= mapHeaders` not
//     followed by `.` or `[`; mapHeaders as an argument in any position; brace
//     or paren initialisation from mapHeaders; `return mapHeaders`;
//     `.operator[]`;
//   * scans .cpp .h .hpp .inc .ipp .cc;
//   * pins the default-inserting reads by CONTENT, not by line number: the
//     function each read lies in, its statement, its exact count, and the
//     statement that makes its key present (an `if (!AdmitHeader(key, ...))`
//     whose body returns false or breaks, with nothing erasing between it and
//     the read; or, for the duplicate path, the enclosing
//     `if (mapHeaders.find(key) != mapHeaders.end())` block).
// It is a bounded tripwire, not a write barrier: a macro alias, a
// reference-returning accessor spelled without `return mapHeaders`, or an
// unscanned file type can still write the store. The AdmitHeader-then-read
// precondition is checked in source only; a deleted `return false` inside that
// `if` is visible here, but the runtime effect of a fall-through is not (the
// door arms observe that).

struct Fold3Pattern {
    const char* name;
    std::regex re;
};

// Anything that can put a key into `mapHeaders`, or hand the map to code that
// could. The subscript is classified separately (see Fold3ScanHeaderStoreWrites).
const std::vector<Fold3Pattern>& Fold3WritePatterns() {
    static const std::vector<Fold3Pattern> kPatterns = {
        {"member-insert",
         std::regex(R"(\bmapHeaders\s*\.\s*(emplace|emplace_hint|try_emplace|insert|insert_or_assign|merge|swap)\s*\()")},
        {"whole-map-assign", std::regex(R"(\bmapHeaders\s*=(?!=))")},
        {"free-swap", std::regex(R"(\bswap\s*\(\s*mapHeaders\b)")},
        {"address-of", std::regex(R"((^|[^&])&\s*mapHeaders\b(?!\s*\[))")},
        {"copy-or-alias", std::regex(R"((^|[^=!<>])=\s*mapHeaders\b(?!\s*[.\[]))")},
        {"argument", std::regex(R"([(,]\s*mapHeaders\b(?!\s*(?:[.\[]|[=!]=)))")},
        {"brace-init", std::regex(R"(\{\s*mapHeaders\b(?!\s*[.\[]))")},
        {"return", std::regex(R"(\breturn\s+mapHeaders\b(?!\s*[.\[]))")},
        {"operator-subscript", std::regex(R"(\bmapHeaders\s*\.\s*operator\s*\[)")},
        // The store named through a pointer (`this->mapHeaders`, or a
        // const_cast of `this`) without an immediate member call or subscript:
        // binds an alias the other patterns cannot see (found by mutant M15c).
        {"pointer-member-alias", std::regex(R"(->\s*mapHeaders\b(?!\s*[.\[]))")},
    };
    return kPatterns;
}

struct Fold3AllowedRead {
    const char* function;   // the definition's signature prefix
    const char* stmt;       // the read statement, whitespace-collapsed
    int count;              // exact number of such reads in that function
    bool afterAdmit;        // true: follows its AdmitHeader; false: inside a find-block
    const char* key;        // the subscript key
};

// The census of subscript READS of a key the code has just admitted or just
// found. std::map::operator[] inserts on a miss, so any other subscript is a
// potential write: it fails the guard until it is reviewed and added here.
const std::vector<Fold3AllowedRead>& Fold3AllowedReads() {
    static const std::vector<Fold3AllowedRead> kReads = {
        {"bool CHeadersManager::ProcessHeaders(", "pprev = &mapHeaders[storageHash];", 2, true, "storageHash"},
        {"void CHeadersManager::BulkLoadHeaders(", "pprev = &mapHeaders[hash];", 1, true, "hash"},
        {"bool CHeadersManager::QueueHeadersForValidation(", "pprev = &mapHeaders[storageHash];", 2, true,
         "storageHash"},
        {"bool CHeadersManager::QueueHeadersForValidation(", "auto& stored = mapHeaders[storageHash];", 1, false,
         "storageHash"},
    };
    return kReads;
}

std::string Fold3ReadId(const Fold3AllowedRead& a) { return std::string(a.function) + " | " + a.stmt; }

std::map<std::string, int> Fold3ExpectedReads() {
    std::map<std::string, int> m;
    for (const auto& a : Fold3AllowedReads()) m[Fold3ReadId(a)] += a.count;
    return m;
}

struct Fold3StoreScan {
    std::vector<std::string> violations;   // pattern hits and unclassified subscripts
    std::vector<std::string> unproven;     // allowed reads whose key-present precondition is missing
    int admitStores = 0;
    int genesisSeeds = 0;
    std::map<std::string, int> reads;      // Fold3ReadId -> count
    bool anchorSeen = false;
    size_t filesScanned = 0;
};

// Position of the bracket matching the one at `open`, or npos.
size_t Fold3MatchingClose(const std::string& code, size_t open, char o, char c) {
    if (open == std::string::npos || open >= code.size() || code[open] != o) return std::string::npos;
    int depth = 0;
    for (size_t i = open; i < code.size(); ++i) {
        if (code[i] == o) ++depth;
        else if (code[i] == c && --depth == 0) return i;
    }
    return std::string::npos;
}

// [begin, end) of the statement governed by an `if` whose condition closes at
// `condClose`: a braced block, or a single statement up to its `;`.
std::pair<size_t, size_t> Fold3IfBody(const std::string& code, size_t condClose) {
    size_t i = condClose + 1;
    while (i < code.size() && std::isspace(static_cast<unsigned char>(code[i]))) ++i;
    if (i >= code.size()) return {std::string::npos, std::string::npos};
    if (code[i] == '{') {
        const size_t close = Fold3MatchingClose(code, i, '{', '}');
        return {i, close == std::string::npos ? std::string::npos : close + 1};
    }
    const size_t semi = code.find(';', i);
    return {i, semi == std::string::npos ? std::string::npos : semi + 1};
}

// The last match of `re` that starts in [from, to), or npos.
size_t Fold3LastMatch(const std::string& code, size_t from, size_t to, const std::regex& re) {
    size_t last = std::string::npos;
    if (from == std::string::npos || from >= to) return last;
    const auto b = code.begin() + static_cast<std::ptrdiff_t>(from);
    const auto e = code.begin() + static_cast<std::ptrdiff_t>(to);
    for (auto it = std::sregex_iterator(b, e, re); it != std::sregex_iterator(); ++it) {
        last = from + static_cast<size_t>(it->position());
    }
    return last;
}

// The read at `p` follows `if (!AdmitHeader(key, ...))` in [segStart, p), whose
// body returns false or breaks, and nothing erases from the map in between.
bool Fold3ReadFollowsAdmit(const std::string& code, size_t segStart, size_t p, const std::string& key) {
    const std::regex admitRe("if\\s*\\(\\s*!\\s*AdmitHeader\\s*\\(\\s*" + key + "\\s*,");
    const size_t at = Fold3LastMatch(code, segStart, p, admitRe);
    if (at == std::string::npos) return false;
    const size_t condOpen = code.find('(', at);
    const size_t condClose = Fold3MatchingClose(code, condOpen, '(', ')');
    if (condClose == std::string::npos || condClose >= p) return false;
    const auto body = Fold3IfBody(code, condClose);
    if (body.first == std::string::npos || body.second == std::string::npos || body.second > p) return false;
    static const std::regex kExits(R"(\b(return\s+false|break)\s*;)");
    if (!std::regex_search(code.substr(body.first, body.second - body.first), kExits)) return false;
    static const std::regex kErase(R"(\bmapHeaders\s*\.\s*(erase|clear|extract)\s*\()");
    return !std::regex_search(code.substr(body.second, p - body.second), kErase);
}

// The read at `p` lies inside the braced body of the last
// `if (mapHeaders.find(key) != mapHeaders.end())` in [fnOpen, p).
bool Fold3ReadInsideFound(const std::string& code, size_t fnOpen, size_t p, const std::string& key) {
    const std::regex foundRe("if\\s*\\(\\s*mapHeaders\\s*\\.\\s*find\\s*\\(\\s*" + key +
                             "\\s*\\)\\s*!=\\s*mapHeaders\\s*\\.\\s*end\\s*\\(\\s*\\)\\s*\\)");
    const size_t at = Fold3LastMatch(code, fnOpen, p, foundRe);
    if (at == std::string::npos) return false;
    const size_t condOpen = code.find('(', at);
    const size_t condClose = Fold3MatchingClose(code, condOpen, '(', ')');
    if (condClose == std::string::npos || condClose >= p) return false;
    const auto body = Fold3IfBody(code, condClose);
    return body.first != std::string::npos && body.second != std::string::npos && code[body.first] == '{' &&
           body.first < p && p < body.second;
}

// files: path relative to src/ -> contents. Production sources only.
Fold3StoreScan Fold3ScanHeaderStoreWrites(const std::map<std::string, std::string>& files) {
    static const std::regex kSubscript(R"(\bmapHeaders\s*\[)");
    // A raw string literal opener (not merely a string that ends in R).
    static const std::regex kRawString(R"re((^|[^A-Za-z0-9_])(u8|u|U|L)?R"[^ ()\\\t\n]{0,16}\()re");
    // The one store inside AdmitHeader, whatever its parameter names.
    static const std::regex kAdmitStore(R"(^mapHeaders\[[A-Za-z_][A-Za-z0-9_]*\] = [A-Za-z_][A-Za-z0-9_]*;$)");
    Fold3StoreScan r;
    for (const auto& [rel, raw] : files) {
        ++r.filesScanned;
        if (rel == "net/headers_manager.cpp") r.anchorSeen = true;
        if (raw.find("mapHeaders") == std::string::npos) continue;
        if (std::regex_search(raw, kRawString)) {
            r.violations.push_back(rel + ": holds a raw string literal; extend Fold3StripCommentsAndStrings first");
            continue;
        }
        const std::string code = Fold3StripCommentsAndStrings(raw);
        const auto admit = Fold3BodyOf(code, "bool CHeadersManager::AdmitHeader(");
        const auto ctor = Fold3BodyOf(code, "CHeadersManager::CHeadersManager()");
        auto inside = [](size_t p, const std::pair<size_t, size_t>& b) {
            return b.first != std::string::npos && b.second != std::string::npos && p > b.first && p < b.second;
        };
        for (const Fold3Pattern& pat : Fold3WritePatterns()) {
            for (auto it = std::sregex_iterator(code.begin(), code.end(), pat.re); it != std::sregex_iterator();
                 ++it) {
                r.violations.push_back(rel + ": [" + pat.name + "] " + Fold3Collapse(it->str()));
            }
        }
        std::map<std::string, size_t> prevReadAt;   // function -> position of its previous allowed read
        for (auto it = std::sregex_iterator(code.begin(), code.end(), kSubscript); it != std::sregex_iterator(); ++it) {
            const size_t p = static_cast<size_t>(it->position());
            size_t b = code.find_last_of(";{}", p);
            b = (b == std::string::npos) ? 0 : b + 1;
            const size_t e = code.find(';', p);
            const std::string stmt =
                Fold3Collapse(code.substr(b, e == std::string::npos ? std::string::npos : e - b + 1));
            if (inside(p, admit) && std::regex_match(stmt, kAdmitStore)) { ++r.admitStores; continue; }
            if (inside(p, ctor) && stmt == "mapHeaders[genesisHash] = genesisData;") { ++r.genesisSeeds; continue; }
            bool classified = false;
            for (const Fold3AllowedRead& a : Fold3AllowedReads()) {
                if (stmt != a.stmt) continue;
                const auto fn = Fold3BodyOf(code, a.function);
                if (!inside(p, fn)) continue;
                classified = true;
                const std::string id = Fold3ReadId(a);
                ++r.reads[id];
                const size_t segStart = prevReadAt.count(a.function) ? prevReadAt[a.function] : fn.first;
                const bool present = a.afterAdmit ? Fold3ReadFollowsAdmit(code, segStart, p, a.key)
                                                  : Fold3ReadInsideFound(code, fn.first, p, a.key);
                if (!present) {
                    r.unproven.push_back(rel + ": " + id + " (no key-present precondition before it)");
                }
                prevReadAt[a.function] = p;
                break;
            }
            if (!classified) r.violations.push_back(rel + ": [subscript] " + stmt);
        }
    }
    return r;
}

bool Fold3ScanClean(const Fold3StoreScan& s) {
    return s.anchorSeen && s.violations.empty() && s.unproven.empty() && s.admitStores == 1 &&
           s.genesisSeeds == 1 && s.reads == Fold3ExpectedReads();
}

bool Fold3HasViolation(const Fold3StoreScan& s, const std::string& needle) {
    for (const auto& v : s.violations) {
        if (v.find(needle) != std::string::npos) return true;
    }
    return false;
}

std::string Fold3ScanSummary(const Fold3StoreScan& s) {
    std::ostringstream o;
    o << "files=" << s.filesScanned << " anchor=" << s.anchorSeen << " admit_stores=" << s.admitStores
      << " genesis_seeds=" << s.genesisSeeds << " reads={";
    for (const auto& [k, v] : s.reads) o << "\"" << k << "\":" << v << " ";
    o << "} violations=" << s.violations.size() << " unproven=" << s.unproven.size();
    for (const auto& v : s.violations) o << "\n    VIOLATION " << v;
    for (const auto& u : s.unproven) o << "\n    UNPROVEN " << u;
    return o.str();
}

bool Fold3ScannedExtension(const std::string& ext) {
    return ext == ".cpp" || ext == ".h" || ext == ".hpp" || ext == ".inc" || ext == ".ipp" || ext == ".cc";
}

// Every production source under <root>/src (not src/test/) with a scanned
// extension, keyed by its path relative to src/.
std::map<std::string, std::string> Fold3CollectSources(const std::filesystem::path& root) {
    namespace fs = std::filesystem;
    std::map<std::string, std::string> files;
    for (const auto& e : fs::recursive_directory_iterator(root / "src")) {
        if (!e.is_regular_file()) continue;
        if (!Fold3ScannedExtension(e.path().extension().string())) continue;
        const std::string rel = fs::relative(e.path(), root / "src").generic_string();
        if (rel.rfind("test/", 0) == 0) continue;
        files[rel] = Fold3ReadFile(e.path());
    }
    return files;
}

// A minimal, CLEAN header-store source: the constructor's genesis seed, the one
// store inside AdmitHeader, and the six allowed reads in their functions, each
// after its key-present precondition. The scanner is validated on it (it must
// pass as-is and fail under each injected write), independently of the real
// tree's own state.
const char* const kFold3Fixture = R"FX(
CHeadersManager::CHeadersManager()
{
    mapHeaders[genesisHash] = genesisData;
}
bool CHeadersManager::AdmitHeader(const uint256& hash, const HeaderWithChainWork& headerData, const char* door)
{
    if (!FixedNBitsOk(headerData.header)) {
        return false;
    }
    mapHeaders[hash] = headerData;
    return true;
}
bool CHeadersManager::ProcessHeaders(NodeId peer, const std::vector<CBlockHeader>& headers)
{
    for (size_t i = 0; i < headers.size(); i++) {
        if (belowCheckpoint) {
            auto existingIt = mapHeaders.find(storageHash);
            if (existingIt != mapHeaders.end()) {
                continue;
            }
            if (!AdmitHeader(storageHash, headerData, "sync below")) {
                return false;
            }
            AddToHeightIndex(storageHash, height);
            pprev = &mapHeaders[storageHash];
            continue;
        }
        if (mapHeaders.find(storageHash) != mapHeaders.end()) {
            continue;
        }
        if (!AdmitHeader(storageHash, headerData, "sync slow")) return false;
        UpdateBestHeader(storageHash);
        pprev = &mapHeaders[storageHash];
    }
    return true;
}
void CHeadersManager::BulkLoadHeaders(const std::vector<ActiveChainHeader>& chain)
{
    for (const ActiveChainHeader& entry : chain) {
        if (!AdmitHeader(hash, headerData, "bulk")) {
            break;
        }
        pprev = &mapHeaders[hash];
    }
}
bool CHeadersManager::QueueHeadersForValidation(NodeId peer, const std::vector<CBlockHeader>& headers)
{
    for (size_t i = 0; i < batchSize; ++i) {
        if (belowCheckpoint) {
            if (!AdmitHeader(storageHash, headerData, "queue below")) {
                return false;
            }
            pprev = &mapHeaders[storageHash];
            continue;
        }
        if (mapHeaders.find(storageHash) != mapHeaders.end()) {
            auto& stored = mapHeaders[storageHash];
            pprev = &stored;
            continue;
        }
        if (!AdmitHeader(storageHash, headerData, "queue above")) {
            return false;
        }
        pprev = &mapHeaders[storageHash];
    }
    return true;
}
size_t CHeadersManager::HeaderCount() const
{
    return mapHeaders.size();
}
)FX";

// One injected write per pattern, and one harmless lookalike per pattern.
struct Fold3PatternControl {
    const char* pattern;     // the Fold3WritePatterns name the write must trip
    const char* write;       // must FAIL the scan, tripping `pattern`
    const char* lookalike;   // must PASS the scan
};

const std::vector<Fold3PatternControl>& Fold3PatternControls() {
    static const std::vector<Fold3PatternControl> kControls = {
        {"member-insert", "void F3a() { mapHeaders.emplace(a, b); }\n",
         "void F4a() { (void)mapHeaders.count(a); (void)mapHeaders.find(a); }\n"},
        {"whole-map-assign", "void F3b() { mapHeaders = Other(); }\n",
         "void F4b() { bool same = (mapHeaders == other); (void)same; }\n"},
        {"free-swap", "void F3c() { swap(mapHeaders, other); }\n",
         "void F4c() { swap(a, b); std::swap(x, y); }\n"},
        {"address-of", "void F3d() { auto* m = &mapHeaders; (void)m; }\n",
         "void F4d() { bool b = x && mapHeaders.empty(); auto* p = &mapHeadersCache; (void)b; (void)p; }\n"},
        {"copy-or-alias", "void F3e() { auto& m = mapHeaders; (void)m; }\n",
         "void F4e() { auto it = mapHeaders.find(k); size_t n = mapHeaders.size(); bool e = n == mapHeaders.size(); }\n"},
        {"argument", "void F3f() { Consume(a, mapHeaders, b); Consume(mapHeaders); }\n",
         "void F4f() { Consume(mapHeaders.size()); Consume(a, mapHeaders.at(k)); }\n"},
        {"brace-init", "void F3g() { Map copy{mapHeaders}; }\n",
         "void F4g() { if (x) { mapHeaders.size(); } }\n"},
        {"return", "const Map& F3h() { return mapHeaders; }\n",
         "size_t F4h() { return mapHeaders.size(); }\n"},
        {"operator-subscript", "void F3i() { mapHeaders.operator[](k); }\n",
         "void F4i() { (void)mapHeaders.at(k); }\n"},
        {"pointer-member-alias",
         "void F3j() const { auto& m = const_cast<X*>(this)->mapHeaders; (void)m; }\n",
         "void F4j() { (void)this->mapHeaders.size(); (void)p->mapHeadersCache; }\n"},
    };
    return kControls;
}

// The repo root: cwd or an ancestor, else the test binary's directory or an
// ancestor (CI runs test_dilithion from the repo root).
std::filesystem::path Fold3FindSourceRoot() {
    namespace fs = std::filesystem;
    const fs::path anchor("src/net/headers_manager.cpp");
    std::vector<fs::path> roots;
    std::error_code ec;
    fs::path cwd = fs::current_path(ec);
    for (int up = 0; up < 9 && !cwd.empty(); ++up) {
        roots.push_back(cwd);
        if (!cwd.has_parent_path() || cwd.parent_path() == cwd) break;
        cwd = cwd.parent_path();
    }
    const auto& master = boost::unit_test::framework::master_test_suite();
    if (master.argc > 0 && master.argv[0] != nullptr) {
        fs::path bin = fs::absolute(fs::path(master.argv[0]), ec).parent_path();
        for (int up = 0; up < 4 && !bin.empty(); ++up) {
            roots.push_back(bin);
            if (!bin.has_parent_path() || bin.parent_path() == bin) break;
            bin = bin.parent_path();
        }
    }
    for (const auto& r : roots) {
        if (fs::exists(r / anchor, ec)) return r;
    }
    return {};
}

std::string Fold3ReplaceOnce(std::string s, const std::string& from, const std::string& to) {
    const size_t at = s.find(from);
    BOOST_REQUIRE_MESSAGE(at != std::string::npos && s.find(from, at + 1) == std::string::npos,
                          "control setup: anchor must occur exactly once: " << from);
    return s.replace(at, from.size(), to);
}

}  // namespace

// R3-1, the compact routes. SetCmpctBlockHandler and SetBlockTxnHandler
// (dilithion-node.cpp, dilv-node.cpp) call PartiallyDownloadedBlock::GetBlock
// BEFORE ProcessNewBlock and, when it fails, send getdata for the full block
// and return: no ProcessNewBlock, no penalty (Core's READ_STATUS_FAILED).
// Pinned here: (a) a short-ID collision (a mempool tx that is not the block's
// fills a slot) fails GetBlock by the cmpctblock route and by the blocktxn
// route, including a collision that repeats a txid; (b) when GetBlock succeeds
// on the sender's slot count, the body is the committed body byte for byte and
// passes the body gate. So an honest sender's compact block never reaches the
// gate with a non-committing body. (c) documents the one GetBlock pass the gate
// alone refuses: a slot count that is not the committed block's (only a
// dishonest sender builds one; this tree's merkle has no "mutated" flag).
// Kills: GetBlock's merkle check removed.
BOOST_FIXTURE_TEST_CASE(fold3_compact_collision_caught_before_process_new_block, DilVParamsViolationFixture) {
    std::array<uint8_t, 20> miner; miner.fill(0x11);
    const CBlock base = E2EMakeTaxedBlock(MakePrev(0x51), 5, miner, Dilithion::g_chainParams->genesisNBits);
    std::vector<CTransactionRef> txs = Fold2Decode(base);
    const CTransaction t1 = Fold3Spend(0xB1), t2 = Fold3Spend(0xB2), x = Fold3Spend(0xB3);
    txs.push_back(MakeTransactionRef(t1));
    txs.push_back(MakeTransactionRef(t2));
    CBlockValidator v;
    CBlock blk = base;
    blk.vtx = Fold2Vtx(txs);
    blk.hashMerkleRoot = v.BuildMerkleRoot(txs);
    blk.InvalidateCache();
    BOOST_REQUIRE_MESSAGE(Fold3BodyGatePasses(blk), "premise: the committed body passes the body gate");

    const CBlockHeaderAndShortTxIDs cmpct(blk);
    BOOST_REQUIRE_EQUAL(cmpct.prefilledtxn.size(), 1u);   // the coinbase, always prefilled
    BOOST_REQUIRE_EQUAL(cmpct.shorttxids.size(), 2u);

    // (b) Honest reconstruction, both routes: GetBlock succeeds with the committed body.
    {
        PartiallyDownloadedBlock pdb;
        BOOST_REQUIRE(pdb.InitData(cmpct, std::vector<CTransaction>{t2, t1}) == ReadStatus::OK);
        CBlock out;
        BOOST_CHECK(pdb.GetBlock(out));
        BOOST_CHECK(out.vtx == blk.vtx);
        BOOST_CHECK(out.GetHash() == blk.GetHash());
        BOOST_CHECK(Fold3BodyGatePasses(out));
    }
    {
        PartiallyDownloadedBlock pdb;
        BOOST_REQUIRE(pdb.InitData(cmpct, std::vector<CTransaction>{t1}) == ReadStatus::EXTRA_TXN);
        BOOST_REQUIRE(pdb.GetMissingTxIndices() == std::vector<uint16_t>{2});
        BOOST_REQUIRE(pdb.FillMissingTxs(std::vector<CTransaction>{t2}) == ReadStatus::OK);
        CBlock out;
        BOOST_CHECK(pdb.GetBlock(out));
        BOOST_CHECK(out.vtx == blk.vtx);
        BOOST_CHECK(Fold3BodyGatePasses(out));
    }
    // (a) cmpctblock route: slot 2's short ID names x, which is in the mempool.
    {
        CBlockHeaderAndShortTxIDs coll = cmpct;
        coll.shorttxids[1] = coll.GetShortID(x.GetHash());
        PartiallyDownloadedBlock pdb;
        BOOST_REQUIRE(pdb.InitData(coll, std::vector<CTransaction>{t1, x}) == ReadStatus::OK);
        CBlock out;
        const bool got = pdb.GetBlock(out);
        std::cout << "FOLD3_R31 compact collision getblock=" << got << std::endl;
        BOOST_CHECK_MESSAGE(!got, "a collided reconstruction must fail GetBlock (handler: full-block request)");
    }
    // (a) blocktxn route: the missing slot answered with the wrong tx.
    {
        PartiallyDownloadedBlock pdb;
        BOOST_REQUIRE(pdb.InitData(cmpct, std::vector<CTransaction>{t1}) == ReadStatus::EXTRA_TXN);
        BOOST_REQUIRE(pdb.FillMissingTxs(std::vector<CTransaction>{x}) == ReadStatus::OK);
        CBlock out;
        const bool got = pdb.GetBlock(out);
        std::cout << "FOLD3_R31 blocktxn wrong-tx getblock=" << got << std::endl;
        BOOST_CHECK_MESSAGE(!got, "a wrong blocktxn answer must fail GetBlock (handler: full-block request)");
    }
    // (a) a collision that repeats a txid: both slots carry t1's short ID.
    {
        CBlockHeaderAndShortTxIDs coll = cmpct;
        coll.shorttxids[1] = coll.GetShortID(t1.GetHash());
        PartiallyDownloadedBlock pdb;
        BOOST_REQUIRE(pdb.InitData(coll, std::vector<CTransaction>{t1}) == ReadStatus::EXTRA_TXN);
        BOOST_REQUIRE(pdb.FillMissingTxs(std::vector<CTransaction>{t1}) == ReadStatus::OK);
        CBlock out;
        const bool got = pdb.GetBlock(out);
        std::cout << "FOLD3_R31 duplicate-txid collision getblock=" << got << std::endl;
        BOOST_CHECK_MESSAGE(!got, "[cb, t1, t1] must fail GetBlock against [cb, t1, t2]'s root");
    }
    // (c) A 4-slot compact block for the 3-tx header: [cb, t1, t2, t2] has the
    // 3-tx root here, so GetBlock passes and the body gate refuses it.
    {
        CBlockHeaderAndShortTxIDs four = cmpct;
        four.shorttxids.push_back(four.GetShortID(t2.GetHash()));
        PartiallyDownloadedBlock pdb;
        BOOST_REQUIRE(pdb.InitData(four, std::vector<CTransaction>{t1, t2}) == ReadStatus::EXTRA_TXN);
        BOOST_REQUIRE(pdb.FillMissingTxs(std::vector<CTransaction>{t2}) == ReadStatus::OK);
        CBlock out;
        const bool got = pdb.GetBlock(out);
        std::cout << "FOLD3_R31 dishonest slot count getblock=" << got
                  << " body_gate=" << (got && Fold3BodyGatePasses(out)) << std::endl;
        BOOST_CHECK(got);
        BOOST_CHECK(!Fold3BodyGatePasses(out));
    }
}

// R3-1, the full-block route. An HONEST not-yet-upgraded node can serve a body
// that does not commit to its header (the gate's comment has the chain: v4.5.2
// stores before any merkle check, never replaces, serves unchecked), so the
// body gate refuses it with nothing recorded and gives the sender NO penalty,
// by both arrival shapes (the P2P block handler passes no hash; the compact
// handlers pass one). Controls: the honest body from the same peer is then
// accepted, and the scorer is live (a direct Misbehaving moves the score).
// Kills: Misbehaving(100) restored on the body gate.
BOOST_FIXTURE_TEST_CASE(fold3_body_gate_never_penalises_the_sender, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    E2ELogCapture log;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner; miner.fill(0x11);
    const int H = 3;
    E2ENode n("fold3_penalty", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, miner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    hm.BulkLoadHeaders(ActiveHeaders(n.honest));

    NetProtocol::CAddress addr;
    addr.SetIPv4(0x0A141E28);   // 10.20.30.40, not a seed
    addr.port = 18444;
    auto peer = ctx.peer_manager->AddPeer(addr);
    BOOST_REQUIRE(peer != nullptr);
    const int pid = peer->id;
    const std::string ip = addr.ToStringIP();
    BOOST_REQUIRE(!ctx.peer_manager->IsSeedNode(ip));
    BOOST_REQUIRE_EQUAL(ctx.peer_manager->GetMisbehaviorScore(pid), 0);

    const CBlock X = E2EMakeTaxedBlock(n.honest[H]->GetBlockHash(), H + 1, miner,
                                       Dilithion::g_chainParams->genesisNBits);
    const uint256 xHash = X.GetHash();
    hm.OnBlockActivated(X, xHash);
    BOOST_REQUIRE(hm.GetBestHeaderHash() == xHash);

    for (Fold2Mut m : kFold2Muts) {
        for (bool withHash : {false, true}) {
            const CBlock mb = Fold2Mutate(X, m);
            const size_t mark = log.Mark();
            const BlockProcessResult r = ProcessNewBlock(ctx, n.db, pid, mb, withHash ? &xHash : nullptr);
            const std::string l = log.Since(mark);
            const int score = ctx.peer_manager->GetMisbehaviorScore(pid);
            const bool banned = ctx.peer_manager->IsBanned(ip);
            std::cout << "FOLD3_R31 body=" << Fold2MutName(m) << " hash=" << (withHash ? "precomputed" : "none")
                      << " result=" << BlockProcessResultToString(r)
                      << " body_reject_lines=" << Fold2BodyRefusalLines(l)
                      << " score=" << score << " banned=" << banned << std::endl;
            const std::string what = std::string(Fold2MutName(m)) + (withHash ? " [precomputed]" : " [no hash]");
            BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, what << ": refused");
            BOOST_CHECK_MESSAGE(Fold2BodyRefusalLines(l) == 1u, what << ": refused BY the body gate");
            BOOST_CHECK_MESSAGE(score == 0, what << ": the sender is not penalised (score " << score << ")");
            BOOST_CHECK_MESSAGE(!banned, what << ": the sender is not banned");
            BOOST_CHECK_MESSAGE(!n.db.BlockExists(xHash), what << ": nothing stored");
        }
    }

    const size_t mark = log.Mark();
    const BlockProcessResult rh = ProcessNewBlock(ctx, n.db, pid, X);
    std::cout << "FOLD3_R31 honest from the same peer result=" << BlockProcessResultToString(rh) << std::endl;
    BOOST_CHECK_EQUAL(Fold2BodyRefusalLines(log.Since(mark)), 0u);
    BOOST_CHECK(rh == BlockProcessResult::ACCEPTED);
    BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), H + 1);

    ctx.peer_manager->Misbehaving(pid, 1, MisbehaviorType::PARSE_FAILURE);
    BOOST_CHECK_MESSAGE(ctx.peer_manager->GetMisbehaviorScore(pid) == 1,
                        "instrument control: the scorer must be live for this peer");
    ctx.blockchain_db = nullptr;
}

namespace {
// NETH-2: the branch records a parent as pending only when its GETHEADERS was queued, which needs a
// live connection manager, a message processor and a node for the peer. Installed for one case and
// removed on exit (g_node_context.connman is empty outside it, as PnbCtxGuard requires).
//
// The globals are put back by a MEMBER (Saved), declared first, so it is fully constructed before
// anything below it can throw and is destroyed last. A throw out of this constructor therefore still
// restores them (member destructors run; this struct's own destructor would not). The constructor
// holds no BOOST_REQUIRE: the case checks `node` in its own body.
struct Fold3LiveSend {
    struct Saved {
        std::unique_ptr<CConnman> connman;
        CNetMessageProcessor* proc;
        Saved()
            : connman(std::move(g_node_context.connman)),
              proc(g_message_processor.exchange(nullptr)) {}
        ~Saved() {
            g_message_processor.store(proc);
            g_node_context.connman = std::move(connman);
        }
        Saved(const Saved&) = delete;
        Saved& operator=(const Saved&) = delete;
    } saved;
    std::unique_ptr<CPeerManager> pm;
    std::unique_ptr<CNetMessageProcessor> proc;   // destroyed before `saved` restores the globals
    CNode* node = nullptr;
    explicit Fold3LiveSend(int peerId) {
        g_node_context.connman = std::make_unique<CConnman>();
        pm = std::make_unique<CPeerManager>("");
        proc = std::make_unique<CNetMessageProcessor>(*pm);
        g_message_processor.store(proc.get());
        node = NethAddNode(*g_node_context.connman, peerId);
    }
    Fold3LiveSend(const Fold3LiveSend&) = delete;
    Fold3LiveSend& operator=(const Fold3LiveSend&) = delete;
};
}  // namespace

// R3-3. ProcessHeaders' unknown-parent branch (POLLGAP v3.2: it prints its line and makes no request, records
// nothing and raises nothing). A forged-nBits header with an unknown parent is refused BEFORE it: the batch fails
// and the branch's unconditional "FORK: Parent ... unknown (peer=" line does not print. An honest header with the
// SAME parent afterwards must reach the branch and print it once; the branch records nothing, so a second honest
// one prints it again (the line is the observation that the early rule did not swallow the honest header).
// Kills: the early FixedNBitsHeaderCheck removed (the forged header takes the
// branch: the batch succeeds, the line fires, the parent is left pending).
BOOST_AUTO_TEST_CASE(fold3_unknown_parent_branch_runs_after_the_header_rule) {
    dilithion_test::ChainParamsRestorer paramsRestorer;
    NodeContextGuard ncGuard;   // no sync coordinator: fork_detected is never touched
    Fold3LiveSend liveSend(/*peerId=*/9);
    BOOST_REQUIRE(liveSend.node != nullptr);
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    dilv.checkpoints.clear();   // the slow path
    Dilithion::g_chainParams = &dilv;
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetHeight() < Consensus::MAX_REORG_DEPTH,
        "precondition: the stale-fork filter must not swallow a height-1 header (chainstate height "
        << g_chainstate.GetHeight() << ")");
    E2ELogCapture log;
    const char* kForkLine = "unknown (peer=";
    const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 600;
    const uint256 parent = MakePrev(0x6D);   // not in the store
    const CBlockHeader forged = FoldHdr(parent, 0x1e000000u, t);
    const CBlockHeader honestA = FoldHdr(parent, dilv.genesisNBits, t);
    const CBlockHeader honestB = FoldHdr(parent, dilv.genesisNBits, t + 1);
    CHeadersManager hm;

    size_t mark = log.Mark();
    const bool okForged = hm.ProcessHeaders(/*peer=*/9, std::vector<CBlockHeader>{forged});
    const std::string l = log.Since(mark);
    const size_t forgedForkLines = E2ECountLines(l, kForkLine);
    const size_t refusedLines = E2ECountLines(l, "ProcessHeaders before parent lookup FAILED");
    mark = log.Mark();
    const bool okA = hm.ProcessHeaders(/*peer=*/9, std::vector<CBlockHeader>{honestA});
    const size_t aForkLines = E2ECountLines(log.Since(mark), kForkLine);
    mark = log.Mark();
    const bool okB = hm.ProcessHeaders(/*peer=*/9, std::vector<CBlockHeader>{honestB});
    const size_t bForkLines = E2ECountLines(log.Since(mark), kForkLine);
    std::cout << "FOLD3_R33 forged ok=" << okForged << " fork_lines=" << forgedForkLines
              << " refused_lines=" << refusedLines << " | honestA ok=" << okA << " fork_lines=" << aForkLines
              << " | honestB ok=" << okB << " fork_lines=" << bForkLines << std::endl;
    BOOST_CHECK_MESSAGE(!okForged, "the forged header aborts the batch");
    BOOST_CHECK_MESSAGE(refusedLines == 1u, "refused BY the early header rule");
    BOOST_CHECK_MESSAGE(forgedForkLines == 0u, "the forged header must not reach the unknown-parent branch");
    BOOST_CHECK(!hm.HaveHeader(forged.GetHash()));
    BOOST_CHECK_MESSAGE(okA && aForkLines == 1u && !CmpctPregateTestAccess::IsParentPending(hm, parent),
        "an honest header with the same parent still reaches the branch: the forged one left nothing pending");
    // this path records nothing (section 2.2), so the line prints again
    BOOST_CHECK_MESSAGE(okB && bForkLines == 1u, "control: the branch records nothing, so the line prints again");
    Dilithion::g_chainParams = saved;
}

// R3-6. The BulkLoadHeaders summary reports the count ADMITTED and says it is
// incomplete after an early stop; a clean replay keeps the old line.
// ADAPTED (e18): BulkLoadHeaders takes std::vector<ActiveChainHeader> here, and
// the case also asserts the store behind the summary (how many headers were
// admitted, and the best height), so it does not rest on the log line alone.
// Kills: the summary printing chain.size() again.
BOOST_AUTO_TEST_CASE(fold3_bulk_load_summary_reports_admitted_count) {
    dilithion_test::ChainParamsRestorer paramsRestorer;
    PrimeGenesisCacheUnderDilV();
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    Dilithion::g_chainParams = &dilv;
    const bool savedVerbose = g_verbose.load();
    E2ELogCapture log;
    const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 6000;
    for (int forgedAt : {-1, 2}) {
        std::vector<std::unique_ptr<CBlockIndex>> own;
        std::vector<CBlockIndex*> chain;
        uint256 prev;
        for (int h = 0; h <= 4; ++h) {
            const CBlockHeader hdr = FoldHdr(prev, h == forgedAt ? 0x1e000000u : dilv.genesisNBits,
                                             t + static_cast<uint32_t>(h));
            own.push_back(std::make_unique<CBlockIndex>(hdr));
            own.back()->phashBlock = hdr.GetHash();
            own.back()->nHeight = h;
            chain.push_back(own.back().get());
            prev = hdr.GetHash();
        }
        CHeadersManager hm;
        g_verbose.store(true);
        const size_t mark = log.Mark();
        hm.BulkLoadHeaders(ActiveHeaders(chain));
        g_verbose.store(savedVerbose);
        const std::string l = log.Since(mark);
        std::string summary;
        {
            std::istringstream is(l);
            std::string line;
            while (std::getline(is, line)) {
                if (line.find("Bulk-loaded") != std::string::npos) summary = line;
            }
        }
        int admitted = 0;
        for (auto* p : chain) admitted += hm.HaveHeader(p->GetBlockHash()) ? 1 : 0;
        const int expectAdmitted = (forgedAt < 0) ? 5 : forgedAt;
        std::cout << "FOLD3_R36 forged_at=" << forgedAt << " admitted=" << admitted
                  << " best_height=" << hm.GetBestHeight() << " summary=\"" << summary << "\"" << std::endl;
        // Behaviour first: what the replay actually admitted.
        BOOST_CHECK_EQUAL(admitted, expectAdmitted);
        BOOST_CHECK_EQUAL(hm.GetBestHeight(), expectAdmitted - 1);
        BOOST_CHECK(hm.GetBestHeaderHash() == chain[static_cast<size_t>(expectAdmitted - 1)]->GetBlockHash());
        if (forgedAt < 0) {
            BOOST_CHECK_EQUAL(summary, "  [OK] Bulk-loaded 5 headers (height 0 to 4)");
        } else {
            BOOST_CHECK_EQUAL(summary, "  [INCOMPLETE] Bulk-loaded 2 of 5 headers (height 0 to 1): incomplete,"
                                       " stopped at the first header that fails the fixed-nBits rule");
        }
    }
    Dilithion::g_chainParams = saved;
}

// R3-7, extended per contract A-11 (register row 375). "Every insertion into
// the header store goes through AdmitHeader" is a CI check (vdf_connect_tests
// is a rostered fast Boost suite). Every production source under src/ (not
// src/test/) with a scanned extension is read, comments and string literals
// blanked, and scanned for anything that can insert into `mapHeaders` or hand
// the map to code that could (Fold3WritePatterns). Allowed: the ONE store inside
// AdmitHeader, the ONE genesis seed inside the constructor, and the census of
// subscript reads (Fold3AllowedReads), pinned by function, statement, exact
// count and key-present precondition.
// Instrument controls, which hold on any tree:
//   * a synthetic clean source passes; each pattern's injected write fails it
//     and trips that pattern; each pattern's harmless lookalike passes it;
//   * each precondition break fails it (read with no AdmitHeader before it, an
//     AdmitHeader whose `if` neither returns false nor breaks, an AdmitHeader
//     on another key, an erase between them, the duplicate-path read outside
//     its find-block, an extra read, a read in another function, AdmitHeader's
//     own store removed, a second store in AdmitHeader, the anchor missing, a
//     raw string literal);
//   * the real file walk scans every scanned extension (.cpp .h .hpp .inc .ipp
//     .cc: a write in each FAILS) and skips others (.txt) and src/test/;
//   * on the real tree, each injected write adds a violation and each
//     lookalike adds none.
// The source tree must be found: if it is not, the case FAILS.
// Kills: a `mapHeaders[...] = ...` store (or an alias, copy, argument or
// accessor of the map) added outside AdmitHeader.
BOOST_AUTO_TEST_CASE(fold3_header_store_written_only_by_admit_header) {
    namespace fs = std::filesystem;
    const fs::path root = Fold3FindSourceRoot();
    BOOST_REQUIRE_MESSAGE(!root.empty(),
        "could not find src/net/headers_manager.cpp from the cwd or the test binary's directory; "
        "run test_dilithion from the repository root");
    const std::map<std::string, std::string> files = Fold3CollectSources(root);

    // 1. The real tree.
    const Fold3StoreScan real = Fold3ScanHeaderStoreWrites(files);
    std::cout << "FOLD3_R37 real tree: " << Fold3ScanSummary(real) << std::endl;
    BOOST_CHECK_MESSAGE(real.filesScanned > 100, "positive control: the production tree was scanned");
    BOOST_CHECK_MESSAGE(real.anchorSeen, "positive control: net/headers_manager.cpp was scanned");
    BOOST_CHECK_MESSAGE(Fold3ScanClean(real),
        "the header store is written outside AdmitHeader (or the census moved): " << Fold3ScanSummary(real));

    // 2. The scanner on a synthetic clean source.
    const std::string fx = kFold3Fixture;
    auto fixtureWith = [&](const std::string& text) {
        std::map<std::string, std::string> f;
        f["net/headers_manager.cpp"] = text;
        f["net/other.cpp"] = "void Other() {}\n";
        return f;
    };
    auto expectScan = [&](const char* name, const std::map<std::string, std::string>& f, bool expectClean,
                          const char* mustTrip) {
        const Fold3StoreScan s = Fold3ScanHeaderStoreWrites(f);
        const bool clean = Fold3ScanClean(s);
        const bool tripped = (mustTrip == nullptr) || Fold3HasViolation(s, std::string("[") + mustTrip + "]");
        std::cout << "FOLD3_R37 control \"" << name << "\" clean=" << clean << " expect=" << expectClean
                  << " violations=" << s.violations.size() << " unproven=" << s.unproven.size()
                  << " admit_stores=" << s.admitStores << std::endl;
        BOOST_CHECK_MESSAGE(clean == expectClean, "control \"" << name << "\": " << Fold3ScanSummary(s));
        BOOST_CHECK_MESSAGE(tripped, "control \"" << name << "\" must trip [" << (mustTrip ? mustTrip : "") << "]: "
                                                  << Fold3ScanSummary(s));
    };
    expectScan("synthetic clean source", fixtureWith(fx), true, nullptr);
    for (const Fold3PatternControl& c : Fold3PatternControls()) {
        expectScan((std::string("write: ") + c.pattern).c_str(), fixtureWith(fx + c.write), false, c.pattern);
        expectScan((std::string("lookalike: ") + c.pattern).c_str(), fixtureWith(fx + c.lookalike), true, nullptr);
    }
    expectScan("the same writes in a comment and a string",
               fixtureWith(fx + "\n// mapHeaders[k] = v; auto& m = mapHeaders; return mapHeaders;\n"
                                "/* mapHeaders.emplace(a, b); Consume(mapHeaders); &mapHeaders; */\n"
                                "static const char* kF3 = \"mapHeaders[k] = v; mapHeaders = x; {mapHeaders}\";\n"),
               true, nullptr);
    expectScan("a subscript store replacing a real AdmitHeader call",
               fixtureWith(Fold3ReplaceOnce(fx,
                   "if (!AdmitHeader(storageHash, headerData, \"queue above\")) {\n"
                   "            return false;\n"
                   "        }",
                   "mapHeaders[storageHash] = headerData;")),
               false, "subscript");
    expectScan("a read with no AdmitHeader before it",
               fixtureWith(Fold3ReplaceOnce(fx,
                   "if (!AdmitHeader(hash, headerData, \"bulk\")) {\n"
                   "            break;\n"
                   "        }",
                   "(void)0;")),
               false, nullptr);
    expectScan("an AdmitHeader whose if neither returns false nor breaks",
               fixtureWith(Fold3ReplaceOnce(fx,
                   "if (!AdmitHeader(storageHash, headerData, \"sync slow\")) return false;",
                   "if (!AdmitHeader(storageHash, headerData, \"sync slow\")) { LogFail(); }")),
               false, nullptr);
    expectScan("an AdmitHeader on another key",
               fixtureWith(Fold3ReplaceOnce(fx, "AdmitHeader(hash, headerData, \"bulk\")",
                                            "AdmitHeader(otherHash, headerData, \"bulk\")")),
               false, nullptr);
    expectScan("an erase between AdmitHeader and the read",
               fixtureWith(Fold3ReplaceOnce(fx, "AddToHeightIndex(storageHash, height);",
                                            "mapHeaders.erase(storageHash);")),
               false, nullptr);
    expectScan("the duplicate-path read outside its find-block",
               fixtureWith(Fold3ReplaceOnce(fx,
                   "        if (mapHeaders.find(storageHash) != mapHeaders.end()) {\n"
                   "            auto& stored = mapHeaders[storageHash];",
                   "        auto& stored = mapHeaders[storageHash];\n"
                   "        if (mapHeaders.find(storageHash) != mapHeaders.end()) {")),
               false, nullptr);
    expectScan("an extra allowed read in its own function",
               fixtureWith(Fold3ReplaceOnce(fx, "        pprev = &mapHeaders[hash];\n",
                                            "        pprev = &mapHeaders[hash];\n"
                                            "        pprev = &mapHeaders[hash];\n")),
               false, nullptr);
    expectScan("an allowed read's text in another function",
               fixtureWith(fx + "\nvoid F5() { pprev = &mapHeaders[storageHash]; }\n"), false, "subscript");
    expectScan("AdmitHeader's own store removed",
               fixtureWith(Fold3ReplaceOnce(fx, "    mapHeaders[hash] = headerData;\n    return true;",
                                            "    (void)hash;\n    return true;")),
               false, nullptr);
    expectScan("a second store inside AdmitHeader",
               fixtureWith(Fold3ReplaceOnce(fx, "    mapHeaders[hash] = headerData;\n    return true;",
                                            "    mapHeaders[hash] = headerData;\n"
                                            "    mapHeaders[hash] = headerData;\n    return true;")),
               false, nullptr);
    {
        std::map<std::string, std::string> f = fixtureWith(fx);
        f["net/headers_manager_moved.cpp"] = f["net/headers_manager.cpp"];
        f.erase("net/headers_manager.cpp");
        expectScan("the anchor file missing", f, false, nullptr);
    }
    expectScan("a raw string literal in a scanned file",
               fixtureWith(fx + "\nstatic const char* kRaw = R\"(x)\";\n"), false, nullptr);

    // 3. The real file walk: every scanned extension is read; others are not.
    {
        const char* dd = std::getenv("DILITHION_DATADIR");
        const fs::path base = (dd && *dd) ? fs::path(dd) : fs::temp_directory_path();
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        const fs::path walkRoot = base / ("fold3_walk_" + std::to_string(stamp));
        E2EDirGuard walkGuard;       // removes walkRoot (created here) on every exit
        walkGuard.dir = walkRoot;
        fs::create_directories(walkRoot / "src" / "net");
        fs::create_directories(walkRoot / "src" / "test");
        auto writeFile = [](const fs::path& p, const std::string& text) {
            std::ofstream o(p, std::ios::binary);
            o << text;
            BOOST_REQUIRE_MESSAGE(o.good(), "could not write the walk fixture " << p.string());
        };
        writeFile(walkRoot / "src" / "net" / "headers_manager.cpp", fx);
        const std::string probe = "void Probe() { mapHeaders[k] = v; }\n";
        for (const char* ext : {".cpp", ".h", ".hpp", ".inc", ".ipp", ".cc"}) {
            const fs::path p = walkRoot / "src" / "net" / (std::string("l1_walk_probe") + ext);
            writeFile(p, probe);
            const Fold3StoreScan s = Fold3ScanHeaderStoreWrites(Fold3CollectSources(walkRoot));
            const bool tripped = Fold3HasViolation(s, std::string("net/l1_walk_probe") + ext + ": [subscript]");
            std::cout << "FOLD3_R37 walk ext=" << ext << " clean=" << Fold3ScanClean(s) << " tripped=" << tripped
                      << std::endl;
            BOOST_CHECK_MESSAGE(!Fold3ScanClean(s) && tripped, "a write in a " << ext << " file must be scanned");
            fs::remove(p);
        }
        for (const fs::path& p : {walkRoot / "src" / "net" / "l1_walk_probe.txt",
                                  walkRoot / "src" / "test" / "l1_walk_probe.cpp"}) {
            writeFile(p, probe);
            const Fold3StoreScan s = Fold3ScanHeaderStoreWrites(Fold3CollectSources(walkRoot));
            std::cout << "FOLD3_R37 walk skipped=" << p.filename().string() << " clean=" << Fold3ScanClean(s)
                      << std::endl;
            BOOST_CHECK_MESSAGE(Fold3ScanClean(s), p.string() << " must not be scanned");
            fs::remove(p);
        }
        const Fold3StoreScan base0 = Fold3ScanHeaderStoreWrites(Fold3CollectSources(walkRoot));
        BOOST_CHECK_MESSAGE(Fold3ScanClean(base0), "the walk fixture alone is clean: " << Fold3ScanSummary(base0));
    }

    // 4. On the real tree: each injected write adds a violation, each lookalike
    //    adds none. This discriminates whatever the real tree's own state.
    for (const Fold3PatternControl& c : Fold3PatternControls()) {
        std::map<std::string, std::string> fw = files;
        fw["net/l1_fold3_probe.cpp"] = c.write;
        const Fold3StoreScan sw = Fold3ScanHeaderStoreWrites(fw);
        std::map<std::string, std::string> fl = files;
        fl["net/l1_fold3_probe.cpp"] = c.lookalike;
        const Fold3StoreScan sl = Fold3ScanHeaderStoreWrites(fl);
        const bool tripped = Fold3HasViolation(sw, std::string("net/l1_fold3_probe.cpp: [") + c.pattern + "]");
        std::cout << "FOLD3_R37 real-tree delta pattern=" << c.pattern << " write_violations="
                  << sw.violations.size() << " lookalike_violations=" << sl.violations.size()
                  << " base_violations=" << real.violations.size() << std::endl;
        BOOST_CHECK_MESSAGE(sw.violations.size() > real.violations.size() && tripped,
                            "real tree + write [" << c.pattern << "] must add a violation");
        BOOST_CHECK_MESSAGE(sl.violations.size() == real.violations.size() &&
                            sl.unproven.size() == real.unproven.size(),
                            "real tree + lookalike [" << c.pattern << "] must add nothing");
    }
}

// ============================================================================
// v4.5.3 HOTFIX fold 5 (review of 87612108, 2026-09-25)
// ============================================================================
//  M1         a body that does not commit to its header is NO DELIVERY: the
//             body gate neither releases the tracked request (it may be
//             another peer's) nor credits the sender.
//  M1 census  past the body gate a refusal releases by HASH only (the
//             delivered block's own request), never by height (a request for
//             a DIFFERENT block at that height, which may be another peer's).
// Both cases run with a REAL block fetcher and tracker. The fold 3 case had
// none (ctx.block_fetcher null), so no release was observable there.
// ============================================================================
namespace {

// A fresh CBlockTracker as g_node_context.block_tracker (the fetcher's single
// source of truth) for the case; the previous one is restored after.
struct Fold5TrackerGuard {
    std::unique_ptr<CBlockTracker> saved;
    Fold5TrackerGuard() {
        saved = std::move(g_node_context.block_tracker);
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
    }
    ~Fold5TrackerGuard() { g_node_context.block_tracker = std::move(saved); }
};

// A peer's download stats, the fields CPeerManager::MarkBlockAsReceived writes.
struct Fold5Stats {
    int downloaded;
    int stalling;
    std::chrono::steady_clock::time_point lastSuccess;
    bool operator==(const Fold5Stats& o) const {
        return downloaded == o.downloaded && stalling == o.stalling && lastSuccess == o.lastSuccess;
    }
};

Fold5Stats Fold5Snap(CPeerManager& pm, int pid) {
    auto p = pm.GetPeer(pid);
    BOOST_REQUIRE(p != nullptr);
    return {p->nBlocksDownloaded, p->nStallingCount, p->lastSuccessTime};
}

// A non-seed peer with a NONZERO stall count and an hour-old success time, so
// a success credit (stall count reset to 0, success time set to now) shows.
int Fold5AddPeer(CPeerManager& pm, uint32_t ipv4, std::string& ipOut) {
    NetProtocol::CAddress addr;
    addr.SetIPv4(ipv4);
    addr.port = 18444;
    auto p = pm.AddPeer(addr);
    BOOST_REQUIRE(p != nullptr);
    ipOut = addr.ToStringIP();
    BOOST_REQUIRE(!pm.IsSeedNode(ipOut));
    p->nStallingCount = 3;
    p->lastSuccessTime = std::chrono::steady_clock::now() - std::chrono::hours(1);
    return p->id;
}

// Tracker W cell (contract §3.1 tracker-time rule): the case ran entirely
// inside the tracker's timeout window, so no timeout could have changed what
// it asserted. Called after the case's last tracker assertion; fails at or
// past CBlockTracker::TIMEOUT_SECONDS.
void Fold5RequireInWindow(const char* tag, std::chrono::steady_clock::time_point t0) {
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    std::cout << tag << " tracker_window_elapsed_ms=" << ms << " limit_s=" << CBlockTracker::TIMEOUT_SECONDS
              << std::endl;
    BOOST_CHECK_MESSAGE(elapsed < std::chrono::seconds(CBlockTracker::TIMEOUT_SECONDS),
        tag << ": W cell ran " << ms << " ms from its first tracker operation to its last assertion; "
            "it must stay under the tracker timeout (" << CBlockTracker::TIMEOUT_SECONDS << " s)");
}

// The peer the tracked request at `height` was sent to, or -1.
int Fold5PeerAt(int height) {
    const auto m = g_node_context.block_tracker->GetTrackedHeights();
    const auto it = m.find(height);
    return it == m.end() ? -1 : it->second;
}

}  // namespace

// M1. Peer A is asked for the honest block X at H+1 (the production entry
// point, CBlockFetcher::RequestBlockFromPeer). Peer B sends X's HEADER with a
// body that does not commit to it, by both arrival shapes (no hash: Phase 1
// adopts the stored, HONEST hash; the compact routes' precomputed hash). Each
// is refused by the body gate with A's request still tracked against A, B not
// credited (download count, stall count, success time unchanged) and B not
// penalised. A local re-feed (peer_id -1) of the same bodies, run FIRST so it
// meets an untouched tracker, changes no tracker state and no stats either;
// it sends no reject by construction (the
// gate's peer_id >= 0 guard and SendRejectMessage's own; no connman here, so
// a send is not observable). Control: X from A is a delivery: accepted, A's
// request released, A credited (both instruments move).
// Kills: (a) MarkBlockReceived restored on the body gate (A's request is
// released and B credited); (a2) the same without its peer_id >= 0 guard (the
// -1 re-feed releases A's request); (b) the success credit alone
// (CPeerManager::MarkBlockAsReceived) restored there.
BOOST_FIXTURE_TEST_CASE(fold5_body_gate_is_no_delivery, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    Fold5TrackerGuard trackerGuard;
    E2ELogCapture log;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner; miner.fill(0x11);
    const int H = 3;
    E2ENode n("fold5_m1", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, miner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    CPeerManager& pm = *ctx.peer_manager;
    CBlockTracker& tr = *g_node_context.block_tracker;
    hm.BulkLoadHeaders(ActiveHeaders(n.honest));

    std::string ipA, ipB;
    const int pidA = Fold5AddPeer(pm, 0x0A141E29, ipA);   // 10.20.30.41
    const int pidB = Fold5AddPeer(pm, 0x0A141E2A, ipB);   // 10.20.30.42

    const CBlock X = E2EMakeTaxedBlock(n.honest[H]->GetBlockHash(), H + 1, miner,
                                       Dilithion::g_chainParams->genesisNBits);
    const uint256 xHash = X.GetHash();
    hm.OnBlockActivated(X, xHash);
    BOOST_REQUIRE(hm.GetBestHeaderHash() == xHash);
    // Tracker W cell (contract §3.1): no clock control on this tree, so the
    // case times itself from its first tracker operation to its last
    // assertion and fails if that reaches the tracker timeout.
    const auto trackerT0 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(ctx.block_fetcher->RequestBlockFromPeer(pidA, H + 1, xHash));
    BOOST_REQUIRE_EQUAL(tr.GetHeightForHash(xHash), H + 1);
    BOOST_REQUIRE_EQUAL(Fold5PeerAt(H + 1), pidA);

    const Fold5Stats a0 = Fold5Snap(pm, pidA);
    const Fold5Stats b0 = Fold5Snap(pm, pidB);

    for (int sender : {-1, pidB}) {   // -1 first, on an untouched tracker
        for (Fold2Mut m : kFold2Muts) {
            for (bool withHash : {false, true}) {
                const CBlock mb = Fold2Mutate(X, m);
                const size_t mark = log.Mark();
                const BlockProcessResult r =
                    ProcessNewBlock(ctx, n.db, sender, mb, withHash ? &xHash : nullptr);
                const std::string l = log.Since(mark);
                const bool aTracked = tr.GetHeightForHash(xHash) == H + 1 && Fold5PeerAt(H + 1) == pidA;
                const bool bSame = Fold5Snap(pm, pidB) == b0;
                const bool aSame = Fold5Snap(pm, pidA) == a0;
                std::cout << "FOLD5_M1 sender=" << sender << " body=" << Fold2MutName(m)
                          << " hash=" << (withHash ? "precomputed" : "none")
                          << " result=" << BlockProcessResultToString(r)
                          << " body_reject_lines=" << Fold2BodyRefusalLines(l)
                          << " a_request_tracked=" << aTracked << " in_flight=" << tr.GetTotalInFlight()
                          << " b_stats_same=" << bSame << " a_stats_same=" << aSame
                          << " b_score=" << pm.GetMisbehaviorScore(pidB) << std::endl;
                const std::string what = "sender " + std::to_string(sender) + " " + Fold2MutName(m) +
                                         (withHash ? " [precomputed]" : " [no hash]");
                BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, what << ": refused");
                BOOST_CHECK_MESSAGE(Fold2BodyRefusalLines(l) == 1u, what << ": refused BY the body gate");
                BOOST_CHECK_MESSAGE(aTracked, what << ": A's request for X is still tracked, against A");
                BOOST_CHECK_MESSAGE(tr.GetTotalInFlight() == 1, what << ": the tracker holds only A's request");
                BOOST_CHECK_MESSAGE(bSame, what << ": B is not credited");
                BOOST_CHECK_MESSAGE(aSame, what << ": A's stats are untouched");
                BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(pidB) == 0 && !pm.IsBanned(ipB),
                                    what << ": B is not penalised");
                BOOST_CHECK_MESSAGE(!n.db.BlockExists(xHash), what << ": nothing stored");
            }
        }
    }

    const size_t mark = log.Mark();
    const BlockProcessResult rh = ProcessNewBlock(ctx, n.db, pidA, X);
    const Fold5Stats a1 = Fold5Snap(pm, pidA);
    std::cout << "FOLD5_M1 control honest-from-A result=" << BlockProcessResultToString(rh)
              << " x_tracked_height=" << tr.GetHeightForHash(xHash) << " in_flight=" << tr.GetTotalInFlight()
              << " a_downloaded=" << a0.downloaded << "->" << a1.downloaded
              << " a_stalling=" << a0.stalling << "->" << a1.stalling
              << " a_success_time_moved=" << (a1.lastSuccess > a0.lastSuccess) << std::endl;
    BOOST_CHECK_EQUAL(Fold2BodyRefusalLines(log.Since(mark)), 0u);
    BOOST_CHECK(rh == BlockProcessResult::ACCEPTED);
    BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), H + 1);
    BOOST_CHECK_EQUAL(tr.GetHeightForHash(xHash), -1);
    BOOST_CHECK_EQUAL(tr.GetTotalInFlight(), 0);
    BOOST_CHECK_MESSAGE(a1.downloaded > a0.downloaded, "control: A is credited (download count)");
    BOOST_CHECK_MESSAGE(a0.stalling == 3 && a1.stalling == 0, "control: A is credited (stall count reset)");
    BOOST_CHECK_MESSAGE(a1.lastSuccess > a0.lastSuccess, "control: A is credited (success time)");
    BOOST_CHECK(Fold5Snap(pm, pidB) == b0);
    Fold5RequireInWindow("FOLD5_M1", trackerT0);
    ctx.blockchain_db = nullptr;
}

// M1 census. Past the body gate a refusal releases by HASH only. Peer A is
// asked for the honest block X at H+1. Refusals of a DIFFERENT block at that
// height, each from another peer, must leave A's request tracked:
//  no-work   a legacy sibling with no proof of work (Phase 2's basic-PoW
//            refusal, which releases by hash and by height);
//  vdf       a sibling whose proof is for another challenge (the preflight).
// Then, with X connected, a valid sibling Z of X stored, the one of X / Z that
// is off the active chain ("stuck") re-sent, and A holding a request for yet
// another block at H+1 (the fork-recovery shape: only then is a height at or
// below the tip requested):
//  invalid   stuck marked BLOCK_FAILED_VALID (Phase 3's known-invalid refusal);
//  activate  stuck's activation refused by a checkpoint at H+1 naming the
//            active block (Phase 3's failed-activation refusal).
// Each arm proves it reached its site by the site's own log line. Controls: X
// from A is accepted and releases A's request; a no-work block whose OWN hash
// is tracked (from B) still has that request released by its refusal
// (BUG #246b's release is kept, by hash).
// ADAPTED (e18): this tree's arrival DFMP verdict is advisory (CON-1: it no
// longer refuses or releases), so the v4.5.3 "dfmp" arm and control 2 are
// retargeted to the refusal site this tree does have for the same sibling:
// the basic-PoW refusal, which releases by hash and by height. The case is a
// tracker W cell and times itself (Fold5RequireInWindow).
// Kills: (c1..c4) the by-height OnBlockReceived restored at the no-work, VDF,
// known-invalid and failed-activation refusals, one arm each.
// DEP-T (lane T): this asserts the by-height release is GONE, which only lane
// T's hash-matched release choke delivers. On the pre-T tree it must neither
// PASS nor FAIL — it is scored only on the post-T merge ref. A precondition is
// used, not disabled(): disabled() is overridden when the suite is named on the
// command line (run_test_suites.sh runs `--run_test=vdf_connect_tests`), so the
// case would still run and fail the rostered suite on the pre-T head. A false
// precondition SKIPS the case in every invocation path (reported skipped, never
// failed), with a message that says DEP-T.
//
// The gate is not a hand-set flag (a flag nobody flips on merge would skip
// A-22 on the merge ref and read as green). It is the tracker's own shape:
// lane T's hash-matched release makes the by-height release take the
// delivered hash (`OnBlockReceivedByHeight(int, const uint256&, ...)`), where
// this tree's takes the height alone (`OnBlockReceivedByHeight(int)`). The
// case runs exactly when the hash-taking form compiles. The tripwire case
// after it FAILS unless exactly one of the two forms is present, so a rename
// or a third shape cannot turn the gate silently shut; both detectors are
// checked against stand-in trackers of each shape, in both directions.
template <typename Tracker, typename = void>
struct L1ByHeightReleaseTakesHash : std::false_type {};
template <typename Tracker>
struct L1ByHeightReleaseTakesHash<Tracker, std::void_t<decltype(std::declval<Tracker&>().OnBlockReceivedByHeight(
                                               0, std::declval<const uint256&>()))>> : std::true_type {};
template <typename Tracker, typename = void>
struct L1ByHeightReleaseTakesHeightOnly : std::false_type {};
template <typename Tracker>
struct L1ByHeightReleaseTakesHeightOnly<Tracker, std::void_t<decltype(std::declval<Tracker&>().OnBlockReceivedByHeight(0))>>
    : std::true_type {};
namespace l1_dep_t_controls {
struct HeightOnlyTracker { bool OnBlockReceivedByHeight(int) { return true; } };
struct HashTakingTracker {
    struct Conflict {};
    bool OnBlockReceivedByHeight(int, const uint256&, Conflict* = nullptr) { return true; }
};
struct NoByHeightTracker { int OnBlockReceived(const uint256&) { return 0; } };
static_assert(!L1ByHeightReleaseTakesHash<HeightOnlyTracker>::value && L1ByHeightReleaseTakesHeightOnly<HeightOnlyTracker>::value,
              "DEP-T detector control: a height-only release must read as the pre-T shape");
static_assert(L1ByHeightReleaseTakesHash<HashTakingTracker>::value && !L1ByHeightReleaseTakesHeightOnly<HashTakingTracker>::value,
              "DEP-T detector control: a hash-taking release must read as lane T's shape");
static_assert(!L1ByHeightReleaseTakesHash<NoByHeightTracker>::value && !L1ByHeightReleaseTakesHeightOnly<NoByHeightTracker>::value,
              "DEP-T detector control: a tracker with no by-height release must read as neither shape");
}  // namespace l1_dep_t_controls
constexpr bool kL1LaneTHashMatchedReleasePresent = L1ByHeightReleaseTakesHash<CBlockTracker>::value;
constexpr bool kL1PreTByHeightReleasePresent = L1ByHeightReleaseTakesHeightOnly<CBlockTracker>::value;
BOOST_FIXTURE_TEST_CASE(fold5_refusals_release_by_hash_only, DilVParamsViolationFixture,
                        *boost::unit_test::precondition(
                            [](boost::unit_test::test_unit_id) {
                                boost::test_tools::assertion_result gate(kL1LaneTHashMatchedReleasePresent);
                                if (!gate) {
                                    gate.message() << "DEP-T: A-22 is NOT MEASURED on this tree (lane T's "
                                                      "hash-matched by-height release is absent)";
                                }
                                return gate;
                            })) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    Fold5TrackerGuard trackerGuard;
    E2ELogCapture log;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    std::array<uint8_t, 20> otherMiner; otherMiner.fill(0x33);
    const int H = 6;
    const bool savedHci = g_node_context.headers_chain_invalid.load();
    g_node_context.headers_chain_invalid.store(false);
    const bool savedVerbose = g_verbose.load();

    E2ENode n("fold5_census", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, honestMiner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    CPeerManager& pm = *ctx.peer_manager;
    CBlockTracker& tr = *g_node_context.block_tracker;
    hm.BulkLoadHeaders(ActiveHeaders(n.honest));

    std::string ip;
    const int pidA = Fold5AddPeer(pm, 0x0A141E2B, ip);
    const int pidB = Fold5AddPeer(pm, 0x0A141E2C, ip);
    const int pidC = Fold5AddPeer(pm, 0x0A141E2D, ip);
    const int pidD = Fold5AddPeer(pm, 0x0A141E2E, ip);

    CBlockIndex* tip = n.honest[H];
    const uint32_t bits = Dilithion::g_chainParams->genesisNBits;
    const CBlock X = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, honestMiner, bits);
    const uint256 xHash = X.GetHash();
    hm.OnBlockActivated(X, xHash);
    const auto trackerT0 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(ctx.block_fetcher->RequestBlockFromPeer(pidA, H + 1, xHash));

    // A's request for `h` is tracked at H+1, against A, and is the only one.
    auto aHolds = [&](const uint256& h) {
        return tr.GetHeightForHash(h) == H + 1 && Fold5PeerAt(H + 1) == pidA && tr.GetTotalInFlight() == 1;
    };
    auto arm = [&](const char* name, int sender, const CBlock& b, const char* siteLine,
                   BlockProcessResult want, const uint256& aHash) {
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, sender, b);
        const std::string l = log.Since(mark);
        const bool held = aHolds(aHash);
        std::cout << "FOLD5_CENSUS arm=" << name << " result=" << BlockProcessResultToString(r)
                  << " site_lines=" << E2ECountLines(l, siteLine) << " a_request_tracked=" << held
                  << " in_flight=" << tr.GetTotalInFlight() << std::endl;
        BOOST_CHECK_MESSAGE(r == want, name << ": result " << BlockProcessResultToString(r));
        BOOST_CHECK_MESSAGE(E2ECountLines(l, siteLine) == 1u, name << ": reached its refusal site");
        BOOST_CHECK_MESSAGE(held, name << ": A's request for another block at H+1 survives the refusal");
    };

    const CBlock sDfmp = E2EMakeDILBlock(tip->GetBlockHash(), bits, 0);
    BOOST_REQUIRE(sDfmp.GetHash() != xHash);
    arm("no-work", pidB, sDfmp, "invalid basic PoW at height", BlockProcessResult::INVALID_POW, xHash);

    vdf::VDFResult other = ComputeHonest(MakePrev(0x77), H + 1, attackMiner);
    const CBlock sVdf = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, attackMiner, bits, &other);
    BOOST_REQUIRE(sVdf.GetHash() != xHash);
    arm("vdf", pidC, sVdf, "VDF proof preflight failed", BlockProcessResult::INVALID_POW, xHash);

    // Control 1: X from A is a delivery.
    {
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, pidA, X);
        std::cout << "FOLD5_CENSUS control=honest-from-A result=" << BlockProcessResultToString(r)
                  << " x_tracked_height=" << tr.GetHeightForHash(xHash) << std::endl;
        BOOST_CHECK(r == BlockProcessResult::ACCEPTED);
        BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), H + 1);
        BOOST_CHECK_EQUAL(tr.GetHeightForHash(xHash), -1);
        BOOST_CHECK_EQUAL(tr.GetTotalInFlight(), 0);
    }

    // Control 2: a refusal still releases the delivered block's OWN request.
    {
        const CBlock s2 = E2EMakeDILBlock(g_chainstate.GetTip()->GetBlockHash(), bits, 1);
        const uint256 s2Hash = s2.GetHash();
        BOOST_REQUIRE(ctx.block_fetcher->RequestBlockFromPeer(pidB, H + 2, s2Hash));
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, pidB, s2);
        const std::string l = log.Since(mark);
        std::cout << "FOLD5_CENSUS control=own-request-released result=" << BlockProcessResultToString(r)
                  << " site_lines=" << E2ECountLines(l, "invalid basic PoW at height")
                  << " s2_tracked_height=" << tr.GetHeightForHash(s2Hash) << std::endl;
        BOOST_CHECK(r == BlockProcessResult::INVALID_POW);
        BOOST_CHECK_EQUAL(E2ECountLines(l, "invalid basic PoW at height"), 1u);
        BOOST_CHECK_EQUAL(tr.GetHeightForHash(s2Hash), -1);
        BOOST_CHECK_EQUAL(tr.GetTotalInFlight(), 0);
    }

    // Z: a valid sibling of X at H+1, stored (a VDF tip swap may make either
    // of X / Z the active block; the other one is "stuck").
    const CBlock Z = E2EMakeTaxedBlock(tip->GetBlockHash(), H + 1, otherMiner, bits);
    const BlockProcessResult rz = ProcessNewBlock(ctx, n.db, pidD, Z);
    CBlockIndex* active = g_chainstate.GetTip();
    BOOST_REQUIRE(active != nullptr);
    BOOST_REQUIRE_EQUAL(active->nHeight, H + 1);
    const bool xActive = active->GetBlockHash() == xHash;
    const CBlock& stuck = xActive ? Z : X;
    CBlockIndex* pStuck = g_chainstate.GetBlockIndex(stuck.GetHash());
    std::cout << "FOLD5_CENSUS sibling Z result=" << BlockProcessResultToString(rz)
              << " active=" << (xActive ? "X" : "Z") << " stuck_indexed=" << (pStuck != nullptr) << std::endl;
    BOOST_REQUIRE(pStuck != nullptr);
    BOOST_REQUIRE(pStuck->HaveData());
    BOOST_REQUIRE((pStuck->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0);
    BOOST_REQUIRE(!pStuck->IsInvalid());

    const uint256 yHash = MakePrev(0x5e);   // yet another block at H+1
    BOOST_REQUIRE(ctx.block_fetcher->RequestBlockFromPeer(pidA, H + 1, yHash));

    {
        const uint32_t savedStatus = pStuck->nStatus;
        pStuck->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
        g_verbose.store(true);   // the known-invalid site's line is verbose-only
        arm("invalid", pidB, stuck, "Block is permanently invalid", BlockProcessResult::VALIDATION_ERROR, yHash);
        g_verbose.store(savedVerbose);
        pStuck->nStatus = savedStatus;
    }
    {
        Dilithion::g_chainParams->checkpoints.push_back(Dilithion::CCheckpoint(H + 1, active->GetBlockHash()));
        arm("activate", pidB, stuck, "Failed to activate stuck block at height",
            BlockProcessResult::VALIDATION_ERROR, yHash);
        Dilithion::g_chainParams->checkpoints.clear();
    }

    Fold5RequireInWindow("FOLD5_CENSUS", trackerT0);
    ctx.blockchain_db = nullptr;
    g_node_context.headers_chain_invalid.store(savedHci);
}

// The DEP-T tripwire for A-22 (always runs). Exactly one by-height release
// shape must be present in CBlockTracker: the pre-T height-only form (A-22 is
// DEP-T, skipped with that message) or lane T's hash-taking form (A-22 runs
// and is scored). Neither or both means the gate above no longer reads the
// tracker, so the skip could hide a merge ref: this case then FAILS.
BOOST_AUTO_TEST_CASE(a22_dep_t_gate_reads_the_tracker_shape) {
    BOOST_TEST_MESSAGE("A-22 gate: lane T hash-taking by-height release present="
                       << kL1LaneTHashMatchedReleasePresent << ", pre-T height-only release present="
                       << kL1PreTByHeightReleasePresent << "; A-22 is "
                       << (kL1LaneTHashMatchedReleasePresent ? "MEASURED on this tree" : "DEP-T (not measured on this tree)"));
    BOOST_CHECK_MESSAGE(kL1LaneTHashMatchedReleasePresent != kL1PreTByHeightReleasePresent,
        "DEP-T tripwire: CBlockTracker must expose exactly one by-height release shape (hash-taking="
            << kL1LaneTHashMatchedReleasePresent << ", height-only=" << kL1PreTByHeightReleasePresent
            << "); re-anchor the A-22 gate before trusting its skip");
}
// ===== L1 PR-1: v4.5.3 port (end) =====

// ===== L1 PR-1: new arms (begin) =====
// ===== L1 PR-1: gate and ordering arms (A-12, A-20, A-21, A-31, RT-P3) (begin) =====
//
// Lane L1 PR-1, contract v460-port-v453-hardening (APPROVED, D-DIL-2026-09-26-5):
// the body-commitment gate's position, and the order of the persistent effects
// around it in ProcessNewBlock.
//   A-12(a)  A mutated body under an honest DilV header (its coinbase carries a
//            VDF proof the header does not commit to), parent on the active
//            chain, node synced: nothing is released, no header is invalidated,
//            no BLOCK_FAILED_VALID is set, and the sender scores 0.
//   A-12(b)  A mutated coinbase that names a banned MIK: the download tracker is
//            untouched (the ban check, which releases by hash, runs after the
//            gate).
//   RT-P3    During fork recovery, a copied fork-block header with an empty or a
//            mismatched body: nothing released, no header invalidated, no
//            BLOCK_FAILED_VALID, and the fork is not cancelled.
//   A-20(a)  A DIL non-VDF block with an honest header and a mutated coinbase:
//            refused by the gate; the header stays stored and best; the tracker
//            is untouched.
//   A-20(b)  A source-order census of ProcessNewBlock (block_processing.cpp).
//   A-31     A census of every assignment to blockHash in ProcessNewBlock.
//   A-21     Each refusal line lane L1 owns that formats a 32-bit value in hex is
//            byte-identical to the stream hex-manipulator form (lower case, no padding).
// Every tracker-asserting case here is a W cell (contract §3.1): there is no
// clock control, and each case times itself from its first tracker operation to
// its last assertion (Fold5RequireInWindow). Its post-120 s (X) cell is DEP-T and
// is not written here.
//
// The suite is closed and reopened around the includes so that they land at
// global scope. BOOST_AUTO_TEST_SUITE with the same name adds to the same suite.
BOOST_AUTO_TEST_SUITE_END()

#include <consensus/chain_work.h>        // NBitsUsableForWork, SingleHeaderWorkIsWithinBound (premises)
#include <net/headerssync.h>             // HeadersSyncState: the four headers-sync nBits refusal lines
#include <net/iheader_proof_checker.h>   // an always-valid proof checker for those arms
#include <node/block_processing.h>       // BanMIK / UnbanMIK / IsMIKBanned (A-12(b))
#include <node/fork_candidate.h>         // ForkBlock, ForkBlockStatus

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <map>
#include <regex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

BOOST_AUTO_TEST_SUITE(vdf_connect_tests)

namespace {

constexpr size_t kL1gNpos = std::string::npos;

// ---- A-21: the values each refusal line formats --------------------------------
// Every value's digits include a letter, so an upper-case formatter prints a
// different line. kL1gLow also starts with a zero digit, so a zero-padded
// formatter would print a different line too. The expected hex strings are
// literals: the oracle shares no code with the formatter under test.
constexpr uint32_t kL1gForged = 0x1c0abcdeu;        // a valid encoding, not genesisNBits
constexpr const char* kL1gForgedHex = "1c0abcde";
constexpr uint32_t kL1gLow = 0x0a0b0c0du;           // a valid encoding with a leading zero digit
constexpr const char* kL1gLowHex = "a0b0c0d";
constexpr uint32_t kL1gBadEncoding = 0x2a00abcdu;   // exponent 42: an invalid target encoding
constexpr const char* kL1gBadEncodingHex = "2a00abcd";
constexpr const char* kL1gGenesisHex = "1d00ffff";  // DilV / regtest genesisNBits (pinned below)

bool L1gHasHexLetter(const std::string& hex) {
    for (char ch : hex) {
        if (ch >= 'a' && ch <= 'f') return true;
    }
    return false;
}

void L1gRequireA21Premises() {
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->genesisNBits, 0x1d00ffffu);
    uint256 t;
    BOOST_REQUIRE(IsValidPoWTarget(kL1gForged, t));
    BOOST_REQUIRE(IsValidPoWTarget(kL1gLow, t));
    BOOST_REQUIRE(!IsValidPoWTarget(kL1gBadEncoding, t));
    for (const char* h : {kL1gForgedHex, kL1gLowHex, kL1gBadEncodingHex, kL1gGenesisHex}) {
        BOOST_REQUIRE_MESSAGE(L1gHasHexLetter(h), "premise: " << h << " has a hex letter, so an upper-case form differs");
    }
}

// The node's own log lines in `captured` that start with `prefix`. Boost's own
// lines (they carry this file's name) are skipped.
std::vector<std::string> L1gLinesStartingWith(const std::string& captured, const std::string& prefix) {
    std::vector<std::string> out;
    std::istringstream is(captured);
    std::string line;
    while (std::getline(is, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find("vdf_connect_tests.cpp(") != std::string::npos) continue;
        if (line.compare(0, prefix.size(), prefix) == 0) out.push_back(line);
    }
    return out;
}

// A-21: exactly one node line starts with `prefix`, and it is byte-identical to
// `expected`.
void L1gRequireExactLine(const std::string& captured, const std::string& prefix,
                         const std::string& expected, const std::string& what) {
    const std::vector<std::string> lines = L1gLinesStartingWith(captured, prefix);
    const bool one = lines.size() == 1;
    const bool same = one && lines[0] == expected;
    std::cout << "L1G_A21 " << what << " lines=" << lines.size() << " byte_identical=" << same
              << " got=[" << (lines.empty() ? std::string() : lines[0]) << "]" << std::endl;
    BOOST_CHECK_MESSAGE(one, what << ": exactly one line starting with [" << prefix << "]; got " << lines.size());
    BOOST_CHECK_MESSAGE(same, what << ": the line must be byte-identical to [" << expected << "]; got ["
                                   << (lines.empty() ? std::string("<none>") : lines[0]) << "]");
}

// ---- the arrival fixture for the gate arms ------------------------------------
// A synced DilV node: an honest chain 0..H through the real entry point, and a
// real headers manager (the honest headers bulk-loaded), orphan manager, peer
// manager, block fetcher and a fresh tracker, all installed in g_node_context
// for the case and restored after it. No sync coordinator: not in IBD.
struct L1gDilVNode {
    NodeContextGuard ncGuard;
    Fold5TrackerGuard trackerGuard;
    PnbCtxGuard pnbCtxGuard;
    E2ENode n;
    NodeContext& ctx;
    L1gDilVNode(const std::string& tag, int H, const std::array<uint8_t, 20>& miner)
        : n(tag, /*bindGlobalChainstate=*/true), ctx(g_node_context) {
        n.BuildHonest(H, miner);
        ctx.headers_manager = std::make_unique<CHeadersManager>();
        ctx.orphan_manager = std::make_unique<COrphanManager>();
        ctx.peer_manager = std::make_unique<CPeerManager>("");
        ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
        ctx.blockchain_db = &n.db;
        ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    }
    ~L1gDilVNode() { ctx.blockchain_db = nullptr; }
};

// Lower-case hex of a 20-byte identity, as the MIK ban list keys it.
std::string L1gHex20(const std::array<uint8_t, 20>& a) {
    static const char* const kDigits = "0123456789abcdef";
    std::string s;
    for (uint8_t b : a) {
        s += kDigits[b >> 4];
        s += kDigits[b & 0x0f];
    }
    return s;
}

// Bans a MIK for the case and lifts the ban on every exit path.
struct L1gMikBanGuard {
    std::string hex;
    explicit L1gMikBanGuard(const std::string& h) : hex(h) { BanMIK(hex); }
    ~L1gMikBanGuard() { UnbanMIK(hex); }
};

// ---- A-20(b) / A-31: source censuses of ProcessNewBlock ------------------------
//
// LIMIT (contract A-20, P1-10): these read source text and see DIRECT calls,
// tokens and assignments BY NAME only. An effect reached through a helper, a
// callback or a destructor (BlockTrackerGuard's release, for one) is invisible
// here; the behavioural arms observe those through the fixture's DB, index,
// peer score, fetcher and tracker. Comments and string contents are blanked
// first (Fold3StripCommentsAndStrings), so neither can satisfy or trip a rule.

int L1gLine(const std::string& code, size_t pos) {
    const size_t end = std::min(pos, code.size());
    return 1 + static_cast<int>(std::count(code.begin(), code.begin() + static_cast<std::ptrdiff_t>(end), '\n'));
}

std::string L1gAt(const std::string& code, size_t pos) { return "line " + std::to_string(L1gLine(code, pos)); }

// Start offsets of every match of `re` inside [from, to).
std::vector<size_t> L1gFindAll(const std::string& code, size_t from, size_t to, const std::regex& re) {
    std::vector<size_t> out;
    if (from == kL1gNpos || to == kL1gNpos || from >= to || to > code.size()) return out;
    const auto b = code.begin() + static_cast<std::ptrdiff_t>(from);
    const auto e = code.begin() + static_cast<std::ptrdiff_t>(to);
    for (auto it = std::sregex_iterator(b, e, re); it != std::sregex_iterator(); ++it) {
        out.push_back(from + static_cast<size_t>(it->position(0)));
    }
    return out;
}

// The whitespace-collapsed statement that starts at `pos`, through its `;`.
std::string L1gStatementAt(const std::string& code, size_t pos) {
    const size_t semi = code.find(';', pos);
    if (semi == kL1gNpos) return Fold3Collapse(code.substr(pos));
    return Fold3Collapse(code.substr(pos, semi - pos + 1));
}

// The whitespace-collapsed condition of the `if` whose BRACED body is the
// innermost block enclosing `pos`, or "" when that block is not an if body (a
// function body, a bare block, an else, a loop). A brace-less `if (c) x;`
// therefore reads as unconditional: the conservative answer for a census.
std::string L1gEnclosingIfCondition(const std::string& code, size_t floor, size_t pos) {
    int depth = 0;
    size_t open = kL1gNpos;
    for (size_t i = pos; i > floor; --i) {
        const char ch = code[i - 1];
        if (ch == '}') {
            ++depth;
        } else if (ch == '{') {
            if (depth == 0) {
                open = i - 1;
                break;
            }
            --depth;
        }
    }
    if (open == kL1gNpos) return "";
    size_t j = open;
    while (j > 0 && std::isspace(static_cast<unsigned char>(code[j - 1]))) --j;
    if (j == 0 || code[j - 1] != ')') return "";
    const size_t close = j - 1;
    int pd = 0;
    size_t po = kL1gNpos;
    for (size_t k = close + 1; k > 0; --k) {
        const char ch = code[k - 1];
        if (ch == ')') {
            ++pd;
        } else if (ch == '(') {
            if (--pd == 0) {
                po = k - 1;
                break;
            }
        }
    }
    if (po == kL1gNpos) return "";
    size_t m = po;
    while (m > 0 && std::isspace(static_cast<unsigned char>(code[m - 1]))) --m;
    if (m < 2 || code.compare(m - 2, 2, "if") != 0) return "";
    if (m >= 3) {
        const char before = code[m - 3];
        if (std::isalnum(static_cast<unsigned char>(before)) || before == '_') return "";
    }
    return Fold3Collapse(code.substr(po + 1, close - po - 1));
}

// The innermost '{' enclosing `pos` and lying after `floor`, or npos.
size_t L1gEnclosingOpen(const std::string& code, size_t floor, size_t pos) {
    int depth = 0;
    for (size_t i = pos; i > floor + 1; --i) {
        const char ch = code[i - 1];
        if (ch == '}') {
            ++depth;
        } else if (ch == '{') {
            if (depth == 0) return i - 1;
            --depth;
        }
    }
    return kL1gNpos;
}

// Where the statement owning the block that opens at `open` starts: the `if`
// of an `if (...) {` header, else the brace itself.
size_t L1gBlockStatementStart(const std::string& code, size_t open) {
    size_t j = open;
    while (j > 0 && std::isspace(static_cast<unsigned char>(code[j - 1]))) --j;
    if (j == 0 || code[j - 1] != ')') return open;
    int pd = 0;
    for (size_t k = j; k > 0; --k) {
        const char ch = code[k - 1];
        if (ch == ')') {
            ++pd;
        } else if (ch == '(') {
            if (--pd == 0) {
                size_t m = k - 1;
                while (m > 0 && std::isspace(static_cast<unsigned char>(code[m - 1]))) --m;
                if (m >= 2 && code.compare(m - 2, 2, "if") == 0 &&
                    (m < 3 || !(std::isalnum(static_cast<unsigned char>(code[m - 3])) || code[m - 3] == '_'))) {
                    return m - 2;
                }
                return open;
            }
        }
    }
    return open;
}

struct L1gCensus {
    std::vector<std::string> violations;   // each "[tag] detail"
    std::vector<std::string> notes;        // the census lines, for the log
    size_t hciWriters{0};
    bool Clean() const { return violations.empty(); }
    bool Has(const std::string& tag) const {
        const std::string key = "[" + tag + "]";
        for (const auto& v : violations) {
            if (v.compare(0, key.size(), key) == 0) return true;
        }
        return false;
    }
    std::string Summary() const {
        std::ostringstream o;
        o << "violations=" << violations.size();
        for (const auto& n : notes) o << "\n    NOTE " << n;
        for (const auto& v : violations) o << "\n    VIOLATION " << v;
        return o.str();
    }
};

// The stripped text and ProcessNewBlock's body [open brace, close brace] in it.
struct L1gSource {
    std::string code;
    std::pair<size_t, size_t> fn{kL1gNpos, kL1gNpos};
};

L1gSource L1gLoad(const std::string& raw, L1gCensus& c) {
    L1gSource s;
    static const std::regex kRawString(R"(\bR"[^"(\s]*\()");
    if (std::regex_search(raw, kRawString)) {
        c.violations.push_back("[raw-string] a raw string literal: comments and strings cannot be blanked reliably");
    }
    s.code = Fold3StripCommentsAndStrings(raw);
    const std::string sig = "static BlockProcessResult ProcessNewBlockImpl(";
    const size_t first = s.code.find(sig);
    if (first == kL1gNpos) {
        c.violations.push_back("[no-function] the ProcessNewBlock definition was not found");
        return s;
    }
    if (s.code.find(sig, first + 1) != kL1gNpos) {
        c.violations.push_back("[ambiguous-function] more than one ProcessNewBlock definition");
    }
    s.fn = Fold3BodyOf(s.code, sig);
    if (s.fn.first == kL1gNpos || s.fn.second == kL1gNpos) {
        c.violations.push_back("[no-function] ProcessNewBlock's body could not be delimited");
    }
    return s;
}

// Writes to g_node_context.headers_chain_invalid (S-02's census line).
const std::regex& L1gHciWriter() {
    static const std::regex k(
        R"(\bheaders_chain_invalid\s*(?:\.\s*(?:store|exchange|compare_exchange_weak|compare_exchange_strong|fetch_add|fetch_sub|fetch_and|fetch_or|fetch_xor)\s*\(|=(?!=)))");
    return k;
}

struct L1gToken {
    const char* name;
    std::regex re;
};

// The effects no code may reach, by name, before the body-commitment gate.
const std::vector<L1gToken>& L1gEffectTokens() {
    static const std::vector<L1gToken> k = {
        {"InvalidateHeader", std::regex(R"(\bInvalidateHeader\b)")},
        {"MarkBlockReceived", std::regex(R"(\bMarkBlockReceived\b)")},
        {"OnBlockReceived", std::regex(R"(\bOnBlockReceived\b)")},
        {"Misbehaving", std::regex(R"(\bMisbehaving\b)")},
        {"WriteBlock", std::regex(R"(\bWriteBlock\b)")},
        {"WriteBlockIndex", std::regex(R"(\bWriteBlockIndex\b)")},
        {"BLOCK_FAILED_VALID", std::regex(R"(\bBLOCK_FAILED_VALID\b)")},
        // Amendment L1-D: the stored-bytes protocol's entry points.
        {"StoreCommittingBlockBytes", std::regex(R"(\bStoreCommittingBlockBytes\b)")},
        {"EvictFailingReFeed", std::regex(R"(\bEvictFailingReFeed\b)")},
    };
    return k;
}

// A-20(b). Over `raw` (a block_processing.cpp text):
//  (1) no effect token (L1gEffectTokens) lies in ProcessNewBlock before the
//      first BlockBodyCommitsToHeader(block, ...) call, the gate;
//  (2) CheckNoDoubleSpends appears nowhere in the file except inside PHASE 5's
//      orphan branch (`if (pblockIndex->pprev == nullptr) { ... }`); this covers
//      ProcessNewBlock before that branch and the gate and stored-twin helpers
//      (contract A-16, S-06);
//  (3) every stamp clear (ReconsiderBlockImpl, or ClearStampOfRemovedBytes
//      since Amendment L1-D) in ProcessNewBlock, in EvictFailingReFeed and in
//      StoreCommittingBlockBytes (the census follows the call into the
//      protocol's two acting functions) is governed by a byte change in its
//      nearest enclosing block (an if body counted with its condition; for the
//      two functions, their body) that changes stored bytes, and that byte
//      change comes FIRST: EraseBlock for EVICT, WriteBlock for REPAIR, exactly
//      one of each (A-27 write order);
//  (4) the file has no headers_chain_invalid writer (S-02);
//  (5) (L1-D) ClearStampOfRemovedBytes is called only from EvictFailingReFeed,
//      StoreCommittingBlockBytes, SettleOwedClearForHash and
//      RetryOwedStampClears, and ReconsiderBlockImpl only from ProcessNewBlock
//      (the pre-L1-D shape) or ClearStampOfRemovedBytes: no stamp clear
//      outside the protocol;
//  (6) (L1-D) in EvictFailingReFeed and StoreCommittingBlockBytes, a
//      CChainState::MainLockGuard and then the block-bytes lock_guard are
//      declared in the function's outermost block, before its byte change:
//      the judgement, the byte change and the index changes are one section
//      under cs_main and then the bytes lock.
L1gCensus L1gGateOrderCensus(const std::string& raw) {
    L1gCensus c;
    const L1gSource s = L1gLoad(raw, c);
    const std::string& code = s.code;
    c.hciWriters = L1gFindAll(code, 0, code.size(), L1gHciWriter()).size();
    if (c.hciWriters != 0) {
        c.violations.push_back("[s02-headers-chain-invalid-writer] " + std::to_string(c.hciWriters) +
                               " writer(s) of headers_chain_invalid in this file");
    }
    c.notes.push_back("clause 4 (S-02): headers_chain_invalid writers in this file: " + std::to_string(c.hciWriters));
    if (s.fn.first == kL1gNpos || s.fn.second == kL1gNpos) return c;
    const size_t fb = s.fn.first, fe = s.fn.second;

    // (1)
    static const std::regex kGate(R"(\bBlockBodyCommitsToHeader\s*\(\s*block\s*,)");
    const std::vector<size_t> gates = L1gFindAll(code, fb, fe, kGate);
    if (gates.empty()) {
        c.violations.push_back("[no-gate] ProcessNewBlock has no BlockBodyCommitsToHeader(block, ...) call");
    } else {
        const size_t gate = gates.front();
        size_t before = 0;
        for (const L1gToken& t : L1gEffectTokens()) {
            for (size_t p : L1gFindAll(code, fb, gate, t.re)) {
                ++before;
                c.violations.push_back(std::string("[before-gate:") + t.name + "] " + L1gAt(code, p) +
                                       " precedes the gate at " + L1gAt(code, gate));
            }
        }
        c.notes.push_back("clause 1: the gate is at " + L1gAt(code, gate) + "; effect tokens before it: " +
                          std::to_string(before));
    }
    if (Fold3BodyOf(code, "static bool BlockBodyCommitsToHeader(").first == kL1gNpos) {
        c.violations.push_back("[no-gate-helper] static bool BlockBodyCommitsToHeader( not found");
    }

    // (2)
    static const std::regex kOrphan(R"(\bif\s*\(\s*pblockIndex\s*->\s*pprev\s*==\s*nullptr\s*\))");
    const std::vector<size_t> orphans = L1gFindAll(code, fb, fe, kOrphan);
    std::pair<size_t, size_t> orphanBody{kL1gNpos, kL1gNpos};
    if (orphans.size() != 1) {
        c.violations.push_back("[orphan-branch] expected one `if (pblockIndex->pprev == nullptr)` in ProcessNewBlock; found " +
                               std::to_string(orphans.size()));
    } else {
        const size_t condOpen = code.find('(', orphans.front());
        const size_t condClose = Fold3MatchingClose(code, condOpen, '(', ')');
        if (condClose != kL1gNpos) orphanBody = Fold3IfBody(code, condClose);
        if (orphanBody.first == kL1gNpos || orphanBody.second == kL1gNpos) {
            c.violations.push_back("[orphan-branch] its body could not be delimited");
        }
    }
    static const std::regex kDoubleSpend(R"(\bCheckNoDoubleSpends\b)");
    size_t inOrphan = 0, outside = 0;
    for (size_t p : L1gFindAll(code, 0, code.size(), kDoubleSpend)) {
        if (orphanBody.first != kL1gNpos && orphanBody.second != kL1gNpos && p >= orphanBody.first &&
            p < orphanBody.second) {
            ++inOrphan;
            continue;
        }
        ++outside;
        c.violations.push_back("[double-spend-outside-orphan-branch] " + L1gAt(code, p) +
                               ": CheckNoDoubleSpends outside PHASE 5's orphan branch");
    }
    c.notes.push_back("clause 2: CheckNoDoubleSpends inside the orphan branch: " + std::to_string(inOrphan) +
                      "; anywhere else in the file: " + std::to_string(outside));

    // (3) Anchor-free: for each ReconsiderBlockImpl call, the nearest block that
    // encloses it inside ProcessNewBlock (an if body counted with its
    // condition) and that changes stored bytes (EraseBlock / WriteBlock) must
    // change them BEFORE the call. The first such byte change names the block:
    // EraseBlock = EVICT, WriteBlock = REPAIR; exactly one of each.
    static const std::regex kReconsider(R"(\b(?:ReconsiderBlockImpl|ClearStampOfRemovedBytes)\s*\()");
    static const std::regex kByteOp(R"(\b(?:EraseBlock|WriteBlock)\s*\()");
    int evict = 0, repair = 0;
    // The scanned bodies: ProcessNewBlock (floor: its body, which is never
    // itself the governing block) and the protocol's two acting functions
    // (floor: one before their body, so the body can govern).
    struct L1gScan { size_t floor, from, to; };
    std::vector<L1gScan> scans{{fb, fb, fe}};
    for (const char* sig : {"void EvictFailingReFeed(", "StoredBytesAction StoreCommittingBlockBytes("}) {
        const std::pair<size_t, size_t> body = Fold3BodyOf(code, sig);
        if (body.first != kL1gNpos && body.second != kL1gNpos && body.first > 0) {
            scans.push_back({body.first - 1, body.first, body.second});
        }
    }
    std::vector<std::pair<size_t, size_t>> scanCalls;  // (call, floor)
    for (const L1gScan& sc : scans) {
        for (size_t r : L1gFindAll(code, sc.from, sc.to, kReconsider)) scanCalls.push_back({r, sc.floor});
    }
    for (const auto& rc : scanCalls) {
        const size_t r = rc.first;
        const size_t floor = rc.second;
        size_t lo = kL1gNpos, hi = kL1gNpos;
        size_t cursor = r;
        for (;;) {
            const size_t open = L1gEnclosingOpen(code, floor, cursor);
            if (open == kL1gNpos) break;
            const size_t close = Fold3MatchingClose(code, open, '{', '}');
            if (close == kL1gNpos) break;
            const size_t start = L1gBlockStatementStart(code, open);
            if (!L1gFindAll(code, start, close, kByteOp).empty()) {
                lo = start;
                hi = close;
                break;
            }
            cursor = open;
        }
        if (lo == kL1gNpos) {
            c.violations.push_back("[reconsider-without-byte-change] " + L1gAt(code, r) +
                                   ": no enclosing block inside ProcessNewBlock changes stored bytes");
            continue;
        }
        const size_t first = L1gFindAll(code, lo, hi, kByteOp).front();
        const bool isErase = code.compare(first, 10, "EraseBlock") == 0;
        const std::string kind = isErase ? "evict" : "repair";
        const char* opName = isErase ? "EraseBlock" : "WriteBlock";
        if (isErase) ++evict; else ++repair;
        if (first > r) {
            c.violations.push_back("[" + kind + "-order] " + L1gAt(code, r) + ": ReconsiderBlockImpl precedes the " +
                                   opName + " at " + L1gAt(code, first));
        }
        c.notes.push_back("clause 3: " + kind + ": " + opName + " at " + L1gAt(code, first) +
                          ", ReconsiderBlockImpl at " + L1gAt(code, r));
    }
    if (evict != 1) {
        c.violations.push_back("[evict-block-count] expected one ReconsiderBlockImpl governed by an EraseBlock (EVICT); found " +
                               std::to_string(evict));
    }
    if (repair != 1) {
        c.violations.push_back("[repair-block-count] expected one ReconsiderBlockImpl governed by a WriteBlock (REPAIR); found " +
                               std::to_string(repair));
    }

    // (5) No stamp clear outside the protocol.
    {
        struct Allowed { const char* sig; bool clearStamp; bool reconsider; };
        const Allowed allowed[] = {
            {"static BlockProcessResult ProcessNewBlockImpl(", true, true},
            {"void EvictFailingReFeed(", true, false},
            {"StoredBytesAction StoreCommittingBlockBytes(", true, false},
            {"static bool SettleOwedClearForHash(", true, false},
            {"static void RetryOwedStampClears(", true, false},
            {"static bool ClearStampOfRemovedBytes(", false, true},
        };
        static const std::regex kClear(R"(\bClearStampOfRemovedBytes\s*\()");
        static const std::regex kRecon(R"(\bReconsiderBlockImpl\s*\()");
        const size_t clearDef = code.find("static bool ClearStampOfRemovedBytes(");
        auto inAllowed = [&](size_t pos, bool isClear) {
            for (const Allowed& a : allowed) {
                if (isClear ? !a.clearStamp : !a.reconsider) continue;
                const std::pair<size_t, size_t> body = Fold3BodyOf(code, a.sig);
                if (body.first != kL1gNpos && body.second != kL1gNpos && pos > body.first && pos < body.second) return true;
            }
            return false;
        };
        size_t nClear = 0, nRecon = 0;
        for (size_t pos : L1gFindAll(code, 0, code.size(), kClear)) {
            if (clearDef != kL1gNpos && pos == clearDef + std::string("static bool ").size()) continue;  // the definition
            ++nClear;
            if (!inAllowed(pos, true)) {
                c.violations.push_back("[stamp-clear-outside-protocol] " + L1gAt(code, pos) +
                                       ": ClearStampOfRemovedBytes outside the stored-bytes protocol");
            }
        }
        for (size_t pos : L1gFindAll(code, 0, code.size(), kRecon)) {
            ++nRecon;
            if (!inAllowed(pos, false)) {
                c.violations.push_back("[stamp-clear-outside-protocol] " + L1gAt(code, pos) +
                                       ": ReconsiderBlockImpl outside the stored-bytes protocol");
            }
        }
        c.notes.push_back("clause 5: ClearStampOfRemovedBytes calls " + std::to_string(nClear) +
                          ", ReconsiderBlockImpl calls " + std::to_string(nRecon));
    }

    // (6) The acting functions hold cs_main and then the bytes lock, in their
    // outermost block, before their byte change.
    for (const char* sig : {"void EvictFailingReFeed(", "StoredBytesAction StoreCommittingBlockBytes("}) {
        const std::pair<size_t, size_t> body = Fold3BodyOf(code, sig);
        if (body.first == kL1gNpos || body.second == kL1gNpos) continue;  // the pre-L1-D shape has neither
        static const std::regex kMain(R"(\bCChainState\s*::\s*MainLockGuard\s+\w+\s*[({])");
        static const std::regex kBytes(R"(\bstd::lock_guard\s*<\s*std::mutex\s*>\s+\w+\s*[({]\s*g_block_bytes_mutex\s*[)}])");
        const std::vector<size_t> mains = L1gFindAll(code, body.first, body.second, kMain);
        const std::vector<size_t> bytesLocks = L1gFindAll(code, body.first, body.second, kBytes);
        const std::vector<size_t> ops = L1gFindAll(code, body.first, body.second, kByteOp);
        auto outermost = [&](size_t pos) { return L1gEnclosingOpen(code, body.first - 1, pos) == body.first; };
        const bool ok = mains.size() == 1 && bytesLocks.size() == 1 && ops.size() == 1 && outermost(mains[0]) &&
                        outermost(bytesLocks[0]) && mains[0] < bytesLocks[0] && bytesLocks[0] < ops[0];
        c.notes.push_back(std::string("clause 6: ") + sig + " MainLockGuard=" + std::to_string(mains.size()) +
                          " bytes lock=" + std::to_string(bytesLocks.size()) + " byte changes=" + std::to_string(ops.size()));
        if (!ok) {
            c.violations.push_back(std::string("[section-lock] ") + sig +
                                   " does not hold cs_main and then the bytes lock, in its outermost block, "
                                   "before its one byte change");
        }
    }
    return c;
}

// A-31. Every assignment to blockHash in ProcessNewBlock is one of:
//   * `blockHash = *precomputed_hash;` inside `if (ctx.headers_manager &&
//     ctx.headers_manager->GetHeader(*precomputed_hash, storedHeader) &&
//     StoredHeaderIsThisBlock(storedHeader, block)) { ... }` (A-17);
//   * `blockHash = byHeightHash;` inside `if (sameHeader) { ... }`, where every
//     assignment to sameHeader is `false` or
//     `StoredHeaderIsThisBlock(storedHeader, block)` inside
//     `if (ctx.headers_manager->GetHeader(byHeightHash, storedHeader))` (A-18);
//   * `blockHash = block.GetHash();`.
// Also: no swap, address-of, member write or raw copy of blockHash by name, and
// StoredHeaderIsThisBlock compares all eight header fields.
L1gCensus L1gHashAdoptionCensus(const std::string& raw) {
    L1gCensus c;
    const L1gSource s = L1gLoad(raw, c);
    const std::string& code = s.code;
    if (s.fn.first == kL1gNpos || s.fn.second == kL1gNpos) return c;
    const size_t fb = s.fn.first, fe = s.fn.second;

    static const std::string kPrecomputedCond =
        "ctx.headers_manager && ctx.headers_manager->GetHeader(*precomputed_hash, storedHeader) && "
        "StoredHeaderIsThisBlock(storedHeader, block)";
    static const std::regex kAssign(R"(\bblockHash\s*=(?!=))");
    int pre = 0, byHeight = 0, own = 0;
    for (size_t p : L1gFindAll(code, fb, fe, kAssign)) {
        const std::string stmt = L1gStatementAt(code, p);
        const std::string cond = L1gEnclosingIfCondition(code, fb, p);
        if (stmt == "blockHash = block.GetHash();") {
            ++own;
        } else if (stmt == "blockHash = *precomputed_hash;" && cond == kPrecomputedCond) {
            ++pre;
        } else if (stmt == "blockHash = byHeightHash;" && cond == "sameHeader") {
            ++byHeight;
        } else {
            c.violations.push_back("[unchecked-adoption] " + L1gAt(code, p) + ": '" + stmt + "' under if (" + cond + ")");
        }
    }
    c.notes.push_back("assignments: checked precomputed " + std::to_string(pre) + ", checked by-height " +
                      std::to_string(byHeight) + ", own hash " + std::to_string(own));

    static const std::vector<std::pair<std::string, std::regex>> kOther = {
        {"swap", std::regex(R"(\bswap\s*\(\s*blockHash\b)")},
        {"address-of", std::regex(R"((?:^|[^&\w])&\s*blockHash\b)")},
        {"member-write", std::regex(R"(\bblockHash\s*\.\s*(?:SetHex|SetNull|data)\b)")},
        {"raw-copy", std::regex(R"(\bmem(?:cpy|set|move)\s*\(\s*&?\s*blockHash\b)")},
    };
    for (const auto& o : kOther) {
        for (size_t p : L1gFindAll(code, fb, fe, o.second)) {
            c.violations.push_back("[other-writer:" + o.first + "] " + L1gAt(code, p) + ": blockHash written other than by assignment");
        }
    }

    static const std::regex kSame(R"(\bsameHeader\s*=(?!=))");
    for (size_t p : L1gFindAll(code, fb, fe, kSame)) {
        const std::string stmt = L1gStatementAt(code, p);
        const std::string cond = L1gEnclosingIfCondition(code, fb, p);
        if (stmt == "sameHeader = false;") continue;
        if (stmt == "sameHeader = StoredHeaderIsThisBlock(storedHeader, block);" &&
            cond == "ctx.headers_manager->GetHeader(byHeightHash, storedHeader)") {
            continue;
        }
        c.violations.push_back("[by-height-predicate] " + L1gAt(code, p) + ": '" + stmt + "' under if (" + cond + ")");
    }

    const std::pair<size_t, size_t> pred = Fold3BodyOf(code, "static bool StoredHeaderIsThisBlock(");
    if (pred.first == kL1gNpos || pred.second == kL1gNpos) {
        c.violations.push_back("[no-identity-predicate] static bool StoredHeaderIsThisBlock( not found");
    } else {
        for (const char* f : {"nVersion", "hashPrevBlock", "hashMerkleRoot", "nTime", "nBits", "nNonce", "vdfOutput",
                              "vdfProofHash"}) {
            const std::regex re(std::string(R"(\bstored\s*\.\s*)") + f + R"(\s*==\s*block\s*\.\s*)" + f + R"(\b)");
            if (L1gFindAll(code, pred.first, pred.second, re).empty()) {
                c.violations.push_back(std::string("[identity-predicate-field] StoredHeaderIsThisBlock does not compare ") + f);
            }
        }
    }
    return c;
}

// A minimal, clean ProcessNewBlock in the shape of the L1 code, for the census
// controls. The /*...*/ markers are injection points (comments: blanked, so
// they never count).
const char* const kL1gFxHead = R"FX(
static bool StoredHeaderIsThisBlock(const CBlockHeader& stored, const CBlock& block)
{
    return stored.nVersion      == block.nVersion
        && stored.hashPrevBlock  == block.hashPrevBlock
        && stored.hashMerkleRoot == block.hashMerkleRoot
        && stored.nTime          == block.nTime
        && stored.nBits          == block.nBits
        && stored.nNonce         == block.nNonce
        && stored.vdfOutput      == block.vdfOutput
        && stored.vdfProofHash   == block.vdfProofHash;
}
static bool BlockBodyCommitsToHeader(const CBlock& block, std::string& error, uint8_t& rejectCode)
{
    CBlockValidator validator;
    std::vector<CTransactionRef> transactions;
    if (!validator.DeserializeBlockTransactions(block, transactions, error)) {
        return false;
    }
    if (!validator.VerifyMerkleRoot(block, transactions, error)) {
        return false;
    }
    if (!validator.CheckNoDuplicateTransactions(transactions, error)) {
        return false;
    }
    /*GATE_PREDICATE_TAIL*/
    return true;
}
static bool StoredBytesAreNotThisBlock(CBlockchainDB& db, const uint256& hash, const CBlock& block,
                                       const CBlockIndex* pidx)
{
    CBlock stored;
    if (!db.ReadBlock(hash, stored)) {
        return true;
    }
    std::string storedErr;
    uint8_t storedCode = 0;
    return !BlockBodyCommitsToHeader(stored, storedErr, storedCode);
}
static BlockProcessResult ProcessNewBlockImpl(NodeContext& ctx, CBlockchainDB& db, int peer_id, const CBlock& block,
                                   const uint256* precomputed_hash)
{
    uint256 blockHash;
    if (precomputed_hash && !precomputed_hash->IsNull()) {
        CBlockHeader storedHeader;
        if (ctx.headers_manager && ctx.headers_manager->GetHeader(*precomputed_hash, storedHeader) &&
            StoredHeaderIsThisBlock(storedHeader, block)) {
            blockHash = *precomputed_hash;
        }
    } else if (ctx.headers_manager) {
        const uint256 byHeightHash = ctx.headers_manager->GetRandomXHashAtHeight(expectedHeight);
        if (!byHeightHash.IsNull()) {
            CBlockHeader storedHeader;
            bool sameHeader = false;
            if (ctx.headers_manager->GetHeader(byHeightHash, storedHeader)) {
                sameHeader = StoredHeaderIsThisBlock(storedHeader, block);
            }
            /*BY_HEIGHT_BEFORE_CHECK*/
            if (sameHeader) {
                blockHash = byHeightHash;
            }
        }
    }
    /*BEFORE_FALLBACK*/
    if (blockHash.IsNull()) {
        blockHash = block.GetHash();
    }
    /*BEFORE_GATE*/
    {
        std::string bodyError;
        uint8_t bodyRejectCode = 0;
        if (!BlockBodyCommitsToHeader(block, bodyError, bodyRejectCode)) {
            CBlockIndex* pidxStored = g_chainstate.GetBlockIndex(blockHash);
            if (StoredBytesAreNotThisBlock(db, blockHash, block, pidxStored)) {
)FX";
const char* const kL1gFxEvict = R"FX(                if (db.EraseBlock(blockHash)) {
                    pidxStored->nStatus &= ~CBlockIndex::BLOCK_HAVE_DATA;
                    if (pidxStored->IsInvalid()) {
                        g_chainstate.ReconsiderBlockImpl(blockHash);
                    }
                    db.WriteBlockIndex(blockHash, *pidxStored);
                }
)FX";
const char* const kL1gFxEvictSwapped = R"FX(                if (pidxStored->IsInvalid()) {
                    g_chainstate.ReconsiderBlockImpl(blockHash);
                }
                if (db.EraseBlock(blockHash)) {
                    pidxStored->nStatus &= ~CBlockIndex::BLOCK_HAVE_DATA;
                    db.WriteBlockIndex(blockHash, *pidxStored);
                }
)FX";
const char* const kL1gFxAfterEvict = R"FX(            }
            return BlockProcessResult::VALIDATION_ERROR;
        }
    }
)FX";
const char* const kL1gFxBan = R"FX(    if (IsBannedMik(block)) {
        if (peer_id >= 0 && ctx.block_fetcher) {
            ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
        }
        return BlockProcessResult::VALIDATION_ERROR;
    }
)FX";
const char* const kL1gFxMiddle = R"FX(    BlockTrackerGuard tracker_guard{ctx, peer_id, blockHash};
    if (NoWork(block)) {
        if (ctx.headers_manager) {
            ctx.headers_manager->InvalidateHeader(blockHash);
        }
        if (ctx.peer_manager) {
            ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::INVALID_BLOCK_POW);
        }
        if (CBlockIndex* p = g_chainstate.GetBlockIndex(blockHash)) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            db.WriteBlockIndex(blockHash, *p);
        }
        tracker_guard.released = true;
        ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
        ctx.block_fetcher->OnBlockReceived(peer_id, 1, blockHash);
        return BlockProcessResult::INVALID_POW;
    }
    /*BEFORE_REPAIR*/
    {
        CBlockIndex* pidxStored = g_chainstate.GetBlockIndex(blockHash);
        if (StoredBytesAreNotThisBlock(db, blockHash, block, pidxStored)) {
)FX";
const char* const kL1gFxRepair = R"FX(            if (!db.WriteBlock(blockHash, block)) {
                return BlockProcessResult::DB_ERROR;
            }
            if (pidxStored->IsInvalid()) {
                g_chainstate.ReconsiderBlockImpl(blockHash);
            }
)FX";
const char* const kL1gFxRepairSwapped = R"FX(            if (pidxStored->IsInvalid()) {
                g_chainstate.ReconsiderBlockImpl(blockHash);
            }
            if (!db.WriteBlock(blockHash, block)) {
                return BlockProcessResult::DB_ERROR;
            }
)FX";
const char* const kL1gFxTail = R"FX(            db.WriteBlockIndex(blockHash, *pidxStored);
        }
    }
    if (!db.WriteBlock(blockHash, block)) {
        return BlockProcessResult::DB_ERROR;
    }
    auto pblockIndex = std::make_unique<CBlockIndex>(block);
    pblockIndex->pprev = g_chainstate.GetBlockIndex(block.hashPrevBlock);
    if (pblockIndex->pprev == nullptr) {
        CBlockValidator validator;
        std::vector<CTransactionRef> transactions;
        std::string validationError;
        if (!validator.CheckNoDoubleSpends(transactions, validationError)) {
            if (ctx.peer_manager) {
                ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::DOUBLE_SPEND_IN_BLOCK);
            }
            return BlockProcessResult::VALIDATION_ERROR;
        }
        return BlockProcessResult::ORPHAN;
    }
    db.WriteBlockIndex(blockHash, *pblockIndex);
    return BlockProcessResult::ACCEPTED;
}
)FX";

// The fixture, optionally in one of the mutant shapes: EVICT's erase after its
// reconsider (M42), REPAIR's write after its reconsider (M42), or the MIK ban
// ahead of the gate (M16).
std::string L1gFixture(bool evictSwapped = false, bool repairSwapped = false, bool banFirst = false) {
    std::string head = kL1gFxHead;
    if (banFirst) head = Fold3ReplaceOnce(head, "    /*BEFORE_GATE*/\n", std::string(kL1gFxBan) + "    /*BEFORE_GATE*/\n");
    return head + (evictSwapped ? kL1gFxEvictSwapped : kL1gFxEvict) + kL1gFxAfterEvict +
           (banFirst ? "" : kL1gFxBan) + kL1gFxMiddle + (repairSwapped ? kL1gFxRepairSwapped : kL1gFxRepair) +
           kL1gFxTail;
}

// block_processing.cpp from the source tree (the case FAILS if it is not found).
std::string L1gReadSource(const std::string& rel) {
    namespace fs = std::filesystem;
    const fs::path root = Fold3FindSourceRoot();
    BOOST_REQUIRE_MESSAGE(!root.empty(),
        "could not find src/net/headers_manager.cpp from the cwd or the test binary's directory; "
        "run test_dilithion from the repository root");
    const fs::path p = root / fs::path(rel);
    BOOST_REQUIRE_MESSAGE(fs::exists(p), rel << " not found under " << root.string());
    const std::string raw = Fold3ReadFile(p);
    BOOST_REQUIRE_MESSAGE(raw.size() > 1000, rel << " is empty or truncated (" << raw.size() << " bytes)");
    return raw;
}

// The source text with `insert` placed before the one occurrence of `anchor`;
// empty (and a failed check) when the anchor does not occur exactly once.
std::string L1gInsertBefore(const std::string& raw, const std::string& anchor, const std::string& insert) {
    const size_t at = raw.find(anchor);
    const bool once = at != kL1gNpos && raw.find(anchor, at + 1) == kL1gNpos;
    BOOST_CHECK_MESSAGE(once, "control setup: the anchor must occur exactly once in the real file: " << anchor);
    if (!once) return std::string();
    std::string s = raw;
    s.insert(at, insert);
    return s;
}

// ---- headers-sync (A-21) --------------------------------------------------------

// Accepts every proof, so the only thing that can refuse a header is the nBits
// rule whose line is under test.
class L1gAlwaysValidChecker final : public ::dilithion::net::IHeaderProofChecker {
public:
    bool CheckHeaderProof(const CBlockHeader&) const override { return true; }
    uint256 ChainWorkContribution(const CBlockHeader& h) const override {
        return ::dilithion::consensus::ComputeChainWork(h.nBits);
    }
    bool ChainWorkGreaterThan(const uint256& a, const uint256& b) const override {
        for (int i = 31; i >= 0; --i) {
            if (a.data[i] > b.data[i]) return true;
            if (a.data[i] < b.data[i]) return false;
        }
        return false;
    }
};

// A VDF-version header (its hash is SHA3: no RandomX VM needed).
CBlockHeader L1gSyncHeader(uint32_t nBits, const uint256& prev) {
    CBlockHeader h;
    h.nVersion = CBlockHeader::VDF_VERSION;
    h.nBits = nBits;
    h.nTime = 1700000000;
    h.nNonce = 0;
    h.hashPrevBlock = prev;
    std::memset(h.vdfProofHash.data, 0x42, 32);
    std::memset(h.vdfOutput.data, 0x37, 32);
    return h;
}

// 1,000 units of work(0x1d00ffff): one honest header stays within the bound.
uint256 L1gSyncThreshold() {
    uint256 t;
    for (int i = 0; i < 1000; ++i) {
        t = ::dilithion::consensus::AddChainWork(t, ::dilithion::consensus::ComputeChainWork(0x1d00ffffu));
    }
    return t;
}

}  // namespace

// A-12(a). Peer A is asked for the honest block X at H+1 (parent: the active
// tip; the node is synced). Peer B sends X's HEADER with a body whose coinbase
// carries a genuine proof for a different challenge: the header's VDF fields do
// not commit to it, and neither does the merkle root. Two variants: X not
// indexed, and X indexed header-only (the state an EVICT leaves), where a
// failure stamp would land.
// Head: refused by the body gate. Nothing is released (A's request stays
// tracked against A, B is not credited), no header is invalidated (X's header
// is stored, not rejected, still best), no BLOCK_FAILED_VALID in memory or on
// disk, nothing stored, B scores 0. Control: X from A connects.
// e18 (expected): the VDF arrival preflight refuses it: InvalidateHeader(X),
// BLOCK_FAILED_VALID on an indexed X (written to disk), Misbehaving(100), and
// the request is released by hash.
BOOST_FIXTURE_TEST_CASE(l1_gate_a12a_mutated_vdf_body_under_honest_header_changes_nothing, DilVParamsViolationFixture) {
    std::array<uint8_t, 20> miner;
    miner.fill(0x11);
    const int H = 3;
    for (bool headerIndexed : {false, true}) {
        const std::string tag = headerIndexed ? "indexed" : "not_indexed";
        E2EArrivalPreconditions();
        E2ELogCapture log;
        L1gDilVNode node("l1g_a12a_" + tag, H, miner);
        NodeContext& ctx = node.ctx;
        E2ENode& n = node.n;
        CHeadersManager& hm = *ctx.headers_manager;
        CPeerManager& pm = *ctx.peer_manager;
        CBlockTracker& tr = *g_node_context.block_tracker;
        std::string ipA, ipB;
        const int pidA = Fold5AddPeer(pm, 0x0A141F01, ipA);
        const int pidB = Fold5AddPeer(pm, 0x0A141F02, ipB);

        CBlockIndex* tip = n.honest[H];
        const uint256 tipHash = tip->GetBlockHash();
        const uint32_t bits = Dilithion::g_chainParams->genesisNBits;
        const CBlock X = E2EMakeTaxedBlock(tipHash, H + 1, miner, bits);
        const uint256 xHash = X.GetHash();
        hm.OnBlockActivated(X, xHash);
        BOOST_REQUIRE(hm.GetBestHeaderHash() == xHash);

        vdf::VDFResult other = ComputeHonest(MakePrev(0x78), H + 1, miner);
        const CBlock otherBody = E2EMakeTaxedBlock(tipHash, H + 1, miner, bits, &other);
        CBlock M = X;
        M.vtx = otherBody.vtx;
        BOOST_REQUIRE(M.SerializeHeader() == X.SerializeHeader());
        BOOST_REQUIRE(M.vtx != X.vtx);
        BOOST_REQUIRE_MESSAGE(!Fold3BodyGatePasses(M), "premise: M's body does not commit to X's header");
        {
            std::string e1, e2;
            BOOST_REQUIRE_MESSAGE(VdfGatePasses(X, H + 1, tipHash, false, e1), "premise: X's own proof verifies: " << e1);
            BOOST_REQUIRE_MESSAGE(!VdfGatePasses(M, H + 1, tipHash, false, e2),
                                  "premise: M's coinbase proof does not match X's header");
        }

        if (headerIndexed) {
            auto idx = std::make_unique<CBlockIndex>(X);
            idx->phashBlock = xHash;
            idx->pprev = tip;
            idx->nHeight = H + 1;
            idx->nStatus = CBlockIndex::BLOCK_VALID_HEADER;
            idx->BuildChainWork();
            BOOST_REQUIRE(n.db.WriteBlockIndex(xHash, *idx));
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(xHash, std::move(idx)));
        }
        const uint32_t memBefore = Fold2MemStatus(xHash);
        const uint32_t diskBefore = E2EPersistedStatusReload(n.db, xHash);

        const auto trackerT0 = std::chrono::steady_clock::now();
        BOOST_REQUIRE(ctx.block_fetcher->RequestBlockFromPeer(pidA, H + 1, xHash));
        BOOST_REQUIRE_EQUAL(Fold5PeerAt(H + 1), pidA);
        const Fold5Stats a0 = Fold5Snap(pm, pidA);
        const Fold5Stats b0 = Fold5Snap(pm, pidB);

        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, pidB, M);
        const std::string l = log.Since(mark);
        const bool aTracked = tr.GetHeightForHash(xHash) == H + 1 && Fold5PeerAt(H + 1) == pidA && tr.GetTotalInFlight() == 1;
        const bool headerKept = hm.HaveHeader(xHash) && !hm.IsHashRejected(xHash) && hm.GetBestHeaderHash() == xHash;
        const uint32_t memAfter = Fold2MemStatus(xHash);
        const uint32_t diskAfter = E2EPersistedStatusReload(n.db, xHash);
        const int score = pm.GetMisbehaviorScore(pidB);
        const bool bCredited = !(Fold5Snap(pm, pidB) == b0);
        std::cout << "L1G_A12A variant=" << tag << " result=" << BlockProcessResultToString(r)
                  << " preflight_lines=" << E2ECountLines(l, "VDF proof preflight failed")
                  << " body_gate_lines=" << E2ECountLines(l, kFold2BodyReject)
                  << " a_request_tracked=" << aTracked << " in_flight=" << tr.GetTotalInFlight()
                  << " b_credited=" << bCredited
                  << " header_kept=" << headerKept << " header_rejected=" << hm.IsHashRejected(xHash)
                  << " mem=" << E2EFlags(memBefore) << "->" << E2EFlags(memAfter)
                  << " disk=" << E2EFlags(diskBefore) << "->" << E2EFlags(diskAfter)
                  << " stored=" << n.db.BlockExists(xHash) << " b_score=" << score << std::endl;
        const std::string what = "A-12(a) [" + tag + "]";
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
                            what << ": refused by the body gate; got " << BlockProcessResultToString(r));
        BOOST_CHECK_MESSAGE(aTracked, what << ": nothing released: A's request for X is still tracked, against A");
        BOOST_CHECK_MESSAGE(Fold5Snap(pm, pidB) == b0, what << ": B is not credited");
        BOOST_CHECK_MESSAGE(Fold5Snap(pm, pidA) == a0, what << ": A's stats are untouched");
        BOOST_CHECK_MESSAGE(headerKept, what << ": no header invalidated: X's header is stored, not rejected, still best");
        BOOST_CHECK_MESSAGE(memAfter == memBefore && (memAfter == 0xFFFFFFFFu || (memAfter & CBlockIndex::BLOCK_FAILED_VALID) == 0),
                            what << ": no BLOCK_FAILED_VALID; in-memory status unchanged");
        BOOST_CHECK_MESSAGE(diskAfter == diskBefore, what << ": persisted index unchanged");
        BOOST_CHECK_MESSAGE(!n.db.BlockExists(xHash), what << ": nothing stored under X's hash");
        BOOST_CHECK_MESSAGE(score == 0 && !pm.IsBanned(ipB), what << ": B scores 0 and is not banned (score " << score << ")");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == tipHash, what << ": tip unchanged");

        const BlockProcessResult rh = ProcessNewBlock(ctx, n.db, pidA, X);
        std::cout << "L1G_A12A variant=" << tag << " control honest-from-A result=" << BlockProcessResultToString(rh)
                  << " tip_is_x=" << (g_chainstate.GetTip()->GetBlockHash() == xHash)
                  << " x_tracked_height=" << tr.GetHeightForHash(xHash) << std::endl;
        BOOST_CHECK_MESSAGE(rh == BlockProcessResult::ACCEPTED && g_chainstate.GetTip()->GetBlockHash() == xHash,
                            what << " control: X from A connects; got " << BlockProcessResultToString(rh));
        BOOST_CHECK_MESSAGE(tr.GetHeightForHash(xHash) == -1, what << " control: X's delivery releases A's request");
        Fold5RequireInWindow(("L1G_A12A " + tag).c_str(), trackerT0);
    }
}

// A-12(b). Peer A is asked for the honest block X at H+1. Peer B sends X's
// HEADER with a coinbase that pays a banned MIK (the payout address is the MIK
// identity for a coinbase without a MIK section), by both arrival shapes (no
// hash, and X's hash precomputed). The ban is added with BanMIK and lifted on
// every exit path.
// Head: the body gate refuses it before the ban check, so the tracker is
// untouched: A's request stays tracked, B is not credited, B scores 0.
// Control: X from A connects.
// e18 (expected): the ban check runs first and calls MarkBlockReceived(B, X)
// (:463), which releases A's request by hash and credits B.
// Kills: M16 (the body gate moved back after the MIK ban).
BOOST_FIXTURE_TEST_CASE(l1_gate_a12b_banned_mik_body_leaves_the_tracker_untouched, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    E2ELogCapture log;
    std::array<uint8_t, 20> miner;
    miner.fill(0x11);
    const int H = 3;
    L1gDilVNode node("l1g_a12b", H, miner);
    NodeContext& ctx = node.ctx;
    E2ENode& n = node.n;
    CHeadersManager& hm = *ctx.headers_manager;
    CPeerManager& pm = *ctx.peer_manager;
    CBlockTracker& tr = *g_node_context.block_tracker;
    std::string ipA, ipB;
    const int pidA = Fold5AddPeer(pm, 0x0A141F11, ipA);
    const int pidB = Fold5AddPeer(pm, 0x0A141F12, ipB);

    const uint256 tipHash = n.honest[H]->GetBlockHash();
    const CBlock X = E2EMakeTaxedBlock(tipHash, H + 1, miner, Dilithion::g_chainParams->genesisNBits);
    const uint256 xHash = X.GetHash();
    hm.OnBlockActivated(X, xHash);
    BOOST_REQUIRE(hm.GetBestHeaderHash() == xHash);

    std::array<uint8_t, 20> bannedAddr;
    bannedAddr.fill(0xBD);
    std::vector<CTransactionRef> txs = Fold2Decode(X);
    CTransaction cb = Fold2CopyTx(*txs[0]);
    cb.vout[0].scriptPubKey = P2PKH(bannedAddr);
    txs[0] = MakeTransactionRef(cb);
    CBlock M = X;
    M.vtx = Fold2Vtx(txs);
    BOOST_REQUIRE(M.SerializeHeader() == X.SerializeHeader());
    BOOST_REQUIRE(M.vtx != X.vtx);
    BOOST_REQUIRE_MESSAGE(!Fold3BodyGatePasses(M), "premise: M's body does not commit to X's header");

    std::array<uint8_t, 20> xMik{}, mMik{};
    BOOST_REQUIRE(ExtractCoinbaseMIKIdentity(X, xMik));
    BOOST_REQUIRE(ExtractCoinbaseMIKIdentity(M, mMik));
    BOOST_REQUIRE_MESSAGE(mMik == bannedAddr, "premise: M's MIK identity is the banned payout address");
    const std::string bannedHex = L1gHex20(mMik);
    BOOST_REQUIRE_MESSAGE(!IsMIKBanned(bannedHex), "premise: " << bannedHex << " is not banned before the case");
    BOOST_REQUIRE_MESSAGE(!IsMIKBanned(L1gHex20(xMik)), "premise: X's own MIK is not banned");
    L1gMikBanGuard ban(bannedHex);
    BOOST_REQUIRE(IsMIKBanned(bannedHex));

    const auto trackerT0 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(ctx.block_fetcher->RequestBlockFromPeer(pidA, H + 1, xHash));
    BOOST_REQUIRE_EQUAL(Fold5PeerAt(H + 1), pidA);
    const Fold5Stats a0 = Fold5Snap(pm, pidA);
    const Fold5Stats b0 = Fold5Snap(pm, pidB);
    const bool savedVerbose = g_verbose.load();

    for (bool withHash : {false, true}) {
        const size_t mark = log.Mark();
        g_verbose.store(true);   // the ban check's refusal line is verbose-only (secondary evidence)
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, pidB, M, withHash ? &xHash : nullptr);
        g_verbose.store(savedVerbose);
        const std::string l = log.Since(mark);
        const bool aTracked = tr.GetHeightForHash(xHash) == H + 1 && Fold5PeerAt(H + 1) == pidA && tr.GetTotalInFlight() == 1;
        const bool bSame = Fold5Snap(pm, pidB) == b0;
        std::cout << "L1G_A12B hash=" << (withHash ? "precomputed" : "none") << " result=" << BlockProcessResultToString(r)
                  << " ban_lines=" << E2ECountLines(l, "REJECTED: banned MIK")
                  << " body_gate_lines=" << E2ECountLines(l, kFold2BodyReject)
                  << " a_request_tracked=" << aTracked << " in_flight=" << tr.GetTotalInFlight()
                  << " b_stats_same=" << bSame << " b_score=" << pm.GetMisbehaviorScore(pidB) << std::endl;
        const std::string what = std::string("A-12(b) [") + (withHash ? "precomputed" : "no hash") + "]";
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, what << ": refused; got " << BlockProcessResultToString(r));
        BOOST_CHECK_MESSAGE(aTracked, what << ": the tracker is untouched: A's request for X is still tracked, against A");
        BOOST_CHECK_MESSAGE(bSame, what << ": B is not credited");
        BOOST_CHECK_MESSAGE(Fold5Snap(pm, pidA) == a0, what << ": A's stats are untouched");
        BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(pidB) == 0 && !pm.IsBanned(ipB), what << ": B scores 0");
        BOOST_CHECK_MESSAGE(hm.HaveHeader(xHash) && !hm.IsHashRejected(xHash) && hm.GetBestHeaderHash() == xHash,
                            what << ": X's header kept and best");
        BOOST_CHECK_MESSAGE(!n.db.BlockExists(xHash) && Fold2MemStatus(xHash) == 0xFFFFFFFFu, what << ": nothing stored or indexed");
    }

    const BlockProcessResult rh = ProcessNewBlock(ctx, n.db, pidA, X);
    std::cout << "L1G_A12B control honest-from-A result=" << BlockProcessResultToString(rh)
              << " x_tracked_height=" << tr.GetHeightForHash(xHash) << std::endl;
    BOOST_CHECK_MESSAGE(rh == BlockProcessResult::ACCEPTED && g_chainstate.GetTip()->GetBlockHash() == xHash,
                        "control: X from A connects; got " << BlockProcessResultToString(rh));
    BOOST_CHECK_EQUAL(tr.GetHeightForHash(xHash), -1);
    Fold5RequireInWindow("L1G_A12B", trackerT0);
}

// RT-P3 (lane T's V-06). Fork recovery is under way: ForkManager holds an
// active fork F1..F3 (heights forkPoint+1..T+1) whose expected hashes include
// F1, and peer A is asked for F1. Peer B sends F1's HEADER copied, with (i) an
// empty body and (ii) a body whose merkle root does not match.
// Head: refused by the body gate. Nothing is released (A's request stays
// tracked, B not credited), no header is invalidated (F1's header stored, not
// rejected; the best header is still F3), no BLOCK_FAILED_VALID (F1 is neither
// indexed in memory nor on disk), nothing stored, B scores 0, and the fork is
// not cancelled (still active, F1 not staged). Control: F1 from A is staged
// and pre-validated through the fork route.
// e18 (measured): PHASE 1.5 pre-validates the copied header's block first; the
// expected path for (i) is PreValidateBlock -> CancelFork / ClearInFlightState
// -> InvalidateHeader(F1).
BOOST_FIXTURE_TEST_CASE(l1_gate_rtp3_fork_recovery_bad_body_under_copied_header, DilVParamsViolationFixture) {
    std::array<uint8_t, 20> honestMiner;
    honestMiner.fill(0x11);
    std::array<uint8_t, 20> forkMiner;
    forkMiner.fill(0x44);
    const int T = 6, forkPoint = T - 2;
    for (int variant = 0; variant < 2; ++variant) {
        const std::string tag = variant == 0 ? "empty_body" : "mismatched_body";
        E2EArrivalPreconditions();
        E2EForkGuard forkGuard;
        E2ELogCapture log;
        L1gDilVNode node("l1g_rtp3_" + tag, T, honestMiner);
        NodeContext& ctx = node.ctx;
        E2ENode& n = node.n;
        CHeadersManager& hm = *ctx.headers_manager;
        CPeerManager& pm = *ctx.peer_manager;
        CBlockTracker& tr = *g_node_context.block_tracker;
        ForkManager& fm = ForkManager::GetInstance();
        std::string ipA, ipB;
        const int pidA = Fold5AddPeer(pm, 0x0A141F21, ipA);
        const int pidB = Fold5AddPeer(pm, 0x0A141F22, ipB);

        const uint32_t bits = Dilithion::g_chainParams->genesisNBits;
        std::vector<CBlock> F;
        uint256 prev = n.honest[forkPoint]->GetBlockHash();
        for (int h = forkPoint + 1; h <= T + 1; ++h) {
            F.push_back(E2EMakeTaxedBlock(prev, h, forkMiner, bits));
            prev = F.back().GetHash();
        }
        std::map<int32_t, uint256> expected;
        for (size_t i = 0; i < F.size(); ++i) {
            hm.OnBlockActivated(F[i], F[i].GetHash());
            expected[forkPoint + 1 + static_cast<int32_t>(i)] = F[i].GetHash();
        }
        const uint256 f1Hash = F[0].GetHash();
        const uint256 f3Hash = F.back().GetHash();
        BOOST_REQUIRE_MESSAGE(hm.GetBestHeaderHash() == f3Hash, "premise: the fork's headers are the best header chain");
        auto fork = fm.CreateForkCandidate(g_node_context, f3Hash, T, forkPoint, T + 1, expected).fork;
        BOOST_REQUIRE(fork != nullptr);
        BOOST_REQUIRE(fork->HasExpectedHashes() && fork->IsExpectedBlock(f1Hash, forkPoint + 1));

        CBlock M = F[0];
        if (variant == 0) {
            M.vtx.clear();
        } else {
            M = Fold2Mutate(F[0], Fold2Mut::MerkleDiffers);
        }
        BOOST_REQUIRE(M.SerializeHeader() == F[0].SerializeHeader());
        BOOST_REQUIRE_MESSAGE(!Fold3BodyGatePasses(M), "premise: the body does not commit to F1's header");

        const auto trackerT0 = std::chrono::steady_clock::now();
        BOOST_REQUIRE(ctx.block_fetcher->RequestBlockFromPeer(pidA, forkPoint + 1, f1Hash));
        BOOST_REQUIRE_EQUAL(Fold5PeerAt(forkPoint + 1), pidA);
        const Fold5Stats a0 = Fold5Snap(pm, pidA);
        const Fold5Stats b0 = Fold5Snap(pm, pidB);
        const uint256 tipHash = g_chainstate.GetTip()->GetBlockHash();

        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, pidB, M);
        const std::string l = log.Since(mark);
        const bool forkIntact = fm.HasActiveFork() && fm.GetActiveFork() == fork;
        const bool staged = fork->HasBlockAtHeight(forkPoint + 1);
        const bool stagedRefusedBody = staged && fork->CopyForkBlockAtHeight(forkPoint + 1)->block.vtx == M.vtx;
        const bool aTracked = tr.GetHeightForHash(f1Hash) == forkPoint + 1 && Fold5PeerAt(forkPoint + 1) == pidA &&
                              tr.GetTotalInFlight() == 1;
        const bool headerKept = hm.HaveHeader(f1Hash) && !hm.IsHashRejected(f1Hash) && hm.GetBestHeaderHash() == f3Hash;
        const uint32_t mem = Fold2MemStatus(f1Hash);
        const uint32_t disk = E2EPersistedStatusReload(n.db, f1Hash);
        const bool bCredited = !(Fold5Snap(pm, pidB) == b0);
        std::cout << "L1G_RTP3 variant=" << tag << " result=" << BlockProcessResultToString(r)
                  << " prevalidation_failed_lines=" << E2ECountLines(l, "Fork block FAILED pre-validation")
                  << " body_gate_lines=" << E2ECountLines(l, kFold2BodyReject)
                  << " content_check_lines=" << E2ECountLines(l, "REJECTED before persist")
                  << " fork_intact=" << forkIntact << " f1_staged=" << staged
                  << (staged ? std::string(" f1_stage_status=") +
                                   ForkBlockStatusToString(*fork->GetBlockStatus(forkPoint + 1))
                             : std::string())
                  << " f1_stage_holds_refused_body=" << stagedRefusedBody
                  << " a_request_tracked=" << aTracked << " in_flight=" << tr.GetTotalInFlight()
                  << " b_credited=" << bCredited
                  << " header_kept=" << headerKept << " header_rejected=" << hm.IsHashRejected(f1Hash)
                  << " mem=" << E2EFlags(mem) << " disk=" << E2EFlags(disk)
                  << " stored=" << n.db.BlockExists(f1Hash) << " b_score=" << pm.GetMisbehaviorScore(pidB) << std::endl;
        const std::string what = "RT-P3 [" + tag + "]";
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
                            what << ": refused by the body gate; got " << BlockProcessResultToString(r));
        BOOST_CHECK_MESSAGE(forkIntact && !staged, what << ": the fork is not cancelled and F1 is not staged");
        BOOST_CHECK_MESSAGE(aTracked, what << ": nothing released: A's request for F1 is still tracked, against A");
        BOOST_CHECK_MESSAGE(Fold5Snap(pm, pidB) == b0, what << ": B is not credited");
        BOOST_CHECK_MESSAGE(Fold5Snap(pm, pidA) == a0, what << ": A's stats are untouched");
        BOOST_CHECK_MESSAGE(headerKept, what << ": no header invalidated: F1 stored, not rejected; F3 still best");
        BOOST_CHECK_MESSAGE(mem == 0xFFFFFFFFu && disk == 0xFFFFFFFFu,
                            what << ": no BLOCK_FAILED_VALID: F1 is not indexed in memory or on disk");
        BOOST_CHECK_MESSAGE(!n.db.BlockExists(f1Hash), what << ": nothing stored under F1's hash");
        BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(pidB) == 0 && !pm.IsBanned(ipB), what << ": B scores 0");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == tipHash, what << ": tip unchanged");
        Fold5RequireInWindow(("L1G_RTP3 " + tag).c_str(), trackerT0);

        const BlockProcessResult rc = ProcessNewBlock(ctx, n.db, pidA, F[0]);
        const std::optional<ForkBlock> fb1 = fork->CopyForkBlockAtHeight(forkPoint + 1);
        CBlockIndex* p1 = g_chainstate.GetBlockIndex(f1Hash);
        std::cout << "L1G_RTP3 variant=" << tag << " control honest-F1-from-A result=" << BlockProcessResultToString(rc)
                  << " staged_status=" << (fb1 ? ForkBlockStatusToString(fb1->status) : "<none>")
                  << " staged_body_is_honest=" << (fb1.has_value() && fb1->block.vtx == F[0].vtx)
                  << " indexed_with_data=" << (p1 != nullptr && p1->HaveData())
                  << " f1_tracked_height=" << tr.GetHeightForHash(f1Hash) << std::endl;
        BOOST_CHECK_MESSAGE(rc != BlockProcessResult::INVALID_POW && rc != BlockProcessResult::VALIDATION_ERROR,
                            what << " control: F1 from A is not refused; got " << BlockProcessResultToString(rc));
        BOOST_CHECK_MESSAGE(fb1.has_value() && fb1->status == ForkBlockStatus::PREVALIDATED,
                            what << " control: F1 is staged and pre-validated through the fork route");
        BOOST_CHECK_MESSAGE(p1 != nullptr && p1->HaveData() && !p1->IsInvalid(), what << " control: F1 indexed with data");
    }
}

// A-20(a), the tripwire for an identity verdict placed ahead of the gate. DIL:
// block X at height 1 (real RandomX work, a rule-conformant coinbase), parent on
// the active chain, X's header the best header. Peer A is asked for X. Peer B
// sends X's HEADER with a mutated coinbase (the miner output one unit lower:
// still coinbase-form, still within the subsidy), by both arrival shapes.
// Head: refused by the body gate (VALIDATION_ERROR); X's header stays stored
// and best; nothing stored or indexed; the tracker is untouched (A's request
// tracked, B not credited); B scores 0. Control: X from A connects.
// e18 (expected): refused at PHASE 2.75, after BlockTrackerGuard: the request
// is released by hash and B is scored.
BOOST_FIXTURE_TEST_CASE(l1_gate_a20a_dil_mutated_coinbase_refused_header_kept, DILMainnetViolationFixture) {
    // As fold2_mutated_body_dil_*: height 1 is a pre-DFMP block on this copy, so
    // the MIK-less honest block connects.
    owned->dfmpActivationHeight = 2;
    E2EArrivalPreconditions();
    PrimeGenesisCacheUnderDilV();
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    Fold5TrackerGuard trackerGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::vector<CBlock> chain;
    CBlock next;
    Fold2DILChain(chain, next);
    BOOST_REQUIRE(!next.IsVDFBlock());
    const uint256 nextHash = next.GetHash();

    E2ENode n("l1g_a20a_dil", /*bindGlobalChainstate=*/true);
    CBlockIndex* p0 = n.Stage(chain[0], nullptr);
    {
        bool reorg = false;
        BOOST_REQUIRE(g_chainstate.ActivateBestChain(p0, chain[0], reorg));
    }
    BOOST_REQUIRE(g_chainstate.GetTip() == p0);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    CPeerManager& pm = *ctx.peer_manager;
    CBlockTracker& tr = *g_node_context.block_tracker;
    hm.BulkLoadHeaders(ActiveHeaders(std::vector<CBlockIndex*>{p0}));
    hm.OnBlockActivated(next, nextHash);
    BOOST_REQUIRE(hm.GetBestHeaderHash() == nextHash && hm.GetBestHeight() == 1);
    std::string ipA, ipB;
    const int pidA = Fold5AddPeer(pm, 0x0A141F31, ipA);
    const int pidB = Fold5AddPeer(pm, 0x0A141F32, ipB);

    const CBlock M = Fold2Mutate(next, Fold2Mut::MerkleDiffers);
    BOOST_REQUIRE_MESSAGE(!Fold3BodyGatePasses(M), "premise: the mutated coinbase does not commit to X's header");

    const auto trackerT0 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(ctx.block_fetcher->RequestBlockFromPeer(pidA, 1, nextHash));
    BOOST_REQUIRE_EQUAL(Fold5PeerAt(1), pidA);
    const Fold5Stats a0 = Fold5Snap(pm, pidA);
    const Fold5Stats b0 = Fold5Snap(pm, pidB);

    for (bool withHash : {false, true}) {
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, pidB, M, withHash ? &nextHash : nullptr);
        const std::string l = log.Since(mark);
        const bool aTracked = tr.GetHeightForHash(nextHash) == 1 && Fold5PeerAt(1) == pidA && tr.GetTotalInFlight() == 1;
        const bool bSame = Fold5Snap(pm, pidB) == b0;
        const bool headerKept = hm.HaveHeader(nextHash) && !hm.IsHashRejected(nextHash) &&
                                hm.GetBestHeaderHash() == nextHash && hm.GetBestHeight() == 1;
        std::cout << "L1G_A20A hash=" << (withHash ? "precomputed" : "none") << " result=" << BlockProcessResultToString(r)
                  << " body_refusal_lines=" << Fold2BodyRefusalLines(l)
                  << " a_request_tracked=" << aTracked << " in_flight=" << tr.GetTotalInFlight()
                  << " b_stats_same=" << bSame << " b_score=" << pm.GetMisbehaviorScore(pidB)
                  << " header_kept_and_best=" << headerKept << " stored=" << n.db.BlockExists(nextHash)
                  << " indexed=" << (g_chainstate.GetBlockIndex(nextHash) != nullptr) << std::endl;
        const std::string what = std::string("A-20(a) [") + (withHash ? "precomputed" : "no hash") + "]";
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, what << ": refused; got " << BlockProcessResultToString(r));
        BOOST_CHECK_MESSAGE(E2ECountLines(l, kFold2BodyReject) == 1u, what << ": refused BY the body gate");
        BOOST_CHECK_MESSAGE(headerKept, what << ": X's header stays stored and stays the best header");
        BOOST_CHECK_MESSAGE(aTracked, what << ": the tracker is untouched: A's request for X is still tracked, against A");
        BOOST_CHECK_MESSAGE(bSame, what << ": B is not credited");
        BOOST_CHECK_MESSAGE(Fold5Snap(pm, pidA) == a0, what << ": A's stats are untouched");
        BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(pidB) == 0 && !pm.IsBanned(ipB), what << ": B scores 0");
        BOOST_CHECK_MESSAGE(!n.db.BlockExists(nextHash) && g_chainstate.GetBlockIndex(nextHash) == nullptr &&
                            E2EPersistedStatusReload(n.db, nextHash) == 0xFFFFFFFFu,
                            what << ": nothing stored or indexed, in memory or on disk");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == p0, what << ": tip unchanged");
    }

    const BlockProcessResult rh = ProcessNewBlock(ctx, n.db, pidA, next);
    std::cout << "L1G_A20A control honest-from-A result=" << BlockProcessResultToString(rh)
              << " x_tracked_height=" << tr.GetHeightForHash(nextHash) << std::endl;
    BOOST_CHECK_MESSAGE(rh == BlockProcessResult::ACCEPTED && g_chainstate.GetTip()->GetBlockHash() == nextHash,
                        "control: X from A connects; got " << BlockProcessResultToString(rh));
    BOOST_CHECK_EQUAL(tr.GetHeightForHash(nextHash), -1);
    Fold5RequireInWindow("L1G_A20A", trackerT0);
    ctx.blockchain_db = nullptr;
}

// A-20(b). The source-order census of ProcessNewBlock over the REAL
// src/node/block_processing.cpp (found as fold3_header_store_written_only_by_
// admit_header finds its sources; the case FAILS if it is not found). Clauses
// (1)-(4) are listed at L1gGateOrderCensus. Clause 4 is S-02's census line:
// block_processing.cpp has no headers_chain_invalid writer, which is why
// fold2_resync_flag_only_for_best_header_chain_block is not ported; the same
// pattern must see the consumer's exchange(false) in ibd_coordinator.cpp
// (known-positive control).
// LIMIT: direct calls, tokens and assignments by name only (see the census).
// Positive controls on synthetic text: an early call of each effect, the M16,
// M38 and M42 shapes, a reconsider governed by no byte change, the gate
// removed and a headers_chain_invalid writer each turn it red; the same names in
// comments and strings do not. On the real text, an injected early
// InvalidateHeader adds a violation.
// Kills: M16, M38, M42 (both shapes).
BOOST_AUTO_TEST_CASE(l1_gate_a20b_process_new_block_order_census) {
    const std::string raw = L1gReadSource("src/node/block_processing.cpp");

    // 1. The real tree.
    const L1gCensus real = L1gGateOrderCensus(raw);
    std::cout << "L1G_A20B real " << real.Summary() << std::endl;
    BOOST_CHECK_MESSAGE(real.Clean(), "ProcessNewBlock's order: " << real.Summary());
    {
        const std::string ibd = Fold3StripCommentsAndStrings(L1gReadSource("src/node/ibd_coordinator.cpp"));
        const size_t consumer = L1gFindAll(ibd, 0, ibd.size(), L1gHciWriter()).size();
        std::cout << "L1G_A20B S-02 census line: headers_chain_invalid writers in node/block_processing.cpp = "
                  << real.hciWriters << " (known-positive control: node/ibd_coordinator.cpp = " << consumer << ")"
                  << std::endl;
        BOOST_CHECK_MESSAGE(real.hciWriters == 0, "S-02: block_processing.cpp writes headers_chain_invalid");
        BOOST_CHECK_MESSAGE(consumer >= 1, "instrument control: the writer pattern must see ibd_coordinator.cpp's exchange");
    }

    // 2. Synthetic controls.
    const std::string fx = L1gFixture();
    auto expect = [&](const std::string& name, const std::string& text, bool clean, const std::string& tag) {
        const L1gCensus s = L1gGateOrderCensus(text);
        const bool tripped = tag.empty() || s.Has(tag);
        std::cout << "L1G_A20B control \"" << name << "\" clean=" << s.Clean() << " expect_clean=" << clean
                  << " tripped=" << tripped << " violations=" << s.violations.size() << std::endl;
        BOOST_CHECK_MESSAGE(s.Clean() == clean, "control \"" << name << "\": " << s.Summary());
        BOOST_CHECK_MESSAGE(tripped, "control \"" << name << "\" must trip [" << tag << "]: " << s.Summary());
    };
    expect("synthetic clean source", fx, true, "");
    const std::vector<std::pair<std::string, std::string>> early = {
        {"InvalidateHeader", "    ctx.headers_manager->InvalidateHeader(blockHash);\n"},
        {"MarkBlockReceived", "    ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);\n"},
        {"OnBlockReceived", "    ctx.block_fetcher->OnBlockReceived(peer_id, 1, blockHash);\n"},
        {"Misbehaving", "    ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::PARSE_FAILURE);\n"},
        {"WriteBlock", "    db.WriteBlock(blockHash, block);\n"},
        {"WriteBlockIndex", "    db.WriteBlockIndex(blockHash, *g_chainstate.GetBlockIndex(blockHash));\n"},
        {"BLOCK_FAILED_VALID", "    g_chainstate.GetBlockIndex(blockHash)->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;\n"},
    };
    for (const auto& e : early) {
        expect("an early " + e.first, Fold3ReplaceOnce(fx, "    /*BEFORE_GATE*/\n", e.second), false, "before-gate:" + e.first);
    }
    expect("the same effects in a comment and a string before the gate",
           Fold3ReplaceOnce(fx, "    /*BEFORE_GATE*/\n",
                            "    // InvalidateHeader(h); Misbehaving(p); WriteBlock(h); BLOCK_FAILED_VALID\n"
                            "    const char* k = \"MarkBlockReceived OnBlockReceived WriteBlockIndex\";\n"),
           true, "");
    expect("M16 shape: the MIK ban ahead of the gate", L1gFixture(false, false, true), false, "before-gate:MarkBlockReceived");
    expect("M38 shape: CheckNoDoubleSpends inside BlockBodyCommitsToHeader",
           Fold3ReplaceOnce(fx, "    /*GATE_PREDICATE_TAIL*/\n",
                            "    if (!validator.CheckNoDoubleSpends(transactions, error)) {\n        return false;\n    }\n"),
           false, "double-spend-outside-orphan-branch");
    expect("CheckNoDoubleSpends in ProcessNewBlock before the orphan branch",
           Fold3ReplaceOnce(fx, "    /*BEFORE_REPAIR*/\n",
                            "    { CBlockValidator v; std::vector<CTransactionRef> t; std::string e;\n"
                            "      if (!v.CheckNoDoubleSpends(t, e)) { return BlockProcessResult::VALIDATION_ERROR; } }\n"),
           false, "double-spend-outside-orphan-branch");
    expect("M42 shape (EVICT): EraseBlock after ReconsiderBlockImpl", L1gFixture(true, false, false), false, "evict-order");
    expect("M42 shape (REPAIR): WriteBlock after ReconsiderBlockImpl", L1gFixture(false, true, false), false, "repair-order");
    expect("ReconsiderBlockImpl governed by no byte change",
           Fold3ReplaceOnce(fx, "    /*BEFORE_REPAIR*/\n", "    g_chainstate.ReconsiderBlockImpl(blockHash);\n"), false,
           "reconsider-without-byte-change");
    expect("the gate call removed",
           Fold3ReplaceOnce(fx, "if (!BlockBodyCommitsToHeader(block, bodyError, bodyRejectCode)) {",
                            "if (!BodyLooksFine(block, bodyError, bodyRejectCode)) {"),
           false, "no-gate");
    expect("a headers_chain_invalid writer",
           Fold3ReplaceOnce(fx, "    /*BEFORE_REPAIR*/\n", "    g_node_context.headers_chain_invalid.store(true);\n"), false,
           "s02-headers-chain-invalid-writer");
    expect("a headers_chain_invalid reader",
           Fold3ReplaceOnce(fx, "    /*BEFORE_REPAIR*/\n",
                            "    if (g_node_context.headers_chain_invalid.load()) { (void)0; }\n"),
           true, "");

    // 2b. Amendment L1-D controls on the REAL text: the census must follow the
    // call into the protocol's functions (both directions).
    if (raw.find("void EvictFailingReFeed(") != std::string::npos) {
        const std::string evictClear =
            "    STORED_BYTES_TEST_PAUSE(\"evict-after-erase\");\n"
            "    if (pidx != nullptr && pidx->IsInvalid()) {\n"
            "        (void)ClearStampOfRemovedBytes(hash, pidx);\n"
            "    }\n";
        const std::string evictErase = "    if (!db.EraseBlock(hash)) {\n";
        std::string m42e = Fold3ReplaceOnce(raw, evictClear, "");
        m42e = Fold3ReplaceOnce(m42e, evictErase,
                                "    if (pidx != nullptr && pidx->IsInvalid()) {\n"
                                "        (void)ClearStampOfRemovedBytes(hash, pidx);\n"
                                "    }\n" + evictErase);
        expect("real text, M42 shape (EVICT): the stamp clear before the erase", m42e, false, "evict-order");
        const std::string repairClear =
            "    if (stampOfReplacedBytes) {\n"
            "        STORED_BYTES_TEST_PAUSE(\"repair-clears-stamp\");\n"
            "        std::cerr << \"[ProcessNewBlock] REPAIR: clearing the failure stamp the replaced bytes earned\" << std::endl;\n"
            "        if (!ClearStampOfRemovedBytes(hash, pidx)) {\n"
            "            return StoredBytesAction::STAMP_CLEAR_OWED;\n"
            "        }\n"
            "    }\n";
        const std::string repairWrite = "    if (!db.WriteBlock(hash, block)) {\n";
        std::string m42r = Fold3ReplaceOnce(raw, repairClear, "");
        m42r = Fold3ReplaceOnce(m42r, repairWrite, repairClear + repairWrite);
        expect("real text, M42 shape (REPAIR): the stamp clear before the write", m42r, false, "repair-order");
        expect("real text: EVICT's section without cs_main",
               Fold3ReplaceOnce(raw,
                                "void EvictFailingReFeed(CBlockchainDB& db, const uint256& hash, const CBlock& block)\n"
                                "{\n    CChainState::MainLockGuard mainLock(g_chainstate);\n",
                                "void EvictFailingReFeed(CBlockchainDB& db, const uint256& hash, const CBlock& block)\n"
                                "{\n"),
               false, "section-lock");
        expect("real text: a ReconsiderBlockImpl outside the protocol",
               Fold3ReplaceOnce(raw, "    std::vector<uint256> batch;\n",
                                "    std::vector<uint256> batch;\n    g_chainstate.ReconsiderBlockImpl(skip);\n"),
               false, "stamp-clear-outside-protocol");
        expect("real text: a stamp clear in ProcessNewBlock with no byte change",
               L1gInsertBefore(raw, "    // PHASE 3: DUPLICATE/EXISTING BLOCK CHECKS\n",
                               "    (void)ClearStampOfRemovedBytes(blockHash, g_chainstate.GetBlockIndex(blockHash));\n"),
               false, "reconsider-without-byte-change");
    }

    // 3. The real text plus an early InvalidateHeader: the census adds a violation.
    const std::string injected = L1gInsertBefore(raw, "    // Fallback: compute hash if not found in headers\n",
                                                 "    ctx.headers_manager->InvalidateHeader(blockHash);\n");
    if (!injected.empty()) {
        const L1gCensus ci = L1gGateOrderCensus(injected);
        std::cout << "L1G_A20B real-text control early-InvalidateHeader violations=" << ci.violations.size()
                  << " base=" << real.violations.size() << std::endl;
        BOOST_CHECK_MESSAGE(ci.violations.size() > real.violations.size() && ci.Has("before-gate:InvalidateHeader"),
                            "real text + an early InvalidateHeader must add a violation: " << ci.Summary());
    }
}

// A-31. The hash-adoption census over the REAL src/node/block_processing.cpp:
// every assignment to blockHash in ProcessNewBlock is the checked precomputed
// adoption (A-17), the checked by-height adoption (A-18) or block.GetHash()
// (rules at L1gHashAdoptionCensus).
// LIMIT: direct assignments by name only (see the census).
// Positive controls on synthetic text: an unchecked by-height adoption (the
// M40 shape), an unchecked brace-less precomputed adoption, a foreign value,
// sameHeader := true, an identity field dropped and a swap each turn it red;
// comparisons and the same text in comments or strings do not. On the real
// text, an injected unchecked adoption adds a violation.
// Kills: M40.
BOOST_AUTO_TEST_CASE(l1_gate_a31_block_hash_adoption_census) {
    const std::string raw = L1gReadSource("src/node/block_processing.cpp");

    const L1gCensus real = L1gHashAdoptionCensus(raw);
    std::cout << "L1G_A31 real " << real.Summary() << std::endl;
    BOOST_CHECK_MESSAGE(real.Clean(), "blockHash adoption in ProcessNewBlock: " << real.Summary());

    const std::string fx = L1gFixture();
    auto expect = [&](const std::string& name, const std::string& text, bool clean, const std::string& tag) {
        const L1gCensus s = L1gHashAdoptionCensus(text);
        const bool tripped = tag.empty() || s.Has(tag);
        std::cout << "L1G_A31 control \"" << name << "\" clean=" << s.Clean() << " expect_clean=" << clean
                  << " tripped=" << tripped << " violations=" << s.violations.size() << std::endl;
        BOOST_CHECK_MESSAGE(s.Clean() == clean, "control \"" << name << "\": " << s.Summary());
        BOOST_CHECK_MESSAGE(tripped, "control \"" << name << "\" must trip [" << tag << "]: " << s.Summary());
    };
    expect("synthetic clean source", fx, true, "");
    expect("M40 shape: the by-height hash adopted before its check",
           Fold3ReplaceOnce(fx, "            /*BY_HEIGHT_BEFORE_CHECK*/\n", "            blockHash = byHeightHash;\n"), false,
           "unchecked-adoption");
    expect("a brace-less unchecked precomputed adoption",
           Fold3ReplaceOnce(fx, "    /*BEFORE_FALLBACK*/\n", "    if (precomputed_hash) blockHash = *precomputed_hash;\n"),
           false, "unchecked-adoption");
    expect("a foreign value after the gate",
           Fold3ReplaceOnce(fx, "    /*BEFORE_REPAIR*/\n",
                            "    blockHash = ctx.headers_manager->GetRandomXHashAtHeight(1);\n"),
           false, "unchecked-adoption");
    expect("sameHeader := true",
           Fold3ReplaceOnce(fx, "sameHeader = StoredHeaderIsThisBlock(storedHeader, block);", "sameHeader = true;"), false,
           "by-height-predicate");
    expect("an identity field dropped",
           Fold3ReplaceOnce(fx, "\n        && stored.vdfProofHash   == block.vdfProofHash", ""), false,
           "identity-predicate-field");
    expect("a swap", Fold3ReplaceOnce(fx, "    /*BEFORE_REPAIR*/\n", "    std::swap(blockHash, other);\n"), false,
           "other-writer:swap");
    expect("comparisons, and assignments in comments and strings",
           Fold3ReplaceOnce(fx, "    /*BEFORE_REPAIR*/\n",
                            "    if (blockHash == other) { (void)0; }\n"
                            "    bool differs = blockHash != other;\n"
                            "    // blockHash = *precomputed_hash;\n"
                            "    const char* k = \"blockHash = x;\";\n"),
           true, "");

    const std::string injected = L1gInsertBefore(raw, "    // Fallback: compute hash if not found in headers\n",
                                                 "    if (precomputed_hash) blockHash = *precomputed_hash;\n");
    if (!injected.empty()) {
        const L1gCensus ci = L1gHashAdoptionCensus(injected);
        std::cout << "L1G_A31 real-text control unchecked-adoption violations=" << ci.violations.size()
                  << " base=" << real.violations.size() << std::endl;
        BOOST_CHECK_MESSAGE(ci.violations.size() > real.violations.size() && ci.Has("unchecked-adoption"),
                            "real text + an unchecked adoption must add a violation: " << ci.Summary());
    }
}

// A-21, headers_manager.cpp (FixedNBitsHeaderCheck, the store rule), reached
// through OnBlockActivated with a VDF-version and a legacy-version header.
// Behaviour: neither header is stored; the best header is unchanged.
// e18: the rule does not exist there, so no line is printed (a new line).
// Kills: M25 on headers_manager.cpp.
BOOST_FIXTURE_TEST_CASE(l1_gate_a21_hex_headers_manager_store_rule, DilVParamsViolationFixture) {
    L1gRequireA21Premises();
    PrimeGenesisCacheUnderDilV();
    E2ELogCapture log;
    const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 600;
    CHeadersManager hm;
    const uint256 start = hm.GetBestHeaderHash();
    const std::string pre = "[HeadersManager] OnBlockActivated FAILED: header nBits 0x";
    struct Arm {
        CBlockHeader hdr;
        uint256 hash;
        std::string expected;
        const char* what;
    };
    const CBlockHeader vdfHdr = FoldHdr(start, kL1gForged, t);
    const CBlockHeader legacyHdr = FoldHdr(start, kL1gLow, t + 1, /*version=*/1);
    const Arm arms[] = {
        {vdfHdr, vdfHdr.GetHash(), pre + kL1gForgedHex + " != fixed genesisNBits 0x" + kL1gGenesisHex,
         "headers_manager store rule [VDF header]"},
        {legacyHdr, MakePrev(0x6B), pre + kL1gLowHex + " != fixed genesisNBits 0x" + kL1gGenesisHex + " (non-VDF version)",
         "headers_manager store rule [legacy header]"},
    };
    for (const Arm& a : arms) {
        const size_t mark = log.Mark();
        hm.OnBlockActivated(a.hdr, a.hash);
        const std::string l = log.Since(mark);
        BOOST_CHECK_MESSAGE(!hm.HaveHeader(a.hash), a.what << ": the header is not stored");
        BOOST_CHECK_MESSAGE(hm.GetBestHeaderHash() == start, a.what << ": the best header is unchanged");
        L1gRequireExactLine(l, "[HeadersManager] OnBlockActivated FAILED", a.expected, a.what);
    }
}

// A-21, fork_manager.cpp Step 2a (the fixed-nBits work rule). A fork block at
// height 100, below DilV's highest checkpoint, so Step 2b does not judge it.
// Behaviour: not pre-validated (INVALID, Step 2a's reason).
// e18: Step 2a does not exist there (a new line).
// Kills: M25 on fork_manager.cpp.
BOOST_FIXTURE_TEST_CASE(l1_gate_a21_hex_fork_manager_step2a, DilVParamsViolationFixture) {
    L1gRequireA21Premises();
    E2EForkGuard forkGuard;
    ForkManager& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "test reset");
    const int height = 100;
    BOOST_REQUIRE(Dilithion::g_chainParams->GetHighestCheckpointHeight() > height);
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->nBitsConnectInvariantHeight, 1);
    E2ELogCapture log;
    std::array<uint8_t, 20> miner;
    miner.fill(0x55);
    const uint256 prev = MakePrev(0x62);
    vdf::VDFResult proof = ComputeHonest(prev, height, miner);
    CBlockchainDB db;   // PreValidateBlock does not use it on this path
    const std::pair<uint32_t, const char*> arms[] = {{kL1gForged, kL1gForgedHex}, {kL1gLow, kL1gLowHex}};
    for (const auto& a : arms) {
        const CBlock b = E2EMakeTaxedBlock(prev, height, miner, a.first, &proof);
        ForkBlock fb(b, b.GetHash(), height);
        const size_t mark = log.Mark();
        ForkCandidate kernelFork(fm.StageMutex(), b.GetHash(), height - 1, height);
        const bool ok = fm.PreValidateBlock(fb, db, kernelFork);
        const std::string l = log.Since(mark);
        const std::string what = std::string("fork_manager Step 2a [0x") + a.second + "]";
        BOOST_CHECK_MESSAGE(!ok && fb.status == ForkBlockStatus::INVALID, what << ": not pre-validated");
        BOOST_CHECK_EQUAL(fb.invalidReason, std::string("Wrong difficulty (nBits != fixed genesisNBits)"));
        L1gRequireExactLine(l, "[ForkManager] Block 100 fails the fixed-nBits work rule",
                            std::string("[ForkManager] Block 100 fails the fixed-nBits work rule: block=0x") + a.second +
                                " required=0x" + kL1gGenesisHex,
                            what);
    }
}

// A-21, fork_manager.cpp Step 2b (the first fork block's nBits against its
// parent). The owned params copy sets the knob to 0 so Step 2a is inert and
// Step 2b judges; no checkpoint; the active tip is the fork block's parent.
// Behaviour: not pre-validated (INVALID, Step 2b's reason).
// e18: the same line, through the stream hex manipulator (the reference form).
// Kills: M25 on fork_manager.cpp.
BOOST_FIXTURE_TEST_CASE(l1_gate_a21_hex_fork_manager_step2b, DilVParamsViolationFixture) {
    L1gRequireA21Premises();
    E2EArrivalPreconditions();
    E2EForkGuard forkGuard;
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    std::array<uint8_t, 20> miner;
    miner.fill(0x11);
    const int H = 3;
    E2ENode n("l1g_a21_step2b", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, miner);
    owned->nBitsConnectInvariantHeight = 0;
    ForkManager& fm = ForkManager::GetInstance();
    BOOST_REQUIRE(!fm.HasActiveFork());
    const uint256 tipHash = n.honest[H]->GetBlockHash();
    vdf::VDFResult proof = ComputeHonest(tipHash, H + 1, miner);
    const std::pair<uint32_t, const char*> arms[] = {{kL1gForged, kL1gForgedHex}, {kL1gLow, kL1gLowHex}};
    for (const auto& a : arms) {
        const CBlock b = E2EMakeTaxedBlock(tipHash, H + 1, miner, a.first, &proof);
        ForkBlock fb(b, b.GetHash(), H + 1);
        const size_t mark = log.Mark();
        ForkCandidate kernelFork(fm.StageMutex(), b.GetHash(), H, H + 1);
        const bool ok = fm.PreValidateBlock(fb, n.db, kernelFork);
        const std::string l = log.Since(mark);
        const std::string what = std::string("fork_manager Step 2b [0x") + a.second + "]";
        BOOST_CHECK_MESSAGE(!ok && fb.status == ForkBlockStatus::INVALID, what << ": not pre-validated");
        BOOST_CHECK_EQUAL(fb.invalidReason, std::string("Wrong difficulty (nBits mismatch)"));
        L1gRequireExactLine(l, "[ForkManager] Block 4 nBits mismatch",
                            std::string("[ForkManager] Block 4 nBits mismatch: block=0x") + a.second + " expected=0x" +
                                kL1gGenesisHex,
                            what);
    }
}

// A-21, block_processing.cpp PHASE 1.4 (the work rule at arrival), through
// ProcessNewBlock: a committing body (the gate passes), parent the active tip,
// a valid-but-wrong encoding, a leading-zero value and an invalid encoding.
// Behaviour: INVALID_POW; nothing indexed or stored.
// e18: PHASE 1.4 does not exist there (a new line).
// Kills: M25 on block_processing.cpp.
BOOST_FIXTURE_TEST_CASE(l1_gate_a21_hex_block_processing_phase14, DilVParamsViolationFixture) {
    L1gRequireA21Premises();
    E2EArrivalPreconditions();
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->nBitsConnectInvariantHeight, 1);
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner;
    miner.fill(0x11);
    const int H = 3;
    E2ENode n("l1g_a21_phase14", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, miner);
    const uint256 tipHash = n.honest[H]->GetBlockHash();
    vdf::VDFResult proof = ComputeHonest(tipHash, H + 1, miner);
    const std::string pre =
        "[ProcessNewBlock] ERROR: Block fails the work rule at arrival (fixed-nBits chain, before fork staging / "
        "checkpoint skip): nBits 0x";
    const std::string height = ", height " + std::to_string(H + 1);
    const std::string req = std::string(", required 0x") + kL1gGenesisHex;
    const std::pair<uint32_t, std::string> arms[] = {
        {kL1gForged, pre + kL1gForgedHex + req + height},
        {kL1gLow, pre + kL1gLowHex + req + height},
        {kL1gBadEncoding, pre + kL1gBadEncodingHex + req + " (invalid PoW target encoding)" + height},
    };
    for (const auto& a : arms) {
        const CBlock b = E2EMakeTaxedBlock(tipHash, H + 1, miner, a.first, &proof);
        BOOST_REQUIRE_MESSAGE(Fold3BodyGatePasses(b), "premise: the body commits, so PHASE 1.4 decides");
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b);
        const std::string l = log.Since(mark);
        const std::string what = "block_processing PHASE 1.4 [0x" + E2EHex32(a.first).substr(2) + "]";
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::INVALID_POW, what << ": INVALID_POW; got " << BlockProcessResultToString(r));
        BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(b.GetHash()) == nullptr && !n.db.BlockExists(b.GetHash()),
                            what << ": nothing indexed or stored");
        L1gRequireExactLine(l, "[ProcessNewBlock] ERROR: Block fails the work rule at arrival", a.second, what);
    }
}

// A-21, block_processing.cpp PHASE 2 (the wrong-difficulty lines), through
// ProcessNewBlock with the knob at 0 on the owned params copy (PHASE 1.4
// inert), parent the active tip, a committing body.
// Behaviour: INVALID_POW; nothing indexed or stored.
// e18: the same lines, through the stream hex manipulator (the reference form).
// Kills: M25 on block_processing.cpp.
BOOST_FIXTURE_TEST_CASE(l1_gate_a21_hex_block_processing_phase2, DilVParamsViolationFixture) {
    L1gRequireA21Premises();
    E2EArrivalPreconditions();
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner;
    miner.fill(0x11);
    const int H = 3;
    E2ENode n("l1g_a21_phase2", /*bindGlobalChainstate=*/true);
    n.BuildHonest(H, miner);
    owned->nBitsConnectInvariantHeight = 0;
    const uint256 tipHash = n.honest[H]->GetBlockHash();
    vdf::VDFResult proof = ComputeHonest(tipHash, H + 1, miner);
    const std::pair<uint32_t, const char*> arms[] = {{kL1gForged, kL1gForgedHex}, {kL1gLow, kL1gLowHex}};
    for (const auto& a : arms) {
        const CBlock b = E2EMakeTaxedBlock(tipHash, H + 1, miner, a.first, &proof);
        BOOST_REQUIRE(Fold3BodyGatePasses(b));
        const size_t mark = log.Mark();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b);
        const std::string l = log.Since(mark);
        const std::string what = std::string("block_processing PHASE 2 [0x") + a.second + "]";
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::INVALID_POW, what << ": INVALID_POW; got " << BlockProcessResultToString(r));
        BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(b.GetHash()) == nullptr && !n.db.BlockExists(b.GetHash()),
                            what << ": nothing indexed or stored");
        BOOST_CHECK_MESSAGE(E2ECountLines(l, "[ProcessNewBlock] ERROR: Block has wrong difficulty") == 1u,
                            what << ": PHASE 2's wrong-difficulty site reached");
        L1gRequireExactLine(l, "  Block nBits:    0x", std::string("  Block nBits:    0x") + a.second, what + " block line");
        L1gRequireExactLine(l, "  Expected nBits: 0x", std::string("  Expected nBits: 0x") + kL1gGenesisHex,
                            what + " expected line");
    }
}

// A-21, block_validation_queue.cpp (QueueBlock's two wrong-difficulty lines):
// a local chainstate whose tip is the block's parent, no checkpoint; the worker
// is not started, the pre-checks run synchronously.
// Behaviour: not queued.
// e18: the same lines, through the stream hex manipulator (the reference form).
// Kills: M25 on block_validation_queue.cpp.
BOOST_FIXTURE_TEST_CASE(l1_gate_a21_hex_block_validation_queue, DilVParamsViolationFixture) {
    L1gRequireA21Premises();
    owned->checkpoints.clear();
    E2ELogCapture log;
    CChainState cs;
    CBlockchainDB db;   // default: no disk I/O; the pre-checks do not touch it
    auto add = [&](CBlockIndex* pprev, int height, const uint256& hash) {
        CBlockHeader hdr;
        hdr.nVersion = CBlockHeader::VDF_VERSION;
        hdr.hashPrevBlock = pprev ? pprev->GetBlockHash() : uint256();
        hdr.nTime = 1700000000 + static_cast<uint32_t>(height) * 60;
        hdr.nBits = Dilithion::g_chainParams->genesisNBits;
        auto idx = std::make_unique<CBlockIndex>(hdr);
        idx->pprev = pprev;
        idx->nHeight = height;
        idx->phashBlock = hash;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* p = idx.get();
        BOOST_REQUIRE(cs.AddBlockIndex(hash, std::move(idx)));
        p->BuildChainWork();
        return p;
    };
    CBlockIndex* genesis = add(nullptr, 0, MakePrev(0x01));
    CBlockIndex* tip = add(genesis, 1, MakePrev(0x02));
    cs.SetTip(tip);
    const uint32_t nTime = 1700000120;
    BOOST_REQUIRE_EQUAL(GetNextWorkRequired(tip, nTime), 0x1d00ffffu);
    CBlockValidationQueue queue(cs, db);
    const std::pair<uint32_t, const char*> arms[] = {{kL1gForged, kL1gForgedHex}, {kL1gLow, kL1gLowHex}};
    for (const auto& a : arms) {
        CBlock b;
        b.nVersion = CBlockHeader::VDF_VERSION;
        b.hashPrevBlock = tip->GetBlockHash();
        b.nTime = nTime;
        b.nBits = a.first;
        b.nNonce = 0;
        const size_t mark = log.Mark();
        const bool queued = queue.QueueBlock(/*peer_id=*/7, b, /*expected_height=*/2, MakePrev(0x03), nullptr);
        const std::string l = log.Since(mark);
        const std::string what = std::string("block_validation_queue [0x") + a.second + "]";
        BOOST_CHECK_MESSAGE(!queued, what << ": not queued");
        BOOST_CHECK_MESSAGE(E2ECountLines(l, "[ValidationQueue] Block from peer 7 has wrong difficulty") == 1u,
                            what << ": the wrong-difficulty site reached");
        L1gRequireExactLine(l, "  Block nBits:    0x", std::string("  Block nBits:    0x") + a.second, what + " block line");
        L1gRequireExactLine(l, "  Expected nBits: 0x", std::string("  Expected nBits: 0x") + kL1gGenesisHex,
                            what + " expected line");
    }
}

// A-21, headerssync.cpp (the four nBits refusal lines): PRESYNC's work bound and
// unusable-nBits lines, then REDOWNLOAD's, each driven through a directly built
// HeadersSyncState with an always-valid proof checker. The bound lines use a
// nonzero threshold; the unusable lines a zero threshold (the bound is inert).
// Behaviour: each batch is refused.
// e18: the same lines, through the stream hex manipulator (the reference form).
// Kills: M25 on headerssync.cpp.
BOOST_AUTO_TEST_CASE(l1_gate_a21_hex_headerssync) {
    const uint32_t kHuge = 0x0100000bu;       // one header's work reaches any configured threshold
    const char* kHugeHex = "100000b";
    const uint32_t kUnusable = 0x0a000000u;   // zero mantissa: unusable for work
    const char* kUnusableHex = "a000000";
    const uint256 threshold = L1gSyncThreshold();
    BOOST_REQUIRE(!::dilithion::consensus::SingleHeaderWorkIsWithinBound(kHuge, threshold));
    BOOST_REQUIRE(::dilithion::consensus::SingleHeaderWorkIsWithinBound(0x1d00ffffu, threshold));
    BOOST_REQUIRE(::dilithion::consensus::SingleHeaderWorkIsWithinBound(kUnusable, uint256()));
    BOOST_REQUIRE(!::dilithion::consensus::NBitsUsableForWork(kUnusable));
    BOOST_REQUIRE(L1gHasHexLetter(kHugeHex) && L1gHasHexLetter(kUnusableHex));
    E2ELogCapture log;
    L1gAlwaysValidChecker checker;
    HeadersSyncParams params;
    params.commitment_period = 1000000;   // no commitment lands on these heights
    const uint256 start = MakePrev(0xA1);

    auto run = [&](const char* what, bool redownload, const uint256& minWork, uint32_t bits, const std::string& prefix,
                   const std::string& expected) {
        HeadersSyncState st(/*peer_id=*/1, params, start, /*chain_start_height=*/0,
                            /*chain_start_work=*/minWork, /*minimum_work=*/minWork, &checker);
        if (redownload) {
            st.ProcessNextHeaders({L1gSyncHeader(0x1d00ffffu, start)}, /*full_headers_available=*/true);
            BOOST_REQUIRE_MESSAGE(st.GetState() == HeadersSyncState::State::REDOWNLOAD,
                                  what << ": premise: promoted to REDOWNLOAD");
        }
        const size_t mark = log.Mark();
        const auto res = st.ProcessNextHeaders({L1gSyncHeader(bits, start)}, /*full_headers_available=*/true);
        const std::string l = log.Since(mark);
        BOOST_CHECK_MESSAGE(!res.success, what << ": the batch is refused");
        L1gRequireExactLine(l, prefix, expected, what);
    };
    run("headerssync PRESYNC work bound", false, threshold, kHuge, "[HeadersSyncState] PRESYNC: single-header work",
        std::string("[HeadersSyncState] PRESYNC: single-header work reaches the minimum-chain-work gate on its own, "
                    "nBits 0x") + kHugeHex);
    run("headerssync PRESYNC unusable nBits", false, uint256(), kUnusable,
        "[HeadersSyncState] Rejecting header with unusable nBits",
        std::string("[HeadersSyncState] Rejecting header with unusable nBits 0x") + kUnusableHex);
    run("headerssync REDOWNLOAD work bound", true, threshold, kHuge, "[HeadersSyncState] REDOWNLOAD: single-header work",
        std::string("[HeadersSyncState] REDOWNLOAD: single-header work reaches the minimum-chain-work gate on its own, "
                    "nBits 0x") + kHugeHex);
    run("headerssync REDOWNLOAD unusable nBits", true, uint256(), kUnusable, "[HeadersSyncState] REDOWNLOAD: unusable nBits",
        std::string("[HeadersSyncState] REDOWNLOAD: unusable nBits 0x") + kUnusableHex);
}

// ===== L1 PR-1: gate and ordering arms (end) =====
// (separator: the liveness arms follow)
// (separator: keep these two lines so the sections merge independently)
// ===== L1 PR-1: liveness arms (A-28, A-29, A-30) (begin) =====
//
// Lane L1 PR-1, contract v460-port-v453-hardening (APPROVED, D-DIL-2026-09-26-5).
// A-28 (liveness while an unusable header is present), A-29 (the moved checks are
// pure), A-30 (bounded work at the moved gate). These reuse the E2E helpers above
// (E2ENode / E2EMakeTaxedBlock / honest 3-output coinbase / the PnbCtxGuard
// pattern) and drive the real ProcessNewBlock -> ActivateBestChain -> ConnectTip.
//
// The suite is closed and reopened around the two extra includes so they land at
// global scope (the same technique the l1_hdr block uses); the anon-namespace
// helpers above stay visible because reopening re-enters namespace vdf_connect_tests.
BOOST_AUTO_TEST_SUITE_END()

#include <amount.h>                  // COIN
#include <node/resource_monitor.h>  // CResourceMonitor: process RSS for A-30

BOOST_AUTO_TEST_SUITE(vdf_connect_tests)

namespace {

// Process RSS (WorkingSetSize on Windows, resident pages on Linux) through the
// production CResourceMonitor, so A-30 reports the same number the node measures.
size_t L1ProcessRSS() {
    CResourceMonitor mon;          // no limit set -> pressure level stays 0
    mon.CheckMemoryPressure();     // samples RSS into m_last_rss
    return mon.GetCurrentMemoryUsage();
}

// A non-coinbase transaction spending outpoint (x, 0). Two calls with the same x
// and a different `tag` give two DISTINCT txids (CheckNoDuplicateTransactions
// passes) that spend the SAME outpoint (the in-block double-spend CHECK 4 / the
// arrival CheckNoDoubleSpends both reject). The scriptSig is arbitrary bytes:
// its content is never signature-verified here because ConnectTip refuses the
// block at the double-spend / input-resolution point of ConnectBlockChecks
// before any signature step, and the arrival path stores it without judging.
CTransactionRef L1SpendOutpoint(const uint256& x, uint8_t tag, uint64_t amount) {
    CTransaction t;
    t.nVersion = 1;
    t.nLockTime = 0;
    t.vin.push_back(CTxIn(COutPoint(x, 0), std::vector<uint8_t>(72, tag)));
    std::array<uint8_t, 20> a;
    a.fill(tag);
    t.vout.push_back(CTxOut(amount, P2PKH(a)));
    return MakeTransactionRef(t);
}

// A committing body that double-spends within the block, built on top of a
// genuine VDF taxed coinbase (so the arrival VDF preflight passes). The header
// still commits to the body (merkle rebuilt over [coinbase, spendA, spendB]);
// the coinbase is unchanged so the VDF proof and its commitment still verify.
// spendA and spendB name the same outpoint, so:
//   * the moved body gate PASSES it (decode + merkle + duplicate-txid all hold);
//   * the arrival CheckNoDoubleSpends of e18 / of the M38 mutant REJECTS it
//     before any persistence, so H is never stored there;
//   * on the L1 head it is stored and ConnectTip refuses it as a connect-time
//     verdict (its in-block double spend / non-existent input), stamping
//     BLOCK_FAILED_VALID, exactly the "commits at arrival, judged at connect"
//     class A-16/A-28 exist for.
CBlock L1MakeCommittingDoubleSpendBody(const uint256& prev, int height,
                                       const std::array<uint8_t, 20>& miner,
                                       uint32_t nBits) {
    CBlock b = E2EMakeTaxedBlock(prev, height, miner, nBits);   // genuine coinbase + proof
    std::vector<CTransactionRef> txs = Fold2Decode(b);          // [coinbase]
    const uint256 x = MakePrev(0x7D);                           // one shared (unowned) outpoint
    txs.push_back(L1SpendOutpoint(x, 0x01, 40ULL * COIN));
    txs.push_back(L1SpendOutpoint(x, 0x02, 30ULL * COIN));
    b.vtx = Fold2Vtx(txs);
    CBlockValidator v;
    b.hashMerkleRoot = v.BuildMerkleRoot(txs);
    b.InvalidateCache();
    return b;
}

// A body whose FIRST transaction has two inputs: it is not coinbase-form, so the
// shared decoder's coinbase-form rule (the choke) refuses it before the merkle
// check. The header commits to the body (merkle rebuilt) and keeps the VDF
// fields of a genuine block, so it is a well-formed header that can be admitted
// to the header store while its body can never pass the gate (A-16 residual).
CBlock L1MakeChokeFailingBody(const uint256& prev, int height,
                              const std::array<uint8_t, 20>& miner,
                              uint32_t nBits) {
    CBlock b = E2EMakeTaxedBlock(prev, height, miner, nBits);   // genuine header (VDF fields, nBits)
    CTransaction twoIn;
    twoIn.nVersion = 1;
    twoIn.nLockTime = 0;
    twoIn.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, 0x01, 0x02, 0x03}));  // null prevout
    twoIn.vin.push_back(CTxIn(COutPoint(MakePrev(0x7E), 0), std::vector<uint8_t>{0x02, 0x11}));  // a second input
    twoIn.vout.push_back(CTxOut(5000000000ULL, P2PKH(miner)));
    std::vector<CTransactionRef> txs{MakeTransactionRef(twoIn)};
    b.vtx = Fold2Vtx(txs);
    CBlockValidator v;
    b.hashMerkleRoot = v.BuildMerkleRoot(txs);
    b.InvalidateCache();
    return b;
}

// Add a connected non-seed peer to `pm`; returns its id.
int L1AddPeer(CPeerManager& pm, uint32_t ipv4) {
    NetProtocol::CAddress addr;
    addr.SetIPv4(ipv4);
    addr.port = 18444;
    auto p = pm.AddPeer(addr);
    BOOST_REQUIRE(p != nullptr);
    return p->id;
}

}  // namespace

// ============================================================================
// A-28(a1): strictly more work. H's parent is the active tip; its committing
// body double-spends. H reaches ConnectTip, is stored and stamped
// BLOCK_FAILED_VALID; the tip stays at H's parent, then moves to an honest
// competitor H' at H's height when it arrives.
//   e18: FAIL — PHASE 2.75's CheckNoDoubleSpends refuses H, so H is never
//        stored or stamped (the "stored"/"stamped" assertions go red on e18).
//   Kills: M24 (a penalty on the connect-failure return — the score-0 assertion),
//          M38 (CheckNoDoubleSpends back in the arrival gate — the "stored" one).
// The re-request-past-120s bound is the DEP-T X cell (listed, not written).
// ============================================================================
BOOST_FIXTURE_TEST_CASE(a28_a1_strictly_more_work_dilv, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int T = 4;
    const uint32_t bits = Dilithion::g_chainParams->genesisNBits;

    E2ENode n("a28_a1", /*bindGlobalChainstate=*/true);
    n.BuildHonest(T, honestMiner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    CBlockIndex* parentTip = n.honest[T];
    const E2EState before = E2ECapture(n);
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A28A101);

    // H: committing double-spend body extending the active tip (strictly more work).
    CBlock H = L1MakeCommittingDoubleSpendBody(parentTip->GetBlockHash(), T + 1, attackMiner, bits);
    const uint256 hHash = H.GetHash();

    const auto trackerT0 = std::chrono::steady_clock::now();   // W cell (LD6)
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, H);
    CBlockIndex* ph = g_chainstate.GetBlockIndex(hHash);
    const uint32_t hDisk = E2EPersistedStatus(n, hHash);
    std::cout << "A28_A1 result=" << BlockProcessResultToString(r)
              << " stored=" << n.db.BlockExists(hHash)
              << " mem=" << (ph ? E2EFlags(ph->nStatus) : std::string("<none>"))
              << " disk=" << E2EFlags(hDisk)
              << " tip_is_parent=" << (g_chainstate.GetTip() == parentTip)
              << " score=" << ctx.peer_manager->GetMisbehaviorScore(P) << std::endl;

    // Head: H is stored and stamped BLOCK_FAILED_VALID at ConnectTip.
    BOOST_CHECK_MESSAGE(n.db.BlockExists(hHash),
        "A-28(a1): a committing body is STORED under H before it is judged");
    BOOST_CHECK_MESSAGE(ph != nullptr && ph->HaveData() && (ph->nStatus & CBlockIndex::BLOCK_FAILED_VALID),
        "A-28(a1): in memory H holds BLOCK_HAVE_DATA and BLOCK_FAILED_VALID");
    // E2EPersistedStatus returns 0xFFFFFFFF for an ABSENT index, a value that
    // carries both flags; refuse it explicitly so an absent index cannot pass (LD7).
    BOOST_CHECK_MESSAGE(hDisk != 0xFFFFFFFFu &&
                        (hDisk & CBlockIndex::BLOCK_HAVE_DATA) && (hDisk & CBlockIndex::BLOCK_FAILED_VALID),
        "A-28(a1): on disk H's index exists and holds BLOCK_HAVE_DATA and BLOCK_FAILED_VALID");
    // The active tip stays at H's parent; the honest chain is untouched.
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == parentTip, "A-28(a1): the active tip stays at H's parent");
    E2ERequireUnchanged(n, before, "A-28(a1) after H");
    // The sender of a committing, connect-invalid body is not scored (kills M24).
    BOOST_CHECK_MESSAGE(ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-28(a1): the sender is not penalised (score="
        << ctx.peer_manager->GetMisbehaviorScore(P) << ")");

    // Liveness: an honest competitor H' at H's height moves the tip.
    CBlock Hp = E2EMakeTaxedBlock(parentTip->GetBlockHash(), T + 1, honestMiner, bits);
    const uint256 hpHash = Hp.GetHash();
    const BlockProcessResult rp = ProcessNewBlock(ctx, n.db, P, Hp);
    std::cout << "A28_A1 competitor result=" << BlockProcessResultToString(rp)
              << " tip_is_competitor=" << (g_chainstate.GetTip()->GetBlockHash() == hpHash)
              << " height=" << g_chainstate.GetHeight() << std::endl;
    BOOST_CHECK_MESSAGE(rp == BlockProcessResult::ACCEPTED, "A-28(a1): the honest competitor connects");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == hpHash,
        "A-28(a1): the tip moves to the honest competitor at H's height");
    BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), T + 1);
    Fold5RequireInWindow("A28_A1_DILV", trackerT0);

    ctx.blockchain_db = nullptr;
}

// ============================================================================
// A-28(a2): equal or lower work. H is a committing double-spend body on a branch
// with less work than the tip (a lower-work sibling of an earlier honest block).
// It is stored (HAVE_DATA) and NEVER judged: no stamp, no ConnectTip, the active
// tip unchanged. It is not re-requested because it holds HAVE_DATA.
//   e18: FAIL — CheckNoDoubleSpends refuses H at PHASE 2.75, so it is not stored.
//   A lower-work branch (height != the tip's) can never trigger the VDF
//   equal-height tip replacement, so ConnectTip is provably never entered.
//   Kills: M38 (double-spend check back in the arrival gate -> not stored -> red).
// ============================================================================
BOOST_FIXTURE_TEST_CASE(a28_a2_lower_work_stored_not_judged_dilv, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int T = 4;
    const uint32_t bits = Dilithion::g_chainParams->genesisNBits;

    E2ENode n("a28_a2", /*bindGlobalChainstate=*/true);
    n.BuildHonest(T, honestMiner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    const E2EState before = E2ECapture(n);
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A28A201);

    // H at height T-1 on a lower-work branch (parent = the honest block at T-2).
    CBlockIndex* branchParent = n.honest[T - 2];
    CBlock H = L1MakeCommittingDoubleSpendBody(branchParent->GetBlockHash(), T - 1, attackMiner, bits);
    const uint256 hHash = H.GetHash();

    const auto trackerT0 = std::chrono::steady_clock::now();   // W cell (LD6)
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, H);
    CBlockIndex* ph = g_chainstate.GetBlockIndex(hHash);
    const uint32_t hDisk = E2EPersistedStatus(n, hHash);
    std::cout << "A28_A2 result=" << BlockProcessResultToString(r)
              << " stored=" << n.db.BlockExists(hHash)
              << " mem=" << (ph ? E2EFlags(ph->nStatus) : std::string("<none>"))
              << " disk=" << E2EFlags(hDisk)
              << " tip_unchanged=" << (g_chainstate.GetTip()->GetBlockHash() == before.tipHash)
              << " score=" << ctx.peer_manager->GetMisbehaviorScore(P) << std::endl;

    // Head: stored, never judged (no stamp), tip unchanged, not re-requested.
    BOOST_CHECK_MESSAGE(n.db.BlockExists(hHash), "A-28(a2): the committing body is STORED under H");
    BOOST_CHECK_MESSAGE(ph != nullptr && ph->HaveData() && !ph->IsInvalid(),
        "A-28(a2): in memory H holds BLOCK_HAVE_DATA and no BLOCK_FAILED_* (never judged)");
    BOOST_CHECK_MESSAGE((hDisk & CBlockIndex::BLOCK_HAVE_DATA) && (hDisk & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "A-28(a2): on disk H holds BLOCK_HAVE_DATA and no BLOCK_FAILED_*");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == before.tipHash,
        "A-28(a2): the active tip is unchanged");
    E2ERequireUnchanged(n, before, "A-28(a2) after H");
    BOOST_CHECK_MESSAGE(ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-28(a2): the sender is not scored");
    Fold5RequireInWindow("A28_A2_DILV", trackerT0);

    ctx.blockchain_db = nullptr;
}

// ============================================================================
// A-28(b): the choke residual. A VDF-valid header H whose committing body fails
// the coinbase-form rule (a first transaction with two inputs). At every
// checkpoint the active tip is the honest valid chain's tip; the best header may
// remain H while H's chain has at least the honest chain's work; H is never
// stored and never FAILED_VALID. K = 20 repeats change nothing. Then the honest
// chain is extended until it strictly out-works H, and both the active tip and
// the best header become the honest tip.
//   Classes: the liveness half is C (holds on e18 and on the head); the
//   never-stored half is P (e18 stores H and CHECK 0 stamps it at connect).
//
// The arm runs in the below-checkpoint (IBD) shape (skipPoWCheck), which is the
// regime where e18 reaches connect for the choke residual: with PHASE 2 / 2.5
// skipped, e18 has no arrival coinbase-form or VDF-preflight gate, so it stores
// H and ConnectTip's CHECK 0 stamps it BLOCK_FAILED_VALID. On the L1 head the
// body gate runs BEFORE any skip flag, so H is refused with nothing recorded.
// (MEASURED: above a checkpoint, e18's VDF preflight refuses a non-coinbase first
// transaction before storage, so the never-stored delta only manifests below a
// checkpoint — see DEVIATIONS.)
// ============================================================================
BOOST_FIXTURE_TEST_CASE(a28_b_choke_residual_liveness_dilv, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int T = 4, K = 20;
    const uint32_t bits = Dilithion::g_chainParams->genesisNBits;

    E2ENode n("a28_b", /*bindGlobalChainstate=*/true);
    n.BuildHonest(T, honestMiner);
    // A checkpoint far above the tip: the deliveries below run with skipPoWCheck
    // (the IBD shape), so on e18 the choke residual reaches connect and is stamped.
    Dilithion::g_chainParams->checkpoints.emplace_back(T + 10, MakePrev(0xCD));
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->GetHighestCheckpointHeight(), T + 10);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    CBlockIndex* honestTipT = n.honest[T];
    const E2EState before = E2ECapture(n);
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A28B001);

    // H: a well-formed VDF header at T+1 whose body fails the coinbase-form choke.
    CBlock H = L1MakeChokeFailingBody(honestTipT->GetBlockHash(), T + 1, attackMiner, bits);
    const uint256 hHash = H.GetHash();
    hm.OnBlockActivated(H, hHash);   // admit H's header: best header at T+1
    BOOST_REQUIRE_MESSAGE(hm.GetBestHeaderHash() == hHash,
        "A-28(b) premise: H's header is the best header at T+1");

    // K deliveries of H's body: each refused by the gate with nothing recorded.
    const auto trackerT0 = std::chrono::steady_clock::now();   // W cell (LD6)
    for (int k = 0; k < K; ++k) {
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, H, (k % 2) ? &hHash : nullptr);
        const bool stored = n.db.BlockExists(hHash);
        CBlockIndex* ph = g_chainstate.GetBlockIndex(hHash);
        const bool failed = ph && ph->IsInvalid();
        if (k == 0 || k == K - 1)
            std::cout << "A28_B k=" << k << " result=" << BlockProcessResultToString(r)
                      << " stored=" << stored << " failed_valid=" << failed
                      << " best_is_H=" << (hm.GetBestHeaderHash() == hHash)
                      << " tip_is_honest=" << (g_chainstate.GetTip() == honestTipT)
                      << " score=" << ctx.peer_manager->GetMisbehaviorScore(P) << std::endl;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, "A-28(b): H's body is refused");
        // never-stored half (P): e18 stores H and stamps it at connect.
        BOOST_CHECK_MESSAGE(!stored, "A-28(b): H is never stored (choke residual)");
        BOOST_CHECK_MESSAGE(!failed, "A-28(b): H is never FAILED_VALID");
        // liveness half (C): the active tip is the honest chain's tip throughout.
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == honestTipT,
            "A-28(b): the active tip stays the honest tip while H is present");
        E2ERequireUnchanged(n, before, "A-28(b) delivery " + std::to_string(k));
    }
    BOOST_CHECK_MESSAGE(ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-28(b): the sender of the choke-failing body is not scored");

    // Extend the honest chain past H so it strictly out-works H's chain.
    CBlock d1 = E2EMakeTaxedBlock(honestTipT->GetBlockHash(), T + 1, honestMiner, bits);
    const uint256 d1Hash = d1.GetHash();
    BOOST_REQUIRE(ProcessNewBlock(ctx, n.db, P, d1) == BlockProcessResult::ACCEPTED);
    hm.OnBlockActivated(d1, d1Hash);
    CBlockIndex* d1Idx = g_chainstate.GetBlockIndex(d1Hash);
    BOOST_REQUIRE(d1Idx != nullptr);
    CBlock d2 = E2EMakeTaxedBlock(d1Hash, T + 2, honestMiner, bits);
    const uint256 d2Hash = d2.GetHash();
    BOOST_REQUIRE(ProcessNewBlock(ctx, n.db, P, d2) == BlockProcessResult::ACCEPTED);
    hm.OnBlockActivated(d2, d2Hash);

    std::cout << "A28_B out-worked tip_is_d2=" << (g_chainstate.GetTip()->GetBlockHash() == d2Hash)
              << " best_is_d2=" << (hm.GetBestHeaderHash() == d2Hash)
              << " height=" << g_chainstate.GetHeight()
              << " H_stored=" << n.db.BlockExists(hHash) << std::endl;
    // Ends: the active tip and the best header are both the honest tip.
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == d2Hash,
        "A-28(b): the active tip is the extended honest tip");
    BOOST_CHECK_MESSAGE(hm.GetBestHeaderHash() == d2Hash,
        "A-28(b): the best header is the extended honest tip, having strictly out-worked H");
    BOOST_CHECK_MESSAGE(!n.db.BlockExists(hHash), "A-28(b): H is still never stored");
    Fold5RequireInWindow("A28_B_DILV", trackerT0);

    Dilithion::g_chainParams->checkpoints.clear();
    ctx.blockchain_db = nullptr;
}

// ============================================================================
// A-28 on DIL (legacy RandomX blocks). The three DilV arms above, mirrored on a
// DIL mainnet chain: the same assertions, the same heights, the same regime.
//
// Every block is a legacy DIL block at MAX_DIFFICULTY_BITS (0x1f0fffff), the
// easiest target the connect gate allows, carrying real RandomX proof of work
// under the unit-test key (Fold2MineDIL). Target sanity and hash-under-target
// stay on at arrival and at ConnectTip, and every block here satisfies both.
// The block contents are fixed, so the nonces are too: each is pinned as a hint
// (found once by the search from 0), and the search stays the fallback.
//
// Params (the fixture's own copy): dfmpActivationHeight is moved above every
// height these arms reach, so each block is a pre-DFMP block and ConnectTip's
// coinbase-MIK check does not apply (the fold2 DIL cases make the same
// adaptation at height 1). Heights stay below nBitsConnectInvariantHeight
// (the DIL knob), so ConnectTip's retarget equality is off; below the first retarget
// and EDA heights GetNextWorkRequired returns the parent's nBits, so the arrival
// difficulty check holds for a chain at one fixed nBits.
//
// Tracker W cells: every block is built and mined before the first tracker
// operation (the first ProcessNewBlock); the case then times itself to its last
// assertion (Fold5RequireInWindow). The past-120 s (X) cell is DEP-T, not written.
// ============================================================================
namespace {

constexpr int kL1DILT = 4;                        // the honest tip height, as in the DilV arms
constexpr int kL1DILDfmpActivationHeight = 1000;  // above every height these arms reach

// nTime for a block at `height`: strictly increasing, 60 s apart (far inside
// the EDA threshold, so the required nBits stays the parent's).
uint32_t L1DILTime(int height) { return 1700000000u + 60u * static_cast<uint32_t>(height); }

// Nonces found by Fold2MineDIL's search from nonce 0 (hints; the search is the
// fallback). Measured from 0: 26 to 13,519 tries per block (0.7 s to 278 s).
constexpr uint32_t kL1DILNonceHonest[kL1DILT + 1] = {0, 3186, 901, 3998, 568};  // [h]; height 0 is not mined
constexpr uint32_t kL1DILNonceHonestT1 = 3284;   // honest block at T+1: (a1)'s H', (b)'s d1
constexpr uint32_t kL1DILNonceHonestT2 = 5994;   // honest block at T+2: (b)'s d2
constexpr uint32_t kL1DILNonceA1 = 13518;        // (a1) H: double spend at T+1
constexpr uint32_t kL1DILNonceA2 = 25;           // (a2) H: double spend at T-1
constexpr uint32_t kL1DILNonceB = 1130;          // (b) H: choke-failing body at T+1

// A persisted status for a log line: "<absent>" when no index is on disk.
std::string L1DiskFlags(uint32_t s) { return s == 0xFFFFFFFFu ? std::string("<absent>") : E2EFlags(s); }

void L1DILAdjustParams(Dilithion::ChainParams& p) {
    p.dfmpActivationHeight = kL1DILDfmpActivationHeight;
    BOOST_REQUIRE(kL1DILT + 2 < p.dfmpActivationHeight);
    BOOST_REQUIRE(kL1DILT + 2 < p.nBitsConnectInvariantHeight);
    BOOST_REQUIRE(!p.IsDilV() && !p.IsRegtest());
}

// Mine `b` (real RandomX, to its own nBits) from `hint`; `what` names the block
// in the log line that precedes Fold2MineDIL's own nonce / tries / ms line.
void L1MineDIL(CBlock& b, const char* what, uint32_t hint) {
    std::cout << "L1_DIL_MINE block=" << what << " hint=" << hint << std::endl;
    Fold2MineDIL(b, hint);
}

// Replace a DIL block's body with `txs` (merkle root rebuilt); the header's
// other fields are kept. The block is not mined.
void L1DILSetBody(CBlock& b, const std::vector<CTransactionRef>& txs) {
    b.vtx = Fold2Vtx(txs);
    CBlockValidator v;
    b.hashMerkleRoot = v.BuildMerkleRoot(txs);
    b.InvalidateCache();
}

// Fold2MakeDILTaxedBlock's rule-conformant taxed coinbase at MAX_DIFFICULTY_BITS,
// with its miner output paid to `miner`, so the honest and the attacking
// coinbases differ (as the DilV arms' do). Not mined.
CBlock L1MakeDILBlock(const uint256& prev, int height, const std::array<uint8_t, 20>& miner) {
    CBlock b = Fold2MakeDILTaxedBlock(prev, height, MAX_DIFFICULTY_BITS, L1DILTime(height));
    std::vector<CTransactionRef> txs = Fold2Decode(b);
    CTransaction cb = Fold2CopyTx(*txs[0]);
    cb.vout[0].scriptPubKey = P2PKH(miner);
    txs[0] = MakeTransactionRef(cb);
    L1DILSetBody(b, txs);
    return b;
}

// The DIL twin of L1MakeCommittingDoubleSpendBody: [coinbase, spendA, spendB],
// the two spends naming one outpoint. The body commits to the header. Not mined.
CBlock L1MakeDILDoubleSpendBody(const uint256& prev, int height, const std::array<uint8_t, 20>& miner) {
    CBlock b = L1MakeDILBlock(prev, height, miner);
    std::vector<CTransactionRef> txs = Fold2Decode(b);
    const uint256 x = MakePrev(0x7D);
    txs.push_back(L1SpendOutpoint(x, 0x01, 40ULL * COIN));
    txs.push_back(L1SpendOutpoint(x, 0x02, 30ULL * COIN));
    L1DILSetBody(b, txs);
    return b;
}

// The DIL twin of L1MakeChokeFailingBody: the only transaction has two inputs,
// so it is not coinbase-form and the decoder's choke refuses it. The header
// commits to the body. Not mined.
CBlock L1MakeDILChokeFailingBody(const uint256& prev, int height, const std::array<uint8_t, 20>& miner) {
    CBlock b = L1MakeDILBlock(prev, height, miner);
    CTransaction twoIn;
    twoIn.nVersion = 1;
    twoIn.nLockTime = 0;
    twoIn.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, 0x01, 0x02, 0x03}));  // null prevout
    twoIn.vin.push_back(CTxIn(COutPoint(MakePrev(0x7E), 0), std::vector<uint8_t>{0x02, 0x11}));  // a second input
    twoIn.vout.push_back(CTxOut(5000000000ULL, P2PKH(miner)));
    L1DILSetBody(b, {MakeTransactionRef(twoIn)});
    return b;
}

// The honest DIL chain 0..kL1DILT (miner 0x11), mined; height 0 is not (ConnectTip
// judges work from height 1).
std::vector<CBlock> L1DILHonestChain() {
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::vector<CBlock> chain;
    uint256 prev;
    for (int h = 0; h <= kL1DILT; ++h) {
        CBlock b = L1MakeDILBlock(prev, h, honestMiner);
        if (h > 0) {
            const std::string what = "honest_h" + std::to_string(h);
            L1MineDIL(b, what.c_str(), kL1DILNonceHonest[h]);
        }
        chain.push_back(b);
        prev = chain.back().GetHash();
    }
    return chain;
}

// The honest DIL block at kL1DILT + 1 on top of `chain`, mined.
CBlock L1DILHonestNext(const std::vector<CBlock>& chain) {
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    CBlock b = L1MakeDILBlock(chain[kL1DILT].GetHash(), kL1DILT + 1, honestMiner);
    L1MineDIL(b, "honest_T1", kL1DILNonceHonestT1);
    return b;
}

// Connect `chain` into `n` through ActivateBestChain (E2ENode::BuildHonest's
// method, with these DIL blocks in place of its VDF ones).
void L1ConnectHonestDIL(E2ENode& n, const std::vector<CBlock>& chain) {
    CBlockIndex* parent = nullptr;
    for (const CBlock& blk : chain) {
        CBlockIndex* p = n.Stage(blk, parent);
        bool reorg = false;
        BOOST_REQUIRE_MESSAGE(n.cs.ActivateBestChain(p, blk, reorg),
            "honest DIL block " << p->nHeight << " must connect through ActivateBestChain");
        BOOST_REQUIRE_MESSAGE(n.cs.GetTip() == p, "honest DIL block " << p->nHeight << " must become the tip");
        n.honest.push_back(p);
        n.honestBlocks.push_back(blk);
        parent = p;
    }
    BOOST_REQUIRE_EQUAL(n.cs.GetHeight(), static_cast<int>(chain.size()) - 1);
}

}  // namespace

// A-28(a1) on DIL: the DilV a1 arm, mirrored. H extends the active tip (strictly
// more work) with a committing double-spend body; on the head it is stored and
// stamped BLOCK_FAILED_VALID at ConnectTip, the tip stays at H's parent, and an
// honest competitor H' at H's height then moves the tip.
//   e18: FAIL — PHASE 2.75's CheckNoDoubleSpends refuses H (never stored or stamped).
//   Kills: M24 (the score-0 assertion), M38 (the "stored" assertion).
BOOST_FIXTURE_TEST_CASE(a28_a1_strictly_more_work_dil, DILMainnetViolationFixture) {
    L1DILAdjustParams(*owned);
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int T = kL1DILT;

    // Every block, built and mined before the first tracker operation.
    const std::vector<CBlock> chain = L1DILHonestChain();
    CBlock H = L1MakeDILDoubleSpendBody(chain[T].GetHash(), T + 1, attackMiner);
    L1MineDIL(H, "a1_H", kL1DILNonceA1);
    const CBlock Hp = L1DILHonestNext(chain);
    const uint256 hHash = H.GetHash();
    const uint256 hpHash = Hp.GetHash();
    BOOST_REQUIRE(hHash != hpHash);

    E2ENode n("a28_a1_dil", /*bindGlobalChainstate=*/true);
    L1ConnectHonestDIL(n, chain);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    CBlockIndex* parentTip = n.honest[T];
    const E2EState before = E2ECapture(n);
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A28A1D1);

    const auto trackerT0 = std::chrono::steady_clock::now();
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, H);
    CBlockIndex* ph = g_chainstate.GetBlockIndex(hHash);
    const uint32_t hDisk = E2EPersistedStatus(n, hHash);
    std::cout << "A28_A1_DIL result=" << BlockProcessResultToString(r)
              << " stored=" << n.db.BlockExists(hHash)
              << " mem=" << (ph ? E2EFlags(ph->nStatus) : std::string("<none>"))
              << " disk=" << L1DiskFlags(hDisk)
              << " tip_is_parent=" << (g_chainstate.GetTip() == parentTip)
              << " score=" << ctx.peer_manager->GetMisbehaviorScore(P) << std::endl;

    // Head: H is stored and stamped BLOCK_FAILED_VALID at ConnectTip.
    BOOST_CHECK_MESSAGE(n.db.BlockExists(hHash),
        "A-28(a1) DIL: a committing body is STORED under H before it is judged");
    BOOST_CHECK_MESSAGE(ph != nullptr && ph->HaveData() && (ph->nStatus & CBlockIndex::BLOCK_FAILED_VALID),
        "A-28(a1) DIL: in memory H holds BLOCK_HAVE_DATA and BLOCK_FAILED_VALID");
    // (E2EPersistedStatus answers 0xFFFFFFFF when no index is on disk, a value
    // whose bits include both flags, so an absent index is refused explicitly.)
    BOOST_CHECK_MESSAGE(hDisk != 0xFFFFFFFFu &&
                        (hDisk & CBlockIndex::BLOCK_HAVE_DATA) && (hDisk & CBlockIndex::BLOCK_FAILED_VALID),
        "A-28(a1) DIL: on disk H holds BLOCK_HAVE_DATA and BLOCK_FAILED_VALID");
    // The active tip stays at H's parent; the honest chain is untouched.
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == parentTip, "A-28(a1) DIL: the active tip stays at H's parent");
    E2ERequireUnchanged(n, before, "A-28(a1) DIL after H");
    // The sender of a committing, connect-invalid body is not scored (kills M24).
    BOOST_CHECK_MESSAGE(ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-28(a1) DIL: the sender is not penalised (score="
        << ctx.peer_manager->GetMisbehaviorScore(P) << ")");

    // Liveness: an honest competitor H' at H's height moves the tip.
    const BlockProcessResult rp = ProcessNewBlock(ctx, n.db, P, Hp);
    std::cout << "A28_A1_DIL competitor result=" << BlockProcessResultToString(rp)
              << " tip_is_competitor=" << (g_chainstate.GetTip()->GetBlockHash() == hpHash)
              << " height=" << g_chainstate.GetHeight() << std::endl;
    BOOST_CHECK_MESSAGE(rp == BlockProcessResult::ACCEPTED, "A-28(a1) DIL: the honest competitor connects");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == hpHash,
        "A-28(a1) DIL: the tip moves to the honest competitor at H's height");
    BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), T + 1);

    Fold5RequireInWindow("A28_A1_DIL", trackerT0);
    ctx.blockchain_db = nullptr;
}

// A-28(a2) on DIL: the DilV a2 arm, mirrored. H is a committing double-spend
// body at T-1 on a lower-work branch (parent = the honest block at T-2). It is
// stored (HAVE_DATA) and never judged: no stamp, the active tip unchanged.
//   e18: FAIL — CheckNoDoubleSpends refuses H at PHASE 2.75, so it is not stored.
//   Kills: M38 (the "stored" assertion).
BOOST_FIXTURE_TEST_CASE(a28_a2_lower_work_stored_not_judged_dil, DILMainnetViolationFixture) {
    L1DILAdjustParams(*owned);
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int T = kL1DILT;

    const std::vector<CBlock> chain = L1DILHonestChain();
    CBlock H = L1MakeDILDoubleSpendBody(chain[T - 2].GetHash(), T - 1, attackMiner);
    L1MineDIL(H, "a2_H", kL1DILNonceA2);
    const uint256 hHash = H.GetHash();

    E2ENode n("a28_a2_dil", /*bindGlobalChainstate=*/true);
    L1ConnectHonestDIL(n, chain);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    const E2EState before = E2ECapture(n);
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A28A2D1);
    BOOST_REQUIRE(H.hashPrevBlock == n.honest[T - 2]->GetBlockHash());

    const auto trackerT0 = std::chrono::steady_clock::now();
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, H);
    CBlockIndex* ph = g_chainstate.GetBlockIndex(hHash);
    const uint32_t hDisk = E2EPersistedStatus(n, hHash);
    std::cout << "A28_A2_DIL result=" << BlockProcessResultToString(r)
              << " stored=" << n.db.BlockExists(hHash)
              << " mem=" << (ph ? E2EFlags(ph->nStatus) : std::string("<none>"))
              << " disk=" << L1DiskFlags(hDisk)
              << " tip_unchanged=" << (g_chainstate.GetTip()->GetBlockHash() == before.tipHash)
              << " score=" << ctx.peer_manager->GetMisbehaviorScore(P) << std::endl;

    // Head: stored, never judged (no stamp), tip unchanged, not re-requested.
    BOOST_CHECK_MESSAGE(n.db.BlockExists(hHash), "A-28(a2) DIL: the committing body is STORED under H");
    BOOST_CHECK_MESSAGE(ph != nullptr && ph->HaveData() && !ph->IsInvalid(),
        "A-28(a2) DIL: in memory H holds BLOCK_HAVE_DATA and no BLOCK_FAILED_* (never judged)");
    BOOST_CHECK_MESSAGE((hDisk & CBlockIndex::BLOCK_HAVE_DATA) && (hDisk & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "A-28(a2) DIL: on disk H holds BLOCK_HAVE_DATA and no BLOCK_FAILED_*");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == before.tipHash,
        "A-28(a2) DIL: the active tip is unchanged");
    E2ERequireUnchanged(n, before, "A-28(a2) DIL after H");
    BOOST_CHECK_MESSAGE(ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-28(a2) DIL: the sender is not scored");

    Fold5RequireInWindow("A28_A2_DIL", trackerT0);
    ctx.blockchain_db = nullptr;
}

// A-28(b) on DIL: the DilV b arm, mirrored, in the same below-checkpoint (IBD)
// regime (LD1): a checkpoint above the tip, so PHASE 2 / 2.5 are skipped. H is a
// PoW-valid DIL header at T+1 whose committing body fails the coinbase-form
// choke. At every checkpoint of the arm the active tip is the honest tip; H is
// never stored and never FAILED_VALID; K = 20 repeats change nothing. The honest
// chain is then extended until it strictly out-works H, and both the active tip
// and the best header become the honest tip.
//   Classes: the liveness half is C; the never-stored half is P (e18 stores H and
//   CHECK 0 stamps it at connect).
BOOST_FIXTURE_TEST_CASE(a28_b_choke_residual_liveness_dil, DILMainnetViolationFixture) {
    L1DILAdjustParams(*owned);
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    std::array<uint8_t, 20> attackMiner; attackMiner.fill(0x22);
    const int T = kL1DILT, K = 20;

    const std::vector<CBlock> chain = L1DILHonestChain();
    CBlock H = L1MakeDILChokeFailingBody(chain[T].GetHash(), T + 1, attackMiner);
    L1MineDIL(H, "b_H", kL1DILNonceB);
    const CBlock d1 = L1DILHonestNext(chain);
    CBlock d2 = L1MakeDILBlock(d1.GetHash(), T + 2, honestMiner);
    L1MineDIL(d2, "honest_T2", kL1DILNonceHonestT2);
    const uint256 hHash = H.GetHash();
    const uint256 d1Hash = d1.GetHash();
    const uint256 d2Hash = d2.GetHash();

    E2ENode n("a28_b_dil", /*bindGlobalChainstate=*/true);
    L1ConnectHonestDIL(n, chain);
    // A checkpoint far above the tip: the deliveries below run with skipPoWCheck
    // (the IBD shape), the regime in which e18 stores the choke residual (LD1).
    Dilithion::g_chainParams->checkpoints.emplace_back(T + 10, MakePrev(0xCD));
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->GetHighestCheckpointHeight(), T + 10);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    CBlockIndex* honestTipT = n.honest[T];
    const E2EState before = E2ECapture(n);
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A28B0D1);

    hm.OnBlockActivated(H, hHash);   // admit H's header: best header at T+1
    BOOST_REQUIRE_MESSAGE(hm.GetBestHeaderHash() == hHash,
        "A-28(b) DIL premise: H's header is the best header at T+1");

    // K deliveries of H's body: each refused by the gate with nothing recorded.
    const auto trackerT0 = std::chrono::steady_clock::now();
    for (int k = 0; k < K; ++k) {
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, H, (k % 2) ? &hHash : nullptr);
        const bool stored = n.db.BlockExists(hHash);
        CBlockIndex* ph = g_chainstate.GetBlockIndex(hHash);
        const bool failed = ph && ph->IsInvalid();
        if (k == 0 || k == K - 1)
            std::cout << "A28_B_DIL k=" << k << " result=" << BlockProcessResultToString(r)
                      << " stored=" << stored << " failed_valid=" << failed
                      << " mem=" << (ph ? E2EFlags(ph->nStatus) : std::string("<none>"))
                      << " disk=" << L1DiskFlags(E2EPersistedStatus(n, hHash))
                      << " best_is_H=" << (hm.GetBestHeaderHash() == hHash)
                      << " tip_is_honest=" << (g_chainstate.GetTip() == honestTipT)
                      << " score=" << ctx.peer_manager->GetMisbehaviorScore(P) << std::endl;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, "A-28(b) DIL: H's body is refused");
        // never-stored half (P): e18 stores H and stamps it at connect.
        BOOST_CHECK_MESSAGE(!stored, "A-28(b) DIL: H is never stored (choke residual)");
        BOOST_CHECK_MESSAGE(!failed, "A-28(b) DIL: H is never FAILED_VALID");
        // liveness half (C): the active tip is the honest chain's tip throughout.
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == honestTipT,
            "A-28(b) DIL: the active tip stays the honest tip while H is present");
        E2ERequireUnchanged(n, before, "A-28(b) DIL delivery " + std::to_string(k));
    }
    BOOST_CHECK_MESSAGE(ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-28(b) DIL: the sender of the choke-failing body is not scored");

    // Extend the honest chain past H so it strictly out-works H's chain.
    BOOST_REQUIRE(ProcessNewBlock(ctx, n.db, P, d1) == BlockProcessResult::ACCEPTED);
    hm.OnBlockActivated(d1, d1Hash);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(d1Hash) != nullptr);
    BOOST_REQUIRE(ProcessNewBlock(ctx, n.db, P, d2) == BlockProcessResult::ACCEPTED);
    hm.OnBlockActivated(d2, d2Hash);

    std::cout << "A28_B_DIL out-worked tip_is_d2=" << (g_chainstate.GetTip()->GetBlockHash() == d2Hash)
              << " best_is_d2=" << (hm.GetBestHeaderHash() == d2Hash)
              << " height=" << g_chainstate.GetHeight()
              << " H_stored=" << n.db.BlockExists(hHash) << std::endl;
    // Ends: the active tip and the best header are both the honest tip.
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == d2Hash,
        "A-28(b) DIL: the active tip is the extended honest tip");
    BOOST_CHECK_MESSAGE(hm.GetBestHeaderHash() == d2Hash,
        "A-28(b) DIL: the best header is the extended honest tip, having strictly out-worked H");
    BOOST_CHECK_MESSAGE(!n.db.BlockExists(hHash), "A-28(b) DIL: H is still never stored");

    Fold5RequireInWindow("A28_B_DIL", trackerT0);
    Dilithion::g_chainParams->checkpoints.clear();
    ctx.blockchain_db = nullptr;
}

// ============================================================================
// A-29: the moved checks are pure. An honest block delivered while the
// chainstate is not yet built (parent unknown) passes the gate and reaches the
// orphan path unchanged. Class C: passes on e18 and on the head.
// ============================================================================
BOOST_FIXTURE_TEST_CASE(a29_moved_checks_pure_orphan_dilv, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    std::array<uint8_t, 20> miner; miner.fill(0x11);

    E2ENode n("a29_dilv", /*bindGlobalChainstate=*/true);
    n.BuildHonest(0, miner);   // only the height-0 block: the chainstate is not yet built
    const E2EState before = E2ECapture(n);

    const uint256 unknownParent = MakePrev(0x99);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(unknownParent) == nullptr);
    CBlock b = E2EMakeTaxedBlock(unknownParent, 1, miner, Dilithion::g_chainParams->genesisNBits);
    const uint256 bHash = b.GetHash();

    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b);
    const bool pooled = ctx.orphan_manager->HaveOrphanBlock(bHash);
    std::cout << "A29_DILV result=" << BlockProcessResultToString(r)
              << " pooled=" << pooled << " indexed=" << (g_chainstate.GetBlockIndex(bHash) != nullptr)
              << " tip_unchanged=" << (g_chainstate.GetTip()->GetBlockHash() == before.tipHash) << std::endl;
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ORPHAN, "A-29 (DilV): the honest block reaches the orphan path");
    BOOST_CHECK_MESSAGE(pooled, "A-29 (DilV): the honest block is in the orphan pool");
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(bHash) == nullptr,
        "A-29 (DilV): an orphan is not added to the chainstate index");
    E2ERequireUnchanged(n, before, "A-29 (DilV)");
}

// A-29 on DIL: a legacy block delivered below a checkpoint (the IBD "not yet
// built" shape, so PHASE 2 and PHASE 2.5 are skipped) with an unknown parent and
// an empty chainstate passes the gate and reaches the orphan path.
BOOST_FIXTURE_TEST_CASE(a29_moved_checks_pure_orphan_dil, DILMainnetViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();     // clears checkpoints, asserts none, legacy selector, no fork
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    ctx.orphan_manager = std::make_unique<COrphanManager>();

    E2ENode n("a29_dil", /*bindGlobalChainstate=*/true);   // empty chainstate (no honest chain built)
    // A checkpoint far above the (empty) chain: currentChainHeight < checkpoint => skipPoWCheck.
    Dilithion::g_chainParams->checkpoints.emplace_back(100, MakePrev(0xCD));
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->GetHighestCheckpointHeight(), 100);
    BOOST_REQUIRE(g_chainstate.GetTip() == nullptr);
    const int heightBefore = g_chainstate.GetHeight();

    const uint256 unknownParent = MakePrev(0x99);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(unknownParent) == nullptr);
    CBlock b = E2EMakeDILBlock(unknownParent, 0x1d00ffffu, 0);   // honest single-coinbase legacy block
    const uint256 bHash = b.GetHash();

    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, b);
    const bool pooled = ctx.orphan_manager->HaveOrphanBlock(bHash);
    std::cout << "A29_DIL result=" << BlockProcessResultToString(r)
              << " pooled=" << pooled << " indexed=" << (g_chainstate.GetBlockIndex(bHash) != nullptr)
              << " tip_null=" << (g_chainstate.GetTip() == nullptr)
              << " height=" << g_chainstate.GetHeight() << std::endl;
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ORPHAN, "A-29 (DIL): the honest block reaches the orphan path");
    BOOST_CHECK_MESSAGE(pooled, "A-29 (DIL): the honest block is in the orphan pool");
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(bHash) == nullptr,
        "A-29 (DIL): an orphan is not added to the chainstate index");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == nullptr, "A-29 (DIL): the empty chainstate is unchanged");
    BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), heightBefore);
    Dilithion::g_chainParams->checkpoints.clear();
}

// ============================================================================
// A-30(a): a maximal permitted body through the moved gate (close to the 4 MiB
// vtx cap and the 100,000-transaction cap the decoder allows). Reports wall time
// and RSS. Class C. The gate is the decode + merkle-root + duplicate-txid triple
// (CBlockValidator, the exact predicates ProcessNewBlock's body gate runs), a
// pure function of the block bytes, so this is chain-agnostic.
// ============================================================================
BOOST_AUTO_TEST_CASE(a30_a_maximal_body_gate_cost_measured) {
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    // Coinbase-form first transaction.
    {
        CTransaction cb;
        cb.nVersion = 1; cb.nLockTime = 0;
        cb.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, 0x01, 0x02, 0x03}));
        std::array<uint8_t, 20> a; a.fill(0x55);
        cb.vout.push_back(CTxOut(5000000000ULL, P2PKH(a)));
        txs.push_back(MakeTransactionRef(cb));
    }
    const size_t kMaxTx = 100000;
    const size_t kMaxBytes = 4 * 1024 * 1024;
    size_t bytes = 0;
    {
        std::vector<uint8_t> head; WriteCompactSize(head, 1);
        bytes = head.size() + txs[0]->Serialize().size();
    }
    std::array<uint8_t, 20> spkFill; spkFill.fill(0x66);
    for (size_t i = 1; i < kMaxTx; ++i) {
        CTransaction t;
        t.nVersion = 1; t.nLockTime = 0;
        // Distinct output value per index => distinct txid (duplicate-txid check
        // must PASS on a well-formed maximal body). Zero inputs keeps each tx
        // minimal, packing the body as densely as the decoder allows.
        t.vout.push_back(CTxOut(1000ULL + i, P2PKH(spkFill)));
        CTransactionRef ref = MakeTransactionRef(t);
        const size_t sz = ref->Serialize().size();
        if (bytes + sz > kMaxBytes) break;
        txs.push_back(ref);
        bytes += sz;
    }
    CBlock b;
    b.vtx = Fold2Vtx(txs);
    b.hashMerkleRoot = v.BuildMerkleRoot(txs);
    b.InvalidateCache();

    const size_t rssBefore = L1ProcessRSS();
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<CTransactionRef> decoded;
    std::string err;
    const bool okDecode = v.DeserializeBlockTransactions(b, decoded, err);
    const bool okMerkle = okDecode && v.VerifyMerkleRoot(b, decoded, err);
    const bool okDup = okMerkle && v.CheckNoDuplicateTransactions(decoded, err);
    const auto t1 = std::chrono::steady_clock::now();
    const size_t rssAfter = L1ProcessRSS();
    const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

    std::cout << "A30_A txs=" << txs.size() << " vtx_bytes=" << b.vtx.size()
              << " gate_ms=" << ms
              << " rss_before_bytes=" << rssBefore << " rss_after_bytes=" << rssAfter << std::endl;
    BOOST_CHECK_MESSAGE(okDecode && okMerkle && okDup,
        "A-30(a): a maximal well-formed body passes the gate: " << err);
    BOOST_CHECK_MESSAGE(txs.size() >= 50000,
        "A-30(a): the body must approach the caps (got " << txs.size() << " transactions)");
    // Wall time is a reported value; the only pass/fail is a generous, stated bound.
    BOOST_CHECK_MESSAGE(ms < 30000,
        "A-30(a): the gate over a maximal body completes under the stated 30 s bound (got " << ms << " ms)");
}

// ============================================================================
// A-30(b): K = 100 repeated malformed bodies from one peer. No state change,
// score 0 on the head, bounded time per body; RSS before and after reported.
//   e18: scores 100 for some malformed shapes (measured and declared). Class C
//   on the head; the score cell differs on e18 and is recorded as measured.
// ============================================================================
BOOST_FIXTURE_TEST_CASE(a30_b_repeated_malformed_bounded_dilv, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner; miner.fill(0x11);
    const int T = 3, K = 100;

    E2ENode n("a30_b", /*bindGlobalChainstate=*/true);
    n.BuildHonest(T, miner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.orphan_manager = std::make_unique<COrphanManager>();
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    CHeadersManager& hm = *ctx.headers_manager;
    const E2EState before = E2ECapture(n);
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A30B001);

    // The best header at T+1 whose (malformed) bodies arrive.
    CBlock base = E2EMakeTaxedBlock(n.honest[T]->GetBlockHash(), T + 1, miner,
                                    Dilithion::g_chainParams->genesisNBits);
    const uint256 baseHash = base.GetHash();
    hm.OnBlockActivated(base, baseHash);

    const size_t rssBefore = L1ProcessRSS();
    long long maxMs = 0;
    for (int k = 0; k < K; ++k) {
        const CBlock mb = Fold2Mutate(base, kFold2Muts[k % 3]);   // empty-vin / garbage / merkle-differs
        const auto t0 = std::chrono::steady_clock::now();
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, mb, (k % 2) ? &baseHash : nullptr);
        const auto t1 = std::chrono::steady_clock::now();
        const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        if (ms > maxMs) maxMs = ms;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, "A-30(b): a malformed body is refused");
        BOOST_CHECK_MESSAGE(!n.db.BlockExists(baseHash), "A-30(b): nothing is stored under the borrowed hash");
    }
    const size_t rssAfter = L1ProcessRSS();

    std::cout << "A30_B K=" << K << " max_ms_per_body=" << maxMs
              << " rss_before_bytes=" << rssBefore << " rss_after_bytes=" << rssAfter
              << " score=" << ctx.peer_manager->GetMisbehaviorScore(P) << std::endl;
    // No state change.
    E2ERequireUnchanged(n, before, "A-30(b) after K malformed bodies");
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(baseHash) == nullptr, "A-30(b): the borrowed hash is never indexed");
    // Head: the body gate applies no penalty.
    BOOST_CHECK_MESSAGE(ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-30(b): the sender is scored 0 on the head (e18 scores 100 for some shapes; measured)");
    // Bounded per body: a generous, stated bound.
    BOOST_CHECK_MESSAGE(maxMs < 2000,
        "A-30(b): each malformed body is refused in bounded time (< 2 s; got " << maxMs << " ms)");
    ctx.blockchain_db = nullptr;
}

// ============================================================================
// A-30(c): a banned-MIK body with a valid commitment is still refused by the ban
// check after the gate. Uses BanMIK() and restores the ban list afterwards.
// Class C. Control: after the ban is lifted the same block connects, so the ban
// check is the only thing that refused it.
// ============================================================================
BOOST_FIXTURE_TEST_CASE(a30_c_banned_mik_refused_after_gate_dilv, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner; miner.fill(0x11);
    const int T = 3;

    E2ENode n("a30_c", /*bindGlobalChainstate=*/true);
    n.BuildHonest(T, miner);
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    const E2EState before = E2ECapture(n);
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A30C001);

    // An honest committing block extending the tip; ban its coinbase MIK.
    CBlock b = E2EMakeTaxedBlock(n.honest[T]->GetBlockHash(), T + 1, miner,
                                 Dilithion::g_chainParams->genesisNBits);
    const uint256 bHash = b.GetHash();
    std::array<uint8_t, 20> mik{};
    BOOST_REQUIRE_MESSAGE(ExtractCoinbaseMIKIdentity(b, mik),
        "A-30(c) premise: the block's coinbase MIK identity must extract");
    std::string mikHex;
    mikHex.reserve(40);
    for (int i = 0; i < 20; ++i) {
        char hx[3];
        std::snprintf(hx, sizeof hx, "%02x", mik[i]);
        mikHex += hx;
    }
    BanMIK(mikHex);

    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, b);
    std::cout << "A30_C banned result=" << BlockProcessResultToString(r)
              << " stored=" << n.db.BlockExists(bHash)
              << " indexed=" << (g_chainstate.GetBlockIndex(bHash) != nullptr)
              << " tip_unchanged=" << (g_chainstate.GetTip()->GetBlockHash() == before.tipHash) << std::endl;
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "A-30(c): a banned-MIK body is refused by the ban check after the gate");
    BOOST_CHECK_MESSAGE(!n.db.BlockExists(bHash), "A-30(c): the banned block is not stored");
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(bHash) == nullptr, "A-30(c): the banned block is not indexed");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == before.tipHash,
        "A-30(c): the active tip is unchanged");

    // Restore the ban list; the same block now connects (the ban was the only bar).
    UnbanMIK(mikHex);
    BOOST_CHECK_MESSAGE(!IsMIKBanned(mikHex), "A-30(c): the ban list is restored");
    const BlockProcessResult r2 = ProcessNewBlock(ctx, n.db, P, b);
    std::cout << "A30_C control-after-unban result=" << BlockProcessResultToString(r2)
              << " tip_is_b=" << (g_chainstate.GetTip()->GetBlockHash() == bHash)
              << " height=" << g_chainstate.GetHeight() << std::endl;
    BOOST_CHECK_MESSAGE(r2 == BlockProcessResult::ACCEPTED,
        "A-30(c) control: with the ban lifted the same block connects");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == bHash,
        "A-30(c) control: the block becomes the tip once unbanned");

    ctx.blockchain_db = nullptr;
}

// ===== L1 PR-1: liveness arms (end) =====

// ===== L1 PR-1: fold round 2 arms (P3 census, R5 VDF header) (begin) =====
//
// P3 (COORD consolidated ruling, P3 / I2): the
// index writes of EVICT and REPAIR. EVICT's own write is CHECKED (a failure is
// logged CRITICAL; memory already says the bytes are gone and never claims
// them again). REPAIR writes no index record of its own: its stamp clear goes
// through MarkBlockAsValid, whose write is checked and rolled back on failure
// (the behaviour is the pnb arm p2_repair_stamp_clear_write_failure_keeps_the_stamp).
// Census over block_processing.cpp: every `WriteBlockIndex(blockHash,
// *pidxStored)` is the condition of `if (!db.WriteBlockIndex(...))`, at
// least one exists, and no `pidxRepaired` index write remains. Controls in
// both directions on fixture text: the 2c086eee shape (an unchecked write)
// must FAIL; the checked shape must PASS.
namespace {
std::string L1f2StripLineComments(const std::string& raw) {
    std::string out;
    std::istringstream in(raw);
    std::string line;
    while (std::getline(in, line)) {
        const size_t c = line.find("//");
        out += (c == std::string::npos ? line : line.substr(0, c));
        out += '\n';
    }
    return out;
}
// Violations of the P3 rule in `raw` (a block_processing.cpp text); empty = PASS.
// Amendment L1-D: EVICT's index writes are in EvictFailingReFeed, as
// `db.WriteBlockIndex(hash, *pidx)`; each is checked: the transition's write by
// `if (!db.WriteBlockIndex(hash, *pidx))`, the restore after a failed erase by
// `restored = db.WriteBlockIndex(hash, *pidx);` (reported).
std::vector<std::string> L1f2IndexWriteCensus(const std::string& raw) {
    const std::string code = L1f2StripLineComments(raw);
    std::vector<std::string> bad;
    static const std::regex kAny(R"(\bWriteBlockIndex\s*\(\s*hash\s*,\s*\*\s*pidx\s*\))");
    static const std::regex kChecked(
        R"((?:\bif\s*\(\s*!\s*db\s*\.\s*WriteBlockIndex\s*\(\s*hash\s*,\s*\*\s*pidx\s*\)\s*\))|(?:\b\w+\s*=\s*db\s*\.\s*WriteBlockIndex\s*\(\s*hash\s*,\s*\*\s*pidx\s*\)\s*;))");
    const auto nAny = std::distance(std::sregex_iterator(code.begin(), code.end(), kAny), std::sregex_iterator());
    const auto nChecked = std::distance(std::sregex_iterator(code.begin(), code.end(), kChecked), std::sregex_iterator());
    if (nAny == 0) bad.push_back("no EVICT index write found (census anchor gone)");
    if (nChecked != nAny) {
        bad.push_back(std::to_string(nAny - nChecked) + " of " + std::to_string(nAny) +
                      " EVICT index write(s) are not checked");
    }
    if (std::regex_search(code, std::regex(R"(\bWriteBlockIndex\s*\(\s*blockHash\s*,\s*\*\s*pidxRepaired\s*\))"))) {
        bad.push_back("REPAIR still writes the index itself (pidxRepaired)");
    }
    return bad;
}
} // namespace

BOOST_AUTO_TEST_CASE(l1_fold2_p3_evict_repair_index_writes_census) {
    const char* uncheckedShape =
        "if (pidx != nullptr) {\n"
        "    db.WriteBlockIndex(hash, *pidx);\n"
        "}\n"
        "if (CBlockIndex* pidxRepaired = g_chainstate.GetBlockIndex(blockHash)) {\n"
        "    db.WriteBlockIndex(blockHash, *pidxRepaired);  // persist the cleared flags\n"
        "}\n";
    const char* checkedShape =
        "if (pidx != nullptr) {\n"
        "    if (!db.WriteBlockIndex(hash, *pidx)) {\n"
        "        LogCritical();\n"
        "    }\n"
        "}\n"
        "if (!db.EraseBlock(hash)) {\n"
        "    const bool restored = db.WriteBlockIndex(hash, *pidx);\n"
        "}\n";
    const auto ctlBad = L1f2IndexWriteCensus(uncheckedShape);
    const auto ctlGood = L1f2IndexWriteCensus(checkedShape);
    BOOST_REQUIRE_MESSAGE(ctlBad.size() == 2, "control: the 2c086eee shape must FAIL twice (unchecked + pidxRepaired), got "
                                                  << ctlBad.size());
    BOOST_REQUIRE_MESSAGE(ctlGood.empty(), "control: the checked shape must PASS");
    const auto bad = L1f2IndexWriteCensus(L1gReadSource("src/node/block_processing.cpp"));
    for (const auto& b : bad) BOOST_TEST_MESSAGE("P3 census: " << b);
    BOOST_CHECK_MESSAGE(bad.empty(), "P3: EVICT's index write is checked and REPAIR writes no index record of its own ("
                                         << bad.size() << " violation(s))");
}
// Amendment L1-D fold round 4: ClearStampOfRemovedBytes now
// runs UNDER the block-bytes mutex (REPAIR, EVICT and the owed-clear tick), so
// everything it calls may take only the recursive cs_main, plus CBlockchainDB's
// leaf cs_db inside WriteBlockIndex. Otherwise the graph gains bytes -> X,
// and with X -> cs_main (cs_headers -> cs_main exists on the header path) a
// cycle closes with cs_main -> bytes. A CLOSED-WORLD census over the bodies of
// that call graph, comments and strings blanked:
//   * every lock declared in a body locks its allowed mutex (cs_main; cs_db for
//     WriteBlockIndex; none for the pure ones), and nothing calls .lock( or
//     .try_lock( on a mutex member;
//   * no body names cs_headers, the headers manager, a tip notification,
//     ActivateBestChain, ProcessNewBlock, ResolveOrphanChildren or the bytes
//     mutex;
//   * every call in the chain-state bodies is to a known callee: one of the
//     censused functions, a container or index accessor, or the DB write
//     (WriteBlockIndex, the leaf). An unknown call fails, so a new callee is
//     reviewed and added rather than passed silently.
// Controls on the REAL text (each must add a violation): a lock on cs_headers
// and a tip notification injected into MarkBlockAsValid, an unknown call
// there, and a bytes-mutex lock injected into ClearStampOfRemovedBytes.
namespace {
struct L1dCgBody {
    const char* file;
    const char* sig;
    const char* mutex;                    // the one mutex a lock in this body may take ("" = none)
    std::set<std::string> callees;        // closed world; empty set + closedWorld=false = not enumerated
    bool closedWorld;
};
const std::vector<L1dCgBody>& L1dStampClearCallGraph() {
    static const std::vector<L1dCgBody> k = {
        {"src/node/block_processing.cpp", "static bool ClearStampOfRemovedBytes(", "",
         {"ReconsiderBlockImpl", "InvalidateChainTipsCache", "IsInvalid", "erase", "empty", "insert", "GetHex"}, true},
        {"src/consensus/chain.cpp", "bool CChainState::ReconsiderBlockImpl(", "cs_main",
         {"find", "end", "get", "MarkBlockAsValid"}, true},
        {"src/consensus/chain.cpp", "bool CChainState::MarkBlockAsValid(", "cs_main",
         {"WriteBlockIndexBatch", "m_testBlockIndexWriteVeto", "emplace_back", "empty", "GetBlockHash", "GetHex", "IsInvalid", "count", "insert", "get", "RecomputeCandidates"}, true},
        {"src/consensus/chain.cpp", "void CChainState::RecomputeCandidates(", "cs_main",
         {"insert", "clear", "get", "count", "IsBlockACandidateForActivation"}, true},
        {"src/consensus/chain.cpp", "bool CChainState::IsBlockACandidateForActivation(", "", {"IsInvalid"}, true},
        {"src/consensus/chain.h", "void InvalidateChainTipsCache() const", "cs_main", {}, true},
        {"src/node/blockchain_storage.cpp", "bool CBlockchainDB::WriteBlockIndex(", "cs_db", {}, false},
        {"src/node/blockchain_storage.cpp", "bool CBlockchainDB::WriteBlockIndexBatch(", "cs_db", {}, false},
    };
    return k;
}
std::vector<std::string> L1dStampClearCallGraphCensus(const std::map<std::string, std::string>& raw) {
    std::vector<std::string> bad;
    static const std::regex kLock(
        R"(\b(?:lock_guard|unique_lock|scoped_lock)\s*<[^;{}]*?>\s*(\w+)\s*[({]\s*([\w:.>-]+)\s*[)}])");
    static const std::regex kMemberLock(R"((?:\.|->)\s*(?:lock|try_lock)\s*\()");
    static const std::regex kForbidden(
        R"(\b(?:cs_headers|headers_manager|NotifyTipUpdate|DrainTipNotifications|TipNotifyDrain|ActivateBestChain|ProcessNewBlock|ResolveOrphanChildren|StoredBlockBytesMutex|g_block_bytes_mutex)\b)");
    static const std::regex kCall(R"(\b([A-Za-z_]\w*)\s*\()");
    static const std::set<std::string> kKeywords = {"if", "for", "while", "switch", "return", "sizeof", "catch"};
    for (const L1dCgBody& b : L1dStampClearCallGraph()) {
        const auto it = raw.find(b.file);
        if (it == raw.end()) { bad.push_back(std::string("[unmeasured] ") + b.file + " not read"); continue; }
        const std::string code = Fold3StripCommentsAndStrings(it->second);
        const std::pair<size_t, size_t> body = Fold3BodyOf(code, b.sig);
        if (body.first == std::string::npos || body.second == std::string::npos) {
            bad.push_back(std::string("[unmeasured] ") + b.sig + " not found");
            continue;
        }
        const std::string text = code.substr(body.first, body.second - body.first + 1);
        std::set<std::string> lockVars;
        for (std::sregex_iterator m(text.begin(), text.end(), kLock), e; m != e; ++m) {
            lockVars.insert((*m)[1].str());
            if (std::string(b.mutex).empty() || (*m)[2].str() != b.mutex) {
                bad.push_back(std::string("[lock] ") + b.sig + " locks " + (*m)[2].str());
            }
        }
        if (std::regex_search(text, kMemberLock)) bad.push_back(std::string("[member-lock] ") + b.sig);
        std::smatch f;
        if (std::regex_search(text, f, kForbidden)) bad.push_back(std::string("[forbidden] ") + b.sig + " names " + f[0].str());
        if (b.closedWorld) {
            for (std::sregex_iterator m(text.begin(), text.end(), kCall), e; m != e; ++m) {
                const std::string name = (*m)[1].str();
                if (kKeywords.count(name) || lockVars.count(name) || b.callees.count(name)) continue;
                bad.push_back(std::string("[unknown-callee] ") + b.sig + " calls " + name + "(");
            }
        }
    }
    return bad;
}
} // namespace

BOOST_AUTO_TEST_CASE(l1d_stamp_clear_call_graph_takes_only_cs_main) {
    std::map<std::string, std::string> raw;
    for (const char* f : {"src/node/block_processing.cpp", "src/consensus/chain.cpp", "src/consensus/chain.h",
                          "src/node/blockchain_storage.cpp"}) {
        raw[f] = L1gReadSource(f);
    }
    const auto real = L1dStampClearCallGraphCensus(raw);
    for (const auto& v : real) BOOST_TEST_MESSAGE("call-graph census: " << v);
    std::cout << "L1D_CALLGRAPH real violations=" << real.size() << " bodies=" << L1dStampClearCallGraph().size() << std::endl;
    BOOST_CHECK_MESSAGE(real.empty(), "the stamp clear's call graph takes only cs_main (and the DB's leaf cs_db): "
                                          << real.size() << " violation(s)");

    const std::string mbvAnchor = "    // Candidate set must be rebuilt — newly-eligible leaves may now qualify.\n";
    struct Ctl { const char* name; const char* file; std::string anchor; const char* insert; const char* tag; };
    const std::vector<Ctl> ctls = {
        {"a cs_headers lock in MarkBlockAsValid", "src/consensus/chain.cpp", mbvAnchor,
         "    std::lock_guard<std::mutex> extra(cs_headers);\n", "[lock]"},
        {"a tip notification in MarkBlockAsValid", "src/consensus/chain.cpp", mbvAnchor,
         "    NotifyTipUpdate(pindex);\n", "[forbidden]"},
        {"an unknown call in MarkBlockAsValid", "src/consensus/chain.cpp", mbvAnchor,
         "    SomethingNewThatMightLock(pindex);\n", "[unknown-callee]"},
        {"a member .lock() in MarkBlockAsValid", "src/consensus/chain.cpp", mbvAnchor,
         "    other_mutex.lock();\n", "[member-lock]"},
        {"a member ->try_lock() in RecomputeCandidates", "src/consensus/chain.cpp",
         "    // Build set of blocks that have at least one child (i.e., NOT a leaf).\n",
         "    pOther->try_lock();\n", "[member-lock]"},
        {"the bytes mutex locked in ClearStampOfRemovedBytes", "src/node/block_processing.cpp",
         "    const bool persisted = g_chainstate.ReconsiderBlockImpl(hash);\n    g_chainstate.InvalidateChainTipsCache();\n",
         "    std::lock_guard<std::mutex> again(g_block_bytes_mutex);\n", "[lock]"},
    };
    for (const Ctl& c : ctls) {
        std::map<std::string, std::string> mutated = raw;
        mutated[c.file] = L1gInsertBefore(raw.at(c.file), c.anchor, c.insert);
        const auto got = L1dStampClearCallGraphCensus(mutated);
        bool tagged = false;
        for (const auto& v : got) tagged = tagged || v.compare(0, std::string(c.tag).size(), c.tag) == 0;
        std::cout << "L1D_CALLGRAPH control \"" << c.name << "\" violations=" << got.size() << " tagged=" << tagged << std::endl;
        BOOST_CHECK_MESSAGE(got.size() > real.size() && tagged, "control \"" << c.name << "\" must add a " << c.tag << " violation");
    }
}

// L1-F2 text pin (P3 style): MarkBlockAsValid's batched index write must be a
// SYNCED write, like WriteBlockIndex: `options.sync = true` has to appear inside
// WriteBlockIndexBatch's body. Control: the same body with sync = false fails the pin.
BOOST_AUTO_TEST_CASE(l1_f2_write_block_index_batch_is_synced) {
    const std::string raw = L1gReadSource("src/node/blockchain_storage.cpp");
    const std::string code = Fold3StripCommentsAndStrings(raw);
    const std::pair<size_t, size_t> body = Fold3BodyOf(code, "bool CBlockchainDB::WriteBlockIndexBatch(");
    BOOST_REQUIRE_MESSAGE(body.first != std::string::npos && body.second != std::string::npos,
                          "WriteBlockIndexBatch body found (census anchor)");
    const std::string text = code.substr(body.first, body.second - body.first + 1);
    static const std::regex kSyncTrue(R"(\boptions\s*\.\s*sync\s*=\s*true\s*;)");
    BOOST_CHECK_MESSAGE(std::regex_search(text, kSyncTrue), "options.sync = true appears in WriteBlockIndexBatch");
    std::string mutated = text;
    const size_t at = mutated.find("sync = true");
    BOOST_REQUIRE(at != std::string::npos);
    mutated.replace(at, 11, "sync = false");
    BOOST_CHECK_MESSAGE(!std::regex_search(mutated, kSyncTrue), "control: sync = false must fail the pin");
}

// L1-F2 text pin: ClearStampOfRemovedBytes counts the clear only when
// ReconsiderBlockImpl reported it persisted AND the target is valid. In
// production the target is always stamped on entry, so a failed batch also
// leaves it invalid: a mutant that ignores `persisted` is behaviourally
// equivalent there, and this pin is what kills it. It is a TEXT pin because the
// gate is behaviourally unreachable: every production ClearStampOfRemovedBytes
// caller passes a stamped target (block_processing.cpp: the tick pre-check, the
// settle pre-check, the stampOfReplacedBytes requirement, and the call inside
// an IsInvalid() branch), so `!pidx->IsInvalid()` alone already fails closed.
BOOST_AUTO_TEST_CASE(l1_f2_stamp_clear_requires_persisted) {
    const std::string code = Fold3StripCommentsAndStrings(L1gReadSource("src/node/block_processing.cpp"));
    const std::pair<size_t, size_t> body = Fold3BodyOf(code, "static bool ClearStampOfRemovedBytes(");
    BOOST_REQUIRE(body.first != std::string::npos && body.second != std::string::npos);
    const std::string text = code.substr(body.first, body.second - body.first + 1);
    static const std::regex kUse(R"(const\s+bool\s+persisted\s*=\s*g_chainstate\s*\.\s*ReconsiderBlockImpl\s*\()");
    static const std::regex kGate(R"(if\s*\(\s*persisted\s*&&\s*!\s*pidx\s*->\s*IsInvalid\s*\(\s*\)\s*\))");
    BOOST_CHECK_MESSAGE(std::regex_search(text, kUse), "the clear's result is captured as `persisted`");
    BOOST_CHECK_MESSAGE(std::regex_search(text, kGate), "the owed gate is `persisted && !pidx->IsInvalid()`");
}

// R5 (LOW): the VDF-field half of the stored-header comparison. On
// DilV a stored VDF variant of H (the same txs, a header that differs ONLY in
// vdfOutput, or ONLY in vdfProofHash) hashes differently, so it is not H's
// block, although its body commits to its own header. It is written under H's
// hash (no index: the post-restart state); honest H then arrives from a peer
// and REPAIR must replace it, so the bytes under H are H's exactly (all eight
// header fields and the body). A comparison that drops either VDF field reads
// the variant as "this block" with an identical body and keeps it: killed here.
BOOST_FIXTURE_TEST_CASE(l1_fold2_r5_vdf_variant_under_key_is_replaced_dilv, DilVParamsViolationFixture) {
    E2EArrivalPreconditions();
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    const int T = 4;
    const uint32_t bits = Dilithion::g_chainParams->genesisNBits;

    E2ENode n("fold2_r5", /*bindGlobalChainstate=*/true);
    n.BuildHonest(T, honestMiner);
    ctx.headers_manager = std::make_unique<CHeadersManager>();
    ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(n.honest));
    ctx.peer_manager = std::make_unique<CPeerManager>("");
    ctx.blockchain_db = &n.db;
    const int P = L1AddPeer(*ctx.peer_manager, 0x0A2F5001);

    auto exactly = [&](const uint256& key, const CBlock& e) {
        CBlock s;
        if (!n.db.ReadBlock(key, s)) return false;
        return s.nVersion == e.nVersion && s.hashPrevBlock == e.hashPrevBlock && s.hashMerkleRoot == e.hashMerkleRoot &&
               s.nTime == e.nTime && s.nBits == e.nBits && s.nNonce == e.nNonce && s.vdfOutput == e.vdfOutput &&
               s.vdfProofHash == e.vdfProofHash && s.vtx == e.vtx;
    };
    for (int variant = 0; variant < 2; ++variant) {
        const char* which = variant == 0 ? "vdfOutput" : "vdfProofHash";
        CBlockIndex* tip = g_chainstate.GetTip();
        const int height = tip->nHeight + 1;
        CBlock X = E2EMakeTaxedBlock(tip->GetBlockHash(), height, honestMiner, bits);
        BOOST_REQUIRE_MESSAGE(X.IsVDFBlock(), "R5 precondition: X is a VDF block");
        const uint256 xHash = X.GetHash();
        CBlock V = X;
        if (variant == 0) V.vdfOutput.data[0] ^= 0x01; else V.vdfProofHash.data[0] ^= 0x01;
        V.InvalidateCache();  // the copy carries X's hash memo; the edited header must rehash
        BOOST_REQUIRE_MESSAGE(!(V.GetHash() == xHash), "R5 precondition: the " << which << " variant hashes differently");
        BOOST_REQUIRE(g_chainstate.GetBlockIndex(xHash) == nullptr);
        BOOST_REQUIRE(n.db.WriteBlock(xHash, V));
        BOOST_REQUIRE(!exactly(xHash, X));
        const BlockProcessResult r = ProcessNewBlock(ctx, n.db, P, X);
        std::cout << "L1_FOLD2_R5 " << which << " variant: result=" << BlockProcessResultToString(r)
                  << " stored_is_X=" << exactly(xHash, X)
                  << " tip_is_X=" << (g_chainstate.GetTip()->GetBlockHash() == xHash) << std::endl;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
            "R5 (" << which << "): honest X is ACCEPTED (got " << BlockProcessResultToString(r) << ")");
        BOOST_CHECK_MESSAGE(exactly(xHash, X),
            "R5 (" << which << "): the variant stored under X's hash is replaced by X exactly");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == xHash, "R5 (" << which << "): X connects");
    }
    ctx.blockchain_db = nullptr;
}
// ===== L1 PR-1: fold round 2 arms (end) =====
// (separator: the work-predicate arms follow)
// (separator: keep these two lines so the sections merge independently)
// ===== L1 PR-1: work-predicate arms (A-25, A-06 DIL) (begin) =====
//
// Lane L1 PR-1, contract v460-port-v453-hardening (APPROVED, D-DIL-2026-09-26-5).
//
// A-25: the work-predicate equivalence table. One table of tuples is fed to
// the four sites that judge a block's nBits:
//   P14    ProcessNewBlock PHASE 1.4, through the real ProcessNewBlock;
//   S2A    ForkManager::PreValidateBlock Step 2a, called directly;
//   STORE  the header store, through ProcessHeaders FAST PATH 1 (a door with no
//          nBits check of its own on the base tree, so the store rule is the
//          only rule there that can refuse);
//   CT     CChainState::ConnectTip on the reorg path (skipValidation = true).
// Each tuple x site is one cell with its own expected outcome. The expected
// outcomes come from the rule functions below (A25Expect*). They restate the
// contract's predicates (A-04, A-05, A-07 and the ConnectTip gate) over the
// tuple's labels and the chain facts the contract records, and call no node
// code, so no expectation is computed by the predicate under test. The same
// functions print the committed cell table (case l1_a25_table_emit), so the
// table and the in-test assertions cannot disagree.
//
// Axes: network {DilV, regtest, DIL, testnet}; knob {shipped, 0, K = 4},
// written on an owned params copy; height {K-1, K, K+1}; parent {on the active
// chain, known off-chain, unknown, null}; nBits {genesisNBits, valid-but-wrong
// 0x1f0fffff, invalid 0x2000ffff}; skipPoWCheck x fork route, all four; ASERT
// anchor {present, missing}. An axis a site does not read is "-" at that site.
// The pruning rules are stated where the table is built (A25Table).
//
// Every harness parent carries genesisNBits and sits on schedule, so the
// retarget answer is genesisNBits for every tuple. Each harness checks that
// premise before it runs a cell; the premise is never an input to an
// expectation.
//
// Outcomes. P14: REFUSE (INVALID_POW before fork staging, with nothing indexed,
// written or pooled and a staged fork untouched), REFUSE_FORK (INVALID_POW
// after the block reached ForkManager), PASS (any other result: the arrival
// work rules let the block through), REFUSE_RECORDED (INVALID_POW with state
// left behind). S2A: ACCEPT, REFUSE_POW (Step 2), REFUSE_WORK (Step 2a),
// REFUSE_<other>. STORE: ACCEPT, REFUSE, SPLIT (verdict differs across the
// knob values). CT: ACCEPT, REFUSE, UNJUDGED (refused with nothing stamped:
// an earlier gate could not evaluate), OTHER.
//
// Output: one "A25CELL <id> <site> <observed>" line per cell, scored by
// lanes/L1/score_a25.py against the committed a25_cells.tsv. Each case also
// fails on its own when a cell differs from its expected head outcome.
//
// Mutants these cells kill (contract §3.2): M31 (PHASE 1.4 equality clause
// dropped), M33 (PHASE 1.4 height := tip + 1), M34 (PHASE 1.4 after PHASE 1.5
// under !forkPreValidated), M35 (Step 2a height term dropped). M32 (PHASE 1.4
// target-sanity clause dropped) is declared equivalent: every invalid encoding
// differs from genesisNBits, so the equality refuses it. M08 (PHASE 1.4 network
// term dropped) is killed by the A-06 DIL arm at the end of this section and by
// the testnet P14 cells.
namespace {

enum class A25Site { P14, S2A, Store, CT };
enum class A25Net { DilV, Regtest, DIL, Testnet };
enum class A25Knob { Shipped, Zero, K, NA };
enum class A25Par { On, Off, Unk, Null, NA };
enum class A25Bits { Gen, Vbw, Inv };
enum class A25Skip { S00, S10, S01, S11, NA };   // s<skipPoWCheck><fork route>
enum class A25Anchor { Present, Missing, NA };

constexpr int kA25K = 4;                     // the knob-override value K
constexpr int kA25DilBandHeight = 24501;     // DIL ConnectTip cells in the ASERT-v2 range
constexpr uint32_t kA25Vbw = 0x1f0fffffu;    // a valid encoding (== powLimit), not genesisNBits anywhere
constexpr uint32_t kA25Inv = 0x2000ffffu;    // an invalid encoding (easier than powLimit)
constexpr uint32_t kA25T0 = 1700000000u;
constexpr uint32_t kA25Gap = 60;             // block-to-parent time gap: above every network's minimum (45 s)

// The chain facts the rules read, as the contract records them (e18dd399
// chainparams.cpp, MEASURED). l1_a25_pins pins each one against the live params.
struct A25Facts {
    const char* name;
    bool fixedNBits;       // the work rules' dispatch: IsDilV() || IsRegtest()
    int knobShipped;       // nBitsConnectInvariantHeight
    uint32_t genesisNBits;
    int vdfAssumeValid;    // ForkManager Step 2 skips a VDF block at or below it
    int asertActivation;
    int tsValHeight;       // the ASERT-v2 re-anchor height (0 = none)
    int minGap;            // ConnectTip's timestamp-gap gate (runs before the work gate)
    int minGapHeight;      // ... in force from this height
};
const A25Facts& A25F(A25Net n) {
    static const A25Facts dilv{"DilV", true, 1, 0x1d00ffffu, 218800, 999999999, 0, 45, 37000};
    static const A25Facts reg{"regtest", true, 1, 0x1d00ffffu, 0, 999999999, 0, 0, 0};
    // DIL knob: 145,000 (D-DIL-2026-12-04-1; was 114,000; 143,000 was proposed, never shipped), coupled to v460ActivationHeight by lane L5
    // (D-DIL-2026-09-24-7); 24,500 when the contract recorded these facts.
    static const A25Facts dil{"DIL", false, 145000, 0x1e01fffeu, 84931, 23040, 24500, 0, 0};
    static const A25Facts tn{"testnet", false, 0, 0x1d00ffffu, 0, 999999999, 0, 45, 0};
    switch (n) {
        case A25Net::DilV: return dilv;
        case A25Net::Regtest: return reg;
        case A25Net::DIL: return dil;
        case A25Net::Testnet: break;
    }
    return tn;
}
// The DilV window rules (D-DIL-2026-09-24-4) are OFF in this harness:
// vdfWindowCapLookback 0 on every network (DilV and regtest ship it on; DIL
// and testnet ship 0 already). A-25 measures the work predicate, not the
// window rule, and keeps the outcome it had before that rule existed: then,
// the window/cooldown/consecutive checks in ConnectTip read the cooldown
// tracker, which these harnesses never install (NodeContextGuard sets it to
// nullptr), so no such check ran. With lookback 0 ConnectTip takes that same
// tracker-gated path, still with no tracker, so it is skipped exactly as
// before. With the rule on, two premises of this harness break, neither
// about work: the CT cells index each block under a synthetic key that is not
// its header hash (the rule's candidate fact is MISMATCH, so the block is
// refused unjudged before the cell is judged), and the P14 honest chain is
// mined by one MIK (the rule's cooldown refuses it at height 2). The rules
// themselves are pinned in vdf_window_rules_tests and
// vdf_window_reorg_repair_tests; the same device is DilVParamsFixture's.
Dilithion::ChainParams A25Factory(A25Net n) {
    Dilithion::ChainParams p = Dilithion::ChainParams::Testnet();
    switch (n) {
        case A25Net::DilV: p = Dilithion::ChainParams::DilV(); break;
        case A25Net::Regtest: p = Dilithion::ChainParams::Regtest(); break;
        case A25Net::DIL: p = Dilithion::ChainParams::Mainnet(); break;
        case A25Net::Testnet: break;
    }
    p.vdfWindowCapLookback = 0;
    return p;
}
const A25Net kA25Nets[] = {A25Net::DilV, A25Net::Regtest, A25Net::DIL, A25Net::Testnet};
const int kA25Heights[] = {kA25K - 1, kA25K, kA25K + 1};

const char* A25SiteName(A25Site s) {
    switch (s) {
        case A25Site::P14: return "P14";
        case A25Site::S2A: return "S2A";
        case A25Site::Store: return "STORE";
        case A25Site::CT: break;
    }
    return "CT";
}
const char* A25KnobName(A25Knob k) {
    switch (k) {
        case A25Knob::Shipped: return "kS";
        case A25Knob::Zero: return "k0";
        case A25Knob::K: return "kK";
        case A25Knob::NA: break;
    }
    return "k-";
}
const char* A25ParName(A25Par p) {
    switch (p) {
        case A25Par::On: return "pON";
        case A25Par::Off: return "pOFF";
        case A25Par::Unk: return "pUNK";
        case A25Par::Null: return "pNULL";
        case A25Par::NA: break;
    }
    return "p-";
}
const char* A25BitsName(A25Bits b) {
    switch (b) {
        case A25Bits::Gen: return "nGEN";
        case A25Bits::Vbw: return "nVBW";
        case A25Bits::Inv: break;
    }
    return "nINV";
}
const char* A25SkipName(A25Skip s) {
    switch (s) {
        case A25Skip::S00: return "s00";
        case A25Skip::S10: return "s10";
        case A25Skip::S01: return "s01";
        case A25Skip::S11: return "s11";
        case A25Skip::NA: break;
    }
    return "s-";
}
const char* A25AnchorName(A25Anchor a) {
    switch (a) {
        case A25Anchor::Present: return "aP";
        case A25Anchor::Missing: return "aM";
        case A25Anchor::NA: break;
    }
    return "a-";
}

struct A25Cell {
    A25Site site;
    A25Net net;
    A25Knob knob;
    int height;          // -1: the axis does not apply at this site
    A25Par par;
    A25Bits bits;
    A25Skip skip;
    A25Anchor anchor;
};

std::string A25HeightName(int h) { return h < 0 ? std::string("h-") : "h" + std::to_string(h); }

std::string A25Id(const A25Cell& c) {
    return std::string(A25SiteName(c.site)) + "." + A25F(c.net).name + "." + A25KnobName(c.knob) + "." +
           A25HeightName(c.height) + "." + A25ParName(c.par) + "." + A25BitsName(c.bits) + "." +
           A25SkipName(c.skip) + "." + A25AnchorName(c.anchor);
}

int A25KnobValue(A25Net n, A25Knob k) {
    switch (k) {
        case A25Knob::Shipped: return A25F(n).knobShipped;
        case A25Knob::Zero: return 0;
        case A25Knob::K: return kA25K;
        case A25Knob::NA: break;
    }
    return -1;
}
uint32_t A25NBits(A25Net n, A25Bits b) {
    switch (b) {
        case A25Bits::Gen: return A25F(n).genesisNBits;
        case A25Bits::Vbw: return kA25Vbw;
        case A25Bits::Inv: break;
    }
    return kA25Inv;
}
// R2: testnet's shipped knob is 0, so its "shipped" and "0" tuples are the same
// tuple; the "0" one is kept.
std::vector<A25Knob> A25Knobs(A25Net n) {
    if (A25F(n).knobShipped == 0) return {A25Knob::Zero, A25Knob::K};
    return {A25Knob::Shipped, A25Knob::Zero, A25Knob::K};
}

// ---------------------------------------------------------------------------
// THE RULES (the oracle). Pure functions of the tuple's labels and A25F.
// ---------------------------------------------------------------------------
struct A25Expect { std::string outcome; std::string why; };

// A-04 / A-05: knob > 0, a fixed-nBits chain, height >= knob, and nBits other
// than the retarget answer (genesisNBits by construction; an invalid encoding
// is never it, so the target-sanity clause adds no refusal of its own here).
bool A25WorkRuleRefuses(const A25Cell& c) {
    const int knob = A25KnobValue(c.net, c.knob);
    return knob > 0 && A25F(c.net).fixedNBits && c.height >= knob && c.bits != A25Bits::Gen;
}

// ForkManager Step 2 (ValidatePoW) on a VDF block carrying a genuine proof:
// skipped at or below the network's VDF assume-valid height, otherwise it
// refuses an invalid encoding.
bool A25Step2Refuses(const A25Cell& c) {
    const int avh = A25F(c.net).vdfAssumeValid;
    if (avh > 0 && c.height <= avh) return false;
    return c.bits == A25Bits::Inv;
}

// NETH-4 (FORK-CANCEL-CLEARS-IN-FLIGHT-PRE-POW): at head a block accepted into
// a fork by height alone (no expected hashes) that fails ForkManager
// pre-validation is DROPPED: its slot is freed, the fork stays, and nothing is
// recorded (REFUSE). On the pre-NETH-4 tree the failure cancelled the fork and
// left the block in its slot (REFUSE_FORK).
std::string A25ForkDrop(bool head) {
    return head ? "; NETH-4: not hash-matched, so the block is dropped and the fork stays" : "";
}

A25Expect A25ExpectP14(const A25Cell& c, bool head) {
    const bool forkRoute = (c.skip == A25Skip::S01 || c.skip == A25Skip::S11);
    const bool skipPoW = (c.skip == A25Skip::S10 || c.skip == A25Skip::S11);
    if (head && A25WorkRuleRefuses(c)) {
        return {"REFUSE", "PHASE 1.4 refuses before both skip flags (knob>0; fixed chain; parent-derived height>=knob; nBits!=genesisNBits)"};
    }
    const std::string lead = head ? "PHASE 1.4 does not apply; " : "no PHASE 1.4 on this tree; ";
    if (forkRoute) {
        // ForkManager::PreValidateBlock, in order: Step 1 (structure: a null
        // prevBlock hash is refused), Step 2 (ValidatePoW), Step 2a (head;
        // it shares PHASE 1.4's condition, same knob and same height, so it
        // cannot refuse a block PHASE 1.4 let through), Step 2b (only the
        // first fork block), Step 3 (MIK; below the harness's DFMP heights).
        if (c.par == A25Par::Null) {
            return {head ? "REFUSE" : "REFUSE_FORK", lead + "fork route: ForkManager Step 1 refuses a null prevBlock hash" + A25ForkDrop(head)};
        }
        if (A25Step2Refuses(c)) {
            return {head ? "REFUSE" : "REFUSE_FORK", lead + "fork route: ForkManager Step 2 refuses the invalid encoding (VDF assume-valid height 0)" + A25ForkDrop(head)};
        }
        return {"PASS", lead + "fork route: pre-validated (Step 2b does not judge a later fork block), so Phase 2 is skipped"};
    }
    if (skipPoW) return {"PASS", lead + "skipPoWCheck: Phase 2 skipped"};
    if (c.par == A25Par::On) {
        if (c.bits != A25Bits::Gen) return {"REFUSE", lead + "Phase 2 wrong-difficulty rule (parent on the active chain)"};
        return {"PASS", lead + "Phase 2: nBits is the retarget answer"};
    }
    return {"PASS", lead + "Phase 2: parent not on the active chain; a VDF block has no basic-PoW check there"};
}

A25Expect A25ExpectS2A(const A25Cell& c, bool head) {
    if (A25Step2Refuses(c)) return {"REFUSE_POW", "Step 2 (ValidatePoW) refuses the invalid encoding (VDF assume-valid height 0)"};
    if (head && A25WorkRuleRefuses(c)) {
        return {"REFUSE_WORK", "Step 2a refuses (knob>0; fixed chain; forkBlock.height>=knob; nBits!=genesisNBits)"};
    }
    return {"ACCEPT", std::string(head ? "Step 2a does not apply" : "no Step 2a on this tree") +
                      "; Step 2 passes; Step 2b judges only above the highest checkpoint"};
}

A25Expect A25ExpectStore(const A25Cell& c, bool head) {
    if (head && A25F(c.net).fixedNBits && c.bits != A25Bits::Gen) {
        return {"REFUSE", "store rule: fixed chain and nBits!=genesisNBits (no knob, no height term)"};
    }
    return {"ACCEPT", head ? "store rule does not apply (not a fixed chain, or genesisNBits)"
                           : "no store rule on this tree; FAST PATH 1 stores"};
}

// The ConnectTip gate reads the ASERT anchor only on a retargeting chain, for
// an indexed parent, at a height in an ASERT range.
bool A25RetargetReadsAnchor(const A25Cell& c) {
    const A25Facts& f = A25F(c.net);
    if (f.fixedNBits || c.par != A25Par::On) return false;
    return (f.tsValHeight > 0 && c.height >= f.tsValHeight) || (f.asertActivation > 0 && c.height >= f.asertActivation);
}

// The ConnectTip gate is the same on both trees except a missing ASERT anchor:
// e18 connected without judging the equality; the head refuses retryably,
// nothing stamped (2026-10-07). The timestamp-gap gate runs
// before it: where that rule is in force it needs the parent index, so a null
// parent is not judged at all (state unavailable: refused, nothing stamped).
// Every indexed harness parent satisfies the gap.
A25Expect A25ExpectCT(const A25Cell& c, bool head) {
    const A25Facts& f = A25F(c.net);
    if (c.par == A25Par::Null && f.minGap > 0 && c.height >= f.minGapHeight) {
        return {"UNJUDGED", "the timestamp-gap gate (in force at this height) needs the parent index: "
                            "state unavailable, the work gate is not reached"};
    }
    if (c.bits == A25Bits::Inv) return {"REFUSE", "target sanity (every network, every height > 0)"};
    const int knob = A25KnobValue(c.net, c.knob);
    if (knob > 0 && c.height >= knob) {
        if (A25RetargetReadsAnchor(c) && c.anchor == A25Anchor::Missing) {
            if (head) {
                return {"UNJUDGED", "LF-4: the ASERT anchor is missing: state unavailable, refused with nothing "
                                    "stamped, retryable"};
            }
            return {"ACCEPT", "e18: equality NOT judged: the ASERT anchor is missing (fail-open)"};
        }
        if (c.bits != A25Bits::Gen) return {"REFUSE", "retarget equality (knob>0; h>=knob): nBits!=the retarget answer"};
        return {"ACCEPT", "retarget equality holds"};
    }
    return {"ACCEPT", "equality off (knob 0 or h<knob); valid encoding"};
}

A25Expect A25ExpectFor(const A25Cell& c, bool head) {
    switch (c.site) {
        case A25Site::P14: return A25ExpectP14(c, head);
        case A25Site::S2A: return A25ExpectS2A(c, head);
        case A25Site::Store: return A25ExpectStore(c, head);
        case A25Site::CT: break;
    }
    return A25ExpectCT(c, head);
}
const char* A25Class(const std::string& e18, const std::string& head) {
    if (e18 != head) return "P";
    return head.rfind("REFUSE", 0) == 0 ? "E" : "C";
}
const char* A25Verdict(const std::string& outcome) {
    return outcome.rfind("REFUSE", 0) == 0 ? "REFUSE" : "ACCEPT";
}

// ---------------------------------------------------------------------------
// THE TABLE, with its pruning rules.
//  R1  P14 on DIL is not a cell. The dispatch term is false on both trees, and
//      an in-process DIL arrival can only be judged with a legacy block that
//      carries real RandomX work: an unmined block is refused at the basic-PoW
//      check whether or not PHASE 1.4 dispatches, so such a cell could not see
//      the term. The DIL dispatch is pinned by the A-06 DIL arm below (a mined
//      block with a known parent at the knob height) and by the testnet P14
//      cells, which run the same dispatch expression.
//  R2  testnet: knob "shipped" == 0 (A25Knobs).
//  R3  The ASERT anchor is an axis only at CT. P14 and S2A reach
//      GetNextWorkRequired only on a fixed chain (it returns genesisNBits before
//      any anchor lookup) or, at P14 on testnet/DIL, not at all; the store
//      rule never calls it.
//  R4  CT parent is {on, null}. ConnectTip runs only for a block whose parent
//      is the tip it extends (the reorg loop connects a branch in order), so a
//      known off-chain or unknown parent never reaches it.
//  R5  CT with a null parent: anchor "-" (GetNextWorkRequired(nullptr) returns
//      genesisNBits first).
//  R6  S2A: parent "-" (Step 2a calls GetNextWorkRequired(nullptr) and looks
//      nothing up); skip "-" (PreValidateBlock is the fork route itself).
//  R7  STORE: knob "-", height "-" (the rule has no knob and no height term;
//      each STORE cell is run under every knob value and must agree), skip "-".
//  R8  CT on DIL in the ASERT range: one height, 24,501, under the shipped knob
//      and under K. (When the shipped DIL knob was 24,500 these cells judged
//      the equality in force in the band; lane L5 moved the knob to 114,000,
//      so the shipped knob now gives the equality-OFF band cells and K keeps
//      the in-force ones.)
//      There the parent (24,500) is not the v2 anchor (24,499), so the anchor
//      can be present or missing, and the retarget answer at zero schedule
//      offset is the anchor's nBits. At 24,500 the anchor is the parent itself
//      (never missing), and its answer is not stateable without re-deriving
//      ASERT in the oracle.
// ---------------------------------------------------------------------------
const std::vector<A25Cell>& A25Table() {
    static const std::vector<A25Cell> table = [] {
        std::vector<A25Cell> t;
        const A25Par parents[] = {A25Par::On, A25Par::Off, A25Par::Unk, A25Par::Null};
        const A25Bits bitsAll[] = {A25Bits::Gen, A25Bits::Vbw, A25Bits::Inv};
        const A25Skip skips[] = {A25Skip::S00, A25Skip::S10, A25Skip::S01, A25Skip::S11};
        for (A25Net net : kA25Nets) {
            if (net == A25Net::DIL) continue;   // R1
            for (A25Knob k : A25Knobs(net))
                for (int h : kA25Heights)
                    for (A25Par p : parents)
                        for (A25Bits b : bitsAll)
                            for (A25Skip s : skips)
                                t.push_back({A25Site::P14, net, k, h, p, b, s, A25Anchor::NA});
        }
        for (A25Net net : kA25Nets)
            for (A25Knob k : A25Knobs(net))
                for (int h : kA25Heights)
                    for (A25Bits b : bitsAll)
                        t.push_back({A25Site::S2A, net, k, h, A25Par::NA, b, A25Skip::NA, A25Anchor::NA});
        for (A25Net net : kA25Nets)
            for (A25Par p : parents)
                for (A25Bits b : bitsAll)
                    t.push_back({A25Site::Store, net, A25Knob::NA, -1, p, b, A25Skip::NA, A25Anchor::NA});
        for (A25Net net : kA25Nets)
            for (A25Knob k : A25Knobs(net))
                for (int h : kA25Heights) {
                    for (A25Anchor a : {A25Anchor::Present, A25Anchor::Missing})
                        for (A25Bits b : bitsAll)
                            t.push_back({A25Site::CT, net, k, h, A25Par::On, b, A25Skip::NA, a});
                    for (A25Bits b : bitsAll)
                        t.push_back({A25Site::CT, net, k, h, A25Par::Null, b, A25Skip::NA, A25Anchor::NA});
                }
        for (A25Knob k : {A25Knob::Shipped, A25Knob::K})                // R8
            for (A25Anchor a : {A25Anchor::Present, A25Anchor::Missing})
                for (A25Bits b : bitsAll)
                    t.push_back({A25Site::CT, A25Net::DIL, k, kA25DilBandHeight, A25Par::On, b,
                                 A25Skip::NA, a});
        return t;
    }();
    return table;
}

// Pins (class C): each A25F fact against the live params, and the nBits axis
// labels against IsValidPoWTarget.
struct A25Pin { std::string id; std::string expected; };
std::string A25HexStr(uint32_t v) { return "0x" + TestHexPad(v, 8); }
std::vector<A25Pin> A25Pins() {
    std::vector<A25Pin> v;
    for (A25Net n : kA25Nets) {
        const A25Facts& f = A25F(n);
        const std::string p = std::string("PIN.") + f.name + ".";
        v.push_back({p + "fixed_nbits_chain", f.fixedNBits ? "1" : "0"});
        v.push_back({p + "knob_shipped", std::to_string(f.knobShipped)});
        v.push_back({p + "genesis_nbits", A25HexStr(f.genesisNBits)});
        v.push_back({p + "vdf_assume_valid", std::to_string(f.vdfAssumeValid)});
        v.push_back({p + "asert_activation", std::to_string(f.asertActivation)});
        v.push_back({p + "ts_validation_height", std::to_string(f.tsValHeight)});
        v.push_back({p + "min_timestamp_gap", std::to_string(f.minGap)});
        v.push_back({p + "min_timestamp_gap_height", std::to_string(f.minGapHeight)});
        v.push_back({p + "genesis_nbits_valid_target", "1"});
        v.push_back({p + "vbw_valid_target", "1"});
        v.push_back({p + "vbw_is_not_genesis", "1"});
        v.push_back({p + "inv_valid_target", "0"});
        v.push_back({p + "gnwr_null_parent_is_genesis", "1"});
    }
    return v;
}

// Scores one site's cells (optionally one network's) against the head outcome,
// printing one A25CELL line per cell.
void A25Score(A25Site site, const A25Net* only, const std::map<std::string, std::string>& observed) {
    std::set<std::string> inTable;
    size_t cells = 0, mismatches = 0, missing = 0;
    for (const A25Cell& c : A25Table()) {
        if (c.site != site || (only != nullptr && c.net != *only)) continue;
        const std::string id = A25Id(c);
        inTable.insert(id);
        ++cells;
        const std::string want = A25ExpectFor(c, /*head=*/true).outcome;
        auto it = observed.find(id);
        if (it == observed.end()) {
            ++missing;
            std::cout << "A25CELL " << id << " " << A25SiteName(site) << " UNMEASURED" << std::endl;
            BOOST_ERROR("A-25 cell not measured: " << id);
            continue;
        }
        std::cout << "A25CELL " << id << " " << A25SiteName(site) << " " << it->second << std::endl;
        if (it->second != want) ++mismatches;
        BOOST_CHECK_MESSAGE(it->second == want,
            "A-25 cell " << id << ": observed " << it->second << ", expected " << want
            << " (" << A25ExpectFor(c, true).why << ")");
    }
    for (const auto& kv : observed) {
        BOOST_CHECK_MESSAGE(inTable.count(kv.first) == 1, "observed a cell that is not in the table: " << kv.first);
    }
    std::cout << "A25_SUMMARY site=" << A25SiteName(site) << " net=" << (only ? A25F(*only).name : "all")
              << " cells=" << cells << " mismatches=" << mismatches << " missing=" << missing << std::endl;
    BOOST_CHECK_MESSAGE(cells > 0, "the table has no cells for this site");
}

// A unique, never-real hash for a synthetic index entry.
uint256 A25IndexHash(uint8_t tag, int height) {
    uint256 h;
    std::memset(h.data, 0x5A, 32);
    h.data[0] = static_cast<uint8_t>(height & 0xFF);
    h.data[1] = static_cast<uint8_t>((height >> 8) & 0xFF);
    h.data[2] = static_cast<uint8_t>((height >> 16) & 0xFF);
    h.data[3] = tag;
    return h;
}

// Genuine VDF block with a rule-conformant coinbase (as E2EMakeTaxedBlock), a
// caller-set nTime, and a coinbase that CLAIMS `claimedHeight` in its leading
// 4-byte push. No site reads the claim; the P14 harness puts it on the other
// side of K from the block's real height.
CBlock A25MakeBlock(const uint256& prev, int height, const std::array<uint8_t, 20>& miner, uint32_t nBits,
                    uint32_t nTime, uint32_t claimedHeight, const vdf::VDFResult& proof) {
    BOOST_REQUIRE(!proof.proof.empty());
    uint256 out;
    std::memcpy(out.data, proof.output.data(), 32);
    const uint256 ph = CoinbaseVDF::ComputeProofHash(proof.proof);
    const uint64_t subsidy = CBlockValidator::CalculateBlockSubsidy(static_cast<uint32_t>(height));
    const uint64_t tax = (subsidy * Consensus::MINING_TAX_PERCENT) / 100;
    const uint64_t devFund = (tax * Consensus::DEV_FUND_SHARE) / 100;
    const uint64_t devReward = tax - devFund;
    std::array<uint8_t, 20> fundAddr, rewardAddr;
    std::memcpy(fundAddr.data(), Consensus::DEV_FUND_PUBKEY_HASH, 20);
    std::memcpy(rewardAddr.data(), Consensus::DEV_REWARD_PUBKEY_HASH, 20);
    CTransaction cb;
    cb.nVersion = 1; cb.nLockTime = 0;
    std::vector<uint8_t> ss = {0x04,
                               static_cast<uint8_t>(claimedHeight & 0xFF),
                               static_cast<uint8_t>((claimedHeight >> 8) & 0xFF),
                               static_cast<uint8_t>((claimedHeight >> 16) & 0xFF),
                               static_cast<uint8_t>((claimedHeight >> 24) & 0xFF)};
    CTxIn cbIn(COutPoint(), ss);
    CoinbaseVDF::EmbedProof(cbIn, proof.proof);
    cb.vin.push_back(cbIn);
    cb.vout.push_back(CTxOut(subsidy - tax, P2PKH(miner)));
    cb.vout.push_back(CTxOut(devFund, P2PKH(fundAddr)));
    cb.vout.push_back(CTxOut(devReward, P2PKH(rewardAddr)));
    CTransactionRef cbRef = MakeTransactionRef(cb);
    CBlock block;
    block.nVersion = CBlockHeader::VDF_VERSION;
    block.nTime = nTime;
    block.nBits = nBits;          // set before the hash is ever computed
    block.nNonce = 0;
    block.hashPrevBlock = prev;
    block.vdfOutput = out;
    block.vdfProofHash = ph;
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    std::vector<uint8_t> td = cbRef->Serialize();
    vtx.insert(vtx.end(), td.begin(), td.end());
    block.vtx = vtx;
    CBlockValidator v;
    block.hashMerkleRoot = v.BuildMerkleRoot(std::vector<CTransactionRef>{cbRef});
    return block;
}

// One VDF proof per (prev, height, miner), reused across the nBits values (the
// proof does not bind nBits).
struct A25ProofCache {
    std::map<std::string, vdf::VDFResult> m;
    const vdf::VDFResult& Get(const uint256& prev, int height, const std::array<uint8_t, 20>& miner) {
        std::string key = prev.GetHex() + ":" + std::to_string(height) + ":";
        for (uint8_t b : miner) key += TestHexPad(b, 2);
        auto it = m.find(key);
        if (it == m.end()) {
            it = m.emplace(key, ComputeHonest(prev, height, miner)).first;
            BOOST_REQUIRE(!it->second.proof.empty());
        }
        return it->second;
    }
};

// An owned params copy for one network, installed as g_chainParams for the
// scope and restored after it. The fast VDF iteration count is the only VDF
// change; on regtest DFMP/MIK activation is moved above every test height, so
// ForkManager's MIK step (which regtest runs from height 0) does not refuse the
// harness's MIK-less blocks. Neither is a work-rule input.
struct A25NetScope {
    Dilithion::ChainParams params;
    dilithion_test::ChainParamsRestorer restorer;   // declared last: restores first
    explicit A25NetScope(A25Net n) : params(A25Factory(n)) {
        params.vdfIterations = TEST_VDF_ITERS;
        if (n == A25Net::Regtest) params.dfmpActivationHeight = 1000000;
        Dilithion::g_chainParams = &params;
        vdf::init();
    }
};

// ---------------------------------------------------------------------------
// CT harness: one cell through the real ConnectTip, minimal chainstate.
// ---------------------------------------------------------------------------
std::string A25RunCT(const A25Cell& c, A25ProofCache& proofs) {
    Dilithion::ChainParams& params = *Dilithion::g_chainParams;
    params.nBitsConnectInvariantHeight = A25KnobValue(c.net, c.knob);
    const uint32_t genesis = A25F(c.net).genesisNBits;
    const int64_t spacing = static_cast<int64_t>(params.blockTime);
    const bool band = (c.height == kA25DilBandHeight);
    const int anchorHeight = band ? (A25F(c.net).tsValHeight - 1) : -1;
    // On schedule: a parent after the v2 anchor sits (delta + 1) spacings after
    // it, so the ASERT exponent is zero and the answer is the anchor's nBits.
    auto timeAt = [&](int h) -> uint32_t {
        int64_t t = static_cast<int64_t>(kA25T0) + static_cast<int64_t>(h) * spacing;
        if (band && h > anchorHeight) t += spacing;
        return static_cast<uint32_t>(t);
    };
    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* parent = nullptr;
    if (c.par == A25Par::On) {
        const int from = (c.anchor == A25Anchor::Missing) ? c.height - 1 : 0;   // missing: a detached parent
        for (int h = from; h <= c.height - 1; ++h) {
            auto p = std::make_unique<CBlockIndex>();
            p->nHeight = h;
            p->pprev = chain.empty() ? nullptr : chain.back().get();
            p->nBits = genesis;
            p->header.nBits = genesis;
            p->nTime = timeAt(h);
            p->header.nTime = p->nTime;
            p->nVersion = A25F(c.net).fixedNBits || c.net == A25Net::Testnet ? CBlockHeader::VDF_VERSION : 1;
            p->header.nVersion = p->nVersion;
            p->phashBlock = A25IndexHash(0x31, h);
            chain.push_back(std::move(p));
        }
        parent = chain.back().get();
    }
    const uint32_t blockTime = parent ? parent->nTime + kA25Gap : kA25T0 + kA25Gap;
    // Premise (harness, not an expectation): the retarget answer for this
    // parent is genesisNBits, or the anchor is reported missing.
    {
        bool missing = false;
        const uint32_t answer = GetNextWorkRequired(parent, blockTime, &missing);
        const bool wantMissing = A25RetargetReadsAnchor(c) && c.anchor == A25Anchor::Missing;
        BOOST_REQUIRE_MESSAGE(missing == wantMissing && (missing || answer == genesis),
            "CT harness premise for " << A25Id(c) << ": answer " << A25HexStr(answer)
            << " anchor_missing=" << missing);
    }
    const uint256 prevHash = parent ? parent->GetBlockHash() : MakePrev(0xA5);
    const uint32_t nBits = A25NBits(c.net, c.bits);
    CBlock block;
    const bool vdfNet = (c.net != A25Net::DIL);
    if (vdfNet) {
        std::array<uint8_t, 20> miner; miner.fill(0x27);
        const vdf::VDFResult& r = proofs.Get(prevHash, c.height, miner);
        uint256 out; std::memcpy(out.data, r.output.data(), 32);
        block = MakeVDFBlock(prevHash, miner, r.proof, out, CoinbaseVDF::ComputeProofHash(r.proof));
    } else {
        block = E2EMakeDILBlock(prevHash, nBits, 0);
    }
    block.nBits = nBits;
    block.nTime = blockTime;
    CChainState cs;
    CBlockIndex idx;
    idx.nHeight = c.height;
    idx.nVersion = block.nVersion;
    idx.nBits = block.nBits;
    idx.nTime = block.nTime;
    idx.pprev = parent;
    if (vdfNet) {
        idx.phashBlock = A25IndexHash(0x32, c.height);
    } else {
        // A legacy block's hash-under-target check reads the index hash: 1 is
        // under every valid target, so only the work gate can refuse.
        uint256 one;
        std::memset(one.data, 0, 32);
        one.data[0] = 1;
        idx.phashBlock = one;
    }
    const bool connected = cs.ConnectTip(&idx, block, /*skipValidation=*/true);
    const bool failed = (idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
    const bool validChain = (idx.nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0;
    std::cout << "A25DIAG " << A25Id(c) << " connected=" << connected << " failed_valid=" << failed
              << " valid_chain=" << validChain << " nBits=" << A25HexStr(nBits) << std::endl;
    if (connected && validChain && !failed) return "ACCEPT";
    if (!connected && failed && !validChain) return "REFUSE";
    if (!connected && !failed && !validChain) return "UNJUDGED";
    return "OTHER";
}

// ---------------------------------------------------------------------------
// S2A harness: ForkManager::PreValidateBlock, called directly, with a
// checkpoint above every test height (Step 2b judges only above it).
// ---------------------------------------------------------------------------
std::string A25RunS2A(const A25Cell& c, A25ProofCache& proofs, CBlockchainDB& db) {
    Dilithion::g_chainParams->nBitsConnectInvariantHeight = A25KnobValue(c.net, c.knob);
    ForkManager& fm = ForkManager::GetInstance();
    BOOST_REQUIRE(!fm.HasActiveFork());
    const uint256 prev = MakePrev(0x61);
    std::array<uint8_t, 20> miner; miner.fill(0x55);
    const vdf::VDFResult& r = proofs.Get(prev, c.height, miner);
    CBlock b = E2EMakeTaxedBlock(prev, c.height, miner, A25NBits(c.net, c.bits), &r);
    ForkBlock fb(b, b.GetHash(), c.height);
    ForkCandidate kernelFork(fm.StageMutex(), b.GetHash(), c.height - 1, c.height);
    const bool ok = fm.PreValidateBlock(fb, db, kernelFork);
    std::cout << "A25DIAG " << A25Id(c) << " ok=" << ok << " status=" << ForkBlockStatusToString(fb.status)
              << " reason=\"" << fb.invalidReason << "\"" << std::endl;
    if (ok && fb.status == ForkBlockStatus::PREVALIDATED) return "ACCEPT";
    if (fb.invalidReason == "Invalid proof of work") return "REFUSE_POW";
    if (fb.invalidReason == "Wrong difficulty (nBits != fixed genesisNBits)") return "REFUSE_WORK";
    if (fb.invalidReason == "Wrong difficulty (nBits mismatch)") return "REFUSE_BITS";
    if (fb.invalidReason == "Invalid MIK signature") return "REFUSE_MIK";
    if (fb.invalidReason == "Invalid block structure") return "REFUSE_STRUCT";
    return "REFUSE_OTHER";
}

// ---------------------------------------------------------------------------
// STORE harness: one header through ProcessHeaders FAST PATH 1 (the caller's
// checkpoint at 1000 puts every test height below it), on a fresh store.
// ---------------------------------------------------------------------------
std::string A25RunStoreOnce(const A25Cell& c) {
    const uint32_t genesis = A25F(c.net).genesisNBits;
    const uint32_t t = static_cast<uint32_t>(std::time(nullptr)) - 600;
    CHeadersManager hm;
    const CBlockHeader h1 = FoldHdr(uint256(), genesis, t);
    BOOST_REQUIRE(hm.ProcessHeaders(/*peer=*/9, std::vector<CBlockHeader>{h1}) && hm.HaveHeader(h1.GetHash()));
    uint256 parentHash;
    switch (c.par) {
        case A25Par::On:
            // The best header (h1, or the store's genesis seed when h1 does
            // not out-work it) heads the best header chain.
            parentHash = hm.GetBestHeaderHash();
            BOOST_REQUIRE(!parentHash.IsNull() && hm.HaveHeader(parentHash));
            break;
        case A25Par::Off: {
            const CBlockHeader s1 = FoldHdr(uint256(), genesis, t + 7);
            BOOST_REQUIRE(hm.ProcessHeaders(/*peer=*/9, std::vector<CBlockHeader>{s1}) && hm.HaveHeader(s1.GetHash()));
            // Whichever sibling is not the best header is the off-chain parent.
            parentHash = (hm.GetBestHeaderHash() == h1.GetHash()) ? s1.GetHash() : h1.GetHash();
            BOOST_REQUIRE(hm.GetBestHeaderHash() != parentHash);
            break;
        }
        case A25Par::Unk:
            parentHash = MakePrev(0x9C);
            BOOST_REQUIRE(!hm.HaveHeader(parentHash));
            break;
        case A25Par::Null:
        case A25Par::NA:
            parentHash = uint256();
            break;
    }
    const CBlockHeader x = FoldHdr(parentHash, A25NBits(c.net, c.bits), t + 20);
    const bool ok = hm.ProcessHeaders(/*peer=*/9, std::vector<CBlockHeader>{x});
    const bool stored = hm.HaveHeader(x.GetHash());
    const bool best = hm.GetBestHeaderHash() == x.GetHash();
    std::cout << "A25DIAG " << A25Id(c) << " knob=" << Dilithion::g_chainParams->nBitsConnectInvariantHeight
              << " ok=" << ok << " stored=" << stored << " best=" << best << std::endl;
    if (ok && stored) return "ACCEPT";
    if (!ok && !stored && !best) return "REFUSE";
    return "OTHER";
}

// ---------------------------------------------------------------------------
// P14 harness: one network, the real ProcessNewBlock on g_chainstate.
// ---------------------------------------------------------------------------
struct A25P14 {
    A25Net net;
    Dilithion::ChainParams& params;
    E2ENode& n;
    NodeContext& ctx;
    E2ELogCapture& log;
    A25ProofCache& proofs;
    std::map<std::string, std::string>& observed;
    std::vector<CBlockIndex*> side;   // side[h]: the known off-chain block at height h
};

// Honest chain 0..toHeight through ActivateBestChain, timestamps kA25Gap apart
// (testnet's connect path enforces a 45 s minimum gap; regtest judges
// median-time-past).
void A25ExtendHonest(A25P14& x, int toHeight) {
    std::array<uint8_t, 20> honestMiner; honestMiner.fill(0x11);
    CBlockIndex* parent = x.n.honest.empty() ? nullptr : x.n.honest.back();
    for (int h = static_cast<int>(x.n.honest.size()); h <= toHeight; ++h) {
        const uint256 prev = parent ? parent->GetBlockHash() : uint256();
        const uint32_t bits = GetNextWorkRequired(parent, kA25T0 + kA25Gap * static_cast<uint32_t>(h));
        BOOST_REQUIRE_MESSAGE(bits == A25F(x.net).genesisNBits, "P14 harness premise: honest nBits is genesisNBits");
        const vdf::VDFResult& r = x.proofs.Get(prev, h, honestMiner);
        CBlock blk = A25MakeBlock(prev, h, honestMiner, bits, kA25T0 + kA25Gap * static_cast<uint32_t>(h),
                                  static_cast<uint32_t>(h), r);
        CBlockIndex* p = x.n.Stage(blk, parent);
        bool reorg = false;
        BOOST_REQUIRE_MESSAGE(x.n.cs.ActivateBestChain(p, blk, reorg), "honest block " << h << " must connect");
        BOOST_REQUIRE_MESSAGE(x.n.cs.GetTip() == p, "honest block " << h << " must become the tip");
        x.n.honest.push_back(p);
        x.n.honestBlocks.push_back(blk);
        parent = p;
    }
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), toHeight);
}

std::array<uint8_t, 20> A25P14Miner(const A25Cell& c) {
    int ki = 0, si = 0, pi = 0;
    switch (c.knob) { case A25Knob::Shipped: ki = 0; break; case A25Knob::Zero: ki = 1; break; default: ki = 2; break; }
    switch (c.skip) { case A25Skip::S00: si = 0; break; case A25Skip::S10: si = 1; break; case A25Skip::S01: si = 2; break; default: si = 3; break; }
    switch (c.par) { case A25Par::On: pi = 0; break; case A25Par::Off: pi = 1; break; case A25Par::Unk: pi = 2; break; default: pi = 3; break; }
    std::array<uint8_t, 20> m;
    m.fill(static_cast<uint8_t>(0x40 + ki * 16 + si * 4 + pi));
    return m;
}

std::string A25RunP14Cell(A25P14& x, const A25Cell& c) {
    ForkManager& fm = ForkManager::GetInstance();
    x.params.nBitsConnectInvariantHeight = A25KnobValue(c.net, c.knob);
    uint256 parentHash;
    switch (c.par) {
        case A25Par::On: {
            CBlockIndex* p = x.n.honest[c.height - 1];
            BOOST_REQUIRE((p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0);
            parentHash = p->GetBlockHash();
            break;
        }
        case A25Par::Off: {
            CBlockIndex* p = x.side[c.height - 1];
            BOOST_REQUIRE(p != nullptr && (p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0);
            parentHash = p->GetBlockHash();
            break;
        }
        case A25Par::Unk:
            parentHash = MakePrev(0x9A);
            BOOST_REQUIRE(g_chainstate.GetBlockIndex(parentHash) == nullptr);
            // No headers manager in the context: PHASE 1.4 takes tip + 1.
            BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), c.height - 1);
            break;
        case A25Par::Null:
        case A25Par::NA:
            parentHash = uint256();
            BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), c.height - 1);
            break;
    }
    const std::array<uint8_t, 20> miner = A25P14Miner(c);
    const vdf::VDFResult& r = x.proofs.Get(parentHash, c.height, miner);
    const uint32_t claimed = (c.height >= kA25K) ? 1u : static_cast<uint32_t>(kA25K + 100);
    CBlock block = A25MakeBlock(parentHash, c.height, miner, A25NBits(c.net, c.bits),
                                kA25T0 + kA25Gap * static_cast<uint32_t>(c.height), claimed, r);
    const uint256 hash = block.GetHash();
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetBlockIndex(hash) == nullptr && !x.n.db.BlockExists(hash),
                          "each P14 cell feeds a block the node has never seen: " << A25Id(c));
    const bool skipPoW = (c.skip == A25Skip::S10 || c.skip == A25Skip::S11);
    const bool forkRoute = (c.skip == A25Skip::S01 || c.skip == A25Skip::S11);
    x.params.checkpoints.clear();
    if (skipPoW) {
        x.params.checkpoints.emplace_back(5000, MakePrev(0xCD));
        BOOST_REQUIRE(x.params.GetHighestCheckpointHeight() > g_chainstate.GetHeight());
    }
    std::shared_ptr<ForkCandidate> fork;
    if (forkRoute) {
        BOOST_REQUIRE(!fm.HasActiveFork());
        fork = fm.CreateForkCandidate(g_node_context, MakePrev(0xF3), g_chainstate.GetHeight(), c.height - 2, c.height + 1).fork;
        BOOST_REQUIRE(fork != nullptr && fork->IsExpectedBlock(hash, c.height));
    }
    x.ctx.orphan_manager = std::make_unique<COrphanManager>();
    CBlockIndex* tipBefore = g_chainstate.GetTip();
    const size_t mark = x.log.Mark();
    const BlockProcessResult res = ProcessNewBlock(x.ctx, x.n.db, /*peer_id=*/7, block);
    const std::string l = x.log.Since(mark);
    const bool indexed = g_chainstate.GetBlockIndex(hash) != nullptr;
    const bool inDb = x.n.db.BlockExists(hash);
    CBlock pooledBlock;
    const bool pooled = x.ctx.orphan_manager->GetOrphanBlock(hash, pooledBlock);
    const bool reachedFork = fork && fork->HasBlockAtHeight(c.height);
    const bool forkIntact = !forkRoute || (fm.HasActiveFork() && fm.GetActiveFork() == fork);
    std::string out;
    if (res != BlockProcessResult::INVALID_POW) out = "PASS";
    else if (reachedFork) out = "REFUSE_FORK";
    else if (!indexed && !inDb && !pooled && forkIntact) out = "REFUSE";
    else out = "REFUSE_RECORDED";
    std::cout << "A25DIAG " << A25Id(c) << " result=" << BlockProcessResultToString(res)
              << " indexed=" << indexed << " in_db=" << inDb << " pooled=" << pooled
              << " reached_fork=" << reachedFork << " fork_intact=" << forkIntact
              << " phase14_lines=" << E2ECountLines(l, kPhase14Reject)
              << " work_height=" << c.height << " claimed_height=" << claimed << std::endl;
    if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "a25 cell cleanup");
    x.params.checkpoints.clear();
    x.ctx.orphan_manager.reset();
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetTip() == tipBefore, "harness: no P14 cell may move the tip: " << A25Id(c));
    return out;
}

void A25RunP14Where(A25P14& x, const std::set<A25Par>& pars, int onlyHeight) {
    for (const A25Cell& c : A25Table()) {
        if (c.site != A25Site::P14 || c.net != x.net || pars.count(c.par) == 0) continue;
        if (onlyHeight >= 0 && c.height != onlyHeight) continue;
        x.observed[A25Id(c)] = A25RunP14Cell(x, c);
    }
}

void A25RunP14Network(A25Net net) {
    const auto t0 = std::chrono::steady_clock::now();
    BOOST_REQUIRE_MESSAGE(std::getenv("DILITHION_USE_NEW_CHAIN_SELECTOR") == nullptr,
        "these cells pin the LEGACY selector (the production path on every seed)");
    E2EForkGuard forkGuard;
    BOOST_REQUIRE(!ForkManager::GetInstance().HasActiveFork());
    A25NetScope scope(net);
    scope.params.checkpoints.clear();
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    A25ProofCache proofs;
    std::map<std::string, std::string> observed;
    E2ENode n(std::string("a25_p14_") + A25F(net).name, /*bindGlobalChainstate=*/true);
    A25P14 x{net, scope.params, n, ctx, log, proofs, observed, {}};

    // Unknown and null parents: PHASE 1.4 takes tip + 1, so each height is run
    // with the tip one below it.
    A25ExtendHonest(x, kA25K - 2);
    for (int h : kA25Heights) {
        A25RunP14Where(x, {A25Par::Unk, A25Par::Null}, h);
        A25ExtendHonest(x, h);
    }
    // On-chain and known off-chain parents, with the tip above K + 1 (so a
    // parent below K sits under a tip above K).
    A25ExtendHonest(x, kA25K + 3);
    {
        std::array<uint8_t, 20> sideMiner; sideMiner.fill(0x66);
        x.side.assign(kA25K + 1, nullptr);
        CBlockIndex* parent = n.honest[0];
        for (int h = 1; h <= kA25K; ++h) {
            const uint256 prev = parent->GetBlockHash();
            const vdf::VDFResult& r = proofs.Get(prev, h, sideMiner);
            CBlock blk = A25MakeBlock(prev, h, sideMiner, A25F(net).genesisNBits,
                                      kA25T0 + kA25Gap * static_cast<uint32_t>(h), static_cast<uint32_t>(h), r);
            CBlockIndex* p = n.Stage(blk, parent);
            BOOST_REQUIRE((p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0);
            x.side[h] = p;
            parent = p;
        }
        BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), kA25K + 3);
    }
    A25RunP14Where(x, {A25Par::On, A25Par::Off}, -1);
    const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    std::cout << "A25_P14_ELAPSED net=" << A25F(net).name << " ms=" << ms << std::endl;
    A25Score(A25Site::P14, &net, observed);
}

}  // namespace

// The committed cell table: one A25ROW line per cell (tab-separated, the
// a25_cells.tsv columns), then the pins. Measures nothing.
BOOST_AUTO_TEST_CASE(l1_a25_table_emit) {
    size_t rows = 0;
    std::map<std::string, size_t> perClass;
    std::set<std::string> ids;
    for (const A25Cell& c : A25Table()) {
        const A25Expect e = A25ExpectFor(c, /*head=*/false);
        const A25Expect h = A25ExpectFor(c, /*head=*/true);
        const std::string id = A25Id(c);
        BOOST_CHECK_MESSAGE(ids.insert(id).second, "duplicate cell id " << id);
        const char* cls = A25Class(e.outcome, h.outcome);
        ++perClass[std::string(A25SiteName(c.site)) + "/" + cls];
        std::cout << "A25ROW\t" << id << "\t" << A25SiteName(c.site) << "\t" << A25F(c.net).name << "\t"
                  << A25KnobName(c.knob) << "\t" << A25HeightName(c.height) << "\t" << A25ParName(c.par) << "\t"
                  << A25BitsName(c.bits) << "\t" << A25SkipName(c.skip) << "\t" << A25AnchorName(c.anchor) << "\t"
                  << e.outcome << "\t" << h.outcome << "\t" << A25Verdict(e.outcome) << "\t" << A25Verdict(h.outcome)
                  << "\t" << cls << "\t" << "e18: " << e.why << " | head: " << h.why << std::endl;
        ++rows;
    }
    // R1, recorded as a row: P14 on DIL is not a cell.
    std::cout << "A25ROW\tP14.DIL.*\tP14\tDIL\t*\t*\t*\t*\t*\t-\tN-A\tN-A\tN-A\tN-A\tN-A\t"
              << "R1: PHASE 1.4 does not dispatch on DIL on either tree; an unmined legacy block is refused at "
              << "basic PoW whether or not it dispatches; pinned by the A-06 DIL arm and the testnet P14 cells"
              << std::endl;
    for (const A25Pin& p : A25Pins()) {
        BOOST_CHECK_MESSAGE(ids.insert(p.id).second, "duplicate cell id " << p.id);
        ++perClass["PIN/C"];
        std::cout << "A25ROW\t" << p.id << "\tPIN\t-\t-\t-\t-\t-\t-\t-\t" << p.expected << "\t" << p.expected
                  << "\t-\t-\tC\tpin: the contract's chain fact or axis label" << std::endl;
        ++rows;
    }
    for (const auto& kv : perClass) std::cout << "A25_TABLE_CLASS " << kv.first << " " << kv.second << std::endl;
    std::cout << "A25_TABLE_ROWS " << rows << std::endl;
    BOOST_CHECK_GT(rows, 1000u);
}

// Pins (C): the chain facts the rules read and the nBits axis labels.
BOOST_AUTO_TEST_CASE(l1_a25_pins) {
    dilithion_test::ChainParamsRestorer restorer;
    std::map<std::string, std::string> got;
    for (A25Net n : kA25Nets) {
        Dilithion::ChainParams params = A25Factory(n);
        Dilithion::g_chainParams = &params;
        const std::string p = std::string("PIN.") + A25F(n).name + ".";
        uint256 t;
        got[p + "fixed_nbits_chain"] = (params.IsDilV() || params.IsRegtest()) ? "1" : "0";
        got[p + "knob_shipped"] = std::to_string(params.nBitsConnectInvariantHeight);
        got[p + "genesis_nbits"] = A25HexStr(params.genesisNBits);
        got[p + "vdf_assume_valid"] = std::to_string(params.vdfAssumeValidHeight);
        got[p + "asert_activation"] = std::to_string(params.asertActivationHeight);
        got[p + "ts_validation_height"] = std::to_string(params.timestampValidationHeight);
        got[p + "min_timestamp_gap"] = std::to_string(params.minBlockTimestampGap);
        got[p + "min_timestamp_gap_height"] = std::to_string(params.minBlockTimestampGapHeight);
        got[p + "genesis_nbits_valid_target"] = IsValidPoWTarget(params.genesisNBits, t) ? "1" : "0";
        got[p + "vbw_valid_target"] = IsValidPoWTarget(kA25Vbw, t) ? "1" : "0";
        got[p + "vbw_is_not_genesis"] = (kA25Vbw != params.genesisNBits) ? "1" : "0";
        got[p + "inv_valid_target"] = IsValidPoWTarget(kA25Inv, t) ? "1" : "0";
        got[p + "gnwr_null_parent_is_genesis"] = (GetNextWorkRequired(nullptr, kA25T0) == params.genesisNBits) ? "1" : "0";
        Dilithion::g_chainParams = restorer.saved();
    }
    size_t n = 0;
    for (const A25Pin& pin : A25Pins()) {
        auto it = got.find(pin.id);
        const std::string o = (it == got.end()) ? std::string("UNMEASURED") : it->second;
        std::cout << "A25CELL " << pin.id << " PIN " << o << std::endl;
        BOOST_CHECK_MESSAGE(o == pin.expected, pin.id << ": observed " << o << ", expected " << pin.expected);
        ++n;
    }
    BOOST_CHECK_EQUAL(n, got.size());
}

// A-25, site CT: the real ConnectTip (skipValidation = true), minimal chainstate.
BOOST_AUTO_TEST_CASE(l1_a25_work_predicate_connecttip) {
    NodeContextGuard ncGuard;
    std::map<std::string, std::string> observed;
    for (A25Net net : kA25Nets) {
        A25NetScope scope(net);
        A25ProofCache proofs;
        for (const A25Cell& c : A25Table()) {
            if (c.site != A25Site::CT || c.net != net) continue;
            observed[A25Id(c)] = A25RunCT(c, proofs);
        }
    }
    A25Score(A25Site::CT, nullptr, observed);
}

// A-25, site S2A: ForkManager::PreValidateBlock.
BOOST_AUTO_TEST_CASE(l1_a25_work_predicate_step2a) {
    E2EForkGuard forkGuard;
    ForkManager& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "test reset");
    CBlockchainDB db;   // PreValidateBlock does not use it
    std::map<std::string, std::string> observed;
    for (A25Net net : kA25Nets) {
        A25NetScope scope(net);
        scope.params.checkpoints.clear();
        scope.params.checkpoints.emplace_back(5000, MakePrev(0xC5));
        BOOST_REQUIRE_EQUAL(scope.params.GetHighestCheckpointHeight(), 5000);
        A25ProofCache proofs;
        for (const A25Cell& c : A25Table()) {
            if (c.site != A25Site::S2A || c.net != net) continue;
            observed[A25Id(c)] = A25RunS2A(c, proofs, db);
        }
    }
    A25Score(A25Site::S2A, nullptr, observed);
}

// A-25, site STORE: ProcessHeaders FAST PATH 1 -> AdmitHeader. Each cell runs
// under every knob value and must give one verdict (the rule has no knob term).
BOOST_AUTO_TEST_CASE(l1_a25_work_predicate_store) {
    PrimeGenesisCacheUnderDilV();
    std::map<std::string, std::string> observed;
    for (A25Net net : kA25Nets) {
        A25NetScope scope(net);
        scope.params.checkpoints.clear();
        scope.params.checkpoints.emplace_back(1000, MakePrev(0xC1));
        BOOST_REQUIRE_EQUAL(scope.params.GetHighestCheckpointHeight(), 1000);
        for (const A25Cell& c : A25Table()) {
            if (c.site != A25Site::Store || c.net != net) continue;
            std::string verdict;
            bool split = false;
            for (A25Knob k : A25Knobs(net)) {
                scope.params.nBitsConnectInvariantHeight = A25KnobValue(net, k);
                const std::string o = A25RunStoreOnce(c);
                if (verdict.empty()) verdict = o;
                else if (o != verdict) split = true;
            }
            observed[A25Id(c)] = split ? std::string("SPLIT") : verdict;
        }
    }
    A25Score(A25Site::Store, nullptr, observed);
}

// A-25, site P14: the real ProcessNewBlock, one network per case.
BOOST_AUTO_TEST_CASE(l1_a25_work_predicate_p14_dilv) { A25RunP14Network(A25Net::DilV); }
BOOST_AUTO_TEST_CASE(l1_a25_work_predicate_p14_regtest) { A25RunP14Network(A25Net::Regtest); }
BOOST_AUTO_TEST_CASE(l1_a25_work_predicate_p14_testnet) { A25RunP14Network(A25Net::Testnet); }

// A-06, the DIL work pin at the knob (class C). A DIL block at the DIL knob
// height (114,000 since lane L5 coupled the knob to v460ActivationHeight,
// D-DIL-2026-09-24-7; 24,500 when L1 wrote this) whose parent is known
// (indexed, off the active chain) and
// whose nBits is a valid encoding that is not the retarget answer. L1 adds no
// DIL work rule, so the verdict and message are this tree's own, identical on
// the base tree and on the head: the basic-PoW check passes (the block is
// mined under its own nBits) and the Phase 2.5 coinbase rule refuses it
// (VALIDATION_ERROR), before anything is staged. The block's bytes are the
// ported DIL competing-branch case's D1 (same parent hash, nBits and nonce);
// only the parent's height differs, so the known nonce holds.
// Kills: M08 (PHASE 1.4's network term dropped). The DIL knob then applies at
// the knob height and PHASE 1.4 refuses the block with INVALID_POW.
BOOST_FIXTURE_TEST_CASE(l1_a06_dil_work_pin_known_parent_at_knob, DILMainnetViolationFixture) {
    E2EArrivalPreconditions();
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->nBitsConnectInvariantHeight,
                        Dilithion::g_chainParams->v460ActivationHeight);
    BOOST_REQUIRE_GT(Dilithion::g_chainParams->nBitsConnectInvariantHeight, 24500);
    BOOST_REQUIRE(!Dilithion::g_chainParams->IsDilV() && !Dilithion::g_chainParams->IsRegtest());
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    E2ENode n("a06_dil_knob", /*bindGlobalChainstate=*/true);

    // A known parent one block below the knob: an indexed chain 0..knob-1 off
    // the active chain. Stamped one minute before the D1 block's own time
    // (kA25T0): at the knob height (114,000) PHASE 2.25's timestamp rule
    // applies (it is skipped only at or below dfmpAssumeValidHeight, 44,000,
    // where the old 24,500 knob sat), and it needs the block after the parents'
    // median time. The block's bytes, and so its known nonce, are unchanged.
    const int parentHeight = Dilithion::g_chainParams->nBitsConnectInvariantHeight - 1;
    const uint256 pHash = MakePrev(0x77);   // the D1 block's parent hash
    const uint32_t parentTime = kA25T0 - 60;
    {
        CBlockIndex* prev = nullptr;
        for (int h = 0; h <= parentHeight; ++h) {
            auto idx = std::make_unique<CBlockIndex>();
            idx->phashBlock = (h == parentHeight) ? pHash : A25IndexHash(0x41, h);
            idx->pprev = prev;
            idx->nHeight = h;
            idx->nBits = Dilithion::g_chainParams->genesisNBits;
            idx->header.nBits = idx->nBits;
            idx->nTime = parentTime;
            idx->header.nTime = parentTime;
            idx->nVersion = 1;
            idx->header.nVersion = 1;
            const uint256 key = idx->phashBlock;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(key, std::move(idx)));
            prev = g_chainstate.GetBlockIndex(key);
            BOOST_REQUIRE(prev != nullptr);
        }
    }
    CBlockIndex* pParent = g_chainstate.GetBlockIndex(pHash);
    BOOST_REQUIRE(pParent != nullptr && pParent->nHeight == parentHeight);
    BOOST_REQUIRE((pParent->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0);

    constexpr uint32_t kBits = 0x1f0fffffu;
    uint256 t;
    BOOST_REQUIRE(IsValidPoWTarget(kBits, t));
    // Non-vacuity: a DIL work rule, if one ran here, would refuse this nBits.
    const uint32_t required = GetNextWorkRequired(pParent, 1700000000);
    BOOST_REQUIRE_MESSAGE(required != kBits, "premise: 0x1f0fffff is not the DIL retarget answer at the knob (got "
                          << A25HexStr(required) << ")");

    constexpr uint32_t kD1NonceHint = 619;   // as in the ported DIL competing-branch case
    CBlock d;
    bool found = false;
    for (uint32_t tries = 0, nonce = kD1NonceHint; tries < 65536 && !found; ++tries, ++nonce) {
        d = E2EMakeDILBlock(pHash, kBits, nonce);
        found = CheckProofOfWork(d.GetHash(), d.nBits);
    }
    BOOST_REQUIRE_MESSAGE(found, "a nonce under the 0x1f0fffff target must exist in 65,536 tries");

    const size_t mark = log.Mark();
    const BlockProcessResult r = ProcessNewBlock(ctx, n.db, /*peer_id=*/7, d);
    const std::string l = log.Since(mark);
    const bool indexed = g_chainstate.GetBlockIndex(d.GetHash()) != nullptr;
    const bool inDb = n.db.BlockExists(d.GetHash());
    std::cout << "A06_DIL height=" << (parentHeight + 1) << " nBits=" << A25HexStr(kBits) << " nonce=" << d.nNonce
              << " required=" << A25HexStr(required) << " result=" << BlockProcessResultToString(r)
              << " phase14_lines=" << E2ECountLines(l, kPhase14Reject)
              << " arrival_reject_lines=" << E2ECountLines(l, kArrivalReject)
              << " coinbase_line=" << E2ECountLines(l, "Coinbase validation failed")
              << " indexed=" << indexed << " in_db=" << inDb << std::endl;
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "the DIL block at the knob must take this tree's own path to the coinbase rule; got "
        << BlockProcessResultToString(r));
    BOOST_CHECK_EQUAL(E2ECountLines(l, "Coinbase validation failed"), 1u);
    BOOST_CHECK_EQUAL(E2ECountLines(l, kPhase14Reject), 0u);
    BOOST_CHECK_EQUAL(E2ECountLines(l, kArrivalReject), 0u);
    BOOST_CHECK(!indexed && !inDb);
}
// ===== L1 PR-1: work-predicate arms (end) =====
// ===== L1 PR-1: new arms (end) =====

// ===== L1 PR-1: new header-side arms (begin) =====
//
// Lane L1 PR-1, contract v460-port-v453-hardening (APPROVED, D-DIL-2026-09-26-5):
// the NEW header-side arms for A-07..A-11. The v4.5.3 cases ported beside them
// (fold2_choke_p5/p6/p7, fold3_*) are separate; nothing here depends on them.
//
// What every door cell asserts (A-07, A-11):
//   * The batch result and the store. The honest prefix is admitted; nothing
//     from the forged header on is stored; the suffix is untouched. The header
//     count, the best header and the height index move by exactly the prefix.
//   * The sender's score, split into PRE-EXISTING (the +20 that e18 already
//     charges ahead of the store, for a checkpoint mismatch and for an
//     m_rejectedHashes hit) and NEW (what the header rule adds: zero).
//   * m_rejectedHashes: count and membership unchanged.
//   * m_pendingParentRequests: no key the refused batch could have made pending
//     is pending (ProbePending below), and the unknown-parent branch's fork
//     flags (g_node_context.fork_detected, the g_metrics gauge) are not set.
//
// Mutants these arms must kill (contract §3.2): M10 (a door stores directly;
// one per door), M11 (ValidateHeader's first check removed), M12 (the R3-3 check
// removed), M13 (BulkLoad best header := chain.back()), M14 (the BulkLoad
// summary prints chain.size()), M36 (a door's refusal return/break deleted; one
// per door). Declared equivalent: M10 and M36 at ProcessHeadersWithDoSProtection.
// On this tree no forged header from a peer reaches that store (the reason is in
// the mixed-batch case below).
//
// Each case builds its own CHeadersManager and restores everything it installs:
// g_chainParams (ScopedChainParams); g_node_context's peer_manager,
// sync_coordinator, chain_selector and fork_detected; and the g_metrics fork
// gauge.
//
// The suite is closed and reopened around the includes so that they land at
// global scope. BOOST_AUTO_TEST_SUITE with the same name adds to the same suite.
BOOST_AUTO_TEST_SUITE_END()

#include <api/metrics.h>                // g_metrics: the fork gauge the unknown-parent branch sets
#include <consensus/params.h>           // Consensus::MAX_REORG_DEPTH (the stale-fork filter)
#include <net/headers_manager.h>
#include <net/headerssync.h>            // CompressedHeader: what the DoS-protected redownload stores
#include <net/peers.h>                  // CPeerManager: the sender's misbehaviour score
#include <net/port/sync_coordinator.h>  // ISyncCoordinator: a synced node, so the fork flag is observable
#include <test/scoped_chain_params.h>
#include <util/logging.h>               // g_verbose: the BulkLoadHeaders summary line

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <functional>
#include <iostream>
#include <mutex>
#include <sstream>
#include <streambuf>

extern CChainState g_chainstate;   // its height feeds ProcessHeaders' stale-fork filter

namespace l1_hdr_arms {

constexpr int32_t kVdf = CBlockHeader::VDF_VERSION;
constexpr int32_t kLegacy = 1;
// Forged nBits. None equals the DilV / regtest genesisNBits (0x1d00ffff).
constexpr uint32_t kNear = 0x1d00fffeu;      // canonical, one step harder than genesisNBits;
                                             // e18's slow-path checks admit it on a known parent
constexpr uint32_t kZeroMant = 0x1e000000u;  // zero mantissa: saturating work
constexpr uint32_t kTiny = 0x03000001u;      // canonical, target 1: ~2^255 work
constexpr uint32_t kEasy = 0x1e00ffffu;      // canonical, easier than genesisNBits, within powLimit:
                                             // a NON-VDF header carrying it passes QuickValidateHeader

uint256 Fill(uint8_t b) {
    uint256 h;
    std::memset(h.data, b, 32);
    return h;
}

uint32_t Now() { return static_cast<uint32_t>(std::time(nullptr)); }

std::string Hex32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "0x%08x", static_cast<unsigned int>(v));
    return buf;
}

// A header. `salt` varies the merkle root and nonce so that otherwise equal
// headers differ. GetHash() runs here so the hash is memoised on THIS thread: a
// non-VDF header hashes with RandomX, and the async door's hash workers then
// read the memo instead of computing it.
CBlockHeader Hdr(const uint256& prev, uint32_t bits, uint32_t t, int32_t version, uint8_t salt) {
    CBlockHeader h;
    h.nVersion = version;
    h.hashPrevBlock = prev;
    h.hashMerkleRoot = Fill(static_cast<uint8_t>(0x40 + salt));
    h.nTime = t;
    h.nBits = bits;
    h.nNonce = salt;
    if (version >= kVdf) {
        h.vdfOutput = Fill(0x3B);
        h.vdfProofHash = Fill(0x3C);
    }
    (void)h.GetHash();
    return h;
}

// ---- captured node output (the BulkLoadHeaders CRITICAL and summary lines) ----

class TeeBuf : public std::streambuf {
public:
    TeeBuf(std::streambuf* orig, std::string* cap, std::mutex* mu) : m_orig(orig), m_cap(cap), m_mu(mu) {}
protected:
    int overflow(int c) override {
        if (c == traits_type::eof()) return traits_type::not_eof(c);
        std::lock_guard<std::mutex> g(*m_mu);
        m_cap->push_back(static_cast<char>(c));
        return m_orig->sputc(static_cast<char>(c));
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        std::lock_guard<std::mutex> g(*m_mu);
        m_cap->append(s, static_cast<size_t>(n));
        return m_orig->sputn(s, n);
    }
    int sync() override { return m_orig->pubsync(); }
private:
    std::streambuf* m_orig;
    std::string* m_cap;
    std::mutex* m_mu;
};

class LogCapture {
public:
    LogCapture() : m_out(std::cout.rdbuf(), &m_text, &m_mu), m_err(std::cerr.rdbuf(), &m_text, &m_mu) {
        m_outOrig = std::cout.rdbuf(&m_out);
        m_errOrig = std::cerr.rdbuf(&m_err);
    }
    ~LogCapture() {
        std::cout.flush();
        std::cerr.flush();
        std::cout.rdbuf(m_outOrig);
        std::cerr.rdbuf(m_errOrig);
    }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    size_t Mark() { std::lock_guard<std::mutex> g(m_mu); return m_text.size(); }
    std::string Since(size_t mark) { std::lock_guard<std::mutex> g(m_mu); return m_text.substr(mark); }
private:
    std::string m_text;
    std::mutex m_mu;
    TeeBuf m_out;
    TeeBuf m_err;
    std::streambuf* m_outOrig{nullptr};
    std::streambuf* m_errOrig{nullptr};
};

size_t CountLines(const std::string& s, const char* needle) {
    size_t n = 0;
    std::istringstream is(s);
    std::string line;
    while (std::getline(is, line)) {
        if (line.find(needle) != std::string::npos) ++n;
    }
    return n;
}

std::string LastLineWith(const std::string& s, const char* needle) {
    std::string found;
    std::istringstream is(s);
    std::string line;
    while (std::getline(is, line)) {
        if (line.find(needle) != std::string::npos) found = line;
    }
    return found;
}

// ---- node context: a live scorer, a synced node, and nothing else wired ----

// A synced node, so ProcessHeaders' unknown-parent branch sets the fork flags
// (it sets them only when IsSynced()), which makes that branch observable.
class SyncedCoordinator : public dilithion::net::port::ISyncCoordinator {
public:
    bool IsInitialBlockDownload() const override { return false; }
    bool IsSynced() const override { return true; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
};

// Saves the globals the arms replace and puts them back in its destructor. It is
// a MEMBER of NodeCtxScope, so a failed REQUIRE in the scope's constructor still
// restores them (member destructors run; the scope's own destructor would not).
struct SavedNodeCtx {
    std::unique_ptr<CPeerManager> pm;
    std::unique_ptr<dilithion::consensus::IChainSelector> selector;
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync;
    // NETH-2: ProcessHeaders records a missing parent as requested only when its GETHEADERS was
    // queued, so the arms need a live connection manager, a message processor and a node per peer.
    std::unique_ptr<CConnman> connman;
    CNetMessageProcessor* proc;
    bool forkFlag;
    int64_t gaugeFork, gaugeDepth, gaugePoint;
    SavedNodeCtx()
        : pm(std::move(g_node_context.peer_manager)),
          selector(std::move(g_node_context.chain_selector)),
          sync(std::move(g_node_context.sync_coordinator)),
          connman(std::move(g_node_context.connman)),
          proc(g_message_processor.exchange(nullptr)),
          forkFlag(g_node_context.fork_detected.load()),
          gaugeFork(g_metrics.fork_detected.load()),
          gaugeDepth(g_metrics.fork_depth.load()),
          gaugePoint(g_metrics.fork_point_height.load()) {}
    ~SavedNodeCtx() {
        // NETH-4: the header fork signal is owned by the process-wide ForkManager, which restoring the
        // two atomics below does not reach. An arm whose request was queued while the node was synced
        // raised it; it must not stay raised for the next suite (the next publish would raise the gauge).
        ForkManager::GetInstance().SetHeaderForkPending(false);
        g_message_processor.store(proc);
        g_node_context.connman = std::move(connman);
        g_node_context.peer_manager = std::move(pm);
        g_node_context.chain_selector = std::move(selector);
        g_node_context.sync_coordinator = std::move(sync);
        g_node_context.fork_detected.store(forkFlag);
        g_metrics.fork_detected.store(gaugeFork);
        g_metrics.fork_depth.store(gaugeDepth);
        g_metrics.fork_point_height.store(gaugePoint);
    }
    SavedNodeCtx(const SavedNodeCtx&) = delete;
    SavedNodeCtx& operator=(const SavedNodeCtx&) = delete;
};

void ClearForkFlags() {
    g_node_context.fork_detected.store(false);
    g_metrics.ClearForkDetected();
}

class NodeCtxScope {
public:
    NodeCtxScope() {
        g_node_context.peer_manager = std::make_unique<CPeerManager>("");
        g_node_context.sync_coordinator = std::make_unique<SyncedCoordinator>();
        // chain_selector stays null: no header reaches a selector from these arms.
        g_node_context.connman = std::make_unique<CConnman>();
        m_proc = std::make_unique<CNetMessageProcessor>(*g_node_context.peer_manager);
        g_message_processor.store(m_proc.get());
        ClearForkFlags();
        // Instrument control: the scorer is live for a fresh peer, so every
        // "score 0" below is a measurement, not an absent scorer.
        const int ctl = NewPeer();
        g_node_context.peer_manager->Misbehaving(ctl, 1, MisbehaviorType::INVALID_BLOCK_HEADER);
        BOOST_REQUIRE_MESSAGE(Score(ctl) == 1,
            "instrument control: the misbehaviour scorer must be live (DILITHION_USE_NEW_PEER_SCORER=0?)");
    }
    NodeCtxScope(const NodeCtxScope&) = delete;
    NodeCtxScope& operator=(const NodeCtxScope&) = delete;

    // A fresh non-seed peer: its score starts at 0 and belongs to one cell. With `withNode`
    // it also has a CNode in the connection manager, so a push to it is queued; without, a push
    // to it finds no node and returns false (a refused push).
    int NewPeer(bool withNode = true) {
        NetProtocol::CAddress addr;
        addr.SetIPv4(m_nextIp++);
        addr.port = 18444;
        auto p = g_node_context.peer_manager->AddPeer(addr);
        BOOST_REQUIRE(p != nullptr);
        BOOST_REQUIRE(!g_node_context.peer_manager->IsSeedNode(addr.ToStringIP()));
        if (withNode) BOOST_REQUIRE(NethAddNode(*g_node_context.connman, p->id) != nullptr);
        return p->id;
    }
    int Score(int pid) const { return g_node_context.peer_manager->GetMisbehaviorScore(pid); }

private:
    SavedNodeCtx m_saved;
    std::unique_ptr<CNetMessageProcessor> m_proc;   // destroyed before m_saved restores the globals
    uint32_t m_nextIp{0x0A4C0101u};
};

// ProbePending needs ProcessHeaders' unknown-parent branch to run for a header
// at height 1, which the stale-fork filter skips when the global chainstate is
// more than MAX_REORG_DEPTH above it.
void RequireProbeUsable() {
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetHeight() < Consensus::MAX_REORG_DEPTH,
        "precondition: the stale-fork filter must not swallow a height-1 header (global chainstate height "
        << g_chainstate.GetHeight() << ")");
}

enum class Pending { No, Yes, Unprobeable };

const char* PendingName(Pending p) {
    switch (p) {
        case Pending::No: return "no";
        case Pending::Yes: return "YES";
        case Pending::Unprobeable: return "unprobeable";
    }
    return "?";
}

// Is `key` in m_pendingParentRequests? Read through the direct accessor (v3.2): the probe used to send a header
// with parent `key` through ProcessHeaders and read the fork gauge the (now deleted) request raised; the accessor
// answers the same question without a side effect. A key whose header is stored cannot be pending (unprobeable).
Pending ProbePending(CHeadersManager& hm, int /*pid*/, const uint256& key, uint8_t /*salt*/) {
    if (hm.HaveHeader(key)) return Pending::Unprobeable;
    return CmpctPregateTestAccess::IsParentPending(hm, key) ? Pending::Yes : Pending::No;
}

// ---- the store, as the arms observe it ----

constexpr int kSnapHeights = 6;   // heights 0..5

struct StoreSnap {
    size_t count{0};
    uint256 best;
    int bestHeight{-1};
    std::vector<size_t> atHeight;
    size_t rejected{0};
};

StoreSnap TakeSnap(const CHeadersManager& hm) {
    StoreSnap s;
    s.count = hm.GetHeaderCount();
    s.best = hm.GetBestHeaderHash();
    s.bestHeight = hm.GetBestHeight();
    for (int h = 0; h < kSnapHeights; ++h) s.atHeight.push_back(hm.GetHeadersAtHeight(h).size());
    s.rejected = hm.GetRejectedHashCount();
    return s;
}

// ---- the five batch doors (peer-facing) ----

enum class Door { SyncBelowCp, SyncSlowPath, DosRedownload, QueueBelowCp, QueueAboveCp };

const Door kBatchDoors[] = {Door::SyncBelowCp, Door::SyncSlowPath, Door::DosRedownload,
                            Door::QueueBelowCp, Door::QueueAboveCp};

const char* DoorName(Door d) {
    switch (d) {
        case Door::SyncBelowCp: return "ProcessHeaders-FAST-PATH-1";
        case Door::SyncSlowPath: return "ProcessHeaders-slow-path";
        case Door::DosRedownload: return "ProcessHeadersWithDoSProtection";
        case Door::QueueBelowCp: return "Queue-below-checkpoint";
        case Door::QueueAboveCp: return "Queue-above-checkpoint";
    }
    return "?";
}

bool BelowCp(Door d) { return d == Door::SyncBelowCp || d == Door::QueueBelowCp; }
bool Async(Door d) { return d == Door::QueueBelowCp || d == Door::QueueAboveCp; }

// Params for door `d` on `p`. The below-checkpoint doors need a checkpoint above
// every height these arms use: DilV, DIL and testnet have their own; regtest has
// none, so it gets one at 1000. The other doors run with no checkpoints.
Dilithion::ChainParams DoorParams(Dilithion::ChainParams p, Door d) {
    if (BelowCp(d)) {
        if (p.GetHighestCheckpointHeight() < kSnapHeights) p.checkpoints.emplace_back(1000, Fill(0x77));
        for (int h = 1; h < kSnapHeights; ++h) BOOST_REQUIRE(!p.HasCheckpointAtHeight(h));
    } else {
        p.checkpoints.clear();
    }
    return p;
}

// The key door `d` stores each header under: its hash, or at the DoS-protected
// door the HeadersSyncState reconstruction (CompressedHeader::GetFullHeader),
// which carries no VDF fields.
std::vector<uint256> DoorKeys(Door d, const std::vector<CBlockHeader>& batch) {
    std::vector<uint256> keys;
    if (d == Door::DosRedownload) {
        uint256 prev = batch.front().hashPrevBlock;
        for (const CBlockHeader& h : batch) {
            prev = CompressedHeader(h).GetFullHeader(prev).GetHash();
            keys.push_back(prev);
        }
    } else {
        for (const CBlockHeader& h : batch) keys.push_back(h.GetHash());
    }
    return keys;
}

using Setup = std::function<void(CHeadersManager&, const std::vector<uint256>&)>;

struct DoorRun {
    std::vector<uint256> keys;
    bool presyncOk{true};   // DoS-protected door only: the PRESYNC pass
    bool ok{false};
    StoreSnap before, after;
    int scoreBefore{0}, scoreAfter{0};
    bool forkFlag{false}, forkGauge{false};
    std::vector<bool> stored;
};

// Sends `batch` from peer `pid` through door `d` of `hm`, after `setup`, and
// records everything a cell asserts. The async doors run with the validation
// workers PAUSED, so the observation is the door's own synchronous store: no
// background proof check can remove or score anything before it is read.
DoorRun RunDoor(CHeadersManager& hm, NodeCtxScope& ctx, Door d, int pid,
                const std::vector<CBlockHeader>& batch, const Setup& setup = nullptr) {
    DoorRun r;
    r.keys = DoorKeys(d, batch);
    if (d == Door::DosRedownload) {
        BOOST_REQUIRE(hm.InitializeDoSProtectedSync(pid, uint256()));
        BOOST_REQUIRE(hm.ShouldUseDoSProtection(pid));
        r.presyncOk = hm.ProcessHeadersWithDoSProtection(pid, batch);   // PRESYNC
        for (size_t i = 0; i < batch.size(); ++i) {
            BOOST_REQUIRE_MESSAGE(!hm.HaveHeader(r.keys[i]) && !hm.HaveHeader(batch[i].GetHash()),
                "premise: PRESYNC stores nothing (the batch is on the redownload door's route)");
        }
    }
    if (setup) setup(hm, r.keys);
    if (Async(d)) {
        BOOST_REQUIRE(hm.StartValidationThread());
        hm.PauseHeaderProcessing();
    }
    ClearForkFlags();
    r.before = TakeSnap(hm);
    r.scoreBefore = ctx.Score(pid);
    switch (d) {
        case Door::SyncBelowCp:
        case Door::SyncSlowPath:
            r.ok = hm.ProcessHeaders(pid, batch);
            break;
        case Door::DosRedownload:
            r.ok = r.presyncOk ? hm.ProcessHeadersWithDoSProtection(pid, batch) : false;   // REDOWNLOAD
            break;
        case Door::QueueBelowCp:
        case Door::QueueAboveCp:
            r.ok = QueueForTest(hm, pid, batch, nullptr, /*from_headers=*/true);
            break;
    }
    r.after = TakeSnap(hm);
    r.scoreAfter = ctx.Score(pid);
    r.forkFlag = g_node_context.fork_detected.load();
    r.forkGauge = g_metrics.fork_detected.load() != 0;
    for (const uint256& k : r.keys) r.stored.push_back(hm.HaveHeader(k));
    if (Async(d)) hm.StopValidationThread();
    ClearForkFlags();
    return r;
}

struct Expect {
    bool ok;
    size_t prefix;      // leading headers admitted (heights 1..prefix)
    int preExisting;    // e18's own +20 sites that fire ahead of the store
    bool fork;          // the unknown-parent branch's flags, where e18 sets them too
};

// Asserts one cell. `label` names chain, door and cell in every message.
void CheckCell(const std::string& label, const DoorRun& r, const Expect& e) {
    const int observed = r.scoreAfter - r.scoreBefore;
    std::ostringstream stored;
    for (size_t i = 0; i < r.stored.size(); ++i) stored << (i ? "," : "") << r.stored[i];
    std::ostringstream idx;
    for (int h = 1; h < kSnapHeights; ++h) {
        idx << (h > 1 ? "," : "")
            << static_cast<long long>(r.after.atHeight[h]) - static_cast<long long>(r.before.atHeight[h]);
    }
    std::cout << "L1HDR_CELL " << label << " presync_ok=" << r.presyncOk << " ok=" << r.ok
              << " stored=[" << stored.str() << "]"
              << " count_delta=" << static_cast<long long>(r.after.count) - static_cast<long long>(r.before.count)
              << " best_height=" << r.after.bestHeight << " height_index_delta(1..5)=[" << idx.str() << "]"
              << " rejected_delta="
              << static_cast<long long>(r.after.rejected) - static_cast<long long>(r.before.rejected)
              << " score=" << observed << " pre_existing=" << e.preExisting << " new=" << observed - e.preExisting
              << " fork_flag=" << r.forkFlag << " fork_gauge=" << r.forkGauge << std::endl;

    BOOST_CHECK_MESSAGE(r.ok == e.ok, label << ": batch result " << r.ok << ", expected " << e.ok);
    for (size_t i = 0; i < r.stored.size(); ++i) {
        const bool want = i < e.prefix;
        BOOST_CHECK_MESSAGE(r.stored[i] == want, label << ": header " << i
            << (want ? " (honest prefix) must be admitted" : " (the forged header or after it) must not be stored"));
    }
    // A-11: a refusal leaves the store exactly as the admitted prefix left it.
    BOOST_CHECK_MESSAGE(r.after.count == r.before.count + e.prefix,
        label << ": A-11 header count moved by " << static_cast<long long>(r.after.count) -
                 static_cast<long long>(r.before.count) << ", expected +" << e.prefix);
    for (int h = 1; h < kSnapHeights; ++h) {
        const size_t want = r.before.atHeight[h] + (static_cast<size_t>(h) <= e.prefix ? 1u : 0u);
        BOOST_CHECK_MESSAGE(r.after.atHeight[h] == want,
            label << ": A-11 height index at " << h << " holds " << r.after.atHeight[h] << ", expected " << want);
    }
    if (e.prefix > 0) {
        BOOST_CHECK_MESSAGE(r.after.best == r.keys[e.prefix - 1] && r.after.bestHeight == static_cast<int>(e.prefix),
            label << ": A-11 best header must be the last admitted header (height " << e.prefix << "), got height "
                  << r.after.bestHeight);
    } else {
        BOOST_CHECK_MESSAGE(r.after.best == r.before.best && r.after.bestHeight == r.before.bestHeight,
            label << ": A-11 best header must be unchanged");
    }
    BOOST_CHECK_MESSAGE(r.after.rejected == r.before.rejected, label << ": m_rejectedHashes count changed");
    BOOST_CHECK_MESSAGE(observed == e.preExisting,
        label << ": score " << observed << " = pre-existing " << e.preExisting << " + new "
              << observed - e.preExisting << "; the header rule must add 0");
    // Fold R6 (Q11 policy a): the header signal never sets the mining-pause flag, only the gauge.
    BOOST_CHECK_MESSAGE(!r.forkFlag && r.forkGauge == e.fork,
        label << ": fork flag " << r.forkFlag << " / gauge " << r.forkGauge << ", expected " << e.fork);
}

void CheckPending(const std::string& label, const char* what, Pending got, Pending want) {
    std::cout << "L1HDR_PENDING " << label << " key=" << what << " pending=" << PendingName(got) << std::endl;
    BOOST_CHECK_MESSAGE(got == want, label << ": m_pendingParentRequests for " << what << " is "
                                           << PendingName(got) << ", expected " << PendingName(want));
}

std::string Label(const char* arm, const char* chain, Door d, const std::string& cell) {
    return std::string("arm=") + arm + " chain=" + chain + " door=" + DoorName(d) + " cell=" + cell;
}

// A persisted active chain c0..c(n-1) as a chainstate holds it (the replay's
// production producer is CChainState::GetActiveChainHeaders). `forgedAt` carries
// kNear; -1 for none. Heights 0..n-1.
std::vector<CBlockHeader> ChainHeaders(uint32_t honestBits, int n, int forgedAt, uint32_t t0, uint8_t salt) {
    std::vector<CBlockHeader> v;
    uint256 prev;
    for (int h = 0; h < n; ++h) {
        v.push_back(Hdr(prev, h == forgedAt ? kNear : honestBits, t0 + static_cast<uint32_t>(h), kVdf,
                        static_cast<uint8_t>(salt + h)));
        prev = v.back().GetHash();
    }
    return v;
}

std::vector<ActiveChainHeader> AsActiveChain(const std::vector<CBlockHeader>& hdrs) {
    std::vector<ActiveChainHeader> out;
    for (size_t i = 0; i < hdrs.size(); ++i) {
        ActiveChainHeader e;
        e.hash = hdrs[i].GetHash();
        e.header = hdrs[i];
        e.height = static_cast<int>(i);
        out.push_back(e);
    }
    return out;
}

// Loads `hdrs` into `cs` as its active chain (tip = last), the state a restart
// replays through GetActiveChainHeaders.
void BuildActiveChain(CChainState& cs, const std::vector<CBlockHeader>& hdrs) {
    CBlockIndex* prev = nullptr;
    for (size_t i = 0; i < hdrs.size(); ++i) {
        auto idx = std::make_unique<CBlockIndex>(hdrs[i]);
        idx->phashBlock = hdrs[i].GetHash();
        idx->nHeight = static_cast<int>(i);
        idx->pprev = prev;
        CBlockIndex* raw = idx.get();
        BOOST_REQUIRE(cs.AddBlockIndex(hdrs[i].GetHash(), std::move(idx)));
        prev = raw;
    }
    cs.SetTipForTest(prev);
}

const char* kCritical = "CRITICAL: the persisted active chain holds a header";

}  // namespace l1_hdr_arms

BOOST_AUTO_TEST_SUITE(vdf_connect_tests)

// A-07 / A-11, mixed batch at EVERY batch door: honest h1, forged h2, honest h3
// (child of h2). The honest prefix h1 is admitted; h2 and h3 are not stored; the
// score is 0 (no pre-existing site fires); m_rejectedHashes is unchanged; h2's
// key (h3's parent, the only key this batch could make pending) is not pending.
// DilV and regtest; forged as a VDF header (kNear, kZeroMant) and as a non-VDF
// header (kEasy, which QuickValidateHeader's PoW arm admits, so the store is the
// enforcement point for it).
//
// The DoS-protected redownload is the exception, and it is PRE-EXISTING (e18
// identical): HeadersSyncState's VDFHeaderProofChecker (header_proof_checkers.h,
// LP-10 A-2) already requires nBits == genesisNBits (and a VDF version) in
// PRESYNC and again in REDOWNLOAD. So PRESYNC refuses the whole batch and nothing
// is stored, the honest prefix included. The door's own AdmitHeader call only
// ever sees REDOWNLOAD's reconstructions, whose nBits passed that same predicate.
// A forged header from a peer therefore cannot reach that store, which makes M10
// and M36 at that door equivalent mutants (declared, with this reason). The swap
// cell pins the REDOWNLOAD half: an honest PRESYNC, then a forged REDOWNLOAD.
// Kills: M10 and M36 at the other four batch doors.
BOOST_AUTO_TEST_CASE(l1_hdr_a07_mixed_batch_at_every_batch_door) {
    namespace H = l1_hdr_arms;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    struct Forged { int32_t version; uint32_t bits; };
    const Forged forgeds[] = {{H::kVdf, H::kNear}, {H::kVdf, H::kZeroMant}, {H::kLegacy, H::kEasy}};
    for (const char* chain : {"DilV", "regtest"}) {
        const Dilithion::ChainParams base =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        for (H::Door d : H::kBatchDoors) {
            for (const Forged& f : forgeds) {
                dilithion_test::ScopedChainParams scp(H::DoorParams(base, d));
                const uint32_t g = Dilithion::g_chainParams->genesisNBits;
                const int pid = ctx.NewPeer();
                const int probePid = ctx.NewPeer();
                CHeadersManager hm;
                const uint32_t t = H::Now() - 600;
                std::vector<CBlockHeader> b;
                b.push_back(H::Hdr(hm.GetBestHeaderHash(), g, t, H::kVdf, 1));
                b.push_back(H::Hdr(b[0].GetHash(), f.bits, t + 1, f.version, 2));
                b.push_back(H::Hdr(b[1].GetHash(), g, t + 2, H::kVdf, 3));
                const std::string label = H::Label("A-07-mixed", chain, d,
                    std::string("h2=") + H::Hex32(f.bits) + "/v" + std::to_string(f.version));
                const H::DoorRun r = H::RunDoor(hm, ctx, d, pid, b);
                const bool dos = d == H::Door::DosRedownload;
                H::CheckCell(label, r, H::Expect{false, dos ? 0u : 1u, 0, false});
                if (dos) {
                    BOOST_CHECK_MESSAGE(!r.presyncOk,
                        label << ": PRE-EXISTING, PRESYNC's VDFHeaderProofChecker must refuse the forged batch");
                }
                BOOST_CHECK_MESSAGE(!hm.IsHashRejected(r.keys[1]), label << ": the refusal must not record a verdict");
                H::CheckPending(label, "h2 (h3's parent)", H::ProbePending(hm, probePid, r.keys[1], 0x61),
                                H::Pending::No);
            }
        }
        {
            // The DoS-protected redownload's REDOWNLOAD half: PRESYNC sees an
            // honest batch, then REDOWNLOAD is sent a forged h2. REDOWNLOAD's own
            // proof check refuses it: nothing is stored, the score is 0.
            dilithion_test::ScopedChainParams scp(H::DoorParams(base, H::Door::DosRedownload));
            const uint32_t g = Dilithion::g_chainParams->genesisNBits;
            const int pid = ctx.NewPeer();
            CHeadersManager hm;
            const uint32_t t = H::Now() - 600;
            std::vector<CBlockHeader> honest, forged;
            honest.push_back(H::Hdr(hm.GetBestHeaderHash(), g, t, H::kVdf, 1));
            honest.push_back(H::Hdr(honest[0].GetHash(), g, t + 1, H::kVdf, 2));
            honest.push_back(H::Hdr(honest[1].GetHash(), g, t + 2, H::kVdf, 3));
            forged.push_back(honest[0]);
            forged.push_back(H::Hdr(honest[0].GetHash(), H::kNear, t + 1, H::kVdf, 2));
            forged.push_back(H::Hdr(forged[1].GetHash(), g, t + 2, H::kVdf, 3));
            BOOST_REQUIRE(hm.InitializeDoSProtectedSync(pid, uint256()));
            BOOST_REQUIRE(hm.ProcessHeadersWithDoSProtection(pid, honest));   // PRESYNC
            const H::StoreSnap before = H::TakeSnap(hm);
            const bool ok = hm.ProcessHeadersWithDoSProtection(pid, forged);   // REDOWNLOAD
            const H::StoreSnap after = H::TakeSnap(hm);
            std::cout << "L1HDR_CELL arm=A-07-mixed chain=" << chain
                      << " door=ProcessHeadersWithDoSProtection cell=presync-honest-redownload-forged ok=" << ok
                      << " count_delta=" << static_cast<long long>(after.count) - static_cast<long long>(before.count)
                      << " score=" << ctx.Score(pid) << std::endl;
            BOOST_CHECK(!ok);
            for (const uint256& k : H::DoorKeys(H::Door::DosRedownload, honest)) BOOST_CHECK(!hm.HaveHeader(k));
            for (const uint256& k : H::DoorKeys(H::Door::DosRedownload, forged)) BOOST_CHECK(!hm.HaveHeader(k));
            BOOST_CHECK(after.count == before.count && after.best == before.best && after.atHeight == before.atHeight);
            BOOST_CHECK_EQUAL(after.rejected, before.rejected);
            BOOST_CHECK_EQUAL(ctx.Score(pid), 0);
        }
    }
}

// A-07 / P1-07, forged nBits plus a checkpoint failure. The checkpoint check runs
// ahead of the store at FAST PATH 1, the DoS-protected redownload and the queue's
// below-checkpoint site, so its +20 is PRE-EXISTING (e18 charges it too) and the
// header rule adds nothing:
//   (a) forged h2 at a checkpoint height, wrong hash: score 20 = 20 + 0;
//   (b) the checkpoint NAMES the forged h2, so that check passes: score 0; the
//       rule alone refuses it (on e18 it is stored);
//   (c) control, an HONEST h2 failing the same checkpoint: score 20, so the 20
//       belongs to the checkpoint, not to nBits.
// Not built at the slow path or the queue's above-checkpoint site: each reads
// the checkpoint at the header's own height, and a height with a checkpoint is at
// or below the highest checkpoint, which routes the batch to the below-checkpoint
// branch of the same door. The check there cannot fail for a consistent batch.
// At the DoS-protected redownload PRESYNC refuses a forged batch first (see the
// mixed-batch case), so (a) and (b) score 0 and store nothing there, and only the
// control (c) reaches that door's checkpoint site (+20).
// Kills: M10 and M36 at FAST PATH 1 and the queue's below-checkpoint site (cell b).
BOOST_AUTO_TEST_CASE(l1_hdr_a07_forged_with_checkpoint_failure) {
    namespace H = l1_hdr_arms;
    H::NodeCtxScope ctx;
    struct Variant { const char* name; bool forged; bool cpNamesH2; int pre; };
    const Variant variants[] = {{"forged+cp-mismatch", true, false, 20},
                                {"forged+cp-names-it", true, true, 0},
                                {"control-honest+cp-mismatch", false, false, 20}};
    for (const char* chain : {"DilV", "regtest"}) {
        const Dilithion::ChainParams base =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        for (H::Door d : {H::Door::SyncBelowCp, H::Door::DosRedownload, H::Door::QueueBelowCp}) {
            for (const Variant& v : variants) {
                dilithion_test::ScopedChainParams scp(H::DoorParams(base, d));
                const uint32_t g = Dilithion::g_chainParams->genesisNBits;
                const int pid = ctx.NewPeer();
                CHeadersManager hm;
                const uint32_t t = H::Now() - 600;
                std::vector<CBlockHeader> b;
                b.push_back(H::Hdr(hm.GetBestHeaderHash(), g, t, H::kVdf, 1));
                b.push_back(H::Hdr(b[0].GetHash(), v.forged ? H::kNear : g, t + 1, H::kVdf, 2));
                b.push_back(H::Hdr(b[1].GetHash(), g, t + 2, H::kVdf, 3));
                const bool cpNames = v.cpNamesH2;
                const H::Setup addCheckpoint = [cpNames](CHeadersManager&, const std::vector<uint256>& keys) {
                    Dilithion::g_chainParams->checkpoints.emplace_back(2, cpNames ? keys[1] : H::Fill(0x5C));
                };
                const std::string label = H::Label("A-07-checkpoint", chain, d, v.name);
                const H::DoorRun r = H::RunDoor(hm, ctx, d, pid, b, addCheckpoint);
                const bool presyncRefuses = d == H::Door::DosRedownload && v.forged;
                H::CheckCell(label, r, presyncRefuses ? H::Expect{false, 0, 0, false}
                                                      : H::Expect{false, 1, v.pre, false});
                BOOST_CHECK_EQUAL(r.presyncOk, !presyncRefuses);
            }
        }
    }
}

// A-07 / P1-07, forged nBits plus an existing m_rejectedHashes entry for it.
//   * FAST PATH 1 and the queue's below-checkpoint site: neither consults
//     m_rejectedHashes; the rule refuses; score 0.
//   * DoS-protected redownload: PRESYNC refuses the forged batch first
//     (PRE-EXISTING, see the mixed-batch case); nothing stored; score 0.
//   * Slow path: PRE-EXISTING. The entry makes the door SKIP h2 (no score), and
//     honest h3 then takes the unknown-parent branch for h2's key: the batch
//     succeeds. (Before POLLGAP v3.2 the slow path also requested h2's key, recorded
//     it and raised the fork flags; that send is deleted, so now nothing is
//     requested, recorded or raised.) The rule is never consulted for h2.
//   * Queue above-checkpoint: a VDF h2 is refused by QuickValidateHeader first
//     (score 0). A non-VDF h2 (kEasy) passes QuickValidateHeader and meets the
//     m_rejectedHashes check ahead of the store: +20, PRE-EXISTING.
// In every cell the entry survives and the count is unchanged.
BOOST_AUTO_TEST_CASE(l1_hdr_a07_forged_with_rejected_hash_entry) {
    namespace H = l1_hdr_arms;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    struct Cell {
        H::Door door; int32_t version; uint32_t bits; bool ok; size_t prefix; int pre; bool fork; H::Pending h2Pending;
    };
    const Cell cells[] = {
        {H::Door::SyncBelowCp, H::kVdf, H::kNear, false, 1, 0, false, H::Pending::No},
        {H::Door::SyncSlowPath, H::kVdf, H::kNear, true, 1, 0, false, H::Pending::No},
        {H::Door::DosRedownload, H::kVdf, H::kNear, false, 0, 0, false, H::Pending::No},
        {H::Door::QueueBelowCp, H::kVdf, H::kNear, false, 1, 0, false, H::Pending::No},
        {H::Door::QueueAboveCp, H::kVdf, H::kNear, false, 1, 0, false, H::Pending::No},
        {H::Door::QueueAboveCp, H::kLegacy, H::kEasy, false, 1, 20, false, H::Pending::No},
    };
    for (const char* chain : {"DilV", "regtest"}) {
        const Dilithion::ChainParams base =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        for (const Cell& c : cells) {
            dilithion_test::ScopedChainParams scp(H::DoorParams(base, c.door));
            const uint32_t g = Dilithion::g_chainParams->genesisNBits;
            const int pid = ctx.NewPeer();
            const int probePid = ctx.NewPeer();
            CHeadersManager hm;
            const uint32_t t = H::Now() - 600;
            std::vector<CBlockHeader> b;
            b.push_back(H::Hdr(hm.GetBestHeaderHash(), g, t, H::kVdf, 1));
            b.push_back(H::Hdr(b[0].GetHash(), c.bits, t + 1, c.version, 2));
            b.push_back(H::Hdr(b[1].GetHash(), g, t + 2, H::kVdf, 3));
            const H::Setup rejectH2 = [](CHeadersManager& m, const std::vector<uint256>& keys) {
                BOOST_REQUIRE_EQUAL(m.InvalidateHeader(keys[1]), 0u);   // not stored: recorded as rejected only
                BOOST_REQUIRE(m.IsHashRejected(keys[1]));
            };
            const std::string label = H::Label("A-07-rejected", chain, c.door,
                std::string("h2=") + H::Hex32(c.bits) + "/v" + std::to_string(c.version));
            const H::DoorRun r = H::RunDoor(hm, ctx, c.door, pid, b, rejectH2);
            H::CheckCell(label, r, H::Expect{c.ok, c.prefix, c.pre, c.fork});
            BOOST_CHECK_MESSAGE(hm.IsHashRejected(r.keys[1]), label << ": the existing entry must survive");
            H::CheckPending(label, "h2 (h3's parent)", H::ProbePending(hm, probePid, r.keys[1], 0x62), c.h2Pending);
        }
    }
}

// A-07 / A-09, forged nBits with an unknown parent P.
//   (mid) [h1, F(parent P), h3(parent F)]: FAST PATH 1 and the queue take F's
//         height from its position, not its parent; the slow path refuses F
//         before the parent lookup (R3-3). Every door: h1 admitted, F and h3
//         not stored, score 0, neither P nor F's key pending, no fork flag.
//   (first) [F(parent P), h3]: the same at FAST PATH 1 and the slow path. The
//         queue refuses a batch whose first parent is unknown before storing
//         anything (PRE-EXISTING, e18 identical).
// The DoS-protected redownload is not a door cell here: PRESYNC refuses the batch
// first (the forged nBits, see the mixed-batch case; HeadersSyncState also links
// each header to the previous one). Asserted: PRESYNC refuses it, nothing is
// stored, score 0.
BOOST_AUTO_TEST_CASE(l1_hdr_a07_forged_with_unknown_parent) {
    namespace H = l1_hdr_arms;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    const uint256 P = H::Fill(0x6D);   // never a header
    struct Cell { H::Door door; int32_t version; uint32_t bits; bool first; };
    const Cell cells[] = {
        {H::Door::SyncBelowCp, H::kVdf, H::kNear, false},
        {H::Door::SyncSlowPath, H::kVdf, H::kNear, false},
        {H::Door::QueueBelowCp, H::kVdf, H::kNear, false},
        {H::Door::QueueAboveCp, H::kVdf, H::kNear, false},
        {H::Door::QueueAboveCp, H::kLegacy, H::kEasy, false},
        {H::Door::SyncBelowCp, H::kVdf, H::kNear, true},
        {H::Door::SyncSlowPath, H::kVdf, H::kNear, true},
        {H::Door::QueueBelowCp, H::kVdf, H::kNear, true},
        {H::Door::QueueAboveCp, H::kVdf, H::kNear, true},
    };
    for (const char* chain : {"DilV", "regtest"}) {
        const Dilithion::ChainParams base =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        for (const Cell& c : cells) {
            dilithion_test::ScopedChainParams scp(H::DoorParams(base, c.door));
            const uint32_t g = Dilithion::g_chainParams->genesisNBits;
            const int pid = ctx.NewPeer();
            const int probePid = ctx.NewPeer();
            CHeadersManager hm;
            const uint32_t t = H::Now() - 600;
            std::vector<CBlockHeader> b;
            if (!c.first) b.push_back(H::Hdr(hm.GetBestHeaderHash(), g, t, H::kVdf, 1));
            b.push_back(H::Hdr(P, c.bits, t + 1, c.version, 2));
            b.push_back(H::Hdr(b.back().GetHash(), g, t + 2, H::kVdf, 3));
            const std::string label = H::Label("A-07-unknown-parent", chain, c.door,
                std::string(c.first ? "first" : "mid") + " F=" + H::Hex32(c.bits) + "/v" + std::to_string(c.version));
            const H::DoorRun r = H::RunDoor(hm, ctx, c.door, pid, b);
            H::CheckCell(label, r, H::Expect{false, c.first ? 0u : 1u, 0, false});
            const size_t f = c.first ? 0 : 1;
            H::CheckPending(label, "P (F's parent)", H::ProbePending(hm, probePid, P, 0x63), H::Pending::No);
            H::CheckPending(label, "F (h3's parent)", H::ProbePending(hm, probePid, r.keys[f], 0x64), H::Pending::No);
        }
        {
            // The DoS-protected redownload: the unknown parent never reaches its store.
            dilithion_test::ScopedChainParams scp(H::DoorParams(base, H::Door::DosRedownload));
            const uint32_t g = Dilithion::g_chainParams->genesisNBits;
            const int pid = ctx.NewPeer();
            CHeadersManager hm;
            const uint32_t t = H::Now() - 600;
            std::vector<CBlockHeader> b;
            b.push_back(H::Hdr(hm.GetBestHeaderHash(), g, t, H::kVdf, 1));
            b.push_back(H::Hdr(P, H::kNear, t + 1, H::kVdf, 2));
            b.push_back(H::Hdr(b.back().GetHash(), g, t + 2, H::kVdf, 3));
            const size_t before = hm.GetHeaderCount();
            BOOST_REQUIRE(hm.InitializeDoSProtectedSync(pid, uint256()));
            const bool presync = hm.ProcessHeadersWithDoSProtection(pid, b);
            std::cout << "L1HDR_CELL arm=A-07-unknown-parent chain=" << chain
                      << " door=ProcessHeadersWithDoSProtection cell=mid presync_ok=" << presync << " count_delta="
                      << static_cast<long long>(hm.GetHeaderCount()) - static_cast<long long>(before)
                      << " score=" << ctx.Score(pid) << std::endl;
            BOOST_CHECK(!presync);
            for (const CBlockHeader& h : b) BOOST_CHECK(!hm.HaveHeader(h.GetHash()));
            for (const uint256& k : H::DoorKeys(H::Door::DosRedownload, b)) BOOST_CHECK(!hm.HaveHeader(k));
            BOOST_CHECK_EQUAL(hm.GetHeaderCount(), before);
            BOOST_CHECK_EQUAL(ctx.Score(pid), 0);
        }
    }
}

// A-07 / A-11 / P1-26, OnBlockActivated (the chain-tip callback; local data, no
// sender). A forged header is not stored, the height index and best header are
// untouched, and nothing throws: with a known parent, with an existing
// m_rejectedHashes entry, with an unknown parent, and as a non-VDF header. An
// honest header is stored and becomes best (control).
// Kills: M10 and M36 at OnBlockActivated.
BOOST_AUTO_TEST_CASE(l1_hdr_a07_on_block_activated_refuses_without_side_effects) {
    namespace H = l1_hdr_arms;
    H::NodeCtxScope ctx;
    for (const char* chain : {"DilV", "regtest"}) {
        const Dilithion::ChainParams base =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        struct Cell { const char* name; int32_t version; uint32_t bits; bool unknownParent; bool rejected; };
        const Cell cells[] = {{"forged", H::kVdf, H::kNear, false, false},
                              {"forged-zero-mantissa", H::kVdf, H::kZeroMant, false, false},
                              {"forged-non-vdf", H::kLegacy, H::kEasy, false, false},
                              {"forged+rejected-entry", H::kVdf, H::kNear, false, true},
                              {"forged+unknown-parent", H::kVdf, H::kNear, true, false}};
        for (const Cell& c : cells) {
            Dilithion::ChainParams p = base;
            p.checkpoints.clear();
            dilithion_test::ScopedChainParams scp(p);
            auto hmHeap = std::make_unique<CHeadersManager>(); CHeadersManager& hm = *hmHeap;  // heap: a stack slot reused by a later test aliases the cs_headers lock in TSan
            const CBlockHeader f = H::Hdr(c.unknownParent ? H::Fill(0x6E) : hm.GetBestHeaderHash(), c.bits,
                                          H::Now() - 600, c.version, 5);
            if (c.rejected) {
                BOOST_REQUIRE_EQUAL(hm.InvalidateHeader(f.GetHash()), 0u);
            }
            const H::StoreSnap before = H::TakeSnap(hm);
            BOOST_CHECK_NO_THROW(hm.OnBlockActivated(f, f.GetHash()));
            const H::StoreSnap after = H::TakeSnap(hm);
            std::cout << "L1HDR_CELL arm=A-07-OnBlockActivated chain=" << chain << " cell=" << c.name
                      << " stored=" << hm.HaveHeader(f.GetHash())
                      << " count_delta=" << static_cast<long long>(after.count) - static_cast<long long>(before.count)
                      << " best_unchanged=" << (after.best == before.best) << std::endl;
            BOOST_CHECK_MESSAGE(!hm.HaveHeader(f.GetHash()), chain << " " << c.name << ": must not be stored");
            BOOST_CHECK_MESSAGE(after.count == before.count, chain << " " << c.name << ": A-11 count changed");
            BOOST_CHECK_MESSAGE(after.best == before.best && after.bestHeight == before.bestHeight,
                                chain << " " << c.name << ": A-11 best header changed");
            BOOST_CHECK_MESSAGE(after.atHeight == before.atHeight, chain << " " << c.name << ": A-11 height index changed");
            BOOST_CHECK_MESSAGE(after.rejected == before.rejected, chain << " " << c.name << ": m_rejectedHashes changed");
        }
        {
            // Control: an honest header is stored and becomes best.
            Dilithion::ChainParams p = base;
            p.checkpoints.clear();
            dilithion_test::ScopedChainParams scp(p);
            auto hmHeap = std::make_unique<CHeadersManager>(); CHeadersManager& hm = *hmHeap;  // heap: a stack slot reused by a later test aliases the cs_headers lock in TSan
            const CBlockHeader h = H::Hdr(hm.GetBestHeaderHash(), p.genesisNBits, H::Now() - 600, H::kVdf, 6);
            hm.OnBlockActivated(h, h.GetHash());
            BOOST_CHECK(hm.HaveHeader(h.GetHash()));
            BOOST_CHECK(hm.GetBestHeaderHash() == h.GetHash());
            BOOST_CHECK_EQUAL(hm.GetHeadersAtHeight(1).size(), 1u);
        }
    }
}

// A-10 / A-11, BulkLoadHeaders (startup replay of the persisted active chain).
// It stops at the first header that fails the rule: the headers before it are
// loaded, nothing from it on, the best header is the LAST ADMITTED one (M13),
// one CRITICAL line, and the summary reports the admitted count (M14). A clean
// chain loads whole with the [OK] summary. An existing m_rejectedHashes entry for
// the forged header changes nothing (the replay does not consult it).
// Kills: M10 and M36 at BulkLoadHeaders, M13, M14.
BOOST_AUTO_TEST_CASE(l1_hdr_a10_bulk_load_stops_at_forged_header) {
    namespace H = l1_hdr_arms;
    const bool savedVerbose = g_verbose.load();
    for (const char* chain : {"DilV", "regtest"}) {
        Dilithion::ChainParams p =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        p.checkpoints.clear();
        dilithion_test::ScopedChainParams scp(p);
        struct Cell { int forgedAt; bool rejected; };
        for (const Cell& c : {Cell{-1, false}, Cell{0, false}, Cell{2, false}, Cell{4, false}, Cell{2, true}}) {
            const std::vector<CBlockHeader> hdrs = H::ChainHeaders(p.genesisNBits, 5, c.forgedAt, H::Now() - 6000, 0x10);
            const std::vector<ActiveChainHeader> active = H::AsActiveChain(hdrs);
            CHeadersManager hm;
            if (c.rejected) BOOST_REQUIRE_EQUAL(hm.InvalidateHeader(hdrs[c.forgedAt].GetHash()), 0u);
            const H::StoreSnap before = H::TakeSnap(hm);
            std::string out;
            {
                H::LogCapture log;
                g_verbose.store(true);
                const size_t mark = log.Mark();
                hm.BulkLoadHeaders(active);
                g_verbose.store(savedVerbose);
                out = log.Since(mark);
            }
            const H::StoreSnap after = H::TakeSnap(hm);
            const int admitted = c.forgedAt < 0 ? 5 : c.forgedAt;
            const std::string summary = H::LastLineWith(out, "Bulk-loaded");
            const size_t critical = H::CountLines(out, H::kCritical);
            std::cout << "L1HDR_CELL arm=A-10-BulkLoad chain=" << chain << " forged_at=" << c.forgedAt
                      << " rejected_entry=" << c.rejected
                      << " count_delta=" << static_cast<long long>(after.count) - static_cast<long long>(before.count)
                      << " best_height=" << after.bestHeight << " critical_lines=" << critical
                      << " summary=\"" << summary << "\"" << std::endl;
            const std::string label = std::string(chain) + " forged_at=" + std::to_string(c.forgedAt) +
                                      (c.rejected ? " +rejected-entry" : "");
            for (int h = 0; h < 5; ++h) {
                BOOST_CHECK_MESSAGE(hm.HaveHeader(active[h].hash) == (h < admitted),
                    label << ": height " << h << (h < admitted ? " must be loaded" : " must not be loaded"));
            }
            BOOST_CHECK_MESSAGE(after.count == before.count + static_cast<size_t>(admitted),
                label << ": A-11 header count moved by "
                      << static_cast<long long>(after.count) - static_cast<long long>(before.count));
            for (int h = 1; h < H::kSnapHeights; ++h) {
                const size_t want = before.atHeight[h] + (h < admitted ? 1u : 0u);
                BOOST_CHECK_MESSAGE(after.atHeight[h] == want, label << ": A-11 height index at " << h);
            }
            if (admitted > 0) {
                BOOST_CHECK_MESSAGE(after.best == active[admitted - 1].hash && after.bestHeight == admitted - 1,
                    label << ": M13 the best header must be the last ADMITTED header (height " << admitted - 1
                          << "), got height " << after.bestHeight);
            } else {
                BOOST_CHECK_MESSAGE(after.best == before.best && after.bestHeight == before.bestHeight,
                    label << ": M13 nothing admitted, so the best header must be unchanged");
            }
            BOOST_CHECK_EQUAL(after.rejected, before.rejected);
            BOOST_CHECK_EQUAL(critical, c.forgedAt < 0 ? 0u : 1u);
            if (c.forgedAt < 0) {
                BOOST_CHECK_EQUAL(summary, "  [OK] Bulk-loaded 5 headers (height 0 to 4)");
            } else {
                BOOST_CHECK_EQUAL(summary, "  [INCOMPLETE] Bulk-loaded " + std::to_string(admitted) + " of 5 headers"
                    " (height 0 to " + std::to_string(after.bestHeight) + "): incomplete, stopped at the first header"
                    " that fails the fixed-nBits rule");
            }
        }
    }
    g_verbose.store(savedVerbose);
}

// A-10 (P1-21), restart and resume. The persisted active chain holds forged F2
// (an older binary activated it). Restart 1 replays that chain through the
// production producer (CChainState::GetActiveChainHeaders) and stops at F2. A
// peer then serves the honest chain from the last admitted header: it is
// admitted and becomes the best header, and the sender is not scored. F2,
// re-offered by a peer or replayed by the tip callback, is never admitted. Once
// the active chain is the honest one, restart 2 loads it whole.
// What this arm does NOT exercise: the block-level reorg of the active tip away
// from F2 (ConnectTip / ActivateBestChain). Restart 2 installs the honest chain
// as the active chain directly. That half needs block bodies and is the E2E
// harness's.
// Kills: M13 (restart 1's best header), M10 and M36 at BulkLoadHeaders.
BOOST_AUTO_TEST_CASE(l1_hdr_a10_restart_replay_then_resume) {
    namespace H = l1_hdr_arms;
    H::NodeCtxScope ctx;
    const bool savedVerbose = g_verbose.load();
    for (const char* chain : {"DilV", "regtest"}) {
        Dilithion::ChainParams p =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        p.checkpoints.clear();
        dilithion_test::ScopedChainParams scp(p);
        const uint32_t g = p.genesisNBits;
        const uint32_t t0 = H::Now() - 6000;
        const std::vector<CBlockHeader> old = H::ChainHeaders(g, 5, 2, t0, 0x20);   // c0 c1 F2 c3 c4
        const uint256 f2 = old[2].GetHash();

        // Restart 1.
        CChainState cs1;
        H::BuildActiveChain(cs1, old);
        const std::vector<ActiveChainHeader> replay1 = cs1.GetActiveChainHeaders();
        BOOST_REQUIRE_EQUAL(replay1.size(), 5u);
        CHeadersManager hm;
        size_t critical = 0;
        {
            H::LogCapture log;
            const size_t mark = log.Mark();
            hm.BulkLoadHeaders(replay1);
            critical = H::CountLines(log.Since(mark), H::kCritical);
        }
        std::cout << "L1HDR_CELL arm=A-10-restart chain=" << chain << " step=restart1 best_height="
                  << hm.GetBestHeight() << " f2_stored=" << hm.HaveHeader(f2) << " critical_lines=" << critical
                  << std::endl;
        BOOST_CHECK(hm.HaveHeader(old[0].GetHash()) && hm.HaveHeader(old[1].GetHash()));
        BOOST_CHECK(!hm.HaveHeader(f2) && !hm.HaveHeader(old[3].GetHash()) && !hm.HaveHeader(old[4].GetHash()));
        BOOST_CHECK_MESSAGE(hm.GetBestHeaderHash() == old[1].GetHash() && hm.GetBestHeight() == 1,
                            chain << ": restart 1 must end the header chain at the last admitted header (M13)");
        BOOST_CHECK_EQUAL(critical, 1u);

        // Resume: a peer serves the honest chain from the last admitted header.
        const int pid = ctx.NewPeer();
        std::vector<CBlockHeader> honest;
        uint256 prev = old[1].GetHash();
        for (int h = 2; h <= 5; ++h) {
            honest.push_back(H::Hdr(prev, g, t0 + static_cast<uint32_t>(h), H::kVdf, static_cast<uint8_t>(0x30 + h)));
            prev = honest.back().GetHash();
        }
        const bool resumed = hm.ProcessHeaders(pid, honest);
        std::cout << "L1HDR_CELL arm=A-10-restart chain=" << chain << " step=resume ok=" << resumed
                  << " best_height=" << hm.GetBestHeight() << " score=" << ctx.Score(pid) << std::endl;
        BOOST_CHECK(resumed);
        for (const CBlockHeader& h : honest) BOOST_CHECK(hm.HaveHeader(h.GetHash()));
        BOOST_CHECK_MESSAGE(hm.GetBestHeaderHash() == honest.back().GetHash() && hm.GetBestHeight() == 5,
                            chain << ": the best header must reach the honest tip");
        BOOST_CHECK_EQUAL(ctx.Score(pid), 0);

        // F2 re-offered by a peer: refused, not scored, the store unchanged.
        const int pid2 = ctx.NewPeer();
        const size_t countBefore = hm.GetHeaderCount();
        const bool reoffer = hm.ProcessHeaders(pid2, std::vector<CBlockHeader>{old[2], old[3]});
        BOOST_CHECK(!reoffer);
        BOOST_CHECK(!hm.HaveHeader(f2) && !hm.HaveHeader(old[3].GetHash()));
        BOOST_CHECK_EQUAL(hm.GetHeaderCount(), countBefore);
        BOOST_CHECK_EQUAL(ctx.Score(pid2), 0);

        // The tip callback: the honest blocks activate; a replay of F2's is refused.
        for (const CBlockHeader& h : honest) hm.OnBlockActivated(h, h.GetHash());
        BOOST_CHECK_NO_THROW(hm.OnBlockActivated(old[2], f2));
        BOOST_CHECK(!hm.HaveHeader(f2));
        BOOST_CHECK(hm.GetBestHeaderHash() == honest.back().GetHash());
        BOOST_CHECK_EQUAL(hm.GetHeaderCount(), countBefore);

        // Restart 2, the active chain now the honest one: loads whole, no CRITICAL.
        std::vector<CBlockHeader> now = {old[0], old[1]};
        now.insert(now.end(), honest.begin(), honest.end());
        CChainState cs2;
        H::BuildActiveChain(cs2, now);
        CHeadersManager hm2;
        std::string out;
        {
            H::LogCapture log;
            g_verbose.store(true);
            const size_t mark = log.Mark();
            hm2.BulkLoadHeaders(cs2.GetActiveChainHeaders());
            g_verbose.store(savedVerbose);
            out = log.Since(mark);
        }
        std::cout << "L1HDR_CELL arm=A-10-restart chain=" << chain << " step=restart2 best_height="
                  << hm2.GetBestHeight() << " summary=\"" << H::LastLineWith(out, "Bulk-loaded") << "\"" << std::endl;
        BOOST_CHECK_EQUAL(H::CountLines(out, H::kCritical), 0u);
        BOOST_CHECK_EQUAL(H::LastLineWith(out, "Bulk-loaded"), "  [OK] Bulk-loaded 6 headers (height 0 to 5)");
        BOOST_CHECK(hm2.GetBestHeaderHash() == honest.back().GetHash());
        BOOST_CHECK(!hm2.HaveHeader(f2));
    }
    g_verbose.store(savedVerbose);
}

// A-08, ValidateHeader applies the rule FIRST: ahead of the `return true` for a
// null parent, ahead of the `return true` for a parent the store does not hold,
// and ahead of the known-parent checks (which on e18 admit kNear). Direct calls,
// because ProcessHeaders' slow path refuses these headers earlier (R3-3), so no
// door arm can see this check. Honest controls pass in every position. Testnet
// (not a fixed-nBits chain) is unchanged.
// Kills: M11.
BOOST_AUTO_TEST_CASE(l1_hdr_a08_validate_header_refuses_first) {
    namespace H = l1_hdr_arms;
    for (const char* chain : {"DilV", "regtest"}) {
        Dilithion::ChainParams p =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        p.checkpoints.clear();
        dilithion_test::ScopedChainParams scp(p);
        const uint32_t g = p.genesisNBits;
        CHeadersManager hm;
        const uint32_t t = H::Now() - 600;
        const CBlockHeader unstored = H::Hdr(H::Fill(0x6F), g, t - 10, H::kVdf, 7);   // never stored
        BOOST_REQUIRE(!hm.HaveHeader(unstored.GetHash()));
        // The known parent is an honest h1 stored under its own hash. Genesis would
        // not do: the store keys genesis by the process-wide cached genesis hash,
        // which belongs to whichever chain filled the cache first, so on another
        // chain ValidateHeader's parent lookup misses and returns true early.
        const CBlockHeader stored = H::Hdr(hm.GetBestHeaderHash(), g, t - 10, H::kVdf, 13);
        hm.OnBlockActivated(stored, stored.GetHash());
        BOOST_REQUIRE(hm.HaveHeader(stored.GetHash()));
        struct Pos { const char* name; const CBlockHeader* pprev; uint256 prevHash; int height; };
        const Pos positions[] = {{"null-parent", nullptr, uint256(), 1},
                                 {"parent-not-in-store", &unstored, unstored.GetHash(), 2},
                                 {"known-parent", &stored, stored.GetHash(), 2}};
        for (const Pos& pos : positions) {
            const CBlockHeader honest = H::Hdr(pos.prevHash, g, t, H::kVdf, 8);
            const bool honestOk = hm.ValidateHeader(honest, pos.pprev, pos.height);
            BOOST_CHECK_MESSAGE(honestOk, chain << " " << pos.name << ": control, the honest header must pass");
            std::ostringstream results;
            for (uint32_t bits : {H::kNear, H::kZeroMant, H::kTiny}) {
                const CBlockHeader f = H::Hdr(pos.prevHash, bits, t, H::kVdf, 9);
                const bool ok = hm.ValidateHeader(f, pos.pprev, pos.height);
                results << " " << H::Hex32(bits) << "_ok=" << ok;
                BOOST_CHECK_MESSAGE(!ok, chain << " " << pos.name << ": ValidateHeader must refuse " << H::Hex32(bits));
            }
            std::cout << "L1HDR_CELL arm=A-08 chain=" << chain << " pos=" << pos.name << " honest_ok=" << honestOk
                      << results.str() << std::endl;
        }
        BOOST_CHECK_EQUAL(hm.GetHeaderCount(), 2u);   // genesis and h1: ValidateHeader stores nothing
    }
    {
        // Testnet retargets: not a fixed-nBits chain, so no nBits rule here.
        Dilithion::ChainParams p = Dilithion::ChainParams::Testnet();
        p.checkpoints.clear();
        dilithion_test::ScopedChainParams scp(p);
        CHeadersManager hm;
        const uint32_t t = H::Now() - 600;
        for (uint32_t bits : {H::kNear, H::kEasy}) {
            BOOST_CHECK_MESSAGE(hm.ValidateHeader(H::Hdr(uint256(), bits, t, H::kVdf, 10), nullptr, 1),
                "testnet: ValidateHeader must admit " << H::Hex32(bits) << " as before");
        }
    }
}

// A-09 (R3-3), the slow path applies the rule BEFORE the unknown-parent branch.
// A forged header whose parent P is unknown is refused (batch fails, not
// stored, score 0) and causes none of the branch's effects: P is not left
// pending, and the fork flag and gauge stay clear (both set in the same block as
// the pending insert and the GETHEADERS send, on a synced node; the send itself
// needs a live connman and is not instrumented here). Two-sided probe control:
// probing P once finds it NOT pending (and makes it pending); probing again finds
// it pending. Also the A-08 door cell: a forged header with a NULL parent is
// refused at the slow path and nothing moves.
// Kills: M12.
BOOST_AUTO_TEST_CASE(l1_hdr_a09_r33_refusal_leaves_nothing_pending) {
    namespace H = l1_hdr_arms;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    for (const char* chain : {"DilV", "regtest"}) {
        Dilithion::ChainParams p =
            std::string(chain) == "DilV" ? Dilithion::ChainParams::DilV() : Dilithion::ChainParams::Regtest();
        p.checkpoints.clear();
        for (uint32_t bits : {H::kNear, H::kZeroMant}) {
            dilithion_test::ScopedChainParams scp(p);
            const int pid = ctx.NewPeer();
            const int probePid = ctx.NewPeer();
            CHeadersManager hm;
            const uint256 P = H::Fill(0x71);
            const uint32_t t = H::Now() - 600;
            const CBlockHeader f = H::Hdr(P, bits, t, H::kVdf, 11);
            const H::StoreSnap before = H::TakeSnap(hm);
            H::ClearForkFlags();
            const bool ok = hm.ProcessHeaders(pid, std::vector<CBlockHeader>{f});
            const bool flag = g_node_context.fork_detected.load();
            const bool gauge = g_metrics.fork_detected.load() != 0;
            const H::StoreSnap after = H::TakeSnap(hm);
            const std::string label = std::string("arm=A-09 chain=") + chain + " F=" + H::Hex32(bits);
            std::cout << "L1HDR_CELL " << label << " ok=" << ok << " stored=" << hm.HaveHeader(f.GetHash())
                      << " fork_flag=" << flag << " fork_gauge=" << gauge << " score=" << ctx.Score(pid) << std::endl;
            BOOST_CHECK_MESSAGE(!ok, label << ": the forged header aborts the batch");
            BOOST_CHECK(!hm.HaveHeader(f.GetHash()));
            BOOST_CHECK_MESSAGE(!flag && !gauge, label << ": the unknown-parent branch must not run");
            BOOST_CHECK_EQUAL(ctx.Score(pid), 0);
            BOOST_CHECK(after.count == before.count && after.best == before.best && after.atHeight == before.atHeight);
            BOOST_CHECK_EQUAL(after.rejected, before.rejected);
            H::CheckPending(label, "P", H::ProbePending(hm, probePid, P, 0x65), H::Pending::No);
            // control (v3.2): the orphan-block path's recorder makes P pending, so the "No" above is not blind
            hm.RecordUnknownParentRequest(P);
            H::CheckPending(label + " control", "P after RecordUnknownParentRequest", H::ProbePending(hm, probePid, P, 0x66),
                            H::Pending::Yes);
        }
        {
            // A-08 door cell: a forged header with a NULL parent at the slow path.
            dilithion_test::ScopedChainParams scp(p);
            const int pid = ctx.NewPeer();
            CHeadersManager hm;
            const CBlockHeader f = H::Hdr(uint256(), H::kNear, H::Now() - 600, H::kVdf, 12);
            const H::StoreSnap before = H::TakeSnap(hm);
            const bool ok = hm.ProcessHeaders(pid, std::vector<CBlockHeader>{f});
            const H::StoreSnap after = H::TakeSnap(hm);
            std::cout << "L1HDR_CELL arm=A-08-door chain=" << chain << " cell=null-parent ok=" << ok
                      << " stored=" << hm.HaveHeader(f.GetHash()) << " score=" << ctx.Score(pid) << std::endl;
            BOOST_CHECK(!ok);
            BOOST_CHECK(!hm.HaveHeader(f.GetHash()));
            BOOST_CHECK(after.count == before.count && after.best == before.best && after.atHeight == before.atHeight);
            BOOST_CHECK_EQUAL(ctx.Score(pid), 0);
        }
    }
}

// A-07 / A-06 pins: DIL and testnet are not fixed-nBits chains, so a header
// whose nBits differs from genesisNBits is admitted at every door where e18
// admits it: the whole batch, as before. Doors not pinned, with the reason:
//   * DIL at the slow path: ValidateHeader requires a RandomX proof a test
//     header does not carry (refused on e18 and L1 alike).
//   * DIL and testnet at the DoS-protected redownload: InitializeDoSProtectedSync
//     refuses to start there (no supported proof checker on testnet; RandomX
//     proofs on DIL).
// DIL headers are non-VDF (DIL has no active VDF). Queue above-checkpoint uses
// kEasy, because QuickValidateHeader's PoW arm (DIL, testnet) refuses a target
// harder than the retarget floor, which kNear is (pre-existing, unrelated to the
// rule).
BOOST_AUTO_TEST_CASE(l1_hdr_a07_dil_and_testnet_admit_as_before) {
    namespace H = l1_hdr_arms;
    H::NodeCtxScope ctx;
    struct Cell { const char* chain; H::Door door; int32_t version; uint32_t bits; };
    const Cell cells[] = {
        {"DIL", H::Door::SyncBelowCp, H::kLegacy, H::kNear},
        {"DIL", H::Door::QueueBelowCp, H::kLegacy, H::kNear},
        {"DIL", H::Door::QueueAboveCp, H::kLegacy, H::kEasy},
        {"testnet", H::Door::SyncBelowCp, H::kVdf, H::kNear},
        {"testnet", H::Door::SyncSlowPath, H::kVdf, H::kNear},
        {"testnet", H::Door::QueueBelowCp, H::kVdf, H::kNear},
        {"testnet", H::Door::QueueAboveCp, H::kVdf, H::kEasy},
    };
    for (const Cell& c : cells) {
        const Dilithion::ChainParams base = std::string(c.chain) == "DIL" ? Dilithion::ChainParams::Mainnet()
                                                                          : Dilithion::ChainParams::Testnet();
        dilithion_test::ScopedChainParams scp(H::DoorParams(base, c.door));
        const uint32_t g = Dilithion::g_chainParams->genesisNBits;
        BOOST_REQUIRE(c.bits != g);
        const int pid = ctx.NewPeer();
        CHeadersManager hm;
        const uint32_t t = H::Now() - 600;
        std::vector<CBlockHeader> b;
        b.push_back(H::Hdr(hm.GetBestHeaderHash(), g, t, c.version, 1));
        b.push_back(H::Hdr(b[0].GetHash(), c.bits, t + 1, c.version, 2));
        b.push_back(H::Hdr(b[1].GetHash(), g, t + 2, c.version, 3));
        const std::string label = H::Label("A-07-pin", c.chain, c.door, std::string("h2=") + H::Hex32(c.bits));
        const H::DoorRun r = H::RunDoor(hm, ctx, c.door, pid, b);
        H::CheckCell(label, r, H::Expect{true, 3, 0, false});
    }
    for (const char* chain : {"DIL", "testnet"}) {
        const bool dil = std::string(chain) == "DIL";
        Dilithion::ChainParams p = dil ? Dilithion::ChainParams::Mainnet() : Dilithion::ChainParams::Testnet();
        p.checkpoints.clear();
        dilithion_test::ScopedChainParams scp(p);
        const int32_t v = dil ? H::kLegacy : H::kVdf;
        {
            CHeadersManager hm;
            const CBlockHeader h = H::Hdr(hm.GetBestHeaderHash(), H::kNear, H::Now() - 600, v, 4);
            hm.OnBlockActivated(h, h.GetHash());
            BOOST_CHECK_MESSAGE(hm.HaveHeader(h.GetHash()) && hm.GetBestHeaderHash() == h.GetHash(),
                                chain << ": OnBlockActivated must store the header as before");
        }
        {
            std::vector<CBlockHeader> hdrs;
            uint256 prev;
            const uint32_t t0 = H::Now() - 6000;
            for (int h = 0; h < 5; ++h) {
                hdrs.push_back(H::Hdr(prev, h == 2 ? H::kNear : p.genesisNBits, t0 + static_cast<uint32_t>(h), v,
                                      static_cast<uint8_t>(0x50 + h)));
                prev = hdrs.back().GetHash();
            }
            CHeadersManager hm;
            hm.BulkLoadHeaders(H::AsActiveChain(hdrs));
            for (const CBlockHeader& h : hdrs) BOOST_CHECK(hm.HaveHeader(h.GetHash()));
            BOOST_CHECK_MESSAGE(hm.GetBestHeaderHash() == hdrs.back().GetHash() && hm.GetBestHeight() == 4,
                                chain << ": BulkLoadHeaders must load the whole chain as before");
        }
    }
}


// ===== NETH-2 fold 6b/7: helpers for the pending-parent record and the push-refusal arms =====
//
// POLLGAP v3.2: ProcessHeaders no longer sends a fork GETHEADERS, so the arms that counted that send (one attempt per
// call, a refused push leaving no record) were removed or re-pointed; the helpers stay for the arms that remain.
// RequestHeaders stamps the global request time only when its push was queued (M-i).
namespace neth2_f6b {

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

// K headers, each with its own distinct unknown parent (none is stored).
struct Scattered {
    std::vector<uint256> parents;
    std::vector<CBlockHeader> headers;
};
Scattered MakeScattered(const Dilithion::ChainParams& p, int k, uint8_t base) {
    Scattered s;
    const uint32_t t = l1_hdr_arms::Now() - 600;
    for (int i = 0; i < k; ++i) {
        s.parents.push_back(l1_hdr_arms::Fill(static_cast<uint8_t>(base + i)));
        s.headers.push_back(l1_hdr_arms::Hdr(s.parents.back(), p.genesisNBits, t + static_cast<uint32_t>(i),
                                             l1_hdr_arms::kVdf, static_cast<uint8_t>(base + 0x10 + i)));
    }
    return s;
}

}  // namespace neth2_f6b

// ===== The fork GETHEADERS attempt against the timestamped, capped pending-parent map =====
//
// The header fork signal (the metrics gauge; it never pauses mining) is raised only for a parent that
// is recorded in m_pendingParentRequests AND whose GETHEADERS was queued, so a recorded parent is
// always there for the arrival or the expiry to clear it. A refused push erases its parent through
// ErasePendingParentLocked, which clears the signal when the map is then empty (the arrival path uses
// the same helper). ExpirePendingParentRequests returns early on an empty map, so a signal left
// raised with an empty map would never be cleared.
// Mutants: MC-1 (the helper does not clear the signal), MC-2 (the signal is raised for a parent that
// was never recorded, or whose push was refused), MC-3 (the refusal erases with
// m_pendingParentRequests.erase and bypasses the helper).
namespace neth2_signal {

bool Gauge() { return g_metrics.fork_detected.load() != 0; }

// The singleton ForkManager keeps the header signal between tests: start and end every arm with it clear.
struct HeaderSignalScope {
    HeaderSignalScope() { ForkManager::GetInstance().SetHeaderForkPending(false); }
    ~HeaderSignalScope() { ForkManager::GetInstance().SetHeaderForkPending(false); }
    HeaderSignalScope(const HeaderSignalScope&) = delete;
    HeaderSignalScope& operator=(const HeaderSignalScope&) = delete;
};

}  // namespace neth2_signal

BOOST_AUTO_TEST_CASE(neth2_a_recorded_parent_sets_the_header_signal_and_expiry_clears_map_and_signal) {
    namespace H = l1_hdr_arms;
    namespace T = neth2_f6b;
    namespace G = neth2_signal;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    Dilithion::ChainParams p = Dilithion::ChainParams::Regtest();
    p.checkpoints.clear();
    dilithion_test::ScopedChainParams scp(p);
    G::HeaderSignalScope sig;
    BOOST_REQUIRE_MESSAGE(!G::Gauge(), "setup: the header signal starts clear");

    // POLLGAP v3.2: the orphan-block path's recorder is the live producer (ProcessHeaders no longer sends).
    const T::Scattered k = T::MakeScattered(p, 4, 0xF0);
    CHeadersManager hm;
    hm.RecordUnknownParentRequest(k.parents[0]);
    BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 1u);
    BOOST_CHECK(CmpctPregateTestAccess::IsParentPending(hm, k.parents[0]));
    BOOST_CHECK_MESSAGE(G::Gauge(), "a recorded parent raises the header signal");

    // Before the timeout the entry and the signal stay.
    CmpctPregateTestAccess::AgePendingParents(hm, CHeadersManager::FORK_PARENT_REQUEST_TIMEOUT_SECS - 10);
    BOOST_CHECK_EQUAL(hm.ExpirePendingParentRequests(), 0u);
    BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 1u);
    BOOST_CHECK_MESSAGE(G::Gauge(), "before the timeout the header signal stays raised");

    // After the timeout the expiry clears both. The three parents that were never recorded do not
    // hold the signal.
    CmpctPregateTestAccess::AgePendingParents(hm, 20);
    BOOST_CHECK_EQUAL(hm.ExpirePendingParentRequests(), 1u);
    BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 0u);
    BOOST_CHECK_MESSAGE(!G::Gauge(), "after the timeout the expiry clears the header signal with the map");
}

BOOST_AUTO_TEST_CASE(neth2_a_parent_that_was_never_recorded_never_raises_the_header_signal) {
    namespace H = l1_hdr_arms;
    namespace T = neth2_f6b;
    namespace G = neth2_signal;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    Dilithion::ChainParams p = Dilithion::ChainParams::Regtest();
    p.checkpoints.clear();
    dilithion_test::ScopedChainParams scp(p);
    G::HeaderSignalScope sig;
    BOOST_REQUIRE_MESSAGE(!G::Gauge(), "setup: the header signal starts clear");

    const T::Scattered k = T::MakeScattered(p, 4, 0x70);
    const int pid = ctx.NewPeer();
    auto node = g_node_context.connman->GetNode(pid);
    BOOST_REQUIRE(static_cast<bool>(node));

    // No message processor: no request can be built, nothing is attempted, no parent is recorded, and
    // the signal is not raised for the unknown parents. The node is synced, so a signal raised on
    // "unknown parent" alone would be visible here.
    {
        CNetMessageProcessor* saved = g_message_processor.exchange(nullptr);
        CHeadersManager hm;
        const bool ok = hm.ProcessHeaders(pid, k.headers);
        g_message_processor.store(saved);
        BOOST_REQUIRE(ok);
        BOOST_CHECK_EQUAL(T::Count(T::Drain(&*node), "getheaders"), 0u);
        BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 0u);
        BOOST_CHECK_MESSAGE(!G::Gauge(), "with no request attempted, the header signal is not raised");
    }

    // The later parents of a message whose first attempt was refused are neither recorded nor
    // requested, and none of them raises the signal.
    {
        const int refusedPid = ctx.NewPeer(/*withNode=*/false);
        CHeadersManager hm;
        BOOST_REQUIRE(hm.ProcessHeaders(refusedPid, k.headers));
        BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 0u);
        BOOST_CHECK_MESSAGE(!G::Gauge(), "a refused first attempt and four unrecorded parents leave the signal clear");
    }
}

BOOST_AUTO_TEST_CASE(neth2_request_headers_stamps_the_request_time_only_when_the_push_queued) {
    // POLLGAP P1: the request time is the per-peer entry, written BEFORE the push and erased when the push is
    // refused (it must not hold off a later request to that peer); a queued push leaves it standing.
    namespace H = l1_hdr_arms;
    namespace T = neth2_f6b;
    H::NodeCtxScope ctx;
    Dilithion::ChainParams p = Dilithion::ChainParams::Regtest();
    p.checkpoints.clear();
    dilithion_test::ScopedChainParams scp(p);

    // Refused: no node for the peer.
    {
        const int pid = ctx.NewPeer(/*withNode=*/false);
        CHeadersManager hm;
        hm.RequestHeaders(pid, uint256());
        BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(hm, pid),
            "a push that found no node must leave no request entry");
    }
    // Refused: the peer's send queue is at the hard cap.
    {
        T::LimitsRestore limits;
        NetBackpressure::SetLimitsBytes(1000, 1000);
        const int pid = ctx.NewPeer();
        auto node = g_node_context.connman->GetNode(pid);
        BOOST_REQUIRE(static_cast<bool>(node));
        T::FillToHardCap(&*node);
        CHeadersManager hm;
        hm.RequestHeaders(pid, uint256());
        BOOST_CHECK(node->fDisconnect.load());
        BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(hm, pid),
            "a push refused by the hard cap must leave no request entry");
        BOOST_CHECK_EQUAL(T::Count(T::Drain(&*node), "getheaders"), 0u);
    }
    // Control: a queued push leaves the entry and queues one getheaders.
    {
        const int pid = ctx.NewPeer();
        auto node = g_node_context.connman->GetNode(pid);
        BOOST_REQUIRE(static_cast<bool>(node));
        CHeadersManager hm;
        hm.RequestHeaders(pid, uint256());
        BOOST_CHECK_MESSAGE(PollGapTestAccess::HasEntry(hm, pid), "a queued push leaves the request entry");
        BOOST_CHECK_EQUAL(T::Count(T::Drain(&*node), "getheaders"), 1u);
    }
}

// P-5: RequestHeaders reports whether the GETHEADERS was queued, so a caller that records the
// request (ProcessNewBlock's competing-fork path) records it only when it was. True only for a
// queued push; false for a peer with no node, a send queue at the hard cap, no message
// processor and no connection manager.
// Mutant M-P5b: RequestHeaders returns true on a refused push (the first two arms go red).
BOOST_AUTO_TEST_CASE(neth2_request_headers_returns_true_only_when_the_push_queued) {
    namespace H = l1_hdr_arms;
    namespace T = neth2_f6b;
    H::NodeCtxScope ctx;
    Dilithion::ChainParams p = Dilithion::ChainParams::Regtest();
    p.checkpoints.clear();
    dilithion_test::ScopedChainParams scp(p);

    // Refused: no node for the peer.
    {
        const int pid = ctx.NewPeer(/*withNode=*/false);
        CHeadersManager hm;
        BOOST_CHECK_MESSAGE(!hm.RequestHeaders(pid, uint256()), "a push that found no node returns false");
    }
    // Refused: the peer's send queue is at the hard cap.
    {
        T::LimitsRestore limits;
        NetBackpressure::SetLimitsBytes(1000, 1000);
        const int pid = ctx.NewPeer();
        auto node = g_node_context.connman->GetNode(pid);
        BOOST_REQUIRE(static_cast<bool>(node));
        T::FillToHardCap(&*node);
        CHeadersManager hm;
        BOOST_CHECK_MESSAGE(!hm.RequestHeaders(pid, uint256()), "a push refused by the hard cap returns false");
        BOOST_CHECK(node->fDisconnect.load());
        BOOST_CHECK_EQUAL(T::Count(T::Drain(&*node), "getheaders"), 0u);
    }
    // Nothing to push through: no message processor, then no connection manager.
    {
        const int pid = ctx.NewPeer();
        auto node = g_node_context.connman->GetNode(pid);
        BOOST_REQUIRE(static_cast<bool>(node));
        CHeadersManager hm;
        CNetMessageProcessor* savedProc = g_message_processor.exchange(nullptr);
        const bool noProc = hm.RequestHeaders(pid, uint256());
        g_message_processor.store(savedProc);
        BOOST_CHECK_MESSAGE(!noProc, "no message processor returns false");

        std::unique_ptr<CConnman> savedConn = std::move(g_node_context.connman);
        const bool noConn = hm.RequestHeaders(pid, uint256());
        g_node_context.connman = std::move(savedConn);
        BOOST_CHECK_MESSAGE(!noConn, "no connection manager returns false");
        BOOST_CHECK_EQUAL(T::Count(T::Drain(&*node), "getheaders"), 0u);
    }
    // Control: a queued push returns true and queues one getheaders.
    {
        const int pid = ctx.NewPeer();
        auto node = g_node_context.connman->GetNode(pid);
        BOOST_REQUIRE(static_cast<bool>(node));
        CHeadersManager hm;
        BOOST_CHECK_MESSAGE(hm.RequestHeaders(pid, uint256()), "a queued push returns true");
        BOOST_CHECK_EQUAL(T::Count(T::Drain(&*node), "getheaders"), 1u);
    }
}
// ===== combined-r4 stage 3: the pending-parent record, its cap, and its arrival =====
//
// P-6: ProcessNewBlock queues the GETHEADERS and records the parent afterwards, in a separate cs_headers
// section. The parent's header can arrive in between. RecordUnknownParentRequest therefore records nothing,
// and raises nothing, for a parent whose header is already stored.
// Mutant MC-7: the stored-header check removed -> the first test goes red.
//
// P-7 (rule e): at MAX_PENDING_PARENT_REQUESTS a fork attempt whose push is refused evicts the oldest
// entry (to make room for the parent it recorded) and does not restore it; the refused parent is erased.
// Mutant MC-8: the evicted entry is restored on refusal -> both refused arms go red.
//
// P-8 (i): a pending parent's arrival erases it through ErasePendingParentLocked; the arrival that empties
// the map clears the header fork signal, an earlier one does not. (ii): when the first fork attempt of a
// message is queued, the later unknown parents of that message are neither recorded nor requested.

BOOST_AUTO_TEST_CASE(combined_r4_a_parent_whose_header_is_stored_is_neither_recorded_nor_signalled) {
    namespace H = l1_hdr_arms;
    namespace G = neth2_signal;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    Dilithion::ChainParams p = Dilithion::ChainParams::Regtest();
    p.checkpoints.clear();
    dilithion_test::ScopedChainParams scp(p);
    G::HeaderSignalScope sig;
    BOOST_REQUIRE_MESSAGE(!G::Gauge(), "setup: the header signal starts clear");

    const int pid = ctx.NewPeer();
    CHeadersManager hm;
    const uint32_t t = H::Now() - 600;
    // The parent's header is stored first, through ProcessHeaders (the production path).
    const CBlockHeader parent = H::Hdr(hm.GetBestHeaderHash(), p.genesisNBits, t, H::kVdf, 1);
    BOOST_REQUIRE(hm.ProcessHeaders(pid, std::vector<CBlockHeader>{parent}));
    BOOST_REQUIRE_MESSAGE(hm.HaveHeader(parent.GetHash()), "setup: the parent's header is stored");
    BOOST_REQUIRE_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 0u);
    BOOST_REQUIRE_MESSAGE(!G::Gauge(), "setup: storing the parent raised no signal");

    // Instrument control: a parent that is NOT stored is recorded and raises the signal, and the expiry
    // clears both, so the "nothing" asserted for the stored parent is a measurement.
    const uint256 unknown = H::Fill(0x5A);
    BOOST_REQUIRE(!hm.HaveHeader(unknown));
    hm.RecordUnknownParentRequest(unknown);
    BOOST_REQUIRE_MESSAGE(CmpctPregateTestAccess::IsParentPending(hm, unknown) && G::Gauge(),
        "instrument control: an unstored parent is recorded and raises the header signal");
    CmpctPregateTestAccess::AgePendingParents(hm, CHeadersManager::FORK_PARENT_REQUEST_TIMEOUT_SECS + 1);
    BOOST_REQUIRE_EQUAL(hm.ExpirePendingParentRequests(), 1u);
    BOOST_REQUIRE_MESSAGE(CmpctPregateTestAccess::PendingParentCount(hm) == 0u && !G::Gauge(),
        "instrument control: the expiry clears the map and the signal");

    // The stored parent: nothing recorded, nothing raised.
    hm.RecordUnknownParentRequest(parent.GetHash());
    BOOST_CHECK_MESSAGE(!CmpctPregateTestAccess::IsParentPending(hm, parent.GetHash()),
        "a parent whose header is already stored is not recorded");
    BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 0u);
    BOOST_CHECK_MESSAGE(!G::Gauge(), "... and the header fork signal stays clear");

    // It does not disturb an entry another parent owns: that entry stays and keeps the signal.
    hm.RecordUnknownParentRequest(unknown);
    hm.RecordUnknownParentRequest(parent.GetHash());
    BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 1u);
    BOOST_CHECK(CmpctPregateTestAccess::IsParentPending(hm, unknown));
    BOOST_CHECK(!CmpctPregateTestAccess::IsParentPending(hm, parent.GetHash()));
    BOOST_CHECK_MESSAGE(G::Gauge(), "the other parent's entry keeps the header signal raised");
}

BOOST_AUTO_TEST_CASE(combined_r4_a_record_at_the_cap_evicts_the_oldest_entry_and_the_evicted_parent_is_recordable_again) {
    namespace H = l1_hdr_arms;
    namespace T = neth2_f6b;
    namespace G = neth2_signal;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    Dilithion::ChainParams p = Dilithion::ChainParams::Regtest();
    p.checkpoints.clear();
    dilithion_test::ScopedChainParams scp(p);
    G::HeaderSignalScope sig;
    BOOST_REQUIRE_MESSAGE(!G::Gauge(), "setup: the header signal starts clear");

    const size_t cap = CHeadersManager::MAX_PENDING_PARENT_REQUESTS;
    // cap + 1 distinct unknown parents: parents[0..cap-1] fill the map, parents[cap] is recorded at the cap.
    const T::Scattered k = T::MakeScattered(p, static_cast<int>(cap) + 1, 0x10);
    BOOST_REQUIRE_EQUAL(k.parents.size(), cap + 1);

    // Fill hm to the cap through the orphan-block path recorder (POLLGAP v3.2: the live producer). Each entry is
    // aged one second after its record, so entry 0 is strictly the oldest.
    CHeadersManager hm;
    for (size_t i = 0; i < cap; ++i) {
        hm.RecordUnknownParentRequest(k.parents[i]);
        CmpctPregateTestAccess::AgePendingParents(hm, 1);
    }
    BOOST_REQUIRE_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), cap);
    BOOST_REQUIRE_MESSAGE(CmpctPregateTestAccess::IsParentPending(hm, k.parents[0]) && G::Gauge(),
        "setup: the map is full, the oldest entry is in it, and the signal is raised");

    // A record at the cap evicts the oldest entry; the count stays at the cap.
    hm.RecordUnknownParentRequest(k.parents[cap]);
    BOOST_CHECK_MESSAGE(!CmpctPregateTestAccess::IsParentPending(hm, k.parents[0]),
        "cap: the oldest entry was evicted");
    BOOST_CHECK_MESSAGE(CmpctPregateTestAccess::IsParentPending(hm, k.parents[cap]),
        "cap: the new parent is recorded");
    BOOST_CHECK_MESSAGE(CmpctPregateTestAccess::PendingParentCount(hm) == cap,
        "cap: the count stays at the cap (" << CmpctPregateTestAccess::PendingParentCount(hm) << ")");
    BOOST_CHECK_MESSAGE(CmpctPregateTestAccess::IsParentPending(hm, k.parents[1]) &&
                        CmpctPregateTestAccess::IsParentPending(hm, k.parents[cap - 1]),
        "cap: the other entries stay");
    BOOST_CHECK_MESSAGE(G::Gauge(), "cap: the signal matches the map: the map is not empty, so the signal is set");

    // The evicted parent is recordable again.
    hm.RecordUnknownParentRequest(k.parents[0]);
    BOOST_CHECK_MESSAGE(CmpctPregateTestAccess::IsParentPending(hm, k.parents[0]) &&
                        CmpctPregateTestAccess::PendingParentCount(hm) == cap,
        "cap: the evicted parent is recorded again");
}

BOOST_AUTO_TEST_CASE(combined_r4_a_pending_parents_arrival_erases_it_and_the_last_arrival_clears_the_signal) {
    namespace H = l1_hdr_arms;
    namespace T = neth2_f6b;
    namespace G = neth2_signal;
    H::NodeCtxScope ctx;
    H::RequireProbeUsable();
    Dilithion::ChainParams p = Dilithion::ChainParams::Regtest();
    p.checkpoints.clear();
    dilithion_test::ScopedChainParams scp(p);
    G::HeaderSignalScope sig;
    BOOST_REQUIRE_MESSAGE(!G::Gauge(), "setup: the header signal starts clear");

    const int pid = ctx.NewPeer();
    CHeadersManager hm;
    const uint32_t t = H::Now() - 600;
    // A chain of three headers: p1 -> p2 -> p3. p2's parent is p1 and p3's parent is p2.
    const CBlockHeader p1 = H::Hdr(hm.GetBestHeaderHash(), p.genesisNBits, t, H::kVdf, 1);
    const CBlockHeader p2 = H::Hdr(p1.GetHash(), p.genesisNBits, t + 1, H::kVdf, 2);
    const CBlockHeader p3 = H::Hdr(p2.GetHash(), p.genesisNBits, t + 2, H::kVdf, 3);

    // POLLGAP v3.2: the orphan-block path recorder is the live producer. p3's unknown parent p2 is recorded,
    // then p2's unknown parent p1; the signal is raised.
    (void)p3;
    hm.RecordUnknownParentRequest(p2.GetHash());
    BOOST_REQUIRE_MESSAGE(CmpctPregateTestAccess::IsParentPending(hm, p2.GetHash()) && G::Gauge(),
        "setup: p2 is pending and the header signal is raised");
    hm.RecordUnknownParentRequest(p1.GetHash());
    BOOST_REQUIRE_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 2u);
    BOOST_REQUIRE_MESSAGE(CmpctPregateTestAccess::IsParentPending(hm, p1.GetHash()) &&
                          CmpctPregateTestAccess::IsParentPending(hm, p2.GetHash()),
        "setup: p1 and p2 are both pending");
    BOOST_REQUIRE_MESSAGE(!hm.HaveHeader(p1.GetHash()) && !hm.HaveHeader(p2.GetHash()),
        "setup: neither is stored yet");

    // p1 arrives: it is stored and its entry is erased; p2 is still pending, so the signal stays.
    BOOST_REQUIRE(hm.ProcessHeaders(pid, std::vector<CBlockHeader>{p1}));
    BOOST_CHECK(hm.HaveHeader(p1.GetHash()));
    BOOST_CHECK_MESSAGE(!CmpctPregateTestAccess::IsParentPending(hm, p1.GetHash()),
        "a pending parent's arrival erases its entry");
    BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 1u);
    BOOST_CHECK_MESSAGE(G::Gauge(), "an arrival that leaves another parent pending keeps the header signal");

    // p2 arrives: the last pending parent is erased and the arrival clears the header signal.
    BOOST_REQUIRE(hm.ProcessHeaders(pid, std::vector<CBlockHeader>{p2}));
    BOOST_CHECK(hm.HaveHeader(p2.GetHash()));
    BOOST_CHECK_EQUAL(CmpctPregateTestAccess::PendingParentCount(hm), 0u);
    BOOST_CHECK_MESSAGE(!G::Gauge(), "the arrival that empties the map clears the header signal");
}

// ===== combined-r4 stage 3 (end) =====

// ===== NETH-2 fold 6b (end) =====


// ===== CMPCTBLOCK pre-gate (Core net_processing.cpp:4745-4841 port) =====
// Drives the REAL shared handler HandleCmpctBlock (both node binaries call it).
// Order under test: parent known -> header budget -> structure -> hash ->
// already-have -> proof -> height window -> secondary dedup (orphan pool, stored
// bytes re-feed) -> reconstruct (per-peer partial_blocks cap). The decode
// counter is the observable: a cmpctblock the gate drops never enters decode.
namespace {
struct CmpctRig {
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    NodeContext& ctx = g_node_context;
    std::array<uint8_t, 20> miner;
    std::array<uint8_t, 20> miner2;
    E2ENode n;
    uint32_t gNBits;
    //! A sync coordinator whose IsSynced() the test sets.
    struct StubSync : dilithion::net::port::ISyncCoordinator {
        bool synced;
        explicit StubSync(bool s) : synced(s) {}
        bool IsInitialBlockDownload() const override { return !synced; }
        bool IsSynced() const override { return synced; }
        int GetHeadersSyncPeer() const override { return -1; }
        void OnOrphanBlockReceived() override {}
        void OnBlockConnected() override {}
        void Tick() override {}
    };
    void InstallSync(bool synced) { ctx.sync_coordinator = std::make_unique<StubSync>(synced); }
    CmpctRig(const char* tag, int honestHeight) : n(tag, /*bindGlobalChainstate=*/true) {
        ClearMarks();
        miner.fill(0x11);
        miner2.fill(0x22);
        gNBits = Dilithion::g_chainParams->genesisNBits;
        ctx.orphan_manager = std::make_unique<COrphanManager>();
        ctx.headers_manager = std::make_unique<CHeadersManager>();
        ctx.peer_manager = std::make_unique<CPeerManager>("");
        for (int pid : {5, 6, 7, 9, 10}) ctx.peer_manager->AddPeerWithId(pid);
        n.BuildHonest(honestHeight, miner);
    }
    ~CmpctRig() {
        TestOnlyForceCmpctInitStatus(-1);
        ctx.sync_coordinator.reset();
        ClearMarks();
    }
    void ClearMarks() {
        {
            std::lock_guard<std::mutex> lock(ctx.cs_cmpct_in_flight);
            ctx.cmpct_in_flight.clear();
        }
        ctx.download_clock = std::make_shared<CPeerDownloadClock>();   // D5: the clock goes with the marks
    }
    // An incomplete announcement: one short id no mempool tx matches -> EXTRA_TXN.
    static CBlockHeaderAndShortTxIDs Incomplete(const CBlock& c, uint32_t nTime, uint64_t sid) {
        CBlockHeaderAndShortTxIDs cm(c);
        cm.header.nTime = nTime;
        cm.header.InvalidateCache();
        cm.shorttxids.push_back(sid);
        return cm;
    }
    //! Entries for hash (all states) / state of (hash, peer): -1 none, 0 PENDING, 1 PARKED, 2 REJECTED.
    size_t Marks(const uint256& h) { return ctx.CountCmpctInFlight(h); }
    int MarkState(const uint256& h, int pid) { return ctx.CmpctInFlightState(h, pid); }
    //! Entries of a peer, all states.
    size_t MarksOf(int pid) {
        std::lock_guard<std::mutex> lock(ctx.cs_cmpct_in_flight);
        size_t k = 0;
        for (const auto& kv : ctx.cmpct_in_flight)
            for (const auto& e : kv.second) if (e.peer_id == pid) ++k;
        return k;
    }
    CBlock Child(const uint256& prev, int height, bool second = false) {
        return E2EMakeTaxedBlock(prev, height, second ? miner2 : miner, gNBits);
    }
    // Headers manager = the honest chain plus extra (block, height) entries.
    void LoadHm(const std::vector<std::pair<CBlock, int>>& extra) {
        std::vector<ActiveChainHeader> v = ActiveHeaders(n.honest);
        for (const auto& e : extra) {
            ActiveChainHeader h;
            h.hash = e.first.GetHash();
            h.header = e.first;
            h.height = e.second;
            v.push_back(h);
        }
        ctx.headers_manager->BulkLoadHeaders(v);
    }
    uint64_t Dec() const { return TestOnlyCmpctDecodeCount(); }
    int Score(int pid) const { return ctx.peer_manager->GetMisbehaviorScore(pid); }
    //! Entries of a peer holding a partial block (PARKED).
    size_t Parked(int pid) {
        std::lock_guard<std::mutex> lock(ctx.cs_cmpct_in_flight);
        size_t k = 0;
        for (const auto& kv : ctx.cmpct_in_flight)
            for (const auto& e : kv.second)
                if (e.peer_id == pid && e.state == NodeContext::CmpctInFlight::State::PARKED) ++k;
        return k;
    }
};
}  // namespace

// T1 control: valid VDF header, parent = honest tip, h = tip+1, coinbase prefilled.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_control_valid_child_decodes_and_connects, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t1", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cmpct(c);
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "control: valid child of the tip enters decode");
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(c.GetHash()),
                        "control: reconstructed block connected, tip advanced");
    BOOST_CHECK_EQUAL(r.Score(9), 0);
}

// D5 E2 step 1-2 / item 10: the announcement is recorded BEFORE and independently of admission. Peer 9 holds an
// unannounced fetch slot for the block; its cmpctblock is refused at admission (the slot exists) yet records the hash and
// promotes the dormant slot (x_refused_cmpct_lost: a record placed after the admission loses this case).
BOOST_FIXTURE_TEST_CASE(cmpctblock_refused_slot_exists_still_records_and_promotes_the_dormant_row, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5e2", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    CPeerDownloadClock& clk = *r.ctx.download_clock;
    {
        const uint64_t tok = clk.BeginWalk(9).best_known_token;
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::Txn t(clk, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(t.AdmitFetch(9, h, 1, false, tok, d) == CPeerDownloadClock::Admission::ADMITTED);
    }
    BOOST_REQUIRE(clk.PreRead(9, h).state == CPeerDownloadClock::State::S1);
    HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(c));
    BOOST_CHECK_MESSAGE(clk.PreRead(9, h).state == CPeerDownloadClock::State::S3, "refused cmpctblock still promotes the dormant row");
    BOOST_CHECK_EQUAL(clk.RingSize(9), 1u);
    BOOST_CHECK_EQUAL(r.Marks(h), 0u);
}

// T2 unknown parent: no hash, no decode, getheaders requested, no score.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_unknown_parent_requests_headers, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t2", 0);
    GetHeadersRecorder getheadersSeam;   // the rig has no connection manager: the seam reports the pushes made
    CBlock u = r.Child(MakePrev(0x98), 1);
    const CBlockHeaderAndShortTxIDs cmpct(u);
    const uint64_t d0 = r.Dec(), g0 = TestOnlyCmpctGetHeadersCount();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "unknown parent does not enter decode");
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetHeadersCount() == g0 + 1, "unknown parent requests headers");
    BOOST_CHECK_EQUAL(r.Score(9), 0);
    BOOST_CHECK_MESSAGE(!g_chainstate.GetBlockIndex(u.GetHash()), "nothing indexed");
}

// T3 structural garbage: known parent, nBits != genesisNBits on a VDF header.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_structural_garbage_dropped_unscored, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t3", 0);
    CBlock g = E2EMakeTaxedBlock(r.n.honest[0]->GetBlockHash(), 1, r.miner, r.gNBits + 1);
    const CBlockHeaderAndShortTxIDs cmpct(g);
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "structurally invalid header does not enter decode");
    BOOST_CHECK_EQUAL(r.Score(9), 0);
}

// T4 proof garbage: legacy-version header whose hash fails CheckProofOfWork.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_bad_proof_scores_100_and_bans, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t4", 0);
    CBlock g = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    g.nVersion = 1;
    g.InvalidateCache();
    CBlockHeaderAndShortTxIDs cmpct(g);
    uint256 allff;
    std::memset(allff.data, 0xff, 32);
    cmpct.header.SetCachedHashForTest(allff);
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "bad-proof header does not enter decode");
    BOOST_CHECK_MESSAGE(r.Score(9) >= 100, "bad-proof header scores 100 (got " << r.Score(9) << ")");
}

// T5 window: h <= tip, and h > tip+2 (parent known only to the headers manager).
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_height_window, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t5", 1);   // tip = 1
    {
        CBlock a = r.Child(r.n.honest[0]->GetBlockHash(), 1, /*second=*/true);   // h = tip
        BOOST_REQUIRE(a.GetHash() != r.n.honest[1]->GetBlockHash());
        const CBlockHeaderAndShortTxIDs cmpct(a);
        const uint64_t d0 = r.Dec();
        HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
        BOOST_CHECK_MESSAGE(r.Dec() == d0, "h <= tip does not enter decode");
    }
    {
        CBlock p2 = r.Child(r.n.honest[1]->GetBlockHash(), 2);
        CBlock p3 = r.Child(p2.GetHash(), 3);
        CBlock c4 = r.Child(p3.GetHash(), 4);   // h = tip+3, parent known to hm only
        r.LoadHm({{p2, 2}, {p3, 3}});
        const CBlockHeaderAndShortTxIDs cmpct(c4);
        const uint64_t d0 = r.Dec();
        HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
        BOOST_CHECK_MESSAGE(r.Dec() == d0, "h > tip+2 does not enter decode");
    }
}

// T6 budget: the HEADERS per-peer bound (5000/window) is shared; the over-budget
// cmpctblock drops before any hash. The 5000th charge SUCCEEDS (it reaches decode)
// and the 5001st does not.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_header_budget_before_hash, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t6", 0);
    const uint256 tipHash = r.n.honest[0]->GetBlockHash();
    // 4999 budget-consuming messages (structural garbage: charged at step 2, dropped at 3).
    CBlock g = E2EMakeTaxedBlock(tipHash, 1, r.miner, r.gNBits + 1);
    for (int i = 0; i < 4999; ++i) {
        CBlockHeaderAndShortTxIDs gc(g);
        gc.header.nTime = 1700000000u + static_cast<uint32_t>(i);
        gc.header.InvalidateCache();
        HandleCmpctBlock(r.ctx, r.n.db, 5, gc);
    }
    CBlock c = r.Child(tipHash, 1);
    const uint64_t d0 = r.Dec();
    // The 5000th charge: within the bound, so it is processed to decode.
    const CBlockHeaderAndShortTxIDs fifth = CmpctRig::Incomplete(c, 1700100000u, 0x5000);
    HandleCmpctBlock(r.ctx, r.n.db, 5, fifth);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "the 5000th charge succeeds: it reaches decode");
    // The 5001st: over budget, no hash, no decode.
    CBlockHeaderAndShortTxIDs over = CmpctRig::Incomplete(c, 1700100001u, 0x5001);
    BOOST_REQUIRE(!over.header.HasCachedHash());
    HandleCmpctBlock(r.ctx, r.n.db, 5, over);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "the 5001st charge: no decode");
    BOOST_CHECK_MESSAGE(!over.header.HasCachedHash(), "over-budget peer: no hash computed");
    // Control: the same cmpctblock from a fresh peer is processed.
    HandleCmpctBlock(r.ctx, r.n.db, 6, over);
    BOOST_CHECK_MESSAGE(over.header.HasCachedHash(), "control: fresh peer's header is hashed");
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 2, "control: same cmpctblock from a fresh peer decodes");
}

namespace {
// P (h1) known to the headers manager only; C child of P (h2 = tip+2). Returns
// with C parked as an orphan after a cmpctblock for C.
void PoolChildViaCmpct(CmpctRig& r, CBlock& P, CBlock& C) {
    P = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    C = r.Child(P.GetHash(), 2);
    // R3-2: the registration RESULT now gates the decode, and with no validation
    // workers running (unit tests) registration takes the synchronous fallback,
    // whose ValidateHeader applies the median-time-past rule: the child's time
    // must exceed its ancestors' (all 1700000000 here).
    C.nTime = 1700000001u;
    C.InvalidateCache();
    r.LoadHm({{P, 1}});
    const CBlockHeaderAndShortTxIDs cmpct(C);
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
    BOOST_REQUIRE_MESSAGE(r.Dec() == d0 + 1, "premise: C (parent known to headers, data absent) is decoded");
    BOOST_REQUIRE_MESSAGE(r.ctx.orphan_manager->HaveOrphanBlock(C.GetHash()), "premise: C pooled as orphan");
}
}  // namespace

// T7 pooled orphan (R1-1 a): parent arrives later, the pooled child connects.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_pooled_orphan_drains_on_parent, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t7", 0);
    CBlock P, C;
    PoolChildViaCmpct(r, P, C);
    BOOST_REQUIRE(ProcessNewBlock(r.ctx, r.n.db, 7, P) == BlockProcessResult::ACCEPTED);
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 2 && g_chainstate.GetBlockIndex(C.GetHash()),
                        "pooled child connected when its parent arrived");
    BOOST_CHECK(!r.ctx.orphan_manager->HaveOrphanBlock(C.GetHash()));
}

// T8 replay dedup: a replay of a pooled orphan does not decode (tier 1), in
// isolation (pooled with no stored bytes) and with stored bytes.
BOOST_FIXTURE_TEST_CASE(cmpctblock_already_have_orphan_skips_decode, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t8", 0);
    CBlock P, C;
    PoolChildViaCmpct(r, P, C);
    const CBlockHeaderAndShortTxIDs cmpct(C);
    const uint64_t d0 = r.Dec();
    for (int i = 0; i < 5; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "orphan-pool replay does not enter decode");

    // Tier 1 in isolation: pooled with NO stored bytes (a sibling of C).
    CBlock S = r.Child(P.GetHash(), 2, /*second=*/true);
    BOOST_REQUIRE(r.ctx.orphan_manager->AddOrphanBlock(7, S));
    BOOST_REQUIRE(!r.n.db.BlockExists(S.GetHash()));
    const CBlockHeaderAndShortTxIDs scmpct(S);
    HandleCmpctBlock(r.ctx, r.n.db, 9, scmpct);
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "pooled-without-bytes replay does not enter decode");
}

// T9 evicted-but-stored (R1-1 b): bytes stored, no pool entry, no index; the
// parent arrives; the next announcement re-feeds the stored bytes and connects.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_evicted_but_stored_refeeds, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t9", 0);
    CBlock P, C;
    PoolChildViaCmpct(r, P, C);
    BOOST_REQUIRE(r.ctx.orphan_manager->EraseOrphanBlock(C.GetHash()));   // simulated eviction
    BOOST_REQUIRE(ProcessNewBlock(r.ctx, r.n.db, 7, P) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetHeight() == 1 && !g_chainstate.GetBlockIndex(C.GetHash()),
                          "premise: C stranded (tip = P)");
    BOOST_REQUIRE_MESSAGE(r.n.db.BlockExists(C.GetHash()), "premise: C's bytes are stored");
    const CBlockHeaderAndShortTxIDs cmpct(C);
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cmpct);
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "evicted-but-stored announcement is not decoded");
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 2 && g_chainstate.GetBlockIndex(C.GetHash()),
                        "stored bytes re-fed: C connected");
}

// T10 in-flight cap: <= 16 parked partial blocks per peer (Core
// MAX_BLOCKS_IN_TRANSIT_PER_PEER); T12 disconnect erase.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_partial_blocks_cap_and_disconnect_erase, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t10", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint64_t d0 = r.Dec(), q0 = TestOnlyCmpctGetDataCount();
    for (int i = 0; i < 17; ++i) {
        CBlockHeaderAndShortTxIDs cm(c);
        cm.header.nTime = 1700000000u + static_cast<uint32_t>(i);
        cm.header.InvalidateCache();
        cm.shorttxids.push_back(0x123456789ULL + static_cast<uint64_t>(i));   // unmatched: EXTRA_TXN
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    }
    BOOST_CHECK_EQUAL(r.Parked(9), 16u);
    BOOST_CHECK_EQUAL(r.MarksOf(9), 16u);
    // T-16: the bound is judged at MARK time, before the work. The 17th does no
    // decode and no getdata (Core's optimistic branch is not ported, D1).
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 16, "16 of 17 distinct announcements decode; the 17th is refused at the mark (got "
                                            << (r.Dec() - d0) << ")");
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0, "the 17th sends no getdata");
    // One entry for another peer survives peer 9's disconnect.
    {
        CBlockHeaderAndShortTxIDs cm(c);
        cm.header.nTime = 1700001000u;
        cm.header.InvalidateCache();
        cm.shorttxids.push_back(0xabcdefULL);
        HandleCmpctBlock(r.ctx, r.n.db, 10, cm);
    }
    BOOST_CHECK_EQUAL(r.Parked(10), 1u);
    r.ctx.peer_manager->OnPeerDisconnected(9);
    BOOST_CHECK_MESSAGE(r.Parked(9) == 0u, "disconnect erases the peer's parked partial blocks");
    BOOST_CHECK_MESSAGE(r.Parked(10) == 1u, "other peers' entries are untouched");
}

// ---- Fold R3 (PANEL_R2) ----

// R2-1a: a replay of an already-parked announcement from the SAME peer returns
// before InitData: the decode count stays at 1 however often it is replayed.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r21a_replay_of_incomplete_not_redecoded, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r21a", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0x77);
    const uint64_t d0 = r.Dec();
    for (int i = 0; i < 6; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "six replays of one incomplete announcement decode once (got "
                                           << (r.Dec() - d0) << ")");
    BOOST_CHECK_EQUAL(r.Parked(9), 1u);
    BOOST_CHECK_EQUAL(r.Score(9), 0);
}

// R2-1b: READ_STATUS_INVALID (malformed contents under a header that passed the
// pre-gate) scores 100.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r21b_malformed_contents_ban, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r21b", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    CBlockHeaderAndShortTxIDs cm(c);
    BOOST_REQUIRE(!cm.prefilledtxn.empty());
    cm.prefilledtxn[0].index = 60000;   // out of range of the announced tx count
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "the malformed announcement is decoded once, replay included");
    BOOST_CHECK_MESSAGE(r.Score(9) >= 100, "malformed contents score 100 (got " << r.Score(9) << ")");
    BOOST_CHECK_EQUAL(r.Parked(9), 0u);
}

// R2-1c: READ_STATUS_FAILED fetches the full block; nothing parked, no score.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r21c_failed_status_requests_full_block, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r21c", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm(c);
    TestOnlyForceCmpctInitStatus(static_cast<int>(ReadStatus::FAILED));
    const uint64_t d0 = r.Dec(), q0 = TestOnlyCmpctGetDataCount();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    TestOnlyForceCmpctInitStatus(-1);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "FAILED: decoded once, replay included");
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0 + 1, "FAILED: the full block is requested once");
    BOOST_CHECK_EQUAL(r.Score(9), 0);
    BOOST_CHECK_EQUAL(r.Parked(9), 0u);
}

// NETH-1 R2c: a cmpctblock the parser flagged index_domain_exceeded (more
// transactions than the uint16 BIP152 index domain; lists empty) is handled as
// READ_STATUS_FAILED by construction: full block requested, no score, nothing
// parked, never decoded against the mempool (the parser leaves the lists empty;
// this arm keeps them populated so the flag alone is what is under test).
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r2c_index_domain_exceeded_requests_full_block, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r2c", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    // Fully reconstructable lists (the control test above connects exactly this
    // block): only the flag can turn it into the full-block fallback.
    CBlockHeaderAndShortTxIDs cm(c);
    cm.index_domain_exceeded = true;
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0 + 1, "over-domain: the full block is requested once");
    // NETH-1 R2d: routed BEFORE the mempool snapshot. The decode counter is bumped
    // immediately before the snapshot, so an unchanged counter shows no snapshot was taken.
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "over-domain: no mempool snapshot / decode work (counter unchanged)");
    BOOST_CHECK_EQUAL(r.Score(9), 0);
    BOOST_CHECK_EQUAL(r.Parked(9), 0u);
    BOOST_CHECK_MESSAGE(!g_chainstate.GetBlockIndex(c.GetHash()), "over-domain: the block is fetched whole, not reconstructed");
}

// R2-3: a header that passed validation is REGISTERED with the headers manager
// even when the announcement is then dropped (out of window / not synced); a
// header that failed validation is not.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r23_dropped_announcement_leaves_registered_header, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r23", 1);
    r.LoadHm({});
    // The real HEADERS acceptance entry (QueueHeadersForValidation) needs the
    // validation workers running; the synchronous fallback also applies the MTP
    // check, which the queue path does not.
    BOOST_REQUIRE(r.ctx.headers_manager->StartValidationThread());
    struct StopHm { CHeadersManager& hm; ~StopHm() { hm.StopValidationThread(); } } stopHm{*r.ctx.headers_manager};
    {   // out of window: h = tip+3, parent known to the headers manager
        CBlock p2 = r.Child(r.n.honest[1]->GetBlockHash(), 2);
        CBlock p3 = r.Child(p2.GetHash(), 3);
        CBlock c4 = r.Child(p3.GetHash(), 4);
        r.LoadHm({{p2, 2}, {p3, 3}});
        const CBlockHeaderAndShortTxIDs cm(c4);
        const uint64_t d0 = r.Dec();
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
        BOOST_CHECK_MESSAGE(r.Dec() == d0, "premise: out-of-window announcement is not decoded");
        BOOST_CHECK_MESSAGE(r.ctx.headers_manager->HaveHeader(c4.GetHash()),
                            "out-of-window: the validated header is registered");
    }
    {   // not synced: in-window child of the tip
        r.InstallSync(false);
        CBlock c2 = r.Child(r.n.honest[1]->GetBlockHash(), 2, /*second=*/true);
        const CBlockHeaderAndShortTxIDs cm(c2);
        const uint64_t d0 = r.Dec();
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
        BOOST_CHECK_MESSAGE(r.Dec() == d0, "premise: unsynced announcement is not decoded");
        BOOST_CHECK_MESSAGE(r.ctx.headers_manager->HaveHeader(c2.GetHash()),
                            "unsynced: the validated header is registered");
    }
    {   // control: a header that fails the proof is NOT registered
        CBlock g = r.Child(r.n.honest[1]->GetBlockHash(), 2, /*second=*/true);
        g.nVersion = 1;
        g.InvalidateCache();
        CBlockHeaderAndShortTxIDs cm(g);
        uint256 allff;
        std::memset(allff.data, 0xff, 32);
        cm.header.SetCachedHashForTest(allff);
        HandleCmpctBlock(r.ctx, r.n.db, 10, cm);
        BOOST_CHECK_MESSAGE(!r.ctx.headers_manager->HaveHeader(allff), "control: a bad-proof header is not registered");
    }
}

// R2-6: the IsSynced arms. Not synced + unknown parent: no getheaders spam; not
// synced + known parent in window: no decode. Control: synced does both.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r26_not_synced_no_getheaders_no_decode, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r26a", 0);
    GetHeadersRecorder getheadersSeam;
    CBlock u = r.Child(MakePrev(0x97), 1);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    r.InstallSync(false);
    const uint64_t g0 = TestOnlyCmpctGetHeadersCount(), d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(u));
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetHeadersCount() == g0, "not synced: unknown parent sends no getheaders");
    HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(c));
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "not synced: an in-window announcement is not decoded");
    r.InstallSync(true);
    HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(u));
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetHeadersCount() == g0 + 1, "control: synced + unknown parent sends getheaders");
    HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(c));
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "control: synced announcement is decoded");
}

// R2-6 (re-specified as U-2(a), POLLGAP P1): a request to a peer that is outstanding suppresses a second
// unknown-parent getheaders to that same peer (the per-peer limiter replaced the node-wide flag).
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r26_header_sync_in_progress_gates_getheaders, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r26b", 0);
    GetHeadersRecorder getheadersSeam;
    CBlock u = r.Child(MakePrev(0x96), 1);
    r.InstallSync(true);
    BOOST_REQUIRE(!PollGapTestAccess::HasEntry(*r.ctx.headers_manager, 9));
    const uint64_t g0 = TestOnlyCmpctGetHeadersCount();
    HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(u));
    BOOST_REQUIRE_MESSAGE(TestOnlyCmpctGetHeadersCount() == g0 + 1, "control: no request outstanding -> getheaders");
    BOOST_REQUIRE(PollGapTestAccess::HasEntry(*r.ctx.headers_manager, 9));
    for (int i = 0; i < 4; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(u));
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetHeadersCount() == g0 + 1, "request to this peer outstanding: no getheaders spam");
}

// R2-7: the HEADERS path's extra admission checks apply in the pre-gate.
// (i) fixed-nBits rule: DilV non-VDF header with nBits != genesisNBits: refused, unscored, unhashed.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r27_fixed_nbits_rule, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r27a", 0);
    CBlock g = E2EMakeTaxedBlock(r.n.honest[0]->GetBlockHash(), 1, r.miner, r.gNBits + 1);   // easier than genesisNBits: passes Quick, fails only the fixed-nBits rule
    g.nVersion = 1;
    g.InvalidateCache();
    CBlockHeaderAndShortTxIDs cm(g);
    cm.header.InvalidateCache();
    BOOST_REQUIRE(!cm.header.HasCachedHash());
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "fixed-nBits violation: no decode");
    BOOST_CHECK_MESSAGE(r.Score(9) == 0, "fixed-nBits violation: unscored (got " << r.Score(9) << ")");
    BOOST_CHECK_MESSAGE(!cm.header.HasCachedHash(), "fixed-nBits violation: refused before the hash");
}

// (ii) a hash this node already rejected scores 20 and is dropped.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r27_rejected_hash, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r27b", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    r.ctx.headers_manager->InvalidateHeader(c.GetHash());
    BOOST_REQUIRE(r.ctx.headers_manager->IsHashRejected(c.GetHash()));
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(c));
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "rejected hash: no decode");
    BOOST_CHECK_MESSAGE(r.Score(9) == 20, "rejected hash scores 20 (got " << r.Score(9) << ")");
}

// (iii) header-time checkpoint: a header at a checkpointed height with another hash scores 20.
BOOST_FIXTURE_TEST_CASE(cmpctblock_pregate_r27_checkpoint_mismatch, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r27c", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    Dilithion::g_chainParams->checkpoints.push_back(Dilithion::CCheckpoint(1, MakePrev(0xCC)));
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(c));
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "checkpoint mismatch: no decode");
    BOOST_CHECK_MESSAGE(r.Score(9) == 20, "checkpoint mismatch scores 20 (got " << r.Score(9) << ")");
}

// ===== fold R4: in-flight mark BEFORE the decode =====
// Drives the REAL HandleCmpctBlock / HandleBlockTxn. The decode counter is the
// observable; MarkState is the carrier (-1 none, 0 PENDING, 1 PARKED, 2 REJECTED).
namespace {
constexpr int kMarkNone = -1, kMarkPending = 0, kMarkParked = 1, kMarkRejected = 2;

//! An announcement whose only transaction (the coinbase) is NOT prefilled and not
//! in the mempool: EXTRA_TXN, and a BLOCKTXN carrying the coinbase completes the
//! committed block.
CBlockHeaderAndShortTxIDs CbMissing(const CBlock& c) {
    CBlockHeaderAndShortTxIDs cm(c);
    const std::vector<CTransactionRef> txs = Fold2Decode(c);
    cm.prefilledtxn.clear();
    cm.shorttxids.clear();
    cm.shorttxids.push_back(cm.GetShortID(txs[0]->GetHash()));
    return cm;
}
BlockTransactions BtxOf(const uint256& h, const std::vector<CTransaction>& txn) {
    BlockTransactions bt;
    bt.blockhash = h;
    bt.txn = txn;
    return bt;
}
uint256 HashOfIndex(uint64_t k) {
    uint256 h;
    std::memset(h.data, 0, 32);
    std::memcpy(h.data, &k, sizeof k);
    return h;
}
}  // namespace

namespace {
size_t ClockLive(CmpctRig& r, int pid) {
    const auto snap = r.ctx.download_clock->Snapshot();
    const auto it = snap.find(pid);
    return it == snap.end() ? 0u : it->second.live;
}
}  // namespace

// T-MM: OK + merkle mismatch (all txs prefilled, header commits to another root)
// -> getdata, mark kept PENDING; replays from the same peer never decode again.
// Kills M-A (mark taken after InitData) and M-E (merkle branch releases the mark).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_merkle_mismatch_decodes_once, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tmm", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    CBlockHeaderAndShortTxIDs cm(c);
    cm.header.hashMerkleRoot = MakePrev(0x99);
    cm.header.InvalidateCache();
    const uint256 h = cm.header.GetHash();
    const uint64_t d0 = r.Dec(), q0 = TestOnlyCmpctGetDataCount();
    for (int i = 0; i < 4; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "merkle mismatch: four announcements decode once (got " << (r.Dec() - d0) << ")");
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0 + 1, "merkle mismatch: one getdata");
    BOOST_CHECK_EQUAL(r.MarkState(h, 9), kMarkPending);
}

// T-FAIL: READ_STATUS_FAILED -> getdata, mark kept. Kills M-F (FAILED releases the mark).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_failed_status_decodes_once, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tfail", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm(c);
    TestOnlyForceCmpctInitStatus(static_cast<int>(ReadStatus::FAILED));
    const uint64_t d0 = r.Dec(), q0 = TestOnlyCmpctGetDataCount();
    for (int i = 0; i < 4; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    TestOnlyForceCmpctInitStatus(-1);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "FAILED: four announcements decode once (got " << (r.Dec() - d0) << ")");
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0 + 1, "FAILED: one getdata");
    BOOST_CHECK_EQUAL(r.MarkState(c.GetHash(), 9), kMarkPending);
}

// T-INV: READ_STATUS_INVALID (prefilled index >= tx count) -> score 100, REJECTED
// tombstone; replays never decode again. Kills M-G (INVALID releases the mark) and
// M-G2 (the score is removed).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_invalid_status_tombstone, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tinv", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    CBlockHeaderAndShortTxIDs cm(c);
    BOOST_REQUIRE(!cm.prefilledtxn.empty());
    cm.prefilledtxn[0].index = 60000;
    const uint64_t d0 = r.Dec();
    for (int i = 0; i < 4; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "INVALID: four announcements decode once (got " << (r.Dec() - d0) << ")");
    BOOST_CHECK_MESSAGE(r.Score(9) >= 100, "INVALID scores 100 (got " << r.Score(9) << ")");
    BOOST_CHECK_EQUAL(r.MarkState(c.GetHash(), 9), kMarkRejected);
    BOOST_CHECK_MESSAGE(ClockLive(r, 9) == 0u, "E2.d: the tombstone is not in flight (live net 0)");
}

// T-REJ: reconstructs fully, ProcessNewBlock rejects it BEFORE storing (PHASE 2.25:
// a block time at or below the parent's median time past, which the async
// registration path does not refuse and which does not mark the hash rejected,
// unlike a forged proof) -> REJECTED tombstone, no stored bytes; replays never decode
// again. Kills M-H (release instead of MarkCmpctRejected) and M-A.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_rejected_before_store_tombstone, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_trej", 0);
    r.LoadHm({});
    // Arm PHASE 2.25 (it is skipped at or below dfmpAssumeValidHeight). g_chainParams is the
    // fixture's own copy, deleted by its dtor, so this write cannot outlive the test.
    Dilithion::g_chainParams->dfmpAssumeValidHeight = 0;
    // The live registration path (async workers) applies no MTP rule; the
    // synchronous fallback would refuse this header and stop the decode (R3-2).
    BOOST_REQUIRE(r.ctx.headers_manager->StartValidationThread());
    struct StopHm { CHeadersManager& hm; ~StopHm() { hm.StopValidationThread(); } } stopHm{*r.ctx.headers_manager};
    CBlock f = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    f.nTime = r.n.honest[0]->nTime;   // == the parent's time, so <= MTP: PHASE 2.25 rejects it pre-store (no rejected-hash mark)
    f.InvalidateCache();
    const CBlockHeaderAndShortTxIDs cm(f);
    const uint256 h = f.GetHash();
    const uint64_t d0 = r.Dec();
    for (int i = 0; i < 4; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "rejected pre-store: four announcements decode once (got " << (r.Dec() - d0) << ")");
    BOOST_CHECK_MESSAGE(!r.n.db.BlockExists(h), "premise: the rejected block was not stored");
    BOOST_CHECK_MESSAGE(!r.ctx.headers_manager->IsHashRejected(h), "premise: the hash is not marked rejected (so only the tombstone stops a replay)");
    BOOST_CHECK_MESSAGE(r.Score(9) == 20, "scored once by the single judgement (replays do not re-score), got " << r.Score(9));
    BOOST_CHECK_EQUAL(r.MarkState(h, 9), kMarkRejected);
    BOOST_CHECK_MESSAGE(ClockLive(r, 9) == 0u, "E2.d: the inline-rejected mark is a tombstone, not in flight");
}

// T-PARK: EXTRA_TXN parks; replays never decode again. Kills M-B (ALREADY_THIS_PEER falls through).
// The GETBLOCKTXN figure below is the HANDLER-LOCAL counter (TestOnlyCmpctGetBlockTxnCount,
// bumped once the partial has parked and the handler decided to send). The rig has no
// connman, so nothing reaches a wire: this pins "decided to send once", not outbound bytes
// (kills M-W, the counter bumped on every replay).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_park_decodes_once, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tpark", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0x31);
    const uint64_t d0 = r.Dec(), b0 = TestOnlyCmpctGetBlockTxnCount();
    for (int i = 0; i < 4; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "park: four announcements decode once (got " << (r.Dec() - d0) << ")");
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetBlockTxnCount() == b0 + 1, "park: the handler decides to send GETBLOCKTXN once, not once per replay (handler-local counter; got " << (TestOnlyCmpctGetBlockTxnCount() - b0) << ")");
    BOOST_CHECK_EQUAL(r.MarkState(c.GetHash(), 9), kMarkParked);
}

// T-ABSENT: AttachCmpctPartial / TakeCmpctPartial / MarkCmpctRejected on a
// (hash, peer) with NO cmpct_in_flight entry must not create one, for an absent hash and
// for a present hash with an absent peer. Kills the "operator[] instead of find" class.
BOOST_AUTO_TEST_CASE(cmpctblock_inflight_accessors_never_insert_on_absent) {
    // g_node_context (NodeContext is not default-destructible in this TU: unique_ptr<CConnman>).
    // The map is emptied on entry and on exit, exactly as CmpctRig does; nothing else is written.
    struct MapScrub {
        NodeContext& c;
        explicit MapScrub(NodeContext& x) : c(x) { Clear(); }
        ~MapScrub() { Clear(); }
        void Clear() { std::lock_guard<std::mutex> lock(c.cs_cmpct_in_flight); c.cmpct_in_flight.clear(); }
    } scrub(g_node_context);
    NodeContext& ctx = g_node_context;
    const uint256 hA = MakePrev(0xa1);
    const uint256 hB = MakePrev(0xb2);
    auto size = [&]() { std::lock_guard<std::mutex> lock(ctx.cs_cmpct_in_flight); return ctx.cmpct_in_flight.size(); };
    auto entries = [&]() { std::lock_guard<std::mutex> lock(ctx.cs_cmpct_in_flight); size_t k = 0; for (const auto& kv : ctx.cmpct_in_flight) k += kv.second.size(); return k; };
    BOOST_REQUIRE_EQUAL(size(), 0u);

    // (a) absent hash, empty map.
    std::unique_ptr<PartiallyDownloadedBlock> none;
    BOOST_CHECK(!ctx.AttachCmpctPartial(hA, 5, none));
    BOOST_CHECK(ctx.TakeCmpctPartial(hA, 5) == nullptr);
    ctx.MarkCmpctRejected(hA, 5);
    BOOST_CHECK_MESSAGE(size() == 0 && entries() == 0, "absent hash: no key and no entry created");
    BOOST_CHECK_EQUAL(ctx.CmpctInFlightState(hA, 5), -1);

    // (b) present hash (peer 6 marked), absent peer 5 and absent hash B.
    BOOST_REQUIRE(ctx.MarkCmpctInFlight(hB, 6, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    BOOST_REQUIRE_EQUAL(size(), 1u);
    BOOST_REQUIRE_EQUAL(entries(), 1u);
    BOOST_CHECK(!ctx.AttachCmpctPartial(hB, 5, none));
    BOOST_CHECK(ctx.TakeCmpctPartial(hB, 5) == nullptr);
    ctx.MarkCmpctRejected(hB, 5);
    BOOST_CHECK(!ctx.AttachCmpctPartial(hA, 6, none));
    BOOST_CHECK(ctx.TakeCmpctPartial(hA, 6) == nullptr);
    ctx.MarkCmpctRejected(hA, 6);
    BOOST_CHECK_MESSAGE(size() == 1 && entries() == 1, "absent peer / absent hash: map unchanged (got keys " << size() << ", entries " << entries() << ")");
    BOOST_CHECK_EQUAL(ctx.CmpctInFlightState(hB, 6), kMarkPending);
    BOOST_CHECK_EQUAL(ctx.CmpctInFlightState(hB, 5), -1);
}

// T-HELD control: a fully reconstructed block connects and its mark is released.
// Kills M-J (the release is skipped on the OK path).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_held_block_releases_mark, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_theld", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm(c);
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(c.GetHash()), "premise: the block connected");
    BOOST_CHECK_EQUAL(r.Marks(c.GetHash()), 0u);
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "held: the replay is dropped by the already-have gate");
}

// T-2P: peer 5 parks, peer 6 reconstructs the same hash fully: the held block
// releases every peer's mark; 5's late BLOCKTXN is dropped. Kills M-J.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_two_peers_held_releases_all, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t2p", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CmpctRig::Incomplete(c, c.nTime, 0x41));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    HandleCmpctBlock(r.ctx, r.n.db, 6, CBlockHeaderAndShortTxIDs(c));
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), "premise: peer 6's reconstruction connected");
    // OLD: Marks(h) == 0 (the held block released EVERY peer's mark). NEW (reading 3): peer 6's own delivery ended
    // peer 6's mark only; peer 5 announced the hash too and still owes its answer, so its mark stays parked.
    BOOST_CHECK_EQUAL(r.Marks(h), 1u);
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkParked);
    BOOST_CHECK_EQUAL(r.MarkState(h, 6), kMarkNone);
    const uint64_t d0 = r.Dec();
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {}));
    BOOST_CHECK_MESSAGE(r.Dec() == d0 && g_chainstate.GetHeight() == 1, "5's late BLOCKTXN is dropped");
}

// T-3PER: three peers park the same hash; a fourth is refused before any work.
// Kills M-C (the per-block bound removed).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_per_block_bound_three, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_t3per", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CmpctRig::Incomplete(c, c.nTime, 0x51));
    HandleCmpctBlock(r.ctx, r.n.db, 6, CmpctRig::Incomplete(c, c.nTime, 0x52));
    HandleCmpctBlock(r.ctx, r.n.db, 7, CmpctRig::Incomplete(c, c.nTime, 0x53));
    BOOST_REQUIRE_EQUAL(r.Marks(h), 3u);
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, CmpctRig::Incomplete(c, c.nTime, 0x54));
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "the fourth peer is refused before the decode");
    BOOST_CHECK_EQUAL(r.Marks(h), 3u);
}

// T-REJCAP: REJECTED entries do not fill a block's three slots. Kills M-I.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_rejected_entries_do_not_fill_slots, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_trejcap", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    for (int pid : {5, 6, 7}) {
        CBlockHeaderAndShortTxIDs bad(c);
        BOOST_REQUIRE(!bad.prefilledtxn.empty());
        bad.prefilledtxn[0].index = 60000;
        HandleCmpctBlock(r.ctx, r.n.db, pid, bad);
        BOOST_REQUIRE_EQUAL(r.MarkState(h, pid), kMarkRejected);
    }
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, CmpctRig::Incomplete(c, c.nTime, 0x61));
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "an honest peer still gets a slot beside three tombstones");
    BOOST_CHECK_EQUAL(r.MarkState(h, 9), kMarkParked);
}

// R2-2 as it reads now: another peer's entry for a hash is never taken over by a
// peer that is at its per-peer bound; B's partial survives.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_never_takes_over_another_peers_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r22n", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    for (int i = 0; i < 16; ++i)
        HandleCmpctBlock(r.ctx, r.n.db, 9, CmpctRig::Incomplete(c, 1700200000u + i, 0x100 + i));
    BOOST_REQUIRE_EQUAL(r.MarksOf(9), 16u);
    CBlockHeaderAndShortTxIDs shared = CmpctRig::Incomplete(c, 1700200500u, 0x999);
    HandleCmpctBlock(r.ctx, r.n.db, 10, shared);
    const uint256 sh = shared.header.GetHash();
    BOOST_REQUIRE_EQUAL(r.MarkState(sh, 10), kMarkParked);
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    HandleCmpctBlock(r.ctx, r.n.db, 9, shared);
    BOOST_CHECK_EQUAL(r.MarkState(sh, 10), kMarkParked);
    BOOST_CHECK_EQUAL(r.MarkState(sh, 9), kMarkNone);
    BOOST_CHECK_EQUAL(r.MarksOf(9), 16u);
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0, "no getdata fallback for the refused peer");
}

// T-BTX-PEER: another peer's BLOCKTXN cannot touch 5's entry (Core 3639-3651).
// Kills M-K (BLOCKTXN takes any peer's entry).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_blocktxn_from_other_peer_ignored, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tbtxp", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    const std::vector<CTransaction> one = {*Fold2Decode(c)[0]};
    HandleBlockTxn(r.ctx, r.n.db, 6, BtxOf(h, one));
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkParked);
    BOOST_CHECK_EQUAL(r.Score(6), 0);
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 0 && !g_chainstate.GetBlockIndex(h), "another peer's BLOCKTXN did not complete the block");
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, one));
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), "5's own BLOCKTXN completes the block");
    BOOST_CHECK_EQUAL(r.Marks(h), 0u);
}

// T-BTX-OK: the owner's BLOCKTXN completes the committed block: it connects and
// every mark is released. Kills M-Q (the BLOCKTXN path skips the release).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_blocktxn_completes_and_releases, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tbtxok", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]}));
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), "the completed block connected");
    BOOST_CHECK_EQUAL(r.Marks(h), 0u);
}

// T-BTX-INV (re-pointed to E10, RULING_E11_AT_MARK section 4): a BLOCKTXN with the wrong transaction count
// scores 100 and re-phases the SAME mark S10 -> S11 (one full-block GETDATA, no tombstone: there is no E11 at a
// blocktxn key); the cmpct replay is refused at the slot and a replayed BLOCKTXN is E12d. The tombstone comes
// only when the full block then arrives rejected (E11 at S12). Kills M-L (INVALID unscored) and M-G-style release.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_blocktxn_invalid_tombstone, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tbtxi", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0x72);
    const uint256 h = c.GetHash();
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {}));          // 0 txs where 1 is missing
    BOOST_CHECK_MESSAGE(r.Score(5) >= 100, "a bad BLOCKTXN scores 100 (got " << r.Score(5) << ")");
    BOOST_CHECK_MESSAGE(r.MarkState(h, 5) == kMarkPending, "E10: the same mark is in its fallback phase (S11), not a tombstone");
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0 + 1, "E10: one full-block GETDATA");
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 1u);
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {}));
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "the re-announce is refused at the slot (slot_exists), not decoded again");
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0 + 1 && r.MarkState(h, 5) == kMarkPending,
                        "a replayed BLOCKTXN matches nothing (E12d): no second fallback");
    // second half: the full block arrives rejected -> E11 at S12, the tombstone
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR));
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkRejected);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
}

// T-BTX-MM: a BLOCKTXN whose transactions fail the merkle check: getdata, mark
// PENDING, the re-announce is not decoded again. Kills M-E-style release.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_blocktxn_merkle_mismatch_getdata, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tbtxm", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0x73);
    const uint256 h = c.GetHash();
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]}));   // fills the extra slot: a 2-tx block, wrong root
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0 + 1, "merkle mismatch: one getdata");
    BOOST_CHECK_EQUAL(r.Score(5), 0);
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkPending);
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "the re-announce is not decoded again");
}

// T-DISC: the disconnect erases every entry of the peer; an attach for a mark that
// vanished mid-decode is refused. Kills M-M (the drop does not erase).
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_disconnect_erases_and_refuses_attach, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tdisc", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    HandleCmpctBlock(r.ctx, r.n.db, 9, CmpctRig::Incomplete(c, c.nTime, 0x55));
    HandleCmpctBlock(r.ctx, r.n.db, 10, CmpctRig::Incomplete(c, c.nTime, 0x56));
    BOOST_REQUIRE_EQUAL(r.Parked(9), 1u);
    r.ctx.peer_manager->OnPeerDisconnected(9);
    BOOST_CHECK_EQUAL(r.MarksOf(9), 0u);
    BOOST_CHECK_MESSAGE(r.MarksOf(10) == 1u, "other peers' entries are untouched");
    const uint256 hh = HashOfIndex(0xD15C);
    auto pb = std::make_unique<PartiallyDownloadedBlock>();
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(hh, 9, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    r.ctx.OnPeerDisconnectedAll(9);
    BOOST_CHECK_MESSAGE(!r.ctx.AttachCmpctPartial(hh, 9, pb), "attach after the disconnect erase is refused");
    BOOST_CHECK_MESSAGE(pb != nullptr, "a refused attach leaves the partial with the caller");
}

// T-DBM (R4-1, deterministic): the connection is removed and its marks dropped
// BEFORE the handler marks (disconnect-before-mark). The handler must self-erase:
// no decode, no mark left for the gone peer. Kills M-V (the post-mark liveness
// check removed): marks 1 / decode +1. Control: a live peer in the same state marks.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_disconnect_before_mark_leaves_no_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tdbm", 0);
    struct ClearGone { ~ClearGone() { TestOnlyCmpctSetGonePeer(-1); } } clearGone;
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0xA1);
    // Control: peer 10 is live, the same announcement marks and decodes.
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 10, cm);
    BOOST_REQUIRE_MESSAGE(r.Dec() == d0 + 1 && r.MarkState(h, 10) != kMarkNone, "control: a live peer marks and decodes");
    // Peer 9: reaper phase 1 (removed from connman), phase 2 (the drop) ...
    TestOnlyCmpctSetGonePeer(9);
    r.ctx.OnPeerDisconnectedAll(9);
    // ... and only THEN the handler (it held its pin through the disconnect).
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "a gone peer's announcement is not decoded (got +" << (r.Dec() - d0 - 1) << " extra)");
    BOOST_CHECK_EQUAL(r.MarkState(h, 9), kMarkNone);
    BOOST_CHECK_EQUAL(r.MarksOf(9), 0u);
    BOOST_CHECK_MESSAGE(r.MarkState(h, 10) != kMarkNone, "the self-erase touched only the gone peer's entry");
}

// T-DBM-RACE (also run under TSan): the interleaving the linearisation covers.
// Thread A runs the handler; thread B is the reaper (flag peer gone = phase 1,
// then DropCmpctInFlightOnDisconnect = phase 2). Whatever the order, no entry for the
// gone peer survives both. Per-iteration marks are cleared so each starts fresh.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_disconnect_mark_race_leaves_no_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_tdbmr", 0);
    struct ClearGone { ~ClearGone() { TestOnlyCmpctSetGonePeer(-1); } } clearGone;
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0xA2);
    constexpr int N = 60;
    int leaked = 0;
    for (int i = 0; i < N; ++i) {
        r.ClearMarks();
        TestOnlyCmpctSetGonePeer(-1);
        std::atomic<bool> go{false};
        std::thread reaper([&] {
            while (!go.load()) std::this_thread::yield();
            TestOnlyCmpctSetGonePeer(9);               // phase 1: out of m_nodes
            r.ctx.OnPeerDisconnectedAll(9);         // phase 2: the drop
        });
        go.store(true);
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
        reaper.join();
        if (r.MarksOf(9) != 0) ++leaked;
    }
    BOOST_CHECK_MESSAGE(leaked == 0, "an entry for the gone peer survived in " << leaked << "/" << N << " interleavings");
}

// T-OLD (STRUCTURAL, not a prune-race regression: there is no gone-peer set left to
// prune, and no mutant targets it): 4100 other peers' disconnects cannot lose 5's state.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_survives_many_other_disconnects, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_told", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    for (int pid = 1000; pid < 5100; ++pid) r.ctx.OnPeerDisconnectedAll(pid);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]}));
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), "5's BLOCKTXN still completes the block");
    BOOST_CHECK_EQUAL(r.Marks(h), 0u);
}

// T-EXP (v4.6.0 lane D5, D-3): a LIVE mark is not aged out - the 120 s expiry erases
// REJECTED tombstones only. The live mark keeps refusing replays; once the block is
// rejected (live -> tombstone) the 120 s expiry erases it and the re-announce decodes
// once more. Kills M-N (the tombstone expiry never erases) and the live-expiry regression.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_expiry_erases_then_redecodes_once, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_texp", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0x81);
    const uint256 h = c.GetHash();
    const uint64_t d0 = r.Dec();
    r.ctx.download_clock->FreezeForTest();   // the clock owns time: it moves only through AdvanceForTest
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(121)));
    BOOST_CHECK_EQUAL(r.ctx.ExpireCmpctInFlight(), 0u);
    BOOST_CHECK_MESSAGE(r.Marks(h) == 1u, "a live mark is not aged out");
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 1, "the live mark still refuses the replay (one decode)");
    // live -> tombstone (tomb_t = the clock's now) by the table's route: a blocktxn whose merkle check fails is E10
    // (S10 -> S11), and the full block then arriving rejected is E11 at S12.
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]}));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkPending);
    BOOST_REQUIRE(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkRejected);
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(119)));
    BOOST_CHECK_EQUAL(r.ctx.ExpireCmpctInFlight(), 0u);
    BOOST_CHECK_EQUAL(r.Marks(h), 1u);
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(2)));
    BOOST_CHECK_EQUAL(r.ctx.ExpireCmpctInFlight(), 1u);
    BOOST_CHECK_EQUAL(r.Marks(h), 0u);
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0 + 2, "one decode before the expiry and one after, not one per replay (got " << (r.Dec() - d0) << ")");
}

// T-REG: a header the HEADERS path would refuse (here: nTime not above the
// parent's median time past, which the synchronous registration fallback
// applies) is dropped by the REGISTRATION RESULT before any decode. Kills M-O.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_refused_registration_stops_decode, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_treg", 0);
    r.LoadHm({});   // the parent is known to the headers manager: the fallback validates the child
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);   // nTime == the chain's median time past
    const CBlockHeaderAndShortTxIDs cm(c);
    const uint256 h = c.GetHash();
    const uint64_t d0 = r.Dec();
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "a refused registration stops the decode");
    BOOST_CHECK_EQUAL(r.Score(9), 0);
    BOOST_CHECK_MESSAGE(!r.ctx.headers_manager->HaveHeader(h), "the refused header is not registered");
}

// T-REG2: the registration tail runs once per NEW hash, not per replay. Kills M-P
// (the HaveHeader guard removed). The GETHEADERS figure is the HANDLER-LOCAL counter
// (requests the handler decided to issue), not an observation of outbound wire
// messages: the rig has no connman, so nothing is sent.
BOOST_FIXTURE_TEST_CASE(cmpctblock_inflight_registration_once_per_new_hash, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_treg2", 0);
    GetHeadersRecorder getheadersSeam;
    r.LoadHm({});
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, 1700000001u, 0x91);   // above the median time past
    const uint64_t g0 = TestOnlyCmpctGetHeadersCount(), n0 = TestOnlyCmpctRegisterCount();
    for (int i = 0; i < 5; ++i) HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_MESSAGE(TestOnlyCmpctRegisterCount() == n0 + 1, "five replays register once (got " << (TestOnlyCmpctRegisterCount() - n0) << ")");
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetHeadersCount(), g0);
    BOOST_CHECK_MESSAGE(r.ctx.headers_manager->HaveHeader(cm.header.GetHash()), "premise: the header was registered");
}

// T-TSAN (also run under TSan): a parker, a disconnect and an expiry racing on the
// leaf set. Deterministic part: mark -> erase -> attach is refused, for the
// disconnect and for the expiry; free-running part: no race, no crash, and
// nothing is left once both erasers have run.
BOOST_FIXTURE_TEST_CASE(cmpctblock_partial_blocks_concurrent_disconnect_ordering, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    CmpctRig r("cmpct_r25c", 0);
    std::atomic<int> turn{0};
    std::atomic<int> attachedAfterErase{0};
    constexpr int N = 300;
    std::thread parker([&] {
        for (int i = 0; i < N; ++i) {
            const uint256 h = HashOfIndex(0x1000 + static_cast<uint64_t>(i));
            r.ctx.MarkCmpctInFlight(h, 9, std::nullopt, nullptr, false);
            turn.store(2 * i + 1);
            while (turn.load() != 2 * i + 2) std::this_thread::yield();
            auto pb = std::make_unique<PartiallyDownloadedBlock>();
            if (r.ctx.AttachCmpctPartial(h, 9, pb)) ++attachedAfterErase;
        }
    });
    for (int i = 0; i < N; ++i) {
        while (turn.load() != 2 * i + 1) std::this_thread::yield();
        r.ctx.OnPeerDisconnectedAll(9);
        turn.store(2 * i + 2);
    }
    parker.join();
    BOOST_CHECK_MESSAGE(attachedAfterErase.load() == 0, "no attach succeeded after its mark was erased by the disconnect");
    BOOST_CHECK_EQUAL(r.MarksOf(9), 0u);
}

BOOST_FIXTURE_TEST_CASE(cmpctblock_in_flight_expiry_park_disconnect_ordering, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    CmpctRig r("cmpct_r25e", 0);
    r.ctx.download_clock->FreezeForTest();   // the clock owns time; the expirer thread advances it
    // Deterministic: mark -> expiry -> attach is refused.
    {
        const uint256 h = HashOfIndex(0xE001);
        auto pb = std::make_unique<PartiallyDownloadedBlock>();
        BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, 9, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
        // D5: a live mark is not aged out; the expiry erases the REJECTED tombstone.
        BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(121)));
        BOOST_CHECK_EQUAL(r.ctx.ExpireCmpctInFlight(), 0u);
        BOOST_REQUIRE(r.ctx.FallbackAdmittedMark(h, 9));   // S9 -> S11 (E2.b route); a rejected full block then tombstones it
        r.ctx.MarkCmpctRejected(h, 9);
        BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(121)));
        BOOST_CHECK_EQUAL(r.ctx.ExpireCmpctInFlight(), 1u);
        BOOST_CHECK_MESSAGE(!r.ctx.AttachCmpctPartial(h, 9, pb), "attach after the expiry erase is refused");
    }
    // Free-running: three threads on the leaf set.
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> attempts{0};
    std::thread parker([&] {
        uint64_t k = 0;
        while (!stop.load()) {
            const uint256 h = HashOfIndex(0x2000 + (k++ % 64));
            const int pid = 9 + static_cast<int>(k % 2);
            r.ctx.MarkCmpctInFlight(h, pid, std::nullopt, nullptr, false);
            auto pb = std::make_unique<PartiallyDownloadedBlock>();
            (void)r.ctx.AttachCmpctPartial(h, pid, pb);
            ++attempts;
            (void)r.ctx.TakeCmpctPartial(h, pid);
            r.ctx.UnmarkCmpctInFlight(h, pid);   // a live S9 is not rejectable (E12a); the leaf-lock race is the same
        }
    });
    std::thread disconnector([&] {
        while (!stop.load()) {
            r.ctx.OnPeerDisconnectedAll(9);
            r.ctx.OnPeerDisconnectedAll(10);
            std::this_thread::yield();
        }
    });
    std::thread expirer([&] {
        while (!stop.load()) {
            (void)r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(1000));
            r.ctx.ExpireCmpctInFlight();
            std::this_thread::yield();
        }
    });
    while (attempts.load() < 3000) std::this_thread::yield();
    stop.store(true);
    parker.join();
    disconnector.join();
    expirer.join();
    r.ctx.OnPeerDisconnectedAll(9);
    r.ctx.OnPeerDisconnectedAll(10);
    BOOST_CHECK_EQUAL(r.MarksOf(9) + r.MarksOf(10), 0u);
}

// T-WIRE: the two node mains are wired to the shared handlers (they are not
// linked into test_dilithion, so this reads the source): the BLOCKTXN handler is
// HandleBlockTxn, the BLOCK handler releases a held block's in-flight marks, and
// no main touches the removed partial_blocks map. Kills M-T (a main loses the
// release) and M-U (a main keeps its own BLOCKTXN logic).
BOOST_AUTO_TEST_CASE(cmpctblock_inflight_node_mains_are_wired) {
    namespace fs = std::filesystem;
    const fs::path root = Fold3FindSourceRoot();
    BOOST_REQUIRE_MESSAGE(!root.empty(), "source root not found (run from the repo root)");
    for (const char* rel : {"src/node/dilithion-node.cpp", "src/node/dilv-node.cpp"}) {
        const std::string t = Fold3ReadFile(root / rel);
        BOOST_REQUIRE_MESSAGE(!t.empty(), rel);
        const size_t blk = t.find("message_processor.SetBlockHandler(");
        BOOST_REQUIRE_MESSAGE(blk != std::string::npos, rel);
        const size_t pnb = t.find("ProcessNewBlock(g_node_context, blockchain, peer_id, block);", blk);
        const size_t rel_at = t.find("ReleaseCmpctInFlightOrReject(g_node_context, blockchain, peer_id, block.GetHash(), result, stamp);", blk);
        BOOST_CHECK_MESSAGE(pnb != std::string::npos && rel_at != std::string::npos && rel_at > pnb &&
                            rel_at - pnb < 1200, rel << ": the BLOCK handler releases a held block's marks (or tombstones the delivering peer's) after ProcessNewBlock");
        const size_t btx = t.find("message_processor.SetBlockTxnHandler(");
        BOOST_REQUIRE_MESSAGE(btx != std::string::npos, rel);
        const size_t call = t.find("HandleBlockTxn(g_node_context, blockchain, peer_id, resp, stamp);", btx);
        BOOST_CHECK_MESSAGE(call != std::string::npos && call - btx < 400, rel << ": the BLOCKTXN handler is HandleBlockTxn");
        BOOST_CHECK_MESSAGE(t.find("cs_partial_blocks") == std::string::npos &&
                            t.find("partial_blocks") == std::string::npos, rel << ": no use of the removed partial_blocks map");
    }
    {   // D5 fold R1 item 4: the production Init() attaches the ONE download clock to the tracker
        // (a tracker with its own default clock would split the per-peer clock in two). Kills M-J.
        const std::string nc = Fold3ReadFile(root / "src/core/node_context.cpp");
        const size_t mk = nc.find("block_tracker = std::make_unique<CBlockTracker>();");
        const size_t at = nc.find("block_tracker->AttachDownloadClock(download_clock)", mk);
        BOOST_CHECK_MESSAGE(mk != std::string::npos && at != std::string::npos && at - mk < 450,   // AttachCmpctSide sits between
                            "node_context.cpp: Init() attaches download_clock to the tracker right after constructing it");
        // Fold R3 item 3: the bool is FAIL-STOP (a refused attach aborts init, never ignored).
        BOOST_CHECK_MESSAGE(at != std::string::npos && nc.compare(at - 1, 2, "!b") == 0 &&
                                nc.find("return false;", at) != std::string::npos && nc.find("return false;", at) - at < 400,
                            "node_context.cpp: Init() aborts when AttachDownloadClock is refused");
    }
    {   // D5: the in-flight timeout check runs FIRST in Tick(), before the tombstone expiry
        // and UpdateState, so it covers every sync state. Kills M-Z (check removed / moved).
        const std::string ibd = Fold3ReadFile(root / "src/node/ibd_coordinator.cpp");
        const size_t tick = ibd.find("void CIbdCoordinator::Tick() {");
        BOOST_REQUIRE(tick != std::string::npos);
        const size_t chk = ibd.find("CheckInFlightTimeouts(", tick);
        const size_t upd = ibd.find("UpdateState();", tick);
        BOOST_CHECK_MESSAGE(chk != std::string::npos && upd != std::string::npos && chk < upd,
                            "ibd_coordinator.cpp: Tick() runs CheckInFlightTimeouts before UpdateState");
    }
    const std::string peers = Fold3ReadFile(root / "src/net/peers.cpp");
    BOOST_CHECK_MESSAGE(peers.find("g_node_context.OnPeerDisconnectedAll(peer_id);") != std::string::npos,
                        "peers.cpp: the disconnect fan-out drops the peer's in-flight entries");
    // R4-1: the production liveness lookup is connman's IsNodeLive (the Boost rig has
    // no connman, so the seam stands in; this pins that the real call is wired).
    const std::string bp = Fold3ReadFile(root / "src/node/block_processing.cpp");
    BOOST_CHECK_MESSAGE(bp.find("ctx.connman->IsNodeLive(peer_id)") != std::string::npos &&
                        bp.find("ctx.UnmarkCmpctInFlight(blockHash, peer_id, &admission);") != std::string::npos,
                        "block_processing.cpp: the post-mark liveness check uses CConnman::IsNodeLive and self-erases");
}

// v4.6.0 activation discipline, Phase B (D-DIL-2026-09-24-7), G9 through the
// PRODUCTION caller: QueueHeadersForValidation passes each header's own height
// to QuickValidateHeader, whose PoW-chain floor is judged at that height. The
// same DIL batch (kNear, harder than the floor, at height 2) is admitted whole
// while the activation height is above it (v4.5.x parity) and refused at the
// forged header once the activation height is at it (prefix 1). Kills: the
// caller passing an unknown height (-1, which on DIL fails closed at every
// height) and the floor applied regardless of the activation state.
BOOST_AUTO_TEST_CASE(l5_g9_queue_door_judges_the_floor_at_the_header_height) {
    namespace H = l1_hdr_arms;
    PrimeGenesisCacheUnderDilV();   // order-independent: no DIL genesis recompute under the test key
    H::NodeCtxScope ctx;
    for (const int hAct : {Dilithion::ChainParams::Mainnet().v460ActivationHeight, 2}) {
        Dilithion::ChainParams p = H::DoorParams(Dilithion::ChainParams::Mainnet(), H::Door::QueueAboveCp);
        p.v460ActivationHeight = hAct;   // the floor reads only this (V460RulesStateAtSeam)
        dilithion_test::ScopedChainParams scp(p);
        const uint32_t g = Dilithion::g_chainParams->genesisNBits;
        const int pid = ctx.NewPeer();
        CHeadersManager hm;
        const uint32_t t = H::Now() - 600;
        std::vector<CBlockHeader> b;
        b.push_back(H::Hdr(hm.GetBestHeaderHash(), g, t, H::kLegacy, 1));
        b.push_back(H::Hdr(b[0].GetHash(), H::kNear, t + 1, H::kLegacy, 2));
        b.push_back(H::Hdr(b[1].GetHash(), g, t + 2, H::kLegacy, 3));
        const bool active = hAct <= 2;
        const std::string label = H::Label("G9-queue", "DIL", H::Door::QueueAboveCp,
                                           std::string("h_act=") + std::to_string(hAct));
        const H::DoorRun r = H::RunDoor(hm, ctx, H::Door::QueueAboveCp, pid, b);
        H::CheckCell(label, r, active ? H::Expect{false, 1, 0, false} : H::Expect{true, 3, 0, false});
    }
}

// ===== L1 PR-1: new header-side arms (end) =====

// ===== v4.6.0 lane D5: A-12, the in-flight timeout on the real cmpctblock path =====
// The marks are made by the production HandleCmpctBlock (a synced node, an announced
// incomplete block, GETBLOCKTXN never answered). The coordinator is built on the same
// NodeContext with no connman, so the DECISION is read through OverdueInFlightPeers (the
// same pass as CheckInFlightTimeouts, without the disconnect; the disconnect itself is
// proven on real CNodes in inflight_timeout_tests).
namespace {
struct D5CmpctClock {
    CIbdCoordinator coord;
    explicit D5CmpctClock(CmpctRig& r) : coord(g_chainstate, r.ctx) {}
};
}  // namespace

// A-12 positive: the announcer is cut at T (DilV: 120 s via the floor), not before, and
// the same holds with the node synced (the check runs before UpdateState).
BOOST_FIXTURE_TEST_CASE(d5_cmpctblock_unanswered_getblocktxn_announcer_cut_at_T, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5a", 0);
    r.InstallSync(true);
    D5CmpctClock k(r);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    // Fold R5: the pass samples the clock itself; freeze it so the mark's `since` is exact and
    // move time only through the clock.
    r.ctx.download_clock->FreezeForTest();
    HandleCmpctBlock(r.ctx, r.n.db, 9, CmpctRig::Incomplete(c, c.nTime, 0x91));
    BOOST_REQUIRE_EQUAL(r.Parked(9), 1u);
    const auto T = CIbdCoordinator::InFlightTimeout(0);
    BOOST_CHECK_EQUAL(T.count(), 120000);   // DilV blockTime 45 s, floored to 120 s
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(T));
    BOOST_CHECK_MESSAGE(k.coord.OverdueInFlightPeers().empty(),
                        "at age == T the announcer is not cut (strict >)");
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(1)));
    BOOST_CHECK_MESSAGE(k.coord.OverdueInFlightPeers() == std::vector<int>{9},
                        "past T the unanswered announcer is cut");
    BOOST_CHECK_EQUAL(r.Score(9), 0);
}

// A-12 relieved by another peer (DESIGN section 13, reading 3; was ..._releases_all_announcers): the
// block arrives via ANOTHER peer and the production hook runs with from_peer = the deliverer. Only the
// deliverer's own slot ends; a mark is never relieved by another peer's delivery, so each announcer keeps
// its mark and is still cut once strictly past T (nOther = 1 here, so T is 1.5x the base). The cut is
// the enforce-gate-on reading; the rig has no connman, so the decision is read through OverdueInFlightPeers.
BOOST_FIXTURE_TEST_CASE(cmpct_relieved_by_other, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5b", 0);
    r.InstallSync(true);
    D5CmpctClock k(r);
    k.coord.SetEnforceCutForTest(true);   // a test that expects a CUT sets the gate on (production gate stays off)
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    r.ctx.download_clock->FreezeForTest();   // fold R5: time moves only through the clock
    HandleCmpctBlock(r.ctx, r.n.db, 9, CmpctRig::Incomplete(c, c.nTime, 0x92));
    HandleCmpctBlock(r.ctx, r.n.db, 10, CmpctRig::Incomplete(c, c.nTime, 0x93));
    BOOST_REQUIRE_EQUAL(r.Parked(9), 1u);
    BOOST_REQUIRE_EQUAL(r.Parked(10), 1u);
    // Deliver the full block through the real accept path from peer 7 and the node-main hook.
    BOOST_REQUIRE(ProcessNewBlock(r.ctx, r.n.db, 7, c) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE(ReleaseCmpctInFlightIfHeld(r.ctx, r.n.db, 7, c.GetHash()));
    BOOST_CHECK_MESSAGE(r.MarksOf(9) == 1u && r.MarksOf(10) == 1u,
                        "another peer's delivery does not end an announcer's mark");
    const auto T = CIbdCoordinator::InFlightTimeout(1);
    BOOST_CHECK_EQUAL(T.count(), 180000);   // DilV 120 s floor * (2 + nOther) / 2, nOther = 1
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(T));
    BOOST_CHECK_MESSAGE(k.coord.OverdueInFlightPeers().empty(), "at age == T neither announcer is cut (strict >)");
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(1)));
    BOOST_CHECK_MESSAGE((k.coord.OverdueInFlightPeers() == std::vector<int>{9, 10}),
                        "past T both announcers are still cut: delivery by a third peer relieved nobody");
}


// ===== D5 R6 P1: the enforcement gate through the REAL compact-block admission =====
// HandleCmpctBlock -> MarkCmpctInFlight -> AdmitMark -> S9 (judged, born announced). The clock is moved past T
// and the coordinator pass runs on a connman holding one REAL live node. With NO override (the shipped default,
// gate off) the due peer is logged and not cut; the twin forces the gate on and the same state is cut.
// Defined in inflight_timeout_tests.cpp (the TU that may include connman.h: the FDSET seam fence).
int D5GateInstallLiveNode(NodeContext& ctx);           // a never-started CConnman with ONE real live node; returns its id
bool D5GateNodeDown(NodeContext& ctx, int id);         // fDisconnect set on that node
void D5GateRemoveConnman(NodeContext& ctx);
namespace {
void D5RunCmpctGateScenario(const char* tag, std::optional<bool> override_value, bool expect_cut) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r(tag, 0);
    r.InstallSync(true);
    const int pid = D5GateInstallLiveNode(r.ctx);
    struct Rm { NodeContext& c; ~Rm() { D5GateRemoveConnman(c); } } rm{r.ctx};
    BOOST_REQUIRE(r.ctx.peer_manager->AddPeerWithId(pid) != nullptr);
    {
        CIbdCoordinator coord(g_chainstate, r.ctx);
        coord.SetEnforceCutForTest(override_value);
        BOOST_REQUIRE_MESSAGE(CIbdCoordinator::kD5EnforceCut == false, "premise: the shipped gate is off");
        CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
        r.ctx.download_clock->FreezeForTest();
        HandleCmpctBlock(r.ctx, r.n.db, pid, CmpctRig::Incomplete(c, c.nTime, 0x94));
        BOOST_REQUIRE_EQUAL(r.Parked(pid), 1u);                         // a real PARKED mark: S9 on the clock
        BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(CIbdCoordinator::InFlightTimeout(0) + std::chrono::seconds(1)));
        BOOST_REQUIRE_MESSAGE(coord.OverdueInFlightPeers() == std::vector<int>{pid}, "premise: the S9 announcer is due");
        BOOST_REQUIRE(!coord.DueLoggedForTest(pid));
        const std::vector<int> cut = coord.CheckInFlightTimeouts();
        if (expect_cut) {
            BOOST_CHECK_MESSAGE(cut == std::vector<int>{pid} && D5GateNodeDown(r.ctx, pid), "forced on: the S9 announcer is cut");
        } else {
            BOOST_CHECK_MESSAGE(cut.empty() && !D5GateNodeDown(r.ctx, pid), "gate off: the S9 announcer is NOT cut");
            BOOST_CHECK_MESSAGE(coord.DueLoggedForTest(pid), "gate off: the due peer is logged");
            BOOST_CHECK_MESSAGE(r.Parked(pid) == 1u, "gate off: the mark is untouched");
        }
        BOOST_CHECK_EQUAL(r.Score(pid), 0);
    }
}
}  // namespace

BOOST_FIXTURE_TEST_CASE(gate_off_real_cmpct_admission_due_s9_logged_not_cut, DilVParamsViolationFixture) {
    D5RunCmpctGateScenario("cmpct_gate_off", std::nullopt, /*expect_cut=*/false);
}
BOOST_FIXTURE_TEST_CASE(gate_off_real_cmpct_admission_forced_on_twin_cuts, DilVParamsViolationFixture) {
    D5RunCmpctGateScenario("cmpct_gate_on", true, /*expect_cut=*/true);
}


// ===== v4.6.0 lane D5 fold R1: post-mark exits (item 3) and the BLOCK-handler tombstone (item 2) =====
// Every exit after MarkCmpctInFlight either leaves a request OUTSTANDING or removes the live
// mark (HandleCmpctBlock / HandleBlockTxn comments list them). The send failure is injected
// through the test seam; the control in each case is the same input with the send succeeding.
namespace {
struct ForceSendFailure {
    ForceSendFailure() { TestOnlyCmpctForceSendFailure(true); }
    ~ForceSendFailure() { TestOnlyCmpctForceSendFailure(false); }
};
}  // namespace

// EXTRA_TXN: GETBLOCKTXN cannot be sent -> the PARKED mark (and its partial) is removed.
// Kills M-N (the unmark after a failed GETBLOCKTXN removed).
BOOST_FIXTURE_TEST_CASE(d5r1_postmark_getblocktxn_send_failure_unmarks, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5r1a", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0xE1);
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);   // control: the send succeeds
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkParked);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 1u);
    r.ClearMarks();
    { ForceSendFailure f; HandleCmpctBlock(r.ctx, r.n.db, 5, cm); }
    BOOST_CHECK_MESSAGE(r.MarkState(h, 5) == kMarkNone, "a GETBLOCKTXN that could not be sent leaves no live mark");
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
}

// READ_STATUS_FAILED (and the merkle-mismatch arm, same lambda): the full-block GETDATA
// cannot be sent -> the PENDING mark is removed. Kills M-O (the lambda's unmark removed).
BOOST_FIXTURE_TEST_CASE(d5r1_postmark_fullblock_getdata_send_failure_unmarks, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5r1b", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    const CBlockHeaderAndShortTxIDs cm(c);
    TestOnlyForceCmpctInitStatus(static_cast<int>(ReadStatus::FAILED));
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);   // control: the getdata is sent, the mark stays
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkPending);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 1u);
    r.ClearMarks();
    { ForceSendFailure f; HandleCmpctBlock(r.ctx, r.n.db, 5, cm); }
    TestOnlyForceCmpctInitStatus(-1);
    BOOST_CHECK_MESSAGE(r.MarkState(h, 5) == kMarkNone, "a full-block GETDATA that could not be sent leaves no live mark");
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
}

// HandleBlockTxn merkle mismatch -> full-block GETDATA that cannot be sent -> mark removed.
// Kills M-P (the unmark in HandleBlockTxn's fallback removed).
BOOST_FIXTURE_TEST_CASE(d5r1_postmark_blocktxn_fallback_send_failure_unmarks, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5r1c", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    const CBlockHeaderAndShortTxIDs cm = CmpctRig::Incomplete(c, c.nTime, 0xE3);
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]}));   // control: wrong root -> getdata sent
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkPending);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 1u);
    r.ClearMarks();
    HandleCmpctBlock(r.ctx, r.n.db, 5, cm);
    { ForceSendFailure f; HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]})); }
    BOOST_CHECK_MESSAGE(r.MarkState(h, 5) == kMarkNone, "a BLOCKTXN-fallback GETDATA that could not be sent leaves no live mark");
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
}

// INVALID: a tombstone, and a tombstone is not in flight (no clock entry).
BOOST_FIXTURE_TEST_CASE(d5r1_postmark_invalid_tombstone_has_no_clock, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5r1d", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    CBlockHeaderAndShortTxIDs cm(c);
    BOOST_REQUIRE(!cm.prefilledtxn.empty());
    cm.prefilledtxn[0].index = 60000;
    HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    BOOST_CHECK_EQUAL(r.MarkState(c.GetHash(), 9), kMarkRejected);
    BOOST_CHECK_EQUAL(ClockLive(r, 9), 0u);
}

// The BLOCK handler's call (RULING_E11_AT_MARK section 1, re-pointed from fold R1 A-2). A block that validation
// rejected is judged by the DELIVERING peer's slot state: a peer that owes a BLOCKTXN (S9) is E12a, no slot effect
// (the mark stays live and judged; another peer's parked partial is untouched); a peer in the fallback phase (S11)
// is E11 at S12, the tombstone. A held block releases every mark.
// Kills M-Q (the MarkCmpctRejected in ReleaseCmpctInFlightOrReject removed).
BOOST_FIXTURE_TEST_CASE(d5r1_block_handler_not_held_judges_the_delivering_peer_by_slot_state, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5r1e", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CmpctRig::Incomplete(c, c.nTime, 0xE5));
    HandleCmpctBlock(r.ctx, r.n.db, 6, CmpctRig::Incomplete(c, c.nTime, 0xE6));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 6), kMarkParked);
    BOOST_CHECK_MESSAGE(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR), "the block is not held");
    BOOST_CHECK_MESSAGE(r.MarkState(h, 5) == kMarkParked && ClockLive(r, 5) == 1u,
                        "E12a: peer 5 owes a BLOCKTXN; a garbage block it sent instead ends nothing and tombstones nothing");
    BOOST_CHECK_MESSAGE(r.MarkState(h, 6) == kMarkParked && ClockLive(r, 6) == 1u, "another peer's mark is untouched");
    // S11 variant: a decode FAILED announcement is born S11 (full-block GETDATA outstanding); the rejected full block
    // is E11 at S12 and tombstones the delivering peer.
    CBlock c2 = r.Child(r.n.honest[0]->GetBlockHash(), 1, true);
    const uint256 h2 = c2.GetHash();
    TestOnlyForceCmpctInitStatus(static_cast<int>(ReadStatus::FAILED));
    HandleCmpctBlock(r.ctx, r.n.db, 7, CBlockHeaderAndShortTxIDs(c2));
    TestOnlyForceCmpctInitStatus(-1);
    BOOST_REQUIRE_EQUAL(r.MarkState(h2, 7), kMarkPending);
    BOOST_REQUIRE_EQUAL(ClockLive(r, 7), 1u);
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 7, h2, BlockProcessResult::VALIDATION_ERROR));
    BOOST_CHECK_MESSAGE(r.MarkState(h2, 7) == kMarkRejected && ClockLive(r, 7) == 0u, "E11 at S12: the tombstone");
    // Control: a HELD block releases every mark.
    const uint256 held = r.n.honest[0]->GetBlockHash();
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(held, 5, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    BOOST_CHECK(ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, held, BlockProcessResult::ACCEPTED));
    BOOST_CHECK_EQUAL(r.MarkState(held, 5), kMarkNone);
}



// ===== v4.6.0 lane D5, RULING_E11_AT_MARK cell tests =====

// E12a (ruling section 1b): a garbage `block` from a peer that owes a BLOCKTXN (S9) changes no slot: no reject, no
// key erase, no tombstone, and the parked partial survives, so the owed BLOCKTXN still completes the block.
// Kills x_e12a_tombstones_mark (the deviation branch restored) and x_reject_resets_partial.
BOOST_FIXTURE_TEST_CASE(e12a_garbage_block_at_mark_s9_leaves_mark_no_tombstone, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e12a", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR));
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkParked);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 1u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S9);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]}));
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h),
                        "the owed BLOCKTXN still completes the block: the garbage block did not take the partial");
    BOOST_CHECK_EQUAL(r.Marks(h), 0u);
}

// E10 (ruling sections 4-5): a BLOCKTXN that reconstructs a block which validation rejects is E10, not E11: the same
// mark re-phases S10 -> S11 with one full-block GETDATA and no tombstone; the full block then arriving rejected is
// E11 at S12. Kills x_e10_tombstones_at_s10 (the tombstone at the blocktxn reply restored).
BOOST_FIXTURE_TEST_CASE(e10_blocktxn_rejected_reconstruction_falls_back_then_e11_at_s12, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e10rej", 0);
    r.LoadHm({});
    Dilithion::g_chainParams->dfmpAssumeValidHeight = 0;
    BOOST_REQUIRE(r.ctx.headers_manager->StartValidationThread());
    struct StopHm { CHeadersManager& hm; ~StopHm() { hm.StopValidationThread(); } } stopHm{*r.ctx.headers_manager};
    CBlock f = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    f.nTime = r.n.honest[0]->nTime;   // <= the parent's median time past: rejected before it is stored
    f.InvalidateCache();
    const uint256 h = f.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(f));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(f)[0]}));
    BOOST_REQUIRE_MESSAGE(!r.n.db.BlockExists(h), "premise: the reconstructed block was not stored");
    BOOST_CHECK_MESSAGE(r.MarkState(h, 5) == kMarkPending, "E10: the same mark, fallback phase, not a tombstone");
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 1u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == q0 + 1, "E10: exactly one full-block GETDATA");
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK(v.state == CPeerDownloadClock::State::S11 && v.gen == 2 && v.kind == CPeerDownloadClock::Kind::BLOCK);
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR));
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkRejected);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
}

// E2.d (ruling section 8, the FIFO case): a tombstone made at the admission is refused a replay with no decode, and
// the 65th distinct hash evicts p's OWN oldest tombstone, so the count is 64 at every instant.
// Kills x_e2d_no_tombstone (S0 instead of S13) and x_tomb_tie_by_hash (the E20 tie-break by hash order).
BOOST_FIXTURE_TEST_CASE(e2d_garbage_announcement_tombstones_and_refuses_replay, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e2d", 0);
    r.ctx.download_clock->FreezeForTest();   // every tombstone below shares ONE tomb_t: creation order is the FIFO
    for (uint64_t i = 70; i >= 6; --i) {     // descending hash order: creation order and hash order disagree
        const uint256 h = HashOfIndex(i);
        BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, 9, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
        BOOST_REQUIRE(r.ctx.RejectAdmittedMark(h, 9));
        BOOST_REQUIRE_EQUAL(ClockLive(r, 9), 0u);
        BOOST_REQUIRE_LE(r.ctx.download_clock->TombstoneCount(9), 64u);
    }
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(9), 64u);
    BOOST_CHECK_MESSAGE(r.MarkState(HashOfIndex(70), 9) == -1, "the first-created tombstone is the FIFO victim");
    BOOST_CHECK_EQUAL(r.MarkState(HashOfIndex(69), 9), kMarkRejected);
    BOOST_CHECK_EQUAL(r.MarkState(HashOfIndex(6), 9), kMarkRejected);
    BOOST_CHECK_MESSAGE(r.ctx.MarkCmpctInFlight(HashOfIndex(69), 9, std::nullopt, nullptr, false) == NodeContext::MarkResult::ALREADY_THIS_PEER,
                        "a replay of a tombstoned announcement is refused (no decode)");
    BOOST_CHECK_MESSAGE(r.ctx.MarkCmpctInFlight(HashOfIndex(70), 9, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED,
                        "the evicted hash is admissible again");
}

// ===== D5 phase 2 segment 4: HandleBlockTxn by the real frame stamp, through a real PARKED partial =====
namespace {
//! One blocktxn frame observed whole by the process clock (the same call the socket thread makes): the stamp it issues.
CPeerDownloadClock::Stamp BtxFrameStamp(CmpctRig& r, int pid, const uint256& h, CPeerDownloadClock::Kind kind) {
    CPeerDownloadClock::FrameObs o;
    o.kind = kind; o.prefix_now_visible = true; o.hash = h; o.grew = true; o.complete = true;
    return r.ctx.download_clock->OnFrame(pid, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
}
}  // namespace

// E12d with a PARKED partial present: a blocktxn frame whose stamp is not matched_now (here a block-kind frame against the
// blocktxn key) changes no slot, takes no partial, scores nothing, requests nothing; the PARKED partial is still there
// and the matched frame for the same hash then completes the block. Kills x_e12d_falls_through (the early return removed).
BOOST_FIXTURE_TEST_CASE(e12d_unmatched_blocktxn_leaves_parked_partial_then_matched_completes, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e12d", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    BOOST_REQUIRE_EQUAL(r.Parked(5), 1u);
    const auto v0 = r.ctx.download_clock->PreRead(5, h);
    BOOST_REQUIRE(v0.state == CPeerDownloadClock::State::S9);
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    const std::vector<CTransaction> one = {*Fold2Decode(c)[0]};
    const auto bad = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(!bad.matched);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, one), bad);
    BOOST_CHECK_MESSAGE(r.Parked(5) == 1u && r.MarkState(h, 5) == kMarkParked, "E12d: the PARKED partial is untouched");
    const auto v1 = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v1.state == CPeerDownloadClock::State::S9 && v1.epoch == v0.epoch, "E12d: the slot is unchanged");
    BOOST_CHECK_EQUAL(r.Score(5), 0);
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetDataCount(), q0);
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 0 && !g_chainstate.GetBlockIndex(h), "E12d: nothing was built from the partial");
    const auto good = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCKTXN);
    BOOST_REQUIRE(good.matched);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, one), good);
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), "the matched frame then completes the block");
    BOOST_CHECK_EQUAL(r.Marks(h), 0u);
}

// E9 end to end: a matched blocktxn frame completes the PARKED partial, the block connects, the slot ends by hash
// (S0) and the completed memo is written.
BOOST_FIXTURE_TEST_CASE(e9_matched_blocktxn_connects_block_ends_slot_writes_memo, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e9", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCKTXN);
    BOOST_REQUIRE(st.matched);
    BOOST_REQUIRE(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S10);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]}), st);
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), "E9: the block connected");
    BOOST_CHECK_EQUAL(r.Marks(h), 0u);
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->AlreadyHave(h), "E9 writes the completed memo");
}

// E10 end to end through the full handler and a real partial: a matched blocktxn frame whose transactions do not fill the
// block scores the peer, re-phases the SAME slot S10 -> S11 (generation 2, fresh epoch) and sends one full-block getdata.
BOOST_FIXTURE_TEST_CASE(e10_matched_bad_blocktxn_rephases_slot_one_getdata, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e10", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCKTXN);
    BOOST_REQUIRE(st.matched);
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {}), st);     // 0 txs where 1 is missing
    BOOST_CHECK_MESSAGE(r.Score(5) >= 100, "a bad BLOCKTXN scores 100 (got " << r.Score(5) << ")");
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK(v.state == CPeerDownloadClock::State::S11 && v.gen == 2 && v.kind == CPeerDownloadClock::Kind::BLOCK);
    BOOST_CHECK_MESSAGE(v.epoch != st.epoch, "E10 issues a fresh epoch");
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetDataCount(), q0 + 1);
    BOOST_CHECK(g_chainstate.GetHeight() == 0);
}

// E10 with a stamp of another incarnation (the slot moved on between the frame and the handler): the handler takes the
// partial and scores the peer, but the stamped fallback re-phases nothing, sends nothing and raises no Violation
// (the fixture fails the case on an undeclared one).
BOOST_FIXTURE_TEST_CASE(e10_stale_stamp_handler_rephases_nothing_no_violation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e10s", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCKTXN);
    BOOST_REQUIRE(st.matched);
    const auto v0 = r.ctx.download_clock->PreRead(5, h);
    ++st.epoch;                                              // an incarnation that is not the live one
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {}), st);
    const auto v1 = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v1.state == v0.state && v1.epoch == v0.epoch && v1.gen == v0.gen, "the live slot is not re-phased by a stale stamp");
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetDataCount(), q0);
}

// E2.b (ruling section 8): a decode FAILED announcement is born S11 at generation 2: one full-block GETDATA, no
// GETBLOCKTXN, no E10 (a slot born at generation 2 has no bump). Kills x_e2b_born_s9 (the slot stays S9).
BOOST_FIXTURE_TEST_CASE(e2b_failed_decode_is_born_s11_gen2_no_e10, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e2b", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    const uint64_t q0 = TestOnlyCmpctGetDataCount(), b0 = TestOnlyCmpctGetBlockTxnCount();
    TestOnlyForceCmpctInitStatus(static_cast<int>(ReadStatus::FAILED));
    HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    TestOnlyForceCmpctInitStatus(-1);
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK(v.state == CPeerDownloadClock::State::S11);
    BOOST_CHECK_EQUAL(int(v.gen), 2);
    BOOST_CHECK(v.kind == CPeerDownloadClock::Kind::BLOCK);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 1u);
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetDataCount(), q0 + 1);
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetBlockTxnCount(), b0);
    BOOST_CHECK_MESSAGE(!r.ctx.FallbackMarkOnBlockTxn(h, 5), "no E10 for a slot born at generation 2");
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).epoch == v.epoch);
}

// E2.c / section 1e (ruling): a block pooled as an ORPHAN is a GOOD delivery. The delivering peer's mark ends by
// hash with the memo; it is never tombstoned (the honest orphan deliverer was punished with a 120 s tombstone).
// Kills x_orphan_rejected (the reject branch reachable from ORPHAN).
BOOST_FIXTURE_TEST_CASE(orphan_delivery_at_mark_is_accepted_memo_relief_not_rejected, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_orph", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    BOOST_REQUIRE(!r.ctx.download_clock->AlreadyHave(h));
    BOOST_CHECK(ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::ORPHAN));
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkNone);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->AlreadyHave(h), "the memo completed[H] is written");
    // our side failed (DB / chainstate): the admission is revoked, never a tombstone, no memo
    const uint256 h2 = HashOfIndex(0x0E1);
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h2, 6, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 6, h2, BlockProcessResult::DB_ERROR));
    BOOST_CHECK_EQUAL(r.MarkState(h2, 6), kMarkNone);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(6), 0u);
    BOOST_CHECK(!r.ctx.download_clock->AlreadyHave(h2));
}

// A transient refusal (REJECTED_TRANSIENT) is a fact about this node (clock, block index, identity DB), not about the
// peer's block: the mark is revoked like DB_ERROR (no memo, no tombstone). Without a case it fell to the REJECTED arm.
BOOST_FIXTURE_TEST_CASE(transient_refusal_at_mark_is_our_side_not_rejected, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_transient", 0);
    const uint256 h = HashOfIndex(0x0E2);
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, 6, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 6, h, BlockProcessResult::REJECTED_TRANSIENT));
    BOOST_CHECK_EQUAL(r.MarkState(h, 6), kMarkNone);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(6), 0u);
    BOOST_CHECK(!r.ctx.download_clock->AlreadyHave(h));
}

// Table pin: the delivery end for every BlockProcessResult (no mark held, so only the switch decides).
BOOST_FIXTURE_TEST_CASE(delivery_end_table_covers_every_block_process_result, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_table", 0);
    struct Row { BlockProcessResult res; DeliveryEnd want; };
    const Row rows[] = {
        {BlockProcessResult::ACCEPTED, DeliveryEnd::GOOD},
        {BlockProcessResult::ACCEPTED_ASYNC, DeliveryEnd::GOOD},
        {BlockProcessResult::ALREADY_HAVE, DeliveryEnd::GOOD},
        {BlockProcessResult::ORPHAN, DeliveryEnd::GOOD},
        {BlockProcessResult::DB_ERROR, DeliveryEnd::OUR_SIDE},
        {BlockProcessResult::CHAINSTATE_ERROR, DeliveryEnd::OUR_SIDE},
        {BlockProcessResult::REJECTED_TRANSIENT, DeliveryEnd::OUR_SIDE},
        {BlockProcessResult::INVALID_POW, DeliveryEnd::REJECTED},
        {BlockProcessResult::VALIDATION_ERROR, DeliveryEnd::REJECTED},
    };
    uint32_t i = 0x0E3;
    for (const Row& row : rows) {
        const uint256 h = HashOfIndex(i++);
        BOOST_CHECK_MESSAGE(EndMarkAtDelivery(r.ctx, r.n.db, 7, h, row.res) == row.want,
                            "delivery end for result " << static_cast<int>(row.res));
    }
}


// ===== F6 fold 3: the node-side not-found fallback for E2.c and E2.d =====
// The handler takes two acquisitions (the admission at step 8b, then the end of the mark). An E17 that lands between
// them erases the just-admitted mark. The hook runs in that gap. The fixture fails any undeclared contract Violation.
namespace {
//! E17 `clear_above(x)` through the same Txn the tracker uses, with the compact-block half applied.
void InjectE17(CmpctRig& r, int x) {
    std::lock_guard<std::mutex> lock(r.ctx.cs_cmpct_in_flight);
    std::vector<CPeerDownloadClock::Delta> d;
    {
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, static_cast<CPeerDownloadClock::Held>(3), CPeerDownloadClock::WriterKey::ForTest());
        txn.ClearAbove(x, d);
        r.ctx.ApplyCmpctDeltasLocked(d);
    }
}
struct BetweenHook {
    explicit BetweenHook(std::function<void()> f) { TestOnlyCmpctSetBetweenAcquisitionsHook(std::move(f)); }
    ~BetweenHook() { TestOnlyCmpctSetBetweenAcquisitionsHook(nullptr); }
};
}  // namespace

// E2.c with an E17 between the acquisitions: no own slot to end, but the memo is written and the other peer's holder
// of the hash is relieved. Kills x_e2c_notfound_skips_acceptance.
BOOST_FIXTURE_TEST_CASE(e2c_notfound_after_e17_memo_and_relief_still_run, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e2cnf", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    {   // peer 6 holds a fetch slot for h at a height E17(0) keeps
        std::vector<CPeerDownloadClock::Delta> d;
        const uint64_t tok = r.ctx.download_clock->BeginWalk(6).best_known_token;
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.AdmitFetch(6, h, 0, false, tok, d) == CPeerDownloadClock::Admission::ADMITTED);
    }
    BOOST_REQUIRE_EQUAL(r.ctx.download_clock->LiveEntriesTotal(), 1u);
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));   // complete announcement: reconstructed inline
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), "the inline block connected");
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), -1);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->AlreadyHave(h), "the memo completed[H] is written");
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->LiveEntriesTotal() == 0u, "the other peer's holder is relieved (a row now)");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
}

// ===== R3-1: the second acquisition ends only the incarnation the first acquisition admitted =====
// An E17 between the acquisitions erases the admitted mark; a later E1 / E2 for the same (peer, hash) is a NEWER
// incarnation. The end must find it is not its own: not-found fallback, the newer slot untouched, never a Violation.
namespace {
//! E1 for (peer, h) at `height`, as the fetcher would after the E17; returns the new slot's epoch.
uint64_t ReRequestE1(CmpctRig& r, int peer, const uint256& h, int height) {
    std::vector<CPeerDownloadClock::Delta> d;
    const uint64_t tok = r.ctx.download_clock->BeginWalk(peer).best_known_token;
    {   // the Txn holds the clock mutex: read the epoch only after it is released
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.AdmitFetch(peer, h, height, false, tok, d) == CPeerDownloadClock::Admission::ADMITTED);
    }
    return r.ctx.download_clock->PreRead(peer, h).epoch;
}
//! A second compact announcement admission (E2 step 3) for (peer, h): a newer S9 incarnation; returns its epoch.
uint64_t ReAdmitMark(CmpctRig& r, int peer, const uint256& h, int height) {
    std::lock_guard<std::mutex> lock(r.ctx.cs_cmpct_in_flight);
    std::vector<CPeerDownloadClock::Delta> d;
    {
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::CMPCT, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.AdmitMark(peer, h, height, d) == CPeerDownloadClock::Admission::ADMITTED);
        r.ctx.ApplyCmpctDeltasLocked(d);
    }
    return r.ctx.download_clock->PreRead(peer, h).epoch;
}
}  // namespace

// E2.c, E17 then an E1 re-request of the same hash to the same peer between the acquisitions. The memo is written and
// the other peer's holder is relieved; the newer S1-S4 slot of the same peer is relieved by hash to a row (COORD
// correction, fold 4): not ended, not erased, not tombstoned, key and epoch kept. Kills
// m_end_ignores_epoch (matched on (peer, hash) only).
BOOST_FIXTURE_TEST_CASE(r31_e2c_newer_e1_slot_survives_memo_and_relief_run, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r31c", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    {
        std::vector<CPeerDownloadClock::Delta> d;
        const uint64_t tok = r.ctx.download_clock->BeginWalk(6).best_known_token;
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.AdmitFetch(6, h, 0, false, tok, d) == CPeerDownloadClock::Admission::ADMITTED);
    }
    uint64_t newer = 0;
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReRequestE1(r, 5, h, 1); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_REQUIRE(newer != 0);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->AlreadyHave(h), "the memo completed[H] is written");
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(CPeerDownloadClock::IsFetch(v.state) && !CPeerDownloadClock::IsFetchLive(v.state) && v.epoch == newer,
                        "the newer E1 slot is relieved by hash to a row: not live, not erased, epoch kept");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->LiveEntriesTotal(), 0u);   // peer 6 and peer 5's newer entry are both rows
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
}

// E2.d (INVALID) with an E17 between the acquisitions: no tombstone, no E20, the peer is still scored.
// Kills x_e2d_notfound_tombstones, x_e2d_notfound_runs_e20 and x_e2d_notfound_violation.
BOOST_FIXTURE_TEST_CASE(e2d_notfound_after_e17_invalid_no_tombstone_still_punished, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e2dnf", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    CBlockHeaderAndShortTxIDs cm(c);
    BOOST_REQUIRE(!cm.prefilledtxn.empty());
    cm.prefilledtxn[0].index = 60000;
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); });
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(r.Score(9) >= 100, "the announcement WAS invalid: punished (got " << r.Score(9) << ")");
    BOOST_CHECK_EQUAL(r.MarkState(c.GetHash(), 9), -1);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(9), 0u);
    BOOST_CHECK_EQUAL(ClockLive(r, 9), 0u);
}

// E2.d (inline reconstruction rejected by validation) with an E17 between the acquisitions: same.
BOOST_FIXTURE_TEST_CASE(e2d_notfound_after_e17_inline_rejected_no_tombstone_still_punished, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_e2dnf2", 0);
    r.LoadHm({});
    Dilithion::g_chainParams->dfmpAssumeValidHeight = 0;
    BOOST_REQUIRE(r.ctx.headers_manager->StartValidationThread());
    struct StopHm { CHeadersManager& hm; ~StopHm() { hm.StopValidationThread(); } } stopHm{*r.ctx.headers_manager};
    CBlock f = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    f.nTime = r.n.honest[0]->nTime;   // <= the parent's median time past: rejected before it is stored
    f.InvalidateCache();
    const uint256 h = f.GetHash();
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); });
        HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(f));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_REQUIRE_MESSAGE(!r.n.db.BlockExists(h), "premise: the reconstructed block was not stored");
    BOOST_CHECK_MESSAGE(r.Score(9) == 20, "scored once by ProcessNewBlock, got " << r.Score(9));
    BOOST_CHECK_EQUAL(r.MarkState(h, 9), -1);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(9), 0u);
}

// E2.d (INVALID announcement), E17 then an E1 re-request between the acquisitions: no tombstone, no E20, the newer
// S1-S4 slot intact, no Violation (the fixture fails any), the peer still punished. Kills m_notfound_violation and
// m_end_ignores_epoch (state check masked here, see the S9 case).
BOOST_FIXTURE_TEST_CASE(r31_e2d_invalid_newer_e1_slot_survives_punished, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r31d", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    CBlockHeaderAndShortTxIDs cm(c);
    BOOST_REQUIRE(!cm.prefilledtxn.empty());
    cm.prefilledtxn[0].index = 60000;
    uint64_t newer = 0;
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReRequestE1(r, 9, h, 1); });
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(r.Score(9) >= 100, "punished (got " << r.Score(9) << ")");
    const auto v = r.ctx.download_clock->PreRead(9, h);
    BOOST_CHECK_MESSAGE(CPeerDownloadClock::IsFetchLive(v.state) && v.epoch == newer, "the newer E1 slot is intact");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(9), 0u);
}

// E2.d (INVALID), E17 then a NEWER S9 mark of the same peer and hash: the state alone would pass the end, the
// incarnation is what refuses it. Kills m_end_ignores_epoch at RejectAdmittedMark.
BOOST_FIXTURE_TEST_CASE(r31_e2d_invalid_newer_s9_incarnation_survives, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r31s9", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    CBlockHeaderAndShortTxIDs cm(c);
    BOOST_REQUIRE(!cm.prefilledtxn.empty());
    cm.prefilledtxn[0].index = 60000;
    uint64_t newer = 0;
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReAdmitMark(r, 9, h, 1); });
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(r.Score(9) >= 100, "punished (got " << r.Score(9) << ")");
    const auto v = r.ctx.download_clock->PreRead(9, h);
    BOOST_CHECK_MESSAGE(v.state == CPeerDownloadClock::State::S9 && v.epoch == newer, "the newer S9 incarnation is intact");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(9), 0u);
}

// E2.d (inline reconstruction rejected), E17 then an E1 re-request: same outcome through the EndMarkAtDelivery path.
BOOST_FIXTURE_TEST_CASE(r31_e2d_inline_rejected_newer_e1_slot_survives, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_r31r", 0);
    r.LoadHm({});
    Dilithion::g_chainParams->dfmpAssumeValidHeight = 0;
    BOOST_REQUIRE(r.ctx.headers_manager->StartValidationThread());
    struct StopHm { CHeadersManager& hm; ~StopHm() { hm.StopValidationThread(); } } stopHm{*r.ctx.headers_manager};
    CBlock f = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    f.nTime = r.n.honest[0]->nTime;   // <= the parent median time past: rejected before it is stored
    f.InvalidateCache();
    const uint256 h = f.GetHash();
    uint64_t newer = 0;
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReRequestE1(r, 9, h, 1); });
        HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(f));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_REQUIRE_MESSAGE(!r.n.db.BlockExists(h), "premise: the reconstructed block was not stored");
    BOOST_CHECK_MESSAGE(r.Score(9) == 20, "scored once by ProcessNewBlock, got " << r.Score(9));
    const auto v = r.ctx.download_clock->PreRead(9, h);
    BOOST_CHECK_MESSAGE(CPeerDownloadClock::IsFetchLive(v.state) && v.epoch == newer, "the newer E1 slot is intact");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(9), 0u);
}

// ===== F6 fold 6 (node fold): the token-checked E2.b second acquisition, the send-failure belt, the E18 guard, own =====
namespace {
struct AfterFallbackHook {
    explicit AfterFallbackHook(std::function<void()> f) { TestOnlyCmpctSetAfterFallbackHook(std::move(f)); }
    ~AfterFallbackHook() { TestOnlyCmpctSetAfterFallbackHook(nullptr); }
};
struct ForcedFailed {
    ForcedFailed() { TestOnlyForceCmpctInitStatus(static_cast<int>(ReadStatus::FAILED)); }
    ~ForcedFailed() { TestOnlyForceCmpctInitStatus(-1); }
};
//! One token end through the same Txn the tracker uses (ACCEPTED by hash), with the compact-block half applied.
CPeerDownloadClock::EndResult TokenEnd(CmpctRig& r, int peer, const uint256& h, const CPeerDownloadClock::AdmissionToken& t) {
    std::lock_guard<std::mutex> lock(r.ctx.cs_cmpct_in_flight);
    std::vector<CPeerDownloadClock::Delta> d;
    CPeerDownloadClock::EndResult res;
    {
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, static_cast<CPeerDownloadClock::Held>(3), CPeerDownloadClock::WriterKey::ForTest());
        res = txn.EndAndRelieve(peer, h, nullptr, CPeerDownloadClock::Outcome::ACCEPTED, d, &t);
        r.ctx.ApplyCmpctDeltasLocked(d);
    }
    return res;
}
}  // namespace

// E2.b FAILED, E17 then an E1 re-request of the same (peer, hash) between the acquisitions: the token-checked
// FAILED finalisation finds a different incarnation (not the provisional mark): NOT-FOUND, nothing written, nothing
// sent, no Violation. The newer slot keeps its state, epoch and key. Kills x_failed_token_blind.
BOOST_FIXTURE_TEST_CASE(f6n_e2b_failed_stale_end_newer_e1_slot_untouched_nothing_sent, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6n1", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    uint64_t newer = 0;
    CPeerDownloadClock::SlotView before;
    int hooked = 0;
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    {
        ForcedFailed ff;
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReRequestE1(r, 5, h, 1); before = r.ctx.download_clock->PreRead(5, h); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v.state == before.state && v.epoch == newer && v.gen == before.gen && v.seq == before.seq && v.kind == before.kind,
                        "the newer E1 slot is not finalised: state, epoch, gen, seq and kind unchanged");
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetDataCount(), q0);   // a stale end sends nothing
}

// The same with the newer incarnation being an S9 mark (a second admission): a token-blind finalise would make it S11.
BOOST_FIXTURE_TEST_CASE(f6n_e2b_failed_stale_end_newer_s9_mark_untouched_nothing_sent, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6n2", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    uint64_t newer = 0;
    int hooked = 0;
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    {
        ForcedFailed ff;
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReAdmitMark(r, 5, h, 1); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v.state == CPeerDownloadClock::State::S9 && v.gen == 1 && v.epoch == newer,
                        "the newer S9 mark is not re-phased to S11: state, gen and epoch unchanged");
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetDataCount(), q0);
}

// The send-failure belt of E2.b is token-checked: the own admission is gone after a failed send (own route), and a newer
// incarnation that stands at (p, H) by then is left alone (stale route). Kills x_failed_unsent_token_blind.
BOOST_FIXTURE_TEST_CASE(f6n_e2b_send_failure_belt_own_erased_stale_untouched, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6n3", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    {   // own route: the send fails, the finalised mark is withdrawn
        ForcedFailed ff;
        ForceSendFailure fsf;
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    // stale route: between the finalise and the belt an E17 lands and a newer S9 incarnation stands at (7, h)
    uint64_t newer = 0;
    int hooked = 0;
    {
        ForcedFailed ff;
        ForceSendFailure fsf;
        AfterFallbackHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReAdmitMark(r, 7, h, 1); });
        HandleCmpctBlock(r.ctx, r.n.db, 7, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    const auto v = r.ctx.download_clock->PreRead(7, h);
    BOOST_CHECK_MESSAGE(v.state == CPeerDownloadClock::State::S9 && v.epoch == newer, "the belt did not erase the newer incarnation");
}

// E18 guard: the peer left (the reaper) between the acquisitions. E2.c: the memo and the relief still run, and the stale
// end does not re-create the departed peer's record. Kills x_end_recreates_peer.
BOOST_FIXTURE_TEST_CASE(f6n_e2c_stale_end_after_e18_memo_relief_peer_not_recreated, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6n4", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    {
        std::vector<CPeerDownloadClock::Delta> d;
        const uint64_t tok = r.ctx.download_clock->BeginWalk(6).best_known_token;
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.AdmitFetch(6, h, 1, false, tok, d) == CPeerDownloadClock::Admission::ADMITTED);
    }
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; r.ctx.OnPeerDisconnectedAll(5); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->AlreadyHave(h), "the memo completed[H] is written");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->LiveEntriesTotal(), 0u);   // peer 6's holder is relieved
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->Snapshot().count(5) == 0u, "the departed peer's record is not re-created");
}

// E18 guard, E2.d: INVALID announcement, peer gone between the acquisitions: no tombstone, no record, still scored.
BOOST_FIXTURE_TEST_CASE(f6n_e2d_stale_end_after_e18_no_tombstone_peer_not_recreated, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6n5", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    CBlockHeaderAndShortTxIDs cm(c);
    BOOST_REQUIRE(!cm.prefilledtxn.empty());
    cm.prefilledtxn[0].index = 60000;
    int hooked = 0;
    {
        BetweenHook hook([&] { ++hooked; r.ctx.OnPeerDisconnectedAll(9); });
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(r.Score(9) >= 100, "still scored");
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->Snapshot().count(9) == 0u, "the departed peer's record is not re-created");
}

// E18 guard, the send-failure belt: the peer left between the finalise and the withdrawal. Kills x_withdraw_recreates_peer.
BOOST_FIXTURE_TEST_CASE(f6n_e2b_belt_after_e18_peer_not_recreated, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6n6", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    int hooked = 0;
    {
        ForcedFailed ff;
        ForceSendFailure fsf;
        AfterFallbackHook hook([&] { ++hooked; r.ctx.OnPeerDisconnectedAll(5); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->Snapshot().count(5) == 0u, "the departed peer's record is not re-created");
}

// own: the token end reports whether it ended its OWN slot. FOUND: own, the slot is gone. NOT-FOUND (a newer incarnation
// at (p, H)): not own, the newer fetch entry is relieved by hash (a row, key and epoch kept), a newer MARK is untouched.
// Kills x_notfound_reports_own.
BOOST_FIXTURE_TEST_CASE(f6n_end_result_own_false_for_the_notfound_end_relieves_newer_entry, DilVParamsViolationFixture) {
    CmpctRig r("cmpct_f6n7", 0);
    const uint256 h = HashOfIndex(0xF60);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, 5, 1, &tok, false) == NodeContext::MarkResult::MARKED);
    InjectE17(r, 0);
    const uint64_t newer = ReRequestE1(r, 5, h, 1);
    const auto res = TokenEnd(r, 5, h, tok);   // stale token
    BOOST_CHECK_MESSAGE(!res.own && !res.ended, "the stale end is not own and ended nothing");
    BOOST_CHECK_EQUAL(res.relieved, 1u);
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(CPeerDownloadClock::IsFetch(v.state) && !CPeerDownloadClock::IsFetchLive(v.state) && v.epoch == newer,
                        "the newer entry of the SAME peer is relieved to a row, epoch kept");
    // FOUND route on a fresh admission
    const uint256 h2 = HashOfIndex(0xF61);
    CPeerDownloadClock::AdmissionToken tok2;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h2, 6, 1, &tok2, false) == NodeContext::MarkResult::MARKED);
    const auto res2 = TokenEnd(r, 6, h2, tok2);
    BOOST_CHECK_MESSAGE(res2.own && res2.ended, "the found end is own");
    // a newer MARK is not discharged by a stale end
    const uint256 h3 = HashOfIndex(0xF62);
    CPeerDownloadClock::AdmissionToken tok3;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h3, 7, 1, &tok3, false) == NodeContext::MarkResult::MARKED);
    InjectE17(r, 0);
    const uint64_t newer_mark = ReAdmitMark(r, 7, h3, 1);
    const auto res3 = TokenEnd(r, 7, h3, tok3);
    BOOST_CHECK_MESSAGE(!res3.own && !res3.ended, "stale end over a newer mark: not own");
    const auto v3 = r.ctx.download_clock->PreRead(7, h3);
    BOOST_CHECK_MESSAGE(v3.state == CPeerDownloadClock::State::S9 && v3.epoch == newer_mark, "the newer mark stands untouched");
}

// F6-R5 at the handler: the admission of an inline compact block is provisional while the handler works (counted in live,
// not the judged front: the delay is our validation latency); the E2.a GETBLOCKTXN is the request, so that mark is judged.
// Kills x_handler_admission_not_provisional and x_e2a_stays_provisional.
BOOST_FIXTURE_TEST_CASE(f6r5_handler_inline_admission_provisional_in_the_gap_e2a_judged_after_request, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6r5h", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    bool gap_front = true;
    size_t gap_live = 0;
    int hooked = 0;
    {
        BetweenHook hook([&] {
            ++hooked;
            const auto snap = r.ctx.download_clock->Snapshot();
            gap_front = snap.count(5) && snap.at(5).has_front;
            gap_live = snap.count(5) ? snap.at(5).live : 0;
        });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(!gap_front, "an inline admission is not the judged front while the handler works");
    BOOST_CHECK_EQUAL(gap_live, 1u);
}

BOOST_FIXTURE_TEST_CASE(f6r5_handler_e2a_getblocktxn_is_the_request_mark_judged, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6r5a", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    HandleCmpctBlock(r.ctx, r.n.db, 6, CbMissing(c));   // E2.a: the mark parks and a GETBLOCKTXN goes out
    BOOST_REQUIRE_EQUAL(r.MarkState(c.GetHash(), 6), kMarkParked);
    const auto snap = r.ctx.download_clock->Snapshot();
    BOOST_CHECK_MESSAGE(snap.count(6) && snap.at(6).has_front, "after the GETBLOCKTXN the mark is judged");
}

// F6-R6 (R5-2): the E2.b mark is judged from the instant the full-block request is PUBLISHED, not from the finalisation.
// A handler delayed between the two stays unjudged while delayed, and the clock starts at the publication.
// Kills x_failed_judged_at_finalisation.
BOOST_FIXTURE_TEST_CASE(f6r6_e2b_failed_judged_from_publication_not_finalisation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6r6a", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    bool delayed_front = true;
    CPeerDownloadClock::time_point t_delay{};
    int hooked = 0;
    {
        ForcedFailed ff;
        AfterFallbackHook hook([&] {
            ++hooked;
            const auto snap = r.ctx.download_clock->Snapshot();
            delayed_front = snap.count(5) && snap.at(5).has_front;
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            t_delay = r.ctx.download_clock->Now();
        });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(!delayed_front, "finalised but unpublished: not judged");
    const auto snap = r.ctx.download_clock->Snapshot();
    BOOST_REQUIRE(snap.count(5) && snap.at(5).has_front);
    BOOST_CHECK_MESSAGE(snap.at(5).front_anchor >= t_delay, "the clock starts at the publication, after the delay");
}

// F6-R6 (R5-2): a newer slot replaces the entry after the finalisation: the publication does not activate it.
// Kills x_publish_token_blind.
BOOST_FIXTURE_TEST_CASE(f6r6_e2b_publish_does_not_activate_a_newer_slot, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6r6b", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    uint64_t newer = 0;
    int hooked = 0;
    {
        ForcedFailed ff;
        AfterFallbackHook hook([&] {
            ++hooked;
            InjectE17(r, 0);
            std::lock_guard<std::mutex> lock(r.ctx.cs_cmpct_in_flight);
            std::vector<CPeerDownloadClock::Delta> d;
            {
                CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::CMPCT, CPeerDownloadClock::WriterKey::ForTest());
                BOOST_REQUIRE(txn.AdmitMark(5, h, 1, d, nullptr, /*provisional=*/true) == CPeerDownloadClock::Admission::ADMITTED);
                r.ctx.ApplyCmpctDeltasLocked(d);
            }
        });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    newer = r.ctx.download_clock->PreRead(5, h).epoch;
    BOOST_CHECK(newer != 0);
    const auto snap = r.ctx.download_clock->Snapshot();
    BOOST_CHECK_MESSAGE(snap.count(5) && !snap.at(5).has_front, "the newer provisional mark was not publish-activated");
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S9);
}

// F6-R7: on the E2.a path the attach is part of the token-checked end. gen1 is admitted, an E17 erases it, the same peer
// re-admits gen2, then the gen1 handler reaches the attach: a stale token is a no-op. No attach (gen2 stays PENDING, no
// partial), no GETBLOCKTXN, gen2's slot unchanged. Kills x_attach_token_blind.
BOOST_FIXTURE_TEST_CASE(f6r7_e2a_stale_token_attach_is_a_noop_gen2_untouched_nothing_sent, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f6r7", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    uint64_t newer = 0;
    CPeerDownloadClock::SlotView before;
    int hooked = 0;
    const uint64_t g0 = TestOnlyCmpctGetBlockTxnCount();
    {
        BetweenHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReAdmitMark(r, 5, h, 1); before = r.ctx.download_clock->PreRead(5, h); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(newer != 0, "gen2 was admitted");
    BOOST_CHECK_MESSAGE(r.MarkState(h, 5) == kMarkPending, "gen2's entry was not parked by the stale handler");
    BOOST_CHECK_MESSAGE(r.ctx.TakeCmpctPartial(h, 5) == nullptr, "gen2 holds no partial");
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v.state == before.state && v.epoch == newer && v.gen == before.gen && v.seq == before.seq && v.kind == before.kind,
                        "gen2's slot is unchanged");
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetBlockTxnCount(), g0);   // no GETBLOCKTXN for gen1
}

// D5 fold R2 item 3: the DilV BLOCK handler's VDF fact-repair arm returns before ProcessNewBlock,
// which skipped the end of the delivering peer's slot. The arm now calls
// ReleaseInFlightAfterVDFRepairDelivery. The slot table holds ONE slot per (peer, hash), so the
// two shapes the arm can meet are driven in turn (route C: a mark and a tracker entry for the same
// (peer, hash) cannot coexist): (a) a live cmpct mark, (b) a tracker request. Each leaves nothing
// live for the delivering peer, so no T cut is possible. Kills M-R2-6 (the release removed from
// the helper, case a), the MarkBlockReceived call removed (case b) and M-R2-7 (the main's call
// removed: the source guard below).
BOOST_FIXTURE_TEST_CASE(d5r2_vdf_repair_delivery_leaves_no_live_mark_and_no_tracker_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_d5r2a", 0);
    const uint256 held = r.n.honest[0]->GetBlockHash();   // indexed: the repair path's block is held
    r.ctx.block_fetcher = std::make_unique<CBlockFetcher>(r.ctx.peer_manager.get());
    {   // (a) a live cmpct mark
        r.ctx.block_tracker = std::make_unique<CBlockTracker>();
        r.ctx.block_tracker->AttachCmpctSide(r.ctx.cs_cmpct_in_flight,
            [&r](const std::vector<CPeerDownloadClock::Delta>& d) { r.ctx.ApplyCmpctDeltasLocked(d); });
        r.ctx.block_tracker->AttachDownloadClock(r.ctx.download_clock);
        BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(held, 5, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
        BOOST_REQUIRE_EQUAL(ClockLive(r, 5), 1u);
        ReleaseInFlightAfterVDFRepairDelivery(r.ctx, r.n.db, 5, held);
        BOOST_CHECK_MESSAGE(r.MarkState(held, 5) == kMarkNone, "no live cmpct mark survives the repair delivery");
        BOOST_CHECK_MESSAGE(ClockLive(r, 5) == 0u, "the delivering peer has nothing left in flight: no T cut possible");
        r.ctx.block_tracker.reset();
    }
    r.ClearMarks();   // a fresh clock: the delivery above recorded `held` as completed in the old one
    {   // (b) a tracker request
        r.ctx.block_tracker = std::make_unique<CBlockTracker>();
        r.ctx.block_tracker->AttachCmpctSide(r.ctx.cs_cmpct_in_flight,
            [&r](const std::vector<CPeerDownloadClock::Delta>& d) { r.ctx.ApplyCmpctDeltasLocked(d); });
        r.ctx.block_tracker->AttachDownloadClock(r.ctx.download_clock);
        BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, held, 5));
        BOOST_REQUIRE_EQUAL(ClockLive(r, 5), 1u);
        ReleaseInFlightAfterVDFRepairDelivery(r.ctx, r.n.db, 5, held);
        BOOST_CHECK_EQUAL(r.ctx.block_tracker->GetTotalInFlight(), 0u);
        BOOST_CHECK_MESSAGE(ClockLive(r, 5) == 0u, "the delivering peer has nothing left in flight: no T cut possible");
        r.ctx.block_tracker.reset();
    }
    r.ctx.block_fetcher.reset();
}

// D5 fold R2 item 3 + item 6 (source guards; the node mains are not linked into test_dilithion).
//  (1) the DilV BLOCK handler's repair arm releases before its `return`; the handler has no other
//      early return, and dilithion-node's handler has none at all.
//  (2) tracker remover wiring: every erase from the tracker's two maps is an audited site, and
//      every audited site reports its seq to the clock. Kills M-R2-8 (a remover that bypasses
//      the clock: a raw m_heights.erase added to a function).
BOOST_AUTO_TEST_CASE(d5r2_source_guards_repair_arm_and_tracker_remover_wiring) {
    namespace fs = std::filesystem;
    const fs::path root = Fold3FindSourceRoot();
    BOOST_REQUIRE_MESSAGE(!root.empty(), "source root not found (run from the repo root)");
    {
        const std::string t = Fold3ReadFile(root / "src/node/dilv-node.cpp");
        const size_t blk = t.find("message_processor.SetBlockHandler(");
        BOOST_REQUIRE(blk != std::string::npos);
        const size_t rep = t.find("DeliverVDFFactRepairBlock(g_chainstate, block, &repairMovedTip)", blk);
        BOOST_REQUIRE(rep != std::string::npos);
        const size_t rel = t.find("ReleaseInFlightAfterVDFRepairDelivery(g_node_context, blockchain, peer_id, block.GetHash(), stamp);", rep);
        const size_t ret = t.find("return;", rep);
        const size_t pnb = t.find("ProcessNewBlock(g_node_context, blockchain, peer_id, block);", blk);
        BOOST_CHECK_MESSAGE(rel != std::string::npos && ret != std::string::npos && pnb != std::string::npos &&
                            rel < ret && ret < pnb && ret - rel < 200,
                            "dilv-node.cpp: the VDF repair arm releases the in-flight state before its return");
        size_t returns = 0;
        const size_t handler_end = t.find("});", pnb);
        for (size_t at = t.find("return;", blk); at != std::string::npos && at < handler_end; at = t.find("return;", at + 1)) ++returns;
        BOOST_CHECK_MESSAGE(returns == 1u, "dilv-node.cpp: the BLOCK handler's only early return is the repair arm's");
        const std::string d = Fold3ReadFile(root / "src/node/dilithion-node.cpp");
        const size_t dblk = d.find("message_processor.SetBlockHandler(");
        BOOST_REQUIRE(dblk != std::string::npos);
        const size_t dend = d.find("});", dblk);
        BOOST_CHECK_MESSAGE(d.substr(dblk, dend - dblk).find("return;") == std::string::npos,
                            "dilithion-node.cpp: the BLOCK handler has no early return");
    }
    {
        const std::string t = Fold3ReadFile(root / "src/net/block_tracker.h");
        BOOST_REQUIRE(!t.empty());
        // Route C: the tracker's maps are a PROJECTION of the slot table. The only raw erasures are
        // EraseEntryLocked (the per-peer set going empty, the hash index, the entry) and Clear(); the
        // entry is written only by the owner-side Delta apply. EraseEntryLocked is reached from the
        // Delta apply (ENTRY_ERASE / ENTRY_TO_ROW) and from WithdrawEntryLocked's no-slot fallback only.
        auto count = [&](const char* needle) {
            size_t n = 0;
            for (size_t at = t.find(needle); at != std::string::npos; at = t.find(needle, at + 1)) ++n;
            return n;
        };
        BOOST_CHECK_EQUAL(count("m_heights.erase("), 1u);
        BOOST_CHECK_EQUAL(count("m_heights.clear()"), 1u);
        BOOST_CHECK_EQUAL(count("m_peer_heights.erase("), 1u);
        BOOST_CHECK_EQUAL(count("m_peer_heights.clear()"), 1u);
        BOOST_CHECK_EQUAL(count("m_hash_to_height.erase("), 1u);
        BOOST_CHECK_EQUAL(count("EraseEntryLocked("), 3u);   // the definition and the two call sites
        const size_t eel = t.find("EraseEntryLocked(std::map<int, BlockInfo>::iterator it) {");
        BOOST_REQUIRE(eel != std::string::npos);
        const size_t er = t.find("m_heights.erase(it)", eel);
        BOOST_CHECK_MESSAGE(er != std::string::npos && er - eel < 900,
                            "block_tracker.h: EraseEntryLocked is the one raw erase of the entry map");
        const size_t apd = t.find("void ApplyDeltasLocked(");
        BOOST_REQUIRE(apd != std::string::npos);
        const size_t ee = t.find("case Delta::ENTRY_ERASE:", apd);
        const size_t er2 = t.find("EraseEntryLocked(it)", ee);
        BOOST_CHECK_MESSAGE(ee != std::string::npos && er2 != std::string::npos && er2 - ee < 400,
                            "block_tracker.h: the Delta apply erases entries through EraseEntryLocked");
        const size_t wdl = t.find("bool WithdrawEntryLocked(");
        BOOST_REQUIRE(wdl != std::string::npos);
        const size_t wtx = t.find("txn.Withdraw(", wdl);
        const size_t wfb = t.find("if (!ok) EraseEntryLocked(it);", wdl);
        BOOST_CHECK_MESSAGE(wtx != std::string::npos && wfb != std::string::npos && wtx < wfb && wfb - wdl < 700,
                            "block_tracker.h: a live entry leaves the map through the slot table's Withdraw");
        const size_t clr = t.find("void Clear() {");
        BOOST_REQUIRE(clr != std::string::npos);
        const size_t cc = t.find("m_heights.clear();", clr);
        const size_t cn = t.find("m_clock = std::make_shared<CPeerDownloadClock>();", clr);
        BOOST_CHECK_MESSAGE(cc != std::string::npos && cn != std::string::npos && cc < cn && cn - clr < 400,
                            "block_tracker.h: Clear() drops the projection together with a fresh slot table");
        // Every mutation of the slot table from the tracker runs inside one clock Txn.
        BOOST_CHECK_MESSAGE(count("CPeerDownloadClock::Txn txn(*m_clock") >= 6u,
                            "block_tracker.h: the tracker mutates the slot table through scoped transactions");
        BOOST_CHECK_MESSAGE(t.find("OnReceipt(") == std::string::npos && t.find("OnInsert(") == std::string::npos &&
                            t.find("OnBlockDeliveredKeepEntry") == std::string::npos,
                            "block_tracker.h: the round-5 receipt / insert entry points are gone");
    }
    {   // Fold R4: THE CLOCK OWNS TIME. No clock entry point takes a time; the cmpct mark no longer passes Now().
        const std::string c = Fold3ReadFile(root / "src/net/peer_download_clock.h");
        BOOST_REQUIRE(!c.empty());
        const std::string pub = c.substr(0, c.find("private:"));
        BOOST_CHECK_MESSAGE(pub.find("time_point now,") == std::string::npos && pub.find("time_point now)") == std::string::npos &&
                            pub.find("time_point t,") == std::string::npos && pub.find("time_point t)") == std::string::npos,
                            "peer_download_clock.h: no public entry point takes a time_point parameter");
        BOOST_CHECK_MESSAGE(c.find("OnReceipt(") == std::string::npos && c.find("OnInsert(") == std::string::npos,
                            "peer_download_clock.h: the round-5 receipt / insert entry points are gone");
        const std::string bp = Fold3ReadFile(root / "src/node/block_processing.cpp");
        const size_t mk = bp.find("ctx.MarkCmpctInFlight(");
        BOOST_REQUIRE(mk != std::string::npos);
        BOOST_CHECK_MESSAGE(bp.substr(mk, bp.find('{', mk) - mk).find("Now(") == std::string::npos,
                            "block_processing.cpp: MarkCmpctInFlight is not handed a caller-sampled time");
    }
    {   // cmpct side: every erase of the compact-block set goes through the slot table (its Delta apply)
        const std::string t = Fold3ReadFile(root / "src/core/node_context.cpp");
        BOOST_REQUIRE(!t.empty());
        auto between = [&](const char* from, const char* needle) {
            const size_t a = t.find(from);
            if (a == std::string::npos) return false;
            const size_t b = t.find("\n}\n", a);
            const size_t n = t.find(needle, a);
            return n != std::string::npos && n < b;
        };
        BOOST_CHECK(between("void NodeContext::UnmarkCmpctInFlight(", "txn.WithdrawMark("));
        BOOST_CHECK(between("void NodeContext::ReleaseCmpctInFlight(", "EndSlot(from_peer, hash, outcome, stamp, tok)"));
        BOOST_CHECK(between("void NodeContext::MarkCmpctRejected(", "EndSlot(peer_id, hash, SlotClock::Outcome::REJECTED, &stamp)"));
        // RULING_E11_AT_MARK section 6: MarkCmpctRejected is the one EndSlot call and touches no entry (E12a: no slot
        // effect), and the unstamped reject keys on the BLOCKTXN kind, not on every mark state.
        {
            const size_t mb = t.find("void NodeContext::MarkCmpctRejected(");
            BOOST_REQUIRE(mb != std::string::npos);
            const size_t me = t.find("\n}", mb);   // CRLF-safe: the first line that starts with a closing brace
            BOOST_REQUIRE(me != std::string::npos);
            BOOST_CHECK_MESSAGE(t.substr(mb, me - mb).find("partial") == std::string::npos &&
                                t.substr(mb, me - mb).find("cmpct_in_flight") == std::string::npos,
                                "node_context.cpp: MarkCmpctRejected touches no compact-block entry directly");
            BOOST_CHECK_MESSAGE(t.find("v.kind == SlotClock::Kind::BLOCKTXN") != std::string::npos,
                                "node_context.cpp: a REJECTED end is unstamped only for a blocktxn-kind mark");
        }
        BOOST_CHECK(between("std::vector<int> NodeContext::OnPeerDisconnectedAll(", "txn.OnPeerDisconnected("));
        BOOST_CHECK(between("size_t NodeContext::ExpireCmpctInFlight(", "txn.ExpireTombstones("));
        // The raw erase of the compact-block map lives in the Delta apply and nowhere else.
        const size_t apply = t.find("void NodeContext::ApplyCmpctDeltasLocked(");
        BOOST_REQUIRE(apply != std::string::npos);
        const size_t apply_end = t.find("\n}\n", apply);
        size_t raw = 0, inside = 0;
        for (size_t at = t.find("cmpct_in_flight.erase("); at != std::string::npos; at = t.find("cmpct_in_flight.erase(", at + 1)) {
            ++raw;
            if (at > apply && at < apply_end) ++inside;
        }
        BOOST_CHECK_MESSAGE(raw == 1u && inside == 1u, "node_context.cpp: the compact-block map is erased only by the Delta apply");
    }
}

// D5 R6 P1 source guards, mirrored from scripts/check_d5_source_guards.sh so the fast tier catches them
// before CI (the fast tier does not run ci.yml lint steps).
namespace {
size_t D5CountOf(const std::string& t, const std::string& needle) {
    size_t n = 0;
    for (size_t at = t.find(needle); at != std::string::npos; at = t.find(needle, at + 1)) ++n;
    return n;
}
std::string D5Src(const char* rel) {
    const auto root = Fold3FindSourceRoot();
    BOOST_REQUIRE_MESSAGE(!root.empty(), "source root not found (run from the repo root)");
    return Fold3ReadFile(root / rel);
}
// Fold 12 (D2): source pins that read one FUNCTION BODY find it by brace matching, over text with the comments removed.
// scripts/check_d5_source_guards.sh (fn_body) does the same, so a pin and its script mirror cannot disagree about where a
// body ends. Comments are blanked (newlines kept) so a brace or a pattern in a comment neither closes a body nor counts;
// string and character literals are read whole so a brace inside one does not count.
// Fold 13 (N1): an apostrophe is a digit separator ONLY inside a numeric literal. D5SkipNumber reads a whole numeric literal (a C++ pp-number, digit separators
// included) wherever one starts; every other apostrophe begins a character literal, so return'}', L'}', u'}', U'}' and u8'}' are character literals, not a
// separator after an alphanumeric. An apostrophe in a comment never reaches either function: D5Code blanks comments first.
size_t D5SkipNumber(const std::string& t, size_t i) {
    const auto ident = [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_'; };
    const bool after_ident = i > 0 && ident(t[i - 1]);
    const bool digit_start = std::isdigit(static_cast<unsigned char>(t[i])) && !after_ident;
    const bool dot_start = t[i] == '.' && i + 1 < t.size() && std::isdigit(static_cast<unsigned char>(t[i + 1])) && !after_ident;
    if (!digit_start && !dot_start) return i;
    size_t j = i + 1;
    for (; j < t.size(); ++j) {
        const char c = t[j];
        if (ident(c) || c == '.') continue;
        if ((c == '+' || c == '-') && (t[j - 1] == 'e' || t[j - 1] == 'E' || t[j - 1] == 'p' || t[j - 1] == 'P')) continue;
        if (c == '\'' && j + 1 < t.size() && ident(t[j + 1])) continue;       // a digit separator: inside the number only
        break;
    }
    return j;
}
size_t D5SkipLiteral(const std::string& t, size_t i) {
    const char c = t[i];
    if (c != '"' && c != '\'') return i;
    for (size_t j = i + 1; j < t.size(); ++j) {
        if (t[j] == '\\') { ++j; continue; }
        if (t[j] == c) return j + 1;
        if (t[j] == '\n') return j;
    }
    return t.size();
}
std::string D5Code(const std::string& t) {
    std::string out;
    out.reserve(t.size());
    for (size_t i = 0; i < t.size();) {
        const size_t num = D5SkipNumber(t, i);
        if (num != i) { out.append(t, i, num - i); i = num; continue; }
        const size_t lit = D5SkipLiteral(t, i);
        if (lit != i) { out.append(t, i, lit - i); i = lit; continue; }
        if (t[i] == '/' && i + 1 < t.size() && t[i + 1] == '/') {
            while (i < t.size() && t[i] != '\n') { out += ' '; ++i; }
        } else if (t[i] == '/' && i + 1 < t.size() && t[i + 1] == '*') {
            const size_t e = t.find("*/", i + 2);
            const size_t stop = e == std::string::npos ? t.size() : e + 2;
            for (; i < stop; ++i) out += t[i] == '\n' ? '\n' : ' ';
        } else {
            out += t[i++];
        }
    }
    return out;
}
// The body (from its opening brace to the matching close brace) of the first DEFINITION that starts with `sig`, which ends
// at the "(" that opens the parameter list. `code` is D5Code text. An occurrence followed by ";" before any body (a
// declaration or a call) is skipped. Empty when there is no definition or the braces do not balance.
std::string D5FnBody(const std::string& code, const std::string& sig) {
    for (size_t at = code.find(sig); at != std::string::npos; at = code.find(sig, at + 1)) {
        size_t i = at + sig.size();
        int paren = 1;
        bool declaration = false;
        for (; i < code.size(); ++i) {
            const size_t num = D5SkipNumber(code, i);
            if (num != i) { i = num - 1; continue; }
            const size_t lit = D5SkipLiteral(code, i);
            if (lit != i) { i = lit - 1; continue; }
            const char c = code[i];
            if (paren > 0) { if (c == '(') ++paren; else if (c == ')') --paren; }
            else if (c == '{') break;
            else if (c == ';') { declaration = true; break; }
        }
        if (declaration || i >= code.size()) continue;
        int depth = 0;
        for (size_t j = i; j < code.size(); ++j) {
            const size_t num = D5SkipNumber(code, j);
            if (num != j) { j = num - 1; continue; }
            const size_t lit = D5SkipLiteral(code, j);
            if (lit != j) { j = lit - 1; continue; }
            if (code[j] == '{') ++depth;
            else if (code[j] == '}' && --depth == 0) return code.substr(i, j - i + 1);
        }
        return std::string();
    }
    return std::string();
}
}  // namespace

BOOST_AUTO_TEST_CASE(source_guard_block_workers_pinned_to_one) {
    BOOST_CHECK_EQUAL(D5CountOf(D5Src("src/net/connman.h"), "NUM_BLOCK_WORKERS = 1;"), 1u);
}
BOOST_AUTO_TEST_CASE(source_guard_one_headers_worker_thread) {
    BOOST_CHECK_EQUAL(D5CountOf(D5Src("src/net/connman.cpp"), "std::thread(&CConnman::HeadersWorkerThread"), 1u);
}
BOOST_AUTO_TEST_CASE(source_guard_clock_header_includes_nothing_of_the_node) {
    const std::string h = D5Src("src/net/peer_download_clock.h");
    size_t at = 0;
    while ((at = h.find("#include", at)) != std::string::npos) {
        const size_t eol = h.find('\n', at);
        const std::string line = h.substr(at, eol - at);
        at = eol == std::string::npos ? h.size() : eol;
        const bool quoted = line.find('"') != std::string::npos;
        if (quoted) BOOST_CHECK_MESSAGE(line.find("\"uint256.h\"") != std::string::npos, "clock header includes node code: " << line);
        for (const char* d : {"<net/", "<core/", "<node/", "<consensus/", "<util/", "<primitives/", "<crypto/", "<rpc/", "<wallet/"})
            BOOST_CHECK_MESSAGE(line.find(d) == std::string::npos, "clock header includes node code: " << line);
    }
}
BOOST_AUTO_TEST_CASE(source_guard_no_orphan_reply_fifo) {
    const std::string h = D5Src("src/net/peer_download_clock.h");
    size_t at = 0, bad = 0;
    while (at < h.size()) {
        size_t eol = h.find('\n', at);
        if (eol == std::string::npos) eol = h.size();
        const std::string line = h.substr(at, eol - at);
        const bool orphan = line.find("rphan") != std::string::npos;
        const bool q = line.find("fifo") != std::string::npos || line.find("FIFO") != std::string::npos ||
                       line.find("deque") != std::string::npos || line.find("queue") != std::string::npos;
        if (orphan && q) ++bad;
        at = eol + 1;
    }
    BOOST_CHECK_EQUAL(bad, 0u);
}
BOOST_AUTO_TEST_CASE(source_guard_gate_off) {
    const std::string h = D5Src("src/node/ibd_coordinator.h");
    BOOST_CHECK_EQUAL(D5CountOf(h, "kD5EnforceCut = true"), 0u);
    BOOST_CHECK_EQUAL(D5CountOf(h, "kD5EnforceCut = false"), 1u);
    BOOST_CHECK_EQUAL(D5CountOf(D5Src("src/node/ibd_coordinator.cpp"), "OnPeerDisconnected(m_blocks_sync_peer)"), 0u);
    BOOST_CHECK_EQUAL(D5CountOf(D5Src("src/net/block_tracker.h"), "OnBlockReceived(const uint256& hash, std::vector"), 0u);
}
// D5 R6 P2 source guards (the wire hook), mirrored from scripts/check_d5_source_guards.sh.
BOOST_AUTO_TEST_CASE(source_guard_wire_hook_one_observation_after_size_refusal_before_partial_break) {
    const std::string t = D5Src("src/net/connman.cpp");
    BOOST_CHECK_EQUAL(D5CountOf(t, "ObserveFrameLocked(pnode, cmd, header.payload_size, buffer)"), 1u);
    const size_t a = t.find("IsPayloadSizeAllowedForCommand(cmd");
    const size_t b = t.find("ObserveFrameLocked(pnode, cmd");
    const size_t c = t.find("if (buffer.size() < total_size)");
    BOOST_REQUIRE(a != std::string::npos && b != std::string::npos && c != std::string::npos);
    BOOST_CHECK_MESSAGE(a < b && b < c, "size refusal < observation < partial-frame break");
}
BOOST_AUTO_TEST_CASE(source_guard_wire_hook_single_onframe_site_and_handlers_never_call_it) {
    BOOST_CHECK_EQUAL(D5CountOf(D5Src("src/net/connman.cpp"), "clock->OnFrame("), 1u);
    const std::string h = D5Src("src/node/block_processing.cpp");
    BOOST_CHECK_EQUAL(D5CountOf(h, "->OnFrame(") + D5CountOf(h, ".OnFrame("), 0u);
}
BOOST_AUTO_TEST_CASE(source_guard_wire_hook_one_version_reader_one_payload_index_size_table_minimum) {
    const std::string t = D5Src("src/net/connman.cpp");
    BOOST_CHECK_EQUAL(D5CountOf(t, "ReadFrameVersion(pnode->id, buffer)"), 1u);
    BOOST_CHECK_EQUAL(D5CountOf(t, "buffer[24]"), 1u);
    BOOST_CHECK_EQUAL(D5CountOf(t, "MinPayloadSizeForCommand(cmd"), 1u);
}
// D5 R6 P3 segment 1 source guards (the evidence writers), mirrored from scripts/check_d5_source_guards.sh.
BOOST_AUTO_TEST_CASE(source_guard_evidence_w1_retired_one_e4_site_one_inv_site_cmpct_records_first) {
    const std::string hm = D5Src("src/net/headers_manager.cpp");
    BOOST_CHECK_EQUAL(D5CountOf(hm, "UpdatePeerBestKnownTip(pending.peer_id, bestHeight, bestHash)"), 0u);
    BOOST_CHECK_EQUAL(D5CountOf(hm, "CommitHeadersEvidence(g_node_context"), 1u);
    BOOST_CHECK_EQUAL(D5CountOf(D5Src("src/net/net.cpp"), "g_node_context.RecordAnnouncement("), 1u);
    const std::string bp = D5Src("src/node/block_processing.cpp");
    BOOST_CHECK_EQUAL(D5CountOf(bp, "ctx.RecordAnnouncement("), 1u);
    BOOST_CHECK_EQUAL(D5CountOf(bp, "CommitHeadersEvidence(ctx.block_tracker"), 1u);   // POLLGAP P6(c): the handler's own site
    const size_t a = bp.find("ctx.RecordAnnouncement(");
    const size_t b = bp.find("// 5. ALREADY HAVE (indexed).");
    const size_t d = bp.find("ctx.MarkCmpctInFlight(blockHash");
    BOOST_REQUIRE(a != std::string::npos && b != std::string::npos && d != std::string::npos);
    BOOST_CHECK_MESSAGE(a < b && b < d, "record < already-have return < admission");
}
// D5 R6 P3 segment 2 source guards (E1 at the fetcher), mirrored from scripts/check_d5_source_guards.sh.
BOOST_AUTO_TEST_CASE(source_guard_e1_fetcher_ancestry_after_token_before_transaction_no_request_time_write) {
    const std::string f = D5Src("src/net/block_fetcher.cpp");
    BOOST_CHECK_EQUAL(D5CountOf(f, "CommitHeaders("), 0u);
    BOOST_CHECK_EQUAL(D5CountOf(f, "UpdatePeerBestKnownTip("), 1u);
    BOOST_CHECK_EQUAL(D5CountOf(f, "IsAncestorAt("), 1u);
    const size_t a = f.find("BeginWalk(peer_id)");
    const size_t b = f.find("IsAncestorAt(");
    const size_t c = f.find("AdmitBlock(height");
    BOOST_REQUIRE(a != std::string::npos && b != std::string::npos && c != std::string::npos);
    BOOST_CHECK_MESSAGE(a < b && b < c, "token read < tree fact < transaction");
}
BOOST_AUTO_TEST_CASE(enforce_cut_resolution_all_six_combinations) {
    const std::optional<bool> none, on(true), off(false);
    BOOST_CHECK_EQUAL(CIbdCoordinator::ResolveEnforceCut(false, none), false);
    BOOST_CHECK_EQUAL(CIbdCoordinator::ResolveEnforceCut(true,  none), true);
    BOOST_CHECK_EQUAL(CIbdCoordinator::ResolveEnforceCut(false, on),  true);
    BOOST_CHECK_EQUAL(CIbdCoordinator::ResolveEnforceCut(true,  on),  true);
    BOOST_CHECK_EQUAL(CIbdCoordinator::ResolveEnforceCut(false, off), false);
    BOOST_CHECK_EQUAL(CIbdCoordinator::ResolveEnforceCut(true,  off), false);   // force-off beats the constant: an OVERRIDE, never an OR
}

// Fold R5 source guards: the decision API takes no time, the test-mode gate is present and
// referenced by no production file, the disconnect-only drop has exactly one production caller,
// AttachDownloadClock is once-only.
BOOST_AUTO_TEST_CASE(d5r5_source_guards_no_time_gate_disconnect_only_attach_once) {
    namespace fs = std::filesystem;
    const fs::path root = Fold3FindSourceRoot();
    BOOST_REQUIRE_MESSAGE(!root.empty(), "source root not found (run from the repo root)");
    auto count = [](const std::string& t, const char* needle) {
        size_t n = 0;
        for (size_t at = t.find(needle); at != std::string::npos; at = t.find(needle, at + 1)) ++n;
        return n;
    };
    {   // item 1: no time parameter on the decision API, and the pass samples the clock three ways
        const std::string h = Fold3ReadFile(root / "src/node/ibd_coordinator.h");
        BOOST_CHECK_MESSAGE(h.find("std::vector<int> CheckInFlightTimeouts();") != std::string::npos &&
                            h.find("std::vector<int> OverdueInFlightPeers();") != std::string::npos &&
                            h.find("std::vector<int> RunInFlightTimeoutPass(bool disconnect);") != std::string::npos,
                            "ibd_coordinator.h: the in-flight decision API takes no time");
        const std::string c = Fold3ReadFile(root / "src/node/ibd_coordinator.cpp");
        const size_t a = c.find("std::vector<int> CIbdCoordinator::RunInFlightTimeoutPass(bool disconnect) {");
        const size_t e = c.find("void CIbdCoordinator::Tick() {");
        BOOST_REQUIRE(a != std::string::npos && e != std::string::npos && a < e);
        const std::string body = c.substr(a, e - a);
        BOOST_CHECK_EQUAL(count(body, "clock->Now()"), 2u);   // entry, and before each re-confirm
        BOOST_CHECK_MESSAGE(body.find("steady_clock::now()") == std::string::npos,
                            "RunInFlightTimeoutPass reads no clock but the download clock's");
        // Route C: the pass reads ONE read-only Snapshot per look and runs no pre-check sweep.
        BOOST_CHECK_EQUAL(count(body, "clock->Snapshot()"), 1u);
        BOOST_CHECK_MESSAGE(body.find("RemoveStale(") == std::string::npos && body.find("Withdraw") == std::string::npos &&
                            c.find("m_sweep_synced_override") == std::string::npos,
                            "the pass runs no pre-check sweep and withdraws nothing");
        const size_t loop = body.find("for (const auto& [peer, c] : first)");
        const size_t fresh = body.find("const auto fresh = live_snapshot();", loop);
        const size_t rs2 = body.rfind("now = clock->Now();", fresh);
        BOOST_CHECK_MESSAGE(loop != std::string::npos && fresh != std::string::npos && rs2 != std::string::npos &&
                            rs2 > loop && fresh - rs2 < 200,
                            "the pass re-samples immediately before each re-confirm snapshot");
        BOOST_CHECK_MESSAGE(h.find("kD5EnforceCut = false") != std::string::npos &&
                            h.find("PeerDownloadClockTestMode::Allow(\"CIbdCoordinator::SetEnforceCutForTest\")") != std::string::npos,
                            "ibd_coordinator.h: the production enforce gate is off and its test override is test-mode gated");
        const std::string nc = Fold3ReadFile(root / "src/core/node_context.h");
        const size_t mk = nc.find("MarkResult MarkCmpctInFlight(");
        BOOST_REQUIRE(mk != std::string::npos);
        BOOST_CHECK_MESSAGE(nc.substr(mk, nc.find(';', mk) - mk).find("time_point") == std::string::npos &&
                            nc.find("USE_DOWNLOAD_CLOCK") == std::string::npos,
                            "node_context.h: MarkCmpctInFlight takes no time and the sentinel is gone");
    }
    {   // item 2: every mutating seam is gated; Enable() is referenced by test code only
        const std::string c = Fold3ReadFile(root / "src/net/peer_download_clock.h");
        // the four timing seams, the state-forcing seam and the writer key's ForTest (F6-R9 item 5)
        BOOST_CHECK_EQUAL(count(c, "PeerDownloadClockTestMode::Allow(\""), 6u);
        for (const char* seam : {"FreezeForTest", "AdvanceForTest", "SetTxnHookForTest", "SetProjectionCheckerForTest", "ForceStateForTest"}) {
            const std::string needle = std::string("PeerDownloadClockTestMode::Allow(\"CPeerDownloadClock::") + seam + "\")";
            const size_t g = c.find(needle);
            const size_t def = c.find(std::string(" ") + seam + "(");
            BOOST_CHECK_MESSAGE(g != std::string::npos && def != std::string::npos && def < g && g - def < 200,
                                "peer_download_clock.h: " << seam << " starts with the test-mode gate");
        }
        size_t prod_refs = 0, test_enable = 0;
        for (const auto& ent : fs::recursive_directory_iterator(root / "src")) {
            if (!ent.is_regular_file()) continue;
            const std::string ext = ent.path().extension().string();
            if (ext != ".cpp" && ext != ".h" && ext != ".hpp" && ext != ".cc") continue;
            const std::string rel = fs::relative(ent.path(), root / "src").generic_string();
            if (rel == "net/peer_download_clock.h") continue;
            const std::string t = Fold3ReadFile(ent.path());
            if (rel.rfind("test/", 0) == 0) {
                if (t.find("PeerDownloadClockTestMode::Enable()") != std::string::npos) ++test_enable;
                continue;
            }
            // The enforce gate's test override reads the mode (IsEnabled / Allow) but can never turn it on.
            if (t.find("PeerDownloadClockTestMode") != std::string::npos &&
                (rel != "node/ibd_coordinator.h" || t.find("PeerDownloadClockTestMode::Enable(") != std::string::npos)) {
                ++prod_refs;
                BOOST_ERROR("non-test src file references PeerDownloadClockTestMode: " << rel);
            }
        }
        BOOST_CHECK_EQUAL(prod_refs, 0u);
        BOOST_CHECK_MESSAGE(test_enable >= 1u, "positive control: test code (the test main) enables test mode");
        const std::string main = Fold3ReadFile(root / "src/test/test_dilithion.cpp");
        BOOST_CHECK_MESSAGE(main.find("PeerDownloadClockTestMode::Enable();") != std::string::npos,
                            "test_dilithion.cpp: the global fixture enables the download clock test mode");
    }
    {   // item 4: the disconnect-only drop has exactly one production call site
        size_t calls = 0;
        std::string where;
        for (const auto& ent : fs::recursive_directory_iterator(root / "src")) {
            if (!ent.is_regular_file()) continue;
            const std::string ext = ent.path().extension().string();
            if (ext != ".cpp" && ext != ".h" && ext != ".hpp" && ext != ".cc") continue;
            const std::string rel = fs::relative(ent.path(), root / "src").generic_string();
            if (rel.rfind("test/", 0) == 0) continue;
            const std::string t = Fold3ReadFile(ent.path());
            if (rel == "core/node_context.cpp" || rel == "core/node_context.h") continue;   // definition / declaration
            const size_t n = count(t, "OnPeerDisconnectedAll(");
            calls += n;
            if (n) where += rel + " ";
        }
        BOOST_CHECK_MESSAGE(calls == 1u && where == "net/peers.cpp ",
                            "OnPeerDisconnectedAll has exactly one production caller (net/peers.cpp); found: " << where);
        const std::string p = Fold3ReadFile(root / "src/net/peers.cpp");
        BOOST_CHECK_MESSAGE(p.find("DropCmpctInFlightForPeer") == std::string::npos &&
                            p.find("DropCmpctInFlightOnDisconnect") == std::string::npos,
                            "the old disconnect-drop names are gone");
    }
    {   // item 4: once-only attach
        const std::string t = Fold3ReadFile(root / "src/net/block_tracker.h");
        BOOST_CHECK_MESSAGE(t.find("if (!clock || m_clock_attached || !m_heights.empty()) return false;") != std::string::npos &&
                            t.find("m_clock_attached = true;") != std::string::npos &&
                            count(t, "m_clock = std::move(clock);") == 1u,
                            "block_tracker.h: AttachDownloadClock is gated by a set-once flag");
    }
}

// ===== F6-R8 (D5 fold 7) handler level: a STALE publication enqueues NOTHING; ALREADY_HAVE never continues =====
namespace {
struct F7Counts {
    uint64_t q, b;
    F7Counts() : q(TestOnlyCmpctGetDataCount()), b(TestOnlyCmpctGetBlockTxnCount()) {}
    bool Unchanged() const { return TestOnlyCmpctGetDataCount() == q && TestOnlyCmpctGetBlockTxnCount() == b; }
};
}  // namespace

// E2.b: an E17 and a newer admission of the same key land between the finalisation and the publication. The token check
// fails and gates the enqueue: no GETDATA is queued or counted, the newer incarnation is untouched.
// Kills x_pub_enqueue_before_check and x_pub_token_blind (E2.b).
BOOST_FIXTURE_TEST_CASE(f7_e2b_stale_publication_sends_nothing, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f7a", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    uint64_t newer = 0;
    int hooked = 0;
    const F7Counts k;
    {
        ForcedFailed ff;
        AfterFallbackHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReAdmitMark(r, 5, h, 1); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(k.Unchanged(), "a stale publication queued no GETDATA and no GETBLOCKTXN");
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v.state == CPeerDownloadClock::State::S9 && v.epoch == newer, "the newer incarnation is untouched");
}

// E2.a: the same between the attach and the publication of the GETBLOCKTXN. Kills x_pub_enqueue_before_check (E2.a).
BOOST_FIXTURE_TEST_CASE(f7_e2a_stale_publication_sends_nothing, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f7b", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    uint64_t newer = 0;
    int hooked = 0;
    const F7Counts k;
    {
        AfterFallbackHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReAdmitMark(r, 5, h, 1); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(k.Unchanged(), "a stale publication queued no GETBLOCKTXN and no GETDATA");
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v.state == CPeerDownloadClock::State::S9 && v.epoch == newer, "the newer incarnation is untouched");
}

// E10: a matched garbage blocktxn re-phases the mark; an E17 and a newer admission land before the publication: no GETDATA.
// Kills x_pub_enqueue_before_check (E10).
BOOST_FIXTURE_TEST_CASE(f7_e10_stale_publication_sends_nothing, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f7c", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    uint64_t newer = 0;
    int hooked = 0;
    const F7Counts k;
    {
        AfterFallbackHook hook([&] { ++hooked; InjectE17(r, 0); newer = ReAdmitMark(r, 5, h, 1); });
        HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {}));          // 0 txs where 1 is missing
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(k.Unchanged(), "a stale E10 publication queued no GETDATA");
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v.state == CPeerDownloadClock::State::S9 && v.epoch == newer, "the newer incarnation is untouched");
}

/// ===== F6-R9 (D5 fold 8) handler level: an unsolicited BLOCKTXN in the decode gap moves nothing =====
// The frame goes through the REAL receive loop (wire header, ReceiveMsgBytes -> ExtractMessages -> ObserveFrameLocked ->
// OnFrame against the process-wide clock), not a direct OnFrame call.
namespace {
bool F9UnsolicitedBlockTxnViaWire(int peer, const uint256& h) {
    std::vector<uint8_t> payload(64, 0xAB);
    std::memcpy(payload.data(), h.data, 32);
    bool matched = true;
    BOOST_REQUIRE(NethDeliverFrameViaRecv(peer, "blocktxn", payload, matched));
    return matched;
}
}  // namespace

// E2.b: the decode FAILS; between the admission and the finalisation the admitting peer's unsolicited BLOCKTXN arrives.
// The mark is still the admitted S9 provisional mark: E2.b finalises it, the GETDATA is published, the mark is judged.
// Kills x_e5_matches_prov (the frame moved the mark to S10 and E2.b found nothing: a stranded slot, no GETDATA).
BOOST_FIXTURE_TEST_CASE(f9_unsolicited_blocktxn_in_the_e2b_decode_gap_finalises_and_publishes, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f9a", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    int hooked = 0;
    bool matched = true;
    const uint64_t q0 = TestOnlyCmpctGetDataCount();
    {
        ForcedFailed ff;
        BetweenHook hook([&] { ++hooked; matched = F9UnsolicitedBlockTxnViaWire(5, h); });
        HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(!matched, "the unsolicited frame carries no stamp");
    BOOST_CHECK_EQUAL(TestOnlyCmpctGetDataCount(), q0 + 1);   // the full-block GETDATA was published
    const auto v = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(v.state == CPeerDownloadClock::State::S11 && !v.prov && v.gen == 2 && v.kind == CPeerDownloadClock::Kind::BLOCK,
                        "finalised and published: S11 gen 2, judged");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->Count(5, CPeerDownloadClock::Origin::MARK), 1u);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->Snapshot().at(5).has_front, "the mark is the peer's judged front");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}

// E2.d (INVALID announcement): the unsolicited BLOCKTXN arrives between the admission and the end. The end tombstones.
BOOST_FIXTURE_TEST_CASE(f9_unsolicited_blocktxn_in_the_e2d_decode_gap_tombstones, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f9b", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    CBlockHeaderAndShortTxIDs cm(c);
    BOOST_REQUIRE(!cm.prefilledtxn.empty());
    cm.prefilledtxn[0].index = 60000;
    int hooked = 0;
    bool matched = true;
    {
        BetweenHook hook([&] { ++hooked; matched = F9UnsolicitedBlockTxnViaWire(9, h); });
        HandleCmpctBlock(r.ctx, r.n.db, 9, cm);
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_CHECK_MESSAGE(!matched, "the unsolicited frame carries no stamp");
    BOOST_CHECK_MESSAGE(r.Score(9) >= 100, "the announcement WAS invalid: punished (got " << r.Score(9) << ")");
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->PreRead(9, h).state == CPeerDownloadClock::State::S13, "the end wrote the tombstone");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(9), 1u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->Count(9, CPeerDownloadClock::Origin::MARK), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}

// E2.d (inline reconstruction rejected by validation): the same.
BOOST_FIXTURE_TEST_CASE(f9_unsolicited_blocktxn_in_the_inline_reject_gap_tombstones, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f9c", 0);
    r.LoadHm({});
    Dilithion::g_chainParams->dfmpAssumeValidHeight = 0;
    BOOST_REQUIRE(r.ctx.headers_manager->StartValidationThread());
    struct StopHm { CHeadersManager& hm; ~StopHm() { hm.StopValidationThread(); } } stopHm{*r.ctx.headers_manager};
    CBlock f = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    f.nTime = r.n.honest[0]->nTime;   // <= the parent's median time past: rejected before it is stored
    f.InvalidateCache();
    const uint256 h = f.GetHash();
    int hooked = 0;
    bool matched = true;
    {
        BetweenHook hook([&] { ++hooked; matched = F9UnsolicitedBlockTxnViaWire(9, h); });
        HandleCmpctBlock(r.ctx, r.n.db, 9, CBlockHeaderAndShortTxIDs(f));
    }
    BOOST_REQUIRE_EQUAL(hooked, 1);
    BOOST_REQUIRE_MESSAGE(!r.n.db.BlockExists(h), "premise: the reconstructed block was not stored");
    BOOST_CHECK_MESSAGE(!matched, "the unsolicited frame carries no stamp");
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->PreRead(9, h).state == CPeerDownloadClock::State::S13, "the end wrote the tombstone");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(9), 1u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->Count(9, CPeerDownloadClock::Origin::MARK), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}

// F6-R8 (5): acceptance lands immediately before the admission (the memo completed[H] stands): MarkCmpctInFlight answers
// ALREADY_HAVE and the handler returns: no decode, no attach, no request, no mark. Kills x_already_have_falls_through.
BOOST_FIXTURE_TEST_CASE(f7_already_have_before_admission_no_decode_attach_or_request, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("cmpct_f7d", 0);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, 6, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    BOOST_REQUIRE(ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 6, h, BlockProcessResult::ACCEPTED));   // writes the memo
    BOOST_REQUIRE(r.ctx.download_clock->AlreadyHave(h));
    const uint64_t d0 = r.Dec();
    const F7Counts k;
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_CHECK_MESSAGE(r.Dec() == d0, "no decode");
    BOOST_CHECK_MESSAGE(r.MarkState(h, 5) == kMarkNone, "no mark and no attached partial");
    BOOST_CHECK_MESSAGE(k.Unchanged(), "no request");
    HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    BOOST_CHECK_MESSAGE(r.Dec() == d0 && r.MarkState(h, 5) == kMarkNone && k.Unchanged(), "the complete form too");
}

// ===== SIDE regression (outside round 8): every delivery with the production wiring (a tracker AND a fetcher on one clock,
// core/node_context.cpp:484-488) ends the delivering peer's slot once and raises no clock violation. Before the fix the
// handler's stamped end (NodeContext::EndSlot) arrived after ProcessNewBlock had already ended the slot by hash
// (CBlockFetcher::MarkBlockReceived). A stamp dies with its key (I12): the clock, inside the end's own transaction
// (CPeerDownloadClock::Txn::EndAndRelieve), ends such a stamp as an unstamped end of an absent key, so the delivery raises
// no violation and writes no tombstone. The node mains' block lambda is not linked into test_dilithion: F9BlockHandler is a
// copy of its body (ProcessNewBlock, then ReleaseCmpctInFlightOrReject with the frame stamp), pinned to the mains by the
// source guard below.
namespace {
struct F9Install {   // production composition: tracker (with the cmpct side) and fetcher over the rig's clock
    NodeContext& c;
    std::unique_ptr<CBlockTracker> saved_tracker;
    std::unique_ptr<CBlockFetcher> saved_fetcher;   // restored on exit, so a case does not leak its fetcher into the next
    explicit F9Install(NodeContext& ctx) : c(ctx), saved_tracker(std::move(ctx.block_tracker)), saved_fetcher(std::move(ctx.block_fetcher)) {
        NodeContext* cp = &c;
        c.block_tracker = std::make_unique<CBlockTracker>();
        c.block_tracker->AttachCmpctSide(c.cs_cmpct_in_flight, [cp](const std::vector<CPeerDownloadClock::Delta>& d) { cp->ApplyCmpctDeltasLocked(d); });
        c.block_tracker->AttachDownloadClock(c.download_clock);
        c.block_fetcher = std::make_unique<CBlockFetcher>(c.peer_manager.get());
    }
    ~F9Install() { c.block_fetcher = std::move(saved_fetcher); c.block_tracker = std::move(saved_tracker); }
};
void F9BlockHandler(CmpctRig& r, int pid, const CBlock& b, const CPeerDownloadClock::Stamp& st) {
    auto result = ProcessNewBlock(r.ctx, r.n.db, pid, b);
    ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, pid, b.GetHash(), result, st);
}
void F9ExpectEndedOnce(CmpctRig& r, int pid, const uint256& h, const char* what) {
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), what << ": the block connected");
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->PreRead(pid, h).state == CPeerDownloadClock::State::S0, what << ": slot S0");
    BOOST_CHECK_MESSAGE(ClockLive(r, pid) == 0u && r.Marks(h) == 0u, what << ": nothing in flight");
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->ContractViolationsForTest() == 0u,
                        what << ": no clock violation (" << r.ctx.download_clock->LastViolationForTest() << ")");
}
}  // namespace

// plain fetch: a tracker request (E1), the block frame observed whole, the block handler
BOOST_FIXTURE_TEST_CASE(f9_side_regression_fetch_delivery_prod_wiring_one_end_no_violation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f9_fetch", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, h, 5));
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    F9BlockHandler(r, 5, c, st);
    F9ExpectEndedOnce(r, 5, h, "fetch delivery");
    BOOST_CHECK(r.ctx.download_clock->AlreadyHave(h));
}

// compact path: a PARKED partial completed by the blocktxn handler (HandleBlockTxn -> ProcessNewBlock -> EndMarkAtDelivery)
BOOST_FIXTURE_TEST_CASE(f9_side_regression_blocktxn_delivery_prod_wiring_one_end_no_violation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f9_btx", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCKTXN);
    BOOST_REQUIRE(st.matched);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {*Fold2Decode(c)[0]}), st);
    F9ExpectEndedOnce(r, 5, h, "blocktxn delivery");
}

// compact -> full-block fallback: a bad blocktxn re-phases the slot S10 -> S11 (E10), the full block then arrives by the block handler
BOOST_FIXTURE_TEST_CASE(f9_side_regression_cmpct_fallback_then_full_block_one_end_no_violation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f9_fb", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    const auto bt = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCKTXN);
    BOOST_REQUIRE(bt.matched);
    HandleBlockTxn(r.ctx, r.n.db, 5, BtxOf(h, {}), bt);
    BOOST_REQUIRE(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S11);
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    F9BlockHandler(r, 5, c, st);
    F9ExpectEndedOnce(r, 5, h, "fallback full block");
}

// a decode FAILED announcement is born S11 (E2.b); the full block then arrives by the block handler
BOOST_FIXTURE_TEST_CASE(f9_side_regression_failed_decode_born_s11_full_block_one_end_no_violation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f9_s11", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    TestOnlyForceCmpctInitStatus(static_cast<int>(ReadStatus::FAILED));
    HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    TestOnlyForceCmpctInitStatus(-1);
    BOOST_REQUIRE(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S11);
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    F9BlockHandler(r, 5, c, st);
    F9ExpectEndedOnce(r, 5, h, "born-S11 full block");
}

// a complete announcement reconstructed inline from the mempool (no frame stamp): the admission-token end
BOOST_FIXTURE_TEST_CASE(f9_side_regression_inline_reconstruction_prod_wiring_no_violation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f9_inline", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CBlockHeaderAndShortTxIDs(c));
    F9ExpectEndedOnce(r, 5, h, "inline reconstruction");
}

// the DilV window-rule repair arm of the block lambda: MarkBlockReceived, then the stamped end (dilv-node.cpp)
BOOST_FIXTURE_TEST_CASE(f9_side_regression_vdf_repair_delivery_stamped_prod_wiring_no_violation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f9_repair", 0);
    F9Install inst(r.ctx);
    const uint256 held = r.n.honest[0]->GetBlockHash();   // indexed: the repair path's block is held
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, held, 5));
    const auto st = BtxFrameStamp(r, 5, held, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    ReleaseInFlightAfterVDFRepairDelivery(r.ctx, r.n.db, 5, held, st);
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, held).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->ContractViolationsForTest() == 0u,
                        "no clock violation (" << r.ctx.download_clock->LastViolationForTest() << ")");
}

// The stamp is dropped only when its key is GONE. A live key keeps the stamp: a stamped reject of a live fetch slot is
// E11 (tombstone), not the unstamped E12a no-op. Kills x_f9_drop_stamp_always (the downgrade made unconditional).
BOOST_FIXTURE_TEST_CASE(f9_side_regression_live_key_keeps_its_stamp_stamped_reject_tombstones, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f9_live", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, h, 5));
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR, st));
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 1u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}

// A transient refusal at a live stamped fetch slot: the stamped end must not tombstone (a stamped REJECTED does, E11).
BOOST_FIXTURE_TEST_CASE(transient_refusal_at_live_stamped_slot_does_not_tombstone, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f9_live_transient", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, h, 5));
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::REJECTED_TRANSIENT, st));
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}


// ===== D5 fold 11 (item 1): the dead-stamp drop is one clock step INSIDE the end's own transaction =====
// The production composition (a tracker and a fetcher on one clock). Site A is the delivery's by-hash end
// (CBlockFetcher::MarkBlockReceived); site B is the handler's stamped end. A stamp whose key is gone ends as an unstamped
// end of an absent key, in the same transaction that ends it: no tombstone, no violation, no residue.

// REJECTED at site B after the delivery's by-hash end at site A. A live stamped REJECTED would tombstone (E11, see
// f9_side_regression_live_key_keeps_its_stamp_stamped_reject_tombstones); a dead stamp must not.
BOOST_FIXTURE_TEST_CASE(f11_dead_stamp_rejected_end_prod_wiring_ends_unstamped, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f11_dead_rej", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, h, 5));
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    BOOST_REQUIRE(r.ctx.block_fetcher->MarkBlockReceived(5, h));   // site A: the by-hash end
    BOOST_REQUIRE(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    // item 10: the completed memo refuses a newer admission of the same hash, so site B cannot meet a newer incarnation here
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->AlreadyHave(h), "site A wrote the completed memo");
    BOOST_CHECK_MESSAGE(!r.ctx.block_tracker->AddBlock(1, h, 5), "AlreadyHave refuses a newer fetch admission after site A");
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR, st));   // site B
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->ContractViolationsForTest() == 0u,
                        "no clock violation (" << r.ctx.download_clock->LastViolationForTest() << ")");
}

// A stamp issued for an older incarnation, with a NEWER incarnation of the same (peer, hash) now live: the older end was
// IGNORED (no completed memo, so the key is admissible again). The stamp is a matched stamp of another epoch.
BOOST_FIXTURE_TEST_CASE(f11_stale_stamp_against_newer_incarnation_prod_wiring, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f11_newer", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, h, 5));
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    r.ctx.block_tracker->EndAndRelieve(5, h, nullptr, CPeerDownloadClock::Outcome::IGNORED);   // the older incarnation ends
    BOOST_REQUIRE(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_REQUIRE(!r.ctx.download_clock->AlreadyHave(h));
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, h, 5));   // a newer incarnation of the same key
    const auto nv = r.ctx.download_clock->PreRead(5, h);
    BOOST_REQUIRE(nv.state == CPeerDownloadClock::State::S1);
    BOOST_REQUIRE_MESSAGE(nv.epoch != st.epoch, "the live slot is a different incarnation than the stamp");
    // REJECTED with the old stamp is an unmatched-now stamped reject: E12a, a no-op. The newer fetch is not tombstoned.
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR, st));
    const auto after = r.ctx.download_clock->PreRead(5, h);
    BOOST_CHECK_MESSAGE(after.state == CPeerDownloadClock::State::S1 && after.epoch == nv.epoch, "the newer fetch is untouched");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
    // ACCEPTED with the old stamp ends the newer incarnation BY HASH (E12b): the block is held, whichever request it answered.
    // This end goes through EndSlot directly, so it proves the CLOCK's rule for an ACCEPTED stamped end. It does not make the block held, so it says nothing about the caller's held gate
    // (ReleaseCmpctInFlightIfHeld / EndMarkAtDelivery); f13_stale_stamp_release_wrapper_held_gate below runs that gate.
    BOOST_REQUIRE_MESSAGE(!r.ctx.download_clock->AlreadyHave(h), "no completed memo before the end");
    r.ctx.EndSlot(5, h, CPeerDownloadClock::Outcome::ACCEPTED, &st);
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->AlreadyHave(h), "the ACCEPTED end wrote the completed memo (item 10, newer incarnation)");
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}

// Fold 13 (N3): the caller's held gate, through the release wrapper (ReleaseCmpctInFlightOrReject -> EndMarkAtDelivery -> ReleaseCmpctInFlightIfHeld). The same stale stamp against a newer
// incarnation of (peer 5, hash) is ended three ways: an UNHELD block (neither indexed nor stored) with a rejected result is a REJECTED end, which is a no-op against a newer incarnation and
// writes no memo; once the bytes are stored the SAME call is a good delivery and ends the newer incarnation BY HASH, ACCEPTED (memo written); a held block answered ALREADY_HAVE is an IGNORED
// end (the newer incarnation ends by hash, no memo). So the node chooses ACCEPTED / IGNORED for a stale stamp only when it holds the bytes (or the result is a good one), which is the premise
// the model's SB_HELD judges per delivery.
namespace {
// a stamp of an older incarnation of (peer 5, hh), with a NEWER incarnation of the same key now live (the older one ended IGNORED: no memo, so the key is admissible again)
CPeerDownloadClock::Stamp F13StaleStamp(CmpctRig& r, const uint256& hh) {
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, hh, 5));
    const auto s0 = BtxFrameStamp(r, 5, hh, CPeerDownloadClock::Kind::BLOCK);
    BOOST_REQUIRE(s0.matched);
    r.ctx.block_tracker->EndAndRelieve(5, hh, nullptr, CPeerDownloadClock::Outcome::IGNORED);
    BOOST_REQUIRE(r.ctx.download_clock->PreRead(5, hh).state == CPeerDownloadClock::State::S0);
    BOOST_REQUIRE(!r.ctx.download_clock->AlreadyHave(hh));
    BOOST_REQUIRE(r.ctx.block_tracker->AddBlock(1, hh, 5));
    const auto nv = r.ctx.download_clock->PreRead(5, hh);
    BOOST_REQUIRE(nv.state == CPeerDownloadClock::State::S1);
    BOOST_REQUIRE_MESSAGE(nv.epoch != s0.epoch, "the live slot is a different incarnation than the stamp");
    return s0;
}
}  // namespace
BOOST_FIXTURE_TEST_CASE(f13_stale_stamp_release_wrapper_held_gate, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f13_heldgate", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    const auto st = F13StaleStamp(r, h);
    // (1) UNHELD, rejected result: a REJECTED end. Not ACCEPTED (no memo), not IGNORED (the newer fetch lives), no tombstone.
    BOOST_REQUIRE_MESSAGE(!r.n.db.BlockExists(h), "the block is not stored");
    BOOST_CHECK(!ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR, st));
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S1, "an unheld block's end left the newer fetch alone");
    BOOST_CHECK_MESSAGE(!r.ctx.download_clock->AlreadyHave(h), "an unheld block's end wrote no memo: it was not an ACCEPTED end");
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    // (2) HELD (the bytes are stored): the same call is now a good delivery, ACCEPTED, and ends the newer incarnation by hash with the memo
    BOOST_REQUIRE(r.n.db.WriteBlock(h, c));
    BOOST_CHECK(ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::VALIDATION_ERROR, st));
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->AlreadyHave(h), "a held block's end is ACCEPTED: the completed memo is written");
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}
// (3) HELD and answered ALREADY_HAVE: an IGNORED end, by hash, with no memo
BOOST_FIXTURE_TEST_CASE(f13_stale_stamp_release_wrapper_already_have_is_ignored, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f13_heldgate2", 0);
    F9Install inst(r.ctx);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1, true);
    const uint256 h = c.GetHash();
    const auto st = F13StaleStamp(r, h);
    BOOST_REQUIRE(r.n.db.WriteBlock(h, c));
    BOOST_CHECK(ReleaseCmpctInFlightOrReject(r.ctx, r.n.db, 5, h, BlockProcessResult::ALREADY_HAVE, st));
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_MESSAGE(!r.ctx.download_clock->AlreadyHave(h), "a held block answered ALREADY_HAVE is an IGNORED end: no memo");
    BOOST_CHECK_EQUAL(ClockLive(r, 5), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}

// The no-tracker branch of EndSlot (a unit context): the same drop, in the one Txn{TRACKER|CMPCT} it opens itself.
BOOST_FIXTURE_TEST_CASE(f11_dead_stamp_no_tracker_branch_ends_unstamped, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("f11_notracker", 0);
    BOOST_REQUIRE_MESSAGE(!r.ctx.block_tracker, "this case runs the branch that has no tracker");
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    HandleCmpctBlock(r.ctx, r.n.db, 5, CbMissing(c));
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkParked);
    const auto st = BtxFrameStamp(r, 5, h, CPeerDownloadClock::Kind::BLOCKTXN);
    BOOST_REQUIRE(st.matched);
    r.ctx.EndSlot(5, h, CPeerDownloadClock::Outcome::ACCEPTED, nullptr);   // the by-hash end first: the stamp's key is gone
    BOOST_REQUIRE(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_REQUIRE_EQUAL(r.MarkState(h, 5), kMarkNone);
    r.ctx.MarkCmpctRejected(h, 5, st);   // the stamped REJECTED end: the stamp is dead, so this ends nothing
    BOOST_CHECK(r.ctx.download_clock->PreRead(5, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->TombstoneCount(5), 0u);
    BOOST_CHECK_EQUAL(r.MarkState(h, 5), kMarkNone);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->ContractViolationsForTest() == 0u,
                        "no clock violation (" << r.ctx.download_clock->LastViolationForTest() << ")");
}

// Source pin: EndSlot makes no clock read before the end. Mirrors two rules of scripts/check_d5_source_guards.sh.
// A PreRead there would be a separate step from the end: another thread could admit a mark for the same (peer, hash)
// between the two, and the now-unstamped end would end it. Kills the mutant that reinstates PreRead-then-end.
BOOST_AUTO_TEST_CASE(f11_source_guard_endslot_makes_no_clock_read_before_the_end) {
    // Fold 12 (D2): bodies are found by brace matching over comment-free text (D5FnBody), and the drop line is counted
    // inside Txn::EndAndRelieve's own body, so moving it into another function of the header turns this red.
    const std::string t = D5Code(D5Src("src/core/node_context.cpp"));
    const std::string body = D5FnBody(t, "NodeContext::EndSlot(");
    BOOST_REQUIRE_MESSAGE(!body.empty(), "NodeContext::EndSlot definition found, braces balanced");
    BOOST_CHECK_EQUAL(D5CountOf(body, "PreRead"), 0u);
    const size_t end_call = body.find("block_tracker->EndAndRelieve(");
    const size_t first_clock = body.find("download_clock");
    BOOST_CHECK_MESSAGE(end_call != std::string::npos && first_clock != std::string::npos && end_call < first_clock,
                        "the tracker's end comes before any access to the clock");
    const std::string clock = D5Code(D5Src("src/net/peer_download_clock.h"));
    BOOST_CHECK_EQUAL(D5CountOf(clock, "m_ended_epochs"), 0u);
    BOOST_CHECK_EQUAL(D5CountOf(clock, "stamp->matched && !have)"), 1u);           // one drop in the whole header ...
    const std::string end = D5FnBody(clock, "EndResult EndAndRelieve(");
    BOOST_REQUIRE_MESSAGE(!end.empty(), "Txn::EndAndRelieve definition found, braces balanced");
    BOOST_CHECK_EQUAL(D5CountOf(end, "stamp->matched && !have)"), 1u);             // ... and it is inside the end's own body
}
// The extraction the pin above stands on: nested braces, a brace in a comment and a brace in a string or character literal do
// not end a body, a declaration or a call is not taken for a definition, and unbalanced input fails closed.
BOOST_AUTO_TEST_CASE(f12_source_pin_body_extraction_uses_brace_matching) {
    const std::string src =
        "struct T { void Decl(int a); };\n"
        "int Call() { return Decl(1); }\n"
        "int Fn(int a, int b = int{3}) {\n"
        "    // a close brace in a comment }\n"
        "    /* and another } in a block comment */\n"
        "    const char* s = \"}\"; char c = '}';\n"
        "    if (a) { b = 1; { b = 2; } }\n"
        "    return KEEP;\n"
        "}\n"
        "int After() { return PAST; }\n";
    const std::string code = D5Code(src);
    const std::string fn = D5FnBody(code, "int Fn(");
    BOOST_CHECK_MESSAGE(fn.find("KEEP") != std::string::npos, "the body runs past the nested braces");
    BOOST_CHECK_MESSAGE(fn.find("PAST") == std::string::npos, "the body stops at its own closing brace");
    BOOST_CHECK_MESSAGE(fn.find("in a comment") == std::string::npos, "comments are removed");
    BOOST_CHECK_MESSAGE(D5FnBody(code, "void Decl(").empty(), "a declaration is not a definition");
    BOOST_CHECK_MESSAGE(D5FnBody(code, "Decl(").empty(), "a declaration and a call are not definitions");
    BOOST_CHECK_MESSAGE(D5FnBody(D5Code("int Open() { if (x) { return 1; }\n"), "int Open(").empty(), "unbalanced braces fail closed");
    BOOST_CHECK_MESSAGE(D5FnBody(code, "int Missing(").empty(), "a missing definition fails closed");
}
// Fold 13 (N1): the apostrophe rule. A character literal after an identifier character or a prefix (return'}', L'}', u'}', U'}', u8'}'), a digit separator
// inside a number (1'000, 0x1'FFu), an apostrophe in a // or a /* */ comment, and "//" or "/*" inside a string must not move the end of a body.
BOOST_AUTO_TEST_CASE(f13_source_pin_apostrophe_is_a_digit_separator_only_inside_a_number) {
    const std::string src =
        "int Fn(int a) {\n"
        "    // it's a comment with an apostrophe and a brace }\n"
        "    /* don't } stop */\n"
        "    const int big = 1'000'000 + 0x1'FFu;\n"
        "    const char* sl = \"//\"; const char* sc = \"/* }\";\n"
        "    char c1 = '}'; wchar_t c2 = L'}'; char16_t c3 = u'}'; char32_t c4 = U'}'; char c5 = u8'}';\n"
        "    if (a) { return'}'; }\n"
        "    return KEEP;\n"
        "}\n"
        "int After() { return PAST; }\n";
    const std::string code = D5Code(src);
    const std::string fn = D5FnBody(code, "int Fn(");
    BOOST_CHECK_MESSAGE(fn.find("KEEP") != std::string::npos, "a character literal or a digit separator moved the end of the body");
    BOOST_CHECK_MESSAGE(fn.find("PAST") == std::string::npos, "the body stops at its own closing brace");
    BOOST_CHECK_MESSAGE(fn.find("it's") == std::string::npos && fn.find("don't") == std::string::npos, "comment text, apostrophes included, is removed");
    BOOST_CHECK_MESSAGE(fn.find("\"//\"") != std::string::npos, "a // inside a string is string text, not a comment");
    BOOST_CHECK_MESSAGE(fn.find("1'000'000") != std::string::npos && fn.find("0x1'FFu") != std::string::npos, "digit separators stay inside their numbers");
    // each prefixed or bare character literal is read WHOLE by D5SkipLiteral (the apostrophe that opens it follows an identifier character or a prefix)
    for (const char* lit : {"return'}'", "L'}'", "u'}'", "U'}'", "u8'}'"}) {
        const std::string s = std::string("x ") + lit + " y";
        const size_t open = s.find('\'');
        BOOST_CHECK_MESSAGE(D5SkipLiteral(s, open) == open + 3, "not read as a whole character literal: " << lit);
        BOOST_CHECK_MESSAGE(D5SkipNumber(s, open) == open, "an apostrophe is not the start of a number: " << lit);
    }
    // a number is one unit, its separators included; a digit that ends an identifier is not a number
    BOOST_CHECK_EQUAL(D5SkipNumber(std::string("1'000;"), 0), 5u);
    BOOST_CHECK_EQUAL(D5SkipNumber(std::string("u8'}'"), 1), 1u);
}
// The mains' block lambdas still have the shape F9BlockHandler copies: ProcessNewBlock, then the stamped release.
BOOST_AUTO_TEST_CASE(f9_side_regression_source_guard_mains_block_lambda_shape) {
    namespace fs = std::filesystem;
    const fs::path root = Fold3FindSourceRoot();
    BOOST_REQUIRE_MESSAGE(!root.empty(), "source root not found (run from the repo root)");
    for (const char* f : {"src/node/dilithion-node.cpp", "src/node/dilv-node.cpp"}) {
        const std::string t = Fold3ReadFile(root / f);
        const size_t blk = t.find("message_processor.SetBlockHandler(");
        BOOST_REQUIRE(blk != std::string::npos);
        const size_t pnb = t.find("auto result = ProcessNewBlock(g_node_context, blockchain, peer_id, block);", blk);
        const size_t rel = t.find("ReleaseCmpctInFlightOrReject(g_node_context, blockchain, peer_id, block.GetHash(), result, stamp);", blk);
        BOOST_CHECK_MESSAGE(pnb != std::string::npos && rel != std::string::npos && pnb < rel && rel - pnb < 900,
                            f << ": the block lambda is ProcessNewBlock followed by the stamped ReleaseCmpctInFlightOrReject");
    }
}

// ===== Fork-cancel regression tests on the REAL path (v4.6.0 D5, outside round 8: C3 / P4). A compact-block mark is admitted by
// the real HandleCmpctBlock, our fork cancel (CBlockFetcher::ClearByHashes, fork_manager.cpp:1687) runs, then either the peer
// replies honestly before T or does not, then the coordinator pass (CheckInFlightTimeouts) on a connman holding one live node.
// mode 1: S9 (parked partial); reply = matched blocktxn frame, HandleBlockTxn.
// mode 2: S10 (matched blocktxn frame already seen); reply = HandleBlockTxn.
// mode 3: born S11 (decode FAILED, full-block getdata sent); reply = the full block through F9BlockHandler (the body of the
//         mains' block lambda; the mains are not linked into test_dilithion).
// Measured outcomes asserted: the cancel withdraws nothing (marks are untouched) and re-requests nothing; an honest reply
// closes the mark with the chain connected, nothing cut and no clock violation; a non-reply is cut at T+1 s (not at T) in
// modes 1 and 3 and not in mode 2, with or without the cancel; with the cut OFF nothing is cut and E17 clears the mark.
namespace {
struct FcRealOut { bool cut_at_T = false, cut_at_T1 = false; int state_600 = -1, state_e17 = -1; };
FcRealOut FcRealRun(const char* tag, int mode, bool cancel, bool reply, bool cut_on) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r(tag, 0);
    r.InstallSync(true);
    const int pid = D5GateInstallLiveNode(r.ctx);
    struct Rm { NodeContext& c; ~Rm() { D5GateRemoveConnman(c); } } rm{r.ctx};
    BOOST_REQUIRE(r.ctx.peer_manager->AddPeerWithId(pid) != nullptr);
    F9Install inst(r.ctx);
    CIbdCoordinator coord(g_chainstate, r.ctx);
    coord.SetEnforceCutForTest(cut_on);
    CBlock c = r.Child(r.n.honest[0]->GetBlockHash(), 1);
    const uint256 h = c.GetHash();
    r.ctx.download_clock->FreezeForTest();
    CPeerDownloadClock::Stamp st;
    int state_before = 0;
    if (mode == 3) {
        TestOnlyForceCmpctInitStatus(static_cast<int>(ReadStatus::FAILED));
        HandleCmpctBlock(r.ctx, r.n.db, pid, CBlockHeaderAndShortTxIDs(c));
        TestOnlyForceCmpctInitStatus(-1);
        state_before = 11;
    } else {
        HandleCmpctBlock(r.ctx, r.n.db, pid, CbMissing(c));
        BOOST_REQUIRE_EQUAL(r.MarkState(h, pid), kMarkParked);
        state_before = 9;
        if (mode == 2) { st = BtxFrameStamp(r, pid, h, CPeerDownloadClock::Kind::BLOCKTXN); BOOST_REQUIRE(st.matched); state_before = 10; }
    }
    auto state = [&]() { return static_cast<int>(r.ctx.download_clock->PreRead(pid, h).state); };
    BOOST_REQUIRE_EQUAL(state(), state_before);
    const uint64_t gd0 = TestOnlyCmpctGetDataCount();
    if (cancel) {
        BOOST_CHECK_MESSAGE(r.ctx.block_fetcher->ClearByHashes({h}) == 0, tag << ": the cancel withdraws no tracker entry for a mark");
        BOOST_CHECK_MESSAGE(state() == state_before, tag << ": the mark is untouched by the cancel (S" << state() << ")");
    }
    BOOST_CHECK_MESSAGE(r.ctx.block_tracker->GetHeightForHash(h) == -1, tag << ": the hash is not re-requested (tracker)");
    if (reply) {
        if (mode == 1) { st = BtxFrameStamp(r, pid, h, CPeerDownloadClock::Kind::BLOCKTXN); }
        if (mode == 3) { st = BtxFrameStamp(r, pid, h, CPeerDownloadClock::Kind::BLOCK); }
        BOOST_REQUIRE(st.matched);
        if (mode == 3) { F9BlockHandler(r, pid, c, st); }
        else { HandleBlockTxn(r.ctx, r.n.db, pid, BtxOf(h, {*Fold2Decode(c)[0]}), st); }
        BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 1 && g_chainstate.GetBlockIndex(h), tag << ": the block connected");
        BOOST_CHECK_MESSAGE(state() == 0 && r.MarkState(h, pid) == kMarkNone, tag << ": the reply closes the mark (S" << state() << ")");
        BOOST_CHECK_MESSAGE(r.ctx.download_clock->ContractViolationsForTest() == 0u, tag << ": no clock violation");
    }
    FcRealOut o;
    const std::chrono::milliseconds T = CIbdCoordinator::InFlightTimeout(0);
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(T));
    o.cut_at_T = !coord.CheckInFlightTimeouts().empty();
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(1)));
    const std::vector<int> cut1 = coord.CheckInFlightTimeouts();
    o.cut_at_T1 = std::find(cut1.begin(), cut1.end(), pid) != cut1.end();
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(600)));
    (void)coord.CheckInFlightTimeouts();
    (void)r.ctx.ExpireCmpctInFlight();
    o.state_600 = state();
    BOOST_CHECK_MESSAGE(TestOnlyCmpctGetDataCount() == gd0, tag << ": no request was sent by the cancel or the passes");
    (void)r.ctx.block_tracker->ClearAboveHeight(0);
    (void)r.ctx.OnPeerDisconnectedAll(pid);
    o.state_e17 = state();
    return o;
}
}  // namespace

BOOST_FIXTURE_TEST_CASE(fork_cancel_regression_real_honest_reply_after_cancel_closes_mark_no_cut, DilVParamsViolationFixture) {
    for (const int mode : {1, 2, 3}) {
        for (const bool cancel : {true, false}) {
            const std::string tag = "fcreal-honest-m" + std::to_string(mode) + (cancel ? "-cancel" : "-nocancel");
            const FcRealOut o = FcRealRun(tag.c_str(), mode, cancel, true, true);
            BOOST_CHECK_MESSAGE(!o.cut_at_T && !o.cut_at_T1, tag << ": not cut at T or T+1s");
            BOOST_CHECK_MESSAGE(o.state_600 == 0, tag << ": S0 after +600s");
        }
    }
}

BOOST_FIXTURE_TEST_CASE(fork_cancel_regression_real_non_reply_cut_on_cut_at_t_plus_1s_same_as_no_cancel, DilVParamsViolationFixture) {
    for (const int mode : {1, 2, 3}) {
        FcRealOut with, without;
        for (const bool cancel : {false, true}) {
            const std::string tag = "fcreal-nonreply-m" + std::to_string(mode) + (cancel ? "-cancel" : "-nocancel");
            const FcRealOut o = FcRealRun(tag.c_str(), mode, cancel, false, true);
            (cancel ? with : without) = o;
            const bool expect_cut = mode != 2;   // S9 and S11 are judged; S10 (a frame matched, the block not yet delivered) is not
            BOOST_CHECK_MESSAGE(!o.cut_at_T, tag << ": not cut at exactly T");
            BOOST_CHECK_MESSAGE(o.cut_at_T1 == expect_cut, tag << ": cut at T+1s is " << o.cut_at_T1 << ", expected " << expect_cut);
            BOOST_CHECK_MESSAGE(o.state_600 == (mode == 3 ? 11 : mode == 2 ? 10 : 9), tag << ": the mark stays after +600s (S" << o.state_600 << ")");
            BOOST_CHECK_MESSAGE(o.state_e17 == 0, tag << ": E17 / E18 clear it");
        }
        BOOST_CHECK_MESSAGE(with.cut_at_T1 == without.cut_at_T1 && with.state_600 == without.state_600, "mode " << mode << ": the cancel changes nothing");
    }
}

BOOST_FIXTURE_TEST_CASE(fork_cancel_regression_real_cut_off_never_cut_stays_until_e17, DilVParamsViolationFixture) {
    for (const int mode : {1, 3}) {
        const std::string tag = "fcreal-cutoff-m" + std::to_string(mode);
        const FcRealOut o = FcRealRun(tag.c_str(), mode, true, false, false);
        BOOST_CHECK_MESSAGE(!o.cut_at_T && !o.cut_at_T1, tag << ": never cut with the cut OFF");
        BOOST_CHECK_MESSAGE(o.state_600 == (mode == 3 ? 11 : 9), tag << ": the mark stays after +600s");
        BOOST_CHECK_MESSAGE(o.state_e17 == 0, tag << ": E17 clears it");
    }
}

// ===== POLLGAP: the unknown-parent announcement paths and the per-peer GETHEADERS request (commit 1: RED) =====
// Each case drives the real HandleCmpctBlock / QueueHeadersForValidation / SyncHeadersFromPeer. The GETHEADERS send
// seam (GetHeadersRecorder) records which peer was asked. "A request to P1 is outstanding" is seeded through
// PollGapTestAccess (base: the node-wide request state; the limiter commit swaps in the per-peer entry).
namespace {
struct PgRig {
    CmpctRig r;
    GetHeadersRecorder rec;
    std::unique_ptr<CBlockTracker> saved_tracker;
    PgRig(const char* tag, int honestHeight) : r(tag, honestHeight) {
        r.LoadHm({});
        // The evidence writer commits through the tracker: give the rig one (restored on exit).
        saved_tracker = std::move(r.ctx.block_tracker);
        r.ctx.block_tracker = std::make_unique<CBlockTracker>();
        r.ctx.block_tracker->AttachCmpctSide(r.ctx.cs_cmpct_in_flight,
            [this](const std::vector<CPeerDownloadClock::Delta>& d) { r.ctx.ApplyCmpctDeltasLocked(d); });
        r.ctx.block_tracker->AttachDownloadClock(r.ctx.download_clock);
        BOOST_REQUIRE(r.ctx.headers_manager->StartValidationThread());
    }
    ~PgRig() {
        r.ctx.headers_manager->StopValidationThread();
        r.ctx.block_tracker = std::move(saved_tracker);
    }
    CHeadersManager& hm() { return *r.ctx.headers_manager; }
    //! An announcement whose parent we do not hold, from `peer`.
    void Announce(int peer, uint8_t fill) {
        CBlock u = r.Child(MakePrev(fill), 1);
        HandleCmpctBlock(r.ctx, r.n.db, peer, CBlockHeaderAndShortTxIDs(u));
    }
    //! A header extending the honest tip (connecting, new).
    std::vector<CBlockHeader> ConnectingBatch(int tipHeight) {
        CBlock c = r.Child(r.n.honest[tipHeight]->GetBlockHash(), tipHeight + 1);
        return {static_cast<CBlockHeader>(c)};
    }
};
constexpr int PG_P1 = 5;   // peers registered by CmpctRig
constexpr int PG_P2 = 9;
}  // namespace

// U-1 (P1+P2): a request to P1 is outstanding and 10 s old; an unknown-parent announcement from P2 is still asked.
BOOST_FIXTURE_TEST_CASE(pollgap_u1_unknown_parent_from_another_peer_is_asked_while_a_request_is_outstanding, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u1", 1);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 10);
    g.Announce(PG_P2, 0x98);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P2) == 1,
        "U-1: a GETHEADERS to P2 is sent although a request to P1 is outstanding (sent to P2: " << g.rec.CountTo(PG_P2) << ")");
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1, "U-1: exactly one GETHEADERS in total (got " << g.rec.Count() << ")");
}

// U-2(a'): the same peer is not re-asked at 60 s. The limiter's window is 120 s (the node-wide flag's is 30 s).
BOOST_FIXTURE_TEST_CASE(pollgap_u2a_prime_same_peer_refused_at_60s, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2ap", 1);
    g.Announce(PG_P1, 0x98);
    BOOST_REQUIRE_EQUAL(g.rec.CountTo(PG_P1), 1u);
    PollGapTestAccess::AgeRequests(g.hm(), 60);
    g.Announce(PG_P1, 0x97);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P1) == 1,
        "U-2(a'): P1 is not asked again 60 s after its request (sent to P1: " << g.rec.CountTo(PG_P1) << ")");
}

// U-2(b): a different peer is asked while P1's request is outstanding.
BOOST_FIXTURE_TEST_CASE(pollgap_u2b_different_peer_asked_while_p1_outstanding, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2b", 1);
    g.Announce(PG_P1, 0x98);
    BOOST_REQUIRE_EQUAL(g.rec.CountTo(PG_P1), 1u);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 0);   // P1's request is outstanding (base: the hash is set by the HEADERS exchange)
    g.Announce(PG_P2, 0x97);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P2) == 1,
        "U-2(b): P2 is asked while P1's request is outstanding (sent to P2: " << g.rec.CountTo(PG_P2) << ")");
}

// U-2(c): a connecting batch from P1 answers its request, so P1 may be asked again at once. The failing assertion on
// base is the second HandleCmpctBlock from P1 being refused, because the connected path restamps the node-wide time.
BOOST_FIXTURE_TEST_CASE(pollgap_u2c_connecting_reply_clears_the_peers_request, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2c", 1);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 10);
    HeadersMessageFacts facts;
    BOOST_REQUIRE(QueueForTest(g.hm(), PG_P1, g.ConnectingBatch(1), &facts, true));
    BOOST_REQUIRE(facts.kind == HeadersMessageFacts::Kind::CONNECTED);
    g.Announce(PG_P1, 0x98);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P1) == 1,
        "U-2(c): the second HandleCmpctBlock from P1 (unknown parent) is sent after P1's connecting HEADERS reply; it was refused (sent to P1: "
            << g.rec.CountTo(PG_P1) << ")");
}

// U-9 (P2 at the ORPHAN return): a HEADERS batch from P2 whose first parent is unknown is answered with a GETHEADERS to
// P2, although a request to P1 is outstanding; the parent is NOT recorded and the fork gauge is unchanged (v3.2: the
// ORPHAN return keeps only the sender's own per-peer entry).
BOOST_FIXTURE_TEST_CASE(pollgap_u9_orphan_headers_batch_asks_the_sender, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u9", 1);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 10);
    CBlock u = g.r.Child(MakePrev(0x98), 1);
    HeadersMessageFacts facts;
    const size_t pending0 = CmpctPregateTestAccess::PendingParentCount(g.hm());
    g_metrics.fork_detected.store(0);
    ForkManager::GetInstance().SetHeaderForkPending(false);
    const bool ok = QueueForTest(g.hm(), PG_P2, {static_cast<CBlockHeader>(u)}, &facts, true);
    BOOST_REQUIRE(!ok);
    BOOST_REQUIRE(facts.kind == HeadersMessageFacts::Kind::ORPHAN);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P2) == 1,
        "U-9: the hook recorded no GETHEADERS to P2 at the ORPHAN return (sent to P2: " << g.rec.CountTo(PG_P2) << ")");
    if (g.rec.CountTo(PG_P2) == 1) {
        BOOST_CHECK(g.rec.sent[0].second == g.hm().GetBestHeaderHash());
    }
    BOOST_CHECK_MESSAGE(!CmpctPregateTestAccess::IsParentPending(g.hm(), u.hashPrevBlock),
        "U-9: the unknown parent is NOT recorded (the ORPHAN return records nothing)");
    BOOST_CHECK_MESSAGE(CmpctPregateTestAccess::PendingParentCount(g.hm()) == pending0,
        "U-9: the pending-parent count is unchanged");
    BOOST_CHECK_MESSAGE(g_metrics.fork_detected.load() == 0, "U-9: the header fork gauge is unchanged");
}

// U-10: a request made by the header pipeline (SyncHeadersFromPeer) to P1 does not hold off discovery from P2.
BOOST_FIXTURE_TEST_CASE(pollgap_u10_pipeline_request_does_not_refuse_discovery_from_another_peer, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u10", 1);
    // no coordinator: SyncHeadersFromPeer takes the not-synced path, which sets the node-wide request hash
    BOOST_REQUIRE(g.hm().SyncHeadersFromPeer(PG_P1, 50));
    BOOST_REQUIRE_EQUAL(g.rec.CountTo(PG_P1), 1u);
    g.Announce(PG_P1, 0x98);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P1) == 1, "U-10: P1 is refused after the pipeline's own request");
    g.Announce(PG_P2, 0x97);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P2) == 1,
        "U-10: P2 is asked although the pipeline's request to P1 is outstanding (sent to P2: " << g.rec.CountTo(PG_P2) << ")");
}

// U-11(c)/(c'): a compact block whose header is new and accepted raises the announcing peer's record through the
// evidence writer; the same, now known, block announced by a second peer raises that peer's record too.
BOOST_FIXTURE_TEST_CASE(pollgap_u11c_compact_block_header_raises_the_announcers_record, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u11c", 1);
    CBlock c = g.r.Child(g.r.n.honest[1]->GetBlockHash(), 2);
    const uint256 h = c.GetHash();
    // Incomplete announcements: the block is not reconstructed, so it stays unindexed and a second announcer's
    // message still reaches the header step (an indexed block returns at the already-have step before it).
    const CBlockHeaderAndShortTxIDs inc = CmpctRig::Incomplete(c, c.nTime, 0x5A5A5A5Aull);
    HandleCmpctBlock(g.r.ctx, g.r.n.db, PG_P2, inc);
    BOOST_REQUIRE_MESSAGE(g.hm().HaveHeader(h), "premise: the announced header was accepted");
    auto pe = g.r.ctx.peer_manager->GetPeer(PG_P2);
    BOOST_REQUIRE(pe != nullptr);
    BOOST_CHECK_MESSAGE(pe->best_known_height == 2 && pe->best_known_hash == h,
        "U-11(c): the announcer's record names the announced block (height " << pe->best_known_height << ")");
    auto p3 = g.r.ctx.peer_manager->GetPeer(PG_P1);
    BOOST_REQUIRE(p3 != nullptr);
    HandleCmpctBlock(g.r.ctx, g.r.n.db, PG_P1, inc);
    BOOST_CHECK_MESSAGE(p3->best_known_height == 2,
        "U-11(c'): a second peer announcing the same, now known, block has its record raised (height " << p3->best_known_height << ")");
}

// U-11(c''): the evidence commit is serialised. Two committers for the same peer judge against the same snapshot: the
// LOWER-work head is held between its cs_headers section and its commit, the HIGHER-work head's call starts then. With
// the commit mutex the second parks, the first commits, and the second judges against the first's head; without it
// the second commits first and the first's stale verdict then overwrites the tracker with the lower head while the
// peer record keeps the higher one.
BOOST_FIXTURE_TEST_CASE(pollgap_u11c_double_prime_evidence_commit_is_serialised, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u11cpp", 1);
    CBlock lo = g.r.Child(g.r.n.honest[1]->GetBlockHash(), 2);
    CBlock hi = g.r.Child(lo.GetHash(), 3);
    g.r.LoadHm({{lo, 2}, {hi, 3}});
    CBlockTracker* tracker = g.r.ctx.block_tracker.get();
    BOOST_REQUIRE(tracker != nullptr);
    auto facts_of = [](const CBlock& b) {
        HeadersMessageFacts f;
        f.kind = HeadersMessageFacts::Kind::CONNECTED;
        f.hashes = {b.GetHash()};
        return f;
    };
    std::promise<void> parked, release;
    std::shared_future<void> release_f = release.get_future().share();
    std::thread tb([&]() {
        g.hm().CommitHeadersEvidence(tracker, PG_P1, {static_cast<CBlockHeader>(lo)}, facts_of(lo),
                                     [&](bool first) { if (first) { parked.set_value(); release_f.wait(); } });
    });
    BOOST_REQUIRE(parked.get_future().wait_for(std::chrono::seconds(30)) == std::future_status::ready);
    std::thread ta([&]() {
        g.hm().CommitHeadersEvidence(tracker, PG_P1, {static_cast<CBlockHeader>(hi)}, facts_of(hi));
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(400));   // bounded wait: A either parks behind B or commits
    release.set_value();
    tb.join();
    ta.join();
    const CPeerDownloadClock::Watch w = tracker->BeginWalk(PG_P1);
    auto pe = g.r.ctx.peer_manager->GetPeer(PG_P1);
    BOOST_REQUIRE(pe != nullptr);
    BOOST_CHECK_MESSAGE(w.has_best_known && w.best_known == hi.GetHash(),
        "U-11(c''): the tracker names the higher-work head");
    BOOST_CHECK_MESSAGE(pe->best_known_height == 3 && pe->best_known_hash == hi.GetHash(),
        "U-11(c''): the peer record names the higher-work head (height " << pe->best_known_height << ")");
}

// U-2(c''): a compact block's header is not a HEADERS reply. Through HandleCmpctBlock (the production caller, which
// passes from_headers_message = false) the announcer's outstanding entry is left as it was (m33).
BOOST_FIXTURE_TEST_CASE(pollgap_u2c_second_compact_block_header_does_not_clear_the_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2cc", 1);
    CBlock c = g.r.Child(g.r.n.honest[1]->GetBlockHash(), 2);
    BOOST_REQUIRE(!g.hm().HaveHeader(c.GetHash()));
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P2, 10);
    const uint64_t tok = PollGapTestAccess::EntryToken(g.hm(), PG_P2);
    BOOST_REQUIRE(tok != 0);
    const CBlockHeaderAndShortTxIDs inc = CmpctRig::Incomplete(c, c.nTime, 0x5A5A5A5Aull);
    HandleCmpctBlock(g.r.ctx, g.r.n.db, PG_P2, inc);
    BOOST_REQUIRE_MESSAGE(g.hm().HaveHeader(c.GetHash()), "premise: the announced header was accepted through the queue path");
    BOOST_CHECK_MESSAGE(PollGapTestAccess::HasEntry(g.hm(), PG_P2) && PollGapTestAccess::EntryToken(g.hm(), PG_P2) == tok,
        "U-2(c''): a compact-block header does not clear the announcer's entry");
}

// ===== POLLGAP commit (2): GREEN companions of the per-peer limiter (P1) =====
// U-2(d): an empty HEADERS reply clears the peer's entry, so the peer may be asked again at once (m4).
BOOST_FIXTURE_TEST_CASE(pollgap_u2d_empty_reply_clears_the_peers_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2d", 1);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 10);
    g.Announce(PG_P1, 0x98);
    BOOST_REQUIRE_EQUAL(g.rec.CountTo(PG_P1), 0u);   // refused while outstanding
    g.hm().OnEmptyHeadersReply(PG_P1);
    BOOST_CHECK(!PollGapTestAccess::HasEntry(g.hm(), PG_P1));
    g.Announce(PG_P1, 0x97);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P1) == 1, "U-2(d): after the empty reply P1 is asked again at once");
}

// U-2(e): an ORPHAN batch is not a reply: the entry is unchanged (m3). U-2(c-second): a compact block's header
// (from_headers_message == false) is not a reply either (m33).
BOOST_FIXTURE_TEST_CASE(pollgap_u2e_orphan_batch_and_announcement_do_not_clear_the_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2e", 1);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 10);
    const uint64_t tok = PollGapTestAccess::EntryToken(g.hm(), PG_P1);
    BOOST_REQUIRE(tok != 0);
    CBlock u = g.r.Child(MakePrev(0x98), 1);
    HeadersMessageFacts facts;
    BOOST_CHECK(!QueueForTest(g.hm(), PG_P1, {static_cast<CBlockHeader>(u)}, &facts, true));
    BOOST_CHECK(facts.kind == HeadersMessageFacts::Kind::ORPHAN);
    BOOST_CHECK_MESSAGE(PollGapTestAccess::EntryToken(g.hm(), PG_P1) == tok, "U-2(e): an ORPHAN batch leaves P1's entry unchanged");
    HeadersMessageFacts facts2;
    BOOST_CHECK(QueueForTest(g.hm(), PG_P1, g.ConnectingBatch(1), &facts2, /*from_headers=*/false));
    BOOST_CHECK_MESSAGE(PollGapTestAccess::EntryToken(g.hm(), PG_P1) == tok,
        "U-2 announcement: a header that arrived in a compact block (not a HEADERS message) does not clear P1's entry");
}

// U-2(f): the age window. 119 s: refused; 121 s: allowed (the limit is upstream's 120 s).
BOOST_FIXTURE_TEST_CASE(pollgap_u2f_age_window, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2f", 1);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 119);
    BOOST_CHECK(!g.hm().MaybeSendGetHeaders(PG_P1, uint256()));
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 121);
    BOOST_CHECK(g.hm().MaybeSendGetHeaders(PG_P1, uint256()));
    BOOST_CHECK_EQUAL(g.rec.CountTo(PG_P1), 1u);
}

// U-2(g): a refused push leaves no entry, so the next call to that peer sends (m12).
BOOST_FIXTURE_TEST_CASE(pollgap_u2g_refused_push_leaves_no_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2g", 1);
    g.rec.refuse.push_back(PG_P2);
    BOOST_CHECK(!g.hm().MaybeSendGetHeaders(PG_P2, uint256()));
    BOOST_CHECK(!PollGapTestAccess::HasEntry(g.hm(), PG_P2));
    g.rec.refuse.clear();
    BOOST_CHECK(g.hm().MaybeSendGetHeaders(PG_P2, uint256()));
    BOOST_CHECK(PollGapTestAccess::HasEntry(g.hm(), PG_P2));
}

// U-2(h): token interleaving (F-2): discovery reserves, the pipeline reserves and pushes (inside the discovery's push),
// the discovery's push is then refused: the pipeline's entry survives (m22).
// U-2(i): disconnect interleaving (F-4): reserve, OnPeerDisconnected, then the push succeeds: no entry (write rule).
BOOST_FIXTURE_TEST_CASE(pollgap_u2hi_token_and_disconnect_interleavings, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2hi", 1);
    CHeadersManager& hm = g.hm();
    int depth = 0;
    CHeadersManager::SetGetHeadersSendHookForTest([&](NodeId, const std::vector<uint256>&) {
        if (depth++ == 0) {
            hm.RequestHeaders(PG_P1, uint256());   // the pipeline reserves and pushes in between
            return false;                          // the outer (discovery) push is refused
        }
        return true;                               // the nested (pipeline) push succeeds
    });
    BOOST_CHECK(!hm.MaybeSendGetHeaders(PG_P1, uint256()));
    BOOST_CHECK_MESSAGE(PollGapTestAccess::HasEntry(hm, PG_P1), "U-2(h): the pipeline's entry survives the discovery's refused push");
    CHeadersManager::SetGetHeadersSendHookForTest([&](NodeId peer, const std::vector<uint256>&) {
        hm.OnPeerDisconnected(peer);
        return true;
    });
    BOOST_CHECK(hm.MaybeSendGetHeaders(PG_P2, uint256()));
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(hm, PG_P2), "U-2(i): a push that succeeds after the disconnect leaves no entry");
}

// U-2(j): the continuation's reservation survives the connecting clear (m27); U-2(l): the clear precedes validation (m35).
BOOST_FIXTURE_TEST_CASE(pollgap_u2jl_clear_then_continuation_and_clear_before_validation, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2jl", 1);
    g.hm().SetPeerStartHeight(PG_P1, 50);   // the peer is ahead: the connected path asks for more
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 10);
    const uint64_t seeded = PollGapTestAccess::EntryToken(g.hm(), PG_P1);
    HeadersMessageFacts facts;
    BOOST_REQUIRE(QueueForTest(g.hm(), PG_P1, g.ConnectingBatch(1), &facts, true));
    BOOST_REQUIRE(facts.kind == HeadersMessageFacts::Kind::CONNECTED);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P1) == 1, "U-2(j): the continuation asks P1 for more (sent " << g.rec.CountTo(PG_P1) << ")");
    BOOST_CHECK_MESSAGE(PollGapTestAccess::HasEntry(g.hm(), PG_P1) && PollGapTestAccess::EntryToken(g.hm(), PG_P1) > seeded,
        "U-2(j): the entry stands for the continuation (a token after the pre-batch one)");
    g.Announce(PG_P1, 0x98);
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P1) == 1, "U-2(j): an announcement from P1 right after is refused");

    // (l) a connecting batch whose second header does not link: refused by validation, yet P2's entry is already gone.
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P2, 10);
    CBlock c = g.r.Child(g.r.n.honest[1]->GetBlockHash(), 2);
    CBlock bad = g.r.Child(MakePrev(0x55), 3);
    HeadersMessageFacts f2;
    QueueForTest(g.hm(), PG_P2, {static_cast<CBlockHeader>(c), static_cast<CBlockHeader>(bad)}, &f2, true);
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(g.hm(), PG_P2), "U-2(l): the clear precedes validation");

    // (l') the same with a batch that validation refuses INSIDE the per-header loop: the header carries an nBits other
    // than the fixed one (DilV), so the loop returns false before it ends; the entry is gone all the same (m35).
    const int PG_P3 = 12;
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P3, 10);
    CBlock tax = E2EMakeTaxedBlock(c.GetHash(), 3, g.r.miner, g.r.gNBits + 1);
    tax.nVersion = 1;
    tax.InvalidateCache();
    HeadersMessageFacts f3;
    BOOST_CHECK(!QueueForTest(g.hm(), PG_P3, {static_cast<CBlockHeader>(c), static_cast<CBlockHeader>(tax)}, &f3, true));
    BOOST_CHECK_MESSAGE(!g.hm().HaveHeader(tax.GetHash()), "U-2(l'): the header with the wrong nBits was refused");
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(g.hm(), PG_P3), "U-2(l'): the clear precedes a refusal inside the loop");
}

// U-2(c) genesis arm: a batch whose first parent is the genesis hash clears the sender's entry before validation (m2a).
// The batch is not valid chain data; only the clear is asserted.
BOOST_FIXTURE_TEST_CASE(pollgap_u2c_genesis_arm_clears_the_peers_request, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2cg", 1);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 10);
    CBlock u = g.r.Child(MakePrev(0x98), 1);
    CBlockHeader gh = static_cast<CBlockHeader>(u);
    gh.hashPrevBlock = Genesis::GetGenesisHash();
    gh.InvalidateCache();
    HeadersMessageFacts facts;
    QueueForTest(g.hm(), PG_P1, {gh}, &facts, true);
    BOOST_CHECK_MESSAGE(facts.kind != HeadersMessageFacts::Kind::ORPHAN, "U-2(c) genesis arm: the batch was not an orphan");
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(g.hm(), PG_P1), "U-2(c) genesis arm: the connecting reply clears P1's entry");
}

// U-2(k): thread NOT started: the synchronous fallback never reaches the connecting clear (documents the 120 s bound).
BOOST_FIXTURE_TEST_CASE(pollgap_u2k_no_thread_leaves_the_entry, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    CmpctRig r("pg_u2k", 1);
    GetHeadersRecorder rec;
    r.LoadHm({});
    PollGapTestAccess::SeedOutstandingRequest(*r.ctx.headers_manager, PG_P1, 10);
    const uint64_t tok = PollGapTestAccess::EntryToken(*r.ctx.headers_manager, PG_P1);
    CBlock c = r.Child(r.n.honest[1]->GetBlockHash(), 2);
    HeadersMessageFacts facts;
    QueueForTest(*r.ctx.headers_manager, PG_P1, {static_cast<CBlockHeader>(c)}, &facts, true);
    BOOST_CHECK(PollGapTestAccess::EntryToken(*r.ctx.headers_manager, PG_P1) == tok);
}

// U-6: hygiene. Disconnect erases; peers not disconnected keep their entry (m11); an aged entry is swept (m26).
BOOST_FIXTURE_TEST_CASE(pollgap_u6_entries_are_erased_on_disconnect_and_swept_when_aged, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u6", 1);
    CHeadersManager& hm = g.hm();
    for (int p = 1000; p < 1200; ++p) PollGapTestAccess::SeedOutstandingRequest(hm, p, 1);
    BOOST_REQUIRE_EQUAL(PollGapTestAccess::EntryCount(hm), 200u);
    for (int p = 1000; p < 1190; ++p) hm.OnPeerDisconnected(p);
    BOOST_CHECK_EQUAL(PollGapTestAccess::EntryCount(hm), 10u);
    BOOST_CHECK(PollGapTestAccess::HasEntry(hm, 1195));
    for (int p = 1190; p < 1200; ++p) hm.OnPeerDisconnected(p);
    BOOST_CHECK_EQUAL(PollGapTestAccess::EntryCount(hm), 0u);
    PollGapTestAccess::SeedOutstandingRequest(hm, 2000, 241);
    PollGapTestAccess::SeedOutstandingRequest(hm, 2001, 200);
    BOOST_CHECK_EQUAL(hm.SweepGetHeadersOutstanding(2 * CHeadersManager::HEADERS_RESPONSE_TIME_SECS), 1u);
    BOOST_CHECK(!PollGapTestAccess::HasEntry(hm, 2000));
    BOOST_CHECK(PollGapTestAccess::HasEntry(hm, 2001));
}

// U-2(c'): the FAST PATH clears the entry too. P1's heights are 0 (no continuation); its entry is seeded; a batch of
// headers P1 already holds is queued with from_headers_message = true: the entry is gone and facts.kind is CONNECTED
// (A-6; GREEN-only companion of P1). The batch's headers were not hashed (the shared-history path skips hashing).
BOOST_FIXTURE_TEST_CASE(pollgap_u2c_prime_fast_path_clears_the_peers_request, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u2cp", 1);
    PollGapTestAccess::SeedOutstandingRequest(g.hm(), PG_P1, 10);
    BOOST_REQUIRE(PollGapTestAccess::HasEntry(g.hm(), PG_P1));
    std::vector<CBlockHeader> held{g.r.n.honest[1]->header};
    for (auto& h : held) h.InvalidateCache();
    HeadersMessageFacts facts;
    QueueForTest(g.hm(), PG_P1, held, &facts, true);
    BOOST_CHECK_MESSAGE(facts.kind == HeadersMessageFacts::Kind::CONNECTED, "U-2(c'): the FAST PATH reports CONNECTED");
    BOOST_CHECK_MESSAGE(!held[0].HasCachedHash(), "U-2(c'): the FAST PATH was taken (the held header was not hashed)");
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(g.hm(), PG_P1), "U-2(c'): the FAST PATH clears P1's entry");
    BOOST_CHECK_MESSAGE(g.rec.Count() == 0, "U-2(c'): no continuation request (sent " << g.rec.Count() << ")");
}

// U-7 (P2 on DIL, ordering): an unknown-parent compact block from a fresh peer decodes nothing, scores nothing and
// computes no hash on the announced header (independent observation: the header's hash memo stays empty); the
// control, a known-parent child, does compute it, so the observation is not blind.
BOOST_FIXTURE_TEST_CASE(pollgap_u7_unknown_parent_announcement_computes_no_hash, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u7", 1);
    CBlock u = g.r.Child(MakePrev(0x98), 1);
    u.InvalidateCache();
    CBlockHeaderAndShortTxIDs cmpct(u);
    cmpct.header.InvalidateCache();
    const uint64_t d0 = g.r.Dec();
    HandleCmpctBlock(g.r.ctx, g.r.n.db, PG_P2, cmpct);
    BOOST_CHECK_MESSAGE(g.r.Dec() == d0, "U-7: no decode");
    BOOST_CHECK_MESSAGE(g.r.Score(PG_P2) == 0, "U-7: no score");
    BOOST_CHECK_MESSAGE(!cmpct.header.HasCachedHash(), "U-7: no hash computed on the announced header");
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P2) == 1, "U-7: the header request is made (sent " << g.rec.CountTo(PG_P2) << ")");

    CBlock k = g.r.Child(g.r.n.honest[1]->GetBlockHash(), 2);
    CBlockHeaderAndShortTxIDs ctl(k);
    ctl.header.InvalidateCache();
    HandleCmpctBlock(g.r.ctx, g.r.n.db, PG_P1, ctl);
    BOOST_CHECK_MESSAGE(ctl.header.HasCachedHash() || g.r.Dec() > d0, "U-7 control: a known-parent child does enter hashing or decode");
}

// U-9 companions (P2 at the ORPHAN return; GREEN-only): each refusal prints the unconditional refusal line exactly
// once (captured from std::cerr) and the request case prints none (N3-2).
namespace {
constexpr const char* PG_REFUSAL = "ORPHAN: request to peer";
}
BOOST_FIXTURE_TEST_CASE(pollgap_u9_companions_refusals_and_fork_signal, DilVParamsViolationFixture) {
    PrimeGenesisCacheUnderDilV();
    E2EArrivalPreconditions();
    PgRig g("pg_u9c", 1);
    CHeadersManager& hm = g.hm();
    const int PG_P3 = 10;
    g_metrics.fork_detected.store(0);
    ForkManager::GetInstance().SetHeaderForkPending(false);

    // request case, not synced (no coordinator is "synced" here): no refusal line; the fork signal stays down
    g.r.InstallSync(false);
    CBlock u = g.r.Child(MakePrev(0x98), 1);
    {
        E2ELogCapture cap;
        HeadersMessageFacts f;
        BOOST_REQUIRE(!QueueForTest(hm, PG_P2, {static_cast<CBlockHeader>(u)}, &f, true));
        BOOST_CHECK_MESSAGE(E2ECountLines(cap.Since(0), PG_REFUSAL) == 0, "U-9: a sent request prints no refusal line");
    }
    BOOST_CHECK(g.rec.CountTo(PG_P2) == 1);
    BOOST_CHECK_MESSAGE(g_metrics.fork_detected.load() == 0, "U-9: not synced: the fork signal is unchanged");

    // per peer, as upstream: the same parent from P3 within 120 s -> one request to P3, no refusal line
    {
        E2ELogCapture cap;
        HeadersMessageFacts f;
        QueueForTest(hm, PG_P3, {static_cast<CBlockHeader>(u)}, &f, true);
        const std::string t = cap.Since(0);
        BOOST_CHECK_MESSAGE(E2ECountLines(t, PG_REFUSAL) == 0, "U-9: the same parent from P3 prints no refusal line");
    }
    BOOST_CHECK_MESSAGE(g.rec.CountTo(PG_P3) == 1, "U-9: the same parent from P3 is requested from P3 (sent " << g.rec.CountTo(PG_P3) << ")");
    BOOST_CHECK(PollGapTestAccess::HasEntry(hm, PG_P3));

    // P1's entry is fresh: no push, the parent is NOT recorded, the entry is unchanged, one 'limiter outstanding' line
    PollGapTestAccess::SeedOutstandingRequest(hm, PG_P1, 10);
    const uint64_t tok = PollGapTestAccess::EntryToken(hm, PG_P1);
    CBlock u2 = g.r.Child(MakePrev(0x97), 1);
    {
        E2ELogCapture cap;
        HeadersMessageFacts f;
        QueueForTest(hm, PG_P1, {static_cast<CBlockHeader>(u2)}, &f, true);
        const std::string t = cap.Since(0);
        BOOST_CHECK_MESSAGE(E2ECountLines(t, PG_REFUSAL) == 1 && E2ECountLines(t, "limiter outstanding") == 1,
            "U-9: P1 with a fresh entry prints one 'limiter outstanding' line");
    }
    BOOST_CHECK(g.rec.CountTo(PG_P1) == 0);
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::IsParentPending(hm, u2.hashPrevBlock), "U-9: the parent is not recorded on a P1 refusal");
    BOOST_CHECK(PollGapTestAccess::EntryToken(hm, PG_P1) == tok);

    // the hook refuses P2's push: the parent is not recorded, no entry, one 'push refused' line
    g.rec.refuse.push_back(PG_P2);
    ForkManager::GetInstance().SetHeaderForkPending(false);
    CBlock u3 = g.r.Child(MakePrev(0x96), 1);
    {
        E2ELogCapture cap;
        HeadersMessageFacts f;
        PollGapTestAccess::AgeRequests(hm, 200);
        QueueForTest(hm, PG_P2, {static_cast<CBlockHeader>(u3)}, &f, true);
        const std::string t = cap.Since(0);
        BOOST_CHECK_MESSAGE(E2ECountLines(t, PG_REFUSAL) == 1 && E2ECountLines(t, "push refused") == 1,
            "U-9: a refused push prints one 'push refused' line");
    }
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::IsParentPending(hm, u3.hashPrevBlock), "U-9: a refused push leaves the parent unrecorded");
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(hm, PG_P2), "U-9: a refused push leaves no entry");
    g.rec.refuse.clear();

    // synced: still no record and no gauge (NETH-4 R6: no record, no raise)
    g.r.InstallSync(true);
    g_metrics.fork_detected.store(0);
    ForkManager::GetInstance().SetHeaderForkPending(false);
    CBlock u4 = g.r.Child(MakePrev(0x95), 1);
    {
        HeadersMessageFacts f;
        QueueForTest(hm, PG_P2, {static_cast<CBlockHeader>(u4)}, &f, true);
    }
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::IsParentPending(hm, u4.hashPrevBlock), "U-9: synced: the parent is not recorded");
    BOOST_CHECK_MESSAGE(g_metrics.fork_detected.load() == 0, "U-9: synced: the fork gauge is unchanged");
}


// ============================================================================
// HOSTLOOP C5: the startup re-judgement of a stamped child of the active tip.
//
// RejudgeStampedTipChildren gives every stamped child of the tip one full connect under the rules this release
// applies. Every row below that connects or refuses a block runs the REAL CChainState::ConnectTip, through the real
// ProcessNewBlock and ActivateBestChain, on a real block database and UTXO set (the E2ENode rig and its taxed
// coinbases). No ConnectTip override is installed: the rig asserts that no test slot is set before it installs its
// two observers, and a connect row asserts it again with the observers lifted. m_testConnectSkipObserver
// (SetTestConnectSkipObserver) proves the full judge ran: it saw (hash, skipValidation == false) for the judged block.
// The block-index write veto is installed as a RECORDER that returns true (it never changes a result) unless a row
// says it fails a write.
//
// A stamp here is what an earlier release left on disk: BLOCK_FAILED_VALID in memory and in the persisted record.
// The rows read the persisted record back through the block database, not only the in-memory entry.
// ============================================================================
namespace {

using BatchRecords = std::vector<std::pair<uint256, const CBlockIndex*>>;

struct RejRig {
    E2ELogCapture log;
    NodeContextGuard ncGuard;
    PnbCtxGuard pnbCtxGuard;
    std::array<uint8_t, 20> miner;
    std::unique_ptr<E2ENode> np;
    int baseHeight{0};
    std::vector<std::pair<uint256, bool>> skipSeen;   // (hash, skipValidation) for every ConnectTip entry
    std::vector<std::vector<uint256>> batches;        // every batch MarkBlockAsValid offered the write veto
    std::set<uint256> vetoHashes;                     // a batch naming any of these fails to persist

    E2ENode& N() { return *np; }

    RejRig(const std::string& tag, int H) : baseHeight(H) {
        E2EArrivalPreconditions();
        miner.fill(0x11);
        BOOST_REQUIRE_MESSAGE(!g_chainstate.HasTestOverrides(),
            "no ConnectTip (or any other) test slot may be installed when the rig starts");
        np = std::make_unique<E2ENode>(tag, /*bindGlobalChainstate=*/true);
        N().BuildHonest(H, miner);
        NodeContext& ctx = g_node_context;
        ctx.headers_manager = std::make_unique<CHeadersManager>();
        ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(N().honest));
        // The tip callback of both mains: the headers manager follows every activated tip.
        g_chainstate.RegisterTipUpdateCallback([](const CBlockHeader& header, const uint256& hash) {
            if (!g_node_context.headers_manager) return;
            int indexHeight = -1;
            uint256 indexChainWork;
            if (!g_chainstate.GetBlockHeightAndChainWorkByHash(hash, indexHeight, indexChainWork)) {
                indexHeight = -1;
                indexChainWork = uint256();
            }
            g_node_context.headers_manager->BackfillActivatedAncestors(g_chainstate, header);
            g_node_context.headers_manager->OnBlockActivated(header, hash, indexHeight, indexChainWork);
        });
        InstallSeams();
    }
    ~RejRig() {
        UninstallSeams();
        SetStartupRejudgeSeamsForTest(StartupRejudgeSeams{});
        g_chainstate.SetTestConnectSkipObserver(nullptr);
        g_chainstate.SetTestBlockIndexWriteVeto(nullptr);
    }

    void InstallSeams() {
        g_chainstate.SetTestConnectSkipObserver([this](const CBlockIndex* p, bool skip) {
            skipSeen.emplace_back(p->GetBlockHash(), skip);
        });
        g_chainstate.SetTestBlockIndexWriteVeto([this](const BatchRecords& recs) {
            std::vector<uint256> hs;
            bool allow = true;
            for (const auto& r : recs) {
                hs.push_back(r.first);
                if (vetoHashes.count(r.first)) allow = false;
            }
            batches.push_back(hs);
            return allow;
        });
    }
    void UninstallSeams() {
        g_chainstate.SetTestConnectSkipObserver(nullptr);
        g_chainstate.SetTestBlockIndexWriteVeto(nullptr);
    }
    // The connect rows' proof that nothing but the two observers was ever installed: lift them and ask.
    void RequireNoOverride(const char* what) {
        UninstallSeams();
        BOOST_CHECK_MESSAGE(!g_chainstate.HasTestOverrides(),
            what << ": a test slot other than the rig's two observers is installed, so the connect was not the real one");
        InstallSeams();
    }

    StartupRejudgeReport Run() {
        // G2: the contract appendix says the step runs with no sync coordinator set (it is created after the network). The rows
        // run the real path, so this is a machine check that the path does not need one.
        BOOST_CHECK_MESSAGE(g_node_context.sync_coordinator == nullptr,
            "the rig runs the step with g_node_context.sync_coordinator == nullptr, as the mains do");
        return RejudgeStampedTipChildren(g_node_context, N().db, g_chainstate);
    }

    // ---- blocks ---------------------------------------------------------------------------------------------
    CBlock Child(const CBlockIndex* parent, uint8_t fill, bool badMerkle = false) {
        std::array<uint8_t, 20> m;
        m.fill(fill);
        CBlock b = E2EMakeTaxedBlock(parent->GetBlockHash(), parent->nHeight + 1, m,
                                     GetNextWorkRequired(parent, 1700000000));
        if (badMerkle) {
            b.hashMerkleRoot.data[0] ^= 0x5A;
            b.InvalidateCache();
        }
        return b;
    }
    // Same height and parent, a proof that does not verify: every cheaper commitment is recomputed so the block
    // reaches the VDF gate.
    CBlock ForgedProofChild(const CBlockIndex* parent, uint8_t fill) {
        std::array<uint8_t, 20> m;
        m.fill(fill);
        const int height = parent->nHeight + 1;
        vdf::VDFResult r = ComputeHonest(parent->GetBlockHash(), height, m);
        BOOST_REQUIRE(!r.proof.empty());
        const size_t proofLen = r.proof.size();
        const size_t formSize = proofLen / 2;
        std::vector<uint8_t> fproof(proofLen);
        for (size_t i = 0; i < proofLen; ++i) fproof[i] = static_cast<uint8_t>((i * 7u + 1u) & 0xFF);
        uint256 fout;
        SHA3_256(fproof.data(), formSize, fout.data);
        r.proof = fproof;
        std::memcpy(r.output.data(), fout.data, 32);
        return E2EMakeTaxedBlock(parent->GetBlockHash(), height, m, GetNextWorkRequired(parent, 1700000000), &r);
    }
    // `count` siblings of one parent, in the order the step judges them: ascending VDF output (the chain's own
    // same-height preference). Merkle damage is applied by the caller AFTER this (it does not move the output).
    std::vector<CBlock> Siblings(const CBlockIndex* parent, int count, uint8_t firstFill = 0x30) {
        std::vector<CBlock> v;
        for (int i = 0; i < count; ++i) v.push_back(Child(parent, static_cast<uint8_t>(firstFill + i)));
        std::sort(v.begin(), v.end(), [](const CBlock& a, const CBlock& b) { return HashLessThan(a.vdfOutput, b.vdfOutput); });
        return v;
    }
    static void Damage(CBlock& b) {
        b.hashMerkleRoot.data[0] ^= 0x5A;
        b.InvalidateCache();
    }

    // ---- block index ------------------------------------------------------------------------------------------
    CBlockIndex* Stored(const CBlock& b, CBlockIndex* parent) { return N().Stage(b, parent); }
    CBlockIndex* Stamped(const CBlock& b, CBlockIndex* parent) {
        CBlockIndex* p = N().Stage(b, parent);
        p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
        BOOST_REQUIRE(N().db.WriteBlockIndex(p->GetBlockHash(), *p));
        g_chainstate.InvalidateChainTipsCache();
        BOOST_REQUIRE_MESSAGE(MemStamped(p->GetBlockHash()) && DiskStamped(p->GetBlockHash()),
            "setup: the stamp must be in memory and on disk");
        return p;
    }
    // An index entry and its persisted record with NO bytes stored (a stamp without bytes).
    CBlockIndex* StampedNoBytes(const CBlock& b, CBlockIndex* parent) {
        const uint256 hash = b.GetHash();
        auto idx = std::make_unique<CBlockIndex>(b);
        idx->phashBlock = hash;
        idx->pprev = parent;
        idx->nHeight = parent->nHeight + 1;
        idx->BuildChainWork();
        idx->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
        BOOST_REQUIRE(N().db.WriteBlockIndex(hash, *idx));
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(idx)));
        g_chainstate.InvalidateChainTipsCache();
        BOOST_REQUIRE_MESSAGE(!N().db.BlockExists(hash), "setup: no bytes may be stored for this block");
        return g_chainstate.GetBlockIndex(hash);
    }
    // An index entry with no bytes and no stamp (a header only).
    CBlockIndex* HeaderOnly(const CBlock& b, CBlockIndex* parent) {
        const uint256 hash = b.GetHash();
        auto idx = std::make_unique<CBlockIndex>(b);
        idx->phashBlock = hash;
        idx->pprev = parent;
        idx->nHeight = parent->nHeight + 1;
        idx->BuildChainWork();
        BOOST_REQUIRE(N().db.WriteBlockIndex(hash, *idx));
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(idx)));
        g_chainstate.InvalidateChainTipsCache();
        return g_chainstate.GetBlockIndex(hash);
    }

    bool MemStamped(const uint256& h) {
        const CBlockIndex* p = g_chainstate.GetBlockIndex(h);
        return p != nullptr && (p->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
    }
    uint32_t Disk(const uint256& h) { return E2EPersistedStatus(N(), h); }
    bool DiskStamped(const uint256& h) {
        const uint32_t s = Disk(h);
        return s != 0xFFFFFFFFu && (s & CBlockIndex::BLOCK_FAILED_VALID) != 0;
    }
    bool DiskReadable(const uint256& h) { return Disk(h) != 0xFFFFFFFFu; }

    // ---- what the observers saw ------------------------------------------------------------------------------
    int SkipEntries(const uint256& h) const {
        int n = 0;
        for (const auto& e : skipSeen) if (e.first == h) ++n;
        return n;
    }
    int FullJudgeEntries(const uint256& h) const {   // entries with skipValidation == false
        int n = 0;
        for (const auto& e : skipSeen) if (e.first == h && !e.second) ++n;
        return n;
    }
    bool BatchNames(const uint256& h) const {
        for (const auto& b : batches) for (const auto& x : b) if (x == h) return true;
        return false;
    }

    // ---- the tip and the headers manager ---------------------------------------------------------------------
    uint256 TipHash() { return g_chainstate.GetTip()->GetBlockHash(); }
    int HmBest() { return g_node_context.headers_manager->GetBestHeight(); }
    size_t Mark() { return log.Mark(); }
    size_t Lines(size_t mark, const std::string& needle) { return E2ECountLines(log.Since(mark), needle.c_str()); }
    size_t SummaryLines(size_t mark) { return Lines(mark, std::string(kStartupRejudgeLineTag) + " summary"); }
    size_t CriticalLines(size_t mark) { return Lines(mark, std::string(kStartupRejudgeLineTag) + " CRITICAL"); }
    bool LogNames(size_t mark, const uint256& h) { return log.Since(mark).find(h.GetHex().substr(0, 16)) != std::string::npos; }
};

// The report entry for `h`, or nullptr.
const RejudgeEntry* ReportEntry(const StartupRejudgeReport& r, const uint256& h) {
    for (const auto& e : r.entries) if (e.hash == h) return &e;
    return nullptr;
}
bool ReportHas(const StartupRejudgeReport& r, const uint256& h, RejudgeOutcome o) {
    const RejudgeEntry* e = ReportEntry(r, h);
    return e != nullptr && e->outcome == o;
}

// A memory + disk status snapshot of a set of hashes, for the "no stamp is lost" invariant (A-16).
struct StatusSnapshot {
    std::map<uint256, std::pair<uint32_t, uint32_t>> m;   // hash -> (memory nStatus, persisted nStatus)
    void Take(RejRig& r, const std::vector<uint256>& hashes) {
        m.clear();
        for (const uint256& h : hashes) {
            const CBlockIndex* p = g_chainstate.GetBlockIndex(h);
            m[h] = {p ? p->nStatus : 0xFFFFFFFFu, r.Disk(h)};
        }
    }
};
// No entry off the active tip may have lost a BLOCK_FAILED_VALID stamp it had in `before`, in memory AND on disk;
// `except` are the hashes allowed to differ (a block that connected, a named residual).
void RequireNoStampLost(RejRig& r, const StatusSnapshot& before, const std::set<uint256>& except, const char* what) {
    for (const auto& kv : before.m) {
        if (except.count(kv.first)) continue;
        const CBlockIndex* p = g_chainstate.GetBlockIndex(kv.first);
        const bool memBefore = kv.second.first != 0xFFFFFFFFu && (kv.second.first & CBlockIndex::BLOCK_FAILED_VALID);
        const bool diskBefore = kv.second.second != 0xFFFFFFFFu && (kv.second.second & CBlockIndex::BLOCK_FAILED_VALID);
        if (memBefore) {
            BOOST_CHECK_MESSAGE(p != nullptr && (p->nStatus & CBlockIndex::BLOCK_FAILED_VALID),
                what << ": " << kv.first.GetHex().substr(0, 16) << " lost its stamp in memory");
        }
        if (diskBefore) {
            BOOST_CHECK_MESSAGE(r.DiskStamped(kv.first),
                what << ": " << kv.first.GetHex().substr(0, 16) << " lost its stamp on disk");
        }
    }
}

// Params for the window-rule row: the DilV window rules ON (the rig builds its chain with them off, as DilVParamsFixture
// has them), and no assume-valid band, so the rule judges the block and a refusal is persisted.
struct WindowRulesOn {
    Dilithion::ChainParams* cp;
    int lookback, dfmpAv, tsVal;
    WindowRulesOn() : cp(Dilithion::g_chainParams) {
        lookback = cp->vdfWindowCapLookback;
        dfmpAv = cp->dfmpAssumeValidHeight;
        tsVal = cp->timestampValidationHeight;
        cp->vdfWindowCapLookback = Dilithion::ChainParams::DilV().vdfWindowCapLookback;
        cp->dfmpAssumeValidHeight = 0;
        cp->timestampValidationHeight = 1000000000;   // the rig's blocks share one timestamp: keep the arrival timestamp rule out of this row
    }
    ~WindowRulesOn() {
        cp->vdfWindowCapLookback = lookback;
        cp->dfmpAssumeValidHeight = dfmpAv;
        cp->timestampValidationHeight = tsVal;
    }
};

}  // namespace

// ---------------------------------------------------------------------------------------------------------------------
// RIG CONTROLS (green on every commit): the real connect accepts the honest block and refuses each kind of invalid
// block for the stated reason, so the rows below cannot pass or fail for a reason of the fixture's own.
// ---------------------------------------------------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(startup_rejudge_rig_controls, DilVParamsViolationFixture) {
    // (1) The honest child connects through the real ProcessNewBlock; the observer sees skipValidation == false.
    {
        RejRig r("rej_ctl_honest", 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlock b = r.Child(tip, 0x31);
        const BlockProcessResult res = ProcessNewBlock(g_node_context, r.N().db, /*peer_id=*/-1, b);
        BOOST_CHECK_MESSAGE(res == BlockProcessResult::ACCEPTED ||
                            g_chainstate.GetTip()->GetBlockHash() == b.GetHash(),
            "control: the honest child must be accepted; got " << BlockProcessResultToString(res));
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == b.GetHash(), "control: the honest child is the tip");
        BOOST_CHECK_EQUAL(r.FullJudgeEntries(b.GetHash()), 1);
        BOOST_CHECK_EQUAL(r.SkipEntries(b.GetHash()), 1);
        r.RequireNoOverride("control: honest child");
    }
    // (2) Invalid children, each refused and stamped by the real connect and persisted, for its own reason. Kind 2 is
    //     invalid ONLY under the DilV window rules (cooldown: the miner of the parent again at once); kind 3 is the
    //     same block with the window rules off, which connects, so the refusal of kind 2 is the rule and nothing else.
    struct Case { const char* name; const char* needle; int kind; };
    const Case cases[] = {
        {"bad merkle root", "merkle root mismatch", 0},
        {"failing VDF proof", "VDF proof verification failed", 1},
        {"window rule only", "REJECT_COOLDOWN", 2},
        {"window rule only, rules off", "", 3},
    };
    for (const Case& c : cases) {
        RejRig r(std::string("rej_ctl_") + std::to_string(c.kind), 3);
        std::unique_ptr<WindowRulesOn> window;
        if (c.kind == 2) window = std::make_unique<WindowRulesOn>();
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlock b = c.kind == 0 ? r.Child(tip, 0x32, /*badMerkle=*/true)
                 : c.kind == 1 ? r.ForgedProofChild(tip, 0x33)
                               : r.Child(tip, 0x11);   // the miner of every honest block: cooldown, with the rules on
        CBlockIndex* p = r.N().Stage(b, tip);
        const size_t mark = r.Mark();
        bool reorg = false;
        const bool ok = g_chainstate.ActivateBestChain(p, b, reorg);
        const std::string text = r.log.Since(mark);
        BOOST_TEST_MESSAGE("REJ_CONTROL " << c.name << " ok=" << ok << " status=" << E2EFlags(p->nStatus)
                           << " persisted=" << E2EFlags(r.Disk(b.GetHash())));
        if (c.kind == 3) {
            BOOST_CHECK_MESSAGE(ok && g_chainstate.GetTip() == p, c.name << ": with the rules off the block connects");
            BOOST_CHECK_EQUAL(r.FullJudgeEntries(b.GetHash()), 1);
            continue;
        }
        BOOST_CHECK_MESSAGE(!ok, c.name << ": the real connect must refuse the block");
        BOOST_CHECK_MESSAGE(E2ECountLines(text, c.needle) >= 1, c.name << ": the refusal names its reason (" << c.needle << ")");
        BOOST_CHECK_MESSAGE(r.MemStamped(b.GetHash()), c.name << ": stamped in memory");
        BOOST_CHECK_MESSAGE(r.DiskStamped(b.GetHash()), c.name << ": stamped on disk");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, c.name << ": the tip did not move");
        BOOST_CHECK_EQUAL(r.FullJudgeEntries(b.GetHash()), 1);
    }
}

// A block of a given kind for the rows that need "an invalid child" (C5c-1: a bad merkle root is NOT one, since ProcessNewBlock
// refuses and evicts such a body before ConnectTip, see startup_rejudge_evicted): 1 failing VDF proof,
// 2 invalid ONLY under the window rules (cooldown; the caller turns the rules on AFTER the rig is built).
static CBlock RejInvalidChild(RejRig& r, CBlockIndex* tip, int kind) {
    return kind == 0 ? r.ForgedProofChild(tip, 0x32)
         : kind == 1 ? r.ForgedProofChild(tip, 0x33)
                     : r.Child(tip, 0x11);
}
static const char* RejInvalidNeedle(int kind) {
    return kind == 0 ? "merkle root mismatch" : kind == 1 ? "VDF proof verification failed" : "REJECT_COOLDOWN";
}
// `count` children of one parent whose proofs do not verify, in the order the step judges them: ascending ACTUAL VDF output.
static std::vector<CBlock> RejForgedSiblings(RejRig& r, const CBlockIndex* parent, int count, uint8_t firstFill) {
    std::vector<CBlock> v;
    for (int i = 0; i < count; ++i) v.push_back(r.ForgedProofChild(parent, static_cast<uint8_t>(firstFill + i)));
    // the forged proofs share one output (the rig forges it from a fixed byte pattern), so ties fall to ascending hash, as the step does
    std::sort(v.begin(), v.end(), [](const CBlock& a, const CBlock& b) {
        if (HashLessThan(a.vdfOutput, b.vdfOutput)) return true;
        if (HashLessThan(b.vdfOutput, a.vdfOutput)) return false;
        return HashLessThan(a.GetHash(), b.GetHash());
    });
    return v;
}
// One honest and one forged-proof child of `parent`, returned in judging order (by their actual VDF outputs): the
// forged one first when `firstInvalid`, else the honest one first. Fills are stepped until the order comes out as asked.
static std::vector<CBlock> RejPair(RejRig& r, const CBlockIndex* parent, bool firstInvalid, uint8_t fill) {
    for (int i = 0; i < 60; ++i) {
        CBlock good = r.Child(parent, static_cast<uint8_t>(fill + 2 * i));
        CBlock bad = r.ForgedProofChild(parent, static_cast<uint8_t>(fill + 2 * i + 1));
        const bool goodFirst = HashLessThan(good.vdfOutput, bad.vdfOutput);
        if (goodFirst != firstInvalid) {
            return firstInvalid ? std::vector<CBlock>{bad, good} : std::vector<CBlock>{good, bad};
        }
    }
    BOOST_FAIL("RejPair: could not obtain the asked order");
    return {};
}

// ---------------------------------------------------------------------------------------------------------------------
// A-13: a stamped child of the tip that is valid under the current rules connects. RED at C5 step (b).
// ---------------------------------------------------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(startup_rejudge_valid_child_connects, DilVParamsViolationFixture) {
    RejRig r("rej_a13", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    CBlock b = r.Child(tip, 0x31);
    const uint256 h = b.GetHash();
    CBlockIndex* c = r.Stamped(b, tip);
    BOOST_REQUIRE_EQUAL(r.HmBest(), 3);
    BOOST_REQUIRE(g_chainstate.GetTip() == tip);

    const size_t mark = r.Mark();
    const StartupRejudgeReport rep = r.Run();

    BOOST_CHECK_MESSAGE(!r.MemStamped(h), "A-13: the stamp is cleared in memory");
    BOOST_CHECK_MESSAGE(r.DiskReadable(h) && !r.DiskStamped(h), "A-13: the stamp is cleared on disk");
    BOOST_CHECK_MESSAGE(r.FullJudgeEntries(h) == 1 && r.SkipEntries(h) == 1,
        "A-13: the connect observer saw (H+1, skipValidation=false) exactly once; entries=" << r.SkipEntries(h));
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == c && g_chainstate.GetHeight() == 4, "A-13: the tip is H+1");
    BOOST_CHECK_EQUAL(rep.connected, 1);
    BOOST_CHECK_MESSAGE(ReportHas(rep, h, RejudgeOutcome::CONNECTED), "A-13: the report names the block as connected");
    BOOST_CHECK_MESSAGE(r.HmBest() == 4, "A-13: the tip callback fired: the headers manager best height is H+1; got " << r.HmBest());
    BOOST_CHECK_EQUAL(r.SummaryLines(mark), 1u);
    r.RequireNoOverride("A-13");
}

// ---------------------------------------------------------------------------------------------------------------------
// A-14: a child that is invalid under the current rules is refused by the full connect and stamped again, three ways;
// and nothing remembers a previous call. RED at C5 step (b).
// ---------------------------------------------------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(startup_rejudge_invalid_child_restamped, DilVParamsViolationFixture) {
    for (int kind = 1; kind < 3; ++kind) {   // C5c-1: kind 0 (bad merkle root) is the evicted row
        RejRig r("rej_a14_" + std::to_string(kind), 3);
        std::unique_ptr<WindowRulesOn> window;
        if (kind == 2) window = std::make_unique<WindowRulesOn>();   // the rules the stamp predates are now on
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlock b = RejInvalidChild(r, tip, kind);
        const uint256 h = b.GetHash();
        r.Stamped(b, tip);

        const size_t mark = r.Mark();
        const StartupRejudgeReport rep = r.Run();
        const std::string what = "A-14 case " + std::to_string(kind);

        BOOST_CHECK_MESSAGE(r.FullJudgeEntries(h) == 1,
            what << ": the full connect judged the block once; entries=" << r.FullJudgeEntries(h));
        BOOST_CHECK_MESSAGE(E2ECountLines(r.log.Since(mark), RejInvalidNeedle(kind)) >= 1,
            what << ": the refusal names its reason (" << RejInvalidNeedle(kind) << ")");
        BOOST_CHECK_MESSAGE(r.MemStamped(h), what << ": stamped again in memory");
        BOOST_CHECK_MESSAGE(r.DiskStamped(h), what << ": stamped again on disk (read back)");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, what << ": the tip did not move");
        BOOST_CHECK_EQUAL(rep.restamped, 1);
        BOOST_CHECK_EQUAL(rep.connected, 0);
        BOOST_CHECK_MESSAGE(ReportHas(rep, h, RejudgeOutcome::RESTAMPED), what << ": the report names the block as re-stamped");
        BOOST_CHECK_EQUAL(r.SummaryLines(mark), 1u);
        r.RequireNoOverride(what.c_str());
    }
}

BOOST_FIXTURE_TEST_CASE(startup_rejudge_no_once_bit, DilVParamsViolationFixture) {
    RejRig r("rej_a14_once", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    CBlock b = r.ForgedProofChild(tip, 0x33);
    const uint256 h = b.GetHash();
    r.Stamped(b, tip);
    const StartupRejudgeReport r1 = r.Run();
    const StartupRejudgeReport r2 = r.Run();
    BOOST_CHECK_EQUAL(r1.restamped, 1);
    BOOST_CHECK_MESSAGE(r2.restamped == 1,
        "A-14: a second call in the same process judges the block again (no once-bit); restamped=" << r2.restamped);
    BOOST_CHECK_MESSAGE(r.FullJudgeEntries(h) == 2, "A-14: two full judgements; got " << r.FullJudgeEntries(h));
    BOOST_CHECK_MESSAGE(r.MemStamped(h) && r.DiskStamped(h), "A-14: stamped again after the second call");
}

// ---------------------------------------------------------------------------------------------------------------------
// A-15: what the step never clears, and the two bounds. Each case also carries one real candidate (a valid stamped
// child) so that a step that does nothing cannot pass it. RED at C5 step (b).
// ---------------------------------------------------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(startup_rejudge_scope_guards, DilVParamsViolationFixture) {
    // (1) a stamped block whose parent is not the tip (a side branch)
    {
        RejRig r("rej_a15_1", 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlockIndex* back = r.N().honest[2];
        CBlock sb = r.Child(back, 0x40);
        CBlockIndex* S = r.Stored(sb, back);
        CBlock xb = r.Child(S, 0x41);
        const uint256 hx = xb.GetHash();
        r.Stamped(xb, S);
        CBlock vb = r.Child(tip, 0x42);
        CBlockIndex* V = r.Stamped(vb, tip);
        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == V && rep.connected == 1, "A-15 (1): the real candidate connected");
        BOOST_CHECK_MESSAGE(r.MemStamped(hx) && r.DiskStamped(hx), "A-15 (1): the side-branch stamp is untouched in memory and on disk");
        BOOST_CHECK_MESSAGE(r.SkipEntries(hx) == 0 && !r.BatchNames(hx), "A-15 (1): the side-branch block was never cleared nor judged");
    }
    // (2) a stamped child with no bytes: the stamp stays and a line names the hash
    {
        RejRig r("rej_a15_2", 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        std::vector<CBlock> sib = r.Siblings(tip, 2, 0x50);
        const uint256 hn = sib[0].GetHash();
        r.StampedNoBytes(sib[0], tip);                  // first in order: the step meets it before the real candidate
        CBlockIndex* V = r.Stamped(sib[1], tip);
        const size_t mark = r.Mark();
        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == V && rep.connected == 1, "A-15 (2): the real candidate connected");
        BOOST_CHECK_EQUAL(rep.bytes_absent, 1);
        BOOST_CHECK_MESSAGE(ReportHas(rep, hn, RejudgeOutcome::BYTES_ABSENT), "A-15 (2): the report names the block as bytes-absent");
        BOOST_CHECK_MESSAGE(r.LogNames(mark, hn), "A-15 (2): a line names the hash of the block with no bytes");
        BOOST_CHECK_MESSAGE(r.MemStamped(hn) && r.DiskStamped(hn), "A-15 (2): the stamp stays in memory and on disk");
        BOOST_CHECK_MESSAGE(r.SkipEntries(hn) == 0 && !r.BatchNames(hn), "A-15 (2): never cleared nor judged");
    }
    // (3) a FAILED_CHILD-only child is derived state, not a verdict: not a candidate
    {
        RejRig r("rej_a15_3", 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        std::vector<CBlock> sib = r.Siblings(tip, 2, 0x58);
        const uint256 hf = sib[0].GetHash();
        CBlockIndex* F = r.Stored(sib[0], tip);
        F->nStatus |= CBlockIndex::BLOCK_FAILED_CHILD;
        g_chainstate.InvalidateChainTipsCache();
        const uint32_t fBefore = F->nStatus;
        CBlockIndex* V = r.Stamped(sib[1], tip);
        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == V && rep.connected == 1, "A-15 (3): the real candidate connected");
        BOOST_CHECK_MESSAGE(!r.BatchNames(hf) && r.SkipEntries(hf) == 0, "A-15 (3): ReconsiderBlockImpl was never called for the FAILED_CHILD-only block");
        BOOST_CHECK_MESSAGE(F->nStatus == fBefore, "A-15 (3): its status is unchanged");
    }
    // (4) unstamped children are untouched
    {
        RejRig r("rej_a15_4", 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        std::vector<CBlock> sib = r.Siblings(tip, 2, 0x5C);
        const uint256 hu = sib[0].GetHash();
        CBlockIndex* U = r.Stored(sib[0], tip);
        const uint32_t uBefore = U->nStatus;
        CBlockIndex* V = r.Stamped(sib[1], tip);
        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == V && rep.connected == 1, "A-15 (4): the real candidate connected");
        BOOST_CHECK_MESSAGE(r.SkipEntries(hu) == 0 && !r.BatchNames(hu), "A-15 (4): the unstamped child was never offered to the connect nor cleared");
        BOOST_CHECK_MESSAGE(U->nStatus == uBefore, "A-15 (4): its status is unchanged");
    }
    // (5) six stamped siblings, all invalid: the first four in order are judged and stamped again, two are never cleared
    {
        RejRig r("rej_a15_5", 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        std::vector<CBlock> sib = RejForgedSiblings(r, tip, 6, 0x60);
        std::vector<uint256> hs;
        for (CBlock& b : sib) { hs.push_back(b.GetHash()); r.Stamped(b, tip); }
        const size_t mark = r.Mark();
        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_EQUAL(rep.restamped, 4);
        BOOST_CHECK_EQUAL(rep.left_stamped, 2);
        BOOST_CHECK_EQUAL(rep.connected, 0);
        BOOST_CHECK_EQUAL(rep.rounds, 1);
        for (int i = 0; i < 6; ++i) {
            const bool judged = i < 4;
            BOOST_CHECK_MESSAGE(r.MemStamped(hs[i]) && r.DiskStamped(hs[i]), "A-15 (5): sibling " << i << " carries its stamp in memory and on disk");
            if (judged) {
                BOOST_CHECK_MESSAGE(r.FullJudgeEntries(hs[i]) == 1 && ReportHas(rep, hs[i], RejudgeOutcome::RESTAMPED),
                    "A-15 (5): sibling " << i << " (within the bound) was judged once and stamped again");
            } else {
                BOOST_CHECK_MESSAGE(r.SkipEntries(hs[i]) == 0 && !r.BatchNames(hs[i]) && ReportHas(rep, hs[i], RejudgeOutcome::LEFT_STAMPED),
                    "A-15 (5): sibling " << i << " (beyond the bound) was never cleared and is reported left-stamped");
            }
        }
        BOOST_CHECK_EQUAL(r.SummaryLines(mark), 1u);
    }
    // (6) nine stamped valid blocks in a chain above the tip: eight connect (the round bound), the ninth stays stamped
    {
        RejRig r("rej_a15_6", 3);
        CBlockIndex* parent = g_chainstate.GetTip();
        std::vector<CBlockIndex*> ps;
        std::vector<uint256> hs;
        for (int i = 0; i < 9; ++i) {
            CBlock b = r.Child(parent, static_cast<uint8_t>(0x70 + i));
            hs.push_back(b.GetHash());
            parent = r.Stamped(b, parent);
            ps.push_back(parent);
        }
        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_EQUAL(rep.connected, 8);
        BOOST_CHECK_EQUAL(rep.rounds, 8);
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == ps[7] && g_chainstate.GetHeight() == 3 + 8, "A-15 (6): the tip is H+8");
        BOOST_CHECK_MESSAGE(r.MemStamped(hs[8]) && r.DiskStamped(hs[8]), "A-15 (6): the ninth stays stamped in memory and on disk");
        BOOST_CHECK_MESSAGE(r.SkipEntries(hs[8]) == 0 && !r.BatchNames(hs[8]), "A-15 (6): the ninth was never cleared nor judged");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// A-16: the invariant after every outcome: no entry off the active tip has lost a stamp it had before the step, in
// memory AND as read back from disk (the block that connected, and the named residual, excepted). RED at step (b).
// ---------------------------------------------------------------------------------------------------------------------
static std::vector<uint256> RejAllHashes(RejRig& r, const std::vector<uint256>& extra) {
    std::vector<uint256> v;
    for (CBlockIndex* p : r.N().honest) v.push_back(p->GetBlockHash());
    for (const uint256& h : extra) v.push_back(h);
    return v;
}

BOOST_FIXTURE_TEST_CASE(startup_rejudge_invariant_all_outcomes, DilVParamsViolationFixture) {
    // (1) the clear is not persisted (the write veto fails the batch naming A): the stamp is kept, the next
    // candidate is judged, and with the veto lifted a second call clears and judges A
    {
        RejRig r("rej_a16_1", 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        std::vector<CBlock> sib = RejPair(r, tip, false, 0x80);
        const uint256 hA = sib[0].GetHash(), hB = sib[1].GetHash();
        CBlockIndex* A = r.Stamped(sib[0], tip);
        r.Stamped(sib[1], tip);
        StatusSnapshot before;
        before.Take(r, RejAllHashes(r, {hA, hB}));
        r.vetoHashes = {hA};
        const size_t mark = r.Mark();
        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_EQUAL(rep.persist_failed, 1);
        BOOST_CHECK_MESSAGE(ReportHas(rep, hA, RejudgeOutcome::PERSIST_FAILED), "A-16 (1): A is reported persist-failed");
        BOOST_CHECK_MESSAGE(r.MemStamped(hA) && r.DiskStamped(hA), "A-16 (1): A keeps its stamp in memory and on disk");
        BOOST_CHECK_MESSAGE(r.CriticalLines(mark) >= 1 && r.LogNames(mark, hA), "A-16 (1): a CRITICAL line names A");
        BOOST_CHECK_MESSAGE(r.FullJudgeEntries(hB) == 1 && rep.restamped == 1, "A-16 (1): the next candidate (B) was judged and stamped again");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, "A-16 (1): the tip did not move");
        RequireNoStampLost(r, before, {}, "A-16 (1) first call");
        r.vetoHashes.clear();
        r.batches.clear();
        r.skipSeen.clear();
        const StartupRejudgeReport rep2 = r.Run();
        BOOST_CHECK_MESSAGE(ReportHas(rep2, hA, RejudgeOutcome::CONNECTED) && g_chainstate.GetTip() == A,
            "A-16 (1): with the veto lifted a second call clears and judges A, and A connects");
        RequireNoStampLost(r, before, {hA}, "A-16 (1) second call");
    }
    // (2) no verdict (the UTXO set detached): the stamp is written back, the step ends, B is never cleared
    // (3) the bytes cannot be read after the clear: the same
    // (4) the write-back fails: CRITICAL, the step ends, memory stamped, disk read back UNSTAMPED (the named residual)
    // (5) stored descendants carry FAILED_CHILD again, and their disk records match the snapshot
    for (int variant = 2; variant <= 5; ++variant) {
        const std::string what = "A-16 (" + std::to_string(variant) + ")";
        RejRig r("rej_a16_" + std::to_string(variant), 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        std::vector<CBlock> sib = r.Siblings(tip, 2, static_cast<uint8_t>(0x90 + variant * 4));
        const uint256 hA = sib[0].GetHash(), hB = sib[1].GetHash();
        CBlockIndex* A = r.Stamped(sib[0], tip);
        r.Stamped(sib[1], tip);
        std::vector<uint256> extra{hA, hB};
        if (variant == 5) {
            CBlock b2 = r.Child(A, 0xB1);
            CBlockIndex* A2 = r.Stored(b2, A);
            CBlock b3 = r.Child(A2, 0xB2);
            CBlockIndex* A3 = r.Stored(b3, A2);
            for (CBlockIndex* d : {A2, A3}) {
                d->nStatus |= CBlockIndex::BLOCK_FAILED_CHILD;
                BOOST_REQUIRE(r.N().db.WriteBlockIndex(d->GetBlockHash(), *d));
                extra.push_back(d->GetBlockHash());
            }
            g_chainstate.InvalidateChainTipsCache();
        }
        StatusSnapshot before;
        before.Take(r, RejAllHashes(r, extra));

        CBlockchainDB& db = r.N().db;
        StartupRejudgeSeams seams;
        if (variant == 3 || variant == 4 || variant == 5)
            seams.readBlock = [&db, hA](const uint256& h, CBlock& out) { return h == hA ? false : db.ReadBlock(h, out); };
        if (variant == 4)
            seams.writeBatch = [](const BatchRecords&) { return false; };
        SetStartupRejudgeSeamsForTest(seams);
        const bool savedAllowNoUtxo = CChainState::TestAllowConnectWithoutUTXOSet();   // the suite fixture opts in process-wide; this row needs the real refusal
        if (variant == 2) { CChainState::SetTestAllowConnectWithoutUTXOSet(false); g_chainstate.SetUTXOSet(nullptr); }
        const size_t mark = r.Mark();
        const StartupRejudgeReport rep = r.Run();
        if (variant == 2) { g_chainstate.SetUTXOSet(&r.N().utxo); CChainState::SetTestAllowConnectWithoutUTXOSet(savedAllowNoUtxo); }
        SetStartupRejudgeSeamsForTest(StartupRejudgeSeams{});

        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, what << ": the tip did not move");
        BOOST_CHECK_MESSAGE(!r.BatchNames(hB) && r.SkipEntries(hB) == 0 && rep.rounds <= 1,
            what << ": the step ended: B was never cleared nor judged and no further round ran");
        BOOST_CHECK_MESSAGE(r.MemStamped(hA), what << ": A is stamped in memory");
        if (variant == 4) {
            BOOST_CHECK_EQUAL(rep.writeback_failed, 1);
            BOOST_CHECK_EQUAL(rep.no_verdict, 1);
            BOOST_CHECK_MESSAGE(r.CriticalLines(mark) >= 1 && r.LogNames(mark, hA), what << ": a CRITICAL line names A");
            BOOST_CHECK_MESSAGE(r.DiskReadable(hA) && !r.DiskStamped(hA),
                what << ": the named residual: A is stamped in memory and read back UNSTAMPED from disk");
            RequireNoStampLost(r, before, {hA}, what.c_str());
        } else {
            BOOST_CHECK_EQUAL(rep.no_verdict, 1);
            BOOST_CHECK_EQUAL(rep.writeback, 1);
            BOOST_CHECK_MESSAGE(ReportHas(rep, hA, RejudgeOutcome::NO_VERDICT), what << ": A is reported no-verdict");
            BOOST_CHECK_MESSAGE(r.DiskStamped(hA), what << ": the stamp is written back on disk");
            BOOST_CHECK_EQUAL(r.SummaryLines(mark), 1u);
            RequireNoStampLost(r, before, {}, what.c_str());
        }
        if (variant == 5) {
            for (size_t i = 2; i < extra.size(); ++i) {
                const CBlockIndex* d = g_chainstate.GetBlockIndex(extra[i]);
                BOOST_CHECK_MESSAGE(d != nullptr && (d->nStatus & CBlockIndex::BLOCK_FAILED_CHILD),
                    what << ": descendant " << (i - 1) << " carries FAILED_CHILD in memory again");
                BOOST_CHECK_MESSAGE(r.Disk(extra[i]) == before.m[extra[i]].second,
                    what << ": descendant " << (i - 1) << "'s disk record matches the record before the step");
            }
            BOOST_CHECK_MESSAGE(r.Disk(hA) == before.m[hA].second, what << ": A's disk record matches the record before the step");
        }
    }
}

// A no-verdict outcome ends the step: nothing after it is cleared, however many candidates are waiting.
BOOST_FIXTURE_TEST_CASE(startup_rejudge_no_verdict_ends_step, DilVParamsViolationFixture) {
    RejRig r("rej_a16_end", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    std::vector<CBlock> sib = r.Siblings(tip, 3, 0xC0);
    const uint256 hA = sib[0].GetHash(), hB = sib[1].GetHash(), hC = sib[2].GetHash();
    r.Stamped(sib[0], tip);
    r.Stamped(sib[1], tip);
    r.Stamped(sib[2], tip);
    CBlockchainDB& db = r.N().db;
    StartupRejudgeSeams seams;
    seams.readBlock = [&db, hA](const uint256& h, CBlock& out) { return h == hA ? false : db.ReadBlock(h, out); };
    SetStartupRejudgeSeamsForTest(seams);
    const StartupRejudgeReport rep = r.Run();
    SetStartupRejudgeSeamsForTest(StartupRejudgeSeams{});
    BOOST_CHECK_EQUAL(rep.no_verdict, 1);
    BOOST_CHECK_EQUAL(rep.rounds, 1);
    BOOST_CHECK_MESSAGE(r.MemStamped(hA) && r.DiskStamped(hA), "A-16: the cleared block is stamped again in memory and on disk");
    for (const uint256& h : {hB, hC}) {
        BOOST_CHECK_MESSAGE(r.MemStamped(h) && r.DiskStamped(h), "A-16: a later sibling keeps its stamp");
        BOOST_CHECK_MESSAGE(!r.BatchNames(h) && r.SkipEntries(h) == 0, "A-16: a later sibling was never cleared nor judged");
    }
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, "A-16: the tip did not move");
}

// ---------------------------------------------------------------------------------------------------------------------
// C5c-1: a stored body that does not commit to its header is refused at arrival and dropped by the re-feed protocol
// (ProcessNewBlock -> EvictFailingReFeed). Outcome `evicted`: no write-back (a stamp put back would be inherited by the
// honest body), the next candidate is still judged. The control: an eviction that does not happen is `no verdict`.
// ---------------------------------------------------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(startup_rejudge_evicted, DilVParamsViolationFixture) {
    RejRig r("rej_c5c_evict", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    std::vector<CBlock> sib = r.Siblings(tip, 2, 0xE0);
    RejRig::Damage(sib[0]);                       // the output, and so the order, does not move
    const uint256 hA = sib[0].GetHash(), hB = sib[1].GetHash();
    r.Stamped(sib[0], tip);
    CBlockIndex* B = r.Stamped(sib[1], tip);
    const size_t mark = r.Mark();
    const StartupRejudgeReport rep = r.Run();

    BOOST_CHECK_EQUAL(rep.evicted, 1);
    BOOST_CHECK_EQUAL(rep.no_verdict, 0);
    BOOST_CHECK_EQUAL(rep.writeback, 0);
    BOOST_REQUIRE_MESSAGE(rep.entries.size() >= 2, "C5c-1: entries=" << rep.entries.size());
    BOOST_CHECK_MESSAGE(rep.entries[0].hash == hA && rep.entries[0].outcome == RejudgeOutcome::EVICTED, "C5c-1: A is reported evicted");
    BOOST_CHECK_MESSAGE(!r.MemStamped(hA) && !r.DiskStamped(hA), "C5c-1: no stamp after the step, in memory or on disk");
    const CBlockIndex* pA = g_chainstate.GetBlockIndex(hA);
    BOOST_REQUIRE(pA != nullptr);
    BOOST_CHECK_MESSAGE(!(pA->nStatus & CBlockIndex::BLOCK_HAVE_DATA), "C5c-1: the entry has no BLOCK_HAVE_DATA in memory");
    BOOST_CHECK_MESSAGE(r.DiskReadable(hA) && !(r.Disk(hA) & CBlockIndex::BLOCK_HAVE_DATA), "C5c-1: the record has no BLOCK_HAVE_DATA on disk");
    BOOST_CHECK_MESSAGE(!r.N().db.BlockExists(hA), "C5c-1: the bytes are gone");
    BOOST_CHECK_MESSAGE(r.FullJudgeEntries(hA) == 0, "C5c-1: the connect never saw A");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == B && ReportHas(rep, hB, RejudgeOutcome::CONNECTED), "C5c-1: the next candidate is still judged and connects");
    BOOST_CHECK_EQUAL(rep.connected, 1);
    BOOST_CHECK_EQUAL(r.SummaryLines(mark), 1u);
}

// Control: the eviction does not happen (the stored bytes differ from the failing arrival, so ProcessNewBlock leaves them
// and the index alone). The cleared block has data, no stamp, no tip: `no verdict`, the stamp is written back, the step ends.
// (No seam reaches the eviction's own index write; this is the same state shape that a failed eviction leaves.)
BOOST_FIXTURE_TEST_CASE(startup_rejudge_evicted_control_not_evicted, DilVParamsViolationFixture) {
    RejRig r("rej_c5c_noevict", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    std::vector<CBlock> sib = r.Siblings(tip, 2, 0xE8);
    const uint256 hA = sib[0].GetHash(), hB = sib[1].GetHash();
    r.Stamped(sib[0], tip);
    r.Stamped(sib[1], tip);
    CBlockchainDB& db = r.N().db;
    StartupRejudgeSeams seams;
    seams.readBlock = [&db, hA](const uint256& h, CBlock& out) {
        const bool ok = db.ReadBlock(h, out);
        if (ok && h == hA) { out.hashMerkleRoot.data[0] ^= 0x5A; out.InvalidateCache(); }
        return ok;
    };
    SetStartupRejudgeSeamsForTest(seams);
    const StartupRejudgeReport rep = r.Run();
    SetStartupRejudgeSeamsForTest(StartupRejudgeSeams{});

    BOOST_CHECK_EQUAL(rep.evicted, 0);
    BOOST_CHECK_EQUAL(rep.no_verdict, 1);
    BOOST_CHECK_EQUAL(rep.writeback, 1);
    BOOST_CHECK_MESSAGE(ReportHas(rep, hA, RejudgeOutcome::NO_VERDICT), "C5c-1 control: A is reported no-verdict");
    BOOST_CHECK_MESSAGE(r.MemStamped(hA) && r.DiskStamped(hA), "C5c-1 control: the stamp is written back in memory and on disk");
    BOOST_CHECK_MESSAGE(db.BlockExists(hA), "C5c-1 control: the bytes are still stored");
    BOOST_CHECK_MESSAGE(r.MemStamped(hB) && !r.BatchNames(hB) && g_chainstate.GetTip() == tip, "C5c-1 control: the step ended; B was never cleared");
}

// ---------------------------------------------------------------------------------------------------------------------
// A-21: Case 2 only, no sibling relaxation. RED at C5 step (b).
// ---------------------------------------------------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(startup_rejudge_second_sibling_stays_stamped, DilVParamsViolationFixture) {
    RejRig r("rej_a21", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    std::vector<CBlock> sib = r.Siblings(tip, 2, 0xD0);
    const uint256 hA = sib[0].GetHash(), hB = sib[1].GetHash();
    CBlockIndex* A = r.Stamped(sib[0], tip);
    r.Stamped(sib[1], tip);

    const StartupRejudgeReport rep = r.Run();
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == A, "A-21: A (first in order) connected");
    BOOST_CHECK_MESSAGE(r.FullJudgeEntries(hA) == 1, "A-21: A was judged by the full connect");
    BOOST_CHECK_MESSAGE(r.MemStamped(hB), "A-21: B still carries BLOCK_FAILED_VALID in memory");
    BOOST_CHECK_MESSAGE(r.DiskStamped(hB), "A-21: B still carries BLOCK_FAILED_VALID as read back from disk");
    BOOST_CHECK_MESSAGE(!r.BatchNames(hB), "A-21: ReconsiderBlockImpl was never called for B (no record batch names it)");
    BOOST_CHECK_MESSAGE(r.SkipEntries(hB) == 0, "A-21: B was never handed to the connect");
    BOOST_CHECK_EQUAL(rep.connected, 1);
    BOOST_CHECK_EQUAL(rep.left_stamped, 1);
    BOOST_CHECK_MESSAGE(ReportHas(rep, hB, RejudgeOutcome::LEFT_STAMPED), "A-21: B is named as left-stamped");

    const StartupRejudgeReport rep2 = r.Run();
    BOOST_CHECK_MESSAGE(ReportEntry(rep2, hB) == nullptr, "A-21: a second call finds no candidate for B (its parent is not the tip)");
    BOOST_CHECK_MESSAGE(r.MemStamped(hB) && r.DiskStamped(hB), "A-21: B is still stamped after the second call");
    BOOST_CHECK_MESSAGE(r.SkipEntries(hB) == 0 && !r.BatchNames(hB), "A-21: B was never offered to the connect nor cleared by the second call");
    r.RequireNoOverride("A-21");
}

// ---------------------------------------------------------------------------------------------------------------------
// A-17: LDN's shape, and the sibling orders. RED at C5 step (b), except the rig control.
// ---------------------------------------------------------------------------------------------------------------------
namespace {
// The IBD side of A-17: a coordinator over g_chainstate with a headers manager that knows the whole chain, one peer
// that has it, and the block database as the re-feed source. No network: FetchBlocks queues a GETDATA on a socketless
// node and re-feeds every stored block whose parent is connected through the real ProcessNewBlock.
struct LdnIbd {
    static constexpr int kPeer = 91;
    RejRig& r;
    std::unique_ptr<CBlockTracker> savedTracker;
    std::unique_ptr<CNetMessageProcessor> proc;
    std::unique_ptr<CNode> node;
    std::unique_ptr<CIbdCoordinator> coord;
    LdnIbd(RejRig& rig, const std::vector<CBlockIndex*>& chain, int peerHeight) : r(rig) {
        NodeContext& ctx = g_node_context;
        BOOST_REQUIRE(ctx.headers_manager);
        savedTracker = std::move(ctx.block_tracker);
        ctx.block_tracker = std::make_unique<CBlockTracker>();
        ctx.block_tracker->FreezeClockForTest();
        ctx.peer_manager = std::make_unique<CPeerManager>("");
        ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
        ctx.orphan_manager = std::make_unique<COrphanManager>();
        ctx.connman = std::make_unique<CConnman>();
        proc = std::make_unique<CNetMessageProcessor>(*ctx.peer_manager);
        ctx.message_processor = proc.get();
        ctx.blockchain_db = &r.N().db;
        ctx.headers_manager->BulkLoadHeaders(ActiveHeaders(chain));
        NetProtocol::CAddress addr;
        addr.SetIPv4(0x0A010291u);
        addr.port = 19444;
        node = std::make_unique<CNode>(kPeer, addr, /*inbound=*/true);
        node->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
        BOOST_REQUIRE(ctx.peer_manager->RegisterNode(kPeer, node.get(), addr, /*inbound=*/true));
        auto p = ctx.peer_manager->GetPeer(kPeer);
        BOOST_REQUIRE(p != nullptr);
        p->best_known_height = peerHeight;
        CNode* c = NethAddNode(*ctx.connman, kPeer);
        BOOST_REQUIRE(c != nullptr);
        c->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
        coord = std::make_unique<CIbdCoordinator>(g_chainstate, ctx);
    }
    ~LdnIbd() {
        NodeContext& ctx = g_node_context;
        coord.reset();
        if (ctx.peer_manager) ctx.peer_manager->RemoveNode(kPeer);
        ctx.message_processor = nullptr;
        ctx.connman.reset();
        ctx.blockchain_db = nullptr;
        ctx.block_tracker = std::move(savedTracker);
    }
    // FetchBlocks passes until the tip reaches `target` or `maxPasses` have run; the number of passes is returned.
    // Before each pass the peer's in-flight marks are withdrawn: the re-feed of a stored block asks the peer for a
    // missing PARENT by hash and leaves a mark at that height, and on a running node Tick's RetryTimeoutsAndStalls
    // clears it after its timeout. This rig has no Tick and a frozen tracker clock, so the withdrawal stands for that
    // timeout; without it the re-feed stops at the first mark (the control below prints both).
    int PassesTo(int target, int maxPasses, bool withdrawMarks = true) {
        int passes = 0;
        while (passes < maxPasses && g_chainstate.GetHeight() < target) {
            if (withdrawMarks) (void)g_node_context.block_tracker->WithdrawAll(kPeer);
            (void)PollGapTestAccess::FetchBlocks(*coord);
            ++passes;
        }
        return passes;
    }
};

// Chain 0..3, H+1 (stamped or not), H+2..H+5 stored unstamped above it: LDN's shape.
struct LdnShape {
    std::vector<CBlockIndex*> chain;     // honest 0..H, then H+1..H+5
    std::vector<uint256> hashes;         // H+1..H+5
    std::vector<CBlock> blocks;          // H+1..H+5
    CBlockIndex* p1{nullptr};
    CBlockIndex* p5{nullptr};
    LdnShape(RejRig& r, bool stampFirst) {
        CBlockIndex* parent = g_chainstate.GetTip();
        chain = r.N().honest;
        for (int i = 1; i <= 5; ++i) {
            CBlock b = r.Child(parent, static_cast<uint8_t>(0xE0 + i));
            hashes.push_back(b.GetHash());
            blocks.push_back(b);
            parent = (i == 1 && stampFirst) ? r.Stamped(b, parent) : r.Stored(b, parent);
            chain.push_back(parent);
            if (i == 1) p1 = parent;
        }
        p5 = parent;
    }
};
}  // namespace

// CONTROL (green): the state the step leaves LDN's node in (H+1 connected, H+2..H+5 stored) recovers through the IBD
// re-feed alone, so the passes of the row below measure the step and not the rig. H+1 is connected here by the
// ordinary ActivateBestChain on an UNSTAMPED block, standing in for the step's own connect.
BOOST_FIXTURE_TEST_CASE(startup_rejudge_ldn_rig_control, DilVParamsViolationFixture) {
    RejRig r("rej_a17_ctl", 3);
    LdnShape s(r, /*stampFirst=*/false);
    bool reorg = false;
    BOOST_REQUIRE(g_chainstate.ActivateBestChain(s.p1, s.blocks[0], reorg));
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 4);
    LdnIbd ibd(r, s.chain, 3 + 5);
    const int passes = ibd.PassesTo(3 + 5, 8);
    BOOST_TEST_MESSAGE("REJ_CONTROL ldn rig (frozen clock, marks withdrawn) passes=" << passes << " height=" << g_chainstate.GetHeight());
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 3 + 5 && g_chainstate.GetTip() == s.p5,
        "control: the IBD re-feed brings the rest of an LDN-shaped chain to H+5 on this rig; height=" << g_chainstate.GetHeight());
    BOOST_CHECK_MESSAGE(passes <= 4, "control: within four passes; passes=" << passes);
    BOOST_CHECK_MESSAGE(r.FullJudgeEntries(s.p5->GetBlockHash()) == 1, "control: the real connect judged H+5");
    r.RequireNoOverride("A-17 control");
}

BOOST_FIXTURE_TEST_CASE(startup_rejudge_ldn_shape_recovers, DilVParamsViolationFixture) {
    RejRig r("rej_a17_ldn", 3);
    LdnShape s(r, /*stampFirst=*/true);
    const StartupRejudgeReport rep = r.Run();
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == s.p1, "A-17: after the step the tip is H+1");
    BOOST_CHECK_EQUAL(rep.connected, 1);
    BOOST_CHECK_MESSAGE(r.FullJudgeEntries(s.hashes[0]) == 1, "A-17: H+1 was judged by the full connect");
    LdnIbd ibd(r, s.chain, 3 + 5);
    const int passes = ibd.PassesTo(3 + 5, 4);
    BOOST_CHECK_MESSAGE(g_chainstate.GetHeight() == 3 + 5 && g_chainstate.GetTip() == s.p5,
        "A-17: at most four FetchBlocks passes bring the tip to H+5; height=" << g_chainstate.GetHeight() << " passes=" << passes);
    r.RequireNoOverride("A-17 ldn");
}

// A-17 under the opt-in chain selector (HIGH-1): ActivateBestChain connects to the MOST-WORK leaf, so the one connect
// the step makes can carry the tip past the candidate (H+1) to H+5. The candidate is then on the active chain and is a
// connect; it is never "no verdict", and no block of the active chain may carry a failure stamp.
namespace {
struct SelectorEnvGuard {
    std::string saved;
    bool had{false};
    SelectorEnvGuard() {
        const char* v = std::getenv("DILITHION_USE_NEW_CHAIN_SELECTOR");
        had = (v != nullptr);
        if (had) saved = v;
#ifdef _WIN32
        _putenv_s("DILITHION_USE_NEW_CHAIN_SELECTOR", "1");
#else
        setenv("DILITHION_USE_NEW_CHAIN_SELECTOR", "1", 1);
#endif
    }
    ~SelectorEnvGuard() {
#ifdef _WIN32
        _putenv_s("DILITHION_USE_NEW_CHAIN_SELECTOR", had ? saved.c_str() : "");
#else
        if (had) setenv("DILITHION_USE_NEW_CHAIN_SELECTOR", saved.c_str(), 1);
        else unsetenv("DILITHION_USE_NEW_CHAIN_SELECTOR");
#endif
    }
};
}  // namespace

BOOST_FIXTURE_TEST_CASE(startup_rejudge_ldn_shape_new_selector, DilVParamsViolationFixture) {
    RejRig r("rej_a17_sel", 3);
    LdnShape s(r, /*stampFirst=*/true);
    StartupRejudgeReport rep;
    {
        SelectorEnvGuard env;
        rep = r.Run();
    }
    const CBlockIndex* tip = g_chainstate.GetTip();
    BOOST_REQUIRE(tip != nullptr);
    BOOST_TEST_MESSAGE("REJ_SELECTOR tip height=" << tip->nHeight << " connected=" << rep.connected
                       << " no_verdict=" << rep.no_verdict << " writeback=" << rep.writeback);
    BOOST_CHECK_MESSAGE(tip->nHeight >= 3 + 1, "A-17 selector: the tip is at or past H+1; height=" << tip->nHeight);
    // Only the port path connects past the candidate in one call (legacy: H+1), so H+5 proves the env var reached the dispatch.
    BOOST_CHECK_EQUAL(tip->nHeight, 3 + 5);
    BOOST_CHECK_MESSAGE(rep.no_verdict == 0, "A-17 selector: no no-verdict outcome; no_verdict=" << rep.no_verdict);
    BOOST_CHECK_MESSAGE(rep.writeback == 0 && rep.writeback_failed == 0, "A-17 selector: no write-back ran");
    BOOST_CHECK_MESSAGE(rep.connected == 1, "A-17 selector: the candidate is a connect; connected=" << rep.connected);
    int stamped = 0;
    for (const CBlockIndex* p = tip; p != nullptr; p = p->pprev) {
        if (p->IsInvalid() || r.MemStamped(p->GetBlockHash()) || r.DiskStamped(p->GetBlockHash())) ++stamped;
    }
    BOOST_CHECK_MESSAGE(stamped == 0, "A-17 selector: no block of the active chain carries a failure stamp; stamped=" << stamped);
    r.RequireNoOverride("A-17 selector");
}

// Port review C5-11: after `evicted` the entry is header-level (no data, no stamp) and its header is still the best-chain
// header at its height, so the ordinary block-fetch pass (FetchBlocks, ibd_coordinator.cpp request loop) asks the peer for
// it; the in-flight tracker names it.
BOOST_FIXTURE_TEST_CASE(startup_rejudge_evicted_is_fetched_again, DilVParamsViolationFixture) {
    RejRig r("rej_c5c_refetch", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    std::vector<CBlock> sib = r.Siblings(tip, 1, 0xE4);
    RejRig::Damage(sib[0]);
    const uint256 hA = sib[0].GetHash();
    CBlockIndex* pA = r.Stamped(sib[0], tip);
    const StartupRejudgeReport rep = r.Run();
    BOOST_REQUIRE_EQUAL(rep.evicted, 1);
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, "C5-11: the tip did not move");
    std::vector<CBlockIndex*> chain = r.N().honest;
    chain.push_back(pA);
    LdnIbd ibd(r, chain, 3 + 1);
    BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(hA) == -1, "C5-11: not requested before the pass");
    (void)PollGapTestAccess::FetchBlocks(*ibd.coord);
    BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(hA) == 3 + 1,
        "C5-11: the fetch pass requested the evicted block from the peer; height=" << g_node_context.block_tracker->GetHeightForHash(hA));
}

// ---------------------------------------------------------------------------------------------------------------------
// G1 (fold 2): "the block validation queue is empty" is a CHECKED precondition of the step (contract sec 2.3.5), at entry
// and again after each re-feed. The queue here is the real CBlockValidationQueue, never started, holding one item that
// QueueBlock admitted (nothing pops it, so its depth stays 1). No production seam is used.
// ---------------------------------------------------------------------------------------------------------------------
namespace {
std::unique_ptr<CBlockValidationQueue> QueueHoldingOneItem(RejRig& r, uint8_t fill) {
    auto q = std::make_unique<CBlockValidationQueue>(g_chainstate, r.N().db);
    CBlockIndex* tip = g_chainstate.GetTip();
    CBlock b = r.Child(tip, fill);
    const bool queued = q->QueueBlock(/*peer_id=*/-1, b, tip->nHeight + 1, b.GetHash());
    BOOST_REQUIRE_MESSAGE(queued, "setup: QueueBlock admits an honest child of the tip");
    BOOST_REQUIRE_EQUAL(q->GetQueueDepth(), 1u);
    return q;
}
}  // namespace

BOOST_FIXTURE_TEST_CASE(startup_rejudge_queue_not_empty_at_entry_skips, DilVParamsViolationFixture) {
    RejRig r("rej_g1_entry", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    CBlock b = r.Child(tip, 0x31);
    const uint256 h = b.GetHash();
    r.Stamped(b, tip);
    g_node_context.validation_queue = QueueHoldingOneItem(r, 0x41);

    const size_t mark = r.Mark();
    const StartupRejudgeReport rep = r.Run();
    BOOST_CHECK_EQUAL(rep.skipped, 1);
    BOOST_CHECK_EQUAL(rep.rounds, 0);
    BOOST_CHECK_EQUAL(rep.connected + rep.restamped + rep.no_verdict + rep.writeback + rep.left_stamped, 0);
    BOOST_CHECK_MESSAGE(rep.entries.empty(), "G1: nothing was judged or named");
    BOOST_CHECK_MESSAGE(r.MemStamped(h) && r.DiskStamped(h), "G1: the stamp is untouched in memory and on disk");
    BOOST_CHECK_MESSAGE(r.SkipEntries(h) == 0 && !r.BatchNames(h), "G1: the block was never cleared nor judged");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, "G1: the tip did not move");
    BOOST_CHECK_EQUAL(r.Lines(mark, "skipped: the block validation queue is not empty (pending hashes 2: queued, in flight and their parents)"), 1u);
    BOOST_CHECK_EQUAL(r.SummaryLines(mark), 1u);
    BOOST_CHECK_EQUAL(r.Lines(mark, "skipped=1"), 1u);
    BOOST_CHECK_EQUAL(g_node_context.validation_queue->GetQueueDepth(), 1u);
    g_node_context.validation_queue.reset();

    // Control: the same chain with an empty queue judges the block (the skip is the queue and nothing else).
    const StartupRejudgeReport ctl = r.Run();
    BOOST_CHECK_EQUAL(ctl.skipped, 0);
    BOOST_CHECK_EQUAL(ctl.connected, 1);
    r.RequireNoOverride("G1 entry");
}

namespace {
// Installs an unstarted queue and a read seam that queues one item while the step is between the clear and the verdict.
struct BusyAfterRefeed {
    RejRig& r;
    CBlock extra;
    BusyAfterRefeed(RejRig& rig, CBlockIndex* tip, uint8_t fill) : r(rig), extra(rig.Child(tip, fill)) {
        g_node_context.validation_queue = std::make_unique<CBlockValidationQueue>(g_chainstate, r.N().db);
        CBlockValidationQueue* q = g_node_context.validation_queue.get();
        CBlockchainDB* db = &r.N().db;
        const int height = tip->nHeight + 1;
        CBlock* ex = &extra;
        StartupRejudgeSeams seams;
        seams.readBlock = [q, db, ex, height](const uint256& hh, CBlock& out) {
            BOOST_REQUIRE_MESSAGE(q->QueueBlock(-1, *ex, height, ex->GetHash()), "setup: the queue admits the item");
            return db->ReadBlock(hh, out);
        };
        SetStartupRejudgeSeamsForTest(seams);
    }
    ~BusyAfterRefeed() {
        SetStartupRejudgeSeamsForTest(StartupRejudgeSeams{});
        g_node_context.validation_queue.reset();
    }
};
}  // namespace

BOOST_FIXTURE_TEST_CASE(startup_rejudge_queue_not_empty_after_refeed_is_no_verdict, DilVParamsViolationFixture) {
    RejRig r("rej_g1_after", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    CBlock b = r.ForgedProofChild(tip, 0x33);   // refused by the full connect: with an empty queue it is re-stamped
    const uint256 h = b.GetHash();
    r.Stamped(b, tip);
    g_node_context.validation_queue = std::make_unique<CBlockValidationQueue>(g_chainstate, r.N().db);
    CBlockValidationQueue* q = g_node_context.validation_queue.get();
    CBlock extra = r.Child(tip, 0x41);
    CBlockchainDB& db = r.N().db;
    // The existing read seam: the queue gets its item while the step is between the clear and the verdict.
    StartupRejudgeSeams seams;
    seams.readBlock = [&](const uint256& hh, CBlock& out) {
        BOOST_REQUIRE_MESSAGE(q->QueueBlock(-1, extra, tip->nHeight + 1, extra.GetHash()), "setup: the queue admits the item");
        return db.ReadBlock(hh, out);
    };
    SetStartupRejudgeSeamsForTest(seams);
    const size_t mark = r.Mark();
    const StartupRejudgeReport rep = r.Run();
    SetStartupRejudgeSeamsForTest(StartupRejudgeSeams{});
    BOOST_CHECK_EQUAL(rep.skipped, 0);
    BOOST_CHECK_EQUAL(rep.no_verdict, 1);
    BOOST_CHECK_EQUAL(rep.restamped, 0);
    BOOST_CHECK_EQUAL(rep.writeback, 1);
    BOOST_CHECK_MESSAGE(ReportHas(rep, h, RejudgeOutcome::NO_VERDICT), "G1: the candidate is no verdict");
    BOOST_CHECK_MESSAGE(r.MemStamped(h) && r.DiskStamped(h), "G1: the stamp was written back in memory and on disk");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, "G1: the tip did not move");
    BOOST_CHECK_EQUAL(r.Lines(mark, "queue is not empty after the re-feed (pending hashes 2: queued, in flight and their parents)"), 1u);
    BOOST_CHECK_EQUAL(rep.busy, 1);
    BOOST_CHECK_EQUAL(r.Lines(mark, "busy=1"), 1u);
    BOOST_CHECK_MESSAGE(r.CriticalLines(mark) == 0, "G1: a written-back stamp on a busy queue is not a CRITICAL");
    g_node_context.validation_queue.reset();
}

// Busy + connected: the candidate is on the active chain. Nothing is written (no stamp on the active chain), no
// CRITICAL, the outcome is no verdict and the step ends.
BOOST_FIXTURE_TEST_CASE(startup_rejudge_busy_after_refeed_connected_writes_nothing, DilVParamsViolationFixture) {
    RejRig r("rej_g1_busy_conn", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    CBlock b = r.Child(tip, 0x33);
    const uint256 h = b.GetHash();
    r.Stamped(b, tip);
    StartupRejudgeReport rep;
    size_t mark;
    {
        BusyAfterRefeed busy(r, tip, 0x41);
        mark = r.Mark();
        rep = r.Run();
    }
    BOOST_CHECK_EQUAL(rep.skipped, 0);
    BOOST_CHECK_EQUAL(rep.busy, 1);
    BOOST_CHECK_EQUAL(rep.connected, 0);
    BOOST_CHECK_EQUAL(rep.restamped, 0);
    BOOST_CHECK_EQUAL(rep.no_verdict, 1);
    BOOST_CHECK_EQUAL(rep.writeback, 0);
    BOOST_CHECK_EQUAL(rep.writeback_failed, 0);
    BOOST_CHECK_EQUAL(rep.entries.size(), 1u);
    BOOST_CHECK_MESSAGE(ReportHas(rep, h, RejudgeOutcome::NO_VERDICT), "G1 busy: the candidate is no verdict");
    const CBlockIndex* now = g_chainstate.GetBlockIndex(h);
    BOOST_REQUIRE(now != nullptr);
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == now, "G1 busy: the candidate connected (the tip is the candidate)");
    BOOST_CHECK_MESSAGE(!r.MemStamped(h) && !r.DiskStamped(h), "G1 busy: no stamp in memory or on disk");
    BOOST_CHECK_EQUAL(r.CriticalLines(mark), 0u);
    BOOST_CHECK_EQUAL(r.Lines(mark, "no verdict while the queue is busy; nothing was written (it is on the active chain) and the step ends"), 1u);
    BOOST_CHECK_EQUAL(r.Lines(mark, "the stamp was written back"), 0u);
    BOOST_CHECK_EQUAL(r.SummaryLines(mark), 1u);
    BOOST_CHECK_EQUAL(r.Lines(mark, "no-verdict=1 writeback=0 writeback-failed=0"), 1u);
    BOOST_CHECK_EQUAL(r.Lines(mark, "busy=1"), 1u);
}

// Busy + the evicted shape (a stored body that fails its header commitment): nothing is written, so no dataless stamp
// exists in memory or on disk for the honest body to inherit; no verdict; the step ends.
BOOST_FIXTURE_TEST_CASE(startup_rejudge_busy_after_refeed_evicted_writes_no_stamp, DilVParamsViolationFixture) {
    RejRig r("rej_g1_busy_evict", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    std::vector<CBlock> sib = r.Siblings(tip, 1, 0xE4);
    RejRig::Damage(sib[0]);
    const uint256 h = sib[0].GetHash();
    r.Stamped(sib[0], tip);
    StartupRejudgeReport rep;
    size_t mark;
    {
        BusyAfterRefeed busy(r, tip, 0x41);
        mark = r.Mark();
        rep = r.Run();
    }
    BOOST_CHECK_EQUAL(rep.busy, 1);
    BOOST_CHECK_EQUAL(rep.evicted, 0);
    BOOST_CHECK_EQUAL(rep.connected, 0);
    BOOST_CHECK_EQUAL(rep.no_verdict, 1);
    BOOST_CHECK_EQUAL(rep.writeback, 0);
    BOOST_CHECK_EQUAL(rep.writeback_failed, 0);
    BOOST_CHECK_MESSAGE(ReportHas(rep, h, RejudgeOutcome::NO_VERDICT), "G1 busy evicted: the candidate is no verdict");
    const CBlockIndex* now = g_chainstate.GetBlockIndex(h);
    BOOST_REQUIRE(now != nullptr);
    BOOST_CHECK_MESSAGE((now->nStatus & CBlockIndex::BLOCK_HAVE_DATA) == 0 && !r.N().db.BlockExists(h),
        "G1 busy evicted: the shape is the evicted one (no data flag, no bytes)");
    BOOST_CHECK_MESSAGE(!r.MemStamped(h), "G1 busy evicted: no stamp on the entry in memory");
    BOOST_CHECK_MESSAGE(!r.DiskStamped(h), "G1 busy evicted: no stamp on the persisted record");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, "G1 busy evicted: the tip did not move");
    BOOST_CHECK_EQUAL(r.CriticalLines(mark), 0u);
    BOOST_CHECK_EQUAL(r.Lines(mark, "no verdict while the queue is busy; nothing was written (its bytes are not stored and it carries no stamp) and the step ends"), 1u);
    BOOST_CHECK_EQUAL(r.Lines(mark, "no-verdict=1 writeback=0"), 1u);
}

BOOST_FIXTURE_TEST_CASE(startup_rejudge_two_siblings, DilVParamsViolationFixture) {
    RejRig r("rej_a17_two", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    std::vector<CBlock> sib = r.Siblings(tip, 2, 0xF0);
    const uint256 hA = sib[0].GetHash(), hB = sib[1].GetHash();
    CBlockIndex* A = r.Stamped(sib[0], tip);
    r.Stamped(sib[1], tip);
    const StartupRejudgeReport rep = r.Run();
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == A, "A-17: the sibling with the lower VDF output connected via Case 2");
    BOOST_REQUIRE_MESSAGE(rep.entries.size() >= 2, "A-17: the report lists both siblings; entries=" << rep.entries.size());
    BOOST_CHECK_MESSAGE(rep.entries[0].hash == hA && rep.entries[0].outcome == RejudgeOutcome::CONNECTED, "A-17: first entry: A connected");
    BOOST_CHECK_MESSAGE(rep.entries[1].hash == hB && rep.entries[1].outcome == RejudgeOutcome::LEFT_STAMPED, "A-17: second entry: B left-stamped");
}

BOOST_FIXTURE_TEST_CASE(startup_rejudge_two_siblings_first_invalid, DilVParamsViolationFixture) {
    RejRig r("rej_a17_inv", 3);
    CBlockIndex* tip = g_chainstate.GetTip();
    std::vector<CBlock> sib = RejPair(r, tip, true, 0xF8);
    const uint256 hA = sib[0].GetHash(), hB = sib[1].GetHash();
    r.Stamped(sib[0], tip);
    CBlockIndex* B = r.Stamped(sib[1], tip);
    const StartupRejudgeReport rep = r.Run();
    BOOST_CHECK_MESSAGE(r.MemStamped(hA) && r.DiskStamped(hA), "A-17: the first in order (forged proof) is stamped again");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == B, "A-17: the second, still a child of the tip, connects");
    BOOST_REQUIRE_MESSAGE(rep.entries.size() >= 2, "A-17: the report lists both; entries=" << rep.entries.size());
    BOOST_CHECK_MESSAGE(rep.entries[0].hash == hA && rep.entries[0].outcome == RejudgeOutcome::RESTAMPED, "A-17: first entry: A re-stamped");
    BOOST_CHECK_MESSAGE(rep.entries[1].hash == hB && rep.entries[1].outcome == RejudgeOutcome::CONNECTED, "A-17: second entry: B connected");
    BOOST_CHECK_EQUAL(rep.restamped, 1);
    BOOST_CHECK_EQUAL(rep.connected, 1);
}

// ---------------------------------------------------------------------------------------------------------------------
// A-22: a stamped block WITH stored descendants (no FAILED_CHILD on them, as after a reload) is found and judged,
// whether the descendants are stored blocks or only headers. RED at C5 step (b).
// ---------------------------------------------------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(startup_rejudge_stamped_block_with_descendants, DilVParamsViolationFixture) {
    for (int headersOnly = 0; headersOnly < 2; ++headersOnly) {
        const std::string what = std::string("A-22 valid, descendants ") + (headersOnly ? "headers only" : "stored");
        RejRig r("rej_a22v_" + std::to_string(headersOnly), 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlock b1 = r.Child(tip, 0xA1);
        CBlockIndex* p1 = r.Stamped(b1, tip);
        CBlock b2 = r.Child(p1, 0xA2);
        CBlockIndex* p2 = headersOnly ? r.HeaderOnly(b2, p1) : r.Stored(b2, p1);
        CBlock b3 = r.Child(p2, 0xA3);
        CBlockIndex* p3 = headersOnly ? r.HeaderOnly(b3, p2) : r.Stored(b3, p2);
        BOOST_REQUIRE_MESSAGE(!(p2->nStatus & CBlockIndex::BLOCK_FAILED_CHILD) && !(p3->nStatus & CBlockIndex::BLOCK_FAILED_CHILD),
            what << ": setup: the descendants carry no FAILED_CHILD");
        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == p1, what << ": the stamped block is found and connects (tip = H+1)");
        BOOST_CHECK_EQUAL(rep.connected, 1);
        BOOST_CHECK_MESSAGE(r.FullJudgeEntries(b1.GetHash()) == 1, what << ": judged by the full connect");
        BOOST_CHECK_MESSAGE(!r.MemStamped(b1.GetHash()) && !r.DiskStamped(b1.GetHash()), what << ": its stamp is cleared in memory and on disk");
    }
}

BOOST_FIXTURE_TEST_CASE(startup_rejudge_restamped_with_descendants, DilVParamsViolationFixture) {
    for (int headersOnly = 0; headersOnly < 2; ++headersOnly) {
        const std::string what = std::string("A-22 invalid, descendants ") + (headersOnly ? "headers only" : "stored");
        RejRig r("rej_a22i_" + std::to_string(headersOnly), 3);
        CBlockIndex* tip = g_chainstate.GetTip();
        CBlock b1 = r.ForgedProofChild(tip, 0xA4);
        const uint256 h1 = b1.GetHash();
        CBlockIndex* p1 = r.Stamped(b1, tip);
        CBlock b2 = r.Child(p1, 0xA5);
        CBlockIndex* p2 = headersOnly ? r.HeaderOnly(b2, p1) : r.Stored(b2, p1);
        CBlock b3 = r.Child(p2, 0xA6);
        CBlockIndex* p3 = headersOnly ? r.HeaderOnly(b3, p2) : r.Stored(b3, p2);

        const StartupRejudgeReport rep = r.Run();
        BOOST_CHECK_EQUAL(rep.restamped, 1);
        BOOST_CHECK_MESSAGE(r.FullJudgeEntries(h1) == 1, what << ": the stamped block was found and judged by the full connect");
        BOOST_CHECK_MESSAGE(r.MemStamped(h1) && r.DiskStamped(h1), what << ": stamped again in memory and on disk");
        BOOST_CHECK_MESSAGE(!(p2->nStatus & CBlockIndex::BLOCK_FAILED_CHILD) && !(p3->nStatus & CBlockIndex::BLOCK_FAILED_CHILD),
            what << ": the descendants are left unmarked");
        BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, what << ": the tip did not move");

        const StartupRejudgeReport rep2 = r.Run();
        BOOST_CHECK_MESSAGE(rep2.restamped == 1 && r.FullJudgeEntries(h1) == 2,
            what << ": a second call in the same process finds and judges it again; restamped=" << rep2.restamped);
        if (!headersOnly) {
            // the reorg guard refuses a connect plan through the stamped block
            bool reorg = false;
            const bool ok = g_chainstate.ActivateBestChain(p3, b3, reorg);
            BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip && !reorg,
                what << ": the reorg guard refuses a connect plan through the stamped block");
            BOOST_CHECK_MESSAGE(!(p2->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) && !(p3->nStatus & CBlockIndex::BLOCK_VALID_CHAIN),
                what << ": no descendant connected");
            BOOST_CHECK_MESSAGE(!(p2->nStatus & CBlockIndex::BLOCK_FAILED_CHILD) && !(p3->nStatus & CBlockIndex::BLOCK_FAILED_CHILD),
                what << ": the descendants are still unmarked");
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
