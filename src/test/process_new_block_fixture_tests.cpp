// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// ProcessNewBlock EXECUTION fixture — audit CON-9 / CON-10 / CON-1 (2026-09-02).
//
// Until this file existed no test drove the free function
//     ProcessNewBlock(NodeContext&, CBlockchainDB&, peer, block, precomputed)
// end-to-end with a REAL blockchain db: `port_fork_staging_tests` and
// `legacy_block_arrival_chainsel_gate_tests` call
// ChainSelectorAdapter::ProcessNewBlock, and the duplicate-subtree cases in
// phase4_5_consensus_fixes_tests pin the PREDICATES (merkle / dup-txid) but not
// their PLACEMENT relative to the two persist sites. "Phase 2.75 runs before
// Phase 3/4 writes" was therefore asserted by code position only — moving the
// block below the persist, or deleting it, was caught by nothing.
//
// What this fixture is, stated plainly:
//   * a REAL temp CBlockchainDB (leveldb) and the REAL global g_chainstate with
//     a real genesis index — every BlockExists / ReadBlock / WriteBlockIndex the
//     assertions read is the production code path, not a mock;
//   * the REAL Phase 1 identity lookup through a real CHeadersManager (cases 1-3)
//     or the precomputed-hash entry (case 4), both production entry shapes;
//   * ConnectTip / DisconnectTip replaced by the DILITHION_TEST_HOOKS stand-ins
//     (same slots chain_case_2_5_equivalence_tests and connect_gate_wiring_tests
//     use). The stand-in records every call, sets BLOCK_VALID_CHAIN|HAVE_DATA and
//     pnext the way the real one does, and on a rejected block stamps
//     BLOCK_FAILED_VALID + WriteBlockIndex the way the real one does. Full
//     consensus (UTXO apply, MIK signatures, coinbase tax) is NOT exercised
//     here — that is the vdf_connect / connect_checks suites' job. This file
//     is about what happens BEFORE ConnectTip: what gets written, under which
//     hash, with which flags, and whether the honest block can still land.
//
// Cases 1-3 run with a synthetic checkpoint at height 100 so the node is in the
// below-checkpoint IBD shape: block identity comes from the headers manager
// (exactly the path CON-10 is about) and Phase 2 PoW is skipped, as it is on a
// real IBD. Case 4 clears the checkpoint so Phase 2 (nBits + DFMP) is LIVE and
// proves it with a no-work discriminator before asserting anything about DFMP.
//
// Every case asserts its positive control FIRST (the honest block IS accepted
// through the same fixture) so a rejection cannot be green-by-broken-fixture.
//
// Mutation contract (see the report for the transcript):
//   case 1: disable or relocate the Phase 2.75 reject (block_processing.cpp
//           `if (contentFailure)`) below the Phase 4 WriteBlock -> the twin's
//           bytes land under H -> `!db.BlockExists(H)` REDDENS.
//   case 2: make the repair gate always false
//           (`if (pidxPoisoned && pidxPoisoned->IsInvalid() && db.BlockExists(..))`
//            -> `if (false)`) -> stored bytes stay the twin -> REDDENS.
//
// Round 2 (fixture rebased onto 241fdf7c): the #270-cleared repair arm and
// the CON-10 borrowed-identity arm were written EXPECTED-RED against the fold
// contracts on 376de342 and flipped GREEN untouched when 2a192857 + 241fdf7c
// landed; they now assert as ordinary cases. An EVICT case was added for the
// B5 in-band path (stored twin re-fed with peer_id=-1 is erased so the block
// is re-requested). Mutation contract for those:
//   CON-10: `if (!sameHeader)` -> `if (false)` in Phase 1 -> RED.
//   repair/evict gate (now StoredBytesAreNotThisBlock): make it return
//           false -> the repair AND evict cases RED.
//
// Round 3 (rebased onto 71b8f031, July-branch comparison §5/§6a): input-bearing
// DOUBLE-SPEND block and MERKLE-MISMATCH delivery through the real
// ProcessNewBlock (neither shape reached 2.75 before), PEER SCORING through a
// real CPeerManager (the Misbehaving(100) line had no coverage), and the
// STAMPED EVICT (pre-#270 shape: twin bytes + FAILED_VALID) which must clear
// the stamp as well as HAVE_DATA. Mutations: `return true` at the top of
// CheckNoDoubleSpends -> double-spend case RED; delete the EVICT arm's
// ReconsiderBlockImpl -> stamped-evict case RED.
// (Updated for the v4.6.0 port of the v4.5.3 rules, contract A-16: the
// double-spend case now pins STORE-THEN-JUDGE — the committing body is
// stored and ConnectTip's in-block double-spend check stamps it. Its killing
// mutations are now: CheckNoDoubleSpends re-added to the arrival path ->
// bytes not stored -> RED; a Misbehaving on the connect-failure return ->
// sender score != 0 -> RED.)
//
// v4.6.0 port of the v4.5.3 rules (contract v460-port-v453-hardening, lane L1):
//   * A-13: the twin-from-a-peer case is inverted in place — a non-committing
//     body scores the sender 0 and is not a delivery.
//   * A-16: the double-spend case is updated in place (above) and gains an
//     equal-work sibling case (stored, never judged).
//   * A-27: persistent-state arms — T2 and T6 across a restart over a
//     FAILED_CHILD descendant fixture with a FAILED_VALID barrier, the T2u
//     upgrade arm, the chain-selector ReconsiderBlock entry, T7s, and the
//     CS1-S / CS1-U / CS2 crash-state characterization arms.
//   * RESTART means PnbHarness::Restart(): close the chain DB, reopen the SAME
//     datadir, and rebuild the block index the way both node mains do at
//     startup (genesis, then the chain behind the persisted best-block
//     pointer; headers bulk-loaded from that active chain). Every in-memory
//     structure a process restart discards is rebuilt fresh.
//   * Tracker/fetcher assertions are in-window (W) cells: each records the
//     steady-clock time from its first tracker operation to its last tracker
//     assertion and fails at >= CBlockTracker::TIMEOUT_SECONDS. No sleeps.
//   * "Requested / not requested" is observed through the REAL
//     CIbdCoordinator::Tick() with one tracker sentinel per connected peer
//     (IbdRig below); the rig's own control case proves the sentinels see a
//     request in one direction and its absence in the other.
//   * A-27 "T1-T4 touch no tracker entry" (A-14): the two EVICT cases now
//     assert that the refused re-feed leaves the in-flight entry tracked.
//   * A-17: a caller's precomputed hash is adopted only when the headers
//     manager holds a field-equal header under it, so the CON-1 cases file
//     each block's header under its synthetic hash before delivering it.
//   * PR-open fold (COORD ruling 2026-09-27): F1 arms (stored bytes that are
//     not the block of their key, across the upgrade restart), the A-27 T3
//     arm, T2u and CS3 across a restart, the connected-key exclusion, the
//     checked MarkBlockAsValid writes, and the fail-closed header rule
//     without chain parameters. They are at the end of the file.
//   * Fold round 2 (COORD consolidated ruling): the R1 race arm,
//     the R2 cost arm, the R3 residual characterization, the P1 unreadable-
//     bytes arm and the P2 rollback arm, after the round-1 arms. EVICT now
//     acts only on a LOCAL re-feed whose bytes are identical to the stored
//     ones; the T2u arms split into a local re-feed (EVICT) and a peer
//     arrival (nothing changes).
//
// Case 4 arm 2 (CON-1 advisory DFMP, once EXPECTED-RED here) was re-armed by
// the v4.6.0 activation discipline (D-15), which splits the arrival verdict:
// the IDENTITY half is v4.5.2's uniform arrival verdict again, the heat /
// maturity half stays advisory. See the d15_ cases after case 4.

#include <cstdio>
#include <boost/test/unit_test.hpp>
#include <test/reward_shape_fixture.h>
#include <test/slot_clock_violation_fixture.h>

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <node/block_index.h>
#include <node/block_processing.h>
#include <node/blockchain_storage.h>
#include <leveldb/db.h>  // P1 arm: inject an unreadable stored value
#include <consensus/params.h>  // L1-D N1 arm: Consensus::MAX_BLOCK_SIZE
#include <crypto/sha3.h>      // L1-D 1g arm: the 64-byte contraction
#include <node/genesis.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <amount.h>
#include <test/scoped_chain_params.h>
#include <dfmp/identity_db.h>   // d15 arms: an identity DB, or none
#include <dfmp/mik.h>           // d15 arms: a MIK-signed coinbase

// NodeContext holds unique_ptr members whose complete types are needed wherever
// a NodeContext is default-constructed/destructed (same include set as
// reorg_belt_rebuild_flag_tests.cpp).
#include <net/async_broadcaster.h>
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

// v4.6.0 L1 arms: the chain-selector ReconsiderBlock entry, and the real IBD
// coordinator for "requested / not requested" and the recovery pass.
#include <consensus/port/chain_selector_impl.h>
#include <net/node.h>
#include <node/fork_manager.h>
#include <node/ibd_coordinator.h>
#include <test/pollgap_test_access.h>   // POLLGAP: send recorder, QueueForTest, PollGapTestAccess

#include <algorithm>
#include <atomic>
#include <mutex>
#include <regex>
#include <fstream>
#include <condition_variable>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <random>
#include <set>
#include <new>
#include <sstream>
#include <util/logging.h>
#include <string>
#include <thread>
#include <vector>

extern CChainState g_chainstate;

// Defined in fdset_guard_tests.cpp: a CNode (no socket) registered in the connection manager.
CNode* NethAddNode(CConnman& c, int id);

// Hex into a local buffer (test diagnostics): the L1 diff adds no stream
// format manipulator line anywhere (contract A-21).
static std::string TestHex(unsigned long long v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%llx", v);
    return buf;
}

namespace {

// ---------------------------------------------------------------------------
// Transaction / block builders (same shapes as phase4_5_consensus_fixes_tests,
// duplicated here with internal linkage so this file stands alone).
// ---------------------------------------------------------------------------

// Coinbase-shaped tx (single null-prevout input). Deliberately carries NO MIK
// data in its scriptSig: below dfmpAssumeValidHeight the DFMP check then
// reduces to hash<target; at/above it the DFMP check FAILS ("missing MIK") —
// that is the adverse knob case 4 turns.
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

// Non-coinbase tx with an EMPTY input vector: passes every context-free check
// (no inputs => no in-block double-spend) and its txid is a pure function of
// `fill`, so two calls with the same fill are byte-identical (same txid).
CTransactionRef MakeInputlessTx(uint8_t fill, uint64_t amount = 10 * COIN) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    std::vector<uint8_t> scriptPubKey(20, fill);
    tx.vout.push_back(CTxOut(amount, scriptPubKey));
    return MakeTransactionRef(std::move(tx));
}

// Non-coinbase tx SPENDING outpoint (H(prevFill), 0). Two calls with the same
// prevFill and different outFill give two DISTINCT txids that spend the SAME
// outpoint — the in-block double-spend shape CheckNoDoubleSpends rejects.
CTransactionRef MakeSpendingTx(uint8_t prevFill, uint8_t outFill, uint64_t amount = 5 * COIN) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 prevHash;
    std::memset(prevHash.data, prevFill, 32);
    std::vector<uint8_t> sig(64, outFill);
    tx.vin.push_back(CTxIn(prevHash, 0, sig, CTxIn::SEQUENCE_FINAL));
    std::vector<uint8_t> scriptPubKey(20, outFill);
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
        for (int i = 0; i < 4; ++i)
            data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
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

// A legacy (nVersion=1, RandomX-hashed) block at `parent`+1 whose header is
// FULLY consistent with `txs`: real merkle root, nBits from the live
// GetNextWorkRequired, timestamp after the parent's. This is what an honest
// miner would emit, minus proof-of-work (which the fixture handles per case).
CBlock MakeChildBlock(const CBlockIndex* parent, const std::vector<CTransactionRef>& txs,
                      uint32_t nonce) {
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

// A hash guaranteed BELOW any sane target (top bytes zero; HashLessThan compares
// from data[31] down) and non-null (IsNull() would make ProcessNewBlock fall
// back to RandomX). Used only on the precomputed-hash entry (case 4).
uint256 SmallHash(uint8_t tag) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = tag;
    h.data[1] = 0x42;
    return h;
}
// A hash guaranteed ABOVE the target — the no-work discriminator for case 4.
uint256 HugeHash(uint8_t tag) {
    uint256 h;
    std::memset(h.data, 0xFF, 32);
    h.data[0] = tag;
    return h;
}

// ---------------------------------------------------------------------------
// RAII temp directory (UtxoTempDir pattern).
// ---------------------------------------------------------------------------
struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& tag) {
        std::random_device rd;
        std::ostringstream oss;
        oss << "dilithion-pnb-fixture-" << tag << "-" << rd();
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

// ---------------------------------------------------------------------------
// ConnectTip / DisconnectTip stand-in log. `accept` decides the verdict for a
// block's bytes (default: accept everything); a rejected block is stamped
// BLOCK_FAILED_VALID and persisted exactly as the real ConnectTip does on a
// ConnectBlockChecks failure (chain.cpp ~1470: nStatus |= FAILED_VALID;
// pdb->WriteBlockIndex).
// ---------------------------------------------------------------------------
struct TipLog {
    std::vector<uint256> connected;
    std::vector<uint256> disconnected;
    std::function<bool(const CBlock&)> accept;
    CBlockchainDB* db{nullptr};

    bool SawConnect(const uint256& h) const {
        for (const auto& x : connected) if (x == h) return true;
        return false;
    }
    int ConnectCount(const uint256& h) const {
        int n = 0;
        for (const auto& x : connected) if (x == h) ++n;
        return n;
    }
};

// ---------------------------------------------------------------------------
// The harness. One per arm: fresh params copy, fresh leveldb, g_chainstate
// wiped and re-seeded with genesis, stand-ins installed, NodeContext built.
// ---------------------------------------------------------------------------
enum class IdentityMode {
    HeadersManagerBelowCheckpoint,  // cases 1-3: hash from CHeadersManager, PoW skipped (IBD shape)
    PrecomputedNoCheckpoint,        // case 4:   precomputed hash, Phase 2 LIVE (post-IBD shape)
};

struct PnbHarness {
    Dilithion::ChainParams params;
    // Declared immediately after `params`: captures the previous pointer before
    // the constructor installs &params, and puts it back even when the
    // constructor throws after installing (a BOOST_REQUIRE below fails) -- the
    // destructor body does not run then, member destructors do, and without
    // this g_chainParams was left pointing at the destroyed `params` member
    // (register row FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-CHAINPARAMS).
    dilithion_test::ChainParamsRestorer paramsRestore;
    TempDir dir;
    CBlockchainDB db;
    std::shared_ptr<TipLog> log{std::make_shared<TipLog>()};
    NodeContext ctx;
    CBlock genesis;
    uint256 genesisHash;
    CBlockIndex* pGenesis{nullptr};
    IdentityMode mode;

    PnbHarness(const std::string& tag, IdentityMode mode_in)
        : params(Dilithion::ChainParams::Regtest()), dir(tag), mode(mode_in)
    {
        // Regtest is Testnet()+tweaks: a VDF-from-genesis chain with
        // timestampValidationHeight=0. Make it a LEGACY (RandomX) chain so
        // nVersion=1 blocks are admissible, keep the arrival-time timestamp gate
        // off (it is not under test), and set an assume-valid floor. NOTE: since
        // round 2b the assume-valid skip also needs IBD or checkpoint evidence,
        // which the case-4 shape (synced, no checkpoint) lacks, so there DFMP
        // judges in full; case 4 delivers its MIK-less history pre-DFMP
        // (DeliverPreDfmp).
        params.vdfActivationHeight = 999999999;
        params.vdfExclusiveHeight = 999999999;
        params.timestampValidationHeight = 999999999;
        params.dfmpActivationHeight = 0;
        params.dfmpAssumeValidHeight = 1000;
        params.checkpoints.clear();
        if (mode == IdentityMode::HeadersManagerBelowCheckpoint) {
            // A checkpoint far above anything we build: currentChainHeight <
            // checkpointHeight => skipPoWCheck (IBD shape), and ProcessHeaders
            // stores headers at heights <= checkpoint WITHOUT PoW validation
            // (headers_manager.cpp "Patch H" path) — which is how the honest
            // header H gets seeded for the identity lookup.
            uint256 sentinel;
            std::memset(sentinel.data, 0xEE, 32);
            params.checkpoints.emplace_back(100, sentinel);
        } else {
            // Phase 2 LIVE means Phase 2.5 (mainnet-only coinbase dev-tax
            // structure check, gated on !IsTestnet()) would also run and
            // reject the fixture's MIK-less coinbase before the phase under
            // test. Label the copy TESTNET so 2.5 is skipped; and use the
            // testnet 60s block time so a 60s inter-block gap does not trip
            // the EDA (nBits must be the plain genesis value on both sides).
            params.network = Dilithion::TESTNET;
            params.blockTime = 60;
        }
        Dilithion::g_chainParams = &params;

        g_node_context.headers_chain_invalid.store(false);

        BOOST_REQUIRE_MESSAGE(db.Open(dir.str(), true), "temp CBlockchainDB must open");

        g_chainstate.Cleanup();
        // Fold round 4: the owed-clear registry is process-wide; no arm inherits
        // another's obligations or tick timer.
        TestOnlyResetOwedStampClears();
        g_chainstate.SetDatabase(&db);
        log->db = &db;
        auto logp = log;
        g_chainstate.SetTestConnectTipOverride([logp](CBlockIndex* p, const CBlock& b) {
            logp->connected.push_back(p->GetBlockHash());
            if (logp->accept && !logp->accept(b)) {
                p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
                if (logp->db) logp->db->WriteBlockIndex(p->GetBlockHash(), *p);
                return false;
            }
            p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            if (p->pprev) p->pprev->pnext = p;
            return true;
        });
        g_chainstate.SetTestDisconnectTipOverride([logp](CBlockIndex* p) {
            logp->disconnected.push_back(p->GetBlockHash());
            p->nStatus &= ~static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_CHAIN);
            if (p->pprev) p->pprev->pnext = nullptr;
            return true;
        });

        // Genesis: the same block + hash the headers manager keys itself on
        // (Genesis::GetGenesisHash is process-static; use it, never recompute).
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
        log->connected.clear();  // genesis connect is setup, not evidence

        ctx.chainstate = &g_chainstate;
        ctx.blockchain_db = &db;  // the DFMP reject path persists its stamp through this
        // Real peer manager (same recipe as ibd_functional_tests) so the 2.75
        // reject's Misbehaving(peer, 100, type) is executable and assertable.
        ctx.peer_manager = std::make_unique<CPeerManager>("");
        // Real fetcher + tracker so "in-flight tracking released" is executable.
        // CBlockFetcher consults the GLOBAL g_node_context.block_tracker.
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
        ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
        if (mode == IdentityMode::HeadersManagerBelowCheckpoint) {
            ctx.headers_manager = std::make_unique<CHeadersManager>();
        }
    }

    ~PnbHarness() {
        ctx.headers_manager.reset();
        ctx.block_fetcher.reset();
        ctx.peer_manager.reset();
        g_node_context.block_tracker.reset();
        g_chainstate.SetTestConnectTipOverride(nullptr);
        g_chainstate.SetTestDisconnectTipOverride(nullptr);
        g_chainstate.SetTestBlockIndexWriteVeto(nullptr);
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.Cleanup();
        db.Close();
        g_node_context.headers_chain_invalid.store(false);
        Dilithion::g_chainParams = paramsRestore.saved();
    }

    // Seed the honest header H at tip+1 into the headers manager through the
    // PUBLIC ProcessHeaders entry (below checkpoint => stored under its RandomX
    // hash with no PoW check) and return the identity ProcessNewBlock will use.
    uint256 SeedHeader(const CBlockHeader& h, int expectedHeight) {
        BOOST_REQUIRE(ctx.headers_manager);
        BOOST_REQUIRE_MESSAGE(ctx.headers_manager->ProcessHeaders(/*peer=*/0, {h}),
            "headers manager must accept the honest header below the checkpoint");
        uint256 id = ctx.headers_manager->GetRandomXHashAtHeight(expectedHeight);
        BOOST_REQUIRE_MESSAGE(!id.IsNull(),
            "headers manager must now answer the identity lookup at height " << expectedHeight);
        BOOST_REQUIRE_MESSAGE(id == h.GetHash(),
            "identity at height " << expectedHeight << " must be the seeded header's own hash");
        return id;
    }

    BlockProcessResult Deliver(const CBlock& b, const uint256* precomputed = nullptr, int peer = -1) {
        return ProcessNewBlock(ctx, db, peer, b, precomputed);
    }

    // A connected (non-seed) peer to deliver from; returns its id. The default
    // address is 10.1.2.3; arms that need two distinct peers pass another
    // 10/8 address (never a seed, so scoring is not suppressed).
    int AddPeer(uint32_t ipv4 = 0x0A010203) {
        NetProtocol::CAddress addr;
        addr.SetIPv4(ipv4);
        addr.port = 19444;
        auto peer = ctx.peer_manager->AddPeer(addr);
        BOOST_REQUIRE(peer != nullptr);
        BOOST_REQUIRE_EQUAL(ctx.peer_manager->GetMisbehaviorScore(peer->id), 0);
        BOOST_REQUIRE(!peer->IsBanned());
        return peer->id;
    }

    // Persisted-index flags as the DB has them (what a restart would reload).
    bool ReadPersistedStatus(const uint256& h, uint32_t& status) {
        CBlockIndex idx;
        if (!db.ReadBlockIndex(h, idx)) return false;
        status = idx.nStatus;
        return true;
    }
    bool StoredBytesEqual(const uint256& h, const CBlock& expect) {
        CBlock stored;
        if (!db.ReadBlock(h, stored)) return false;
        return stored.vtx == expect.vtx;
    }
    uint256 TipHash() const {
        const CBlockIndex* t = g_chainstate.GetTip();
        return t ? t->GetBlockHash() : uint256();
    }

    // -----------------------------------------------------------------------
    // RESTART SEAM (contract A-27: "a fresh harness over the same datadir").
    // Everything a process restart discards is discarded: the in-memory block
    // index, the tip, the candidate set, the peer manager (scores), the
    // tracker, the fetcher and the headers manager. The chain DB is closed and
    // the SAME datadir is reopened. The block index is then rebuilt the way
    // both node mains rebuild it at startup (dilv-node.cpp:3156-3456,
    // dilithion-node.cpp:3287-3456): genesis first, then the chain behind the
    // persisted best-block pointer, walked back to genesis and loaded forward
    // (pprev/pnext linked, chain work rebuilt), the tip set, the candidate set
    // recomputed, and BLOCK_VALID_CHAIN set along the loaded chain. The
    // headers manager is then bulk-loaded from that active chain
    // (dilv-node.cpp:3980-3984). The startup steps that load no index
    // (checkpoint validation, the undo-integrity walk) are not mirrored.
    // NOTE: that loader reads ONLY the best-block chain. An index that is not
    // on it — a side branch, an invalid block — is not read back into memory
    // at startup; its persisted record is read by ReadPersistedStatus below.
    // The ConnectTip/DisconnectTip stand-ins are fixture, not process state,
    // and stay installed.
    // -----------------------------------------------------------------------
    void Restart() {
        ctx.headers_manager.reset();
        ctx.block_fetcher.reset();
        ctx.peer_manager.reset();
        g_node_context.block_tracker.reset();
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.Cleanup();
        pGenesis = nullptr;
        db.Close();
        BOOST_REQUIRE_MESSAGE(db.Open(dir.str(), false), "restart: the same datadir must reopen");
        g_chainstate.SetDatabase(&db);
        LoadBlockIndexLikeStartup();
        pGenesis = g_chainstate.GetBlockIndex(genesisHash);
        BOOST_REQUIRE(pGenesis != nullptr);

        ctx.peer_manager = std::make_unique<CPeerManager>("");
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
        ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
        if (mode == IdentityMode::HeadersManagerBelowCheckpoint) {
            ctx.headers_manager = std::make_unique<CHeadersManager>();
            const std::vector<ActiveChainHeader> chain = g_chainstate.GetActiveChainHeaders();
            if (!chain.empty()) ctx.headers_manager->BulkLoadHeaders(chain);
        }
    }

    void LoadBlockIndexLikeStartup() {
        CBlockIndex genesisFromDb;
        BOOST_REQUIRE_MESSAGE(db.ReadBlockIndex(genesisHash, genesisFromDb),
            "restart: the genesis index must read back");
        {
            auto pg = std::make_unique<CBlockIndex>(genesisFromDb);
            pg->phashBlock = genesisHash;
            pg->pprev = nullptr;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(genesisHash, std::move(pg)));
        }
        uint256 best;
        BOOST_REQUIRE_MESSAGE(db.ReadBestBlock(best), "restart: the best-block pointer must read back");
        if (best == genesisHash) {
            g_chainstate.SetTip(g_chainstate.GetBlockIndex(genesisHash));
            g_chainstate.RecomputeCandidates();
            return;
        }
        std::vector<uint256> chainHashes;
        uint256 cur = best;
        while (!(cur == genesisHash)) {
            chainHashes.push_back(cur);
            CBlockIndex idx;
            BOOST_REQUIRE_MESSAGE(db.ReadBlockIndex(cur, idx), "restart: a best-chain index must read back");
            if (idx.header.hashPrevBlock.IsNull()) break;
            cur = idx.header.hashPrevBlock;
        }
        for (auto it = chainHashes.rbegin(); it != chainHashes.rend(); ++it) {
            CBlockIndex idx;
            BOOST_REQUIRE(db.ReadBlockIndex(*it, idx));
            auto p = std::make_unique<CBlockIndex>(idx);
            p->phashBlock = *it;
            p->pprev = g_chainstate.GetBlockIndex(p->header.hashPrevBlock);
            BOOST_REQUIRE_MESSAGE(p->pprev != nullptr, "restart: a best-chain parent must be loaded first");
            p->BuildChainWork();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(*it, std::move(p)));
            CBlockIndex* q = g_chainstate.GetBlockIndex(*it);
            BOOST_REQUIRE(q != nullptr);
            q->pprev->pnext = q;
        }
        CBlockIndex* tip = g_chainstate.GetBlockIndex(best);
        BOOST_REQUIRE(tip != nullptr);
        g_chainstate.SetTip(tip);
        g_chainstate.RecomputeCandidates();
        for (CBlockIndex* w = tip; w != nullptr; w = w->pprev) {
            w->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN;
        }
    }
};

// The duplicate-subtree pair: honest B over [cb,a,b] and twin M over [cb,a,b,b] —
// identical header (same merkle root by the builder's self-pairing rule), so
// identical block hash. Built against the CURRENT tip.
struct TwinPair {
    std::vector<CTransactionRef> honestTxs;
    std::vector<CTransactionRef> twinTxs;
    CBlock B;
    CBlock M;
};
// `nonce` only changes the header, so a caller that passes its own gets a
// distinct H over the same transactions (arms that drive the IBD coordinator
// need a distinct H: its parent-request de-dup is process-wide, keyed by hash).
TwinPair MakeTwinPair(const CBlockIndex* parent, uint32_t nonce = 7) {
    TwinPair p;
    p.honestTxs = {MakeCoinbaseLikeTx(0x11), MakeInputlessTx(0x22), MakeInputlessTx(0x33)};
    p.twinTxs = {p.honestTxs[0], p.honestTxs[1], p.honestTxs[2], p.honestTxs[2]};
    p.B = MakeChildBlock(parent, p.honestTxs, nonce);
    p.M = p.B;                       // identical header ...
    p.M.vtx = SerializeTxs(p.twinTxs);  // ... last tx duplicated
    CBlockValidator v;
    BOOST_REQUIRE_MESSAGE(v.BuildMerkleRoot(p.twinTxs) == p.B.hashMerkleRoot,
        "the twin must share the honest merkle root — if not, the CVE shape does not exist here");
    return p;
}

// Contract helper: "GetBlockIndex(H) has no BLOCK_HAVE_DATA and no BLOCK_FAILED_*".
// An absent index satisfies it; a present one must have neither bit.
void CheckIndexHasNoDataAndNoFailure(const uint256& h, const char* when) {
    CBlockIndex* p = g_chainstate.GetBlockIndex(h);
    if (p == nullptr) {
        BOOST_TEST_MESSAGE(when << ": no in-memory index for the hash (satisfies the contract)");
        return;
    }
    BOOST_CHECK_MESSAGE(!p->HaveData(), when << ": index must NOT carry BLOCK_HAVE_DATA");
    BOOST_CHECK_MESSAGE(!p->IsInvalid(), when << ": index must NOT carry any BLOCK_FAILED_* bit");
}

// ---------------------------------------------------------------------------
// In-window (W) cell guard — contract §3.1 tracker-time rule. The tracker
// reads steady_clock directly and times a request out after
// CBlockTracker::TIMEOUT_SECONDS; nothing in this in-process fixture calls
// its timeout path unless an arm does. A cell that asserts tracker or fetcher
// state describes the in-window state only if it finished inside that window,
// so it records the elapsed time from its first tracker operation to its
// last tracker assertion and FAILS at >= the timeout. No sleeps.
// ---------------------------------------------------------------------------
struct TrackerWindow {
    std::chrono::steady_clock::time_point start{std::chrono::steady_clock::now()};
    long long ElapsedMs() const {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
    }
    void Check(const char* tag) const {
        const long long ms = ElapsedMs();
        BOOST_TEST_MESSAGE(tag << ": W-cell elapsed from the first tracker operation = " << ms << " ms");
        BOOST_CHECK_MESSAGE(ms < static_cast<long long>(CBlockTracker::TIMEOUT_SECONDS) * 1000,
            tag << ": the W cell took " << ms << " ms, not under the tracker timeout of "
                << CBlockTracker::TIMEOUT_SECONDS << " s, so its tracker assertions do not "
                << "describe the in-window state");
    }
};

// ConnectTip stand-in oracle for connect_checks.cpp CHECK 4 ("in-block
// double-spend"): an outpoint may be spent at most once per block, counted
// over the non-coinbase-position transactions. Written here rather than
// borrowed from CBlockValidator::CheckNoDoubleSpends, so the connect-time
// oracle shares no code with the arrival-path predicate under test.
bool SpendsAnOutpointTwice(const CBlock& b) {
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    std::string err;
    if (!v.DeserializeBlockTransactions(b, txs, err)) return true;  // undecodable: refuse
    std::set<COutPoint> spent;
    for (size_t i = 1; i < txs.size(); ++i) {
        for (const auto& in : txs[i]->vin) {
            if (!spent.insert(in.prevout).second) return true;
        }
    }
    return false;
}

// A transaction in the coinbase position with TWO inputs, so it is not
// coinbase-form (IsCoinBase needs exactly one input with the null prevout).
// The first input has the null prevout; the second has
//   secondPrevFill == 0 : the null prevout as well (two identical inputs);
//   otherwise           : the distinct outpoint (H(secondPrevFill), 0).
CTransactionRef MakeTwoInputCoinbaseLikeTx(uint8_t fill, uint8_t secondPrevFill) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 nullPrev;
    tx.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, std::vector<uint8_t>{0xCB, fill}, CTxIn::SEQUENCE_FINAL));
    if (secondPrevFill == 0) {
        tx.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, std::vector<uint8_t>{0xCC, fill}, CTxIn::SEQUENCE_FINAL));
    } else {
        uint256 prev;
        std::memset(prev.data, secondPrevFill, 32);
        tx.vin.push_back(CTxIn(prev, 0, std::vector<uint8_t>(64, fill), CTxIn::SEQUENCE_FINAL));
    }
    AddRewardOutputs(tx, 1, std::vector<uint8_t>(20, fill));
    return MakeTransactionRef(std::move(tx));
}

// Persisted and in-memory nStatus helpers.
uint32_t PersistedStatusOrFail(PnbHarness& h, const uint256& x, const char* name) {
    uint32_t st = 0;
    BOOST_REQUIRE_MESSAGE(h.ReadPersistedStatus(x, st), name << ": the index must be on disk");
    return st;
}

// "No bit of `bits` in memory": an absent index satisfies it (the startup
// loader does not read an index that is off the best-block chain). The
// presence is logged either way, so the log shows which case applied.
void CheckNoBitsInMemory(const uint256& x, uint32_t bits, const char* when) {
    CBlockIndex* p = g_chainstate.GetBlockIndex(x);
    if (p == nullptr) {
        BOOST_TEST_MESSAGE(when << ": index not in memory");
        return;
    }
    BOOST_TEST_MESSAGE(when << ": index in memory, nStatus=0x" << TestHex(static_cast<unsigned long long>(p->nStatus)));
    BOOST_CHECK_MESSAGE((p->nStatus & bits) == 0,
        when << ": in-memory nStatus=0x" << TestHex(static_cast<unsigned long long>(p->nStatus)) << " carries 0x" << TestHex(static_cast<unsigned long long>((p->nStatus & bits))));
}

// "Every bit of `bits` in memory, when the index is in memory".
void CheckBitsInMemoryIfPresent(const uint256& x, uint32_t bits, const char* when) {
    CBlockIndex* p = g_chainstate.GetBlockIndex(x);
    if (p == nullptr) {
        BOOST_TEST_MESSAGE(when << ": index not in memory");
        return;
    }
    BOOST_TEST_MESSAGE(when << ": index in memory, nStatus=0x" << TestHex(static_cast<unsigned long long>(p->nStatus)));
    BOOST_CHECK_MESSAGE((p->nStatus & bits) == bits,
        when << ": in-memory nStatus=0x" << TestHex(static_cast<unsigned long long>(p->nStatus)) << " lacks 0x" << TestHex(static_cast<unsigned long long>((bits & ~p->nStatus))));
}

// ---------------------------------------------------------------------------
// IbdRig: the REAL CIbdCoordinator::Tick() -> DownloadBlocks -> FetchBlocks
// over this fixture's chainstate, headers manager, fetcher and tracker, with
// connected peers that need no socket.
//
// Peers: a CNode in STATE_HANDSHAKE_COMPLETE registered with the peer manager
// (the coordinator's connection count, peer list and GetNode read that
// registry). The headers-sync peer reports `headerPeerHeight`. When
// `blocksPeerHeight` > 0 a second peer downloads blocks and its height bounds
// the heights FetchBlocks visits (ibd_coordinator.cpp:1468); otherwise the
// headers peer downloads blocks too (:1274).
//
// Observing a request: ctx.connman is a CConnman with no nodes, so a GETDATA
// send fails and FetchBlocks then clears EVERY tracker entry of the peer it
// sent to (:1978-1994). One SENTINEL entry per registered peer, at heights
// above every header, is therefore erased for the peer a pass tried to
// request from, and survives for a peer that was asked nothing. One per peer,
// so a reselection of the block-download peer cannot blind the instrument,
// and a failure names the peer. When the blocks peer's height equals one
// block's height, that is the only height it visits, so a request to it is
// a request for that block. Ages are checked on every read:
// RetryTimeoutsAndStalls drops entries older than 15 s near the tip
// (:2241-2275), which would blind a sentinel. The control case
// ibd_rig_control_sentinel_sees_a_request_and_its_absence proves both
// directions on this fixture.
//
// Ticks: one coordinator per rig. Its 1 s download backoff is reset only by
// header growth (:447-452), so TickWithNewHeader() appends one header above
// every visited height before a repeated tick. No sleeps. The global
// g_node_context.connman stays null, so the headers manager sends nothing.
// ---------------------------------------------------------------------------
struct IbdRig {
    static constexpr int kHdrPeer = 71;
    static constexpr int kBlkPeer = 72;
    static constexpr int kSentinelHeightHdr = 90000;
    static constexpr int kSentinelHeightBlk = 90001;
    static constexpr long long kNearTipStallTimeoutMs = 15000;

    PnbHarness& h;
    std::unique_ptr<CNetMessageProcessor> proc;
    std::unique_ptr<CNode> hdrNode;
    std::unique_ptr<CNode> blkNode;
    std::unique_ptr<CIbdCoordinator> coord;
    int blocksPeer{kHdrPeer};
    std::vector<CBlockHeader> headers;  // the header chain as seeded, parent first
    int lastHeight{0};
    bool sentinelArmed{false};

    IbdRig(PnbHarness& h_in, int headerPeerHeight, int blocksPeerHeight) : h(h_in) {
        ForkManager& fm = ForkManager::GetInstance();
        if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "pnb fixture: the IBD rig starts with no active fork");
        BOOST_REQUIRE(h.ctx.peer_manager && h.ctx.block_fetcher && h.ctx.headers_manager);
        BOOST_REQUIRE(g_node_context.block_tracker);
        h.ctx.connman = std::make_unique<CConnman>();
        proc = std::make_unique<CNetMessageProcessor>(*h.ctx.peer_manager);
        h.ctx.message_processor = proc.get();
        hdrNode = Connect(kHdrPeer, 0x0A010204, headerPeerHeight);
        if (blocksPeerHeight > 0) {
            blkNode = Connect(kBlkPeer, 0x0A010205, blocksPeerHeight);
            blocksPeer = kBlkPeer;
        }
        coord = std::make_unique<CIbdCoordinator>(g_chainstate, h.ctx);
    }

    ~IbdRig() {
        coord.reset();
        if (h.ctx.peer_manager) {
            if (blkNode) h.ctx.peer_manager->RemoveNode(kBlkPeer);
            if (hdrNode) h.ctx.peer_manager->RemoveNode(kHdrPeer);
        }
        h.ctx.message_processor = nullptr;
        h.ctx.connman.reset();
    }

    std::unique_ptr<CNode> Connect(int id, uint32_t ipv4, int height, bool inbound = true) {
        NetProtocol::CAddress a;
        a.SetIPv4(ipv4);
        a.port = 19444;
        auto n = std::make_unique<CNode>(id, a, inbound);
        n->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
        BOOST_REQUIRE(h.ctx.peer_manager->RegisterNode(id, n.get(), a, inbound));
        auto p = h.ctx.peer_manager->GetPeer(id);
        BOOST_REQUIRE(p != nullptr);
        p->best_known_height = height;
        return n;
    }

    // Feed `chain` (parent first; chain[0] at `firstHeight`) to the headers
    // manager as a peer's headers message would, and require each to be the
    // best header chain's entry at its height.
    void SeedHeaders(const std::vector<CBlockHeader>& chain, int firstHeight) {
        // Some of these headers may already be known (SeedHeader); the
        // postcondition below, not the return value, is the requirement.
        const bool accepted = h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, chain);
        BOOST_TEST_MESSAGE("rig: ProcessHeaders(" << chain.size() << " headers) returned " << accepted);
        for (size_t i = 0; i < chain.size(); ++i) {
            const int ht = firstHeight + static_cast<int>(i);
            BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->GetRandomXHashAtHeight(ht) == chain[i].GetHash(),
                "rig: header " << i << " must be the best chain's header at height " << ht);
        }
        headers = chain;
        lastHeight = firstHeight + static_cast<int>(chain.size()) - 1;
        BOOST_REQUIRE_EQUAL(h.ctx.headers_manager->GetBestHeight(), lastHeight);
    }

    // One more header on top of the seeded chain (no block, no index).
    void AppendHeader() {
        BOOST_REQUIRE(!headers.empty());
        const CBlockHeader& last = headers.back();
        CBlockHeader n;
        n.nVersion = last.nVersion;
        n.hashPrevBlock = last.GetHash();
        std::memset(n.hashMerkleRoot.data, 0xA0 + static_cast<int>(headers.size() % 16), 32);
        n.nTime = last.nTime + 60;
        n.nBits = last.nBits;
        n.nNonce = 7000 + static_cast<uint32_t>(headers.size());
        BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {n}),
            "rig: the headers manager must accept an appended header");
        headers.push_back(n);
        ++lastHeight;
        BOOST_REQUIRE_EQUAL(h.ctx.headers_manager->GetBestHeight(), lastHeight);
    }
    void AppendHeaders(int count) { for (int i = 0; i < count; ++i) AppendHeader(); }

    void Tick() { coord->Tick(); }
    void TickWithNewHeader() { AppendHeader(); coord->Tick(); }

    // Arm (or re-arm) one sentinel per registered peer. A sentinel that is
    // still tracked keeps its original time; a cleared one is added again, so
    // each check after a re-arm is evidence about the ticks since that re-arm.
    static inline int armGen = 0;
    void ArmSentinel() {
        const auto now = std::chrono::steady_clock::now();
        if (!OneSentinelIntact(kSentinelHeightHdr, kHdrPeer)) {
            uint256 hHdr;
            std::memset(hHdr.data, 0x5E, 32);
            hHdr.data[0] = static_cast<uint8_t>(++armGen);   // a cleared sentinel leaves a ROW for (peer, hash): re-arm with a fresh hash
            BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(kSentinelHeightHdr, hHdr, kHdrPeer));
            hdrSince = now;
        }
        if (blkNode && !OneSentinelIntact(kSentinelHeightBlk, kBlkPeer)) {
            uint256 hBlk;
            std::memset(hBlk.data, 0x5F, 32);
            hBlk.data[0] = static_cast<uint8_t>(++armGen);
            BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(kSentinelHeightBlk, hBlk, kBlkPeer));
            blkSince = now;
        }
        sentinelArmed = true;
    }

    bool OneSentinelIntact(int height, int peer) const {
        const auto tracked = g_node_context.block_tracker->GetTrackedHeights();
        const auto it = tracked.find(height);
        return it != tracked.end() && it->second == peer;
    }

    static long long AgeMs(std::chrono::steady_clock::time_point since) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - since).count();
    }

    // True while EVERY peer's sentinel is still tracked: no GETDATA send was
    // attempted to any peer since its sentinel was (re-)armed. The log line
    // attributes a failure to the peer that was asked.
    bool SentinelIntact(const char* tag) const {
        BOOST_REQUIRE(sentinelArmed);
        const bool hdrIntact = OneSentinelIntact(kSentinelHeightHdr, kHdrPeer);
        const bool blkIntact = !blkNode || OneSentinelIntact(kSentinelHeightBlk, kBlkPeer);
        const long long hdrAge = AgeMs(hdrSince);
        const long long blkAge = blkNode ? AgeMs(blkSince) : 0;
        BOOST_REQUIRE_MESSAGE(hdrAge < kNearTipStallTimeoutMs && blkAge < kNearTipStallTimeoutMs,
            tag << ": a sentinel is past the near-tip stall timeout (" << hdrAge << " / " << blkAge
                << " ms) — the instrument cannot tell a request from a timeout");
        BOOST_TEST_MESSAGE(tag << ": headers-peer sentinel " << (hdrIntact ? "intact" : "CLEARED (asked)")
                               << (blkNode ? (blkIntact ? "; blocks-peer sentinel intact"
                                                        : "; blocks-peer sentinel CLEARED (asked)") : "")
                               << ", ages " << hdrAge << " / " << blkAge << " ms");
        return hdrIntact && blkIntact;
    }

    std::chrono::steady_clock::time_point hdrSince{std::chrono::steady_clock::now()};
    std::chrono::steady_clock::time_point blkSince{std::chrono::steady_clock::now()};
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(process_new_block_fixture_tests, SlotClockViolationFixture)

// ============================================================================
// CASE 1 — CON-9 PLACEMENT.
// The merkle twin, delivered through the real ProcessNewBlock on a fresh chain
// (parent = tip), must be rejected BEFORE the first byte is persisted: no
// block bytes under H, no index with data or a failure stamp. Then the honest
// block for the SAME hash H must connect and become tip.
// ============================================================================
BOOST_AUTO_TEST_CASE(con9_positive_control_honest_block_connects_under_headers_identity) {
    PnbHarness h("c1-control", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);

    BOOST_REQUIRE(!h.db.BlockExists(H));
    BlockProcessResult r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "honest block must become the tip");
    BOOST_CHECK_MESSAGE(h.db.BlockExists(H), "honest block bytes must be persisted under H");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, tp.B), "stored bytes under H must be the honest block");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK(p->HaveData());
    BOOST_CHECK(!p->IsInvalid());
    BOOST_CHECK(p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK_MESSAGE(h.log->SawConnect(H), "ConnectTip must have been reached for the honest block");
}

BOOST_AUTO_TEST_CASE(con9_twin_rejected_before_persist_then_honest_connects) {
    PnbHarness h("c1-twin", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);
    BOOST_REQUIRE(!h.db.BlockExists(H));
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);

    // --- The twin arrives first (the attack ordering). ---------------------
    BlockProcessResult r = h.Deliver(tp.M);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "twin must be rejected with VALIDATION_ERROR (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(H),
        "PLACEMENT: the twin's bytes must NOT be persisted under H (Phase 2.75 precedes Phase 3/4 writes)");
    CheckIndexHasNoDataAndNoFailure(H, "after twin");
    uint32_t st = 0;
    BOOST_CHECK_MESSAGE(!h.ReadPersistedStatus(H, st),
        "no block index may be persisted for H after the twin (persisted nStatus=0x" << std::hex << st << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, "tip must be unchanged after the twin");
    BOOST_CHECK_MESSAGE(!h.log->SawConnect(H), "ConnectTip must NOT have been reached by the twin");

    // --- The honest block for the SAME hash then lands. --------------------
    r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED after the twin was rejected (got "
        << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "honest block must become the tip");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, tp.B), "stored bytes under H must be the honest block");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK(p->HaveData() && !p->IsInvalid() && (p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    BOOST_CHECK(h.log->SawConnect(H));
}

// ============================================================================
// CASE 2 — CON-9 REPAIR.
// A node left by an OLD binary has the twin's bytes under H and
// BLOCK_FAILED_VALID on H's index. When the honest block arrives the stored
// bytes must be replaced, the stamp cleared, and the block must become tip.
// Arm 3 is the discriminator: an HONESTLY earned stamp (content-valid bytes)
// must not be touched. Arm 4 is the #270-cleared state (stamp already
// cleared, twin bytes still on disk): the repair must fire on
// HAVE_DATA && level < VALID_CHAIN, not on the stamp. Arm 5 is the in-band
// EVICT path (review B5).
// ============================================================================
namespace {
// Hand-poison the db the way the OLD binary left it: `bytes` stored under H,
// index for H present with HAVE_DATA (+ optional FAILED_VALID), NOT connected.
void PoisonHash(PnbHarness& h, const uint256& H, const CBlock& bytes, bool stampFailed) {
    BOOST_REQUIRE(h.db.WriteBlock(H, bytes));
    auto pidx = std::make_unique<CBlockIndex>(bytes);
    pidx->phashBlock = H;
    pidx->pprev = h.pGenesis;
    pidx->nHeight = 1;
    pidx->BuildChainWork();
    pidx->MarkBlockReceived();
    if (stampFailed) pidx->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
    BOOST_REQUIRE(h.db.WriteBlockIndex(H, *pidx));
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(H, std::move(pidx)));
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_REQUIRE(p->HaveData());
    BOOST_REQUIRE_EQUAL(p->IsInvalid(), stampFailed);
    BOOST_REQUIRE(!(p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    BOOST_REQUIRE(h.StoredBytesEqual(H, bytes));
}
} // namespace

BOOST_AUTO_TEST_CASE(con9_repair_positive_control_honest_block_connects) {
    PnbHarness h("c2-control", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);
    BlockProcessResult r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED on a clean db (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK(h.TipHash() == H);
    BOOST_CHECK(h.StoredBytesEqual(H, tp.B));
}

BOOST_AUTO_TEST_CASE(con9_repair_replaces_twin_bytes_and_clears_stamp) {
    PnbHarness h("c2-repair", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);

    PoisonHash(h, H, tp.M, /*stampFailed=*/true);

    BlockProcessResult r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED on a poisoned hash (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, tp.B),
        "REPAIR: stored bytes under H must have been replaced by the honest block");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK_MESSAGE(!p->IsInvalid(), "REPAIR: in-memory failure stamp must be cleared");
    uint32_t st = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, st));
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "REPAIR: persisted failure stamp must be cleared (nStatus=0x" << std::hex << st << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "repaired block must become the tip");
    BOOST_CHECK(h.log->SawConnect(H));
}

BOOST_AUTO_TEST_CASE(con9_repair_leaves_honestly_earned_stamp_alone) {
    PnbHarness h("c2-honest-stamp", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);

    // Content-VALID bytes under H with a failure stamp: the stamp was earned at
    // ConnectTip for a real reason (bad sig / coinbase / ...). Nothing may change.
    PoisonHash(h, H, tp.B, /*stampFailed=*/true);

    BlockProcessResult r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "an honestly stamped hash must stay rejected (got " << BlockProcessResultToString(r) << ")");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK_MESSAGE(p->IsInvalid(), "honestly earned stamp must remain in memory");
    uint32_t st = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, st));
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_FAILED_VALID) != 0, "honestly earned stamp must remain on disk");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, tp.B), "stored bytes must be untouched");
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, "tip must not move");
    BOOST_CHECK(!h.log->SawConnect(H));
}

// The BUG #270 sequence (ibd_coordinator.cpp ~1845-1890) clears FAILED_MASK
// on H when the node falls >10 behind, leaving: twin bytes on disk, HAVE_DATA
// set, NO failure bit, not VALID_CHAIN. On 376de342 the gate was
// `IsInvalid()` and did not fire here (the honest arrival connected on its own
// bytes while the DB kept the twin — served to peers, read back for undo).
// Since 2a192857/241fdf7c the gate is HAVE_DATA && level < VALID_CHAIN &&
// BlockExists, with storedIsTwin load-bearing -> stored bytes replaced.
// (Was EXPECTED-RED on 376de342; flipped green untouched on 241fdf7c.)
BOOST_AUTO_TEST_CASE(con9_repair_fires_on_bug270_cleared_state) {
    PnbHarness h("c2-270", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);

    PoisonHash(h, H, tp.M, /*stampFailed=*/false);  // #270 already cleared the stamp

    BlockProcessResult r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "honest block must become the tip");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, tp.B),
        "stored bytes under H must be the honest block after the honest arrival, even when the "
        "stamp was already cleared by BUG #270");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK(p->HaveData() && !p->IsInvalid() && (p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
}

// Arm 5 — EVICT (review B5, the in-band route). BUG #270 re-feeds the STORED
// bytes through ProcessNewBlock with peer_id = -1. On the pre-fold code the
// twin was rejected by 2.75 and left on disk with HAVE_DATA set, so FetchBlocks
// never re-requested it and the node stayed stuck. Now: the stored twin is
// erased, HAVE_DATA is cleared and the level drops to VALID_HEADER (in memory
// AND on disk), so FetchBlocks no longer counts the block as held and the
// honest block can be requested again and, when it arrives, connects.
// Tracker (updated in place for the v4.6.0 port, contract A-27 "T1-T4 touch
// no tracker entry" and A-14): the refused re-feed is not a delivery, so the
// in-flight request for H held by peer 0 stays tracked (a W cell). e18
// released that entry at the 2.75 refusal; the port does not.
BOOST_AUTO_TEST_CASE(con9_evict_stored_twin_refed_by_self_so_block_is_rerequested) {
    PnbHarness h("c2-evict", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);

    PoisonHash(h, H, tp.M, /*stampFailed=*/false);  // #270-cleared shape: HAVE_DATA, level TRANSACTIONS, no stamp
    {
        CBlockIndex* p = g_chainstate.GetBlockIndex(H);
        BOOST_REQUIRE_EQUAL(p->nStatus & CBlockIndex::BLOCK_VALID_MASK,
                            static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_TRANSACTIONS));
    }
    // The fetcher is tracking height 1 (as it would be during IBD).
    TrackerWindow w;  // W cell: the first tracker operation is the next line
    BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(1, H, /*peer=*/0));
    BOOST_REQUIRE(g_node_context.block_tracker->IsTracked(1));

    // Re-feed the STORED twin bytes with peer_id = -1 (what #270 does).
    CBlock stored;
    BOOST_REQUIRE(h.db.ReadBlock(H, stored));
    BOOST_REQUIRE(stored.vtx == tp.M.vtx);
    BlockProcessResult r = h.Deliver(stored, nullptr, /*peer=*/-1);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "re-fed stored twin must be rejected (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(H), "EVICT: the stored twin bytes must be erased from the db");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK_MESSAGE(!p->HaveData(), "EVICT: HAVE_DATA must be cleared on the in-memory index");
    BOOST_CHECK_MESSAGE((p->nStatus & CBlockIndex::BLOCK_VALID_MASK) == CBlockIndex::BLOCK_VALID_HEADER,
        "EVICT: in-memory level must drop to VALID_HEADER (nStatus=0x" << std::hex << p->nStatus << ")");
    BOOST_CHECK(!p->IsInvalid());
    uint32_t st = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, st));
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_HAVE_DATA) == 0,
        "EVICT: HAVE_DATA must be cleared on the PERSISTED index (nStatus=0x" << std::hex << st << ")");
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_VALID_MASK) == CBlockIndex::BLOCK_VALID_HEADER,
        "EVICT: persisted level must be VALID_HEADER (nStatus=0x" << std::hex << st << ")");
    {
        const auto tracked = g_node_context.block_tracker->GetTrackedHeights();
        const auto it = tracked.find(1);
        BOOST_CHECK_MESSAGE(it != tracked.end() && it->second == 0,
            "EVICT (A-27/A-14): the refused re-feed is no delivery — the in-flight entry for height 1 "
            "held by peer 0 must stay tracked");
        BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(H) == 1,
            "EVICT (A-27/A-14): the tracked entry must still be the request for H");
    }
    w.Check("con9 EVICT tracker");
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, "tip must not move on eviction");

    // The honest block is re-requested and arrives.
    r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED after the eviction (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "honest block must become the tip");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, tp.B), "stored bytes under H must be the honest block");
    p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK(p->HaveData() && !p->IsInvalid() && (p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    BOOST_CHECK(h.log->SawConnect(H));
}

// ============================================================================
// ROUND 3 — the other two 2.75 predicates, peer scoring, and the stamped evict.
// ============================================================================

// DOUBLE-SPEND: two distinct txs in one block spending the SAME outpoint.
// Merkle-consistent, no duplicate txid — only CheckNoDoubleSpends separates it
// from the control. Must be rejected BEFORE persist. Control first: the same
// block shape with DISTINCT inputs connects.
BOOST_AUTO_TEST_CASE(r3_double_spend_positive_control_distinct_inputs_connect) {
    PnbHarness h("r3-ds-control", IdentityMode::HeadersManagerBelowCheckpoint);
    std::vector<CTransactionRef> txs{MakeCoinbaseLikeTx(0x11),
                                     MakeSpendingTx(0x77, 0x01), MakeSpendingTx(0x78, 0x02)};
    CBlock B = MakeChildBlock(h.pGenesis, txs, 21);
    {
        CBlockValidator v; std::vector<CTransactionRef> d; std::string err;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(B, d, err));
        BOOST_REQUIRE_EQUAL(d.size(), 3u);
        BOOST_REQUIRE(v.CheckNoDoubleSpends(d, err));
    }
    const uint256 H = h.SeedHeader(B, 1);
    BlockProcessResult r = h.Deliver(B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "distinct-input block must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK(h.TipHash() == H);
    BOOST_CHECK(h.StoredBytesEqual(H, B));
    BOOST_CHECK(h.log->SawConnect(H));
}

// A-16 / B-05: updated IN PLACE for the v4.6.0 port of the v4.5.3 rules. The
// case name is kept for traceability with the contract's B-05 list; the case
// now pins STORE-THEN-JUDGE. The body commits to its header (merkle root and
// txids consistent), so it is a block, and whether that block is valid is a
// connect-time question: an in-block double spend is refused by ConnectTip's
// CHECK 4 (connect_checks.cpp), which persists BLOCK_FAILED_VALID on it, as
// v4.5.3 and Bitcoin Core do. Arrival stores the bytes and scores no one on
// the non-orphan path. Fixture: H's parent is the active tip, so H's chain has
// strictly more work and activation reaches ConnectTip. The ConnectTip
// stand-in applies CHECK 4's rule through its own code (SpendsAnOutpointTwice).
BOOST_AUTO_TEST_CASE(r3_double_spend_block_rejected_before_persist) {
    PnbHarness h("r3-ds", IdentityMode::HeadersManagerBelowCheckpoint);
    std::vector<CTransactionRef> txs{MakeCoinbaseLikeTx(0x11),
                                     MakeSpendingTx(0x77, 0x01), MakeSpendingTx(0x77, 0x02)};
    BOOST_REQUIRE(txs[1]->GetHash() != txs[2]->GetHash());          // not a dup-txid twin
    BOOST_REQUIRE(txs[1]->vin[0].prevout == txs[2]->vin[0].prevout); // same outpoint
    CBlock DS = MakeChildBlock(h.pGenesis, txs, 22);
    {
        CBlockValidator v; std::vector<CTransactionRef> d; std::string err;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(DS, d, err));
        BOOST_REQUIRE(v.VerifyMerkleRoot(DS, d, err));
        BOOST_REQUIRE(v.CheckNoDuplicateTransactions(d, err));
        BOOST_CHECK_MESSAGE(!v.CheckNoDoubleSpends(d, err),   // CHECK, not REQUIRE: under the Mds mutation the delivery-level assertions below must still run and be seen RED
            "adverse input must be real: the double-spend predicate alone must fail");
    }
    h.log->accept = [](const CBlock& b) { return !SpendsAnOutpointTwice(b); };
    BOOST_REQUIRE_MESSAGE(!h.log->accept(DS), "the ConnectTip oracle must refuse the adverse input");
    const uint256 H = h.SeedHeader(DS, 1);
    BOOST_REQUIRE(!h.db.BlockExists(H));
    BOOST_REQUIRE(h.pGenesis->GetBlockHash() == h.TipHash());  // strictly-more-work: H's parent is the tip
    const int P = h.AddPeer();

    TrackerWindow w;  // W cell: the first tracker operation is the next line
    BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(1, H, P));  // P was asked for H

    BlockProcessResult r = h.Deliver(DS, nullptr, P);
    BOOST_TEST_MESSAGE("double-spend block from peer: " << BlockProcessResultToString(r));
    BOOST_CHECK_MESSAGE(h.db.BlockExists(H) && h.StoredBytesEqual(H, DS),
        "A-16: a committing body is STORED under H before it is judged");
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(H) == 1,
        "A-16: activation must reach ConnectTip exactly once (got " << h.log->ConnectCount(H) << ")");
    {
        CBlockIndex* p = g_chainstate.GetBlockIndex(H);
        BOOST_CHECK_MESSAGE(p != nullptr && p->HaveData()
                                && (p->nStatus & CBlockIndex::BLOCK_FAILED_VALID),
            "A-16: in memory H must hold BLOCK_HAVE_DATA and BLOCK_FAILED_VALID (nStatus=0x"
            << TestHex(static_cast<unsigned long long>((p ? p->nStatus : 0u))) << ")");
        uint32_t st = 0;
        BOOST_CHECK_MESSAGE(h.ReadPersistedStatus(H, st)
                                && (st & CBlockIndex::BLOCK_HAVE_DATA)
                                && (st & CBlockIndex::BLOCK_FAILED_VALID),
            "A-16: on disk H must hold BLOCK_HAVE_DATA and BLOCK_FAILED_VALID (nStatus=0x"
            << TestHex(static_cast<unsigned long long>(st)) << ")");
    }
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, "A-16: the active tip must not move");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-16: the sender of a committing, connect-invalid body is not scored (score="
        << h.ctx.peer_manager->GetMisbehaviorScore(P) << ")");
    {
        auto peer = h.ctx.peer_manager->GetPeer(P);
        BOOST_REQUIRE(peer != nullptr);
        BOOST_CHECK_MESSAGE(!peer->IsBanned(), "A-16: the sender must not be banned");
    }
    BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(H) == -1
                            && !g_node_context.block_tracker->IsTracked(1),
        "A-16: the request for H is released by hash (delivered, then judged)");

    // Re-arrival: PHASE 3's invalid-index branch — no re-activation.
    r = h.Deliver(DS, nullptr, P);
    BOOST_TEST_MESSAGE("re-arrival: " << BlockProcessResultToString(r));
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(H) == 1,
        "A-16: a re-arrival must not re-activate H (ConnectTip calls=" << h.log->ConnectCount(H) << ")");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, DS), "A-16: the stored bytes survive the re-arrival");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(P) == 0, "A-16: the re-arrival scores no one");
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, "A-16: the tip still has not moved");

    // Not re-requested: one pass of the real fetcher over H's height.
    {
        IbdRig rig(h, /*headerPeerHeight=*/1, /*blocksPeerHeight=*/0);
        rig.SeedHeaders({DS}, 1);
        rig.ArmSentinel();
        rig.Tick();
        BOOST_CHECK_MESSAGE(rig.SentinelIntact("A-16 fetcher pass"),
            "A-16: the fetcher must not re-request H (HAVE_DATA + BLOCK_FAILED_VALID)");
        BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(H) == -1,
            "A-16: H must not be tracked as in flight after the fetcher pass");
    }
    w.Check("A-16");

    // Restart: the stamp and the bytes read back from the reopened datadir.
    h.Restart();
    {
        uint32_t st = 0;
        BOOST_CHECK_MESSAGE(h.ReadPersistedStatus(H, st)
                                && (st & CBlockIndex::BLOCK_FAILED_VALID)
                                && (st & CBlockIndex::BLOCK_HAVE_DATA),
            "A-16: after a restart H's persisted index still holds BLOCK_FAILED_VALID and "
            "BLOCK_HAVE_DATA (nStatus=0x" << TestHex(static_cast<unsigned long long>(st)) << ")");
        BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, DS), "A-16: after a restart the bytes are still stored");
        BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, "A-16: after a restart the tip is unchanged");
        CheckBitsInMemoryIfPresent(H, CBlockIndex::BLOCK_FAILED_VALID, "A-16 after restart (H)");
    }
}

// A-16 (P2-03), equal work: H is a SIBLING of the active tip, so its chain has
// exactly the active chain's work, activation does not reorg to it, and
// ConnectTip never judges it. The committing body is stored (HAVE_DATA, index
// written) and carries no stamp; the tip does not move; the fetcher does not
// ask for it again (it visits only heights above the active tip,
// ibd_coordinator.cpp:1468).
BOOST_AUTO_TEST_CASE(r3_double_spend_block_at_equal_work_stored_not_judged) {
    PnbHarness h("r3-ds-equal", IdentityMode::HeadersManagerBelowCheckpoint);
    h.log->accept = [](const CBlock& b) { return !SpendsAnOutpointTwice(b); };

    // The active tip A at height 1.
    CBlock A = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0xA1), MakeInputlessTx(0xA2)}, 51);
    const uint256 hA = h.SeedHeader(A, 1);
    BOOST_REQUIRE(h.Deliver(A) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE(h.TipHash() == hA);

    // H: a committing double-spend body whose parent is genesis (A's sibling).
    std::vector<CTransactionRef> txs{MakeCoinbaseLikeTx(0x12),
                                     MakeSpendingTx(0x79, 0x01), MakeSpendingTx(0x79, 0x02)};
    CBlock DS = MakeChildBlock(h.pGenesis, txs, 52);
    {
        CBlockValidator v; std::vector<CTransactionRef> d; std::string err;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(DS, d, err));
        BOOST_REQUIRE(v.VerifyMerkleRoot(DS, d, err));
        BOOST_REQUIRE(v.CheckNoDuplicateTransactions(d, err));
    }
    BOOST_REQUIRE(SpendsAnOutpointTwice(DS));
    const uint256 H = DS.GetHash();  // A's header holds height 1, so the arrival computes H's own hash
    BOOST_REQUIRE(H != hA);
    const int P = h.AddPeer();

    TrackerWindow w;  // W cell: tracker/fetcher state asserted below
    BlockProcessResult r = h.Deliver(DS, nullptr, P);
    BOOST_TEST_MESSAGE("equal-work double-spend block from peer: " << BlockProcessResultToString(r));
    BOOST_CHECK_MESSAGE(h.db.BlockExists(H) && h.StoredBytesEqual(H, DS),
        "A-16 equal work: the committing body is STORED under H");
    {
        CBlockIndex* p = g_chainstate.GetBlockIndex(H);
        BOOST_CHECK_MESSAGE(p != nullptr && p->HaveData() && !p->IsInvalid(),
            "A-16 equal work: in memory H holds BLOCK_HAVE_DATA and no BLOCK_FAILED_* (nStatus=0x"
            << TestHex(static_cast<unsigned long long>((p ? p->nStatus : 0u))) << ")");
        uint32_t st = 0;
        BOOST_CHECK_MESSAGE(h.ReadPersistedStatus(H, st)
                                && (st & CBlockIndex::BLOCK_HAVE_DATA)
                                && (st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
            "A-16 equal work: on disk H holds BLOCK_HAVE_DATA and no BLOCK_FAILED_* (nStatus=0x"
            << TestHex(static_cast<unsigned long long>(st)) << ")");
    }
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(H) == 0, "A-16 equal work: ConnectTip never judges H");
    BOOST_CHECK_MESSAGE(h.TipHash() == hA, "A-16 equal work: the active tip stays A");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "A-16 equal work: the sender is not scored (score=" << h.ctx.peer_manager->GetMisbehaviorScore(P) << ")");
    {
        IbdRig rig(h, /*headerPeerHeight=*/1, /*blocksPeerHeight=*/0);
        rig.ArmSentinel();
        rig.Tick();
        BOOST_CHECK_MESSAGE(rig.SentinelIntact("A-16 equal-work fetcher pass"),
            "A-16 equal work: the fetcher must not request H");
        BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(H) == -1,
            "A-16 equal work: H must not be tracked as in flight");
    }
    w.Check("A-16 equal work");
}

// MERKLE-MISMATCH: honest txs, header root altered. Phase 1 refuses to borrow
// H's identity (header differs), computes the block's own hash, and 2.75
// rejects it on VerifyMerkleRoot before persist. The honest block then lands.
BOOST_AUTO_TEST_CASE(r3_merkle_mismatch_rejected_before_persist_then_honest_connects) {
    PnbHarness h("r3-merkle", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);

    CBlock bad = tp.B;
    bad.hashMerkleRoot.data[0] ^= 0xFF;
    bad.InvalidateCache();
    {
        CBlockValidator v; std::vector<CTransactionRef> d; std::string err;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(bad, d, err));
        BOOST_REQUIRE_MESSAGE(!v.VerifyMerkleRoot(bad, d, err), "adverse input must be real: root mismatch");
    }
    const uint256 ownHash = bad.GetHash();
    BOOST_REQUIRE(ownHash != H);

    BlockProcessResult r = h.Deliver(bad);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "merkle-mismatch block must be rejected (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(H), "nothing may be written under the honest identity H");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(ownHash), "nothing may be written under the block's own hash");
    CheckIndexHasNoDataAndNoFailure(H, "after merkle-mismatch (H)");
    CheckIndexHasNoDataAndNoFailure(ownHash, "after merkle-mismatch (own hash)");
    uint32_t st = 0;
    BOOST_CHECK(!h.ReadPersistedStatus(H, st));
    BOOST_CHECK(!h.ReadPersistedStatus(ownHash, st));
    BOOST_CHECK(h.TipHash() == h.genesisHash);

    r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED after the mismatch (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK(h.TipHash() == H);
    BOOST_CHECK(h.StoredBytesEqual(H, tp.B));
}

// PEER SCORING through a real CPeerManager. Control: an honest block from
// peer P leaves P's score at 0 and P unbanned. Adverse (v4.6.0 port,
// contract A-13, inverted in place): the twin from P leaves P's score at 0
// and P unbanned, and it is not a delivery.
BOOST_AUTO_TEST_CASE(r3_peer_scoring_positive_control_honest_block_leaves_score_zero) {
    PnbHarness h("r3-score-control", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);
    const int P = h.AddPeer();
    BlockProcessResult r = h.Deliver(tp.B, nullptr, P);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block from peer must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_EQUAL(h.ctx.peer_manager->GetMisbehaviorScore(P), 0);
    auto peer = h.ctx.peer_manager->GetPeer(P);
    BOOST_REQUIRE(peer != nullptr);
    BOOST_CHECK(!peer->IsBanned());
    BOOST_CHECK(h.TipHash() == H);
}

// A-13 / B-05: inverted IN PLACE for the v4.6.0 port of the v4.5.3 rules.
// Renamed from `r3_peer_scoring_twin_scores_100_and_bans_sender`, which
// asserted score >= 100 and a ban. Why the sender is not scored: a body that
// does not commit to its header (here the duplicate-tail twin) says nothing
// about the peer that relayed it. An honest, not-yet-upgraded node can serve
// such a body, so the sender cannot be judged by it. The refusal therefore
// carries no penalty: score 0, no ban. It is also no delivery: the in-flight
// request for H stays tracked (a W cell, contract §3.1).
BOOST_AUTO_TEST_CASE(r3_peer_scoring_twin_scores_0_and_does_not_ban_sender) {
    PnbHarness h("r3-score", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);
    const int P = h.AddPeer();
    TrackerWindow w;  // W cell: the first tracker operation is the next line
    BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(1, H, P));  // P was asked for H
    BlockProcessResult r = h.Deliver(tp.M, nullptr, P);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "twin from peer must be rejected (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK(!h.db.BlockExists(H));
    CheckIndexHasNoDataAndNoFailure(H, "A-13 after the twin from a peer");
    const int score = h.ctx.peer_manager->GetMisbehaviorScore(P);
    BOOST_CHECK_MESSAGE(score == 0,
        "A-13: a non-committing body does not score its sender (score=" << score << ")");
    auto peer = h.ctx.peer_manager->GetPeer(P);
    BOOST_REQUIRE(peer != nullptr);
    BOOST_CHECK_MESSAGE(!peer->IsBanned(), "A-13: the sender must not be banned");
    {
        const auto tracked = g_node_context.block_tracker->GetTrackedHeights();
        const auto it = tracked.find(1);
        BOOST_CHECK_MESSAGE(it != tracked.end() && it->second == P,
            "A-13/A-14: no delivery — the in-flight entry for height 1 held by P must stay tracked");
        BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(H) == 1,
            "A-13/A-14: no delivery — the tracked entry must still be the request for H");
        BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetPeerInFlightCount(P) == 1,
            "A-13/A-14: P's in-flight count must be unchanged");
    }
    w.Check("A-13");
}

// STAMPED EVICT (pre-#270 shape): twin bytes under H AND BLOCK_FAILED_VALID.
// The node itself never re-requests an IsInvalid() hash, so the only way the
// stored twin is re-judged is a re-feed. Re-feeding it (peer_id = -1) must
// evict the bytes, clear HAVE_DATA, drop the level to VALID_HEADER AND clear
// the stamp — in memory and on disk — so the honest block, when it arrives,
// connects with NO startup pass and no #270. (Mutation: delete the EVICT arm's
// ReconsiderBlockImpl -> the honest arrival merges into the stamped index and
// this case reddens.)
// Tracker (updated in place for the v4.6.0 port, contract A-27 "T1-T4 touch
// no tracker entry" and A-14): the refused re-feed is not a delivery, so the
// in-flight request for H held by peer 0 stays tracked (a W cell). e18
// released that entry at the 2.75 refusal; the port does not.
BOOST_AUTO_TEST_CASE(r3_stamped_evict_clears_stamp_then_honest_connects_without_startup_pass) {
    PnbHarness h("r3-stamped-evict", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);

    PoisonHash(h, H, tp.M, /*stampFailed=*/true);
    TrackerWindow w;  // W cell: the first tracker operation is the next line
    BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(1, H, /*peer=*/0));

    CBlock stored;
    BOOST_REQUIRE(h.db.ReadBlock(H, stored));
    BOOST_REQUIRE(stored.vtx == tp.M.vtx);
    BlockProcessResult r = h.Deliver(stored, nullptr, /*peer=*/-1);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "re-fed stored twin must be rejected (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(H), "EVICT: stored twin bytes must be erased");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK_MESSAGE(!p->HaveData(), "EVICT: HAVE_DATA cleared in memory");
    BOOST_CHECK_MESSAGE((p->nStatus & CBlockIndex::BLOCK_VALID_MASK) == CBlockIndex::BLOCK_VALID_HEADER,
        "EVICT: level VALID_HEADER in memory (nStatus=0x" << std::hex << p->nStatus << ")");
    BOOST_CHECK_MESSAGE(!p->IsInvalid(),
        "EVICT: the failure stamp earned by the evicted bytes must be cleared in memory (nStatus=0x"
        << std::hex << p->nStatus << ")");
    uint32_t st = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, st));
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_HAVE_DATA) == 0, "EVICT: HAVE_DATA cleared on disk (0x" << std::hex << st << ")");
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_VALID_MASK) == CBlockIndex::BLOCK_VALID_HEADER,
        "EVICT: level VALID_HEADER on disk (0x" << std::hex << st << ")");
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "EVICT: failure stamp cleared on disk (0x" << std::hex << st << ")");
    {
        const auto tracked = g_node_context.block_tracker->GetTrackedHeights();
        const auto it = tracked.find(1);
        BOOST_CHECK_MESSAGE(it != tracked.end() && it->second == 0,
            "EVICT (A-27/A-14): the refused re-feed is no delivery — the in-flight entry for height 1 "
            "held by peer 0 must stay tracked");
        BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(H) == 1,
            "EVICT (A-27/A-14): the tracked entry must still be the request for H");
    }
    w.Check("r3 stamped EVICT tracker");
    BOOST_CHECK(h.TipHash() == h.genesisHash);

    // Honest block arrives — no startup pass, no #270 — and must connect.
    r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED straight after the stamped evict (got "
        << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "honest block must become the tip");
    BOOST_CHECK(h.StoredBytesEqual(H, tp.B));
    p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK(p->HaveData() && !p->IsInvalid() && (p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    BOOST_CHECK(h.log->SawConnect(H));
}

// ============================================================================
// CASE 3 — CON-10 BORROWED IDENTITY.
// The headers manager holds the honest header H at tip+1. A block whose header
// DIFFERS from H (same prev, same nBits, different merkle root over
// self-consistent txs) arrives. On 376de342 Phase 1 keys it under H's hash
// without comparing headers. Contract: the block must NOT be written under H's
// hash and H's index must get no failure stamp; the honest block must still be
// able to land. (Arm 2 was EXPECTED-RED on 376de342 — X was stored under H,
// H stamped 0x2b, honest locked out — and flipped green untouched on
// 2a192857, which compares the arriving header field-by-field to the stored
// header before borrowing. Mutation: `if (!sameHeader)` -> `if (false)`.)
// ============================================================================
BOOST_AUTO_TEST_CASE(con10_positive_control_honest_header_lands_under_its_own_identity) {
    PnbHarness h("c3-control", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);
    // ConnectTip stand-in judges like the real one would: only the honest bytes pass.
    const std::vector<uint8_t> honestVtx = tp.B.vtx;
    h.log->accept = [honestVtx](const CBlock& b) { return b.vtx == honestVtx; };

    BlockProcessResult r = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED under its own header's identity (got "
        << BlockProcessResultToString(r) << ")");
    BOOST_CHECK(h.TipHash() == H);
    BOOST_CHECK(h.StoredBytesEqual(H, tp.B));
}

BOOST_AUTO_TEST_CASE(con10_foreign_header_must_not_borrow_H_identity) {
    PnbHarness h("c3-borrow", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis);
    const uint256 H = h.SeedHeader(tp.B, 1);
    const std::vector<uint8_t> honestVtx = tp.B.vtx;
    h.log->accept = [honestVtx](const CBlock& b) { return b.vtx == honestVtx; };

    // X: same prev, same nBits, same time — DIFFERENT merkle root over a
    // self-consistent tx list (passes every context-free check on its own).
    std::vector<CTransactionRef> xTxs{MakeCoinbaseLikeTx(0x44), MakeInputlessTx(0x55)};
    CBlock X = MakeChildBlock(h.pGenesis, xTxs, /*nonce=*/9);
    X.nTime = tp.B.nTime;
    X.nBits = tp.B.nBits;
    BOOST_REQUIRE(X.hashMerkleRoot != tp.B.hashMerkleRoot);
    {
        CBlockValidator v; std::vector<CTransactionRef> txs; std::string err;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(X, txs, err));
        BOOST_REQUIRE(v.VerifyMerkleRoot(X, txs, err));
        BOOST_REQUIRE(v.CheckNoDuplicateTransactions(txs, err));
    }
    BOOST_REQUIRE(!h.db.BlockExists(H));

    BlockProcessResult rx = h.Deliver(X);
    BOOST_TEST_MESSAGE("foreign block X result: " << BlockProcessResultToString(rx)
        << "; BlockExists(H)=" << h.db.BlockExists(H)
        << "; index(H)=" << (g_chainstate.GetBlockIndex(H) ? "present" : "absent"));

    BOOST_CHECK_MESSAGE(!h.db.BlockExists(H) || h.StoredBytesEqual(H, tp.B),
        "a block whose header is not H must NOT be written under H's hash");
    if (CBlockIndex* p = g_chainstate.GetBlockIndex(H)) {
        BOOST_CHECK_MESSAGE(!p->IsInvalid(),
            "H's index must not be stamped for a block that is not H");
    }
    uint32_t st = 0;
    if (h.ReadPersistedStatus(H, st)) {
        BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
            "no persisted failure stamp on H (nStatus=0x" << std::hex << st << ")");
    }

    // The consequence that matters: the HONEST block for H must still land.
    BlockProcessResult rb = h.Deliver(tp.B);
    BOOST_CHECK_MESSAGE(rb == BlockProcessResult::ACCEPTED,
        "honest block must be ACCEPTED after a foreign header tried to "
        "borrow its identity (got " << BlockProcessResultToString(rb) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "honest block must become the tip");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(H, tp.B),
        "stored bytes under H must be the honest block");
}

// ============================================================================
// CASE 4 — CON-1: arrival-time DFMP verdict must be advisory.
// Chain: genesis -> A -> B2 (tip). Deliver C with parent A (on the active
// chain, NOT the tip), pre-indexed header-only the way a headers-first sync
// leaves it. Arm 1 (DFMP passes) proves the shape reaches ConnectTip once D
// (child of C) makes the C-branch heavier. The failing-verdict arms are the
// d15_ cases below (identity FAIL is rejected; a heat-only failure and
// STATE_UNAVAILABLE stay advisory; the body gate runs first).
// ============================================================================
namespace {
struct Con1Chain {
    CBlock A, B2, C, D;
    uint256 hA, hB2, hC, hD;
    CBlockIndex* pA{nullptr};
};

// These cases name every block by a SYNTHETIC precomputed hash (SmallHash /
// HugeHash), so no RandomX work is needed. Since the v4.6.0 port (contract
// A-17, the CON-10 predicate), a caller's precomputed hash is adopted only
// when the headers manager holds, under that hash, a header field-equal to
// the block's; otherwise the block's own hash is computed. So each block's
// header is first filed under its synthetic hash — the record a headers sync
// leaves for a block known by that hash. The headers manager is created for
// these cases only (their IdentityMode has none): on the precomputed-hash
// path ProcessNewBlock reads it only for that adoption check, and the
// no-work reject's InvalidateHeader on it changes nothing these cases assert.
// On e18 the precomputed hash is adopted unchecked, so the filing is inert
// there.
void FilePrecomputedIdentity(PnbHarness& h, const CBlock& b, const uint256& id) {
    if (!h.ctx.headers_manager) h.ctx.headers_manager = std::make_unique<CHeadersManager>();
    h.ctx.headers_manager->OnBlockActivated(b, id);
    CBlockHeader stored;
    BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->GetHeader(id, stored),
        "the header must be filed under its precomputed identity");
    BOOST_REQUIRE(stored.nVersion == b.nVersion && stored.hashPrevBlock == b.hashPrevBlock
                  && stored.hashMerkleRoot == b.hashMerkleRoot && stored.nTime == b.nTime
                  && stored.nBits == b.nBits && stored.nNonce == b.nNonce);
}

// Deliver a history block (MIK-less coinbase) as DFMP-PRE-ACTIVATION history.
// The harness's default "below assume-valid" regime needs assume-valid
// EVIDENCE since round 2b (c3206b40: IBD or a checkpoint anchor), which this
// synced, checkpoint-free shape does not have, so a MIK-less block here is
// judged in full and its DFMP identity FAILS. Before the v4.6.0 D-15 split
// that verdict was advisory and the failure was silent; with the identity half
// restored at arrival it is a rejection. History built before DFMP activation
// is exactly what a MIK-less coinbase models, so the activation height is
// raised for the delivery and restored after it.
BlockProcessResult DeliverPreDfmp(PnbHarness& h, const CBlock& b, const uint256& hash) {
    const int saved = h.params.dfmpActivationHeight;
    h.params.dfmpActivationHeight = 999999999;
    const BlockProcessResult r = h.Deliver(b, &hash);
    h.params.dfmpActivationHeight = saved;
    return r;
}

Con1Chain BuildActiveChainAndPreindexC(PnbHarness& h) {
    Con1Chain c;
    c.A = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0xA1), MakeInputlessTx(0xA2)}, 1);
    c.hA = SmallHash(0xA1);
    FilePrecomputedIdentity(h, c.A, c.hA);
    BOOST_REQUIRE_EQUAL(static_cast<int>(DeliverPreDfmp(h, c.A, c.hA)), static_cast<int>(BlockProcessResult::ACCEPTED));
    c.pA = g_chainstate.GetBlockIndex(c.hA);
    BOOST_REQUIRE(c.pA != nullptr);
    BOOST_REQUIRE(c.pA->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);

    c.B2 = MakeChildBlock(c.pA, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 2);
    c.hB2 = SmallHash(0xB2);
    FilePrecomputedIdentity(h, c.B2, c.hB2);
    BOOST_REQUIRE_EQUAL(static_cast<int>(DeliverPreDfmp(h, c.B2, c.hB2)), static_cast<int>(BlockProcessResult::ACCEPTED));
    BOOST_REQUIRE(h.TipHash() == c.hB2);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 2);

    // Phase 2 is LIVE here (no checkpoint): a block with no work is refused.
    {
        CBlock noWork = MakeChildBlock(g_chainstate.GetTip(), {MakeCoinbaseLikeTx(0xE1)}, 99);
        uint256 hNoWork = HugeHash(0xE1);
        FilePrecomputedIdentity(h, noWork, hNoWork);
        BlockProcessResult r = h.Deliver(noWork, &hNoWork);
        BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::INVALID_POW,
            "discriminator: the PoW gate must be live in this fixture (got "
            << BlockProcessResultToString(r) << ")");
        BOOST_REQUIRE(!h.db.BlockExists(hNoWork));
    }

    // C: parent A (active chain, NOT the tip). Pre-index header-only, as a
    // headers-first sync leaves entries before their bytes arrive.
    c.C = MakeChildBlock(c.pA, {MakeCoinbaseLikeTx(0xC1), MakeInputlessTx(0xC2)}, 3);
    c.hC = SmallHash(0xC1);
    FilePrecomputedIdentity(h, c.C, c.hC);
    {
        auto pidx = std::make_unique<CBlockIndex>(c.C);
        pidx->phashBlock = c.hC;
        pidx->pprev = c.pA;
        pidx->nHeight = 2;
        pidx->BuildChainWork();
        pidx->RaiseValidity(CBlockIndex::BLOCK_VALID_HEADER);
        BOOST_REQUIRE(h.db.WriteBlockIndex(c.hC, *pidx));
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(c.hC, std::move(pidx)));
    }
    CBlockIndex* pC = g_chainstate.GetBlockIndex(c.hC);
    BOOST_REQUIRE(pC != nullptr && !pC->HaveData() && !pC->IsInvalid());

    c.D = MakeChildBlock(pC, {MakeCoinbaseLikeTx(0xD1), MakeInputlessTx(0xD2)}, 4);
    c.hD = SmallHash(0xD1);
    FilePrecomputedIdentity(h, c.D, c.hD);
    return c;
}

void AssertCReachesConnectTipViaD(PnbHarness& h, Con1Chain& c, const char* tag) {
    // C at arrival: no failure stamp, in memory or on disk.
    CBlockIndex* pC = g_chainstate.GetBlockIndex(c.hC);
    BOOST_REQUIRE(pC != nullptr);
    BOOST_CHECK_MESSAGE(!pC->IsInvalid(), tag << ": C's in-memory index must carry no BLOCK_FAILED_* at arrival");
    uint32_t st = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(c.hC, st));
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        tag << ": C's PERSISTED index must carry no BLOCK_FAILED_* at arrival (nStatus=0x" << std::hex << st << ")");
    BOOST_CHECK_MESSAGE(h.db.BlockExists(c.hC), tag << ": C's bytes must be persisted");
    BOOST_CHECK_MESSAGE(h.TipHash() == c.hB2, tag << ": C alone (equal work) must not move the tip");

    // D makes the A->C->D branch heavier: reorg B2 out, C and D reach ConnectTip.
    BlockProcessResult rd = h.Deliver(c.D, &c.hD);
    BOOST_CHECK_MESSAGE(rd == BlockProcessResult::ACCEPTED, tag << ": D must be ACCEPTED (got "
        << BlockProcessResultToString(rd) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == c.hD, tag << ": tip must be D after the reorg");
    BOOST_CHECK_MESSAGE(h.log->SawConnect(c.hC), tag << ": C must reach ConnectTip");
    BOOST_CHECK_MESSAGE(h.log->SawConnect(c.hD), tag << ": D must reach ConnectTip");
    bool sawDisconnectB2 = false;
    for (const auto& x : h.log->disconnected) if (x == c.hB2) sawDisconnectB2 = true;
    BOOST_CHECK_MESSAGE(sawDisconnectB2, tag << ": B2 must have been disconnected");
}
} // namespace

BOOST_AUTO_TEST_CASE(con1_positive_control_parent_not_tip_dfmp_passes_reaches_connecttip) {
    PnbHarness h("c4-control", IdentityMode::PrecomputedNoCheckpoint);
    Con1Chain c = BuildActiveChainAndPreindexC(h);

    // Adverse knob OFF: below dfmpAssumeValidHeight the DFMP check is hash<target
    // — but only WITH assume-valid evidence. Since the round-2b fold (c3206b40,
    // v4.6.0 integration) the skip inside CheckProofOfWorkDFMP is the shared
    // ConnectPathMaySkipDFMPChecks predicate: height <= AVH AND (IBD OR
    // checkpoint-anchored). This harness is a synced node (no sync
    // coordinator), so supply the anchor the network would have: a shipped
    // checkpoint at C's own height/hash, which C's pre-indexed header proves.
    // The arrival seam resolves the same evidence through
    // g_chainstate.IsCheckpointAnchored, so the control is judged exactly as
    // production would judge it.
    h.params.checkpoints.emplace_back(2, c.hC);
    BOOST_REQUIRE_MESSAGE(g_chainstate.IsCheckpointAnchored(2, c.hC),
        "control fixture: C must be provably checkpoint-anchored");
    // Discriminator: WITHOUT the evidence the same call is a full DFMP check and
    // C's MIK-less coinbase fails it (the round-2b HIGH this pins).
    BOOST_REQUIRE(!CheckProofOfWorkDFMP(c.C, c.hC, c.C.nBits, 2, h.params.dfmpActivationHeight));
    BOOST_REQUIRE(CheckProofOfWorkDFMP(c.C, c.hC, c.C.nBits, 2, h.params.dfmpActivationHeight,
                                       /*fInitialBlockDownload=*/false, /*fCheckpointAnchored=*/true));

    BlockProcessResult rc = h.Deliver(c.C, &c.hC);
    BOOST_CHECK_MESSAGE(rc == BlockProcessResult::ACCEPTED, "control: C must be ACCEPTED (got "
        << BlockProcessResultToString(rc) << ")");
    // The anchor was evidence for C's ARRIVAL verdict only. Drop it before D:
    // ActivateBestChain refuses any reorg whose fork point (A, height 1) is
    // below a checkpoint height (2) — "Cannot reorganize past checkpoint" —
    // and the reorg B2 -> C -> D is exactly what this control must observe.
    h.params.checkpoints.pop_back();
    AssertCReachesConnectTipViaD(h, c, "control");
}

// ============================================================================
// v4.6.0 activation discipline, Phase B (D-DIL-2026-09-24-7, D-15): the
// arrival DFMP verdict SPLITS, in all three states of CheckDFMPIdentity.
//
// CON-1 made the whole arrival DFMP verdict advisory. That is right for the
// tip-relative HEAT / MATURITY half and wrong for the IDENTITY half (coinbase
// form, MIK parse, public key, MIK signature, registration PoW), which every
// v4.5.2 node applies at arrival whatever the arrival order. Leaving the
// identity half advisory let a fork root with a bad identity on the tip's
// parent, plus one child, reorg a v4.6.0 node onto a branch every v4.5.2 node
// refuses.
//
// This case's old arm 2 ("an arrival-time DFMP failure must be advisory") used
// a MIK-less coinbase as its input, as a stand-in for a wrong-heat-state
// failure ("same branch"). With the split it is no longer the same branch, so
// the CON-1 property is re-armed with a REAL heat-only failure (d15_heat_...),
// and the MIK-less input becomes the identity-FAIL arm:
//   FAIL              -> d15_identity_failure_...: REJECTED at arrival
//                        (INVALID_POW), header invalidated in memory, NO
//                        BLOCK_FAILED_* in memory or on disk, bytes not stored,
//                        and a heavier child cannot reorg the node onto it.
//   PASS (heat fails) -> d15_heat_only_failure_...: ADVISORY (the CON-1 arm):
//                        accepted and reaches ConnectTip.
//   STATE_UNAVAILABLE -> d15_identity_state_unavailable_...: ADVISORY: no
//                        identity DB is a statement about this node.
//   ORDER             -> d15_non_committing_body_...: a body that does not
//                        commit to its header (and whose coinbase would fail
//                        the identity check) is refused by the body gate with
//                        nothing recorded, so it cannot poison the honest
//                        header; the honest block is then accepted.
// ============================================================================
namespace {
// A coinbase-form tx whose scriptSig carries a REFERENCE MIK signed for
// (prevHash, height, nTime): what an honest miner with a registered MIK emits.
CTransactionRef MakeMIKCoinbase(const DFMP::CMiningIdentityKey& mik, const uint256& prevHash,
                                int height, uint32_t nTime, uint8_t fill) {
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(mik.Sign(prevHash, height, nTime, sig));
    std::vector<uint8_t> ss{0x04, static_cast<uint8_t>(height), 0, 0, 0};
    std::vector<uint8_t> mikData;
    BOOST_REQUIRE(DFMP::BuildMIKScriptSigReference(mik.identity, sig, mikData));
    ss.insert(ss.end(), mikData.begin(), mikData.end());
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 nullPrev;
    tx.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, ss, CTxIn::SEQUENCE_FINAL));
    AddRewardOutputs(tx, 1, std::vector<uint8_t>(20, fill));
    return MakeTransactionRef(std::move(tx));
}

// An identity DB installed as DFMP::g_identityDb for the case (or none: a
// null DB is the STATE_UNAVAILABLE input), restored on exit.
struct IdentityDbScope {
    DFMP::CIdentityDB db;
    DFMP::CIdentityDB* saved{DFMP::g_identityDb};
    TempDir dir{"d15-idb"};
    bool opened{false};
    explicit IdentityDbScope(bool install) {
        if (install) {
            BOOST_REQUIRE(db.Open(dir.str()));
            opened = true;
            DFMP::g_identityDb = &db;
        } else {
            DFMP::g_identityDb = nullptr;
        }
    }
    ~IdentityDbScope() {
        DFMP::g_identityDb = saved;
        if (opened) db.Close();
    }
};

// A hash just under nBits' base target: real work for CheckProofOfWork, not
// enough for a first-seen identity's DFMP-penalised target.
uint256 JustUnderBaseTarget(uint32_t nBits) {
    uint256 t = CompactToBig(nBits);
    for (int i = 0; i < 32; ++i) {
        if (t.data[i] != 0) { t.data[i]--; break; }
        t.data[i] = 0xff;
    }
    return t;
}

void PreindexHeaderOnly(PnbHarness& h, const CBlock& blk, const uint256& hash,
                        CBlockIndex* parent, int height) {
    auto pidx = std::make_unique<CBlockIndex>(blk);
    pidx->phashBlock = hash;
    pidx->pprev = parent;
    pidx->nHeight = height;
    pidx->BuildChainWork();
    pidx->RaiseValidity(CBlockIndex::BLOCK_VALID_HEADER);
    BOOST_REQUIRE(h.db.WriteBlockIndex(hash, *pidx));
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(pidx)));
}

// genesis -> A -> B2 (tip), MIK-less coinbases judged under the harness's
// default assume-valid floor. Returns A's index.
CBlockIndex* BuildActiveAB2(PnbHarness& h, uint256& hA, uint256& hB2) {
    CBlock A = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0xA1), MakeInputlessTx(0xA2)}, 1);
    hA = SmallHash(0xA1);
    FilePrecomputedIdentity(h, A, hA);
    BOOST_REQUIRE_EQUAL(static_cast<int>(DeliverPreDfmp(h, A, hA)), static_cast<int>(BlockProcessResult::ACCEPTED));
    CBlockIndex* pA = g_chainstate.GetBlockIndex(hA);
    BOOST_REQUIRE(pA != nullptr && (pA->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    CBlock B2 = MakeChildBlock(pA, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 2);
    hB2 = SmallHash(0xB2);
    FilePrecomputedIdentity(h, B2, hB2);
    BOOST_REQUIRE_EQUAL(static_cast<int>(DeliverPreDfmp(h, B2, hB2)), static_cast<int>(BlockProcessResult::ACCEPTED));
    BOOST_REQUIRE(h.TipHash() == hB2);
    return pA;
}

// C (on A, the tip's parent) with a MIK-signed coinbase and a hash just under
// its base target, pre-indexed header-only and filed under that hash.
struct MikC {
    CBlock C;
    uint256 hC;
};
MikC MakeMikC(PnbHarness& h, const DFMP::CMiningIdentityKey& mik, CBlockIndex* pA, const uint256& hA) {
    MikC m;
    const uint32_t tC = pA->nTime + 60;
    m.C = MakeChildBlock(pA, {MakeMIKCoinbase(mik, hA, 2, tC, 0xC1), MakeInputlessTx(0xC2)}, 3);
    BOOST_REQUIRE_EQUAL(m.C.nTime, tC);
    m.hC = JustUnderBaseTarget(m.C.nBits);
    BOOST_REQUIRE(CheckProofOfWork(m.hC, m.C.nBits));
    FilePrecomputedIdentity(h, m.C, m.hC);
    PreindexHeaderOnly(h, m.C, m.hC, pA, 2);
    return m;
}

// D on C with a MIK-signed coinbase and ample work: makes the C-branch heavier.
void DeliverDAndAssertCConnects(PnbHarness& h, const DFMP::CMiningIdentityKey& mik, const uint256& hC,
                                const char* tag) {
    CBlockIndex* pC = g_chainstate.GetBlockIndex(hC);
    BOOST_REQUIRE(pC != nullptr);
    const uint32_t tD = pC->nTime + 60;
    CBlock D = MakeChildBlock(pC, {MakeMIKCoinbase(mik, hC, 3, tD, 0xD1), MakeInputlessTx(0xD2)}, 4);
    uint256 hD = SmallHash(0xD1);
    FilePrecomputedIdentity(h, D, hD);
    BlockProcessResult rd = h.Deliver(D, &hD);
    BOOST_CHECK_MESSAGE(rd == BlockProcessResult::ACCEPTED,
        tag << ": D must be ACCEPTED (got " << BlockProcessResultToString(rd) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == hD, tag << ": tip must be D after the reorg");
    BOOST_CHECK_MESSAGE(h.log->SawConnect(hC), tag << ": C must reach ConnectTip (ConnectTip is authoritative)");
}
} // namespace

BOOST_AUTO_TEST_CASE(d15_identity_failure_on_tips_parent_is_rejected_at_arrival_without_a_stamp) {
    PnbHarness h("d15-identity", IdentityMode::PrecomputedNoCheckpoint);
    Con1Chain c = BuildActiveChainAndPreindexC(h);

    // Full judgement (no assume-valid skip): C's coinbase carries no MIK, so
    // the IDENTITY verdict is FAIL (the verdict every v4.5.2 node gives C at
    // arrival) while its stateless PoW passes.
    h.params.dfmpAssumeValidHeight = 0;
    BOOST_REQUIRE_MESSAGE(CheckDFMPIdentity(c.C, c.hC, c.C.nBits, 2, h.params.dfmpActivationHeight,
                                            false, false) == DFMPIdentityVerdict::FAIL,
        "precondition: C's identity verdict is FAIL");
    BOOST_REQUIRE_MESSAGE(CheckProofOfWork(c.hC, c.C.nBits), "precondition: C's stateless PoW passes");
    BOOST_REQUIRE(h.ctx.headers_manager && !h.ctx.headers_manager->IsHashRejected(c.hC));

    BlockProcessResult rc = h.Deliver(c.C, &c.hC);
    BOOST_CHECK_MESSAGE(rc == BlockProcessResult::INVALID_POW,
        "an identity failure on the tip's parent is rejected at arrival (got "
        << BlockProcessResultToString(rc) << ")");
    BOOST_CHECK_MESSAGE(h.ctx.headers_manager->IsHashRejected(c.hC), "the header is invalidated in memory");
    // Not persisted as a verdict (the CON-1 frozen-node class stays closed).
    CBlockIndex* pC = g_chainstate.GetBlockIndex(c.hC);
    BOOST_REQUIRE(pC != nullptr);
    BOOST_CHECK_MESSAGE(!pC->IsInvalid(), "no BLOCK_FAILED_* in memory");
    uint32_t st = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(c.hC, st));
    BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "no BLOCK_FAILED_* persisted (nStatus=0x" << std::hex << st << ")");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(c.hC), "the rejected bytes are not stored");

    // A heavier child cannot reorg the node onto the rejected root.
    (void)h.Deliver(c.D, &c.hD);
    BOOST_CHECK_MESSAGE(h.TipHash() == c.hB2, "the tip must stay B2");
    BOOST_CHECK_MESSAGE(!h.log->SawConnect(c.hC), "the rejected root must never reach ConnectTip");
}

// The verdict acts only while its premise holds (re-checked under cs_main): a
// block that is ALREADY CONNECTED and is re-sent by a peer is not judged again.
// B2 connected as pre-DFMP history; with DFMP then judging in full its MIK-less
// coinbase fails the identity check, yet a re-delivery must not reject it or
// invalidate its header (a connected block may have connected through a reorg,
// which runs no DFMP check in this version or in v4.5.2).
BOOST_AUTO_TEST_CASE(d15_connected_block_resent_is_not_judged_again) {
    PnbHarness h("d15-resent", IdentityMode::PrecomputedNoCheckpoint);
    uint256 hA, hB2;
    (void)BuildActiveAB2(h, hA, hB2);
    CBlockIndex* pB2 = g_chainstate.GetBlockIndex(hB2);
    BOOST_REQUIRE(pB2 != nullptr && (pB2->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    h.params.dfmpAssumeValidHeight = 0;   // from here: full judgement
    CBlock B2;
    BOOST_REQUIRE(h.db.ReadBlock(hB2, B2));
    BOOST_REQUIRE_MESSAGE(CheckDFMPIdentity(B2, hB2, B2.nBits, 2, h.params.dfmpActivationHeight, false, false)
                          == DFMPIdentityVerdict::FAIL,
        "precondition: judged now, the connected B2's identity verdict is FAIL");

    BlockProcessResult r = h.Deliver(B2, &hB2, /*peer=*/-1);
    BOOST_CHECK_MESSAGE(r != BlockProcessResult::INVALID_POW,
        "a connected block re-sent is not rejected on the identity verdict (got "
        << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!h.ctx.headers_manager->IsHashRejected(hB2),
        "a connected block's header must not be invalidated by its re-delivery");
    BOOST_CHECK(h.TipHash() == hB2);
    BOOST_CHECK(!g_chainstate.GetBlockIndex(hB2)->IsInvalid());
}

BOOST_AUTO_TEST_CASE(d15_heat_only_failure_stays_advisory_and_reaches_connecttip) {
    PnbHarness h("d15-heat", IdentityMode::PrecomputedNoCheckpoint);
    IdentityDbScope idb(/*install=*/true);
    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));
    uint256 hA, hB2;
    CBlockIndex* pA = BuildActiveAB2(h, hA, hB2);

    h.params.dfmpAssumeValidHeight = 0;   // from here: full judgement
    MikC m = MakeMikC(h, mik, pA, hA);
    BOOST_REQUIRE_MESSAGE(CheckDFMPIdentity(m.C, m.hC, m.C.nBits, 2, h.params.dfmpActivationHeight, false, false)
                          == DFMPIdentityVerdict::PASS, "precondition: C's identity verifies");
    BOOST_REQUIRE_MESSAGE(!CheckProofOfWorkDFMP(m.C, m.hC, m.C.nBits, 2, h.params.dfmpActivationHeight),
                          "precondition: C fails ONLY the heat/maturity half");

    BlockProcessResult rc = h.Deliver(m.C, &m.hC);
    BOOST_CHECK_MESSAGE(rc == BlockProcessResult::ACCEPTED,
        "a heat-only DFMP failure stays advisory at arrival (got " << BlockProcessResultToString(rc) << ")");
    CBlockIndex* pC = g_chainstate.GetBlockIndex(m.hC);
    BOOST_REQUIRE(pC != nullptr);
    BOOST_CHECK(!pC->IsInvalid());
    BOOST_CHECK(h.db.BlockExists(m.hC));
    BOOST_CHECK(!h.ctx.headers_manager->IsHashRejected(m.hC));
    DeliverDAndAssertCConnects(h, mik, m.hC, "heat-only");
}

BOOST_AUTO_TEST_CASE(d15_identity_state_unavailable_stays_advisory_and_reaches_connecttip) {
    PnbHarness h("d15-unavail", IdentityMode::PrecomputedNoCheckpoint);
    IdentityDbScope idb(/*install=*/false);   // no identity DB on this node
    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    uint256 hA, hB2;
    CBlockIndex* pA = BuildActiveAB2(h, hA, hB2);

    h.params.dfmpAssumeValidHeight = 0;
    MikC m = MakeMikC(h, mik, pA, hA);
    BOOST_REQUIRE_MESSAGE(CheckDFMPIdentity(m.C, m.hC, m.C.nBits, 2, h.params.dfmpActivationHeight, false, false)
                          == DFMPIdentityVerdict::STATE_UNAVAILABLE,
        "precondition: a REFERENCE MIK with no identity DB is STATE_UNAVAILABLE (a statement about this node)");

    BlockProcessResult rc = h.Deliver(m.C, &m.hC);
    BOOST_CHECK_MESSAGE(rc == BlockProcessResult::ACCEPTED,
        "STATE_UNAVAILABLE is advisory at arrival (got " << BlockProcessResultToString(rc) << ")");
    CBlockIndex* pC = g_chainstate.GetBlockIndex(m.hC);
    BOOST_REQUIRE(pC != nullptr);
    BOOST_CHECK(!pC->IsInvalid());
    uint32_t st = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(m.hC, st));
    BOOST_CHECK((st & CBlockIndex::BLOCK_FAILED_MASK) == 0);
    BOOST_CHECK(h.db.BlockExists(m.hC));
    BOOST_CHECK_MESSAGE(!h.ctx.headers_manager->IsHashRejected(m.hC), "the header is not invalidated");
    DeliverDAndAssertCConnects(h, mik, m.hC, "state-unavailable");
}

BOOST_AUTO_TEST_CASE(d15_non_committing_body_with_a_bad_identity_cannot_poison_the_honest_header) {
    PnbHarness h("d15-order", IdentityMode::PrecomputedNoCheckpoint);
    IdentityDbScope idb(/*install=*/true);
    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));
    uint256 hA, hB2;
    CBlockIndex* pA = BuildActiveAB2(h, hA, hB2);

    h.params.dfmpAssumeValidHeight = 0;
    MikC m = MakeMikC(h, mik, pA, hA);
    BOOST_REQUIRE(CheckDFMPIdentity(m.C, m.hC, m.C.nBits, 2, h.params.dfmpActivationHeight, false, false)
                  == DFMPIdentityVerdict::PASS);

    // The twin: the honest header, a different body (a MIK-less coinbase, so
    // its identity verdict would be FAIL) that does not commit to it.
    CBlock twin = MakeChildBlock(pA, {MakeCoinbaseLikeTx(0xC9), MakeInputlessTx(0xCA)}, 3);
    twin.nVersion = m.C.nVersion;
    twin.hashPrevBlock = m.C.hashPrevBlock;
    twin.hashMerkleRoot = m.C.hashMerkleRoot;
    twin.nTime = m.C.nTime;
    twin.nBits = m.C.nBits;
    twin.nNonce = m.C.nNonce;
    BOOST_REQUIRE(twin.vtx != m.C.vtx);
    BOOST_REQUIRE_MESSAGE(CheckDFMPIdentity(twin, m.hC, twin.nBits, 2, h.params.dfmpActivationHeight, false, false)
                          == DFMPIdentityVerdict::FAIL,
        "precondition: judged on its own, the twin's identity verdict is FAIL");

    BlockProcessResult rt = h.Deliver(twin, &m.hC);
    BOOST_CHECK_MESSAGE(rt == BlockProcessResult::VALIDATION_ERROR,
        "the body gate refuses the twin before any identity verdict (got "
        << BlockProcessResultToString(rt) << ")");
    BOOST_CHECK_MESSAGE(!h.ctx.headers_manager->IsHashRejected(m.hC),
        "the honest header must NOT be invalidated by a body that does not commit to it");
    CBlockIndex* pC = g_chainstate.GetBlockIndex(m.hC);
    BOOST_REQUIRE(pC != nullptr);
    BOOST_CHECK(!pC->IsInvalid());
    BOOST_CHECK(!h.db.BlockExists(m.hC));

    // The honest block then arrives and is accepted.
    BlockProcessResult rc = h.Deliver(m.C, &m.hC);
    BOOST_CHECK_MESSAGE(rc == BlockProcessResult::ACCEPTED,
        "the honest block is accepted after the twin (got " << BlockProcessResultToString(rc) << ")");
    BOOST_CHECK(h.db.BlockExists(m.hC));
}

// ============================================================================
// Panel LF-1 / LF-2 (2026-10-07): the arrival identity verdict acted on is
// taken under the SAME cs_main hold as its premise (DFMPIdentityFailIsActionable).
// ============================================================================
namespace {
// Installs the identity-verdict seam for one case and always clears it.
struct IdentityVerdictPauseScope {
    explicit IdentityVerdictPauseScope(std::function<void()> f) { SetTestIdentityVerdictPause(std::move(f)); }
    ~IdentityVerdictPauseScope() { SetTestIdentityVerdictPause(nullptr); }
};
} // namespace

// LF-1. C's MIK is NOT in the identity DB when the unlocked pre-filter runs (a
// node mid-reorg: the registering block is disconnected), so that verdict is
// FAIL. Between it and the premise, the reorg completes: the registration is
// back (what ConnectTip's callback writes, under cs_main). C's parent A is on the
// active chain throughout, so the premise holds. A verdict that is not re-taken
// under the premise's lock invalidates the honest C; the fix judges C again
// under that lock, finds it PASS, and C goes on to connect.
BOOST_AUTO_TEST_CASE(d15_lf1_reorg_between_verdict_and_premise_cannot_act_on_a_stale_fail) {
    PnbHarness h("d15-lf1", IdentityMode::PrecomputedNoCheckpoint);
    IdentityDbScope idb(/*install=*/true);
    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    uint256 hA, hB2;
    CBlockIndex* pA = BuildActiveAB2(h, hA, hB2);

    h.params.dfmpAssumeValidHeight = 0;
    MikC m = MakeMikC(h, mik, pA, hA);
    BOOST_REQUIRE_MESSAGE(CheckDFMPIdentity(m.C, m.hC, m.C.nBits, 2, h.params.dfmpActivationHeight, false, false)
                          == DFMPIdentityVerdict::FAIL,
        "precondition: with the registration absent, C's identity verdict is FAIL");

    int pauses = 0;
    IdentityVerdictPauseScope seam([&] {
        ++pauses;
        CChainState::MainLockGuard reorgLock(g_chainstate);
        BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));   // the reorg reconnects the registration
    });
    BlockProcessResult rc = h.Deliver(m.C, &m.hC);
    BOOST_REQUIRE_MESSAGE(pauses >= 1, "the seam must fire: the unlocked pre-filter returned FAIL (pauses="
                                           << pauses << ")");
    BOOST_CHECK_MESSAGE(rc != BlockProcessResult::INVALID_POW,
        "a FAIL taken before the reorg must not be acted on (got " << BlockProcessResultToString(rc) << ")");
    BOOST_CHECK_MESSAGE(!h.ctx.headers_manager->IsHashRejected(m.hC),
        "the honest C's header must not be invalidated by a stale verdict");
    DeliverDAndAssertCConnects(h, mik, m.hC, "lf1");
}

// LF-2. The premise is active-chain MEMBERSHIP, not the BLOCK_VALID_CHAIN bit.
// F is a header-only fork block beside B2 carrying that bit (the AddBlockIndex
// merge ORs status from another index entry, so the bit is not a membership
// test by construction). G on F has a MIK-less coinbase: identity FAIL. F is
// not on the active chain, so the verdict is advisory: G is not rejected at
// arrival and its header is not invalidated.
BOOST_AUTO_TEST_CASE(d15_lf2_parent_bit_without_active_chain_membership_is_advisory) {
    PnbHarness h("d15-lf2", IdentityMode::PrecomputedNoCheckpoint);
    uint256 hA, hB2;
    CBlockIndex* pA = BuildActiveAB2(h, hA, hB2);

    CBlock F = MakeChildBlock(pA, {MakeCoinbaseLikeTx(0xE1), MakeInputlessTx(0xE2)}, 7);
    const uint256 hF = SmallHash(0xE1);
    FilePrecomputedIdentity(h, F, hF);
    PreindexHeaderOnly(h, F, hF, pA, 2);
    CBlockIndex* pF = g_chainstate.GetBlockIndex(hF);
    BOOST_REQUIRE(pF != nullptr);
    {
        CChainState::MainLockGuard lock(g_chainstate);
        pF->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN;   // the stale / merged bit
    }
    BOOST_REQUIRE(h.TipHash() == hB2);

    h.params.dfmpAssumeValidHeight = 0;
    CBlock G = MakeChildBlock(pF, {MakeCoinbaseLikeTx(0xE3), MakeInputlessTx(0xE4)}, 8);
    const uint256 hG = SmallHash(0xE3);
    FilePrecomputedIdentity(h, G, hG);
    BOOST_REQUIRE_MESSAGE(CheckDFMPIdentity(G, hG, G.nBits, 3, h.params.dfmpActivationHeight, false, false)
                          == DFMPIdentityVerdict::FAIL,
        "precondition: G's identity verdict is FAIL");

    int pauses = 0;
    IdentityVerdictPauseScope seam([&] { ++pauses; });
    BlockProcessResult rg = h.Deliver(G, &hG);
    BOOST_REQUIRE_MESSAGE(pauses >= 1, "the arrival identity verdict must run on G (pauses=" << pauses << ")");
    BOOST_CHECK_MESSAGE(rg != BlockProcessResult::INVALID_POW,
        "a parent off the active chain makes the verdict advisory (got " << BlockProcessResultToString(rg) << ")");
    BOOST_CHECK_MESSAGE(!h.ctx.headers_manager->IsHashRejected(hG),
        "G's header must not be invalidated on a premise read from the bit");
    {
        CChainState::MainLockGuard lock(g_chainstate);
        pF->nStatus &= ~static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_CHAIN);
    }
}

// ============================================================================
// v4.6.0 port of the v4.5.3 rules — contract A-27 (persistent-state
// transition table for the body gate) and the IBD rig's own control.
// ============================================================================
namespace {

// Persist `b` under `hash` as a data-bearing index (BLOCK_HAVE_DATA, validity
// TRANSACTIONS) whose parent is `parent`, OR `extraStatus` into it, and add it
// to memory. `writeBytes` false leaves no bytes under `hash`.
CBlockIndex* PersistIndexedChild(PnbHarness& h, const CBlock& b, const uint256& hash,
                                 CBlockIndex* parent, uint32_t extraStatus, bool writeBytes = true) {
    BOOST_REQUIRE(parent != nullptr);
    if (writeBytes) BOOST_REQUIRE(h.db.WriteBlock(hash, b));
    auto p = std::make_unique<CBlockIndex>(b);
    p->phashBlock = hash;
    p->pprev = parent;
    p->nHeight = parent->nHeight + 1;
    p->BuildChainWork();
    p->MarkBlockReceived();
    p->nStatus |= extraStatus;
    BOOST_REQUIRE(h.db.WriteBlockIndex(hash, *p));
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(p)));
    CBlockIndex* q = g_chainstate.GetBlockIndex(hash);
    BOOST_REQUIRE(q != nullptr);
    BOOST_REQUIRE((q->nStatus & extraStatus) == extraStatus);
    return q;
}

struct DescendantFixture {
    TwinPair tp;
    uint256 H;
    CBlock D1, D2, D3, D4;
    uint256 hD1, hD2, hD3, hD4;
    bool barrier{false};
};

// The state a running node holds after a reorg onto H's branch failed at H
// (contract A-27 restart fixture): H holds the twin's bytes (and
// BLOCK_FAILED_VALID when `stampH`); its honest descendants D1 <- D2 hold data
// and `descendantBits`; with `barrier`, a second branch off H has D3,
// independently BLOCK_FAILED_VALID, and D3's child D4 with BLOCK_FAILED_CHILD.
// Everything is persisted AND in memory. H's header is the best header at
// height 1. `nonce` gives the arm its own H.
DescendantFixture BuildDescendantFixture(PnbHarness& h, uint32_t nonce, bool stampH,
                                         uint32_t descendantBits, bool barrier) {
    DescendantFixture f;
    f.barrier = barrier;
    f.tp = MakeTwinPair(h.pGenesis, nonce);
    f.H = h.SeedHeader(f.tp.B, 1);
    PoisonHash(h, f.H, f.tp.M, stampH);
    CBlockIndex* pH = g_chainstate.GetBlockIndex(f.H);
    BOOST_REQUIRE(pH != nullptr);

    f.D1 = MakeChildBlock(pH, {MakeCoinbaseLikeTx(0xD1), MakeInputlessTx(0xD2)}, nonce + 1000);
    f.hD1 = f.D1.GetHash();
    CBlockIndex* pD1 = PersistIndexedChild(h, f.D1, f.hD1, pH, descendantBits);
    f.D2 = MakeChildBlock(pD1, {MakeCoinbaseLikeTx(0xD3), MakeInputlessTx(0xD4)}, nonce + 2000);
    f.hD2 = f.D2.GetHash();
    PersistIndexedChild(h, f.D2, f.hD2, pD1, descendantBits);

    if (barrier) {
        f.D3 = MakeChildBlock(pH, {MakeCoinbaseLikeTx(0xE3), MakeInputlessTx(0xE4)}, nonce + 3000);
        f.hD3 = f.D3.GetHash();
        CBlockIndex* pD3 = PersistIndexedChild(h, f.D3, f.hD3, pH, CBlockIndex::BLOCK_FAILED_VALID);
        f.D4 = MakeChildBlock(pD3, {MakeCoinbaseLikeTx(0xE5), MakeInputlessTx(0xE6)}, nonce + 4000);
        f.hD4 = f.D4.GetHash();
        PersistIndexedChild(h, f.D4, f.hD4, pD3, CBlockIndex::BLOCK_FAILED_CHILD);
    }
    BOOST_REQUIRE(h.TipHash() == h.genesisHash);
    return f;
}

// Re-feed a block stored under `hash` from the DB with peer_id -1 and its
// hash — the call the fetcher's DB re-process makes
// (ibd_coordinator.cpp:2043-2044 and :2172-2173).
BlockProcessResult RefeedFromDb(PnbHarness& h, const uint256& hash) {
    CBlock b;
    BOOST_REQUIRE_MESSAGE(h.db.ReadBlock(hash, b), "re-feed: the block's bytes must be stored");
    return h.Deliver(b, &hash, /*peer=*/-1);
}

} // namespace

// ----------------------------------------------------------------------------
// IbdRig control: the sentinel instrument in BOTH directions, and the
// recovery pass reachable through the rig. Every "requested / not requested"
// and "recovery pass" assertion below leans on these three.
//   (a) a header at height 1 with no block and no index: FetchBlocks requests
//       it, the send to the socketless connman fails, the blocks peer's
//       entries are cleared -> the sentinel is CLEARED;
//   (b) the same height, its block stored and stamped BLOCK_FAILED_VALID:
//       FetchBlocks skips it and requests nothing -> the sentinel is INTACT;
//   (c) H stamped with D1 <- D2 FAILED_CHILD, all in memory, headers more
//       than 10 ahead, getdata empty: the recovery pass clears the flags.
// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ibd_rig_control_sentinel_sees_a_request_and_its_absence) {
  {
    PnbHarness h("rig-control", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, /*nonce=*/100);
    const uint256 H = h.SeedHeader(tp.B, 1);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
    {
        IbdRig rig(h, /*headerPeerHeight=*/1, /*blocksPeerHeight=*/0);
        rig.SeedHeaders({tp.B}, 1);
        TrackerWindow w;
        rig.ArmSentinel();
        rig.Tick();
        BOOST_CHECK_MESSAGE(!rig.SentinelIntact("rig control (a)"),
            "rig control (a): a requestable height must be requested — the sentinel must be cleared");
        w.Check("rig control (a)");
    }
    PoisonHash(h, H, tp.B, /*stampFailed=*/true);
    {
        IbdRig rig(h, /*headerPeerHeight=*/1, /*blocksPeerHeight=*/0);
        rig.SeedHeaders({tp.B}, 1);
        TrackerWindow w;
        rig.ArmSentinel();
        rig.Tick();
        BOOST_CHECK_MESSAGE(rig.SentinelIntact("rig control (b)"),
            "rig control (b): a stamped, data-bearing height must not be requested — the sentinel must survive");
        BOOST_CHECK(g_node_context.block_tracker->GetHeightForHash(H) == -1);
        w.Check("rig control (b)");
    }
  }
    {
        PnbHarness h2("rig-control-pass", IdentityMode::HeadersManagerBelowCheckpoint);
        DescendantFixture f = BuildDescendantFixture(h2, /*nonce=*/110, /*stampH=*/true,
                                                     CBlockIndex::BLOCK_FAILED_CHILD, /*barrier=*/false);
        IbdRig rig(h2, /*headerPeerHeight=*/13, /*blocksPeerHeight=*/3);
        rig.SeedHeaders({f.tp.B, f.D1, f.D2}, 1);
        rig.AppendHeaders(10);
        TrackerWindow w;
        rig.Tick();
        for (const uint256* x : {&f.hD1, &f.hD2}) {
            CBlockIndex* p = g_chainstate.GetBlockIndex(*x);
            BOOST_CHECK_MESSAGE(p != nullptr && !p->IsInvalid(),
                "rig control (c): the recovery pass must clear BLOCK_FAILED_* on the descendants (nStatus=0x"
                << TestHex(static_cast<unsigned long long>((p ? p->nStatus : 0u))) << ")");
        }
        w.Check("rig control (c)");
    }
}

// ----------------------------------------------------------------------------
// A-27 restart arms: the startup loader boundary (COORD ruling, 2026-09-26).
//
// The node's startup block-index loader reads ONLY the chain behind the
// persisted best-block pointer: it walks back from hashBestBlock to genesis
// through hashPrevBlock and loads exactly that chain forward
// (dilithion-node.cpp:3397-3440, dilv-node.cpp:3276-3306; the
// GetAllBlockHashes calls in both mains belong to the reindex and
// missing-pointer repair branches, not the normal load). PnbHarness::Restart()
// rebuilds the index the same way. So an index OFF that chain — a side
// branch, a stamped block, a stored block awaiting its parent — is not in
// mapBlockIndex after a restart, although its record and its bytes are still
// on disk. This is the L1 finding "the startup index loader does not reload
// off-chain blocks". The arms below therefore split in two:
//   * [disk]   what MarkBlockAsValid persisted, read back directly from the
//              DB (ReadBlockIndex), not through the loader. These cells are
//              the P half (e18 leaves FAILED_CHILD on disk) and they are what
//              mutant M41 (the persistence deleted) must keep failing.
//   * [loader] what the node measurably does after the restart: the
//              off-chain indexes are absent from memory; the real fetcher
//              (IbdRig, CIbdCoordinator::Tick) requests such a block from a
//              peer even when its bytes are on disk; its next arrival builds
//              a FRESH index (ProcessNewBlock PHASE 3 finds none, PHASE 4 keeps
//              stored bytes) and writes that status over the stale record;
//              the honest chain connects. The loader is e18's, so these cells
//              are the same on e18 and the head (C/E).
//   * [control] the known-positive side of the same boundary: after the
//              honest chain is connected, a further restart DOES reload each
//              best-chain index with its persisted nStatus (plus
//              BLOCK_VALID_CHAIN, which the loader sets along the chain),
//              while the off-chain indexes stay absent.
// MarkBlockAsValid's persistence is kept as Core-equivalent defense in depth
// (ResetBlockFailureFlags adds each changed index to m_dirty_blockindex): the
// on-disk index matches memory, which is what any loader that reads
// off-chain indexes (a full LoadBlockIndex, the opt-in chain selector) would
// act on. Under the current loader it changes no behaviour across a restart.
// ----------------------------------------------------------------------------
namespace {

// [loader] An index off the best-block chain: its record is on disk, and it
// is absent from memory after the restart.
void CheckNotReloaded(PnbHarness& h, const uint256& x, const char* when) {
    uint32_t st = 0;
    const bool onDisk = h.ReadPersistedStatus(x, st);
    BOOST_TEST_MESSAGE(when << " " << x.GetHex().substr(0, 16) << ": persisted record "
                       << (onDisk ? "present" : "absent") << ", nStatus=0x"
                       << TestHex(static_cast<unsigned long long>(st)));
    BOOST_CHECK_MESSAGE(onDisk, when << " " << x.GetHex().substr(0, 16) << ": the record must still be on disk");
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(x) == nullptr,
        when << " " << x.GetHex().substr(0, 16) << ": an index off the best-block chain is not reloaded "
             << "at startup, so it must be absent from memory");
}

// [control] An index ON the best-block chain: reloaded, carrying its
// persisted nStatus plus BLOCK_VALID_CHAIN and nothing else. BLOCK_HAVE_DATA
// is not set by the loader, so its presence shows the record was read.
void CheckReloadedAsPersisted(PnbHarness& h, const uint256& x, const char* when) {
    uint32_t st = 0;
    BOOST_REQUIRE_MESSAGE(h.ReadPersistedStatus(x, st), when << ": the index must be on disk");
    CBlockIndex* p = g_chainstate.GetBlockIndex(x);
    BOOST_CHECK_MESSAGE(p != nullptr,
        when << " " << x.GetHex().substr(0, 16) << ": a best-chain index must be reloaded at startup");
    if (p == nullptr) return;
    const uint32_t want = st | static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK_MESSAGE(p->nStatus == want,
        when << " " << x.GetHex().substr(0, 16) << ": reloaded nStatus=0x"
             << TestHex(static_cast<unsigned long long>(p->nStatus)) << ", persisted 0x"
             << TestHex(static_cast<unsigned long long>(st)) << " | BLOCK_VALID_CHAIN = 0x"
             << TestHex(static_cast<unsigned long long>(want)));
    BOOST_CHECK_MESSAGE(p->HaveData() && !p->IsInvalid(),
        when << " " << x.GetHex().substr(0, 16) << ": the reloaded index holds data and no BLOCK_FAILED_*");
}

// [loader] One pass of the REAL fetcher over the header chain `chain`
// (heights 1..chain.size()), with the blocks peer's height set to `height`,
// one above the active tip, so `height` is the only height the pass visits
// (ibd_coordinator.cpp:1468). The headers peer is skipped for block download
// (:1253-1257) and must be asked nothing. Returns true when the blocks peer
// was asked, i.e. the block at `height` was requested. A W cell.
bool FetcherRequestsHeight(PnbHarness& h, const std::vector<CBlockHeader>& chain, int height,
                           const char* tag) {
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight() + 1, height);
    IbdRig rig(h, /*headerPeerHeight=*/static_cast<int>(chain.size()), /*blocksPeerHeight=*/height);
    rig.SeedHeaders(chain, 1);
    TrackerWindow w;  // W cell: the first tracker operation is the next line
    rig.ArmSentinel();
    rig.Tick();
    rig.SentinelIntact(tag);  // logs which sentinel was cleared, and checks their ages
    const bool blkAsked = !rig.OneSentinelIntact(IbdRig::kSentinelHeightBlk, IbdRig::kBlkPeer);
    const bool hdrAsked = !rig.OneSentinelIntact(IbdRig::kSentinelHeightHdr, IbdRig::kHdrPeer);
    BOOST_CHECK_MESSAGE(!hdrAsked, tag << ": the headers peer must be asked nothing, so a request is "
                                       "attributable to the blocks peer's single height");
    w.Check(tag);
    return blkAsked;
}

// [loader] The next arrival of a block whose index is not in memory: PHASE 3
// finds no index, PHASE 4 writes the bytes only when none are stored, and a
// FRESH index is built from the block and written over the stale record.
// The record and the bytes as they were before the arrival are logged (on
// e18 a descendant's record still carries BLOCK_FAILED_CHILD there).
BlockProcessResult DeliverAndCheckFresh(PnbHarness& h, const CBlock& b, const uint256& x, const char* tag) {
    uint32_t before = 0;
    const bool had = h.ReadPersistedStatus(x, before);
    const bool bytesBefore = h.db.BlockExists(x);
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(x) == nullptr, tag << ": no index is in memory before the arrival");
    const BlockProcessResult r = h.Deliver(b);
    BOOST_TEST_MESSAGE(tag << ": before the arrival the record is "
                       << (had ? "0x" + TestHex(static_cast<unsigned long long>(before)) : std::string("absent"))
                       << " and bytes are " << (bytesBefore ? "stored" : "absent")
                       << "; result " << BlockProcessResultToString(r));
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        tag << ": the arrival must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    CBlockIndex* p = g_chainstate.GetBlockIndex(x);
    BOOST_CHECK_MESSAGE(p != nullptr && p->HaveData() && !p->IsInvalid(),
        tag << ": the arrival builds a fresh index with data and no BLOCK_FAILED_* (nStatus=0x"
            << TestHex(static_cast<unsigned long long>((p ? p->nStatus : 0u))) << ")");
    uint32_t after = 0;
    const bool afterRead = h.ReadPersistedStatus(x, after);  // read before the check, so the message shows it
    BOOST_CHECK_MESSAGE(afterRead && (after & CBlockIndex::BLOCK_HAVE_DATA)
                            && (after & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        tag << ": the fresh status is written over the stale record (persisted now 0x"
            << TestHex(static_cast<unsigned long long>(after)) << ")");
    return r;
}

// [control] Restart once more after the honest chain reached `tip`: every
// index in `onChain` reloads as persisted; every index in `offChain` stays
// absent.
void RestartAndCheckLoaderBoundary(PnbHarness& h, const uint256& tip, const std::vector<uint256>& onChain,
                                   const std::vector<uint256>& offChain, const char* tag) {
    h.Restart();
    BOOST_CHECK_MESSAGE(h.TipHash() == tip, tag << ": the tip reloads at the connected chain's tip");
    for (const uint256& x : onChain) CheckReloadedAsPersisted(h, x, tag);
    for (const uint256& x : offChain) CheckNotReloaded(h, x, tag);
}

} // namespace

// ----------------------------------------------------------------------------
// A-27 T2 across a restart (P2-02), at the loader boundary described above
// (dilithion-node.cpp:3397-3440, dilv-node.cpp:3276-3306; L1 finding "the
// startup index loader does not reload off-chain blocks"). Fixture:
// BuildDescendantFixture with the FAILED_VALID barrier; the tip is genesis,
// so every fixture block is off the best-block chain. The stored twin is
// re-fed (EVICT), then the process restarts.
//   [disk]    H is HEADER-only and unstamped; D1 and D2 carry no
//             BLOCK_FAILED_CHILD; D3/D4 keep theirs. (e18: D1/D2 keep
//             FAILED_CHILD. M41 is killed here.)
//   [loader]  H and D1..D4 are absent from memory; honest H connects; the
//             fetcher requests D1 although its bytes are on disk; D1's and
//             D2's arrivals build fresh indexes; the tip reaches D2; D3/D4
//             stay absent and unconnected. The same on e18.
//   [control] a further restart reloads H <- D1 <- D2 as persisted; D3/D4
//             stay absent.
// The persistence is Core-equivalent defense in depth for any future loader
// that reloads off-chain indexes; it is not what lets the tip reach D2 here.
// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a27_t2_evict_restart_descendants_persisted_clear_then_tip_reaches_d2) {
    PnbHarness h("a27-t2", IdentityMode::HeadersManagerBelowCheckpoint);
    DescendantFixture f = BuildDescendantFixture(h, /*nonce=*/101, /*stampH=*/true,
                                                 CBlockIndex::BLOCK_FAILED_CHILD, /*barrier=*/true);
    const uint32_t preD3 = PersistedStatusOrFail(h, f.hD3, "D3 before");
    const uint32_t preD4 = PersistedStatusOrFail(h, f.hD4, "D4 before");
    BOOST_REQUIRE(preD3 & CBlockIndex::BLOCK_FAILED_VALID);
    BOOST_REQUIRE(preD4 & CBlockIndex::BLOCK_FAILED_CHILD);

    BlockProcessResult r = RefeedFromDb(h, f.H);  // the stored twin: T2 -> EVICT
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "T2: the re-fed twin must be refused (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(f.H), "T2: EVICT erases the twin's bytes");
    CheckNoBitsInMemory(f.H, CBlockIndex::BLOCK_HAVE_DATA | CBlockIndex::BLOCK_FAILED_MASK, "T2 before restart (H)");
    CheckNoBitsInMemory(f.hD1, CBlockIndex::BLOCK_FAILED_CHILD, "T2 before restart (D1)");
    CheckNoBitsInMemory(f.hD2, CBlockIndex::BLOCK_FAILED_CHILD, "T2 before restart (D2)");
    CheckBitsInMemoryIfPresent(f.hD3, CBlockIndex::BLOCK_FAILED_VALID, "T2 before restart (D3)");
    CheckBitsInMemoryIfPresent(f.hD4, CBlockIndex::BLOCK_FAILED_CHILD, "T2 before restart (D4)");

    h.Restart();
    BOOST_REQUIRE(h.TipHash() == h.genesisHash);

    // [disk]
    const uint32_t stH = PersistedStatusOrFail(h, f.H, "T2 after restart (H)");
    BOOST_CHECK_MESSAGE((stH & CBlockIndex::BLOCK_HAVE_DATA) == 0
                            && (stH & CBlockIndex::BLOCK_VALID_MASK) == CBlockIndex::BLOCK_VALID_HEADER
                            && (stH & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "T2: after the restart H is HEADER-only with no BLOCK_FAILED_* on disk (nStatus=0x" << TestHex(static_cast<unsigned long long>(stH)) << ")");
    const uint32_t stD1 = PersistedStatusOrFail(h, f.hD1, "T2 after restart (D1)");
    const uint32_t stD2 = PersistedStatusOrFail(h, f.hD2, "T2 after restart (D2)");
    BOOST_CHECK_MESSAGE((stD1 & CBlockIndex::BLOCK_FAILED_CHILD) == 0,
        "T2: after the restart D1 carries no BLOCK_FAILED_CHILD on disk (nStatus=0x" << TestHex(static_cast<unsigned long long>(stD1)) << ")");
    BOOST_CHECK_MESSAGE((stD2 & CBlockIndex::BLOCK_FAILED_CHILD) == 0,
        "T2: after the restart D2 carries no BLOCK_FAILED_CHILD on disk (nStatus=0x" << TestHex(static_cast<unsigned long long>(stD2)) << ")");
    BOOST_CHECK_MESSAGE(PersistedStatusOrFail(h, f.hD3, "D3 after") == preD3,
        "T2: D3 keeps its persisted status (BLOCK_FAILED_VALID barrier)");
    BOOST_CHECK_MESSAGE(PersistedStatusOrFail(h, f.hD4, "D4 after") == preD4,
        "T2: D4 keeps its persisted status (BLOCK_FAILED_CHILD below the barrier)");

    // [loader] every fixture index is off the best-block chain.
    for (const uint256* x : {&f.H, &f.hD1, &f.hD2, &f.hD3, &f.hD4}) CheckNotReloaded(h, *x, "T2 [loader] after restart");

    // [loader] the honest chain: H arrives and connects; D1 is requested from
    // a peer although its bytes are on disk; D1 and D2 arrive fresh.
    DeliverAndCheckFresh(h, f.tp.B, f.H, "T2 [loader] honest H");
    BOOST_CHECK_MESSAGE(h.TipHash() == f.H, "T2 [loader]: honest H becomes the tip");
    BOOST_CHECK_MESSAGE(h.db.BlockExists(f.hD1), "T2 [loader]: D1's bytes are still on disk");
    BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, {f.tp.B, f.D1, f.D2}, 2, "T2 [loader] fetcher at D1's height"),
        "T2 [loader]: the fetcher requests D1 from a peer although its bytes are on disk (no index is in memory)");
    DeliverAndCheckFresh(h, f.D1, f.hD1, "T2 [loader] D1");
    DeliverAndCheckFresh(h, f.D2, f.hD2, "T2 [loader] D2");
    BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, "T2 [loader]: the active tip becomes D2");
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(f.hD3) == 0 && h.log->ConnectCount(f.hD4) == 0,
        "T2 [loader]: the barrier branch is never connected");
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(f.hD3) == nullptr && g_chainstate.GetBlockIndex(f.hD4) == nullptr,
        "T2 [loader]: the barrier branch is off the header chain and is never re-created in memory");

    // [control]
    RestartAndCheckLoaderBoundary(h, f.hD2, {f.H, f.hD1, f.hD2}, {f.hD3, f.hD4}, "T2 [control] second restart");
    BOOST_CHECK_MESSAGE(PersistedStatusOrFail(h, f.hD3, "D3 at the end") == preD3
                            && PersistedStatusOrFail(h, f.hD4, "D4 at the end") == preD4,
        "T2 [control]: D3/D4's records are untouched throughout");
}

// ----------------------------------------------------------------------------
// A-27 T6 across a restart (P2-02), at the same loader boundary
// (dilithion-node.cpp:3397-3440, dilv-node.cpp:3276-3306; L1 finding "the
// startup index loader does not reload off-chain blocks"). Same fixture;
// honest H is the incoming body (REPAIR, then PHASE 3 activates H, so H is
// the tip). The process restarts after the call returns.
//   [control] H is ON the best-block chain: it reloads with its persisted
//             nStatus (data, no BLOCK_FAILED_*).
//   [disk]    H holds the honest bytes and no BLOCK_FAILED_*; D1 and D2
//             carry no BLOCK_FAILED_CHILD; D3/D4 keep theirs. (e18: D1/D2
//             keep FAILED_CHILD. M41 is killed here.)
//   [loader]  D1..D4 are absent from memory; the fetcher requests D1
//             although its bytes are on disk; D1 and D2 arrive fresh; the
//             tip reaches D2. The same on e18.
//   [control] a further restart reloads H <- D1 <- D2 as persisted; D3/D4
//             stay absent.
// The persistence is Core-equivalent defense in depth for any future loader
// that reloads off-chain indexes; it is not what lets the tip reach D2 here.
// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a27_t6_repair_restart_descendants_persisted_clear_then_tip_reaches_d2) {
    PnbHarness h("a27-t6", IdentityMode::HeadersManagerBelowCheckpoint);
    DescendantFixture f = BuildDescendantFixture(h, /*nonce=*/102, /*stampH=*/true,
                                                 CBlockIndex::BLOCK_FAILED_CHILD, /*barrier=*/true);
    const uint32_t preD3 = PersistedStatusOrFail(h, f.hD3, "D3 before");
    const uint32_t preD4 = PersistedStatusOrFail(h, f.hD4, "D4 before");

    BlockProcessResult r = h.Deliver(f.tp.B);  // T6 -> REPAIR, then PHASE 3
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "T6: honest H over a stored twin must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(f.H, f.tp.B), "T6: REPAIR rewrites H's bytes");
    BOOST_CHECK_MESSAGE(h.TipHash() == f.H, "T6: PHASE 3 activates H");
    CheckNoBitsInMemory(f.hD1, CBlockIndex::BLOCK_FAILED_CHILD, "T6 before restart (D1)");
    CheckNoBitsInMemory(f.hD2, CBlockIndex::BLOCK_FAILED_CHILD, "T6 before restart (D2)");

    h.Restart();
    BOOST_CHECK_MESSAGE(h.TipHash() == f.H, "T6: after the restart the tip reloads at H");
    // [control] the best-chain side of the boundary.
    CheckReloadedAsPersisted(h, f.H, "T6 [control] after restart (H)");

    // [disk]
    const uint32_t stH = PersistedStatusOrFail(h, f.H, "T6 after restart (H)");
    BOOST_CHECK_MESSAGE((stH & CBlockIndex::BLOCK_HAVE_DATA) && (stH & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "T6: after the restart H holds data and no BLOCK_FAILED_* on disk (nStatus=0x" << TestHex(static_cast<unsigned long long>(stH)) << ")");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(f.H, f.tp.B), "T6: after the restart H's bytes are the honest block");
    const uint32_t stD1 = PersistedStatusOrFail(h, f.hD1, "T6 after restart (D1)");
    const uint32_t stD2 = PersistedStatusOrFail(h, f.hD2, "T6 after restart (D2)");
    BOOST_CHECK_MESSAGE((stD1 & CBlockIndex::BLOCK_FAILED_CHILD) == 0,
        "T6: after the restart D1 carries no BLOCK_FAILED_CHILD on disk (nStatus=0x" << TestHex(static_cast<unsigned long long>(stD1)) << ")");
    BOOST_CHECK_MESSAGE((stD2 & CBlockIndex::BLOCK_FAILED_CHILD) == 0,
        "T6: after the restart D2 carries no BLOCK_FAILED_CHILD on disk (nStatus=0x" << TestHex(static_cast<unsigned long long>(stD2)) << ")");
    BOOST_CHECK_MESSAGE(PersistedStatusOrFail(h, f.hD3, "D3 after") == preD3, "T6: D3 keeps its persisted status");
    BOOST_CHECK_MESSAGE(PersistedStatusOrFail(h, f.hD4, "D4 after") == preD4, "T6: D4 keeps its persisted status");

    // [loader] the off-chain side of the boundary.
    for (const uint256* x : {&f.hD1, &f.hD2, &f.hD3, &f.hD4}) CheckNotReloaded(h, *x, "T6 [loader] after restart");
    BOOST_CHECK_MESSAGE(h.db.BlockExists(f.hD1), "T6 [loader]: D1's bytes are still on disk");
    BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, {f.tp.B, f.D1, f.D2}, 2, "T6 [loader] fetcher at D1's height"),
        "T6 [loader]: the fetcher requests D1 from a peer although its bytes are on disk (no index is in memory)");
    DeliverAndCheckFresh(h, f.D1, f.hD1, "T6 [loader] D1");
    DeliverAndCheckFresh(h, f.D2, f.hD2, "T6 [loader] D2");
    BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, "T6 [loader]: the active tip becomes D2");
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(f.hD3) == 0 && h.log->ConnectCount(f.hD4) == 0,
        "T6 [loader]: the barrier branch is never connected");

    // [control]
    RestartAndCheckLoaderBoundary(h, f.hD2, {f.H, f.hD1, f.hD2}, {f.hD3, f.hD4}, "T6 [control] second restart");
}

// ----------------------------------------------------------------------------
// A-27 reconsider entry (P2-02): the same descendant fixture, cleared through
// ChainSelectorAdapter::ReconsiderBlock(H) — the chain-selector entry, not the
// `reconsiderblock` RPC (which does not call ReconsiderBlockImpl) — then a
// restart, at the loader boundary described above (dilithion-node.cpp:
// 3397-3440, dilv-node.cpp:3276-3306; L1 finding "the startup index loader
// does not reload off-chain blocks"). H still holds the twin's bytes: the
// reconsider clears flags only.
//   [disk]    H loses exactly BLOCK_FAILED_*, D1/D2 exactly
//             BLOCK_FAILED_CHILD; D3/D4 are unchanged. (e18: nothing is
//             written. M41 is killed here.)
//   [loader]  H and D1..D4 are absent from memory. Honest H arrives: REPAIR
//             needs no in-memory index (PR-open fold F1), so it replaces the
//             stored twin with the arriving body before PHASE 4 (which keeps
//             stored bytes), and H connects with ITS OWN bytes under it. (On
//             e18 and on the pre-fold head REPAIR needed an in-memory index,
//             so the twin's bytes stayed under the connected H: that residual
//             was pinned here until the fold closed it.) Then D1 is requested
//             although its bytes are on disk; D1 and D2 arrive fresh; the tip
//             reaches D2.
//   [control] a further restart reloads H <- D1 <- D2 as persisted; D3/D4
//             stay absent.
// The persistence is Core-equivalent defense in depth for any future loader
// that reloads off-chain indexes (with one, REPAIR would see the twin).
// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a27_reconsider_entry_chain_selector_persists_cleared_flags_across_restart) {
    PnbHarness h("a27-reconsider", IdentityMode::HeadersManagerBelowCheckpoint);
    DescendantFixture f = BuildDescendantFixture(h, /*nonce=*/103, /*stampH=*/true,
                                                 CBlockIndex::BLOCK_FAILED_CHILD, /*barrier=*/true);
    const uint32_t preH = PersistedStatusOrFail(h, f.H, "H before");
    const uint32_t preD1 = PersistedStatusOrFail(h, f.hD1, "D1 before");
    const uint32_t preD2 = PersistedStatusOrFail(h, f.hD2, "D2 before");
    const uint32_t preD3 = PersistedStatusOrFail(h, f.hD3, "D3 before");
    const uint32_t preD4 = PersistedStatusOrFail(h, f.hD4, "D4 before");

    {
        ::dilithion::consensus::port::ChainSelectorAdapter adapter(g_chainstate);
        BOOST_CHECK_MESSAGE(adapter.ReconsiderBlock(f.H), "reconsider entry: ReconsiderBlock(H) must succeed");
    }
    CheckNoBitsInMemory(f.H, CBlockIndex::BLOCK_FAILED_MASK, "reconsider before restart (H)");
    CheckNoBitsInMemory(f.hD1, CBlockIndex::BLOCK_FAILED_CHILD, "reconsider before restart (D1)");
    CheckNoBitsInMemory(f.hD2, CBlockIndex::BLOCK_FAILED_CHILD, "reconsider before restart (D2)");
    CheckBitsInMemoryIfPresent(f.hD3, CBlockIndex::BLOCK_FAILED_VALID, "reconsider before restart (D3)");
    CheckBitsInMemoryIfPresent(f.hD4, CBlockIndex::BLOCK_FAILED_CHILD, "reconsider before restart (D4)");

    h.Restart();
    BOOST_REQUIRE(h.TipHash() == h.genesisHash);

    // [disk]
    const uint32_t stH = PersistedStatusOrFail(h, f.H, "reconsider after restart (H)");
    const uint32_t stD1 = PersistedStatusOrFail(h, f.hD1, "reconsider after restart (D1)");
    const uint32_t stD2 = PersistedStatusOrFail(h, f.hD2, "reconsider after restart (D2)");
    BOOST_CHECK_MESSAGE(stH == (preH & ~static_cast<uint32_t>(CBlockIndex::BLOCK_FAILED_MASK)),
        "reconsider entry: on disk H loses exactly BLOCK_FAILED_* (was 0x" << TestHex(static_cast<unsigned long long>(preH))
        << ", now 0x" << TestHex(static_cast<unsigned long long>(stH)) << ")");
    BOOST_CHECK_MESSAGE(stD1 == (preD1 & ~static_cast<uint32_t>(CBlockIndex::BLOCK_FAILED_CHILD)),
        "reconsider entry: on disk D1 loses exactly BLOCK_FAILED_CHILD (was 0x" << TestHex(static_cast<unsigned long long>(preD1))
        << ", now 0x" << TestHex(static_cast<unsigned long long>(stD1)) << ")");
    BOOST_CHECK_MESSAGE(stD2 == (preD2 & ~static_cast<uint32_t>(CBlockIndex::BLOCK_FAILED_CHILD)),
        "reconsider entry: on disk D2 loses exactly BLOCK_FAILED_CHILD (was 0x" << TestHex(static_cast<unsigned long long>(preD2))
        << ", now 0x" << TestHex(static_cast<unsigned long long>(stD2)) << ")");
    BOOST_CHECK_MESSAGE(PersistedStatusOrFail(h, f.hD3, "D3 after") == preD3, "reconsider entry: D3 unchanged on disk");
    BOOST_CHECK_MESSAGE(PersistedStatusOrFail(h, f.hD4, "D4 after") == preD4, "reconsider entry: D4 unchanged on disk");

    // [loader]
    for (const uint256* x : {&f.H, &f.hD1, &f.hD2, &f.hD3, &f.hD4}) CheckNotReloaded(h, *x, "reconsider [loader] after restart");
    BOOST_REQUIRE_MESSAGE(h.StoredBytesEqual(f.H, f.tp.M), "reconsider [loader]: the twin's bytes are still stored under H");
    DeliverAndCheckFresh(h, f.tp.B, f.H, "reconsider [loader] honest H");
    BOOST_CHECK_MESSAGE(h.TipHash() == f.H, "reconsider [loader]: honest H becomes the tip");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(f.H, f.tp.B),
        "reconsider [loader]: REPAIR needs no index in memory (F1), so the bytes stored under the connected H "
        "are the honest block, not the twin");
    BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, {f.tp.B, f.D1, f.D2}, 2, "reconsider [loader] fetcher at D1's height"),
        "reconsider [loader]: the fetcher requests D1 from a peer although its bytes are on disk (no index is in memory)");
    DeliverAndCheckFresh(h, f.D1, f.hD1, "reconsider [loader] D1");
    DeliverAndCheckFresh(h, f.D2, f.hD2, "reconsider [loader] D2");
    BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, "reconsider [loader]: the active tip becomes D2");
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(f.hD3) == 0 && h.log->ConnectCount(f.hD4) == 0,
        "reconsider [loader]: the barrier branch is never connected");

    // [control]
    RestartAndCheckLoaderBoundary(h, f.hD2, {f.H, f.hD1, f.hD2}, {f.hD3, f.hD4}, "reconsider [control] second restart");
}

// ----------------------------------------------------------------------------
// A-27 T7s: the stored bytes under H are a committing double spend that
// ConnectTip stamped BLOCK_FAILED_VALID (the state v4.5.3 leaves). The same
// body re-arrives: incoming passes the commitment predicate and the stored
// bytes pass it too (T7), so there is no EVICT and no REPAIR. The stamp and
// the bytes stay; H is not re-activated; the sender is not scored.
// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a27_t7s_stamped_committing_double_spend_keeps_stamp_and_bytes) {
    PnbHarness h("a27-t7s", IdentityMode::HeadersManagerBelowCheckpoint);
    h.log->accept = [](const CBlock& b) { return !SpendsAnOutpointTwice(b); };
    std::vector<CTransactionRef> txs{MakeCoinbaseLikeTx(0x13),
                                     MakeSpendingTx(0x7A, 0x01), MakeSpendingTx(0x7A, 0x02)};
    CBlock DS = MakeChildBlock(h.pGenesis, txs, 61);
    {
        CBlockValidator v; std::vector<CTransactionRef> d; std::string err;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(DS, d, err));
        BOOST_REQUIRE(v.VerifyMerkleRoot(DS, d, err));
        BOOST_REQUIRE(v.CheckNoDuplicateTransactions(d, err));
    }
    BOOST_REQUIRE(SpendsAnOutpointTwice(DS));
    const uint256 H = h.SeedHeader(DS, 1);
    PoisonHash(h, H, DS, /*stampFailed=*/true);
    const int P = h.AddPeer();

    BlockProcessResult r = h.Deliver(DS, nullptr, P);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        "T7s: the re-arrival must be refused by the stamp (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.db.BlockExists(H) && h.StoredBytesEqual(H, DS), "T7s: the stored bytes stay");
    {
        CBlockIndex* p = g_chainstate.GetBlockIndex(H);
        BOOST_CHECK_MESSAGE(p != nullptr && p->HaveData() && (p->nStatus & CBlockIndex::BLOCK_FAILED_VALID),
            "T7s: in memory H keeps BLOCK_HAVE_DATA and BLOCK_FAILED_VALID (nStatus=0x"
            << TestHex(static_cast<unsigned long long>((p ? p->nStatus : 0u))) << ")");
        uint32_t st = 0;
        BOOST_CHECK_MESSAGE(h.ReadPersistedStatus(H, st) && (st & CBlockIndex::BLOCK_HAVE_DATA)
                                && (st & CBlockIndex::BLOCK_FAILED_VALID),
            "T7s: on disk H keeps BLOCK_HAVE_DATA and BLOCK_FAILED_VALID (nStatus=0x" << TestHex(static_cast<unsigned long long>(st)) << ")");
    }
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(H) == 0, "T7s: no re-activation");
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, "T7s: the tip does not move");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        "T7s: the sender is not scored (score=" << h.ctx.peer_manager->GetMisbehaviorScore(P) << ")");
}

// ----------------------------------------------------------------------------
// A-27 T2u (P2-08, upgrade). An older binary stored, under H, a body that
// COMMITS to H's header but whose first transaction is not coinbase-form (two
// inputs), and CHECK 0 stamped H BLOCK_FAILED_VALID at connect. After the
// upgrade the same body re-arrives and fails the decoder's coinbase-form rule.
//   * As a LOCAL re-feed (the fetcher re-feeding the stored bytes, peer -1,
//     precomputed H): the stored bytes are identical to the failing arrival,
//     so EVICT runs, erasing a stamp that was correct. End state (the A-16
//     residual): the bytes are erased, H is HEADER-only and unstamped.
//   * From a PEER: a peer's failing arrival does no stored-bytes work at all
//     (PR-open fold R2: its cost must not scale with stored bytes), so NOTHING
//     changes: the bytes and their (correct) stamp stay.
// Either way the refusal scores no one and is no delivery (the in-flight
// request for H held by ANOTHER peer stays tracked — A-14, W cell).
//
// Shape: the two inputs have DISTINCT prevouts (null, then (H(0x5A), 0)).
// That is the shape an e18-line binary could store — it passes e18's arrival
// checks, including the in-block double-spend check. The two-null-prevout
// shape is the second case.
// ----------------------------------------------------------------------------
namespace {
void RunT2uArm(const char* tag, uint8_t secondPrevFill, uint32_t nonce, bool localReFeed) {
    PnbHarness h(tag, IdentityMode::HeadersManagerBelowCheckpoint);
    CBlock U = MakeChildBlock(h.pGenesis, {MakeTwoInputCoinbaseLikeTx(0x71, secondPrevFill),
                                           MakeInputlessTx(0x72)}, nonce);
    {
        CBlockValidator v; std::string err;
        std::vector<CTransactionRef> txs{MakeTwoInputCoinbaseLikeTx(0x71, secondPrevFill), MakeInputlessTx(0x72)};
        BOOST_REQUIRE_MESSAGE(v.BuildMerkleRoot(txs) == U.hashMerkleRoot, tag << ": the body must commit to H");
        BOOST_REQUIRE_MESSAGE(!txs[0]->IsCoinBase(), tag << ": the first transaction must not be coinbase-form");
        BOOST_REQUIRE(v.CheckNoDuplicateTransactions(txs, err));
    }
    const uint256 H = h.SeedHeader(U, 1);
    PoisonHash(h, H, U, /*stampFailed=*/true);  // stored and stamped by an older binary
    uint32_t stPoisoned = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, stPoisoned));
    const uint32_t memPoisoned = g_chainstate.GetBlockIndex(H)->nStatus;
    const int P = h.AddPeer();                   // the sender of a peer re-arrival
    const int A = h.AddPeer(0x0A010209);         // another peer, asked for H
    BOOST_REQUIRE(A != P);

    TrackerWindow w;  // W cell: the first tracker operation is the next line
    BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(1, H, A));
    BlockProcessResult r = localReFeed ? h.Deliver(U, &H, -1) : h.Deliver(U, nullptr, P);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        tag << ": the re-arrival must be refused (got " << BlockProcessResultToString(r) << ")");
    {
        CBlockIndex* p = g_chainstate.GetBlockIndex(H);
        BOOST_REQUIRE(p != nullptr);
        uint32_t st = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(H, st));
        if (localReFeed) {
            BOOST_CHECK_MESSAGE(!h.db.BlockExists(H), tag << ": EVICT erases the stored bytes");
            BOOST_CHECK_MESSAGE(!p->HaveData()
                                    && (p->nStatus & CBlockIndex::BLOCK_VALID_MASK) == CBlockIndex::BLOCK_VALID_HEADER
                                    && !p->IsInvalid(),
                tag << ": in memory H is HEADER-only and unstamped (nStatus=0x" << TestHex(static_cast<unsigned long long>(p->nStatus)) << ")");
            BOOST_CHECK_MESSAGE((st & CBlockIndex::BLOCK_HAVE_DATA) == 0
                                    && (st & CBlockIndex::BLOCK_VALID_MASK) == CBlockIndex::BLOCK_VALID_HEADER
                                    && (st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
                tag << ": on disk H is HEADER-only and unstamped (nStatus=0x" << TestHex(static_cast<unsigned long long>(st)) << ")");
        } else {
            BOOST_CHECK_MESSAGE(h.db.BlockExists(H) && h.StoredBytesEqual(H, U),
                tag << ": a peer's failing arrival leaves the stored bytes alone");
            BOOST_CHECK_MESSAGE(p->nStatus == memPoisoned && st == stPoisoned,
                tag << ": and leaves H's (correct) stamp alone, in memory (0x" << TestHex(static_cast<unsigned long long>(p->nStatus))
                    << ") and on disk (0x" << TestHex(static_cast<unsigned long long>(st)) << ")");
        }
    }
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        tag << ": the sender is not scored (score=" << h.ctx.peer_manager->GetMisbehaviorScore(P) << ")");
    {
        auto peer = h.ctx.peer_manager->GetPeer(P);
        BOOST_REQUIRE(peer != nullptr);
        BOOST_CHECK_MESSAGE(!peer->IsBanned(), tag << ": the sender is not banned");
        const auto tracked = g_node_context.block_tracker->GetTrackedHeights();
        const auto it = tracked.find(1);
        BOOST_CHECK_MESSAGE(it != tracked.end() && it->second == A,
            tag << ": no delivery — the in-flight entry for height 1 held by the other peer stays tracked");
        BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(H) == 1,
            tag << ": no delivery — the tracked entry is still the request for H");
    }
    w.Check(tag);
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(H) == 0, tag << ": nothing is activated");
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, tag << ": the tip does not move");
}
} // namespace

BOOST_AUTO_TEST_CASE(a27_t2u_upgrade_stamped_choke_failing_body_evicted_to_residual) {
    RunT2uArm("a27-t2u", /*secondPrevFill=*/0x5A, /*nonce=*/71, /*localReFeed=*/true);
}

// T2u, the second shape: two NULL-prevout inputs (the choke harness's
// "two inputs" negative). A pre-v4.5.3 binary without the arrival
// content check could store it; the expected L1 end state is the same.
BOOST_AUTO_TEST_CASE(a27_t2u_upgrade_two_null_prevout_shape_evicted_to_residual) {
    RunT2uArm("a27-t2u-nullnull", /*secondPrevFill=*/0, /*nonce=*/72, /*localReFeed=*/true);
}

// T2u from a PEER, both shapes: nothing changes (PR-open fold R2).
BOOST_AUTO_TEST_CASE(a27_t2u_upgrade_peer_failing_arrival_touches_nothing) {
    RunT2uArm("a27-t2u-peer", /*secondPrevFill=*/0x5A, /*nonce=*/74, /*localReFeed=*/false);
    RunT2uArm("a27-t2u-nullnull-peer", /*secondPrevFill=*/0, /*nonce=*/75, /*localReFeed=*/false);
}

// ----------------------------------------------------------------------------
// A-27 CS1-S (round 4/5 characterization, E/C), re-characterized to the
// startup loader (COORD ruling, 2026-09-26; dilithion-node.cpp:3397-3440,
// dilv-node.cpp:3276-3306; L1 finding "the startup index loader does not
// reload off-chain blocks"). The crash cut after EVICT's EraseBlock and
// before H's first durable index write, with H STAMPED. The disk state is
// built directly (no fault injection): H's index persisted with
// BLOCK_HAVE_DATA and BLOCK_FAILED_VALID but NO bytes under H; D1 <- D2
// persisted with data and BLOCK_FAILED_CHILD. Then the process restarts.
// The round-4/5 oracles assumed that restart reloads H flagged; it does not:
// H, D1 and D2 are off the best-block chain, so none of them is in memory
// and the stale records are never read. Measured instead:
//   [disk]  the restart changes nothing on disk (H flagged with HAVE_DATA and
//           no bytes, D1/D2 FAILED_CHILD);
//   (S1)    H, D1 and D2 are absent from memory; honest H is ACCEPTED and
//           stored, with a fresh index written over the stale record;
//   (S2)    headers more than 10 ahead: nothing flagged is in memory, so the
//           recovery pass (it needs a failed skip, ibd_coordinator.cpp:1884)
//           has nothing to clear — H, D1, D2 stay absent after the tick;
//   (S3)    the fetcher requests H on the first tick and on every repeated
//           tick: no permanent stall under this loader;
//   (S4)    D1 is requested although its bytes are on disk; D1 and D2 arrive
//           fresh; the tip reaches D2 without any recovery pass.
// Instance A measures S1/S4 and the [control] (a further restart reloads
// H <- D1 <- D2 as persisted); instance B, built from the same crash state,
// measures S2/S3. The same outcome on e18: the loader and every path are
// e18's. The persistence is not involved (the state is built directly).
// ----------------------------------------------------------------------------
namespace {
DescendantFixture BuildCs1CrashState(PnbHarness& h, uint32_t nonce, bool stampH) {
    DescendantFixture f = BuildDescendantFixture(h, nonce, stampH,
        stampH ? static_cast<uint32_t>(CBlockIndex::BLOCK_FAILED_CHILD) : 0u, /*barrier=*/false);
    BOOST_REQUIRE(h.db.EraseBlock(f.H));  // the cut: EraseBlock returned, no index write yet
    BOOST_REQUIRE(!h.db.BlockExists(f.H));
    const uint32_t st = PersistedStatusOrFail(h, f.H, "CS1 disk (H)");
    BOOST_REQUIRE(st & CBlockIndex::BLOCK_HAVE_DATA);
    BOOST_REQUIRE(((st & CBlockIndex::BLOCK_FAILED_VALID) != 0) == stampH);
    BOOST_REQUIRE(h.db.BlockExists(f.hD1) && h.db.BlockExists(f.hD2));
    if (stampH) {
        BOOST_REQUIRE(PersistedStatusOrFail(h, f.hD1, "CS1 disk (D1)") & CBlockIndex::BLOCK_FAILED_CHILD);
        BOOST_REQUIRE(PersistedStatusOrFail(h, f.hD2, "CS1 disk (D2)") & CBlockIndex::BLOCK_FAILED_CHILD);
    }
    return f;
}

void LogReloaded(const char* tag, const DescendantFixture& f) {
    BOOST_TEST_MESSAGE(tag << " after restart: H " << (g_chainstate.GetBlockIndex(f.H) ? "in" : "not in")
                       << " memory; D1 " << (g_chainstate.GetBlockIndex(f.hD1) ? "in" : "not in")
                       << " memory; D2 " << (g_chainstate.GetBlockIndex(f.hD2) ? "in" : "not in") << " memory");
}

// [disk] after the restart the CS1 crash state is still on disk exactly as
// built: H's record carries BLOCK_HAVE_DATA (and BLOCK_FAILED_VALID when
// stamped) with no bytes; D1/D2 hold bytes (and BLOCK_FAILED_CHILD when H was
// stamped).
void CheckCs1DiskUnchanged(PnbHarness& h, const DescendantFixture& f, bool stampH, const char* tag) {
    const uint32_t stH = PersistedStatusOrFail(h, f.H, tag);
    BOOST_CHECK_MESSAGE((stH & CBlockIndex::BLOCK_HAVE_DATA)
                            && ((stH & CBlockIndex::BLOCK_FAILED_VALID) != 0) == stampH
                            && !h.db.BlockExists(f.H),
        tag << ": on disk H still holds the crash record with no bytes (nStatus=0x"
            << TestHex(static_cast<unsigned long long>(stH)) << ")");
    for (const uint256* x : {&f.hD1, &f.hD2}) {
        const uint32_t st = PersistedStatusOrFail(h, *x, tag);
        BOOST_CHECK_MESSAGE(h.db.BlockExists(*x)
                                && ((st & CBlockIndex::BLOCK_FAILED_CHILD) != 0) == stampH,
            tag << ": on disk " << x->GetHex().substr(0, 16) << " still holds its crash record and bytes (nStatus=0x"
                << TestHex(static_cast<unsigned long long>(st)) << ")");
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(a27_cs1s_crash_after_erase_stamped_h_restart_characterization) {
    {
        PnbHarness h("a27-cs1s-a", IdentityMode::HeadersManagerBelowCheckpoint);
        DescendantFixture f = BuildCs1CrashState(h, /*nonce=*/104, /*stampH=*/true);
        h.Restart();
        LogReloaded("CS1-S (instance A)", f);
        BOOST_REQUIRE(h.TipHash() == h.genesisHash);
        CheckCs1DiskUnchanged(h, f, /*stampH=*/true, "CS1-S [disk] after restart");
        // (S1)
        for (const uint256* x : {&f.H, &f.hD1, &f.hD2}) CheckNotReloaded(h, *x, "CS1-S (S1) after restart");
        DeliverAndCheckFresh(h, f.tp.B, f.H, "CS1-S (S1) honest H");
        BOOST_CHECK_MESSAGE(h.StoredBytesEqual(f.H, f.tp.B), "CS1-S (S1): the honest bytes are stored under H");
        BOOST_CHECK_MESSAGE(h.TipHash() == f.H, "CS1-S (S1): honest H becomes the tip");
        // (S4)
        BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, {f.tp.B, f.D1, f.D2}, 2, "CS1-S (S4) fetcher at D1's height"),
            "CS1-S (S4): the fetcher requests D1 from a peer although its bytes are on disk (no index is in memory)");
        DeliverAndCheckFresh(h, f.D1, f.hD1, "CS1-S (S4) D1");
        DeliverAndCheckFresh(h, f.D2, f.hD2, "CS1-S (S4) D2");
        BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, "CS1-S (S4): the active tip becomes D2");
        // [control]
        RestartAndCheckLoaderBoundary(h, f.hD2, {f.H, f.hD1, f.hD2}, {}, "CS1-S [control] second restart");
    }
    {
        PnbHarness h("a27-cs1s-b", IdentityMode::HeadersManagerBelowCheckpoint);
        DescendantFixture f = BuildCs1CrashState(h, /*nonce=*/104, /*stampH=*/true);
        h.Restart();
        LogReloaded("CS1-S (instance B)", f);
        BOOST_REQUIRE(h.TipHash() == h.genesisHash);
        {
            IbdRig rig(h, /*headerPeerHeight=*/13, /*blocksPeerHeight=*/1);
            rig.SeedHeaders({f.tp.B, f.D1, f.D2}, 1);
            rig.AppendHeaders(10);
            TrackerWindow w;  // W cell: the first tracker operation is the next line
            rig.ArmSentinel();
            rig.Tick();
            // (S2)
            for (const uint256* x : {&f.H, &f.hD1, &f.hD2}) {
                BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(*x) == nullptr,
                    "CS1-S (S2): with nothing flagged in memory the recovery pass has nothing to clear; "
                    << x->GetHex().substr(0, 16) << " must still be absent from memory after the tick");
            }
            // (S3)
            BOOST_CHECK_MESSAGE(!rig.SentinelIntact("CS1-S (S3) first tick"),
                "CS1-S (S3): the first tick must request H (the blocks peer visits only H's height)");
            BOOST_CHECK_MESSAGE(rig.OneSentinelIntact(IbdRig::kSentinelHeightHdr, IbdRig::kHdrPeer),
                "CS1-S (S3): the first tick's request goes to the blocks peer, not the headers peer");
            for (int i = 1; i <= 3; ++i) {
                rig.ArmSentinel();  // re-arm: each tick is its own evidence
                rig.TickWithNewHeader();
                rig.SentinelIntact("CS1-S (S3) repeated tick");  // logged only: see below
                // Re-pointed under the slot table (D5 R6). The old oracle read a cleared sentinel as
                // "the fetcher asked again". A failed send now WITHDRAWS (peer, H) to an owed ROW that
                // is never dropped, and the same (peer, H) is SLOT_EXISTS, so a tick need not re-send.
                // The same fact (H is still wanted: no index, so nothing completes it) reads as:
                // some peer still owes H in the clock, and the clock does not treat H as already held.
                const auto& clk = *g_node_context.block_tracker->DownloadClock();
                BOOST_CHECK_MESSAGE(clk.Owes(IbdRig::kBlkPeer, f.H) || clk.Owes(IbdRig::kHdrPeer, f.H),
                    "CS1-S (S3): after repeated tick " << i << " H is still owed by a peer (row or live slot), never dropped");
                BOOST_CHECK_MESSAGE(!clk.AlreadyHave(f.H),
                    "CS1-S (S3): after repeated tick " << i << " the clock does not count H as already held (no index, so H is still wanted)");
            }
            w.Check("CS1-S");
        }
    }
}

// ----------------------------------------------------------------------------
// A-27 CS1-U (round 5 characterization, E/C), re-characterized to the
// startup loader (COORD ruling, 2026-09-26; dilithion-node.cpp:3397-3440,
// dilv-node.cpp:3276-3306; L1 finding "the startup index loader does not
// reload off-chain blocks"). The same cut with H UNSTAMPED: H's index
// persisted with BLOCK_HAVE_DATA, no BLOCK_FAILED_*, NO bytes; D1 <- D2
// persisted with data and no flags. The round-5 oracle (U1, "the fetcher
// never requests H": the permanent-stall evidence) assumed the stale
// HAVE_DATA record is reloaded; it is not. Measured instead:
//   [disk]  the restart changes nothing on disk;
//   (U1)    H, D1 and D2 are absent from memory, and the fetcher requests H
//           on the first tick: no stall under this loader;
//   (U2)    honest H is ACCEPTED and stored with a fresh index; D1 is
//           requested although its bytes are on disk; D1 and D2 arrive fresh;
//           the tip reaches D2.
//   [control] a further restart reloads H <- D1 <- D2 as persisted.
// The same outcome on e18: the loader and every path are e18's.
// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a27_cs1u_crash_after_erase_unstamped_h_restart_characterization) {
    PnbHarness h("a27-cs1u", IdentityMode::HeadersManagerBelowCheckpoint);
    DescendantFixture f = BuildCs1CrashState(h, /*nonce=*/105, /*stampH=*/false);
    h.Restart();
    LogReloaded("CS1-U", f);
    BOOST_REQUIRE(h.TipHash() == h.genesisHash);
    CheckCs1DiskUnchanged(h, f, /*stampH=*/false, "CS1-U [disk] after restart");
    // (U1)
    for (const uint256* x : {&f.H, &f.hD1, &f.hD2}) CheckNotReloaded(h, *x, "CS1-U (U1) after restart");
    BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, {f.tp.B, f.D1, f.D2}, 1, "CS1-U (U1) fetcher at H's height"),
        "CS1-U (U1): the fetcher requests H on the first tick (the stale HAVE_DATA record is not loaded)");
    // (U2)
    DeliverAndCheckFresh(h, f.tp.B, f.H, "CS1-U (U2) honest H");
    BOOST_CHECK_MESSAGE(h.StoredBytesEqual(f.H, f.tp.B), "CS1-U (U2): the honest bytes are stored under H");
    BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, {f.tp.B, f.D1, f.D2}, 2, "CS1-U (U2) fetcher at D1's height"),
        "CS1-U (U2): the fetcher requests D1 from a peer although its bytes are on disk (no index is in memory)");
    DeliverAndCheckFresh(h, f.D1, f.hD1, "CS1-U (U2) D1");
    DeliverAndCheckFresh(h, f.D2, f.hD2, "CS1-U (U2) D2");
    BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, "CS1-U (U2): the active tip becomes D2");
    // [control]
    RestartAndCheckLoaderBoundary(h, f.hD2, {f.H, f.hD1, f.hD2}, {}, "CS1-U [control] second restart");
}

// ----------------------------------------------------------------------------
// A-27 CS2 (round 4 characterization, C), re-characterized to the startup
// loader (COORD ruling, 2026-09-26; dilithion-node.cpp:3397-3440,
// dilv-node.cpp:3276-3306; L1 finding "the startup index loader does not
// reload off-chain blocks"). The crash cut after MarkBlockAsValid durably
// cleared H and before all of its descendant writes: H persisted clean —
// HEADER-only after EVICT, or with honest bytes after REPAIR; D1 persisted
// clean; D2 persisted BLOCK_FAILED_CHILD. Built directly; then the process
// restarts. The round-4 oracles (the tip stops at D1; D2 is refused until
// the recovery pass) assumed D2's stale flag is reloaded; it is not.
// Measured instead, for each variant:
//   [disk] the restart changes nothing on disk (D2 still BLOCK_FAILED_CHILD);
//   (1)    H, D1 and D2 are absent from memory; the fetcher requests H (in
//          the REPAIR variant although its honest bytes are on disk); honest
//          H and D1 arrive fresh and connect;
//   (2)    the stale BLOCK_FAILED_CHILD on D2's record stops nothing: the
//          fetcher requests D2 and its arrival builds a fresh, unflagged
//          index written over the record;
//   (3)    the tip reaches D2 with no recovery pass.
//   [control] a further restart reloads H <- D1 <- D2 as persisted.
// The same outcome on e18: the disk state is built directly and the loader
// and every path are e18's.
// ----------------------------------------------------------------------------
namespace {
void RunCs2Variant(const char* tag, bool repairVariant, uint32_t nonce) {
    PnbHarness h(tag, IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, nonce);
    const uint256 H = h.SeedHeader(tp.B, 1);
    CBlockIndex* pH = nullptr;
    if (repairVariant) {
        pH = PersistIndexedChild(h, tp.B, H, h.pGenesis, /*extraStatus=*/0);  // clean, honest bytes
    } else {
        auto p = std::make_unique<CBlockIndex>(tp.B);                          // clean, HEADER-only
        p->phashBlock = H;
        p->pprev = h.pGenesis;
        p->nHeight = 1;
        p->BuildChainWork();
        p->RaiseValidity(CBlockIndex::BLOCK_VALID_HEADER);
        BOOST_REQUIRE(h.db.WriteBlockIndex(H, *p));
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(H, std::move(p)));
        pH = g_chainstate.GetBlockIndex(H);
        BOOST_REQUIRE(pH != nullptr && !pH->HaveData() && !h.db.BlockExists(H));
    }
    CBlock D1 = MakeChildBlock(pH, {MakeCoinbaseLikeTx(0xD1), MakeInputlessTx(0xD2)}, nonce + 1000);
    const uint256 hD1 = D1.GetHash();
    CBlockIndex* pD1 = PersistIndexedChild(h, D1, hD1, pH, /*extraStatus=*/0);
    CBlock D2 = MakeChildBlock(pD1, {MakeCoinbaseLikeTx(0xD3), MakeInputlessTx(0xD4)}, nonce + 2000);
    const uint256 hD2 = D2.GetHash();
    PersistIndexedChild(h, D2, hD2, pD1, CBlockIndex::BLOCK_FAILED_CHILD);

    h.Restart();
    BOOST_TEST_MESSAGE(tag << " after restart: H " << (g_chainstate.GetBlockIndex(H) ? "in" : "not in")
                       << " memory; D2 " << (g_chainstate.GetBlockIndex(hD2) ? "in" : "not in") << " memory");
    BOOST_REQUIRE(h.TipHash() == h.genesisHash);

    // [disk]
    {
        const uint32_t stH = PersistedStatusOrFail(h, H, tag);
        BOOST_CHECK_MESSAGE((stH & CBlockIndex::BLOCK_FAILED_MASK) == 0
                                && ((stH & CBlockIndex::BLOCK_HAVE_DATA) != 0) == repairVariant
                                && h.db.BlockExists(H) == repairVariant,
            tag << " [disk]: H's record is still clean, " << (repairVariant ? "with" : "without")
                << " bytes (nStatus=0x" << TestHex(static_cast<unsigned long long>(stH)) << ")");
        BOOST_CHECK_MESSAGE((PersistedStatusOrFail(h, hD1, tag) & CBlockIndex::BLOCK_FAILED_MASK) == 0,
            tag << " [disk]: D1's record is still clean");
        const uint32_t stD2 = PersistedStatusOrFail(h, hD2, tag);
        BOOST_CHECK_MESSAGE((stD2 & CBlockIndex::BLOCK_FAILED_CHILD) && h.db.BlockExists(hD2),
            tag << " [disk]: D2's record still carries BLOCK_FAILED_CHILD, with bytes (nStatus=0x"
                << TestHex(static_cast<unsigned long long>(stD2)) << ")");
    }

    const std::vector<CBlockHeader> chain{tp.B, D1, D2};
    // (1)
    for (const uint256* x : {&H, &hD1, &hD2}) CheckNotReloaded(h, *x, tag);
    BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, chain, 1, tag),
        tag << " (1): the fetcher requests H (no index is in memory"
            << (repairVariant ? ", although its honest bytes are on disk)" : ")"));
    DeliverAndCheckFresh(h, tp.B, H, tag);
    DeliverAndCheckFresh(h, D1, hD1, tag);
    BOOST_CHECK_MESSAGE(h.TipHash() == hD1, tag << " (1): H and D1 connect");
    // (2)
    BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, chain, 3, tag),
        tag << " (2): the fetcher requests D2 although its record carries BLOCK_FAILED_CHILD and its bytes are on disk");
    DeliverAndCheckFresh(h, D2, hD2, tag);
    // (3)
    BOOST_CHECK_MESSAGE(h.TipHash() == hD2, tag << " (3): the tip reaches D2 with no recovery pass");
    // [control]
    RestartAndCheckLoaderBoundary(h, hD2, {H, hD1, hD2}, {}, tag);
}
} // namespace

BOOST_AUTO_TEST_CASE(a27_cs2_crash_after_h_cleared_descendant_flagged_restart_characterization) {
    RunCs2Variant("a27-cs2-evict", /*repairVariant=*/false, /*nonce=*/106);
    RunCs2Variant("a27-cs2-repair", /*repairVariant=*/true, /*nonce=*/107);
}

// ============================================================================
// PR-open fold (COORD ruling 2026-09-27). F1: stored bytes that are not the
// block of their key survive the upgrade restart. The startup loader reads
// only the best-block chain, so after the restart an off-chain H has its old
// bytes on disk and NO index in memory; PHASE 4 skips its write when bytes
// exist. Before the fold, EVICT and REPAIR needed an in-memory index, so the
// stale bytes stayed under H: a later connect read them (RT-2), and the node
// kept them under a connected H (RT-1). The fold makes both paths index-free
// and has them compare the stored header with the arriving one as well, so a
// foreign but self-consistent block under H is caught too. A hash whose index
// reached chain-level validity is never touched by an arrival.
// Arms (P unless marked): RT-1 (honest arrival only), RT-1r (the re-feed of the
// stored twin first), RT-2 (the reorg reads H's bytes), foreign bytes under H
// (REPAIR, with and without the restart; EVICT after the restart), the
// connected-key exclusion (C), T3 with and without the restart, T2u across the
// restart, CS3 (C), the checked MarkBlockAsValid writes, and the header rule
// without chain parameters.
// ============================================================================
namespace {

// The ConnectTip stand-in's verdict for arms whose connect must read the
// stored bytes: ConnectTip's commitment predicates (decode, merkle, duplicate
// txid).
bool F1BodyCommits(const CBlock& b) {
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    std::string e;
    if (!v.DeserializeBlockTransactions(b, txs, e)) return false;
    if (!v.VerifyMerkleRoot(b, txs, e)) return false;
    if (!v.CheckNoDuplicateTransactions(txs, e)) return false;
    return true;
}

// Is the block stored under `key` exactly `expect`: its transactions AND a
// header that hashes to the key? The hash is recomputed from the stored
// header (GetHash), independent of the production field comparison.
bool StoredIsExactly(PnbHarness& h, const uint256& key, const CBlock& expect) {
    CBlock stored;
    if (!h.db.ReadBlock(key, stored)) return false;
    return stored.vtx == expect.vtx && stored.GetHash() == key;
}

// A block over the SAME transactions as `b` (so it commits to its own
// header) but with another header: the "foreign, self-consistent" bytes.
CBlock ForeignSameBody(const CBlockIndex* parent, const TwinPair& tp, uint32_t nonce) {
    CBlock X = MakeChildBlock(parent, tp.honestTxs, nonce);
    BOOST_REQUIRE(X.vtx == tp.B.vtx);
    BOOST_REQUIRE_MESSAGE(!(X.GetHash() == tp.B.GetHash()), "the foreign block must have another hash");
    BOOST_REQUIRE_MESSAGE(F1BodyCommits(X), "the foreign block must commit to its own header");
    return X;
}

} // namespace

// RT-1: a stamped twin left by an older binary, then the upgrade restart
// (the loader drops H's index), then the honest body from a peer and nothing
// else. Only an index-free REPAIR can replace the bytes here.
BOOST_AUTO_TEST_CASE(f1_rt1_stamped_twin_survives_restart_honest_arrival_replaces_bytes) {
    PnbHarness h("f1-rt1", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 301);
    const uint256 H = h.SeedHeader(tp.B, 1);
    PoisonHash(h, H, tp.M, /*stampFailed=*/true);
    h.Restart();
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetBlockIndex(H) == nullptr,
        "RT-1: after the restart H has no index in memory (the loader reads the best-block chain only)");
    BOOST_REQUIRE_MESSAGE(h.StoredBytesEqual(H, tp.M), "RT-1: after the restart the twin's bytes are still stored under H");
    (void)h.SeedHeader(tp.B, 1);
    const int pid = h.AddPeer();
    const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "RT-1: the honest arrival is ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "RT-1: honest H becomes the tip");
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B),
        "RT-1: the bytes stored under the connected H are the honest block (storage of record)");
    uint32_t st = 0;
    const bool persisted = h.ReadPersistedStatus(H, st);
    BOOST_CHECK_MESSAGE(persisted && (st & CBlockIndex::BLOCK_HAVE_DATA) && (st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "RT-1: H's persisted record holds data and no BLOCK_FAILED_* (nStatus=0x" << TestHex(static_cast<unsigned long long>(st)) << ")");
    h.Restart();
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "RT-1: a second restart reloads H as the tip");
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B), "RT-1: after a second restart H's bytes are the honest block");
}

// RT-1r: as RT-1, but the fetcher's ORPHAN-DB re-feed of the stored bytes
// (precomputed H, peer -1) comes first. The twin fails the gate and EVICT
// erases it with no index in memory; the honest body is then stored as new.
BOOST_AUTO_TEST_CASE(f1_rt1r_refeed_after_restart_evicts_twin_then_honest_connects) {
    PnbHarness h("f1-rt1r", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 302);
    const uint256 H = h.SeedHeader(tp.B, 1);
    PoisonHash(h, H, tp.M, /*stampFailed=*/true);
    h.Restart();
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
    (void)h.SeedHeader(tp.B, 1);
    CBlock stored;
    BOOST_REQUIRE(h.db.ReadBlock(H, stored));
    const BlockProcessResult r0 = h.Deliver(stored, &H, -1);
    BOOST_CHECK_MESSAGE(r0 == BlockProcessResult::VALIDATION_ERROR,
        "RT-1r: the re-feed of the twin is refused (got " << BlockProcessResultToString(r0) << ")");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(H), "RT-1r: EVICT erases the twin's bytes with no index in memory");
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(H) == nullptr, "RT-1r: the refusal indexes nothing");
    const int pid = h.AddPeer();
    const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "RT-1r: the honest arrival is ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "RT-1r: honest H becomes the tip");
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B), "RT-1r: the bytes stored under H are the honest block");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(pid) == 0, "RT-1r: the honest sender is not scored");
}

// RT-2: as RT-1, but H arrives while an equal-work sibling A is the tip, so H
// is stored and not activated; its child D1 then makes H's branch the most
// work and the reorg connects H from its STORED bytes (the stand-in judges
// the bytes it is handed with ConnectTip's commitment predicates).
BOOST_AUTO_TEST_CASE(f1_rt2_twin_survives_restart_then_reorg_reads_honest_bytes) {
    PnbHarness h("f1-rt2", IdentityMode::HeadersManagerBelowCheckpoint);
    h.log->accept = [](const CBlock& b) { return F1BodyCommits(b); };
    CBlock A = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x71), MakeInputlessTx(0x72)}, 311);
    const uint256 hA = h.SeedHeader(A, 1);
    BOOST_REQUIRE(h.Deliver(A) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE(h.TipHash() == hA);
    TwinPair tp = MakeTwinPair(h.pGenesis, 312);
    const uint256 H = tp.B.GetHash();
    PoisonHash(h, H, tp.M, /*stampFailed=*/true);
    h.Restart();
    BOOST_REQUIRE(h.TipHash() == hA);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
    BOOST_REQUIRE(h.StoredBytesEqual(H, tp.M));
    BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(tp.B)}));
    const int pid = h.AddPeer();
    const BlockProcessResult rH = h.Deliver(tp.B, nullptr, pid);
    CBlockIndex* pH = g_chainstate.GetBlockIndex(H);
    BOOST_TEST_MESSAGE("RT-2 honest H: " << BlockProcessResultToString(rH) << ", tip is A=" << (h.TipHash() == hA)
                       << ", H has data=" << (pH && pH->HaveData()));
    BOOST_REQUIRE(pH != nullptr);
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B), "RT-2: after H's arrival its stored bytes are the honest block");
    CBlock D1 = MakeChildBlock(pH, {MakeCoinbaseLikeTx(0x73), MakeInputlessTx(0x74)}, 313);
    const uint256 hD1 = D1.GetHash();
    BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(D1)}));
    const BlockProcessResult rD = h.Deliver(D1, nullptr, pid);
    pH = g_chainstate.GetBlockIndex(H);
    uint32_t st = 0;
    const bool persisted = h.ReadPersistedStatus(H, st);
    BOOST_TEST_MESSAGE("RT-2 D1: " << BlockProcessResultToString(rD) << ", connect attempts on H="
                       << h.log->ConnectCount(H));
    BOOST_CHECK_MESSAGE(h.TipHash() == hD1, "RT-2: the honest, more-work branch H-D1 becomes the active chain");
    BOOST_CHECK_MESSAGE(!(pH && pH->IsInvalid()), "RT-2: honest H is never stamped in memory");
    BOOST_CHECK_MESSAGE(persisted && (st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        "RT-2: honest H is never stamped on disk (nStatus=0x" << TestHex(static_cast<unsigned long long>(st)) << ")");
}

// STORED-TWIN-CHECK-DOES-NOT-CONFIRM-HASH: a foreign but self-consistent block
// X (the honest transactions under another header) stored under H and
// stamped. Its body commits to ITS header, so only the header comparison says
// it is not H's block. Without the restart H's index is in memory; with it,
// there is none. Either way the honest arrival replaces the bytes, clears the
// stamp and connects.
namespace {
void RunForeignBytesRepair(const char* tag, bool restart, uint32_t nonce) {
    PnbHarness h(tag, IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, nonce);
    const uint256 H = h.SeedHeader(tp.B, 1);
    const CBlock X = ForeignSameBody(h.pGenesis, tp, nonce + 1);
    PoisonHash(h, H, X, /*stampFailed=*/true);
    if (restart) {
        h.Restart();
        BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
        (void)h.SeedHeader(tp.B, 1);
    }
    BOOST_REQUIRE_MESSAGE(!StoredIsExactly(h, H, tp.B), tag << ": precondition: the bytes under H are not H's block");
    const int pid = h.AddPeer();
    const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        tag << ": the honest arrival is ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B), tag << ": the foreign bytes under H are replaced by H's block");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, tag << ": honest H becomes the tip");
    uint32_t st = 0;
    const bool persisted = h.ReadPersistedStatus(H, st);
    BOOST_CHECK_MESSAGE(persisted && (st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
        tag << ": H's persisted record carries no BLOCK_FAILED_* (nStatus=0x" << TestHex(static_cast<unsigned long long>(st)) << ")");
}
} // namespace

BOOST_AUTO_TEST_CASE(f1_foreign_committing_bytes_under_key_replaced_by_honest_arrival) {
    RunForeignBytesRepair("f1-foreign-repair-indexed", /*restart=*/false, 321);
    RunForeignBytesRepair("f1-foreign-repair-restart", /*restart=*/true, 323);
}

// Foreign bytes and a FAILING arrival: the foreign block X under H, the
// restart, then a peer's failing body with H's header (the twin). A peer's
// failing arrival does no stored-bytes work (PR-open fold R2), so X stays;
// the honest body then replaces it (REPAIR: another header under the key).
BOOST_AUTO_TEST_CASE(f1_foreign_committing_bytes_under_key_untouched_by_failing_arrival_then_repaired) {
    PnbHarness h("f1-foreign-failing", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 325);
    const uint256 H = h.SeedHeader(tp.B, 1);
    const CBlock X = ForeignSameBody(h.pGenesis, tp, 326);
    PoisonHash(h, H, X, /*stampFailed=*/true);
    h.Restart();
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
    (void)h.SeedHeader(tp.B, 1);
    const int pid = h.AddPeer();
    const BlockProcessResult r0 = h.Deliver(tp.M, nullptr, pid);
    BOOST_CHECK_MESSAGE(r0 == BlockProcessResult::VALIDATION_ERROR,
        "foreign-failing: the failing body is refused (got " << BlockProcessResultToString(r0) << ")");
    {
        CBlock stored;
        BOOST_CHECK_MESSAGE(h.db.ReadBlock(H, stored) && stored.vtx == X.vtx && stored.nNonce == X.nNonce,
            "foreign-failing: a peer's failing arrival leaves the stored bytes alone");
    }
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(pid) == 0, "foreign-failing: the sender is not scored");
    const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
        "foreign-failing: the honest arrival is ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B), "foreign-failing: REPAIR replaces the foreign bytes with H's block");
}

// The connected-key exclusion (C, pins a design choice and a residual). H is
// connected; the bytes under H are then replaced on disk by the foreign block
// X (the D23 shape: a canonical key holding another block). Neither a failing
// nor an honest arrival touches a connected key's bytes or index: the chain
// state was built on H, so which body it was built from cannot be told from
// an arrival, and that repair is a resync. The residual is recorded.
BOOST_AUTO_TEST_CASE(f1_connected_key_bytes_are_never_touched_by_an_arrival) {
    PnbHarness h("f1-connected", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 331);
    const uint256 H = h.SeedHeader(tp.B, 1);
    BOOST_REQUIRE(h.Deliver(tp.B) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE(h.TipHash() == H);
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr && (p->nStatus & CBlockIndex::BLOCK_VALID_MASK) >= CBlockIndex::BLOCK_VALID_CHAIN);
    const CBlock X = ForeignSameBody(h.pGenesis, tp, 332);
    BOOST_REQUIRE(h.db.WriteBlock(H, X));
    const uint256 hX = X.GetHash();
    const uint32_t memBefore = p->nStatus;
    uint32_t diskBefore = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, diskBefore));
    auto storedIsX = [&]() {
        CBlock stored;
        return h.db.ReadBlock(H, stored) && stored.vtx == X.vtx && stored.GetHash() == hX;
    };
    const int pid = h.AddPeer();
    const BlockProcessResult rM = h.Deliver(tp.M, nullptr, pid);
    BOOST_CHECK_MESSAGE(rM == BlockProcessResult::VALIDATION_ERROR,
        "connected: the failing body is refused (got " << BlockProcessResultToString(rM) << ")");
    BOOST_CHECK_MESSAGE(storedIsX(), "connected: a failing arrival does not erase a connected key's bytes");
    const BlockProcessResult rB = h.Deliver(tp.B, nullptr, pid);
    BOOST_CHECK_MESSAGE(rB == BlockProcessResult::ALREADY_HAVE,
        "connected: the honest arrival is ALREADY_HAVE (got " << BlockProcessResultToString(rB) << ")");
    BOOST_CHECK_MESSAGE(storedIsX(), "connected: an honest arrival does not rewrite a connected key's bytes");
    uint32_t diskAfter = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, diskAfter));
    BOOST_CHECK_MESSAGE(p->nStatus == memBefore && diskAfter == diskBefore,
        "connected: H's status is unchanged in memory and on disk");
    BOOST_CHECK_MESSAGE(h.TipHash() == H, "connected: the tip does not move");
    // EVICT's half: the twin's bytes under the connected H, then a LOCAL
    // re-feed of exactly those bytes (the one arrival EVICT acts on). A
    // connected key's bytes are never erased: the active chain would hold a
    // block it cannot read back.
    BOOST_REQUIRE(h.db.WriteBlock(H, tp.M));
    const BlockProcessResult rRefeed = h.Deliver(tp.M, &H, -1);
    BOOST_CHECK_MESSAGE(rRefeed == BlockProcessResult::VALIDATION_ERROR && h.db.BlockExists(H) && h.StoredBytesEqual(H, tp.M),
        "connected: a failing local re-feed never erases a connected key's bytes (got "
            << BlockProcessResultToString(rRefeed) << ")");
    BOOST_TEST_MESSAGE("connected: RESIDUAL - a connected key keeps foreign bytes; the recovery is a resync");
}

// A-27 T3: stored bytes that carry H's header and PASS the commitment
// predicate are never touched by a failing arrival. H is stored, not
// connected, at equal work with the tip A; then H's header arrives with a body
// that does not commit, from a peer or as a LOCAL re-feed (peer -1, the only
// arrival EVICT acts on). Without the restart H's index is in memory; with it,
// there is none (the index-free EVICT must not erase them either).
namespace {
void RunT3(const char* tag, bool restart, uint32_t nonce, bool localArrival = false) {
    PnbHarness h(tag, IdentityMode::HeadersManagerBelowCheckpoint);
    CBlock A = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x81), MakeInputlessTx(0x82)}, nonce);
    const uint256 hA = h.SeedHeader(A, 1);
    BOOST_REQUIRE(h.Deliver(A) == BlockProcessResult::ACCEPTED);
    CBlock B = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x83), MakeInputlessTx(0x84)}, nonce + 1);
    const uint256 H = B.GetHash();
    BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(B)}));
    const BlockProcessResult rB = h.Deliver(B);
    BOOST_TEST_MESSAGE(tag << ": stored B: " << BlockProcessResultToString(rB));
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr && p->HaveData() && !(p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    BOOST_REQUIRE(h.TipHash() == hA);
    uint32_t diskBefore = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, diskBefore));
    if (restart) {
        h.Restart();
        BOOST_REQUIRE(h.TipHash() == hA);
        BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
    }
    const uint32_t memBefore = restart ? 0u : g_chainstate.GetBlockIndex(H)->nStatus;
    CBlock M = B;
    M.vtx = SerializeTxs({MakeCoinbaseLikeTx(0x83), MakeInputlessTx(0x99)});
    BOOST_REQUIRE(!F1BodyCommits(M));
    const int pid = h.AddPeer();
    if (localArrival && restart) {
        BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(B)}));
    }
    const BlockProcessResult r = localArrival ? h.Deliver(M, &H, -1) : h.Deliver(M, nullptr, pid);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        tag << ": the failing body is refused (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, B), tag << ": T3: the stored passing bytes are untouched");
    uint32_t diskAfter = 0;
    const bool persisted = h.ReadPersistedStatus(H, diskAfter);
    BOOST_CHECK_MESSAGE(persisted && diskAfter == diskBefore,
        tag << ": T3: the persisted record is unchanged (before 0x" << TestHex(static_cast<unsigned long long>(diskBefore))
            << ", after 0x" << TestHex(static_cast<unsigned long long>(diskAfter)) << ")");
    if (restart) {
        BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(H) == nullptr, tag << ": T3: the refusal indexes nothing");
    } else {
        CBlockIndex* q = g_chainstate.GetBlockIndex(H);
        BOOST_CHECK_MESSAGE(q != nullptr && q->nStatus == memBefore, tag << ": T3: the in-memory status is unchanged");
    }
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(pid) == 0, tag << ": the sender is not scored");
}
} // namespace

BOOST_AUTO_TEST_CASE(a27_t3_failing_arrival_never_evicts_passing_stored_bytes) {
    RunT3("a27-t3-indexed", /*restart=*/false, 341);
    RunT3("a27-t3-restart", /*restart=*/true, 343);
    RunT3("a27-t3-indexed-local", /*restart=*/false, 345, /*localArrival=*/true);
    RunT3("a27-t3-restart-local", /*restart=*/true, 347, /*localArrival=*/true);
}

// A-27 T2u across the upgrade restart: as T2u above, but the process restarts
// between the older binary's store and the re-arrival, so H has no index in
// memory. First a PEER re-sends the body: nothing changes (R2). Then the
// LOCAL re-feed of the stored bytes: EVICT erases them (index-free); nothing
// is indexed. Neither scores anyone or is a delivery (W cell). H's old record
// stays on disk, unread by the loader (it reads the best-block chain only),
// until an arrival that indexes H writes a fresh one.
BOOST_AUTO_TEST_CASE(a27_t2u_upgrade_restart_then_failing_body_evicted_to_residual) {
    const char* tag = "a27-t2u-restart";
    PnbHarness h(tag, IdentityMode::HeadersManagerBelowCheckpoint);
    CBlock U = MakeChildBlock(h.pGenesis, {MakeTwoInputCoinbaseLikeTx(0x71, 0x5A), MakeInputlessTx(0x72)}, 73);
    const uint256 H = h.SeedHeader(U, 1);
    PoisonHash(h, H, U, /*stampFailed=*/true);
    uint32_t stPoisoned = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, stPoisoned));
    h.Restart();
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
    BOOST_REQUIRE(h.db.BlockExists(H));
    (void)h.SeedHeader(U, 1);  // the header arrives again after the restart
    const int P = h.AddPeer();
    const int A = h.AddPeer(0x0A010209);
    BOOST_REQUIRE(A != P);
    TrackerWindow w;  // W cell: the first tracker operation is the next line
    BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(1, H, A));
    const BlockProcessResult rPeer = h.Deliver(U, nullptr, P);
    BOOST_CHECK_MESSAGE(rPeer == BlockProcessResult::VALIDATION_ERROR,
        tag << ": the peer re-arrival must be refused (got " << BlockProcessResultToString(rPeer) << ")");
    BOOST_CHECK_MESSAGE(h.db.BlockExists(H) && h.StoredBytesEqual(H, U),
        tag << ": a peer's failing arrival leaves the stored bytes alone");
    const BlockProcessResult r = h.Deliver(U, &H, -1);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
        tag << ": the local re-feed must be refused (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(H), tag << ": EVICT erases the stored bytes with no index in memory");
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(H) == nullptr, tag << ": the refusal indexes nothing");
    uint32_t st = 0;
    const bool onDisk = h.ReadPersistedStatus(H, st);
    BOOST_CHECK_MESSAGE(onDisk && st == stPoisoned,
        tag << ": RESIDUAL (characterized): H's old record is not rewritten (0x" << TestHex(static_cast<unsigned long long>(st))
            << "; the loader does not read it)");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(P) == 0,
        tag << ": the sender is not scored (score=" << h.ctx.peer_manager->GetMisbehaviorScore(P) << ")");
    {
        auto peer = h.ctx.peer_manager->GetPeer(P);
        BOOST_REQUIRE(peer != nullptr);
        BOOST_CHECK_MESSAGE(!peer->IsBanned(), tag << ": the sender is not banned");
        const auto tracked = g_node_context.block_tracker->GetTrackedHeights();
        const auto it = tracked.find(1);
        BOOST_CHECK_MESSAGE(it != tracked.end() && it->second == A,
            tag << ": no delivery - the in-flight entry for height 1 held by the other peer stays tracked");
        BOOST_CHECK_MESSAGE(g_node_context.block_tracker->GetHeightForHash(H) == 1,
            tag << ": no delivery - the tracked entry is still the request for H");
    }
    w.Check(tag);
    BOOST_CHECK_MESSAGE(h.log->ConnectCount(H) == 0, tag << ": nothing is activated");
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, tag << ": the tip does not move");
    h.Restart();
    BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(H) == nullptr && !h.db.BlockExists(H),
        tag << ": after a second restart H has no index in memory and no bytes");
}

// A-27 CS3 (C): the crash cut inside REPAIR, after WriteBlock and before the
// stamp clear. The disk state is built directly: H's HONEST bytes stored and
// H's record stamped BLOCK_FAILED_VALID with data. Then the process restarts.
// Measured: [disk] the restart changes nothing on disk; [loader] H is off the
// best-block chain, so its index is absent from memory; the fetcher requests
// H; the honest arrival finds no index, keeps the stored bytes (they are
// H's), builds a FRESH index over the stale record and connects; [control] a
// further restart reloads H as persisted. The recovery is the loader's plus
// PHASE 3/5's (the same bound as CS2), not REPAIR's: the stored bytes are H's
// block, so the stored-bytes predicate is false here.
BOOST_AUTO_TEST_CASE(a27_cs3_crash_after_repair_write_before_stamp_clear_restart_characterization) {
    const char* tag = "a27-cs3";
    PnbHarness h(tag, IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 108);
    const uint256 H = h.SeedHeader(tp.B, 1);
    PoisonHash(h, H, tp.B, /*stampFailed=*/true);
    h.Restart();
    BOOST_REQUIRE(h.TipHash() == h.genesisHash);
    {
        const uint32_t stH = PersistedStatusOrFail(h, H, tag);
        BOOST_CHECK_MESSAGE((stH & CBlockIndex::BLOCK_FAILED_VALID) && (stH & CBlockIndex::BLOCK_HAVE_DATA)
                                && StoredIsExactly(h, H, tp.B),
            tag << " [disk]: H's record is still stamped, with H's honest bytes (nStatus=0x"
                << TestHex(static_cast<unsigned long long>(stH)) << ")");
    }
    CheckNotReloaded(h, H, tag);
    const std::vector<CBlockHeader> chain{tp.B};
    BOOST_CHECK_MESSAGE(FetcherRequestsHeight(h, chain, 1, tag),
        tag << ": the fetcher requests H (no index is in memory, although its honest bytes are on disk)");
    DeliverAndCheckFresh(h, tp.B, H, tag);
    BOOST_CHECK_MESSAGE(h.TipHash() == H, tag << ": H connects");
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B), tag << ": H's bytes are the honest block");
    RestartAndCheckLoaderBoundary(h, H, {H}, {}, tag);
}

// MarkBlockAsValid's persistence is CHECKED and FAIL-CLOSED (COORD PR-open
// fold item 3 and review P2): a failed WriteBlockIndex is logged CRITICAL with
// the block's hash and the in-memory clear is ROLLED BACK, so memory never
// holds a laxer state than the disk. D1 is a FAILED_CHILD child of H, both
// persisted, and ReconsiderBlock is called on H.
//   "write-ok":           H stamped FAILED_VALID. Both records are cleared in
//                         memory and on disk; nothing is logged CRITICAL.
//   "target-write-fails": H stamped, the chain DB closed so every write fails.
//                         One CRITICAL line, naming H; H keeps its stamp and D1
//                         its FAILED_CHILD, in memory and on disk (the walk
//                         below a rolled-back H does not run).
//   "child-write-fails":  H NOT stamped (nothing to write for H), the DB closed.
//                         One CRITICAL line, naming D1; D1 keeps FAILED_CHILD in
//                         memory and on disk.
// A control line proves the capture sees std::cerr.
namespace {
struct CerrCapture {
    std::ostringstream buf;
    std::streambuf* old;
    CerrCapture() : old(std::cerr.rdbuf(buf.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(old); }
    CerrCapture(const CerrCapture&) = delete;
    CerrCapture& operator=(const CerrCapture&) = delete;
};
bool HasLineWith(const std::string& text, const std::string& a, const std::string& b) {
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (line.find(a) != std::string::npos && line.find(b) != std::string::npos) return true;
    }
    return false;
}
enum class MarkValidVariant { WRITE_OK, TARGET_WRITE_FAILS, CHILD_WRITE_FAILS };
void RunCheckedMarkValid(const char* tag, MarkValidVariant variant, uint32_t nonce) {
    PnbHarness h(tag, IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, nonce);
    const uint256 H = h.SeedHeader(tp.B, 1);
    const bool stampH = variant != MarkValidVariant::CHILD_WRITE_FAILS;
    PoisonHash(h, H, tp.B, /*stampFailed=*/stampH);
    CBlockIndex* pH = g_chainstate.GetBlockIndex(H);
    CBlock D1 = MakeChildBlock(pH, {MakeCoinbaseLikeTx(0xE1), MakeInputlessTx(0xE2)}, nonce + 1000);
    const uint256 hD1 = D1.GetHash();
    CBlockIndex* pD1 = PersistIndexedChild(h, D1, hD1, pH, CBlockIndex::BLOCK_FAILED_CHILD);
    const uint32_t memHBefore = pH->nStatus, memD1Before = pD1->nStatus;
    const bool failWrites = variant != MarkValidVariant::WRITE_OK;
    if (failWrites) h.db.Close();
    std::string captured;
    bool reconsidered = false;
    {
        CerrCapture cap;
        std::cerr << "a19-capture-control-line" << std::endl;
        reconsidered = g_chainstate.ReconsiderBlockImpl(H);
        captured = cap.buf.str();
    }
    if (failWrites) BOOST_REQUIRE_MESSAGE(h.db.Open(h.dir.str(), false), tag << ": the chain DB must reopen");
    BOOST_REQUIRE_MESSAGE(captured.find("a19-capture-control-line") != std::string::npos,
        tag << ": control: the capture must see std::cerr");
    // L1-F2: ReconsiderBlockImpl now reports whether every changed record persisted.
    BOOST_REQUIRE_MESSAGE(reconsidered == !failWrites,
        tag << ": ReconsiderBlockImpl returns true iff the batched clear persisted (got " << reconsidered << ")");
    const uint32_t stH = PersistedStatusOrFail(h, H, tag);
    const uint32_t stD1 = PersistedStatusOrFail(h, hD1, tag);
    const bool critH = HasLineWith(captured, "CRITICAL", H.GetHex());
    const bool critD1 = HasLineWith(captured, "CRITICAL", hD1.GetHex());
    switch (variant) {
    case MarkValidVariant::WRITE_OK:
        BOOST_CHECK_MESSAGE(captured.find("CRITICAL") == std::string::npos, tag << ": nothing is logged CRITICAL");
        BOOST_CHECK_MESSAGE(!pH->IsInvalid() && !pD1->IsInvalid(), tag << ": in memory H and D1 are cleared");
        BOOST_CHECK_MESSAGE((stH & CBlockIndex::BLOCK_FAILED_MASK) == 0 && (stD1 & CBlockIndex::BLOCK_FAILED_CHILD) == 0,
            tag << ": both records are cleared on disk (H 0x" << TestHex(static_cast<unsigned long long>(stH))
                << ", D1 0x" << TestHex(static_cast<unsigned long long>(stD1)) << ")");
        break;
    case MarkValidVariant::TARGET_WRITE_FAILS:
        BOOST_CHECK_MESSAGE(critH, tag << ": a failed write of H's record is logged CRITICAL with H's hash");
        BOOST_CHECK_MESSAGE(critD1, tag << ": L1-F2: D1 is in the same atomic batch as H, so its failed write is logged CRITICAL too");
        BOOST_CHECK_MESSAGE(pH->nStatus == memHBefore && pD1->nStatus == memD1Before,
            tag << ": fail-closed in memory: H keeps its stamp (0x" << TestHex(static_cast<unsigned long long>(pH->nStatus))
                << ") and D1 its FAILED_CHILD (0x" << TestHex(static_cast<unsigned long long>(pD1->nStatus)) << ")");
        BOOST_CHECK_MESSAGE((stH & CBlockIndex::BLOCK_FAILED_VALID) && (stD1 & CBlockIndex::BLOCK_FAILED_CHILD),
            tag << ": fail-closed on disk (H 0x" << TestHex(static_cast<unsigned long long>(stH))
                << ", D1 0x" << TestHex(static_cast<unsigned long long>(stD1)) << ")");
        break;
    case MarkValidVariant::CHILD_WRITE_FAILS:
        BOOST_CHECK_MESSAGE(critD1 && !critH, tag << ": a failed write of D1's record is logged CRITICAL with D1's hash");
        BOOST_CHECK_MESSAGE(pD1->nStatus == memD1Before && (pD1->nStatus & CBlockIndex::BLOCK_FAILED_CHILD),
            tag << ": fail-closed in memory: D1 keeps FAILED_CHILD (0x" << TestHex(static_cast<unsigned long long>(pD1->nStatus)) << ")");
        BOOST_CHECK_MESSAGE((stD1 & CBlockIndex::BLOCK_FAILED_CHILD) != 0,
            tag << ": fail-closed on disk: D1 keeps FAILED_CHILD (0x" << TestHex(static_cast<unsigned long long>(stD1)) << ")");
        break;
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(a19_markblockasvalid_checked_writes_log_critical_and_fail_closed) {
    RunCheckedMarkValid("a19-write-ok", MarkValidVariant::WRITE_OK, 351);
    RunCheckedMarkValid("a19-target-write-fails", MarkValidVariant::TARGET_WRITE_FAILS, 353);
    RunCheckedMarkValid("a19-child-write-fails", MarkValidVariant::CHILD_WRITE_FAILS, 355);
}

// The header rule fails CLOSED without chain parameters (COORD PR-open fold
// item 4): with no parameters the rule cannot be evaluated, so AdmitHeader
// admits nothing. Door: BulkLoadHeaders, on a fresh headers manager. Control:
// the same one-header chain loads with the parameters installed.
BOOST_AUTO_TEST_CASE(l1_hdr_admission_fails_closed_without_chain_params) {
    PnbHarness h("l1-hdr-null-params", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 361);
    const uint256 hB = tp.B.GetHash();
    const std::vector<ActiveChainHeader> chain{ActiveChainHeader{hB, static_cast<CBlockHeader>(tp.B), 1}};
    {
        CHeadersManager hm;
        hm.BulkLoadHeaders(chain);
        CBlockHeader got;
        BOOST_CHECK_MESSAGE(hm.GetBestHeight() == 1 && hm.GetHeader(hB, got),
            "control: with chain parameters the header is admitted (best height " << hm.GetBestHeight() << ")");
    }
    {
        CHeadersManager hm;
        const int before = hm.GetBestHeight();
        Dilithion::ChainParams* saved = Dilithion::g_chainParams;
        struct Restore {
            Dilithion::ChainParams* p;
            ~Restore() { Dilithion::g_chainParams = p; }
        } restore{saved};
        Dilithion::g_chainParams = nullptr;
        hm.BulkLoadHeaders(chain);
        Dilithion::g_chainParams = saved;
        CBlockHeader got;
        BOOST_CHECK_MESSAGE(!hm.GetHeader(hB, got), "without chain parameters the header is not admitted");
        BOOST_CHECK_MESSAGE(hm.GetBestHeight() == before,
            "without chain parameters the best height does not move (" << before << " -> " << hm.GetBestHeight() << ")");
    }
}

// FINDING (pre-existing, C): a header-only index for H plus H's bytes stored
// makes the honest arrival ALREADY_HAVE, and H is not connected. PHASE 3
// skips its "has data" branch (no HAVE_DATA), finds the bytes in the DB and an
// index, and returns without activating. The state is built directly; whether
// production creates it (a header-only index in the chainstate while the
// bytes are on disk) is not measured here. Recorded for the register; not a
// PR-1 change.
BOOST_AUTO_TEST_CASE(finding_header_only_index_with_stored_bytes_drops_the_arrival) {
    PnbHarness h("finding-hdr-only", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 371);
    const uint256 H = h.SeedHeader(tp.B, 1);
    {
        auto p = std::make_unique<CBlockIndex>(tp.B);
        p->phashBlock = H;
        p->pprev = h.pGenesis;
        p->nHeight = 1;
        p->BuildChainWork();
        p->RaiseValidity(CBlockIndex::BLOCK_VALID_HEADER);
        BOOST_REQUIRE(h.db.WriteBlockIndex(H, *p));
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(H, std::move(p)));
    }
    BOOST_REQUIRE(h.db.WriteBlock(H, tp.B));
    CBlockIndex* pH = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(pH != nullptr && !pH->HaveData() && !pH->IsInvalid());
    const int pid = h.AddPeer();
    const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
    BOOST_TEST_MESSAGE("finding: honest arrival over a header-only index with stored bytes: "
                       << BlockProcessResultToString(r) << ", tip is H=" << (h.TipHash() == H)
                       << ", H has data=" << pH->HaveData());
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ALREADY_HAVE,
        "finding (characterized): the arrival is ALREADY_HAVE (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash && !pH->HaveData() && h.log->ConnectCount(H) == 0,
        "finding (characterized): H is not connected and its index still has no data");
}

// ============================================================================
// PR-open fold, round 2 (COORD consolidated ruling, 2026-09-27).
//   R1  EVICT's read-judge-erase raced REPAIR's write: an honest H ended
//       CONNECTED WITH NO BYTES. Every read-judge-act on stored bytes and every
//       store of bytes under a hash now runs under one leaf lock, and EVICT
//       erases only bytes byte-identical to a failing LOCAL re-feed.
//       Regression arm: the interleaving arm (R1).
//   R2  A peer's small failing arrival made the node read and decode the
//       STORED body. A peer's failing arrival now does no stored-bytes work.
//       Arm: the cost arm (R2), with its bound.
//   R3  A twin under a CONNECTED key is kept (the exclusion). Not provably
//       safe to repair (shipped lineages up to v4.5.0 connected bodies with
//       no merkle or duplicate-txid check), so the residual is characterized.
//   P1  A failed READ of the stored bytes is never "not this block": nothing
//       changes, and the arrival returns DB_ERROR (retryable).
//   P2/P3  MarkBlockAsValid rolls back its in-memory clear when its write
//       fails; REPAIR's stamp clear goes through it, so a failed write leaves
//       H stamped in memory and on disk (fail-closed), never cleared in memory
//       only.
// ============================================================================
namespace {

CTransactionRef RtBigTx(uint32_t tag, uint32_t i, size_t scriptLen) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    std::vector<uint8_t> spk(scriptLen, static_cast<uint8_t>(i & 0xFF));
    spk[0] = static_cast<uint8_t>(tag & 0xFF);
    spk[1] = static_cast<uint8_t>((tag >> 8) & 0xFF);
    spk[2] = static_cast<uint8_t>((i >> 8) & 0xFF);
    spk[3] = static_cast<uint8_t>((i >> 16) & 0xFF);
    tx.vout.push_back(CTxOut(COIN + i, spk));
    return MakeTransactionRef(std::move(tx));
}

struct RtTwin {
    CBlock B;  // honest, commits
    CBlock M;  // duplicate-subtree twin: same header, last tx duplicated
};

RtTwin RtMakeBigTwin(const CBlockIndex* parent, uint32_t nonce, uint32_t nTx, size_t scriptLen) {
    std::vector<CTransactionRef> honest;
    honest.push_back(MakeCoinbaseLikeTx(static_cast<uint8_t>(nonce & 0xFF)));
    for (uint32_t i = 0; i < nTx; ++i) honest.push_back(RtBigTx(nonce, i, scriptLen));
    BOOST_REQUIRE_MESSAGE(honest.size() % 2 == 1, "the twin shape needs an odd leaf count");
    std::vector<CTransactionRef> twin = honest;
    twin.push_back(honest.back());
    RtTwin t;
    t.B = MakeChildBlock(parent, honest, nonce);
    t.M = t.B;
    t.M.vtx = SerializeTxs(twin);
    CBlockValidator v;
    BOOST_REQUIRE_MESSAGE(v.BuildMerkleRoot(twin) == t.B.hashMerkleRoot, "the twin must share the honest root");
    BOOST_REQUIRE(F1BodyCommits(t.B));
    BOOST_REQUIRE(!F1BodyCommits(t.M));
    return t;
}

enum class RtOutcome { OK_CONNECTED_HONEST, HIT_CONNECTED_NO_BYTES, HIT_INDEX_DATA_NO_BYTES, TWIN_REMAINS, OTHER };

const char* RtName(RtOutcome o) {
    switch (o) {
        case RtOutcome::OK_CONNECTED_HONEST: return "OK_CONNECTED_HONEST";
        case RtOutcome::HIT_CONNECTED_NO_BYTES: return "HIT_CONNECTED_NO_BYTES";
        case RtOutcome::HIT_INDEX_DATA_NO_BYTES: return "HIT_INDEX_DATA_NO_BYTES";
        case RtOutcome::TWIN_REMAINS: return "TWIN_REMAINS";
        default: return "OTHER";
    }
}

RtOutcome RtClassify(PnbHarness& h, const uint256& H, const CBlock& honest) {
    const bool conn = h.TipHash() == H;
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    const bool haveData = p != nullptr && p->HaveData();
    const bool bytes = h.db.BlockExists(H);
    if (conn && !bytes) return RtOutcome::HIT_CONNECTED_NO_BYTES;
    if (!conn && haveData && !bytes) return RtOutcome::HIT_INDEX_DATA_NO_BYTES;
    if (bytes && !StoredIsExactly(h, H, honest)) return RtOutcome::TWIN_REMAINS;
    if (conn) return RtOutcome::OK_CONNECTED_HONEST;
    return RtOutcome::OTHER;
}

long long RtUs(std::chrono::steady_clock::time_point a, std::chrono::steady_clock::time_point b) {
    return std::chrono::duration_cast<std::chrono::microseconds>(b - a).count();
}

// The raw LevelDB key of a block's bytes (CBlockchainDB: "b" + hex hash).
std::string RawBlockKey(const uint256& h) {
    return "b" + h.GetHex();
}

// Replace the value stored under H's block key with `raw`, directly in LevelDB
// (the harness DB is closed around it and reopened). Used to inject a value
// that CBlockchainDB::ReadBlock refuses (a checksum mismatch), the same as a
// failed read.
void PutRawBlockValue(PnbHarness& h, const uint256& H, const std::string& raw) {
    h.db.Close();
    {
        leveldb::DB* raw_db = nullptr;
        leveldb::Options opt;
        opt.create_if_missing = false;
        const leveldb::Status st = leveldb::DB::Open(opt, h.dir.str(), &raw_db);
        BOOST_REQUIRE_MESSAGE(st.ok(), "raw LevelDB open: " << st.ToString());
        std::unique_ptr<leveldb::DB> owner(raw_db);
        leveldb::WriteOptions wo;
        wo.sync = true;
        BOOST_REQUIRE(owner->Put(wo, RawBlockKey(H), raw).ok());
    }
    BOOST_REQUIRE_MESSAGE(h.db.Open(h.dir.str(), false), "the chain DB must reopen");
}

bool GetRawBlockValue(PnbHarness& h, const uint256& H, std::string& out) {
    h.db.Close();
    bool ok = false;
    {
        leveldb::DB* raw_db = nullptr;
        leveldb::Options opt;
        opt.create_if_missing = false;
        if (leveldb::DB::Open(opt, h.dir.str(), &raw_db).ok()) {
            std::unique_ptr<leveldb::DB> owner(raw_db);
            ok = owner->Get(leveldb::ReadOptions(), RawBlockKey(H), &out).ok();
        }
    }
    BOOST_REQUIRE_MESSAGE(h.db.Open(h.dir.str(), false), "the chain DB must reopen");
    return ok;
}

} // namespace

// R1 (interleaving arm). State per iteration: the twin's
// bytes stored under H with NO index (the post-restart F1 state). Thread B
// delivers the honest body from a peer; thread A, started dUs later, delivers
// the fetcher's ORPHAN-DB re-feed of the stored twin (precomputed H, peer -1).
// The asserted property: after both return, a connected (or data-bearing) H
// always has bytes on disk.
BOOST_AUTO_TEST_CASE(r1_race_index_free_evict_vs_honest_repair) {
    const uint32_t NTX = 2400;   // + coinbase = 2401 leaves (odd)
    const size_t SLEN = 1000;    // about 2.4 MB of body
    const int HARNESSES = 4;
    const int PER = 90;          // heights 1..90, below the fixture checkpoint (100)
    const int STEPS = 30;
    std::map<std::string, int> counts;
    std::map<long long, int> hitsByOffset;
    long long cH = 0;
    uint32_t nonce = 5000;
    int iterations = 0;
    bool controlSeenHit = false, controlSeenOk = false;
    for (int k = 0; k < HARNESSES; ++k) {
        PnbHarness h("r1-race-" + std::to_string(k), IdentityMode::HeadersManagerBelowCheckpoint);
        const int pid = h.AddPeer();
        if (cH == 0) {
            RtTwin probe = RtMakeBigTwin(h.pGenesis, 1, NTX, SLEN);
            const auto s = std::chrono::steady_clock::now();
            for (int r = 0; r < 5; ++r) (void)F1BodyCommits(probe.B);
            cH = RtUs(s, std::chrono::steady_clock::now()) / 5;
            BOOST_TEST_MESSAGE("r1-race: body size " << probe.B.vtx.size() << " bytes; one commitment evaluation = "
                               << cH << " us");
            BOOST_REQUIRE(cH > 0);
        }
        for (int i = 0; i < PER; ++i) {
            const CBlockIndex* tip = g_chainstate.GetTip();
            RtTwin t = RtMakeBigTwin(tip, nonce++, NTX, SLEN);
            const uint256 H = h.SeedHeader(t.B, tip->nHeight + 1);
            BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
            BOOST_REQUIRE(h.db.WriteBlock(H, t.M));
            CBlock refeed;
            BOOST_REQUIRE(h.db.ReadBlock(H, refeed));
            const long long dUs = (static_cast<long long>(i % STEPS) * 2 * cH) / STEPS;
            std::atomic<int> ready{0};
            std::atomic<bool> go{false};
            BlockProcessResult rA = BlockProcessResult::ACCEPTED, rB = BlockProcessResult::ACCEPTED;
            std::thread tb([&] {
                ready.fetch_add(1);
                while (!go.load(std::memory_order_acquire)) {}
                rB = h.Deliver(t.B, nullptr, pid);
            });
            std::thread ta([&] {
                ready.fetch_add(1);
                while (!go.load(std::memory_order_acquire)) {}
                const auto s = std::chrono::steady_clock::now();
                while (RtUs(s, std::chrono::steady_clock::now()) < dUs) {}
                rA = h.Deliver(refeed, &H, -1);
            });
            while (ready.load() < 2) {}
            go.store(true, std::memory_order_release);
            tb.join();
            ta.join();
            ++iterations;
            const RtOutcome o = RtClassify(h, H, t.B);
            counts[RtName(o)]++;
            if (o == RtOutcome::HIT_CONNECTED_NO_BYTES || o == RtOutcome::HIT_INDEX_DATA_NO_BYTES) {
                hitsByOffset[dUs]++;
                BOOST_TEST_MESSAGE("r1-race HIT " << RtName(o) << " harness " << k << " height " << (tip->nHeight + 1)
                                   << " offset " << dUs << " us: B=" << BlockProcessResultToString(rB)
                                   << " A=" << BlockProcessResultToString(rA));
            }
            if (h.TipHash() != H) {
                BOOST_TEST_MESSAGE("r1-race: harness " << k << " stops at height " << (tip->nHeight + 1) << " on "
                                   << RtName(o) << " (B=" << BlockProcessResultToString(rB)
                                   << " A=" << BlockProcessResultToString(rA) << ")");
                break;
            }
        }
        // Classifier control, both directions: one more block delivered
        // SEQUENTIALLY (no race) must classify OK; with its bytes then erased
        // by hand it must classify HIT.
        {
            const CBlockIndex* tip = g_chainstate.GetTip();
            RtTwin c = RtMakeBigTwin(tip, nonce++, 8, 100);
            // Filed directly (not SeedHeader): when the loop stopped on an
            // iteration whose H did not connect, H's header is already filed at
            // this height, and the control must still run.
            BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(c.B)}));
            const uint256 hc = c.B.GetHash();
            const BlockProcessResult rc = h.Deliver(c.B, nullptr, pid);
            const RtOutcome o1 = RtClassify(h, hc, c.B);
            BOOST_REQUIRE(h.db.EraseBlock(hc));
            const RtOutcome o2 = RtClassify(h, hc, c.B);
            BOOST_TEST_MESSAGE("r1-race control harness " << k << ": sequential " << BlockProcessResultToString(rc)
                               << " -> " << RtName(o1) << "; bytes erased by hand -> " << RtName(o2));
            controlSeenOk = controlSeenOk || o1 == RtOutcome::OK_CONNECTED_HONEST;
            controlSeenHit = controlSeenHit || o2 == RtOutcome::HIT_CONNECTED_NO_BYTES;
        }
    }
    std::ostringstream os;
    for (const auto& kv : counts) os << kv.first << "=" << kv.second << " ";
    std::ostringstream ho;
    for (const auto& kv : hitsByOffset) ho << kv.first << "us:" << kv.second << " ";
    BOOST_TEST_MESSAGE("r1-race SUMMARY iterations=" << iterations << " " << os.str() << "| hits by offset: " << ho.str()
                       << "| cH=" << cH << "us");
    std::cout << "r1-race SUMMARY iterations=" << iterations << " " << os.str() << "| cH=" << cH << "us" << std::endl;
    BOOST_REQUIRE_MESSAGE(controlSeenOk && controlSeenHit,
        "r1-race control: the classifier must report OK on a clean H and HIT once its bytes are erased");
    BOOST_REQUIRE_MESSAGE(iterations >= 100, "r1-race: the arm must run at least 100 interleavings (ran " << iterations << ")");
    BOOST_CHECK_MESSAGE(counts["HIT_CONNECTED_NO_BYTES"] == 0 && counts["HIT_INDEX_DATA_NO_BYTES"] == 0,
        "r1-race: a connected (or data-bearing) H must always have bytes on disk; observed "
            << counts["HIT_CONNECTED_NO_BYTES"] << " connected-without-bytes and "
            << counts["HIT_INDEX_DATA_NO_BYTES"] << " indexed-with-data-without-bytes outcomes");
    BOOST_CHECK_MESSAGE(counts["TWIN_REMAINS"] == 0,
        "r1-race: the twin never remains under a connected H (REPAIR or EVICT always removes it); observed "
            << counts["TWIN_REMAINS"]);
}

// R2 (cost arm). H's honest body (about 3.7 MB)
// stored with no index: the orphan and post-restart shape. A failing arrival
// for H carries a minimal body (zero transactions). Timed per arrival: (a)
// nothing stored under H; (b) the body stored under H; (c) the same through
// a large committing ORPHAN from the peer (stored at
// PHASE 4 with no index). A peer's failing arrival does no stored-bytes work,
// so (b) and (c) cost what (a) costs.
BOOST_AUTO_TEST_CASE(r2_amp_small_failing_arrival_costs_the_same_with_a_stored_body) {
    PnbHarness h("r2-amp", IdentityMode::HeadersManagerBelowCheckpoint);
    const int pid = h.AddPeer();
    RtTwin t = RtMakeBigTwin(h.pGenesis, 7001, 3600, 1000);
    const uint256 H = h.SeedHeader(t.B, 1);
    CBlock G = t.B;
    G.vtx = std::vector<uint8_t>{0x00};
    BOOST_REQUIRE(!F1BodyCommits(G));
    const int REPS = 40;
    auto timeArrivals = [&](const CBlock& g) -> long long {
        for (int w = 0; w < 3; ++w) (void)h.Deliver(g, nullptr, pid);  // warm-up
        const auto s = std::chrono::steady_clock::now();
        for (int r = 0; r < REPS; ++r) {
            const BlockProcessResult res = h.Deliver(g, nullptr, pid);
            BOOST_REQUIRE(res == BlockProcessResult::VALIDATION_ERROR);
        }
        return RtUs(s, std::chrono::steady_clock::now()) / REPS;
    };
    const long long noBytes = timeArrivals(G);
    BOOST_REQUIRE(h.db.WriteBlock(H, t.B));
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
    const long long withBytes = timeArrivals(G);
    long long orphanPath = 0;
    {
        CBlockIndex fakeParent;
        uint256 fakeParentHash;
        std::memset(fakeParentHash.data, 0x5C, 32);
        fakeParent.phashBlock = fakeParentHash;
        fakeParent.nHeight = 1;
        fakeParent.nTime = h.pGenesis->nTime + 60;
        fakeParent.header = h.pGenesis->header;
        fakeParent.nBits = h.pGenesis->nBits;
        h.ctx.orphan_manager = std::make_unique<COrphanManager>();
        RtTwin o = RtMakeBigTwin(&fakeParent, 7003, 3600, 1000);
        const uint256 hO = o.B.GetHash();
        BOOST_REQUIRE(g_chainstate.GetBlockIndex(o.B.hashPrevBlock) == nullptr);
        const BlockProcessResult rO = h.Deliver(o.B, nullptr, pid);
        const bool planted = h.db.BlockExists(hO);
        BOOST_TEST_MESSAGE("r2-amp: orphan from a peer: " << BlockProcessResultToString(rO) << ", its bytes stored=" << planted
                           << ", indexed=" << (g_chainstate.GetBlockIndex(hO) != nullptr)
                           << ", peer score " << h.ctx.peer_manager->GetMisbehaviorScore(pid));
        BOOST_REQUIRE_MESSAGE(planted, "r2-amp precondition: the peer's orphan body is stored (the planting route)");
        CBlock GO = o.B;
        GO.vtx = std::vector<uint8_t>{0x00};
        orphanPath = timeArrivals(GO);
        BOOST_CHECK_MESSAGE(StoredIsExactly(h, hO, o.B), "r2-amp: the planted orphan's bytes are untouched");
    }
    std::cout << "r2-amp: arriving body " << G.vtx.size() << " byte(s), stored body " << t.B.vtx.size()
              << " bytes; per arrival: nothing stored " << noBytes << " us, body stored " << withBytes
              << " us, planted orphan " << orphanPath << " us" << std::endl;
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, t.B), "r2-amp: the stored passing bytes are untouched (T3)");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(pid) == 0, "r2-amp: the sender is never scored");
    BOOST_CHECK_MESSAGE(withBytes <= 2 * noBytes + 1000,
        "r2-amp: a failing arrival's cost must not scale with the stored body: "
            << noBytes << " us -> " << withBytes << " us per " << G.vtx.size() << "-byte arrival");
    BOOST_CHECK_MESSAGE(orphanPath <= 2 * noBytes + 1000,
        "r2-amp: nor with a body the peer planted as an orphan: " << noBytes << " us -> " << orphanPath << " us");
}

// R3 (C, the residual). H connected from the arriving body
// while a twin's bytes stay under it (the state binaries before the fold leave
// behind), then the upgrade restart. The connected-key exclusion keeps the
// twin: an honest H is ALREADY_HAVE. A competing branch then takes the tip and
// H's branch regains the most work: the reorg back reads the twin from disk
// and H is refused and stamped. This is NOT fixed in PR-1: repairing a
// connected key would need "stored bytes that fail commitment were never the
// connected body", which shipped lineages up to v4.5.0 do not guarantee (they
// connected bodies with no merkle or duplicate-txid check). Characterized so
// that any change to this behaviour is seen.
BOOST_AUTO_TEST_CASE(r3_residual_twin_under_connected_key_reorg_away_and_back_characterization) {
    PnbHarness h("r3-residual", IdentityMode::HeadersManagerBelowCheckpoint);
    h.log->accept = [](const CBlock& b) { return F1BodyCommits(b); };
    TwinPair tp = MakeTwinPair(h.pGenesis, 401);
    const uint256 H = h.SeedHeader(tp.B, 1);
    BOOST_REQUIRE(h.Deliver(tp.B) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE(h.TipHash() == H);
    BOOST_REQUIRE(h.db.WriteBlock(H, tp.M));  // the pre-fold residual: twin bytes under the connected H
    h.Restart();
    BOOST_REQUIRE(h.TipHash() == H);
    const int pid = h.AddPeer();
    const BlockProcessResult r0 = h.Deliver(tp.B, nullptr, pid);
    BOOST_CHECK_MESSAGE(r0 == BlockProcessResult::ALREADY_HAVE && h.StoredBytesEqual(H, tp.M),
        "r3 residual: an honest H over the connected twin is ALREADY_HAVE and the twin stays (got "
            << BlockProcessResultToString(r0) << ")");
    CBlock A1 = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x91), MakeInputlessTx(0x92)}, 402);
    BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(A1)}));
    (void)h.Deliver(A1, nullptr, pid);
    CBlockIndex* pA1 = g_chainstate.GetBlockIndex(A1.GetHash());
    BOOST_REQUIRE(pA1 != nullptr);
    CBlock A2 = MakeChildBlock(pA1, {MakeCoinbaseLikeTx(0x93), MakeInputlessTx(0x94)}, 403);
    const uint256 hA2 = A2.GetHash();
    BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(A2)}));
    (void)h.Deliver(A2, nullptr, pid);
    BOOST_REQUIRE_MESSAGE(h.TipHash() == hA2, "r3 residual precondition: the competing branch takes the tip");
    CBlockIndex* pH = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(pH != nullptr);
    CBlock D1 = MakeChildBlock(pH, {MakeCoinbaseLikeTx(0x95), MakeInputlessTx(0x96)}, 404);
    BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(D1)}));
    (void)h.Deliver(D1, nullptr, pid);
    CBlockIndex* pD1 = g_chainstate.GetBlockIndex(D1.GetHash());
    BOOST_REQUIRE(pD1 != nullptr);
    CBlock D2 = MakeChildBlock(pD1, {MakeCoinbaseLikeTx(0x97), MakeInputlessTx(0x98)}, 405);
    BOOST_REQUIRE(h.ctx.headers_manager->ProcessHeaders(0, {static_cast<CBlockHeader>(D2)}));
    const BlockProcessResult rD2 = h.Deliver(D2, nullptr, pid);
    pH = g_chainstate.GetBlockIndex(H);
    uint32_t st = 0;
    const bool persisted = h.ReadPersistedStatus(H, st);
    std::cout << "r3 residual: D2 " << BlockProcessResultToString(rD2) << ", tip is A2=" << (h.TipHash() == hA2)
              << ", H stamped in memory=" << (pH && pH->IsInvalid()) << ", on disk=0x"
              << TestHex(static_cast<unsigned long long>(st)) << std::endl;
    BOOST_CHECK_MESSAGE(h.TipHash() == hA2,
        "r3 residual (characterized): the reorg back reads the twin, so the more-work branch H-D1-D2 is refused");
    BOOST_CHECK_MESSAGE(pH && pH->IsInvalid() && persisted && (st & CBlockIndex::BLOCK_FAILED_VALID),
        "r3 residual (characterized): H is stamped BLOCK_FAILED_VALID in memory and on disk");
}

// P1 and P2 (fold round 2) are SUPERSEDED by contract Amendment L1-D:
//   P1's REPAIR halves asserted that an unreadable stored value is never
//   overwritten (DB_ERROR, retry only once the value reads); 1b replaces it
//   with "REPAIR overwrites an unreadable value with a committing arrival"
//   (l1d_n1_value_that_stays_unreadable_is_replaced_by_a_committing_arrival,
//   which also keeps P1's EVICT half);
//   P2's arm asserted VALIDATION_ERROR for the failed stamp clear; 1c makes
//   the clear owed and the arrival DB_ERROR
//   (l1d_p2_repair_stamp_clear_write_failure_keeps_the_stamp_and_owes_the_clear,
//   l1d_n3_a_failed_stamp_clear_is_owed_and_settled_in_session).

// ============================================================================
// FOLD ROUND 3 (contract Amendment L1-D): the stored-bytes protocol under
// cs_main (1a), unreadable stored values (N1, 1b), the owed stamp clear (N3,
// 1c), EVICT's index-write rollback (1d), repairblocks (1e) and the
// commitment's coverage of the serialized bytes (1g).
// The pause seam (SetTestStoredBytesPause) exists only in this binary's
// object of block_processing.cpp (DILITHION_TEST_HOOKS, Makefile).
// L1D_MEASURE_BASE is defined only for the base measurement build (6d1a3cc3
// production code with the seam's call sites back-ported at the same
// program points); it leaves out the arms that call the round's new API.
// ============================================================================
namespace {

// Pauses ONE thread the first time it reaches ONE named point of the seam,
// until Release() (or a 20 s safety timeout, reported).
struct L1dPause {
    std::mutex m;
    std::condition_variable cv;
    std::string point;
    std::thread::id who;
    bool armed = false, reached = false, released = false, timedOut = false;
    std::map<std::string, int> seen;  // every seam point reached, by any thread
    void Arm(const std::string& p) {
        std::lock_guard<std::mutex> l(m);
        point = p;
        who = std::this_thread::get_id();
        armed = true;
    }
    void Hook(const char* p) {
        std::unique_lock<std::mutex> l(m);
        ++seen[p];
        if (!armed || point != p || std::this_thread::get_id() != who) return;
        armed = false;
        reached = true;
        cv.notify_all();
        if (!cv.wait_for(l, std::chrono::seconds(20), [&] { return released; })) timedOut = true;
    }
    bool WaitReached(int ms) {
        std::unique_lock<std::mutex> l(m);
        return cv.wait_for(l, std::chrono::milliseconds(ms), [&] { return reached; });
    }
    void Release() {
        std::lock_guard<std::mutex> l(m);
        released = true;
        cv.notify_all();
    }
};

struct L1dSeam {
    explicit L1dSeam(std::function<void(const char*)> f) { SetTestStoredBytesPause(std::move(f)); }
    ~L1dSeam() { SetTestStoredBytesPause(nullptr); }
    L1dSeam(const L1dSeam&) = delete;
    L1dSeam& operator=(const L1dSeam&) = delete;
};

// Runs `second` on its own thread while `first` is paused at `point`; waits up
// to `windowMs` for `second` to finish inside the window, then releases
// `first`. Returns {reached, second finished inside the window, timed out}.
struct L1dInterleaving {
    bool reached = false;
    bool secondInWindow = false;
    bool timedOut = false;
    std::map<std::string, int> seen;  // every seam point reached during the run
};
L1dInterleaving L1dRunPaused(const std::string& point, const std::function<void()>& first,
                             const std::function<void()>& second, int windowMs = 1500) {
    L1dPause pp;
    L1dSeam seam([&pp](const char* p) { pp.Hook(p); });
    L1dInterleaving out;
    std::thread ta([&] {
        pp.Arm(point);
        first();
    });
    out.reached = pp.WaitReached(10000);
    std::atomic<bool> done{false};
    std::thread tb;
    if (out.reached) {
        tb = std::thread([&] {
            second();
            done.store(true);
        });
        for (int i = 0; i < windowMs / 10 && !done.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        out.secondInWindow = done.load();
    }
    pp.Release();
    ta.join();
    if (tb.joinable()) tb.join();
    {
        std::lock_guard<std::mutex> l(pp.m);
        out.timedOut = pp.timedOut;
        out.seen = pp.seen;
    }
    return out;
}

// A committing block at parent+1 whose vtx is EXACTLY `target` bytes (the
// fold-2 builder).
CBlock L1dBlockOfVtxSize(const CBlockIndex* parent, uint32_t nonce, size_t target) {
    auto cs = [](size_t n) -> size_t { return n < 253 ? 1 : (n <= 0xFFFF ? 3 : 5); };
    std::vector<CTransactionRef> txs;
    txs.push_back(MakeCoinbaseLikeTx(static_cast<uint8_t>(nonce & 0xFF)));
    size_t sumTx = txs[0]->Serialize().size();
    uint32_t i = 0;
    while (cs(txs.size() + 1) + sumTx + 1100 + 3000 < target) {
        CTransactionRef t = RtBigTx(nonce, i++, 1000);
        sumTx += t->Serialize().size();
        txs.push_back(t);
    }
    const size_t base = cs(txs.size() + 1) + sumTx;
    long long L = 1000;
    bool hit = false;
    for (int iter = 0; iter < 12 && !hit; ++iter) {
        CTransactionRef t = RtBigTx(nonce, i, static_cast<size_t>(L));
        const long long tot = static_cast<long long>(base + t->Serialize().size());
        if (tot == static_cast<long long>(target)) {
            txs.push_back(t);
            hit = true;
        } else {
            L += static_cast<long long>(target) - tot;
            BOOST_REQUIRE(L > 300);
        }
    }
    BOOST_REQUIRE_MESSAGE(hit, "l1d: could not size the block body exactly");
    CBlock b = MakeChildBlock(parent, txs, nonce);
    BOOST_REQUIRE_EQUAL(b.vtx.size(), target);
    BOOST_REQUIRE(F1BodyCommits(b));
    return b;
}

// A stored value CBlockchainDB::ReadBlock refuses (the right shape, a wrong
// checksum): a corrupted value that stays unreadable.
std::string L1dUnreadableValue(const CBlock& b) {
    std::string v;
    const uint32_t version = 1;
    std::string data(reinterpret_cast<const char*>(b.vtx.data()), b.vtx.size());
    const uint32_t len = static_cast<uint32_t>(data.size());
    v.append(reinterpret_cast<const char*>(&version), sizeof(version));
    v.append(reinterpret_cast<const char*>(&len), sizeof(len));
    v.append(data);
    v.append(std::string(32, '\x5A'));
    return v;
}

// A source file of the tree, found from the cwd (the suites run from the
// repository root) or one or two levels up. Empty when not found.
std::string L1dReadTreeFile(const std::string& rel) {
    for (const char* pre : {"", "../", "../../"}) {
        std::ifstream in(std::string(pre) + rel, std::ios::binary);
        if (in) {
            std::ostringstream o;
            o << in.rdbuf();
            return o.str();
        }
    }
    return std::string();
}

}  // namespace

// 1a (EVICT). The review's interleaving: EVICT, a local
// re-feed of the twin over an indexed H, is paused right after it erases the
// twin's bytes; while it is paused an honest arrival of H from a peer runs.
// At 6d1a3cc3 EVICT's index transition runs after the bytes lock with no
// cs_main: the arrival stores the honest bytes and connects H inside the
// window, and EVICT then strips BLOCK_HAVE_DATA and the validity level from
// the CONNECTED index. Under the protocol the arrival waits for EVICT's
// section (cs_main) and connects on a consistent index.
// Asserted after both threads return: the honest H connects, and a connected
// H has BLOCK_HAVE_DATA, validity >= CHAIN and its honest bytes; its record
// agrees with memory on BLOCK_HAVE_DATA.
BOOST_AUTO_TEST_CASE(l1d_evict_paused_after_erase_honest_arrival_sees_a_consistent_index) {
    PnbHarness h("l1d-evict-pause", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 701);
    const uint256 H = h.SeedHeader(tp.B, 1);
    PoisonHash(h, H, tp.M, /*stampFailed=*/false);
    const int pid = h.AddPeer();
    BlockProcessResult rA = BlockProcessResult::ACCEPTED, rB = BlockProcessResult::ACCEPTED;
    const L1dInterleaving w = L1dRunPaused(
        "evict-after-erase", [&] { rA = h.Deliver(tp.M, &H, -1); }, [&] { rB = h.Deliver(tp.B, nullptr, pid); });
    BOOST_REQUIRE_MESSAGE(w.reached, "reachability: EVICT never reached its erase (the arm measured nothing)");
    BOOST_REQUIRE_MESSAGE(!w.timedOut, "the pause timed out");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    const bool connected = h.TipHash() == H;
    const bool haveData = p != nullptr && p->HaveData();
    const bool chainValid =
        p != nullptr && (p->nStatus & CBlockIndex::BLOCK_VALID_MASK) >= CBlockIndex::BLOCK_VALID_CHAIN;
    const bool bytesHonest = StoredIsExactly(h, H, tp.B);
    uint32_t st = 0;
    const bool persisted = h.ReadPersistedStatus(H, st);
    std::cout << "l1d-evict-pause: EVICT=" << BlockProcessResultToString(rA) << " honest=" << BlockProcessResultToString(rB)
              << " honest finished inside the window=" << w.secondInWindow << " | tip is H=" << connected
              << " HAVE_DATA=" << haveData << " validity>=CHAIN=" << chainValid << " bytes honest=" << bytesHonest
              << " record=0x" << TestHex(static_cast<unsigned long long>(st)) << std::endl;
    BOOST_CHECK_MESSAGE(connected, "1a EVICT: the honest H connects (got " << BlockProcessResultToString(rB) << ")");
    BOOST_CHECK_MESSAGE(!connected || (haveData && chainValid && bytesHonest),
        "1a EVICT: a connected H keeps BLOCK_HAVE_DATA, validity >= CHAIN and its honest bytes: EVICT's index "
        "transition never lands on a block connected in its window");
    BOOST_CHECK_MESSAGE(persisted && (((st & CBlockIndex::BLOCK_HAVE_DATA) != 0) == haveData),
        "1a EVICT: H's record agrees with memory on BLOCK_HAVE_DATA");
}

// 1a (REPAIR). The review's interleaving: REPAIR, the honest
// arrival from peer 1 over the twin's bytes (an UNSTAMPED index), is paused
// right after it writes the honest bytes; while it is paused the same honest
// body arrives from peer 2. ConnectTip refuses H (the stand-in: as CHECK 4
// does a committing double spend), so the stamp it places is EARNED by the
// honest bytes. At 6d1a3cc3 REPAIR reads the stamp after its write and after
// the lock, so it clears that earned stamp, and H is connected (and refused)
// a second time. Under the protocol whether a stamp belongs to the replaced
// bytes is decided before the write, under cs_main, and the second arrival
// cannot connect inside the section.
// Asserted: REPAIR never reaches its stamp clear ("repair-clears-stamp", the
// seam point at the clear; for the 6d1a3cc3 measurement the point is
// back-ported to its clear) although H's only stamp is the one its honest
// bytes earned at ConnectTip, and H ends stamped in memory and on disk over
// its honest bytes. The number of ConnectTip calls is reported, not asserted:
// after the window both arrivals can reach activation before either stamps H
// (benign: ConnectTip refuses each).
BOOST_AUTO_TEST_CASE(l1d_repair_paused_after_write_never_clears_a_stamp_the_new_bytes_earned) {
    PnbHarness h("l1d-repair-pause", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 703);
    const uint256 H = h.SeedHeader(tp.B, 1);
    PoisonHash(h, H, tp.M, /*stampFailed=*/false);
    h.log->accept = [H](const CBlock& b) { return !(b.GetHash() == H); };
    const int pid1 = h.AddPeer();
    const int pid2 = h.AddPeer(0x0A010207);
    BlockProcessResult rA = BlockProcessResult::ACCEPTED, rC = BlockProcessResult::ACCEPTED;
    const L1dInterleaving w = L1dRunPaused(
        "repair-after-write", [&] { rA = h.Deliver(tp.B, nullptr, pid1); }, [&] { rC = h.Deliver(tp.B, nullptr, pid2); });
    BOOST_REQUIRE_MESSAGE(w.reached, "reachability: REPAIR never reached its write (the arm measured nothing)");
    BOOST_REQUIRE_MESSAGE(!w.timedOut, "the pause timed out");
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    uint32_t st = 0;
    const bool persisted = h.ReadPersistedStatus(H, st);
    const int connects = h.log->ConnectCount(H);
    const auto clearIt = w.seen.find("repair-clears-stamp");
    const int clears = clearIt == w.seen.end() ? 0 : clearIt->second;
    std::cout << "l1d-repair-pause: peer1=" << BlockProcessResultToString(rA) << " peer2=" << BlockProcessResultToString(rC)
              << " peer2 finished inside the window=" << w.secondInWindow << " | REPAIR stamp clears=" << clears
              << " ConnectTip calls on H=" << connects << " stamped=" << (p && p->IsInvalid()) << " record=0x"
              << TestHex(static_cast<unsigned long long>(st)) << " bytes honest=" << StoredIsExactly(h, H, tp.B)
              << std::endl;
    BOOST_CHECK_MESSAGE(connects >= 1, "1a REPAIR precondition: H reached ConnectTip, which stamped it");
    BOOST_CHECK_MESSAGE(clears == 0,
        "1a REPAIR: REPAIR never clears a stamp the honest bytes earned (it cleared " << clears << " time(s))");
    BOOST_CHECK_MESSAGE(p != nullptr && p->IsInvalid() && persisted && (st & CBlockIndex::BLOCK_FAILED_VALID),
        "1a REPAIR: H stays stamped, in memory and on disk");
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B), "1a REPAIR: the honest bytes are stored");
}

// 1d. EVICT's index write fails, and ONLY that write: the database is closed
// at the seam right before it and reopened right after it, so the erase that
// follows would succeed. Memory is rolled back and nothing is erased, so
// memory, the record and the bytes agree, and the record never claims data the
// store lacks. (Closing the database for the rest of EVICT also failed the
// erase, whose own path restores the index: that version of the arm could not
// see a missing rollback, MU5 survived it.) At 6d1a3cc3 the bytes are erased first and the failed write leaves
// memory without BLOCK_HAVE_DATA while the record still claims it. Then the
// retry: the next local re-feed completes EVICT, and the honest H connects.
BOOST_AUTO_TEST_CASE(l1d_evict_index_write_failure_rolls_back_and_the_record_never_claims_missing_bytes) {
    PnbHarness h("l1d-evict-rollback", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 705);
    const uint256 H = h.SeedHeader(tp.B, 1);
    PoisonHash(h, H, tp.M, /*stampFailed=*/false);
    const uint32_t memBefore = g_chainstate.GetBlockIndex(H)->nStatus;
    uint32_t recBefore = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, recBefore));
    bool fired = false, reopened = false;
    BlockProcessResult r0 = BlockProcessResult::ACCEPTED;
    {
        L1dSeam seam([&h, &fired, &reopened](const char* pt) {
            if (std::strcmp(pt, "evict-before-index-write") == 0 && !fired) {
                fired = true;
                h.db.Close();
            } else if (std::strcmp(pt, "evict-after-index-write") == 0 && fired && !reopened) {
                reopened = h.db.Open(h.dir.str(), false);
            }
        });
        r0 = h.Deliver(tp.M, &H, -1);
    }
    if (!h.db.IsOpen()) BOOST_REQUIRE_MESSAGE(h.db.Open(h.dir.str(), false), "the chain DB must reopen");
    BOOST_REQUIRE_MESSAGE(fired && reopened,
        "reachability: EVICT reached its index write and the database was reopened right after it");
    uint32_t recAfter = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, recAfter));
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(p != nullptr);
    const bool bytes = h.db.BlockExists(H);
    std::cout << "l1d-evict-rollback: failed-write re-feed=" << BlockProcessResultToString(r0) << " mem 0x"
              << TestHex(static_cast<unsigned long long>(p->nStatus)) << " record 0x"
              << TestHex(static_cast<unsigned long long>(recAfter)) << " bytes stored=" << bytes << std::endl;
    BOOST_CHECK_MESSAGE(p->nStatus == recAfter, "1d: after a failed EVICT index write memory equals the record");
    BOOST_CHECK_MESSAGE(!(recAfter & CBlockIndex::BLOCK_HAVE_DATA) || bytes,
        "1d: the record never claims BLOCK_HAVE_DATA for bytes the store lacks");
    BOOST_CHECK_MESSAGE(p->nStatus == memBefore && recAfter == recBefore && h.StoredBytesEqual(H, tp.M),
        "1d: the failed write changes nothing (memory, record and bytes as before)");
    const BlockProcessResult r1 = h.Deliver(tp.M, &H, -1);
    p = g_chainstate.GetBlockIndex(H);
    uint32_t rec2 = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, rec2));
    BOOST_CHECK_MESSAGE(r1 == BlockProcessResult::VALIDATION_ERROR && !h.db.BlockExists(H) && p && !p->HaveData() &&
                            !(rec2 & CBlockIndex::BLOCK_HAVE_DATA),
        "1d retry: the next local re-feed completes EVICT (bytes erased, no BLOCK_HAVE_DATA in memory or on disk)");
    const int pid = h.AddPeer();
    const BlockProcessResult r2 = h.Deliver(tp.B, nullptr, pid);
    BOOST_CHECK_MESSAGE(r2 == BlockProcessResult::ACCEPTED && h.TipHash() == H && StoredIsExactly(h, H, tp.B),
        "1d: the honest H then connects over its own bytes (got " << BlockProcessResultToString(r2) << ")");
}

// PHASE 4 re-tests existence under the bytes lock. The honest bytes are stored
// with no index (the orphan and post-restart shape); the honest arrival takes
// PHASE 3's unlocked snapshot (bytes present, parent known: fall through to
// index and connect), and the bytes are erased at the seam right after it.
// At 6d1a3cc3 PHASE 4 trusts the snapshot and skips the store: H connects with
// no bytes. Under the protocol PHASE 4 re-tests under the lock and writes them.
BOOST_AUTO_TEST_CASE(l1d_phase4_retests_existence_under_the_lock) {
    PnbHarness h("l1d-phase4", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 707);
    const uint256 H = h.SeedHeader(tp.B, 1);
    BOOST_REQUIRE(h.db.WriteBlock(H, tp.B));
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H) == nullptr);
    const int pid = h.AddPeer();
    bool fired = false;
    BlockProcessResult r = BlockProcessResult::ACCEPTED;
    {
        L1dSeam seam([&h, &fired, &H](const char* pt) {
            if (std::strcmp(pt, "phase3-after-snapshot") == 0 && !fired) {
                fired = true;
                (void)h.db.EraseBlock(H);
            }
        });
        r = h.Deliver(tp.B, nullptr, pid);
    }
    BOOST_REQUIRE_MESSAGE(fired, "reachability: the arrival never reached PHASE 3's snapshot");
    const bool connected = h.TipHash() == H;
    const bool bytes = StoredIsExactly(h, H, tp.B);
    std::cout << "l1d-phase4: result=" << BlockProcessResultToString(r) << " tip is H=" << connected
              << " honest bytes stored=" << bytes << std::endl;
    BOOST_CHECK_MESSAGE(connected && bytes,
        "PHASE 4: bytes that vanished after PHASE 3's unlocked snapshot are written before H is indexed and connected");
}

// 1b / N1 (fold 2): a consensus-valid block whose
// body is in the storage size window arrives FIRST AS AN ORPHAN from a peer
// (PHASE 4 stores its bytes, no index); its parent then arrives and connects,
// the orphan is re-fed at -1, and the peer and a second peer resend it.
// Production entry points only. Cells (legacy headers; the VDF boundaries are
// pinned at the storage layer by bug_003_block_size_tests): a control 200
// bytes under the cap, the last vtx size the old data-section cap read back
// (MAX-84), one byte past it (MAX-83), and the consensus maximum (MAX).
// At 6d1a3cc3 the window cells never connect (every arrival is DB_ERROR). With
// the read cap fixed the stored value reads back; without it, REPAIR replaces
// the unreadable value with the committing arrival. Either way H connects.
BOOST_AUTO_TEST_CASE(l1d_n1_size_window_orphan_first_block_connects) {
    const size_t MAXB = Consensus::MAX_BLOCK_SIZE;
    struct Cell { const char* name; size_t vtx; };
    const Cell cells[] = {
        {"control vtx=MAX-200", MAXB - 200},
        {"vtx=MAX-84", MAXB - 84},
        {"vtx=MAX-83", MAXB - 83},
        {"vtx=MAX", MAXB},
    };
    int k = 0;
    for (const Cell& c : cells) {
        ++k;
        PnbHarness h(std::string("l1d-n1-szw-") + std::to_string(k), IdentityMode::HeadersManagerBelowCheckpoint);
        h.ctx.orphan_manager = std::make_unique<COrphanManager>();
        const int pid = h.AddPeer();
        CBlock P = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x61), MakeInputlessTx(0x62)}, 9300 + k);
        const uint256 hP = h.SeedHeader(P, 1);
        CBlockIndex fakeP;
        fakeP.phashBlock = hP;
        fakeP.nHeight = 1;
        fakeP.nTime = P.nTime;
        fakeP.header = P;
        fakeP.nBits = P.nBits;
        fakeP.pprev = h.pGenesis;
        CBlock H = L1dBlockOfVtxSize(&fakeP, 9400 + k, c.vtx);
        const uint256 hH = h.SeedHeader(H, 2);
        const BlockProcessResult r1 = h.Deliver(H, nullptr, pid);
        const bool stored = h.db.BlockExists(hH);
        CBlock probe;
        const bool readable = h.db.ReadBlock(hH, probe);
        const BlockProcessResult r2 = h.Deliver(P, nullptr, pid);
        const bool tipHafterResolve = h.TipHash() == hH;
        const BlockProcessResult r3 = h.Deliver(H, nullptr, pid);
        const int pid2 = h.AddPeer(0x0A010205);
        const BlockProcessResult r4 = h.Deliver(H, nullptr, pid2);
        const bool tipH = h.TipHash() == hH;
        std::cout << "l1d-n1-szw [" << c.name << "] vtx=" << H.vtx.size() << " orphan=" << BlockProcessResultToString(r1)
                  << " stored=" << stored << " readable=" << readable << " | parent=" << BlockProcessResultToString(r2)
                  << " tipIsH_after_resolve=" << tipHafterResolve << " | peer resend=" << BlockProcessResultToString(r3)
                  << " peer2=" << BlockProcessResultToString(r4) << " | tip is H=" << tipH << std::endl;
        BOOST_REQUIRE_MESSAGE(r1 == BlockProcessResult::ORPHAN && stored,
            "l1d-n1 precondition: H arrived as an orphan and PHASE 4 stored it");
        BOOST_REQUIRE_MESSAGE(r2 == BlockProcessResult::ACCEPTED, "l1d-n1 precondition: the parent connects");
        BOOST_CHECK_MESSAGE(tipH, "1b [" << c.name << "]: a consensus-valid block that arrived as an orphan reaches the "
                                  "tip once its parent connects");
    }
}

// 1b / N1: a stored value that STAYS unreadable (a checksum-failing value,
// never repaired by the arm; the fold-2 P1 arm wrote a readable value back
// itself, so it never covered this).
//   (a) no index (the post-restart shape): the committing arrival replaces the
//       value and H connects (at 6d1a3cc3: DB_ERROR on every arrival, never);
//   (b) a stamped index: NOTHING changes and the arrival is DB_ERROR (the
//       value says nothing about what earned the stamp, so replacing it would
//       leave a stamp over the arrival's own bytes that no later arrival could
//       clear); once the value reads again (a transient error that clears),
//       the next arrival judges it, replaces the twin, clears the stamp and H
//       connects. At ba295a7b the value was replaced with the stamp kept, and
//       H was then refused by every peer for the session (the pre-check F1);
//   (c) EVICT (a local re-feed of the twin over an unreadable value): nothing
//       is erased (unchanged from P1).
BOOST_AUTO_TEST_CASE(l1d_n1_value_that_stays_unreadable_is_replaced_by_a_committing_arrival) {
    {
        PnbHarness h("l1d-n1-unreadable-noindex", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 711);
        const uint256 H = h.SeedHeader(tp.B, 1);
        PoisonHash(h, H, tp.M, /*stampFailed=*/false);
        h.Restart();
        (void)h.SeedHeader(tp.B, 1);
        PutRawBlockValue(h, H, L1dUnreadableValue(tp.B));
        CBlock probe;
        BOOST_REQUIRE_MESSAGE(h.db.BlockExists(H) && !h.db.ReadBlock(H, probe),
            "control: the planted value exists and ReadBlock refuses it");
        const int pid = h.AddPeer();
        const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
        std::cout << "l1d-n1-unreadable (a) no index: " << BlockProcessResultToString(r) << " tip is H=" << (h.TipHash() == H)
                  << " honest bytes=" << StoredIsExactly(h, H, tp.B) << std::endl;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED && StoredIsExactly(h, H, tp.B) && h.TipHash() == H,
            "1b (a): the committing arrival replaces the unreadable value and H connects (got "
                << BlockProcessResultToString(r) << ")");
    }
    {
        PnbHarness h("l1d-n1-unreadable-stamped", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 713);
        const uint256 H = h.SeedHeader(tp.B, 1);
        PoisonHash(h, H, tp.M, /*stampFailed=*/true);
        PutRawBlockValue(h, H, L1dUnreadableValue(tp.B));
        uint32_t stBefore = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(H, stBefore));
        const uint32_t memBefore = g_chainstate.GetBlockIndex(H)->nStatus;
        const std::string bad = L1dUnreadableValue(tp.B);
        const int pid = h.AddPeer();
        const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
        uint32_t stAfter = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(H, stAfter));
        std::string after;
        const bool valueKept = GetRawBlockValue(h, H, after) && after == bad;
        std::cout << "l1d-n1-unreadable (b) stamped: " << BlockProcessResultToString(r) << " value kept=" << valueKept
                  << " mem 0x" << TestHex(static_cast<unsigned long long>(g_chainstate.GetBlockIndex(H)->nStatus))
                  << " record 0x" << TestHex(static_cast<unsigned long long>(stAfter)) << std::endl;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::DB_ERROR && valueKept,
            "1b (b): under a stamped index the unreadable value is left alone and the arrival is DB_ERROR (got "
                << BlockProcessResultToString(r) << ")");
        BOOST_CHECK_MESSAGE(g_chainstate.GetBlockIndex(H)->nStatus == memBefore && stAfter == stBefore,
            "1b (b): no flag change, in memory or on disk");
        // The read error clears: the twin's value reads again. (Only if the
        // node left the value alone: had it replaced it, the stored value is
        // now its own bytes, and what follows measures the strand.)
        if (valueKept) BOOST_REQUIRE(h.db.WriteBlock(H, tp.M));
        const BlockProcessResult r2 = h.Deliver(tp.B, nullptr, pid);
        const int pid2 = h.AddPeer(0x0A010208);
        const BlockProcessResult r3 = h.Deliver(tp.B, nullptr, pid2);
        std::cout << "l1d-n1-unreadable (b) once the value reads: " << BlockProcessResultToString(r2) << ", "
                  << BlockProcessResultToString(r3) << " tip is H=" << (h.TipHash() == H)
                  << " honest bytes=" << StoredIsExactly(h, H, tp.B) << std::endl;
        BOOST_CHECK_MESSAGE(h.TipHash() == H && StoredIsExactly(h, H, tp.B) && !g_chainstate.GetBlockIndex(H)->IsInvalid(),
            "1b (b): once the value reads, an arrival replaces the twin, clears its stamp and H connects in-session (got "
                << BlockProcessResultToString(r2) << ", " << BlockProcessResultToString(r3) << ")");
    }
    {
        // (b2) fold round 4: the value NEVER reads again (fail-closed: refused
        // for the session). The documented operator recovery is a RESTART: the
        // startup loader does not reload an off-chain index, so the next
        // arrival finds no stamp, replaces the value and connects.
        PnbHarness h("l1d-n1-unreadable-stamped-permanent", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 717);
        const uint256 H = h.SeedHeader(tp.B, 1);
        PoisonHash(h, H, tp.M, /*stampFailed=*/true);
        PutRawBlockValue(h, H, L1dUnreadableValue(tp.B));
        const int pid = h.AddPeer();
        const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
        h.Restart();
        (void)h.SeedHeader(tp.B, 1);
        const int pid2 = h.AddPeer();
        const BlockProcessResult r2 = h.Deliver(tp.B, nullptr, pid2);
        std::cout << "l1d-n1-unreadable (b2) permanent: before restart " << BlockProcessResultToString(r)
                  << ", after restart " << BlockProcessResultToString(r2) << " tip is H=" << (h.TipHash() == H)
                  << " honest bytes=" << StoredIsExactly(h, H, tp.B) << std::endl;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::DB_ERROR, "1b (b2): a permanently unreadable value under a stamped index is refused (fail-closed)");
        BOOST_CHECK_MESSAGE(r2 == BlockProcessResult::ACCEPTED && h.TipHash() == H && StoredIsExactly(h, H, tp.B),
            "1b (b2): after the operator's restart the next arrival replaces the value and H connects (got "
                << BlockProcessResultToString(r2) << ")");
    }
    {
        PnbHarness h("l1d-n1-unreadable-evict", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 715);
        const uint256 H = h.SeedHeader(tp.B, 1);
        PoisonHash(h, H, tp.M, /*stampFailed=*/true);
        const std::string bad = L1dUnreadableValue(tp.M);
        PutRawBlockValue(h, H, bad);
        const BlockProcessResult r = h.Deliver(tp.M, &H, -1);
        std::string after;
        BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR, "1b (c): the failing re-feed is refused");
        BOOST_CHECK_MESSAGE(GetRawBlockValue(h, H, after) && after == bad, "1b (c): EVICT never erases an unreadable value");
    }
}

// 1c / N3 (fold-2 arm, plus the tick). REPAIR replaces
// a stamped twin while the chain state's database is closed, so the stamp
// clear (MarkBlockAsValid's write) fails and is rolled back: the clear is now
// OWED. The arrival returns DB_ERROR (not "known invalid").
//   (a) once writes work again, the next arrival of H (the same peer, then
//       another) settles the owed clear and H connects in-session (at
//       6d1a3cc3: VALIDATION_ERROR from every peer until a restart);
//   (b) the tick: once writes work again, an arrival of ANOTHER block settles
//       the owed clear (memory and record) without H arriving again.
BOOST_AUTO_TEST_CASE(l1d_n3_a_failed_stamp_clear_is_owed_and_settled_in_session) {
    {
        PnbHarness h("l1d-n3-arrival", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 721);
        const uint256 H = h.SeedHeader(tp.B, 1);
        PoisonHash(h, H, tp.M, /*stampFailed=*/true);
        CBlockchainDB closedDb;
        BOOST_REQUIRE(!closedDb.IsOpen());
        const int pid = h.AddPeer();
        std::ostringstream cap;
        std::streambuf* old = std::cerr.rdbuf(cap.rdbuf());
        g_chainstate.SetDatabase(&closedDb);
        const BlockProcessResult r0 = h.Deliver(tp.B, nullptr, pid);
        g_chainstate.SetDatabase(&h.db);
        const bool stampedAfterFailure = g_chainstate.GetBlockIndex(H)->IsInvalid();
        const BlockProcessResult r1 = h.Deliver(tp.B, nullptr, pid);
        const int pid2 = h.AddPeer(0x0A010206);
        const BlockProcessResult r2 = h.Deliver(tp.B, nullptr, pid2);
        std::cerr.rdbuf(old);
        CBlockIndex* p = g_chainstate.GetBlockIndex(H);
        uint32_t st = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(H, st));
        std::cout << "l1d-n3 (a): failed-write arrival=" << BlockProcessResultToString(r0)
                  << " stamped after it=" << stampedAfterFailure << " | writes work again: same peer="
                  << BlockProcessResultToString(r1) << " other peer=" << BlockProcessResultToString(r2)
                  << " | tip is H=" << (h.TipHash() == H) << " stamped=" << (p && p->IsInvalid()) << " record 0x"
                  << TestHex(static_cast<unsigned long long>(st)) << std::endl;
        BOOST_CHECK_MESSAGE(stampedAfterFailure, "1c (a): the failed clear is rolled back (fail-closed, as P2 ruled)");
        BOOST_CHECK_MESSAGE(r0 != BlockProcessResult::VALIDATION_ERROR,
            "1c (a): the failed-write arrival is not refused as known-invalid (got " << BlockProcessResultToString(r0) << ")");
        BOOST_CHECK_MESSAGE(h.TipHash() == H && p && !p->IsInvalid() && (st & CBlockIndex::BLOCK_FAILED_MASK) == 0,
            "1c (a): once writes work, the next arrival settles the owed clear and H connects in-session (got "
                << BlockProcessResultToString(r1) << ", " << BlockProcessResultToString(r2) << ")");
    }
    {
        PnbHarness h("l1d-n3-tick", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 723);
        const uint256 H = h.SeedHeader(tp.B, 1);
        PoisonHash(h, H, tp.M, /*stampFailed=*/true);
        CBlockchainDB closedDb;
        const int pid = h.AddPeer();
        std::ostringstream cap;
        std::streambuf* old = std::cerr.rdbuf(cap.rdbuf());
        g_chainstate.SetDatabase(&closedDb);
        const BlockProcessResult r0 = h.Deliver(tp.B, nullptr, pid);
        g_chainstate.SetDatabase(&h.db);
        // ANOTHER block (a sibling of H at height 1) arrives; H does not.
        CBlock S = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x71), MakeInputlessTx(0x72)}, 724);
        const BlockProcessResult rS = h.Deliver(S, nullptr, pid);
        std::cerr.rdbuf(old);
        CBlockIndex* p = g_chainstate.GetBlockIndex(H);
        uint32_t st = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(H, st));
        std::cout << "l1d-n3 (b) tick: failed-write arrival=" << BlockProcessResultToString(r0)
                  << " | another block=" << BlockProcessResultToString(rS) << " | H stamped=" << (p && p->IsInvalid())
                  << " record 0x" << TestHex(static_cast<unsigned long long>(st)) << " honest bytes="
                  << StoredIsExactly(h, H, tp.B) << std::endl;
        BOOST_CHECK_MESSAGE(p && !p->IsInvalid() && (st & CBlockIndex::BLOCK_FAILED_MASK) == 0 && StoredIsExactly(h, H, tp.B),
            "1c (b): an arrival of another block settles the owed clear, in memory and on disk, over H's honest bytes");
    }
}

// P2 (updated for L1-D 1c): REPAIR's stamp clear goes through MarkBlockAsValid,
// which rolls back its in-memory clear when the write fails; the clear is then
// owed, and the arrival is DB_ERROR (it was VALIDATION_ERROR at 6d1a3cc3: the
// honest block refused as known-invalid). H keeps its stamp in memory AND on
// disk; the failure is logged CRITICAL with H's hash.
BOOST_AUTO_TEST_CASE(l1d_p2_repair_stamp_clear_write_failure_keeps_the_stamp_and_owes_the_clear) {
    PnbHarness h("l1d-p2-repair-stamp", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 725);
    const uint256 H = h.SeedHeader(tp.B, 1);
    PoisonHash(h, H, tp.M, /*stampFailed=*/true);
    CBlockchainDB closedDb;
    const int pid = h.AddPeer();
    std::ostringstream cap;
    std::streambuf* old = std::cerr.rdbuf(cap.rdbuf());
    g_chainstate.SetDatabase(&closedDb);
    const BlockProcessResult r = h.Deliver(tp.B, nullptr, pid);
    g_chainstate.SetDatabase(&h.db);
    std::cerr.rdbuf(old);
    CBlockIndex* p = g_chainstate.GetBlockIndex(H);
    uint32_t stAfter = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(H, stAfter));
    BOOST_CHECK_MESSAGE(StoredIsExactly(h, H, tp.B), "p2: REPAIR wrote the honest bytes");
    BOOST_CHECK_MESSAGE(p != nullptr && p->IsInvalid(), "p2: H keeps its stamp in memory (the clear was rolled back)");
    BOOST_CHECK_MESSAGE((stAfter & CBlockIndex::BLOCK_FAILED_VALID) != 0, "p2: H keeps its stamp on disk");
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::DB_ERROR && h.TipHash() == h.genesisHash,
        "p2: the arrival is DB_ERROR (the clear is owed) and nothing connects (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(cap.str().find("CRITICAL") != std::string::npos && cap.str().find(H.GetHex()) != std::string::npos,
        "p2: the failed write is logged CRITICAL with H's hash");
}

// ----------------------------------------------------------------------------
// L1-F2: MarkBlockAsValid persists the whole clear (H, D1, D2) as ONE atomic
// batch, and ClearStampOfRemovedBytes owes H until that batch persisted.
// Fixture: H stamped FAILED_VALID holding a twin's bytes; D1 <- D2 persisted
// FAILED_CHILD descendants. The honest block B arrives (REPAIR -> the clear).
// The veto seam (SetTestBlockIndexWriteVeto) fails a chosen batch WITHOUT
// closing the DB, and is cleared on scope exit.
// ----------------------------------------------------------------------------
namespace {
struct F2ScopedVeto {
    explicit F2ScopedVeto(CChainState::BlockIndexWriteVeto v) { g_chainstate.SetTestBlockIndexWriteVeto(std::move(v)); }
    ~F2ScopedVeto() { g_chainstate.SetTestBlockIndexWriteVeto(nullptr); }
    F2ScopedVeto(const F2ScopedVeto&) = delete;
    F2ScopedVeto& operator=(const F2ScopedVeto&) = delete;
};
std::set<uint256> F2Hashes(const std::vector<std::pair<uint256, const CBlockIndex*>>& recs) {
    std::set<uint256> s;
    for (const auto& r : recs) s.insert(r.first);
    return s;
}
bool F2MemAndDiskHave(PnbHarness& h, const uint256& x, uint32_t mask, bool expectSet) {
    CBlockIndex* p = g_chainstate.GetBlockIndex(x);
    uint32_t st = 0;
    if (!p || !h.ReadPersistedStatus(x, st)) return false;
    return expectSet ? ((p->nStatus & mask) != 0 && (st & mask) != 0)
                     : ((p->nStatus & mask) == 0 && (st & mask) == 0);
}
} // namespace

BOOST_AUTO_TEST_CASE(f2_descendant_write_failure_keeps_target_owed_and_retry_heals_in_session) {
    const uint32_t kFailed = CBlockIndex::BLOCK_FAILED_MASK;
    for (int cell = 0; cell < 2; ++cell) {
        const char* tag = cell == 0 ? "f2-t1-same-hash" : "f2-t1-tick";
        PnbHarness h(tag, IdentityMode::HeadersManagerBelowCheckpoint);
        DescendantFixture f = BuildDescendantFixture(h, cell == 0 ? 731 : 741, /*stampH=*/true,
                                                     CBlockIndex::BLOCK_FAILED_CHILD, /*barrier=*/false);
        std::vector<std::set<uint256>> batches;
        bool failedOnce = false;
        F2ScopedVeto veto([&](const std::vector<std::pair<uint256, const CBlockIndex*>>& recs) {
            batches.push_back(F2Hashes(recs));
            // Fail the first write that carries D1 (the batch, in the fixed code).
            if (!failedOnce && F2Hashes(recs).count(f.hD1)) { failedOnce = true; return false; }
            return true;
        });
        const int pid = h.AddPeer();
        BlockProcessResult r0;
        {
            CerrCapture cap;
            r0 = h.Deliver(f.tp.B, nullptr, pid);
        }
        BOOST_CHECK_MESSAGE(r0 != BlockProcessResult::VALIDATION_ERROR,
            tag << ": the failed-batch arrival is not refused as known-invalid (got " << BlockProcessResultToString(r0) << ")");
        BOOST_REQUIRE_MESSAGE(batches.size() == 1, tag << ": exactly one batch was attempted (got " << batches.size() << ")");
        BOOST_CHECK_MESSAGE(batches[0] == std::set<uint256>({f.H, f.hD1, f.hD2}), tag << ": the vetoed batch names exactly {H, D1, D2}");
        BOOST_CHECK_MESSAGE(F2MemAndDiskHave(h, f.H, CBlockIndex::BLOCK_FAILED_VALID, true), tag << ": H keeps FAILED_VALID in memory and on disk");
        BOOST_CHECK_MESSAGE(F2MemAndDiskHave(h, f.hD1, CBlockIndex::BLOCK_FAILED_CHILD, true), tag << ": D1 keeps FAILED_CHILD in memory and on disk");
        BOOST_CHECK_MESSAGE(F2MemAndDiskHave(h, f.hD2, CBlockIndex::BLOCK_FAILED_CHILD, true), tag << ": D2 keeps FAILED_CHILD in memory and on disk");
        BOOST_CHECK_MESSAGE(h.TipHash() == h.genesisHash, tag << ": nothing connected");
        if (cell == 0) {
            // (a) the same block arrives again: the owed clear settles, H connects.
            (void)h.Deliver(f.tp.B, nullptr, pid);
        } else {
            // (b) ANOTHER block arrives: the tick settles H without H arriving.
            TestOnlyExpireOwedStampClearsTick();
            CBlock S = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x71), MakeInputlessTx(0x72)}, 744);
            (void)h.Deliver(S, nullptr, pid);
        }
        BOOST_CHECK_MESSAGE(F2MemAndDiskHave(h, f.H, kFailed, false), tag << ": H is cleared in memory and on disk");
        BOOST_CHECK_MESSAGE(F2MemAndDiskHave(h, f.hD1, kFailed, false), tag << ": D1 is cleared in memory and on disk");
        BOOST_CHECK_MESSAGE(F2MemAndDiskHave(h, f.hD2, kFailed, false), tag << ": D2 is cleared in memory and on disk");
        BOOST_CHECK_MESSAGE(batches.size() == 2 && batches[1] == std::set<uint256>({f.H, f.hD1, f.hD2}),
            tag << ": the retry is one batch of {H, D1, D2}");
        // D1 and D2 are no longer refused.
        const BlockProcessResult rD1 = h.Deliver(f.D1, nullptr, pid);
        const BlockProcessResult rD2 = h.Deliver(f.D2, nullptr, pid);
        BOOST_CHECK_MESSAGE(rD1 != BlockProcessResult::VALIDATION_ERROR && rD2 != BlockProcessResult::VALIDATION_ERROR,
            tag << ": D1 and D2 are not refused (got " << BlockProcessResultToString(rD1) << ", " << BlockProcessResultToString(rD2) << ")");
        BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, tag << ": the tip reaches D2 in-session");
        // R1 (b): the owed entry for H is ERASED after the successful retry. No
        // production accessor exposes the owed set, so use an observable: re-stamp
        // H in memory, expire the tick and let another block arrive. A still-owed
        // H would be cleared again by the tick (stamped, committing bytes); an
        // erased entry leaves the stamp alone.
        CBlockIndex* pHn = g_chainstate.GetBlockIndex(f.H);
        BOOST_REQUIRE(pHn != nullptr);
        pHn->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
        TestOnlyExpireOwedStampClearsTick();
        CBlock S2 = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x75), MakeInputlessTx(0x76)}, cell == 0 ? 746 : 747);
        (void)h.Deliver(S2, nullptr, pid);
        BOOST_CHECK_MESSAGE((pHn->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0,
            tag << ": the owed entry for H was erased by the successful retry (an expired tick leaves a re-stamped H alone)");
    }
}

BOOST_AUTO_TEST_CASE(f2_all_writes_persist_nothing_owed) {
    PnbHarness h("f2-t2", IdentityMode::HeadersManagerBelowCheckpoint);
    DescendantFixture f = BuildDescendantFixture(h, 751, true, CBlockIndex::BLOCK_FAILED_CHILD, false);
    std::vector<std::set<uint256>> batches;
    F2ScopedVeto veto([&](const std::vector<std::pair<uint256, const CBlockIndex*>>& recs) {
        batches.push_back(F2Hashes(recs));
        return true;
    });
    const int pid = h.AddPeer();
    std::string captured;
    BlockProcessResult r;
    {
        CerrCapture cap;
        r = h.Deliver(f.tp.B, nullptr, pid);
        TestOnlyExpireOwedStampClearsTick();
        CBlock S = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x73), MakeInputlessTx(0x74)}, 754);
        (void)h.Deliver(S, nullptr, pid);
        captured = cap.buf.str();
    }
    BOOST_CHECK_MESSAGE(batches.size() >= 1 && batches[0] == std::set<uint256>({f.H, f.hD1, f.hD2}),
        "f2-t2: the first batch is exactly {H, D1, D2}");
    BOOST_CHECK_MESSAGE(batches.size() == 1, "f2-t2: exactly one batch call (got " << batches.size() << ")");
    BOOST_CHECK_MESSAGE(captured.find("CRITICAL") == std::string::npos && captured.find("retried") == std::string::npos,
        "f2-t2: no CRITICAL and no retry line");
    BOOST_CHECK_MESSAGE(F2MemAndDiskHave(h, f.H, CBlockIndex::BLOCK_FAILED_MASK, false)
                            && F2MemAndDiskHave(h, f.hD1, CBlockIndex::BLOCK_FAILED_MASK, false)
                            && F2MemAndDiskHave(h, f.hD2, CBlockIndex::BLOCK_FAILED_MASK, false),
        "f2-t2: H, D1, D2 are cleared in memory and on disk (arrival result " << BlockProcessResultToString(r) << ")");
    (void)h.Deliver(f.D1, nullptr, pid);
    (void)h.Deliver(f.D2, nullptr, pid);
    BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, "f2-t2: the tip reaches D2");
}

BOOST_AUTO_TEST_CASE(f2_failed_clear_is_atomic_and_a_restart_heals) {
    // (i) the veto fails the batch BEFORE db->Write (it never reaches leveldb), so this arm shows
    // that a failed clear leaves memory and disk unchanged for H, D1, D2; it does NOT prove the
    // backend batch is atomic (the backend arm below does not either: it covers the closed-DB
    // false-return path, not leveldb atomicity). (ii) a restart heals.
    {
        PnbHarness h("f2-t3-atomic", IdentityMode::HeadersManagerBelowCheckpoint);
        DescendantFixture f = BuildDescendantFixture(h, 761, true, CBlockIndex::BLOCK_FAILED_CHILD, false);
        {
            F2ScopedVeto veto([](const std::vector<std::pair<uint256, const CBlockIndex*>>&) { return false; });
            const int pid = h.AddPeer();
            (void)h.Deliver(f.tp.B, nullptr, pid);
        }
        uint32_t sH = 0, s1 = 0, s2 = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(f.H, sH) && h.ReadPersistedStatus(f.hD1, s1) && h.ReadPersistedStatus(f.hD2, s2));
        BOOST_CHECK_MESSAGE((sH & CBlockIndex::BLOCK_FAILED_VALID) && (s1 & CBlockIndex::BLOCK_FAILED_CHILD)
                                && (s2 & CBlockIndex::BLOCK_FAILED_CHILD),
            "f2-t3 (i): none of H, D1, D2 is cleared on disk (0x" << TestHex(static_cast<unsigned long long>(sH)) << ", 0x"
                << TestHex(static_cast<unsigned long long>(s1)) << ", 0x" << TestHex(static_cast<unsigned long long>(s2)) << ")");
        // (ii) crash model: restart; off-chain records are not reloaded; the chain then heals.
        RestartAndCheckLoaderBoundary(h, h.genesisHash, {}, {f.H, f.hD1, f.hD2}, "f2-t3 (ii)");
        BOOST_CHECK_MESSAGE(h.Deliver(f.tp.B) == BlockProcessResult::ACCEPTED, "f2-t3 (ii): B is ACCEPTED after the restart");
        BOOST_CHECK_MESSAGE(h.Deliver(f.D1) == BlockProcessResult::ACCEPTED, "f2-t3 (ii): D1 is ACCEPTED");
        BOOST_CHECK_MESSAGE(h.Deliver(f.D2) == BlockProcessResult::ACCEPTED, "f2-t3 (ii): D2 is ACCEPTED");
        BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, "f2-t3 (ii): the tip reaches D2");
    }
    // R1 backend arm: exercises the REAL WriteBlockIndexBatch false-return (!IsOpen) path on a
    // three-record batch {H, D1, D2} and MarkBlockAsValid's rollback through it: false return,
    // memory rolled back for all three, disk readback shows none cleared. It does NOT test leveldb
    // batch atomicity (that rests on leveldb's one-log-record-per-batch guarantee).
    {
        PnbHarness h("f2-t3-backend", IdentityMode::HeadersManagerBelowCheckpoint);
        DescendantFixture f = BuildDescendantFixture(h, 763, true, CBlockIndex::BLOCK_FAILED_CHILD, false);
        CBlockIndex* pH = g_chainstate.GetBlockIndex(f.H);
        CBlockIndex* p1 = g_chainstate.GetBlockIndex(f.hD1);
        CBlockIndex* p2 = g_chainstate.GetBlockIndex(f.hD2);
        BOOST_REQUIRE(pH && p1 && p2);
        const uint32_t mH = pH->nStatus, m1 = p1->nStatus, m2 = p2->nStatus;
        h.db.Close();
        bool ok = true;
        {
            CerrCapture cap;
            ok = g_chainstate.ReconsiderBlockImpl(f.H);
        }
        BOOST_REQUIRE_MESSAGE(h.db.Open(h.dir.str(), false), "f2-t3 backend: the chain DB must reopen");
        BOOST_CHECK_MESSAGE(!ok, "f2-t3 backend: the real batch write failed, so the call returns false");
        BOOST_CHECK_MESSAGE(pH->nStatus == mH && p1->nStatus == m1 && p2->nStatus == m2,
            "f2-t3 backend: atomic rollback in memory (all three statuses restored)");
        uint32_t sH = 0, s1 = 0, s2 = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(f.H, sH) && h.ReadPersistedStatus(f.hD1, s1) && h.ReadPersistedStatus(f.hD2, s2));
        BOOST_CHECK_MESSAGE((sH & CBlockIndex::BLOCK_FAILED_VALID) && (s1 & CBlockIndex::BLOCK_FAILED_CHILD)
                                && (s2 & CBlockIndex::BLOCK_FAILED_CHILD),
            "f2-t3 backend: disk readback shows none of H, D1, D2 cleared");
    }
    // Characterization: the cut the per-record write could leave ({H clear, D1 FAILED_CHILD}) heals too.
    {
        PnbHarness h("f2-t3-cut", IdentityMode::HeadersManagerBelowCheckpoint);
        DescendantFixture f = BuildDescendantFixture(h, 771, true, CBlockIndex::BLOCK_FAILED_CHILD, false);
        BOOST_REQUIRE(h.db.WriteBlock(f.H, f.tp.B));
        CBlockIndex cleared = *g_chainstate.GetBlockIndex(f.H);
        cleared.nStatus &= ~CBlockIndex::BLOCK_FAILED_MASK;
        BOOST_REQUIRE(h.db.WriteBlockIndex(f.H, cleared));
        RestartAndCheckLoaderBoundary(h, h.genesisHash, {}, {f.H, f.hD1, f.hD2}, "f2-t3 cut");
        BOOST_CHECK_MESSAGE(h.Deliver(f.tp.B) == BlockProcessResult::ACCEPTED, "f2-t3 cut: B is ACCEPTED");
        BOOST_CHECK_MESSAGE(h.Deliver(f.D1) == BlockProcessResult::ACCEPTED, "f2-t3 cut: D1 is ACCEPTED");
        BOOST_CHECK_MESSAGE(h.Deliver(f.D2) == BlockProcessResult::ACCEPTED, "f2-t3 cut: D2 is ACCEPTED");
        BOOST_CHECK_MESSAGE(h.TipHash() == f.hD2, "f2-t3 cut: the tip reaches D2");
    }
}

// R1 LB-1 (exception safety): a veto that THROWS on the {H, D1, D2} batch. The exception
// propagates out of the call, every nStatus equals its pre-call value in memory (the clear
// was computed and then undone by the catch), and disk is unchanged.
BOOST_AUTO_TEST_CASE(f2_throwing_write_restores_every_status_and_rethrows) {
    PnbHarness h("f2-lb1", IdentityMode::HeadersManagerBelowCheckpoint);
    DescendantFixture f = BuildDescendantFixture(h, 795, true, CBlockIndex::BLOCK_FAILED_CHILD, false);
    CBlockIndex* pH = g_chainstate.GetBlockIndex(f.H);
    CBlockIndex* p1 = g_chainstate.GetBlockIndex(f.hD1);
    CBlockIndex* p2 = g_chainstate.GetBlockIndex(f.hD2);
    BOOST_REQUIRE(pH && p1 && p2);
    const uint32_t mH = pH->nStatus, m1 = p1->nStatus, m2 = p2->nStatus;
    uint32_t dH0 = 0, d10 = 0, d20 = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(f.H, dH0) && h.ReadPersistedStatus(f.hD1, d10) && h.ReadPersistedStatus(f.hD2, d20));
    int calls = 0;
    std::set<uint256> seen;
    F2ScopedVeto veto([&](const std::vector<std::pair<uint256, const CBlockIndex*>>& recs) -> bool {
        ++calls;
        seen = F2Hashes(recs);
        throw std::bad_alloc();
    });
    std::string captured;
    bool threw = false;
    {
        CerrCapture cap;
        try {
            (void)g_chainstate.ReconsiderBlockImpl(f.H);
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        captured = cap.buf.str();
    }
    BOOST_CHECK_MESSAGE(threw, "f2-lb1: the exception propagates out of the call (not swallowed)");
    BOOST_CHECK_MESSAGE(calls == 1 && seen == std::set<uint256>({f.H, f.hD1, f.hD2}),
        "f2-lb1: the throwing veto saw exactly the {H, D1, D2} batch");
    BOOST_CHECK_MESSAGE(pH->nStatus == mH && p1->nStatus == m1 && p2->nStatus == m2,
        "f2-lb1: every nStatus equals its pre-call value in memory");
    uint32_t dH = 0, d1 = 0, d2 = 0;
    BOOST_REQUIRE(h.ReadPersistedStatus(f.H, dH) && h.ReadPersistedStatus(f.hD1, d1) && h.ReadPersistedStatus(f.hD2, d2));
    BOOST_CHECK_MESSAGE(dH == dH0 && d1 == d10 && d2 == d20, "f2-lb1: disk is unchanged");
    BOOST_CHECK_MESSAGE(captured.find("CRITICAL") != std::string::npos, "f2-lb1: one CRITICAL line is logged");
}

// A successful clear rebuilds the candidate set: called directly (no arrival
// recomputes it), the best candidate afterwards is D2.
BOOST_AUTO_TEST_CASE(f2_successful_clear_recomputes_candidates) {
    PnbHarness h("f2-t2b", IdentityMode::HeadersManagerBelowCheckpoint);
    DescendantFixture f = BuildDescendantFixture(h, 791, true, CBlockIndex::BLOCK_FAILED_CHILD, false);
    BOOST_REQUIRE(g_chainstate.ReconsiderBlockImpl(f.H));
    CBlockIndex* best = g_chainstate.FindMostWorkChainImpl();
    BOOST_CHECK_MESSAGE(best != nullptr && best->GetBlockHash() == f.hD2,
        "f2-t2b: after the clear the most-work candidate is D2");
}

BOOST_AUTO_TEST_CASE(f2_batch_record_equals_single_record) {
    PnbHarness h("f2-t4-src", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 781);
    CBlockIndex idx(tp.B);
    const uint256 hash = tp.B.GetHash();
    idx.phashBlock = hash;
    idx.pprev = h.pGenesis;
    idx.nHeight = 1;
    idx.nStatus |= CBlockIndex::BLOCK_FAILED_CHILD;
    TempDir d1("f2-t4-single"), d2("f2-t4-batch");
    {
        CBlockchainDB db1, db2;
        BOOST_REQUIRE(db1.Open(d1.str(), true) && db2.Open(d2.str(), true));
        BOOST_REQUIRE(db1.WriteBlockIndex(hash, idx));
        BOOST_REQUIRE(db2.WriteBlockIndexBatch({{hash, &idx}}));
        BOOST_CHECK_MESSAGE(db2.WriteBlockIndexBatch({}), "an empty batch is a no-op success");
        CBlockIndex r1, r2;
        BOOST_REQUIRE(db1.ReadBlockIndex(hash, r1) && db2.ReadBlockIndex(hash, r2));
        BOOST_CHECK_MESSAGE(r1.nStatus == idx.nStatus && r2.nStatus == idx.nStatus && r1.nHeight == r2.nHeight,
            "f2-t4: both records round-trip through ReadBlockIndex");
        db1.Close();
        db2.Close();
    }
    auto rawValue = [&](TempDir& d, std::string& out) {
        leveldb::DB* raw = nullptr;
        leveldb::Options opt;
        opt.create_if_missing = false;
        if (!leveldb::DB::Open(opt, d.str(), &raw).ok()) return false;
        std::unique_ptr<leveldb::DB> owner(raw);
        return owner->Get(leveldb::ReadOptions(), "i" + hash.GetHex(), &out).ok();
    };
    std::string v1, v2;
    BOOST_REQUIRE(rawValue(d1, v1) && rawValue(d2, v2));
    BOOST_CHECK_MESSAGE(!v1.empty() && v1 == v2, "f2-t4: the raw leveldb values are byte-identical");
}

#ifndef L1D_MEASURE_BASE
// 1e. repairblocks stores through StoreCommittingBlockBytes (the RPC's
// argument shape: store if absent, the body not yet judged).
//   F1 a CONNECTED H with a twin's bytes under it: refused, bytes unchanged;
//   F2 a body that does not commit to its header: refused, nothing stored;
//   F3 controls: nothing stored -> written; a twin under an unindexed key ->
//      replaced; the same committing bytes -> unchanged;
//   F5 a STAMPED index with a twin's bytes: refused, bytes and stamp unchanged
//      (repairblocks runs no arrival check, so it never clears a stamp; at
//      ba295a7b it replaced the twin and cleared the stamp: the pre-check F3).
BOOST_AUTO_TEST_CASE(l1d_repairblocks_store_refuses_connected_and_non_committing) {
    {
        PnbHarness h("l1d-1e-connected", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 731);
        const uint256 H = h.SeedHeader(tp.B, 1);
        BOOST_REQUIRE(h.Deliver(tp.B) == BlockProcessResult::ACCEPTED);
        BOOST_REQUIRE(h.TipHash() == H);
        BOOST_REQUIRE(h.db.WriteBlock(H, tp.M));
        const StoredBytesAction a = StoreCommittingBlockBytes(h.db, H, tp.B, true, StoredBytesCaller::MAINTENANCE);
        std::cout << "l1d-1e F1 connected: " << StoredBytesActionToString(a) << std::endl;
        BOOST_CHECK_MESSAGE(a == StoredBytesAction::REFUSED_CONNECTED && h.StoredBytesEqual(H, tp.M),
            "1e F1: the bytes under a connected index are never changed (got " << StoredBytesActionToString(a) << ")");
    }
    {
        PnbHarness h("l1d-1e-noncommitting", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 733);
        const uint256 H = tp.M.GetHash();
        BOOST_REQUIRE(H == tp.B.GetHash());
        const StoredBytesAction a = StoreCommittingBlockBytes(h.db, H, tp.M, true, StoredBytesCaller::MAINTENANCE);
        std::cout << "l1d-1e F2 non-committing: " << StoredBytesActionToString(a) << std::endl;
        BOOST_CHECK_MESSAGE(a == StoredBytesAction::REFUSED_NOT_COMMITTING && !h.db.BlockExists(H),
            "1e F2: a body that does not commit to its header is never stored (got " << StoredBytesActionToString(a) << ")");
    }
    {
        PnbHarness h("l1d-1e-controls", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 735);
        const uint256 H = tp.B.GetHash();
        const StoredBytesAction a1 = StoreCommittingBlockBytes(h.db, H, tp.B, true, StoredBytesCaller::MAINTENANCE);
        const bool w1 = StoredIsExactly(h, H, tp.B);
        BOOST_REQUIRE(h.db.WriteBlock(H, tp.M));
        const StoredBytesAction a2 = StoreCommittingBlockBytes(h.db, H, tp.B, true, StoredBytesCaller::MAINTENANCE);
        const bool w2 = StoredIsExactly(h, H, tp.B);
        const StoredBytesAction a3 = StoreCommittingBlockBytes(h.db, H, tp.B, true, StoredBytesCaller::MAINTENANCE);
        std::cout << "l1d-1e F3 controls: " << StoredBytesActionToString(a1) << " " << StoredBytesActionToString(a2) << " "
                  << StoredBytesActionToString(a3) << std::endl;
        BOOST_CHECK_MESSAGE(a1 == StoredBytesAction::WRITTEN && w1, "1e F3: nothing stored -> written");
        BOOST_CHECK_MESSAGE(a2 == StoredBytesAction::REPLACED && w2, "1e F3: a twin under an unindexed key -> replaced");
        BOOST_CHECK_MESSAGE(a3 == StoredBytesAction::UNCHANGED, "1e F3: the same committing bytes -> unchanged");
    }
    {
        PnbHarness h("l1d-1e-stamped", IdentityMode::HeadersManagerBelowCheckpoint);
        TwinPair tp = MakeTwinPair(h.pGenesis, 737);
        const uint256 H = h.SeedHeader(tp.B, 1);
        PoisonHash(h, H, tp.M, /*stampFailed=*/true);
        uint32_t stBefore = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(H, stBefore));
        const StoredBytesAction a = StoreCommittingBlockBytes(h.db, H, tp.B, true, StoredBytesCaller::MAINTENANCE);
        uint32_t stAfter = 0;
        BOOST_REQUIRE(h.ReadPersistedStatus(H, stAfter));
        std::cout << "l1d-1e F5 stamped: " << StoredBytesActionToString(a) << std::endl;
        BOOST_CHECK_MESSAGE(a == StoredBytesAction::REFUSED_STAMPED && h.StoredBytesEqual(H, tp.M) &&
                                g_chainstate.GetBlockIndex(H)->IsInvalid() && stAfter == stBefore,
            "1e F5: repairblocks never changes the bytes, or clears the stamp, under a stamped index (got "
                << StoredBytesActionToString(a) << ")");
    }
}
#endif

// 1e F4. The census over the REAL src/rpc/server.cpp: RPC_RepairBlocks writes
// block bytes only through StoreCommittingBlockBytes (no direct WriteBlock or
// EraseBlock in its body). Controls: the census sees the 6d1a3cc3 shape (a
// direct WriteBlock) as a violation and a body with no write as none.
// At 6d1a3cc3 the real file has the direct write.
BOOST_AUTO_TEST_CASE(l1d_repairblocks_census_writes_only_through_the_protocol) {
    auto census = [](const std::string& raw, std::string& why) -> bool {
        const size_t at = raw.find("std::string CRPCServer::RPC_RepairBlocks(");
        if (at == std::string::npos) { why = "RPC_RepairBlocks not found"; return false; }
        const size_t open = raw.find('{', at);
        int depth = 0;
        size_t close = std::string::npos;
        for (size_t i = open; i < raw.size(); ++i) {
            if (raw[i] == '{') ++depth;
            else if (raw[i] == '}' && --depth == 0) { close = i; break; }
        }
        if (open == std::string::npos || close == std::string::npos) { why = "its body could not be delimited"; return false; }
        std::string body = raw.substr(open, close - open);
        std::string code;
        std::istringstream in(body);
        std::string line;
        while (std::getline(in, line)) {
            const size_t c = line.find("//");
            code += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
        }
        const bool direct = std::regex_search(code, std::regex(R"((->|\.)\s*(WriteBlock|EraseBlock)\s*\()"));
        const bool viaProtocol = std::regex_search(code, std::regex(R"(\bStoreCommittingBlockBytes\s*\()"));
        // D66: the call must be the MAINTENANCE kind (identity gate in-function).
        // An ARRIVAL-kind call from this RPC would skip the hash/header identity
        // checks that make repairblocks safe on a foreign key.
        const bool maintenance = std::regex_search(code, std::regex(R"(\bStoredBytesCaller::MAINTENANCE\b)"));
        const bool arrival = std::regex_search(code, std::regex(R"(\bStoredBytesCaller::ARRIVAL\b)"));
        why = std::string("direct WriteBlock/EraseBlock=") + (direct ? "yes" : "no") +
              " via StoreCommittingBlockBytes=" + (viaProtocol ? "yes" : "no") +
              " MAINTENANCE caller=" + (maintenance ? "yes" : "no") +
              " ARRIVAL caller=" + (arrival ? "yes" : "no");
        return !direct && viaProtocol && maintenance && !arrival;
    };
    std::string whyBad, whyGood;
    const bool ctlBad = census(
        "std::string CRPCServer::RPC_RepairBlocks(const std::string& params) {\n"
        "    if (m_blockchain->WriteBlock(canonical_hash, block)) { repaired++; }\n}\n", whyBad);
    const bool ctlGood = census(
        "std::string CRPCServer::RPC_RepairBlocks(const std::string& params) {\n"
        "    // m_blockchain->WriteBlock(canonical_hash, block) in a comment\n"
        "    const StoredBytesAction a = StoreCommittingBlockBytes(*m_blockchain, h, block, true, StoredBytesCaller::MAINTENANCE);\n}\n", whyGood);
    BOOST_REQUIRE_MESSAGE(!ctlBad && ctlGood, "census controls: the direct-write shape must fail (" << whyBad
                                                  << ") and the protocol shape pass (" << whyGood << ")");
    // D66 control: the protocol call with the ARRIVAL caller kind must fail.
    std::string whyArrival;
    const bool ctlArrival = census(
        "std::string CRPCServer::RPC_RepairBlocks(const std::string& params) {\n"
        "    const StoredBytesAction a = StoreCommittingBlockBytes(*m_blockchain, h, block, true, StoredBytesCaller::ARRIVAL);\n}\n", whyArrival);
    BOOST_REQUIRE_MESSAGE(!ctlArrival, "census control: a protocol call with the ARRIVAL caller kind must fail (" << whyArrival << ")");
    const std::string raw = L1dReadTreeFile("src/rpc/server.cpp");
    BOOST_REQUIRE_MESSAGE(raw.size() > 1000, "src/rpc/server.cpp not found from the cwd: run from the repository root");
    std::string why;
    const bool ok = census(raw, why);
    std::cout << "l1d-1e F4 census: " << why << std::endl;
    BOOST_CHECK_MESSAGE(ok, "1e F4: RPC_RepairBlocks writes block bytes only through the stored-bytes protocol (" << why << ")");
}

// 1g (COORD cost bound). Does the block commitment (the txid
// merkle root) cover every serialized byte of every transaction? MEASURED on
// the decoder ConnectTip and the gate share:
//   * decode then re-serialize reproduces the body byte for byte (txid =
//     SHA3 of the canonical serialization, so the txids cover every byte);
//   * a non-minimal tx-count CompactSize, a non-minimal CompactSize inside a
//     transaction, and a trailing byte are each refused;
//   * the 64-byte contraction (the two txids of a two-transaction block,
//     re-read as ONE 64-byte transaction, SHA3 = the same merkle root) is
//     refused: its first transaction cannot be coinbase-form (that needs 32
//     zero prevout bytes drawn from SHA3 outputs);
//   * the duplicated subtree is refused (the twin).
// So a second committing body for a header needs a SHA3 collision or second
// preimage: REPAIR's locked decode of a stored body (COMMITS / FAILS) is paid
// once per stored twin, never at a peer's rate. The section's cost is printed
// (MEASURED): one judge of nothing stored, of the SAME 3.6 MB body, of a twin.
BOOST_AUTO_TEST_CASE(l1d_1g_the_commitment_covers_every_serialized_byte) {
    PnbHarness h("l1d-1g", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 741);
    BOOST_REQUIRE(F1BodyCommits(tp.B));
    BOOST_CHECK_MESSAGE(!F1BodyCommits(tp.M), "1g: the duplicated-subtree twin is refused");
    {
        CBlockValidator v;
        std::vector<CTransactionRef> txs;
        std::string e;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(tp.B, txs, e));
        BOOST_CHECK_MESSAGE(SerializeTxs(txs) == tp.B.vtx, "1g: decode then re-serialize reproduces the body byte for byte");
        RtTwin big = RtMakeBigTwin(h.pGenesis, 742, 2400, 1000);
        std::vector<CTransactionRef> btx;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(big.B, btx, e));
        BOOST_CHECK_MESSAGE(SerializeTxs(btx) == big.B.vtx, "1g: the same on a 2.4 MB body");
    }
    {
        CBlock nonMinCount = tp.B;
        BOOST_REQUIRE_EQUAL(nonMinCount.vtx[0], 0x03);
        nonMinCount.vtx[0] = 0xFD;
        nonMinCount.vtx.insert(nonMinCount.vtx.begin() + 1, {0x03, 0x00});
        BOOST_CHECK_MESSAGE(!F1BodyCommits(nonMinCount), "1g: a non-minimal tx-count CompactSize is refused");
        CBlock trailing = tp.B;
        trailing.vtx.push_back(0x00);
        BOOST_CHECK_MESSAGE(!F1BodyCommits(trailing), "1g: a trailing byte is refused");
        // A non-minimal CompactSize INSIDE a transaction: the inputless tx's
        // scriptPubKey length (20) re-encoded as 0xFD 0x14 0x00.
        const std::vector<uint8_t> cb = tp.honestTxs[0]->Serialize();
        std::vector<uint8_t> t1 = tp.honestTxs[1]->Serialize();
        BOOST_REQUIRE_MESSAGE(t1.size() > 15 && t1[4] == 0x00 && t1[5] == 0x01 && t1[14] == 20,
            "1g setup: the inputless tx layout is version, 0 inputs, 1 output, value, script length 20");
        t1[14] = 0xFD;
        t1.insert(t1.begin() + 15, {20, 0x00});
        std::vector<uint8_t> body{0x03};
        body.insert(body.end(), cb.begin(), cb.end());
        body.insert(body.end(), t1.begin(), t1.end());
        const std::vector<uint8_t> t2 = tp.honestTxs[2]->Serialize();
        body.insert(body.end(), t2.begin(), t2.end());
        CBlock nonMinInner = tp.B;
        nonMinInner.vtx = body;
        BOOST_CHECK_MESSAGE(!F1BodyCommits(nonMinInner), "1g: a non-minimal CompactSize inside a transaction is refused");
    }
    {
        CBlock two = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x43), MakeInputlessTx(0x44)}, 743);
        BOOST_REQUIRE(F1BodyCommits(two));
        CBlockValidator v;
        std::vector<CTransactionRef> txs;
        std::string e;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(two, txs, e));
        const uint256 id0 = txs[0]->GetHash();
        const uint256 id1 = txs[1]->GetHash();
        std::vector<uint8_t> t64(id0.data, id0.data + 32);
        t64.insert(t64.end(), id1.data, id1.data + 32);
        uint256 rootOf64;
        SHA3_256(t64.data(), t64.size(), rootOf64.data);
        BOOST_REQUIRE_MESSAGE(rootOf64 == two.hashMerkleRoot,
            "1g setup: the 64 bytes hash to the block's merkle root (the structural ambiguity exists)");
        CBlock contracted = two;
        contracted.vtx.assign(1, 0x01);
        contracted.vtx.insert(contracted.vtx.end(), t64.begin(), t64.end());
        std::vector<CTransactionRef> contractedTxs;
        std::string why;
        const bool decodes = v.DeserializeBlockTransactions(contracted, contractedTxs, why);
        std::cout << "l1d-1g 64-byte contraction: decodes=" << decodes << " (" << why << ")" << std::endl;
        BOOST_CHECK_MESSAGE(!F1BodyCommits(contracted),
            "1g: the 64-byte contraction (same merkle root, one transaction) is refused");
    }
#ifndef L1D_MEASURE_BASE
    {
        RtTwin big = RtMakeBigTwin(h.pGenesis, 744, 3600, 1000);
        const uint256 HB = big.B.GetHash();
        auto timeIt = [&](int reps) {
            const auto s = std::chrono::steady_clock::now();
            for (int r = 0; r < reps; ++r) (void)StoreCommittingBlockBytes(h.db, HB, big.B, false, StoredBytesCaller::ARRIVAL);
            return RtUs(s, std::chrono::steady_clock::now()) / reps;
        };
        const long long none = timeIt(20);
        BOOST_REQUIRE(h.db.WriteBlock(HB, big.B));
        const long long same = timeIt(20);
        BOOST_REQUIRE(h.db.WriteBlock(HB, big.M));
        const auto s = std::chrono::steady_clock::now();
        const StoredBytesAction rep = StoreCommittingBlockBytes(h.db, HB, big.B, false, StoredBytesCaller::ARRIVAL);
        const long long twin = RtUs(s, std::chrono::steady_clock::now());
        std::cout << "l1d-1g cost of the locked section (cs_main + bytes) per arrival, body " << big.B.vtx.size()
                  << " bytes: nothing stored " << none << " us, the same body stored " << same
                  << " us, a twin stored (decode + replace, once) " << twin << " us ("
                  << StoredBytesActionToString(rep) << ")" << std::endl;
        BOOST_CHECK(rep == StoredBytesAction::REPLACED);
    }
#endif
}

// ============================================================================
// FOLD ROUND 4 (COORD 2026-10-02; contract Amendment L1-D item 14).
// ============================================================================

// Fold 4.1. The owed-clear tick judges an entry and
// clears its stamp under ONE hold of the block-bytes lock. H's clear is owed
// (REPAIR wrote H's honest bytes while the chain state's database was closed,
// so the stamp clear failed). The tick runs on another block's arrival and is
// paused at the seam between its judgement and the clear; meanwhile a
// bytes-only writer (the shape of PHASE 4 and the validation-queue stores: the
// bytes lock alone, no cs_main) stores a non-committing twin under H. At
// f28f18a5 the tick had released the lock, so the writer landed and the clear
// acted on bytes it never judged. Asserted: at the clear, the stored bytes are
// still the judged ones.
BOOST_AUTO_TEST_CASE(l1d_f4_owed_tick_judges_and_clears_under_one_bytes_hold) {
    PnbHarness h("l1d-f4-tick-hold", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 751);
    const uint256 H = h.SeedHeader(tp.B, 1);
    PoisonHash(h, H, tp.M, /*stampFailed=*/true);
    CBlockchainDB closedDb;
    const int pid = h.AddPeer();
    {
        std::ostringstream cap;
        std::streambuf* old = std::cerr.rdbuf(cap.rdbuf());
        g_chainstate.SetDatabase(&closedDb);
        const BlockProcessResult r0 = h.Deliver(tp.B, nullptr, pid);
        g_chainstate.SetDatabase(&h.db);
        std::cerr.rdbuf(old);
        BOOST_REQUIRE_MESSAGE(r0 == BlockProcessResult::DB_ERROR && g_chainstate.GetBlockIndex(H)->IsInvalid() &&
                                  StoredIsExactly(h, H, tp.B),
                              "setup: REPAIR wrote H's honest bytes and its stamp clear is owed");
    }
    CBlock S = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x75), MakeInputlessTx(0x76)}, 752);
    std::mutex m;
    std::condition_variable cv;
    bool reached = false, released = false, observed = false, judgedAtClear = false;
    L1dSeam seam([&](const char* pt) {
        if (std::strcmp(pt, "owed-tick-before-clear") != 0) return;
        std::unique_lock<std::mutex> l(m);
        if (reached) return;
        reached = true;
        cv.notify_all();
        cv.wait_for(l, std::chrono::seconds(20), [&] { return released; });
        l.unlock();
        judgedAtClear = StoredIsExactly(h, H, tp.B);
        observed = true;
    });
    BlockProcessResult rS = BlockProcessResult::ACCEPTED;
    std::thread tick([&] { rS = h.Deliver(S, nullptr, pid); });
    bool wasReached = false;
    {
        std::unique_lock<std::mutex> l(m);
        wasReached = cv.wait_for(l, std::chrono::seconds(10), [&] { return reached; });
    }
    std::atomic<bool> wrote{false};
    std::thread writer;
    if (wasReached) {
        writer = std::thread([&] {
            std::lock_guard<std::mutex> g(StoredBlockBytesMutex());
            (void)h.db.WriteBlock(H, tp.M);
            wrote.store(true);
        });
        for (int i = 0; i < 150 && !wrote.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    const bool writerInWindow = wrote.load();
    {
        std::lock_guard<std::mutex> l(m);
        released = true;
        cv.notify_all();
    }
    tick.join();
    if (writer.joinable()) writer.join();
    std::cout << "l1d-f4-tick-hold: tick reached its clear=" << wasReached << " writer landed inside the window="
              << writerInWindow << " bytes at the clear were the judged ones=" << judgedAtClear
              << " (sibling " << BlockProcessResultToString(rS) << ")" << std::endl;
    BOOST_REQUIRE_MESSAGE(wasReached && observed, "reachability: the owed-clear tick reached its clear");
    BOOST_CHECK_MESSAGE(judgedAtClear,
        "fold 4.1: at the clear the stored bytes are still the ones the tick judged (no bytes-only writer lands between)");
}

#ifndef L1D_MEASURE_BASE
// Fold 4.2. StoreCommittingBlockBytes checks a MAINTENANCE
// caller's identity itself (the repairblocks RPC passes exactly these
// arguments: MAINTENANCE, storeIfAbsent):
//   (1) B's committing body under ANOTHER block's hash is refused, nothing
//       stored;
//   (2) B's body under B's own hash, where an index under that hash names
//       another header (foreign bytes indexed under the key by an older
//       binary), is refused and the bytes there are untouched: that record is
//       the arrival path's to repair.
//   (3) SCOPE: an ARRIVAL in state (2) is NOT refused. Its hash is its
//       identity, so the index naming another header is the corrupt side and
//       REPAIR replaces the foreign bytes (the approved F1 repair,
//       f1_foreign_committing_bytes_under_key_replaced_by_honest_arrival).
//       32741ed6 applied the index check to every caller and refused it.
BOOST_AUTO_TEST_CASE(l1d_f4_store_refuses_a_hash_the_header_does_not_name) {
    PnbHarness h("l1d-f4-identity", IdentityMode::HeadersManagerBelowCheckpoint);
    TwinPair tp = MakeTwinPair(h.pGenesis, 755);
    CBlock other = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x57), MakeInputlessTx(0x58)}, 756);
    const uint256 hOther = other.GetHash();
    const uint256 hB = tp.B.GetHash();
    BOOST_REQUIRE(!(hOther == hB));
    const StoredBytesAction a1 = StoreCommittingBlockBytes(h.db, hOther, tp.B, true, StoredBytesCaller::MAINTENANCE);
    const bool stored1 = h.db.BlockExists(hOther);
    PoisonHash(h, hB, other, /*stampFailed=*/false);
    const StoredBytesAction a2 = StoreCommittingBlockBytes(h.db, hB, tp.B, true, StoredBytesCaller::MAINTENANCE);
    // Untouched = still exactly `other`'s block (its transactions, and a header
    // that hashes to hOther); StoredIsExactly also demands hash == key, which
    // foreign bytes under hB can never meet.
    const bool untouched2 = [&] {
        CBlock s;
        return h.db.ReadBlock(hB, s) && s.vtx == other.vtx && s.GetHash() == hOther;
    }();
    const StoredBytesAction a3 = StoreCommittingBlockBytes(h.db, hB, tp.B, false, StoredBytesCaller::ARRIVAL);
    const bool replaced3 = StoredIsExactly(h, hB, tp.B);
    std::cout << "l1d-f4-identity: maintenance under another hash " << StoredBytesActionToString(a1) << " stored=" << stored1
              << "; maintenance over an index naming another header " << StoredBytesActionToString(a2)
              << " untouched=" << untouched2 << "; arrival in that state " << StoredBytesActionToString(a3)
              << " replaced=" << replaced3 << std::endl;
    BOOST_CHECK_MESSAGE(a1 == StoredBytesAction::REFUSED_NOT_THIS_HASH && !stored1,
        "fold 4.2 (1): a body stored under a hash its header does not name is refused (got "
            << StoredBytesActionToString(a1) << ")");
    BOOST_CHECK_MESSAGE(a2 == StoredBytesAction::REFUSED_NOT_THIS_HASH && untouched2,
        "fold 4.2 (2): a maintenance store over an index naming another header is refused; its bytes are untouched (got "
            << StoredBytesActionToString(a2) << ")");
    BOOST_CHECK_MESSAGE(a3 == StoredBytesAction::REPLACED && replaced3,
        "fold 4.2 (3): an ARRIVAL over an index naming another header replaces the foreign bytes (the F1 repair) (got "
            << StoredBytesActionToString(a3) << ")");
}
#endif

// Fold 4.4. The owed-clear tick is rate-limited: at most
// kOwedStampClearsPerTick (2) entries per run, at most one run per
// kOwedStampClearsTickInterval (10 s). Three clears are owed (three stamped
// twins at height 1, each REPAIRed while the chain state's database is
// closed). With the tick due, one arrival of another block clears exactly 2;
// a second arrival inside the interval clears none; the third entry's own
// arrival settles it. At f28f18a5 the tick ran on every arrival, 4 at a time:
// the first arrival cleared all three.
BOOST_AUTO_TEST_CASE(l1d_f4_owed_tick_is_rate_limited) {
    PnbHarness h("l1d-f4-tick-rate", IdentityMode::HeadersManagerBelowCheckpoint);
    std::vector<TwinPair> tps;
    std::vector<uint256> Hs;
    for (int i = 0; i < 3; ++i) {
        tps.push_back(MakeTwinPair(h.pGenesis, 761 + i));
        Hs.push_back(tps.back().B.GetHash());
        PoisonHash(h, Hs.back(), tps.back().M, /*stampFailed=*/true);
    }
    CBlockchainDB closedDb;
    const int pid = h.AddPeer();
    {
        std::ostringstream cap;
        std::streambuf* old = std::cerr.rdbuf(cap.rdbuf());
        g_chainstate.SetDatabase(&closedDb);
        for (int i = 0; i < 3; ++i) (void)h.Deliver(tps[i].B, nullptr, pid);
        g_chainstate.SetDatabase(&h.db);
        std::cerr.rdbuf(old);
    }
    auto stampedCount = [&] {
        int n = 0;
        for (const uint256& x : Hs) {
            CBlockIndex* p = g_chainstate.GetBlockIndex(x);
            if (p && p->IsInvalid()) ++n;
        }
        return n;
    };
    const int before = stampedCount();
    for (int i = 0; i < 3; ++i) BOOST_REQUIRE_MESSAGE(StoredIsExactly(h, Hs[i], tps[i].B), "setup: REPAIR wrote each honest body");
    TestOnlyExpireOwedStampClearsTick();
    CBlock S1 = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x81), MakeInputlessTx(0x82)}, 771);
    (void)h.Deliver(S1, nullptr, pid);
    const int afterFirst = stampedCount();
    CBlock S2 = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x83), MakeInputlessTx(0x84)}, 772);
    (void)h.Deliver(S2, nullptr, pid);
    const int afterSecond = stampedCount();
    int last = -1;
    for (int i = 0; i < 3; ++i) {
        CBlockIndex* p = g_chainstate.GetBlockIndex(Hs[i]);
        if (p && p->IsInvalid()) last = i;
    }
    if (last >= 0) (void)h.Deliver(tps[last].B, nullptr, pid);
    const int afterOwn = stampedCount();
    std::cout << "l1d-f4-tick-rate: stamped owed entries " << before << " -> after a due tick " << afterFirst
              << " -> after a second arrival inside the interval " << afterSecond << " -> after the last entry's own arrival "
              << afterOwn << std::endl;
    BOOST_REQUIRE_EQUAL(before, 3);
    BOOST_CHECK_MESSAGE(afterFirst == 1, "fold 4.4: one due tick clears exactly kOwedStampClearsPerTick (2) entries");
    BOOST_CHECK_MESSAGE(afterSecond == 1, "fold 4.4: a second arrival inside the interval runs no tick");
    BOOST_CHECK_MESSAGE(afterOwn == 0, "fold 4.4: the remaining entry's own arrival settles it");
}


// ============================================================================
// NETH-2 fold 6b: the parent request of a stored block whose parent is missing.
// ProcessNewBlock requests the missing parent by hash and remembers the request for 30 s in a
// process-wide map shared by all peers. A push that queued nothing (here: the delivering peer has no
// node, which is a refused push) must not leave the parent marked as requested, or the next arrival
// of the same block, from a peer that CAN be asked, finds the request suppressed.
// Mutant: the erase on a false return removed -> the second arrival queues no getdata.
// ============================================================================
namespace {

// A connection manager and a message processor on the harness's context, removed on exit.
struct ConnmanOnCtx {
    PnbHarness& h;
    std::unique_ptr<CNetMessageProcessor> proc;
    explicit ConnmanOnCtx(PnbHarness& h_in) : h(h_in) {
        BOOST_REQUIRE(h.ctx.peer_manager);
        h.ctx.connman = std::make_unique<CConnman>();
        proc = std::make_unique<CNetMessageProcessor>(*h.ctx.peer_manager);
        h.ctx.message_processor = proc.get();
    }
    ~ConnmanOnCtx() {
        h.ctx.message_processor = nullptr;
        h.ctx.connman.reset();
    }
};

// Every command queued on `node`, in order; the queue is emptied.
std::vector<std::string> DrainSendQueue(CNode* node) {
    std::vector<std::string> cmds;
    while (const CSerializedNetMsg* m = node->GetSendMsg()) {
        cmds.push_back(m->command);
        node->MarkBytesSent(m->data.size() - node->GetSendOffset());
    }
    return cmds;
}

}  // namespace

BOOST_AUTO_TEST_CASE(neth2_a_refused_parent_request_leaves_the_parent_requestable) {
    PnbHarness h("neth2-parent-request", IdentityMode::HeadersManagerBelowCheckpoint);
    // B1 is the block at height 1 and is never added to the chainstate; B2 is its child. Both headers
    // are known to the headers manager, B2's bytes are stored, and B2's parent (B1) is not in the
    // chainstate: the stored-block-awaiting-its-parent state.
    TwinPair tp = MakeTwinPair(h.pGenesis, 381);
    const uint256 H1 = h.SeedHeader(tp.B, 1);
    CBlockIndex idx1(tp.B);
    idx1.phashBlock = H1;
    idx1.pprev = h.pGenesis;
    idx1.nHeight = 1;
    const CBlock b2 = MakeChildBlock(&idx1, {MakeCoinbaseLikeTx(0x44), MakeInputlessTx(0x55)}, 382);
    const uint256 H2 = h.SeedHeader(b2, 2);
    BOOST_REQUIRE(h.db.WriteBlock(H2, b2));
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H1) == nullptr);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(H2) == nullptr);

    ConnmanOnCtx net(h);
    const int pid = h.AddPeer();

    // First arrival: the peer has no node, so the request push returns false.
    BlockProcessResult r = h.Deliver(b2, nullptr, pid);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ORPHAN,
        "the arrival reaches the parent request and is an orphan (got " << BlockProcessResultToString(r) << ")");

    // The peer is now reachable. The same block arrives again: the parent must be requested.
    CNode* node = NethAddNode(*h.ctx.connman, pid);
    BOOST_REQUIRE(node != nullptr);
    r = h.Deliver(b2, nullptr, pid);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ORPHAN, "got " << BlockProcessResultToString(r));
    const std::vector<std::string> sent = DrainSendQueue(node);
    BOOST_CHECK_MESSAGE(std::count(sent.begin(), sent.end(), std::string("getdata")) == 1,
        "a refused first request must not suppress the parent: expected exactly one getdata, got "
            << std::count(sent.begin(), sent.end(), std::string("getdata")));

    // Control: a request that WAS queued is remembered, so the same block again asks for nothing.
    r = h.Deliver(b2, nullptr, pid);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ORPHAN, "got " << BlockProcessResultToString(r));
    BOOST_CHECK_MESSAGE(DrainSendQueue(node).empty(),
        "a queued parent request is still suppressed for 30 s (the dedupe the map exists for)");
}

// ===== POLLGAP (commit 1: RED): orphan-block path (U-3), stale-tip backstop (U-5), block-peer fallback (U-11) =====
namespace {

//! A sync coordinator whose IsSynced() the test sets, installed on the global context for the arm.
struct PgSync : dilithion::net::port::ISyncCoordinator {
    bool synced;
    explicit PgSync(bool s) : synced(s) {}
    bool IsInitialBlockDownload() const override { return !synced; }
    bool IsSynced() const override { return synced; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
};
struct PgSyncInstall {
    // Both contexts: the gates in block_processing.cpp read ctx.sync_coordinator (the harness context), and
    // other paths read g_node_context. Each holds its own coordinator with the same answer.
    PnbHarness& harness;
    PgSyncInstall(PnbHarness& h, bool synced) : harness(h) {
        harness.ctx.sync_coordinator = std::make_unique<PgSync>(synced);
        g_node_context.sync_coordinator = std::make_unique<PgSync>(synced);
    }
    ~PgSyncInstall() {
        harness.ctx.sync_coordinator.reset();
        g_node_context.sync_coordinator.reset();
    }
};

//! An orphan block: its parent is a hash neither the chainstate nor the headers manager holds.
CBlock PgOrphanBlock(uint8_t parentFill, uint32_t nonce) {
    CBlockIndex fakeParent;
    uint256 fakeParentHash;
    std::memset(fakeParentHash.data, parentFill, 32);
    fakeParent.phashBlock = fakeParentHash;
    fakeParent.nHeight = 1;
    fakeParent.nTime = 1700000000;
    return MakeChildBlock(&fakeParent, {MakeCoinbaseLikeTx(0x61), MakeInputlessTx(0x62)}, nonce);
}

//! Chain at height 1: one block delivered and connected. Returns the block.
CBlock PgChainOfOne(PnbHarness& h, uint32_t nonce) {
    TwinPair tp = MakeTwinPair(h.pGenesis, nonce);
    h.SeedHeader(tp.B, 1);
    BOOST_REQUIRE(h.Deliver(tp.B) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 1);
    return tp.B;
}

}  // namespace

// U-3 (P2 on the orphan-block path): a request to P1 is outstanding and 10 s old; an unknown-parent block from P2 is
// still asked and its parent recorded. (RecordForkBlock's counter is process-wide and decays on a timer, so it is not
// asserted here; see fork_cancel_work_gate_tests.cpp.)
BOOST_AUTO_TEST_CASE(pollgap_u3_orphan_block_from_another_peer_is_asked_while_a_request_is_outstanding) {
    PnbHarness h("pg-u3", IdentityMode::HeadersManagerBelowCheckpoint);
    h.ctx.orphan_manager = std::make_unique<COrphanManager>();
    PgSyncInstall sync(h, true);
    GetHeadersRecorder rec;
    const int p1 = h.AddPeer();
    const int p2 = h.AddPeer(0x0A010205);
    PollGapTestAccess::SeedOutstandingRequest(*h.ctx.headers_manager, p1, 10);
    CBlock o = PgOrphanBlock(0x5C, 9101);
    const BlockProcessResult r = h.Deliver(o, nullptr, p2);
    BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ORPHAN, "premise: the block arrives as an orphan (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(rec.CountTo(p2) == 1,
        "U-3: one GETHEADERS to P2 although a request to P1 is outstanding (sent to P2: " << rec.CountTo(p2) << ")");
    BOOST_CHECK_MESSAGE(PollGapTestAccess::IsParentPending(*h.ctx.headers_manager, o.hashPrevBlock),
        "U-3: the unknown parent is recorded for the request");
}

// U-3 repeated orphan: three unknown-parent blocks from P2 at t, t+35 s, t+70 s ask once.
BOOST_AUTO_TEST_CASE(pollgap_u3_repeated_orphan_blocks_from_one_peer_ask_once) {
    PnbHarness h("pg-u3r", IdentityMode::HeadersManagerBelowCheckpoint);
    h.ctx.orphan_manager = std::make_unique<COrphanManager>();
    PgSyncInstall sync(h, true);
    GetHeadersRecorder rec;
    const int p2 = h.AddPeer(0x0A010205);
    for (int k = 0; k < 3; ++k) {
        if (k > 0) PollGapTestAccess::AgeRequests(*h.ctx.headers_manager, 35);   // each later block arrives 35 s on
        CBlock o = PgOrphanBlock(0x5C, 9200 + k);
        BOOST_REQUIRE(h.Deliver(o, nullptr, p2) == BlockProcessResult::ORPHAN);
    }
    BOOST_CHECK_MESSAGE(rec.CountTo(p2) == 1,
        "U-3 repeated: three blocks 35 s apart from P2 ask once (sent to P2: " << rec.CountTo(p2) << ")");
}

namespace {
//! Captures std::cout (verbose lines) for one scope.
struct PgCoutCapture {
    std::ostringstream os;
    std::streambuf* orig;
    bool prevVerbose;
    PgCoutCapture() : orig(std::cout.rdbuf(os.rdbuf())), prevVerbose(g_verbose.exchange(true)) {}
    ~PgCoutCapture() { std::cout.rdbuf(orig); g_verbose.store(prevVerbose); }
    size_t Count(const char* needle) const {
        size_t n = 0, pos = 0;
        const std::string s = os.str();
        while ((pos = s.find(needle, pos)) != std::string::npos) { ++n; pos += std::strlen(needle); }
        return n;
    }
};
}  // namespace

// U-3 companions (GREEN): the same block from P1 (its request outstanding) asks nobody and records nothing and prints
// the outstanding-request line once; not synced -> no request and NO outstanding-request line; no coordinator -> the
// request is sent (the `!sync_coordinator ||` disjunct, m39).
BOOST_AUTO_TEST_CASE(pollgap_u3_companions_same_peer_not_synced_and_no_coordinator) {
    {
        PnbHarness h("pg-u3c1", IdentityMode::HeadersManagerBelowCheckpoint);
        h.ctx.orphan_manager = std::make_unique<COrphanManager>();
        PgSyncInstall sync(h, true);
        GetHeadersRecorder rec;
        const int p1 = h.AddPeer();
        PollGapTestAccess::SeedOutstandingRequest(*h.ctx.headers_manager, p1, 10);
        CBlock o = PgOrphanBlock(0x5C, 9301);
        PgCoutCapture cap;
        BOOST_REQUIRE(h.Deliver(o, nullptr, p1) == BlockProcessResult::ORPHAN);
        BOOST_CHECK_MESSAGE(rec.CountTo(p1) == 0, "U-3: the same block from P1 asks nobody");
        BOOST_CHECK_MESSAGE(!PollGapTestAccess::IsParentPending(*h.ctx.headers_manager, o.hashPrevBlock), "U-3: nothing recorded");
        BOOST_CHECK_MESSAGE(cap.Count("not queued") == 1, "U-3: the outstanding-request line is printed once (got " << cap.Count("not queued") << ")");
    }
    {
        PnbHarness h("pg-u3c2", IdentityMode::HeadersManagerBelowCheckpoint);
        h.ctx.orphan_manager = std::make_unique<COrphanManager>();
        PgSyncInstall sync(h, false);
        GetHeadersRecorder rec;
        const int p2 = h.AddPeer(0x0A010205);
        CBlock o = PgOrphanBlock(0x5C, 9302);
        PgCoutCapture cap;
        BOOST_REQUIRE(h.Deliver(o, nullptr, p2) == BlockProcessResult::ORPHAN);
        BOOST_CHECK_MESSAGE(rec.CountTo(p2) == 0, "U-3 not synced: no request");
        BOOST_CHECK_MESSAGE(cap.Count("not queued") == 0, "U-3 not synced: no outstanding-request line");
        BOOST_CHECK_MESSAGE(!PollGapTestAccess::IsParentPending(*h.ctx.headers_manager, o.hashPrevBlock), "U-3 not synced: nothing recorded");
    }
    {
        PnbHarness h("pg-u3c3", IdentityMode::HeadersManagerBelowCheckpoint);
        h.ctx.orphan_manager = std::make_unique<COrphanManager>();
        g_node_context.sync_coordinator.reset();
        GetHeadersRecorder rec;
        const int p2 = h.AddPeer(0x0A010205);
        CBlock o = PgOrphanBlock(0x5C, 9303);
        BOOST_REQUIRE(h.Deliver(o, nullptr, p2) == BlockProcessResult::ORPHAN);
        BOOST_CHECK_MESSAGE(rec.CountTo(p2) == 1, "U-3 no coordinator: the request is sent (sent " << rec.CountTo(p2) << ")");
    }
}

// U-3 fork score (m25): the per-peer fork score is taken once per QUEUED request. Twelve unknown-parent blocks from P2
// inside the limiter window ask once, so the tracker holds one count for P2 and no penalty is applied (the threshold
// is 10; recording every announcement would reach it).
BOOST_AUTO_TEST_CASE(pollgap_u3_a_run_of_orphan_blocks_from_one_peer_takes_one_fork_score) {
    PnbHarness h("pg-u3f", IdentityMode::HeadersManagerBelowCheckpoint);
    h.ctx.orphan_manager = std::make_unique<COrphanManager>();
    PgSyncInstall sync(h, true);
    GetHeadersRecorder rec;
    const int p2 = h.AddPeer(0x0A010205);
    for (int k = 0; k < 12; ++k) {
        CBlock o = PgOrphanBlock(0x5C, 9400 + k);
        BOOST_REQUIRE(h.Deliver(o, nullptr, p2) == BlockProcessResult::ORPHAN);
    }
    BOOST_CHECK_MESSAGE(rec.CountTo(p2) == 1, "U-3 fork score: twelve blocks ask once (sent " << rec.CountTo(p2) << ")");
    BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetMisbehaviorScore(p2) == 0,
        "U-3 fork score: no fork penalty after one queued request (score " << h.ctx.peer_manager->GetMisbehaviorScore(p2) << ")");
}

namespace {
//! The stale-tip arm: chain at h = 1, header == chain, two handshaken peers at the chain height.
struct PgStaleRig {
    PnbHarness h;
    CBlock b1;
    std::unique_ptr<IbdRig> rig;
    GetHeadersRecorder rec;
    explicit PgStaleRig(const char* tag, int peers = 2) : h(tag, IdentityMode::HeadersManagerBelowCheckpoint) {
        PeerDownloadClockTestMode::Enable();
        b1 = PgChainOfOne(h, 9301);
        rig = std::make_unique<IbdRig>(h, /*headerPeerHeight=*/1, /*blocksPeerHeight=*/peers > 1 ? 1 : 0);
        rig->SeedHeaders({b1}, 1);
        // As the verack handler does: the peers are handshaken in the peer manager's records; the node is synced, so
        // the synced-transition pass (P3) does not fire on the first tick and add requests of its own.
        h.ctx.peer_manager->OnPeerHandshakeComplete(IbdRig::kHdrPeer, 1, false);
        if (peers > 1) h.ctx.peer_manager->OnPeerHandshakeComplete(IbdRig::kBlkPeer, 1, false);
        PollGapTestAccess::SetSynced(*rig->coord, true);
        h.ctx.download_clock->FreezeForTest();
    }
    void AdvanceSecs(long long s) {
        BOOST_REQUIRE(h.ctx.download_clock->AdvanceForTest(std::chrono::seconds(s)));
    }
    long long StaleSecs() const { return 3LL * Dilithion::g_chainParams->blockTime + 1; }
};
}  // namespace

// U-5 (P5): header == chain, two handshaken peers, no tip change for 3 x blockTime + 1 s: one Tick asks the lowest-id
// peer, from the best header's parent.
BOOST_AUTO_TEST_CASE(pollgap_u5_a_stalled_tip_asks_a_peer_for_headers) {
    PgStaleRig g("pg-u5");
    g.rig->Tick();                    // the first tick stamps the tip
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1, "U-5: exactly one GETHEADERS after the stale window (got " << g.rec.Count() << ")");
    if (g.rec.Count() == 1) {
        BOOST_CHECK_MESSAGE(g.rec.sent[0].first == IbdRig::kHdrPeer, "U-5: the request goes to the lowest-id peer");
        BOOST_CHECK_MESSAGE(g.rec.sent[0].second == g.b1.hashPrevBlock, "U-5: the locator starts at the best header's parent");
    }
}

// U-5 (headers ahead): a header stored above the chain whose block no peer serves; the blocks-sync peer is in cooldown,
// so nothing useful is in flight; the window elapsed -> one request on the IBD branch.
BOOST_AUTO_TEST_CASE(pollgap_u5_headers_ahead_with_nothing_usefully_in_flight_asks_a_peer) {
    PgStaleRig g("pg-u5ha", /*peers=*/1);
    g.rig->AppendHeader();            // header h+1, no block
    PollGapTestAccess::StrikePeer(*g.rig->coord, IbdRig::kHdrPeer, 3600);
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    PollGapTestAccess::StrikePeer(*g.rig->coord, IbdRig::kHdrPeer, 3600);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1,
        "U-5 headers ahead: one GETHEADERS on the IBD branch after the stale window (got " << g.rec.Count() << ")");
}

// U-5 (headers ahead, main IBD path, m32a): as above, but the real-time attempt backoff is reset so the second Tick
// reaches DownloadBlocks and the P5 call at the end of the IBD branch (the case above reaches the backoff return).
BOOST_AUTO_TEST_CASE(pollgap_u5_headers_ahead_reaches_the_request_on_the_main_ibd_path) {
    PgStaleRig g("pg-u5hm", /*peers=*/1);
    g.rig->AppendHeader();
    PollGapTestAccess::StrikePeer(*g.rig->coord, IbdRig::kHdrPeer, 3600);
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    PollGapTestAccess::StrikePeer(*g.rig->coord, IbdRig::kHdrPeer, 3600);
    PollGapTestAccess::ResetIbdAttemptClock(*g.rig->coord);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1,
        "U-5 headers ahead, main path: one GETHEADERS after the stale window (got " << g.rec.Count() << ")");
}

// ----- U-5 companions (GREEN once P5 is in; each case independent) -----

// The records do not gate the request: peer 71 recorded AT our height, peer 72 recorded behind (A-3: this shows that the
// 1/1 records of the first case drive the same branch; P5 reads no peer height, only the handshake and the limiter).
BOOST_AUTO_TEST_CASE(pollgap_u5_peer_records_at_and_below_the_chain_height_do_not_gate_the_request) {
    PgStaleRig g("pg-u5rec");
    g.h.ctx.peer_manager->GetPeer(IbdRig::kHdrPeer)->best_known_height = 1;   // at our height
    g.h.ctx.peer_manager->GetPeer(IbdRig::kBlkPeer)->best_known_height = 0;   // behind (falls back to its start height)
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    PgCoutCapture cap;
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1 && g.rec.CountTo(IbdRig::kHdrPeer) == 1,
        "U-5 records: one request to the lowest-id peer (sent " << g.rec.Count() << ")");
    BOOST_CHECK_MESSAGE(cap.Count("[IBD] Stale tip: no block connected for") == 1, "U-5: the Stale tip line is printed once");
    BOOST_CHECK_MESSAGE(cap.Count("requesting headers from peer 71") == 1, "U-5: the line names the peer");
}

// Before the window: nothing. A tick right after the stamp, and one a second before the window ends.
BOOST_AUTO_TEST_CASE(pollgap_u5_no_request_before_the_window) {
    PgStaleRig g("pg-u5early");
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs() - 3);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 0, "U-5: nothing is asked before 3 x blockTime (sent " << g.rec.Count() << ")");
}

// Cadence: a second tick 1 s later asks nobody (the first peer's entry is fresh; the cadence stamp holds the second
// peer back).
BOOST_AUTO_TEST_CASE(pollgap_u5_cadence_one_request_per_45_seconds) {
    PgStaleRig g("pg-u5cad");
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_REQUIRE_EQUAL(g.rec.Count(), 1u);
    g.AdvanceSecs(1);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1, "U-5 cadence: no second request 1 s later (sent " << g.rec.Count() << ")");
    BOOST_CHECK_MESSAGE(PollGapTestAccess::HasStaleRequest(*g.rig->coord), "U-5 cadence: the request was stamped");
}

// Rotation: the first peer's entry cleared, 45 s later the request goes to the OTHER peer (m13: cursor assignment).
BOOST_AUTO_TEST_CASE(pollgap_u5_rotation_asks_the_other_peer_next) {
    PgStaleRig g("pg-u5rot");
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_REQUIRE_EQUAL(g.rec.Count(), 1u);
    PollGapTestAccess::ClearEntry(*g.h.ctx.headers_manager, IbdRig::kHdrPeer);
    g.AdvanceSecs(45);
    g.rig->Tick();
    BOOST_REQUIRE_MESSAGE(g.rec.Count() == 2, "U-5 rotation: a second request after 45 s (sent " << g.rec.Count() << ")");
    BOOST_CHECK_MESSAGE(g.rec.sent[1].first == IbdRig::kBlkPeer, "U-5 rotation: it goes to the other peer (got " << g.rec.sent[1].first << ")");
    BOOST_CHECK_MESSAGE(PollGapTestAccess::StaleCursor(*g.rig->coord) == IbdRig::kBlkPeer, "U-5 rotation: the cursor is the peer asked");
}

// Reset (m10): a tip change restarts the window; with the cadence elapsed and a peer eligible, nothing is asked until the
// window has run again.
BOOST_AUTO_TEST_CASE(pollgap_u5_a_tip_change_restarts_the_window) {
    PgStaleRig g("pg-u5reset");
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_REQUIRE_EQUAL(g.rec.Count(), 1u);
    PollGapTestAccess::ClearEntry(*g.h.ctx.headers_manager, IbdRig::kHdrPeer);
    TwinPair tp = MakeTwinPair(g_chainstate.GetTip(), 9302);
    g.h.SeedHeader(tp.B, 2);
    BOOST_REQUIRE(g.h.Deliver(tp.B) == BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 2);
    g.AdvanceSecs(46);                // cadence elapsed; the old stamp is far past the window
    g.rig->Tick();                    // the tick restamps the tip
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1, "U-5 reset: nothing asked right after a tip change (sent " << g.rec.Count() << ")");
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 2, "U-5 reset: asked again once the window has run again (sent " << g.rec.Count() << ")");
}

// In flight (m8): one block in flight, window and cadence elapsed, both peers eligible -> nothing.
BOOST_AUTO_TEST_CASE(pollgap_u5_a_block_in_flight_holds_the_request_back) {
    PgStaleRig g("pg-u5fly");
    g.rig->Tick();
    uint256 hh;
    std::memset(hh.data, 0x77, 32);
    BOOST_REQUIRE(g_node_context.block_tracker->AddBlock(5, hh, IbdRig::kHdrPeer));
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    const size_t sent = g.rec.Count();
    g_node_context.block_tracker->WithdrawAll(IbdRig::kHdrPeer);
    BOOST_CHECK_MESSAGE(sent == 0, "U-5 in flight: nothing asked while a block is in flight (sent " << sent << ")");
}

// All limited (m24): both peers have a fresh request outstanding -> nobody asked AND the cadence is not stamped, so the
// next tick after one entry clears sends without waiting 45 s.
BOOST_AUTO_TEST_CASE(pollgap_u5_all_peers_limited_asks_nobody_and_does_not_stamp_the_cadence) {
    PgStaleRig g("pg-u5lim");
    g.rig->Tick();
    PollGapTestAccess::SeedOutstandingRequest(*g.h.ctx.headers_manager, IbdRig::kHdrPeer, 10);
    PollGapTestAccess::SeedOutstandingRequest(*g.h.ctx.headers_manager, IbdRig::kBlkPeer, 10);
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 0, "U-5 limited: nobody asked (sent " << g.rec.Count() << ")");
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasStaleRequest(*g.rig->coord), "U-5 limited: the cadence is not stamped");
    PollGapTestAccess::ClearEntry(*g.h.ctx.headers_manager, IbdRig::kBlkPeer);
    g.AdvanceSecs(2);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1 && g.rec.CountTo(IbdRig::kBlkPeer) == 1,
        "U-5 limited: the next tick after an entry clears asks that peer (sent " << g.rec.Count() << ")");
}

// Refused push (GREEN-only): the hook refuses the first peer; the request goes to the second in the same tick, the
// cursor is the second peer, and the cadence is stamped once.
BOOST_AUTO_TEST_CASE(pollgap_u5_a_refused_push_falls_through_to_the_next_peer) {
    PgStaleRig g("pg-u5ref");
    g.rec.refuse.push_back(IbdRig::kHdrPeer);
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 1 && g.rec.CountTo(IbdRig::kBlkPeer) == 1,
        "U-5 refused: the second peer is asked in the same tick (sent " << g.rec.Count() << ")");
    BOOST_CHECK_MESSAGE(PollGapTestAccess::StaleCursor(*g.rig->coord) == IbdRig::kBlkPeer, "U-5 refused: the cursor is the second peer");
    BOOST_CHECK_MESSAGE(PollGapTestAccess::HasStaleRequest(*g.rig->coord), "U-5 refused: the cadence is stamped");
    BOOST_CHECK_MESSAGE(!PollGapTestAccess::HasEntry(*g.h.ctx.headers_manager, IbdRig::kHdrPeer), "U-5 refused: the refused peer keeps no entry");
}

namespace {
//! Extra handshaken peers for the stale-tip rotation tests (the rig's own two are inbound, ids 71 and 72).
struct PgStaleExtraPeers {
    PgStaleRig& g;
    std::vector<std::pair<int, std::unique_ptr<CNode>>> nodes;
    explicit PgStaleExtraPeers(PgStaleRig& rig) : g(rig) {}
    void Add(int id, uint32_t ipv4, bool inbound) {
        nodes.emplace_back(id, g.rig->Connect(id, ipv4, 1, inbound));
        g.h.ctx.peer_manager->OnPeerHandshakeComplete(id, 1, false);
    }
    void Remove(int id) { g.h.ctx.peer_manager->RemoveNode(id); }
    ~PgStaleExtraPeers() { for (auto& n : nodes) g.h.ctx.peer_manager->RemoveNode(n.first); }
};
//! The first stale-tip request: the tip is stamped, the window runs, one tick. Returns the peer asked (-1: none).
int PgFirstStaleAsk(PgStaleRig& g) {
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    return g.rec.Count() == 1 ? g.rec.sent.back().first : -1;
}
//! A later round: every entry cleared (so the limiter does not refuse), the 45 s cadence elapsed, one tick.
int PgNextStaleAsk(PgStaleRig& g) {
    for (int id : {71, 72, 80, 82}) PollGapTestAccess::ClearEntry(*g.h.ctx.headers_manager, id);
    const size_t before = g.rec.Count();
    g.AdvanceSecs(45);
    g.rig->Tick();
    return g.rec.Count() == before + 1 ? g.rec.sent.back().first : -1;
}
}  // namespace

// D4-2: outbound peers are asked first (each group by NodeId), then the inbound ones, then the cycle wraps to the first
// outbound peer. Peers 80 and 82 are outbound and have HIGHER ids than the inbound 71 and 72.
BOOST_AUTO_TEST_CASE(pollgap_d42_outbound_peers_are_asked_before_inbound_ones) {
    PgStaleRig g("pg-d42a");
    PgStaleExtraPeers ex(g);
    ex.Add(80, 0x0A010210, false);
    ex.Add(82, 0x0A010211, false);
    std::vector<int> asked;
    asked.push_back(PgFirstStaleAsk(g));
    for (int k = 0; k < 4; ++k) asked.push_back(PgNextStaleAsk(g));
    const std::vector<int> want{80, 82, 71, 72, 80};
    BOOST_CHECK_MESSAGE(asked == want,
        "D4-2: the order is outbound 80, 82, then inbound 71, 72, then 80 again (got " << asked[0] << " " << asked[1] << " "
            << asked[2] << " " << asked[3] << " " << asked[4] << ")");
}

// D4-2: a cursor peer that has left, in each group. The next peer is the first key strictly greater than the cursor.
BOOST_AUTO_TEST_CASE(pollgap_d42_a_departed_cursor_peer_in_each_group) {
    PgStaleRig g("pg-d42b");
    PgStaleExtraPeers ex(g);
    ex.Add(80, 0x0A010210, false);
    ex.Add(82, 0x0A010211, false);
    BOOST_REQUIRE_EQUAL(PgFirstStaleAsk(g), 80);
    ex.Remove(80);                                           // the outbound cursor peer leaves; another outbound is ahead
    BOOST_CHECK_MESSAGE(PgNextStaleAsk(g) == 82, "D4-2: after outbound 80 left the next is outbound 82");
    ex.Remove(82);                                           // the last outbound peer leaves while it is the cursor
    BOOST_CHECK_MESSAGE(PgNextStaleAsk(g) == 71, "D4-2: after the last outbound peer left the next is inbound 71");
    ex.Remove(71);                                           // an inbound cursor peer leaves; another inbound is ahead
    BOOST_CHECK_MESSAGE(PgNextStaleAsk(g) == 72, "D4-2: after inbound 71 left the next is inbound 72");
}

// D4-2: the last inbound peer leaves while it is the cursor; the cycle wraps to the first outbound peer.
BOOST_AUTO_TEST_CASE(pollgap_d42_a_departed_last_inbound_cursor_wraps_to_the_first_outbound) {
    PgStaleRig g("pg-d42c");
    PgStaleExtraPeers ex(g);
    ex.Add(80, 0x0A010210, false);
    ex.Add(82, 0x0A010211, false);
    BOOST_REQUIRE_EQUAL(PgFirstStaleAsk(g), 80);
    BOOST_REQUIRE_EQUAL(PgNextStaleAsk(g), 82);
    BOOST_REQUIRE_EQUAL(PgNextStaleAsk(g), 71);
    BOOST_REQUIRE_EQUAL(PgNextStaleAsk(g), 72);
    ex.Remove(72);
    BOOST_CHECK_MESSAGE(PgNextStaleAsk(g) == 80, "D4-2: with inbound 72 gone the cycle wraps to outbound 80");
}

// D4-2: a tip change returns the cursor to its start value, so the next stale episode begins with the outbound peers.
BOOST_AUTO_TEST_CASE(pollgap_d42_a_tip_change_restarts_the_rotation_with_the_outbound_peers) {
    PgStaleRig g("pg-d42d");
    PgStaleExtraPeers ex(g);
    ex.Add(80, 0x0A010210, false);
    ex.Add(82, 0x0A010211, false);
    BOOST_REQUIRE_EQUAL(PgFirstStaleAsk(g), 80);
    BOOST_REQUIRE_EQUAL(PgNextStaleAsk(g), 82);
    BOOST_REQUIRE_EQUAL(PollGapTestAccess::StaleCursor(*g.rig->coord), 82);
    for (int id : {71, 72, 80, 82}) PollGapTestAccess::ClearEntry(*g.h.ctx.headers_manager, id);
    TwinPair tp = MakeTwinPair(g_chainstate.GetTip(), 9302);
    g.h.SeedHeader(tp.B, 2);
    BOOST_REQUIRE(g.h.Deliver(tp.B) == BlockProcessResult::ACCEPTED);
    g.AdvanceSecs(46);
    g.rig->Tick();                                           // the tick restamps the tip and resets the cursor
    BOOST_CHECK_MESSAGE(PollGapTestAccess::StaleCursor(*g.rig->coord) == -1 && !PollGapTestAccess::StaleCursorInbound(*g.rig->coord),
        "D4-2: the cursor is back at its start value after a tip change (got " << PollGapTestAccess::StaleCursor(*g.rig->coord) << ")");
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 3 && g.rec.sent.back().first == 80,
        "D4-2: the next episode asks outbound 80 first, not inbound 71 (sent " << g.rec.Count() << ", last to "
            << (g.rec.sent.empty() ? -1 : g.rec.sent.back().first) << ")");
}

// Zero peers: nothing, and nothing breaks.
BOOST_AUTO_TEST_CASE(pollgap_u5_with_no_peer_nothing_is_asked) {
    PgStaleRig g("pg-u5none", /*peers=*/1);
    g.rig->Tick();
    g.h.ctx.peer_manager->RemoveNode(IbdRig::kHdrPeer);
    g.AdvanceSecs(g.StaleSecs());
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 0, "U-5 no peer: nothing sent (sent " << g.rec.Count() << ")");
}

// Gate (Q-1) and genesis locator (m38): the coordinator is NOT synced, header == chain == 0, one handshaken peer whose
// VERSION height is 0, the window elapsed -> one request; the best header has no parent, so the locator is the ordinary
// one from the tip (genesis).
BOOST_AUTO_TEST_CASE(pollgap_u5_gate_is_the_handshake_not_the_synced_flag_genesis_locator) {
    PnbHarness h("pg-u5gen", IdentityMode::HeadersManagerBelowCheckpoint);
    PeerDownloadClockTestMode::Enable();
    GetHeadersRecorder rec;
    IbdRig rig(h, /*headerPeerHeight=*/0, /*blocksPeerHeight=*/0);
    h.ctx.peer_manager->OnPeerHandshakeComplete(IbdRig::kHdrPeer, 0, false);
    h.ctx.download_clock->FreezeForTest();
    BOOST_REQUIRE_EQUAL(h.ctx.headers_manager->GetBestHeight(), 0);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 0);
    rig.Tick();
    BOOST_REQUIRE_MESSAGE(!rig.coord->IsSynced(), "premise: not synced at genesis with a peer at height 0");
    BOOST_REQUIRE(h.ctx.download_clock->AdvanceForTest(std::chrono::seconds(3LL * Dilithion::g_chainParams->blockTime + 1)));
    rig.Tick();
    BOOST_REQUIRE_MESSAGE(rec.Count() == 1, "U-5 gate: one request at genesis (sent " << rec.Count() << ")");
    if (rec.Count() == 1) {
        BOOST_CHECK_MESSAGE(rec.sent[0].first == IbdRig::kHdrPeer, "U-5 gate: the request goes to the handshaken peer");
        BOOST_CHECK_MESSAGE(rec.sent[0].second == h.pGenesis->GetBlockHash(),
            "U-5 gate: the locator is the ordinary one from the tip (genesis)");
    }
}

// Genesis fallback (m38, independent case): the best header has no stored entry, so there is no parent to start from; the
// request still goes out, with the ordinary locator from the tip (genesis).
BOOST_AUTO_TEST_CASE(pollgap_u5_best_header_without_a_parent_falls_back_to_the_ordinary_locator) {
    PnbHarness h("pg-u5fb", IdentityMode::HeadersManagerBelowCheckpoint);
    PeerDownloadClockTestMode::Enable();
    GetHeadersRecorder rec;
    IbdRig rig(h, /*headerPeerHeight=*/0, /*blocksPeerHeight=*/0);
    h.ctx.peer_manager->OnPeerHandshakeComplete(IbdRig::kHdrPeer, 0, false);
    PollGapTestAccess::SetBestHeaderHashUnknown(*h.ctx.headers_manager);
    BOOST_REQUIRE(h.ctx.headers_manager->MaybeSendGetHeadersFromBestParent(IbdRig::kHdrPeer));
    BOOST_REQUIRE_EQUAL(rec.Count(), 1u);
    BOOST_CHECK_MESSAGE(rec.sent[0].second == h.pGenesis->GetBlockHash(),
        "U-5 fallback: the locator is the ordinary one from the tip (genesis)");
}

// IBD branch, healthy fetch (m37): headers ahead, the blocks-sync peer is set and not struck, nothing owed is aged ->
// the fetch counts as progress and nothing is asked.
BOOST_AUTO_TEST_CASE(pollgap_u5_ibd_branch_healthy_fetch_asks_nobody) {
    PgStaleRig g("pg-u5hf", /*peers=*/2);
    g.rig->AppendHeader();
    PollGapTestAccess::SetBlocksSyncPeer(*g.rig->coord, IbdRig::kBlkPeer);
    BOOST_REQUIRE_MESSAGE(!PollGapTestAccess::NothingUsefullyInFlight(*g.rig->coord, 1),
        "premise: a set, unstruck blocks-sync peer with nothing owed is not idle");
    g.rig->Tick();
    g.AdvanceSecs(g.StaleSecs());
    PollGapTestAccess::SetBlocksSyncPeer(*g.rig->coord, IbdRig::kBlkPeer);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.rec.Count() == 0, "U-5 healthy fetch: nothing asked on the IBD branch (sent " << g.rec.Count() << ")");
}

// The regtest mute flag (U-8, broadcaster half): while set, all three BroadcastBlock overloads queue nothing; the
// control shows each overload does refuse or queue differently when it is off.
BOOST_AUTO_TEST_CASE(pollgap_mute_flag_silences_all_three_block_broadcast_overloads) {
    struct Reset { ~Reset() { CAsyncBroadcaster::SetRegtestMuteBlockAnnounce(false); } } reset;
    CAsyncBroadcaster b(nullptr);
    uint256 hash;
    std::memset(hash.data, 0x33, 32);
    CBlockHeader hdr;
    CBlock blk;
    const std::vector<int> peers{1, 2};
    CAsyncBroadcaster::SetRegtestMuteBlockAnnounce(false);
    {
        std::ostringstream sink;
        std::streambuf* old = std::cerr.rdbuf(sink.rdbuf());
        const bool c1 = b.BroadcastBlock(hash, peers);
        const bool c2 = b.BroadcastBlock(hash, hdr, peers);
        const bool c3 = b.BroadcastBlock(hash, blk, peers);
        std::cerr.rdbuf(old);
        BOOST_CHECK_MESSAGE(!c1 && !c2 && !c3, "mute control: with no connection manager or processor each overload returns false");
    }
    CAsyncBroadcaster::SetRegtestMuteBlockAnnounce(true);
    BOOST_CHECK_MESSAGE(b.BroadcastBlock(hash, peers), "mute: the INV overload returns without queueing");
    BOOST_CHECK_MESSAGE(b.BroadcastBlock(hash, hdr, peers), "mute: the headers overload returns without queueing");
    BOOST_CHECK_MESSAGE(b.BroadcastBlock(hash, blk, peers), "mute: the compact-block overload returns without queueing");
    BOOST_CHECK_MESSAGE(b.GetStats().total_queued == 0, "mute: nothing was queued");
}

namespace {
//! The block-peer fallback arm: chain h = 1, one header stored at h + 1, peers 71 and 72 at record h.
struct PgFallbackRig {
    PnbHarness h;
    std::unique_ptr<IbdRig> rig;
    PgFallbackRig(const char* tag) : h(tag, IdentityMode::HeadersManagerBelowCheckpoint) {
        PeerDownloadClockTestMode::Enable();
        CBlock b1 = PgChainOfOne(h, 9401);
        rig = std::make_unique<IbdRig>(h, 1, 1);
        rig->SeedHeaders({b1}, 1);
        rig->AppendHeader();
        h.ctx.download_clock->FreezeForTest();
        // The block peer is read at the GETDATA moment: the send to the socketless connman fails and the tick then
        // resets the selection, so the value after the tick no longer names the peer that was chosen.
        rig->coord->SetSendObserverForTest([this]() {
            sel = PollGapTestAccess::BlocksSyncPeer(*rig->coord);
            assumed_at_send = PollGapTestAccess::AssumedHeight(*rig->coord);
            stalls_at_send = PollGapTestAccess::ConsecutiveCapacityStalls(*rig->coord);
        });
    }
    int sel{-1};
    int assumed_at_send{-1};
    int stalls_at_send{-1};
    //! The tick send fails (the rig connman holds no node), which resets the selection; a later tick that should
    //! start from a kept selection has it re-established through the access struct, as a delivered send leaves it.
    void KeepSelection(int peer, int assumed) {
        PollGapTestAccess::SetBlocksSyncPeer(coord(), peer);
        PollGapTestAccess::SetAssumedHeight(coord(), assumed);
        sel = -1; assumed_at_send = -1; stalls_at_send = -1;
    }
    int Record(int peer) { return h.ctx.peer_manager->GetPeer(peer)->best_known_height; }
    CIbdCoordinator& coord() { return *rig->coord; }
};
}  // namespace

// U-11(a): the headers-sync peer is struck; the fallback picks the other peer and writes no height into either record.
BOOST_AUTO_TEST_CASE(pollgap_u11a_struck_headers_peer_is_not_the_block_peer) {
    PgFallbackRig g("pg-u11a");
    PollGapTestAccess::SetHeadersSyncPeer(g.coord(), IbdRig::kHdrPeer);
    PollGapTestAccess::StrikePeer(g.coord(), IbdRig::kHdrPeer, 3600);
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.sel == IbdRig::kBlkPeer,
        "U-11(a): the block peer is the unstruck peer 72 (got " << g.sel << ")");
    BOOST_CHECK_MESSAGE(g.Record(IbdRig::kHdrPeer) == 1, "U-11(a): peer 71's record is unchanged (got " << g.Record(IbdRig::kHdrPeer) << ")");
    BOOST_CHECK_MESSAGE(g.Record(IbdRig::kBlkPeer) == 1, "U-11(a): peer 72's record is unchanged (got " << g.Record(IbdRig::kBlkPeer) << ")");
}

// U-11(a'): the fallback does not write our own header height into the chosen peer's record.
BOOST_AUTO_TEST_CASE(pollgap_u11a_prime_fallback_does_not_write_the_header_height_into_a_peer_record) {
    PgFallbackRig g("pg-u11ap");
    PollGapTestAccess::SetHeadersSyncPeer(g.coord(), IbdRig::kHdrPeer);
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
    g.rig->Tick();
    BOOST_REQUIRE_MESSAGE(g.sel != -1, "premise: the fallback selected a block peer");
    BOOST_CHECK_MESSAGE(g.sel == IbdRig::kHdrPeer, "U-11(a'): the headers-sync peer is tried first (got " << g.sel << ")");
    BOOST_CHECK_MESSAGE(g.Record(IbdRig::kHdrPeer) == 1 && g.Record(IbdRig::kBlkPeer) == 1,
        "U-11(a'): no peer record was raised to the header height (71: " << g.Record(IbdRig::kHdrPeer)
            << ", 72: " << g.Record(IbdRig::kBlkPeer) << ")");
    BOOST_CHECK_MESSAGE(g.assumed_at_send == g.rig->lastHeight,
        "U-11(a'): the height lives in the coordinator assumed height (got " << g.assumed_at_send << ", want "
            << g.rig->lastHeight << ")");
}

// U-11(d): rotation. Three peers; peer 1 struck -> 2; then peer 2 struck -> 3, not 1.
BOOST_AUTO_TEST_CASE(pollgap_u11d_the_fallback_rotates_through_every_peer) {
    PgFallbackRig g("pg-u11d");
    const int p3 = 73;
    auto n3 = g.rig->Connect(p3, 0x0A010206, 1);
    struct Rm { PnbHarness& h; int id; ~Rm() { h.ctx.peer_manager->RemoveNode(id); } } rm{g.h, p3};
    PollGapTestAccess::SetHeadersSyncPeer(g.coord(), IbdRig::kHdrPeer);
    PollGapTestAccess::StrikePeer(g.coord(), IbdRig::kHdrPeer, 3600);
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.sel == IbdRig::kBlkPeer,
        "U-11(d): the first selection skips the struck peer 71 (got " << g.sel << ")");
    PollGapTestAccess::StrikePeer(g.coord(), IbdRig::kBlkPeer, 3600);   // one cooldown slot: peer 71 is free again
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
    g.sel = -1;
    g.rig->TickWithNewHeader();
    BOOST_CHECK_MESSAGE(g.sel == p3,
        "U-11(d): after peer 72 is struck the selection picks peer 73, not peer 71 (got "
            << g.sel << ")");
}

// U-11(b): no thrash. The fallback pick carries its assumed height; the next tick keeps the peer (the reselect
// test reads max(record, assumed)), so the capacity-stall counter a reselection would zero is untouched.
BOOST_AUTO_TEST_CASE(pollgap_u11b_a_fallback_pick_is_kept_by_the_next_tick) {
    PgFallbackRig g("pg-u11b");
    PollGapTestAccess::SetHeadersSyncPeer(g.coord(), -1);
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
    g.rig->Tick();
    BOOST_REQUIRE_MESSAGE(g.sel == IbdRig::kHdrPeer && g.assumed_at_send == g.rig->lastHeight,
        "premise: the fallback picked peer 71 with the assumed height (got " << g.sel << ", " << g.assumed_at_send << ")");
    g.KeepSelection(g.sel, g.assumed_at_send);
    PollGapTestAccess::SetConsecutiveCapacityStalls(g.coord(), 3);
    g.rig->TickWithNewHeader();
    BOOST_CHECK_MESSAGE(g.sel == IbdRig::kHdrPeer, "U-11(b): the second tick keeps peer 71 (got " << g.sel << ")");
    BOOST_CHECK_MESSAGE(g.stalls_at_send == 3,
        "U-11(b): the capacity-stall counter is untouched, so the peer was not reselected (got " << g.stalls_at_send << ")");
}

// U-11(e): the assumed height is cleared when the peer goes (stage 1, no peer left to pick) and when a peer is
// chosen by record (stage 2, a stale assumed value going in).
BOOST_AUTO_TEST_CASE(pollgap_u11e_the_assumed_height_is_cleared) {
    {
        PgFallbackRig g("pg-u11e1");
        PollGapTestAccess::SetHeadersSyncPeer(g.coord(), -1);
        PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
        g.rig->Tick();
        BOOST_REQUIRE_MESSAGE(g.sel == IbdRig::kHdrPeer && g.assumed_at_send == g.rig->lastHeight,
            "premise: the fallback picked peer 71 with the assumed height (got " << g.sel << ", " << g.assumed_at_send << ")");
        g.KeepSelection(IbdRig::kHdrPeer, g.rig->lastHeight);
        // Both peers drop (their nodes stop being connected); FetchBlocks is called directly because the tick
        // returns before it when no peer is connected.
        g.rig->hdrNode->state.store(CNode::STATE_DISCONNECTED);
        g.rig->blkNode->state.store(CNode::STATE_DISCONNECTED);
        PollGapTestAccess::FetchBlocks(g.coord());
        BOOST_CHECK_MESSAGE(PollGapTestAccess::BlocksSyncPeer(g.coord()) == -1 && PollGapTestAccess::AssumedHeight(g.coord()) == 0,
            "U-11(e): after the disconnect the block peer is -1 and the assumed height 0 (got "
                << PollGapTestAccess::BlocksSyncPeer(g.coord()) << ", " << PollGapTestAccess::AssumedHeight(g.coord()) << ")");
    }
    {
        PgFallbackRig g("pg-u11e2");
        PollGapTestAccess::SetHeadersSyncPeer(g.coord(), -1);
        PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
        PollGapTestAccess::SetAssumedHeight(g.coord(), g.rig->lastHeight);   // a stale value from an earlier pick
        // Both peers announce the header height. The tick makes the higher of them the headers-sync peer, which the
        // first loop skips, so the other one is picked by record.
        g.h.ctx.peer_manager->GetPeer(IbdRig::kHdrPeer)->best_known_height = g.rig->lastHeight;
        g.h.ctx.peer_manager->GetPeer(IbdRig::kBlkPeer)->best_known_height = g.rig->lastHeight;
        g.rig->Tick();
        BOOST_CHECK_MESSAGE(g.sel != -1 && PollGapTestAccess::FallbackCursor(g.coord()) == -1,
            "U-11(e): a peer is picked by record, not by the fallback (got " << g.sel << ")");
        BOOST_CHECK_MESSAGE(g.assumed_at_send == 0,
            "U-11(e): the assumed height is zero for a pick by record (got " << g.assumed_at_send << ")");
    }
}

// U-11(f): a lone peer is still picked while struck (no sole-candidate starvation).
BOOST_AUTO_TEST_CASE(pollgap_u11f_a_lone_struck_peer_is_still_picked) {
    PgFallbackRig g("pg-u11f");
    g.h.ctx.peer_manager->RemoveNode(IbdRig::kBlkPeer);
    PollGapTestAccess::SetHeadersSyncPeer(g.coord(), IbdRig::kHdrPeer);
    PollGapTestAccess::StrikePeer(g.coord(), IbdRig::kHdrPeer, 3600);
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.sel == IbdRig::kHdrPeer,
        "U-11(f): the only connected peer is picked although struck, and the GETDATA is sent to it (got " << g.sel << ")");
}

// L-1: the better-peer switch is a pick by record, so it restarts the fallback rotation (P6(a): every pick by record
// resets the cursor). Peer 71 is the block peer and the cursor sits on it. Its record (3) is above the chain height
// (1), so the "too low, reselecting" arm is not the one taken; the headers are more than 10 above it (14 vs 3) and
// peer 72's record (10) is more than 5 above it, so the better-peer arm switches directly.
BOOST_AUTO_TEST_CASE(pollgap_l1_the_better_peer_switch_resets_the_fallback_cursor) {
    PgFallbackRig g("pg-l1");
    g.rig->AppendHeaders(12);
    g.h.ctx.peer_manager->GetPeer(IbdRig::kHdrPeer)->best_known_height = 3;
    g.h.ctx.peer_manager->GetPeer(IbdRig::kBlkPeer)->best_known_height = 10;
    PollGapTestAccess::SetHeadersSyncPeer(g.coord(), -1);
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), IbdRig::kHdrPeer);
    PollGapTestAccess::SetFallbackCursor(g.coord(), IbdRig::kHdrPeer);
    PollGapTestAccess::FetchBlocks(g.coord());
    BOOST_REQUIRE_MESSAGE(g.sel == IbdRig::kBlkPeer,
        "L-1 premise: the better-peer branch switched to peer 72 (got " << g.sel << ")");
    BOOST_CHECK_MESSAGE(PollGapTestAccess::FallbackCursor(g.coord()) == -1,
        "L-1: the cursor is back at its start value after a switch by record (got "
            << PollGapTestAccess::FallbackCursor(g.coord()) << ")");
}

// D5-8: the fallback asks only peers whose handshake completed (CNode::state, the single source of truth).
// Peer 73 is connected but has not completed its handshake; with 71 and 72 struck in turn it must not be picked.
BOOST_AUTO_TEST_CASE(pollgap_d58_the_fallback_skips_a_peer_whose_handshake_is_not_complete) {
    PgFallbackRig g("pg-d58");
    const int p3 = 73;
    auto n3 = g.rig->Connect(p3, 0x0A010206, 1);
    struct Rm { PnbHarness& h; int id; ~Rm() { h.ctx.peer_manager->RemoveNode(id); } } rm{g.h, p3};
    n3->state.store(CNode::STATE_CONNECTED);   // connected, VERSION/VERACK not finished
    BOOST_REQUIRE(n3->IsConnected() && !n3->IsHandshakeComplete());
    PollGapTestAccess::SetHeadersSyncPeer(g.coord(), IbdRig::kHdrPeer);
    PollGapTestAccess::StrikePeer(g.coord(), IbdRig::kHdrPeer, 3600);
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
    g.rig->Tick();
    BOOST_CHECK_MESSAGE(g.sel == IbdRig::kBlkPeer, "D5-8: the first pick is peer 72 (got " << g.sel << ")");
    PollGapTestAccess::StrikePeer(g.coord(), IbdRig::kBlkPeer, 3600);
    PollGapTestAccess::SetBlocksSyncPeer(g.coord(), -1);
    g.sel = -1;
    g.rig->TickWithNewHeader();
    BOOST_CHECK_MESSAGE(g.sel != p3,
        "D5-8: the peer without a completed handshake is not picked (got " << g.sel << ")");
    BOOST_CHECK_MESSAGE(g.sel == IbdRig::kHdrPeer,
        "D5-8: the rotation wraps to peer 71, whose cooldown slot is free again (got " << g.sel << ")");
}

// ===== POLLGAP D1-6: the INV-triggered header request goes through the per-peer limiter =====
// Each case runs on both paths of SyncHeadersFromPeer: the node synced (the simple request) and not synced (IBD tracking).
// D1-6: a second announcement from a peer whose request is outstanding is refused; the first is sent.
BOOST_AUTO_TEST_CASE(pollgap_d16_an_announcement_is_refused_while_that_peers_request_is_outstanding) {
    for (bool synced : {true, false}) {
        PnbHarness h("pg-d16a", IdentityMode::HeadersManagerBelowCheckpoint);
        PgSyncInstall sync(h, synced);
        GetHeadersRecorder rec;
        const int p1 = h.AddPeer();
        BOOST_CHECK_MESSAGE(h.ctx.headers_manager->RequestHeadersOnAnnouncement(p1, 2000),
            "D1-6 (synced=" << synced << "): the first announcement is asked");
        BOOST_CHECK_MESSAGE(!h.ctx.headers_manager->RequestHeadersOnAnnouncement(p1, 2000),
            "D1-6 (synced=" << synced << "): the second is refused while the first is outstanding");
        BOOST_CHECK_MESSAGE(rec.CountTo(p1) == 1,
            "D1-6 (synced=" << synced << "): one GETHEADERS reached the peer (sent " << rec.CountTo(p1) << ")");
    }
}

// D1-6: the request goes out again once the peer's entry is cleared (its reply was handled), and once the entry is
// older than 120 s; an entry that is 119 s old still refuses.
BOOST_AUTO_TEST_CASE(pollgap_d16_an_announcement_is_sent_after_the_clear_and_after_120_seconds) {
    for (bool synced : {true, false}) {
        PnbHarness h("pg-d16b", IdentityMode::HeadersManagerBelowCheckpoint);
        PgSyncInstall sync(h, synced);
        GetHeadersRecorder rec;
        CHeadersManager& hm = *h.ctx.headers_manager;
        const int p1 = h.AddPeer();
        BOOST_REQUIRE(hm.RequestHeadersOnAnnouncement(p1, 2000));
        PollGapTestAccess::ClearEntry(hm, p1);                       // an empty or connecting reply cleared it
        BOOST_CHECK_MESSAGE(hm.RequestHeadersOnAnnouncement(p1, 2000) && rec.CountTo(p1) == 2,
            "D1-6 (synced=" << synced << "): asked again after the clear (sent " << rec.CountTo(p1) << ")");
        PollGapTestAccess::SetEntryAgeMillis(hm, p1, 119000);
        BOOST_CHECK_MESSAGE(!hm.RequestHeadersOnAnnouncement(p1, 2000) && rec.CountTo(p1) == 2,
            "D1-6 (synced=" << synced << "): an entry 119 s old still refuses (sent " << rec.CountTo(p1) << ")");
        PollGapTestAccess::SetEntryAgeMillis(hm, p1, 121000);
        BOOST_CHECK_MESSAGE(hm.RequestHeadersOnAnnouncement(p1, 2000) && rec.CountTo(p1) == 3,
            "D1-6 (synced=" << synced << "): an entry older than 120 s is overwritten and asked (sent " << rec.CountTo(p1) << ")");
    }
}

// D1-6: another announcer is unaffected by the first peer's outstanding request, and a refused push leaves no entry.
BOOST_AUTO_TEST_CASE(pollgap_d16_a_second_announcer_is_unaffected_and_a_refused_push_leaves_no_entry) {
    for (bool synced : {true, false}) {
        PnbHarness h("pg-d16c", IdentityMode::HeadersManagerBelowCheckpoint);
        PgSyncInstall sync(h, synced);
        GetHeadersRecorder rec;
        CHeadersManager& hm = *h.ctx.headers_manager;
        const int p1 = h.AddPeer();
        const int p2 = h.AddPeer(0x0A010205);
        BOOST_REQUIRE(hm.RequestHeadersOnAnnouncement(p1, 2000));
        BOOST_CHECK_MESSAGE(hm.RequestHeadersOnAnnouncement(p2, 2000) && rec.CountTo(p2) == 1,
            "D1-6 (synced=" << synced << "): a second peer is asked although the first is outstanding");
        rec.refuse.push_back(p2);
        PollGapTestAccess::ClearEntry(hm, p2);
        BOOST_CHECK_MESSAGE(!hm.RequestHeadersOnAnnouncement(p2, 2000) && !PollGapTestAccess::HasEntry(hm, p2),
            "D1-6 (synced=" << synced << "): a refused push returns false and leaves no entry");
    }
}

// ===== POLLGAP commit 4 (P3): one GETHEADERS to each peer when it is first usable =====
namespace {
//! The synced / not synced coordinator for the harness's own context (RequestHeadersOnHandshake reads ctx).
void PgSetSync(PnbHarness& h, bool synced) { h.ctx.sync_coordinator = std::make_unique<PgSync>(synced); }
}  // namespace
// U-4: RequestHeadersOnHandshake asks a peer once, from the best header's parent, only when the node is synced;
// the pass at the NOT SYNCED -> SYNCED transition in UpdateState asks every handshaken peer once.
BOOST_AUTO_TEST_CASE(pollgap_u4_handshake_asks_once_from_the_best_headers_parent_when_synced) {
    PnbHarness h("pg-u4", IdentityMode::HeadersManagerBelowCheckpoint);
    CBlock b1 = PgChainOfOne(h, 9501);
    PgSetSync(h, true);
    GetHeadersRecorder rec;
    const int p1 = h.AddPeer();
    const int p2 = h.AddPeer(0x0A010205);
    const int reqHeightBefore = h.ctx.headers_manager->GetRequestedHeight();
    BOOST_CHECK_MESSAGE(RequestHeadersOnHandshake(h.ctx, p1), "U-4: the synced handshake queues a GETHEADERS");
    BOOST_REQUIRE_EQUAL(rec.CountTo(p1), 1u);
    BOOST_CHECK_MESSAGE(rec.sent[0].second == b1.hashPrevBlock, "U-4: the locator starts at the best header's parent");
    BOOST_CHECK_MESSAGE(!RequestHeadersOnHandshake(h.ctx, p1) && rec.CountTo(p1) == 1u,
        "U-4: a second call for the same peer within 120 s asks nothing");
    BOOST_CHECK_MESSAGE(RequestHeadersOnHandshake(h.ctx, p2) && rec.CountTo(p2) == 1u, "U-4: two peers are asked once each");
    BOOST_CHECK_MESSAGE(rec.Count() == 2, "U-4: two GETHEADERS in total (got " << rec.Count() << ")");
    BOOST_CHECK_MESSAGE(h.ctx.headers_manager->GetRequestedHeight() == reqHeightBefore,
        "U-4: the requested height is unchanged: no pipeline was started");
}

BOOST_AUTO_TEST_CASE(pollgap_u4_handshake_asks_nobody_when_not_synced_or_without_a_coordinator) {
    {
        PnbHarness h("pg-u4n", IdentityMode::HeadersManagerBelowCheckpoint);
        PgChainOfOne(h, 9502);
        PgSetSync(h, false);
        GetHeadersRecorder rec;
        const int p1 = h.AddPeer();
        BOOST_CHECK_MESSAGE(!RequestHeadersOnHandshake(h.ctx, p1) && rec.Count() == 0, "U-4 not synced: no request");
    }
    {
        PnbHarness h("pg-u4c", IdentityMode::HeadersManagerBelowCheckpoint);
        PgChainOfOne(h, 9503);
        h.ctx.sync_coordinator.reset();
        GetHeadersRecorder rec;
        const int p1 = h.AddPeer();
        BOOST_CHECK_MESSAGE(!RequestHeadersOnHandshake(h.ctx, p1) && rec.Count() == 0, "U-4 no coordinator: no request");
    }
}

// At genesis the best header has no parent: the ordinary locator from the tip is used (F-13).
BOOST_AUTO_TEST_CASE(pollgap_u4_handshake_at_genesis_uses_the_ordinary_locator) {
    PnbHarness h("pg-u4g", IdentityMode::HeadersManagerBelowCheckpoint);
    PgSetSync(h, true);
    GetHeadersRecorder rec;
    const int p1 = h.AddPeer();
    const std::vector<uint256> ordinary = h.ctx.headers_manager->GetLocator(uint256());
    BOOST_REQUIRE(!ordinary.empty());
    BOOST_CHECK(RequestHeadersOnHandshake(h.ctx, p1));
    BOOST_REQUIRE_EQUAL(rec.Count(), 1u);
    BOOST_CHECK_MESSAGE(rec.sent[0].second == ordinary.front(), "U-4 genesis: the locator is the ordinary one");
    BOOST_CHECK_MESSAGE(!rec.sent[0].second.IsNull(), "U-4 genesis: the first locator hash is not null");
}

// Transition pass (F-6): two handshaken peers, coordinator not synced; the UpdateState that flips synced asks both.
BOOST_AUTO_TEST_CASE(pollgap_u4_the_synced_transition_asks_every_handshaken_peer_once) {
    PnbHarness h("pg-u4t", IdentityMode::HeadersManagerBelowCheckpoint);
    CBlock b1 = PgChainOfOne(h, 9504);
    GetHeadersRecorder rec;
    IbdRig rig(h, 1, 1);
    rig.SeedHeaders({b1}, 1);
    // As the verack handler does: the peers are handshaken in the peer manager's records.
    h.ctx.peer_manager->OnPeerHandshakeComplete(IbdRig::kHdrPeer, 1, false);
    h.ctx.peer_manager->OnPeerHandshakeComplete(IbdRig::kBlkPeer, 1, false);
    BOOST_REQUIRE(!rig.coord->IsSynced());
    const int syncPeerBefore = rig.coord->GetHeadersSyncPeer();
    PollGapTestAccess::UpdateState(*rig.coord);
    BOOST_REQUIRE(rig.coord->IsSynced());
    BOOST_CHECK_MESSAGE(rec.CountTo(IbdRig::kHdrPeer) == 1u && rec.CountTo(IbdRig::kBlkPeer) == 1u && rec.Count() == 2,
        "U-4 transition: one GETHEADERS to each peer (got " << rec.Count() << ")");
    for (const auto& s : rec.sent)
        BOOST_CHECK_MESSAGE(s.second == b1.hashPrevBlock, "U-4 transition: the locator starts at the best header's parent");
    BOOST_CHECK_MESSAGE(rig.coord->GetHeadersSyncPeer() == syncPeerBefore, "U-4 transition: the headers sync peer is unchanged");
    // No flip, no pass.
    PollGapTestAccess::UpdateState(*rig.coord);
    BOOST_CHECK_MESSAGE(rec.Count() == 2, "U-4 transition: a pass without a flip asks nobody");
    // Oscillation: asked again only once the entries have aged out.
    PollGapTestAccess::SetSynced(*rig.coord, false);
    PollGapTestAccess::UpdateState(*rig.coord);
    BOOST_CHECK_MESSAGE(rec.Count() == 2, "U-4 transition: a second flip inside the window asks nobody (P1)");
    PollGapTestAccess::SetSynced(*rig.coord, false);
    PollGapTestAccess::AgeRequests(*h.ctx.headers_manager, 121);
    PollGapTestAccess::UpdateState(*rig.coord);
    BOOST_CHECK_MESSAGE(rec.Count() == 4, "U-4 transition: a flip after the entries aged asks both again (got " << rec.Count() << ")");
}

BOOST_AUTO_TEST_SUITE_END()
