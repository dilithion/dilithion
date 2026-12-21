// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <consensus/chain.h>

#include <string>
#include <consensus/params.h>    // Consensus::MAX_REORG_DEPTH (single source of truth)
#include <consensus/pow.h>
#include <consensus/reorg_wal.h>  // P1-4: WAL for atomic reorgs
#include <consensus/validation.h> // BUG #109 FIX: DeserializeBlockTransactions
#include <consensus/connect_checks.h> // C-R3: unified connect-path block validator
#include <consensus/vdf_validation.h> // LegacyTrackerCheckVDFCooldown, LegacyTrackerCheckConsecutiveMiner
#include <vdf/cooldown_tracker.h>  // CCooldownTracker full definition
#include <core/chainparams.h>     // MAINNET: Checkpoint validation
#include <core/node_context.h>    // g_node_context.cooldown_tracker
#include <node/blockchain_storage.h>
#include <node/utxo_set.h>
#include <node/mempool.h>         // BUG #109 FIX: RemoveConfirmedTxs
#include <dfmp/identity_db.h>     // Identity undo during reorg
#include <dfmp/mik.h>             // MIK parsing for identity undo
#include <util/assert.h>
#include <util/logging.h>
#include <iostream>
#include <algorithm>
#include <limits>         // std::numeric_limits (CASE25-P rewind bound)
#include <cstring>      // std::strcmp (env-var check)
#include <mutex>        // std::once_flag (chain selector path startup log)
#include <sstream>      // std::ostringstream (unregistered-resolver diagnostic)
#include <set>
#include <pthread.h>
#include <type_traits>
#include <thread>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>

// v4.5.3 fold 4: format a 32-bit value as lower-case hex into a LOCAL buffer.
// Streaming the hex / dec manipulators into the shared std::cerr changes its GLOBAL
// format state, which races with every other thread writing to the stream.
// "%x" with no padding prints exactly what the hex manipulator printed.
static std::string HexU32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%x", static_cast<unsigned int>(v));
    return buf;
}

// TEST-ONLY opt-in for UTXO-less ConnectTip (see chain.h). Default false =>
// ConnectTip fails closed when pUTXOSet == nullptr.
bool CChainState::s_testAllowConnectWithoutUTXOSet = false;

CChainState::CChainState() : pindexTip(nullptr), pdb(nullptr), pUTXOSet(nullptr) {
    // DilV window-cap facts: derived on demand from this chainstate's stored
    // bytes, repaired through this chainstate (see OnVDFFactFault).
    m_vdfFacts.SetReader([this](const uint256& hash, CBlock& out) {
        return ReadBlockForVDFFacts(hash, out);
    });
    m_vdfFacts.SetFaultHook([this](const CBlockIndex* p, VDFFactStatus st, const std::string& why) {
        OnVDFFactFault(p, st, why);
    });
    // The store's eviction reference is the ACTIVE chain's height (A4): an
    // atomic read, no lock, so it is safe under the store's own mutex.
    m_vdfFacts.SetActiveHeightSource([this]() {
        return m_cachedHeight.load(std::memory_order_acquire);
    });
}

CChainState::~CChainState() {
    Cleanup();
}

// ---------------------------------------------------------------------------
// TEST-ONLY override setters (see chain.h). Defined ONLY when this TU is
// compiled with -DDILITHION_TEST_HOOKS ($(OBJ_DIR)/consensus/chain_testhooks.o,
// linked by test_dilithion + the two standalone harnesses). The production
// chain.o has NO definition, so dilithion-node / dilv-node cannot contain the
// symbol and any in-tree caller fails to link. `make check-no-test-hooks`
// proves it on the shipped binary.
// ---------------------------------------------------------------------------
#ifdef DILITHION_TEST_HOOKS
void CChainState::SetTestConnectTipOverride(ConnectTipOverride h) { m_testConnectTipOverride = std::move(h); }
void CChainState::SetTestConnectSkipObserver(ConnectSkipObserver h) { m_testConnectSkipObserver = std::move(h); }
void CChainState::SetTestSkipReplacementProofGate(bool skip) { m_testSkipReplacementProofGate = skip; }
void CChainState::SetTestOverrideReportsFactUnavailable(bool on) { m_testOverrideReportsFactUnavailable = on; }
void CChainState::SetTestProofGateUnavailable(bool on) { m_testProofGateUnavailable = on; }
void CChainState::SetTestDisconnectTipOverride(DisconnectTipOverride h) { m_testDisconnectTipOverride = std::move(h); }
void CChainState::SetTestWriteBestBlockOverride(WriteBestBlockOverride h) { m_testWriteBestBlockOverride = std::move(h); }
void CChainState::SetTestReadBlockOverride(ReadBlockOverride h) { m_testReadBlockOverride = std::move(h); }
// v4.6.0 merge hardening: 35c17fcd shipped this setter INLINE in chain.h, which
// would have put it in the production binary and re-opened the hole dc84d6ba
// closed. Gated here with the other four. NOTE the READER
// (TestAllowConnectWithoutUTXOSet) and the flag itself stay unconditional — the
// flag is read on the production connect path and must always be defined and
// default-false (fail closed).
void CChainState::SetTestAllowConnectWithoutUTXOSet(bool allow) { s_testAllowConnectWithoutUTXOSet = allow; }
// Veto seam for MarkBlockAsValid's single batched index write. A false
// return fails the write WITHOUT touching the DB (the DB stays open).
void CChainState::SetTestBlockIndexWriteVeto(BlockIndexWriteVeto v) { m_testBlockIndexWriteVeto = std::move(v); }
// Seam for the reorg record's second write (EnterReorgWALDisconnectPhase).
void CChainState::SetTestEnterDisconnectPhaseOverride(EnterDisconnectPhaseOverride h) { m_testEnterDisconnectPhaseOverride = std::move(h); }
#endif

// P1-4 FIX: Initialize Write-Ahead Log for atomic reorganizations
// CON-11 (2026-09-09): the SINGLE terminal policy for an unjudged UTXO-layer
// failure. See chain.h for why this is hoisted rather than duplicated.
//
// What this used to do, at TWO byte-identical sites: set m_utxo_needs_rebuild,
// which MaybeTriggerChainRebuild polls alongside NeedsChainRebuild and answers
// -- on EITHER -- by writing the datadir-wipe marker. Three failures on paths
// the code itself labels "not a block verdict" therefore destroyed the
// operator's chain. That is the harm CON-11 exists to remove, reached through
// the other half of the same ||.
//
// It now FAILS STOP: halt activation, say so loudly, write no marker. A halted
// node is loud and recoverable; a wiped chain is neither. Rebuilding stays an
// explicit operator action.
// CON-11 (2026-09-09): THE single terminal action for a LOCAL fault.
// See chain.h. Halts activation, says what happened and what to do, and
// deliberately writes NOTHING durable -- no rebuild flag, no marker.
void CChainState::HaltActivation(const char* cause, int nHeight) {
    // ACTIVATION-HALT-INVISIBLE-TO-RPC (2026-09-18): claim FIRST, so exactly
    // one caller writes the reason; publish the LATCH last, with release, so
    // any reader that acquires halted==true sees a complete reason. The
    // reason is built from the same (cause, nHeight) the banner below prints,
    // in the same function, so the RPC field and the log cannot describe
    // two different events.
    if (m_activation_halt_claimed.exchange(true)) {
        return;   // already halted; one banner, not one per fault
    }
    // The height suffix only when the caller HAS one (red-team M3). Four
    // production sites pass -1 (ibd_coordinator x3, and the integrity monitor,
    // whose cause already embeds its own height), and every site in this file
    // degrades to -1 when pindexTip is null. "at height -1" reads to an
    // operator, or to a monitoring regex, as a real height.
    // `cause` is PUBLIC over RPC: no paths, credentials, peer addresses or raw
    // e.what() here (see chain.h).
    m_activation_halt_reason = std::string(cause ? cause : "unspecified local fault");
    if (nHeight >= 0) {
        m_activation_halt_reason += " at height " + std::to_string(nHeight);
    }
    m_activation_halted.store(true, std::memory_order_release);
    std::cerr << "[CRITICAL] ACTIVATION HALTED at height " << nHeight
              << " -- " << cause << "." << std::endl;
    std::cerr << "[CRITICAL] This is a fault on THIS NODE (disk, I/O, or local "
              << "database), NOT a verdict on any block. The chain has NOT been "
              << "rebuilt and NOTHING has been deleted." << std::endl;
    std::cerr << "[CRITICAL] RECOVERY REQUIRED: investigate the disk/filesystem, then "
              << "restart. If you conclude the local chain data really is damaged, "
              << "resync deliberately with -reindex (or the forcerebuild RPC). This "
              << "node will not destroy its own chain on your behalf." << std::endl;
}

void CChainState::RecordUTXOFailure(int nHeight) {
    const int failures = ++m_consecutive_utxo_failures;
    std::cerr << "[Chain] UTXO failure #" << failures << " at height " << nHeight
              << " (threshold=" << MAX_UTXO_FAILURES_BEFORE_REBUILD << ")" << std::endl;

    if (failures < MAX_UTXO_FAILURES_BEFORE_REBUILD) {
        return;
    }

    // Terminal action delegated to the ONE helper, so the counter path and the
    // ten direct local-fault routes cannot drift apart.
    HaltActivation("repeated UTXO-layer failures", nHeight);
    if (false) {
        std::cerr << "[CRITICAL] " << failures << " consecutive UTXO failures at height "
                  << nHeight << ". ACTIVATION HALTED." << std::endl;
        std::cerr << "[CRITICAL] These failures were NOT verdicts on any block -- they are "
                  << "statements about THIS NODE (disk, I/O, or a corrupt UTXO database). "
                  << "The chain is NOT being rebuilt and NOTHING has been deleted."
                  << std::endl;
        std::cerr << "[CRITICAL] RECOVERY REQUIRED — restart this node after fixing the "
                  << "underlying fault; the halt does not survive a restart. If it halts again, "
                  << "the fault is still present. "
                  << "And it is your choice: investigate the "
                  << "disk/filesystem first. If you conclude the UTXO set really is corrupt, "
                  << "start the node with the rebuild option to resync deliberately. This "
                  << "node will not destroy its own chain on your behalf." << std::endl;
    }
}

bool CChainState::InitializeWAL(const std::string& dataDir) {
    m_reorgWAL = std::make_unique<CReorgWAL>(dataDir);

    if (m_reorgWAL->HasIncompleteReorg()) {
        std::cerr << "[Chain] CRITICAL: Incomplete reorganization detected!" << std::endl;
        std::cerr << "[Chain] " << m_reorgWAL->GetIncompleteReorgInfo() << std::endl;
        std::cerr << "[Chain] The database may be in an inconsistent state." << std::endl;
        std::cerr << "[Chain] Please restart with -reindex to rebuild the blockchain." << std::endl;
        m_requiresReindex = true;
        return false;
    }

    return true;
}

bool CChainState::RequiresReindex() const {
    return m_requiresReindex;
}

void CChainState::Cleanup() {
    // CRITICAL-1 FIX: Acquire lock before accessing shared state
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // Phase 5: clear candidate set BEFORE freeing the underlying CBlockIndex
    // objects in mapBlockIndex. The set holds non-owning raw pointers; if
    // mapBlockIndex is cleared first, the set's destructor / further accesses
    // would dereference dangling pointers via the comparator.
    m_setBlockIndexCandidates.clear();

    // ⚠️ THE LEAF SIDE INDEX IS THE SAME HAZARD, AND IT WAS MISSED (round-5
    // reader, HIGH-1). Both structures hold NON-OWNING raw CBlockIndex*, exactly
    // like the candidate set above — whose comment explains this hazard in as
    // many words, three lines up from where the omission was written.
    //
    // Cleanup() is a THIRD membership mutator. PR #129 documented "maintenance is
    // exactly TWO sites" (AddBlockIndex and the evictor's erase) and that was
    // wrong TWICE -- see the four-site census at AddBlockIndex. It was
    // FALSE: `mapBlockIndex.clear()` below frees every node, and without these two
    // lines m_inDegree and m_evictableLeaves keep the freed pointers. The very
    // next AddBlockIndex then calls m_evictableLeaves.insert(), whose comparator
    // reads nChainWork and GetBlockHash() off FREED memory — a use-after-free on
    // the first insert, and a permanently desynced index thereafter.
    //
    // NOT hypothetical: Cleanup() is reused in PRODUCTION, not only in teardown.
    // dilithion-node.cpp:2970 and dilv-node.cpp:2836 do
    //     Cleanup(); SetTip(nullptr); goto load_genesis_block;
    // as the corrupted-DB auto-recovery path, and fixtures re-use it ~19 times.
    //
    // WHY THE ORIGINAL GREP MISSED IT: #129 searched for the SHAPE of insert and
    // erase. `clear()` is neither, and the name-based search never saw it. A
    // census of mapBlockIndex MUTATIONS finds it; a census of the two operations
    // someone had in mind does not.
    m_inDegree.clear();
    m_evictableLeaves.clear();

    // Perf fix 2026-07-12: mapBlockIndex is about to be cleared below —
    // the cached tip set is now stale.
    m_chainTipsCacheDirty = true;

    // Phase 5 red-team CONCERN fix: drop registered callbacks too. External
    // components (HeadersManager, wallet) hold std::function<>s captured
    // with raw const CBlockIndex* pointers from prior callback invocations.
    // After Cleanup the underlying CBlockIndex objects are destroyed; firing
    // a stale callback after Cleanup would be use-after-free. The Shutdown
    // sequence in node_context.cpp resets HeadersManager BEFORE chainstate
    // tears down — but defense-in-depth says clear them anyway.
    // This also unhooks the tx/coinstats indexes (CTxIndex::RegisterChainCallbacks
    // and the coinstats twin register here exactly once per process). Both
    // node mains call Cleanup during chainstate LOAD, before the index wiring;
    // keep that order. A Cleanup AFTER registration no longer goes silent: each
    // index's registered lambdas own liveness tokens, and the index refuses to
    // latch synced (fails closed, persisted) and reads not-synced / corrupted
    // once they are gone (tx_index.cpp, "Chain-callback wiring guard"; panel
    // pack 2 finding 3). (Comment-only; fold r1 LOW-10.)
    m_tipCallbacks.clear();
    m_blockConnectCallbacks.clear();
    m_blockDisconnectCallbacks.clear();

    // HIGH-C001 FIX: Smart pointers automatically destruct when map is cleared
    // No need for manual delete - RAII handles cleanup
    mapBlockIndex.clear();
    pindexTip = nullptr;
    // BUG #74 FIX: Reset atomic cached height
    m_cachedHeight.store(-1, std::memory_order_release);
}

bool CChainState::AddBlockIndex(const uint256& hash, std::unique_ptr<CBlockIndex> pindex) {
    // CRITICAL-1 FIX: Acquire lock before accessing shared state
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // HIGH-C001 FIX: Accept unique_ptr for automatic ownership transfer
    if (pindex == nullptr) {
        return false;
    }

    // Invariant: Hash must match block index hash
    Invariant(pindex->GetBlockHash() == hash);

    // Phase 11 ABI flag-merge: when an entry for this hash already exists
    // (normal during the headers-sync → block-data sequence on the new
    // peer manager / chain selector path), MERGE the new entry's nStatus
    // bits into the existing entry rather than silently dropping the new
    // call. The pre-fix behaviour was a silent return-false on duplicate
    // (chain.cpp:96-98 in v4.1), which left header-prepopulated entries
    // stuck at BLOCK_VALID_HEADER and prevented HaveData() from ever
    // becoming true — chain stayed at genesis on a fresh datadir running
    // with chain_selector enabled (SYD mainnet 2026-05-02).
    //
    // Merge semantics (mirrors Bitcoin Core's BlockManager::AddToBlockIndex
    // accumulating-flags model):
    //   - nStatus: existing |= incoming (monotonic, never loses a flag)
    //   - pprev:   if existing was null and incoming has a parent, adopt it
    //   - Topology disagreement (different parent / height / chain work)
    //     is a programming bug → ConsensusInvariant trip.
    //
    // The function returns true on the merge path. The incoming `pindex`
    // is dropped (its unique_ptr destructor runs at function exit).
    auto existing_it = mapBlockIndex.find(hash);
    if (existing_it != mapBlockIndex.end()) {
        CBlockIndex* existing = existing_it->second.get();
        ConsensusInvariant(existing != nullptr);

        // Topology must agree across the two CBlockIndex constructions.
        // Both calls compute height/chainwork from the same header chain,
        // so disagreement = bug, not a benign race.
        ConsensusInvariant(existing->nHeight == pindex->nHeight);
        ConsensusInvariant(existing->nChainWork == pindex->nChainWork);

        // Parent linkage: at least one of the two must agree, and if both
        // are present they must point to the same prev hash. Adoption of
        // a previously-null pprev is allowed (the second caller may know
        // the parent even if the first caller did not).
        if (existing->pprev != nullptr && pindex->pprev != nullptr) {
            ConsensusInvariant(existing->pprev->GetBlockHash() == pindex->pprev->GetBlockHash());
        } else if (existing->pprev == nullptr && pindex->pprev != nullptr) {
            // First caller did not know the parent; second caller does.
            // Adopt the new linkage. Validate the parent really is in the
            // map (same invariant the first-time-add path checks below).
            uint256 parentHash = pindex->pprev->GetBlockHash();
            ConsensusInvariant(mapBlockIndex.count(parentHash) > 0);

            // ⚠️ HEIGHT RELATION, NOT JUST PARENT PRESENCE.
            // The first-time-add path asserts `nHeight == pprev->nHeight + 1`
            // (:225); this arm asserted only that the parent EXISTS. That gap
            // mints pprev CYCLES: adopt X->pprev = P and then P->pprev = X, both
            // at height 0, and every check above passes. The leaf index stays
            // perfectly consistent — in-degree 1 each, neither is a leaf, nothing
            // is evictable — so the invariant suite would call it healthy while
            // FindFork's two-pointer walk spins forever on the cycle. A HANG, not
            // a corruption, and invisible to every structural check we have.
            //
            // The same relation the first-time path enforces, enforced here.
            //
            // ⚠️ AND THIS MAKES THE WHOLE ARM UNREACHABLE — a proof, arrived at by
            // adding the check and then following it through, not a claim made in
            // advance:
            //
            //   * to reach this arm, `existing` must have a NULL pprev;
            //   * an entry enters the map parentless only through the else-branch
            //     at :243, which asserts `nHeight == 0` — so existing->nHeight == 0;
            //   * this check then requires 0 == pprev->nHeight + 1, i.e. a parent
            //     at height -1. Heights are non-negative.
            //
            // So adoption cannot occur, a cycle cannot form, and the
            // arm is dead BY CONSTRUCTION rather than by anyone's assurance that no
            // caller does it. That is the "unreachable and ENFORCED" outcome the
            // review originally preferred, reached from the other direction: the
            // cycle fix proves the unreachability rather than assuming it.
            //
            // The maintenance below STAYS. It costs two lines, it is correct if a
            // future change ever reopens the arm (relaxing :243 for orphan handling
            // is exactly the plausible change), and an unmaintained-but-unreachable
            // arm is how this defect got here in the first place.
            ConsensusInvariant(existing->nHeight == pindex->pprev->nHeight + 1);

            existing->pprev = pindex->pprev;

            // ⚠️ THIS IS A FOURTH MEMBERSHIP MUTATOR, AND IT WAS UNMAINTAINED.
            //
            // Adoption CHANGES THE pprev GRAPH of a live map member. The adopted
            // parent has just gained a child, so it is no longer a leaf — but
            // without the two lines below it stayed in m_evictableLeaves with
            // in-degree 0, and the evictor would free a node that `existing` names
            // as pprev. That is the interior-node use-after-free this entire PR
            // exists to close, reachable through the one mutator the maintenance
            // census missed.
            //
            // The accepted sequence (the repro): insert P and X as parentless height-0
            // entries, then merge another X with unchanged height and work and
            // pprev = P. Every invariant above passes — the merge checks parent
            // PRESENCE, not the height relation — and low-work unpinned P is then
            // evicted with X->pprev dangling.
            //
            // MAINTAINED RATHER THAN INVARIANT-KILLED, and the choice is
            // deliberate. No production caller adopts: ProcessNewHeader rejects
            // orphans, so pprev is null only for genesis, and this arm is
            // defence-in-depth. (An earlier version of this comment said
            // add_block_index_flag_merge_tests "Case 5" exercises it. IT DOES NOT:
            // Case 5 merges a null pprev with a null pprev, which never enters
            // this arm -- its own note says so. Corrected rather than left, since
            // a false citation is how a reviewer concludes a path is covered.) Turning it into a hard invariant failure would
            // convert a tolerated, currently-harmless case into a NODE ABORT the
            // first time some future orphan-handling change reached it. Three
            // lines of maintenance make it correct whether or not it ever fires;
            // an abort makes it fatal exactly when someone stops being lucky.
            m_inDegree[existing->pprev] += 1;
            m_evictableLeaves.erase(existing->pprev);
        }
        // (existing->pprev != nullptr && pindex->pprev == nullptr): keep
        // existing linkage. The incoming entry simply lacks information
        // the existing entry already has.

        // The load-bearing line: monotonic flag accumulation. BLOCK_VALID_*
        // and BLOCK_HAVE_* and BLOCK_FAILED_* all OR cleanly. Idempotent
        // on identical-flag re-adds.
        existing->nStatus |= pindex->nStatus;

        // Perf fix 2026-07-12: a merge can adopt a previously-null pprev
        // (line above) or change validity flags that GetChainTips()'s
        // status taxonomy depends on ("invalid"/"valid-fork"/etc) — either
        // can change tip membership or a tip's reported status.
        m_chainTipsCacheDirty = true;

        return true;
    }

    // First-time add — original semantics from here on.

    // Consensus invariant: If block has parent, parent must exist in map
    if (pindex->pprev != nullptr) {
        uint256 parentHash = pindex->pprev->GetBlockHash();
        ConsensusInvariant(mapBlockIndex.count(parentHash) > 0);

        // Consensus invariant: Height must be parent height + 1
        ConsensusInvariant(pindex->nHeight == pindex->pprev->nHeight + 1);
    } else {
        // Genesis block must be at height 0
        ConsensusInvariant(pindex->nHeight == 0);
    }

    // Transfer ownership to map using move semantics
    CBlockIndex* praw = pindex.get();
    mapBlockIndex[hash] = std::move(pindex);
    // Keep the evictable-leaf side index in step. This is
    // FOUR MAINTENANCE SITES, censused by SHAPE. This said "exactly TWO" three
    //     times and was wrong twice over -- it missed Cleanup()'s clear() (round-5
    //     reader) and the merge arm's pprev adoption. Both were found by
    //     other people, and both were missed the same way: the original census looked for
    //     the two OPERATIONS someone had in mind rather than for every mutation.
    //     The grep that finds all four:
    //       mapBlockIndex MEMBERSHIP  ->  grep 'mapBlockIndex\s*\(\.\(insert\|emplace\|erase\|clear\)\|\[\)'
    //           Cleanup()                     clear()  -> clear both structures
    //           AddBlockIndex                 insert   -> LeafIndexOnInsert
    //           EvictLowestWorkLeafNotPinned  erase()  -> LeafIndexOnErase
    //       pprev GRAPH of a LIVE member  ->  grep '\->pprev\s*='
    //           AddBlockIndex merge arm       adopt    -> in-degree + leaf erase
    //     (BY SYMBOL, NOT BY LINE. This block cited :107/:232/:757/:167; by the
    //      time a reviewer read it the actual lines were :108/:268/:890/:203. All
    //      four drifted inside this PR, which is the third time line cites have
    //      gone stale here -- a stale cite in a safety census sends the next
    //      person to innocent code.)
    //     A pprev written on a NEW index BEFORE AddBlockIndex (block_processing.cpp and
    //     friends) is NOT a maintenance site: the entry is not in the map yet, and
    //     LeafIndexOnInsert reads its pprev when it arrives. Only mutations of an entry
    //     ALREADY in the map need maintenance.
    // This is the INSERT site;
    // LeafIndexMatchesBruteForce() goes false if either is removed.
    LeafIndexOnInsert(praw);

    // Perf fix 2026-07-12: a brand-new entry is itself a new tip, and if it
    // has a parent, that parent just gained a child and stops being a tip.
    m_chainTipsCacheDirty = true;

    return true;
}

namespace {
// Defined with the epoch registry below; declared here because the two pointer
// accessors sit above it. Called with cs_main HELD and the CURRENT global epoch:
// a thread that obtains a CBlockIndex* without being a participant gets a PINNING
// slot (value 0) rather than merely a record, and a thread that resolves while
// OFFLINE re-enters at `current_epoch` before the pointer escapes the lock.
void NoteIndexPointerResolved(uint64_t current_epoch);
}  // namespace

CBlockIndex* CChainState::GetBlockIndex(const uint256& hash) {
    // CRITICAL-1 FIX: Acquire lock before accessing shared state
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // HIGH-C001 FIX: Return raw pointer (non-owning) via .get()
    auto it = mapBlockIndex.find(hash);
    if (it != mapBlockIndex.end()) {
        // A raw pointer is about to leave the lock scope. If this thread never
        // checkpoints, that pointer's existence is what pins the graveyard.
        //
        // ⚠️ AND HERE IS THE HOLE, AT THE PLACE THE POINTER IS HANDED OUT: from this
        // moment until the caller drops it, the caller MUST NOT make an epoch claim
        // — not a checkpoint, not a quiesce, not the exit of an EpochOfflineScope.
        // Any of the three publishes "I hold nothing" while this pointer is live,
        // and the entry can then be freed under it. Nothing here can detect that;
        // the pointer is a raw pointer on the caller's stack. It is a CONTRACT, and
        // the resolve-then-claim direction is the half that has no detector at all
        // (the offline-resolve counter catches claim-then-resolve, the other order).
        // See the scope-site table in the quiescence proof for the per-site review.
        NoteIndexPointerResolved(m_globalEpoch.load(std::memory_order_acquire));
        return it->second.get();  // Extract raw pointer from unique_ptr
    }
    return nullptr;
}

bool CChainState::GetBlockHeightByHash(const uint256& hash, int& heightOut) const {
    // P2P-14/15 §0.3-POST. Read AND dereference inside one lock scope, so no
    // pointer escapes for a caller to use after the lock is gone. See the
    // header for why GetBlockIndex's pointer return is unsafe for this caller.
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    auto it = mapBlockIndex.find(hash);
    if (it == mapBlockIndex.end() || it->second == nullptr) {
        return false;
    }
    heightOut = it->second->nHeight;  // dereferenced under the lock, copied out
    return true;
}

bool CChainState::GetBlockHeightAndChainWorkByHash(const uint256& hash, int& heightOut, uint256& chainWorkOut) const {
    // Same shape as GetBlockHeightByHash: read and copy inside one lock scope.
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    auto it = mapBlockIndex.find(hash);
    if (it == mapBlockIndex.end() || it->second == nullptr) {
        return false;
    }
    heightOut = it->second->nHeight;
    chainWorkOut = it->second->nChainWork;
    return true;
}

bool CChainState::HasBlockIndex(const uint256& hash) const {
    // CRITICAL-1 FIX: Acquire lock before accessing shared state
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    return mapBlockIndex.count(hash) > 0;
}

CChainState::CheckpointAnchorState
CChainState::GetCheckpointAnchorState(int nHeight, const uint256& hash) {
    // Find the LOWEST shipped checkpoint at height >= nHeight, look up its
    // block index, and require this hash to be its ancestor at nHeight
    // (O(log n) via pskip). Pure lookup, no writes.
    //
    // The "checkpoint header not in mapBlockIndex yet"
    // case is reported as INDETERMINATE rather than folded into a plain
    // negative — see the chain.h doc comment. Without the distinction, reindex
    // / pre-headers-sync silently turns the DFMP assume-valid skip off and a
    // resulting false reject is written to disk as BLOCK_FAILED_VALID.
    // GetBlockIndex takes cs_main and then RETURNS A
    // RAW POINTER into mapBlockIndex. Dereferencing it after that lock is
    // released — as pcp->GetAncestor() below does — races with
    // EvictLowestWorkNotOnBestChain, which does mapBlockIndex.erase() under
    // cs_main and frees the unique_ptr. Hold cs_main across the lookup and
    // dereference. cs_main is
    // recursive, so holding it across the whole body (including the nested
    // GetBlockIndex acquisition) is safe and makes the lookup atomic with
    // respect to eviction. This path is called from the async validation
    // queue, which does not otherwise hold cs_main.
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    if (!Dilithion::g_chainParams) {
        return CheckpointAnchorState::NOT_ANCHORED;
    }
    const Dilithion::CCheckpoint* cpAbove = nullptr;
    for (const auto& cp : Dilithion::g_chainParams->checkpoints) {
        if (cp.nHeight >= nHeight &&
            (!cpAbove || cp.nHeight < cpAbove->nHeight)) {
            cpAbove = &cp;
        }
    }
    if (!cpAbove) {
        // Permanent, config-determined: no checkpoint can ever anchor this
        // height on this network. Not a transient evidence gap.
        return CheckpointAnchorState::NOT_ANCHORED;
    }
    const CBlockIndex* pcp = GetBlockIndex(cpAbove->hashBlock);
    if (!pcp || pcp->nHeight != cpAbove->nHeight) {
        // The anchoring checkpoint itself is not indexed (reindex, or headers
        // sync has not reached it). Absence of evidence, not evidence of
        // absence.
        return CheckpointAnchorState::INDETERMINATE;
    }
    const CBlockIndex* anc = pcp->GetAncestor(nHeight);
    if (anc == nullptr) {
        // The checkpoint is indexed but its ancestry does not reach back to
        // nHeight (partially-populated index). Also absence of evidence.
        return CheckpointAnchorState::INDETERMINATE;
    }
    return anc->GetBlockHash() == hash ? CheckpointAnchorState::ANCHORED
                                       : CheckpointAnchorState::NOT_ANCHORED;
}

bool CChainState::IsCheckpointAnchored(int nHeight, const uint256& hash) {
    return GetCheckpointAnchorState(nHeight, hash) ==
           CheckpointAnchorState::ANCHORED;
}

// Phase 6 PR6.1 (v1.5 §3.2 + Cursor v1.5+ A1): cap-eviction policy.
// LEAF-ONLY safe eviction — see the contract in chain.h. Re-does the
// v4.5.0-pulled cap fix without the use-after-free: the prior version could
// free an INTERIOR fork node whose higher-work child still referenced it via
// pprev, dangling that child's pprev. This version frees ONLY unpinned leaves
// (in-degree 0 in the pprev graph), lowest nChainWork first, multi-pass.
// ============================================================================
// EVICTABLE-LEAF SIDE INDEX (PR #129 round 4). See chain.h for the leaf lemma
// and the nChainWork-immutability census that make this correct.
// ============================================================================

// ============================================================================
// DEFERRED RECLAMATION. See chain.h for why this exists and why it needs
// leaf-only eviction alongside it, and the quiescence proof doc for the
// thread-by-thread table of checkpoint points.
// ============================================================================

namespace {

// Per-thread epoch. A thread that has never checkpointed reads 0, which is
// treated as "may hold anything" so nothing is ever freed on its account — the
// safe direction. A thread only becomes a participant by checkpointing at least
// once, which is exactly the point at which it starts making promises.
//
// The registry is a plain vector of pointers to the thread-locals plus a mutex.
// It is written once per thread (first checkpoint) and read on every drain.
struct EpochRegistry {
    std::mutex mu;
    std::vector<std::atomic<uint64_t>*> slots;

    // THE PARTICIPANT TABLE, BUILT BY THE CODE THAT SPAWNS THE THREADS.
    // `declared` is written at each spawn site, `registered` by each thread's
    // first checkpoint. Deliberately not a static list: a static list cannot know
    // whether the txindex thread was started on THIS run, and a count that
    // includes a thread the config never spawned fails a healthy node.
    //
    // ⚠️ COUNTS, NOT A SET OF NAMES, AND THE DIFFERENCE IS A POOL. These were
    // std::set<std::string>, so ONE `rpc-worker` reaching its first checkpoint
    // satisfied the gate for the WHOLE POOL — the other fifteen could have been
    // wired wrong and the census would still pass. A pool declares its size and
    // every member registers itself, so the gate now compares thread counts.
    std::map<std::string, size_t> declared;     // name -> how many threads promised
    std::map<std::string, size_t> registered;   // name -> how many have checkpointed
};

EpochRegistry& Registry()
{
    // ⚠️ LEAKED ON PURPOSE, like the slots themselves. This was a Meyers static,
    // destroyed during static destruction — and the thread_local destructors below
    // LOCK ITS MUTEX. A thread that exits after this object is destroyed would lock
    // freed memory: undefined behaviour at process exit, dependent on an ordering
    // nobody controls. One allocation for the life of the process.
    static EpochRegistry* r = new EpochRegistry();
    return *r;
}

// A retired thread's slot value. The slots are deliberately leaked so a drain on
// another thread can read them after the owner exits — but a DEAD thread's stale
// epoch went on capping the minimum forever; see EpochThreadRecordDtor below.
constexpr uint64_t EPOCH_SLOT_RETIRED = ~uint64_t{0};

// ══════════════════════════════════════════════════════════════════════════════
// ⚠️ THE PER-THREAD EXIT RECORD. READ THIS BEFORE ADDING ANY thread_local HERE.
// ══════════════════════════════════════════════════════════════════════════════
//
// EVERY C++ thread_local DESTRUCTOR IN THIS PROCESS RUNS AFTER ITS OWN STORAGE HAS
// BEEN free()d. That is not a race and not a bug in this file — it is how the
// toolchain we ship on is built, and it was measured, not reasoned:
//
//   * GCC on mingw-w64 implements `thread_local` with **emutls**: one
//     `malloc(size + 8)` block per variable per thread, the object at base+8, and
//     ONE pthread key whose destructor (`emutls_destroy`) frees ALL of a thread's
//     blocks.
//   * libstdc++'s `__cxa_thread_atexit` has no `__cxa_thread_atexit_impl` to call
//     on this CRT (measured: absent from every `libmsvcrt*.a` / `libucrt*.a`), so
//     it falls back to a per-thread list of `elt {dtor, obj, next, dll}` — 32 bytes,
//     one `new elt` per registration — held in a **second** pthread key.
//   * winpthreads runs key destructors in key-index order, and emutls' key is
//     created first (on the first TLS access, which necessarily precedes the first
//     destructor registration).
//
// So the storage is freed, and only then are the C++ destructors called on it.
// Measured with `--wrap=free`: **300/300 and 600/600 destructors ran on a freed
// block**, every run. Reading it usually returns the old bytes, which is why this
// survived six fixes and 260 suite runs. It returns something else exactly when the
// block is RE-ISSUED in the microsecond window between the free and the destructor —
// and the thing that re-issues it is A THREAD STARTING, whose first
// `__cxa_thread_atexit` allocates a 32-byte `elt` in the same size class. Plain heap
// churn never did it (0 in 4000); a starting thread did, at ~2% per exit.
//
// WHAT THAT COST, in the two destructors this file used to have:
//   * the record: `recorded` re-read as the low byte of a heap pointer (TRUE) with
//     `id` overwritten by `elt.next == NULL` (a default-constructed thread::id) —
//     the exact trace that was chased for days — or `recorded` re-read as FALSE, in
//     which case the destructor returned early, `live` was never decremented, and
//     **the startup gate refused a healthy node, permanently**.
//   * the retirer, which was worse: `slot` re-read as NULL (~1–2% per exit) meant
//     the slot was never retired and capped `DrainGraveyard`'s minimum for the
//     process lifetime — the unbounded leak the retirer exists to prevent — and
//     `slot` re-read as a live pointer (~1–3%) made `slot->store(~0)` an **8-byte
//     0xFF write into a foreign heap block**. That is reachable on any Windows node
//     that mines: `StopMining()` exits every worker on each template update and
//     `StartMining()` restarts them immediately, which is precisely the
//     starting-thread pressure above.
//
// ⚠️ THE FIX IS NOT "READ FEWER MEMBERS". Six attempts changed WHAT was read from
// the freed block; none could work, because the block is freed either way. The exit
// hook must not touch emutls storage AT ALL. So the per-thread state lives in a
// heap record owned by **our own pthread key**, whose destructor receives that
// record AS ITS ARGUMENT — pthread key VALUES live in the pthread TLS array, not in
// emutls, and are handed to the destructor by winpthreads itself.
//
// RULE FOR ANYONE ADDING STATE HERE: a `thread_local` in this file may be
// **trivially destructible only** (a pointer, an int, a bool). Anything that needs
// to act at thread exit goes in EpochThreadRecord. There is a `static_assert` on
// every thread_local below and a grep-guard in `scripts/check_thread_local_guard.sh`
// so this is enforced by a machine and not by this comment.
struct EpochThreadRecord {
    // The detector's accusation (see NoteIndexPointerResolved).
    bool recorded{false};
    std::thread::id id{};

    // The epoch slot this thread published into, retired at exit. Held HERE rather
    // than read from `t_epoch_slot` at exit for the reason above.
    std::atomic<uint64_t>* slot{nullptr};

    // TEST-ONLY hold count. It lives here rather than in a thread_local because the
    // exit hook asserts on it, and a thread_local read at exit is a read of freed
    // memory — the assertion would fire on garbage.
    int holds{0};
};

void EpochThreadRecordDtor(void* p);

pthread_key_t   g_epoch_record_key;
std::once_flag  g_epoch_record_key_once;

// A raw pointer: trivially destructible, so it gets no dynamic initialisation and
// no __cxa_thread_atexit registration, and there is nothing of ours to read at
// teardown. It is a CACHE of the pthread key's value, never the owner.
thread_local EpochThreadRecord* t_epoch_record = nullptr;
static_assert(std::is_trivially_destructible<EpochThreadRecord*>::value,
              "see the header comment: a thread_local here must be trivially "
              "destructible, because its destructor would run on freed storage");

// ⚠️ THE TEARDOWN CONTRACT, STATED HERE BECAUSE IT IS NOT INFERABLE FROM THE CODE.
// EpochThreadRecordDtor `delete`s the record and leaves `t_epoch_record` DANGLING --
// it cannot clear it, because clearing it is a write to emutls storage that is
// already freed, which is the whole defect this design exists to avoid. So:
//
//   ⛔ NOTHING THAT RUNS AFTER THIS THREAD'S EPOCH HOOK MAY CALL MyEpochRecord(),
//      OR ANY EPOCH API THAT REACHES IT (EpochCheckpoint, EpochQuiesce,
//      NoteIndexPointerResolved, GetBlockIndex, GetTip, NoteEpochPointerHeld).
//
// A later pthread-key destructor, or any at-exit callback that runs on a thread whose
// epoch hook has already fired, would take the `t_epoch_record != nullptr` fast path
// and dereference freed memory: the same defect class as the one this replaced,
// arriving through a different door.
//
// AUDITED, not assumed (2026-09-11, round-6 F30): `pthread_key_create`, `FlsAlloc`,
// `TlsAlloc` and `__cxa_thread_atexit` appear NOWHERE ELSE in non-test `src/` -- this
// is the only key in the tree, so there is no second destructor to order against
// today. **Anyone adding one must order it BEFORE this key** (create it earlier;
// winpthreads runs destructors in key-index order) **or must not touch epoch state.**
//
// The fast path is deliberately NOT hardened against this with an "already destroyed"
// flag: such a flag would itself have to live in emutls to be readable here, which is
// the circularity that produced the original bug. The contract is the mechanism.
//
// ⚠️ AND THE HOOK ASSUMES THE THREAD EXITS THROUGH THE pthread WRAPPER (round-6 F34).
// winpthreads runs key destructors for threads it created and that return normally or
// via `pthread_exit`. A thread started with raw `CreateThread`/`_beginthreadex` -- by a
// dependency, say -- or one killed with `ExitThread`/`TerminateThread`, LEAKS its
// record and never retires its slot. That is loud rather than silent (the census and
// the periodic GRAVEYARD PINNED log both show it) but it is unbounded, so it is stated
// rather than left to be rediscovered. Every thread this codebase starts is a
// `std::thread`, which is a pthread on this platform.
EpochThreadRecord& MyEpochRecord()
{
    if (t_epoch_record == nullptr) {
        std::call_once(g_epoch_record_key_once, [] {
            // ⚠️ ConsensusInvariant ABORTS THE PROCESS; that is the intended
            // behaviour here and not a debug nicety. If key creation could fail
            // non-fatally, the epoch system would carry on with NO EXIT HOOK AT
            // ALL: every thread that exits keeps its slot at its last published
            // epoch, DrainGraveyard's minimum freezes, and the node grows without
            // bound while behaving perfectly. A loud abort at the first record is
            // strictly better than a silent unbounded leak discovered in
            // production. (Round-6 F30 asked for this to be explicit rather than
            // implied by the word "not survivable".)
            const int rc = pthread_key_create(&g_epoch_record_key,
                                              &EpochThreadRecordDtor);
            ConsensusInvariant(rc == 0);
        });
        auto* rec = new EpochThreadRecord();
        // Same reasoning: a failed setspecific means this thread has a record that
        // no hook will ever be handed, i.e. a permanent pin. Abort, do not degrade.
        const int rc = pthread_setspecific(g_epoch_record_key, rec);
        ConsensusInvariant(rc == 0);
        t_epoch_record = rec;
    }
    return *t_epoch_record;
}

thread_local std::atomic<uint64_t>* t_epoch_slot = nullptr;
thread_local const char* t_epoch_name = nullptr;
static_assert(std::is_trivially_destructible<std::atomic<uint64_t>*>::value, "");
static_assert(std::is_trivially_destructible<const char*>::value, "");
// TEST-ONLY hold tracking. Production cannot know when a caller is still holding a
// resolved pointer -- the pointer is a raw CBlockIndex* on someone's stack -- so the
// no-pointer-across-a-boundary rule is a CONTRACT, not a checked property. A test
// declares its holds with EpochPointerHold and turns this on; the boundary then
// asserts instead of trusting.
std::atomic<bool> g_epoch_hold_tracking{false};

// OFFLINE = "I am blocked and hold nothing". See CChainState::EpochQuiesce.
thread_local bool t_epoch_offline = false;
static_assert(std::is_trivially_destructible<bool>::value, "");

// Set when a resolve-while-offline re-enters, so the accusation the quiesce
// withdrew is restored on the way back through (see NoteIndexPointerResolved).
// (Was a thread_local. It is set and consumed within a single call of
// NoteIndexPointerResolved, so thread-local storage bought nothing and implied a
// lifetime the value does not have; it is a local variable now.)

// Count of resolves that happened while a thread was OFFLINE. That is a design
// error — a thread must re-enter before it resolves — and it is made SAFE here
// (the resolve re-enters immediately, under cs_main, before the pointer escapes)
// rather than silent. Non-zero means a quiesce/checkpoint pairing is wrong.
std::atomic<uint64_t> g_offline_resolves{0};

std::atomic<uint64_t>* MyEpochSlot()
{
    if (t_epoch_slot == nullptr) {
        // ⚠️ THE EXIT RECORD IS OBTAINED FIRST, AND THE ORDER IS THE POINT.
        // This used to publish the slot into the registry, cache it in
        // t_epoch_slot, and only THEN call MyEpochRecord() to hand the slot to
        // the exit hook. MyEpochRecord() allocates: if that `new` threw and any
        // caller up the stack caught the exception, the slot was already
        // registered and cached but NO EXIT HOOK OWNED IT -- so the thread would
        // never retire it, and one unretired slot caps DrainGraveyard's minimum
        // FOR THE PROCESS LIFETIME. A permanent, silent pin, arrived at through
        // an allocation failure rather than a logic error.
        //
        // Obtaining the record first makes the failure harmless: if it throws,
        // nothing has been published, and the next call simply tries again.
        // Nothing between this line and the assignment below can throw.
        EpochThreadRecord& rec = MyEpochRecord();

        // ⚠️ THE SLOT IS OWNED UNTIL IT IS PUBLISHED (round-7 F38). The previous
        // comment here claimed "nothing between this line and the assignment
        // below can throw". THAT WAS FALSE and I wrote it: the `new` can throw,
        // the mutex lock can throw, and push_back can throw on reallocation. The
        // consequences were harmless -- an exception before push_back leaked one
        // word, after it left a registered slot no thread published into, which
        // reads as a permanently quiescent participant rather than a pin -- but
        // an overstated safety sentence is exactly what stops the next reader
        // checking, which is the same mistake as the wrong leak bound below.
        // unique_ptr makes the harmless part structural instead of argued.
        std::unique_ptr<std::atomic<uint64_t>> owned(new std::atomic<uint64_t>(0));
        std::atomic<uint64_t>* slot = owned.get();
        {
            std::lock_guard<std::mutex> lk(Registry().mu);
            Registry().slots.push_back(slot);   // may throw; `owned` still frees
        }
        // Published: the registry now owns it for the life of the process.
        (void)owned.release();

        // ⚠️ AND THE BOUND ON THAT LEAK IS *NOT* THE THREAD COUNT (round-7 F39).
        // This said "one machine word per participating thread, bounded by the
        // thread count, freed at exit" -- THE SAME MISTAKE I had just corrected
        // for connman's random_device one round earlier, in the same file, in my
        // own hand. Slots are retained per thread that EVER participated: the
        // exit hook RETIRES a slot (publishes the maximum epoch) and never
        // reclaims it, deliberately, because a drain on another thread may read
        // it after the owner is gone. So on a node whose miners restart on every
        // template update, this grows for the life of the process at one word
        // plus one vector entry per thread ever seen -- not per thread alive.
        //
        // ⚠️ ACCEPTED WITH A BUDGET, NOT JUST A COST (round-8 F54). "It grows" is
        // not a decision; a decision names the rate, the ceiling and what trips a
        // redesign:
        //   RATE. Slots accrue per thread that ever participated. The restarting
        //     populations are the miners (StopMining/StartMining on every template
        //     update, so ~1 worker-set per block) and the index sync loops (once
        //     each). At a 60 s target spacing and 4 mining workers that is ~5,760
        //     slots/day, ~2.1M/year.
        //   CEILING. Each slot is 8 bytes of atomic plus one pointer in
        //     Registry().slots: ~16 bytes all-in, so ~92 KB/day, ~34 MB/year of
        //     continuous mining. Memory is not the constraint.
        //   WHAT ACTUALLY TRIPS. DrainGraveyard is O(slots) per call, so the cost
        //     that matters is DRAIN LATENCY, not bytes. graveyard_occupancy_bench
        //     reports drain max/mean on every run.
        //   ⚠️ THE TRIGGER, AS A DATE AND NOT A MARGIN (round-9 F59). "2.5x margin"
        //     is a snapshot, and a snapshot of a quantity that GROWS says nothing
        //     about when it stops being true. Restated: at ~5,760 slots/day the
        //     50 ms threshold arrives at roughly 250,000-300,000 slots, which is
        //     **six to eight weeks of continuous mining**. Not "someday" -- inside
        //     a release cycle.
        //     (Measured today: 19.3 ms max at 500,000 entries with ~100,000 live
        //     slots-worth of survivors. 50 ms is the same number the
        //     deque-vs-vector note above uses as its flip condition.)
        //
        //   ⚠️ AND THE DECISION, because a trigger with no decision is a deferral
        //     wearing a threshold's clothes. NOT building the free list now.
        //
        //     ⚠️ AND THE MECHANISM IS NOT "THE BENCH IS THE GATE" -- that claim was
        //     wrong in two ways, both caught in round 10 (F66):
        //       * the CI leg is REPORT-ONLY, deliberately: three identical local
        //         runs measured 3.4 / 10.7 / 3.6 ms, a 3.1x spread, so a fixed
        //         millisecond gate on a shared runner would fire on noise;
        //       * and a fresh bench PROCESS never inherits a node's accumulated
        //         slots. The bench builds its own population from scratch, so it
        //         measures the SHAPE of the cost, never the value a long-running
        //         node has reached. It cannot observe the thing that grows.
        //
        //     THE REAL MECHANISM, stated so it has an owner and a reader: the
        //     growth is visible from a LIVE NODE, not from the bench --
        //     `LiveEpochParticipants()` and the periodic census both report slot
        //     counts, and `DrainGraveyard`'s cost is a function of that number. A
        //     node that has been mining for weeks is the only instrument that can
        //     say whether 250,000 slots has arrived. The bench's CI number is a
        //     REGRESSION signal on the per-slot cost (did a change make each slot
        //     more expensive?), which is a different and smaller question.
        //     Recorded as a follow-up rather than pretended to be solved here.
        //   THE SHAPE OF THE FIX, if it trips: a generation-stamped free list --
        //     a retired slot is reusable once every thread has passed the epoch in
        //     which it retired, which is this file's own rule applied one level
        //     down. Not built, because 2.5x is not a reason to build it.
        //
        // The bare cost, for the record: 8 bytes plus a pointer per historical
        // participant. Reuse would need a
        // free-list whose safety is the very lifetime problem this file exists to
        // solve -- a retired slot cannot be recycled until every thread that
        // might read it has passed an epoch, which is the same proof obligation
        // one level down. If it ever matters, the trigger is DrainGraveyard's
        // per-call cost, which is O(slots) and is already reported by
        // graveyard_occupancy_bench on every run.
        //
        // Twice now the wrong bound was the SAME error: naming the population as
        // "threads" when it is "threads that ever reached here". See
        // the project's lessons-learned log, "A LEAK WHOSE BOUND IS STATED WRONGLY".

        // The hook retires the slot from the record it is GIVEN, so it never
        // reads a thread_local at teardown. Set BEFORE the t_epoch_slot cache, so
        // there is no window in which this thread is a participant with no
        // retirer -- both assignments are noexcept, and the order documents which
        // one is load-bearing.
        rec.slot = slot;
        t_epoch_slot = slot;
    }
    return t_epoch_slot;
}

// ── THE DETECTOR: A THREAD THAT RESOLVES AND NEVER CHECKPOINTS ──────────────
//
// EpochRegistrationComplete() counts participants against a table, and a table
// is maintained by hand: the ninth thread that resolves block indices and forgets
// to checkpoint is added by someone who would also have forgotten the table row.
// A count alone therefore catches "a WIRED thread has not reached its checkpoint
// yet", not "an UNWIRED thread was added" -- which is the case that actually
// leaks. So the second one is detected mechanically instead, at the only place it
// can be seen without a list: the moment a raw pointer leaves cs_main.
//
// Recorded ONCE per thread (a thread_local flag, so the mutex is touched once in
// a thread's life and never on the hot path) and CLEARED when that thread later
// checkpoints -- so resolving before the first checkpoint, which every thread
// does during startup, is not an accusation. What survives to the startup census
// is exactly: threads that hold pointers and have made no promise.
struct UnregisteredResolvers {
    std::mutex mu;

    // ⚠️ THE COUNT IS AUTHORITATIVE; THE ID LIST IS DIAGNOSTICS. It used to be the
    // other way round -- the count WAS ids.size() + overflow, and withdrawal was an
    // erase-by-thread-id. The accounting therefore depended on a std::thread::id
    // still being readable when the withdrawal ran, and at thread exit it was not:
    // a withdrawal was traced firing with `recorded` true and `id`
    // DEFAULT-CONSTRUCTED ("thread::id of a non-executing thread"), so the erase
    // matched nothing and the accusation became PERMANENT.
    //
    // ⚠️ AND THAT TRACE HAD A CAUSE WORTH KNOWING, because the obvious reading of
    // it is wrong. It was NOT a torn write or a lost id. The exit hook was a
    // thread_local destructor, and on this toolchain those run AFTER emutls has
    // freed the storage they are destroying -- the `recorded`/`id` pair was being
    // read out of a freed 32-byte block that a STARTING thread had already
    // re-issued for its own `__cxa_thread_atexit` bookkeeping. `recorded` read as
    // the low byte of a heap pointer (true), `id` as that record's null `next`
    // (default). Making the count authoritative removed the dependency on `id` and
    // narrowed the failure, but could not close it: the block is freed either way.
    // The mechanism is fixed at EpochThreadRecord -- read that first.
    //
    // The phantom was not cosmetic. It fails EpochRegistrationComplete forever, so
    // the startup gate REFUSES TO START A HEALTHY NODE -- measured at roughly one
    // run in twenty of a thread-heavy suite, and only found because the flake rate
    // refused to go away under six successive fixes aimed at the wrong layer.
    //
    // A counter needs no lookup at teardown: the exit hook knows only "this thread
    // was recorded", from the record it is handed, and decrements.
    size_t live{0};                     // authoritative number of accused threads
    std::vector<std::thread::id> ids;   // best-effort, for the message only, capped
    size_t overflow{0};                 // ids beyond the cap (diagnostics only)
};

UnregisteredResolvers& Unregistered()
{
    // Leaked for the same reason as Registry(): ~UnregisteredRecordScope locks this
    // mutex from a thread_local destructor, which can run after static destruction.
    static UnregisteredResolvers* u = new UnregisteredResolvers();
    return *u;
}

constexpr size_t MAX_RECORDED_OFFENDERS = 8;

void ClearUnregisteredRecord();


// ⚠️ A PARTICIPATING THREAD THAT EXITS USED TO PIN THE GRAVEYARD FOR THE PROCESS
// LIFETIME. Its slot kept the last epoch it published, `DrainGraveyard` takes the
// MINIMUM across all slots, and nothing ever raised a dead thread's value again —
// so the minimum froze and NOTHING WAS EVER FREED AFTERWARDS. This is not exotic:
// the miner threads exit whenever mining stops, the index sync loops exit when they
// finish syncing, the RPC and websocket threads exit on Stop(). Any one of those
// permanently freezes reclamation, and the node then grows without bound while
// behaving perfectly — the same silent shape as a thread that never checkpoints,
// arrived at from the opposite direction.
//
// Found by the occupancy bench, not by reading: the run ended with 24,936 entries
// still in the graveyard and a final drain freeing ZERO with every thread quiescent.
//
// A thread that has exited holds no CBlockIndex*, so it must never lower the
// minimum. Retiring the slot to the maximum epoch says exactly that.
//
// ⚠️ THE HOOK IS A pthread KEY DESTRUCTOR, NOT A thread_local DESTRUCTOR, and the
// difference is the whole point — see EpochThreadRecord above. It is handed the
// record as its ARGUMENT and reads no thread-local storage, because by the time it
// runs, every thread_local block belonging to this thread has already been freed.
void EpochThreadRecordDtor(void* p)
{
    // POSIX has already set this thread's key value to NULL before calling us, and
    // nothing below touches thread-local storage, so no re-registration can occur
    // and this runs exactly once per thread.
    auto* rec = static_cast<EpochThreadRecord*>(p);
    if (rec == nullptr) return;

    // ⚠️ RETIRING IS A CLAIM TOO — "this thread holds nothing, ever again" — and it
    // was the one boundary that did not check. EpochCheckpoint and EpochQuiesce both
    // assert the hold count under test-time tracking; this publishes the strongest
    // statement of the three. The count is read from the RECORD; when it lived in a
    // thread_local this assertion was evaluating freed memory and could fire, or
    // fail to fire, on whatever the heap had put there.
    if (g_epoch_hold_tracking.load(std::memory_order_relaxed)) {
        ConsensusInvariant(rec->holds == 0);
    }

    // Only a thread that ever checkpointed has a slot; one that never did has
    // nothing to retire (and pins nothing, because it never made a promise).
    if (rec->slot != nullptr) {
        rec->slot->store(EPOCH_SLOT_RETIRED, std::memory_order_release);
    }

    // Withdraw the accusation, if this thread carried one. Same hook, because the
    // two used to be separate thread_local destructors and their SPLIT was itself a
    // trap: a thread's accusation was withdrawn by one and its slot retired by the
    // other, so the record count could reach zero while a slot still sat at 0
    // pinning the entire graveyard. One hook, one order, one place to read.
    if (rec->recorded) {
        rec->recorded = false;
        auto& u = Unregistered();
        std::lock_guard<std::mutex> lk(u.mu);
        if (u.live > 0) --u.live;
        bool listed = false;
        for (size_t i = 0; i < u.ids.size(); ++i) {
            if (u.ids[i] == rec->id) {
                u.ids.erase(u.ids.begin() + i);
                listed = true;
                break;
            }
        }
        // Not in the capped list means it was counted in `overflow`. Diagnostics
        // only — `live` above is the authoritative number either way.
        if (!listed && u.overflow > 0) --u.overflow;
    }

    delete rec;
}

void NoteIndexPointerResolved(uint64_t current_epoch)
{
    // Set by the offline branch below and consumed a few lines later, in the same
    // call. A local, because that is its entire lifetime.
    bool reresolve_after_offline = false;

    // The hot path for a participant that is ONLINE: two thread-local loads and a
    // predicted branch. No lock, no atomic.
    if (t_epoch_slot != nullptr && !t_epoch_offline) return;

    if (t_epoch_offline) {
        // ⚠️ A RESOLVE WHILE OFFLINE IS A DESIGN ERROR, MADE SAFE RATHER THAN
        // SILENT. The thread published "I hold nothing" before blocking and is now
        // taking a pointer without having re-entered — a quiesce/checkpoint pairing
        // is wrong somewhere. Re-entering HERE is safe: we are under cs_main and the
        // entry is still linked, so its eventual unlink gets a strictly higher stamp
        // than the epoch published now, and the drain cannot free it under us. The
        // counter is what makes the mispairing findable.
        g_offline_resolves.fetch_add(1, std::memory_order_relaxed);
        t_epoch_offline = false;
        t_epoch_slot->store(current_epoch, std::memory_order_release);

        // ⚠️ RE-RECORD, BECAUSE THE QUIESCE WITHDREW THE ACCUSATION. A thread that
        // was accused (slot 0, pinning) and then parked had its record withdrawn by
        // EpochQuiesce — correctly, since parking claims it holds nothing. If it
        // now resolves anyway, the claim is false and the accusation must come
        // back: re-entering at `current_epoch` alone pins only what is unlinked
        // AFTER this moment, and the census would report the thread as clean while
        // it holds a pointer it took after promising it would not.
        //
        // The recording path below does exactly that, so fall through to it rather
        // than returning here. The slot is already non-null, so it is not
        // re-created at 0 — the epoch published above is the correct pin for a
        // pointer resolved at this instant, under cs_main, while the entry is still
        // linked.
        reresolve_after_offline = true;
    }

    // A thread that came back online through the path above re-records below, so
    // that a quiesce-withdrawn accusation is restored the moment its claim is
    // falsified.
    if (reresolve_after_offline) {
        // ⚠️ THIS BRANCH RECORDED AN ACCUSATION WITHOUT COUNTING IT. It set
        // `recorded` and pushed the id, but never `++u2.live` -- while EVERY
        // withdrawal path (ClearUnregisteredRecord and the exit hook) does
        // `--u2.live` off that same `recorded` flag. So a thread that quiesced and
        // then resolved anyway ATE ANOTHER THREAD'S ACCUSATION on its way out: an
        // UNDER-count, the opposite direction to the phantom, and the direction
        // that matters more -- an accusation silently cancelled is a real leaking
        // thread the census stops reporting.
        //
        // Found by the decorrelated reader while tracing the phantom, not by any
        // arm here. It survived because `live` became authoritative only in the
        // fold, and this branch was written before that; the count and the
        // flag were consistent when the count WAS the list.
        auto& u2 = Unregistered();
        EpochThreadRecord& me2 = MyEpochRecord();
        if (!me2.recorded) {
            me2.recorded = true;
            me2.id = std::this_thread::get_id();
            std::lock_guard<std::mutex> lk2(u2.mu);
            ++u2.live;                                 // authoritative -- see above
            if (u2.ids.size() < MAX_RECORDED_OFFENDERS) u2.ids.push_back(me2.id);
            else ++u2.overflow;
        }
        return;
    }

    // ⚠️ NO SLOT MEANS NO PIN, AND THAT WAS THE UAF DIRECTION. A thread that
    // resolves and has never checkpointed used to be merely RECORDED: it had no
    // slot, so DrainGraveyard's minimum ignored it entirely and went on freeing
    // the very entry it was holding. The startup gate refuses such a node, but the
    // PERIODIC census only logs while the drain keeps freeing — so between spawn
    // and the next census, an unregistered resolver was read-after-free bait.
    //
    // Creating the slot at value 0 inverts the direction: 0 is below every stamp,
    // so the drain refuses to free ANYTHING while this thread holds a pointer and
    // has made no promise. That is a loud, bounded-by-the-operator leak instead of
    // a use-after-free, and it is the direction every other rule here takes.
    auto* slot = MyEpochSlot();   // created at 0, and 0 pins everything
    (void)slot;

    EpochThreadRecord& me = MyEpochRecord();
    if (me.recorded) return;
    me.recorded = true;
    me.id = std::this_thread::get_id();

    auto& u = Unregistered();
    std::lock_guard<std::mutex> lk(u.mu);
    ++u.live;                                  // authoritative
    if (u.ids.size() < MAX_RECORDED_OFFENDERS) {
        u.ids.push_back(me.id);                // best-effort, for the diagnostic
    } else {
        ++u.overflow;
    }
}

// Called from the first checkpoint of a thread that had already resolved: it has
// now made the promise, so the accusation is withdrawn.
void ClearUnregisteredRecord()
{
    // Called from a LIVE thread (a checkpoint or a quiesce). The EXIT path is
    // EpochThreadRecordDtor, which does the same withdrawal from a record it is
    // handed rather than one it looks up — that asymmetry is the fix, not a
    // duplication to be tidied away. See EpochThreadRecord.
    EpochThreadRecord& me = MyEpochRecord();
    if (!me.recorded) return;
    me.recorded = false;
    auto& u = Unregistered();
    std::lock_guard<std::mutex> lk(u.mu);
    if (u.live > 0) --u.live;           // authoritative, needs no lookup
    for (size_t i = 0; i < u.ids.size(); ++i) {
        if (u.ids[i] == me.id) { u.ids.erase(u.ids.begin() + i); return; }
    }
    if (u.overflow > 0) --u.overflow;   // best-effort tidy of the diagnostic list
}

}  // namespace

void CChainState::EpochCheckpoint(const char* name)
{
    // ⚠️ A NAMELESS CHECKPOINT ON AN UNNAMED THREAD IS INERT, AND THE HEADER ALREADY
    // SAID WHY BEFORE THE CODE DID IT. EpochOfflineScope's constructor gates its
    // re-entry behind m_active precisely because "a nameless checkpoint would
    // publish the current epoch and UNPIN a thread that may be holding a pointer at
    // slot 0" — and then EpochOnlineWindow's constructor called this unconditionally,
    // which is that same unpin through the other scope. Convergent 3/3 in round 5,
    // and a contradiction between two comments a dozen lines apart in one header.
    //
    // The rule the whole mechanism rests on: A THREAD PUBLISHES A PROMISE ONLY IF IT
    // HAS DECLARED ITSELF. An unnamed thread has declared nothing, may be pinning at
    // slot 0 after a resolve, and must stay exactly where it is. Naming yourself is
    // how you become able to make promises — EpochCheckpoint(name) below.
    if (name == nullptr && t_epoch_name == nullptr) {
        static std::atomic<bool> reported{false};
        bool expected = false;
        if (reported.compare_exchange_strong(expected, true)) {
            std::cerr << "[Chain] NOTE: a nameless checkpoint was made by a thread "
                         "with no registered participant name. Ignored: an "
                         "undeclared thread must not publish a promise, because it "
                         "may be pinning a pointer it resolved. Give that thread a "
                         "named checkpoint at its loop top." << std::endl;
        }
        return;
    }

    // Publish "I am now at the current global epoch, and I hold no CBlockIndex*".
    // acquire on the read / release on the store: a drain that observes this value
    // must also observe everything this thread did before the checkpoint.
    // A checkpoint claims "I hold no CBlockIndex* at this instant" just as loudly
    // as a quiesce does; under test-time hold tracking it is checked the same way.
    if (g_epoch_hold_tracking.load(std::memory_order_relaxed)) {
        ConsensusInvariant(MyEpochRecord().holds == 0);
    }

    const uint64_t now = m_globalEpoch.load(std::memory_order_acquire);
    MyEpochSlot()->store(now, std::memory_order_release);
    t_epoch_offline = false;   // re-entering the quiescent-state calculation

    // Register THIS thread's exit hook. MyEpochSlot() above already created the
    // record and stored the slot in it, so this is a statement of intent rather
    // than a load-bearing call -- but it is kept because the old version of this
    // line WAS load-bearing and the reason is worth carrying: a thread that never
    // reaches its exit hook never retires its slot, and one unretired slot caps
    // reclamation for the process lifetime.
    (void)MyEpochRecord();

    // This thread may have resolved a pointer before reaching its first
    // checkpoint -- every thread does, during startup. It is a participant now,
    // so it is no longer an offender.
    ClearUnregisteredRecord();

    // Answer the declaration made at this thread's spawn site. Once only: the
    // name is passed on every loop iteration and this costs a predicted branch.
    // ⚠️ ONE THREAD, ONE NAME — AND NOTHING CHECKED IT. `t_epoch_name` is set by
    // the FIRST named checkpoint and never revisited, so a thread that registers as
    // "rpc-accept" and later checkpoints as "rpc-worker" silently keeps the first
    // name: the second pool's registration count comes up short and the census
    // either fails for an invented reason or is satisfied by the wrong thread. The
    // scopes make this easy to do by accident, because a name is chosen per SITE
    // while a slot belongs to a THREAD. Refuse it out loud.
    if (name != nullptr && t_epoch_name != nullptr &&
        std::strcmp(name, t_epoch_name) != 0) {
        std::cerr << "[Chain] FATAL: thread registered as '" << t_epoch_name
                  << "' is now checkpointing as '" << name
                  << "'. A thread must carry ONE participant name: slots belong to "
                  << "threads, names to declarations, and the census compares "
                  << "counts per name." << std::endl;
        ConsensusInvariant(false);
    }

    if (name != nullptr && t_epoch_name == nullptr) {
        t_epoch_name = name;
        std::lock_guard<std::mutex> lk(Registry().mu);
        // COUNTED PER THREAD, not inserted as a name: a pool of sixteen
        // `rpc-worker`s must produce sixteen registrations, or the census is
        // satisfied by whichever one happened to start first.
        Registry().registered[name] += 1;
    }
}

bool CChainState::EpochQuiesce()
{
    // ⚠️ FAIL CLOSED ON AN UNREGISTERED THREAD, AND REPORT WHETHER WE DID. A
    // thread with no registered name is one whose participation nobody declared: it
    // may have resolved a pointer and be pinning at slot 0 (see
    // NoteIndexPointerResolved), and publishing RETIRED for it would UNPIN A HOLDER
    // -- the exact use-after-free direction this file exists to remove, arriving
    // through a different door. An unregistered thread therefore stays ONLINE and
    // keeps pinning, and the scope that asked becomes inert.
    //
    // Reachable in production: CWebSocketServer::SocketWrite is called from
    // SendToClient / Broadcast, which run on threads other than the websocket
    // server thread.
    if (t_epoch_name == nullptr) {
        static std::atomic<bool> reported{false};
        bool expected = false;
        if (reported.compare_exchange_strong(expected, true)) {
            std::cerr << "[Chain] NOTE: an epoch scope was opened on a thread with "
                         "no registered participant name. It stays ONLINE (pinning) "
                         "rather than publishing a promise nobody declared. If that "
                         "thread resolves block indices, give it a named checkpoint "
                         "at its loop top." << std::endl;
        }
        return false;
    }

    // GO OFFLINE: "I am about to block, and I hold no CBlockIndex*."
    //
    // ⚠️ THIS EXISTS BECAUSE "CHECKPOINT BEFORE THE WAIT" WAS NOT ENOUGH, AND THE
    // DESIGN NOTE'S CLAIM THAT AN RPC SERVER PARKED IN accept() PINS NOTHING WAS
    // FALSE. Publishing epoch E before blocking pins every entry unlinked after E
    // for as long as the thread stays parked: the slot never advances while it is
    // in cv.wait() or accept(). At the measured ingress ceiling one parked hour is
    // ~37M entries. Bounding the pin by "one unit of work" is only true of a thread
    // that keeps looping.
    //
    // The fix is the RCU offline/online protocol: a blocked thread leaves the
    // quiescent-state calculation entirely, exactly as a thread that has exited
    // does, and re-enters BEFORE it resolves anything. EpochOfflineScope pairs the
    // two so no wake path can forget the second half.
    // ⚠️ ORDER MATTERS, AND IT WAS WRONG: THE CHECKS COME FIRST. This used to
    // withdraw the accusation and publish RETIRED and only then assert the hold
    // count — so a thread quiescing with a pointer in hand had already unpinned
    // itself and dropped its own accusation before anything objected. On a build
    // where the invariant does not abort, the damage was done. Check, then act.
    if (g_epoch_hold_tracking.load(std::memory_order_relaxed)) {
        ConsensusInvariant(MyEpochRecord().holds == 0);
    }

    // ⚠️ REFUSES AN OFFLINE *STATE*, WHICH IS NARROWER THAN "REFUSES NESTING",
    // AND THE PREVIOUS COMMENT OVERSTATED IT. What this rejects is quiescing while
    // the flag is already set. It does NOT reject a live outer SCOPE whose flag has
    // since been cleared, so both of these pass:
    //
    //     offline -> EpochOnlineWindow (clears the flag) -> offline
    //     offline -> an instrumented resolve (clears the flag) -> offline
    //
    // The first is the legal nest by design. The second is a genuine gap: a resolve
    // inside an offline scope re-enters the thread, after which a further quiesce
    // looks like a first one. Closing it needs protocol state per scope rather than
    // a single bool. Recorded as the narrower guarantee that is actually true
    // today, rather than claimed away.
    //
    // (The earlier example -- HandleClient's scope enclosing socket_write's -- is no
    // longer live: F12 braced both to their own blocking calls.)
    //
    // A counter instead of a refusal would make nesting "work" and hide the design
    // error, which is why this is a refusal and not a depth count.
    ConsensusInvariant(!t_epoch_offline);

    // ⚠️ DEFENSIVE, AND CURRENTLY UNREACHABLE AS A CLEARER — SAY SO RATHER THAN
    // IMPLY IT STILL FIRES. The round-4 fail-closed rule above means only a thread
    // with a registered NAME reaches this line; a name is set only by
    // EpochCheckpoint(name), which itself calls ClearUnregisteredRecord(); and a
    // thread with a slot is never re-recorded (NoteIndexPointerResolved records only
    // when t_epoch_slot == nullptr). So by the time any thread can quiesce, its
    // accusation is already withdrawn and this call finds nothing.
    //
    // It stays because the reasoning above is a CHAIN OF THREE PRECONDITIONS, any of
    // which a future change could break — and if one does, the claim "offline means I
    // hold nothing" and a standing accusation would both be live at once. Kept as a
    // guard, not as a mechanism, and the F15 arm now asserts the unreachability
    // instead of pretending to exercise it.
    //
    // Added the withdrawal here for a case an earlier fix removed. That is a
    // fold subsuming an earlier fold, which is worth noticing rather than leaving as
    // two fixes that look independent.
    ClearUnregisteredRecord();

    t_epoch_offline = true;
    MyEpochSlot()->store(EPOCH_SLOT_RETIRED, std::memory_order_release);
    return true;
}

bool CChainState::IsEpochParticipant()
{
    return t_epoch_name != nullptr;
}

uint64_t CChainState::OfflineResolveCount()
{
    return g_offline_resolves.load(std::memory_order_relaxed);
}

void CChainState::DeclareEpochParticipant(const char* name, size_t count)
{
    // Called by whoever spawns the threads, AFTER the spawns succeed. This is the
    // executable half of the wiring census: it cannot drift from the set of
    // threads that actually exist, because the same code creates both.
    //
    // `count` is how many threads carry this name. A pool passes its size, so the
    // census fails if fifteen of sixteen workers reach their checkpoint.
    std::lock_guard<std::mutex> lk(Registry().mu);
    Registry().declared[name] += count;
}

size_t CChainState::DeclaredEpochParticipants() const
{
    std::lock_guard<std::mutex> lk(Registry().mu);
    size_t n = 0;
    for (const auto& kv : Registry().declared) n += kv.second;
    return n;   // THREADS declared, not names
}

size_t CChainState::LiveEpochParticipants() const
{
    // ⚠️ RETIRED SLOTS ARE EXCLUDED, AND THE OLD NAME LIED ABOUT THAT. This was
    // RegisteredEpochThreads() returning slots.size() -- a HISTORICAL count, since
    // slots are never removed (a drain on another thread may read one after its
    // owner exits). A caller asking "how many threads participate right now" got
    // every thread that ever did. Retired and offline slots hold the max epoch and
    // pin nothing, so they are not participants for any purpose a caller has.
    std::lock_guard<std::mutex> lk(Registry().mu);
    size_t live = 0;
    for (std::atomic<uint64_t>* slot : Registry().slots) {
        if (slot->load(std::memory_order_acquire) != EPOCH_SLOT_RETIRED) ++live;
    }
    return live;
}

size_t CChainState::EverRegisteredEpochSlots() const
{
    // The historical count, named as such: total slots ever created, retired ones
    // included. Only useful for diagnostics about churn.
    std::lock_guard<std::mutex> lk(Registry().mu);
    return Registry().slots.size();
}

size_t CChainState::UnregisteredResolverThreads(std::string& detail) const
{
    auto& u = Unregistered();
    std::lock_guard<std::mutex> lk(u.mu);
    const size_t n = u.live;            // authoritative; ids/overflow are for text
    if (n == 0) { detail.clear(); return 0; }

    std::ostringstream os;
    os << n << " thread(s) obtained a CBlockIndex* and have NEVER checkpointed";
    if (!u.ids.empty()) {
        os << " (ids:";
        for (const auto& id : u.ids) os << ' ' << id;
        os << ')';
    }
    if (u.overflow > 0) os << " (+" << u.overflow << " beyond the record cap)";
    detail = os.str();
    return n;
}

bool CChainState::EpochRegistrationComplete(std::string& why) const
{
    // A THREAD THAT NEVER REGISTERS PINS THE GRAVEYARD FOREVER. That is the safe
    // direction -- nothing is freed on the account of a thread that made no
    // promise -- but it is a LEAK, and a silent one: the node runs correctly and
    // memory grows without bound, which is the worst shape a defect can take. So
    // it is asserted at startup rather than trusted.
    //
    // TWO INDEPENDENT FAILURES, and they catch different mistakes:
    //
    //   (1) DECLARED BUT NOT REGISTERED. A spawn site declared a participant and
    //       that thread has not reached its first checkpoint. Named, not counted,
    //       so the diagnostic says which thread. Catches a checkpoint that was
    //       removed, mis-placed after a blocking wait, or never reached.
    //
    //   (2) RESOLVED WITHOUT EVER CHECKPOINTING. Observed at the moment a raw
    //       pointer left cs_main -- no list involved. This is the one that catches
    //       the NINTH THREAD: whoever adds a thread and forgets the checkpoint is
    //       the same person who would forget to declare it, so (1) alone would say
    //       nothing. (2) needs nobody to remember anything.
    std::vector<std::string> missing;
    {
        std::lock_guard<std::mutex> lk(Registry().mu);
        for (const auto& kv : Registry().declared) {
            auto it = Registry().registered.find(kv.first);
            const size_t have = (it == Registry().registered.end()) ? 0 : it->second;
            if (have < kv.second) {
                missing.push_back(kv.first + " (" + std::to_string(have) + " of " +
                                  std::to_string(kv.second) + " threads)");
            }
        }
    }
    std::string rogue_detail;
    const size_t rogue = UnregisteredResolverThreads(rogue_detail);
    if (missing.empty() && rogue == 0) return true;

    std::ostringstream os;
    os << "deferred reclamation: ";
    if (!missing.empty()) {
        os << missing.size() << " declared thread(s) have never checkpointed [";
        for (size_t i = 0; i < missing.size(); ++i) {
            if (i) os << ", ";
            os << missing[i];
        }
        os << "]. ";
    }
    if (rogue > 0) {
        os << rogue_detail << " -- these HOLD POINTERS and made no promise. ";
    }
    os << "A thread that never checkpoints PINS THE GRAVEYARD FOR THE PROCESS "
          "LIFETIME -- memory grows without bound while the node behaves "
          "correctly. Add EpochCheckpoint(\"<name>\") at that thread's "
          "no-pointer-held boundary (BEFORE any blocking wait, not after the "
          "work), or, if it provably never resolves a CBlockIndex*, do not "
          "declare it and add it to the exclusion list in "
          "docs/contracts/deferred-reclamation-quiescence-proof.md.";
    why = os.str();
    return false;
}

void CChainState::SetEpochHoldTrackingForTest(bool on)
{
    g_epoch_hold_tracking.store(on, std::memory_order_relaxed);
}

void CChainState::NoteEpochPointerHeld(int delta)
{
    // Refuse the unbalanced call rather than absorbing it: a stray -1 would drive
    // the count under the holds a caller really has and quietly disable the
    // boundary assertions, which is worse than no tracking at all.
    EpochThreadRecord& rec = MyEpochRecord();
    ConsensusInvariant(rec.holds + delta >= 0);
    rec.holds += delta;
}

void CChainState::SetDeepDrainInvariantsForTest(bool on)
{
    // Turns the exhaustive "no live entry names this as pprev" scan back on. It is
    // O(map) PER FREED ENTRY -- measured 0.73 ms per entry at 50,000 entries, so
    // ~7 ms each at the 500,000 cap -- which is why production runs the O(log n)
    // in-degree check instead and the test suites turn this on to corroborate it.
    m_deepDrainInvariants.store(on, std::memory_order_relaxed);
}

void CChainState::SetEvictionImmediateFreeForTest(bool on)
{
    // Never called from production code -- grep is the enforcement, and the only
    // caller is src/test/blockindex_uaf_asan_arm.cpp. Turning this on reproduces
    // the pre-deferral behaviour exactly: the evictor destroys the CBlockIndex at
    // the unlink, while other threads may still hold pointers to it.
    m_immediateFreeForTest.store(on, std::memory_order_relaxed);
}

bool CChainState::AwaitEpochRegistration(int timeout_ms, std::string& why)
{
    // Threads start asynchronously, so at the instant the last one is spawned
    // some have not yet reached their first checkpoint. That is not a defect --
    // running INDEFINITELY with a participant missing is. So this polls to a
    // deadline and then reports; the caller decides what a failure means.
    //
    // Every checkpoint is placed BEFORE its thread's blocking wait, so a thread
    // reaches its first one as soon as it starts running -- it does not need any
    // work to arrive. A participant still missing after seconds is therefore a
    // thread that never checkpoints, not a thread that is merely idle.
    // The deadline is generous ON PURPOSE. Every checkpoint is placed BEFORE its
    // thread's blocking wait, so a thread reaches its first one as soon as it is
    // scheduled — it needs no work to arrive. Seconds would be enough on an idle
    // machine; the callers pass a minute so that a loaded or virtualised host
    // cannot be refused a start over scheduling latency. A participant still
    // missing after that is a thread that never checkpoints, not a slow one.
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    for (;;) {
        if (EpochRegistrationComplete(why)) return true;
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

size_t CChainState::DrainGraveyard()
{
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    if (m_graveyard.empty()) return 0;

    // The minimum epoch across every registered thread. A thread sitting at 0 has
    // never checkpointed, so it makes no promise and pins the whole graveyard —
    // the SAFE direction.
    //
    // ⚠️ AN EMPTY REGISTRY USED TO FREE EVERYTHING, AND THE COMMENT HERE CLAIMED
    // THE OPPOSITE. `safe_epoch` starts at the global epoch and is only ever
    // LOWERED by a registered slot — so with NO slots at all nothing lowered it,
    // the `safe_epoch == 0` guard never fired (the global epoch starts at 1), and
    // every graveyard entry was freed on the spot. NO PARTICIPANTS MEANS NO
    // PROMISES: nothing may be freed.
    uint64_t safe_epoch;
    {
        std::lock_guard<std::mutex> lk(Registry().mu);
        if (Registry().slots.empty()) return 0;
        safe_epoch = m_globalEpoch.load(std::memory_order_acquire);
        for (std::atomic<uint64_t>* slot : Registry().slots) {
            const uint64_t v = slot->load(std::memory_order_acquire);
            if (v < safe_epoch) safe_epoch = v;
        }
    }
    if (safe_epoch == 0) {
        // A thread holds a pointer and has made no promise: its slot was created at
        // 0 by NoteIndexPointerResolved precisely so this refusal happens. Say so,
        // or an operator watching memory grow is left to guess.
        std::string detail;
        if (UnregisteredResolverThreads(detail) > 0 &&
            m_graveyard.size() >= m_graveyardWarnAt) {
            std::cerr << "[Chain] ⚠️  DRAIN REFUSED: " << detail
                      << ". Nothing can be freed while a thread holds a "
                      << "CBlockIndex* and has never checkpointed." << std::endl;
        }
        return 0;
    }

    // ── THE CUTOFF, NOT A FULL WALK ────────────────────────────────────────
    //
    // ⚠️ THIS USED TO WALK AND REBUILD THE WHOLE GRAVEYARD ON EVERY CALL, EVEN WHEN
    // NOTHING COULD BE FREED. In the PINNED regime — one slow or parked participant
    // — the graveyard grows at the ingress rate while every 1 Hz drain copies all of
    // it under cs_main, so the lock hold grows linearly with the time since the pin.
    // CON-27's class again, and the 6.1 ms measurement did not show it because it
    // was taken in the DRAINING regime.
    //
    // The vector is already sorted: stamps come from fetch_add under cs_main, so
    // they strictly increase, and entries are appended in that order. The first
    // entry answers "is anything freeable at all?" in O(1), and a binary search
    // finds the cutoff in O(log G). The survivors ARE moved by the erase below —
    // this line used to claim otherwise, which is the opposite of what a vector
    // erase does and contradicted the corrected comment twenty lines down.
    // ⚠️ AN ENDPOINT SANITY CHECK, NOT A SORTEDNESS PROOF — and calling it the
    // latter was wrong. `front < back` passes for [2, 1, 3]: it cannot detect an
    // out-of-order interior, which is exactly what would break the binary search.
    // It is here because it is O(1) and catches a gross inversion (a stamp assigned
    // out of order, a container mutated elsewhere); the REAL guarantee comes from
    // the append path, where stamps are taken from fetch_add under cs_main and
    // therefore increase by construction. The full check runs under the deep-drain
    // switch below.
    ConsensusInvariant(m_graveyard.size() < 2 ||
                       m_graveyard.front().unlinked_epoch <
                           m_graveyard.back().unlinked_epoch);

    if (m_graveyard.front().unlinked_epoch > safe_epoch) return 0;   // O(1) early-out

    if (m_deepDrainInvariants.load(std::memory_order_relaxed)) {
        // The sortedness the fast path rests on, checked rather than assumed.
        for (size_t i = 1; i < m_graveyard.size(); ++i) {
            ConsensusInvariant(m_graveyard[i - 1].unlinked_epoch <
                               m_graveyard[i].unlinked_epoch);
        }
    }

    // FREE WHEN EVERY THREAD HAS REACHED THE UNLINK EPOCH, NOT PASSED IT.
    //
    // ⚠️ THE PROOF THAT EQUALITY IS SAFE LIVES HERE, NOT IN A REVIEW THREAD. Two
    // external panels (round 1 and round 9) independently called this comparator a
    // BLOCKER — the same false positive, nine rounds apart — because the one fact
    // that settles it was not at the site. It is now:
    //
    //     THE STAMP IS POST-INCREMENT.  `m_globalEpoch.fetch_add(1, acq_rel) + 1`
    //     (this file, the evictor's push_back). So an entry unlinked when the
    //     counter held N is stamped N+1.
    //
    //     A CHECKPOINT ONLY EVER *LOADS*.  `MyEpochSlot()->store(m_globalEpoch
    //     .load(acquire))`. A thread that checkpointed before the unlink therefore
    //     published at most N, which is STRICTLY LESS THAN the stamp N+1.
    //
    //     THE EVICTOR IS THE ONLY WRITER of the counter, one fetch_add per unlink,
    //     under cs_main. Nothing else can advance it between the two.
    //
    // Therefore `slot == stamp` means the thread stood at a no-pointer boundary at
    // or after the unlink, never before it: equality is EXACT, and `<` would simply
    // retain every entry for one extra epoch with no safety gained. The review
    // objection ("if fetch_add returned the PRE-increment value, equality would be a
    // UAF") is correct in the abstract and is why the `+ 1` is load-bearing rather
    // than cosmetic — so the mutation harness now flips it to pre-increment and the
    // suite must die (arm "F55" in scripts/red_arms_pr198_r1_folds.sh).
    //
    // ⚠️ This was `>=` and that is an off-by-one in the one rule the whole mechanism
    // rests on. A thread's slot holds the epoch at which it last stood at a boundary
    // HOLDING NOTHING. If that value is >= the epoch in which the entry was
    // unlinked, then at that boundary the thread held no pointer, and anything it
    // has acquired since was resolved from a map the entry had already left. So
    // reaching the unlink epoch is sufficient; requiring strictly greater meant
    // nothing was ever freed until an unrelated later eviction bumped the counter.
    const auto cut = std::upper_bound(
        m_graveyard.begin(), m_graveyard.end(), safe_epoch,
        [](uint64_t epoch, const GraveyardEntry& e) { return epoch < e.unlinked_epoch; });

    size_t freed = 0;
    for (auto it = m_graveyard.begin(); it != cut; ++it) {
        // ---- INVARIANTS AT THE MOMENT OF THE ACTUAL FREE ------------------
        CBlockIndex* n = it->node.get();

        // (1) pnext is set only for active-chain members, and active-chain
        //     ancestors are pinned by eviction clause (a), so an entry with pnext
        //     set is never evictable. A walk from a graveyard entry therefore
        //     terminates immediately rather than re-entering the live map.
        ConsensusInvariant(n->pnext == nullptr);

        // (2) pskip is inert repo-wide (only ever assigned nullptr or copied; no
        //     BuildSkip exists). If BuildSkip is ever implemented this fires,
        //     which is the point — a tripwire on a future change.
        ConsensusInvariant(n->pskip == nullptr);

        // (3) NOTHING LIVE MAY STILL NAME IT AS pprev.
        //
        //     ⚠️ THIS CHECK WAS A TAUTOLOGY AND PROVED NOTHING. It read
        //     `it_deg == m_inDegree.end() || it_deg->second == 0` — but
        //     LeafIndexOnErase erased the victim's in-degree row at UNLINK, so at
        //     free time the first disjunct was ALWAYS true and the assertion could
        //     not fail for any input. The row is now KEPT from unlink until free
        //     exactly so this can be a real check, and erased here.
        const auto it_deg = m_inDegree.find(n);
        ConsensusInvariant(it_deg != m_inDegree.end());   // kept until this moment
        ConsensusInvariant(it_deg->second == 0);          // and still a leaf
        m_inDegree.erase(it_deg);

        //     The exhaustive scan is what validates m_inDegree ITSELF rather than
        //     trusting it, so it stays — behind a runtime switch the suites turn on,
        //     because it is O(map) per freed entry (0.73 ms each at n=50,000).
        //     `#ifndef NDEBUG` was tried and is a FALSE claim about this repo:
        //     NDEBUG is defined nowhere (Makefile:1396-1401), and chain.cpp is
        //     compiled once into CORE_OBJECTS and linked into both the node and the
        //     tests, so no per-object flag separates them either.
        if (m_deepDrainInvariants.load(std::memory_order_relaxed)) {
            for (const auto& kv : mapBlockIndex) {
                ConsensusInvariant(kv.second->pprev != n);
            }
        }

        it->node.reset();   // the actual free
        ++freed;
    }

    // The freed prefix is erased and the survivors keep their order and their
    // stamps, so the next call's O(1) early-out still holds. NOTE the survivors ARE
    // touched: erase moves them down. An earlier comment here claimed "only the
    // freed prefix is touched", which is the opposite of what a vector erase does
    // and would have misled the next reader about the cost.
    //
    // ⚠️ THIS ERASE MOVES THE SURVIVING SUFFIX, AND THAT IS A DELIBERATE,
    // MEASURED CHOICE. An external seat flagged it as O(G) per partial reclamation
    // and proposed a deque; the deque was implemented and measured 45% SLOWER at
    // the scale that actually occurs (drain max 28.0 ms vs 19.3 ms, mean 1.5 vs
    // 1.0, same fixture and configuration) — 16-byte entries move contiguously
    // faster than a deque iterates chunks and destroys across segments. See the
    // container's declaration in chain.h for the numbers and for the threshold at
    // which the asymptotics would win.
    m_graveyard.erase(m_graveyard.begin(), cut);

    // The warn threshold is a high-water mark, not a rate: once the graveyard has
    // drained back down, a later climb should report again.
    if (m_graveyard.size() * 2 < m_graveyardWarnAt && m_graveyardWarnAt > 1024) {
        m_graveyardWarnAt /= 2;
    }
    return freed;
}

bool CChainState::LeafWorkOrder::operator()(const CBlockIndex* a,
                                            const CBlockIndex* b) const
{
    // LOWEST work first: the evictor wants the cheapest victim at begin().
    // ChainWorkGreaterThan is the ONLY valid chainWork comparison — nChainWork is
    // a uint256 and is NOT memcmp-comparable, so operator< / memcmp would give a
    // wrong order silently (the same trap the evictor's old scan documented).
    if (ChainWorkGreaterThan(b->nChainWork, a->nChainWork)) return true;   // a < b
    if (ChainWorkGreaterThan(a->nChainWork, b->nChainWork)) return false;  // a > b
    // Equal work: break by hash so the order is TOTAL and deterministic. Without
    // a tiebreak, std::set treats equal-work entries as duplicates and silently
    // drops all but one — which would make the index disagree with mapBlockIndex
    // and under-evict forever.
    return a->GetBlockHash() < b->GetBlockHash();
}

void CChainState::LeafIndexOnInsert(CBlockIndex* pnew)
{
    if (!pnew) return;
    // A newly inserted entry has no children yet, so it is a leaf by definition.
    m_inDegree[pnew];                       // default-construct to 0 if absent
    m_evictableLeaves.insert(pnew);
    // Its parent just gained a child and is therefore no longer a leaf.
    if (pnew->pprev) {
        m_inDegree[pnew->pprev] += 1;
        m_evictableLeaves.erase(pnew->pprev);
    }
}

void CChainState::LeafIndexOnErase(CBlockIndex* pgone)
{
    if (!pgone) return;
    m_evictableLeaves.erase(pgone);

    // ⚠️ THE VICTIM'S OWN in-degree ROW IS DELIBERATELY *NOT* ERASED HERE. It used
    // to be, and that is what made the drain's free-time "nobody names this as
    // pprev" assertion a TAUTOLOGY: by the time the entry was freed its row was
    // already gone, so the `== end()` disjunct always held. The row is kept until
    // DrainGraveyard actually frees the node, where it is asserted to be zero and
    // erased. Between unlink and free the key belongs to a graveyard entry, which
    // is why LeafIndexMatchesBruteForce accounts for graveyard entries explicitly
    // rather than comparing raw sizes. Cleanup() drops the whole map, so nothing
    // leaks a row there.
    // The parent lost a child; if that was its last, the parent becomes a leaf
    // and is now itself a candidate for eviction (the cascade the multi-pass
    // loop used to discover by rescanning).
    if (pgone->pprev) {
        auto it = m_inDegree.find(pgone->pprev);
        if (it != m_inDegree.end()) {
            if (it->second > 0) it->second -= 1;
            if (it->second == 0) m_evictableLeaves.insert(pgone->pprev);
        }
    }
}

// ============================================================================
// THE PIN CLAUSES AND THE RAW-POINTER LEDGER — PRESERVED, NOT DELETED.
//
// Replaced the build-the-whole-pinned-set evictor with the leaf
// side index above. The CODE these comments annotated is gone; the REASONING is
// not obsolete — IsLeafPinnedDirect implements exactly these four clauses,
// reduced by the leaf lemma to direct tests, and the landmine ledger is a
// statement about raw CBlockIndex* holders that is unaffected by how a victim
// gets selected.
//
// Kept because they carry corrections from three review rounds — the clause-(d)
// parent-pin hole, the false best-header-tip pin, the candidate bound and what
// it does and does not prove — and register rows CON-25/26/27 cite them. A
// refactor that silently drops the reasoning behind the code it rewrites is how
// the next reviewer re-derives a settled question, or re-opens a closed hole.
//
// WHERE EACH CLAUSE NOW LIVES: (a) tip compare, (b) candidate-set lookup,
// (c) the HAVE_DATA/validity flag test, (d) the pending-snapshot lookup — all in
// IsLeafPinnedDirect, all O(1)/O(log n) because a leaf is never a strict
// ancestor and therefore can never be pinned transitively.
// ============================================================================
    // ---- (2) Build the pinned set (never evicted) ------------------------
    // (a) every ancestor of the active tip.
    // (b) every reorg candidate AND all of its pprev ancestors.
    //
    //     ⚠️ WHAT BOUNDS THIS SET — the question the external panel put first, and
    //     the one this file previously did not answer. Since the cap is advisory,
    //     the pinned set IS the floor on memory: whatever cannot be evicted is
    //     what the node must hold. So "can an attacker grow the candidate set?"
    //     decides whether a remote party can drive that floor up.
    //
    //     HEADERS ALONE CANNOT, and the bound is a validity level, not a policy.
    //     Every `m_setBlockIndexCandidates.insert` in this file — grep it; there
    //     are exactly three, two in the useNewPath arm of the connect path (the
    //     arriving block, and the ACTIVE TIP, which is already on the active
    //     chain and so already pinned by clause (a)) and one in
    //     RecomputeCandidates() — is gated by IsBlockACandidateForActivation(),
    //     which requires `(nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TRANSACTIONS`
    //     and says so explicitly: "Pre-validation BLOCK_VALID_HEADER entries are
    //     NOT candidates — they live in mapBlockIndex for fork visibility, not for
    //     activation."
    //
    //     (Cited by SYMBOL, not by line. An earlier version of this paragraph gave
    //     line numbers; they drifted twice inside this one PR as the file was
    //     edited, and a stale cite in a security argument is how a reader ends up
    //     reading the wrong function.)
    //
    //     Header spam therefore produces BLOCK_VALID_HEADER entries that can never
    //     enter the candidate set and so can never be pinned by this clause. They
    //     stay evictable leaves, which is exactly what the evictor is for.
    //
    //     ⚠️ WHAT IT ACTUALLY COSTS TO PIN ONE, stated precisely, because an
    //     earlier version of this said "FULLY VALIDATED BLOCKS — real work at the
    //     real difficulty" and that OVERSTATES the barrier (non-author reader,
    //     LOW-2). The gate flag is stamped by MarkBlockReceived() (block_index.h),
    //     which sets BLOCK_HAVE_DATA and raises validity to
    //     BLOCK_VALID_TRANSACTIONS in ONE op ON RECEIPT — not after full
    //     validation — and the connect-path insert runs before ConnectTip has
    //     ruled on the block. So the true cost is supplying PoW-valid BLOCK DATA
    //     at the fork point's difficulty.
    //
    //     TWO CLAIMS REMOVED HERE, not softened: "pinned
    //     only TRANSIENTLY until activation resolves it" and "the difference
    //     between remotely exhaustible and not". Neither follows from these gates.
    //     The prune in RecomputeCandidates removes strictly-lower-work candidates
    //     only, so equal-work alternatives persist until work advances and can be
    //     repopulated — residency is not bounded by activation. And "not remotely
    //     exhaustible" is a claim about an attacker's whole budget that the gates
    //     do not establish.
    //
    //     WHAT IS PROVEN, and the only thing to carry forward: header-only entries
    //     can never pin, and pinning requires PoW-bearing block data at fork-point
    //     difficulty. Size the pinned set from that and no more.
    //
    //     KEEP THIS TRUE. If a future change ever admits header-only entries to
    //     the candidate set, the advisory cap becomes remotely exhaustible and
    //     this whole argument has to be redone.
    //
    //     This is the chain selector's activation-reachable set. pindexBestHeader
    //     does not exist on CChainState — best-header state lives in
    //     CHeadersManager — so the candidate set is the in-scope handle on it.
    //
    //     ⚠️ CORRECTED. This used to add: "it transitively
    //     pins the best-header tip whenever that tip has a block-index entry (such
    //     a tip is, by construction, a candidate)." The parenthesis is FALSE, and
    //     the paragraph directly above is why: a candidate needs
    //     BLOCK_VALID_TRANSACTIONS, whereas a best-HEADER tip is by definition
    //     header-only until its block arrives and validates. So a best-header tip
    //     is precisely the case that is NOT pinned here.
    //
    //     That is correct behaviour, not a hole — an un-downloaded header tip is
    //     re-obtainable by PEER RE-ANNOUNCEMENT if that fork ever becomes the
    //     most-work chain, and holding it meanwhile is exactly the memory the cap
    //     exists to reclaim. The old wording claimed a pin that does not exist,
    //     which is the more dangerous half: it would let a reader assume
    //     header-tip protection that nothing provides.
    //
    //     (An earlier version of this correction justified it with "mapHeaders is
    //     a separate, unbounded store". That is FALSE — mapHeaders is capped and
    //     PruneOrphanedHeaders erases non-best-chain headers behind the tip — and
    //     chain.h's EvictLowestWorkLeafNotPinned doc already warned in as many
    //     words not to rest the argument on it. Fixing one wrong claim by
    //     introducing another, against a warning in the file being edited, is the
    //     failure this PR keeps finding; recorded rather than quietly patched.)
    // (c) BELT for any future HAVE_DATA-before-validity ingress path: every
    //     entry that HAS block data but is NOT yet fully validated
    //     (BLOCK_HAVE_DATA set, validity level below BLOCK_VALID_TRANSACTIONS).
    //
    //     IMPORTANT — what clause (c) does NOT cover (PR #129 re-red-team HIGH-1):
    //     it does NOT cover the real BLOCKER-1 target, i.e. a block sitting in
    //     CBlockValidationQueue. Every production data-ingress path stamps a
    //     block via MarkBlockReceived() (block_index.h:182-184), which sets
    //     BLOCK_HAVE_DATA *and* RaiseValidity(BLOCK_VALID_TRANSACTIONS) in ONE
    //     op. So a queued block is HAVE_DATA + VALID_TRANSACTIONS — it is
    //     `fully_validated` and therefore is NOT matched by the
    //     `have_data && !fully_validated` predicate below. It is also not yet a
    //     m_setBlockIndexCandidates member during the cs_main-released queue
    //     wait (it only joins the candidate set inside ActivateBestChain, in the
    //     worker), so clause (b) does not pin it either: during the BLOCKER-1
    //     window it is still an evictable leaf.
    //
    //     The SOLE mechanism that closes BLOCKER-1 for queued blocks is the
    //     by-hash re-resolve in block_validation_queue.cpp ProcessBlock:
    //     `pindex = m_chainstate.GetBlockIndex(blockHash)` re-looked-up under the
    //     lock after the cs_main release, with the null case handled. The cached
    //     raw QueuedBlock::pindex MUST NOT be re-read across a cs_main release.
    //
    //     Clause (c) is kept as a belt: it pins any index that ever holds
    //     BLOCK_HAVE_DATA WITHOUT having reached VALID_TRANSACTIONS — a state
    //     no current peer-reachable path produces (the two flags are coupled in
    //     MarkBlockReceived), but one a future split ingress path (data first,
    //     validity later) could introduce. If such a path is ever added, clause
    //     (c) already protects its raw-pointer holders; it is defense-in-depth
    //     for that hypothetical, NOT coverage of today's queued block.
    // ---- (d) PR #129 MEDIUM-2: pin the async queue's pending blocks AND their
    //     pprev-ancestor chains. A queued block is HAVE_DATA + VALID_TRANSACTIONS
    //     (MarkBlockReceived couples both flags), so clause (c) above does NOT
    //     match it, and it is not yet a candidate (clause (b)) during the
    //     cs_main-released async wait — it is an evictable leaf, and so are its
    //     non-active ancestors. Multi-pass eviction can therefore cascade up a
    //     queued block's parent fork and free the parent out from under the
    //     worker's create path (block_validation_queue.cpp ProcessBlock parent
    //     lookup), stalling a valid competing fork's adoption under adversarial
    //     cap pressure. To prevent that LIVENESS hole we pin every hash the queue
    //     reports as pending (queued + the single in-flight block mid-ProcessBlock)
    //     plus each one's pprev ancestors.
    //
    //     This is ADDITIVE liveness defense. It does NOT replace the worker's
    //     by-hash re-resolve, which remains the authoritative correctness path —
    //     but NOT for the reason this comment used to give.
    //
    //     ⚠️ CORRECTED. It read: "pinning guards against
    //     EVICTION, not against the AddBlockIndex flag-merge that can still
    //     destroy a specific unique_ptr and re-home the canonical pointer for a
    //     hash." AddBlockIndex does no such thing: its merge branch mutates the
    //     EXISTING object in place and discards the incoming pindex, so the
    //     mapped unique_ptr is never replaced and the address is stable. Pinned
    //     by test_height_one_header_then_data_sequence
    //     (add_block_index_flag_merge_tests.cpp), which asserts the pointer is
    //     identical across a merge.
    //
    //     THE REAL REASON the re-resolve is mandatory: the cached
    //     QueuedBlock::pindex was captured BEFORE this pin was established and
    //     before any of it was checked, so it is a pointer of unknown provenance.
    //     The re-resolve reads the pointer the pin actually protects. That is a
    //     narrower claim than the old one and it is true.
    //
    //     Lock order: we already hold cs_main; the provider returns HASHES only
    //     (a pure read of queue state under the queue's own mutex), establishing
    //     cs_main -> queue-mutex and never the reverse. The mapBlockIndex lookup
    //     and pprev walk below run under the cs_main we hold.
        // ⚠️ THE `continue` BELOW USED TO BE A HOLE, and the comment above used to
        // claim it was not (review finding). The walk starts at find(h), so a pending block that is
        // NOT YET INDEXED — precisely the create-path case — pinned NOTHING: its
        // ancestor walk never ran and its parent stayed evictable. The create path
        // could therefore evict the very parent it was about to resolve. Safety
        // held (resolve-after-evict sees a clean null, never a dangling pointer);
        // LIVENESS did not — a valid competing fork stalls under cap pressure.
        //
        // Closed at the SOURCE rather than here: GetPendingBlockHashes now reports
        // each pending block's hashPrevBlock as well, so the parent is pinned by
        // HASH whether or not the child has an entry yet, and the walk below then
        // covers the rest of that parent's chain. The `continue` is now what it
        // always read as — a benign miss for a hash with no index entry.
            // Pin the pending block AND walk its pprev chain (the cascade target),
            // using the same cycle-guarded idiom as clause (b). Stop as soon as we
            // reach an already-pinned ancestor (active chain / candidate) or null.
    // ---- (2.1) RAW-POINTER-HOLDER LANDMINE LEDGER (re-red-team HIGH-1/HIGH-2)-
    // The pinned set above is the COMPLETE protection for every raw CBlockIndex*
    // held outside mapBlockIndex that could be dereferenced after a cs_main
    // release. The eviction invariant ("freeing a leaf cannot dangle anyone")
    // is built over the pprev graph PLUS clause (c); it does NOT automatically
    // cover any other subsystem that caches a raw index pointer. Every known
    // external holder, with its current status — anyone WIRING one of the dead
    // holders MUST either add its target to this pin set or switch the consumer
    // to a by-hash re-lookup (CChainState::GetBlockIndex), or it re-arms
    // BLOCKER-1's class:
    //   * block_validation_queue.h:56  QueuedBlock::pindex  — LIVE; the fixed
    //       bug. NOT covered by clause (c) here (a queued block is
    //       HAVE_DATA + VALID_TRANSACTIONS via MarkBlockReceived, so it is
    //       `fully_validated` and the clause-(c) predicate skips it — see clause
    //       (c) above). CORRECTNESS is closed SOLELY by the queue's by-hash
    //       re-resolve in block_validation_queue.cpp (GetBlockIndex under the
    //       lock, null case handled); the cached raw pointer is never re-read.
    //       LIVENESS (PR #129 MEDIUM-2): clause (d) above ADDITIONALLY pins the
    //       queue's pending/in-flight blocks and their pprev ancestors so a
    //       cascade does not free a queued block's parent and stall fork
    //       adoption. Clause (d) is defense-in-depth for liveness — it does NOT
    //       license re-reading the cached pindex, so the by-hash re-resolve
    //       remains mandatory. (The parenthetical here used to say the flag-merge
    //       "can still re-home the canonical pointer even for a pinned hash".
    //       That is FALSE — the merge mutates in place; see the correction at
    //       clause (d) above. The re-resolve is mandatory because the cached
    //       pointer predates the pin, not because the merge moves anything.)
    //   * block_index.h:17  CBlockIndex::pskip — INERT (never assigned; no
    //       BuildSkip exists). pskip is NOT counted in the in-degree map, so a
    //       node referenced only via some other node's pskip would be a freeable
    //       leaf. If anyone adds BuildSkip(), pskip targets must be pinned or
    //       counted in in-degree before eviction is safe.
    //   * peers.h:104/105  pindexBestKnownBlock / pindexLastCommonBlock —
    //       DECLARED-ONLY (block tracking moved to CBlockTracker). In upstream
    //       Bitcoin Core these point at arbitrary per-peer fork tips — exactly
    //       evictable leaves. A future peer-manager port that wires them must
    //       pin or hash-re-lookup.
    //   * (node_state.h QueuedBlock::pindex / peers.h vBlocksInFlight were DELETED
    //       with the dead MarkBlockAsInFlight path in v4.6.0 lane D5.)
    //   * pnext (block_index.h:16) — SAFE: only ever set on active-chain nodes
    //       (all fully pinned by clause (a)), so it is intentionally NOT a
    //       landmine.

bool CChainState::IsLeafPinnedDirect(const CBlockIndex* leaf,
                                     const std::set<uint256>& pending) const
{
    // ONLY VALID FOR LEAVES. Per the leaf lemma in chain.h, a leaf can never be
    // reached by an ancestor walk, so the four pin clauses reduce to these four
    // direct tests. Calling this on a non-leaf would be wrong and would under-pin.
    if (!leaf) return true;  // treat unknown as pinned: never evict what we cannot judge

    // (a) the active tip. Any OTHER active-chain entry has an active-chain child
    //     and therefore is not a leaf, so this single pointer compare covers the
    //     whole active chain for leaves.
    if (leaf == pindexTip) return true;

    // (b) a reorg candidate. Same argument: a strict ancestor of a candidate has
    //     a child, so only a candidate itself can be a pinned leaf here.
    if (m_setBlockIndexCandidates.count(const_cast<CBlockIndex*>(leaf)) > 0) return true;

    // (c) HAVE_DATA without full validity — a property of the entry itself, never
    //     transitive. Defense-in-depth for a split ingress path.
    const bool have_data = (leaf->nStatus & CBlockIndex::BLOCK_HAVE_DATA) != 0;
    const bool fully_validated =
        (leaf->nStatus & CBlockIndex::BLOCK_VALID_MASK) >= CBlockIndex::BLOCK_VALID_TRANSACTIONS;
    if (have_data && !fully_validated) return true;

    // (d) queued / in-flight blocks AND their parents (the provider reports both).
    //     Snapshot is taken ONCE per eviction call by the caller, not per leaf.
    if (pending.count(leaf->GetBlockHash()) > 0) return true;

    return false;
}

bool CChainState::LeafIndexMatchesBruteForce() const
{
    // DEBUG/TEST ONLY. Recompute in-degree and the leaf set the expensive way and
    // compare with the incrementally maintained ones. This is the check that the
    // two maintenance sites are complete: delete either one and this goes false.
    std::map<const CBlockIndex*, size_t> want_degree;
    for (const auto& kv : mapBlockIndex) want_degree[kv.second.get()];
    for (const auto& kv : mapBlockIndex) {
        CBlockIndex* p = kv.second.get();
        if (p->pprev) {
            auto it = want_degree.find(p->pprev);
            if (it != want_degree.end()) it->second += 1;
        }
    }
    // ⚠️ m_inDegree LEGITIMATELY CARRIES ROWS THE LIVE MAP DOES NOT. A victim's row
    // is kept from unlink until the drain frees it, so that the free-time assertion
    // is a real check rather than the tautology it used to be. A raw size compare
    // would therefore fail whenever the graveyard is non-empty. Account for them
    // explicitly instead -- which is a STRONGER check than the size compare was: it
    // says the extra rows are exactly the graveyard's, and that each is a leaf.
    std::set<const CBlockIndex*> in_graveyard;
    for (const auto& e : m_graveyard) {
        if (e.node) in_graveyard.insert(e.node.get());
    }
    if (want_degree.size() + in_graveyard.size() != m_inDegree.size()) return false;
    for (const auto& kv : want_degree) {
        auto it = m_inDegree.find(kv.first);
        if (it == m_inDegree.end() || it->second != kv.second) return false;
    }
    for (const CBlockIndex* g : in_graveyard) {
        auto it = m_inDegree.find(g);
        if (it == m_inDegree.end() || it->second != 0) return false;
    }

    std::set<const CBlockIndex*> want_leaves;
    for (const auto& kv : want_degree) if (kv.second == 0) want_leaves.insert(kv.first);
    if (want_leaves.size() != m_evictableLeaves.size()) return false;
    for (const CBlockIndex* p : m_evictableLeaves) {
        if (want_leaves.count(p) == 0) return false;
    }

    // ORDER, NOT ONLY MEMBERSHIP. The checks above compare the SET
    // of leaves and would pass with the comparator returning anything consistent —
    // so a mutant that drops the (work, hash) tiebreak, or reverses the work
    // comparison, survives them. Order is the whole point of the structure: the
    // evictor takes begin() and calls it the lowest-work victim.
    //
    // Walk the set and assert it really is non-decreasing by (work, hash) under
    // ChainWorkGreaterThan — the same comparison the comparator is supposed to use,
    // written out here independently so a broken comparator cannot certify itself.
    const CBlockIndex* prev_leaf = nullptr;
    for (const CBlockIndex* p : m_evictableLeaves) {
        if (prev_leaf != nullptr) {
            if (ChainWorkGreaterThan(prev_leaf->nChainWork, p->nChainWork)) {
                return false;   // strictly decreasing work: order is wrong
            }
            const bool equal_work =
                !ChainWorkGreaterThan(prev_leaf->nChainWork, p->nChainWork) &&
                !ChainWorkGreaterThan(p->nChainWork, prev_leaf->nChainWork);
            if (equal_work && !(prev_leaf->GetBlockHash() < p->GetBlockHash())) {
                return false;   // equal work but the hash tiebreak is not honoured
            }
        }
        prev_leaf = p;
    }
    return true;
}

bool CChainState::EvictLowestWorkLeafNotPinned(size_t target_max) {
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    if (mapBlockIndex.empty()) return false;

    // ---- (0) O(1) EARLY-OUT: the index IS the active chain ------------------
    //
    // MEASURED REASON THIS EXISTS. At a 500,000-entry index this routine costs
    // ~665 ms of cs_main hold and ~55 MB of transient allocation PER CALL
    // (src/tools/evict_cost_bench.cpp). In the all-pinned case it pays all of
    // that and then returns false, having freed nothing — and that case is not
    // an edge case, it is the STEADY STATE of any node whose active height has
    // reached the cap. Past saturation the routine runs on every new header, so
    // an attacker who spams headers to the cap buys a ~0.66 s global-lock stall
    // per header. This check removes that entirely.
    //
    // THE CONDITION IS PROVABLE, WHICH IS WHY IT IS THIS ONE. Every entry on the
    // active chain is in mapBlockIndex, so mapBlockIndex.size() >= activeLen
    // always. If it is also <= activeLen then the two sets are EQUAL: the index
    // is exactly the active chain, every entry is pinned by clause (a), and no
    // eligible leaf can exist. Returning false is not an approximation here, it
    // is the same answer the full path computes.
    //
    // ⚠️ A WIDER CONDITION WAS PROPOSED AND IS NOT SOUND — recording it so nobody
    // re-adds it. The suggestion was
    //     size() <= activeLen + candidates.size() + pending.size()
    // on the reasoning that those are all pinned. They are, but they OVERLAP the
    // active chain rather than extending it: IsBlockACandidateForActivation gates
    // on validity only, so the active tip and its recent ancestors are normally
    // candidates too. Counter-example — 100 active entries, 5 candidates all ON
    // the active chain, 5 unpinned fork leaves, size 105 <= 100 + 5 + 0. The
    // condition fires and the five leaves are never evicted. Because the cap is
    // advisory the damage is bounded (the map exceeds its target rather than
    // anything unsafe), but it would silently weaken the cap under exactly the
    // fork-spam conditions the cap exists for. Sufficient-and-provable beats
    // sufficient-looking.
    //
    // Not exact, deliberately: an index that is active chain PLUS only pinned
    // non-chain entries also has nothing evictable and is NOT caught here. That
    // case falls through to the full path and pays for the answer. This check
    // buys the common, attacker-relevant case at O(1) and claims nothing more.
    if (pindexTip != nullptr) {
        const size_t activeLen = static_cast<size_t>(pindexTip->nHeight) + 1;
        if (mapBlockIndex.size() <= activeLen) {
            return false;  // index == active chain; every entry pinned by (a)
        }
    }

    // ---- (1) SELECT FROM THE SIDE INDEX, DO NOT REBUILD ANYTHING ------------
    //
    // What this replaces, and why: the previous body built an index-sized
    // in-degree map on every call and then rescanned the WHOLE map once per
    // victim. Measured at 500,000 entries that was 485 ms of cs_main hold and
    // 43 MB transient, against main's 211 ms / 20 MB — 2.31x WORSE than the code
    // this PR set out to make safe, on a path an attacker reaches by spamming
    // headers to the cap (CON-27, src/tools/evict_cost_bench.cpp).
    //
    // m_evictableLeaves is maintained incrementally at FOUR sites (see the
    // census at AddBlockIndex; "two" was wrong and hid two real UAFs)
    // (AddBlockIndex and the erase below) and is ordered lowest-work-first, so
    // the victim is at begin() and selection is O(log n) instead of O(n).
    //
    // The pinned SET is never built. Per the leaf lemma in chain.h a leaf cannot
    // be reached by an ancestor walk, so pinnedness for a leaf is four direct
    // tests — IsLeafPinnedDirect. The only per-call setup is one snapshot of the
    // pending hashes, taken here rather than per candidate.
    std::set<uint256> pending_snapshot;
    if (m_pendingBlockHashProvider) {
        // Lock order cs_main -> queue mutex, unchanged: we hold cs_main and the
        // provider takes the queue's own mutex and returns hashes only.
        pending_snapshot = m_pendingBlockHashProvider();
    }

    // ---- (2) Multi-pass leaf eviction ---------------------------------------
    //
    // Cascades still work, and now without a rescan: erasing a leaf decrements
    // its parent's in-degree, and LeafIndexOnErase inserts the parent into
    // m_evictableLeaves the moment that hits zero. The next iteration therefore
    // sees the parent as a candidate automatically.
    //
    // Pinned leaves are excluded for the duration of this call so one at begin()
    // cannot spin the loop.
    //
    // THE BOUND ON HOW MANY GET SKIPPED, with the term that was missing (round-5
    // seats). It is the number of PINNED LEAVES, which is at most:
    //
    //     1                       clause (a) — only the tip can be a pinned leaf,
    //                             since any other active-chain entry has an
    //                             active-chain child and is therefore not a leaf
    //   + candidate leaves        clause (b) — each costs PoW-bearing block data
    //                             at fork-point difficulty to create
    //   + HAVE_DATA-not-valid     clause (c) — ⚠️ THIS TERM WAS OMITTED. Entries
    //     leaves                  with block data whose validity has not reached
    //                             VALID_TRANSACTIONS. Bounded by in-flight block
    //                             downloads, i.e. by ingress, not by the attacker
    //                             directly — but it is NOT zero and the old
    //                             comment read as if the bound had only two terms.
    //   + pending entries         clause (d) — queued + in-flight blocks and their
    //                             parents, bounded by MAX_QUEUE_DEPTH (100) times
    //                             two, plus their ancestors
    //
    // None of these is attacker-controlled without spending real work, so the skip
    // count is bounded by node configuration and ingress rather than by anything a
    // peer can inflate for free. That is the claim; the clause-(c) term is stated
    // rather than quietly assumed to be zero.
    bool evicted_any = false;

    // TEMPORARY EXCLUSION, NOT A SKIP-LIST.
    //
    // The previous version kept pinned leaves IN m_evictableLeaves and restarted
    // iteration at begin() after every eviction, re-visiting and re-testing each
    // of them every pass. With k pinned leaves ordered before v victims that is
    // >= v*k pin tests inside ONE cs_main hold — and the bench only ever measured
    // the single-victim case, so the quadratic term was invisible to it. A comment
    // claimed the exclusion; the code did not implement it.
    //
    // Now a pinned leaf is REMOVED from the set for the duration of this call and
    // reinstated at the end, so each is tested at most once per call: the loop is
    // O((v + k) log n) rather than O(v*k). Removal is safe because pinnedness is
    // evaluated against a snapshot taken once at the top — nothing inside this
    // call can change it — and the entries are put back before returning, so the
    // set is unchanged as seen by anyone else. cs_main is held throughout, so no
    // other thread can observe the intermediate state.
    // RAII, NOT A TRAILING LOOP. Reinstatement used to be a
    // for-loop near the end of the function, with a ConsensusInvariant and several
    // allocations between the first exclusion and it. Any future throwing path in
    // that span would have left the excluded leaves permanently OUT of the index —
    // a silent, cumulative shrink of the evictable set that no single-call test
    // could see. A guard makes "they always go back" structural instead of
    // positional.
    struct LeafReinstater {
        std::set<CBlockIndex*, LeafWorkOrder>& set_ref;
        std::vector<CBlockIndex*> excluded;
        ~LeafReinstater() {
            for (CBlockIndex* p : excluded) set_ref.insert(p);
        }
    } reinstater{m_evictableLeaves, {}};
    std::vector<CBlockIndex*>& excluded = reinstater.excluded;
    excluded.reserve(16);

    for (;;) {
        if (target_max > 0 && mapBlockIndex.size() <= target_max) break;

        CBlockIndex* victim = nullptr;
        while (!m_evictableLeaves.empty()) {
            CBlockIndex* cand = *m_evictableLeaves.begin();
            if (IsLeafPinnedDirect(cand, pending_snapshot)) {
                m_evictableLeaves.erase(m_evictableLeaves.begin());
                excluded.push_back(cand);   // reinstated below, before returning
                continue;
            }
            victim = cand;   // lowest-work unpinned leaf: the set is ordered
            break;
        }

        if (!victim) {
            // No eligible leaf. Callers treat this as "cap not enforced" and
            // proceed — the cap is ADVISORY and must never gate chain progress.
            break;
        }

        // ⚠️ THE COMMENT HERE SAID ONE THING AND THE CODE DID THE OTHER (round-5
        // reader, MEDIUM-1). It read "erase by the map's own key, NOT by
        // victim->GetBlockHash()" — directly above a line that did exactly
        // `victim_key = victim->GetBlockHash()`. A comment that contradicts the
        // line beneath it is worse than none: it tells the next reader the hazard
        // is handled.
        //
        // Now it genuinely erases by the MAP'S key. The two can only disagree if
        // an entry's phashBlock diverges from the key it is stored under — which
        // AddBlockIndex's Invariant currently makes unreachable, so this is
        // defence in depth rather than a live fix. It is worth having anyway
        // because the bench printed the null-phashBlock diagnostic twice during a
        // run, which is the shape that would make them disagree.
        auto victim_it = mapBlockIndex.find(victim->GetBlockHash());
        ConsensusInvariant(victim_it != mapBlockIndex.end() &&
                           victim_it->second.get() == victim);
        const uint256 victim_key = victim_it->first;

        // Drop it from the candidate set BEFORE the unique_ptr frees it, or the
        // set keeps a dangling pointer.
        m_setBlockIndexCandidates.erase(victim);

        // Side-index maintenance MUST run before the erase destroys the object:
        // it reads victim->pprev. This is the ERASE site -- one of four, not the
        // "second and last" this used to claim.
        LeafIndexOnErase(victim);

        // UNLINK NOW, FREE LATER. Previously `mapBlockIndex.erase()` destroyed the
        // CBlockIndex here, which is what makes the 62 resolve-then-use windows a
        // use-after-free. The entry leaves every structure immediately — so a
        // by-hash re-resolve returns null exactly as before, and nothing reachable
        // from the map points at it — but the memory is handed to the graveyard
        // and released only once every participating thread has passed this epoch.
        {
            auto node = std::move(mapBlockIndex[victim_key]);
            mapBlockIndex.erase(victim_key);
            if (m_immediateFreeForTest.load(std::memory_order_relaxed)) {
                // ⚠️ THE IN-DEGREE ROW MUST GO WITH IT. LeafIndexOnErase now KEEPS
                // the victim's row so the drain's free-time assertion is real, and
                // the drain erases it at the free — but this branch frees WITHOUT
                // going through the drain, so it left a row keyed to a destroyed
                // node. Harmless in the ASan arm that uses it, and a dangling key
                // in the side index for anything else, including
                // LeafIndexMatchesBruteForce. The test-only path is still a path.
                m_inDegree.erase(victim);
                // TEST-ONLY: free in place, which is what this code did before
                // deferral existed. It is here so the ASan arms can compare the
                // defect and the fix IN ONE BINARY, on one fixture, with deferral
                // as the single variable -- rather than comparing two builds and
                // arguing that nothing else differed. `node` goes out of scope
                // here and the CBlockIndex is destroyed at this instant.
                node.reset();
            } else {
                m_graveyard.push_back(GraveyardEntry{
                    std::move(node),
                    m_globalEpoch.fetch_add(1, std::memory_order_acq_rel) + 1});

                // ⚠️ A GRAVEYARD THAT NEVER DRAINS IS A SILENT LEAK, and this
                // branch shipped exactly that for one commit: every checkpoint was
                // wired and NOTHING IN PRODUCTION CALLED DrainGraveyard(), so the
                // node behaved perfectly and grew without bound. The drain is now
                // called from the node main loop, and this is the tripwire that
                // makes its absence — or a thread pinning the graveyard forever —
                // visible in the log instead of only in RSS. Rate-limited by
                // doubling, so a growing graveyard reports at 1k, 2k, 4k ... and a
                // healthy one never reports at all.
                if (m_graveyard.size() >= m_graveyardWarnAt) {
                    std::cerr << "[Chain] ⚠️  GRAVEYARD NOT DRAINING: "
                              << m_graveyard.size() << " unlinked block-index "
                              << "entries are awaiting reclamation. Either no "
                              << "thread is calling DrainGraveyard(), or a "
                              << "registered thread has stopped checkpointing and "
                              << "is pinning every entry." << std::endl;
                    m_graveyardWarnAt *= 2;
                }
            }
        }
        evicted_any = true;
    }

    // REINSTATE the temporarily-excluded pinned leaves. They were removed only to
    // stop the loop re-testing them; they are still leaves and still belong in the
    // index. Missing this would silently shrink the evictable set for the rest of
    // the process -- a slow leak of evictability that no test asserting a single
    // call would ever see, which is why LeafIndexMatchesBruteForce is checked
    // after eviction in the invariant suite.
    // (reinstatement now happens in LeafReinstater's destructor, on every path
    // including an exception — see the guard's declaration above.)

    if (evicted_any) {
        m_chainTipsCacheDirty = true;
    }

    return evicted_any;
}

CBlockIndex* CChainState::FindFork(CBlockIndex* pindex1, CBlockIndex* pindex2) {
    // Find the last common ancestor between two chains
    // This is used to determine where chains diverge

    if (pindex1 == nullptr || pindex2 == nullptr) {
        return nullptr;
    }

    // Walk both chains back to same height
    while (pindex1->nHeight > pindex2->nHeight) {
        pindex1 = pindex1->pprev;
        if (pindex1 == nullptr) return nullptr;
    }

    while (pindex2->nHeight > pindex1->nHeight) {
        pindex2 = pindex2->pprev;
        if (pindex2 == nullptr) return nullptr;
    }

    // Now both at same height, walk back until we find common block
    while (pindex1 != pindex2) {
        pindex1 = pindex1->pprev;
        pindex2 = pindex2->pprev;

        if (pindex1 == nullptr || pindex2 == nullptr) {
            return nullptr;
        }
    }

    return pindex1;  // Common ancestor
}

// ---------------------------------------------------------------------------
// VDF Distribution: ShouldReplaceVDFTip
// ---------------------------------------------------------------------------

bool CChainState::ShouldReplaceVDFTip(CBlockIndex* pindexNew, const CBlock* pblockNew)
{
    // Must have chain params with distribution enabled
    if (!Dilithion::g_chainParams) return false;
    if (pindexNew->nHeight < Dilithion::g_chainParams->vdfLotteryActivationHeight) return false;

    // Both blocks must be VDF (version >= 4)
    if (pindexNew->nVersion < 4 || pindexTip->nVersion < 4) return false;

    // Must be at same height with same parent (sibling blocks)
    if (pindexNew->nHeight != pindexTip->nHeight) return false;
    if (pindexNew->pprev != pindexTip->pprev) return false;

    // Compare vdfOutput using HashLessThan (big-endian, consensus-safe)
    // CRITICAL: Do NOT use uint256::operator< — it's little-endian (memcmp)
    // and only suitable for STL containers, not consensus comparisons.
    const uint256& newOutput = pindexNew->header.vdfOutput;
    const uint256& tipOutput = pindexTip->header.vdfOutput;

    if (newOutput.IsNull() || tipOutput.IsNull()) return false;
    if (!HashLessThan(newOutput, tipOutput)) return false;

    // Grace period check
    if (m_vdfTipAcceptHeight != pindexTip->nHeight) return false;

    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - m_vdfTipAcceptTime).count();
    int gracePeriod = Dilithion::g_chainParams->vdfLotteryGracePeriod;

    if (elapsed > gracePeriod) return false;

    // Replacement preflight: if we have block data, judge the replacement
    // BEFORE mutating chain state. On DilV / regtest this is the chain-derived
    // rule on pindexNew's own ancestry (one function with ConnectTip and the
    // miner); on Testnet() the legacy tracker simulation.
    if (pblockNew != nullptr) {
        std::string preflightErr;
        if (!VDFReplacementPreflight(pindexNew, *pblockNew, preflightErr)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[VDF Distribution] Replacement preflight rejected: " << preflightErr << std::endl;
            return false;
        }

        // CASE25: the proof is checked BEFORE the tip is disconnected. The
        // rules preflight above reads identity and window facts only; a
        // sibling copied from the honest block with a lowered vdfOutput passes
        // it. Without this gate the disconnect comes first and the proof is
        // judged only inside ConnectTip, after the valid tip is already gone.
        // A STATE_UNAVAILABLE decline records the candidate for re-activation
        // (B4), as the Case 3b site does, and is not a verdict: nothing is
        // stamped. A REJECT stamps the candidate here, as ConnectTip would.
        // (Defence in depth: the gate answers unavailable for null chain
        // parameters, which the check at the top of this function has already
        // returned on, and, from the reward shape height on, for bytes that are
        // not the candidate's block; the arriving block has passed the body gate.)
        std::string gateErr;
        bool gateUnavailable = false;
        if (!VDFReplacementProofGate(pindexNew, *pblockNew, gateErr, &gateUnavailable)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[VDF Distribution] Replacement proof gate declined: " << gateErr << std::endl;
            if (gateUnavailable) NoteVDFFactRefusedTarget(pindexNew);
            return false;
        }
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[VDF Distribution] Lower output wins -- replacing tip (grace: "
                  << (gracePeriod - elapsed) << "s remaining)" << std::endl;

    return true;
}

// v4.3.3 F10 + F15 (Layer-3 round 3 HIGH-1): VDF grace-period anchor with
// first-arrival-only predicate. Called from the port-path connect-loop in
// ActivateBestChainStep. See doc in chain.h for full rationale.
bool CChainState::MaybeAnchorVdfGrace(CBlockIndex* p) {
    if (p == nullptr) return false;
    if (p->nVersion < 4) return false;
    if (!Dilithion::g_chainParams) return false;
    if (p->nHeight < Dilithion::g_chainParams->vdfLotteryActivationHeight) return false;
    // F15 first-arrival-only check: legacy Case 2.5 explicitly does NOT
    // reset m_vdfTipAcceptTime on sibling replacement at same height
    // (chain.cpp:723 comment: "Do NOT reset ... preventing infinite
    // replacement chains"). The port path's connect-loop iterates per
    // block; we anchor only when arriving at a height we have not yet
    // anchored at.
    if (p->nHeight == m_vdfTipAcceptHeight) return false;
    m_vdfTipAcceptTime = std::chrono::steady_clock::now();
    m_vdfTipAcceptHeight = p->nHeight;
    return true;
}

// ---------------------------------------------------------------------------
// DilV window cap / cooldown / consecutive rules (D-DIL-2026-09-24-4).
// ---------------------------------------------------------------------------

bool CChainState::ReadBlockForVDFFacts(const uint256& hash, CBlock& out) const {
#ifdef DILITHION_TEST_HOOKS
    if (m_testReadBlockOverride) {
        return m_testReadBlockOverride(hash, out);
    }
#endif
    return pdb != nullptr && pdb->ReadBlock(hash, out);
}

// The type test below is ONE predicate on both sides and in the version rule:
// CBlockHeader::IsVDFBlock(). The index's header IS a CBlockHeader, and the
// bytes are a CBlock, which is one (so bytes.IsVDFBlock() is the same member
// function); IsBlockVersionValidAtHeight (consensus/pow.cpp) classifies with
// header.IsVDFBlock() as well. Pinned here so neither side can drift onto a
// look-alike test (fold round 6; round 5 read the CBlockIndex::nVersion mirror
// with its own `>= VDF_VERSION`).
static_assert(std::is_same<decltype(CBlockIndex::header), CBlockHeader>::value,
              "the trusted type test reads the index's own CBlockHeader");
static_assert(std::is_same<decltype(&CBlock::IsVDFBlock), bool (CBlockHeader::*)() const>::value,
              "bytes.IsVDFBlock() must be CBlockHeader::IsVDFBlock(), never a CBlock override");

VDFFactStatus CChainState::VerifyStoredBytesAgainstIndex(const CBlockIndex* pindex, const CBlock& bytes,
                                                         std::string* why) {
    // N1 (W fold round 5): whether these bytes must be a VDF block is decided
    // by the TRUSTED side, never by the bytes: the index's own header, whose
    // hash IS the key. Bytes of the other type under that key are therefore
    // not the block. Before round 5, bytes.IsVDFBlock() chose whether they
    // were checked at all.
    //
    // Fold round 6: the canonical predicate on the trusted header itself
    // (pindex->header), not the nVersion mirror. Every production creation
    // site fills both from one header (CBlockIndex(const CBlockHeader&)) and
    // the DB load sets header.nVersion = nVersion (ReadBlockIndex), so they
    // agree in production; the header is the field the key commits to.
    const bool indexIsVDF = pindex->header.IsVDFBlock();
    if (bytes.IsVDFBlock() != indexIsVDF) {
        if (why) {
            *why = indexIsVDF ? "stored body is not a VDF block, but the index (trusted) is: not the block behind the key"
                              : "stored body is a VDF block, but the index (trusted) is not: not the block behind the key";
        }
        return VDFFactStatus::MISMATCH;
    }
    if (!indexIsVDF) {
        // A legacy header behind the key, and legacy bytes: it hashes with
        // RandomX and is not judged here, as before. On DilV and regtest
        // (VDF-exclusive from genesis) no such block is ever connected; a
        // legacy block ARRIVING there is the version rule's to reject, which
        // this check must not pre-empt.
        return VDFFactStatus::OK;
    }
    VDFBlockFact ignored;
    const VDFFactStatus st = DeriveVDFBlockFact(bytes, pindex->GetBlockHash(), ignored, why);
    if (st != VDFFactStatus::OK) return st;
    // Duplicate-trailing-transaction check (fold round 6): the header re-hash
    // and the merkle root above do not tell the block from a body that repeats
    // some of its transactions (last-node duplication).
    // Such bytes are not the block: ConnectTip's duplicate check would brand
    // the honest index for them, and a disconnect would undo the wrong body.
    // The duplicate-txid test is this tree's stand-in for Bitcoin Core's
    // mutated-merkle flag (BuildMerkleRoot does not compute one; BUG #49), the
    // same test AcceptVDFFactRepairBlock and ConnectTip apply. A fact derived
    // from a twin is unaffected (same header, same coinbase), so the facts
    // store keeps using DeriveVDFBlockFact alone.
    CBlockValidator validator;
    std::vector<CTransactionRef> txs;
    std::string err;
    if (!validator.DeserializeBlockTransactions(bytes, txs, err) ||
        !validator.CheckNoDuplicateTransactions(txs, err)) {
        if (why) *why = "body repeats a transaction (a CVE-2012-2459 twin of the block): " + err;
        return VDFFactStatus::MISMATCH;
    }
    return VDFFactStatus::OK;
}

void CChainState::OnVDFFactFault(const CBlockIndex* pindex, VDFFactStatus status,
                                 const std::string& why) const {
    if (pindex == nullptr) return;
    // N4 (W fold round 5): cs_main for the whole repair step. The erase below
    // re-reads and re-verifies the CURRENT stored bytes and erases only bytes
    // that are themselves verifiably not the block; AcceptVDFFactRepairBlock
    // stores the honest bytes under cs_main as well, so the two cannot
    // interleave between the re-read and the erase. Recursive: every caller in
    // the node already holds it (ConnectTip, the replacement preflight,
    // DisconnectTip, the reorg pre-checks, the redirect, the miner's policy
    // check and the startup warm-up all evaluate under cs_main).
    std::lock_guard<std::recursive_mutex> mainLock(cs_main);
    const uint256 hash = pindex->GetBlockHash();
    std::cerr << "[VDF-Facts] " << VDFFactStatusName(status) << " fact for block "
              << hash.GetHex().substr(0, 16) << "... at height " << pindex->nHeight
              << ": " << why << " -- the window rules refuse without a verdict (block stays "
              << "retryable); re-fetching it" << std::endl;
    m_vdfFacts.Forget(hash);

    // Discard stored bytes that are verifiably NOT the block behind the key
    // (e.g. a sibling body stored under a canonical hash), so this node never
    // serves or reads them again. Re-read and re-verify first: a transient read
    // never erases anything.
    //
    // BLOCK_HAVE_DATA is deliberately LEFT SET, for MISMATCH and MISSING alike
    // (W fold round 2, red-team HIGH-1). ProcessNewBlock skips its arrival VDF
    // preflight only for a hash whose index claims data, and that preflight's
    // REJECT arm stamps BLOCK_FAILED_VALID on the existing index (plus
    // InvalidateHeader). The body-commitment gate (BlockBodyCommitsToHeader,
    // ProcessNewBlock) runs before any verdict that can stamp an index; the flag
    // stays set as the second guard: the preflight cannot stamp an index whose
    // data this node has claimed.
    // The repaired bytes land through AcceptVDFFactRepairBlock, which the block
    // handler consults before ProcessNewBlock and which never judges anything.
    //
    // UNVERIFIABLE is re-checked too: the facts store reports it for stored
    // bytes with a legacy header, which under a key the trusted index says is
    // a VDF block are not the block (N1). The re-check is the authority: it
    // judges the bytes stored NOW (under cs_main, N4), never the copy the
    // caller read earlier, so honest bytes are never erased.
    if ((status == VDFFactStatus::MISMATCH || status == VDFFactStatus::UNVERIFIABLE) && pdb != nullptr) {
        CBlock stored;
        std::string again;
        if (pdb->ReadBlock(hash, stored) &&
            VerifyStoredBytesAgainstIndex(pindex, stored, &again) == VDFFactStatus::MISMATCH) {
            if (pdb->EraseBlock(hash)) {
                std::cerr << "[VDF-Facts] Erased the stored bytes under "
                          << hash.GetHex().substr(0, 16) << "... (" << again << ")" << std::endl;
            } else {
                std::cerr << "[VDF-Facts] ERROR: could not erase the mismatched bytes under "
                          << hash.GetHex().substr(0, 16) << "..." << std::endl;
            }
        }
    }

    // Record the awaited repair, then queue the re-fetch (at most once per 30 s
    // per hash). The pending record is kept even when the re-fetch is
    // rate-limited: it is what lets the arrival complete the repair.
    std::lock_guard<std::mutex> lock(m_vdfRefetchMutex);
    if (!m_vdfFactRepairPending.count(hash) && m_vdfFactRepairPending.size() >= kVDFFactRepairPendingMax) {
        // Hard cap (N5): drop the lowest (oldest) awaited repair. With it go
        // its queued request and its rate-limit stamp.
        auto lowest = std::min_element(m_vdfFactRepairPending.begin(), m_vdfFactRepairPending.end(),
            [](const auto& a, const auto& b) { return a.second.height < b.second.height; });
        m_vdfRefetchQueue.erase(lowest->first);
        m_vdfRefetchLastQueued.erase(lowest->first);
        m_vdfFactRepairPending.erase(lowest);
    }
    m_vdfFactRepairPending[hash].height = pindex->nHeight;
    const auto now = std::chrono::steady_clock::now();
    auto last = m_vdfRefetchLastQueued.find(hash);
    if (last != m_vdfRefetchLastQueued.end() && now - last->second < m_vdfRefetchInterval) {
        return;
    }
    m_vdfRefetchLastQueued[hash] = now;
    // Bounded: a binary that never drains the queue (no P2P re-fetch wired)
    // keeps at most this many pending requests.
    if (m_vdfRefetchQueue.size() < kVDFRefetchQueueMax) m_vdfRefetchQueue[hash] = pindex->nHeight;
    if (m_vdfRefetchLastQueued.size() > 4096) {
        for (auto it = m_vdfRefetchLastQueued.begin(); it != m_vdfRefetchLastQueued.end();) {
            if (now - it->second > std::chrono::minutes(10)) it = m_vdfRefetchLastQueued.erase(it);
            else ++it;
        }
        // Hard cap: still over after the age prune means many distinct hashes
        // faulted inside ten minutes. Keep only the rate-limit stamps of repairs
        // still awaited (at most 1024); a dropped stamp only lets its hash be
        // requested again sooner.
        if (m_vdfRefetchLastQueued.size() > 4096) {
            for (auto it = m_vdfRefetchLastQueued.begin(); it != m_vdfRefetchLastQueued.end();) {
                if (m_vdfFactRepairPending.count(it->first) == 0) it = m_vdfRefetchLastQueued.erase(it);
                else ++it;
            }
        }
    }
}

std::vector<CChainState::VDFRefetchRequest> CChainState::TakeVDFFactRefetchBatch() {
    // Lock order: cs_main, then m_vdfRefetchMutex (as OnVDFFactFault under
    // ConnectTip). cs_main only to see whether an awaited block still exists
    // and is unjudged.
    std::lock_guard<std::recursive_mutex> mainLock(cs_main);
    std::lock_guard<std::mutex> lock(m_vdfRefetchMutex);
    // B2 (W fold round 4): an awaited repair stays outstanding until its
    // verified bytes arrive. Once its last request is a full interval old it is
    // re-queued, whatever became of that request (send failure, peer gone, no
    // reply). Nothing else re-arms a non-mining node's stalled repair.
    const auto now = std::chrono::steady_clock::now();
    for (auto it = m_vdfFactRepairPending.begin(); it != m_vdfFactRepairPending.end();) {
        auto mi = mapBlockIndex.find(it->first);
        const CBlockIndex* p = (mi == mapBlockIndex.end()) ? nullptr : mi->second.get();
        if (p == nullptr || p->IsInvalid()) {
            // Gone or judged: nothing will ever take these bytes.
            m_vdfRefetchQueue.erase(it->first);
            m_vdfRefetchLastQueued.erase(it->first);
            it = m_vdfFactRepairPending.erase(it);
            continue;
        }
        auto last = m_vdfRefetchLastQueued.find(it->first);
        if (m_vdfRefetchQueue.count(it->first) == 0 && m_vdfRefetchQueue.size() < kVDFRefetchQueueMax &&
            (last == m_vdfRefetchLastQueued.end() || now - last->second >= m_vdfRefetchInterval)) {
            m_vdfRefetchQueue[it->first] = it->second.height;
            m_vdfRefetchLastQueued[it->first] = now;
        }
        ++it;
    }
    // N6: each request carries its OWN attempt count, advanced here.
    std::vector<VDFRefetchRequest> out;
    out.reserve(m_vdfRefetchQueue.size());
    for (const auto& q : m_vdfRefetchQueue) {
        VDFRefetchRequest r;
        r.hash = q.first;
        r.height = q.second;
        auto pi = m_vdfFactRepairPending.find(q.first);
        if (pi != m_vdfFactRepairPending.end()) r.attempt = pi->second.attempts++;
        out.push_back(r);
    }
    m_vdfRefetchQueue.clear();
    return out;
}

std::vector<std::pair<uint256, int>> CChainState::TakeVDFFactRefetchRequests() {
    std::vector<std::pair<uint256, int>> out;
    for (const VDFRefetchRequest& r : TakeVDFFactRefetchBatch()) out.emplace_back(r.hash, r.height);
    return out;
}

std::map<int, std::vector<uint256>> CChainState::AssignVDFRefetchPeers(
    const std::vector<VDFRefetchRequest>& batch, const std::vector<int>& candidates, size_t want) {
    // N6 (W fold round 5): rotation per REPAIR, not per batch. A batch-global
    // round let a repair that appears only in every other batch meet the same
    // peers each time (6 peers, 3 per round: rounds 0, 2, 4 all start at 0).
    // A hash's k-th request starts at offset k * want, so its first
    // ceil(n / want) requests reach all n peers whatever else is in flight.
    std::map<int, std::vector<uint256>> perPeer;
    for (const VDFRefetchRequest& r : batch) {
        for (int peer : PickVDFRefetchPeers(candidates, want, r.attempt)) perPeer[peer].push_back(r.hash);
    }
    return perPeer;
}

std::vector<int> CChainState::PickVDFRefetchPeers(const std::vector<int>& candidates, size_t want,
                                                  uint64_t round) {
    std::vector<int> out;
    if (candidates.empty() || want == 0) return out;
    const size_t n = candidates.size();
    const size_t take = std::min(want, n);
    // Advance by `take` per round: consecutive rounds ask disjoint peers
    // until the list wraps, so every peer is asked within ceil(n / take) rounds.
    const size_t start = static_cast<size_t>((round * take) % n);
    out.reserve(take);
    for (size_t i = 0; i < take; ++i) out.push_back(candidates[(start + i) % n]);
    return out;
}

size_t CChainState::VDFFactRefusedTargetCount() const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    return m_vdfFactRefusedTargets.size();
}

bool CChainState::VDFFactRefusedTargetRecorded(const uint256& hash) const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    return m_vdfFactRefusedTargets.count(hash) != 0;
}

#ifdef DILITHION_TEST_HOOKS
void CChainState::SetTestVDFRefetchInterval(std::chrono::seconds interval) {
    std::lock_guard<std::mutex> lock(m_vdfRefetchMutex);
    m_vdfRefetchInterval = interval;
}
#endif

size_t CChainState::VDFFactRepairPendingCount() const {
    std::lock_guard<std::mutex> lock(m_vdfRefetchMutex);
    return m_vdfFactRepairPending.size();
}

bool CChainState::AcceptVDFFactRepairBlock(const CBlock& block, uint256& hashOut) {
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams) || !block.IsVDFBlock()) return false;
    {
        std::lock_guard<std::mutex> lock(m_vdfRefetchMutex);
        if (m_vdfFactRepairPending.empty()) return false;
    }
    // The bytes' own identity: the pure header re-hash (a VDF header hashes
    // cheaply), never a memo and never a borrowed key.
    const uint256 hash = block.ComputeHash();
    {
        std::lock_guard<std::mutex> lock(m_vdfRefetchMutex);
        if (m_vdfFactRepairPending.count(hash) == 0) return false;
    }
    // The body must BE the block behind the key: the same context-free checks
    // ProcessNewBlock's body gate (BlockBodyCommitsToHeader) applies (merkle
    // commitment, and the duplicate-trailing-transaction shapes the merkle check alone
    // lets through). Anything
    // else is not consumed here: it goes on to ProcessNewBlock unchanged, where
    // the index still claims data, so no arrival verdict can land on this hash.
    CBlockValidator validator;
    std::vector<CTransactionRef> txs;
    std::string err;
    if (!validator.DeserializeBlockTransactions(block, txs, err) || txs.empty() ||
        !validator.VerifyMerkleRoot(block, txs, err) ||
        !validator.CheckNoDuplicateTransactions(txs, err) ||
        !validator.CheckNoDoubleSpends(txs, err)) {
        std::cerr << "[VDF-Facts] A body offered for " << hash.GetHex().substr(0, 16)
                  << "... (repair pending) is not the block behind the key (" << err
                  << "); not used for the repair" << std::endl;
        return false;
    }
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    auto it = mapBlockIndex.find(hash);
    if (it == mapBlockIndex.end() || it->second == nullptr || pdb == nullptr) return false;
    CBlockIndex* pindex = it->second.get();
    // A stamped index is refused here exactly as ProcessNewBlock's Phase 3
    // refuses it: no re-validation of a judged block.
    if (pindex->IsInvalid()) return false;
    // Store only over absent or unusable bytes: bytes that already are this
    // block are left exactly as they are.
    CBlock stored;
    VDFBlockFact ignored;
    const bool storedGood = pdb->ReadBlock(hash, stored) &&
                            DeriveVDFBlockFact(stored, hash, ignored) == VDFFactStatus::OK &&
                            stored.vtx == block.vtx;
    if (!storedGood && !pdb->WriteBlock(hash, block)) {
        std::cerr << "[VDF-Facts] ERROR: could not store the repaired bytes of "
                  << hash.GetHex().substr(0, 16) << "...; repair still pending" << std::endl;
        return false;
    }
    if (!(pindex->nStatus & CBlockIndex::BLOCK_HAVE_DATA)) {
        // The canonical receipt: BLOCK_HAVE_DATA and validity raised to
        // TRANSACTIONS, as ProcessNewBlock's Phase 5 does.
        pindex->MarkBlockReceived();
        pdb->WriteBlockIndex(hash, *pindex);
    }
    std::cout << "[VDF-Facts] Repaired bytes stored for " << hash.GetHex().substr(0, 16)
              << "... (height " << pindex->nHeight << ")" << std::endl;
    // The pending record is consumed by ActivateBestChain on this block
    // (TakeVDFFactRepairRedirect), which also records the fact.
    hashOut = hash;
    return true;
}

bool DeliverVDFFactRepairBlock(CChainState& chainstate, const CBlock& block, bool* tipMoved) {
    if (tipMoved) *tipMoved = false;
    uint256 hash;
    if (!chainstate.AcceptVDFFactRepairBlock(block, hash)) return false;
    // No lock is held ACROSS these calls, deliberately: ActivateBestChain takes
    // cs_main itself and its TipNotifyDrain fires the tip callbacks after
    // releasing it, which an outer cs_main here would defeat (P2P-14/15).
    // Each accessor is synchronized on its own: GetBlockIndex and GetTip take
    // cs_main internally. `before` is only compared by address.
    //
    // WHY `pindex` STAYS VALID ACROSS THE UNLOCKED GAP (B8). Block indexes ARE unlinked and freed while the node runs:
    // EvictLowestWorkLeafNotPinned moves an evicted leaf into the graveyard and
    // DrainGraveyard frees it. The free is epoch-gated: an entry is freed only
    // once its unlink stamp is <= every registered participant's slot
    // (DrainGraveyard's safe_epoch), and the evictor stamps each unlink with a
    // NEW epoch, so an entry linked when this thread resolved it cannot be freed
    // until this thread publishes a later epoch. This runs on the
    // p2p-blocks-worker participant (CConnman::BlocksWorkerThread, declared in
    // CConnman::Start), which checkpoints only at the top of its loop, between
    // blocks; nothing between this resolve and the end of ActivateBestChain
    // checkpoints, quiesces or opens an EpochOfflineScope (none is reachable
    // from the block handler). Same contract and same shape as ProcessNewBlock's
    // own resolve-then-ActivateBestChain on this thread. Pinned by
    // deferred_reclamation_tests ("survival" / "gating": an entry resolved
    // before its eviction stays readable, and a drain frees nothing, until the
    // resolving thread checkpoints). The contract this call must keep: no
    // epoch claim between GetBlockIndex and ActivateBestChain.
    CBlockIndex* pindex = chainstate.GetBlockIndex(hash);
    if (pindex == nullptr) return true;
    const CBlockIndex* before = chainstate.GetTip();
    bool reorg = false;
    (void)chainstate.ActivateBestChain(pindex, block, reorg);
    if (tipMoved) *tipMoved = (chainstate.GetTip() != before);
    return true;
}

void CChainState::NoteVDFFactRefusedTarget(const CBlockIndex* pindex) {
    // Caller holds cs_main.
    if (pindex == nullptr) return;
    const uint256 hash = pindex->GetBlockHash();
    // Hard cap (N5), applied BEFORE the insert (fold round 6): a full book
    // drops its lowest existing target to make room, so the target recorded
    // NOW is always kept, even when it is the lowest. (Inserting first and
    // then dropping the lowest discarded a new lowest target at once, exactly
    // when the book was full.) A target already recorded takes no new room.
    if (m_vdfFactRefusedTargets.count(hash) == 0 &&
        m_vdfFactRefusedTargets.size() >= kVDFFactRefusedTargetsMax) {
        auto lowest = std::min_element(m_vdfFactRefusedTargets.begin(), m_vdfFactRefusedTargets.end(),
            [](const auto& a, const auto& b) { return a.second < b.second; });
        m_vdfFactRefusedTargets.erase(lowest);
    }
    m_vdfFactRefusedTargets[hash] = pindex->nHeight;
}

bool CChainState::TakeVDFFactRepairRedirect(CBlockIndex*& pindexNew, const CBlock& arrived, CBlock& out) {
    // Caller holds cs_main.
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams) || pindexNew == nullptr || pindexTip == nullptr) {
        return false;
    }
    const uint256 hash = pindexNew->GetBlockHash();
    {
        std::lock_guard<std::mutex> lock(m_vdfRefetchMutex);
        if (m_vdfFactRepairPending.count(hash) == 0) return false;
    }
    // The awaited bytes must BE the block behind the key (re-hash + merkle);
    // anything else leaves the repair pending.
    std::string why;
    if (m_vdfFacts.RecordFromBlock(pindexNew, arrived, nullptr, &why) != VDFFactStatus::OK) {
        std::cerr << "[VDF-Facts] Bytes arriving for " << hash.GetHex().substr(0, 16)
                  << "... are not the block behind the key (" << why << "); repair still pending"
                  << std::endl;
        return false;
    }
    {
        // THIS hash's repair is done: its verified bytes are stored (the repair
        // step stored them) and its fact is recorded. The obligation to
        // re-activate what its absence stalled lives in m_vdfFactRefusedTargets
        // and is NOT consumed here (below).
        std::lock_guard<std::mutex> lock(m_vdfRefetchMutex);
        m_vdfFactRepairPending.erase(hash);
    }
    // Re-aim at the refused target with the most work, if it has at least the
    // work of the tip and of the repaired block itself (a repaired block that
    // is the heaviest candidate is activated by the normal flow; one that is a
    // prefix of a heavier refused target is connected on the way to it).
    // "At least" rather than "more": a Case 2.5 / Case 3b replacement declined
    // for want of a fact (B4), or refused because the tip's own bytes were not
    // the tip (B5), has EQUAL work to the tip, and in the B5 case the repaired
    // block IS the tip. Re-activating it re-runs that decision in full under
    // the NORMAL rules (the grace window as it stands now, lower output, the
    // rule): the redirect only RE-TRIGGERS evaluation; it grants nothing.
    //
    // RESIDUAL, accepted (fold round 6: round 5's first-arrival grace waiver
    // and lowest-output ordering were reverted, COORD's ruling under
    // convergence rule 4). One target is re-activated per landing: the most
    // work, then map order among equal work (not necessarily the lowest output
    // first). The arriving block is not chosen while another target qualifies;
    // it takes the normal flow below only when none is chosen, or when the
    // chosen target's bytes are unreadable or are not the block, and otherwise
    // keeps its record for a later landing. Hence:
    //  - EQUAL-WORK siblings at one height: a node whose repair lands after
    //    the grace window keeps its tip where a node that had the fact inside
    //    the window took the lower-output sibling. Both are valid and nothing
    //    is stamped either way: a chain-selection tie-break, not a validity
    //    split. The next block on either branch has strictly more work and
    //    every node takes it (Case 3). Bound: equal-work tips can differ by one
    //    block until the next block. The same difference exists with no fact
    //    problem at all, between nodes that receive the sibling inside and
    //    after the window.
    //  - A recorded target with MORE work than the tip that is not chosen at
    //    this landing (another was, and its activation failed or was decided
    //    against) stays un-activated until a later landing or the next block
    //    on its branch runs the normal flow: a delay bounded the same way, not
    //    a split. (Unchanged from the code before round 5.)
    CBlockIndex* best = nullptr;
    for (auto it = m_vdfFactRefusedTargets.begin(); it != m_vdfFactRefusedTargets.end();) {
        auto mi = mapBlockIndex.find(it->first);
        CBlockIndex* p = (mi == mapBlockIndex.end()) ? nullptr : mi->second.get();
        // Gone, judged since, without bytes, already on the active chain, or
        // out-worked by the tip: nothing left to re-activate. (Only a rollback
        // stop lowers the tip's work, and it records its old tip afresh.)
        if (p == nullptr || p->IsInvalid() || !p->HaveData() ||
            pindexTip->GetAncestor(p->nHeight) == p ||
            ChainWorkGreaterThan(pindexTip->nChainWork, p->nChainWork)) {
            it = m_vdfFactRefusedTargets.erase(it);
            continue;
        }
        if (p != pindexNew && !ChainWorkGreaterThan(pindexNew->nChainWork, p->nChainWork) &&
            (best == nullptr || ChainWorkGreaterThan(p->nChainWork, best->nChainWork))) {
            best = p;
        }
        ++it;
    }
    if (best == nullptr) return false;
    CBlock bytes;
    if (!ReadBlockForVDFFacts(best->GetBlockHash(), bytes)) {
        // B1: the target itself is now the missing fact. Route it through the
        // same repair (re-fetch queued, repair recorded), so ITS arrival
        // activates it; the refused-target record is kept.
        std::cerr << "[VDF-Facts] Repair of " << hash.GetHex().substr(0, 16)
                  << "... landed but the refused block " << best->GetBlockHash().GetHex().substr(0, 16)
                  << "... cannot be read; its bytes are re-requested and it is re-activated "
                  << "when they arrive" << std::endl;
        OnVDFFactFault(best, VDFFactStatus::MISSING,
                       "a refused target's bytes were unreadable when a repair landed");
        return false;
    }
    // Connect side:
    // these stored bytes become `block` for every case below, ConnectTip
    // included, whose verdict gates (the version rule first) would brand the
    // HONEST index for bytes that are not the block. Verified against the
    // index first; bytes that are not the block take B1's route instead.
    {
        std::string notTheBlock;
        const VDFFactStatus st = VerifyStoredBytesAgainstIndex(best, bytes, &notTheBlock);
        if (st != VDFFactStatus::OK) {
            OnVDFFactFault(best, st, "a refused target's stored bytes are not the block: " + notTheBlock);
            return false;
        }
    }
    // Consumed here, and put back by ActivateBestChain's VDFRedirectObligation
    // unless this activation leaves the target on the active chain (or judged),
    // or DECIDES it off the active chain (N7): a re-activation that FAILS keeps
    // the obligation (B1); one that is decided (a tie-break declined on its
    // merits, an invalid block on its path) ends it.
    m_vdfFactRefusedTargets.erase(best->GetBlockHash());
    std::cout << "[VDF-Facts] Repair of " << hash.GetHex().substr(0, 16) << "... (height "
              << pindexNew->nHeight << ") landed; re-activating the block it stalled, "
              << best->GetBlockHash().GetHex().substr(0, 16) << "... (height " << best->nHeight
              << ")" << std::endl;
    out = std::move(bytes);
    pindexNew = best;
    return true;
}

bool CChainState::VDFStoredBytesAreTheBlock(const CBlockIndex* pindex, const CBlock& bytes,
                                            std::string& why) const {
    // B5 (W fold round 4): DisconnectTip consumes the stored BODY (UndoBlock
    // removes the outputs the body's transactions created, the identity undo
    // reads its coinbase MIK, the mempool and wallet callbacks get its
    // transactions). A sibling body stored under the key would undo the wrong
    // block and corrupt the UTXO set. Bytes a disconnect is about to consume
    // are therefore verified the way a fact is: header re-hash == key and the
    // merkle commitment. On networks running the window rules a VDF header
    // re-hashes cheaply; elsewhere (DIL, Testnet) nothing changes. A failure
    // is a statement about this node's copy: the bytes are erased if verifiably
    // wrong and re-fetched (OnVDFFactFault).
    //
    // N1 (fold round 5): WHETHER to verify is decided by the trusted index and
    // the network rule (VerifyStoredBytesAgainstIndex), never by the bytes. Up
    // to round 4 `!bytes.IsVDFBlock()` returned true here, so a body with a
    // legacy (or flag-cleared) header under a VDF key skipped every check and
    // was undone as the block.
    why.clear();
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams) || pindex == nullptr || pindex->nHeight <= 0) {
        return true;
    }
    const VDFFactStatus st = VerifyStoredBytesAgainstIndex(pindex, bytes, &why);
    if (st == VDFFactStatus::OK) return true;
    OnVDFFactFault(pindex, st, "stored bytes a disconnect or reorg would consume: " + why);
    return false;
}

bool CChainState::VDFWindowFactsAvailableForConnect(CBlockIndex* pindex, const CBlock& bytes,
                                                    std::string& why) {
    why.clear();
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams) || pindex == nullptr ||
        !bytes.IsVDFBlock() || pindex->nHeight <= 0) {
        return true;
    }
    // ConnectTip's own gate: a block it would not judge needs no facts.
    bool fIBD = false, fAnchored = false, fAnchorIndeterminate = false;
    if (DFMPAssumeValidSkip(pindex, fIBD, fAnchored, fAnchorIndeterminate)) return true;
    // Only availability is decided here. A REJECT is left to ConnectTip, the
    // one site that brands it.
    return EvaluateVDFWindowRulesForBlock(pindex, bytes, VDFWindowMode::CONSENSUS, why)
           != VDFWindowVerdict::STATE_UNAVAILABLE;
}

bool CChainState::StopRollbackAtConsistentTip(CBlockIndex* failedReconnect, CBlockIndex* oldTip) {
    // Caller holds cs_main. The disconnect/reconnect loop never assigns
    // pindexTip (DisconnectTip / ConnectTip do not), so without this the tip
    // would still name the old tip while the UTXO set sits below it.
    //
    // Crash ordering (B3): the pointer is written HERE, and the caller aborts
    // the WAL only after that write succeeded. A crash between the two leaves
    // the WAL on disk, so the restart refuses to adopt anything and asks for
    // -reindex (InitializeWAL -> RequiresReindex); the pointer it would have
    // read names the consistent tip anyway. The reverse order would open a
    // window with no WAL and a pointer naming the old tip above the UTXO set.
    // (Pinned by b3_crash_between_rollback_stop_pointer_and_wal_abort_is_fail_safe.)
    CBlockIndex* const onChain = failedReconnect ? failedReconnect->pprev : nullptr;
    std::cerr << "[Chain] ROLLBACK STOPPED at height " << (onChain ? onChain->nHeight : -1)
              << ": block " << (failedReconnect ? failedReconnect->GetBlockHash().GetHex().substr(0, 16) : std::string("?"))
              << "... could not be reconnected because a window-rule fact is unavailable on THIS "
              << "node (STATE_UNAVAILABLE: not a verdict, nothing stamped). The chainstate is "
              << "CONSISTENT at the block actually connected; the blocks above it stay retryable, "
              << "the fact repair (re-fetch) is queued, and re-activation follows its arrival. "
              << "This is not corruption; no reindex is needed." << std::endl;
    pindexTip = onChain;
    m_cachedHeight.store(onChain ? onChain->nHeight : -1, std::memory_order_release);
    bool persisted = true;
    if (onChain != nullptr && pdb != nullptr && !WriteBestBlockForRollbackStop(onChain->GetBlockHash())) {
        persisted = false;
        m_reorgWALHeldForBestBlock = true;
        std::cerr << "[CRITICAL] Rollback stop: could not persist the best-block pointer at height "
                  << onChain->nHeight << ". In-memory tip is CORRECT. The reorg WAL is KEPT, so a "
                  << "restart takes the WAL recovery path instead of adopting the stale pointer. "
                  << "The WAL is released by the next successful best-block write." << std::endl;
    }
    if (pindexTip != nullptr) NotifyTipUpdate(pindexTip);
    NoteVDFFactRefusedTarget(oldTip);
    return persisted;
}

bool CChainState::ReapplyTipAfterJudgedReplacement(CBlockIndex* pindexOldTip, bool walBegun) {
    // Caller holds cs_main. Entry state: the old tip was disconnected and the tip
    // is rewound to its parent (whose pointer write the caller attempted). The
    // caller's reorg-WAL record (walBegun) was begun BEFORE the disconnect and
    // is still open; this function does not begin, complete or abort a record:
    // the caller settles it at its exit, whichever way this returns.
    if (pindexOldTip == nullptr) return false;

    CBlock oldBlock;
    if (!ReadBlockForVDFFacts(pindexOldTip->GetBlockHash(), oldBlock)) {
        // Nothing has been changed since the rewind: the chainstate is
        // consistent at the parent. The re-fetch is queued (window-rule
        // networks) and the old tip is re-activated when its bytes arrive; no
        // rebuild is flagged.
        std::cerr << "[Chain] Case 2.5 re-apply: cannot read the previous tip "
                  << pindexOldTip->GetBlockHash().GetHex().substr(0, 16) << "... from disk. "
                  << "The chainstate is CONSISTENT at its parent; nothing was rebuilt or wiped."
                  << std::endl;
        NoteVDFBytesUnreadableForReorg(pindexOldTip, pindexOldTip);
        return false;
    }

    // Crash cover. ConnectTip commits the UTXO delta and the undo record before
    // the best-block pointer is written, so without a marker a crash in between
    // leaves the pointer at the parent and the UTXO set at the old tip, and
    // nothing detects it. The replacement's record (walBegun), begun before its
    // disconnect, is retargeted at the old tip and moved to the connect phase:
    // a restart then refuses to adopt that state (InitializeWAL ->
    // RequiresReindex). A record still held from an earlier failed pointer write
    // covers the window too, and is left as it is.
    const bool heldRecordCovers = !walBegun && m_reorgWAL && m_reorgWALHeldForBestBlock &&
                                  m_reorgWAL->HasIncompleteReorg();
    if (walBegun) {
        const uint256 hOld = pindexOldTip->GetBlockHash();
        if (!(m_reorgWAL->Retarget(hOld, {hOld}) && m_reorgWAL->EnterConnectPhase())) {
            std::cerr << "[Chain] Case 2.5 re-apply: the reorg WAL could not be moved to the "
                      << "connect phase for the previous tip " << hOld.GetHex().substr(0, 16)
                      << "..., so it is NOT re-applied. The chainstate is CONSISTENT at its "
                      << "parent; nothing was rebuilt or wiped." << std::endl;
            return false;
        }
    }

    // No cover, no re-apply. The window is covered only by the replacement's
    // own record or by a record still held from a rollback stop. With neither
    // (no WAL object) the legacy reorg aborts ("Failed to write reorg WAL -
    // aborting"); so does this: stop at the consistent parent with nothing
    // flagged. The old tip keeps its data and is retried when a later block
    // extends it or arrives at this height.
    if (!walBegun && !heldRecordCovers) {
        std::cerr << "[Chain] Case 2.5 re-apply: no reorg WAL cover is available for the "
                  << "previous tip " << pindexOldTip->GetBlockHash().GetHex().substr(0, 16)
                  << "..., so it is NOT re-applied. The chainstate is CONSISTENT at its parent; "
                  << "nothing was rebuilt or wiped. The block is retried when a later block "
                  << "extends it or arrives at this height." << std::endl;
        return false;
    }

    // skipValidation=true, as in the legacy Case 3 rollback: the block was
    // validated when it first connected. ConnectTip still runs its proof gate
    // and the window rules, and re-applies the UTXO delta and the undo data.
    if (!ConnectTip(pindexOldTip, oldBlock, true)) {
        // ConnectTip resets m_lastConnectVDFFactUnavailable on entry (B7), so it
        // describes this call only. ConnectTip returns before it applies anything on every failure, so the
        // UTXO set, the tip and the pointer are all still at the parent: a
        // consistent chainstate. Leave the tip there, and say which of the four
        // causes it was. None of them is a reason to wipe: the old tip keeps its
        // data and is retried below. The record is NOT aborted here: whether the
        // parent's pointer is on disk decides if it is completed or held, and the
        // caller settles it (an abort here left a stale pointer with no record
        // when the parent's pointer had never been written).
        if (pindexOldTip->IsInvalid()) {
            // A verdict on the old tip itself (now stamped): it is not retried.
            std::cerr << "[Chain] Case 2.5 re-apply: ConnectTip JUDGED the previous tip invalid. "
                      << "It is stamped; the chain stays at its parent, which is CONSISTENT. "
                      << "Nothing was rebuilt or wiped; the next block on the best valid chain "
                      << "moves the tip on." << std::endl;
        } else if (m_lastConnectVDFFactUnavailable) {
            // Not a verdict: a window-rule fact is missing on this node. The fact
            // repair is queued by ConnectTip; re-activation of the old tip follows
            // its arrival (TakeVDFFactRepairRedirect).
            NoteVDFFactRefusedTarget(pindexOldTip);
            std::cerr << "[Chain] Case 2.5 re-apply: the previous tip could not be connected again "
                      << "because a window-rule fact is unavailable on THIS node (not a verdict). "
                      << "The chainstate is CONSISTENT at its parent; nothing was rebuilt or wiped. "
                      << "The block is re-activated when the fact repair arrives." << std::endl;
        } else {
            // Unjudged local fault (UTXO or I/O). ConnectTip has already fed the
            // consecutive-failure counter (RecordUTXOFailure), so repeats still
            // escalate to the activation halt.
            std::cerr << "[Chain] Case 2.5 re-apply: the previous tip could not be connected again "
                      << "WITHOUT being judged (a fault on THIS node, not a verdict on the block). "
                      << "The chainstate is CONSISTENT at its parent; nothing was rebuilt or wiped "
                      << "(CON-11). The block keeps its data and is retried when a later block "
                      << "extends it or arrives at this height; repeated faults halt activation."
                      << std::endl;
        }
        return false;
    }

    pindexTip = pindexOldTip;
    m_cachedHeight.store(pindexOldTip->nHeight, std::memory_order_release);

    if (!WriteBestBlockForRollbackStop(pindexOldTip->GetBlockHash())) {
        // The pointer is not the re-applied tip while the UTXO set holds it: the
        // caller's settle keeps the record, so a restart takes the recovery path.
        // The next successful best-block write releases it.
        std::cerr << "[CRITICAL] Case 2.5 re-apply: could not persist the re-applied tip. "
                  << "In-memory tip and UTXO set are CORRECT; the on-disk pointer is not the "
                  << "re-applied tip. DO NOT RESTART THIS NODE until the underlying fault is "
                  << "fixed: the pointer is corrected by the next successful tip write. The "
                  << "reorg WAL is KEPT, so a restart takes the WAL recovery path." << std::endl;
    }

    // The undo record is what the disconnect deleted and what a later reorg
    // needs (the 2026-04-25 incident). If the re-apply did not restore it the
    // chainstate is not one we can build on: last resort, the rebuild.
    if (pUTXOSet != nullptr && !pUTXOSet->HasUndoData(pindexOldTip->GetBlockHash())) {
        std::cerr << "[CRITICAL] Case 2.5 re-apply: the previous tip has no undo record after "
                  << "the re-apply. Triggering auto_rebuild as the last resort." << std::endl;
        FlagChainRebuild(ChainRebuildReason::ConnectTipFailure);
    }

    // Tip consumers are told by the caller, after it has settled the reorg-WAL
    // record: the record is completed (or held) before any callback runs, as it
    // was when this function completed it itself.
    return true;
}

bool CChainState::WriteBestBlockForRollbackStop(const uint256& hash, CBlockchainDB* target) {
    // The one best-block write in this class (the test override first, else
    // `target`, else pdb). A write that lands is remembered in
    // m_lastPersistedBestBlock, which is what the reorg-WAL settle reads (see
    // chain.h).
    bool ok = false;
#ifdef DILITHION_TEST_HOOKS
    if (m_testWriteBestBlockOverride) {
        ok = m_testWriteBestBlockOverride(hash);
    } else
#endif
    {
        CBlockchainDB* const sink = target != nullptr ? target : pdb;
        ok = sink != nullptr && sink->WriteBestBlock(hash);
    }
    if (ok) m_lastPersistedBestBlock = hash;
    return ok;
}

void CChainState::SettleReorgWALAtTip(bool walBegun) {
    // Caller holds cs_main. Without a WAL object, or with neither a record this
    // call began nor one held from earlier, there is nothing to settle.
    if (!m_reorgWAL) return;
    if (!walBegun && !m_reorgWALHeldForBestBlock) return;

    const bool tipPersisted =
        pindexTip != nullptr && m_lastPersistedBestBlock == pindexTip->GetBlockHash();
    if (tipPersisted) {
        // The pointer names the tip the UTXO set holds: consistent. Completing
        // the record also retires one held from an earlier failed write.
        m_reorgWAL->CompleteReorg();
        m_reorgWALHeldForBestBlock = false;
        return;
    }

    // The pointer on disk is NOT the tip the UTXO set holds (or no write of it
    // has landed): keep the record, so a restart refuses to adopt the stale
    // pointer (InitializeWAL -> RequiresReindex) instead of finding no record.
    // Nothing is wiped and no rebuild is flagged (CON-11). The next successful
    // best-block write releases the record (ReleaseHeldReorgWAL).
    m_reorgWALHeldForBestBlock = true;
    std::cerr << "[CRITICAL] The best-block pointer could not be persisted at height "
              << (pindexTip ? pindexTip->nHeight : -1) << ". In-memory tip and UTXO set are "
              << "CORRECT; the on-disk pointer is not that tip. The reorg WAL is KEPT, so a "
              << "restart refuses to adopt the stale pointer and asks for -reindex. Nothing is "
              << "wiped. DO NOT RESTART THIS NODE until the underlying fault is fixed: the next "
              << "successful best-block write releases the record." << std::endl;
}

void CChainState::SettleFailedReplacementAtParent(const CBlockIndex* parent, bool walBegun) {
    // Caller holds cs_main. Only where there is a record to settle: a chainstate
    // without a WAL object keeps its earlier behaviour exactly.
    if (!m_reorgWAL) return;
    if (parent != nullptr && m_lastPersistedBestBlock != parent->GetBlockHash()) {
        // One more attempt: a transient fault that failed the pre-write and the
        // rewind write may have cleared, and a landed write completes the record
        // instead of holding it (a hold costs the operator a resync).
        (void)WriteBestBlockForRollbackStop(parent->GetBlockHash());
    }
    SettleReorgWALAtTip(walBegun);
}

void CChainState::SettleDisconnectToHeightExit(CBlockchainDB& db, int totalDisconnected) {
    // Caller holds cs_main; the open record (when there is a WAL object) is the
    // one DisconnectToHeight began.
    if (totalDisconnected <= 0) {
        // Nothing was disconnected, so nothing this call did can have left the
        // pointer behind the UTXO set (the entry released any held record, and
        // the first pointer write comes after the first batch). The record is
        // closed, as before.
        if (m_reorgWAL) m_reorgWAL->AbortReorg();
        return;
    }

    // Blocks were disconnected: the UTXO set holds pindexTip. Make the pointer
    // name it. m_lastPersistedBestBlock answers whether a write of it already
    // landed (a batch that ended on this tip), so a landed write is not
    // repeated and a failed one is tried again, once.
    if (pindexTip != nullptr && m_lastPersistedBestBlock != pindexTip->GetBlockHash()) {
        const uint256 tipHash = pindexTip->GetBlockHash();
        if (!WriteBestBlockForRollbackStop(tipHash, &db)) {
            (void)WriteBestBlockForRollbackStop(tipHash, &db);
        }
    }
    // Complete the record when the pointer names the tip; otherwise HOLD it, so
    // a restart refuses to adopt the stale pointer. No wipe is flagged (CON-11).
    SettleReorgWALAtTip(/*walBegun=*/true);   // no-op without a WAL object
}

void CChainState::SettleLegacyRollbackExit(CBlockIndex* onChain, const char* why) {
    // Caller holds cs_main. The tail of StopRollbackAtConsistentTip (assign the
    // tip, write its pointer, tell the consumers) with the retry of
    // SettleDisconnectToHeightExit and a settle of the record instead of an
    // unconditional abort.
    std::cerr << "[Chain] CRITICAL: reorg rollback stopped: " << why << ". This is a fault on THIS "
              << "node, not a verdict on any block. The chainstate is CONSISTENT at height "
              << (onChain ? onChain->nHeight : -1) << "; the blocks above it keep their data and "
              << "are retried by the next activation. Nothing is wiped." << std::endl;
    pindexTip = onChain;                                                     // 55ed836f
    m_cachedHeight.store(onChain ? onChain->nHeight : -1, std::memory_order_release);
    if (onChain != nullptr && m_lastPersistedBestBlock != onChain->GetBlockHash()) {
        const uint256 h = onChain->GetBlockHash();
        if (!WriteBestBlockForRollbackStop(h)) (void)WriteBestBlockForRollbackStop(h);
    }
    SettleReorgWALAtTip(/*walBegun=*/true);   // no-op without a WAL object; HELD when the write failed
    if (pindexTip != nullptr) NotifyTipUpdate(pindexTip);
}

bool CChainState::EnterReorgWALDisconnectPhase() {
    // Caller holds cs_main; m_reorgWAL exists and this call's BeginReorg landed.
    bool entered = false;
#ifdef DILITHION_TEST_HOOKS
    if (m_testEnterDisconnectPhaseOverride) {
        entered = m_testEnterDisconnectPhaseOverride();
    } else
#endif
    {
        entered = m_reorgWAL->EnterDisconnectPhase();
    }
    if (entered) return true;

    // BeginReorg wrote phase INITIALIZED, which a restart does not count as an
    // incomplete reorg, so a reorg that went on from here would change the chain
    // with no record a restart refuses. Nothing has changed yet: close the record
    // (it is this call's own, so no held record is involved) and let the caller
    // refuse. Left open it would be marked active and refuse every later reorg.
    m_reorgWAL->AbortReorg();
    std::cerr << "[Chain] ERROR: Failed to write reorg WAL (disconnect phase) - refusing the "
              << "reorg; nothing was changed" << std::endl;
    return false;
}

std::string CChainState::DescribeDisconnectToHeightFailure(int heightBefore) const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    if (m_reorgWALHeldForBestBlock) {
        return "the best-block pointer could not be persisted, so the reorg record is KEPT. "
               "Do not restart until the underlying fault is fixed: a restart refuses to adopt "
               "the stale pointer and asks for -reindex (a resync). Nothing was wiped.";
    }
    const int now = pindexTip != nullptr ? pindexTip->nHeight : -1;
    if (now == heightBefore) {
        return "nothing was changed (the chain, the best-block pointer and the reorg record are "
               "as they were). No -reindex is needed: fix the cause named above and restart.";
    }
    return "it stopped part-way: the chainstate is consistent at height " + std::to_string(now) +
           " and its best-block pointer is persisted. Nothing was wiped and no -reindex is "
           "needed: fix the cause named above and restart.";
}

void CChainState::CloseRecordOfRefusedBegin() {
    // Caller holds cs_main and has just had BeginReorg return false.
    //
    // BeginReorg returns false for two reasons that look alike. (a) A record is
    // already active: nothing was touched, and the record is another
    // operation's. (b) This call's own write failed after it marked its record
    // active. Only (b) may be closed here. CompleteReorg (AbortReorg) deletes
    // the file whatever it holds, so closing in case (a) destroyed the other
    // operation's fail-stop marker (DisconnectToHeight releases cs_main between
    // batches with its record open; a reorg that began in that gap was refused
    // and then deleted the record under it).
    //
    // The test is the rule the record itself follows: a record may be closed
    // only when a restart would not refuse it. HasIncompleteReorg() is true for
    // a DISCONNECTING or CONNECTING record and for an unreadable file, and false
    // for no file, COMPLETED and INITIALIZED. This call's own failed begin is
    // INITIALIZED (CReorgWAL keeps the in-memory phase equal to the phase on
    // disk), and so is a record a crash left between BeginReorg and
    // EnterDisconnectPhase: that one is closed here too, as it always was,
    // because it is marked active and would otherwise refuse every reorg of this
    // process. A held record is never touched: its flag names it.
    //
    // Every phase an open record can be in while cs_main is released:
    //   * DisconnectToHeight between batches (lock.unlock() in its loop):
    //     DISCONNECTING, flag clear; kept by HasIncompleteReorg().
    //   * a held record, between calls: DISCONNECTING or CONNECTING with the flag
    //     set; kept by HasIncompleteReorg() and, as a second line, by the flag
    //     (every hold is made at an exit that follows EnterDisconnectPhase, so
    //     no held record is INITIALIZED).
    //   * a record an exception unwound out of a reorg: DISCONNECTING or
    //     CONNECTING, flag clear; kept by HasIncompleteReorg().
    //   * a record a crash left in INITIALIZED, found at startup: closed.
    // No other path releases cs_main with a record open (the only unlock of
    // cs_main in this file is DisconnectToHeight's).
    if (!m_reorgWAL) return;
    if (m_reorgWALHeldForBestBlock) return;
    if (m_reorgWAL->HasIncompleteReorg()) return;
    m_reorgWAL->AbortReorg();
}

void CChainState::ReleaseHeldReorgWAL() {
    // Caller holds cs_main.
    if (!m_reorgWALHeldForBestBlock || pindexTip == nullptr) return;
    if (!WriteBestBlockForRollbackStop(pindexTip->GetBlockHash())) return;
    m_reorgWALHeldForBestBlock = false;
    if (m_reorgWAL) m_reorgWAL->AbortReorg();
    std::cerr << "[Chain] Best-block pointer persisted at height " << pindexTip->nHeight
              << "; the reorg WAL held since a rollback stop is released." << std::endl;
}

void CChainState::NoteVDFBytesUnreadableForReorg(const CBlockIndex* pindex, const CBlockIndex* target) {
    // Caller holds cs_main. A reorg that cannot read a block it must connect
    // or disconnect is refused; on a network running the window rules that is
    // the same condition as a missing fact, so it takes the same repair: the
    // re-fetch is (re)queued on every such attempt (rate-limited per hash) and
    // the target is re-activated when the bytes arrive. Without this, a single
    // lost re-fetch left the node below the tip until a restart.
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams) || pindex == nullptr) return;
    OnVDFFactFault(pindex, VDFFactStatus::MISSING, "block bytes unreadable when a reorg needed them");
    NoteVDFFactRefusedTarget(target);
}

bool CChainState::DFMPAssumeValidSkip(const CBlockIndex* pindex, bool& fIBD, bool& fAnchored,
                                      bool& fAnchorIndeterminate) const {
    fIBD = false;
    fAnchored = false;
    fAnchorIndeterminate = false;
    const int assumeValidHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpAssumeValidHeight : 0;
    if (pindex == nullptr || !(assumeValidHeight > 0 && pindex->nHeight <= assumeValidHeight)) {
        return false;
    }
    fIBD = g_node_context.sync_coordinator &&
           g_node_context.sync_coordinator->IsInitialBlockDownload();
    if (!fIBD) {
        // GetCheckpointAnchorState is a pure lookup under cs_main; it is not
        // declared const only because GetBlockIndex is not.
        const CheckpointAnchorState anchorState = const_cast<CChainState*>(this)->
            GetCheckpointAnchorState(pindex->nHeight, pindex->GetBlockHash());
        fAnchored = (anchorState == CheckpointAnchorState::ANCHORED);
        fAnchorIndeterminate = (anchorState == CheckpointAnchorState::INDETERMINATE);
    }
    return ConnectPathMaySkipDFMPChecks(pindex->nHeight, assumeValidHeight, fIBD, fAnchored);
}

VDFWindowVerdict CChainState::EvaluateVDFWindowRulesForBlock(const CBlockIndex* pindex,
                                                             const CBlock& block,
                                                             VDFWindowMode mode,
                                                             std::string& why) const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    why.clear();
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams)) return VDFWindowVerdict::PASS;
    // The rules judge VDF blocks only; a non-VDF block is PASS without a fact read.
    if (!block.IsVDFBlock()) return VDFWindowVerdict::PASS;
    if (pindex == nullptr) {
        why = "no block index";
        return VDFWindowVerdict::STATE_UNAVAILABLE;
    }
    if (pindex->nHeight <= 0) return VDFWindowVerdict::PASS;

    // The candidate's own facts come from the bytes in hand, verified against
    // the key: bytes that are not the block behind the hash are a statement
    // about this node's copy, never a verdict on the block.
    VDFBlockFact candidate;
    std::string factWhy;
    const VDFFactStatus st = m_vdfFacts.RecordFromBlock(pindex, block, &candidate, &factWhy);
    if (st != VDFFactStatus::OK) {
        why = std::string("candidate bytes ") + VDFFactStatusName(st) + ": " + factWhy;
        OnVDFFactFault(pindex, st, factWhy);
        return VDFWindowVerdict::STATE_UNAVAILABLE;
    }
    VDFWindowTrace trace;
    const VDFWindowVerdict v = EvaluateVDFWindowRules(pindex->pprev, candidate,
                                                      *Dilithion::g_chainParams, mode,
                                                      m_vdfFacts, &trace);
    why = trace.detail;
    return v;
}

bool CChainState::VDFReplacementPreflight(CBlockIndex* pindexNew, const CBlock& block,
                                          std::string& why, bool* unavailable) const {
    if (unavailable) *unavailable = false;
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams)) {
        // Legacy tracker preflight (Testnet()); unchanged behaviour.
        if (g_node_context.cooldown_tracker &&
            !LegacyTrackerVDFReplacementPreflight(block, pindexNew, pindexTip, pdb,
                                                  pindexNew->nHeight,
                                                  *g_node_context.cooldown_tracker, why)) {
            return false;
        }
        return true;
    }
    if (!block.IsVDFBlock() || pindexNew == nullptr || pindexNew->nHeight <= 0) return true;
    // Same assume-valid gate as ConnectTip, on the candidate's own index.
    bool fIBD = false, fAnchored = false, fAnchorIndeterminate = false;
    if (DFMPAssumeValidSkip(pindexNew, fIBD, fAnchored, fAnchorIndeterminate)) return true;
    // Judged on pindexNew's OWN ancestry: for Case 3b at depth >= 2 that is a
    // side branch this node never connected, whose facts come from its stored
    // bytes. No excludeHeight simulation, no pass on a failed read: anything
    // but PASS declines the replacement. (Subsumes f8c866c2's intent: its four
    // fail-open arms cannot exist here, because the walk reads verified facts
    // and every read failure is STATE_UNAVAILABLE.)
    std::string detail;
    const VDFWindowVerdict v = EvaluateVDFWindowRulesForBlock(pindexNew, block,
                                                              VDFWindowMode::CONSENSUS, detail);
    if (v != VDFWindowVerdict::PASS) {
        why = std::string("VDFReplacementPreflight: ") + VDFWindowVerdictName(v) + " -- " + detail;
        if (unavailable && v == VDFWindowVerdict::STATE_UNAVAILABLE) *unavailable = true;
        return false;
    }
    return true;
}

bool CChainState::VDFReplacementProofGate(CBlockIndex* pindexNew, const CBlock& block,
                                          std::string& why, bool* unavailable) const {
    if (unavailable) *unavailable = false;
    if (pindexNew == nullptr) {
        // No candidate to judge: decline (both callers have already used the
        // candidate, so this does not arise today).
        why = "VDFReplacementProofGate: no candidate";
        return false;
    }
#ifdef DILITHION_TEST_HOOKS
    // With ConnectTip stubbed the fixture blocks carry placeholder proofs, and
    // the stub is what stands in for the verdict. Compiled out of production.
    if (m_testProofGateUnavailable) {
        why = "VDFReplacementProofGate: STATE_UNAVAILABLE -- forced by test";
        if (unavailable) *unavailable = true;
        return false;
    }
    if (m_testConnectTipOverride || m_testSkipReplacementProofGate) return true;
#endif
    if ((pindexNew->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0) {
        why = "candidate is already judged invalid";
        return false;
    }
    if (CBlockValidator::RewardShapeInForce(static_cast<uint32_t>(pindexNew->nHeight))) {
        // From the reward shape height on, the gate judges only bytes that ARE the block
        // behind the candidate's hash. The optional selector reads them from disk, and bytes
        // that cannot be read, or that belong to another header (the hash, the transaction
        // root, or a repeated transaction that leaves the root unchanged), say something
        // about this node's storage, not about the block: nothing is stamped, for the shape
        // or for the proof check below. Below that height the gate is the v4.6.0 one.
        CBlockValidator shapeValidator;
        std::vector<CTransactionRef> shapeTxs;
        std::string shapeErr;
        bool bytesAreTheBlock = false;
        if (block.ComputeHash() != pindexNew->GetBlockHash()) {
            shapeErr = "another block's header";
        } else {
            bytesAreTheBlock = shapeValidator.DeserializeBlockTransactions(block, shapeTxs, shapeErr) && !shapeTxs.empty() &&
                               shapeValidator.VerifyMerkleRoot(block, shapeTxs, shapeErr) &&
                               shapeValidator.CheckNoDuplicateTransactions(shapeTxs, shapeErr);
        }
        if (!bytesAreTheBlock) {
            why = "VDFReplacementProofGate: STATE_UNAVAILABLE -- the bytes are not the block behind the candidate (" +
                  shapeErr + ")";
            if (unavailable) *unavailable = true;
            return false;
        }
        // The reward transaction's shape is judged from the block alone, before the
        // tip comes off (CBlockValidator::CheckRewardShape).
        if (!CBlockValidator::CheckRewardShape(*shapeTxs[0], static_cast<uint32_t>(pindexNew->nHeight), shapeErr)) {
            why = "VDFReplacementProofGate: REJECT -- " + shapeErr;
            pindexNew->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) {
                pdb->WriteBlockIndex(pindexNew->GetBlockHash(), *pindexNew);
            }
            return false;
        }
    }
    // The same IBD input ConnectTip passes, so this gate never refuses a
    // candidate ConnectTip would accept (and the assume-valid skip agrees).
    const bool fIBD =
        g_node_context.sync_coordinator &&
        g_node_context.sync_coordinator->IsInitialBlockDownload();
    std::string err;
    const ConnectGateVerdict verdict = ConnectPathCheckVDF(
        block, pindexNew->nHeight, block.hashPrevBlock, fIBD, err);
    if (verdict == ConnectGateVerdict::PASS) return true;
    if (verdict == ConnectGateVerdict::STATE_UNAVAILABLE) {
        why = "VDFReplacementProofGate: STATE_UNAVAILABLE -- " + err;
        if (unavailable) *unavailable = true;
        return false;
    }
    why = "VDFReplacementProofGate: REJECT -- " + err;
    std::cerr << "[Chain] Replacement candidate at height " << pindexNew->nHeight
              << " REJECTED before any disconnect: VDF proof verification failed" << std::endl;
    pindexNew->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
    if (pdb != nullptr) {
        pdb->WriteBlockIndex(pindexNew->GetBlockHash(), *pindexNew);
    }
    return false;
}

VDFWindowVerdict CChainState::EvaluateVDFProductionPolicy(const CBlock& candidate,
                                                          std::string& why) const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    why.clear();
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams)) return VDFWindowVerdict::PASS;
    // The template's OWN parent, resolved and used entirely under cs_main (no
    // pointer leaves this scope). A same-height tip change does not abort the
    // miner, so the current tip is not necessarily this block's parent.
    auto it = mapBlockIndex.find(candidate.hashPrevBlock);
    if (it == mapBlockIndex.end() || it->second == nullptr) {
        why = "template parent is not indexed";
        return VDFWindowVerdict::STATE_UNAVAILABLE;
    }
    const CBlockIndex* pprev = it->second.get();
    VDFBlockFact fact;
    fact.nTime = static_cast<int64_t>(candidate.nTime);
    fact.hasMik = ExtractCoinbaseMIKIdentity(candidate, fact.mik);
    VDFWindowTrace trace;
    VDFWindowVerdict v = EvaluateVDFWindowRules(pprev, fact, *Dilithion::g_chainParams,
                                                VDFWindowMode::PRODUCTION, m_vdfFacts, &trace);
    if (v != VDFWindowVerdict::PASS) {
        why = std::string("production policy: ") + trace.detail;
        return v;
    }
    v = EvaluateVDFWindowRules(pprev, fact, *Dilithion::g_chainParams,
                               VDFWindowMode::CONSENSUS, m_vdfFacts, &trace);
    if (v != VDFWindowVerdict::PASS) {
        why = std::string("consensus: ") + trace.detail;
    }
    return v;
}

void CChainState::WarmVDFWindowFacts(int& verified, int& failed) {
    verified = 0;
    failed = 0;
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    if (!VDFWindowRulesEnabled(Dilithion::g_chainParams) || pindexTip == nullptr) return;
    const int tipHeight = pindexTip->nHeight;
    const int deepest = std::max(1, tipHeight - Dilithion::g_chainParams->vdfProductionCapLookback);
    VDFBlockFact f;
    for (const CBlockIndex* p = pindexTip; p != nullptr && p->nHeight >= deepest; p = p->pprev) {
        if (m_vdfFacts.GetFact(p, f) == VDFFactStatus::OK) ++verified; else ++failed;
    }
    // Side branches near the tip: blocks with data that are not on the active
    // chain, within MAX_REORG_DEPTH of the tip.
    for (const auto& entry : mapBlockIndex) {
        const CBlockIndex* p = entry.second.get();
        if (p == nullptr || p->nHeight <= 0 ||
            p->nHeight < tipHeight - Consensus::MAX_REORG_DEPTH) continue;
        if (!(p->nStatus & CBlockIndex::BLOCK_HAVE_DATA)) continue;
        if (p->IsInvalid()) continue;
        if (pindexTip->GetAncestor(p->nHeight) == p) continue;
        if (m_vdfFacts.GetFact(p, f) == VDFFactStatus::OK) ++verified; else ++failed;
    }
}

bool CChainState::ActivateBestChain(CBlockIndex* pindexNew, const CBlock& arrivedBlock, bool& reorgOccurred) {
    // P2P-14/15: DECLARATION ORDER IS LOAD-BEARING. `drain` is declared BEFORE
    // the lock_guard, so C++ destroys it AFTER the guard — i.e. the tip
    // callbacks fire with cs_main already released, which is what breaks the
    // cs_main ↔ cs_headers cycle. Reversing these two lines silently restores
    // the deadlock. It also covers every return path in this function, of which
    // there are many, without a goto or a wrapper.
    TipNotifyDrain drain(*this);

    // CRITICAL-1 FIX: Acquire lock before accessing shared state
    // This protects pindexTip, mapBlockIndex, and all chain operations
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // CON-11 (2026-09-09): FAIL-STOP. Repeated UNJUDGED UTXO failures have made
    // this node untrustworthy for further activation, so it stops advancing
    // rather than retrying forever against a broken disk.
    //
    // The alternative this replaces was to set the rebuild flag, which
    // MaybeTriggerChainRebuild answers by writing the datadir-wipe marker — for
    // failures the code itself labels "not a block verdict". Halting trades a
    // destroyed chain for a stopped node, which is the trade CON-11 requires:
    // a halted node is loud and recoverable, a wiped chain is neither.
    //
    // Cleared by RESTART — this latch is an in-memory atomic and is NOT
    // persisted. ClearUTXORebuildFlag() exists as the programmatic clear but
    // has no production caller today (verified 2026-09-09). So the recovery
    // action is: fix the disk, restart. If the fault persists the node halts
    // again — a restart loop, which is loud, bounded, and destroys nothing.
    if (m_activation_halted.load()) {
        std::cerr << "[Chain] activation HALTED — refusing to advance the chain after "
                  << "repeated UTXO-layer failures on this node. Nothing has been deleted. "
                  << "See the RECOVERY REQUIRED message above." << std::endl;
        reorgOccurred = false;
        return false;
    }

    // Perf fix 2026-07-12: this function (and ConnectTip/MarkBlockAsFailed
    // it calls into) can flip nStatus/pprev on already-indexed entries
    // directly, bypassing AddBlockIndex's dirty-flag hook. Called once per
    // block/reorg attempt, not per RPC poll, so unconditional over-marking
    // here is free relative to the cost it saves in GetChainTips().
    m_chainTipsCacheDirty = true;

    reorgOccurred = false;

    if (pindexNew == nullptr) {
        std::cerr << "[Chain] ERROR: ActivateBestChain called with nullptr" << std::endl;
        return false;
    }

    // ============================================================
    // DilV window-rule fact repair COMPLETES on arrival (W fold, MEDIUM 1).
    // ============================================================
    // A connect refused for an unavailable fact (STATE_UNAVAILABLE) queued a
    // re-fetch of the block whose bytes were missing or wrong. When those bytes
    // arrive they reach here as pindexNew — usually a block ALREADY on the
    // active chain, which every case below treats as "valid but not best", so
    // nothing would ever retry the block its absence stalled. Instead: record
    // the fact from the arriving bytes (verified) and activate the most-work
    // block that was refused for want of it. Everything below then runs on
    // that target exactly as if it had just arrived (checkpoints included).
    // No nesting: this is the same call, re-aimed before any case runs.
    CBlock vdfRepairTargetBytes;
    const bool vdfRepairRedirect =
        TakeVDFFactRepairRedirect(pindexNew, arrivedBlock, vdfRepairTargetBytes);
    const CBlock& block = vdfRepairRedirect ? vdfRepairTargetBytes : arrivedBlock;
    // N7 (W fold round 5): set true right before a `return true` that leaves
    // pindexNew off the active chain by a DECISION (the tie-break declined it
    // on its merits, a block on its path is invalid, or it is not the best
    // chain). Declared before the obligation, which reads it.
    bool vdfDecidedOffChain = false;
    // B1 (W fold round 4): the re-activation obligation is kept until it is
    // met. On every FAILURE path of this call, a redirect target that did not
    // end on the active chain (and was not judged) is recorded as refused
    // again, so the next repair re-aims at it. A DECIDED outcome ends the
    // obligation (N7): a target declined without a stamp (preflight REJECT,
    // grace expired, not the best chain) is not re-recorded, so later repair
    // arrivals do not re-run a full activation for it every time. The sites
    // that refuse for want of a fact record the target themselves. Declared
    // after `lock`, so it runs with cs_main still held.
    struct VDFRedirectObligation {
        CChainState& cs;
        CBlockIndex* target;
        const bool& decided;
        ~VDFRedirectObligation() {
            if (target != nullptr) {
                try {
                    const bool onActive = cs.pindexTip != nullptr &&
                                          cs.pindexTip->GetAncestor(target->nHeight) == target;
                    if (!onActive && !target->IsInvalid() && !decided) cs.NoteVDFFactRefusedTarget(target);
                } catch (...) {
                    // A destructor must not throw; losing the record only delays
                    // the re-activation to the next fault on that branch.
                }
            }
        }
    } vdfRedirectObligation{*this, vdfRepairRedirect ? pindexNew : nullptr, vdfDecidedOffChain};

    // ============================================================
    // v4.1 — Three-tier checkpoint enforcement on legacy ABC path
    // ============================================================
    // Mirrors the new chain selector path's ancestry walk (chain.cpp:~390)
    // for the legacy path, with a graduated cost structure:
    //
    //   Tier 1 (always, O(1)): single-block check at activation height
    //   Tier 2 (always, O(log n)): re-verify highest checkpoint ancestor
    //          when pindexNew's tip is past the highest embedded checkpoint
    //   Tier 3 (reorg-only, O(checkpoints * log n)): full ancestry walk on
    //          multi-block activation (pindexNew->pprev != pindexTip)
    //
    // Tier 1 + Tier 2 always run, ~O(log n) per block under cs_main.
    // Tier 3 fires only on actual reorgs / IBD catchup / startup. Closes
    // the v0.2 IBD Case 2 sparse-checkpoint gap (Cursor F1) without
    // sacrificing the Case 2 single-extend hot path (Layer-2 CRIT-3).
    //
    // Defense-in-depth note: this works in concert with §3.3 header-time
    // CheckpointCheckHeader and §3.4 startup_checkpoint_validator;
    // architecturally either path alone suffices, but the redundancy
    // catches single-layer bugs.
    if (Dilithion::g_chainParams) {
        // Tier 1: single-block check at activation height.
        if (!Dilithion::g_chainParams->CheckpointCheck(pindexNew->nHeight, pindexNew->GetBlockHash())) {
            std::cerr << "[Chain] ERROR: Block at activation height does not match checkpoint!\n"
                      << "  Height: " << pindexNew->nHeight << "\n"
                      << "  Hash:   " << pindexNew->GetBlockHash().GetHex() << "\n"
                      << "  This may indicate an attack, corrupted block data, or a chain on the wrong fork.\n"
                      << "  Run: dilv-node --reset-chain --yes && dilv-node --rescan" << std::endl;
            return false;
        }

        // Tier 2: re-verify the highest checkpoint ancestor on every
        // activation past it. Catches sparse-checkpoint IBD Case 2 where
        // a wrong-fork chain's 44233 ancestor would not be re-verified
        // when activating subsequent blocks (44234, 44235, ...) that
        // themselves have no per-height checkpoint.
        int highestCheckpointHeight = -1;
        const Dilithion::CCheckpoint* highest = nullptr;
        for (const auto& cp : Dilithion::g_chainParams->checkpoints) {
            if (cp.nHeight > highestCheckpointHeight) {
                highestCheckpointHeight = cp.nHeight;
                highest = &cp;
            }
        }
        if (highest && pindexNew->nHeight > highestCheckpointHeight) {
            const CBlockIndex* anc = pindexNew->GetAncestor(highestCheckpointHeight);
            if (!anc || anc->GetBlockHash() != highest->hashBlock) {
                std::cerr << "[Chain] ERROR: Activation tip's ancestor at highest checkpoint violates expected hash\n"
                          << "  Checkpoint height:  " << highestCheckpointHeight << "\n"
                          << "  Expected hash:      " << highest->hashBlock.GetHex() << "\n"
                          << "  Got hash:           " << (anc ? anc->GetBlockHash().GetHex() : std::string("(null)")) << "\n"
                          << "  Tip being activated: height " << pindexNew->nHeight
                          << " hash " << pindexNew->GetBlockHash().GetHex() << "\n"
                          << "  Run: dilv-node --reset-chain --yes && dilv-node --rescan" << std::endl;
                return false;
            }
        }

        // Tier 3: full ancestry walk on multi-block activation only.
        // Skipped on Case 2 single-extend hot path. Catches deep reorgs
        // landing on a tip whose ancestry violates ANY checkpoint.
        const bool isMultiBlockActivation =
            (pindexTip == nullptr) || (pindexNew->pprev != pindexTip);
        if (isMultiBlockActivation) {
            for (const auto& cp : Dilithion::g_chainParams->checkpoints) {
                if (cp.nHeight > pindexNew->nHeight) continue;
                if (cp.nHeight == pindexNew->nHeight) continue;  // covered by Tier 1
                if (highest && cp.nHeight == highest->nHeight) continue;  // covered by Tier 2
                const CBlockIndex* ancestor = pindexNew->GetAncestor(cp.nHeight);
                if (!ancestor) {
                    std::cerr << "[Chain] ERROR: Cannot resolve ancestor at checkpoint height "
                              << cp.nHeight << " (chain truncated/corrupted)\n"
                              << "  Run: dilv-node --reset-chain --yes && dilv-node --rescan" << std::endl;
                    return false;
                }
                if (ancestor->GetBlockHash() != cp.hashBlock) {
                    std::cerr << "[Chain] ERROR: Checkpoint violation in candidate ancestry\n"
                              << "  Checkpoint height:  " << cp.nHeight << "\n"
                              << "  Expected hash:      " << cp.hashBlock.GetHex() << "\n"
                              << "  Got hash:           " << ancestor->GetBlockHash().GetHex() << "\n"
                              << "  Tip being activated: height " << pindexNew->nHeight
                              << " hash " << pindexNew->GetBlockHash().GetHex() << "\n"
                              << "  Run: dilv-node --reset-chain --yes && dilv-node --rescan" << std::endl;
                    return false;
                }
            }
        }
    }

    // ============================================================
    // Phase 5 PR5.3: env-var-gated dispatch to new chain-selection path.
    // ============================================================
    //
    // DILITHION_USE_NEW_CHAIN_SELECTOR:
    //   "1"          -> new path (FindMostWorkChainImpl + ActivateBestChainStep)
    //   "0" or unset -> legacy Cases 1/2/2.5/3 below (default OFF in PR5.3)
    //
    // PR5.4 flips the default to ON. Until then the legacy body remains
    // the production code path and is preserved verbatim — env-var=0 is
    // exactly the pre-Phase-5 behavior. Env-var=1 opt-in lets operators
    // exercise the new path during the burn-in window.
    {
        // Phase 5: read env-var per call. Block-receive rate is ~one per 4
        // minutes (DIL block spacing) — getenv overhead is negligible.
        //
        // Red-team audit 2026-04-26 BLOCKER #2: PR5.4's original default flip
        // (unset → new path) would silently switch every existing seed node
        // to the new selection logic on next restart with only a 30-second
        // regtest as evidence. During rolling restart, mainnet would have
        // heterogeneous selection logic across seeds — partition risk if any
        // divergence on a real reorg.
        //
        // Reverted to OPT-IN: operators must explicitly set "=1" to engage
        // the new path. Default (unset or any other value) routes to legacy
        // Cases 1/2/2.5/3 (Patch B retained — see PR5.4 status note below).
        // The default flip waits for real-network burn-in evidence after V2
        // proves byte-equivalence at multi-block depth.
        //
        // PR5.4 STATUS: with the env-var default REVERTED, the legacy path
        // is the production path. Patch B was DELETED in PR5.4 — meaning the
        // legacy path now sets m_chain_needs_rebuild on Case 2.5 ConnectTip
        // failure rather than re-applying the old tip in place. This is a
        // stricter failure mode than pre-PR5.4 (operator-consent recovery
        // via wrapper-restart) but produces the same end-state on success.
        const char* envVar = std::getenv("DILITHION_USE_NEW_CHAIN_SELECTOR");
        const bool useNewPath = (envVar && std::strcmp(envVar, "1") == 0);

        // Startup log on FIRST ActivateBestChain call — operator audit
        // visibility (red-team validation 2026-04-26 recommended item).
        // Static once-per-process so we don't spam every block.
        static std::once_flag pathLoggedFlag;
        std::call_once(pathLoggedFlag, [useNewPath]() {
            std::cerr << "[Chain] selection path: "
                      << (useNewPath ? "NEW (env-var=1 OPT-IN)"
                                     : "LEGACY (Cases 1/2/2.5/3, default)")
                      << std::endl;
        });

        if (useNewPath) {
            // Make sure pindexNew is in the candidate set if eligible. The
            // new path picks the heaviest leaf via FindMostWorkChainImpl.
            if (IsBlockACandidateForActivation(pindexNew)) {
                m_setBlockIndexCandidates.insert(pindexNew);
            }

            std::shared_ptr<const CBlock> pblockShared =
                std::make_shared<const CBlock>(block);

            // Capture old tip BEFORE the loop — reorgOccurred is "did the
            // tip move?" relative to entry, not relative to any
            // intermediate state.
            CBlockIndex* pindexOldTip = pindexTip;

            // CASE25-P fold 2: the grace anchor as this call found it. A
            // call that unwinds the chain for a block that is then judged
            // invalid, and ends on the chain it started from, leaves the node
            // where it was, so the VDF grace window is put back too (see the
            // end of this block). The connects the call made on the way
            // (MaybeAnchorVdfGrace) would otherwise restart the window.
            const std::chrono::steady_clock::time_point entryVdfTipAcceptTime = m_vdfTipAcceptTime;
            const int entryVdfTipAcceptHeight = m_vdfTipAcceptHeight;

            // CASE25-P: the displaced chain must stay selectable. Core keeps
            // the old tip a candidate by construction (PruneBlockIndexCandidates
            // never drops the tip). Here the tip can be absent from the set (a
            // block connected by the legacy path, or evicted and re-added),
            // and without it a judged failure partway through a reorg would
            // find nothing to fall back to. Re-selecting the old chain is how
            // a judged failure is recovered below (ActivateBestChainStep
            // returns with fInvalidFound set and this loop picks the best
            // valid chain again), so make the precondition explicit. Idempotent,
            // and gated by the same predicate as every other insert.
            //
            // The predicate is read ONCE, here, while the old tip is still the
            // active tip: DisconnectTip clears the tip's BLOCK_VALID_CHAIN bit,
            // which leaves a validity level below the candidate threshold for
            // a block that was connected from level CHAIN or SCRIPTS (4 becomes
            // 0, 5 becomes 1). A block at level TRANSACTIONS goes 3 to 7 on
            // connect and back to 3 on disconnect, so it stays eligible.
            // Restore-first (below) asks "was the starting tip eligible when
            // the call began", and "has a verdict since stamped it" (IsInvalid),
            // not the level.
            const bool oldTipEligible =
                pindexOldTip != nullptr && IsBlockACandidateForActivation(pindexOldTip);
            if (oldTipEligible) {
                m_setBlockIndexCandidates.insert(pindexOldTip);
            }

            // CASE25-P: set when a step judged a block invalid. From then on
            // the tip may sit below where this call started (a judged failure
            // after committed disconnects rewinds to a consistent point and
            // the loop re-selects the best valid chain from there).
            // lowestRewoundTo is the height the active chain was unwound to by
            // any step of this call, so the blocks that were disconnected (and
            // so need their undo record again) are exactly those above it.
            bool sawVerdict = false;
            int lowestRewoundTo = std::numeric_limits<int>::max();

            // Activation loop: try to activate the heaviest valid leaf;
            // if a ConnectTip fails (fInvalidFound), the failed leaf has
            // been marked + dropped, so we retry with the next-best.
            while (true) {
                CBlockIndex* pindexMostWork = FindMostWorkChainImpl();

                // CASE25-P fold 2: RESTORE FIRST after a verdict. When this
                // call has judged a block, the chain it started from is still
                // valid, and nothing is strictly heavier than it, the target
                // is that chain's tip, not the selector's equal-work choice.
                // Core's equal-work rule is "the chain that was active stays
                // active" (the earlier sequence id), and the legacy rollback
                // re-applies the displaced tip; the lottery ordering of F9
                // only decides between candidates at ARRIVAL, and F10 closes
                // that decision after the grace window. Without this, an
                // equal-work sibling that was already stored as a candidate
                // (refused earlier because the window had expired) is the
                // selector's answer once the interim tip is its sibling's
                // child, and the call ends on it. Stored siblings stay stored
                // and wait for a heavier arrival. The target is gated like
                // any other (chain-work gate, F10 with its exemption,
                // checkpoint ancestry). A strictly heavier valid candidate,
                // or a starting tip a verdict has since stamped, takes the
                // ordinary path. So does a call whose tip never left the
                // starting tip (a verdict before any disconnect, such as the
                // proof gate declining a sibling): there is nothing to
                // restore, and the ordinary selection judges the next
                // candidate in the same call, as it did before.
                if (sawVerdict && pindexTip != pindexOldTip && oldTipEligible &&
                    !pindexOldTip->IsInvalid() &&
                    (pindexOldTip->nStatus & CBlockIndex::BLOCK_HAVE_DATA) != 0 &&
                    (pindexMostWork == nullptr ||
                     !ChainWorkGreaterThan(pindexMostWork->nChainWork, pindexOldTip->nChainWork))) {
                    pindexMostWork = pindexOldTip;
                }

                if (!pindexMostWork) break;
                if (pindexMostWork == pindexTip) break;  // already at best

                // v4.3.1: defense-in-depth chainwork gate. ONLY skip reorg
                // when current tip has STRICTLY GREATER work than the
                // candidate. Equal-work activation is LEGITIMATE under DilV
                // VDF distribution / Case 2.5 tiebreak semantics and must
                // NOT be blocked. The condition is `tip > candidate` (strict),
                // NOT `!greater(candidate, tip)` which would also fire on
                // equal-work and break legitimate reorgs.
                //
                // Cheap insurance against any future regression in the
                // candidate-set seeding (Fix 1 in this same change): if a
                // single-element candidate set ever surfaces a less-work
                // leaf, this gate prevents the disconnect-then-fail sequence
                // that caused the LDN tip-going-backwards deadlock 2026-05-04.
                if (pindexTip && ChainWorkGreaterThan(pindexTip->nChainWork,
                                                     pindexMostWork->nChainWork)) {
                    break;
                }

                // v4.3.3 F10 (companion to F9 — VDF tiebreak grace-period gate).
                // F9's comparator picks the lower-vdfOutput sibling on equal
                // chainwork. F10 stops VDF replacement once the grace window
                // has expired. Mirrors legacy ShouldReplaceVDFTip's grace-
                // period check (chain.cpp:300-309). Without F10, the port
                // path would flap indefinitely as later vdfOutputs propagate,
                // even when the network has settled on a tip at this height.
                //
                // Conditions for the gate to fire:
                //   * Both tip and candidate have non-null vdfOutput
                //     (skips DIL chain and pre-VDF DilV blocks).
                //   * Same height + same parent (a sibling).
                //   * Equal chainwork (chainwork-greater-than is the
                //     primary path; equal-work is the tiebreak case).
                //   * m_vdfTipAcceptHeight matches current tip height
                //     (timestamp was anchored at this height).
                //   * Elapsed > vdfLotteryGracePeriod.
                //   * CASE25-P: the candidate is NOT the restoration of the
                //     tip this call started from. Selecting that tip again
                //     after a judged failure unwound it RESTORES the chain the
                //     call began on; it does not replace a settled tip with a
                //     later arrival, which is all the grace window protects.
                //     The restoration is the target only after a verdict
                //     (sawVerdict), so the exemption states that.
                // When all conditions hold: KEEP current tip; do NOT replace.
                //
                // How the two CASE25-P pieces split the work after a verdict
                // (the legacy path, which re-applies the displaced tip, and
                // Core both end on the starting tip X):
                //   * RESTORE FIRST (the selection above) covers WHICH
                //     candidate is the target. A sibling Y of X that was
                //     stored earlier (window expired, refused here) is a
                //     candidate, and once Y's child is judged Y is the
                //     selector's answer and also the interim tip; without
                //     restore-first the loop ends on Y at the chain-tip
                //     comparison above, never reaching this gate. It also
                //     covers a judged plan that forked BELOW Y's parent
                //     (the interim tip is then not Y's sibling and this gate
                //     does not apply).
                //   * THIS EXEMPTION covers WHETHER the gate may refuse that
                //     target. When the interim tip is X's same-parent sibling
                //     (equal work, anchored at X's height, window expired) the
                //     conditions below all hold for the target X, and
                //     without the exemption the node would stay on the
                //     sibling that was connected for the judged plan.
                // A candidate that is not the starting tip keeps the gate
                // whether or not the tip has moved in this call.
                if (pindexTip != nullptr &&
                    Dilithion::g_chainParams &&
                    !(sawVerdict && pindexMostWork == pindexOldTip) &&
                    pindexMostWork->nHeight == pindexTip->nHeight &&
                    pindexMostWork->pprev == pindexTip->pprev &&
                    !pindexMostWork->header.vdfOutput.IsNull() &&
                    !pindexTip->header.vdfOutput.IsNull() &&
                    !ChainWorkGreaterThan(pindexMostWork->nChainWork,
                                          pindexTip->nChainWork) &&
                    !ChainWorkGreaterThan(pindexTip->nChainWork,
                                          pindexMostWork->nChainWork) &&
                    m_vdfTipAcceptHeight == pindexTip->nHeight) {
                    const auto now = std::chrono::steady_clock::now();
                    const auto elapsed =
                        std::chrono::duration_cast<std::chrono::seconds>(
                            now - m_vdfTipAcceptTime).count();
                    if (elapsed > Dilithion::g_chainParams->vdfLotteryGracePeriod) {
                        // Grace expired. Keep current tip despite F9's
                        // "lower vdfOutput wins" ordering. The candidate
                        // stays in m_setBlockIndexCandidates — future
                        // chainwork-greater arrivals can still reorg.
                        break;
                    }
                }

                // Phase 5 BLOCKER 3 fix (red-team audit 2026-04-26):
                // checkpoint validation must cover the FULL ancestry from
                // the current tip up to pindexMostWork, not just the
                // single-block pindexNew. The legacy path activates one
                // block at a time so its top-of-function CheckpointCheck
                // is sufficient there. The new path's reorg loop can
                // activate a leaf many blocks ahead of the current tip;
                // any intermediate ancestor that violates a checkpoint
                // would otherwise slip through.
                if (Dilithion::g_chainParams) {
                    CBlockIndex* pindexFork = pindexTip
                        ? FindFork(pindexTip, pindexMostWork) : nullptr;
                    bool checkpointViolated = false;
                    CBlockIndex* violatingBlock = nullptr;
                    for (CBlockIndex* p = pindexMostWork;
                         p && p != pindexFork;
                         p = p->pprev) {
                        if (!Dilithion::g_chainParams->CheckpointCheck(
                                p->nHeight, p->GetBlockHash())) {
                            checkpointViolated = true;
                            violatingBlock = p;
                            break;
                        }
                    }
                    if (checkpointViolated) {
                        std::cerr << "[Chain] Checkpoint violation in candidate"
                                  << " ancestry at height " << violatingBlock->nHeight
                                  << " hash=" << violatingBlock->GetBlockHash().GetHex().substr(0, 16)
                                  << "... — marking subtree failed" << std::endl;
                        MarkBlockAsFailed(violatingBlock);
                        continue;  // retry with next-best leaf
                    }
                }

                bool fInvalidFound = false;
                CBlockIndex* const pindexTipBeforeStep = pindexTip;
                if (!ActivateBestChainStep(pindexMostWork, pblockShared, fInvalidFound, pindexOldTip)) {
                    // Hard failure — abort entirely.
                    //
                    // CASE25-P (M1): if an earlier step of this call judged a
                    // block, the chain was left at a consistent point other
                    // than the one this call started at, and this failure is
                    // the re-selection of the old chain not completing. The
                    // node stops there; nothing is flagged or wiped, and the
                    // cause was classified where it arose (unreadable bytes,
                    // unavailable fact, unjudged fault: ActivateBestChainStep;
                    // the old tip judged invalid does not reach here, it is
                    // stamped and the loop settles on the best valid chain).
                    // Tip consumers are told where the chain was left, once:
                    // the step's own failure arms notify and queue the same
                    // tip, so it is not queued twice.
                    if (sawVerdict && pindexTip != nullptr && pindexTip != pindexOldTip &&
                        (m_pendingTipNotifications.empty() ||
                         m_pendingTipNotifications.back().hash != pindexTip->GetBlockHash())) {
                        NotifyTipUpdate(pindexTip);
                    }
                    return false;
                }
                if (fInvalidFound) {
                    // The leaf was marked failed; loop to try next-best.
                    sawVerdict = true;
                    // Did the step unwind the chain? Its starting tip is no
                    // longer on the active chain exactly when it committed a
                    // disconnect (a step that only extended, or declined
                    // before touching anything, leaves its starting tip an
                    // ancestor of the new one).
                    if (pindexTipBeforeStep != nullptr &&
                        (pindexTip == nullptr ||
                         pindexTip->GetAncestor(pindexTipBeforeStep->nHeight) != pindexTipBeforeStep)) {
                        CBlockIndex* const rewoundTo =
                            pindexTip != nullptr ? FindFork(pindexTipBeforeStep, pindexTip) : nullptr;
                        lowestRewoundTo = std::min(lowestRewoundTo, rewoundTo ? rewoundTo->nHeight : -1);
                    }
                    continue;
                }
                // Activation succeeded — break and report.
                break;
            }

            // CASE25-P (M1): the one case that still flags a rebuild. A judged
            // failure unwound the chain and the loop selected the old chain
            // again, but a block it connected again has no undo record: a later
            // reorg could not undo it, and the chainstate is not one this node
            // can build on. (The same last resort as the legacy re-apply.)
            // Anything else that leaves the tip elsewhere is a consistent
            // stop and flags nothing. The walk is bounded by lowestRewoundTo
            // (only blocks this call disconnected), and it needs a UTXO set to
            // ask.
            if (sawVerdict && pindexOldTip != nullptr && pindexTip == pindexOldTip &&
                lowestRewoundTo != std::numeric_limits<int>::max() && pUTXOSet != nullptr) {
                for (CBlockIndex* p = pindexOldTip; p != nullptr && p->nHeight > lowestRewoundTo; p = p->pprev) {
                    if (!pUTXOSet->HasUndoData(p->GetBlockHash())) {
                        // An absent record that a block above p on the re-connected
                        // chain accounts for (its footer-valid record lists this
                        // key) is not a reason to rebuild: the same rule the
                        // integrity walks apply.
                        std::vector<std::pair<int, uint256>> above;
                        for (CBlockIndex* q = pindexOldTip; q != nullptr && q->nHeight > p->nHeight; q = q->pprev) {
                            above.emplace_back(q->nHeight, q->GetBlockHash());
                        }
                        std::reverse(above.begin(), above.end());
                        int gapReads = 0;
                        bool gapAborted = false;
                        if (pUTXOSet->IsRecordGapAccountedFor(p->nHeight, p->GetBlockHash(), above, gapReads, nullptr, gapAborted)) {
                            continue;
                        }
                        std::cerr << "[CRITICAL] A judged failure unwound the chain and the previous "
                                  << "chain was connected again, but block "
                                  << p->GetBlockHash().GetHex().substr(0, 16) << "... at height "
                                  << p->nHeight << " has no undo record afterwards. Triggering "
                                  << "auto_rebuild as the last resort." << std::endl;
                        FlagChainRebuild(ChainRebuildReason::ConnectTipFailure);
                        break;
                    }
                }
            }

            // CASE25-P fold 2: the call began on pindexOldTip, judged a block,
            // and ended on pindexOldTip again, so it changed nothing. The grace
            // anchor is put back to what it was at entry: the blocks the call
            // connected on the way (MaybeAnchorVdfGrace, ActivateBestChainStep)
            // and the old chain's own re-connects (an old chain of more than
            // one block re-anchors at each height) have moved it, and a window
            // that restarts at the restored tip would let a stored sibling be
            // adopted on the next call. The legacy path never writes the
            // anchor on a rollback (its writes are at the Case 2 extension
            // only), so its end state is this one. Anything else (a different
            // tip) is a real move and keeps what the connects set.
            if (sawVerdict && pindexOldTip != nullptr && pindexTip == pindexOldTip) {
                m_vdfTipAcceptTime = entryVdfTipAcceptTime;
                m_vdfTipAcceptHeight = entryVdfTipAcceptHeight;
            }

            reorgOccurred = (pindexTip != pindexOldTip);
            if (pindexTip) {
                NotifyTipUpdate(pindexTip);
            }
            vdfDecidedOffChain = true;   // N7: chain selection decided (the obligation checks the tip first)
            return true;
        }
        // Else: fall through to the legacy path preserved below.
    }

    // Case 1: Genesis block (first block in chain)
    if (pindexTip == nullptr) {

        if (!ConnectTip(pindexNew, block)) {
            std::cerr << "[Chain] ERROR: Failed to connect genesis block" << std::endl;
            return false;
        }

        pindexTip = pindexNew;
        // BUG #74 FIX: Update atomic cached height
        m_cachedHeight.store(pindexNew->nHeight, std::memory_order_release);

        // Persist to database
        if (pdb != nullptr) {
            (void)WriteBestBlockForRollbackStop(pindexNew->GetBlockHash());
        }

        return true;
    }

    // Case 2: Extends current tip (simple case - no reorg needed)
    if (pindexNew->pprev == pindexTip) {

        // Compare chain work to be safe (should always be greater if extending tip)
        if (!ChainWorkGreaterThan(pindexNew->nChainWork, pindexTip->nChainWork)) {
            std::cerr << "[Chain] WARNING: Block extends tip but doesn't increase chain work" << std::endl;
            std::cerr << "  Current work: " << pindexTip->nChainWork.GetHex().substr(0, 16) << "..." << std::endl;
            std::cerr << "  New work:     " << pindexNew->nChainWork.GetHex().substr(0, 16) << "..." << std::endl;
            return false;
        }

        m_lastConnectVDFFactUnavailable = false;
        if (!ConnectTip(pindexNew, block)) {
            std::cerr << "[Chain] ERROR: Failed to connect block extending tip" << std::endl;
            // Refused for a fact this node lacks: re-activated when the fact's
            // repair arrives (see TakeVDFFactRepairRedirect).
            if (m_lastConnectVDFFactUnavailable) NoteVDFFactRefusedTarget(pindexNew);
            return false;
        }

        pindexTip = pindexNew;
        // BUG #74 FIX: Update atomic cached height
        m_cachedHeight.store(pindexNew->nHeight, std::memory_order_release);

        // VDF Distribution: Record when this height's first VDF block was accepted.
        // This starts the grace period clock. Only set here (Case 2), not in
        // Case 2.5 (distribution replacement), to anchor the deadline to the first arrival.
        if (pindexNew->nVersion >= 4 &&
            Dilithion::g_chainParams &&
            pindexNew->nHeight >= Dilithion::g_chainParams->vdfLotteryActivationHeight) {
            m_vdfTipAcceptTime = std::chrono::steady_clock::now();
            m_vdfTipAcceptHeight = pindexNew->nHeight;
        }

        // Persist to database
        if (pdb != nullptr) {
            // The return was captured and never tested since 2026-04-12 —
            // `-Wunused-variable` has warned on every build since. A failed
            // best-block write on the SUCCESS path leaves disk naming the
            // PREVIOUS tip while memory and the UTXO set have both advanced,
            // which is the same durability hole the fail-loud arm below exists
            // to close, just on the other branch.
            //
            // Reported, NOT escalated: consistent with every other persist
            // failure on this path. The write is retried by the next tip
            // mutation, and wiping a datadir because one write failed is the
            // harm CON-11 removes.
            if (WriteBestBlockForRollbackStop(pindexNew->GetBlockHash())) {
                // The pointer now names the true tip: a WAL held since a
                // rollback stop that could not persist its tip is released.
                ReleaseHeldReorgWAL();
            } else {
                std::cerr << "[CRITICAL] Case 2.5: failed to persist the new best-block after a "
                          << "SUCCESSFUL connect at height " << pindexNew->nHeight
                          << ". In-memory tip and UTXO set have advanced; the on-disk pointer "
                          << "still names the previous tip. Do not restart until the underlying "
                          << "fault is fixed — the pointer is corrected by the next successful "
                          << "tip write." << std::endl;
            }
        } else {
            std::cerr << "[Chain] ERROR: pdb is nullptr! Cannot write best block!" << std::endl;
        }

        // Bug #40 fix: Notify registered callbacks of tip update
        NotifyTipUpdate(pindexTip);

        return true;
    }

    // Case 2.5: VDF Distribution — competing VDF block at same height with lower output
    // B4 (W fold round 4): a decline here for STATE_UNAVAILABLE (a fact this
    // node lacks, not a verdict) always reaches Case 3b below (equal work, same
    // height, lower output, inside the grace window), whose identical preflight
    // records the candidate for re-activation when the fact's repair lands.
    const bool candidateWasInvalid = pindexNew->IsInvalid();
    if (ShouldReplaceVDFTip(pindexNew, &block)) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[Chain] VDF DISTRIBUTION REPLACEMENT -- 1-block reorg" << std::endl;

        // PR5.4 (2026-04-26): Patch B (v4.0.21 rollback safety net) DELETED.
        //
        // Phase 5 byte-equivalence proof (commit ff1947c) demonstrated that the
        // new chain-selector path's symmetric-reapply failure handling produces
        // byte-identical on-disk state to legacy Case 2.5 + Patch B. The LEGACY
        // path is the production default (env-var unset → useNewPath=false; see
        // the useNewPath computation ~line 489); the new path is opt-in under
        // env-var=1 for burn-in (BLOCKER-#2 revert, ~line 466).
        //
        // CASE25 (v4.6.0): that retirement is reversed for a JUDGED failure.
        // A sibling judged invalid is a verdict on the sibling, and the tip it
        // displaced is re-applied from disk (ReapplyTipAfterJudgedReplacement,
        // the legacy Case 3 rollback idiom). m_chain_needs_rebuild is now only
        // the last resort when that re-apply itself fails. An UNJUDGED failure
        // is unchanged: rewound, consistent, no wipe.

        // HIGH-1 (red-team on 0c23e17a): capture the block that will actually
        // be on-chain after the disconnect, BEFORE the disconnect runs. Needed
        // by the fail-loud arm below to rewind the tip — DisconnectTip itself
        // never assigns pindexTip.
        CBlockIndex* const pindexOnChainAfterDisconnect =
            (pindexTip != nullptr) ? pindexTip->pprev : nullptr;
        // CASE25: the tip being replaced, kept so a JUDGED refusal of the
        // replacement can re-apply it from its stored bytes.
        CBlockIndex* const pindexOldTip = pindexTip;

        // CASE25 (v4.6.0): CRASH COVER FOR THE WHOLE REPLACEMENT. One reorg-WAL
        // record is begun here, BEFORE anything changes, and carried through the
        // disconnect, the connect, the rewind and the re-apply. Every exit below
        // ends in SettleReorgWALAtTip: the record is completed when the pointer
        // on disk names the tip the UTXO set holds, and HELD when it does not, so
        // a restart refuses to adopt a stale pointer (InitializeWAL ->
        // RequiresReindex) instead of finding no record. This is the legacy
        // reorg's and the port step's idiom (BeginReorg first; a refused begin
        // refuses the reorg). It closes three windows: the disconnect-to-pointer
        // window (the DisconnectTip below), the connect window of the
        // replacement, and the exit where the parent's pointer was never written
        // (a failed re-apply used to leave no record at all). No wipe anywhere:
        // CON-11 forbids one on a failed write.
        //
        // A record held from an earlier failed pointer write is released first;
        // if it cannot be, BeginReorg refuses and that held record is the cover.
        // A chainstate without a WAL object (test-only: InitializeWAL always
        // builds one in the node) proceeds uncovered, as the legacy reorg does.
        ReleaseHeldReorgWAL();
        bool walBegun = false;
        if (m_reorgWAL) {
            if (pindexOnChainAfterDisconnect != nullptr) {
                const uint256 hOld = pindexOldTip->GetBlockHash();
                const uint256 hNew = pindexNew->GetBlockHash();
                walBegun = m_reorgWAL->BeginReorg(pindexOnChainAfterDisconnect->GetBlockHash(),
                                                  hOld, hNew, {hOld}, {hNew}) &&
                           m_reorgWAL->EnterDisconnectPhase();
            }
            const bool covered = walBegun ||
                                 (m_reorgWALHeldForBestBlock && m_reorgWAL->HasIncompleteReorg());
            if (!covered) {
                // BeginReorg marks its record active before it writes, so a write
                // that failed would leave the mark set and refuse every later
                // reorg ("another reorg is already in progress"). Close what is
                // this call's own; never a record that is open for another
                // operation or held (see CloseRecordOfRefusedBegin).
                CloseRecordOfRefusedBegin();
                std::cerr << "[Chain] ERROR: Failed to write reorg WAL - the VDF replacement at "
                          << "height " << pindexNew->nHeight << " is REFUSED before anything "
                          << "changes (tip unchanged, nothing disconnected or stamped); it is "
                          << "retried when a later block arrives." << std::endl;
                return false;
            }
        }

        // Disconnect current tip
        if (!DisconnectTip(pindexTip)) {
            std::cerr << "[Chain] ERROR: Failed to disconnect tip for VDF replacement" << std::endl;
            // DisconnectTip refused before changing anything: the tip, the UTXO
            // set and the pointer are as they were, so the record this call began
            // is closed (a record held from earlier stays).
            if (walBegun) m_reorgWAL->AbortReorg();
            // B5 / N2: DisconnectTip refuses stored bytes that are not the tip,
            // or that it cannot read, before changing anything, and queues
            // their repair. Record the replacement so that repair re-runs this
            // decision (only then: a failure that queued no repair has nothing
            // to wait for).
            if (m_lastDisconnectVDFRepairQueued) NoteVDFFactRefusedTarget(pindexNew);
            return false;
        }

        // ⚠️ CLOSE THE CRASH WINDOW (2026-09-09).
        //
        // `DisconnectTip` has just committed the UTXO rollback to the parent,
        // and it does NOT write the best-block pointer. Until this write, the
        // durable state is:
        //
        //     on disk:  best-block = the block we just rolled back
        //     UTXO set: its parent
        //
        // The rewind below used to be the only thing that fixed that, and it
        // runs only AFTER ConnectTip returns — so the torn state spanned the
        // whole of ConnectTip: block read, full validation, UTXO apply. The
        // slowest stretch in the path.
        //
        // Before this branch that was survivable by accident: the failure arm
        // wrote the wipe marker unconditionally, so a restart rebuilt from
        // genesis regardless. This branch deliberately removed that marker on
        // the unjudged arm, which is correct — and it turned an accidentally
        // healed window into a silent one. A power cut does not read
        // "DO NOT RESTART THIS NODE".
        //
        // So persist the parent NOW, while it is the truth. On success the tail
        // below overwrites it with the new tip; on failure the rewind re-writes
        // the same value, which is idempotent. Deliberately does NOT touch
        // pindexTip — the in-memory transition stays exactly where it was, so
        // this is a pure durability narrowing and nothing else.
        //
        // A failure here is NOT escalated: we are one instruction past a
        // successful disconnect and the in-memory state is still coherent.
        // Wiping the datadir because a write failed is the harm CON-11 removes.
        {
            bool havePreSink = (pdb != nullptr);
#ifdef DILITHION_TEST_HOOKS
            if (m_testWriteBestBlockOverride) havePreSink = true;
#endif
            if (pindexOnChainAfterDisconnect != nullptr && havePreSink) {
                const bool pre_ok = WriteBestBlockForRollbackStop(
                    pindexOnChainAfterDisconnect->GetBlockHash());
                if (!pre_ok) {
                    std::cerr << "[CRITICAL] Case 2.5: could not persist the post-disconnect "
                              << "best-block before attempting the connect. The crash window "
                              << "this write exists to close is OPEN for the duration of "
                              << "ConnectTip: on-disk best-block still names the rolled-back "
                              << "block while the UTXO set is at its parent. Not escalating — "
                              << "in-memory state is coherent and a failed write is not a "
                              << "verdict on any block." << std::endl;
                }
            }
        }

        // Connect new block (shares same parent as old tip).
        //
        // CON-11 (MEDIUM-6, red-team on c2e95934): the rebuild is GATED on the
        // same judged-predicate as the two exile sites. `FlagChainRebuild` makes
        // the caller write the auto_rebuild marker and the wrapper WIPES THE
        // DATADIR — the most permanent harm available in this tree. CON-11's
        // invariant is that an UNJUDGED failure must never cause permanent harm,
        // and this site was simply not enumerated by the contract: the
        // sites-not-the-class shape that has now appeared four times here.
        //
        // A ConnectTip false is NOT evidence the block is bad. Its non-stamping
        // exits are statements about THIS NODE — the BUG #277 ApplyBlock arm, the
        // fail-closed null-pUTXOSet refusal, and CON-23's STATE_UNAVAILABLE. Any
        // of those on a transient local fault used to wipe the operator's chain.
        //
        // Snapshot BEFORE the call, not after: "is stamped now" would also be
        // true for a block stamped by an EARLIER attempt, so a pre-stamped block
        // plus a node-state failure would wipe. (Red-team MEDIUM-5 names that
        // exact conflation elsewhere; it is not reproduced here.)
        //
        // Consistent with PR #127's startup-time twin — "fail-loud on transient
        // fault, never wipe" — same predicate, same posture, deliberately.
        const bool wasJudgedBefore =
            (pindexNew->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
        if (!ConnectTip(pindexNew, block)) {
            const bool judgedByThisCall =
                !wasJudgedBefore &&
                (pindexNew->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;

            // ⚠️ EXTERNAL REVIEW — HOISTED OUT OF THE
            // UNJUDGED ARM SO IT RUNS ON BOTH.
            //
            // The rewind below used to live only in the `else`. The judged arm
            // set the rebuild flag and returned with pindexTip still pointing at
            // the DISCONNECTED block while the UTXO set sat at its parent — the
            // exact state this file's own comment calls "TERMINAL … strictly
            // worse than the wipe".
            //
            // My reasoning for leaving it was "the wipe follows, so it is
            // transient". That is WRONG, and the code says so a few lines up:
            // the wipe is an operator-consent path — FlagChainRebuild writes a
            // MARKER that a wrapper script consumes on the next restart. It is
            // deferred, and it is declinable. Between the marker and the
            // wrapper the node keeps running, and a MINING node in that window
            // would build on a tip whose effects are missing from the UTXO set.
            //
            // Rewinding is correct on BOTH arms because it states a fact about
            // what is on disk, not a verdict about the block: the disconnect
            // happened either way. A consistent chainstate costs the wipe path
            // nothing, and a hoist is preferable to a second copy — this is the
            // "a fix aimed at a site leaves its sibling" shape, which this
            // branch has now produced repeatedly, and two copies of a rewind
            // is exactly how it recurs.
            pindexTip = pindexOnChainAfterDisconnect;
            m_cachedHeight.store(
                pindexOnChainAfterDisconnect ? pindexOnChainAfterDisconnect->nHeight : -1,
                std::memory_order_release);
            {
                bool haveBestBlockSink = (pdb != nullptr);
#ifdef DILITHION_TEST_HOOKS
                if (m_testWriteBestBlockOverride) haveBestBlockSink = true;
#endif
                if (pindexOnChainAfterDisconnect != nullptr && haveBestBlockSink) {
                    const bool wbb_ok = WriteBestBlockForRollbackStop(
                        pindexOnChainAfterDisconnect->GetBlockHash());
                    if (!wbb_ok) {
                        std::cerr << "[CRITICAL] Case 2.5: could not persist the rewound "
                                  << "best-block. In-memory tip is CORRECT; the on-disk pointer "
                                  << "is not the tip the UTXO set holds unless the pre-write "
                                  << "landed. The write is tried once more at the exit, and if "
                                  << "the pointer still is not the tip the reorg WAL is KEPT, so "
                                  << "a restart refuses to adopt the stale pointer. Nothing is "
                                  << "wiped." << std::endl;
                    }
                }
            }
            if (judgedByThisCall) {
                // CASE25: the block was judged invalid, which is a verdict on
                // the sibling and says nothing against the tip it displaced.
                // That tip's bytes are on disk (only its undo data went), so
                // re-apply it, as Bitcoin Core does (mark the block invalid,
                // reconnect the best valid chain) and as the legacy Case 3
                // rollback does. The candidate stays BLOCK_FAILED_VALID. Tip
                // consumers are told the final tip once, not the interim parent.
                if (ReapplyTipAfterJudgedReplacement(pindexOldTip, walBegun)) {
                    // The tip is the old tip again: complete the record when its
                    // pointer is on disk, hold it when it is not, then tell the
                    // tip consumers (once, the final tip).
                    SettleReorgWALAtTip(walBegun);
                    NotifyTipUpdate(pindexTip);
                    std::cerr << "[Chain] Case 2.5: the replacement at height "
                              << pindexNew->nHeight << " was JUDGED INVALID; "
                              << "the previous tip was connected again"
                              << (NeedsChainRebuild()
                                      ? ", but a rebuild is flagged (reported above)."
                                      : " and re-applied from disk.")
                              << std::endl;
                    return false;
                }
                // The previous tip could not be re-applied (the cause is reported
                // above). The chainstate is CONSISTENT at the rewound parent, so
                // nothing is rebuilt: only the re-apply that succeeds but leaves
                // no undo record flags the rebuild (inside the re-apply). The
                // record is completed when the parent's pointer is on disk (one
                // more attempt first) and HELD when it never was: an abort here
                // used to leave a stale pointer with no record (F1).
                SettleFailedReplacementAtParent(pindexTip, walBegun);
                NotifyTipUpdate(pindexTip);
                std::cerr << "[CRITICAL] Case 2.5 ConnectTip failed, the block was JUDGED "
                          << "INVALID, and the previous tip could not be re-applied. "
                          << "NOT triggering auto_rebuild: the tip has been rewound to the "
                          << "block actually on-chain and the chainstate is CONSISTENT, one "
                          << "block short. Nothing was wiped." << std::endl;
            } else {
                // The record is completed when the parent's pointer is on disk
                // (one more attempt first) and HELD when it never was.
                SettleFailedReplacementAtParent(pindexTip, walBegun);
                NotifyTipUpdate(pindexTip);
                // FAIL LOUD, WIPE NOTHING. The rewind that makes this safe now
                // runs ABOVE, on both arms — see the hoist comment there. All
                // that remains here is the operator-facing report.
                std::cerr << "[CRITICAL] Case 2.5 ConnectTip failed WITHOUT judging the block "
                          << "(height " << pindexNew->nHeight << "). This is a statement about "
                          << "THIS NODE — unavailable state, I/O, or database — not evidence the "
                          << "block is invalid. NOT triggering auto_rebuild: a datadir wipe is "
                          << "not a remedy for a transient local fault (CON-11; mirrors PR #127's "
                          << "startup-time posture). The tip has been REWOUND to the block that "
                          << "is actually on-chain, so the chainstate is CONSISTENT and one block "
                          << "short. OPERATOR ACTION IS REQUIRED: this node does not re-request a "
                          << "block it already has, so it will recover only when a later block at "
                          << "this height arrives — fix the fault reported above." << std::endl;
            }
            return false;
        }

        pindexTip = pindexNew;
        m_cachedHeight.store(pindexNew->nHeight, std::memory_order_release);

        // Do NOT reset m_vdfTipAcceptTime — the grace window is anchored to
        // the FIRST block at this height, preventing infinite replacement chains.

        // The new tip's pointer. When it lands, the replacement's record (or a
        // WAL held since a rollback stop that could not persist its tip) is
        // completed (red-team r3-2); when it does not, the record is HELD, so a
        // restart refuses to adopt the stale pointer. Before this, the failed
        // write was dropped silently and the node ran uncovered. (A chainstate
        // with neither a database nor a WAL object has nothing to persist or to
        // settle; the node always has both.)
        // One retry, as at every sibling exit (the legacy tail, the rollback
        // helper, DisconnectToHeight): a hold costs the operator a resync, and
        // a fault that failed this write may already have cleared.
        if (pdb != nullptr || m_reorgWAL) {
            const uint256 newTipHash = pindexNew->GetBlockHash();
            if (!WriteBestBlockForRollbackStop(newTipHash)) {
                (void)WriteBestBlockForRollbackStop(newTipHash);
            }
        }
        SettleReorgWALAtTip(walBegun);

        reorgOccurred = true;
        NotifyTipUpdate(pindexTip);

        return true;
    }

    // CASE25: the proof gate inside ShouldReplaceVDFTip just stamped this
    // candidate. The old order (disconnect, then ConnectTip's verdict) made
    // that a refused block and returned false; keep that result instead of
    // letting the stamped block fall to the off-chain arms below, which report
    // success for a valid orphan.
    if (!candidateWasInvalid && pindexNew->IsInvalid()) {
        vdfDecidedOffChain = true;   // N7: decided by a verdict, not a failure to retry
        return false;
    }

    // Case 3: Competing chain - need to compare chain work
    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "  Current tip: " << pindexTip->GetBlockHash().GetHex().substr(0, 16)
                  << " (height " << pindexTip->nHeight << ")" << std::endl;
        std::cout << "  New block:   " << pindexNew->GetBlockHash().GetHex().substr(0, 16)
                  << " (height " << pindexNew->nHeight << ")" << std::endl;
    }

    // Compare chain work
    if (!ChainWorkGreaterThan(pindexNew->nChainWork, pindexTip->nChainWork)) {
        // Case 3b: VDF Distribution tiebreaker for equal-work forks
        // When two VDF chains at the same height have equal chainwork,
        // the chain tip with the LOWER VDF output wins.
        // This is how divergent VDF forks converge — without this,
        // equal-work VDF forks never resolve (first-to-arrive always wins).
        bool vdfTiebreak = false;
        if (Dilithion::g_chainParams &&
            pindexNew->nHeight >= Dilithion::g_chainParams->vdfLotteryActivationHeight &&
            pindexNew->nHeight == pindexTip->nHeight &&
            pindexNew->nVersion >= 4 && pindexTip->nVersion >= 4) {

            const uint256& newOutput = pindexNew->header.vdfOutput;
            const uint256& tipOutput = pindexTip->header.vdfOutput;

            if (!newOutput.IsNull() && !tipOutput.IsNull() &&
                HashLessThan(newOutput, tipOutput)) {

                // Grace period check — only allow tiebreak within window
                // For fork convergence, use the current time minus a generous window
                // since we may not have accept time for a fork tip from a different chain
                bool withinGrace = true;
                if (m_vdfTipAcceptHeight == pindexTip->nHeight) {
                    auto now = std::chrono::steady_clock::now();
                    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                        now - m_vdfTipAcceptTime).count();
                    int gracePeriod = Dilithion::g_chainParams->vdfLotteryGracePeriod;
                    if (elapsed > gracePeriod) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[VDF Distribution] Fork tiebreak: lower output but grace expired ("
                                      << elapsed << "s > " << gracePeriod << "s)" << std::endl;
                        // N7 (fold round 6, shown at source): a DECIDED decline.
                        // withinGrace = false skips both `if (withinGrace)`
                        // blocks below, so this reaches `if (!vdfTiebreak)`,
                        // which sets vdfDecidedOffChain before its return true:
                        // a redirect target declined here is not re-recorded.
                        withinGrace = false;
                    }
                }

                if (withinGrace) {
                    std::string preflightErr;
                    // Same preflight as Case 2.5. Case 3b needs equal work and
                    // height but NOT a shared parent, so at depth >= 2 pindexNew's
                    // ancestry is a side branch: it is judged on THAT ancestry,
                    // never on the current chain's window.
                    bool preflightUnavailable = false;
                    if (!VDFReplacementPreflight(pindexNew, block, preflightErr, &preflightUnavailable)) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[VDF Distribution] Fork tiebreak preflight rejected: "
                                      << preflightErr << std::endl;
                        // B4: an unavailable fact is not a verdict; the repair
                        // re-runs this tiebreak. A REJECT is not recorded.
                        if (preflightUnavailable) NoteVDFFactRefusedTarget(pindexNew);
                        withinGrace = false;
                    }
                }

                // CASE25: the proof gate Case 2.5 runs, before the reorg
                // disconnects anything. REJECT stamps the candidate; an
                // unavailable rule is recorded for re-activation, not stamped.
                if (withinGrace) {
                    std::string gateErr;
                    bool gateUnavailable = false;
                    const bool gateCandidateWasInvalid = pindexNew->IsInvalid();
                    if (!VDFReplacementProofGate(pindexNew, block, gateErr, &gateUnavailable)) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[VDF Distribution] Fork tiebreak proof gate declined: "
                                      << gateErr << std::endl;
                        if (gateUnavailable) NoteVDFFactRefusedTarget(pindexNew);
                        if (!gateCandidateWasInvalid && pindexNew->IsInvalid()) {
                            // Stamped just now: a refused block, as before the
                            // gate existed (the reorg's ConnectTip refused it).
                            vdfDecidedOffChain = true;
                            return false;
                        }
                        withinGrace = false;
                    }
                }

                if (withinGrace) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[VDF Distribution] FORK TIEBREAK -- equal work, lower VDF output wins!" << std::endl;
                    vdfTiebreak = true;
                }
            }
        }

        if (!vdfTiebreak) {
            // Block is valid but not on best chain - it's an orphan
            vdfDecidedOffChain = true;   // N7: decided, not a failure
            return true;  // Not an error - block is valid, just not best chain
        }
        // Fall through to reorg logic below (vdfTiebreak == true)
    }

    // New chain wins - REORGANIZATION REQUIRED (either more work or VDF tiebreak)
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[Chain] REORGANIZING to better chain at height " << pindexNew->nHeight << std::endl;

    // Find fork point
    CBlockIndex* pindexFork = FindFork(pindexTip, pindexNew);
    if (pindexFork == nullptr) {
        std::cerr << "[Chain] ERROR: Cannot find fork point between chains" << std::endl;
        return false;
    }


    // VULN-008 FIX: Protect against excessively deep reorganizations
    // CID 1675248 FIX: Use int64_t to prevent overflow when computing reorg depth
    // and add validation to ensure reorg_depth is non-negative
    // Single source of truth: Consensus::MAX_REORG_DEPTH (consensus/params.h).
    const int64_t reorg_cap = static_cast<int64_t>(Consensus::MAX_REORG_DEPTH);
    int64_t reorg_depth = static_cast<int64_t>(pindexTip->nHeight) - static_cast<int64_t>(pindexFork->nHeight);
    if (reorg_depth < 0) {
        std::cerr << "[Chain] ERROR: Invalid reorg depth (negative): " << reorg_depth << std::endl;
        std::cerr << "  Tip height: " << pindexTip->nHeight << ", Fork height: " << pindexFork->nHeight << std::endl;
        return false;
    }
    if (reorg_depth > reorg_cap) {
        std::cerr << "[Chain] ERROR: Reorganization too deep: " << reorg_depth << " blocks" << std::endl;
        std::cerr << "  Maximum allowed: " << reorg_cap << " blocks" << std::endl;
        std::cerr << "  This may indicate a long-range attack or network partition" << std::endl;
        // v4.6 fold (A/HIGH-2): the node now knows a strictly-better chain
        // exists beyond the reorg cap and cannot switch — the canonical
        // off-canonical transition, on the LEGACY (default) path. Latch +
        // one structured ERROR line; OffCanonicalReason() reads the latch, so
        // getblockchaininfo's on_canonical goes false for real. OBSERVABILITY
        // ONLY — deliberately NO FlagChainRebuild here: giving the legacy
        // path the new path's auto-recovery (wipe+resync via the wrapper) is
        // a behavior decision tracked separately, not smuggled in with a
        // signal fix.
        LogOffCanonicalTransition("depth-rejection",
                                  static_cast<int64_t>(pindexNew->nHeight));
        return false;
    }

    // MAINNET SECURITY: Checkpoint validation - prevent reorgs past checkpoints
    // Checkpoints are hardcoded trusted block hashes that protect old transaction history.
    // If a reorg would disconnect blocks before the last checkpoint, reject it.
    // Testnet has no checkpoints to allow testing deep reorgs.
    if (Dilithion::g_chainParams) {
        const Dilithion::CCheckpoint* checkpoint = Dilithion::g_chainParams->GetLastCheckpoint(pindexTip->nHeight);
        if (checkpoint && pindexFork->nHeight < checkpoint->nHeight) {
            std::cerr << "[Chain] ERROR: Cannot reorganize past checkpoint" << std::endl;
            std::cerr << "  Checkpoint height: " << checkpoint->nHeight << std::endl;
            std::cerr << "  Fork point height: " << pindexFork->nHeight << std::endl;
            std::cerr << "  This reorganization would undo blocks protected by a checkpoint." << std::endl;
            std::cerr << "  Checkpoints protect user funds from deep chain attacks." << std::endl;
            return false;
        }
    }

    if (reorg_depth > 10) {
        std::cout << "[Chain] WARNING: Deep reorganization (" << reorg_depth << " blocks)" << std::endl;
    }

    // Build list of blocks to disconnect (from current tip back to fork point)
    std::vector<CBlockIndex*> disconnectBlocks;
    CBlockIndex* pindex = pindexTip;
    while (pindex != pindexFork) {
        disconnectBlocks.push_back(pindex);
        pindex = pindex->pprev;

        if (pindex == nullptr) {
            std::cerr << "[Chain] ERROR: Hit nullptr while building disconnect list" << std::endl;
            return false;
        }
    }

    // Build list of blocks to connect (from fork point to new tip)
    std::vector<CBlockIndex*> connectBlocks;
    pindex = pindexNew;
    while (pindex != pindexFork) {
        connectBlocks.push_back(pindex);
        pindex = pindex->pprev;

        if (pindex == nullptr) {
            std::cerr << "[Chain] ERROR: Hit nullptr while building connect list" << std::endl;
            return false;
        }
    }

    // Reverse connect list so we connect from fork point -> new tip
    std::reverse(connectBlocks.begin(), connectBlocks.end());

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "  Disconnect " << disconnectBlocks.size() << ", connect " << connectBlocks.size() << " block(s)" << std::endl;

    // ============================================================================
    // DFMP FORK FIX: Skip reorg if any block in connect path is already invalid
    // ============================================================================
    // Fork blocks only get basic PoW validation (no DFMP) when received because
    // their parent is on a competing chain. Full DFMP validation runs at ConnectTip
    // during reorg. If a previous reorg attempt already found a DFMP-invalid block,
    // it's marked BLOCK_FAILED_VALID. Don't waste CPU disconnecting/reconnecting
    // the entire chain just to fail at the same block again.
    for (const auto* pindexCheck : connectBlocks) {
        if (pindexCheck->IsInvalid()) {
            std::cout << "[Chain] Skipping reorg: block at height " << pindexCheck->nHeight
                      << " is marked invalid" << std::endl;
            vdfDecidedOffChain = true;   // N7: decided, not a failure
            return true;  // Not an error - our chain is valid, fork is not
        }
    }

    // ============================================================================
    // CRITICAL-C002 FIX: Pre-validate ALL blocks exist before starting reorg
    // ============================================================================
    // This prevents the most common cause of rollback failure: missing block data.
    // By validating ALL blocks can be loaded BEFORE making any changes, we ensure
    // that if the reorg fails, it fails cleanly without corrupting the database.
    //
    // This is a defense-in-depth measure. The ultimate fix requires database-level
    // atomic transactions or write-ahead logging, but this significantly reduces
    // the risk of corruption.


    // Validate all disconnect blocks exist in database
    for (size_t i = 0; i < disconnectBlocks.size(); ++i) {
        CBlockIndex* pindexCheck = disconnectBlocks[i];
        CBlock blockCheck;

        if (pdb == nullptr) {
            std::cerr << "[Chain] ERROR: No database connection - cannot perform reorg" << std::endl;
            return false;
        }

        if (!pdb->ReadBlock(pindexCheck->GetBlockHash(), blockCheck)) {
            NoteVDFBytesUnreadableForReorg(pindexCheck, pindexNew);
            std::cerr << "[Chain] ERROR: Cannot load block for disconnect (PRE-VALIDATION FAILED)" << std::endl;
            std::cerr << "  Block: " << pindexCheck->GetBlockHash().GetHex() << std::endl;
            std::cerr << "  Height: " << pindexCheck->nHeight << std::endl;
            std::cerr << "  Aborting reorg - database may be corrupted" << std::endl;
            return false;
        }
        // B5 (W fold round 4): the disconnect consumes this body, so it must
        // BE the block behind the key, not merely be readable. Refused BEFORE
        // anything changes; the wrong bytes are erased and re-fetched, and this
        // target is re-activated when the honest bytes arrive.
        std::string notTheBlock;
        if (!VDFStoredBytesAreTheBlock(pindexCheck, blockCheck, notTheBlock)) {
            NoteVDFFactRefusedTarget(pindexNew);
            std::cerr << "[Chain] Reorg REFUSED before any change: the stored bytes of block "
                      << pindexCheck->GetBlockHash().GetHex().substr(0, 16) << "... at height "
                      << pindexCheck->nHeight << ", which the reorg must disconnect, are not that "
                      << "block (" << notTheBlock << "). Not a verdict: nothing stamped, tip "
                      << "unchanged; the bytes are re-fetched and the reorg retried when they arrive."
                      << std::endl;
            return false;
        }
    }

    // Validate all connect blocks exist in database (except the new tip which we already have)
    for (size_t i = 0; i < connectBlocks.size(); ++i) {
        CBlockIndex* pindexCheck = connectBlocks[i];

        // Skip the new tip - we already have its block data in 'block' parameter
        if (pindexCheck == pindexNew) {
            continue;
        }

        CBlock blockCheck;
        if (!pdb->ReadBlock(pindexCheck->GetBlockHash(), blockCheck)) {
            NoteVDFBytesUnreadableForReorg(pindexCheck, pindexNew);
            std::cerr << "[Chain] ERROR: Cannot load block for connect (PRE-VALIDATION FAILED)" << std::endl;
            std::cerr << "  Block: " << pindexCheck->GetBlockHash().GetHex() << std::endl;
            std::cerr << "  Height: " << pindexCheck->nHeight << std::endl;
            std::cerr << "  Aborting reorg - missing block data" << std::endl;
            return false;
        }
        // ConnectTip judges these stored
        // bytes, and its verdict gates (the version rule first) brand the
        // index. Bytes that are not the block must never be judged as it:
        // refused before any change, erased, re-fetched, the target kept.
        std::string notTheBlock;
        if (!VDFStoredBytesAreTheBlock(pindexCheck, blockCheck, notTheBlock)) {
            NoteVDFFactRefusedTarget(pindexNew);
            std::cerr << "[Chain] Reorg REFUSED before any change: the stored bytes of block "
                      << pindexCheck->GetBlockHash().GetHex().substr(0, 16) << "... at height "
                      << pindexCheck->nHeight << ", which the reorg must connect, are not that "
                      << "block (" << notTheBlock << "). Not a verdict: nothing stamped, tip "
                      << "unchanged; the bytes are re-fetched and the reorg retried when they arrive."
                      << std::endl;
            return false;
        }
    }

    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[Chain] Pre-validation passed: all " << (disconnectBlocks.size() + connectBlocks.size())
                  << " blocks loadable" << std::endl;
    }

    // ============================================================================
    // DilV window-rule FACTS of the NEW branch, pre-checked like the bytes
    // above (W fold, MEDIUM 2).
    // ============================================================================
    // ConnectTip judges the window rules on every connect of this reorg
    // (skipValidation=true included). A new-branch block whose facts this node
    // cannot read would be refused with STATE_UNAVAILABLE part-way through,
    // after the old branch was already disconnected, and the rollback reconnect
    // needs the same shared ancestry. So decide availability for every block
    // of the new branch BEFORE anything is disconnected: a missing fact refuses
    // the reorg cleanly (tip untouched, nothing stamped, repair queued by the
    // fault hook, the target re-activated when the repair arrives).
    //
    // The OLD branch's window-rule FACTS are deliberately not pre-checked: an
    // old-branch fact problem (e.g. a hole in its lookback) must not stop the
    // node leaving that branch for a valid heavier one. (The bytes of the
    // blocks it disconnects are a different matter: DisconnectTip consumes
    // them, so they are verified above, B5.) If the new branch then fails and
    // the rollback reconnect meets such a fact, the rollback stops at a
    // consistent tip (StopRollbackAtConsistentTip) instead.
    // Verdicts are NOT decided here; a REJECT is still branded by ConnectTip.
    {
        if (VDFWindowRulesEnabled(Dilithion::g_chainParams)) {
            auto refuse = [&](CBlockIndex* p, const std::string& why) {
                std::cerr << "[Chain] Reorg REFUSED before any change: the window rules cannot be "
                          << "evaluated for block " << p->GetBlockHash().GetHex().substr(0, 16)
                          << "... at height " << p->nHeight << " (" << why << "). Not a verdict: "
                          << "nothing stamped, tip unchanged, fact repair queued; the reorg is "
                          << "retried when the repair arrives." << std::endl;
                NoteVDFFactRefusedTarget(pindexNew);
            };
            std::string why;
            for (CBlockIndex* p : connectBlocks) {
                CBlock bytes;
                const CBlock* pbytes = &block;
                if (p != pindexNew) {
                    if (pdb == nullptr || !pdb->ReadBlock(p->GetBlockHash(), bytes)) { refuse(p, "bytes unreadable"); return false; }
                    pbytes = &bytes;
                }
                if (!VDFWindowFactsAvailableForConnect(p, *pbytes, why)) { refuse(p, why); return false; }
            }
        }
    }

    // ============================================================================
    // P1-4 FIX: Write-Ahead Logging for Crash-Safe Reorganization
    // ============================================================================
    // Write intent to WAL BEFORE making any changes. If we crash during reorg,
    // the WAL will be detected on startup and -reindex will be required.

    // Build hash lists for WAL
    std::vector<uint256> disconnectHashes;
    for (const auto* pblockindex : disconnectBlocks) {
        disconnectHashes.push_back(pblockindex->GetBlockHash());
    }
    std::vector<uint256> connectHashes;
    for (const auto* pblockindex : connectBlocks) {
        connectHashes.push_back(pblockindex->GetBlockHash());
    }

    // A rollback stop that could not persist its tip holds the WAL. Release it
    // if the pointer write now succeeds. If it still fails the WAL stays ACTIVE
    // and BeginReorg below refuses ("another reorg is already in progress",
    // CReorgWAL::BeginReorg's m_active guard): no reorg begins over a held WAL,
    // nothing is disconnected or stamped, and the attempt stays retryable. The
    // held record is not overwritten. (B3; pinned by
    // b3_reorg_is_refused_while_a_held_wal_cannot_be_released.)
    ReleaseHeldReorgWAL();
    if (m_reorgWAL) {
        if (!m_reorgWAL->BeginReorg(pindexFork->GetBlockHash(),
                                     pindexTip->GetBlockHash(),
                                     pindexNew->GetBlockHash(),
                                     disconnectHashes,
                                     connectHashes)) {
            // A write that failed leaves its record marked active; close that
            // one, so it cannot refuse every later reorg in this process. A
            // record that is held, or open for another operation, is the reason
            // for the refusal and must stay (see CloseRecordOfRefusedBegin).
            CloseRecordOfRefusedBegin();
            std::cerr << "[Chain] ERROR: Failed to write reorg WAL - aborting" << std::endl;
            return false;
        }
    }

    // ============================================================================
    // CS-005: Chain Reorganization Rollback - Atomic Reorg with Rollback
    // ============================================================================

    // Disconnect old chain

    // P1-4: Enter disconnect phase in WAL. A failed write refuses the reorg
    // before anything is disconnected (see EnterReorgWALDisconnectPhase).
    if (m_reorgWAL) {
        if (!EnterReorgWALDisconnectPhase()) {
            return false;
        }
    }
    size_t disconnectedCount = 0;
    for (size_t i = 0; i < disconnectBlocks.size(); ++i) {
        CBlockIndex* pindexDisconnect = disconnectBlocks[i];
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "  Disconnecting: " << pindexDisconnect->GetBlockHash().GetHex().substr(0, 16)
                      << " (height " << pindexDisconnect->nHeight << ")" << std::endl;

        if (!DisconnectTip(pindexDisconnect)) {
            std::cerr << "[Chain] ERROR: Failed to disconnect block during reorg at height "
                      << pindexDisconnect->nHeight << std::endl;
            // N2: the bytes went bad after the pre-validation; their repair is
            // queued, so keep the target for re-activation when it lands.
            if (m_lastDisconnectVDFRepairQueued) NoteVDFFactRefusedTarget(pindexNew);

            // ROLLBACK: Reconnect all blocks we already disconnected
            std::cerr << "[Chain] ROLLBACK: Reconnecting " << disconnectedCount << " blocks..." << std::endl;
            for (int j = static_cast<int>(disconnectedCount) - 1; j >= 0; --j) {
                CBlockIndex* pindexReconnect = disconnectBlocks[j];
                CBlock reconnectBlock;

                // CRITICAL-C002 FIX: Explicit error handling for block read failures
                // Since we pre-validated all blocks exist, if ReadBlock fails here,
                // it indicates database corruption or disk failure.
                if (pdb == nullptr) {
                    std::cerr << "[Chain] CRITICAL: No database during rollback!" << std::endl;
                    std::cerr << "  Failed at block: " << pindexReconnect->GetBlockHash().GetHex() << std::endl;
                    SettleLegacyRollbackExit(pindexReconnect->pprev, "no database to read a block the rollback must reconnect");
                    return false;
                }

                if (!pdb->ReadBlock(pindexReconnect->GetBlockHash(), reconnectBlock)) {
                    std::cerr << "[Chain] CRITICAL: Cannot read block during rollback!" << std::endl;
                    std::cerr << "  Block: " << pindexReconnect->GetBlockHash().GetHex() << std::endl;
                    std::cerr << "  Height: " << pindexReconnect->nHeight << std::endl;
                    std::cerr << "  This should be impossible - block passed pre-validation!" << std::endl;
                    // Queue the re-fetch of the bytes that went bad (window-rule networks), so
                    // the old tip is re-activated when they arrive.
                    NoteVDFBytesUnreadableForReorg(pindexReconnect, disconnectBlocks.front());
                    SettleLegacyRollbackExit(pindexReconnect->pprev, "cannot read a block the rollback must reconnect");
                    return false;
                }

                m_lastConnectVDFFactUnavailable = false;
                if (!ConnectTip(pindexReconnect, reconnectBlock, true)) {
                    // A window-rule fact this node cannot read is not a verdict
                    // and not corruption: stop at a consistent tip (W fold, MEDIUM 2).
                    if (m_lastConnectVDFFactUnavailable) {
                        // The WAL is closed only when the stop was persisted.
                        if (StopRollbackAtConsistentTip(pindexReconnect, disconnectBlocks.front()) && m_reorgWAL) {
                            m_reorgWAL->AbortReorg();
                        }
                        return false;
                    }
                    std::cerr << "[Chain] CRITICAL: ConnectTip failed during rollback!" << std::endl;
                    std::cerr << "  Block: " << pindexReconnect->GetBlockHash().GetHex() << std::endl;
                    std::cerr << "  Height: " << pindexReconnect->nHeight << std::endl;
                    SettleLegacyRollbackExit(pindexReconnect->pprev, "cannot connect a block the rollback must reconnect");
                    return false;
                }
            }

            std::cerr << "[Chain] Rollback complete. Reorg aborted." << std::endl;
            // P1-4: Rollback succeeded, abort WAL
            if (m_reorgWAL) {
                m_reorgWAL->AbortReorg();
            }
            return false;
        }

        disconnectedCount++;

        // P1-4: Update disconnect progress in WAL
        if (m_reorgWAL) {
            m_reorgWAL->UpdateDisconnectProgress(static_cast<uint32_t>(disconnectedCount));
        }
    }

    // Connect new chain

    // P1-4: Enter connect phase in WAL
    if (m_reorgWAL) {
        m_reorgWAL->EnterConnectPhase();
    }
    size_t connectedCount = 0;
    for (size_t i = 0; i < connectBlocks.size(); ++i) {
        CBlockIndex* pindexConnect = connectBlocks[i];
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "  Connecting: " << pindexConnect->GetBlockHash().GetHex().substr(0, 16)
                      << " (height " << pindexConnect->nHeight << ")" << std::endl;

        // Load block data from database
        CBlock connectBlock;
        bool haveBlockData = false;

        if (pindexConnect == pindexNew) {
            // We have the full block data for the new tip
            connectBlock = block;
            haveBlockData = true;
        } else if (pdb != nullptr && pdb->ReadBlock(pindexConnect->GetBlockHash(), connectBlock)) {
            haveBlockData = true;
        }

        if (!haveBlockData) {
            std::cerr << "[Chain] ERROR: Cannot load block data for connect at height "
                      << pindexConnect->nHeight << std::endl;

            // ROLLBACK: Disconnect what we connected, reconnect what we disconnected
            std::cerr << "[Chain] ROLLBACK: Disconnecting " << connectedCount << " newly connected blocks..." << std::endl;
            for (int j = static_cast<int>(connectedCount) - 1; j >= 0; --j) {
                if (!DisconnectTip(connectBlocks[j])) {
                    std::cerr << "[Chain] CRITICAL: Rollback failed during disconnect!" << std::endl;
                    SettleLegacyRollbackExit(connectBlocks[j], "cannot disconnect a block the rollback must undo");
                    return false;
                }
            }

            std::cerr << "[Chain] ROLLBACK: Reconnecting " << disconnectedCount << " old blocks..." << std::endl;
            for (int j = static_cast<int>(disconnectedCount) - 1; j >= 0; --j) {
                CBlock reconnectBlock;

                // CRITICAL-C002 FIX: Explicit error handling
                if (pdb == nullptr) {
                    std::cerr << "[Chain] CRITICAL: No database during rollback!" << std::endl;
                    SettleLegacyRollbackExit(disconnectBlocks[j]->pprev, "no database to read a block the rollback must reconnect");
                    return false;
                }

                if (!pdb->ReadBlock(disconnectBlocks[j]->GetBlockHash(), reconnectBlock)) {
                    std::cerr << "[Chain] CRITICAL: Cannot read block during rollback!" << std::endl;
                    std::cerr << "  Block: " << disconnectBlocks[j]->GetBlockHash().GetHex() << std::endl;
                    std::cerr << "  This should be impossible - block passed pre-validation!" << std::endl;
                    // Queue the re-fetch of the bytes that went bad (window-rule networks), so
                    // the old tip is re-activated when they arrive.
                    NoteVDFBytesUnreadableForReorg(disconnectBlocks[j], disconnectBlocks.front());
                    SettleLegacyRollbackExit(disconnectBlocks[j]->pprev, "cannot read a block the rollback must reconnect");
                    return false;
                }

                m_lastConnectVDFFactUnavailable = false;
                if (!ConnectTip(disconnectBlocks[j], reconnectBlock, true)) {
                    // A window-rule fact this node cannot read is not a verdict
                    // and not corruption: stop at a consistent tip (W fold, MEDIUM 2).
                    if (m_lastConnectVDFFactUnavailable) {
                        // The WAL is closed only when the stop was persisted.
                        if (StopRollbackAtConsistentTip(disconnectBlocks[j], disconnectBlocks.front()) && m_reorgWAL) {
                            m_reorgWAL->AbortReorg();
                        }
                        return false;
                    }
                    std::cerr << "[Chain] CRITICAL: ConnectTip failed during rollback!" << std::endl;
                    std::cerr << "  Block: " << disconnectBlocks[j]->GetBlockHash().GetHex() << std::endl;
                    SettleLegacyRollbackExit(disconnectBlocks[j]->pprev, "cannot connect a block the rollback must reconnect");
                    return false;
                }
            }

            std::cerr << "[Chain] Rollback complete. Reorg aborted." << std::endl;
            // P1-4: Rollback succeeded, abort WAL
            if (m_reorgWAL) {
                m_reorgWAL->AbortReorg();
            }
            return false;
        }

        // BUG #279 FIX: Skip cooldown/MIK/DFMP validation during reorg connect.
        // The fork chain's blocks were validated by the network when mined, but
        // cooldown/consecutive-miner checks depend on chain-local state (the
        // cooldown tracker reflects the OLD chain, not the fork chain). VDF proof
        // and basic PoW are context-independent and were already checked in
        // PreValidateBlock or ProcessNewBlock. Without this skip, a legitimate
        // reorg (e.g., VDF tiebreak) gets rejected with "cooldown violation."
        m_lastConnectVDFFactUnavailable = false;
        if (!ConnectTip(pindexConnect, connectBlock, true /* skipValidation — reorg */)) {
            std::cerr << "[Chain] ERROR: Failed to connect block during reorg at height "
                      << pindexConnect->nHeight << std::endl;
            // Refused for a fact this node lacks (not judged): the reorg target
            // is re-activated when the fact's repair arrives.
            if (m_lastConnectVDFFactUnavailable) NoteVDFFactRefusedTarget(pindexNew);

            // ================================================================
            // CON-11: STAMP-CONDITIONAL PROPAGATION.
            // ================================================================
            // BINDING CONSTRAINT: only a judgement about THIS BLOCK may ever
            // stamp a verdict on THIS BLOCK. Environmental and node-global
            // conditions may abort, flag or refuse — never OR into nStatus.
            //
            // The pre-CON-11 code propagated BLOCK_FAILED_CHILD unconditionally
            // on ANY ConnectTip false, justified by the comment "The failed
            // block itself is already marked BLOCK_FAILED_VALID by ConnectTip."
            // THAT COMMENT WAS FALSE AT SOURCE, and its falsity IS the defect:
            // ConnectTip has non-stamping failure exits — the BUG #277
            // ApplyBlock arm (which says in its own words "DON'T mark block as
            // BLOCK_FAILED_VALID on UTXO errors") and the fail-closed
            // null-pUTXOSet refusal. Both are statements about OUR NODE, not
            // about the block. Propagating on them permanently exiles a fork
            // of perfectly valid blocks for a transient local fault, and the
            // only recovery paths are operator-level (reconsiderblock's real
            // implementation, or a full -reindex).
            //
            // So: propagate ONLY when ConnectTip actually judged this block.
            //   * stamped   -> propagate exactly as the original code did.
            //                  Unchanged behaviour, unchanged risk.
            //   * unstamped -> the block was never judged. Roll back below and
            //                  return false, writing NOTHING: no stamp, no
            //                  FAILED_CHILD, no counter, no flag, no latch.
            //
            // Deliberately NOT done here: any attempt to BOUND the retry of an
            // unjudged fork. Four previous attempts (a retry counter, an
            // escalation ladder, a NeedsUTXORebuild bypass, and classifying
            // ApplyBlock's NOT_FOUND as a verdict) each reintroduced this exact
            // defect through a new door. The re-attempt cost is accepted and
            // documented instead — see the v8 sound-subset design, invariant 5.
            const bool fGenuineVerdict =
                (pindexConnect->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;

            if (fGenuineVerdict) {
                // DFMP FORK FIX: Mark remaining connect blocks as BLOCK_FAILED_CHILD
                // so future reorg attempts to this fork are skipped immediately.
                for (size_t k = i + 1; k < connectBlocks.size(); ++k) {
                    if (!(connectBlocks[k]->nStatus & CBlockIndex::BLOCK_FAILED_MASK)) {
                        connectBlocks[k]->nStatus |= CBlockIndex::BLOCK_FAILED_CHILD;
                        if (pdb != nullptr) {
                            pdb->WriteBlockIndex(connectBlocks[k]->GetBlockHash(), *connectBlocks[k]);
                        }
                    }
                }
                std::cerr << "[Chain] Marked " << (connectBlocks.size() - i - 1)
                          << " descendant block(s) as BLOCK_FAILED_CHILD" << std::endl;
            } else {
                std::cerr << "[Chain] Block " << pindexConnect->nHeight
                          << " was NOT judged by ConnectTip (no BLOCK_FAILED_VALID) — "
                          << "treating as a node-state fault, NOT a verdict on the fork. "
                          << "No descendant marked; nothing persisted; fork stays retryable."
                          << std::endl;
            }

            // ROLLBACK: Same as above
            std::cerr << "[Chain] ROLLBACK: Disconnecting " << connectedCount << " newly connected blocks..." << std::endl;
            for (int j = static_cast<int>(connectedCount) - 1; j >= 0; --j) {
                if (!DisconnectTip(connectBlocks[j])) {
                    std::cerr << "[Chain] CRITICAL: Rollback failed during disconnect!" << std::endl;
                    SettleLegacyRollbackExit(connectBlocks[j], "cannot disconnect a block the rollback must undo");
                    return false;
                }
            }

            std::cerr << "[Chain] ROLLBACK: Reconnecting " << disconnectedCount << " old blocks..." << std::endl;
            for (int j = static_cast<int>(disconnectedCount) - 1; j >= 0; --j) {
                CBlock reconnectBlock;

                // CRITICAL-C002 FIX: Explicit error handling
                if (pdb == nullptr) {
                    std::cerr << "[Chain] CRITICAL: No database during rollback!" << std::endl;
                    SettleLegacyRollbackExit(disconnectBlocks[j]->pprev, "no database to read a block the rollback must reconnect");
                    return false;
                }

                if (!pdb->ReadBlock(disconnectBlocks[j]->GetBlockHash(), reconnectBlock)) {
                    std::cerr << "[Chain] CRITICAL: Cannot read block during rollback!" << std::endl;
                    std::cerr << "  Block: " << disconnectBlocks[j]->GetBlockHash().GetHex() << std::endl;
                    std::cerr << "  This should be impossible - block passed pre-validation!" << std::endl;
                    // Queue the re-fetch of the bytes that went bad (window-rule networks), so
                    // the old tip is re-activated when they arrive.
                    NoteVDFBytesUnreadableForReorg(disconnectBlocks[j], disconnectBlocks.front());
                    SettleLegacyRollbackExit(disconnectBlocks[j]->pprev, "cannot read a block the rollback must reconnect");
                    return false;
                }

                m_lastConnectVDFFactUnavailable = false;
                if (!ConnectTip(disconnectBlocks[j], reconnectBlock, true)) {
                    // A window-rule fact this node cannot read is not a verdict
                    // and not corruption: stop at a consistent tip (W fold, MEDIUM 2).
                    if (m_lastConnectVDFFactUnavailable) {
                        // The WAL is closed only when the stop was persisted.
                        if (StopRollbackAtConsistentTip(disconnectBlocks[j], disconnectBlocks.front()) && m_reorgWAL) {
                            m_reorgWAL->AbortReorg();
                        }
                        return false;
                    }
                    std::cerr << "[Chain] CRITICAL: ConnectTip failed during rollback!" << std::endl;
                    std::cerr << "  Block: " << disconnectBlocks[j]->GetBlockHash().GetHex() << std::endl;
                    SettleLegacyRollbackExit(disconnectBlocks[j]->pprev, "cannot connect a block the rollback must reconnect");
                    return false;
                }
            }

            std::cerr << "[Chain] Rollback complete. Reorg aborted." << std::endl;
            // P1-4: Rollback succeeded, abort WAL
            if (m_reorgWAL) {
                m_reorgWAL->AbortReorg();
            }
            return false;
        }

        connectedCount++;

        // P1-4: Update connect progress in WAL
        if (m_reorgWAL) {
            m_reorgWAL->UpdateConnectProgress(static_cast<uint32_t>(connectedCount));
        }
    }

    // Update tip
    pindexTip = pindexNew;
    // BUG #74 FIX: Update atomic cached height
    m_cachedHeight.store(pindexNew->nHeight, std::memory_order_release);

    // Persist to database. One retry; the record below is completed only when
    // the pointer names the new tip and HELD otherwise (a restart then refuses
    // the stale pointer; the next successful best-block write releases it).
    if (pdb != nullptr && m_lastPersistedBestBlock != pindexNew->GetBlockHash()) {
        if (!WriteBestBlockForRollbackStop(pindexNew->GetBlockHash())) {
            (void)WriteBestBlockForRollbackStop(pindexNew->GetBlockHash());
        }
    }

    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[Chain] Reorganization complete" << std::endl;
        std::cout << "  New tip: " << pindexTip->GetBlockHash().GetHex().substr(0, 16)
                  << " (height " << pindexTip->nHeight << ")" << std::endl;
    }

    // P1-4: the record is settled against the pointer, not closed
    // unconditionally: completed when the pointer names the new tip, HELD when
    // it does not (the failure is reported by the settle). The reorg itself
    // happened in memory and in the UTXO set, so the result stays true.
    SettleReorgWALAtTip(/*walBegun=*/true);

    // Bug #40 fix: Notify registered callbacks of tip update after reorg
    NotifyTipUpdate(pindexTip);

    reorgOccurred = true;
    return true;
}

bool CChainState::ConnectTip(CBlockIndex* pindex, const CBlock& block, bool skipValidation) {
    // B7 (W fold round 4): the flag describes THIS call only. Callers used to
    // clear it themselves; one that forgot would read a stale "fact
    // unavailable" into a genuine failure (and stop a rollback as if clean).
    m_lastConnectVDFFactUnavailable = false;
    if (pindex == nullptr) {
        return false;
    }

#ifdef DILITHION_TEST_HOOKS
    // CASE25-P fold 1 TEST-ONLY observer: sees every ConnectTip call with the
    // skipValidation value it received, before any override or check. Read-only
    // (it cannot change the verdict). COMPILED OUT of production chain.o.
    if (m_testConnectSkipObserver) m_testConnectSkipObserver(pindex, skipValidation);
    // Phase 5 TEST-ONLY override hook (chain_case_2_5_equivalence_tests).
    // COMPILED OUT of production chain.o: a set override bypasses every
    // consensus gate below, so the consult site must not exist in a
    // shipped binary (see chain.h, DILITHION_TEST_HOOKS).
    if (m_testConnectTipOverride) {
        const bool overrideOk = m_testConnectTipOverride(pindex, block);
        // A fixture that stands in for a missing window-rule fact (the real
        // site sets this where STATE_UNAVAILABLE is returned below).
        if (!overrideOk && m_testOverrideReportsFactUnavailable) m_lastConnectVDFFactUnavailable = true;
        return overrideOk;
    }
#endif

    // ========================================================================
    // FAIL CLOSED on a missing UTXO set (review finding).
    // ========================================================================
    // Pre-fold, a null pUTXOSet skipped BOTH the connect-path validator
    // (ConnectBlockChecks) AND ApplyBlock — guarded by `if (pUTXOSet != nullptr)`
    // — yet still fell through to `nStatus |= BLOCK_VALID_CHAIN | BLOCK_HAVE_DATA`:
    // an unvalidated accept. Refuse HERE, before any side effect (cooldown-tracker
    // OnBlockConnected, BLOCK_FAILED_VALID writes, pnext wiring, callbacks).
    // No production path connects without a UTXO set: both node binaries call
    // SetUTXOSet() before the genesis ActivateBestChain (dilithion-node.cpp /
    // dilv-node.cpp "Initializing chain state..."), and every other
    // ConnectTip/ActivateBestChain caller (ForkManager, chain selector, IBD,
    // RPC) goes through g_chainstate after that point. The only UTXO-less
    // callers are header-only chain-selection / fork-staging unit tests, which
    // opt in EXPLICITLY, process-wide, via
    // CChainState::SetTestAllowConnectWithoutUTXOSet(true).
    // Not marked BLOCK_FAILED_VALID: the block was not judged, the node is
    // misconfigured — refuse, log, and leave the block retryable.
    if (pUTXOSet == nullptr && !s_testAllowConnectWithoutUTXOSet) {
        std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                  << " REFUSED: no UTXO set attached to chain state "
                  << "(connect-path validator and ApplyBlock cannot run; failing closed)"
                  << std::endl;
        return false;
    }

    // ============================================================================
    // CS-005: Chain Reorganization Rollback - ConnectTip Implementation
    // ============================================================================

    // IBD OPTIMIZATION: Get cached hash once and reuse throughout
    const uint256& blockHash = pindex->GetBlockHash();

    // ========================================================================
    // RULE 3 — MINIMUM TIMESTAMP GAP, on EVERY connect path
    // (2026-09-03).
    // ========================================================================
    // Until now the gap rule (block.nTime >= parent.nTime + minBlockTimestampGap
    // from minBlockTimestampGapHeight) was checked only at ARRIVAL, inside
    // CheckBlockTimestamp, and only when the parent was already indexed
    // (`pindexPrev != nullptr && ...` — a null parent silently PASSED). A block
    // whose parent was unknown when it arrived — an orphan resolved later, or a
    // competing-branch block that reaches this function through the reorg loop
    // (skipValidation=true) — was therefore never judged against it. On DilV,
    // where the rule paces the VDF chain, that is a split lever: nodes that saw
    // the parent first rejected the block at arrival and persisted the verdict;
    // nodes that saw the child first connected it.
    //
    // The rule needs only pprev->nTime and block.nTime — nothing tip-relative,
    // no identity DB, no tracker — so it is authoritative here on every path
    // including the reorg one, and it is the cheapest gate in this function,
    // so it runs FIRST (DoS ordering). It sits ABOVE the CS-005 / DFMP region
    // deliberately: the CON-13(a) work belt and the assume-valid computation
    // below are being reshaped on sibling branches; this site does not touch
    // them. Same predicate as arrival (CheckMinTimestampGap) — one rule, two
    // call sites, cannot drift. Tri-state: a REJECT is a verdict and is
    // stamped; STATE_UNAVAILABLE (no params / no parent index) refuses the
    // connect, persists nothing, and leaves the block retryable.
    {
        std::string gapError;
        const ConnectGateVerdict gapVerdict = ConnectPathCheckTimestampGap(
            Dilithion::g_chainParams, pindex, static_cast<int64_t>(block.nTime), gapError);
        if (gapVerdict == ConnectGateVerdict::STATE_UNAVAILABLE) {
            std::cerr << "[Chain] Verdict NOT persisted: timestamp-gap rule could not be "
                         "evaluated at height " << pindex->nHeight << " — " << gapError
                      << ". Block left retryable." << std::endl;
            return false;
        }
        if (gapVerdict == ConnectGateVerdict::REJECT) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED at connection time: " << gapError
                      << (skipValidation ? " [reorg path]" : "") << std::endl;
            std::cerr << "[Chain] Hash: " << blockHash.GetHex().substr(0, 16) << "..." << std::endl;
            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) {
                pdb->WriteBlockIndex(blockHash, *pindex);
            }
            return false;
        }
    }

    // ============================================================================
    // FORK FIX: Validate MIK at connection time (not arrival time)
    // ============================================================================
    // MIK validation depends on the identity DB state. During fork recovery,
    // blocks may arrive before we have the correct identity DB state (our chain
    // is different from the fork chain). By validating at connection time:
    // 1. Identity DB reflects all blocks up to the parent (correct state)
    // 2. MIK can be validated against the correct identity registrations
    // 3. Fork blocks that passed PoW-only pre-validation get full MIK check here
    //
    // This allows fork recovery while maintaining MIK security:
    // - Fork pre-validation only checks PoW + hash match
    // - ConnectTip validates MIK when we have correct chain state
    //
    // skipValidation: Set during reorg reconnection and rollback. Re-validating
    // MIK/DNA/attestation during reorgs can fail because the identity DB is in
    // an inconsistent state (DisconnectTip only removes identities first seen at
    // the disconnected height — incomplete for multi-block reorgs).
    //
    // BUG #280/281 FIX: The following checks are now OUTSIDE this gate and
    // run for ALL block connects (including reorg/skipValidation):
    //   - Cooldown, consecutive, window-cap (BUG #280 — tracker-based)
    //   - Seed attestation (BUG #281 — context-independent, reads block + keys)
    //   - DNA hash equality (BUG #281 — degrades gracefully if registry missing)
    //
    // Only CheckProofOfWorkDFMP remains inside !skipValidation because it
    // depends on the identity DB which has incomplete undo during reorgs.

    // ====================================================================
    // ASSUME-VALID: Skip cooldown, consecutive, window cap, and attestation
    // checks for historical blocks below dfmpAssumeValidHeight.
    // These blocks were accepted by the network and are part of the canonical
    // chain. Computed before !skipValidation so it's available for both
    // identity-dependent checks (inside) and tracker-based checks (outside).
    // ====================================================================
    // The skip was HEIGHT-ONLY — no IBD guard,
    // unlike the script/VDF gates — so a SYNCED node connecting a low-height
    // block skipped every DFMP rule. Now: skip iff height <= AVH AND (in IBD OR
    // the block is a proven ancestor of a shipped checkpoint). The anchored arm
    // keeps a synced node's legitimate (re)connect of canonical history from
    // running tracker/identity-DB-dependent checks the network never enforced
    // on those blocks. Predicate: ConnectPathMaySkipDFMPChecks (pure, tested).
    bool assumeValid = false;
    // fIBD_dfmp / fAnchored are hoisted out of the height
    // guard so the SAME two flags feed CheckProofOfWorkDFMP below (which now
    // uses ConnectPathMaySkipDFMPChecks for its penalty/MIK-lookup skip too).
    // Both stay false (safe side) unless the block is at/below a positive AVH.
    bool fIBD_dfmp = false;
    bool fAnchored = false;
    // When the anchoring checkpoint is not yet indexed
    // (reindex / pre-headers-sync) the anchor proof is INDETERMINATE, not
    // negative. We still run every check (no security relaxation), but a
    // rejection reached without anchor evidence must NOT be written to disk as
    // BLOCK_FAILED_VALID — that would permanently exile canonical AVH-window
    // history that the network never enforced these rules on. See
    // BrandDFMPFamilyFailure below.
    bool fAnchorIndeterminate = false;
    // One gate for ConnectTip and the replacement preflight
    // (DFMPAssumeValidSkip): skip iff height <= AVH AND (IBD OR anchored). The
    // anchor proof is only evaluated when NOT in IBD, i.e. never on the tip hot
    // path once the chain is past AVH.
    assumeValid = DFMPAssumeValidSkip(pindex, fIBD_dfmp, fAnchored, fAnchorIndeterminate);

    // =====================================================================
    // WORK is checked on EVERY connect path (audit CON-13(a), 2026-09-02).
    // =====================================================================
    // Until now the "nBits is the one the retarget rule demands" rule lived
    // only at ARRIVAL (ProcessNewBlock Phase 2 / QueueBlock), and both of
    // those sites are gated on the parent being on the active chain. A block
    // whose parent is off the active chain reaches this function only through
    // the reorg loop, which passes skipValidation=true (BUG #279 — the
    // cooldown/identity state below is chain-local and cannot be judged
    // mid-reorg). So a competing-branch block was connected with NO check that
    // its nBits was the required one: nBits = powLimit bought a free block,
    // enough to break a work tie between sibling branches, and nodes split by
    // which sibling they saw first (those on the other sibling rejected it at
    // arrival and persisted the verdict; those reorging onto it accepted it).
    //
    // The rule needs only pprev and the block's own header — nothing
    // tip-relative — so it is authoritative here on every path, including the
    // reorg one. VDF blocks carry their work in the proof, checked by
    // CheckVDFProof below on every path already; a legacy block's target
    // check needs no RandomX recompute (blockHash is already known).
    // The identity / multiplier / cooldown half (CON-13(b)) stays under
    // !skipValidation until its inputs are chain-derived.
    //
    // Three parts, the union of this belt and the August fold's F1
    // (a2b43f44, never merged):
    //  (i)  TARGET SANITY, unconditional: a zero / overflow / over-easy nBits
    //       encoding is never a valid block (IsValidPoWTarget is the same
    //       predicate both PoW seams already use).
    //  (ii) RETARGET EQUALITY, ACTIVATION-GATED at nBitsConnectInvariantHeight.
    //       The gate is not caution, it is measurement: the fold's seed re-walk
    //       of DIL 0..85,450 found 25 canonical blocks whose nBits the shipped
    //       GetNextWorkRequired does NOT reproduce (7,034-7,040 frozen at
    //       0x1d7fff80; 24,458-24,475 frozen at 0x1e0dbb87), all below the
    //       ASERT-v2 re-anchor at 24,500, and ZERO from 24,476 to the tip;
    //       DilV: zero mismatches over 220,901 headers, all == genesisNBits.
    //       Un-gated, this belt would exile those 25 on every from-genesis
    //       sync. So: DIL mainnet == v460ActivationHeight (LF-11; was 24,500), DilV
    //       and regtest 1, testnet 0 (disabled). Applied to VDF blocks too -
    //       their required nBits is fixed, and an over-hard nBits on a VDF
    //       fork block inflates chainwork exactly as on a legacy one.
    //       If GetNextWorkRequired could not find its ASERT anchor (index
    //       evicted or not yet loaded) it falls back to the parent's nBits and
    //       says so: that is STATE UNAVAILABLE, not a rule answer, and must
    //       never become a persisted verdict - the connect is refused with
    //       nothing persisted and the block stays retryable (LF-4).
    //  (iii) HASH-UNDER-TARGET, unconditional, legacy blocks only: a legacy
    //       block must carry real work under its own nBits. VDF blocks carry
    //       their work in the proof.
    if (pindex->nHeight > 0) {
        // (0) VERSION RULE, unconditional (review r4 A(3)): a VDF block before
        //     VDF activation or a legacy block at/after the exclusive height is
        //     honest-impossible on any path; it used to sit under
        //     !skipValidation only, so the reorg path connected it.
        if (!IsBlockVersionValidAtHeight(block, pindex->nHeight)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED at connection time: version invalid at this height"
                      << (skipValidation ? " [reorg path]" : "") << std::endl;
            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) pdb->WriteBlockIndex(blockHash, *pindex);
            return false;
        }

        uint256 targetSanity;
        if (!IsValidPoWTarget(block.nBits, targetSanity)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED at connection time: invalid PoW target encoding (nBits 0x"
                      << HexU32(block.nBits) << ")"
                      << (skipValidation ? " [reorg path]" : "") << std::endl;
            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) pdb->WriteBlockIndex(blockHash, *pindex);
            return false;
        }

        // ONE predicate with the fork-recovery verifier (ibd_coordinator.cpp,
        // DefaultVerifyBackingBlock), which stamps on it:
        // ChainParams::NBitsConnectEqualityInForce. No params loaded: not judged
        // here (unchanged); the verifier then judges nothing and stamps nothing.
        // (GetNextWorkRequired answers genesisNBits for a null parent, so no
        // pprev guard here - a guard would silently disable the check.)
        if (Dilithion::g_chainParams &&
            Dilithion::g_chainParams->NBitsConnectEqualityInForce(pindex->nHeight)) {
            bool anchorMissing = false;
            const uint32_t expectedBits =
                GetNextWorkRequired(pindex->pprev, static_cast<int64_t>(block.nTime), &anchorMissing);
            if (anchorMissing) {
                // Panel LF-4 (2026-10-07): state unavailable is not a verdict,
                // and it is not a pass either. Refuse the connect, persist
                // nothing, leave the block retryable: the idiom of the
                // timestamp-gap gate above and of the fork-recovery verifier
                // (DefaultVerifyBackingBlock). Connecting here judged a block
                // under an equality rule that never ran. (08e4fe32's r4 trace:
                // in the node the anchor walk is pure pprev and every index
                // creation path refuses a missing parent, so this is defence
                // for tools and partial indexes, not a live path.)
                std::cerr << "[Chain] Verdict NOT persisted: retarget anchor unavailable at connection time "
                          << "for block " << pindex->nHeight << " - nBits equality cannot be judged. "
                          << "Block left retryable." << std::endl;
                return false;
            } else if (block.nBits != expectedBits) {
                std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                          << " fails the work rule at connection time (nBits 0x" << HexU32(block.nBits)
                          << ", required 0x" << HexU32(expectedBits) << ")"
                          << (skipValidation ? " [reorg path]" : "") << std::endl;
                std::cerr << "[Chain] Hash: " << blockHash.GetHex().substr(0, 16) << "..." << std::endl;
                pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
                if (pdb != nullptr) pdb->WriteBlockIndex(blockHash, *pindex);
                return false;
            }
        }

        if (!block.IsVDFBlock() && !CheckProofOfWork(blockHash, block.nBits)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " has no work under its own nBits at connection time (0x"
                      << HexU32(block.nBits) << ")"
                      << (skipValidation ? " [reorg path]" : "") << std::endl;
            std::cerr << "[Chain] Hash: " << blockHash.GetHex().substr(0, 16) << "..." << std::endl;
            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) pdb->WriteBlockIndex(blockHash, *pindex);
            return false;
        }
    }

    // The single branding policy for the DFMP/identity/tracker
    // family — the exact set of checks the assume-valid skip covers. Every
    // other reject site in ConnectTip (nBits invariants, ConnectBlockChecks,
    // VDF proof) is context-independent and keeps branding unconditionally.
    auto BrandDFMPFamilyFailure = [&]() {
        if (fAnchorIndeterminate) {
            std::cerr << "[Chain] Verdict NOT persisted: checkpoint anchor evidence "
                         "unavailable at height " << pindex->nHeight
                      << " (anchoring checkpoint header not indexed yet — reindex or "
                         "pre-headers-sync). Block left retryable." << std::endl;
            return;
        }
        pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
        if (pdb != nullptr) {
            pdb->WriteBlockIndex(blockHash, *pindex);
        }
    };

    const int dfmpActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpActivationHeight : 0;

    // v4.6.0 (reorg-identity; approved, D-DIL-2026-10-09-1): the IDENTITY half of
    // the DFMP verdict on the REORG connect path. v4.5.x never ran it here, but
    // refused every bad-identity block at ARRIVAL whatever its parent; v4.6.0's
    // arrival verdict acts only when the parent is on the active chain (LF-1), so
    // a stored fork child could connect through the reorg loop unjudged. Gated at
    // THIS block's height (connect_checks.cpp idiom): below v460ActivationHeight
    // this path is byte-identical to v4.5.3/4. Identity only (CheckDFMPIdentity):
    // MIK form, identity = SHA3(pubkey), registration lookup, MIK signature,
    // registration PoW. Not the heat half, which is tip-relative and whose
    // identity-DB undo is incomplete across reorgs. Same assume-valid evidence as
    // the normal path (fIBD_dfmp, fAnchored). cs_main is held (ActivateBestChain);
    // the check takes CIdentityDB::m_mutex, a leaf, and nothing else.
    if (skipValidation) {
        switch (ReorgPathIdentityOutcome(block, blockHash, pindex->nHeight, dfmpActivationHeight,
                                         fIBD_dfmp, fAnchored)) {
        case ReorgIdentityOutcome::PASS:
            break;
        case ReorgIdentityOutcome::REFUSE_RETRYABLE:
            // INVARIANT: REFUSE_RETRYABLE is reachable only when
            // DFMP::g_identityDb is null (pow.cpp, gated on the block's own base
            // PoW) or the v460 state is UNKNOWN (connect_checks.cpp). A running
            // production node never sees either: BOTH nodes fail closed at startup
            // (`return 1` when InitializeDFMP fails: dilithion-node.cpp ~2985,
            // dilv-node.cpp ~2912), and the only other site that nulls the
            // DB is ShutdownDFMP (dfmp.cpp), which runs after the NodeContext
            // shutdown and the maintenance-thread join, so no reorg connect is
            // live. Hence the rollback ConnectTip(oldTip, skip=true) cannot hit
            // this arm in production; do not add a restore-anyway branch here.
            // Evidence for "v460 UNKNOWN never occurs in a running node":
            //  - V460RulesState (consensus/activation.h) returns UNKNOWN only for
            //    null params; it has no height-based UNKNOWN case.
            //  - ReorgPathIdentityOutcome (connect_checks.cpp) returns PASS for
            //    nHeight <= 0 / pre-DFMP before it consults the v460 state, so a
            //    non-positive height never reaches the lookup.
            //  - Dilithion::g_chainParams is assigned at startup (node/dilithion-
            //    node.cpp ~2393-2399, node/dilv-node.cpp ~2329-2332), before
            //    InitializeDFMP and before any block connects, and is nulled only on
            //    the shutdown / error-exit paths (dilithion-node.cpp >= 10038,
            //    dilv-node.cpp >= 9483).
            std::cerr << "[Chain] Verdict NOT persisted: identity database unavailable at height "
                      << pindex->nHeight << " [reorg path] - node state fault, block left retryable." << std::endl;
            return false;                           // F6 policy: refuse, persist nothing
        case ReorgIdentityOutcome::REFUSE_BRAND:
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " failed MIK validation at connection time [reorg path]" << std::endl;
            BrandDFMPFamilyFailure();               // anchor-indeterminate suppressed inside
            return false;
        }
    }

    if (!skipValidation) {
        // Only validate MIK for post-DFMP blocks (skip genesis - it predates any mining identity)
        if (pindex->nHeight > 0 && pindex->nHeight >= dfmpActivationHeight) {
            bool fDfmpStateUnavailable = false;
            if (!CheckProofOfWorkDFMP(block, blockHash, block.nBits, pindex->nHeight, dfmpActivationHeight,
                                      fIBD_dfmp, fAnchored, &fDfmpStateUnavailable)) {
                // OUR identity DB is missing — that is a
                // node-state fault, not a verdict about the block. Refuse the
                // connect, persist nothing, leave it retryable. Same policy as
                // the MIK-expiration (F3) and UTXO-unavailable (F4) arms.
                if (fDfmpStateUnavailable) {
                    std::cerr << "[Chain] Verdict NOT persisted: identity database "
                                 "unavailable at height " << pindex->nHeight
                              << " — node state fault, block left retryable." << std::endl;
                    return false;
                }

                std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                          << " failed MIK validation at connection time" << std::endl;
                std::cerr << "[Chain] Hash: " << blockHash.GetHex().substr(0, 16) << "..." << std::endl;

                // BUG #255: Mark block as permanently failed (authoritative
                // validation). Round-2c F2: suppressed when the anchor proof
                // was INDETERMINATE — see BrandDFMPFamilyFailure.
                BrandDFMPFamilyFailure();

                return false;
            }
        }

        // ====================================================================
        // MIK EXPIRATION CHECK (Layer 2 Sybil Defense, hard fork)
        // ====================================================================
        // After activation, reference blocks from expired MIK identities are
        // rejected. Depends on identity DB (GetLastMined), so must be inside
        // !skipValidation gate. IBD blocks below assumeValid are exempt.
        //
        // CheckMIKExpiration now FAILS
        // CLOSED on every parse failure (empty vtx / bad varint / coinbase
        // deser / non-coinbase-form / no MIK data / no identity DB) instead of
        // returning true. It stays INSIDE !skipValidation deliberately: it is
        // NOT reorg-safe — GetLastMined/GetFirstSeen read the identity DB,
        // whose undo is incomplete across a multi-block reorg (same reason
        // CheckProofOfWorkDFMP stays here), so running it on a reorg connect
        // could FALSELY reject a canonical block. Reorg-connected blocks are
        // still covered by the reorg-safe tracker/attestation checks below.
        //
        // The fail-closed
        // "identity DB unavailable" arm is NOT a statement about the block —
        // branding it BLOCK_FAILED_VALID would permanently exile valid blocks
        // on a node whose identity DB failed to load, and no restart could
        // undo it. Distinguish the two verdicts and treat state-unavailable
        // exactly like the null-UTXO-set guard above: refuse, log, leave
        // retryable. Latent today (mikExpirationActivationHeight = 999,999,999
        // on every network) — fixed BEFORE the rule can ever activate.
        if (block.IsVDFBlock() && !assumeValid && pindex->nHeight > 0) {
            std::string expirationError;
            bool fExpirationStateUnavailable = false;
            if (!CheckMIKExpiration(block, pindex->nHeight, expirationError,
                                    &fExpirationStateUnavailable)) {
                if (fExpirationStateUnavailable) {
                    std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                              << " REFUSED: MIK-expiration rule cannot be evaluated"
                              << std::endl;
                    std::cerr << "[Chain] " << expirationError << std::endl;
                    std::cerr << "[Chain] Node state problem, not a block verdict — "
                              << "block left retryable (NOT marked BLOCK_FAILED_VALID)"
                              << std::endl;
                    return false;
                }

                std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                          << " REJECTED: MIK expired" << std::endl;
                std::cerr << "[Chain] " << expirationError << std::endl;

                BrandDFMPFamilyFailure();
                return false;
            }
        }

        if (assumeValid && block.IsVDFBlock() && g_node_context.cooldown_tracker) {
            // Update tracker without enforcement so state is correct at assume-valid boundary
            std::array<uint8_t, 20> mikId{};
            if (ExtractCoinbaseMIKIdentity(block, mikId)) {
                g_node_context.cooldown_tracker->OnBlockConnected(
                    pindex->nHeight, mikId, static_cast<int64_t>(block.nTime));
            }
        }

    }

    // ========================================================================
    // REORG-SAFE CONSENSUS CHECKS (run for ALL block connects)
    // ========================================================================
    // These checks MUST run even during reorg connects (skipValidation=true),
    // because VDF block selection is effectively a reorg every block.
    //
    // BUG #281: Attestation and DNA checks were inside !skipValidation,
    // so reorg-connected blocks bypassed them. Same class as BUG #280.
    //
    // CheckMIKAttestations: fully context-independent (block data + hardcoded keys).
    // CheckDNAHashEquality: uses DNA registry but degrades gracefully — if the
    //   registry lacks data for a MIK during reorg, the check passes (can't verify).
    //   This prevents bypass while avoiding false rejections from stale state.
    //
    // CheckProofOfWorkDFMP remains inside !skipValidation because it depends on
    // the identity DB which has incomplete undo during multi-block reorgs.
    // ========================================================================

    // ====================================================================
    // DNA HASH-EQUALITY ENFORCEMENT (Phase 5A, hard fork at dnaHashEnforcementHeight)
    // ====================================================================
    // After activation, reject VDF blocks where the committed DNA hash
    // doesn't match the DNA we have on file for that MIK identity.
    // Safe during reorgs: if registry lacks MIK data, check passes (line 503-505).
    if (block.IsVDFBlock() && g_node_context.dna_registry) {
        std::string dnaError;
        if (!CheckDNAHashEquality(block, pindex->nHeight,
                                   *g_node_context.dna_registry, dnaError)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: DNA hash mismatch" << std::endl;
            std::cerr << "[Chain] " << dnaError << std::endl;

            BrandDFMPFamilyFailure();
            return false;
        }
    }
    // They MUST run even during reorg connects (skipValidation=true),
    // because VDF block selection is effectively a reorg every block.
    //
    // BUG #281 FIX: Attestation was previously inside !skipValidation,
    // so reorg-connected blocks bypassed it — allowing unattested MIK
    // registrations into the canonical chain. Same class of bug as #280.
    //
    // MIK validation and DNA hash-equality remain inside !skipValidation
    // because they depend on identity DB / DNA registry state, which is
    // incomplete during multi-block reorgs.
    // ========================================================================

    // ====================================================================
    // SEED ATTESTATION CHECK (Phase 2+3, hard fork at seedAttestationActivationHeight)
    // ====================================================================
    // After activation, MIK registration blocks must include 3+ valid
    // attestations signed by known seed node keys.
    // Context-independent: reads only block coinbase + hardcoded seed pubkeys.
    // Skip attestation for genesis (height 0) — no MIK exists yet
    // Applies to both DIL (PoW, height 40,000) and DilV (VDF, height 2,000)
    if (pindex->nHeight > 0 && !assumeValid) {
        std::string attestError;
        if (!CheckMIKAttestations(block, pindex->nHeight, attestError)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: attestation check failed" << std::endl;
            std::cerr << "[Chain] " << attestError << std::endl;

            BrandDFMPFamilyFailure();
            return false;
        }
    }

    // ========================================================================
    // WINDOW CAP / COOLDOWN / CONSECUTIVE MINER (run for ALL block connects)
    // ========================================================================
    // DilV and regtest (VDFWindowRulesEnabled): ONE function,
    // EvaluateVDFWindowRules, judges the block on its OWN ancestry from
    // hash-verified per-block facts (D-DIL-2026-09-24-4). The same function
    // decides the replacement preflight and the local miner. No verdict here
    // reads CCooldownTracker, the tip's chain or CBlockIndex::nTime; the
    // tracker keeps serving RPC and diagnostics only.
    //   REJECT_*          a verdict about the block: branded like the rest of
    //                     the DFMP family.
    //   STATE_UNAVAILABLE a fact this node could not read or verify: refuse,
    //                     persist nothing, leave the block retryable; the
    //                     repair (erase mismatched bytes, re-fetch) is queued.
    // The assume-valid gate above is the only exemption; there is no new
    // activation height.
    const bool vdfWindowRules = VDFWindowRulesEnabled(Dilithion::g_chainParams);
    if (vdfWindowRules && block.IsVDFBlock() && pindex->nHeight > 0) {
        if (!assumeValid) {
            std::string windowWhy;
            const VDFWindowVerdict windowVerdict = EvaluateVDFWindowRulesForBlock(
                pindex, block, VDFWindowMode::CONSENSUS, windowWhy);
            if (windowVerdict == VDFWindowVerdict::STATE_UNAVAILABLE) {
                std::cerr << "[Chain] Verdict NOT persisted: window-cap/cooldown/consecutive rules "
                             "could not be evaluated at height " << pindex->nHeight << " -- "
                          << windowWhy << ". Block left retryable." << std::endl;
                // Tells a caller that must distinguish it (the rollback
                // reconnect, the refused-target record) that THIS refusal was
                // a missing fact, not a verdict.
                m_lastConnectVDFFactUnavailable = true;
                return false;
            }
            if (windowVerdict != VDFWindowVerdict::PASS) {
                std::cerr << "[Chain] ERROR: Block " << pindex->nHeight << " REJECTED: "
                          << VDFWindowVerdictName(windowVerdict)
                          << (skipValidation ? " [reorg path]" : "") << std::endl;
                std::cerr << "[Chain] " << windowWhy << std::endl;
                BrandDFMPFamilyFailure();
                return false;
            }
            // Rollout monitor (contract section 7 R3 / AC-18). LOGGED, NEVER
            // ENFORCED: the PRODUCTION verdict (today's direct-extension view,
            // the one a not-yet-upgraded node applies when this block reaches it
            // first). The block's own fact is already recorded, so this reuses
            // it; a verdict other than PASS here is the rollout signal.
            {
                VDFBlockFact own;
                if (m_vdfFacts.GetFact(pindex, own) == VDFFactStatus::OK) {
                    VDFWindowTrace prodTrace;
                    const VDFWindowVerdict prod = EvaluateVDFWindowRules(
                        pindex->pprev, own, *Dilithion::g_chainParams, VDFWindowMode::PRODUCTION,
                        m_vdfFacts, &prodTrace);
                    const uint64_t judged = m_vdfShadowJudged.fetch_add(1, std::memory_order_relaxed) + 1;
                    if (prod != VDFWindowVerdict::PASS) {
                        const uint64_t fails =
                            m_vdfShadowProductionFail.fetch_add(1, std::memory_order_relaxed) + 1;
                        std::cout << "[VDF-Window] PRODUCTION " << VDFWindowVerdictName(prod)
                                  << " at height " << pindex->nHeight << " block "
                                  << blockHash.GetHex().substr(0, 16)
                                  << "... (accepted by the consensus rule; a not-yet-upgraded node "
                                  << "rejects it on first arrival): " << prodTrace.detail
                                  << " [production failures " << fails << " of " << judged << "]"
                                  << std::endl;
                    }
                    if (judged % 1000 == 0) {
                        std::cout << "[VDF-Window] monitor: " << judged << " block(s) judged, "
                                  << m_vdfShadowProductionFail.load(std::memory_order_relaxed)
                                  << " fail the production view" << std::endl;
                    }
                }
            }
        } else {
            // Assume-valid history is not judged, but later windows read its
            // facts: record them from the verified bytes in hand (a failure
            // here only means the fact is derived from storage later).
            m_vdfFacts.RecordFromBlock(pindex, block);
        }
    }

    // ========================================================================
    // LEGACY COOLDOWN-TRACKER CONSENSUS CHECKS — Testnet() only
    // (networks where VDFWindowRulesEnabled is false).
    // ========================================================================
    // BUG #280 FIX: These checks use the cooldown tracker which is properly
    // maintained during reorgs via OnBlockDisconnected/OnBlockConnected
    // callbacks. After disconnecting old chain blocks, the tracker state at
    // the common ancestor is correct for validating the new chain's blocks.
    // ========================================================================

    // ====================================================================
    // CONSENSUS-ENFORCED COOLDOWN (hard fork at dfmpCooldownConsensusHeight)
    // ====================================================================
    // After activation, reject blocks where the miner's MIK identity
    // is still within its cooldown period. This prevents cheaters from
    // bypassing the voluntary miner-side cooldown.
    //
    // The block below has TWO PATHS:
    //
    //   v4.2.0 hard-fork (above timeDecayCooldownActivationHeight):
    //       Single self-correcting cooldown rule. Cooldown drains by 1 block
    //       per cooldownTimeDecaySeconds of wall-clock — no exemption tiers,
    //       no stall bypass needed because cooldowns naturally clear over
    //       time. See the v4.2 time-decay cooldown spec (internal).
    //
    //   Legacy v4.1 (below timeDecayCooldownActivationHeight):
    //       Block-count cooldown + V2 stall-exemption tiers. Comment for
    //       this path is INSIDE the `else` branch below — kept verbatim for
    //       historical-block validation but no new design discussion.
    if (!vdfWindowRules && block.IsVDFBlock() && g_node_context.cooldown_tracker && !assumeValid) {
        // ====================================================================
        // v4.2.0 — TIME-DECAY COOLDOWN PATH (replaces stall-exemption tier system)
        // ====================================================================
        // At and above timeDecayCooldownActivationHeight, the new self-correcting
        // rule applies via IsInCooldown's internal branch. The stall-exemption
        // tier 1/2 logic below is BYPASSED — under the new rule no exemption is
        // ever needed because cooldowns naturally drain with wall-clock time.
        //
        // LegacyTrackerCheckVDFCooldown calls cooldown_tracker.IsInCooldown(mik, height,
        // blockTimestamp) which branches internally: above activation it uses
        // the time-decay formula, below activation the legacy block-only path.
        // LegacyTrackerCheckConsecutiveMiner and LegacyTrackerCheckMIKWindowCap continue to run unchanged
        // below this block — they enforce orthogonal invariants that time-decay
        // does NOT subsume (HIGH-1 fix, see spec §4.2).
        int timeDecayActivationHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->timeDecayCooldownActivationHeight : 999999999;

        if (pindex->nHeight >= timeDecayActivationHeight) {
            // v4.2.0 path — single check, no exemption tiers.
            std::string cooldownError;
            int64_t blockTs = static_cast<int64_t>(block.nTime);
            if (!LegacyTrackerCheckVDFCooldown(block, pindex->nHeight,
                                   *g_node_context.cooldown_tracker, cooldownError,
                                   blockTs)) {
                std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                          << " REJECTED: time-decay cooldown active" << std::endl;
                std::cerr << "[Chain] " << cooldownError << std::endl;

                BrandDFMPFamilyFailure();
                return false;
            }
        } else {
            // ----------------------------------------------------------------
            // LEGACY v4.1 PATH — block-count cooldown + stall-exemption tiers.
            // ----------------------------------------------------------------
            // STALL EXEMPTION: If the timestamp gap between this block and its
            // parent is large enough, bypass cooldown enforcement. During a
            // stall all miners may be in cooldown, creating a permanent
            // deadlock where no block can ever be produced (BUG #274).
            //
            // V2 (stallExemptionV2Height): Threshold raised from 300s to 600s.
            // Additionally, stall bypass requires a different miner from the
            // previous block (unless solo mining). Prevents private fork
            // mining via repeated stall exemption abuse.
            //
            // Subsumed by the v4.2.0 time-decay rule above-activation.
            // Retained for historical-block validation only.
            bool chainStalled = false;

            int stabilizationHeight = Dilithion::g_chainParams ?
                Dilithion::g_chainParams->stabilizationForkHeight : 999999999;

            if (pindex->nHeight >= stabilizationHeight) {
                // Post-stabilization: NO stall exemption.
                // Time-based cooldown expiry handles stalls naturally.
                // Stall exemption was exploited for private fork mining (2026-03-31).
                // chainStalled stays false.
            } else if (pindex->pprev) {
                int64_t gap = static_cast<int64_t>(block.nTime) - static_cast<int64_t>(pindex->pprev->nTime);

                int stallV2Height = Dilithion::g_chainParams ?
                    Dilithion::g_chainParams->stallExemptionV2Height : 999999999;

                if (pindex->nHeight >= stallV2Height) {
                    // V2: Two-tier stall exemption to prevent private fork mining
                    // while avoiding deadlocks during genuine long stalls.
                    //
                    // Tier 1 (600-1199s): bypass cooldown ONLY if different miner
                    //   (or solo miner).  Blocks the ~384s attack pattern.
                    // Tier 2 (1200s+): bypass cooldown unconditionally.
                    //   Prevents permanent deadlock when only the previous miner
                    //   is available during a genuine extended stall.
                    static constexpr int64_t STALL_THRESHOLD_V2 = 600;
                    static constexpr int64_t STALL_UNCONDITIONAL = 1200;
                    chainStalled = (gap >= STALL_THRESHOLD_V2);

                    if (chainStalled && gap < STALL_UNCONDITIONAL) {
                        // Tier 1: require different miner (unless solo)
                        std::array<uint8_t, 20> currentMik{};
                        std::array<uint8_t, 20> prevMik{};
                        bool haveCurrent = ExtractCoinbaseMIKIdentity(block, currentMik);

                        CBlock prevBlock;
                        bool havePrev = false;
                        if (pdb != nullptr) {
                            havePrev = pdb->ReadBlock(pindex->pprev->GetBlockHash(), prevBlock);
                            if (havePrev) {
                                havePrev = ExtractCoinbaseMIKIdentity(prevBlock, prevMik);
                            }
                        }

                        if (haveCurrent && havePrev && currentMik == prevMik) {
                            // Same miner — force recalc of active miners at this
                            // height (fixes stale cache issue in stall path)
                            g_node_context.cooldown_tracker->IsInCooldown(currentMik, pindex->nHeight);
                            int activeMiners = g_node_context.cooldown_tracker->GetActiveMiners();
                            if (activeMiners > 1) {
                                chainStalled = false;  // Reject stall exemption
                                if (g_verbose.load(std::memory_order_relaxed))
                                    std::cout << "[Chain] Block " << pindex->nHeight
                                              << ": stall exemption DENIED (same miner as prev, "
                                              << activeMiners << " active miners)" << std::endl;
                            }
                        }
                    }
                    // Tier 2 (gap >= 1200s): chainStalled stays true unconditionally
                } else {
                    // Legacy: 300s threshold, no miner check
                    chainStalled = (gap >= 300);
                }
            }

            if (chainStalled) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[Chain] Block " << pindex->nHeight
                              << ": cooldown check skipped (chain stall -- "
                              << (block.nTime - pindex->pprev->nTime)
                              << "s since last block)" << std::endl;
            } else {
                std::string cooldownError;
                // Pass block.nTime for time-based cooldown expiry
                int64_t blockTs = static_cast<int64_t>(block.nTime);
                if (!LegacyTrackerCheckVDFCooldown(block, pindex->nHeight,
                                       *g_node_context.cooldown_tracker, cooldownError,
                                       blockTs)) {
                    std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                              << " REJECTED: cooldown violation" << std::endl;
                    std::cerr << "[Chain] " << cooldownError << std::endl;

                    BrandDFMPFamilyFailure();
                    return false;
                }
            }
        }
    }

    // ====================================================================
    // CONSECUTIVE MINER CHECK (hard fork at consecutiveMinerCheckHeight)
    // ====================================================================
    // After activation, reject VDF blocks where the same MIK identity
    // has mined more than 3 consecutive blocks.  Prevents private fork
    // chain construction by a single miner.  Solo miner exemption applies.
    if (!vdfWindowRules && block.IsVDFBlock() && g_node_context.cooldown_tracker && !assumeValid) {
        std::string consecError;
        bool consecStateUnavailable = false;
        if (!LegacyTrackerCheckConsecutiveMiner(block, pindex, pdb,
                                   *g_node_context.cooldown_tracker, consecError,
                                   &consecStateUnavailable)) {
            // The walk could not READ its
            // inputs (no block DB, an unreadable / unparseable parent, or no
            // chain params). Not a verdict — refuse, persist nothing.
            if (consecStateUnavailable) {
                std::cerr << "[Chain] Verdict NOT persisted: consecutive-miner rule could not be "
                             "evaluated at height " << pindex->nHeight << " — " << consecError
                          << ". Block left retryable." << std::endl;
                return false;
            }
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: consecutive miner violation" << std::endl;
            std::cerr << "[Chain] " << consecError << std::endl;

            BrandDFMPFamilyFailure();
            return false;
        }
    }

    // ====================================================================
    // PER-MIK WINDOW CAP (consensus rule)
    // ====================================================================
    // Reject blocks where the miner's MIK has already mined the maximum
    // allowed blocks in the trailing window.  Exemptions: solo miner,
    // liveness timeout (chain stall).
    if (!vdfWindowRules && block.IsVDFBlock() && g_node_context.cooldown_tracker && !assumeValid) {
        int64_t prevTime = pindex->pprev ? static_cast<int64_t>(pindex->pprev->nTime) : 0;
        int64_t blkTime = static_cast<int64_t>(block.nTime);
        std::string capError;
        if (!LegacyTrackerCheckMIKWindowCap(block, pindex->nHeight,
                                *g_node_context.cooldown_tracker,
                                prevTime, blkTime, capError)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: window cap exceeded" << std::endl;
            std::cerr << "[Chain] " << capError << std::endl;

            BrandDFMPFamilyFailure();
            return false;
        }
    }

    // ====================================================================
    // REGISTRATION RATE LIMIT (Layer 3 Sybil Defense, hard fork)
    // ====================================================================
    // After activation, reject MIK registration blocks if too many new
    // registrations have occurred in the trailing window.
    // Uses cooldown tracker (reorg-safe): runs for all block connects.
    if (block.IsVDFBlock() && g_node_context.cooldown_tracker && !assumeValid) {
        std::string rateLimitError;
        if (!CheckRegistrationRateLimit(block, pindex->nHeight,
                                         *g_node_context.cooldown_tracker,
                                         rateLimitError)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: registration rate limit exceeded" << std::endl;
            std::cerr << "[Chain] " << rateLimitError << std::endl;

            BrandDFMPFamilyFailure();
            return false;
        }
    }

    // ========================================================================
    // C-R3: UNIFIED CONNECT-PATH BLOCK VALIDATOR (last gate before ApplyBlock)
    // ========================================================================
    // A single READ-ONLY consensus gate that closes the class of checks the
    // connect path historically skipped (they were enforced only on the mempool
    // path, which a self-mined / never-relayed block bypasses): merkle-root
    // commitment, spend-signature verification bound to the coin's committed
    // scriptPubKey, per-tx value conservation, coinbase value <= subsidy + fees,
    // in-block double-spend, and coinbase maturity. It runs for ALL connects,
    // including reorg/skipValidation, so a bad fork block cannot be connected
    // through ActivateBestChainStep either. It builds a per-block output overlay
    // so an in-block-chained spend (child spends a same-block parent) is NOT
    // falsely rejected. It is read-only: on failure ConnectTip returns before
    // ApplyBlock mutates anything.
    //
    // fVerifyScripts: the expensive (~2 ms/input) ML-DSA signature step is gated
    // on a DEDICATED script-assume-valid height (chainParams->scriptAssumeValidHeight)
    // — NOT on the DFMP knob (dfmpAssumeValidHeight / the `assumeValid` variable
    // above, which gates only the DFMP/MIK/cooldown/DNA skip). Value conservation,
    // merkle, double-spend and maturity stay ALWAYS-ON regardless of either knob.
    //
    // HIGH-1 (round-2 decoupling): reusing dfmpAssumeValidHeight (44000 DIL /
    // 44233 DilV, raise-only on the live chains) for the signature gate meant a
    // relaunch's IBD skipped ML-DSA verification for blocks 1..AVH (theft) AND
    // partitioned IBD-vs-synced nodes. scriptAssumeValidHeight defaults to 0 on
    // every network and every relaunch, so ConnectPathVerifyScripts returns true
    // for every block => signatures verified from height 1, and a future raise of
    // dfmpAssumeValidHeight can never silently disable them. The IBD guard inside
    // ConnectPathMaySkipScriptVerify additionally ensures a tip block always
    // verifies whenever a checkpoint-anchored scriptAssumeValidHeight is ever set
    // > 0. Fail-safe: unavailable sync coordinator => fInitialBlockDownload=false,
    // and a null chainParams => scriptAssumeValidHeight 0 => verify.
    if (pUTXOSet != nullptr) {
        std::string connectError;
        const bool fInitialBlockDownload =
            g_node_context.sync_coordinator &&
            g_node_context.sync_coordinator->IsInitialBlockDownload();
        const bool fVerifyScripts = ConnectPathVerifyScripts(
            Dilithion::g_chainParams, pindex->nHeight, fInitialBlockDownload);
        bool fConnectStateUnavailable = false;
        if (!ConnectBlockChecks(block, *pUTXOSet, pindex->nHeight,
                                fVerifyScripts, connectError,
                                &fConnectStateUnavailable)) {
            // ================================================================
            // Review finding.
            // ================================================================
            // The pre-fold rationale here was: "By the time ConnectTip runs,
            // the parent is the tip and the UTXO set is current, so an
            // input-not-found is a genuine invalid spend." Two things make
            // that unsafe as a blanket rule, and the evidence is in the code:
            //
            //  1. CUTXOSet::GetUTXO returned a bare false for FOUR conditions:
            //     db-not-open, a non-NotFound LevelDB status (IO error /
            //     corruption), a record that fails to deserialize, and a
            //     genuine miss. Only the last is a statement about the block.
            //     Branding on the first three permanently exiles VALID blocks
            //     on a damaged chainstate — precisely the outcome BUG #277
            //     went out of its way to avoid at the ApplyBlock site below.
            //
            //  2. The "parent is the tip, UTXO set is current" premise does not
            //     hold on the REORG path. ActivateBestChainStep calls
            //     ConnectTip(..., skipValidation=true) AFTER DisconnectTip has
            //     rolled the UTXO set back; the rollback-reconnect arm then
            //     re-connects previously-canonical blocks the same way. If the
            //     roll-back left the set damaged, this gate would brand a
            //     canonical block BLOCK_FAILED_VALID and then mark every
            //     descendant BLOCK_FAILED_CHILD — unrecoverable without a
            //     resync, from a transient cause.
            //
            // Resolution: keep branding for every genuine consensus rejection
            // (including a true NOT_FOUND input — spending a non-existent
            // output is a block verdict, on the reorg path as much as at the
            // tip), and route ONLY the "UTXO layer cannot answer" case to the
            // BUG #277 non-permanent path: count it toward the consecutive-
            // failure threshold, signal rebuild if it persists, leave the
            // block retryable.
            if (fConnectStateUnavailable) {
                std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                          << " REFUSED by connect-path validator: " << connectError
                          << std::endl;
                std::cerr << "[Chain] Chainstate problem, not a block verdict — "
                          << "block left retryable (NOT marked BLOCK_FAILED_VALID)"
                          << std::endl;

                // CON-11: single hoisted policy. See RecordUTXOFailure.
                RecordUTXOFailure(pindex->nHeight);
                return false;
            }

            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED by connect-path validator: " << connectError << std::endl;

            // Genuine consensus failure — mark permanently failed (do not retry),
            // mirroring the MIK/DNA/attestation reject blocks above.
            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) {
                pdb->WriteBlockIndex(blockHash, *pindex);
            }
            return false;
        }
    }

    // ====================================================================
    // LP-4: MERKLE-ROOT DEFENSE-IN-DEPTH (CVE-2012-2459, restore D1)
    // ====================================================================
    // ORDERING (corrected 2026-09-13, reconcile). This block sits AFTER
    // ConnectBlockChecks and BEFORE the VDF gate below. Until then it sat
    // BELOW the VDF gate while its comment claimed it ran first.
    //  - With a UTXO set attached (every production path), ConnectBlockChecks
    //    has already recomputed the merkle root (connect_checks.cpp:77, CHECK 1)
    //    and rejected duplicate txids (connect_checks.cpp:147), so this block
    //    is REDUNDANT there. Placed after ConnectBlockChecks, it changes neither
    //    a verdict nor the logged rejection reason in production.
    //  - It is the ONLY merkle guard when ConnectBlockChecks does not run
    //    (pUTXOSet == nullptr, reachable only under the test-only
    //    SetTestAllowConnectWithoutUTXOSet flag). Its purpose is to be a guard
    //    independent of the UTXO layer, so it must not depend on ordering luck:
    //    above the ~44 ms Wesolowski verify, a block the microsecond structural
    //    check rejects is rejected for MERKLE on every configuration and never
    //    pays for the VDF verify. vdf_consensus_test pins that order.
    //
    // Recompute the merkle root from this block's own transactions and
    // compare it to the header-committed hashMerkleRoot (which PoW binds).
    // This is the principled, mechanism-independent guard against the
    // CVE-2012-2459 merkle malleability: the body must be the one the header
    // commits to. The orphan arrival path does this
    // (block_processing.cpp:1509/1521), as does the arrival content gate
    // (block_processing.cpp:1142/1144). When LP-4 landed, the tip-connect path
    // did not, leaving CVE closure to rest INCIDENTALLY on ApplyBlock's UTXO
    // double-spend catch. Keeping D1 here, independent of the UTXO layer,
    // makes the defense refactor-proof (e.g. survives any future
    // assume-valid / UTXO-skip fast path).
    //
    // UNCONDITIONAL by design: runs for ALL ConnectTip calls, including
    // skipValidation=true reorg reconnects, with NO assume-valid exemption.
    // Both checks are structural properties of the block's own bytes and are
    // idempotent on valid blocks (recomputed root == committed root bit-for-
    // bit, and a well-formed block has no duplicate txids), so this is PURELY
    // ADDITIVE and rejects nothing currently accepted. It only adds a cheap,
    // side-effect-free rejection point ahead of UTXO application.
    //
    // Mirrors the orphan-path defense (block_processing.cpp:1509/1521): the
    // recompute (D1) catches mutations that alter the root (tampered/reordered/
    // truncated txs), while the duplicate-tx check (D2) catches the specific
    // CVE-2012-2459 last-node-duplication shape, whose forged tx list
    // reproduces an IDENTICAL root by construction and therefore slips past D1
    // alone. Without D2 here, that shape would be caught only INCIDENTALLY by
    // ApplyBlock's intra-block double-spend detection — the exact UTXO-layer
    // dependence this defense-in-depth restore is meant to remove.
    {
        CBlockValidator validator;
        std::vector<CTransactionRef> merkleTxs;
        std::string merkleError;

        if (!validator.DeserializeBlockTransactions(block, merkleTxs, merkleError)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: failed to deserialize transactions for merkle check" << std::endl;
            std::cerr << "[Chain] " << merkleError << std::endl;

            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) {
                pdb->WriteBlockIndex(blockHash, *pindex);
            }
            return false;
        }

        if (!validator.VerifyMerkleRoot(block, merkleTxs, merkleError)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: merkle root mismatch (CVE-2012-2459 defense)" << std::endl;
            std::cerr << "[Chain] " << merkleError << std::endl;

            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) {
                pdb->WriteBlockIndex(blockHash, *pindex);
            }
            return false;
        }

        if (!validator.CheckNoDuplicateTransactions(merkleTxs, merkleError)) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: duplicate transactions (CVE-2012-2459 defense)" << std::endl;
            std::cerr << "[Chain] " << merkleError << std::endl;

            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) {
                pdb->WriteBlockIndex(blockHash, *pindex);
            }
            return false;
        }
    }

    // ========================================================================
    // VDF PROOF-OF-WORK ENFORCEMENT (v4+ Wesolowski proof) — reorg-safe.
    // ========================================================================
    // Every accept path must verify the VDF proof via CheckVDFProof. This is
    // the single call that makes good on the
    // "VDF proof validated in CheckVDFProof / at ConnectBlock" deferral comments
    // scattered across the header/PoW/fork paths.
    //
    // Placement rationale:
    //  - REORG-SAFE: sits OUTSIDE every `if (!skipValidation)` block, in the
    //    same region as the sibling reorg-safe checks (CheckDNAHashEquality /
    //    CheckMIKAttestations), so it runs for normal connects AND reorg /
    //    fork-activation connects (skipValidation=true). A VDF block with an
    //    invalid proof arriving as a reorg candidate must be refused, so it MUST
    //    run on reorg connects too.
    //  - DoS ORDERING: placed LAST — after the cheap PoW/MIK/DNA/attestation/
    //    cooldown gates, after ConnectBlockChecks (merkle/value/signatures) and
    //    after LP-4's UTXO-independent merkle block above, and immediately
    //    BEFORE ApplyBlock mutates the UTXO set — so a junk
    //    block is culled by the µs/ms checks before the ~44 ms class-group
    //    verify. CheckVDFProof itself also does its µs-cheap commitment/format
    //    checks before the expensive create_discriminant + Wesolowski step.
    //  - Context-independent: needs only block + height + prevHash + iterations,
    //    so it is correct here regardless of identity-DB / tracker undo state.
    //
    // The IBD assume-valid skip is gated on the DEDICATED vdfAssumeValidHeight
    // (default 0 => verify every block from height 1; a tip/reorg block is never
    // skipped). ConnectPathCheckVDF encapsulates the gate + the verify.
    {
        const bool fInitialBlockDownloadVDF =
            g_node_context.sync_coordinator &&
            g_node_context.sync_coordinator->IsInitialBlockDownload();
        std::string vdfError;
        const ConnectGateVerdict vdfVerdict = ConnectPathCheckVDF(
            block, pindex->nHeight, block.hashPrevBlock,
            fInitialBlockDownloadVDF, vdfError);

        // CON-23 tri-state, same routing as the timestamp gate above.
        //
        // NOTE (measured 2026-09-07): this STATE_UNAVAILABLE arm is currently
        // UNREACHABLE. ConnectPathCheckTimestampGap at :1514 already refuses on
        // params == nullptr, so ConnectTip never reaches here in that state.
        // Kept as defence in depth against a future reordering of the gates;
        // the reachable site is the arrival preflight in block_processing.cpp.
        // STATE_UNAVAILABLE is a statement about OUR NODE (chainparams absent),
        // never about the block: refuse the connect, persist NOTHING, leave it
        // retryable. Stamping here would permanently exile a valid block for a
        // local condition — the CON-11 defect class.
        if (vdfVerdict == ConnectGateVerdict::STATE_UNAVAILABLE) {
            std::cerr << "[Chain] Verdict NOT persisted: VDF rule could not be "
                         "evaluated at height " << pindex->nHeight << " — " << vdfError
                      << ". Block left retryable." << std::endl;
            return false;
        }
        if (vdfVerdict == ConnectGateVerdict::REJECT) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: VDF proof verification failed" << std::endl;
            std::cerr << "[Chain] " << vdfError << std::endl;

            // Forged/invalid VDF proof is a genuine consensus failure — mark
            // permanently failed so it is never retried (mirrors the MIK/DNA/
            // attestation/connect-validator reject blocks above).
            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) {
                pdb->WriteBlockIndex(blockHash, *pindex);
            }
            return false;
        }

        // VDF coinbase MIK signature — same seam, same tri-state routing.
        // Ported from LP-10 (2026-09-13): CheckProofOfWorkDFMP
        // early-returns for VDF blocks, so nothing else on this path verifies a
        // VDF block's coinbase MIK signature. Gated OFF by
        // vdfMIKSigEnforcementHeight (999999999 on every network) pending a
        // history replay — see the chainparams comment.
        std::string mikSigError;
        const ConnectGateVerdict mikVerdict =
            ConnectPathCheckVDFMIKSig(block, pindex->nHeight, mikSigError);

        // STATE_UNAVAILABLE is a statement about OUR NODE (chainparams absent,
        // or the identity DB incomplete mid-reorg), never about the block:
        // refuse the connect, persist NOTHING, leave it retryable. LP-10
        // fail-OPENED here; stamping instead would be the CON-11 defect class.
        if (mikVerdict == ConnectGateVerdict::STATE_UNAVAILABLE) {
            std::cerr << "[Chain] Verdict NOT persisted: VDF MIK signature could not "
                         "be evaluated at height " << pindex->nHeight << " — "
                      << mikSigError << ". Block left retryable." << std::endl;
            return false;
        }
        if (mikVerdict == ConnectGateVerdict::REJECT) {
            std::cerr << "[Chain] ERROR: Block " << pindex->nHeight
                      << " REJECTED: VDF block MIK signature invalid" << std::endl;
            std::cerr << "[Chain] " << mikSigError << std::endl;

            pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            if (pdb != nullptr) {
                pdb->WriteBlockIndex(blockHash, *pindex);
            }
            return false;
        }
    }

    // Step 1: Update UTXO set (CS-004)
    if (pUTXOSet != nullptr) {
        if (!pUTXOSet->ApplyBlock(block, pindex->nHeight, blockHash)) {
            std::cerr << "[Chain] ERROR: Failed to apply block to UTXO set at height "
                      << pindex->nHeight << std::endl;

            // BUG #277: DON'T mark block as BLOCK_FAILED_VALID on UTXO errors.
            // UTXO lookup failures indicate UTXO set corruption (e.g., after OOM crash),
            // NOT that the block is actually invalid. Marking it permanently failed
            // prevents the node from ever syncing past this point.
            // CON-11: single hoisted policy, identical to the connect-path
            // validator site above. See RecordUTXOFailure.
            RecordUTXOFailure(pindex->nHeight);

            return false;
        }
    }

    // Reset UTXO failure counter on success
    m_consecutive_utxo_failures.store(0);

    // OPS-5: this was a bare " done" fragment on the hot path (once per
    // connected block — ~93k times over a full sync, ~24% of total log
    // volume). No "Doing X..." half exists anywhere in this function to fold
    // it into (grep-confirmed) and each cout call already lands on its own
    // timestamped line, so the pairing this was meant to read as was already
    // lost by the time it reached a log file. Dropped.

    // Step 2: Update pnext pointer on parent
    if (pindex->pprev != nullptr) {
        pindex->pprev->pnext = pindex;
    }

    // Step 3: Mark block as connected
    // v4.3.3 F2 (audit modality 2 HIGH-4): also OR in BLOCK_HAVE_DATA.
    // Upstream Bitcoin Core's ReceivedBlockTransactions sets BLOCK_HAVE_DATA
    // at disk-write of the full block; pre-fix, port-path blocks could reach
    // ConnectTip via header-first arrival paths without the flag ever being
    // set, leaving HaveData() permanently false. F5's per-ancestor data gate
    // depends on this flag being authoritative once a block is connected.
    pindex->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;

    // BUG #56 FIX: Notify block connect callbacks (wallet update)
    // NOTE: cs_main IS held during these callbacks. ConnectTip is called
    // from ActivateBestChain (line 208) and reorg paths (lines 663/749/773
    // /822) which all acquire cs_main; the lock is held for the full
    // duration of ConnectTip.
    //
    // ⚠️ THIS COMMENT USED TO SEND THE READER TO A CLAIM THAT HAD ALREADY BEEN
    // RETRACTED. It said "(Compare with DisconnectTip, which releases cs_main
    // BEFORE invoking its callbacks -- see line ~1425.)" -- and the disconnect
    // site itself refutes exactly that, in this file, at the comment above
    // m_blockDisconnectCallbacks: cs_main is a RECURSIVE mutex, DisconnectTip is
    // called from ActivateBestChain which holds it at FUNCTION scope, and an
    // inner scope ending only decrements the recursion count. So BOTH callback
    // families fire with cs_main HELD. There is no contrast to draw.
    //
    // The correction landed at the disconnect site and not at this pointer to
    // it, so anyone starting here read a retracted claim as live -- a comment
    // has no decay function, and a fix aimed at one site leaves its siblings.
    //
    // Callbacks that touch their own subsystem locks (cs_wallet, etc.) must
    // order them consistently with cs_main to avoid deadlock. The tip-notify
    // callback is the worked example: it must NOT take g_wait_cluster_mtx here,
    // because the wait-* RPC predicates take that mutex and then cs_main. See
    // CRPCServer::NotifyBlockTipChanged in src/rpc/server.cpp.
    // IBD OPTIMIZATION: Pass cached hash to avoid RandomX recomputation
    for (size_t i = 0; i < m_blockConnectCallbacks.size(); ++i) {
        try {
            m_blockConnectCallbacks[i](block, pindex->nHeight, blockHash);
        } catch (const std::exception& e) {
            std::cerr << "[Chain] ERROR: Block connect callback " << i << " threw exception: " << e.what() << std::endl;
        } catch (...) {
            std::cerr << "[Chain] ERROR: Block connect callback " << i << " threw unknown exception" << std::endl;
        }
    }

    // ========================================================================
    // BUG #109 FIX: Remove confirmed transactions from mempool
    // ========================================================================
    // CRITICAL: After UTXO set is updated, we must remove confirmed transactions
    // from mempool to prevent:
    // 1. UTXO/mempool inconsistency (inputs appearing unavailable)
    // 2. Transactions remaining in mempool after being confirmed
    // 3. Template building seeing stale transactions with unavailable inputs
    if (pMemPool != nullptr) {
        // Deserialize block transactions (block.vtx is raw bytes)
        //
        // PR-EF-2 fixup F#7 TODO: each ConnectTip currently deserializes
        // block.vtx THREE times in the typical configuration:
        //   1. here, for RemoveConfirmedTxs (this site)
        //   2. CTxIndex::WriteBlock (src/index/tx_index.cpp:357)
        //   3. fee estimator block-connect callback
        //      (src/node/dilithion-node.cpp / dilv-node.cpp lambda)
        //
        // Future hoist: deserialize once in ConnectTip and pass the
        // deserialized vector via a signature change to the BlockConnect
        // callback (and to RemoveConfirmedTxs). Out of scope for the
        // PR-EF-2 fixup batch -- requires touching the public callback
        // signature and every registered callback. Tracked here so the
        // duplication isn't lost.
        CBlockValidator validator;
        std::vector<CTransactionRef> block_txs;
        std::string error;

        if (validator.DeserializeBlockTransactions(block, block_txs, error)) {
            pMemPool->RemoveConfirmedTxs(block_txs);
        } else {
            std::cerr << "[Chain] WARNING: Failed to deserialize block txs for mempool cleanup: " << error << std::endl;
        }
    }

    return true;
}

bool CChainState::DisconnectTip(CBlockIndex* pindex, bool force_skip_utxo) {
    if (pindex == nullptr) {
        return false;
    }

    // Perf fix 2026-07-12: disconnect changes pindexTip and possibly
    // nStatus; caller holds cs_main. Unconditional — this runs once per
    // disconnected block, not per RPC poll.
    m_chainTipsCacheDirty = true;
    m_lastDisconnectVDFRepairQueued = false;

#ifdef DILITHION_TEST_HOOKS
    // Phase 5 TEST-ONLY override hook (chain_case_2_5_equivalence_tests).
    // COMPILED OUT of production chain.o (see chain.h, DILITHION_TEST_HOOKS).
    if (m_testDisconnectTipOverride) {
        return m_testDisconnectTipOverride(pindex);
    }
#endif

    // ============================================================================
    // CS-005: Chain Reorganization Rollback - DisconnectTip Implementation
    // RACE CONDITION FIX: Steps 1-5 must be done under cs_main lock
    // ============================================================================

    CBlock block;
    bool block_loaded = false;
    int disconnectHeight = 0;
    uint256 disconnectHash;

    // CRITICAL: Hold cs_main during chain state modifications
    {
        std::lock_guard<std::recursive_mutex> lock(cs_main);

        // Step 1: Load block data from database (needed for UTXO undo)
        if (pdb != nullptr) {
            std::string notTheBlock;
            const bool read = pdb->ReadBlock(pindex->GetBlockHash(), block);
            if (read && VDFStoredBytesAreTheBlock(pindex, block, notTheBlock)) {
                block_loaded = true;
            } else if (read) {
                // N3 (W fold round 5): bytes that are verifiably NOT this block
                // are never consumed AND never skipped past, with or without
                // force_skip_utxo: a disconnect without undo over a body that
                // is not the block would leave the UTXO set holding that
                // block's outputs. Refused before any change. The bytes were
                // re-verified and erased under cs_main (OnVDFFactFault) and are
                // re-fetched; nothing consumed them.
                std::cerr << "[Chain] Disconnect REFUSED at height " << pindex->nHeight
                          << ": the stored bytes are not this block (" << notTheBlock
                          << "). Nothing changed; the honest bytes are re-fetched." << std::endl;
                m_lastDisconnectVDFRepairQueued = true;
                return false;
            } else if (!force_skip_utxo || VDFWindowRulesEnabled(Dilithion::g_chainParams)) {
                // N2 (W fold round 5): unreadable bytes the disconnect must
                // consume take the same repair as a missing fact (re-fetch
                // queued, repair recorded) on networks running the window
                // rules. The caller keeps the activation target.
                //
                // Fold round 6: on those networks this holds WITH
                // force_skip_utxo too. Unreadable bytes fail closed exactly as
                // bytes that are read but are not the block do (N3, above): a
                // disconnect without undo would leave the UTXO set holding the
                // block's outputs, and unreadable must never be weaker than
                // wrong. Elsewhere (DIL) force_skip_utxo keeps its IBD-recovery
                // meaning (the branch below).
                if (VDFWindowRulesEnabled(Dilithion::g_chainParams)) {
                    OnVDFFactFault(pindex, VDFFactStatus::MISSING,
                                   "block bytes unreadable when a disconnect needed them");
                    m_lastDisconnectVDFRepairQueued = true;
                }
                std::cerr << "[Chain] ERROR: Failed to load block from database for disconnect at height "
                          << pindex->nHeight << std::endl;
                return false;
            } else {
                std::cout << "[Chain] WARNING: Block data missing for disconnect at height "
                          << pindex->nHeight << " (force_skip_utxo=true)" << std::endl;
            }
        } else if (!force_skip_utxo) {
            std::cerr << "[Chain] ERROR: Cannot disconnect block without database access" << std::endl;
            return false;
        }

        // Step 2: Undo UTXO set changes (CS-004)
        // BUG #159 FIX: Allow skipping UTXO undo during IBD fork recovery when undo data is missing
        // BUG #271 FIX: Pass block index hash to UndoBlock for consistent undo data lookup
        // v4.0.19: Track persistent UndoBlock failures so a stuck node can self-recover
        // via auto_rebuild instead of looping forever (incident 2026-04-25).
        if (pUTXOSet != nullptr && block_loaded) {
            if (!pUTXOSet->UndoBlock(block, pindex->GetBlockHash())) {
                if (!force_skip_utxo) {
                    std::cerr << "[Chain] ERROR: Failed to undo block from UTXO set at height "
                              << pindex->nHeight << std::endl;
                    RecordUndoFailure(pindex->GetBlockHash(), pindex->nHeight);
                    return false;
                } else {
                    std::cout << "[Chain] WARNING: Failed to undo UTXO at height "
                              << pindex->nHeight << " (force_skip_utxo=true, continuing anyway)" << std::endl;
                    // Don't track in force_skip_utxo path — caller has explicitly opted into
                    // continuing past undo failure (IBD fork recovery).
                }
            } else {
                // UndoBlock succeeded — clear any prior failure tracking.
                ResetUndoFailureCounter();
            }
        } else if (force_skip_utxo) {
            std::cout << "[Chain] Skipping UTXO undo for height " << pindex->nHeight
                      << " (force_skip_utxo=true)" << std::endl;
        }

        // Step 2.5: Undo identity DB changes (MIK registrations)
        // Only remove identities that were FIRST SEEN at this block height.
        // Identities introduced earlier remain valid on the remaining chain.
        if (block_loaded && DFMP::g_identityDb) {
            CBlockValidator validator;
            std::vector<CTransactionRef> txs;
            std::string err;
            if (validator.DeserializeBlockTransactions(block, txs, err) && !txs.empty()) {
                if (!txs[0]->vin.empty()) {
                    DFMP::CMIKScriptData mikData;
                    if (DFMP::ParseMIKFromScriptSig(txs[0]->vin[0].scriptSig, mikData)) {
                        DFMP::Identity identity = mikData.identity;
                        if (!identity.IsNull()) {
                            int firstSeen = DFMP::g_identityDb->GetFirstSeen(identity);
                            if (firstSeen == pindex->nHeight) {
                                // Identity was introduced at this height - safe to remove
                                DFMP::g_identityDb->RemoveMIKPubKey(identity);
                                DFMP::g_identityDb->RemoveFirstSeen(identity);
                            }
                            // If firstSeen != height, identity was introduced earlier - keep it
                        }
                    }
                }
            }
        }

        // Step 3: Clear pnext pointer on parent
        if (pindex->pprev != nullptr) {
            pindex->pprev->pnext = nullptr;
        }

        // Step 4: Clear own pnext pointer
        pindex->pnext = nullptr;

        // Step 5: Unmark block as on main chain
        pindex->nStatus &= ~CBlockIndex::BLOCK_VALID_CHAIN;

        disconnectHeight = pindex->nHeight;
        disconnectHash = pindex->GetBlockHash();
    }

    // Return non-coinbase transactions to mempool for re-mining
    // UTXO inputs have been restored by UndoBlock above, so txs are valid again
    if (pMemPool != nullptr && block_loaded) {
        CBlockValidator validator;
        std::vector<CTransactionRef> block_txs;
        std::string error;

        if (validator.DeserializeBlockTransactions(block, block_txs, error)) {
            int returned = 0;
            int failed = 0;
            for (const auto& tx : block_txs) {
                if (!tx || tx->IsCoinBase()) continue;
                int64_t current_time = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()
                ).count();
                std::string add_error;
                // bypass_fee_check=true: tx already passed fee validation when first accepted.
                // Reorg doesn't change the fee — only the chain tip changed.
                if (pMemPool->AddTx(tx, 0, current_time, disconnectHeight - 1, &add_error, true)) {
                    ++returned;
                } else {
                    ++failed;
                    std::cerr << "[Chain] WARNING: Failed to return tx " << tx->GetHash().GetHex().substr(0, 16)
                              << "... to mempool after disconnect: " << add_error << std::endl;
                }
            }
            if (returned > 0 && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[Chain] Returned " << returned << " tx to mempool from disconnected block at height "
                          << disconnectHeight << std::endl;
            }
        }
    }

    // BUG #56 FIX: Notify block disconnect callbacks (wallet update)
    //
    // ⚠️ CORRECTED BY P2P-14/15 (port-review L6/M1). This used to assert
    // "cs_main is NOT held during these callbacks", reasoning that an inner
    // cs_main scope had ended above. THAT IS FALSE ON THE REORG PATH:
    //
    //   cs_main is a RECURSIVE mutex. DisconnectTip is called from
    //   ActivateBestChain (chain.cpp:777, :1087, :1176, :1249), which holds
    //   cs_main at FUNCTION scope. An inner scope ending decrements the
    //   recursion count; it does not release the mutex while an outer frame
    //   holds it. So on every reorg these callbacks fire WITH cs_main HELD.
    //
    // This is the third instance of the same recursive-mutex mis-reasoning
    // found in this blast radius, and it is the exact shape of the defect
    // P2P-14/15 fixed for the TIP callback — a consumer that takes its own
    // lock here creates a cs_main → <consumer lock> edge.
    //
    // The behaviour is NOT changed here: rerouting the block connect/disconnect
    // callback families through a deferred drain is a separate contract with
    // its own consumers (wallet, txindex, coinstatsindex, ZMQ) to audit. Only
    // the false claim is removed, so nobody builds on it. The wallet's own
    // cs_wallet does not make the ordering safe — it is what would deadlock.
    for (size_t i = 0; i < m_blockDisconnectCallbacks.size(); ++i) {
        try {
            m_blockDisconnectCallbacks[i](block, disconnectHeight, disconnectHash);
        } catch (const std::exception& e) {
            std::cerr << "[Chain] ERROR: Block disconnect callback " << i << " threw exception: " << e.what() << std::endl;
        } catch (...) {
            std::cerr << "[Chain] ERROR: Block disconnect callback " << i << " threw unknown exception" << std::endl;
        }
    }

    return true;
}

int CChainState::DisconnectToHeight(int targetHeight, CBlockchainDB& db, int batchSize,
                                    bool allowDeep) {
    std::unique_lock<std::recursive_mutex> lock(cs_main);

    // Perf fix 2026-07-12: this loop reassigns pindexTip directly (not via
    // SetTip); called once per bulk-disconnect operation, not per RPC poll.
    m_chainTipsCacheDirty = true;

    if (!pindexTip || targetHeight < 0) return -1;
    if (pindexTip->nHeight <= targetHeight) return 0;

    // Checkpoint enforcement: mirror ActivateBestChain's checkpoint logic (lines 267-281)
    if (Dilithion::g_chainParams) {
        const Dilithion::CCheckpoint* checkpoint = Dilithion::g_chainParams->GetLastCheckpoint(pindexTip->nHeight);
        if (checkpoint && targetHeight < checkpoint->nHeight) {
            std::cerr << "[DisconnectToHeight] Cannot disconnect below checkpoint "
                      << checkpoint->nHeight << " (target=" << targetHeight << ")" << std::endl;
            return -1;
        }
    }

    // REORG-DEPTH FINALITY CAP (REORG_DEPTH_FINALITY_DESIGN §6.1, suspenders).
    // Consensus::MAX_REORG_DEPTH is a HARD finality bound, but historically it was
    // enforced ONLY on the in-band ActivateBestChain path (chain.cpp:881). The
    // automatic IBD/fork-recovery callers reach THIS chokepoint directly and were
    // bounded only by the checkpoint floor above. Header work on VDF is not a
    // sufficient authority for a deep reorg. This
    // guard makes the cap the standing finality bound on EVERY automatic disconnect.
    // Default allowDeep=false closes the CLASS (both known recovery sites + any
    // future automatic caller); only explicit operator actions (invalidateblock /
    // startup revalidation) pass allowDeep=true, and they stay checkpoint-bounded by
    // the floor above. The >cap case is routed by the callers to the operator-gated
    // full-rebuild flow (re-IBD from genesis re-applies checkpoints; genesis-up
    // activation is cap-exempt), which is the correct posture for a >60 divergence.
    if (!allowDeep) {
        const int depth = pindexTip->nHeight - targetHeight;  // > 0, guaranteed above
        if (depth > Consensus::MAX_REORG_DEPTH) {
            std::cerr << "[DisconnectToHeight] Refusing automatic disconnect of " << depth
                      << " blocks (> MAX_REORG_DEPTH=" << Consensus::MAX_REORG_DEPTH
                      << "); route to operator rebuild" << std::endl;
            return -1;
        }
    }

    int totalDisconnected = 0;
    int remaining = pindexTip->nHeight - targetHeight;

    // WAL: Record deep disconnect intent for crash safety
    if (m_reorgWAL) {
        // Build disconnect hash list for WAL
        std::vector<uint256> disconnectHashes;
        disconnectHashes.reserve(remaining);
        CBlockIndex* pWalk = pindexTip;
        while (pWalk && pWalk->nHeight > targetHeight) {
            disconnectHashes.push_back(pWalk->GetBlockHash());
            pWalk = pWalk->pprev;
        }
        uint256 forkPointHash = pWalk ? pWalk->GetBlockHash() : uint256();

        // A record held from a failed pointer write is released first; if it
        // cannot be, BeginReorg refuses and the disconnect is refused with it.
        // The refusal used to be ignored: the loop then ran with no record of
        // its own, and the CompleteReorg at the end deleted the HELD record
        // while the held flag stayed set (the pointer still stale on disk).
        ReleaseHeldReorgWAL();
        if (!m_reorgWAL->BeginReorg(forkPointHash,
                                    pindexTip->GetBlockHash(),
                                    uint256(),  // target tip unknown (IBD will find it)
                                    disconnectHashes,
                                    std::vector<uint256>())) {  // connect blocks unknown
            // A write that failed leaves its record marked active; close that
            // one. A held record, or the record of a DisconnectToHeight that is
            // between batches with cs_main released, is the reason for the
            // refusal and must stay (see CloseRecordOfRefusedBegin).
            CloseRecordOfRefusedBegin();
            std::cerr << "[DisconnectToHeight] Failed to write reorg WAL - refusing to "
                      << "disconnect; nothing was changed" << std::endl;
            return -1;
        }
        // A failed phase write refuses the disconnect as a failed begin does:
        // nothing has been disconnected, and the record is closed.
        if (!EnterReorgWALDisconnectPhase()) {
            return -1;
        }
    }

    while (pindexTip && pindexTip->nHeight > targetHeight) {
        int batchCount = 0;

        while (pindexTip && pindexTip->nHeight > targetHeight &&
               (batchSize == 0 || batchCount < batchSize)) {

            if (!DisconnectTip(pindexTip, false /* force_skip_utxo */)) {
                std::cerr << "[DisconnectToHeight] DisconnectTip failed at height "
                          << pindexTip->nHeight << std::endl;
                // Blocks above this one may already be disconnected while the
                // pointer on disk still names an older tip. Aborting the record
                // here left that torn state with no record at all; the exit
                // writes the pointer for the tip the UTXO set holds and then
                // completes the record, or holds it when the write fails. The
                // failure is still reported (-1): the callers fail-stop on it.
                SettleDisconnectToHeightExit(db, totalDisconnected);
                return -1;
            }

            // Move tip to previous block
            pindexTip = pindexTip->pprev;
            m_cachedHeight.store(pindexTip ? pindexTip->nHeight : -1, std::memory_order_release);
            totalDisconnected++;
            batchCount++;
        }

        // Persist progress after each batch. A write that fails is not an exit
        // by itself: the record begun above covers the loop, and every exit
        // below writes the tip again and settles the record.
        if (pindexTip) {
            if (!WriteBestBlockForRollbackStop(pindexTip->GetBlockHash(), &db)) {
                std::cerr << "[DisconnectToHeight] WARNING: could not persist the best-block pointer at height "
                          << pindexTip->nHeight << "; the reorg WAL record stays open" << std::endl;
            }
        }
        if (m_reorgWAL) {
            m_reorgWAL->UpdateDisconnectProgress(static_cast<uint32_t>(totalDisconnected));
        }

        // Release lock between batches to let RPC/P2P threads make progress
        if (batchSize > 0 && pindexTip && pindexTip->nHeight > targetHeight) {
            lock.unlock();
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            lock.lock();
        }

        if (totalDisconnected % 100 == 0 || totalDisconnected == remaining) {
            std::cout << "[DisconnectToHeight] Progress: " << totalDisconnected << "/"
                      << remaining << " blocks disconnected" << std::endl;
        }
    }

    // Final exit. The last batch ended with a pointer write; when it landed the
    // record is completed, when it did not the write is tried again (once) and
    // the record is completed if that lands and HELD if it does not. It used to
    // be completed either way, leaving the pointer behind the UTXO set with no
    // record. The disconnect itself succeeded, so its count is still returned;
    // the next successful best-block write releases a held record.
    // (WAL: the connect phase is handled by normal IBD.)
    SettleDisconnectToHeightExit(db, totalDisconnected);

    return totalDisconnected;
}

std::vector<uint256> CChainState::GetBlocksAtHeight(int height) const {
    // CRITICAL-1 FIX: Acquire lock before accessing shared state
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    std::vector<uint256> result;

    for (const auto& pair : mapBlockIndex) {
        if (pair.second->nHeight == height) {
            result.push_back(pair.first);
        }
    }

    // P5-LOW FIX: Return without std::move to allow RVO
    return result;
}

// Block explorer: Find all chain tips (blocks with no children)
std::vector<CChainState::ChainTip> CChainState::GetChainTips() const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // Perf fix 2026-07-12: serve from cache when nothing has changed since
    // the last call. Callers (explorer RPC polling) hammer this far more
    // often than mapBlockIndex actually mutates, and recomputing did a full
    // double-scan of mapBlockIndex (44% of CPU on DilV/NYC at 161K+ blocks).
    if (!m_chainTipsCacheDirty) {
        return m_chainTipsCache;
    }

    std::vector<ChainTip> tips;
    if (!pindexTip) {
        m_chainTipsCache = tips;
        m_chainTipsCacheDirty = false;
        return tips;
    }

    // Build set of blocks that have children (i.e., are referenced as pprev)
    std::set<const CBlockIndex*> hasChildren;
    for (const auto& pair : mapBlockIndex) {
        if (pair.second->pprev) {
            hasChildren.insert(pair.second->pprev);
        }
    }

    // Any block NOT in hasChildren set is a tip.
    // Skip tips more than 100 blocks behind active tip — on VDF chains,
    // same-height competing blocks create many short-lived forks that
    // accumulate in mapBlockIndex and never get extended.
    const int tipPruneDepth = 100;
    const int minTipHeight = pindexTip->nHeight - tipPruneDepth;

    for (const auto& pair : mapBlockIndex) {
        const CBlockIndex* pindex = pair.second.get();
        if (hasChildren.count(pindex) == 0) {
            // Skip deeply stale tips (except the active tip)
            if (pindex != pindexTip && pindex->nHeight < minTipHeight)
                continue;

            ChainTip tip;
            tip.height = pindex->nHeight;
            tip.hash = pair.first;
            tip.chain_work = pindex->nChainWork;  // Phase 5 PR5.2.A

            // Determine status and branch length.
            // Phase 5 PR5.2.A (Finding F3): expanded from 2 to 5 status values
            // to match the frozen ChainTipInfo::Status enum.
            if (pindex == pindexTip) {
                tip.status = "active";
                tip.branchlen = 0;
            } else {
                // Find fork point with main chain.
                const CBlockIndex* pWalk = pindex;
                int branchlen = 0;
                // Walk back to find where this tip diverges from main chain.
                // A block is on the main chain if walking from tip backwards reaches it.
                while (pWalk && pWalk->nHeight > 0) {
                    bool onMainChain = false;
                    if (pWalk->nHeight <= pindexTip->nHeight) {
                        const CBlockIndex* pMain = pindexTip;
                        while (pMain && pMain->nHeight > pWalk->nHeight) {
                            pMain = pMain->pprev;
                        }
                        if (pMain && pMain->GetBlockHash() == pWalk->GetBlockHash()) {
                            onMainChain = true;
                        }
                    }
                    if (onMainChain) break;
                    branchlen++;
                    pWalk = pWalk->pprev;
                }
                tip.branchlen = branchlen;

                // Status precedence: invalid > valid-fork (full block) >
                // valid-headers (headers only) > unknown.
                if (pindex->IsInvalid()) {
                    tip.status = "invalid";
                } else {
                    const uint32_t validLevel = pindex->nStatus & CBlockIndex::BLOCK_VALID_MASK;
                    if (validLevel >= CBlockIndex::BLOCK_VALID_TRANSACTIONS) {
                        tip.status = "valid-fork";
                    } else if (validLevel >= CBlockIndex::BLOCK_VALID_HEADER) {
                        tip.status = "valid-headers";
                    } else {
                        tip.status = "unknown";
                    }
                }
            }

            tips.push_back(tip);
        }
    }

    // Sort by height descending (active tip first)
    std::sort(tips.begin(), tips.end(), [](const ChainTip& a, const ChainTip& b) {
        if (a.status == "active") return true;
        if (b.status == "active") return false;
        return a.height > b.height;
    });

    m_chainTipsCache = tips;
    m_chainTipsCacheDirty = false;
    return tips;
}

// RACE CONDITION FIX: Thread-safe chain snapshot for fork detection
std::vector<std::pair<int, uint256>> CChainState::GetChainSnapshot(int maxBlocks, int minHeight) const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    std::vector<std::pair<int, uint256>> result;
    result.reserve(std::min(maxBlocks, pindexTip ? pindexTip->nHeight + 1 : 0));

    CBlockIndex* pindex = pindexTip;
    int count = 0;

    while (pindex && pindex->nHeight >= minHeight && count < maxBlocks) {
        result.push_back({pindex->nHeight, pindex->GetBlockHash()});
        pindex = pindex->pprev;
        count++;
    }

    return result;
}

// CRITICAL-1 FIX: Thread-safe accessor methods moved from inline to .cpp

CBlockIndex* CChainState::GetTip() const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    if (pindexTip != nullptr) NoteIndexPointerResolved(m_globalEpoch.load(std::memory_order_acquire));
    return pindexTip;
}

std::vector<ActiveChainHeader> CChainState::GetActiveChainHeaders() const {
    // P2P-16 F2. ONE cs_main hold; the pointers never escape it.
    std::vector<ActiveChainHeader> out;

    std::lock_guard<std::recursive_mutex> lock(cs_main);
    if (!pindexTip) return out;

    out.reserve(static_cast<size_t>(pindexTip->nHeight) + 1);
    for (const CBlockIndex* p = pindexTip; p != nullptr; p = p->pprev) {
        ActiveChainHeader e;
        e.hash   = p->GetBlockHash();
        e.header = p->header;
        e.height = p->nHeight;
        out.push_back(std::move(e));
    }
    // Walked tip-down; BulkLoadHeaders needs parents first.
    std::reverse(out.begin(), out.end());
    return out;
}

// P2P-16 / external review r3 G4. Counts entries to the locator resolver - the
// only function on this path that walks pprev under cs_main. It exists so a test
// can assert a NEGATIVE that is otherwise invisible: that a header batch
// rejected on size or emptiness never reaches the walk at all. Without an
// instrument, "the cheap checks run first" is a claim about source order, not
// about behaviour, and moving them back would break nothing observable.
static std::atomic<uint64_t> g_resolveLocatorHashesCalls{0};
namespace chaintest {
uint64_t ResolveLocatorHashesCallCount() { return g_resolveLocatorHashesCalls.load(std::memory_order_relaxed); }
}  // namespace chaintest

std::vector<uint256> CChainState::ResolveLocatorHashes(int headersHeight,
                                                       std::vector<int> (*pattern)(int),
                                                       std::vector<int>& heightsOut,
                                                       int& tipHeightOut) const {
    g_resolveLocatorHashesCalls.fetch_add(1, std::memory_order_relaxed);
    heightsOut.clear();
    std::vector<uint256> out;

    // COMPLEXITY, corrected — my previous comment here was FALSE and it mattered.
    //
    // It claimed "O(log n) per height ... uses the pskip skip-list". pskip is
    // INERT: both CBlockIndex constructors null it, the copy-ctor copies that
    // nullptr, and no BuildSkip exists anywhere in the tree - see the eviction
    // note beside EvictLowestWorkLeafNotPinned, which says the same. (Symbols,
    // not line numbers: the previous version of this comment cited
    // block_index.cpp:14/:32/:57, and line numbers in a safety comment go stale
    // silently while the comment keeps reading as if it had been checked.)
    // CBlockIndex::GetAncestor therefore falls back to a LINEAR pprev walk every
    // time. Calling it once per scheduled height would be up to 64 independent
    // O(n) walks — and, because this function holds cs_main for all of them, it
    // would move work INTO the lock that the code it replaced did outside it.
    // At DilV's ~250k height that is millions of pointer chases per locator, on
    // a path an inbound peer can drive.
    //
    // So: ONE descending walk. The schedule is sorted descending, and heights are
    // picked off as the walk passes them — O(tip) pointer hops total for the
    // whole locator instead of O(64 * tip), with the lock held for one pass.
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // Distinguish "no tip at all" from "tip is genesis": a chain at height 0 is
    // a real chain and must still yield its genesis entry (external review F3).
    if (!pindexTip) { tipHeightOut = -1; return out; }
    tipHeightOut = pindexTip->nHeight;
    if (pattern == nullptr) return out;

    std::vector<int> wanted;
    for (int h : pattern(std::max(tipHeightOut, headersHeight))) {
        if (h >= 0 && h <= tipHeightOut) wanted.push_back(h);
    }
    if (wanted.empty()) return out;

    std::sort(wanted.begin(), wanted.end(), std::greater<int>());
    wanted.erase(std::unique(wanted.begin(), wanted.end()), wanted.end());

    const CBlockIndex* walk = pindexTip;
    for (int h : wanted) {
        while (walk && walk->nHeight > h) walk = walk->pprev;
        if (!walk) break;                       // chain shorter than advertised
        heightsOut.push_back(h);
        out.push_back(walk->nHeight == h ? walk->GetBlockHash() : uint256());
    }
    return out;
}

std::vector<ActivatedAncestor> CChainState::GetActivatedAncestors(const uint256& startHash, int maxDepth) const {
    std::vector<ActivatedAncestor> out;
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    auto it = mapBlockIndex.find(startHash);
    const CBlockIndex* p = (it == mapBlockIndex.end()) ? nullptr : it->second.get();
    while (p != nullptr && static_cast<int>(out.size()) < maxDepth) {
        ActivatedAncestor a;
        a.hash = p->GetBlockHash();
        a.header = p->header;
        a.height = p->nHeight;
        a.chainWork = p->nChainWork;
        out.push_back(std::move(a));
        p = p->pprev;
    }
    return out;
}

std::vector<uint256> CChainState::GetAncestorHashes(const std::vector<int>& heights,
                                                    int* tipHeightOut) const {
    // P2P-16. The whole point is that the walk happens INSIDE this lock and only
    // copies leave it. Do not be tempted to return the CBlockIndex*s "for
    // efficiency" — that reintroduces exactly the use-after-free this replaces.
    std::vector<uint256> out;
    out.reserve(heights.size());

    std::lock_guard<std::recursive_mutex> lock(cs_main);
    // The tip height leaves under the SAME acquisition as the hashes, so the
    // caller can pair them coherently. Reading the height separately (even from
    // the lock-free cached accessor) lets the tip move between the two reads and
    // silently pairs a height with hashes from a different chain state.
    if (tipHeightOut) *tipHeightOut = pindexTip ? pindexTip->nHeight : 0;
    for (int h : heights) {
        uint256 hash;  // null by default = "not on the best chain at that height"
        if (pindexTip && h >= 0 && h <= pindexTip->nHeight) {
            if (const CBlockIndex* p = pindexTip->GetAncestor(h)) {
                hash = p->GetBlockHash();
            }
        }
        out.push_back(hash);
    }
    return out;
}

// ============================================================================
// Magnet v1a (fork-resistance): canonical node-health signal.
// OBSERVABILITY ONLY — pure read + report. No fork-choice / reorg / validation
// / mining behavior is touched here. See chain.h IsOnCanonical() doc.
// ============================================================================

std::string CChainState::OffCanonicalReason() const {
    // v1a signals ONE precise off-canonical condition: a depth-rejection
    // chain-rebuild. A pending rebuild caused by DepthRejection means a
    // strictly-better chain exists beyond MAX_REORG_DEPTH that the node
    // cannot auto-switch to — i.e. the node is genuinely stuck behind a
    // better chain. Lock-free acquire-load pair (FlagChainRebuild stores the
    // reason with release semantics BEFORE the flag).
    //
    // A prior draft also emitted a "work-drift" signal whenever the heaviest
    // entry in m_setBlockIndexCandidates out-worked the active tip. That was
    // dropped (red-team MED-1): its only *unique* cases are false-positives.
    // A within-reorg-cap heavier chain is auto-adopted by ActivateBestChain
    // (nothing to detect); a beyond-cap heavier chain already surfaces here as
    // depth-rejection; and a checkpoint/depth-*rejected* heavier fork is the
    // node behaving CORRECTLY — but on restart RecomputeCandidates re-adds that
    // rejected leaf to m_setBlockIndexCandidates, so the old predicate fired on
    // a healthy on-canonical node → cry-wolf monitor.py alerts. Genuine drift
    // detection (distinct from depth-rejection) is a v2 item (F7 anchored-root).
    // v4.6 fold (A/HIGH-2, 2026-08-15: wire it for real): the
    // off-canonical LATCH also drives the signal. The legacy activation path
    // rejects a too-deep reorg WITHOUT flagging a rebuild (no auto-recovery
    // there — that behavioral parity is a separate decision), so before this
    // the signal could only ever fire behind the default-OFF useNewPath gate:
    // green-by-construction, and monitoring read it as health. The latch is
    // set by LogOffCanonicalTransition at BOTH paths' depth-rejection sites
    // and cleared by ClearChainRebuildFlag on recovery, so it IS the
    // episode marker.
    if (m_off_canonical_logged.load(std::memory_order_acquire)) {
        return "depth-rejection";
    }
    if (m_chain_needs_rebuild.load(std::memory_order_acquire) &&
        m_chain_rebuild_reason.load(std::memory_order_acquire) ==
            ChainRebuildReason::DepthRejection) {
        return "depth-rejection";
    }

    return "";  // on-canonical
}

bool CChainState::IsOnCanonical() const {
    return OffCanonicalReason().empty();
}

void CChainState::LogOffCanonicalTransition(const std::string& reason,
                                            int64_t best_known_ht) const {
    // Edge-trigger: only emit on the on→off-canonical transition. The
    // latch is cleared when the node returns on-canonical (see
    // ClearChainRebuildFlag), so a later re-entry logs again.
    bool expected = false;
    if (!m_off_canonical_logged.compare_exchange_strong(
            expected, true,
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return;  // already logged this off-canonical episode
    }

    // Test-observable emit counter (increment ONLY on the winning transition,
    // so a broken latch — double-log or missing re-arm — is detectable by the
    // unit test). Observability-only; production never reads it.
    m_off_canonical_emit_count.fetch_add(1, std::memory_order_acq_rel);

    const int local_tip_height = m_cachedHeight.load(std::memory_order_acquire);

    // ONE greppable structured ERROR line. Includes the reason, local tip
    // height, and best-known height when available (< 0 → "unknown").
    // Built with std::string concatenation (no <sstream> needed here).
    const std::string msg =
        "[Magnet] OFF-CANONICAL: node is not on the best-known chain (reason=" +
        (reason.empty() ? std::string("unknown") : reason) +
        " local_tip_height=" + std::to_string(local_tip_height) +
        " best_known_height=" +
        (best_known_ht >= 0 ? std::to_string(best_known_ht)
                            : std::string("unknown")) +
        ")";

    // Route through the structured logger at ERROR level. Call the CLogger
    // method DIRECTLY rather than via the LogPrintConsensus/LogError macros:
    // those token-paste `LVL_##level`, and on Windows the <windows.h> `ERROR`
    // macro (=0) pre-expands the `ERROR` argument to `0`, yielding `LVL_0`.
    // Calling LogPrintFormat with the enum value sidesteps the macro entirely.
    CLogger::GetInstance().LogPrintFormat(
        LogCategory::CONSENSUS, LogLevel::LVL_ERROR, "%s", msg.c_str());
}

void CChainState::SetTip(CBlockIndex* pindex) {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    
    // Consensus invariant: If tip is set, it must exist in mapBlockIndex
    if (pindex != nullptr) {
        uint256 tipHash = pindex->GetBlockHash();
        ConsensusInvariant(mapBlockIndex.count(tipHash) > 0);
        
        // Consensus invariant: Tip height must be >= 0
        ConsensusInvariant(pindex->nHeight >= 0);
    }
    
    pindexTip = pindex;
    // Perf fix 2026-07-12: which entry is "active" in GetChainTips() is
    // derived entirely from pindexTip, independent of any mapBlockIndex
    // membership change.
    m_chainTipsCacheDirty = true;
    // BUG #74 FIX: Update atomic cached height for lock-free reads
    m_cachedHeight.store(pindex ? pindex->nHeight : -1, std::memory_order_release);
    
    // Invariant: Cached height must match tip height
    if (pindex != nullptr) {
        Invariant(m_cachedHeight.load(std::memory_order_acquire) == pindex->nHeight);
    }
}

int CChainState::GetHeight() const {
    // BUG #74 FIX: Lock-free read of cached height
    // This prevents RPC calls from blocking on cs_main during block processing
    // The atomic is updated atomically whenever pindexTip changes
    return m_cachedHeight.load(std::memory_order_acquire);
}

uint256 CChainState::GetChainWork() const {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    return pindexTip ? pindexTip->nChainWork : uint256();
}

// Bug #40 fix: Callback registration and notification

void CChainState::RegisterTipUpdateCallback(TipUpdateCallback callback) {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    m_tipCallbacks.push_back(callback);
}

void CChainState::NotifyTipUpdate(const CBlockIndex* pindex) {
    // NOTE: Caller must already hold cs_main lock.
    // Every call site runs inside ActivateBestChain, which owns the guard and
    // declares the one TipNotifyDrain (census, W fold round 4): its legacy
    // Cases 2, 2.5 (success and rewind) and 3 directly; the new-path dispatch,
    // directly and inside ActivateBestChainStep (whose only caller is
    // ActivateBestChain); and
    // StopRollbackAtConsistentTip, whose only callers are ActivateBestChain's
    // three rollback-stop arms. Ten call sites at CASE25-P (the earlier count of seven
    // had drifted); grep "NotifyTipUpdate(" to re-count.
    //
    // P2P-14/15: this SNAPSHOTS and returns. It does not invoke callbacks —
    // invoking them here is what created the cs_main → cs_headers edge that
    // closes the deadlock cycle (docs/p2p14-lock-inversion/). The pointer is
    // dereferenced HERE, under the lock, and never leaves this function.

    if (pindex == nullptr) {
        return;
    }

    m_pendingTipNotifications.push_back(
        PendingTipNotification{pindex->header, pindex->GetBlockHash()});

    // UNDRAINED-QUEUE CANARY.
    //
    // Every NotifyTipUpdate call site (the ten counted above) is inside
    // ActivateBestChain, which declares the one TipNotifyDrain. So the queue is
    // bounded by the notifications of a single activation — a handful — and is
    // emptied before that function returns.
    //
    // The failure this guards is a FUTURE one: someone adds a call site
    // in a scope with no TipNotifyDrain. That notification would be queued and
    // never fired, so a tip update would be silently dropped and the queue
    // would grow without bound. Both halves of that are invisible — no crash,
    // no failing test, just a consumer that stops being told about new tips.
    //
    // Growth is the observable symptom, so watch it rather than trusting the
    // structure to stay as it is. This is a loud log, not an assert: dropping
    // a node in production over a bookkeeping leak would be a worse failure
    // than the leak.
    constexpr size_t kPendingTipNotificationWarnThreshold = 64;
    if (m_pendingTipNotifications.size() > kPendingTipNotificationWarnThreshold) {
        std::cerr << "[Chain] WARNING: " << m_pendingTipNotifications.size()
                  << " undrained tip notifications. A NotifyTipUpdate call site is "
                     "almost certainly queueing in a scope with no TipNotifyDrain "
                     "— tip updates are being silently dropped. See P2P-14/15."
                  << std::endl;
    }
}

void CChainState::DrainTipNotifications() {
    // Fires the snapshots taken by NotifyTipUpdate, with cs_main NOT held.
    // See the header for why "the guard ended" genuinely means "the mutex is
    // free" here, and for the two facts that would invalidate it.

    std::vector<PendingTipNotification> toFire;
    std::vector<TipUpdateCallback> callbacks;
    {
        // Brief re-acquisition to move the queue out. Both the queue AND the
        // callback vector are copied under the lock: RegisterTipUpdateCallback
        // mutates m_tipCallbacks under cs_main, so iterating it unlocked would
        // be a data race — the exact class of defect this change exists to fix.
        std::lock_guard<std::recursive_mutex> lock(cs_main);
        if (m_pendingTipNotifications.empty()) {
            return;
        }
        toFire.swap(m_pendingTipNotifications);
        callbacks = m_tipCallbacks;
    }

    // cs_main is released. Consumers may now take their own locks (cs_headers)
    // without inverting against it.
    //
    // Ordering: notifications fire in the order they were queued, and the queue
    // is only appended under cs_main, so per-activation order is preserved.
    for (const auto& notification : toFire) {
        for (size_t i = 0; i < callbacks.size(); ++i) {
            try {
                callbacks[i](notification.header, notification.hash);
            } catch (const std::exception& e) {
                std::cerr << "[Chain] ERROR: Tip callback " << i << " threw exception: " << e.what() << std::endl;
                // Continue executing other callbacks even if one fails
            } catch (...) {
                std::cerr << "[Chain] ERROR: Tip callback " << i << " threw unknown exception" << std::endl;
                // Continue executing other callbacks even if one fails
            }
        }
    }
}

// BUG #56 FIX: Block connect/disconnect callback registration

void CChainState::RegisterBlockConnectCallback(BlockConnectCallback callback) {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    m_blockConnectCallbacks.push_back(callback);
}

void CChainState::RegisterBlockDisconnectCallback(BlockDisconnectCallback callback) {
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    m_blockDisconnectCallbacks.push_back(callback);
}

void CChainState::RegisterPendingBlockHashProvider(PendingBlockHashProvider provider) {
    // PR #129 MEDIUM-2: single provider (the async validation queue). Holding
    // cs_main while assigning keeps it consistent with eviction's read under the
    // same lock.
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    m_pendingBlockHashProvider = std::move(provider);
}

// ============================================================================
// v4.0.19: Persistent UndoBlock failure tracking
// ============================================================================
// Mirrors the BUG #277 UTXO-failure pattern but for the disconnect path. When
// DisconnectTip's UndoBlock returns false repeatedly on the SAME block hash,
// the chain is stuck — the node cannot reorg forward without manual recovery.
// At kPersistentUndoFailureThreshold, sets m_chain_needs_rebuild so the IBD
// coordinator can write the auto_rebuild marker and trigger graceful shutdown.

void CChainState::RecordUndoFailure(const uint256& blockHash, int height) {
    int failures;
    {
        std::lock_guard<std::mutex> lock(m_undo_failure_mutex);
        if (blockHash == m_last_undo_failure_hash) {
            failures = ++m_consecutive_undo_failures;
        } else {
            // Different block hash — reset to 1 (this is the first failure on this hash).
            // Persistent failures only count when on the SAME block; a sequence of failures
            // on different blocks is a different failure mode.
            m_last_undo_failure_hash = blockHash;
            m_consecutive_undo_failures.store(1);
            failures = 1;
        }
    }

    std::cerr << "[Chain] UndoBlock failure #" << failures << " at height " << height
              << " hash=" << blockHash.GetHex().substr(0, 16) << "..."
              << " (threshold=" << kPersistentUndoFailureThreshold << ")" << std::endl;

    if (failures >= kPersistentUndoFailureThreshold) {
        std::cerr << "[CRITICAL] DisconnectTip: persistent UndoBlock failure"
                  << " hash=" << blockHash.GetHex()
                  << " height=" << height
                  << " consecutive=" << failures
                  << ". Triggering auto_rebuild." << std::endl;
        // v4.3.3 F16: BUG #277 persistent UndoBlock failure → UndoFailure cause.
        // CON-11: LOCAL fault -> fail-stop, never a wipe. See HaltActivation.
        HaltActivation("persistent UndoBlock failure (undo data missing or unreadable)", pindexTip ? pindexTip->nHeight : -1);
    }
}

void CChainState::ResetUndoFailureCounter() {
    std::lock_guard<std::mutex> lock(m_undo_failure_mutex);
    m_consecutive_undo_failures.store(0);
    m_last_undo_failure_hash = uint256();  // default-constructed = zeroed (no SetNull on this type)
}

void CChainState::ClearChainRebuildFlag() {
    m_chain_needs_rebuild.store(false);
    // v4.3.3 F17 (Layer-3 round 3 INFO-2): setter symmetry. The reason
    // was set by FlagChainRebuild; on clear, reset to default UndoFailure
    // so a future fire that hits a default-only site (i.e., one of the
    // legacy `m_chain_needs_rebuild.store(true)` sites that hasn't been
    // converted to FlagChainRebuild) doesn't read back a stale prior
    // reason. No active caller relies on this today; defensive symmetry.
    m_chain_rebuild_reason.store(ChainRebuildReason::UndoFailure,
                                  std::memory_order_release);
    // Magnet v1a (OBSERVABILITY ONLY): re-arm the off-canonical edge-trigger
    // so that if the node later re-enters the off-canonical state, the single
    // structured ERROR line is emitted again. Clearing the rebuild flag is the
    // node returning on-canonical (recovery initiated), so the latch resets.
    m_off_canonical_logged.store(false, std::memory_order_release);
    ResetUndoFailureCounter();
}

uint256 CChainState::GetLastUndoFailureHash() const {
    std::lock_guard<std::mutex> lock(m_undo_failure_mutex);
    return m_last_undo_failure_hash;
}

// ============================================================================
// v4.0.19: VerifyRecentUndoIntegrity — Fix B startup-time integrity check
// ============================================================================
// Walks back from the current tip up to probeDepth blocks, confirming each
// block has a corresponding undo_<hash> entry in the UTXO LevelDB. Used at
// startup to detect the missing-undo-data state BEFORE reorg attempts begin.
// On detection, the caller writes auto_rebuild and exits, instead of letting
// the node loop forever like NYC + LDN did 2026-04-25.
//
// v4.4: thin delegator. Routes through CUTXOSet::VerifyUndoDataInRange so all
// integrity-check call sites (this legacy 100-block-probe API + the new
// rolling-window startup walk + the periodic monitor) share one canonical
// pprev-walk + SHA3-checksum implementation. The legacy two-output failure
// shape (uint256 + int) is preserved for backwards-compatibility with any
// remaining callers; the v4.4 startup integration in dilv-node.cpp +
// dilithion-node.cpp uses the richer UndoIntegrityFailure shape directly.
// Marked deprecated; cleanup pass scheduled for v4.5.

bool CChainState::VerifyRecentUndoIntegrity(int probeDepth,
                                            uint256& outMissingHash,
                                            int& outMissingHeight) const {
    if (pUTXOSet == nullptr) {
        // No UTXO set wired — nothing to verify against. Treat as pass.
        return true;
    }

    std::lock_guard<std::recursive_mutex> lock(cs_main);

    if (pindexTip == nullptr || probeDepth <= 0) {
        return true;  // Empty chain or zero depth — nothing to check.
    }

    const int tipHeight = pindexTip->nHeight;
    // Genesis is exempt from the walk (matching v4.0.19 semantic): probeDepth=N
    // probes the most recent N non-genesis blocks. We translate that to
    // [tipHeight - probeDepth + 1, tipHeight] but clamp the lower bound to 1
    // so genesis itself (height 0) is never queried.
    const int fromHeight = std::max(1, tipHeight - probeDepth + 1);
    const int toHeight = tipHeight;

    UndoIntegrityFailure failure;
    if (pUTXOSet->VerifyUndoDataInRange(pindexTip, fromHeight, toHeight, failure)) {
        return true;
    }

    // Map v4.4 failure shape onto the legacy two-output API.
    outMissingHash = failure.blockHash;
    outMissingHeight = failure.height;
    return false;
}

// ============================================================================
// v4.4 Block 6: ChainstateIntegrityMonitor support
// ============================================================================

std::vector<std::pair<int, uint256>>
CChainState::SnapshotIntegrityWindow(int windowBlocks) const {
    std::vector<std::pair<int, uint256>> snapshot;
    if (windowBlocks <= 0) return snapshot;

    std::lock_guard<std::recursive_mutex> lock(cs_main);
    if (pindexTip == nullptr) return snapshot;

    // Reserve up-front so we don't realloc inside the lock-held walk.
    snapshot.reserve(static_cast<size_t>(windowBlocks));

    CBlockIndex* pwalker = pindexTip;
    int collected = 0;
    while (pwalker != nullptr && collected < windowBlocks) {
        // Genesis-exempt: stop walking past height 1 (matching the legacy
        // VerifyRecentUndoIntegrity semantic). pprev == nullptr is the
        // pre-genesis sentinel; height 0 is genesis.
        if (pwalker->pprev == nullptr) {
            break;
        }
        snapshot.emplace_back(pwalker->nHeight, pwalker->GetBlockHash());
        ++collected;
        pwalker = pwalker->pprev;
    }
    return snapshot;
}

bool CChainState::RevalidateUnderCsMain(
    int height,
    const uint256& expectedHash,
    const std::function<void()>& onConfirmedCorruption) const
{
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // Inverse Adversarial trap 2A: query a FRESH active tip, NOT a captured
    // CBlockIndex* from snapshot time.
    CBlockIndex* freshTip = pindexTip;
    if (freshTip == nullptr) {
        // No active chain — can't revalidate. Treat as orphan-skip.
        return false;
    }

    // Walk the fresh tip back via pprev to the failure height.
    CBlockIndex* pwalker = freshTip;
    while (pwalker != nullptr && pwalker->nHeight > height) {
        pwalker = pwalker->pprev;
    }

    const bool stillOnActiveChain =
        (pwalker != nullptr) &&
        (pwalker->nHeight == height) &&
        (pwalker->GetBlockHash() == expectedHash);

    if (!stillOnActiveChain) {
        // Block at the failure height is no longer on the active chain (or
        // a reorg replaced it with a different hash). UndoBlock at
        // utxo_set.cpp:881-882 deletes the disconnected block's undo entry,
        // which is what the periodic walk picked up. Not corruption.
        return false;
    }

    // Genuine corruption — block is still on active chain but its undo
    // entry is missing/corrupt. Run the caller-supplied marker-write
    // callback WHILE STILL holding cs_main (Inverse Adversarial trap 2B —
    // marker write must happen under the same lock acquisition as the
    // revalidation decision; releasing and re-acquiring opens a window
    // where another reorg invalidates the decision).
    onConfirmedCorruption();
    return true;
}

// ============================================================================
// Phase 5: chain-selection helpers — PR5.1 scaffold (assert(false) bodies).
// ============================================================================
//
// These methods are declared in chain.h and consumed by ChainSelectorAdapter
// in src/consensus/port/chain_selector_impl.cpp. Real bodies land in PR5.3.
// PR5.1 ships the scaffold so the type system + linker are exercised
// end-to-end and the interface contract can be unit-tested for trivial
// getters (GetActiveTip, GetActiveHeight, etc.) before the algorithm goes in.

// ============================================================================
// Phase 5 Day 3 AM (PR5.3 algorithm core): real impls for the helpers
// declared in chain.h. Mirrors upstream Bitcoin Core's validation.cpp:
//   * IsBlockACandidateForActivation — eligibility predicate
//   * RecomputeCandidates           — full O(N) rebuild of the candidate set
//   * MarkBlockAsFailed             — set BLOCK_FAILED_VALID + propagate
//                                     BLOCK_FAILED_CHILD to descendants
//   * MarkBlockAsValid              — mirror: clear failure flags
//   * FindMostWorkChainImpl         — pop max-work leaf, skip invalid ancestry
//
// ActivateBestChainStep + InvalidateBlockImpl + ReconsiderBlockImpl are
// Day 3 PM (more interconnected with WAL + DisconnectTip calls).
// ============================================================================

bool CChainState::IsBlockACandidateForActivation(CBlockIndex* pindex) const
{
    if (!pindex) return false;
    if (pindex->IsInvalid()) return false;
    const uint32_t validLevel = pindex->nStatus & CBlockIndex::BLOCK_VALID_MASK;
    // Need at least full block validation to be activatable. Pre-validation
    // BLOCK_VALID_HEADER entries (PR5.3 prerequisite) are NOT candidates —
    // they live in mapBlockIndex for fork visibility, not for activation.
    return validLevel >= CBlockIndex::BLOCK_VALID_TRANSACTIONS;
}

void CChainState::RecomputeCandidates()
{
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // Build set of blocks that have at least one child (i.e., NOT a leaf).
    std::set<const CBlockIndex*> hasChildren;
    for (const auto& kv : mapBlockIndex) {
        if (kv.second->pprev) {
            hasChildren.insert(kv.second->pprev);
        }
    }

    m_setBlockIndexCandidates.clear();
    for (const auto& kv : mapBlockIndex) {
        CBlockIndex* p = kv.second.get();
        if (hasChildren.count(p) > 0) continue;  // not a leaf
        if (!IsBlockACandidateForActivation(p)) continue;
        m_setBlockIndexCandidates.insert(p);
    }
}

void CChainState::PruneBlockIndexCandidates()
{
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // v4.3.3 F6 (audit modality 2 HIGH-5): mirror upstream Bitcoin Core
    // validation.cpp:3164-3173. After a successful tip activation, any
    // candidate with strictly less work than the new tip can never be
    // selected (FindMostWorkChainImpl returns the heaviest), so erase it
    // to bound memory and avoid re-walking it on every header receipt.
    //
    // Do NOT erase the active tip itself — it stays in the set so the
    // next ActivateBestChain call's "no better candidate" path returns
    // the tip cleanly (FindMostWorkChainImpl returns pindexTip and the
    // outer loop short-circuits via pindexMostWork == pindexTip).
    if (!pindexTip) return;
    for (auto it = m_setBlockIndexCandidates.begin();
         it != m_setBlockIndexCandidates.end(); ) {
        CBlockIndex* p = *it;
        if (p != pindexTip &&
            ChainWorkGreaterThan(pindexTip->nChainWork, p->nChainWork)) {
            it = m_setBlockIndexCandidates.erase(it);
        } else {
            ++it;
        }
    }
}

void CChainState::MarkBlockAsFailed(CBlockIndex* pindex)
{
    if (!pindex) return;
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // Perf fix 2026-07-12: flips nStatus on already-indexed entries below,
    // outside AddBlockIndex's dirty-flag hook.
    m_chainTipsCacheDirty = true;

    pindex->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;

    // Propagate BLOCK_FAILED_CHILD to all descendants. Worklist-style
    // walk over mapBlockIndex; iterates until no new descendants are
    // added. O(N * D) where D = depth — for mainnet (~50k) the bound is
    // small and this only runs on operator-triggered InvalidateBlock or
    // ConnectTip failure, not on every header.
    std::set<CBlockIndex*> failed{pindex};
    bool changed = true;
    while (changed) {
        changed = false;
        for (const auto& kv : mapBlockIndex) {
            CBlockIndex* p = kv.second.get();
            if (failed.count(p) > 0) continue;
            if (!p->pprev) continue;
            if (failed.count(p->pprev) > 0) {
                p->nStatus |= CBlockIndex::BLOCK_FAILED_CHILD;
                failed.insert(p);
                changed = true;
            }
        }
    }

    // Any failed block must NOT remain a candidate.
    for (CBlockIndex* f : failed) {
        m_setBlockIndexCandidates.erase(f);
    }
}

bool CChainState::MarkBlockAsValid(CBlockIndex* pindex)
{
    if (!pindex) return true;
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // Perf fix 2026-07-12: flips nStatus on already-indexed entries below,
    // outside AddBlockIndex's dirty-flag hook.
    m_chainTipsCacheDirty = true;

    // The clear is computed in memory FIRST, recording every changed
    // record (target first, then descendants in walk order) with its prior
    // status, then persisted as ONE batched, synced write (the equivalent of
    // Core's WriteBatchSync over the dirty block indexes).
    //
    // Contract: on false, memory is unchanged. Disk is unchanged, OR (when
    // leveldb reports a failure after the log append) the WHOLE batch may be
    // recovered at restart; never a partial batch. Memory is never laxer than
    // disk either way. (The ClearStampOfRemovedBytes caller keeps its target
    // owed on false; MarkBlockAsValid does not own the owed set.)
    //
    // Exception safety (R1 LB-1): each entry is recorded in `before` and
    // `records` BEFORE its nStatus is mutated, and the walk plus the batch
    // write run under one catch that restores every recorded status and
    // rethrows. An exception (bad_alloc in an emplace, a throw out of the
    // write) during the clear-and-persist step therefore never leaves memory
    // laxer than disk. This covers that step only: RecomputeCandidates() below
    // runs after the commit and is not covered.
    std::vector<std::pair<uint256, const CBlockIndex*>> records;
    std::vector<std::pair<CBlockIndex*, uint32_t>> before;

    try {
        // Clear failure flags on the target.
        const uint32_t targetStatusBefore = pindex->nStatus;
        if ((targetStatusBefore & ~CBlockIndex::BLOCK_FAILED_MASK) != targetStatusBefore) {
            before.emplace_back(pindex, targetStatusBefore);
            records.emplace_back(pindex->GetBlockHash(), pindex);
            pindex->nStatus &= ~CBlockIndex::BLOCK_FAILED_MASK;
        }

        // Clear BLOCK_FAILED_CHILD on descendants. NOTE: BLOCK_FAILED_VALID on
        // a descendant stays — that flag means the descendant ITSELF failed
        // validation independently, not that an ancestor did. Reconsider only
        // unblocks the ancestry-implied failure.
        //
        // Phase 5 BLOCKER 2 fix (red-team audit 2026-04-26): an
        // independently-FAILED_VALID descendant must act as a BARRIER for
        // further propagation. Its OWN descendants may legitimately be
        // BLOCK_FAILED_CHILD because of the independently-failed sub-tree
        // root, NOT because of the originally-reconsidered ancestor. If we
        // propagated "reconsidered" through the still-invalid descendant
        // we'd incorrectly clear FAILED_CHILD on grandchildren that should
        // stay marked.
        std::set<CBlockIndex*> reconsidered{pindex};
        bool changed = true;
        while (changed) {
            changed = false;
            for (const auto& kv : mapBlockIndex) {
                CBlockIndex* p = kv.second.get();
                if (reconsidered.count(p) > 0) continue;
                if (!p->pprev) continue;
                if (reconsidered.count(p->pprev) > 0) {
                    const uint32_t statusBefore = p->nStatus;
                    if ((statusBefore & ~CBlockIndex::BLOCK_FAILED_CHILD) != statusBefore) {
                        before.emplace_back(p, statusBefore);
                        records.emplace_back(p->GetBlockHash(), p);
                        p->nStatus &= ~CBlockIndex::BLOCK_FAILED_CHILD;
                    }
                    // Only propagate "reconsidered" if this descendant is no
                    // longer invalid after clearing FAILED_CHILD. An
                    // independently-failed descendant blocks the walk so its
                    // own sub-tree retains its inherited-failure flags.
                    if (!p->IsInvalid()) {
                        reconsidered.insert(p);
                        changed = true;
                    }
                }
            }
        }

        // pdb == nullptr: no DB attached, nothing to persist; returns true.
        if (pdb != nullptr && !records.empty()) {
            bool written;
#ifdef DILITHION_TEST_HOOKS
            if (m_testBlockIndexWriteVeto && !m_testBlockIndexWriteVeto(records))
                written = false;
            else
#endif
                written = pdb->WriteBlockIndexBatch(records);
            if (!written) {
                for (const auto& b : before) b.first->nStatus = b.second;
                // Best-effort diagnostics: GetHex allocates and stream ops can
                // throw; that must not turn the designed `return false` into an
                // exception (the caller's owed-retry would be skipped).
                try {
                    for (const auto& r : records) {
                        std::cerr << "[Chain] CRITICAL: could not persist the cleared failure flags of block "
                                  << r.first.GetHex()
                                  << "; memory is restored to the failure flags, and on disk the batch either did not"
                                     " apply or applies whole at restart (never partially)" << std::endl;
                    }
                } catch (...) {}
                return false;
            }
        }
    } catch (...) {
        for (const auto& b : before) b.first->nStatus = b.second;
        // Best-effort diagnostic AFTER the restore: it can itself throw (GetHex
        // allocates) and must not replace the original exception.
        try {
            std::cerr << "[Chain] CRITICAL: exception while clearing failure flags (block "
                      << pindex->GetBlockHash().GetHex()
                      << "); every status restored in memory, nothing cleared; rethrowing" << std::endl;
        } catch (...) {}
        throw;
    }

    // Candidate set must be rebuilt — newly-eligible leaves may now qualify.
    // This runs AFTER the commit. An exception here leaves memory == disk
    // (cleared and persisted) with the tips cache dirty; restoration is
    // deliberately not attempted because the commit is durable.
    RecomputeCandidates();
    return true;
}

CBlockIndex* CChainState::FindMostWorkChainImpl()
{
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    // Pop the max-work leaf and walk its ancestry. If any ancestor is
    // invalid (BLOCK_FAILED_VALID/CHILD), mark the leaf itself
    // BLOCK_FAILED_CHILD, drop it from candidates, and retry. Mirrors
    // upstream `Chainstate::FindMostWorkChain`.
    //
    // v4.3.3 F5 (audit modality 1 I3 / modality 2 HIGH-1): also check
    // BLOCK_HAVE_DATA on every intermediate ancestor. Pre-fix the walk
    // only checked IsInvalid() — header-only ancestors (BLOCK_VALID_HEADER
    // with no BLOCK_HAVE_DATA, no BLOCK_FAILED_*) silently passed and the
    // candidate was returned to ActivateBestChainStep, which then attempted
    // the reorg and failed mid-connect on the missing data block (canary 3
    // LDN 2026-05-04). Upstream Bitcoin Core enforces this exact gate at
    // validation.cpp:3128-3157.
    //
    // Stop conditions for the walk:
    //   * pancestor == nullptr     — walked off the start of mapBlockIndex; leaf is fine
    //   * pancestor == pindexTip   — reached the active tip (have data by construction)
    //   * pancestor->IsOnMainChain() — reached an ancestor of the active tip
    //   * pancestor->nHeight == 0  — genesis (no parent; always materialized at startup)
    //
    // Failure handling differs from invalid-ancestor:
    //   * Invalid ancestor → MarkBlockAsFailed equivalent (set BLOCK_FAILED_CHILD on leaf,
    //     erase from candidates). The block is permanently disqualified.
    //   * Missing-data ancestor → erase from candidates ONLY. Do NOT mark FAILED_CHILD
    //     because the missing data may still arrive via P2P, at which point the leaf
    //     should become re-eligible. Mirrors upstream's "drop, don't fail" behavior.
    while (!m_setBlockIndexCandidates.empty()) {
        auto it = m_setBlockIndexCandidates.begin();
        CBlockIndex* pindexNew = *it;

        // Walk ancestry looking for any invalid OR missing-data ancestor.
        // The IsInvalid() check applies to the full chain INCLUSIVE of
        // pindexNew (a leaf marked FAILED_VALID must not be returned).
        // The BLOCK_HAVE_DATA check applies to INTERMEDIATES only —
        // pindexNew itself is gated upstream by IsBlockACandidateForActivation
        // and (post-F1) the predicate's literal-level semantics.
        bool fInvalidAncestor = false;
        bool fMissingData = false;
        for (CBlockIndex* pancestor = pindexNew; pancestor; pancestor = pancestor->pprev) {
            if (pancestor->IsInvalid()) {
                fInvalidAncestor = true;
                break;
            }
            // Stop walking once we reach the active chain — those blocks
            // are guaranteed to have data on disk by construction.
            if (pancestor == pindexTip) break;
            if (pancestor->IsOnMainChain()) break;
            // Genesis exemption: nHeight==0 has no parent block content
            // requirement we care about for a reorg plan (genesis is
            // materialized at startup, not via ConnectTip).
            if (pancestor->nHeight == 0) break;
            // F5 gate: every INTERMEDIATE (i.e., not the leaf itself) must
            // have BLOCK_HAVE_DATA. Skip the leaf — pindexNew's data
            // requirement is enforced by F3's pre-validation pass at
            // ActivateBestChainStep entry, which reads every block in the
            // disconnect+connect plan including the leaf.
            //
            // INVARIANT ASSUMPTION (Cursor pre-impl S4, 2026-05-04): F5's
            // intermediates-only design relies on F3 actually running and
            // catching a missing-data leaf. F3 in ActivateBestChainStep is
            // gated on `pdb != nullptr` (or, in DILITHION_TEST_HOOKS builds
            // only, a set m_testReadBlockOverride). In production
            // pdb is always non-null (constructed at node startup before
            // any reorg can happen), so the invariant holds. In test
            // scaffolds where neither pdb nor a test override is wired,
            // F3 is skipped and a missing-data leaf could slip through.
            // Tests that exercise FindMostWorkChainImpl directly with such
            // a state must either provide pdb/override OR explicitly add
            // BLOCK_HAVE_DATA to the leaf they synthesize.
            if (pancestor != pindexNew &&
                !(pancestor->nStatus & CBlockIndex::BLOCK_HAVE_DATA)) {
                fMissingData = true;
                break;
            }
        }

        if (!fInvalidAncestor && !fMissingData) {
            return pindexNew;
        }

        if (fInvalidAncestor) {
            // Mark this leaf as BLOCK_FAILED_CHILD (unless it's already
            // BLOCK_FAILED_VALID itself) and drop it from candidates. Retry
            // with the next-best candidate.
            if (!pindexNew->IsInvalid()) {
                pindexNew->nStatus |= CBlockIndex::BLOCK_FAILED_CHILD;
                // Perf fix 2026-07-12: mutates an
                // already-indexed leaf's status directly. Currently only
                // reached via ActivateBestChain (already dirty at its top),
                // but FindMostWorkChainImpl is also exposed standalone
                // through ChainSelectorAdapter — flag here too so a future
                // direct caller can't serve a stale "invalid" tip status.
                m_chainTipsCacheDirty = true;
            }
            m_setBlockIndexCandidates.erase(it);
        } else {
            // fMissingData: drop without marking failed — data may still
            // arrive. RecomputeCandidates after a successful disk-write
            // re-adds the leaf. Mirrors upstream validation.cpp:3142-3155.
            m_setBlockIndexCandidates.erase(it);
        }
    }

    return nullptr;
}

// ============================================================================
// Phase 5 Day 3 PM: ActivateBestChainStep + InvalidateBlockImpl +
// ReconsiderBlockImpl.
// ============================================================================
//
// ActivateBestChainStep mirrors upstream Bitcoin Core's atomic reorg pattern:
//   1. Find common ancestor (FindFork)
//   2. WAL: BeginReorg, EnterDisconnectPhase
//   3. Disconnect-loop: walk pindexTip back to fork, DisconnectTip each
//   4. WAL: EnterConnectPhase
//   5. Connect-loop: walk fork forward to pindexMostWork, ConnectTip each
//      (CASE25-P fold 1: a block on the chain the ActivateBestChain call
//      started from is connected with skipValidation=true, as the legacy
//      re-apply does; every other block is fully validated)
//   6. WAL: CompleteReorg on success / AbortReorg on any failure
//
// Failure handling:
//   * DisconnectTip failure → AbortReorg, return false (hard failure)
//   * ConnectTip JUDGED the block (it is stamped BLOCK_FAILED_VALID)
//                          → MarkBlockAsFailed(p), set fInvalidFound=true,
//                            AbortReorg, return TRUE, whether or not blocks
//                            were disconnected first (CASE25-P). The caller
//                            retries with FindMostWorkChain — the failed leaf
//                            has been removed from candidates by
//                            MarkBlockAsFailed, and the chain that was
//                            unwound for it is still a candidate, so the best
//                            valid chain is selected again (Bitcoin Core's
//                            shape). The tip is consistent at return: it is
//                            rewound and persisted after every step.
//   * ConnectTip failed WITHOUT judging the block (a statement about this
//     node, CON-11)        → nothing marked, AbortReorg; return false if
//                            disconnects were committed (the caller stops at
//                            the consistent tip), TRUE with fInvalidFound
//                            false otherwise (the caller stops, no spin).
//   * Block-load failure   → AbortReorg, return false (hard failure)
//   * Replacement proof gate declines before any disconnect (a plan whose new
//     tip replaces the tip in the VDF distribution): REJECT is a verdict
//     (stamped, fInvalidFound=true, return TRUE); STATE_UNAVAILABLE is not
//     (recorded for re-activation, return TRUE with fInvalidFound false).
//     Nothing was disconnected either way.
//
// WAL call-site mapping (per plan §5.3 — re-verified Day 3 PM 2026-04-26):
//   * BeginReorg                   — line ~ActivateBestChainStep entry
//   * EnterDisconnectPhase         — before disconnect loop
//   * UpdateDisconnectProgress     — after each successful DisconnectTip
//   * EnterConnectPhase            — between disconnect and connect phases
//   * UpdateConnectProgress        — after each successful ConnectTip
//   * CompleteReorg                — only on full success
//   * AbortReorg                   — every failure return path

bool CChainState::ActivateBestChainStep(CBlockIndex* pindexMostWork,
                                        std::shared_ptr<const CBlock> pblock_optional,
                                        bool& fInvalidFound,
                                        const CBlockIndex* pindexStartingTip)
{
    std::lock_guard<std::recursive_mutex> lock(cs_main);
    fInvalidFound = false;

    if (!pindexMostWork) return false;
    if (pindexMostWork == pindexTip) return true;  // already there — no-op success

    // Perf fix 2026-07-12: this reorg step reassigns pindexTip and can flip
    // nStatus directly; runs once per activation step, not per RPC poll.
    m_chainTipsCacheDirty = true;

    // 1) Common ancestor.
    CBlockIndex* pindexFork = pindexTip ? FindFork(pindexTip, pindexMostWork) : nullptr;
    // For genesis activation, pindexTip is null — pindexFork stays null and
    // disconnect list is empty; connect list walks pindexMostWork all the way back.

    // 1.5) v4.3.3 F4 (audit modality 1 I2 / modality 2 MEDIUM-6): reorg depth
    // cap on the port path. Mirrors the legacy cap using the single-source
    // Consensus::MAX_REORG_DEPTH (consensus/params.h) — no literal copy here.
    //
    // Pre-fix, the port path's ActivateBestChainStep had no depth check —
    // canary 3 attempted a 441-block reorg unconstrained. The legacy cap
    // would have hard-rejected it.
    //
    // Genesis exemption: when pindexTip is null we are activating from a
    // fresh datadir / genesis-only state; the connect list legitimately
    // walks back to genesis and depth equals pindexMostWork->nHeight. No
    // reorg is happening (nothing to disconnect), so the cap is bypassed.
    //
    // v4.3.3 F8 (Layer-3 HIGH-2 + state-replay S3): on rejection, DROP the
    // candidate from m_setBlockIndexCandidates WITHOUT MarkBlockAsFailed.
    // The pre-F8 implementation called MarkBlockAsFailed(pindexMostWork)
    // which propagates BLOCK_FAILED_CHILD to all descendants — permanently
    // poisoning the canonical chain when a node restored from a >100-block-
    // stale snapshot. Depth ≠ invalid; the candidate is on a longer chain
    // we simply cannot safely reach in-process. Mirrors F5's "drop, don't
    // fail" semantics.
    //
    // S3 follow-on: depth-rejection is operationally a "we cannot catch up
    // in-process" condition. Set m_chain_needs_rebuild so the v4.3.2-M1
    // main-loop helper (Dilithion::MaybeTriggerChainRebuild) observes the
    // flag and writes the auto_rebuild marker via the user-respecting
    // config.datadir — wrapper restart triggers wipe-and-IBD recovery.
    // We DELIBERATELY do not call WriteAutoRebuildMarker directly here
    // because chain.cpp doesn't have config.datadir in scope; reusing the
    // M1 helper's plumbing is the only path that respects --datadir=PATH
    // (the H1 defect Layer-3 caught on v4.3.2-M1).
    if (pindexTip != nullptr && pindexFork != nullptr) {
        // Single source of truth: Consensus::MAX_REORG_DEPTH (consensus/params.h).
        const int64_t reorg_cap = static_cast<int64_t>(Consensus::MAX_REORG_DEPTH);
        const int64_t reorg_depth =
            static_cast<int64_t>(pindexTip->nHeight) -
            static_cast<int64_t>(pindexFork->nHeight);
        if (reorg_depth > reorg_cap) {
            std::cerr << "[Chain] ActivateBestChainStep: reorg depth " << reorg_depth
                      << " exceeds MAX_REORG_DEPTH=" << reorg_cap
                      << " (tip h=" << pindexTip->nHeight
                      << ", fork h=" << pindexFork->nHeight
                      << "). Dropping candidate (NOT marking failed); flagging "
                      << "rebuild for wrapper-driven recovery." << std::endl;
            // F8 HIGH-2 fix: erase, don't MarkBlockAsFailed.
            m_setBlockIndexCandidates.erase(pindexMostWork);
            // F8 / S3 follow-on (F11 enriched): surface m_chain_needs_rebuild
            // with the cause = DepthRejection so the M1 main-loop helper can
            // emit a non-misleading [CRITICAL] banner ("reorg depth exceeded
            // — bootstrap stale" instead of the legacy "Persistent UndoBlock
            // failure" text). Atomic order in FlagChainRebuild guarantees
            // any observer of m_chain_needs_rebuild=true via acquire-load
            // also sees DepthRejection as the cause.
            FlagChainRebuild(ChainRebuildReason::DepthRejection);
            // Magnet v1a (OBSERVABILITY ONLY): the node now knows a strictly-
            // better chain exists beyond MAX_REORG_DEPTH but cannot auto-switch
            // — the canonical "I am off the best chain" transition. Emit ONE
            // greppable structured ERROR line (edge-triggered; latch prevents
            // per-block spam). best-known height = the heaviest rejected
            // candidate's height (pindexMostWork). This is a pure log call: it
            // changes no consensus/reorg/mining behavior and mutates only the
            // observability latch.
            LogOffCanonicalTransition(
                "depth-rejection",
                pindexMostWork != nullptr
                    ? static_cast<int64_t>(pindexMostWork->nHeight)
                    : -1);
            return false;
        }
    }

    // 2) Build disconnect list (pindexTip ... pindexFork-exclusive).
    std::vector<CBlockIndex*> disconnect;
    for (CBlockIndex* p = pindexTip; p && p != pindexFork; p = p->pprev) {
        disconnect.push_back(p);
    }

    // 3) Build connect list (pindexFork-exclusive ... pindexMostWork), then
    //    reverse so we connect from oldest to newest.
    std::vector<CBlockIndex*> connect;
    for (CBlockIndex* p = pindexMostWork; p && p != pindexFork; p = p->pprev) {
        connect.push_back(p);
    }
    std::reverse(connect.begin(), connect.end());

    // 3.5) v4.3.3 F3 (audit modality 1 I1 / modality 2 HIGH-1): pre-validate
    // every disconnect+connect block is readable BEFORE mutating chainstate.
    // Mirrors legacy Case 3 pattern at chain.cpp:874-910 (CRITICAL-C002).
    //
    // Pre-fix, the port path read blocks lazily inside the connect loop
    // (line ~2620 below) — by the time a missing-block ReadBlock failed,
    // the disconnect loop had already committed N tip rewinds and persisted
    // them via WriteBestBlock. The chain emerged truncated and required
    // operator-consent rebuild via auto_rebuild marker (canary 3, LDN
    // 2026-05-04 09:58:30: 441 disconnects committed, then ReadBlock failed
    // at the connect-list head).
    //
    // CLEAN FAIL semantics: return false with NO m_chain_needs_rebuild and
    // NO chainstate mutation. The candidate stays in the set but cannot be
    // activated until its data lands; F5's per-ancestor data gate will drop
    // it from the candidate set on the next FindMostWorkChainImpl call if
    // the missing block doesn't show up.
    //
    // Test-override symmetry (DILITHION_TEST_HOOKS builds only):
    // m_testReadBlockOverride is consulted with the same per-block precedence
    // as the connect loop below. Caller's optional shared_ptr
    // (pblock_optional) covers exactly one block and MUST be the last connect
    // entry (pindexMostWork) — that block's data is in-hand by construction,
    // so we skip the readability check for it.
    bool havePreValidationSource = (pdb != nullptr);
#ifdef DILITHION_TEST_HOOKS
    if (m_testReadBlockOverride) havePreValidationSource = true;
#endif
    if (havePreValidationSource) {
        CBlock blockCheck;
        for (CBlockIndex* p : disconnect) {
            bool ok = false;
#ifdef DILITHION_TEST_HOOKS
            if (m_testReadBlockOverride) {
                ok = m_testReadBlockOverride(p->GetBlockHash(), blockCheck);
            } else
#endif
            {
                ok = pdb->ReadBlock(p->GetBlockHash(), blockCheck);
            }
            if (!ok) {
                std::cerr << "[Chain] ActivateBestChainStep: PRE-VALIDATION failed for "
                          << "disconnect block " << p->GetBlockHash().GetHex().substr(0, 16)
                          << "... at h=" << p->nHeight << ". Aborting reorg cleanly." << std::endl;
                // Clean abort: no WAL begin, no chainstate mutation, no
                // m_chain_needs_rebuild. Caller / outer loop retries.
                //
                // CASE25-P (M1, arm 1): bytes the reorg needs cannot be read.
                // Where the window rules run this is the same condition as a
                // missing fact, so it takes the same repair: the re-fetch is
                // queued and the target is re-activated when the bytes arrive,
                // exactly as the legacy reorg does at its pre-validation. It
                // is also how the re-selection of the old chain after a judged
                // failure records an old chain whose bytes went missing.
                NoteVDFBytesUnreadableForReorg(p, pindexMostWork);
                return false;
            }
        }
        for (CBlockIndex* p : connect) {
            // Caller's in-hand block is guaranteed-readable by construction.
            if (pblock_optional && pblock_optional->GetHash() == p->GetBlockHash()) continue;
            bool ok = false;
#ifdef DILITHION_TEST_HOOKS
            if (m_testReadBlockOverride) {
                ok = m_testReadBlockOverride(p->GetBlockHash(), blockCheck);
            } else
#endif
            {
                ok = pdb->ReadBlock(p->GetBlockHash(), blockCheck);
            }
            if (!ok) {
                std::cerr << "[Chain] ActivateBestChainStep: PRE-VALIDATION failed for "
                          << "connect block " << p->GetBlockHash().GetHex().substr(0, 16)
                          << "... at h=" << p->nHeight << ". Aborting reorg cleanly." << std::endl;
                // Clean abort. Same semantics as above (M1, arm 1).
                NoteVDFBytesUnreadableForReorg(p, pindexMostWork);
                return false;
            }
        }
    }

    // 3.6) CASE25-P: the proof gate BEFORE any disconnect, for a plan whose new
    // tip replaces the active tip in the VDF distribution: a VDF block at the
    // tip's height with the same chain work (a sibling, or the tip of an
    // equal-work side branch; legacy Case 2.5 and Case 3b). The selector's
    // lottery ordering puts the lower vdfOutput first, and a candidate that
    // only copies an honest block and lowers vdfOutput carries a proof that no
    // longer verifies; until here that was found by ConnectTip only AFTER the
    // valid tip was disconnected. The gate is the proof check ConnectTip itself
    // applies (ConnectPathCheckVDF), run once on the leaf:
    //  - REJECT: a verdict on the block. The gate stamps it BLOCK_FAILED_VALID
    //    and persists it; MarkBlockAsFailed then drops it (and any descendant)
    //    from the candidate set and sets fInvalidFound, so the caller selects
    //    again. The gate persists the stamp and MarkBlockAsFailed only repeats
    //    the in-memory status bit, so nothing is stamped twice. Nothing was
    //    disconnected: the tip is untouched.
    //  - STATE_UNAVAILABLE: a statement about this node. Nothing is stamped;
    //    the candidate is recorded for re-activation (as the legacy sites do)
    //    and the step declines (fInvalidFound stays false, so the caller stops
    //    with the tip unchanged).
    // Only the leaf is gated, as at legacy Case 3b: a bad ancestor on a side
    // branch is judged by ConnectTip and recovered by the judged-failure path
    // below. The port path never calls ShouldReplaceVDFTip (its one caller is
    // legacy Case 2.5), so there is no earlier stamp to rely on or to repeat.
    if (pindexTip != nullptr && !disconnect.empty() && Dilithion::g_chainParams != nullptr &&
        pindexMostWork->nHeight >= Dilithion::g_chainParams->vdfLotteryActivationHeight &&
        pindexMostWork->nHeight == pindexTip->nHeight &&
        pindexMostWork->nVersion >= 4 && pindexTip->nVersion >= 4 &&
        !pindexMostWork->header.vdfOutput.IsNull() && !pindexTip->header.vdfOutput.IsNull() &&
        !ChainWorkGreaterThan(pindexMostWork->nChainWork, pindexTip->nChainWork) &&
        !ChainWorkGreaterThan(pindexTip->nChainWork, pindexMostWork->nChainWork)) {
        CBlock leafLocal;
        const CBlock* leaf = nullptr;
        if (pblock_optional && pblock_optional->GetHash() == pindexMostWork->GetBlockHash()) {
            leaf = pblock_optional.get();
        } else {
            bool read = false;
#ifdef DILITHION_TEST_HOOKS
            if (m_testReadBlockOverride) {
                read = m_testReadBlockOverride(pindexMostWork->GetBlockHash(), leafLocal);
            } else
#endif
            if (pdb != nullptr) {
                read = pdb->ReadBlock(pindexMostWork->GetBlockHash(), leafLocal);
            }
            if (read) leaf = &leafLocal;
        }
        // No bytes to judge (the pre-validation above had no source to read
        // from): nothing to gate on, and ConnectTip would fail the same way.
        if (leaf != nullptr) {
            std::string gateErr;
            bool gateUnavailable = false;
            if (!VDFReplacementProofGate(pindexMostWork, *leaf, gateErr, &gateUnavailable)) {
                if (gateUnavailable) {
                    NoteVDFFactRefusedTarget(pindexMostWork);
                    std::cerr << "[Chain] ActivateBestChainStep: replacement candidate at height "
                              << pindexMostWork->nHeight << " declined BEFORE any disconnect: the "
                              << "proof rule cannot be evaluated on this node (" << gateErr
                              << "). Not a verdict: nothing stamped, tip unchanged; recorded for "
                              << "re-activation." << std::endl;
                    return true;
                }
                std::cerr << "[Chain] ActivateBestChainStep: replacement candidate at height "
                          << pindexMostWork->nHeight << " refused BEFORE any disconnect (" << gateErr
                          << "). Tip unchanged." << std::endl;
                MarkBlockAsFailed(pindexMostWork);
                fInvalidFound = true;
                return true;
            }
        }
    }

    // 4) WAL: BeginReorg with the full plan.
    if (m_reorgWAL) {
        std::vector<uint256> disconnectHashes;
        disconnectHashes.reserve(disconnect.size());
        for (CBlockIndex* p : disconnect) disconnectHashes.push_back(p->GetBlockHash());

        std::vector<uint256> connectHashes;
        connectHashes.reserve(connect.size());
        for (CBlockIndex* p : connect) connectHashes.push_back(p->GetBlockHash());

        const uint256 forkHash = pindexFork ? pindexFork->GetBlockHash() : uint256();
        const uint256 oldTipHash = pindexTip ? pindexTip->GetBlockHash() : uint256();
        const uint256 newTipHash = pindexMostWork->GetBlockHash();

        // A record held from a failed pointer write is released first, as at the
        // legacy entry and DisconnectToHeight: the release writes the pointer of
        // pindexTip (the block the UTXO set holds) and only a pointer that landed
        // deletes the record. If it cannot be released, BeginReorg below refuses
        // and the held record stays (see CloseRecordOfRefusedBegin); before this,
        // a record held by a DisconnectToHeight refused every port step until the
        // next DisconnectToHeight or a restart.
        ReleaseHeldReorgWAL();
        if (!m_reorgWAL->BeginReorg(forkHash, oldTipHash, newTipHash,
                                    disconnectHashes, connectHashes)) {
            // A write that failed leaves its record marked active; close that
            // one. A held record, or one open for another operation, must stay.
            // Same rule as the legacy reorg and DisconnectToHeight.
            CloseRecordOfRefusedBegin();
            return false;
        }
        // A failed phase write refuses the step as a failed begin does: nothing
        // has been disconnected, and the record is closed.
        if (!EnterReorgWALDisconnectPhase()) {
            return false;
        }
    }

    // 5) Disconnect loop.
    // Track whether ANY disconnect succeeded — if yes, the chain has been
    // mutated mid-step and a recovery path is required on subsequent
    // failure (red-team audit BLOCKER #1, 2026-04-26).
    bool any_disconnect_committed = false;
    uint32_t disconnectedCount = 0;
    for (CBlockIndex* p : disconnect) {
        if (!DisconnectTip(p, /*force_skip_utxo=*/false)) {
            std::cerr << "[Chain] ActivateBestChainStep: DisconnectTip failed at height "
                      << p->nHeight << std::endl;
            if (m_reorgWAL) m_reorgWAL->AbortReorg();
            // BLOCKER #1 fix (red-team audit 2026-04-26): if any prior
            // disconnect succeeded, in-memory tip + on-disk UTXO have
            // already mutated. We cannot cleanly recover without
            // re-applying the disconnected blocks, which Patch B used to
            // do. Without Patch B, the safe failure mode is to surface
            // m_chain_needs_rebuild so IBDCoordinator writes the
            // auto_rebuild marker; wrapper wipes datadir + resyncs.
            //
            // Even on FIRST-disconnect failure, DisconnectTip may have
            // partially mutated UTXO/LevelDB before failing internally —
            // safer to flag rebuild unconditionally.
            std::cerr << "[CRITICAL] DisconnectTip failure mid-reorg — "
                      << (any_disconnect_committed ? "chain partially rewound. " : "")
                      << "Triggering auto_rebuild." << std::endl;
            // v4.3.3 F16: DisconnectTip mid-reorg → DisconnectTipFailure cause.
            // CON-11: LOCAL fault -> fail-stop, never a wipe. See HaltActivation.
            HaltActivation("DisconnectTip failed mid-reorg", pindexTip ? pindexTip->nHeight : -1);
            return false;
        }
        any_disconnect_committed = true;
        // Rewind tip after each successful disconnect (mirrors legacy
        // Case 3's per-step tip update pattern; keeps pindexTip consistent
        // with what's actually on-chain through the loop).
        pindexTip = p->pprev;
        m_cachedHeight.store(pindexTip ? pindexTip->nHeight : -1,
                             std::memory_order_release);
        // v4.3.1: persist DB best-block on every tip mutation so on-disk
        // state stays aligned with in-memory pindexTip across crash + restart.
        // Without this, a botched-reorg sequence leaves DB pointing at a hash
        // that is no longer the in-memory tip (LDN dual-hash deadlock 2026-05-04).
        // fsync per disconnect step — acceptable: production reorg depth
        // bounded by cooldown rules + per-MIK caps.
        // Test override takes precedence (consistent with legacy tail write
        // semantic at the end of this function); production path requires pdb.
        bool haveBestBlockSink = (pdb != nullptr);
#ifdef DILITHION_TEST_HOOKS
        if (m_testWriteBestBlockOverride) haveBestBlockSink = true;
#endif
        if (pindexTip && haveBestBlockSink) {
            const bool wbb_ok = WriteBestBlockForRollbackStop(pindexTip->GetBlockHash());
            if (!wbb_ok) {
                std::cerr << "[CRITICAL] ActivateBestChainStep: WriteBestBlock "
                          << "failed at disconnect step h=" << pindexTip->nHeight
                          << ". Activation is HALTED and the reorg WAL is KEPT: the pointer "
                          << "names an earlier step while the UTXO set is one block away, so a "
                          << "restart refuses to adopt it and asks for -reindex. Nothing is wiped."
                          << std::endl;
                // The record is HELD, not aborted: aborting it left the pointer at
                // the previous step, the UTXO set one block away and no record, so
                // a restart adopted the stale pointer. The halt keeps this process
                // from advancing; the next successful best-block write (after a
                // restart that gets past the record, or DisconnectToHeight's
                // release) retires the record.
                if (m_reorgWAL) m_reorgWALHeldForBestBlock = true;
                // v4.3.3 F16: WriteBestBlock failure → WriteBestBlockFailure cause.
                // CON-11: LOCAL fault -> fail-stop, never a wipe. See HaltActivation.
                HaltActivation("failed to persist the best-block during a reorg disconnect", pindexTip ? pindexTip->nHeight : -1);
                return false;
            }
        }
        ++disconnectedCount;
        if (m_reorgWAL) m_reorgWAL->UpdateDisconnectProgress(disconnectedCount);
    }

    // 6) WAL: enter connect phase.
    if (m_reorgWAL) m_reorgWAL->EnterConnectPhase();

    // 7) Connect loop.
    uint32_t connectedCount = 0;
    for (CBlockIndex* p : connect) {
        // Choose the block source: caller's optional shared_ptr if it
        // matches by hash; otherwise read from disk via pdb.
        CBlock localBlock;
        const CBlock* pblock = nullptr;
        if (pblock_optional && pblock_optional->GetHash() == p->GetBlockHash()) {
            pblock = pblock_optional.get();
        }
#ifdef DILITHION_TEST_HOOKS
        else if (m_testReadBlockOverride) {
            // Phase 5 Day 4 V1 TEST-ONLY: serve block from in-memory test map.
            // COMPILED OUT of production chain.o (see chain.h,
            // DILITHION_TEST_HOOKS); production always takes the pdb path.
            if (!m_testReadBlockOverride(p->GetBlockHash(), localBlock)) {
                if (m_reorgWAL) m_reorgWAL->AbortReorg();
                if (any_disconnect_committed) {
                    // BLOCKER #1 fix: disconnects committed; chain truncated.
                    // v4.3.3 F16: ReadBlock failure → ReadBlockFailure cause.
                    // CON-11: LOCAL fault -> fail-stop, never a wipe. See HaltActivation.
                    HaltActivation("failed to read a block from local storage", pindexTip ? pindexTip->nHeight : -1);
                }
                return false;
            }
            pblock = &localBlock;
        }
#endif
        else {
            if (!pdb || !pdb->ReadBlock(p->GetBlockHash(), localBlock)) {
                std::cerr << "[Chain] ActivateBestChainStep: ReadBlock failed for "
                          << p->GetBlockHash().GetHex().substr(0, 16) << "..." << std::endl;
                if (m_reorgWAL) m_reorgWAL->AbortReorg();
                if (any_disconnect_committed) {
                    // BLOCKER #1 fix (red-team audit 2026-04-26): ReadBlock
                    // failure after disconnects committed → chain truncated.
                    // Surface m_chain_needs_rebuild for operator recovery.
                    std::cerr << "[CRITICAL] ReadBlock failed after committing "
                              << disconnectedCount << " disconnect(s). Triggering auto_rebuild."
                              << std::endl;
                    // v4.3.3 F16: ReadBlock failure → ReadBlockFailure cause.
                    // CON-11: LOCAL fault -> fail-stop, never a wipe. See HaltActivation.
                    HaltActivation("failed to read a block from local storage", pindexTip ? pindexTip->nHeight : -1);
                }
                return false;
            }
            pblock = &localBlock;
        }

        // CASE25-P fold 1: a block on the chain this ActivateBestChain call
        // started from (the starting tip or one of its ancestors) was connected
        // and validated before, so it is connected again with
        // skipValidation=true, as the legacy re-apply does (the block was
        // validated when it first connected). The reason is the one documented
        // at ConnectTip's skipValidation note: the identity DB has incomplete
        // undo across a multi-block unwind, so the full MIK / DFMP checks can
        // judge a block they accepted the first time. ConnectTip still runs the
        // proof gate and the window rules, and re-applies the UTXO delta and the
        // undo data. This is what makes "the best valid chain is selected again"
        // safe after a judged failure. Every other block (the new branch, and
        // any third chain) keeps full validation.
        // (GetAncestor returns null above the tip's own height, so a block
        // higher than the starting tip is never on it.)
        const bool reconnectOfStartingChain =
            pindexStartingTip != nullptr &&
            pindexStartingTip->GetAncestor(p->nHeight) == p;
        if (!ConnectTip(p, *pblock, reconnectOfStartingChain)) {
            // ================================================================
            // CON-11: the SAME stamp-conditional rule as the legacy Case-3
            // handler. This path is STRICTLY WIDER than legacy Case-3 and must
            // not be left uncovered: MarkBlockAsFailed propagates
            // BLOCK_FAILED_CHILD to EVERY descendant in mapBlockIndex (not
            // merely the remaining connect list) and erases them all from
            // m_setBlockIndexCandidates. Gating only the legacy site would
            // leave the identical defect fully reachable here.
            // ================================================================
            const bool fGenuineVerdict =
                (p->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;

            if (fGenuineVerdict) {
                std::cerr << "[Chain] ActivateBestChainStep: ConnectTip failed at height "
                          << p->nHeight << " — marking block failed" << std::endl;
                MarkBlockAsFailed(p);
            } else {
                std::cerr << "[Chain] ActivateBestChainStep: ConnectTip failed at height "
                          << p->nHeight << " WITHOUT judging the block — node-state fault, "
                          << "not a verdict. Nothing marked; candidate left intact." << std::endl;
            }

            // fInvalidFound MUST carry the same predicate, and this is
            // load-bearing for TERMINATION, not just for the constraint.
            // The caller's activation loop does `if (fInvalidFound) continue;`
            // and re-selects via FindMostWorkChainImpl(); its own comment says
            // termination relies on the failed leaf having been "marked +
            // dropped". Setting the flag while MarkBlockAsFailed is skipped
            // would leave the leaf both unmarked AND still in
            // m_setBlockIndexCandidates, so the loop would re-select the same
            // leaf and spin — driving m_consecutive_utxo_failures into the
            // one-way rebuild latch. With the flag conditioned, an unstamped
            // failure instead breaks the loop (no committed disconnects) or
            // returns false (committed disconnects); a genuine verdict retries
            // next-best exactly as before.
            //
            // NOT done: an unconditional erase from m_setBlockIndexCandidates.
            // It buys no termination once this flag is conditioned, and
            // dropping an UNJUDGED block from the candidate set is a silent
            // suppression of a possibly-valid fork.
            fInvalidFound = fGenuineVerdict;
            if (m_reorgWAL) m_reorgWAL->AbortReorg();

            // CASE25-P (M1, arm 2): ConnectTip refused for a window-rule fact
            // this node lacks. That is not a verdict (nothing is stamped), so
            // the plan's target is recorded and re-activated when the fact's
            // repair arrives, as every legacy connect site does. ConnectTip
            // resets the flag on entry, so it describes this call only.
            if (!fGenuineVerdict && m_lastConnectVDFFactUnavailable) {
                NoteVDFFactRefusedTarget(pindexMostWork);
            }

            // What the failure leaves behind depends on whether the chain was
            // unwound first. This loop rewinds `pindexTip = p->pprev` and
            // persists the best-block after every successful disconnect and
            // every successful connect, so at this point the chainstate is
            // CONSISTENT whatever happened: at the fork point, or at the last
            // block of the new branch that did connect.
            //
            // CASE25-P, JUDGED: the failed block is a verdict on THAT block
            // (stamped and, with its descendants, dropped from the candidate
            // set by MarkBlockAsFailed above). It says nothing against the
            // chain that was unwound for it: those blocks are on disk, valid,
            // and still candidates (ActivateBestChain keeps the old tip in the
            // set). So this is the shape Bitcoin Core has (ActivateBestChainStep
            // marks the block invalid and RETURNS TRUE; the caller selects the
            // best valid chain again, and reconnects the old chain through the
            // same ConnectTip): no rebuild flag, no tip notification here (the
            // caller tells consumers the final tip once), fInvalidFound is set,
            // return true. If the old chain then cannot be restored, the node
            // stops at the consistent tip it reached and the cause is
            // classified where it arises (M1 / Amendment of 2026-10-31): the
            // rebuild flag fires only when a block that was connected again has
            // no undo record (ActivateBestChain).
            //
            // UNJUDGED (CON-11, unchanged): a statement about THIS NODE. The
            // tip is already rewound and persisted, the disconnected blocks
            // are re-fetchable, a wipe is not a remedy; return false so the
            // caller stops.
            //
            // History: this block used to flag the rebuild for the judged arm
            // on the premise that there was "no way to recover without
            // re-fetching the disconnected blocks (Patch B's job)". For a
            // judged failure that premise is false: the same pre-validation
            // above proved every disconnected block readable, and the old tip
            // is a candidate. The flag turned one bad block on this path into
            // the loss of a correct chain (CASE25).
            //
            // HIGH-2 (red-team on 0c23e17a): this block used to call
            // FlagChainRebuild UNCONDITIONALLY, eleven lines after
            // fGenuineVerdict was computed to gate MarkBlockAsFailed. So the
            // exact input class MEDIUM-6 protects at legacy Case 2.5 — tip
            // disconnected, ConnectTip failed, block NOT judged — still wiped
            // the operator's datadir here. The two sites held OPPOSITE policies
            // for the same physical state. This is the sites-not-the-class shape
            // again; the predicate is reused rather than re-derived.
            if (any_disconnect_committed && !fGenuineVerdict) {
                std::cerr << "[CRITICAL] ConnectTip failed after committing "
                          << disconnectedCount << " disconnect(s) WITHOUT judging the block "
                          << "(height " << p->nHeight << "). This is a statement about THIS "
                          << "NODE — unavailable state, I/O, or database — not evidence the "
                          << "block is invalid. NOT triggering auto_rebuild: the chain is "
                          << "truncated but CONSISTENT (the tip was rewound and persisted on "
                          << "each disconnect above) and the disconnected blocks are "
                          << "re-fetchable, so a datadir wipe is not the remedy (CON-11)."
                          << std::endl;
                // R3c (round-4): same reasoning as the legacy Case 2.5 arm. The
                // disconnect loop above rewound pindexTip per step; this exit
                // returns false without telling any tip consumer, so they keep
                // a tip this node no longer has. Notify BEFORE returning.
                NotifyTipUpdate(pindexTip);
                return false;
            }
            if (any_disconnect_committed) {
                std::cerr << "[Chain] ActivateBestChainStep: ConnectTip JUDGED block "
                          << p->GetBlockHash().GetHex().substr(0, 16) << "... at height "
                          << p->nHeight << " invalid after " << disconnectedCount
                          << " disconnect(s). It is stamped. The chain is CONSISTENT at height "
                          << (pindexTip ? pindexTip->nHeight : -1) << " and nothing is flagged or "
                          << "wiped: the best valid chain is selected again, which re-connects "
                          << "the chain that was unwound if it is still the best." << std::endl;
            }
            // Judged failure (after committed disconnects or not), or an
            // unjudged failure before any disconnect: caller can safely
            // re-enter FindMostWorkChain. (For the unjudged no-disconnect arm
            // fInvalidFound is false, so the caller stops rather than spins.)
            return true;
        }
        // Advance tip after each successful connect.
        pindexTip = p;
        m_cachedHeight.store(p->nHeight, std::memory_order_release);

        // v4.3.3 F10 + F15: anchor the VDF grace-period clock ONLY on
        // first arrival at a height. See MaybeAnchorVdfGrace doc for
        // the legacy-equivalence rationale.
        MaybeAnchorVdfGrace(p);
        // v4.3.1: persist DB best-block on every tip mutation. Same rationale
        // as disconnect-loop write above. With per-step writes, the tail
        // post-loop write below is redundant on success but harmless.
        bool haveBestBlockSink = (pdb != nullptr);
#ifdef DILITHION_TEST_HOOKS
        if (m_testWriteBestBlockOverride) haveBestBlockSink = true;
#endif
        if (pindexTip && haveBestBlockSink) {
            const bool wbb_ok = WriteBestBlockForRollbackStop(pindexTip->GetBlockHash());
            if (!wbb_ok) {
                std::cerr << "[CRITICAL] ActivateBestChainStep: WriteBestBlock "
                          << "failed at connect step h=" << p->nHeight
                          << ". Activation is HALTED and the reorg WAL is KEPT: the pointer "
                          << "names the previous step while the UTXO set holds this block, so a "
                          << "restart refuses to adopt it and asks for -reindex. Nothing is wiped."
                          << std::endl;
                // HELD, not aborted (see the disconnect step above).
                if (m_reorgWAL) m_reorgWALHeldForBestBlock = true;
                // v4.3.3 F16: WriteBestBlock connect-step failure.
                // CON-11: LOCAL fault -> fail-stop, never a wipe. See HaltActivation.
                HaltActivation("failed to persist the best-block during a reorg connect", pindexTip ? pindexTip->nHeight : -1);
                return false;
            }
        }
        ++connectedCount;
        if (m_reorgWAL) m_reorgWAL->UpdateConnectProgress(connectedCount);
        // v4.3.3 F6 (audit modality 2 HIGH-5): prune candidates whose work
        // is strictly less than the new tip. Mirrors upstream Bitcoin Core
        // validation.cpp:3244 calling PruneBlockIndexCandidates() after each
        // successful step. Bounds memory; avoids re-walking stale leaves on
        // every header receipt.
        PruneBlockIndexCandidates();
    }

    // 8) Full reorg success — persist best block to disk.
    // v4.3.1: per-step writes above already persisted the latest tip on each
    // mutation. This tail write is now defense-in-depth (matches legacy
    // Case 2/2.5/3 final-write pattern at chain.cpp:560/614/1112). On
    // success this is a no-op duplicate write of the same hash already on
    // disk; if test override is set we still drive it through the same
    // sink for harness symmetry. Failure here NO LONGER triggers rebuild
    // because the per-step writes above already would have caught any
    // I/O failure mid-loop and aborted with auto_rebuild.
    if (pindexTip) {
        // (Override first, else pdb, and remembered on success: the same sink
        // the per-step writes use. With neither, the write reports false and the
        // step goes on; the settle below then holds the record.)
        (void)WriteBestBlockForRollbackStop(pindexTip->GetBlockHash());
    }
    // Settled against the pointer, as at every other exit: the record is
    // completed when the best-block pointer names the tip the UTXO set holds
    // (every per-step write above lands that, and so does this one), and HELD
    // when it does not (a chainstate with no pointer sink, where no write ever
    // landed). It used to be completed whatever the pointer held.
    SettleReorgWALAtTip(/*walBegun=*/true);
    return true;
}

bool CChainState::InvalidateBlockImpl(const uint256& hash)
{
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    CBlockIndex* pindex = nullptr;
    {
        auto it = mapBlockIndex.find(hash);
        if (it == mapBlockIndex.end()) return false;
        pindex = it->second.get();
    }
    if (!pindex) return false;

    // Mark target + descendants. MarkBlockAsFailed already removes the
    // failed entries from m_setBlockIndexCandidates.
    MarkBlockAsFailed(pindex);

    // Re-add eligible siblings/ancestors as candidates if they are leaves
    // (e.g., a previously-non-leaf entry whose only child just got marked
    // failed becomes a candidate).
    RecomputeCandidates();

    // NOTE: re-selection (calling ActivateBestChain) is the caller's job —
    // the RPC handler triggers it after this returns. Keeps Invalidate
    // mechanically separable from the reorg loop.
    return true;
}

bool CChainState::ReconsiderBlockImpl(const uint256& hash)
{
    std::lock_guard<std::recursive_mutex> lock(cs_main);

    CBlockIndex* pindex = nullptr;
    {
        auto it = mapBlockIndex.find(hash);
        if (it == mapBlockIndex.end()) return false;
        pindex = it->second.get();
    }
    if (!pindex) return false;

    // MarkBlockAsValid clears failure flags and calls RecomputeCandidates
    // internally — newly-eligible leaves are re-added to the candidate set.
    // NOTE: re-selection (calling ActivateBestChain) is the caller's job —
    // see InvalidateBlockImpl. F2: false also means "the clear did not
    // persist" (nothing changed in memory or on disk).
    return MarkBlockAsValid(pindex);
}
