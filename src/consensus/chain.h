// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_CONSENSUS_CHAIN_H
#define DILITHION_CONSENSUS_CHAIN_H

#include <node/block_index.h>
#include <primitives/block.h>
#include <consensus/pow.h>      // Phase 5: ChainWorkGreaterThan for candidate-set comparator
#include <consensus/vdf_window_rules.h>  // DilV chain-derived window-cap rules + facts store
#include <functional>
#include <map>
#include <set>                  // Phase 5: m_setBlockIndexCandidates
#include <vector>
#include <memory>
#include <string>
#include <mutex>
#include <atomic>
#include <chrono>

// Forward declarations
class CBlockchainDB;
class CUTXOSet;
class CReorgWAL;
class CTxMemPool;  // BUG #109 FIX: Mempool for confirmed TX cleanup

/**
 * Phase 5: Comparator for ordering CBlockIndex candidates by chain work.
 *
 * Used by CChainState::m_setBlockIndexCandidates to maintain a strict
 * weak ordering with the heaviest-work block first. Tiebreakers (in order):
 *   1. Strictly greater chain work (ChainWorkGreaterThan)
 *   2. v4.3.3 F9: Lower vdfOutput on equal-work DilV siblings
 *      (consensus-deterministic; matches legacy ShouldReplaceVDFTip)
 *   3. Lower nSequenceId (earlier local insertion order — fallback)
 *   4. Pointer comparison (deterministic within a process)
 *
 * Mirrors upstream Bitcoin Core's `CBlockIndexWorkComparator` in
 * `validation.cpp` v28 PLUS the DilV-specific VDF tiebreak from the
 * legacy path. The selection algorithm pops the front of the set; that
 * block is the candidate-best leaf for the next reorg.
 *
 * v4.3.3 F9 (canary 4 mid-deploy fix, 2026-05-04):
 * Before F9 the comparator only used upstream's tiebreak (chainwork →
 * nSequenceId → pointer). nSequenceId is assigned at AddBlockIndex time
 * by LOCAL processing order, so two nodes that received sibling blocks
 * in different order would assign different nSequenceIds and pick
 * different siblings on equal-chainwork forks. Legacy DilV's
 * ShouldReplaceVDFTip (chain.cpp:226-260) uses pindex->header.vdfOutput
 * (block-intrinsic, consensus-deterministic) — every node agrees on the
 * winner. F9 ports that rule into the comparator BEFORE the nSequenceId
 * fallback so port and legacy paths agree on equal-work sibling
 * selection. NULL-safe for DIL chain (RandomX, no VDF) and for pre-VDF
 * activation DilV blocks: if either vdfOutput is null/zero, comparator
 * falls through to nSequenceId.
 *
 * Note: F9 is only the ORDERING rule. Legacy `ShouldReplaceVDFTip` also
 * has a temporal grace-period gate (m_vdfTipAcceptTime check) that
 * prevents oscillation after a tip is accepted. That's a separate
 * concern handled at activation logic, not at the comparator level.
 *
 * SCOPE NOTE (Cursor v4.3.3 review S8 LOW, 2026-05-04):
 * the F9 vdfOutput tie-break runs whenever chainwork is equal and both
 * vdfOutputs are non-null — it does NOT explicitly gate on "same-height
 * sibling only." In production this is benign because:
 *   * chainwork is the cumulative sum of (1/target) over the chain;
 *     equal chainwork at different heights would require difficulty
 *     asymmetry across the diverging parts of the two chains —
 *     extremely rare on DIL (RandomX+ASERT) and impossible on DilV
 *     (constant-difficulty VDF distribution).
 *   * Even if F9 ordered cross-height candidates "wrongly" by
 *     vdfOutput, the actual REORG decision is gated downstream at
 *     ActivateBestChain by F10's same-height + same-parent + equal-
 *     chainwork check. Cross-height candidates fall through to the
 *     normal chainwork-greater path and reorg correctly.
 * Documented per Cursor's request rather than hardening the comparator
 * itself; an in-comparator height check would add a chain.h dependency
 * on CBlockIndex::nHeight and is unnecessary given the downstream gate.
 */
struct CBlockIndexWorkComparator {
    bool operator()(const CBlockIndex* a, const CBlockIndex* b) const {
        if (ChainWorkGreaterThan(a->nChainWork, b->nChainWork)) return true;
        if (ChainWorkGreaterThan(b->nChainWork, a->nChainWork)) return false;
        // v4.3.3 F9: VDF lowest-output tiebreak. Block-intrinsic and
        // consensus-deterministic. Skipped on null vdfOutput (DIL chain
        // or pre-VDF DilV) so legacy non-VDF behavior is unchanged.
        const uint256& vdfA = a->header.vdfOutput;
        const uint256& vdfB = b->header.vdfOutput;
        if (!vdfA.IsNull() && !vdfB.IsNull()) {
            if (HashLessThan(vdfA, vdfB)) return true;
            if (HashLessThan(vdfB, vdfA)) return false;
        }
        if (a->nSequenceId < b->nSequenceId) return true;
        if (b->nSequenceId < a->nSequenceId) return false;
        // Phase 5 red-team CONCERN fix: raw `a < b` between separately-
        // allocated objects is unspecified in C++17. std::less<T*> is
        // explicitly required to provide a total order across all pointers
        // of the type, regardless of whether they point into the same array.
        return std::less<const CBlockIndex*>{}(a, b);
    }
};

/**
 * Chain State Manager
 * Handles chain reorganization and maintains active chain tip
 */
/**
 * P2P-16 F2: one link of the active chain, by value. Exactly the three fields
 * BulkLoadHeaders reads from a CBlockIndex — hash, header, height — so the
 * pointer never has to leave cs_main.
 */
struct ActiveChainHeader {
    uint256      hash;
    CBlockHeader header;
    int          height = 0;
};

/**
 * An activated block's record read from the block index by value: hash, header, index height and
 * cumulative chainwork. Used to back-fill the header map with the intermediate blocks of a reorg.
 */
struct ActivatedAncestor {
    uint256      hash;
    CBlockHeader header;
    int          height = 0;
    uint256      chainWork;
};

namespace chaintest {
// TEST-ONLY. Number of entries to CChainState::ResolveLocatorHashes since start.
// Used to assert that a rejected header batch never reaches the chain walk.
uint64_t ResolveLocatorHashesCallCount();
}  // namespace chaintest

class CChainState
{
private:
    // HIGH-C001 FIX: Use smart pointers for RAII memory management
    // In-memory block index: hash -> unique_ptr<CBlockIndex>
    // This provides O(1) lookup for any block by hash
    // Smart pointers ensure automatic cleanup, preventing memory leaks
    std::map<uint256, std::unique_ptr<CBlockIndex>> mapBlockIndex;

    // ========================================================================
    // EVICTABLE-LEAF SIDE INDEX (PR #129 round 4) — O(log n) victim selection.
    //
    // WHY. The evictor used to rebuild an index-sized in-degree map on EVERY
    // call and then rescan the whole map once PER VICTIM. Measured at a 500,000
    // entry index that is 485 ms of cs_main hold and 43 MB transient against
    // main's 211 ms / 20 MB — 2.31x worse — on a path an attacker reaches by
    // spamming headers to the cap (src/tools/evict_cost_bench.cpp, CON-27).
    //
    // ── THE LEAF LEMMA, which is what makes this cheap and correct ───────────
    // in_degree[X] = number of entries in mapBlockIndex naming X as pprev.
    // X is a LEAF iff in_degree[X] == 0.
    //
    //   A LEAF CAN NEVER BE PINNED TRANSITIVELY.
    //
    // Proof: the pin set is built by walking pprev ANCESTORS of pinned roots.
    // If X were a strict ancestor of any entry E in the map, then the entry one
    // step from X toward E names X as its pprev and is itself in the map, so
    // in_degree[X] >= 1 and X is not a leaf. Contrapositive: a leaf is never a
    // strict ancestor of anything, so no ancestor walk can reach it.
    //
    // Therefore a leaf is pinned ONLY by being DIRECTLY in a pin set, and the
    // four clauses collapse to four direct tests with no walk at all:
    //   (a) active chain    -> X == pindexTip          (any other active-chain
    //                          entry has an active child, so is not a leaf)
    //   (b) candidates      -> m_setBlockIndexCandidates.count(X)
    //   (c) data-not-valid  -> a flag test on X itself (never transitive)
    //   (d) pending         -> pending.count(X->GetBlockHash())  (snapshot taken
    //                          once per call, not per candidate)
    //
    // So selection is: take the lowest-work leaf, apply four O(1)/O(log n)
    // tests, evict or skip. The number skipped is bounded by
    // 1 + (candidate leaves) + (pending), and a candidate costs PoW-bearing
    // block data to create, so it is not an attacker-controlled quantity.
    //
    // ── THE SORT KEY MUST NOT MUTATE IN PLACE ───────────────────────────────
    // Ordering is by (nChainWork, hash). A key that changes while the element
    // sits in a std::set is silent ordering corruption, not a crash — and
    // nChainWork is NOT serialised (it reads back zero from the DB; see
    // lesson_a_default_value_read_back_may_never_have_been_stored), so "it is
    // recomputed later" was a live hazard worth checking rather than assuming.
    //
    // CENSUSED, whole tree, every assignment shape: 10 non-test writers of
    // nChainWork — chain_selector_impl.cpp:412, block_index.cpp (2 ctors, the
    // copy-assign, and BuildChainWork's two arms), the two genesis sites in
    // dilithion-node/dilv-node, and the 8 BuildChainWork() call sites. EVERY ONE
    // writes BEFORE its entry reaches AddBlockIndex — verified per site by
    // locating the AddBlockIndex that follows it. AddBlockIndex's merge branch
    // does NOT write nChainWork; it ConsensusInvariant-ASSERTS the incoming and
    // existing values are equal, which enforces the immutability rather than
    // relying on it. No DB-load path inserts and then recomputes.
    //
    // Conclusion: nChainWork is immutable for the lifetime of an entry's
    // membership in mapBlockIndex, so it is a legal set key. If that ever stops
    // being true, this index must be re-keyed on write or rebuilt after the
    // recompute — it will NOT fail loudly on its own.
    //
    // MAINTENANCE IS FOUR SITES — and this block said "EXACTLY TWO" until two
    // separate reviews found the two it had missed. Both misses were live
    // use-after-frees, and both were missed the same way: the census looked for
    // the two OPERATIONS the author had in mind instead of for every mutation.
    //
    //   MEMBERSHIP  (grep: mapBlockIndex\.(insert|emplace|erase|clear) or [ ])
    //     chain.cpp Cleanup()      clear()  -> clear BOTH structures.
    //                              MISSED FIRST. Freed every node while the leaf
    //                              index kept the pointers; the next insert's
    //                              comparator read freed memory. Not teardown-only
    //                              — it is the corrupted-DB recovery path.
    //     chain.cpp AddBlockIndex  insert   -> LeafIndexOnInsert.
    //     chain.cpp evictor        erase()  -> LeafIndexOnErase.
    //
    //   pprev GRAPH OF A LIVE MEMBER  (grep: ->pprev\s*=)
    //     chain.cpp AddBlockIndex  merge-adopt -> in-degree += 1, parent leaves
    //                              the leaf set. MISSED SECOND. Adoption gives a
    //                              live entry a parent, so that parent stops being
    //                              a leaf; unmaintained, the evictor freed a node
    //                              a surviving child named as pprev — the exact
    //                              interior-node UAF this class exists to close.
    //
    // TREE-WIDE CENSUS: GetBlockIndex returns a NON-CONST
    // CBlockIndex*, so any translation unit can mutate a live member and evade a
    // chain.cpp-scoped census. Checked across all of src/ excluding tests:
    //
    //   `->pprev =`   16 hits. FIFTEEN are on a FRESH index before AddBlockIndex
    //                 (chain_selector_impl:410, block_processing:1094,
    //                 block_validation_queue:749/855, dilithion-node:2735/2824/
    //                 2909/6410/6637, dilv-node:2592/2681/2775/6446, the bench).
    //                 The DB-load sites construct make_unique<CBlockIndex> first —
    //                 verified, not assumed. The SIXTEENTH is chain.cpp:203, the
    //                 adopt arm, which is the one site that touches a live member
    //                 and is now unreachable (see below).
    //   `nChainWork =` 10 hits, ALL before the entry reaches AddBlockIndex; the
    //                 merge arm ASSERTS equality rather than writing. This is what
    //                 makes nChainWork legal as a std::set key.
    //
    //   ⚠️ ONE SHAPE DOES MUTATE A LIVE MEMBER AND IS NOT A MAINTENANCE SITE:
    //   `pblockIndex->pprev->pnext = ...` (dilithion-node:2913, dilv-node, the
    //   connect path). It writes the PARENT's pnext, which is a live map entry —
    //   but leafness is defined over pprev IN-EDGES only, so pnext cannot change
    //   in-degree or leaf status. Stated explicitly because "mutates a live
    //   member" is the alarm shape, and the reason it is harmless is not obvious.
    //
    // A pprev written on a NEW index BEFORE AddBlockIndex (block_processing.cpp
    // and friends) is NOT a maintenance site: the entry is not in the map yet and
    // LeafIndexOnInsert reads its pprev when it arrives. Only mutations of an
    // entry ALREADY IN THE MAP need maintenance — that is the distinction the two
    // misses turned on.
    //
    // The per-site effects:
    //   insert(X): X is new, so it is a leaf -> add X. X->pprev gains a child
    //              -> remove X->pprev.
    //   erase(X):  remove X. X->pprev loses a child -> if its in-degree hits 0,
    //              add X->pprev.
    //   clear():   drop both structures entirely.
    //   adopt(X):  X gains a pprev -> that parent gains a child -> in-degree += 1
    //              and it leaves the leaf set.
    // ========================================================================
    struct LeafWorkOrder {
        // Lowest work first, hash as the tiebreak so the order is total and
        // deterministic. ChainWorkGreaterThan, never memcmp/operator< — chainWork
        // is not memcmp-comparable.
        bool operator()(const CBlockIndex* a, const CBlockIndex* b) const;
    };
    std::map<const CBlockIndex*, size_t> m_inDegree;
    std::set<CBlockIndex*, LeafWorkOrder> m_evictableLeaves;

    // ========================================================================
    // DEFERRED RECLAMATION — the graveyard.
    //
    // WHAT IT IS FOR. 62 call sites resolve a CBlockIndex* under cs_main and use
    // it after the lock is released (census: scripts/census_blockindex_pointer_
    // windows.py). Guarding all 62 is a fix aimed at consumers when the defect has
    // ONE producer: eviction is the only runtime free. Eviction now UNLINKS
    // immediately — out of mapBlockIndex, the leaf index, the in-degree map and
    // the candidate set, so a by-hash re-resolve returns null exactly as today —
    // and the MEMORY is released only at a point where no thread can still hold a
    // pointer to it. Every one of those 62 windows then points at memory that
    // stays valid for the duration of the call.
    //
    // ⚠️ THIS IS NOT SUFFICIENT ON ITS OWN, AND THE ORDER MATTERS.
    //   * A grace period protects a pointer held by a THREAD.
    //   * It does NOTHING for a pointer stored in the GRAPH: if an interior node X
    //     is freed while a child C has C->pprev == X, deferring the free only
    //     moves WHEN C->pprev dangles, because C->pprev is not transient.
    // Leaf-only eviction (#129) is what makes an entry safe to free AT ALL; this
    // makes the timing safe. Both are required and neither substitutes.
    //
    // WHY AN EPOCH AND NOT A TIMER. A wall-clock grace is an assumption about
    // worst-case call duration, and the ProcessBlock path alone contains a LevelDB
    // write — milliseconds, bounded above by nothing in this repo. A stalled VM, a
    // slow disk or a debugger silently violates it and the failure is a
    // use-after-free. An epoch bound is a proof: each participating thread bumps
    // its counter at a point where it provably holds no CBlockIndex*, and an entry
    // is freed only once EVERY registered thread has moved past the epoch in which
    // it was unlinked. See docs/contracts/deferred-reclamation-quiescence-proof.md
    // for the thread-by-thread table of those points.
    struct GraveyardEntry {
        std::unique_ptr<CBlockIndex> node;   // owned, unlinked, not yet freed
        uint64_t unlinked_epoch;             // global epoch at unlink time
    };
    // ⚠️ A VECTOR, AND THE PANEL'S SUGGESTED deque WAS TRIED AND MEASURED SLOWER.
    //
    // The finding is asymptotically right: reclamation frees a PREFIX, and
    // std::vector::erase(begin, cut) moves the surviving suffix down, so freeing a
    // few entries under a large pinned suffix is O(G) rather than O(freed).
    // std::deque erases a prefix in time linear in the erased count. So the change
    // was made — and then measured, same fixture, same configuration (500,000-entry
    // index, 10,400/s ingress, a 10 s slow participant so ~5,000 entries clear per
    // call under a ~100,000-entry survivor set):
    //
    //     vector : drain max 19.3 ms, mean 1.0 ms
    //     deque  : drain max 28.0 ms, mean 1.5 ms
    //
    // The deque is ~45% WORSE at the measured size, because a GraveyardEntry is 16
    // bytes and moving a ~100,000-entry suffix is a bulk move of contiguous
    // trivially-relocatable-in-practice data, while the deque pays chunked
    // iteration and per-element destruction across segments. (The move is a
    // sequence of unique_ptr moves, NOT a specified memmove -- the compiler is free
    // to emit one and typically does, but the standard does not promise it.)
    //
    // ⚠️ THE TRIGGER IS A BUDGET, NOT A "MEMORY CEILING". An earlier version of
    // this comment argued the asymptotics never win because the node runs out of
    // RAM first; that is a hand-wave, not a bound. The supported workload is the
    // one measured: ~10,400 evictions/s with a slowest participant of ~10 s, giving
    // G in the 10^5 range. REVISIT THIS CHOICE IF EITHER of these is breached:
    // a drain hold above ~50 ms under cs_main, or a graveyard above ~10^6 entries.
    // Both are reported by graveyard_occupancy_bench on every run, so the trigger
    // is observable rather than remembered.
    //
    // Reverted on the measurement, not on preference, and recorded here so the next
    // reader does not re-derive the same "obviously a deque" conclusion from the
    // asymptotics alone. IF a future change removes the memory ceiling on G — or if
    // GraveyardEntry grows — this flips, and the fix is an offset-based head rather
    // than a deque, which keeps the contiguous layout AND avoids the move.
    std::vector<GraveyardEntry> m_graveyard;

    // ⚠️ THIS COMMENT SAID "bumped by each participating thread at its call
    // boundary" AND THAT WAS FALSE — an external seat caught it and it cost the
    // panel a round, because the free rule only makes sense once you know who
    // bumps. THE EVICTOR IS THE ONLY WRITER: it does one fetch_add per unlink,
    // under cs_main, and stamps the graveyard entry with the POST-bump value.
    // EpochCheckpoint only ever LOADS this counter and stores the value into the
    // calling thread's own slot. That asymmetry is what makes equality-freeing
    // correct: a thread that checkpointed at G and then resolved a still-linked
    // pointer holds slot G, while that pointer's eventual unlink stamps G+1 or
    // later, so `stamp <= min(slots)` can never free something a thread took
    // after its last checkpoint.
    std::atomic<uint64_t> m_globalEpoch{1};

    // TEST-ONLY. When set, eviction frees the entry in place instead of parking it
    // in the graveyard -- the behaviour this branch replaced. It exists so the
    // ASan arms can put the defect and the fix in ONE binary with deferral as the
    // only variable; production never sets it.
    std::atomic<bool> m_immediateFreeForTest{false};

    // Test-only: run the drain's exhaustive pprev scan, which is O(map) per freed
    // entry and validates m_inDegree itself. Off in production, where the O(log n)
    // in-degree check carries the same invariant.
    std::atomic<bool> m_deepDrainInvariants{false};

    // Next graveyard size at which "this is not draining" is reported. Doubles on
    // each report, so a leak is visible early and a healthy node stays silent.
    // Guarded by cs_main, like the graveyard itself.
    size_t m_graveyardWarnAt{1024};

public:
    /**
     * Bump this thread's epoch. Called at the boundary where the calling thread
     * provably holds no CBlockIndex* — see the quiescence proof for which point
     * that is per thread. Cheap: one relaxed atomic store into a thread-local.
     */
    void EpochCheckpoint(const char* name = nullptr);

    /**
     * Declare that a thread called `name` will participate — called by whoever
     * spawns it. The declared set and the set that has actually checkpointed are
     * compared by EpochRegistrationComplete() at startup, so a thread that is
     * started and never checkpoints is named rather than merely missing from a
     * count. Deliberately built by the spawning code instead of a static list: a
     * static list cannot know whether the txindex thread was started on THIS run.
     */
    void DeclareEpochParticipant(const char* name, size_t count = 1);

    /** How many participant THREADS have been declared by spawn sites this run. */
    size_t DeclaredEpochParticipants() const;

    /**
     * Go OFFLINE before a blocking wait: publish "I hold no CBlockIndex* and I am
     * not participating in the quiescent-state calculation until I say otherwise."
     *
     * ⚠️ CHECKPOINTING BEFORE THE WAIT IS NOT ENOUGH, and the design note claimed
     * otherwise. A slot holding epoch E pins every entry unlinked after E for as
     * long as the thread stays parked — an RPC server asleep in accept() for an
     * hour pins an hour of evictions. Going offline removes the thread from the
     * minimum entirely, exactly as an exited thread is removed.
     *
     * Pair it with EpochCheckpoint() on wake, BEFORE resolving anything. Prefer
     * EpochOfflineScope, which cannot forget the second half.
     */
    /**
     * Go OFFLINE before a blocking wait. Returns TRUE if the thread actually went
     * offline; FALSE if it refused because the calling thread has no registered
     * participant name -- an undeclared thread may be pinning at slot 0 with a live
     * pointer, and publishing a promise for it would unpin a holder.
     */
    bool EpochQuiesce();

    /**
     * How many times a thread resolved a CBlockIndex* while OFFLINE. That is a
     * mispaired quiesce/checkpoint; the resolve is made safe (it re-enters under
     * cs_main before the pointer escapes) but counted, because a non-zero value
     * means some wake path resolves before it re-enters.
     */
    static uint64_t OfflineResolveCount();

    /**
     * Has the CALLING thread declared itself (registered a participant name)? Only
     * a declared thread may publish an epoch promise; an undeclared one may be
     * pinning a pointer it resolved, so both scope types are inert on it.
     */
    static bool IsEpochParticipant();

    /**
     * Free graveyard entries that every participating thread has moved past.
     * Safe to call from anywhere; takes cs_main. Returns the number freed.
     */
    size_t DrainGraveyard();

    /** How many threads are participating RIGHT NOW — retired and offline slots
     *  excluded. See the implementation for why the old name was wrong. */
    size_t LiveEpochParticipants() const;

    /** Total epoch slots ever created, retired ones included (diagnostics only). */
    size_t EverRegisteredEpochSlots() const;

    /**
     * Is every participant accounted for? Fails if a DECLARED thread has never
     * checkpointed (named in `why`), or if any thread has obtained a
     * CBlockIndex* while never having checkpointed (observed, needs no list).
     *
     * A thread that never checkpoints pins the graveyard for the process
     * lifetime -- safe, but an unbounded and SILENT leak, which is why this is
     * asserted at startup rather than assumed. `why` carries the diagnostic.
     */
    bool EpochRegistrationComplete(std::string& why) const;

    /**
     * Poll EpochRegistrationComplete() until it passes or `timeout_ms` elapses.
     * Called once at node startup after the last thread spawn. A failure means a
     * declared thread never checkpointed, or a thread holds pointers without
     * ever having checkpointed — either way the graveyard is pinned for the
     * process lifetime, so the node refuses to run rather than leaking silently.
     */
    bool AwaitEpochRegistration(int timeout_ms, std::string& why);

    /**
     * TEST-ONLY: make eviction free the entry in place, as it did before deferred
     * reclamation existed. The ASan arms use it to reproduce the use-after-free
     * and the fix in one binary on one fixture (src/test/blockindex_uaf_asan_arm.cpp
     * is the only caller). Never set in production.
     */
    void SetEvictionImmediateFreeForTest(bool on);

    /**
     * TEST-ONLY: re-enable the drain's exhaustive "no live entry names this as
     * pprev" scan. O(map) per freed entry (~0.73 ms per entry at 50,000 entries),
     * so production relies on the maintained in-degree map instead; the suites
     * turn this on so the cheap check is corroborated by the expensive one.
     */
    void SetDeepDrainInvariantsForTest(bool on);

    /**
     * TEST-ONLY: turn on hold tracking, which makes EpochCheckpoint() and
     * EpochQuiesce() ASSERT that the calling thread declares no live
     * CBlockIndex*. Production cannot check this — the pointer is a raw pointer on
     * someone's stack — so the no-pointer-across-a-boundary rule is a CONTRACT
     * there and a checked property here. Declare holds with EpochPointerHold.
     */
    void SetEpochHoldTrackingForTest(bool on);

    /**
     * Adjust this thread's declared hold count. ⚠️ NOT FOR DIRECT USE — it is
     * public only because EpochPointerHold is a free class, and a caller passing a
     * negative delta by hand can drive the count below what it holds and defeat
     * the boundary assertions. The implementation refuses a negative result; use
     * EpochPointerHold, whose constructor and destructor are the only balanced
     * pair.
     */
    static void NoteEpochPointerHeld(int delta);

    /** Test-only: how many in-degree rows exist (live entries plus graveyard). */
    size_t InDegreeRowsForTest() const {
        std::lock_guard<std::recursive_mutex> lock(cs_main);
        return m_inDegree.size();
    }

    /**
     * How many threads have obtained a CBlockIndex* and have NEVER checkpointed.
     *
     * ⚠️ THIS IS THE DETECTOR THAT DOES NOT DEPEND ON A LIST BEING MAINTAINED.
     * The participant count above is checked against a table, and the thread that
     * leaks is added by someone who would also have forgotten the table row — so
     * the count catches a wired thread that has not reached its checkpoint yet,
     * and this catches the unwired thread that was never written down. It is
     * recorded at the only place the hazard is visible without a list: the moment
     * a raw pointer leaves cs_main. Cleared when the thread checkpoints, so
     * resolving during startup before the first checkpoint is not counted.
     *
     * Non-zero means an unbounded, silent graveyard leak. `detail` names the
     * count and the thread ids.
     */
    size_t UnregisteredResolverThreads(std::string& detail) const;

    /** Test/diagnostic: how many entries are unlinked but not yet freed. */
    size_t GraveyardSize() const {
        std::lock_guard<std::recursive_mutex> lock(cs_main);
        return m_graveyard.size();
    }

    /**
     * Test/diagnostic: is THIS entry still awaiting reclamation?
     *
     * ⚠️ IDENTITY, BECAUSE A COUNT IS NOT AN IDENTITY (round-6 F32). Arms used to
     * assert "the drain freed at least one entry", which an OLDER, UNRELATED entry
     * left by an earlier arm can satisfy while the entry actually under test stays
     * pinned. The aggregate is only sufficient if the graveyard is known to hold
     * exactly one entry, and in a suite whose arms all evict, it is not.
     *
     * Compares by hash rather than by pointer on purpose: a freed entry's pointer
     * is not a legal thing to compare, and re-using it as a key would be reading a
     * dangling value to decide whether it dangles.
     */
    bool GraveyardContains(const uint256& hash) const {
        std::lock_guard<std::recursive_mutex> lock(cs_main);
        for (const auto& e : m_graveyard) {
            if (e.node && e.node->GetBlockHash() == hash) return true;
        }
        return false;
    }
private:

    // Maintain the two structures above. Called only from AddBlockIndex and the
    // evictor's erase; both hold cs_main.
    void LeafIndexOnInsert(CBlockIndex* pnew);
    void LeafIndexOnErase(CBlockIndex* pgone);

    // Debug-only: recompute in-degree and the leaf set from scratch and compare.
    // Used by the invariant test; not called in production.
public:
    bool LeafIndexMatchesBruteForce() const;
    bool IsLeafPinnedDirect(const CBlockIndex* leaf,
                            const std::set<uint256>& pending) const;
private:

    // Active chain tip (block with most cumulative work)
    CBlockIndex* pindexTip;

    // Database reference for persisting chain state
    CBlockchainDB* pdb;

    // UTXO set reference for chain validation (CS-005)
    CUTXOSet* pUTXOSet;

    // BUG #109 FIX: Mempool reference for removing confirmed transactions
    // When a block is connected, we must remove its transactions from mempool
    // to prevent UTXO/mempool inconsistency (inputs appearing unavailable)
    CTxMemPool* pMemPool{nullptr};

    // P1-4 FIX: Write-Ahead Log for atomic reorganizations
    std::unique_ptr<CReorgWAL> m_reorgWAL;
    bool m_requiresReindex{false};

    // CRITICAL-1 FIX: Mutex for thread-safe access to chain state
    // Protects mapBlockIndex, pindexTip, and all chain operations
    // BUG #200 FIX: Changed to recursive_mutex to allow ActivateBestChain to call
    // DisconnectTip without self-deadlock (both acquire cs_main)
    mutable std::recursive_mutex cs_main;

    // BUG #74 FIX: Atomic cached height for lock-free reads
    // GetHeight() is called frequently by RPC and wallet operations
    // Using cs_main for height reads causes contention with block processing
    // This atomic is updated atomically whenever pindexTip changes
    std::atomic<int> m_cachedHeight{-1};

    // BUG #277: UTXO corruption detection and auto-recovery
    // Tracks consecutive UTXO failures to detect corruption (vs. one-off errors).
    // When threshold is reached, signals that the chain needs a full resync.
    std::atomic<int> m_consecutive_utxo_failures{0};
    // CON-11 (2026-09-09): set when repeated UNJUDGED UTXO failures make the
    // node untrustworthy for further activation. Deliberately NOT wired to
    // MaybeTriggerChainRebuild — halting is not consent to be wiped.
    std::atomic<bool> m_activation_halted{false};
    // ACTIVATION-HALT-INVISIBLE-TO-RPC (2026-09-18, D-DIL-2026-09-18-1): WHY
    // the node halted, readable over getblockchaininfo. Publication protocol,
    // deliberately WITHOUT a mutex (the latch is atomic; the string is written
    // once, before the latch, and never again for the life of the process):
    //   HaltActivation:  m_activation_halt_claimed.exchange(true) picks the ONE
    //                    writer -> it writes m_activation_halt_reason ->
    //                    m_activation_halted.store(true, release).
    //   Readers:         m_activation_halted.load(acquire) == true  =>  the
    //                    reason is complete and immutable (release/acquire pair,
    //                    same shape as FlagChainRebuild's reason-before-flag).
    // The claim is a SEPARATE atomic because the latch cannot double as the
    // claim: the string must be complete BEFORE the latch is observable, and
    // two racing local faults must not both write it. ClearUTXORebuildFlag
    // resets all three -- it has no production caller (test-only, verified
    // 2026-09-09) and is not concurrency-safe against a reader; see its doc.
    std::atomic<bool> m_activation_halt_claimed{false};
    std::string m_activation_halt_reason;
    static constexpr int MAX_UTXO_FAILURES_BEFORE_REBUILD = 3;

    // v4.0.19: Persistent UndoBlock failure detection (parallel to BUG #277).
    // Catches the failure mode where DisconnectTip's UndoBlock returns false
    // repeatedly on the same block hash because undo data is missing on disk.
    // Without this, the node loops forever attempting reorgs it cannot complete
    // (incident 2026-04-25, NYC + LDN DilV seeds).
    // Counter is incremented on UndoBlock failure for the same hash, reset to 1
    // when the failing hash changes, and reset to 0 on any successful disconnect.
    // m_last_undo_failure_hash is uint256 (not trivially atomic) — protected by
    // m_undo_failure_mutex which is held only briefly to update both fields.
    std::atomic<int> m_consecutive_undo_failures{0};
    std::atomic<bool> m_chain_needs_rebuild{false};
    uint256 m_last_undo_failure_hash;
    mutable std::mutex m_undo_failure_mutex;
    static constexpr int kPersistentUndoFailureThreshold = 3;

public:
    // v4.3.3 F11 (Layer-3 round 2 MEDIUM-1): cause classification for
    // m_chain_needs_rebuild. The same flag is set by multiple distinct
    // failure modes — UndoBlock-undo (legacy v4.0.19), ReadBlock /
    // ConnectTip / WriteBestBlock failures mid-reorg (v4.3.1 BLOCKER #1
    // sites), and reorg-depth-cap rejection (v4.3.3 F8). The M1 helper
    // (Dilithion::MaybeTriggerChainRebuild) needs to know WHY in order
    // to emit a non-misleading [CRITICAL] banner and reason string.
    //
    // Default-initialized to UndoFailure (the only cause pre-F8); F8's
    // depth-rejection site sets DepthRejection BEFORE flipping
    // m_chain_needs_rebuild, so the helper observes the cause atomically
    // with the flag. First-set-wins semantics: M1 helper's once-latch
    // means only the first cause to fire is reported.
    enum class ChainRebuildReason : uint32_t {
        UndoFailure          = 0,  // BUG #277 persistent UndoBlock failure (chain.cpp:2257)
        DepthRejection       = 1,  // v4.3.3 F8: MAX_REORG_DEPTH exceeded (depth ≠ invalid)
        // v4.3.3 F16 (Layer-3 round 3 INFO-1): pre-F16 the ConnectTip-failure
        // and WriteBestBlock-failure sites in chain.cpp were mislabeled
        // "Persistent UndoBlock failure" by the M1 helper. F16 introduces
        // distinct cause classes so operator-facing banners are accurate
        // for each failure mode.
        ConnectTipFailure    = 2,  // chain.cpp:716/2812/2917 ConnectTip after disconnect/reorg
        DisconnectTipFailure = 3,  // chain.cpp:2842 DisconnectTip mid-reorg failure
        ReadBlockFailure     = 4,  // chain.cpp:2870/2887 ReadBlock fail with disconnects committed
        WriteBestBlockFailure = 5, // chain.cpp:2956 per-step WriteBestBlock failure (BLOCKER #1)
    };
private:
    std::atomic<ChainRebuildReason> m_chain_rebuild_reason{
        ChainRebuildReason::UndoFailure};

    // ============================================================
    // Magnet v1a (fork-resistance, OBSERVABILITY ONLY): canonical
    // node-health signal. A node must never SILENTLY persist on a
    // losing / non-canonical fork — this exposes a loud, machine-
    // readable "I am off-canonical" signal. Pure read + report:
    // adds NO consensus state, changes NO fork-choice / reorg /
    // validation / mining behavior. See IsOnCanonical() below.
    //
    // Edge-trigger latch for the ONE structured ERROR log line emitted
    // when the node transitions INTO the off-canonical state. Set true
    // on the false→true transition so we log once, not every block;
    // cleared when the node returns on-canonical (e.g. rebuild flag
    // cleared) so a later re-entry logs again. mutable: the edge-trigger
    // is toggled from the const LogOffCanonicalTransition() accessor.
    mutable std::atomic<bool> m_off_canonical_logged{false};

    // Magnet v1a: monotonically counts how many times the edge-trigger in
    // LogOffCanonicalTransition ACTUALLY emitted (i.e. won the false→true
    // latch transition). Incremented ONLY on the emit path, so it directly
    // observes the latch: double-logging within one episode, or a failure to
    // re-arm, is detectable by the unit test (magnet_canonical_health_tests
    // M5) that IsOnCanonical() alone cannot see (IsOnCanonical reads the
    // rebuild flag, not this latch). Observability-only; production never
    // reads it. mutable: toggled from the const emitter.
    mutable std::atomic<uint64_t> m_off_canonical_emit_count{0};

    // ============================================================
    // Phase 5: TEST-ONLY hooks for Patch B equivalence harness.
    // ============================================================
    //
    // These std::function hooks let the Day 4 equivalence test inject
    // controllable success/failure for the inner DisconnectTip/ConnectTip
    // primitives, without standing up the full validation pipeline (UTXO
    // mutations, MIK/DNA/cooldown checks, RandomX/VDF proofs).
    //
    // COMPILED OUT OF PRODUCTION (DILITHION_TEST_HOOKS). A set
    // ConnectTip override makes ConnectTip return the override's verdict
    // and skip EVERY consensus gate (ConnectBlockChecks, PoW, VDF, MIK,
    // ApplyBlock). Until 2026-08 the setters were inline in this header
    // and the consult sites lived in the one chain.o that dilithion-node,
    // dilv-node and test_dilithion all link — only a comment said
    // "production never sets this". Now:
    //
    //   * The class definition below is IDENTICAL in every translation
    //     unit (members and setter DECLARATIONS are unconditional), so
    //     there is no ODR / object-layout split between the production
    //     objects and the test objects that share this header.
    //   * The setter DEFINITIONS and every consult site in chain.cpp are
    //     inside `#ifdef DILITHION_TEST_HOOKS`. The production
    //     $(OBJ_DIR)/consensus/chain.o is built WITHOUT the macro: the
    //     setter symbols do not exist in dilithion-node / dilv-node (any
    //     in-tree caller fails to LINK), and no production code path reads
    //     the members — they are inert, default-empty std::function slots.
    //   * The Makefile builds ONE extra object,
    //     $(OBJ_DIR)/consensus/chain_testhooks.o (same source, plus
    //     -DDILITHION_TEST_HOOKS), and substitutes it for chain.o ONLY on
    //     the link lines of test_dilithion and the two standalone harnesses
    //     that call the setters (TEST_HOOKS_CORE_OBJECTS). Same pattern as
    //     DILITHION_ENABLE_FAULT_INJECTION for utxo_set.o (external review).
    //   * `make check-no-test-hooks` proves the shipped binary carries no
    //     Set*Override symbol (nm, with a positive control so a stripped or
    //     mis-targeted binary cannot pass vacuously); the tag-build
    //     workflows run it before packaging.
    //
    // Used by chain_case_2_5_equivalence_tests.cpp,
    // port_chain_selector_invariants_tests.cpp and (to pin the harness /
    // demonstrate the bypass) connect_gate_wiring_tests.cpp ONLY.
public:
    using ConnectTipOverride = std::function<bool(CBlockIndex*, const CBlock&)>;
    using DisconnectTipOverride = std::function<bool(CBlockIndex*)>;
    // Read-only observer of every ConnectTip call: (block, skipValidation as
    // received). Cannot change a verdict; lets a test pin which blocks are
    // connected with the skip (CASE25-P fold 1).
    using ConnectSkipObserver = std::function<void(const CBlockIndex*, bool)>;
    using WriteBestBlockOverride = std::function<bool(const uint256&)>;
    // Phase 5 Day 4 V1: when set, ActivateBestChainStep consults this
    // INSTEAD of pdb->ReadBlock when fetching blocks for connect loop
    // retries. Lets unit tests serve block data from an in-memory map
    // without standing up a real CBlockchainDB.
    using ReadBlockOverride = std::function<bool(const uint256&, CBlock&)>;
    // Consulted by MarkBlockAsValid with the exact batch it is about to
    // persist. Returning false fails that write WITHOUT touching the DB.
    using BlockIndexWriteVeto = std::function<bool(const std::vector<std::pair<uint256, const CBlockIndex*>>&)>;
    // Consulted by the reorg-WAL phase entry (EnterReorgWALDisconnectPhase)
    // INSTEAD of the record's own write. Returning false fails that entry
    // without writing, which is how a test stands in for a phase write that
    // fails after the begin write landed (the file then still says INITIALIZED).
    using EnterDisconnectPhaseOverride = std::function<bool()>;

    // Declared unconditionally (ODR-identical class in every TU); DEFINED in
    // chain.cpp only under DILITHION_TEST_HOOKS. Linking a caller against the
    // production chain.o is an undefined-reference error by design.
    void SetTestConnectTipOverride(ConnectTipOverride h);
    void SetTestConnectSkipObserver(ConnectSkipObserver h);
    void SetTestDisconnectTipOverride(DisconnectTipOverride h);
    void SetTestWriteBestBlockOverride(WriteBestBlockOverride h);
    void SetTestReadBlockOverride(ReadBlockOverride h);
    void SetTestBlockIndexWriteVeto(BlockIndexWriteVeto h);
    void SetTestEnterDisconnectPhaseOverride(EnterDisconnectPhaseOverride h);
    // Fixtures whose blocks carry placeholder proofs and that exercise the
    // window rules only: skip the replacement proof gate (CASE25).
    void SetTestSkipReplacementProofGate(bool skip);
    // With a ConnectTip override set, a false return also raises
    // LastConnectWasVDFFactUnavailable(): stands in for a missing window-rule
    // fact, which the override cannot otherwise express.
    void SetTestOverrideReportsFactUnavailable(bool on);
    // Forces the replacement proof gate's STATE_UNAVAILABLE answer (nothing
    // else can: its only production source is null chain parameters, which
    // the callers have already returned on). Checked before the other slots.
    void SetTestProofGateUnavailable(bool on);
    // True iff any of the override slots is set. Always defined (it is
    // a pure read of the inert slots) so a harness can pin "every verdict
    // below came from the real code path" regardless of build flavour.
    bool HasTestOverrides() const {
        return static_cast<bool>(m_testConnectTipOverride) ||
               static_cast<bool>(m_testConnectSkipObserver) ||
               static_cast<bool>(m_testDisconnectTipOverride) ||
               static_cast<bool>(m_testWriteBestBlockOverride) ||
               static_cast<bool>(m_testReadBlockOverride) ||
               static_cast<bool>(m_testBlockIndexWriteVeto) ||
               static_cast<bool>(m_testEnterDisconnectPhaseOverride) ||
               m_testSkipReplacementProofGate ||
               m_testOverrideReportsFactUnavailable ||
               m_testProofGateUnavailable;
    }

    // ============================================================
    // TEST-ONLY: UTXO-less ConnectTip opt-in (review finding).
    // ============================================================
    // ConnectTip FAILS CLOSED when no UTXO set is attached (pUTXOSet ==
    // nullptr): with no UTXO set, neither the connect-path validator
    // (ConnectBlockChecks: merkle / signatures / value / coinbase) nor
    // ApplyBlock can run, so marking such a block BLOCK_VALID_CHAIN would be
    // an unvalidated accept. Both node binaries call SetUTXOSet() before the
    // first ActivateBestChain (genesis) — no production path connects without
    // one — so the only legitimate UTXO-less callers are chain-selection /
    // fork-staging unit tests that drive header-only CChainState instances.
    // Those opt in EXPLICITLY, process-wide, via this switch (set in the Boost
    // global fixture and at the top of the standalone test mains). Production
    // never calls it; the default is false => fail closed.
    //
    // v4.6.0 MERGE HARDENING: 35c17fcd defined this SETTER inline, which would
    // have re-opened precisely the production-hook hole dc84d6ba closed — and
    // the Makefile nm gate greps only for SetTest(ConnectTip|DisconnectTip|
    // WriteBestBlock|ReadBlock)Override, so it would not have caught it. The
    // setter is therefore DECLARED here and DEFINED in chain.cpp only under
    // DILITHION_TEST_HOOKS, matching the four overrides above. The READER
    // stays inline: it is a pure read of an inert, default-false flag and is
    // consulted on the production connect path (chain.cpp ConnectTip).
    static void SetTestAllowConnectWithoutUTXOSet(bool allow);
    static bool TestAllowConnectWithoutUTXOSet() { return s_testAllowConnectWithoutUTXOSet; }
private:
    static bool s_testAllowConnectWithoutUTXOSet;
    ConnectTipOverride m_testConnectTipOverride;
    ConnectSkipObserver m_testConnectSkipObserver;
    bool m_testSkipReplacementProofGate = false;
    bool m_testOverrideReportsFactUnavailable = false;
    bool m_testProofGateUnavailable = false;
    DisconnectTipOverride m_testDisconnectTipOverride;
    WriteBestBlockOverride m_testWriteBestBlockOverride;
    ReadBlockOverride m_testReadBlockOverride;
    BlockIndexWriteVeto m_testBlockIndexWriteVeto;
    EnterDisconnectPhaseOverride m_testEnterDisconnectPhaseOverride;

    // ============================================================
    // Phase 5: block-index-tree-based chain selection (PR5.1 scaffold)
    // ============================================================
    //
    // Set of leaf candidates ordered by descending chain work. The front
    // is the heaviest-work leaf — the next reorg target. Maintained by
    // ProcessNewHeader / AddBlockIndex / InvalidateBlockImpl /
    // ReconsiderBlockImpl. Empty until PR5.3 wires population.
    std::set<CBlockIndex*, CBlockIndexWorkComparator> m_setBlockIndexCandidates;

    // Bug #40 fix: Callback mechanism for tip updates
    // Allows HeadersManager and other components to be notified when chain tip changes
    //
    // P2P-14/15 (2026-09-07): the callback passes VALUES, not a CBlockIndex*.
    //
    // It used to be `std::function<void(const CBlockIndex*)>`, fired from inside
    // ActivateBestChain with cs_main HELD. That produced two distinct defects:
    //
    //   1. LOCK-ORDER CYCLE. The registered consumer is CHeadersManager::
    //      OnBlockActivated, which takes cs_headers — so cs_main → cs_headers.
    //      The FORWARD edge, cs_headers → cs_main, exists on the header-processing
    //      path (ProcessHeaders → ProcessNewHeader; reaches AddBlockIndex /
    //      EvictLowestWorkLeafNotPinned, both of which take cs_main). Firing the
    //      callback under cs_main made cs_main → cs_headers the REVERSE edge that
    //      closed the cycle. TSan
    //      CONSTRUCTS the resulting deadlock: docs/p2p14-lock-inversion/ —
    //      registered arm 2 lock-order-inversions, unregistered arm 0.
    //
    //   2. POINTER LIFETIME. Handing a raw CBlockIndex* to a callback that runs
    //      after the lock is released is a use-after-free waiting to happen:
    //      CBlockIndex objects ARE destroyed at runtime (mapBlockIndex.erase in
    //      EvictLowestWorkLeafNotPinned), and the headers thread itself drives
    //      that eviction. Eviction spares the active chain, so the tip is safe
    //      only until a reorg makes it non-active.
    //
    // Passing copies closes BOTH: there is no pointer to outlive the lock, so the
    // fire can move outside cs_main and the cycle has no edge to close on.
    //
    // Values, not a pointer. Do not "optimise" this back to a CBlockIndex* — that
    // reintroduces defect 2 silently and defect 1 the moment a consumer takes a
    // lock. Add a field to the snapshot instead.
    //
    // ⚠️ CONTRACT CHANGE FOR EVERY CONSUMER, PRESENT AND FUTURE (red-team H-3).
    // Before this change, callbacks fired INSIDE cs_main, so they were mutually
    // exclusive and totally ordered for free: one mutex serialised activations
    // and their notifications together. Firing after release DECOUPLES them.
    //
    //   * Two threads can be inside the callback list SIMULTANEOUSLY. A
    //     consumer must now be re-entrant.
    //   * A later tip's callback can COMPLETE BEFORE an earlier tip's. A
    //     consumer that tracks "best" must be monotonic on its own and must not
    //     assume delivery order matches activation order.
    //   * Per-activation order IS preserved (the queue is appended under
    //     cs_main and drained in order) — that is a narrower guarantee than it
    //     sounds, and it is NOT cross-activation ordering.
    //   * A thread can return from ActivateBestChain with its own notification
    //     not yet delivered, because another thread's drain may have swapped
    //     the queue out. Almost always delivered before return; never
    //     guaranteed. Do not build a barrier on it.
    //
    // The current consumer (CHeadersManager::OnBlockActivated) is safe under
    // this: its writes are idempotent and its best-header update is
    // work-monotone. That is a property of TODAY's consumer, not a guarantee of
    // the mechanism — which is why it is written here rather than assumed.
    using TipUpdateCallback = std::function<void(const CBlockHeader&, const uint256&)>;
    std::vector<TipUpdateCallback> m_tipCallbacks;

    // Snapshot of one tip update, taken under cs_main and fired after release.
    struct PendingTipNotification {
        CBlockHeader header;
        uint256 hash;
    };
    // Written by NotifyTipUpdate under cs_main; drained by TipNotifyDrain.
    std::vector<PendingTipNotification> m_pendingTipNotifications;

    // BUG #56 FIX: Block connect/disconnect callbacks (Bitcoin Core pattern)
    // Allows wallet to be notified when blocks are connected/disconnected
    // IBD OPTIMIZATION: Pass hash to avoid RandomX recomputation in callbacks
    using BlockConnectCallback = std::function<void(const CBlock&, int height, const uint256& hash)>;
    using BlockDisconnectCallback = std::function<void(const CBlock&, int height, const uint256& hash)>;
    std::vector<BlockConnectCallback> m_blockConnectCallbacks;
    std::vector<BlockDisconnectCallback> m_blockDisconnectCallbacks;

    // PR #129 MEDIUM-2 (cascade-eviction liveness): pending-block-hash provider.
    // The async validation queue (CBlockValidationQueue) registers a provider
    // here that returns the set of block hashes it is currently responsible for
    // — every queued block AND the one in-flight in its worker (popped from the
    // queue but mid-ProcessBlock, with cs_main released between ops). Eviction
    // (EvictLowestWorkLeafNotPinned) consults this provider while holding cs_main
    // and pins each such block AND its pprev-ancestor chain, so a cascade cannot
    // free a queued block's parent out from under the worker's create path. The
    // provider returns HASHES only (a pure read of queue state under the queue's
    // own mutex); eviction does the mapBlockIndex lookup and pprev walk under the
    // cs_main it already holds. This keeps the lock order cs_main -> queue mutex
    // (never the reverse) and never re-enters a queue method that calls back into
    // CChainState. This is ADDITIVE liveness defense — it does NOT supersede the
    // queue worker's by-hash re-resolve, which remains the authoritative
    // eviction-/merge-safe correctness path for BLOCKER-1.
    using PendingBlockHashProvider = std::function<std::set<uint256>()>;
    PendingBlockHashProvider m_pendingBlockHashProvider;

public:
    // VDF Distribution: Track when the first VDF block at the current tip height was accepted.
    // Used to enforce the grace period — replacements only allowed within this window.
    // INVARIANT: These are only modified under cs_main (ActivateBestChain holds the lock).
    // The first block at a height always enters via Case 2 (extending tip), which sets
    // these values. Subsequent siblings enter Case 2.5 (distribution comparison) and read them.
    // Replacements do NOT reset the accept time — the grace window is anchored to the
    // first block at a height to prevent infinite replacement chains.
    std::chrono::steady_clock::time_point m_vdfTipAcceptTime{};
    int m_vdfTipAcceptHeight{-1};


    CChainState();
    ~CChainState();

    /**
     * Initialize chain state with database
     */
    void SetDatabase(CBlockchainDB* database) { pdb = database; }

    /**
     * Initialize chain state with UTXO set (CS-005)
     */
    void SetUTXOSet(CUTXOSet* utxoSet) { pUTXOSet = utxoSet; }

    /**
     * BUG #109 FIX: Initialize chain state with mempool
     * Required for removing confirmed transactions when blocks are connected
     */
    void SetMemPool(CTxMemPool* mempool) { pMemPool = mempool; }

    /**
     * P1-4 FIX: Initialize Write-Ahead Log for atomic reorganizations
     * MUST be called after SetDatabase() with the data directory
     * @param dataDir The data directory (e.g., ~/.dilithion-testnet)
     * @return true if initialized successfully, false if incomplete reorg detected
     */
    bool InitializeWAL(const std::string& dataDir);

    /**
     * P1-4 FIX: Check if an incomplete reorg was detected on startup
     * @return true if -reindex is required
     */
    bool RequiresReindex() const;

    /**
     * BUG #277: Check if UTXO corruption was detected and a rebuild is needed
     * The IBD coordinator or main loop should check this and trigger recovery.
     * @return true if UTXO set needs rebuilding
     */

    /**
     * CON-11 (2026-09-09): activation is HALTED after repeated UTXO-layer
     * failures that were never a verdict on any block.
     *
     * This replaces what used to happen here: three unjudged failures set
     * m_utxo_needs_rebuild, which MaybeTriggerChainRebuild polls alongside
     * NeedsChainRebuild and answers by writing the datadir-wipe marker. So a
     * failing disk destroyed the operator's chain without any block ever
     * having been judged invalid — the exact harm CON-11 exists to remove,
     * reached through the other half of the same `||`.
     *
     * A halted node is loud and recoverable. A wiped chain is neither.
     * Rebuilding is now an explicit operator action, never an automatic
     * consequence of three local faults.
     */
    bool IsActivationHalted() const { return m_activation_halted.load(); }

    /**
     * ACTIVATION-HALT-INVISIBLE-TO-RPC (2026-09-18): single-snapshot read of
     * the halt latch AND its reason, for getblockchaininfo.
     *
     * Returns the latch value. `reason_out` is "<cause> at height <N>" --
     * the same cause and height the CRITICAL banner printed -- when halted,
     * and empty otherwise. ONE acquire-load decides both, so a caller can
     * never observe halted=true with an empty reason, or halted=false with a
     * stale one. No lock: the reason is published before the latch with
     * release semantics (see m_activation_halt_reason).
     */
    bool GetActivationHalt(std::string& reason_out) const {
        if (!m_activation_halted.load(std::memory_order_acquire)) {
            reason_out.clear();
            return false;
        }
        reason_out = m_activation_halt_reason;
        return true;
    }

    /**
     * BUG #277 / CON-11: the programmatic recovery clear.
     *
     * ⚠️ HAS NO PRODUCTION CALLER TODAY — verified by grep 2026-09-09, the only
     * caller is a test. Said plainly because an earlier version of this comment
     * called it "the operator-consent recovery path", which described a
     * mechanism that is not wired. In production the halt below is an
     * in-memory atomic, so THE RECOVERY ACTION IS A RESTART: the operator
     * investigates the disk, fixes it, and restarts. If the fault persists the
     * node halts again — a restart loop, which is loud, bounded, and destroys
     * nothing. That is the intended shape, not an oversight, but it is not the
     * same thing as a programmatic clear and must not be described as one.
     *
     * Clears halt, counter and rebuild flag together, so a future caller
     * cannot clear half the state and leave the node in a shape neither flag
     * describes.
     */
    void ClearUTXORebuildFlag() {
        m_consecutive_utxo_failures.store(0);
        m_activation_halted.store(false);
        // Reset the reason and the claim too, or the NEXT HaltActivation
        // after a clear would lose the claim and never re-latch -- an un-halt
        // that silently disabled the fail-stop (pinned by the re-halt arm in
        // test_con11_repeated_unjudged_utxo_failures_halt_and_never_wipe).
        //
        // ORDER: latch, then the STRING, then the claim LAST (red-team M1,
        // 2026-09-18). The claim is the mutual-exclusion token for the string,
        // so releasing it before the string is cleared hands a concurrent
        // HaltActivation the right to write the reason while this clear() is
        // still erasing it -- a writer-writer race whose losing interleaving
        // ends as halted==true with an EMPTY reason, the exact state the field
        // exists to rule out. Releasing the claim last closes that window.
        //
        // What the order does NOT close: a concurrent GetActivationHalt that
        // already acquired halted==true may still be copying the string while
        // clear() runs; and a HaltActivation that already WON the claim before
        // this clear began, sitting between its string write and its latch
        // store, races clear() writer-vs-writer and then latches over a cleared
        // string -- the same halted-with-empty-reason end state through a
        // second door (red-team R2-3). No store ordering fixes either: one is a
        // write racing a reader that has passed the acquire gate, the other a
        // write racing a claim-holder. THIS FUNCTION IS TEST-ONLY (no
        // production caller, verified 2026-09-09 and 2026-09-18). A production
        // caller would need a mutex around {latch, reason}, or the reason
        // published as std::atomic<std::shared_ptr<const std::string>> and
        // swapped -- a design change, not a reordering. Restart remains the
        // production clear.
        m_activation_halt_reason.clear();
        m_activation_halt_claimed.store(false, std::memory_order_release);
    }

    /**
     * CON-11: the SINGLE terminal policy for an unjudged UTXO-layer failure.
     *
     * HOISTED, not duplicated. Two byte-identical copies of this policy used
     * to live at the two failure sites, and "a fix aimed at a site leaves its
     * sibling" has produced findings on this branch repeatedly — including the
     * judged-arm rewind that three internal rounds missed. One copy, two
     * callers, no site holding a policy of its own.
     *
     * Increments the health counter and, at the threshold, HALTS activation.
     * Writes no wipe marker.
     */
    void RecordUTXOFailure(int nHeight);

    /**
     * CON-11 (2026-09-09): THE single terminal action for a LOCAL fault.
     *
     * Every route that used to answer a local fault by calling
     * FlagChainRebuild — which MaybeTriggerChainRebuild turns into the
     * datadir-wipe marker — now calls this instead. Disk write failed, undo
     * data unreadable, block read failed, no database handle, monitor found
     * corruption: all of them are statements about THIS NODE, never verdicts
     * about a block, so none of them may destroy the operator's chain.
     *
     * ONE function, because the classification was the hard part and the
     * action must not drift per site. Eleven sites held a copy of this policy
     * and one of them (the UTXO counter) was fixed alone — which is how the
     * release came to claim a class was closed when one door of eleven was.
     *
     * `cause` is the operator-facing reason. It is printed, not persisted as a
     * rebuild request. It also reaches a PUBLIC RPC field
     * (getblockchaininfo.activation_halt_reason, readBlockchain tier, served
     * by seeds on the published default credential): never pass a filesystem
     * path, a credential, a peer address, or a raw e.what() as `cause`.
     * `nHeight < 0` means "unknown" and is omitted from the reason.
     *
     * POSTCONDITION (weakened 2026-09-18, red-team LOW-1): the latch is
     * published by the FIRST caller only. A concurrent second caller loses
     * the claim and may return BEFORE the winner's latch store is visible,
     * so "HaltActivation returned" no longer implies IsActivationHalted().
     * No caller relies on that today -- the only production reader of the
     * latch is ActivateBestChain's gate under cs_main on a later call, and
     * IsActivationHalted() has 0 production callers -- so do not add one
     * without making the loser wait on the latch.
     */
    void HaltActivation(const char* cause, int nHeight);

    /**
     * v4.0.19: Check if persistent UndoBlock failure was detected and the chain
     * needs a full resync. (NeedsUTXORebuild was removed 2026-09-09 — its only
     * writer became the fail-stop path, leaving a flag nothing could set.)
     * @return true if chain undo state is unrecoverable and a rebuild is needed
     */
    bool NeedsChainRebuild() const { return m_chain_needs_rebuild.load(); }

    /**
     * v4.0.19: Clear the chain rebuild flag (after recovery is initiated).
     * Resets the consecutive failure counter and the last-failure hash.
     */
    void ClearChainRebuildFlag();

    /**
     * v4.0.19: Get the hash that triggered the most recent persistent undo failure.
     * Used by IBDCoordinator to write a useful reason into the auto_rebuild marker.
     * Returns null hash if no failure has been recorded.
     */
    uint256 GetLastUndoFailureHash() const;

    /**
     * v4.3.3 F11 (Layer-3 round 2 MEDIUM-1): read the cause that flagged
     * m_chain_needs_rebuild. M1 helper consults this to choose a non-
     * misleading [CRITICAL] banner. Atomic load — safe to call without
     * cs_main.
     */
    ChainRebuildReason GetChainRebuildReason() const {
        return m_chain_rebuild_reason.load(std::memory_order_acquire);
    }

    /**
     * v4.3.3 F11: atomic flag-and-reason setter. Stores the reason FIRST
     * (release semantics) then sets the rebuild flag — so any reader that
     * observes m_chain_needs_rebuild=true via acquire-load is guaranteed
     * to see the reason that was set in the same logical operation.
     *
     * First-cause-wins: M1 helper has a process-lifetime once-latch, so
     * only the first cause to fire is ever reported. Subsequent calls
     * are still recorded (the flag and reason are sticky-set) but the
     * helper bails at the latch.
     */
    void FlagChainRebuild(ChainRebuildReason reason) {
        m_chain_rebuild_reason.store(reason, std::memory_order_release);
        m_chain_needs_rebuild.store(true, std::memory_order_release);
    }

    // ============================================================
    // Magnet v1a (fork-resistance): canonical node-health accessors.
    // OBSERVABILITY ONLY — pure read + report, no behavior change.
    // ============================================================
    /**
     * Magnet v1a: is this node on the canonical (best-known) chain?
     *
     * Returns false ("off-canonical") when EITHER:
     *   1. A pending chain-rebuild caused by DepthRejection exists — a
     *      strictly-better chain exists beyond MAX_REORG_DEPTH that the
     *      node knows about but cannot auto-switch to in-process
     *      (chain.cpp DepthRejection site). The canonical "I am stuck
     *      off the best chain" state.
     *   2. Drift signal: a candidate leaf in m_setBlockIndexCandidates
     *      has strictly greater chain-work than the active tip but was
     *      not adopted. Pure read of existing state under cs_main using
     *      ChainWorkGreaterThan — no new consensus state.
     *
     * Lock-free for case (1) (atomic loads); acquires cs_main briefly
     * for the case (2) candidate-vs-tip work comparison. Safe to call
     * from RPC threads. Does NOT mutate any state.
     *
     * @return true if on-canonical (nothing strictly better is known),
     *         false if off-canonical.
     */
    bool IsOnCanonical() const;

    /**
     * Magnet v1a: machine-readable reason string, empty when on-canonical.
     * One of: "" (on-canonical) or "depth-rejection" (a strictly-better chain
     * exists beyond MAX_REORG_DEPTH that the node cannot auto-switch to — the
     * node is genuinely stuck behind a better chain). The earlier "work-drift"
     * reason (a heavier candidate leaf was not adopted) was DROPPED per
     * red-team MED-1: its unique cases were false-positives (see chain.cpp).
     * Genuine drift detection is a v2 item (F7 anchored-root).
     */
    std::string OffCanonicalReason() const;

    /**
     * Magnet v1a: edge-triggered emitter for the single structured
     * ERROR log line on the on→off-canonical transition. Call at sites
     * that flag an off-canonical condition (e.g. the DepthRejection
     * rebuild site). Emits at most one line per off-canonical episode
     * via m_off_canonical_logged; the latch is cleared when the node
     * returns on-canonical. OBSERVABILITY ONLY — logs, changes nothing.
     *
     * @param reason        the off-canonical reason string (see above)
     * @param best_known_ht best-known height beyond the tip if available
     *                      (< 0 when unknown); local tip height is read here.
     */
    void LogOffCanonicalTransition(const std::string& reason, int64_t best_known_ht) const;

    /**
     * Magnet v1a TEST OBSERVABILITY: number of times LogOffCanonicalTransition
     * has actually emitted (won the edge-trigger latch). Lets the unit test
     * verify exactly-one-emit-per-episode and re-arm — behavior IsOnCanonical()
     * cannot observe. Not used by production code.
     */
    uint64_t OffCanonicalEmitCount() const {
        return m_off_canonical_emit_count.load(std::memory_order_acquire);
    }

    /**
     * v4.3.3 F10 + F15 (Layer-3 round 3 HIGH-1, 2026-05-04): anchor the
     * VDF grace-period clock ONLY when a block at a NEW height connects.
     * Mirrors legacy semantics:
     *   - chain.cpp:622-627 (Case 2: extend-by-one to a NEW height) → anchor.
     *   - chain.cpp:723 (Case 2.5: sibling replacement at SAME height) →
     *     "Do NOT reset m_vdfTipAcceptTime — the grace window is anchored
     *     to the FIRST block at this height, preventing infinite
     *     replacement chains."
     *
     * Predicate: anchor only when `p->nHeight != m_vdfTipAcceptHeight`
     * (forward progress). Pre-F15 the anchor fired on EVERY successful
     * ConnectTip, including Case 2.5 replacements — letting a stream of
     * incoming lower-vdfOutput siblings within the original grace window
     * perpetuate replacements indefinitely. F15 closes that gap.
     *
     * Also gates on:
     *   - Block version >= 4 (VDF blocks).
     *   - p->nHeight >= vdfLotteryActivationHeight (post-VDF activation).
     *   - g_chainParams non-null.
     *
     * Public + virtual-free: callable from the connect-loop and from
     * unit tests directly without setting up a full ActivateBestChainStep
     * fixture.
     *
     * Returns true if the anchor was actually updated, false if the
     * predicate did not fire (already anchored at this height, or
     * not VDF-applicable). Tests use the return value to assert
     * first-arrival-only semantics.
     */
    bool MaybeAnchorVdfGrace(CBlockIndex* p);

    /**
     * v4.0.19: Record an UndoBlock failure for a specific block.
     * Increments counter if same hash as last failure, resets to 1 if different.
     * Sets m_chain_needs_rebuild when threshold reached.
     * Internal — called from DisconnectTip on UndoBlock failure path.
     */
    void RecordUndoFailure(const uint256& blockHash, int height);

    /**
     * v4.0.19: Reset undo failure tracking after a successful disconnect.
     * Called whenever DisconnectTip succeeds.
     */
    void ResetUndoFailureCounter();

    /**
     * v4.0.19: Startup-time integrity check for undo data on the active chain.
     *
     * Walks back up to probeDepth blocks from the current tip and confirms that
     * each block has a corresponding undo_<hash> entry in the UTXO LevelDB.
     * Catches the missing-undo-data corruption mode that causes reorg loops
     * (incident 2026-04-25). The check is cheap — one LevelDB Get per block,
     * called once at startup.
     *
     * If any probed block is missing its undo entry, fills the out parameters
     * with the FIRST missing block (closest to tip) and returns false.
     *
     * @param probeDepth Maximum number of blocks to walk back from tip
     * @param outMissingHash Receives the hash of the first missing-undo block
     * @param outMissingHeight Receives that block's height
     * @return true if all probed blocks have undo data (or chain is empty);
     *         false if any block is missing undo (out params populated)
     */
    bool VerifyRecentUndoIntegrity(int probeDepth,
                                   uint256& outMissingHash,
                                   int& outMissingHeight) const;

    /**
     * v4.4 Block 6: ChainstateIntegrityMonitor support — build a
     * (height, blockHash) snapshot of the most-recent windowBlocks of the
     * active chain, under a brief cs_main acquisition. Released on return.
     * The monitor walks the resulting vector lock-free (no cs_main held
     * during LevelDB reads).
     *
     * Returns an empty vector if the chain is too short, has no tip, or
     * windowBlocks <= 0. Heights in the returned vector are NOT clamped to
     * 1; if the chain is shorter than windowBlocks, the snapshot includes
     * everything from height 1 to the tip (genesis at height 0 is excluded
     * to mirror the genesis-exempt semantic in VerifyRecentUndoIntegrity).
     *
     * Pair ordering: descending height (tip first, oldest last) — matches
     * the pprev walk order.
     */
    std::vector<std::pair<int, uint256>> SnapshotIntegrityWindow(int windowBlocks) const;

    /**
     * v4.4 Block 6: ChainstateIntegrityMonitor revalidation gate (Inverse
     * Adversarial traps 2A + 2B). Under FRESH cs_main acquisition, walk back
     * from the current tip via pprev to the block at `height` and compare
     * its hash to `expectedHash`.
     *
     * Two outcomes:
     *   - Hashes match (block is still on the active chain): the failure
     *     represents real corruption. Calls onConfirmedCorruption() WHILE
     *     STILL HOLDING cs_main (trap 2B — marker write must happen under
     *     the same lock acquisition as the revalidation decision). Returns
     *     true.
     *   - Hashes differ (a reorg disconnected the snapshotted block; its
     *     undo entry was deleted by UndoBlock per utxo_set.cpp:881-882): the
     *     failure is an orphan-skip, not corruption. onConfirmedCorruption
     *     is NOT called. Returns false.
     *
     * The callback runs synchronously inside cs_main, so it MUST be quick
     * and non-recursive into any code that takes cs_main again (no risk
     * here since the mutex is recursive, but minimise lock-hold anyway).
     */
    bool RevalidateUnderCsMain(int height,
                               const uint256& expectedHash,
                               const std::function<void()>& onConfirmedCorruption) const;

    /**
     * Get current chain tip (most work)
     * CRITICAL-1 FIX: Now implemented in .cpp with mutex protection
     *
     * ⚠️ RELEASED POINTER. This takes cs_main, reads pindexTip, and RELEASES
     * cs_main before returning. The CBlockIndex it points at is owned by
     * mapBlockIndex and can be destroyed by EvictLowestWorkLeafNotPinned the
     * moment this returns. Dereferencing the result — including a
     * GetAncestor/pprev walk — with cs_main NOT held is a use-after-free
     * (register P2P-16). Use GetAncestorHashes() when you need chain data
     * across a lock-free window; that returns VALUES.
     */
    CBlockIndex* GetTip() const;

    /**
     * P2P-16: resolve ancestor hashes BY VALUE, under cs_main.
     *
     * Answers "what is the block hash at each of these heights on the current
     * best chain?" in ONE cs_main acquisition, returning copies. The caller
     * can then hold and use the answers with no lock at all, because there is
     * no longer a pointer whose target can be freed underneath it.
     *
     * This exists for POINTER LIFETIME, not lock order (P2P-16): a CBlockIndex*
     * handed out of cs_main can be freed by the evictor before the caller
     * dereferences it, so the walk resolves VALUES under one cs_main hold.
     * Taking cs_main under cs_headers is the ratified FORWARD direction
     * (FORWARD = cs_headers -> cs_main; see "LOCK ORDER" at MainLockGuard below)
     * and GetLocatorImpl does exactly that through ResolveLocatorHashes. What is
     * forbidden is holding the POINTER across the release, not the nested
     * acquisition.
     * [HISTORICAL: an earlier version of this comment said the nested
     * acquisition "is the exact inversion P2P-14/15 closed". It is not; #183
     * removed the REVERSE edge (cs_main -> cs_headers, the tip callback).]
     *
     * @param heights  Heights to resolve. Order is preserved.
     * @param tipHeightOut  Optional. Receives the tip height read under the SAME
     *        cs_main acquisition that resolved the hashes, so a caller can build
     *        a COHERENT snapshot instead of pairing these hashes with a height
     *        read at some other moment (external review, PR #194).
     * @return One entry per requested height, in the same order. An entry is
     *         a NULL uint256 when that height is not on the current best chain
     *         (above the tip, or below genesis) — callers must handle that, as
     *         they already had to handle GetAncestor() returning nullptr.
     */
    std::vector<uint256> GetAncestorHashes(const std::vector<int>& heights,
                                           int* tipHeightOut = nullptr) const;

    /**
     * The block index's records for `startHash` and its ancestors, nearest first (startHash itself is
     * element 0), at most `maxDepth` of them, stopping early at the genesis block or at a block with no
     * index entry. Walked and copied inside ONE cs_main hold (cs_main is taken and released here; the
     * caller holds no other lock), so no CBlockIndex* leaves the lock (register P2P-16). Empty when
     * `startHash` has no index entry.
     */
    std::vector<ActivatedAncestor> GetActivatedAncestors(const uint256& startHash, int maxDepth) const;

    /**
     * P2P-16: resolve a locator's chainstate side under ONE cs_main hold.
     *
     * Exists because the two-call shape it replaces could not keep its promise:
     * a caller that reads the tip height and THEN asks for hashes takes cs_main
     * twice, and the tip can move in between — so the height and the hashes come
     * from different chain states. The comment there claimed coherence the code
     * did not provide, which is the same defect class as the dropped-entry bug
     * this whole row is about.
     *
     * The schedule is passed IN, so the chainstate never learns locator
     * semantics: this reads the tip, applies `pattern` to
     * max(tip, headersHeight), keeps the heights at or below the tip, resolves
     * them, and returns everything from inside a single acquisition.
     *
     * @param headersHeight  The peeked best-header height (may be stale; that is
     *                       fine — the returned triple is self-consistent, which
     *                       is what a locator needs).
     * @param pattern        The locator height schedule. Passing it in keeps the
     *                       resolver and the walk on ONE definition.
     * @param heightsOut     The heights actually resolved, in order.
     * @param tipHeightOut   The tip height read under the SAME hold.
     * @return One hash per entry of heightsOut, same order; null where absent.
     */
    /**
     * P2P-16 F2: the active chain as VALUES, for bulk consumers.
     *
     * CHeadersManager::BulkLoadHeaders used to take std::vector<CBlockIndex*>
     * that its callers built by walking pprev from GetTip() with cs_main
     * RELEASED, then dereferenced them under cs_headers. Latent today (startup
     * only, P2P not yet running) but it is the released-pointer shape in the very
     * translation unit the P2P-16 guard watches, and it falsified this PR's claim
     * that nothing downstream holds a chainstate pointer.
     *
     * The walk happens here, under cs_main, and only copies leave.
     *
     * @return The active chain in ASCENDING height order (genesis first), which
     *         is the order BulkLoadHeaders needs so each entry's parent is
     *         already present.
     */
    std::vector<ActiveChainHeader> GetActiveChainHeaders() const;

    std::vector<uint256> ResolveLocatorHashes(int headersHeight,
                                              std::vector<int> (*pattern)(int),
                                              std::vector<int>& heightsOut,
                                              int& tipHeightOut) const;

    /**
     * Set chain tip (used during initialization)
     * CRITICAL-1 FIX: Now implemented in .cpp with mutex protection
     */
    void SetTip(CBlockIndex* pindex);

    /**
     * Test-only: Set tip without mapBlockIndex invariant check.
     * Used by unit tests that construct CBlockIndex objects directly.
     */
    void SetTipForTest(CBlockIndex* pindex) { pindexTip = pindex; m_chainTipsCacheDirty = true; }

    /**
     * Add (or merge) a block index entry in the in-memory map.
     *
     * HIGH-C001 FIX: Takes unique_ptr for automatic ownership transfer.
     *
     * Phase 11 ABI flag-merge semantics: if an entry for `hash` already
     * exists (normal during the headers-sync → block-data sequence on
     * the new peer manager / chain selector path), this MERGES the new
     * entry's nStatus bits into the existing entry via bitwise OR, and
     * adopts a previously-null pprev pointer if the new caller supplies
     * one. The incoming `pindex` is dropped on the merge path.
     *
     * Topology must agree on duplicate calls — same height, same chain
     * work, same parent (when both have one). Disagreement trips a
     * ConsensusInvariant.
     *
     * Returns true on first-time add OR successful merge. Returns false
     * only when `pindex == nullptr`. Aborts via Invariant/ConsensusInvariant
     * on hash mismatch, missing parent, or topology disagreement.
     *
     * This replaces the v4.1 silent-return-false-on-duplicate semantics
     * that left header-prepopulated entries stuck at BLOCK_VALID_HEADER
     * forever (SYD mainnet IBD silent-drop, 2026-05-02).
     */
    bool AddBlockIndex(const uint256& hash, std::unique_ptr<CBlockIndex> pindex);

    /**
     * PR #129 HIGH-1: scoped hold of cs_main, for the ONE pattern that needs it.
     *
     * THE BUG THIS EXISTS TO CLOSE. Every CChainState method acquires and
     * RELEASES cs_main individually, so a caller that does
     *
     *     pprev = GetBlockIndex(prevHash);   // lock taken AND released
     *     ... build a CBlockIndex from pprev ...
     *     AddBlockIndex(hash, std::move(pindex));   // lock re-taken
     *
     * is holding a raw CBlockIndex* on its own stack across a lock release.
     * A concurrent EvictLowestWorkLeafNotPinned on another thread can free
     * `pprev` in that window: it is a leaf (the child is not inserted yet, so
     * in-degree 0), header-only entries are never candidates, and the lowest-work
     * unpinned leaf is exactly what eviction selects. The caller then dereferences
     * freed memory and — worse — STORES the dangling pointer permanently into
     * mapBlockIndex as the new entry's pprev. That is the identical end state to
     * the v4.5.0 interior-node dangle, reached through a different door.
     *
     * The eviction-safety argument in EvictLowestWorkLeafNotPinned reasons about
     * pointers held INSIDE mapBlockIndex plus the enumerated cached-member holders
     * in the landmine ledger. It does not cover STACK-LOCAL holders across a lock
     * release, and cannot: they are invisible to it.
     *
     * WHAT THIS GUARD IS FOR — STATED AS PROPERTIES, NOT AS A SPAN. Two things
     * have to hold, and any arrangement of locking that delivers both is correct:
     *
     *   (a) NO DEREFERENCE OF A RESOLVED CBlockIndex* AFTER cs_main IS RELEASED.
     *       GetBlockIndex takes cs_main, looks up, and releases it before
     *       returning, so the returned pointer is only meaningful while a lock is
     *       still held. "Dereference" includes a WALK: GetNextWorkRequired follows
     *       pprev, so passing it a resolved pointer is a chain of unlocked derefs,
     *       not one — which is how the second instance in
     *       CBlockValidationQueue::QueueBlock survived the fix for the first.
     *   (b) PIN PUBLICATION UNDER cs_main. The evictor snapshots the pending-hash
     *       set under cs_main and deletes under the same cs_main, so a producer
     *       that publishes under m_queue_mutex alone loses a snapshot→publish→
     *       delete race that has nothing to do with the queue mutex. Publishing
     *       under cs_main makes admission atomic against an eviction in flight.
     *
     * WHY THAT PHRASING MATTERS. A review of PR #129 asked for ONE guard spanning
     * resolve → nStatus → publication in QueueBlock. That span holds cs_main
     * across CheckProofOfWorkDFMP on the block-admission path — cs_main is what
     * block processing, ActivateBestChain and the RPC tip cache contend on — so it
     * would have bought the two properties AND a contention regression. Three
     * narrow guards buy the properties alone. The properties are the requirement;
     * the span is an implementation choice, and a future edit should be checked
     * against (a) and (b), not against how many guards there are.
     *
     * THE CRITICAL SECTION IS EXACTLY [resolve pprev, insert the child]. Once the
     * child is in the map pointing at pprev, pprev has in-degree >= 1, is no longer
     * a leaf, and is ineligible for eviction. Before that instant it is naked.
     * Holding cs_main across those two calls is the whole fix.
     *
     * ⚠️ THIS GUARD IS APPLIED AT TWO SITES. THE CLASS IS LIVE AT **AT LEAST FIVE**
     * MORE, AND THE LIST BELOW IS A FLOOR, NOT A CENSUS (external panel /
     * non-author reader). Everything above describes what the guard does where it
     * is used; it is not a statement that the resolve→deref race is closed in the
     * node. It is not.
     *
     * ⚠️ "FOUR MORE" WAS ITSELF AN OVERCLAIM and is corrected here. The reader
     * found a FIFTH in this PR's own file — block_validation_queue.cpp QueueBlock,
     * `GetBlockIndex(block.hashPrevBlock)` then `pParent->nStatus`, resolved and
     * dereferenced across a cs_main release — and there are ~61 `GetBlockIndex(`
     * call sites across block_processing / block_validation_queue /
     * dilithion-node / dilv-node / ibd_coordinator / headers_manager /
     * orphan_manager that have never been swept for this shape. A hand-listed set
     * of sites read as a complete enumeration is exactly the defect
     * "a-fix-aimed-at-a-site-leaves-siblings" describes; the ENUMERATION itself is
     * a #193 deliverable, mechanical and grep-driven, not another hand count.
     *
     * The named ones so far:
     *
     *   src/node/block_processing.cpp:1094 → :1274 → :1281 → :1287
     *       resolve pprev, deref pprev->nHeight, LevelDB WriteBlockIndex, add.
     *       This file contains ZERO occurrences of cs_main or MainLockGuard, and
     *       the disk write sits INSIDE the window, so it is the widest of the six.
     *   src/node/dilithion-node.cpp:6413 → :6432
     *   src/node/dilithion-node.cpp:6622 → :6650
     *   src/node/dilv-node.cpp:6431 → :6459
     *   src/node/block_validation_queue.cpp — QueueBlock: GetBlockIndex(
     *       block.hashPrevBlock) then pParent->nStatus, across a cs_main release.
     *       In THIS PR's own file, pre-existing, unpinned.
     *
     * The FOREIGN-FILE ones are PRE-EXISTING and are fixed in the sibling PR, not
     * here — widenings of the hottest lock in the node need their own deadlock
     * argument against the queue mutex and ActivateBestChain, plus a TSan run
     * with a positive control and a test that goes RED by freeing the parent in
     * the window. That work does not belong inside a fold.
     *
     * The cap reduction rides with them for the same reason: eviction is
     * attacker-triggerable by header spam at any cap, so the cap does not create
     * or remove this race — it only prices the trigger. Lowering it while the
     * four sites are open would make a live class ~10x cheaper to reach.
     *
     * WHY A GUARD RATHER THAN A NEW ATOMIC METHOD. The two call sites build
     * materially different CBlockIndex objects (a header-only entry with
     * BLOCK_VALID_HEADER and a sequence id, vs. a received block with
     * MarkBlockReceived and a LevelDB write), and both run caller-specific checks
     * against pprev in between. Folding them into one CChainState method would
     * either need a callback invoked under the lock or duplicate the divergent
     * logic. A guard keeps each call site's semantics byte-identical and makes the
     * change reviewable as "the lock is now held across this region", nothing else.
     *
     * SELF-DEADLOCK IS SAFE. cs_main is a recursive_mutex (BUG #200), so the
     * acquisitions inside GetBlockIndex / AddBlockIndex / EvictLowestWorkLeafNotPinned
     * nest as no-ops while this guard is held.
     *
     * LOCK ORDER — read this before adding a third use site.
     *
     * vs. m_queue_mutex: CLEAN. The documented order is cs_main -> queue mutex
     * (eviction holds cs_main and calls GetPendingBlockHashes, which takes
     * m_queue_mutex). CBlockValidationQueue::ProcessBlock is invoked at
     * block_validation_queue.cpp:307, AFTER the worker's m_queue_mutex scope closes
     * at :299, and nothing under either guard takes m_queue_mutex, m_stats_mutex or
     * a watchdog lock. Taking m_queue_mutex first and then cs_main WOULD invert the
     * order — do NOT use this guard anywhere that already holds the queue mutex.
     *
     * LOCK ORDER - cs_headers vs cs_main (ratified P2P-14/15, PR #183; re-verified
     * v4.6.0 lock-order census at 7a5374e9):
     *
     *     cs_headers  ->  cs_main  ->  CIdentityDB::m_mutex (leaf)
     *                     cs_main  ->  m_queue_mutex
     *                     cs_main  ->  g_block_bytes_mutex  ->  cs_db
     *
     * Vocabulary, fixed: FORWARD = cs_headers -> cs_main (live, ratified).
     * REVERSE = cs_main -> cs_headers (removed by #183).
     *
     *   * Code holding cs_headers MAY take cs_main (recursive). Live sites:
     *     ProcessHeaders (headers_manager.cpp:565 -> ProcessNewHeader :690/:912),
     *     ProcessHeadersWithDoSProtection (:1142), OnBlockActivated (:1541 ->
     *     :1599/:1625), GetLocatorImpl (:1764), the async workers (:3831 ->
     *     :3935/:4023), InvalidateHeaderIf (:2687 -> the premise's MainLockGuard,
     *     block_processing.cpp:551).
     *   * Code holding cs_main MUST NOT call ANY CHeadersManager method (every
     *     public one takes cs_headers), directly or through a callback. The tip
     *     callback is the only CChainState -> CHeadersManager route and it fires
     *     with cs_main RELEASED (TipNotifyDrain, chain.cpp:3232 /
     *     DrainTipNotifications :6598); that holds only while NO caller of
     *     ActivateBestChain holds a MainLockGuard (cs_main is recursive). The
     *     connect/disconnect callbacks fire WITH cs_main HELD and therefore must
     *     never reach CHeadersManager.
     *   * cs_main has no edge to or from net.h's cs_headers -> cs_vNodes ->
     *     cs_peers -> cs_nodes chain: it sits BELOW cs_headers and nothing under
     *     it calls a peer/connman method; peers.cpp reads only the lock-free
     *     GetHeight().
     *   * Historical, do not re-cite as live: "cs_main -> cs_headers via
     *     OnBlockActivated under ActivateBestChain" (removed by #183); "taking
     *     cs_main under cs_headers is the inversion P2P-14/15 closed" (wrong
     *     direction - the closed edge was cs_main -> cs_headers); the
     *     ":222/:369/:546/:689" line cites (moved).
     *   * Regression guard: p2p14_lock_inversion_tsan_tests - registered +
     *     invalidate-if arms clean, inverted-control arm REPORTS
     *     (scripts/run_p2p14_lock_inversion_tsan.sh).
     *
     * The ActivateBestChain callers measured [held: -] at 7a5374e9 (all eleven):
     * block_processing.cpp:2087/:2625, block_validation_queue.cpp:948 (its
     * MainLockGuard scope :898 closes at :944), fork_manager.cpp:834,
     * chain_selector_impl.cpp:213, chain.cpp:2825 (DeliverVDFFactRepairBlock, a
     * free function), dilithion-node.cpp:3308/:7102/:7314, dilv-node.cpp:3185/:7003.
     * Adding a caller means re-measuring this list; adding a MainLockGuard
     * around one silently restores the deadlock while every test passes.
     *
     * SCOPE IT TIGHTLY. Widening a cs_main hold is contention, not deadlock
     * exposure, but it is the lock block processing, ActivateBestChain and the
     * RPC tip-cache all contend on. Hold it across the resolve->insert region
     * and nothing more.
     *
     * [HISTORICAL: the "textbook ABBA" paragraph and the :222/:369/:546/:689
     * cites were true at f47b9b24 and are kept only in git history.]
     */
    class MainLockGuard {
    public:
        explicit MainLockGuard(CChainState& chainstate)
            : m_lock(chainstate.cs_main) {}
        MainLockGuard(const MainLockGuard&) = delete;
        MainLockGuard& operator=(const MainLockGuard&) = delete;
    private:
        std::lock_guard<std::recursive_mutex> m_lock;
    };

    /**
     * Get block index by hash
     * Returns nullptr if not found
     *
     * PR #129 HIGH-1: the returned raw pointer is only guaranteed valid while
     * cs_main is held. If you intend to dereference it, or store it, after any
     * other CChainState call returns, you MUST hold a MainLockGuard across the
     * whole region — a concurrent evictor can free it otherwise. See MainLockGuard.
     */
    CBlockIndex* GetBlockIndex(const uint256& hash);

    /**
     * P2P-14/15 §0.3-POST: read a block's height BY VALUE, under cs_main.
     *
     * GetBlockIndex above acquires cs_main, releases it, and hands back a raw
     * pointer. Every caller that dereferences that pointer without separately
     * holding cs_main is racing the eviction path — the shape LP10 measured
     * under TSan at 6353bc33 ("a mutex on one side buys nothing").
     *
     * CHeadersManager::OnBlockActivated did exactly that, and got away with it
     * ONLY because its caller (ConnectTip → NotifyTipUpdate) still held cs_main
     * — a dependency its own comment relied on. The P2P-14/15 fix fires that
     * callback with cs_main RELEASED, which removed the guarantee. Snapshotting
     * the callback's parameters does NOT cover this: it is a second, internal
     * pointer.
     *
     * So: return the value, never the pointer. The read and the dereference
     * happen inside one lock scope.
     *
     * @param hash      block to look up
     * @param heightOut set to the block's height on success, untouched on failure
     * @return true if the block index exists
     */
    bool GetBlockHeightByHash(const uint256& hash, int& heightOut) const;

    /**
     * Read a block's height AND cumulative chainwork BY VALUE, under cs_main.
     *
     * The block index is the record of an activated block's height and
     * chainwork. The tip-update callback consumer (CHeadersManager::
     * OnBlockActivated) takes both from here, with cs_main released and
     * cs_headers not yet held, so the manager never derives them from its own
     * parent link and never reaches into the chainstate while holding cs_headers.
     * Both values are copied inside one lock scope; nothing escapes.
     *
     * @param hash          block to look up
     * @param heightOut     set to the block's height on success, untouched on failure
     * @param chainWorkOut  set to the block's cumulative chainwork on success, untouched on failure
     * @return true if the block index exists
     */
    bool GetBlockHeightAndChainWorkByHash(const uint256& hash, int& heightOut, uint256& chainWorkOut) const;

    /**
     * Check if block index exists in memory
     */
    bool HasBlockIndex(const uint256& hash) const;

    /**
     * IsCheckpointAnchored — is the block (nHeight, hash) a PROVEN ancestor of
     * a shipped checkpoint at height >= nHeight?
     *
     * Finds the LOWEST checkpoint at height >= nHeight, looks up its block
     * index and requires the checkpoint's ancestor at nHeight to be this hash
     * (O(log n) via pskip). No checkpoint above / no index for it yet /
     * different ancestor => false (not proven => callers run full checks).
     * Feeds the fCheckpointAnchored arm of ConnectPathMaySkipDFMPChecks for
     * ConnectTip AND the arrival-time CheckProofOfWorkDFMP callers so every
     * seam uses one anchor proof.
     */
    bool IsCheckpointAnchored(int nHeight, const uint256& hash);

    /**
     * Tri-state form of IsCheckpointAnchored.
     *
     * The boolean form collapses two very different situations into `false`:
     *
     *   NOT_ANCHORED  — the anchoring checkpoint IS indexed and its ancestor at
     *                   nHeight is a DIFFERENT hash. This is EVIDENCE: the block
     *                   is provably not canonical history.
     *   INDETERMINATE — there is a checkpoint above nHeight but its header is
     *                   not (yet) in mapBlockIndex, or is indexed at the wrong
     *                   height. This is ABSENCE of evidence — typical during
     *                   reindex or before headers sync has reached the
     *                   checkpoint — and says nothing about the block.
     *
     * Collapsing them silently disables the DFMP assume-valid skip, so a
     * synced node re-connecting canonical AVH-window history runs
     * identity-DB/tracker-dependent checks the network never enforced on those
     * blocks — and a false reject then gets PERSISTED as BLOCK_FAILED_VALID,
     * permanently exiling a canonical block. ConnectTip uses this tri-state to
     * keep running the full checks (no security relaxation) while refusing to
     * PERSIST a verdict reached without anchor evidence.
     *
     * NO_CHECKPOINT_ABOVE is deliberately grouped with NOT_ANCHORED: a network
     * with no checkpoint above nHeight (regtest, or any height past the highest
     * checkpoint) is a permanent, config-determined state, not a transient
     * gap — treating it as indeterminate would suppress branding forever.
     */
    enum class CheckpointAnchorState {
        ANCHORED,        // proven ancestor of an indexed checkpoint
        NOT_ANCHORED,    // checkpoint indexed, ancestor differs / none above
        INDETERMINATE    // checkpoint exists above but is not indexed yet
    };
    CheckpointAnchorState GetCheckpointAnchorState(int nHeight, const uint256& hash);

    /**
     * Phase 6 PR6.1: number of entries in mapBlockIndex.
     * Used by the cap-eviction checks in ChainSelectorAdapter::ProcessNewHeader
     * and CBlockValidationQueue::ProcessBlock.
     *
     * TAKES cs_main. This used to read
     * `mapBlockIndex.size()` unlocked, excused by the comment "Read is racy
     * without cs_main but the cap is sized for sustained-attack-rate so
     * race-window overshoot is irrelevant."
     *
     * THAT EXCUSE ANSWERED THE WRONG OBJECTION. It defends a stale VALUE, and a
     * stale value genuinely would be harmless here — the cap is advisory. But
     * `std::map::size()` executing concurrently with `erase()` or `operator[]`
     * on another thread is a DATA RACE and therefore undefined behaviour,
     * whatever the number is used for afterwards. Three threads reach these
     * paths (the P2P message handler and the header-validation worker via
     * ProcessNewHeader, plus the queue worker), and eviction erases from this
     * very map, so the race is reachable rather than theoretical.
     *
     * cs_main is a RECURSIVE mutex and is `mutable`, so this is safe to call
     * from a const context and from callers that already hold it — which the
     * queue path does.
     */
    size_t GetBlockIndexSize() const {
        std::lock_guard<std::recursive_mutex> lock(cs_main);
        return mapBlockIndex.size();
    }

    /**
     * Phase 6 PR6.1 (v1.5 §3.2 + Cursor v1.5+ A1): evict the lowest-work
     * UNPINNED LEAF to make room for a new pre-validation header. Called by
     * ChainSelectorAdapter when mapBlockIndex hits nMapBlockIndexCap.
     *
     * LEAF-ONLY INVARIANT (the v4.5.0-pull fix). mapBlockIndex owns its
     * CBlockIndex via unique_ptr, but surviving entries reference their
     * parent by a RAW pprev pointer (dereferenced in ~50 places across
     * chain.cpp: FindMostWorkChain, MarkBlockAsFailed, GetChainTips, FindFork,
     * etc.). The prior implementation evicted the lowest-work entry not on the
     * active chain — which can be an INTERIOR fork node whose higher-work
     * child still points at it via pprev. Freeing it dangled the child's pprev
     * → use-after-free on the next chain walk. This version frees ONLY a leaf:
     * an entry with in-degree 0 in the pprev graph (no surviving entry names
     * it as pprev) that is also not in the pinned set.
     *
     * PINNED SET (never evicted, even if it is a leaf) — ALL FOUR CLAUSES. This
     * list used to stop after the first two, which understated what the evictor
     * refuses to touch and therefore understated the memory floor:
     *   (a) every ancestor of pindexTip (the active chain);
     *   (b) every entry in m_setBlockIndexCandidates AND all their pprev
     *       ancestors (the chain selector's activation-reachable set). Note:
     *       pindexBestHeader does NOT exist on CChainState; best-header tracking
     *       lives in the separate CHeadersManager.
     *   (c) every entry with BLOCK_HAVE_DATA but validity below
     *       BLOCK_VALID_TRANSACTIONS — defense-in-depth for a future split
     *       ingress path; no current path produces that state.
     *   (d) every hash the block-validation queue reports as pending (queued +
     *       the single in-flight block) AND their pprev ancestors — a LIVENESS
     *       pin, so a cascade cannot free a queued block's parent.
     *
     * ⚠️ CORRECTED: clause (b) previously claimed it
     * "also covers the best-header tip whenever it has a block-index entry, since
     * such a tip is a candidate". FALSE. IsBlockACandidateForActivation() requires
     * BLOCK_VALID_TRANSACTIONS and explicitly excludes BLOCK_VALID_HEADER entries,
     * so a header-only best-header tip is exactly what clause (b) does NOT pin.
     * That is correct behaviour — an un-downloaded header tip is re-obtainable by
     * PEER RE-ANNOUNCEMENT if that fork ever becomes the most-work chain — but the
     * old wording promised protection that nothing provides.
     *
     * (An earlier version of this paragraph said "re-obtainable from
     * CHeadersManager's separate unbounded mapHeaders". WRONG, and wrong against
     * an explicit warning ~20 lines below in this same file: mapHeaders is itself
     * capped and PruneOrphanedHeaders erases non-best-chain headers behind the
     * tip. Recovery-safety rests on peer re-announcement, never on a second
     * unbounded store. Caught by the non-author reader.)
     *
     * WHAT BOUNDS THE PINNED SET, since an advisory cap makes it the real memory
     * floor: every m_setBlockIndexCandidates.insert — there are exactly three, two
     * in the useNewPath arm of the connect path (the arriving block, and the
     * active tip, which is already pinned by clause (a)) and one in
     * RecomputeCandidates() — is gated by
     * IsBlockACandidateForActivation, which requires
     * >= BLOCK_VALID_TRANSACTIONS. Header spam CANNOT grow the pinned set.
     *
     * WHAT IT DOES COST, stated at the weaker true value: PoW-valid BLOCK DATA at
     * the fork point's difficulty. NOT "a fully validated block at the real
     * difficulty",
     * which is what this paragraph used to claim and which overstates the barrier
     * — MarkBlockReceived() (block_index.h) sets BLOCK_HAVE_DATA and raises
     * validity to BLOCK_VALID_TRANSACTIONS in ONE op ON RECEIPT, and the
     * connect-path insert runs before ConnectTip has ruled on the block. The
     * Two further claims that stood here are REMOVED rather than softened
     * (review finding), because neither is proven by the
     * gates above and a security argument must not carry more than it shows:
     *   - "pinned only TRANSIENTLY until activation resolves the entry" — the
     *     prune in RecomputeCandidates drops strictly-LOWER-work candidates only,
     *     so equal-work alternatives persist until work advances, and
     *     RecomputeCandidates can repopulate them. Residency is not bounded by
     *     activation.
     *   - "not remotely exhaustible" — that is a conclusion about an attacker's
     *     whole budget, and the gates do not establish it.
     * WHAT THE GATES DO PROVE, and all this paragraph should be read as claiming:
     * header-only entries can NEVER pin, and pinning requires PoW-bearing block
     * data at the fork point's difficulty. Size the pinned set from that, and do
     * not inherit a stronger conclusion from this comment.
     *
     * If that gate ever admits header-only entries, the advisory cap becomes
     * remotely exhaustible and this argument has to be redone.
     *
     * (Cited BY SYMBOL. This paragraph previously gave line numbers — chain.cpp:761
     * and :3109 — which had drifted TWICE within this PR by the time a reviewer
     * read them. The chain.cpp twin of this text was corrected first and this
     * header copy was missed, which is the same leaves-siblings shape the PR keeps
     * producing; both are now symbol-cited so neither can drift again.)
     *
     * ALGORITHM — REWRITTEN, and this docstring described the OLD one until
     * it was caught sitting next to the lemma that replaced it. It used to
     * say "build an in-degree map over mapBlockIndex, build the pinned set, then
     * evict"; that is the O(n)-per-call routine this PR removed, and a reader
     * would have taken the cost model from it.
     *
     * What it does NOW:
     *   1. O(1) EARLY-OUT: if mapBlockIndex.size() <= active chain length the
     *      index IS the active chain, everything is pinned by clause (a), and
     *      there is nothing to evict. Return immediately, building nothing.
     *   2. Take ONE snapshot of the pending-block hashes (not one per candidate).
     *   3. Select from m_evictableLeaves, which is maintained INCREMENTALLY at the
     *      four sites above and ordered lowest-(work, hash) first — so the victim
     *      is at begin() and selection is O(log n), not a scan.
     *   4. Pinnedness is four DIRECT tests (IsLeafPinnedDirect), never an ancestor
     *      walk: by the leaf lemma a leaf cannot be pinned transitively.
     *   5. Erase, maintain the index, repeat. A freed leaf's parent may become a
     *      leaf, and LeafIndexOnErase inserts it the moment its in-degree hits 0,
     *      so cascades still work with no rescan.
     *
     * No in-degree map and no pinned set are BUILT per call any more; both are
     * standing state. Measured effect at a 500K index: 485 ms and 43 MB of
     * transient per over-cap insert became 0.008 ms and 0 KB (CON-27).
     *
     * nChainWork comparisons use ChainWorkGreaterThan (chainWork is NOT
     * memcmp-comparable). Holds cs_main throughout.
     *
     * NOT consensus-affecting: an evicted leaf is a non-active-chain tip — never
     * the active chain, a reorg candidate, an ancestor of either, or an in-flight
     * (HAVE_DATA-not-VALID_TRANSACTIONS) block (all pinned). Recovery-safety does
     * NOT rest on "mapHeaders is unbounded" (it is not — mapHeaders is itself
     * capped and PruneOrphanedHeaders erases non-best-chain headers more than
     * ORPHAN_HEADER_EXPIRY_BLOCKS behind tip). The real basis: an evicted fork
     * tip's header is re-obtainable via PEER RE-ANNOUNCEMENT — if that fork ever
     * becomes the most-work chain, peers re-feed its headers and blocks and the
     * node re-derives the index. This matches Bitcoin Core's behaviour (a bounded
     * index converges on peer re-feed; it is not a hard split). Eviction therefore
     * never changes which chain a node ultimately accepts — it only bounds memory.
     *
     * @param target_max stop once mapBlockIndex.size() <= target_max (the
     *        caller passes cap-1 to make room for exactly one new header).
     *        target_max == 0 means "drain EVERY eligible leaf" — TEST/DIAGNOSTIC
     *        USE ONLY. LOW-c (PR #129 re-red-team): the prior signature gave this
     *        a DEFAULT ARGUMENT of 0, so a production caller that omitted the
     *        argument would silently drain the whole index. The default arg has
     *        been REMOVED — every caller must now pass an explicit target_max, so
     *        the destructive "drain all" path can only be reached by explicitly
     *        writing 0 (self-documenting). Production code always passes cap-1.
     *
     * @return true if AT LEAST ONE entry was evicted; false if nothing eligible
     *         was found.
     *
     * ⚠️ TRUE DOES NOT MEAN "REACHED target_max", AND CALLERS MUST NOT READ IT
     * THAT WAY. The value is `evicted_any`. A run that frees three leaves and is
     * still over the cap returns TRUE. A caller that wants to know whether the
     * cap was actually met must re-read GetBlockIndexSize() — not test this
     * return. That distinction is not academic: the over-cap log in
     * ChainSelectorAdapter::ProcessNewHeader was written as `if (!Evict(...))`
     * and was therefore SILENT in precisely the state it existed to report
     * (freed some, still over cap), which is the defect the external panel
     * caught. Its sibling in block_validation_queue.cpp had it right.
     *
     * ⚠️ TWO CLAIMS THAT USED TO STAND HERE WERE FALSE and are removed rather
     * than softened:
     *   - "caller falls back to fail-closed reject" — NO CALLER DOES ANY LONGER.
     *     Both production callers treat the cap as ADVISORY and proceed: refusing
     *     to extend the chain is strictly worse than exceeding a soft memory
     *     target. A doc promising fail-closed on a path that deliberately falls
     *     through is worse than no doc.
     *   - "The false case is unreachable at production cap sizes" — it is
     *     reachable, and reproducibly so. Once active height approaches the cap
     *     every entry is a pinned active-chain ancestor, so there is nothing to
     *     evict; regtest (cap 1000) reaches it by ordinary block generation and
     *     src/test/regtest_cap_rejection_tests.cpp demonstrates it. The advisory
     *     semantics exist BECAUSE this case is reachable.
     */
    bool EvictLowestWorkLeafNotPinned(size_t target_max);

    /**
     * Find the last common ancestor between two chains
     * Used to determine fork point during reorganization
     *
     * @param pindex1 Tip of first chain
     * @param pindex2 Tip of second chain
     * @return Pointer to common ancestor, or nullptr if no common ancestor
     *
     * LOCK PRECONDITION: call with cs_main HELD. It walks pprev on both
     * arguments and returns one of them; the walk and the returned pointer
     * are only valid under the lock (the index sync threads call it from
     * inside a MainLockGuard -- tx-index-pnext-race contract §2.2).
     */
    static CBlockIndex* FindFork(CBlockIndex* pindex1, CBlockIndex* pindex2);

    /**
     * Attempt to activate the best chain
     * Compares new block's chain work with current tip
     * If new chain has more work, reorganizes to it
     *
     * @param pindexNew Block index of newly received/mined block
     * @param block Full block data (needed for connecting)
     * @param reorgOccurred Output parameter: set to true if reorg happened
     * @return true if block successfully activated (may or may not cause reorg)
     */
    bool ActivateBestChain(CBlockIndex* pindexNew, const CBlock& block, bool& reorgOccurred);

    /**
     * VDF Distribution: Check if a competing VDF block should replace the current tip.
     * Returns true if pindexNew has a lower vdfOutput (big-endian) AND we're within grace period.
     * Uses HashLessThan() for consensus-safe comparison (NOT uint256::operator<).
     */
    bool ShouldReplaceVDFTip(CBlockIndex* pindexNew, const CBlock* pblockNew = nullptr);

    // =====================================================================
    // DilV window cap / cooldown / consecutive rules (D-DIL-2026-09-24-4).
    // One function, EvaluateVDFWindowRules (consensus/vdf_window_rules.h),
    // decides at every site: ConnectTip, the same-height replacement preflight
    // (Case 2.5 and Case 3b) and the local VDF miner. Each call judges the
    // block on ITS OWN ancestry (pindex->pprev ...), reading per-block facts
    // from m_vdfFacts. Networks where VDFWindowRulesEnabled() is false
    // (Testnet(), DIL) keep their previous tracker path.
    // =====================================================================

    /**
     * Judge `block` (whose index is `pindex`) in `mode`. The candidate's own
     * facts come from `block`, verified against pindex's hash first: bytes that
     * are not the block behind the key give STATE_UNAVAILABLE, never a verdict.
     * No assume-valid gate here: callers apply it. Takes cs_main.
     */
    VDFWindowVerdict EvaluateVDFWindowRulesForBlock(const CBlockIndex* pindex, const CBlock& block,
                                                    VDFWindowMode mode, std::string& why) const;

    /**
     * The replacement preflight shared by Case 2.5 (ShouldReplaceVDFTip) and
     * Case 3b. true = the rules allow pindexNew to replace the tip. On networks
     * running the chain-derived rules it applies the assume-valid gate to
     * pindexNew and then the CONSENSUS rule on pindexNew's own ancestry; any
     * verdict other than PASS (STATE_UNAVAILABLE included) declines. Elsewhere
     * it is the legacy tracker preflight. Never stamps anything: declining a
     * replacement is not a verdict on the block. `unavailable` (optional) is set
     * true iff it declined for STATE_UNAVAILABLE, so the caller can record the
     * candidate for re-activation when the fact's repair lands (B4); a REJECT
     * decline leaves it false.
     */
    bool VDFReplacementPreflight(CBlockIndex* pindexNew, const CBlock& block,
                                 std::string& why, bool* unavailable = nullptr) const;

    /**
     * The proof gate for a replacement candidate, run BEFORE the current tip is
     * disconnected (Case 2.5 and Case 3b). It is the same proof check ConnectTip
     * applies (ConnectPathCheckVDF), so a candidate this declines is one
     * ConnectTip would have refused after the disconnect. true = the proof
     * verifies and the replacement may go ahead. false = declined:
     *  - REJECT: the proof does not verify. That is a verdict on the block, so
     *    the candidate is stamped BLOCK_FAILED_VALID and persisted, exactly as
     *    ConnectTip would. `unavailable` stays false.
     *  - STATE_UNAVAILABLE: this node cannot evaluate the rule. Not a verdict:
     *    nothing is stamped and `unavailable` is set true so the caller can
     *    record the candidate for re-activation.
     * From ChainParams::rewardShapeHeight on it also judges the reward shape
     * (CBlockValidator::CheckRewardShape; a wrong shape is a REJECT), and bytes
     * that are not the block behind the candidate's hash are STATE_UNAVAILABLE.
     * A candidate already stamped BLOCK_FAILED_VALID is declined without
     * re-verifying. A null candidate is declined too (nothing to judge).
     */
    bool VDFReplacementProofGate(CBlockIndex* pindexNew, const CBlock& block,
                                 std::string& why, bool* unavailable = nullptr) const;

    /**
     * The local miner's check (VDF miner, and any future RPC production path):
     * `candidate` must pass the PRODUCTION policy AND the CONSENSUS rule, both
     * judged on the candidate's own parent (candidate.hashPrevBlock) with the
     * candidate's own nTime and coinbase MIK. PASS when the network does not
     * run the chain-derived rules (the caller then uses its legacy path).
     */
    VDFWindowVerdict EvaluateVDFProductionPolicy(const CBlock& candidate, std::string& why) const;

    /**
     * Startup: derive and verify the facts the next connects need — the tip's
     * ancestors down to 200 below it, and side-branch blocks within
     * MAX_REORG_DEPTH of the tip. Never stops startup; a failure is logged and
     * the repair is queued (the rule itself returns STATE_UNAVAILABLE for it).
     */
    void WarmVDFWindowFacts(int& verified, int& failed);

    /** Hashes whose bytes the node must re-fetch (a missing or mismatched fact
     *  was found). Drained by the node's main loop (every node, mining or not),
     *  which asks peers for them; rate-limited per hash.
     *
     *  Timeout-driven retry (W fold round 4, B2): every awaited repair whose
     *  last request is at least the re-fetch interval old is re-queued here, so
     *  a request lost to a failed send, a lost peer or no reply is sent again
     *  until the verified bytes arrive. A pending repair whose index is gone or
     *  judged is dropped. Takes cs_main, then m_vdfRefetchMutex.
     *
     *  Each request carries `attempt`: how many times THIS hash has been
     *  handed out before (W fold round 5, N6). The node picks the peers for a
     *  request from its own attempt count, never from a counter shared by the
     *  whole batch, so every awaited repair reaches every peer within
     *  ceil(peers / 3) of its own requests, however the repairs interleave. */
    struct VDFRefetchRequest {
        uint256 hash;
        int height{0};
        uint64_t attempt{0};
    };
    std::vector<VDFRefetchRequest> TakeVDFFactRefetchBatch();
    /** The same drain without the attempt counts (diagnostics and tests). */
    std::vector<std::pair<uint256, int>> TakeVDFFactRefetchRequests();

    /** Which of `candidates` (the download-eligible peers) a re-fetch round
     *  asks: up to `want` of them, starting at a rotating offset (`round`), so
     *  successive rounds reach every peer instead of re-asking the first three
     *  of a stable list (B2). */
    static std::vector<int> PickVDFRefetchPeers(const std::vector<int>& candidates, size_t want,
                                                uint64_t round);

    /** Per-request peer choice for a drained batch (N6): request r is sent to
     *  PickVDFRefetchPeers(candidates, want, r.attempt). Returns peer -> the
     *  hashes to ask that peer for (one getdata per peer). */
    static std::map<int, std::vector<uint256>> AssignVDFRefetchPeers(
        const std::vector<VDFRefetchRequest>& batch, const std::vector<int>& candidates, size_t want);

    /** Hard caps on the repair bookkeeping (W fold round 5, N5), enforced at
     *  the one insertion site of each record:
     *    awaited repairs   (OnVDFFactFault)            kVDFFactRepairPendingMax
     *    refused targets   (NoteVDFFactRefusedTarget)  kVDFFactRefusedTargetsMax
     *    queued re-fetches (OnVDFFactFault, the drain) kVDFRefetchQueueMax
     *  A full record drops its LOWEST-height existing entry BEFORE inserting
     *  (the least useful to repair or re-activate; the entry being recorded is
     *  always kept, fold round 6); the queue refuses new entries until drained. */
    static constexpr size_t kVDFFactRepairPendingMax = 1024;
    static constexpr size_t kVDFFactRefusedTargetsMax = 256;
    static constexpr size_t kVDFRefetchQueueMax = 1024;

    /** Test / diagnostic access to the facts store. */
    CVDFFactStore& VDFFactStoreForTest() { return m_vdfFacts; }

    /**
     * Fact repair ingestion, consulted by the node's block handler BEFORE
     * ProcessNewBlock. If `block` is the honest body of a block whose
     * window-rule fact repair is pending (its bytes were missing or were not
     * the block behind its key), store it and return true with its hash; the
     * caller then activates that block (see DeliverVDFFactRepairBlock).
     * Identity is the bytes' own header re-hash; the body must commit to the
     * header (merkle) and carry no duplicate transaction or in-block double
     * spend. Judges nothing, stamps nothing, penalises no one: a body that is
     * not the block returns false and is handled exactly as before.
     */
    bool AcceptVDFFactRepairBlock(const CBlock& block, uint256& hashOut);

    /** Diagnostic: activation targets refused because a window-rule fact was
     *  unavailable, and hashes whose bytes a fact repair is waiting for. A
     *  pending repair is consumed when its verified bytes arrive; a refused
     *  target when its re-activation leaves it on the active chain (or it is
     *  judged, gone, or out-worked) — see ActivateBestChain. */
    size_t VDFFactRefusedTargetCount() const;
    /** Diagnostic: whether `hash` is a recorded refused target (cs_main). */
    bool VDFFactRefusedTargetRecorded(const uint256& hash) const;
    size_t VDFFactRepairPendingCount() const;

    /** The stored bytes judged against the TRUSTED side only (N1): the index's
     *  own header (whose hash is the key) decides whether a VDF block is
     *  expected, by the ONE type predicate the version rule and the bytes use,
     *  CBlockHeader::IsVDFBlock(), applied to pindex->header (fold round 6);
     *  the bytes under test never decide whether they are checked.
     *  OK = the bytes are the block (or both are legacy headers, which cannot
     *  be re-hashed cheaply: not judged here, as before); MISMATCH = verifiably
     *  not the block (a body of the other type, a wrong header, a body the
     *  header does not commit to, or a duplicate-trailing-transaction body:
     *  the committed transactions with some duplicated).
     *  Pure: reads no chainstate. */
    static VDFFactStatus VerifyStoredBytesAgainstIndex(const CBlockIndex* pindex, const CBlock& bytes,
                                                       std::string* why);
    /** Diagnostic: whether the LAST ConnectTip call refused for an unavailable
     *  window-rule fact (ConnectTip resets it on entry). */
    bool LastConnectWasVDFFactUnavailable() const { return m_lastConnectVDFFactUnavailable; }
    /** Diagnostic: whether the LAST DisconnectTip call refused because the
     *  stored bytes it must consume were unreadable or not the block, and
     *  queued their repair (DisconnectTip resets it on entry). (N2) */
    bool LastDisconnectQueuedVDFRepair() const { return m_lastDisconnectVDFRepairQueued; }

    /** TEST-ONLY (declared unconditionally, DEFINED in chain.cpp only under
     *  DILITHION_TEST_HOOKS, like the Set*Override setters): the per-hash
     *  re-fetch rate limit (30 s in production). */
    void SetTestVDFRefetchInterval(std::chrono::seconds interval);

    /** Rollout monitor (contract section 7 R3 / AC-18): how many VDF blocks
     *  passed the CONSENSUS window rules on the connect path, and how many of
     *  those FAIL the PRODUCTION view (today's direct-extension view: a block a
     *  not-yet-upgraded node rejects when it arrives first). Diagnostic only. */
    void GetVDFWindowShadowCounts(uint64_t& judged, uint64_t& productionFail) const {
        judged = m_vdfShadowJudged.load(std::memory_order_relaxed);
        productionFail = m_vdfShadowProductionFail.load(std::memory_order_relaxed);
    }

private:
    // Per-block facts, keyed by block hash (see vdf_window_rules.h). mutable:
    // a memo of verified derivations, filled by const evaluation paths.
    mutable CVDFFactStore m_vdfFacts;
    // Reader for m_vdfFacts: the test ReadBlock override when set, else pdb.
    bool ReadBlockForVDFFacts(const uint256& hash, CBlock& out) const;
    // Repair for a fact that could not be produced: erase stored bytes that are
    // verifiably not the block behind the key, forget any cached fact, record
    // the awaited repair and queue a re-fetch. BLOCK_HAVE_DATA is deliberately
    // LEFT SET (W fold round 2, red-team HIGH-1): with it cleared,
    // ProcessNewBlock's arrival VDF preflight would run for the hash and its
    // REJECT arm would stamp BLOCK_FAILED_VALID on the existing index. (The body-commitment gate runs before any verdict that can stamp an index;
    // the flag is the second guard.)
    // The repaired bytes land through AcceptVDFFactRepairBlock instead. Do not
    // clear the flag here.
    //
    // Takes cs_main itself (recursive; every production caller already holds
    // it), so the re-read, the re-verification and the erase are ONE step
    // against AcceptVDFFactRepairBlock's read-compare-write, which runs under
    // cs_main too: a repair stored between some earlier bad read and this call
    // is re-read here, verifies, and is never erased (N4). Lock order:
    // cs_main -> m_vdfRefetchMutex; the facts store's mutex is a leaf (the
    // store calls this hook only after releasing it, N8).
    void OnVDFFactFault(const CBlockIndex* pindex, VDFFactStatus status, const std::string& why) const;
    mutable std::mutex m_vdfRefetchMutex;
    std::atomic<uint64_t> m_vdfShadowJudged{0};
    std::atomic<uint64_t> m_vdfShadowProductionFail{0};
    mutable std::map<uint256, int> m_vdfRefetchQueue;   // hash -> height
    mutable std::map<uint256, std::chrono::steady_clock::time_point> m_vdfRefetchLastQueued;

    // ---- Fact repair completes on arrival (W fold, MEDIUM 1) ----
    // A missing or mismatched fact refuses a connect WITHOUT a verdict; the
    // repair re-fetches the bytes. Two records make that repair COMPLETE:
    //   m_vdfFactRepairPending   hashes whose honest bytes are awaited
    //                            (written by OnVDFFactFault; m_vdfRefetchMutex);
    //   m_vdfFactRefusedTargets  activation targets refused for want of a
    //                            fact (cs_main).
    // When a pending hash's bytes arrive, ActivateBestChain records the fact
    // from those bytes and activates the most-work refused target instead of
    // the (already-known) arriving block: a re-fetched ancestor on the active
    // chain would otherwise be "valid but not best" and nothing would retry
    // the block its absence stalled.
    struct VDFPendingRepair {
        int height{0};
        uint64_t attempts{0};   // requests handed out for this hash (N6)
    };
    mutable std::map<uint256, VDFPendingRepair> m_vdfFactRepairPending;
    std::map<uint256, int> m_vdfFactRefusedTargets;          // hash -> height (cs_main)
    // Set by ConnectTip's window arm when it refuses for an unavailable fact.
    // ConnectTip clears it on entry (B7), so after any ConnectTip call it
    // describes that call and nothing earlier.
    bool m_lastConnectVDFFactUnavailable{false};
    // Set by DisconnectTip when it refuses because the stored bytes it must
    // consume were unreadable or not the block, after queuing their repair.
    // DisconnectTip clears it on entry (N2).
    bool m_lastDisconnectVDFRepairQueued{false};
    std::chrono::seconds m_vdfRefetchInterval{30};
    // A rollback stop could not persist its tip: the reorg WAL is held (a
    // restart takes the WAL recovery path) until a best-block write succeeds.
    bool m_reorgWALHeldForBestBlock{false};
    // The last best-block hash THIS process wrote successfully (cs_main); null
    // until the first. Every best-block write in this class goes through
    // WriteBestBlockForRollbackStop (or records here itself), so "does the
    // on-disk pointer name the in-memory tip" is answered from this member and
    // not from whichever write happened to run last: a pre-write that failed
    // followed by a rewind write that landed (or the reverse) is persisted.
    // Null fails safe (not persisted).
    uint256 m_lastPersistedBestBlock;
    // Writes the best-block pointer (the test override first, else `target`
    // when given, else pdb) and, on success, records it in
    // m_lastPersistedBestBlock. DisconnectToHeight passes the database its
    // caller handed it (the node's own, the same one pdb names).
    bool WriteBestBlockForRollbackStop(const uint256& hash, CBlockchainDB* target = nullptr);
    void ReleaseHeldReorgWAL();
    // BeginReorg just returned false. Closes the record that call left marked
    // active (its own write failed, or a crash left it in INITIALIZED) and
    // NOTHING else: never a held record, never a record a restart would refuse
    // (another operation's DISCONNECTING/CONNECTING record, e.g. a
    // DisconnectToHeight between batches), whatever the reason BeginReorg gave.
    // Caller holds cs_main. See the definition for the phase list.
    void CloseRecordOfRefusedBegin();
    // The one exit of a replacement that owns a reorg-WAL record (`walBegun`:
    // this call began it) or inherited a held one: the pointer names the
    // in-memory tip -> the record is completed and the held flag cleared;
    // otherwise the record is HELD (flag set), so a restart refuses to adopt the
    // stale pointer instead of finding no record. No wipe is flagged (CON-11):
    // the operator is asked for -reindex by InitializeWAL. No-op without a
    // WAL object, or when there is no record to settle.
    void SettleReorgWALAtTip(bool walBegun);
    // A failed replacement left the tip at `parent`. One more attempt at the
    // parent's pointer (when no write of it has landed), then the settle above.
    void SettleFailedReplacementAtParent(const CBlockIndex* parent, bool walBegun);
    // DisconnectToHeight stopped with the record it began still open: either
    // a DisconnectTip failed after `totalDisconnected` blocks had gone, or the
    // loop ran to the target. When blocks were disconnected the UTXO set holds
    // pindexTip, so the pointer for pindexTip is written (unless this process
    // already wrote it), with one retry, and the record is settled
    // (SettleReorgWALAtTip: completed when the pointer names the tip, HELD when
    // it does not). When nothing was disconnected the pointer cannot be behind
    // and the record is closed as before. Without a WAL object the pointer is
    // still written and there is no record to settle. Caller holds cs_main.
    void SettleDisconnectToHeightExit(CBlockchainDB& db, int totalDisconnected);
    // A legacy-reorg rollback could not restore the old chain. `onChain` is the
    // block the UTXO set holds: the parent of a block that could not be
    // reconnected or read, or a block that could not be disconnected (the
    // rollback primitives change nothing durable when they fail). Makes the tip
    // say so (pindexTip and the cached height are assigned FIRST), writes its
    // pointer (one retry), settles the open record (SettleReorgWALAtTip:
    // completed when the pointer names it, HELD when it does not, so a restart
    // refuses the stale pointer) and tells the tip consumers. No wipe and no
    // halt (CON-11); repeated faults reach HaltActivation through
    // RecordUTXOFailure. Caller holds cs_main; the open record is the one the
    // reorg began.
    void SettleLegacyRollbackExit(CBlockIndex* onChain, const char* why);
    // The second write of a reorg's record. BeginReorg writes phase INITIALIZED,
    // which HasIncompleteReorg() does not count: only the DISCONNECTING phase
    // makes the record one a restart refuses. So a reorg may change nothing
    // until this has landed. Returns true when it has. On failure it closes the
    // record this call began (BeginReorg succeeded just before, so no held
    // record can be the reason; leaving it marked active would refuse every
    // later reorg) and returns false: the caller refuses its reorg, with
    // nothing disconnected, and keeps its own failure return. Requires m_reorgWAL
    // and a successful BeginReorg. Caller holds cs_main.
    bool EnterReorgWALDisconnectPhase();
    // A reorg could not read a block it needs: re-arm the repair (re-fetch
    // queued, target recorded) on networks running the window rules.
    void NoteVDFBytesUnreadableForReorg(const CBlockIndex* pindex, const CBlockIndex* target);
    void NoteVDFFactRefusedTarget(const CBlockIndex* pindex);
    // If `pindexNew` is a block a fact repair was waiting for, record its fact
    // from `arrived` and choose the most-work refused target to activate in
    // its place. True = redirected (pindexNew and `out` now name the target).
    bool TakeVDFFactRepairRedirect(CBlockIndex*& pindexNew, const CBlock& arrived, CBlock& out);
    // Bytes a disconnect (or a reorg's connect, round 5) is about to consume
    // are the block behind pindex's key (type per the index header, header
    // re-hash + merkle) on networks running the window rules; true elsewhere.
    // false = not the block: repair queued (OnVDFFactFault). (B5, N1)
    bool VDFStoredBytesAreTheBlock(const CBlockIndex* pindex, const CBlock& bytes,
                                   std::string& why) const;
    // Reorg pre-check: every block the reorg would CONNECT can have its window
    // rules evaluated (no STATE_UNAVAILABLE). Availability only, no verdict.
    bool VDFWindowFactsAvailableForConnect(CBlockIndex* pindex, const CBlock& bytes, std::string& why);
    // Rollback reconnect refused for an unavailable fact: stop at the last
    // block actually connected, make pindexTip / the best-block pointer say
    // so, and leave everything above unstamped and retryable. false = the
    // best-block pointer could not be written (the caller keeps the WAL).
    bool StopRollbackAtConsistentTip(CBlockIndex* failedReconnect, CBlockIndex* oldTip);
    // Case 2.5, JUDGED failure: the replacement was disconnected-for and then
    // refused, so re-apply the old tip from its stored bytes (the legacy Case 3
    // rollback idiom: ConnectTip with skipValidation, which rewrites the undo
    // data the disconnect deleted). true = the old tip is the tip again
    // (in-memory; the caller settles the WAL record, then notifies tip
    // consumers). false = it could not be
    // re-applied; the tip is left at the rewound parent, which is a CONSISTENT
    // chainstate, and the cause is recorded here (unreadable bytes, a missing
    // window-rule fact, an unjudged local fault, or a verdict on the old tip
    // itself). No rebuild is flagged for any of those; the caller reports once.
    // A re-apply that succeeds but leaves no undo record flags the rebuild and
    // still returns true.
    //
    // The re-apply never begins, completes or aborts a reorg-WAL record: the
    // replacement's own record (`walBegun`), begun before its disconnect, is
    // retargeted at the old tip and carried through; a record held from earlier
    // covers the window when this call began none. The caller settles the record
    // at its exit (SettleReorgWALAtTip), whichever way this returns.
    bool ReapplyTipAfterJudgedReplacement(CBlockIndex* pindexOldTip, bool walBegun);
    // The DFMP assume-valid gate for one block (shared by ConnectTip and the
    // preflight): skip iff height <= dfmpAssumeValidHeight AND (IBD OR the block
    // is checkpoint-anchored). fAnchorIndeterminate is reported for branding.
    bool DFMPAssumeValidSkip(const CBlockIndex* pindex, bool& fIBD, bool& fAnchored,
                             bool& fAnchorIndeterminate) const;

public:

    /**
     * Connect a block to the active chain
     * Updates pnext pointers and marks block as on main chain
     *
     * @param pindex Block index to connect
     * @param block Full block data
     * @return true on success, false on failure
     */
    bool ConnectTip(CBlockIndex* pindex, const CBlock& block, bool skipValidation = false);

    /**
     * Disconnect a block from the active chain
     * Clears pnext pointer and marks block as not on main chain
     *
     * @param pindex Block index to disconnect
     * @param force_skip_utxo IBD fork recovery: continue past missing undo
     *        data. On networks running the DilV window rules, stored bytes
     *        that cannot be read from the block database, or are read but are
     *        not the block, are never skipped past: they refuse before any
     *        change and queue their repair (fold rounds 5-6). (With no block
     *        database attached at all, a harness-only state, the flag still
     *        continues without the bytes.)
     * @return true on success, false on failure
     */
    bool DisconnectTip(CBlockIndex* pindex, bool force_skip_utxo = false);

    /**
     * Disconnect blocks from current tip down to targetHeight.
     * Used for deep fork recovery: disconnect wrong-fork blocks, then
     * re-download the correct chain via normal IBD.
     *
     * Calls DisconnectTip() per block (proper UTXO/identity/mempool undo).
     * Enforces checkpoint validation. Batches of batchSize with lock release
     * between batches to avoid starving RPC/P2P threads.
     * WAL records intent for crash safety. Every exit that follows a disconnect
     * leaves the disk either consistent or marked: the pointer for the tip the
     * UTXO set holds is written (one retry) and the record is completed, or,
     * when that write fails, HELD so a restart refuses to adopt the stale
     * pointer (SettleDisconnectToHeightExit). Nothing is wiped (CON-11).
     *
     * @param targetHeight Height to disconnect down to (this block stays)
     * @param db Database reference for persisting progress
     * @param batchSize Blocks per batch before releasing cs_main (0 = no batching)
     * @param allowDeep When false (default), REFUSE to disconnect more than
     *        Consensus::MAX_REORG_DEPTH blocks (returns -1, tip untouched) — the
     *        finality-cap chokepoint that binds every AUTOMATIC caller
     *        (REORG_DEPTH_FINALITY_DESIGN, suspenders). Only explicit operator
     *        actions (invalidateblock / startup revalidation) pass true; they
     *        remain bounded by the checkpoint floor.
     * @return Number of blocks disconnected, or -1 on failure (a failure after
     *         some blocks went leaves the tip at the last block disconnected to)
     */
    int DisconnectToHeight(int targetHeight, CBlockchainDB& db, int batchSize = 100,
                           bool allowDeep = false);

    /**
     * What to tell the operator after DisconnectToHeight returned -1. `-1` has
     * three different meanings on disk, and "requires --reindex" is true of only
     * one: (1) refused or stopped before anything changed (checkpoint floor,
     * depth cap, a reorg record that could not be written): nothing to repair;
     * (2) stopped part-way with the best-block pointer persisted and the record
     * completed: consistent at the new tip; (3) stopped with the pointer
     * unpersisted: the record is KEPT and a restart asks for -reindex.
     * @param heightBefore GetHeight() taken before the DisconnectToHeight call.
     * Read-only; the return contract of DisconnectToHeight is unchanged.
     */
    std::string DescribeDisconnectToHeightFailure(int heightBefore) const;

    /**
     * Get blockchain height (height of current tip)
     * CRITICAL-1 FIX: Now implemented in .cpp with mutex protection
     */
    int GetHeight() const;

    /**
     * Get total chain work (cumulative PoW)
     * CRITICAL-1 FIX: Now implemented in .cpp with mutex protection
     */
    uint256 GetChainWork() const;

    /**
     * Get all block hashes at a specific height
     * Used for debugging forks and orphan blocks
     */
    std::vector<uint256> GetBlocksAtHeight(int height) const;

    /**
     * Get all chain tips (blocks with no children in the block index)
     * Used by block explorer to show fork visibility AND by Phase 5
     * ChainSelectorAdapter::GetChainTips (which maps string status to
     * the frozen ChainTipInfo::Status enum).
     *
     * Status taxonomy (Phase 5 Finding F3 — extended from 2 to 5 values):
     *   "active"        — pindex == pindexTip (main chain tip)
     *   "invalid"       — pindex->IsInvalid() (BLOCK_FAILED_VALID/CHILD)
     *   "valid-fork"    — non-active tip, block fully validated (>= BLOCK_VALID_TRANSACTIONS)
     *   "valid-headers" — non-active tip, header validated (>= BLOCK_VALID_HEADER) but block not
     *   "unknown"       — non-active tip with no validation level recorded
     *
     * chain_work mirrors pindex->nChainWork at the time of the call —
     * used by the adapter to populate ChainTipInfo::chain_work without
     * a second mapBlockIndex lookup.
     */
    struct ChainTip {
        int height;
        uint256 hash;
        int branchlen;
        std::string status;
        uint256 chain_work;  // Phase 5: mirrors pindex->nChainWork
    };
    std::vector<ChainTip> GetChainTips() const;

    /**
     * Perf fix 2026-07-12: force the next GetChainTips() call to recompute.
     * mapBlockIndex insert/erase/clear already trigger this internally.
     * Call this too whenever code mutates an already-indexed CBlockIndex's
     * nStatus/pprev directly (bypassing AddBlockIndex) in a way that could
     * change a tip's reported status or membership — e.g. flagging a block
     * BLOCK_FAILED_VALID after the fact. Cheap and safe to over-call.
     */
    void InvalidateChainTipsCache() const {
        std::lock_guard<std::recursive_mutex> lock(cs_main);
        m_chainTipsCacheDirty = true;
    }

private:
    // Perf fix 2026-07-12: GetChainTips() did a full double-scan of
    // mapBlockIndex on every call (44% of sampled CPU on a DilV seed
    // whose mapBlockIndex has grown to 161K+ entries — explorer polls
    // this RPC frequently). Cache the result and invalidate it only
    // when mapBlockIndex membership or pprev topology actually changes:
    // AddBlockIndex (insert or merge-adopt-pprev), EvictLowestWorkLeafNotPinned
    // (erase), and Cleanup (clear) all flip this dirty. GetChainTips()
    // itself is the only reader/recomputer, always called under cs_main,
    // so no separate cache mutex is needed.
    mutable std::vector<ChainTip> m_chainTipsCache;
    mutable bool m_chainTipsCacheDirty{true};

public:
    /**
     * Clean up in-memory index
     * Deletes all CBlockIndex pointers
     */
    void Cleanup();

    /**
     * Register callback for chain tip updates (Bug #40)
     * Called whenever ActivateBestChain successfully updates the tip
     *
     * @param callback Function to call with new tip index
     */
    void RegisterTipUpdateCallback(TipUpdateCallback callback);

    /**
     * BUG #56 FIX: Register callback for block connect events
     * Called when a block is connected to the main chain
     *
     * @param callback Function to call with block data and height
     */
    void RegisterBlockConnectCallback(BlockConnectCallback callback);

    /**
     * BUG #56 FIX: Register callback for block disconnect events
     * Called when a block is disconnected from the main chain (reorg)
     *
     * @param callback Function to call with block data and height
     */
    void RegisterBlockDisconnectCallback(BlockDisconnectCallback callback);

    /**
     * PR #129 MEDIUM-2: register the async validation queue's pending-block-hash
     * provider (see PendingBlockHashProvider above). At most one provider is
     * expected (the single CBlockValidationQueue); a second registration
     * replaces the first. Eviction calls it under cs_main to pin queued/in-flight
     * blocks and their ancestors. Pass an empty std::function to clear.
     *
     * @param provider returns the set of hashes the queue currently owns
     *        (queued + in-flight). Returning hashes (not raw pointers) keeps the
     *        lock order cs_main -> queue mutex clean.
     */
    void RegisterPendingBlockHashProvider(PendingBlockHashProvider provider);

    /**
     * Is a pending-hash provider wired?
     *
     * The queue path's safety argument has three links, and the FIRST is "the
     * in-flight block's hash is pinned for the whole of ProcessBlock" — which is
     * delivered entirely by eviction clause (d) reading this provider. If nobody
     * registers one, that link is VOID and the argument silently degrades to the
     * by-hash re-resolve alone. Nothing would fail; eviction would simply stop
     * pinning queued work.
     *
     * Registration currently lives in the node wiring (dilithion-node.cpp,
     * dilv-node.cpp), NOT in CBlockValidationQueue itself, so a future wiring that
     * forgets is a silent regression. This accessor exists so the queue can assert
     * the link it depends on rather than assume it.
     */
    bool HasPendingBlockHashProvider() const {
        std::lock_guard<std::recursive_mutex> lock(cs_main);
        return static_cast<bool>(m_pendingBlockHashProvider);
    }

    // ============================================================
    // Phase 5: chain-selection helpers (PR5.1 declarations only)
    // ============================================================
    //
    // These methods hold the actual block-index-tree algorithm. The
    // ChainSelectorAdapter in src/consensus/port/chain_selector_impl.cpp
    // is a thin wrapper that forwards into these. Real bodies land in
    // PR5.3 — PR5.1 ships assert(false) so the type system + linker are
    // exercised end-to-end.

    /**
     * Phase 5: pop max-work candidate leaf; if any ancestor is invalid,
     * mark BLOCK_FAILED_CHILD, remove from candidates, retry.
     * Returns the heaviest valid leaf or nullptr.
     */
    CBlockIndex* FindMostWorkChainImpl();

    /**
     * Phase 5: walk back to common ancestor and forward to pindexMostWork,
     * calling DisconnectTip / ConnectTip at each step. WAL-wrapped.
     *
     * Return contract (CASE25-P). The tip is consistent on every return: it is
     * rewound and persisted after each disconnect and each connect. (The one
     * exception is the fail-stop HaltActivation exits after a failed best-block
     * write: the in-memory tip is then ahead of the persisted pointer, and the
     * node is halted.)
     *  - true, fInvalidFound=true: a block was JUDGED invalid (by ConnectTip, or
     *    by the replacement proof gate before any disconnect). It is stamped
     *    BLOCK_FAILED_VALID and dropped, with its descendants, from the
     *    candidate set. This holds whether or not blocks were disconnected
     *    first: the caller selects the best valid chain again, and the chain
     *    that was unwound for the failed block is still a candidate. Nothing is
     *    flagged or wiped.
     *  - true, fInvalidFound=false: nothing happened (already at the target), or
     *    the step declined without a verdict and without disconnecting
     *    (unjudged failure before any disconnect; proof rule unavailable).
     *  - false: a hard failure, or an UNJUDGED ConnectTip failure after
     *    disconnects were committed (CON-11: the caller stops at the consistent
     *    tip; no rebuild flag).
     *
     * pindexStartingTip (CASE25-P fold 1): the tip the enclosing
     * ActivateBestChain call started from, or null (direct callers, tests).
     * A block of the connect list that is that tip or one of its ancestors was
     * connected and validated before, so it is connected again with
     * skipValidation=true (the legacy re-apply's rule); every other block keeps
     * full validation. Null means every block is fully validated.
     */
    bool ActivateBestChainStep(CBlockIndex* pindexMostWork,
                               std::shared_ptr<const CBlock> pblock_optional,
                               bool& fInvalidFound,
                               const CBlockIndex* pindexStartingTip = nullptr);

    /**
     * Phase 5: mark pindex BLOCK_FAILED_VALID; propagate BLOCK_FAILED_CHILD
     * to descendants; remove invalid leaves from candidate set; trigger
     * re-selection.
     */
    bool InvalidateBlockImpl(const uint256& hash);

    /**
     * Phase 5: reverse InvalidateBlockImpl. Clear failure flags on pindex
     * and descendants; re-add eligible leaves to candidate set; trigger
     * re-selection.
     */
    bool ReconsiderBlockImpl(const uint256& hash);

    /**
     * Phase 5: set BLOCK_FAILED_VALID on pindex AND propagate
     * BLOCK_FAILED_CHILD to all descendants in mapBlockIndex.
     */
    void MarkBlockAsFailed(CBlockIndex* pindex);

    /**
     * Phase 5: clear BLOCK_FAILED_VALID and BLOCK_FAILED_CHILD on pindex
     * AND its descendants.
     *
     * Returns true iff every changed record is persisted (or there is no DB:
     * nothing to persist). On false, memory is unchanged. Disk is unchanged,
     * OR (when leveldb reports a failure after the log append) the WHOLE batch
     * may be recovered at restart; never a partial batch. Memory is never
     * laxer than disk either way. (The ClearStampOfRemovedBytes caller keeps
     * its target owed on false; this function does not own the owed set.)
     * An exception during the clear-and-persist step restores every status and
     * propagates; one from the post-commit RecomputeCandidates() does not
     * (memory == disk, cleared; the tips cache is dirty).
     */
    bool MarkBlockAsValid(CBlockIndex* pindex);

    /**
     * Phase 5: full rescan of mapBlockIndex; rebuilds m_setBlockIndexCandidates
     * from scratch. Called after major topology changes (Reconsider, startup).
     */
    void RecomputeCandidates();

    /**
     * v4.3.3 F6 (audit modality 2 HIGH-5): prune the candidate set of any
     * entry whose chainwork is strictly less than the current tip's. Mirrors
     * upstream Bitcoin Core's `PruneBlockIndexCandidates` at validation.cpp:3164.
     * Called after each successful tip activation in ActivateBestChainStep.
     *
     * Bounds memory growth (without it, every fork sibling and its leaves
     * stay in the candidate set forever) and ensures FindMostWorkChainImpl's
     * comparator-walk only considers entries that could actually be selected.
     *
     * Never erases the active tip itself.
     */
    void PruneBlockIndexCandidates();

    /**
     * Phase 5: predicate — pindex is a leaf, has BLOCK_VALID_TRANSACTIONS,
     * is not invalid, and has more work than current tip.
     */
    bool IsBlockACandidateForActivation(CBlockIndex* pindex) const;

    /**
     * RACE CONDITION FIX: Get a thread-safe snapshot of the chain path
     *
     * Returns a vector of (height, hash) pairs for blocks from current tip
     * down to minHeight, walking pprev pointers while holding cs_main.
     *
     * This allows callers to safely compare chainstate with other data
     * without risking use-after-free from concurrent modifications.
     *
     * @param maxBlocks Maximum number of blocks to include in snapshot
     * @param minHeight Stop when reaching this height (0 = genesis)
     * @return Vector of (height, hash) pairs from tip downward
     */
    std::vector<std::pair<int, uint256>> GetChainSnapshot(int maxBlocks = 1000, int minHeight = 0) const;

private:
    /**
     * Notify registered callbacks of tip update (Bug #40)
     * Called after tip successfully updated in ActivateBestChain
     *
     * P2P-14/15: this no longer INVOKES the callbacks. It snapshots the tip's
     * header and hash into m_pendingTipNotifications; TipNotifyDrain fires them
     * after cs_main is released. Caller must hold cs_main (every call site runs
     * inside ActivateBestChain, which owns the guard; census in chain.cpp).
     *
     * @param pindex New chain tip — read here, never handed to a callback.
     */
    void NotifyTipUpdate(const CBlockIndex* pindex);

    /**
     * P2P-14/15: fire the pending tip notifications with cs_main NOT held.
     *
     * Declare a TipNotifyDrain BEFORE the cs_main lock_guard in any scope that
     * calls NotifyTipUpdate. C++ destroys locals in reverse declaration order,
     * so the drain runs AFTER the guard has released the mutex.
     *
     * WHY THAT IS SUFFICIENT HERE, and what would break it (measured 2026-09-07,
     * f47b9b24) — cs_main is a RECURSIVE mutex, so "the guard ended" does not by
     * itself mean "the mutex is free". It is free here because:
     *   - cs_main itself is PRIVATE (chain.h, `private:` section); the only way
     *     an external caller can hold it is MainLockGuard (public, above), and
     *     no MainLockGuard scope encloses an ActivateBestChain call (the one
     *     rule, "LOCK ORDER" above: the drain is sufficient only while that
     *     holds). Every ActivateBestChain caller measured [held: -] (eleven sites at
     *     7a5374e9; list at MainLockGuard "LOCK ORDER" above, do not fork it):
     *     block_processing.cpp:2087/:2625, block_validation_queue.cpp:948,
     *     fork_manager.cpp:834, chain_selector_impl.cpp:213, chain.cpp:2825,
     *     dilithion-node.cpp:3308/:7102/:7314, dilv-node.cpp:3185/:7003.
     *   - No CChainState method calls ActivateBestChain, so it never nests.
     *
     * IF EITHER CEASES TO BE TRUE — cs_main is exposed, or ActivateBestChain
     * becomes reachable from another CChainState method — this drain fires with
     * cs_main still held by an outer frame, the fix silently becomes a no-op, and
     * the deadlock returns while every test still passes. Re-check both before
     * changing either.
     */
    void DrainTipNotifications();

    /** RAII: drains pending tip notifications when it goes out of scope. */
    class TipNotifyDrain {
    public:
        explicit TipNotifyDrain(CChainState& chainstate) : m_chainstate(chainstate) {}
        ~TipNotifyDrain() {
            // Destructors are implicitly noexcept, so ANY exception escaping
            // here calls std::terminate and kills the node. DrainTipNotifications
            // catches what the callbacks throw, but not what its own lock
            // acquisition or vector allocation can throw. Killing a node over a
            // notification-bookkeeping failure would be a far worse outcome than
            // the failure itself. (Red-team M-4.)
            try {
                m_chainstate.DrainTipNotifications();
            } catch (...) {
                // Deliberately swallowed: see above. Not silent — the drain
                // logs per-callback failures itself.
            }
        }
        TipNotifyDrain(const TipNotifyDrain&) = delete;
        TipNotifyDrain& operator=(const TipNotifyDrain&) = delete;
    private:
        CChainState& m_chainstate;
    };
};


/**
 * RAII for the offline/online protocol: quiesce on entry, re-enter on exit.
 *
 *     {
 *         EpochOfflineScope offline(&chainstate);   // NO NAME — see below
 *         m_queueCV.wait(lock, pred);          // parked, pinning nothing
 *     }                                        // re-entered BEFORE any resolve
 *
 * ⚠️ THIS EXAMPLE USED TO PASS A NAME, AND THE NAMED FORM IS GONE FOR A REASON: it
 * made `waitfornewblock` over a websocket abort the node. A handler cannot know
 * which thread is running it, so it must not assert one. Names are registered once
 * per thread at its own loop-top checkpoint; scopes act on whatever the calling
 * thread already is. A stale example in the header that DEFINES the primitive is
 * the worst place for this, because it is what the next caller copies.
 *
 * The destructor runs on every path out of the block, including an exception and
 * an early `break`, which is the reason this is a scope object and not two calls:
 * a wake path that forgot to re-enter would resolve pointers while unpinned, and
 * that is the one hazard the offline state introduces.
 */
/**
 * Declares that the calling thread is holding a resolved CBlockIndex* for the
 * lifetime of this object. Inert unless SetEpochHoldTrackingForTest is on, in which
 * case crossing an epoch boundary (checkpoint or quiesce) while one is alive fires
 * the invariant instead of publishing a false claim.
 *
 * ⚠️ THIS IS TEST-TIME ENFORCEMENT OF A PRODUCTION CONTRACT, NOT THE CONTRACT
 * ITSELF. Production has no way to know a raw pointer is still live on a caller's
 * stack; the rule "hold no CBlockIndex* across a checkpoint, a quiesce, or the exit
 * of an EpochOfflineScope" is enforced by review and by this, not by the type
 * system.
 */
class EpochPointerHold
{
public:
    EpochPointerHold() { CChainState::NoteEpochPointerHeld(+1); }
    ~EpochPointerHold() { CChainState::NoteEpochPointerHeld(-1); }
    EpochPointerHold(const EpochPointerHold&) = delete;
    EpochPointerHold& operator=(const EpochPointerHold&) = delete;
};

/**
 * The inverse of EpochOfflineScope: a brief ONLINE window inside a long offline
 * wait. Checkpoint on entry, quiesce on exit.
 *
 * It exists for one shape — a blocking wait whose PREDICATE resolves. The long-poll
 * wait-* RPCs park for up to 300 s and re-evaluate a predicate on each notification;
 * that predicate calls GetTip() and immediately copies out {hash, height}. Going
 * offline for the whole wait would make every predicate evaluation a
 * resolve-while-offline; staying online for the whole wait pins every eviction for
 * up to five minutes. The predicate is the only part that holds anything, so the
 * predicate is the part that goes online.
 */
class EpochOnlineWindow
{
public:
    explicit EpochOnlineWindow(CChainState* cs) : m_cs(cs)
    {
        // Nameless: it re-enters the CALLING THREAD, whatever that thread is
        // registered as. See EpochOfflineScope for why a NAME here was a remotely
        // reachable abort.
        //
        // ⚠️ AND INERT ON AN UNNAMED THREAD, for the same reason the offline scope
        // is. This constructor used to call EpochCheckpoint() unconditionally, so on
        // an undeclared thread it advanced the epoch and cleared the accusation —
        // unpinning a possible slot-0 holder, which is precisely what the offline
        // scope's own comment says must never happen. Two comments a dozen lines
        // apart, one of them not implemented. The gate now lives in
        // EpochCheckpoint itself, so both scopes inherit it; m_online records
        // whether it took effect so the destructor does not quiesce a thread that
        // never went online.
        if (m_cs) {
            m_cs->EpochCheckpoint();
            m_online = m_cs->IsEpochParticipant();
        }
    }
    ~EpochOnlineWindow() { if (m_online) m_cs->EpochQuiesce(); }

    EpochOnlineWindow(const EpochOnlineWindow&) = delete;
    EpochOnlineWindow& operator=(const EpochOnlineWindow&) = delete;

private:
    CChainState* m_cs;
    bool m_online{false};
};

class EpochOfflineScope
{
public:
    // Takes a POINTER and no-ops on null: several call sites hold the chainstate
    // as an optional pointer (rpc/server.cpp), and a nullable site must not be the
    // reason a wait goes unwrapped.
    // ⚠️ NAMELESS, AND THE NAME IT USED TO TAKE WAS A REMOTE DENIAL OF SERVICE.
    //
    // A name is chosen per SITE; a slot belongs to a THREAD. The three wait-* RPC
    // handlers opened scopes hard-named "rpc-worker" -- but a handler runs on
    // whichever thread dispatched it, and the WebSocket server thread dispatches the
    // entire RPC table (websocket.cpp's SetMessageCallback -> ExecuteRPC) while
    // registered as "websocket-server". The one-thread-one-name check then fired
    // ConsensusInvariant(false), so A WEBSOCKET CLIENT CALLING waitfornewblock
    // ABORTED THE NODE -- introduced by the very check meant to catch a wiring
    // mistake, and reachable by anyone who can open a websocket.
    //
    // The fix is not a softer check. A HANDLER CANNOT KNOW ITS THREAD, so it must
    // not assert one: names are established once, by each thread, at its own
    // loop-top checkpoint, and scopes act on whatever the calling thread already is.
    explicit EpochOfflineScope(CChainState* cs) : m_cs(cs)
    {
        // Inert when the thread is unregistered. EpochQuiesce refuses to publish a
        // promise nobody declared, and this scope must not then "re-enter" it: a
        // nameless checkpoint would publish the current epoch and UNPIN a thread
        // that may be holding a pointer at slot 0.
        m_active = (m_cs != nullptr) && m_cs->EpochQuiesce();
    }
    ~EpochOfflineScope() { if (m_active) m_cs->EpochCheckpoint(); }

    EpochOfflineScope(const EpochOfflineScope&) = delete;
    EpochOfflineScope& operator=(const EpochOfflineScope&) = delete;

private:
    CChainState* m_cs;
    bool m_active{false};
};

/**
 * The block handler's fact-repair step (DilV window rules): if `block` is the
 * honest body a pending repair awaits, store it (AcceptVDFFactRepairBlock) and
 * activate it, which re-aims at the block its absence stalled
 * (ActivateBestChain / TakeVDFFactRepairRedirect). true = consumed: the caller
 * must not also hand it to ProcessNewBlock. A free function, not a CChainState
 * method, and it holds no lock when it calls ActivateBestChain, so the
 * TipNotifyDrain invariant ("no CChainState method calls ActivateBestChain")
 * is unchanged. `tipMoved` reports whether the active tip changed.
 */
bool DeliverVDFFactRepairBlock(CChainState& chainstate, const CBlock& block, bool* tipMoved = nullptr);

#endif // DILITHION_CONSENSUS_CHAIN_H
