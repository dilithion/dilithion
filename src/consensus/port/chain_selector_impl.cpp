// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Phase 5 — ChainSelectorAdapter PR5.1 scaffold. All 11 IChainSelector
// methods declared and stubbed with assert(false). Real bodies land in:
//   * PR5.2.A — GetChainTips (status-enum mapping)
//   * PR5.3   — ProcessNewBlock, ProcessNewHeader, FindMostWorkChain,
//               InvalidateBlock, ReconsiderBlock, IsInitialBlockDownload
//   * PR5.1   — GetActiveTip / GetActiveHeight / GetActiveTipHash /
//               LookupBlockIndex (4 trivial getters wired now to keep
//               the type-system honest and validate adapter wiring)

#include <consensus/port/chain_selector_impl.h>

#include <consensus/chain.h>
#include <consensus/chain_work.h>
#include <core/chainparams.h>             // Phase 6 PR6.1: nMapBlockIndexCap
#include <core/node_context.h>           // g_node_context.sync_coordinator + fork_staging dispatch
#include <node/block_index.h>
#include <node/blockchain_storage.h>      // Phase 11 A1: CBlockchainDB
#include <node/fork_candidate.h>          // Phase 11 A1: ForkBlock / ForkBlockStatus
#include <node/fork_manager.h>            // Phase 11 A1: ForkManager singleton
#include <node/ibd_coordinator.h>         // IsInitialBlockDownload (legacy backing kept through Phase 9+)
#include <net/port/sync_coordinator.h>    // Phase 6 PR6.5a: ISyncCoordinator surface
#include <primitives/block.h>

#include <atomic>
#include <cassert>
#include <iostream>
#include <optional>

namespace dilithion::consensus::port {

ChainSelectorAdapter::ChainSelectorAdapter(CChainState& chainstate)
    : m_chainstate(chainstate),
      m_fork_manager(nullptr),
      m_db(nullptr)
{
}

ChainSelectorAdapter::ChainSelectorAdapter(CChainState& chainstate,
                                           ForkManager* fork_manager,
                                           CBlockchainDB* db)
    : m_chainstate(chainstate),
      m_fork_manager(fork_manager),
      m_db(db)
{
}

// ============================================================================
// PR5.1 trivial getters — real wiring (NOT assert(false)).
// ============================================================================

CBlockIndex* ChainSelectorAdapter::GetActiveTip() const
{
    return m_chainstate.GetTip();
}

int ChainSelectorAdapter::GetActiveHeight() const
{
    return m_chainstate.GetHeight();
}

uint256 ChainSelectorAdapter::GetActiveTipHash() const
{
    const CBlockIndex* tip = m_chainstate.GetTip();
    return tip ? tip->GetBlockHash() : uint256();
}

CBlockIndex* ChainSelectorAdapter::LookupBlockIndex(const uint256& hash) const
{
    return m_chainstate.GetBlockIndex(hash);
}

// ============================================================================
// PR5.2.A / PR5.3 — assert(false) until those PRs land bodies.
// ============================================================================

// PR5.3: ProcessNewBlock entry point. The frozen Phase 0 contract says
// this is called by the IBlockSink consumer (HeadersManager / block-receive
// path). Phase 5 only owns the chain-selection plumbing, not the consumer
// wiring — the production block-receive code (block_processing.cpp,
// dilithion-node.cpp main loop) still drives validation directly into
// CChainState today, and Phase 6 retires that direct call in favor of
// this adapter entry point.
//
// For PR5.3 acceptance: provide a working forwarder so when a Phase 6
// caller does invoke this, the block flows through the same sequence as
// the legacy path: validate via existing block-receive helpers, AddBlockIndex,
// then ActivateBestChain (which dispatches to the new path under env-var=1).
//
// Keeping this minimal — full ProcessNewBlock contract (validation,
// orphan handling, block-relay coordination) is Phase 6 territory.
bool ChainSelectorAdapter::ProcessNewBlock(std::shared_ptr<const CBlock> block,
                                           bool /*force_processing*/,
                                           bool* triggered_reorg)
{
    if (!block) return false;
    if (triggered_reorg) *triggered_reorg = false;

    const uint256 hash = block->GetHash();

    // If we already have a CBlockIndex for this block, look it up. Otherwise
    // ProcessNewBlock isn't responsible for synthesizing one — the caller
    // (Phase 6 IBlockSink) must have already added it via the validation
    // pipeline. Returning false here matches the upstream contract.
    CBlockIndex* pindex = m_chainstate.GetBlockIndex(hash);
    if (!pindex) {
        return false;
    }

    // ========================================================================
    // Phase 11 A1: Fork-staging dispatch.
    //
    // If a fork is being staged (created upstream in ibd_coordinator's fork-
    // detection logic) AND this block belongs to that fork's expected range,
    // route it through ForkManager INSTEAD OF calling ActivateBestChain
    // directly. This restores the legacy block_processing.cpp:447-528 +
    // 1331-1417 staging guarantee on the port path:
    //   * Block is pre-validated (PoW + nBits + MIK) via PreValidateBlock
    //     BEFORE any chainstate mutation.
    //   * Active chain is NEVER disconnected until the fork has more
    //     cumulative work AND all received blocks pass pre-validation.
    //   * Pre-validation failure cancels the fork; the original chain
    //     remains untouched.
    //
    // Mirrors block_processing.cpp's invocation pattern. nullptr-guard on
    // m_fork_manager / m_db preserves the Phase 5 ctor's behavior for tests
    // that intentionally bypass staging.
    // ========================================================================
    if (m_fork_manager != nullptr && m_db != nullptr && m_fork_manager->HasActiveFork()) {
        // NETH-4 fold R3: LOCK FIRST, THEN read the active fork (see
        // ForkManager::StageMutex for the rule). The lock is released on every
        // path out of this block (and explicitly before the chain-switch decision).
        // NETH-4 fold R5 (F5): the pure own-work verdict is computed BEFORE the
        // stage lock, from (block, hash, height) alone, and passed bound to the hash.
        std::optional<bool> ownWorkVerdict;
        if (auto preFork = m_fork_manager->GetActiveFork()) {
            if (pindex->nHeight > preFork->GetForkPointHeight() &&
                pindex->nHeight <= preFork->GetExpectedTipHeight()) {
                ownWorkVerdict = ForkManager::OwnWorkVerdict(*block, hash, pindex->nHeight);
            }
        }
        std::unique_lock<ForkStageMutex> stageLock(m_fork_manager->StageMutex());
        auto fork = m_fork_manager->GetActiveFork();
        if (fork) {
            const int32_t height = pindex->nHeight;
            if (fork->IsExpectedBlock(hash, height)) {
                // Stage the block (idempotent on duplicate height). Checked.
                if (!fork->AddBlock(*block, hash, height)) {
                    // Out-of-range or other refusal — do NOT mutate chain.
                    return false;
                }

                // Pre-validate (PoW + nBits + MIK) — only if not already done.
                const auto stagedStatus = fork->GetBlockStatus(height);
                if (stagedStatus && *stagedStatus == ForkBlockStatus::PENDING) {
                    uint256 stagedHash;
                    std::string stagedReason;
                    std::optional<std::pair<uint256, bool>> boundVerdict;
                    if (ownWorkVerdict.has_value()) boundVerdict = std::make_pair(hash, *ownWorkVerdict);
                    const StagedVerdict sv = m_fork_manager->PreValidateStagedBlock(
                        fork, height, *m_db, stagedHash, stagedReason, boundVerdict);
                    if (sv == StagedVerdict::RejectedTransient || sv == StagedVerdict::Rejected) {
                        // NETH-4 fold R6 (seats B and C): the SAME classifier and transition as
                        // ProcessNewBlock PHASE 1.5 and the later-phase hook. A transient
                        // rejection (COORD A-2) drops the block and keeps the fork; a definitive
                        // one cancels the fork ONLY if the block is the EXPECTED hash at its
                        // height (HashMatchesExpected), else it is junk and only the slot goes.
                        // We do NOT invalidate headers or ban peers from inside the
                        // chain-selector adapter; those are PeerManager concerns.
                        const std::string reason = "Fork block failed pre-validation: " + stagedReason;
                        const ForkTransition rej = m_fork_manager->ApplyStagedRejection(
                            g_node_context, fork, height, stagedHash, ForkManager::ClassifyStagedVerdict(sv), reason);
                        std::cerr << "[ChainSelectorAdapter] " << reason
                                  << (rej.Cancelled() ? " (fork cancelled)" : " (fork kept)") << std::endl;
                        return false;
                    }
                }

                // NETH-4 fold R6 (F3): no adapter-side gate. TriggerChainSwitch decides readiness
                // (all received blocks prevalidated, an indexed prevalidated tip) and the chainwork
                // go/no-go in one hold. It must not run under the stage lock (it refuses in
                // release mode and ActivateBestChain must never run under it), so release first.
                stageLock.unlock();
                const ForkTransition sw = m_fork_manager->TriggerChainSwitch(g_node_context, *m_db, fork);
                // F3 mirror: a superseded-but-activated switch IS a real reorg.
                if (triggered_reorg) *triggered_reorg = sw.activated;
                if (sw.outcome == ForkOutcome::Switched || sw.outcome == ForkOutcome::Superseded ||
                    sw.outcome == ForkOutcome::Failed) {
                    // NETH-4 fold R6 (F4): `ok` means ACTIVATED. A Superseded switch whose
                    // ActivateBestChain failed is a failure, not a success.
                    return sw.activated;
                }
                return true;  // NotReady / Stale / Refused: staged successfully; chainstate unchanged.
            }
            // Block is not in fork range. Fall through to ActivateBestChain.
            // (block_processing.cpp's hash-mismatch + RecordHashMismatch
            // handling lives in the receive layer; staging here just sees
            // "not for this fork" and processes normally.)
        }
    }

    // No active fork OR block not for the fork OR staging disabled (Phase 5
    // ctor / nullptr db). Default Phase 5 behavior: forward to ActivateBestChain.
    bool reorg = false;
    if (!m_chainstate.ActivateBestChain(pindex, *block, reorg)) {
        return false;
    }
    if (triggered_reorg) *triggered_reorg = reorg;
    return true;
}

// Phase 5 PR5.3 prerequisite (Day 2 PM, 2026-04-26):
// Populate CChainState::mapBlockIndex with EVERY received header, matching
// upstream Bitcoin Core's invariant. Pre-validation entries get nStatus =
// BLOCK_VALID_HEADER (NOT BLOCK_VALID_TRANSACTIONS); the existing
// block-receive code path upgrades the status when the block arrives and
// validates (PR5.3 Day 3+).
//
// Guardrails (per Cursor sign-off 2026-04-26):
//   G1 — pre-validation siblings remain visible to fork detection.
//   G2 — BLOCK_VALID_HEADER-only entries are NOT IsInvalid(); BLOCK_FAILED_*
//        flags are only set on entries that reached full block validation.
//
// Returns false (orphan) if parent is missing — caller (HeadersSync /
// HeadersManager) is responsible for topological-order delivery. Returns
// true (idempotent) if entry already exists.
bool ChainSelectorAdapter::ProcessNewHeader(const CBlockHeader& header)
{
    const uint256 hash = header.GetHash();

    // Idempotency: already in mapBlockIndex (could be from a prior
    // ProcessNewHeader call OR from full-block validation). No work needed.
    if (m_chainstate.HasBlockIndex(hash)) {
        return true;
    }

    // Phase 6 PR6.1 (v1.5 §3.2 + Cursor v1.5+ A1): mapBlockIndex cap with
    // LEAF-ONLY safe eviction. When the cap is reached, evict the lowest-work
    // UNPINNED LEAF (in-degree 0 in the pprev graph) to make room for the new
    // header without rejecting it.
    //
    // Eviction safety (the v4.5.0-pull fix): CChainState::
    // EvictLowestWorkLeafNotPinned holds cs_main and frees ONLY a leaf — an
    // entry that no surviving entry references via a raw pprev pointer — and
    // never an entry in the pinned set (active chain + reorg candidates and
    // their ancestors). The prior "lowest-work-not-on-best-chain" policy could
    // free an interior fork node whose higher-work child still pointed at it
    // via pprev → use-after-free on the next chain walk. The leaf invariant
    // makes that structurally impossible. It also drops the evicted node from
    // m_setBlockIndexCandidates before the unique_ptr destroys it.
    //
    // THE CAP IS ADVISORY. Eviction failure must NEVER reject a header.
    //
    // This used to fail closed, justified as "pathological, unreachable at
    // production cap sizes: DIL/DilV=500K cap vs ~24K chain height". That
    // argument was wrong, and dangerously so: it asserted unreachability about a
    // MONOTONICALLY INCREASING quantity. It is a countdown, not an invariant.
    //
    // Why it is a countdown. The pinned set (chain.cpp, clause (a)) pins every
    // ancestor of the active tip back to genesis, and mapBlockIndex is erased at
    // exactly one site — the evictor, which cannot touch a pinned entry. So
    // mapBlockIndex.size() >= activeChainHeight + 1 always. At active height
    // ~= cap, EVERY entry is an active-chain ancestor and therefore pinned,
    // no evictable leaf exists, and eviction returns false permanently. Failing
    // closed there halts the node at height 500,000 — forever, on a timer.
    //
    // Nodes configured with a different cap would keep following the chain, so
    // failing closed also breaks the "different caps still converge on the same
    // best chain" property the cap's consensus-neutrality rests on.
    //
    // Advisory is the right shape regardless of the ceiling: this cap exists to
    // bound memory under FORK SPAM, where evictable leaves are exactly what the
    // map is full of and eviction succeeds. When it fails, the map is full of
    // things we must not evict — and refusing to extend the chain is a strictly
    // worse outcome than exceeding a soft memory target.
    if (Dilithion::g_chainParams) {
        const int cap = Dilithion::g_chainParams->nMapBlockIndexCap;
        if (cap > 0 && m_chainstate.GetBlockIndexSize() >= static_cast<size_t>(cap)) {
            // Make room for exactly one new header: evict down to cap-1.
            //
            // ⚠️ ONE ENTRY, NOT A BATCH — a cap/64 batch was implemented, MEASURED,
            // and reverted, and the measurement is the point.
            //
            // The amortisation argument was that the per-call REBUILD dominates,
            // so draining N entries costs about what draining one costs and can be
            // spread over the next N headers. IT IS FALSE for this implementation:
            // EvictLowestWorkLeafNotPinned rescans the WHOLE map to select each
            // victim, so a batch of B costs O(B x n), not O(n).
            //
            // Measured, n=100,000 (src/tools/evict_cost_bench.cpp):
            //     B=1  ->  94.7 ms       B=10 -> 263.6 ms
            //     B=20 -> 539.1 ms       B=40 -> 846.3 ms
            // ~19 ms of extra cs_main hold per extra entry. So batching tops out
            // near a 5x amortised win — and buys it by turning many short stalls
            // into one very long one. At the 500K production cap, cap/64 is ~7,800
            // evictions inside a SINGLE unbroken cs_main hold, i.e. minutes of held
            // lock. That is far worse for liveness than the per-header cost it was
            // meant to fix, so it is not shipped.
            //
            // What DID ship from that work: the O(1) early-out at the top of
            // EvictLowestWorkLeafNotPinned, which removes the attacker-relevant
            // all-pinned steady state outright (665 ms -> 0 ms, 55 MB -> 0 KB,
            // measured). The remaining cost applies only when there ARE evictable
            // leaves, and removing it needs the O(n) victim selection gone —
            // incremental in-degree or an evictable-leaf side index, which is a
            // #193 deliverable with its own contract, not a fold-time change.
            const size_t target_max = static_cast<size_t>(cap) - 1;
            // TEST THE OUTCOME, NOT THE RETURN VALUE.
            //
            // This used to be `if (!EvictLowestWorkLeafNotPinned(target_max))`.
            // That function returns `evicted_any` — TRUE if it freed at least one
            // entry — NOT "reached target_max". So the case this message exists to
            // report, "we evicted something and are STILL over the cap", returned
            // true and logged NOTHING. The arm was silent in exactly the state it
            // was written to announce, and loud only in the narrower case where
            // nothing at all could be freed.
            //
            // The sibling check in block_validation_queue.cpp already did this
            // correctly by re-reading the size. Two sites, one predicate, and only
            // one of them right — so this is the same "a fix aimed at a site leaves
            // siblings" shape, with the sibling being the one left wrong.
            m_chainstate.EvictLowestWorkLeafNotPinned(target_max);
            if (m_chainstate.GetBlockIndexSize() >= static_cast<size_t>(cap)) {
                // Rate-limited: at or over cap this fires on every insert, and the
                // steady state past the height ceiling is "every insert".
                static std::atomic<uint64_t> s_overCapLogged{0};
                const uint64_t n = s_overCapLogged.fetch_add(1, std::memory_order_relaxed);
                if (n == 0 || (n % 10000) == 0) {
                    // The wording tracks the PREDICATE. It used to say "no
                    // evictable unpinned leaf remains", which was true of the old
                    // `!evicted_any` condition and is NOT true of this one: we may
                    // have freed several leaves and still be at or over the cap.
                    // Fixing a condition and leaving the message describing the old
                    // one just moves the wrong claim from the code into the log.
                    std::cerr << "[ChainSelector] NOTE: mapBlockIndex is still at or over "
                              << "the " << cap << "-entry cap after eviction (size "
                              << m_chainstate.GetBlockIndexSize() << "); the remaining "
                              << "entries are pinned — active-chain ancestors and reorg "
                              << "candidates are never evicted. Continuing WITHOUT "
                              << "enforcing the cap — it is advisory and must never gate "
                              << "chain progress. Memory use exceeds the target. "
                              << "Occurrence " << (n + 1) << "." << std::endl;
                }
                // Deliberately fall through and accept the header.
            }
        }
    }

    // PR #129 HIGH-1: everything from here to AddBlockIndex runs under ONE cs_main
    // acquisition.
    //
    // Without this guard, `pprev` below is a raw CBlockIndex* living on this
    // thread's stack across a lock release: GetBlockIndex takes cs_main and gives
    // it back, and AddBlockIndex re-takes it. In that window a concurrent
    // EvictLowestWorkLeafNotPinned — on the header-validation worker, or on the
    // validation-queue worker, whose eviction call site PR #129 itself adds — can
    // free `pprev`. It is eligible by construction: the child is not inserted yet
    // so its in-degree is 0, header-only entries never reach
    // BLOCK_VALID_TRANSACTIONS so they are never candidates, and the lowest-work
    // unpinned leaf is precisely what eviction picks. We would then deref freed
    // memory at IsInvalid()/nHeight/nChainWork below and, far worse, STORE the
    // dangling pointer into mapBlockIndex at AddBlockIndex — the v4.5.0
    // interior-node dangle, rebuilt through a new door, in the PR whose entire
    // premise is closing that class.
    //
    // The critical section ends at insertion, not at the last deref: once the
    // child is in the map, pprev has in-degree >= 1 and is no longer an evictable
    // leaf. cs_main is recursive, so the nested acquisitions below are no-ops.
    //
    // Deliberately opened AFTER the advisory-cap eviction above: that call takes
    // cs_main itself and there is no pointer to protect yet.
    CChainState::MainLockGuard main_lock(m_chainstate);

    // Locate parent. A null hashPrevBlock means genesis (height 0, no parent).
    CBlockIndex* pprev = nullptr;
    int nHeight = 0;
    uint256 nChainWork = ::dilithion::consensus::ComputeChainWork(header.nBits);
    if (!header.hashPrevBlock.IsNull()) {
        pprev = m_chainstate.GetBlockIndex(header.hashPrevBlock);
        if (!pprev) {
            // Orphan — caller must order parents before children.
            return false;
        }
        // Phase 5 BLOCKER 1 fix (red-team audit 2026-04-26): refuse to
        // extend a chain rooted in a known-invalid block. Without this,
        // an attacker who learns one rejected-block hash (visible via
        // getchaintips RPC) can flood the node with headers descended
        // from it — each one adding a CBlockIndex to mapBlockIndex,
        // computing chain-work, and worsening MarkBlockAsFailed's O(N²)
        // walk. Memory grows unbounded under sustained flood.
        // Mirrors upstream Bitcoin Core net_processing.cpp::AcceptBlockHeader.
        if (pprev->IsInvalid()) {
            return false;
        }
        nHeight = pprev->nHeight + 1;
        nChainWork = ::dilithion::consensus::AddChainWork(
            pprev->nChainWork,
            ::dilithion::consensus::ComputeChainWork(header.nBits));
    }

    auto pindex = std::make_unique<CBlockIndex>(header);
    pindex->pprev = pprev;
    pindex->nHeight = nHeight;
    pindex->nChainWork = nChainWork;
    pindex->nStatus = CBlockIndex::BLOCK_VALID_HEADER;  // G2: pre-validation only
    pindex->phashBlock = hash;

    // Deterministic insertion order for the candidate-set comparator
    // tiebreak. Process-local atomic — every header receipt gets a
    // fresh sequence id.
    static std::atomic<uint32_t> s_seq{1};
    pindex->nSequenceId = s_seq.fetch_add(1, std::memory_order_relaxed);

    return m_chainstate.AddBlockIndex(hash, std::move(pindex));
}

// Phase 5 PR5.2.A: real implementation. Forwards into the (extended)
// CChainState::GetChainTips and converts each string status into the
// frozen ChainTipInfo::Status enum.
//
// Mapping (must stay in sync with chain.cpp::GetChainTips status assignments):
//   "active"        -> Status::Active
//   "invalid"       -> Status::InvalidBlock
//   "valid-fork"    -> Status::ValidFork
//   "valid-headers" -> Status::ValidHeaders
//   "unknown"       -> Status::Unknown   (also fallback for any drift)
std::vector<ChainTipInfo> ChainSelectorAdapter::GetChainTips() const
{
    using Status = ChainTipInfo::Status;
    const auto legacy_tips = m_chainstate.GetChainTips();

    std::vector<ChainTipInfo> out;
    out.reserve(legacy_tips.size());
    for (const auto& t : legacy_tips) {
        ChainTipInfo info;
        info.hash = t.hash;
        info.height = t.height;
        info.branchlen = t.branchlen;
        info.chain_work = t.chain_work;
        if      (t.status == "active")        info.status = Status::Active;
        else if (t.status == "invalid")       info.status = Status::InvalidBlock;
        else if (t.status == "valid-fork")    info.status = Status::ValidFork;
        else if (t.status == "valid-headers") info.status = Status::ValidHeaders;
        else                                  info.status = Status::Unknown;
        out.push_back(info);
    }
    return out;
}

// PR5.3: thin wrapper around CChainState::FindMostWorkChainImpl. The Impl
// version is non-const because it mutates m_setBlockIndexCandidates when
// it removes invalid-ancestor leaves. The frozen interface declares
// FindMostWorkChain const — that const is a contract about the chain
// state appearing unchanged from the caller's perspective (no tip move,
// no commit), not about the candidate-set bookkeeping. We use a const_cast
// to bridge; documented inline.
CBlockIndex* ChainSelectorAdapter::FindMostWorkChain() const
{
    return const_cast<CChainState&>(m_chainstate).FindMostWorkChainImpl();
}

bool ChainSelectorAdapter::InvalidateBlock(const uint256& hash)
{
    return m_chainstate.InvalidateBlockImpl(hash);
}

bool ChainSelectorAdapter::ReconsiderBlock(const uint256& hash)
{
    return m_chainstate.ReconsiderBlockImpl(hash);
}

// PR5.3: route through ISyncCoordinator if wired (production), otherwise
// return false (fresh-test default — no IBD context). g_node_context.
// sync_coordinator is the canonical authority on IBD state.
bool ChainSelectorAdapter::IsInitialBlockDownload() const
{
    if (g_node_context.sync_coordinator) {
        return g_node_context.sync_coordinator->IsInitialBlockDownload();
    }
    return false;
}

}  // namespace dilithion::consensus::port
