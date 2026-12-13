// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// HOSTLOOP C5 step (c): the startup re-judgement of a stamped child of the active tip (contract v1.3, sec 2.3).
//
// Runs ONCE per start, on the main thread, before connman->Start, so it is the only writer of chain state while it
// runs. It takes no lock of its own: every call it makes (GetChainTips, GetBlockIndex, ReconsiderBlockImpl,
// InvalidateBlockImpl, ProcessNewBlock) takes the locks it needs, one call at a time, and the step holds none
// across any of them, so the declared order cs_headers -> cs_main cannot be inverted here.
#include <node/startup_rejudge.h>

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <core/node_context.h>
#include <node/block_index.h>
#include <node/block_processing.h>
#include <node/block_validation_queue.h>
#include <node/blockchain_storage.h>
#include <primitives/block.h>

#include <algorithm>
#include <exception>
#include <iostream>
#include <map>
#include <sstream>

const char* RejudgeOutcomeName(RejudgeOutcome o) {
    switch (o) {
        case RejudgeOutcome::CONNECTED: return "connected";
        case RejudgeOutcome::RESTAMPED: return "re-stamped";
        case RejudgeOutcome::NO_VERDICT: return "no verdict";
        case RejudgeOutcome::PERSIST_FAILED: return "persist-failed";
        case RejudgeOutcome::LEFT_STAMPED: return "left-stamped";
        case RejudgeOutcome::BYTES_ABSENT: return "bytes-absent";
        case RejudgeOutcome::EVICTED: return "evicted";
    }
    return "unknown";
}

#ifdef DILITHION_TEST_HOOKS
namespace {
StartupRejudgeSeams g_seams;
}
void SetStartupRejudgeSeamsForTest(StartupRejudgeSeams seams) { g_seams = std::move(seams); }
#endif

namespace {

using BatchRecords = std::vector<std::pair<uint256, const CBlockIndex*>>;

// The order the chain itself prefers same-height siblings (Case 2.5, ShouldReplaceVDFTip): ascending VDF output,
// compared with HashLessThan. A block with no VDF output sorts after every block that has one; ties and non-VDF
// blocks fall to ascending hash. A strict weak order.
bool JudgeOrderLess(const CBlockIndex* a, const CBlockIndex* b) {
    const uint256& oa = a->header.vdfOutput;
    const uint256& ob = b->header.vdfOutput;
    const bool na = oa.IsNull(), nb = ob.IsNull();
    if (na != nb) return nb;  // the one with an output first
    if (!na) {
        if (HashLessThan(oa, ob)) return true;
        if (HashLessThan(ob, oa)) return false;
    }
    return HashLessThan(a->GetBlockHash(), b->GetBlockHash());
}

// A stored status, recorded before the clear: the candidate and every stored descendant.
struct Recorded {
    uint256 hash;
    uint32_t status;
};

void Say(const std::string& s) { std::cout << kStartupRejudgeLineTag << " " << s << std::endl; }
void Critical(const std::string& s) { std::cerr << kStartupRejudgeLineTag << " CRITICAL " << s << std::endl; }

// Blocks the validation queue still holds (0 when there is none): the queued ones, the one the worker has popped and is
// processing, and their parents (CBlockValidationQueue::GetPendingBlockHashes). The step needs this to be 0 (contract sec 2.3.5).
size_t PendingOf(const NodeContext& ctx) {
    return ctx.validation_queue ? ctx.validation_queue->GetPendingBlockHashes().size() : 0;
}

void Note(StartupRejudgeReport& rep, const uint256& h, RejudgeOutcome o) {
    rep.entries.push_back(RejudgeEntry{h, o});
}

// Stored descendants of `cand`: walk pprev from every chain tip, keep the path when it reaches `cand`. Descendants
// lie above the active tip, so the tip-pruning depth inside GetChainTips does not hide them.
void CollectDescendants(CChainState& cs, const std::vector<CChainState::ChainTip>& tips, CBlockIndex* cand,
                        std::map<uint256, CBlockIndex*>& out) {
    for (const auto& t : tips) {
        CBlockIndex* p = cs.GetBlockIndex(t.hash);
        std::vector<CBlockIndex*> path;
        while (p != nullptr && p->nHeight > cand->nHeight) {
            path.push_back(p);
            p = p->pprev;
        }
        if (p == cand) {
            for (CBlockIndex* d : path) out[d->GetBlockHash()] = d;
        }
    }
}

// The write-back (sec 2.3.3): put a cleared, unjudged block's stamp (and its stored descendants' marks) back in
// memory, then persist every record that carried a failure bit before the clear, in one batch.
enum class WriteBackResult {
    DONE,              // stamped in memory and persisted
    REFUSED_ACTIVE,    // the block is on the active chain: nothing was stamped (a stamp must never reach the chain)
    NO_ENTRY,          // the block has no block-index entry: nothing was stamped, nothing was persisted
    PERSIST_FAILED,    // stamped in memory; the batch did not persist
};

WriteBackResult WriteBack(CChainState& cs, CBlockchainDB& db, const uint256& hash, const std::vector<Recorded>& before) {
    // second guard (HIGH-1): a failure stamp is never written onto a block of the active chain, whatever misread led here
    {
        const CBlockIndex* tip = cs.GetTip();
        const CBlockIndex* p = cs.GetBlockIndex(hash);
        if (tip != nullptr && p != nullptr && tip->nHeight >= p->nHeight && tip->GetAncestor(p->nHeight) == p) {
            return WriteBackResult::REFUSED_ACTIVE;
        }
    }
    if (!cs.InvalidateBlockImpl(hash)) return WriteBackResult::NO_ENTRY;
    BatchRecords records;
    for (const Recorded& r : before) {
        if ((r.status & CBlockIndex::BLOCK_FAILED_MASK) == 0) continue;
        const CBlockIndex* p = cs.GetBlockIndex(r.hash);
        if (p != nullptr) records.emplace_back(r.hash, p);
    }
    bool ok;
#ifdef DILITHION_TEST_HOOKS
    if (g_seams.writeBatch) ok = g_seams.writeBatch(records);
    else
#endif
        ok = db.WriteBlockIndexBatch(records);
    return ok ? WriteBackResult::DONE : WriteBackResult::PERSIST_FAILED;
}

}  // namespace

StartupRejudgeReport RejudgeStampedTipChildren(NodeContext& ctx, CBlockchainDB& db, CChainState& cs) {
    StartupRejudgeReport rep;
    bool ended = false;  // a no-verdict outcome ends the step for this start

    // Precondition (contract sec 2.3.5): nothing is queued for validation, so no other writer can touch the chain.
    // Checked at entry and again after each re-feed (a point-in-time read, not a lock): a busy queue means the step does
    // not run. The precondition holds by construction because the step runs before connman->Start (A-19 guard
    // check_hostloop_startup_order.sh rule 6), so nothing can feed the queue; this is the defensive path.
    const size_t pendingAtEntry = PendingOf(ctx);
    if (pendingAtEntry != 0) {
        rep.skipped = 1;
        ended = true;
        // HOSTLOOP-LOG
        Say("startup re-judgement skipped: the block validation queue is not empty (pending hashes " +
            std::to_string(pendingAtEntry) + ": queued, in flight and their parents)");
    }

    for (int round = 0; round < kStartupRejudgeMaxRounds && !ended; ++round) {
        // 1. the tip
        CBlockIndex* tip = cs.GetTip();
        if (tip == nullptr) break;
        cs.InvalidateChainTipsCache();  // the tip moved since the last read: do not trust the cached list
        const std::vector<CChainState::ChainTip> tips = cs.GetChainTips();

        // 2. candidates: the entry above the tip on the path to every tip returned, when it carries its OWN stamp
        std::map<uint256, CBlockIndex*> found;
        for (const auto& t : tips) {
            if (t.hash == tip->GetBlockHash()) continue;
            CBlockIndex* p = cs.GetBlockIndex(t.hash);
            while (p != nullptr && p->nHeight > tip->nHeight + 1) p = p->pprev;
            if (p == nullptr || p->pprev != tip || p->nHeight != tip->nHeight + 1) continue;
            if ((p->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0) continue;  // FAILED_CHILD alone is derived state
            found[p->GetBlockHash()] = p;
        }
        // 3. order
        std::vector<CBlockIndex*> ordered;
        for (auto& kv : found) ordered.push_back(kv.second);
        std::sort(ordered.begin(), ordered.end(), JudgeOrderLess);

        std::vector<CBlockIndex*> candidates;  // stamped, with bytes
        for (CBlockIndex* p : ordered) {
            const uint256 h = p->GetBlockHash();
            if (!db.BlockExists(h)) {
                // a stamp without bytes stays: it is a verdict with no chain-state input
                ++rep.bytes_absent;
                Note(rep, h, RejudgeOutcome::BYTES_ABSENT);
                // HOSTLOOP-LOG
                Say("block " + h.GetHex() + " is stamped and its bytes are not stored: the stamp stays (bytes-absent)");
                continue;
            }
            candidates.push_back(p);
        }
        if (candidates.empty()) break;
        ++rep.rounds;

        // 4. judge in order, only until one connects
        bool connected = false;
        size_t next = 0;
        for (; next < candidates.size() && next < static_cast<size_t>(kStartupRejudgeMaxSiblings); ++next) {
            CBlockIndex* cand = candidates[next];
            const uint256 hash = cand->GetBlockHash();

            // record the candidate and every stored descendant before the clear
            std::map<uint256, CBlockIndex*> desc;
            CollectDescendants(cs, tips, cand, desc);
            std::vector<Recorded> before;
            before.push_back(Recorded{hash, cand->nStatus});
            for (auto& kv : desc) before.push_back(Recorded{kv.first, kv.second->nStatus});

            if (!cs.ReconsiderBlockImpl(hash)) {
                // the clear did not persist: memory is unchanged and the stamp stays
                ++rep.persist_failed;
                Note(rep, hash, RejudgeOutcome::PERSIST_FAILED);
                // HOSTLOOP-LOG
                Critical("could not persist the cleared stamp of block " + hash.GetHex() +
                         "; the stamp is kept in memory and on disk, next candidate follows");
                continue;
            }

            CBlock block;
            bool read;
#ifdef DILITHION_TEST_HOOKS
            if (g_seams.readBlock) read = g_seams.readBlock(hash, block);
            else
#endif
                read = db.ReadBlock(hash, block);

            if (read) {
                try {
                    ProcessNewBlock(ctx, db, -1, block, &hash);
                } catch (const std::exception& e) {
                    // HOSTLOOP-LOG
                    Say("block " + hash.GetHex() + ": the connect threw: " + e.what());
                } catch (...) {
                    // HOSTLOOP-LOG
                    Say("block " + hash.GetHex() + ": the connect threw an unknown exception");
                }
            } else {
                // HOSTLOOP-LOG
                Say("block " + hash.GetHex() + ": its bytes could not be read after the stamp was cleared");
            }

            // The same precondition, checked again after the re-feed: a block queued meanwhile means another writer may
            // have touched the chain, so no verdict is read from it. State is then read only to choose a write that is
            // safe under a second writer (see the busy block below).
            const size_t pendingAfter = PendingOf(ctx);
            const bool queueBusy = pendingAfter != 0;
            if (queueBusy) {
                ++rep.busy;
                // HOSTLOOP-LOG
                Say("block " + hash.GetHex() + ": the block validation queue is not empty after the re-feed (pending hashes " +
                    std::to_string(pendingAfter) + ": queued, in flight and their parents): no verdict is taken and the step ends");
            }

            // 5. the outcome, decided from state and not from the result code
            const CBlockIndex* nowTip = cs.GetTip();
            const CBlockIndex* now = cs.GetBlockIndex(hash);
            // "connected" means the candidate is on the active chain after the judge, not that it is the tip: under the
            // opt-in chain selector one ActivateBestChain call connects to the most-work leaf, so the tip can land
            // above the candidate (every block it passed was judged by the full connect).
            const bool onActiveChain = nowTip != nullptr && now != nullptr && nowTip->nHeight >= now->nHeight &&
                                       nowTip->GetAncestor(now->nHeight) == now;
            if (!queueBusy && onActiveChain) {
                ++rep.connected;
                Note(rep, hash, RejudgeOutcome::CONNECTED);
                // HOSTLOOP-LOG
                Say("block " + hash.GetHex() + " re-judged at startup: connected at height " +
                    std::to_string(now->nHeight) + " (tip height " + std::to_string(nowTip->nHeight) + ")");
                connected = true;
                ++next;  // this candidate is done; the rest of the round stays stamped
                break;
            }
            if (!queueBusy && now != nullptr && now->IsInvalid()) {
                ++rep.restamped;
                Note(rep, hash, RejudgeOutcome::RESTAMPED);
                // HOSTLOOP-LOG
                Say("block " + hash.GetHex() + " re-judged at startup, rejected: it is stamped again (height " +
                    std::to_string(now->nHeight) + ")");
                continue;
            }
            // C5c-1: a stored body that fails its own header's commitment is refused at arrival and dropped by the
            // re-feed protocol (EvictFailingReFeed): no data flag, no stamp, bytes gone. That is a fault in the stored
            // copy, not a verdict and not a node fault. Nothing is written back (a stamp put back here would be
            // inherited by the honest body on re-arrival); the block is fetched again when a peer offers it and the step goes on.
            const bool evictedShape =
                now != nullptr && (now->nStatus & CBlockIndex::BLOCK_HAVE_DATA) == 0 && !db.BlockExists(hash);
            if (!queueBusy && evictedShape) {
                ++rep.evicted;
                Note(rep, hash, RejudgeOutcome::EVICTED);
                // HOSTLOOP-LOG
                Say("block " + hash.GetHex() + ": stored body does not commit to its header; bytes dropped, the "
                    "block is fetched again when a peer offers it (evicted, height " + std::to_string(now->nHeight) + ")");
                continue;
            }
            // Busy queue: another writer may be on the chain, so nothing is written that could be wrong. Connected
            // (a stamp is never put on the active chain) and the evicted shape (a dataless stamp would be inherited by
            // the honest body) write nothing; the step ends with no verdict. An entry that is gone, or any other shape,
            // takes the write-back below.
            if (queueBusy && (onActiveChain || evictedShape)) {
                ++rep.no_verdict;
                Note(rep, hash, RejudgeOutcome::NO_VERDICT);
                // HOSTLOOP-LOG
                Say("block " + hash.GetHex() + ": no verdict while the queue is busy; nothing was written (" +
                    (onActiveChain ? "it is on the active chain" : "its bytes are not stored and it carries no stamp") +
                    ") and the step ends");
                ended = true;
                break;
            }
            // no verdict: put the stamp back at once and end the step. Each failure case says only what is true of it.
            ++rep.no_verdict;
            Note(rep, hash, RejudgeOutcome::NO_VERDICT);
            const WriteBackResult wb = (now == nullptr) ? WriteBackResult::NO_ENTRY : WriteBack(cs, db, hash, before);
            if (wb == WriteBackResult::DONE) {
                ++rep.writeback;
                // HOSTLOOP-LOG
                Say("block " + hash.GetHex() + ": no verdict (not a block verdict: a node fault or a node policy "
                    "refusal); the stamp was written back (records " + std::to_string(before.size()) +
                    ") and the step ends");
            } else {
                ++rep.writeback_failed;
                if (wb == WriteBackResult::NO_ENTRY) {
                    // HOSTLOOP-LOG
                    Critical("block " + hash.GetHex() + " has no block-index entry after the re-feed: the entry is "
                             "gone, so nothing was stamped in memory and nothing was persisted; the step ends");
                } else if (wb == WriteBackResult::REFUSED_ACTIVE) {
                    // HOSTLOOP-LOG
                    Critical("block " + hash.GetHex() + " is on the active chain; no stamp was written (a failure "
                             "stamp is never put on the active chain); the step ends");
                } else {
                    // HOSTLOOP-LOG
                    Critical("could not persist the write-back of block " + hash.GetHex() +
                             "; the block is stamped in memory for this process and unstamped on disk; the step ends");
                }
            }
            ended = true;
            break;
        }

        // 6. whatever was not judged stays stamped, and is named
        for (size_t i = next; i < candidates.size() && !ended; ++i) {
            const uint256 h = candidates[i]->GetBlockHash();
            ++rep.left_stamped;
            Note(rep, h, RejudgeOutcome::LEFT_STAMPED);
            // HOSTLOOP-LOG
            Say("block " + h.GetHex() + " stays stamped and was not cleared (left-stamped)");
        }
        if (!connected) break;
    }

    // 7. one summary line
    std::ostringstream os;
    // HOSTLOOP-LOG
    os << "summary rounds=" << rep.rounds << " connected=" << rep.connected << " restamped=" << rep.restamped
       << " no-verdict=" << rep.no_verdict << " writeback=" << rep.writeback
       << " writeback-failed=" << rep.writeback_failed << " persist-failed=" << rep.persist_failed
       << " bytes-absent=" << rep.bytes_absent << " evicted=" << rep.evicted << " left-stamped=" << rep.left_stamped
       << " skipped=" << rep.skipped << " busy=" << rep.busy;
    for (const RejudgeEntry& e : rep.entries) os << " " << e.hash.GetHex() << "=" << RejudgeOutcomeName(e.outcome);
    Say(os.str());
    return rep;
}
