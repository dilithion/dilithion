// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <core/node_context.h>
#include <net/peers.h>
#include <net/connman.h>  // Phase 2: For CConnman destructor
#include <net/headers_manager.h>
#include <net/orphan_manager.h>
#include <net/block_fetcher.h>
#include <net/block_tracker.h>  // IBD Redesign: Single source of truth
#include <net/blockencodings.h>  // BIP 152: For PartiallyDownloadedBlock destructor
#include <node/block_validation_queue.h>  // Phase 2: Async block validation
#include <consensus/chain.h>  // PR #129: CChainState for provider deregistration on queue teardown
#include <digital_dna/dna_registry_db.h>  // Digital DNA: LevelDB-backed registry
#include <digital_dna/verification_manager.h>  // Phase 2: DNA Verification & Attestation
#include <consensus/ichain_selector.h>             // Phase 5: frozen interface
#include <consensus/port/chain_selector_impl.h>    // Phase 5: ChainSelectorAdapter
#include <node/fork_manager.h>                     // Phase 11 A1: ForkManager wiring
#include <net/port/sync_coordinator.h>             // Phase 6 PR6.5a: ISyncCoordinator complete type for unique_ptr destructor
#include <mutex>
#include <util/logging.h>
// v4.6.0 lane E: complete types of the producers StopProducers() stops.
#include <api/http_server.h>
#include <miner/controller.h>
#include <miner/vdf_miner.h>
#include <net/async_broadcaster.h>
#include <net/net.h>                  // g_mempool, g_message_processor
#include <node/mempool.h>
#include <node/registration_manager.h>
#include <policy/fees.h>              // g_fee_estimator
#include <rpc/server.h>
#include <util/shutdown_progress.h>   // E1: the unwind watchdog + stage names

#include <algorithm>
#include <exception>
#include <iostream>

#include <cstdlib>  // std::getenv
#include <cstring>  // std::strcmp

// Global node context instance
NodeContext g_node_context;

using SlotClock = CPeerDownloadClock;

// Owner-side Delta apply for the compact-block projection. Caller holds cs_cmpct_in_flight and the clock Txn is alive.
void NodeContext::ApplyCmpctDeltasLocked(const std::vector<SlotClock::Delta>& d)
{
    for (const auto& x : d) {
        const std::string key = x.hash.GetHex();
        switch (x.op) {
        case SlotClock::Delta::MARK_ADD: {
            CmpctInFlight entry;
            entry.peer_id = x.peer;
            entry.state = CmpctInFlight::State::PENDING;
            entry.since = std::chrono::steady_clock::now();   // informational; tombstone age is the clock's
            entry.clock_seq = x.seq;
            cmpct_in_flight[key].push_back(std::move(entry));
            break;
        }
        case SlotClock::Delta::MARK_ERASE:
        case SlotClock::Delta::TOMB_ERASE: {
            auto it = cmpct_in_flight.find(key);
            if (it == cmpct_in_flight.end()) break;
            auto& v = it->second;
            for (auto e = v.begin(); e != v.end(); ++e)
                if (e->peer_id == x.peer) { v.erase(e); break; }
            if (v.empty()) cmpct_in_flight.erase(it);
            break;
        }
        case SlotClock::Delta::MARK_FALLBACK: {
            auto it = cmpct_in_flight.find(key);
            if (it == cmpct_in_flight.end()) break;
            for (auto& e : it->second)
                if (e.peer_id == x.peer) { e.partial.reset(); e.state = CmpctInFlight::State::PENDING; e.clock_seq = x.seq; }
            break;
        }
        case SlotClock::Delta::MARK_RESEQ: {
            auto it = cmpct_in_flight.find(key);
            if (it == cmpct_in_flight.end()) break;
            for (auto& e : it->second)
                if (e.peer_id == x.peer && e.state != CmpctInFlight::State::REJECTED) e.clock_seq = x.seq;
            break;
        }
        case SlotClock::Delta::TOMB_ADD: {
            CmpctInFlight entry;
            entry.peer_id = x.peer;
            entry.state = CmpctInFlight::State::REJECTED;
            entry.since = std::chrono::steady_clock::now();
            entry.clock_seq = 0;
            cmpct_in_flight[key].push_back(std::move(entry));
            break;
        }
        default: break;
        }
    }
}

NodeContext::MarkResult NodeContext::MarkCmpctInFlight(
    const uint256& hash, int peer_id, std::optional<int> height, SlotClock::AdmissionToken* tok, bool provisional)
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    SlotClock::Admission a;
    {
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        a = txn.AdmitMark(peer_id, hash, height, d, tok, provisional);
        if (a == SlotClock::Admission::ADMITTED) ApplyCmpctDeltasLocked(d);
    }
    switch (a) {
    case SlotClock::Admission::ADMITTED: return MarkResult::MARKED;
    case SlotClock::Admission::PER_BLOCK: return MarkResult::PER_BLOCK_FULL;
    case SlotClock::Admission::PER_PEER: return MarkResult::PER_PEER_FULL;
    case SlotClock::Admission::ALREADY_HAVE: return MarkResult::ALREADY_HAVE;
    default: return MarkResult::ALREADY_THIS_PEER;   // SLOT_EXISTS / TOMBSTONE: this connection already has a slot for the hash
    }
}

void NodeContext::RecordAnnouncement(int peer_id, const uint256& hash, bool known)
{
    if (block_tracker) {
        block_tracker->RecordAnnouncement(peer_id, hash, known);
        return;
    }
    std::vector<SlotClock::Delta> d;
    SlotClock::Txn txn(*download_clock, SlotClock::Held::TRACKER, SlotClock::WriterKey{});   // no tracker: the deltas have nothing to project into
    txn.RecordAnnouncement(peer_id, hash, known, d);
}

bool NodeContext::AttachCmpctPartial(
    const uint256& hash, int peer_id, std::unique_ptr<PartiallyDownloadedBlock>& partial,
    const SlotClock::AdmissionToken* tok)
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    if (tok) {
        // F6-R7: token-checked under cs_cmpct_in_flight, the clock a leaf: a newer incarnation of (peer, hash) is never touched.
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        if (!txn.IsAdmittedIncarnation(peer_id, hash, *tok)) return false;
    }
    auto it = cmpct_in_flight.find(hash.GetHex());
    if (it == cmpct_in_flight.end()) return false;
    for (auto& e : it->second) {
        if (e.peer_id != peer_id) continue;
        if (e.state != CmpctInFlight::State::PENDING) return false;
        e.partial = std::move(partial);
        e.state = CmpctInFlight::State::PARKED;
        return true;
    }
    return false;
}

std::unique_ptr<PartiallyDownloadedBlock> NodeContext::TakeCmpctPartial(
    const uint256& hash, int peer_id)
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    auto it = cmpct_in_flight.find(hash.GetHex());
    if (it == cmpct_in_flight.end()) return nullptr;
    for (auto& e : it->second) {
        if (e.peer_id != peer_id) continue;
        if (e.state != CmpctInFlight::State::PARKED || !e.partial) return nullptr;
        e.state = CmpctInFlight::State::PENDING;
        return std::move(e.partial);
    }
    return nullptr;
}

// The ONE end route for the compact-block set and the tracker (EndAndRelieve). Lock order inside the tracker:
// m_mutex, then cs_cmpct_in_flight, then the clock. A stamped end models a frame that was complete when the handler
// ran (the whole frame is in hand): it serves P1 (no socket-thread stamp yet) and P2 alike.
// P2: `stamp` is the REAL stamp the socket thread issued at the frame prefix observation (the handler's 3-argument
// form passes it through); nullptr ends by hash (an unstamped end: E12b / E12c shape). An unmatched stamp behaves as
// nullptr. Nothing is synthesised here.
// A stamp dies with its key (I12), and the clock decides that INSIDE the end's own transaction
// (CPeerDownloadClock::Txn::EndAndRelieve): a matched stamp whose (peer, hash) key is absent (a delivery reaches this
// wrapper after ProcessNewBlock has already ended the slot BY HASH, CBlockFetcher::MarkBlockReceived ->
// CBlockTracker::OnBlockReceived) ends as an unstamped end. There is no clock read here before the end: a read in a
// separate step would leave a window in which another thread admits a mark for the same (peer, hash) and the
// now-unstamped end ends it.
CBlockTracker::EndInfo NodeContext::EndSlot(int peer_id, const uint256& hash, SlotClock::Outcome outcome,
                                            const SlotClock::Stamp* stamp, const SlotClock::AdmissionToken* tok)
{
    const SlotClock::Stamp* sp = (stamp && stamp->matched) ? stamp : nullptr;
    if (block_tracker)
        return block_tracker->EndAndRelieve(peer_id, hash, sp, outcome, tok);
    // no tracker (unit contexts): the compact-block projection alone, still one Txn{TRACKER|CMPCT}
    CBlockTracker::EndInfo info;
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    {
        SlotClock::Txn txn(*download_clock, static_cast<SlotClock::Held>(3), SlotClock::WriterKey{});
        info.result = txn.EndAndRelieve(peer_id, hash, sp, outcome, d, tok);
        ApplyCmpctDeltasLocked(d);
    }
    return info;
}

// The legacy handler stand-in (see node_context.h): a frame complete at handler time, stamped from the slot's own
// key, for a REJECTED end. Only the unstamped overloads call it.
SlotClock::Stamp NodeContext::SynthesizeHandlerStamp(int peer_id, const uint256& hash)
{
    SlotClock::Stamp stamp;
    {
        const auto v = download_clock->PreRead(peer_id, hash);
        // A garbage `block` from a peer that owes a BLOCKTXN (S9/S10) is unmatched (E12a): it is never stamped, so
        // it ends nothing. A block-kind key (S1-S8, S11) is stamped and lands E11.
        const bool direct_mark_reject = SlotClock::IsMark(v.state) && v.kind == SlotClock::Kind::BLOCKTXN;
        if (SlotClock::IsObligation(v.state) && !SlotClock::IsC(v.state) && !direct_mark_reject) {
            SlotClock::FrameObs o;
            o.kind = v.kind; o.prefix_now_visible = true; o.hash = hash; o.complete = true;
            stamp = download_clock->OnFrame(peer_id, o, nullptr, SlotClock::WriterKey{});
        }
    }
    return stamp;
}

void NodeContext::MarkCmpctRejected(const uint256& hash, int peer_id)
{
    const SlotClock::Stamp stamp = SynthesizeHandlerStamp(peer_id, hash);
    EndSlot(peer_id, hash, SlotClock::Outcome::REJECTED, &stamp);
}

void NodeContext::MarkCmpctRejected(const uint256& hash, int peer_id, const SlotClock::Stamp& stamp)
{
    EndSlot(peer_id, hash, SlotClock::Outcome::REJECTED, &stamp);
}

bool NodeContext::RejectAdmittedMark(const uint256& hash, int peer_id, const SlotClock::AdmissionToken* tok)
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    bool ok;
    {
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        ok = txn.RejectAdmittedMark(peer_id, hash, d, tok);
        ApplyCmpctDeltasLocked(d);
    }
    return ok;
}

// F6-R9 (1) / (7). PUBLICATION: activate, then enqueue, with rollback. Everything below runs inside ONE cs_cmpct_in_flight
// section.
//   1. one clock Txn (Held CMPCT): RequestSent = the token check AND the activation (prov := false, fresh seq, anchor := now);
//      false -> STALE and nothing is sent;
//   2. the clock is released and `enqueue` runs (PushMessage: cs_vNodes, released, then the node's cs_vSendMsg);
//   3. if the enqueue fails: one clock Txn withdraws the OWN incarnation only (token-checked) -> SEND_FAILED.
// Why this order: the deadline clock starts before the request can leave, as upstream does (Bitcoin Core v28 BlockRequested,
// net_processing.cpp:1347-1380, precedes every request it sends). Nothing can be owed before the request exists, and a reply
// that lands while the request is still being queued meets a judged mark and is credited. The one deliberate divergence from
// upstream: its PushMessage cannot fail, ours can (peer gone, queue cap), so the rollback is explicit.
// The residual window (activation -> enqueue) is microseconds inside this one lock scope: a Tick sees a judged mark whose anchor
// is now (a cut needs now > anchor + T, and T is at least CBlockTracker::TIMEOUT_SECONDS), and a frame of the peer is handled
// exactly as one arriving after the enqueue.
// Lock graph (the F7 lock graph, sections 2-5): unchanged. The clock mutex is NEVER held across `enqueue`, so it stays a leaf and
// the socket thread's ObserveFrameLocked -> OnFrame path gains no edge. cs_cmpct_in_flight is held across the enqueue by design
// (LOCK_GRAPH_F7 section 3; the alternative, a declared residual window, was rejected in F6-R8 item 1); the hold is bounded by
// inflight_timeout_tests/f7_enqueue_runs_under_the_leaf_lock_with_a_real_send_queue_no_deadlock. No measurement for v4.6.0.
// Every writer of a mark slot (end, E17, E18, replacement, expiry) holds cs_cmpct_in_flight (the clock refuses a mark Delta
// without the CMPCT lock), and the clock-only writers (Tick, OnFrame) never erase, replace or re-key a provisional mark and
// never touch an unpublished one at all, so the mark activated in step 1 is the mark withdrawn in step 3.
NodeContext::PublishResult NodeContext::PublishCmpctRequest(
    const uint256& hash, int peer_id, const SlotClock::AdmissionToken& tok, const std::function<bool()>& enqueue)
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    {
        std::vector<SlotClock::Delta> d;
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        const bool activated = txn.RequestSent(peer_id, hash, tok, d);
        ApplyCmpctDeltasLocked(d);
        if (!activated) return PublishResult::STALE;   // a failed check sends NOTHING
    }
    // The token-checked rollback: no live mark outlives the request it stands for. It runs for a false return AND for an
    // exception out of `enqueue`: the mark is activated above, so a throw must not leave it live with no request sent. The
    // exception still propagates to the caller.
    // What the rollback can rely on (D5 fold 11):
    //  - A failed allocation never reaches it. Both node mains call InstallNewHandlerTerminate (util/system.h; Bitcoin Core's
    //    new_handler_terminate) before any worker thread starts, so allocation failure ENDS THE PROCESS and no catch runs with
    //    the allocator exhausted. That is why the rollback may allocate (the Delta vector, WithdrawMark) without a second
    //    failure path of its own. Unit-test binaries do not install the handler: they inject std::bad_alloc directly
    //    (inflight_timeout_tests/c4_throwing_enqueue_withdraws_the_own_mark_and_rethrows).
    //  - Any other exception out of `enqueue` is rolled back and rethrown. In both real enqueue lambdas
    //    (RequestFullBlockFromPeer, the GETBLOCKTXN lambda in HandleCmpctBlock) the last throwing step is the
    //    CNode::PushSendMsg deque push_back, which leaves nothing queued if it throws; everything after it (lock release,
    //    NodePin release, destructors) is noexcept. So an exception out of `enqueue` means no request was queued. If that
    //    ever changed, the rollback would withdraw a mark for a request that may still go out: no mark means no cut, and
    //    the reply is unsolicited. That is the safe direction.
    //  - The other direction is covered by the send queue's hard cap. A push that would take the peer's queue past
    //    NetBackpressure::SendHardCapBytes() is refused, never dropped silently: CNode::PushSendMsg returns false and marks
    //    the peer for disconnect, CConnman::PushMessage returns false, and both real enqueue lambdas return that result. So
    //    `enqueue` reports failure and the rollback below runs; a true return means the request was queued.
    auto rollback = [&]() {
        std::vector<SlotClock::Delta> d;
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        txn.WithdrawMark(peer_id, hash, d, &tok);
        ApplyCmpctDeltasLocked(d);
    };
    bool sent = false;
    try {
        sent = enqueue();
    } catch (...) {
        rollback();
        throw;
    }
    if (!sent) {
        rollback();
        return PublishResult::SEND_FAILED;
    }
    return PublishResult::PUBLISHED;
}

bool NodeContext::FallbackAdmittedMark(const uint256& hash, int peer_id, SlotClock::AdmissionToken* tok)
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    bool ok;
    {
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        ok = txn.FailedAdmissionToFallback(peer_id, hash, d, tok);
        ApplyCmpctDeltasLocked(d);
    }
    return ok;
}

bool NodeContext::FallbackMarkOnBlockTxn(const uint256& hash, int peer_id, const SlotClock::Stamp& stamp, SlotClock::AdmissionToken* tok)
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    bool ok;
    {
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        ok = txn.FallbackFromReply(peer_id, hash, d, &stamp, tok);
        ApplyCmpctDeltasLocked(d);
    }
    return ok;
}

bool NodeContext::FallbackMarkOnBlockTxn(const uint256& hash, int peer_id, SlotClock::AdmissionToken* tok)
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    bool ok;
    {
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        ok = txn.FallbackFromReply(peer_id, hash, d, nullptr, tok);
        ApplyCmpctDeltasLocked(d);
    }
    return ok;
}

void NodeContext::ReleaseCmpctInFlight(const uint256& hash, int from_peer, const SlotClock::AdmissionToken* tok,
                                       const SlotClock::Stamp* stamp, SlotClock::Outcome outcome)
{
    EndSlot(from_peer, hash, outcome, stamp, tok);
}

void NodeContext::UnmarkCmpctInFlight(const uint256& hash, int peer_id, const SlotClock::AdmissionToken* tok)
{
    // Withdrawal of a mark the handler made for a connection that was already gone: never a receipt.
    // The only route is the E18 shape restricted to one hash: a Txn{CMPCT} that erases exactly this mark.
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    {
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        txn.WithdrawMark(peer_id, hash, d, tok);
        ApplyCmpctDeltasLocked(d);
    }
}

// E18: the single disconnect entry point, called once from the CPeerManager::OnPeerDisconnected fan-out.
std::vector<int> NodeContext::OnPeerDisconnectedAll(int peer_id)
{
    if (block_tracker) return block_tracker->OnPeerDisconnected(peer_id);
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    std::vector<int> heights;
    {
        SlotClock::Txn txn(*download_clock, static_cast<SlotClock::Held>(3), SlotClock::WriterKey{});
        txn.OnPeerDisconnected(peer_id, d);
        for (const auto& x : d) if (x.op == SlotClock::Delta::ENTRY_ERASE) heights.push_back(x.height);
        ApplyCmpctDeltasLocked(d);
    }
    return heights;
}

size_t NodeContext::ExpireCmpctInFlight()
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    std::vector<SlotClock::Delta> d;
    size_t n;
    {
        SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});
        n = txn.ExpireTombstones(d);
        ApplyCmpctDeltasLocked(d);
    }
    return n;
}

size_t NodeContext::CountCmpctInFlight(const uint256& hash) const
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    auto it = cmpct_in_flight.find(hash.GetHex());
    return it == cmpct_in_flight.end() ? 0 : it->second.size();
}

int NodeContext::CmpctInFlightState(const uint256& hash, int peer_id) const
{
    std::lock_guard<std::mutex> lock(cs_cmpct_in_flight);
    auto it = cmpct_in_flight.find(hash.GetHex());
    if (it == cmpct_in_flight.end()) return -1;
    for (const auto& e : it->second) {
        if (e.peer_id == peer_id) return static_cast<int>(e.state);
    }
    return -1;
}

// PR #129: the async validation queue's PendingBlockHashProvider is registered
// on this global (see dilithion-node.cpp). It must be cleared before the queue
// is destroyed, since the provider lambda captures a raw queue pointer.
extern CChainState g_chainstate;

// Defined in globals.cpp: the MIK registration manager a node main publishes
// (its worker holds a CWallet& into main's `wallet` local).
CRegistrationManager* GetRegistrationManager();

// Destructor defined here (not in header) because unique_ptr<DNARegistryDB>
// requires the complete type for default_delete.
NodeContext::~NodeContext() = default;

// DNA collector stored in a separate global to avoid memory stomp from NodeContext fields.
// Something in the NodeContext layout overwrites byte 4 of the shared_ptr's internal pointer
// when stored as a member. Isolating it here eliminates that corruption.
static std::shared_ptr<digital_dna::DigitalDNACollector> g_dna_collector;
static std::mutex g_cs_dna_collector;

std::shared_ptr<digital_dna::DigitalDNACollector> NodeContext::GetDNACollector() const {
    std::lock_guard<std::mutex> lock(g_cs_dna_collector);
    return g_dna_collector;
}

void NodeContext::SetDNACollector(std::shared_ptr<digital_dna::DigitalDNACollector> new_collector) {
    // Move the old collector out under the lock and let it be destroyed AFTER the
    // lock is released: its destructor joins the worker, which must never happen
    // while g_cs_dna_collector is held.
    std::shared_ptr<digital_dna::DigitalDNACollector> old_collector;
    {
        std::lock_guard<std::mutex> lock(g_cs_dna_collector);
        old_collector = std::move(g_dna_collector);
        g_dna_collector = std::move(new_collector);
    }
    // old_collector released here, outside the lock
}

bool NodeContext::Init(const std::string& datadir, CChainState* chainstate_ptr) {
    if (IsInitialized()) {
        LogPrintf(ALL, WARN, "NodeContext already initialized");
        return false;
    }

    if (!chainstate_ptr) {
        LogPrintf(ALL, ERROR, "NodeContext::Init: chainstate_ptr is null");
        return false;
    }

    chainstate = chainstate_ptr;

    // Phase 5: instantiate chain selector adapter over the chainstate.
    // The adapter is a thin wrapper; lifetime is tied to NodeContext
    // and MUST be reset before chainstate is freed (handled in Shutdown/Reset).
    //
    // v4.1 IBD silent-drop construction gate (RETAINED in v4.3 as operator
    // opt-in). The underlying AddBlockIndex flag-merge bug is fixed by
    // Phase 11 ABI (commit 3a0c2ea above), but we keep this gate to preserve
    // operator control per Phase 5 PR5.4 partition-risk lesson and the v4.3
    // emergency deploy review. Setting DILITHION_USE_NEW_CHAIN_SELECTOR=1
    // is the operator's explicit opt-in to engage the new chain-selection
    // logic AND the Phase 11 A1 fork-staging adapter.
    //
    // The 6 ProcessNewHeader call sites in headers_manager.cpp and the 2
    // use_port_pm gates in dilithion-node.cpp / dilv-node.cpp already
    // null-check chain_selector. NodeContext::WireForkStaging() (called by
    // node startup once blockchain_db is set) is null-safe — it's a no-op
    // when chain_selector is nullptr (env-var unset).
    //
    // Activation: wrapper /root/run-dilv-seed.sh exports
    // DILITHION_USE_NEW_CHAIN_SELECTOR=1 to enable the port chain selector.
    // The companion --usenewpeerman flag was retired in v4.3.4 (Block 8 of
    // Option C cut) — the chain-selector env-var is now an independent toggle.
    // Without the env-var, chain_selector stays null and the legacy
    // chain.cpp validation path runs (fail-loud).
    try {
        const char* selector_env = std::getenv("DILITHION_USE_NEW_CHAIN_SELECTOR");
        const bool use_new_selector = (selector_env != nullptr) && (std::strcmp(selector_env, "1") == 0);
        if (use_new_selector) {
            chain_selector = std::make_unique<::dilithion::consensus::port::ChainSelectorAdapter>(*chainstate);
            LogPrintf(ALL, INFO, "v4.3: chain selector adapter wired (env-var=1, opt-in; A1 fork-staging deferred until WireForkStaging)");
        } else {
            chain_selector = nullptr;
            LogPrintf(ALL, INFO,
                "v4.3: chain selector adapter SUPPRESSED (default; set "
                "DILITHION_USE_NEW_CHAIN_SELECTOR=1 to engage new path)");
        }
    } catch (const std::exception& e) {
        LogPrintf(ALL, ERROR, "Failed to instantiate chain selector adapter: %s", e.what());
        return false;
    }

    // Initialize peer manager
    try {
        peer_manager = std::make_unique<CPeerManager>(datadir);
        LogPrintf(NET, INFO, "Initialized peer manager");
    } catch (const std::exception& e) {
        LogPrintf(NET, ERROR, "Failed to initialize peer manager: %s", e.what());
        return false;
    }

    // Initialize IBD managers
    try {
        headers_manager = std::make_unique<CHeadersManager>();
        orphan_manager = std::make_unique<COrphanManager>();
        block_fetcher = std::make_unique<CBlockFetcher>(peer_manager.get());
        block_tracker = std::make_unique<CBlockTracker>();  // IBD Redesign: Single source of truth
        block_tracker->AttachCmpctSide(cs_cmpct_in_flight,
            [this](const std::vector<CPeerDownloadClock::Delta>& d) { ApplyCmpctDeltasLocked(d); });
        if (!block_tracker->AttachDownloadClock(download_clock)) {  // D5: ONE per-peer download clock for tracker + cmpct marks
            // Fail-stop (fold R3 item 3): two clocks would split the in-flight set and
            // silently disable the timeout cut.
            LogPrintf(IBD, ERROR, "FATAL: AttachDownloadClock refused at init; aborting");
            return false;
        }
        LogPrintf(IBD, INFO, "Initialized IBD managers (headers, orphan, block_fetcher, block_tracker)");

        // BUG #125: Start async header validation thread
        if (headers_manager && !headers_manager->StartValidationThread()) {
            LogPrintf(IBD, WARN, "Failed to start header validation thread");
            // Non-fatal - will fall back to sync validation
        }
    } catch (const std::exception& e) {
        LogPrintf(IBD, ERROR, "Failed to initialize IBD managers: %s", e.what());
        return false;
    }

    // Initialize Digital DNA registry (LevelDB-backed)
    try {
        dna_registry = std::make_unique<digital_dna::DNARegistryDB>();
        std::string dna_path = datadir + "/dna_registry";
        if (dna_registry->Open(dna_path)) {
            LogPrintf(ALL, INFO, "DNA registry opened (%zu identities) at %s",
                      dna_registry->count(), dna_path.c_str());
            // Sybil defense Phase 2A: reject identities with DNA score >= 0.92
            dna_registry->SetEnforceDNADedup(true);
        } else {
            LogPrintf(ALL, WARN, "Failed to open DNA registry at %s", dna_path.c_str());
            dna_registry.reset();  // Non-fatal, DNA is advisory
        }
    } catch (const std::exception& e) {
        LogPrintf(ALL, ERROR, "Failed to initialize Digital DNA registry: %s", e.what());
        dna_registry.reset();  // Non-fatal
    }

    // Initialize trust score manager
    try {
        trust_manager = std::make_unique<digital_dna::TrustScoreManager>();
        std::string trust_path = datadir + "/dna_trust";
        if (trust_manager->load(trust_path)) {
            LogPrintf(ALL, INFO, "Trust scores loaded (%zu identities) from %s",
                      trust_manager->count(), trust_path.c_str());
        } else {
            LogPrintf(ALL, INFO, "No existing trust scores at %s (fresh start)",
                      trust_path.c_str());
        }
    } catch (const std::exception& e) {
        LogPrintf(ALL, ERROR, "Failed to initialize trust score manager: %s", e.what());
        trust_manager.reset();  // Non-fatal
    }

    // Initialize DNA verification manager (Phase 2: peer verification & attestation)
    if (dna_registry && trust_manager) {
        try {
            verification_manager = std::make_unique<digital_dna::verification::VerificationManager>(
                dna_registry.get(), trust_manager.get());
            LogPrintf(ALL, INFO, "DNA verification manager initialized");
        } catch (const std::exception& e) {
            LogPrintf(ALL, ERROR, "Failed to initialize verification manager: %s", e.what());
            verification_manager.reset();  // Non-fatal
        }
    }

    // Initialize state flags
    running = false;
    new_block_found = false;
    mining_enabled = false;

    LogPrintf(ALL, INFO, "NodeContext initialized successfully");
    return true;
}

bool NodeContext::WireForkStaging() {
    // Phase 11 A1: rebuild the chain selector adapter with the ForkManager
    // singleton + blockchain_db wired in, enabling fork-staging dispatch
    // on ProcessNewBlock. Idempotent — calling twice with the same db is
    // safe (we just reconstruct the adapter, which is a thin wrapper).
    //
    // v4.3 conflict-resolution: respect the v4.1 IBD silent-drop construction
    // gate retained at NodeContext::Init. If chain_selector was suppressed
    // there (env-var unset → chain_selector == nullptr), the operator did NOT
    // opt in to the new path; do NOT silently construct a staging-enabled
    // adapter here. Stay null. The 6 ProcessNewHeader / 2 use_port_pm null
    // checks downstream rely on this.
    if (!chain_selector) {
        LogPrintf(ALL, INFO,
                  "WireForkStaging: chain_selector was suppressed at Init "
                  "(DILITHION_USE_NEW_CHAIN_SELECTOR != 1); fork-staging stays disabled");
        return true;  // Not an error — operator opted out via env-var.
    }
    if (!chainstate || !blockchain_db) {
        LogPrintf(ALL, WARN,
                  "WireForkStaging: prerequisites not ready (chainstate=%s, blockchain_db=%s); "
                  "fork-staging stays in Phase-5 mode",
                  chainstate ? "ok" : "null",
                  blockchain_db ? "ok" : "null");
        return false;
    }

    try {
        // Reset BEFORE constructing the new adapter — both reference the same
        // CChainState&, but the unique_ptr swap is atomic enough for our
        // single-threaded startup invocation. NodeContext::WireForkStaging is
        // called from the main thread before any block-receive thread starts,
        // so no concurrent chain_selector access is possible during the swap.
        chain_selector.reset();
        chain_selector = std::make_unique<::dilithion::consensus::port::ChainSelectorAdapter>(
            *chainstate,
            &ForkManager::GetInstance(),
            blockchain_db);
        LogPrintf(ALL, INFO, "Phase 11 A1: chain selector adapter re-wired with fork-staging dispatch");
        return true;
    } catch (const std::exception& e) {
        LogPrintf(ALL, ERROR, "WireForkStaging failed: %s", e.what());
        return false;
    }
}

namespace {
#ifdef DILITHION_SHUTDOWN_STEP_SEAM
// TEST BUILDS ONLY: see shutdown_test::SetStopStepSeam() in node_context.h.
std::atomic<shutdown_test::StopStepSeam> g_stop_step_seam{nullptr};
#endif

// One StopProducers() step: never lets an exception escape (the guards run
// during stack unwinding) and never lets one failed step skip the rest.
// Returns false if the step threw -- the producer may still be running, and
// that must reach the caller (E5): a swallowed failure used to be treated as
// a completed join, and the detach and the frees below it went ahead.
template <typename F>
bool StopStep(const char* what, bool stage, F&& step) noexcept {
    try {
        // E1: on an unwind the step is a named stage under the watchdog, so a
        // join that hangs is reported by name when the deadline fires.
        if (stage) Dilithion::ShutdownProgress::Stage(what);
#ifdef DILITHION_SHUTDOWN_STEP_SEAM
        if (shutdown_test::StopStepSeam seam = g_stop_step_seam.load()) seam(what);
#endif
        step();
        return true;
    } catch (const std::exception& e) {
        try { LogPrintf(ALL, ERROR, "StopProducers: stopping %s threw: %s", what, e.what()); } catch (...) {}
    } catch (...) {
        try { LogPrintf(ALL, ERROR, "StopProducers: stopping %s threw a non-std exception", what); } catch (...) {}
    }
    return false;
}
}  // namespace

#ifdef DILITHION_SHUTDOWN_STEP_SEAM
namespace shutdown_test {
void SetStopStepSeam(StopStepSeam seam) { g_stop_step_seam.store(seam); }
}  // namespace shutdown_test
#endif

void NodeContext::AdoptNodeMainShutdownPolicy(int shutdown_timeout_seconds,
                                              LegacyDetachFn legacy_detach_fn) noexcept {
    // A negative --shutdowntimeout is "no deadline" to ArmWatchdog() too; map
    // it to 0 so it can never collide with kNoUnwindWatchdog ("never arm").
    unwind_watchdog_timeout.store(shutdown_timeout_seconds < 0 ? 0 : shutdown_timeout_seconds);
    exit_on_unconfirmed_stop.store(true);
    legacy_detach.store(legacy_detach_fn);
}

bool NodeContext::StopProducers() noexcept {
    // E1. On an early return or an exception this is the FIRST shutdown step
    // reached (every NodeQuiesceGuard is declared after the main's
    // NodeContextShutdownGuard, so it runs before it), and its joins --
    // CConnman's threads, the validation queue (its watchdog stops on a 5 s poll), the mempool
    // expiry thread -- used to run with no deadline and no stage name. Take
    // the watchdog here. ArmWatchdog() returns false on the normal path (the
    // main armed it at the top of its shutdown sequence), so this is a no-op
    // there; and it is never called at all unless a node main adopted its
    // policy (unit tests must not arm a process-killing thread).
    bool stage_steps = false;
    const int unwind_timeout = unwind_watchdog_timeout.load();
    if (unwind_timeout != kNoUnwindWatchdog) {
        try {
            if (Dilithion::ShutdownProgress::ArmWatchdog(unwind_timeout)) {
                unwind_owns_shutdown.store(true);
                Dilithion::ShutdownProgress::Stage("StopProducers (early-return / unwind path)");
            }
        } catch (...) {
            // std::thread construction failed: no deadline, but carry on
            // stopping -- a missing bound must not become a skipped join.
        }
        stage_steps = unwind_owns_shutdown.load() && !unwind_steps_staged.exchange(true);
    }

    bool all = true;
    // 1. Work CREATORS. Each one can submit a block (ActivateBestChain) or
    //    otherwise drive ConnectTip, or run code that reads what
    //    QuiesceAndDetach() detaches. The registration worker holds a CWallet&
    //    into main's `wallet` local and used to run until STATIC destruction,
    //    i.e. after that local was destroyed.
    all &= StopStep("MIK registration worker", stage_steps, [] {
        if (CRegistrationManager* rm = GetRegistrationManager()) rm->Shutdown();
    });
    all &= StopStep("VDF miner", stage_steps, [this] { if (vdf_miner) vdf_miner->Stop(); });
    all &= StopStep("RandomX miner", stage_steps, [this] { if (miner) miner->StopMining(); });
    // RPC and HTTP BEFORE CConnman (Bitcoin Core's order): an RPC handler
    // resolves and dereferences CNode* (getpeerinfo's and getpeertrust's pnode->fInbound), and an
    // RPC can also drive the net layer (addnode, disconnectnode).
    all &= StopStep("RPC server", stage_steps, [this] { if (rpc_server) rpc_server->Stop(); });
    all &= StopStep("HTTP API server", stage_steps, [this] { if (http_server) http_server->Stop(); });
    // The net THREADS only. CConnman::Stop() would also FREE every CNode,
    // and the async broadcaster (below), the headers-manager threads (below)
    // and a node main's P2P maintenance thread (joined by the main, possibly
    // AFTER this on an unwind) all hold raw CNode*. The free is
    // CConnman::StopNodes(), after all of them.
    all &= StopStep("CConnman net threads", stage_steps, [this] {
        if (connman) connman->StopThreads();
    });
    // 2. The queue that DRAINS them. Its worker reads sync_coordinator,
    //    orphan_manager, peer_manager and headers_manager OUTSIDE cs_main
    //    after ActivateBestChain returns, so the join -- not the lock -- is
    //    what excludes it.
    all &= StopStep("block validation queue", stage_steps, [this] {
        if (validation_queue) validation_queue->Stop();
    });
    // 3. Threads that only react: they read sync_coordinator (headers
    //    threads), connman and CNode* (broadcaster, headers threads) and
    //    g_fee_estimator (the mempool expiration thread snapshots it without
    //    a lock).
    all &= StopStep("headers-manager threads", stage_steps, [this] {
        if (headers_manager) headers_manager->StopValidationThread();
    });
    all &= StopStep("async broadcaster", stage_steps, [this] {
        if (async_broadcaster) async_broadcaster->Stop();
    });
    all &= StopStep("mempool expiration thread", stage_steps, [] {
        if (CTxMemPool* mp = g_mempool.load()) mp->StopExpirationThread();
    });
    if (stage_steps) {
        try {
            Dilithion::ShutdownProgress::Stage("quiesce guards + main-scope locals (early-return / unwind path)");
        } catch (...) {}
    }

    if (!all) {
        // E5. A step threw, so its producer may still be running. Nothing a
        // producer reads may be detached or freed after this -- and in a node
        // main the try-scope locals WOULD be destroyed by the unwind (or the
        // normal path would free them), so the only outcome that never frees
        // under a live thread is to leak everything and end the process here.
        try {
            LogPrintf(ALL, ERROR, "StopProducers: a producer could NOT be confirmed stopped (see the "
                      "error above); detaching and freeing NOTHING it reads");
            std::cerr << "\n[Shutdown] ================ PRODUCER STOP UNCONFIRMED ================"
                      << "\n[Shutdown] A producer thread could not be confirmed stopped (logged above)."
                      << "\n[Shutdown] Freeing what it reads could corrupt state, so nothing is freed."
                      << std::endl;
        } catch (...) {}
        if (exit_on_unconfirmed_stop.load()) {
            try {
                std::cerr << "[Shutdown] Exiting WITHOUT teardown, code "
                          << Dilithion::ShutdownProgress::kExitProducerStopUnconfirmed
                          << ". Committed LevelDB batches are durable; this is a BUG --"
                          << "\n[Shutdown] please report it with this log."
                          << "\n[Shutdown] ======================================================" << std::endl;
                std::cerr.flush();
                std::cout.flush();
            } catch (...) {}
            std::_Exit(Dilithion::ShutdownProgress::kExitProducerStopUnconfirmed);
        }
    }
    return all;
}

bool NodeContext::QuiesceAndDetach(unsigned fields) noexcept {
    // FIRST, unconditionally: no caller can detach under a live producer --
    // and if a producer could not be confirmed stopped, detach NOTHING (E5).
    if (!StopProducers()) {
        try {
            LogPrintf(ALL, ERROR, "QuiesceAndDetach: producers not confirmed stopped; detached nothing (fields 0x%x)",
                      fields);
        } catch (...) {}
        return false;
    }

    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync_owned;
    const LegacyDetachFn legacy = legacy_detach.load();
    auto detach = [&]() {
        if (fields & DETACH_COOLDOWN_TRACKER)  cooldown_tracker = nullptr;
        if (fields & DETACH_VDF_MINER)         vdf_miner = nullptr;
        if (fields & DETACH_PEER_MIK_TRACKER)  peer_mik_tracker = nullptr;
        if (fields & DETACH_IBD_COORDINATOR) {
            ibd_coordinator = nullptr;
            sync_owned = std::move(sync_coordinator);
        }
        if (fields & DETACH_MINER)             miner = nullptr;
        if (fields & DETACH_RPC_SERVER)        rpc_server = nullptr;
        if (fields & DETACH_HTTP_SERVER)       http_server = nullptr;
        if (fields & DETACH_ASYNC_BROADCASTER) async_broadcaster = nullptr;
        if (fields & DETACH_FEE_ESTIMATOR)     g_fee_estimator = nullptr;
        if (fields & DETACH_WALLET)            wallet = nullptr;
        if (fields & DETACH_MESSAGE_PROCESSOR) {
            message_processor = nullptr;
            g_message_processor.store(nullptr);
        }
        // E6: the main's legacy copies of the same locals (g_node_state.*,
        // g_async_broadcaster), in the same critical section, so none of them
        // outlives its local either.
        if (legacy) legacy(fields);
    };
    // Under cs_main: ConnectTip gates the VDF cooldown CONSENSUS check on
    // `cooldown_tracker != nullptr` and then dereferences it, and the chain
    // callbacks check-then-dereference cooldown_tracker, ibd_coordinator and
    // g_fee_estimator -- all with cs_main held. Holding it here means such a
    // reader either finished before the detach or reads null from its gate
    // onward. (With the producers joined above no such reader should exist;
    // the lock is what makes that true for a caller we have not thought of.)
    CChainState& lock_target = chainstate ? *chainstate : g_chainstate;
    try {
        CChainState::MainLockGuard lock(lock_target);
        detach();
    } catch (...) {
        // Locking a std::recursive_mutex throws only on a system error. Every
        // producer is already joined above, so detaching without the lock
        // still leaves no known reader; do not leave the pointers dangling.
        LogPrintf(ALL, ERROR, "QuiesceAndDetach: cs_main unavailable; detaching after the producer joins only");
        try { detach(); } catch (...) {}
    }
    // ~CIbdCoordinatorAdapter runs OUTSIDE cs_main.
    try { sync_owned.reset(); } catch (...) {}
    return true;
}

NodeQuiesceGuard::~NodeQuiesceGuard() {
    g_node_context.QuiesceAndDetach(m_fields);
}

void NodeContext::Shutdown() {
    LogPrintf(ALL, INFO, "Shutting down NodeContext...");

    // v4.6.0 lane E: stop and join EVERY producer, then detach every pointer
    // they read, before anything below frees an object. This used to null
    // async_broadcaster and destroy connman while the validation-queue worker
    // was still running, and reset orphan_manager / block_fetcher /
    // block_tracker before the headers-manager threads were joined.
    // E5: if a producer could not be confirmed stopped, free NOTHING (leak).
    if (!QuiesceAndDetach(DETACH_ALL)) {
        LogPrintf(ALL, ERROR, "NodeContext::Shutdown: producers not confirmed stopped; "
                  "leaking every NodeContext resource rather than freeing it under a live thread");
        return;
    }

    // Stop services first
    running = false;

    // Phase 2: Stop CConnman. Its threads are already joined by the quiesce;
    // this is where the CNodes are FREED (CConnman::StopNodes() inside Stop()),
    // after every CNode* holder StopProducers() reaches -- the RPC workers, the
    // async broadcaster, the headers-manager threads -- is stopped. On an
    // unwind a node main's P2P maintenance thread is joined before this too:
    // its joiner is declared after the main's NodeContextShutdownGuard.
    // Forget the peer manager's node index before the nodes are freed, so
    // CPeerManager::GetNode cannot pin one StopNodes is about to free (port-review F-1).
    if (peer_manager) {
        peer_manager->DetachAllNodes();
    }
    if (connman) {
        connman->Stop();
        connman.reset();
    }

    if (message_processor) {
        message_processor = nullptr;
    }

    // Phase 2: Stop validation queue before IBD managers
    if (validation_queue) {
        validation_queue->Stop();
        // PR #129: clear the provider (captures a raw queue pointer) BEFORE the
        // queue is destroyed, so the callback can never outlive the queue.
        g_chainstate.RegisterPendingBlockHashProvider(nullptr);
        validation_queue.reset();
    }

    // Reset IBD managers (unique_ptr will handle cleanup)
    block_tracker.reset();  // IBD Redesign
    block_fetcher.reset();
    orphan_manager.reset();

    // BUG #125: Stop validation thread before destroying headers_manager
    if (headers_manager) {
        headers_manager->StopValidationThread();
    }
    headers_manager.reset();

    // Reset peer manager (unique_ptr will handle cleanup)
    peer_manager.reset();

    // Phase 2: Reset verification manager before trust/registry
    verification_manager.reset();

    // Digital DNA: Reset trust manager (caller saves before Shutdown)
    trust_manager.reset();
    if (dna_registry) {
        dna_registry->Close();
        dna_registry.reset();
    }
    SetDNACollector(nullptr);

    // Phase 5: reset chain selector BEFORE clearing chainstate (adapter
    // holds a non-owning reference into chainstate).
    chain_selector.reset();

    // Clear pointers
    chainstate = nullptr;
    rpc_server = nullptr;
    miner = nullptr;
    wallet = nullptr;
    p2p_socket = nullptr;
    http_server = nullptr;

    LogPrintf(ALL, INFO, "NodeContext shutdown complete");
}

void NodeContext::Reset() {
    // v4.6.0 lane E: stop every producer BEFORE freeing what it reads. This
    // freed peer_manager and connman before the validation queue was stopped,
    // and the queue worker reads peer_manager. Test-only caller; same shape as
    // Shutdown() had, so it gets the same fix.
    // E5: if a producer could not be confirmed stopped, free NOTHING (leak).
    if (!StopProducers()) {
        LogPrintf(ALL, ERROR, "NodeContext::Reset: producers not confirmed stopped; leaking rather than freeing");
        return;
    }

    // Phase 5: reset selector BEFORE clearing chainstate.
    chain_selector.reset();
    chainstate = nullptr;
    peer_manager.reset();
    connman.reset();  // Phase 2: Reset CConnman
    message_processor = nullptr;

    // STOP THE QUEUE BEFORE THE
    // SUBSYSTEMS ITS WORKER USES.
    //
    // The Stop() below was already hoisted above the provider deregistration in
    // an earlier revision; it was still BELOW headers_manager / orphan_manager /
    // block_fetcher / block_tracker, and ProcessBlock reads
    // g_node_context.orphan_manager (among others) while running. So a live
    // Reset() could free a subsystem out from under the worker mid-block — a
    // second instance of the same shape, one line further up, found only because
    // someone re-read the whole function instead of the changed line.
    //
    // Shutdown() stops the queue before touching the IBD managers. Reset() now
    // matches it. Test-only caller today, so this is latent rather than live,
    // which is exactly why it is worth fixing now: nothing would have caught it.
    if (validation_queue) {
        validation_queue->Stop();
    }

    headers_manager.reset();
    orphan_manager.reset();
    block_fetcher.reset();
    block_tracker.reset();  // IBD Redesign
    // STOP THE WORKER BEFORE
    // DEREGISTERING ITS PIN.
    //
    // This used to clear the provider first and then reset the queue, relying on
    // the destructor's Stop() to join the worker. That leaves a window in which
    // the worker is still inside ProcessBlock — cs_main released across ops, the
    // in-flight block reachable by eviction — while its ONLY eviction pin has
    // already been torn down. The block and its parent become evictable at the
    // exact moment the code is about to resolve and use them.
    //
    // Shutdown() already had the correct order (Stop, then clear, then reset).
    // Reset() did not. One fix, applied at one of two sibling teardown paths —
    // so the order here is now identical to Shutdown()'s, deliberately.
    //
    // Stop() joins the worker thread, so once it returns nothing is in flight and
    // removing the provider cannot strand anybody.
    if (validation_queue) {
        validation_queue->Stop();  // idempotent; already stopped above in round-3 order
    }
    g_chainstate.RegisterPendingBlockHashProvider(nullptr);
    validation_queue.reset();  // Phase 2: Reset validation queue
    dna_registry.reset();  // Digital DNA
    trust_manager.reset();
    verification_manager.reset();  // Phase 2
    SetDNACollector(nullptr);
    async_broadcaster = nullptr;
    rpc_server = nullptr;
    miner = nullptr;
    wallet = nullptr;
    p2p_socket = nullptr;
    http_server = nullptr;
    running = false;
    new_block_found = false;
    mining_enabled = false;
}

void NodeContext::InstallProjectionCheckerForTest()
{
    if (!CPeerDownloadClock::TestSeamAllow("NodeContext::InstallProjectionCheckerForTest") || !download_clock) return;
    download_clock->SetProjectionCheckerForTest([this](const CPeerDownloadClock& clk) -> std::string {
        const auto v = clk.CheckerViewLocked();
        if (v.tracker_held && block_tracker) {
            std::string bad = block_tracker->ProjectionDisagreementLocked(v);
            if (!bad.empty()) return bad;
        }
        if (v.cmpct_held) {
            std::set<std::pair<int, uint256>> marks, tombs;
            for (const auto& kv : cmpct_in_flight) {
                const uint256 h = uint256S(kv.first);
                for (const auto& e : kv.second) {
                    if (e.state == CmpctInFlight::State::REJECTED) tombs.insert({e.peer_id, h});
                    else marks.insert({e.peer_id, h});
                }
            }
            if (marks != v.marks) return "compact-block marks disagree with the clock's mark slots";
            if (tombs != v.tombs) return "compact-block tombstones disagree with the clock's tombstone slots";
        }
        return std::string();
    });
}
