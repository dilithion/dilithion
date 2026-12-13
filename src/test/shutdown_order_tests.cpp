// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

// v4.6.0 lane E -- SHUTDOWN ORDERING arms.
//
// The rule both node mains now follow: stop every PRODUCER (a thread that can
// run validation, network, mining or RPC code) BEFORE nulling or freeing
// anything it reads, and detach consensus-read pointers under cs_main. The
// order lives in NodeContext::StopProducers() / QuiesceAndDetach(), the
// scope-exit NodeQuiesceGuard and NodeContext::Shutdown(); these cases pin
// each of them. scripts/check_shutdown_order.sh pins that the mains call them
// in the right places -- a unit test of a helper proves the helper, not that
// a main uses it.
//
//   E1  quiesce_detach_waits_out_a_connect_between_gate_and_dereference
//       ConnectTip gates the VDF cooldown consensus check on
//       `g_node_context.cooldown_tracker != nullptr` and then dereferences it,
//       with cs_main held. The mains used to null it without cs_main, before
//       the validation queue stopped. A reader parked between gate and
//       dereference, holding cs_main, must see the SAME tracker at the
//       dereference, and the detach must not complete until it lets go.
//   E2/E3  quiesce_joins_the_validation_queue_before_detaching
//       The queue worker reads sync_coordinator OUTSIDE cs_main after every
//       connect, so only the join excludes it. The detached coordinator must
//       be destroyed with the queue already stopped. (g_fee_estimator goes
//       through the same StopProducers-then-detach code; the E1 case pins its
//       lock half.)
//   E4  guard_stops_producers_before_its_local_dies_on_an_exception
//       A local declared BEFORE a NodeQuiesceGuard (the mains' `wallet`,
//       whose [&wallet] chain callbacks the queue fires) is destroyed on an
//       exception only after every producer is joined -- and the guard
//       detaches ONLY its own field.
//   Shutdown  node_context_shutdown_quiesces_before_it_frees
//       NodeContext::Shutdown() used to destroy connman before stopping the
//       queue; it now begins with QuiesceAndDetach(DETACH_ALL).
//   Reset  node_context_reset_stops_producers_before_it_frees
//       NodeContext::Reset() (test-only caller) freed chain_selector and
//       peer_manager before stopping the queue; it now begins with
//       StopProducers().
//
// Lane E fold (round 1):
//   E4  stop_producers_runs_every_step_in_order
//       The arms above pinned only the queue step: deleting the CConnman /
//       RPC / HTTP steps, deleting the mempool-expiry step, or moving the
//       queue ahead of the creators all passed. The step SET and ORDER are now
//       recorded through the test-only step seam and compared exactly.
//   E2  stop_producers_stops_the_producers_but_frees_no_cnode
//       StopProducers() used to call CConnman::Stop(), which FREES every
//       CNode, while the async broadcaster, the headers threads and a main's
//       P2P maintenance thread -- all raw-CNode* holders -- could still run.
//   E2  unwind_by_{early_return,exception}_frees_cnodes_only_after_every_holder
//       A node main's unwind layout, modelled: NodeContextShutdownGuard
//       first, then the CNode* holders it owns, then a NodeQuiesceGuard. The
//       CNode must survive until every holder is gone, on both kinds of exit.
//   E1  unwind_arms_the_watchdog_before_the_first_join (+ the normal-path
//       and no-policy controls): the unwind path's joins ran with no deadline.
//   E5  a_failed_stop_detaches_nothing_and_frees_nothing: a stop that threw
//       was treated as a completed join, and the detach/frees went ahead.
//   E6  detach_also_clears_the_mains_legacy_copies
//
// Every case saves and restores every g_node_context field it can touch, so
// the aggregate binary's other suites see the context they left.

#include <boost/test/unit_test.hpp>
#include <test/slot_clock_violation_fixture.h>

#include <core/node_context.h>
#include <consensus/chain.h>
#include <consensus/ichain_selector.h>
// Complete types for the unique_ptr members ContextFieldsGuard saves.
#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/connman.h>
#include <net/headers_manager.h>
#include <net/net.h>
#include <net/orphan_manager.h>
#include <net/peers.h>
#include <net/port/sync_coordinator.h>
#include <net/async_broadcaster.h>
#include <net/protocol.h>
#include <net/sock.h>
#include <node/block_validation_queue.h>
#include <node/blockchain_storage.h>
#include <policy/fees.h>
#include <util/shutdown_progress.h>
#include <vdf/cooldown_tracker.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

// Save every g_node_context field QuiesceAndDetach() / Shutdown() can write or
// dereference, clear it, and put it all back afterwards.
struct ContextFieldsGuard {
    CChainState* chainstate;
    CCooldownTracker* cooldown_tracker;
    CVDFMiner* vdf_miner;
    CPeerMIKTracker* peer_mik_tracker;
    CIbdCoordinator* ibd_coordinator;
    CMiningController* miner;
    CRPCServer* rpc_server;
    CHttpServer* http_server;
    CAsyncBroadcaster* async_broadcaster;
    CWallet* wallet;
    CNetMessageProcessor* message_processor;
    CSocket* p2p_socket;
    CBlockchainDB* blockchain_db;
    policy::fee_estimator::CBlockPolicyEstimator* fee_estimator;
    CNetMessageProcessor* global_message_processor;
    CTxMemPool* global_mempool;
    bool running;
    std::unique_ptr<dilithion::consensus::IChainSelector> chain_selector;
    std::unique_ptr<CPeerManager> peer_manager;
    std::unique_ptr<CConnman> connman;
    std::unique_ptr<CHeadersManager> headers_manager;
    std::unique_ptr<COrphanManager> orphan_manager;
    std::unique_ptr<CBlockFetcher> block_fetcher;
    std::unique_ptr<CBlockValidationQueue> validation_queue;
    std::unique_ptr<CBlockTracker> block_tracker;
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync_coordinator;
    std::unique_ptr<digital_dna::DNARegistryDB> dna_registry;
    std::unique_ptr<digital_dna::TrustScoreManager> trust_manager;
    std::unique_ptr<digital_dna::verification::VerificationManager> verification_manager;
    std::shared_ptr<digital_dna::DigitalDNACollector> dna_collector;

    ContextFieldsGuard() {
        NodeContext& c = g_node_context;
        chainstate = c.chainstate;               c.chainstate = nullptr;
        cooldown_tracker = c.cooldown_tracker;   c.cooldown_tracker = nullptr;
        vdf_miner = c.vdf_miner;                 c.vdf_miner = nullptr;
        peer_mik_tracker = c.peer_mik_tracker;   c.peer_mik_tracker = nullptr;
        ibd_coordinator = c.ibd_coordinator;     c.ibd_coordinator = nullptr;
        miner = c.miner;                         c.miner = nullptr;
        rpc_server = c.rpc_server;               c.rpc_server = nullptr;
        http_server = c.http_server;             c.http_server = nullptr;
        async_broadcaster = c.async_broadcaster; c.async_broadcaster = nullptr;
        wallet = c.wallet;                       c.wallet = nullptr;
        message_processor = c.message_processor; c.message_processor = nullptr;
        p2p_socket = c.p2p_socket;               c.p2p_socket = nullptr;
        blockchain_db = c.blockchain_db;
        fee_estimator = g_fee_estimator;         g_fee_estimator = nullptr;
        global_message_processor = g_message_processor.exchange(nullptr);
        global_mempool = g_mempool.exchange(nullptr);
        running = c.running.load();
        chain_selector = std::move(c.chain_selector);
        peer_manager = std::move(c.peer_manager);
        connman = std::move(c.connman);
        headers_manager = std::move(c.headers_manager);
        orphan_manager = std::move(c.orphan_manager);
        block_fetcher = std::move(c.block_fetcher);
        validation_queue = std::move(c.validation_queue);
        block_tracker = std::move(c.block_tracker);
        sync_coordinator = std::move(c.sync_coordinator);
        dna_registry = std::move(c.dna_registry);
        trust_manager = std::move(c.trust_manager);
        verification_manager = std::move(c.verification_manager);
        dna_collector = c.GetDNACollector();
    }
    ~ContextFieldsGuard() {
        NodeContext& c = g_node_context;
        c.chainstate = chainstate;
        c.cooldown_tracker = cooldown_tracker;
        c.vdf_miner = vdf_miner;
        c.peer_mik_tracker = peer_mik_tracker;
        c.ibd_coordinator = ibd_coordinator;
        c.miner = miner;
        c.rpc_server = rpc_server;
        c.http_server = http_server;
        c.async_broadcaster = async_broadcaster;
        c.wallet = wallet;
        c.message_processor = message_processor;
        c.p2p_socket = p2p_socket;
        c.blockchain_db = blockchain_db;
        g_fee_estimator = fee_estimator;
        g_message_processor.store(global_message_processor);
        g_mempool.store(global_mempool);
        c.running.store(running);
        c.chain_selector = std::move(chain_selector);
        c.peer_manager = std::move(peer_manager);
        c.connman = std::move(connman);
        c.headers_manager = std::move(headers_manager);
        c.orphan_manager = std::move(orphan_manager);
        c.block_fetcher = std::move(block_fetcher);
        c.validation_queue = std::move(validation_queue);
        c.block_tracker = std::move(block_tracker);
        c.sync_coordinator = std::move(sync_coordinator);
        c.dna_registry = std::move(dna_registry);
        c.trust_manager = std::move(trust_manager);
        c.verification_manager = std::move(verification_manager);
        c.SetDNACollector(dna_collector);
    }
};

// What the detached sync coordinator saw at the moment it was destroyed.
struct DetachRecord {
    std::atomic<bool> destroyed{false};
    std::atomic<bool> queue_present{false};
    std::atomic<bool> queue_running{false};
    std::atomic<bool> connman_present{false};
};

class RecordingSyncCoordinator : public dilithion::net::port::ISyncCoordinator {
public:
    explicit RecordingSyncCoordinator(std::shared_ptr<DetachRecord> r) : m_r(std::move(r)) {}
    ~RecordingSyncCoordinator() override {
        CBlockValidationQueue* q = g_node_context.validation_queue.get();
        m_r->queue_present.store(q != nullptr);
        m_r->queue_running.store(q != nullptr && q->IsRunning());
        m_r->connman_present.store(g_node_context.connman != nullptr);
        m_r->destroyed.store(true);
    }
    bool IsInitialBlockDownload() const override { return false; }
    bool IsSynced() const override { return true; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
private:
    std::shared_ptr<DetachRecord> m_r;
};

// A chain selector that records whether the queue was still running when it
// was destroyed -- the first thing NodeContext::Reset() frees.
class RecordingChainSelector : public dilithion::consensus::IChainSelector {
public:
    explicit RecordingChainSelector(std::shared_ptr<DetachRecord> r) : m_r(std::move(r)) {}
    ~RecordingChainSelector() override {
        CBlockValidationQueue* q = g_node_context.validation_queue.get();
        m_r->queue_present.store(q != nullptr);
        m_r->queue_running.store(q != nullptr && q->IsRunning());
        m_r->destroyed.store(true);
    }
    bool ProcessNewBlock(std::shared_ptr<const CBlock>, bool, bool*) override { return false; }
    bool ProcessNewHeader(const CBlockHeader&) override { return false; }
    CBlockIndex* GetActiveTip() const override { return nullptr; }
    int GetActiveHeight() const override { return -1; }
    uint256 GetActiveTipHash() const override { return uint256(); }
    std::vector<dilithion::consensus::ChainTipInfo> GetChainTips() const override { return {}; }
    CBlockIndex* FindMostWorkChain() const override { return nullptr; }
    CBlockIndex* LookupBlockIndex(const uint256&) const override { return nullptr; }
    bool InvalidateBlock(const uint256&) override { return false; }
    bool ReconsiderBlock(const uint256&) override { return false; }
    bool IsInitialBlockDownload() const override { return false; }
private:
    std::shared_ptr<DetachRecord> m_r;
};

// A started block validation queue over a caller-owned chainstate + DB, as the
// mains wire it (provider registered before Start()).
std::unique_ptr<CBlockValidationQueue> StartedQueue(CChainState& cs, CBlockchainDB& db) {
    auto q = std::make_unique<CBlockValidationQueue>(cs, db);
    CBlockValidationQueue* vq = q.get();
    cs.RegisterPendingBlockHashProvider(
        [vq]() -> std::set<uint256> { return vq->GetPendingBlockHashes(); });
    BOOST_REQUIRE_MESSAGE(q->Start(), "PRECONDITION: the validation queue did not start");
    BOOST_REQUIRE(q->IsRunning());
    return q;
}

// Tear a queue installed in g_node_context down the way Shutdown() does.
void DropQueue(CChainState& cs) {
    if (g_node_context.validation_queue) g_node_context.validation_queue->Stop();
    cs.RegisterPendingBlockHashProvider(nullptr);
    g_node_context.validation_queue.reset();
}

// ---- lane E fold helpers --------------------------------------------------

// StopProducers()' steps, in the one order they must run (E4). The names are
// the seam's: node_context.cpp passes each step's name to it.
const std::vector<std::string> kStopSteps = {
    "MIK registration worker",
    "VDF miner",
    "RandomX miner",
    "RPC server",
    "HTTP API server",
    "CConnman net threads",
    "block validation queue",
    "headers-manager threads",
    "async broadcaster",
    "mempool expiration thread",
};

// What the step seam saw at each step.
struct StepSeen {
    std::string name;
    bool watchdog_armed;   // ShutdownProgress::Armed() when the step began
    bool staged;           // the current ShutdownProgress stage IS this step
};

std::mutex g_seen_mu;
std::vector<StepSeen> g_seen;
const char* g_fail_step = nullptr;   // the step whose stop "throws" (E5)

void RecordingSeam(const char* step) {
    {
        std::lock_guard<std::mutex> lk(g_seen_mu);
        g_seen.push_back({step,
                          Dilithion::ShutdownProgress::Armed().load(),
                          Dilithion::ShutdownProgress::CurrentStage().load() == step});
    }
    if (g_fail_step && std::strcmp(step, g_fail_step) == 0) {
        throw std::runtime_error("injected: this producer's stop/join failed");
    }
}

// Installs the recording seam (optionally failing one step) for its scope.
struct SeamGuard {
    explicit SeamGuard(const char* fail_step = nullptr) {
        {
            std::lock_guard<std::mutex> lk(g_seen_mu);
            g_seen.clear();
        }
        g_fail_step = fail_step;
        shutdown_test::SetStopStepSeam(&RecordingSeam);
    }
    ~SeamGuard() {
        shutdown_test::SetStopStepSeam(nullptr);
        g_fail_step = nullptr;
    }
    std::vector<StepSeen> Seen() const {
        std::lock_guard<std::mutex> lk(g_seen_mu);
        return g_seen;
    }
    std::vector<std::string> Names() const {
        std::vector<std::string> out;
        for (const StepSeen& s : Seen()) out.push_back(s.name);
        return out;
    }
};

// Saves the node-main policy fields and the process-wide ShutdownProgress
// state, starts the case from "no policy, nothing armed", and restores both.
struct PolicyGuard {
    int timeout;
    bool exit_on_fail;
    NodeContext::LegacyDetachFn legacy;
    bool owns;
    bool staged;
    bool armed;
    bool disarmed;
    const char* stage;
    long long stage_started;
    PolicyGuard() {
        NodeContext& c = g_node_context;
        timeout = c.unwind_watchdog_timeout.exchange(NodeContext::kNoUnwindWatchdog);
        exit_on_fail = c.exit_on_unconfirmed_stop.exchange(false);
        legacy = c.legacy_detach.exchange(nullptr);
        owns = c.unwind_owns_shutdown.exchange(false);
        staged = c.unwind_steps_staged.exchange(false);
        armed = Dilithion::ShutdownProgress::Armed().exchange(false);
        disarmed = Dilithion::ShutdownProgress::Disarmed().exchange(false);
        stage = Dilithion::ShutdownProgress::CurrentStage().load();
        stage_started = Dilithion::ShutdownProgress::StageStartedAtMs().exchange(0);
    }
    ~PolicyGuard() {
        NodeContext& c = g_node_context;
        c.unwind_watchdog_timeout.store(timeout);
        c.exit_on_unconfirmed_stop.store(exit_on_fail);
        c.legacy_detach.store(legacy);
        c.unwind_owns_shutdown.store(owns);
        c.unwind_steps_staged.store(staged);
        Dilithion::ShutdownProgress::Armed().store(armed);
        Dilithion::ShutdownProgress::Disarmed().store(disarmed);
        Dilithion::ShutdownProgress::CurrentStage().store(stage);
        Dilithion::ShutdownProgress::StageStartedAtMs().store(stage_started);
    }
};

// A TCP listener on 127.0.0.1:<ephemeral>, so CConnman::ConnectNode() has a
// real peer to connect to. Nothing accepts; the kernel completes the
// handshake, so the CNode stays in m_nodes for the life of the case.
struct LoopbackListener {
    socket_t fd;
    uint16_t port = 0;
#ifdef _WIN32
    bool wsa = false;
#endif
    LoopbackListener() {
#ifdef _WIN32
        WSADATA wsa_data;
        wsa = (WSAStartup(MAKEWORD(2, 2), &wsa_data) == 0);
#endif
        fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (!CSock::IsValid(fd)) return;
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(fd, 8) != 0) {
            CSock::Close(fd);
            return;
        }
        socklen_t len = sizeof(a);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
            CSock::Close(fd);
            return;
        }
        port = ntohs(a.sin_port);
    }
    ~LoopbackListener() {
        if (CSock::IsValid(fd)) CSock::Close(fd);
#ifdef _WIN32
        if (wsa) WSACleanup();
#endif
    }
    bool ok() const { return CSock::IsValid(fd) && port != 0; }
};

// An outbound CNode on an UNSTARTED connman (no threads, so nothing reaps it;
// DispatchPeerConnected tolerates the null peer manager).
CNodeRef AddOutboundNode(CConnman& connman, uint16_t port) {
    NetProtocol::CAddress addr;
    addr.services = NetProtocol::NODE_NETWORK;
    addr.SetIPv4(0x7F000001);   // 127.0.0.1
    addr.port = port;
    return connman.ConnectNode(addr);
}

std::atomic<int> g_legacy_calls{0};
std::atomic<unsigned> g_legacy_last_fields{0};
void RecordLegacyDetach(unsigned fields) noexcept {
    g_legacy_last_fields.store(fields);
    g_legacy_calls.fetch_add(1);
}

// What a modelled node main saw while it unwound (E2).
struct UnwindObservation {
    size_t nodes_while_maint_alive = 99;   // read by the maint joiner, before its join
    size_t nodes_after_broadcaster = 99;   // read just after the broadcaster local died
    size_t nodes_before_free = 99;         // read by the shutdown guard, before Shutdown()
    bool maint_joined = false;
    bool broadcaster_gone = false;
    bool holders_gone_before_free = false;
    bool connman_freed = false;
    bool broadcaster_detached_by_guard = false;
};

// A node main's try-scope, reduced to what orders the CNode free on an early
// exit: NodeContextShutdownGuard FIRST (it runs g_node_context.Shutdown(),
// the CNode free); the CNode* holders the main owns -- a P2P-maintenance-like
// thread that keeps calling GetNodes() plus its joiner, and the async
// broadcaster -- AFTER it; a NodeQuiesceGuard after them, whose
// StopProducers() therefore runs FIRST. scripts/check_shutdown_order.sh
// pins that both real mains declare these in this order.
int ModelMainUnwind(bool by_exception, UnwindObservation& o) {
    struct ShutdownGuard {
        UnwindObservation& o;
        ~ShutdownGuard() {
            o.holders_gone_before_free = o.maint_joined && o.broadcaster_gone;
            o.nodes_before_free = g_node_context.connman ? g_node_context.connman->GetNodeCount() : 0;
            g_node_context.Shutdown();
            o.connman_freed = (g_node_context.connman == nullptr);
        }
    } node_context_shutdown_guard{o};

    std::atomic<bool> maint_run{true};
    std::thread maint([&maint_run] {
        while (maint_run.load()) {
            // A holder: it takes CNode* the way the maintenance thread does
            // (it does not dereference them, so a mutant cannot crash the run).
            (void)g_node_context.connman->GetNodes();
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });
    struct MaintJoiner {
        std::thread& t;
        std::atomic<bool>& run;
        UnwindObservation& o;
        ~MaintJoiner() {
            o.nodes_while_maint_alive = g_node_context.connman ? g_node_context.connman->GetNodeCount() : 0;
            run.store(false);
            if (t.joinable()) t.join();
            o.maint_joined = true;
        }
    } p2p_maint_joiner{maint, maint_run, o};

    struct AfterBroadcaster {
        UnwindObservation& o;
        ~AfterBroadcaster() {
            o.nodes_after_broadcaster = g_node_context.connman ? g_node_context.connman->GetNodeCount() : 0;
            o.broadcaster_gone = true;
        }
    } after_broadcaster{o};
    CAsyncBroadcaster async_broadcaster(g_node_context.connman.get());
    if (!async_broadcaster.Start()) return -1;
    g_node_context.async_broadcaster = &async_broadcaster;
    struct DetachProbe {
        UnwindObservation& o;
        ~DetachProbe() { o.broadcaster_detached_by_guard = (g_node_context.async_broadcaster == nullptr); }
    } detach_probe{o};
    NodeQuiesceGuard quiesce_async_broadcaster{NodeContext::DETACH_ASYNC_BROADCASTER};

    if (by_exception) throw std::runtime_error("unwind: modelled exception out of main's try-scope");
    return 1;   // unwind: modelled early return
}

void CheckUnwindObservation(const UnwindObservation& o) {
    BOOST_CHECK_MESSAGE(o.nodes_while_maint_alive == 1,
        "the CNode was freed while the P2P maintenance thread (a CNode* holder) was still "
        "running -- a NodeQuiesceGuard's StopProducers() frees CNodes (" << o.nodes_while_maint_alive
        << " left)");
    BOOST_CHECK_MESSAGE(o.nodes_after_broadcaster == 1,
        "the CNode was freed while the async broadcaster (a CNode* holder) was still alive ("
        << o.nodes_after_broadcaster << " left)");
    BOOST_CHECK_MESSAGE(o.holders_gone_before_free, "a CNode* holder outlived the CNode free");
    BOOST_CHECK_EQUAL(o.nodes_before_free, 1u);
    BOOST_CHECK_MESSAGE(o.connman_freed, "NodeContext::Shutdown() did not free connman on the unwind");
    BOOST_CHECK_MESSAGE(o.broadcaster_detached_by_guard,
        "the guard did not detach async_broadcaster before its local died");
}

}  // namespace

BOOST_FIXTURE_TEST_SUITE(shutdown_order_tests, SlotClockViolationFixture)

// E1. MUTANT (kill): drop the cs_main hold in QuiesceAndDetach() -- the shape
// the mains had, a bare `g_node_context.cooldown_tracker = nullptr;` -- and the
// detach completes while the reader is parked between gate and dereference, so
// the reader dereferences null (or, in ConnectTip, skips the cooldown check).
BOOST_AUTO_TEST_CASE(quiesce_detach_waits_out_a_connect_between_gate_and_dereference)
{
    ContextFieldsGuard saved;
    CChainState chainstate;
    g_node_context.chainstate = &chainstate;

    CCooldownTracker tracker;
    policy::fee_estimator::CBlockPolicyEstimator estimator;
    auto rec = std::make_shared<DetachRecord>();
    g_node_context.cooldown_tracker = &tracker;
    g_fee_estimator = &estimator;
    g_node_context.sync_coordinator = std::make_unique<RecordingSyncCoordinator>(rec);

    std::mutex m;
    std::condition_variable cv;
    bool at_gate = false;
    bool go = false;
    std::atomic<bool> same_tracker_at_deref{false};
    std::atomic<bool> fee_estimator_at_deref{false};
    std::atomic<bool> sync_at_deref{false};

    std::thread reader([&] {
        // ConnectTip's shape: cs_main held across gate AND dereference.
        CChainState::MainLockGuard lock(chainstate);
        if (g_node_context.cooldown_tracker == nullptr) return;   // the gate
        {
            std::lock_guard<std::mutex> lk(m);
            at_gate = true;
        }
        cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m);
            cv.wait_for(lk, std::chrono::seconds(10), [&] { return go; });
        }
        CCooldownTracker* t = g_node_context.cooldown_tracker;   // the dereference
        same_tracker_at_deref.store(t == &tracker);
        if (t) (void)t->GetActiveWindow();
        fee_estimator_at_deref.store(g_fee_estimator == &estimator);
        sync_at_deref.store(g_node_context.sync_coordinator != nullptr);
    });

    {
        std::unique_lock<std::mutex> lk(m);
        cv.wait_for(lk, std::chrono::seconds(10), [&] { return at_gate; });
    }
    if (!at_gate) {
        { std::lock_guard<std::mutex> lk(m); go = true; }
        cv.notify_all();
        reader.join();
        BOOST_FAIL("PRECONDITION: the reader never reached the gate");
    }

    std::atomic<bool> detached{false};
    std::thread detacher([&] {
        g_node_context.QuiesceAndDetach(NodeContext::DETACH_COOLDOWN_TRACKER |
                                        NodeContext::DETACH_FEE_ESTIMATOR |
                                        NodeContext::DETACH_IBD_COORDINATOR);
        detached.store(true);
    });
    // The detacher is either blocked on cs_main (correct) or already done.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const bool detached_while_reader_held_cs_main = detached.load();

    { std::lock_guard<std::mutex> lk(m); go = true; }
    cv.notify_all();
    reader.join();
    detacher.join();

    BOOST_CHECK_MESSAGE(!detached_while_reader_held_cs_main,
        "QuiesceAndDetach() completed while a connect held cs_main between the "
        "cooldown gate and its dereference -- the detach does not take cs_main");
    BOOST_CHECK_MESSAGE(same_tracker_at_deref.load(),
        "a connect in flight under cs_main saw cooldown_tracker change between its "
        "gate and its dereference (a VDF block would skip the cooldown check or "
        "dereference null)");
    BOOST_CHECK_MESSAGE(fee_estimator_at_deref.load(),
        "g_fee_estimator changed under a chain callback holding cs_main");
    BOOST_CHECK_MESSAGE(sync_at_deref.load(),
        "sync_coordinator changed under a connect holding cs_main");
    // ...and once the reader let go, all three are detached.
    BOOST_CHECK(g_node_context.cooldown_tracker == nullptr);
    BOOST_CHECK(g_fee_estimator == nullptr);
    BOOST_CHECK(g_node_context.sync_coordinator == nullptr);
    BOOST_CHECK(g_node_context.ibd_coordinator == nullptr);
    BOOST_CHECK(rec->destroyed.load());
}

// E2 / E3. MUTANT (kill): detach BEFORE StopProducers() in QuiesceAndDetach()
// -- the mains' old order, sync_coordinator reset in the first shutdown stage
// with the queue stopped only inside NodeContext::Shutdown() -- and the
// coordinator is destroyed while the queue worker is still running.
BOOST_AUTO_TEST_CASE(quiesce_joins_the_validation_queue_before_detaching)
{
    ContextFieldsGuard saved;
    CChainState chainstate;
    CBlockchainDB db;
    g_node_context.chainstate = &chainstate;
    g_node_context.validation_queue = StartedQueue(chainstate, db);

    auto rec = std::make_shared<DetachRecord>();
    g_node_context.sync_coordinator = std::make_unique<RecordingSyncCoordinator>(rec);

    g_node_context.QuiesceAndDetach(NodeContext::DETACH_IBD_COORDINATOR);

    BOOST_REQUIRE_MESSAGE(rec->destroyed.load(), "the sync coordinator was not detached");
    BOOST_REQUIRE_MESSAGE(rec->queue_present.load(),
        "PRECONDITION: the queue was gone before the detach -- the arm cannot discriminate");
    BOOST_CHECK_MESSAGE(!rec->queue_running.load(),
        "sync_coordinator was destroyed while the block validation queue was still "
        "running -- its worker dereferences sync_coordinator outside cs_main after "
        "every connect");
    BOOST_CHECK(!g_node_context.validation_queue->IsRunning());
    DropQueue(chainstate);
}

// E4. MUTANT (kill), two of them: (a) delete the guard -- `probe` is destroyed
// with the queue still running, which is `wallet` dying under the [&wallet]
// chain callbacks; (b) make the guard detach DETACH_ALL -- the wallet pointer
// of the OTHER local goes null while (in a main) the maintenance thread, which
// only its own joiner stops, may still read it.
BOOST_AUTO_TEST_CASE(guard_stops_producers_before_its_local_dies_on_an_exception)
{
    ContextFieldsGuard saved;
    CChainState chainstate;
    CBlockchainDB db;
    g_node_context.chainstate = &chainstate;
    g_node_context.validation_queue = StartedQueue(chainstate, db);

    CCooldownTracker tracker;
    int not_a_wallet = 0;   // never dereferenced: only its address is compared
    CWallet* const sentinel_wallet = reinterpret_cast<CWallet*>(&not_a_wallet);
    g_node_context.wallet = sentinel_wallet;

    std::atomic<bool> queue_running_when_local_died{true};
    struct Probe {   // stands in for a main-local that a producer reads
        std::atomic<bool>& out;
        ~Probe() {
            CBlockValidationQueue* q = g_node_context.validation_queue.get();
            out.store(q != nullptr && q->IsRunning());
        }
    };

    bool threw = false;
    try {
        Probe probe{queue_running_when_local_died};
        g_node_context.cooldown_tracker = &tracker;
        NodeQuiesceGuard quiesce_probe{NodeContext::DETACH_COOLDOWN_TRACKER};
        throw std::runtime_error("unwind");
    } catch (const std::runtime_error&) {
        threw = true;
    }

    BOOST_REQUIRE(threw);
    BOOST_CHECK_MESSAGE(!queue_running_when_local_died.load(),
        "a local declared before a NodeQuiesceGuard was destroyed on an exception "
        "while the block validation queue was still running");
    BOOST_CHECK_MESSAGE(g_node_context.cooldown_tracker == nullptr,
        "the guard did not detach its own field");
    BOOST_CHECK_MESSAGE(g_node_context.wallet == sentinel_wallet,
        "the guard detached a field that is not its own (wallet)");
    g_node_context.wallet = nullptr;
    DropQueue(chainstate);
}

// Shutdown. MUTANTS (kill): (a) remove the QuiesceAndDetach(DETACH_ALL) call
// from NodeContext::Shutdown() -- nothing there detaches sync_coordinator, the
// record is never written; (b) move it below `connman.reset()` -- the detach
// then runs with connman already destroyed, the old order in which the queue
// and the headers threads could still reach a freed connman.
BOOST_AUTO_TEST_CASE(node_context_shutdown_quiesces_before_it_frees)
{
    ContextFieldsGuard saved;
    CChainState chainstate;
    CBlockchainDB db;
    g_node_context.chainstate = &chainstate;
    g_node_context.validation_queue = StartedQueue(chainstate, db);
    g_node_context.connman = std::make_unique<CConnman>();

    auto rec = std::make_shared<DetachRecord>();
    g_node_context.sync_coordinator = std::make_unique<RecordingSyncCoordinator>(rec);

    // Shutdown() clears the queue's provider on g_chainstate, not on this
    // local chainstate; clear this one after it, as DropQueue would.
    g_node_context.Shutdown();
    chainstate.RegisterPendingBlockHashProvider(nullptr);

    BOOST_REQUIRE_MESSAGE(rec->destroyed.load(),
        "NodeContext::Shutdown() did not detach sync_coordinator");
    BOOST_CHECK_MESSAGE(rec->connman_present.load(),
        "NodeContext::Shutdown() detached only after destroying connman -- the "
        "producers are no longer stopped before the first free");
    BOOST_CHECK_MESSAGE(rec->queue_present.load() && !rec->queue_running.load(),
        "NodeContext::Shutdown() detached with the validation queue still running");
    BOOST_CHECK(g_node_context.connman == nullptr);
    BOOST_CHECK(g_node_context.validation_queue == nullptr);
}

// Reset. MUTANT (kill): remove StopProducers() from the top of
// NodeContext::Reset() -- its first free (chain_selector) then runs with the
// queue still running, as peer_manager's did.
BOOST_AUTO_TEST_CASE(node_context_reset_stops_producers_before_it_frees)
{
    ContextFieldsGuard saved;
    CChainState chainstate;
    CBlockchainDB db;
    g_node_context.chainstate = &chainstate;
    g_node_context.validation_queue = StartedQueue(chainstate, db);

    auto rec = std::make_shared<DetachRecord>();
    g_node_context.chain_selector = std::make_unique<RecordingChainSelector>(rec);

    g_node_context.Reset();
    chainstate.RegisterPendingBlockHashProvider(nullptr);

    BOOST_REQUIRE_MESSAGE(rec->destroyed.load(), "NodeContext::Reset() did not free chain_selector");
    BOOST_REQUIRE_MESSAGE(rec->queue_present.load(),
        "PRECONDITION: the queue was gone before Reset() freed chain_selector -- the arm "
        "cannot discriminate");
    BOOST_CHECK_MESSAGE(!rec->queue_running.load(),
        "NodeContext::Reset() freed chain_selector while the block validation queue was "
        "still running");
    BOOST_CHECK(g_node_context.validation_queue == nullptr);
}

// ===========================================================================
// Lane E fold, round 1.
// ===========================================================================

// E4 (verifier F4). MUTANTS (kill): M7 delete the CConnman / RPC / HTTP steps;
// M8 delete the mempool-expiry step; M9 move the queue step ahead of the
// creators; E2's order -- RPC/HTTP after CConnman. Every one changes the
// recorded list. Also the no-policy control: a unit test never arms the watchdog.
BOOST_AUTO_TEST_CASE(stop_producers_runs_every_step_in_order)
{
    ContextFieldsGuard saved;
    PolicyGuard policy;
    SeamGuard seam;

    BOOST_CHECK_MESSAGE(g_node_context.StopProducers(),
        "StopProducers() reported a failed step with every producer absent");

    const std::vector<std::string> names = seam.Names();
    BOOST_CHECK_EQUAL_COLLECTIONS(names.begin(), names.end(), kStopSteps.begin(), kStopSteps.end());

    auto pos = [&names](const char* n) -> long {
        for (size_t i = 0; i < names.size(); ++i) if (names[i] == n) return static_cast<long>(i);
        return -1;
    };
    // The load-bearing relations, named, so a failure says which rule broke.
    BOOST_CHECK_MESSAGE(pos("RPC server") >= 0 && pos("RPC server") < pos("CConnman net threads"),
        "the RPC server is not stopped before CConnman: its handlers hold raw CNode*");
    BOOST_CHECK_MESSAGE(pos("HTTP API server") >= 0 && pos("HTTP API server") < pos("CConnman net threads"),
        "the HTTP server is not stopped before CConnman (Bitcoin Core's order)");
    BOOST_CHECK_MESSAGE(pos("CConnman net threads") >= 0 &&
                        pos("CConnman net threads") < pos("block validation queue"),
        "the queue is joined before the net threads that feed it");
    BOOST_CHECK_MESSAGE(pos("block validation queue") >= 0 &&
                        pos("block validation queue") < pos("async broadcaster") &&
                        pos("block validation queue") < pos("headers-manager threads") &&
                        pos("block validation queue") < pos("mempool expiration thread"),
        "a reacting thread is stopped before the queue that can still drive it");
    BOOST_CHECK_MESSAGE(!Dilithion::ShutdownProgress::Armed().load(),
        "StopProducers() armed the process-wide shutdown watchdog with no node-main policy");
}

// E2 (verifier F2). MUTANT (kill): StopProducers() calls CConnman::Stop() --
// the pre-fold shape -- instead of StopThreads(): the CNode is freed while
// CNode* holders that StopProducers() does not own (a main's maintenance
// thread) may still run. Also pins that the steps really STOP what they reach.
BOOST_AUTO_TEST_CASE(stop_producers_stops_the_producers_but_frees_no_cnode)
{
    ContextFieldsGuard saved;
    PolicyGuard policy;
    LoopbackListener listener;
    BOOST_REQUIRE_MESSAGE(listener.ok(), "PRECONDITION: no loopback listener");

    CChainState chainstate;
    CBlockchainDB db;
    g_node_context.chainstate = &chainstate;
    g_node_context.validation_queue = StartedQueue(chainstate, db);
    g_node_context.connman = std::make_unique<CConnman>();
    BOOST_REQUIRE_MESSAGE(static_cast<bool>(AddOutboundNode(*g_node_context.connman, listener.port)),
        "PRECONDITION: ConnectNode() created no CNode -- the arm cannot discriminate");
    BOOST_REQUIRE_EQUAL(g_node_context.connman->GetNodeCount(), 1u);

    CAsyncBroadcaster broadcaster(g_node_context.connman.get());
    BOOST_REQUIRE(broadcaster.Start());
    g_node_context.async_broadcaster = &broadcaster;

    BOOST_CHECK(g_node_context.StopProducers());

    BOOST_CHECK_MESSAGE(!g_node_context.validation_queue->IsRunning(), "the queue is still running");
    BOOST_CHECK_MESSAGE(!broadcaster.IsRunning(), "the async broadcaster is still running");
    BOOST_CHECK_MESSAGE(!g_node_context.connman->IsRunning(), "CConnman was not interrupted");
    BOOST_CHECK_MESSAGE(g_node_context.connman->GetNodeCount() == 1,
        "StopProducers() FREED the CNodes (CConnman::Stop, not StopThreads): a main's P2P "
        "maintenance thread, joined only by the main, can still hold a CNode*");

    // ...and StopNodes() is the free.
    g_node_context.connman->StopNodes();
    BOOST_CHECK_EQUAL(g_node_context.connman->GetNodeCount(), 0u);

    g_node_context.async_broadcaster = nullptr;
    DropQueue(chainstate);
    g_node_context.connman.reset();
}

// E2 (verifier F2), both kinds of unwind. MUTANT (kill): as above -- the first
// NodeQuiesceGuard to fire then frees the CNode while the modelled maintenance
// thread and the broadcaster still hold CNode*. The real mains' declaration
// order is pinned by scripts/check_shutdown_order.sh (rule 9).
BOOST_AUTO_TEST_CASE(unwind_by_early_return_frees_cnodes_only_after_every_holder)
{
    ContextFieldsGuard saved;
    PolicyGuard policy;
    LoopbackListener listener;
    BOOST_REQUIRE_MESSAGE(listener.ok(), "PRECONDITION: no loopback listener");
    CChainState chainstate;
    g_node_context.chainstate = &chainstate;
    g_node_context.connman = std::make_unique<CConnman>();
    BOOST_REQUIRE(static_cast<bool>(AddOutboundNode(*g_node_context.connman, listener.port)));

    UnwindObservation o;
    const int rc = ModelMainUnwind(/*by_exception=*/false, o);
    BOOST_REQUIRE_EQUAL(rc, 1);
    CheckUnwindObservation(o);
}

BOOST_AUTO_TEST_CASE(unwind_by_exception_frees_cnodes_only_after_every_holder)
{
    ContextFieldsGuard saved;
    PolicyGuard policy;
    LoopbackListener listener;
    BOOST_REQUIRE_MESSAGE(listener.ok(), "PRECONDITION: no loopback listener");
    CChainState chainstate;
    g_node_context.chainstate = &chainstate;
    g_node_context.connman = std::make_unique<CConnman>();
    BOOST_REQUIRE(static_cast<bool>(AddOutboundNode(*g_node_context.connman, listener.port)));

    UnwindObservation o;
    bool threw = false;
    try {
        (void)ModelMainUnwind(/*by_exception=*/true, o);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    BOOST_REQUIRE(threw);
    CheckUnwindObservation(o);
}

// E1 (verifier F1). MUTANT (kill): drop the ArmWatchdog() call from
// StopProducers() -- the unwind's first joins then run unarmed and unnamed.
// Timeout 0 = "own the sequence, no deadline": the watchdog is owned without
// starting a thread that could _Exit this test process.
BOOST_AUTO_TEST_CASE(unwind_arms_the_watchdog_before_the_first_join)
{
    ContextFieldsGuard saved;
    PolicyGuard policy;
    CChainState chainstate;
    CBlockchainDB db;
    g_node_context.chainstate = &chainstate;
    g_node_context.validation_queue = StartedQueue(chainstate, db);
    g_node_context.unwind_watchdog_timeout.store(0);

    std::vector<StepSeen> seen;
    {
        SeamGuard seam;
        try {
            NodeQuiesceGuard first_declared{NodeContext::DETACH_NONE};
            NodeQuiesceGuard fires_first{NodeContext::DETACH_NONE};
            throw std::runtime_error("unwind");
        } catch (const std::runtime_error&) {
        }
        seen = seam.Seen();
    }

    BOOST_REQUIRE_EQUAL(seen.size(), 2 * kStopSteps.size());
    BOOST_CHECK_MESSAGE(g_node_context.unwind_owns_shutdown.load(),
        "the unwind's StopProducers() did not take ownership of the shutdown watchdog");
    for (size_t i = 0; i < kStopSteps.size(); ++i) {
        BOOST_CHECK_MESSAGE(seen[i].watchdog_armed,
            "unwind step '" << seen[i].name << "' ran before the shutdown watchdog was armed");
        BOOST_CHECK_MESSAGE(seen[i].staged,
            "unwind step '" << seen[i].name << "' ran without being the named shutdown stage");
    }
    // The second guard's pass is all no-ops: armed, but not re-staged.
    for (size_t i = kStopSteps.size(); i < seen.size(); ++i) {
        BOOST_CHECK(seen[i].watchdog_armed);
        BOOST_CHECK_MESSAGE(!seen[i].staged, "a later guard re-staged step '" << seen[i].name << "'");
    }
    BOOST_CHECK(!g_node_context.validation_queue->IsRunning());
    DropQueue(chainstate);
}

// E1 control, the other direction: on the NORMAL path the main armed the
// watchdog at the top of its shutdown sequence, so StopProducers() must not
// take it over or rename the main's stages.
BOOST_AUTO_TEST_CASE(normal_path_watchdog_is_not_taken_over_by_stop_producers)
{
    ContextFieldsGuard saved;
    PolicyGuard policy;
    g_node_context.unwind_watchdog_timeout.store(0);
    Dilithion::ShutdownProgress::Armed().store(true);   // as the main's ArmWatchdog() leaves it

    SeamGuard seam;
    BOOST_CHECK(g_node_context.StopProducers());
    BOOST_CHECK(!g_node_context.unwind_owns_shutdown.load());
    for (const StepSeen& s : seam.Seen()) {
        BOOST_CHECK_MESSAGE(!s.staged, "normal-path step '" << s.name << "' was staged by StopProducers()");
    }
}

// E5. MUTANTS (kill): (a) StopStep() reports a thrown step as
// done; (b) QuiesceAndDetach() ignores StopProducers()' result; (c) Shutdown()
// or Reset() ignores it. The injected failure leaves the queue RUNNING -- a
// producer whose stop did not complete -- and nothing it reads may be
// detached or freed.
BOOST_AUTO_TEST_CASE(a_failed_stop_detaches_nothing_and_frees_nothing)
{
    ContextFieldsGuard saved;
    PolicyGuard policy;
    CChainState chainstate;
    CBlockchainDB db;
    g_node_context.chainstate = &chainstate;
    g_node_context.validation_queue = StartedQueue(chainstate, db);
    g_node_context.connman = std::make_unique<CConnman>();

    CCooldownTracker tracker;
    g_node_context.cooldown_tracker = &tracker;
    auto sync_rec = std::make_shared<DetachRecord>();
    g_node_context.sync_coordinator = std::make_unique<RecordingSyncCoordinator>(sync_rec);
    auto sel_rec = std::make_shared<DetachRecord>();
    g_node_context.chain_selector = std::make_unique<RecordingChainSelector>(sel_rec);
    g_node_context.legacy_detach.store(&RecordLegacyDetach);
    g_legacy_calls.store(0);

    {
        SeamGuard seam("block validation queue");

        BOOST_CHECK_MESSAGE(!g_node_context.StopProducers(),
            "StopProducers() reported success although a step's stop threw");
        const std::vector<std::string> names = seam.Names();
        BOOST_CHECK_EQUAL_COLLECTIONS(names.begin(), names.end(), kStopSteps.begin(), kStopSteps.end());
        BOOST_REQUIRE_MESSAGE(g_node_context.validation_queue->IsRunning(),
            "PRECONDITION: the failed producer is not running -- the arm cannot discriminate");

        BOOST_CHECK_MESSAGE(!g_node_context.QuiesceAndDetach(NodeContext::DETACH_COOLDOWN_TRACKER |
                                                             NodeContext::DETACH_IBD_COORDINATOR |
                                                             NodeContext::DETACH_WALLET),
            "QuiesceAndDetach() reported success over a failed stop");
        BOOST_CHECK_MESSAGE(g_node_context.cooldown_tracker == &tracker,
            "QuiesceAndDetach() detached cooldown_tracker under a producer that may still run");
        BOOST_CHECK_MESSAGE(!sync_rec->destroyed.load(),
            "QuiesceAndDetach() destroyed sync_coordinator under a producer that may still run");
        BOOST_CHECK_MESSAGE(g_legacy_calls.load() == 0, "the legacy copies were detached over a failed stop");

        try {
            NodeQuiesceGuard guard{NodeContext::DETACH_COOLDOWN_TRACKER};
            throw std::runtime_error("unwind");
        } catch (const std::runtime_error&) {
        }
        BOOST_CHECK_MESSAGE(g_node_context.cooldown_tracker == &tracker,
            "a NodeQuiesceGuard detached its field over a failed stop");

        g_node_context.Shutdown();
        BOOST_CHECK_MESSAGE(g_node_context.connman != nullptr,
            "NodeContext::Shutdown() freed connman over a failed stop");
        BOOST_CHECK_MESSAGE(g_node_context.validation_queue != nullptr,
            "NodeContext::Shutdown() freed the validation queue while its stop had failed");
        BOOST_CHECK(!sync_rec->destroyed.load());

        g_node_context.Reset();
        BOOST_CHECK_MESSAGE(!sel_rec->destroyed.load(),
            "NodeContext::Reset() freed chain_selector over a failed stop");
        BOOST_CHECK(g_node_context.connman != nullptr);
    }

    // Control: with the failure gone the same calls complete and detach.
    // (REQUIRE, not a dereference: under a mutant that frees over the failed
    // stop the queue is gone here, and the case must FAIL, not crash.)
    BOOST_REQUIRE_MESSAGE(g_node_context.validation_queue != nullptr,
        "the validation queue was freed over a failed stop");
    BOOST_CHECK(g_node_context.QuiesceAndDetach(NodeContext::DETACH_COOLDOWN_TRACKER |
                                                NodeContext::DETACH_IBD_COORDINATOR));
    BOOST_CHECK(!g_node_context.validation_queue->IsRunning());
    BOOST_CHECK(g_node_context.cooldown_tracker == nullptr);
    BOOST_CHECK(sync_rec->destroyed.load());
    BOOST_CHECK_EQUAL(g_legacy_calls.load(), 1);

    g_node_context.chain_selector.reset();
    DropQueue(chainstate);
    g_node_context.connman.reset();
}

// E6 (LOW). MUTANT (kill): drop the legacy-detach call from the detach -- the
// mains' g_node_state / g_async_broadcaster copies then outlive their locals.
// Also pins AdoptNodeMainShutdownPolicy()'s three settings.
BOOST_AUTO_TEST_CASE(detach_also_clears_the_mains_legacy_copies)
{
    ContextFieldsGuard saved;
    PolicyGuard policy;
    CChainState chainstate;
    g_node_context.chainstate = &chainstate;

    g_node_context.AdoptNodeMainShutdownPolicy(-7, &RecordLegacyDetach);
    BOOST_CHECK_EQUAL(g_node_context.unwind_watchdog_timeout.load(), 0);
    BOOST_CHECK(g_node_context.exit_on_unconfirmed_stop.load());
    BOOST_CHECK(g_node_context.legacy_detach.load() == &RecordLegacyDetach);
    // Keep this case from arming anything or exiting: only the hook stays.
    g_node_context.unwind_watchdog_timeout.store(NodeContext::kNoUnwindWatchdog);
    g_node_context.exit_on_unconfirmed_stop.store(false);

    g_legacy_calls.store(0);
    g_legacy_last_fields.store(0);
    try {
        NodeQuiesceGuard quiesce_wallet{NodeContext::DETACH_WALLET};
        throw std::runtime_error("unwind");
    } catch (const std::runtime_error&) {
    }
    BOOST_CHECK_EQUAL(g_legacy_calls.load(), 1);
    BOOST_CHECK_EQUAL(g_legacy_last_fields.load(), static_cast<unsigned>(NodeContext::DETACH_WALLET));

    BOOST_CHECK(g_node_context.QuiesceAndDetach(NodeContext::DETACH_ALL));
    BOOST_CHECK_EQUAL(g_legacy_calls.load(), 2);
    BOOST_CHECK_EQUAL(g_legacy_last_fields.load(), static_cast<unsigned>(NodeContext::DETACH_ALL));
}

BOOST_AUTO_TEST_SUITE_END()
