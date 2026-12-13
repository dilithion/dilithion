// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// cnode_uaf_arms -- regression arms for the CNode lifetime (register row
// CNODE-LIFETIME-WINDOW-IN-NORMAL-OPERATION). TEST-ONLY. It changes no
// production code; it drives the production functions from test threads and lets
// a sanitizer judge. scripts/cnode_uaf_arms.sh is the driver and holds the
// per-arm expectations.
//
//   H1  CNODE-LIFETIME-WINDOW-IN-NORMAL-OPERATION
//       CConnman::PushMessage(int id, ...) resolves the id with GetNode(), which
//       RELEASES cs_vNodes before returning a raw CNode*, then calls
//       CNode::PushSendMsg on it with no lock held. CConnman::DisconnectNodes (the
//       reaper, ThreadSocketHandler) detaches fDisconnect nodes under cs_vNodes and
//       destroys them after releasing it. CNode has no reference count.
//
//   H2  SEED-MEMORY-SAFETY-ABORTS (verack path)
//       CNetMessageProcessor::ProcessVerackMessage resolves the node with
//       CPeerManager::GetNode (cs_nodes released on return), writes to it, runs
//       OnPeerHandshakeComplete and the on_verack callback, and only THEN reads
//       node->addr (net.cpp:1399). The reaper can free the node in between.
//
// Arms (one per process, --arm=<name>):
//   control       POSITIVE CONTROL. Take a CNode* with GetNode, let a second thread
//                 reap the node through the production DisconnectNode+DisconnectNodes,
//                 then push to the stale pointer. Ordering is by SLEEP only (no
//                 happens-before from the free to the use), so BOTH ASan and TSan
//                 must report. A clean run means the build cannot see this class.
//   h1-race       Free-running. N pusher threads call the production
//                 CConnman::PushMessage(int, CSerializedNetMsg&&) on the node the
//                 churn thread most recently published; the churn thread inserts a
//                 node, marks it (production DisconnectNode) and reaps it (production
//                 DisconnectNodes). No orchestration inside the window.
//   h1-fornode    NEGATIVE CONTROL for h1-race: identical churn, but the pushers use
//                 Bitcoin Core's ForNode shape (hold cs_vNodes across the lookup AND
//                 the use). Must be clean under both sanitizers while REACHING the
//                 same number of pushes and frees.
//   f2-broadcast  The h1-race churn, but the users call the production
//                 CAsyncBroadcaster::BroadcastBlock(hash, block, {id}) -- the
//                 overload ProcessNewBlock runs on a BlocksWorkerThread after the
//                 message handler's batch pins are released (lane M F2).
//   stop-pinned   --hold-ms=H. A pin held across CConnman::Stop(); the holder uses
//                 the node H ms later. StopNodes must wait for the pin (H below
//                 STOPNODES_PIN_DRAIN_MS) or leak the node (H above it) (lane M F1).
//                 Ownership afterwards is read from StopNodes' leak seam (R2-2).
//                 The holder releases only after StopNodes' drain seam reports
//                 the pin seen (R3-3); REACH requires that report.
//   stop-pm-detached / stop-pm-detached-ctl / stop-pm-held  (port-review F-1) DetachAllNodes before Stop.
//   stop-clean / stop-held  (C4, A-006) handles taken and dropped through GetNode,
//                 GetNodes and ConnectNode, then Stop(): the pinned count is 0 (no
//                 drain wait, no leak). The control keeps one handle across Stop():
//                 the ERROR line and a leak of exactly one, never a free.
//   stop-closethrow / stop-unwind  A throw inside StopNodes after it owns the
//                 nodes (each CloseSocket / after the close loop, test-only seam)
//                 must not unwind into freeing a pinned node (lane M R2-1).
//   stop-unjoined StopNodes with the socket handler still running must do
//                 nothing: no listen socket closed, neither pool taken, while a
//                 CPeerManager GetNode consumer uses an unpinned node (R2-4, R3-1).
//   f4-throwlog  A throwing log sink plus a throwing dispatch (test-only seam):
//                 DisconnectNodes' catch-handler diagnostics must not unwind into
//                 freeing a node another thread has pinned (lane M F4).
//   release-underflow  Release() at count 0 must abort (lane M F8).
//   snap-getnodes / snap-getnode-load / pm-pin / pm-pin-ctl / connect-load /
//   snap-locked  (PR 2, the pin handle) A lookup result (CConnman::GetNodes,
//                 GetNode, ConnectNode, CPeerManager::GetNode) used after the
//                 reaper ran. Written against `auto`, so one source flags on a
//                 tree that returns raw CNode* and is clean on a tree that returns
//                 the pinned handle. snap-locked and pm-pin-ctl are the paired
//                 controls (see the comments at each arm).
//   pm-getnode-load / connect-reap-load  (red-team M-1) CPeerManager::GetNode and ConnectNode
//                 under a concurrent reaper: the pin must be taken inside the lookup's lock.
//   h2-forced     Deterministic, and OFF the pin on purpose: ProcessMessage is
//                 called directly, not from ThreadMessageHandler, so nothing pins
//                 the node. Flags on a tree with raw CNode* in ProcessVerackMessage;
//                 since C2 it is clean and REACH because that function pins its node. The
//                 control arm is the same-build proof that the sanitizer still sees this use.
//                 A real CPeerManager + CNetMessageProcessor. The
//                 on_verack handler is registered through the production API
//                 (SetVerackHandler) and, while ProcessVerackMessage is inside it,
//                 lets the reaper thread run DisconnectNode + DisconnectNodes to
//                 completion. If a lock held by the verack path protected the node,
//                 the reaper would block and the arm reports BLOCKED (exit 4).
//                 ASan only: the handler waits on a condvar, which gives TSan a
//                 happens-before edge from the free to the use.
//   h2-wire       End to end. CConnman::Start with its REAL threads (socket handler =
//                 reaper, message handler = ProcessVerackMessage) on a loopback
//                 listen port; client threads open TCP connections, send VERSION +
//                 VERACK and close. --close=signal closes from inside on_verack (the
//                 peer hangs up just after the handshake completes); --close=random:U
//                 closes after a random 0..U us delay with no coordination at all;
//                 --close=hold is "signal" and on_verack then waits until the
//                 production reaper has run RemoveNode for the peer (+50 ms) before
//                 returning into ProcessVerackMessage: deterministic, real threads.
//                 --pace-us=P sleeps P us between a client's connections (the
//                 uncoordinated mode needs it: back-to-back loopback connects keep
//                 SocketHandler inside its accept-all loop).
//                 --handlers=push makes on_version/on_verack issue the same
//                 CConnman::PushMessage(int id) calls as the production handlers
//                 (VERSION+VERACK; getaddr+sendheaders+sendcmpct) -- H1 on real threads.
//                 --verack-work-us=W makes on_verack spend W us (models the
//                 production handler's work: logging, BlockFetcher, addrman and
//                 cs_headers locks, two PushMessage calls).
//
// Exit codes: 0 = arm ran to completion and the sanitizer said nothing;
//             3 = REACH guard failed (the arm never drove the edge -- no verdict);
//             4 = BLOCKED (h2-forced: the reaper could not free the node while the
//                 verack path held it);
//             2 = setup failure.
// A sanitizer report aborts the process with the sanitizer's own exit code (ASan
// 1 with halt_on_error=1; TSan 66 with the driver's TSAN_OPTIONS).

#include <net/async_broadcaster.h>
#include <net/connman.h>
#include <net/net.h>
#include <net/node.h>
#include <net/peers.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <node/dna_broadcast.h>
#include <core/chainparams.h>
#include <util/logging.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <streambuf>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

// The A-08 friend seam (connman.h, DILITHION_CONNMAN_FDSET_TEST_ACCESS). This file
// is compiled with that macro and linked only against *_fdsettest.o objects for
// every connman.h includer, exactly like test_dilithion, so the program carries
// ONE CConnman definition. It adds no declaration to production headers.
struct CConnmanFdSetTestAccess {
    // Publish a node the way SocketHandler's accept path does (connman.cpp:1492-1499):
    // DispatchPeerConnected (RegisterNode) and push_back, both under cs_vNodes.
    static bool Insert(CConnman& c, std::unique_ptr<CNode> n) {
        std::lock_guard<std::mutex> lk(c.cs_vNodes);
        CNode* p = n.get();
        if (!c.DispatchPeerConnected(p->id, p, p->addr, p->fInbound)) return false;
        c.m_nodes.push_back(std::move(n));
        return true;
    }
    // The production reaper, called on a test thread instead of ThreadSocketHandler.
    static void Reap(CConnman& c) { c.DisconnectNodes(); }
    static std::mutex& NodesMutex(CConnman& c) { return c.cs_vNodes; }
    static int NextId(CConnman& c) { return c.m_next_node_id++; }
    // Take a pin the way PushMessage(int) does (find + AddRef under cs_vNodes),
    // for a holder that keeps it longer: an RPC worker mid-push at shutdown.
    static CNode* Pin(CConnman& c, int id) {
        std::lock_guard<std::mutex> lk(c.cs_vNodes);
        for (auto& n : c.m_nodes) {
            if (n->id == id) return n->AddRef();
        }
        return nullptr;
    }
    // Core ForNode shape: the lookup AND the use under cs_vNodes.
    static bool ForNodePush(CConnman& c, int id, CSerializedNetMsg&& msg) {
        std::lock_guard<std::mutex> lk(c.cs_vNodes);
        for (auto& n : c.m_nodes) {
            if (n->id == id) { n->PushSendMsg(std::move(msg)); return true; }
        }
        return false;
    }
    // snap-locked's negative control: the lookup AND the use under cs_vNodes.
    template <typename F>
    static void ForEachLocked(CConnman& c, F&& f) {
        std::lock_guard<std::mutex> lk(c.cs_vNodes);
        for (auto& n : c.m_nodes) f(n.get());
    }
    // Lane M R2-4: run the production reaper on CConnman's OWN threadSocketHandler
    // member, as ThreadSocketHandler does, so StopNodes sees a live socket handler.
    // StopThreads() interrupts and joins it.
    static void StartSocketHandlerReaper(CConnman& c) {
        c.threadSocketHandler = std::thread([&c] {
            while (!c.interruptNet.load()) {
                c.DisconnectNodes();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        });
    }
    static int RefCountOf(CConnman& c, int id) {
        std::lock_guard<std::mutex> lk(c.cs_vNodes);
        for (auto& n : c.m_nodes) {
            if (n->id == id) return n->GetRefCount();
        }
        return -1;
    }
    // Ids of the live nodes, read under cs_vNodes and taking no pin (the reaper rows).
    static std::vector<int> Ids(CConnman& c) {
        std::lock_guard<std::mutex> lk(c.cs_vNodes);
        std::vector<int> v;
        for (auto& n : c.m_nodes) v.push_back(n->id);
        return v;
    }
    static bool InNodes(CConnman& c, int id) {
        std::lock_guard<std::mutex> lk(c.cs_vNodes);
        for (auto& n : c.m_nodes) {
            if (n->id == id) return true;
        }
        return false;
    }
    // Only once every thread that touches the pool is joined (single-threaded read).
    static bool InDisconnectedPool(CConnman& c, const CNode* p) {
        for (auto& n : c.m_nodes_disconnected) {
            if (n.get() == p) return true;
        }
        return false;
    }
    // Lane M R3-1: a listen socket StopNodes must leave open on the unjoined path.
    static void SetListenSocket(CConnman& c, int fd) { c.m_listen_socket = static_cast<socket_t>(fd); }
    static bool ListenSocketIs(CConnman& c, int fd) { return c.m_listen_socket == static_cast<socket_t>(fd); }
};
using Acc = CConnmanFdSetTestAccess;

// connman.cpp's test-only dispatch fault seam (connman_fdsettest.o only).
extern std::function<void(int)> g_connman_test_dispatch_fault;
// StopNodes' fault seam (stage 0 = in place of each CloseSocket, stage 1 = after
// the close loop) and leak report (lane M R2-1, R2-2).
extern std::function<void(int, int)> g_connman_test_stop_fault;
extern std::function<void(CNode*)> g_connman_test_stop_leaked;
// StopNodes' "drain wait entered with N pinned" report (lane M R3-3).
extern std::function<void(size_t)> g_connman_test_stop_drain_entered;

namespace {

// Markers go to stderr (unbuffered): a sanitizer abort must not take them with it.
#define MARK(...) do { std::fprintf(stderr, __VA_ARGS__); std::fflush(stderr); } while (0)

void PrintSanitizer() {
#if defined(__SANITIZE_ADDRESS__)
    MARK("    sanitizer: ASAN PRESENT\n");
#elif defined(__SANITIZE_THREAD__)
    MARK("    sanitizer: TSAN PRESENT\n");
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
    MARK("    sanitizer: ASAN PRESENT\n");
#  elif __has_feature(thread_sanitizer)
    MARK("    sanitizer: TSAN PRESENT\n");
#  else
    MARK("    sanitizer: ABSENT - this run proves NOTHING\n");
#  endif
#else
    MARK("    sanitizer: ABSENT - this run proves NOTHING\n");
#endif
}

NetProtocol::CAddress MakeAddr(uint32_t ipv4_host_order, uint16_t port) {
    NetProtocol::CAddress a;
    a.services = NetProtocol::NODE_NETWORK;
    a.SetIPv4(ipv4_host_order);
    a.port = port;
    return a;
}

std::unique_ptr<CNode> NewNode(CConnman& c, bool inbound) {
    const int id = Acc::NextId(c);
    auto n = std::make_unique<CNode>(id, MakeAddr(0x0A000000u + static_cast<uint32_t>(id & 0xFFFF), 8444),
                                     inbound);
    n->state.store(CNode::STATE_CONNECTED);
    return n;
}

CSerializedNetMsg Msg() {
    return CSerializedNetMsg("ping", std::vector<uint8_t>(32, 0xAB));
}

std::string ArgValue(int argc, char** argv, const std::string& key, const std::string& dflt) {
    const std::string pfx = "--" + key + "=";
    for (int i = 1; i < argc; ++i) {
        std::string a(argv[i]);
        if (a.rfind(pfx, 0) == 0) return a.substr(pfx.size());
    }
    return dflt;
}

// ---------------------------------------------------------------------------
// control
// ---------------------------------------------------------------------------
int ArmControl() {
    CConnman c;  // not started; m_peer_manager null (DispatchPeer* tolerate it)
    auto n = NewNode(c, true);
    const int id = n->id;
    if (!Acc::Insert(c, std::move(n))) return 2;

    // The CONTROL holds a raw pointer with NO pin: the lookup's handle (a CNodeRef on a
    // tree with the pin handle) is dropped at once, so this flags on every tree.
    CNode* stale = nullptr;
    {
        auto h = c.GetNode(id);  // production GetNode: cs_vNodes released on return
        if (h) stale = &*h;
    }
    if (!stale) { MARK("control: GetNode returned null\n"); return 2; }
    MARK("control: holder took CNode* for node %d; reaper will free it\n", id);

    std::thread reaper([&c, id] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        c.DisconnectNode(id, "control");  // production: MarkDisconnect under cs_vNodes
        Acc::Reap(c);                             // production DisconnectNodes: frees it
        MARK("control: reaper finished DisconnectNodes (node %d destroyed)\n", id);
    });
    // NO synchronisation with the reaper between here and the use: ordering is by
    // sleep only, so TSan has no happens-before edge from the free to the use.
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    MARK("control: holder now pushes to the stale pointer\n");
    c.PushMessage(stale, Msg());  // production PushMessage(CNode*) -> CNode::PushSendMsg
    MARK("control: push returned -- if you can read this with a sanitizer build, the CONTROL FAILED\n");
    reaper.join();
    return 0;
}

// ---------------------------------------------------------------------------
// h1-race / h1-fornode
// ---------------------------------------------------------------------------
// A stream buffer that swallows everything: BroadcastBlock reports every failed
// queue (the broadcaster is deliberately not started) on std::cerr.
struct NullBuf : std::streambuf {
    int overflow(int c) override { return c; }
    std::streamsize xsputn(const char*, std::streamsize n) override { return n; }
};

enum class H1Mode { PUSH, FORNODE, BROADCAST };

int ArmH1(H1Mode mode, int seconds, int pushers) {
    const bool fornode = mode == H1Mode::FORNODE;
    const char* name = mode == H1Mode::PUSH ? "h1-race" : fornode ? "h1-fornode" : "f2-broadcast";
    // Every miss logs "PushMessage failed" at WARN: millions of lines per run.
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_ERROR);
    CConnman c;
    // f2-broadcast: the production CAsyncBroadcaster::BroadcastBlock(hash, block,
    // peer_ids), the overload ProcessNewBlock calls on a BlocksWorkerThread after
    // ThreadMessageHandler's pins are gone. It returns before touching any node
    // unless a message processor is published. Not started, so nothing it queues
    // is sent (its worker thread's own GetNode site is PR 2 scope, not this arm).
    CPeerManager pm("");
    CNetMessageProcessor mp(pm);
    CAsyncBroadcaster broadcaster(&c);
    const CBlock block{};
    const uint256 block_hash{};
    std::mutex broadcast_mu;
    NullBuf null_buf;
    std::streambuf* cerr_orig = nullptr;
    if (mode == H1Mode::BROADCAST) {
        g_message_processor.store(&mp);
        cerr_orig = std::cerr.rdbuf(&null_buf);
    }
    std::atomic<int> current{-1};
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> pushes_found{0}, pushes_missed{0}, reaped{0};

    std::vector<std::thread> ts;
    for (int t = 0; t < pushers; ++t) {
        ts.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                const int id = current.load(std::memory_order_relaxed);
                if (id < 0) continue;
                bool ok;
                if (mode == H1Mode::BROADCAST) {
                    // BroadcastBlock returns false only when a partition list is
                    // non-empty and the (unstarted) queue refuses it: the node was
                    // found and its flags were read. true = not found.
                    // Serialised among the users only (never with the reaper):
                    // CreateInvMessage bumps the plain-size_t g_network_stats
                    // counters (net.cpp:2883-2884), a separate data race that
                    // TSan would otherwise report here instead of the CNode.
                    std::lock_guard<std::mutex> lk(broadcast_mu);
                    ok = !broadcaster.BroadcastBlock(block_hash, block, std::vector<int>{id});
                } else {
                    ok = fornode ? Acc::ForNodePush(c, id, Msg())
                                 : c.PushMessage(id, Msg());  // production PushMessage(int)
                }
                (ok ? pushes_found : pushes_missed).fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    std::mt19937 rng(12345);
    std::uniform_int_distribution<int> spin(0, 2000);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    uint64_t next_report = 50000;
    while (std::chrono::steady_clock::now() < deadline) {
        auto n = NewNode(c, true);
        const int id = n->id;
        if (!Acc::Insert(c, std::move(n))) return 2;
        current.store(id, std::memory_order_relaxed);
        for (volatile int i = 0, k = spin(rng); i < k; ++i) {}
        c.DisconnectNode(id);  // production: marks fDisconnect under cs_vNodes
        Acc::Reap(c);          // production reaper: detach, dispatch, destroy
        const uint64_t r = reaped.fetch_add(1) + 1;
        if (r >= next_report) {
            MARK("  progress: reaped=%llu pushes_found=%llu pushes_missed=%llu\n",
                 (unsigned long long)r, (unsigned long long)pushes_found.load(),
                 (unsigned long long)pushes_missed.load());
            next_report += 50000;
        }
    }
    stop.store(true);
    for (auto& t : ts) t.join();
    if (cerr_orig) std::cerr.rdbuf(cerr_orig);
    g_message_processor.store(nullptr);

    MARK("REACH: arm=%s reaped=%llu pushes_found=%llu pushes_missed=%llu pushers=%d seconds=%d\n",
         name, (unsigned long long)reaped.load(),
         (unsigned long long)pushes_found.load(), (unsigned long long)pushes_missed.load(), pushers, seconds);
    // found > 0 AND missed > 0: the users hit live nodes AND ids the reaper had
    // already removed, so they ran on both sides of the free (lane M F6).
    if (reaped.load() == 0 || pushes_found.load() == 0 || pushes_missed.load() == 0) {
        MARK("REACH GUARD FAILED: the arm did not drive the use on both sides of the free\n");
        return 3;
    }
    MARK("h1: completed with no sanitizer report\n");
    return 0;
}

// ---------------------------------------------------------------------------
// h2-forced
// ---------------------------------------------------------------------------
int ArmH2Forced() {
    CPeerManager pm("");
    CNetMessageProcessor mp(pm);
    CConnman c;
    c.SetTestPeerManager(pm);  // DisconnectNodes -> OnPeerDisconnected -> RemoveNode, as in production

    auto n = NewNode(c, true);
    const int id = n->id;
    if (!Acc::Insert(c, std::move(n))) { MARK("h2-forced: RegisterNode refused\n"); return 2; }
    auto peer = pm.GetPeer(id);
    if (!peer) { MARK("h2-forced: no CPeer after RegisterNode\n"); return 2; }
    peer->version = 70011;
    peer->state = CPeer::STATE_VERSION_SENT;  // as ProcessVersionMessage leaves it (net.cpp:1325)

    std::mutex mu;
    std::condition_variable cv;
    bool go = false, freed = false, blocked = false;

    std::thread reaper([&] {
        {
            std::unique_lock<std::mutex> lk(mu);
            cv.wait(lk, [&] { return go; });
        }
        MARK("h2-forced: reaper: peer hung up -> DisconnectNode + DisconnectNodes\n");
        c.DisconnectNode(id, "peer closed");
        Acc::Reap(c);
        MARK("h2-forced: reaper: DisconnectNodes returned (node %d destroyed)\n", id);
        {
            std::lock_guard<std::mutex> lk(mu);
            freed = true;
        }
        cv.notify_all();
    });

    mp.SetVerackHandler([&](int peer_id) {
        MARK("h2-forced: on_verack(%d) entered -- ProcessVerackMessage holds its CNode*\n", peer_id);
        std::unique_lock<std::mutex> lk(mu);
        go = true;
        cv.notify_all();
        if (!cv.wait_for(lk, std::chrono::seconds(5), [&] { return freed; })) {
            blocked = true;
        }
    });

    std::thread msg_handler([&] {
        CNetMessage verack("verack", {});
        MARK("h2-forced: msg-handler: ProcessMessage(verack)\n");
        mp.ProcessMessage(id, verack);  // production -> ProcessVerackMessage
        MARK("h2-forced: msg-handler: ProcessMessage returned\n");
    });
    msg_handler.join();
    reaper.join();
    if (blocked) {
        MARK("BLOCKED: the reaper could not free the node within 5 s while on_verack ran\n");
        return 4;
    }
    MARK("REACH: h2-forced freed=%d -- completed with no sanitizer report\n", freed ? 1 : 0);
    return freed ? 0 : 3;
}

// ---------------------------------------------------------------------------
// h2-wire
// ---------------------------------------------------------------------------
std::vector<uint8_t> Wire(const CNetMessage& m) { return m.Serialize(); }

bool SendAll(int fd, const std::vector<uint8_t>& b) {
    size_t off = 0;
    while (off < b.size()) {
        ssize_t k = ::send(fd, b.data() + off, b.size() - off, MSG_NOSIGNAL);
        if (k <= 0) return false;
        off += static_cast<size_t>(k);
    }
    return true;
}

int ArmH2Wire(int iters, int clients, const std::string& close_mode, int verack_work_us, int pace_us,
              bool push_handlers) {
    CPeerManager pm("");
    CNetMessageProcessor mp(pm);
    CConnman c;
    c.m_connect_only = true;  // no seeds, no AddrMan dialing: loopback only

    // --close=hold: as "signal", and on_verack then WAITS until the production
    // reaper has run RemoveNode for this peer (CPeerManager::GetNode returns null)
    // plus 50 ms for DisconnectNodes to finish, before returning into
    // ProcessVerackMessage. That is the peer hanging up during the handshake
    // callback, with the timing forced instead of hoped for: deterministic on the
    // production threads. No lock is held by the test across the wait.
    const bool hold_until_reaped = (close_mode == "hold");
    const bool close_on_signal = (close_mode == "signal") || hold_until_reaped;
    int random_max_us = 0;
    if (!close_on_signal) {
        if (close_mode.rfind("random:", 0) != 0) { MARK("bad --close\n"); return 2; }
        random_max_us = std::atoi(close_mode.c_str() + 7);
    }

    std::atomic<uint64_t> veracks{0}, versions{0}, held_reaped{0}, held_timeout{0};
    // --handlers=push only: PushMessage(int) results per handler (found = the node
    // was still in m_nodes and was pinned and pushed to; missed = not found).
    std::atomic<uint64_t> version_push_found{0}, version_push_missed{0};
    std::atomic<uint64_t> verack_push_found{0}, verack_push_missed{0};
    // CreateVersionMessage draws its nonce from a function-static std::mt19937_64
    // with no lock, so concurrent callers race on it (a separate finding). The
    // arm serialises its own calls so a TSan report here can only be the CNode.
    std::mutex version_msg_mu;
    auto make_version = [&](const NetProtocol::CAddress& to, const NetProtocol::CAddress& from) {
        std::lock_guard<std::mutex> lk(version_msg_mu);
        return mp.CreateVersionMessage(to, from);
    };
    // Per-connection "hang up now" flags, keyed by server node id -> set from
    // on_verack; the client that owns that connection polls its own flag. The
    // mapping is learned from the server side: the client sends a unique
    // start_height it can recognise.
    struct Slot { std::atomic<int> height{-1}; std::atomic<bool> hangup{false}; };
    std::vector<Slot> slots(static_cast<size_t>(clients));

    mp.SetVersionHandler([&](int peer_id, const NetProtocol::CVersionMessage&) {
        versions.fetch_add(1, std::memory_order_relaxed);
        if (push_handlers) {
            // Same net-layer calls as the production inbound on_version handler
            // (dilithion-node.cpp:4713/4729, dilv-node.cpp:4582/4598): our VERSION, then VERACK, both through
            // the production CConnman::PushMessage(int id, ...).
            const bool a = c.PushMessage(peer_id, make_version(MakeAddr(0x7F000001u, 0), MakeAddr(0x7F000001u, 0)));
            const bool b = c.PushMessage(peer_id, mp.CreateVerackMessage());
            version_push_found.fetch_add((a ? 1 : 0) + (b ? 1 : 0), std::memory_order_relaxed);
            version_push_missed.fetch_add((a ? 0 : 1) + (b ? 0 : 1), std::memory_order_relaxed);
        }
    });
    mp.SetVerackHandler([&](int peer_id) {
        veracks.fetch_add(1, std::memory_order_relaxed);
        if (close_on_signal) {
            auto p = pm.GetPeer(peer_id);
            if (p) {
                const int h = p->start_height;
                for (auto& s : slots) {
                    if (s.height.load() == h) { s.hangup.store(true); break; }
                }
            }
            if (hold_until_reaped) {
                const auto give_up = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (pm.GetNode(peer_id) && std::chrono::steady_clock::now() < give_up) {
                    std::this_thread::sleep_for(std::chrono::microseconds(200));
                }
                if (!pm.GetNode(peer_id)) {
                    held_reaped.fetch_add(1, std::memory_order_relaxed);
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                } else {
                    held_timeout.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
        if (verack_work_us > 0) {
            const auto until = std::chrono::steady_clock::now() + std::chrono::microseconds(verack_work_us);
            while (std::chrono::steady_clock::now() < until) {}
        }
        if (push_handlers) {
            // Same net-layer calls as the production on_verack handler
            // (dilithion-node.cpp:4756/4793/4808, dilv-node.cpp:4625/4662/4677): getaddr, sendheaders, sendcmpct, each
            // through the production CConnman::PushMessage(int id, ...).
            // In --close=hold mode on_verack only gets here after the reaper has
            // removed the node, so these take PushMessage(int)'s not-found branch
            // (verack_push_found stays 0); the found branch is on_version's.
            int found = 0;
            found += c.PushMessage(peer_id, mp.CreateGetAddrMessage()) ? 1 : 0;
            found += c.PushMessage(peer_id, mp.CreateSendHeadersMessage()) ? 1 : 0;
            found += c.PushMessage(peer_id, mp.CreateSendCmpctMessage(true, 1)) ? 1 : 0;
            verack_push_found.fetch_add(found, std::memory_order_relaxed);
            verack_push_missed.fetch_add(3 - found, std::memory_order_relaxed);
        }
    });

    CConnmanOptions opts;
    opts.fListen = true;
    opts.nListenPort = static_cast<uint16_t>(20000 + (::getpid() % 20000));
    opts.nMaxInbound = 1000;
    opts.nMaxTotal = 1000;
    opts.nMaxInboundPerIP = 1000;
    opts.nMaxOutbound = 0;
    // A pid-derived port can collide with another process (two CI jobs, a parallel
    // driver). Start() fails on the listen socket before it starts any thread
    // (connman.cpp Phase 2), so a failed attempt is retried on the next port.
    bool started = false;
    for (int attempt = 0; attempt < 16 && !started; ++attempt) {
        if (attempt > 0) {
            MARK("h2-wire: port %d unavailable, retrying\n", opts.nListenPort);
            opts.nListenPort = static_cast<uint16_t>(20000 + ((opts.nListenPort - 20000 + 977) % 20000));
        }
        started = c.Start(pm, mp, opts);
    }
    if (!started) { MARK("h2-wire: CConnman::Start failed on 16 ports\n"); return 2; }
    MARK("h2-wire: listening on 127.0.0.1:%d, iters=%d clients=%d close=%s verack_work_us=%d\n",
         opts.nListenPort, iters, clients, close_mode.c_str(), verack_work_us);

    std::atomic<int> next_iter{0};
    std::atomic<uint64_t> connected{0}, signalled{0};
    std::vector<std::thread> ts;
    for (int ci = 0; ci < clients; ++ci) {
        ts.emplace_back([&, ci] {
            std::mt19937 rng(1000 + ci);
            std::uniform_int_distribution<int> delay(0, random_max_us > 0 ? random_max_us : 1);
            for (;;) {
                const int it = next_iter.fetch_add(1);
                if (it >= iters) break;
                int fd = ::socket(AF_INET, SOCK_STREAM, 0);
                if (fd < 0) continue;
                int one = 1;
                ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                sockaddr_in sa{};
                sa.sin_family = AF_INET;
                sa.sin_port = htons(opts.nListenPort);
                sa.sin_addr.s_addr = htonl(0x7F000001u);
                if (::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) { ::close(fd); continue; }
                connected.fetch_add(1);
                const int height = 1000000 + it;  // unique per connection
                slots[static_cast<size_t>(ci)].hangup.store(false);
                slots[static_cast<size_t>(ci)].height.store(height);
                NetProtocol::CAddress you = MakeAddr(0x7F000001u, opts.nListenPort);
                NetProtocol::CAddress me = MakeAddr(0x7F000001u, 0);
                // Build a VERSION exactly as a Dilithion peer would, then patch the
                // start_height so on_verack can find this client's slot.
                CNetMessage ver = make_version(you, me);
                {
                    // start_height sits after version(4) services(8) ts(8) 2*addr(26)
                    // nonce(8) and the var-string user agent.
                    size_t off = 4 + 8 + 8 + 26 + 26 + 8;
                    uint8_t len = ver.payload[off];  // user agents here are < 0xfd bytes
                    off += 1 + len;
                    std::memcpy(ver.payload.data() + off, &height, 4);
                    ver = CNetMessage("version", ver.payload);  // recompute checksum
                }
                std::vector<uint8_t> bytes = Wire(ver);
                std::vector<uint8_t> va = Wire(CNetMessage("verack", {}));
                bytes.insert(bytes.end(), va.begin(), va.end());
                if (!SendAll(fd, bytes)) { ::close(fd); continue; }
                if (close_on_signal) {
                    const auto give_up = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
                    while (!slots[static_cast<size_t>(ci)].hangup.load() &&
                           std::chrono::steady_clock::now() < give_up) {}
                    if (slots[static_cast<size_t>(ci)].hangup.load()) signalled.fetch_add(1);
                } else {
                    const auto until = std::chrono::steady_clock::now() + std::chrono::microseconds(delay(rng));
                    while (std::chrono::steady_clock::now() < until) {}
                }
                ::close(fd);  // the peer hangs up
                if (pace_us > 0) std::this_thread::sleep_for(std::chrono::microseconds(pace_us));
                if ((it + 1) % 500 == 0) {
                    MARK("  progress: iter=%d connected=%llu versions=%llu veracks=%llu signalled=%llu\n",
                         it + 1, (unsigned long long)connected.load(), (unsigned long long)versions.load(),
                         (unsigned long long)veracks.load(), (unsigned long long)signalled.load());
                }
            }
        });
    }
    for (auto& t : ts) t.join();
    std::this_thread::sleep_for(std::chrono::milliseconds(500));  // let the reaper drain
    const size_t left = c.GetNodeCount();
    c.Stop();

    MARK("REACH: arm=h2-wire close=%s iters=%d connected=%llu versions=%llu veracks=%llu signalled=%llu "
         "held_reaped=%llu held_timeout=%llu nodes_left=%zu version_push_found=%llu version_push_missed=%llu "
         "verack_push_found=%llu verack_push_missed=%llu\n",
         close_mode.c_str(), iters, (unsigned long long)connected.load(), (unsigned long long)versions.load(),
         (unsigned long long)veracks.load(), (unsigned long long)signalled.load(),
         (unsigned long long)held_reaped.load(), (unsigned long long)held_timeout.load(), left,
         (unsigned long long)version_push_found.load(), (unsigned long long)version_push_missed.load(),
         (unsigned long long)verack_push_found.load(), (unsigned long long)verack_push_missed.load());
    if (hold_until_reaped && held_reaped.load() == 0) {
        MARK("REACH GUARD FAILED: hold mode never saw the reaper remove a node inside on_verack\n");
        return 3;
    }
    if (veracks.load() == 0) {
        MARK("REACH GUARD FAILED: no handshake ever completed\n");
        return 3;
    }
    if (push_handlers && version_push_found.load() == 0) {
        MARK("REACH GUARD FAILED: --handlers=push never reached PushMessage(int)'s found branch\n");
        return 3;
    }
    MARK("h2-wire: completed with no sanitizer report\n");
    return 0;
}

// ---------------------------------------------------------------------------
// stop-pinned (lane M F1)
// ---------------------------------------------------------------------------
// A thread outside connman (an RPC worker inside PushMessage(int), say) holds a
// pin while CConnman::Stop() runs. The holder uses the node hold_ms after
// StopNodes has seen its pin, then releases. On a tree whose StopNodes frees
// regardless of the count, that use is a heap-use-after-free. Fixed: hold_ms <
// STOPNODES_PIN_DRAIN_MS -> Stop waits for the pin to drain (REACH requires the
// Stop call alone took >= hold_ms - 50); hold_ms > the drain bound -> Stop leaks
// the node (REACH requires Stop returned before the holder used it).
//
// R3-3: the holder may release only after StopNodes has OBSERVED refcount > 0:
// it blocks on the drain seam ("drain wait entered with N pinned"), and REACH
// requires N >= 1. A Stop descheduled until after a timer-based release used to
// find the count at zero and pass vacuously; now the release cannot precede the
// observation, so a descheduled Stop only delays the arm. If the seam never
// fires, the holder still uses the node after DRAIN_SEAM_WAIT_MS (a free that
// skipped the drain is then a sanitizer-visible use) and REACH fails.
//
// R2-2: who owns the node afterwards is read from production, not inferred from
// the requested hold. StopNodes reports every node it leaks to the leak seam;
// the arm frees exactly those, and only after the holder is done. A node
// production did not report is production's to free; the arm never touches it.

// Installs StopNodes' seams for one arm and records the nodes it leaks.
struct StopSeams {
    std::mutex mu;
    std::condition_variable cv;
    std::vector<CNode*> leaked;
    std::atomic<int> faults{0};
    long long drain_n = -1;  // R3-3: N from StopNodes' first "drain wait entered" report; -1 = never
    explicit StopSeams(int fault_stage) {
        g_connman_test_stop_leaked = [this](CNode* p) {
            std::lock_guard<std::mutex> lk(mu);
            leaked.push_back(p);
        };
        g_connman_test_stop_drain_entered = [this](size_t n) {
            {
                std::lock_guard<std::mutex> lk(mu);
                if (drain_n < 0) drain_n = static_cast<long long>(n);
            }
            cv.notify_all();
        };
        if (fault_stage >= 0) {
            g_connman_test_stop_fault = [this, fault_stage](int stage, int) {
                if (stage != fault_stage) return;
                ++faults;
                throw std::runtime_error("injected StopNodes fault");
            };
        }
    }
    ~StopSeams() {
        g_connman_test_stop_fault = nullptr;
        g_connman_test_stop_leaked = nullptr;
        g_connman_test_stop_drain_entered = nullptr;
    }
    // R3-3 handshake: block until StopNodes reports that it has SEEN >= 1 pin (its
    // drain wait is entered), or timeout_ms. Returns N, or -1 if it never reported.
    long long WaitDrainEntered(int timeout_ms) {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [this] { return drain_n >= 0; });
        return drain_n;
    }
    long long DrainN() {
        std::lock_guard<std::mutex> lk(mu);
        return drain_n;
    }
    bool Leaked(const CNode* p) {
        std::lock_guard<std::mutex> lk(mu);
        for (auto* q : leaked) {
            if (q == p) return true;
        }
        return false;
    }
    size_t Count() {
        std::lock_guard<std::mutex> lk(mu);
        return leaked.size();
    }
    // The leaked nodes are the arm's now: free them once nobody uses them.
    void FreeLeaked() {
        std::lock_guard<std::mutex> lk(mu);
        for (auto* q : leaked) delete q;
        leaked.clear();
    }
};

// R3-3: how long a holder waits for StopNodes to report its pin seen. A correct
// StopNodes reports it before its first sleep; this only bounds a broken one.
constexpr int DRAIN_SEAM_WAIT_MS = 5000;

long long MsSince(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
}

int ArmStopPinned(int hold_ms) {
    const bool leak_mode = hold_ms > CConnman::STOPNODES_PIN_DRAIN_MS;
    CConnman c;  // not started: Stop() = StopThreads (nothing to join) + StopNodes
    StopSeams seams(-1);  // after c: uninstalled before ~CConnman runs Stop() again
    auto n = NewNode(c, true);
    const int id = n->id;
    if (!Acc::Insert(c, std::move(n))) return 2;
    CNode* held = Acc::Pin(c, id);
    if (!held) { MARK("stop-pinned: Pin returned null\n"); return 2; }

    const auto t0 = std::chrono::steady_clock::now();
    std::atomic<long long> used_at_ms{-1};
    std::thread holder([&] {
        // R3-3: release only after StopNodes has seen the pin.
        const long long seen = seams.WaitDrainEntered(DRAIN_SEAM_WAIT_MS);
        if (seen < 1) MARK("stop-pinned: StopNodes never reported the pin seen (waited %d ms)\n", DRAIN_SEAM_WAIT_MS);
        std::this_thread::sleep_for(std::chrono::milliseconds(hold_ms));
        used_at_ms.store(MsSince(t0));
        MARK("stop-pinned: holder uses its pinned node %d ms after StopNodes saw the pin\n", hold_ms);
        c.PushMessage(held, Msg());  // production PushMessage(CNode*) -> PushSendMsg
        held->Release();
        MARK("stop-pinned: holder released its pin\n");
    });
    MARK("stop-pinned: Stop() with node %d pinned (hold=%d ms, mode=%s)\n", id, hold_ms,
         leak_mode ? "leak" : "drain");
    const long long stop_start = MsSince(t0);  // the Stop call is timed on its own
    c.Stop();
    const long long stop_end = MsSince(t0);
    const long long stop_ms = stop_end - stop_start;
    // The outcome is read BEFORE anything is freed: production either leaked the
    // node (reported) or freed it itself after the pin drained.
    const bool prod_leaked = seams.Leaked(held);
    const size_t leaked_count = seams.Count();
    MARK("stop-pinned: Stop() took %lld ms; production %s the pinned node (%zu leaked)\n", stop_ms,
         prod_leaked ? "LEAKED" : "did not leak", leaked_count);
    holder.join();
    seams.FreeLeaked();  // exactly what production reported, never `held` by assumption
    const long long drain_n = seams.DrainN();

    bool reached;
    if (leak_mode) {
        // Stop saw the pin, gave up on it and returned while the holder still had it.
        reached = drain_n >= 1 && prod_leaked && leaked_count == 1 &&
                  stop_ms >= CConnman::STOPNODES_PIN_DRAIN_MS - 50 && stop_end < used_at_ms.load();
    } else {
        // Stop saw the pin and waited for the release, which came hold_ms after that.
        reached = drain_n >= 1 && !prod_leaked && leaked_count == 0 && stop_ms >= hold_ms - 50;
    }
    MARK("REACH: arm=stop-pinned mode=%s hold_ms=%d drain_n=%lld stop_ms=%lld stop_end_ms=%lld used_at_ms=%lld "
         "prod_leaked=%d reached=%d\n",
         leak_mode ? "leak" : "drain", hold_ms, drain_n, stop_ms, stop_end, used_at_ms.load(), prod_leaked ? 1 : 0,
         reached ? 1 : 0);
    if (!reached) {
        MARK("REACH GUARD FAILED: Stop() did not %s the pinned node%s\n", leak_mode ? "leak" : "wait for",
             drain_n < 1 ? " (StopNodes never reported the pin seen)" : "");
        return 3;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// stop-clean / stop-held (PR 2, C4; contract A-006)
// ---------------------------------------------------------------------------
// stop-clean: handles are taken and dropped through every lookup that returns the
// pin handle (GetNode, GetNodes, ConnectNode, one move) the way production does,
// and then CConnman::Stop() runs. The pinned count StopNodes computes must be 0:
// every node's count is 0 before Stop, StopNodes never reports a drain wait, it
// leaks nothing, and the log has no "still pinned" line (the driver checks that).
// A handle whose destructor skipped Release() leaves a count above 0 here, which
// no row with a raw AddRef can see.
// stop-held: the paired control. One handle from GetNode stays alive across
// Stop(): StopNodes sees it, waits out its bound, logs the ERROR line and leaks
// exactly that node; the node is still readable through the handle afterwards.
// Ownership afterwards is read from the leak seam, as in stop-pinned.
int ArmStopClean(bool held_control) {
    const char* name = held_control ? "stop-held" : "stop-clean";
    int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { MARK("%s: socket failed\n", name); return 2; }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    socklen_t sl = sizeof(sa);
    if (::bind(lfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 || ::listen(lfd, 4) != 0 ||
        ::getsockname(lfd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0) {
        MARK("%s: listener setup failed\n", name);
        ::close(lfd);
        return 2;
    }
    const uint16_t port = ntohs(sa.sin_port);

    CConnman c;  // not started: Stop() = StopThreads (nothing to join) + StopNodes
    StopSeams seams(-1);  // after c: uninstalled before ~CConnman runs Stop() again
    auto a = NewNode(c, true);
    auto b = NewNode(c, true);
    const int id_a = a->id, id_b = b->id;
    if (!Acc::Insert(c, std::move(a)) || !Acc::Insert(c, std::move(b))) { ::close(lfd); return 2; }

    int connected_id = -1;
    {
        auto by_id = c.GetNode(id_a);
        auto moved = std::move(by_id);  // a move keeps exactly one pin
        auto all = c.GetNodes();
        auto conn = c.ConnectNode(MakeAddr(0x7F000001u, port));
        if (!moved || all.size() < 2 || !conn) {
            MARK("%s: a lookup returned empty (moved=%d nodes=%zu connect=%d)\n", name, moved ? 1 : 0, all.size(),
                 conn ? 1 : 0);
            ::close(lfd);
            return 2;
        }
        connected_id = conn->id;
        MARK("%s: took GetNode(%d), GetNodes() x%zu, ConnectNode() -> node %d\n", name, id_a, all.size(),
             connected_id);
    }  // every handle above is dropped here

    int pre_pinned = 0;
    for (int id : {id_a, id_b, connected_id}) {
        if (Acc::RefCountOf(c, id) > 0) ++pre_pinned;
    }
    MARK("%s: nodes with a count above 0 before Stop: %d\n", name, pre_pinned);

    if (!held_control) {
        c.Stop();
        const long long drain_n = seams.DrainN();
        const size_t leaked_count = seams.Count();
        ::close(lfd);
        MARK("REACH: arm=stop-clean pre_pinned=%d drain_n=%lld leaked=%zu\n", pre_pinned, drain_n, leaked_count);
        if (pre_pinned != 0 || drain_n >= 0 || leaked_count != 0) {
            MARK("REACH GUARD FAILED: a clean shutdown saw a pinned count above 0 (pre=%d drain_n=%lld leaked=%zu)\n",
                 pre_pinned, drain_n, leaked_count);
            return 3;
        }
        MARK("stop-clean: completed with no sanitizer report\n");
        return 0;
    }

    auto held = c.GetNode(id_a);
    if (!held) { MARK("stop-held: GetNode returned empty\n"); ::close(lfd); return 2; }
    CNode* raw = &*held;
    MARK("stop-held: Stop() with node %d held by a handle\n", id_a);
    c.Stop();
    const bool prod_leaked = seams.Leaked(raw);
    const size_t leaked_count = seams.Count();
    const long long drain_n = seams.DrainN();
    // Still readable and still counted: a free would be a sanitizer report here.
    const bool alive = held->id == id_a && held->GetRefCount() > 0;
    MARK("stop-held: after Stop() the held node reads id=%d count=%d; production %s it (%zu leaked)\n", held->id,
         held->GetRefCount(), prod_leaked ? "LEAKED" : "did not leak", leaked_count);
    held = CNodeRef{};  // release the handle, then the node is the arm's to free
    seams.FreeLeaked();
    ::close(lfd);
    MARK("REACH: arm=stop-held drain_n=%lld leaked=%zu prod_leaked=%d alive=%d\n", drain_n, leaked_count,
         prod_leaked ? 1 : 0, alive ? 1 : 0);
    if (drain_n < 1 || !prod_leaked || leaked_count != 1 || !alive) {
        MARK("REACH GUARD FAILED: a held handle was not leaked exactly once\n");
        return 3;
    }
    MARK("stop-held: completed with no sanitizer report\n");
    return 0;
}

// ---------------------------------------------------------------------------
// stop-closethrow / stop-unwind (lane M R2-1)
// ---------------------------------------------------------------------------
// StopNodes has swapped both pools into locals, so it owns every node. A throw
// that leaves that scope destroys the locals and frees a node another thread
// still pins; the holder's later use is a heap-use-after-free.
//   stop-closethrow: every CloseSocket throws (stage 0) while node A is pinned.
//     Fixed: each throw is contained, Stop returns normally, waits for A's pin
//     to drain (the Stop call alone >= hold - 50) and leaks nothing. R3-3: the
//     holder releases only after the drain seam reports A's pin seen (N >= 1,
//     which REACH requires), exactly as in stop-pinned.
//   stop-unwind: a call after the close loop throws (stage 1). Fixed: the
//     catch-all leaks every node still owned (A and B, reported), Stop returns
//     normally, and the arm frees them once the holder is done. The throw comes
//     before the drain, so the seam cannot fire and the holder keeps its timer;
//     the verdict is production's leak report, which no scheduling can fake.
// Any exception reaching the arm is exit 5 (ESCAPED).
int ArmStopFault(int stage, int hold_ms) {
    const char* name = stage == 0 ? "stop-closethrow" : "stop-unwind";
    CConnman c;
    StopSeams seams(stage);  // after c: uninstalled before ~CConnman runs Stop() again
    auto a = NewNode(c, true);
    auto b = NewNode(c, true);
    const int id_a = a->id;
    if (!Acc::Insert(c, std::move(a)) || !Acc::Insert(c, std::move(b))) return 2;
    CNode* held = Acc::Pin(c, id_a);
    if (!held) return 2;

    const auto t0 = std::chrono::steady_clock::now();
    std::thread holder([&] {
        if (stage == 0) {
            const long long seen = seams.WaitDrainEntered(DRAIN_SEAM_WAIT_MS);  // R3-3
            if (seen < 1) MARK("%s: StopNodes never reported the pin seen (waited %d ms)\n", name, DRAIN_SEAM_WAIT_MS);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(hold_ms));
        MARK("%s: holder uses its pinned node after %d ms\n", name, hold_ms);
        c.PushMessage(held, Msg());  // freed by the unwind on a tree that lets the throw out
        held->Release();
    });
    bool escaped = false;
    std::string what;
    const long long stop_start = MsSince(t0);  // the Stop call is timed on its own
    try {
        c.Stop();
    } catch (const std::exception& e) {
        escaped = true;
        what = e.what();
    }
    const long long stop_ms = MsSince(t0) - stop_start;
    if (escaped) MARK("%s: an exception ESCAPED Stop(): %s\n", name, what.c_str());
    const bool prod_leaked = seams.Leaked(held);
    const size_t leaked_count = seams.Count();
    holder.join();
    seams.FreeLeaked();
    const long long drain_n = seams.DrainN();

    bool reached;
    if (stage == 0) {
        reached = drain_n >= 1 && seams.faults.load() == 2 && !prod_leaked && leaked_count == 0 &&
                  stop_ms >= hold_ms - 50;
    } else {
        reached = seams.faults.load() == 1 && prod_leaked && leaked_count == 2;
    }
    MARK("REACH: arm=%s faults=%d drain_n=%lld stop_ms=%lld prod_leaked=%d leaked=%zu escaped=%d reached=%d\n",
         name, seams.faults.load(), drain_n, stop_ms, prod_leaked ? 1 : 0, leaked_count, escaped ? 1 : 0,
         reached ? 1 : 0);
    if (escaped) return 5;
    if (!reached) {
        MARK("REACH GUARD FAILED: %s\n",
             stage == 0 ? "a contained CloseSocket throw did not leave the drain intact"
                        : "the catch-all did not leak every node it owned");
        return 3;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// stop-unjoined (lane M R2-4, R3-1)
// ---------------------------------------------------------------------------
// StopNodes called while the socket handler still runs. Fixed (R3-1): StopNodes
// checks joinable() BEFORE any teardown and returns having done nothing (ERROR
// line). The fixture wires a real CPeerManager (RegisterNode puts every node in
// pm.node_refs, as in production) and holds:
//   P  pinned, reaped by the running socket handler into m_nodes_disconnected;
//   Q  UNPINNED, in m_nodes; a consumer thread uses it through the raw pointer
//      CPeerManager::GetNode returns (no pin), across StopNodes and once after;
//   R  pinned, in m_nodes;
//   a listen socket (a real fd).
// REACH: after the unjoined StopNodes, Q and R are still in m_nodes, P is still
// parked, nothing was leaked, no drain started, the listen fd is still the
// connman's and still open, and the consumer used Q. A tree that swaps m_nodes on
// this path (the a0f55e0c shape) frees Q under the consumer (heap-use-after-free)
// and takes R; a tree that also swaps the pool races the reaper for P.
int ArmStopUnjoined() {
    CPeerManager pm("");  // outlives c
    CConnman c;
    c.SetTestPeerManager(pm);
    StopSeams seams(-1);
    auto p = NewNode(c, true);
    auto q = NewNode(c, true);
    auto r = NewNode(c, true);
    const int id_p = p->id;
    const int id_q = q->id;
    const int id_r = r->id;
    if (!Acc::Insert(c, std::move(p)) || !Acc::Insert(c, std::move(q)) || !Acc::Insert(c, std::move(r))) return 2;
    CNode* held = Acc::Pin(c, id_p);
    CNode* r_held = Acc::Pin(c, id_r);
    if (!held || !r_held || !pm.GetNode(id_q)) {
        MARK("stop-unjoined: fixture setup failed\n");
        return 2;
    }
    const int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) return 2;
    Acc::SetListenSocket(c, listen_fd);
    Acc::StartSocketHandlerReaper(c);
    c.DisconnectNode(id_p, "unjoined");
    for (int i = 0; i < 2000 && Acc::InNodes(c, id_p); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));  // the reaper parks P in the pool
    const bool reaped = !Acc::InNodes(c, id_p);

    // The peer-manager consumer: CPeerManager::GetNode's raw, unpinned CNode*,
    // used continuously across StopNodes and once more after it has returned.
    std::atomic<bool> stop_returned{false};
    std::atomic<bool> consumer_started{false};
    std::atomic<long long> uses{0};
    // Strict post-return marker: `last` is read BEFORE the lookup and use, and
    // stop_returned is stored only after StopNodes has returned, so a use made
    // with last==true happened after StopNodes returned. Counting those uses
    // makes "used Q after StopNodes returned" a measured fact, not a polling
    // race.
    std::atomic<long long> post_return_uses{0};
    std::thread consumer([&] {
        for (;;) {
            const bool last = stop_returned.load();
            // A CPeerManager::GetNode consumer that keeps a raw pointer and NOT the pin
            // (the arm models the unpinned use; the handle is dropped at once).
            CNode* n = nullptr;
            {
                auto h = pm.GetNode(id_q);
                if (h) n = &*h;
            }
            if (n) {
                c.PushMessage(n, Msg());  // production PushMessage(CNode*) -> PushSendMsg
                uses.fetch_add(1);
                if (last) post_return_uses.fetch_add(1);
            }
            consumer_started.store(true);
            if (last) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });
    while (!consumer_started.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));

    MARK("stop-unjoined: StopNodes() with the socket handler running: P=%d parked pinned, Q=%d unpinned in use, "
         "R=%d pinned, listen fd %d\n", id_p, id_q, id_r, listen_fd);
    c.StopNodes();
    const bool q_in_nodes = Acc::InNodes(c, id_q);
    const bool r_in_nodes = Acc::InNodes(c, id_r);
    const bool listen_kept = Acc::ListenSocketIs(c, listen_fd) && ::fcntl(listen_fd, F_GETFD) != -1;
    const size_t leaked_count = seams.Count();
    const long long drain_n = seams.DrainN();
    stop_returned.store(true);
    consumer.join();
    c.StopThreads();  // interrupts and joins the reaper: the pool is single-threaded from here
    const bool still_parked = Acc::InDisconnectedPool(c, held);
    MARK("REACH: arm=stop-unjoined reaped=%d still_parked=%d q_in_nodes=%d r_in_nodes=%d listen_kept=%d "
         "leaked=%zu drain_n=%lld consumer_uses=%lld\n",
         reaped ? 1 : 0, still_parked ? 1 : 0, q_in_nodes ? 1 : 0, r_in_nodes ? 1 : 0, listen_kept ? 1 : 0,
         leaked_count, drain_n, uses.load());
    held->Release();
    r_held->Release();
    c.StopNodes();       // joined now: closes the listen fd, takes both pools, frees every node it still owns
    seams.FreeLeaked();  // whatever production leaked (only on a broken tree) is the arm's now
    if (!reaped) {
        MARK("REACH GUARD FAILED: the reaper never parked node %d\n", id_p);
        return 3;
    }
    if (!still_parked) {
        MARK("REACH GUARD FAILED: StopNodes took m_nodes_disconnected while the socket handler ran\n");
        return 3;
    }
    if (!q_in_nodes || !r_in_nodes || leaked_count != 0 || drain_n >= 0) {
        MARK("REACH GUARD FAILED: StopNodes took m_nodes while the socket handler ran\n");
        return 3;
    }
    if (!listen_kept) {
        MARK("REACH GUARD FAILED: StopNodes closed the listen socket while the socket handler ran\n");
        return 3;
    }
    if (uses.load() == 0) {
        MARK("REACH GUARD FAILED: the peer-manager consumer never used Q\n");
        return 3;
    }
    if (post_return_uses.load() == 0) {
        MARK("REACH GUARD FAILED: the consumer made no use of Q after StopNodes returned\n");
        return 3;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// f4-throwlog (lane M F4)
// ---------------------------------------------------------------------------
// Every console write throws (an ERROR log line goes to std::cerr's buffer,
// util/logging.cpp WriteToConsole), and the phase-2 dispatch throws through the
// test-only seam, so DisconnectNodes' catch handler runs its diagnostic. If that
// diagnostic can throw, the exception leaves DisconnectNodes and `detached` frees
// every node it holds, including one another thread has pinned; the arm then
// uses that pinned node (heap-use-after-free) and also exits 5 (ESCAPED).
struct ThrowingBuf : std::streambuf {
    std::atomic<int> throws{0};
    int overflow(int) override { ++throws; throw std::runtime_error("injected log sink fault"); }
    std::streamsize xsputn(const char*, std::streamsize) override {
        ++throws;
        throw std::runtime_error("injected log sink fault");
    }
};

int ArmF4ThrowLog() {
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_ERROR);
    CConnman c;
    auto a = NewNode(c, true);
    auto b = NewNode(c, true);
    const int id_a = a->id, id_b = b->id;
    if (!Acc::Insert(c, std::move(a)) || !Acc::Insert(c, std::move(b))) return 2;
    CNode* held = Acc::Pin(c, id_a);  // another thread's pin, still live through the reap
    if (!held) return 2;
    c.DisconnectNode(id_a, "f4");
    c.DisconnectNode(id_b, "f4");

    ThrowingBuf tb;
    std::streambuf* cerr_orig = std::cerr.rdbuf(&tb);
    g_connman_test_dispatch_fault = [](int) { throw std::runtime_error("injected dispatch fault"); };
    bool escaped = false;
    std::string what;
    try {
        Acc::Reap(c);  // production DisconnectNodes
    } catch (const std::exception& e) {
        escaped = true;
        what = e.what();
    }
    g_connman_test_dispatch_fault = nullptr;
    std::cerr.rdbuf(cerr_orig);
    if (escaped) MARK("f4: an exception ESCAPED DisconnectNodes: %s\n", what.c_str());

    MARK("f4: using the pinned node %d after the reap\n", id_a);
    c.PushMessage(held, Msg());  // freed by `detached`'s unwind on a tree where the log threw out
    held->Release();
    Acc::Reap(c);  // the pool now frees it (count 0)

    MARK("REACH: arm=f4-throwlog sink_throws=%d escaped=%d\n", tb.throws.load(), escaped ? 1 : 0);
    if (tb.throws.load() == 0) {
        MARK("REACH GUARD FAILED: no catch-handler diagnostic reached the throwing sink\n");
        return 3;
    }
    if (escaped) return 5;
    return 0;
}

// ---------------------------------------------------------------------------
// release-underflow (lane M F8)
// ---------------------------------------------------------------------------
// An unbalanced Release() on a node whose count is 0 must stop the process
// (CNode::Release, node.cpp). The driver expects the abort and its FATAL line;
// a tree without the check wraps the count to -1 and the arm exits 6.
int ArmReleaseUnderflow() {
    CConnman c;  // only for a node id
    auto n = NewNode(c, true);
    MARK("release-underflow: Release() on node %d with count %d\n", n->id, n->GetRefCount());
    n->Release();
    MARK("UNDERFLOW NOT CAUGHT: Release() returned; the count is now wrapped\n");
    return 6;
}

// ---------------------------------------------------------------------------
// snap-getnodes / snap-getnode-load / snap-locked (PR 2, C0)
// ---------------------------------------------------------------------------
// The shapes the unpinned census sites have: a lookup (GetNodes / GetNode) whose
// result is used after cs_vNodes was released. These arms are written so the SAME
// source compiles against both the raw return types (a tree before the pin handle:
// the arm is flagged) and CNodeRef / std::vector<CNodeRef> (a tree with it: the
// arm is clean): every use goes through `auto`, `operator->` and a bool test.
//   snap-getnodes     GetNodes loop: IsConnected, W us of work, then nVersion and a
//                     push by id (models BroadcastDNASample and the maintenance
//                     and RPC GetNodes loops).
//   snap-getnode-load GetNode(id), W us, one atomic load (models the broadcaster
//                     worker, the IBD coordinator and getpeerinfo).
//   snap-locked       NEGATIVE CONTROL for snap-getnodes: identical reads and work
//                     with the lookup AND the use under cs_vNodes. Clean and REACH
//                     on every tree.
// The churn is h1-race's: insert, production DisconnectNode, production
// DisconnectNodes.
__attribute__((noinline)) int ArmSnap(const std::string& mode, int seconds, int readers, int work_us) {
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_ERROR);
    MARK("snap: arm=%s readers=%d seconds=%d work_us=%d\n", mode.c_str(), readers, seconds, work_us);
    CConnman c;
    std::atomic<int> current{-1};
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> uses{0}, misses{0}, reaped{0};
    auto work = [work_us] {
        if (work_us <= 0) return;
        const auto until = std::chrono::steady_clock::now() + std::chrono::microseconds(work_us);
        while (std::chrono::steady_clock::now() < until) {}
    };
    std::vector<std::thread> ts;
    for (int t = 0; t < readers; ++t) {
        ts.emplace_back([&] {
            volatile long sink = 0;
            while (!stop.load(std::memory_order_relaxed)) {
                if (mode == "snap-getnodes") {
                    auto nodes = c.GetNodes();
                    if (nodes.empty()) { misses.fetch_add(1, std::memory_order_relaxed); continue; }
                    for (auto& n : nodes) {
                        if (!n || !n->IsConnected()) { misses.fetch_add(1, std::memory_order_relaxed); continue; }
                        work();
                        sink += n->nVersion;
                        c.PushMessage(n->id, Msg());
                        uses.fetch_add(1, std::memory_order_relaxed);
                    }
                } else if (mode == "snap-locked") {
                    bool any = false;
                    Acc::ForEachLocked(c, [&](CNode* n) {
                        any = true;
                        if (!n->IsConnected()) return;
                        work();
                        sink += n->nVersion;
                        n->PushSendMsg(Msg());
                        uses.fetch_add(1, std::memory_order_relaxed);
                    });
                    if (!any) misses.fetch_add(1, std::memory_order_relaxed);
                } else {  // snap-getnode-load
                    const int id = current.load(std::memory_order_relaxed);
                    if (id < 0) continue;
                    auto p = c.GetNode(id);
                    if (!p) { misses.fetch_add(1, std::memory_order_relaxed); continue; }
                    work();
                    if (!p->fDisconnect.load()) uses.fetch_add(1, std::memory_order_relaxed);
                    else misses.fetch_add(1, std::memory_order_relaxed);
                }
            }
            (void)sink;
        });
    }
    std::mt19937 rng(12345);
    std::uniform_int_distribution<int> spin(0, 2000);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (std::chrono::steady_clock::now() < deadline) {
        auto n = NewNode(c, true);
        const int id = n->id;
        if (!Acc::Insert(c, std::move(n))) { stop.store(true); for (auto& t : ts) t.join(); return 2; }
        current.store(id, std::memory_order_relaxed);
        for (volatile int i = 0, k = spin(rng); i < k; ++i) {}
        c.DisconnectNode(id);
        Acc::Reap(c);
        reaped.fetch_add(1);
    }
    stop.store(true);
    for (auto& t : ts) t.join();
    Acc::Reap(c);
    MARK("REACH: arm=%s reaped=%llu uses=%llu misses=%llu readers=%d seconds=%d work_us=%d\n",
         mode.c_str(), (unsigned long long)reaped.load(), (unsigned long long)uses.load(),
         (unsigned long long)misses.load(), readers, seconds, work_us);
    if (reaped.load() == 0 || uses.load() == 0) {
        MARK("REACH GUARD FAILED\n");
        return 3;
    }
    MARK("snap: completed with no sanitizer report\n");
    return 0;
}

// ---------------------------------------------------------------------------
// dna-snap / dna-snap-ctl (PR 2, C3)
// ---------------------------------------------------------------------------
// BroadcastDNASample's snapshot step (node/dna_broadcast.h, the header both node
// programs call). A-009: the pin vector GetNodes() returned is destroyed BEFORE the
// first per-peer callback runs, which is where CreateDNAIdentResMessage is called.
// The proof is a count: each node's GetRefCount() is read inside the callback and must
// equal the value read before the call (no pin outstanding). The counter is the
// refcount itself, which Release() decrements.
//   dna-snap      the production helper. Every callback sees the baseline count.
//   dna-snap-ctl  PAIRED CONTROL: the same call while the arm holds a GetNodes() vector
//                 of its own, standing in for a loop that kept its pins. The callback
//                 must see the count ABOVE baseline, so the same build can see the class.
__attribute__((noinline)) int ArmDnaSnap(bool control) {
    const char* name = control ? "dna-snap-ctl" : "dna-snap";
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_ERROR);
    CConnman c;
    std::vector<int> ids;
    for (int i = 0; i < 4; ++i) {
        auto n = NewNode(c, true);
        n->nVersion = 70000 + i;
        ids.push_back(n->id);
        if (!Acc::Insert(c, std::move(n))) { MARK("%s: Insert refused\n", name); return 2; }
    }
    std::vector<int> baseline;
    {
        auto pins = c.GetNodes();
        if (pins.size() != ids.size()) { MARK("%s: expected %zu nodes, got %zu\n", name, ids.size(), pins.size()); return 2; }
        for (auto& p : pins) baseline.push_back(p->GetRefCount() - 1);  // minus this pin
    }
    int callbacks = 0, at_baseline = 0, above = 0;
    {
        decltype(c.GetNodes()) held;
        if (control) held = c.GetNodes();
        ForEachConnectedPeerSnapshot(c, [&](const DnaPeerSnapshot& s) {
            ++callbacks;
            auto p = c.GetNode(s.id);
            const int now = p->GetRefCount() - 1;  // minus the pin just taken
            const int base = baseline[callbacks - 1];
            if (now == base) ++at_baseline;
            else if (now > base) ++above;
        });
    }
    MARK("%s: callbacks=%d at_baseline=%d above_baseline=%d\n", name, callbacks, at_baseline, above);
    Acc::Reap(c);
    const bool ok = callbacks == 4 && (control ? (above == 4 && at_baseline == 0)
                                               : (at_baseline == 4 && above == 0));
    if (!ok) { MARK("%s: FAILED\n", name); return 3; }
    MARK("REACH: arm=%s callbacks=%d\n", name, callbacks);
    return 0;
}

// ---------------------------------------------------------------------------
// stop-pm-detached / stop-pm-detached-ctl / stop-pm-held (port-review F-1)
// ---------------------------------------------------------------------------
// CPeerManager::GetNode pins from node_refs, which StopNodes does not touch; the owner
// of both objects calls DetachAllNodes() before it stops the nodes.
//   stop-pm-detached      nodes registered with a real CPeerManager, DetachAllNodes(),
//                         Stop(): GetNode(id) is empty for every id. Clean.
//   stop-pm-detached-ctl  PAIRED CONTROL: the same without the detach call. StopNodes frees
//                         the nodes, node_refs still holds them, and GetNode(id) pins freed
//                         memory: the sanitizer flags it.
//   stop-pm-held          a handle taken through GetNode BEFORE DetachAllNodes() and kept
//                         across Stop(): the drain is entered, the ERROR line is logged,
//                         exactly that node is leaked and it is still readable.
__attribute__((noinline)) int ArmStopPm(const std::string& arm) {
    const bool held_mode = arm == "stop-pm-held";
    const bool control = arm == "stop-pm-detached-ctl";
    const char* name = arm.c_str();
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_ERROR);
    CPeerManager pm("");
    CConnman c;  // not started: Stop() = StopThreads (nothing to join) + StopNodes
    c.SetTestPeerManager(pm);
    StopSeams seams(-1);  // after c: uninstalled before ~CConnman runs Stop() again
    std::vector<int> ids;
    for (int i = 0; i < 3; ++i) {
        auto n = NewNode(c, true);
        ids.push_back(n->id);
        if (!Acc::Insert(c, std::move(n))) { MARK("%s: RegisterNode refused\n", name); return 2; }
    }
    MARK("%s: registered %zu nodes with the peer manager\n", name, ids.size());

    if (held_mode) {
        auto held = pm.GetNode(ids[0]);
        if (!held) { MARK("%s: GetNode returned empty\n", name); return 2; }
        CNode* raw = &*held;
        pm.DetachAllNodes();
        MARK("%s: detached; Stop() with node %d held by a handle\n", name, ids[0]);
        c.Stop();
        const bool prod_leaked = seams.Leaked(raw);
        const size_t leaked_count = seams.Count();
        const long long drain_n = seams.DrainN();
        const bool alive = held->id == ids[0] && held->GetRefCount() > 0;
        MARK("%s: after Stop() the held node reads id=%d count=%d; production %s it (%zu leaked)\n", name,
             held->id, held->GetRefCount(), prod_leaked ? "LEAKED" : "did not leak", leaked_count);
        held = CNodeRef{};
        seams.FreeLeaked();
        MARK("REACH: arm=%s drain_n=%lld leaked=%zu prod_leaked=%d alive=%d\n", name, drain_n, leaked_count,
             prod_leaked ? 1 : 0, alive ? 1 : 0);
        if (drain_n < 1 || !prod_leaked || leaked_count != 1 || !alive) {
            MARK("REACH GUARD FAILED: a handle taken before the detach was not leaked exactly once\n");
            return 3;
        }
        MARK("%s: completed with no sanitizer report\n", name);
        return 0;
    }

    if (!control) pm.DetachAllNodes();
    c.Stop();
    const size_t leaked_count = seams.Count();
    MARK("%s: Stop() done (%zu leaked); looking every node up through the peer manager\n", name, leaked_count);
    int found = 0;
    for (int id : ids) {
        if (control) MARK("%s: lookup of node %d with no detach (reads freed memory)\n", name, id);
        auto h = pm.GetNode(id);
        if (h) ++found;
    }
    MARK("REACH: arm=%s found=%d leaked=%zu\n", name, found, leaked_count);
    if (!control && (found != 0 || leaked_count != 0)) {
        MARK("REACH GUARD FAILED: a lookup after detach + Stop returned a handle (found=%d leaked=%zu)\n", found,
             leaked_count);
        return 3;
    }
    MARK("%s: completed with no sanitizer report\n", name);
    return 0;
}

// ---------------------------------------------------------------------------
// pm-pin / pm-pin-ctl (PR 2, C0)
// ---------------------------------------------------------------------------
// CPeerManager::GetNode (cs_nodes released on return) held while the production
// reaper runs DisconnectNode + DisconnectNodes to completion, then read.
//   pm-pin      reads through the handle it took. A tree without the pin handle
//               flags (the node is freed); a tree with it is clean (the pin keeps
//               the node in the disconnected pool). Real CPeerManager through
//               SetTestPeerManager, as h2-forced does.
//   pm-pin-ctl  PAIRED CONTROL: the same sequence, but the handle is dropped and
//               the pool swept again before the read, which goes through a pointer
//               copied at the start. Flags on every tree: the same build can see
//               the class. (`&*p` is a CNode* for a raw pointer and for CNodeRef.)
__attribute__((noinline)) int ArmPmPin(bool control) {
    const char* name = control ? "pm-pin-ctl" : "pm-pin";
    // C4b: show the DEBUG park line from DisconnectNodes (the node default is INFO).
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_DEBUG);
    CPeerManager pm("");
    CConnman c;
    c.SetTestPeerManager(pm);  // DisconnectNodes -> OnPeerDisconnected -> RemoveNode

    auto n = NewNode(c, true);
    const int id = n->id;
    if (!Acc::Insert(c, std::move(n))) { MARK("%s: RegisterNode refused\n", name); return 2; }
    auto p = pm.GetNode(id);
    if (!p) { MARK("%s: CPeerManager::GetNode returned empty\n", name); return 2; }
    CNode* raw = &*p;
    MARK("%s: holder took the handle for node %d\n", name, id);

    std::thread reaper([&] {
        c.DisconnectNode(id, name);
        Acc::Reap(c);
    });
    reaper.join();
    const bool detached = !Acc::InNodes(c, id);
    MARK("%s: reaper ran DisconnectNodes to completion (node %d detached=%d)\n", name, id, detached ? 1 : 0);
    if (!detached) return 3;

    volatile int seen = 0;
    if (control) {
        p = decltype(p){};  // drop the pin
        Acc::Reap(c);       // the pool sweep now frees it
        MARK("%s: holder now reads through the copied pointer\n", name);
        seen = raw->id;
    } else {
        MARK("%s: holder now reads through the handle it holds\n", name);
        seen = p->id;
    }
    (void)seen;
    p = decltype(p){};
    Acc::Reap(c);  // pool sweep: count 0 -> freed
    MARK("REACH: arm=%s node=%d detached_before_read=1\n", name, id);
    MARK("%s: completed with no sanitizer report\n", name);
    return 0;
}

// ---------------------------------------------------------------------------
// connect-load (PR 2, C0)
// ---------------------------------------------------------------------------
// CConnman::ConnectNode on a loopback listener; a second thread marks the node
// for disconnect and runs the production reaper; the caller then reads `id` from
// what ConnectNode returned. Flags on a tree where ConnectNode returns a raw
// CNode*; clean where it returns the pinned handle.
__attribute__((noinline)) int ArmConnectLoad() {
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_ERROR);
    int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { MARK("connect-load: socket failed\n"); return 2; }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    socklen_t sl = sizeof(sa);
    if (::bind(lfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 || ::listen(lfd, 4) != 0 ||
        ::getsockname(lfd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0) {
        MARK("connect-load: listener setup failed\n");
        ::close(lfd);
        return 2;
    }
    const uint16_t port = ntohs(sa.sin_port);

    CConnman c;  // not started; m_peer_manager null (DispatchPeer* tolerate it)
    auto p = c.ConnectNode(MakeAddr(0x7F000001u, port));
    if (!p) { MARK("connect-load: ConnectNode returned empty\n"); ::close(lfd); return 2; }
    const int id = p->id;
    MARK("connect-load: holder took the ConnectNode result for node %d\n", id);

    std::thread reaper([&c, id] {
        c.DisconnectNode(id, "connect-load");
        Acc::Reap(c);
    });
    reaper.join();
    const bool detached = !Acc::InNodes(c, id);
    MARK("connect-load: reaper ran DisconnectNodes to completion (node %d detached=%d)\n", id, detached ? 1 : 0);
    if (!detached) { ::close(lfd); return 3; }

    MARK("connect-load: holder now reads id\n");
    volatile int seen = p->id;
    (void)seen;
    p = decltype(p){};
    Acc::Reap(c);
    ::close(lfd);
    MARK("REACH: arm=connect-load node=%d detached_before_read=1\n", id);
    MARK("connect-load: completed with no sanitizer report\n");
    return 0;
}

// ---------------------------------------------------------------------------
// pm-getnode-load / connect-reap-load (red-team M-1)
// ---------------------------------------------------------------------------
// The pin taken INSIDE the lookup's lock, under concurrent load. A lookup that took the
// pin after releasing its lock would let the reaper free the node between the two; the
// rows above never look a node up while a reaper runs, so they cannot see it.
//   pm-getnode-load    A real CPeerManager (SetTestPeerManager). One thread keeps inserting
//                      nodes (registered with the peer manager), one reaper thread keeps
//                      marking the live nodes for disconnect and running the production
//                      DisconnectNodes, and R reader threads call pm.GetNode(id) for the
//                      current id and read through the handle. REACH needs at least 1000
//                      reaper calls, 1000 non-empty handles and 1000 empty ones. Each
//                      reader asks for current - (i % 128), where i is its own iteration
//                      count: the inserter keeps about 64 nodes live ahead of the reaper,
//                      so a window of 128 (twice that lead) puts about half the lookups
//                      on live ids and half on reaped ones. The inserter checks that ids
//                      are consecutive (the window assumes it) and the row fails if not.
//                      Lookups of one id happened on both sides of a reap, many times. It does not
//                      show that a lookup was in flight at the moment of a reap; the
//                      sanitizer rows decide that. The inserter must still be running at
//                      the end (a refused insert fails the row).
//   connect-reap-load  C caller threads call ConnectNode against a loopback listener (a
//                      drain thread accepts) and read through the first handle at once,
//                      while the reaper thread does the same marking and sweeping. Same
//                      REACH guard. ConnectNode returns empty for a duplicate, which
//                      counts as an empty handle; callers pause 100 microseconds after an
//                      empty result so the loopback source ports are not used up.
__attribute__((noinline)) int ArmPinLookupLoad(bool connect, int seconds, int readers) {
    const char* name = connect ? "connect-reap-load" : "pm-getnode-load";
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_ERROR);
    MARK("%s: readers=%d seconds=%d\n", name, readers, seconds);
    CPeerManager pm("");
    CConnman c;
    c.SetTestPeerManager(pm);  // DisconnectNodes -> OnPeerDisconnected -> RemoveNode, as in production
    int lfd = -1;
    uint16_t port = 0;
    if (connect) {
        lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        socklen_t sl = sizeof(sa);
        if (lfd < 0 || ::bind(lfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 || ::listen(lfd, 128) != 0 ||
            ::getsockname(lfd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0) {
            MARK("%s: listener setup failed\n", name);
            if (lfd >= 0) ::close(lfd);
            return 2;
        }
        const int fl = ::fcntl(lfd, F_GETFL, 0);
        if (fl < 0 || ::fcntl(lfd, F_SETFL, fl | O_NONBLOCK) < 0) {
            MARK("%s: listener setup failed (fcntl)\n", name);
            ::close(lfd);
            return 2;
        }
        port = ntohs(sa.sin_port);
    }
    std::atomic<int> current{-1};
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> full{0}, empty{0}, reaped{0}, inserted{0};
    std::vector<std::thread> ts;
    for (int t = 0; t < readers; ++t) {
        ts.emplace_back([&] {
            volatile long sink = 0;
            uint64_t iter = 0;
            while (!stop.load(std::memory_order_relaxed)) {
                ++iter;
                if (connect) {
                    auto p = c.ConnectNode(MakeAddr(0x7F000001u, port));
                    if (!p) {
                        empty.fetch_add(1, std::memory_order_relaxed);
                        std::this_thread::sleep_for(std::chrono::microseconds(100));
                        continue;
                    }
                    sink += p->id;  // first read through the returned handle
                    full.fetch_add(1, std::memory_order_relaxed);
                } else {
                    // Node ids are consecutive (one inserter; the inserter sets ids_gap if not),
                    // and the inserter stays at most about 64 nodes ahead of the reaper. Ask
                    // for an id spread over the last 128: about half are still live, about
                    // half were reaped already, and the ones between are being reaped now.
                    const int cur = current.load(std::memory_order_relaxed);
                    if (cur < 0) continue;
                    const int id = cur - static_cast<int>(iter % 128);
                    if (id < 0) continue;
                    auto p = pm.GetNode(id);
                    if (!p) { empty.fetch_add(1, std::memory_order_relaxed); continue; }
                    sink += p->id;
                    if (!p->fDisconnect.load()) sink += p->nVersion;
                    full.fetch_add(1, std::memory_order_relaxed);
                }
            }
            (void)sink;
        });
    }
    std::thread drain;
    if (connect) {
        drain = std::thread([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                int fd = ::accept(lfd, nullptr, nullptr);
                if (fd >= 0) ::close(fd);
                else std::this_thread::sleep_for(std::chrono::microseconds(50));
            }
        });
    }
    std::atomic<bool> inserter_refused{false};
    std::atomic<bool> ids_gap{false};
    std::thread inserter;
    if (!connect) {
        inserter = std::thread([&] {
            int prev = -1;
            while (!stop.load(std::memory_order_relaxed)) {
                if (inserted.load() > reaped.load() + 64) { std::this_thread::yield(); continue; }
                auto n = NewNode(c, true);
                const int id = n->id;
                if (prev >= 0 && id != prev + 1) ids_gap.store(true);
                prev = id;
                if (!Acc::Insert(c, std::move(n))) {
                    if (!stop.load()) inserter_refused.store(true);
                    break;
                }
                inserted.fetch_add(1, std::memory_order_relaxed);
                current.store(id, std::memory_order_relaxed);
            }
        });
    }
    std::thread reaper([&] {
        while (!stop.load(std::memory_order_relaxed)) {
            for (int id : Acc::Ids(c)) {
                c.DisconnectNode(id, name);
                reaped.fetch_add(1, std::memory_order_relaxed);
            }
            Acc::Reap(c);
        }
    });
    std::this_thread::sleep_for(std::chrono::seconds(seconds));
    stop.store(true);
    for (auto& t : ts) t.join();
    if (drain.joinable()) drain.join();
    if (inserter.joinable()) inserter.join();
    reaper.join();
    for (int i = 0; i < 4; ++i) Acc::Reap(c);
    if (lfd >= 0) ::close(lfd);
    MARK("REACH: arm=%s inserted=%llu reaped=%llu full=%llu empty=%llu readers=%d seconds=%d\n", name,
         (unsigned long long)inserted.load(), (unsigned long long)reaped.load(), (unsigned long long)full.load(),
         (unsigned long long)empty.load(), readers, seconds);
    if (inserter_refused.load()) {
        MARK("REACH GUARD FAILED: the inserter left its loop on a refused insert before stop was set\n");
        return 3;
    }
    if (ids_gap.load()) {
        MARK("REACH GUARD FAILED: node ids were not consecutive, so the 128-id window does not span the live/reaped boundary\n");
        return 3;
    }
    const uint64_t want_empty = connect ? 1 : 1000;
    if (reaped.load() < 1000 || full.load() < 1000 || empty.load() < want_empty) {
        MARK("REACH GUARD FAILED: want reaped >= 1000, non-empty handles >= 1000 and empty handles >= %llu "
             "(pm-getnode-load needs 1000 empty; connect-reap-load needs 1)\n",
             (unsigned long long)want_empty);
        return 3;
    }
    MARK("%s: completed with no sanitizer report\n", name);
    return 0;
}

// ---------------------------------------------------------------------------
// crawl (PR 2, C0): LOAD GENERATOR for scripts, not a driver arm
// ---------------------------------------------------------------------------
// behavioral_validator_pin.sh uses this binary as its crawler client: --clients
// threads each open a TCP connection to 127.0.0.1:<port>, send a VERSION built by
// the production CreateVersionMessage plus a VERACK, and close, paced so the total
// is about <rate> connections per second for <seconds>. Prints one REACH line with
// the rate actually achieved; exit 3 when it is below 80% of the target (a load
// loop that cannot show its rate is a FAIL). Touches no node it did not dial.
int ArmCrawl(int port, int clients, int rate, int seconds) {
    CPeerManager pm("");
    CNetMessageProcessor mp(pm);
    std::mutex mu;
    auto make_version = [&] {
        std::lock_guard<std::mutex> lk(mu);
        return mp.CreateVersionMessage(MakeAddr(0x7F000001u, static_cast<uint16_t>(port)), MakeAddr(0x7F000001u, 0));
    };
    std::vector<uint8_t> bytes = Wire(make_version());
    std::vector<uint8_t> va = Wire(CNetMessage("verack", {}));
    bytes.insert(bytes.end(), va.begin(), va.end());
    MARK("crawl: port=%d clients=%d target_rate=%d seconds=%d\n", port, clients, rate, seconds);
    std::atomic<uint64_t> connects{0}, sent{0};
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::seconds(seconds);
    const auto per_conn = std::chrono::microseconds(1000000LL * clients / (rate > 0 ? rate : 1));
    std::vector<std::thread> ts;
    for (int t = 0; t < clients; ++t) {
        ts.emplace_back([&] {
            auto next = std::chrono::steady_clock::now();
            while (std::chrono::steady_clock::now() < deadline) {
                next += per_conn;
                int fd = ::socket(AF_INET, SOCK_STREAM, 0);
                if (fd >= 0) {
                    sockaddr_in sa{};
                    sa.sin_family = AF_INET;
                    sa.sin_port = htons(static_cast<uint16_t>(port));
                    sa.sin_addr.s_addr = htonl(0x7F000001u);
                    if (::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
                        connects.fetch_add(1);
                        if (SendAll(fd, bytes)) sent.fetch_add(1);
                    }
                    ::close(fd);
                }
                std::this_thread::sleep_until(next);
            }
        });
    }
    for (auto& t : ts) t.join();
    const double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    const double got = el > 0 ? static_cast<double>(connects.load()) / el : 0;
    MARK("REACH: crawl connects=%llu sent=%llu seconds=%.1f rate=%.1f target=%d\n",
         (unsigned long long)connects.load(), (unsigned long long)sent.load(), el, got, rate);
    return got >= 0.8 * rate ? 0 : 3;
}

}  // namespace

int main(int argc, char** argv) {
    const std::string arm = ArgValue(argc, argv, "arm", "");
    MARK("=== cnode_uaf_arms: arm=%s ===\n", arm.c_str());
    PrintSanitizer();

    Dilithion::ChainParams params = Dilithion::ChainParams::Regtest();
    Dilithion::g_chainParams = &params;

    if (arm == "control") return ArmControl();
    if (arm == "h1-race" || arm == "h1-fornode" || arm == "f2-broadcast") {
        return ArmH1(arm == "h1-race" ? H1Mode::PUSH : arm == "h1-fornode" ? H1Mode::FORNODE : H1Mode::BROADCAST,
                     std::atoi(ArgValue(argc, argv, "seconds", "20").c_str()),
                     std::atoi(ArgValue(argc, argv, "pushers", "4").c_str()));
    }
    if (arm == "h2-forced") return ArmH2Forced();
    if (arm == "h2-wire") {
        return ArmH2Wire(std::atoi(ArgValue(argc, argv, "iters", "2000").c_str()),
                         std::atoi(ArgValue(argc, argv, "clients", "4").c_str()),
                         ArgValue(argc, argv, "close", "signal"),
                         std::atoi(ArgValue(argc, argv, "verack-work-us", "0").c_str()),
                         std::atoi(ArgValue(argc, argv, "pace-us", "0").c_str()),
                         ArgValue(argc, argv, "handlers", "none") == "push");
    }
    if (arm == "stop-pinned") return ArmStopPinned(std::atoi(ArgValue(argc, argv, "hold-ms", "300").c_str()));
    if (arm == "stop-clean" || arm == "stop-held") return ArmStopClean(arm == "stop-held");
    if (arm == "stop-closethrow" || arm == "stop-unwind") {
        return ArmStopFault(arm == "stop-closethrow" ? 0 : 1,
                            std::atoi(ArgValue(argc, argv, "hold-ms", "300").c_str()));
    }
    if (arm == "stop-unjoined") return ArmStopUnjoined();
    if (arm == "f4-throwlog") return ArmF4ThrowLog();
    if (arm == "release-underflow") return ArmReleaseUnderflow();
    if (arm == "snap-getnodes" || arm == "snap-getnode-load" || arm == "snap-locked") {
        return ArmSnap(arm, std::atoi(ArgValue(argc, argv, "seconds", "15").c_str()),
                       std::atoi(ArgValue(argc, argv, "readers", "4").c_str()),
                       std::atoi(ArgValue(argc, argv, "work-us", "20").c_str()));
    }
    if (arm == "pm-pin" || arm == "pm-pin-ctl") return ArmPmPin(arm == "pm-pin-ctl");
    if (arm == "stop-pm-detached" || arm == "stop-pm-detached-ctl" || arm == "stop-pm-held") return ArmStopPm(arm);
    if (arm == "dna-snap" || arm == "dna-snap-ctl") return ArmDnaSnap(arm == "dna-snap-ctl");
    if (arm == "connect-load") return ArmConnectLoad();
    if (arm == "pm-getnode-load" || arm == "connect-reap-load") {
        return ArmPinLookupLoad(arm == "connect-reap-load", std::atoi(ArgValue(argc, argv, "seconds", "15").c_str()),
                                std::atoi(ArgValue(argc, argv, "readers", "4").c_str()));
    }
    if (arm == "crawl") {
        return ArmCrawl(std::atoi(ArgValue(argc, argv, "port", "0").c_str()),
                        std::atoi(ArgValue(argc, argv, "clients", "8").c_str()),
                        std::atoi(ArgValue(argc, argv, "rate", "200").c_str()),
                        std::atoi(ArgValue(argc, argv, "seconds", "60").c_str()));
    }
    MARK("usage: --arm=control|h1-race|h1-fornode|f2-broadcast|h2-forced|h2-wire|stop-pinned|stop-clean|stop-held|stop-pm-detached|stop-pm-detached-ctl|stop-pm-held|"
         "stop-closethrow|stop-unwind|stop-unjoined|f4-throwlog|release-underflow|"
         "snap-getnodes|snap-getnode-load|snap-locked|pm-pin|pm-pin-ctl|connect-load|dna-snap|dna-snap-ctl\n");
    return 2;
}
