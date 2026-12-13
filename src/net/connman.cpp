// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license
//
// CConnman - Event-driven connection manager implementation
// See: docs/developer/LIBEVENT-NETWORKING-PORT-PLAN.md

#include <net/connman.h>
#include <type_traits>   // static_assert on thread_local destructibility
#include <net/netaddress.h>
#include <net/peers.h>
#include <net/net.h>
#include <net/socket.h>
#include <net/sock.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <net/banman.h>  // For MisbehaviorType
#include <core/chainparams.h>  // Phase 4: per-chain outbound class targets
#include <consensus/chain.h>    // g_chainstate: deferred-reclamation epoch checkpoints
#include <core/node_context.h>  // g_node_context.download_clock: the D5 frame hook (route C)
#include <crypto/sha3.h>        // the frame hook's hash is CBlockHeader::GetFastHash over the raw prefix bytes
#include <primitives/block.h>   // CBlockHeader::VDF_VERSION

// Defined in src/core/globals.cpp; declared per-TU, matching the idiom in
// headers_manager.cpp / block_processing.cpp / tx_index.cpp.
extern CChainState g_chainstate;
#include <util/time.h>
#include <util/logging.h>
#include <util/fdset_guard.h>
#include <util/live_thread_count.h>
#include <util/strencodings.h>  // For strprintf

#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>  // For std::cout
#include <map>       // For std::map in InactivityCheck
#include <random>    // For std::random_device (CWE-676 fix: replaces unsafe rand())
#include <thread>  // For std::this_thread

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <ifaddrs.h>
#endif

#include <atomic>

// Socket timeout for select() in milliseconds
static constexpr int SELECT_TIMEOUT_MS = 50;

// BLOCK PIPELINE COUNTERS - Track exactly where blocks are lost
static std::atomic<int> g_blocks_extracted{0};        // Step 1: Extracted from TCP
static std::atomic<int> g_blocks_pushed_to_node{0};   // Step 2: Pushed to node's vProcessMsg
static std::atomic<int> g_blocks_popped_from_node{0}; // Step 3: Popped from vProcessMsg
static std::atomic<int> g_blocks_routed_to_queue{0};  // Step 4: Pushed to m_blocks_queue
static std::atomic<int> g_blocks_worker_received{0};  // Step 5: Popped by BlocksWorkerThread
static std::atomic<int> g_blocks_processed{0};        // Step 6: ProcessQueuedMessage returned

namespace {
// CNode pins (Bitcoin Core CConnman::NodesSnapshot, net.h). Pin() is called with
// cs_vNodes held on a node that is still in m_nodes; the destructor (or
// ReleaseAll) drops the pins. While a node is pinned, DisconnectNodes keeps it in
// m_nodes_disconnected instead of deleting it.
class PinnedNodes {
public:
    PinnedNodes() = default;
    PinnedNodes(const PinnedNodes&) = delete;
    PinnedNodes& operator=(const PinnedNodes&) = delete;
    ~PinnedNodes() { ReleaseAll(); }
    void Reserve(size_t n) { m_pinned.reserve(n); }
    void Pin(CNode* node) {
        m_pinned.push_back(node);  // before AddRef: a throwing push takes no pin
        node->AddRef();
    }
    void ReleaseAll() {
        for (CNode* node : m_pinned) node->Release();
        m_pinned.clear();
    }
private:
    std::vector<CNode*> m_pinned;
};

// One pin, no allocation (PushMessage(int) runs per message).
struct NodePin {
    CNode* node{nullptr};
    NodePin() = default;
    NodePin(const NodePin&) = delete;
    NodePin& operator=(const NodePin&) = delete;
    ~NodePin() { if (node) node->Release(); }
};
}  // namespace

// A diagnostic on a path that must not unwind: DisconnectNodes phase 2 (an
// exception escaping it destroys `detached`, freeing pinned nodes and nodes that
// never reached RemoveNode) and StopNodes. LogPrintf can throw (bad_alloc while
// formatting, a failing sink); the throw is swallowed here. `level` is pasted
// here, as LogPrintf does, never forwarded: forwarding would macro-expand it
// first, and <windows.h> defines ERROR as 0 (MinGW: "LVL_0 is not a member").
#define CONNMAN_LOG_NOTHROW(category, level, ...)                                         \
    do {                                                                                  \
        try {                                                                             \
            CLogger::GetInstance().LogPrintFormat(LogCategory::category,                  \
                                                  LogLevel::LVL_##level, __VA_ARGS__);    \
        } catch (...) {}                                                                  \
    } while (0)

#ifdef DILITHION_CONNMAN_FDSET_TEST_ACCESS
// TEST-ONLY fault seam, compiled into connman_fdsettest.o only (never into a
// production object): cnode_uaf_arms --arm=f4-throwlog makes the phase-2
// dispatch throw so the catch-handler diagnostics run. Unset, it does nothing.
std::function<void(int)> g_connman_test_dispatch_fault;
// Lane M R2-1/R2-2 seams, same rules: StopNodes calls the fault seam at stage 0
// in place of each CloseSocket (a throwing CloseSocket) and at stage 1 once
// after the close loop (any other call that throws after the swap), and reports
// every node it deliberately leaks to the leak seam, so an arm knows who owns it.
std::function<void(int, int)> g_connman_test_stop_fault;
std::function<void(CNode*)> g_connman_test_stop_leaked;
#define CONNMAN_TEST_STOP_FAULT(stage, node_id)                                           \
    do {                                                                                  \
        if (g_connman_test_stop_fault) g_connman_test_stop_fault((stage), (node_id));     \
    } while (0)
#define CONNMAN_TEST_STOP_LEAKED(pnode)                                                   \
    do {                                                                                  \
        try {                                                                             \
            if (g_connman_test_stop_leaked) g_connman_test_stop_leaked(pnode);            \
        } catch (...) {}                                                                  \
    } while (0)
// Lane M R3-3: StopNodes reports "drain wait entered with N pinned" (N >= 1), so an
// arm's holder releases its pin only after StopNodes has SEEN it.
std::function<void(size_t)> g_connman_test_stop_drain_entered;
#define CONNMAN_TEST_STOP_DRAIN_ENTERED(n_pinned)                                         \
    do {                                                                                  \
        try {                                                                             \
            if (g_connman_test_stop_drain_entered) g_connman_test_stop_drain_entered(n_pinned); \
        } catch (...) {}                                                                  \
    } while (0)
#else
#define CONNMAN_TEST_STOP_FAULT(stage, node_id) do {} while (0)
#define CONNMAN_TEST_STOP_LEAKED(pnode) do {} while (0)
#define CONNMAN_TEST_STOP_DRAIN_ENTERED(n_pinned) do {} while (0)
#endif

CConnman::CConnman() = default;

bool CConnman::DispatchPeerConnected(int node_id, CNode* pnode,
                                     const NetProtocol::CAddress& addr, bool inbound)
{
    if (!m_peer_manager) return true;  // tolerated null in tests
    return m_peer_manager->RegisterNode(node_id, pnode, addr, inbound);
}

void CConnman::DispatchPeerDisconnected(int node_id)
{
#ifdef DILITHION_CONNMAN_FDSET_TEST_ACCESS
    if (g_connman_test_dispatch_fault) g_connman_test_dispatch_fault(node_id);
#endif
    if (m_peer_manager) {
        m_peer_manager->OnPeerDisconnected(node_id);
    }
}

CConnman::~CConnman() {
    Interrupt();
    Stop();
}

bool CConnman::Start(CPeerManager& peer_mgr, CNetMessageProcessor& msg_proc, const CConnmanOptions& options) {
    m_peer_manager = &peer_mgr;
    m_msg_processor = &msg_proc;
    m_options = options;

    // Reset interrupt flags
    interruptNet.store(false);
    flagInterruptMsgProc.store(false);

    // Detect local addresses for self-connection prevention
    {
        std::lock_guard<std::mutex> lock(cs_localAddresses);
        m_localAddresses.insert("127.0.0.1");
        m_localAddresses.insert("0.0.0.0");
        m_localAddresses.insert("::1");

#ifdef _WIN32
        // Windows: Use gethostname + getaddrinfo
        char hostname[256];
        if (gethostname(hostname, sizeof(hostname)) == 0) {
            struct addrinfo hints, *res, *p;
            memset(&hints, 0, sizeof(hints));
            hints.ai_family = AF_UNSPEC;  // Both IPv4 and IPv6
            hints.ai_socktype = SOCK_STREAM;
            if (getaddrinfo(hostname, nullptr, &hints, &res) == 0) {
                for (p = res; p != nullptr; p = p->ai_next) {
                    char ip_str[INET6_ADDRSTRLEN];
                    if (p->ai_family == AF_INET) {
                        struct sockaddr_in* sa4 = (struct sockaddr_in*)p->ai_addr;
                        if (inet_ntop(AF_INET, &sa4->sin_addr, ip_str, sizeof(ip_str)) != nullptr) {
                            m_localAddresses.insert(ip_str);
                            LogPrintf(NET, INFO, "[CConnman] Detected local address: %s\n", ip_str);
                        }
                    } else if (p->ai_family == AF_INET6) {
                        struct sockaddr_in6* sa6 = (struct sockaddr_in6*)p->ai_addr;
                        if (inet_ntop(AF_INET6, &sa6->sin6_addr, ip_str, sizeof(ip_str)) != nullptr) {
                            m_localAddresses.insert(ip_str);
                            LogPrintf(NET, INFO, "[CConnman] Detected local address: %s\n", ip_str);
                        }
                    }
                }
                freeaddrinfo(res);
            }
        }
#else
        // Linux/macOS: Use getifaddrs
        struct ifaddrs *ifaddr, *ifa;
        if (getifaddrs(&ifaddr) == 0) {
            for (ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
                if (ifa->ifa_addr == nullptr) continue;
                char ip_str[INET6_ADDRSTRLEN];
                if (ifa->ifa_addr->sa_family == AF_INET) {
                    struct sockaddr_in* sa4 = (struct sockaddr_in*)ifa->ifa_addr;
                    if (inet_ntop(AF_INET, &sa4->sin_addr, ip_str, sizeof(ip_str)) != nullptr) {
                        m_localAddresses.insert(ip_str);
                        LogPrintf(NET, INFO, "[CConnman] Detected local address: %s\n", ip_str);
                    }
                } else if (ifa->ifa_addr->sa_family == AF_INET6) {
                    struct sockaddr_in6* sa6 = (struct sockaddr_in6*)ifa->ifa_addr;
                    if (inet_ntop(AF_INET6, &sa6->sin6_addr, ip_str, sizeof(ip_str)) != nullptr) {
                        m_localAddresses.insert(ip_str);
                        LogPrintf(NET, INFO, "[CConnman] Detected local address: %s\n", ip_str);
                    }
                }
            }
            freeifaddrs(ifaddr);
        }
#endif
    }

    // Phase 2: Create listen socket if fListen (dual-stack IPv4+IPv6)
    if (m_options.fListen) {
        bool is_ipv6 = false;
        if (!CSock::CreateListenSocket(m_options.nListenPort, "", m_listen_socket, is_ipv6)) {
            LogPrintf(NET, ERROR, "[CConnman] Failed to create listen socket\n");
            return false;
        }

        // The listen socket sits in every select() set for the life of
        // the process; refuse to start if it can never be waited on.
        if (!IsFdSelectable(static_cast<fdset_sock_t>(m_listen_socket))) {
            LogPrintf(NET, ERROR, "[CConnman] Listen socket descriptor %lld >= FD_SETSIZE %d - cannot be polled; "
                      "raise the open-file limit\n",
                      static_cast<long long>(m_listen_socket), static_cast<int>(FD_SETSIZE));
            CSock::Close(m_listen_socket);
            return false;
        }

        // Listen — use SOMAXCONN to handle connection bursts from many miners
        if (listen(m_listen_socket, SOMAXCONN) < 0) {
            LogPrintf(NET, ERROR, "[CConnman] Failed to listen on socket\n");
            CSock::Close(m_listen_socket);
            return false;
        }

        // Set non-blocking
        if (!CSock::SetNonBlocking(m_listen_socket)) {
            LogPrintf(NET, ERROR, "[CConnman] Failed to set listen socket non-blocking\n");
            CSock::Close(m_listen_socket);
            return false;
        }

        if (is_ipv6) {
            LogPrintf(NET, INFO, "[CConnman] Listening on port %d (dual-stack IPv4+IPv6)\n", m_options.nListenPort);
        } else {
            LogPrintf(NET, WARN, "[CConnman] Listening on port %d (IPv4 only, IPv6 unavailable)\n", m_options.nListenPort);
        }
    }

    // Phase 2: Start ThreadSocketHandler
    try {
        threadSocketHandler = std::thread(&CConnman::ThreadSocketHandler, this);
    } catch (const std::exception& e) {
        LogPrintf(NET, ERROR, "[CConnman] Failed to start ThreadSocketHandler: %s\n", e.what());
        return false;
    }

    // Phase 2: Start ThreadMessageHandler
    try {
        threadMessageHandler = std::thread(&CConnman::ThreadMessageHandler, this);
    } catch (const std::exception& e) {
        LogPrintf(NET, ERROR, "[CConnman] Failed to start ThreadMessageHandler: %s\n", e.what());
        Interrupt();
        if (threadSocketHandler.joinable()) {
            threadSocketHandler.join();
        }
        return false;
    }

    // Phase 2: Start ThreadOpenConnections
    try {
        threadOpenConnections = std::thread(&CConnman::ThreadOpenConnections, this);
    } catch (const std::exception& e) {
        LogPrintf(NET, ERROR, "[CConnman] Failed to start ThreadOpenConnections: %s\n", e.what());
        Interrupt();
        if (threadSocketHandler.joinable()) {
            threadSocketHandler.join();
        }
        if (threadMessageHandler.joinable()) {
            threadMessageHandler.join();
        }
        return false;
    }

    // IBD Redesign Phase 1: Start async message worker threads
    // Headers and blocks are processed in dedicated threads to avoid blocking message handler
    try {
        m_headers_worker_thread = std::thread(&CConnman::HeadersWorkerThread, this);
    } catch (const std::exception& e) {
        LogPrintf(NET, ERROR, "[CConnman] Failed to start HeadersWorkerThread: %s\n", e.what());
        Interrupt();
        if (threadSocketHandler.joinable()) threadSocketHandler.join();
        if (threadMessageHandler.joinable()) threadMessageHandler.join();
        if (threadOpenConnections.joinable()) threadOpenConnections.join();
        return false;
    }

    // Start multiple block worker threads for parallel processing
    // This prevents queue bottlenecks when multiple peers send blocks simultaneously
    try {
        for (int i = 0; i < NUM_BLOCK_WORKERS; i++) {
            m_blocks_worker_threads.emplace_back(&CConnman::BlocksWorkerThread, this);
        }
    } catch (const std::exception& e) {
        LogPrintf(NET, ERROR, "[CConnman] Failed to start BlocksWorkerThreads: %s\n", e.what());
        Interrupt();
        if (threadSocketHandler.joinable()) threadSocketHandler.join();
        if (threadMessageHandler.joinable()) threadMessageHandler.join();
        if (threadOpenConnections.joinable()) threadOpenConnections.join();
        if (m_headers_worker_thread.joinable()) m_headers_worker_thread.join();
        for (auto& t : m_blocks_worker_threads) {
            if (t.joinable()) t.join();
        }
        return false;
    }

    // These three P2P threads reach block_processing and therefore resolve
    // CBlockIndex*; ThreadSocketHandler and ThreadOpenConnections are NOT declared
    // because they move bytes and addresses and never touch mapBlockIndex — and if
    // that ever changes, the resolve-time detector in chain.cpp names them without
    // anyone updating this list.
    // ⚠️ DECLARED AFTER THE SPAWNS SUCCEED, NOT BEFORE THEM. A declaration made
    // before a std::thread constructor that then THROWS leaves a name nobody will
    // ever answer for, and the startup census refuses to start the node over a
    // thread that does not exist — a false positive that bricks a node. Declaring
    // after the spawn is safe in the other direction: a thread that checkpoints
    // before its declaration lands is simply already in the registered set, and
    // the census only ever asks for declared-minus-registered.
    // These two are declared here, AFTER every spawn in this function has
    // succeeded — the same rule as the pool below. Their threads were created
    // earlier in Start(), but a declaration is a promise about a RUNNING thread,
    // and until the last spawn succeeds this function can still return false and
    // join them all.
    g_chainstate.DeclareEpochParticipant("p2p-msg-handler");
    g_chainstate.DeclareEpochParticipant("p2p-headers-worker");
    // ⚠️ DECLARED WITH A COUNT, BECAUSE THIS IS A POOL. The registry used to
    // hold a SET OF NAMES, so one worker reaching its first checkpoint
    // satisfied the census for every sibling: fifteen of sixteen could have
    // been wired wrong and the gate would still have passed.
    g_chainstate.DeclareEpochParticipant("p2p-blocks-worker",
                                        m_blocks_worker_threads.size());


    LogPrintf(NET, INFO, "[CConnman] Started successfully (with async headers + %d parallel block workers)\n", NUM_BLOCK_WORKERS);
    return true;
}

void CConnman::Stop() {
    // v4.6.0 lane E: Bitcoin Core's split. StopThreads() joins; StopNodes()
    // frees. A caller with other CNode* holders still running calls only
    // StopThreads() and leaves the free for later (see connman.h).
    StopThreads();
    StopNodes();
}

void CConnman::StopThreads() {
    // v4.6.0 lane E: how many net threads were still running when this stop
    // began (read BEFORE the interrupt), for the completion marker below.
    const int running_at_stop = m_live_threads.load();

    // Signal interrupt
    Interrupt();

    int joined = 0;
    // Wait for threads
    if (threadSocketHandler.joinable()) {
        threadSocketHandler.join();
        ++joined;
    }
    if (threadMessageHandler.joinable()) {
        threadMessageHandler.join();
        ++joined;
    }
    if (threadOpenConnections.joinable()) {
        threadOpenConnections.join();
        ++joined;
    }

    // IBD Redesign Phase 1: Join async worker threads
    if (m_headers_worker_thread.joinable()) {
        m_headers_worker_thread.join();
        ++joined;
    }
    // Join all block worker threads
    for (auto& t : m_blocks_worker_threads) {
        if (t.joinable()) {
            t.join();
            ++joined;
        }
    }
    m_blocks_worker_threads.clear();

    // v4.6.0 lane E: a COMPLETION marker, logged only when a join ran.
    if (joined > 0) {
        try {
            LogPrintf(NET, INFO, "[CConnman] Net threads stopped (%d joined, %d running when the stop began) -- CNodes not freed yet\n",
                      joined, running_at_stop);
        } catch (...) {}
    }
}

void CConnman::StopNodes() {
    // Lane M R2-4 / R3-1: DisconnectNodes mutates m_nodes_disconnected without a
    // lock on the socket-handler thread (Core v28 does the same: its sweep, net.cpp
    // 1918-1929, and its StopNodes, 3419-3422, touch the pool unlocked and rely on
    // the join order). Here the join is CHECKED, not assumed, and BEFORE any
    // teardown: while that thread is still joinable StopNodes does nothing at all.
    // It closes no listen socket and takes neither pool: a node in m_nodes may
    // still be in CPeerManager::node_refs with an unpinned consumer using it, just
    // as a parked node may still be swept. Stop() and ~CConnman reach here only
    // after StopThreads has joined; the ERROR line names the caller bug.
    if (threadSocketHandler.joinable()) {
        CONNMAN_LOG_NOTHROW(NET, ERROR,
                            "[CConnman] StopNodes called while the socket-handler thread is still running; "
                            "closing and freeing nothing (StopThreads() must run first)\n");
        return;
    }

    // Close listen socket
    if (CSock::IsValid(m_listen_socket)) {
        CSock::Close(m_listen_socket);
    }

    // Disconnect all nodes. Core's StopNodes: swap the pool out under the lock
    // (swap cannot throw), close and delete outside it. Pins taken through CConnman
    // (GetNode, GetNodes, PushMessage(int)) scan m_nodes, so none can be taken once it
    // is swapped out. Pins through CPeerManager::GetNode read CPeerManager::node_refs,
    // which this function does not touch: they are closed off by the owner calling
    // CPeerManager::DetachAllNodes() before StopNodes (NodeContext::Shutdown,
    // dilithion-node.cpp, dilv-node.cpp). A pin taken before either point is seen by
    // the count below and its node is leaked.
    std::vector<std::unique_ptr<CNode>> nodes;
    std::vector<std::unique_ptr<CNode>> disconnected;
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        nodes.swap(m_nodes);
        disconnected.swap(m_nodes_disconnected);
    }

    // Lane M R2-1. From here this function OWNS every node in `nodes` and
    // `disconnected`: an exception leaving this scope destroys both vectors and
    // frees nodes another thread still pins. So every exit is contained. Each
    // CloseSocket (std::mutex::lock can throw) has its own try; every other call
    // below is noexcept (atomic loads, steady_clock, sleep_for, unique_ptr::
    // release) or CONNMAN_LOG_NOTHROW; ~CNode is noexcept, so a throw there is
    // std::terminate, never an unwind. The catch-all is for anything a later
    // edit adds: it leaks every node still owned rather than free a pinned one.
    size_t freed = 0;
    try {
        for (auto& node : nodes) {
            try {
                CONNMAN_TEST_STOP_FAULT(0, node->id);
                node->CloseSocket();
            } catch (...) {
                CONNMAN_LOG_NOTHROW(NET, ERROR, "[CConnman] StopNodes: CloseSocket threw for node %d\n",
                                    node->id);
            }
        }
        CONNMAN_TEST_STOP_FAULT(1, -1);

        // In both node mains every thread outside connman that can pin a
        // CNode is stopped and joined before StopNodes: the P2P maintenance thread
        // join, the RPC server stop, connman's own threads (StopThreads) and the
        // async broadcaster (QuiesceAndDetach) all come before the StopNodes call.
        // The call sites are named, not numbered, so this stays true as the files
        // move. ~CConnman reaches here only through Stop(). That ordering is the
        // guarantee; this is the enforcement. A caller that breaks it through CConnman
        // costs a leak and an ERROR line. Through CPeerManager::GetNode the same holds
        // only if the owner called DetachAllNodes() first; a missed call keeps the
        // behaviour from before that method existed. Core's StopNodes
        // deletes without looking at the count; this checks it.
        auto count_pinned = [&]() {
            size_t n = 0;
            for (const auto* pool : {&nodes, &disconnected}) {
                for (const auto& node : *pool) {
                    if (node && node->GetRefCount() > 0) ++n;
                }
            }
            return n;
        };
        size_t pinned = count_pinned();
        if (pinned > 0) {
            CONNMAN_LOG_NOTHROW(NET, WARN,
                                "[CConnman] StopNodes: %zu CNode(s) still pinned by a thread outside connman; "
                                "waiting up to %d ms for the pins to drain\n",
                                pinned, STOPNODES_PIN_DRAIN_MS);
            CONNMAN_TEST_STOP_DRAIN_ENTERED(pinned);
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(STOPNODES_PIN_DRAIN_MS);
            while (pinned > 0 && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                pinned = count_pinned();
            }
            if (pinned > 0) {
                CONNMAN_LOG_NOTHROW(NET, ERROR,
                                    "[CConnman] StopNodes: %zu CNode(s) still pinned after %d ms; leaking them "
                                    "rather than freeing a node another thread is using\n",
                                    pinned, STOPNODES_PIN_DRAIN_MS);
                for (auto* pool : {&nodes, &disconnected}) {
                    for (auto& node : *pool) {
                        if (node && node->GetRefCount() > 0) {
                            CONNMAN_TEST_STOP_LEAKED(node.get());
                            (void)node.release();  // deliberate leak: the holder still uses it
                        }
                    }
                }
            }
        }

        for (const auto* pool : {&nodes, &disconnected}) {
            for (const auto& node : *pool) {
                if (node) ++freed;
            }
        }
        // v4.6.0 lane E: logged immediately BEFORE the first CNode is deleted
        // (the "Stopped" line below comes after the deletion). The unwind-order
        // arm requires every CNode* holder's completion marker to precede THIS
        // line. A throwing log call must not skip the free below.
        CONNMAN_LOG_NOTHROW(NET, INFO, "[CConnman] freeing %zu CNode(s)\n", freed);
        nodes.clear();
        disconnected.clear();
    } catch (...) {
        // Unreachable on today's code (see above); the containment for whatever
        // a later edit adds. Which nodes are still pinned is no longer known to be
        // stable, so every node still owned is leaked, none freed. That includes the
        // unpinned ones, and on a throw before the close loop finished, their open
        // sockets too: a bounded leak at shutdown, chosen over a possible free.
        size_t leaked = 0;
        for (auto* pool : {&nodes, &disconnected}) {
            for (auto& node : *pool) {
                if (node) {
                    CONNMAN_TEST_STOP_LEAKED(node.get());
                    (void)node.release();
                    ++leaked;
                }
            }
        }
        CONNMAN_LOG_NOTHROW(NET, ERROR,
                            "[CConnman] StopNodes: an exception escaped after taking ownership of the nodes; "
                            "leaking %zu CNode(s) rather than freeing one another thread may still use\n",
                            leaked);
        return;
    }

    CONNMAN_LOG_NOTHROW(NET, INFO, "[CConnman] Stopped (%zu CNode(s) freed)\n", freed);
}

bool CConnman::WithPinnedNode(int nodeid, const std::function<void(CNode&)>& fn) {
    // The PushMessage(int) discipline: find and pin under cs_vNodes, use with the
    // lock released. Unlike Core's ForNode the callback does NOT run under
    // cs_vNodes, so it adds no lock edge after cs_vNodes (cs_headers -> cs_vNodes
    // -> cs_peers -> cs_nodes, net.h:459-462).
    NodePin pin;
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        for (const auto& node : m_nodes) {
            if (node->id == nodeid) {
                pin.node = node->AddRef();
                break;
            }
        }
    }
    if (!pin.node) return false;
    fn(*pin.node);
    return true;
}

void CConnman::Interrupt() {
    interruptNet.store(true);
    flagInterruptMsgProc.store(true);

    // Wake message handler
    WakeMessageHandler();

    // IBD Redesign Phase 1: Wake async worker threads so they can exit.
    // v4.6.0 lane E (lost wakeup): each worker checks flagInterruptMsgProc in
    // its wait predicate while holding its queue mutex, then blocks in an
    // UNTIMED wait. Pass through that mutex after the store and before the
    // notify (Bitcoin Core's Interrupt() sets flagInterruptMsgProc under
    // mutexMsgProc for the same reason): a worker is then either not yet at
    // its predicate check (it sees the flag) or already waiting (the notify
    // wakes it). Without this a notify landing between the check and the wait
    // was lost and Stop()'s join of that worker never returned.
    { std::lock_guard<std::mutex> lock(m_headers_queue_mutex); }
    m_headers_cv.notify_all();
    { std::lock_guard<std::mutex> lock(m_blocks_queue_mutex); }
    m_blocks_cv.notify_all();
}

CNodeRef CConnman::ConnectNode(const NetProtocol::CAddress& addr, bool manual,
                             CNode::OutboundClass cls) {
    // Phase 2: Implement outbound connection

    // Extract IP string from address (supports both IPv4 and IPv6)
    std::string ip_str = addr.ToStringIP();

    // Prevent self-connection: check if target is our own IP AND our listen port
    // Different ports on the same IP are different nodes (e.g. multiple nodes behind NAT)
    if (IsOurAddress(addr) && addr.port == m_options.nListenPort) {
        LogPrintf(NET, WARN, "[CConnman] Preventing self-connection to %s:%d\n",
                  ip_str.c_str(), addr.port);
        return CNodeRef();
    }

    // Step 1: Create socket and initiate async TCP connect BEFORE locking.
    // This avoids holding cs_vNodes during potentially slow syscalls.
    int family = CSock::DetectFamily(ip_str);
    if (family == 0) {
        LogPrintf(NET, ERROR, "[CConnman] Invalid address family for %s\n", ip_str.c_str());
        return CNodeRef();
    }
    socket_t sock = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (!CSock::IsValid(sock)) {
        LogPrintf(NET, ERROR, "[CConnman] Failed to create socket for %s:%d\n",
                  ip_str.c_str(), addr.port);
        return CNodeRef();
    }

    if (!CSock::SetNonBlocking(sock)) {
        LogPrintf(NET, ERROR, "[CConnman] ConnectNode: Failed to set non-blocking for %s:%d\n",
                  ip_str.c_str(), addr.port);
        CSock::Close(sock);
        return CNodeRef();
    }

    struct sockaddr_storage ss;
    socklen_t ss_len;
    if (!CSock::FillSockAddr(ip_str, addr.port, ss, ss_len)) {
        LogPrintf(NET, ERROR, "[CConnman] ConnectNode: Failed to fill address for %s:%d\n",
                  ip_str.c_str(), addr.port);
        CSock::Close(sock);
        return CNodeRef();
    }

    int result = connect(sock, (struct sockaddr*)&ss, ss_len);
#ifdef _WIN32
    int err = WSAGetLastError();
    if (result < 0 && err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
        CSock::Close(sock);
        LogPrintf(NET, ERROR, "[CConnman] Failed to connect to %s:%d (error %d)\n",
                  ip_str.c_str(), addr.port, err);
        return CNodeRef();
    }
#else
    if (result < 0 && errno != EINPROGRESS && errno != EAGAIN) {
        CSock::Close(sock);
        LogPrintf(NET, ERROR, "[CConnman] Failed to connect to %s:%d (error %d)\n",
                  ip_str.c_str(), addr.port, errno);
        return CNodeRef();
    }
#endif

    // Step 2: ATOMIC check-and-add under a SINGLE lock acquisition.
    // This fixes the TOCTOU race where ThreadOpenConnections and the P2P
    // maintenance thread both pass the duplicate check before either adds
    // the node, creating 2 outbound connections to the same seed.
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);

        // Check for duplicate connection
        // For outbound: skip if we already have an outbound to this ip:port
        // Inbound connections from the same IP don't block new outbound to different ports
        for (const auto& node : m_nodes) {
            if (node && !node->fDisconnect.load() && !node->fInbound) {
                if (node->addr.ToStringIP() == ip_str && node->addr.port == addr.port) {
                    LogPrintf(NET, WARN, "[CConnman] Skipping duplicate outbound to %s:%d (already connected)\n",
                              ip_str.c_str(), addr.port);
                    CSock::Close(sock);
                    return CNodeRef();
                }
            }
        }

        // Check connection limits
        size_t outbound_count = 0;
        for (const auto& node : m_nodes) {
            if (!node->fInbound) {
                outbound_count++;
            }
        }
        if (outbound_count >= static_cast<size_t>(m_options.nMaxOutbound)) {
            // v4.2.0 — throttle this WARN to once per 60s. At-limit is a
            // persistent steady state on a healthy mesh (every retry by
            // the connection scheduler hits this branch), so without the
            // throttle the log floods. CAS so concurrent rejected
            // attempts only emit one line.
            const int64_t now = GetTime();
            int64_t last = m_outbound_limit_log_last.load();
            if (now - last >= OUTBOUND_LIMIT_LOG_INTERVAL_SECONDS &&
                m_outbound_limit_log_last.compare_exchange_strong(last, now)) {
                LogPrintf(NET, WARN, "[CConnman] Outbound connection limit reached (%zu/%d) — suppressing further at-limit warnings for %lds\n",
                          outbound_count, m_options.nMaxOutbound,
                          static_cast<long>(OUTBOUND_LIMIT_LOG_INTERVAL_SECONDS));
            }
            CSock::Close(sock);
            return CNodeRef();
        }

        // Create CNode and add to m_nodes (still holding lock)
        int node_id = m_next_node_id++;
        auto node = std::make_unique<CNode>(node_id, addr, false);  // false = outbound
        CNode* pnode = node.get();
        pnode->fManual = manual;
        // Phase 4 port: tag the connection class so per-class accounting
        // and per-class behaviour gating (no-tx-relay for BlockRelay etc.)
        // can dispatch on m_outbound_class.
        pnode->m_outbound_class = manual ? CNode::OutboundClass::Manual : cls;

        pnode->SetSocket(static_cast<int>(sock));
        pnode->state.store(CNode::STATE_CONNECTING);

        if (!DispatchPeerConnected(node_id, pnode, addr, false)) {
            LogPrintf(NET, WARN, "[CConnman] Not connecting to banned IP %s\n", ip_str.c_str());
            // node destructor closes socket
            return CNodeRef();
        }
        m_nodes.push_back(std::move(node));

        LogPrintf(NET, INFO, "[CConnman] Connecting to %s:%d (node %d)\n",
                  ip_str.c_str(), addr.port, pnode->id);
        // The pin is taken in the same cs_vNodes scope that inserted the node
        // (the return value is built before the lock is released), so the reaper
        // cannot free it before the caller's first read.
        return CNodeRef(pnode->AddRef());
    }
}

bool CConnman::AcceptConnection(std::unique_ptr<CSocket> socket, const NetProtocol::CAddress& addr) {
    // Phase 2: Implement inbound connection acceptance
    if (!socket || !socket->IsValid()) {
        LogPrintf(NET, ERROR, "[CConnman] AcceptConnection: invalid socket\n");
        return false;
    }

    // Check connection limits.
    //
    // P2P-14/15: EvictPeersIfNeeded() is called with cs_vNodes RELEASED.
    //
    // ⚠️ CORRECTED CLAIM (final-head red-team). An earlier version of this
    // comment called this "the SECOND live forward edge … that survived the
    // DisconnectNodes fix". **That was wrong about liveness: AcceptConnection
    // has ZERO callers in the entire tree** — no production call site, no test.
    // The comment at connman.cpp:1325-1331 says so explicitly, and I quoted its
    // neighbouring lines while making the opposite claim.
    //
    // The cycle it describes was real; the entry point was not. The LIVE route
    // into EvictPeersIfNeeded is peers.cpp:1135 (PeriodicMaintenance), and the
    // inversion on that route is closed inside EvictPeersIfNeeded itself, where
    // cs_peers is now released before the fallback dispatch.
    //
    // This change is therefore DEFENCE IN DEPTH on a currently-unreachable
    // function, not the load-bearing fix. Kept because if AcceptConnection ever
    // gains a caller it must not reintroduce the inversion — but do not cite it
    // as the fix that closed the cycle.
    //
    // The shape it guards against, for whoever revives this function:
    //
    //     connman.cpp:447           lock_guard(cs_vNodes)              HELD
    //       -> EvictPeersIfNeeded
    //     peers.cpp:963             lock_guard(cs_peers)
    //       -> fallback dispatch when no live CNode exists
    //     peers.cpp:1089            connman->DispatchPeerDisconnected(id)
    //     peers.cpp:1708           headers_manager->OnPeerDisconnected(id)
    //     headers_manager.cpp:1470  lock_guard(cs_headers)             ACQUIRED
    //
    // against the live reverse edge headers_manager.cpp:565 (cs_headers) -> :498
    // PushMessage -> connman.cpp:598 (cs_vNodes). Both non-recursive: deadlock.
    //
    // The codebase already knew: the sibling accept path at connman.cpp:1302-1310
    // DELIBERATELY refuses to call EvictPeersIfNeeded under cs_vNodes and says
    // why. One accept path refused and the other did it. This aligns them.
    //
    // Counts are read under the lock and the DECISION is taken after releasing —
    // the same "decide under the lock, act after" rule this contract applies
    // everywhere else. The counts may be one connection stale by the time they
    // are used; that is already true of the sibling path, and connection caps
    // are advisory under concurrency regardless.
    size_t inbound_count = 0;
    size_t total_count = 0;
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        total_count = m_nodes.size();
        for (const auto& node : m_nodes) {
            if (node->fInbound) {
                inbound_count++;
            }
        }
    }
    // cs_vNodes RELEASED — eviction may now take cs_peers/cs_headers safely.
    if (inbound_count >= static_cast<size_t>(m_options.nMaxInbound)) {
        // Phase 4: Try to evict a low-trust peer to make room
        if (m_peer_manager && m_peer_manager->EvictPeersIfNeeded()) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] Evicted low-value peer to accept new inbound" << std::endl;
            // Continue to accept — slot freed by eviction
        } else {
            LogPrintf(NET, WARN, "[CConnman] Inbound connection limit reached (%zu/%d)\n",
                      inbound_count, m_options.nMaxInbound);
            return false;
        }
    }
    if (total_count >= static_cast<size_t>(m_options.nMaxTotal)) {
        LogPrintf(NET, WARN, "[CConnman] Total connection limit reached (%zu/%d)\n",
                  total_count, m_options.nMaxTotal);
        return false;
    }

    // Extract IP string (supports both IPv4 and IPv6)
    std::string ip_str = addr.ToStringIP();

    // Check if IP is banned
    if (m_peer_manager && m_peer_manager->IsBanned(ip_str)) {
        LogPrintf(NET, WARN, "[CConnman] Rejecting connection from banned IP %s\n", ip_str.c_str());
        return false;
    }

    // Per-IP connection limit with outbound duplicate prevention
    // Rule 1: If we already have an OUTBOUND to this IP, reject inbound (same node, wasteful)
    // Rule 2: Allow up to nMaxInboundPerIP INBOUND from same IP (NAT: multiple nodes behind one router)
    const int max_per_ip = m_options.nMaxInboundPerIP;
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        bool has_outbound = false;
        int inbound_count = 0;
        for (const auto& node : m_nodes) {
            if (node && !node->fDisconnect.load()) {
                if (node->addr.ToStringIP() == ip_str) {
                    if (!node->fInbound) {
                        has_outbound = true;
                        break;
                    }
                    ++inbound_count;
                }
            }
        }
        if (has_outbound) {
            LogPrintf(NET, WARN, "[CConnman] Rejecting inbound from %s (already have outbound connection)\n",
                      ip_str.c_str());
            return false;
        }
        if (inbound_count >= max_per_ip) {
            LogPrintf(NET, WARN, "[CConnman] Rejecting inbound from %s (%d inbound connections, max %d per IP)\n",
                      ip_str.c_str(), inbound_count, max_per_ip);
            return false;
        }
    }

    // Phase 2: Create CNode directly (CConnman owns nodes)
    int node_id = m_next_node_id++;
    auto node = std::make_unique<CNode>(node_id, addr, true);  // true = inbound
    CNode* pnode = node.get();

    // Get socket FD from CSocket and release ownership
    // ReleaseFD() transfers ownership so CSocket won't close it
    int sock_fd = socket->ReleaseFD();
    if (sock_fd < 0) {
        LogPrintf(NET, ERROR, "[CConnman] AcceptConnection: failed to get socket FD\n");
        return false;
    }
    
    // Set socket options on the raw FD
    // Set non-blocking
#ifdef _WIN32
    u_long mode = 1;
    if (ioctlsocket(sock_fd, FIONBIO, &mode) == SOCKET_ERROR) {
        LogPrintf(NET, ERROR, "[CConnman] AcceptConnection: ioctlsocket failed to set non-blocking mode\n");
        closesocket(sock_fd);
        return false;
    }
#else
    int flags = fcntl(sock_fd, F_GETFL, 0);
    if (flags == -1) {
        LogPrintf(NET, ERROR, "[CConnman] AcceptConnection: fcntl F_GETFL failed\n");
        close(sock_fd);
        return false;
    }
    if (fcntl(sock_fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        LogPrintf(NET, ERROR, "[CConnman] AcceptConnection: fcntl F_SETFL failed to set non-blocking mode\n");
        close(sock_fd);
        return false;
    }
#endif

    pnode->SetSocket(sock_fd);
    pnode->state.store(CNode::STATE_CONNECTED);

    // Socket is now released and owned by CNode
    socket.reset();

    // Add to m_nodes
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        // FIX: Register BEFORE adding to m_nodes to prevent race condition
        // BUG #148 ROOT CAUSE FIX: Check return value (banned IP check)
        if (!DispatchPeerConnected(node_id, pnode, addr, true)) {
            LogPrintf(NET, WARN, "[CConnman] Rejecting banned inbound from %s\n", ip_str.c_str());
            // node destructor closes socket
            return false;
        }
        m_nodes.push_back(std::move(node));
    }

    LogPrintf(NET, INFO, "[CConnman] Accepted connection from %s:%d (node %d)\n",
              ip_str.c_str(), addr.port, node_id);
    return true;
}

void CConnman::DisconnectNode(int nodeid, const std::string& reason) {
    std::lock_guard<std::mutex> lock(cs_vNodes);
    for (auto& node : m_nodes) {
        if (node->id == nodeid) {
            if (!reason.empty()) {
                LogPrintf(NET, INFO, "[CConnman] Disconnecting node %d: %s\n", nodeid, reason.c_str());
            }
            node->MarkDisconnect();
            return;
        }
    }
}

std::vector<CNodeRef> CConnman::GetNodes() const {
    std::vector<CNodeRef> result;
    std::lock_guard<std::mutex> lock(cs_vNodes);
    result.reserve(m_nodes.size());  // before pinning: a throw here takes no pin
    for (const auto& node : m_nodes) {
        result.push_back(CNodeRef(node->AddRef()));  // capacity reserved: push_back cannot throw
    }
    return result;
}

CNodeRef CConnman::GetNode(int nodeid) const {
    std::lock_guard<std::mutex> lock(cs_vNodes);
    for (const auto& node : m_nodes) {
        if (node->id == nodeid) {
            return CNodeRef(node->AddRef());
        }
    }
    return CNodeRef();
}

bool CConnman::IsNodeLive(int nodeid) const {
    std::lock_guard<std::mutex> lock(cs_vNodes);
    for (const auto& node : m_nodes) {
        if (node->id == nodeid) {
            return !node->fDisconnect.load();
        }
    }
    return false;
}

size_t CConnman::GetNodeCount() const {
    std::lock_guard<std::mutex> lock(cs_vNodes);
    return m_nodes.size();
}

bool CConnman::PushMessage(CNode* pnode, CSerializedNetMsg&& msg) {
    if (!pnode) return false;
    if (pnode->PushSendMsg(std::move(msg))) return true;
    // Refused: the push would have taken this peer's send queue past the hard cap H, and the peer is
    // already marked for disconnect (CNode::PushSendMsg). Reported here, after cs_vSendMsg is
    // released, once per peer: the latch keeps a producer that keeps pushing from repeating the line.
    // No ban and no misbehavior score: a peer that stops draining is dropped, not penalised.
    if (!pnode->fSendCapLogged.exchange(true)) {
        LogPrintf(NET, WARN, "[CConnman] Node %d send queue hard cap reached (%zu bytes queued, cap %zu); disconnecting\n",
                  pnode->id, pnode->GetSendMemUsage(), NetBackpressure::SendHardCapBytes());
    }
    return false;
}

bool CConnman::PushMessage(int nodeid, CSerializedNetMsg&& msg) {
    // Bitcoin Core ForNode discipline: find the node AND pin it under cs_vNodes.
    // GetNode() releases the lock before returning, and DisconnectNodes could
    // delete the node before PushSendMsg ran (a lifetime error on any thread).
    NodePin pin;
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        for (const auto& node : m_nodes) {
            if (node->id == nodeid) {
                pin.node = node->AddRef();
                break;
            }
        }
    }
    CNode* pnode = pin.node;
    if (!pnode) {
        LogPrintf(NET, WARN, "[CConnman] PushMessage failed: node %d not found\n", nodeid);
        return false;
    }
    return PushMessage(pnode, std::move(msg));
}

bool CConnman::QueueGetData(int nodeid, std::vector<NetProtocol::CInv>&& items) {
    NodePin pin;
    NetBackpressure::g_getdata_node_lookups.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        for (const auto& node : m_nodes) {
            if (node->id == nodeid) { pin.node = node->AddRef(); break; }
        }
    }
    if (!pin.node) return false;
    pin.node->QueueGetData(std::move(items));
    return true;
}

bool CConnman::ServeGetDataBacklog(int nodeid, const std::function<bool(const NetProtocol::CInv&)>& serve) {
    NodePin pin;
    NetBackpressure::g_getdata_node_lookups.fetch_add(1, std::memory_order_relaxed);   // N9: one lookup per call
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        for (const auto& node : m_nodes) {
            if (node->id == nodeid) { pin.node = node->AddRef(); break; }
        }
    }
    if (!pin.node) return true;
    NetProtocol::CInv inv;
    bool block_served = false;
    // Core: tx items while unpaused, then at most one non-tx item, then return (the caller reports
    // more work if an unpaused backlog remains).
    while (!block_served && pin.node->PopGetDataUnlessPaused(inv, /*allow_non_tx=*/true)) {
        if (inv.type != NetProtocol::MSG_TX_INV) block_served = true;
        if (!serve(inv)) {
            pin.node->ClearGetData();
            return false;
        }
    }
    return true;
}

void CConnman::ClearGetData(int nodeid) {
    NodePin pin;
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        for (const auto& node : m_nodes) {
            if (node->id == nodeid) { pin.node = node->AddRef(); break; }
        }
    }
    if (pin.node) pin.node->ClearGetData();
}

bool CConnman::PushMessage(int nodeid, const CNetMessage& msg) {
    // Convert CNetMessage to CSerializedNetMsg
    std::string command = msg.header.GetCommand();
    std::vector<uint8_t> data = msg.Serialize();
    CSerializedNetMsg serialized(std::move(command), std::move(data));
    return PushMessage(nodeid, std::move(serialized));
}

bool CConnman::PushMessage(CNode* pnode, const CNetMessage& msg) {
    if (!pnode) return false;
    // Convert CNetMessage to CSerializedNetMsg
    std::string command = msg.header.GetCommand();
    std::vector<uint8_t> data = msg.Serialize();
    CSerializedNetMsg serialized(std::move(command), std::move(data));
    return PushMessage(pnode, std::move(serialized));
}

void CConnman::WakeMessageHandler() {
    {
        std::lock_guard<std::mutex> lock(mutexMsgProc);
        fMsgProcWake.store(true);
    }
    condMsgProc.notify_one();
}

void CConnman::ThreadSocketHandler() {
    LiveThreadScope live_scope(m_live_threads);  // v4.6.0 lane E: see StopThreads()
    LogPrintf(NET, INFO, "[CConnman] ThreadSocketHandler started\n");

    // Track when we last ran inactivity check (don't run every iteration)
    auto last_inactivity_check = std::chrono::steady_clock::now();
    static constexpr int INACTIVITY_CHECK_INTERVAL_SECONDS = 10;

    // dilv-dedup-livelock-fix (F-007): track when we last swept the rate-limit /
    // dedup maps. PeriodicRateLimitCleanup was DEAD (no caller), so the per-peer
    // map-size cap (MAX_RATE_LIMIT_MAP_SIZE) never ran. Wire it on the same loop as
    // the inactivity check, gated to ~every 60s. This is belt-and-suspenders behind
    // NEW-1 (per-disconnect cleanup): with NEW-1 the maps already shrink on every
    // disconnect, so this sweep is a backstop against any path that leaves residue.
    auto last_ratelimit_cleanup = std::chrono::steady_clock::now();
    static constexpr int RATELIMIT_CLEANUP_INTERVAL_SECONDS = 60;

    while (!interruptNet.load()) {
        DisconnectNodes();
        SocketHandler();

        // Run inactivity check periodically (every 10 seconds)
        auto now = std::chrono::steady_clock::now();
        if (std::chrono::duration_cast<std::chrono::seconds>(now - last_inactivity_check).count()
                >= INACTIVITY_CHECK_INTERVAL_SECONDS) {
            InactivityCheck();
            last_inactivity_check = now;
        }

        // Sweep stale rate-limit / dedup state periodically (every 60 seconds).
        // Lock-safe here: this is OUTSIDE the cs_vNodes scope, and
        // PeriodicRateLimitCleanup acquires only the rate-limit mutexes.
        if (std::chrono::duration_cast<std::chrono::seconds>(now - last_ratelimit_cleanup).count()
                >= RATELIMIT_CLEANUP_INTERVAL_SECONDS) {
            PeriodicRateLimitCleanup();
            last_ratelimit_cleanup = now;
        }
    }

    LogPrintf(NET, INFO, "[CConnman] ThreadSocketHandler stopped\n");
}

using NetBackpressure::RequestElicitsLargeResponse;

// One pass of the message handler: collect, route and process what is ready. Returns fMoreWork
// (Core ThreadMessageHandler): true only when a non-paused peer still has work. Split out of
// ThreadMessageHandler so a test drives exactly the production pass without the thread.
bool CConnman::MessageHandlerPass() {
    bool fMoreWork = false;

    // IBD Redesign Phase 1: Collect messages and route by type
    // Headers and blocks go to async queues (never block this thread)
    // Control messages (version, verack, ping, pong, etc.) process inline (fast)

    struct PendingMessage {
        int node_id;
        CNode* node;   // pinned for the whole pass (PinnedNodes below)
        CProcessedMsg msg;
    };
    std::vector<PendingMessage> pending_messages;
    std::vector<CNode*> getdata_backlog_nodes;   // NETH-2: peers whose getdata backlog is served this pass

    // N1: room left in the two async queues. Only this thread pushes to them and the workers only
    // pop, so room read here can only grow before the routing step below uses it. A headers / block
    // message that does not fit is NOT popped from its peer: it stays charged in vProcessMsg, so the
    // receive bound (fPauseRecv) backpressures the socket. Nothing is dropped (Core has no second
    // queue: it processes inline, so the socket-side bound is the only one).
    size_t headers_room = 0, blocks_room = 0;
    {
        std::lock_guard<std::mutex> hl(m_headers_queue_mutex);
        headers_room = m_headers_queue.size() < MAX_HEADERS_QUEUE_SIZE ? MAX_HEADERS_QUEUE_SIZE - m_headers_queue.size() : 0;
    }
    {
        std::lock_guard<std::mutex> bl(m_blocks_queue_mutex);
        blocks_room = m_blocks_queue.size() < MAX_BLOCKS_QUEUE_SIZE ? MAX_BLOCKS_QUEUE_SIZE - m_blocks_queue.size() : 0;
    }
    const auto admit = [&](const std::string& cmd) {
        if (cmd == "headers") {
            if (headers_room == 0) return false;
            --headers_room;
        } else if (cmd == "block") {
            if (blocks_room == 0) return false;
            --blocks_room;
        }
        return true;
    };

    // Bitcoin Core ThreadMessageHandler NodesSnapshot: every node is pinned
    // while this batch is processed, so a CNode* that a handler on this thread
    // resolves by id (ProcessVersionMessage, ProcessVerackMessage, the node's
    // on_version/on_verack callbacks) stays valid if the peer hangs up and
    // DisconnectNodes reaps it meanwhile. Released after the routing loop.
    PinnedNodes pinned;

    // Collect messages while holding cs_vNodes (short lock duration)
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        pinned.Reserve(m_nodes.size());
        for (auto& node : m_nodes) {
            pinned.Pin(node.get());
        }

        // Fairness: Max messages per node per batch
        constexpr int MAX_MSGS_PER_NODE_PER_BATCH = 50;
        // Global batch limit
        constexpr int MAX_MSGS_TOTAL_PER_BATCH = 500;

        // N4: the walk starts at a rotating offset, and after a global cutoff the next pass resumes
        // just past the last peer visited, so a ready peer behind the cutoff is reached within a
        // bounded number of passes instead of being starved by peers at the front of m_nodes.
        const size_t n_nodes = m_nodes.size();
        const size_t start = n_nodes ? m_handler_start % n_nodes : 0;
        size_t next_start = start + 1;

        for (size_t visited = 0; visited < n_nodes; ++visited) {
            auto& node = m_nodes[(start + visited) % n_nodes];
            if (node->fDisconnect.load()) {
                continue;
            }

            // NETH-2 (Core net_processing.cpp:5405-5413). A peer with an unserved getdata backlog is
            // served that backlog BEFORE another of its messages is touched ("this maintains the order
            // of responses and prevents m_getdata_requests to grow unbounded"); a send-paused peer is
            // not processed at all ("Don't bother if send buffer is too full to respond anyway") and
            // does not count as more work (net.cpp:2956), so the handler sleeps instead of spinning.
            const bool send_paused = node->fPauseSend.load();
            if (node->HasPendingGetData() && !send_paused) {
                getdata_backlog_nodes.push_back(node.get());
                continue;
            }
            // M-1 (mutual pause). A peer that is send-paused AND recv-paused cannot make progress
            // by waiting: its own backlog / sends wait for the remote to read, and the remote may be
            // in the same state toward us (two nodes each serving the other large blocks), so neither
            // reads and both sit until the socket timeout. Core has the same shape and avoids it by
            // never downloading from a peer without more chain work, plus its 20 minute timeout.
            // Here, in that state only, the handler pops messages that cannot elicit a large
            // response (blocks, headers, inv, pings...) so the receive backlog drains, reading
            // resumes and the remote's send queue drains. A request that CAN elicit a large response
            // stays queued. The popping is itself bounded by the peer's send memory: it stops once that
            // passes C = 2 x send bound + MAX_PROTOCOL_MESSAGE_LENGTH. C is above anything an honest
            // peer has queued when relief starts (the send bound plus one maximum-size message: the
            // getdata server stops at the pause and sends at most one non-tx item per call, and a block
            // is never pushed unsolicited), so honest pairs always get relief; a smaller C (2 x the
            // bound alone) stalls two honest peers exchanging 4 MiB blocks. The queue is therefore at
            // most C plus the responses to the messages popped in the last pass: responses are pushed
            // after this walk, so the check below cannot see them. That is at most
            // MAX_MSGS_PER_NODE_PER_BATCH messages, all admitted (none is a getdata, getheaders,
            // getaddr, mempool or getblocktxn). For every admitted command but one, the reply is no
            // larger than the message that caused it, or is a fixed small message: the getdata for a
            // tx inv is at most 50000 items x 36 bytes + CompactSize (net.cpp inv/getdata rows,
            // 1,800,009 bytes) and needs an inv of the same size from the peer, a cmpctblock draws a
            // request of at most half its size, a pong is 32 bytes, a dnaires at most 8192 + 24.
            // headers queues at most one getheaders per message (HeadersManager::ProcessHeaders makes
            // at most one fork request attempt per call, as Core sends one per unconnecting headers
            // message), so it draws at most one reply per message like the others. That reply is about 1.1 KB (a
            // locator and a stop hash) against a trigger that can be one 145 byte header, so it is the
            // one reply that can exceed its trigger in bytes; a full pass of
            // MAX_MSGS_PER_NODE_PER_BATCH messages adds at most that many such replies, a few tens of
            // KB against the margin H keeps above C. The relief ceiling does not bound the queue on
            // its own: the hard cap H in CNode::PushSendMsg does, whatever any handler pushes and
            // whether or not the push answers a message (relay announcements, pings, headers replies).
            // What was requested stays below H for two reasons. Requested responses stop at the send
            // pause. Replies to messages popped here stop at C (plus the last pass's replies, bounded
            // above): the check at the top of the loop reads the send memory before each pop, so once
            // the queue is above C nothing more is popped, and replies cannot pile up over several
            // passes. H = 2 x C + the receive bound + MAX_PROTOCOL_MESSAGE_LENGTH is above both. A
            // peer that reads more slowly than we push unsolicited messages (relay, ping) reaches H
            // and is disconnected, with one log line and no ban. The send timeout (H-1) bounds how
            // long a stalled queue is kept.
            const bool relief = send_paused && node->fPauseRecv.load();
            if (send_paused && !relief) {
                continue;
            }
            const size_t relief_ceiling = NetBackpressure::ReliefCeilingBytes();

            int msgs_from_this_node = 0;
            bool held_by_async_queue = false;
            bool hit_global_cutoff = false;
            CProcessedMsg processed_msg;
            while (true) {
                // Lock order: read at the top of the iteration, never inside the PopProcessMsgIf
                // lambda. GetSendMemUsage takes cs_vSendMsg, a leaf (its holders are the CNode
                // accessors in node.cpp, which take nothing else), so here it adds only the edge
                // cs_vNodes -> cs_vSendMsg; inside the lambda cs_vProcessMsg is held and it would
                // add cs_vProcessMsg -> cs_vSendMsg.
                if (relief && node->GetSendMemUsage() > relief_ceiling) {
                    break;
                }
                bool refused = false;
                if (!node->PopProcessMsgIf(processed_msg, [&](const std::string& cmd) {
                        if (relief && RequestElicitsLargeResponse(cmd)) return false;
                        if (admit(cmd)) return true;
                        refused = true;
                        return false;
                    })) {
                    held_by_async_queue = refused;
                    break;
                }
                // PIPELINE COUNTER: Step 3 - Block popped from node's vProcessMsg
                if (processed_msg.command == "block") {
                    g_blocks_popped_from_node++;
                }
                const bool large_response = RequestElicitsLargeResponse(processed_msg.command);
                pending_messages.push_back({node->id, node.get(), std::move(processed_msg)});
                msgs_from_this_node++;

                // Core handles ONE message per peer per pass, so the pause is re-read after every
                // response. A batch of up to 50 would let 50 requests push 50 responses before the
                // flag is next read; stop after any request whose response can be large.
                if (large_response) {
                    break;
                }
                if (msgs_from_this_node >= MAX_MSGS_PER_NODE_PER_BATCH) {
                    break;
                }
                if (pending_messages.size() >= static_cast<size_t>(MAX_MSGS_TOTAL_PER_BATCH)) {
                    fMoreWork = true;
                    hit_global_cutoff = true;
                    break;
                }
            }

            // A message held back by a full async queue is not "more work" (that would spin): the
            // worker that frees a slot wakes this thread (WakeMessageHandler).
            if (!held_by_async_queue && node->HasProcessMsgs() && !node->fPauseSend.load()) {
                fMoreWork = true;
            }
            if (relief && msgs_from_this_node > 0 && node->HasProcessMsgs()) {
                fMoreWork = true;   // M-1: keep draining while the mutual pause lasts
            }

            if (hit_global_cutoff || pending_messages.size() >= static_cast<size_t>(MAX_MSGS_TOTAL_PER_BATCH)) {
                next_start = start + visited + 1;
                break;
            }
        }
        m_handler_start = n_nodes ? next_start % n_nodes : 0;
    }
    // cs_vNodes released

    // Route messages by type
    int headers_queued = 0;
    int blocks_queued = 0;
    int control_processed = 0;

    for (const auto& pending : pending_messages) {
        // SHUTSTALL: CConnman::Stop() joins this thread, so a stop that arrives mid-pass must not
        // wait for the rest of a batch (up to 500 inline messages). Bitcoin Core v28.0
        // ThreadMessageHandler (net.cpp:2950-2962) returns once flagInterruptMsgProc is set,
        // after each node's ProcessMessages and SendMessages; here the test is per message.
        // Shutdown discards the unrouted remainder; the batch pin is released below as usual.
        if (flagInterruptMsgProc.load()) {
            fMoreWork = false;
            break;
        }
        const std::string& cmd = pending.msg.command;

        // IBD Redesign: Route headers and blocks to async queues
        if (cmd == "headers") {
            // Queue for async processing - NEVER BLOCK HERE. Room was reserved at collection (N1):
            // nothing is dropped.
            {
                std::lock_guard<std::mutex> lock(m_headers_queue_mutex);
                m_headers_queue.push({pending.node_id, pending.msg.command, pending.msg.data, pending.msg.stamp});
            }
            m_headers_cv.notify_one();
            headers_queued++;
        }
        else if (cmd == "block") {
            // Queue for async processing - NEVER BLOCK HERE. Room was reserved at collection (N1).
            {
                std::lock_guard<std::mutex> lock(m_blocks_queue_mutex);
                m_blocks_queue.push({pending.node_id, pending.msg.command, pending.msg.data, pending.msg.stamp});
            }
            m_blocks_cv.notify_one();
            blocks_queued++;
            // PIPELINE COUNTER: Step 4 - Block pushed to m_blocks_queue
            g_blocks_routed_to_queue++;
        }
        else {
            // Control messages: process inline (fast - version, verack, ping, pong, inv, getdata, etc.)
            bool success = ProcessQueuedMessage({pending.node_id, pending.msg.command, pending.msg.data, pending.msg.stamp});
            if (!success) {
                // Inside the batch-pin scope: a throwing log must not end the loop.
                CONNMAN_LOG_NOTHROW(NET, WARN, "[CConnman] Failed to process control message '%s' from node %d\n",
                                    cmd.c_str(), pending.node_id);
            }
            control_processed++;
            // N3: a getdata serves tx items and at most ONE block per call, so a backlog may remain
            // although the peer is not paused: that is more work (Core ProcessGetData returns it).
            if (RequestElicitsLargeResponse(cmd) && pending.node->HasPendingGetData() && !pending.node->fPauseSend.load()) {
                fMoreWork = true;
            }
        }
    }

    // NETH-2: serve each peer's getdata backlog, item by item, until its send buffer is full again.
    // The batch pin is still held, so the node outlives the call. A drained, un-paused peer that
    // still has messages is more work (net_processing.cpp:5405-5409 returns "more work" the same way).
    for (CNode* node : getdata_backlog_nodes) {
        // SHUTSTALL: same per-iteration interrupt test as the routing loop above (Core net.cpp:2958-2962).
        if (flagInterruptMsgProc.load()) {
            fMoreWork = false;
            break;
        }
        if (!m_msg_processor) {
            // N8: nothing can serve the backlog; keeping it would leave the peer skipped forever.
            node->ClearGetData();
            static std::atomic<bool> s_logged{false};
            if (!s_logged.exchange(true)) {
                LogPrintf(NET, WARN, "[CConnman] getdata backlog dropped: no message processor registered\n");
            }
            continue;
        }
        m_msg_processor->ProcessPendingGetData(node->id);
        if (!node->fPauseSend.load() && (node->HasProcessMsgs() || node->HasPendingGetData())) {
            fMoreWork = true;
        }
    }
    pinned.ReleaseAll();

    // Log routing summary (reduced logging)
    if (headers_queued > 0 || blocks_queued > 0) {
        LogPrintf(NET, DEBUG, "[CConnman] Routed: %d headers, %d blocks to async; %d control inline\n",
                  headers_queued, blocks_queued, control_processed);
    }

    return fMoreWork;
}

void CConnman::ThreadMessageHandler() {
    LiveThreadScope live_scope(m_live_threads);  // v4.6.0 lane E: see StopThreads()
    LogPrintf(NET, INFO, "[CConnman] ThreadMessageHandler started (async dispatch mode)\n");

    while (!flagInterruptMsgProc.load()) {
        // DEFERRED-RECLAMATION CHECKPOINT — the loop top, which for THIS thread is
        // the every-iteration point: its wait sits at the BOTTOM and is skipped
        // entirely while fMoreWork is true, so a checkpoint there would never fire
        // during IBD. Here the batch is not yet collected and nothing is resolved.
        // Gap between checkpoints: one batch (<=500 messages) plus at most the
        // 100ms bottom wait. Control messages are processed INLINE on this thread
        // (getheaders/getdata/inv), and those resolve block indices.
        g_chainstate.EpochCheckpoint("p2p-msg-handler");

        const bool fMoreWork = MessageHandlerPass();

        // Wait for more work
        if (!fMoreWork && !flagInterruptMsgProc.load()) {
            std::unique_lock<std::mutex> lock(mutexMsgProc);
            {
                // OFFLINE FOR THE DURATION OF THE WAIT. Checkpointing before the wait
                // publishes an epoch that then FREEZES while this thread is parked, pinning
                // every entry unlinked afterwards -- a server asleep in accept() for an hour
                // pins an hour of evictions, which is what made the design note's "parked
                // threads pin nothing" false. Going offline removes this thread from the
                // quiescent-state calculation entirely, exactly as an exited thread is
                // removed; the scope re-enters on EVERY exit path, before anything is
                // resolved.
                EpochOfflineScope offline(&g_chainstate);
                condMsgProc.wait_for(lock, std::chrono::milliseconds(100), [this] {
                    return fMsgProcWake.load() || flagInterruptMsgProc.load();
                });
            }
            fMsgProcWake.store(false);
        }
    }

    LogPrintf(NET, INFO, "[CConnman] ThreadMessageHandler stopped\n");
}

// IBD Redesign Phase 1: Helper to process a queued message
bool CConnman::ProcessQueuedMessage(const QueuedMessage& msg) {
    // Convert to CNetMessage
    CNetMessage message(msg.command, msg.data);

    // Process using message processor or fallback handler
    bool success = false;
    if (m_msg_processor) {
        success = m_msg_processor->ProcessMessage(msg.node_id, message, msg.stamp.matched ? &msg.stamp : nullptr);
    } else if (m_msg_handler) {
        // Fallback to callback if processor not set
        std::lock_guard<std::mutex> lock(cs_vNodes);
        for (auto& node : m_nodes) {
            if (node->id == msg.node_id && !node->fDisconnect.load()) {
                success = m_msg_handler(node.get(), msg.command, msg.data);
                break;
            }
        }
    }

    // Handle misbehavior tracking on failure
    if (!success && m_peer_manager) {
        auto peer = m_peer_manager->GetPeer(msg.node_id);
        // Phase 2 port: misbehavior_score moved into CPeerScorer; query via
        // the manager's accessor.
        const int score = m_peer_manager->GetMisbehaviorScore(msg.node_id);
        if (peer && score > 100) {
            LogPrintf(NET, INFO, "[CConnman] Disconnecting node %d due to misbehavior (score: %d)\n",
                      msg.node_id, score);
            std::lock_guard<std::mutex> lock(cs_vNodes);
            for (auto& node : m_nodes) {
                if (node->id == msg.node_id) {
                    node->MarkDisconnect();
                    break;
                }
            }
        }
    }

    return success;
}

// IBD Redesign Phase 1: Headers worker thread
// Processes headers messages asynchronously - headers processing can take 100+ seconds
// for 2000 headers with RandomX, so this MUST NOT block the message handler
void CConnman::HeadersWorkerThread() {
    LiveThreadScope live_scope(m_live_threads);  // v4.6.0 lane E: see StopThreads()
    LogPrintf(NET, INFO, "[CConnman] HeadersWorkerThread started\n");

    while (!flagInterruptMsgProc.load()) {
        QueuedMessage msg;

        // DEFERRED-RECLAMATION CHECKPOINT — before the wait, not after the work.
        // At the loop top this thread has finished the previous unit and taken no
        // new one, so it holds no CBlockIndex*. ProcessQueuedMessage below reaches
        // block_processing, which resolves index pointers, so this thread IS a
        // participant: without this it would pin the graveyard for the whole run.
        g_chainstate.EpochCheckpoint("p2p-headers-worker");

        // Wait for work
        {
            std::unique_lock<std::mutex> lock(m_headers_queue_mutex);
            {
                // OFFLINE FOR THE DURATION OF THE WAIT. Checkpointing before the wait
                // publishes an epoch that then FREEZES while this thread is parked, pinning
                // every entry unlinked afterwards -- a server asleep in accept() for an hour
                // pins an hour of evictions, which is what made the design note's "parked
                // threads pin nothing" false. Going offline removes this thread from the
                // quiescent-state calculation entirely, exactly as an exited thread is
                // removed; the scope re-enters on EVERY exit path, before anything is
                // resolved.
                EpochOfflineScope offline(&g_chainstate);
                m_headers_cv.wait(lock, [this] {
                    return !m_headers_queue.empty() || flagInterruptMsgProc.load();
                });
            }

            if (flagInterruptMsgProc.load()) {
                break;
            }

            if (m_headers_queue.empty()) {
                continue;
            }

            msg = std::move(m_headers_queue.front());
            m_headers_queue.pop();
        }
        WakeMessageHandler();   // N1: a freed slot may admit a message the handler held back

        // Process headers message (expensive - RandomX hash computation)
        LogPrintf(NET, DEBUG, "[HeadersWorker] Processing headers from node %d\n", msg.node_id);
        auto start = std::chrono::steady_clock::now();

        bool success = ProcessQueuedMessage(msg);

        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        LogPrintf(NET, DEBUG, "[HeadersWorker] Processed headers from node %d in %lld ms (success=%d)\n",
                  msg.node_id, elapsed, success);
    }

    LogPrintf(NET, INFO, "[CConnman] HeadersWorkerThread stopped\n");
}

// IBD Redesign Phase 1: Blocks worker thread
// Processes block messages asynchronously - block validation can take time
// and we don't want to block the message handler
void CConnman::BlocksWorkerThread() {
    LiveThreadScope live_scope(m_live_threads);  // v4.6.0 lane E: see StopThreads()
    LogPrintf(NET, INFO, "[CConnman] BlocksWorkerThread started\n");

    while (!flagInterruptMsgProc.load()) {
        QueuedMessage msg;

        // DEFERRED-RECLAMATION CHECKPOINT — before the wait, not after the work.
        // At the loop top this thread has finished the previous unit and taken no
        // new one, so it holds no CBlockIndex*. ProcessQueuedMessage below reaches
        // block_processing, which resolves index pointers, so this thread IS a
        // participant: without this it would pin the graveyard for the whole run.
        g_chainstate.EpochCheckpoint("p2p-blocks-worker");

        // Wait for work
        {
            std::unique_lock<std::mutex> lock(m_blocks_queue_mutex);
            {
                // OFFLINE FOR THE DURATION OF THE WAIT. Checkpointing before the wait
                // publishes an epoch that then FREEZES while this thread is parked, pinning
                // every entry unlinked afterwards -- a server asleep in accept() for an hour
                // pins an hour of evictions, which is what made the design note's "parked
                // threads pin nothing" false. Going offline removes this thread from the
                // quiescent-state calculation entirely, exactly as an exited thread is
                // removed; the scope re-enters on EVERY exit path, before anything is
                // resolved.
                EpochOfflineScope offline(&g_chainstate);
                m_blocks_cv.wait(lock, [this] {
                    return !m_blocks_queue.empty() || flagInterruptMsgProc.load();
                });
            }

            if (flagInterruptMsgProc.load()) {
                break;
            }

            if (m_blocks_queue.empty()) {
                continue;
            }

            msg = std::move(m_blocks_queue.front());
            m_blocks_queue.pop();
        }
        WakeMessageHandler();   // N1: a freed slot may admit a message the handler held back

        // PIPELINE COUNTER: Step 5 - Block popped by BlocksWorkerThread
        g_blocks_worker_received++;

        // Process block message
        LogPrintf(NET, DEBUG, "[BlocksWorker] Processing block from node %d\n", msg.node_id);
        auto start = std::chrono::steady_clock::now();

        bool success = ProcessQueuedMessage(msg);

        // PIPELINE COUNTER: Step 6 - Block processed
        g_blocks_processed++;

        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        LogPrintf(NET, DEBUG, "[BlocksWorker] Processed block from node %d in %lld ms (success=%d)\n",
                  msg.node_id, elapsed, success);

        // PIPELINE COUNTER SUMMARY - Log every block to find where they drop
        // OPS-5: left-on debugging instrument, was a level louder (INFO) than the
        // permanent per-block log immediately above it (DEBUG) — demoted.
        LogPrintf(NET, DEBUG, "[PIPELINE] extracted=%d pushed=%d popped=%d routed=%d worker=%d processed=%d\n",
                  g_blocks_extracted.load(), g_blocks_pushed_to_node.load(),
                  g_blocks_popped_from_node.load(), g_blocks_routed_to_queue.load(),
                  g_blocks_worker_received.load(), g_blocks_processed.load());
    }

    LogPrintf(NET, INFO, "[CConnman] BlocksWorkerThread stopped\n");
}

void CConnman::AddManualNode(const NetProtocol::CAddress& addr) {
    std::lock_guard<std::mutex> lock(cs_manual_nodes);
    std::string ip = addr.ToStringIP();
    // Avoid duplicates — compare by ip:port (not just IP)
    // Supports multiple manual nodes on the same IP with different ports
    for (const auto& existing : m_manual_nodes) {
        if (existing.ToStringIP() == ip && existing.port == addr.port) {
            return;
        }
    }
    m_manual_nodes.push_back(addr);
    LogPrintf(NET, INFO, "[CConnman] Added manual node %s:%d (auto-reconnect enabled)\n",
              ip.c_str(), addr.port);
}

void CConnman::RemoveManualNode(const std::string& ip_str) {
    std::lock_guard<std::mutex> lock(cs_manual_nodes);
    m_manual_nodes.erase(
        std::remove_if(m_manual_nodes.begin(), m_manual_nodes.end(),
            [&ip_str](const NetProtocol::CAddress& a) {
                return a.ToStringIP() == ip_str;
            }),
        m_manual_nodes.end());
    LogPrintf(NET, INFO, "[CConnman] Removed manual node %s (auto-reconnect disabled)\n",
              ip_str.c_str());
}

void CConnman::ThreadOpenConnections() {
    LiveThreadScope live_scope(m_live_threads);  // v4.6.0 lane E: see StopThreads()
    LogPrintf(NET, INFO, "[CConnman] ThreadOpenConnections started\n");

    // Phase 4 port: per-class outbound targets, sourced from chainparams.
    //   FullRelay   — default (Bitcoin's 8 for both chains)
    //   BlockRelay  — DilV 4, DIL 2 (plan §10 Q4 — DilV's 45s blocks
    //                 benefit from faster propagation)
    const size_t TARGET_FULL_RELAY = (Dilithion::g_chainParams != nullptr)
        ? static_cast<size_t>(Dilithion::g_chainParams->nOutboundFullRelayTarget) : 8;
    const size_t TARGET_BLOCK_RELAY = (Dilithion::g_chainParams != nullptr)
        ? static_cast<size_t>(Dilithion::g_chainParams->nOutboundBlockRelayTarget) : 2;
    constexpr int CONNECTION_INTERVAL_SECONDS = 10;  // Check every 10 seconds (was 60)

    while (!interruptNet.load()) {
        // Wait for connection interval or interrupt
        for (int i = 0; i < CONNECTION_INTERVAL_SECONDS && !interruptNet.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }

        if (interruptNet.load()) {
            break;
        }

        if (!m_peer_manager || !m_msg_processor) {
            continue;  // Not initialized yet
        }

        // Get currently connected peer IPs (both inbound AND outbound)
        // connected_ips: IP-only for seed/AddrMan dedup (one connection per IP)
        // connected_endpoints: ip:port for manual node reconnect (supports multiple ports per IP)
        std::set<std::string> connected_ips;
        std::set<std::string> connected_endpoints;
        {
            std::lock_guard<std::mutex> lock(cs_vNodes);
            for (const auto& node : m_nodes) {
                if (node && !node->fDisconnect.load()) {
                    connected_ips.insert(node->addr.ToStringIP());
                    connected_endpoints.insert(node->addr.ToStringIP() + ":" + std::to_string(node->addr.port));
                }
            }
        }

        // PHASE 1: Ensure seed nodes are connected (skip if --connect used)
        if (!m_connect_only) {
        auto seeds = m_peer_manager->GetSeedNodes();
        for (const auto& seed_addr : seeds) {
            std::string seed_ip = seed_addr.ToStringIP();

            // Skip if already connected to this seed
            if (connected_ips.count(seed_ip)) {
                continue;
            }

            // Skip non-routable (shouldn't happen for seeds)
            if (!seed_addr.IsRoutable()) {
                continue;
            }

            // Attempt connection to seed
            LogPrintf(NET, INFO, "[CConnman] Connecting to seed node %s:%d\n",
                      seed_ip.c_str(), seed_addr.port);
            CNodeRef pnode = ConnectNode(seed_addr);
            if (pnode) {
                // Note: Connection is async - STATE_CONNECTING until TCP handshake completes
                // Don't mark as "connected" yet - SocketHandler will log when connection succeeds
                connected_ips.insert(std::move(seed_ip));  // Move instead of copy (perf fix)
                // NOTE: Do NOT call MarkAddressGood here - handshake hasn't completed yet.
                // Good is called after VERACK (ProcessVerackMessage).
            }
        }

        // PHASE 2: Per-class outbound fill (Phase 4 port).
        // Count current outbound by class, then fill FullRelay slots first
        // (chain-of-blocks sync priority), then BlockRelay slots (anti-
        // eclipse). Both classes draw from AddrMan via the same
        // SelectAddressesToConnect path; the class is set on the resulting
        // CNode at construction.
        size_t full_relay_count = 0;
        size_t block_relay_count = 0;
        {
            std::lock_guard<std::mutex> lock(cs_vNodes);
            for (const auto& node : m_nodes) {
                if (!node || node->fInbound || node->fDisconnect.load()) continue;
                if (node->fManual) continue;  // Manual is its own bucket
                switch (node->m_outbound_class) {
                    case CNode::OutboundClass::FullRelay:  ++full_relay_count;  break;
                    case CNode::OutboundClass::BlockRelay: ++block_relay_count; break;
                    default: break;
                }
            }
        }

        auto fill_class = [&](CNode::OutboundClass cls,
                              size_t current,
                              size_t target,
                              const char* class_name) {
            if (current >= target) return;
            const size_t needed = target - current;
            auto addrs = m_peer_manager->SelectAddressesToConnect(
                static_cast<int>(needed * 3));
            size_t made = 0;
            for (const auto& addr : addrs) {
                if (made >= needed) break;
                std::string ip_str = addr.ToStringIP();
                if (connected_ips.count(ip_str)) continue;
                if (!addr.IsRoutable()) continue;
                m_peer_manager->MarkAddressTried(addr);
                CNodeRef pnode = ConnectNode(addr, /*manual=*/false, cls);
                if (pnode) {
                    LogPrintf(NET, INFO,
                        "[CConnman] ThreadOpenConnections: connected to %s as %s (node %d)\n",
                        ip_str.c_str(), class_name, pnode->id);
                    ++made;
                    connected_ips.insert(std::move(ip_str));
                }
            }
            if (made > 0) {
                LogPrintf(NET, INFO,
                    "[CConnman] Made %zu new %s outbound connection(s) from AddrMan\n",
                    made, class_name);
            }
        };

        fill_class(CNode::OutboundClass::FullRelay,  full_relay_count,
                   TARGET_FULL_RELAY,  "FullRelay");
        fill_class(CNode::OutboundClass::BlockRelay, block_relay_count,
                   TARGET_BLOCK_RELAY, "BlockRelay");

        } // end !m_connect_only (skip seeds + AddrMan when --connect used)

        // PHASE 3: Auto-reconnect manual nodes (Bitcoin Core pattern)
        // --connect, --addnode, and RPC addnode peers are automatically reconnected
        // Uses ip:port matching (not just IP) to support multiple manual nodes on same IP
        // Backoff: wait 60s between reconnect attempts per endpoint to avoid ID leak
        {
            static std::map<std::string, std::chrono::steady_clock::time_point> s_lastReconnectAttempt;
            auto now_tp = std::chrono::steady_clock::now();

            std::lock_guard<std::mutex> lock(cs_manual_nodes);
            for (const auto& manual_addr : m_manual_nodes) {
                std::string manual_ip = manual_addr.ToStringIP();
                std::string manual_endpoint = manual_ip + ":" + std::to_string(manual_addr.port);
                if (connected_endpoints.count(manual_endpoint)) {
                    s_lastReconnectAttempt.erase(manual_endpoint);  // Reset backoff on success
                    continue;  // Already connected to this ip:port
                }

                // Backoff: don't retry more than once per 60s per endpoint
                auto it = s_lastReconnectAttempt.find(manual_endpoint);
                if (it != s_lastReconnectAttempt.end()) {
                    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now_tp - it->second).count();
                    if (elapsed < 60) continue;
                }
                s_lastReconnectAttempt[manual_endpoint] = now_tp;

                LogPrintf(NET, INFO, "[CConnman] Auto-reconnecting manual node %s:%d\n",
                          manual_ip.c_str(), manual_addr.port);
                CNodeRef pnode = ConnectNode(manual_addr, true);
                if (pnode) {
                    connected_endpoints.insert(std::move(manual_endpoint));
                    connected_ips.insert(std::move(manual_ip));
                }
            }
        }
    }

    LogPrintf(NET, INFO, "[CConnman] ThreadOpenConnections stopped\n");
}

void CConnman::SocketHandler() {
    std::set<int> recv_set, send_set, error_set;

    // Collect sockets
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        for (const auto& node : m_nodes) {
            int sock = node->GetSocket();
            if (sock < 0) continue;
            if (node->fDisconnect.load()) {
                LogPrintf(NET, DEBUG, "[CConnman] Node %d marked for disconnect, skipping\n", node->id);
                continue;
            }

            // NETH-2 (Core net.cpp:2003): a peer whose unprocessed backlog is over the receive bound
            // is not read until the handler drains it. It stays in the error set, so a reset is seen.
            if (!node->fPauseRecv.load()) {
                recv_set.insert(sock);
            }
            // Add to send_set if: has messages to send OR connection is in progress
            // For non-blocking connect(), writability indicates connection completed
            int node_state = node->state.load();
            bool has_send = node->HasSendMsgs();
            if (has_send || node_state == CNode::STATE_CONNECTING) {
                send_set.insert(sock);
            }
            error_set.insert(sock);

            // Debug: Log each node's state periodically (every 100th call)
            static int call_count = 0;
            if (++call_count % 100 == 0) {
                LogPrintf(NET, DEBUG, "[CConnman] SocketHandler: node %d state=%d has_send=%d sock=%d\n",
                          node->id, node_state, has_send, sock);
            }
        }
    }

    // Add listen socket
    if (CSock::IsValid(m_listen_socket)) {
        recv_set.insert(m_listen_socket);
    }

    // Wait for events
    if (!SocketEventsSelect(recv_set, send_set, error_set)) {
        return;  // Timeout or interrupt
    }

    // Handle listen socket (new connections)
    // BUG #137 FIX: Loop to accept ALL pending connections, not just one
    // Multiple connections can arrive between select() calls
    if (CSock::IsValid(m_listen_socket) && recv_set.count(m_listen_socket)) {
        while (true) {
            struct sockaddr_storage client_addr;
            socklen_t addr_len = sizeof(client_addr);

            socket_t client_fd = accept(m_listen_socket, (struct sockaddr*)&client_addr, &addr_len);
            if (!CSock::IsValid(client_fd)) {
#ifdef _WIN32
                int err = WSAGetLastError();
                if (err != WSAEWOULDBLOCK) {
                    LogPrintf(NET, ERROR, "[CConnman] Accept failed: %d\n", err);
                }
#else
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    LogPrintf(NET, ERROR, "[CConnman] Accept failed: %d\n", errno);
                }
#endif
                break;  // No more pending connections
            }

            // A descriptor at/above FD_SETSIZE cannot be waited on by this
            // select() loop; refuse it
            // here, while we still own it outright and nothing references it.
            if (!IsFdSelectable(static_cast<fdset_sock_t>(client_fd))) {
                static std::atomic<uint64_t> s_refusals{0};
                const uint64_t n = ++s_refusals;
                if (ShouldLogRefusal(n)) {
                    LogPrintf(NET, ERROR, "[CConnman] Refusing inbound: descriptor %lld >= FD_SETSIZE %d - "
                              "the process is at its open-file limit (refusal #%llu)\n",
                              static_cast<long long>(client_fd), static_cast<int>(FD_SETSIZE),
                              static_cast<unsigned long long>(n));
                }
                CSock::Close(client_fd);
                continue;
            }

            // Set non-blocking
            if (!CSock::SetNonBlocking(client_fd)) {
                LogPrintf(NET, ERROR, "[CConnman] SocketHandler: Failed to set non-blocking\n");
                CSock::Close(client_fd);
                continue;
            }

            // Extract address (unwraps IPv4-mapped IPv6 for backward compatibility)
            std::string ip_str_buf;
            uint16_t port;
            if (!CSock::ExtractAddress(client_addr, ip_str_buf, port)) {
                LogPrintf(NET, ERROR, "[CConnman] SocketHandler: Failed to extract address\n");
                CSock::Close(client_fd);
                continue;
            }
            const char* ip_str = ip_str_buf.c_str();

            // Create address (SetFromString handles both IPv4 and IPv6)
            NetProtocol::CAddress addr;
            addr.SetFromString(ip_str_buf);
            addr.port = port;
            addr.services = NetProtocol::NODE_NETWORK;

            // Create CNode first (before locking)
            int node_id = m_next_node_id++;
            auto node = std::make_unique<CNode>(node_id, addr, true);  // true = inbound
            CNode* pnode = node.get();

            pnode->SetSocket(static_cast<int>(client_fd));
            pnode->state.store(CNode::STATE_CONNECTED);

            // Per-IP connection limit with outbound duplicate prevention
            // Rule 1: If we already have an OUTBOUND to this IP, reject (same node, wasteful)
            // Rule 2: Allow up to nMaxInboundPerIP INBOUND from same IP (NAT: multiple nodes behind one router)
            const int max_per_ip = m_options.nMaxInboundPerIP;
            {
                std::lock_guard<std::mutex> lock(cs_vNodes);

                bool has_outbound = false;
                int inbound_count = 0;       // inbound from THIS ip (per-IP cap)
                size_t total_inbound = 0;    // all inbound (global inbound cap)
                size_t total_count = m_nodes.size();  // all nodes (global total cap)
                for (const auto& existing_node : m_nodes) {
                    if (existing_node && !existing_node->fDisconnect.load()) {
                        if (existing_node->fInbound) {
                            ++total_inbound;
                        }
                        if (existing_node->addr.ToStringIP() == std::string(ip_str)) {
                            if (!existing_node->fInbound) {
                                has_outbound = true;
                                break;
                            }
                            ++inbound_count;
                        }
                    }
                }

                if (has_outbound) {
                    LogPrintf(NET, WARN, "[CConnman] Rejecting inbound from %s (already have outbound connection)\n", ip_str);
                    // Node destructor will close socket
                    continue;  // Skip to next pending connection
                }

                if (inbound_count >= max_per_ip) {
                    LogPrintf(NET, WARN, "[CConnman] Rejecting inbound from %s (%d inbound connections, max %d per IP)\n",
                              ip_str, inbound_count, max_per_ip);
                    // Node destructor will close socket
                    continue;  // Skip to next pending connection
                }

                // Global cap enforcement (2026-06-01 fix): the dedicated
                // AcceptConnection() helper enforces nMaxInbound/nMaxTotal
                // (connman.cpp:445-471), but it has NO production caller — every
                // real inbound is accepted here in SocketHandler, which previously
                // enforced ONLY the per-IP cap. peers.size()/m_nodes could
                // therefore race up to MAX_TOTAL_CONNECTIONS unchecked. Mirror
                // AcceptConnection's caps. We intentionally do NOT call
                // EvictPeersIfNeeded() here: it would acquire CPeerManager's
                // cs_peers/cs_nodes while we hold cs_vNodes (extra cross-object
                // lock nesting in a hot accept path), and — since eviction now
                // marks-for-disconnect rather than freeing synchronously — it
                // would not free a slot this pass anyway. PeriodicMaintenance runs
                // eviction on its own cadence; here we simply reject over-cap
                // inbounds so the maps cannot exceed the configured limits.
                if (total_inbound >= static_cast<size_t>(m_options.nMaxInbound)) {
                    LogPrintf(NET, WARN, "[CConnman] Rejecting inbound from %s (inbound limit reached %zu/%d)\n",
                              ip_str, total_inbound, m_options.nMaxInbound);
                    // Node destructor will close socket
                    continue;  // Skip to next pending connection
                }

                if (total_count >= static_cast<size_t>(m_options.nMaxTotal)) {
                    LogPrintf(NET, WARN, "[CConnman] Rejecting inbound from %s (total connection limit reached %zu/%d)\n",
                              ip_str, total_count, m_options.nMaxTotal);
                    // Node destructor will close socket
                    continue;  // Skip to next pending connection
                }

                // FIX: Register with CPeerManager BEFORE adding to m_nodes
                // This prevents race condition where VERSION handler calls AddPeerWithId
                // before RegisterNode populates node_refs
                //
                // BUG #148 ROOT CAUSE FIX: Check return value!
                // If RegisterNode returns false (banned IP), do NOT add to m_nodes
                // Otherwise GetNode() will return nullptr during handshake
                if (!DispatchPeerConnected(node_id, pnode, addr, true)) {
                    LogPrintf(NET, WARN, "[CConnman] Rejecting banned inbound from %s\n", ip_str);
                    // Node destructor will close socket
                    continue;  // Skip to next pending connection
                }

                // Not a duplicate and not banned - add to m_nodes (still holding lock)
                m_nodes.push_back(std::move(node));
            }

            LogPrintf(NET, INFO, "[CConnman] Accepted inbound connection from %s:%d (node %d)\n",
                      ip_str, port, node_id);
        }
    }

    // Handle each node
    bool fWakeMessageHandler = false;

    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        for (auto& node : m_nodes) {
            int sock = node->GetSocket();
            if (sock < 0) continue;

            // Check for errors
            if (error_set.count(sock)) {
                node->MarkDisconnect();
                continue;
            }

            // Check for connect completion (writability on CONNECTING socket)
            if (node->state.load() == CNode::STATE_CONNECTING && send_set.count(sock)) {
                // Check if connection completed successfully
                int error = 0;
                socklen_t len = sizeof(error);
#ifdef _WIN32
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&error, &len) == 0) {
#else
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &len) == 0) {
#endif
                    if (error == 0) {
                        // Connection succeeded
                        node->state.store(CNode::STATE_CONNECTED);
                        LogPrintf(NET, INFO, "[CConnman] Connection established to node %d\n", node->id);

                        // BUG #139 FIX: Send VERSION immediately after connection completes
                        // Only send if node is outbound and VERSION hasn't been sent yet
                        if (!node->fInbound && !node->fVersionSent.load()) {
                            if (m_msg_processor) {
                                // PEER DISCOVERY FIX: Use learned external IP instead of 0.0.0.0
                                NetProtocol::CAddress local_addr;
                                local_addr.services = NetProtocol::NODE_NETWORK;
                                std::string externalIP = GetExternalIP();
                                if (!externalIP.empty()) {
                                    local_addr.SetFromString(externalIP);
                                    local_addr.port = m_options.nListenPort;
                                } else {
                                    local_addr.SetIPv4(0);
                                    local_addr.port = 0;
                                }
                                CNetMessage version_msg = m_msg_processor->CreateVersionMessage(node->addr, local_addr);
                                PushMessage(node.get(), version_msg);
                                node->fVersionSent.store(true);
                                // BUG #148 FIX: Also update CNode::state to prevent state drift
                                node->state.store(CNode::STATE_VERSION_SENT);
                                LogPrintf(NET, INFO, "[CConnman] Sent VERSION to node %d after connect\n", node->id);

                                // SSOT FIX #1: Update CNode::state (single source of truth) first
                                // CNode::state is authoritative - CPeer::state is deprecated
                                node->state.store(CNode::STATE_VERSION_SENT);
                                node->fVersionSent.store(true);
                                // Update deprecated CPeer::state for backward compatibility
                                if (m_peer_manager) {
                                    auto peer = m_peer_manager->GetPeer(node->id);
                                    if (peer) {
                                        peer->state = CPeer::STATE_VERSION_SENT;
                                    }
                                }
                            } else {
                                LogPrintf(NET, WARN, "[CConnman] Cannot send VERSION to node %d - m_msg_processor is null\n", node->id);
                            }
                        }
                    } else {
                        // Connection failed
                        LogPrintf(NET, WARN, "[CConnman] Connection to node %d failed: error %d\n", node->id, error);
                        node->MarkDisconnect();
                        continue;
                    }
                } else {
                    // getsockopt failed
                    node->MarkDisconnect();
                    continue;
                }
            }

            // Receive
            if (recv_set.count(sock)) {
                if (!ReceiveMsgBytes(node.get())) {
                    node->MarkDisconnect();
                } else if (node->HasProcessMsgs()) {
                    fWakeMessageHandler = true;
                }
            }

            // Send (only if not just connecting)
            if (send_set.count(sock) && node->state.load() != CNode::STATE_CONNECTING) {
                if (!SendMessages(node.get())) {
                    node->MarkDisconnect();
                }
            }
        }
    }

    if (fWakeMessageHandler) {
        WakeMessageHandler();
    }
}

bool CConnman::SocketEventsSelect(std::set<int>& recv_set, std::set<int>& send_set, std::set<int>& error_set) {
    if (recv_set.empty() && send_set.empty()) {
        // Nothing to wait for, just sleep briefly
        std::this_thread::sleep_for(std::chrono::milliseconds(SELECT_TIMEOUT_MS));
        return false;
    }

    fd_set fd_recv, fd_send, fd_error;
    FD_ZERO(&fd_recv);
    FD_ZERO(&fd_send);
    FD_ZERO(&fd_error);

    int max_fd = 0;
    size_t n_added = 0;
    // Sockets an fd_set cannot hold (see util/fdset_guard.h). They are
    // handed back as error-ready so SocketHandler marks them for disconnect;
    // they are never FD_SET (UB) nor FD_ISSET (also UB).
    std::set<int> unselectable;
    auto add_all = [&](const std::set<int>& src, fd_set* dst) {
        for (int sock : src) {
            if (!FdSetAdd(static_cast<fdset_sock_t>(sock), dst)) {
                unselectable.insert(sock);
                continue;
            }
            ++n_added;
            if (sock > max_fd) max_fd = sock;
        }
    };
    add_all(recv_set, &fd_recv);
    add_all(send_set, &fd_send);
    add_all(error_set, &fd_error);
    if (!unselectable.empty()) {
        static std::atomic<uint64_t> s_refusals{0};
        const uint64_t n = ++s_refusals;
        if (ShouldLogRefusal(n)) {
            LogPrintf(NET, ERROR, "[CConnman] SocketEventsSelect: %zu socket(s) with descriptor >= FD_SETSIZE (%d) "
                      "cannot be waited on; marking them for disconnect (refusal #%llu)\n",
                      unselectable.size(), static_cast<int>(FD_SETSIZE),
                      static_cast<unsigned long long>(n));
        }
    }

    struct timeval timeout;
    timeout.tv_sec = SELECT_TIMEOUT_MS / 1000;
    timeout.tv_usec = (SELECT_TIMEOUT_MS % 1000) * 1000;

    int result = 0;
    if (n_added > 0) {
        result = select(max_fd + 1, &fd_recv, &fd_send, &fd_error, &timeout);
    }

    if (result < 0 || (result == 0 && unselectable.empty())) {
        recv_set.clear();
        send_set.clear();
        error_set.clear();
        return false;
    }

    // Update sets to only include ready sockets (never FD_ISSET an unselectable one)
    std::set<int> ready_recv, ready_send, ready_error;
    if (result > 0) {
        for (int sock : recv_set) {
            if (!unselectable.count(sock) && FD_ISSET(sock, &fd_recv)) ready_recv.insert(sock);
        }
        for (int sock : send_set) {
            if (!unselectable.count(sock) && FD_ISSET(sock, &fd_send)) ready_send.insert(sock);
        }
        for (int sock : error_set) {
            if (!unselectable.count(sock) && FD_ISSET(sock, &fd_error)) ready_error.insert(sock);
        }
    }
    for (int sock : unselectable) ready_error.insert(sock);

    recv_set = std::move(ready_recv);
    send_set = std::move(ready_send);
    error_set = std::move(ready_error);

    return true;
}

bool CConnman::ReceiveMsgBytes(CNode* pnode) {
    if (!pnode) return false;

    int sock = pnode->GetSocket();
    if (sock < 0) return false;

    uint8_t buf[4096];
    int nBytes;

#ifdef _WIN32
    nBytes = recv(sock, reinterpret_cast<char*>(buf), sizeof(buf), 0);
    if (nBytes == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            return true;  // No data, but socket OK
        }
        LogPrintf(NET, DEBUG, "[CConnman] recv() error on node %d: %d\n", pnode->id, err);
        return false;  // Real error
    }
#else
    nBytes = recv(sock, buf, sizeof(buf), MSG_DONTWAIT);
    if (nBytes < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return true;  // No data, but socket OK
        }
        LogPrintf(NET, DEBUG, "[CConnman] recv() error on node %d: errno=%d\n", pnode->id, errno);
        return false;  // Real error
    }
#endif

    if (nBytes == 0) {
        LogPrintf(NET, INFO, "[CConnman] Connection closed by peer (node %d)\n", pnode->id);
        return false;  // Connection closed
    }

    // Append to node's receive buffer
    pnode->AppendRecvBytes(buf, nBytes);
    pnode->nRecvBytes.fetch_add(nBytes);
    pnode->nLastRecv.store(GetTime());

    // Extract complete messages from buffer and push to processing queue
    ExtractMessages(pnode);

    return true;
}

bool CConnman::SendMessages(CNode* pnode) {
    if (!pnode) return false;

    int sock = pnode->GetSocket();
    if (sock < 0) return false;

    // NETH-2: a send-paused peer is skipped by the handler without a wake of its own, so the send
    // that clears the pause wakes it (Core wakes via the same per-iteration notification).
    // M-3 (documented, Core parity): the pause is sampled once at entry. If it rises and clears inside
    // this single call (handler pushes, then this loop drains everything), no wake fires and the
    // handler sleeps its timed wait (100 ms). Core's SocketHandler has the same shape and relies on
    // the same backstop; the cost is latency of at most one wait, never a stall or a lost message.
    const bool was_send_paused = pnode->fPauseSend.load();
    struct WakeIfUnpaused {
        CConnman* c; CNode* n; bool was_paused;
        ~WakeIfUnpaused() { if (was_paused && !n->fPauseSend.load()) c->WakeMessageHandler(); }
    } wake_if_unpaused{this, pnode, was_send_paused};

    while (pnode->HasSendMsgs()) {
        const CSerializedNetMsg* msg = pnode->GetSendMsg();
        if (!msg || msg->data.empty()) break;

        // Get current send offset (for partial sends)
        size_t offset = pnode->GetSendOffset();
        size_t remaining = msg->data.size() - offset;
        
        if (remaining == 0) {
            // Message fully sent, move to next
            pnode->MarkBytesSent(msg->data.size());
            continue;
        }

        int nBytes;
#ifdef _WIN32
        nBytes = send(sock, reinterpret_cast<const char*>(msg->data.data() + offset),
                      static_cast<int>(remaining), 0);
        if (nBytes == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                break;  // Would block, try later
            }
            return false;  // Real error
        }
#else
        nBytes = send(sock, msg->data.data() + offset, remaining, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (nBytes < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;  // Would block, try later
            }
            return false;  // Real error
        }
#endif

        if (nBytes > 0) {
            pnode->MarkBytesSent(nBytes);
            pnode->nSendBytes.fetch_add(nBytes);
            pnode->nLastSend.store(GetTime());
        }
    }

    return true;
}

// ---- D5 route C: the frame hook (TRANSITIONS E5 + E6 + E7 as ONE operation per observation) ----
namespace {
std::function<void(const FrameHookRecord&)> g_frame_hook_observer;   // test only; set before any thread feeds bytes

/// The ONE place a block frame's nVersion is read: the first four payload bytes (little endian) choose the header
/// length that precedes the first transaction byte (80 legacy, 144 VDF). Called only once the buffer holds the 24-byte
/// wire header plus those four bytes (buffer.size() >= 28), at most once per frame (the cursor caches the answer).
size_t ReadFrameVersion(int peer, const std::vector<uint8_t>& buffer)
{
    const int32_t version = static_cast<int32_t>(
        uint32_t(buffer[24]) | (uint32_t(buffer[25]) << 8) | (uint32_t(buffer[26]) << 16) | (uint32_t(buffer[27]) << 24));
    const size_t prefix = (version < CBlockHeader::VDF_VERSION) ? 80 : 144;
    if (g_frame_hook_observer && CPeerDownloadClock::TestSeamEnabled()) {
        FrameHookRecord r;
        r.type = FrameHookRecord::VERSION_READ; r.peer = peer; r.buffer_size = buffer.size(); r.prefix_chosen = prefix;
        g_frame_hook_observer(r);
    }
    return prefix;
}
} // namespace

void SetFrameHookObserverForTest(std::function<void(const FrameHookRecord&)> observer)
{
    if (!CPeerDownloadClock::TestSeamAllow("SetFrameHookObserverForTest")) return;
    g_frame_hook_observer = std::move(observer);
}

void CConnman::ObserveFrameLocked(CNode* pnode, const std::string& cmd, uint32_t payload_size,
                                  const std::vector<uint8_t>& buffer)
{
    const bool is_block = (cmd == "block");
    const bool is_txn = (cmd == "blocktxn");
    if (!is_block && !is_txn) return;   // no other command is ever matched or credited
    // Legal iff the payload meets the SAME per-command minimum the size refusal consults (no drift).
    uint32_t min_payload = 0;
    if (!NetProtocol::MinPayloadSizeForCommand(cmd, min_payload) || payload_size < min_payload) return;
    const auto& clock = g_node_context.download_clock;
    if (!clock) return;

    CNode::FrameCursor& cur = pnode->FrameCursorLocked();
    if (!cur.have_off) {
        if (is_txn) {
            cur.off = 32;
        } else {
            if (buffer.size() < 28) return;   // nVersion not visible: read nothing, choose nothing, credit nothing
            cur.off = ReadFrameVersion(pnode->id, buffer);
        }
        cur.have_off = true;
    }
    const size_t total_size = 24 + size_t(payload_size);
    const size_t prefix_end = 24 + cur.off;
    if (total_size < prefix_end) return;      // frame ends inside its own prefix: never matched, never credited
    const size_t size = buffer.size();
    if (size <= cur.last_obs_size) return;    // no new bytes: no call, no clock mutex
    cur.last_obs_size = size;
    if (size < prefix_end) return;            // bytes before the prefix count for nothing

    CPeerDownloadClock::FrameObs o;
    o.kind = is_block ? CPeerDownloadClock::Kind::BLOCK : CPeerDownloadClock::Kind::BLOCKTXN;
    o.prefix_now_visible = !cur.prefix_seen;
    o.grew = true;
    o.complete = size >= total_size;
    if (o.prefix_now_visible) {
        if (is_block) SHA3_256(buffer.data() + 24, cur.off, o.hash.data);
        else std::memcpy(o.hash.data, buffer.data() + 24, 32);
    }
    if (g_frame_hook_observer && CPeerDownloadClock::TestSeamEnabled()) {
        FrameHookRecord r;
        r.type = FrameHookRecord::ONFRAME; r.peer = pnode->id; r.buffer_size = size;
        r.prefix_now_visible = o.prefix_now_visible; r.grew = o.grew; r.complete = o.complete;
        g_frame_hook_observer(r);
    }
    cur.stamp = clock->OnFrame(pnode->id, o, cur.stamp.matched ? &cur.stamp : nullptr, CPeerDownloadClock::WriterKey{});
    cur.prefix_seen = true;
}

void CConnman::ExtractMessages(CNode* pnode) {
    if (!pnode) return;

    // Extract complete messages from receive buffer
    // Loop until no more complete messages can be extracted
    bool size_violation = false;  // NETH-1: per-command size row breached at header parse
    while (true) {
        // Use thread-safe locked accessor - lock is held for entire scope
        auto [lock, buffer] = pnode->GetLockedRecvBuffer();

        // Need at least 24 bytes for message header
        if (buffer.size() < 24) {
            break;  // Not enough data for header
        }

        // Parse message header
        NetProtocol::CMessageHeader header;
        std::memcpy(&header.magic, buffer.data(), 4);
        std::memcpy(header.command, buffer.data() + 4, 12);
        std::memcpy(&header.payload_size, buffer.data() + 16, 4);
        std::memcpy(&header.checksum, buffer.data() + 20, 4);

        // DEBUG: Log parsed header
        std::string cmd = header.GetCommand();
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[EXTRACT-DEBUG] node=" << pnode->id << " cmd=" << cmd
                      << " payload_size=" << header.payload_size
                      << " buffer=" << buffer.size() << std::endl;

        // Validate header
        if (!header.IsValid(NetProtocol::g_network_magic)) {
            std::cout << "[P2P] ERROR: Invalid magic from node " << pnode->id
                      << " (got 0x" << std::hex << header.magic
                      << ", expected 0x" << NetProtocol::g_network_magic << std::dec << ")" << std::endl;
            
            // Clear buffer and disconnect on invalid magic
            buffer.clear();
            pnode->FrameCursorLocked().Reset();   // D5: the cursor dies with the buffer
            pnode->MarkDisconnect();
            return;
        }

        // NETH-1 (P2P-5): size caps are enforced HERE, at header parse, before the
        // rest of the payload is accumulated. Invariant: at the first examination
        // of a newly arrived header, at most 24 + one recv chunk is buffered. The
        // sole caller is ReceiveMsgBytes (above): ONE recv() of <= 4096 bytes,
        // AppendRecvBytes, then this function, so the buffer cannot grow by more
        // than one chunk between examinations (source-pinned by
        // p2p_size_cap_tests/r2c_receive_loop_appends_one_chunk_per_extract).
        // (Bitcoin Core net.cpp:733-734 checks MAX_SIZE and
        // MAX_PROTOCOL_MESSAGE_LENGTH at the same point).
        // (1) Global cap, derived from consensus (protocol.h): also bounds any
        //     UNKNOWN command, which is then buffered and ignored (Core).
        if (header.payload_size > NetProtocol::MAX_MESSAGE_SIZE ||
            header.payload_size > NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH) {
            std::cout << "[P2P] ERROR: Payload too large from node " << pnode->id
                      << " (" << header.payload_size << " bytes)" << std::endl;

            // Clear buffer and disconnect on oversized message
            buffer.clear();
            pnode->FrameCursorLocked().Reset();   // D5: the cursor dies with the buffer
            pnode->MarkDisconnect();
            return;
        }

        // (2) Per-command table, consulted before buffering so a 9-byte-max
        //     command cannot pin a global-cap payload per connection.
        if (!NetProtocol::IsPayloadSizeAllowedForCommand(cmd, header.payload_size)) {
            std::cout << "[P2P] ERROR: Invalid payload size for '" << cmd << "' from node "
                      << pnode->id << " (" << header.payload_size << " bytes)" << std::endl;

            buffer.clear();
            pnode->FrameCursorLocked().Reset();   // D5: the cursor dies with the buffer
            pnode->MarkDisconnect();
            // Score AFTER the receive-buffer lock is released: the `break` ends
            // this iteration's scope and destroys `lock`, so no peer-manager lock
            // is ever taken while the buffer lock is held.
            size_violation = true;
            break;
        }

        // Calculate total message size
        size_t total_size = 24 + header.payload_size;

        // D5 route C: ONE observation of this frame (after the size refusals above, before the partial break), with
        // cs_vRecv held by this iteration's locked receive-buffer accessor. Lock order: cs_vRecv, then the clock (leaf).
        ObserveFrameLocked(pnode, cmd, header.payload_size, buffer);

        // Check if we have the complete message
        if (buffer.size() < total_size) {
            // Log partial message waiting (verbose only — very noisy during sync)
            if (g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[EXTRACT-PARTIAL] node=" << pnode->id << " cmd=" << cmd
                          << " need=" << total_size << " have=" << buffer.size() << std::endl;
            }
            break;  // Partial message, need more data
        }

        // Extract payload
        std::vector<uint8_t> payload;
        if (header.payload_size > 0) {
            payload.assign(buffer.begin() + 24, buffer.begin() + 24 + header.payload_size);

            // Verify checksum (Bitcoin Core pattern - critical for message integrity)
            uint32_t calculated_checksum = CDataStream::CalculateChecksum(payload);
            if (calculated_checksum != header.checksum) {
                std::cout << "[P2P] ERROR: Checksum mismatch from node " << pnode->id
                          << " (got 0x" << std::hex << header.checksum
                          << ", expected 0x" << calculated_checksum << std::dec << ")" << std::endl;
                
                // Clear buffer and disconnect on checksum failure
                buffer.clear();
                pnode->FrameCursorLocked().Reset();   // D5: the cursor dies with the buffer
                pnode->MarkDisconnect();
                
                // Penalize node for checksum failure (could be attack or corruption)
                if (m_peer_manager) {
                    // Find corresponding peer if it exists
                    auto peers = m_peer_manager->GetAllPeers();
                    for (auto& peer : peers) {
                        if (peer->id == pnode->id) {
                            m_peer_manager->Misbehaving(peer->id, 50, MisbehaviorType::INVALID_CHECKSUM);
                            break;
                        }
                    }
                }
                return;
            }
        }

        // Remove processed message from buffer
        buffer.erase(buffer.begin(), buffer.begin() + total_size);
        // The stamp this frame's observation(s) issued travels with the message; the cursor resets for the next frame.
        const FrameStamp frame_stamp = pnode->FrameCursorLocked().stamp;
        pnode->FrameCursorLocked().Reset();

        // Create processed message and push to queue
        std::string command = header.GetCommand();

        // Log extracted messages (verbose only)
        if (g_verbose.load(std::memory_order_relaxed) && (command == "headers" || command == "block")) {
            std::cout << "[EXTRACT] node=" << pnode->id << " cmd=" << command
                      << " payload=" << header.payload_size << " bytes" << std::endl;
        } else if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[EXTRACT-PUSHED] node=" << pnode->id << " cmd=" << command
                      << " payload_size=" << header.payload_size << std::endl;
        }

        // PIPELINE COUNTER: Step 1 & 2 - Block extracted from TCP and pushed to vProcessMsg
        // Note: Steps 1 & 2 are atomic (PushProcessMsg is just a vector push)
        bool is_block = (command == "block");
        if (is_block) {
            g_blocks_extracted++;
            g_blocks_pushed_to_node++;
        }

        CProcessedMsg processed_msg(std::move(command), std::move(payload));
        processed_msg.stamp = frame_stamp;
        pnode->PushProcessMsg(std::move(processed_msg));
    }

    // NETH-1: same score the post-buffer check (ProcessMessage) has always
    // applied. Misbehaving() resolves the peer by id itself (no-op if absent),
    // so no GetAllPeers() scan; the receive-buffer lock is already released.
    if (size_violation && m_peer_manager) {
        m_peer_manager->Misbehaving(pnode->id, 20, MisbehaviorType::INVALID_MESSAGE_SIZE);
    }
}

void CConnman::DisconnectNodes() {
    // P2P-14/15: THIS IS THE PRIMARY DISCONNECT REAPER and it was the forward
    // edge of both lock-order cycles. DispatchPeerDisconnected reaches
    // CPeerManager::OnPeerDisconnected (cs_peers) and, through it,
    // CHeadersManager::OnPeerDisconnected (cs_headers). Calling it inside the
    // cs_vNodes scope below produced cs_vNodes → cs_peers → cs_headers, against
    // the ratified order in net.h where cs_headers sits ABOVE both.
    //
    // (Eviction at peers.cpp:1089 dispatches too, but only as a FALLBACK when
    // no live CNode exists — since the 2026-06-01 socket-orphan fix this is the
    // path that runs in production. An earlier draft of the contract cited only
    // the eviction path, taken from a stale net.h comment rather than the call
    // graph, and would have left this site untouched.)
    //
    // Fixed by the ratified rule — decide under the lock, act after releasing —
    // in two phases. THE THREE ORDERING CONSTRAINTS ENCODED BY PRIOR BUG FIXES
    // ARE PRESERVED, and they are why this is a detach rather than a plain
    // "collect ids and dispatch later":
    //
    //   BUG #262 — DispatchPeerDisconnected MUST precede RemoveNode, because
    //              OnPeerDisconnected needs the peer to
    //              still exist in the peers map (it reads the peer's address).
    //   BUG #153 — RemoveNode MUST precede CNode destruction, so node_refs is
    //              cleared while the CNode is still alive.
    //   BUG #148 — no node_ref may outlive its CNode.
    //
    // Phase 1 DETACHES the unique_ptrs into a local, so the CNodes stay ALIVE
    // with cs_vNodes released; phase 2 then runs dispatch → RemoveNode →
    // CloseSocket in the required order, and the locals destruct afterwards.
    //
    // On the ordering guarantees the CNode now provably outlives RemoveNode,
    // where before it was destroyed inside the lock. (An earlier version of
    // this comment called that "strictly safer than before". It was NOT: taking
    // ownership in `detached` makes an escaping exception FREE the remaining
    // CNodes without RemoveNode, which the pre-fix code could not do. That is
    // why phase 2 contains exceptions per node — see below. Corrected after
    // red-team H-2 rather than left standing.)
    std::vector<std::unique_ptr<CNode>> detached;

    // Phase 1 — under cs_vNodes: decide and detach only. No outbound calls.
    {
        std::lock_guard<std::mutex> lock(cs_vNodes);
        // Reserve BEFORE detaching anything (confirmation-read F-2). push_back
        // can throw bad_alloc on reallocation, and by then `detached` already
        // owns nodes erased from m_nodes — the unwind would free them without
        // RemoveNode, which is the same node_refs-dangles-on-throw failure the
        // phase-2 try/catch closes. Allocating up front means the only throw
        // point happens while nothing is detached yet.
        detached.reserve(m_nodes.size());
        // Same rule for the deferred-delete pool below: reserve now, so moving the
        // reaped nodes into it after phase 2 cannot throw.
        m_nodes_disconnected.reserve(m_nodes_disconnected.size() + m_nodes.size());

        auto it = m_nodes.begin();
        while (it != m_nodes.end()) {
            if ((*it)->fDisconnect.load()) {
                (*it)->ClearGetData();   // release the getdata backlog with the peer (noexcept)
                detached.push_back(std::move(*it));
                it = m_nodes.erase(it);
            } else {
                ++it;
            }
        }
    }

    // Phase 2 — cs_vNodes RELEASED. Consumers may now take cs_peers/cs_headers
    // without inverting against it.
    //
    // ⚠️ EVERY ITERATION IS EXCEPTION-CONTAINED, and that is not defensive
    // padding — it is required for correctness of THIS construction.
    //
    // Phase 1 moved the CNodes out of m_nodes into `detached`, so `detached`
    // now OWNS them. If any phase-2 call escaped with an exception, the loop
    // would abandon and `detached`'s destructor would free every REMAINING
    // CNode without ever calling RemoveNode — leaving CPeerManager::node_refs
    // holding raw pointers to freed memory, which GetNode() then hands to
    // Misbehaving / PeriodicMaintenance / GetConnectionCount. That is a
    // use-after-free, and it breaks BUG #148 and BUG #153 on the throw path.
    //
    // Nothing on this path is noexcept: DispatchPeerDisconnected reaches
    // CPeerManager::OnPeerDisconnected, the headers manager and the DNA
    // collector, and any of them can throw (bad_alloc alone suffices).
    //
    // The PRE-FIX code could not fail this way: the CNode stayed owned by
    // m_nodes until after RemoveNode, so an escaping exception left it alive
    // and re-reapable. Taking ownership is what makes a throw destructive, so
    // taking ownership obliges us to contain the throw. That includes the
    // catch handlers' own diagnostics: a log call that throws from
    // inside a handler would escape the loop and `detached` would free every
    // remaining node, pinned or not, before RemoveNode. They use
    // CONNMAN_LOG_NOTHROW; nothing else in this loop logs.
    for (auto& node : detached) {
        if (!node) {
            continue;
        }
        const int node_id = node->id;

        try {
            // BUG #262: before RemoveNode.
            DispatchPeerDisconnected(node_id);
        } catch (const std::exception& e) {
            // Port-review N10: LogPrintf, not std::cerr. DisconnectNodes runs on
            // the ~20 Hz reaper loop and the rest of this function already uses
            // categorised LogPrintf(NET, …); raw unthrottled stderr on a hot loop
            // is a log-flood vector as well as an inconsistency.
            CONNMAN_LOG_NOTHROW(NET, ERROR,
                      "[CConnman] DispatchPeerDisconnected threw for node %d: %s — continuing "
                      "teardown so node_refs cannot dangle\n", node_id, e.what());
        } catch (...) {
            CONNMAN_LOG_NOTHROW(NET, ERROR,
                      "[CConnman] DispatchPeerDisconnected threw (unknown) for node %d — "
                      "continuing teardown so node_refs cannot dangle\n", node_id);
        }

        // BUG #153: MUST happen before the CNode dies (it dies when `detached`
        // unwinds). Reached even if the dispatch above threw — that is the
        // whole point of containing it.
        try {
            if (m_peer_manager) {
                m_peer_manager->RemoveNode(node_id);
            }
        } catch (...) {
            // Confirmation-read F-3: continuing to free THIS node would hand a
            // dangling CNode* to anything still holding its node_ref — the
            // narrowed form of the same UAF. Deliberately LEAK the CNode
            // instead. A leaked node is strictly better than a freed one that
            // node_refs may still point at and hand to Misbehaving /
            // PeriodicMaintenance / GetConnectionCount.
            CONNMAN_LOG_NOTHROW(NET, ERROR,
                      "[CConnman] RemoveNode threw for node %d — node_refs may still hold this id; "
                      "closing its socket and LEAKING the CNode rather than freeing one that may "
                      "still be referenced\n", node_id);
            // Port-review N11: close the socket BEFORE leaking the object.
            // An earlier version did `release(); continue;` and skipped this,
            // which leaked the file descriptor AND the connection slot along
            // with the node — the fd would never be reclaimed and the accept
            // caps would count a peer that no longer exists. Upstream closes
            // the socket on the reaping path for exactly this reason. Leaking
            // the CNode is the deliberate trade (see above); leaking the fd is
            // not, and was not intended.
            try {
                node->CloseSocket();
            } catch (...) {
                CONNMAN_LOG_NOTHROW(NET, ERROR, "[CConnman] CloseSocket also threw for node %d\n", node_id);
            }
            (void)node.release();
            continue;  // object deliberately leaked; do not touch it again
        }

        try {
            node->CloseSocket();
        } catch (...) {
            CONNMAN_LOG_NOTHROW(NET, ERROR, "[CConnman] CloseSocket threw for node %d\n", node_id);
        }
    }

    // Bitcoin Core CConnman::DisconnectNodes: hold each reaped node in the
    // disconnected pool until all refs are released, and destroy it only after
    // other threads have stopped using it (GetRefCount() == 0). A node out of
    // m_nodes cannot be newly pinned, so its count only falls. Capacity was
    // reserved in phase 1: these moves cannot throw. Destruction still follows
    // RemoveNode, so BUG #148/#153 hold on every path, including the throwing one.
    for (auto& node : detached) {
        if (node) {
            const int pins = node->GetRefCount();
            const int parked_id = node->id;
            m_nodes_disconnected.push_back(std::move(node));
            if (pins > 0) CONNMAN_LOG_NOTHROW(NET, DEBUG, "[CConnman] DisconnectNodes: parked node %d with %d pin(s)\n", parked_id, pins);
        }
    }
    for (auto it = m_nodes_disconnected.begin(); it != m_nodes_disconnected.end();) {
        if ((*it)->GetRefCount() <= 0) {
            it = m_nodes_disconnected.erase(it);  // ~CNode
        } else {
            ++it;
        }
    }
}

void CConnman::InactivityCheck() {
    // Constants for keepalive
    static constexpr int64_t PING_INTERVAL_SECONDS = 60;      // Send ping after 60s of inactivity
    static constexpr int64_t TIMEOUT_SECONDS = 120;           // Disconnect after 120s of no response
    static constexpr int64_t HANDSHAKE_TIMEOUT_SECONDS = 30;  // Disconnect if no VERSION exchange after 30s
    static constexpr int64_t VERACK_TIMEOUT_SECONDS = 60;     // Disconnect if VERSION sent but no VERACK after 60s

    // Track last ping sent time per node (static to persist across calls)
    static std::map<int, int64_t> last_ping_sent;

    int64_t now = GetTime();
    std::vector<int> nodes_to_disconnect;

    {
        std::lock_guard<std::mutex> lock(cs_vNodes);

        for (auto& node : m_nodes) {
            if (node->fDisconnect.load()) continue;

            // Skip nodes that haven't established TCP connection yet
            if (node->state.load() < CNode::STATE_CONNECTED) continue;

            int64_t last_recv = node->nLastRecv.load();
            int node_id = node->id;
            CNode::State node_state = node->state.load();

            // BUG #148 FIX: Check for handshake timeout
            // Only timeout nodes stuck in STATE_CONNECTED (no VERSION exchange at all)
            // Don't timeout STATE_VERSION_SENT - they've made progress and VERACK should follow
            // The old code timed out VERSION_SENT nodes, causing a race condition where:
            //   1. Node in VERSION_SENT receives VERACK and queues it for processing
            //   2. InactivityCheck sees node_state < HANDSHAKE_COMPLETE, marks for disconnect
            //   3. Node removed from node_refs before VERACK is processed
            //   4. ProcessVerackMessage can't find node, CNode::state never updated
            //   5. Node excluded from block downloads (GetValidPeersForDownload checks CNode::state)
            if (node_state == CNode::STATE_CONNECTED) {
                int64_t connect_time = node->nTimeConnected;
                if (connect_time > 0 && (now - connect_time) > HANDSHAKE_TIMEOUT_SECONDS) {
                    LogPrintf(NET, WARN, "[CConnman] Node %d handshake timeout (state=%d, no VERSION exchange in %llds)\n",
                              node_id, static_cast<int>(node_state), now - connect_time);
                    nodes_to_disconnect.push_back(node_id);
                    continue;
                }
            } else if (node_state == CNode::STATE_VERSION_SENT) {
                // VERSION exchanged but no VERACK yet - use longer timeout
                // This catches peers that send VERSION but never complete handshake
                int64_t connect_time = node->nTimeConnected;
                if (connect_time > 0 && (now - connect_time) > VERACK_TIMEOUT_SECONDS) {
                    LogPrintf(NET, WARN, "[CConnman] Node %d VERACK timeout (VERSION sent but no VERACK in %llds)\n",
                              node_id, now - connect_time);
                    nodes_to_disconnect.push_back(node_id);
                    continue;
                }
            }

            // H-1 (Core net.cpp InactivityCheck, "socket sending timeout": now > m_last_send +
            // TIMEOUT_INTERVAL). A peer that keeps sending but never reads leaves bytes queued that
            // cannot drain; NETH-2 removed the queue COUNT cap, and fPauseSend only stops the handler,
            // not unsolicited pushes (relay, pings). This timeout disconnects a peer that has stopped
            // reading. It does not bound the queue of a peer that reads slowly: one that drains a few
            // bytes inside every window never trips it. Its queue is bounded by the hard cap H in
            // CNode::PushSendMsg: a peer that reads more slowly than we push unsolicited messages
            // (relay, ping) reaches H and is disconnected, with one log line and no ban. Core has no
            // such cap, and its send timeout resets on any byte.
            // Core's reference is m_last_send alone (its ping keeps it fresh); here the reference is
            // the later of the last byte written and the moment the queue became non-empty, so a
            // quiet peer that is queued a message after a long silence is not mistaken for a stalled
            // one.
            {
                const int64_t send_progress = node->SendProgressTime();
                if (send_progress > 0 && (now - send_progress) > TIMEOUT_SECONDS) {
                    LogPrintf(NET, WARN, "[CConnman] Node %d socket sending timeout (no bytes drained for %llds, %zu bytes queued)\n",
                              node_id, static_cast<long long>(now - send_progress), node->GetSendMemUsage());
                    nodes_to_disconnect.push_back(node_id);
                    continue;
                }
            }

            // If we've never received anything, use connect time
            if (last_recv == 0) {
                // Node just connected, give it time
                continue;
            }

            int64_t idle_time = now - last_recv;

            // Check if node is completely unresponsive (no data for TIMEOUT_SECONDS)
            if (idle_time > TIMEOUT_SECONDS) {
                // Check if we already sent a ping and got no response
                auto it = last_ping_sent.find(node_id);
                if (it != last_ping_sent.end() && (now - it->second) > PING_INTERVAL_SECONDS) {
                    // Ping was sent but no response - disconnect
                    LogPrintf(NET, WARN, "[CConnman] Node %d unresponsive for %llds, disconnecting\n",
                              node_id, idle_time);
                    nodes_to_disconnect.push_back(node_id);
                    last_ping_sent.erase(it);
                    continue;
                }
            }

            // Send ping if idle for PING_INTERVAL_SECONDS and we haven't pinged recently
            if (idle_time > PING_INTERVAL_SECONDS) {
                auto it = last_ping_sent.find(node_id);
                bool should_ping = (it == last_ping_sent.end()) ||
                                   (now - it->second > PING_INTERVAL_SECONDS);

                if (should_ping && m_msg_processor) {
                    // Generate random nonce for ping (CWE-676 fix: use std::random_device instead of rand())
                    //
                    // ⚠️ A POINTER, BECAUSE A thread_local DESTRUCTOR RUNS ON FREED
                    // STORAGE ON THIS TOOLCHAIN. GCC on mingw-w64 implements
                    // thread_local with emutls, whose pthread key is destroyed
                    // BEFORE the key libstdc++ uses to run C++ destructors -- so by
                    // the time ~random_device() ran it was reading a free()d block,
                    // and `_M_fini()` would act on whatever the heap had put there.
                    // Measured on this toolchain: std::random_device is NOT trivially
                    // destructible (std::mt19937_64 is), and every thread_local
                    // destructor here runs post-free, 300/300.
                    //
                    // Found by scripts/check_thread_local_guard.sh, which was written
                    // for the same defect class in the epoch code and immediately
                    // named this site -- the guard doing its job on its first run.
                    // ⚠️ ONE PER PROCESS, NOT ONE PER THREAD, AND THE FIRST VERSION
                    // OF THIS FIX GOT THE BOUND WRONG (round-6 F35). It said
                    // "one device per connman thread, bounded by the thread count"
                    // -- but the bound is per thread that EVER REACHES THIS SITE,
                    // and CConnman is started and stopped repeatedly (every restart
                    // brings a fresh InactivityCheck thread). Over a long-running
                    // node with reconnect churn that is unbounded growth, slowly.
                    // A leak whose bound is stated wrongly is worse than one stated
                    // plainly: the wrong bound is what stops anyone looking again.
                    //
                    // std::random_device is stateless per call for our purposes here
                    // (a ping nonce), so one shared instance behind a mutex is both
                    // correct and genuinely bounded. The mutex cost is irrelevant at
                    // ping frequency.
                    static std::mutex rd_mu;
                    static std::random_device* rd = nullptr;
                    uint64_t nonce;
                    {
                        std::lock_guard<std::mutex> rd_lk(rd_mu);
                        if (rd == nullptr) rd = new std::random_device();
                        nonce = (static_cast<uint64_t>((*rd)()) << 32) | (*rd)();
                    }
                    CNetMessage ping_msg = m_msg_processor->CreatePingMessage(nonce);
                    PushMessage(node.get(), ping_msg);
                    last_ping_sent[node_id] = now;

                    LogPrintf(NET, INFO, "[CConnman] Sent keepalive ping to node %d (idle %llds)\n",
                              node_id, idle_time);
                }
            }
        }
    }

    // Disconnect unresponsive nodes
    for (int node_id : nodes_to_disconnect) {
        DisconnectNode(node_id, "inactivity timeout");
    }

    // Clean up stale entries from last_ping_sent for disconnected nodes
    for (auto it = last_ping_sent.begin(); it != last_ping_sent.end(); ) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(cs_vNodes);
            for (const auto& node : m_nodes) {
                if (node->id == it->first) {
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            it = last_ping_sent.erase(it);
        } else {
            ++it;
        }
    }
}

bool CConnman::IsOurAddress(const NetProtocol::CAddress& addr) const {
    // Extract IP string from address (supports both IPv4 and IPv6)
    std::string ip_str = addr.ToStringIP();

    // Check localhost variants (IPv4 and IPv6)
    if (ip_str == "127.0.0.1" || ip_str == "0.0.0.0" ||
        ip_str == "::1" || ip_str == "::") {
        return true;
    }

    // Check against known local addresses
    std::lock_guard<std::mutex> lock(cs_localAddresses);
    return m_localAddresses.count(ip_str) > 0;
}

void CConnman::RecordExternalIP(const std::string& ip, int peerId) {
    // Don't record private/local IPs - they're useless for global peer discovery
    if (ip.empty() || ip == "0.0.0.0" || ip == "::") {
        return;
    }

    // Use CNetAddr::IsRoutable() for comprehensive routability check (covers both IPv4 and IPv6)
    CNetAddr netAddr;
    if (CNetAddr::FromString(ip, netAddr)) {
        if (!netAddr.IsRoutable()) {
            return;  // Non-routable address (private, link-local, loopback, etc.)
        }
    }

    std::lock_guard<std::mutex> lock(cs_externalIP);

    // Find existing entry or create new
    bool found = false;
    for (auto& entry : m_externalIPs) {
        if (entry.ip == ip) {
            entry.score++;
            entry.lastSeen = GetTime();
            found = true;
            LogPrintf(NET, DEBUG, "[CConnman] External IP %s score increased to %d (peer %d)\n",
                      ip.c_str(), entry.score, peerId);
            break;
        }
    }

    if (!found) {
        m_externalIPs.push_back({ip, 1, GetTime()});
        LogPrintf(NET, DEBUG, "[CConnman] New external IP candidate: %s (peer %d)\n",
                  ip.c_str(), peerId);
    }

    // Update best external IP (highest score)
    int bestScore = 0;
    std::string previousBest = m_bestExternalIP;
    for (const auto& entry : m_externalIPs) {
        if (entry.score > bestScore) {
            bestScore = entry.score;
            m_bestExternalIP = entry.ip;
        }
    }

    // Log when we have confirmed external IP (2+ peers agree)
    if (bestScore >= 2 && m_bestExternalIP != previousBest) {
        LogPrintf(NET, INFO, "[CConnman] External IP detected: %s (confirmed by %d peers)\n",
                  m_bestExternalIP.c_str(), bestScore);

        // Add external IP to local addresses for self-connection prevention
        // This prevents connecting to ourselves when our own address is advertised back to us
        {
            std::lock_guard<std::mutex> lock2(cs_localAddresses);
            if (m_localAddresses.insert(m_bestExternalIP).second) {
                LogPrintf(NET, INFO, "[CConnman] Added external IP %s to self-connection filter\n",
                          m_bestExternalIP.c_str());
            }
        }
    }
}

std::string CConnman::GetExternalIP() const {
    std::lock_guard<std::mutex> lock(cs_externalIP);
    return m_bestExternalIP;
}

void CConnman::SetExternalIP(const std::string& ip) {
    {
        std::lock_guard<std::mutex> lock(cs_externalIP);
        m_bestExternalIP = ip;
    }
    LogPrintf(NET, INFO, "[CConnman] External IP set manually: %s\n", ip.c_str());

    // Add to local addresses for self-connection prevention
    {
        std::lock_guard<std::mutex> lock(cs_localAddresses);
        if (m_localAddresses.insert(ip).second) {
            LogPrintf(NET, INFO, "[CConnman] Added external IP %s to self-connection filter\n",
                      ip.c_str());
        }
    }
}
