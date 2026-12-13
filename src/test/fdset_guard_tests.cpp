// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Behavioural tests for the FD_SET guard and the bounded RPC
// accept queue.
//
// Invariants under test:
//   I1. FD_SET / FD_ISSET are only ever reached with sock < FD_SETSIZE (POSIX).
//       A descriptor at/above it is refused by every select() wrapper and
//       reported as an error on that socket — never indexed.
//   I2. CRPCServer::m_clientQueue.size() <= MAX_PENDING_RPC_CLIENTS at all
//       times; accepts beyond it are closed immediately and counted
//       (getrpcinfo.dropped_accepts); Stop() closes what is still queued.
//
// The POSIX cases pin that descriptors at or above FD_SETSIZE are refused,
// never indexed. Removing the guard makes these cases fail the whole test
// binary.

#include <boost/test/unit_test.hpp>

#include <util/fdset_guard.h>
#include <net/sock.h>
#include <net/socket.h>
#include <net/connman.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <rpc/server.h>
#include <rpc/auth.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#endif

namespace {

#ifdef _WIN32
using test_sock_t = SOCKET;
const test_sock_t kBadSock = INVALID_SOCKET;
void CloseSock(test_sock_t s) { if (s != INVALID_SOCKET) closesocket(s); }
bool SetNonBlock(test_sock_t s) { u_long m = 1; return ioctlsocket(s, FIONBIO, &m) == 0; }
struct WinsockScope {
    WinsockScope() { WSADATA w; WSAStartup(MAKEWORD(2, 2), &w); }
    ~WinsockScope() { WSACleanup(); }
};
#else
using test_sock_t = int;
const test_sock_t kBadSock = -1;
void CloseSock(test_sock_t s) { if (s >= 0) close(s); }
bool SetNonBlock(test_sock_t s) {
    int f = fcntl(s, F_GETFL, 0);
    return f >= 0 && fcntl(s, F_SETFL, f | O_NONBLOCK) == 0;
}
struct WinsockScope {};
#endif

// Loopback IPv4 listener on an ephemeral port.
struct Listener {
    test_sock_t fd{kBadSock};
    uint16_t port{0};
    Listener() {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd == kBadSock) return;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(fd, 16) != 0) {
            CloseSock(fd);
            fd = kBadSock;
            return;
        }
        socklen_t len = sizeof(a);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
            CloseSock(fd);
            fd = kBadSock;
            return;
        }
        port = ntohs(a.sin_port);
    }
    ~Listener() { CloseSock(fd); }
};

test_sock_t ConnectLoopback(uint16_t port) {
    test_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == kBadSock) return kBadSock;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        CloseSock(s);
        return kBadSock;
    }
    return s;
}

// Peer-closed detector on a NON-BLOCKING socket via MSG_PEEK.
enum class PeerState { Open, Closed, Unknown };
PeerState Probe(test_sock_t s) {
    char c;
#ifdef _WIN32
    int n = recv(s, &c, 1, MSG_PEEK);
    if (n == 0) return PeerState::Closed;
    if (n > 0) return PeerState::Open;
    const int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK) return PeerState::Open;
    if (e == WSAECONNRESET || e == WSAECONNABORTED || e == WSAESHUTDOWN) return PeerState::Closed;
    return PeerState::Unknown;
#else
    ssize_t n = recv(s, &c, 1, MSG_PEEK | MSG_DONTWAIT);
    if (n == 0) return PeerState::Closed;
    if (n > 0) return PeerState::Open;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return PeerState::Open;
    if (errno == ECONNRESET || errno == ECONNABORTED || errno == EPIPE) return PeerState::Closed;
    return PeerState::Unknown;
#endif
}

// Ports: distinct from rpc_tests (18432-18435), tx_index_integration (18500+)
// and the live local test nodes (18981/18982/18991/18992).
std::atomic<uint16_t> g_a08_port{18650};
uint16_t NextA08Port() { return g_a08_port.fetch_add(1); }

// Minimal HTTP JSON-RPC client (duplicated from tx_index_integration_tests.cpp
// per the LOW-risk duplicate-and-adapt allowance). Returns the response body.
std::string SendRPC(uint16_t port, const std::string& method) {
    test_sock_t sock = ConnectLoopback(port);
    if (sock == kBadSock) return "";
    const std::string body = "{\"jsonrpc\":\"2.0\",\"method\":\"" + method + "\",\"params\":[],\"id\":1}";
    std::ostringstream req;
    req << "POST / HTTP/1.1\r\n"
        << "Host: localhost\r\n"
        << "Content-Type: application/json\r\n"
        << "X-Dilithion-RPC: 1\r\n"
        << "Authorization: Basic dGVzdHVzZXI6dGVzdHBhc3M=\r\n"   // testuser:testpass
        << "Content-Length: " << body.size() << "\r\n\r\n"
        << body;
    const std::string req_str = req.str();
    send(sock, req_str.c_str(), static_cast<int>(req_str.size()), 0);
    std::string response;
    char buf[8192];
    for (;;) {
        int n = recv(sock, buf, sizeof(buf) - 1, 0);
        if (n <= 0) break;
        response.append(buf, buf + n);
    }
    CloseSock(sock);
    const size_t header_end = response.find("\r\n\r\n");
    return header_end == std::string::npos ? response : response.substr(header_end + 4);
}

// RPC server with a chosen worker count. 0 workers = accept but never serve,
// which is exactly the "accepted-but-unserved" population the queue bound is
// about.
struct RpcFixture {
    WinsockScope ws;
    uint16_t port{NextA08Port()};
    std::unique_ptr<CRPCServer> server;
    explicit RpcFixture(size_t workers) {
        server = std::make_unique<CRPCServer>(port);
        server->SetThreadPoolSize(workers);
        // Non-existent config path => legacy single-user mode (the fixture
        // pattern used by tx_index_integration_tests).
        BOOST_REQUIRE(server->InitializePermissions("a08_no_such_rpc_permissions.json", "testuser", "testpass"));
        BOOST_REQUIRE(RPCAuth::InitializeAuth("testuser", "testpass"));
        BOOST_REQUIRE(server->Start());
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ~RpcFixture() { if (server) server->Stop(); }
};

} // namespace

// Friend seam declared in connman.h: reaches the private select() wrapper
// without starting threads or a peer manager.
struct CConnmanFdSetTestAccess {
    static bool Select(CConnman& c, std::set<int>& r, std::set<int>& s, std::set<int>& e) {
        return c.SocketEventsSelect(r, s, e);
    }
    // Register a CNode in m_nodes without sockets or threads, so
    // IsNodeLive can be driven against real present/disconnecting/absent states.
    static CNode* AddNode(CConnman& c, int id) {
        auto node = std::make_unique<CNode>(id, NetProtocol::CAddress(), false);
        CNode* raw = node.get();
        std::lock_guard<std::mutex> lock(c.cs_vNodes);
        c.m_nodes.push_back(std::move(node));
        return raw;
    }
    // NETH-1 R2l: take a node out of m_nodes (the post-DisconnectNodes state), so PushMessage to
    // it reports failure while the peer's other state is untouched.
    static void RemoveNode(CConnman& c, int id) {
        std::lock_guard<std::mutex> lock(c.cs_vNodes);
        for (auto it = c.m_nodes.begin(); it != c.m_nodes.end(); ++it) {
            if ((*it)->id == id) { c.m_nodes.erase(it); break; }
        }
    }
    // NETH-1 seam: run the PRIVATE production ExtractMessages() (the header-parse
    // / buffering loop) on a node whose receive buffer a test has filled.
    static void Extract(CConnman& c, CNode* n) { c.ExtractMessages(n); }
    // D5 wire seam: ONE frame observation (the hook alone, with the size refusals bypassed), as ExtractMessages makes it.
    static void Observe(CConnman& c, CNode* n, const std::string& cmd, uint32_t payload_size) {
        auto [lock, buffer] = n->GetLockedRecvBuffer();
        c.ObserveFrameLocked(n, cmd, payload_size, buffer);
    }
    // NETH-1 R2d seams: the PRIVATE one-recv-one-append-one-extract loop, and the
    // extract loop entered the way SocketHandler enters it, with cs_vNodes held.
    static bool Receive(CConnman& c, CNode* n) { return c.ReceiveMsgBytes(n); }
    // NETH-2 seams: the PRODUCTION socket pass (select, recv, extract, send over every node's real
    // socket) and the PRODUCTION message-handler pass (collect, pause checks, route, serve), run on
    // the test thread instead of the two connman threads. Nothing is re-implemented here.
    static void SocketPass(CConnman& c) { c.SocketHandler(); }
    static bool HandlerPass(CConnman& c) { return c.MessageHandlerPass(); }
    // SHUTSTALL seam: start CConnman's OWN threadMessageHandler (the production ThreadMessageHandler
    // loop) and nothing else, so CConnman::Stop() has a live handler to interrupt and join.
    static void StartHandlerThread(CConnman& c) {
        c.threadMessageHandler = std::thread(&CConnman::ThreadMessageHandler, &c);
    }
    static void SetMsgProcessor(CConnman& c, CNetMessageProcessor& mp) { c.m_msg_processor = &mp; }
    // F1 seams: the production inactivity pass and reaper; the async worker queues (the test thread plays
    // the worker: it pops what the handler routed); the handler wake flag.
    static void Inactivity(CConnman& c) { c.InactivityCheck(); }
    static void Reap(CConnman& c) { c.DisconnectNodes(); }
    static size_t AsyncSize(CConnman& c, bool headers) {
        if (headers) { std::lock_guard<std::mutex> l(c.m_headers_queue_mutex); return c.m_headers_queue.size(); }
        std::lock_guard<std::mutex> l(c.m_blocks_queue_mutex);
        return c.m_blocks_queue.size();
    }
    static size_t AsyncCap(bool headers) { return headers ? CConnman::MAX_HEADERS_QUEUE_SIZE : CConnman::MAX_BLOCKS_QUEUE_SIZE; }
    // Pops up to `max` entries (like the worker thread does, including its wake) and returns (node id, first 8 payload bytes).
    static std::vector<std::pair<int, std::vector<uint8_t>>> AsyncPop(CConnman& c, bool headers, size_t max) {
        std::vector<std::pair<int, std::vector<uint8_t>>> out;
        {
            std::mutex& m = headers ? c.m_headers_queue_mutex : c.m_blocks_queue_mutex;
            std::lock_guard<std::mutex> l(m);
            auto& q = headers ? c.m_headers_queue : c.m_blocks_queue;
            while (!q.empty() && out.size() < max) {
                out.emplace_back(q.front().node_id, std::vector<uint8_t>(q.front().data.begin(), q.front().data.begin() + std::min<size_t>(8, q.front().data.size())));
                q.pop();
            }
        }
        c.WakeMessageHandler();
        return out;
    }
    // R2 seams: the REAL async worker thread bodies (they pop, wake the handler, then process), a
    // direct enqueue standing in for the handler's routing, and a clean stop.
    static std::thread StartWorker(CConnman& c, bool headers) {
        if (headers) return std::thread(&CConnman::HeadersWorkerThread, &c);
        return std::thread(&CConnman::BlocksWorkerThread, &c);
    }
    static void PushAsync(CConnman& c, bool headers, int node_id, const std::string& cmd, const std::vector<uint8_t>& data) {
        std::mutex& m = headers ? c.m_headers_queue_mutex : c.m_blocks_queue_mutex;
        {
            std::lock_guard<std::mutex> l(m);
            auto& q = headers ? c.m_headers_queue : c.m_blocks_queue;
            q.push(CConnman::QueuedMessage{node_id, cmd, data, FrameStamp{}});
        }
        (headers ? c.m_headers_cv : c.m_blocks_cv).notify_one();
    }
    static void StopWorker(CConnman& c, std::thread& t) {
        c.flagInterruptMsgProc.store(true);
        { std::lock_guard<std::mutex> l(c.m_headers_queue_mutex); }
        { std::lock_guard<std::mutex> l(c.m_blocks_queue_mutex); }
        c.m_headers_cv.notify_all();
        c.m_blocks_cv.notify_all();
        if (t.joinable()) t.join();
    }
    static bool Wake(CConnman& c) { return c.fMsgProcWake.load(); }
    static void ClearWake(CConnman& c) { c.fMsgProcWake.store(false); }
    static void ExtractUnderVNodes(CConnman& c, CNode* n) {
        std::lock_guard<std::mutex> lock(c.cs_vNodes);
        c.ExtractMessages(n);
    }
};

// Free-function view of the seam above for src/test/p2p_size_cap_tests.cpp, so
// that file need not define a second CConnmanFdSetTestAccess (ODR).
void NethExtractMessages(CConnman& c, CNode* n) { CConnmanFdSetTestAccess::Extract(c, n); }
void NethObserveFrame(CConnman& c, CNode* n, const std::string& cmd, uint32_t payload_size) {
    CConnmanFdSetTestAccess::Observe(c, n, cmd, payload_size);
}
// NETH-1 R2c: register a socketless CNode in m_nodes (broadcaster sender arms).
CNode* NethAddNode(CConnman& c, int id) { return CConnmanFdSetTestAccess::AddNode(c, id); }
// NETH-1 R2l: drop a node from the manager (see RemoveNode above).
void NethRemoveNode(CConnman& c, int id) { CConnmanFdSetTestAccess::RemoveNode(c, id); }
// NETH-1 R2d: drive the REAL receive loop (ReceiveMsgBytes: recv <= 4096, append, one
// extract) from a loopback TCP pair. NethOpenLoopbackPair gives `n` the accepted end
// as its socket and returns the peer end in `client` (-1 on failure); the peer end is
// closed by NethCloseSocket.
bool NethReceiveMsgBytes(CConnman& c, CNode* n) { return CConnmanFdSetTestAccess::Receive(c, n); }
void NethExtractUnderVNodes(CConnman& c, CNode* n) { CConnmanFdSetTestAccess::ExtractUnderVNodes(c, n); }
void NethSocketPass(CConnman& c) { CConnmanFdSetTestAccess::SocketPass(c); }
bool NethHandlerPass(CConnman& c) { return CConnmanFdSetTestAccess::HandlerPass(c); }
void NethInactivityCheck(CConnman& c) { CConnmanFdSetTestAccess::Inactivity(c); }
void NethReapNodes(CConnman& c) { CConnmanFdSetTestAccess::Reap(c); }
size_t NethAsyncSize(CConnman& c, bool headers) { return CConnmanFdSetTestAccess::AsyncSize(c, headers); }
size_t NethAsyncCap(bool headers) { return CConnmanFdSetTestAccess::AsyncCap(headers); }
std::vector<std::pair<int, std::vector<uint8_t>>> NethAsyncPop(CConnman& c, bool headers, size_t max) {
    return CConnmanFdSetTestAccess::AsyncPop(c, headers, max);
}
std::thread NethStartWorker(CConnman& c, bool headers) { return CConnmanFdSetTestAccess::StartWorker(c, headers); }
void NethPushAsync(CConnman& c, bool headers, int node_id, const std::string& cmd, const std::vector<uint8_t>& data) {
    CConnmanFdSetTestAccess::PushAsync(c, headers, node_id, cmd, data);
}
void NethStopWorker(CConnman& c, std::thread& t) { CConnmanFdSetTestAccess::StopWorker(c, t); }
bool NethWakeFlag(CConnman& c) { return CConnmanFdSetTestAccess::Wake(c); }
void NethClearWake(CConnman& c) { CConnmanFdSetTestAccess::ClearWake(c); }
// NETH-2: shrink the kernel buffers of a loopback pair so a peer that does not read stalls the
// serving node's send() quickly instead of the kernel absorbing megabytes (`client` is the peer end).
void NethShrinkBuffers(CNode* n, int client, int bytes)
{
    const int sock = n->GetSocket();
    // A silently failed shrink would leave megabytes of kernel buffering and turn the stalled-reader
    // arms into vacuous passes, so the return values are checked.
    BOOST_REQUIRE_EQUAL(setsockopt(static_cast<test_sock_t>(sock), SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&bytes), sizeof(bytes)), 0);
    BOOST_REQUIRE_EQUAL(setsockopt(static_cast<test_sock_t>(client), SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&bytes), sizeof(bytes)), 0);
}
// Non-blocking read of whatever the peer end holds; returns bytes read (0 = nothing / closed).
size_t NethRecvSome(int fd, uint8_t* buf, size_t cap)
{
#ifdef _WIN32
    u_long nb = 1;
    ioctlsocket(static_cast<test_sock_t>(fd), FIONBIO, &nb);
#else
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
#endif
    const int k = static_cast<int>(recv(static_cast<test_sock_t>(fd), reinterpret_cast<char*>(buf), static_cast<int>(cap), 0));
    return k > 0 ? static_cast<size_t>(k) : 0;
}
bool NethOpenLoopbackPair(CNode* n, int& client)
{
    static WinsockScope winsock;
    client = -1;
    Listener l;
    if (l.fd == kBadSock) return false;
    test_sock_t c = ConnectLoopback(l.port);
    if (c == kBadSock) return false;
    sockaddr_storage ss{};
    socklen_t sl = sizeof(ss);
    test_sock_t a = accept(l.fd, reinterpret_cast<sockaddr*>(&ss), &sl);
    if (a == kBadSock) { CloseSock(c); return false; }
    SetNonBlock(a);
    n->SetSocket(static_cast<int>(a));
    client = static_cast<int>(c);
    return true;
}
bool NethSendRaw(int fd, const uint8_t* data, size_t len)
{
    size_t off = 0;
    while (off < len) {
        const int k = static_cast<int>(send(static_cast<test_sock_t>(fd), reinterpret_cast<const char*>(data + off),
                                            static_cast<int>(len - off), 0));
        if (k <= 0) return false;
        off += static_cast<size_t>(k);
    }
    return true;
}
void NethCloseSocket(int fd) { CloseSock(static_cast<test_sock_t>(fd)); }
// Unblocks a thread stuck in send() on `fd` (both directions) without closing the descriptor.
void NethShutdownSocket(int fd)
{
#ifdef _WIN32
    shutdown(static_cast<test_sock_t>(fd), SD_BOTH);
#else
    shutdown(fd, SHUT_RDWR);
#endif
}
// Gives `n` the PEER end of a loopback pair (`client` from NethOpenLoopbackPair) as its socket, so two
// connmans can be joined to each other. The descriptor now belongs to the node.
void NethAdoptSocket(CNode* n, int client)
{
    SetNonBlock(static_cast<test_sock_t>(client));
    n->SetSocket(client);
}

// D5 fold 8: ONE whole wire frame of `peer_id` through the REAL receive loop (ReceiveMsgBytes: recv, append, ExtractMessages ->
// ObserveFrameLocked -> OnFrame against the process-wide download clock), on a loopback pair. The frame is not handled (no
// message thread runs); `stamp_matched` reports the stamp the frame carries to the message thread. False if the pair or the
// receive failed.
bool NethDeliverFrameViaRecv(int peer_id, const std::string& cmd, const std::vector<uint8_t>& payload, bool& stamp_matched)
{
    CConnman c;
    std::unique_ptr<CNode> node(new CNode(peer_id, NetProtocol::CAddress(), false));
    int client = -1;
    if (!NethOpenLoopbackPair(node.get(), client)) return false;
    std::vector<uint8_t> f(24, 0);
    const uint32_t magic = NetProtocol::g_network_magic;
    const uint32_t len = static_cast<uint32_t>(payload.size());
    const uint32_t ck = CDataStream::CalculateChecksum(payload);
    std::memcpy(f.data(), &magic, 4);
    std::memcpy(f.data() + 4, cmd.data(), cmd.size());
    std::memcpy(f.data() + 16, &len, 4);
    std::memcpy(f.data() + 20, &ck, 4);
    f.insert(f.end(), payload.begin(), payload.end());
    bool ok = NethSendRaw(client, f.data(), f.size());
    CProcessedMsg m;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    bool got = false;
    while (ok && !(got = node->PopProcessMsg(m)) && std::chrono::steady_clock::now() < deadline) {
        if (!CConnmanFdSetTestAccess::Receive(c, node.get())) { ok = false; break; }
    }
    NethCloseSocket(client);
    if (!ok || !got) return false;
    stamp_matched = m.stamp.matched;
    return true;
}

BOOST_AUTO_TEST_SUITE(fdset_guard_tests)

// ---------------------------------------------------------------------------
// I1(a) — the primitive itself
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(fdsetadd_refuses_what_fd_set_cannot_hold)
{
    fd_set set;
    FD_ZERO(&set);
#ifndef _WIN32
    BOOST_CHECK(!IsFdSelectable(-1));
    BOOST_CHECK(IsFdSelectable(0));
    BOOST_CHECK(IsFdSelectable(FD_SETSIZE - 1));
    BOOST_CHECK(!IsFdSelectable(FD_SETSIZE));          // the first out-of-range value
    BOOST_CHECK(!IsFdSelectable(FD_SETSIZE + 100));
    BOOST_CHECK(!FdSetAdd(FD_SETSIZE, &set));
    BOOST_CHECK(!FdSetAdd(FD_SETSIZE + 100, &set));
    BOOST_CHECK(!FdSetAdd(-1, &set));
    BOOST_CHECK(FdSetAdd(FD_SETSIZE - 1, &set));
    BOOST_CHECK(FD_ISSET(FD_SETSIZE - 1, &set));
#else
    // The Makefile defines FD_SETSIZE=1024 for Windows and the header
    // static_asserts it. The count guard refuses the (FD_SETSIZE+1)th socket
    // instead of letting winsock drop it silently.
    BOOST_CHECK(FD_SETSIZE >= 1024);
    BOOST_CHECK(!FdSetAdd(INVALID_SOCKET, &set));
    for (unsigned i = 0; i < static_cast<unsigned>(FD_SETSIZE); ++i) {
        BOOST_REQUIRE(FdSetAdd(static_cast<SOCKET>(i + 1), &set));
    }
    BOOST_CHECK_EQUAL(set.fd_count, static_cast<unsigned>(FD_SETSIZE));
    BOOST_CHECK(!FdSetAdd(static_cast<SOCKET>(FD_SETSIZE + 1), &set));
    BOOST_CHECK_EQUAL(set.fd_count, static_cast<unsigned>(FD_SETSIZE));
#endif
    BOOST_CHECK(!ShouldLogRefusal(0));
    BOOST_CHECK(ShouldLogRefusal(1));
    BOOST_CHECK(ShouldLogRefusal(2));
    BOOST_CHECK(!ShouldLogRefusal(3));
    BOOST_CHECK(ShouldLogRefusal(1024));
    BOOST_CHECK(!ShouldLogRefusal(1025));
}

#ifndef _WIN32
// ---------------------------------------------------------------------------
// I1(b) — real descriptors at/above FD_SETSIZE. Fixture: occupy low
// descriptor numbers so the next accepted socket is >= FD_SETSIZE.
// ---------------------------------------------------------------------------
struct HighFdFixture {
    static constexpr int kDummyFds = 1100;
    bool ok{false};
    std::string skip_reason;
    int low_pair[2]{-1, -1};      // created BEFORE the dummies: a low, readable fd
    Listener listener;             // BEFORE the dummies too (its fd stays low)
    std::vector<int> dummies;
    int client{-1};
    int accepted{-1};              // the descriptor handed to the select wrapper

    HighFdFixture() {
        struct rlimit rl{};
        BOOST_REQUIRE_EQUAL(getrlimit(RLIMIT_NOFILE, &rl), 0);
        const rlim_t want = 2048;
        if (rl.rlim_cur < want) {
            rl.rlim_cur = (rl.rlim_max == RLIM_INFINITY || rl.rlim_max >= want) ? want : rl.rlim_max;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
            BOOST_REQUIRE_EQUAL(getrlimit(RLIMIT_NOFILE, &rl), 0);
        }
        if (rl.rlim_cur < static_cast<rlim_t>(kDummyFds + 64)) {
            skip_reason = "RLIMIT_NOFILE soft limit " + std::to_string(rl.rlim_cur) +
                          " cannot be raised to hold the dummy descriptors this test needs";
            return;
        }
        BOOST_REQUIRE_EQUAL(socketpair(AF_UNIX, SOCK_STREAM, 0, low_pair), 0);
        BOOST_REQUIRE(listener.fd >= 0);
        BOOST_REQUIRE(low_pair[0] < FD_SETSIZE && low_pair[1] < FD_SETSIZE && listener.fd < FD_SETSIZE);
        dummies.reserve(kDummyFds);
        for (int i = 0; i < kDummyFds; ++i) {
            int fd = open("/dev/null", O_RDONLY);
            BOOST_REQUIRE_MESSAGE(fd >= 0, "open(/dev/null) #" << i << " failed: " << strerror(errno));
            dummies.push_back(fd);
        }
        BOOST_REQUIRE(dummies.back() >= FD_SETSIZE);
        client = ConnectLoopback(listener.port);
        BOOST_REQUIRE(client >= 0);
        sockaddr_storage ss{};
        socklen_t sl = sizeof(ss);
        accepted = accept(listener.fd, reinterpret_cast<sockaddr*>(&ss), &sl);
        BOOST_REQUIRE(accepted >= 0);
        BOOST_REQUIRE_MESSAGE(accepted >= FD_SETSIZE, "accepted fd " << accepted << " is below FD_SETSIZE "
                              << FD_SETSIZE << " - fixture cannot exercise the guard");
        // make the low fd readable
        BOOST_REQUIRE_EQUAL(write(low_pair[1], "r", 1), 1);
        ok = true;
    }
    ~HighFdFixture() {
        CloseSock(accepted);
        CloseSock(client);
        for (int fd : dummies) close(fd);
        CloseSock(low_pair[0]);
        CloseSock(low_pair[1]);
    }
};

BOOST_AUTO_TEST_CASE(wait_refuses_high_fd_without_abort)
{
    HighFdFixture f;
    if (!f.ok) { BOOST_TEST_MESSAGE("SKIP: " << f.skip_reason); return; }
    // The guard must refuse the descriptor here.
    const int events = static_cast<int>(SocketEvent::RECV) |
                       static_cast<int>(SocketEvent::SEND) |
                       static_cast<int>(SocketEvent::ERR);
    BOOST_CHECK_EQUAL(CSock::Wait(f.accepted, events, std::chrono::milliseconds(10)), -1);
    // Wait() does not own the descriptor: it must still be open and usable by
    // the caller (no close-by-callee, hence no double close on the caller's path).
    BOOST_CHECK_EQUAL(send(f.accepted, "x", 1, MSG_NOSIGNAL), 1);
    // A low fd on the same code path is unaffected.
    BOOST_CHECK_EQUAL(CSock::Wait(f.low_pair[0], static_cast<int>(SocketEvent::RECV), std::chrono::milliseconds(10)),
                      static_cast<int>(SocketEvent::RECV));
}

BOOST_AUTO_TEST_CASE(waitmany_reports_high_fd_as_error_and_still_serves_low_fds)
{
    HighFdFixture f;
    if (!f.ok) { BOOST_TEST_MESSAGE("SKIP: " << f.skip_reason); return; }
    std::set<socket_t> recv_set{f.low_pair[0], f.accepted};
    std::set<socket_t> send_set;
    std::set<socket_t> error_set{f.low_pair[0], f.accepted};
    const int r = CSock::WaitMany(recv_set, send_set, error_set, std::chrono::milliseconds(200));
    BOOST_CHECK_GE(r, 2);                               // low readable + high unselectable
    BOOST_CHECK_EQUAL(recv_set.count(f.low_pair[0]), 1u);
    BOOST_CHECK_EQUAL(recv_set.count(f.accepted), 0u);
    BOOST_CHECK_EQUAL(error_set.count(f.accepted), 1u);  // "you can never wait on this one"
    BOOST_CHECK_EQUAL(error_set.count(f.low_pair[0]), 0u);
    BOOST_CHECK(send_set.empty());
}

BOOST_AUTO_TEST_CASE(waitmany_with_only_high_fds_returns_them_as_errors_without_select)
{
    HighFdFixture f;
    if (!f.ok) { BOOST_TEST_MESSAGE("SKIP: " << f.skip_reason); return; }
    std::set<socket_t> recv_set{f.accepted};
    std::set<socket_t> send_set{f.accepted};
    std::set<socket_t> error_set;
    const auto t0 = std::chrono::steady_clock::now();
    const int r = CSock::WaitMany(recv_set, send_set, error_set, std::chrono::milliseconds(2000));
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    BOOST_CHECK_EQUAL(r, 1);
    BOOST_CHECK(recv_set.empty());
    BOOST_CHECK(send_set.empty());
    BOOST_CHECK_EQUAL(error_set.count(f.accepted), 1u);
    // nothing selectable => no select() sleep for the full timeout
    BOOST_CHECK(elapsed < std::chrono::milliseconds(1000));
}

BOOST_AUTO_TEST_CASE(connman_select_marks_high_fd_error_ready)
{
    HighFdFixture f;
    if (!f.ok) { BOOST_TEST_MESSAGE("SKIP: " << f.skip_reason); return; }
    CConnman connman;   // never Start()ed; SocketEventsSelect touches only its arguments
    std::set<int> recv_set{f.low_pair[0], f.accepted};
    std::set<int> send_set;
    std::set<int> error_set{f.low_pair[0], f.accepted};
    BOOST_CHECK(CConnmanFdSetTestAccess::Select(connman, recv_set, send_set, error_set));
    BOOST_CHECK_EQUAL(recv_set.count(f.low_pair[0]), 1u);
    BOOST_CHECK_EQUAL(recv_set.count(f.accepted), 0u);
    BOOST_CHECK_EQUAL(error_set.count(f.accepted), 1u);  // SocketHandler will MarkDisconnect() it
    BOOST_CHECK_EQUAL(error_set.count(f.low_pair[0]), 0u);

    // Only a high fd and nothing readable: still "an event" (the error), not a timeout.
    std::set<int> r2{f.accepted}, s2, e2{f.accepted};
    BOOST_CHECK(CConnmanFdSetTestAccess::Select(connman, r2, s2, e2));
    BOOST_CHECK(r2.empty());
    BOOST_CHECK_EQUAL(e2.count(f.accepted), 1u);
}

BOOST_AUTO_TEST_CASE(csocket_recvall_and_connect_refuse_high_fd)
{
    // CSocket owns its descriptor, so here the guard refuses/closes in place.
    const uint16_t port = NextA08Port();
    CSocket srv;
    BOOST_REQUIRE(srv.Bind(port));       // allocated BEFORE the dummies: low fd
    BOOST_REQUIRE(srv.Listen(4));
    HighFdFixture f;                     // 1100 dummies from here on
    if (!f.ok) { BOOST_TEST_MESSAGE("SKIP: " << f.skip_reason); return; }

    int c = ConnectLoopback(port);
    BOOST_REQUIRE(c >= FD_SETSIZE);
    auto acc = srv.Accept();
    BOOST_REQUIRE(acc);
    BOOST_REQUIRE(acc->GetFD() >= FD_SETSIZE);
    char buf[4];
    // The guard must refuse the descriptor inside RecvAll.
    BOOST_CHECK_EQUAL(acc->RecvAll(buf, 1), -1);
    CloseSock(c);

    // Connect(): the non-blocking connect wait FD_SETs the fresh (high) socket.
    // On loopback the connect may complete synchronously (no wait, no FD_SET);
    // either way the call returns without UB, and a high-fd socket that did
    // connect still refuses RecvAll.
    CSocket cli;
    const bool connected = cli.Connect("127.0.0.1", port, 1000);
    if (connected) {
        BOOST_CHECK(cli.GetFD() >= FD_SETSIZE);
        BOOST_CHECK_EQUAL(cli.RecvAll(buf, 1), -1);
    } else {
        BOOST_CHECK(!cli.IsValid());     // the guard closed it in place
    }
}
#endif // !_WIN32

// ---------------------------------------------------------------------------
// I2 — the RPC accept queue is bounded
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(rpc_accept_queue_caps_at_max_pending_and_counts_drops)
{
    RpcFixture f(0);   // nobody drains the queue: every accept stays pending
    constexpr int kClients = 300;
    const size_t kMax = CRPCServer::GetMaxPendingClients();
    BOOST_REQUIRE_EQUAL(kMax, 256u);

    std::vector<test_sock_t> clients;
    clients.reserve(kClients);
    for (int i = 0; i < kClients; ++i) {
        test_sock_t s = ConnectLoopback(f.port);
        BOOST_REQUIRE_MESSAGE(s != kBadSock, "connect #" << i << " failed");
        clients.push_back(s);
    }
    // Wait for the accept thread to drain the listen backlog.
    for (int i = 0; i < 500; ++i) {
        if (f.server->GetPendingClientCount() + f.server->GetDroppedAccepts() >= static_cast<uint64_t>(kClients)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_CHECK_EQUAL(f.server->GetPendingClientCount(), kMax);                         // 256
    BOOST_CHECK_EQUAL(f.server->GetDroppedAccepts(), static_cast<uint64_t>(kClients - kMax)); // 44

    // The dropped ones were closed by the server; the queued ones are still open.
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    size_t closed = 0, open = 0, unknown = 0;
    for (test_sock_t s : clients) {
        BOOST_REQUIRE(SetNonBlock(s));
        switch (Probe(s)) {
            case PeerState::Closed: ++closed; break;
            case PeerState::Open: ++open; break;
            default: ++unknown; break;
        }
    }
    BOOST_CHECK_EQUAL(closed, static_cast<size_t>(kClients - kMax));
    BOOST_CHECK_EQUAL(open, kMax);
    BOOST_CHECK_EQUAL(unknown, 0u);

    // Shutdown closes the queue unserved and returns promptly (not 10 s per
    // idle connection).
    const auto t0 = std::chrono::steady_clock::now();
    f.server->Stop();
    const auto dt = std::chrono::steady_clock::now() - t0;
    BOOST_CHECK(dt < std::chrono::seconds(5));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    closed = 0;
    for (test_sock_t s : clients) if (Probe(s) == PeerState::Closed) ++closed;
    BOOST_CHECK_EQUAL(closed, static_cast<size_t>(kClients));
    for (test_sock_t s : clients) CloseSock(s);
}

BOOST_AUTO_TEST_CASE(getrpcinfo_exposes_queue_bound_and_drop_counter)
{
    RpcFixture f(2);
    const std::string body = SendRPC(f.port, "getrpcinfo");
    BOOST_TEST_MESSAGE("getrpcinfo => " << body);
    BOOST_CHECK(body.find("\"dropped_accepts\":0") != std::string::npos);
    BOOST_CHECK(body.find("\"max_pending_clients\":256") != std::string::npos);
    BOOST_CHECK(body.find("\"worker_threads\":2") != std::string::npos);
    BOOST_CHECK(body.find("\"pending_clients\":") != std::string::npos);
}

// CConnman::IsNodeLive is the cmpctblock handler's liveness oracle:
// live node -> true, node flagged for disconnect -> false, id not in
// m_nodes (already reaped) -> false.
BOOST_AUTO_TEST_CASE(connman_is_node_live_present_disconnecting_absent)
{
    CConnman connman;
    CNode* live = CConnmanFdSetTestAccess::AddNode(connman, 41);
    CNode* dying = CConnmanFdSetTestAccess::AddNode(connman, 42);
    BOOST_REQUIRE(live && dying);
    BOOST_CHECK_MESSAGE(connman.IsNodeLive(41), "present and live -> true");
    BOOST_CHECK_MESSAGE(connman.IsNodeLive(42), "premise: 42 is live before the flag is set");
    dying->fDisconnect.store(true);
    BOOST_CHECK_MESSAGE(!connman.IsNodeLive(42), "present with fDisconnect set -> false");
    BOOST_CHECK_MESSAGE(connman.IsNodeLive(41), "the flag on 42 does not touch 41");
    BOOST_CHECK_MESSAGE(!connman.IsNodeLive(43), "id absent from m_nodes -> false");
    BOOST_CHECK_MESSAGE(!connman.IsNodeLive(-1), "id -1 absent -> false");
}

// SHUTSTALL (CONNMAN-MSGHANDLER-JOIN-UNBOUNDED): CConnman::Stop() joins threadMessageHandler. The
// handler's inline control-message loop used to test no interrupt flag within a pass, so a stop that
// arrived mid-pass waited for the whole batch (up to 500 messages) and, on a seed, ran into the 120 s
// shutdown watchdog. Bitcoin Core v28.0 ThreadMessageHandler leaves the pass once flagInterruptMsgProc
// is set. 8 peers x 50 pings, each handled in 50 ms (about 20 s for the batch): Stop() must return in
// under 1 s and most of the batch must be left unprocessed.
BOOST_AUTO_TEST_CASE(shutstall_stop_interrupts_message_handler_mid_pass)
{
    constexpr int kPeers = 8, kPerPeer = 50;
    CPeerManager pm("");
    CNetMessageProcessor mp(pm);
    std::atomic<int> handled{0};
    mp.SetPingHandler([&](int, uint64_t) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        handled.fetch_add(1);
    });

    CConnman c;
    CConnmanFdSetTestAccess::SetMsgProcessor(c, mp);
    for (int id = 1; id <= kPeers; ++id) {
        // ProcessMessage drops a message from a peer the peer manager does not know (PML F-1).
        pm.AddPeerWithId(id);
        CNode* n = CConnmanFdSetTestAccess::AddNode(c, id);
        BOOST_REQUIRE(n != nullptr);
        for (int i = 0; i < kPerPeer; ++i) {
            CProcessedMsg m("ping", std::vector<uint8_t>(8, static_cast<uint8_t>(i)));
            n->PushProcessMsg(std::move(m));
        }
    }

    CConnmanFdSetTestAccess::StartHandlerThread(c);

    // Wait until the handler is inside its first pass.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (handled.load() == 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    BOOST_REQUIRE_MESSAGE(handled.load() > 0, "premise: the handler began processing the batch");

    const auto t0 = std::chrono::steady_clock::now();
    c.Stop();
    const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    const int done = handled.load();

    BOOST_CHECK_MESSAGE(stop_ms < 1000,
        "Stop() returned after " << stop_ms << " ms (handled " << done << " of "
        << kPeers * kPerPeer << " messages); it must leave the pass promptly once interrupted");
    BOOST_CHECK_MESSAGE(done < 10, "handled " << done << " messages; a stop must leave most of the batch unprocessed");
}

BOOST_AUTO_TEST_SUITE_END()
