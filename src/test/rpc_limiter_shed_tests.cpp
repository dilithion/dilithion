// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// A request the per-method limiter will refuse must be refused at once, even
// while another RPC handler is running. Every handler runs under the server's
// handler-table mutex, so a refusal that first asks the handler table whether
// a method exists would wait for that running handler, and a refused request
// would keep a worker busy for as long as the handler takes. These cases hold
// the mutex with a real long-running handler (waitfornewblock, which parks
// until its timeout) and check that refusals still arrive within a short
// bound on all three dispatch paths:
//
//   HTTP single    CRPCServer::HandleClient
//   HTTP batch     CRPCServer::ExecuteBatchRPC
//   WebSocket      CRPCServer::HandleWebSocketRPCMessage
//
// The limiter does not limit 127.0.0.1 or ::1. Refused requests come from
// 127.0.0.2 (HTTP) or a TEST-NET-3 address (batch and WebSocket seams); the
// blocking request comes from the exempt loopback address.

#include <boost/test/unit_test.hpp>

#include <3rdparty/json.hpp>
#include <core/chainparams.h>
#include <digital_dna/digital_dna.h>
#include <digital_dna/digital_dna_rpc.h>
#include <net/sock.h>
#include <rpc/auth.h>
#include <rpc/permissions.h>
#include <rpc/server.h>
#include <rpc/websocket.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <arpa/inet.h>
    #include <netinet/in.h>
    #include <sys/socket.h>
    #include <sys/time.h>
    #include <unistd.h>
    #define closesocket close
#endif

using json = nlohmann::json;
using Clock = std::chrono::steady_clock;

namespace {

struct WinsockOnce {
    WinsockOnce() {
#ifdef _WIN32
        WSADATA w;
        WSAStartup(MAKEWORD(2, 2), &w);
#endif
    }
};

std::atomic<uint16_t> g_next_shed_port{22100};

const char* const kRefusedSource = "127.0.0.2";  // not exempt from the limiter
const char* const kUser = "shedadmin";
const char* const kPass = "shedadminpw";

// How long the running handler parks, and how fast a refusal must come back.
// The one wall-clock bound that remains: a refusal must return within
// kRefusalBoundMs, measured from the moment the parked handler is KNOWN to be
// running (polled, not slept for). A refusal that waited for the handler would
// take about kHoldMs, so the bound sits kHoldMs - kRefusalBoundMs = 4000 ms
// below the failure value; a prompt refusal takes milliseconds, so the margin
// on that side is a factor of several hundred.
constexpr int kHoldMs = 6000;
constexpr int kRefusalBoundMs = 2000;
// How long to poll for the parked handler to take the handler-table mutex.
constexpr int kEnterDeadlineMs = 15000;

std::string BasicAuth() {
    const std::string creds = std::string(kUser) + ":" + kPass;
    return "Basic " + RPCAuth::Base64Encode(reinterpret_cast<const uint8_t*>(creds.data()), creds.size());
}

// POST `body` to 127.0.0.1:port, bound to `source` if non-empty; whole response ("" if none).
std::string HttpPost(uint16_t port, const std::string& body, const std::string& source) {
    static WinsockOnce winsock;
    (void)winsock;
    int sock = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
    if (sock < 0) return "";
    if (!source.empty()) {
        struct sockaddr_in src {};
        src.sin_family = AF_INET;
        src.sin_port = 0;
        src.sin_addr.s_addr = inet_addr(source.c_str());
        if (bind(sock, reinterpret_cast<struct sockaddr*>(&src), sizeof(src)) != 0) {
            closesocket(sock);
            return "<unbound>";
        }
    }
#ifdef _WIN32
    DWORD tv = 20000;
#else
    struct timeval tv;
    tv.tv_sec = 20;
    tv.tv_usec = 0;
#endif
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    struct sockaddr_in dst {};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(sock, reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst)) != 0) {
        closesocket(sock);
        return "";
    }
    const std::string req = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                            "X-Dilithion-RPC: 1\r\nAuthorization: " + BasicAuth() + "\r\n" +
                            "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    std::string response;
    if (send(sock, req.data(), static_cast<int>(req.size()), 0) == static_cast<int>(req.size())) {
        char buf[8192];
        for (;;) {
            const int n = recv(sock, buf, sizeof(buf), 0);
            if (n <= 0) break;
            response.append(buf, static_cast<size_t>(n));
        }
    }
    closesocket(sock);
    return response;
}

std::string CallBody(const std::string& method, int id) {
    return json{{"jsonrpc", "2.0"}, {"method", method}, {"params", json::array()}, {"id", id}}.dump();
}

// The request that holds the handler-table mutex: parks for kHoldMs.
std::string HoldBody() {
    return json{{"jsonrpc", "2.0"}, {"method", "waitfornewblock"},
                {"params", json{{"timeout_ms", kHoldMs}}}, {"id", 900}}.dump();
}

long long MsSince(Clock::time_point t) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count();
}

struct ShedServer {
    std::filesystem::path dir;
    std::unique_ptr<CRPCServer> server;
    uint16_t port{0};
    Dilithion::ChainParams* saved_params{Dilithion::g_chainParams};
    std::unique_ptr<Dilithion::ChainParams> params{
        std::make_unique<Dilithion::ChainParams>(Dilithion::ChainParams::Mainnet())};
    std::vector<std::thread> threads;

    // `dna`, when given, is registered before Start(), as both node programs do.
    explicit ShedServer(digital_dna::DigitalDNARpc* dna = nullptr) {
        dir = std::filesystem::temp_directory_path() /
              ("dil_limiter_shed_" + std::to_string(static_cast<long long>(
                                         Clock::now().time_since_epoch().count())));
        std::filesystem::create_directories(dir);
        Dilithion::g_chainParams = params.get();
        BOOST_REQUIRE(RPCAuth::InitializeAuth(kUser, kPass));
        for (int attempt = 0; attempt < 20 && !server; ++attempt) {
            const uint16_t p = g_next_shed_port.fetch_add(1);
            auto s = std::make_unique<CRPCServer>(p);
            BOOST_REQUIRE(s->InitializePermissions((dir / ("perms_" + std::to_string(p) + ".json")).string(),
                                                   kUser, kPass));
            // Frozen limiter clock: no token refills while a case runs, so "the 6th
            // call is limited" does not depend on how long the earlier calls took.
            s->SetRateLimiterClockForTest([frozen = Clock::now()]() { return frozen; });
            if (dna) s->RegisterDNARpc(dna);
            if (s->Start()) {
                server = std::move(s);
                port = p;
            } else {
                s->Stop();
            }
        }
        BOOST_REQUIRE_MESSAGE(server, "no free loopback port for the shed server");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ~ShedServer() {
        if (server) server->Stop();  // wakes a parked wait
        for (auto& t : threads) {
            if (t.joinable()) t.join();
        }
        server.reset();
        Dilithion::g_chainParams = saved_params;
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    CWebSocketServer::ClientSession Session(const std::string& ip) const {
        CWebSocketServer::ClientSession s;
        s.client_ip = ip;
        s.username = kUser;
        s.permissions = static_cast<uint32_t>(RPCPermission::ROLE_ADMIN);
        return s;
    }
    std::string Ws(const std::string& ip, const std::string& message) {
        bool close_after = false;
        return server->HandleWebSocketRPCMessageForTest(Session(ip), message, close_after);
    }

    // Use up walletpassphrase's burst of 5 for the address before the hold starts.
    // FAILS the case where the host cannot bind 127.0.0.2 (a skip would pass vacuously).
    void ExhaustHttp() {
        for (int i = 0; i < 5; ++i) {
            const std::string r = HttpPost(port, CallBody("walletpassphrase", i), kRefusedSource);
            BOOST_REQUIRE_MESSAGE(r != "<unbound>",
                                  "this host cannot bind 127.0.0.2; the HTTP case cannot run");
            BOOST_REQUIRE_MESSAGE(r.find("HTTP/1.1 429") != 0, "burst of 5 refused early: " << r);
        }
    }
    void ExhaustWs(const std::string& ip) {
        for (int i = 0; i < 5; ++i) {
            const std::string r = Ws(ip, CallBody("walletpassphrase", i));
            BOOST_REQUIRE_MESSAGE(r.find("RPC-RATE-LIMIT") == std::string::npos, "burst of 5 refused early: " << r);
        }
    }
    void ExhaustBatch(const std::string& ip) {
        for (int i = 0; i < 5; ++i) {
            RPCRequest r;
            r.method = "walletpassphrase";
            r.params = "[]";
            r.id = std::to_string(i);
            const auto replies = server->ExecuteBatchRPCForTest({r}, ip, kUser,
                                                                static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
            BOOST_REQUIRE_EQUAL(replies.size(), 1u);
            BOOST_REQUIRE(replies[0].error.find("RPC-RATE-LIMIT") == std::string::npos);
        }
    }

    // Start the parked handler and poll until it holds the handler-table mutex
    // (HandlerDispatchesForTest), up to kEnterDeadlineMs. `done` becomes true when
    // it returns; it must be declared before this fixture (the fixture's
    // destructor joins the thread that writes it). Returns the moment the
    // handler was seen running.
    // The proof the handler holds the lock is a counter ExecuteRPC bumps AFTER it
    // took the lock (HandlerDispatchesForTest), not a probe of the mutex.
    uint64_t hold_baseline{0};
    bool HoldStarted() const { return server->HandlerDispatchesForTest() > hold_baseline; }

    Clock::time_point StartHold(std::atomic<bool>& done, bool via_ws) {
        hold_baseline = server->HandlerDispatchesForTest();
        threads.emplace_back([this, &done, via_ws]() {
            if (via_ws) {
                Ws("203.0.113.90", HoldBody());
            } else {
                HttpPost(port, HoldBody(), "");
            }
            done = true;
        });
        const auto start = Clock::now();
        while (!HoldStarted()) {
            if (MsSince(start) > kEnterDeadlineMs) {
                BOOST_FAIL("the parked handler did not start within " << kEnterDeadlineMs << " ms");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return Clock::now();
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(rpc_limiter_shed_tests)

// ---------------------------------------------------------------------------
// 1. A refusal does not wait for a running handler.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(http_single_refusal_does_not_wait_for_running_handler) {
    // Flags are declared before the fixture: its destructor joins the threads that write them.
    std::atomic<bool> hold_done{false};
    std::atomic<long long> control_ms{-1};  // time from "handler running" to the control's reply
    ShedServer fx;
    fx.ExhaustHttp();
    const auto entered = fx.StartHold(hold_done, false);

    // Premise: an unlimited known method does wait for the running handler. It is
    // started only once the handler is known to be running, and must not be answered
    // until the handler returns (checked below against kHoldMs / 2).
    fx.threads.emplace_back([&]() {
        HttpPost(fx.port, CallBody("getblockcount", 1), "");
        control_ms = MsSince(entered);
    });

    const auto t0 = Clock::now();
    const std::string reply = HttpPost(fx.port, CallBody("walletpassphrase", 50), kRefusedSource);
    const long long ms = MsSince(t0);
    BOOST_CHECK_MESSAGE(reply.find("HTTP/1.1 429") == 0 &&
                            reply.find("Rate limit exceeded for method 'walletpassphrase'") != std::string::npos,
                        "6th walletpassphrase not refused: " << reply);
    BOOST_CHECK_MESSAGE(ms < kRefusalBoundMs, "refusal took " << ms << " ms (bound " << kRefusalBoundMs << ")");
    BOOST_CHECK_MESSAGE(!hold_done.load(), "the parked handler finished before the refusal arrived");

    // Wait (bounded) for the control to be answered, then check it was answered late.
    const auto wait_start = Clock::now();
    while (control_ms.load() < 0 && MsSince(wait_start) < kHoldMs + 10000) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    BOOST_CHECK_MESSAGE(control_ms.load() >= kHoldMs / 2,
                        "premise failed: an unlimited request was answered " << control_ms.load()
                            << " ms after the handler started (it should wait about " << kHoldMs << " ms)");
}

BOOST_AUTO_TEST_CASE(websocket_refusal_does_not_wait_for_running_handler) {
    std::atomic<bool> hold_done{false};  // before the fixture: it joins the thread that writes this
    ShedServer fx;
    const std::string ip = "203.0.113.91";
    fx.ExhaustWs(ip);
    fx.StartHold(hold_done, true);

    const auto t0 = Clock::now();
    const std::string reply = fx.Ws(ip, CallBody("walletpassphrase", 50));
    const long long ms = MsSince(t0);
    BOOST_CHECK_MESSAGE(reply.find("Rate limit exceeded for method 'walletpassphrase'") != std::string::npos,
                        "6th walletpassphrase not refused: " << reply);
    BOOST_CHECK_MESSAGE(ms < kRefusalBoundMs, "refusal took " << ms << " ms (bound " << kRefusalBoundMs << ")");
    BOOST_CHECK_MESSAGE(!hold_done.load(), "the parked handler finished before the refusal arrived");
    BOOST_CHECK_MESSAGE(fx.HoldStarted() && !hold_done.load(), "the handler lock was not held when the refusal arrived");
}

BOOST_AUTO_TEST_CASE(http_batch_refusal_does_not_wait_for_running_handler) {
    std::atomic<bool> hold_done{false};  // before the fixture: it joins the thread that writes this
    ShedServer fx;
    const std::string ip = "203.0.113.92";
    fx.ExhaustBatch(ip);
    fx.StartHold(hold_done, false);

    // One batch: an unknown name, then a refused known method.
    RPCRequest unknown;
    unknown.method = "shed_probe_unknown";
    unknown.params = "[]";
    unknown.id = "1";
    RPCRequest refused;
    refused.method = "walletpassphrase";
    refused.params = "[]";
    refused.id = "2";
    const auto t0 = Clock::now();
    const auto replies = fx.server->ExecuteBatchRPCForTest({unknown, refused}, ip, kUser,
                                                           static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
    const long long ms = MsSince(t0);
    BOOST_TEST_MESSAGE("batch answered in " << ms << " ms, hold_done=" << hold_done.load());
    BOOST_REQUIRE_EQUAL(replies.size(), 2u);
    BOOST_CHECK(replies[0].error.find("RPC-METHOD-NOT-FOUND") != std::string::npos);
    BOOST_CHECK(replies[1].error.find("RPC-RATE-LIMIT") != std::string::npos);
    BOOST_CHECK_MESSAGE(ms < kRefusalBoundMs, "batch answers took " << ms << " ms (bound " << kRefusalBoundMs << ")");
    BOOST_CHECK_MESSAGE(!hold_done.load(), "the parked handler finished before the batch answered");
    BOOST_CHECK_MESSAGE(fx.HoldStarted() && !hold_done.load(), "the handler lock was not held when the batch answered");
}

// ---------------------------------------------------------------------------
// 2. The known-method set matches the handler table.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(known_method_set_matches_handler_table) {
    ShedServer fx;
    const std::set<std::string> table = fx.server->HandlerNamesForTest();
    const std::set<std::string> known = fx.server->KnownMethodNamesForTest();
    BOOST_CHECK_MESSAGE(table.size() > 50, "handler table looks empty: " << table.size());
    BOOST_CHECK(table == known);
    BOOST_CHECK(fx.server->IsKnownMethodForTest("getblockcount"));
    BOOST_CHECK(fx.server->IsKnownMethodForTest("walletpassphrase"));
    BOOST_CHECK(!fx.server->IsKnownMethodForTest("shed_probe_unknown"));
    BOOST_CHECK(!fx.server->IsKnownMethodForTest(""));
}

// ---------------------------------------------------------------------------
// 3. A server with the Digital DNA commands registered, as both node programs
//    run it. The real DigitalDNARpc over a real DigitalDNARegistry is used
//    (small objects; register_commands() fills the command list).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(dna_commands_are_known_limited_and_found_in_a_batch) {
    digital_dna::DigitalDNARegistry registry;
    digital_dna::DigitalDNARpc dna(registry);
    dna.register_commands();
    const std::vector<std::string> commands = dna.list_commands();
    BOOST_REQUIRE(!commands.empty());

    ShedServer fx(&dna);
    const std::set<std::string> table = fx.server->HandlerNamesForTest();
    const std::set<std::string> known = fx.server->KnownMethodNamesForTest();
    BOOST_CHECK(table == known);
    for (const std::string& cmd : commands) {
        BOOST_CHECK_MESSAGE(table.count(cmd) == 1, cmd << " is not in the handler table");
        BOOST_CHECK_MESSAGE(fx.server->IsKnownMethodForTest(cmd), cmd << " is not in the known-method set");
    }
    BOOST_CHECK(fx.server->IsKnownMethodForTest("getdigitaldna"));

    // A recognised name reaches the limiter, which then holds a bucket for the
    // address (an unrecognised name never does: see rpc_limiter_unknown_method_tests).
    // WebSocket path.
    const std::string ws_ip = "203.0.113.93";
    BOOST_REQUIRE_EQUAL(fx.server->GetMethodTokenCountForTest(ws_ip), 0u);
    const std::string ws_reply = fx.Ws(ws_ip, CallBody("getdigitaldna", 1));
    BOOST_CHECK_MESSAGE(ws_reply.find("RPC-METHOD-NOT-FOUND") == std::string::npos,
                        "a DNA method was answered as unknown over WebSocket: " << ws_reply);
    BOOST_CHECK_EQUAL(fx.server->GetMethodTokenCountForTest(ws_ip), 1u);

    // Batch path: the element is found and limited, not answered method-not-found.
    const std::string batch_ip = "203.0.113.94";
    RPCRequest r;
    r.method = "getdigitaldna";
    r.params = "[]";
    r.id = "1";
    const auto replies = fx.server->ExecuteBatchRPCForTest({r}, batch_ip, kUser,
                                                           static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
    BOOST_REQUIRE_EQUAL(replies.size(), 1u);
    BOOST_CHECK_MESSAGE(replies[0].error.find("RPC-METHOD-NOT-FOUND") == std::string::npos,
                        "a DNA method in a batch was answered as unknown: " << replies[0].error);
    BOOST_CHECK_EQUAL(fx.server->GetMethodTokenCountForTest(batch_ip), 1u);

    // HTTP single path (needs the 127.0.0.2 source address; skipped where the host cannot bind it).
    const std::string http_reply = HttpPost(fx.port, CallBody("getdigitaldna", 2), kRefusedSource);
    BOOST_REQUIRE_MESSAGE(http_reply != "<unbound>",
                          "this host cannot bind 127.0.0.2; the HTTP single arm cannot run");
    BOOST_CHECK_MESSAGE(http_reply.find("RPC-METHOD-NOT-FOUND") == std::string::npos,
                        "a DNA method was answered as unknown over HTTP single: " << http_reply);
    BOOST_CHECK_EQUAL(fx.server->GetMethodTokenCountForTest(kRefusedSource), 1u);
}

// A late RegisterDNARpc on a running server is refused and changes neither the
// handler table nor the known-method set.
BOOST_AUTO_TEST_CASE(late_dna_registration_is_refused) {
    digital_dna::DigitalDNARegistry registry;
    digital_dna::DigitalDNARpc dna(registry);
    dna.register_commands();

    ShedServer fx;  // already running
    const std::set<std::string> table_before = fx.server->HandlerNamesForTest();
    const std::set<std::string> known_before = fx.server->KnownMethodNamesForTest();
    BOOST_REQUIRE(table_before == known_before);
    BOOST_REQUIRE(table_before.count("getdigitaldna") == 0);

    fx.server->RegisterDNARpc(&dna);

    BOOST_CHECK(fx.server->HandlerNamesForTest() == table_before);
    BOOST_CHECK(fx.server->KnownMethodNamesForTest() == known_before);
    BOOST_CHECK(!fx.server->IsKnownMethodForTest("getdigitaldna"));
}

// RegisterDNARpc shares the lifecycle mutex with Start() and Stop(): while that
// mutex is held (as it is for the whole of a Start() or a Stop()), a registration
// does not run, and it takes effect only once the mutex is free. Arm: the
// mutation that drops the mutex from RegisterDNARpc lets it finish at once.
BOOST_AUTO_TEST_CASE(registration_waits_for_the_lifecycle_mutex) {
    digital_dna::DigitalDNARegistry registry;
    digital_dna::DigitalDNARpc dna(registry);
    dna.register_commands();

    CRPCServer server(g_next_shed_port.fetch_add(1));  // never started
    BOOST_REQUIRE(!server.IsKnownMethodForTest("getdigitaldna"));

    std::atomic<bool> entered{false};
    std::atomic<bool> returned{false};
    std::thread registrar;
    {
        auto held = server.LockLifecycleForTest();
        registrar = std::thread([&]() {
            entered = true;
            server.RegisterDNARpc(&dna);
            returned = true;
        });
        const auto start = Clock::now();
        while (!entered.load() && MsSince(start) < 5000) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        BOOST_CHECK_MESSAGE(!returned.load(),
                            "RegisterDNARpc ran while the lifecycle mutex was held");
        BOOST_CHECK_MESSAGE(!server.IsKnownMethodForTest("getdigitaldna"),
                            "a registration changed the known-method set while the lifecycle mutex was held");
    }
    registrar.join();
    BOOST_CHECK(returned.load());
    BOOST_CHECK_MESSAGE(server.IsKnownMethodForTest("getdigitaldna"),
                        "the registration did not take effect once the mutex was free");
}

// InitializeWebSocket shares the lifecycle mutex too (R2-1): it reads m_running
// and starts the listener, so it must not run while a Start() or Stop() holds the
// mutex, or a WebSocket worker could start after a Stop(). Arm: the mutation that
// drops the mutex from InitializeWebSocket lets it finish at once.
BOOST_AUTO_TEST_CASE(websocket_initialisation_waits_for_the_lifecycle_mutex) {
    CRPCServer server(g_next_shed_port.fetch_add(1));  // never started
    const uint16_t ws_port = static_cast<uint16_t>(g_next_shed_port.fetch_add(1));

    std::atomic<bool> entered{false};
    std::atomic<bool> returned{false};
    std::atomic<bool> result{false};
    std::thread initialiser;
    {
        auto held = server.LockLifecycleForTest();
        initialiser = std::thread([&]() {
            entered = true;
            result = server.InitializeWebSocket(ws_port);
            returned = true;
        });
        const auto start = Clock::now();
        while (!entered.load() && MsSince(start) < 5000) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        BOOST_CHECK_MESSAGE(!returned.load(),
                            "InitializeWebSocket ran while the lifecycle mutex was held");
    }
    initialiser.join();
    BOOST_CHECK(returned.load());
    BOOST_CHECK(result.load());
}

BOOST_AUTO_TEST_SUITE_END()
