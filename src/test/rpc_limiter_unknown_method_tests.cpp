// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// The per-method rate limiter keeps a token bucket for every method name it is
// asked about. A method name comes from the caller, so the server must find out
// that a handler exists BEFORE it asks the limiter; a name that will never run
// must not create a bucket. Three dispatch paths ask the limiter:
//
//   HTTP single    CRPCServer::HandleClient          (one JSON object body)
//   HTTP batch     CRPCServer::ExecuteBatchRPC       (one JSON array body)
//   WebSocket      CRPCServer::HandleWebSocketRPCMessage
//
// The limiter does not limit 127.0.0.1 or ::1, so a test must come from another
// address to see a bucket. The HTTP single cases connect from 127.0.0.2 (a
// second loopback source address, which the limiter does not exempt) to a
// started server on 127.0.0.1. The batch and WebSocket cases use the server's
// test seams with a TEST-NET-3 client address. Each case counts the buckets the
// limiter holds for the address, and pins the answer an unknown method gets.

#include <boost/test/unit_test.hpp>

#include <3rdparty/json.hpp>
#include <core/chainparams.h>
#include <net/sock.h>
#include <rpc/auth.h>
#include <rpc/permissions.h>
#include <rpc/server.h>
#include <rpc/websocket.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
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

namespace {

struct WinsockOnce {
    WinsockOnce() {
#ifdef _WIN32
        WSADATA w;
        WSAStartup(MAKEWORD(2, 2), &w);
#endif
    }
};

std::atomic<uint16_t> g_next_limiter_port{21900};

const char* const kCaller = "127.0.0.2";       // not exempt from the limiter
const char* const kUser = "limiteradmin";
const char* const kPass = "limiteradminpw";

// Number of distinct unknown names per case. The per-address request bucket
// holds 10, so stay under it: every request must reach the method gate.
constexpr int kNames = 8;

std::string BasicAuth() {
    const std::string creds = std::string(kUser) + ":" + kPass;
    return "Basic " + RPCAuth::Base64Encode(reinterpret_cast<const uint8_t*>(creds.data()), creds.size());
}

// POST `body` to 127.0.0.1:port FROM kCaller; the whole HTTP response ("" if none).
std::string HttpPostFromCaller(uint16_t port, const std::string& body) {
    static WinsockOnce winsock;
    (void)winsock;
    int sock = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
    if (sock < 0) return "";
    struct sockaddr_in src {};
    src.sin_family = AF_INET;
    src.sin_port = 0;
    src.sin_addr.s_addr = inet_addr(kCaller);
    if (bind(sock, reinterpret_cast<struct sockaddr*>(&src), sizeof(src)) != 0) {
        closesocket(sock);
        return "<unbound>";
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

// The answer to {"method":"limiter_probe_pin","id":7} from an admin, as the
// server gave it on db976c25 (same text on HTTP single and WebSocket).
const std::string kUnknownAnswer7 =
    "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"Method not found: limiter_probe_pin\","
    "\"error_code\":\"RPC-METHOD-NOT-FOUND\",\"recovery_steps\":[\"Check method name spelling\","
    "\"Verify method is available in this version\",\"Use 'help' method to list available methods\"]},\"id\":7}";

std::string CallBody(const std::string& method, int id) {
    return json{{"jsonrpc", "2.0"}, {"method", method}, {"params", json::array()}, {"id", id}}.dump();
}

std::string UnknownName(int i) { return "limiter_probe_" + std::to_string(i); }

// A started CRPCServer on loopback whose one configured user is an admin.
struct LimiterServer {
    std::filesystem::path dir;
    std::unique_ptr<CRPCServer> server;
    uint16_t port{0};
    Dilithion::ChainParams* saved_params{Dilithion::g_chainParams};
    std::unique_ptr<Dilithion::ChainParams> params{
        std::make_unique<Dilithion::ChainParams>(Dilithion::ChainParams::Mainnet())};

    LimiterServer() {
        dir = std::filesystem::temp_directory_path() /
              ("dil_limiter_unknown_" + std::to_string(static_cast<long long>(
                                            std::chrono::steady_clock::now().time_since_epoch().count())));
        std::filesystem::create_directories(dir);
        Dilithion::g_chainParams = params.get();
        BOOST_REQUIRE(RPCAuth::InitializeAuth(kUser, kPass));
        for (int attempt = 0; attempt < 20 && !server; ++attempt) {
            const uint16_t p = g_next_limiter_port.fetch_add(1);
            auto s = std::make_unique<CRPCServer>(p);
            BOOST_REQUIRE(s->InitializePermissions((dir / ("perms_" + std::to_string(p) + ".json")).string(),
                                                   kUser, kPass));
            // Frozen limiter clock: no token refills while a case runs, so "the 6th
            // call is limited" does not depend on how long the earlier calls took.
            s->SetRateLimiterClockForTest([frozen = std::chrono::steady_clock::now()]() { return frozen; });
            if (s->Start()) {
                server = std::move(s);
                port = p;
            } else {
                s->Stop();
            }
        }
        BOOST_REQUIRE_MESSAGE(server, "no free loopback port for the limiter server");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ~LimiterServer() {
        if (server) server->Stop();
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
};

}  // namespace

BOOST_AUTO_TEST_SUITE(rpc_limiter_unknown_method_tests)

// ---------------------------------------------------------------------------
// HTTP single request (HandleClient).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(http_single_unknown_names_create_no_bucket) {
    LimiterServer fx;
    BOOST_REQUIRE_EQUAL(fx.server->GetMethodTokenCountForTest(kCaller), 0u);
    for (int i = 0; i < kNames; ++i) {
        const std::string reply = HttpPostFromCaller(fx.port, CallBody(UnknownName(i), 100 + i));
        BOOST_REQUIRE_MESSAGE(reply != "<unbound>",
                              "this host cannot bind 127.0.0.2; the HTTP case cannot run (a skip would pass vacuously)");
        BOOST_CHECK_MESSAGE(reply.find("\"code\":-32601") != std::string::npos &&
                                reply.find("RPC-METHOD-NOT-FOUND") != std::string::npos,
                            "name " << i << " not answered as method-not-found: " << reply);
    }
    BOOST_CHECK_MESSAGE(fx.server->GetMethodTokenCountForTest(kCaller) == 0u,
                        kNames << " distinct unknown method names over HTTP single left "
                               << fx.server->GetMethodTokenCountForTest(kCaller)
                               << " limiter buckets (want 0)");
}

BOOST_AUTO_TEST_CASE(http_single_unknown_answer_is_unchanged) {
    LimiterServer fx;
    const std::string reply = HttpPostFromCaller(fx.port, CallBody("limiter_probe_pin", 7));
    BOOST_REQUIRE_MESSAGE(reply != "<unbound>",
                          "this host cannot bind 127.0.0.2; the HTTP case cannot run (a skip would pass vacuously)");
    // Pinned from the answer the server gave before the limiter was moved behind
    // the handler check: status line, length header and body, byte for byte.
    BOOST_CHECK_EQUAL(reply.rfind("HTTP/1.1 200 OK", 0), 0u);
    BOOST_CHECK(reply.find("Content-Length: 271") != std::string::npos);
    const size_t body_at = reply.find("\r\n\r\n");
    BOOST_REQUIRE(body_at != std::string::npos);
    BOOST_CHECK_EQUAL(reply.substr(body_at + 4), kUnknownAnswer7);
}

BOOST_AUTO_TEST_CASE(http_single_known_method_is_still_limited) {
    LimiterServer fx;
    int limited = 0;
    std::string last;
    for (int i = 0; i < 6; ++i) {  // walletpassphrase: burst of 5
        last = HttpPostFromCaller(fx.port, CallBody("walletpassphrase", i));
        BOOST_REQUIRE_MESSAGE(last != "<unbound>",
                              "this host cannot bind 127.0.0.2; the HTTP case cannot run (a skip would pass vacuously)");
        if (last.find("HTTP/1.1 429") == 0 &&
            last.find("Rate limit exceeded for method 'walletpassphrase'") != std::string::npos) {
            ++limited;
            BOOST_CHECK_EQUAL(i, 5);
        }
    }
    BOOST_CHECK_MESSAGE(limited == 1, "the 6th walletpassphrase must be limited: " << last);
    BOOST_CHECK_EQUAL(fx.server->GetMethodTokenCountForTest(kCaller), 1u);
}

// ---------------------------------------------------------------------------
// HTTP batch (ExecuteBatchRPC), through the batch seam.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(http_batch_unknown_names_create_no_bucket) {
    LimiterServer fx;
    const std::string ip = "203.0.113.41";
    std::vector<RPCRequest> batch;
    for (int i = 0; i < kNames; ++i) {
        RPCRequest r;
        r.method = UnknownName(i);
        r.params = "[]";
        r.id = std::to_string(i);
        batch.push_back(r);
    }
    const auto replies = fx.server->ExecuteBatchRPCForTest(batch, ip, kUser,
                                                           static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
    BOOST_REQUIRE_EQUAL(replies.size(), batch.size());
    for (const auto& r : replies) {
        BOOST_CHECK(r.error.find("RPC-METHOD-NOT-FOUND") != std::string::npos);
    }
    BOOST_CHECK_EQUAL(fx.server->GetMethodTokenCountForTest(ip), 0u);
}

BOOST_AUTO_TEST_CASE(http_batch_known_method_is_still_limited) {
    LimiterServer fx;
    const std::string ip = "203.0.113.42";
    std::vector<RPCRequest> batch;
    for (int i = 0; i < 6; ++i) {
        RPCRequest r;
        r.method = "walletpassphrase";
        r.params = "[]";
        r.id = std::to_string(i);
        batch.push_back(r);
    }
    const auto replies = fx.server->ExecuteBatchRPCForTest(batch, ip, kUser,
                                                           static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
    BOOST_REQUIRE_EQUAL(replies.size(), batch.size());
    int limited = 0;
    for (size_t i = 0; i < replies.size(); ++i) {
        if (replies[i].error.find("RPC-RATE-LIMIT") != std::string::npos) {
            ++limited;
            BOOST_CHECK_EQUAL(i, 5u);
        }
    }
    BOOST_CHECK_EQUAL(limited, 1);
    BOOST_CHECK_EQUAL(fx.server->GetMethodTokenCountForTest(ip), 1u);
}

// ---------------------------------------------------------------------------
// WebSocket message (HandleWebSocketRPCMessage), through its seam.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(websocket_unknown_names_create_no_bucket) {
    LimiterServer fx;
    const std::string ip = "203.0.113.43";
    for (int i = 0; i < kNames; ++i) {
        const std::string reply = fx.Ws(ip, CallBody(UnknownName(i), 200 + i));
        BOOST_CHECK_MESSAGE(reply.find("\"code\":-32601") != std::string::npos &&
                                reply.find("RPC-METHOD-NOT-FOUND") != std::string::npos,
                            "name " << i << " not answered as method-not-found: " << reply);
    }
    BOOST_CHECK_MESSAGE(fx.server->GetMethodTokenCountForTest(ip) == 0u,
                        kNames << " distinct unknown method names over WebSocket left "
                               << fx.server->GetMethodTokenCountForTest(ip) << " limiter buckets (want 0)");
}

BOOST_AUTO_TEST_CASE(websocket_unknown_answer_is_unchanged) {
    LimiterServer fx;
    const std::string reply = fx.Ws("203.0.113.44", CallBody("limiter_probe_pin", 7));
    BOOST_CHECK_EQUAL(reply, kUnknownAnswer7);
}

BOOST_AUTO_TEST_CASE(websocket_known_method_is_still_limited) {
    LimiterServer fx;
    const std::string ip = "203.0.113.45";
    int limited = 0;
    for (int i = 0; i < 6; ++i) {
        const std::string reply = fx.Ws(ip, CallBody("walletpassphrase", i));
        if (reply.find("Rate limit exceeded for method 'walletpassphrase'") != std::string::npos) {
            ++limited;
            BOOST_CHECK_EQUAL(i, 5);
        }
    }
    BOOST_CHECK_EQUAL(limited, 1);
    BOOST_CHECK_EQUAL(fx.server->GetMethodTokenCountForTest(ip), 1u);
}

BOOST_AUTO_TEST_SUITE_END()
