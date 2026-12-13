// Copyright (c) 2025-2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// WEBSOCKET-RPC-NO-AUTH-NO-ORIGIN-CHECK.
//
// The WebSocket RPC transport (rpcwebsocketport) ran every handler with no
// authentication, no permission check, no rate limit and no Origin check. It
// binds 127.0.0.1, but a browser lets any page open a WebSocket to a loopback
// port, so with the port enabled any web page could call wallet methods. It now
// runs the HTTP path's gates -- the same CheckCredentials at the handshake, the
// Host allowlist, the lockout and per-IP rate limit, and per message the
// per-method rate limit and permission check -- plus an Origin allowlist.
//
// Most arms here drive the REAL transport: a CRPCServer started with a
// WebSocket port, a raw loopback socket speaking RFC 6455. Loopback is exempt
// from the shared rate limiter (the node's own local clients), and the listener
// binds only 127.0.0.1, so the rate-limit arms drive the same gate functions
// through test seams with a NON-loopback client IP.

// Part of main Boost test suite (no BOOST_TEST_MODULE here - defined in test_dilithion.cpp)
#include <boost/test/unit_test.hpp>

#include <3rdparty/json.hpp>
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
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <sys/time.h>
    #include <unistd.h>
    #define closesocket close
#endif

// 1 in a ThreadSanitizer build. GCC defines __SANITIZE_THREAD__; clang (the CI
// TSan leg's compiler) does not, and answers only __has_feature.
#if defined(__SANITIZE_THREAD__)
    #define DIL_WS_TEST_UNDER_TSAN 1
#elif defined(__has_feature)
    #if __has_feature(thread_sanitizer)
        #define DIL_WS_TEST_UNDER_TSAN 1
    #endif
#endif
#ifndef DIL_WS_TEST_UNDER_TSAN
    #define DIL_WS_TEST_UNDER_TSAN 0
#endif

// 1 in an AddressSanitizer or UndefinedBehaviorSanitizer build. GCC defines
// __SANITIZE_ADDRESS__ and has no UBSan macro; clang (the CI ASan and UBSan
// legs' compiler) answers __has_feature for both.
#if defined(__SANITIZE_ADDRESS__)
    #define DIL_WS_TEST_UNDER_ASAN_OR_UBSAN 1
#elif defined(__has_feature)
    #if __has_feature(address_sanitizer) || __has_feature(undefined_behavior_sanitizer)
        #define DIL_WS_TEST_UNDER_ASAN_OR_UBSAN 1
    #endif
#endif
#ifndef DIL_WS_TEST_UNDER_ASAN_OR_UBSAN
    #define DIL_WS_TEST_UNDER_ASAN_OR_UBSAN 0
#endif

namespace {

using json = nlohmann::json;

struct WinsockOnce {
    WinsockOnce() {
#ifdef _WIN32
        WSADATA w;
        WSAStartup(MAKEWORD(2, 2), &w);
#endif
    }
};

std::string Printable(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c >= 0x20 && c < 0x7F) {
            o += static_cast<char>(c);
        } else {
            static const char* hx = "0123456789abcdef";
            o += "\\x";
            o += hx[c >> 4];
            o += hx[c & 15];
        }
    }
    return o;
}

std::string Basic(const std::string& user, const std::string& pass) {
    const std::string creds = user + ":" + pass;
    return "Basic " + RPCAuth::Base64Encode(reinterpret_cast<const uint8_t*>(creds.data()), creds.size());
}

// A minimal RFC 6455 client over a raw loopback socket.
class WsClient {
public:
    ~WsClient() { Close(); }

    bool Connect(uint16_t port, int recv_timeout_seconds = 10) {
        static WinsockOnce winsock;
        (void)winsock;
        struct sockaddr_storage ss;
        socklen_t ss_len;
        if (!CSock::FillSockAddr("127.0.0.1", port, ss, ss_len)) return false;
        m_sock = static_cast<int>(socket(ss.ss_family, SOCK_STREAM, 0));
        if (m_sock < 0) return false;
#ifdef _WIN32
        DWORD tv = static_cast<DWORD>(recv_timeout_seconds) * 1000;
#else
        struct timeval tv;
        tv.tv_sec = recv_timeout_seconds;
        tv.tv_usec = 0;
#endif
        setsockopt(m_sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        return connect(m_sock, reinterpret_cast<struct sockaddr*>(&ss), ss_len) == 0;
    }

    void Close() {
        if (m_sock >= 0) closesocket(m_sock);
        m_sock = -1;
    }

    // MSG_NOSIGNAL: a send to a connection the server has closed fails here
    // instead of raising SIGPIPE, whose default action kills the whole test
    // binary. (The Trickler keeps sending after the server drops it; under
    // ThreadSanitizer it is still sending when the reset arrives.)
    bool SendRaw(const std::string& bytes) {
#ifdef MSG_NOSIGNAL
        constexpr int kSendFlags = MSG_NOSIGNAL;
#else
        constexpr int kSendFlags = 0;
#endif
        size_t off = 0;
        while (off < bytes.size()) {
            const int n = send(m_sock, bytes.data() + off, static_cast<int>(bytes.size() - off), kSendFlags);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    // The handshake response: status line + headers, and for anything but a
    // 101 the body up to the server's close.
    std::string ReadHandshakeResponse() {
        std::string got;
        char buf[1024];
        while (got.find("\r\n\r\n") == std::string::npos) {
            const int n = recv(m_sock, buf, sizeof(buf), 0);
            if (n <= 0) return got;
            got.append(buf, static_cast<size_t>(n));
        }
        if (got.rfind("HTTP/1.1 101", 0) == 0) return got;
        for (;;) {
            const int n = recv(m_sock, buf, sizeof(buf), 0);
            if (n <= 0) break;
            got.append(buf, static_cast<size_t>(n));
        }
        return got;
    }

    // One masked FIN frame (clients must mask, RFC 6455 section 5.3).
    bool SendFrame(uint8_t opcode, const std::string& payload) {
        std::string f;
        f.push_back(static_cast<char>(0x80 | opcode));
        const uint8_t mask[4] = {0x12, 0x34, 0x56, 0x78};
        if (payload.size() < 126) {
            f.push_back(static_cast<char>(0x80 | payload.size()));
        } else if (payload.size() < 65536) {
            f.push_back(static_cast<char>(0x80 | 126));
            f.push_back(static_cast<char>((payload.size() >> 8) & 0xFF));
            f.push_back(static_cast<char>(payload.size() & 0xFF));
        } else {
            f.push_back(static_cast<char>(0x80 | 127));
            for (int i = 7; i >= 0; --i) {
                f.push_back(static_cast<char>((static_cast<uint64_t>(payload.size()) >> (8 * i)) & 0xFF));
            }
        }
        for (uint8_t m : mask) f.push_back(static_cast<char>(m));
        for (size_t i = 0; i < payload.size(); ++i) {
            f.push_back(static_cast<char>(payload[i] ^ static_cast<char>(mask[i % 4])));
        }
        return SendRaw(f);
    }
    bool SendText(const std::string& payload) { return SendFrame(0x1, payload); }

    // A frame with a chosen first byte (FIN, RSV bits, opcode) and mask bit;
    // the length field is the payload's own size.
    bool SendFrameBytes(uint8_t byte0, bool masked, const std::string& payload) {
        std::string f;
        f.push_back(static_cast<char>(byte0));
        const uint8_t mbit = masked ? 0x80 : 0x00;
        if (payload.size() < 126) {
            f.push_back(static_cast<char>(mbit | payload.size()));
        } else {
            f.push_back(static_cast<char>(mbit | 126));
            f.push_back(static_cast<char>((payload.size() >> 8) & 0xFF));
            f.push_back(static_cast<char>(payload.size() & 0xFF));
        }
        const uint8_t mask[4] = {0x0F, 0x1E, 0x2D, 0x3C};
        if (masked) {
            for (uint8_t m : mask) f.push_back(static_cast<char>(m));
        }
        for (size_t i = 0; i < payload.size(); ++i) {
            f.push_back(masked ? static_cast<char>(payload[i] ^ static_cast<char>(mask[i % 4])) : payload[i]);
        }
        return SendRaw(f);
    }

    // A masked frame header declaring `declared` payload bytes, and nothing after it.
    bool SendFrameHeaderOnly(uint64_t declared) {
        std::string f;
        f.push_back(static_cast<char>(0x81));
        f.push_back(static_cast<char>(0x80 | 127));
        for (int i = 7; i >= 0; --i) f.push_back(static_cast<char>((declared >> (8 * i)) & 0xFF));
        return SendRaw(f);
    }

    // One unmasked server frame. False on close of the socket / timeout.
    bool ReadFrame(int& opcode, std::string& payload) {
        uint8_t h[2];
        if (!ReadExact(h, 2)) return false;
        opcode = h[0] & 0x0F;
        uint64_t len = h[1] & 0x7F;
        if (len == 126) {
            uint8_t l[2];
            if (!ReadExact(l, 2)) return false;
            len = (static_cast<uint64_t>(l[0]) << 8) | l[1];
        } else if (len == 127) {
            uint8_t l[8];
            if (!ReadExact(l, 8)) return false;
            len = 0;
            for (int i = 0; i < 8; ++i) len = (len << 8) | l[i];
        }
        payload.assign(static_cast<size_t>(len), '\0');
        return len == 0 || ReadExact(&payload[0], static_cast<size_t>(len));
    }

    // Send one JSON-RPC text message and return the reply text ("" if none).
    std::string Call(const std::string& method, int id = 1) {
        const json req = {{"jsonrpc", "2.0"}, {"method", method}, {"params", json::array()}, {"id", id}};
        if (!SendText(req.dump())) return "";
        int op = 0;
        std::string payload;
        if (!ReadFrame(op, payload) || op != 0x1) return "";
        return payload;
    }

private:
    bool ReadExact(void* out, size_t len) {
        char* p = static_cast<char*>(out);
        size_t got = 0;
        while (got < len) {
            const int n = recv(m_sock, p + got, static_cast<int>(len - got), 0);
            if (n <= 0) return false;
            got += static_cast<size_t>(n);
        }
        return true;
    }

    int m_sock{-1};
};

std::string Handshake(uint16_t port, const std::vector<std::string>& extra_headers,
                      const std::string& host = "") {
    std::string r = "GET / HTTP/1.1\r\n";
    r += "Host: " + (host.empty() ? "127.0.0.1:" + std::to_string(port) : host) + "\r\n";
    r += "Upgrade: websocket\r\nConnection: Upgrade\r\n";
    r += "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    for (const auto& h : extra_headers) r += h + "\r\n";
    r += "\r\n";
    return r;
}

std::atomic<uint16_t> g_next_port{19460};

// A started CRPCServer with the WebSocket transport, authenticating `user`.
struct LiveWs {
    std::unique_ptr<CRPCServer> server;
    uint16_t ws_port{0};
    std::string perms_path;

    LiveWs(const std::string& user, const std::string& pass, const std::vector<std::string>& origins = {}) {
        BOOST_REQUIRE(RPCAuth::InitializeAuth(user, pass));   // also clears the auth cache
        for (int attempt = 0; attempt < 20 && !server; ++attempt) {
            const uint16_t rpc = g_next_port.fetch_add(2);
            const uint16_t ws = static_cast<uint16_t>(rpc + 1);
            auto s = std::make_unique<CRPCServer>(rpc);
            perms_path = (std::filesystem::temp_directory_path() /
                          ("dil_ws_perms_" + std::to_string(rpc) + ".json")).string();
            BOOST_REQUIRE(s->InitializePermissions(perms_path, user, pass));
            s->SetSessionAuthCredentials(user, pass);
            BOOST_REQUIRE(s->InitializeWebSocket(ws, origins));
            if (s->Start() && s->GetWebSocketServer() && s->GetWebSocketServer()->IsRunning()) {
                server = std::move(s);
                ws_port = ws;
            } else {
                s->Stop();
            }
        }
        BOOST_REQUIRE_MESSAGE(server, "no free loopback port pair for the WebSocket server");
    }
    ~LiveWs() {
        if (server) server->Stop();
        std::error_code ec;
        std::filesystem::remove(perms_path, ec);
    }

    // Open a connection with `extra_headers` in the handshake; return the
    // handshake response. The connection stays open in `c`.
    std::string Open(WsClient& c, const std::vector<std::string>& extra_headers, const std::string& host = "") {
        BOOST_REQUIRE(c.Connect(ws_port));
        BOOST_REQUIRE(c.SendRaw(Handshake(ws_port, extra_headers, host)));
        return c.ReadHandshakeResponse();
    }
};

bool Upgraded(const std::string& resp) { return resp.rfind("HTTP/1.1 101", 0) == 0; }
bool Status(const std::string& resp, int code) {
    return resp.rfind("HTTP/1.1 " + std::to_string(code) + " ", 0) == 0;
}

// The decoded error object of a reply; an EMPTY object when the reply
// carries no error object (a result, or no reply at all).
json ErrorOf(const std::string& reply) {
    const json j = json::parse(reply, nullptr, false);
    if (!j.is_discarded() && j.is_object() && j.contains("error") && j["error"].is_object()) return j["error"];
    return json::object();
}

// True when `reply` is a JSON-RPC response carrying a result (not an error,
// and not an absent reply).
bool HasResult(const std::string& reply) {
    const json j = json::parse(reply, nullptr, false);
    return !j.is_discarded() && j.is_object() && j.contains("result") && !j.contains("error");
}

// A seam session. The message path checks the user's CURRENT role in the
// permission store, so `user` is the store's user.
CWebSocketServer::ClientSession Session(const std::string& ip, uint32_t perms, const std::string& user) {
    CWebSocketServer::ClientSession s;
    s.client_ip = ip;
    s.username = user;
    s.permissions = perms;
    return s;
}

// A client that starts a handshake and then sends one more byte every
// `interval`, never finishing it, for at most `limit` (so a test against a
// server with no deadline still ends). Runs on its own thread.
class Trickler {
public:
    Trickler(uint16_t port, std::chrono::milliseconds interval, std::chrono::seconds limit) {
        BOOST_REQUIRE(m_client.Connect(port));
        BOOST_REQUIRE(m_client.SendRaw("GET / HTTP/1.1\r\nX-Pad: "));
        m_thread = std::thread([this, interval, limit] {
            const auto until = std::chrono::steady_clock::now() + limit;
            while (!m_stop && std::chrono::steady_clock::now() < until) {
                std::this_thread::sleep_for(interval);
                if (m_stop || !m_client.SendRaw("a")) break;
                ++m_sent;
            }
        });
    }
    ~Trickler() { Finish(); }
    void Finish() {
        m_stop = true;
        if (m_thread.joinable()) m_thread.join();
        m_client.Close();
    }
    int Sent() const { return m_sent; }

private:
    WsClient m_client;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<int> m_sent{0};
};

// The first frame the server sends back must be a close frame carrying
// `status`, and no text reply may come before it.
void CheckClosedWith(WsClient& c, uint16_t status, const std::string& label) {
    int op = 0;
    std::string payload;
    const bool got = c.ReadFrame(op, payload);
    BOOST_CHECK_MESSAGE(got && op == 0x8, label << ": expected a close frame first; got="
                                                << got << " opcode=" << op << " payload=" << Printable(payload));
    if (got && op == 0x8) {
        const uint16_t sent = payload.size() >= 2
            ? static_cast<uint16_t>((static_cast<uint8_t>(payload[0]) << 8) | static_cast<uint8_t>(payload[1]))
            : 0;
        BOOST_CHECK_MESSAGE(sent == status, label << ": close status " << sent << ", expected " << status);
    }
}

std::chrono::milliseconds Since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(rpc_websocket_tests)

BOOST_AUTO_TEST_CASE(websocket_server_creation) {
    CWebSocketServer server(8333);
    BOOST_CHECK(!server.IsRunning());
    BOOST_CHECK_EQUAL(server.GetConnectionCount(), 0u);
}

BOOST_AUTO_TEST_CASE(websocket_broadcast) {
    CWebSocketServer server(8333);
    BOOST_CHECK_EQUAL(server.BroadcastMessage("test message", true), 0u);
}

// ---------------------------------------------------------------------------
// The handshake parser.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(handshake_parser_is_strict) {
    CWebSocketServer::HandshakeRequest r;
    const std::string good = Handshake(1234, {"Origin: https://a.example", "ORIGIN: https://b.example"});
    BOOST_REQUIRE(CWebSocketServer::ParseHandshakeRequest(good, r));
    BOOST_CHECK_EQUAL(r.method, "GET");
    BOOST_CHECK_EQUAL(r.target, "/");
    BOOST_CHECK_EQUAL(r.Values("sec-websocket-key").size(), 1u);
    // Names are case-insensitive and repeats are kept, in order.
    BOOST_REQUIRE_EQUAL(r.Values("origin").size(), 2u);
    BOOST_CHECK_EQUAL(r.Values("origin")[1], "https://b.example");

    BOOST_CHECK(!CWebSocketServer::ParseHandshakeRequest(good + "x", r));                    // trailing bytes
    BOOST_CHECK(!CWebSocketServer::ParseHandshakeRequest("GET / HTTP/1.1\nHost: a\n\n", r));  // bare LF
    std::string nul = good;
    nul.insert(nul.find("Upgrade"), std::string("X-A: b\0c\r\n", 10));
    BOOST_CHECK(!CWebSocketServer::ParseHandshakeRequest(nul, r));                           // NUL in a line
    std::string fold = good;
    fold.insert(fold.find("Upgrade"), " folded\r\n");
    BOOST_CHECK(!CWebSocketServer::ParseHandshakeRequest(fold, r));                          // obs-fold
    BOOST_CHECK(!CWebSocketServer::ParseHandshakeRequest("GET /\r\nHost: a\r\n\r\n", r));    // 2-part request line
}

BOOST_AUTO_TEST_CASE(origin_normalization) {
    std::string o;
    BOOST_CHECK(CRPCServer::NormalizeWebSocketOrigin(" HTTPS://Dash.Example:8443/ ", o));
    BOOST_CHECK_EQUAL(o, "https://dash.example:8443");
    for (const char* bad : {"null", "*", "dash.example", "https://", "https://a/b", "https://u@a",
                            "https://a b", "://a", "1http://a"}) {
        BOOST_CHECK_MESSAGE(!CRPCServer::NormalizeWebSocketOrigin(bad, o), "accepted '" << bad << "'");
    }
}

// A transport with no handshake policy installed refuses every handshake.
BOOST_AUTO_TEST_CASE(transport_without_policy_refuses_every_handshake) {
    std::unique_ptr<CWebSocketServer> server;
    uint16_t port = 0;
    for (int attempt = 0; attempt < 20 && !server; ++attempt) {
        port = g_next_port.fetch_add(2);
        auto s = std::make_unique<CWebSocketServer>(port);
        if (s->Start()) server = std::move(s);
    }
    BOOST_REQUIRE(server);
    {
        WsClient c;
        BOOST_REQUIRE(c.Connect(port));
        BOOST_REQUIRE(c.SendRaw(Handshake(port, {"Authorization: " + Basic("a", "b")})));
        const std::string resp = c.ReadHandshakeResponse();
        BOOST_CHECK_MESSAGE(Status(resp, 403), "no policy must mean no upgrade: " << Printable(resp));
    }
    server->Stop();
}

// ---------------------------------------------------------------------------
// Credentials, over the real transport.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(unauthenticated_handshake_is_refused) {
    LiveWs live("wsuser", "ws-pass-1");
    WsClient c;
    const std::string resp = live.Open(c, {});
    BOOST_CHECK_MESSAGE(Status(resp, 401), "no Authorization must be a 401: " << Printable(resp));
    BOOST_CHECK_MESSAGE(resp.find("WWW-Authenticate") == std::string::npos,
                        "no Basic challenge (a browser would cache the credential): " << Printable(resp));
}

BOOST_AUTO_TEST_CASE(wrong_credentials_are_refused) {
    LiveWs live("wsuser", "ws-pass-1");
    {
        WsClient c;
        const std::string resp = live.Open(c, {"Authorization: " + Basic("wsuser", "wrong")});
        BOOST_CHECK_MESSAGE(Status(resp, 401), "wrong password: " << Printable(resp));
    }
    {
        WsClient c;
        const std::string resp = live.Open(c, {"Authorization: " + Basic("wsuser", "ws-pass-1"),
                                               "Authorization: " + Basic("wsuser", "ws-pass-1")});
        BOOST_CHECK_MESSAGE(Status(resp, 401), "two Authorization headers: " << Printable(resp));
    }
    {
        WsClient c;
        const std::string resp = live.Open(c, {"Authorization: " + Basic("__token__", "not-a-token")});
        BOOST_CHECK_MESSAGE(Status(resp, 401), "invalid session token: " << Printable(resp));
    }
}

BOOST_AUTO_TEST_CASE(permitted_method_works_with_credentials) {
    LiveWs live("wsuser", "ws-pass-1");
    WsClient c;
    // Header names are case-insensitive: a lower-case "authorization" works.
    const std::string resp = live.Open(c, {"authorization: " + Basic("wsuser", "ws-pass-1")});
    BOOST_REQUIRE_MESSAGE(Upgraded(resp), "good credentials must upgrade: " << Printable(resp));
    const std::string reply = c.Call("help", 7);
    const json j = json::parse(reply, nullptr, false);
    BOOST_REQUIRE_MESSAGE(!j.is_discarded() && j.is_object() && j.contains("result") && !j.contains("error"),
                          "help must return a result: " << Printable(reply));
    BOOST_CHECK_EQUAL(j["id"].get<int>(), 7);
}

BOOST_AUTO_TEST_CASE(denied_method_is_denied) {
    // The published default credential authenticates with the least-privileged
    // role (C-15): no wallet reads.
    LiveWs live("rpc", "rpc");
    WsClient c;
    BOOST_REQUIRE(Upgraded(live.Open(c, {"Authorization: " + Basic("rpc", "rpc")})));
    const json denied = ErrorOf(c.Call("getbalance", 1));
    BOOST_CHECK_MESSAGE(denied.value("error_code", std::string()) == "RPC-PERMISSION-DENIED" &&
                            denied.value("message", std::string()) ==
                                "Insufficient permissions for method 'getbalance'",
                        "getbalance must be refused by the permission check: " << denied.dump());
    // A permitted method gets past the check (and fails only for lack of a chain).
    const std::string allowed_reply = c.Call("getblockcount", 2);
    BOOST_REQUIRE_MESSAGE(!allowed_reply.empty(), "getblockcount got no reply");
    const json allowed = ErrorOf(allowed_reply);
    BOOST_CHECK_MESSAGE(allowed.value("error_code", std::string()) != "RPC-PERMISSION-DENIED",
                        "getblockcount must pass the permission check: " << allowed.dump());
}

BOOST_AUTO_TEST_CASE(session_token_is_revalidated_on_every_message) {
    LiveWs live("wsuser", "ws-pass-1");
    const std::string token = live.server->MintSessionTokenForTest();
    BOOST_REQUIRE(!token.empty());
    WsClient c;
    BOOST_REQUIRE_MESSAGE(Upgraded(live.Open(c, {"Authorization: " + Basic("__token__", token)})),
                          "a valid session token must upgrade, as it authenticates HTTP");
    BOOST_REQUIRE_MESSAGE(HasResult(c.Call("help", 1)), "the first message runs");
    live.server->ExpireSessionTokensForTest();
    const json expired = ErrorOf(c.Call("help", 2));
    BOOST_CHECK_MESSAGE(expired.value("error_code", std::string()) == "RPC-AUTH-EXPIRED",
                        "an expired token must stop the next message: " << expired.dump());
    // The server CLOSES: a close frame, then the end of the stream -- both
    // well inside the client's own 10 s receive timeout, so a server that
    // merely stops answering cannot pass for one that closed.
    const auto t0 = std::chrono::steady_clock::now();
    int op = 0;
    std::string payload;
    const bool got = c.ReadFrame(op, payload);
    BOOST_CHECK_MESSAGE(got && op == 0x8, "a close frame must follow the expiry reply (got=" << got
                                                                                         << " opcode=" << op << ")");
    const bool more = c.ReadFrame(op, payload);
    const auto waited = Since(t0);
    BOOST_CHECK_MESSAGE(!more && waited < std::chrono::seconds(5),
                        "the stream must end after the close frame, not time out (more=" << more << ", "
                                                                                    << waited.count() << " ms)");
}

// ---------------------------------------------------------------------------
// Origin and Host.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(cross_origin_browser_handshake_is_refused) {
    LiveWs live("wsuser", "ws-pass-1", {"https://Dash.Example"});
    const std::string auth = "Authorization: " + Basic("wsuser", "ws-pass-1");
    struct Case {
        const char* label;
        std::vector<std::string> headers;
        bool upgrade;
    };
    const std::string self = "http://127.0.0.1:" + std::to_string(live.ws_port);
    const std::vector<Case> cases = {
        {"foreign Origin", {auth, "Origin: https://evil.example"}, false},
        {"foreign legacy Sec-WebSocket-Origin", {auth, "Sec-WebSocket-Origin: https://evil.example"}, false},
        {"Origin null", {auth, "Origin: null"}, false},
        {"repeated Origin (both allowed)", {auth, "Origin: https://dash.example", "Origin: " + self}, false},
        {"the RPC port's own origin", {auth, "Origin: http://127.0.0.1:" + std::to_string(live.ws_port - 1)}, false},
        {"allowlisted Origin", {auth, "Origin: https://dash.example"}, true},
        {"this listener's own origin", {auth, "Origin: " + self}, true},
        {"no Origin (not a browser)", {auth}, true},
    };
    for (const auto& k : cases) {
        WsClient c;
        const std::string resp = live.Open(c, k.headers);
        if (k.upgrade) {
            BOOST_CHECK_MESSAGE(Upgraded(resp), k.label << ": must upgrade: " << Printable(resp));
        } else {
            BOOST_CHECK_MESSAGE(Status(resp, 403), k.label << ": must be refused: " << Printable(resp));
        }
    }
    // Origin is checked BEFORE credentials: a foreign page learns nothing about them.
    WsClient c;
    const std::string resp = live.Open(c, {"Origin: https://evil.example"});
    BOOST_CHECK_MESSAGE(Status(resp, 403), "a foreign Origin without credentials: " << Printable(resp));
}

BOOST_AUTO_TEST_CASE(foreign_host_header_is_refused) {
    LiveWs live("wsuser", "ws-pass-1");
    WsClient c;
    const std::string resp = live.Open(c, {"Authorization: " + Basic("wsuser", "ws-pass-1")},
                                       "rebind.evil.example:" + std::to_string(live.ws_port));
    BOOST_CHECK_MESSAGE(Status(resp, 403), "a DNS-rebinding Host must be refused: " << Printable(resp));
}

// Two Host headers -- an allowed one and a rebinding one, in either order --
// are refused, not resolved to one of them (HostValidator's Duplicate).
BOOST_AUTO_TEST_CASE(duplicate_host_header_is_refused) {
    LiveWs live("wsuser", "ws-pass-1");
    const std::string auth = "Authorization: " + Basic("wsuser", "ws-pass-1");
    const std::string good = "Host: 127.0.0.1:" + std::to_string(live.ws_port);
    const std::string evil = "Host: rebind.evil.example:" + std::to_string(live.ws_port);
    for (const auto& second : {good, evil}) {
        WsClient c;
        // Handshake() writes the first Host header (the allowed one).
        const std::string resp = live.Open(c, {auth, second});
        BOOST_CHECK_MESSAGE(Status(resp, 403), "a repeated Host header must be refused (" << second
                                                                                          << "): " << Printable(resp));
    }
}

// ---------------------------------------------------------------------------
// Rate limits. Loopback is exempt from the shared limiter and the listener
// binds only 127.0.0.1, so these drive the same gates through the seams with a
// non-loopback client IP (TEST-NET-3 addresses).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(rate_limit_applies_per_message) {
    CRPCServer srv(0);
    const std::string perms_path =
        (std::filesystem::temp_directory_path() / "dil_ws_rate_perms.json").string();
    BOOST_REQUIRE(srv.InitializePermissions(perms_path, "u", "p"));
    const uint32_t admin = static_cast<uint32_t>(RPCPermission::ROLE_ADMIN);
    const json help = {{"jsonrpc", "2.0"}, {"method", "help"}, {"params", json::array()}, {"id", 1}};

    // Per-IP bucket (capacity 10): 25 quick messages must hit it.
    {
        const auto s = Session("203.0.113.11", admin, "u");
        int per_ip = 0;
        for (int i = 0; i < 25; ++i) {
            bool close_after = false;
            const json e = ErrorOf(srv.HandleWebSocketRPCMessageForTest(s, help.dump(), close_after));
            if (e.value("message", std::string()) == "Rate limit exceeded. Please slow down your requests.") ++per_ip;
        }
        BOOST_CHECK_MESSAGE(per_ip > 0, "the per-IP limit never applied to WebSocket messages");
    }
    // Per-method bucket: walletpassphrase allows a burst of 5.
    {
        const auto s = Session("203.0.113.12", admin, "u");
        const json wp = {{"jsonrpc", "2.0"}, {"method", "walletpassphrase"}, {"params", json::array()}, {"id", 1}};
        int per_method = 0;
        for (int i = 0; i < 6; ++i) {
            bool close_after = false;
            const json e = ErrorOf(srv.HandleWebSocketRPCMessageForTest(s, wp.dump(), close_after));
            if (e.value("message", std::string()).rfind("Rate limit exceeded for method 'walletpassphrase'", 0) == 0) {
                ++per_method;
            }
        }
        BOOST_CHECK_MESSAGE(per_method == 1,
                            "the 6th walletpassphrase must hit the method limit (hits: " << per_method << ")");
    }
    std::error_code ec;
    std::filesystem::remove(perms_path, ec);
}

BOOST_AUTO_TEST_CASE(handshake_lockout_and_rate_limit_apply) {
    LiveWs live("wsuser", "ws-pass-1");
    const uint16_t port = live.ws_port;
    // Lockout: 5 failed handshakes from one IP lock it out.
    {
        const std::string bad = Handshake(port, {"Authorization: " + Basic("wsuser", "wrong")});
        int locked = 0;
        for (int i = 0; i < 7; ++i) {
            CWebSocketServer::ClientSession s;
            std::string reject;
            if (!live.server->CheckWebSocketHandshakeForTest(bad, "203.0.113.21", s, reject) &&
                reject.find("Too many failed authentication attempts") != std::string::npos) {
                ++locked;
            }
        }
        BOOST_CHECK_MESSAGE(locked > 0, "repeated failed handshakes never locked the IP out");
    }
    // Per-IP rate limit: a burst of good handshakes exceeds the bucket.
    {
        const std::string good = Handshake(port, {"Authorization: " + Basic("wsuser", "ws-pass-1")});
        int limited = 0;
        int accepted = 0;
        for (int i = 0; i < 14; ++i) {
            CWebSocketServer::ClientSession s;
            std::string reject;
            if (live.server->CheckWebSocketHandshakeForTest(good, "203.0.113.22", s, reject)) {
                ++accepted;
            } else if (reject.find("Rate limit exceeded") != std::string::npos) {
                ++limited;
            }
        }
        BOOST_CHECK_MESSAGE(accepted > 0 && limited > 0,
                            "burst of handshakes: accepted " << accepted << ", rate-limited " << limited);
    }
}

// ---------------------------------------------------------------------------
// Frames.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(oversized_frame_closes_the_connection_not_the_node) {
    LiveWs live("wsuser", "ws-pass-1");
    const std::string auth = "Authorization: " + Basic("wsuser", "ws-pass-1");
    {
        WsClient c;
        BOOST_REQUIRE(Upgraded(live.Open(c, {auth})));
        BOOST_REQUIRE(c.SendFrameHeaderOnly(CWebSocketServer::MAX_FRAME_PAYLOAD + 1));
        // A close frame, status 1009 (message too big).
        CheckClosedWith(c, CWebSocketServer::CLOSE_MESSAGE_TOO_BIG, "frame over MAX_FRAME_PAYLOAD");
    }
    // The listener is still serving.
    WsClient c;
    BOOST_REQUIRE_MESSAGE(Upgraded(live.Open(c, {auth})), "the listener must survive an oversized frame");
    BOOST_CHECK(HasResult(c.Call("help", 3)));
}

// ---------------------------------------------------------------------------
// Handshake bounds. The listener serves one client at a time, so a client
// that never finishes its handshake must not hold it.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(oversized_handshake_is_refused) {
    LiveWs live("wsuser", "ws-pass-1");
    WsClient c;
    BOOST_REQUIRE(c.Connect(live.ws_port, 20));
    // One byte over the bound and no terminating blank line. The server reads
    // exactly MAX_HANDSHAKE_BYTES, answers 431, and discards the rest before
    // it closes (unread input would turn its close into a reset that can eat
    // the 431).
    std::string big = "GET / HTTP/1.1\r\nX-Filler: ";
    big.append(CWebSocketServer::MAX_HANDSHAKE_BYTES + 1 - big.size(), 'a');
    BOOST_REQUIRE(c.SendRaw(big));
    const std::string resp = c.ReadHandshakeResponse();
    BOOST_CHECK_MESSAGE(Status(resp, 431), "a handshake over MAX_HANDSHAKE_BYTES must be refused: " << Printable(resp));
}

// After the deadline the listener does the same work here as in the trickled
// case below (drain the dropped socket for up to 1 s, then next's cold
// credential check), so a TSan build gets the same slack after the deadline.
// Measured: 11.33-11.35 s without a sanitizer and 12.85 s under ASan locally
// (the 20 s bound is unchanged for both); 14.46-14.78 s under TSan locally, and
// the trickled case, which waits for the same work, measured 15.27-15.85 s on
// the CI TSan leg. That leaves the TSan handshake about 1.9x headroom against
// 20 s, and CI runners have differed 2x in that handshake's cost between runs.
BOOST_AUTO_TEST_CASE(stalled_handshake_is_dropped_after_the_timeout) {
#if DIL_WS_TEST_UNDER_TSAN
    constexpr std::chrono::seconds kBound{CWebSocketServer::HANDSHAKE_DEADLINE + std::chrono::seconds(15)};
#else
    constexpr std::chrono::seconds kBound{20};
#endif
    LiveWs live("wsuser", "ws-pass-1");
    const auto t0 = std::chrono::steady_clock::now();
    bool served = false;
    {
        WsClient stalled;
        BOOST_REQUIRE(stalled.Connect(live.ws_port));
        BOOST_REQUIRE(stalled.SendRaw("GET / HTTP/1.1\r\n"));   // and nothing more
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        WsClient next;
        BOOST_REQUIRE(next.Connect(live.ws_port, 25));
        BOOST_REQUIRE(next.SendRaw(Handshake(live.ws_port, {"Authorization: " + Basic("wsuser", "ws-pass-1")})));
        served = Upgraded(next.ReadHandshakeResponse());
    }
    const auto waited = Since(t0);
    const std::chrono::milliseconds bound{kBound};
    BOOST_TEST_MESSAGE("stalled handshake: next served after " << waited.count() << " ms (bound "
                       << bound.count() << " ms)");
    BOOST_CHECK_MESSAGE(served, "the next client was not served while a handshake stalled (waited "
                                    << waited.count() << " ms)");
    BOOST_CHECK_MESSAGE(waited < kBound, "the stalled handshake held the listener for " << waited.count() << " ms");
}

// The handshake bound is a DEADLINE, not a per-read inactivity timeout: a
// client that keeps sending one byte a second never lets a per-read timer
// expire, and used to hold the listener for as long as it kept going.
//
// The slack on top of the deadline covers what the listener does AFTER it
// drops the trickle and before `next` is answered: ReleaseConnection drains
// the dropped socket for up to 1 s, then next's handshake runs its credential
// check, two PBKDF2-HMAC-SHA3 derivations (100,000 iterations) on a cold cache.
// Under a sanitizer that check is slow enough to cross (TSan) or crowd (ASan,
// UBSan) the 5 s slack, so the slack is scaled for sanitizer builds ONLY; the
// build-and-test legs keep 5 s. Measured with a client-side probe on 17b16ec7
// and on this change (the drop is the FIN the trickling client receives;
// 6 TSan runs, 3 without a sanitizer):
//                           drop of the trickle   cold handshake   next served
//   g++ -O2, no sanitizer     10.007-10.020 s         0.34 s       11.34-11.38 s
//   clang -O0 + TSan          10.006-10.017 s      3.46-4.60 s     14.37-15.47 s
// The CI TSan leg failed the 5 s slack at 15.32 s and 15.85 s, and served
// `next` at 15.27 s once scaled. The deadline held to within 20 ms every time;
// the overrun is the sanitizer's cost of the handshake that follows it. The
// slack is about 2.5x the worst post-deadline time measured on each leg:
//   TSan       15 s   (worst 5.85 s, CI)
//   ASan/UBSan 10 s   (worst 3.97 s: the CI ASan leg served `next` at 13.97 s,
//                      1.03 s inside the 5 s slack; 12.89 s locally)
// A listener with no deadline still fails under every slack: it keeps reading
// the trickle (40 s), so `next` is not served before its own 30 s receive
// timeout.
BOOST_AUTO_TEST_CASE(trickled_handshake_is_dropped_at_the_deadline) {
#if DIL_WS_TEST_UNDER_TSAN
    constexpr std::chrono::seconds kAfterDeadline{15};
#elif DIL_WS_TEST_UNDER_ASAN_OR_UBSAN
    constexpr std::chrono::seconds kAfterDeadline{10};
#else
    constexpr std::chrono::seconds kAfterDeadline{5};
#endif
    LiveWs live("wsuser", "ws-pass-1");
    const auto t0 = std::chrono::steady_clock::now();
    Trickler trickle(live.ws_port, std::chrono::milliseconds(1000), std::chrono::seconds(40));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    WsClient next;
    BOOST_REQUIRE(next.Connect(live.ws_port, 30));
    BOOST_REQUIRE(next.SendRaw(Handshake(live.ws_port, {"Authorization: " + Basic("wsuser", "ws-pass-1")})));
    const bool served = Upgraded(next.ReadHandshakeResponse());
    const auto waited = Since(t0);
    const int trickled = trickle.Sent();
    trickle.Finish();
    const auto bound = std::chrono::duration_cast<std::chrono::milliseconds>(
        CWebSocketServer::HANDSHAKE_DEADLINE + kAfterDeadline);
    BOOST_TEST_MESSAGE("trickled handshake: next served after " << waited.count() << " ms (bound "
                       << bound.count() << " ms, " << trickled << " bytes trickled)");
    BOOST_CHECK_MESSAGE(served, "the next client was not served while a handshake trickled (waited "
                                    << waited.count() << " ms, " << trickled << " bytes trickled)");
    BOOST_CHECK_MESSAGE(waited < CWebSocketServer::HANDSHAKE_DEADLINE + kAfterDeadline,
                        "a trickled handshake held the listener for " << waited.count() << " ms");
}

// Stop() interrupts a handshake in progress: the handshaking socket is
// tracked from the moment it is accepted, and every read re-checks whether
// the server is stopping.
BOOST_AUTO_TEST_CASE(stop_returns_while_a_handshake_trickles) {
    LiveWs live("wsuser", "ws-pass-1");
    Trickler trickle(live.ws_port, std::chrono::milliseconds(500), std::chrono::seconds(40));
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));   // the trickle is in progress
    const auto t0 = std::chrono::steady_clock::now();
    live.server->Stop();
    const auto took = Since(t0);
    const int trickled = trickle.Sent();
    trickle.Finish();
    BOOST_CHECK_MESSAGE(trickled > 0, "precondition: the trickle was in progress");
    BOOST_CHECK_MESSAGE(took < std::chrono::seconds(3),
                        "Stop() took " << took.count() << " ms while a handshake trickled");
}

// Stop() interrupts an idle, authenticated client too (a blocked read on its
// socket).
BOOST_AUTO_TEST_CASE(stop_returns_while_a_client_is_idle) {
    LiveWs live("wsuser", "ws-pass-1");
    WsClient c;
    BOOST_REQUIRE(Upgraded(live.Open(c, {"Authorization: " + Basic("wsuser", "ws-pass-1")})));
    BOOST_REQUIRE(HasResult(c.Call("help", 1)));
    std::this_thread::sleep_for(std::chrono::milliseconds(300));   // now idle, server reading
    // Stop() on its own thread: if it does not return, closing the client is
    // what unblocks it, so the arm fails instead of hanging the suite.
    std::atomic<bool> returned{false};
    const auto t0 = std::chrono::steady_clock::now();
    std::thread stopper([&] { live.server->Stop(); returned = true; });
    while (!returned && Since(t0) < std::chrono::seconds(10)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    const auto took = Since(t0);
    const bool in_time = returned.load();
    c.Close();
    stopper.join();
    BOOST_CHECK_MESSAGE(in_time && took < std::chrono::seconds(3),
                        "Stop() with an idle client: returned=" << in_time << " after " << took.count() << " ms");
}

// MAX_HANDSHAKE_BYTES bounds the COMPLETED block. A complete, valid,
// authenticated handshake of 9,113 bytes is refused; one of exactly
// MAX_HANDSHAKE_BYTES is accepted.
BOOST_AUTO_TEST_CASE(handshake_cap_applies_to_the_completed_block) {
    LiveWs live("wsuser", "ws-pass-1");
    const std::string auth = "Authorization: " + Basic("wsuser", "ws-pass-1");
    auto padded = [&](size_t total) {
        const std::string base = Handshake(live.ws_port, {auth, "X-Filler: "});
        // Handshake() ends "X-Filler: \r\n\r\n"; pad the filler value.
        std::string r = base.substr(0, base.size() - 4);
        r.append(total - base.size(), 'a');
        r += "\r\n\r\n";
        BOOST_REQUIRE_EQUAL(r.size(), total);
        return r;
    };
    {
        WsClient c;
        BOOST_REQUIRE(c.Connect(live.ws_port, 20));
        BOOST_REQUIRE(c.SendRaw(padded(9113)));
        const std::string resp = c.ReadHandshakeResponse();
        BOOST_CHECK_MESSAGE(Status(resp, 431), "a complete 9113-byte handshake must be refused: " << Printable(resp));
    }
    {
        WsClient c;
        BOOST_REQUIRE(c.Connect(live.ws_port, 20));
        BOOST_REQUIRE(c.SendRaw(padded(CWebSocketServer::MAX_HANDSHAKE_BYTES)));
        const std::string resp = c.ReadHandshakeResponse();
        BOOST_CHECK_MESSAGE(Upgraded(resp), "a handshake of exactly MAX_HANDSHAKE_BYTES must be accepted: "
                                                << Printable(resp));
    }
}

// An opening handshake must BE a WebSocket upgrade (RFC 6455 section 4.1),
// whatever its credentials: checked before the upgrade is granted.
BOOST_AUTO_TEST_CASE(upgrade_request_must_be_a_websocket_upgrade) {
    LiveWs live("wsuser", "ws-pass-1");
    const std::string auth = "Authorization: " + Basic("wsuser", "ws-pass-1");
    const std::string host = "Host: 127.0.0.1:" + std::to_string(live.ws_port);
    const std::string key = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==";
    struct Case {
        const char* label;
        std::string request_line;
        std::vector<std::string> headers;
        int status;   // 101 = must upgrade
    };
    const std::string line = "GET / HTTP/1.1";
    const std::vector<Case> cases = {
        {"no Upgrade", line, {host, "Connection: Upgrade", key, "Sec-WebSocket-Version: 13", auth}, 400},
        {"Upgrade: h2c", line, {host, "Upgrade: h2c", "Connection: Upgrade", key, "Sec-WebSocket-Version: 13", auth}, 400},
        {"two Upgrade headers", line, {host, "Upgrade: websocket", "Upgrade: websocket", "Connection: Upgrade", key,
                                       "Sec-WebSocket-Version: 13", auth}, 400},
        {"Connection without upgrade", line, {host, "Upgrade: websocket", "Connection: keep-alive", key,
                                              "Sec-WebSocket-Version: 13", auth}, 400},
        {"no Connection", line, {host, "Upgrade: websocket", key, "Sec-WebSocket-Version: 13", auth}, 400},
        {"Sec-WebSocket-Version 8", line, {host, "Upgrade: websocket", "Connection: Upgrade", key,
                                           "Sec-WebSocket-Version: 8", auth}, 426},
        {"no Sec-WebSocket-Version", line, {host, "Upgrade: websocket", "Connection: Upgrade", key, auth}, 426},
        {"two Sec-WebSocket-Version", line, {host, "Upgrade: websocket", "Connection: Upgrade", key,
                                             "Sec-WebSocket-Version: 13", "Sec-WebSocket-Version: 13", auth}, 426},
        {"key of 15 bytes", line, {host, "Upgrade: websocket", "Connection: Upgrade",
                                   "Sec-WebSocket-Key: ZmlmdGVlbiBieXRlcyEh", "Sec-WebSocket-Version: 13", auth}, 400},
        {"key not base64", line, {host, "Upgrade: websocket", "Connection: Upgrade",
                                  "Sec-WebSocket-Key: !!!!!!!!!!!!!!!!!!!!!!==", "Sec-WebSocket-Version: 13", auth}, 400},
        {"HTTP/1.0", "GET / HTTP/1.0", {host, "Upgrade: websocket", "Connection: Upgrade", key,
                                        "Sec-WebSocket-Version: 13", auth}, 400},
        {"browser-style token lists", line, {host, "Upgrade: WebSocket", "Connection: keep-alive, Upgrade", key,
                                             "Sec-WebSocket-Version: 13", auth}, 101},
    };
    for (const auto& k : cases) {
        std::string r = k.request_line + "\r\n";
        for (const auto& h : k.headers) r += h + "\r\n";
        r += "\r\n";
        WsClient c;
        BOOST_REQUIRE(c.Connect(live.ws_port));
        BOOST_REQUIRE(c.SendRaw(r));
        const std::string resp = c.ReadHandshakeResponse();
        BOOST_CHECK_MESSAGE(Status(resp, k.status), k.label << ": expected " << k.status << ", got " << Printable(resp));
        if (k.status == 426) {
            BOOST_CHECK_MESSAGE(resp.find("Sec-WebSocket-Version: 13\r\n") != std::string::npos,
                                k.label << ": a 426 names the version spoken: " << Printable(resp));
        }
    }
}

// F7: two Sec-WebSocket-Key headers are refused, not resolved to the first.
BOOST_AUTO_TEST_CASE(duplicate_sec_websocket_key_is_refused) {
    LiveWs live("wsuser", "ws-pass-1");
    WsClient c;
    const std::string resp = live.Open(c, {"Authorization: " + Basic("wsuser", "ws-pass-1"),
                                           "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA=="});
    BOOST_CHECK_MESSAGE(Status(resp, 400), "two Sec-WebSocket-Key headers: " << Printable(resp));
}

// Frames this server does not implement are refused with a 1002 close, never
// run: a fragment (FIN=0), a continuation, an unmasked client frame, RSV bits,
// an unknown opcode, and a control frame that is fragmented or over 125
// bytes. Each case carries a complete, runnable JSON-RPC request where it can,
// so a server that ran it would answer with a text frame.
BOOST_AUTO_TEST_CASE(malformed_frames_are_closed_with_1002) {
    LiveWs live("wsuser", "ws-pass-1");
    const std::string auth = "Authorization: " + Basic("wsuser", "ws-pass-1");
    const std::string help = json{{"jsonrpc", "2.0"}, {"method", "help"}, {"params", json::array()}, {"id", 9}}.dump();
    struct Case {
        const char* label;
        uint8_t byte0;
        bool masked;
        std::string payload;
    };
    const std::vector<Case> cases = {
        {"text FIN=0", 0x01, true, help},
        {"continuation", 0x80, true, help},
        {"unmasked text", 0x81, false, help},
        {"text with RSV1", 0xC1, true, help},
        {"text with RSV3", 0x91, true, help},
        {"opcode 0x3", 0x83, true, help},
        {"opcode 0xB", 0x8B, true, "x"},
        {"ping of 126 bytes", 0x89, true, std::string(126, 'p')},
        {"ping FIN=0", 0x09, true, "p"},
    };
    for (const auto& k : cases) {
        WsClient c;
        BOOST_REQUIRE_MESSAGE(Upgraded(live.Open(c, {auth})), k.label << ": upgrade");
        BOOST_REQUIRE(c.SendFrameBytes(k.byte0, k.masked, k.payload));
        CheckClosedWith(c, CWebSocketServer::CLOSE_PROTOCOL_ERROR, k.label);
    }
    // The header is judged BEFORE the length: a refused opcode declaring more
    // than MAX_FRAME_PAYLOAD is a 1002 (refused shape), not a 1009 (too big).
    for (const uint8_t byte0 : {uint8_t{0x83}, uint8_t{0x80}}) {
        WsClient c;
        BOOST_REQUIRE(Upgraded(live.Open(c, {auth})));
        std::string f;
        f.push_back(static_cast<char>(byte0));
        f.push_back(static_cast<char>(0x80 | 127));
        const uint64_t declared = CWebSocketServer::MAX_FRAME_PAYLOAD + 1;
        for (int i = 7; i >= 0; --i) f.push_back(static_cast<char>((declared >> (8 * i)) & 0xFF));
        BOOST_REQUIRE(c.SendRaw(f));
        CheckClosedWith(c, CWebSocketServer::CLOSE_PROTOCOL_ERROR,
                        byte0 == 0x83 ? "opcode 0x3 declaring over the cap" : "continuation declaring over the cap");
    }
    // Well-formed control frames still work: a ping gets its pong, an
    // unsolicited pong is ignored, and requests still run.
    WsClient c;
    BOOST_REQUIRE(Upgraded(live.Open(c, {auth})));
    BOOST_REQUIRE(c.SendFrameBytes(0x89, true, "ping-body"));
    int op = 0;
    std::string payload;
    BOOST_CHECK(c.ReadFrame(op, payload) && op == 0xA && payload == "ping-body");
    BOOST_REQUIRE(c.SendFrameBytes(0x8A, true, "unsolicited"));
    BOOST_CHECK(HasResult(c.Call("help", 10)));
}

// Once a frame has started, the rest of it must arrive within FRAME_DEADLINE:
// a client that sends a frame header and stops is dropped, and the listener
// (which serves one client at a time) serves the next client.
BOOST_AUTO_TEST_CASE(frame_stalled_part_way_is_dropped_at_the_frame_deadline) {
    LiveWs live("wsuser", "ws-pass-1");
    const std::string auth = "Authorization: " + Basic("wsuser", "ws-pass-1");
    WsClient c;
    BOOST_REQUIRE(c.Connect(live.ws_port, 60));
    BOOST_REQUIRE(c.SendRaw(Handshake(live.ws_port, {auth})));
    BOOST_REQUIRE(Upgraded(c.ReadHandshakeResponse()));
    const auto t0 = std::chrono::steady_clock::now();
    // A masked text frame header declaring 10 payload bytes; nothing more.
    BOOST_REQUIRE(c.SendRaw(std::string("\x81\x8A", 2)));
    int op = 0;
    std::string payload;
    while (c.ReadFrame(op, payload) && op != 0x8) {
    }
    const auto waited = Since(t0);
    BOOST_CHECK_MESSAGE(waited >= CWebSocketServer::FRAME_DEADLINE - std::chrono::seconds(1),
                        "dropped too early: " << waited.count() << " ms");
    BOOST_CHECK_MESSAGE(waited < CWebSocketServer::FRAME_DEADLINE + std::chrono::seconds(8),
                        "a frame stalled part way held the connection for " << waited.count() << " ms");
    c.Close();
    WsClient next;
    BOOST_REQUIRE_MESSAGE(Upgraded(live.Open(next, {auth})), "the next client must be served");
    BOOST_CHECK(HasResult(next.Call("help", 2)));
}

// Permissions are checked per message against the user's CURRENT role, as
// HTTP does: a role change applies to the next message on an open connection.
BOOST_AUTO_TEST_CASE(role_change_applies_to_the_next_message) {
    LiveWs live("wsuser", "ws-pass-1");
    WsClient c;
    BOOST_REQUIRE(Upgraded(live.Open(c, {"Authorization: " + Basic("wsuser", "ws-pass-1")})));
    const json before = ErrorOf(c.Call("getbalance", 1));
    BOOST_REQUIRE_MESSAGE(!c.Call("getblockcount", 2).empty(), "the connection answers");
    BOOST_CHECK_MESSAGE(before.value("error_code", std::string()) != "RPC-PERMISSION-DENIED",
                        "precondition: the admin user may call getbalance: " << before.dump());
    // Demote the user in the live store while the connection stays open (a
    // user name equal to its password is a default-shaped credential, which
    // the store holds with the least-privileged role, C-15).
    BOOST_REQUIRE(live.server->PermissionsForTest()->InitializeLegacyMode("wsuser", "wsuser"));
    const json after = ErrorOf(c.Call("getbalance", 3));
    BOOST_CHECK_MESSAGE(after.value("error_code", std::string()) == "RPC-PERMISSION-DENIED",
                        "after the demotion, getbalance on the SAME connection must be refused: " << after.dump());
    const json still = ErrorOf(c.Call("getblockcount", 4));
    BOOST_CHECK_MESSAGE(still.value("error_code", std::string()) != "RPC-PERMISSION-DENIED",
                        "the demoted role still reads the chain: " << still.dump());
}

BOOST_AUTO_TEST_SUITE_END()
