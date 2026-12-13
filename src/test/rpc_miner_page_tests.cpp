// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// The miner dashboard (GET /miner) carries a session token, and a session token
// stands for the node's configured RPC credential. The wallet page (GET /wallet)
// refuses to issue one unless three conditions hold; the miner page must follow
// the same rule. These cases drive the REAL request handler of a started
// CRPCServer over a loopback socket (bound to 127.0.0.1 only) and read what the
// caller actually receives.
//
// "Public API" is switched on AFTER Start(), so the listener stays on loopback
// while the handler sees the same flag a --public-api node has.

#include <boost/test/unit_test.hpp>

#include <core/chainparams.h>
#include <net/sock.h>
#include <rpc/auth.h>
#include <rpc/server.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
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


namespace {
struct WinsockOnce {
    WinsockOnce() {
#ifdef _WIN32
        WSADATA w;
        WSAStartup(MAKEWORD(2, 2), &w);
#endif
    }
};


std::atomic<uint16_t> g_next_miner_page_port{21740};

// GET `path` on 127.0.0.1:port with the given Host header; whole response.
std::string HttpGet(uint16_t port, const std::string& path, const std::string& host) {
    static WinsockOnce winsock;
    (void)winsock;
    int sock = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
    if (sock < 0) return "";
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
    const std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
    std::string response;
    if (send(sock, req.data(), static_cast<int>(req.size()), 0) == static_cast<int>(req.size())) {
        char buf[16384];
        for (;;) {
            const int n = recv(sock, buf, sizeof(buf), 0);
            if (n <= 0) break;
            response.append(buf, static_cast<size_t>(n));
        }
    }
    closesocket(sock);
    return response;
}

std::string TokenSlot(const std::string& response) {
    const std::string open = "name=\"dilithion-rpc-token\" content=\"";
    const size_t b = response.find(open);
    if (b == std::string::npos) return "<no slot>";
    const size_t s = b + open.size();
    const size_t e = response.find('"', s);
    return e == std::string::npos ? "<unterminated>" : response.substr(s, e - s);
}

// A started server on loopback with session credentials configured.
struct PageServer {
    std::filesystem::path dir;
    std::unique_ptr<CRPCServer> server;
    uint16_t port{0};
    // GET /wallet reads the chain identity from the global chain parameters.
    Dilithion::ChainParams* saved_params{Dilithion::g_chainParams};
    std::unique_ptr<Dilithion::ChainParams> params{
        std::make_unique<Dilithion::ChainParams>(Dilithion::ChainParams::Mainnet())};

    // `allow_host`, when not empty, is added to the Host allowlist before Start()
    // (as --rpcallowhost does), so a request naming it passes the general Host check.
    explicit PageServer(const std::string& allow_host = "") {
        dir = std::filesystem::temp_directory_path() /
              ("dil_miner_page_" + std::to_string(static_cast<long long>(
                                       std::chrono::steady_clock::now().time_since_epoch().count())));
        std::filesystem::create_directories(dir);
        Dilithion::g_chainParams = params.get();
        BOOST_REQUIRE(RPCAuth::InitializeAuth("rpc", "rpc"));
        for (int attempt = 0; attempt < 20 && !server; ++attempt) {
            const uint16_t p = g_next_miner_page_port.fetch_add(1);
            auto s = std::make_unique<CRPCServer>(p);
            BOOST_REQUIRE(s->InitializePermissions((dir / ("perms_" + std::to_string(p) + ".json")).string(),
                                                   "rpc", "rpc"));
            s->SetSessionAuthCredentials("rpc", "rpc");
            if (!allow_host.empty()) s->AddRpcAllowHost(allow_host);
            if (s->Start()) {
                server = std::move(s);
                port = p;
            } else {
                s->Stop();
            }
        }
        BOOST_REQUIRE_MESSAGE(server, "no free loopback port for the page server");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ~PageServer() {
        if (server) server->Stop();
        Dilithion::g_chainParams = saved_params;
        server.reset();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string LoopbackHost() const { return "127.0.0.1:" + std::to_string(port); }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(rpc_miner_page_tests)

// Control: the page is served, with a token, to a loopback peer on a loopback
// Host of a node that is not public-API.
BOOST_AUTO_TEST_CASE(loopback_peer_and_host_get_the_page_with_a_token) {
    PageServer ps;
    const std::string r = HttpGet(ps.port, "/miner", ps.LoopbackHost());
    BOOST_REQUIRE_MESSAGE(r.rfind("HTTP/1.1 200", 0) == 0, "expected 200, got: " << r.substr(0, 80));
    const std::string slot = TokenSlot(r);
    BOOST_CHECK_MESSAGE(!slot.empty() && slot != "<no slot>" &&
                        slot != "__DILITHION_RPC_SESSION_TOKEN__",
                        "token slot should hold a token, holds: " << slot);
}

// The served page loads nothing from a third-party host. The page does contain
// one absolute URL, "http://${RPC_HOST}:${RPC_PORT}/" (a JavaScript template built
// from the page's own host, used as text), so the check is on resource-loading
// constructs, not on the absence of "http://": no `https://` anywhere, every
// `http://` is that own-host template, no <link>, <img>, <iframe>, @import or
// CSS url(), no <script> with a src attribute, and no fetch( whose argument
// window names an absolute URL.
BOOST_AUTO_TEST_CASE(served_miner_page_names_no_third_party_host) {
    PageServer ps;
    const std::string r = HttpGet(ps.port, "/miner", ps.LoopbackHost());
    BOOST_REQUIRE_MESSAGE(r.rfind("HTTP/1.1 200", 0) == 0, "expected 200, got: " << r.substr(0, 80));
    const size_t body = r.find("\r\n\r\n");
    BOOST_REQUIRE(body != std::string::npos);
    const std::string page = r.substr(body + 4);

    BOOST_CHECK_MESSAGE(page.find("https://") == std::string::npos, "the miner page names an https:// URL");
    for (size_t p = page.find("http://"); p != std::string::npos; p = page.find("http://", p + 1)) {
        BOOST_CHECK_MESSAGE(page.compare(p, 7 + 11, "http://${RPC_HOST}") == 0,
                            "absolute http:// URL that is not the page's own host: " << page.substr(p, 60));
    }
    for (const char* needle : {"<link", "<img", "<iframe", "@import", "url(", "@font-face"}) {
        BOOST_CHECK_MESSAGE(page.find(needle) == std::string::npos,
                            "the miner page contains a resource-loading construct: " << needle);
    }
    for (size_t p = page.find("<script"); p != std::string::npos; p = page.find("<script", p + 1)) {
        const size_t gt = page.find('>', p);
        const std::string tag = page.substr(p, gt == std::string::npos ? std::string::npos : gt - p);
        BOOST_CHECK_MESSAGE(tag.find("src") == std::string::npos, "script with a src attribute: " << tag);
    }
    for (size_t p = page.find("fetch("); p != std::string::npos; p = page.find("fetch(", p + 1)) {
        const std::string window = page.substr(p, 160);
        BOOST_CHECK_MESSAGE(window.find("http:") == std::string::npos && window.find("https:") == std::string::npos &&
                                window.find("'//") == std::string::npos && window.find("\"//") == std::string::npos,
                            "fetch( names an absolute URL: " << window);
    }
}

// A public-API node refuses the page and hands out no token.
BOOST_AUTO_TEST_CASE(public_api_node_refuses_the_miner_page) {
    PageServer ps;
    ps.server->SetPublicAPI(true);
    const std::string r = HttpGet(ps.port, "/miner", ps.LoopbackHost());
    BOOST_CHECK_MESSAGE(r.rfind("HTTP/1.1 403", 0) == 0, "expected 403, got: " << r.substr(0, 80));
    BOOST_CHECK_MESSAGE(r.find("dilithion-rpc-token") == std::string::npos,
                        "a refusal must not contain the token slot");
    BOOST_CHECK_MESSAGE(r.find("miner dashboard") != std::string::npos,
                        "the refusal should name the miner dashboard");
}

// A Host header that is not a loopback name is refused with no token. The Host
// is on the operator allowlist (--rpcallowhost), so the request PASSES the general
// Host check and reaches CheckTokenPageGate for the miner page; the refusal below
// is the page gate's own ("loopback only"), not the allowlist's 403. (With an
// unlisted Host the allowlist answers first and the page gate is never reached.)
BOOST_AUTO_TEST_CASE(non_loopback_host_is_refused_the_miner_page) {
    PageServer ps("example.com");
    const std::string r = HttpGet(ps.port, "/miner", "example.com:" + std::to_string(ps.port));
    BOOST_CHECK_MESSAGE(r.rfind("HTTP/1.1 403", 0) == 0, "expected 403, got: " << r.substr(0, 80));
    BOOST_CHECK_MESSAGE(r.find("dilithion-rpc-token") == std::string::npos,
                        "a refusal must not contain the token slot");
    BOOST_CHECK_MESSAGE(r.find("miner dashboard") != std::string::npos &&
                            r.find("loopback only") != std::string::npos,
                        "the refusal should be the page gate's (names the miner dashboard, loopback only): "
                            << r);
    BOOST_CHECK_MESSAGE(r.find("DNS-rebinding") == std::string::npos,
                        "the allowlist answered, so the page gate was not reached: " << r);
}

// The peer check on the PRODUCTION handler. The listener only accepts loopback
// connections, so every socket test above arrives from 127.0.0.1. The seam
// (SetPeerIPOverrideForTest) feeds HandleClient the address string it would have
// read from the socket, so the real request path -- Host check, page branch,
// CheckTokenPageGate, TokenPageRefusal, the response -- runs with a non-loopback
// peer. Public-API is off, so the refusal can only be the peer rule.
BOOST_AUTO_TEST_CASE(non_loopback_socket_peer_is_refused_both_token_pages) {
    PageServer ps;
    for (const char* peer : {"203.0.113.5", "::ffff:203.0.113.5", "2001:db8::1"}) {
        ps.server->SetPeerIPOverrideForTest(peer);
        for (const char* path : {"/miner", "/wallet"}) {
            const std::string r = HttpGet(ps.port, path, ps.LoopbackHost());
            BOOST_CHECK_MESSAGE(r.rfind("HTTP/1.1 403", 0) == 0,
                                path << " from " << peer << ": expected 403, got: " << r.substr(0, 80));
            BOOST_CHECK_MESSAGE(r.find("dilithion-rpc-token") == std::string::npos,
                                path << " from " << peer << ": a refusal must not contain the token slot");
            BOOST_CHECK_MESSAGE(r.find("served to loopback connections only") != std::string::npos,
                                path << " from " << peer << ": expected the peer rule's refusal: " << r);
        }
    }
    // Control: the same path with an IPv4-mapped LOOPBACK peer is served.
    ps.server->SetPeerIPOverrideForTest("::ffff:127.0.0.1");
    const std::string ok = HttpGet(ps.port, "/miner", ps.LoopbackHost());
    BOOST_CHECK_MESSAGE(ok.rfind("HTTP/1.1 200", 0) == 0, "mapped loopback peer: " << ok.substr(0, 80));
    ps.server->SetPeerIPOverrideForTest("");
}

// Two tokens minted by the one place that mints them differ, and each is 32
// random bytes as 64 lower-case hex characters (a fixed or short token would
// not).
BOOST_AUTO_TEST_CASE(minted_tokens_differ_and_have_the_expected_length) {
    PageServer ps;
    const std::string a = ps.server->MintSessionTokenForTest();
    const std::string b = ps.server->MintSessionTokenForTest();
    BOOST_CHECK_EQUAL(a.size(), 64u);
    BOOST_CHECK_EQUAL(b.size(), 64u);
    BOOST_CHECK(a != b);
    BOOST_CHECK(a.find_first_not_of("0123456789abcdef") == std::string::npos);

    // And the pages: two loads of /miner carry two different tokens of that shape.
    const std::string t1 = TokenSlot(HttpGet(ps.port, "/miner", ps.LoopbackHost()));
    const std::string t2 = TokenSlot(HttpGet(ps.port, "/miner", ps.LoopbackHost()));
    BOOST_CHECK_EQUAL(t1.size(), 64u);
    BOOST_CHECK_EQUAL(t2.size(), 64u);
    BOOST_CHECK(t1 != t2);
}

// The wallet page's refusal on a public-API node is byte-for-byte what it was.
BOOST_AUTO_TEST_CASE(wallet_page_refusal_on_a_public_api_node_is_unchanged) {
    PageServer ps;
    ps.server->SetPublicAPI(true);
    const std::string r = HttpGet(ps.port, "/wallet", ps.LoopbackHost());
    const std::string body =
        "{\"error\":\"Forbidden: the wallet UI is disabled on a public-API node. "
        "SSH-tunnel to a loopback RPC to use the wallet.\",\"code\":-32600}";
    const std::string expected =
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: " +
        std::to_string(body.size()) +
        "\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\r\n" + body;
    BOOST_CHECK_EQUAL(r, expected);
}


// The headers of a response, lower-cased names -> values.
static std::string HeaderValue(const std::string& response, const std::string& name) {
    const size_t end = response.find("\r\n\r\n");
    const std::string head = response.substr(0, end == std::string::npos ? response.size() : end);
    const std::string needle = "\r\n" + name + ": ";
    const size_t b = head.find(needle);
    if (b == std::string::npos) return "<absent>";
    const size_t s = b + needle.size();
    const size_t e = head.find("\r\n", s);
    return head.substr(s, e == std::string::npos ? std::string::npos : e - s);
}

// The page holds a session token, so it carries the wallet page's protective
// headers: framing, content sniffing, referrer, caching and a content policy.
BOOST_AUTO_TEST_CASE(miner_page_carries_the_protective_headers) {
    PageServer ps;
    const std::string r = HttpGet(ps.port, "/miner", ps.LoopbackHost());
    BOOST_REQUIRE_MESSAGE(r.rfind("HTTP/1.1 200", 0) == 0, "expected 200, got: " << r.substr(0, 80));
    BOOST_CHECK_EQUAL(HeaderValue(r, "X-Frame-Options"), "DENY");
    BOOST_CHECK_EQUAL(HeaderValue(r, "X-Content-Type-Options"), "nosniff");
    BOOST_CHECK_EQUAL(HeaderValue(r, "Referrer-Policy"), "no-referrer");
    BOOST_CHECK_EQUAL(HeaderValue(r, "Cache-Control"), "no-store, no-cache, must-revalidate");
    BOOST_CHECK_EQUAL(HeaderValue(r, "Pragma"), "no-cache");
    BOOST_CHECK_EQUAL(HeaderValue(r, "Content-Security-Policy"),
                      "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; "
                      "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                      "frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
}

// The wallet page's header block, byte for byte (the response is served to a
// loopback peer on a loopback Host of a node that is not public-API).
BOOST_AUTO_TEST_CASE(wallet_page_headers_are_unchanged) {
    PageServer ps;
    const std::string r = HttpGet(ps.port, "/wallet", ps.LoopbackHost());
    BOOST_REQUIRE_MESSAGE(r.rfind("HTTP/1.1 200", 0) == 0, "expected 200, got: " << r.substr(0, 80));
    const size_t end = r.find("\r\n\r\n");
    BOOST_REQUIRE(end != std::string::npos);
    const std::string head = r.substr(0, end + 4);
    const std::string lenLine = "Content-Length: ";
    const size_t lb = head.find(lenLine);
    BOOST_REQUIRE(lb != std::string::npos);
    const size_t le = head.find("\r\n", lb);
    const std::string expected =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n" +
        head.substr(lb, le - lb) +
        "\r\nConnection: close\r\n"
        "Cache-Control: no-store, no-cache, must-revalidate\r\n"
        "Pragma: no-cache\r\n"
        "X-Frame-Options: DENY\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Content-Security-Policy: default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n";
    BOOST_CHECK_EQUAL(head, expected);
}

BOOST_AUTO_TEST_SUITE_END()
