// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// MIKATTEST-CLIENT-IP-NOT-SET-ON-BATCH-OR-WS.
//
// getmikattestation decides on the CALLER's address: the datacenter/VPN
// refusal and the per-/24 daily limit both read it. The caller is the
// connection that carried the request, on every dispatch path the RPC server
// has -- a single HTTP request, one element of an HTTP batch, and a WebSocket
// message. Each arm below drives one path with a caller whose address a fake
// ASN database classifies, and checks the decision AND the address the reply
// says it judged.
//
// The server here is configured as a DilV seed: an attestation key, an ASN
// database, and the published least-privilege identity (rpc:rpc, which holds
// readMining and so may call getmikattestation). Nothing is written outside a
// temp directory and no node is started.

#include <boost/test/unit_test.hpp>

#include <3rdparty/json.hpp>
#include <attestation/seed_attestation.h>
#include <core/chainparams.h>
#include <net/asn_database.h>
#include <net/sock.h>
#include <rpc/auth.h>
#include <rpc/permissions.h>
#include <rpc/server.h>
#include <rpc/websocket.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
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

// The residential and datacenter addresses the fake ASN database knows.
// TEST-NET-2 (198.51.100.0/24) is residential, TEST-NET-3 (203.0.113.0/24) is
// a datacenter. 127.0.0.1 is residential unless a case says otherwise, and
// 127.0.0.2 is a datacenter: a second loopback source address lets the
// end-to-end arms reach the server from a datacenter address over a real
// socket.
constexpr uint32_t kResidentialAsn = 64500;
constexpr uint32_t kDatacenterAsn = 64501;
const char* const kResidentialIP = "198.51.100.9";
const char* const kDatacenterIP = "203.0.113.7";

std::atomic<uint16_t> g_next_port{21460};

// Open a TCP connection to 127.0.0.1:port FROM `source_ip` (a loopback
// address). `bound` is false when this host cannot bind that source address.
int ConnectFrom(const char* source_ip, uint16_t port, bool& bound) {
    static WinsockOnce winsock;
    (void)winsock;
    bound = false;
    int sock = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
    if (sock < 0) return -1;
    struct sockaddr_in src {};
    src.sin_family = AF_INET;
    src.sin_port = 0;
    src.sin_addr.s_addr = inet_addr(source_ip);
    if (bind(sock, reinterpret_cast<struct sockaddr*>(&src), sizeof(src)) != 0) {
        closesocket(sock);
        return -1;
    }
    bound = true;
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
        return -1;
    }
    return sock;
}

bool SendAll(int sock, const std::string& bytes) {
    size_t off = 0;
    while (off < bytes.size()) {
        const int n = send(sock, bytes.data() + off, static_cast<int>(bytes.size() - off), 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

std::string BasicAuth(const std::string& user, const std::string& pass) {
    const std::string creds = user + ":" + pass;
    return "Basic " + RPCAuth::Base64Encode(reinterpret_cast<const uint8_t*>(creds.data()), creds.size());
}

// POST `body` from `source_ip`; return the HTTP body ("" on no response).
std::string HttpPostFrom(const char* source_ip, uint16_t port, const std::string& body, bool& bound) {
    const int sock = ConnectFrom(source_ip, port, bound);
    if (sock < 0) return "";
    std::string req = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                      "X-Dilithion-RPC: 1\r\nAuthorization: " + BasicAuth("rpc", "rpc") + "\r\n" +
                      "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    std::string response;
    if (SendAll(sock, req)) {
        char buf[8192];
        for (;;) {
            const int n = recv(sock, buf, sizeof(buf), 0);
            if (n <= 0) break;
            response.append(buf, static_cast<size_t>(n));
        }
    }
    closesocket(sock);
    const size_t end = response.find("\r\n\r\n");
    return end == std::string::npos ? response : response.substr(end + 4);
}

// One JSON-RPC text message over a WebSocket opened from `source_ip`; return
// the reply text ("" on none).
std::string WsCallFrom(const char* source_ip, uint16_t port, const std::string& message, bool& bound) {
    const int sock = ConnectFrom(source_ip, port, bound);
    if (sock < 0) return "";
    std::string reply;
    const std::string hs = "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(port) +
                           "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                           "Authorization: " + BasicAuth("rpc", "rpc") + "\r\n\r\n";
    auto read_exact = [sock](void* out, size_t len) {
        char* p = static_cast<char*>(out);
        size_t got = 0;
        while (got < len) {
            const int n = recv(sock, p + got, static_cast<int>(len - got), 0);
            if (n <= 0) return false;
            got += static_cast<size_t>(n);
        }
        return true;
    };
    std::string resp;
    if (SendAll(sock, hs)) {
        char c;
        while (resp.find("\r\n\r\n") == std::string::npos && read_exact(&c, 1)) resp.push_back(c);
    }
    if (resp.rfind("HTTP/1.1 101", 0) == 0) {
        // One masked FIN text frame (payload < 64 KiB here).
        std::string f;
        f.push_back(static_cast<char>(0x81));
        const uint8_t mask[4] = {0x21, 0x43, 0x65, 0x07};
        if (message.size() < 126) {
            f.push_back(static_cast<char>(0x80 | message.size()));
        } else {
            f.push_back(static_cast<char>(0x80 | 126));
            f.push_back(static_cast<char>((message.size() >> 8) & 0xFF));
            f.push_back(static_cast<char>(message.size() & 0xFF));
        }
        for (uint8_t m : mask) f.push_back(static_cast<char>(m));
        for (size_t i = 0; i < message.size(); ++i) f.push_back(static_cast<char>(message[i] ^ mask[i % 4]));
        uint8_t h[2];
        if (SendAll(sock, f) && read_exact(h, 2)) {
            uint64_t len = h[1] & 0x7F;
            if (len == 126) {
                uint8_t l[2];
                len = read_exact(l, 2) ? ((static_cast<uint64_t>(l[0]) << 8) | l[1]) : 0;
            } else if (len == 127) {
                uint8_t l[8];
                len = 0;
                if (read_exact(l, 8)) {
                    for (int i = 0; i < 8; ++i) len = (len << 8) | l[i];
                }
            }
            if ((h[0] & 0x0F) == 0x1 && len > 0 && len < (1u << 24)) {
                reply.assign(static_cast<size_t>(len), '\0');
                if (!read_exact(&reply[0], reply.size())) reply.clear();
            }
        }
    } else {
        reply = "<no upgrade: " + resp + ">";
    }
    closesocket(sock);
    return reply;
}

std::string AttestParams() {
    static const std::string mik(DFMP::MIK_PUBKEY_SIZE * 2, 'a');
    static const std::string dna(64, 'b');
    return json{{"mik_pubkey", mik}, {"dna_hash", dna}}.dump();
}

std::string AttestRequest(int id) {
    return json{{"jsonrpc", "2.0"}, {"method", "getmikattestation"},
                {"params", json::parse(AttestParams())}, {"id", id}}.dump();
}

// The decision one reply element carries: the address the server judged
// ("" if the reply is not an attestation), and whether it was refused as a
// datacenter address.
struct Verdict {
    bool attested{false};
    std::string judged_ip;
    bool datacenter_refusal{false};
    std::string raw;
};

Verdict ReadVerdict(const json& element, const std::string& raw) {
    Verdict v;
    v.raw = raw;
    if (element.is_object() && element.contains("result") && element["result"].is_object()) {
        v.attested = element["result"].contains("signature");
        v.judged_ip = element["result"].value("client_ip", std::string());
    }
    if (element.is_object() && element.contains("error") && element["error"].is_object()) {
        const std::string msg = element["error"].value("message", std::string());
        v.datacenter_refusal = msg.find("datacenter/VPN") != std::string::npos;
        const size_t open = msg.find("Your IP (");
        if (open != std::string::npos) {
            const size_t close = msg.find(')', open);
            if (close != std::string::npos) v.judged_ip = msg.substr(open + 9, close - open - 9);
        }
    }
    return v;
}

Verdict SingleVerdict(const std::string& body) {
    const json j = json::parse(body, nullptr, false);
    return ReadVerdict(j.is_discarded() ? json() : j, body);
}

Verdict BatchVerdict(const std::string& body) {
    const json j = json::parse(body, nullptr, false);
    return ReadVerdict((!j.is_discarded() && j.is_array() && j.size() == 1) ? j[0] : json(), body);
}

Verdict ResponseVerdict(const RPCResponse& r) {
    json element = json::object();
    if (!r.result.empty()) element["result"] = json::parse(r.result, nullptr, false);
    if (!r.error.empty()) element["error"] = json::parse(r.error, nullptr, false);
    return ReadVerdict(element, element.dump());
}

void Report(const std::string& label, const Verdict& v) {
    // The signature is elided to its length; an error message to its first sentence.
    std::string shown = v.raw;
    const size_t sig = shown.find("\"signature\":\"");
    if (sig != std::string::npos) {
        const size_t b = sig + 13;
        const size_t e = shown.find('"', b);
        if (e != std::string::npos) shown.replace(b, e - b, "<" + std::to_string(e - b) + " hex>");
    }
    const size_t most = shown.find(". Most VPN");
    if (most != std::string::npos) {
        const size_t e = shown.find('"', most);
        if (e != std::string::npos) shown.replace(most + 1, e - most - 1, " [...]");
    }
    std::cout << "[D10] " << label << ": attested=" << v.attested << " datacenter_refusal="
              << v.datacenter_refusal << " judged_ip=" << (v.judged_ip.empty() ? "-" : v.judged_ip)
              << " reply=" << Printable(shown) << std::endl;
}

// A started CRPCServer configured as a DilV seed, on loopback.
struct SeedServer {
    Dilithion::ChainParams* saved_params{nullptr};
    std::unique_ptr<Dilithion::ChainParams> dilv;
    std::filesystem::path dir;
    Attestation::CSeedAttestationKey key;
    CASNDatabase asn;
    std::unique_ptr<CRPCServer> server;
    uint16_t port{0};
    uint16_t ws_port{0};

    explicit SeedServer(bool loopback_is_datacenter, bool with_websocket = false) {
        saved_params = Dilithion::g_chainParams;
        dilv = std::make_unique<Dilithion::ChainParams>(Dilithion::ChainParams::DilV());
        BOOST_REQUIRE(dilv->attestationDatacenterBan);
        Dilithion::g_chainParams = dilv.get();

        dir = std::filesystem::temp_directory_path() /
              ("dil_client_ip_" + std::to_string(static_cast<long long>(
                                       std::chrono::steady_clock::now().time_since_epoch().count())));
        std::filesystem::create_directories(dir);
        {
            std::ofstream tsv(dir / "ip2asn-v4.tsv");
            tsv << "127.0.0.1\t127.0.0.1\t" << (loopback_is_datacenter ? kDatacenterAsn : kResidentialAsn)
                << "\tZZ\tTEST-LOOPBACK-ONE\n";
            tsv << "127.0.0.2\t127.0.0.2\t" << kDatacenterAsn << "\tZZ\tTEST-DATACENTER-LOOPBACK\n";
            tsv << "198.51.100.0\t198.51.100.255\t" << kResidentialAsn << "\tZZ\tTEST-RESIDENTIAL\n";
            tsv << "203.0.113.0\t203.0.113.255\t" << kDatacenterAsn << "\tZZ\tTEST-DATACENTER\n";
            std::ofstream dc(dir / "datacenter-asns.txt");
            dc << kDatacenterAsn << "\n";
        }
        BOOST_REQUIRE(asn.LoadDatabase((dir / "ip2asn-v4.tsv").string()));
        BOOST_REQUIRE(asn.LoadDatacenterList((dir / "datacenter-asns.txt").string()));
        BOOST_REQUIRE(asn.IsDatacenterIP(kDatacenterIP));
        BOOST_REQUIRE(asn.IsDatacenterIP("127.0.0.2"));
        BOOST_REQUIRE(!asn.IsDatacenterIP(kResidentialIP));
        BOOST_REQUIRE_EQUAL(asn.IsDatacenterIP("127.0.0.1"), loopback_is_datacenter);
        BOOST_REQUIRE(key.Generate());

        // The published least-privilege identity: rpc:rpc authenticates as
        // ROLE_PUBLIC_SERVICE, which holds readMining (C-15).
        BOOST_REQUIRE(RPCAuth::InitializeAuth("rpc", "rpc"));
        for (int attempt = 0; attempt < 20 && !server; ++attempt) {
            const uint16_t p = g_next_port.fetch_add(2);
            auto s = std::make_unique<CRPCServer>(p);
            BOOST_REQUIRE(s->InitializePermissions((dir / ("perms_" + std::to_string(p) + ".json")).string(),
                                                   "rpc", "rpc"));
            s->RegisterSeedAttestation(&key, &asn, /*seedId=*/0);
            s->SetAttestationRateLimit(1000);
            if (with_websocket) BOOST_REQUIRE(s->InitializeWebSocket(static_cast<uint16_t>(p + 1)));
            if (s->Start() && (!with_websocket || (s->GetWebSocketServer() &&
                                                   s->GetWebSocketServer()->IsRunning()))) {
                server = std::move(s);
                port = p;
                ws_port = static_cast<uint16_t>(p + 1);
            } else {
                s->Stop();
            }
        }
        BOOST_REQUIRE_MESSAGE(server, "no free loopback port for the seed server");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ~SeedServer() {
        if (server) server->Stop();
        server.reset();
        Dilithion::g_chainParams = saved_params;
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

uint32_t PublicServicePermissions() {
    return static_cast<uint32_t>(RPCPermission::ROLE_PUBLIC_SERVICE);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(rpc_client_ip_tests)

// Control: the gate itself works. A single HTTP request from a datacenter
// address is refused, and the refusal names that address.
BOOST_AUTO_TEST_CASE(single_request_from_a_datacenter_address_is_refused) {
    SeedServer seed(/*loopback_is_datacenter=*/true);
    bool bound = false;
    const Verdict v = SingleVerdict(HttpPostFrom("127.0.0.1", seed.port, AttestRequest(1), bound));
    Report("single from 127.0.0.1 (datacenter in this case)", v);
    BOOST_REQUIRE(bound);
    BOOST_CHECK_MESSAGE(v.datacenter_refusal && !v.attested, "a datacenter caller must be refused: " << v.raw);
    BOOST_CHECK_EQUAL(v.judged_ip, "127.0.0.1");
}

// @@BATCH-SEAM-BEGIN (needs ExecuteBatchRPCForTest, v4.6.0 base e18dd399+)
// A batch element is judged by the address of the connection that sent the
// batch -- here through the batch dispatcher itself, which HandleClient calls
// with the socket's address (so this arm runs on every platform). A
// residential single request runs first; nothing it leaves behind may decide
// the batch.
BOOST_AUTO_TEST_CASE(batch_element_is_judged_by_its_own_callers_address) {
    SeedServer seed(/*loopback_is_datacenter=*/false);
    bool bound = false;
    const Verdict first = SingleVerdict(HttpPostFrom("127.0.0.1", seed.port, AttestRequest(1), bound));
    Report("single from 127.0.0.1 (residential)", first);
    BOOST_REQUIRE(bound);
    BOOST_REQUIRE_MESSAGE(first.attested && first.judged_ip == "127.0.0.1",
                          "control: a residential caller must be attested as itself: " << first.raw);

    RPCRequest req;
    req.method = "getmikattestation";
    req.params = AttestParams();
    req.id = "2";
    const std::vector<RPCResponse> dc =
        seed.server->ExecuteBatchRPCForTest({req}, kDatacenterIP, "rpc", PublicServicePermissions());
    BOOST_REQUIRE_EQUAL(dc.size(), 1u);
    const Verdict vdc = ResponseVerdict(dc[0]);
    Report(std::string("batch dispatcher, caller ") + kDatacenterIP + " (datacenter)", vdc);
    BOOST_CHECK_MESSAGE(vdc.datacenter_refusal && !vdc.attested,
                        "a batch from a datacenter address must be refused: " << vdc.raw);
    BOOST_CHECK_EQUAL(vdc.judged_ip, kDatacenterIP);

    const std::vector<RPCResponse> res =
        seed.server->ExecuteBatchRPCForTest({req}, kResidentialIP, "rpc", PublicServicePermissions());
    BOOST_REQUIRE_EQUAL(res.size(), 1u);
    const Verdict vres = ResponseVerdict(res[0]);
    Report(std::string("batch dispatcher, caller ") + kResidentialIP + " (residential)", vres);
    BOOST_CHECK_MESSAGE(vres.attested, "a batch from a residential address must be attested: " << vres.raw);
    BOOST_CHECK_EQUAL(vres.judged_ip, kResidentialIP);
}

// @@BATCH-SEAM-END

// @@WS-SEAM-BEGIN (needs the session-taking WebSocket seam, v4.6.0 lane D+)
// A WebSocket message is judged by its session's address (the socket's).
BOOST_AUTO_TEST_CASE(websocket_message_is_judged_by_its_sessions_address) {
    SeedServer seed(/*loopback_is_datacenter=*/false);
    bool bound = false;
    const Verdict first = SingleVerdict(HttpPostFrom("127.0.0.1", seed.port, AttestRequest(1), bound));
    BOOST_REQUIRE(bound);
    BOOST_REQUIRE_MESSAGE(first.attested && first.judged_ip == "127.0.0.1", "control: " << first.raw);

    for (const char* ip : {kDatacenterIP, kResidentialIP}) {
        CWebSocketServer::ClientSession session;
        session.client_ip = ip;
        session.username = "rpc";
        session.permissions = PublicServicePermissions();
        bool close_after = false;
        const Verdict v =
            SingleVerdict(seed.server->HandleWebSocketRPCMessageForTest(session, AttestRequest(3), close_after));
        Report(std::string("websocket message, session ") + ip, v);
        const bool dc = std::string(ip) == kDatacenterIP;
        if (dc) {
            BOOST_CHECK_MESSAGE(v.datacenter_refusal && !v.attested,
                                "a WebSocket message from a datacenter address must be refused: " << v.raw);
        } else {
            BOOST_CHECK_MESSAGE(v.attested, "a residential WebSocket message must be attested: " << v.raw);
        }
        BOOST_CHECK_EQUAL(v.judged_ip, ip);
    }
}
// @@WS-SEAM-END

// End to end over real sockets: the datacenter caller connects from a second
// loopback address. Runs where the host can bind 127.0.0.2 (Windows, Linux);
// the two arms above hold the same property on every platform.
BOOST_AUTO_TEST_CASE(real_socket_callers_are_judged_by_their_own_address) {
    SeedServer seed(/*loopback_is_datacenter=*/false, /*with_websocket=*/true);
    bool bound = false;
    const Verdict single_dc = SingleVerdict(HttpPostFrom("127.0.0.2", seed.port, AttestRequest(1), bound));
    if (!bound) {
        std::cout << "[D10] real-socket arm NOT RUN: this host cannot bind 127.0.0.2" << std::endl;
        BOOST_WARN_MESSAGE(false, "real-socket arm not run: 127.0.0.2 is not bindable on this host");
        return;
    }
    Report("single from 127.0.0.2 (datacenter)", single_dc);
    BOOST_CHECK_MESSAGE(single_dc.datacenter_refusal && !single_dc.attested, "control: " << single_dc.raw);

    const Verdict single_res = SingleVerdict(HttpPostFrom("127.0.0.1", seed.port, AttestRequest(2), bound));
    Report("single from 127.0.0.1 (residential)", single_res);
    BOOST_REQUIRE_MESSAGE(single_res.attested && single_res.judged_ip == "127.0.0.1", "control: " << single_res.raw);

    const Verdict batch_dc =
        BatchVerdict(HttpPostFrom("127.0.0.2", seed.port, "[" + AttestRequest(3) + "]", bound));
    Report("batch from 127.0.0.2 (datacenter), after the residential single", batch_dc);
    BOOST_CHECK_MESSAGE(batch_dc.datacenter_refusal && !batch_dc.attested,
                        "a batch from a datacenter address must be refused: " << batch_dc.raw);
    BOOST_CHECK_EQUAL(batch_dc.judged_ip, "127.0.0.2");

    const Verdict ws_dc = SingleVerdict(WsCallFrom("127.0.0.2", seed.ws_port, AttestRequest(4), bound));
    Report("websocket from 127.0.0.2 (datacenter), after the residential single", ws_dc);
    BOOST_CHECK_MESSAGE(ws_dc.datacenter_refusal && !ws_dc.attested,
                        "a WebSocket message from a datacenter address must be refused: " << ws_dc.raw);
    BOOST_CHECK_EQUAL(ws_dc.judged_ip, "127.0.0.2");
}

BOOST_AUTO_TEST_SUITE_END()
