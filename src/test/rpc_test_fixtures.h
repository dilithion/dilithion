// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Shared fixtures for the RPC test suites: the loopback listener (LiveServer,
// HttpPost) and a funded wallet fixture (FundedFixture). Moved out of
// rpc_envelope_tests.cpp so that rpc_amount_tests.cpp drives the same
// listener and the same funded wallet. Nothing here opens a wallet file.

#ifndef DILITHION_TEST_RPC_TEST_FIXTURES_H
#define DILITHION_TEST_RPC_TEST_FIXTURES_H

#include <boost/test/unit_test.hpp>

#include <rpc/server.h>
#include <rpc/auth.h>
#include <consensus/chain.h>
#include <core/chainparams.h>
#include <net/sock.h>
#include <node/mempool.h>
#include <node/utxo_set.h>
#include <wallet/crypter.h>
#include <wallet/wallet.h>
#include <uint256.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
    #include <winsock2.h>
    #include <windows.h>
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <unistd.h>
    #include <arpa/inet.h>
    #define closesocket close
#endif

namespace rpc_test {

// ---------------------------------------------------------------------------
// Real HTTP transport
// ---------------------------------------------------------------------------

struct WinsockOnce {
    WinsockOnce() {
#ifdef _WIN32
        WSADATA w;
        WSAStartup(MAKEWORD(2, 2), &w);
#endif
    }
};

inline std::atomic<uint16_t> g_next_port{18760};

// POST `body` verbatim to the JSON-RPC endpoint; return the HTTP body.
inline std::string HttpPost(uint16_t port, const std::string& body) {
    static WinsockOnce winsock;
    (void)winsock;
    struct sockaddr_storage ss;
    socklen_t ss_len;
    if (!CSock::FillSockAddr("127.0.0.1", port, ss, ss_len)) return "<no sockaddr>";
    int sock = static_cast<int>(socket(ss.ss_family, SOCK_STREAM, 0));
    if (sock < 0) return "<no socket>";
    if (connect(sock, reinterpret_cast<struct sockaddr*>(&ss), ss_len) < 0) {
        closesocket(sock);
        return "<no connect>";
    }
    std::ostringstream req;
    req << "POST / HTTP/1.1\r\n"
        << "Host: localhost\r\n"
        << "Content-Type: application/json\r\n"
        << "X-Dilithion-RPC: 1\r\n"
        << "Authorization: Basic dGVzdHVzZXI6dGVzdHBhc3M=\r\n"   // testuser:testpass
        << "Content-Length: " << body.size() << "\r\n\r\n"
        << body;
    const std::string r = req.str();
    send(sock, r.data(), static_cast<int>(r.size()), 0);
    std::string response;
    char buf[8192];
    for (;;) {
        int n = recv(sock, buf, sizeof(buf), 0);
        if (n <= 0) break;
        response.append(buf, buf + n);
    }
    closesocket(sock);
    const size_t end = response.find("\r\n\r\n");
    return end == std::string::npos ? response : response.substr(end + 4);
}

// A started CRPCServer on a loopback port, with auth + permissions installed
// the way tx_index_integration_tests does it. `extra` registers components.
struct LiveServer {
    std::string perms_path;
    std::unique_ptr<CRPCServer> server;
    uint16_t port{0};

    template <typename F>
    explicit LiveServer(const std::string& tag, F extra) {
        BOOST_REQUIRE(RPCAuth::InitializeAuth("testuser", "testpass"));
        for (int attempt = 0; attempt < 20 && !server; ++attempt) {
            const uint16_t p = g_next_port.fetch_add(1);
            auto s = std::make_unique<CRPCServer>(p);
            extra(*s);
            perms_path = (std::filesystem::temp_directory_path() /
                          ("dil_envelope_perms_" + tag + "_" + std::to_string(p) + "_" +
                           std::to_string(static_cast<long long>(
                               std::chrono::steady_clock::now().time_since_epoch().count())) +
                           ".json")).string();
            BOOST_REQUIRE(s->InitializePermissions(perms_path, "testuser", "testpass"));
            if (s->Start()) {
                server = std::move(s);
                port = p;
            }
        }
        BOOST_REQUIRE_MESSAGE(server, "no free loopback port for the envelope server");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    LiveServer() : LiveServer("plain", [](CRPCServer&) {}) {}
    ~LiveServer() {
        if (server) server->Stop();
        std::error_code ec;
        std::filesystem::remove(perms_path, ec);
    }
    std::string Post(const std::string& body) const { return HttpPost(port, body); }
};

// A wallet holding `coins` outputs of `coin_value` ions each, an UTXO set that
// carries the same outputs, an empty mempool and an empty chain state (height
// -1, so every coin is deep enough), and a CRPCServer with all four
// registered. Mainnet's chain parameters are installed for the fixture's life
// because signing reads them. The UTXO database lives in a temp directory
// that is removed on destruction; no wallet file is written.
struct FundedFixture {
    struct ParamsGuard {
        Dilithion::ChainParams* saved = Dilithion::g_chainParams;
        Dilithion::ChainParams params = Dilithion::ChainParams::Mainnet();
        ParamsGuard() { Dilithion::g_chainParams = &params; }
        ~ParamsGuard() { Dilithion::g_chainParams = saved; }
    } params_guard;

    std::string utxo_dir;
    CUTXOSet utxo;
    CWallet wallet;
    CTxMemPool mempool;
    CChainState chainstate;
    CRPCServer srv{0};

    explicit FundedFixture(const std::string& tag, uint8_t coins = 2,
                           CAmount coin_value = 5 * 100000000LL) {
        utxo_dir = (std::filesystem::temp_directory_path() /
                    ("dil_fixture_" + tag + "_" + std::to_string(static_cast<long long>(
                         std::chrono::steady_clock::now().time_since_epoch().count())))).string();
        std::error_code ec;
        std::filesystem::remove_all(utxo_dir, ec);
        BOOST_REQUIRE(utxo.Open(utxo_dir, true));
        BOOST_REQUIRE(wallet.GenerateNewKey());
        const CDilithiumAddress own = wallet.GetNewAddress();
        const std::vector<uint8_t> script = WalletCrypto::CreateScriptPubKey(wallet.GetPubKeyHash());
        for (uint8_t i = 0; i < coins; ++i) {
            uint256 txid;
            txid.data[0] = 0xC0;
            txid.data[1] = i;
            BOOST_REQUIRE(wallet.AddTxOut(txid, 0, coin_value, own, 1));
            BOOST_REQUIRE(utxo.AddUTXO(COutPoint(txid, 0), CTxOut(coin_value, script), 1, false));
        }
        utxo.Flush();
        Register(srv);
    }
    ~FundedFixture() {
        std::error_code ec;
        std::filesystem::remove_all(utxo_dir, ec);
    }
    FundedFixture(const FundedFixture&) = delete;
    FundedFixture& operator=(const FundedFixture&) = delete;

    void Register(CRPCServer& s) {
        s.RegisterWallet(&wallet);
        s.RegisterUTXOSet(&utxo);
        s.RegisterChainState(&chainstate);
        s.RegisterMempool(&mempool);
    }
};

} // namespace rpc_test

#endif // DILITHION_TEST_RPC_TEST_FIXTURES_H
