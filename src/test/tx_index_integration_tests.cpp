// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <boost/test/unit_test.hpp>

#include <index/tx_index.h>

#include <consensus/chain.h>
#include <consensus/validation.h>
#include <leveldb/db.h>
#include <leveldb/options.h>
#include <leveldb/slice.h>
#include <leveldb/status.h>
#include <leveldb/write_batch.h>
#include <net/sock.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/mempool.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <rpc/auth.h>  // CVE-2026-RPC-AUTH: tests must init auth before Start()
#include <rpc/server.h>
#include <uint256.h>
#include <wallet/wallet.h>
#include <3rdparty/json.hpp>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#ifdef _WIN32
    #include <winsock2.h>
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <unistd.h>
    #include <arpa/inet.h>
    #define closesocket close
#endif

extern CChainState g_chainstate;

namespace tx_index_test_hooks {
extern std::atomic<bool>     g_force_findtx_read_failure;
extern std::atomic<uint64_t> g_db_closed_reads;
}

BOOST_AUTO_TEST_SUITE(tx_index_integration_tests)

namespace {

// Per-test unique port allocator. Starts at 18500 to avoid colliding with
// rpc_tests.cpp's 18432-18435 range and any production defaults.
std::atomic<uint16_t> g_port_counter{18500};

// True if 127.0.0.1:port can be bound right now. CRPCServer listens on the
// IPv4 loopback address for the default (non-public) configuration, so probe
// the same address family and interface, with SO_REUSEADDR left off so that a
// port held by another process is reported as busy. The probe socket is
// closed before returning.
bool PortIsFree(uint16_t port) {
#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
#else
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) return false;
#endif
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const bool free_port =
        bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    closesocket(s);
    return free_port;
}

// Hands out ports that are unique within the process and not in use by any
// other program on the host. The search is bounded.
uint16_t NextPort() {
    constexpr int kMaxAttempts = 200;
    for (int i = 0; i < kMaxAttempts; ++i) {
        const uint16_t candidate = g_port_counter.fetch_add(1);
        if (PortIsFree(candidate)) return candidate;
    }
    BOOST_FAIL("NextPort: no free loopback port found after " +
               std::to_string(kMaxAttempts) + " attempts starting below " +
               std::to_string(g_port_counter.load()));
    return 0;
}

// Boost global fixture: WSAStartup/WSACleanup once per process. Tests
// use raw sockets to send HTTP requests; without this the first socket()
// call on Windows fails with WSANOTINITIALISED.
struct WinsockGlobalSetup {
#ifdef _WIN32
    WinsockGlobalSetup() {
        WSADATA wsaData;
        WSAStartup(MAKEWORD(2, 2), &wsaData);
    }
    ~WinsockGlobalSetup() { WSACleanup(); }
#else
    WinsockGlobalSetup() = default;
    ~WinsockGlobalSetup() = default;
#endif
};

// Filesystem helpers (duplicated from tx_index_tests.cpp per LOW-risk
// duplicate-and-adapt convention; refactor would touch frozen file).
std::string MakeTempDir(const std::string& tag) {
    auto base = std::filesystem::temp_directory_path();
    auto path = base / ("tx_index_int_" + tag + "_" +
        std::to_string(static_cast<long long>(
            std::chrono::steady_clock::now().time_since_epoch().count())));
    std::filesystem::create_directories(path);
    return path.string();
}

void CleanupTempDir(const std::string& path) {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
}

class TempDbScope {
public:
    explicit TempDbScope(const std::string& tag) : m_path(MakeTempDir(tag)) {}
    ~TempDbScope() { CleanupTempDir(m_path); }
    const std::string& path() const { return m_path; }
    TempDbScope(const TempDbScope&) = delete;
    TempDbScope& operator=(const TempDbScope&) = delete;
private:
    std::string m_path;
};

void WriteCompactSize(std::vector<uint8_t>& data, uint64_t size) {
    if (size < 253) {
        data.push_back(static_cast<uint8_t>(size));
    } else if (size <= 0xFFFF) {
        data.push_back(253);
        data.push_back(static_cast<uint8_t>(size & 0xFF));
        data.push_back(static_cast<uint8_t>((size >> 8) & 0xFF));
    } else if (size <= 0xFFFFFFFF) {
        data.push_back(254);
        for (int i = 0; i < 4; ++i) {
            data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
        }
    } else {
        data.push_back(255);
        for (int i = 0; i < 8; ++i) {
            data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
        }
    }
}

CTransactionRef MakeUniqueTx(uint8_t seed_a, uint8_t seed_b) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 prev;
    std::memset(prev.data, seed_a, 32);
    std::vector<uint8_t> sig{seed_a, seed_b, 0xAA};
    tx.vin.push_back(CTxIn(prev, seed_b, sig, CTxIn::SEQUENCE_FINAL));
    std::vector<uint8_t> spk{0x76, 0xa9, 0x14, seed_a, seed_b};
    tx.vout.push_back(CTxOut(1000ULL + seed_a, spk));
    return MakeTransactionRef(tx);
}

// Coinbase tx: prevout.hash IsNull() so the RPC JSON emits "coinbase":true.
CTransactionRef MakeCoinbaseTx(uint8_t seed) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 prev; // null
    std::vector<uint8_t> sig{0xCB, seed};
    tx.vin.push_back(CTxIn(prev, 0xFFFFFFFFu, sig, CTxIn::SEQUENCE_FINAL));
    std::vector<uint8_t> spk{0x76, 0xa9, 0x14, seed, 0xCB};
    tx.vout.push_back(CTxOut(5000000000ULL, spk));
    return MakeTransactionRef(tx);
}

CBlock MakeBlock(const std::vector<CTransactionRef>& txs) {
    CBlock block;
    block.nVersion = 1;
    block.nTime = 1700000000;
    block.nBits = 0x1d00ffff;
    block.nNonce = 0;

    std::vector<uint8_t> vtx_data;
    WriteCompactSize(vtx_data, txs.size());
    for (const auto& tx : txs) {
        auto data = tx->Serialize();
        vtx_data.insert(vtx_data.end(), data.begin(), data.end());
    }
    block.vtx = std::move(vtx_data);
    // A real merkle root, so verifytxoutproof's root check (which compares
    // against the block index's header root) can pass for a valid proof.
    // The fixtures below copy it into each CBlockIndex's header.
    CBlockValidator validator;
    block.hashMerkleRoot = validator.BuildMerkleRoot(txs);
    return block;
}

uint256 HashForHeight(int height) {
    uint256 h;
    std::memset(h.data, 0, 32);
    uint32_t height_u = static_cast<uint32_t>(height);
    std::memcpy(h.data, &height_u, 4);
    h.data[31] = 0xCC;
    return h;
}

bool WaitForSync(CTxIndex& idx, std::chrono::milliseconds timeout) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (idx.IsSynced()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return idx.IsSynced();
}

// HTTP-loopback JSON-RPC client. Duplicated from rpc_tests.cpp per the
// contract's LOW-risk duplicate-and-adapt allowance — refactoring the
// other file would expand scope.
std::string SendRPCRequest(uint16_t port, const std::string& method,
                           const std::string& params = "[]",
                           const std::string& id = "1") {
    struct sockaddr_storage ss;
    socklen_t ss_len;
    if (!CSock::FillSockAddr("127.0.0.1", port, ss, ss_len)) {
        return "";
    }

    int sock = static_cast<int>(socket(ss.ss_family, SOCK_STREAM, 0));
    if (sock < 0) return "";
    if (connect(sock, reinterpret_cast<struct sockaddr*>(&ss), ss_len) < 0) {
        closesocket(sock);
        return "";
    }

    std::ostringstream body;
    body << "{\"jsonrpc\":\"2.0\",\"method\":\"" << method
         << "\",\"params\":" << params << ",\"id\":" << id << "}";
    std::string body_str = body.str();

    std::ostringstream req;
    // CVE-2026-RPC-AUTH: tests must now send Basic Auth — base64("testuser:testpass")
    // matches the fixture-installed credentials. Pre-H1 the server silently
    // accepted unauth'd requests; that bug is closed, so the test client also
    // needs to authenticate now.
    req << "POST / HTTP/1.1\r\n"
        << "Host: localhost\r\n"
        << "Content-Type: application/json\r\n"
        << "X-Dilithion-RPC: 1\r\n"
        << "Authorization: Basic dGVzdHVzZXI6dGVzdHBhc3M=\r\n"
        << "Content-Length: " << body_str.size() << "\r\n\r\n"
        << body_str;
    std::string req_str = req.str();
    send(sock, req_str.c_str(), static_cast<int>(req_str.size()), 0);

    // Read until the connection drains (server closes after each response).
    std::string response;
    char buf[8192];
    for (;;) {
        int n = recv(sock, buf, sizeof(buf) - 1, 0);
        if (n <= 0) break;
        response.append(buf, buf + n);
    }
    closesocket(sock);

    size_t header_end = response.find("\r\n\r\n");
    if (header_end == std::string::npos) {
        header_end = response.find("\n\n");
        if (header_end == std::string::npos) return response;
        return response.substr(header_end + 2);
    }
    return response.substr(header_end + 4);
}

// Extract the verbatim "result" field from a JSON-RPC envelope. The fast-path
// and tip-walk both return the same string from the handler; the envelope
// itself is built by a single SerializeResponse, so byte-for-byte equality of
// the inner result is sufficient and load-bearing for SEC-MD-2(a).
std::string ExtractResult(const std::string& envelope) {
    size_t key_pos = envelope.find("\"result\":");
    if (key_pos == std::string::npos) return "";
    size_t value_start = key_pos + 9;
    while (value_start < envelope.size()
           && (envelope[value_start] == ' ' || envelope[value_start] == '\t')) {
        ++value_start;
    }
    if (value_start >= envelope.size()) return "";

    char first = envelope[value_start];
    if (first == '"') {
        // Quoted string. Walk to the next un-escaped quote.
        size_t pos = value_start + 1;
        while (pos < envelope.size()) {
            if (envelope[pos] == '\\') { pos += 2; continue; }
            if (envelope[pos] == '"') {
                return envelope.substr(value_start, pos - value_start + 1);
            }
            ++pos;
        }
        return "";
    }
    if (first == '{' || first == '[') {
        // Brace-balanced extraction. Counts {/} and [/]; ignores characters
        // inside strings.
        int depth = 0;
        bool in_string = false;
        size_t pos = value_start;
        while (pos < envelope.size()) {
            char c = envelope[pos];
            if (in_string) {
                if (c == '\\') { pos += 2; continue; }
                if (c == '"') in_string = false;
            } else {
                if (c == '"') in_string = true;
                else if (c == '{' || c == '[') ++depth;
                else if (c == '}' || c == ']') {
                    --depth;
                    if (depth == 0) {
                        return envelope.substr(value_start, pos - value_start + 1);
                    }
                }
            }
            ++pos;
        }
        return "";
    }
    // Numeric / literal — read until the next , or }.
    size_t pos = value_start;
    while (pos < envelope.size()
           && envelope[pos] != ',' && envelope[pos] != '}' && envelope[pos] != ']') {
        ++pos;
    }
    return envelope.substr(value_start, pos - value_start);
}

// RAII cerr capture. Swaps std::cerr's rdbuf for a stringstream and restores
// on destruction. Test threads use this to capture WARN paranoia logs and
// the N2 abort message.
class CerrCapture {
public:
    CerrCapture() : m_old(std::cerr.rdbuf(m_buf.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(m_old); }
    std::string str() const { return m_buf.str(); }
private:
    std::stringstream m_buf;
    std::streambuf*   m_old;
};

// Fixture: builds a chain of N blocks, persists each block into chain_db,
// installs CBlockIndex entries into g_chainstate, sets the tip. RPC server
// is created on a unique port and registered with mempool/blockchain/
// chainstate. Caller owns g_tx_index lifecycle — fixture intentionally
// does not touch it so each test exercises tx_index nullability explicitly.
struct IntegrationFixture {
    TempDbScope chain_scope;
    TempDbScope idx_scope;
    CBlockchainDB chain_db;
    CTxMemPool mempool;
    std::unique_ptr<CRPCServer> server;
    uint16_t port;

    std::vector<CTransactionRef> per_height_tx;
    std::vector<uint256>         per_height_hash;
    int                          n_blocks{0};

    explicit IntegrationFixture(const std::string& tag)
        : chain_scope(tag + "_chain"), idx_scope(tag + "_idx"),
          port(NextPort()) {
        BOOST_REQUIRE(chain_db.Open(chain_scope.path(), true));
        g_chainstate.Cleanup();
        server = std::make_unique<CRPCServer>(port);
        server->RegisterMempool(&mempool);
        server->RegisterBlockchain(&chain_db);
        server->RegisterChainState(&g_chainstate);
        // CVE-2026-RPC-AUTH: Start() now requires auth + permissions
        // configured (H1 + Cursor's defense-in-depth assert). Before the
        // H1 fix, production silently skipped auth, so tests didn't need
        // to init it. Now they must. Use a fixture-local InitializePermissions
        // to populate m_permissions, and InitializeAuth to flip g_authConfigured.
        std::string perms_file = idx_scope.path() + "/rpc_permissions.json";
        BOOST_REQUIRE(server->InitializePermissions(perms_file, "testuser", "testpass"));
        BOOST_REQUIRE(RPCAuth::InitializeAuth("testuser", "testpass"));
        BOOST_REQUIRE(server->Start());
        // Tiny pause so the listener is accepting before the first request.
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    ~IntegrationFixture() {
        if (server) server->Stop();
        g_tx_index.reset();
        g_chainstate.Cleanup();
    }

    // Build n blocks [0..n-1], each with one coinbase + one regular tx.
    // Coinbase ensures the JSON exercises the "coinbase":true vin branch;
    // the regular tx exercises the prevout-with-scriptSig vin branch.
    void BuildChain(int n) {
        n_blocks = n;
        per_height_tx.clear();
        per_height_hash.clear();
        per_height_tx.reserve(n);
        per_height_hash.reserve(n);

        CBlockIndex* prev_idx = nullptr;
        for (int h = 0; h < n; ++h) {
            uint256 block_hash = HashForHeight(h);
            per_height_hash.push_back(block_hash);

            auto cb = MakeCoinbaseTx(static_cast<uint8_t>(h & 0xFF));
            auto tx = MakeUniqueTx(static_cast<uint8_t>(0x10 + (h & 0x7F)),
                                   static_cast<uint8_t>((h >> 8) & 0xFF));
            // The "interesting" tx that the test queries — always at vtx[1].
            per_height_tx.push_back(tx);

            CBlock block = MakeBlock({cb, tx});
            block.hashPrevBlock = (h == 0) ? uint256() : per_height_hash[h - 1];
            BOOST_REQUIRE(chain_db.WriteBlock(block_hash, block));

            auto pidx = std::make_unique<CBlockIndex>();
            pidx->header.hashMerkleRoot = block.hashMerkleRoot;
            pidx->nHeight = h;
            pidx->phashBlock = block_hash;
            pidx->pprev = prev_idx;
            pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                            CBlockIndex::BLOCK_HAVE_DATA;
            CBlockIndex* raw = pidx.get();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(block_hash, std::move(pidx)));
            if (prev_idx) prev_idx->pnext = raw;
            prev_idx = raw;
        }
        // SetTip, not SetTipForTest -- HYGIENE, consistent with PR #215/#219,
        // NOT a measured race. The fixture's CRPCServer (accept thread, worker
        // pool and CleanupThread) is already running when BuildChain runs, but
        // none of them touches the chain while idle and its workers are
        // parked on m_queueCV with no request in flight, so nothing reads the
        // tip concurrently with this write. MEASURED (CI-faithful TSan build,
        // TSAN_OPTIONS=suppress_equal_addresses=0): 0 reports at this line in
        // 3/3 runs of this suite, before and after the swap. SetTip's
        // invariants hold: every index went through AddBlockIndex, nHeight >= 0,
        // and nothing on the getrawtransaction / gettransaction paths these
        // tests drive reads GetHeight() (which SetTip now keeps current).
        if (prev_idx) g_chainstate.SetTip(prev_idx);
    }
};

// Parameter-packing helpers for SendRPCRequest.
std::string TxidParams(const uint256& txid, bool verbose) {
    std::ostringstream oss;
    oss << "{\"txid\":\"" << txid.GetHex() << "\""
        << ",\"verbose\":" << (verbose ? "true" : "false") << "}";
    return oss.str();
}

std::string TxidParams(const uint256& txid) {
    std::ostringstream oss;
    oss << "{\"txid\":\"" << txid.GetHex() << "\"}";
    return oss.str();
}

// RPCH PR-1: the optional "blockhash" parameter (Core's getrawtransaction
// parameter 3): the lookup then reads that ONE block and nothing else.
std::string TxidParamsAt(const uint256& txid, bool verbose, const uint256& blockhash) {
    std::ostringstream oss;
    oss << "{\"txid\":\"" << txid.GetHex() << "\""
        << ",\"verbose\":" << (verbose ? "true" : "false")
        << ",\"blockhash\":\"" << blockhash.GetHex() << "\"}";
    return oss.str();
}

std::string TxidParamsAt(const uint256& txid, const uint256& blockhash) {
    std::ostringstream oss;
    oss << "{\"txid\":\"" << txid.GetHex() << "\""
        << ",\"blockhash\":\"" << blockhash.GetHex() << "\"}";
    return oss.str();
}

// Numeric field extractor for the RPC JSON (fails the test if the key is
// absent). Shared by tc3 and the active-chain arms below.
int ExtractInt(const std::string& json, const std::string& key) {
    const std::string k = "\"" + key + "\":";
    const size_t at = json.find(k);
    BOOST_REQUIRE_MESSAGE(at != std::string::npos, "missing " << key << " in " << json);
    return std::stoi(json.substr(at + k.size()));
}

size_t CountOccurrences(const std::string& s, const std::string& needle) {
    size_t n = 0;
    for (size_t at = s.find(needle); at != std::string::npos;
         at = s.find(needle, at + needle.size())) {
        ++n;
    }
    return n;
}

} // namespace

BOOST_GLOBAL_FIXTURE(WinsockGlobalSetup);

// TC1 — JSON byte-for-byte parity (folds [TXINDEX-PR5-SEC-MD-2(a)]).
// Pass A: g_tx_index = nullptr forces tip-walk. Pass B: populated index
// forces fast-path. Both passes must produce byte-identical "result"
// fields for getrawtransaction (verbose & non-verbose) and gettransaction.
BOOST_AUTO_TEST_CASE(tc1_json_byte_for_byte_parity) {
    IntegrationFixture fix("tc1");
    constexpr int kN = 12;
    fix.BuildChain(kN);

    g_tx_index.reset();

    // Phase A: caller-supplied block (no index). Capture every
    // (method, txid, verbose) tuple.
    std::vector<std::string> a_get_raw_verb_true(kN);
    std::vector<std::string> a_get_raw_verb_false(kN);
    std::vector<std::string> a_get_tx(kN);
    for (int h = 0; h < kN; ++h) {
        const uint256& txid = fix.per_height_tx[h]->GetHash();
        a_get_raw_verb_true[h]  = ExtractResult(SendRPCRequest(fix.port,
            "getrawtransaction", TxidParamsAt(txid, true, fix.per_height_hash[h])));
        a_get_raw_verb_false[h] = ExtractResult(SendRPCRequest(fix.port,
            "getrawtransaction", TxidParamsAt(txid, false, fix.per_height_hash[h])));
        a_get_tx[h]             = ExtractResult(SendRPCRequest(fix.port,
            "gettransaction",    TxidParamsAt(txid, fix.per_height_hash[h])));
        BOOST_REQUIRE(!a_get_raw_verb_true[h].empty());
        BOOST_REQUIRE(!a_get_raw_verb_false[h].empty());
        BOOST_REQUIRE(!a_get_tx[h].empty());
    }

    // Phase B: fast-path. Same fixture, same tip, same chain — only the
    // index goes from nullptr to populated.
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(g_tx_index->LastIndexedHeight(), kN - 1);

    for (int h = 0; h < kN; ++h) {
        const uint256& txid = fix.per_height_tx[h]->GetHash();
        std::string b_raw_t = ExtractResult(SendRPCRequest(fix.port,
            "getrawtransaction", TxidParams(txid, true)));
        std::string b_raw_f = ExtractResult(SendRPCRequest(fix.port,
            "getrawtransaction", TxidParams(txid, false)));
        std::string b_get   = ExtractResult(SendRPCRequest(fix.port,
            "gettransaction",    TxidParams(txid)));
        BOOST_CHECK_EQUAL(a_get_raw_verb_true[h],  b_raw_t);
        BOOST_CHECK_EQUAL(a_get_raw_verb_false[h], b_raw_f);
        BOOST_CHECK_EQUAL(a_get_tx[h],             b_get);
    }
}

// TC2 — Paranoia mismatch fall-through (folds [TXINDEX-PR5-SEC-MD-2(b)]).
// Forge a 't'-prefix entry for an unknown txid that points into a real
// block at a position whose actual tx hash is different. The fast-path
// will read the indexed block, fail the txs[txPos]->GetHash() == txid
// check, log WARN, increment MismatchCount, and fall through. Querying
// the GENUINE txid then takes the tip-walk and returns valid JSON.
BOOST_AUTO_TEST_CASE(tc2_paranoia_mismatch_is_refused_without_a_scan) {
    IntegrationFixture fix("tc2");
    fix.BuildChain(3);

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    g_tx_index->Stop();

    // Forge: forged_txid -> (block_hash@1, tx_pos=0). The tx at pos=0 in
    // block 1 is the coinbase, whose hash is NOT forged_txid; the inner
    // sanity check txs[txPos]->GetHash() == txid fires, paranoia branch
    // runs and the lookup is refused (there is no scan to fall back to —
    // the load-bearing assertions are the WARN string, MismatchCount delta,
    // and the genuine-txid query below).
    uint256 forged_txid;
    std::memset(forged_txid.data, 0xAB, 32);

    // Drop the index so leveldb releases its lock for direct mutation.
    g_tx_index.reset();
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, fix.idx_scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        std::string key;
        key.push_back('t');
        key.append(reinterpret_cast<const char*>(forged_txid.data), 32);
        char value[40];
        std::memset(value, 0, 40);
        value[0] = 0x01;  // schema
        std::memcpy(&value[1], fix.per_height_hash[1].data, 32);
        uint32_t pos = 0;  // coinbase position in block 1; coinbase hash != forged
        std::memcpy(&value[33], &pos, 4);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(key.data(), key.size()),
                                  leveldb::Slice(value, 40)).ok());
    }

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    const uint64_t pre_mismatch = g_tx_index->MismatchCount();

    // Issue the RPC for the GENUINE txid in block 1 with the forged record
    // staged. The fast-path loads the forged record via FindTx —
    // wait: FindTx is keyed by txid, and the forged record is keyed by
    // forged_txid, not the genuine txid. So the genuine query won't hit
    // the forged record. Instead, query the FORGED txid: FindTx returns
    // (block_hash[1], pos=0); fast-path reads block 1; deserialize gives
    // [coinbase, tx]; coinbase->GetHash() != forged_txid; paranoia fires.
    // After the WARN, the legacy scan won't find the forged txid either,
    // so the call surfaces "not found" — this is the expected JSON-RPC
    // error envelope. The test asserts (a) WARN logged, (b) MismatchCount
    // incremented, NOT that the call succeeds — the response body for a
    // non-existent txid must be an error, not silently-empty success.
    CerrCapture cap;
    std::string envelope = SendRPCRequest(fix.port, "getrawtransaction",
                                          TxidParams(forged_txid, true));
    std::string captured = cap.str();

    BOOST_CHECK_NE(captured.find("[txindex] WARN paranoia mismatch txid="),
                   std::string::npos);
    BOOST_CHECK_EQUAL(g_tx_index->MismatchCount() - pre_mismatch, 1u);
    // The envelope must surface an error, not a synthetic "success" — the
    // fall-through finds nothing and the legacy scan throws "not found".
    BOOST_CHECK_NE(envelope.find("\"error\""), std::string::npos);

    // Sanity: a query for a GENUINE txid (block 1's regular tx) still
    // succeeds end-to-end — the index is otherwise healthy.
    const uint256& genuine = fix.per_height_tx[1]->GetHash();
    std::string genuine_env = SendRPCRequest(fix.port, "getrawtransaction",
                                             TxidParams(genuine, true));
    BOOST_CHECK_NE(genuine_env.find("\"result\""), std::string::npos);

    // PR-7a hardening (PR6-C1): exercise the FALL-THROUGH-SUCCESS path.
    // Forge a record: block_2_genuine_txid -> (block_hash[1], pos=0). The
    // tx at (block_hash[1], pos=0) is block 1's coinbase, whose hash is
    // NOT block_2_genuine_txid — so the paranoia check fires. Fall-through
    // then runs the legacy tip-walk over the real chain, which DOES find
    // block_2_genuine_txid in block 2 → returns the correct JSON.
    //
    // Asserts: (i) WARN logged a 2nd time, (ii) MismatchCount delta == 1
    // for THIS sub-block, (iii) RPC envelope contains "result" with the
    // genuine txid hex (proving fall-through tip-walk found it).
    g_tx_index->Stop();
    const uint256& block2_genuine_txid = fix.per_height_tx[2]->GetHash();
    g_tx_index.reset();
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, fix.idx_scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        std::string key;
        key.push_back('t');
        key.append(reinterpret_cast<const char*>(block2_genuine_txid.data), 32);
        char value[40];
        std::memset(value, 0, 40);
        value[0] = 0x01;
        std::memcpy(&value[1], fix.per_height_hash[1].data, 32);  // WRONG block
        uint32_t pos = 0;  // coinbase position; coinbase hash != block2_genuine_txid
        std::memcpy(&value[33], &pos, 4);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(key.data(), key.size()),
                                  leveldb::Slice(value, 40)).ok());
    }

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    const uint64_t pre_mismatch_b = g_tx_index->MismatchCount();

    CerrCapture cap_b;
    std::string env_b = SendRPCRequest(fix.port, "getrawtransaction",
                                       TxidParams(block2_genuine_txid, true));
    std::string captured_b = cap_b.str();

    BOOST_CHECK_NE(captured_b.find("[txindex] WARN paranoia mismatch txid="),
                   std::string::npos);
    BOOST_CHECK_EQUAL(g_tx_index->MismatchCount() - pre_mismatch_b, 1u);
    // RPCH PR-1: there is no scan to fall through to any more. The mismatch
    // is refused, the error tells the operator what to do, and the same
    // lookup through the caller-supplied block still answers.
    BOOST_CHECK_EQUAL(env_b.find("\"result\""), std::string::npos);
    BOOST_CHECK_NE(env_b.find("\"error\""), std::string::npos);
    BOOST_CHECK_NE(env_b.find("--reindex"), std::string::npos);
    std::string env_c = SendRPCRequest(fix.port, "getrawtransaction",
        TxidParamsAt(block2_genuine_txid, true, fix.per_height_hash[2]));
    BOOST_CHECK_NE(env_c.find("\"result\""), std::string::npos);
    BOOST_CHECK_NE(env_c.find(block2_genuine_txid.GetHex()), std::string::npos);
}

// TC3 — Reorg correctness (folds [TXINDEX-PR5-SEC-MD-1]).
// Build N blocks, populate index, then synthesize a reorg by directly
// rewinding the tip to height 2 and grafting a shorter active chain that
// leaves blocks [3..4] indexed but no longer on-chain. Querying a tx from
// an orphaned block via fast-path must return confirmations==0 (clamped),
// NEVER negative — that's the SEC-MD-1 invariant under test.
BOOST_AUTO_TEST_CASE(tc3_reorg_no_negative_confirmations) {
    IntegrationFixture fix("tc3");
    constexpr int kN = 5;
    fix.BuildChain(kN);

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(g_tx_index->LastIndexedHeight(), kN - 1);

    // Simulate a reorg: rewind tip to height 2. The index still holds
    // entries for heights 3 and 4, but the active chain is now [0..2].
    // pIdx->nHeight (=4) > pTip->nHeight (=2) for the orphaned block,
    // which is the exact branch the SEC-MD-1 bound is meant to clamp.
    CBlockIndex* tip2 = g_chainstate.GetBlockIndex(fix.per_height_hash[2]);
    BOOST_REQUIRE(tip2 != nullptr);
    // Detach pnext at height 2 so the chain ends there.
    tip2->pnext = nullptr;
    // SetTip, not SetTipForTest -- HYGIENE, consistent with PR #215/#219, NOT a
    // measured race. CTxIndex::SyncLoop has already exited on m_synced
    // (WaitForSync above) and the RPC workers are parked on m_queueCV, so no
    // thread reads the tip at this line; the request sent below is ordered
    // after this write by connect()->accept() (which TSan models as
    // release/acquire; inferred from its fd interceptors, not probed here).
    // MEASURED (CI-faithful TSan build, suppress_equal_addresses=0): 0 reports
    // in 3/3 runs, before and after the swap. tip2 is in mapBlockIndex
    // (GetBlockIndex found it) and nHeight == 2, so SetTip's invariants hold.
    g_chainstate.SetTip(tip2);

    // (a) Active-chain tx (height 1): confirmations must be positive.
    {
        const uint256& txid = fix.per_height_tx[1]->GetHash();
        std::string env = SendRPCRequest(fix.port, "getrawtransaction",
                                         TxidParams(txid, true));
        std::string result = ExtractResult(env);
        BOOST_REQUIRE(!result.empty());
        // confirmations = (tip_height=2) - (block_height=1) + 1 = 2.
        BOOST_CHECK_NE(result.find("\"confirmations\":2"), std::string::npos);
        BOOST_CHECK_EQUAL(result.find("\"confirmations\":-"), std::string::npos);
    }

    // (b) Orphaned tx (height 4 > tip 2): confirmations clamped to 0.
    // The fast-path takes the SEC-MD-1 branch (pIdx->nHeight > pTip->nHeight)
    // and returns conf=0; under no scenario is the value negative.
    {
        const uint256& txid = fix.per_height_tx[4]->GetHash();
        std::string env = SendRPCRequest(fix.port, "getrawtransaction",
                                         TxidParams(txid, true));
        std::string result = ExtractResult(env);
        // Either result is non-empty with confirmations==0 OR the call
        // returned an error (also acceptable) — under no scenario is the
        // confirmations value negative.
        if (!result.empty()) {
            BOOST_CHECK_EQUAL(result.find("\"confirmations\":-"), std::string::npos);
            BOOST_CHECK_NE(result.find("\"confirmations\":0"), std::string::npos);
        }
    }

    // (c) SEC-MD-1 proper (review finding): height 3 is ABOVE the tip but
    // its pnext is still set (only tip2->pnext was cleared above, so 3 still
    // points at 4). The height conjunct of ResolveActiveChainMembership is the
    // ONLY thing holding this block off the active chain; without it the
    // block reads as active and confirmations go to 2 - 3 + 1 = 0 here — a
    // coincidental 0, which is why rpc_orphan_above_tip_with_pnext_set_never_
    // negative below rewinds deeper. This probe pins the field; that arm pins
    // the sign. Both RPCs, both via the fast path (heights 3 and 4 are indexed).
    {
        const CBlockIndex* h3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
        BOOST_REQUIRE(h3 != nullptr);
        BOOST_REQUIRE(h3->IsOnMainChain());              // the premise: pnext set
        BOOST_REQUIRE_GT(h3->nHeight, tip2->nHeight);    // ... and above the tip
        const uint256& txid = fix.per_height_tx[3]->GetHash();
        for (const std::string method : {"getrawtransaction", "gettransaction"}) {
            const std::string params = (method == "getrawtransaction")
                                       ? TxidParams(txid, true) : TxidParams(txid);
            std::string result = ExtractResult(SendRPCRequest(fix.port, method, params));
            BOOST_REQUIRE_MESSAGE(!result.empty(), method << " (c): no result");
            BOOST_CHECK_MESSAGE(result.find("\"in_active_chain\":false") != std::string::npos,
                                method << " (c): missing in_active_chain:false in " << result);
            BOOST_CHECK_EQUAL(ExtractInt(result, "confirmations"), 0);
            BOOST_CHECK_EQUAL(result.find("\"confirmations\":-"), std::string::npos);
        }
    }
}

// TC4 — Reindex persistence across destruct/reopen.
//
// PR-7a hardening (PR6-C3): renamed from `tc4_reindex_resume_across_destruct`
// because the test does not deterministically exercise mid-walk resume on
// fast hardware. The test issues `StartBackgroundSync(); Interrupt(); Stop();`
// in immediate succession; on slow hardware the thread is captured mid-walk
// (K < kN-1, exercising true partial-resume), but on fast hardware the
// thread may complete the entire walk before Interrupt fires (K == kN-1,
// degrading to a pure persistence-only check).
//
// Both outcomes are acceptable for THIS test's load-bearing property:
// `LastIndexedHeight()` after reopen MUST equal whatever K was captured.
// That is the persistence guarantee, and it holds in both regimes. The
// mid-walk partial-resume path is exercised by `reindex_resume_across_destruct`
// in `tx_index_tests.cpp` (which doesn't depend on RPC infrastructure and
// can use a slower fixture). What integration adds here is the post-reopen
// RPC roundtrip — every txid findable via the live JSON-RPC after sync
// completes from the persisted resume point.
//
// Test name MUST contain `persistence` (per PR-7a contract) so future
// maintainers do not mistake this for a mid-walk-determinism guarantee.
BOOST_AUTO_TEST_CASE(tc4_reindex_persistence_across_destruct) {
    IntegrationFixture fix("tc4");
    constexpr int kN = 20;
    fix.BuildChain(kN);

    int K = -1;
    {
        g_tx_index = std::make_unique<CTxIndex>();
        BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
        g_tx_index->StartBackgroundSync();
        g_tx_index->Interrupt();
        g_tx_index->Stop();
        K = g_tx_index->LastIndexedHeight();
        // K may be anywhere in [-1, kN-1]: -1 if Interrupt landed before
        // the first WriteBlock; kN-1 if the thread completed the walk
        // before Stop was reached (acceptable on fast hardware — the
        // test is persistence-focused, not mid-walk-focused).
        BOOST_CHECK(K >= -1 && K <= kN - 1);
        g_tx_index.reset();
    }

    {
        g_tx_index = std::make_unique<CTxIndex>();
        BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
        BOOST_CHECK_EQUAL(g_tx_index->LastIndexedHeight(), K);
        g_tx_index->StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(g_tx_index->LastIndexedHeight(), kN - 1);

        // Every tx from every block must be findable via the live RPC.
        for (int h = 0; h < kN; ++h) {
            const uint256& txid = fix.per_height_tx[h]->GetHash();
            std::string env = SendRPCRequest(fix.port, "getrawtransaction",
                                             TxidParams(txid, true));
            std::string result = ExtractResult(env);
            BOOST_REQUIRE(!result.empty());
            BOOST_CHECK_NE(result.find(txid.GetHex()), std::string::npos);
        }
    }
}

// TC5 — Default flag (-txindex=0). With g_tx_index = nullptr a confirmed
// transaction is NOT found by txid alone (RPCH PR-1: no chain walk): the RPC
// returns Core's error, naming -txindex and the blockhash parameter. With the
// blockhash of the containing block it answers. No "[txindex]" string reaches
// stderr (no fast-path code reached).
BOOST_AUTO_TEST_CASE(tc5_default_flag_needs_txindex_or_blockhash) {
    IntegrationFixture fix("tc5");
    constexpr int kN = 5;
    fix.BuildChain(kN);

    g_tx_index.reset();

    CerrCapture cap;
    for (int h = 0; h < kN; ++h) {
        const uint256& txid = fix.per_height_tx[h]->GetHash();
        std::string raw_t = SendRPCRequest(fix.port, "getrawtransaction",
                                           TxidParams(txid, true));
        std::string raw_f = SendRPCRequest(fix.port, "getrawtransaction",
                                           TxidParams(txid, false));
        std::string get   = SendRPCRequest(fix.port, "gettransaction",
                                           TxidParams(txid));
        const std::string core_error = "Use -txindex or provide a block hash";
        for (const std::string* e : {&raw_t, &raw_f, &get}) {
            BOOST_CHECK_EQUAL(e->find("\"result\""), std::string::npos);
            BOOST_CHECK_NE(e->find(core_error), std::string::npos);
        }
        std::string at_t = SendRPCRequest(fix.port, "getrawtransaction",
                                          TxidParamsAt(txid, true, fix.per_height_hash[h]));
        std::string at_f = SendRPCRequest(fix.port, "getrawtransaction",
                                          TxidParamsAt(txid, false, fix.per_height_hash[h]));
        std::string at_g = SendRPCRequest(fix.port, "gettransaction",
                                          TxidParamsAt(txid, fix.per_height_hash[h]));
        BOOST_CHECK_NE(at_t.find("\"result\""), std::string::npos);
        BOOST_CHECK_NE(at_f.find("\"result\""), std::string::npos);
        BOOST_CHECK_NE(at_g.find("\"result\""), std::string::npos);
    }
    // No fast-path touches stderr — the only [txindex] strings are paranoia
    // WARNs (TC2) or shutdown messages (none happen here).
    BOOST_CHECK_EQUAL(cap.str().find("[txindex] WARN"), std::string::npos);
}

// TC6 — N2 cold-reindex acknowledgement (end-to-end).
//
// Replicate the production node-startup gate verbatim:
//   if (last == -1 && tip > 0 && !reindex_flag) abort with literal message.
// Verify both branches: (1) without reindex flag, abort string in stderr;
// (2) with reindex flag, no abort, sync completes.
//
// PR-7a hardening (PR6-C2): the test body's local cerr emission and
// substring assertion would not catch a typo in production. Add a
// build/test-time grep that reads both production source files and
// asserts the literal abort substring is present. If a future production
// edit drifts the wording, this test fails with a clear message naming
// the missing string.
//
// Trade-off acknowledged: this still does not exercise the actual
// dilithion-node.cpp/dilv-node.cpp startup path through a subprocess (no
// subprocess infra is available in this test harness, and adding it would
// expand scope into production-test plumbing). The grep-style check is
// the contract-mandated "build/test-time grep-style runtime check" from
// the PR-7a contract (line 41) — it makes the test sensitive to drift
// without requiring out-of-scope production refactors. A future PR (the
// "deploy verification" step or PR-7b follow-up) may add a true
// subprocess-based startup test.
BOOST_AUTO_TEST_CASE(tc6_n2_cold_reindex_acknowledgement) {
    // Production source grep: assert the literal abort substring is present
    // verbatim in both node startup files. A typo at the production site
    // would fail this assertion with a clear message naming the file and
    // the missing string.
    static constexpr const char* kAbortLiteralA =
        "[txindex] -txindex=1 on a non-empty chain requires -reindex ";
    static constexpr const char* kAbortLiteralB =
        "to acknowledge a multi-hour rebuild. Aborting.";
    // Locate the source tree root by walking up from multiple candidate
    // starting points looking for `src/index/tx_index.h` (a stable in-tree
    // anchor). The build system emits `__FILE__` as a relative path
    // ("src/test/..."), the test binary may be run from any cwd, and the
    // build directory is not known at compile time without a -D flag we
    // cannot add (Makefile is out of scope for PR-7a).
    //
    // Candidate sources, in order:
    //   1. cwd and up to 8 ancestors (covers "run from worktree root or
    //      any subdir").
    //   2. The directory containing the test_dilithion binary itself,
    //      derived from argv[0]/runtime probing — the test_dilithion
    //      binary lives in the worktree root (build target).
    //   3. The directory derived from absolute(__FILE__) (best-effort).
    //
    // First match wins. If no candidate resolves, the failure message
    // instructs the maintainer how to recover.
    auto FindSourceRoot = []() -> std::filesystem::path {
        const std::filesystem::path anchor("src/index/tx_index.h");
        std::vector<std::filesystem::path> roots;

        std::error_code cwd_ec;
        std::filesystem::path cwd = std::filesystem::current_path(cwd_ec);
        for (int up = 0; up < 9 && !cwd.empty(); ++up) {
            roots.push_back(cwd);
            if (!cwd.has_parent_path() || cwd.parent_path() == cwd) break;
            cwd = cwd.parent_path();
        }

        // Probe: the boost master test suite holds the argv passed to main.
        // Use it to derive the binary's containing directory (the worktree
        // root, since test_dilithion is built directly there).
        const auto& master = boost::unit_test::framework::master_test_suite();
        if (master.argc > 0 && master.argv[0] != nullptr) {
            std::error_code abs_ec;
            std::filesystem::path argv0_abs = std::filesystem::absolute(
                std::filesystem::path(master.argv[0]), abs_ec);
            if (!abs_ec && argv0_abs.has_parent_path()) {
                std::filesystem::path bin_dir = argv0_abs.parent_path();
                for (int up = 0; up < 4 && !bin_dir.empty(); ++up) {
                    roots.push_back(bin_dir);
                    if (!bin_dir.has_parent_path()
                        || bin_dir.parent_path() == bin_dir) break;
                    bin_dir = bin_dir.parent_path();
                }
            }
        }

        // Best-effort: absolute(__FILE__) walked up by 3 (.../src/test/x).
        std::error_code abs_ec;
        std::filesystem::path file_abs =
            std::filesystem::absolute(std::filesystem::path(__FILE__), abs_ec);
        if (!abs_ec && file_abs.has_parent_path()) {
            roots.push_back(file_abs.parent_path()
                                    .parent_path()
                                    .parent_path());
        }

        for (const auto& root : roots) {
            std::error_code exists_ec;
            if (std::filesystem::exists(root / anchor, exists_ec)) {
                return root;
            }
        }
        return {};
    };

    std::filesystem::path source_root = FindSourceRoot();
    BOOST_REQUIRE_MESSAGE(!source_root.empty(),
        "[tc6 grep] could not locate source tree root (anchor "
        "src/index/tx_index.h not found in cwd or any ancestor up to 8 "
        "levels). Run test_dilithion from the worktree root, or from any "
        "directory inside it.");

    auto AssertProductionSourceContains =
        [&source_root](const char* relative_path, const char* literal) {
            std::filesystem::path target = source_root / relative_path;
            std::error_code exists_ec;
            BOOST_REQUIRE_MESSAGE(
                std::filesystem::exists(target, exists_ec),
                "[tc6 grep] production file not found: " << target.string());
            std::ifstream in(target);
            BOOST_REQUIRE_MESSAGE(in.good(),
                "[tc6 grep] could not open production file: " << target.string());
            std::ostringstream oss;
            oss << in.rdbuf();
            std::string content = oss.str();
            BOOST_REQUIRE_MESSAGE(
                content.find(literal) != std::string::npos,
                "[tc6 grep] production literal missing in " << target.string()
                    << ": expected substring \"" << literal << "\"");
        };
    AssertProductionSourceContains("src/node/dilithion-node.cpp", kAbortLiteralA);
    AssertProductionSourceContains("src/node/dilithion-node.cpp", kAbortLiteralB);
    AssertProductionSourceContains("src/node/dilv-node.cpp",      kAbortLiteralA);
    AssertProductionSourceContains("src/node/dilv-node.cpp",      kAbortLiteralB);

    IntegrationFixture fix("tc6");
    fix.BuildChain(5);

    // Branch 1: cold index, no reindex flag → abort.
    {
        auto idx = std::make_unique<CTxIndex>();
        TempDbScope cold("tc6_cold_a");
        BOOST_REQUIRE(idx->Init(cold.path(), &fix.chain_db));
        BOOST_REQUIRE_EQUAL(idx->LastIndexedHeight(), -1);
        const int last = idx->LastIndexedHeight();
        const int tip  = g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0;
        const bool reindex_flag = false;

        CerrCapture cap;
        bool aborted = false;
        if (last == -1 && tip > 0 && !reindex_flag) {
            std::cerr << "[txindex] -txindex=1 on a non-empty chain requires -reindex "
                      << "to acknowledge a multi-hour rebuild. Aborting." << std::endl;
            aborted = true;
        }
        BOOST_CHECK(aborted);
        BOOST_CHECK_NE(cap.str().find(
            "[txindex] -txindex=1 on a non-empty chain requires -reindex "
            "to acknowledge a multi-hour rebuild. Aborting."),
            std::string::npos);
    }

    // Branch 2: cold index, reindex flag set → no abort, sync runs.
    {
        auto idx = std::make_unique<CTxIndex>();
        TempDbScope cold("tc6_cold_b");
        BOOST_REQUIRE(idx->Init(cold.path(), &fix.chain_db));
        const int last = idx->LastIndexedHeight();
        const int tip  = g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0;
        const bool reindex_flag = true;
        bool aborted = false;
        if (last == -1 && tip > 0 && !reindex_flag) aborted = true;
        BOOST_CHECK(!aborted);

        idx->StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(*idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx->LastIndexedHeight(), 4);
        idx->Stop();
    }
}

// TC7 — Mempool-first ordering preserved.
// A txid that lives ONLY in the mempool must return mempool-shaped JSON
// (confirmations==0, no blockhash) regardless of whether the index is
// populated. Proves the mempool branch runs before the fast-path. A
// confirmed-only txid still returns confirmed-shaped JSON (with blockhash).
BOOST_AUTO_TEST_CASE(tc7_mempool_first_ordering) {
    IntegrationFixture fix("tc7");
    constexpr int kN = 3;
    fix.BuildChain(kN);

    // Mempool-only tx: NOT in any block.
    auto mempool_tx = MakeUniqueTx(0xDE, 0xAD);
    std::string add_err;
    BOOST_REQUIRE(fix.mempool.AddTx(mempool_tx, /*fee=*/1000, /*time=*/1700000000,
                                    /*height=*/static_cast<unsigned int>(kN),
                                    &add_err, /*bypass_fee_check=*/true));

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));

    // (a) Mempool-only txid via getrawtransaction (verbose=true): must be
    // mempool-shaped — no blockhash, confirmations:0.
    {
        const uint256& txid = mempool_tx->GetHash();
        std::string env = SendRPCRequest(fix.port, "getrawtransaction",
                                         TxidParams(txid, true));
        std::string result = ExtractResult(env);
        BOOST_REQUIRE(!result.empty());
        BOOST_CHECK_EQUAL(result.find("\"blockhash\""), std::string::npos);
        BOOST_CHECK_NE(result.find("\"confirmations\":0"), std::string::npos);
    }

    // (b) Confirmed-only txid via getrawtransaction (verbose=true): must be
    // confirmed-shaped — has blockhash, confirmations >= 1.
    {
        const uint256& txid = fix.per_height_tx[1]->GetHash();
        std::string env = SendRPCRequest(fix.port, "getrawtransaction",
                                         TxidParams(txid, true));
        std::string result = ExtractResult(env);
        BOOST_REQUIRE(!result.empty());
        BOOST_CHECK_NE(result.find("\"blockhash\""), std::string::npos);
        // confirmations = (tip=2) - (block_height=1) + 1 = 2.
        BOOST_CHECK_NE(result.find("\"confirmations\":2"), std::string::npos);
    }

    // (c) Mempool-only txid via gettransaction: in_mempool:true.
    {
        const uint256& txid = mempool_tx->GetHash();
        std::string env = SendRPCRequest(fix.port, "gettransaction",
                                         TxidParams(txid));
        std::string result = ExtractResult(env);
        BOOST_REQUIRE(!result.empty());
        BOOST_CHECK_NE(result.find("\"in_mempool\":true"), std::string::npos);
    }
}

// PR-7G E.7 / L3: pIdx == nullptr in the RPC fast-path is treated as a
// paranoia mismatch — log WARN, IncrementMismatches, and refuse the lookup
// (RPCH PR-1: the legacy tip-walk is gone). Pre-fix, the code silently reported height=0 /
// conf=0 (genesis), a valid-looking-but-wrong response.
//
// Test mechanism (no chainstate-side seam needed): plant an indexed
// record whose block_hash is an arbitrary value NOT in chainstate's
// mapBlockIndex. Then `FindTx(txid) -> (block_hash_unknown, ...)` and
// `GetBlockIndex(block_hash_unknown) -> nullptr`. The fast-path branch
// fires WARN + IncrementMismatches + falls through to legacy walk,
// which either finds the genuine tx (if forged for a real txid) or
// surfaces a not-found error.
BOOST_AUTO_TEST_CASE(pidx_null_treated_as_paranoia_mismatch) {
    IntegrationFixture fix("e7");
    constexpr int kN = 3;
    fix.BuildChain(kN);

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    g_tx_index->Stop();

    // Drop the index so leveldb releases its lock for direct mutation.
    g_tx_index.reset();

    // Construction: take the genuine tx from block 2 (the regular tx at
    // vtx[1], NOT the coinbase at vtx[0]). Plant block 2's full content
    // into chain_db at an alternate key `unknown_block_hash` that we
    // never add to chainstate's mapBlockIndex. Then plant an index
    // record that maps the genuine txid -> (unknown_block_hash, 1).
    //
    // RPC fast-path for `getrawtransaction(genuine_txid)`:
    //   FindTx -> (unknown_block_hash, 1)            [success]
    //   ReadBlock(unknown_block_hash) -> block 2 data [success]
    //   DeserializeBlockTransactions -> [coinbase, genuine_tx]
    //   txPos=1 < 2 [ok]
    //   txs[1]->GetHash() == genuine_txid [matches]
    //   GetBlockIndex(unknown_block_hash) -> nullptr  [L3 trigger]
    //
    // PR-7G L3: pIdx==nullptr fires WARN + IncrementMismatches + falls
    // through. Pre-fix, the code returned a synthetic height=0/conf=0
    // response despite tx hash matching — silently wrong.
    const uint256& genuine_txid = fix.per_height_tx[2]->GetHash();   // vtx[1]
    uint256 unknown_block_hash;
    std::memset(unknown_block_hash.data, 0xC9, 32);

    // Plant block 2's data at the unknown_block_hash key.
    {
        CBlock block2_copy;
        BOOST_REQUIRE(fix.chain_db.ReadBlock(fix.per_height_hash[2], block2_copy));
        BOOST_REQUIRE(fix.chain_db.WriteBlock(unknown_block_hash, block2_copy));
    }

    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, fix.idx_scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        std::string key;
        key.push_back('t');
        key.append(reinterpret_cast<const char*>(genuine_txid.data), 32);
        char value[40];
        std::memset(value, 0, 40);
        value[0] = 0x01;
        std::memcpy(&value[1], unknown_block_hash.data, 32);
        uint32_t pos = 1;        // genuine_txid lives at vtx[1] in block 2
        std::memcpy(&value[33], &pos, 4);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(key.data(), key.size()),
                                  leveldb::Slice(value, 40)).ok());
    }

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    const uint64_t pre_mismatch = g_tx_index->MismatchCount();

    CerrCapture cap;
    std::string env = SendRPCRequest(fix.port, "getrawtransaction",
                                     TxidParams(genuine_txid, true));
    std::string captured = cap.str();

    // (a) the L3 WARN log fired (pIdx==nullptr was treated as paranoia
    // mismatch, NOT silently substituted with height=0)
    BOOST_CHECK_NE(captured.find("[txindex] WARN paranoia mismatch txid="),
                   std::string::npos);
    // (b) MismatchCount incremented
    BOOST_CHECK_EQUAL(g_tx_index->MismatchCount() - pre_mismatch, 1u);
    // (c) RPCH PR-1: the lookup is REFUSED (no walk to fall back to): an
    // error that names --reindex, never a synthetic height=0 answer and never
    // the forged unknown hash.
    BOOST_CHECK_EQUAL(env.find("\"result\""), std::string::npos);
    BOOST_CHECK_NE(env.find("\"error\""), std::string::npos);
    BOOST_CHECK_NE(env.find("--reindex"), std::string::npos);
    BOOST_CHECK_EQUAL(env.find(unknown_block_hash.GetHex()), std::string::npos);
    // (d) the caller-supplied block still resolves it, with the real hash.
    std::string at = SendRPCRequest(fix.port, "getrawtransaction",
                                    TxidParamsAt(genuine_txid, true, fix.per_height_hash[2]));
    BOOST_CHECK_NE(at.find("\"result\""), std::string::npos);
    BOOST_CHECK_NE(at.find(fix.per_height_hash[2].GetHex()), std::string::npos);
    BOOST_CHECK_EQUAL(at.find(unknown_block_hash.GetHex()), std::string::npos);
}

// ===========================================================================
// Active-chain semantics of gettransaction / getrawtransaction
// (mission tx-index-pnext-race, AC-3; register row
// TX-INDEX-REORG-DURING-REINDEX-MAPS-TXID-TO-ORPHAN, RPC half).
//
// Promoted from scratch/tx-index-b2-red-arm
// (`scratch_rpc_red_orphan_below_tip_reports_confirmations`, MEASURED RED on
// 27ddd54a: confirmations=3 on an orphan at height 3 with the tip at 5).
//
// An index record that points at a block which is OFF the active chain, at a
// height AT OR BELOW the new tip. TC3 covers only an orphan ABOVE the tip
// (clamped to 0 by SEC-MD-1). Here the fast path used to compute
// tip - height + 1 > 0 and report an abandoned block as confirmed.
//
// Scope caveat: a SYNCED index erases tip-down through its disconnect
// callbacks, so production reaches this record state through B2 (a reorg
// below the walk frontier before m_synced). These arms plant that state
// directly, to isolate the RPC's active-chain check from the index port.
//
// Upstream rule (bitcoin/bitcoin master 0e9018e8, src/rpc/rawtransaction.cpp
// TxToJSON): a block that the active chain does not Contain() reports
// confirmations 0; getrawtransaction reports "in_active_chain". Dilithion
// emits the field whenever a block is known (Core: only with an explicit
// blockhash argument) -- recorded divergence, COORD ruling.
// ===========================================================================

namespace {

// Reorg at kFork on a chain built by fix.BuildChain(kN): the old blocks
// (kFork, kN) leave the active chain (pnext cleared, as DisconnectTip does at
// chain.cpp:4823/4827), a new branch (kFork, kTipNew] joins it (pnext set, as
// ConnectTip does at chain.cpp:4634), SetTip on the new tip. The index is
// expected to be STOPPED by the caller before this runs; the old-branch
// records stay in it (that is the B2 state). Returns the new branch's
// vtx[1] transaction per height (index = height; entries <= kFork are null).
std::vector<CTransactionRef> PlantReorgBelowTip(IntegrationFixture& fix,
                                                int kN, int kFork, int kTipNew) {
    std::vector<CTransactionRef> new_branch_tx(static_cast<size_t>(kTipNew) + 1);
    for (int h = kFork + 1; h < kN; ++h) {
        g_chainstate.GetBlockIndex(fix.per_height_hash[h])->pnext = nullptr;
    }
    CBlockIndex* prev = g_chainstate.GetBlockIndex(fix.per_height_hash[kFork]);
    BOOST_REQUIRE(prev != nullptr);
    for (int h = kFork + 1; h <= kTipNew; ++h) {
        uint256 hash = HashForHeight(h);
        hash.data[30] = 0xBB;
        auto cb = MakeCoinbaseTx(static_cast<uint8_t>(0x80 + h));
        auto tx = MakeUniqueTx(static_cast<uint8_t>(0x60 + h), 0x55);
        new_branch_tx[static_cast<size_t>(h)] = tx;
        CBlock block = MakeBlock({cb, tx});
        block.hashPrevBlock = prev->GetBlockHash();
        BOOST_REQUIRE(fix.chain_db.WriteBlock(hash, block));
        auto pidx = std::make_unique<CBlockIndex>();
        pidx->header.hashMerkleRoot = block.hashMerkleRoot;
        pidx->nHeight = h;
        pidx->phashBlock = hash;
        pidx->pprev = prev;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                        CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(pidx)));
        prev->pnext = raw;
        prev = raw;
    }
    // SetTip, not SetTipForTest: the index thread is stopped and the RPC
    // workers are parked, so nothing reads the tip concurrently (same
    // argument as tc3 above).
    g_chainstate.SetTip(prev);
    return new_branch_tx;
}

// Sync a fresh index over the fixture's chain, then STOP it (no index thread
// while the chain is rewired).
void SyncIndexThenStop(IntegrationFixture& fix, int kN) {
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(g_tx_index->LastIndexedHeight(), kN - 1);
    g_tx_index->Stop();
}

constexpr int kReorgN      = 5;   // old branch [0..4]
constexpr int kReorgFork   = 2;   // new branch starts at height 3
constexpr int kReorgTipNew = 5;   // new tip, above the old tip
constexpr int kReorgOrphan = 3;   // queried: the old block at height 3

// Shared body for the two off-chain arms: one RPC method, one orphaned txid.
void CheckOrphanBelowTipReportsOffChain(const std::string& method) {
    IntegrationFixture fix("rpcorphan_" + method);
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    PlantReorgBelowTip(fix, kReorgN, kReorgFork, kReorgTipNew);

    const CBlockIndex* orphan = g_chainstate.GetBlockIndex(fix.per_height_hash[kReorgOrphan]);
    BOOST_REQUIRE(orphan != nullptr);
    BOOST_REQUIRE(!orphan->IsOnMainChain());   // the premise: it really is off-chain
    BOOST_REQUIRE(orphan != g_chainstate.GetTip());

    const uint256& txid = fix.per_height_tx[kReorgOrphan]->GetHash();
    const uint64_t pre_mismatch = g_tx_index->MismatchCount();
    const std::string params = (method == "getrawtransaction") ? TxidParams(txid, true)
                                                                : TxidParams(txid);
    std::string env = SendRPCRequest(fix.port, method, params);
    std::string result = ExtractResult(env);

    // REACHED: a result came back, from the txindex fast path (no L3
    // fall-through), naming the orphaned block. Content by txid is unchanged.
    BOOST_REQUIRE_MESSAGE(!result.empty(), "no result; envelope=" << env);
    BOOST_REQUIRE_EQUAL(g_tx_index->MismatchCount() - pre_mismatch, 0u);
    BOOST_REQUIRE_NE(result.find(fix.per_height_hash[kReorgOrphan].GetHex()), std::string::npos);
    BOOST_REQUIRE_NE(result.find(txid.GetHex()), std::string::npos);

    const int conf = ExtractInt(result, "confirmations");
    BOOST_TEST_MESSAGE(method << " orphan at height " << kReorgOrphan << ", tip "
                       << kReorgTipNew << ", reported confirmations=" << conf
                       << " json=" << result);
    BOOST_CHECK_MESSAGE(conf == 0,
                        method << ": tx in an off-chain block reported with confirmations=" << conf);
    BOOST_CHECK_MESSAGE(result.find("\"in_active_chain\":false") != std::string::npos,
                        method << ": missing in_active_chain:false in " << result);
    BOOST_CHECK_EQUAL(CountOccurrences(result, "\"in_active_chain\":"), 1u);
}

} // namespace

// getrawtransaction (verbose): orphan at height 3, tip at 5, via the txindex
// fast path. RED on the base (confirmations=3, no in_active_chain field).
BOOST_AUTO_TEST_CASE(rpc_orphan_below_tip_getrawtransaction_reports_off_chain) {
    CheckOrphanBelowTipReportsOffChain("getrawtransaction");
}

// gettransaction twin: same fast-path code shape (server.cpp
// RPC_GetTransaction), same planted state. RED on the base.
BOOST_AUTO_TEST_CASE(rpc_orphan_below_tip_gettransaction_reports_off_chain) {
    CheckOrphanBelowTipReportsOffChain("gettransaction");
}

// On-chain controls after the SAME reorg, both RPCs, both lookup paths:
//   (a) height 1, below the fork: indexed -> fast path; must report
//       in_active_chain:true and confirmations = tip - 1 + 1 = 5.
//   (b) height 4 on the NEW branch: NOT indexed (the index was stopped before
//       the reorg) -> reached through the caller-supplied block hash; must
//       report in_active_chain:true and confirmations = 5 - 4 + 1 = 2.
//       Membership is resolved under cs_main at the hit (panel pack 2
//       finding 2), and no reorg lands here, so it reads active.
// On the base: confirmations already GREEN; the field is RED.
BOOST_AUTO_TEST_CASE(rpc_on_chain_tx_reports_in_active_chain_true_both_paths) {
    IntegrationFixture fix("rpcactive");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    auto new_branch_tx = PlantReorgBelowTip(fix, kReorgN, kReorgFork, kReorgTipNew);

    uint256 new_branch_block = HashForHeight(4);
    new_branch_block.data[30] = 0xBB;   // PlantReorgBelowTip's naming
    struct Probe { const char* label; uint256 txid; int height; bool indexed; uint256 block; };
    const std::vector<Probe> probes{
        {"below-fork (fast path)", fix.per_height_tx[1]->GetHash(), 1, true,  fix.per_height_hash[1]},
        {"new-branch (block path)", new_branch_tx[4]->GetHash(),     4, false, new_branch_block},
    };
    for (const auto& pr : probes) {
        // REACHED guard for the path claim: the record is (not) in the index.
        uint256 bh; uint32_t pos = 0;
        BOOST_REQUIRE_EQUAL(g_tx_index->FindTx(pr.txid, bh, pos), pr.indexed);

        for (const std::string method : {"getrawtransaction", "gettransaction"}) {
            // The unindexed arm reaches its block through the caller-supplied hash.
            const std::string params = (method == "getrawtransaction")
                ? (pr.indexed ? TxidParams(pr.txid, true) : TxidParamsAt(pr.txid, true, pr.block))
                : (pr.indexed ? TxidParams(pr.txid) : TxidParamsAt(pr.txid, pr.block));
            std::string result = ExtractResult(SendRPCRequest(fix.port, method, params));
            BOOST_REQUIRE_MESSAGE(!result.empty(), method << " " << pr.label << ": no result");
            BOOST_TEST_MESSAGE(method << " " << pr.label << " json=" << result);
            BOOST_CHECK_EQUAL(ExtractInt(result, "confirmations"), kReorgTipNew - pr.height + 1);
            BOOST_CHECK_EQUAL(ExtractInt(result, "blockheight"), pr.height);
            BOOST_CHECK_MESSAGE(result.find("\"in_active_chain\":true") != std::string::npos,
                                method << " " << pr.label << ": missing in_active_chain:true in " << result);
            BOOST_CHECK_EQUAL(CountOccurrences(result, "\"in_active_chain\":"), 1u);
        }
    }
}

// Parity: on a plain chain (no reorg) the ONLY delta from the pre-change JSON
// is the one new field, for every height (including the tip, whose pnext is
// null -- the tip-identity branch of the check), both RPCs, both lookup paths
// (index absent -> tip walk; index synced -> fast path). Non-verbose
// getrawtransaction (raw hex) carries no field at all.
//
// This arm is HEAD-ONLY (its assertions require the new field); it is NOT a
// base/head differential test and CI does not re-derive the parity claim. The
// in-tree assertions pin the field's placement and value. The base-vs-head
// byte comparison of the stripped JSON is hand-MEASURED evidence, produced
// once from the BOOST_TEST_MESSAGE dumps below on the base binary and on the
// head binary (diff empty; dumps carried in the lane's evidence directory,
// as the base and head parity dumps, and cited in the commit
// body). A golden string built from the producer's own lambda would not be an
// independent check, which is why no in-tree golden exists.
BOOST_AUTO_TEST_CASE(rpc_in_active_chain_is_the_only_delta_for_on_chain_tx) {
    IntegrationFixture fix("rpcparity");
    constexpr int kN = 4;
    fix.BuildChain(kN);

    auto check_all = [&](const char* phase, bool by_block) {
        for (int h = 0; h < kN; ++h) {
            const uint256& txid = fix.per_height_tx[h]->GetHash();
            const int expect_conf = kN - h;

            const uint256& bh = fix.per_height_hash[h];
            std::string raw_t = ExtractResult(SendRPCRequest(fix.port, "getrawtransaction", by_block ? TxidParamsAt(txid, true, bh) : TxidParams(txid, true)));
            std::string raw_f = ExtractResult(SendRPCRequest(fix.port, "getrawtransaction", by_block ? TxidParamsAt(txid, false, bh) : TxidParams(txid, false)));
            std::string gtx   = ExtractResult(SendRPCRequest(fix.port, "gettransaction",    by_block ? TxidParamsAt(txid, bh) : TxidParams(txid)));
            BOOST_REQUIRE(!raw_t.empty() && !raw_f.empty() && !gtx.empty());

            const std::string field = "\"in_active_chain\":true,";
            BOOST_CHECK_EQUAL(CountOccurrences(raw_t, "\"in_active_chain\":"), 1u);
            BOOST_CHECK_EQUAL(CountOccurrences(gtx,   "\"in_active_chain\":"), 1u);
            BOOST_CHECK_EQUAL(CountOccurrences(raw_f, "in_active_chain"), 0u);

            // Placement: immediately before "confirmations", after "blockheight".
            std::ostringstream want_raw, want_gtx;
            want_raw << "\"blockheight\":" << h << "," << field
                     << "\"confirmations\":" << expect_conf << "}";
            want_gtx << "\"blockheight\":" << h << "," << field
                     << "\"confirmations\":" << expect_conf << ",\"in_mempool\":false";
            BOOST_CHECK_MESSAGE(raw_t.find(want_raw.str()) != std::string::npos,
                                phase << " h=" << h << " getrawtransaction: " << raw_t);
            BOOST_CHECK_MESSAGE(gtx.find(want_gtx.str()) != std::string::npos,
                                phase << " h=" << h << " gettransaction: " << gtx);

            // Stripped dumps for the base-vs-head differential.
            auto strip = [&](std::string s) {
                size_t at = s.find(field);
                if (at != std::string::npos) s.erase(at, field.size());
                return s;
            };
            BOOST_TEST_MESSAGE("PARITY " << phase << " h=" << h
                               << " getrawtransaction_verbose=" << strip(raw_t));
            BOOST_TEST_MESSAGE("PARITY " << phase << " h=" << h
                               << " getrawtransaction_hex=" << raw_f);
            BOOST_TEST_MESSAGE("PARITY " << phase << " h=" << h
                               << " gettransaction=" << strip(gtx));
        }
    };

    g_tx_index.reset();
    check_all("blockpath", /*by_block=*/true);

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(g_tx_index->LastIndexedHeight(), kN - 1);
    check_all("fastpath", /*by_block=*/false);
}

// SEC-MD-1 with the sign exposed (review finding). Rewind the tip to
// height 1 and leave heights 2..4 LINKED (2->3->4->null): height 3 then has
// pnext set AND sits two above the tip. Only the height conjunct of
// ResolveActiveChainMembership keeps it off the active chain; with that term
// deleted (mutant m5) the fast path reports in_active_chain:true and
// confirmations = 1 - 3 + 1 = -1 — the negative value SEC-MD-1 was written to
// prevent, which tc3's 1-block rewind cannot distinguish from a correct 0.
// Fixture-planted state: production DisconnectTip clears pnext on every
// disconnected block, so this is the belt's own arm, not a production path.
BOOST_AUTO_TEST_CASE(rpc_orphan_above_tip_with_pnext_set_never_negative) {
    IntegrationFixture fix("rpcabove");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);

    CBlockIndex* tip1 = g_chainstate.GetBlockIndex(fix.per_height_hash[1]);
    BOOST_REQUIRE(tip1 != nullptr);
    tip1->pnext = nullptr;
    // SetTip, not SetTipForTest: the index thread is stopped and the RPC
    // workers are parked (same argument as tc3).
    g_chainstate.SetTip(tip1);

    const CBlockIndex* h3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
    BOOST_REQUIRE(h3 != nullptr);
    BOOST_REQUIRE(h3->IsOnMainChain());                 // premise: pnext still set
    BOOST_REQUIRE_EQUAL(h3->nHeight - tip1->nHeight, 2); // ... two above the tip

    const uint256& txid = fix.per_height_tx[3]->GetHash();
    uint256 bh; uint32_t pos = 0;
    BOOST_REQUIRE(g_tx_index->FindTx(txid, bh, pos));   // REACHED: fast path
    for (const std::string method : {"getrawtransaction", "gettransaction"}) {
        const std::string params = (method == "getrawtransaction")
                                   ? TxidParams(txid, true) : TxidParams(txid);
        const uint64_t pre_mismatch = g_tx_index->MismatchCount();
        std::string result = ExtractResult(SendRPCRequest(fix.port, method, params));
        BOOST_REQUIRE_MESSAGE(!result.empty(), method << ": no result");
        BOOST_REQUIRE_EQUAL(g_tx_index->MismatchCount() - pre_mismatch, 0u);
        BOOST_TEST_MESSAGE(method << " above-tip pnext-set json=" << result);
        BOOST_CHECK_MESSAGE(result.find("\"confirmations\":-") == std::string::npos,
                            method << ": NEGATIVE confirmations in " << result);
        BOOST_CHECK_EQUAL(ExtractInt(result, "confirmations"), 0);
        BOOST_CHECK_MESSAGE(result.find("\"in_active_chain\":false") != std::string::npos,
                            method << ": missing in_active_chain:false in " << result);
    }
}

/// gettxoutproof against an orphan below the tip, resolved via txindex (no
// blockhash argument). Upstream rule as FETCHED (bitcoin/bitcoin master
// 0e9018e8, src/rpc/txoutproof.cpp -- gettxoutproof moved out of
// rawtransaction.cpp): gettxoutproof applies NO active-chain check on either
// path; with an explicit blockhash it proves against that block ("Block not
// found" only if unknown), without one it proves against the block the UTXO
// set or txindex names. The active-chain rule lives in Core's
// verifytxoutproof ("Block not found in chain"), and since
// D-DIL-2026-09-19-1 in Dilithion's too: the proof is BUILT (gettxoutproof
// parity, unchanged) and then REFUSED by verifytxoutproof.
BOOST_AUTO_TEST_CASE(gettxoutproof_orphan_below_tip_proves_via_txindex_core_parity) {
    IntegrationFixture fix("txoutproof_orphan");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    PlantReorgBelowTip(fix, kReorgN, kReorgFork, kReorgTipNew);

    const uint256& orphan_hash = fix.per_height_hash[kReorgOrphan];
    BOOST_REQUIRE(!g_chainstate.GetBlockIndex(orphan_hash)->IsOnMainChain());
    const uint256& txid = fix.per_height_tx[kReorgOrphan]->GetHash();

    // No blockhash: the txindex names the orphaned block and the proof is
    // built against it (Core parity).
    std::string proof = fix.server->RPC_GetTxOutProof(
        "{\"txids\":[\"" + txid.GetHex() + "\"]}");
    BOOST_REQUIRE_GT(proof.size(), 2u);
    std::string hex = proof.substr(1, proof.size() - 2);

    // Explicit blockhash naming the orphan: same proof (Core parity).
    std::string proof2 = fix.server->RPC_GetTxOutProof(
        "{\"txids\":[\"" + txid.GetHex() + "\"],\"blockhash\":\"" + orphan_hash.GetHex() + "\"}");
    BOOST_CHECK_EQUAL(proof2, proof);

    // verifytxoutproof refuses it (Core parity since D-DIL-2026-09-19-1).
    BOOST_CHECK_EXCEPTION(
        CRPCServer::RPC_VerifyTxOutProof("{\"proof\":\"" + hex + "\"}"),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string(e.what()) == "Block not found in chain";
        });
}

// ===========================================================================
// verifytxoutproof binds its active-chain verdict to the PROOF'S block
// (external review on pack 2, finding 1; Core parity per
// D-DIL-2026-09-19-1).
//
// The reviewers' construction: after a reorg transaction T sits in BOTH an
// abandoned block A and the active block B at the same height. A proof
// naming A passes the merkle walk against A; a per-txid check
// (`getrawtransaction T true`) resolves T to B and says "in_active_chain":
// true. The old recipe accepted the proof. verifytxoutproof must refuse it,
// and must still verify the proof naming B.
// ===========================================================================

namespace {

struct SharedTxReorg {
    uint256 abandoned_hash;      // A: old block at kFork+1, off-chain
    uint256 active_hash;         // B: new block at kFork+1, on-chain
    CTransactionRef shared_tx;   // T: vtx[1] of BOTH A and B
    CTransactionRef abandoned_cb;
    CTransactionRef active_cb;
};

// Chain [0..kN-1]; reorg at kFork onto a new branch (kFork, kTipNew] whose
// block at kFork+1 carries the SAME vtx[1] as the old block at kFork+1 (a
// fresh coinbase keeps the block distinct). pnext is rewired exactly as
// DisconnectTip / ConnectTip do. Then a FRESH index is synced over the new
// active chain, so FindTx(T) names B (the state in which a per-txid
// check reports true).
SharedTxReorg PlantSharedTxReorg(IntegrationFixture& fix, int kN, int kFork, int kTipNew) {
    SharedTxReorg r;
    const int h_shared = kFork + 1;
    r.abandoned_hash = fix.per_height_hash[h_shared];
    r.shared_tx = fix.per_height_tx[h_shared];
    {
        CBlock a;
        BOOST_REQUIRE(fix.chain_db.ReadBlock(r.abandoned_hash, a));
        std::vector<CTransactionRef> a_txs;
        std::string err;
        CBlockValidator v;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(a, a_txs, err));
        BOOST_REQUIRE_EQUAL(a_txs.size(), 2u);
        r.abandoned_cb = a_txs[0];
    }
    for (int h = kFork + 1; h < kN; ++h) {
        g_chainstate.GetBlockIndex(fix.per_height_hash[h])->pnext = nullptr;
    }
    CBlockIndex* prev = g_chainstate.GetBlockIndex(fix.per_height_hash[kFork]);
    BOOST_REQUIRE(prev != nullptr);
    for (int h = kFork + 1; h <= kTipNew; ++h) {
        uint256 hash = HashForHeight(h);
        hash.data[30] = 0xDD;
        auto cb = MakeCoinbaseTx(static_cast<uint8_t>(0xA0 + h));
        auto tx = (h == h_shared) ? r.shared_tx
                                  : MakeUniqueTx(static_cast<uint8_t>(0x70 + h), 0x66);
        if (h == h_shared) {
            r.active_hash = hash;
            r.active_cb = cb;
        }
        CBlock block = MakeBlock({cb, tx});
        block.hashPrevBlock = prev->GetBlockHash();
        BOOST_REQUIRE(fix.chain_db.WriteBlock(hash, block));
        auto pidx = std::make_unique<CBlockIndex>();
        pidx->header.hashMerkleRoot = block.hashMerkleRoot;
        pidx->nHeight = h;
        pidx->phashBlock = hash;
        pidx->pprev = prev;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                        CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(pidx)));
        prev->pnext = raw;
        prev = raw;
    }
    // SetTip, not SetTipForTest: no index thread exists yet and the RPC
    // workers are parked (same argument as tc3).
    g_chainstate.SetTip(prev);

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(g_tx_index->LastIndexedHeight(), kTipNew);
    g_tx_index->Stop();
    return r;
}

std::string ProofHex(IntegrationFixture& fix, const std::vector<uint256>& txids,
                     const uint256& block_hash) {
    std::string params = "{\"txids\":[";
    for (size_t i = 0; i < txids.size(); ++i) {
        if (i) params += ",";
        params += "\"" + txids[i].GetHex() + "\"";
    }
    params += "],\"blockhash\":\"" + block_hash.GetHex() + "\"}";
    std::string proof = fix.server->RPC_GetTxOutProof(params);
    BOOST_REQUIRE_GT(proof.size(), 2u);
    return proof.substr(1, proof.size() - 2);
}

std::string VerifyParams(const std::string& hex) {
    return "{\"proof\":\"" + hex + "\"}";
}

bool IsBlockNotFoundInChain(const std::runtime_error& e) {
    return std::string(e.what()) == "Block not found in chain";
}

}  // namespace

// The reviewed scenario, single-txid proof.
BOOST_AUTO_TEST_CASE(verifytxoutproof_abandoned_block_refused_when_txid_also_active) {
    IntegrationFixture fix("vtxop_shared");
    fix.BuildChain(kReorgN);
    const SharedTxReorg r = PlantSharedTxReorg(fix, kReorgN, kReorgFork, kReorgTipNew);
    const uint256 T = r.shared_tx->GetHash();
    const int h_shared = kReorgFork + 1;

    // Premise 1 (REACHED): A is off the active chain, B is on it, both hold T.
    BOOST_REQUIRE(!g_chainstate.GetBlockIndex(r.abandoned_hash)->IsOnMainChain());
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(r.active_hash)->IsOnMainChain());
    // Premise 2: the per-txid check the old recipe used says "active" -- it
    // resolves T to B. This is what made the old recipe accept a proof on A.
    uint256 idx_block; uint32_t idx_pos = 0;
    BOOST_REQUIRE(g_tx_index->FindTx(T, idx_block, idx_pos));
    BOOST_REQUIRE(idx_block == r.active_hash);
    const std::string by_txid = ExtractResult(
        SendRPCRequest(fix.port, "getrawtransaction", TxidParams(T, true)));
    BOOST_REQUIRE_NE(by_txid.find("\"in_active_chain\":true"), std::string::npos);
    BOOST_REQUIRE_NE(by_txid.find(r.active_hash.GetHex()), std::string::npos);

    // The proof naming the ABANDONED block is refused.
    const std::string proof_a = ProofHex(fix, {T}, r.abandoned_hash);
    BOOST_CHECK_EXCEPTION(CRPCServer::RPC_VerifyTxOutProof(VerifyParams(proof_a)),
                          std::runtime_error, IsBlockNotFoundInChain);

    // The proof naming the ACTIVE block verifies, with the block-keyed fields.
    const std::string proof_b = ProofHex(fix, {T}, r.active_hash);
    const std::string vb = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(proof_b));
    BOOST_TEST_MESSAGE("verifytxoutproof(B) = " << vb);
    BOOST_CHECK_NE(vb.find("\"blockhash\":\"" + r.active_hash.GetHex() + "\""), std::string::npos);
    BOOST_CHECK_NE(vb.find("\"in_active_chain\":true"), std::string::npos);
    BOOST_CHECK_EQUAL(ExtractInt(vb, "confirmations"), kReorgTipNew - h_shared + 1);
    BOOST_CHECK_NE(vb.find(T.GetHex()), std::string::npos);
}

// Multi-txid proof: one verdict for every witnessed txid, keyed to the block.
BOOST_AUTO_TEST_CASE(verifytxoutproof_multi_txid_proof_verdict_is_the_blocks) {
    IntegrationFixture fix("vtxop_multi");
    fix.BuildChain(kReorgN);
    const SharedTxReorg r = PlantSharedTxReorg(fix, kReorgN, kReorgFork, kReorgTipNew);
    const uint256 T = r.shared_tx->GetHash();
    const int h_shared = kReorgFork + 1;

    // A witnesses {coinbase_A, T}: refused as a whole.
    const std::string proof_a = ProofHex(fix, {r.abandoned_cb->GetHash(), T}, r.abandoned_hash);
    BOOST_CHECK_EXCEPTION(CRPCServer::RPC_VerifyTxOutProof(VerifyParams(proof_a)),
                          std::runtime_error, IsBlockNotFoundInChain);

    // B witnesses {coinbase_B, T}: verifies, both txids returned, one verdict.
    const std::string proof_b = ProofHex(fix, {r.active_cb->GetHash(), T}, r.active_hash);
    const std::string vb = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(proof_b));
    BOOST_TEST_MESSAGE("verifytxoutproof(B, 2 txids) = " << vb);
    BOOST_CHECK_NE(vb.find(r.active_cb->GetHash().GetHex()), std::string::npos);
    BOOST_CHECK_NE(vb.find(T.GetHex()), std::string::npos);
    BOOST_CHECK_EQUAL(CountOccurrences(vb, "\"in_active_chain\":"), 1u);
    BOOST_CHECK_NE(vb.find("\"in_active_chain\":true"), std::string::npos);
    BOOST_CHECK_EQUAL(ExtractInt(vb, "confirmations"), kReorgTipNew - h_shared + 1);
}

// A proof naming a block this node has never seen: refused (Core: the
// LookupBlockIndex-null arm of the same throw). The proof is otherwise
// well-formed -- a real proof with its 32-byte block hash overwritten -- so
// the refusal is the membership check's, not a parse error's.
BOOST_AUTO_TEST_CASE(verifytxoutproof_unknown_block_refused) {
    IntegrationFixture fix("vtxop_unknown");
    fix.BuildChain(kReorgN);
    const uint256& txid = fix.per_height_tx[1]->GetHash();
    std::string hex = ProofHex(fix, {txid}, fix.per_height_hash[1]);
    // Control: the unmodified proof verifies (so the parse is sound).
    const std::string ok = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(hex));
    BOOST_REQUIRE_NE(ok.find("\"in_active_chain\":true"), std::string::npos);
    BOOST_CHECK_EQUAL(ExtractInt(ok, "confirmations"), kReorgN - 1);
    uint256 unknown;
    std::memset(unknown.data, 0x77, 32);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(unknown) == nullptr);
    hex.replace(0, 64, std::string(64, '7'));
    BOOST_CHECK_EXCEPTION(CRPCServer::RPC_VerifyTxOutProof(VerifyParams(hex)),
                          std::runtime_error, IsBlockNotFoundInChain);
}

// ===========================================================================
// verifytxoutproof checks the reconstructed merkle root against the proof
// block's header root (COORD ruling under D-DIL-2026-09-19-1, Core parity).
// Once item 1 made the RPC say "in_active_chain": true, a hand-made proof
// naming a real active block with arbitrary txids would have been vouched
// for unless the caller compared roots. A mismatch now returns Core's empty
// result `[]`, never the success-shaped object.
// ===========================================================================

namespace {

// The proof carries each uint256 as its raw 32 bytes, hex-encoded in order.
std::string RawHex(const uint256& h) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 32; ++i) {
        out.push_back(kDigits[h.data[i] >> 4]);
        out.push_back(kDigits[h.data[i] & 0x0F]);
    }
    return out;
}

// Replace the single occurrence of `from`'s raw hex in `proof` with `to`'s.
std::string SwapHashInProof(std::string proof, const uint256& from, const uint256& to) {
    const std::string f = RawHex(from);
    const size_t at = proof.find(f, 64);   // skip the leading block hash
    BOOST_REQUIRE_MESSAGE(at != std::string::npos, "hash not in proof: " << from.GetHex());
    BOOST_REQUIRE_MESSAGE(proof.find(f, at + 1) == std::string::npos, "hash twice in proof");
    proof.replace(at, 64, RawHex(to));
    return proof;
}

uint256 FilledHash(uint8_t b) {
    uint256 h;
    std::memset(h.data, b, 32);
    return h;
}

// Height-1 block of fix.BuildChain: vtx = {coinbase, per_height_tx[1]}.
CTransactionRef CoinbaseAt(IntegrationFixture& fix, int h) {
    CBlock blk;
    BOOST_REQUIRE(fix.chain_db.ReadBlock(fix.per_height_hash[h], blk));
    std::vector<CTransactionRef> txs;
    std::string err;
    CBlockValidator v;
    BOOST_REQUIRE(v.DeserializeBlockTransactions(blk, txs, err));
    BOOST_REQUIRE_EQUAL(txs.size(), 2u);
    return txs[0];
}

}  // namespace

// (a) + (b) + (c) on one ACTIVE block (height 1, tip 4).
BOOST_AUTO_TEST_CASE(verifytxoutproof_root_mismatch_on_active_block_returns_empty) {
    IntegrationFixture fix("vtxop_root");
    fix.BuildChain(kReorgN);
    const int h = 1;
    const uint256 tx = fix.per_height_tx[h]->GetHash();
    const uint256 cb = CoinbaseAt(fix, h)->GetHash();
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(fix.per_height_hash[h])->IsOnMainChain());
    const std::string good = ProofHex(fix, {tx}, fix.per_height_hash[h]);

    // (b) the valid proof verifies, with its txid and confirmations.
    const std::string ok = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(good));
    BOOST_TEST_MESSAGE("valid proof -> " << ok);
    BOOST_REQUIRE_NE(ok.find("\"in_active_chain\":true"), std::string::npos);
    BOOST_CHECK_EQUAL(ExtractInt(ok, "confirmations"), kReorgN - h);
    BOOST_CHECK_NE(ok.find(tx.GetHex()), std::string::npos);

    // (a) hand-built: the same block hash and tree shape, arbitrary leaves
    // (a made-up txid and a made-up sibling). The tree walks cleanly, but
    // cannot reproduce the block's root.
    std::string forged = SwapHashInProof(good, tx, FilledHash(0x22));
    forged = SwapHashInProof(forged, cb, FilledHash(0x11));
    const std::string r_forged = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(forged));
    BOOST_TEST_MESSAGE("hand-built proof -> " << r_forged);
    BOOST_CHECK_MESSAGE(r_forged.find("\"in_active_chain\":true") == std::string::npos,
                        "a hand-built proof was vouched for as active: " << r_forged);
    BOOST_CHECK_EQUAL(r_forged, "[]");

    // (a') only the sibling hash tampered: the genuine txid is still named.
    const std::string sib = SwapHashInProof(good, cb, FilledHash(0x33));
    BOOST_CHECK_EQUAL(CRPCServer::RPC_VerifyTxOutProof(VerifyParams(sib)), "[]");

    // (c) only the matched txid tampered.
    const std::string bad_txid = SwapHashInProof(good, tx, FilledHash(0x44));
    const std::string r_bad = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(bad_txid));
    BOOST_CHECK_EQUAL(r_bad, "[]");
    BOOST_CHECK_EQUAL(r_bad.find(FilledHash(0x44).GetHex()), std::string::npos);
}

// Order pin (recorded divergence from Core, forced by the wire format): a
// proof that is BOTH root-invalid and names an off-chain block gets the
// active-chain error here (Core, which checks the root first against the
// header inside its proof, would return []). Either way it is rejected.
BOOST_AUTO_TEST_CASE(verifytxoutproof_root_invalid_and_off_chain_throws_first) {
    IntegrationFixture fix("vtxop_order");
    fix.BuildChain(kReorgN);
    PlantReorgBelowTip(fix, kReorgN, kReorgFork, kReorgTipNew);
    const uint256& orphan = fix.per_height_hash[kReorgOrphan];
    BOOST_REQUIRE(!g_chainstate.GetBlockIndex(orphan)->IsOnMainChain());
    const uint256 tx = fix.per_height_tx[kReorgOrphan]->GetHash();
    const std::string tampered =
        SwapHashInProof(ProofHex(fix, {tx}, orphan), tx, FilledHash(0x55));
    BOOST_CHECK_EXCEPTION(CRPCServer::RPC_VerifyTxOutProof(VerifyParams(tampered)),
                          std::runtime_error, IsBlockNotFoundInChain);
}

// Legacy zero merkle root (panel pack 1, raised by the pack builder). A
// block-index record written before the header root entered the record
// format (2025-11-26) loads with hashMerkleRoot == 0. Not expected to occur
// on current chains; defended anyway: the handler takes the root from the
// block body when the index root is zero, and fails closed ([]) when the
// body cannot be read.
//   mutant "nobodyroot" (the fallback removed) -> the VALID proof on the
//   planted legacy record returns [].
BOOST_AUTO_TEST_CASE(verifytxoutproof_legacy_zero_root_falls_back_to_the_block_body) {
    IntegrationFixture fix("vtxop_zeroroot");
    fix.BuildChain(kReorgN);
    const int h = 1;
    const uint256 tx = fix.per_height_tx[h]->GetHash();
    const std::string good = ProofHex(fix, {tx}, fix.per_height_hash[h]);
    {
        // Control: with the real root in the index record the proof verifies.
        const std::string ok = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(good));
        BOOST_REQUIRE_NE(ok.find("\"in_active_chain\":true"), std::string::npos);
    }
    // Plant the legacy record: the index header's root is zero.
    {
        CChainState::MainLockGuard cs(g_chainstate);
        CBlockIndex* pidx = g_chainstate.GetBlockIndex(fix.per_height_hash[h]);
        BOOST_REQUIRE(pidx != nullptr);
        pidx->header.hashMerkleRoot = uint256();
    }
    const std::string ok = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(good));
    BOOST_TEST_MESSAGE("valid proof, zero-root index record -> " << ok);
    BOOST_CHECK_MESSAGE(ok.find("\"in_active_chain\":true") != std::string::npos &&
                        ok.find(tx.GetHex()) != std::string::npos,
                        "a valid proof on a legacy zero-root record was refused: " << ok);
    BOOST_CHECK_EQUAL(ExtractInt(ok, "confirmations"), kReorgN - h);
    // The fallback root is a real root, not a pass: a forged proof still gets [].
    const std::string forged = SwapHashInProof(good, tx, FilledHash(0x22));
    BOOST_CHECK_EQUAL(CRPCServer::RPC_VerifyTxOutProof(VerifyParams(forged)), "[]");
    // Body unreadable (an empty chain DB registered): fail closed, never accept.
    {
        TempDbScope empty_scope("vtxop_zeroroot_empty");
        CBlockchainDB empty_db;
        BOOST_REQUIRE(empty_db.Open(empty_scope.path(), true));
        fix.server->RegisterBlockchain(&empty_db);
        const std::string r = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(good));
        fix.server->RegisterBlockchain(&fix.chain_db);
        BOOST_CHECK_EQUAL(r, "[]");
    }
}

// ===========================================================================
// External panel @ 16b8b807 -- R1 / R8 / R3 (RPC side).
// ===========================================================================

namespace {
std::string HexOf(const std::vector<uint8_t>& v) {
    static const char* kHex = "0123456789abcdef";
    std::string s;
    s.reserve(v.size() * 2);
    for (uint8_t b : v) {
        s.push_back(kHex[b >> 4]);
        s.push_back(kHex[b & 0x0F]);
    }
    return s;
}
}  // namespace

// R8 (verifytxoutproof): a structurally valid proof whose root matches the
// active block's header but which witnesses NO transaction (the root node
// sent as a pruned hash, flag bit 0) returned the success-shaped object
// {"in_active_chain":true,...,"txids":[]}. Core returns an empty array; so
// did this handler's own header comment.
//   CONTROL   the same block's real single-txid proof still verifies.
//   mutant "zeromatchobject" (the empty-match return removed) -> the
//   success-shaped object.
BOOST_AUTO_TEST_CASE(verifytxoutproof_zero_match_returns_empty_array) {
    IntegrationFixture fix("vtxop_zeromatch");
    fix.BuildChain(kReorgN);
    const int h = 1;
    const uint256 tx = fix.per_height_tx[h]->GetHash();
    const std::string ok = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(ProofHex(fix, {tx}, fix.per_height_hash[h])));
    BOOST_REQUIRE_NE(ok.find("\"in_active_chain\":true"), std::string::npos);   // CONTROL
    CBlock block;
    BOOST_REQUIRE(fix.chain_db.ReadBlock(fix.per_height_hash[h], block));
    std::vector<uint8_t> raw;
    raw.insert(raw.end(), fix.per_height_hash[h].data, fix.per_height_hash[h].data + 32);
    const uint32_t n_tx = 2;   // coinbase + one tx (BuildChain)
    for (int i = 0; i < 4; ++i) raw.push_back(static_cast<uint8_t>((n_tx >> (8 * i)) & 0xFF));
    raw.push_back(1);          // one hash: the root itself, pruned
    raw.insert(raw.end(), block.hashMerkleRoot.data, block.hashMerkleRoot.data + 32);
    raw.push_back(1);          // one flag byte
    raw.push_back(0x00);       // bit 0 = the root is not a parent of any match
    const std::string r = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(HexOf(raw)));
    BOOST_TEST_MESSAGE("zero-match proof -> " << r);
    BOOST_CHECK_MESSAGE(r == "[]", "a proof witnessing no transaction got: " << r);
}

// R8 (gettxoutproof): a corrupted txindex was still consulted to pick the
// proof's block, unlike getrawtransaction / gettransaction which skip it.
// It now asks for the blockhash instead.
//   CONTROL   before the corruption the txindex path proves the txid; after
//             it an explicit blockhash still works.
//   mutant "proofusescorrupt" (the IsCorrupted() skip removed) -> a proof
//   is built from the disowned index.
BOOST_AUTO_TEST_CASE(gettxoutproof_skips_a_corrupted_txindex) {
    IntegrationFixture fix("txoutproof_corrupt");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    const int h = 2;
    const uint256 txid = fix.per_height_tx[h]->GetHash();
    const std::string by_index = "{\"txids\":[\"" + txid.GetHex() + "\"]}";
    BOOST_REQUIRE_GT(fix.server->RPC_GetTxOutProof(by_index).size(), 2u);   // CONTROL
    // Corrupt the index without closing it (wrong block at the best height).
    CBlock other = MakeBlock({MakeCoinbaseTx(0xEE)});
    BOOST_CHECK(!g_tx_index->EraseBlock(other, kReorgN - 1, FilledHash(0xEE)));
    BOOST_REQUIRE(g_tx_index->IsCorrupted());
    uint256 fb;
    uint32_t fp = 0;
    // REACHED: the index's DB is still OPEN -- the handler's refusal below is
    // the corruption gate, not a closed database. Panel fold 4 (item 8) made
    // FindTx itself refuse a condemned index (with read_error set, so a
    // caller without a fallback never prints "not found"), so the open-DB
    // fact is read from the counter rather than from a successful lookup.
    const uint64_t closed0 = tx_index_test_hooks::g_db_closed_reads.load();
    bool fx_read_error = false;
    BOOST_CHECK(!g_tx_index->FindTx(txid, fb, fp, &fx_read_error));
    BOOST_CHECK_MESSAGE(fx_read_error, "a condemned index answered \"no such txid\"");
    BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_db_closed_reads.load(), closed0);
    std::string what;
    try {
        fix.server->RPC_GetTxOutProof(by_index);
    } catch (const std::runtime_error& e) {
        what = e.what();
    }
    BOOST_CHECK_MESSAGE(what.find("txindex is corrupted") != std::string::npos,
                        "gettxoutproof consulted a corrupted txindex (error: \"" << what << "\")");
    const std::string explicit_bh = "{\"txids\":[\"" + txid.GetHex() + "\"],\"blockhash\":\"" +
                                    fix.per_height_hash[h].GetHex() + "\"}";
    BOOST_CHECK_GT(fix.server->RPC_GetTxOutProof(explicit_bh).size(), 2u);
}

// R3 (gettxoutproof): FindTx's IO error surfaced as "First txid not found in
// any block". STEP 1 measurement: this handler, unlike getrawtransaction /
// gettransaction, has no tip-walk to fall back to, so it now says the index
// could not be read.
//   mutant "findtxnoreaderr" (FindTx never sets read_error) -> "not found".
BOOST_AUTO_TEST_CASE(gettxoutproof_reports_an_unreadable_txindex) {
    IntegrationFixture fix("txoutproof_readerr");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_findtx_read_failure.store(false); }
    } hook_reset;
    const uint256 txid = fix.per_height_tx[2]->GetHash();
    const std::string by_index = "{\"txids\":[\"" + txid.GetHex() + "\"]}";
    std::string what;
    tx_index_test_hooks::g_force_findtx_read_failure.store(true);
    try {
        fix.server->RPC_GetTxOutProof(by_index);
    } catch (const std::runtime_error& e) {
        what = e.what();
    }
    tx_index_test_hooks::g_force_findtx_read_failure.store(false);
    BOOST_CHECK_MESSAGE(what.find("could not be read") != std::string::npos,
                        "an unreadable txindex was reported as: \"" << what << "\"");
    // A genuine miss still says so.
    std::string miss;
    try {
        fix.server->RPC_GetTxOutProof("{\"txids\":[\"" + FilledHash(0x5A).GetHex() + "\"]}");
    } catch (const std::runtime_error& e) {
        miss = e.what();
    }
    BOOST_CHECK_EQUAL(miss, "First txid not found in any block");
}

// gettxoutproof's siblings: getrawtransaction and (non-wallet) gettransaction on a SYNCED index whose record cannot be
// read. The lookup passed no read_error, so the error read as a plain miss: "No such mempool or blockchain
// transaction". It must say the index could not be read. Controls: a real miss keeps the old text, a hit is unchanged.
//   mutant (the lookup passes no read_error again) -> the forced-failure case reads as a miss.
BOOST_AUTO_TEST_CASE(getrawtransaction_and_gettransaction_report_an_unreadable_txindex) {
    IntegrationFixture fix("lookup_readerr");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    BOOST_REQUIRE(g_tx_index->IsSynced());
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_findtx_read_failure.store(false); }
    } hook_reset;
    const uint256 txid = fix.per_height_tx[2]->GetHash();
    auto errored = [](const std::string& env) { return env.find("\"error\"") != std::string::npos; };
    for (const char* method : {"getrawtransaction", "gettransaction"}) {
        tx_index_test_hooks::g_force_findtx_read_failure.store(true);
        const std::string forced = SendRPCRequest(fix.port, method, TxidParams(txid));
        tx_index_test_hooks::g_force_findtx_read_failure.store(false);
        BOOST_CHECK_MESSAGE(errored(forced), method << ": " << forced);
        BOOST_CHECK_MESSAGE(forced.find("could not be read") != std::string::npos,
                            method << " reported an unreadable txindex as: " << forced);
        BOOST_CHECK_MESSAGE(forced.find("No such mempool or blockchain transaction") == std::string::npos,
                            method << " answered a read error as a miss: " << forced);
        // Control: a genuine miss keeps the old text.
        const std::string miss = SendRPCRequest(fix.port, method, TxidParams(FilledHash(0x5A)));
        BOOST_CHECK_MESSAGE(errored(miss) && miss.find("No such mempool or blockchain transaction") != std::string::npos,
                            method << " miss: " << miss);
        // Control: a hit is unchanged.
        const std::string hit = SendRPCRequest(fix.port, method, TxidParams(txid));
        BOOST_CHECK_MESSAGE(!errored(hit), method << " hit: " << hit);
    }
}

// R1: s_static_rpc_blockchain (verifytxoutproof's legacy zero-root fallback
// source) was withdrawn only in ~CRPCServer. Safe while Stop() joins the
// workers and the node closes the chain DB after Stop(), but the static
// handlers are reachable without a worker; a stopped server must not leave
// its chain DB published. Stop() now withdraws it.
//   CONTROL   while running, a legacy zero-root record verifies via the body.
//   mutant "stopkeepsstatic" (the Stop() withdrawal removed) -> after
//   Stop() the fallback still reads the chain DB and the proof verifies.
BOOST_AUTO_TEST_CASE(rpc_server_stop_withdraws_the_static_chain_db) {
    IntegrationFixture fix("vtxop_stopwithdraw");
    fix.BuildChain(kReorgN);
    const int h = 1;
    const uint256 tx = fix.per_height_tx[h]->GetHash();
    const std::string good = ProofHex(fix, {tx}, fix.per_height_hash[h]);
    {
        CChainState::MainLockGuard cs(g_chainstate);
        CBlockIndex* pidx = g_chainstate.GetBlockIndex(fix.per_height_hash[h]);
        BOOST_REQUIRE(pidx != nullptr);
        pidx->header.hashMerkleRoot = uint256();   // a legacy zero-root record
    }
    const std::string running = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(good));
    BOOST_REQUIRE_NE(running.find("\"in_active_chain\":true"), std::string::npos);   // CONTROL
    fix.server->Stop();
    const std::string stopped = CRPCServer::RPC_VerifyTxOutProof(VerifyParams(good));
    BOOST_CHECK_MESSAGE(stopped == "[]",
                        "a stopped server's chain DB still backed a static handler: " << stopped);
}

// ===========================================================================
// Legacy tip-walk: membership comes from ONE locked snapshot taken AT THE HIT
// (external review on pack 2, finding 2). The walk snapshots
// the tip at the top of the handler and scans block bodies with no lock held;
// a reorg can land in between. The walk used to hard-code
// "in_active_chain": true and confirmations from the stale tip snapshot.
//
// Seam: rpc_test_hooks::g_tipwalk_hit_hook runs on the RPC worker between
// the unlocked scan's hit and the membership read. The hook below lands a
// reorg there (the same pnext rewiring DisconnectTip / ConnectTip do, under
// cs_main). The new branch's block indexes are built on the TEST thread
// beforehand, unlinked; the hook only relinks pnext and moves the tip, so it
// runs no BOOST assertion off the test thread.
// ===========================================================================

namespace {

struct MidWalkReorgPlan {
    std::vector<CBlockIndex*> old_above_fork;   // lose pnext
    CBlockIndex* fork = nullptr;
    std::vector<CBlockIndex*> new_branch;       // bottom-up, unlinked until the hook runs
};
MidWalkReorgPlan g_mid_walk_plan;
std::atomic<int> g_mid_walk_hook_fired{0};

void MidWalkReorgHook() {
    if (g_mid_walk_hook_fired.fetch_add(1) != 0) return;   // one reorg per request
    CChainState::MainLockGuard lock(g_chainstate);
    for (CBlockIndex* p : g_mid_walk_plan.old_above_fork) p->pnext = nullptr;
    CBlockIndex* prev = g_mid_walk_plan.fork;
    for (CBlockIndex* p : g_mid_walk_plan.new_branch) {
        prev->pnext = p;
        prev = p;
    }
    g_chainstate.SetTip(prev);
}

// RAII: arm the hook for one scope; disarm on every exit.
struct TipWalkHookScope {
    TipWalkHookScope() {
        g_mid_walk_hook_fired.store(0);
        rpc_test_hooks::g_tipwalk_hit_hook.store(&MidWalkReorgHook);
    }
    ~TipWalkHookScope() { rpc_test_hooks::g_tipwalk_hit_hook.store(nullptr); }
};

void CheckMidWalkReorgReportsOffChain(const std::string& method) {
    IntegrationFixture fix("midwalk_" + method);
    fix.BuildChain(kReorgN);                 // [0..4], tip 4
    g_tx_index.reset();                      // no index: the block is reached by its hash

    // Pre-build the new branch (kReorgFork, kReorgTipNew], unlinked.
    g_mid_walk_plan = MidWalkReorgPlan{};
    g_mid_walk_plan.fork = g_chainstate.GetBlockIndex(fix.per_height_hash[kReorgFork]);
    BOOST_REQUIRE(g_mid_walk_plan.fork != nullptr);
    for (int h = kReorgFork + 1; h < kReorgN; ++h) {
        g_mid_walk_plan.old_above_fork.push_back(
            g_chainstate.GetBlockIndex(fix.per_height_hash[h]));
    }
    CBlockIndex* prev = g_mid_walk_plan.fork;
    for (int h = kReorgFork + 1; h <= kReorgTipNew; ++h) {
        uint256 hash = HashForHeight(h);
        hash.data[30] = 0xEE;
        CBlock block = MakeBlock({MakeCoinbaseTx(static_cast<uint8_t>(0xC0 + h)),
                                  MakeUniqueTx(static_cast<uint8_t>(0x90 + h), 0x77)});
        block.hashPrevBlock = prev->GetBlockHash();
        BOOST_REQUIRE(fix.chain_db.WriteBlock(hash, block));
        auto pidx = std::make_unique<CBlockIndex>();
        pidx->header.hashMerkleRoot = block.hashMerkleRoot;
        pidx->nHeight = h;
        pidx->phashBlock = hash;
        pidx->pprev = prev;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(pidx)));
        g_mid_walk_plan.new_branch.push_back(raw);
        prev = raw;
    }
    // Premise: before the request the queried block IS active (below the tip).
    BOOST_REQUIRE(g_chainstate.GetTip()->GetBlockHash() == fix.per_height_hash[kReorgN - 1]);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(fix.per_height_hash[kReorgOrphan])->IsOnMainChain());

    const uint256& txid = fix.per_height_tx[kReorgOrphan]->GetHash();
    // No index: the block is reached through its caller-supplied hash.
    const uint256& qhash = fix.per_height_hash[kReorgOrphan];
    const std::string params = (method == "getrawtransaction") ? TxidParamsAt(txid, true, qhash)
                                                                : TxidParamsAt(txid, qhash);
    std::string result;
    {
        TipWalkHookScope armed;
        result = ExtractResult(SendRPCRequest(fix.port, method, params));
    }
    // REACHED: the hook ran exactly once (the reorg landed between the
    // snapshot and the membership read), and the walk found the tx in the
    // block the reorg abandoned.
    BOOST_REQUIRE_EQUAL(g_mid_walk_hook_fired.load(), 1);
    BOOST_REQUIRE_MESSAGE(!result.empty(), method << ": no result");
    BOOST_REQUIRE_NE(result.find(fix.per_height_hash[kReorgOrphan].GetHex()), std::string::npos);
    BOOST_REQUIRE(!g_chainstate.GetBlockIndex(fix.per_height_hash[kReorgOrphan])->IsOnMainChain());
    BOOST_TEST_MESSAGE(method << " mid-walk reorg json=" << result);

    BOOST_CHECK_MESSAGE(result.find("\"in_active_chain\":false") != std::string::npos,
                        method << ": a block abandoned mid-walk reported active: " << result);
    BOOST_CHECK_EQUAL(ExtractInt(result, "confirmations"), 0);
    BOOST_CHECK_EQUAL(ExtractInt(result, "blockheight"), kReorgOrphan);
    BOOST_CHECK_EQUAL(CountOccurrences(result, "\"in_active_chain\":"), 1u);
}

}  // namespace

BOOST_AUTO_TEST_CASE(tipwalk_reorg_between_snapshot_and_hit_getrawtransaction) {
    CheckMidWalkReorgReportsOffChain("getrawtransaction");
}

BOOST_AUTO_TEST_CASE(tipwalk_reorg_between_snapshot_and_hit_gettransaction) {
    CheckMidWalkReorgReportsOffChain("gettransaction");
}

// ---------------------------------------------------------------------------
// RPCH PR-1 acceptance tests AC-1..AC-5 (L353): the transaction lookup never
// walks the chain. Every case counts block reads through the reader seam.
// ---------------------------------------------------------------------------
namespace {

struct CountingLookup {
    IntegrationFixture& fix;
    int reads{0};
    bool Run(const uint256& txid, const uint256* block, TxLookupResult& out, std::string& err) {
        reads = 0;
        TxLookupBlockReader rd = [this](const uint256& h, CBlock& b) {
            ++reads;
            return fix.chain_db.ReadBlock(h, b);
        };
        return CRPCServer::LookupTransaction(&fix.mempool, &fix.chain_db, &g_chainstate,
                                             txid, block, out, err, rd);
    }
};

constexpr const char* kCoreNoIndexError = "Use -txindex or provide a block hash";

}  // namespace

// AC-1: no txindex on a 500-block chain: a confirmed txid is refused with
// Core's error, with zero block reads and no measurable scan time.
BOOST_AUTO_TEST_CASE(ac1_no_txindex_confirmed_txid_is_refused_with_zero_reads) {
    IntegrationFixture fix("ac1");
    fix.BuildChain(500);
    g_tx_index.reset();
    CountingLookup cl{fix};
    TxLookupResult out;
    std::string err;
    const uint256 txid = fix.per_height_tx[376]->GetHash();
    const auto t0 = std::chrono::steady_clock::now();
    BOOST_CHECK(!cl.Run(txid, nullptr, out, err));
    const auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK_MESSAGE(err.find(kCoreNoIndexError) != std::string::npos, err);
    BOOST_CHECK_EQUAL(cl.reads, 0);
    BOOST_TEST_MESSAGE("MEASURE ac1 refused in " << ms << " ms, reads=" << cl.reads);
    // And an absent txid reads nothing either.
    BOOST_CHECK(!cl.Run(FilledHash(0xAB), nullptr, out, err));
    BOOST_CHECK_EQUAL(cl.reads, 0);
    // Same through the RPC surface, both methods.
    for (const char* method : {"getrawtransaction", "gettransaction"}) {
        std::string env = SendRPCRequest(fix.port, method, TxidParams(txid, true));
        BOOST_CHECK_EQUAL(env.find("\"result\""), std::string::npos);
        BOOST_CHECK_NE(env.find(kCoreNoIndexError), std::string::npos);
    }
}

// AC-2: a healthy, synced txindex that does not hold the txid: definitive
// miss, Core's text, zero block reads.
BOOST_AUTO_TEST_CASE(ac2_healthy_index_miss_is_definitive_with_zero_reads) {
    IntegrationFixture fix("ac2");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    BOOST_REQUIRE(!g_tx_index->IsCorrupted());
    CountingLookup cl{fix};
    TxLookupResult out;
    std::string err;
    BOOST_CHECK(!cl.Run(FilledHash(0xCD), nullptr, out, err));
    BOOST_CHECK_MESSAGE(err.find("No such mempool or blockchain transaction") != std::string::npos, err);
    BOOST_CHECK_EQUAL(cl.reads, 0);
    // CONTROL: a present txid is found with exactly one read.
    BOOST_REQUIRE(cl.Run(fix.per_height_tx[2]->GetHash(), nullptr, out, err));
    BOOST_CHECK_EQUAL(cl.reads, 1);
    BOOST_CHECK(out.in_active_chain);
}

// AC-3: a corrupted txindex is not served from, not scanned around, and the
// error says what to do. Zero block reads.
BOOST_AUTO_TEST_CASE(ac3_corrupted_index_is_refused_naming_reindex_with_zero_reads) {
    IntegrationFixture fix("ac3");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    CBlock other = MakeBlock({MakeCoinbaseTx(0xEE)});
    BOOST_CHECK(!g_tx_index->EraseBlock(other, kReorgN - 1, FilledHash(0xEE)));
    BOOST_REQUIRE(g_tx_index->IsCorrupted());
    CountingLookup cl{fix};
    TxLookupResult out;
    std::string err;
    BOOST_CHECK(!cl.Run(fix.per_height_tx[2]->GetHash(), nullptr, out, err));
    BOOST_CHECK_MESSAGE(err.find("--reindex") != std::string::npos, err);
    BOOST_CHECK_EQUAL(cl.reads, 0);
}

// AC-4: the caller-supplied block is read, and only it. A block that left
// the active chain still answers, as off-chain with zero confirmations.
BOOST_AUTO_TEST_CASE(ac4_blockhash_reads_exactly_that_block) {
    IntegrationFixture fix("ac4");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    PlantReorgBelowTip(fix, kReorgN, kReorgFork, kReorgTipNew);
    g_tx_index.reset();
    CountingLookup cl{fix};
    TxLookupResult out;
    std::string err;
    const uint256 txid = fix.per_height_tx[kReorgOrphan]->GetHash();
    const uint256 orphan = fix.per_height_hash[kReorgOrphan];
    BOOST_REQUIRE(cl.Run(txid, &orphan, out, err));
    BOOST_CHECK_EQUAL(cl.reads, 1);
    BOOST_CHECK(!out.in_active_chain);
    BOOST_CHECK_EQUAL(out.confirmations, 0);
    BOOST_CHECK(out.block_hash == orphan);
    BOOST_CHECK(out.tx->GetHash() == txid);
    // A block that does not contain it: one read, Core's text.
    const uint256 wrong = fix.per_height_hash[1];
    BOOST_CHECK(!cl.Run(txid, &wrong, out, err));
    BOOST_CHECK_EQUAL(cl.reads, 1);
    BOOST_CHECK_MESSAGE(err.find("No such transaction found in the provided block") != std::string::npos, err);
    // An unknown block: no read at all.
    const uint256 unknown = FilledHash(0x99);
    BOOST_CHECK(!cl.Run(txid, &unknown, out, err));
    BOOST_CHECK_EQUAL(cl.reads, 0);
    BOOST_CHECK_MESSAGE(err.find("Block hash not found") != std::string::npos, err);
}

// AC-5: gettransaction keeps its contract: the mempool answer, the txindex
// answer, the blockhash answer, and a malformed blockhash is rejected.
BOOST_AUTO_TEST_CASE(ac5_gettransaction_contract) {
    IntegrationFixture fix("ac5");
    fix.BuildChain(kReorgN);
    SyncIndexThenStop(fix, kReorgN);
    const uint256 txid = fix.per_height_tx[2]->GetHash();
    std::string indexed = SendRPCRequest(fix.port, "gettransaction", TxidParams(txid));
    BOOST_CHECK_NE(indexed.find("\"result\""), std::string::npos);
    BOOST_CHECK_NE(indexed.find(fix.per_height_hash[2].GetHex()), std::string::npos);
    g_tx_index.reset();
    std::string bare = SendRPCRequest(fix.port, "gettransaction", TxidParams(txid));
    BOOST_CHECK_EQUAL(bare.find("\"result\""), std::string::npos);
    BOOST_CHECK_NE(bare.find(kCoreNoIndexError), std::string::npos);
    std::string at = SendRPCRequest(fix.port, "gettransaction",
                                    TxidParamsAt(txid, fix.per_height_hash[2]));
    BOOST_CHECK_NE(at.find("\"result\""), std::string::npos);
    std::string bad = SendRPCRequest(fix.port, "gettransaction",
                                     "{\"txid\":\"" + txid.GetHex() + "\",\"blockhash\":\"xyz\"}");
    BOOST_CHECK_EQUAL(bad.find("\"result\""), std::string::npos);
    BOOST_CHECK_NE(bad.find("blockhash"), std::string::npos);
}

// ---------------------------------------------------------------------------
// Round-1 folds (panel R1).
// ---------------------------------------------------------------------------
namespace {

CDilithiumAddress WalletTestAddress(uint8_t n) {
    std::vector<uint8_t> data(21, n);
    data[0] = 0x1E;
    return CDilithiumAddress::FromData(data);
}

bool Errored(const std::string& env) { return env.find("\"error\"") != std::string::npos; }

// P6 seam: the index finishes syncing in the window between a miss and the
// verdict being chosen.
void P6FinishSyncHook() {
    g_tx_index->StartBackgroundSync();
    WaitForSync(*g_tx_index, std::chrono::seconds(5));
}

}  // namespace

// P1: a confirmed transaction the wallet owns is served from the wallet's own
// record (the height it stored names the ONE block to read) on a node WITHOUT
// txindex -- a wallet receive and a wallet send, through the live RPC, full JSON
// with the wallet sub-object. A wallet record that points at the wrong block is
// not trusted: it falls through to the ordinary lookup and the same refusal.
// Mutation: drop the wallet-first branch => the node refuses both => RED.
BOOST_AUTO_TEST_CASE(p1_wallet_transactions_resolve_without_txindex) {
    IntegrationFixture fix("p1");
    fix.BuildChain(50);
    g_tx_index.reset();
    CWallet wallet;
    fix.server->RegisterWallet(&wallet);

    const uint256 recvTxid = fix.per_height_tx[20]->GetHash();
    const uint256 sendTxid = fix.per_height_tx[30]->GetHash();
    const uint256 otherTxid = fix.per_height_tx[40]->GetHash();
    const CDilithiumAddress mine = WalletTestAddress(7);
    const CDilithiumAddress dest = WalletTestAddress(9);
    BOOST_REQUIRE(wallet.AddTxOut(recvTxid, 0, 1020, mine, 20, false));
    wallet.RecordSentTransaction(sendTxid, dest, 700, 30);
    wallet.UpdateSentTransactionHeight(sendTxid, 30);

    std::string r = SendRPCRequest(fix.port, "gettransaction", TxidParams(recvTxid));
    BOOST_REQUIRE_MESSAGE(!Errored(r), "wallet receive refused without txindex: " << r);
    BOOST_CHECK_NE(r.find(fix.per_height_hash[20].GetHex()), std::string::npos);
    BOOST_CHECK_NE(r.find("\"wallet\":{\"category\":\"receive\""), std::string::npos);
    BOOST_CHECK_NE(r.find("\"confirmations\":30"), std::string::npos);

    std::string s2 = SendRPCRequest(fix.port, "gettransaction", TxidParams(sendTxid));
    BOOST_REQUIRE_MESSAGE(!Errored(s2), "wallet send refused without txindex: " << s2);
    BOOST_CHECK_NE(s2.find(fix.per_height_hash[30].GetHex()), std::string::npos);
    BOOST_CHECK_NE(s2.find("\"wallet\":{\"category\":\"send\""), std::string::npos);
    BOOST_CHECK_NE(s2.find("\"to_address\""), std::string::npos);

    // Control: a confirmed tx the wallet does NOT own is still refused here.
    std::string other = SendRPCRequest(fix.port, "gettransaction", TxidParams(otherTxid));
    BOOST_CHECK(Errored(other));
    BOOST_CHECK_NE(other.find(kCoreNoIndexError), std::string::npos);
    // A stale wallet height (that block does not hold the tx) is not trusted.
    BOOST_REQUIRE(wallet.AddTxOut(otherTxid, 0, 1, mine, 5, false));
    std::string stale = SendRPCRequest(fix.port, "gettransaction", TxidParams(otherTxid));
    BOOST_CHECK(Errored(stale));
    BOOST_CHECK_NE(stale.find(kCoreNoIndexError), std::string::npos);
}

// P3: the blockhash is parsed BEFORE the mempool check. With a block hash the
// mempool is skipped (Core, and LookupTransaction): a mempool tx with a wrong,
// unknown or malformed hash is an error on both RPCs.
// Mutation: mempool early-return before the parse => gettransaction answers => RED.
BOOST_AUTO_TEST_CASE(p3_blockhash_is_parsed_before_the_mempool_check) {
    IntegrationFixture fix("p3");
    fix.BuildChain(4);
    auto mempool_tx = MakeUniqueTx(0xDE, 0xAD);
    std::string add_err;
    BOOST_REQUIRE(fix.mempool.AddTx(mempool_tx, 1000, 1700000000, 4, &add_err, true));
    const uint256 txid = mempool_tx->GetHash();

    for (const char* method : {"gettransaction", "getrawtransaction"}) {
        std::string plain = SendRPCRequest(fix.port, method, TxidParams(txid));
        BOOST_CHECK_MESSAGE(!Errored(plain), method << " plain mempool: " << plain);
        std::string wrong = SendRPCRequest(fix.port, method, TxidParamsAt(txid, fix.per_height_hash[1]));
        BOOST_CHECK_MESSAGE(Errored(wrong) && wrong.find("provided block") != std::string::npos,
                            method << " wrong block: " << wrong);
        std::string unknown = SendRPCRequest(fix.port, method, TxidParamsAt(txid, FilledHash(0xCD)));
        BOOST_CHECK_MESSAGE(Errored(unknown) && unknown.find("Block hash not found") != std::string::npos,
                            method << " unknown block: " << unknown);
        std::string bad = SendRPCRequest(fix.port, method,
                                         "{\"txid\":\"" + txid.GetHex() + "\",\"blockhash\":\"xyz\"}");
        BOOST_CHECK_MESSAGE(Errored(bad) && bad.find("blockhash") != std::string::npos,
                            method << " malformed: " << bad);
    }
    // P14 / Q9: the gettransaction mempool shape is the base shape, unchanged:
    // exactly these three keys with these values.
    std::string shape = SendRPCRequest(fix.port, "gettransaction", TxidParams(txid));
    const nlohmann::json shapeJson = nlohmann::json::parse(shape);
    BOOST_REQUIRE(shapeJson.contains("result"));
    const nlohmann::json& shapeResult = shapeJson["result"];
    BOOST_REQUIRE(shapeResult.is_object());
    std::set<std::string> shapeKeys;
    for (auto it = shapeResult.begin(); it != shapeResult.end(); ++it)
        shapeKeys.insert(it.key());
    const std::set<std::string> wantKeys{"txid", "confirmations", "in_mempool"};
    BOOST_CHECK_MESSAGE(shapeKeys == wantKeys, "mempool-arm keys differ: " << shapeResult.dump());
    BOOST_CHECK_EQUAL(shapeResult.value("txid", ""), txid.GetHex());
    BOOST_CHECK_EQUAL(shapeResult.value("confirmations", -1), 0);
    BOOST_CHECK_EQUAL(shapeResult.value("in_mempool", false), true);
}

// P6: "synced" is sampled BEFORE the index lookup. If the index finishes
// syncing between the miss and the verdict, the answer is still "being
// indexed" (the tx may simply not have been reached), never a definitive miss.
// Mutation: sample after the lookup => definitive "No such mempool or blockchain
// transaction" => RED.
BOOST_AUTO_TEST_CASE(p6_not_synced_verdict_is_sampled_before_the_lookup) {
    IntegrationFixture fix("p6");
    fix.BuildChain(6);
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(fix.idx_scope.path(), &fix.chain_db));
    BOOST_REQUIRE(!g_tx_index->IsSynced());   // not started: the premise

    rpc_test_hooks::g_lookup_index_miss_hook.store(&P6FinishSyncHook);
    CountingLookup cl{fix};
    TxLookupResult out;
    std::string err;
    const bool ok = cl.Run(fix.per_height_tx[3]->GetHash(), nullptr, out, err);
    rpc_test_hooks::g_lookup_index_miss_hook.store(nullptr);
    BOOST_CHECK(!ok);
    BOOST_CHECK_MESSAGE(g_tx_index->IsSynced(), "the hook did not finish the sync");
    BOOST_CHECK_MESSAGE(err.find("still in the process of being indexed") != std::string::npos, err);
    BOOST_CHECK(out.status == TxLookupStatus::NOT_SYNCED);
    g_tx_index->Stop();
}

// P11: the blockhash is read with the JSON parser, not a substring search: a
// string value that merely contains the text "blockhash" is not a parameter,
// and the positional (third) slot of getrawtransaction is honoured.
// P12: the wallet hint rides on the definitive not-found error only.
BOOST_AUTO_TEST_CASE(p11_p12_param_parsing_and_error_hint) {
    IntegrationFixture fix("p11");
    fix.BuildChain(6);
    SyncIndexThenStop(fix, 6);
    const uint256 txid = fix.per_height_tx[2]->GetHash();

    // A decoy inside another field's string value.
    std::string decoy = SendRPCRequest(
        fix.port, "getrawtransaction",
        "{\"txid\":\"" + txid.GetHex() + "\",\"memo\":\"x\\\"blockhash\\\":\\\"zz\\\"\"}");
    BOOST_CHECK_MESSAGE(!Errored(decoy), "substring decoy was read as a parameter: " << decoy);

    // Positional form: [txid, verbose, blockhash]; a wrong block is refused.
    std::string pos_ok = SendRPCRequest(
        fix.port, "getrawtransaction",
        "[\"" + txid.GetHex() + "\",false,\"" + fix.per_height_hash[2].GetHex() + "\"]");
    BOOST_CHECK_MESSAGE(!Errored(pos_ok), pos_ok);
    std::string pos_bad = SendRPCRequest(
        fix.port, "getrawtransaction",
        "[\"" + txid.GetHex() + "\",false,\"" + fix.per_height_hash[1].GetHex() + "\"]");
    BOOST_CHECK_MESSAGE(Errored(pos_bad) && pos_bad.find("provided block") != std::string::npos, pos_bad);
    // A non-string blockhash is a parameter error, not silently ignored.
    std::string num = SendRPCRequest(fix.port, "getrawtransaction",
                                     "{\"txid\":\"" + txid.GetHex() + "\",\"blockhash\":12}");
    BOOST_CHECK_MESSAGE(Errored(num) && num.find("64-character") != std::string::npos, num);

    // P12: a definitive miss (synced index) carries the hint ...
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    std::string miss = SendRPCRequest(fix.port, "getrawtransaction", TxidParams(FilledHash(0xAB)));
    BOOST_CHECK_NE(miss.find("No such mempool or blockchain transaction. Use gettransaction for wallet transactions."),
                   std::string::npos);
    g_tx_index->Stop();
    // ... a node-state error (no index) does not.
    g_tx_index.reset();
    std::string noidx = SendRPCRequest(fix.port, "getrawtransaction", TxidParams(txid));
    BOOST_CHECK_NE(noidx.find(kCoreNoIndexError), std::string::npos);
    BOOST_CHECK_EQUAL(noidx.find("Use gettransaction for wallet transactions"), std::string::npos);
}

// P8: block reads are counted at the lookup's own read statement (every caller
// and every endpoint passes through it, injected reader or not), and checked
// through each public RPC endpoint on the live server: no index => 0 reads, a
// healthy index => exactly 1, a named block => exactly 1.
// Mutation: re-add a block walk (or any extra read) in the lookup => RED here
// for both endpoints and in the REST twin in rest_api_tests.
BOOST_AUTO_TEST_CASE(p8_public_endpoints_read_blocks_only_at_the_counted_boundary) {
    IntegrationFixture fix("p8");
    fix.BuildChain(60);
    const uint256 txid = fix.per_height_tx[7]->GetHash();
    // The counter sits in CBlockchainDB::ReadBlock, which every caller uses:
    // a walk added inside an endpoint, bypassing the lookup, is counted too.
    auto reads = [] { return CBlockchainDB::BlockReadCount(); };

    g_tx_index.reset();
    for (const char* method : {"getrawtransaction", "gettransaction"}) {
        const uint64_t before = reads();
        std::string r = SendRPCRequest(fix.port, method, TxidParams(txid));
        BOOST_CHECK(Errored(r));
        BOOST_CHECK_EQUAL(reads() - before, 0u);
    }
    for (const char* method : {"getrawtransaction", "gettransaction"}) {
        const uint64_t before = reads();
        std::string r = SendRPCRequest(fix.port, method, TxidParamsAt(txid, fix.per_height_hash[7]));
        BOOST_CHECK_MESSAGE(!Errored(r), r);
        BOOST_CHECK_EQUAL(reads() - before, 1u);
    }
    SyncIndexThenStop(fix, 60);
    for (const char* method : {"getrawtransaction", "gettransaction"}) {
        const uint64_t before = reads();
        std::string r = SendRPCRequest(fix.port, method, TxidParams(txid));
        BOOST_CHECK_MESSAGE(!Errored(r), r);
        BOOST_CHECK_EQUAL(reads() - before, 1u);
        const uint64_t beforeMiss = reads();
        std::string miss = SendRPCRequest(fix.port, method, TxidParams(FilledHash(0xAB)));
        BOOST_CHECK(Errored(miss));
        BOOST_CHECK_EQUAL(reads() - beforeMiss, 0u);
    }
}

// ---------------------------------------------------------------------------
// Round-2 folds (panel R2).
// ---------------------------------------------------------------------------

// Q4: getrawtransaction honours a positional verbosity (Core's slot 1: a
// boolean, or the integer 0/1). The exact RESULT TYPE is asserted: a hex string
// for false/0, an object for true/1, with and without a blockhash; any other
// value is refused.
// Mutation: ignore the positional verbosity => [txid,true] answers a string => RED.
BOOST_AUTO_TEST_CASE(q4_getrawtransaction_honours_positional_verbosity)
{
    IntegrationFixture fix("q4");
    fix.BuildChain(6);
    SyncIndexThenStop(fix, 6);
    const std::string txid = fix.per_height_tx[2]->GetHash().GetHex();
    const std::string bh = fix.per_height_hash[2].GetHex();
    auto resultOf = [&](const std::string& params) {
        std::string env = SendRPCRequest(fix.port, "getrawtransaction", params);
        const nlohmann::json j = nlohmann::json::parse(env);
        BOOST_REQUIRE_MESSAGE(j.contains("result"), params << " -> " << env);
        return j["result"];
    };
    const std::string q = "\"" + txid + "\"";
    const std::string qb = "\"" + bh + "\"";
    BOOST_CHECK(resultOf("[" + q + ",false]").is_string());
    BOOST_CHECK(resultOf("[" + q + ",0]").is_string());
    BOOST_CHECK(resultOf("[" + q + ",true]").is_object());
    BOOST_CHECK(resultOf("[" + q + ",1]").is_object());
    BOOST_CHECK(resultOf("[" + q + "]").is_string());
    BOOST_CHECK(resultOf("[" + q + ",null]").is_string());
    BOOST_CHECK(resultOf("[" + q + ",false," + qb + "]").is_string());
    BOOST_CHECK(resultOf("[" + q + ",0," + qb + "]").is_string());
    BOOST_CHECK(resultOf("[" + q + ",true," + qb + "]").is_object());
    BOOST_CHECK(resultOf("[" + q + ",1," + qb + "]").is_object());
    // Anything else is refused, with the reason.
    for (const char* bad : {"2", "-1", "\"yes\"", "1.5", "[]", "{}"}) {
        std::string env = SendRPCRequest(fix.port, "getrawtransaction", "[" + q + "," + bad + "]");
        BOOST_CHECK_MESSAGE(Errored(env) && env.find("verbosity") != std::string::npos,
            "verbosity " << bad << " -> " << env);
    }
    // Named form unchanged.
    BOOST_CHECK(resultOf(TxidParams(fix.per_height_tx[2]->GetHash(), true)).is_object());
    BOOST_CHECK(resultOf(TxidParams(fix.per_height_tx[2]->GetHash(), false)).is_string());
}

// Q5: gettransaction takes its blockhash by name only (Core's has no such
// parameter). A string in positional slot 2 is refused instead of being
// dropped silently; the named form is unchanged.
// Mutation: drop the refusal => the positional hash is ignored and the call
// answers => RED.
BOOST_AUTO_TEST_CASE(q5_gettransaction_refuses_a_positional_blockhash)
{
    IntegrationFixture fix("q5");
    fix.BuildChain(6);
    SyncIndexThenStop(fix, 6);
    const std::string txid = fix.per_height_tx[2]->GetHash().GetHex();
    const std::string wrongBlock = fix.per_height_hash[1].GetHex();
    std::string pos = SendRPCRequest(
        fix.port, "gettransaction", "[\"" + txid + "\",true,\"" + wrongBlock + "\"]");
    BOOST_CHECK_MESSAGE(Errored(pos) &&
            pos.find("blockhash must be passed by name for gettransaction") != std::string::npos,
        pos);
    std::string named = SendRPCRequest(fix.port, "gettransaction",
        TxidParamsAt(fix.per_height_tx[2]->GetHash(), fix.per_height_hash[2]));
    BOOST_CHECK_MESSAGE(!Errored(named), named);
    std::string namedWrong = SendRPCRequest(fix.port, "gettransaction",
        TxidParamsAt(fix.per_height_tx[2]->GetHash(), fix.per_height_hash[1]));
    BOOST_CHECK_MESSAGE(
        Errored(namedWrong) && namedWrong.find("provided block") != std::string::npos, namedWrong);
    // Slots 0 and 1 without a third element keep working positionally.
    std::string two = SendRPCRequest(fix.port, "gettransaction", "[\"" + txid + "\",true]");
    BOOST_CHECK_MESSAGE(!Errored(two), two);
}

// Q6: the txid is read with the JSON parser. A decoy "txid" inside another
// field's string value is not the parameter, in either RPC.
// Mutation: substring search for "txid" => the decoy is read => RED.
BOOST_AUTO_TEST_CASE(q6_txid_is_parsed_not_searched)
{
    IntegrationFixture fix("q6");
    fix.BuildChain(6);
    SyncIndexThenStop(fix, 6);
    const uint256 real = fix.per_height_tx[2]->GetHash();
    const uint256 decoy = fix.per_height_tx[4]->GetHash();
    for (const char* method : {"getrawtransaction", "gettransaction"}) {
        // getrawtransaction answers bare hex unless verbose, and the hex does
        // not name the transaction: ask for the object so the txid is visible.
        const bool raw = std::string(method) == "getrawtransaction";
        const std::string verbose = raw ? ",\"verbose\":true" : "";
        // A string VALUE spelled "txid" comes first: a substring search takes
        // the next quoted string (the decoy) for the parameter.
        const std::string params = "{\"memo\":\"txid\",\"other\":\"" + decoy.GetHex() +
            "\",\"txid\":\"" + real.GetHex() + "\"" + verbose + "}";
        std::string env = SendRPCRequest(fix.port, method, params);
        BOOST_REQUIRE_MESSAGE(!Errored(env), method << " " << env);
        BOOST_CHECK_MESSAGE(env.find(real.GetHex()) != std::string::npos, method << " " << env);
        BOOST_CHECK_MESSAGE(env.find(fix.per_height_hash[4].GetHex()) == std::string::npos,
            method << " read the decoy: " << env);
        // Positional form reads slot 0 only.
        std::string pos = SendRPCRequest(
            fix.port, method, "[\"" + real.GetHex() + "\"" + (raw ? ",true" : "") + "]");
        BOOST_CHECK_MESSAGE(
            !Errored(pos) && pos.find(fix.per_height_hash[2].GetHex()) != std::string::npos,
            method << " " << pos);
    }
}

// Q3: a registered chain state that has no tip cannot answer from the index:
// that is NOT_INITIALIZED (503 on REST), checked AFTER the mempool (a mempool
// transaction is still served) and before the index.
// Mutation: drop the no-tip condition from the gate => NO_INDEX instead of
// NOT_INITIALIZED => RED.
BOOST_AUTO_TEST_CASE(q3_chainstate_without_a_tip_is_not_initialized_after_the_mempool)
{
    IntegrationFixture fix("q3");
    fix.BuildChain(3);
    g_tx_index.reset();
    auto mp = MakeUniqueTx(0xAB, 0xCD);
    std::string add_err;
    BOOST_REQUIRE(fix.mempool.AddTx(mp, 1000, 1700000000, 1, &add_err, true));
    g_chainstate.Cleanup();  // registered, but no block index and no tip
    BOOST_REQUIRE(g_chainstate.GetTip() == nullptr);

    CountingLookup cl{fix};
    TxLookupResult out;
    std::string err;
    BOOST_CHECK(cl.Run(mp->GetHash(), nullptr, out, err));  // mempool first
    BOOST_CHECK(out.in_mempool);
    BOOST_CHECK(!cl.Run(FilledHash(0x77), nullptr, out, err));
    BOOST_CHECK(out.status == TxLookupStatus::NOT_INITIALIZED);
    BOOST_CHECK_MESSAGE(err.find("not initialized") != std::string::npos, err);
    BOOST_CHECK_EQUAL(cl.reads, 0);
}

BOOST_AUTO_TEST_SUITE_END()
