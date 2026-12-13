// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW.
//
// The JSON-RPC server built its response envelopes by concatenating
// client-controlled bytes into JSON string bodies: the method name
// ("Method not found: " + method), the JSON parser's error text (which quotes
// the request body), an unsupported "jsonrpc" value, every handler exception
// message (which often echoes a parameter), and the request id, which
// SerializeResponse wrote between quotes raw -- or with NO quotes when it
// began with a digit or '-'. A '"' or '\' in any of them broke the envelope,
// and `x","result":"pwned` added a member to it.
//
// Every arm here parses what the server sends with a REAL JSON parser, in
// strict mode, plus a duplicate-member check (a parser alone accepts
// {"id":"x","result":"pwned"} -- an injected member is still well-formed
// JSON). "Exactly one well-formed JSON object" is: the parse consumes the
// whole body, every string is valid UTF-8 with its control characters
// escaped, and no object repeats a member name. Substring checks are used
// only on the DECODED message text, never on the wire bytes.
//
// The GOLDEN cases (names ending _byte_identical) pin the exact bytes an
// honest client receives; they use no seam added by this fix and pass
// unchanged against the pre-fix server sources (e7d95ee5). The other cases
// drive each census site with hostile bytes -- over the real HTTP transport
// (HandleClient on a loopback socket), through the production handlers, and
// through the envelope seams added with this fix (SerializeResponseForTest,
// HandleWebSocketRPCMessageForTest).

#include <boost/test/unit_test.hpp>

#include <rpc/server.h>
#include <rpc/auth.h>
#include <3rdparty/json.hpp>
#include <consensus/chain.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <digital_dna/digital_dna.h>
#include <digital_dna/digital_dna_rpc.h>
#include <net/connman.h>
#include <node/block_processing.h>
#include <net/sock.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/mempool.h>
#include <node/utxo_set.h>
#include <net/banman.h>
#include <net/peers.h>
#include <util/base58.h>
#include <util/strencodings.h>
#include <wallet/crypter.h>
#include <wallet/mnemonic.h>
#include <wallet/wallet.h>
#include <uint256.h>
#include <test/rpc_test_fixtures.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <set>
#include <streambuf>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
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

namespace {

using json = nlohmann::json;

// ---------------------------------------------------------------------------
// Strict parsing
// ---------------------------------------------------------------------------

// Printable rendering of wire bytes for failure messages.
std::string Printable(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        if (c >= 0x20 && c < 0x7F) o << static_cast<char>(c);
        else { static const char* hx = "0123456789abcdef"; o << "\\x" << hx[c >> 4] << hx[c & 15]; }
    }
    return o.str();
}

// Parse `text` as exactly ONE JSON value. Returns false (with `why`) if the
// text is not well-formed JSON (trailing bytes, a raw control character, an
// ill-formed UTF-8 sequence, a bad escape...) or if any object in it repeats
// a member name.
bool StrictParse(const std::string& text, json& out, std::string& why) {
    std::vector<std::set<std::string>> open_objects;
    std::string duplicate;
    json::parser_callback_t cb = [&](int /*depth*/, json::parse_event_t ev, json& parsed) -> bool {
        switch (ev) {
            case json::parse_event_t::object_start: open_objects.emplace_back(); break;
            case json::parse_event_t::object_end:
                if (!open_objects.empty()) open_objects.pop_back();
                break;
            case json::parse_event_t::key:
                if (!open_objects.empty() &&
                    !open_objects.back().insert(parsed.get<std::string>()).second &&
                    duplicate.empty()) {
                    duplicate = parsed.get<std::string>();
                }
                break;
            default: break;
        }
        return true;
    };
    try {
        out = json::parse(text, cb, /*allow_exceptions=*/true);
    } catch (const std::exception& e) {
        why = std::string("not well-formed JSON: ") + e.what();
        return false;
    }
    if (!duplicate.empty()) {
        why = "duplicate member \"" + Printable(duplicate) + "\" (an injected member)";
        return false;
    }
    return true;
}

// One JSON-RPC error envelope: exactly {"jsonrpc","error","id"}, the error an
// object with the expected integer code and a string message containing
// `must_contain` (DECODED text), and an id whose JSON serialization -- type
// included -- equals `expected_id`.
void CheckErrorEnvelope(const std::string& body, int code, const json& expected_id,
                        const std::string& must_contain, const std::string& label) {
    json j;
    std::string why;
    BOOST_REQUIRE_MESSAGE(StrictParse(body, j, why),
                          label << ": response is not exactly one well-formed JSON object ("
                                << why << "); body: " << Printable(body));
    BOOST_REQUIRE_MESSAGE(j.is_object(), label << ": not an object: " << Printable(body));
    BOOST_CHECK_MESSAGE(j.size() == 3 && j.contains("jsonrpc") && j.contains("error") && j.contains("id"),
                        label << ": members must be exactly jsonrpc/error/id; body: " << Printable(body));
    BOOST_CHECK_MESSAGE(j.value("jsonrpc", std::string()) == "2.0", label << ": jsonrpc");
    BOOST_REQUIRE_MESSAGE(j.contains("error") && j["error"].is_object(),
                          label << ": error must be an object; body: " << Printable(body));
    const json& err = j["error"];
    BOOST_CHECK_MESSAGE(err.contains("code") && err["code"].is_number_integer() &&
                        err["code"].get<int>() == code,
                        label << ": error code, expected " << code << "; body: " << Printable(body));
    BOOST_REQUIRE_MESSAGE(err.contains("message") && err["message"].is_string(),
                          label << ": error.message must be a string");
    const std::string msg = err["message"].get<std::string>();
    BOOST_CHECK_MESSAGE(msg.find(must_contain) != std::string::npos,
                        label << ": decoded message \"" << Printable(msg)
                              << "\" does not carry the original bytes \"" << Printable(must_contain) << "\"");
    BOOST_REQUIRE(j.contains("id"));
    BOOST_CHECK_MESSAGE(j["id"].dump() == expected_id.dump(),
                        label << ": id came back as " << Printable(j["id"].dump())
                              << ", request sent " << Printable(expected_id.dump()));
}

// Client-controlled strings every arm replays. Each is valid UTF-8 (a JSON
// request cannot carry anything else); ill-formed bytes are covered by the
// raw-body arms, which bypass the JSON encoder.
const std::vector<std::pair<std::string, std::string>>& Hostile() {
    static const std::vector<std::pair<std::string, std::string>> v = {
        {"double-quote", "a\"b"},
        {"backslash", "a\\b"},
        {"trailing-backslash", "x\\"},
        {"control-0x01", std::string("a\x01" "b")},
        {"newline", "a\nb"},
        {"nul", std::string("a\0b", 3)},
        {"non-ascii", "caf\xC3\xA9 \xF0\x9F\x98\x80"},
        {"injection", "x\",\"result\":\"pwned"},
        {"close-object", "x\"}"},
    };
    return v;
}

// Text that travels as an EXCEPTION message reaches the envelope through
// e.what(), a C string, so it ends at the first NUL. That truncation predates
// this fix and is lossy but safe; what these arms pin is that the envelope
// stays one well-formed object and carries every byte e.what() delivers. Ids
// and builder arguments are std::string end to end and keep the NUL.
std::string UpToNul(const std::string& s) { return s.substr(0, s.find('\0')); }

using namespace rpc_test;


std::string Request(const std::string& method, const json& id, bool with_id = true) {
    json r = {{"jsonrpc", "2.0"}, {"method", method}, {"params", json::array()}};
    if (with_id) r["id"] = id;
    return r.dump();
}

// POST `body` with a chosen Authorization header value; return the whole
// HTTP response (status line included).
std::string HttpPostWithAuth(uint16_t port, const std::string& body, const std::string& authValue) {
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
        << "Authorization: " << authValue << "\r\n"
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
    return response;
}

// Everything written to std::cout while alive. Thread-safe: the server's
// worker threads write the lines under test.
class CaptureStdout {
    struct Buf : std::streambuf {
        std::mutex m;
        std::string s;
        int_type overflow(int_type c) override {
            if (c != traits_type::eof()) {
                std::lock_guard<std::mutex> l(m);
                s.push_back(static_cast<char>(c));
            }
            return c;
        }
        std::streamsize xsputn(const char* p, std::streamsize n) override {
            std::lock_guard<std::mutex> l(m);
            s.append(p, static_cast<size_t>(n));
            return n;
        }
    } m_buf;
    std::streambuf* m_old;

public:
    CaptureStdout() : m_old(std::cout.rdbuf(&m_buf)) {}
    ~CaptureStdout() { std::cout.rdbuf(m_old); }
    std::string Text() {
        std::lock_guard<std::mutex> l(m_buf.m);
        return m_buf.s;
    }
};

// A real address and its NUL alias: one interior '1' (digit 0) rewritten to
// '\0' with its predecessor lowered by one. The pre-v4.6.0 base58 decoder read
// '\0' as digit 58 and decoded the alias -- checksum included -- to the
// address's own payload (base58_tests has the arithmetic).
bool NulAliasedAddress(std::string& canonical, std::string& alias) {
    static const std::string kAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    for (uint32_t n = 1; n < 100000; ++n) {
        std::vector<uint8_t> payload{0x1E};
        uint32_t x = n * 2654435761u;
        for (int i = 0; i < 20; ++i) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            payload.push_back(static_cast<uint8_t>(x));
        }
        const std::string addr = EncodeBase58Check(payload);
        for (size_t k = 2; k + 1 < addr.size(); ++k) {
            if (addr[k] != '1' || addr[k - 1] == '1') continue;
            const size_t prev = kAlphabet.find(addr[k - 1]);
            if (prev == std::string::npos || prev == 0) continue;
            canonical = addr;
            alias = addr;
            alias[k - 1] = kAlphabet[prev - 1];
            alias[k] = '\0';
            return true;
        }
    }
    return false;
}

}  // namespace

// LP-7's friend seam (CWallet declares `friend struct LP7EncryptRollbackTester`),
// here with only the one operation this suite needs: store a VALID but WRONG
// BIP39 phrase in the unencrypted wallet's mnemonic slot, so EncryptWallet
// succeeds and lands in the deferred-passphrase state. Same body as the
// standalone wallet_encryption_at_rest_tests' injector (a separate binary).
struct LP7EncryptRollbackTester {
    static bool InjectValidButWrongMnemonic(CWallet& w, const std::string& wrongValidPhrase) {
        if (!w.fIsHDWallet || w.fHDMasterKeyEncrypted) return false;
        if (!CMnemonic::Validate(wrongValidPhrase)) return false;
        std::vector<uint8_t> obfKey(WALLET_CRYPTO_KEY_SIZE);
        std::vector<uint8_t> hdSeed(w.hdMasterKey.seed, w.hdMasterKey.seed + 32);
        DeriveEncryptionKey(hdSeed, "mnemonic", obfKey);
        memory_cleanse(hdSeed.data(), hdSeed.size());
        std::vector<uint8_t> mnIV;
        if (!GenerateIV(mnIV)) { memory_cleanse(obfKey.data(), obfKey.size()); return false; }
        CCrypter mnCrypter;
        if (!mnCrypter.SetKey(obfKey, mnIV)) { memory_cleanse(obfKey.data(), obfKey.size()); return false; }
        std::vector<uint8_t> bytes(wrongValidPhrase.begin(), wrongValidPhrase.end());
        std::vector<uint8_t> cipher;
        const bool ok = mnCrypter.Encrypt(bytes, cipher);
        memory_cleanse(obfKey.data(), obfKey.size());
        if (!ok) return false;
        w.vchEncryptedMnemonic = std::move(cipher);
        w.vchMnemonicIV.assign(mnIV.begin(), mnIV.end());
        w.vchMnemonicMAC.clear();
        return true;
    }
};

BOOST_AUTO_TEST_SUITE(rpc_envelope_tests)

// ---------------------------------------------------------------------------
// Golden: the exact bytes an HONEST client receives. These strings were
// recorded on the pre-fix tree (e7d95ee5) and must not move: the fix changes
// only what a hostile or malformed request gets back. Each is also checked to
// parse, so a golden that was itself broken JSON could not be pinned here.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(honest_requests_are_byte_identical_to_the_pre_fix_server) {
    CChainState chainstate;
    LiveServer live("golden", [&](CRPCServer& s) { s.RegisterChainState(&chainstate); });

    const std::string kNotFound =
        "{\"code\":-32601,\"message\":\"Method not found: nosuchmethod\","
        "\"error_code\":\"RPC-METHOD-NOT-FOUND\",\"recovery_steps\":[\"Check method name spelling\","
        "\"Verify method is available in this version\",\"Use 'help' method to list available methods\"]}";
    const std::string kParseRecovery =
        "\"error_code\":\"RPC-PARSE-ERROR\",\"recovery_steps\":[\"Check JSON syntax\","
        "\"Verify Content-Type is application/json\",\"Ensure request follows JSON-RPC 2.0 format\"]}";

    const std::vector<std::pair<std::string, std::string>> cases = {
        // Unknown method, integer / string / null / absent id.
        {Request("nosuchmethod", 1),
         "{\"jsonrpc\":\"2.0\",\"error\":" + kNotFound + ",\"id\":1}"},
        {Request("nosuchmethod", "req-7"),
         "{\"jsonrpc\":\"2.0\",\"error\":" + kNotFound + ",\"id\":\"req-7\"}"},
        {Request("nosuchmethod", -42),
         "{\"jsonrpc\":\"2.0\",\"error\":" + kNotFound + ",\"id\":-42}"},
        {Request("nosuchmethod", nullptr),
         "{\"jsonrpc\":\"2.0\",\"error\":" + kNotFound + ",\"id\":null}"},
        {Request("nosuchmethod", 0, /*with_id=*/false),
         "{\"jsonrpc\":\"2.0\",\"error\":" + kNotFound + ",\"id\":null}"},
        {Request("nosuchmethod", "caf\xC3\xA9/x"),
         "{\"jsonrpc\":\"2.0\",\"error\":" + kNotFound + ",\"id\":\"caf\xC3\xA9/x\"}"},
        // A success result.
        {Request("getblockcount", 5),
         "{\"jsonrpc\":\"2.0\",\"result\":-1,\"id\":5}"},
        // A method name with a character the validator refuses.
        {Request("get-info", 2),
         "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32700,\"message\":\"Parse error: Invalid character "
         "in method name: '-'\"," + kParseRecovery + ",\"id\":null}"},
        // A handler error whose text carries quotes: `stop` without confirmation.
        // Before the fix the handler hand-escaped them; now the envelope does.
        {Request("stop", 3),
         "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"Server shutdown requires "
         "explicit confirmation. Call with {\\\"confirm\\\": true} to confirm shutdown. This "
         "prevents accidental or unauthorized server termination.\"},\"id\":3}"},
        // A batch.
        {"[" + Request("nosuchmethod", 1) + "," + Request("getblockcount", "b") + "]",
         "[{\"jsonrpc\":\"2.0\",\"error\":" + kNotFound + ",\"id\":1},"
         "{\"jsonrpc\":\"2.0\",\"result\":-1,\"id\":\"b\"}]"},
    };
    for (const auto& c : cases) {
        const std::string got = live.Post(c.first);
        BOOST_CHECK_MESSAGE(got == c.second,
                            "request " << Printable(c.first) << "\n  got      " << Printable(got)
                                       << "\n  expected " << Printable(c.second));
        json j;
        std::string why;
        BOOST_CHECK_MESSAGE(StrictParse(got, j, why), "golden must be JSON: " << why);
    }
}

// gettransaction's not-found text (Core's wording, now that the chain walk is
// gone) goes through the envelope escaper: the wire bytes are the plain text,
// no double escaping.
BOOST_AUTO_TEST_CASE(gettransaction_not_found_text_is_byte_identical) {
    const std::string db_path =
        (std::filesystem::temp_directory_path() /
         ("dil_envelope_txwalk_" + std::to_string(static_cast<long long>(
              std::chrono::steady_clock::now().time_since_epoch().count())))).string();
    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(db_path, true));
    CTxMemPool mempool;
    CChainState chainstate;
    {
        uint256 h;
        h.data[0] = 0xE7;
        auto idx = std::make_unique<CBlockIndex>();
        idx->nHeight = 0;
        idx->phashBlock = h;
        idx->nStatus = CBlockIndex::BLOCK_VALID_HEADER;
        CBlockIndex* raw = idx.get();
        BOOST_REQUIRE(chainstate.AddBlockIndex(h, std::move(idx)));
        chainstate.SetTip(raw);
    }
    {
        LiveServer live("txwalk", [&](CRPCServer& s) {
            s.RegisterMempool(&mempool);
            s.RegisterBlockchain(&db);
            s.RegisterChainState(&chainstate);
        });
        json req = {{"jsonrpc", "2.0"}, {"method", "gettransaction"},
                    {"params", {{"txid", std::string(64, 'a')}}}, {"id", 9}};
        const std::string got = live.Post(req.dump());
        const std::string expected =
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"No such mempool "
            "transaction. Use -txindex or provide a block hash to enable blockchain transaction "
            "queries\"},\"id\":9}";
        BOOST_CHECK_MESSAGE(got == expected, "\n  got      " << Printable(got)
                                                             << "\n  expected " << Printable(expected));
        CheckErrorEnvelope(got, -32603, 9, "No such mempool transaction. Use -txindex", "gettransaction not found");
    }
    chainstate.Cleanup();
    std::error_code ec;
    std::filesystem::remove_all(db_path, ec);
}

// ---------------------------------------------------------------------------
// RESULT-path echoes. A handler's result is embedded VERBATIM in the envelope
// ("result":<handler text>), so a handler that echoes a client parameter
// into its own JSON must escape it. Census (src/rpc/server.cpp): gettopholders
// "prefix", disconnectnode "address", listbannedmiks entries (banmik stores
// its argument unvalidated), listswaps string members (initiateswap /
// acceptswap store their_chain and our_claim_address unvalidated, persisted in
// swaps.json), and the Digital DNA bridge's map->JSON conversion. Every other
// result-path string interpolation in server.cpp either emits server data or
// a value validated before the echo (see the register row for the list).
// These drive the production handler through InvokeRPCForTest and parse the
// handler's text -- exactly what SerializeResponse embeds.
// ---------------------------------------------------------------------------

std::string TempPath(const std::string& tag) {
    return (std::filesystem::temp_directory_path() /
            ("dil_envelope_" + tag + "_" + std::to_string(static_cast<long long>(
                 std::chrono::steady_clock::now().time_since_epoch().count())))).string();
}

// Parse a handler's result text strictly (one value, no duplicate members).
json ParseResult(const std::string& text, const std::string& label) {
    json j;
    std::string why;
    BOOST_REQUIRE_MESSAGE(StrictParse(text, j, why),
                          label << ": handler result is not one well-formed JSON value (" << why
                                << "); text: " << Printable(text));
    return j;
}

// A swap record as SwapStore persists it (atomic_swap.cpp SwapToJson), with
// the two fields initiateswap/acceptswap take from the client unvalidated.
json SwapRecord(const std::string& id, const std::string& their_chain, const std::string& claim) {
    return json{{"swap_id", id}, {"role", 0}, {"state", 0}, {"our_chain", "dilv"},
                {"our_amount", 150000000}, {"our_htlc_txid", std::string(64, 'b')},
                {"our_timeout", 1234}, {"their_chain", their_chain}, {"their_amount", 250000000},
                {"their_htlc_txid", ""}, {"their_htlc_vout", 0}, {"their_timeout", 0},
                {"preimage", ""}, {"hash_lock", std::string(64, 'c')},
                {"our_refund_address", ""}, {"our_claim_address", claim},
                {"their_claim_address", "DTheirClaim"}, {"created_at", 1700000000}};
}

std::string ListSwapsWith(const json& records) {
    const std::string dir = TempPath("swaps");
    std::filesystem::create_directories(dir);
    {
        std::ofstream f(dir + "/swaps.json", std::ios::binary);
        f << json{{"swaps", records}}.dump();
    }
    CRPCServer srv(0);
    srv.SetDataDir(dir);
    const std::string out = srv.InvokeRPCForTest("listswaps", "{}");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    return out;
}

// Golden: honest values come back byte-identical (recorded on e7d95ee5).
BOOST_AUTO_TEST_CASE(result_echoes_of_honest_values_are_byte_identical) {
    // gettopholders with an address-prefix filter, empty UTXO set.
    {
        const std::string dir = TempPath("utxo_golden");
        CUTXOSet utxo;
        BOOST_REQUIRE(utxo.Open(dir));
        CRPCServer srv(0);
        srv.RegisterUTXOSet(&utxo);
        const std::string got = srv.InvokeRPCForTest("gettopholders", json{{"prefix", "DGUP"}}.dump());
        BOOST_CHECK_MESSAGE(got.rfind("{\"holders\":0,\"utxos\":0,\"prefix\":\"DGUP\",\"top\":[", 0) == 0,
                            "gettopholders: " << Printable(got));
        ParseResult(got, "gettopholders golden");
        utxo.Close();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    // listswaps with an honest record.
    {
        const std::string got = ListSwapsWith(json::array({SwapRecord("00aa11bb22cc33dd", "dil", "DOurClaim")}));
        const std::string expected =
            "{\"swaps\":[{\"swap_id\":\"00aa11bb22cc33dd\",\"role\":\"initiator\",\"state\":\"created\","
            "\"our_chain\":\"dilv\",\"their_chain\":\"dil\",\"our_amount\":1.50000000,"
            "\"their_amount\":2.50000000,\"our_htlc_txid\":\"" + std::string(64, 'b') + "\","
            "\"their_htlc_txid\":\"\",\"our_timeout\":1234,\"their_timeout\":0,\"hash_lock\":\"" +
            std::string(64, 'c') + "\",\"our_claim_address\":\"DOurClaim\","
            "\"their_claim_address\":\"DTheirClaim\",\"created_at\":1700000000}],\"count\":1}";
        BOOST_CHECK_MESSAGE(got == expected, "listswaps\n  got      " << Printable(got)
                                                                    << "\n  expected " << Printable(expected));
    }
    // listbannedmiks with an honest (hex) MIK.
    {
        const std::string mik = "c0ffee" + std::string(34, 'e');
        CRPCServer srv(0);
        BOOST_REQUIRE_EQUAL(srv.InvokeRPCForTest("banmik", json{{"mik", mik}}.dump()), "null");
        const std::string got = srv.InvokeRPCForTest("listbannedmiks", "[]");
        UnbanMIK(mik);
        BOOST_CHECK_MESSAGE(got.find("\"" + mik + "\"") != std::string::npos, "listbannedmiks: " << Printable(got));
        ParseResult(got, "listbannedmiks golden");
    }
    // disconnectnode with an honest bare IP and no matching peer.
    {
        g_node_context.connman = std::make_unique<CConnman>();
        CRPCServer srv(0);
        const std::string got = srv.InvokeRPCForTest("disconnectnode", json{{"address", "10.0.0.1"}}.dump());
        g_node_context.connman.reset();
        BOOST_CHECK_EQUAL(got, "{\"address\":\"10.0.0.1\",\"disconnected\":0}");
    }
    // Digital DNA bridge: an unregistered, letter-first MIK.
    {
        digital_dna::DigitalDNARegistry registry;
        digital_dna::DigitalDNARpc dna(registry);
        dna.register_commands();   // what the node mains do before RegisterDNARpc
        CRPCServer srv(0);
        srv.RegisterDNARpc(&dna);
        const std::string mik = "ab" + std::string(38, '1');
        const std::string got = srv.InvokeRPCForTest("getdigitaldnahistory", json{{"mik", mik}}.dump());
        const std::string expected =
            "{\"change_count\":0,\"has_current\":false,\"history\":[],\"mik\":\"" + mik + "\"}";
        BOOST_CHECK_MESSAGE(got == expected, "getdigitaldnahistory\n  got      " << Printable(got)
                                                                               << "\n  expected " << Printable(expected));
    }
}

BOOST_AUTO_TEST_CASE(gettopholders_prefix_echo_is_escaped) {
    const std::string dir = TempPath("utxo");
    CUTXOSet utxo;
    BOOST_REQUIRE(utxo.Open(dir));
    CRPCServer srv(0);
    srv.RegisterUTXOSet(&utxo);
    for (const auto& h : Hostile()) {
        const json r = ParseResult(srv.InvokeRPCForTest("gettopholders", json{{"prefix", h.second}}.dump()),
                                   "gettopholders / " + h.first);
        BOOST_CHECK_MESSAGE(r.value("prefix", std::string("<absent>")) == h.second,
                            "gettopholders / " << h.first << ": prefix did not round-trip");
        BOOST_CHECK(!r.contains("result"));
    }
    utxo.Close();
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

BOOST_AUTO_TEST_CASE(disconnectnode_address_echo_is_escaped) {
    g_node_context.connman = std::make_unique<CConnman>();
    CRPCServer srv(0);
    for (const auto& h : Hostile()) {
        const std::string params = json{{"address", h.second}}.dump();
        const std::string out = srv.InvokeRPCForTest("disconnectnode", params);
        const json r = ParseResult(out, "disconnectnode / " + h.first);
        BOOST_CHECK_MESSAGE(r.is_object() && r.size() == 2 && r.contains("address") && r["address"].is_string() &&
                            r.value("disconnected", -1) == 0,
                            "disconnectnode / " << h.first << ": " << Printable(out));
    }
    // A value with no JSON-special bytes echoes exactly.
    const json r = ParseResult(srv.InvokeRPCForTest("disconnectnode", json{{"address", "caf\xC3\xA9"}}.dump()),
                               "disconnectnode non-ascii");
    BOOST_CHECK(r.value("address", std::string()) == "caf\xC3\xA9");
    g_node_context.connman.reset();
}

BOOST_AUTO_TEST_CASE(listbannedmiks_entry_echo_is_escaped) {
    // banmik now refuses anything but 40 hex characters
    // (banmik_refuses_non_hex_and_stores_lower_case), and the listing still
    // escapes every entry: the check lives in the RPC handler, and BanMIK()
    // itself stores whatever it is given. The entries are therefore inserted
    // with BanMIK() directly, and the set -- which starts with the hard-coded
    // bans -- is restored to exactly what it held.
    const std::vector<std::pair<std::string, std::string>> values = {
        {"ends in '\\' (an escaped '\"')", std::string(39, 'a') + "\""},
        {"control byte", std::string(34, 'b') + "\x01"},
        {"non-ascii", std::string(38, 'c') + "\xC3\xA9"},
    };
    const std::vector<std::string> before = ListBannedMIKs();
    CRPCServer srv(0);
    for (const auto& v : values) {
        BanMIK(v.second);
        const std::string out = srv.InvokeRPCForTest("listbannedmiks", "[]");
        const json r = ParseResult(out, "listbannedmiks / " + v.first);
        bool found = false;
        for (const auto& e : r) {
            if (e.is_string() && e.get<std::string>() == v.second) found = true;
        }
        BOOST_CHECK_MESSAGE(found, "listbannedmiks / " << v.first << ": the entry did not round-trip");
        UnbanMIK(v.second);
    }
    BOOST_CHECK_MESSAGE(ListBannedMIKs() == before, "cleanup: the ban set must be restored");
}

// banmik / unbanmik take exactly 40 HEX characters and store them lower-case.
// The length used to be the only check, so any 40 characters were stored and
// then listed and logged; and ProcessNewBlock looks bans up with the block's
// MIK formatted "%02x", so an upper-case ban was accepted and never matched.
BOOST_AUTO_TEST_CASE(banmik_refuses_non_hex_and_stores_lower_case) {
    const std::vector<std::string> before = ListBannedMIKs();
    CRPCServer srv(0);
    // Each is 40 characters as banmik extracts it (the text between the
    // quotes of the re-serialized params), so only the hex check stands in the way.
    const std::vector<std::pair<std::string, std::string>> refused = {
        {"non-hex letter", std::string(39, 'd') + "g"},
        {"spaces", std::string(40, ' ')},
        {"ends in an escaped quote", std::string(39, 'a') + "\""},
        {"punctuation", std::string(20, 'e') + "!@#$%^&*()" + std::string(10, 'f')},
    };
    for (const auto& v : refused) {
        const std::string params = json{{"mik", v.second}}.dump();
        BOOST_CHECK_THROW(srv.InvokeRPCForTest("banmik", params), std::runtime_error);
        BOOST_CHECK_THROW(srv.InvokeRPCForTest("unbanmik", params), std::runtime_error);
    }
    BOOST_CHECK_MESSAGE(ListBannedMIKs() == before, "a refused banmik/unbanmik changed the ban set");

    const std::string upper = "C0FFEE" + std::string(34, 'E');
    const std::string lower = "c0ffee" + std::string(34, 'e');
    BOOST_REQUIRE_EQUAL(srv.InvokeRPCForTest("banmik", json{{"mik", upper}}.dump()), "null");
    BOOST_CHECK_MESSAGE(IsMIKBanned(lower), "an upper-case banmik must ban the MIK in the form blocks are looked up in");
    BOOST_CHECK(!IsMIKBanned(upper));
    BOOST_REQUIRE_EQUAL(srv.InvokeRPCForTest("unbanmik", json{{"mik", upper}}.dump()), "null");
    BOOST_CHECK_MESSAGE(!IsMIKBanned(lower), "an upper-case unbanmik must remove the ban");
    BOOST_CHECK_MESSAGE(ListBannedMIKs() == before, "cleanup: the ban set must be restored");
}

BOOST_AUTO_TEST_CASE(listswaps_stored_client_values_are_escaped) {
    json records = json::array();
    int n = 0;
    for (const auto& h : Hostile()) {
        records.push_back(SwapRecord("id" + std::to_string(n++), h.second, h.second));
    }
    const std::string out = ListSwapsWith(records);
    const json r = ParseResult(out, "listswaps");
    BOOST_REQUIRE(r.contains("swaps") && r["swaps"].is_array());
    BOOST_REQUIRE_EQUAL(r["swaps"].size(), Hostile().size());
    for (const auto& s : r["swaps"]) {
        const size_t i = static_cast<size_t>(std::stoi(s["swap_id"].get<std::string>().substr(2)));
        BOOST_CHECK_MESSAGE(s["their_chain"].get<std::string>() == Hostile()[i].second &&
                            s["our_claim_address"].get<std::string>() == Hostile()[i].second,
                            "listswaps / " << Hostile()[i].first << ": stored value did not round-trip");
    }
}

// The Digital DNA bridge (RegisterDNARpc) turns each command's
// map<string,string> into JSON. The commands see params cut out of the
// re-serialized JSON by quote-hunting, and echo them ("mik", and
// "Identity not registered: <param>"). A value that the bridge's old sniff
// took for a JSON literal went out RAW, and a string value went out between
// quotes unescaped.
BOOST_AUTO_TEST_CASE(dna_bridge_values_are_well_formed) {
    digital_dna::DigitalDNARegistry registry;
    digital_dna::DigitalDNARpc dna(registry);
    dna.register_commands();   // what the node mains do before RegisterDNARpc
    CRPCServer srv(0);
    srv.RegisterDNARpc(&dna);
    // REACHED, not assumed: a command the bridge never registered answers
    // {"error":"unknown method: ..."} from the test seam, which is valid JSON
    // and would pass every check below vacuously.
    auto reached = [](const std::string& cmd, const json& r) {
        return cmd == "getdigitaldna"
            ? (r.contains("message") && r["message"].is_string() &&
               r["message"].get<std::string>().rfind("Identity not registered: ", 0) == 0)
            : (r.contains("mik") && r.contains("change_count"));
    };
    // Vectors chosen to get PAST the commands' hex decoding (hex_to_address
    // runs std::stoi over each character pair and throws on a pair with no
    // hex digit -- the production catch turns that into an error envelope,
    // covered above), so they reach the echo.
    struct Vec { std::string cmd, key, value, why; };
    const std::vector<Vec> vecs = {
        // "ab\"cd" is cut to `ab\` -- a lone trailing backslash that used to
        // escape the closing quote of the member.
        {"getdigitaldna", "address", "ab\"cd", "echo in the error text ends in '\\'"},
        {"getdigitaldnahistory", "mik", "ab\"cd", "echoed mik ends in '\\'"},
        // A digit-first MIK (an honest one!) passed the old sniff and went out
        // unquoted: "mik":0ce86d78... is not JSON.
        {"getdigitaldnahistory", "mik", "0ce86d78" + std::string(32, 'f'), "digit-first hex went out raw"},
        {"getdigitaldnahistory", "mik", "1-2", "digit-first non-number went out raw"},
    };
    for (const auto& v : vecs) {
        std::string out;
        BOOST_REQUIRE_NO_THROW(out = srv.InvokeRPCForTest(v.cmd, json{{v.key, v.value}}.dump()));
        const json r = ParseResult(out, v.cmd + " / " + v.why);
        BOOST_CHECK_MESSAGE(r.is_object() && reached(v.cmd, r),
                            v.cmd << " / " << v.why << ": the echo was not reached: " << Printable(out));
    }
    // Everything the hostile set produces is either a thrown error (handled by
    // the envelope) or a well-formed object that reached the command.
    size_t reached_count = 0;
    for (const auto& h : Hostile()) {
        for (const std::string cmd : {"getdigitaldnahistory", "getdigitaldna"}) {
            const std::string key = (cmd == "getdigitaldna") ? "address" : "mik";
            std::string out;
            try {
                out = srv.InvokeRPCForTest(cmd, json{{key, h.second}}.dump());
            } catch (const std::exception&) {
                continue;
            }
            const json r = ParseResult(out, cmd + " / " + h.first);
            BOOST_CHECK_MESSAGE(reached(cmd, r), cmd << " / " << h.first << ": " << Printable(out));
            ++reached_count;
        }
    }
    BOOST_CHECK_MESSAGE(reached_count > 0, "no hostile value reached a DNA echo");
}

// ---------------------------------------------------------------------------
// ENVELOPE sites: id, parse errors, batch elements, the ExecuteBatchRPC
// per-element sites, the error builders, the WebSocket transport, handler
// exceptions, and the shared escaper.
// ---------------------------------------------------------------------------

// The id round-trips as the SAME JSON value and type, whatever it carries.
BOOST_AUTO_TEST_CASE(http_single_request_id_round_trips_as_same_json_value) {
    LiveServer live;
    for (const auto& h : Hostile()) {
        const std::string body = live.Post(Request("nosuchmethod", h.second));
        CheckErrorEnvelope(body, -32601, json(h.second), "Method not found: nosuchmethod",
                           "string id / " + h.first);
    }
    // Type preservation: a string that LOOKS like a number / null / nothing is
    // still a string. The old serializer sniffed the first character.
    for (const std::string s : {"1", "-7", "12ab", "null", "", "true", "-"}) {
        CheckErrorEnvelope(live.Post(Request("nosuchmethod", s)), -32601, json(s),
                           "Method not found", "string id \"" + s + "\"");
    }
    // Integers are echoed exactly across the whole signed AND unsigned range
    // (the old parser read every integer as int64_t).
    CheckErrorEnvelope(live.Post(Request("nosuchmethod", std::numeric_limits<uint64_t>::max())),
                       -32601, json(std::numeric_limits<uint64_t>::max()), "Method not found", "uint64 max id");
    CheckErrorEnvelope(live.Post(Request("nosuchmethod", std::numeric_limits<int64_t>::min())),
                       -32601, json(std::numeric_limits<int64_t>::min()), "Method not found", "int64 min id");
    CheckErrorEnvelope(live.Post(Request("nosuchmethod", 0)), -32601, json(0), "Method not found", "zero id");
    CheckErrorEnvelope(live.Post(Request("nosuchmethod", nullptr)), -32601, json(nullptr),
                       "Method not found", "null id");
    // A fractional id is REJECTED (as before): echoing it would mean a trip
    // through a binary double, so the id we emitted would not be the id sent.
    CheckErrorEnvelope(live.Post(Request("nosuchmethod", 1.5)), -32700, json(nullptr),
                       "'id' field must be string, number, or null", "fractional id");
    // A string id over 128 characters is rejected with a null id.
    CheckErrorEnvelope(live.Post(Request("nosuchmethod", std::string(129, 'q'))), -32700, json(nullptr),
                       "Request ID too long", "long id");
}

// Parse-error site ("Parse error: " + reason): the reason quotes client bytes.
BOOST_AUTO_TEST_CASE(http_parse_error_envelope_carries_client_bytes_escaped) {
    LiveServer live;
    // (a) The offending method CHARACTER is quoted -- the full UTF-8 sequence.
    const std::vector<std::pair<std::string, std::string>> method_cases = {
        {"a\"b", "'\"'"},
        {"a\\b", "'\\'"},
        {std::string("a\x01" "b"), std::string("'\x01'")},
        {"a\nb", "'\n'"},
        {"caf\xC3\xA9", "'\xC3\xA9'"},
        {"x\xF0\x9F\x98\x80", "'\xF0\x9F\x98\x80'"},
        {"x\",\"result\":\"pwned", "'\"'"},
    };
    for (const auto& m : method_cases) {
        CheckErrorEnvelope(live.Post(Request(m.first, 1)), -32700, json(nullptr),
                           "Parse error: Invalid character in method name: " + m.second,
                           "method " + Printable(m.first));
    }
    // (b) An unsupported "jsonrpc" value is echoed whole.
    for (const auto& h : Hostile()) {
        json r = {{"jsonrpc", h.second}, {"method", "getblockcount"}, {"id", 1}};
        CheckErrorEnvelope(live.Post(r.dump()), -32700, json(nullptr),
                           "Unsupported JSON-RPC version: " + UpToNul(h.second), "jsonrpc value / " + h.first);
    }
    // (c) Bodies the JSON parser rejects: its message quotes the bytes it
    // read, including '"', '\' and -- for an ill-formed UTF-8 body -- a byte
    // that is not UTF-8 at all. The envelope must stay one JSON object.
    const std::vector<std::pair<std::string, std::string>> raw_bodies = {
        {"bad escape", "{\"method\":\"ab\\q\",\"id\":1}"},
        {"unterminated", "{\"method\":\"a\\\"b"},
        {"invalid utf-8", "{\"method\":\"\xFF\xFE\",\"id\":1}"},
        {"truncated utf-8", "{\"method\":\"\xC3"},
        {"raw control", "{\"method\":\"a\x01" "b\",\"id\":1}"},
    };
    for (const auto& b : raw_bodies) {
        CheckErrorEnvelope(live.Post(b.second), -32700, json(nullptr), "Parse error: JSON parse error",
                           "raw body / " + b.first);
    }
}

// Batch path, end to end: the per-element ids (valid and INVALID elements)
// and the unknown-method element.
BOOST_AUTO_TEST_CASE(http_batch_element_envelopes_are_well_formed) {
    LiveServer live;
    for (const auto& h : Hostile()) {
        // An invalid element (no method) that carries a string id: the old
        // code stored id.dump() and SerializeResponse quoted it AGAIN.
        json invalid = {{"jsonrpc", "2.0"}, {"id", h.second}};
        const std::string batch = "[" + invalid.dump() + "," + Request("nosuchmethod", h.second) + "]";
        const std::string body = live.Post(batch);
        json arr;
        std::string why;
        BOOST_REQUIRE_MESSAGE(StrictParse(body, arr, why),
                              "batch / " << h.first << ": " << why << "; body: " << Printable(body));
        BOOST_REQUIRE_MESSAGE(arr.is_array() && arr.size() == 2, "batch / " << h.first << ": two elements");
        CheckErrorEnvelope(arr[0].dump(), -32600, json(h.second), "Invalid Request",
                           "batch invalid element / " + h.first);
        CheckErrorEnvelope(arr[1].dump(), -32601, json(h.second), "Method not found: nosuchmethod",
                           "batch unknown method / " + h.first);
    }
    // An invalid element's id is echoed only when it is an acceptable id;
    // otherwise null (JSON-RPC 2.0 section 5).
    const std::vector<std::pair<json, json>> ids = {
        {json(7), json(7)},
        {json(std::numeric_limits<uint64_t>::max()), json(std::numeric_limits<uint64_t>::max())},
        {json(nullptr), json(nullptr)},
        {json(true), json(nullptr)},
        {json(1.5), json(nullptr)},
        {json::object({{"a", "b\""}}), json(nullptr)},
        {json::array({1, "x"}), json(nullptr)},
    };
    for (const auto& id : ids) {
        json invalid = {{"jsonrpc", "2.0"}, {"id", id.first}};
        const std::string body = live.Post("[" + invalid.dump() + "]");
        json arr;
        std::string why;
        BOOST_REQUIRE_MESSAGE(StrictParse(body, arr, why),
                              "invalid element id " << id.first.dump() << ": " << why << "; body: " << Printable(body));
        BOOST_REQUIRE(arr.is_array() && arr.size() == 1);
        CheckErrorEnvelope(arr[0].dump(), -32600, id.second, "Invalid Request",
                           "invalid element id " + id.first.dump());
    }
}

// ExecuteBatchRPC's per-element sites, driven through the batch seam with a
// NON-loopback client address (loopback is exempt from per-method rate
// limits) and with method names the HTTP parser would have refused -- the
// defence-in-depth case: the element envelope escapes whatever it is given.
BOOST_AUTO_TEST_CASE(batch_seam_sites_escape_method_and_id) {
    CRPCServer srv(0);
    const std::string perms =
        (std::filesystem::temp_directory_path() /
         ("dil_envelope_seam_perms_" + std::to_string(static_cast<long long>(
              std::chrono::steady_clock::now().time_since_epoch().count())) + ".json")).string();
    BOOST_REQUIRE(srv.InitializePermissions(perms, "testuser", "testpass"));
    // TEST-NET-3 addresses, not loopback. Separate addresses per arm: the
    // rate limiter runs BEFORE the permission check, so arms sharing one
    // address would share (and drain) one token bucket.
    const std::string kIP = "203.0.113.9";
    const std::string kIPRate = "203.0.113.10";

    auto encoded_id = [](const std::string& raw) { return json(raw).dump(); };

    // (1) Method-not-found with a hostile method name and id.
    for (const auto& h : Hostile()) {
        RPCRequest r;
        r.method = "zz" + h.second;
        r.params = "[]";
        r.id = encoded_id(h.second);
        auto out = srv.ExecuteBatchRPCForTest({r}, kIP, "testuser", 0xFFFFFFFF);
        BOOST_REQUIRE_EQUAL(out.size(), 1u);
        CheckErrorEnvelope(srv.SerializeResponseForTest(out[0]), -32601, json(h.second),
                           "Method not found: zz" + h.second, "seam method-not-found / " + h.first);
    }
    // (2) Permission denied (a caller holding no permissions), hostile id.
    for (const auto& h : Hostile()) {
        RPCRequest r;
        r.method = "getblockcount";
        r.params = "[]";
        r.id = encoded_id(h.second);
        auto out = srv.ExecuteBatchRPCForTest({r}, kIP, "testuser", 0u);
        BOOST_REQUIRE_EQUAL(out.size(), 1u);
        CheckErrorEnvelope(srv.SerializeResponseForTest(out[0]), -32000, json(h.second),
                           "Insufficient permissions for method 'getblockcount'",
                           "seam permission-denied / " + h.first);
    }
    // (3) Per-method rate limit: exhaust getblockcount's bucket from one
    // non-loopback address; every element after the bucket is empty is the
    // rate-limit envelope, carrying the hostile id.
    {
        std::vector<RPCRequest> batch;
        for (int i = 0; i < 200; ++i) {
            RPCRequest r;
            r.method = "getblockcount";
            r.params = "[]";
            r.id = encoded_id(Hostile()[i % Hostile().size()].second);
            batch.push_back(r);
        }
        auto out = srv.ExecuteBatchRPCForTest(batch, kIPRate, "testuser", 0xFFFFFFFF);
        BOOST_REQUIRE_EQUAL(out.size(), batch.size());
        size_t limited = 0;
        for (size_t i = 0; i < out.size(); ++i) {
            const std::string wire = srv.SerializeResponseForTest(out[i]);
            if (wire.find("RPC-RATE-LIMIT") == std::string::npos) continue;
            ++limited;
            CheckErrorEnvelope(wire, -32000, json(Hostile()[i % Hostile().size()].second),
                               "Rate limit exceeded for method 'getblockcount'",
                               "seam rate-limit / element " + std::to_string(i));
        }
        BOOST_CHECK_MESSAGE(limited > 0, "the rate-limit arm never reached the rate-limit envelope");
    }
    // (4) A raw, NON-JSON id handed to the serializer (a caller that skipped
    // the id encoder) still comes out as one escaped JSON string.
    for (const auto& h : Hostile()) {
        RPCResponse resp = RPCResponse::Error(-32603, "m", h.second);
        const std::string wire = srv.SerializeResponseForTest(resp);
        json j;
        std::string why;
        BOOST_REQUIRE_MESSAGE(StrictParse(wire, j, why), "raw id / " << h.first << ": " << why
                                                                     << "; body: " << Printable(wire));
        BOOST_CHECK_MESSAGE(j.size() == 3 && j.contains("id") && (j["id"].is_string() || j["id"].is_null()),
                            "raw id / " << h.first << ": " << Printable(wire));
    }
    std::error_code ec;
    std::filesystem::remove(perms, ec);
}

// The error builders take PLAIN TEXT: message, error_code and recovery steps
// are escaped exactly once and decode back to the original bytes.
BOOST_AUTO_TEST_CASE(error_builders_escape_every_text_field_once) {
    CRPCServer srv(0);
    for (const auto& h : Hostile()) {
        for (int structured = 0; structured < 2; ++structured) {
            RPCResponse r = structured
                ? RPCResponse::ErrorStructured(-32000, "m:" + h.second, "1", "c:" + h.second,
                                               {"s1:" + h.second, "s2"})
                : RPCResponse::Error(-32000, "m:" + h.second, "1");
            const std::string wire = srv.SerializeResponseForTest(r);
            CheckErrorEnvelope(wire, -32000, json(1), "m:" + h.second,
                               std::string(structured ? "ErrorStructured / " : "Error / ") + h.first);
            if (structured) {
                json j = json::parse(wire);
                BOOST_CHECK(j["error"]["error_code"].get<std::string>() == "c:" + h.second);
                BOOST_CHECK(j["error"]["recovery_steps"][0].get<std::string>() == "s1:" + h.second);
            }
        }
    }
}

// WebSocket transport: the same envelope, built by HandleWebSocketRPCMessage.
BOOST_AUTO_TEST_CASE(websocket_envelopes_are_well_formed) {
    CRPCServer srv(0);
    // The WebSocket message path now checks per-method permissions and fails
    // closed without a permission store, so install one (legacy mode: the
    // configured user is admin). The seam's session is that user's: the
    // message path checks the user's CURRENT role in the store.
    const std::string perms_path = TempPath("ws_envelope_perms") + ".json";
    BOOST_REQUIRE(srv.InitializePermissions(perms_path, "testuser", "testpass"));
    const std::string user = "testuser";
    for (const auto& h : Hostile()) {
        // Parse error (RPCResponse::Error with the parser's reason).
        json bad_version = {{"jsonrpc", h.second}, {"method", "getblockcount"}, {"id", 1}};
        CheckErrorEnvelope(srv.HandleWebSocketRPCMessageForTest(bad_version.dump(), user), -32700, json(nullptr),
                           "Unsupported JSON-RPC version: " + UpToNul(h.second), "ws jsonrpc / " + h.first);
        // Unknown method with a hostile id.
        CheckErrorEnvelope(srv.HandleWebSocketRPCMessageForTest(Request("nosuchmethod", h.second), user),
                           -32601, json(h.second), "Method not found: nosuchmethod", "ws id / " + h.first);
    }
    CheckErrorEnvelope(srv.HandleWebSocketRPCMessageForTest(Request("caf\xC3\xA9", 4), user), -32700,
                       json(nullptr), "Invalid character in method name: '\xC3\xA9'", "ws non-ascii method");
    CheckErrorEnvelope(srv.HandleWebSocketRPCMessageForTest("{\"method\":\"\xFF\"}", user), -32700,
                       json(nullptr), "JSON parse error", "ws invalid utf-8 body");
}

// Handler exceptions (ExecuteRPC's catch -> RPCResponse::Error) that echo a
// decoded parameter, end to end.
BOOST_AUTO_TEST_CASE(http_handler_exception_echo_is_escaped) {
    CWallet wallet;
    CUTXOSet utxo;   // registered only; the handler throws before touching it
    LiveServer live("handler", [&](CRPCServer& s) {
        s.RegisterWallet(&wallet);
        s.RegisterUTXOSet(&utxo);
    });
    for (const auto& h : Hostile()) {
        json r = {{"jsonrpc", "2.0"}, {"method", "estimatesendfee"},
                  {"params", json::array({h.second, 1.0})}, {"id", 11}};
        CheckErrorEnvelope(live.Post(r.dump()), -32603, json(11),
                           "Invalid Dilithion address: " + UpToNul(h.second), "estimatesendfee / " + h.first);
    }
    // An honest request whose error text carries quotes: before the fix this
    // came back as broken JSON.
    CheckErrorEnvelope(live.Post(Request("setminingaddress", 12)), -32603, json(12),
                       "Usage: setminingaddress \"Dxxx...\"", "setminingaddress usage");
}

// The shared escaper: byte-identical to the loop it replaced for every
// valid-UTF-8 input, and a valid JSON string body for every input.
BOOST_AUTO_TEST_CASE(escapejson_matches_old_loop_on_valid_utf8_and_repairs_the_rest) {
    // Independent oracle: the pre-fix byte loop, written out here.
    auto old_loop = [](const std::string& str) {
        std::ostringstream oss;
        for (char c : str) {
            switch (c) {
                case '"':  oss << "\\\""; break;
                case '\\': oss << "\\\\"; break;
                case '\b': oss << "\\b";  break;
                case '\f': oss << "\\f";  break;
                case '\n': oss << "\\n";  break;
                case '\r': oss << "\\r";  break;
                case '\t': oss << "\\t";  break;
                default: {
                    const unsigned char u = static_cast<unsigned char>(c);
                    if (u < 0x20) {
                        static const char* hx = "0123456789abcdef";
                        oss << "\\u00" << hx[u >> 4] << hx[u & 15];
                    } else {
                        oss << c;
                    }
                }
            }
        }
        return oss.str();
    };
    std::string all_ascii;
    for (int c = 0; c < 0x80; ++c) all_ascii.push_back(static_cast<char>(c));
    for (const std::string s : {all_ascii, std::string("caf\xC3\xA9"), std::string("\xE2\x82\xAC 100"),
                                std::string("\xF0\x9F\x98\x80/\x7F"), std::string()}) {
        BOOST_CHECK_MESSAGE(CRPCServer::EscapeJSON(s) == old_loop(s),
                            "valid UTF-8 must escape exactly as before: " << Printable(s));
    }
    for (const auto& h : Hostile()) {
        BOOST_CHECK(CRPCServer::EscapeJSON(h.second) == old_loop(h.second));
    }
    // Ill-formed UTF-8: the old loop copied the byte into the JSON text (not
    // JSON); the escaper now yields U+FFFD and a string that parses.
    for (const std::string s : {std::string("a\xFF" "b"), std::string("\xC3"), std::string("\xED\xA0\x80"),
                                std::string("x\x80y\xC3(z")}) {
        const std::string wire = "\"" + CRPCServer::EscapeJSON(s) + "\"";
        json j;
        std::string why;
        BOOST_CHECK_MESSAGE(StrictParse(wire, j, why) && j.is_string(),
                            "ill-formed input " << Printable(s) << " -> " << Printable(wire) << ": " << why);
        BOOST_CHECK_MESSAGE(wire.find("\xEF\xBF\xBD") != std::string::npos,
                            "expected U+FFFD for " << Printable(s));
    }
}

// ---------------------------------------------------------------------------
// Audit log (CRPCLogger): JSON-lines files whose string fields carry client
// bytes -- the Authorization header's user name on the AUTH_FAILURE path
// (UNAUTHENTICATED), the method name, and error_message, a slice of the error
// object's JSON text. One call must write exactly one line, and every line
// must be one well-formed JSON object whose fields decode to what was logged.
// ---------------------------------------------------------------------------
std::vector<std::string> ReadLines(const std::string& path) {
    std::ifstream f(path);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(line);
    }
    return lines;
}

BOOST_AUTO_TEST_CASE(audit_log_lines_are_one_json_object_each) {
    const std::string dir = TempPath("auditlog");
    std::filesystem::create_directories(dir);
    const std::string log_path = dir + "/rpc.log";
    const std::string audit_path = dir + "/audit.log";

    std::vector<std::string> names;
    for (const auto& h : Hostile()) names.push_back(h.second);
    // A user name that, written raw, ends its own record and forges a second,
    // "successful" one on the next line.
    names.push_back("x\"}\n{\"timestamp\":\"t\",\"event_type\":\"AUTH_SUCCESS\",\"username\":\"admin");
    names.push_back("a\xFF" "b");   // ill-formed UTF-8 straight from a base64-decoded header

    const std::string error_json =
        RPCResponse::ErrorStructured(-32601, "Method not found: x", "1", "RPC-METHOD-NOT-FOUND",
                                     {"Check method name spelling"}).error;
    {
        CRPCLogger logger(log_path, audit_path, CRPCLogger::LogLevel::INFO);
        for (const auto& n : names) {
            logger.LogSecurityEvent("AUTH_FAILURE", "127.0.0.1", n, "Invalid credentials provided");
        }
        for (const auto& n : names) {
            CRPCLogger::RequestLog r;
            r.client_ip = "127.0.0.1";
            r.username = n;
            r.method = n;
            r.params_hash = "";
            r.success = false;
            r.duration_ms = 1;
            r.error_code = "-32601";
            r.error_message = error_json.substr(0, 200);
            logger.LogRequest(r);
        }
    }   // destructor closes (flushes) the files

    const std::vector<std::string> lines = ReadLines(audit_path);
    BOOST_REQUIRE_MESSAGE(lines.size() == 2 * names.size(),
                          "one call, one line: expected " << 2 * names.size() << " audit lines, read "
                                                          << lines.size());
    for (size_t i = 0; i < lines.size(); ++i) {
        const bool security = i < names.size();
        const size_t k = security ? i : i - names.size();
        json j;
        std::string why;
        BOOST_REQUIRE_MESSAGE(StrictParse(lines[i], j, why) && j.is_object(),
                              "audit line " << i << " is not one well-formed JSON object (" << why
                                            << "): " << Printable(lines[i]));
        const std::string got_user = j.value("username", std::string("<absent>"));
        const std::string sent = names[k];
        const bool valid_utf8 = sent.find('\xFF') == std::string::npos;
        if (valid_utf8) {
            BOOST_CHECK_MESSAGE(got_user == sent, "audit line " << i << ": username did not round-trip: "
                                                                << Printable(got_user));
        } else {
            BOOST_CHECK_MESSAGE(got_user == "a\xEF\xBF\xBD" "b", "ill-formed user name -> U+FFFD");
        }
        if (security) {
            BOOST_CHECK_EQUAL(j.value("event_type", std::string()), "AUTH_FAILURE");
            BOOST_CHECK_EQUAL(j.size(), 5u);
        } else {
            BOOST_CHECK_EQUAL(j.value("error_message", std::string()), error_json.substr(0, 200));
            if (valid_utf8) BOOST_CHECK(j.value("method", std::string()) == sent);
        }
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// Golden: honest audit lines are byte-identical apart from the clock
// (recorded on e7d95ee5).
BOOST_AUTO_TEST_CASE(audit_log_honest_lines_are_byte_identical) {
    const std::string dir = TempPath("auditlog_golden");
    std::filesystem::create_directories(dir);
    const std::string audit_path = dir + "/audit.log";
    {
        CRPCLogger logger("", audit_path, CRPCLogger::LogLevel::INFO);
        logger.LogSecurityEvent("AUTH_FAILURE", "127.0.0.1", "rpcuser", "Invalid credentials provided");
        CRPCLogger::RequestLog r;
        r.client_ip = "127.0.0.1";
        r.username = "rpcuser";
        r.method = "sendtoaddress";
        r.params_hash = "0123456789abcdef";
        r.success = true;
        r.duration_ms = 7;
        logger.LogRequest(r);
    }
    const std::vector<std::string> lines = ReadLines(audit_path);
    BOOST_REQUIRE_EQUAL(lines.size(), 2u);
    const std::string head = "{\"timestamp\":\"";
    const std::vector<std::string> tails = {
        "\",\"event_type\":\"AUTH_FAILURE\",\"client_ip\":\"127.0.0.1\",\"username\":\"rpcuser\","
        "\"details\":\"Invalid credentials provided\"}",
        "\",\"client_ip\":\"127.0.0.1\",\"username\":\"rpcuser\",\"method\":\"sendtoaddress\","
        "\"params_hash\":\"0123456789abcdef\",\"success\":true,\"duration_ms\":7}",
    };
    for (size_t i = 0; i < lines.size(); ++i) {
        const size_t ts_end = lines[i].find('"', head.size());
        BOOST_REQUIRE(lines[i].compare(0, head.size(), head) == 0 && ts_end != std::string::npos);
        BOOST_CHECK_EQUAL(lines[i].substr(ts_end), tails[i]);
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// The escaping is in the LOGGER (FormatSecurityEvent / FormatLogEntry), so it
// covers every caller -- HTTP and WebSocket, the Origin and method a
// WebSocket refusal writes into `details`, a decoded user name. Every string
// field, one at a time, carries a line break and an embedded record-like string: each call
// still writes exactly one line, and the field decodes back to what was sent.
BOOST_AUTO_TEST_CASE(every_audit_log_field_stays_on_one_line) {
    const std::string dir = TempPath("auditlog_fields");
    std::filesystem::create_directories(dir);
    const std::string audit_path = dir + "/audit.log";
    const std::string forged = "x\n{\"event_type\":\"AUTH_SUCCESS\",\"username\":\"admin\"}\r\ny";
    const std::vector<std::string> security_fields = {"event_type", "client_ip", "username", "details"};
    const std::vector<std::string> request_fields = {"client_ip", "username", "method", "params_hash",
                                                     "error_code", "error_message"};
    {
        CRPCLogger logger("", audit_path, CRPCLogger::LogLevel::INFO);
        for (const auto& f : security_fields) {
            logger.LogSecurityEvent(f == "event_type" ? forged : "WS_ORIGIN_REJECTED",
                                    f == "client_ip" ? forged : "127.0.0.1",
                                    f == "username" ? forged : "rpcuser",
                                    f == "details" ? "WebSocket Origin not allowed: " + forged : "d");
        }
        for (const auto& f : request_fields) {
            CRPCLogger::RequestLog r;
            r.client_ip = f == "client_ip" ? forged : "127.0.0.1";
            r.username = f == "username" ? forged : "rpcuser";
            r.method = f == "method" ? forged : "getblockcount";
            r.params_hash = f == "params_hash" ? forged : "0123456789abcdef";
            r.success = false;   // failures always reach the audit file
            r.duration_ms = 1;
            r.error_code = f == "error_code" ? forged : "-32601";
            r.error_message = f == "error_message" ? forged : "m";
            logger.LogRequest(r);
        }
    }
    const std::vector<std::string> lines = ReadLines(audit_path);
    BOOST_REQUIRE_MESSAGE(lines.size() == security_fields.size() + request_fields.size(),
                          "one call, one line: expected " << security_fields.size() + request_fields.size()
                                                          << " lines, read " << lines.size());
    for (size_t i = 0; i < lines.size(); ++i) {
        const bool security = i < security_fields.size();
        const std::string& field = security ? security_fields[i] : request_fields[i - security_fields.size()];
        json j;
        std::string why;
        BOOST_REQUIRE_MESSAGE(StrictParse(lines[i], j, why) && j.is_object(),
                              "line " << i << " (" << field << ") is not one JSON object (" << why << ")");
        const std::string expect = (security && field == "details") ? "WebSocket Origin not allowed: " + forged : forged;
        BOOST_CHECK_MESSAGE(j.value(field, std::string("<absent>")) == expect,
                            field << " did not round-trip: " << Printable(lines[i]));
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// ---------------------------------------------------------------------------
// Result echoes of VALIDATED client values. The rule is "escape all client
// bytes, whatever validated them": address validation admitted an embedded NUL
// until v4.6.0 (base58_tests), and estimatesendfee / setminingaddress /
// getminingaddress then wrote it raw into their JSON. Each site is driven with
// the NUL alias of a real address and must either refuse it or return one
// well-formed result carrying it intact. On the fixed tree the address parser
// refuses it; the echo's own escaping is what keeps the result well-formed if
// any parser admits such bytes again (the D2+D3 double mutant).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(validated_address_echoes_stay_well_formed) {
    std::string canonical, alias;
    BOOST_REQUIRE(NulAliasedAddress(canonical, alias));

    CWallet wallet;
    BOOST_REQUIRE(wallet.GenerateNewKey());
    const CDilithiumAddress own = wallet.GetNewAddress();
    uint256 fund;
    fund.data[0] = 0x5A;
    fund.data[1] = 0xD3;
    BOOST_REQUIRE(wallet.AddTxOut(fund, 0, 50 * 100000000LL, own, 1));
    CUTXOSet utxo;   // registered only; estimatesendfee needs no chain for its estimate
    CRPCServer srv(0);
    srv.RegisterWallet(&wallet);
    srv.RegisterUTXOSet(&utxo);

    // Control: the canonical address reaches the echo, so the alias would too
    // if the parser admitted it.
    {
        const std::string out = srv.InvokeRPCForTest("estimatesendfee", json::array({canonical, 0.5}).dump());
        const json r = ParseResult(out, "estimatesendfee canonical");
        BOOST_REQUIRE_MESSAGE(r.value("address", std::string()) == canonical,
                              "control: the canonical address must come back in the result: " << Printable(out));
    }

    auto check_echo = [&](const std::string& method, const std::string& params, const char* field) {
        std::string out;
        try {
            out = srv.InvokeRPCForTest(method, params);
        } catch (const std::exception&) {
            return;  // refused: nothing echoed
        }
        const json r = ParseResult(out, method + " with a NUL-aliased address");
        BOOST_CHECK_MESSAGE(r.value(field, std::string()) == alias,
                            method << ": the echoed value did not round-trip: " << Printable(out));
    };
    check_echo("estimatesendfee", json::array({alias, 0.5}).dump(), "address");
    // setminingaddress cuts its parameter out of the raw params text, so the
    // byte is delivered raw.
    check_echo("setminingaddress", "[\"" + alias + "\"]", "address");
    {
        const std::string out = srv.InvokeRPCForTest("getminingaddress", "[]");
        ParseResult(out, "getminingaddress");
    }
}

// Each address echo's OWN escape, one at a time. The handlers reach these
// result builders only with an address the fixed base58 validator accepted,
// which never needs escaping -- so through the handlers, removing one echo's
// escape went unnoticed unless the validator was broken too. Driven directly
// with hostile bytes, each builder must return one well-formed object that
// carries the address intact.
BOOST_AUTO_TEST_CASE(each_address_echo_escapes_on_its_own) {
    for (const auto& h : Hostile()) {
        const std::string& a = h.second;
        const json fee = ParseResult(CRPCServer::EstimateSendFeeResult(a, 1, 2, 3, 4), "estimatesendfee / " + h.first);
        BOOST_CHECK_MESSAGE(fee.value("address", std::string()) == a, "estimatesendfee / " << h.first);
        const json set = ParseResult(CRPCServer::SetMiningAddressResult(a), "setminingaddress / " + h.first);
        BOOST_CHECK_MESSAGE(set.value("address", std::string()) == a, "setminingaddress / " << h.first);
        const json get = ParseResult(CRPCServer::GetMiningAddressResult(a), "getminingaddress / " + h.first);
        BOOST_CHECK_MESSAGE(get.value("address", std::string()) == a, "getminingaddress / " << h.first);
        const json con = ParseResult(
            CRPCServer::ConsolidateUTXOsResult("00ff", 2, 3, 2, "1.00000000", "0.00100000", a, 7000),
            "consolidateutxos / " + h.first);
        BOOST_CHECK_MESSAGE(con.value("destination", std::string()) == a, "consolidateutxos / " << h.first);
    }
}

// consolidateutxos end to end: a real consolidation of two wallet coins to an
// explicit destination returns that destination in "destination"; the NUL
// alias of the same address is refused before anything is signed.
BOOST_AUTO_TEST_CASE(consolidateutxos_echoes_its_destination) {
    std::string canonical, alias;
    BOOST_REQUIRE(NulAliasedAddress(canonical, alias));

    // Two 5-coin outputs, funded and registered by the shared fixture (which
    // installs mainnet's chain parameters for its life: signing reads them).
    {
        FundedFixture fx("consolidate");
        CRPCServer& srv = fx.srv;

        std::string refused;
        try {
            srv.InvokeRPCForTest("consolidateutxos", json{{"address", alias}, {"max_inputs", 2}}.dump());
        } catch (const std::exception& e) {
            refused = e.what();
        }
        BOOST_CHECK_MESSAGE(refused.find("Invalid destination address") == 0,
                            "the NUL alias must be refused as a destination: " << Printable(refused));

        std::string out;
        try {
            out = srv.InvokeRPCForTest("consolidateutxos", json{{"address", canonical}, {"max_inputs", 2}}.dump());
        } catch (const std::exception& e) {
            BOOST_FAIL("control: consolidating to a valid address failed: " << e.what());
        }
        const json r = ParseResult(out, "consolidateutxos");
        BOOST_CHECK_MESSAGE(r.value("destination", std::string()) == canonical,
                            "the destination must come back in the result: " << Printable(out));
        BOOST_CHECK_EQUAL(r.value("inputs_consolidated", 0), 2);
    }
}

// The deferred-passphrase NOTE in encryptwallet's result quotes
// "bip39passphrase"; the message is a JSON string and the quotes went out raw,
// so the result was not JSON. (A server-side literal, found by the result-path
// census, not a client echo.)
BOOST_AUTO_TEST_CASE(encryptwallet_deferred_note_is_well_formed) {
    const std::string path = TempPath("encryptwallet_deferred") + ".dat";
    std::remove(path.c_str());
    {
        CWallet w;
        w.SetWalletFile(path);
        std::string mnemonic;
        BOOST_REQUIRE(w.GenerateHDWallet(mnemonic));
        const std::string wrongValid =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absorb";
        BOOST_REQUIRE(mnemonic != wrongValid);
        BOOST_REQUIRE(LP7EncryptRollbackTester::InjectValidButWrongMnemonic(w, wrongValid));
        CRPCServer srv(0);
        srv.RegisterWallet(&w);
        const std::string out =
            srv.InvokeRPCForTest("encryptwallet", json{{"passphrase", "F1EncWallet!WrongValid#2026"}}.dump());
        BOOST_REQUIRE_MESSAGE(w.MigrationDeferredForPassphrase(),
                              "precondition: encryptwallet must land in the deferred-passphrase state");
        const json r = ParseResult(out, "encryptwallet deferred note");
        BOOST_REQUIRE(r.is_string());
        BOOST_CHECK_MESSAGE(r.get<std::string>().find("\"bip39passphrase\"") != std::string::npos,
                            "the note must still name \"bip39passphrase\": " << Printable(out));
    }
    std::remove(path.c_str());
}

// listbanned: a manual ban's key is the string the setban client sent, and the
// list is reloaded from ban storage. Escaped whatever the IP check said.
BOOST_AUTO_TEST_CASE(listbanned_address_echo_is_escaped) {
    g_node_context.peer_manager = std::make_unique<CPeerManager>("");
    CBanManager& banman = g_node_context.peer_manager->GetBanManager();
    for (const auto& h : Hostile()) {
        banman.Ban(h.second, 3600, BanReason::ManuallyBanned);
    }
    CRPCServer srv(0);
    const std::string out = srv.InvokeRPCForTest("listbanned", "[]");
    g_node_context.peer_manager.reset();
    const json r = ParseResult(out, "listbanned");
    BOOST_REQUIRE(r.is_array());
    for (const auto& h : Hostile()) {
        bool found = false;
        for (const auto& e : r) {
            if (e.is_object() && e.value("address", std::string()) == h.second) found = true;
        }
        BOOST_CHECK_MESSAGE(found, "listbanned / " << h.first << ": the entry did not round-trip");
    }
}

// ---------------------------------------------------------------------------
// Plain-text log lines. A client-derived field is written through LogEscape,
// so it cannot end the line and forge the next one.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(logescape_escapes_control_bytes_only) {
    BOOST_CHECK_EQUAL(LogEscape("rpcuser 127.0.0.1 getblockcount"), "rpcuser 127.0.0.1 getblockcount");
    BOOST_CHECK_EQUAL(LogEscape("caf\xC3\xA9"), "caf\xC3\xA9");
    BOOST_CHECK_EQUAL(LogEscape(std::string("a\nb\rc\x1b[31md\x7f" "e\0f", 15)),
                      "a\\x0ab\\x0dc\\x1b[31md\\x7fe\\x00f");
}

BOOST_AUTO_TEST_CASE(failed_auth_username_cannot_forge_a_console_line) {
    LiveServer live;
    RPCAuth::ClearAuthCache();
    // No ':' in it: Basic credentials end the username at the first colon.
    const std::string forged = "[RPC-AUDIT] Successful authentication from 10.9.8.7 (user admin)";
    const std::string user = "intruder\n" + forged;
    const std::string creds = user + ":not-the-password";
    const std::string auth =
        "Basic " + RPCAuth::Base64Encode(reinterpret_cast<const uint8_t*>(creds.data()), creds.size());
    std::string console;
    std::string resp;
    {
        // Nothing asserts inside this scope: Boost writes a failure's text to
        // std::cout, which the capture would swallow.
        CaptureStdout capture;
        resp = HttpPostWithAuth(live.port, Request("getblockcount", 1), auth);
        console = capture.Text();
    }
    BOOST_REQUIRE_MESSAGE(resp.rfind("HTTP/1.1 401", 0) == 0, "precondition: a 401: " << Printable(resp));
    BOOST_CHECK_MESSAGE(console.find("(user: intruder\\x0a" + forged + ")") != std::string::npos,
                        "the failure line must carry the escaped username; console: " << Printable(console));
    BOOST_CHECK_MESSAGE(console.find("\n" + forged) == std::string::npos,
                        "a username's newline forged a console line: " << Printable(console));
}

BOOST_AUTO_TEST_SUITE_END()
