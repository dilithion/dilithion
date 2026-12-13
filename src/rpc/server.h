// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_RPC_SERVER_H
#define DILITHION_RPC_SERVER_H

#include <wallet/wallet.h>
#include <miner/controller.h>
#include <net/net.h>
#include <rpc/ratelimiter.h>
#include <rpc/permissions.h>
#include <rpc/logger.h>
#include <rpc/ssl_wrapper.h>
#include <rpc/websocket.h>
#include <rpc/rest_api.h>
#include <rpc/host_validator.h>

// Forward declarations
namespace x402 { class CFacilitator; }
namespace Attestation { class CSeedAttestationKey; }
class CVDFMiner;
class CASNDatabase;
#include <digital_dna/digital_dna_rpc.h>
#include <script/atomic_swap.h>

#include <string>
#include <sstream>
#include <map>
#include <set>
#include <unordered_set>
#include <mutex>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>
#include <atomic>
#include <queue>
#include <condition_variable>

/**
 * JSON-RPC 2.0 Request
 */
struct RPCRequest {
    std::string jsonrpc;  // Should be "2.0"
    std::string method;
    std::string params;   // JSON string
    // The request id as JSON TEXT, exactly as it is emitted in the response:
    // a string id is stored quoted and escaped ("\"abc\""), an integer id as
    // its decimal digits, a null id as "null"; empty when the request carried
    // no id. ParseRPCRequest / ParseBatchRPCRequest produce it with the JSON
    // serializer, so the response echoes an id of the SAME JSON type
    // (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW). SerializeResponse
    // re-checks it and never emits anything but one JSON scalar.
    std::string id;
    // The address of the connection that carried THIS request (Bitcoin Core's
    // JSONRPCRequest::peerAddr). Set by the dispatch path from the socket --
    // HandleClient for a single request, ExecuteBatchRPC for each batch
    // element, HandleWebSocketRPCMessage from the WebSocket session -- never
    // parsed from the request body. Empty means unknown, and a handler that
    // decides on the caller's address (getmikattestation) refuses it.
    std::string peerAddr;

    RPCRequest() : jsonrpc("2.0") {}
};

/**
 * JSON-RPC 2.0 Response
 */
struct RPCResponse {
    std::string jsonrpc;  // Should be "2.0"
    std::string result;   // JSON string (if success)
    std::string error;    // JSON string (if error)
    std::string id;       // JSON text of the request id (see RPCRequest::id)

    RPCResponse() : jsonrpc("2.0") {}

    static RPCResponse Success(const std::string& result, const std::string& id) {
        RPCResponse resp;
        resp.result = result;
        resp.id = id;
        return resp;
    }

    // `message`, `error_code` and every recovery step are PLAIN TEXT, not JSON:
    // both builders JSON-escape them (CRPCServer::EscapeJSON) when they build
    // the error object. They carry client-controlled bytes -- a method name,
    // a JSON parser's echo of the request body, a handler's echo of a
    // parameter -- so a caller must NOT pre-escape (that would escape twice)
    // and cannot pass JSON markup through them. Defined in server.cpp, after
    // EscapeJSON (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW: these used
    // to concatenate `message` raw).
    static RPCResponse Error(int code, const std::string& message, const std::string& id);

    // UX: Enhanced error response with structured information
    static RPCResponse ErrorStructured(int code, const std::string& message,
                                       const std::string& id,
                                       const std::string& error_code = "",
                                       const std::vector<std::string>& recovery_steps = {});
};

/**
 * RPC Handler function type
 * Takes params JSON string, returns result JSON string
 * Throws std::runtime_error on error
 */
using RPCHandler = std::function<std::string(const std::string&)>;

// TEST-ONLY seam, inert in production: no non-test translation unit writes it
// (it is null unless a test in src/test/ stores a function). The block-resident
// branches of CRPCServer::LookupTransaction (txindex hit, caller-supplied
// block) call it after the block body was read and the txid found in it, and
// BEFORE the block's active-chain membership is resolved under cs_main -- so
// a test can land a reorg in the exact window the earlier tip snapshot cannot
// see (tx_index_integration_tests, tipwalk_reorg_between_snapshot_and_hit_*).
namespace rpc_test_hooks {
extern std::atomic<void (*)()> g_tipwalk_hit_hook;
// Same contract: called by LookupTransaction right after a txindex miss and
// before the miss is classified, so a test can finish the index sync inside
// that window (P6: the "still being indexed" verdict is sampled before the
// lookup, never after).
extern std::atomic<void (*)()> g_lookup_index_miss_hook;
// Counts every block-body read made by CRPCServer::LookupTransaction, whichever
// caller (getrawtransaction, gettransaction, REST /tx) and whether or not a
// test injected its own reader: the lookup has exactly one read statement and
// it increments this. Tests snapshot it around a public request.
extern std::atomic<uint64_t> g_lookup_block_reads;
}

class CTxMemPool;
class CBlockchainDB;
class CChainState;
class CBlock;

// Outcome of CRPCServer::LookupTransaction (getrawtransaction, gettransaction,
// REST /api/v1/tx). `in_mempool` hits carry no block fields.
// Why a lookup failed. MISS is the only definitive "not there" (REST maps it
// to 404); every other value is a statement about the node, not the txid.
enum class TxLookupStatus {
    OK,
    MISS,             // healthy synced index (or the named block) does not hold the txid
    NO_INDEX,         // no txindex and no block hash given
    NOT_SYNCED,       // index still catching up
    INDEX_UNUSABLE,   // corrupted index, or an entry that failed verification
    NOT_INITIALIZED,  // chain state / database not available
    BLOCK_UNAVAILABLE // named block unknown or unreadable
};

namespace rpc {

/**
 * The gate every page that carries a session token goes through. A session
 * token stands for the node's configured RPC credential, so a page may hold one
 * only when the node is not public-API, the socket peer is a loopback address,
 * and the Host header names a loopback host. Checked in this order.
 */
enum class TokenPageGate {
    Allowed,
    PublicApiDisabled,
    NonLoopbackPeer,
    NonLoopbackHost,
};

/** Pure: no sockets, no globals. `request` is the raw HTTP request. */
TokenPageGate CheckTokenPageGate(bool publicAPI,
                                 const std::string& peerIP,
                                 bool hostValidatorReady,
                                 const HostValidator& hostValidator,
                                 const std::string& request);

}  // namespace rpc

struct TxLookupResult {
    TxLookupStatus status{TxLookupStatus::OK};
    CTransactionRef tx;
    bool in_mempool{false};
    uint256 block_hash;
    int height{-1};
    int confirmations{0};
    bool in_active_chain{false};
};

// Block-body reader seam. Empty = CBlockchainDB::ReadBlock. Tests inject a
// counting reader to prove how many block bodies a lookup touched.
using TxLookupBlockReader = std::function<bool(const uint256&, CBlock&)>;

/**
 * RPC Server - Lightweight JSON-RPC 2.0 over HTTP
 *
 * Features:
 * - JSON-RPC 2.0 protocol
 * - HTTP/1.1 transport
 * - Thread-safe request handling
 * - Wallet, mining, and network endpoints
 *
 * Usage:
 *   CRPCServer server(8332);
 *   server.RegisterWallet(&wallet);
 *   server.RegisterMiner(&miner);
 *   server.Start();
 */
class CRPCServer {
private:
    uint16_t m_port;
    std::atomic<bool> m_running{false};
    // v4.6.0 lane E, item E5 (the RPC-lifecycle Stop() re-entrancy row).
    // Held for the WHOLE of Start() and Stop(), joins included. Stop() is reached from main's
    // shutdown sequence and from ~CRPCServer, and used to be reached from the
    // signal handler on its own thread as well. Its old `if (!m_running)
    // return;` let a SECOND caller return while the FIRST was still joining
    // the workers -- so main walked on into index release and database close
    // with a request still executing. Under this mutex a second caller waits
    // for the first caller's joins, then sees m_running false and returns: a
    // Stop() that has returned means no worker is in flight, whoever called it.
    // Two callers also no longer race join() on the same std::thread.
    // NEVER call Start()/Stop() from an RPC worker (the joins would wait on
    // the caller) or from a POSIX signal handler (this mutex is not
    // async-signal-safe) -- both node mains' SignalHandler only set the run
    // flag for exactly that reason.
    std::mutex m_lifecycleMutex;
    // RegisterDNARpc() takes it too, across its guard check, handler writes and
    // RebuildKnownMethods(), so a registration never overlaps serving.
    // Test seams (see the ForTest methods): handlers dispatched, and a peer
    // address HandleClient uses instead of the socket's when non-empty.
    std::atomic<uint64_t> m_handlerDispatchesForTest{0};
    std::mutex m_peerIPOverrideMutex;  // guards m_peerIPOverrideForTest
    std::string m_peerIPOverrideForTest;
    // Requests a worker is serving right now (HandleClient in progress).
    // Observability for the E5 arm and for operators; nothing gates on it.
    std::atomic<size_t> m_requestsInFlight{0};
    std::thread m_serverThread;
    std::thread m_cleanupThread;  // Rate limiter cleanup thread

    // RPC-002: Thread Pool Implementation
    std::vector<std::thread> m_workerThreads;
    // v4.6.0 lane E: every worker holds a LiveThreadScope on this
    // (util/live_thread_count.h); Stop() logs the count it saw.
    std::atomic<int> m_live_workers{0};
    std::queue<int> m_clientQueue;        // Queue of pending client sockets
    // The accept loop is this queue's only producer and the worker pool its
    // only consumer. The queue bounds pending-client descriptor use; it does
    // not replace the select() range guard, which every descriptor must still
    // pass. Accepts beyond the bound are closed at once and
    // counted; see getrpcinfo.dropped_accepts.
    static constexpr size_t MAX_PENDING_RPC_CLIENTS = 256;
    std::atomic<uint64_t> m_droppedAccepts{0};
    std::mutex m_queueMutex;              // Protects client queue
    std::condition_variable m_queueCV;    // Notifies workers of new work
    size_t m_threadPoolSize;              // Number of worker threads (default 8)

    // Component references
    CWallet* m_wallet;
    CMiningController* m_miner;
    class CVDFMiner* m_vdfMiner{nullptr};
    class CTxMemPool* m_mempool;
    class CBlockchainDB* m_blockchain;
    class CUTXOSet* m_utxo_set;
    class CChainState* m_chainstate;
    x402::CFacilitator* m_x402_facilitator{nullptr};

    // Network configuration
    bool m_testnet{false};

    // Data directory (for swap state persistence)
    std::string m_dataDir;

    // Mirror of -persistmempool flag (default true). PR-MP-FIX Finding #8:
    // savemempool RPC handler refuses to dump when this is false, so an
    // operator who explicitly disabled persistence cannot have their
    // on-disk state mutated by any RPC user.
    bool m_persistMempool{true};

    // Atomic swap state store
    SwapStore m_swapStore;

    // Session accepted-blocks counter: # of blocks on the canonical chain
    // mined by our MIK this process lifetime. Incremented when a block
    // connects and its coinbase MIK == ours; decremented when one of our
    // blocks disconnects (tiebreak reorg in VDF lowest-output distribution).
    // Resets on process start.
    std::atomic<uint64_t> m_acceptedSession{0};
    // Network manager placeholder — not yet needed (P2P layer handles networking directly)

    // Perf fix 2026-07-12: RPC_GetHolderCount did a full UTXO-set scan on
    // every call. Holder count only changes when a block connects/disconnects,
    // but the explorer polls this far more often than that — cache the
    // rendered JSON, keyed on the tip's block HASH (not height: a same-height
    // VDF sibling replacement — DilV ShouldReplaceVDFTip / Case 2.5 — swaps
    // in a different coinbase/tx set at an unchanged height, so height alone
    // is not a valid holder-set cache key; port-reviewer GAP-3). Thread pool
    // means concurrent callers need this mutex, not just cs_main, since it's
    // server-local state unrelated to CChainState.
    mutable std::mutex m_holderCountCacheMutex;
    mutable std::string m_holderCountCacheJson;
    mutable uint256 m_holderCountCacheTipHash;
    mutable bool m_holderCountCacheValid{false};

    // RPC handlers
    std::map<std::string, RPCHandler> m_handlers;
    std::mutex m_handlersMutex;

    // The names in m_handlers, answered WITHOUT m_handlersMutex (every handler
    // runs under that lock, so a lookup that took it would wait for whatever
    // handler is running). READ-ONLY WHILE SERVING: it is written only by
    // RebuildKnownMethods(), which runs at the end of the constructor and at the
    // end of RegisterDNARpc (refused once m_running). Those are the only writers
    // of m_handlers too, and both node mains register the DNA commands before
    // Start(), so by the time any connection is served nothing writes the set and
    // concurrent readers need no lock.
    std::unordered_set<std::string> m_knownMethods;
    bool IsKnownMethod(const std::string& method) const { return m_knownMethods.count(method) != 0; }
    void RebuildKnownMethods();
    // True (after a log line, and an assert in a debug build) if m_running is
    // set: the handler table and m_knownMethods are frozen while serving.
    bool RefuseHandlerWriteWhileServing(const char* where) const;

    // (There is deliberately no "current client IP" member. The caller's
    // address travels with each request as RPCRequest::peerAddr: a shared
    // member written by one dispatch path and read by a handler reached from
    // another decided one caller's request on a different caller's address.
    // MIKATTEST-CLIENT-IP-NOT-SET-ON-BATCH-OR-WS.)

    // Rate limiting
    CRateLimiter m_rateLimiter;

    // FIX-014: Role-based access control (RBAC)
    std::unique_ptr<CRPCPermissions> m_permissions;

    // Phase 1: Request logging and auditing
    std::unique_ptr<CRPCLogger> m_logger;

    // Phase 3: SSL/TLS support
    std::unique_ptr<CSSLWrapper> m_ssl_wrapper;
    bool m_ssl_enabled;
    std::map<int, SSL*> m_ssl_connections;  // Map socket to SSL connection
    std::mutex m_ssl_mutex;  // Protects SSL connections map

    // Phase 4: WebSocket server
    std::unique_ptr<class CWebSocketServer> m_websocket_server;
    uint16_t m_websocketPort{0};
    // Origins a browser page may open the WebSocket transport from (lower-case
    // serialized origins, e.g. "https://dash.example:8443"). Holds this
    // listener's own loopback origins plus operator rpcwebsocketorigin=
    // entries; see InitializeWebSocket.
    std::set<std::string> m_websocketOrigins;
    // Anti-DNS-rebinding Host allowlist for the WebSocket port: the RPC
    // allowlist's hosts, but the WebSocket port. Configured in
    // StartWebSocketListener() before the listener thread exists.
    rpc::HostValidator m_wsHostValidator;
    bool m_wsHostValidatorReady{false};

    // Phase 5: REST API for light wallets
    std::unique_ptr<CRestAPI> m_restAPI;
    std::atomic<bool> m_publicAPI{false};  // --public-api flag: bind to 0.0.0.0 instead of 127.0.0.1

    // wallet-rpc-login-restore: anti-DNS-rebinding Host-header allowlist.
    // Configured at Start() from m_port + operator --rpcallowhost entries.
    // Checked as the FIRST gate in HandleClient, above wallet-HTML/OPTIONS/REST.
    rpc::HostValidator m_hostValidator;
    bool m_hostValidatorReady{false};
    std::vector<std::string> m_rpcAllowHosts;  // operator-configured extra hosts

    // wallet-rpc-login-restore: same-origin session token store. The node mints
    // a fresh token into the served wallet HTML; the wallet uses it as its RPC
    // credential. A valid token maps to the configured cookie credentials and
    // runs through the EXISTING RPCAuth + permissions path (no skip-auth).
    std::unique_ptr<rpc::SessionTokenStore> m_sessionTokens;
    std::string m_sessionAuthUser;  // real configured user the token resolves to
    std::string m_sessionAuthPass;  // real configured pass the token resolves to

    // Seed attestation (Phase 2+3): only active on seed nodes (--relay-only + DilV)
    Attestation::CSeedAttestationKey* m_seedAttestationKey{nullptr};
    CASNDatabase* m_asnDatabase{nullptr};
    int m_seedId{-1};  // This seed's index (0-3), or -1 if not a seed
    // H-3 (consolidated): set on a valid seed whose ASN database failed to load.
    // The node stays online for relay/P2P but attestation is NOT registered
    // (m_seedAttestationKey stays null). This flag lets getmikattestation return
    // a DISTINCT "ASN database not loaded" diagnostic instead of the generic
    // "only available on seed nodes", so the degraded state is queryable.
    bool m_seedAttestationAsnDegraded{false};
    int m_seedAttestationDegradedSeedId{-1};  // resolved seed_id for the degraded diagnostic
public:
    // Fix 1 (extreview PR#121): WHY a valid seed is running attestation-degraded.
    // Surfaced by getmikattestation so an operator can tell the two distinct
    // degraded causes apart (and from a plain non-seed).
    enum class SeedDegradedReason {
        NONE,             // not degraded
        NO_ASN,           // ip2asn-v4.tsv failed to load (zero attestation capacity)
        NO_DATACENTER_LIST,  // datacenter-asns.txt empty on a datacenter-ban chain
                             // (IsDatacenterIP would fail open -> datacenter Sybil ban off)
    };
private:
    SeedDegradedReason m_seedAttestationDegradedReason{SeedDegradedReason::NONE};

    // Attestation rate limiting (Sybil defense Phase 0)
    // Rate limits NEW MIK registrations per /24 subnet per day.
    // Re-attestation for previously-seen MIKs (restarts, refreshes) bypasses the limit.
    std::mutex m_attestRateMutex;
    struct SubnetAttestationState {
        int64_t currentDay{0};          // UTC day number for rate limiting new MIKs
        int newMIKsToday{0};            // Count of NEW (distinct) MIKs attested today
        std::map<std::string, int64_t> knownMIKs;  // MIK identity hex -> last attested day
    };
    std::map<std::string, SubnetAttestationState> m_attestationRateLimit;
    int m_attestationMaxPerDay{1};  // configurable via --attestation-rate-limit

    /** Server socket.
     *
     *  ATOMIC because Stop() and ServerThread() touch it concurrently:
     *  Stop() claims the fd and publishes INVALID_SOCKET in ONE exchange,
     *  BEFORE the closesocket (not after -- an earlier draft of this PR
     *  stored after the close, and that trailing store was a latent clobber:
     *  Start() becomes admissible the moment m_running goes false, so a
     *  Start() landing between the close and the store would have had its
     *  fresh listening fd overwritten with INVALID_SOCKET). Meanwhile
     *  ServerThread() reads it as the accept() argument. As a plain `int`
     *  that pairing is a data race and therefore undefined behaviour --
     *  TSan reported it 7 times in one CI run, every report from a fixture
     *  teardown. Atomic matches m_running above, which is already
     *  std::atomic<bool> for the same reason.
     *
     *  ⚠️ WHAT THIS DOES NOT FIX -- do not read the removed race as a
     *  correct shutdown protocol:
     *   1. A file-descriptor REUSE window remains. ServerThread can load a
     *      still-valid fd, Stop() can then close it, and if any other thread
     *      opens a socket that is handed the same fd number, the accept()
     *      lands on an unrelated socket. Closing the fd before joining the
     *      server thread is what leaves that window open, and the ordering
     *      is deliberate: on Windows closesocket() is what unblocks a
     *      blocked accept(), so joining first would deadlock there.
     *      Closing it properly needs an interruptible-accept mechanism
     *      (self-pipe / eventfd, or a non-blocking listener + poll), which
     *      is a larger change than this one.
     *   2. ServerThread's `if (m_running) continue;` on accept() failure has
     *      no backoff, so a PERSISTENT error (EMFILE, say) becomes a 100%
     *      CPU spin rather than a bounded retry.
     *  Both are recorded rather than silently inherited.
     */
    std::atomic<int> m_serverSocket;

    /**
     * Server thread function
     */
    void ServerThread();

    /**
     * Worker thread function (RPC-002)
     * Processes client connections from the queue
     */
    void WorkerThread();

    /**
     * Cleanup thread function (rate limiter maintenance)
     */
    void CleanupThread();

    /**
     * Handle a single client connection
     */
    void HandleClient(int clientSocket);

    /**
     * The ONE place a page session token is created ("" if none can be).
     * Callers have already passed rpc::CheckTokenPageGate.
     */
    std::string MintPageToken();

    /**
     * The 403 a token-carrying page answers when the gate refuses it; also
     * records the refusal. `ui` names the page in the message ("wallet UI",
     * "miner dashboard"), `use` completes "to use the ...", `event` is the
     * security-log event name and `label` the log text's page name.
     */
    std::string TokenPageRefusal(rpc::TokenPageGate gate, const std::string& clientIP,
                                 const std::string& ui, const std::string& use,
                                 const std::string& event, const std::string& label);

    /**
     * Parse HTTP POST request, extract JSON-RPC body
     */
    bool ParseHTTPRequest(const std::string& request, std::string& jsonrpc);

    /**
     * Build HTTP response
     */
    std::string BuildHTTPResponse(const std::string& body);

    /**
     * Build HTTP 401 Unauthorized response
     */
    std::string BuildHTTPUnauthorized();

    /**
     * Extract Authorization header from HTTP request
     */
    bool ExtractAuthHeader(const std::string& request, std::string& authHeader);

    /**
     * Parse JSON-RPC request
     */
    RPCRequest ParseRPCRequest(const std::string& json);

    /**
     * Phase 2: Parse batch JSON-RPC request
     */
    std::vector<RPCRequest> ParseBatchRPCRequest(const std::string& json);

    /**
     * Execute RPC method
     */
    RPCResponse ExecuteRPC(const RPCRequest& request);
    
    /**
     * Phase 2: Execute batch RPC requests
     * @param requests Vector of RPCRequest objects
     * @param clientIP Client IP address (for logging)
     * @param username Username (for logging)
     * @param userPermissions Permissions of authenticated user (defense in depth;
     *        HandleClient also pre-checks the whole batch).
     *        CVE-2026-RPC-AUTH: previously this function defaulted to
     *        ROLE_ADMIN and contained dead "check permissions per request"
     *        comments without actually checking. Now enforced.
     * @return Vector of RPCResponse objects
     */
    std::vector<RPCResponse> ExecuteBatchRPC(const std::vector<RPCRequest>& requests,
                                            const std::string& clientIP,
                                            const std::string& username,
                                            uint32_t userPermissions);

    /**
     * Convert RPCResponse to JSON string
     */
    std::string SerializeResponse(const RPCResponse& response);
    
    /**
     * Phase 2: Serialize batch RPC responses to JSON array string
     * @param responses Vector of RPCResponse objects
     * @return JSON array string
     */
    std::string SerializeBatchResponse(const std::vector<RPCResponse>& responses);

    /**
     * The ONE credential check, shared by every transport (the HTTP request
     * path and the WebSocket opening handshake). Takes the Authorization header
     * VALUE; on OK sets `username` (the real configured user when a session
     * token was presented) and `userPermissions`, and -- when `sessionTokenOut`
     * is non-null and a token was presented -- the token. Records auth
     * failures/successes in the rate limiter and writes the audit and console
     * lines, exactly as the HTTP path always did.
     */
    enum class CredentialCheck {
        OK,
        MALFORMED,         // Authorization value not parseable as Basic credentials
        BAD_TOKEN,         // __token__ with an invalid or expired session token
        BAD_CREDENTIALS,   // wrong user/password (live or cached)
        STORE_DIVERGENCE,  // RPCAuth accepted, CRPCPermissions rejected
        NOT_INITIALIZED,   // permissions subsystem missing after a good password
    };
    CredentialCheck CheckCredentials(const std::string& authHeader, const std::string& clientIP,
                                     std::string& username, uint32_t& userPermissions,
                                     std::string* sessionTokenOut);
    /** The 503 response for STORE_DIVERGENCE / NOT_INITIALIZED (same bytes as before). */
    static std::string BuildCredentialServerError(CredentialCheck result);

    /**
     * The WebSocket transport's opening-handshake policy (installed as the
     * CWebSocketServer handshake callback): lockout, per-IP rate limit, Host
     * allowlist, Origin allowlist, then CheckCredentials. On success fills
     * `session`; on refusal fills `reject` with the HTTP response to send.
     */
    bool CheckWebSocketHandshake(const std::string& rawRequest,
                                 const CWebSocketServer::HandshakeRequest& request,
                                 const std::string& clientIP,
                                 CWebSocketServer::ClientSession& session,
                                 std::string& reject);

    /**
     * The WebSocket transport's JSON-RPC handler, for one message from an
     * authenticated connection: session-token re-validation, per-IP rate
     * limit, parse, per-method rate limit, per-method permission, execute,
     * serialize -- the HTTP single-request path's gates, in its order. Returns
     * the exact text sent back on the socket. Sets `closeAfter` when the
     * connection must be closed after the reply (its session token expired).
     */
    std::string HandleWebSocketRPCMessage(const CWebSocketServer::ClientSession& session,
                                          const std::string& message, bool& closeAfter);

    /**
     * Configure the WebSocket Host allowlist and start the listener. Called by
     * Start() once the RPC Host allowlist is configured (or by
     * InitializeWebSocket when the server is already running), so the listener
     * thread never sees a half-configured policy.
     */
    void StartWebSocketListener();

    // RPC method handlers

    // Wallet information methods
    std::string RPC_GetNewAddress(const std::string& params);
    std::string RPC_GetBalance(const std::string& params);
    std::string RPC_GetAddresses(const std::string& params);
    std::string RPC_ListUnspent(const std::string& params);

    // Transaction creation methods
    std::string RPC_SendToAddress(const std::string& params);
    std::string RPC_EstimateSendFee(const std::string& params);
    std::string RPC_ConsolidateUTXOs(const std::string& params);
    std::string RPC_SignRawTransaction(const std::string& params);
    std::string RPC_SendRawTransaction(const std::string& params);

    // Transaction query methods
    std::string RPC_GetTransaction(const std::string& params);
    std::string RPC_ListTransactions(const std::string& params);
    std::string RPC_GetMempoolInfo(const std::string& params);

    // x402 payment methods (DilV only — requires m_x402_facilitator)
    std::string RPC_VerifyX402Payment(const std::string& params);
    std::string RPC_SettleX402Payment(const std::string& params);
    std::string RPC_GetX402Info(const std::string& params);

    // Blockchain query methods
    std::string RPC_GetBlockchainInfo(const std::string& params);
    std::string RPC_GetBlockTrackerInfo(const std::string& params);
    std::string RPC_GetBlock(const std::string& params);
    std::string RPC_GetBlockHash(const std::string& params);
    std::string RPC_GetTxOut(const std::string& params);
    std::string RPC_CheckChain(const std::string& params);

    // Wallet encryption methods
    std::string RPC_GetWalletInfo(const std::string& params);
    std::string RPC_EncryptWallet(const std::string& params);
    std::string RPC_WalletPassphrase(const std::string& params);
    std::string RPC_WalletLock(const std::string& params);
    std::string RPC_WalletPassphraseChange(const std::string& params);

    // HD Wallet methods
    std::string RPC_CreateHDWallet(const std::string& params);
    std::string RPC_RestoreHDWallet(const std::string& params);
    std::string RPC_ExportMnemonic(const std::string& params);
    std::string RPC_DumpPrivKey(const std::string& params);
    std::string RPC_ImportPrivKey(const std::string& params);

    // v4.0.19: Operator escape hatch — write auto_rebuild marker and shut down.
    // Admin-gated (ADMIN_SERVER), rate-limited 1/min, hidden from public help.
    std::string RPC_ForceRebuild(const std::string& params);
    std::string RPC_GetHDWalletInfo(const std::string& params);
    std::string RPC_ListHDAddresses(const std::string& params);
    std::string RPC_RescanWallet(const std::string& params);
    std::string RPC_ClearWalletTxs(const std::string& params);

    // Mining methods
    std::string RPC_GetMiningInfo(const std::string& params);
    std::string RPC_StartMining(const std::string& params);
    std::string RPC_StopMining(const std::string& params);
    std::string RPC_SetMiningAddress(const std::string& params);
    std::string RPC_SetMiningThreads(const std::string& params);
    std::string RPC_GetMiningAddress(const std::string& params);
    std::string RPC_GetDFMPInfo(const std::string& params);
    std::string RPC_GetMIKDistribution(const std::string& params);
    std::string RPC_GetFullMIKDistribution(const std::string& params);

    // Network methods
    std::string RPC_GetNetworkInfo(const std::string& params);
    std::string RPC_GetRPCInfo(const std::string& params);
    std::string RPC_GetPeerInfo(const std::string& params);
    std::string RPC_GetConnectionCount(const std::string& params);

    // Phase 9 PR9.3: telemetry helpers for --usenewpeerman burn-in observability.
    // Read-only views of existing CHeadersManager + CBlockFetcher state
    // (no new locking surface; no new tracking infrastructure). Schemas
    // locked in the port's Phase 9 implementation plan v0.1.2, §PR9.3.
    std::string RPC_GetSyncStatus(const std::string& params);
    std::string RPC_GetBlockDownloadStats(const std::string& params);

    // General methods
    std::string RPC_Help(const std::string& params);
    std::string RPC_Stop(const std::string& params);

    // Missing blockchain query methods (for functional tests)
    std::string RPC_GetBlockCount(const std::string& params);
    std::string RPC_GetBestBlockHash(const std::string& params);
    std::string RPC_GetChainTips(const std::string& params);

    // Missing mempool methods
    std::string RPC_GetRawMempool(const std::string& params);

    // Missing mining methods
    std::string RPC_GenerateToAddress(const std::string& params);

    // Missing transaction methods
    std::string RPC_GetRawTransaction(const std::string& params);
    std::string RPC_DecodeRawTransaction(const std::string& params);

    // Missing network methods
    std::string RPC_AddNode(const std::string& params);
    std::string RPC_DisconnectNode(const std::string& params);  // v4.0.22 manual peer disconnect

    // Ban management methods
    std::string RPC_SetBan(const std::string& params);
    std::string RPC_ListBanned(const std::string& params);
    std::string RPC_ClearBanned(const std::string& params);
    std::string RPC_BanMIK(const std::string& params);
    std::string RPC_UnbanMIK(const std::string& params);
    std::string RPC_ListBannedMIKs(const std::string& params);
    // banmik/unbanmik parameter check: exactly 40 hex characters, lower-cased
    // in place (the form ProcessNewBlock looks bans up in). Throws otherwise.
    static void CanonicalizeMIKHexParam(std::string& mikHex);

    // Sybil defense methods
    std::string RPC_GetSybilRelays(const std::string& params);
    std::string RPC_GetCorrelatedAlerts(const std::string& params);

    // UTXO set query methods
    std::string RPC_GetHolderCount(const std::string& params);
    std::string RPC_GetTopHolders(const std::string& params);

    // Block repair methods (Bug #243 fix)
    std::string RPC_RepairBlocks(const std::string& params);
    std::string RPC_CheckBlockDB(const std::string& params);
    std::string RPC_ScanBlockDB(const std::string& params);
    std::string RPC_RequestBlocks(const std::string& params);

    // Chain management methods (Bug #272 fix)
    std::string RPC_InvalidateBlock(const std::string& params);
    std::string RPC_ReconsiderBlock(const std::string& params);

    // Seed attestation methods (Phase 2+3). Decides on the caller's address,
    // so it takes the request's peerAddr (ExecuteRPC passes it); an empty
    // address is refused.
    std::string RPC_GetMIKAttestation(const std::string& params, const std::string& peerAddr);

    // HTLC (Hash Time-Locked Contract) methods
    std::string RPC_GeneratePreimage(const std::string& params);
    std::string RPC_CreateHTLC(const std::string& params);
    std::string RPC_ClaimHTLC(const std::string& params);
    std::string RPC_RefundHTLC(const std::string& params);
    std::string RPC_DecodeHTLC(const std::string& params);

    // Atomic swap orchestration (high-level)
    std::string RPC_InitiateSwap(const std::string& params);
    std::string RPC_AcceptSwap(const std::string& params);
    std::string RPC_ListSwaps(const std::string& params);

    // Helper functions
    std::string FormatAmount(CAmount amount) const;
    bool ValidateAddress(const std::string& addressStr, CDilithiumAddress& addressOut) const;

public:
    // Public static: RPC_GetIndexInfo (a static handler) escapes through this
    // same helper (tx-index-pnext-race fold r4, MEDIUM-3); it reads no member
    // state, and the tests pin its transform of the bytes it must escape.
    static std::string EscapeJSON(const std::string& str);

    /**
     * Core-shaped transaction lookup (port of node/transaction.cpp
     * GetTransaction + the error selection in rpc/rawtransaction.cpp).
     * Never walks the chain: without `block_hash` it consults the mempool,
     * then a healthy txindex (a healthy-index miss is definitive); with
     * `block_hash` it reads that ONE block only. On failure returns false
     * with Core's error text in `err`.
     */
    static bool LookupTransaction(CTxMemPool* mempool,
                                  CBlockchainDB* chain_db,
                                  CChainState* chainstate,
                                  const uint256& txid,
                                  const uint256* block_hash,
                                  TxLookupResult& out,
                                  std::string& err,
                                  const TxLookupBlockReader& read_block = TxLookupBlockReader());

    // The result objects that echo a client-supplied ADDRESS (estimatesendfee,
    // setminingaddress, getminingaddress, consolidateutxos). Each escapes the address itself,
    // whatever validated it. They are separate public functions so that each
    // escape is pinned on its own: the handlers only reach them with an
    // address the (fixed) base58 validator accepted, which never needs
    // escaping, so a test drives these directly with bytes that do.
    static std::string EstimateSendFeeResult(const std::string& address, CAmount amount, CAmount fee,
                                             CAmount total, CAmount balance);
    static std::string SetMiningAddressResult(const std::string& address);
    static std::string GetMiningAddressResult(const std::string& address);
    static std::string ConsolidateUTXOsResult(const std::string& txidHex, size_t inputs, size_t before,
                                              size_t after, const std::string& amount, const std::string& fee,
                                              const std::string& destination, size_t txSize);

    /**
     * Constructor
     * @param port RPC server port (default 8332)
     */
    explicit CRPCServer(uint16_t port = 8332);

    /**
     * Destructor - ensures server is stopped
     */
    ~CRPCServer();

    // Prevent copying
    CRPCServer(const CRPCServer&) = delete;
    CRPCServer& operator=(const CRPCServer&) = delete;

    /**
     * Register wallet instance
     */
    void RegisterWallet(CWallet* wallet) { m_wallet = wallet; }

    /**
     * @brief Test-only seam: invoke a registered RPC handler by name.
     *
     * Phase 10 PR10.1 unit tests need to call individual RPC_* handlers
     * (Phase 9 PR9.3 telemetry surface) without going through the full
     * HTTP socket + JSON-RPC envelope path. The handlers themselves are
     * private; this seam routes through the existing public m_handlers
     * dispatch table — same path the production HTTP handler uses.
     *
     * Returns the handler's raw response string. If `method` is unknown,
     * returns an error JSON. No CSRF / permission check is performed
     * (test-only — production HTTP path enforces those upstream).
     *
     * @param method RPC method name (e.g. "getsyncstatus").
     * @param params JSON params string (typically "[]" for parameterless).
     */
    std::string InvokeRPCForTest(const std::string& method, const std::string& params) {
        auto it = m_handlers.find(method);
        if (it == m_handlers.end()) {
            return "{\"error\":\"unknown method: " + method + "\"}";
        }
        return it->second(params);
    }

    /**
     * @brief Test-only seam: drive the batch dispatch path.
     *
     * ExecuteBatchRPC is private and only otherwise reachable through the
     * full HTTP socket + JSON envelope in HandleClient. This seam calls it
     * directly with already-constructed RPCRequest objects so the
     * per-element rate-limit / unknown-method / permission gating can be
     * unit-tested without standing up a socket. Same production path the
     * HTTP handler uses (no shortcut around AllowMethodRequest, m_handlers,
     * or CheckMethodPermission).
     */
    std::vector<RPCResponse> ExecuteBatchRPCForTest(const std::vector<RPCRequest>& requests,
                                                     const std::string& clientIP,
                                                     const std::string& username,
                                                     uint32_t userPermissions) {
        return ExecuteBatchRPC(requests, clientIP, username, userPermissions);
    }

    /**
     * @brief Test-only seam: number of live per-method token buckets the
     * rate limiter holds for clientIP (invariant:
     * an unrecognised method name must never allocate one).
     */
    size_t GetMethodTokenCountForTest(const std::string& clientIP) {
        return m_rateLimiter.GetMethodTokenCount(clientIP);
    }

    /** Test-only seams: the handler table's names, the known-method set, and the helper the three dispatch paths share. */
    std::set<std::string> HandlerNamesForTest() {
        std::lock_guard<std::mutex> lock(m_handlersMutex);
        std::set<std::string> names;
        for (const auto& kv : m_handlers) names.insert(kv.first);
        return names;
    }
    std::set<std::string> KnownMethodNamesForTest() const {
        return std::set<std::string>(m_knownMethods.begin(), m_knownMethods.end());
    }
    bool IsKnownMethodForTest(const std::string& method) const { return IsKnownMethod(method); }

    /**
     * Test-only seams for the shed tests (HandlerDispatchesForTest, below).
     * SetRateLimiterClockForTest(): replace the clock the per-method limiter reads
     * (install before Start(), see CRateLimiter::SetClockForTest).
     */
    /**
     * Handlers dispatched so far: ExecuteRPC bumps it AFTER it has taken
     * m_handlersMutex and before the handler runs. A test that sees it rise
     * while the handler it started has not returned knows the lock is held, from
     * a flag the handler path itself set (not from probing the mutex).
     */
    uint64_t HandlerDispatchesForTest() const { return m_handlerDispatchesForTest.load(); }
    /**
     * Hold the lifecycle mutex (the one Start(), Stop() and RegisterDNARpc()
     * take) for the lifetime of the returned lock.
     */
    std::unique_lock<std::mutex> LockLifecycleForTest() {
        return std::unique_lock<std::mutex>(m_lifecycleMutex);
    }
    /**
     * Make HandleClient treat every connection as coming from `peer` (the string
     * GetClientIP would return), so a test can present a NON-loopback peer to the
     * production handler although the listener only accepts loopback. Set while
     * no request is in flight; "" restores the real socket address.
     */
    void SetPeerIPOverrideForTest(const std::string& peer) {
        std::lock_guard<std::mutex> lock(m_peerIPOverrideMutex);
        m_peerIPOverrideForTest = peer;
    }
    void SetRateLimiterClockForTest(std::function<std::chrono::steady_clock::time_point()> clock) {
        m_rateLimiter.SetClockForTest(std::move(clock));
    }

    /**
     * @brief Test-only seams onto the JSON-RPC envelope
     * (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW). SerializeResponse
     * and HandleWebSocketRPCMessage are private; these return the exact wire
     * text the production paths send, so a test can parse it with a real JSON
     * parser. No logic of their own.
     */
    std::string SerializeResponseForTest(const RPCResponse& response) {
        return SerializeResponse(response);
    }
    /**
     * One message from a loopback session of `username`; still runs every
     * gate. The message path checks `username`'s CURRENT role in the
     * permission store, so it must be a user the store holds.
     */
    std::string HandleWebSocketRPCMessageForTest(const std::string& message, const std::string& username) {
        CWebSocketServer::ClientSession session;
        session.client_ip = "127.0.0.1";
        session.username = username;
        session.permissions = static_cast<uint32_t>(RPCPermission::ROLE_ADMIN);
        bool close_after = false;
        return HandleWebSocketRPCMessage(session, message, close_after);
    }
    /** The live permission store (a test changes a role on a running server). */
    CRPCPermissions* PermissionsForTest() { return m_permissions.get(); }
    /**
     * The WebSocket gates with a chosen session -- in particular a
     * NON-loopback client IP, which the transport itself (bound to 127.0.0.1)
     * never produces but the shared rate limiter treats differently.
     */
    std::string HandleWebSocketRPCMessageForTest(const CWebSocketServer::ClientSession& session,
                                                 const std::string& message, bool& closeAfter) {
        return HandleWebSocketRPCMessage(session, message, closeAfter);
    }
    /** The handshake policy on raw handshake bytes, as the transport calls it. */
    bool CheckWebSocketHandshakeForTest(const std::string& rawRequest, const std::string& clientIP,
                                        CWebSocketServer::ClientSession& session, std::string& reject) {
        CWebSocketServer::HandshakeRequest parsed;
        if (!CWebSocketServer::ParseHandshakeRequest(rawRequest, parsed)) {
            reject = "unparseable";
            return false;
        }
        return CheckWebSocketHandshake(rawRequest, parsed, clientIP, session, reject);
    }
    /** Mint a same-origin session token exactly as GET /wallet does ("" if unavailable). */
    std::string MintSessionTokenForTest();
    /** Forget every minted session token (what an expiry does to each of them). */
    void ExpireSessionTokensForTest() {
        m_sessionTokens = std::make_unique<rpc::SessionTokenStore>();
    }

    /**
     * Register miner instance
     */
    void RegisterMiner(CMiningController* miner) { m_miner = miner; }

    /**
     * Register VDF miner instance (DilV)
     */
    void RegisterVDFMiner(class CVDFMiner* vdfMiner) { m_vdfMiner = vdfMiner; }

    /**
     * Register mempool instance
     */
    void RegisterMempool(class CTxMemPool* mempool) { m_mempool = mempool; }

    // Accept-queue observability and sizing.
    /** Worker-thread count. Takes effect only before Start(). 0 is legal and
     *  means "accept but never serve" (tests that exercise the accept queue). */
    void SetThreadPoolSize(size_t n) { if (!m_running) m_threadPoolSize = n; }
    static constexpr size_t GetMaxPendingClients() { return MAX_PENDING_RPC_CLIENTS; }
    uint64_t GetDroppedAccepts() const { return m_droppedAccepts.load(); }
    size_t GetPendingClientCount() {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        return m_clientQueue.size();
    }

    /**
     * Register blockchain database instance
     */
    void RegisterBlockchain(class CBlockchainDB* blockchain);

    /**
     * Register UTXO set instance
     */
    void RegisterUTXOSet(class CUTXOSet* utxo_set) { m_utxo_set = utxo_set; }

    /**
     * Register chain state instance
     */
    void RegisterChainState(class CChainState* chainstate) { m_chainstate = chainstate; }

    /**
     * Register x402 facilitator instance (DilV only)
     */
    void RegisterX402Facilitator(x402::CFacilitator* facilitator) { m_x402_facilitator = facilitator; }

    /**
     * Set testnet mode
     */
    void SetTestnet(bool testnet) { m_testnet = testnet; }

    /**
     * Set data directory (for swap state persistence).
     * Must be called before Start().
     */
    void SetDataDir(const std::string& dataDir);

    /**
     * Set whether mempool persistence is enabled (mirrors -persistmempool flag).
     * Must be called before Start(). When false, the savemempool RPC handler
     * refuses to dump (per Bitcoin Core v28.0 behaviour: an operator who
     * explicitly disabled persistence should not have their on-disk state
     * mutated by any RPC user).
     *
     * PR-MP-FIX (red-team Finding #8).
     */
    void SetPersistMempool(bool enabled) { m_persistMempool = enabled; }


    /** Increment session accepted-blocks counter (one of our MIK's blocks just connected to the chain) */
    void IncrementAcceptedSession() { ++m_acceptedSession; }

    /** Decrement session accepted-blocks counter (one of our MIK's blocks was disconnected, e.g. VDF tiebreak reorg) */
    void DecrementAcceptedSession() {
        // Atomic saturating decrement — don't underflow if a disconnect fires
        // for a block whose corresponding connect wasn't seen this session.
        uint64_t cur = m_acceptedSession.load();
        while (cur > 0 && !m_acceptedSession.compare_exchange_weak(cur, cur - 1)) {}
    }

    /** Get session accepted blocks count */
    uint64_t GetAcceptedSession() const { return m_acceptedSession.load(); }

    /**
     * Register Digital DNA RPC handler
     */
    void RegisterDNARpc(digital_dna::DigitalDNARpc* dna_rpc);

    /**
     * Set public API mode (--public-api flag)
     * When enabled, RPC server binds to 0.0.0.0 instead of 127.0.0.1
     * allowing light wallet clients to connect from any IP.
     * SECURITY: Only enable on seed nodes, not home mining nodes.
     */
    void SetPublicAPI(bool publicAPI) { m_publicAPI = publicAPI; }

    /**
     * wallet-rpc-login-restore: register an operator-configured allowed Host for
     * the anti-DNS-rebinding allowlist (--rpcallowhost / rpcallowhost= conf).
     * Loopback (127.0.0.1 / ::1 / localhost) is always allowed implicitly.
     * On a --public-api node the node's own external IP/host should also be
     * registered here so existing remote light-wallet REST clients keep working.
     */
    void AddRpcAllowHost(const std::string& host) { m_rpcAllowHosts.push_back(host); }

    /**
     * wallet-rpc-login-restore: register the REAL configured RPC credentials
     * that a valid same-origin session token resolves to server-side. Called at
     * startup with the same user/pass passed to RPCAuth::InitializeAuth so the
     * token flows through the EXISTING auth + permissions path (defense in depth:
     * the token is a credential alias, never a skip-auth bypass).
     */
    void SetSessionAuthCredentials(const std::string& user, const std::string& pass) {
        m_sessionAuthUser = user;
        m_sessionAuthPass = pass;
    }

    /**
     * Register seed attestation components (Phase 2+3).
     * Only called on seed nodes (--relay-only + DilV).
     */
    void RegisterSeedAttestation(Attestation::CSeedAttestationKey* key,
                                  CASNDatabase* asnDb,
                                  int seedId) {
        m_seedAttestationKey = key;
        m_asnDatabase = asnDb;
        m_seedId = seedId;
        m_seedAttestationAsnDegraded = false;
        m_seedAttestationDegradedReason = SeedDegradedReason::NONE;
    }

    /**
     * H-3 (consolidated) + Fix 1: mark this seed as ATTESTATION-DEGRADED. Does NOT
     * register a signing key — the node stays online for relay/P2P, attestation
     * stays unavailable — but flips getmikattestation's error from the generic
     * "only available on seed nodes" to a distinct, diagnosable error keyed on
     * `reason`, so an operator can tell a degraded seed apart from a plain
     * non-seed AND tell the two degraded causes apart. Defaults to NO_ASN to keep
     * existing callers/tests that pass only a seed_id unchanged.
     */
    void RegisterSeedAttestationDegraded(
        int seedId, SeedDegradedReason reason = SeedDegradedReason::NO_ASN) {
        m_seedAttestationAsnDegraded = true;
        m_seedAttestationDegradedSeedId = seedId;
        m_seedAttestationDegradedReason = reason;
    }

    /**
     * Check if public API mode is enabled
     */
    bool IsPublicAPI() const { return m_publicAPI; }

    /**
     * Set attestation rate limit (Sybil defense Phase 0).
     * @param maxPerDay Maximum attestations per /24 subnet per day (default 1)
     */
    void SetAttestationRateLimit(int maxPerDay) { m_attestationMaxPerDay = maxPerDay; }

    // Network manager registration — reserved for future use
    // void RegisterNetwork(CNetworkManager* network) { m_network = network; }

    /**
     * Start RPC server
     * @return true if started successfully
     */
    bool Start();

    /**
     * Stop RPC server
     */
    void Stop();

    /**
     * FIX-014: Initialize permission system
     *
     * Loads user permissions from configuration file. If file doesn't exist
     * or cannot be loaded, falls back to legacy mode (single admin user).
     *
     * This must be called before Start() to enable authorization checking.
     *
     * @param configPath Path to rpc_permissions.json (e.g., "~/.dilithion/rpc_permissions.json")
     * @param legacyUser Legacy username (used if config file missing)
     * @param legacyPassword Legacy password (used if config file missing)
     * @return true if initialized successfully, false on error
     *
     * Example:
     *   server.InitializePermissions("~/.dilithion/rpc_permissions.json", "admin", "password");
     */
    bool InitializePermissions(const std::string& configPath,
                              const std::string& legacyUser,
                              const std::string& legacyPassword);

    /**
     * Check if server is running
     */
    bool IsRunning() const { return m_running; }
    // Read-only observability (unconditional, no ODR split): workers currently
    // inside their loop, and the pool size announced at start.
    int LiveThreadCount() const { return m_live_workers.load(); }
    // Valid only when not concurrent with SetThreadPoolSize/Start: the field is written only while not running.
    size_t WorkerPoolSize() const { return m_threadPoolSize; }

    /**
     * Number of client requests a worker is serving right now.
     */
    size_t GetRequestsInFlight() const { return m_requestsInFlight.load(); }

    /**
     * Get server port
     */
    uint16_t GetPort() const { return m_port; }

    /**
     * Phase 1: Initialize logging
     * @param log_file Path to request log file (empty = disabled)
     * @param audit_file Path to audit log file (empty = disabled)
     * @param level Minimum log level
     */
    void InitializeLogging(const std::string& log_file = "",
                          const std::string& audit_file = "",
                          CRPCLogger::LogLevel level = CRPCLogger::LogLevel::INFO);

    /**
     * Phase 3: Initialize SSL/TLS support
     * @param cert_file Path to certificate file (PEM format)
     * @param key_file Path to private key file (PEM format)
     * @param ca_file Optional path to CA certificate file
     * @return true if initialization successful, false on error
     */
    bool InitializeSSL(const std::string& cert_file,
                      const std::string& key_file,
                      const std::string& ca_file = "");

    /**
     * Phase 3: Check if SSL is enabled
     */
    bool IsSSLEnabled() const { return m_ssl_enabled; }

    /**
     * Phase 4: Get WebSocket server instance
     */
    class CWebSocketServer* GetWebSocketServer() const { return m_websocket_server.get(); }
    
    /**
     * Phase 4: Initialize WebSocket server
     *
     * The transport runs the HTTP path's gates: Basic credentials (the same
     * CheckCredentials) at the opening handshake, before the upgrade; the Host
     * allowlist; the per-IP lockout and rate limit; and, per message, the
     * per-method rate limit and permission check. It additionally checks the
     * Origin header, because a browser lets ANY page open a WebSocket to a
     * loopback port: a handshake that carries an Origin (or the pre-RFC
     * Sec-WebSocket-Origin) is refused unless that origin is allowed.
     *
     * Allowed origins: this listener's own loopback origins
     * (http[s]://127.0.0.1:<port>, http[s]://localhost:<port>,
     * http[s]://[::1]:<port>) -- no page can have one, because the listener
     * serves no pages, and some non-browser clients send it by default -- plus
     * each well-formed `allowedOrigins` entry (rpcwebsocketorigin=). A client
     * that sends no Origin is not a browser page and still has to authenticate.
     *
     * The listener starts with Start() (or at once if the server is already
     * running), after the Host allowlist is configured.
     *
     * @param port WebSocket server port (0 = disabled)
     * @param allowedOrigins operator-allowed browser origins
     * @return true if configured (a bind failure is reported by Start())
     */
    bool InitializeWebSocket(uint16_t port = 0, const std::vector<std::string>& allowedOrigins = {});

    /**
     * Normalize an operator-supplied origin to the form a browser sends:
     * lower-case "scheme://host[:port]" with no path, query or trailing '/'.
     * Returns false (entry refused) for anything else, including "null" and
     * "*", which would admit every sandboxed or every page respectively.
     */
    static bool NormalizeWebSocketOrigin(const std::string& in, std::string& out);

    // Index introspection (Bitcoin Core port: getindexinfo, src/rpc/blockchain.cpp v28.0).
    // Static because it is stateless w.r.t. CRPCServer instance state -- it reads only the
    // process-wide `g_tx_index` global. Public + static lets tests exercise the formatter
    // directly without standing up a full HTTP server (schema-lock-in coverage).
    static std::string RPC_GetIndexInfo(const std::string& params);

    // ------------------------------------------------------------------------
    // Small RPCs cluster (T1.B) -- Bitcoin Core port v28.0.
    //
    // The wait-* RPCs and `verifytxoutproof` are STATIC + PUBLIC for the
    // same reason as RPC_GetIndexInfo: they read only process-wide
    // globals (g_chainstate / cluster condition variable), neither of
    // which is CRPCServer instance state. `verifytxoutproof` decodes
    // pure-input hex and then refuses a proof whose block is not on
    // g_chainstate's active chain (Core parity, D-DIL-2026-09-19-1).
    // Static exposure also keeps them callable from unit tests without
    // standing up an HTTP server.
    //
    // `gettxoutproof` is an instance method because it needs to reach
    // into m_blockchain / m_utxo_set / m_chainstate.
    //
    // Default timeout 30s, cap 300s (DoS guard -- worker threads in the
    // RPC thread-pool would otherwise be tied up by an unbounded number
    // of long-poll clients).
    //
    // getblockstats is intentionally not in this cluster: it requires
    // per-tx fee fields that depend on undo-data exposure (separate
    // workstream alongside coinstatsindex).
    static std::string RPC_WaitForNewBlock(const std::string& params);
    static std::string RPC_WaitForBlock(const std::string& params);
    static std::string RPC_WaitForBlockHeight(const std::string& params);
    std::string RPC_GetTxOutProof(const std::string& params);
    static std::string RPC_VerifyTxOutProof(const std::string& params);

    // Hook for the chainstate block-connect callback to wake any RPC worker
    // currently parked on the cluster's condition variable. Registered once
    // from each node's startup path (dilithion-node.cpp / dilv-node.cpp)
    // alongside the existing wallet / index callbacks. Idempotent and
    // exception-safe so a callback storm never trips the chainstate's
    // outer try/catch loop.
    static void NotifyBlockTipChanged();

    // PR #38 red-team C5: called from Stop() to release any worker thread
    // parked in a wait-* RPC. Sets a shutdown flag and notify_all()s the
    // cluster CV; the wait predicates check the flag and return the
    // current tip immediately (timeout-equivalent fast path). Without
    // this, Ctrl+C would hang the node up to 5 minutes per outstanding
    // wait-* call.
    static void NotifyClusterShutdown();

    // Test-only: clear the cluster shutdown flag so wait-* RPCs called
    // after a prior test's Stop() don't short-circuit. Called from
    // test fixtures, NOT from production code paths. Production
    // resets the flag implicitly via Start() instead.
    static void ResetClusterStateForTests();

    // Default and maximum wait-* timeouts in milliseconds. Exposed for tests.
    static constexpr int kDefaultWaitTimeoutMs = 30000;   // 30 seconds
    static constexpr int kMaxWaitTimeoutMs     = 300000;  // 5 minutes

    // Mempool persistence operator-on-demand save (Bitcoin Core port:
    // savemempool, src/rpc/mempool.cpp v28.0). Triggers an immediate
    // mempool.dat write without restarting the node. Returns
    // {"filename": "<absolute-path>"} on success or throws on failure.
    // Refuses to dump when -persistmempool=0 was set (operator explicitly
    // disabled persistence; mirrors BC v28.0 "Mempool was not loaded").
    // Restricted to ADMIN_SERVER permission tier (see permissions.cpp).
    // Instance method (NOT static) because it consults m_mempool +
    // m_dataDir + m_persistMempool; tests exercise via constructed
    // CRPCServer instance.
    std::string RPC_SaveMempool(const std::string& params);

    // T1.B-2 (testmempoolaccept port from Bitcoin Core v28.0
    // src/rpc/mempool.cpp::testmempoolaccept). Takes a JSON array of hex-encoded
    // raw transactions, runs the full mempool admission validation pipeline
    // (CTransactionValidator + CTxMemPool::TestAccept) against each, and returns
    // a JSON array of per-tx accept/reject results matching BC v28.0's schema:
    //
    //   [{"txid": "<hex>", "wtxid": "<hex>", "allowed": <bool>,
    //     "vsize": <int>?, "fees": {"base": <DIL>}?, "reject-reason": "<str>"?}, ...]
    //
    // CRITICAL: must NOT mutate the mempool. State leak == BLOCKER.
    // Permission tier: READ_BLOCKCHAIN. Rate limit: 100/min (validation work is
    // non-trivial; matches gettransaction tier). Object-style params per
    // Dilithion convention: {"rawtxs": ["<hex>", ...]}. Maxfeerate is accepted
    // for BC schema compatibility but ignored (Dilithion uses a single fee
    // policy via Consensus::CheckFee). Instance method (NOT static) because
    // it consults m_mempool + m_utxo_set + m_chainstate; tests exercise via
    // constructed CRPCServer instance with stand-in dependencies.
    std::string RPC_TestMempoolAccept(const std::string& params);
};

#endif // DILITHION_RPC_SERVER_H
