// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <rpc/server.h>
#include <rpc/csrf_header.h>  // header-block-only CSRF check, SSoT
#include <rpc/auth.h>
#include <node/block_processing.h>  // BanMIK/UnbanMIK/ListBannedMIKs
#include <node/fork_manager.h>  // NETH-4 fold R5: OperatorReset
#include <node/registration_manager.h>  // v4.0.18: CRegistrationManager snapshot accessor
#include <net/sock.h>
#include <net/dns.h>
#include <util/fdset_guard.h>  // ShouldLogRefusal
#include <core/version.h>
#include <rpc/json_util.h>  // RPC-007 FIX: Proper JSON parsing
#include <rpc/logger.h>  // Phase 1: Request logging
#include <util/logging.h>  // v4.6.0 lane E: Stop()'s completion marker
#include <util/live_thread_count.h>  // v4.6.0 lane E: worker liveness in that marker
#include <rpc/ssl_wrapper.h>  // Phase 3: SSL/TLS support
#include <rpc/websocket.h>  // Phase 4: WebSocket support
#include <api/wallet_html.h>  // Web wallet UI
#include <api/wallet_assets.h>  // node-wallet-selfcontained: wallet page subresources
#include <api/miner_html.h>  // Web miner dashboard
#include <wallet/wallet.h>  // BUG #104 FIX: For CSentTx
#include <crypto/sha3.h>  // For hashing params
#include <wallet/passphrase_validator.h>
#include <miner/vdf_miner.h>
#include <node/mempool.h>
#include <node/blockchain_storage.h>
#include <node/utxo_set.h>
#include <node/chainstate_integrity_monitor.h>  // extreview PR #120 B1: integrity_health field
#include <x402/facilitator.h>  // x402 payment facilitator
#include <consensus/params.h>
#include <consensus/chain.h>
#include <consensus/fees.h>
#include <consensus/tx_validation.h>
#include <consensus/pow.h>
#include <consensus/validation.h>  // For DeserializeBlockTransactions
#include <consensus/sighash_preimage.h>  // Single-source ML-DSA sighash preimage builder
#include <index/tx_index.h>  // PR-5: txindex fast-path for getrawtransaction/gettransaction
#include <index/coinstatsindex.h>  // PR-BA-2: coinstatsindex registration in getindexinfo
#include <node/mempool_persist.h>  // PR-MP-3: savemempool RPC handler
#include <cmath>  // For pow()
#include <util/base58.h>           // For EncodeBase58Check
#include <dfmp/dfmp.h>  // DFMP v2.0
#include <dfmp/mik.h>   // DFMP v2.0: Mining Identity Key
#include <dfmp/mik_registration_file.h>  // MIK registration PoW persistence
#include <dfmp/identity_db.h>  // DFMP v2.0: Identity database
#include <digital_dna/dna_verification.h>  // DFMP v3.4: Verification-aware free tier
#include <core/chainparams.h>  // For Dilithion::g_chainParams
#include <util/chain_reset.h>   // v4.0.19: WriteAutoRebuildMarker
#include <script/htlc.h>        // HTLC script templates
#include <script/script.h>      // CScript, opcodes
#include <script/atomic_swap.h> // Atomic swap state machine
#include <util/strencodings.h>
#include <attestation/seed_attestation.h>
#include <net/asn_database.h>
#include <util/error_format.h>  // UX: Better error messages
#include <set>
#include <amount.h>
#include <net/peers.h>  // For CPeerManager
#include <core/node_context.h>  // For g_node_context
#include <node/sync_stall_snapshot.h>  // HOSTLOOP C4: sync_stall in getblockchaininfo
#include <net/port/sync_coordinator.h>  // Phase 6 PR6.5a: IsInitialBlockDownload via adapter
#include <node/peer_mik_tracker.h>  // Sybil defense Phase 1
#include <vdf/cooldown_tracker.h>   // Sybil defense Phase 4
#include <net/net.h>  // For CNetMessageProcessor and other networking types
#include <net/protocol.h>  // For NetProtocol::CAddress
#include <net/connman.h>  // Phase 5: For CConnman methods
#include <net/banman.h>   // For CBanManager
#include <net/block_tracker.h>  // For block tracker diagnostics
#include <net/block_fetcher.h>  // For CBlockFetcher
#include <net/headers_manager.h>  // For CHeadersManager
#include <net/serialize.h>  // T1.B: CDataStream for partial-Merkle-tree serialization

#include <array>
#include <cassert>
#include <sstream>
#include <cstring>
#include <cctype>  // CID 1675176: For std::isxdigit
#include <iostream>
#include <iomanip>
#include <algorithm>
#ifndef _WIN32
#include <errno.h>  // CID 1675178: For errno and strerror
#endif
#include <chrono>
#include <thread>  // BUG #76 FIX: For std::this_thread::sleep_for
#include <crypto/randomx_hash.h>  // BUG #76 FIX: For randomx_is_mining_mode_ready()

// BUG #10 FIX: Declare NodeState for g_node_state access
struct NodeState {
    std::atomic<bool> running;
    std::atomic<bool> new_block_found;
    std::atomic<bool> mining_enabled;
    std::atomic<uint64_t> template_version{0};
    std::string mining_address_override;  // setminingaddress RPC sets this
    void* rpc_server;
    void* miner;
    void* wallet;
    void* p2p_socket;
    void* http_server;
};
extern NodeState g_node_state;

// v4.0.18: MIK registration is owned by CRegistrationManager. RPC handlers
// that previously called g_regNonceMined / g_cachedDnaHash etc. now reach the
// live manager via this accessor (set in main() by dilithion-node / dilv-node).
class CRegistrationManager;
CRegistrationManager* GetRegistrationManager();

// Data directory for persisting registration PoW (defined in globals.cpp).
extern std::string g_datadir;

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>  // For inet_pton
    #pragma comment(lib, "ws2_32.lib")
    typedef int socklen_t;
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <unistd.h>
    #include <arpa/inet.h>
    #define INVALID_SOCKET -1
    #define SOCKET_ERROR -1
    #define closesocket close
#endif

// Helper function to extract IP address from client socket (supports IPv4 and IPv6)
static std::string GetClientIP(int clientSocket) {
    struct sockaddr_storage ss;
    socklen_t addr_size = sizeof(ss);
    int res = getpeername(clientSocket, (struct sockaddr *)&ss, &addr_size);
    if (res != 0) {
        return "unknown";
    }
    std::string ip_str;
    uint16_t port;
    if (CSock::ExtractAddress(ss, ip_str, port)) {
        return ip_str;
    }
    return "unknown";
}

/**
 * Safely parse string to int64_t with validation
 * Prevents RPC server crashes from malformed numeric inputs
 */
static int64_t SafeParseInt64(const std::string& str, int64_t min_val, int64_t max_val) {
    try {
        int64_t result = std::stoll(str); // amount-guard: not-an-amount: bounded integer for a block count (generatetoaddress nblocks, 1 to 1000)
        if (result < min_val || result > max_val) {
            throw std::runtime_error("Value out of valid range");
        }
        return result;
    } catch (const std::invalid_argument&) {
        throw std::runtime_error("Invalid integer format");
    } catch (const std::out_of_range&) {
        throw std::runtime_error("Integer out of range");
    }
}

/**
 * Safely parse string to uint32_t with validation
 * Prevents RPC server crashes from malformed numeric inputs
 */
static uint32_t SafeParseUInt32(const std::string& str, uint32_t min_val, uint32_t max_val) {
    try {
        unsigned long result = std::stoul(str);
        if (result < min_val || result > max_val) {
            throw std::runtime_error("Value out of valid range");
        }
        return static_cast<uint32_t>(result);
    } catch (const std::invalid_argument&) {
        throw std::runtime_error("Invalid integer format");
    } catch (const std::out_of_range&) {
        throw std::runtime_error("Integer out of range");
    }
}

// node-wallet-selfcontained: strip every
// <!--DILITHION_NODE_STRIP_BEGIN--> ... <!--DILITHION_NODE_STRIP_END--> block
// from the wallet page before serving it.
//
// The single wallet source (website/wallet.html) is shipped two ways: hosted on
// the website, and embedded in this binary. A few head elements make sense only
// in the hosted deployment and are actively wrong (or harmful) when the node
// serves the page — the PWA manifest/service worker describe the website's URL
// layout and would cache this token-bearing document, and the Google Fonts
// stylesheet is a third-party fetch that the node's own CSP blocks. Marking
// them in the source and deleting them here keeps ONE wallet source of truth
// instead of forking the file.
//
// Deliberately conservative: only well-formed BEGIN...END pairs are removed. An
// unmatched BEGIN leaves the document untouched from that point on rather than
// truncating it, so a future editing mistake degrades to "serves too much
// chrome", never to "serves a truncated wallet".
static std::string StripNodeOnlyBlocks(const std::string& html) {
    static const std::string kBegin = "<!--DILITHION_NODE_STRIP_BEGIN-->";
    static const std::string kEnd = "<!--DILITHION_NODE_STRIP_END-->";
    std::string out;
    out.reserve(html.size());
    size_t pos = 0;
    while (true) {
        size_t b = html.find(kBegin, pos);
        if (b == std::string::npos) break;
        size_t e = html.find(kEnd, b + kBegin.size());
        if (e == std::string::npos) break;  // unmatched BEGIN: keep the rest verbatim
        out.append(html, pos, b - pos);
        pos = e + kEnd.size();
    }
    out.append(html, pos, std::string::npos);
    return out;
}

CRPCServer::CRPCServer(uint16_t port)
    : m_port(port), m_threadPoolSize(8), m_wallet(nullptr), m_miner(nullptr), m_mempool(nullptr),
      m_blockchain(nullptr), m_utxo_set(nullptr), m_chainstate(nullptr),
      m_serverSocket(INVALID_SOCKET), m_permissions(nullptr), m_logger(nullptr),
      m_ssl_wrapper(nullptr), m_ssl_enabled(false), m_websocket_server(nullptr),
      m_restAPI(std::make_unique<CRestAPI>()), m_publicAPI(false),
      m_sessionTokens(std::make_unique<rpc::SessionTokenStore>())
{
    // Register RPC handlers - Wallet information
    m_handlers["getnewaddress"] = [this](const std::string& p) { return RPC_GetNewAddress(p); };
    m_handlers["getbalance"] = [this](const std::string& p) { return RPC_GetBalance(p); };
    m_handlers["getaddresses"] = [this](const std::string& p) { return RPC_GetAddresses(p); };
    m_handlers["listunspent"] = [this](const std::string& p) { return RPC_ListUnspent(p); };

    // Transaction creation
    m_handlers["sendtoaddress"] = [this](const std::string& p) { return RPC_SendToAddress(p); };
    m_handlers["estimatesendfee"] = [this](const std::string& p) { return RPC_EstimateSendFee(p); };
    m_handlers["consolidateutxos"] = [this](const std::string& p) { return RPC_ConsolidateUTXOs(p); };
    m_handlers["signrawtransaction"] = [this](const std::string& p) { return RPC_SignRawTransaction(p); };
    m_handlers["sendrawtransaction"] = [this](const std::string& p) { return RPC_SendRawTransaction(p); };

    // Transaction query
    m_handlers["gettransaction"] = [this](const std::string& p) { return RPC_GetTransaction(p); };
    m_handlers["listtransactions"] = [this](const std::string& p) { return RPC_ListTransactions(p); };
    m_handlers["getmempoolinfo"] = [this](const std::string& p) { return RPC_GetMempoolInfo(p); };

    // Blockchain query
    m_handlers["getblockchaininfo"] = [this](const std::string& p) { return RPC_GetBlockchainInfo(p); };
    m_handlers["getblocktrackerinfo"] = [this](const std::string& p) { return RPC_GetBlockTrackerInfo(p); };
    m_handlers["getblock"] = [this](const std::string& p) { return RPC_GetBlock(p); };
    m_handlers["getblockhash"] = [this](const std::string& p) { return RPC_GetBlockHash(p); };
    m_handlers["gettxout"] = [this](const std::string& p) { return RPC_GetTxOut(p); };
    m_handlers["checkchain"] = [this](const std::string& p) { return RPC_CheckChain(p); };

    // Wallet encryption
    m_handlers["getwalletinfo"] = [this](const std::string& p) { return RPC_GetWalletInfo(p); };
    m_handlers["encryptwallet"] = [this](const std::string& p) { return RPC_EncryptWallet(p); };
    m_handlers["walletpassphrase"] = [this](const std::string& p) { return RPC_WalletPassphrase(p); };
    m_handlers["walletlock"] = [this](const std::string& p) { return RPC_WalletLock(p); };
    m_handlers["walletpassphrasechange"] = [this](const std::string& p) { return RPC_WalletPassphraseChange(p); };

    // HD Wallet
    m_handlers["createhdwallet"] = [this](const std::string& p) { return RPC_CreateHDWallet(p); };
    m_handlers["restorehdwallet"] = [this](const std::string& p) { return RPC_RestoreHDWallet(p); };
    m_handlers["exportmnemonic"] = [this](const std::string& p) { return RPC_ExportMnemonic(p); };
    m_handlers["dumpprivkey"] = [this](const std::string& p) { return RPC_DumpPrivKey(p); };
    m_handlers["importprivkey"] = [this](const std::string& p) { return RPC_ImportPrivKey(p); };
    m_handlers["forcerebuild"] = [this](const std::string& p) { return RPC_ForceRebuild(p); };
    m_handlers["gethdwalletinfo"] = [this](const std::string& p) { return RPC_GetHDWalletInfo(p); };
    m_handlers["listhdaddresses"] = [this](const std::string& p) { return RPC_ListHDAddresses(p); };
    m_handlers["rescanwallet"] = [this](const std::string& p) { return RPC_RescanWallet(p); };
    m_handlers["clearwallettxs"] = [this](const std::string& p) { return RPC_ClearWalletTxs(p); };

    // Mining
    m_handlers["getmininginfo"] = [this](const std::string& p) { return RPC_GetMiningInfo(p); };
    m_handlers["startmining"] = [this](const std::string& p) { return RPC_StartMining(p); };
    m_handlers["stopmining"] = [this](const std::string& p) { return RPC_StopMining(p); };
    m_handlers["setminingaddress"] = [this](const std::string& p) { return RPC_SetMiningAddress(p); };
    m_handlers["setminingthreads"] = [this](const std::string& p) { return RPC_SetMiningThreads(p); };
    m_handlers["getminingaddress"] = [this](const std::string& p) { return RPC_GetMiningAddress(p); };
    m_handlers["getdfmpinfo"] = [this](const std::string& p) { return RPC_GetDFMPInfo(p); };
    m_handlers["getmikdistribution"] = [this](const std::string& p) { return RPC_GetMIKDistribution(p); };
    m_handlers["getfullmikdistribution"] = [this](const std::string& p) { return RPC_GetFullMIKDistribution(p); };

    // Network and general
    m_handlers["getnetworkinfo"] = [this](const std::string& p) { return RPC_GetNetworkInfo(p); };
    m_handlers["getrpcinfo"] = [this](const std::string& p) { return RPC_GetRPCInfo(p); };
    m_handlers["getpeerinfo"] = [this](const std::string& p) { return RPC_GetPeerInfo(p); };
    // Phase 9 PR9.3: --usenewpeerman burn-in telemetry (read-only views).
    m_handlers["getsyncstatus"] = [this](const std::string& p) { return RPC_GetSyncStatus(p); };
    m_handlers["getblockdownloadstats"] = [this](const std::string& p) { return RPC_GetBlockDownloadStats(p); };
    m_handlers["getconnectioncount"] = [this](const std::string& p) { return RPC_GetConnectionCount(p); };
    m_handlers["help"] = [this](const std::string& p) { return RPC_Help(p); };
    m_handlers["stop"] = [this](const std::string& p) { return RPC_Stop(p); };

    // Missing methods for functional tests
    m_handlers["getblockcount"] = [this](const std::string& p) { return RPC_GetBlockCount(p); };
    m_handlers["getbestblockhash"] = [this](const std::string& p) { return RPC_GetBestBlockHash(p); };
    m_handlers["getchaintips"] = [this](const std::string& p) { return RPC_GetChainTips(p); };
    m_handlers["getrawmempool"] = [this](const std::string& p) { return RPC_GetRawMempool(p); };
    m_handlers["generatetoaddress"] = [this](const std::string& p) { return RPC_GenerateToAddress(p); };
    m_handlers["getrawtransaction"] = [this](const std::string& p) { return RPC_GetRawTransaction(p); };
    m_handlers["decoderawtransaction"] = [this](const std::string& p) { return RPC_DecodeRawTransaction(p); };
    m_handlers["getindexinfo"] = [](const std::string& p) { return RPC_GetIndexInfo(p); };
    m_handlers["savemempool"] = [this](const std::string& p) { return RPC_SaveMempool(p); };
    // T1.B-2: testmempoolaccept (BC v28.0 port). Read-only validation; permission
    // READ_BLOCKCHAIN, rate limit 100/min. See server.h docstring + permissions.cpp.
    m_handlers["testmempoolaccept"] = [this](const std::string& p) { return RPC_TestMempoolAccept(p); };
    m_handlers["addnode"] = [this](const std::string& p) { return RPC_AddNode(p); };
    m_handlers["disconnectnode"] = [this](const std::string& p) { return RPC_DisconnectNode(p); };  // v4.0.22 manual peer disconnect

    // x402 payment methods (DilV only)
    m_handlers["verifyx402payment"] = [this](const std::string& p) { return RPC_VerifyX402Payment(p); };
    m_handlers["settlex402payment"] = [this](const std::string& p) { return RPC_SettleX402Payment(p); };
    m_handlers["getx402info"] = [this](const std::string& p) { return RPC_GetX402Info(p); };

    // Ban management
    m_handlers["setban"] = [this](const std::string& p) { return RPC_SetBan(p); };
    m_handlers["listbanned"] = [this](const std::string& p) { return RPC_ListBanned(p); };
    m_handlers["clearbanned"] = [this](const std::string& p) { return RPC_ClearBanned(p); };
    m_handlers["banmik"] = [this](const std::string& p) { return RPC_BanMIK(p); };
    m_handlers["unbanmik"] = [this](const std::string& p) { return RPC_UnbanMIK(p); };
    m_handlers["listbannedmiks"] = [this](const std::string& p) { return RPC_ListBannedMIKs(p); };

    // Sybil defense
    m_handlers["getsybilrelays"] = [this](const std::string& p) { return RPC_GetSybilRelays(p); };
    m_handlers["getcorrelatedalerts"] = [this](const std::string& p) { return RPC_GetCorrelatedAlerts(p); };

    // UTXO set queries
    m_handlers["getholdercount"] = [this](const std::string& p) { return RPC_GetHolderCount(p); };
    m_handlers["gettopholders"] = [this](const std::string& p) { return RPC_GetTopHolders(p); };

    // Block repair commands
    m_handlers["repairblocks"] = [this](const std::string& p) { return RPC_RepairBlocks(p); };
    m_handlers["checkblockdb"] = [this](const std::string& p) { return RPC_CheckBlockDB(p); };
    m_handlers["scanblockdb"] = [this](const std::string& p) { return RPC_ScanBlockDB(p); };
    m_handlers["requestblocks"] = [this](const std::string& p) { return RPC_RequestBlocks(p); };

    // Chain management commands
    m_handlers["invalidateblock"] = [this](const std::string& p) { return RPC_InvalidateBlock(p); };
    m_handlers["reconsiderblock"] = [this](const std::string& p) { return RPC_ReconsiderBlock(p); };

    // HTLC (Hash Time-Locked Contract) commands
    m_handlers["generatepreimage"] = [this](const std::string& p) { return RPC_GeneratePreimage(p); };
    m_handlers["createhtlc"] = [this](const std::string& p) { return RPC_CreateHTLC(p); };
    m_handlers["claimhtlc"] = [this](const std::string& p) { return RPC_ClaimHTLC(p); };
    m_handlers["refundhtlc"] = [this](const std::string& p) { return RPC_RefundHTLC(p); };
    m_handlers["decodehtlc"] = [this](const std::string& p) { return RPC_DecodeHTLC(p); };

    // Atomic swap orchestration
    m_handlers["initiateswap"] = [this](const std::string& p) { return RPC_InitiateSwap(p); };
    m_handlers["acceptswap"] = [this](const std::string& p) { return RPC_AcceptSwap(p); };
    m_handlers["listswaps"] = [this](const std::string& p) { return RPC_ListSwaps(p); };

    // Seed attestation (Phase 2+3). ExecuteRPC dispatches this one with the
    // request's peerAddr (see there); this params-only entry is what the
    // handler table, `help` and the permission census see, and anything that
    // calls it without a request (InvokeRPCForTest) has no caller address and
    // is refused by the handler.
    m_handlers["getmikattestation"] = [this](const std::string& p) {
        return RPC_GetMIKAttestation(p, std::string());
    };

    // T1.B: small RPCs cluster (Bitcoin Core port v28.0).
    // gettxoutproof is an instance method (needs m_blockchain access). The
    // wait-* family + verifytxoutproof are static -- they read only
    // g_chainstate or are pure-input.
    //
    // getblockstats is intentionally omitted from this cluster: shipping
    // without per-tx fee fields (avgfee/medianfee/feerate_percentiles/...)
    // would violate the project's "do not defer" + "world-class port from
    // Bitcoin Core" principles. It lands in the dedicated block-analytics
    // PR alongside undo-data exposure (T1.G coinstatsindex bundle) so the
    // full BC schema ships in one shot.
    m_handlers["waitfornewblock"]    = [](const std::string& p) { return RPC_WaitForNewBlock(p); };
    m_handlers["waitforblock"]       = [](const std::string& p) { return RPC_WaitForBlock(p); };
    m_handlers["waitforblockheight"] = [](const std::string& p) { return RPC_WaitForBlockHeight(p); };
    m_handlers["gettxoutproof"]      = [this](const std::string& p) { return RPC_GetTxOutProof(p); };
    m_handlers["verifytxoutproof"]   = [](const std::string& p) { return RPC_VerifyTxOutProof(p); };

    RebuildKnownMethods();
}

// The lock-free m_knownMethods read in HandleClient is safe only while no
// handler write happens during serving. That was a convention; this makes it a
// check at every write point (RebuildKnownMethods and the RegisterDNARpc
// handler writes). A debug build asserts; a release build logs and refuses.
bool CRPCServer::RefuseHandlerWriteWhileServing(const char* where) const {
    if (!m_running.load()) return false;
    std::cerr << "[RPC] " << where << " refused: the handler table is frozen while the server is running"
              << std::endl;
    assert(false && "RPC handler table written while the server is running");
    return true;
}

// Copy the handler names into m_knownMethods (see server.h). Runs only while
// the server is not serving: at the end of the constructor and at the end of
// RegisterDNARpc, both of which precede Start().
void CRPCServer::RebuildKnownMethods() {
    if (RefuseHandlerWriteWhileServing("RebuildKnownMethods")) return;
    m_knownMethods.clear();
    for (const auto& entry : m_handlers) {
        m_knownMethods.insert(entry.first);
    }
}

// The chain database for the STATIC handlers (verifytxoutproof's legacy
// merkle-root fallback, panel pack 1): they have no `this`, so the last
// server to register a chain DB publishes it here. The node runs one server;
// tests register per fixture. A server withdraws its own in Stop() (panel
// 16b8b807 R1: a stopped server serves nothing, and the node closes the
// chain DB after stopping the server) and again in its destructor (the
// backstop for a server that is destroyed without Stop()).
static std::atomic<CBlockchainDB*> s_static_rpc_blockchain{nullptr};

void CRPCServer::RegisterBlockchain(CBlockchainDB* blockchain) {
    m_blockchain = blockchain;
    s_static_rpc_blockchain.store(blockchain);
}

CRPCServer::~CRPCServer() {
    Stop();
    // Never leave the static handlers pointing at a chain DB this server
    // registered and may outlive.
    CBlockchainDB* mine = m_blockchain;
    s_static_rpc_blockchain.compare_exchange_strong(mine, nullptr);
}

void CRPCServer::RegisterDNARpc(digital_dna::DigitalDNARpc* dna_rpc) {
    if (!dna_rpc) return;

    // The handler table and the known-method set are written only while the
    // server is not serving (m_knownMethods is read without a lock). Both node
    // mains register before Start(); refuse a late call rather than race.
    //
    // The guard check, the handler-table writes and RebuildKnownMethods() all
    // run under m_lifecycleMutex, the mutex Start() and Stop() hold for their
    // whole bodies. A registration therefore cannot overlap a Start() that is
    // about to spawn workers, nor a Stop() that is still joining them: it sees
    // either "not yet started" (and finishes before Start() can begin) or
    // "running / draining" (and is refused).
    //
    // WebSocket workers need no counter of their own. The WebSocket listener is
    // started only by Start() (under this mutex) or by InitializeWebSocket()
    // while m_running is true, and Stop() stops it under this mutex; so
    // "m_running is false and the mutex is held" means no WebSocket worker can
    // be live either.
    std::lock_guard<std::mutex> lifecycle(m_lifecycleMutex);
    if (m_running.load() || m_live_workers.load() > 0) {  // workers may still be draining after Stop() clears m_running
        std::cerr << "[RPC] RegisterDNARpc ignored: the server is already running" << std::endl;
        return;
    }
    if (RefuseHandlerWriteWhileServing("RegisterDNARpc")) return;

    // Bridge DNA RPC commands into the main RPC handler dispatch.
    // DNA RPC uses map<string,string>, main RPC uses string -> string.
    auto commands = dna_rpc->list_commands();
    for (const auto& cmd : commands) {
        m_handlers[cmd] = [dna_rpc, cmd](const std::string& params) -> std::string {
            // Parse JSON params string into DNA's JsonObject (map<string,string>)
            digital_dna::JsonObject dna_params;
            if (!params.empty() && params != "[]" && params != "{}") {
                std::string s = params;
                if (s.front() == '{' || s.front() == '[') s = s.substr(1);
                if (s.back() == '}' || s.back() == ']') s.pop_back();

                size_t pos = 0;
                while (pos < s.size()) {
                    while (pos < s.size() && (s[pos] == ' ' || s[pos] == ',' || s[pos] == '\n' || s[pos] == '\t')) pos++;
                    if (pos >= s.size()) break;

                    if (s[pos] != '"') break;
                    size_t key_start = pos + 1;
                    size_t key_end = s.find('"', key_start);
                    if (key_end == std::string::npos) break;
                    std::string key = s.substr(key_start, key_end - key_start);
                    pos = key_end + 1;

                    while (pos < s.size() && (s[pos] == ':' || s[pos] == ' ')) pos++;
                    if (pos >= s.size()) break;

                    std::string value;
                    if (s[pos] == '"') {
                        size_t val_start = pos + 1;
                        size_t val_end = s.find('"', val_start);
                        if (val_end == std::string::npos) break;
                        value = s.substr(val_start, val_end - val_start);
                        pos = val_end + 1;
                    } else {
                        size_t val_start = pos;
                        while (pos < s.size() && s[pos] != ',' && s[pos] != '}' && s[pos] != ']' && s[pos] != ' ') pos++;
                        value = s.substr(val_start, pos - val_start);
                    }
                    dna_params[key] = value;
                }
            }

            auto result = dna_rpc->execute(cmd, dna_params);

            // Convert result map<string,string> to JSON string.
            // RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW: the DNA
            // commands echo client parameters into their values ("mik",
            // "address", "Identity not registered: <param>"), and the params
            // they see are cut out of the re-serialized JSON by quote-hunting,
            // so a value can hold '"', a trailing '\', or a fragment like
            // `{"a":"b`. A value goes out RAW only when it looks like a JSON
            // literal (the original sniff) AND is one complete, valid JSON
            // text; everything else -- including a sniffed value that does
            // not parse, such as "12.5%" -- goes out as an escaped string.
            // Keys are escaped as well. For every value that was valid JSON
            // before, the output is unchanged.
            std::ostringstream oss;
            oss << "{";
            bool first = true;
            for (const auto& [k, v] : result) {
                if (!first) oss << ",";
                oss << "\"" << EscapeJSON(k) << "\":";
                if (!v.empty() && (v[0] == '[' || v[0] == '{' || v == "true" || v == "false" ||
                    (v[0] >= '0' && v[0] <= '9') || v[0] == '-') &&
                    nlohmann::json::accept(v)) {
                    oss << v;
                } else {
                    oss << "\"" << EscapeJSON(v) << "\"";
                }
                first = false;
            }
            oss << "}";
            return oss.str();
        };
    }

    RebuildKnownMethods();
    std::cout << "[RPC] Registered " << commands.size() << " Digital DNA RPC commands" << std::endl;
}

bool CRPCServer::Start() {
    // E5: a Start() never interleaves with a Stop() still joining (see
    // m_lifecycleMutex in server.h).
    std::lock_guard<std::mutex> lifecycle(m_lifecycleMutex);
    if (m_running) {
        return false;
    }

    // CVE-2026-RPC-AUTH (Cursor close-readiness nit): defense-in-depth
    // invariant. If the production startup order ever changes such that
    // RPCAuth::InitializeAuth() is not called before Start(), refuse to
    // serve RPC. Belt-and-braces on the H1 wiring — the same class of
    // bug as the never-wired-in-production failure that gave the original
    // CVE its blast radius. CRPCServer::InitializePermissions() is the
    // *other* required init; verified via m_permissions presence.
    if (!RPCAuth::IsAuthConfigured()) {
        std::cerr << "[RPC] CRITICAL: Start() called before RPCAuth::InitializeAuth(). "
                  << "Refusing to serve RPC. Verify node startup order calls "
                  << "RPCAuth::InitializeAuth() in every credential path." << std::endl;
        return false;
    }
    if (!m_permissions) {
        std::cerr << "[RPC] CRITICAL: Start() called before InitializePermissions(). "
                  << "Refusing to serve RPC." << std::endl;
        return false;
    }

    // PR #38 red-team C5 follow-up: clear the cluster shutdown flag on
    // every Start(). Required because Boost test suites in this binary
    // run sequentially; a prior test's Stop() sets the flag, and without
    // a reset subsequent server starts would not properly handle
    // wait-* RPC traffic. Production also benefits: restarting an RPC
    // server (e.g. after re-init) returns to a clean wait-state.
    // (Reuses the test-only reset method since the operation is
    // identical.)
    ResetClusterStateForTests();

#ifdef _WIN32
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return false;
    }
#endif

    // RPC-001 FIX: Bind to localhost only for security (by default)
    // SECURITY: RPC server binds to 127.0.0.1 (localhost) only by default
    // This prevents remote network access and mitigates the risk of credential
    // interception, as HTTP Basic Auth transmits credentials in Base64 (not encrypted).
    //
    // IMPORTANT: For remote access, use SSH tunneling:
    //   ssh -L 8332:127.0.0.1:8332 user@remote-host
    //
    // PUBLIC API MODE (--public-api flag):
    // When m_publicAPI is true, binds to all interfaces to allow light wallet clients
    // to connect from any IP. Only the REST API endpoints (/api/v1/*) are accessible
    // without authentication. JSON-RPC endpoints still require auth.
    // SECURITY: Only enable on seed nodes, not home mining nodes.
    std::string bind_addr;
    if (m_publicAPI) {
        bind_addr = "";  // All interfaces (dual-stack IPv4+IPv6)
        std::cout << "[RPC] Public API mode enabled - binding to all interfaces:" << m_port << std::endl;
    } else {
        bind_addr = "127.0.0.1";  // Localhost only
    }

    socket_t rpc_sock;
    bool is_ipv6;
    if (!CSock::CreateListenSocket(static_cast<uint16_t>(m_port), bind_addr, rpc_sock, is_ipv6)) {
        ErrorMessage error = CErrorFormatter::NetworkError("bind RPC server",
            "Failed to bind to port " + std::to_string(m_port));
        error.recovery_steps = {
            "Check if port is already in use",
            "Verify you have permission to bind to this port",
            "Try a different port with --rpcport"
        };
        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
        return false;
    }
    m_serverSocket = static_cast<int>(rpc_sock);

    // Listen for connections
    if (listen(m_serverSocket, 128) == SOCKET_ERROR) {
        ErrorMessage error = CErrorFormatter::NetworkError("listen RPC server",
            "Failed to listen on socket");
        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
        closesocket(m_serverSocket);
        m_serverSocket = INVALID_SOCKET;
        return false;
    }

    // Log security notice
    if (m_publicAPI) {
        std::cout << "[RPC] Server bound to port " << m_port
                  << (is_ipv6 ? " (dual-stack IPv4+IPv6)" : " (IPv4 only)") << std::endl;
    } else {
        std::cout << "[RPC] Server bound to 127.0.0.1:" << m_port << " (localhost only)" << std::endl;
    }
    std::cout << "[RPC] SECURITY: For remote access, use SSH tunneling" << std::endl;

    // wallet-rpc-login-restore: configure the anti-DNS-rebinding Host allowlist
    // for RPC/REST. Loopback (127.0.0.1 / ::1 / localhost) is always allowed.
    // ONLY operator-explicit --rpcallowhost entries are added (C-01: the node's
    // own --externalip is NOT auto-added). This allowlist governs RPC/REST only;
    // the token-minting wallet-HTML path (GET / and GET /wallet) is served on
    // LOOPBACK Host ONLY, independent of this allowlist. Checked as the FIRST
    // gate in HandleClient, strictly above the wallet-HTML/OPTIONS/REST branches.
    m_hostValidator.Configure(static_cast<uint16_t>(m_port), m_rpcAllowHosts);
    m_hostValidatorReady = true;
    {
        std::cout << "[RPC] Host-header allowlist active (anti-DNS-rebinding, RPC/REST): ";
        bool first = true;
        for (const auto& h : m_hostValidator.AllowedHosts()) {
            std::cout << (first ? "" : ", ") << h;
            first = false;
        }
        std::cout << std::endl;
        if (m_publicAPI) {
            std::cout << "[RPC] Wallet UI (GET / and GET /wallet) and miner dashboard (GET /miner) are "
                         "DISABLED on this --public-api node (no page, no admin-token minting). "
                         "SSH-tunnel to a loopback RPC to use them."
                      << std::endl;
        } else {
            std::cout << "[RPC] Wallet UI (GET / and GET /wallet) and miner dashboard (GET /miner) are "
                         "served to LOOPBACK SOCKET PEERS ONLY (127.0.0.0/8, ::1); the Host header is not "
                         "trusted for this decision."
                      << std::endl;
        }
        if (m_publicAPI && m_rpcAllowHosts.empty()) {
            std::cout << "[RPC] WARNING: --public-api with no --rpcallowhost: only "
                         "loopback Host headers are accepted for RPC/REST. Remote "
                         "light-wallet REST clients that send Host: <seed-ip/name> "
                         "will be rejected. To allow them, set --rpcallowhost=<this "
                         "node's public IP or DNS name> EXPLICITLY (the node no longer "
                         "auto-allows its --externalip). This grants RPC/REST only — "
                         "the admin-token wallet UI stays loopback-only."
                      << std::endl;
        }
    }

    // Initialize REST API with component references
    if (m_restAPI) {
        m_restAPI->RegisterMempool(m_mempool);
        m_restAPI->RegisterBlockchain(m_blockchain);
        m_restAPI->RegisterUTXOSet(m_utxo_set);
        m_restAPI->RegisterChainState(m_chainstate);
        m_restAPI->RegisterRateLimiter(&m_rateLimiter);
        std::cout << "[RPC] REST API initialized for light wallet support" << std::endl;
    }

    // Start server thread
    m_running = true;
    if (m_chainstate) {
        m_chainstate->DeclareEpochParticipant("rpc-accept");
        // The request-handling pool declares its size: every worker resolves index
        // pointers, so one worker's checkpoint must not certify the pool.
        m_chainstate->DeclareEpochParticipant("rpc-worker", m_threadPoolSize);
    }
    m_serverThread = std::thread(&CRPCServer::ServerThread, this);

    // RPC-002: Start worker thread pool
    m_workerThreads.reserve(m_threadPoolSize);
    for (size_t i = 0; i < m_threadPoolSize; ++i) {
        m_workerThreads.emplace_back(&CRPCServer::WorkerThread, this);
    }
    std::cout << "[RPC] Started thread pool with " << m_threadPoolSize << " workers" << std::endl;

    // Start cleanup thread (rate limiter maintenance)
    m_cleanupThread = std::thread(&CRPCServer::CleanupThread, this);

    // WebSocket transport (if InitializeWebSocket configured it). Started here,
    // not in InitializeWebSocket, so its handshake policy -- Host allowlist,
    // credentials, permissions -- is fully configured before its listener
    // thread exists. A bind failure is reported and the node continues without
    // WebSocket, as before.
    StartWebSocketListener();

    return true;
}

void CRPCServer::Stop() {
    // Panel 16b8b807 (R1): withdraw the static handlers' chain DB FIRST, and
    // unconditionally (a server that registered a chain DB but never
    // started still published it). Only this server's own registration is
    // withdrawn (compare-exchange). A static handler already holding the
    // pointer finishes on it -- the worker joins below wait for it -- and
    // one arriving after this line sees null and fails closed (`[]`).
    {
        CBlockchainDB* mine = m_blockchain;
        s_static_rpc_blockchain.compare_exchange_strong(mine, nullptr);
    }

    // v4.6.0 lane E, item E5 (the RPC-lifecycle Stop() re-entrancy row):
    // IDEMPOTENT WITH WAIT. The whole teardown below runs under m_lifecycleMutex, so a second
    // caller blocks here until the first caller's joins are done, and then
    // reads m_running == false and returns. Before this, the check below ran
    // unlocked: the loser of the race returned at once while the winner was
    // still joining the workers, and main's shutdown walked on into
    // ReleaseNodeIndexes / database close with a request in flight. The
    // remaining early return is reached only when the server never started or
    // a previous Stop() has COMPLETED -- so a Stop() that returns means no
    // worker is running, whoever called it. Arm: rpc_tests
    // TestConcurrentStopWaitsForFirstCallersJoins.
    std::lock_guard<std::mutex> lifecycle(m_lifecycleMutex);
    if (!m_running) {
        return;
    }

    // v4.6.0 lane E: how many workers were still running when this stop
    // began (read BEFORE m_running is cleared), for the marker below.
    const int workers_running_at_stop = m_live_workers.load();

    m_running = false;

    // PR #38 red-team C5: wake any RPC worker parked in a wait-* long-poll
    // (waitfornewblock / waitforblock / waitforblockheight). Without this,
    // Ctrl+C would hang the node up to 5 minutes per outstanding wait
    // because the workers only wake on a real chain advancement. Done
    // before any other shutdown step so the workers can drain their
    // responses while the rest of teardown proceeds in parallel.
    NotifyClusterShutdown();

    // Phase 4: Stop WebSocket server
    if (m_websocket_server) {
        m_websocket_server->Stop();
    }

    // Shutdown and close server socket.
    //
    // EXCHANGE, not load-then-close-the-local. Claiming the fd and publishing
    // INVALID_SOCKET in one atomic step is what makes the close EXACTLY ONCE.
    //
    // A load/close/store trio is not merely weaker here -- it is worse than the
    // plain `int` this PR replaced. With three separate reads of the member (the
    // shape still live in the untouched twin at websocket.cpp:109-116, which
    // ⚠️ THIS FUNCTION CALLS at server.cpp:635-637 -- so the twin is not a
    // distant illustration, it is driven from inside this very teardown, and
    // every reachability argument made here propagates straight into it) a second
    // concurrent caller could re-read INVALID_SOCKET at the close and skip it,
    // so a double close needed an unlucky interleaving. Loading ONCE into a
    // local and closing THAT makes it certain: both callers hold the same live
    // fd in their own frame and both close it. That was reachable when Stop()
    // ran from main AND from the signal handler on another thread, both past an
    // unlocked `if (!m_running)`.
    //
    // v4.6.0 lane E (E5): since m_lifecycleMutex serialises Stop(), only ONE
    // caller ever reaches this block per Start(). The exchange stays -- it is
    // also what ServerThread's concurrent load of the fd pairs with (see the
    // ordering note below), and that pairing is not about Stop() callers.
    //
    // The JOIN block further down is what the mutex actually fixed. Before it,
    // joinable() stayed TRUE for the entire duration of the first caller's
    // join(), so two callers could both enter it -- concurrent join() on one
    // std::thread is a data race on the thread object, and
    // m_workerThreads.clear() destroyed objects the other caller was holding by
    // reference in its range-for. And the caller that LOST the m_running check
    // returned without waiting for those joins at all (lane E, item E5). Both
    // are closed by the mutex, not by joinable():
    //   SSL block     idempotent -- mutex + clear
    //   socket block  idempotent -- this exchange
    //   join block    single caller -- m_lifecycleMutex (E5)
    //
    // Ordering: m_running = false above is sequenced-before this release
    // exchange, so any thread observing INVALID_SOCKET here must also observe
    // m_running == false -- ServerThread breaks out rather than spinning in the
    // accept() retry.
    const int serverSock = m_serverSocket.exchange(INVALID_SOCKET,
                                                   std::memory_order_acq_rel);
    if (serverSock != INVALID_SOCKET) {
        // Shutdown the socket to unblock accept() call
        #ifdef _WIN32
        shutdown(serverSock, SD_BOTH);
        #else
        shutdown(serverSock, SHUT_RDWR);
        #endif

        closesocket(serverSock);
        // No store: the exchange already published INVALID_SOCKET, and did so
        // BEFORE the close rather than after -- which also narrows the window
        // in which ServerThread can still load a live fd this thread is about
        // to destroy.
    }

    // Wait for the accept thread: after this nothing pushes to m_clientQueue.
    if (m_serverThread.joinable()) {
        m_serverThread.join();
    }

    // Close every connection still queued, unserved. A socket
    // that already completed its SSL handshake belongs to m_ssl_connections
    // and is closed by the SSL cleanup below - exactly one close per
    // descriptor. Lock order queue -> ssl is not taken anywhere else.
    {
        std::lock_guard<std::mutex> qlock(m_queueMutex);
        std::lock_guard<std::mutex> slock(m_ssl_mutex);
        while (!m_clientQueue.empty()) {
            const int s = m_clientQueue.front();
            m_clientQueue.pop();
            if (m_ssl_connections.count(s)) continue;
            #ifdef _WIN32
            shutdown(s, SD_BOTH);
            #else
            shutdown(s, SHUT_RDWR);
            #endif
            closesocket(s);
        }
    }

    // Phase 3: Clean up all SSL connections
    if (m_ssl_wrapper) {
        std::lock_guard<std::mutex> lock(m_ssl_mutex);
        for (auto& pair : m_ssl_connections) {
            m_ssl_wrapper->SSLShutdown(pair.second);
            m_ssl_wrapper->SSLFree(pair.second);
            closesocket(pair.first);
        }
        m_ssl_connections.clear();
    }

    // RPC-002: Wake up all worker threads so they can exit
    m_queueCV.notify_all();

    // RPC-002: Wait for all worker threads to finish
    int workers_joined = 0;
    for (auto& thread : m_workerThreads) {
        if (thread.joinable()) {
            thread.join();
            ++workers_joined;
        }
    }
    m_workerThreads.clear();

    // Wait for cleanup thread
    if (m_cleanupThread.joinable()) {
        m_cleanupThread.join();
    }
    // v4.6.0 lane E: a COMPLETION marker -- the accept thread, every worker
    // (a handler can hold a CNode*) and the cleanup thread have exited.
    // Logged only when a worker join ran, with the live-worker count read
    // at the start. The unwind-order arm
    // (scripts/shutdown_unwind_order_test.sh) asserts it precedes the CNode
    // free and that the live count is at least 1.
    if (workers_joined > 0) {
        try {
            LogPrintf(ALL, INFO, "[Shutdown] joined: RPC server threads (%d joined, %d running when the stop began)",
                      workers_joined, workers_running_at_stop);
        } catch (...) {}
    }

#ifdef _WIN32
    WSACleanup();
#endif
}

bool CRPCServer::InitializePermissions(const std::string& configPath,
                                       const std::string& legacyUser,
                                       const std::string& legacyPassword) {
    // FIX-014: Initialize permission system
    m_permissions = std::make_unique<CRPCPermissions>();

    // Try to load from configuration file
    if (m_permissions->LoadFromFile(configPath)) {
        std::cout << "[RPC-PERMISSIONS] Loaded " << m_permissions->GetUserCount()
                  << " users from " << configPath << std::endl;
        return true;
    }

    // Fall back to legacy mode (single admin user)
    std::cout << "[RPC-PERMISSIONS] Config file not found, using legacy mode" << std::endl;

    if (!m_permissions->InitializeLegacyMode(legacyUser, legacyPassword)) {
        std::cerr << "[RPC-PERMISSIONS] ERROR: Failed to initialize permissions" << std::endl;
        return false;
    }

    // C-15 part 2 — WITHOUT THIS, ROTATING A SEED BREAKS THE NETWORK.
    //
    // Legacy mode registers exactly ONE user: whatever is in dilithion.conf.
    // Miner MIK registration is COMPILED INTO already-shipped binaries and
    // authenticates as `rpc:rpc`; the attestation quorum is 3-of-4. So the
    // moment an operator sets a real rpcpassword, `rpc:rpc` ceases to EXIST as
    // a user, every miner's attestation request 401s, and MIK registration
    // dies network-wide on both chains — unrepairable by any config change,
    // because we do not control those binaries.
    //
    // Demoting the default (InitializeLegacyMode above) is therefore not
    // sufficient on its own: the attestation identity must SURVIVE the
    // rotation. On a --public-api node (i.e. a seed, which is the only place
    // miners fetch attestations) we register it as a SEPARATE, permanently
    // least-privileged user so a real admin credential and the attestation
    // identity coexist. On a non-public node it is NOT registered — a home
    // miner's node serves no attestations and should not carry a
    // publicly-known identity at all.
    //
    // This is what makes Phase B (rotation) safe: set a real rpcpassword for
    // admin, and miners keep working through this identity.
    if (m_publicAPI &&
        !CRPCPermissions::IsKnownDefaultCredential(legacyUser, legacyPassword)) {
        if (m_permissions->RegisterPublicServiceIdentity("rpc", "rpc")) {
            std::cout << "[RPC-PERMISSIONS] Registered least-privilege attestation "
                         "identity 'rpc' (public-service mask; no admin, no wallet) "
                         "so miner MIK registration survives credential rotation"
                      << std::endl;
        } else {
            std::cerr << "[RPC-PERMISSIONS] WARNING: failed to register the "
                         "attestation identity — miner MIK registration may fail "
                         "against this seed" << std::endl;
        }
    }

    return true;
}

void CRPCServer::ServerThread() {
    // REGISTER AT ENTRY, THEN GO OFFLINE WHILE BLOCKED.
    //
    // ⚠️ THE OFFLINE SCOPE ALONE DOES NOT REGISTER THIS THREAD. A name reaches
    // the registry on its first NAMED checkpoint, and the scope's checkpoint is in
    // its DESTRUCTOR — which runs only when the wait RETURNS. On an idle node no
    // request ever arrives, so this thread would never register and the startup
    // census would refuse to start the node. Registering here, once, before the
    // first block, is what makes the census a statement about threads that EXIST
    // rather than threads that have been handed work.
    if (m_chainstate) m_chainstate->EpochCheckpoint("rpc-accept");

    // Phase 1.1: Wrap thread entry point in try/catch to prevent silent crashes
    try {
        while (m_running) {
        // Accept client connection
        struct sockaddr_in clientAddr;
        socklen_t clientLen = sizeof(clientAddr);
        // ONE acquire-load, then use the local. Pairs with Stop()'s
        // release-store of INVALID_SOCKET. Loading inside the accept() call
        // argument list would be a second, independent read.
        const int listenSock = m_serverSocket.load(std::memory_order_acquire);

        // DEFERRED-RECLAMATION CHECKPOINT — immediately BEFORE accept(), which is
        // the long block COORD asked about. RPC has no "iteration": it is
        // request/response, and accept() can wait indefinitely for a connection.
        // At this instant the previous request is finished and the next has not
        // arrived, so the thread holds no CBlockIndex*. Checkpointing HERE means
        // an idle RPC server pins NOTHING for the hours it may sit in accept();
        // checkpointing after the request instead would be equivalent here, but
        // stating it at the blocking call makes the reason explicit — a thread
        // waiting on I/O is holding nothing, so it should say so before it waits.
        int clientSocket;
        {
        // OFFLINE WHILE BLOCKED. accept() can wait indefinitely; an epoch
        // published just before it FREEZES for the whole wait and pins every
        // entry unlinked meanwhile. The scope re-enters before the request is
        // handled, which is the first thing that can resolve a pointer.
            EpochOfflineScope offline(m_chainstate);
            clientSocket = accept(listenSock, (struct sockaddr*)&clientAddr, &clientLen);
        }

        if (clientSocket == INVALID_SOCKET) {
            if (m_running) {
                // Error occurred
                continue;
            } else {
                // Server stopped
                break;
            }
        }

        // Bound the accept queue. This thread is the queue's
        // only producer, so a size read here can only shrink before the push
        // below: m_clientQueue.size() <= MAX_PENDING_RPC_CLIENTS always holds.
        // Checked before the SSL handshake so a flood never earns that work.
        {
            bool over_cap = false;
            {
                std::lock_guard<std::mutex> lock(m_queueMutex);
                over_cap = m_clientQueue.size() >= MAX_PENDING_RPC_CLIENTS;
            }
            if (over_cap) {
                const uint64_t n = ++m_droppedAccepts;
                if (ShouldLogRefusal(n)) {   // 1st, 2nd, 4th, ... : bounded log volume under a flood
                    std::cerr << "[RPC] accept queue full (" << MAX_PENDING_RPC_CLIENTS
                              << " pending, " << m_threadPoolSize
                              << " workers); dropping new connection (dropped_accepts="
                              << n << ")" << std::endl;
                }
                #ifdef _WIN32
                shutdown(clientSocket, SD_BOTH);
                #else
                shutdown(clientSocket, SHUT_RDWR);
                #endif
                closesocket(clientSocket);
                continue;
            }
        }

        // Phase 3: Perform SSL handshake if SSL is enabled
        if (m_ssl_enabled && m_ssl_wrapper) {
            // OFFLINE ACROSS THE HANDSHAKE. accept() returning puts this thread back
            // online, and the handshake that follows is a full round trip with a
            // remote peer that can stall for as long as the peer likes — pinning
            // every eviction meanwhile. It holds no CBlockIndex* by construction:
            // it moves bytes. POINTER-FREE IS NOT THE SAME AS PIN-FREE, which is
            // the whole of this finding.
            // ⚠️ BRACED TO THE HANDSHAKE ITSELF. Declared at the top of the
            // if-block, this scope covered the error handling, the logging and the
            // socket teardown too — everything up to the closing brace. Offline
            // must mean "blocked in this one call", not "somewhere in this branch".
            SSL* ssl = nullptr;
            {
                EpochOfflineScope offline(m_chainstate);
                ssl = m_ssl_wrapper->AcceptSSL(clientSocket);
            }
            if (!ssl) {
                // SSL handshake failed
                std::cerr << "[RPC-SSL] SSL handshake failed: "
                          << m_ssl_wrapper->GetLastError() << std::endl;
                #ifdef _WIN32
                shutdown(clientSocket, SD_BOTH);
                #else
                shutdown(clientSocket, SHUT_RDWR);
                #endif
                closesocket(clientSocket);
                continue;
            }
            // Store SSL pointer in map for HandleClient to retrieve
            {
                std::lock_guard<std::mutex> lock(m_ssl_mutex);
                m_ssl_connections[clientSocket] = ssl;
            }
        }

        // RPC-002: Add client to thread pool queue
        {
            std::lock_guard<std::mutex> lock(m_queueMutex);
            m_clientQueue.push(clientSocket);
        }
        // Notify one worker thread that work is available
        m_queueCV.notify_one();
        }
    } catch (const std::exception& e) {
        // Phase 1.1: Prevent silent thread crashes
        ErrorMessage error = CErrorFormatter::NetworkError("RPC server thread", e.what());
        error.severity = ErrorSeverity::CRITICAL;
        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
    } catch (...) {
        ErrorMessage error(ErrorSeverity::CRITICAL, "RPC Server Error", 
                          "RPC server thread crashed with unknown exception");
        error.recovery_steps.push_back("Check system logs");
        error.recovery_steps.push_back("Restart the node");
        error.recovery_steps.push_back("Report this issue");
        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
    }
}

// RPC-002: Worker Thread Implementation
void CRPCServer::WorkerThread() {
    LiveThreadScope live_scope(m_live_workers);  // v4.6.0 lane E: see Stop()
    // Phase 1.1: Wrap thread entry point in try/catch to prevent silent crashes
    try {
        while (m_running) {
        int clientSocket = INVALID_SOCKET;

        // DEFERRED-RECLAMATION CHECKPOINT — before the wait, not after the work.
        //
        // ⚠️ THIS IS THE THREAD THAT ACTUALLY RESOLVES BLOCK INDICES, not the
        // accept thread. RPC methods run HERE, on the worker pool; the accept
        // thread only hands a socket over. Checkpointing the accept thread alone
        // would have left every request-handling thread a non-participant, which
        // pins the whole graveyard for the process lifetime.
        //
        // At the loop top this worker has finished the previous request and taken
        // no new one, so it holds no CBlockIndex*. The pin bound is therefore ONE
        // REQUEST — and that includes the response write, because HandleClient
        // does the socket write itself. That write is bounded: SO_SNDTIMEO is set
        // to 10s per connection (RPC-017 slowloris hardening, below), so a slow
        // client extends the pin by seconds, not indefinitely.
        if (m_chainstate) m_chainstate->EpochCheckpoint("rpc-worker");

        // Wait for work or shutdown
        {
            std::unique_lock<std::mutex> lock(m_queueMutex);

            // Wait until there's work in the queue or we're shutting down
            {
                // OFFLINE FOR THE DURATION OF THE WAIT. Checkpointing before the wait
                // publishes an epoch that then FREEZES while this thread is parked, pinning
                // every entry unlinked afterwards -- a server asleep in accept() for an hour
                // pins an hour of evictions, which is what made the design note's "parked
                // threads pin nothing" false. Going offline removes this thread from the
                // quiescent-state calculation entirely, exactly as an exited thread is
                // removed; the scope re-enters on EVERY exit path, before anything is
                // resolved.
                EpochOfflineScope offline(m_chainstate);
                m_queueCV.wait(lock, [this] {
                    return !m_running || !m_clientQueue.empty();
                });
            }

            // Shutting down: leave whatever is still queued to Stop(), which
            // closes it unserved. Serving it here would stall shutdown
            // by up to 10 s per idle connection.
            if (!m_running) {
                return;
            }

            // Get next client socket from queue
            if (!m_clientQueue.empty()) {
                clientSocket = m_clientQueue.front();
                m_clientQueue.pop();
            }
        }

        // Handle client connection (outside the lock)
        // NOTE: HandleClient closes the socket internally in all code paths
        if (clientSocket != INVALID_SOCKET) {
            // E5 observability: counted for the whole of HandleClient, and
            // uncounted on an exception too (the catch below ends the thread).
            struct InFlight {
                std::atomic<size_t>& n;
                explicit InFlight(std::atomic<size_t>& c) : n(c) { n.fetch_add(1); }
                ~InFlight() { n.fetch_sub(1); }
            } in_flight(m_requestsInFlight);
            HandleClient(clientSocket);
            // Socket is already closed by HandleClient - do NOT close again here
            // Double-close was causing ERR_CONNECTION_ABORTED for subsequent connections
        }
        }
    } catch (const std::exception& e) {
        // Phase 1.1: Prevent silent thread crashes
        ErrorMessage error = CErrorFormatter::NetworkError("RPC worker thread", e.what());
        error.severity = ErrorSeverity::ERR;
        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
    } catch (...) {
        ErrorMessage error(ErrorSeverity::ERR, "RPC Worker Error",
                          "RPC worker thread crashed with unknown exception");
        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
    }
}

void CRPCServer::CleanupThread() {
    // Phase 1.1: Wrap thread entry point in try/catch to prevent silent crashes
    try {
        // Rate limiter maintenance: clean up old records every 5 minutes
        const std::chrono::minutes CLEANUP_INTERVAL(5);

        while (m_running) {
        // Sleep for 5 minutes, but wake up every second to check m_running
        for (int i = 0; i < 300 && m_running; i++) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }

        if (!m_running) {
            break;
        }

        // Clean up old rate limiter records
        m_rateLimiter.CleanupOldRecords();
        }
    } catch (const std::exception& e) {
        // Phase 1.1: Prevent silent thread crashes
        ErrorMessage error = CErrorFormatter::NetworkError("RPC cleanup thread", e.what());
        error.severity = ErrorSeverity::WARNING;
        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
    } catch (...) {
        std::cerr << "[RPC-Cleanup] FATAL: CleanupThread unknown exception" << std::endl;
    }
}

// The response headers every page that carries a session token sends: the page
// holds a credential, so it is hardened against framing, referrer and cache leaks.
// One definition, used by GET /wallet and GET /miner, so the two cannot drift.
static const char* TokenPageSecurityHeaders() {
    return
        // wallet-rpc-login-restore: the page now embeds a session token,
        // so harden it against framing / referrer / cache leaks.
        "Cache-Control: no-store, no-cache, must-revalidate\r\n"
        "Pragma: no-cache\r\n"
        "X-Frame-Options: DENY\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Referrer-Policy: no-referrer\r\n"
        // node-wallet-selfcontained: 'wasm-unsafe-eval' is added to
        // script-src, and NOTHING else about this policy changes. The
        // wallet's post-quantum signing module is a WebAssembly build
        // (js/dilithium.wasm), and WebAssembly.instantiate() is gated
        // by script-src: without this keyword the module cannot be
        // compiled at all, so the browser-side wallet has no ML-DSA.
        //
        // This is deliberately NOT the same as relaxing the policy:
        //   - it admits NO new origin. The .wasm is still subject to
        //     default-src 'self', so only WASM this node served can be
        //     compiled — a third-party CDN remains blocked, which is
        //     the whole point of keeping script-src at 'self'.
        //   - it does NOT enable eval()/new Function() for JavaScript.
        //     'wasm-unsafe-eval' exists precisely so a page can run
        //     WASM without opening the JS eval hole that the older
        //     'unsafe-eval' would.
        // Browsers too old to know the keyword ignore it and keep
        // blocking WASM — i.e. they degrade to today's behaviour.
        "Content-Security-Policy: default-src 'self'; "
           "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; "
           "style-src 'self' 'unsafe-inline'; "
           "img-src 'self' data:; connect-src 'self'; "
           "frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n"
        ;
}

void CRPCServer::HandleClient(int clientSocket) {
    // Phase 3: Get SSL connection if SSL is enabled
    SSL* ssl = nullptr;
    if (m_ssl_enabled && m_ssl_wrapper) {
        std::lock_guard<std::mutex> lock(m_ssl_mutex);
        auto it = m_ssl_connections.find(clientSocket);
        if (it != m_ssl_connections.end()) {
            ssl = it->second;
        }
    }

    // RPC-017 FIX: Reduce socket timeouts to prevent slowloris attacks
    // Reduced from 30s to 10s (sufficient for RPC, prevents connection exhaustion)
    // CID 1675178 FIX: Check return value of setsockopt to ensure timeout is set
    // setsockopt returns 0 on success, -1 on error
    #ifdef _WIN32
    DWORD timeout = 10000;  // 10 seconds in milliseconds
    // CID 1675178 FIX: setsockopt failure is non-critical
    (void)setsockopt(clientSocket, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    (void)setsockopt(clientSocket, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));
    #else
    struct timeval timeout;
    timeout.tv_sec = 10;  // 10 seconds (down from 30)
    timeout.tv_usec = 0;
    // CID 1675178 FIX: setsockopt failure is non-critical
    (void)setsockopt(clientSocket, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    (void)setsockopt(clientSocket, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));
    #endif

    // Get client IP for rate limiting
    // (m_peerIPOverrideForTest is empty in production; see server.h.)
    // Copied once per request under its own mutex (R2-3).
    std::string peerOverride;
    {
        std::lock_guard<std::mutex> overrideLock(m_peerIPOverrideMutex);
        peerOverride = m_peerIPOverrideForTest;
    }
    const std::string clientIP = peerOverride.empty()
                                     ? GetClientIP(clientSocket)
                                     : peerOverride;

    // Phase 3: Helper lambda for reading (works with both plain and SSL sockets)
    auto socket_read = [this, ssl](int socket_fd, void* buffer, int size) -> int {
        // OFFLINE ACROSS THE READ (round-8 F47, found by the guard's one-hop pass).
        // This is the RPC server's ONE read funnel and it blocks for as long as the
        // client takes to send its request, so a slow or stalled client held an
        // rpc-worker ONLINE for the whole of it.
        //
        // The WRITE side of this server was funnelled and wired rounds ago; the read
        // side was not, and nothing looked -- the write side being done made the pair
        // feel finished. That is the same "a fix aimed at a site leaves siblings"
        // shape, with the sibling being the opposite direction of the same funnel.
        //
        // Safe here: this reads REQUEST bytes, before dispatch, so no handler has
        // resolved anything yet -- the same argument as http_server's recv.
        //
        // The scope covers BOTH branches deliberately: SSLRead blocks exactly as
        // recv does, and scoping only the plain branch would leave every TLS client
        // pinning.
        EpochOfflineScope offline(m_chainstate);
        if (ssl && m_ssl_wrapper) {
            return m_ssl_wrapper->SSLRead(ssl, buffer, size);
        } else {
            return recv(socket_fd, (char*)buffer, size, 0);
        }
    };
    
    // Phase 3: Helper lambda for writing (works with both plain and SSL sockets)
    auto socket_write = [this, ssl](int socket_fd, const void* buffer, int size) -> int {
        // OFFLINE ACROSS THE WRITE. Every RPC response leaves through here, and a
        // slow client stalls the send for up to SO_SNDTIMEO (10 s per call, set
        // below) — during which an online worker pins every eviction. The response
        // is a fully-built buffer by this point and no CBlockIndex* is live on this
        // stack (see the handler census in the quiescence proof), so there is
        // nothing to hold across it.
        //
        // ⚠️ THIS IS A CONTRACT, NOT A PROPERTY OF THE CODE. Nothing prevents a
        // caller from holding a resolved CBlockIndex* across this write; the claim
        // that none does rests on a census of today's handlers (each returns a
        // built std::string, and every write happens in a caller frame), not on
        // anything the compiler or this scope enforces. A handler that ever streams
        // a response while walking the chain breaks it, and the breakage is silent
        // — the offline publication would then be a lie for the duration of the
        // write. Reviewed per site in the quiescence proof's scope-site table.
        EpochOfflineScope offline(m_chainstate);
        if (ssl && m_ssl_wrapper) {
            return m_ssl_wrapper->SSLWrite(ssl, buffer, size);
        } else {
            return send(socket_fd, (const char*)buffer, size, 0);
        }
    };
    
    // Helper lambda to properly close a client socket (shutdown + close prevents CLOSE-WAIT leak)
    auto close_client_socket = [this, &ssl, clientSocket]() {
        if (ssl && m_ssl_wrapper) {
            m_ssl_wrapper->SSLShutdown(ssl);
            m_ssl_wrapper->SSLFree(ssl);
            std::lock_guard<std::mutex> lock(m_ssl_mutex);
            m_ssl_connections.erase(clientSocket);
        }
        #ifdef _WIN32
        shutdown(clientSocket, SD_BOTH);
        #else
        shutdown(clientSocket, SHUT_RDWR);
        #endif
        closesocket(clientSocket);
    };

    // Phase 3: Helper lambda for sending response and cleaning up
    auto send_response_and_cleanup = [&close_client_socket, clientSocket, &socket_write](const std::string& response) {
        (void)socket_write(clientSocket, response.c_str(), response.size());  // CID 1675273/1675308: Best-effort
        close_client_socket();
    };

    // Check if IP is locked out due to failed auth attempts
    if (m_rateLimiter.IsLockedOut(clientIP)) {
        std::string response = BuildHTTPResponse(
            "{\"error\":\"Too many failed authentication attempts. Try again later.\"}"
        );
        send_response_and_cleanup(response);
        return;
    }

    // Check rate limit
    if (!m_rateLimiter.AllowRequest(clientIP)) {
        std::string response = BuildHTTPResponse(
            "{\"error\":\"Rate limit exceeded. Please slow down your requests.\"}"
        );
        send_response_and_cleanup(response);
        return;
    }

    // RPC-003 FIX: Separate HTTP and JSON-RPC body size limits
    // Dilithium sigs are ~3.7KB per input, so a 50-input tx = ~370KB signed hex
    // = ~740KB JSON body. 2MB allows headroom for larger consolidation txs.
    const size_t MAX_REQUEST_SIZE = 2 * 1024 * 1024;  // 2MB for HTTP (headers + body)
    const size_t MAX_JSONRPC_BODY_SIZE = 2 * 1024 * 1024;  // 2MB for JSON-RPC body
    const size_t CHUNK_SIZE = 4096;

    std::vector<char> buffer;
    buffer.reserve(CHUNK_SIZE);

    size_t totalRead = 0;
    bool requestComplete = false;

    // Phase 1: Read until we find the end of HTTP headers (\r\n\r\n)
    size_t headerEndPos = std::string::npos;
    while (totalRead < MAX_REQUEST_SIZE && !requestComplete) {
        char chunk[CHUNK_SIZE];
        int bytesRead = socket_read(clientSocket, chunk, sizeof(chunk));

        if (bytesRead <= 0) {
            // Connection closed or error
            if (totalRead == 0) {
                // No data received at all — close socket to avoid fd leak
                close_client_socket();
                return;
            }
            // Partial data received - treat as complete
            break;
        }

        // Append chunk to buffer
        buffer.insert(buffer.end(), chunk, chunk + bytesRead);
        totalRead += bytesRead;

        // Check if we have complete HTTP headers (end with \r\n\r\n)
        // CID 1675184 FIX: Pre-compute all bounds to prevent any overflow in loop
        // Validate bytesRead before casting to prevent integer overflow
        const size_t bufSize = buffer.size();
        if (bufSize >= 4 && bytesRead > 0) {
            // CID 1675184 FIX: Safe cast - bytesRead is int and we verified > 0 above
            // A positive int is always safely castable to size_t
            size_t bytesReadSize = static_cast<size_t>(bytesRead);

            // CID 1675184 FIX: Check for overflow in bytesReadSize + 3 before subtraction
            // This prevents overflowed constant from being used in arithmetic
            size_t searchStart = 0;
            if (bytesReadSize <= SIZE_MAX - 3) {
                // Safe to compute: bufSize > bytesReadSize + 3 check prevents underflow
                size_t sum = bytesReadSize + 3;
                if (bufSize > sum) {
                    searchStart = bufSize - sum;
                }
            }
            // If overflow would occur, searchStart remains 0 (search from beginning)

            // CVE-2026-RPC-PARSER (H-A4): RFC 7230 §3 requires CRLF line
            // termination. Previously this accepted bare LF (`\n\n`) as a
            // header terminator, but the Phase-2 header walker only splits
            // on `\r\n` — meaning an LF-only request would have its entire
            // header block treated as one line, bypassing Content-Length /
            // Transfer-Encoding smuggling guards entirely. Strict CRLF only.
            const size_t maxIdx = bufSize - 4;
            for (size_t i = searchStart; i <= maxIdx; i++) {
                if (buffer[i] == '\r' && buffer[i+1] == '\n' &&
                    buffer[i+2] == '\r' && buffer[i+3] == '\n') {
                    requestComplete = true;
                    headerEndPos = i + 4;
                    break;
                }
            }
        }
    }

    // Phase 2: If headers found, check Content-Length and read remaining body.
    // CVE-2026-RPC-PARSER (surgical): line-anchored header parsing.
    // Previously `headers.find("Content-Length:")` was a substring match that
    // would have matched `X-Content-Length:` or any other header containing
    // that substring. Also did not reject duplicate Content-Length or any
    // Transfer-Encoding header, both classic HTTP-request-smuggling shapes.
    // The full libevent migration is Phase B; this is the surgical guard.
    if (requestComplete && headerEndPos != std::string::npos) {
        std::string headers(buffer.data(), headerEndPos);

        auto ieq = [](char a, char b) {
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
            return a == b;
        };
        auto starts_with_ci = [&ieq](const std::string& line, const char* name, size_t name_len) {
            if (line.size() < name_len + 1) return false;
            for (size_t i = 0; i < name_len; i++) {
                if (!ieq(line[i], name[i])) return false;
            }
            return line[name_len] == ':';
        };

        // Walk header lines starting AFTER the request line.
        size_t pos = headers.find("\r\n");
        if (pos == std::string::npos) pos = 0; else pos += 2;

        int clCount = 0;
        bool teSeen = false;
        size_t contentLength = 0;
        bool malformed = false;

        while (pos < headers.size()) {
            size_t lineEnd = headers.find("\r\n", pos);
            if (lineEnd == std::string::npos) lineEnd = headers.size();
            if (lineEnd == pos) break;  // blank line: end of headers
            std::string line = headers.substr(pos, lineEnd - pos);
            pos = lineEnd + 2;

            // Reject obs-fold (leading whitespace continuation lines)
            if (!line.empty() && (line[0] == ' ' || line[0] == '\t')) {
                malformed = true;
                break;
            }

            if (starts_with_ci(line, "Content-Length", 14)) {
                clCount++;
                if (clCount > 1) { malformed = true; break; }
                size_t v = 15;
                while (v < line.size() && (line[v] == ' ' || line[v] == '\t')) v++;
                // Value must be only digits and within sane range
                if (v >= line.size()) { malformed = true; break; }
                size_t end = line.size();
                while (end > v && (line[end-1] == ' ' || line[end-1] == '\t')) end--;
                if (end - v > 19) { malformed = true; break; }  // 64-bit decimal max ~19 digits
                size_t cl = 0;
                for (size_t k = v; k < end; k++) {
                    if (line[k] < '0' || line[k] > '9') { malformed = true; break; }
                    cl = cl * 10 + static_cast<size_t>(line[k] - '0');
                    if (cl > MAX_REQUEST_SIZE) { malformed = true; break; }
                }
                if (malformed) break;
                contentLength = cl;
            } else if (starts_with_ci(line, "Transfer-Encoding", 17)) {
                // CVE-2026-RPC-PARSER: refuse Transfer-Encoding entirely.
                // Dilithion RPC speaks Content-Length-framed HTTP/1.1 only.
                // TE creates ambiguity (TE.CL / CL.TE smuggling).
                teSeen = true;
                break;
            }
        }

        if (malformed || teSeen) {
            std::string body = "{\"error\":\"Malformed HTTP request (CVE-2026-RPC-PARSER)\",\"code\":-32700}";
            std::ostringstream oss;
            oss << "HTTP/1.1 400 Bad Request\r\n"
                << "Content-Type: application/json\r\n"
                << "Content-Length: " << body.size() << "\r\n"
                << "Connection: close\r\n"
                << "\r\n"
                << body;
            std::string resp = oss.str();
            send_response_and_cleanup(resp);
            return;
        }

        // Read remaining body bytes if needed
        size_t totalNeeded = headerEndPos + contentLength;
        if (totalNeeded > MAX_REQUEST_SIZE) totalNeeded = MAX_REQUEST_SIZE;

        while (buffer.size() < totalNeeded) {
            char chunk[CHUNK_SIZE];
            int bytesRead = socket_read(clientSocket, chunk, sizeof(chunk));
            if (bytesRead <= 0) break;
            buffer.insert(buffer.end(), chunk, chunk + bytesRead);
            totalRead += bytesRead;
            if (totalRead >= MAX_REQUEST_SIZE) break;
        }
    }

    // Check if request exceeded size limit
    if (totalRead >= MAX_REQUEST_SIZE && !requestComplete) {
        std::string response = "HTTP/1.1 413 Payload Too Large\r\n"
                               "Content-Type: application/json\r\n"
                               "Content-Length: 52\r\n"
                               "Connection: close\r\n"
                               "\r\n"
                               "{\"error\":\"Request too large (max 1MB)\",\"code\":-32700}";
        send_response_and_cleanup(response);
        return;
    }

    // Null-terminate and convert to string
    buffer.push_back('\0');
    const std::string request(buffer.data());

    // ========================================================================
    // wallet-rpc-login-restore — ANTI-DNS-REBINDING HOST-HEADER ALLOWLIST.
    //
    // ORDERING INVARIANT (F-001 BLOCKER-1): this MUST be the first dispatch
    // check, strictly ABOVE the GET /miner, GET / & GET /wallet, OPTIONS, and
    // REST /api/v1/* branches below — every one of which otherwise serves a
    // response with no Host check (REST even bypasses auth+CSRF). A DNS-rebound
    // page (evil.com -> 127.0.0.1) is blocked here before it can read the
    // token-bearing wallet HTML or POST /api/v1/broadcast into the mempool.
    //
    // Default-deny: a missing / empty / duplicate / wrong-port / non-allowlisted
    // Host is rejected with 403. Mirrors geth --http.vhosts. Loopback names are
    // always allowed; --public-api seeds add operator --rpcallowhost entries.
    // ========================================================================
    // H-01 (F-002): FAIL-CLOSED. If the validator is not yet configured
    // (m_hostValidatorReady == false), REJECT rather than skip the gate. The
    // ready flag must never be a reason to *bypass* the anti-rebinding check on
    // this fund-drain surface — an un-configured validator denies all requests.
    // In production the flag is always true by the time worker threads accept
    // requests (Configure() runs before thread spawn in Start()), so this is a
    // no-op there; the point is to remove the open-by-omission failure mode so a
    // future reorder of Start() cannot silently disable rebinding protection.
    if (!m_hostValidatorReady || !m_hostValidator.IsRequestHostAllowed(request)) {
        if (m_logger) {
            m_logger->LogSecurityEvent("HOST_REJECTED", clientIP, "",
                m_hostValidatorReady
                    ? "Host header not in allowlist (possible DNS rebinding)"
                    : "Host validator not ready (fail-closed reject)");
        }
        const std::string body =
            "{\"error\":\"Forbidden: Host header not allowed (DNS-rebinding protection). "
            "Connect via 127.0.0.1/localhost or configure --rpcallowhost.\",\"code\":-32600}";
        std::ostringstream oss;
        oss << "HTTP/1.1 403 Forbidden\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n"
            << "X-Content-Type-Options: nosniff\r\n"
            << "X-Frame-Options: DENY\r\n"
            << "\r\n"
            << body;
        std::string resp_str = oss.str();
        send_response_and_cleanup(resp_str);
        return;
    }

    // Serve miner dashboard at GET /miner
    if (request.find("GET /miner") == 0) {
        // The page carries a session token, which stands for the node's
        // configured RPC credential, so it follows the wallet page's rule
        // exactly: the same gate, answered the same way.
        const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(
            m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);
        if (gate != rpc::TokenPageGate::Allowed) {
            const std::string refusal = TokenPageRefusal(gate, clientIP, "miner dashboard",
                                                         "miner dashboard", "MINER_HTML_REJECTED", "Miner");
            send_response_and_cleanup(refusal);
            return;
        }
        // C-18 (2026-08-20): mint + inject a session token, as the wallet page
        // does. Replace the FIRST occurrence only (the page's own sentinel
        // comparison must survive), and blank the placeholder when no token can
        // be minted so the literal sentinel never reaches the browser.
        std::string miner_html = GetMinerHTML();
        {
            const std::string placeholder = "__DILITHION_RPC_SESSION_TOKEN__";
            std::string token;
            if (RPCAuth::IsAuthConfigured() && !m_sessionAuthPass.empty() && m_sessionTokens) {
                token = MintPageToken();
            }
            size_t ph = miner_html.find(placeholder);
            if (ph != std::string::npos) {
                miner_html.replace(ph, placeholder.size(), token);
            }
        }
        std::ostringstream response;
        response << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: text/html; charset=utf-8\r\n"
                 << "Content-Length: " << miner_html.length() << "\r\n"
                 << "Connection: close\r\n"
                 // Same protective headers as the wallet page: this page also
                 // holds a session token.
                 << TokenPageSecurityHeaders()
                 << "\r\n"
                 << miner_html;
        std::string resp_str = response.str();
        send_response_and_cleanup(resp_str);
        return;
    }

    // Serve web wallet at GET /wallet or GET /wallet.html (or GET /).
    if (request.find("GET /wallet") == 0 || request.find("GET / HTTP") == 0) {
        // C-01b (F-003) / C-01 (F-002): the wallet HTML mints an ADMIN-bearing
        // session token, so it goes through the one gate every token page uses:
        // a public-API node refuses outright (checked FIRST, so it never
        // classifies the peer), then the REAL socket peer must be loopback (the
        // load-bearing origin decision; never the Host header), then the Host
        // must be a loopback name (anti-rebinding, fail-closed if the validator
        // is unready).
        {
            const rpc::TokenPageGate gate = rpc::CheckTokenPageGate(
                m_publicAPI, clientIP, m_hostValidatorReady, m_hostValidator, request);
            if (gate != rpc::TokenPageGate::Allowed) {
                const std::string refusal = TokenPageRefusal(gate, clientIP, "wallet UI", "wallet",
                                                             "WALLET_HTML_REJECTED", "Wallet");
                send_response_and_cleanup(refusal);
                return;
            }
        }
        // wallet-rpc-login-restore: mint a fresh same-origin session token and
        // inject it into the served HTML, replacing the hardcoded rpc:rpc creds.
        // The token is a REAL credential validated server-side on each RPC call
        // (see the auth block below). Rotated per page load; bound to this
        // process via m_sessionTokens. Only injected when auth is configured
        // (cookie/rpcuser model) AND we captured the real creds to resolve to.
        // node-wallet-selfcontained: drop the hosted-site-only head chrome (PWA
        // manifest/service worker + Google Fonts) — see StripNodeOnlyBlocks().
        std::string wallet_html = StripNodeOnlyBlocks(GetWalletHTML());
        if (RPCAuth::IsAuthConfigured() && !m_sessionAuthPass.empty() && m_sessionTokens) {
            const std::string token = MintPageToken();
            // Replace the placeholder regardless: if minting failed, the empty
            // string leaves the wallet to fall back to manual credentials rather
            // than shipping a guessable default.
            const std::string placeholder = "__DILITHION_RPC_SESSION_TOKEN__";
            size_t ph = wallet_html.find(placeholder);
            if (ph != std::string::npos) {
                wallet_html.replace(ph, placeholder.size(), token);
            }
        } else {
            // No auth configured (or creds not captured): blank the placeholder
            // so the literal sentinel never leaks into the page.
            const std::string placeholder = "__DILITHION_RPC_SESSION_TOKEN__";
            size_t ph = wallet_html.find(placeholder);
            if (ph != std::string::npos) wallet_html.replace(ph, placeholder.size(), "");
        }

        // dilv-node-wallet-csp-origin: tell the page which chain this node serves
        // ("dil"/"dilv") so the wallet's chain identity — units and the chainId
        // used for tx signing (DIL=1/DilV=2) — is authoritative rather than
        // guessed from the RPC port. Correct even on a custom --rpcport. Served
        // from this node's own ChainParams; same DILV discriminator used by the
        // swap RPCs. If the page is opened from disk the sentinel survives and
        // the client falls back to deriving the chain from its origin port.
        {
            const std::string chain_ph = "__DILITHION_CHAIN__";
            size_t cp = wallet_html.find(chain_ph);
            if (cp != std::string::npos) {
                wallet_html.replace(cp, chain_ph.size(),
                    Dilithion::g_chainParams->IsDilV() ? "dilv" : "dil");
            }
        }

        std::ostringstream response;
        response << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: text/html; charset=utf-8\r\n"
                 << "Content-Length: " << wallet_html.length() << "\r\n"
                 << "Connection: close\r\n"
                 << TokenPageSecurityHeaders()
                 << "\r\n"
                 << wallet_html;
        std::string resp_str = response.str();
        send_response_and_cleanup(resp_str);
        return;
    }

    // ========================================================================
    // node-wallet-selfcontained: serve the wallet page's own subresources.
    //
    // The wallet HTML is served with `default-src 'self'` and a script-src of
    // 'self', so every script/WASM it loads MUST come from this origin.
    // Previously the node served ONLY the HTML: /js/*.js fell through
    // to the REST branch below and came back as a 403 JSON body, and the two
    // libraries the page used to pull from cdn.jsdelivr.net were CSP-blocked
    // outright — so the page had no SHA3 and no light-wallet modules and could
    // not do address/crypto work at all. Allowing the CDN in script-src would
    // "fix" it by letting a third party ship signing code into users' wallets;
    // instead the assets are compiled in (src/api/wallet_assets.h) and served
    // from here.
    //
    // The three gates below intentionally MIRROR the wallet-HTML gates above
    // (public-API off, loopback socket peer, loopback Host). These assets carry
    // no session token, so the gates are not load-bearing for secrecy — they
    // exist so the wallet surface as a whole has ONE reachability rule, and so
    // a network-bound node exposes no more than it did before. Duplicated
    // rather than refactored so the audited wallet-HTML path above is not
    // touched by this change.
    //
    // Lookup is an exact string match against a fixed table — no path joining,
    // no filesystem access, no traversal reachable.
    // ========================================================================
    if (request.compare(0, 8, "GET /js/") == 0 ||
        request.compare(0, 17, "GET /favicon.ico ") == 0) {
        // Extract the path, dropping any query string / fragment.
        std::string asset_path;
        {
            size_t start = 4;  // after "GET "
            size_t end = request.find(' ', start);
            if (end != std::string::npos) asset_path = request.substr(start, end - start);
            size_t q = asset_path.find_first_of("?#");
            if (q != std::string::npos) asset_path.erase(q);
        }

        const std::string* asset_data = nullptr;
        const char* asset_mime = nullptr;
        const bool denied = m_publicAPI ||
                            !rpc::HostValidator::IsLoopbackIP(clientIP) ||
                            !m_hostValidatorReady ||
                            !m_hostValidator.IsRequestLoopbackHost(request);

        if (!denied && dilithion::walletassets::Lookup(asset_path, &asset_data, &asset_mime)) {
            std::ostringstream response;
            response << "HTTP/1.1 200 OK\r\n"
                     << "Content-Type: " << asset_mime << "\r\n"
                     << "Content-Length: " << asset_data->size() << "\r\n"
                     << "Connection: close\r\n"
                     // Revalidate every load: an upgraded binary must not be
                     // shadowed by a stale copy of a signing-path script.
                     << "Cache-Control: no-cache\r\n"
                     << "X-Content-Type-Options: nosniff\r\n"
                     << "X-Frame-Options: DENY\r\n"
                     << "Referrer-Policy: no-referrer\r\n"
                     << "\r\n"
                     << *asset_data;
            std::string resp_str = response.str();
            send_response_and_cleanup(resp_str);
            return;
        }

        // One uniform 404 for both "gated off" and "not in the table", so the
        // response does not disclose which of the two applied.
        const std::string body =
            "{\"error\":\"Not found\",\"code\":-32601}";
        std::ostringstream oss;
        oss << "HTTP/1.1 404 Not Found\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n"
            << "X-Content-Type-Options: nosniff\r\n"
            << "X-Frame-Options: DENY\r\n"
            << "\r\n"
            << body;
        std::string resp_str = oss.str();
        send_response_and_cleanup(resp_str);
        return;
    }

    // CVE-2026-RPC-CORS: No CORS. All OPTIONS preflights rejected.
    // Same-origin requests (bundled web wallet at /wallet) don't preflight.
    // Cross-origin callers are unsupported — they cannot read RPC responses.
    if (request.find("OPTIONS ") == 0) {
        std::string response = "HTTP/1.1 403 Forbidden\r\n"
                               "Content-Length: 0\r\n"
                               "Connection: close\r\n"
                               "\r\n";
        send_response_and_cleanup(response);
        return;
    }

    // REST API: Handle /api/v1/* endpoints for light wallet clients
    // These endpoints don't require authentication or CSRF headers (public read + broadcast)
    // Rate limiting is handled internally by the REST API handler
    if (m_restAPI) {
        // Extract path from HTTP request
        std::string method;
        std::string path;
        size_t methodEnd = request.find(' ');
        if (methodEnd != std::string::npos) {
            method = request.substr(0, methodEnd);
            size_t pathStart = methodEnd + 1;
            size_t pathEnd = request.find(' ', pathStart);
            if (pathEnd != std::string::npos) {
                path = request.substr(pathStart, pathEnd - pathStart);
            }
        }

        // Check if this is a REST API request
        if (CRestAPI::IsRESTRequest(path)) {
            // Extract body for POST requests
            std::string body;
            size_t bodyStart = request.find("\r\n\r\n");
            if (bodyStart != std::string::npos) {
                body = request.substr(bodyStart + 4);
            }

            // Handle the REST request
            std::string response = m_restAPI->HandleRequest(method, path, body, clientIP);
            send_response_and_cleanup(response);
            return;
        }
    }

    // RPC-004 FIX: CSRF Protection via Custom Header
    // Require X-Dilithion-RPC header to prevent Cross-Site Request Forgery
    // Browsers block custom headers in simple CORS requests, preventing CSRF attacks
    // This is the recommended approach for JSON-RPC APIs (simpler than CSRF tokens)
    //
    // The header is matched in the header block only (never the body), and
    // case-insensitively: a fixed-case match would
    // reject other casing (e.g. Python urllib's title-cased
    // "X-Dilithion-Rpc"), even though HTTP header names are case-insensitive
    // per RFC 9110 SS5.1. HasCSRFHeader() fixes both: it scans only the
    // header block (before the first blank line) and matches the header
    // name case-insensitively.
    const bool hasCSRFHeader = rpc::HasCSRFHeader(request);

    if (!hasCSRFHeader) {
        // CSRF block is logged to audit file only (not console) to avoid
        // spamming users — the web wallet's browser triggers this on every
        // page load, favicon request, etc.

        // Phase 1: Log security event
        if (m_logger) {
            m_logger->LogSecurityEvent("CSRF_BLOCKED", clientIP, "",
                "Missing X-Dilithion-RPC header");
        }

        // RPC-004: Reject requests without CSRF protection header
        // CVE-2026-RPC-CORS: No CORS headers on 403 response either.
        const std::string csrfBody = "{\"error\":\"CSRF protection: Missing X-Dilithion-RPC header. Include 'X-Dilithion-RPC: 1' in request.\",\"code\":-32600}";
        std::ostringstream csrfOss;
        csrfOss << "HTTP/1.1 403 Forbidden\r\n"
                << "Content-Type: application/json\r\n"
                << "Content-Length: " << csrfBody.size() << "\r\n"
                << "Connection: close\r\n"
                << "X-Content-Type-Options: nosniff\r\n"
                << "X-Frame-Options: DENY\r\n"
                << "\r\n"
                << csrfBody;
        std::string response = csrfOss.str();
        send_response_and_cleanup(response);
        return;
    }

    // FIX-014: Declare username outside auth block for permission checking
    std::string username = "";
    // CVE-2026-RPC-AUTH: previously defaulted to ROLE_ADMIN when the auth
    // block was skipped (which it always was, because InitializeAuth was
    // never wired in production). Defense in depth: default to 0 permissions
    // so any future path that skips the auth block fails closed rather than
    // open. Post-H1 the block always runs, so this default is normally
    // never observed — but it must be safe if it ever is.
    uint32_t userPermissions = 0;

    // Check authentication if configured
    if (RPCAuth::IsAuthConfigured()) {
        std::string authHeader;
        if (!ExtractAuthHeader(request, authHeader)) {
            // No Authorization header
            std::string response = BuildHTTPUnauthorized();
            send_response_and_cleanup(response);
            return;
        }

        // The credential check itself -- session-token alias, credential
        // cache, PBKDF2, permissions store -- is CheckCredentials, shared with
        // the WebSocket handshake so the two transports cannot drift apart.
        // The responses below are the ones this block always sent.
        const CredentialCheck cred =
            CheckCredentials(authHeader, clientIP, username, userPermissions, nullptr);
        if (cred == CredentialCheck::STORE_DIVERGENCE || cred == CredentialCheck::NOT_INITIALIZED) {
            std::string response = BuildCredentialServerError(cred);
            send_response_and_cleanup(response);
            return;
        }
        if (cred != CredentialCheck::OK) {
            std::string response = BuildHTTPUnauthorized();
            send_response_and_cleanup(response);
            return;
        }
    }

    // Parse HTTP request
    std::string jsonrpc;
    if (!ParseHTTPRequest(request, jsonrpc)) {
        // Invalid HTTP request
        std::string response = BuildHTTPResponse("{\"error\":\"Invalid HTTP request\"}");
        send_response_and_cleanup(response);
        return;
    }

    // RPC-003 FIX: Validate JSON-RPC body size (prevent DoS via large/nested JSON)
    if (jsonrpc.size() > MAX_JSONRPC_BODY_SIZE) {
        std::string response = "HTTP/1.1 413 Payload Too Large\r\n"
                               "Content-Type: application/json\r\n"
                               "Content-Length: 73\r\n"
                               "Connection: close\r\n"
                               "\r\n"
                               "{\"error\":\"JSON-RPC body too large (max 64KB)\",\"code\":-32700}";
        send_response_and_cleanup(response);
        return;
    }

    // Phase 2: Detect if this is a batch request (array) or single request (object)
    bool is_batch_request = false;
    try {
        nlohmann::json test_json = nlohmann::json::parse(jsonrpc);
        is_batch_request = test_json.is_array();
    } catch (...) {
        // Invalid JSON - will be caught below
    }

    // Phase 2: Handle batch requests
    if (is_batch_request) {
        std::vector<RPCRequest> batch_requests;
        try {
            batch_requests = ParseBatchRPCRequest(jsonrpc);
        } catch (const std::exception& e) {
            // Batch parse error
            std::vector<std::string> recovery = {
                "Check JSON syntax",
                "Verify Content-Type is application/json",
                "Ensure batch request is an array of JSON-RPC 2.0 objects"
            };
            RPCResponse rpcResp = RPCResponse::ErrorStructured(-32700,
                std::string("Batch parse error: ") + e.what(), "", "RPC-PARSE-ERROR", recovery);
            std::string response = BuildHTTPResponse(SerializeResponse(rpcResp));
            send_response_and_cleanup(response);
            return;
        } catch (...) {
            std::vector<std::string> recovery = {
                "Check JSON syntax",
                "Verify batch request format"
            };
            RPCResponse rpcResp = RPCResponse::ErrorStructured(-32700, "Batch parse error", "",
                "RPC-PARSE-ERROR", recovery);
            std::string response = BuildHTTPResponse(SerializeResponse(rpcResp));
            send_response_and_cleanup(response);
            return;
        }

        // Phase 2: Validate batch size (prevent DoS)
        const size_t MAX_BATCH_SIZE = 100;  // Limit batch to 100 requests
        if (batch_requests.size() > MAX_BATCH_SIZE) {
            std::vector<std::string> recovery = {
                "Reduce batch size to " + std::to_string(MAX_BATCH_SIZE) + " requests or fewer",
                "Split into multiple batch requests"
            };
            RPCResponse rpcResp = RPCResponse::ErrorStructured(-32600,
                "Batch size too large (max " + std::to_string(MAX_BATCH_SIZE) + " requests)",
                "", "RPC-BATCH-TOO-LARGE", recovery);
            std::string response = BuildHTTPResponse(SerializeResponse(rpcResp));
            send_response_and_cleanup(response);
            return;
        }

        // Phase 2: Check rate limiting for batch (count as single request for rate limiting)
        if (!m_rateLimiter.AllowRequest(clientIP)) {
            std::string response = "HTTP/1.1 429 Too Many Requests\r\n"
                                   "Content-Type: application/json\r\n"
                                   "Retry-After: 60\r\n"
                                   "Connection: close\r\n"
                                   "\r\n";
            std::vector<std::string> recovery = {
                "Wait 60 seconds before retrying",
                "Reduce request frequency"
            };
            RPCResponse rpcResp = RPCResponse::ErrorStructured(-32000,
                "Rate limit exceeded. Please slow down your requests.", "",
                "RPC-RATE-LIMIT", recovery);
            response += SerializeResponse(rpcResp);
            send_response_and_cleanup(response);
            return;
        }

        // Phase 2: Check permissions for batch (check each method in batch)
        // Note: We check permissions at batch level to avoid executing unauthorized requests
        // userPermissions was set earlier in HandleClient (after authentication)
        if (m_permissions) {
            for (const auto& req : batch_requests) {
                if (!req.method.empty() && 
                    !m_permissions->CheckMethodPermission(userPermissions, req.method)) {
                    // Permission denied for one or more methods in batch
                    // Return error response for the entire batch
                    std::string response = "HTTP/1.1 403 Forbidden\r\n"
                                           "Content-Type: application/json\r\n"
                                           "Connection: close\r\n"
                                           "\r\n";
                    std::vector<std::string> recovery = {
                        "Contact administrator to grant required permissions",
                        "Verify you are using the correct user account"
                    };
                    RPCResponse rpcResp = RPCResponse::ErrorStructured(-32000,
                        "Insufficient permissions for method '" + req.method + "' in batch",
                        "", "RPC-PERMISSION-DENIED", recovery);
                    response += SerializeResponse(rpcResp);
                    send_response_and_cleanup(response);
                    
                    // Log security event
                    if (m_logger) {
                        m_logger->LogSecurityEvent("PERMISSION_DENIED", clientIP, username,
                            "Attempted to call " + req.method + " in batch without required permissions");
                    }
                    return;
                }
            }
        }

        // Phase 2: Execute batch requests
        auto batch_start = std::chrono::steady_clock::now();
        std::vector<RPCResponse> batch_responses = ExecuteBatchRPC(batch_requests, clientIP, username, userPermissions);
        auto batch_end = std::chrono::steady_clock::now();
        auto batch_duration = std::chrono::duration_cast<std::chrono::milliseconds>(
            batch_end - batch_start);
        int64_t batch_duration_ms = batch_duration.count();

        // Phase 2: Log batch request
        if (m_logger && m_logger->IsEnabled()) {
            // Log each request in the batch individually
            for (size_t i = 0; i < batch_requests.size() && i < batch_responses.size(); ++i) {
                CRPCLogger::RequestLog log;
                log.timestamp = "";
                log.client_ip = clientIP;
                log.username = username;
                log.method = batch_requests[i].method;
                if (!batch_requests[i].params.empty()) {
                    uint8_t hash_bytes[32];
                    SHA3_256(reinterpret_cast<const uint8_t*>(batch_requests[i].params.data()),
                             batch_requests[i].params.size(), hash_bytes);
                    std::ostringstream oss;
                    oss << std::hex << std::setfill('0');
                    for (int j = 0; j < 8; ++j) {
                        oss << std::setw(2) << static_cast<int>(hash_bytes[j]);
                    }
                    log.params_hash = oss.str();
                } else {
                    log.params_hash = "";
                }
                log.success = batch_responses[i].error.empty();
                log.duration_ms = batch_duration_ms / batch_requests.size();  // Average per request
                
                if (!log.success) {
                    size_t code_pos = batch_responses[i].error.find("\"code\":");
                    if (code_pos != std::string::npos) {
                        size_t code_start = batch_responses[i].error.find_first_of("-0123456789", code_pos);
                        size_t code_end = batch_responses[i].error.find_first_not_of("0123456789-", code_start);
                        if (code_end != std::string::npos) {
                            log.error_code = batch_responses[i].error.substr(code_start, code_end - code_start);
                        }
                    }
                    log.error_message = batch_responses[i].error.substr(0, 200);
                } else {
                    log.error_code = "";
                    log.error_message = "";
                }
                
                m_logger->LogRequest(log);
            }
        }

        // Phase 2: Serialize and send batch response
        std::string batch_response_json = SerializeBatchResponse(batch_responses);
        std::string response = BuildHTTPResponse(batch_response_json);
        send_response_and_cleanup(response);
        return;
    }

    // Single request handling (existing code)
    RPCRequest rpcReq;
    try {
        rpcReq = ParseRPCRequest(jsonrpc);
    } catch (const std::exception& e) {
        // RPC-002 FIX: Proper error handling for parsing failures
        // UX: Enhanced error response
        std::vector<std::string> recovery = {
            "Check JSON syntax",
            "Verify Content-Type is application/json",
            "Ensure request follows JSON-RPC 2.0 format"
        };
        RPCResponse rpcResp = RPCResponse::ErrorStructured(-32700, 
            std::string("Parse error: ") + e.what(), "", "RPC-PARSE-ERROR", recovery);
        std::string response = BuildHTTPResponse(SerializeResponse(rpcResp));
        send_response_and_cleanup(response);
        return;
    } catch (...) {
        std::vector<std::string> recovery = {
            "Check JSON syntax",
            "Verify request format"
        };
        RPCResponse rpcResp = RPCResponse::ErrorStructured(-32700, "Parse error", "", 
            "RPC-PARSE-ERROR", recovery);
        std::string response = BuildHTTPResponse(SerializeResponse(rpcResp));
        send_response_and_cleanup(response);
        return;
    }

    // FIX-013 (RPC-002): Per-method rate limiting
    // Check method-specific rate limit after parsing but before execution
    // This prevents abuse of resource-intensive methods (walletpassphrase, sendtoaddress, etc.)
    // A name with no handler never reaches the limiter: it would store a
    // bucket for any string a caller sends. The request still goes on to the
    // permission check and ExecuteRPC, which answer it as before.
    // The question is answered from the frozen set, not the handler table:
    // every handler runs under m_handlersMutex, so asking the table would make a
    // request the limiter refuses wait for whatever handler is running.
    // Known limit (R2-4, no behaviour change): on this HTTP single path an
    // UNKNOWN method skips the limiter and still waits in ExecuteRPC behind
    // m_handlersMutex before it is answered "method not found".
    if (IsKnownMethod(rpcReq.method) && !m_rateLimiter.AllowMethodRequest(clientIP, rpcReq.method)) {
        // HTTP 429 Too Many Requests (method-specific limit exceeded)
        std::string response = "HTTP/1.1 429 Too Many Requests\r\n"
                               "Content-Type: application/json\r\n"
                               "Retry-After: 60\r\n"
                               "Connection: close\r\n"
                               "\r\n";

        // UX: Enhanced error response with recovery guidance
        std::vector<std::string> recovery = {
            "Wait 60 seconds before retrying",
            "Reduce request frequency",
            "Consider batching multiple operations"
        };
        RPCResponse rpcResp = RPCResponse::ErrorStructured(
            -32000,  // Server error code
            std::string("Rate limit exceeded for method '") + rpcReq.method +
                "'. Please slow down your requests.",
            rpcReq.id,
            "RPC-RATE-LIMIT",
            recovery
        );

        response += SerializeResponse(rpcResp);
        send_response_and_cleanup(response);

        // Audit log rate limit violations for sensitive methods
        std::cout << "[RPC-RATE-LIMIT] " << clientIP << " exceeded rate limit for method: "
                  << LogEscape(rpcReq.method) << std::endl;
        return;
    }

    // FIX-014 (RPC-004): Role-based authorization check
    // Check if user has permission to call this RPC method
    if (m_permissions && !m_permissions->CheckMethodPermission(userPermissions, rpcReq.method)) {
        // HTTP 403 Forbidden - insufficient permissions
        std::string response = "HTTP/1.1 403 Forbidden\r\n"
                               "Content-Type: application/json\r\n"
                               "Connection: close\r\n"
                               "\r\n";

        // UX: Enhanced error response with permission guidance
        std::vector<std::string> recovery = {
            "Contact administrator to grant required permissions",
            "Verify you are using the correct user account",
            "Check role-based access control configuration"
        };
        RPCResponse rpcResp = RPCResponse::ErrorStructured(
            -32000,  // Server error code
            std::string("Insufficient permissions for method '") + rpcReq.method + "'",
            rpcReq.id,
            "RPC-PERMISSION-DENIED",
            recovery
        );

        response += SerializeResponse(rpcResp);

        // Audit log authorization failure
        std::cout << "[RPC-AUTHORIZATION-DENIED] " << clientIP << " user '" << LogEscape(username)
                  << "' (role: " << CRPCPermissions::GetRoleName(userPermissions)
                  << ") attempted to call " << LogEscape(rpcReq.method) << " - DENIED" << std::endl;
        send_response_and_cleanup(response);
        return;
    }

    // Phase 1: Log request start time
    auto request_start = std::chrono::steady_clock::now();

    // The caller's address travels with the request (RPCRequest::peerAddr).
    rpcReq.peerAddr = clientIP;

    // Execute RPC
    RPCResponse rpcResp = ExecuteRPC(rpcReq);
    
    // Phase 1: Calculate request duration
    auto request_end = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(
        request_end - request_start);
    int64_t duration_ms = duration.count();

    // Phase 1: Structured request logging
    if (m_logger && m_logger->IsEnabled()) {
        CRPCLogger::RequestLog log;
        log.timestamp = "";  // Logger will set this automatically
        log.client_ip = clientIP;
        log.username = username;
        log.method = rpcReq.method;
        // Hash params for privacy (SHA-3-256, first 16 chars)
        if (!rpcReq.params.empty()) {
            uint8_t hash_bytes[32];
            SHA3_256(reinterpret_cast<const uint8_t*>(rpcReq.params.data()), rpcReq.params.size(), hash_bytes);
            std::ostringstream oss;
            oss << std::hex << std::setfill('0');
            for (int j = 0; j < 8; ++j) {
                oss << std::setw(2) << static_cast<int>(hash_bytes[j]);
            }
            log.params_hash = oss.str();
        } else {
            log.params_hash = "";
        }
        log.success = rpcResp.error.empty();
        log.duration_ms = duration_ms;
        
        if (!log.success) {
            // Extract error code from error JSON
            // Error format: {"code":-32600,"message":"..."}
            size_t code_pos = rpcResp.error.find("\"code\":");
            if (code_pos != std::string::npos) {
                size_t code_start = rpcResp.error.find_first_of("-0123456789", code_pos);
                size_t code_end = rpcResp.error.find_first_not_of("0123456789-", code_start);
                if (code_end != std::string::npos) {
                    log.error_code = rpcResp.error.substr(code_start, code_end - code_start);
                }
            }
            log.error_message = rpcResp.error.substr(0, 200);  // First 200 chars
        } else {
            log.error_code = "";
            log.error_message = "";
        }
        
        m_logger->LogRequest(log);
    }

    // RPC-016 FIX: Legacy audit log (console output) - keep for backward compatibility
    if (!rpcResp.error.empty()) {
        std::cout << "[RPC-AUDIT] " << clientIP << " called " << LogEscape(rpcReq.method)
                  << " - ERROR: " << LogEscape(rpcResp.error.substr(0, 100)) << std::endl;
    } else if (rpcReq.method == "sendtoaddress" || rpcReq.method == "encryptwallet" ||
               rpcReq.method == "walletpassphrase" || rpcReq.method == "exportmnemonic" ||
               rpcReq.method == "dumpprivkey" || rpcReq.method == "importprivkey" ||
               rpcReq.method == "stop" || rpcReq.method == "forcerebuild") {
        // Log sensitive operations
        std::cout << "[RPC-AUDIT] " << clientIP << " called " << LogEscape(rpcReq.method)
                  << " - SUCCESS" << std::endl;
    }

    // Send response
    std::string response = BuildHTTPResponse(SerializeResponse(rpcResp));
    send_response_and_cleanup(response);
}

// ============================================================================
// RPC-011 FIX: Configuration Security Notes
// ============================================================================
// SECURITY WARNING: RPC credentials in dilithion.conf are stored in plaintext!
//
// Mitigation steps:
// 1. Use strong passwords (16+ characters, mixed case, numbers, symbols)
// 2. Set restrictive file permissions: chmod 600 dilithion.conf (Unix)
// 3. Never commit dilithion.conf to version control
// 4. Consider using rpcauth format (Bitcoin-style hashed credentials)
// 5. Rotate passwords periodically
//
// Future enhancement: Implement rpcauth= config option for hashed credentials
// Format: rpcauth=<username>:<salt$hash>
// ============================================================================

// ============================================================================
// RPC-012 FIX: Error Message Sanitization (Production Guidance)
// ============================================================================
// Current implementation returns detailed error messages for debugging.
// For PRODUCTION deployment:
// 1. Set environment variable: DILITHION_PRODUCTION=1
// 2. Filter error messages to remove file paths, internal state
// 3. Log detailed errors to secure file, return generic messages to client
//
// Example production error response:
// {"error":"Internal server error","code":-32603,"ref":"err-uuid-12345"}
// (Full details logged securely with matching UUID for investigation)
// ============================================================================

// ============================================================================
// RPC-013 FIX: Mining Operation Resource Limits (Configuration)
// ============================================================================
// CMiningController::StartMining() enforces:
// 1. Max 1 concurrent mining session (atomic compare_exchange_strong)
// 2. Block template validation (null/invalid target rejection)
// 3. Auto RAM detection for RandomX mode (LIGHT vs FULL)
// 4. Thread count based on system cores
// ============================================================================

// ============================================================================
// RPC-020 FIX: Configurable Thread Pool Size (Low Priority)
// ============================================================================
// Current thread pool size is hardcoded to 8 in server.h:95
// For production, add config parameter: rpc_threads=<num>
// Recommended: num_cores * 2 (for I/O-bound workload)
// ============================================================================

// ============================================================================
// RPC-021 FIX: Error Codes vs Exceptions (Architecture Note)
// ============================================================================
// Current design throws exceptions for RPC errors, caught in ExecuteRPC()
// This is acceptable for JSON-RPC where exceptions map to error responses.
// No change needed - exception-based error handling is idiomatic for RPC.
// Exception → JSON-RPC error code mapping is handled correctly.
// ============================================================================

bool CRPCServer::ParseHTTPRequest(const std::string& request, std::string& jsonrpc) {
    // RPC-018 FIX: Validate HTTP version (must be HTTP/1.0 or HTTP/1.1)
    // Prevents HTTP/0.9 or malformed protocol attacks
    if (request.find("HTTP/1.1") == std::string::npos &&
        request.find("HTTP/1.0") == std::string::npos) {
        // Not a valid HTTP/1.x request
        return false;
    }

    // Validate method is POST (JSON-RPC requires POST)
    if (request.find("POST ") != 0) {
        return false;  // Only POST allowed for JSON-RPC
    }

    // Find the end of headers (blank line)
    size_t pos = request.find("\r\n\r\n");
    if (pos == std::string::npos) {
        pos = request.find("\n\n");
        if (pos == std::string::npos) {
            return false;
        }
        jsonrpc = request.substr(pos + 2);
    } else {
        jsonrpc = request.substr(pos + 4);
    }

    return !jsonrpc.empty();
}

std::string CRPCServer::BuildHTTPResponse(const std::string& body) {
    // RPC-009 FIX: Add comprehensive security headers
    std::ostringstream oss;
    oss << "HTTP/1.1 200 OK\r\n";
    oss << "Content-Type: application/json\r\n";
    oss << "Content-Length: " << body.size() << "\r\n";
    oss << "Connection: close\r\n";

    // RPC-009 FIX: Security headers to prevent common attacks
    oss << "X-Content-Type-Options: nosniff\r\n";  // Prevent MIME-sniffing
    oss << "X-Frame-Options: DENY\r\n";  // Prevent clickjacking
    oss << "X-XSS-Protection: 1; mode=block\r\n";  // XSS protection (legacy browsers)
    oss << "Content-Security-Policy: default-src 'none'\r\n";  // No external resources
    oss << "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n";  // Force HTTPS (future)
    oss << "Referrer-Policy: no-referrer\r\n";  // Don't leak referrer

    // CVE-2026-RPC-CORS: NO CORS headers. Bitcoin Core model: same-origin only.
    // The bundled web wallet at /wallet works because it is same-origin (browsers
    // don't enforce CORS for same-origin). Cross-origin callers (any third-party
    // website) cannot read responses, eliminating drive-by wallet drain entirely.

    oss << "\r\n";
    oss << body;
    return oss.str();
}

std::string CRPCServer::BuildHTTPUnauthorized() {
    std::string body = "{\"error\":\"Unauthorized - Invalid or missing credentials\"}";
    std::ostringstream oss;
    oss << "HTTP/1.1 401 Unauthorized\r\n";
    oss << "WWW-Authenticate: Basic realm=\"Dilithion RPC\"\r\n";
    oss << "Content-Type: application/json\r\n";
    oss << "Content-Length: " << body.size() << "\r\n";
    oss << "Connection: close\r\n";

    // RPC-009 FIX: Security headers (same as successful responses)
    oss << "X-Content-Type-Options: nosniff\r\n";
    oss << "X-Frame-Options: DENY\r\n";
    oss << "X-XSS-Protection: 1; mode=block\r\n";
    oss << "Content-Security-Policy: default-src 'none'\r\n";
    oss << "Referrer-Policy: no-referrer\r\n";

    // CVE-2026-RPC-CORS: NO CORS headers. See BuildHTTPResponse for rationale.

    oss << "\r\n";
    oss << body;
    return oss.str();
}

bool CRPCServer::ExtractAuthHeader(const std::string& request, std::string& authHeader) {
    // Look for "Authorization:" header (case-insensitive)
    size_t pos = 0;
    while (pos < request.size()) {
        // Find line start
        if (pos > 0 && request[pos - 1] != '\n') {
            pos++;
            continue;
        }

        // Check if this line starts with "Authorization:"
        if (request.compare(pos, 14, "Authorization:") == 0) {
            // Found it - extract the value
            size_t valueStart = pos + 14;
            // Skip whitespace
            while (valueStart < request.size() &&
                   (request[valueStart] == ' ' || request[valueStart] == '\t')) {
                valueStart++;
            }

            // Find end of line
            size_t valueEnd = request.find('\r', valueStart);
            if (valueEnd == std::string::npos) {
                valueEnd = request.find('\n', valueStart);
            }
            if (valueEnd == std::string::npos) {
                valueEnd = request.size();
            }

            authHeader = request.substr(valueStart, valueEnd - valueStart);
            return true;
        }

        pos++;
    }

    return false;  // No Authorization header found
}

// ============================================================================
// The credential check, shared by every transport.
//
// This is the body HandleClient's auth block had inline, moved verbatim apart
// from its exits: each `send_response_and_cleanup(...); return;` became a
// `return CredentialCheck::...`, and HandleClient maps those back to the same
// responses (401, or the two 503 bodies in BuildCredentialServerError). The
// WebSocket handshake calls it too, which is the point: there is ONE place that
// decides whether a credential is good, so the transports cannot drift apart.
// ============================================================================
CRPCServer::CredentialCheck CRPCServer::CheckCredentials(const std::string& authHeader,
                                                         const std::string& clientIP,
                                                         std::string& username,
                                                         uint32_t& userPermissions,
                                                         std::string* sessionTokenOut) {
    std::string password;

    // Parse credentials
    if (!RPCAuth::ParseAuthHeader(authHeader, username, password)) {
        // Malformed Authorization header
        return CredentialCheck::MALFORMED;
    }

    // wallet-rpc-login-restore: same-origin session-token credential.
    // The bundled wallet sends Authorization: Basic base64("__token__:<tok>").
    // If the username is the sentinel and the token validates server-side
    // (constant-time, TTL-bounded), substitute the REAL configured
    // credentials and let the rest of the auth path (cache, PBKDF2,
    // permissions) run UNCHANGED. The token is a credential ALIAS, never a
    // skip-auth bypass — defense in depth from F-001 HIGH-2 is preserved:
    // sendtoaddress/dumpprivkey still flow through RPCAuth + permissions.
    if (username == "__token__") {
        bool tokenOk = false;
        if (m_sessionTokens && !m_sessionAuthPass.empty()) {
            tokenOk = m_sessionTokens->Validate(password,
                                                static_cast<int64_t>(time(nullptr)));
        }
        if (!tokenOk) {
            // Invalid/expired session token. Treat exactly like bad creds:
            // record the failure and return 401. Never log the token value.
            m_rateLimiter.RecordAuthFailure(clientIP);
            if (m_logger) {
                m_logger->LogSecurityEvent("AUTH_FAILURE", clientIP, "__token__",
                    "Invalid or expired session token");
            }
            return CredentialCheck::BAD_TOKEN;
        }
        // A caller that holds a connection open past this one request (the
        // WebSocket transport) needs the token to re-validate it later.
        if (sessionTokenOut) {
            *sessionTokenOut = password;
        }
        // Resolve to the real configured credentials. Downstream auth +
        // permissions validate these — the token is never the auth secret
        // for the credential store itself.
        username = m_sessionAuthUser;
        password = m_sessionAuthPass;
    }

    // v4.4.2 NYC socket-leak fix: short-TTL credential cache. Sustained
    // same-credential traffic (Explorer + bridge relayer + miners all
    // hitting 127.0.0.1:8332 with the same rpc:rpc creds) would otherwise
    // run PBKDF2-HMAC-SHA3 100k iterations TWICE per request (~200 ms CPU
    // on a 2-vCPU host), saturate the worker pool, and produce CLOSE-WAIT
    // accumulation as clients FIN'd before responses landed. The cache
    // bypass is keyed on SHA3-256(user || 0x00 || pass), TTL 60 s on
    // success / 5 s on failure, bounded at 256 entries.
    //
    // IMPORTANT ordering: every caller runs the lockout/rate-limit checks
    // (IsLockedOut and AllowRequest) BEFORE calling this, so a cache hit
    // cannot bypass them. Cache hits also intentionally bypass the
    // RecordAuthSuccess / RecordAuthFailure counters — the original
    // outcome was already recorded when the entry was inserted on miss.
    uint32_t cachedPermissions = 0;
    RPCAuth::CachedAuthResult cacheRes =
        RPCAuth::TryCachedAuth(username, password, cachedPermissions);

    if (cacheRes == RPCAuth::CachedAuthResult::HitFail) {
        // Cached known-bad creds. Same response as a live failure, and
        // also increment the per-IP failure counter so the rate-limiter
        // lockout reflects sustained-bad-credentials traffic — without
        // this, a same-bad-cred flood would desync the lockout count
        // from reality (rate-limit accounting).
        m_rateLimiter.RecordAuthFailure(clientIP);
        if (m_logger) {
            m_logger->LogSecurityEvent("AUTH_FAILURE", clientIP, username,
                "Invalid credentials (cache hit)");
        }
        return CredentialCheck::BAD_CREDENTIALS;
    }

    if (cacheRes == RPCAuth::CachedAuthResult::HitSuccess) {
        // Fast path: skip BOTH PBKDF2 calls. permissions resolved from cache.
        userPermissions = cachedPermissions;
        return CredentialCheck::OK;
    }

    // Cache miss — full PBKDF2 path.
    if (!RPCAuth::AuthenticateRequest(username, password)) {
        // RPC-016 FIX: Audit log failed authentication attempt
        std::cout << "[RPC-SECURITY] Failed authentication from " << clientIP
                  << " (user: " << LogEscape(username) << ")" << std::endl;

        // Phase 1: Log security event
        if (m_logger) {
            m_logger->LogSecurityEvent("AUTH_FAILURE", clientIP, username,
                "Invalid credentials provided");
        }

        // Invalid credentials - record failure + cache the failure to
        // prevent flooding the PBKDF2 path with the same bad creds.
        m_rateLimiter.RecordAuthFailure(clientIP);
        RPCAuth::CacheAuthFail(username, password);
        return CredentialCheck::BAD_CREDENTIALS;
    }

    // RPC-016 FIX: Audit log successful authentication
    std::cout << "[RPC-AUDIT] Successful authentication from " << clientIP
              << " (user: " << LogEscape(username) << ")" << std::endl;

    // Phase 1: Log security event
    if (m_logger) {
        m_logger->LogSecurityEvent("AUTH_SUCCESS", clientIP, username, "Authentication successful");
    }

    // Authentication successful - reset failure counter
    m_rateLimiter.RecordAuthSuccess(clientIP);

    // FIX-014: Get user permissions for authorization checking
    if (!m_permissions) {
        // RPC auth invariant: m_permissions==nullptr means startup
        // skipped permissions init — an init-invariant violation. Post-H1
        // startup aborts if init fails, so this branch is dead under
        // normal conditions. Return 503 (not 401) so an operator sees the
        // real cause if the invariant is ever broken.
        std::cerr << "[RPC-PERMISSIONS] CRITICAL: Permissions subsystem not initialized "
                  << "but request reached permission check. Init invariant violated." << std::endl;
        if (m_logger) {
            m_logger->LogSecurityEvent("AUTH_INIT_INVARIANT", clientIP, username,
                "m_permissions==nullptr after successful auth — init order broken");
        }
        return CredentialCheck::NOT_INITIALIZED;
    }
    if (!m_permissions->AuthenticateUser(username, password, userPermissions)) {
        // RPC auth invariant: RPCAuth said yes, permissions
        // store says no. This is NOT an auth failure — both stores
        // are supposed to agree (port_review row #17). Return 503
        // so operators investigating a 401 spike don't dismiss it
        // as bad creds when the real cause is a permissions-store
        // divergence (the kind of bug that only surfaces during
        // incidents).
        std::cerr << "[RPC-PERMISSIONS] CRITICAL: Auth/permissions store divergence for user: "
                  << LogEscape(username) << " (RPCAuth accepted, CRPCPermissions rejected). "
                  << "Investigate immediately." << std::endl;
        if (m_logger) {
            m_logger->LogSecurityEvent("AUTH_STORE_DIVERGENCE", clientIP, username,
                "RPCAuth and CRPCPermissions disagree on credentials");
        }
        return CredentialCheck::STORE_DIVERGENCE;
    }

    std::cout << "[RPC-PERMISSIONS] User '" << LogEscape(username) << "' has role: "
              << CRPCPermissions::GetRoleName(userPermissions) << std::endl;

    // Cache the resolved permissions for subsequent same-credential
    // requests within the success TTL (60 s). Bypass-safe: lockout
    // and rate-limit checks ran before this function, and divergence
    // is NEVER cached (we don't reach this point on
    // divergence; the 503 branch returns earlier).
    RPCAuth::CacheAuthSuccess(username, password, userPermissions);
    return CredentialCheck::OK;
}

std::string CRPCServer::BuildCredentialServerError(CredentialCheck result) {
    const std::string body = (result == CredentialCheck::STORE_DIVERGENCE)
        ? "{\"error\":\"Server misconfiguration: RPC permissions store inconsistent. See server log.\",\"code\":-32603}"
        : "{\"error\":\"Server misconfiguration: RPC permissions not initialized. See server log.\",\"code\":-32603}";
    std::ostringstream oss;
    oss << "HTTP/1.1 503 Service Unavailable\r\n"
        << "Content-Type: application/json\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n"
        << "\r\n"
        << body;
    return oss.str();
}

namespace {
// JSON-RPC 2.0 section 4: an id "MUST contain a String, Number, or NULL
// value". Writes the id's JSON TEXT to `out` (the form RPCRequest::id holds)
// and returns nullptr, or returns the rejection reason and leaves `out` alone.
//   * string  -- at most 128 characters; serialized by the JSON library,
//                quoted and escaped, so it round-trips as the SAME string
//                whatever bytes it carries ('"', '\', control characters).
//   * integer -- signed or unsigned 64-bit, serialized as its exact decimal.
//                (The old path read every integer as int64_t, so an id above
//                INT64_MAX came back negative.)
//   * null    -- "null".
//   * a number with a fraction or an exponent is REJECTED, exactly as before.
//     The spec says ids SHOULD NOT carry fractional parts, and echoing one
//     means a trip through a binary double (1.10 comes back as 1.1), so the
//     id a client matches on would not be the id it sent. Rejecting keeps the
//     invariant "the id we emit is the id you sent". Booleans, arrays and
//     objects are not ids at all.
const char* EncodeRequestId(const nlohmann::json& id_field, std::string& out) {
    if (id_field.is_string()) {
        if (id_field.get_ref<const std::string&>().length() > 128) {
            return "Request ID too long (max 128 characters)";
        }
    } else if (!id_field.is_number_integer() && !id_field.is_null()) {
        return "'id' field must be string, number, or null";
    }
    out = id_field.dump(-1, ' ', /*ensure_ascii=*/false,
                        nlohmann::json::error_handler_t::replace);
    return nullptr;
}

// The "id" member of a response: `id` verbatim when it is exactly one JSON
// string, number or null (what EncodeRequestId produces), "null" when the
// request had no id, and otherwise -- a caller that stored raw bytes instead
// of JSON text -- those bytes as an escaped JSON string. Never anything that
// can end the envelope early or add a member to it.
std::string ResponseIdJSON(const std::string& id) {
    if (id.empty()) return "null";
    const nlohmann::json parsed =
        nlohmann::json::parse(id, nullptr, /*allow_exceptions=*/false);
    if (!parsed.is_discarded() &&
        (parsed.is_string() || parsed.is_number() || parsed.is_null())) {
        return id;
    }
    return "\"" + CRPCServer::EscapeJSON(id) + "\"";
}
}  // namespace

/**
 * RPC-007 FIX: Replace manual string parsing with proper JSON library
 *
 * OLD CODE (FRAGILE):
 *   163 lines of manual substr() and find() calls
 *   Custom bounds checking at every step
 *   Hard to maintain, easy to introduce bugs
 *   Doesn't handle edge cases (escaped quotes, unicode, etc.)
 *
 * NEW CODE (ROBUST):
 *   Use nlohmann/json - industry-standard, battle-tested library
 *   Automatic type checking and validation
 *   Handles all JSON edge cases correctly
 *   Clear error messages for debugging
 *
 * Security benefits:
 *   - Proper JSON parsing prevents injection attacks
 *   - Built-in depth limiting prevents stack overflow
 *   - Handles malformed JSON safely
 *   - Type-safe parameter extraction
 */
RPCRequest CRPCServer::ParseRPCRequest(const std::string& json_str) {
    RPCRequest req;

    // Validate input is not empty
    if (json_str.empty()) {
        throw std::runtime_error("Empty JSON-RPC request");
    }

    // Parse JSON with automatic error handling
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(json_str);
    } catch (const nlohmann::json::parse_error& e) {
        throw std::runtime_error("JSON parse error: " + std::string(e.what()));
    }

    // Validate root is an object
    if (!j.is_object()) {
        throw std::runtime_error("JSON-RPC request must be an object");
    }

    // RPC-002 FIX: Validate JSON depth (prevent stack overflow)
    // nlohmann/json has built-in depth limiting, but we add explicit check
    auto validateDepth = [](const nlohmann::json& obj, size_t max_depth = 10) {
        std::function<size_t(const nlohmann::json&, size_t)> getDepth;
        getDepth = [&](const nlohmann::json& o, size_t current) -> size_t {
            if (current > max_depth) {
                throw std::runtime_error("JSON nesting too deep (max 10 levels)");
            }
            size_t max = current;
            if (o.is_object()) {
                for (auto it = o.begin(); it != o.end(); ++it) {
                    max = std::max(max, getDepth(it.value(), current + 1));
                }
            } else if (o.is_array()) {
                for (const auto& item : o) {
                    max = std::max(max, getDepth(item, current + 1));
                }
            }
            return max;
        };
        getDepth(obj, 0);
    };
    validateDepth(j);

    // Extract jsonrpc version (should be "2.0")
    if (j.contains("jsonrpc")) {
        if (!j["jsonrpc"].is_string()) {
            throw std::runtime_error("'jsonrpc' field must be a string");
        }
        req.jsonrpc = j["jsonrpc"].get<std::string>();
        if (req.jsonrpc != "2.0") {
            throw std::runtime_error("Unsupported JSON-RPC version: " + req.jsonrpc);
        }
    } else {
        req.jsonrpc = "2.0";  // Default to 2.0
    }

    // Extract method (REQUIRED field)
    if (!j.contains("method")) {
        throw std::runtime_error("Missing required 'method' field");
    }
    if (!j["method"].is_string()) {
        throw std::runtime_error("'method' field must be a string");
    }
    req.method = j["method"].get<std::string>();

    // Validate method name
    const size_t MAX_METHOD_LEN = 64;
    if (req.method.empty()) {
        throw std::runtime_error("Empty method name");
    }
    if (req.method.length() > MAX_METHOD_LEN) {
        throw std::runtime_error("Method name too long (max 64 characters)");
    }

    // Validate method contains only allowed characters: ASCII letters, digits
    // and underscore. RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW: the old
    // test was isalnum(char), which hands isalnum a NEGATIVE value for every
    // byte >= 0x80 -- undefined behaviour, and on a C runtime that indexes a
    // ctype table with it, a read in front of the table -- so whether a
    // non-ASCII method name got through depended on the platform. The
    // predicate is now explicit and platform-independent, and accepts exactly
    // the ASCII set isalnum accepted in the C locale.
    // The rejection quotes the offending CHARACTER, not a lone byte: `method`
    // is valid UTF-8 (the JSON parser rejects anything else), so the whole
    // sequence starting at the bad lead byte is quoted. The error builders
    // escape the message, so a '"' or '\' in the name cannot end it early.
    for (size_t i = 0; i < req.method.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(req.method[i]);
        const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                             (c >= '0' && c <= '9') || c == '_';
        if (!allowed) {
            const size_t seq_len = (c >= 0xF0) ? 4 : (c >= 0xE0) ? 3 : (c >= 0xC0) ? 2 : 1;
            throw std::runtime_error("Invalid character in method name: '" +
                                     req.method.substr(i, seq_len) + "'");
        }
    }

    // Extract id (OPTIONAL field per JSON-RPC 2.0 spec). Held as JSON TEXT of
    // the same JSON type (RPCRequest::id), so the response echoes a string id
    // as a string -- "1" stays "1", "null" stays "null" -- and escapes
    // whatever bytes it carries. The old path stored a string id's raw bytes
    // and SerializeResponse re-guessed the type from its first character.
    if (j.contains("id")) {
        if (const char* rejected = EncodeRequestId(j["id"], req.id)) {
            throw std::runtime_error(rejected);
        }
    }

    // Extract params (OPTIONAL field)
    // Store params as JSON string for backward compatibility with existing RPC methods
    if (j.contains("params")) {
        const auto& params_field = j["params"];
        if (params_field.is_object() || params_field.is_array()) {
            req.params = params_field.dump();  // Serialize back to JSON string
        } else if (params_field.is_null()) {
            req.params = "null";
        } else {
            throw std::runtime_error("'params' field must be object, array, or null");
        }
    }

    return req;
}

RPCResponse CRPCServer::ExecuteRPC(const RPCRequest& request) {
    std::lock_guard<std::mutex> lock(m_handlersMutex);
    m_handlerDispatchesForTest.fetch_add(1, std::memory_order_relaxed);

    // Sweep the wallet's unlock timeout on every RPC dispatch, not just
    // on the spend path, so a wallet unlocked with `walletpassphrase <timeout>`
    // re-locks on the wall clock. Exports (dumpprivkey/exportmnemonic) gate on
    // the raw unlocked flag, so the sweep must run first. Doing it
    // here, before any handler runs, means every RPC call (not just wallet ones)
    // opportunistically re-locks an expired wallet before its guard is consulted.
    if (m_wallet) {
        m_wallet->CheckUnlockTimeout();
    }

    // Find handler
    auto it = m_handlers.find(request.method);
    if (it == m_handlers.end()) {
        // UX: Enhanced error for method not found
        std::vector<std::string> recovery = {
            "Check method name spelling",
            "Verify method is available in this version",
            "Use 'help' method to list available methods"
        };
        return RPCResponse::ErrorStructured(-32601, 
            "Method not found: " + request.method, request.id,
            "RPC-METHOD-NOT-FOUND", recovery);
    }

    // Execute handler. The handler table takes params only; the one handler
    // that decides on WHO is calling gets the request's own address, which
    // every dispatch path sets from its socket (RPCRequest::peerAddr).
    try {
        std::string result = (request.method == "getmikattestation")
                                  ? RPC_GetMIKAttestation(request.params, request.peerAddr)
                                  : it->second(request.params);
        return RPCResponse::Success(result, request.id);
    } catch (const std::exception& e) {
        return RPCResponse::Error(-32603, e.what(), request.id);
    }
}

std::vector<RPCRequest> CRPCServer::ParseBatchRPCRequest(const std::string& json_str) {
    std::vector<RPCRequest> requests;

    // Validate input is not empty
    if (json_str.empty()) {
        throw std::runtime_error("Empty JSON-RPC batch request");
    }

    // Parse JSON
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(json_str);
    } catch (const nlohmann::json::parse_error& e) {
        throw std::runtime_error("JSON parse error: " + std::string(e.what()));
    }

    // Validate root is an array
    if (!j.is_array()) {
        throw std::runtime_error("JSON-RPC batch request must be an array");
    }

    // Validate batch is not empty
    if (j.empty()) {
        throw std::runtime_error("Batch request array cannot be empty");
    }

    // The id an INVALID element is answered with. JSON-RPC 2.0 section 5: the
    // id of the request it answers, or null when that id cannot be determined.
    // It goes through the SAME encoder as a valid request's id, so it is JSON
    // text of the same type. The old code stored item["id"].dump() -- already
    // JSON, quotes included -- and SerializeResponse then wrapped a string id
    // in a second pair of quotes ("id":""abc""), which is not JSON at all.
    // An id that is not an acceptable id (bool, array, object, fraction, a
    // string over 128 characters) is answered with null.
    auto invalid_element_id = [](const nlohmann::json& item) -> std::string {
        std::string id_text;
        if (item.is_object() && item.contains("id") &&
            EncodeRequestId(item.at("id"), id_text) == nullptr) {
            return id_text;
        }
        return "null";
    };

    // Parse each request in the batch
    for (const auto& item : j) {
        // Each item must be an object
        if (!item.is_object()) {
            // Per JSON-RPC 2.0 spec, invalid requests in batch should result in error response
            // We'll create a request with error flag
            RPCRequest req;
            req.method = "";  // Invalid request marker
            req.id = invalid_element_id(item);
            requests.push_back(req);
            continue;
        }

        // Serialize item back to string and parse as single request
        std::string item_str = item.dump();
        try {
            RPCRequest req = ParseRPCRequest(item_str);
            requests.push_back(req);
        } catch (const std::exception& e) {
            // Invalid request in batch - create error request
            RPCRequest req;
            req.method = "";  // Invalid request marker
            req.id = invalid_element_id(item);
            requests.push_back(req);
        }
    }

    return requests;
}

std::vector<RPCResponse> CRPCServer::ExecuteBatchRPC(const std::vector<RPCRequest>& requests,
                                                      const std::string& clientIP,
                                                      const std::string& username,
                                                      uint32_t userPermissions) {
    std::vector<RPCResponse> responses;
    (void)username;

    for (const auto& request : requests) {
        // Handle invalid requests (from batch parsing)
        if (request.method.empty()) {
            RPCResponse error_resp = RPCResponse::ErrorStructured(-32600,
                "Invalid Request", request.id, "RPC-INVALID-REQUEST",
                {"Check JSON-RPC 2.0 format", "Verify request is a valid object"});
            responses.push_back(std::move(error_resp));
            continue;
        }

        // Reject unknown method names BEFORE they ever reach the rate
        // limiter. AllowMethodRequest() below creates a per-method bucket
        // entry for any string it is given, so per-IP bucket state must stay
        // bounded. Asking first whether the name is known means a method
        // that will never execute never allocates a bucket. The single-request
        // HTTP path and the WebSocket path ask the same question (IsKnownMethod)
        // before their own limiter call; all three read the frozen set, never
        // the handler table, so none of them waits for a running handler.
        if (!IsKnownMethod(request.method)) {
            std::vector<std::string> recovery = {
                "Check method name spelling",
                "Verify method is available in this version",
                "Use 'help' method to list available methods"
            };
            RPCResponse notFound = RPCResponse::ErrorStructured(-32601,
                "Method not found: " + request.method, request.id,
                "RPC-METHOD-NOT-FOUND", recovery);
            responses.push_back(std::move(notFound));
            continue;
        }

        // Per-method rate limiting inside the batch loop. Each batch element
        // is charged against its method's limit. HandleClient only applies
        // the coarse per-IP AllowRequest() bucket to a batch as a whole
        // ("count as single request" for the batch gate) before calling us.
        // Apply the SAME AllowMethodRequest()
        // gate the single-request path uses (see the FIX-013 call in the
        // non-batch branch of HandleClient, and HandleWebSocketRPCMessage), per
        // element, so batching can never buy more throughput from the PER-METHOD
        // bucket than N single calls would: calls-per-window(M) via batch <=
        // calls-per-window(M) via singles, for that bucket. The per-address
        // bucket is a different matter: it is charged once per connection and
        // once per batch, not per element, so for a method on the default
        // limit a batch is bounded by the per-method bucket while single calls
        // are bounded by the per-address bucket.
        if (!m_rateLimiter.AllowMethodRequest(clientIP, request.method)) {
            std::vector<std::string> recovery = {
                "Wait before retrying this method",
                "Reduce request frequency",
                "Avoid batching high-cost methods"
            };
            RPCResponse limited = RPCResponse::ErrorStructured(-32000,
                std::string("Rate limit exceeded for method '") + request.method +
                    "'. Please slow down your requests.",
                request.id, "RPC-RATE-LIMIT", recovery);
            responses.push_back(std::move(limited));
            continue;
        }

        // CVE-2026-RPC-AUTH: per-request permission check inside the batch
        // loop. HandleClient pre-checks the whole batch before calling us,
        // so this is defense in depth — if the pre-check is ever skipped
        // or refactored away, we still fail closed per-request.
        if (m_permissions &&
            !m_permissions->CheckMethodPermission(userPermissions, request.method)) {
            std::vector<std::string> recovery = {
                "Contact administrator to grant required permissions",
                "Verify you are using the correct user account"
            };
            RPCResponse denied = RPCResponse::ErrorStructured(-32000,
                std::string("Insufficient permissions for method '") + request.method + "'",
                request.id, "RPC-PERMISSION-DENIED", recovery);
            responses.push_back(std::move(denied));
            continue;
        }

        // Execute request, as the connection that sent the batch: each
        // element carries that connection's address (RPCRequest::peerAddr).
        RPCRequest addressed = request;
        addressed.peerAddr = clientIP;
        RPCResponse resp = ExecuteRPC(addressed);
        responses.push_back(std::move(resp));
    }

    return responses;
}

std::string CRPCServer::SerializeBatchResponse(const std::vector<RPCResponse>& responses) {
    std::ostringstream oss;
    oss << "[";
    
    for (size_t i = 0; i < responses.size(); ++i) {
        if (i > 0) {
            oss << ",";
        }
        oss << SerializeResponse(responses[i]);
    }
    
    oss << "]";
    return oss.str();
}

std::string CRPCServer::SerializeResponse(const RPCResponse& response) {
    std::ostringstream oss;
    oss << "{";
    oss << "\"jsonrpc\":\"2.0\",";
    if (!response.error.empty()) {
        oss << "\"error\":" << response.error << ",";
    } else {
        oss << "\"result\":" << response.result << ",";
    }
    // The id is JSON text (RPCRequest::id); ResponseIdJSON emits it only as one
    // JSON scalar. The old branch sniffed the first character: a string id
    // starting with a digit or '-' went out UNQUOTED ("12ab" -> 12ab, not
    // JSON), "1" came back as the number 1, and any other string id went out
    // between quotes with its '"' and '\' raw -- the injection point
    // (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW).
    oss << "\"id\":" << ResponseIdJSON(response.id);
    oss << "}";
    return oss.str();
}

// ============================================================================
// Helper Functions
// ============================================================================

/**
 * Format amount from smallest unit to coin with proper decimal places
 * DIL: 1 DIL = 100,000,000 ions | DilV: 1 DilV = 100,000,000 volts
 */
std::string CRPCServer::FormatAmount(CAmount amount) const {
    const CAmount COIN = 100000000;
    bool negative = amount < 0;
    if (negative) amount = -amount;

    CAmount wholePart = amount / COIN;
    CAmount fractionalPart = amount % COIN;

    std::ostringstream oss;
    if (negative) oss << "-";
    oss << wholePart << ".";
    oss << std::setfill('0') << std::setw(8) << fractionalPart;
    return oss.str();
}

/**
 * Validate and parse a Dilithion address string
 */
bool CRPCServer::ValidateAddress(const std::string& addressStr, CDilithiumAddress& addressOut) const {
    if (addressStr.empty()) {
        return false;
    }

    CDilithiumAddress addr;
    if (!addr.SetString(addressStr)) {
        return false;
    }

    if (!addr.IsValid()) {
        return false;
    }

    addressOut = addr;
    return true;
}

/**
 * Escape a PLAIN-TEXT string for embedding between the quotes of a JSON string.
 *
 * Delegates to the JSON library's own string serializer instead of a
 * hand-rolled byte loop (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW).
 * For valid UTF-8 the output is byte-identical to the loop this replaced:
 * '"' and '\' and \b \f \n \r \t get their short escapes, every other byte
 * below 0x20 becomes \u00xx (lowercase hex), and everything else -- '/', DEL,
 * multi-byte UTF-8 -- passes through unchanged. What the loop could NOT do is
 * keep its output valid when the input is not valid UTF-8: it copied a stray
 * byte >= 0x80 straight into the JSON text, which a strict parser rejects.
 * Such bytes are client-reachable (the JSON parser's own error text quotes
 * the offending request bytes; a peer's user agent is arbitrary), so each
 * ill-formed sequence becomes U+FFFD, the Unicode replacement character, and
 * the result is always a valid JSON string body.
 */
std::string CRPCServer::EscapeJSON(const std::string& str) {
    const std::string quoted = nlohmann::json(str).dump(
        -1, ' ', /*ensure_ascii=*/false, nlohmann::json::error_handler_t::replace);
    // dump() of a JSON string is always "<escaped>": strip the two quotes.
    return quoted.substr(1, quoted.size() - 2);
}

RPCResponse RPCResponse::Error(int code, const std::string& message, const std::string& id) {
    RPCResponse resp;
    resp.error = "{\"code\":" + std::to_string(code) +
                 ",\"message\":\"" + CRPCServer::EscapeJSON(message) + "\"}";
    resp.id = id;
    return resp;
}

RPCResponse RPCResponse::ErrorStructured(int code, const std::string& message,
                                         const std::string& id,
                                         const std::string& error_code,
                                         const std::vector<std::string>& recovery_steps) {
    RPCResponse resp;
    std::ostringstream oss;
    oss << "{\"code\":" << code << ",\"message\":\"" << CRPCServer::EscapeJSON(message) << "\"";
    if (!error_code.empty()) {
        oss << ",\"error_code\":\"" << CRPCServer::EscapeJSON(error_code) << "\"";
    }
    if (!recovery_steps.empty()) {
        oss << ",\"recovery_steps\":[";
        for (size_t i = 0; i < recovery_steps.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "\"" << CRPCServer::EscapeJSON(recovery_steps[i]) << "\"";
        }
        oss << "]";
    }
    oss << "}";
    resp.error = oss.str();
    resp.id = id;
    return resp;
}

// ============================================================================
// RPC Method Implementations
// ============================================================================

// ----------------------------------------------------------------------------
// Wallet Information RPCs
// ----------------------------------------------------------------------------

std::string CRPCServer::RPC_GetNewAddress(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    CDilithiumAddress addr;
    // For HD wallets, derive a new address for privacy
    // This implements proper BIP44-style address generation
    if (m_wallet->IsHDWallet()) {
        addr = m_wallet->GetNewHDAddress();
    } else {
        // Legacy wallet - return default address
        addr = m_wallet->GetNewAddress();
    }

    if (!addr.IsValid()) {
        throw std::runtime_error("Failed to get address");
    }

    return "\"" + addr.ToString() + "\"";
}

std::string CRPCServer::RPC_GetBalance(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    // Get current height
    unsigned int currentHeight = m_chainstate->GetHeight();

    // Get available balance (excludes immature coinbase)
    CAmount balance = m_wallet->GetAvailableBalance(*m_utxo_set, currentHeight);

    // Get immature coinbase balance (not yet at the maturity of the coin)
    CAmount immatureBalance = m_wallet->GetImmatureBalance(*m_utxo_set, currentHeight);

    // For future: transactions with 0 confirmations
    CAmount unconfirmedBalance = 0;

    // Chain health: check if our tip diverges from peers
    bool tipDiverged = g_node_context.tip_diverged.load();

    std::ostringstream oss;
    oss << "{";
    oss << "\"balance\":" << FormatAmount(balance) << ",";
    oss << "\"unconfirmed_balance\":" << FormatAmount(unconfirmedBalance) << ",";
    oss << "\"immature_balance\":" << FormatAmount(immatureBalance) << ",";
    oss << "\"chain_health\":\"" << (tipDiverged ? "DIVERGED" : "OK") << "\"";
    if (tipDiverged) {
        oss << ",\"chain_warning\":\"Your chain tip differs from the network. "
            << "Mined coins may not be valid on the main chain.\"";
    }
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetAddresses(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    auto addresses = m_wallet->GetAddresses();

    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < addresses.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << addresses[i].ToString() << "\"";
    }
    oss << "]";
    return oss.str();
}

std::string CRPCServer::RPC_ListUnspent(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    unsigned int currentHeight = m_chainstate->GetHeight();
    std::vector<CWalletTx> utxos = m_wallet->ListUnspentOutputs(*m_utxo_set, currentHeight);

    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < utxos.size(); ++i) {
        if (i > 0) oss << ",";

        // Get confirmations (no height > 0 guard — genesis outputs are valid)
        unsigned int confirmations = 0;
        if (currentHeight >= utxos[i].nHeight) {
            confirmations = currentHeight - utxos[i].nHeight + 1;
        }

        oss << "{";
        oss << "\"txid\":\"" << utxos[i].txid.GetHex() << "\",";
        oss << "\"vout\":" << utxos[i].vout << ",";
        oss << "\"address\":\"" << utxos[i].address.ToString() << "\",";
        oss << "\"amount\":" << FormatAmount(utxos[i].nValue) << ",";
        oss << "\"confirmations\":" << confirmations;
        oss << "}";
    }
    oss << "]";
    return oss.str();
}

// ----------------------------------------------------------------------------
// Transaction Creation RPCs
// ----------------------------------------------------------------------------

std::string CRPCServer::RPC_SendToAddress(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    // Early lock check - fail fast with clear message before doing any work
    if (m_wallet->IsCrypted() && m_wallet->IsLocked()) {
        throw std::runtime_error("Wallet is encrypted and locked. Please unlock first using walletpassphrase.");
    }

    // Parse params - supports both formats:
    //   Object: {"address":"DLT1...", "amount":1.5}
    //   Array:  ["DLT1...", 1.5]  (Bitcoin Core compat)
    std::string address_str;
    CAmount amount = 0;

    // Try array format first: ["address", amount]
    if (!params.empty() && params[0] == '[') {
        try {
            nlohmann::json arr = nlohmann::json::parse(params);
            if (arr.is_array() && arr.size() >= 2) {
                if (arr[0].is_string()) {
                    address_str = arr[0].get<std::string>();
                }
                // Number or text, read exactly (a refusal throws "Invalid amount for 'amount': ...").
                amount = RPCUtil::AmountFromJson(arr[1], "amount");
            }
        } catch (const nlohmann::json::parse_error&) {
            // Fall through to object format
        }
    }

    // Try object format: {"address":"...", "amount":...}
    if (address_str.empty()) {
        size_t addr_pos = params.find("\"address\"");
        if (addr_pos != std::string::npos) {
            size_t colon = params.find(":", addr_pos);
            size_t quote1 = params.find("\"", colon);
            size_t quote2 = params.find("\"", quote1 + 1);
            if (quote1 != std::string::npos && quote2 != std::string::npos) {
                address_str = params.substr(quote1 + 1, quote2 - quote1 - 1);
            }
        }

        if (amount == 0) {
            // The request body was parsed and re-written by nlohmann before this
            // handler ran, so read the key by value, never by scanning the text.
            try {
                const nlohmann::json obj = nlohmann::json::parse(params);
                if (obj.is_object() && obj.contains("amount")) {
                    amount = RPCUtil::AmountFromJson(obj["amount"], "amount");
                }
            } catch (const nlohmann::json::exception&) {
                // Not JSON: no amount, refused below
            }
        }
    }

    // Validate inputs
    if (address_str.empty()) {
        throw std::runtime_error("Missing or invalid address parameter");
    }
    if (amount <= 0) {
        throw std::runtime_error("Invalid amount (must be positive)");
    }

    // RPC-004 FIX: Prevent dust attack by rejecting amounts below dust threshold
    // Dust outputs are economically unspendable (tx fee > output value)
    // This prevents UTXO bloat and protects users from wasting funds
    if (amount < DUST_THRESHOLD) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Amount below dust threshold (%.8f DIL minimum, got %.8f DIL). "
                 "Dust outputs are uneconomical to spend.",
                 DUST_THRESHOLD / 100000000.0, amount / 100000000.0);
        throw std::runtime_error(msg);
    }

    // Validate address
    CDilithiumAddress recipient_address;
    if (!ValidateAddress(address_str, recipient_address)) {
        throw std::runtime_error("Invalid Dilithion address: " + address_str);
    }

    // Parse optional from_address (spend only from this address)
    CDilithiumAddress from_address;
    if (!params.empty()) {
        try {
            auto j = nlohmann::json::parse(params);
            if (j.is_object() && j.contains("from_address")) {
                std::string from_str = j["from_address"].get<std::string>();
                if (!from_str.empty()) {
                    if (!from_address.SetString(from_str)) {
                        throw std::runtime_error("Invalid from_address: " + from_str);
                    }
                }
            }
        } catch (const nlohmann::json::parse_error&) {
            // Not JSON object format — no from_address
        }
    }

    // Create transaction - fee is auto-adjusted internally based on actual input count
    unsigned int currentHeight = m_chainstate->GetHeight();
    size_t est_size = Consensus::EstimateDilithiumTxSize(2, 2);
    CAmount fee = Consensus::CalculateMinFee(est_size);
    CTransactionRef tx;
    std::string error;

    if (!m_wallet->CreateTransaction(recipient_address, amount, fee,
                                     *m_utxo_set, currentHeight, tx, error, from_address)) {
        throw std::runtime_error("Failed to create transaction: " + error);
    }

    // Send transaction
    if (!m_wallet->SendTransaction(tx, *m_mempool, *m_utxo_set, currentHeight, error)) {
        throw std::runtime_error("Failed to send transaction: " + error);
    }

    // BUG #104 FIX: Record sent transaction in wallet history
    uint256 txid = tx->GetHash();
    m_wallet->RecordSentTransaction(txid, recipient_address, amount, fee);
    std::ostringstream oss;
    oss << "{\"txid\":\"" << txid.GetHex() << "\"}";
    return oss.str();
}

// Largest input count whose one-output consolidation transaction still fits the mempool size
// limit (TxValidation::MAX_TRANSACTION_SIZE). Used by consolidateutxos and by its help line, so the
// limit the help states is the limit the RPC enforces.
static size_t MaxConsolidateInputs() {
    size_t n = 2;
    while (Consensus::EstimateDilithiumTxSize(n + 1, 1) <= TxValidation::MAX_TRANSACTION_SIZE) {
        ++n;
    }
    return n;
}

std::string CRPCServer::RPC_ConsolidateUTXOs(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }
    if (m_wallet->IsLocked()) {
        throw std::runtime_error("Wallet is locked. Use walletpassphrase first.");
    }

    // Parse optional parameters: max_inputs (default 50), address (destination).
    // max_inputs is clamped to the largest count whose one-output transaction still fits
    // the mempool size limit (TxValidation::MAX_TRANSACTION_SIZE): 188 at today's sizes.
    // It is computed from EstimateDilithiumTxSize, so a change to the size constants moves it.
    const size_t max_consolidate_inputs = MaxConsolidateInputs();
    size_t max_inputs = 50;
    std::string dest_address;
    if (!params.empty()) {
        try {
            auto j = nlohmann::json::parse(params);
            if (j.is_object()) {
                if (j.contains("max_inputs")) {
                    max_inputs = j["max_inputs"].get<size_t>();
                }
                if (j.contains("address")) {
                    dest_address = j["address"].get<std::string>();
                }
            } else if (j.is_array() && !j.empty()) {
                max_inputs = j[0].get<size_t>();
            }
        } catch (...) {}
    }
    if (max_inputs < 2) max_inputs = 2;
    if (max_inputs > max_consolidate_inputs) max_inputs = max_consolidate_inputs;

    unsigned int currentHeight = m_chainstate->GetHeight();
    std::vector<CWalletTx> utxos = m_wallet->ListUnspentOutputs(*m_utxo_set, currentHeight);

    // Filter out UTXOs already locked by in-flight mempool txs. Without this,
    // back-to-back consolidateutxos calls select the same smallest inputs and
    // the second tx is rejected as a double-spend. The lock-filter lets a
    // batch of consolidations run rapidly without waiting for confirmations.
    utxos.erase(
        std::remove_if(utxos.begin(), utxos.end(),
            [this](const CWalletTx& u) {
                return m_wallet->IsLocked(COutPoint(u.txid, u.vout));
            }),
        utxos.end());

    if (utxos.size() <= 1) {
        throw std::runtime_error("Nothing to consolidate (0 or 1 UTXOs free; others may be locked by in-flight txs)");
    }

    // Sort smallest first — consolidate the small ones
    std::sort(utxos.begin(), utxos.end(),
              [](const CWalletTx& a, const CWalletTx& b) {
                  return a.nValue < b.nValue;
              });

    // Take up to max_inputs of the smallest UTXOs
    size_t count = std::min(utxos.size(), max_inputs);
    std::vector<CWalletTx> to_consolidate(utxos.begin(), utxos.begin() + count);

    // Calculate total value
    CAmount total = 0;
    for (const auto& u : to_consolidate) {
        total += u.nValue;
    }

    // Estimate fee for consolidation tx (count inputs, 1 output)
    size_t est_size = Consensus::EstimateDilithiumTxSize(count, 1);
    CAmount fee = Consensus::CalculateMinFee(est_size);

    if (total <= fee) {
        throw std::runtime_error("Selected UTXOs total (" +
            std::to_string(total) + " ions) doesn't cover fee (" +
            std::to_string(fee) + " ions). Try fewer inputs or wait for larger UTXOs.");
    }

    CAmount output_value = total - fee;
    if (output_value < DUST_THRESHOLD) {
        throw std::runtime_error("Consolidated output would be dust. Need more value in UTXOs.");
    }

    // Build transaction
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;

    for (const auto& u : to_consolidate) {
        COutPoint outpoint(u.txid, u.vout);
        m_wallet->LockCoin(outpoint);
        tx.vin.push_back(CTxIn(outpoint));
    }

    // Determine destination address:
    // 1. Explicit address parameter (user chose in UI)
    // 2. Mining address override (if set via --mining-address or setminingaddress)
    // 3. Wallet default address (fallback)
    std::vector<uint8_t> dest_hash;
    std::string dest_label;
    if (!dest_address.empty()) {
        CDilithiumAddress addr;
        if (!addr.SetString(dest_address)) {
            for (const auto& u : to_consolidate) {
                m_wallet->UnlockCoin(COutPoint(u.txid, u.vout));
            }
            throw std::runtime_error("Invalid destination address: " + dest_address);
        }
        dest_hash = CWallet::GetPubKeyHashFromAddress(addr);
        dest_label = dest_address;
    } else if (!g_node_state.mining_address_override.empty()) {
        CDilithiumAddress addr;
        addr.SetString(g_node_state.mining_address_override);
        dest_hash = CWallet::GetPubKeyHashFromAddress(addr);
        dest_label = g_node_state.mining_address_override;
    } else {
        dest_hash = m_wallet->GetPubKeyHash();
        dest_label = "default";
    }
    if (dest_hash.empty()) {
        for (const auto& u : to_consolidate) {
            m_wallet->UnlockCoin(COutPoint(u.txid, u.vout));
        }
        throw std::runtime_error("Failed to resolve destination address");
    }

    std::vector<uint8_t> scriptPubKey = WalletCrypto::CreateScriptPubKey(dest_hash);
    tx.vout.push_back(CTxOut(output_value, std::move(scriptPubKey)));

    // Sign
    std::string error;
    if (!m_wallet->SignTransaction(tx, *m_utxo_set, error)) {
        for (const auto& u : to_consolidate) {
            m_wallet->UnlockCoin(COutPoint(u.txid, u.vout));
        }
        throw std::runtime_error("Failed to sign consolidation tx: " + error);
    }

    // Verify fee covers actual size
    size_t actual_size = tx.GetSerializedSize();
    CAmount required_fee = Consensus::CalculateMinFee(actual_size);
    if (fee < required_fee) {
        for (const auto& u : to_consolidate) {
            m_wallet->UnlockCoin(COutPoint(u.txid, u.vout));
        }
        throw std::runtime_error("Fee insufficient for actual tx size. Try fewer inputs.");
    }

    // Send
    CTransactionRef txref = MakeTransactionRef(std::move(tx));
    if (!m_wallet->SendTransaction(txref, *m_mempool, *m_utxo_set, currentHeight, error)) {
        for (const auto& u : to_consolidate) {
            m_wallet->UnlockCoin(COutPoint(u.txid, u.vout));
        }
        throw std::runtime_error("Failed to send consolidation tx: " + error);
    }

    uint256 txid = txref->GetHash();

    return ConsolidateUTXOsResult(txid.GetHex(), count, utxos.size(), utxos.size() - count + 1,
                                  FormatAmount(output_value), FormatAmount(fee), dest_label, actual_size);
}

std::string CRPCServer::ConsolidateUTXOsResult(const std::string& txidHex, size_t inputs, size_t before,
                                               size_t after, const std::string& amount, const std::string& fee,
                                               const std::string& destination, size_t txSize) {
    std::ostringstream oss;
    oss << "{\"txid\":\"" << txidHex << "\","
        << "\"inputs_consolidated\":" << inputs << ","
        << "\"total_utxos_before\":" << before << ","
        << "\"total_utxos_after\":" << after << ","
        << "\"amount\":" << amount << ","
        << "\"fee\":" << fee << ","
        // The destination is the client's `address` parameter, or the mining
        // address a client set with setminingaddress: client bytes either way.
        // Passing address validation is not a reason to echo them raw -- the
        // base58 decoder accepted an embedded NUL until v4.6.0
        // (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW, result path).
        << "\"destination\":\"" << EscapeJSON(destination) << "\","
        << "\"tx_size\":" << txSize << "}";
    return oss.str();
}

std::string CRPCServer::RPC_EstimateSendFee(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }

    // Parse params (same format as sendtoaddress: object or array)
    std::string address_str;
    CAmount amount = 0;

    if (!params.empty() && params[0] == '[') {
        try {
            nlohmann::json arr = nlohmann::json::parse(params);
            if (arr.is_array() && arr.size() >= 2) {
                if (arr[0].is_string()) address_str = arr[0].get<std::string>();
                amount = RPCUtil::AmountFromJson(arr[1], "amount");
            }
        } catch (const nlohmann::json::parse_error&) {}
    }

    if (address_str.empty()) {
        size_t addr_pos = params.find("\"address\"");
        if (addr_pos != std::string::npos) {
            size_t colon = params.find(":", addr_pos);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                address_str = params.substr(q1 + 1, q2 - q1 - 1);
        }
        if (amount == 0) {
            // Read the key by value from the parsed body, never by scanning text.
            try {
                const nlohmann::json obj = nlohmann::json::parse(params);
                if (obj.is_object() && obj.contains("amount")) {
                    amount = RPCUtil::AmountFromJson(obj["amount"], "amount");
                }
            } catch (const nlohmann::json::exception&) {
                // Not JSON: no amount, refused below
            }
        }
    }

    if (address_str.empty()) throw std::runtime_error("Missing or invalid address parameter");
    if (amount <= 0) throw std::runtime_error("Invalid amount (must be positive)");
    // Same minimum as sendtoaddress: an estimate for an amount the send refuses is a wrong answer.
    if (amount < DUST_THRESHOLD) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Amount below dust threshold (%.8f DIL minimum, got %.8f DIL). "
                 "Dust outputs are uneconomical to spend.",
                 DUST_THRESHOLD / 100000000.0, amount / 100000000.0);
        throw std::runtime_error(msg);
    }

    CDilithiumAddress recipient_address;
    if (!ValidateAddress(address_str, recipient_address)) {
        throw std::runtime_error("Invalid Dilithion address: " + address_str);
    }

    // Estimate fee by doing a dry-run coin selection to count actual inputs needed
    size_t est_inputs = 2;
    CAmount fee = Consensus::CalculateMinFee(Consensus::EstimateDilithiumTxSize(2, 2));

    if (m_chainstate) {
        unsigned int currentHeight = m_chainstate->GetHeight();
        // Iteratively select coins and refine fee estimate
        for (int iter = 0; iter < 5; ++iter) {
            std::vector<CWalletTx> est_coins;
            CAmount est_total = 0;
            std::string est_error;
            CAmount total_needed = amount + fee;
            if (m_wallet->SelectCoins(total_needed, est_coins, est_total,
                                      *m_utxo_set, currentHeight, est_error)) {
                size_t est_size = Consensus::EstimateDilithiumTxSize(est_coins.size(), 2);
                CAmount needed_fee = Consensus::CalculateMinFee(est_size);
                if (needed_fee <= fee) {
                    // Fee is sufficient for this input count
                    est_inputs = est_coins.size();
                    break;
                }
                fee = needed_fee;
                est_inputs = est_coins.size();
            } else {
                break; // Insufficient funds, will be caught below
            }
        }
    }

    // Final fee based on estimated input count
    fee = Consensus::CalculateMinFee(Consensus::EstimateDilithiumTxSize(est_inputs, 2));

    // Check balance
    CAmount balance = m_wallet->GetBalance();
    CAmount total = amount + fee;
    if (balance < total) {
        throw std::runtime_error("Insufficient balance. Have " +
            std::to_string(balance / 100000000.0) + " DIL, need " +
            std::to_string(total / 100000000.0) + " DIL (amount + fee)");
    }

    return EstimateSendFeeResult(address_str, amount, fee, total, balance);
}

std::string CRPCServer::EstimateSendFeeResult(const std::string& address, CAmount amount, CAmount fee,
                                              CAmount total, CAmount balance) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(8);
    oss << "{"
        // Client bytes: escaped whatever ValidateAddress said about them (see
        // consolidateutxos' "destination").
        << "\"address\":\"" << EscapeJSON(address) << "\","
        << "\"amount\":" << (amount / 100000000.0) << ","
        << "\"fee\":" << (fee / 100000000.0) << ","
        << "\"total\":" << (total / 100000000.0) << ","
        << "\"balance\":" << (balance / 100000000.0)
        << "}";
    return oss.str();
}

std::string CRPCServer::RPC_SignRawTransaction(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }

    // Parse params - expecting {"hex":"..."}
    size_t hex_pos = params.find("\"hex\"");
    if (hex_pos == std::string::npos) {
        throw std::runtime_error("Missing hex parameter");
    }

    size_t colon = params.find(":", hex_pos);
    size_t quote1 = params.find("\"", colon);
    size_t quote2 = params.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        throw std::runtime_error("Invalid hex parameter format");
    }

    std::string hex_str = params.substr(quote1 + 1, quote2 - quote1 - 1);

    // TASK 2.4: Deserialize transaction from hex string
    std::vector<uint8_t> tx_data = ParseHex(hex_str);
    if (tx_data.empty()) {
        throw std::runtime_error("Invalid hex string");
    }

    CTransaction tx;
    std::string deserialize_error;
    if (!tx.Deserialize(tx_data.data(), tx_data.size(), &deserialize_error)) {
        throw std::runtime_error("Failed to deserialize transaction: " + deserialize_error);
    }

    // Sign the transaction
    std::string sign_error;
    if (!m_wallet->SignTransaction(tx, *m_utxo_set, sign_error)) {
        throw std::runtime_error("Failed to sign transaction: " + sign_error);
    }

    // TASK 2.4: Serialize signed transaction back to hex
    std::vector<uint8_t> signed_data = tx.Serialize();
    std::string signed_hex = HexStr(signed_data);

    // Return signed transaction hex
    std::ostringstream oss;
    oss << "{";
    oss << "\"hex\":\"" << signed_hex << "\",";
    oss << "\"complete\":true";
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_SendRawTransaction(const std::string& params) {
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    // Parse params - expecting {"hex":"..."}
    size_t hex_pos = params.find("\"hex\"");
    if (hex_pos == std::string::npos) {
        throw std::runtime_error("Missing hex parameter");
    }

    size_t colon = params.find(":", hex_pos);
    size_t quote1 = params.find("\"", colon);
    size_t quote2 = params.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        throw std::runtime_error("Invalid hex parameter format");
    }

    std::string hex_str = params.substr(quote1 + 1, quote2 - quote1 - 1);

    // TASK 2.4: Deserialize transaction from hex string
    std::vector<uint8_t> tx_data = ParseHex(hex_str);
    if (tx_data.empty()) {
        throw std::runtime_error("Invalid hex string");
    }

    CTransactionRef tx = MakeTransactionRef();
    CTransaction tx_mutable;
    std::string deserialize_error;
    if (!tx_mutable.Deserialize(tx_data.data(), tx_data.size(), &deserialize_error)) {
        throw std::runtime_error("Failed to deserialize transaction: " + deserialize_error);
    }

    // Validate transaction
    CTransactionValidator txValidator;
    std::string validation_error;
    CAmount tx_fee = 0;
    unsigned int current_height = m_chainstate->GetHeight();

    if (!txValidator.CheckTransaction(tx_mutable, *m_utxo_set, current_height, tx_fee, validation_error)) {
        throw std::runtime_error("Transaction validation failed: " + validation_error);
    }

    // Create shared pointer for mempool
    tx = MakeTransactionRef(tx_mutable);
    uint256 txid = tx->GetHash();

    // Add to mempool
    std::string mempool_error;
    int64_t current_time = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();

    if (!m_mempool->AddTx(tx, tx_fee, current_time, current_height, &mempool_error)) {
        throw std::runtime_error("Failed to add to mempool: " + mempool_error);
    }

    // Announce to peers now, as the wallet send does; the rebroadcast loop is only the backstop.
    AnnounceLocalTransaction(txid);

    // Return txid
    std::ostringstream oss;
    oss << "\"" << txid.GetHex() << "\"";
    return oss.str();
}

// ----------------------------------------------------------------------------
// Transaction Query RPCs
// ----------------------------------------------------------------------------

// Helper: Decode scriptPubKey to Dilithion address (P2PKH format)
static std::string DecodeScriptPubKeyToAddress(const std::vector<uint8_t>& scriptPubKey) {
    // P2PKH format: 76 a9 14 [20-byte hash] 88 ac
    if (scriptPubKey.size() == 25 && scriptPubKey[0] == 0x76 &&
        scriptPubKey[1] == 0xa9 && scriptPubKey[2] == 0x14 &&
        scriptPubKey[23] == 0x88 && scriptPubKey[24] == 0xac) {
        std::vector<uint8_t> addrData;
        addrData.push_back(0x1E);  // Dilithion version byte ('D' prefix)
        addrData.insert(addrData.end(), scriptPubKey.begin() + 3, scriptPubKey.begin() + 23);
        return EncodeBase58Check(addrData);
    }
    return "";
}

// ----------------------------------------------------------------------------
// Active-chain membership for the tx RPCs (gettransaction / getrawtransaction).
// ----------------------------------------------------------------------------
// Port of Bitcoin Core's rule (src/rpc/rawtransaction.cpp TxToJSON, master
// 0e9018e8, read 2026-09-18): a transaction whose block the active chain does
// not Contain() reports confirmations 0, and getrawtransaction reports
// "in_active_chain". Core's Contains(pindex) is "(*this)[pindex->nHeight] ==
// pindex". Dilithion has no CChain vector; its active-chain primitive is
// CBlockIndex::pnext. Production writers, censused 2026-09-18 by grep for
// "->pnext = " over src/ excluding tests and tools (re-measured 2026-09-19;
// line numbers drift, so the writers are named by function):
//   * CChainState::ConnectTip (sets the parent's pnext) and
//     CChainState::DisconnectTip (clears the parent's and its own) in
//     src/consensus/chain.cpp — both under cs_main; DisconnectTip clears pnext
//     for EVERY block a reorg disconnects;
//   * the single-threaded startup block-index load in both node binaries
//     (dilithion-node.cpp:3438/:3535, dilv-node.cpp:3318/:3415, plus the
//     genesis "pnext = nullptr" at dilithion-node.cpp:3203 / dilv-node.cpp:3074)
//     — takes NO lock, and is safe only because it runs strictly before the
//     RPC worker pool exists (rpc_server is registered/started later in the
//     same main);
//   * the CBlockIndex copy constructor (block_index.cpp:56), which copies
//     pnext verbatim into a fresh index on that same DB-load path (a copy
//     made anywhere else would carry a live pnext into a new object).
//   A further writer, or a load path that runs while RPC workers are live,
//   invalidates this read.
// So membership is read under cs_main — the same hold that resolves the tip it
// is compared against (resolve-then-consume share one snapshot) — as: this
// block IS the tip (the tip's own pnext is null), or its pnext is set AND it
// sits strictly below the tip. The height conjunct is a belt on the pnext
// invariant and the ONLY carrier of SEC-MD-1's orphan-above-tip clamp: a
// fixture (or a bug) that leaves pnext set on a block above the tip would
// otherwise read as active with a NEGATIVE confirmation count. Arms:
// tx_index_integration_tests tc3 probe (c) and
// rpc_orphan_above_tip_with_pnext_set_never_negative; mutant m5 (term deleted)
// reads active in both and yields confirmations -1 in the latter (tc3's
// 1-block rewind gives 2 - 3 + 1 = 0, so there m5 dies on the field flip
// alone).
//
// GetAncestor() is not used because pskip is inert repo-wide (block_index.cpp
// GetSkipHeight comment): an ancestor lookup is O(tip - height) under cs_main,
// which is the hottest lock in the node, for a query the fast path exists to
// make O(1).
//
// Divergence from Core, recorded (mission tx-index-pnext-race, COORD ruling):
// the field is emitted whenever the block is known, not only with an explicit
// "blockhash" argument (Core marks it optional for that reason).
//
// Every field of pIdx the callers need (nHeight) is read INSIDE the guard and
// handed back by value, so no CBlockIndex* is dereferenced after cs_main is
// released (chain.h GetBlockIndex contract, PR #129 HIGH-1). pIdx itself is
// a GetBlockIndex() result valid until the worker's next EpochCheckpoint;
// the callers only compare it, never deref it, outside this hold.
static bool ResolveActiveChainMembership(CChainState& chainstate,
                                         const CBlockIndex* pIdx,
                                         int& tipHeight,
                                         int& blockHeight) {
    CChainState::MainLockGuard main_lock(chainstate);
    if (pIdx == nullptr) {                 // caller-guarded; never reached today
        tipHeight = -1;
        blockHeight = -1;
        return false;
    }
    blockHeight = pIdx->nHeight;          // read under the same hold; always real
    const CBlockIndex* pTipNow = chainstate.GetTip();   // recursive; same hold
    if (pTipNow == nullptr) {              // no tip (pre-startup only): true height, not active, 0 confirmations
        tipHeight = -1;
        return false;
    }
    tipHeight = pTipNow->nHeight;
    if (pIdx == pTipNow) return true;
    return pIdx->IsOnMainChain() && pIdx->nHeight < pTipNow->nHeight;
}

namespace rpc_test_hooks {
std::atomic<void (*)()> g_tipwalk_hit_hook{nullptr};   // see server.h
std::atomic<void (*)()> g_lookup_index_miss_hook{nullptr};   // see server.h
std::atomic<uint64_t> g_lookup_block_reads{0};                // see server.h
}

// Hash-keyed form, for a caller that holds a block HASH, not a pointer
// (verifytxoutproof: the proof names its block by hash). The lookup and the
// membership read share ONE cs_main hold -- the outer guard below; the
// helper's own guard re-enters the recursive mutex inside it -- so the
// pointer GetBlockIndex returns is never used after the lock is released
// (chain.h GetBlockIndex contract, PR #129 HIGH-1). `known` is false when
// the hash is not in the block index at all; the result is then false.
// `headerMerkleRoot` is the block's header-committed merkle root, copied out
// BY VALUE under the same hold (null when the block is unknown).
static bool ResolveActiveChainMembershipByHash(CChainState& chainstate,
                                               const uint256& blockHash,
                                               bool& known,
                                               int& tipHeight,
                                               int& blockHeight,
                                               uint256& headerMerkleRoot) {
    CChainState::MainLockGuard main_lock(chainstate);
    const CBlockIndex* pIdx = chainstate.GetBlockIndex(blockHash);   // recursive; same hold
    known = (pIdx != nullptr);
    if (!known) {
        tipHeight = -1;
        blockHeight = -1;
        headerMerkleRoot = uint256();
        return false;
    }
    headerMerkleRoot = pIdx->header.hashMerkleRoot;
    return ResolveActiveChainMembership(chainstate, pIdx, tipHeight, blockHeight);
}

// Optional "blockhash" parameter of getrawtransaction / gettransaction
// (Core's getrawtransaction parameter 3), read with the JSON parser the rest
// of the handlers use. An object is read by key; an array is read at
// `positional_index` (2 for getrawtransaction, Core's order; -1 = named only,
// for gettransaction, which takes the key only). Returns false when absent or
// null; throws on a value that is not a 64-character hex string.
static bool ParseOptionalBlockhashParam(const std::string& params, uint256& out,
                                        int positional_index) {
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(params);
    } catch (const std::exception&) {
        throw std::runtime_error("Invalid parameters");
    }
    const nlohmann::json* v = nullptr;
    if (j.is_object()) {
        auto it = j.find("blockhash");
        if (it != j.end()) v = &*it;
    } else if (j.is_array() && positional_index >= 0
               && j.size() > static_cast<size_t>(positional_index)) {
        v = &j[static_cast<size_t>(positional_index)];
    }
    if (v == nullptr || v->is_null()) return false;
    if (!v->is_string()) {
        throw std::runtime_error("blockhash must be a 64-character hexadecimal string");
    }
    const std::string hex = v->get<std::string>();
    if (hex.size() != 64) {
        throw std::runtime_error("blockhash must be a 64-character hexadecimal string");
    }
    for (char c : hex) {
        if (!isxdigit(static_cast<unsigned char>(c))) {
            throw std::runtime_error("blockhash must be a 64-character hexadecimal string");
        }
    }
    out.SetHex(hex);
    return true;
}

// The txid of getrawtransaction / gettransaction, read with the JSON parser:
// the "txid" key of an object, or the first element of an array. A string that
// merely contains the text "txid" inside another value is not the parameter.
static std::string ParseTxidParam(const std::string& params)
{
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(params);
    } catch (const std::exception&) {
        throw std::runtime_error("Invalid parameters");
    }
    const nlohmann::json* v = nullptr;
    if (j.is_object()) {
        auto it = j.find("txid");
        if (it != j.end())
            v = &*it;
    } else if (j.is_array() && !j.empty()) {
        v = &j[0];
    }
    if (v == nullptr) {
        throw std::runtime_error("Missing txid parameter");
    }
    if (!v->is_string()) {
        throw std::runtime_error("Invalid txid parameter format");
    }
    return v->get<std::string>();
}

// ----------------------------------------------------------------------------
// LookupTransaction: the one transaction lookup behind getrawtransaction,
// gettransaction and REST /api/v1/tx (RPCH PR-1, finding L353).
// ----------------------------------------------------------------------------
// Port of Bitcoin Core v28.0 node/transaction.cpp GetTransaction() together
// with the error selection in rpc/rawtransaction.cpp getrawtransaction:
//   * no block hash: mempool, then the transaction index;
//   * block hash given: that ONE block only (Core skips the mempool then);
//   * nothing else. Core has no chain walk, and neither does this: the old
//     tip-to-genesis ReadBlock loop ran inside ExecuteRPC's global handler
//     mutex and froze every RPC on the node for the length of the chain.
// A healthy-index miss is definitive. A corrupted index (an EraseBlock failure
// left it stale) is treated as no index and the error says so.
// Divergences from Core, recorded: the "still being indexed" wording is chosen
// from CTxIndex::IsSynced(); the txindex entry is verified against the block
// body (paranoia check kept from PR-5) and a failed verification is refused
// rather than falling through to a scan.
bool CRPCServer::LookupTransaction(CTxMemPool* mempool,
                                   CBlockchainDB* chain_db,
                                   CChainState* chainstate,
                                   const uint256& txid,
                                   const uint256* block_hash,
                                   TxLookupResult& out,
                                   std::string& err,
                                   const TxLookupBlockReader& read_block) {
    out = TxLookupResult();
    err.clear();
    const auto notInitialized = [&]() {
        out.status = TxLookupStatus::NOT_INITIALIZED;
        err = "Blockchain not initialized";
        return false;
    };
    // The caller-supplied-block path needs the chain state and a reader.
    if (block_hash != nullptr && (chainstate == nullptr || (chain_db == nullptr && !read_block))) {
        return notInitialized();
    }
    auto readBlock = [&](const uint256& h, CBlock& b) -> bool {
        rpc_test_hooks::g_lookup_block_reads.fetch_add(1, std::memory_order_relaxed);
        return read_block ? read_block(h, b) : chain_db->ReadBlock(h, b);
    };

    // ---- Caller-supplied block: read that one block, search it, nothing else.
    if (block_hash != nullptr) {
        {
            bool known = false;
            int tipH = -1, h = -1;
            uint256 merkle;
            ResolveActiveChainMembershipByHash(*chainstate, *block_hash, known, tipH, h, merkle);
            if (!known) {
                out.status = TxLookupStatus::BLOCK_UNAVAILABLE;
                err = "Block hash not found";
                return false;
            }
        }
        CBlock block;
        if (!readBlock(*block_hash, block)) {
            out.status = TxLookupStatus::BLOCK_UNAVAILABLE;
            err = "Block not available";
            return false;
        }
        std::vector<CTransactionRef> txs;
        std::string derr;
        CBlockValidator validator;
        if (!validator.DeserializeBlockTransactions(block, txs, derr)) {
            out.status = TxLookupStatus::BLOCK_UNAVAILABLE;
            err = "Block not available";
            return false;
        }
        for (const auto& t : txs) {
            if (t->GetHash() != txid) continue;
            if (auto hook = rpc_test_hooks::g_tipwalk_hit_hook.load(std::memory_order_relaxed)) {
                hook();
            }
            bool known = false;
            int tipH = -1, h = -1;
            uint256 merkle;
            const bool active = ResolveActiveChainMembershipByHash(*chainstate, *block_hash, known, tipH, h, merkle);
            out.tx = t;
            out.block_hash = *block_hash;
            out.height = h;
            out.in_active_chain = active;
            out.confirmations = active ? (tipH - h + 1) : 0;
            return true;
        }
        out.status = TxLookupStatus::MISS;
        err = "No such transaction found in the provided block";
        return false;
    }

    // ---- 1. Mempool.
    if (mempool != nullptr) {
        auto entry = mempool->GetTxIfExists(txid);
        if (entry.has_value()) {
            out.tx = entry->GetSharedTx();
            out.in_mempool = true;
            return true;
        }
    }

    // ---- 1b. Initialisation gate (after the mempool, as the base order was):
    // a registered chain state with no tip, or no database, cannot answer
    // from the index, and that is the node's state, not a missing tx.
    if (chainstate == nullptr || (chain_db == nullptr && !read_block) ||
        chainstate->GetTip() == nullptr) {
        return notInitialized();
    }

    // ---- 2. Transaction index.
    if (!g_tx_index) {
        out.status = TxLookupStatus::NO_INDEX;
        err = "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries";
        return false;
    }
    // PR-7G R2: an EraseBlock failure leaves the index in a known-stale state
    // until the operator runs --reindex; do not serve from it.
    if (g_tx_index->IsCorrupted()) {
        out.status = TxLookupStatus::INDEX_UNUSABLE;
        err = "No such mempool transaction. The transaction index is unusable; restart with --reindex or provide a block hash to enable blockchain transaction queries";
        return false;
    }
    uint256 indexedBlockHash;
    uint32_t txPos = 0;
    // Sample "synced" BEFORE the lookup: an index that finishes syncing
    // between a miss and a later sample would turn "not indexed yet" into a
    // wrong definitive "no such transaction".
    const bool indexSyncedBeforeFind = g_tx_index->IsSynced();
    bool read_error = false;
    if (!g_tx_index->FindTx(txid, indexedBlockHash, txPos, &read_error)) {
        if (auto hook = rpc_test_hooks::g_lookup_index_miss_hook.load(std::memory_order_relaxed)) {
            hook();
        }
        if (indexSyncedBeforeFind && read_error) {
            // A database read error, an undecodable record or a condemned index is the index's state, not proof
            // that the transaction does not exist.
            out.status = TxLookupStatus::INDEX_UNUSABLE;
            err = "The transaction index could not be read for this transaction; restart with --reindex or provide a block hash";
            return false;
        }
        if (!indexSyncedBeforeFind) {
            out.status = TxLookupStatus::NOT_SYNCED;
            err = "No such mempool transaction. Blockchain transactions are still in the process of being indexed";
        } else {
            out.status = TxLookupStatus::MISS;
            err = "No such mempool or blockchain transaction";
        }
        return false;
    }
    CBlock block;
    std::vector<CTransactionRef> txs;
    std::string derr;
    CBlockValidator validator;
    CBlockIndex* pIdx = chainstate->GetBlockIndex(indexedBlockHash);
    if (pIdx != nullptr
        && readBlock(indexedBlockHash, block)
        && validator.DeserializeBlockTransactions(block, txs, derr)
        && txPos < txs.size()
        && txs[txPos]->GetHash() == txid) {
        if (auto hook = rpc_test_hooks::g_tipwalk_hit_hook.load(std::memory_order_relaxed)) {
            hook();
        }
        // pIdx is a free-form mapBlockIndex lookup: the indexed block may be
        // OFF the active chain (above the post-reorg tip, or an abandoned
        // branch the index still holds). Either way it is not active and
        // confirmations are 0, per Core's TxToJSON.
        int tipHeight = -1;
        int height = -1;
        const bool active = ResolveActiveChainMembership(*chainstate, pIdx, tipHeight, height);
        out.tx = txs[txPos];
        out.block_hash = indexedBlockHash;
        out.height = height;
        out.in_active_chain = active;
        out.confirmations = active ? (tipHeight - height + 1) : 0;
        return true;
    }
    // PR-7G L3: pIdx == nullptr, an unreadable block or a position/hash
    // mismatch is a paranoia mismatch: surface it and refuse. There is no scan
    // to fall back to.
    std::cerr << "[txindex] WARN paranoia mismatch txid=" << txid.GetHex().substr(0,16)
              << " indexed_block=" << indexedBlockHash.GetHex().substr(0,16)
              << " -- lookup refused (no chain walk)" << std::endl;
    g_tx_index->IncrementMismatches();
    out.status = TxLookupStatus::INDEX_UNUSABLE;
    err = "The transaction index entry for this transaction could not be verified; restart with --reindex or provide a block hash";
    return false;
}

std::string CRPCServer::RPC_GetTransaction(const std::string& params) {
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }

    // Parse params - {"txid":"..."} or [txid]; "blockhash" by name only.
    const std::string txid_str = ParseTxidParam(params);
    uint256 txid;
    txid.SetHex(txid_str);

    // gettransaction has no positional blockhash (Core's has none; the named
    // key is an extension of this node). A string in slot 2 would otherwise be
    // dropped without a word, so it is refused.
    {
        nlohmann::json pj = nlohmann::json::parse(params);
        if (pj.is_array() && pj.size() > 2 && pj[2].is_string()) {
            throw std::runtime_error("blockhash must be passed by name for gettransaction");
        }
    }

    // The optional "blockhash" is parsed BEFORE any lookup: with a block hash
    // the lookup reads that one block and skips the mempool, as Core does
    // (RPCH PR-1, L353).
    uint256 gtBlockHash;
    const bool gtHasBlockHash = ParseOptionalBlockhashParam(params, gtBlockHash, -1);

    // The mempool shape of gettransaction (unchanged from the base release:
    // txid, confirmations 0, in_mempool true). One builder serves both the
    // early mempool check and a LookupTransaction mempool hit.
    auto mempoolJSON = [&]() -> std::string {
        std::ostringstream oss;
        oss << "{";
        oss << "\"txid\":\"" << txid.GetHex() << "\",";
        oss << "\"confirmations\":0,";
        oss << "\"in_mempool\":true";
        oss << "}";
        return oss.str();
    };
    if (!gtHasBlockHash && m_mempool->Exists(txid)) {
        return mempoolJSON();
    }

    // PR-5: shared JSON builder used by both the fast-path and the legacy
    // tip-walk so the response shape is bit-identical regardless of which
    // path produced the hit. Mirrors the pre-PR-5 inline construction
    // verbatim — same fields, same ordering, same wallet sub-object.
    //
    // in_active_chain (2026-09-18): emitted for every block-resident hit,
    // immediately before "confirmations"; see ResolveActiveChainMembership.
    auto buildTxJSON = [&](const CTransactionRef& tx,
                           const uint256& blockHash,
                           int blockHeight,
                           int confirmations,
                           bool inActiveChain) -> std::string {
        std::ostringstream oss;
        oss << "{";
        oss << "\"txid\":\"" << tx->GetHash().GetHex() << "\",";
        oss << "\"version\":" << tx->nVersion << ",";

        oss << "\"vin\":[";
        for (size_t i = 0; i < tx->vin.size(); i++) {
            if (i > 0) oss << ",";
            const CTxIn& txin = tx->vin[i];
            oss << "{";
            if (txin.prevout.hash.IsNull()) {
                oss << "\"coinbase\":true";
            } else {
                oss << "\"txid\":\"" << txin.prevout.hash.GetHex() << "\",";
                oss << "\"vout\":" << txin.prevout.n << ",";
                oss << "\"scriptSig\":\"" << HexStr(txin.scriptSig) << "\",";
                oss << "\"sequence\":" << txin.nSequence;
            }
            oss << "}";
        }
        oss << "],";

        oss << "\"vout\":[";
        for (size_t i = 0; i < tx->vout.size(); i++) {
            if (i > 0) oss << ",";
            const CTxOut& txout = tx->vout[i];
            std::string addr = DecodeScriptPubKeyToAddress(txout.scriptPubKey);
            oss << "{";
            oss << "\"value\":" << txout.nValue << ",";
            oss << "\"n\":" << i << ",";
            if (!addr.empty()) {
                oss << "\"address\":\"" << addr << "\",";
            }
            oss << "\"scriptPubKey\":\"" << HexStr(txout.scriptPubKey) << "\"";
            oss << "}";
        }
        oss << "],";

        oss << "\"locktime\":" << tx->nLockTime << ",";
        oss << "\"blockhash\":\"" << blockHash.GetHex() << "\",";
        oss << "\"blockheight\":" << blockHeight << ",";
        oss << "\"in_active_chain\":" << (inActiveChain ? "true" : "false") << ",";
        oss << "\"confirmations\":" << confirmations << ",";
        oss << "\"in_mempool\":false";

        // Wallet context: lets callers verify whether this tx
        // involved the local wallet — forensic support for the
        // bridge (did the bridge wallet sign this send?). Uses
        // mapWalletTx (tracks all owned UTXOs by outpoint) so
        // HD-derived change addresses are detected even though
        // they're not in mapKeys.
        if (m_wallet) {
            CSentTx sentTx;
            bool isSend = m_wallet->GetSentTransaction(txid, sentTx);

            std::ostringstream details;
            details << "\"details\":[";
            bool firstDetail = true;
            int64_t walletReceive = 0;
            bool anyReceive = false;

            for (size_t i = 0; i < tx->vout.size(); i++) {
                const CTxOut& txout = tx->vout[i];
                CDilithiumAddress walletAddr;
                int64_t walletValue = 0;
                bool isOurs = m_wallet->GetWalletOutput(
                    txid, static_cast<uint32_t>(i),
                    walletAddr, walletValue);
                std::string addr = isOurs
                    ? walletAddr.ToString()
                    : DecodeScriptPubKeyToAddress(txout.scriptPubKey);

                if (isOurs) {
                    if (!firstDetail) details << ",";
                    details << "{\"address\":\"" << addr << "\","
                            << "\"category\":\"receive\","
                            << "\"amount\":" << txout.nValue << ","
                            << "\"vout\":" << i << "}";
                    firstDetail = false;
                    walletReceive += txout.nValue;
                    anyReceive = true;
                } else if (isSend && !addr.empty()
                           && sentTx.toAddress.ToString() == addr) {
                    if (!firstDetail) details << ",";
                    details << "{\"address\":\"" << addr << "\","
                            << "\"category\":\"send\","
                            << "\"amount\":-" << txout.nValue << ","
                            << "\"vout\":" << i << ","
                            << "\"fee\":-" << sentTx.nFee << "}";
                    firstDetail = false;
                }
            }
            details << "]";

            oss << ",\"wallet\":{";
            if (isSend) {
                oss << "\"category\":\"send\","
                    << "\"amount\":-" << sentTx.nValue << ","
                    << "\"fee\":-" << sentTx.nFee << ","
                    << "\"to_address\":\"" << sentTx.toAddress.ToString() << "\","
                    << "\"time\":" << sentTx.nTime;
            } else if (anyReceive) {
                oss << "\"category\":\"receive\","
                    << "\"amount\":" << walletReceive;
            } else {
                oss << "\"category\":\"not_wallet_related\"";
            }
            oss << "},";
            oss << details.str();
        }

        oss << "}";
        return oss.str();
    };

    // Wallet first, as Core's gettransaction serves from the wallet's own
    // records: a transaction the wallet owns carries the height the wallet
    // recorded, which names the ONE block to read. It works without a txindex.
    // Any miss (no record, reorged height, unreadable block) falls through to
    // the ordinary lookup below.
    if (!gtHasBlockHash && m_wallet && m_chainstate) {
        uint32_t walletHeight = 0;
        if (m_wallet->GetWalletTxHeight(txid, walletHeight)) {
            uint256 walletBlock;
            bool haveBlock = false;
            {
                CChainState::MainLockGuard main_lock(*m_chainstate);
                const CBlockIndex* tip = m_chainstate->GetTip();
                if (tip != nullptr && walletHeight <= static_cast<uint32_t>(tip->nHeight)) {
                    const CBlockIndex* anc = tip->GetAncestor(static_cast<int>(walletHeight));
                    if (anc != nullptr) {
                        walletBlock = anc->GetBlockHash();
                        haveBlock = true;
                    }
                }
            }
            if (haveBlock) {
                TxLookupResult wfound;
                std::string werr;
                if (LookupTransaction(m_mempool, m_blockchain, m_chainstate, txid,
                                      &walletBlock, wfound, werr)) {
                    return buildTxJSON(wfound.tx, wfound.block_hash, wfound.height,
                                       wfound.confirmations, wfound.in_active_chain);
                }
            }
        }
    }

    {
        TxLookupResult found;
        std::string lookupErr;
        if (!LookupTransaction(m_mempool, m_blockchain, m_chainstate, txid,
                               gtHasBlockHash ? &gtBlockHash : nullptr, found, lookupErr)) {
            throw std::runtime_error(lookupErr);
        }
        if (found.in_mempool) {
            return mempoolJSON();
        }
        std::cout << "[RPC] Found transaction " << txid.GetHex()
                  << " in block " << found.block_hash.GetHex()
                  << " (height " << found.height << ", "
                  << found.confirmations << " confirmations, active="
                  << (found.in_active_chain ? "yes" : "no") << ")" << std::endl;
        return buildTxJSON(found.tx, found.block_hash, found.height,
                           found.confirmations, found.in_active_chain);
    }
}

std::string CRPCServer::RPC_ListTransactions(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    // Parse count parameter (default 50)
    size_t count = 50;
    if (!params.empty()) {
        try {
            nlohmann::json j = nlohmann::json::parse(params);
            if (j.contains("count") && j["count"].is_number()) {
                int c = j["count"].get<int>();
                if (c > 0) count = static_cast<size_t>(c);
                if (count > 1000) count = 1000;  // Cap at 1000
            }
        } catch (...) {}
    }

    unsigned int currentHeight = m_chainstate->GetHeight();

    // Lightweight struct for initial collection (no expensive block lookups yet)
    struct TxInfo {
        std::string txid;
        std::string address;
        std::string category;
        int64_t amount;
        int64_t fee;
        unsigned int height;       // for sorting and confirmations
        int64_t time;              // sent tx time, or 0 for received (filled later)
        bool generated;
    };
    std::vector<TxInfo> allTx;

    // Collect received transactions (lightweight - no block lookups)
    std::vector<CWalletTx> allOutputs = m_wallet->ListAllOutputs(currentHeight);
    allTx.reserve(allOutputs.size() + 32);
    for (const auto& utxo : allOutputs) {
        TxInfo info;
        info.txid = utxo.txid.GetHex();
        info.address = utxo.address.ToString();
        info.category = utxo.fSpent ? "spent" : "receive";
        info.amount = utxo.nValue;
        info.fee = 0;
        info.height = utxo.nHeight;
        info.time = 0;  // Will be filled from block index after truncation
        info.generated = utxo.fCoinbase;
        allTx.push_back(std::move(info));
    }

    // Collect sent transactions
    std::vector<CSentTx> sentTxs = m_wallet->ListSentTransactions();
    for (const auto& stx : sentTxs) {
        TxInfo info;
        info.txid = stx.txid.GetHex();
        info.address = stx.toAddress.ToString();
        info.category = "send";
        info.amount = -stx.nValue;
        info.fee = stx.nFee;
        info.height = stx.nHeight;
        info.time = stx.nTime;
        info.generated = false;
        allTx.push_back(std::move(info));
    }

    // Sort by height descending (newest first) - O(n log n) but no DB lookups
    std::sort(allTx.begin(), allTx.end(), [](const TxInfo& a, const TxInfo& b) {
        return a.height > b.height;
    });

    // Truncate to requested count BEFORE doing expensive block lookups
    if (allTx.size() > count) {
        allTx.resize(count);
    }

    // Now do block lookups only for the truncated result set
    std::ostringstream oss;
    oss << "{\"transactions\":[";
    for (size_t i = 0; i < allTx.size(); ++i) {
        if (i > 0) oss << ",";
        auto& tx = allTx[i];

        // Fill in block hash and time from chain state (only for top N results)
        // Note: no height > 0 guard — genesis block (height 0) has valid outputs (pre-fund)
        std::string blockhash;
        std::vector<uint256> hashes = m_chainstate->GetBlocksAtHeight(tx.height);
        if (!hashes.empty()) {
            blockhash = hashes[0].GetHex();
            if (tx.time == 0) {
                CBlockIndex* pindex = m_chainstate->GetBlockIndex(hashes[0]);
                if (pindex) tx.time = pindex->nTime;
            }
        }
        if (tx.time == 0) tx.time = std::time(nullptr);

        unsigned int confirmations = 0;
        if (!blockhash.empty() && currentHeight >= tx.height) {
            confirmations = currentHeight - tx.height + 1;
        }

        oss << "{";
        oss << "\"txid\":\"" << tx.txid << "\",";
        oss << "\"address\":\"" << tx.address << "\",";
        oss << "\"category\":\"" << tx.category << "\",";
        oss << "\"amount\":" << FormatAmount(tx.amount) << ",";
        if (tx.category == "send") {
            oss << "\"fee\":" << FormatAmount(tx.fee) << ",";
        }
        oss << "\"confirmations\":" << confirmations << ",";
        oss << "\"blockhash\":\"" << blockhash << "\",";
        oss << "\"time\":" << tx.time << ",";
        oss << "\"generated\":" << (tx.generated ? "true" : "false");
        oss << "}";
    }
    oss << "]}";
    return oss.str();
}

std::string CRPCServer::RPC_GetMempoolInfo(const std::string& params) {
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }

    size_t size, bytes;
    double min_fee_rate, max_fee_rate;
    m_mempool->GetStats(size, bytes, min_fee_rate, max_fee_rate);

    std::ostringstream oss;
    oss << "{";
    oss << "\"size\":" << size << ",";
    oss << "\"bytes\":" << bytes << ",";
    oss << "\"usage\":" << bytes << ",";
    oss << "\"min_fee_rate\":" << min_fee_rate << ",";
    oss << "\"max_fee_rate\":" << max_fee_rate;
    oss << "}";
    return oss.str();
}

// ----------------------------------------------------------------------------
// Blockchain Query RPCs
// ----------------------------------------------------------------------------

// Compute Dilithion difficulty from compact nBits relative to max target (0x1f060000).
// Compact format: [exponent byte][3 mantissa bytes], target = mantissa * 256^(exponent-3).
static double ComputeDifficultyFromBits(uint32_t nBits) {
    const uint32_t maxBits = 0x1f060000;  // Dilithion max target
    const int maxExp = static_cast<int>(maxBits >> 24);            // 0x1f = 31
    const uint32_t maxMantissa = maxBits & 0x007fffff;             // 0x060000 = 393216

    const int curExp = static_cast<int>(nBits >> 24);
    const uint32_t curMantissa = nBits & 0x007fffff;

    if (curMantissa == 0 || (nBits & 0x00800000) != 0) {
        return 0.0;
    }

    // difficulty = (maxMantissa * 256^(maxExp-3)) / (curMantissa * 256^(curExp-3))
    //            = (maxMantissa / curMantissa) * 256^(maxExp - curExp)
    const double difficulty =
        (static_cast<double>(maxMantissa) / static_cast<double>(curMantissa)) *
        std::pow(256.0, maxExp - curExp);
    return std::isfinite(difficulty) ? difficulty : 0.0;
}

std::string CRPCServer::RPC_GetBlockchainInfo(const std::string& params) {
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    // Activation-halt visibility: the halt
    // snapshot is taken FIRST, before any read against local storage. The
    // halt causes ARE local storage faults ("failed to read a block from
    // local storage", missing undo data, LevelDB corruption), so on exactly
    // the fault class most likely to have set the halt, ReadBestBlock below is
    // also the call most likely to fail -- and a throw there used to hand the
    // operator an unrelated error and no halt field at all. ONE snapshot per
    // response (GetActivationHalt is a single acquire-load); the same pair is
    // emitted at the tail of the object, never re-read.
    std::string halt_reason;
    const bool halted = m_chainstate->GetActivationHalt(halt_reason);

    // R3-1 / R3-6 (2026-09-18): EVERY throw below this line goes through
    // `fault`. It appends the halt state so an error never hides the halt.
    // The reason goes in as PLAIN TEXT: the error envelope
    // (RPCResponse::Error) JSON-escapes the whole message when it builds
    // {"message":"..."}, and the object path below escapes at emit time. One
    // escape per wire path, never two. (This used to escape here, because the
    // envelope escaped nothing; the envelope now escapes every message --
    // RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW -- so escaping here too
    // would deliver `\"` to the operator.) The suffix is built once so a
    // future throw in this handler has exactly one idiom to reach for; a bare
    // `throw std::runtime_error(...)` after the snapshot is the R2-1 defect
    // coming back and must not be written.
    const std::string halt_suffix =
        halted ? "; activation_halted=true: " + halt_reason : std::string();
    auto fault = [&halt_suffix](const char* what) -> std::runtime_error {
        return std::runtime_error(std::string(what) + halt_suffix);
    };

    int height = m_chainstate->GetHeight();
    uint256 bestBlockHash;
    if (!m_blockchain->ReadBestBlock(bestBlockHash)) {
        // The error carries the halt state, so a halted node with an
        // unreadable best block still tells the operator WHY over RPC.
        throw fault("Failed to read best block");
    }

    // Calculate difficulty from best block's nBits
    double difficulty = 0.0;
    CBlock bestBlock;
    if (m_blockchain->ReadBlock(bestBlockHash, bestBlock)) {
        difficulty = ComputeDifficultyFromBits(bestBlock.nBits);
    }

    // Calculate median time of last 11 blocks (Bitcoin standard)
    int64_t mediantime = 0;
    CBlockIndex* pTip = m_chainstate->GetTip();
    if (pTip != nullptr) {
        std::vector<int64_t> timestamps;
        CBlockIndex* pCurrent = pTip;

        // Collect last 11 block timestamps (or fewer if chain is shorter)
        for (int i = 0; i < 11 && pCurrent != nullptr; i++) {
            timestamps.push_back(pCurrent->nTime);
            pCurrent = pCurrent->pprev;
        }

        // Calculate median
        if (!timestamps.empty()) {
            std::sort(timestamps.begin(), timestamps.end());
            size_t mid = timestamps.size() / 2;
            mediantime = timestamps[mid];
        }
    }

    std::ostringstream oss;
    oss << "{";
    oss << "\"chain\":\"" << (Dilithion::g_chainParams ? Dilithion::g_chainParams->GetNetworkName() : (m_testnet ? "testnet" : "main")) << "\",";
    oss << "\"blocks\":" << height << ",";
    oss << "\"bestblockhash\":\"" << bestBlockHash.GetHex() << "\",";
    oss << "\"difficulty\":" << std::fixed << std::setprecision(8) << difficulty << ",";
    oss << "\"mediantime\":" << mediantime << ",";
    oss << "\"chainwork\":\"" << m_chainstate->GetChainWork().GetHex() << "\",";
    // extreview PR #120 B1: operator-observable chainstate-integrity health.
    // "degraded" once a persistent storage IsIOError has been tolerated across
    // kEscalateAfterCycles consecutive monitor cycles (a sustained disk/file-lock
    // fault that the node keeps limping through and will NOT auto-rebuild).
    // "ok" otherwise. Lets operators / monitoring poll for a silent hardware
    // fault without scraping stderr.
    oss << "\"integrity_health\":\""
        << (Dilithion::ChainstateIntegrityMonitor::IsIntegrityHealthDegraded()
                ? "degraded" : "ok")
        << "\",";
    // Magnet v1a (fork-resistance, OBSERVABILITY ONLY): operator/monitoring-
    // pollable "am I on the best-known chain?" signal. on_canonical=false when
    // the node is stuck behind a strictly-better chain beyond MAX_REORG_DEPTH
    // (a DepthRejection rebuild is pending) — off_canonical_reason is then
    // "depth-rejection". off_canonical_reason is the machine-readable cause
    // ("" when on-canonical). Pure read + report — no consensus/mining
    // behavior is affected.
    const std::string off_reason = m_chainstate->OffCanonicalReason();
    oss << "\"on_canonical\":" << (off_reason.empty() ? "true" : "false") << ",";
    // Escaped: same-shaped node-supplied string as
    // activation_halt_reason below.
    oss << "\"off_canonical_reason\":\"" << EscapeJSON(off_reason) << "\",";
    // Activation-halt visibility (D-DIL-2026-09-18-1): the fail-stop reason
    // is exposed here so an operator can read it; a halted node must be
    // distinguishable from a healthy one. ONE snapshot: GetActivationHalt
    // does a single acquire-load and returns the reason that was published
    // before the latch, so the pair is always consistent. activation_halt_reason
    // is "<cause> at height <N>", the same cause and height the CRITICAL log
    // carried; "" when not halted. Cleared by RESTART only, like the latch.
    // `halted` / `halt_reason` are the snapshot taken at the TOP of this
    // handler (R2-1), before the storage reads that can throw.
    oss << "\"activation_halted\":" << (halted ? "true" : "false") << ",";
    oss << "\"activation_halt_reason\":\"" << EscapeJSON(halt_reason) << "\",";
    // HOSTLOOP C4: the stall governor's report. One copy under the store's own leaf mutex: this read takes neither
    // cs_main nor cs_headers. stalled is false and reason is "NONE" on a node whose tip is moving.
    {
        const SyncStallSnapshot stall = GlobalSyncStallStore().Read();
        oss << "\"sync_stall\":{\"stalled\":" << (stall.stalled ? "true" : "false")
            << ",\"since_height\":" << stall.since_height
            << ",\"seconds\":" << stall.seconds
            << ",\"reason\":\"" << EscapeJSON(stall.reason) << "\""
            << ",\"detail\":\"" << EscapeJSON(stall.detail) << "\"}";
    }
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetBlockTrackerInfo(const std::string& params) {
    // Diagnostic RPC to show block tracker state for debugging sync issues
    extern NodeContext g_node_context;

    std::ostringstream oss;
    oss << "{";

    if (!g_node_context.block_tracker) {
        oss << "\"error\":\"block tracker not initialized\"";
        oss << "}";
        return oss.str();
    }

    // Get total in-flight
    int total_in_flight = g_node_context.block_tracker->GetTotalInFlight();
    oss << "\"total_in_flight\":" << total_in_flight << ",";

    // Get tracker status
    std::string status = g_node_context.block_tracker->GetStatus();
    oss << "\"status\":\"" << status << "\",";

    // Get tracked heights (up to 50 for display)
    oss << "\"tracked_heights\":[";

    // We need to iterate through the heights - let's use CheckTimeouts with 0 seconds
    // to get all tracked blocks
    auto all_tracked = g_node_context.block_tracker->CheckTimeouts(0);
    bool first = true;
    int count = 0;
    for (const auto& [height, peer] : all_tracked) {
        if (count >= 50) {
            break;
        }
        if (!first) oss << ",";
        first = false;
        oss << "{\"height\":" << height << ",\"peer\":" << peer << "}";
        count++;
    }
    oss << "],";

    // Get per-peer counts
    oss << "\"per_peer\":{";
    if (g_node_context.peer_manager) {
        auto peers = g_node_context.peer_manager->GetConnectedPeers();
        bool first_peer = true;
        for (const auto& peer : peers) {
            if (!peer) continue;
            int peer_count = g_node_context.block_tracker->GetPeerInFlightCount(peer->id);
            if (peer_count > 0) {
                if (!first_peer) oss << ",";
                first_peer = false;
                oss << "\"" << peer->id << "\":" << peer_count;
            }
        }
    }
    oss << "}";

    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_CheckChain(const std::string& params) {
    // Testnet checkpoints - known good block hashes at specific heights
    // These are the OFFICIAL chain block hashes that all nodes should match
    static const std::vector<std::pair<int, std::string>> checkpoints = {
        {1,   "000087e5438d7d4720807da15bfc816106ae559f6ff95a9edb99ef7de1404fd9"},
        {100, "00007e60b39eb965e39994423646ea60dadf168d4e4daaa93b36ad88d8e3fb21"},
        {200, "00001b7f26c4a78b28d67631b6763889f6647645058720415199f0f10c104973"},
        {300, "00009351e8783aea6cf96c2fb4b3ba5bc0f06688f44515633fb04f8f31474860"},
        {400, "00001b1b87af63d293ab68cd5d4c4a9a291e14ad4a9fa73220592510b1b555bc"},
        {500, "0000deb0189c1b87e02c1a070e34da0d29e33cf6aae88b18900a92a31dd7ea3e"},
        {534, "00007b7f83c0c1b96010eb0f19bf0911e732c16ebf32dfcdd0bde7dac76b239e"},
    };

    if (!m_blockchain || !m_chainstate) {
        throw std::runtime_error("Blockchain not initialized");
    }

    int localHeight = m_chainstate->GetHeight();
    std::ostringstream oss;
    oss << "{";
    oss << "\"your_height\":" << localHeight << ",";

    bool chainValid = true;
    int forkHeight = -1;
    std::string forkLocalHash = "";
    std::string forkExpectedHash = "";
    int checkpointsVerified = 0;

    oss << "\"checkpoints\":[";
    bool first = true;

    for (const auto& cp : checkpoints) {
        int height = cp.first;
        const std::string& expectedHash = cp.second;

        if (!first) oss << ",";
        first = false;

        oss << "{\"height\":" << height << ",";

        if (height > localHeight) {
            oss << "\"status\":\"not_reached\",";
            oss << "\"expected\":\"" << expectedHash.substr(0, 16) << "...\"}";
            continue;
        }

        // Get local block hash at this height
        std::vector<uint256> hashes = m_chainstate->GetBlocksAtHeight(height);
        if (hashes.empty()) {
            oss << "\"status\":\"missing\",";
            oss << "\"expected\":\"" << expectedHash.substr(0, 16) << "...\"}";
            chainValid = false;
            if (forkHeight < 0) forkHeight = height;
            continue;
        }

        std::string localHash = hashes[0].GetHex();

        if (localHash == expectedHash) {
            oss << "\"status\":\"OK\",";
            oss << "\"hash\":\"" << localHash.substr(0, 16) << "...\"}";
            checkpointsVerified++;
        } else {
            oss << "\"status\":\"MISMATCH\",";
            oss << "\"your_hash\":\"" << localHash.substr(0, 16) << "...\",";
            oss << "\"expected\":\"" << expectedHash.substr(0, 16) << "...\"}";
            chainValid = false;
            if (forkHeight < 0) {
                forkHeight = height;
                forkLocalHash = localHash;
                forkExpectedHash = expectedHash;
            }
        }
    }
    oss << "],";

    oss << "\"checkpoints_verified\":" << checkpointsVerified << ",";
    oss << "\"chain_valid\":" << (chainValid ? "true" : "false");

    if (!chainValid && forkHeight > 0) {
        oss << ",\"fork_detected_at_height\":" << forkHeight;
        oss << ",\"your_hash_at_fork\":\"" << forkLocalHash << "\"";
        oss << ",\"expected_hash_at_fork\":\"" << forkExpectedHash << "\"";
        oss << ",\"action_required\":\"Your chain forked! Reset chain state and resync: "
            << "run 'dilithion-node --reset-chain' (preserves wallet.dat and mik_registration.dat)\"";
    }

    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetBlock(const std::string& params) {
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }

    // Parse params - expecting {"hash":"..."}
    size_t hash_pos = params.find("\"hash\"");
    if (hash_pos == std::string::npos) {
        throw std::runtime_error("Missing hash parameter");
    }

    size_t colon = params.find(":", hash_pos);
    size_t quote1 = params.find("\"", colon);
    size_t quote2 = params.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        throw std::runtime_error("Invalid hash parameter format");
    }

    std::string hash_str = params.substr(quote1 + 1, quote2 - quote1 - 1);
    uint256 hash;
    hash.SetHex(hash_str);

    // Parse optional verbosity parameter (default 0)
    // 0 = header + tx_count + miner (existing behavior)
    // 1 = header + txid array
    // 2 = header + full decoded transactions
    int verbosity = 0;
    size_t verb_pos = params.find("\"verbosity\"");
    if (verb_pos != std::string::npos) {
        size_t verb_colon = params.find(":", verb_pos);
        size_t num_start = verb_colon + 1;
        while (num_start < params.length() && isspace(params[num_start])) num_start++;
        if (num_start < params.length() && params[num_start] >= '0' && params[num_start] <= '9') {
            verbosity = params[num_start] - '0';
        }
    }

    CBlock block;
    if (!m_blockchain->ReadBlock(hash, block)) {
        throw std::runtime_error("Block not found");
    }

    CBlockIndex blockIndex;
    int height = -1;
    if (m_blockchain->ReadBlockIndex(hash, blockIndex)) {
        height = blockIndex.nHeight;
    }

    // Deserialize transactions (needed for miner address and verbosity >= 1)
    CBlockValidator validator;
    std::vector<CTransactionRef> transactions;
    std::string deserializeError;
    bool hasTxs = false;
    if (!block.vtx.empty()) {
        hasTxs = validator.DeserializeBlockTransactions(block, transactions, deserializeError);
    }

    // Extract miner address and MIK from coinbase transaction
    std::string minerAddress = "";
    std::string minerMIK = "";
    if (hasTxs && !transactions.empty()) {
        if (!transactions[0]->vout.empty()) {
            minerAddress = DecodeScriptPubKeyToAddress(transactions[0]->vout[0].scriptPubKey);
        }
        if (!transactions[0]->vin.empty()) {
            DFMP::CMIKScriptData mikData;
            if (DFMP::ParseMIKFromScriptSig(transactions[0]->vin[0].scriptSig, mikData)) {
                minerMIK = mikData.identity.GetHex();
            }
        }
    }

    // Get next block hash if available (use active chain, not any fork)
    std::string nextBlockHash = "";
    if (height >= 0 && m_chainstate) {
        CBlockIndex* pTip = m_chainstate->GetTip();
        if (pTip && height + 1 <= pTip->nHeight) {
            CBlockIndex* pNext = pTip->GetAncestor(height + 1);
            if (pNext) {
                nextBlockHash = pNext->GetBlockHash().GetHex();
            }
        }
    }

    std::ostringstream oss;
    oss << "{";
    oss << "\"hash\":\"" << hash.GetHex() << "\",";
    oss << "\"height\":" << height << ",";
    oss << "\"version\":" << block.nVersion << ",";
    oss << "\"previousblockhash\":\"" << block.hashPrevBlock.GetHex() << "\",";
    if (!nextBlockHash.empty()) {
        oss << "\"nextblockhash\":\"" << nextBlockHash << "\",";
    }
    oss << "\"merkleroot\":\"" << block.hashMerkleRoot.GetHex() << "\",";
    oss << "\"time\":" << block.nTime << ",";
    oss << "\"bits\":\"0x" << std::hex << block.nBits << std::dec << "\",";
    {
        std::ostringstream diffOss;
        diffOss << std::fixed << std::setprecision(8) << ComputeDifficultyFromBits(block.nBits);
        oss << "\"difficulty\":" << diffOss.str() << ",";
    }
    oss << "\"nonce\":" << block.nNonce << ",";
    oss << "\"size\":" << block.vtx.size() << ",";  // Raw block data size in bytes
    oss << "\"tx_count\":" << (hasTxs ? transactions.size() : 0) << ",";

    // Confirmations (tip height - block height + 1)
    if (height >= 0 && m_chainstate) {
        CBlockIndex* pTipConf = m_chainstate->GetTip();
        if (pTipConf) {
            oss << "\"confirmations\":" << (pTipConf->nHeight - height + 1) << ",";
        }
    }

    oss << "\"miner\":\"" << minerAddress << "\"";
    if (!minerMIK.empty()) {
        oss << ",\"mik\":\"" << minerMIK << "\"";
    }

    // Verbosity 1: Add txid array
    if (verbosity >= 1 && hasTxs) {
        oss << ",\"tx\":[";
        for (size_t i = 0; i < transactions.size(); i++) {
            if (i > 0) oss << ",";
            if (verbosity == 1) {
                // Just txids
                oss << "\"" << transactions[i]->GetHash().GetHex() << "\"";
            } else {
                // Verbosity 2: Full decoded transactions
                const auto& tx = transactions[i];
                oss << "{";
                oss << "\"txid\":\"" << tx->GetHash().GetHex() << "\",";
                oss << "\"version\":" << tx->nVersion << ",";

                // Inputs
                oss << "\"vin\":[";
                for (size_t j = 0; j < tx->vin.size(); j++) {
                    if (j > 0) oss << ",";
                    const CTxIn& txin = tx->vin[j];
                    oss << "{";
                    if (txin.prevout.hash.IsNull()) {
                        // Coinbase transaction
                        oss << "\"coinbase\":true";
                    } else {
                        oss << "\"txid\":\"" << txin.prevout.hash.GetHex() << "\",";
                        oss << "\"vout\":" << txin.prevout.n;
                    }
                    oss << "}";
                }
                oss << "],";

                // Outputs
                oss << "\"vout\":[";
                for (size_t j = 0; j < tx->vout.size(); j++) {
                    if (j > 0) oss << ",";
                    const CTxOut& txout = tx->vout[j];
                    std::string addr = DecodeScriptPubKeyToAddress(txout.scriptPubKey);
                    oss << "{";
                    oss << "\"value\":" << txout.nValue << ",";
                    oss << "\"n\":" << j << ",";
                    if (!addr.empty()) {
                        oss << "\"address\":\"" << addr << "\",";
                    }
                    oss << "\"scriptPubKey\":\"" << HexStr(txout.scriptPubKey) << "\"";
                    oss << "}";
                }
                oss << "],";

                oss << "\"locktime\":" << tx->nLockTime;
                oss << "}";
            }
        }
        oss << "]";
    }

    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetBlockHash(const std::string& params) {
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }

    // Parse params - expecting {"height":100}
    size_t height_pos = params.find("\"height\"");
    if (height_pos == std::string::npos) {
        throw std::runtime_error("Missing height parameter");
    }

    size_t colon = params.find(":", height_pos);
    size_t num_start = colon + 1;
    while (num_start < params.length() && isspace(params[num_start])) num_start++;
    size_t num_end = num_start;
    while (num_end < params.length() && isdigit(params[num_end])) num_end++;

    if (num_end <= num_start) {
        throw std::runtime_error("Invalid height parameter format");
    }

    // PHASE 4 FIX: Add exception handling for invalid height parameter
    int height = 0;
    try {
        height = std::stoi(params.substr(num_start, num_end - num_start));  // amount-guard: not-an-amount: a block height, never a coin amount
        if (height < 0) {
            throw std::runtime_error("Invalid height parameter (must be non-negative)");
        }
    } catch (const std::invalid_argument& e) {
        throw std::runtime_error("Invalid height parameter format (not a number)");
    } catch (const std::out_of_range& e) {
        throw std::runtime_error("Height parameter out of range");
    }

    // Get block hash from active chain (walk back from tip)
    CBlockIndex* pTip = m_chainstate->GetTip();
    if (!pTip || height > pTip->nHeight) {
        // Fallback to GetBlocksAtHeight for blocks beyond tip
        std::vector<uint256> hashes = m_chainstate->GetBlocksAtHeight(height);
        if (hashes.empty()) {
            throw std::runtime_error("No block found at height " + std::to_string(height));
        }
        std::ostringstream oss;
        oss << "{\"blockhash\":\"" << hashes[0].GetHex() << "\"}";
        return oss.str();
    }

    // Use GetAncestor to walk active chain - guaranteed to return main chain block
    CBlockIndex* pBlock = pTip->GetAncestor(height);
    if (!pBlock) {
        throw std::runtime_error("No block found at height " + std::to_string(height));
    }

    std::ostringstream oss;
    oss << "{\"blockhash\":\"" << pBlock->GetBlockHash().GetHex() << "\"}";
    return oss.str();
}

std::string CRPCServer::RPC_GetTxOut(const std::string& params) {
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    // Parse params - expecting {"txid":"...", "n":0}
    size_t txid_pos = params.find("\"txid\"");
    if (txid_pos == std::string::npos) {
        throw std::runtime_error("Missing txid parameter");
    }

    size_t colon = params.find(":", txid_pos);
    size_t quote1 = params.find("\"", colon);
    size_t quote2 = params.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        throw std::runtime_error("Invalid txid parameter format");
    }

    std::string txid_str = params.substr(quote1 + 1, quote2 - quote1 - 1);
    uint256 txid;
    // CID 1675176 FIX: Validate hex string before calling SetHex to prevent exceptions
    // SetHex can throw std::invalid_argument or std::out_of_range on invalid hex input
    if (txid_str.length() != 64) {
        throw std::runtime_error("Invalid txid: must be 64 hex characters");
    }
    // Validate all characters are valid hex digits
    for (char c : txid_str) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            throw std::runtime_error("Invalid txid: contains non-hexadecimal characters");
        }
    }
    try {
        txid.SetHex(txid_str);
    } catch (const std::exception& e) {
        throw std::runtime_error("Invalid txid format: " + std::string(e.what()));
    }

    // Parse n
    size_t n_pos = params.find("\"n\"", quote2);
    if (n_pos == std::string::npos) {
        throw std::runtime_error("Missing n parameter");
    }

    colon = params.find(":", n_pos);
    size_t num_start = colon + 1;
    while (num_start < params.length() && isspace(params[num_start])) num_start++;
    size_t num_end = num_start;
    while (num_end < params.length() && isdigit(params[num_end])) num_end++;

    if (num_end <= num_start) {
        throw std::runtime_error("Invalid n parameter format");
    }

    // MEDIUM-004: Use SafeParseUInt32 to prevent RPC crashes from malformed input
    // Transaction outputs are indexed by uint32_t
    uint32_t n = SafeParseUInt32(params.substr(num_start, num_end - num_start), 0, UINT32_MAX);

    // Look up UTXO
    COutPoint outpoint(txid, n);
    // Tier G11: a record-shaped outpoint is answered "null" before any lookup.
    if (IsUndoRangeOutpoint(outpoint)) {
        return "null";
    }
    CUTXOEntry entry;
    if (!m_utxo_set->GetUTXO(outpoint, entry)) {
        return "null";  // UTXO doesn't exist or already spent
    }

    unsigned int currentHeight = m_chainstate->GetHeight();
    unsigned int confirmations = 0;
    if (entry.nHeight > 0 && currentHeight >= entry.nHeight) {
        confirmations = currentHeight - entry.nHeight + 1;
    }

    uint256 bestBlockHash;
    m_blockchain->ReadBestBlock(bestBlockHash);

    std::ostringstream oss;
    oss << "{";
    oss << "\"bestblock\":\"" << bestBlockHash.GetHex() << "\",";
    oss << "\"confirmations\":" << confirmations << ",";
    oss << "\"value\":" << FormatAmount(entry.out.nValue) << ",";
    oss << "\"scriptPubKey\":{";
    oss << "\"hex\":\"";
    for (uint8_t byte : entry.out.scriptPubKey) {
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)byte;
    }
    oss << std::dec << "\"";
    oss << "},";
    oss << "\"coinbase\":" << (entry.fCoinBase ? "true" : "false");
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetHolderCount(const std::string& params) {
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }

    // Perf fix 2026-07-12: this used to do a full UTXO-set scan on every
    // call. Result only changes when a block connects/disconnects — cache
    // by tip HASH (not height — see GAP-3 comment in server.h; a same-height
    // VDF sibling replacement changes the holder set without changing
    // height). GetTip() is O(1), cs_main-protected, so cheap to call on
    // every request.
    CBlockIndex* pTipNow = m_chainstate ? m_chainstate->GetTip() : nullptr;
    bool haveTip = (pTipNow != nullptr);
    uint256 currentTipHash = haveTip ? pTipNow->GetBlockHash() : uint256();
    {
        std::lock_guard<std::mutex> cacheLock(m_holderCountCacheMutex);
        if (haveTip && m_holderCountCacheValid && currentTipHash == m_holderCountCacheTipHash) {
            return m_holderCountCacheJson;
        }
    }

    // Iterate all UTXOs and collect unique pubkey hashes (addresses)
    std::set<std::vector<uint8_t>> uniqueAddresses;
    uint64_t totalUTXOs = 0;
    uint64_t totalAmount = 0;

    m_utxo_set->ForEach([&](const COutPoint& outpoint, const CUTXOEntry& entry) -> bool {
        totalUTXOs++;
        totalAmount += entry.out.nValue;

        // Extract pubkey hash from scriptPubKey
        std::vector<uint8_t> pkh = WalletCrypto::ExtractPubKeyHash(entry.out.scriptPubKey);
        if (!pkh.empty()) {
            uniqueAddresses.insert(pkh);
        }
        return true;  // Continue iteration
    });

    std::ostringstream oss;
    oss << "{";
    oss << "\"holders\":" << uniqueAddresses.size() << ",";
    oss << "\"utxos\":" << totalUTXOs << ",";
    oss << "\"total_amount\":" << FormatAmount(totalAmount);
    oss << "}";
    std::string result = oss.str();

    // Perf fix 2026-07-12 (Fable review MEDIUM): re-check the tip hash
    // AFTER the scan before caching. The scan reflects whatever tip was
    // active while ForEach ran (cs_utxo-protected), which is NOT
    // necessarily currentTipHash if a block connected mid-scan. Storing
    // under the STALE pre-scan hash unconditionally is a write-back race:
    // if the tip later returns to that same pre-scan hash (fork-recovery
    // rewind via DisconnectToHeight, or operator invalidateblock), the
    // cache would serve the wrong-tip result indefinitely rather than
    // just transiently. Only cache when the tip hasn't moved during the
    // scan; otherwise drop the result — the next caller recomputes
    // against whatever the tip actually is by then.
    CBlockIndex* pTipAfter = m_chainstate ? m_chainstate->GetTip() : nullptr;
    uint256 tipHashAfter = pTipAfter ? pTipAfter->GetBlockHash() : uint256();
    bool tipUnchangedDuringScan = haveTip && pTipAfter && (tipHashAfter == currentTipHash);
    {
        std::lock_guard<std::mutex> cacheLock(m_holderCountCacheMutex);
        if (tipUnchangedDuringScan) {
            m_holderCountCacheJson = result;
            m_holderCountCacheTipHash = currentTipHash;
            m_holderCountCacheValid = true;
        }
    }

    return result;
}

std::string CRPCServer::RPC_GetTopHolders(const std::string& params) {
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }

    // Parse optional parameters
    int count = 100;
    std::string prefix;  // Optional address prefix filter (e.g. "DGUP")
    try {
        auto parsed = nlohmann::json::parse(params);
        if (parsed.contains("count")) {
            count = parsed["count"].get<int>();
            if (count < 1) count = 1;
            if (count > 500) count = 500;
        }
        if (parsed.contains("prefix")) {
            prefix = parsed["prefix"].get<std::string>();
            // Prefix search: allow up to 1000 results to cover all matches
            if (count == 100) count = 500;  // Bump default for prefix searches
        }
    } catch (...) {
        // Use default
    }

    // Aggregate balances by address (pubkey hash)
    std::map<std::vector<uint8_t>, uint64_t> balances;
    uint64_t totalUTXOs = 0;

    m_utxo_set->ForEach([&](const COutPoint& outpoint, const CUTXOEntry& entry) -> bool {
        totalUTXOs++;
        std::vector<uint8_t> pkh = WalletCrypto::ExtractPubKeyHash(entry.out.scriptPubKey);
        if (!pkh.empty()) {
            balances[pkh] += entry.out.nValue;
        }
        return true;
    });

    // Sort by balance descending
    std::vector<std::pair<std::vector<uint8_t>, uint64_t>> sorted(balances.begin(), balances.end());
    std::sort(sorted.begin(), sorted.end(),
        [](const auto& a, const auto& b) { return a.second > b.second; });

    // Build JSON response — apply prefix filter during output if specified
    std::ostringstream oss;
    oss << "{\"holders\":" << balances.size() << ",\"utxos\":" << totalUTXOs;
    if (!prefix.empty()) {
        // `prefix` is the client's decoded parameter, echoed: escape it
        // (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW, result-path echo).
        oss << ",\"prefix\":\"" << EscapeJSON(prefix) << "\"";
    }
    oss << ",\"top\":[";

    int emitted = 0;
    int rank = 0;
    for (size_t i = 0; i < sorted.size() && emitted < count; i++) {
        // Encode pubkey hash to address
        std::vector<uint8_t> addrData;
        addrData.push_back(0x1E);  // Dilithion version byte ('D' prefix)
        addrData.insert(addrData.end(), sorted[i].first.begin(), sorted[i].first.end());
        std::string address = EncodeBase58Check(addrData);

        rank++;  // Overall rank (before filtering)

        // Apply prefix filter if specified
        if (!prefix.empty()) {
            if (address.length() < prefix.length() ||
                address.compare(0, prefix.length(), prefix) != 0) {
                continue;  // Skip non-matching addresses
            }
        }

        if (emitted > 0) oss << ",";
        oss << "{\"address\":\"" << address << "\","
            << "\"balance\":" << FormatAmount(sorted[i].second) << ","
            << "\"rank\":" << rank << "}";
        emitted++;
    }

    oss << "]}";
    return oss.str();
}

std::string CRPCServer::RPC_GetWalletInfo(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    bool isEncrypted = m_wallet->IsCrypted();
    bool isLocked = isEncrypted && m_wallet->IsLocked();
    // LP-7 (force-migrate / round-3 SURVIVING-LEAK): surface the plaintext-seed-at-
    // rest state so UI + operators + tests can drive the one-time unlock-and-migrate.
    // True exactly when the wallet is encrypted but the HD seed is still stored in
    // plaintext on disk (pre-fix bug) and has not yet been migrated. While true the
    // wallet must NOT be presented as safely-encrypted.
    bool needsSeedMigration = m_wallet->NeedsSeedMigration();
    // LP-7 (F1 round 3): DISTINCT observable for the BIP39-passphrase deferred state —
    // the wallet IS fully encrypted and its recovery phrase is PRESERVED, but mnemonic
    // migration is pending the user supplying the BIP39 passphrase. UI should prompt for
    // it (walletpassphrase bip39passphrase) rather than treating the wallet as corrupt.
    bool migrationDeferredPassphrase = m_wallet->MigrationDeferredForPassphrase();

    std::ostringstream oss;
    oss << "{"
        << "\"encrypted\":" << (isEncrypted ? "true" : "false") << ","
        << "\"locked\":" << (isLocked ? "true" : "false") << ","
        << "\"unlocked_until\":" << (isLocked ? 0 : 1) << ","  // 0 if locked, 1 if unlocked
        << "\"needs_seed_migration\":" << (needsSeedMigration ? "true" : "false") << ","
        // LP-7 (F1 round 4, red-team MEDIUM-1): in the BIP39-passphrase deferred state the
        // seed IS encrypted at rest (only the mnemonic migration is pending the passphrase),
        // so it must NOT trip the plaintext-seed-leak signal. Gate on !migrationDeferred.
        << "\"seed_unencrypted_at_rest\":" << ((needsSeedMigration && !migrationDeferredPassphrase) ? "true" : "false") << ","
        << "\"migration_deferred_bip39_passphrase\":" << (migrationDeferredPassphrase ? "true" : "false")
        << "}";

    return oss.str();
}

std::string CRPCServer::RPC_EncryptWallet(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    if (m_wallet->IsCrypted()) {
        throw std::runtime_error("Error: Wallet is already encrypted");
    }

    // Parse params using proper JSON parser (handles special characters in passwords)
    json j = json::parse(params);
    std::string passphrase = RPCUtil::GetRequiredString(j, "passphrase");

    if (passphrase.empty()) {
        throw std::runtime_error("Error: Passphrase cannot be empty");
    }

    // LP-7 (F1 round 3): OPTIONAL BIP39 passphrase (DISTINCT from the AES wallet
    // `passphrase` above). A wallet created with GenerateHDWallet(mnemonic, <bip39pp>)
    // can supply it here so EncryptWallet can positively verify + migrate the mnemonic
    // at encrypt time. If omitted/wrong, encryption STILL SUCCEEDS — the mnemonic
    // migration just defers (preserving the original phrase) and can be completed later
    // by re-running walletpassphrase with the bip39passphrase. Length-capped to bound
    // PBKDF2 work (same bound as the wallet passphrase).
    std::string bip39passphrase = RPCUtil::GetOptionalString(j, "bip39passphrase", "");
    static const size_t MAX_BIP39_PASSPHRASE_LENGTH = 1024;
    if (bip39passphrase.length() > MAX_BIP39_PASSPHRASE_LENGTH) {
        throw std::runtime_error("bip39passphrase too long (max " +
                                 std::to_string(MAX_BIP39_PASSPHRASE_LENGTH) + " characters)");
    }

    // Validate passphrase strength before attempting encryption
    PassphraseValidator validator;
    PassphraseValidationResult validation = validator.Validate(passphrase);

    if (!validation.is_valid) {
        // Return detailed error message with strength score
        std::string error_msg = "Error: Passphrase validation failed - " + validation.error_message;
        throw std::runtime_error(error_msg);
    }

    // Attempt to encrypt wallet. EncryptWallet is now never-fail for the mnemonic
    // identity check: a false return here is a genuine encryption failure (rolled back),
    // NOT a deferred mnemonic migration.
    if (!m_wallet->EncryptWallet(passphrase, bip39passphrase)) {
        // LP-7 (F1 round 4, red-team LOW-1): wipe secret-bearing RPC-local strings before
        // leaving scope so they don't linger on the heap (the BIP39 passphrase protects the
        // seed; the AES passphrase protects the wallet). Done on the error path too.
        memory_cleanse(&passphrase[0], passphrase.size());
        memory_cleanse(&bip39passphrase[0], bip39passphrase.size());
        throw std::runtime_error("Error: Failed to encrypt wallet");
    }

    // LP-7 (F1 round 4, red-team LOW-1): wipe the secret-bearing strings now that the
    // wallet has consumed them; the std::string destructors free the buffer but do not
    // scrub it, so memory_cleanse first.
    memory_cleanse(&passphrase[0], passphrase.size());
    memory_cleanse(&bip39passphrase[0], bip39passphrase.size());

    // Return success message with strength info
    std::ostringstream oss;
    oss << "Wallet encrypted successfully! Passphrase strength: "
        << PassphraseValidator::GetStrengthDescription(validation.strength_score)
        << " (" << validation.strength_score << "/100). "
        << "Please backup your wallet and remember your passphrase!";

    // LP-7 (F1 round 3): surface the deferred-passphrase state so a BIP39-passphrase
    // wallet user is told the backup phrase is preserved but migration is pending.
    if (m_wallet->MigrationDeferredForPassphrase()) {
        oss << " NOTE: this wallet uses a BIP39 passphrase; its recovery phrase was "
               "PRESERVED but seed migration is DEFERRED. Run walletpassphrase with the "
               "correct \"bip39passphrase\" to complete migration. (This is not corruption.)";
    }

    // The message is a JSON string and the deferred-passphrase NOTE quotes
    // "bip39passphrase": written raw, those quotes ended the string early and
    // the result was not JSON. Escape the whole message (a no-op for the plain
    // success text).
    return "\"" + EscapeJSON(oss.str()) + "\"";
}

std::string CRPCServer::RPC_WalletPassphrase(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    if (!m_wallet->IsCrypted()) {
        throw std::runtime_error("Error: Wallet is not encrypted");
    }

    // Parse params using proper JSON parser (handles special characters in passwords)
    json j = json::parse(params);
    std::string passphrase = RPCUtil::GetRequiredString(j, "passphrase");

    // P4-RPC-004 FIX: Limit passphrase length to prevent DoS via excessive PBKDF2 work
    static const size_t MAX_PASSPHRASE_LENGTH = 1024;
    if (passphrase.length() > MAX_PASSPHRASE_LENGTH) {
        throw std::runtime_error("Passphrase too long (max " + std::to_string(MAX_PASSPHRASE_LENGTH) + " characters)");
    }

    // Require a positive timeout: `0` would map to `time_point::max()`
    // (unlock until process restart). Min is 1 second; max is 24 hours.
    int64_t timeout = RPCUtil::GetOptionalInt64(j, "timeout", 60, 1, 86400);

    // LP-7 (F1 round 3): OPTIONAL BIP39 passphrase (DISTINCT from the AES wallet
    // `passphrase`). Threaded only into the deferred v7 seed migration so a
    // BIP39-passphrase wallet can COMPLETE its migration on unlock. Omitting it leaves
    // the unlock + empty-passphrase migration unchanged. Length-capped like the wallet
    // passphrase to bound PBKDF2 work.
    std::string bip39passphrase = RPCUtil::GetOptionalString(j, "bip39passphrase", "");
    if (bip39passphrase.length() > MAX_PASSPHRASE_LENGTH) {
        throw std::runtime_error("bip39passphrase too long (max " +
                                 std::to_string(MAX_PASSPHRASE_LENGTH) + " characters)");
    }

    bool unlocked = m_wallet->Unlock(passphrase, timeout, bip39passphrase);
    // LP-7 (F1 round 4, red-team LOW-1): wipe secret-bearing RPC-local strings on BOTH
    // paths now that Unlock has consumed them (the BIP39 passphrase protects the seed).
    memory_cleanse(&passphrase[0], passphrase.size());
    memory_cleanse(&bip39passphrase[0], bip39passphrase.size());
    if (!unlocked) {
        throw std::runtime_error("Error: The wallet passphrase entered was incorrect");
    }

    std::ostringstream oss;
    oss << "\"Wallet unlocked for " << timeout << " seconds";
    // LP-7 (F1 round 3): if a BIP39-passphrase migration is still deferred after this
    // unlock, tell the operator the phrase is preserved and how to complete migration.
    if (m_wallet->MigrationDeferredForPassphrase()) {
        oss << " | NOTE: BIP39-passphrase seed migration is still DEFERRED "
               "(recovery phrase preserved). Re-run walletpassphrase with the correct "
               "\\\"bip39passphrase\\\" to complete it.";
    }
    oss << "\"";
    return oss.str();
}

std::string CRPCServer::RPC_WalletLock(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    if (!m_wallet->IsCrypted()) {
        throw std::runtime_error("Error: Wallet is not encrypted");
    }

    if (!m_wallet->Lock()) {
        throw std::runtime_error("Error: Failed to lock wallet");
    }

    return "\"Wallet locked\"";
}

std::string CRPCServer::RPC_WalletPassphraseChange(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    if (!m_wallet->IsCrypted()) {
        throw std::runtime_error("Error: Wallet is not encrypted");
    }

    // Parse params using proper JSON parser (handles special characters in passwords)
    json j = json::parse(params);
    std::string oldPass = RPCUtil::GetRequiredString(j, "oldpassphrase");
    std::string newPass = RPCUtil::GetRequiredString(j, "newpassphrase");

    if (newPass.empty()) {
        throw std::runtime_error("Error: New passphrase cannot be empty");
    }

    // Validate new passphrase strength before attempting change
    PassphraseValidator validator;
    PassphraseValidationResult validation = validator.Validate(newPass);

    if (!validation.is_valid) {
        // Return detailed error message with strength score
        std::string error_msg = "Error: New passphrase validation failed - " + validation.error_message;
        throw std::runtime_error(error_msg);
    }

    // Attempt to change passphrase
    if (!m_wallet->ChangePassphrase(oldPass, newPass)) {
        throw std::runtime_error("Error: The wallet passphrase entered was incorrect");
    }

    // Return success message with strength info
    std::ostringstream oss;
    oss << "Wallet passphrase changed successfully! New passphrase strength: "
        << PassphraseValidator::GetStrengthDescription(validation.strength_score)
        << " (" << validation.strength_score << "/100)";

    return "\"" + oss.str() + "\"";
}

// ============================================================================
// HD Wallet RPC Methods
// ============================================================================

std::string CRPCServer::RPC_CreateHDWallet(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    if (m_wallet->IsHDWallet()) {
        throw std::runtime_error("Error: Wallet is already an HD wallet");
    }

    if (!m_wallet->IsEmpty()) {
        throw std::runtime_error("Error: Can only create HD wallet on an empty wallet");
    }

    // Parse optional passphrase parameter: {"passphrase":"secret"}
    std::string passphrase;
    if (!params.empty() && params != "null") {
        size_t pos = params.find("\"passphrase\"");
        if (pos != std::string::npos) {
            pos = params.find(":", pos);
            pos = params.find("\"", pos + 1);
            size_t end = params.find("\"", pos + 1);
            if (end != std::string::npos) {
                passphrase = params.substr(pos + 1, end - pos - 1);
            }
        }
    }

    // Generate HD wallet
    std::string mnemonic;
    if (!m_wallet->GenerateHDWallet(mnemonic, passphrase)) {
        throw std::runtime_error("Failed to generate HD wallet");
    }

    // Get first address
    CDilithiumAddress firstAddress = m_wallet->GetNewHDAddress();
    if (!firstAddress.IsValid()) {
        throw std::runtime_error("Failed to derive first address");
    }

    // Build response: {"mnemonic":"word1 word2 ...", "address":"addr..."}
    std::ostringstream oss;
    oss << "{"
        << "\"mnemonic\":\"" << EscapeJSON(mnemonic) << "\","
        << "\"address\":\"" << firstAddress.ToString() << "\""
        << "}";

    return oss.str();
}

std::string CRPCServer::RPC_RestoreHDWallet(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    if (m_wallet->IsHDWallet()) {
        throw std::runtime_error("Error: Wallet is already an HD wallet");
    }

    if (!m_wallet->IsEmpty()) {
        throw std::runtime_error("Error: Can only restore HD wallet on an empty wallet");
    }

    // Parse required mnemonic parameter: {"mnemonic":"word1 word2 ...", "passphrase":"secret"}
    size_t pos = params.find("\"mnemonic\"");
    if (pos == std::string::npos) {
        throw std::runtime_error("Missing mnemonic parameter");
    }

    pos = params.find(":", pos);
    pos = params.find("\"", pos + 1);
    size_t end = params.find("\"", pos + 1);
    if (end == std::string::npos) {
        throw std::runtime_error("Invalid mnemonic parameter");
    }
    std::string mnemonic = params.substr(pos + 1, end - pos - 1);

    // Parse optional passphrase
    std::string passphrase;
    pos = params.find("\"passphrase\"", end);
    if (pos != std::string::npos) {
        pos = params.find(":", pos);
        pos = params.find("\"", pos + 1);
        end = params.find("\"", pos + 1);
        if (end != std::string::npos) {
            passphrase = params.substr(pos + 1, end - pos - 1);
        }
    }

    // Restore HD wallet
    if (!m_wallet->InitializeHDWallet(mnemonic, passphrase)) {
        throw std::runtime_error("Failed to restore HD wallet (invalid mnemonic or passphrase)");
    }

    // Get first address
    CDilithiumAddress firstAddress = m_wallet->GetNewHDAddress();
    if (!firstAddress.IsValid()) {
        throw std::runtime_error("Failed to derive first address");
    }

    // Build response: {"success":true, "address":"addr..."}
    std::ostringstream oss;
    oss << "{"
        << "\"success\":true,"
        << "\"address\":\"" << firstAddress.ToString() << "\""
        << "}";

    return oss.str();
}

std::string CRPCServer::RPC_ExportMnemonic(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    if (!m_wallet->IsHDWallet()) {
        throw std::runtime_error("Error: Wallet is not an HD wallet");
    }

    // Export mnemonic
    std::string mnemonic;
    if (!m_wallet->ExportMnemonic(mnemonic)) {
        throw std::runtime_error("Failed to export mnemonic (wallet may be locked)");
    }

    // Build response: {"mnemonic":"word1 word2 ..."}
    std::ostringstream oss;
    oss << "{"
        << "\"mnemonic\":\"" << EscapeJSON(mnemonic) << "\""
        << "}";

    return oss.str();
}

std::string CRPCServer::RPC_DumpPrivKey(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    // Parse address parameter
    std::string addrStr;
    if (!params.empty()) {
        try {
            auto j = nlohmann::json::parse(params);
            if (j.is_object() && j.contains("address")) {
                addrStr = j["address"].get<std::string>();
            }
        } catch (...) {}
    }
    if (addrStr.empty()) {
        throw std::runtime_error("Missing required parameter: address");
    }

    // Validate address
    CDilithiumAddress address;
    if (!address.SetString(addrStr)) {
        throw std::runtime_error("Invalid address: " + addrStr);
    }

    // Check wallet has the key
    if (!m_wallet->HasKey(address)) {
        throw std::runtime_error("Address not found in wallet: " + addrStr);
    }

    // Get the key (handles decryption for encrypted wallets)
    CKey key;
    if (!m_wallet->GetKey(address, key)) {
        throw std::runtime_error("Failed to retrieve key (wallet may be locked)");
    }

    // Base64 encode the key data
    std::string privkeyB64 = RPCAuth::Base64Encode(key.vchPrivKey.data(), key.vchPrivKey.size());
    std::string pubkeyB64 = RPCAuth::Base64Encode(key.vchPubKey.data(), key.vchPubKey.size());

    // Wipe sensitive key data from memory
    key.Clear();

    // Build response
    std::ostringstream oss;
    oss << "{"
        << "\"address\":\"" << EscapeJSON(addrStr) << "\","
        << "\"privkey\":\"" << EscapeJSON(privkeyB64) << "\","
        << "\"pubkey\":\"" << EscapeJSON(pubkeyB64) << "\""
        << "}";

    return oss.str();
}

std::string CRPCServer::RPC_ImportPrivKey(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    // Parse parameters
    std::string privkeyB64, pubkeyB64;
    if (!params.empty()) {
        try {
            auto j = nlohmann::json::parse(params);
            if (j.is_object()) {
                if (j.contains("privkey")) privkeyB64 = j["privkey"].get<std::string>();
                if (j.contains("pubkey")) pubkeyB64 = j["pubkey"].get<std::string>();
            }
        } catch (...) {}
    }
    if (privkeyB64.empty() || pubkeyB64.empty()) {
        throw std::runtime_error("Missing required parameters: privkey, pubkey (base64 encoded)");
    }

    // Base64 decode
    std::vector<uint8_t> privkeyBytes, pubkeyBytes;
    if (!RPCAuth::Base64Decode(privkeyB64, privkeyBytes)) {
        throw std::runtime_error("Invalid base64 encoding for privkey");
    }
    if (!RPCAuth::Base64Decode(pubkeyB64, pubkeyBytes)) {
        throw std::runtime_error("Invalid base64 encoding for pubkey");
    }

    // Validate key sizes
    if (privkeyBytes.size() != DILITHIUM_SECRETKEY_SIZE) {
        throw std::runtime_error(
            "Invalid private key size: expected " +
            std::to_string(DILITHIUM_SECRETKEY_SIZE) + " bytes, got " +
            std::to_string(privkeyBytes.size()));
    }
    if (pubkeyBytes.size() != DILITHIUM_PUBLICKEY_SIZE) {
        throw std::runtime_error(
            "Invalid public key size: expected " +
            std::to_string(DILITHIUM_PUBLICKEY_SIZE) + " bytes, got " +
            std::to_string(pubkeyBytes.size()));
    }

    // Construct CKey
    CKey key;
    key.vchPubKey = pubkeyBytes;
    key.vchPrivKey.assign(privkeyBytes.begin(), privkeyBytes.end());

    if (!key.IsValid()) {
        memory_cleanse(privkeyBytes.data(), privkeyBytes.size());
        throw std::runtime_error("Key validation failed");
    }

    // Derive address from pubkey
    CDilithiumAddress address(pubkeyBytes);
    if (!address.IsValid()) {
        memory_cleanse(privkeyBytes.data(), privkeyBytes.size());
        key.Clear();
        throw std::runtime_error("Failed to derive address from public key");
    }

    // Check if key already exists
    if (m_wallet->HasKey(address)) {
        memory_cleanse(privkeyBytes.data(), privkeyBytes.size());
        key.Clear();
        throw std::runtime_error("Key already exists in wallet for address: " + address.ToString());
    }

    // Import the key
    if (!m_wallet->ImportKey(key, address)) {
        memory_cleanse(privkeyBytes.data(), privkeyBytes.size());
        key.Clear();
        throw std::runtime_error("Failed to import key (wallet may be locked or save failed)");
    }

    // Wipe sensitive data
    memory_cleanse(privkeyBytes.data(), privkeyBytes.size());
    key.Clear();

    std::string addrStr = address.ToString();

    // Build response
    std::ostringstream oss;
    oss << "{"
        << "\"address\":\"" << EscapeJSON(addrStr) << "\","
        << "\"success\":true"
        << "}";

    return oss.str();
}

// ============================================================================
// v4.0.19: forcerebuild — operator escape hatch for stuck-chain recovery
// ============================================================================
// Writes the auto_rebuild marker file with operator-supplied reason and triggers
// graceful shutdown. On restart, the wrapper sees the marker and the startup
// code wipes blocks/chainstate for a clean resync. Used when an operator
// already knows a node is stuck (e.g. NYC/LDN incident 2026-04-25) and doesn't
// want to wait for the in-process detection threshold (Fix A) to fire.
//
// Auth: ADMIN_SERVER (registered in permissions.cpp). Rate limit: 1/min.
// Hidden from public help — operators learn it from runbooks.
//
// Params (object): {"reason": "<string, max 256 chars, alnum/space/._-:>"}
std::string CRPCServer::RPC_ForceRebuild(const std::string& params) {
    constexpr size_t kMaxReasonLen = 256;

    std::string reason;
    if (!params.empty()) {
        try {
            auto j = nlohmann::json::parse(params);
            if (j.is_object() && j.contains("reason")) {
                reason = j["reason"].get<std::string>();
            }
        } catch (...) {}
    }

    if (reason.empty()) {
        throw std::runtime_error("Missing required parameter: reason (string)");
    }
    if (reason.size() > kMaxReasonLen) {
        throw std::runtime_error("Parameter 'reason' too long (max "
                                 + std::to_string(kMaxReasonLen) + " chars)");
    }
    // Sanitise: alphanumeric + space, underscore, hyphen, dot, colon. No quotes,
    // newlines, or shell metachars — keeps the marker file safe to grep, log,
    // and embed in operator alerts.
    for (char c : reason) {
        const bool ok = std::isalnum(static_cast<unsigned char>(c))
                     || c == ' ' || c == '_' || c == '-' || c == '.' || c == ':';
        if (!ok) {
            throw std::runtime_error("Parameter 'reason' contains disallowed characters; "
                                     "allowed: alphanumeric, space, _-.:");
        }
    }

    std::string datadir;
    if (Dilithion::g_chainParams) {
        datadir = Dilithion::g_chainParams->dataDir;
    }
    if (datadir.empty()) {
        throw std::runtime_error("ChainParams not initialised — refusing to write marker");
    }

    const std::string fullReason = "operator_forcerebuild: " + reason;
    if (!Dilithion::WriteAutoRebuildMarker(datadir, fullReason)) {
        throw std::runtime_error("Failed to write auto_rebuild marker");
    }

    std::cerr << "[CRITICAL] forcerebuild: operator-initiated rebuild scheduled. Shutting down."
              << std::endl;

    // Trigger graceful shutdown after a brief delay so the response can be sent.
    std::thread([]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        g_node_state.running = false;
    }).detach();

    const std::string markerPath = datadir + "/auto_rebuild";
    std::ostringstream oss;
    oss << "{"
        << "\"status\":\"shutdown_initiated\","
        << "\"marker_path\":\"" << EscapeJSON(markerPath) << "\","
        << "\"reason\":\"" << EscapeJSON(fullReason) << "\""
        << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetHDWalletInfo(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    bool isHDWallet = m_wallet->IsHDWallet();

    if (!isHDWallet) {
        // Not an HD wallet
        return "{\"hdwallet\":false}";
    }

    // Get HD wallet info
    uint32_t account, external_index, internal_index;
    if (!m_wallet->GetHDWalletInfo(account, external_index, internal_index)) {
        throw std::runtime_error("Failed to get HD wallet info");
    }

    // Build response
    std::ostringstream oss;
    oss << "{"
        << "\"hdwallet\":true,"
        << "\"account\":" << account << ","
        << "\"external_index\":" << external_index << ","
        << "\"internal_index\":" << internal_index
        << "}";

    return oss.str();
}

std::string CRPCServer::RPC_ListHDAddresses(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    if (!m_wallet->IsHDWallet()) {
        throw std::runtime_error("Error: Wallet is not an HD wallet");
    }

    // Get all addresses
    std::vector<CDilithiumAddress> addresses = m_wallet->GetAddresses();

    // Build JSON array of addresses with paths
    std::ostringstream oss;
    oss << "[";

    bool first = true;
    for (const CDilithiumAddress& addr : addresses) {
        // Get derivation path for this address
        CHDKeyPath path;
        if (!m_wallet->GetAddressPath(addr, path)) {
            continue;  // Skip non-HD addresses (shouldn't happen in HD wallet)
        }

        if (!first) {
            oss << ",";
        }
        first = false;

        oss << "{"
            << "\"address\":\"" << addr.ToString() << "\","
            << "\"path\":\"" << EscapeJSON(path.ToString()) << "\""
            << "}";
    }

    oss << "]";

    return oss.str();
}

std::string CRPCServer::RPC_RescanWallet(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }

    // For HD wallets: discover addresses beyond the pre-derived gap limit
    // This is critical after wallet restore - privacy mode mining generates
    // new addresses per block, which may exceed the initial 20 pre-derived ones.
    // ScanHDChains uses the BIP44 gap limit algorithm to find them.
    if (m_wallet->IsHDWallet()) {
        size_t discovered = m_wallet->ScanHDChains(*m_utxo_set);
        if (discovered > 0) {
            std::cout << "[RPC] HD chain scan discovered " << discovered << " additional address(es) with UTXOs" << std::endl;
        }
    }

    // Get number of addresses after HD chain discovery
    size_t numAddresses = m_wallet->GetAddresses().size();

    // Perform UTXO scan for all wallet addresses
    std::cout << "[RPC] Starting wallet rescan with " << numAddresses << " addresses..." << std::endl;
    bool success = m_wallet->ScanUTXOs(*m_utxo_set);

    if (!success) {
        throw std::runtime_error("Wallet rescan failed");
    }

    // Save wallet after rescan to persist found UTXOs
    m_wallet->Save("");

    // Get updated balance
    unsigned int currentHeight = m_chainstate ? m_chainstate->GetHeight() : 0;
    CAmount balance = m_wallet->GetAvailableBalance(*m_utxo_set, currentHeight);
    CAmount immatureBalance = m_wallet->GetImmatureBalance(*m_utxo_set, currentHeight);

    std::ostringstream oss;
    oss << "{";
    oss << "\"success\":true,";
    oss << "\"addresses_scanned\":" << numAddresses << ",";
    oss << "\"balance\":" << FormatAmount(balance) << ",";
    oss << "\"immature_balance\":" << FormatAmount(immatureBalance);
    oss << "}";

    std::cout << "[RPC] Wallet rescan complete. Balance: " << FormatAmount(balance)
              << ", Immature: " << FormatAmount(immatureBalance) << std::endl;

    return oss.str();
}

std::string CRPCServer::RPC_ClearWalletTxs(const std::string& params) {
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized");
    }

    std::cout << "[RPC] Clearing wallet transaction history..." << std::endl;
    size_t cleared = m_wallet->ClearAllTransactions();

    std::ostringstream oss;
    oss << "{";
    oss << "\"success\":true,";
    oss << "\"transactions_cleared\":" << cleared << ",";
    oss << "\"message\":\"Wallet transaction history cleared. Call rescanwallet to repopulate from blockchain.\"";
    oss << "}";

    return oss.str();
}

std::string CRPCServer::RPC_GetMiningInfo(const std::string& params) {
    // VDF miner (DilV) — return VDF-specific mining info
    if (m_vdfMiner) {
        std::ostringstream oss;
        oss << "{";
        oss << "\"mining\":" << (m_vdfMiner->IsRunning() ? "true" : "false") << ",";
        oss << "\"type\":\"vdf\",";
        oss << "\"hashrate\":0,";
        oss << "\"threads\":1,";
        oss << "\"current_height\":" << m_vdfMiner->GetCurrentHeight() << ",";
        oss << "\"blocks_found\":" << m_vdfMiner->GetBlocksFound() << ",";
        oss << "\"blocks_accepted\":" << m_acceptedSession.load();
        oss << "}";
        return oss.str();
    }

    // RandomX miner (DIL)
    if (!m_miner) {
        throw std::runtime_error("Miner not initialized");
    }

    auto stats = m_miner->GetStats();
    std::ostringstream oss;
    oss << "{";
    oss << "\"mining\":" << (m_miner->IsMining() ? "true" : "false") << ",";
    oss << "\"hashrate\":" << m_miner->GetHashRate() << ",";
    oss << "\"threads\":" << m_miner->GetThreadCount() << ",";
    oss << "\"blocks_found\":" << stats.nBlocksFound.load() << ",";
    oss << "\"blocks_accepted\":" << m_acceptedSession.load();
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_StartMining(const std::string& params) {
    // VDF miner (DilV) — start VDF mining
    if (m_vdfMiner) {
        if (m_vdfMiner->IsRunning()) {
            return "true";  // Already mining
        }

        // BUG FIX: Prevent mining during IBD (Initial Block Download)
        if (g_node_context.sync_coordinator &&
            g_node_context.sync_coordinator->IsInitialBlockDownload()) {
            g_node_state.mining_enabled = true;
            throw std::runtime_error("Node is still syncing (Initial Block Download). Mining will start automatically once sync completes.");
        }

        // Check wallet is unlocked (required for MIK signing)
        if (m_wallet && m_wallet->IsCrypted() && m_wallet->IsLocked()) {
            throw std::runtime_error("Wallet is locked. Unlock first with walletpassphrase, then call startmining.");
        }

        // Set miner address and MIK identity from wallet if not already set
        // This handles the case where mining was disabled at startup due to locked wallet
        if (m_wallet) {
            std::vector<uint8_t> pubKeyHash = m_wallet->GetPubKeyHash();
            if (pubKeyHash.size() >= 20) {
                std::array<uint8_t, 20> addr{};
                std::copy(pubKeyHash.begin(), pubKeyHash.begin() + 20, addr.begin());
                m_vdfMiner->SetMinerAddress(addr);
            }
            DFMP::Identity mikId = m_wallet->GetMIKIdentity();
            if (!mikId.IsNull()) {
                std::array<uint8_t, 20> mikArr{};
                std::memcpy(mikArr.data(), mikId.data, 20);
                m_vdfMiner->SetMIKIdentity(mikArr);
            }
        }

        m_vdfMiner->Start();
        g_node_state.mining_enabled = true;
        return "true";
    }

    // RandomX miner (DIL)
    if (!m_miner) {
        throw std::runtime_error("Miner not initialized");
    }
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }
    if (!m_wallet) {
        throw std::runtime_error("Wallet not initialized - need address for coinbase");
    }

    // Prevent mining during IBD (same fix as VDF path above)
    if (g_node_context.sync_coordinator &&
        g_node_context.sync_coordinator->IsInitialBlockDownload()) {
        g_node_state.mining_enabled = true;
        throw std::runtime_error("Node is still syncing (Initial Block Download). Mining will start automatically once sync completes.");
    }

    // BUG #76 FIX: Wait for RandomX FULL mode before starting mining
    // Following XMRig's proven pattern: "dataset ready" before thread creation
    // Mining threads created in LIGHT mode get LIGHT VMs and never upgrade
    if (!randomx_is_mining_mode_ready()) {
        std::cout << "[RPC] Waiting for RandomX FULL mode initialization..." << std::endl;
        auto wait_start = std::chrono::steady_clock::now();
        while (!randomx_is_mining_mode_ready() && g_node_state.running) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            auto elapsed = std::chrono::steady_clock::now() - wait_start;
            auto seconds = std::chrono::duration_cast<std::chrono::seconds>(elapsed).count();

            // Show progress every 5 seconds
            if (seconds % 5 == 0 && seconds > 0) {
                std::cout << "[RPC] Still waiting for FULL mode... " << seconds << "s elapsed" << std::endl;
            }

            // Timeout after 600 seconds (10 minutes)
            if (seconds > 600) {
                throw std::runtime_error("RandomX FULL mode initialization timeout (10min). Try again later.");
            }
        }
        auto wait_time = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - wait_start).count();
        std::cout << "[RPC] RandomX FULL mode ready (" << wait_time << "s)" << std::endl;
    }

    // Check if already mining
    if (m_miner->IsMining()) {
        return "true";  // Already mining
    }

    // Get mining parameters from blockchain
    uint256 hashPrevBlock;
    if (!m_blockchain->ReadBestBlock(hashPrevBlock)) {
        throw std::runtime_error("Failed to read best block hash");
    }

    uint32_t nHeight = m_chainstate->GetHeight() + 1;

    // BUG #8 FIX: Use GetNextWorkRequired() to get proper difficulty instead of hardcoded value
    // The hardcoded 0x1f00ffff was ~42x harder than testnet genesis (0x1f060000)
    CBlockIndex* pindexPrev = m_chainstate->GetTip();
    uint32_t nBits = GetNextWorkRequired(pindexPrev, static_cast<int64_t>(std::time(nullptr)));

    // Get miner address from wallet
    std::vector<CDilithiumAddress> addresses = m_wallet->GetAddresses();
    if (addresses.empty()) {
        throw std::runtime_error("No wallet address available for mining rewards");
    }
    std::vector<uint8_t> minerAddress = addresses[0].GetData();

    // DFMP v2.0: Prepare Mining Identity Key (MIK) data
    CMIKCoinbaseData mikData;

    // Auto-generate MIK if wallet doesn't have one
    if (!m_wallet->HasMIK()) {
        std::cout << "[RPC] Wallet has no MIK - generating one for DFMP v2.0..." << std::endl;
        if (!m_wallet->GenerateMIK()) {
            throw std::runtime_error("Failed to generate Mining Identity Key (MIK)");
        }
        std::cout << "[RPC] Generated MIK identity: " << m_wallet->GetMIKIdentityHex() << std::endl;
    }

    // Get MIK data from wallet
    mikData.hasMIK = true;
    mikData.identity = m_wallet->GetMIKIdentity();

    // Check if MIK is registered on-chain (first-block vs subsequent)
    if (DFMP::g_identityDb && DFMP::g_identityDb->HasMIKPubKey(mikData.identity)) {
        // MIK already registered - use reference format
        mikData.isRegistration = false;
        m_wallet->SetMIKRegistered();  // Ensure wallet knows it's registered
    } else {
        // First block with this MIK - use registration format
        mikData.isRegistration = true;
        if (!m_wallet->GetMIKPubKey(mikData.pubkey)) {
            throw std::runtime_error("Failed to get MIK public key for registration");
        }

        // Guard: RPC CreateBlockTemplate/CreateCoinbaseTransaction does NOT append
        // DNA commitment (0xDD) or attestation data (0xDA) to the coinbase scriptSig.
        // Only the --mine startup path (EnsureMIKRegistered + BuildMiningTemplate)
        // handles the full registration flow. At/above attestation activation height,
        // a registration block without these fields is consensus-invalid.
        if (Dilithion::g_chainParams) {
            int attestHeight = Dilithion::g_chainParams->seedAttestationActivationHeight;
            if (attestHeight != 999999999 && static_cast<int>(nHeight) >= attestHeight) {
                throw std::runtime_error(
                    "Cannot register new MIK via RPC at height " + std::to_string(nHeight) +
                    " (requires DNA collection + seed attestations). "
                    "Please restart with --mine flag to complete registration first.");
            }
        }

        std::cout << "[RPC] MIK not registered - will include full pubkey in coinbase" << std::endl;

        // DFMP v3.0: Registration PoW nonce (required at/above v3 activation height).
        // v4.0.18: RPC handler now delegates to the live CRegistrationManager instead
        // of mining inline. This keeps a single source of truth for registration state
        // (no double-PoW between miner loop and RPC handler) and inherits the manager's
        // race-safe DNA/attestation/PoW sequencing.
        int dfmpV3Height = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->dfmpV3ActivationHeight : 0;
        if (static_cast<int>(nHeight) >= dfmpV3Height) {
            auto* mgr = GetRegistrationManager();
            if (!mgr) {
                throw std::runtime_error("Registration manager not initialized");
            }

            // Poll the manager until it reaches a state that has a valid nonce
            // (READY / SUBMITTED / CONFIRMED). The manager's worker thread does
            // the actual DNA + attestation + PoW work; we just wait.
            using State = CRegistrationManager::State;
            int wait_sec = 0;
            while (g_node_state.running.load()) {
                auto snap = mgr->GetSnapshot();
                if (snap->hasRegNonce && snap->mikPubkey == mikData.pubkey) {
                    mikData.registrationNonce = snap->regNonce;
                    std::cout << "[RPC] Registration PoW ready (nonce from manager snapshot)" << std::endl;
                    break;
                }
                if (snap->state == State::FAILED_FATAL) {
                    throw std::runtime_error("Registration failed: " + snap->lastError);
                }
                if (snap->state == State::LONG_BACKOFF_USER_ACTIONABLE) {
                    throw std::runtime_error("Registration blocked: " + snap->lastError);
                }
                if (wait_sec > 1800) {
                    throw std::runtime_error("Registration PoW timeout (30 min)");
                }
                if (wait_sec % 30 == 0) {
                    auto status = mgr->GetStatusForUI();
                    std::cout << "[RPC] Waiting for registration (" << status.phase
                              << " -- " << status.message << ")" << std::endl;
                }
                std::this_thread::sleep_for(std::chrono::seconds(1));
                wait_sec++;
            }
            if (!g_node_state.running.load()) {
                throw std::runtime_error("Node shutting down during registration");
            }
        }
    }

    // Sign with MIK (commits to prevHash, height, timestamp)
    // Note: We use current time for timestamp - mining may adjust this slightly
    uint32_t nTime = static_cast<uint32_t>(std::time(nullptr));

    // Create block template with MIK data. When the template's coinbase id falls in the
    // reserved range the builder returns no template with that error; sign again and build
    // again, at most 3 extra times, on that error only.
    std::string templateError;
    std::optional<CBlockTemplate> templateOpt;
    for (int signTurn = 0; signTurn < 4; ++signTurn) {
        templateError.clear();
        if (!m_wallet->SignWithMIK(hashPrevBlock, nHeight, nTime, mikData.signature)) {
            throw std::runtime_error("Failed to sign with MIK");
        }
        templateOpt = m_miner->CreateBlockTemplate(
            *m_mempool,
            *m_utxo_set,
            hashPrevBlock,
            nHeight,
            nBits,
            minerAddress,
            mikData,
            templateError
        );
        if (templateOpt.has_value() || templateError != "coinbase id is in the reserved range") break;
    }

    if (!templateOpt.has_value()) {
        throw std::runtime_error("Failed to create block template: " + templateError);
    }

    // Start mining with the template
    if (!m_miner->StartMining(templateOpt.value())) {
        throw std::runtime_error("Failed to start mining");
    }

    // BUG #10 FIX: Set mining_enabled flag so main loop will restart mining after blocks found
    g_node_state.mining_enabled = true;

    return "true";
}

std::string CRPCServer::RPC_StopMining(const std::string& params) {
    // VDF miner (DilV) — stop VDF mining
    if (m_vdfMiner) {
        m_vdfMiner->Stop();
        g_node_state.mining_enabled = false;
        return "true";
    }

    // RandomX miner (DIL)
    if (!m_miner) {
        throw std::runtime_error("Miner not initialized");
    }

    m_miner->StopMining();

    // BUG #10 FIX: Clear mining_enabled flag so main loop won't restart mining
    g_node_state.mining_enabled = false;

    return "true";
}

std::string CRPCServer::RPC_SetMiningThreads(const std::string& params) {
    // VDF miner (DilV) — single-threaded by design, ignore thread count
    if (m_vdfMiner) {
        return "1";  // VDF mining always uses 1 thread
    }

    // RandomX miner (DIL)
    if (!m_miner) {
        throw std::runtime_error("Miner not initialized");
    }

    // Parse threads from params: {"threads": 12} or [12]
    uint32_t threads = 0;
    try {
        // Try object format: {"threads": N}
        size_t pos = params.find("\"threads\"");
        if (pos != std::string::npos) {
            pos = params.find(':', pos);
            if (pos != std::string::npos) {
                threads = static_cast<uint32_t>(std::stoul(params.substr(pos + 1)));
            }
        } else {
            // Try array format: [N]
            size_t start = params.find_first_of("0123456789");
            if (start != std::string::npos) {
                threads = static_cast<uint32_t>(std::stoul(params.substr(start)));
            }
        }
    } catch (...) {
        throw std::runtime_error("Invalid threads parameter");
    }

    if (threads == 0 || threads > std::thread::hardware_concurrency()) {
        throw std::runtime_error("Threads must be between 1 and " + std::to_string(std::thread::hardware_concurrency()));
    }

    if (!m_miner->SetThreadCount(threads)) {
        throw std::runtime_error("Cannot change threads while mining. Stop mining first.");
    }

    std::ostringstream oss;
    oss << "{\"threads\":" << m_miner->GetThreadCount() << "}";
    return oss.str();
}

std::string CRPCServer::RPC_SetMiningAddress(const std::string& params) {
    // Parse the address from params
    // Expected format: ["Dxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"]
    std::string address;

    // Simple JSON array parsing
    size_t start = params.find('"');
    size_t end = params.rfind('"');
    if (start != std::string::npos && end != std::string::npos && end > start) {
        address = params.substr(start + 1, end - start - 1);
    }

    if (address.empty()) {
        throw std::runtime_error("Missing address parameter. Usage: setminingaddress \"Dxxx...\"");
    }

    // Validate address format
    CDilithiumAddress testAddr;
    if (!testAddr.SetString(address)) {
        throw std::runtime_error("Invalid address format: " + address);
    }

    // Set the mining address override
    g_node_state.mining_address_override = address;

    std::cout << "[RPC] Mining address set to: " << LogEscape(address) << std::endl;

    return SetMiningAddressResult(address);
}

std::string CRPCServer::SetMiningAddressResult(const std::string& address) {
    // Client bytes, escaped regardless of the SetString check in the handler
    // (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW, result path).
    return "{\"address\":\"" + EscapeJSON(address) + "\",\"success\":true}";
}

std::string CRPCServer::RPC_GetMiningAddress(const std::string& params) {
    return GetMiningAddressResult(g_node_state.mining_address_override);
}

std::string CRPCServer::GetMiningAddressResult(const std::string& address) {
    std::ostringstream oss;
    oss << "{";
    // Set by setminingaddress (client bytes) or --mining-address: escaped.
    oss << "\"address\":\"" << EscapeJSON(address) << "\",";
    oss << "\"is_set\":" << (address.empty() ? "false" : "true");
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetDFMPInfo(const std::string& params) {
    std::ostringstream oss;
    oss << "{";

    // Get wallet MIK info
    bool hasMIK = m_wallet && m_wallet->HasMIK();
    std::string mikIdentity = hasMIK ? m_wallet->GetMIKIdentityHex() : "";

    oss << "\"has_mik\":" << (hasMIK ? "true" : "false") << ",";
    oss << "\"mik_identity\":\"" << mikIdentity << "\",";

    // Get DFMP status
    int currentHeight = m_chainstate ? static_cast<int>(m_chainstate->GetHeight()) : 0;
    int dfmpActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpActivationHeight : 500;
    int assumeValidHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpAssumeValidHeight : 0;

    oss << "\"current_height\":" << currentHeight << ",";
    oss << "\"dfmp_activation_height\":" << dfmpActivationHeight << ",";
    oss << "\"dfmp_assume_valid_height\":" << assumeValidHeight << ",";
    oss << "\"dfmp_active\":" << (currentHeight >= dfmpActivationHeight ? "true" : "false") << ",";

    // DFMP v3.0 activation
    int dfmpV3ActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpV3ActivationHeight : 0;
    bool isV3Active = currentHeight >= dfmpV3ActivationHeight;

    oss << "\"dfmp_v3_activation_height\":" << dfmpV3ActivationHeight << ",";
    oss << "\"dfmp_v3_active\":" << (isV3Active ? "true" : "false") << ",";

    // DFMP v3.1 activation
    int dfmpV31ActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpV31ActivationHeight : 0;
    bool isV31Active = currentHeight >= dfmpV31ActivationHeight;
    oss << "\"dfmp_v31_activation_height\":" << dfmpV31ActivationHeight << ",";
    oss << "\"dfmp_v31_active\":" << (isV31Active ? "true" : "false") << ",";

    // DFMP v3.2 activation
    int dfmpV32ActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpV32ActivationHeight : 999999999;
    bool isV32Active = currentHeight >= dfmpV32ActivationHeight;
    oss << "\"dfmp_v32_activation_height\":" << dfmpV32ActivationHeight << ",";
    oss << "\"dfmp_v32_active\":" << (isV32Active ? "true" : "false") << ",";

    // DFMP v3.3 activation
    int dfmpV33ActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpV33ActivationHeight : 999999999;
    bool isV33Active = currentHeight >= dfmpV33ActivationHeight;
    oss << "\"dfmp_v33_activation_height\":" << dfmpV33ActivationHeight << ",";
    oss << "\"dfmp_v33_active\":" << (isV33Active ? "true" : "false") << ",";

    // DFMP v3.4 activation
    int dfmpV34ActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpV34ActivationHeight : 999999999;
    bool isV34Active = currentHeight >= dfmpV34ActivationHeight;
    oss << "\"dfmp_v34_activation_height\":" << dfmpV34ActivationHeight << ",";
    oss << "\"dfmp_v34_active\":" << (isV34Active ? "true" : "false") << ",";

    // Current active DFMP version
    const char* activeVersion = isV34Active ? "v3.4" : (isV33Active ? "v3.3" : (isV32Active ? "v3.2" : (isV31Active ? "v3.1" : (isV3Active ? "v3.0" : "v2.0"))));
    oss << "\"dfmp_version\":\"" << activeVersion << "\",";

    // Get penalty info for this identity
    int firstSeen = -1;
    int heat = 0;
    int payoutHeat = 0;
    int lastMined = -1;
    bool isRegistered = false;

    if (hasMIK) {
        DFMP::Identity identity = m_wallet->GetMIKIdentity();

        if (DFMP::g_identityDb) {
            firstSeen = DFMP::g_identityDb->GetFirstSeen(identity);
            isRegistered = DFMP::g_identityDb->HasMIKPubKey(identity);
            lastMined = DFMP::g_identityDb->GetLastMined(identity);
        }

        if (DFMP::g_heatTracker) {
            heat = DFMP::g_heatTracker->GetHeat(identity);
        }
    }

    // DFMP v3.0: Get payout address heat from wallet's payout address
    if (DFMP::g_payoutHeatTracker && m_wallet) {
        std::vector<uint8_t> pubKeyHash = m_wallet->GetPubKeyHash();
        if (!pubKeyHash.empty()) {
            std::vector<uint8_t> payoutScript = WalletCrypto::CreateScriptPubKey(pubKeyHash);
            DFMP::Identity payoutId = DFMP::DeriveIdentityFromScript(payoutScript);
            payoutHeat = DFMP::g_payoutHeatTracker->GetHeat(payoutId);
        }
    }

    // Phase 3b: Compute cluster heat
    int clusterHeat = heat;
    if (hasMIK && heat > 0 && g_node_context.dna_registry && DFMP::g_heatTracker) {
        DFMP::Identity clusterMik = m_wallet->GetMIKIdentity();
        std::array<uint8_t, 20> mikArr;
        std::memcpy(mikArr.data(), clusterMik.data, 20);
        auto myDna = g_node_context.dna_registry->get_identity_by_mik(mikArr);
        if (myDna) {
            auto similar = g_node_context.dna_registry->find_similar(*myDna);
            int summedHeat = heat;
            for (const auto& [dna, score] : similar) {
                DFMP::Identity memberMik;
                std::memcpy(memberMik.data, dna.mik_identity.data(), 20);
                if (memberMik == clusterMik) continue;
                summedHeat += DFMP::g_heatTracker->GetHeat(memberMik);
            }
            int cap = heat * DFMP::MAX_CLUSTER_HEAT_MULTIPLIER;
            clusterHeat = std::min(summedHeat, cap);
        }
    }

    oss << "\"is_registered\":" << (isRegistered ? "true" : "false") << ",";
    oss << "\"first_seen\":" << firstSeen << ",";
    oss << "\"heat\":" << heat << ",";
    oss << "\"cluster_heat\":" << clusterHeat << ",";
    oss << "\"shared_heat_active\":" << (clusterHeat != heat ? "true" : "false") << ",";
    oss << "\"payout_heat\":" << payoutHeat << ",";
    oss << "\"last_mined\":" << lastMined << ",";

    // Dormancy info (v3.0)
    bool isDormant = false;
    int dormancyBlocks = 0;
    if (lastMined >= 0) {
        dormancyBlocks = currentHeight - lastMined;
        isDormant = dormancyBlocks > DFMP::DORMANCY_THRESHOLD;
    }
    oss << "\"dormant\":" << (isDormant ? "true" : "false") << ",";
    oss << "\"dormancy_blocks\":" << dormancyBlocks << ",";

    // Report active version's parameters
    int activeMaturityBlocks = isV33Active ? DFMP::MATURITY_BLOCKS_V33 :
        (isV32Active ? DFMP::MATURITY_BLOCKS_V32 :
        (isV31Active ? DFMP::MATURITY_BLOCKS_V31 : DFMP::MATURITY_BLOCKS));
    int activeFreeTier = isV33Active ? DFMP::FREE_TIER_THRESHOLD_V33 :
        (isV32Active ? DFMP::FREE_TIER_THRESHOLD_V32 :
        (isV31Active ? DFMP::FREE_TIER_THRESHOLD_V31 : DFMP::FREE_TIER_THRESHOLD));
    oss << "\"maturity_blocks\":" << activeMaturityBlocks << ",";
    oss << "\"free_tier_threshold\":" << activeFreeTier << ",";

    // If v3.4 is active, report verification-aware free tier
    if (isV34Active) {
        oss << "\"verified_free_tier\":" << DFMP::FREE_TIER_THRESHOLD_V34_VERIFIED << ",";
        oss << "\"unverified_free_tier\":" << DFMP::FREE_TIER_THRESHOLD_V34_UNVERIFIED << ",";
    }

    oss << "\"registration_pow_bits\":" << (Dilithion::g_chainParams ? Dilithion::g_chainParams->registrationPowBits : DFMP::REGISTRATION_POW_BITS) << ",";

    // Calculate penalty using actual DFMP functions (version-aware)
    int effectiveFirstSeen = firstSeen;
    if (isV3Active && isDormant && firstSeen >= 0) {
        effectiveFirstSeen = currentHeight - DFMP::DORMANCY_DECAY_BLOCKS;
    }

    // Determine verification status for v3.4 penalty calculation
    bool minerIsVerified = false;
    auto minerVerStatus = digital_dna::verification::VerificationStatus::UNVERIFIED;
    bool hasVerStatus = false;
    if (isV34Active && hasMIK) {
        extern NodeContext g_node_context;
        if (g_node_context.dna_registry) {
            DFMP::Identity identity = m_wallet->GetMIKIdentity();
            std::array<uint8_t, 20> mikArr;
            std::memcpy(mikArr.data(), identity.data, 20);
            minerVerStatus = g_node_context.dna_registry->get_verification_status(mikArr);
            minerIsVerified = (minerVerStatus == digital_dna::verification::VerificationStatus::VERIFIED);
            hasVerStatus = true;
        }
    }

    double maturityPenalty, heatPenalty, payoutHeatPenalty;
    if (isV34Active) {
        maturityPenalty = DFMP::GetPendingPenalty_V34(currentHeight, effectiveFirstSeen);
        heatPenalty = DFMP::GetHeatMultiplier_V34(heat, minerIsVerified);
        payoutHeatPenalty = DFMP::GetHeatMultiplier_V34(payoutHeat, minerIsVerified);
    } else if (isV33Active) {
        maturityPenalty = DFMP::GetPendingPenalty_V33(currentHeight, effectiveFirstSeen);
        heatPenalty = DFMP::GetHeatMultiplier_V33(heat);
        payoutHeatPenalty = DFMP::GetHeatMultiplier_V33(payoutHeat);
    } else if (isV32Active) {
        maturityPenalty = DFMP::GetPendingPenalty_V32(currentHeight, effectiveFirstSeen);
        heatPenalty = DFMP::GetHeatMultiplier_V32(heat);
        payoutHeatPenalty = DFMP::GetHeatMultiplier_V32(payoutHeat);
    } else if (isV31Active) {
        maturityPenalty = DFMP::GetPendingPenalty_V31(currentHeight, effectiveFirstSeen);
        heatPenalty = DFMP::GetHeatMultiplier_V31(heat);
        payoutHeatPenalty = DFMP::GetHeatMultiplier_V31(payoutHeat);
    } else if (isV3Active) {
        maturityPenalty = DFMP::GetPendingPenalty(currentHeight, effectiveFirstSeen);
        heatPenalty = DFMP::GetHeatMultiplier(heat);
        payoutHeatPenalty = DFMP::GetHeatMultiplier(payoutHeat);
    } else {
        maturityPenalty = DFMP::GetPendingPenalty(currentHeight, effectiveFirstSeen);
        heatPenalty = DFMP::GetHeatPenalty_V2(heat);
        payoutHeatPenalty = 1.0;
    }
    double effectiveHeatPenalty = std::max(heatPenalty, payoutHeatPenalty);
    double totalPenalty = maturityPenalty * effectiveHeatPenalty;

    oss << std::fixed << std::setprecision(2);
    oss << "\"maturity_penalty\":" << maturityPenalty << ",";
    oss << "\"heat_penalty\":" << heatPenalty << ",";
    oss << "\"payout_heat_penalty\":" << payoutHeatPenalty << ",";
    oss << "\"effective_heat_penalty\":" << effectiveHeatPenalty << ",";
    oss << "\"total_penalty\":" << totalPenalty;

    // Add verification status if v3.4 active and DNA registry available
    if (isV34Active && hasVerStatus) {
        oss << ",\"verification_status\":" << static_cast<int>(minerVerStatus);
        oss << ",\"verification_status_name\":\"" << digital_dna::verification::VerificationStatusName(minerVerStatus) << "\"";
        oss << ",\"is_verified\":" << (minerIsVerified ? "true" : "false");
    }

    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetMIKDistribution(const std::string& params) {
    // Get all MIK identities and their block counts from heat tracker
    if (!DFMP::g_heatTracker) {
        throw std::runtime_error("Heat tracker not initialized");
    }

    std::map<DFMP::Identity, int> heatData = DFMP::g_heatTracker->GetAllHeat();

    std::ostringstream oss;
    oss << "{";
    oss << "\"window_size\":" << DFMP::g_heatTracker->GetWindowSize() << ",";
    oss << "\"unique_miners\":" << heatData.size() << ",";
    oss << "\"distribution\":[";

    bool first = true;
    for (const auto& [identity, blockCount] : heatData) {
        if (!first) oss << ",";
        first = false;
        oss << "{\"mik\":\"" << identity.GetHex() << "\",\"blocks\":" << blockCount << "}";
    }

    oss << "]}";
    return oss.str();
}

std::string CRPCServer::RPC_GetFullMIKDistribution(const std::string& params) {
    // Scan all blocks and extract MIK identities from coinbase transactions
    if (!m_blockchain || !m_chainstate) {
        throw std::runtime_error("Blockchain not initialized");
    }

    int currentHeight = static_cast<int>(m_chainstate->GetHeight());

    // v4.1: optional `maxHeight` parameter caps the scan. Used by the
    // two-pass build procedure to capture the canonical lifetime miner
    // count at h=44232 for embedding in chainparams. Backward-compatible:
    // no params (or invalid params) → scan to current tip = legacy behavior.
    int maxHeight = currentHeight;
    if (!params.empty()) {
        try {
            nlohmann::json p = nlohmann::json::parse(params);
            if (p.is_object() && p.contains("maxHeight")) {
                int requested = p.at("maxHeight").get<int>();
                if (requested > 0 && requested <= currentHeight) {
                    maxHeight = requested;
                }
            }
        } catch (...) {
            // Fall back to current tip on any parse error
        }
    }

    std::map<std::string, int> mikBlockCounts;  // MIK identity hex -> block count
    std::map<std::string, std::set<std::string>> mikAddresses;  // MIK hex -> set of payout addresses
    int blocksWithMIK = 0;
    int blocksWithoutMIK = 0;

    CBlockValidator validator;

    for (int height = 1; height <= maxHeight; height++) {
        // Get block hash for this height using chainstate
        std::vector<uint256> hashes = m_chainstate->GetBlocksAtHeight(height);
        if (hashes.empty()) continue;

        uint256 blockHash = hashes[0];  // Use first (canonical) block at this height

        // Read the block
        CBlock block;
        if (!m_blockchain->ReadBlock(blockHash, block)) {
            continue;
        }

        // Deserialize transactions
        std::vector<CTransactionRef> transactions;
        std::string deserializeError;
        if (!validator.DeserializeBlockTransactions(block, transactions, deserializeError)) {
            continue;
        }

        if (transactions.empty()) continue;

        // Get coinbase transaction (first tx)
        const auto& coinbaseTx = transactions[0];
        if (coinbaseTx->vin.empty()) continue;

        // Parse MIK from coinbase scriptSig
        const std::vector<uint8_t>& scriptSig = coinbaseTx->vin[0].scriptSig;
        DFMP::CMIKScriptData mikData;

        if (DFMP::ParseMIKFromScriptSig(scriptSig, mikData)) {
            std::string mikHex = mikData.identity.GetHex();
            mikBlockCounts[mikHex]++;
            blocksWithMIK++;

            // Extract miner payout address from coinbase vout[0]
            if (!coinbaseTx->vout.empty()) {
                std::string minerAddr = DecodeScriptPubKeyToAddress(coinbaseTx->vout[0].scriptPubKey);
                if (!minerAddr.empty()) {
                    mikAddresses[mikHex].insert(minerAddr);
                }
            }
        } else {
            blocksWithoutMIK++;
        }
    }

    // Sort by block count (descending)
    std::vector<std::pair<std::string, int>> sorted(mikBlockCounts.begin(), mikBlockCounts.end());
    std::sort(sorted.begin(), sorted.end(),
        [](const auto& a, const auto& b) { return a.second > b.second; });

    std::ostringstream oss;
    oss << "{";
    oss << "\"total_blocks\":" << currentHeight << ",";
    // v4.1: additive field — scan depth used for this query. Equal to
    // total_blocks when no maxHeight param was provided. Cursor F5 fix:
    // backward-compatible with existing callers (additive, semantics of
    // total_blocks unchanged).
    oss << "\"scanned_through_height\":" << maxHeight << ",";
    oss << "\"blocks_with_mik\":" << blocksWithMIK << ",";
    oss << "\"blocks_without_mik\":" << blocksWithoutMIK << ",";
    oss << "\"unique_miners\":" << mikBlockCounts.size() << ",";
    oss << "\"distribution\":[";

    bool first = true;
    for (const auto& [mikHex, blockCount] : sorted) {
        if (!first) oss << ",";
        first = false;
        // v4.1: use scanned scope (maxHeight) for percentage when bounded
        double percentage = (maxHeight > 0) ? (blockCount * 100.0 / maxHeight) : 0;
        oss << "{\"mik\":\"" << mikHex << "\",\"blocks\":" << blockCount
            << ",\"percent\":" << std::fixed << std::setprecision(2) << percentage;

        // Include payout addresses for this MIK
        auto it = mikAddresses.find(mikHex);
        if (it != mikAddresses.end()) {
            oss << ",\"addresses\":[";
            bool firstAddr = true;
            for (const auto& addr : it->second) {
                if (!firstAddr) oss << ",";
                firstAddr = false;
                oss << "\"" << addr << "\"";
            }
            oss << "]";
        }

        oss << "}";
    }

    oss << "]}";
    return oss.str();
}

std::string CRPCServer::RPC_GetNetworkInfo(const std::string& params) {
    std::ostringstream oss;
    oss << "{";
    oss << "\"version\":\"" << GetVersionString() << "\",";
    oss << "\"subversion\":\"/Dilithion:" << GetVersionString() << "/\",";
    oss << "\"protocolversion\":1";
    oss << "}";
    return oss.str();
}

// RPC-server health. dropped_accepts is the number of connections
// closed at accept() because the pending queue was at MAX_PENDING_RPC_CLIENTS;
// a non-zero, rising value means the RPC port is being flooded (or the
// worker pool is starved).
std::string CRPCServer::RPC_GetRPCInfo(const std::string& params) {
    (void)params;
    size_t pending = 0;
    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        pending = m_clientQueue.size();
    }
    std::ostringstream oss;
    oss << "{"
        << "\"worker_threads\":" << m_threadPoolSize << ","
        << "\"pending_clients\":" << pending << ","
        << "\"max_pending_clients\":" << MAX_PENDING_RPC_CLIENTS << ","
        << "\"dropped_accepts\":" << m_droppedAccepts.load()
        << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetPeerInfo(const std::string& params) {
    // Return detailed information about connected peers
    // Following Bitcoin Core's getpeerinfo format for compatibility

    // Check if peer manager is available
    extern NodeContext g_node_context;
    if (!g_node_context.peer_manager) {
        return "[]";  // Return empty array if peer manager not initialized
    }

    // Get all connected peers
    auto peers = g_node_context.peer_manager->GetConnectedPeers();

    const char* manager_class = "legacy";

    std::ostringstream oss;
    oss << "[";

    bool first = true;
    for (const auto& peer : peers) {
        if (!first) {
            oss << ",";
        }
        first = false;

        oss << "{";
        oss << "\"id\":" << peer->id << ",";
        oss << "\"addr\":\"" << EscapeJSON(peer->addr.ToString()) << "\",";

        // Pull CNode fields for inbound/bytes (CNode is the source of truth)
        bool is_inbound = false;
        uint64_t bytes_sent = 0;
        uint64_t bytes_recv = 0;
        // SSOT fix (2026-06-01): lastsend/lastrecv must come from the live CNode,
        // not the deprecated CPeer::last_send/last_recv fields. CPeer::last_recv
        // (and last_send) have NO write site anywhere in the tree — they are
        // constructed to 0 and never updated — so getpeerinfo always reported
        // lastrecv:0 / lastsend:0 even for actively-communicating peers (the same
        // dead-field class that caused the eviction-blind-scoring bug). CNode
        // nLastRecv is updated in ReceiveMsgBytes and nLastSend in the send path
        // (connman.cpp:1547). Report those instead; fall back to 0 if no live node.
        int64_t last_send = 0;
        int64_t last_recv = 0;
        if (g_node_context.connman) {
            auto pnode = g_node_context.connman->GetNode(peer->id);
            if (pnode) {
                is_inbound = pnode->fInbound;
                bytes_sent = pnode->nSendBytes.load();
                bytes_recv = pnode->nRecvBytes.load();
                last_send = pnode->nLastSend.load();
                last_recv = pnode->nLastRecv.load();
            }
        }

        oss << "\"inbound\":" << (is_inbound ? "true" : "false") << ",";
        oss << "\"bytes_sent\":" << bytes_sent << ",";
        oss << "\"bytes_recv\":" << bytes_recv << ",";
        oss << "\"conntime\":" << peer->connect_time << ",";
        oss << "\"lastsend\":" << last_send << ",";
        oss << "\"lastrecv\":" << last_recv << ",";
        oss << "\"version\":" << peer->version << ",";
        // user_agent comes from remote peers and can contain arbitrary bytes,
        // including unescaped quotes that would break JSON. Always escape.
        oss << "\"subver\":\"" << EscapeJSON(peer->user_agent) << "\",";
        oss << "\"startingheight\":" << peer->start_height << ",";
        oss << "\"relaytxes\":" << (peer->relay ? "true" : "false") << ",";
        // Phase 2 port: misbehavior score moved into CPeerScorer; query via
        // the manager's accessor.
        oss << "\"misbehavior\":" << g_node_context.peer_manager->GetMisbehaviorScore(peer->id) << ",";
        // Phase 9 PR9.3: additive field preserved for monitoring compatibility.
        oss << "\"manager_class\":\"" << manager_class << "\"";
        oss << "}";
    }

    oss << "]";
    return oss.str();
}

std::string CRPCServer::RPC_GetConnectionCount(const std::string& params) {
    // Return the number of connections to other nodes
    // Following Bitcoin Core's getconnectioncount format

    // Check if peer manager is available
    extern NodeContext g_node_context;
    if (!g_node_context.peer_manager) {
        return "0";  // Return 0 if peer manager not initialized
    }

    size_t count = g_node_context.peer_manager->GetConnectionCount();
    return std::to_string(count);
}

// ============================================================================
// Phase 9 PR9.3: --usenewpeerman burn-in telemetry RPCs
// ============================================================================
//
// Schemas locked in the port's Phase 9 implementation plan v0.1.2, §PR9.3.
// Read-only views of existing CHeadersManager + CBlockFetcher + CConnman
// state — no new tracking infrastructure, no new locking surface.
//
// Permission tier: readBlockchain (same as getpeerinfo / getblockchaininfo).
// ============================================================================

std::string CRPCServer::RPC_GetSyncStatus(const std::string& params) {
    extern NodeContext g_node_context;
    if (!g_node_context.headers_manager) {
        return "{\"error\":\"headers_manager not initialized\"}";
    }

    // Phase 10 PR10.2: switched from three independent getter calls to
    // CHeadersManager::GetSyncSnapshot() — single cs_headers acquisition
    // returning all three values atomically. Eliminates the Phase 9
    // PR9.6-RT-MEDIUM-2 (a) multi-lock tip-skew race window where a
    // header arriving between GetSyncProgress / GetBestHeight /
    // GetBestHeaderHash calls left height + hash referring to different
    // blocks. The snapshot is internally consistent by construction.
    auto snap = g_node_context.headers_manager->GetSyncSnapshot();

    const char* manager_class = "legacy";

    std::ostringstream oss;
    oss << "{";
    oss << "\"headers_progress\":" << snap.progress << ",";
    oss << "\"best_header_height\":" << snap.best_height << ",";
    oss << "\"best_header_hash\":\"" << snap.best_hash.GetHex() << "\",";
    oss << "\"manager_class\":\"" << manager_class << "\"";
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_GetBlockDownloadStats(const std::string& params) {
    extern NodeContext g_node_context;
    if (!g_node_context.block_fetcher) {
        return "{\"error\":\"block_fetcher not initialized\"}";
    }

    const char* manager_class = "legacy";

    size_t total_in_flight = g_node_context.block_fetcher->GetInFlightCount();
    size_t total_pending = g_node_context.block_fetcher->GetPendingCount();

    // Phase 10 PR10.2: switched from "GetConnectedPeers + per-peer
    // GetPeerBlocksInFlight" to CPeerManager::GetBlockDownloadSnapshot()
    // — single cs_peers acquisition with nested block_tracker reads.
    // Eliminates Phase 9 PR9.6-RT-MEDIUM-2 (b) peer-disconnect-during-
    // iteration race. Lock-ordering audit (PR10.2 2026-05-01) confirmed
    // cs_peers → block_tracker is the established Dilithion order;
    // joint snapshot follows it. No deadlock potential.
    std::ostringstream oss;
    oss << "{";
    oss << "\"total_blocks_in_flight\":" << total_in_flight << ",";
    oss << "\"total_blocks_pending\":" << total_pending << ",";
    oss << "\"peers\":[";

    if (g_node_context.peer_manager) {
        auto snapshot = g_node_context.peer_manager->GetBlockDownloadSnapshot();
        bool first = true;
        for (const auto& entry : snapshot) {
            if (!first) oss << ",";
            first = false;
            oss << "{";
            oss << "\"peer_id\":" << entry.peer_id << ",";
            oss << "\"blocks_in_flight\":" << entry.blocks_in_flight << ",";
            oss << "\"manager_class\":\"" << manager_class << "\"";
            oss << "}";
        }
    }
    oss << "],";

    // Stalled blocks via existing GetStalledBlocks(60s) — non-mutating read.
    // (PR9.6-RT-MEDIUM-3 correction: an earlier draft of this comment claimed
    // CheckTimeouts mutates internal state. It does not — block_tracker.h:267
    // declares CheckTimeouts() const; it iterates m_heights and returns
    // entries past the timeout without modifying any state.)
    oss << "\"stalled_blocks\":[";
    {
        auto stalled = g_node_context.block_fetcher->GetStalledBlocks(std::chrono::seconds(60));
        bool first = true;
        for (const auto& [height, peer_id] : stalled) {
            if (!first) oss << ",";
            first = false;
            oss << "{\"height\":" << height << ",\"peer_id\":" << peer_id << "}";
        }
    }
    oss << "]";
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_Help(const std::string& params) {
    std::ostringstream oss;
    oss << "{\"commands\":[";

    // Wallet information
    oss << "\"getnewaddress - Get a new receiving address\",";
    oss << "\"getbalance - Get wallet balance (available, unconfirmed, immature)\",";
    oss << "\"getaddresses - List all wallet addresses\",";
    oss << "\"listunspent - List unspent transaction outputs\",";
    oss << "\"rescanwallet - Rescan blockchain for wallet transactions\",";
    oss << "\"clearwallettxs - Clear all wallet transaction history (for chain resets)\",";

    // Transaction creation
    oss << "\"sendtoaddress - Send coins to an address\",";
    oss << "\"consolidateutxos - Combine many small coins into one (max_inputs, at most " << MaxConsolidateInputs() << " per transaction)\",";
    oss << "\"signrawtransaction - Sign inputs for a raw transaction\",";
    oss << "\"sendrawtransaction - Broadcast a raw transaction to the network\",";
    oss << "\"testmempoolaccept - Run mempool admission checks against raw txs without broadcasting\",";

    // Transaction query
    oss << "\"gettransaction - Get transaction details by txid\",";
    oss << "\"listtransactions - List wallet transactions\",";
    oss << "\"getmempoolinfo - Get mempool statistics\",";

    // Blockchain query
    oss << "\"getblockchaininfo - Get blockchain information\",";
    oss << "\"getblock - Get block by hash\",";
    oss << "\"getblockhash - Get block hash by height\",";
    oss << "\"gettxout - Get UTXO information\",";
    oss << "\"getindexinfo - Get sync state of all enabled indexes (txindex, ...)\",";
    oss << "\"savemempool - Save mempool.dat to disk on demand (returns {filename: <path>})\",";
    oss << "\"checkchain - Verify your chain matches official checkpoints (detect forks)\",";
    oss << "\"checkblockdb - Check for missing blocks in database (diagnostic)\",";
    oss << "\"repairblocks - Repair blocks stored under wrong hashes (Bug #243 fix)\",";
    oss << "\"invalidateblock - Disconnect chain to given height or block hash\",";
    oss << "\"reconsiderblock - Clear fork detection state for re-sync\",";

    // Wallet encryption
    oss << "\"encryptwallet - Encrypt wallet with passphrase\",";
    oss << "\"walletpassphrase - Unlock wallet for a timeout period\",";
    oss << "\"walletlock - Lock encrypted wallet\",";
    oss << "\"walletpassphrasechange - Change wallet passphrase\",";

    // Mining
    oss << "\"getmininginfo - Get mining status and hashrate\",";
    oss << "\"startmining - Start mining (not fully implemented)\",";
    oss << "\"stopmining - Stop mining\",";
    oss << "\"getdfmpinfo - Get DFMP status, MIK identity, and penalty info\",";

    // Network and general
    oss << "\"getnetworkinfo - Get network information\",";
    oss << "\"getrpcinfo - RPC server health: worker threads, pending/queued clients, dropped accepts\",";
    oss << "\"getpeerinfo - Get detailed information about connected peers\",";
    oss << "\"getconnectioncount - Get number of connections to other nodes\",";
    oss << "\"addnode - Add or remove a peer connection\",";

    // Ban management
    oss << "\"setban - Add or remove an IP from the ban list\",";
    oss << "\"listbanned - List all banned IPs\",";
    oss << "\"clearbanned - Clear all banned IPs\",";

    // HTLC and atomic swap commands
    oss << "\"generatepreimage - Generate a random preimage and its SHA3-256 hash\",";
    oss << "\"createhtlc - Create and broadcast an HTLC transaction\",";
    oss << "\"claimhtlc - Claim an HTLC by revealing the preimage\",";
    oss << "\"refundhtlc - Refund an expired HTLC\",";
    oss << "\"decodehtlc - Decode an HTLC output from the UTXO set\",";
    oss << "\"initiateswap - Start a cross-chain atomic swap (generates preimage + HTLC)\",";
    oss << "\"acceptswap - Accept a swap by creating a matching HTLC on our chain\",";
    oss << "\"listswaps - List all known atomic swaps and their states\",";

    // T1.B: small RPCs cluster (Bitcoin Core port v28.0)
    oss << "\"waitfornewblock - Block until a new tip is connected (timeout_ms default 30000, max 300000)\",";
    oss << "\"waitforblock - Block until tip equals supplied hash (timeout_ms default 30000)\",";
    oss << "\"waitforblockheight - Block until tip reaches supplied height (timeout_ms default 30000)\",";
    oss << "\"gettxoutproof - Return a partial-merkle-tree proof witnessing inclusion of given txids\",";
    oss << "\"verifytxoutproof - Decode a partial-merkle-tree proof and return the witnessed txids\",";

    oss << "\"help - This help message\",";
    oss << "\"stop - Stop the Dilithion node\"";

    oss << "]}";
    return oss.str();
}

std::string CRPCServer::RPC_Stop(const std::string& params) {
    // PS-005: Secure RPC Stop - Require explicit confirmation to prevent unauthorized shutdown
    // Expected params: {"confirm": true}

    // Parse confirmation parameter
    bool confirmed = false;
    if (params.find("\"confirm\"") != std::string::npos &&
        params.find("true") != std::string::npos) {
        confirmed = true;
    }

    if (!confirmed) {
        // Plain text: the error envelope escapes it. The quotes used to be
        // hand-escaped JSON, which the envelope would now escape a second time
        // (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW).
        throw std::runtime_error(
            "Server shutdown requires explicit confirmation. "
            "Call with {\"confirm\": true} to confirm shutdown. "
            "This prevents accidental or unauthorized server termination."
        );
    }

    // ========================================================================
    // J1 FIX: `stop` must stop the NODE, not just the RPC listener.
    // ========================================================================
    // This used to call CRPCServer::Stop() and nothing else. CRPCServer::Stop()
    // tears down the RPC listening socket, the worker pool and the WebSocket
    // server -- and that is ALL it does. It never touches g_node_state.running,
    // which is the flag both node binaries' main loops spin on and the only
    // thing that starts the shutdown sequence at the bottom of main().
    //
    // Stopping only the RPC server leaves the main loop running, so `stop`
    // must also clear g_node_state.running to begin the shutdown sequence.
    //
    // That matters beyond a stuck test: the deploy procedure for the seed nodes
    // is a rolling restart, one node at a time. Every such restart has been
    // resolved either by a long wait or by an ungraceful kill of a process in
    // the middle of chainstate writes.
    //
    // The fix is to do what `forcerebuild` a few hundred lines up already does
    // correctly, and what Bitcoin Core's StartShutdown() does: flip the node's
    // run flag and let main()'s own shutdown sequence run. Deliberately we do
    // NOT call Stop() here any more --
    //   * the shutdown sequence in main() calls rpc_server.Stop() itself, in the
    //     right order (before CConnman's threads and the CNode free -- an RPC
    //     handler holds raw CNode* -- and before DumpMempool), and
    //   * calling it from here joined the RPC worker pool from a detached
    //     thread while a worker was still returning this very response.
    // Leaving the listener up for the ~1s until the main loop notices is both
    // harmless and strictly more debuggable: the operator can still poll
    // getblockchaininfo and watch the node wind down.
    //
    // The 100ms delay is only so this response reaches the client before the
    // shutdown sequence closes the socket out from under it.
    std::thread([]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        g_node_state.running = false;
    }).detach();

    return "\"Dilithion server stopping (confirmed)\"";
}
// Missing RPC methods for functional test support
// These implementations will be added to server.cpp

// ============================================================================
// BLOCKCHAIN QUERY METHODS
// ============================================================================

std::string CRPCServer::RPC_GetBlockCount(const std::string& params) {
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    int height = m_chainstate->GetHeight();
    return std::to_string(height);
}

std::string CRPCServer::RPC_GetBestBlockHash(const std::string& params) {
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }

    uint256 hashBestBlock;
    if (!m_blockchain->ReadBestBlock(hashBestBlock)) {
        throw std::runtime_error("Failed to read best block");
    }

    return "\"" + hashBestBlock.GetHex() + "\"";
}

// Bitcoin Core port: src/rpc/blockchain.cpp::getindexinfo (v28.0).
//
// Returns a JSON object keyed by index name. Each enabled index reports
// its sync state via {synced, best_block_height}. Indexes that are not
// enabled at runtime are omitted entirely -- a stock node started without
// any index flags returns "{}".
//
// Currently Dilithion exposes only the txindex (PR #32 + PR #33). Future
// ports (BIP 157/158 block filter index, coinstatsindex) will register
// here with the same schema. The "first" comma-handling pattern is a
// no-op while there is only one index, but is retained for forward
// compatibility -- when the second index lands, no structural change to
// the loop body is needed.
//
// best_block_height = -1 is a valid response value when the txindex has
// been enabled but has not yet written its first row (the cold-start
// window after `-txindex=1 -reindex` startup, before SyncLoop begins
// emitting rows). Consumers should treat -1 as "no progress yet" rather
// than as a sync error.
//
// Race-safety (v4.6.0 lane A, A2 -- re-measured; the previous note cited
// callback lambdas in dilithion-node.cpp that moved into the index long ago).
// RPC handlers read g_tx_index / g_coin_stats_index WITHOUT cs_main, so the
// index release (ReleaseNodeIndexes: detach under cs_main, destroy outside
// it) does NOT exclude them by locking -- that lock excludes the chain
// callbacks. RPC readers are excluded by ORDERING, on every release path in
// both mains:
//   * normal shutdown: rpc_server.Stop() (joins the workers and the
//     WebSocket thread) runs before ReleaseNodeIndexes();
//   * early exits / exceptions: `rpc_server` is a try-scope local declared
//     AFTER the NodeIndexTeardownGuard, so it is destroyed (Stop + joins)
//     first; the catch handlers run after that scope has unwound; the
//     startup refusals and dilv's early releases run before the server
//     exists.
// The Stop() re-entrancy residual that used to be named here is CLOSED
// (v4.6.0 lane E, item E5): SignalHandler no longer calls rpc_server->Stop()
// at all (both mains: it only clears the run flag), and CRPCServer::Stop() is
// idempotent WITH WAIT -- a second caller
// blocks on m_lifecycleMutex until the first caller's joins are done. So on
// every path, the Stop() that precedes the release has joined every worker.
// The atomic loads (IsSynced, LastIndexedHeight) are inherently
// race-free.
std::string CRPCServer::RPC_GetIndexInfo(const std::string& params) {
    (void)params;   // takes no arguments

    std::ostringstream oss;
    oss << "{";

    // tx-index-pnext-race fold r3 (port review R3-2): a startup wipe consumes
    // the durable corruption marker, so the wipe itself must be visible here.
    // Fold r4 (MEDIUM-3 r4): the reason goes through the shared EscapeJSON
    // (it carries the marker's stored text) -- no local escaper.
    // Panel pack 2 finding 4: `wiped_this_start` / `wipe_reason` mean exactly
    // "this process"; `last_wipe_reason` / `last_wipe_time` (unix seconds, 0 =
    // none recorded) are the DURABLE record of the most recent wipe, written
    // in the wipe's own batch, so a rebuild interrupted by a crash or restart
    // still shows on the next start. Kept until a later wipe supersedes it.
    // Panel pack 1: `sync_stopped_reason` / `sync_stopped_time` (0 = none) are
    // the DURABLE record of a sync that stopped short of the tip without
    // declaring the index corrupt (a bail on inconsistent chain links, an
    // unreadable block, a failed write, a thread that could not be spawned);
    // cleared when a later sync reaches the tip.

    bool first = true;
    if (g_tx_index) {
        if (!first) oss << ",";
        // tx-index-pnext-race fold r1 (port review D-4): `corrupted` for txindex
        // too -- the BaseIndex port routes five new failure paths into its sticky
        // flag, and S-2/Q-6 rest on the operator being able to see it.
        oss << "\"txindex\":{"
            << "\"synced\":" << (g_tx_index->IsSynced() ? "true" : "false") << ","
            << "\"best_block_height\":" << g_tx_index->LastIndexedHeight() << ","
            << "\"corrupted\":" << (g_tx_index->IsCorrupted() ? "true" : "false") << ","
            << "\"wiped_this_start\":" << (g_tx_index->WipedThisStart() ? "true" : "false") << ","
            << "\"wipe_reason\":\"" << EscapeJSON(g_tx_index->StartupWipeReason()) << "\","
            << "\"last_wipe_reason\":\"" << EscapeJSON(g_tx_index->LastWipeReason()) << "\","
            << "\"last_wipe_time\":" << g_tx_index->LastWipeTime() << ","
            << "\"sync_stopped_reason\":\"" << EscapeJSON(g_tx_index->SyncStopReason()) << "\","
            << "\"sync_stopped_time\":" << g_tx_index->SyncStopTime()
            << "}";
        first = false;
    }
    // PR-BA-2: register coinstatsindex alongside txindex when enabled.
    // Shape: {synced, best_block_height, corrupted}. The `corrupted` field
    // (M2 fix) exposes the sticky m_corrupted flag so operators / monitoring
    // can detect EraseBlock leveldb-write failures and parent-mismatch
    // bails (H3) without having to scrape logs. A value of `true` means
    // "restart with --reindex" -- the index will not write further rows
    // until WipeIndex clears the flag.
    //
    // Omitted when not enabled at runtime; -1 best_block_height means the
    // index has been opened but no rows written yet (cold-start window).
    if (g_coin_stats_index) {
        if (!first) oss << ",";
        oss << "\"coinstatsindex\":{"
            << "\"synced\":" << (g_coin_stats_index->IsSynced() ? "true" : "false") << ","
            << "\"best_block_height\":" << g_coin_stats_index->LastIndexedHeight() << ","
            << "\"corrupted\":" << (g_coin_stats_index->IsCorrupted() ? "true" : "false") << ","
            << "\"wiped_this_start\":" << (g_coin_stats_index->WipedThisStart() ? "true" : "false") << ","
            << "\"wipe_reason\":\"" << EscapeJSON(g_coin_stats_index->StartupWipeReason()) << "\","
            << "\"last_wipe_reason\":\"" << EscapeJSON(g_coin_stats_index->LastWipeReason()) << "\","
            << "\"last_wipe_time\":" << g_coin_stats_index->LastWipeTime() << ","
            << "\"sync_stopped_reason\":\"" << EscapeJSON(g_coin_stats_index->SyncStopReason()) << "\","
            << "\"sync_stopped_time\":" << g_coin_stats_index->SyncStopTime()
            << "}";
        first = false;
    }

    oss << "}";
    return oss.str();
}

// Bitcoin Core port: src/rpc/mempool.cpp::savemempool (v28.0).
//
// Triggers an immediate mempool.dat write while the node is running.
// Useful for ops scenarios such as: pre-restart drain + verification,
// migrating a mempool snapshot to another datadir, sanity-check that
// the persistence subsystem is healthy without waiting for shutdown.
//
// Returns: {"filename": "<absolute-path>"} on success. Field name
// matches Bitcoin Core v28.0 (and has done since v23.0) so client
// tooling targeting BC's savemempool schema works against Dilithion
// without modification.
//
// Throws: std::runtime_error on failure. Specific reasons:
//   - "Mempool not registered with RPC server" (server init error)
//   - "Data directory not registered with RPC server" (server init error)
//   - "Mempool was not loaded" (operator set -persistmempool=0; BC v28.0
//     wording; PR-MP-FIX Finding #8)
//   - "savemempool failed: <reason>" (DumpMempool failed: disk full,
//     permissions, etc.)
//
// Permission tier: ADMIN_SERVER (PR-MP-FIX Finding #3). Read-only RPC
// users cannot trigger this RPC. Restriction prevents DoS amplification
// on --public-api seed nodes, where any authenticated remote client
// could otherwise spam this RPC and serialize all other RPC traffic on
// m_handlersMutex during the mempool snapshot + disk write.
//
// Concurrency: concurrent calls serialize via the dispatcher's
// m_handlersMutex (taken in ExecuteRPC for every handler dispatch);
// not via the mempool lock as a previous comment incorrectly claimed.
// The mempool lock covers only the snapshot phase inside DumpMempool.
//
// No params. Object-style empty params object expected by JSON-RPC
// dispatcher; we ignore the params content. The path string is encoded
// via std::filesystem::path::u8string() to ensure UTF-8 output for non-
// ASCII paths (Windows paths returned by string() are in the active
// code page, not UTF-8 -- PR-MP-FIX Finding #7). The result is JSON-
// escaped for `\` and `"`; control characters (U+0000-U+001F) are
// assumed not present because the path is operator-controlled (it's
// the configured datadir, not attacker input).
std::string CRPCServer::RPC_SaveMempool(const std::string& params) {
    (void)params;

    if (!m_mempool) {
        throw std::runtime_error("Mempool not registered with RPC server");
    }
    if (m_dataDir.empty()) {
        throw std::runtime_error("Data directory not registered with RPC server");
    }

    // PR-MP-FIX Finding #8: respect the operator's -persistmempool=0 choice.
    // BC v28.0 returns this exact error string when persistence is disabled.
    if (!m_persistMempool) {
        throw std::runtime_error("Mempool was not loaded");
    }

    const auto result = mempool_persist::DumpMempool(
        *m_mempool, std::filesystem::path(m_dataDir));
    if (!result.success) {
        throw std::runtime_error("savemempool failed: " + result.error_message);
    }

    // PR-MP-FIX Finding #7: use u8string() so non-ASCII paths round-trip
    // as UTF-8 (Windows native string() is in the active code page).
    // BC's UniValue layer outputs UTF-8; matching here keeps client
    // tooling that targets BC's schema interoperable.
    const std::filesystem::path final_path(result.final_path);
    const std::string utf8_path = final_path.u8string();

    std::ostringstream oss;
    oss << "{\"filename\":\"";
    // Escape backslashes in Windows paths so the JSON stays valid.
    for (char c : utf8_path) {
        if (c == '\\') oss << "\\\\";
        else if (c == '"') oss << "\\\"";
        else oss << c;
    }
    oss << "\"}";
    return oss.str();
}

// ============================================================================
// T1.B-2: testmempoolaccept (Bitcoin Core v28.0 port)
// ============================================================================
// Run mempool admission validation against one or more raw transactions WITHOUT
// broadcasting/mutating the mempool. Wallet/exchange UX preview path.
// Schema is BC v28.0 byte-for-byte compatible (modulo Dilithion's lack of
// segwit -- wtxid is set equal to txid).
//
// Permissions: READ_BLOCKCHAIN (read-only-equivalent). Rate limit 100/min
// (validation is non-trivial; matches gettransaction tier).
std::string CRPCServer::RPC_TestMempoolAccept(const std::string& params) {
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }
    if (!m_utxo_set) {
        throw std::runtime_error("UTXO set not initialized");
    }
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    // ---- Parse params (object-style: {"rawtxs": ["<hex>", ...], ...}) ----
    // PR-MP-FIX lessons: parse via nlohmann to avoid substring-match
    // ambiguity. Empty params (no rawtxs key) is rejected.
    nlohmann::json req;
    try {
        // Empty params -> require at least an empty object so the parser
        // produces a deterministic error rather than UB.
        const std::string p = params.empty() ? std::string("{}") : params;
        req = nlohmann::json::parse(p);
    } catch (const nlohmann::json::parse_error& e) {
        throw std::runtime_error(std::string("Invalid params (not JSON): ") + e.what());
    }

    if (!req.is_object()) {
        throw std::runtime_error("Params must be a JSON object");
    }

    if (!req.contains("rawtxs")) {
        throw std::runtime_error("Missing rawtxs parameter");
    }
    const auto& rawtxs = req["rawtxs"];
    if (!rawtxs.is_array()) {
        throw std::runtime_error("rawtxs must be an array");
    }

    // BC v28.0 caps the array at 25 to bound work per call; matches the
    // upstream constant `MAX_PACKAGE_COUNT`.
    static constexpr size_t kMaxRawTxs = 25;
    if (rawtxs.empty()) {
        throw std::runtime_error("rawtxs array is empty");
    }
    if (rawtxs.size() > kMaxRawTxs) {
        throw std::runtime_error("rawtxs array too large (max 25)");
    }

    // BC v28.0 also accepts a "maxfeerate" key. We accept it for schema
    // compatibility but ignore it (Dilithion uses one fee policy).
    // Validate type if present so a typo (string vs number) surfaces.
    // L2: reject negative numeric values (BC also rejects negative fee rates).
    if (req.contains("maxfeerate") && !req["maxfeerate"].is_null()) {
        const auto& mfr = req["maxfeerate"];
        if (!mfr.is_number() && !mfr.is_string()) {
            throw std::runtime_error("maxfeerate must be a number or string");
        }
        if (mfr.is_number() && mfr.get<double>() < 0.0) { // amount-guard: not-an-amount: maxfeerate is a fee rate and is ignored; only its sign is checked
            throw std::runtime_error("maxfeerate must be non-negative");
        }
        // Otherwise: deliberately a no-op; documented in handler docstring.
    }

    // ---- Per-tx validation ----
    const int64_t current_time = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();

    // m_chainstate->GetHeight() is read lazily inside the loop on the FIRST
    // tx that reaches consensus-validation, so fully-malformed batches
    // (every entry fails type/hex/deserialize) never deref the chainstate.
    // This keeps the early-error path independent of chainstate availability
    // and makes tests for the param + per-element-error rows hermetic.
    bool current_height_loaded = false;
    unsigned int current_height = 0;

    // Snapshot mempool size before/after to observability-check non-mutation
    // even in production (cheap O(1) read; logged only if it ever drifts).
    const size_t mempool_size_before = m_mempool->Size();

    nlohmann::json out = nlohmann::json::array();

    for (size_t i = 0; i < rawtxs.size(); ++i) {
        const auto& entry = rawtxs[i];
        if (!entry.is_string()) {
            // Per-element error: emit a result row with allowed=false rather
            // than throwing, so partial-batch results still come back.
            nlohmann::json result;
            result["txid"] = "";
            result["wtxid"] = "";
            result["allowed"] = false;
            result["reject-reason"] = "rawtx must be a hex string";
            out.push_back(std::move(result));
            continue;
        }

        const std::string hex_str = entry.get<std::string>();
        std::vector<uint8_t> tx_data = ParseHex(hex_str);

        nlohmann::json result;

        if (tx_data.empty()) {
            result["txid"] = "";
            result["wtxid"] = "";
            result["allowed"] = false;
            result["reject-reason"] = "Invalid hex string";
            out.push_back(std::move(result));
            continue;
        }

        CTransaction tx_mutable;
        std::string deserialize_error;
        if (!tx_mutable.Deserialize(tx_data.data(), tx_data.size(), &deserialize_error)) {
            result["txid"] = "";
            result["wtxid"] = "";
            result["allowed"] = false;
            result["reject-reason"] = "Failed to deserialize transaction: " + deserialize_error;
            out.push_back(std::move(result));
            continue;
        }

        const uint256 txid = tx_mutable.GetHash();
        // Dilithion has no segwit -- wtxid == txid. Emit both fields so BC
        // schema clients work unchanged.
        const std::string txid_hex = txid.GetHex();
        result["txid"] = txid_hex;
        result["wtxid"] = txid_hex;

        // Lazily load current chain height -- we know we're past the
        // type/hex/deserialize gates, so a real chainstate is required from
        // here on. Cached across iterations.
        if (!current_height_loaded) {
            current_height = m_chainstate->GetHeight();
            current_height_loaded = true;
        }

        // Step 1: consensus-level transaction validation (inputs exist, fees
        // computable, signatures valid, etc.). This is what sendrawtransaction
        // runs before AddTx. Reject reasons are surfaced verbatim. NOTE: for
        // the validation-failure path, sendrawtransaction throws
        // "Transaction validation failed: <inner>" with no extra prefix --
        // we MIRROR that exactly here (no "Failed to add to mempool: " prefix
        // since AddTx is not reached).
        CTransactionValidator txValidator;
        std::string validation_error;
        CAmount tx_fee = 0;
        if (!txValidator.CheckTransaction(tx_mutable, *m_utxo_set, current_height, tx_fee, validation_error)) {
            result["allowed"] = false;
            result["reject-reason"] = "Transaction validation failed: " + validation_error;
            std::cout << "[mempool] testmempoolaccept: " << txid_hex
                      << " rejected (" << validation_error << ")" << std::endl;
            out.push_back(std::move(result));
            continue;
        }

        CTransactionRef tx = MakeTransactionRef(tx_mutable);

        // Step 2: mempool admission validation (no mutation). TestAccept's
        // reject wording matches AddTx's reject wording exactly so callers
        // who run testmempoolaccept then sendrawtransaction will see the
        // same error string in both places for the same input. The
        // "Failed to add to mempool: " prefix is applied here to MATCH
        // sendrawtransaction's `runtime_error("Failed to add to mempool: " +
        // mempool_error)` (see RPC_SendRawTransaction).
        std::string mempool_error;
        const bool allowed = m_mempool->TestAccept(
            tx, tx_fee, current_time, current_height, &mempool_error,
            /*bypass_fee_check=*/false);

        result["allowed"] = allowed;
        if (allowed) {
            // BC v28.0 fields: vsize (Dilithion: serialized size; no witness
            // discount), fees.base (in coins, NOT ions, per BC schema).
            const size_t vsize = tx->GetSerializedSize();
            result["vsize"] = vsize;
            nlohmann::json fees;
            // BC emits `base` as a fixed-point number with 8 decimal places.
            // tx_fee is in ions (subunits); divide by COIN to express in DIL.
            // Use std::fixed + setprecision(8) and parse-back so JSON emits
            // "0.00000001" instead of nlohmann's default "1e-08" exponential.
            std::ostringstream fee_oss;
            fee_oss << std::fixed << std::setprecision(8)
                    << (static_cast<double>(tx_fee) / static_cast<double>(COIN));
            fees["base"] = nlohmann::json::parse(fee_oss.str());
            result["fees"] = std::move(fees);
            std::cout << "[mempool] testmempoolaccept: " << txid_hex
                      << " allowed" << std::endl;
        } else {
            // Match sendrawtransaction's `"Failed to add to mempool: " +
            // mempool_error` wording byte-for-byte so wallets that compare
            // strings see the same error from both RPCs.
            result["reject-reason"] = "Failed to add to mempool: " + mempool_error;
            std::cout << "[mempool] testmempoolaccept: " << txid_hex
                      << " rejected (" << mempool_error << ")" << std::endl;
        }
        out.push_back(std::move(result));
    }

    // Defence-in-depth: assert the mempool was not mutated. This is a
    // cheap O(1) check; firing means TestAccept (or one of its dependencies)
    // leaked state. Loud-but-non-fatal: log + continue, since the response
    // itself is still well-formed.
    const size_t mempool_size_after = m_mempool->Size();
    if (mempool_size_before != mempool_size_after) {
        std::cerr << "[mempool] testmempoolaccept: STATE LEAK -- size went from "
                  << mempool_size_before << " to " << mempool_size_after << std::endl;
    }

    return out.dump();
}

std::string CRPCServer::RPC_GetChainTips(const std::string& params) {
    if (!m_chainstate) {
        throw std::runtime_error("Chain state not initialized");
    }

    // Get all chain tips (active chain + any forks)
    auto tips = m_chainstate->GetChainTips();
    if (tips.empty()) {
        return "[]";
    }

    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < tips.size(); i++) {
        if (i > 0) oss << ",";
        oss << "{";
        oss << "\"height\":" << tips[i].height << ",";
        oss << "\"hash\":\"" << tips[i].hash.GetHex() << "\",";
        oss << "\"branchlen\":" << tips[i].branchlen << ",";
        oss << "\"status\":\"" << tips[i].status << "\"";
        oss << "}";
    }
    oss << "]";
    return oss.str();
}

// ============================================================================
// MEMPOOL METHODS
// ============================================================================

std::string CRPCServer::RPC_GetRawMempool(const std::string& params) {
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }

    std::vector<CTransactionRef> txs = m_mempool->GetOrderedTxs();

    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < txs.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << txs[i]->GetHash().GetHex() << "\"";
    }
    oss << "]";
    return oss.str();
}

// ============================================================================
// TRANSACTION METHODS
// ============================================================================

std::string CRPCServer::RPC_GetRawTransaction(const std::string& params) {
    if (!m_mempool) {
        throw std::runtime_error("Mempool not initialized");
    }
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }

    // Parse params - {"txid":"...", "verbose":true}, {"txid":"...", "verbosity":1}
    // or Core's positional [txid, verbose, blockhash].
    const std::string txid_str = ParseTxidParam(params);
    uint256 txid;
    txid.SetHex(txid_str);

    // Parse verbosity. Positional (array) form: slot 1 as Core reads it, a
    // boolean or the integer 0/1; anything else is refused. Named form:
    // "verbose":true/false or "verbosity":0/1, as before.
    bool verbose = false;
    bool positionalForm = false;
    {
        nlohmann::json pj = nlohmann::json::parse(params);
        if (pj.is_array()) {
            positionalForm = true;
            if (pj.size() > 1 && !pj[1].is_null()) {
                const nlohmann::json& v1 = pj[1];
                if (v1.is_boolean()) {
                    verbose = v1.get<bool>();
                } else if (v1.is_number_integer() &&
                    (v1.get<int64_t>() == 0 || v1.get<int64_t>() == 1)) {
                    verbose = (v1.get<int64_t>() == 1);
                } else {
                    throw std::runtime_error(
                        "Invalid parameter: verbosity must be a boolean or 0/1");
                }
            }
        }
    }
    size_t verb_pos = positionalForm ? std::string::npos : params.find("\"verbose\"");
    if (verb_pos != std::string::npos) {
        // Check for "verbose":true
        size_t verb_colon = params.find(":", verb_pos);
        std::string after = params.substr(verb_colon + 1, 10);
        if (after.find("true") != std::string::npos) {
            verbose = true;
        }
    }
    size_t verbosity_pos = positionalForm ? std::string::npos : params.find("\"verbosity\"");
    if (verbosity_pos != std::string::npos) {
        size_t verb_colon = params.find(":", verbosity_pos);
        size_t num_start = verb_colon + 1;
        while (num_start < params.length() && isspace(params[num_start])) num_start++;
        if (num_start < params.length() && params[num_start] >= '1' && params[num_start] <= '9') {
            verbose = true;
        }
    }

    // Helper lambda to build verbose JSON for a transaction
    // in_active_chain (2026-09-18): emitted for every block-resident hit,
    // immediately before "confirmations"; absent for a mempool hit (no block
    // is known). See ResolveActiveChainMembership above RPC_GetTransaction.
    auto txToJSON = [&](const CTransactionRef& tx, const std::string& blockHash,
                        int blockHeight, int confirmations,
                        bool inActiveChain) -> std::string {
        std::ostringstream oss;
        oss << "{";
        oss << "\"txid\":\"" << tx->GetHash().GetHex() << "\",";
        oss << "\"version\":" << tx->nVersion << ",";
        oss << "\"size\":" << tx->GetSerializedSize() << ",";

        // Inputs
        oss << "\"vin\":[";
        for (size_t i = 0; i < tx->vin.size(); i++) {
            if (i > 0) oss << ",";
            const CTxIn& txin = tx->vin[i];
            oss << "{";
            if (txin.prevout.hash.IsNull()) {
                oss << "\"coinbase\":true";
            } else {
                oss << "\"txid\":\"" << txin.prevout.hash.GetHex() << "\",";
                oss << "\"vout\":" << txin.prevout.n << ",";
                oss << "\"scriptSig\":\"" << HexStr(txin.scriptSig) << "\",";
                oss << "\"sequence\":" << txin.nSequence;
            }
            oss << "}";
        }
        oss << "],";

        // Outputs
        oss << "\"vout\":[";
        for (size_t i = 0; i < tx->vout.size(); i++) {
            if (i > 0) oss << ",";
            const CTxOut& txout = tx->vout[i];
            std::string addr = DecodeScriptPubKeyToAddress(txout.scriptPubKey);
            oss << "{";
            oss << "\"value\":" << txout.nValue << ",";
            oss << "\"n\":" << i << ",";
            if (!addr.empty()) {
                oss << "\"address\":\"" << addr << "\",";
            }
            oss << "\"scriptPubKey\":\"" << HexStr(txout.scriptPubKey) << "\"";
            oss << "}";
        }
        oss << "],";

        oss << "\"locktime\":" << tx->nLockTime << ",";
        oss << "\"hex\":\"" << HexStr(tx->Serialize()) << "\",";

        if (!blockHash.empty()) {
            oss << "\"blockhash\":\"" << blockHash << "\",";
            oss << "\"blockheight\":" << blockHeight << ",";
            oss << "\"in_active_chain\":" << (inActiveChain ? "true" : "false") << ",";
            oss << "\"confirmations\":" << confirmations;
        } else {
            oss << "\"confirmations\":0";
        }

        oss << "}";
        return oss.str();
    };

    // Mempool -> healthy txindex -> the one block named by "blockhash".
    // Never a chain walk: the old tip-to-genesis loop read every block body
    // from disk while ExecuteRPC held the global handler mutex (RPCH PR-1, L353).
    uint256 rawBlockHash;
    const bool rawHasBlockHash = ParseOptionalBlockhashParam(params, rawBlockHash, 2);
    TxLookupResult found;
    std::string lookupErr;
    if (!LookupTransaction(m_mempool, m_blockchain, m_chainstate, txid,
                           rawHasBlockHash ? &rawBlockHash : nullptr, found, lookupErr)) {
        // The wallet hint belongs on the definitive not-found answer only
        // (index healthy and synced, or the named block lacks the tx); the
        // no-index, still-indexing, unusable-index and unreadable-block
        // errors are about the node's state, not about wallet transactions.
        const bool definitiveMiss = (found.status == TxLookupStatus::MISS);
        throw std::runtime_error(definitiveMiss
            ? lookupErr + ". Use gettransaction for wallet transactions."
            : lookupErr);
    }
    if (found.in_mempool) {
        if (!verbose) {
            // verbosity 0: return raw hex
            return "\"" + HexStr(found.tx->Serialize()) + "\"";
        }
        return txToJSON(found.tx, "", 0, 0, /*inActiveChain=*/false);
    }
    if (!verbose) {
        return "\"" + HexStr(found.tx->Serialize()) + "\"";
    }
    return txToJSON(found.tx, found.block_hash.GetHex(), found.height,
                    found.confirmations, found.in_active_chain);
}

std::string CRPCServer::RPC_DecodeRawTransaction(const std::string& params) {
    // Parse params - expecting {"hex":"..."}
    size_t hex_pos = params.find("\"hex\"");
    if (hex_pos == std::string::npos) {
        throw std::runtime_error("Missing hex parameter");
    }

    size_t colon = params.find(":", hex_pos);
    size_t quote1 = params.find("\"", colon);
    size_t quote2 = params.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        throw std::runtime_error("Invalid hex parameter format");
    }

    std::string hex_str = params.substr(quote1 + 1, quote2 - quote1 - 1);

    // Decode hex to bytes
    std::vector<uint8_t> txData = ParseHex(hex_str);
    if (txData.empty()) {
        throw std::runtime_error("Invalid hex data");
    }

    // Deserialize transaction
    CTransaction tx;
    std::string error;
    if (!tx.Deserialize(txData.data(), txData.size(), &error)) {
        throw std::runtime_error("Failed to deserialize transaction: " + error);
    }

    // Build JSON response
    std::ostringstream oss;
    oss << "{";
    oss << "\"txid\":\"" << tx.GetHash().GetHex() << "\",";
    oss << "\"version\":" << tx.nVersion << ",";
    oss << "\"locktime\":" << tx.nLockTime << ",";
    oss << "\"vin_count\":" << tx.vin.size() << ",";
    oss << "\"vout_count\":" << tx.vout.size();
    oss << "}";
    return oss.str();
}

// ============================================================================
// NETWORK METHODS
// ============================================================================

std::string CRPCServer::RPC_AddNode(const std::string& params) {
    // Parse params - expecting {"node":"ip:port", "command":"add|remove|onetry"}
    size_t node_pos = params.find("\"node\"");
    if (node_pos == std::string::npos) {
        throw std::runtime_error("Missing node parameter");
    }

    size_t colon = params.find(":", node_pos);
    size_t quote1 = params.find("\"", colon);
    size_t quote2 = params.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        throw std::runtime_error("Invalid node parameter format");
    }

    std::string node_str = params.substr(quote1 + 1, quote2 - quote1 - 1);

    // Parse command
    std::string command = "add";  // default
    size_t cmd_pos = params.find("\"command\"");
    if (cmd_pos != std::string::npos) {
        size_t cmd_colon = params.find(":", cmd_pos);
        size_t cmd_quote1 = params.find("\"", cmd_colon);
        size_t cmd_quote2 = params.find("\"", cmd_quote1 + 1);
        if (cmd_quote1 != std::string::npos && cmd_quote2 != std::string::npos) {
            command = params.substr(cmd_quote1 + 1, cmd_quote2 - cmd_quote1 - 1);
        }
    }

    // Validate command
    if (command != "add" && command != "remove" && command != "onetry") {
        throw std::runtime_error("Invalid command. Must be 'add', 'remove', or 'onetry'");
    }

    // Parse IP:port or [IPv6]:port from node_str
    std::string ip_str;
    uint16_t default_port = m_testnet ? Consensus::DEFAULT_TESTNET_P2P_PORT : Consensus::DEFAULT_P2P_PORT;
    uint16_t port = default_port;

    if (!CSock::ParseEndpoint(node_str, ip_str, port)) {
        // No port specified — try as bare IP/hostname with default port
        // Reject bare IPv6 (contains ':') — require bracket notation [ipv6]:port
        if (node_str.find(':') != std::string::npos) {
            throw std::runtime_error("Invalid address format. Use [IPv6]:port bracket notation (e.g. [::1]:8444)");
        }
        ip_str = node_str;
        port = default_port;
    }

    // Phase 5: Use CConnman instead of deprecated CConnectionManager
    if (!g_node_context.connman) {
        throw std::runtime_error("Connection manager not initialized");
    }

    if (command == "remove") {
        // Find and disconnect peer by IP
        extern NodeContext g_node_context;
        if (!g_node_context.peer_manager) {
            throw std::runtime_error("Peer manager not initialized");
        }

        // Phase 5: Use CConnman instead of deprecated CConnectionManager
        if (!g_node_context.connman) {
            throw std::runtime_error("Connection manager not initialized");
        }

        // Stop auto-reconnect for this node (Bitcoin Core pattern)
        g_node_context.connman->RemoveManualNode(ip_str);

        // Find node by IP address and disconnect
        auto nodes = g_node_context.connman->GetNodes();
        bool found = false;
        for (const CNodeRef& node : nodes) {
            // Compare IP address
            std::string node_ip = node->addr.ToStringIP();
            if (node_ip == ip_str) {
                g_node_context.connman->DisconnectNode(node->id, "addnode remove");
                found = true;
                break;
            }
        }

        if (!found) {
            throw std::runtime_error("Node not found: " + node_str);
        }

        return "null";  // Success (null in JSON-RPC means success with no return value)
    }

    // For "add" and "onetry" - connect to the peer
    NetProtocol::CAddress addr;
    if (!addr.SetFromString(ip_str)) {
        throw std::runtime_error("Invalid IP address: " + ip_str);
    }
    addr.port = port;
    addr.services = NetProtocol::NODE_NETWORK;
    addr.time = static_cast<uint32_t>(time(nullptr) & 0xFFFFFFFF);

    // Phase 5: Use CConnman instead of deprecated CConnectionManager
    if (!g_node_context.connman) {
        throw std::runtime_error("Connection manager not initialized");
    }

    // "add": manual=true with auto-reconnect. "onetry": manual=true but no auto-reconnect.
    if (command == "add") {
        g_node_context.connman->AddManualNode(addr);
    }

    // Connect to peer (manual=true for eviction protection)
    auto pnode = g_node_context.connman->ConnectNode(addr, true);

    if (!pnode) {
        throw std::runtime_error("Failed to connect to node: " + node_str);
    }

    std::cout << "[RPC] addnode: Connected to " << LogEscape(node_str) << " (node_id=" << pnode->id << ", manual)" << std::endl;

    return "null";  // Success
}

// v4.0.22 — Manual peer disconnect RPC. Bitcoin Core compatible: disconnects
// all current connections matching the supplied address (an IP may have
// multiple connections, e.g. inbound + outbound). Used as an operator tool
// to evict stuck/at-capacity sync peers without needing to restart the node.
// Does NOT remove the peer from the addnode list (use addnode remove for that).
std::string CRPCServer::RPC_DisconnectNode(const std::string& params) {
    // Parse params - expecting {"address":"ip" or "ip:port"} (Bitcoin Core compat)
    // Accept "node" as alias for compatibility with addnode-style callers.
    size_t addr_pos = params.find("\"address\"");
    if (addr_pos == std::string::npos) {
        addr_pos = params.find("\"node\"");
    }
    if (addr_pos == std::string::npos) {
        throw std::runtime_error("Missing address parameter");
    }

    size_t colon = params.find(":", addr_pos);
    size_t quote1 = params.find("\"", colon);
    size_t quote2 = params.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        throw std::runtime_error("Invalid address parameter format");
    }

    std::string addr_str = params.substr(quote1 + 1, quote2 - quote1 - 1);

    // Parse IP[:port] from addr_str. Port is optional; if omitted we match all
    // connections from that IP regardless of remote port.
    std::string ip_str;
    uint16_t port = 0;  // 0 = match any port
    bool port_specified = false;

    if (CSock::ParseEndpoint(addr_str, ip_str, port)) {
        port_specified = true;
    } else {
        // Bare IP — match all ports
        if (addr_str.find(':') != std::string::npos) {
            throw std::runtime_error("Invalid address format. Use [IPv6]:port bracket notation");
        }
        ip_str = addr_str;
    }

    extern NodeContext g_node_context;
    if (!g_node_context.connman) {
        throw std::runtime_error("Connection manager not initialized");
    }

    // Find all matching nodes and disconnect them. An IP may have several
    // simultaneous connections (e.g. one inbound + one outbound); evict all.
    auto nodes = g_node_context.connman->GetNodes();
    int disconnected = 0;
    for (const CNodeRef& node : nodes) {
        if (!node) continue;
        std::string node_ip = node->addr.ToStringIP();
        if (node_ip != ip_str) continue;
        if (port_specified && node->addr.port != port) continue;
        g_node_context.connman->DisconnectNode(node->id, "manual disconnectnode RPC");
        ++disconnected;
    }

    std::cout << "[RPC] disconnectnode: " << disconnected
              << " connection(s) disconnected for " << LogEscape(addr_str) << std::endl;

    // Return a small JSON object so callers can confirm action took effect.
    std::ostringstream oss;
    // addr_str is the client's parameter, unvalidated on the bare-IP branch:
    // escape it (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW). It is the
    // substring between two quotes of the re-serialized params, so it can end
    // in a lone '\' (from an escaped '"'), so the escape keeps the closing
    // quote of this member.
    oss << "{\"address\":\"" << EscapeJSON(addr_str) << "\",\"disconnected\":" << disconnected << "}";
    return oss.str();
}

// ============================================================================
// BAN MANAGEMENT METHODS
// ============================================================================

std::string CRPCServer::RPC_SetBan(const std::string& params) {
    // Parse params - expecting {"ip":"x.x.x.x", "command":"add|remove", "bantime":86400}
    // Bitcoin Core compatible: setban "ip" "add|remove" (bantime) (absolute)

    if (!g_node_context.peer_manager) {
        throw std::runtime_error("Peer manager not initialized");
    }

    // Parse IP address
    size_t ip_pos = params.find("\"ip\"");
    if (ip_pos == std::string::npos) {
        // Try positional format: first string is IP
        size_t quote1 = params.find("\"");
        if (quote1 == std::string::npos) {
            throw std::runtime_error("Missing IP parameter. Usage: setban \"ip\" \"add|remove\" (bantime)");
        }
        size_t quote2 = params.find("\"", quote1 + 1);
        if (quote2 == std::string::npos) {
            throw std::runtime_error("Invalid IP parameter format");
        }
        // Fall through to named parameter parsing
    }

    size_t colon = params.find(":", ip_pos != std::string::npos ? ip_pos : 0);
    size_t quote1 = params.find("\"", colon != std::string::npos ? colon : 0);
    size_t quote2 = params.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        throw std::runtime_error("Invalid IP parameter format");
    }

    std::string ip_str = params.substr(quote1 + 1, quote2 - quote1 - 1);

    // Validate IP format (IPv4 or IPv6)
    if (!CDNSResolver::IsIPv4(ip_str) && !CDNSResolver::IsIPv6(ip_str)) {
        throw std::runtime_error("Invalid IP address: " + ip_str);
    }

    // Parse command (add/remove)
    std::string command = "add";  // default
    size_t cmd_pos = params.find("\"command\"");
    if (cmd_pos != std::string::npos) {
        size_t cmd_colon = params.find(":", cmd_pos);
        size_t cmd_quote1 = params.find("\"", cmd_colon);
        size_t cmd_quote2 = params.find("\"", cmd_quote1 + 1);
        if (cmd_quote1 != std::string::npos && cmd_quote2 != std::string::npos) {
            command = params.substr(cmd_quote1 + 1, cmd_quote2 - cmd_quote1 - 1);
        }
    } else {
        // Try to find "add" or "remove" as second quoted string
        size_t next_quote1 = params.find("\"", quote2 + 1);
        if (next_quote1 != std::string::npos) {
            size_t next_quote2 = params.find("\"", next_quote1 + 1);
            if (next_quote2 != std::string::npos) {
                std::string cmd_str = params.substr(next_quote1 + 1, next_quote2 - next_quote1 - 1);
                if (cmd_str == "add" || cmd_str == "remove") {
                    command = cmd_str;
                }
            }
        }
    }

    // Parse bantime (optional, default 24 hours)
    int64_t bantime = 86400;  // 24 hours default
    size_t bantime_pos = params.find("\"bantime\"");
    if (bantime_pos != std::string::npos) {
        size_t bt_colon = params.find(":", bantime_pos);
        size_t bt_start = params.find_first_of("0123456789", bt_colon);
        if (bt_start != std::string::npos) {
            try {
                bantime = std::stoll(params.substr(bt_start)); // amount-guard: not-an-amount: ban duration in seconds
            } catch (...) {
                // Use default
            }
        }
    }

    CBanManager& banman = g_node_context.peer_manager->GetBanManager();

    if (command == "add") {
        // Ban the IP
        banman.Ban(ip_str, bantime, BanReason::ManuallyBanned);

        // Also disconnect any existing connections from this IP
        if (g_node_context.connman) {
            auto nodes = g_node_context.connman->GetNodes();
            for (const CNodeRef& node : nodes) {
                if (node->addr.ToStringIP() == ip_str) {
                    g_node_context.connman->DisconnectNode(node->id, "banned via RPC");
                }
            }
        }

        std::cout << "[RPC] setban: Banned " << LogEscape(ip_str) << " for " << bantime << " seconds" << std::endl;
        return "null";

    } else if (command == "remove") {
        // Unban the IP
        std::cout << "[RPC] setban remove: attempting to unban IP '" << LogEscape(ip_str) << "'" << std::endl;

        // Debug: Check if IP is currently banned
        if (banman.IsBanned(ip_str)) {
            std::cout << "[RPC] setban remove: IP " << LogEscape(ip_str) << " is currently banned, calling Unban()" << std::endl;
        } else {
            std::cout << "[RPC] setban remove: IP " << LogEscape(ip_str) << " is NOT currently banned!" << std::endl;
        }

        banman.Unban(ip_str);

        // Verify unban worked
        if (banman.IsBanned(ip_str)) {
            std::cerr << "[RPC] setban remove: ERROR - IP " << LogEscape(ip_str) << " is STILL banned after Unban()!" << std::endl;
        } else {
            std::cout << "[RPC] setban remove: Success - IP " << LogEscape(ip_str) << " is now unbanned" << std::endl;
        }

        return "null";

    } else {
        throw std::runtime_error("Invalid command. Must be 'add' or 'remove'");
    }
}

std::string CRPCServer::RPC_ListBanned(const std::string& params) {
    (void)params;  // Unused

    if (!g_node_context.peer_manager) {
        throw std::runtime_error("Peer manager not initialized");
    }

    CBanManager& banman = g_node_context.peer_manager->GetBanManager();
    auto banned = banman.GetBanned();

    std::ostringstream oss;
    oss << "[";

    bool first = true;
    for (const auto& entry : banned) {
        if (!first) oss << ",";
        first = false;

        oss << "{";
        // A manual ban's key is the string the setban client sent (it passed
        // an IPv4/IPv6 check, which is not a reason to echo it raw), and the
        // list is also reloaded from banlist storage: escape.
        oss << "\"address\":\"" << EscapeJSON(entry.first) << "\",";
        oss << "\"banned_until\":" << entry.second.nBanUntil << ",";
        oss << "\"ban_created\":" << entry.second.nCreateTime << ",";
        oss << "\"ban_reason\":" << static_cast<int>(entry.second.banReason) << ",";
        oss << "\"ban_reason_str\":\"" << (entry.second.banReason == BanReason::ManuallyBanned ? "manually_banned" :
              entry.second.banReason == BanReason::NodeMisbehaving ? "node_misbehaving" : "unknown") << "\",";
        oss << "\"misbehavior_type\":\"" << MisbehaviorTypeToString(entry.second.misbehaviorType) << "\",";
        oss << "\"misbehavior_score\":" << entry.second.nMisbehaviorScore;
        oss << "}";
    }

    oss << "]";
    return oss.str();
}

std::string CRPCServer::RPC_ClearBanned(const std::string& params) {
    (void)params;  // Unused

    if (!g_node_context.peer_manager) {
        throw std::runtime_error("Peer manager not initialized");
    }

    CBanManager& banman = g_node_context.peer_manager->GetBanManager();
    banman.ClearBanned();

    std::cout << "[RPC] clearbanned: All bans cleared" << std::endl;
    return "null";
}

// ============================================================================
// MIK BAN METHODS (node policy, NOT consensus)
// ============================================================================

std::string CRPCServer::RPC_BanMIK(const std::string& params) {
    // Parse MIK hex from params: {"mik":"0ce86d786646..."}
    size_t pos = params.find("\"mik\"");
    if (pos == std::string::npos) {
        // Try positional: first quoted string
        pos = params.find("\"");
    }
    if (pos == std::string::npos) {
        throw std::runtime_error("Usage: banmik {\"mik\":\"<40-char hex>\"}");
    }
    size_t q1 = params.find("\"", pos + 1);
    if (q1 == std::string::npos) q1 = pos;
    size_t q2 = params.find("\"", q1 + 1);
    size_t q3 = params.find("\"", q2 + 1);
    std::string mikHex;
    if (q3 != std::string::npos) {
        mikHex = params.substr(q2 + 1, q3 - q2 - 1);
    } else {
        mikHex = params.substr(q1 + 1, q2 - q1 - 1);
    }

    CanonicalizeMIKHexParam(mikHex);

    BanMIK(mikHex);
    std::cout << "[RPC] banmik: Banned MIK " << mikHex.substr(0, 12) << "..." << std::endl;
    return "null";
}

// A MIK identity parameter is exactly 40 HEX characters, stored lower-case.
//
// The check is hex, not just length, so every later listing and log line
// carries only hex digits. Lower-case is the canonical form because the
// ban is looked up with the block's MIK formatted "%02x" (block_processing.cpp,
// ProcessNewBlock): an upper-case ban was accepted, listed, and never matched a
// block. Throws on anything else; the message names the length and whether the
// characters were the problem, never the bytes themselves.
void CRPCServer::CanonicalizeMIKHexParam(std::string& mikHex) {
    if (mikHex.length() != 40) {
        throw std::runtime_error("MIK must be 40 hex characters, got " + std::to_string(mikHex.length()));
    }
    if (!IsHex(mikHex)) {
        throw std::runtime_error("MIK must be 40 hex characters (0-9, a-f)");
    }
    for (char& c : mikHex) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
}

std::string CRPCServer::RPC_UnbanMIK(const std::string& params) {
    size_t pos = params.find("\"mik\"");
    if (pos == std::string::npos) pos = params.find("\"");
    if (pos == std::string::npos) {
        throw std::runtime_error("Usage: unbanmik {\"mik\":\"<40-char hex>\"}");
    }
    size_t q1 = params.find("\"", pos + 1);
    if (q1 == std::string::npos) q1 = pos;
    size_t q2 = params.find("\"", q1 + 1);
    size_t q3 = params.find("\"", q2 + 1);
    std::string mikHex;
    if (q3 != std::string::npos) {
        mikHex = params.substr(q2 + 1, q3 - q2 - 1);
    } else {
        mikHex = params.substr(q1 + 1, q2 - q1 - 1);
    }

    // Same form banmik stores, so an upper-case unban removes the ban.
    CanonicalizeMIKHexParam(mikHex);

    UnbanMIK(mikHex);
    std::cout << "[RPC] unbanmik: Unbanned MIK " << mikHex.substr(0, 12) << "..." << std::endl;
    return "null";
}

std::string CRPCServer::RPC_ListBannedMIKs(const std::string& params) {
    (void)params;
    auto banned = ListBannedMIKs();
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < banned.size(); i++) {
        if (i > 0) oss << ",";
        // banmik stores whatever 40 characters it was given (length is the
        // only check), so an entry is client bytes: escape it
        // (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW).
        oss << "\"" << EscapeJSON(banned[i]) << "\"";
    }
    oss << "]";
    return oss.str();
}

// ============================================================================
// SYBIL DEFENSE METHODS
// ============================================================================

std::string CRPCServer::RPC_GetSybilRelays(const std::string& params) {
    (void)params;
    if (!g_node_context.peer_mik_tracker) {
        return "{\"peers\":[],\"note\":\"Peer MIK tracker not initialized\"}";
    }

    auto data = g_node_context.peer_mik_tracker->GetAllRelayData();

    std::ostringstream oss;
    oss << "{\"peers\":[";
    bool first = true;
    for (const auto& [peerId, info] : data) {
        if (!first) oss << ",";
        first = false;
        oss << "{\"peer_id\":" << peerId
            << ",\"addr\":\"" << info.peerAddr << "\""
            << ",\"unique_miks\":" << info.uniqueMIKs
            << ",\"miks\":[";
        bool firstMik = true;
        for (const auto& mik : info.miks) {
            if (!firstMik) oss << ",";
            firstMik = false;
            oss << "\"" << mik.substr(0, 12) << "...\"";
        }
        oss << "]}";
    }
    oss << "]}";
    return oss.str();
}

std::string CRPCServer::RPC_GetCorrelatedAlerts(const std::string& params) {
    (void)params;
    if (!g_node_context.cooldown_tracker) {
        return "{\"groups\":[],\"note\":\"Cooldown tracker not initialized\"}";
    }

    int currentHeight = m_chainstate ? m_chainstate->GetHeight() : 0;
    auto groups = g_node_context.cooldown_tracker->DetectCorrelatedGroups(currentHeight);

    std::ostringstream oss;
    oss << "{\"height\":" << currentHeight << ",\"groups\":[";
    bool first = true;
    for (const auto& g : groups) {
        if (!first) oss << ",";
        first = false;
        oss << "{\"type\":\"" << (g.appearing ? "appeared" : "disappeared") << "\""
            << ",\"transition_height\":" << g.transitionHeight
            << ",\"count\":" << g.miks.size()
            << ",\"miks\":[";
        bool firstMik = true;
        for (const auto& mik : g.miks) {
            if (!firstMik) oss << ",";
            firstMik = false;
            oss << "\"";
            for (int i = 0; i < 6; i++) {
                char hex[3];
                snprintf(hex, sizeof(hex), "%02x", mik[i]);
                oss << hex;
            }
            oss << "...\"";
        }
        oss << "]}";
    }
    oss << "]}";
    return oss.str();
}

// ============================================================================
// MINING METHODS - GENERATETOADDRESS (CRITICAL FOR FUNCTIONAL TESTS)
// ============================================================================

std::string CRPCServer::RPC_GenerateToAddress(const std::string& params) {
    if (!m_blockchain) throw std::runtime_error("Blockchain not initialized");
    if (!m_chainstate) throw std::runtime_error("Chain state not initialized");
    if (!m_mempool) throw std::runtime_error("Mempool not initialized");
    if (!m_utxo_set) throw std::runtime_error("UTXO set not initialized");

    // Parse params: {"nblocks":10, "address":"DLT1..."}
    int nblocks = 1;
    std::string address_str;

    // Extract nblocks
    size_t nblocks_pos = params.find("\"nblocks\"");
    if (nblocks_pos != std::string::npos) {
        size_t colon = params.find(":", nblocks_pos);
        size_t num_start = colon + 1;
        while (num_start < params.length() && isspace(params[num_start])) num_start++;
        size_t num_end = num_start;
        while (num_end < params.length() && isdigit(params[num_end])) num_end++;
        if (num_end > num_start) {
            nblocks = SafeParseInt64(params.substr(num_start, num_end - num_start), 1, 1000);
        }
    }

    // Extract address
    size_t addr_pos = params.find("\"address\"");
    if (addr_pos != std::string::npos) {
        size_t colon = params.find(":", addr_pos);
        size_t quote1 = params.find("\"", colon);
        size_t quote2 = params.find("\"", quote1 + 1);
        if (quote1 != std::string::npos && quote2 != std::string::npos) {
            address_str = params.substr(quote1 + 1, quote2 - quote1 - 1);
        }
    }

    // Validate address
    CDilithiumAddress minerAddress;
    if (!ValidateAddress(address_str, minerAddress)) {
        throw std::runtime_error("Invalid address: " + address_str);
    }

    std::vector<std::string> block_hashes;

    // TODO: Full implementation requires:
    // 1. GetNextWorkRequired() from consensus/pow.h
    // 2. GetBlockSubsidy() from consensus/subsidy.h
    // 3. SolveBlock() helper to find valid nonce
    // 4. Proper coinbase transaction creation
    // 5. Merkle root calculation
    // 6. UTXO set updates

    // For now, return placeholder indicating not fully implemented
    throw std::runtime_error("generatetoaddress not fully implemented - requires mining infrastructure");
}

void CRPCServer::InitializeLogging(const std::string& log_file,
                                    const std::string& audit_file,
                                    CRPCLogger::LogLevel level) {
    m_logger = std::make_unique<CRPCLogger>(log_file, audit_file, level);
    if (!log_file.empty() || !audit_file.empty()) {
        std::cout << "[RPC-LOGGER] Logging initialized" << std::endl;
        if (!log_file.empty()) {
            std::cout << "  Request log: " << log_file << std::endl;
        }
        if (!audit_file.empty()) {
            std::cout << "  Audit log: " << audit_file << std::endl;
        }
    }
}

bool CRPCServer::InitializeSSL(const std::string& cert_file,
                               const std::string& key_file,
                               const std::string& ca_file) {
    m_ssl_wrapper = std::make_unique<CSSLWrapper>();
    if (!m_ssl_wrapper->InitializeServer(cert_file, key_file, ca_file)) {
        std::cerr << "[RPC-SSL] ERROR: Failed to initialize SSL: " 
                  << m_ssl_wrapper->GetLastError() << std::endl;
        m_ssl_wrapper.reset();
        m_ssl_enabled = false;
        return false;
    }
    
    m_ssl_enabled = true;
    std::cout << "[RPC-SSL] SSL/TLS enabled" << std::endl;
    std::cout << "  Certificate: " << cert_file << std::endl;
    std::cout << "  Private key: " << key_file << std::endl;
    if (!ca_file.empty()) {
        std::cout << "  CA certificate: " << ca_file << std::endl;
    }
    return true;
}

// ============================================================================
// WebSocket transport (rpcwebsocketport).
//
// This transport runs the HTTP path's gates (authentication, permission check,
// rate limit and Origin check). It binds 127.0.0.1, but a browser lets any
// page open a WebSocket to a loopback port, so the gates are required:
//
//   at the opening handshake, before the upgrade (CheckWebSocketHandshake):
//     lockout and per-IP rate limit  -- the HTTP path's first two checks;
//     Host allowlist                  -- anti-DNS-rebinding, as HTTP;
//     Origin allowlist                -- WebSocket-specific, see below;
//     credentials                     -- CheckCredentials, the SAME function
//                                        the HTTP path calls;
//   per message (HandleWebSocketRPCMessage):
//     session-token re-validation     -- a token expires; HTTP re-checks it on
//                                        every request, so this does too;
//     per-IP rate limit, parse, per-method rate limit, per-method permission
//                                     -- the HTTP single-request order.
//
// Why an Origin check when HTTP has none: the HTTP path's CSRF defence is the
// X-Dilithion-RPC header, which a browser cannot add to a cross-origin request
// without a preflight (and preflights are refused). A browser's WebSocket API
// cannot set custom headers at all, so that defence has no WebSocket analogue;
// the Origin header, which the browser sets and page script cannot change, is
// the one it has, and loopback is exempt from the auth lockout (C-13), so the
// Origin check is the gate that applies here.
//
// Deliberately NOT sent: a WWW-Authenticate challenge on a 401. A challenge
// makes a browser prompt for credentials and cache them for this port, and a
// cached credential is attached to later handshakes from any page -- exactly
// the ambient authority the Origin check exists to deny.
// ============================================================================

bool CRPCServer::NormalizeWebSocketOrigin(const std::string& in, std::string& out) {
    // Trim blanks, lower-case (a browser serializes scheme and host lower-case).
    size_t b = 0, e = in.size();
    while (b < e && (in[b] == ' ' || in[b] == '\t')) ++b;
    while (e > b && (in[e - 1] == ' ' || in[e - 1] == '\t')) --e;
    std::string s = in.substr(b, e - b);
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (!s.empty() && s.back() == '/') s.pop_back();  // "https://x/" -> "https://x"
    const size_t sep = s.find("://");
    if (sep == std::string::npos || sep == 0 || sep + 3 >= s.size()) return false;
    for (size_t i = 0; i < sep; ++i) {
        const char c = s[i];
        const bool ok = (c >= 'a' && c <= 'z') || (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'));
        if (!ok) return false;
    }
    for (size_t i = sep + 3; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        // An origin is scheme://host[:port] -- no path, query, fragment,
        // userinfo, whitespace or control bytes.
        if (c <= 0x20 || c == 0x7F || c == '/' || c == '?' || c == '#' || c == '@' || c == '\\') return false;
    }
    out = s;
    return true;
}

bool CRPCServer::CheckWebSocketHandshake(const std::string& rawRequest,
                                         const CWebSocketServer::HandshakeRequest& request,
                                         const std::string& clientIP,
                                         CWebSocketServer::ClientSession& session,
                                         std::string& reject) {
    auto refuse = [&reject](int status, const char* reason, const std::string& message) {
        const std::string body = "{\"error\":\"" + CRPCServer::EscapeJSON(message) + "\",\"code\":-32600}";
        std::ostringstream oss;
        oss << "HTTP/1.1 " << status << " " << reason << "\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n"
            << "X-Content-Type-Options: nosniff\r\n"
            << "\r\n"
            << body;
        reject = oss.str();
        return false;
    };

    // 1-2. Lockout and per-IP rate limit, as HandleClient does first.
    if (m_rateLimiter.IsLockedOut(clientIP)) {
        return refuse(429, "Too Many Requests", "Too many failed authentication attempts. Try again later.");
    }
    if (!m_rateLimiter.AllowRequest(clientIP)) {
        return refuse(429, "Too Many Requests", "Rate limit exceeded. Please slow down your requests.");
    }

    // 3. Host allowlist (anti-DNS-rebinding), fail-closed if not configured.
    if (!m_wsHostValidatorReady || !m_wsHostValidator.IsRequestHostAllowed(rawRequest)) {
        if (m_logger) {
            m_logger->LogSecurityEvent("WS_HOST_REJECTED", clientIP, "",
                m_wsHostValidatorReady ? "WebSocket Host header not in allowlist (possible DNS rebinding)"
                                       : "WebSocket Host validator not ready (fail-closed reject)");
        }
        return refuse(403, "Forbidden", "Forbidden: Host header not allowed (DNS-rebinding protection).");
    }

    // 4. Origin. A browser always sends Origin on a WebSocket handshake (the
    //    pre-RFC drafts sent Sec-WebSocket-Origin); page script cannot change
    //    it. Present => it must be on the allowlist, and there must be exactly
    //    one of each header sent. Absent => not a browser page; the client
    //    still has to authenticate below.
    const std::vector<std::string> origins = request.Values("origin");
    const std::vector<std::string> legacyOrigins = request.Values("sec-websocket-origin");
    if (origins.size() > 1 || legacyOrigins.size() > 1) {
        if (m_logger) {
            m_logger->LogSecurityEvent("WS_ORIGIN_REJECTED", clientIP, "", "Repeated Origin header");
        }
        return refuse(403, "Forbidden", "Forbidden: repeated Origin header.");
    }
    for (const std::vector<std::string>* list : {&origins, &legacyOrigins}) {
        for (const std::string& o : *list) {
            std::string normalized;
            if (!NormalizeWebSocketOrigin(o, normalized) ||
                m_websocketOrigins.find(normalized) == m_websocketOrigins.end()) {
                if (m_logger) {
                    m_logger->LogSecurityEvent("WS_ORIGIN_REJECTED", clientIP, "",
                        "WebSocket Origin not allowed: " + o);
                }
                std::cout << "[RPC-WEBSOCKET] Refused handshake from " << clientIP
                          << ": Origin not allowed (" << LogEscape(o) << ")" << std::endl;
                return refuse(403, "Forbidden",
                              "Forbidden: this Origin may not open the WebSocket RPC transport "
                              "(see rpcwebsocketorigin).");
            }
        }
    }

    // 5. Credentials: the one shared check. Fail closed if auth or the
    //    permission store is not set up (Start() refuses to run without them,
    //    so this is defence in depth).
    if (!RPCAuth::IsAuthConfigured() || !m_permissions) {
        return refuse(503, "Service Unavailable", "RPC authentication is not configured.");
    }
    const std::vector<std::string> auths = request.Values("authorization");
    if (auths.size() != 1) {
        return refuse(401, "Unauthorized",
                      "Unauthorized - send exactly one Authorization: Basic header on the handshake");
    }
    std::string username;
    uint32_t permissions = 0;
    std::string token;
    const CredentialCheck cred = CheckCredentials(auths[0], clientIP, username, permissions, &token);
    if (cred == CredentialCheck::STORE_DIVERGENCE || cred == CredentialCheck::NOT_INITIALIZED) {
        reject = BuildCredentialServerError(cred);
        return false;
    }
    if (cred != CredentialCheck::OK) {
        return refuse(401, "Unauthorized", "Unauthorized - Invalid or missing credentials");
    }

    session.username = username;
    session.permissions = permissions;
    session.session_token = token;
    return true;
}

std::string CRPCServer::HandleWebSocketRPCMessage(const CWebSocketServer::ClientSession& session,
                                                  const std::string& message, bool& closeAfter) {
    closeAfter = false;
    const std::string& clientIP = session.client_ip;

    // A session-token credential expires; HTTP re-checks it on every request,
    // so a long-lived connection re-checks it on every message. An expired
    // token ends the connection: the client reconnects with a fresh credential.
    if (!session.session_token.empty() &&
        !(m_sessionTokens && m_sessionTokens->Validate(session.session_token,
                                                       static_cast<int64_t>(time(nullptr))))) {
        closeAfter = true;
        return SerializeResponse(RPCResponse::ErrorStructured(-32000,
            "Session token expired; reconnect with a current credential", "",
            "RPC-AUTH-EXPIRED", {"Reload the wallet page, or authenticate with rpcuser/rpcpassword"}));
    }

    // Per-IP rate limit: one request, as each HTTP request is.
    if (!m_rateLimiter.AllowRequest(clientIP)) {
        return SerializeResponse(RPCResponse::ErrorStructured(-32000,
            "Rate limit exceeded. Please slow down your requests.", "", "RPC-RATE-LIMIT",
            {"Wait before retrying", "Reduce request frequency"}));
    }

    // Parse. A request the parser rejects is answered with a -32700 envelope
    // whose message is the parser's reason -- which can quote client bytes;
    // RPCResponse::Error escapes it (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW).
    RPCRequest rpcReq;
    try {
        rpcReq = ParseRPCRequest(message);
    } catch (const std::exception& e) {
        return SerializeResponse(RPCResponse::Error(-32700, e.what(), ""));
    }

    // Per-method rate limit (FIX-013), before the permission check, as HTTP.
    // As HTTP single: a name with no handler never reaches the limiter, and is
    // answered by the permission check and ExecuteRPC below as before.
    // From the frozen set, without m_handlersMutex (see HandleClient).
    //
    // Known trade: an UNKNOWN name skips the per-method limiter on purpose (it
    // would allocate a bucket per attacker-chosen string), so a long-lived
    // authenticated WebSocket connection can send unknown-method messages
    // without a per-method bucket. They are still bounded: every message above
    // passed the per-IP AllowRequest() limiter, is answered with one small
    // method-not-found reply, allocates no limiter state, and the connection
    // itself needed credentials. No separate per-connection cap is added.
    if (IsKnownMethod(rpcReq.method) && !m_rateLimiter.AllowMethodRequest(clientIP, rpcReq.method)) {
        return SerializeResponse(RPCResponse::ErrorStructured(-32000,
            std::string("Rate limit exceeded for method '") + rpcReq.method +
                "'. Please slow down your requests.",
            rpcReq.id, "RPC-RATE-LIMIT", {"Wait 60 seconds before retrying", "Reduce request frequency"}));
    }

    // Per-method permission (FIX-014), against the user's CURRENT role in the
    // live permission store, not the role the handshake saw: a role change or
    // a removed user applies to the next message on an open connection. (HTTP
    // re-authenticates every request, but may take the role from its 60 s
    // credential cache; this path reads the store itself, so it is never
    // staler than HTTP.) Fail closed without a store.
    //
    // NOT re-checked per message: the PASSWORD. A password rotation does not
    // end a connection that authenticated before it; the connection keeps its
    // user until it closes (the startup line says so). A session TOKEN, which
    // expires, is re-validated above.
    if (!m_permissions || !m_permissions->CheckMethodPermission(session.username, rpcReq.method)) {
        std::cout << "[RPC-AUTHORIZATION-DENIED] " << clientIP << " user '" << LogEscape(session.username)
                  << "' (role at handshake: " << CRPCPermissions::GetRoleName(session.permissions)
                  << ") attempted to call " << LogEscape(rpcReq.method) << " over WebSocket - DENIED"
                  << std::endl;
        if (m_logger) {
            m_logger->LogSecurityEvent("PERMISSION_DENIED", clientIP, session.username,
                "Attempted to call " + rpcReq.method + " over WebSocket without required permissions");
        }
        return SerializeResponse(RPCResponse::ErrorStructured(-32000,
            std::string("Insufficient permissions for method '") + rpcReq.method + "'",
            rpcReq.id, "RPC-PERMISSION-DENIED",
            {"Contact administrator to grant required permissions",
             "Verify you are using the correct user account"}));
    }

    // The caller's address travels with the request (RPCRequest::peerAddr):
    // the session's, which is the socket's (CWebSocketServer sets it).
    rpcReq.peerAddr = clientIP;

    try {
        RPCResponse rpcResp = ExecuteRPC(rpcReq);
        if (m_logger && m_logger->IsEnabled()) {
            CRPCLogger::RequestLog log;
            log.client_ip = clientIP;
            log.username = session.username;
            log.method = rpcReq.method;
            if (!rpcReq.params.empty()) {
                uint8_t hash_bytes[32];
                SHA3_256(reinterpret_cast<const uint8_t*>(rpcReq.params.data()), rpcReq.params.size(), hash_bytes);
                std::ostringstream hoss;
                hoss << std::hex << std::setfill('0');
                for (int j = 0; j < 8; ++j) hoss << std::setw(2) << static_cast<int>(hash_bytes[j]);
                log.params_hash = hoss.str();
            }
            log.success = rpcResp.error.empty();
            log.duration_ms = 0;
            if (!log.success) log.error_message = rpcResp.error.substr(0, 200);
            m_logger->LogRequest(log);
        }
        return SerializeResponse(rpcResp);
    } catch (const std::exception& e) {
        return SerializeResponse(RPCResponse::Error(-32700, e.what(), ""));
    }
}

void CRPCServer::StartWebSocketListener() {
    if (!m_websocket_server || m_websocket_server->IsRunning()) return;
    // The WebSocket port's Host allowlist: the RPC allowlist's hosts on this
    // port. Configured HERE, before the listener thread exists, so that thread
    // never reads it half-built.
    m_wsHostValidator.Configure(m_websocketPort, m_rpcAllowHosts);
    m_wsHostValidatorReady = true;
    if (!m_websocket_server->Start()) {
        std::cerr << "[RPC-WEBSOCKET] ERROR: Failed to start WebSocket server on port "
                  << m_websocketPort << "; continuing without WebSocket" << std::endl;
        m_websocket_server.reset();
        return;
    }
    // What this line claims is what applies to the clients that can actually
    // connect. The listener binds 127.0.0.1 only, and loopback is exempt from
    // the rate limiter and from the auth lockout (C-13, as on HTTP), so
    // neither is claimed. Permissions are the user's current ones on every
    // message; the password is checked once, at the handshake.
    std::cout << "[RPC-WEBSOCKET] WebSocket server started on 127.0.0.1:" << m_websocketPort
              << " (Basic auth at the handshake, Host + Origin allowlists, per-message permissions;"
              << " loopback clients are exempt from rate limits and lockout, as on HTTP;"
              << " a password change does not end an open connection)" << std::endl;
}

bool CRPCServer::InitializeWebSocket(uint16_t port, const std::vector<std::string>& allowedOrigins) {
    if (port == 0) {
        // WebSocket disabled
        return true;
    }
    // Held across the whole setup, the m_running check and the listener start
    // (R2-1): Start() and Stop() hold this mutex for their whole bodies, so the
    // listener can never start after a Stop() has begun. StartWebSocketListener()
    // and everything it calls take no lifecycle lock (checked), so no deadlock.
    std::lock_guard<std::mutex> lifecycle(m_lifecycleMutex);
    if (m_websocket_server) {
        return false;  // already initialized
    }
    m_websocketPort = port;

    // This listener's own loopback origins. No browser page can carry one:
    // the listener answers every request with a handshake response and never
    // serves a page. Some non-browser WebSocket clients send exactly this
    // Origin by default, and they still authenticate below.
    m_websocketOrigins.clear();
    for (const char* scheme : {"http", "https"}) {
        for (const char* host : {"127.0.0.1", "localhost", "[::1]"}) {
            m_websocketOrigins.insert(std::string(scheme) + "://" + host + ":" + std::to_string(port));
        }
    }
    for (const std::string& o : allowedOrigins) {
        std::string normalized;
        if (NormalizeWebSocketOrigin(o, normalized)) {
            m_websocketOrigins.insert(normalized);
            std::cout << "[RPC-WEBSOCKET] Allowed Origin: " << normalized << std::endl;
        } else {
            std::cerr << "[RPC-WEBSOCKET] WARNING: ignoring rpcwebsocketorigin='" << LogEscape(o)
                      << "': not a scheme://host[:port] origin (\"null\" and \"*\" are never allowed)"
                      << std::endl;
        }
    }

    m_websocket_server = std::make_unique<CWebSocketServer>(port);
    m_websocket_server->SetHandshakeCallback(
        [this](const std::string& raw, const CWebSocketServer::HandshakeRequest& request,
               const std::string& clientIP, CWebSocketServer::ClientSession& session,
               std::string& reject) {
            return CheckWebSocketHandshake(raw, request, clientIP, session, reject);
        });
    // The envelope is built by HandleWebSocketRPCMessage so a test can drive
    // the exact bytes this path sends (HandleWebSocketRPCMessageForTest).
    m_websocket_server->SetMessageCallback(
        [this](int connection_id, const CWebSocketServer::ClientSession& session,
               const std::string& message, bool is_text) {
            (void)is_text;
            bool close_after = false;
            try {
                m_websocket_server->SendToClient(
                    connection_id, HandleWebSocketRPCMessage(session, message, close_after), true);
            } catch (const std::exception& e) {
                // Same fallback the inline handler had if sending itself threw.
                m_websocket_server->SendToClient(
                    connection_id, SerializeResponse(RPCResponse::Error(-32700, e.what(), "")), true);
            }
            if (close_after) {
                m_websocket_server->CloseConnection(connection_id);
            }
        });

    // Started by Start(), after the RPC Host allowlist exists -- or now, if the
    // server is already running.
    if (m_running) {
        StartWebSocketListener();
        return m_websocket_server != nullptr;
    }
    return true;
}

rpc::TokenPageGate rpc::CheckTokenPageGate(bool publicAPI,
                                           const std::string& peerIP,
                                           bool hostValidatorReady,
                                           const HostValidator& hostValidator,
                                           const std::string& request) {
    if (publicAPI) return TokenPageGate::PublicApiDisabled;
    if (!HostValidator::IsLoopbackIP(peerIP)) return TokenPageGate::NonLoopbackPeer;
    if (!hostValidatorReady || !hostValidator.IsRequestLoopbackHost(request)) {
        return TokenPageGate::NonLoopbackHost;
    }
    return TokenPageGate::Allowed;
}

// The ONE place a page session token is created. "" if none can be.
std::string CRPCServer::MintPageToken() {
    if (!m_sessionTokens) return "";
    extern bool GetStrongRandBytes(uint8_t* buf, size_t len);
    std::vector<uint8_t> tok_bytes(32);
    if (!GetStrongRandBytes(tok_bytes.data(), tok_bytes.size())) return "";
    return m_sessionTokens->Mint(tok_bytes, static_cast<int64_t>(time(nullptr)));
}

std::string CRPCServer::TokenPageRefusal(rpc::TokenPageGate gate, const std::string& clientIP,
                                         const std::string& ui, const std::string& use,
                                         const std::string& event, const std::string& label) {
    std::string logText;
    std::string message;
    switch (gate) {
        case rpc::TokenPageGate::PublicApiDisabled:
            logText = label + " UI disabled on a --public-api node (token-minting page "
                      "not served on a network-bound bind)";
            message = "Forbidden: the " + ui + " is disabled on a public-API node. "
                      "SSH-tunnel to a loopback RPC to use the " + use + ".";
            break;
        case rpc::TokenPageGate::NonLoopbackPeer:
            logText = label + " HTML (token-minting) requested from a NON-LOOPBACK socket "
                      "peer; served to loopback peers only (Host header is not trusted "
                      "for this decision)";
            message = "Forbidden: the " + ui + " is served to loopback connections "
                      "only. Use an SSH tunnel for remote access.";
            break;
        case rpc::TokenPageGate::Allowed:
            // Not a refusal; the callers never ask. Fall through to the generic text.
        case rpc::TokenPageGate::NonLoopbackHost:
        default:
            logText = label + " HTML (token-minting) requested with non-loopback Host; "
                      "served loopback-only regardless of --rpcallowhost";
            message = "Forbidden: the " + ui + " is served on loopback only "
                      "(127.0.0.1/localhost). Use an SSH tunnel for remote access.";
            break;
    }
    if (m_logger) {
        m_logger->LogSecurityEvent(event, clientIP, "", logText);
    }
    // The arguments are string literals at every call site today; escape anyway
    // so a future caller cannot break the JSON envelope.
    const std::string body = "{\"error\":\"" + EscapeJSON(message) + "\",\"code\":-32600}";
    std::ostringstream oss;
    oss << "HTTP/1.1 403 Forbidden\r\n"
        << "Content-Type: application/json\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n"
        << "X-Content-Type-Options: nosniff\r\n"
        << "X-Frame-Options: DENY\r\n"
        << "\r\n"
        << body;
    return oss.str();
}

std::string CRPCServer::MintSessionTokenForTest() {
    return MintPageToken();
}

// ============================================================================
// BLOCK REPAIR COMMANDS (Bug #243 Fix - IBD stuck at height 242)
// ============================================================================

/**
 * RPC_CheckBlockDB - Check for missing or mismatched blocks in database
 *
 * Compares chainstate (height -> hash) with block database (hash -> block data)
 * to find blocks that are in chainstate but missing from the database.
 *
 * Usage: checkblockdb {}
 * Optional: checkblockdb {"start_height": 240, "end_height": 250}
 */
std::string CRPCServer::RPC_CheckBlockDB(const std::string& params) {
    if (!m_blockchain || !m_chainstate) {
        throw std::runtime_error("Blockchain or chainstate not initialized");
    }

    // Parse optional height range
    int start_height = 0;
    int end_height = m_chainstate->GetHeight();

    // Parse start_height if provided
    size_t start_pos = params.find("\"start_height\"");
    if (start_pos != std::string::npos) {
        size_t colon = params.find(":", start_pos);
        if (colon != std::string::npos) {
            std::string num_str;
            for (size_t i = colon + 1; i < params.size(); i++) {
                char c = params[i];
                if (std::isdigit(c)) num_str += c;
                else if (!num_str.empty()) break;
            }
            if (!num_str.empty()) start_height = std::stoi(num_str);  // amount-guard: not-an-amount: a block height range start, never a coin amount
        }
    }

    // Parse end_height if provided
    size_t end_pos = params.find("\"end_height\"");
    if (end_pos != std::string::npos) {
        size_t colon = params.find(":", end_pos);
        if (colon != std::string::npos) {
            std::string num_str;
            for (size_t i = colon + 1; i < params.size(); i++) {
                char c = params[i];
                if (std::isdigit(c)) num_str += c;
                else if (!num_str.empty()) break;
            }
            if (!num_str.empty()) end_height = std::stoi(num_str);  // amount-guard: not-an-amount: a block height range end, never a coin amount
        }
    }

    std::ostringstream oss;
    oss << "{\"chain_height\":" << m_chainstate->GetHeight() << ",";
    oss << "\"start_height\":" << start_height << ",";
    oss << "\"end_height\":" << end_height << ",";
    oss << "\"missing_blocks\":[";

    std::vector<int> missing_heights;

    // Walk the chain from tip backwards to find blocks at each height
    CBlockIndex* pindex = m_chainstate->GetTip();
    while (pindex && pindex->nHeight >= start_height) {
        if (pindex->nHeight <= end_height) {
            uint256 hash = pindex->GetBlockHash();
            CBlock block;

            if (!m_blockchain->ReadBlock(hash, block)) {
                // Block is in chainstate but NOT in block database
                missing_heights.push_back(pindex->nHeight);
            }
        }
        pindex = pindex->pprev;
    }

    // Sort heights in ascending order for output
    std::sort(missing_heights.begin(), missing_heights.end());

    for (size_t i = 0; i < missing_heights.size(); i++) {
        if (i > 0) oss << ",";
        oss << missing_heights[i];
    }

    oss << "],\"missing_count\":" << missing_heights.size() << "}";
    return oss.str();
}

/**
 * RPC_RepairBlocks - Find blocks stored under wrong hashes and re-store them
 *
 * This repairs the block database after fork recovery left blocks under wrong hashes.
 * For each block in the database:
 * 1. Read the block data
 * 2. Compute its canonical RandomX hash
 * 3. If not stored under the canonical hash, write it under the canonical hash
 *
 * Usage: repairblocks {}
 * Optional: repairblocks {"dry_run": true} to just report without fixing
 *
 * Amendment L1-D (the stored-bytes protocol, block_processing.cpp): the
 * canonical key is written ONLY through StoreCommittingBlockBytes, under
 * cs_main and then the block-bytes lock, like REPAIR. A body that does not
 * commit to its header is refused (it is never stored under the hash its
 * header names), and the bytes under a CONNECTED index are never changed (the
 * connected-key exclusion: whether the connected state was built from them
 * cannot be told here), even when nothing is stored under the key. Nor does it
 * change the bytes under a STAMPED index: a stamp may be cleared only by an
 * arrival that every arrival check accepted (ProcessNewBlock's REPAIR), and
 * this handler runs none of them. Bytes already stored under the canonical key
 * that are a committing body are left alone. A dry run reports the commitment
 * refusals; the connected and stamped refusals are decided under the locks, by
 * a real run only.
 */
std::string CRPCServer::RPC_RepairBlocks(const std::string& params) {
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }

    // Parse dry_run option
    bool dry_run = false;
    if (params.find("\"dry_run\"") != std::string::npos &&
        params.find("true") != std::string::npos) {
        dry_run = true;
    }

    std::cout << "[REPAIR] Starting block database repair (dry_run=" << dry_run << ")..." << std::endl;

    // Get all blocks currently in database
    std::vector<uint256> db_hashes;
    if (!m_blockchain->GetAllBlockHashes(db_hashes)) {
        throw std::runtime_error("Failed to enumerate blocks in database");
    }

    std::cout << "[REPAIR] Found " << db_hashes.size() << " blocks in database" << std::endl;

    int repaired = 0;
    int already_correct = 0;
    int already_present = 0;          // a committing body is already stored under the canonical key
    int refused_connected = 0;        // the canonical key's index is connected: never overwritten
    int refused_not_committing = 0;   // the body does not commit to its header: never stored
    int refused_stamped = 0;          // the canonical key's index is stamped: left to the arrival path
    int errors = 0;
    std::vector<std::pair<int, std::string>> repairs;  // height, old_hash

    for (const auto& stored_hash : db_hashes) {
        CBlock block;
        if (!m_blockchain->ReadBlock(stored_hash, block)) {
            errors++;
            continue;
        }

        // Compute the canonical RandomX hash
        uint256 canonical_hash = block.GetHash();

        if (canonical_hash == stored_hash) {
            already_correct++;
            continue;  // Block is stored under correct hash
        }

        // Block is stored under wrong hash!
        // Try to figure out the height by checking chainstate
        int height = -1;
        if (m_chainstate) {
            CBlockIndex* pindex = m_chainstate->GetBlockIndex(canonical_hash);
            if (pindex) {
                height = pindex->nHeight;
            }
        }

        std::cout << "[REPAIR] Block at height " << height
                  << " stored under " << stored_hash.GetHex().substr(0, 16) << "..."
                  << " but canonical hash is " << canonical_hash.GetHex().substr(0, 16) << "..."
                  << std::endl;

        if (!dry_run) {
            // Store under the canonical hash through the stored-bytes protocol.
            const StoredBytesAction act =
                StoreCommittingBlockBytes(*m_blockchain, canonical_hash, block,
                                          /*storeIfAbsent=*/true, StoredBytesCaller::MAINTENANCE);
            switch (act) {
                case StoredBytesAction::WRITTEN:
                case StoredBytesAction::REPLACED:
                case StoredBytesAction::STAMP_CLEAR_OWED:  // the bytes are stored; the stamp clear is retried
                    repaired++;
                    repairs.push_back({height, stored_hash.GetHex().substr(0, 16)});
                    std::cout << "[REPAIR] SUCCESS: Re-stored block at height " << height
                              << " under canonical hash (" << StoredBytesActionToString(act) << ")" << std::endl;
                    break;
                case StoredBytesAction::UNCHANGED:
                    already_present++;
                    break;
                case StoredBytesAction::REFUSED_CONNECTED:
                    refused_connected++;
                    std::cout << "[REPAIR] REFUSED: the index under the canonical hash is connected;"
                              << " its stored bytes are not changed" << std::endl;
                    break;
                case StoredBytesAction::REFUSED_STAMPED:
                    refused_stamped++;
                    std::cout << "[REPAIR] REFUSED: the index under the canonical hash is stamped;"
                              << " its bytes are left to the arrival path" << std::endl;
                    break;
                case StoredBytesAction::REFUSED_NOT_THIS_HASH:
                    errors++;
                    std::cout << "[REPAIR] REFUSED: the canonical hash is not the block's own hash,"
                              << " or the index under it names a different header" << std::endl;
                    break;
                case StoredBytesAction::REFUSED_NOT_COMMITTING:
                    refused_not_committing++;
                    std::cout << "[REPAIR] REFUSED: the block body does not commit to its header;"
                              << " it is not stored under the hash its header names" << std::endl;
                    break;
                default:
                    errors++;
                    std::cout << "[REPAIR] ERROR: Failed to write block at height " << height
                              << " (" << StoredBytesActionToString(act) << ")" << std::endl;
                    break;
            }
        } else {
            std::string commitErr;
            if (!BlockBodyCommitsToItsHeader(block, commitErr)) {
                refused_not_committing++;
            } else {
                repairs.push_back({height, stored_hash.GetHex().substr(0, 16)});
            }
        }
    }

    std::ostringstream oss;
    oss << "{\"dry_run\":" << (dry_run ? "true" : "false") << ",";
    oss << "\"total_blocks\":" << db_hashes.size() << ",";
    oss << "\"already_correct\":" << already_correct << ",";
    oss << "\"repaired\":" << (dry_run ? 0 : repaired) << ",";
    oss << "\"would_repair\":" << repairs.size() << ",";
    oss << "\"already_present\":" << already_present << ",";
    oss << "\"refused_connected\":" << refused_connected << ",";
    oss << "\"refused_not_committing\":" << refused_not_committing << ",";
    oss << "\"refused_stamped\":" << refused_stamped << ",";
    oss << "\"errors\":" << errors << ",";
    oss << "\"repairs\":[";

    for (size_t i = 0; i < repairs.size() && i < 20; i++) {  // Limit to first 20
        if (i > 0) oss << ",";
        oss << "{\"height\":" << repairs[i].first << ",\"old_hash\":\"" << repairs[i].second << "...\"}";
    }
    if (repairs.size() > 20) {
        oss << ",{\"note\":\"..." << (repairs.size() - 20) << " more...\"}";
    }

    oss << "]}";
    return oss.str();
}

/**
 * RPC_ScanBlockDB - Scan all blocks in database and show their properties
 *
 * This helps diagnose blocks stored under wrong hashes by showing:
 * - The hash under which each block is stored (DB key)
 * - The block's computed RandomX hash
 * - The block's previousblockhash (to determine chain position)
 * - Whether the block is orphaned (not in chainstate)
 *
 * Usage: scanblockdb {}
 * Optional: scanblockdb {"limit": 50} to limit results
 */
std::string CRPCServer::RPC_ScanBlockDB(const std::string& params) {
    if (!m_blockchain) {
        throw std::runtime_error("Blockchain not initialized");
    }

    // Parse limit option (default 100)
    int limit = 100;
    size_t limit_pos = params.find("\"limit\"");
    if (limit_pos != std::string::npos) {
        size_t colon = params.find(":", limit_pos);
        if (colon != std::string::npos) {
            std::string num_str;
            for (size_t i = colon + 1; i < params.size(); i++) {
                char c = params[i];
                if (std::isdigit(c)) num_str += c;
                else if (!num_str.empty()) break;
            }
            if (!num_str.empty()) limit = std::stoi(num_str);  // amount-guard: not-an-amount: a row count limit, never a coin amount
        }
    }

    std::cout << "[SCAN] Scanning block database (limit=" << limit << ")..." << std::endl;

    // Get all blocks in database
    std::vector<uint256> db_hashes;
    if (!m_blockchain->GetAllBlockHashes(db_hashes)) {
        throw std::runtime_error("Failed to enumerate blocks in database");
    }

    std::cout << "[SCAN] Found " << db_hashes.size() << " blocks in database" << std::endl;

    std::ostringstream oss;
    oss << "{\"total_in_db\":" << db_hashes.size() << ",";
    oss << "\"scanned\":" << std::min((int)db_hashes.size(), limit) << ",";
    oss << "\"blocks\":[";

    int count = 0;
    int orphans = 0;
    int hash_mismatches = 0;

    for (const auto& stored_hash : db_hashes) {
        if (count >= limit) break;

        CBlock block;
        if (!m_blockchain->ReadBlock(stored_hash, block)) {
            continue;
        }

        // Compute canonical hash
        uint256 canonical_hash = block.GetHash();
        bool hash_matches = (canonical_hash == stored_hash);

        // Check if block is in chainstate
        bool in_chainstate = false;
        int chainstate_height = -1;
        if (m_chainstate) {
            CBlockIndex* pindex = m_chainstate->GetBlockIndex(canonical_hash);
            if (pindex) {
                in_chainstate = true;
                chainstate_height = pindex->nHeight;
            }
        }

        if (!in_chainstate) orphans++;
        if (!hash_matches) hash_mismatches++;

        if (count > 0) oss << ",";
        oss << "{";
        oss << "\"stored_hash\":\"" << stored_hash.GetHex().substr(0, 16) << "...\",";
        oss << "\"canonical_hash\":\"" << canonical_hash.GetHex().substr(0, 16) << "...\",";
        oss << "\"prev_hash\":\"" << block.hashPrevBlock.GetHex().substr(0, 16) << "...\",";
        oss << "\"hash_matches\":" << (hash_matches ? "true" : "false") << ",";
        oss << "\"in_chainstate\":" << (in_chainstate ? "true" : "false");
        if (in_chainstate) {
            oss << ",\"height\":" << chainstate_height;
        }
        oss << "}";

        count++;
    }

    oss << "],";
    oss << "\"orphans\":" << orphans << ",";
    oss << "\"hash_mismatches\":" << hash_mismatches << "}";

    std::cout << "[SCAN] Complete. Orphans=" << orphans << ", Hash mismatches=" << hash_mismatches << std::endl;

    return oss.str();
}

/**
 * RPC_RequestBlocks - Request specific blocks from ALL connected peers
 *
 * This broadcasts GETDATA requests to every connected peer for the specified blocks.
 * Useful for recovering missing blocks if any peer on the network has them.
 *
 * Usage: requestblocks {"heights": [243, 244]}
 * Or:    requestblocks {"hashes": ["0000000138b95d1e..."]}
 */
std::string CRPCServer::RPC_RequestBlocks(const std::string& params) {
    extern NodeContext g_node_context;

    if (!g_node_context.connman || !g_node_context.message_processor || !g_node_context.peer_manager) {
        throw std::runtime_error("Network not initialized");
    }

    std::vector<uint256> hashes_to_request;

    // Parse heights array if provided
    size_t heights_pos = params.find("\"heights\"");
    if (heights_pos != std::string::npos && m_chainstate) {
        // Extract heights array
        size_t bracket_start = params.find("[", heights_pos);
        size_t bracket_end = params.find("]", bracket_start);
        if (bracket_start != std::string::npos && bracket_end != std::string::npos) {
            std::string heights_str = params.substr(bracket_start + 1, bracket_end - bracket_start - 1);
            // Parse comma-separated heights
            std::string num_str;
            for (char c : heights_str) {
                if (std::isdigit(c)) {
                    num_str += c;
                } else if (!num_str.empty()) {
                    int height = std::stoi(num_str);  // amount-guard: not-an-amount: a block height, never a coin amount
                    // Get hash for this height from chainstate
                    CBlockIndex* pindex = m_chainstate->GetTip();
                    while (pindex && pindex->nHeight > height) {
                        pindex = pindex->pprev;
                    }
                    if (pindex && pindex->nHeight == height) {
                        hashes_to_request.push_back(pindex->GetBlockHash());
                        std::cout << "[REQUEST] Height " << height << " -> hash "
                                  << pindex->GetBlockHash().GetHex().substr(0, 16) << "..." << std::endl;
                    } else {
                        std::cout << "[REQUEST] Height " << height << " not in chainstate" << std::endl;
                    }
                    num_str.clear();
                }
            }
            if (!num_str.empty()) {
                int height = std::stoi(num_str);  // amount-guard: not-an-amount: a block height, never a coin amount
                CBlockIndex* pindex = m_chainstate->GetTip();
                while (pindex && pindex->nHeight > height) {
                    pindex = pindex->pprev;
                }
                if (pindex && pindex->nHeight == height) {
                    hashes_to_request.push_back(pindex->GetBlockHash());
                    std::cout << "[REQUEST] Height " << height << " -> hash "
                              << pindex->GetBlockHash().GetHex().substr(0, 16) << "..." << std::endl;
                }
            }
        }
    }

    // Parse hashes array if provided
    size_t hashes_pos = params.find("\"hashes\"");
    if (hashes_pos != std::string::npos) {
        size_t bracket_start = params.find("[", hashes_pos);
        size_t bracket_end = params.find("]", bracket_start);
        if (bracket_start != std::string::npos && bracket_end != std::string::npos) {
            std::string hashes_str = params.substr(bracket_start + 1, bracket_end - bracket_start - 1);
            // Parse comma-separated hashes (in quotes)
            size_t pos = 0;
            while ((pos = hashes_str.find("\"", pos)) != std::string::npos) {
                size_t end = hashes_str.find("\"", pos + 1);
                if (end != std::string::npos) {
                    std::string hash_hex = hashes_str.substr(pos + 1, end - pos - 1);
                    uint256 hash;
                    hash.SetHex(hash_hex);
                    if (!hash.IsNull()) {
                        hashes_to_request.push_back(hash);
                        std::cout << "[REQUEST] Hash " << LogEscape(hash_hex.substr(0, 16)) << "..." << std::endl;
                    }
                    pos = end + 1;
                } else {
                    break;
                }
            }
        }
    }

    if (hashes_to_request.empty()) {
        throw std::runtime_error("No blocks to request. Use {\"heights\": [243, 244]} or {\"hashes\": [\"...\"]}");
    }

    // Build GETDATA message
    std::vector<NetProtocol::CInv> getdata;
    for (const auto& hash : hashes_to_request) {
        getdata.emplace_back(NetProtocol::MSG_BLOCK_INV, hash);
    }

    CNetMessage msg = g_node_context.message_processor->CreateGetDataMessage(getdata);

    // Send to ALL connected peers
    auto peers = g_node_context.peer_manager->GetConnectedPeers();
    int sent_count = 0;

    std::cout << "[REQUEST] Sending GETDATA for " << hashes_to_request.size()
              << " blocks to " << peers.size() << " peers..." << std::endl;

    for (const auto& peer : peers) {
        if (!peer) continue;
        g_node_context.connman->PushMessage(peer->id, msg);
        sent_count++;
        std::cout << "[REQUEST] Sent to peer " << peer->id << std::endl;
    }

    std::ostringstream oss;
    oss << "{\"blocks_requested\":" << hashes_to_request.size() << ",";
    oss << "\"peers_contacted\":" << sent_count << ",";
    oss << "\"hashes\":[";
    for (size_t i = 0; i < hashes_to_request.size(); i++) {
        if (i > 0) oss << ",";
        oss << "\"" << hashes_to_request[i].GetHex().substr(0, 16) << "...\"";
    }
    oss << "]}";

    return oss.str();
}

// ============================================================================
// x402 Payment Protocol RPC Methods
// ============================================================================

// The top-level "amount" of the params object, in whole ions (x402 amounts are ions, not coins).
// The request body was parsed and re-written by nlohmann before the handler ran, so each key
// has one value and the amount is read by value, never by scanning the text. No amount (or
// params that are not an object) reads as 0, which the callers refuse as not positive.
static int64_t ReadX402IonsParam(const std::string& params) {
    try {
        const nlohmann::json obj = nlohmann::json::parse(params);
        if (obj.is_object() && obj.contains("amount")) {
            return RPCUtil::IonsFromJson(obj["amount"], "amount");
        }
    } catch (const nlohmann::json::exception&) {
        // Not JSON: no amount, refused by the caller
    }
    return 0;
}

std::string CRPCServer::RPC_VerifyX402Payment(const std::string& params) {
    if (!m_x402_facilitator) {
        throw std::runtime_error("x402 facilitator not available (DilV only)");
    }

    // Parse params: {"rawTransaction":"hex", "recipient":"addr", "amount":ions}
    std::string rawTx, recipient;
    int64_t amount = 0;

    // Extract rawTransaction
    size_t pos = params.find("\"rawTransaction\"");
    if (pos == std::string::npos) {
        pos = params.find("\"rawtx\"");  // Also accept short form
    }
    if (pos != std::string::npos) {
        size_t colon = params.find(':', pos);
        size_t q1 = params.find('"', colon);
        size_t q2 = params.find('"', q1 + 1);
        if (q1 != std::string::npos && q2 != std::string::npos) {
            rawTx = params.substr(q1 + 1, q2 - q1 - 1);
        }
    }
    if (rawTx.empty()) {
        throw std::runtime_error("Missing rawTransaction parameter");
    }

    // Extract recipient
    pos = params.find("\"recipient\"");
    if (pos != std::string::npos) {
        size_t colon = params.find(':', pos);
        size_t q1 = params.find('"', colon);
        size_t q2 = params.find('"', q1 + 1);
        if (q1 != std::string::npos && q2 != std::string::npos) {
            recipient = params.substr(q1 + 1, q2 - q1 - 1);
        }
    }
    if (recipient.empty()) {
        throw std::runtime_error("Missing recipient parameter");
    }

    // Read the amount by value (whole ions); a refusal throws "Invalid amount for 'amount': ...".
    amount = ReadX402IonsParam(params);
    if (amount <= 0) {
        throw std::runtime_error("Amount must be positive (in volts)");
    }

    x402::VerifyResult result;
    m_x402_facilitator->GetVMA().VerifyPayment(rawTx, recipient, amount, result);
    return result.ToJSON();
}

std::string CRPCServer::RPC_SettleX402Payment(const std::string& params) {
    if (!m_x402_facilitator) {
        throw std::runtime_error("x402 facilitator not available (DilV only)");
    }

    // Parse params (same format as verify)
    std::string rawTx, recipient;
    int64_t amount = 0;

    size_t pos = params.find("\"rawTransaction\"");
    if (pos == std::string::npos) pos = params.find("\"rawtx\"");
    if (pos != std::string::npos) {
        size_t colon = params.find(':', pos);
        size_t q1 = params.find('"', colon);
        size_t q2 = params.find('"', q1 + 1);
        if (q1 != std::string::npos && q2 != std::string::npos)
            rawTx = params.substr(q1 + 1, q2 - q1 - 1);
    }
    if (rawTx.empty()) throw std::runtime_error("Missing rawTransaction parameter");

    pos = params.find("\"recipient\"");
    if (pos != std::string::npos) {
        size_t colon = params.find(':', pos);
        size_t q1 = params.find('"', colon);
        size_t q2 = params.find('"', q1 + 1);
        if (q1 != std::string::npos && q2 != std::string::npos)
            recipient = params.substr(q1 + 1, q2 - q1 - 1);
    }
    if (recipient.empty()) throw std::runtime_error("Missing recipient parameter");

    amount = ReadX402IonsParam(params);
    if (amount <= 0) throw std::runtime_error("Amount must be positive (in volts)");

    x402::SettlementResult result;
    m_x402_facilitator->GetVMA().SettlePayment(rawTx, recipient, amount, result);
    return result.ToJSON();
}

std::string CRPCServer::RPC_GetX402Info(const std::string& params) {
    if (!m_x402_facilitator) {
        throw std::runtime_error("x402 facilitator not available (DilV only)");
    }

    x402::FacilitatorInfo info;
    info.version = "2.0";
    info.schemes = {"exact"};
    info.networks = {x402::NETWORK_ID};
    info.assets = {x402::ASSET_ID};
    info.micropaymentThreshold = m_x402_facilitator->GetVMA().GetMicropaymentThreshold();
    info.vmaEnabled = true;
    return info.ToJSON();
}

// ============================================================================
// Data directory / swap store
// ============================================================================

void CRPCServer::SetDataDir(const std::string& dataDir) {
    m_dataDir = dataDir;
    if (!m_dataDir.empty()) {
        std::string swap_file = m_dataDir + "/swaps.json";
        m_swapStore.SetPath(swap_file);
        m_swapStore.Load();
    }
}

// ============================================================================
// Chain Management RPC Commands (Bug #272)
// ============================================================================

std::string CRPCServer::RPC_InvalidateBlock(const std::string& params) {
    extern NodeContext g_node_context;

    if (!m_chainstate || !m_blockchain) {
        throw std::runtime_error("Chain not initialized");
    }

    // Parse blockhash parameter
    // Accept either {"blockhash":"hex"} or {"height":N}
    std::string blockHashHex;
    int targetHeight = -1;

    size_t hash_pos = params.find("\"blockhash\"");
    if (hash_pos != std::string::npos) {
        size_t colon = params.find(":", hash_pos);
        size_t quote1 = params.find("\"", colon + 1);
        size_t quote2 = params.find("\"", quote1 + 1);
        if (quote1 != std::string::npos && quote2 != std::string::npos) {
            blockHashHex = params.substr(quote1 + 1, quote2 - quote1 - 1);
        }
    }

    size_t height_pos = params.find("\"height\"");
    if (height_pos != std::string::npos) {
        size_t colon = params.find(":", height_pos);
        std::string num;
        for (size_t i = colon + 1; i < params.size(); i++) {
            if (std::isdigit(params[i])) num += params[i];
            else if (!num.empty()) break;
        }
        if (!num.empty()) targetHeight = std::stoi(num);  // amount-guard: not-an-amount: a target block height, never a coin amount
    }

    if (blockHashHex.empty() && targetHeight < 0) {
        throw std::runtime_error("invalidateblock requires \"blockhash\" or \"height\" parameter");
    }

    // If height provided, resolve to parent height (disconnect TO height-1)
    if (targetHeight >= 0) {
        int currentHeight = m_chainstate->GetHeight();
        if (targetHeight > currentHeight) {
            throw std::runtime_error("Height " + std::to_string(targetHeight) + " is above current tip " + std::to_string(currentHeight));
        }
        if (targetHeight <= 0) {
            throw std::runtime_error("Cannot invalidate genesis block");
        }
        // Disconnect to one block BEFORE the target (invalidate the target and everything above)
        int disconnectTo = targetHeight - 1;

        std::cout << "[RPC] invalidateblock: disconnecting from height " << currentHeight
                  << " to " << disconnectTo << " (" << (currentHeight - disconnectTo) << " blocks)" << std::endl;

        // Operator carve-out (REORG_DEPTH_FINALITY_DESIGN §6.3): invalidateblock is
        // an explicit operator action => allowDeep=true bypasses the automatic
        // reorg-depth cap. Still bounded by the checkpoint floor in DisconnectToHeight.
        int disconnected = m_chainstate->DisconnectToHeight(disconnectTo, *m_blockchain,
                                                            /*batchSize=*/100, /*allowDeep=*/true);
        if (disconnected < 0) {
            throw std::runtime_error("DisconnectToHeight failed");
        }

        // Clear stale headers and tracker state above disconnect point
        int newHeight = m_chainstate->GetHeight();
        uint256 newTipHash;
        CBlockIndex* pNewTip = m_chainstate->GetTip();
        if (pNewTip) newTipHash = pNewTip->GetBlockHash();

        if (g_node_context.headers_manager)
            g_node_context.headers_manager->ClearAboveHeight(disconnectTo, newTipHash);
        if (g_node_context.block_fetcher)
            g_node_context.block_fetcher->ClearAboveHeight(disconnectTo);
        if (g_node_context.block_tracker)
            g_node_context.block_tracker->ClearAboveHeight(disconnectTo);

        // Reset fork detection state so IBD can re-sync
        if (g_node_context.sync_coordinator) {
            ForkManager::GetInstance().OperatorReset(g_node_context, "invalidateblock");
        }

        std::ostringstream oss;
        oss << "{\"disconnected\":" << disconnected
            << ",\"new_height\":" << newHeight
            << ",\"new_tip\":\"" << newTipHash.GetHex() << "\"}";
        return oss.str();
    }

    // Hash-based invalidation: find block and disconnect to its parent
    uint256 blockHash;
    blockHash.SetHex(blockHashHex);
    CBlockIndex* pindex = m_chainstate->GetBlockIndex(blockHash);
    if (!pindex) {
        throw std::runtime_error("Block not found in chainstate: " + blockHashHex);
    }

    int blockHeight = pindex->nHeight;
    int disconnectTo = blockHeight - 1;
    int currentHeight = m_chainstate->GetHeight();

    if (blockHeight > currentHeight) {
        // Block exists in index but is not on active chain - just mark it
        std::ostringstream oss;
        oss << "{\"status\":\"block_not_on_active_chain\",\"height\":" << blockHeight << "}";
        return oss.str();
    }

    std::cout << "[RPC] invalidateblock: disconnecting from height " << currentHeight
              << " to " << disconnectTo << " (" << (currentHeight - disconnectTo) << " blocks)" << std::endl;

    // Operator carve-out (REORG_DEPTH_FINALITY_DESIGN §6.3): explicit operator
    // invalidateblock => allowDeep=true. Still checkpoint-floor bounded.
    int disconnected = m_chainstate->DisconnectToHeight(disconnectTo, *m_blockchain,
                                                        /*batchSize=*/100, /*allowDeep=*/true);
    if (disconnected < 0) {
        throw std::runtime_error("DisconnectToHeight failed");
    }

    int newHeight = m_chainstate->GetHeight();
    uint256 newTipHash;
    CBlockIndex* pNewTip = m_chainstate->GetTip();
    if (pNewTip) newTipHash = pNewTip->GetBlockHash();

    if (g_node_context.headers_manager)
        g_node_context.headers_manager->ClearAboveHeight(disconnectTo, newTipHash);
    if (g_node_context.block_fetcher)
        g_node_context.block_fetcher->ClearAboveHeight(disconnectTo);
    if (g_node_context.block_tracker)
        g_node_context.block_tracker->ClearAboveHeight(disconnectTo);

    if (g_node_context.sync_coordinator) {
        ForkManager::GetInstance().OperatorReset(g_node_context, "invalidateblock");
    }

    std::ostringstream oss;
    oss << "{\"disconnected\":" << disconnected
        << ",\"new_height\":" << newHeight
        << ",\"new_tip\":\"" << newTipHash.GetHex() << "\"}";
    return oss.str();
}

std::string CRPCServer::RPC_ReconsiderBlock(const std::string& params) {
    // ReconsiderBlock removes the BLOCK_FAILED_VALID flag from a block,
    // allowing it to be reconsidered for chain activation.
    // For now, just clear fork detection state and let IBD re-sync.
    extern NodeContext g_node_context;

    ForkManager::GetInstance().OperatorReset(g_node_context, "reconsiderblock");

    // Reset IBD coordinator fork state
    if (g_node_context.sync_coordinator) {
        // Trigger fresh fork detection by clearing the detected flag
        std::cout << "[RPC] reconsiderblock: clearing fork detection state" << std::endl;
    }

    return "{\"status\":\"fork_state_cleared\"}";
}

// ============================================================================
// HTLC (Hash Time-Locked Contract) RPC Commands
// ============================================================================

std::string CRPCServer::RPC_GeneratePreimage(const std::string& params) {
    // No parameters needed
    std::vector<uint8_t> preimage = GeneratePreimage();
    std::vector<uint8_t> hash = HashPreimage(preimage);

    std::ostringstream oss;
    oss << "{";
    oss << "\"preimage\":\"" << HexStr(preimage) << "\",";
    oss << "\"hash\":\"" << HexStr(hash) << "\"";
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_CreateHTLC(const std::string& params) {
    if (!m_wallet) throw std::runtime_error("Wallet not initialized");
    if (!m_mempool) throw std::runtime_error("Mempool not initialized");
    if (!m_utxo_set) throw std::runtime_error("UTXO set not initialized");
    if (!m_chainstate) throw std::runtime_error("Chain state not initialized");

    if (m_wallet->IsCrypted() && m_wallet->IsLocked()) {
        throw std::runtime_error("Wallet is encrypted and locked. Unlock with walletpassphrase first.");
    }

    // Check script V2 activation
    if (!Dilithion::g_chainParams) {
        throw std::runtime_error("Chain parameters not initialized");
    }
    unsigned int currentHeight = m_chainstate->GetHeight();
    if (static_cast<int>(currentHeight) < Dilithion::g_chainParams->scriptV2ActivationHeight) {
        throw std::runtime_error("HTLC not yet activated (activates at height " +
            std::to_string(Dilithion::g_chainParams->scriptV2ActivationHeight) + ")");
    }

    // Parse parameters: {"amount": 1.5, "recipient_address": "D...", "hash_lock": "hex64", "timeout_blocks": 144}
    // Also supports array: [amount, "recipient_address", "hash_lock_hex", timeout_blocks]
    CAmount amount = 0;
    std::string recipient_str;
    std::string hash_lock_hex;
    uint32_t timeout_blocks = 0;

    if (!params.empty() && params[0] == '[') {
        try {
            nlohmann::json arr = nlohmann::json::parse(params);
            if (arr.is_array() && arr.size() >= 4) {
                // Number or text, read exactly (a refusal throws "Invalid amount for 'amount': ...").
                amount = RPCUtil::AmountFromJson(arr[0], "amount");
                if (arr[1].is_string()) recipient_str = arr[1].get<std::string>();
                if (arr[2].is_string()) hash_lock_hex = arr[2].get<std::string>();
                if (arr[3].is_number()) timeout_blocks = arr[3].get<uint32_t>();
            }
        } catch (const nlohmann::json::parse_error&) {}
    }

    if (amount == 0) {
        // Object format
        size_t pos;
        // The request body was parsed and re-written by nlohmann before this handler ran,
        // so read the key by value, never by scanning the text.
        try {
            const nlohmann::json obj = nlohmann::json::parse(params);
            if (obj.is_object() && obj.contains("amount")) {
                amount = RPCUtil::AmountFromJson(obj["amount"], "amount");
            }
        } catch (const nlohmann::json::exception&) {
            // Not JSON: no amount, refused below
        }

        pos = params.find("\"recipient_address\"");
        if (pos != std::string::npos) {
            size_t colon = params.find(":", pos);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                recipient_str = params.substr(q1 + 1, q2 - q1 - 1);
        }

        pos = params.find("\"hash_lock\"");
        if (pos != std::string::npos) {
            size_t colon = params.find(":", pos);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                hash_lock_hex = params.substr(q1 + 1, q2 - q1 - 1);
        }

        pos = params.find("\"timeout_blocks\"");
        if (pos != std::string::npos) {
            size_t colon = params.find(":", pos);
            size_t num_start = colon + 1;
            while (num_start < params.size() && isspace(params[num_start])) num_start++;
            size_t num_end = num_start;
            while (num_end < params.size() && isdigit(params[num_end])) num_end++;
            if (num_end > num_start) {
                timeout_blocks = SafeParseUInt32(params.substr(num_start, num_end - num_start), 1, 100000);
            }
        }
    }

    if (amount <= 0) throw std::runtime_error("Missing or invalid amount");
    if (recipient_str.empty()) throw std::runtime_error("Missing recipient_address");
    if (hash_lock_hex.empty()) throw std::runtime_error("Missing hash_lock");
    if (timeout_blocks == 0) throw std::runtime_error("Missing or invalid timeout_blocks");

    if (amount <= 0) throw std::runtime_error("Amount must be positive");
    if (amount < DUST_THRESHOLD) throw std::runtime_error("Amount below dust threshold");

    // Parse hash_lock
    std::vector<uint8_t> hash_lock = ParseHex(hash_lock_hex);
    if (hash_lock.size() != 32) {
        throw std::runtime_error("hash_lock must be 64 hex characters (32 bytes)");
    }

    // Validate recipient address and extract pubkey hash
    CDilithiumAddress recipient_address;
    if (!ValidateAddress(recipient_str, recipient_address)) {
        throw std::runtime_error("Invalid recipient address: " + recipient_str);
    }
    std::vector<uint8_t> claim_pubkey_hash = CWallet::GetPubKeyHashFromAddress(recipient_address);
    if (claim_pubkey_hash.size() != 20) {
        throw std::runtime_error("Failed to extract recipient pubkey hash");
    }

    // Get our refund address (sender's address)
    std::vector<uint8_t> refund_pubkey_hash = m_wallet->GetPubKeyHash();
    if (refund_pubkey_hash.size() != 20) {
        throw std::runtime_error("Failed to get wallet pubkey hash for refund");
    }

    // Build HTLC parameters
    uint32_t timeout_height = currentHeight + timeout_blocks;
    HTLCParameters htlc_params;
    htlc_params.hash_lock = hash_lock;
    htlc_params.claim_pubkey_hash = claim_pubkey_hash;
    htlc_params.refund_pubkey_hash = refund_pubkey_hash;
    htlc_params.timeout_height = timeout_height;

    // Create HTLC locking script
    CScript htlc_script = CreateHTLCScript(htlc_params);
    std::vector<uint8_t> scriptPubKey(htlc_script.begin(), htlc_script.end());

    // Estimate fee
    size_t est_size = Consensus::EstimateDilithiumTxSize(2, 2);
    CAmount fee = Consensus::CalculateMinFee(est_size);

    // Create transaction with HTLC scriptPubKey
    CTransactionRef tx;
    std::string error;
    if (!m_wallet->CreateTransactionToScript(scriptPubKey, amount, fee, *m_utxo_set, currentHeight, 0, tx, error)) {
        throw std::runtime_error("Failed to create HTLC transaction: " + error);
    }

    // Broadcast
    if (!m_wallet->SendTransaction(tx, *m_mempool, *m_utxo_set, currentHeight, error)) {
        throw std::runtime_error("Failed to broadcast HTLC transaction: " + error);
    }

    // Calculate actual fee
    CAmount actual_fee = 0;
    for (const auto& vin : tx->vin) {
        CUTXOEntry entry;
        if (m_utxo_set->GetUTXO(vin.prevout, entry)) {
            actual_fee += entry.out.nValue;
        }
    }
    for (const auto& vout : tx->vout) {
        actual_fee -= vout.nValue;
    }

    uint256 txid = tx->GetHash();
    std::ostringstream oss;
    oss << "{";
    oss << "\"txid\":\"" << txid.GetHex() << "\",";
    oss << "\"timeout_height\":" << timeout_height << ",";
    oss << "\"amount\":" << FormatAmount(amount) << ",";
    oss << "\"fee\":" << FormatAmount(actual_fee > 0 ? actual_fee : fee);
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_ClaimHTLC(const std::string& params) {
    if (!m_wallet) throw std::runtime_error("Wallet not initialized");
    if (!m_mempool) throw std::runtime_error("Mempool not initialized");
    if (!m_utxo_set) throw std::runtime_error("UTXO set not initialized");
    if (!m_chainstate) throw std::runtime_error("Chain state not initialized");

    if (m_wallet->IsCrypted() && m_wallet->IsLocked()) {
        throw std::runtime_error("Wallet is encrypted and locked. Unlock with walletpassphrase first.");
    }

    if (!Dilithion::g_chainParams) {
        throw std::runtime_error("Chain parameters not initialized");
    }

    // Parse parameters: {"htlc_txid": "hex", "htlc_vout": 0, "preimage": "hex"}
    std::string txid_hex;
    uint32_t vout_n = 0;
    std::string preimage_hex;

    if (!params.empty() && params[0] == '[') {
        try {
            nlohmann::json arr = nlohmann::json::parse(params);
            if (arr.is_array() && arr.size() >= 3) {
                if (arr[0].is_string()) txid_hex = arr[0].get<std::string>();
                if (arr[1].is_number()) vout_n = arr[1].get<uint32_t>();
                if (arr[2].is_string()) preimage_hex = arr[2].get<std::string>();
            }
        } catch (const nlohmann::json::parse_error&) {}
    }

    if (txid_hex.empty()) {
        size_t pos = params.find("\"htlc_txid\"");
        if (pos != std::string::npos) {
            size_t colon = params.find(":", pos);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                txid_hex = params.substr(q1 + 1, q2 - q1 - 1);
        }

        size_t pos2 = params.find("\"htlc_vout\"");
        if (pos2 != std::string::npos) {
            size_t colon = params.find(":", pos2);
            size_t num_start = colon + 1;
            while (num_start < params.size() && isspace(params[num_start])) num_start++;
            size_t num_end = num_start;
            while (num_end < params.size() && isdigit(params[num_end])) num_end++;
            if (num_end > num_start)
                vout_n = SafeParseUInt32(params.substr(num_start, num_end - num_start), 0, UINT32_MAX);
        }

        size_t pos3 = params.find("\"preimage\"");
        if (pos3 != std::string::npos) {
            size_t colon = params.find(":", pos3);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                preimage_hex = params.substr(q1 + 1, q2 - q1 - 1);
        }
    }

    if (txid_hex.empty()) throw std::runtime_error("Missing htlc_txid");
    if (preimage_hex.empty()) throw std::runtime_error("Missing preimage");

    // Parse txid
    if (txid_hex.length() != 64) throw std::runtime_error("htlc_txid must be 64 hex characters");
    uint256 htlc_txid;
    htlc_txid.SetHex(txid_hex);

    // Parse preimage
    std::vector<uint8_t> preimage = ParseHex(preimage_hex);
    if (preimage.size() != 32) {
        throw std::runtime_error("preimage must be 64 hex characters (32 bytes)");
    }

    // Look up the HTLC UTXO
    COutPoint htlc_outpoint(htlc_txid, vout_n);
    if (IsUndoRangeOutpoint(htlc_outpoint)) {
        throw std::runtime_error("HTLC funding output is in the reserved range (tier G11); it cannot be claimed or refunded");
    }
    CUTXOEntry htlc_entry;
    if (!m_utxo_set->GetUTXO(htlc_outpoint, htlc_entry)) {
        throw std::runtime_error("HTLC UTXO not found (txid:" + txid_hex + " vout:" + std::to_string(vout_n) + ")");
    }

    // Decode HTLC script
    CScript htlc_script(htlc_entry.out.scriptPubKey.begin(), htlc_entry.out.scriptPubKey.end());
    HTLCParameters htlc_params;
    if (!DecodeHTLCScript(htlc_script, htlc_params)) {
        throw std::runtime_error("Output is not a valid HTLC script");
    }

    // Verify preimage matches hash_lock
    std::vector<uint8_t> preimage_hash = HashPreimage(preimage);
    if (preimage_hash != htlc_params.hash_lock) {
        throw std::runtime_error("Preimage does not match HTLC hash_lock");
    }

    // Find our key matching claim_pubkey_hash
    CKey claim_key;
    bool found_key = false;
    {
        // Iterate wallet addresses to find key matching claim_pubkey_hash
        std::vector<CDilithiumAddress> addresses = m_wallet->GetAddresses();
        for (const auto& addr : addresses) {
            CKey key;
            if (m_wallet->GetKey(addr, key)) {
                std::vector<uint8_t> key_hash = WalletCrypto::HashPubKey(key.vchPubKey);
                if (key_hash == htlc_params.claim_pubkey_hash) {
                    claim_key = key;
                    found_key = true;
                    break;
                }
            }
        }
    }
    if (!found_key) {
        throw std::runtime_error("Wallet does not contain the claim key for this HTLC");
    }

    unsigned int currentHeight = m_chainstate->GetHeight();
    CAmount htlc_amount = htlc_entry.out.nValue;

    // Build the claim transaction
    CTransaction claim_tx;
    claim_tx.nVersion = 2;
    claim_tx.nLockTime = 0;

    CTxIn claim_input(htlc_outpoint);
    claim_tx.vin.push_back(std::move(claim_input));

    // Output: send to our wallet (P2PKH)
    std::vector<uint8_t> our_hash = m_wallet->GetPubKeyHash();
    if (our_hash.empty()) throw std::runtime_error("Failed to get wallet address");
    std::vector<uint8_t> output_script = WalletCrypto::CreateScriptPubKey(our_hash);

    // Calculate fee for HTLC claim tx (~5400 bytes: sig + pubkey + preimage + opcode)
    size_t est_claim_size = Consensus::EstimateDilithiumTxSize(1, 1) + 40; // Extra for preimage + opcodes
    CAmount claim_fee = Consensus::CalculateMinFee(est_claim_size);
    CAmount claim_output = htlc_amount - claim_fee;
    if (claim_output <= 0) throw std::runtime_error("HTLC amount too small to cover claim fee");

    CTxOut claim_output_tx(claim_output, std::move(output_script));
    claim_tx.vout.push_back(std::move(claim_output_tx));

    // Sign: compute signature message (same algorithm as wallet SignTransaction)
    // via the single-source builder — byte-identical to the prior open-coded
    // 44-byte form. Input index = 0 for the HTLC claim's single input.
    // The sign-and-apply step is one unit so a claim whose id falls in the reserved
    // range (tier G11) can be signed again; the signed message excludes the scriptSig.
    std::string sign_error;
    auto sign_claim = [&](CTransaction& t) -> bool {
        uint256 signing_hash = t.GetSigningHash();
        uint32_t chain_id = Dilithion::g_chainParams->chainID;
        uint32_t version = t.nVersion;

        uint8_t sig_hash[32];
        Consensus::ComputeSighash(signing_hash, /*input_idx=*/0, version, chain_id, sig_hash);

        // Sign with Dilithium3
        std::vector<uint8_t> signature;
        if (!WalletCrypto::Sign(claim_key, sig_hash, 32, signature)) {
            sign_error = "Failed to sign HTLC claim transaction";
            return false;
        }

        // Build HTLC claim scriptSig: <signature> <pubkey> <preimage> OP_TRUE
        CScript claim_scriptSig = CreateHTLCClaimScript(signature, claim_key.vchPubKey, preimage);
        t.vin[0].scriptSig = std::vector<uint8_t>(claim_scriptSig.begin(), claim_scriptSig.end());
        return true;
    };
    if (!sign_claim(claim_tx) ||
        !ResignWhileIdReserved(claim_tx,
                               [](const CTransaction& t) { return IsUndoRangeTxid(t.ComputeHash()); },
                               sign_claim, sign_error)) {
        throw std::runtime_error(sign_error);
    }

    // Broadcast
    CTransactionRef claim_ref = MakeTransactionRef(std::move(claim_tx));
    std::string error;
    if (!m_wallet->SendTransaction(claim_ref, *m_mempool, *m_utxo_set, currentHeight, error)) {
        throw std::runtime_error("Failed to broadcast claim transaction: " + error);
    }

    uint256 claim_txid = claim_ref->GetHash();
    std::ostringstream oss;
    oss << "{";
    oss << "\"txid\":\"" << claim_txid.GetHex() << "\",";
    oss << "\"preimage\":\"" << HexStr(preimage) << "\",";
    oss << "\"amount\":" << FormatAmount(claim_output);
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_RefundHTLC(const std::string& params) {
    if (!m_wallet) throw std::runtime_error("Wallet not initialized");
    if (!m_mempool) throw std::runtime_error("Mempool not initialized");
    if (!m_utxo_set) throw std::runtime_error("UTXO set not initialized");
    if (!m_chainstate) throw std::runtime_error("Chain state not initialized");

    if (m_wallet->IsCrypted() && m_wallet->IsLocked()) {
        throw std::runtime_error("Wallet is encrypted and locked. Unlock with walletpassphrase first.");
    }

    if (!Dilithion::g_chainParams) {
        throw std::runtime_error("Chain parameters not initialized");
    }

    // Parse parameters: {"htlc_txid": "hex", "htlc_vout": 0}
    std::string txid_hex;
    uint32_t vout_n = 0;

    if (!params.empty() && params[0] == '[') {
        try {
            nlohmann::json arr = nlohmann::json::parse(params);
            if (arr.is_array() && arr.size() >= 2) {
                if (arr[0].is_string()) txid_hex = arr[0].get<std::string>();
                if (arr[1].is_number()) vout_n = arr[1].get<uint32_t>();
            }
        } catch (const nlohmann::json::parse_error&) {}
    }

    if (txid_hex.empty()) {
        size_t pos = params.find("\"htlc_txid\"");
        if (pos != std::string::npos) {
            size_t colon = params.find(":", pos);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                txid_hex = params.substr(q1 + 1, q2 - q1 - 1);
        }

        size_t pos2 = params.find("\"htlc_vout\"");
        if (pos2 != std::string::npos) {
            size_t colon = params.find(":", pos2);
            size_t num_start = colon + 1;
            while (num_start < params.size() && isspace(params[num_start])) num_start++;
            size_t num_end = num_start;
            while (num_end < params.size() && isdigit(params[num_end])) num_end++;
            if (num_end > num_start)
                vout_n = SafeParseUInt32(params.substr(num_start, num_end - num_start), 0, UINT32_MAX);
        }
    }

    if (txid_hex.empty()) throw std::runtime_error("Missing htlc_txid");

    // Parse txid
    if (txid_hex.length() != 64) throw std::runtime_error("htlc_txid must be 64 hex characters");
    uint256 htlc_txid;
    htlc_txid.SetHex(txid_hex);

    // Look up the HTLC UTXO
    COutPoint htlc_outpoint(htlc_txid, vout_n);
    if (IsUndoRangeOutpoint(htlc_outpoint)) {
        throw std::runtime_error("HTLC funding output is in the reserved range (tier G11); it cannot be claimed or refunded");
    }
    CUTXOEntry htlc_entry;
    if (!m_utxo_set->GetUTXO(htlc_outpoint, htlc_entry)) {
        throw std::runtime_error("HTLC UTXO not found (txid:" + txid_hex + " vout:" + std::to_string(vout_n) + ")");
    }

    // Decode HTLC script
    CScript htlc_script(htlc_entry.out.scriptPubKey.begin(), htlc_entry.out.scriptPubKey.end());
    HTLCParameters htlc_params;
    if (!DecodeHTLCScript(htlc_script, htlc_params)) {
        throw std::runtime_error("Output is not a valid HTLC script");
    }

    // Check timeout has passed
    unsigned int currentHeight = m_chainstate->GetHeight();
    if (currentHeight < htlc_params.timeout_height) {
        throw std::runtime_error("HTLC timeout not yet reached (current: " +
            std::to_string(currentHeight) + ", timeout: " +
            std::to_string(htlc_params.timeout_height) + ", blocks remaining: " +
            std::to_string(htlc_params.timeout_height - currentHeight) + ")");
    }

    // Find our key matching refund_pubkey_hash
    CKey refund_key;
    bool found_key = false;
    {
        std::vector<CDilithiumAddress> addresses = m_wallet->GetAddresses();
        for (const auto& addr : addresses) {
            CKey key;
            if (m_wallet->GetKey(addr, key)) {
                std::vector<uint8_t> key_hash = WalletCrypto::HashPubKey(key.vchPubKey);
                if (key_hash == htlc_params.refund_pubkey_hash) {
                    refund_key = key;
                    found_key = true;
                    break;
                }
            }
        }
    }
    if (!found_key) {
        throw std::runtime_error("Wallet does not contain the refund key for this HTLC");
    }

    CAmount htlc_amount = htlc_entry.out.nValue;

    // Build the refund transaction
    // nLockTime must be >= timeout_height for OP_CHECKLOCKTIMEVERIFY to pass
    CTransaction refund_tx;
    refund_tx.nVersion = 2;
    refund_tx.nLockTime = htlc_params.timeout_height;

    CTxIn refund_input(htlc_outpoint);
    refund_input.nSequence = CTxIn::SEQUENCE_FINAL - 1;  // Enable nLockTime
    refund_tx.vin.push_back(std::move(refund_input));

    // Output: send to our wallet (P2PKH)
    std::vector<uint8_t> our_hash = m_wallet->GetPubKeyHash();
    if (our_hash.empty()) throw std::runtime_error("Failed to get wallet address");
    std::vector<uint8_t> output_script = WalletCrypto::CreateScriptPubKey(our_hash);

    // Fee
    size_t est_size = Consensus::EstimateDilithiumTxSize(1, 1);
    CAmount refund_fee = Consensus::CalculateMinFee(est_size);
    CAmount refund_output = htlc_amount - refund_fee;
    if (refund_output <= 0) throw std::runtime_error("HTLC amount too small to cover refund fee");

    CTxOut refund_output_tx(refund_output, std::move(output_script));
    refund_tx.vout.push_back(std::move(refund_output_tx));

    // Sign via the single-source builder — byte-identical to the prior
    // open-coded 44-byte form. Input index = 0 for the refund's single input.
    // The sign-and-apply step is one unit so a refund whose id falls in the reserved
    // range (tier G11) can be signed again; the signed message excludes the scriptSig.
    std::string sign_error;
    auto sign_refund = [&](CTransaction& t) -> bool {
        uint256 signing_hash = t.GetSigningHash();
        uint32_t chain_id = Dilithion::g_chainParams->chainID;
        uint32_t version = t.nVersion;

        uint8_t sig_hash[32];
        Consensus::ComputeSighash(signing_hash, /*input_idx=*/0, version, chain_id, sig_hash);

        std::vector<uint8_t> signature;
        if (!WalletCrypto::Sign(refund_key, sig_hash, 32, signature)) {
            sign_error = "Failed to sign HTLC refund transaction";
            return false;
        }

        // Build HTLC refund scriptSig: <signature> <pubkey> OP_FALSE
        CScript refund_scriptSig = CreateHTLCRefundScript(signature, refund_key.vchPubKey);
        t.vin[0].scriptSig = std::vector<uint8_t>(refund_scriptSig.begin(), refund_scriptSig.end());
        return true;
    };
    if (!sign_refund(refund_tx) ||
        !ResignWhileIdReserved(refund_tx,
                               [](const CTransaction& t) { return IsUndoRangeTxid(t.ComputeHash()); },
                               sign_refund, sign_error)) {
        throw std::runtime_error(sign_error);
    }

    // Broadcast
    CTransactionRef refund_ref = MakeTransactionRef(std::move(refund_tx));
    std::string error;
    if (!m_wallet->SendTransaction(refund_ref, *m_mempool, *m_utxo_set, currentHeight, error)) {
        throw std::runtime_error("Failed to broadcast refund transaction: " + error);
    }

    uint256 refund_txid = refund_ref->GetHash();
    std::ostringstream oss;
    oss << "{";
    oss << "\"txid\":\"" << refund_txid.GetHex() << "\",";
    oss << "\"amount\":" << FormatAmount(refund_output);
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_DecodeHTLC(const std::string& params) {
    if (!m_utxo_set) throw std::runtime_error("UTXO set not initialized");
    if (!m_chainstate) throw std::runtime_error("Chain state not initialized");

    // Parse parameters: {"htlc_txid": "hex", "vout": 0}
    std::string txid_hex;
    uint32_t vout_n = 0;

    if (!params.empty() && params[0] == '[') {
        try {
            nlohmann::json arr = nlohmann::json::parse(params);
            if (arr.is_array() && arr.size() >= 2) {
                if (arr[0].is_string()) txid_hex = arr[0].get<std::string>();
                if (arr[1].is_number()) vout_n = arr[1].get<uint32_t>();
            }
        } catch (const nlohmann::json::parse_error&) {}
    }

    if (txid_hex.empty()) {
        size_t pos = params.find("\"htlc_txid\"");
        if (pos != std::string::npos) {
            size_t colon = params.find(":", pos);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                txid_hex = params.substr(q1 + 1, q2 - q1 - 1);
        }

        size_t pos2 = params.find("\"vout\"");
        if (pos2 != std::string::npos) {
            size_t colon = params.find(":", pos2);
            size_t num_start = colon + 1;
            while (num_start < params.size() && isspace(params[num_start])) num_start++;
            size_t num_end = num_start;
            while (num_end < params.size() && isdigit(params[num_end])) num_end++;
            if (num_end > num_start)
                vout_n = SafeParseUInt32(params.substr(num_start, num_end - num_start), 0, UINT32_MAX);
        }
    }

    if (txid_hex.empty()) throw std::runtime_error("Missing htlc_txid");

    if (txid_hex.length() != 64) throw std::runtime_error("htlc_txid must be 64 hex characters");
    uint256 htlc_txid;
    htlc_txid.SetHex(txid_hex);

    // Look up UTXO
    COutPoint outpoint(htlc_txid, vout_n);
    if (IsUndoRangeOutpoint(outpoint)) {
        throw std::runtime_error("HTLC funding output is in the reserved range (tier G11); it cannot be claimed or refunded");
    }
    CUTXOEntry entry;
    if (!m_utxo_set->GetUTXO(outpoint, entry)) {
        throw std::runtime_error("UTXO not found (txid:" + txid_hex + " vout:" + std::to_string(vout_n) + ")");
    }

    // Decode HTLC
    CScript script(entry.out.scriptPubKey.begin(), entry.out.scriptPubKey.end());
    HTLCParameters htlc_params;
    if (!DecodeHTLCScript(script, htlc_params)) {
        throw std::runtime_error("Output is not a valid HTLC script");
    }

    unsigned int currentHeight = m_chainstate->GetHeight();
    bool can_refund = currentHeight >= htlc_params.timeout_height;

    unsigned int confirmations = 0;
    if (entry.nHeight > 0 && currentHeight >= entry.nHeight) {
        confirmations = currentHeight - entry.nHeight + 1;
    }

    std::ostringstream oss;
    oss << "{";
    oss << "\"hash_lock\":\"" << HexStr(htlc_params.hash_lock) << "\",";
    oss << "\"claim_pubkey_hash\":\"" << HexStr(htlc_params.claim_pubkey_hash) << "\",";
    oss << "\"refund_pubkey_hash\":\"" << HexStr(htlc_params.refund_pubkey_hash) << "\",";
    oss << "\"timeout_height\":" << htlc_params.timeout_height << ",";
    oss << "\"amount\":" << FormatAmount(entry.out.nValue) << ",";
    oss << "\"can_refund\":" << (can_refund ? "true" : "false") << ",";
    oss << "\"confirmations\":" << confirmations;
    oss << "}";
    return oss.str();
}

// ============================================================================
// Atomic Swap RPC Commands (high-level orchestration)
// ============================================================================

// Default timeout constants (blocks)
static const uint32_t SWAP_INITIATOR_TIMEOUT_BLOCKS = 384;  // ~4.8h at 45s/block
static const uint32_t SWAP_RESPONDER_TIMEOUT_BLOCKS = 192;  // ~2.4h at 45s/block (must be < initiator's)

static std::string FormatSwapInfo(const SwapInfo& s, const std::string& amount_label) {
    auto fmt_amount = [&](CAmount a) {
        std::ostringstream o;
        CAmount COIN = 100000000;
        o << (a / COIN) << "." << std::setfill('0') << std::setw(8) << (a % COIN);
        return o.str();
    };

    // Every string member of a swap record is escaped: initiateswap/acceptswap
    // store their_chain and our_claim_address exactly as the client sent them
    // (no validation), the record persists in swaps.json, and this is where
    // listswaps echoes it back (RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-
    // RAW, stored-then-echoed). The hex/id members are escaped too: they are
    // read back from that same file. Escaping is the identity on the values
    // an honest swap holds.
    std::ostringstream oss;
    oss << "{";
    oss << "\"swap_id\":\"" << CRPCServer::EscapeJSON(s.swap_id) << "\",";
    oss << "\"role\":\"" << SwapRoleStr(s.role) << "\",";
    oss << "\"state\":\"" << SwapStateStr(s.state) << "\",";
    oss << "\"our_chain\":\"" << CRPCServer::EscapeJSON(s.our_chain) << "\",";
    oss << "\"their_chain\":\"" << CRPCServer::EscapeJSON(s.their_chain) << "\",";
    oss << "\"our_amount\":" << fmt_amount(s.our_amount) << ",";
    oss << "\"their_amount\":" << fmt_amount(s.their_amount) << ",";
    oss << "\"our_htlc_txid\":\"" << CRPCServer::EscapeJSON(s.our_htlc_txid) << "\",";
    oss << "\"their_htlc_txid\":\"" << CRPCServer::EscapeJSON(s.their_htlc_txid) << "\",";
    oss << "\"our_timeout\":" << s.our_timeout << ",";
    oss << "\"their_timeout\":" << s.their_timeout << ",";
    oss << "\"hash_lock\":\"" << HexStr(s.hash_lock) << "\",";
    oss << "\"our_claim_address\":\"" << CRPCServer::EscapeJSON(s.our_claim_address) << "\",";
    oss << "\"their_claim_address\":\"" << CRPCServer::EscapeJSON(s.their_claim_address) << "\",";
    oss << "\"created_at\":" << s.created_at;
    // Only include preimage if it's been revealed (non-empty) and not zero
    if (!s.preimage.empty()) {
        oss << ",\"preimage\":\"" << HexStr(s.preimage) << "\"";
    }
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_InitiateSwap(const std::string& params) {
    if (!m_wallet) throw std::runtime_error("Wallet not initialized");
    if (!m_mempool) throw std::runtime_error("Mempool not initialized");
    if (!m_utxo_set) throw std::runtime_error("UTXO set not initialized");
    if (!m_chainstate) throw std::runtime_error("Chain state not initialized");

    if (m_wallet->IsCrypted() && m_wallet->IsLocked()) {
        throw std::runtime_error("Wallet is encrypted and locked. Unlock with walletpassphrase first.");
    }
    if (!Dilithion::g_chainParams) {
        throw std::runtime_error("Chain parameters not initialized");
    }

    unsigned int currentHeight = m_chainstate->GetHeight();
    if (static_cast<int>(currentHeight) < Dilithion::g_chainParams->scriptV2ActivationHeight) {
        throw std::runtime_error("Atomic swaps not yet activated on this chain");
    }

    // Parse parameters: object or array
    // {"their_chain":"dil", "send_amount":1.5, "receive_amount":100.0,
    //  "their_claim_address":"D...", "our_claim_address":"D...", "timeout_blocks":384}
    std::string their_chain;
    CAmount send_amount = 0;
    CAmount receive_amount = 0;
    std::string their_claim_address;  // Their DilV address (claims our locked DilV)
    std::string our_claim_address;    // Our DIL address (metadata, we claim their DIL)
    uint32_t timeout_blocks = SWAP_INITIATOR_TIMEOUT_BLOCKS;

    if (!params.empty() && params[0] == '[') {
        try {
            nlohmann::json arr = nlohmann::json::parse(params);
            if (arr.is_array() && arr.size() >= 4) {
                if (arr[0].is_string()) their_chain = arr[0].get<std::string>();
                // Number or text, read exactly (a refusal throws "Invalid amount for '<field>': ...").
                send_amount = RPCUtil::AmountFromJson(arr[1], "send_amount");
                receive_amount = RPCUtil::AmountFromJson(arr[2], "receive_amount");
                if (arr[3].is_string()) their_claim_address = arr[3].get<std::string>();
                if (arr.size() >= 5 && arr[4].is_string()) our_claim_address = arr[4].get<std::string>();
                if (arr.size() >= 6 && arr[5].is_number()) timeout_blocks = arr[5].get<uint32_t>();
            }
        } catch (const nlohmann::json::parse_error&) {}
    }

    if (their_chain.empty()) {
        auto parse_str = [&](const std::string& key, std::string& out) {
            size_t p = params.find("\"" + key + "\"");
            if (p == std::string::npos) return;
            size_t colon = params.find(":", p);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                out = params.substr(q1 + 1, q2 - q1 - 1);
        };
        // The request body was parsed and re-written by nlohmann before this handler ran,
        // so the amounts are read by value, never by scanning the text.
        nlohmann::json obj;
        try {
            obj = nlohmann::json::parse(params);
        } catch (const nlohmann::json::exception&) {
            // Not JSON: no amounts, refused below
        }
        auto parse_amount = [&](const char* key, CAmount& out) {
            if (obj.is_object() && obj.contains(key)) out = RPCUtil::AmountFromJson(obj[key], key);
        };
        auto parse_uint = [&](const std::string& key, uint32_t& out) {
            size_t p = params.find("\"" + key + "\"");
            if (p == std::string::npos) return;
            size_t colon = params.find(":", p);
            size_t ns = colon + 1;
            while (ns < params.size() && isspace(params[ns])) ns++;
            size_t ne = ns;
            while (ne < params.size() && isdigit(params[ne])) ne++;
            if (ne > ns) out = SafeParseUInt32(params.substr(ns, ne - ns), 1, 100000);
        };
        parse_str("their_chain", their_chain);
        parse_amount("send_amount", send_amount);
        parse_amount("receive_amount", receive_amount);
        parse_str("their_claim_address", their_claim_address);
        parse_str("our_claim_address", our_claim_address);
        parse_uint("timeout_blocks", timeout_blocks);
    }

    if (their_chain.empty())         throw std::runtime_error("Missing their_chain (e.g. \"dil\")");
    if (send_amount <= 0)            throw std::runtime_error("Missing or invalid send_amount");
    if (receive_amount <= 0)         throw std::runtime_error("Missing or invalid receive_amount");
    if (their_claim_address.empty()) throw std::runtime_error("Missing their_claim_address");
    if (timeout_blocks < 10)         throw std::runtime_error("timeout_blocks must be >= 10");

    if (send_amount <= 0) throw std::runtime_error("send_amount must be positive");
    if (send_amount < DUST_THRESHOLD) throw std::runtime_error("send_amount below dust threshold");

    // Validate their_claim_address (must be a valid DilV address)
    CDilithiumAddress claim_addr;
    if (!ValidateAddress(their_claim_address, claim_addr)) {
        throw std::runtime_error("Invalid their_claim_address: " + their_claim_address);
    }
    std::vector<uint8_t> claim_pubkey_hash = CWallet::GetPubKeyHashFromAddress(claim_addr);
    if (claim_pubkey_hash.size() != 20) {
        throw std::runtime_error("Failed to extract pubkey hash from their_claim_address");
    }

    // Our refund address (our wallet address on this chain)
    std::vector<uint8_t> refund_pubkey_hash = m_wallet->GetPubKeyHash();
    if (refund_pubkey_hash.size() != 20) {
        throw std::runtime_error("Failed to get wallet pubkey hash");
    }

    // Get our refund address string
    CDilithiumAddress our_default_addr;
    {
        std::vector<CDilithiumAddress> addrs = m_wallet->GetAddresses();
        if (!addrs.empty()) our_default_addr = addrs[0];
    }
    std::string our_refund_address = our_default_addr.IsValid() ? our_default_addr.ToString() : "";

    // Generate preimage
    std::vector<uint8_t> preimage = GeneratePreimage();
    std::vector<uint8_t> hash_lock = HashPreimage(preimage);

    // Swap ID: first 8 bytes of preimage, hex-encoded (16 chars)
    std::string swap_id = HexStr(std::vector<uint8_t>(preimage.begin(), preimage.begin() + 8));

    // Create HTLC locking script
    uint32_t timeout_height = currentHeight + timeout_blocks;
    HTLCParameters htlc_params;
    htlc_params.hash_lock           = hash_lock;
    htlc_params.claim_pubkey_hash   = claim_pubkey_hash;
    htlc_params.refund_pubkey_hash  = refund_pubkey_hash;
    htlc_params.timeout_height      = timeout_height;

    CScript htlc_script = CreateHTLCScript(htlc_params);
    std::vector<uint8_t> scriptPubKey(htlc_script.begin(), htlc_script.end());

    // Create and broadcast the HTLC funding transaction
    size_t est_size = Consensus::EstimateDilithiumTxSize(2, 2);
    CAmount fee = Consensus::CalculateMinFee(est_size);
    CTransactionRef tx;
    std::string error;
    if (!m_wallet->CreateTransactionToScript(scriptPubKey, send_amount, fee, *m_utxo_set, currentHeight, 0, tx, error)) {
        throw std::runtime_error("Failed to create HTLC transaction: " + error);
    }
    if (!m_wallet->SendTransaction(tx, *m_mempool, *m_utxo_set, currentHeight, error)) {
        throw std::runtime_error("Failed to broadcast HTLC transaction: " + error);
    }

    std::string htlc_txid = tx->GetHash().GetHex();

    // Record swap state
    int64_t now = static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    SwapInfo swap;
    swap.swap_id             = swap_id;
    swap.role                = SwapRole::INITIATOR;
    swap.state               = SwapState::HTLC_FUNDED;
    swap.our_chain           = (Dilithion::g_chainParams->network == Dilithion::DILV) ? "dilv" : "dil";
    swap.their_chain         = their_chain;
    swap.our_amount          = send_amount;
    swap.their_amount        = receive_amount;
    swap.our_htlc_txid       = htlc_txid;
    swap.our_timeout         = timeout_height;
    swap.their_timeout       = 0;
    swap.preimage            = preimage;
    swap.hash_lock           = hash_lock;
    swap.our_refund_address  = our_refund_address;
    swap.our_claim_address   = our_claim_address;
    swap.their_claim_address = their_claim_address;
    swap.created_at          = now;

    m_swapStore.AddSwap(swap);

    std::ostringstream oss;
    oss << "{";
    oss << "\"swap_id\":\"" << swap_id << "\",";
    oss << "\"hash_lock\":\"" << HexStr(hash_lock) << "\",";
    oss << "\"htlc_txid\":\"" << htlc_txid << "\",";
    oss << "\"timeout_height\":" << timeout_height << ",";
    oss << "\"send_amount\":" << FormatAmount(send_amount) << ",";
    oss << "\"instructions\":\"Share hash_lock and htlc_txid with counterparty. "
        << "They should run: acceptswap \\\"" << HexStr(hash_lock) << "\\\" "
        << FormatAmount(receive_amount) << " \\\"" << htlc_txid << "\\\" 0 "
        << "\\\"<their_claim_address>\\\" " << (timeout_blocks / 2) << "\"";
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_AcceptSwap(const std::string& params) {
    if (!m_wallet) throw std::runtime_error("Wallet not initialized");
    if (!m_mempool) throw std::runtime_error("Mempool not initialized");
    if (!m_utxo_set) throw std::runtime_error("UTXO set not initialized");
    if (!m_chainstate) throw std::runtime_error("Chain state not initialized");

    if (m_wallet->IsCrypted() && m_wallet->IsLocked()) {
        throw std::runtime_error("Wallet is encrypted and locked. Unlock with walletpassphrase first.");
    }
    if (!Dilithion::g_chainParams) {
        throw std::runtime_error("Chain parameters not initialized");
    }

    unsigned int currentHeight = m_chainstate->GetHeight();
    if (static_cast<int>(currentHeight) < Dilithion::g_chainParams->scriptV2ActivationHeight) {
        throw std::runtime_error("Atomic swaps not yet activated on this chain");
    }

    // Parameters:
    // {"hash_lock":"hex", "amount":1.5, "their_htlc_txid":"hex",
    //  "their_htlc_vout":0, "their_claim_address":"D...", "timeout_blocks":192,
    //  "their_chain":"dil", "receive_amount":100.0}
    std::string hash_lock_hex;
    CAmount amount = 0;
    std::string their_htlc_txid;
    uint32_t their_htlc_vout = 0;
    std::string their_claim_address;  // Initiator's DilV address (claims our locked DilV)
    uint32_t timeout_blocks = SWAP_RESPONDER_TIMEOUT_BLOCKS;
    std::string their_chain;
    CAmount receive_amount = 0;

    if (!params.empty() && params[0] == '[') {
        try {
            nlohmann::json arr = nlohmann::json::parse(params);
            if (arr.is_array() && arr.size() >= 6) {
                if (arr[0].is_string()) hash_lock_hex = arr[0].get<std::string>();
                // Number or text, read exactly (a refusal throws "Invalid amount for '<field>': ...").
                amount = RPCUtil::AmountFromJson(arr[1], "amount");
                if (arr[2].is_string()) their_htlc_txid = arr[2].get<std::string>();
                if (arr[3].is_number()) their_htlc_vout = arr[3].get<uint32_t>();
                if (arr[4].is_string()) their_claim_address = arr[4].get<std::string>();
                if (arr[5].is_number()) timeout_blocks = arr[5].get<uint32_t>();
                if (arr.size() >= 7 && arr[6].is_string()) their_chain = arr[6].get<std::string>();
                if (arr.size() >= 8) receive_amount = RPCUtil::AmountFromJson(arr[7], "receive_amount");
            }
        } catch (const nlohmann::json::parse_error&) {}
    }

    if (hash_lock_hex.empty()) {
        auto parse_str = [&](const std::string& key, std::string& out) {
            size_t p = params.find("\"" + key + "\"");
            if (p == std::string::npos) return;
            size_t colon = params.find(":", p);
            size_t q1 = params.find("\"", colon);
            size_t q2 = params.find("\"", q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                out = params.substr(q1 + 1, q2 - q1 - 1);
        };
        // The request body was parsed and re-written by nlohmann before this handler ran,
        // so the amounts are read by value, never by scanning the text.
        nlohmann::json obj;
        try {
            obj = nlohmann::json::parse(params);
        } catch (const nlohmann::json::exception&) {
            // Not JSON: no amounts, refused below
        }
        auto parse_amount = [&](const char* key, CAmount& out) {
            if (obj.is_object() && obj.contains(key)) out = RPCUtil::AmountFromJson(obj[key], key);
        };
        auto parse_uint = [&](const std::string& key, uint32_t& out) {
            size_t p = params.find("\"" + key + "\"");
            if (p == std::string::npos) return;
            size_t colon = params.find(":", p);
            size_t ns = colon + 1;
            while (ns < params.size() && isspace(params[ns])) ns++;
            size_t ne = ns;
            while (ne < params.size() && isdigit(params[ne])) ne++;
            if (ne > ns) out = SafeParseUInt32(params.substr(ns, ne - ns), 0, UINT32_MAX);
        };
        parse_str("hash_lock", hash_lock_hex);
        parse_amount("amount", amount);
        parse_str("their_htlc_txid", their_htlc_txid);
        parse_uint("their_htlc_vout", their_htlc_vout);
        parse_str("their_claim_address", their_claim_address);
        parse_uint("timeout_blocks", timeout_blocks);
        parse_str("their_chain", their_chain);
        parse_amount("receive_amount", receive_amount);
    }

    if (hash_lock_hex.empty())       throw std::runtime_error("Missing hash_lock");
    if (amount <= 0)                 throw std::runtime_error("Missing or invalid amount");
    if (their_htlc_txid.empty())     throw std::runtime_error("Missing their_htlc_txid");
    // The funding id must be exactly 64 hex digits; it is parsed the way decodehtlc parses
    // one, and refused when it is in the reserved range (tier G11).
    {
        bool shape_ok = their_htlc_txid.length() == 64;
        for (char ch : their_htlc_txid) {
            if (!isxdigit(static_cast<unsigned char>(ch))) shape_ok = false;
        }
        if (!shape_ok) throw std::runtime_error("Invalid their_htlc_txid: expected 64 hex characters");
        uint256 their_funding_id;
        their_funding_id.SetHex(their_htlc_txid);
        if (IsUndoRangeTxid(their_funding_id)) {
        throw std::runtime_error("HTLC funding output is in the reserved range (tier G11); it cannot be claimed or refunded");
        }
    }
    if (their_claim_address.empty()) throw std::runtime_error("Missing their_claim_address");
    if (timeout_blocks < 10)         throw std::runtime_error("timeout_blocks must be >= 10");

    // Parse hash_lock
    std::vector<uint8_t> hash_lock = ParseHex(hash_lock_hex);
    if (hash_lock.size() != 32) {
        throw std::runtime_error("hash_lock must be 64 hex characters (32 bytes)");
    }

    if (amount <= 0) throw std::runtime_error("amount must be positive");
    if (amount < DUST_THRESHOLD) throw std::runtime_error("amount below dust threshold");

    // Validate their_claim_address
    CDilithiumAddress claim_addr;
    if (!ValidateAddress(their_claim_address, claim_addr)) {
        throw std::runtime_error("Invalid their_claim_address: " + their_claim_address);
    }
    std::vector<uint8_t> claim_pubkey_hash = CWallet::GetPubKeyHashFromAddress(claim_addr);
    if (claim_pubkey_hash.size() != 20) {
        throw std::runtime_error("Failed to extract pubkey hash from their_claim_address");
    }

    // Our refund address
    std::vector<uint8_t> refund_pubkey_hash = m_wallet->GetPubKeyHash();
    if (refund_pubkey_hash.size() != 20) {
        throw std::runtime_error("Failed to get wallet pubkey hash");
    }
    std::string our_refund_address;
    {
        std::vector<CDilithiumAddress> addrs = m_wallet->GetAddresses();
        if (!addrs.empty()) our_refund_address = addrs[0].ToString();
    }

    // Build HTLC
    uint32_t timeout_height = currentHeight + timeout_blocks;
    HTLCParameters htlc_params;
    htlc_params.hash_lock          = hash_lock;
    htlc_params.claim_pubkey_hash  = claim_pubkey_hash;
    htlc_params.refund_pubkey_hash = refund_pubkey_hash;
    htlc_params.timeout_height     = timeout_height;

    CScript htlc_script = CreateHTLCScript(htlc_params);
    std::vector<uint8_t> scriptPubKey(htlc_script.begin(), htlc_script.end());

    size_t est_size = Consensus::EstimateDilithiumTxSize(2, 2);
    CAmount fee = Consensus::CalculateMinFee(est_size);
    CTransactionRef tx;
    std::string error;
    if (!m_wallet->CreateTransactionToScript(scriptPubKey, amount, fee, *m_utxo_set, currentHeight, 0, tx, error)) {
        throw std::runtime_error("Failed to create HTLC transaction: " + error);
    }
    if (!m_wallet->SendTransaction(tx, *m_mempool, *m_utxo_set, currentHeight, error)) {
        throw std::runtime_error("Failed to broadcast HTLC transaction: " + error);
    }

    std::string htlc_txid = tx->GetHash().GetHex();

    // Generate a swap ID from hash_lock (first 8 bytes)
    std::string swap_id = HexStr(std::vector<uint8_t>(hash_lock.begin(), hash_lock.begin() + 8));

    // Persist swap state
    int64_t now = static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    SwapInfo swap;
    swap.swap_id             = swap_id;
    swap.role                = SwapRole::RESPONDER;
    swap.state               = SwapState::HTLC_FUNDED;
    swap.our_chain           = (Dilithion::g_chainParams->network == Dilithion::DILV) ? "dilv" : "dil";
    swap.their_chain         = their_chain;
    swap.our_amount          = amount;
    swap.their_amount        = receive_amount;
    swap.our_htlc_txid       = htlc_txid;
    swap.their_htlc_txid     = their_htlc_txid;
    swap.their_htlc_vout     = their_htlc_vout;
    swap.our_timeout         = timeout_height;
    swap.their_timeout       = 0;
    swap.hash_lock           = hash_lock;
    swap.our_refund_address  = our_refund_address;
    swap.their_claim_address = their_claim_address;
    swap.created_at          = now;

    m_swapStore.AddSwap(swap);

    std::ostringstream oss;
    oss << "{";
    oss << "\"swap_id\":\"" << swap_id << "\",";
    oss << "\"htlc_txid\":\"" << htlc_txid << "\",";
    oss << "\"timeout_height\":" << timeout_height << ",";
    oss << "\"amount\":" << FormatAmount(amount);
    oss << "}";
    return oss.str();
}

std::string CRPCServer::RPC_ListSwaps(const std::string& params) {
    // Optional: filter by state name
    // {"state":"htlc_funded"} or [] or {}
    int state_filter = -1;

    size_t p = params.find("\"state\"");
    if (p != std::string::npos) {
        size_t colon = params.find(":", p);
        size_t q1 = params.find("\"", colon);
        size_t q2 = params.find("\"", q1 + 1);
        if (q1 != std::string::npos && q2 != std::string::npos) {
            std::string state_str = params.substr(q1 + 1, q2 - q1 - 1);
            SwapState s = ParseSwapState(state_str);
            state_filter = static_cast<int>(s);
        }
    }

    std::vector<SwapInfo> swaps = m_swapStore.ListSwaps(state_filter);

    std::ostringstream oss;
    oss << "{\"swaps\":[";
    for (size_t i = 0; i < swaps.size(); i++) {
        if (i > 0) oss << ",";
        oss << FormatSwapInfo(swaps[i], "");
    }
    oss << "],\"count\":" << swaps.size() << "}";
    return oss.str();
}

// ============================================================================
// Seed Attestation RPC (Phase 2+3)
// ============================================================================

std::string CRPCServer::RPC_GetMIKAttestation(const std::string& params, const std::string& peerAddr) {
    // This RPC is only available on seed nodes with attestation key loaded.
    if (!m_seedAttestationKey || m_seedId < 0) {
        // H-3 (consolidated): distinguish a DEGRADED seed (valid identity, but the
        // ASN DB failed to load so attestation was never registered) from a plain
        // non-seed. A degraded seed returns a DISTINCT, diagnosable error string
        // so the operator can see the ASN-DB cause instead of the generic
        // "only available on seed nodes" (which would hide the degraded state).
        if (m_seedAttestationAsnDegraded) {
            // Fix 2: surface the resolved seed_id (m_seedAttestationDegradedSeedId,
            // previously written-but-never-read) so the degraded state is fully
            // diagnosable. Fix 1: distinct string per degraded reason.
            std::string seedIdStr = std::to_string(m_seedAttestationDegradedSeedId);
            if (m_seedAttestationDegradedReason == SeedDegradedReason::NO_DATACENTER_LIST) {
                throw std::runtime_error(
                    "attestation unavailable: datacenter ASN list not loaded on a "
                    "datacenter-ban chain (seed_id=" + seedIdStr + " running degraded "
                    "for relay only; restore datacenter-asns.txt and restart)");
            }
            // Default / NO_ASN: ip2asn-v4.tsv missing -> zero attestation capacity.
            throw std::runtime_error(
                "attestation unavailable: ASN database not loaded "
                "(seed_id=" + seedIdStr + " running degraded for relay only; "
                "fix ip2asn-v4.tsv and restart)");
        }
        throw std::runtime_error("getmikattestation is only available on seed nodes");
    }

    if (!m_asnDatabase || !m_asnDatabase->IsLoaded()) {
        throw std::runtime_error("ASN database not loaded on this seed node");
    }

    // Parse params: {"mik_pubkey": "hex...", "dna_hash": "hex..."}
    std::string mikPubkeyHex, dnaHashHex;

    // Extract mik_pubkey
    size_t pos = params.find("\"mik_pubkey\"");
    if (pos == std::string::npos) {
        throw std::runtime_error("Missing required parameter: mik_pubkey");
    }
    pos = params.find("\"", pos + 12);  // Find opening quote of value
    if (pos != std::string::npos) {
        pos++;
        size_t end = params.find("\"", pos);
        if (end != std::string::npos) {
            mikPubkeyHex = params.substr(pos, end - pos);
        }
    }

    // Extract dna_hash
    pos = params.find("\"dna_hash\"");
    if (pos == std::string::npos) {
        throw std::runtime_error("Missing required parameter: dna_hash");
    }
    pos = params.find("\"", pos + 10);
    if (pos != std::string::npos) {
        pos++;
        size_t end = params.find("\"", pos);
        if (end != std::string::npos) {
            dnaHashHex = params.substr(pos, end - pos);
        }
    }

    // Validate pubkey
    std::vector<uint8_t> mikPubkey = ParseHex(mikPubkeyHex);
    if (mikPubkey.size() != DFMP::MIK_PUBKEY_SIZE) {
        throw std::runtime_error("Invalid mik_pubkey size: expected " +
            std::to_string(DFMP::MIK_PUBKEY_SIZE * 2) + " hex chars");
    }

    // Validate DNA hash
    std::vector<uint8_t> dnaHashVec = ParseHex(dnaHashHex);
    if (dnaHashVec.size() != 32) {
        throw std::runtime_error("Invalid dna_hash size: expected 64 hex chars");
    }
    std::array<uint8_t, 32> dnaHash;
    std::copy(dnaHashVec.begin(), dnaHashVec.end(), dnaHash.begin());

    // Check client IP against ASN database. The address is THIS request's
    // (RPCRequest::peerAddr, set from the socket by whichever path carried
    // it). It used to be read from a member only the single-request HTTP path
    // wrote, so a batch element or a WebSocket message was judged on the
    // address of an earlier, unrelated request
    // (MIKATTEST-CLIENT-IP-NOT-SET-ON-BATCH-OR-WS).
    std::string clientIP = peerAddr;
    if (clientIP.empty() || clientIP == "unknown") {
        throw std::runtime_error("Cannot determine client IP address");
    }

    // Strip port if present (e.g., "192.168.1.1:12345" -> "192.168.1.1")
    size_t colonPos = clientIP.rfind(':');
    if (colonPos != std::string::npos) {
        // Check if this looks like an IPv4 with port (not IPv6)
        if (clientIP.find('.') != std::string::npos) {
            clientIP = clientIP.substr(0, colonPos);
        }
    }

    // Datacenter IP ban: chain-specific.
    // DilV (VDF): enabled — VM farms are the primary Sybil vector.
    // DIL (PoW): disabled — hashrate is the limiting factor, not MIK count.
    bool dcBanEnabled = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->attestationDatacenterBan : true;
    if (dcBanEnabled && m_asnDatabase->IsDatacenterIP(clientIP)) {
        uint32_t asn = m_asnDatabase->LookupASN(clientIP);
        std::string desc = m_asnDatabase->LookupDescription(clientIP);
        throw std::runtime_error("Mining not available from datacenter/VPN IPs. "
            "Your IP (" + clientIP + ") belongs to ASN " + std::to_string(asn) +
            " (" + desc + "). Most VPN and proxy services route through datacenter "
            "infrastructure and will trigger this check. To register your miner identity, "
            "temporarily disable your VPN, restart the node, and let it complete MIK "
            "registration. This is a one-time step — after registration you can re-enable "
            "your VPN for all subsequent mining. Your residential IP is only shared with "
            "the 4 seed nodes during registration and is not stored on-chain.");
    }

    // Derive MIK identity early — needed for rate limit tracking and logging
    DFMP::Identity mikIdentity = DFMP::DeriveIdentityFromMIK(mikPubkey);
    std::string mikIdHex = mikIdentity.GetHex();

    // Sybil defense Phase 0: Rate limit NEW MIK registrations per /24 subnet per day.
    // Re-attestation for the same MIK (restarts, refreshes) bypasses the limit.
    {
        // Extract /24 subnet prefix (e.g., "192.168.1.100" -> "192.168.1")
        std::string subnetKey = clientIP;
        size_t lastDot = subnetKey.rfind('.');
        if (lastDot != std::string::npos) {
            subnetKey = subnetKey.substr(0, lastDot);
        }

        int64_t today = static_cast<int64_t>(std::time(nullptr)) / 86400;

        std::lock_guard<std::mutex> lock(m_attestRateMutex);
        auto& state = m_attestationRateLimit[subnetKey];

        // Reset daily counter if new day
        if (state.currentDay != today) {
            state.currentDay = today;
            state.newMIKsToday = 0;
        }

        // The chain is the source of truth for "is this a known MIK." In-memory
        // state.knownMIKs is just a per-/24 cross-restart cache and was the only
        // signal until the 2026-05-03 outage exposed two failure modes:
        //   (a) seed restarts wipe the map — returning miners look "new"
        //   (b) miners on dynamic-IP carriers (PLDT, IIJ, etc.) appear from a
        //       different /24 each session and bypass the cache hit
        // Both are rate-limited even though their MIK is permanently registered
        // on-chain. Consult the chain first; the in-memory map is the fallback.
        std::array<uint8_t, 20> mikArr;
        std::copy(mikIdentity.data, mikIdentity.data + 20, mikArr.begin());
        bool isOnChain = g_node_context.mik_pubkey_cache &&
                         g_node_context.mik_pubkey_cache->DbStillHasMIK(mikArr);
        bool isRenewal = isOnChain ||
                         (state.knownMIKs.find(mikIdHex) != state.knownMIKs.end());

        if (!isRenewal) {
            // New MIK for this subnet — apply rate limit
            if (state.newMIKsToday >= m_attestationMaxPerDay) {
                std::cout << "[Attestation] RATE LIMITED: subnet " << subnetKey
                          << ".* already registered " << state.newMIKsToday
                          << " new MIK(s) today (limit: " << m_attestationMaxPerDay << ")" << std::endl;
                throw std::runtime_error("Attestation rate limit exceeded. "
                    "Maximum " + std::to_string(m_attestationMaxPerDay) +
                    " new MIK registration(s) per /24 subnet per day. Try again tomorrow.");
            }
            state.newMIKsToday++;
            std::cout << "[Attestation] New MIK " << mikIdHex.substr(0, 12) << "..."
                      << " from subnet " << subnetKey << ".* (new #" << state.newMIKsToday
                      << " today, limit: " << m_attestationMaxPerDay << ")" << std::endl;
        } else {
            std::cout << "[Attestation] Renewal for known MIK " << mikIdHex.substr(0, 12) << "..."
                      << " from subnet " << subnetKey << ".* (bypassing rate limit, source="
                      << (isOnChain ? "chain" : "cache") << ")" << std::endl;
        }

        // Record this MIK as known for this subnet
        state.knownMIKs[mikIdHex] = today;

        // Periodic cleanup: remove stale MIK entries (>30 days) and empty subnets
        if (m_attestationRateLimit.size() > 10000) {
            for (auto cleanIt = m_attestationRateLimit.begin(); cleanIt != m_attestationRateLimit.end(); ) {
                for (auto mikIt = cleanIt->second.knownMIKs.begin(); mikIt != cleanIt->second.knownMIKs.end(); ) {
                    if (mikIt->second < today - 30) {
                        mikIt = cleanIt->second.knownMIKs.erase(mikIt);
                    } else {
                        ++mikIt;
                    }
                }
                if (cleanIt->second.knownMIKs.empty() && cleanIt->second.currentDay < today - 1) {
                    cleanIt = m_attestationRateLimit.erase(cleanIt);
                } else {
                    ++cleanIt;
                }
            }
        }
    }

    // Build attestation message
    uint32_t timestamp = static_cast<uint32_t>(std::time(nullptr));
    std::vector<uint8_t> message = Attestation::BuildAttestationMessage(
        mikPubkey, dnaHash, timestamp, static_cast<uint8_t>(m_seedId));

    // Sign with seed's attestation key
    std::vector<uint8_t> signature;
    if (!m_seedAttestationKey->Sign(message, signature)) {
        throw std::runtime_error("Failed to sign attestation");
    }

    // Log the attestation
    uint32_t asn = m_asnDatabase->LookupASN(clientIP);
    std::string desc = m_asnDatabase->LookupDescription(clientIP);
    std::cout << "[Attestation] Signed attestation for MIK " << mikIdHex.substr(0, 12) << "..."
              << " from " << clientIP << " (ASN " << asn << " " << desc << ")" << std::endl;

    // Build response
    std::ostringstream result;
    result << "{\"seed_id\":" << m_seedId
           << ",\"timestamp\":" << timestamp
           << ",\"signature\":\"" << HexStr(signature) << "\""
           << ",\"mik_identity\":\"" << mikIdHex << "\""
           << ",\"client_ip\":\"" << clientIP << "\""
           << ",\"asn\":" << asn
           << ",\"asn_description\":\"" << EscapeJSON(desc) << "\""
           << "}";

    return result.str();
}

// ============================================================================
// Small RPCs cluster (T1.B) -- Bitcoin Core port v28.0
// ----------------------------------------------------------------------------
//   waitfornewblock         src/rpc/blockchain.cpp v28.0
//   waitforblock            src/rpc/blockchain.cpp v28.0
//   waitforblockheight      src/rpc/blockchain.cpp v28.0
//   gettxoutproof           src/rpc/rawtransaction.cpp v28.0
//   verifytxoutproof        src/rpc/rawtransaction.cpp v28.0
//
// All six are read-only / preview-only -- no consensus, no P2P, no storage
// schema changes. Worst case for a buggy handler is wrong RPC output; no
// fund loss, no data corruption. (See contract: LOW risk class.)
//
// Threading model for the wait-* family:
//   A single process-wide std::condition_variable + mutex pair lives in this
//   translation unit. CChainState's existing block-connect callback array
//   gets a tiny lambda registered at node startup that calls
//   CRPCServer::NotifyBlockTipChanged(); that function broadcasts the CV.
//   Each wait-* handler grabs the mutex, polls its tip predicate, and
//   waits on the CV with a bounded timeout (default 30s, capped at 300s).
//   The default cap exists to bound how long an RPC worker thread is tied
//   up by any single client; without it a malicious caller could DoS the
//   ~8-worker thread-pool by opening N>8 long-poll requests.
// ============================================================================

extern CChainState g_chainstate;

namespace {

// Process-wide synchronization for the wait-* RPCs. Lives in an anonymous
// namespace so external translation units never reach in. Mutex is plain
// std::mutex (default seq_cst) per project convention.
std::mutex              g_wait_cluster_mtx;
std::condition_variable g_wait_cluster_cv;

// PR #38 red-team C5: shutdown flag. CRPCServer::Stop() sets this and
// notify_all()s the CV (via WakeWaitClusterForShutdown) so any worker
// thread parked in wait_until on a long-poll wait-* RPC wakes immediately
// (otherwise Ctrl+C hangs the node up to 5 minutes per outstanding
// wait). Predicates check this flag and return the current tip
// (timeout-equivalent path) on shutdown.
std::atomic<bool>       g_wait_cluster_shutdown{false};

// ---- Object-style param parsing helpers (Dilithion uses object params) ----

// Returns true and writes hex string to `out` if `params` contains
// `"key":"<hex>"`. False otherwise.
bool TryParseStringParam(const std::string& params,
                         const std::string& key,
                         std::string& out) {
    std::string needle = "\"" + key + "\"";
    size_t key_pos = params.find(needle);
    if (key_pos == std::string::npos) return false;
    size_t colon = params.find(":", key_pos + needle.size());
    if (colon == std::string::npos) return false;
    size_t q1 = params.find("\"", colon);
    if (q1 == std::string::npos) return false;
    size_t q2 = params.find("\"", q1 + 1);
    if (q2 == std::string::npos) return false;
    out = params.substr(q1 + 1, q2 - q1 - 1);
    return true;
}

// Returns true and writes integer to `out` if `params` contains
// `"key":<int>`. False otherwise. Accepts negative integers.
bool TryParseIntParam(const std::string& params,
                      const std::string& key,
                      int64_t& out) {
    std::string needle = "\"" + key + "\"";
    size_t key_pos = params.find(needle);
    if (key_pos == std::string::npos) return false;
    size_t colon = params.find(":", key_pos + needle.size());
    if (colon == std::string::npos) return false;
    size_t i = colon + 1;
    while (i < params.size() && std::isspace(static_cast<unsigned char>(params[i]))) ++i;
    size_t start = i;
    if (i < params.size() && params[i] == '-') ++i;
    while (i < params.size() && std::isdigit(static_cast<unsigned char>(params[i]))) ++i;
    if (i == start || (i == start + 1 && params[start] == '-')) return false;
    try {
        out = std::stoll(params.substr(start, i - start)); // amount-guard: not-an-amount: integer parameter for timeout_ms, timeout and height, never a coin amount
        return true;
    } catch (...) {
        return false;
    }
}

// Strict 64-char hex validation (block hash / txid). Anything else throws so
// the RPC layer translates to a proper JSON error.
uint256 ParseHash64(const std::string& hex, const char* label) {
    if (hex.size() != 64) {
        throw std::runtime_error(std::string(label) +
                                 " must be 64 hex characters");
    }
    for (char c : hex) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            throw std::runtime_error(std::string(label) +
                                     " contains non-hex characters");
        }
    }
    uint256 h;
    h.SetHex(hex);
    return h;
}

// Resolve the optional / capped wait-* timeout. Defaults to 30s; clamps to
// [1ms, 300s]. A caller-supplied timeout_ms <= 0 is rejected.
int ResolveWaitTimeoutMs(const std::string& params) {
    int64_t requested = CRPCServer::kDefaultWaitTimeoutMs;
    int64_t parsed = 0;
    if (TryParseIntParam(params, "timeout_ms", parsed)) {
        if (parsed <= 0) {
            throw std::runtime_error("timeout_ms must be positive");
        }
        requested = parsed;
    } else if (TryParseIntParam(params, "timeout", parsed)) {
        // Bitcoin Core uses `timeout`; accept that alias for caller convenience.
        if (parsed <= 0) {
            throw std::runtime_error("timeout must be positive");
        }
        requested = parsed;
    }
    if (requested > CRPCServer::kMaxWaitTimeoutMs) {
        requested = CRPCServer::kMaxWaitTimeoutMs;
    }
    return static_cast<int>(requested);
}

// Format a wait-* response body. Bitcoin Core returns {"hash":..., "height":...}
// when condition met, OR {"hash":"<current_tip>", "height":<current_tip_height>}
// after a timeout. We keep that exact shape for compatibility.
std::string FormatTipResponse(const uint256& hash, int height) {
    std::ostringstream oss;
    oss << "{\"hash\":\"" << hash.GetHex() << "\","
        << "\"height\":" << height << "}";
    return oss.str();
}

// Compute the SHA3-256 of two concatenated 32-byte hashes -- the inner
// node combiner used by Dilithion's merkle tree. Mirrors
// CBlockValidator::BuildMerkleRoot's combiner exactly so partial-merkle
// proofs validate against the on-chain merkle root.
uint256 CombineHashes(const uint256& left, const uint256& right) {
    uint8_t buf[64];
    std::memcpy(buf, left.data, 32);
    std::memcpy(buf + 32, right.data, 32);
    uint256 out;
    SHA3_256(buf, 64, out.data);
    return out;
}

// Tree-height for a block of N leaves. Dilithion duplicates the last leaf
// at odd levels (BuildMerkleRoot does levelSize = (levelSize + 1) / 2),
// so the height is ceil(log2(N)) for N >= 2 and 0 for N <= 1.
//
// Hardened post-redteam (PR #38 BLOCKER B1):
// - Loop counter is `unsigned int` and the shift uses 1ULL to avoid
//   undefined behaviour at height >= 32 (`1u << 32` is UB; on x86_64
//   gcc/clang/MSVC the shift count is masked to 5 bits and `1u << 32`
//   evaluates to 1, so the loop never terminates -- an authenticated
//   RPC caller submitting nTransactions = 0xFFFFFFFF would spin a worker
//   thread forever, DoSing the 8-thread RPC pool with 8 crafted requests.
// - Loop is upper-bounded at 32 iterations: nTransactions is uint32_t,
//   so ceil(log2(N)) <= 32 always. The bound is defensive against
//   miscompilation or future signedness changes.
// - Caller MUST validate nTransactions against a sane block-tx count
//   before calling (e.g. RPC_VerifyTxOutProof caps at MAX_BLOCK_TXS).
int MerkleTreeHeight(uint32_t nTransactions) {
    int height = 0;
    while (height < 32 && (1ULL << height) < nTransactions) ++height;
    return height;
}

// Number of nodes at level `height` (0 = leaves). Mirrors Bitcoin Core's
// CalcTreeWidth().
uint32_t MerkleTreeWidth(uint32_t nTransactions, int height) {
    return (nTransactions + (1u << height) - 1) >> height;
}

// Recurse the merkle tree, computing the hash at (height, pos). At the
// leaf level returns the txid directly. Used to fill in the partial
// merkle tree's "extra" hashes (interior nodes whose subtrees contain
// no matched leaves).
uint256 MerkleHashAt(const std::vector<uint256>& leaves,
                     uint32_t nTransactions,
                     int height,
                     uint32_t pos) {
    if (height == 0) {
        return leaves[pos];
    }
    uint256 left = MerkleHashAt(leaves, nTransactions, height - 1, pos * 2);
    uint256 right;
    if (pos * 2 + 1 < MerkleTreeWidth(nTransactions, height - 1)) {
        right = MerkleHashAt(leaves, nTransactions, height - 1, pos * 2 + 1);
    } else {
        // Odd-leaf case: duplicate the left child (matches BuildMerkleRoot).
        right = left;
    }
    return CombineHashes(left, right);
}

// Build the partial merkle tree's flag-bit + hash stream by traversing the
// full tree top-down. At each interior node:
//   - if any descendant is matched, recurse and emit a 1-bit (no hash)
//   - otherwise emit a 0-bit and the subtree-root hash (terminator)
// At a leaf:
//   - emit a 1-bit if matched, 0-bit otherwise; always emit the leaf hash
//
// `matched[i]` indicates whether leaf i should be included in the proof.
void TraverseAndBuild(int height,
                      uint32_t pos,
                      const std::vector<uint256>& leaves,
                      const std::vector<bool>& matched,
                      uint32_t nTransactions,
                      std::vector<bool>& bits,
                      std::vector<uint256>& hashes) {
    bool parentOfMatch = false;
    for (uint32_t p = pos << height;
         p < ((pos + 1) << height) && p < nTransactions;
         ++p) {
        if (matched[p]) { parentOfMatch = true; break; }
    }
    bits.push_back(parentOfMatch);

    if (height == 0 || !parentOfMatch) {
        hashes.push_back(MerkleHashAt(leaves, nTransactions, height, pos));
    } else {
        TraverseAndBuild(height - 1, pos * 2, leaves, matched, nTransactions,
                         bits, hashes);
        if (pos * 2 + 1 < MerkleTreeWidth(nTransactions, height - 1)) {
            TraverseAndBuild(height - 1, pos * 2 + 1, leaves, matched,
                             nTransactions, bits, hashes);
        }
    }
}

// Reverse of TraverseAndBuild. Walks the partial tree using the supplied
// bits + hashes, and on success returns the merkle root, plus the txids
// at matched leaves in `matched_txids`. Throws on under/over-run.
uint256 TraverseAndExtract(int height,
                           uint32_t pos,
                           uint32_t nTransactions,
                           const std::vector<bool>& bits,
                           const std::vector<uint256>& hashes,
                           size_t& bit_pos,
                           size_t& hash_pos,
                           std::vector<uint256>& matched_txids) {
    if (bit_pos >= bits.size()) {
        throw std::runtime_error("partial merkle tree: ran out of flag bits");
    }
    bool parentOfMatch = bits[bit_pos++];
    if (height == 0 || !parentOfMatch) {
        if (hash_pos >= hashes.size()) {
            throw std::runtime_error("partial merkle tree: ran out of hashes");
        }
        uint256 h = hashes[hash_pos++];
        if (height == 0 && parentOfMatch) {
            matched_txids.push_back(h);
        }
        return h;
    }
    uint256 left = TraverseAndExtract(height - 1, pos * 2, nTransactions,
                                      bits, hashes, bit_pos, hash_pos,
                                      matched_txids);
    uint256 right;
    if (pos * 2 + 1 < MerkleTreeWidth(nTransactions, height - 1)) {
        right = TraverseAndExtract(height - 1, pos * 2 + 1, nTransactions,
                                   bits, hashes, bit_pos, hash_pos,
                                   matched_txids);
        if (right == left) {
            // Bitcoin Core CVE-2012-2459 guard: an interior node with two
            // identical children indicates a malleated tree.
            throw std::runtime_error(
                "partial merkle tree: duplicate child hashes detected");
        }
    } else {
        right = left;
    }
    return CombineHashes(left, right);
}

} // anonymous namespace

// ----------------------------------------------------------------------------
// CRPCServer::NotifyBlockTipChanged
// ----------------------------------------------------------------------------
// Wakes any RPC worker parked on g_wait_cluster_cv. Registered once per
// process from the node's startup path. Idempotent and noexcept-equivalent --
// the chainstate's outer try/catch already protects the loop, but we keep
// the body trivial so even pathological CV state cannot raise.
void CRPCServer::NotifyBlockTipChanged() {
    // ⚠️ THIS NOTIFY CAN BE LOST, AND THE COMMENT HERE USED TO DENY IT. It said
    // "no need to acquire the mutex ... waiters re-check their predicate under the
    // mutex on wake", which is true of a waiter that IS parked and false of one that
    // is not yet. A waiter evaluates its predicate, sees no tip change, and then
    // parks; a notify_all landing in that gap -- between the predicate returning
    // false and the wait actually beginning -- reaches nobody. (It also said
    // `wait_for`; the waits are `wait_until`.)
    //
    // THE BOUND, stated rather than implied: a waiter that misses a wake sleeps
    // until the NEXT OBSERVED NOTIFICATION -- typically the next block connect --
    // or until its own wait deadline (the caller's timeout, capped at 300 s by
    // ResolveWaitTimeoutMs), SUBJECT TO SCHEDULING AND MUTEX-REACQUISITION DELAYS.
    // The qualifier is not pedantry: "wakes on the next block" would be a latency
    // GUARANTEE, and neither the condition variable nor the scheduler offers one.
    // What IS guaranteed is the direction -- a waitfornewblock can return LATE,
    // never WRONG, because it re-reads the tip on wake and reports the truth.
    // Latency, not correctness. (Round-6 F36 asked for the wording; the previous
    // version overstated the bound in the same way the comment above it once
    // overstated the absence of the gap.)
    //
    // WHY THE OBVIOUS FIX IS NOT APPLIED HERE. Taking g_wait_cluster_mtx in this
    // callback would close the gap -- and this callback fires from ConnectTip's
    // m_blockConnectCallbacks loop WITH cs_main HELD, while the wait-* predicates
    // take g_wait_cluster_mtx and then cs_main (via get_tip()). Adding the mutex
    // here creates exactly the AB-BA that does not exist today. The correct fix is
    // to defer the notify past the cs_main release (a post-drain notify) and take
    // the mutex there, which changes the block-connect notify path -- consensus
    // adjacent, and its own review. FILED, not smuggled into a reclamation PR.
    //
    // ⚠️ AND THIS DELTA MARGINALLY WIDENS THE GAP, which is the honest reason to
    // prioritise that filed fix: the wait-* predicates now run an EpochOnlineWindow,
    // whose destructor quiesces between the predicate returning false and the park.
    // A few more instructions in the window that was already there.
    g_wait_cluster_cv.notify_all();
}

// PR #38 red-team C5: shutdown wake-up for the wait-* cluster.
// CRPCServer::Stop() calls this so any worker parked in wait_until wakes
// promptly. Setting the shutdown flag + notify_all is sufficient; the
// wait predicates check the flag and return the current tip without
// waiting for a real chain advancement.
void CRPCServer::NotifyClusterShutdown() {
    g_wait_cluster_shutdown.store(true, std::memory_order_relaxed);
    g_wait_cluster_cv.notify_all();
}

// Test-only reset: Boost test suites in this binary run sequentially and
// share process-wide state. A prior test that called CRPCServer::Stop()
// leaves g_wait_cluster_shutdown=true, which would short-circuit
// wait-* RPC predicates in subsequent tests. Test fixtures call this
// at setup to get a clean slate. Production paths reset implicitly
// via Start().
void CRPCServer::ResetClusterStateForTests() {
    g_wait_cluster_shutdown.store(false, std::memory_order_relaxed);
}


// ----------------------------------------------------------------------------
// CRPCServer::RPC_WaitForNewBlock
// ----------------------------------------------------------------------------
// Block until a new tip is connected (or the timeout expires). Param:
// optional {"timeout_ms": <int>}. Default 30s; capped at 300s.
//
// Behavior matches Bitcoin Core: returns the tip whether or not the
// condition was satisfied (timeouts return the current tip rather than
// raising an error).
std::string CRPCServer::RPC_WaitForNewBlock(const std::string& params) {
    int timeout_ms = ResolveWaitTimeoutMs(params);

    auto get_tip = []() -> std::pair<uint256, int> {
        CBlockIndex* p = g_chainstate.GetTip();
        if (!p) return {uint256{}, -1};
        return {p->GetBlockHash(), p->nHeight};
    };

    auto initial = get_tip();
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeout_ms);

    std::unique_lock<std::mutex> lock(g_wait_cluster_mtx);
    // OFFLINE FOR THE PARK, ONLINE FOR THE PREDICATE. This wait blocks for up to
    // the caller's timeout — 300 s for the wait-* RPCs — and an online worker pins
    // every eviction for that whole period while holding only copied data. The
    // predicate is the only part that resolves anything (get_tip() calls GetTip and
    // immediately copies out {hash, height}), so the predicate is the only part
    // that goes online. Wrapping the whole wait offline instead would make every
    // predicate evaluation a resolve-while-offline.
    // ⚠️ BRACED TO THE WAIT, AND THE FIRST VERSION WAS NOT. A function-scoped
    // offline scope stays alive through everything after the wait — including the
    // `get_tip()` below, which RESOLVES. Every non-shutdown return was therefore a
    // resolve-while-offline: safe (it re-enters under cs_main) but a false alarm on
    // the very counter added to find real ones, which is worse than no counter. The
    // scope must end exactly where the blocking call ends.
    {
        EpochOfflineScope offline_park(&g_chainstate);
        g_wait_cluster_cv.wait_until(lock, deadline, [&]() {
            EpochOnlineWindow online(&g_chainstate);
            return g_wait_cluster_shutdown.load(std::memory_order_relaxed) ||
                   get_tip().first != initial.first;
        });
    }   // re-entered HERE, before anything below resolves
    auto current = get_tip();
    return FormatTipResponse(current.first, current.second);
}

// ----------------------------------------------------------------------------
// CRPCServer::RPC_WaitForBlock
// ----------------------------------------------------------------------------
// Block until the chain tip equals the supplied block hash (or timeout).
// Param: {"hash": "<64-char hex>", "timeout_ms": <int>?}.
std::string CRPCServer::RPC_WaitForBlock(const std::string& params) {
    std::string hash_str;
    if (!TryParseStringParam(params, "hash", hash_str) &&
        !TryParseStringParam(params, "blockhash", hash_str)) {
        throw std::runtime_error("Missing hash parameter");
    }
    uint256 wanted = ParseHash64(hash_str, "hash");
    int timeout_ms = ResolveWaitTimeoutMs(params);

    auto get_tip = []() -> std::pair<uint256, int> {
        CBlockIndex* p = g_chainstate.GetTip();
        if (!p) return {uint256{}, -1};
        return {p->GetBlockHash(), p->nHeight};
    };

    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeout_ms);

    std::unique_lock<std::mutex> lock(g_wait_cluster_mtx);
    // OFFLINE FOR THE PARK, ONLINE FOR THE PREDICATE. This wait blocks for up to
    // the caller's timeout — 300 s for the wait-* RPCs — and an online worker pins
    // every eviction for that whole period while holding only copied data. The
    // predicate is the only part that resolves anything (get_tip() calls GetTip and
    // immediately copies out {hash, height}), so the predicate is the only part
    // that goes online. Wrapping the whole wait offline instead would make every
    // predicate evaluation a resolve-while-offline.
    // ⚠️ BRACED TO THE WAIT, AND THE FIRST VERSION WAS NOT. A function-scoped
    // offline scope stays alive through everything after the wait — including the
    // `get_tip()` below, which RESOLVES. Every non-shutdown return was therefore a
    // resolve-while-offline: safe (it re-enters under cs_main) but a false alarm on
    // the very counter added to find real ones, which is worse than no counter. The
    // scope must end exactly where the blocking call ends.
    {
        EpochOfflineScope offline_park(&g_chainstate);
        g_wait_cluster_cv.wait_until(lock, deadline, [&]() {
            EpochOnlineWindow online(&g_chainstate);
            return g_wait_cluster_shutdown.load(std::memory_order_relaxed) ||
                   get_tip().first == wanted;
        });
    }   // re-entered HERE, before anything below resolves
    auto current = get_tip();
    return FormatTipResponse(current.first, current.second);
}

// ----------------------------------------------------------------------------
// CRPCServer::RPC_WaitForBlockHeight
// ----------------------------------------------------------------------------
// Block until the chain tip is at least the supplied height (or timeout).
// Param: {"height": <int>, "timeout_ms": <int>?}.
std::string CRPCServer::RPC_WaitForBlockHeight(const std::string& params) {
    int64_t target = -1;
    if (!TryParseIntParam(params, "height", target)) {
        throw std::runtime_error("Missing height parameter");
    }
    if (target < 0) throw std::runtime_error("height must be non-negative");
    int timeout_ms = ResolveWaitTimeoutMs(params);

    auto get_tip = []() -> std::pair<uint256, int> {
        CBlockIndex* p = g_chainstate.GetTip();
        if (!p) return {uint256{}, -1};
        return {p->GetBlockHash(), p->nHeight};
    };

    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeout_ms);

    std::unique_lock<std::mutex> lock(g_wait_cluster_mtx);
    // OFFLINE FOR THE PARK, ONLINE FOR THE PREDICATE. This wait blocks for up to
    // the caller's timeout — 300 s for the wait-* RPCs — and an online worker pins
    // every eviction for that whole period while holding only copied data. The
    // predicate is the only part that resolves anything (get_tip() calls GetTip and
    // immediately copies out {hash, height}), so the predicate is the only part
    // that goes online. Wrapping the whole wait offline instead would make every
    // predicate evaluation a resolve-while-offline.
    // ⚠️ BRACED TO THE WAIT, AND THE FIRST VERSION WAS NOT. A function-scoped
    // offline scope stays alive through everything after the wait — including the
    // `get_tip()` below, which RESOLVES. Every non-shutdown return was therefore a
    // resolve-while-offline: safe (it re-enters under cs_main) but a false alarm on
    // the very counter added to find real ones, which is worse than no counter. The
    // scope must end exactly where the blocking call ends.
    {
        EpochOfflineScope offline_park(&g_chainstate);
        g_wait_cluster_cv.wait_until(lock, deadline, [&]() {
            EpochOnlineWindow online(&g_chainstate);
            return g_wait_cluster_shutdown.load(std::memory_order_relaxed) ||
                   get_tip().second >= target;
        });
    }   // re-entered HERE, before anything below resolves
    auto current = get_tip();
    return FormatTipResponse(current.first, current.second);
}

// ----------------------------------------------------------------------------
// CRPCServer::RPC_GetTxOutProof
// ----------------------------------------------------------------------------
// Returns a hex-encoded partial-merkle-tree proof for the supplied set of
// txids, embedded in the format:
//
//   [block_hash : 32]              -- which block these txids live in
//   [num_transactions : varint]    -- total tx count in the block
//   [hashes : varint + 32 each]    -- partial-merkle-tree hashes
//   [flag_bits : varint + bytes]   -- packed traversal flag bits
//
// Mirrors Bitcoin Core's CMerkleBlock serialization (BIP 37 partial merkle
// tree wire format) but uses Dilithion's SHA3-256 inner combiner.
//
// Param: {"txids": ["<hex>", ...], "blockhash": "<hex>"}. The blockhash is
// optional iff txindex is enabled and all txids resolve to the same block.
//
// Active-chain rule (Bitcoin Core src/rpc/txoutproof.cpp, master 0e9018e8,
// read live 2026-09-18): gettxoutproof applies NO active-chain check. With an
// explicit blockhash it proves against that block ("Block not found" only if
// the block is unknown); without one it proves against whichever block the
// UTXO set or the txindex names — an abandoned branch included.
// DIVERGENCE (lookup, not the active-chain rule): without a blockhash, Core
// first looks each txid up in the UTXO set (a still-unspent output names its
// block) and falls back to the txindex; Dilithion has no UTXO-set lookup
// here and REQUIRES the txindex ("blockhash required (txindex not enabled)").
// So "matches Core" below is about the active-chain rule only. The check
// lives in verifytxoutproof, which refuses a proof whose block is not on the
// active chain (Core parity, D-DIL-2026-09-19-1). On that rule this handler
// matches Core, so an orphan the txindex still holds (B2) yields a proof naming the
// orphaned block, and verifytxoutproof rejects that proof.
std::string CRPCServer::RPC_GetTxOutProof(const std::string& params) {
    if (!m_blockchain) throw std::runtime_error("Blockchain not initialized");

    // Parse txids array. We only accept the explicit object-style array
    // form: "txids":["...","..."].
    size_t arr_pos = params.find("\"txids\"");
    if (arr_pos == std::string::npos) {
        throw std::runtime_error("Missing txids parameter");
    }
    size_t lb = params.find('[', arr_pos);
    size_t rb = params.find(']', arr_pos);
    if (lb == std::string::npos || rb == std::string::npos || rb < lb) {
        throw std::runtime_error("Invalid txids parameter (expect array)");
    }
    std::string array_body = params.substr(lb + 1, rb - lb - 1);
    std::vector<uint256> wanted_txids;
    {
        size_t i = 0;
        while (i < array_body.size()) {
            size_t q1 = array_body.find('"', i);
            if (q1 == std::string::npos) break;
            size_t q2 = array_body.find('"', q1 + 1);
            if (q2 == std::string::npos) break;
            wanted_txids.push_back(
                ParseHash64(array_body.substr(q1 + 1, q2 - q1 - 1), "txid"));
            i = q2 + 1;
        }
    }
    if (wanted_txids.empty()) {
        throw std::runtime_error("txids array is empty");
    }

    // Resolve blockhash: explicit param, else look up the first txid via
    // txindex and require the rest to match.
    std::string bh_str;
    bool have_bh = TryParseStringParam(params, "blockhash", bh_str);
    uint256 block_hash;
    if (have_bh) {
        block_hash = ParseHash64(bh_str, "blockhash");
    } else {
        if (!g_tx_index) {
            throw std::runtime_error(
                "blockhash required (txindex not enabled)");
        }
        // Panel 16b8b807 (R8): skip a corrupted index, as getrawtransaction
        // and gettransaction do (they report the index as unusable; this handler
        // asks for the blockhash instead of proving against a block named by a
        // record the index has disowned).
        if (g_tx_index->IsCorrupted()) {
            throw std::runtime_error(
                "blockhash required (txindex is corrupted; a restart rebuilds it)");
        }
        // Panel 16b8b807 (R3): an unreadable record is not "not found".
        uint32_t pos_unused = 0;
        bool read_error = false;
        if (!g_tx_index->FindTx(wanted_txids[0], block_hash, pos_unused, &read_error)) {
            if (read_error) {
                throw std::runtime_error(
                    "txindex could not be read for the first txid (supply blockhash)");
            }
            throw std::runtime_error("First txid not found in any block");
        }
        for (size_t i = 1; i < wanted_txids.size(); ++i) {
            uint256 other_block;
            if (!g_tx_index->FindTx(wanted_txids[i], other_block, pos_unused, &read_error)) {
                if (read_error) {
                    throw std::runtime_error(
                        "txindex could not be read for a txid (supply blockhash)");
                }
                throw std::runtime_error(
                    "txid not found in any block (txindex)");
            }
            if (!(other_block == block_hash)) {
                throw std::runtime_error(
                    "all txids must belong to the same block");
            }
        }
    }

    CBlock block;
    if (!m_blockchain->ReadBlock(block_hash, block)) {
        throw std::runtime_error("Block not found");
    }
    CBlockValidator validator;
    std::vector<CTransactionRef> transactions;
    std::string err;
    if (!validator.DeserializeBlockTransactions(block, transactions, err)) {
        throw std::runtime_error("Failed to deserialize block: " + err);
    }
    if (transactions.empty()) {
        throw std::runtime_error("Block has no transactions");
    }

    // Build leaf hash array + matched bitmap.
    std::vector<uint256> leaves;
    leaves.reserve(transactions.size());
    for (const auto& tx : transactions) leaves.push_back(tx->GetHash());

    std::vector<bool> matched(leaves.size(), false);
    {
        std::set<uint256> wanted_set(wanted_txids.begin(), wanted_txids.end());
        size_t found = 0;
        for (size_t i = 0; i < leaves.size(); ++i) {
            if (wanted_set.count(leaves[i])) {
                matched[i] = true;
                ++found;
            }
        }
        if (found != wanted_set.size()) {
            throw std::runtime_error(
                "Not all requested txids are present in the block");
        }
    }

    int height = MerkleTreeHeight(static_cast<uint32_t>(leaves.size()));
    std::vector<bool> bits;
    std::vector<uint256> hashes;
    TraverseAndBuild(height, 0, leaves, matched,
                     static_cast<uint32_t>(leaves.size()), bits, hashes);

    // Serialize: blockhash + nTransactions + hash array + flag bytes.
    CDataStream stream;
    stream.WriteUint256(block_hash);
    stream.WriteUint32(static_cast<uint32_t>(leaves.size()));
    stream.WriteCompactSize(hashes.size());
    for (const auto& h : hashes) stream.WriteUint256(h);
    // Pack bits LSB-first per byte (matches BIP 37 wire format).
    std::vector<uint8_t> packed((bits.size() + 7) / 8, 0);
    for (size_t i = 0; i < bits.size(); ++i) {
        if (bits[i]) packed[i / 8] |= (1u << (i % 8));
    }
    stream.WriteCompactSize(packed.size());
    stream.write(packed.data(), packed.size());

    std::string hex = HexStr(stream.GetData());
    return "\"" + hex + "\"";
}

// ----------------------------------------------------------------------------
// CRPCServer::RPC_VerifyTxOutProof
// ----------------------------------------------------------------------------
// Inverse of RPC_GetTxOutProof: deserializes the proof, walks the partial
// merkle tree, and returns the txids that the proof witnesses inclusion
// for. Returns an empty array if the proof is structurally valid but
// witnesses no transactions; throws if malformed.
//
// ACTIVE-CHAIN RULE -- Bitcoin Core parity (D-DIL-2026-09-19-1). Core's
// verifytxoutproof (src/rpc/txoutproof.cpp, master 0e9018e8, read live
// 2026-09-18) looks the proof's block up under cs_main and throws "Block not
// found in chain" unless ActiveChain().Contains(*pindex) && pindex->nTx != 0.
// This handler does the same for the PROOF'S OWN block -- the block hash the
// proof carries, never a block resolved from any of its txids: a txid can sit
// in both an abandoned block and an active one after a reorg, and a check
// keyed to the txid would vouch for a proof naming the abandoned block. The
// verdict covers every txid the proof witnesses, because they are all
// witnessed against that one block. Lookup and membership share ONE cs_main
// hold (ResolveActiveChainMembershipByHash).
//   * Unknown block, or a block not on the active chain -> throws
//     "Block not found in chain" (Core's wording). BEHAVIOUR CHANGE: before
//     this fold the handler returned the txids for any structurally valid
//     proof and left the active-chain check to the caller.
//   * Core's `nTx != 0` term has no Dilithion analogue: CBlockIndex::nTx is
//     never assigned outside its constructors, the copy constructor and the
//     block-index (de)serializer (grep "nTx" over src/, 2026-09-19), so a
//     literal port would refuse every proof. It guards "header known, body
//     never received"; a block on the active chain was connected, so its
//     body was received.
//   * MERKLE-ROOT CHECK (COORD ruling under D-DIL-2026-09-19-1, Core parity):
//     the root reconstructed from the partial merkle tree must equal the
//     proof block's header-committed hashMerkleRoot; if it does not, the
//     handler returns an EMPTY ARRAY `[]`, exactly as Core does, never the
//     success-shaped object. BEHAVIOUR CHANGE: before this fold an invalid
//     proof got a normal response and the caller had to compare `merkleroot`
//     itself. Without this check, a hand-made proof naming a real active
//     block with arbitrary txids would get a server-side "in_active_chain":
//     true.
//   * ORDER -- a recorded divergence from Core, forced by the wire format.
//     Core checks the root FIRST, against the header carried INSIDE its
//     proof (CMerkleBlock), and returns [] before any block lookup; then it
//     throws "Block not found in chain". Dilithion's proof carries only the
//     block hash, so the only trustworthy root is the one in the node's own
//     block index: this handler looks the block up and checks membership
//     first (unknown / off-chain -> throws), and compares roots second
//     (mismatch -> []). Both orders reject both kinds of bad proof; they
//     differ only in which rejection a proof that is BOTH off-chain and
//     root-invalid receives (Core: [], here: the throw).
//   * Core's `pindex->nTx == merkleBlock.txn.GetNumTransactions()` check is
//     not ported for the same reason as `nTx != 0` below: nTx is never
//     populated. The root commits to the leaves; the CVE-2012-2459 guard in
//     TraverseAndExtract rejects duplicated interior children.
//   * On success the response also carries "in_active_chain": true and
//     "confirmations" (tip - height + 1) from the same locked snapshot.
//
// Static: g_chainstate is the chainstate both node mains register with this
// server (rpc_server.RegisterChainState(&g_chainstate), dilithion-node.cpp
// and dilv-node.cpp), the same object the static wait-* RPCs read.
//
// Param: {"proof": "<hex>"}.
std::string CRPCServer::RPC_VerifyTxOutProof(const std::string& params) {
    std::string hex;
    if (!TryParseStringParam(params, "proof", hex)) {
        throw std::runtime_error("Missing proof parameter");
    }
    if (!IsHex(hex)) {
        throw std::runtime_error("proof is not valid hex");
    }
    auto bytes = ParseHex(hex);
    if (bytes.empty()) {
        throw std::runtime_error("proof is empty");
    }

    CDataStream stream(bytes);
    uint256 block_hash = stream.ReadUint256();
    uint32_t nTransactions = stream.ReadUint32();
    if (nTransactions == 0) {
        throw std::runtime_error("proof: nTransactions must be > 0");
    }
    // Cap nTransactions at a sane block-tx upper bound, so the tree-height
    // computation and the hash reservation below stay within sane limits.
    // Bitcoin Core caps via MAX_BLOCK_WEIGHT/MIN_TRANSACTION_WEIGHT
    // (~250k). Dilithion's Consensus::MAX_TX_PER_BLOCK is the right
    // analog. Pick a generous defensive bound that still rejects the
    // pathological cases above; tighter than MAX_BLOCK_WEIGHT but well
    // above any plausible legitimate block.
    static constexpr uint32_t kVerifyTxOutProofMaxTxs = 1'000'000;
    if (nTransactions > kVerifyTxOutProofMaxTxs) {
        throw std::runtime_error(
            "proof: nTransactions exceeds maximum (" +
            std::to_string(kVerifyTxOutProofMaxTxs) + ")");
    }
    uint64_t nHashes = stream.ReadCompactSize();
    if (nHashes > nTransactions) {
        throw std::runtime_error("proof: too many hashes");
    }
    std::vector<uint256> hashes;
    hashes.reserve(static_cast<size_t>(nHashes));
    for (uint64_t i = 0; i < nHashes; ++i) {
        hashes.push_back(stream.ReadUint256());
    }
    uint64_t nFlagBytes = stream.ReadCompactSize();
    if (nFlagBytes > nTransactions) {
        // Each leaf consumes exactly one flag bit on the way down; interior
        // nodes add at most one more. nFlagBytes > nTransactions is a fast
        // rejection of grossly oversized proofs.
        throw std::runtime_error("proof: flag-byte count exceeds tx count");
    }
    std::vector<uint8_t> packed = stream.read(static_cast<size_t>(nFlagBytes));
    std::vector<bool> bits(nFlagBytes * 8);
    for (size_t i = 0; i < bits.size(); ++i) {
        bits[i] = (packed[i / 8] & (1u << (i % 8))) != 0;
    }

    int height = MerkleTreeHeight(nTransactions);
    std::vector<uint256> matched_txids;
    size_t bit_pos = 0;
    size_t hash_pos = 0;
    uint256 root = TraverseAndExtract(height, 0, nTransactions, bits, hashes,
                                      bit_pos, hash_pos, matched_txids);
    if (hash_pos != hashes.size()) {
        throw std::runtime_error("proof: trailing hashes were not consumed");
    }
    // Stray high-end bits beyond the last full byte are allowed (padding),
    // but every bit consumed up to bit_pos must be valid.
    if (bit_pos > bits.size()) {
        throw std::runtime_error("proof: walked past end of flag bits");
    }

    // Active-chain rule (see the header comment): keyed to the proof's own
    // block_hash, resolved under one cs_main hold, which also copies out the
    // header's merkle root.
    bool block_known = false;
    int tip_height = -1;
    int block_height = -1;
    uint256 header_merkle_root;
    const bool in_active_chain = ResolveActiveChainMembershipByHash(
        g_chainstate, block_hash, block_known, tip_height, block_height,
        header_merkle_root);
    if (!in_active_chain) {
        throw std::runtime_error("Block not found in chain");
    }
    // LEGACY ZERO ROOT (panel pack 1, raised by the pack builder). The header
    // merkle root entered the stored block-index record format on 2025-11-26;
    // a record written before then loads with hashMerkleRoot == 0, and every
    // VALID proof on such a block would compare against zero and get `[]`.
    // Not expected on current chains, so this is defensive: when the index root
    // is zero, take the root from the block body in the chain database, read
    // by the proof's block hash. If the body cannot be read the root stays
    // zero and the comparison below FAILS CLOSED (`[]`) -- a missing root is
    // never read as "accept".
    if (header_merkle_root.IsNull()) {
        CBlockchainDB* chain_db = s_static_rpc_blockchain.load();
        CBlock body;
        if (chain_db != nullptr && chain_db->ReadBlock(block_hash, body)) {
            header_merkle_root = body.hashMerkleRoot;
        }
    }
    // Merkle-root check (see the header comment): an invalid proof yields
    // Core's empty result, never a success-shaped response.
    if (root != header_merkle_root) {
        return "[]";
    }
    // Panel 16b8b807 (R8): a structurally valid proof on an active block that
    // witnesses NO transaction returns Core's shape -- an empty array, as the
    // header comment above always said -- not a success-shaped object with
    // "in_active_chain":true and an empty txids list.
    if (matched_txids.empty()) {
        return "[]";
    }
    const int confirmations = tip_height - block_height + 1;

    std::ostringstream oss;
    oss << "{\"merkleroot\":\"" << root.GetHex() << "\","
        << "\"blockhash\":\"" << block_hash.GetHex() << "\","
        << "\"in_active_chain\":" << (in_active_chain ? "true" : "false") << ","
        << "\"confirmations\":" << confirmations << ","
        << "\"txids\":[";
    for (size_t i = 0; i < matched_txids.size(); ++i) {
        if (i) oss << ",";
        oss << "\"" << matched_txids[i].GetHex() << "\"";
    }
    oss << "]}";
    return oss.str();
}
