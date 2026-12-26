// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Dilithion Node - Main Application
 *
 * Integrates all components:
 * - Phase 1: Blockchain storage, mempool, fees
 * - Phase 2: P2P networking
 * - Phase 3: Mining
 * - Phase 4: Wallet, RPC server
 *
 * Usage:
 *   dilithion-node [options]
 *     --datadir=<path>      Data directory (default: ~/.dilithion)
 *     --rpcport=<port>      RPC server port (default: 8332)
 *     --mine                Start mining automatically
 *     --threads=<n>         Mining threads (default: auto-detect)
 */

// Memory management: malloc_trim to combat glibc arena fragmentation
#ifdef __linux__
#include <malloc.h>  // malloc_trim()
#endif

// macOS: detect Rosetta 2 translation (x86_64 binary on Apple Silicon)
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

// v4.1-rc2 ISSUE-2 fix: isatty() check for non-interactive stdin detection
#ifdef _WIN32
#include <io.h>      // _isatty / _fileno
#else
#include <unistd.h>  // isatty / fileno
#endif

#include <node/blockchain_storage.h>
#include <node/block_processing.h>
#include <node/getheaders_reply.h>
#include <node/dna_broadcast.h>
#include <node/startup_rejudge.h>  // HOSTLOOP C5: startup re-judgement
#include <node/mempool.h>
#include <node/utxo_set.h>
#include <node/chainstate_integrity_monitor.h>  // v4.4 Block 8
#include <node/genesis.h>
#include <node/block_index.h>
#include <consensus/params.h>
#include <net/peers.h>
#include <net/net.h>
#include <net/tx_relay.h>
#include <net/socket.h>
#include <net/sock.h>
#include <net/async_broadcaster.h>
// REMOVED: #include <net/message_queue.h> - CMessageProcessorQueue was unused (CConnman handles messages directly)
#include <net/headers_manager.h>
#include <net/orphan_manager.h>
#include <node/resource_monitor.h>  // BUG #275: Memory pressure monitoring
#include <net/block_fetcher.h>
#include <net/block_tracker.h>  // IBD BOTTLENECK FIX: For CBlockTracker state updates
// REMOVED: #include <net/node_state.h> - CNodeStateManager replaced by CPeerManager
#include <node/block_validation_queue.h>  // Phase 2: Async block validation queue
#include <net/feeler.h>  // Bitcoin Core-style feeler connections
#include <net/connman.h>  // Phase 5: Event-driven connection manager
#include <net/upnp.h>     // UPnP automatic port mapping
#include <api/http_server.h>
#include <api/cached_stats.h>
#include <api/metrics.h>
#include <miner/controller.h>
#include <miner/vdf_miner.h>
#include <vdf/vdf.h>
#include <vdf/cooldown_tracker.h>
#include <consensus/vdf_validation.h>
#include <wallet/wallet.h>
#include <wallet/wallet_preserve.h>  // PreserveUnreadableWallet (shared with dilv-node)
#include <wallet/wallet_load_guard.h>  // ClassifyWalletFileWithRetry (shared with dilv-node)
#include <wallet/passphrase_validator.h>
#include <rpc/server.h>
#include <rpc/auth.h>      // CVE-2026-RPC-AUTH: RPCAuth::InitializeAuth
#include <rpc/rest_api.h>  // REST API for light wallet
#include <rpc/ratelimiter.h>  // LP-12: per-IP rate limiter for the HTTP REST path
#include <core/chainparams.h>
#include <consensus/pow.h>
#include <consensus/chain.h>
#include <consensus/reorg_wal.h>   // CReorgWAL::DiscardRecordFiles (-reindex)
#include <consensus/validation.h>  // CRITICAL-3 FIX: For CBlockValidator
#include <dfmp/dfmp.h>             // DFMP: Fair Mining Protocol
#include <dfmp/identity_db.h>      // DFMP: Identity persistence
#include <dfmp/mik.h>              // DFMP v2.0: Mining Identity Key
#include <dfmp/mik_registration_file.h>  // Persistent MIK registration PoW
#include <node/registration_manager.h>   // v4.0.18: first-time registration state machine
#include <util/chain_reset.h>      // --reset-chain helper
#include <node/chain_migration.h> // chain-relaunch genesis-mismatch migration
#include <consensus/tx_validation.h>  // BUG #108 FIX: For CTransactionValidator
#include <consensus/signature_batch_verifier.h>  // Phase 3.2: Batch signature verification
#include <consensus/chain_verifier.h>  // Chain integrity validation (Bug #17)
#include <index/tx_index.h>            // PR-3: optional transaction index
#include <index/coinstatsindex.h>      // PR-BA-2: optional UTXO-set stats index
#include <index/index_teardown.h>      // panel 16b8b807 L1: scope-exit index teardown
#include <node/mempool_persist.h>      // PR-MP-2: mempool persistence (DumpMempool / LoadMempool)
#include <policy/fees.h>               // PR-EF-2: CBlockPolicyEstimator + g_fee_estimator
#include <policy/fee_persist.h>        // PR-EF-2: fee_estimates.dat (DumpFeeEstimates / LoadFeeEstimates)
#include <consensus/validation.h>      // PR-EF-2: DeserializeBlockTransactions for the connect callback
#include <crypto/randomx_hash.h>
#include <util/logging.h>  // Bitcoin Core-style logging
#include <util/test_log_knob.h>
#include <util/stacktrace.h>  // Phase 2.2: Crash diagnostics
#include <util/pidfile.h>  // STRESS TEST FIX: Stale lock detection
#include <util/system.h>  // EnsureDataDirExists for first-run setup
#include <util/config.h>  // Phase 10: Configuration system
#include <util/config_validator.h>  // UX: Configuration validation
#include <util/error_format.h>  // User experience: Better error messages
#include <util/bench.h>  // Performance: Benchmarking
#include <digital_dna/digital_dna_rpc.h>  // Digital DNA RPC commands
#include <digital_dna/verification_manager.h>  // Phase 2: DNA Verification & Attestation
#include <digital_dna/dna_verification.h>       // Phase 3: Verification status for DFMP v3.4
#include <digital_dna/sample_rate_limiter.h>   // Phase 1 propagation: receive-side rate limit
#include <node/wallet_rescan_policy.h>
#include <attestation/seed_attestation.h>       // Phase 2+3: Seed-attested MIK registration
#include <net/asn_database.h>                    // Phase 2+3: ASN database for datacenter IP check
#include <util/strencodings.h>                   // HexStr, ParseHex

#include <algorithm>  // Phase 4: Trust-based relay sorting
#include <array>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <string>
#include <sstream>  // For mnemonic display parsing
#include <memory>
#include <csignal>
#include <util/shutdown_progress.h>
#include <cstring>
#include <cassert>
#include <util/assert.h>   // ConsensusInvariant (round-8 F50 startup assertion)
#include <thread>
#include <chrono>
#include <atomic>
#include <optional>
#include <queue>  // CRITICAL-2 FIX: For iterative orphan resolution
#include <deque>  // Tip divergence: Rolling window for self-mined block ratio
#include <set>  // BUG #109 FIX: For tracking spent outpoints in block template
#include <filesystem>  // BUG #56: For wallet file existence check
#include <unordered_map>  // BUG #149: For tracking requested parent blocks
#include <mutex>  // BUG #149: For thread-safe parent tracking
#include <random>  // Digital DNA: Random peer selection for P2P measurements

#ifdef _WIN32
    #include <winsock2.h>   // For socket functions
    #include <ws2tcpip.h>   // For inet_pton
    #include <windows.h>    // For GlobalMemoryStatusEx (Bug #23 fix)
    #include <dbghelp.h>    // For StackWalk64, SymFromAddr (crash stack traces)
#else
    #include <arpa/inet.h>  // For inet_pton on Unix
    #include <netdb.h>      // For gethostname, getaddrinfo
    #include <unistd.h>     // For gethostname
    #include <sys/stat.h>   // For chmod (RPC cookie file permissions)
#endif

// Windows API macro conflicts - undef after including headers
#ifdef _WIN32
    #ifdef SendMessage
        #undef SendMessage  // Windows defines this as SendMessageA/SendMessageW
    #endif

// CRASH HANDLER: Log crash info to file before terminating
static LONG WINAPI CrashHandler(EXCEPTION_POINTERS* pExceptionInfo) {
    // Get data directory for crash log
    std::string crashLogPath = "dilithion_crash.log";
    char* appdata = std::getenv("APPDATA");
    if (appdata) {
        crashLogPath = std::string(appdata) + "\\.dilithion\\crash.log";
    }

    std::ofstream crashLog(crashLogPath, std::ios::app);
    if (crashLog) {
        auto now = std::chrono::system_clock::now();
        auto time_t_now = std::chrono::system_clock::to_time_t(now);

        crashLog << "\n========== CRASH REPORT ==========" << std::endl;
        crashLog << "Time: " << std::ctime(&time_t_now);
        crashLog << "Exception Code: 0x" << std::hex << pExceptionInfo->ExceptionRecord->ExceptionCode << std::dec << std::endl;
        crashLog << "Exception Address: 0x" << std::hex << (uintptr_t)pExceptionInfo->ExceptionRecord->ExceptionAddress << std::dec << std::endl;

        // Decode common exception codes
        switch (pExceptionInfo->ExceptionRecord->ExceptionCode) {
            case 0xC0000005: {
                crashLog << "Type: ACCESS_VIOLATION (segfault)" << std::endl;
                // Log read/write flag and target address for access violations
                if (pExceptionInfo->ExceptionRecord->NumberParameters >= 2) {
                    ULONG_PTR rwFlag = pExceptionInfo->ExceptionRecord->ExceptionInformation[0];
                    ULONG_PTR targetAddr = pExceptionInfo->ExceptionRecord->ExceptionInformation[1];
                    crashLog << "Access Type: " << (rwFlag == 0 ? "READ" : (rwFlag == 1 ? "WRITE" : "DEP"))
                             << " at address 0x" << std::hex << targetAddr << std::dec << std::endl;
                }
                break;
            }
            case 0xC00000FD: crashLog << "Type: STACK_OVERFLOW" << std::endl; break;
            case 0xC0000094: crashLog << "Type: INTEGER_DIVIDE_BY_ZERO" << std::endl; break;
            case 0xC000001D: crashLog << "Type: ILLEGAL_INSTRUCTION" << std::endl; break;
            case 0xC0000409: crashLog << "Type: STACK_BUFFER_OVERRUN" << std::endl; break;
            default: crashLog << "Type: Unknown" << std::endl; break;
        }

        // Log register state
        CONTEXT* ctx = pExceptionInfo->ContextRecord;
        crashLog << "Registers: RIP=0x" << std::hex << ctx->Rip
                 << " RSP=0x" << ctx->Rsp
                 << " RBP=0x" << ctx->Rbp
                 << " RAX=0x" << ctx->Rax
                 << " RBX=0x" << ctx->Rbx
                 << " RCX=0x" << ctx->Rcx
                 << " RDX=0x" << ctx->Rdx << std::dec << std::endl;

        // Stack trace using StackWalk64 from the exception context
        crashLog << "Stack trace:" << std::endl;
        {
            HANDLE process = GetCurrentProcess();
            HANDLE thread = GetCurrentThread();
            SymInitialize(process, NULL, TRUE);

            STACKFRAME64 sf = {};
            sf.AddrPC.Offset = ctx->Rip;
            sf.AddrPC.Mode = AddrModeFlat;
            sf.AddrFrame.Offset = ctx->Rbp;
            sf.AddrFrame.Mode = AddrModeFlat;
            sf.AddrStack.Offset = ctx->Rsp;
            sf.AddrStack.Mode = AddrModeFlat;

            // Get module base for RVA calculation
            HMODULE hModule = NULL;
            GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                              (LPCSTR)ctx->Rip, &hModule);
            uintptr_t moduleBase = (uintptr_t)hModule;
            crashLog << "Module base: 0x" << std::hex << moduleBase << std::dec << std::endl;

            for (int i = 0; i < 30; i++) {
                if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, process, thread,
                                &sf, ctx, NULL, SymFunctionTableAccess64,
                                SymGetModuleBase64, NULL)) {
                    break;
                }
                if (sf.AddrPC.Offset == 0) break;

                uintptr_t addr = sf.AddrPC.Offset;
                uintptr_t rva = addr - moduleBase;

                // Try to resolve symbol name
                char symBuf[sizeof(SYMBOL_INFO) + 256];
                SYMBOL_INFO* sym = (SYMBOL_INFO*)symBuf;
                sym->SizeOfStruct = sizeof(SYMBOL_INFO);
                sym->MaxNameLen = 255;
                DWORD64 displacement = 0;

                if (SymFromAddr(process, addr, &displacement, sym)) {
                    crashLog << "  [" << i << "] 0x" << std::hex << addr
                             << " (RVA 0x" << rva << ") " << sym->Name
                             << "+0x" << displacement << std::dec << std::endl;
                } else {
                    crashLog << "  [" << i << "] 0x" << std::hex << addr
                             << " (RVA 0x" << rva << ")" << std::dec << std::endl;
                }
            }
            SymCleanup(process);
        }

        crashLog << "===================================" << std::endl;
        crashLog.close();

        std::cerr << "\n[CRASH] Fatal exception occurred. Details written to: " << crashLogPath << std::endl;
        std::cerr << "[CRASH] Code=0x" << std::hex << pExceptionInfo->ExceptionRecord->ExceptionCode
                  << " Addr=0x" << (uintptr_t)pExceptionInfo->ExceptionRecord->ExceptionAddress
                  << " RIP=0x" << pExceptionInfo->ContextRecord->Rip << std::dec << std::endl;
        if (pExceptionInfo->ExceptionRecord->ExceptionCode == 0xC0000005 &&
            pExceptionInfo->ExceptionRecord->NumberParameters >= 2) {
            std::cerr << "[CRASH] " << (pExceptionInfo->ExceptionRecord->ExceptionInformation[0] == 0 ? "READ" : "WRITE")
                      << " at 0x" << std::hex << pExceptionInfo->ExceptionRecord->ExceptionInformation[1] << std::dec << std::endl;
        }
    }

    return EXCEPTION_CONTINUE_SEARCH;  // Let default handler terminate
}
#endif

// Global chain state (defined in src/core/globals.cpp)
extern CChainState g_chainstate;

// Phase 1.2: NodeContext for centralized global state management (Bitcoin Core pattern)
#include <core/node_context.h>
#include <node/ibd_coordinator.h>  // Phase 5.1: IBD Coordinator
#include <net/port/sync_coordinator_adapter.h>  // Phase 6 PR6.5a: adapter
extern NodeContext g_node_context;

// Phase 5: Helper function to connect to a peer (for outbound connections)
// BUG #139 FIX: Don't send VERSION here - SocketHandler will send it
// after connection completes (STATE_CONNECTING -> STATE_CONNECTED)
// Can be called from any thread since it uses g_node_context
static int ConnectAndHandshake(const NetProtocol::CAddress& addr, bool manual = false) {
    if (!g_node_context.connman || !g_node_context.peer_manager) {
        return -1;
    }
    auto pnode = g_node_context.connman->ConnectNode(addr, manual);
    if (!pnode) {
        return -1;
    }
    // BUG #139: Don't send VERSION here - connection is still in progress
    // SocketHandler will detect connection completion and send VERSION
    return pnode->id;
}

// Global node state for signal handling (defined in src/core/globals.cpp)
struct NodeState {
    std::atomic<bool> running{false};
    std::atomic<bool> new_block_found{false};  // Signals main loop to update mining template
    std::atomic<bool> mining_enabled{false};   // Whether user requested --mine
    std::atomic<uint64_t> template_version{0}; // BUG #109 FIX: Template version counter for race detection
    std::string mining_address_override;       // --mining-address=Dxxx (empty = use wallet default)
    bool rotate_mining_address{false};         // --rotate-mining-address (new HD address per block)
    bool shared_heat{true};                    // Phase 3b: shared cluster heat (default ON)
    CRPCServer* rpc_server = nullptr;
    CMiningController* miner = nullptr;
    CWallet* wallet = nullptr;
    CSocket* p2p_socket = nullptr;
    CHttpServer* http_server = nullptr;
};
extern NodeState g_node_state;

// Phase 1.2: NodeContext for centralized global state management (Bitcoin Core pattern)
#include <core/node_context.h>
#include <node/ibd_coordinator.h>  // Phase 5.1: IBD Coordinator
#include <net/port/sync_coordinator_adapter.h>  // Phase 6 PR6.5a: adapter
extern NodeContext g_node_context;

// Global flag for UTXO sync optimization (defined in utxo_set.cpp)
// false during IBD (speed), true after IBD (durability)
extern std::atomic<bool> g_utxo_sync_enabled;

// Global async broadcaster pointer (initialized in main)
CAsyncBroadcaster* g_async_broadcaster = nullptr;

// v4.6.0 lane E fold (E6): QuiesceAndDetach() nulls g_node_context's pointers
// to main's try-scope locals; these are this main's LEGACY copies of the same
// locals, which nothing nulled -- they dangled once main's scope unwound. It
// runs inside the same cs_main critical section as the NodeContext detach, on
// the normal path (DETACH_ALL) and in every NodeQuiesceGuard (that guard's own
// field). Defined HERE because each TU carries its own NodeState layout.
// scripts/check_shutdown_order.sh pins its body and its registration.
static void DetachLegacyNodeState(unsigned fields) noexcept {
    if (fields & NodeContext::DETACH_RPC_SERVER) g_node_state.rpc_server = nullptr;
    if (fields & NodeContext::DETACH_HTTP_SERVER) g_node_state.http_server = nullptr;
    if (fields & NodeContext::DETACH_MINER) g_node_state.miner = nullptr;
    if (fields & NodeContext::DETACH_WALLET) g_node_state.wallet = nullptr;
    if (fields & NodeContext::DETACH_ASYNC_BROADCASTER) g_async_broadcaster = nullptr;
}

// v4.0.17: Pending miner-win notifications. Pushed by the block-submit
// handler when our mined block initially becomes tip; consumed by the
// deferred-outcome block-connect callback once a child block is connected
// on top (settling the round). See callback registration ~line 5350 for
// the full rationale. Mirrors the dilv-node.cpp implementation.
struct PendingMinerWin {
    uint256 blockHash;
    int     height;
};
static std::vector<PendingMinerWin> g_pendingMinerWins;
static std::mutex g_pendingMinerWinsMutex;

// Phase 2: MIK → peer_id mapping for DNA verification routing
// Populated when we receive DNA identity responses from peers
static std::map<std::array<uint8_t, 20>, int> g_mik_peer_map;
static std::mutex g_mik_peer_mutex;

// DNA Propagation Phase 1: rate limiter for received DNA samples.
// Three layers: per-peer token bucket, per-MIK global interval, per-MIK-per-peer.
static digital_dna::DNASampleRateLimiter g_dna_sample_limiter;

// Helper: broadcast a DNA sample to all connected peers via dnaires.
// Extracted from the initial-registration path so both that path and the
// progressive-enrichment path can keep the network converged.
//
// Phase 1.5: if the wallet has a MIK whose identity matches the DNA's MIK,
// the broadcast is signed with a fresh (timestamp, nonce) envelope. The
// trailer is only emitted to peers at protocol version >=
// DNA_SMP1_MIN_PROTOCOL_VERSION — older peers receive the pre-1.5 payload
// shape to avoid tripping their smaller size gate.
static void BroadcastDNASample(const digital_dna::DigitalDNA& dna) {
    if (!g_node_context.connman || !g_node_context.message_processor) return;
    if (dna.mik_identity == std::array<uint8_t, 20>{}) return;
    auto dna_data = dna.serialize();

    // Attempt to sign. Seeds with no wallet-managed MIK fall back to unsigned.
    // wallet->SignDNAEnvelope handles unencrypted + encrypted-and-unlocked
    // wallets uniformly; the privkey is decrypted briefly inside wallet scope
    // and wiped on return — never crosses module boundaries.
    digital_dna::SampleEnvelope envelope;
    bool have_signed = false;
    if (g_node_context.wallet && g_node_context.wallet->HasMIK()) {
        envelope.timestamp_sec = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        std::random_device rd;
        std::mt19937_64 gen(rd());
        envelope.nonce = gen();
        have_signed = g_node_context.wallet->SignDNAEnvelope(
            dna.mik_identity, envelope.timestamp_sec, envelope.nonce,
            dna_data, envelope.signature);
    }

    int sent = 0;
    int signed_sent = 0;
    ForEachConnectedPeerSnapshot(*g_node_context.connman, [&](const DnaPeerSnapshot& n) {
        auto msg = g_node_context.message_processor->CreateDNAIdentResMessage(
            dna.mik_identity, true, dna_data,
            have_signed ? &envelope : nullptr,
            n.nVersion);
        g_node_context.connman->PushMessage(n.id, msg);
        ++sent;
        if (have_signed && n.nVersion >= NetProtocol::DNA_SMP1_MIN_PROTOCOL_VERSION) {
            ++signed_sent;
        }
    });
    std::cout << "[DNA] Broadcast identity to " << sent << " peers";
    if (have_signed) {
        std::cout << " (" << signed_sent << " signed, "
                  << (sent - signed_sent) << " unsigned legacy)";
    }
    std::cout << std::endl;
}

// Phase 1.2: Global state now managed via NodeContext
// Legacy globals kept for backward compatibility during migration
// TODO: Remove after full migration to NodeContext
CHeadersManager* g_headers_manager = nullptr;
COrphanManager* g_orphan_manager = nullptr;
CBlockFetcher* g_block_fetcher = nullptr;

/**
 * BUG #69 FIX: Bitcoin Core-style Initial Block Download detection
 *
 * Replaces custom peer-height-based detection with Bitcoin Core's proven approach:
 * 1. LATCH MECHANISM - Once IBD=false, it stays false permanently (like Bitcoin Core)
 * 2. TIP TIMESTAMP - Primary criterion: tip < 24 hours old = exit IBD
 * 3. HEADERS AHEAD - Secondary: if headers ahead of tip, still downloading
 *
 * This fixes BUG #69 where IsInitialBlockDownload() couldn't distinguish between:
 * - "Waiting for peer handshakes to complete" (version=0)
 * - "Peers have completed handshake but are at height 0" (true bootstrap)
 *
 * The old condition `bestPeerHeight == 0 && peerCount > 0` incorrectly returned
 * IBD=true when all peers were legitimately at height 0.
 *
 * Bitcoin Core reference: src/validation.cpp IsInitialBlockDownload()
 */
bool IsInitialBlockDownload() {
    // LATCH MECHANISM: Once we exit IBD, we never re-enter
    // This prevents mining from being disabled by transient network conditions
    // (e.g., a peer reconnecting, a temporary network split)
    static std::atomic<bool> s_initial_download_complete{false};
    if (s_initial_download_complete.load(std::memory_order_relaxed)) {
        return false;  // Already exited IBD - stay out forever
    }

    const CBlockIndex* tip = g_chainstate.GetTip();

    // No tip = no chain = definitely IBD
    if (!tip) {
        return true;
    }

    int ourHeight = tip->nHeight;

    // BUG #94 FIX: Check headers and peers BEFORE tip time!
    // The tip time check can exit IBD permanently (via the latch), so we MUST verify
    // we're actually synced before allowing that. During IBD, each newly downloaded
    // block has a recent timestamp (because blocks are actively being mined on the
    // network), which would cause premature IBD exit if checked first.

    // PRIMARY CRITERION: Check if headers are ahead of chain tip
    // This check MUST come first to prevent premature IBD exit during sync
    if (g_node_context.headers_manager) {
        int headerHeight = g_node_context.headers_manager->GetBestHeight();
        if (headerHeight > ourHeight) {
            return true;  // Headers ahead = actively downloading = IBD mode
        }
    }

    // SECONDARY CRITERION: Check peer heights (but only if peers have completed handshake)
    // Use the new HasCompletedHandshakes() to distinguish "waiting" from "at height 0"
    if (g_node_context.peer_manager) {
        int bestPeerHeight = g_node_context.peer_manager->GetBestPeerHeight();
        size_t peerCount = g_node_context.peer_manager->GetConnectionCount();

        // If we have peers that are ahead of us, stay in IBD
        if (bestPeerHeight > ourHeight + 6) {
            return true;  // Peers have 6+ more blocks - we're behind
        }

        // BUG #69 FIX: Only wait for handshakes if peers haven't completed any yet
        // If HasCompletedHandshakes() returns true, peers ARE at height 0 legitimately
        if (peerCount > 0 && bestPeerHeight == 0 && !g_node_context.peer_manager->HasCompletedHandshakes()) {
            // Connections exist but NO peer has completed handshake - wait
            return true;
        }

        // BUG #156 FIX: Require peers before allowing IBD exit
        // Without peers, we can't know if we're actually synced - stay in IBD
        // This prevents premature IBD exit when starting with existing chainstate
        if (peerCount == 0) {
            return true;  // No peers = can't verify sync status = stay in IBD
        }

        // BUG #156 FIX: Must have synced to peer's reported height
        // Don't exit IBD until our chain matches what peers report
        if (bestPeerHeight > 0 && ourHeight < bestPeerHeight - 1) {
            return true;  // Haven't reached peer height yet
        }
    }

    // TERTIARY CRITERION: Is tip timestamp recent?
    // Only check this AFTER verifying we're synced to peers.
    int64_t tipTime = tip->nTime;
    int64_t now = GetTime();
    const int64_t MAX_TIP_AGE = 24 * 60 * 60;  // 24 hours (same as Bitcoin Core)

    if (now - tipTime < MAX_TIP_AGE) {
        // Tip is recent AND we're synced to peers - exit IBD permanently
        std::cout << "[IBD] Exiting IBD - synced to height " << ourHeight << std::endl;
        s_initial_download_complete.store(true, std::memory_order_relaxed);
        g_utxo_sync_enabled.store(true, std::memory_order_relaxed);  // Enable disk sync for durability
        return false;
    }

    // If we get here:
    // - Tip exists but is stale (> 24 hours old)
    // - No headers ahead (not actively downloading)
    // - Have peers and synced to their height
    // This is likely a bootstrap scenario or stale network - allow mining
    std::cout << "[IBD] Exiting IBD (stale tip but synced) - height " << ourHeight << std::endl;
    s_initial_download_complete.store(true, std::memory_order_relaxed);
    g_utxo_sync_enabled.store(true, std::memory_order_relaxed);  // Enable disk sync for durability
    return false;
}

// v4.6.0 lane E fold (E3): the signal SignalHandler received, so the main loop
// -- not the handler -- can log it. A signal handler may touch only lock-free
// atomics (C++17 [support.signal]); both stores it makes are asserted so.
static std::atomic<int> g_shutdown_signal{0};
static_assert(std::atomic<int>::is_always_lock_free, "SignalHandler stores g_shutdown_signal");
static_assert(std::atomic<bool>::is_always_lock_free, "SignalHandler stores g_node_state.running");

// Logs the signal that requested shutdown, ONCE, from the main thread after
// the main loop saw the flag (E3: the handler itself does no I/O).
static void LogShutdownSignal() {
    const int sig = g_shutdown_signal.exchange(0);
    if (sig != 0) {
        LogPrintf(ALL, INFO, "Received signal %d, shutting down gracefully...", sig);
        std::cout << "\nReceived signal " << sig << ", shutting down gracefully..." << std::endl;
    }
}

// Signal handler for graceful shutdown
void SignalHandler(int signal) {
    // v4.6.0 lane E fold (E3): FLAG STORES ONLY -- no call of any kind. This
    // used to LogPrintf and write std::cout before setting the flag. The
    // logger's mutex is a non-recursive std::mutex, so a POSIX signal landing
    // on a thread already inside LogPrintf deadlocked in the handler before
    // shutdown was ever requested, and the node then ignored SIGTERM until
    // SIGKILL. The "Received signal" line is now written by LogShutdownSignal()
    // when the main loop sees the flag. scripts/check_shutdown_order.sh (rule
    // 7) rejects any statement here other than these two stores.
    //
    // v4.6.0 lane E, item E5 (the RPC-lifecycle Stop() re-entrancy row):
    // REQUEST shutdown, never PERFORM it. This handler used to call rpc_server->Stop(),
    // http_server->Stop() (and, on DIL, miner->StopMining()) itself -- on the
    // console-control thread on Windows, inside an async signal on POSIX.
    //   * It raced main's own Stop() calls: whichever caller lost returned
    //     without waiting for the winner's joins, so main walked into index
    //     release and database close with an RPC request still executing.
    //   * It dereferenced g_node_state pointers to main's LOCALS, which dangle
    //     once main's scope unwinds -- a second Ctrl-C late in shutdown was a
    //     use-after-free.
    //   * On POSIX it joined threads and took mutexes inside a signal handler.
    //     With CRPCServer::Stop() now idempotent-with-wait, a signal landing on
    //     the main thread while main is inside Stop() would self-deadlock.
    // main's shutdown sequence stops every one of them, in order, once the
    // main loop sees this flag. Bitcoin Core's handler likewise does only
    // async-signal-safe work to request shutdown (a flag store in older
    // releases, a token-pipe write in current ones) and does no logging.
    g_shutdown_signal = signal;
    g_node_state.running = false;
}

// Parse command line arguments
struct NodeConfig {
    bool testnet = false;
    bool mute_block_announce = false;  // --regtest-mute-block-announce (refused unless --regtest)
    bool regtest = false;  // Phase 5: regression-test mode (isolated network)
    std::string datadir = "";       // Will be set based on network
    uint16_t rpcport = 0;           // Will be set based on network
    uint16_t p2pport = 0;           // Will be set based on network
    bool start_mining = false;
    int mining_threads = 0;         // 0 = auto-detect
    std::string mining_address_override = "";  // --mining-address=Dxxx (empty = use wallet)
    bool rotate_mining_address = false;        // --rotate-mining-address (new HD address per block)
    std::string restore_mnemonic = "";        // --restore-mnemonic="word1 word2..." (restore wallet from seed)
    bool force_new_wallet = false;            // --force-new-wallet: start a new wallet over an unloadable
                                              // wallet.dat, AFTER preserving a copy of it. The escape hatch
                                              // for a user with no recovery phrase and no keys to lose;
                                              // without it the unreadable-wallet guard has no route out
                                              // except deleting the file it tells you not to delete.
    std::vector<std::string> connect_nodes;  // --connect nodes (exclusive)
    std::vector<std::string> add_nodes;      // --addnode nodes (additional)
    bool reindex = false;           // Phase 4.2: Rebuild block index from blocks on disk
    bool rescan = false;            // Phase 4.2: Rescan wallet transactions
    bool reset_chain = false;       // --reset-chain: wipe chain-derived state, keep wallet/MIK
    // --- Chain-relaunch migration (automatic genesis-mismatch reset) ---------
    // When the chain is relaunched on a fresh genesis, an updated binary meets a
    // datadir holding the OLD chain. The node DETECTS that by default, but does
    // NOT delete anything: it reports what it found and exits unless the
    // operator passes --allow-chain-migration. With that flag it wipes
    // chain-derived state (wallet.dat and mik_registration.dat preserved) and
    // syncs the new chain. This comment used to say the wipe happened "by
    // default ... unattended", which is the pre-opt-in contract.
    // See node/chain_migration.h.
    bool no_chain_migration = false;      // --no-chain-migration: refuse the auto-reset and EXIT instead
    bool backup_chain_on_migration = false; // --backup-chain-on-migration: rename the old chain dirs
    bool skip_chain_migration_check = false;  // --skip-chain-migration-check: downgrade an INDETERMINATE
                                            // verdict to a warning. Does NOT switch detection
                                            // off, and does NOT prevent deletion.
    bool allow_chain_migration = false;     // --allow-chain-migration: CONSENT to unattended
                                            // deletion of chain state on a PROVEN mismatch.
                                            // Without it a proven mismatch refuses and exits.
    bool txindex_enabled = false;   // --txindex / -txindex: enable transaction index (PR-3)
    bool coinstatsindex_enabled = false;   // --coinstatsindex / -coinstatsindex: enable UTXO-set stats index (PR-BA-2)
    bool persistmempool = true;     // --persistmempool=<0|1>: save/restore mempool across restarts (PR-MP-2; default ON)
    bool feeestimates  = true;      // --feeestimates=<0|1>: enable adaptive fee estimator + persistence (PR-EF-2; default ON)
    // J1: hard bound on the graceful-shutdown sequence. If shutdown has not
    // completed within this many seconds, the process logs the stage it is
    // stuck in and force-exits rather than hanging forever (see
    // src/util/shutdown_progress.h for why that is safe). 0 disables the
    // watchdog. 120s is far above any observed clean shutdown.
    int shutdown_timeout = 120;     // --shutdowntimeout=<seconds>
    bool yes_flag = false;          // --yes: bypass --reset-chain confirmation prompt
    bool verbose = false;           // Show debug output (hidden by default)
    bool quiet = false;             // Quiet mode: only block lifecycle, errors, and warnings
    bool relay_only = false;        // Relay-only mode: skip wallet creation (for seed nodes)
    bool upnp_enabled = false;      // Enable UPnP automatic port mapping
    bool upnp_prompted = false;     // True if user was already prompted or used explicit flag
    std::string external_ip = "";   // --externalip: Manual external IP (for manual port forwarding)
    bool public_api = false;        // --public-api: Enable public REST API for light wallets (seed nodes only)
    bool require_seed_migration = false;  // LP-7 L1 (opt-in): when set, refuse mining/spending while the
                                          // wallet's HD seed is still plaintext-at-rest (NeedsSeedMigration()).
                                          // DEFAULT OFF preserves warn-only behavior (operator is surfaced but
                                          // not blocked); SET requires unlocking once to migrate before mining.
    bool generate_seed_key = false; // --generate-seed-key: LP-13 — explicitly permit minting a NEW seed attestation consensus key when none exists (first-time provision only; otherwise fail loud)
    // LP-13 CL-1: seed-key encryption-at-rest is now MANDATORY BY DEFAULT
    // (DILITHION_SEED_KEY_PASSPHRASE provisioned at deploy). --allow-plaintext-seed-key
    // is the explicit opt-out that permits writing/running a plaintext (v1) key
    // with no passphrase. --require-seed-key-encryption is kept as a no-op alias
    // (it now matches the default) so existing deploy scripts don't break.
    bool allow_plaintext_seed_key = false; // --allow-plaintext-seed-key: LP-13 CL-1 opt-out of default-on encryption
    Attestation::SeedIntent attestation_seed = Attestation::SeedIntent::UNDECLARED; // --attestation-seed=<0|1> (RPCH L288): declare whether this node is an attestation seed
    int max_connections = 0;         // --maxconnections: Maximum peer connections (0 = default 125)
    int max_connections_per_ip = 2;  // --max-connections-per-ip: Max inbound per IP (default 2, range 1-64)
    int attestation_rate_limit = 1;  // --attestation-rate-limit: Max attestations per /24 subnet per day
    std::vector<std::string> rpc_allow_hosts;  // --rpcallowhost: extra allowed Host headers (anti-DNS-rebinding allowlist)
    bool shared_heat = true;         // Phase 3b: shared cluster heat (default ON)
    // use_new_peerman field removed in v4.3.4 cut Block 8 with the --usenewpeerman
    // flag retirement (port::CPeerManager class deleted in Block 7; flag was a no-op
    // since Block 7).

    bool ParseArgs(int argc, char* argv[]) {
        for (int i = 1; i < argc; ++i) {
            std::string arg(argv[i]);

            if (arg == "--testnet") {
                testnet = true;
            }
            else if (arg == "--regtest") {
                regtest = true;
            }
            else if (arg == "--regtest-mute-block-announce") {
                // Regression-test knob: this node still serves headers on request but pushes no block
                // announcement (the silent-peer shape the stale-tip backstop is proven against).
                mute_block_announce = true;
            }
            else if (arg.find("--datadir=") == 0) {
                datadir = arg.substr(10);
            }
            else if (arg.find("--rpcport=") == 0) {
                // PHASE 4 FIX: Add exception handling for invalid port numbers
                try {
                    int port = std::stoi(arg.substr(10));
                    if (port < Consensus::MIN_PORT || port > Consensus::MAX_PORT) {
                        ErrorMessage error = CErrorFormatter::ConfigError("rpcport", 
                            "Port must be between " + std::to_string(Consensus::MIN_PORT) + 
                            " and " + std::to_string(Consensus::MAX_PORT));
                        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
                        return false;
                    }
                    rpcport = static_cast<uint16_t>(port);
                } catch (const std::invalid_argument& e) {
                    std::cerr << "Error: Invalid RPC port format (not a number): " << arg << std::endl;
                    return false;
                } catch (const std::out_of_range& e) {
                    std::cerr << "Error: RPC port number out of range: " << arg << std::endl;
                    return false;
                }
            }
            else if (arg.find("--port=") == 0) {
                // PHASE 4 FIX: Add exception handling for invalid port numbers
                try {
                    int port = std::stoi(arg.substr(7));
                    if (port < Consensus::MIN_PORT || port > Consensus::MAX_PORT) {
                        std::cerr << "Error: Invalid P2P port (must be " << Consensus::MIN_PORT
                                  << "-" << Consensus::MAX_PORT << "): " << arg << std::endl;
                        return false;
                    }
                    p2pport = static_cast<uint16_t>(port);
                } catch (const std::invalid_argument& e) {
                    std::cerr << "Error: Invalid P2P port format (not a number): " << arg << std::endl;
                    return false;
                } catch (const std::out_of_range& e) {
                    std::cerr << "Error: P2P port number out of range: " << arg << std::endl;
                    return false;
                }
            }
            else if (arg.find("--connect=") == 0) {
                connect_nodes.push_back(arg.substr(10));
            }
            else if (arg.find("--addnode=") == 0) {
                add_nodes.push_back(arg.substr(10));
            }
            else if (arg == "--mine") {
                start_mining = true;
            }
            else if (arg.find("--threads=") == 0) {
                // PHASE 4 FIX: Add exception handling for invalid thread count
                std::string threads_str = arg.substr(10);

                // Support "auto" for automatic thread detection
                if (threads_str == "auto" || threads_str == "AUTO") {
                    mining_threads = 0;  // 0 means auto-detect
                } else {
                    try {
                        int threads = std::stoi(threads_str);
                        if (threads < Consensus::MIN_MINING_THREADS || threads > Consensus::MAX_MINING_THREADS) {
                            std::cerr << "Error: Invalid thread count (must be " << Consensus::MIN_MINING_THREADS
                                      << "-" << Consensus::MAX_MINING_THREADS << " or 'auto'): " << arg << std::endl;
                            return false;
                        }
                        mining_threads = threads;
                    } catch (const std::invalid_argument& e) {
                        std::cerr << "Error: Invalid thread count (must be a number or 'auto'): " << arg << std::endl;
                        return false;
                    } catch (const std::out_of_range& e) {
                        std::cerr << "Error: Thread count number out of range: " << arg << std::endl;
                        return false;
                    }
                }
            }
            else if (arg.find("--mining-address=") == 0) {
                mining_address_override = arg.substr(17);
                // Validate address format (allow any valid address, even external)
                CDilithiumAddress testAddr;
                if (!testAddr.SetString(mining_address_override)) {
                    std::cerr << "Error: Invalid mining address: " << mining_address_override << std::endl;
                    std::cerr << "Address must start with 'D' and be 34 characters" << std::endl;
                    return false;
                }
            }
            else if (arg == "--rotate-mining-address") {
                rotate_mining_address = true;
            }
            else if (arg == "--force-new-wallet") {
                force_new_wallet = true;
            }
            else if (arg.find("--restore-mnemonic=") == 0) {
                restore_mnemonic = arg.substr(19);
                // Basic validation: should have 24 words
                std::istringstream iss(restore_mnemonic);
                std::vector<std::string> words;
                std::string word;
                while (iss >> word) {
                    words.push_back(word);
                }
                if (words.size() != 24) {
                    std::cerr << "Error: Recovery phrase must be exactly 24 words (got " << words.size() << ")" << std::endl;
                    return false;
                }
            }
            else if (arg == "--reindex" || arg == "-reindex") {
                // Phase 4.2: Rebuild block index from blocks on disk
                reindex = true;
            }
            else if (arg == "--txindex" || arg == "-txindex") {
                txindex_enabled = true;
            }
            else if (arg == "--coinstatsindex" || arg == "-coinstatsindex") {
                coinstatsindex_enabled = true;
            }
            else if (arg == "--coinstatsindex=1" || arg == "-coinstatsindex=1") {
                coinstatsindex_enabled = true;
            }
            else if (arg == "--coinstatsindex=0" || arg == "-coinstatsindex=0") {
                coinstatsindex_enabled = false;
            }
            else if (arg == "--persistmempool" || arg == "-persistmempool") {
                // Bare flag form means enable; default is already true so no-op.
                persistmempool = true;
            }
            else if (arg == "--persistmempool=0" || arg == "-persistmempool=0" ||
                     arg == "--persistmempool=false" || arg == "-persistmempool=false") {
                persistmempool = false;
            }
            else if (arg == "--persistmempool=1" || arg == "-persistmempool=1" ||
                     arg == "--persistmempool=true" || arg == "-persistmempool=true") {
                persistmempool = true;
            }
            // PR-EF-2: -feeestimates flag. Bare form / =1 enable; =0 disables
            // both the live estimator and fee_estimates.dat persistence.
            // Mirror of -persistmempool's parse pattern.
            else if (arg == "--feeestimates" || arg == "-feeestimates") {
                feeestimates = true;
            }
            else if (arg == "--feeestimates=0" || arg == "-feeestimates=0" ||
                     arg == "--feeestimates=false" || arg == "-feeestimates=false") {
                feeestimates = false;
            }
            else if (arg == "--feeestimates=1" || arg == "-feeestimates=1" ||
                     arg == "--feeestimates=true" || arg == "-feeestimates=true") {
                feeestimates = true;
            }
            else if (arg == "--reset-chain") {
                // Wipe chain-derived state (blocks, chainstate, headers, dna_registry),
                // preserve wallet.dat and mik_registration.dat. Exits after reset.
                reset_chain = true;
            }
            else if (arg == "--no-chain-migration") {
                // Chain-relaunch escape hatch: if this datadir turns out to hold a
                // DIFFERENT chain than this binary, report it and EXIT rather than
                // resetting chain state automatically. Nothing is deleted.
                no_chain_migration = true;
            }
            else if (arg == "--allow-chain-migration") {
                // CONSENT to unattended deletion on a PROVEN chain mismatch.
                // Without it, a proven mismatch is announced in full and the
                // node exits, deleting nothing. This binary ships no new
                // genesis, so it has no relaunch to migrate across: a proven
                // mismatch here is far more likely to be the wrong --datadir.
                allow_chain_migration = true;
            }
            else if (arg == "--backup-chain-on-migration") {
                // On an automatic chain-relaunch migration, RENAME the old chain
                // directories into <datadir>/old-chain-<epoch>/ instead of deleting
                // them. A rename needs no extra disk space and is reversible.
                backup_chain_on_migration = true;
            }
            else if (arg == "--skip-chain-migration-check") {
                // Release valve for an Indeterminate verdict ONLY: it downgrades
                // "cannot verify this datadir -> refuse to start" into a loud
                // warning. It does NOT switch detection off -- a PROVEN mismatch
                // is still migrated IF --allow-chain-migration is given. It is
                // NOT a no-delete switch, and it is not needed as one: nothing
                // is deleted without --allow-chain-migration, including
                // finishing an interrupted reset.
                skip_chain_migration_check = true;
            }
            else if (arg.find("--shutdowntimeout=") == 0) {
                try {
                    shutdown_timeout = std::stoi(arg.substr(18));
                    if (shutdown_timeout < 0) shutdown_timeout = 0;
                } catch (const std::exception&) {
                    std::cerr << "ERROR: --shutdowntimeout= requires an integer number of seconds" << std::endl;
                    return false;
                }
            }
            else if (arg == "--yes" || arg == "-y") {
                // Bypass interactive confirmation (currently only used by --reset-chain)
                yes_flag = true;
            }
            else if (arg == "--rescan" || arg == "-rescan") {
                // Phase 4.2: Rescan wallet transactions
                rescan = true;
            }
            else if (arg == "--verbose" || arg == "-v") {
                // Show debug output
                verbose = true;
            }
            else if (arg == "--quiet" || arg == "-q") {
                // Quiet mode: suppress operator-level messages, show only
                // block lifecycle events (SUBMITTED/CONFIRMED/NOT ACCEPTED),
                // errors, and warnings
                quiet = true;
            }
            else if (arg == "--relay-only") {
                // Relay-only mode: skip wallet creation (for seed nodes)
                relay_only = true;
            }
            else if (arg == "--public-api") {
                // Public REST API: bind to 0.0.0.0 for light wallet access (seed nodes only)
                public_api = true;
            }
            else if (arg == "--require-seed-migration") {
                // LP-7 L1 (opt-in, default OFF): refuse mining/spending while the HD
                // seed is still plaintext-at-rest. Default behavior is warn-only.
                require_seed_migration = true;
            }
            else if (arg.find("--attestation-seed=") == 0) {
                // RPCH L288: explicit seed declaration. =1 requires a usable key
                // and a --externalip matching a configured seed; =0 opts out of
                // the fail-loud check for a node that carries a key but is not a seed.
                const std::string v = arg.substr(19);
                if (v == "1") {
                    attestation_seed = Attestation::SeedIntent::DECLARED_SEED;
                } else if (v == "0") {
                    attestation_seed = Attestation::SeedIntent::DECLARED_NOT_SEED;
                } else {
                    std::cerr << "ERROR: --attestation-seed= requires 0 or 1" << std::endl;
                    return false;
                }
            }
            else if (arg == "--generate-seed-key") {
                // LP-13: explicit opt-in to mint a NEW seed attestation consensus
                // key if none exists. Without this flag a missing key fails loud
                // instead of silently minting an unrecognized signing key.
                generate_seed_key = true;
            }
            else if (arg == "--require-seed-key-encryption") {
                // LP-13 CL-1: encryption-at-rest is now the DEFAULT, so this flag
                // is a no-op accepted for backward compatibility with existing
                // deploy scripts. (It used to be the opt-IN; the default inverted.)
                // LP-13 (round-2 LOW): emit a one-line DEPRECATION warning so
                // operators/scripts learn it is now redundant and can drop it.
                std::cerr << "[WARN] --require-seed-key-encryption is DEPRECATED and now a no-op: "
                             "seed-key encryption-at-rest is mandatory by DEFAULT. You can remove "
                             "this flag. (Use --allow-plaintext-seed-key to explicitly opt OUT.)"
                          << std::endl;
            }
            else if (arg == "--allow-plaintext-seed-key") {
                // LP-13 CL-1: explicit opt-out of default-on seed-key encryption.
                // Permits writing/running a plaintext (v1) key when no passphrase
                // is set. Without this flag a missing passphrase is FATAL — the
                // node refuses to persist or run on an unencrypted consensus key.
                allow_plaintext_seed_key = true;
            }
            else if (arg.find("--rpcallowhost=") == 0) {
                // wallet-rpc-login-restore: add an allowed Host header to the
                // anti-DNS-rebinding allowlist. Repeatable. Loopback
                // (127.0.0.1/::1/localhost) is always allowed implicitly; use
                // this to allow a node's public IP / DNS name so remote
                // light-wallet REST clients keep working under --public-api.
                std::string h = arg.substr(15);
                if (!h.empty()) rpc_allow_hosts.push_back(h);
            }
            else if (arg == "--no-shared-heat") {
                // Disable Phase 3b shared cluster heat penalty
                shared_heat = false;
            }
            else if (arg == "--upnp") {
                // Enable UPnP automatic port mapping
                upnp_enabled = true;
                upnp_prompted = true;  // Don't prompt if explicitly enabled
            }
            else if (arg == "--no-upnp") {
                // Disable UPnP (don't prompt)
                upnp_enabled = false;
                upnp_prompted = true;  // Don't prompt if explicitly disabled
            }
            else if (arg.find("--externalip=") == 0) {
                // Manual external IP for port forwarding (when UPnP fails/unavailable)
                external_ip = arg.substr(13);
                upnp_prompted = true;  // Don't prompt for UPnP if using manual IP
            }
            else if (const int buffer_rc = NetBackpressure::ApplyBufferArg(arg); buffer_rc != 0) {
                // NETH-2: --maxsendbuffer=<KB> / --maxreceivebuffer=<KB> (Core -maxsendbuffer / -maxreceivebuffer)
                if (buffer_rc < 0) {
                    std::cerr << "Error: Invalid buffer size (KB, 1-1048576): " << arg << std::endl;
                    return false;
                }
            }
            else if (arg.find("--maxconnections=") == 0) {
                // Maximum peer connections (for limiting connections during sync)
                try {
                    int maxconn = std::stoi(arg.substr(17));
                    if (maxconn < 1 || maxconn > 1000) {
                        std::cerr << "Error: Invalid maxconnections (must be 1-1000): " << arg << std::endl;
                        return false;
                    }
                    max_connections = maxconn;
                } catch (const std::exception& e) {
                    std::cerr << "Error: Invalid maxconnections format: " << arg << std::endl;
                    return false;
                }
            }
            else if (arg.find("--max-connections-per-ip=") == 0) {
                // Max inbound connections per IP (for NAT: multiple nodes behind one router)
                try {
                    int val = std::stoi(arg.substr(25));
                    if (val < 1 || val > 64) {
                        std::cerr << "Error: Invalid max-connections-per-ip (must be 1-64): " << arg << std::endl;
                        return false;
                    }
                    max_connections_per_ip = val;
                } catch (const std::exception& e) {
                    std::cerr << "Error: Invalid max-connections-per-ip format: " << arg << std::endl;
                    return false;
                }
            }
            else if (arg.find("--attestation-rate-limit=") == 0) {
                // Max MIK attestations per /24 subnet per day (Sybil defense).
                // Wired through SetAttestationRateLimit at startup. Was missing
                // a parser block until 2026-05-04 — flag silently fell through
                // to the unknown-arg handler.
                try {
                    int val = std::stoi(arg.substr(25));
                    if (val < 1 || val > 100) {
                        std::cerr << "Error: Invalid attestation-rate-limit (must be 1-100): " << arg << std::endl;
                        return false;
                    }
                    attestation_rate_limit = val;
                } catch (const std::exception& e) {
                    std::cerr << "Error: Invalid attestation-rate-limit format: " << arg << std::endl;
                    return false;
                }
            }
            // --usenewpeerman flag arms removed in v4.3.4 cut Block 8.
            // The flag was retired alongside port::CPeerManager class
            // deletion (Block 7). Operator wrappers passing the flag will
            // hit the "Unknown option" error below; release notes call
            // this out so wrappers can be cleaned up.
            else if (arg == "--help" || arg == "-h") {
                return false;
            }
            else {
                std::cerr << "Unknown option: " << arg << std::endl;
                return false;
            }
        }
        if (mute_block_announce && !regtest) {
            std::cerr << "--regtest-mute-block-announce is only accepted together with --regtest" << std::endl;
            return false;
        }
        return true;
    }

    void PrintUsage(const char* program) {
        std::cout << "Dilithion Node - Post-Quantum Cryptocurrency" << std::endl;
        std::cout << std::endl;
        std::cout << "Usage: " << program << " [options]" << std::endl;
        std::cout << std::endl;
        std::cout << "\033[1;32mQUICK START (Beginners):\033[0m" << std::endl;
        std::cout << "  " << program << "              No arguments = Auto-start testnet mining!" << std::endl;
        std::cout << "                            • Testnet mode" << std::endl;
        std::cout << "                            • Auto-connect to seed node" << std::endl;
        std::cout << "                            • Auto-detect CPU threads" << std::endl;
        std::cout << "                            • Start mining immediately" << std::endl;
        std::cout << std::endl;
        std::cout << "Options:" << std::endl;
        std::cout << "  --testnet             Use testnet (production difficulty, ~60s blocks)" << std::endl;
        std::cout << "  --datadir=<path>      Data directory (default: network-specific)" << std::endl;
        std::cout << "  --port=<port>         P2P network port (default: network-specific)" << std::endl;
        std::cout << "  --rpcport=<port>      RPC server port (default: network-specific)" << std::endl;
        std::cout << "  --connect=<ip:port>   Connect to node (disables DNS seeds)" << std::endl;
        std::cout << "  --addnode=<ip:port>   Add node to connect to (repeatable)" << std::endl;
        std::cout << "  --mine                Start mining automatically" << std::endl;
        std::cout << "  --threads=<n|auto>    Mining threads (number or 'auto' to detect)" << std::endl;
        std::cout << "  --mining-address=<addr> Send mining rewards to this address" << std::endl;
        std::cout << "  --rotate-mining-address Use a new HD address for each mined block" << std::endl;
        std::cout << "  --restore-mnemonic=\"words\" Restore wallet from 24-word recovery phrase" << std::endl;
        std::cout << "  --force-new-wallet     Start a NEW wallet even if wallet.dat cannot be loaded" << std::endl;
        std::cout << "                         (the old file is copied to wallet.dat.unreadable-<time> first)" << std::endl;
        std::cout << "  --verbose, -v         Show debug output (hidden by default)" << std::endl;
        std::cout << "  --quiet, -q           Quiet mode: only block events, errors, and warnings" << std::endl;
        std::cout << "  --reindex             Rebuild blockchain from scratch (use after crash)" << std::endl;
        std::cout << "  --txindex             Build full transaction index (requires --reindex on warm chain)" << std::endl;
        std::cout << "  --coinstatsindex      Build UTXO-set statistics index (requires --reindex on warm chain)" << std::endl;
        std::cout << "  --persistmempool=<0|1> Save/restore mempool across restarts (default: 1)" << std::endl;
        std::cout << "  --feeestimates=<0|1>  Adaptive fee estimator + fee_estimates.dat (default: 1)" << std::endl;
        std::cout << "  --reset-chain         Wipe chain state for a clean resync." << std::endl;
        std::cout << "                          Preserves wallet.dat and mik_registration.dat" << std::endl;
        std::cout << "                          so miners do NOT re-solve the registration PoW." << std::endl;
        std::cout << "                          Add --yes to skip the confirmation prompt." << std::endl;
        std::cout << "  --no-chain-migration  Belt-and-braces refusal. Nothing is deleted without" << std::endl;
        std::cout << "                          --allow-chain-migration anyway, so on a default" << std::endl;
        std::cout << "                          command line this flag changes nothing; it also" << std::endl;
        std::cout << "                          refuses to FINISH an interrupted reset. Kept for" << std::endl;
        std::cout << "                          operators who want the refusal stated explicitly." << std::endl;
        std::cout << "  --allow-chain-migration" << std::endl;
        std::cout << "                          CONSENT to chain state being DELETED automatically" << std::endl;
        std::cout << "                          if this data directory is proven to hold a different" << std::endl;
        std::cout << "                          chain than this binary. WITHOUT this flag a proven" << std::endl;
        std::cout << "                          mismatch is reported in full and the node exits," << std::endl;
        std::cout << "                          deleting nothing. Only needed across a genuine chain" << std::endl;
        std::cout << "                          relaunch; this build ships no new genesis, so a" << std::endl;
        std::cout << "                          mismatch here is most likely the wrong --datadir." << std::endl;
        std::cout << "  --skip-chain-migration-check" << std::endl;
        std::cout << "                          Downgrade an INDETERMINATE verdict (\"cannot verify" << std::endl;
        std::cout << "                          this data directory\") from a refusal to a warning," << std::endl;
        std::cout << "                          and start anyway. Use only if the check reports it" << std::endl;
        std::cout << "                          cannot verify your data directory and you are certain" << std::endl;
        std::cout << "                          the chain in it is correct." << std::endl;
        std::cout << "                          This does NOT switch the check off: the scan still" << std::endl;
        std::cout << "                          runs. It is NOT a no-delete switch either -- but it" << std::endl;
        std::cout << "                          is not needed as one: nothing is deleted without" << std::endl;
        std::cout << "                          --allow-chain-migration, including finishing an" << std::endl;
        std::cout << "                          interrupted reset." << std::endl;
        std::cout << "  --backup-chain-on-migration" << std::endl;
        std::cout << "                          On an automatic chain-relaunch migration, move the old" << std::endl;
        std::cout << "                          chain directories to <datadir>/old-chain-<timestamp>/" << std::endl;
        std::cout << "                          instead of deleting them (rename; no extra disk used)." << std::endl;
        std::cout << "  --relay-only          Relay-only mode: skip wallet (for seed nodes)" << std::endl;
        std::cout << "  --public-api          Enable public REST API for light wallets (seed nodes)" << std::endl;
        std::cout << "  --require-seed-migration  Refuse to mine/spend while the wallet's HD seed is" << std::endl;
        std::cout << "                          still stored UNENCRYPTED at rest (fixed bug LP-7)." << std::endl;
        std::cout << "                          Default is warn-only; this opt-in flag hard-gates the" << std::endl;
        std::cout << "                          node until you unlock once to complete the upgrade." << std::endl;
        std::cout << "  --attestation-seed=<0|1>  Declare whether this node is an attestation seed." << std::endl;
        std::cout << "                          1: must hold a seed key and --externalip must match a configured seed." << std::endl;
        std::cout << "                          0: carry a key without being a seed (skips the externalip check)." << std::endl;
        std::cout << "                          Unset: a key plus an unmatched --externalip is a startup error." << std::endl;
        std::cout << "  --generate-seed-key   Permit minting a NEW seed attestation key if none exists" << std::endl;
        std::cout << "                          (first-time provision only; otherwise the node fails loud)." << std::endl;
        std::cout << "                          Set " << Attestation::SEED_KEY_PASSPHRASE_ENV << " to encrypt it at rest." << std::endl;
        std::cout << "  --allow-plaintext-seed-key" << std::endl;
        std::cout << "                          Opt out of default-on seed-key encryption: permit a" << std::endl;
        std::cout << "                          plaintext (v1) key when " << Attestation::SEED_KEY_PASSPHRASE_ENV << " is unset." << std::endl;
        std::cout << "                          Default: encryption is MANDATORY (no passphrase => fail loud)." << std::endl;
        std::cout << "  --require-seed-key-encryption" << std::endl;
        std::cout << "                          Deprecated no-op (encryption is now the default)." << std::endl;
        std::cout << "  --rpcallowhost=<host> Allow this Host header on the RPC/HTTP server" << std::endl;
        std::cout << "                          (anti-DNS-rebinding allowlist; repeatable)." << std::endl;
        std::cout << "                          Loopback (127.0.0.1/::1/localhost) is always" << std::endl;
        std::cout << "                          allowed. Under --public-api, remote REST/RPC clients" << std::endl;
        std::cout << "                          must be added here EXPLICITLY (by IP or DNS name) —" << std::endl;
        std::cout << "                          the node's own external IP is NOT auto-allowed." << std::endl;
        std::cout << "  --no-shared-heat      Disable shared cluster heat penalty" << std::endl;
        std::cout << "  --upnp                Enable automatic port mapping (UPnP)" << std::endl;
        std::cout << "  --no-upnp             Disable UPnP (don't prompt)" << std::endl;
        std::cout << "  --externalip=<ip>     Your public IP (for manual port forwarding)" << std::endl;
        std::cout << "  --maxconnections=<n>  Maximum peer connections (default: 125)" << std::endl;
        std::cout << "  --maxsendbuffer=<KB>  Per-peer send buffer bound before the peer is not served (default: 1000)" << std::endl;
        std::cout << "  --maxreceivebuffer=<KB>  Per-peer unprocessed-receive bound before the peer is not read (default: 5000)" << std::endl;
        std::cout << "  --max-connections-per-ip=<n>" << std::endl;
        std::cout << "                        Max inbound connections per IP (default: 2, range: 1-64)" << std::endl;
        std::cout << "  --help, -h            Show this help message" << std::endl;
        std::cout << std::endl;
        std::cout << "Configuration:" << std::endl;
        std::cout << "  Configuration file: dilithion.conf (in data directory)" << std::endl;
        std::cout << "  Environment variables: DILITHION_* (e.g., DILITHION_RPCPORT=8332)" << std::endl;
        std::cout << "  Priority: Command-line > Environment > Config file > Default" << std::endl;
        std::cout << std::endl;
        std::cout << "Network Defaults:" << std::endl;
        std::cout << "  Mainnet:  datadir=.dilithion         port=8444  rpcport=8332" << std::endl;
        std::cout << "  Testnet:  datadir=.dilithion-testnet port=18444 rpcport=18332" << std::endl;
        std::cout << std::endl;
        std::cout << "Examples:" << std::endl;
        std::cout << "  " << program << "                                                    (Quick start mainnet)" << std::endl;
        std::cout << "  " << program << " --mine --threads=auto                               (Mainnet mining)" << std::endl;
        std::cout << "  " << program << " --testnet --mine                                    (Testnet mining)" << std::endl;
        std::cout << "  " << program << " --testnet --addnode=134.122.4.164:18444 --mine     (Testnet with seed)" << std::endl;
        std::cout << std::endl;
        std::cout << "Post-Quantum Security Stack:" << std::endl;
        std::cout << "  Mining:      RandomX (CPU-friendly, ASIC-resistant)" << std::endl;
        std::cout << "  Signatures:  CRYSTALS-Dilithium3 (NIST PQC standard)" << std::endl;
        std::cout << "  Hashing:     SHA-3/Keccak-256 (quantum-resistant)" << std::endl;
        std::cout << std::endl;
    }
};

// Global coinbase transaction reference for mining callback
static CTransactionRef g_currentCoinbase;
static std::mutex g_coinbaseMutex;

// v4.0.18: CRegistrationManager owns all first-time MIK registration state.
// BuildMiningTemplate is now a pure reader of its published snapshot. The old
// g_regCachedNonce / g_regNonceMined / g_regPowInProgress / g_regNonceIdentity
// / g_cachedAttestations / g_attestationsCollected / g_cachedDnaHash /
// g_dnaHashCached globals have been removed from globals.cpp — they were the
// race-condition anchor point.
//
// The RPC server reaches the live manager via GetRegistrationManager();
// the miner loop holds its own unique_ptr and also publishes via
// SetRegistrationManager() so the RPC server sees the same instance.
static std::unique_ptr<CRegistrationManager> s_registrationManager;
void SetRegistrationManager(CRegistrationManager* mgr);  // defined in globals.cpp

// Data directory (defined in globals.cpp, set in main before any PoW save/load).
extern std::string g_datadir;

/**
 * Ensure the registration manager exists; lazily construct on first call.
 * Requires wallet + g_node_context + g_chainParams to be fully initialized.
 */
static void EnsureRegistrationManagerInitialized(CWallet& wallet) {
    if (s_registrationManager) return;
    if (!Dilithion::g_chainParams) return;  // too early

    auto env = std::make_shared<CProductionRegistrationEnv>(
        wallet,
        g_node_context,
        g_datadir,
        Dilithion::g_chainParams->registrationPowBits,
        Dilithion::g_chainParams->dnaCommitmentActivationHeight,
        Dilithion::g_chainParams->seedAttestationActivationHeight);
    s_registrationManager = std::make_unique<CRegistrationManager>(std::move(env));
    // Publish to the global accessor so the RPC server can reach the same
    // instance (prevents two parallel registration flows / double-PoW).
    SetRegistrationManager(s_registrationManager.get());
}

/**
 * Drive the CRegistrationManager and block until registration is ready or
 * a fatal error occurs. Replaces the old inline DNA/attestation/PoW flow.
 *
 * Semantics match the old EnsureMIKRegistered():
 *   - true:  registration is ready (CanMine() == true) OR node below activation height
 *   - false: fatal or user-actionable error; mining must be deferred
 */
bool EnsureMIKRegistered(CWallet& wallet, unsigned int nextHeight) {
    if (!DFMP::g_identityDb) return true;
    if (!Dilithion::g_chainParams ||
        static_cast<int>(nextHeight) < Dilithion::g_chainParams->dfmpV3ActivationHeight) {
        return true;
    }

    // Generate MIK identity if wallet does not have one yet.
    DFMP::Identity identity = wallet.GetMIKIdentity();
    if (identity.IsNull()) {
        if (!wallet.GenerateMIK()) {
            std::cerr << "[Mining] WARNING: Failed to generate miner identity" << std::endl;
            return false;
        }
        identity = wallet.GetMIKIdentity();
        std::cout << "[Mining] Generated new miner identity: " << identity.GetHex() << std::endl;
    }

    EnsureRegistrationManagerInitialized(wallet);
    if (!s_registrationManager) return false;

    // First-time miner banner — fires once per process lifetime, only for
    // unregistered MIKs. Sets accurate expectations so users don't think
    // the node is stuck during the DNA-bound registration PoW.
    static bool s_bannerShown = false;
    if (!s_bannerShown && !DFMP::g_identityDb->HasMIKPubKey(identity)) {
        std::cout << std::endl;
        std::cout << "+----------------------------------------------------------------------+" << std::endl;
        std::cout << "|  FIRST-TIME MINER SETUP (DIL)                                        |" << std::endl;
        std::cout << "|                                                                      |" << std::endl;
        std::cout << "|  Your miner identity is not yet registered on DIL. Before your       |" << std::endl;
        std::cout << "|  first block, the node runs a ONE-TIME setup sequence:               |" << std::endl;
        std::cout << "|                                                                      |" << std::endl;
        std::cout << "|    1. Digital DNA fingerprint (hardware-bound, passive)              |" << std::endl;
        std::cout << "|    2. Seed attestations (3-of-4, required above height 40000)        |" << std::endl;
        std::cout << "|    3. Registration proof-of-work (DNA-bound)                         |" << std::endl;
        std::cout << "|                                                                      |" << std::endl;
        std::cout << "|  The proof-of-work dominates total time. On a modern CPU, typical    |" << std::endl;
        std::cout << "|  completion is 15-30 minutes. PoW is RANDOMLY PROBABILISTIC: you     |" << std::endl;
        std::cout << "|  may finish significantly faster, and ~12% of miners see 2x or       |" << std::endl;
        std::cout << "|  more (up to an hour). Both fast and slow outcomes are NORMAL hash   |" << std::endl;
        std::cout << "|  luck, not a stuck node. Let it run.                                 |" << std::endl;
        std::cout << "|                                                                      |" << std::endl;
        std::cout << "|  After setup, the solved PoW is saved to mik_registration.dat --     |" << std::endl;
        std::cout << "|  subsequent restarts skip all of this and begin mining immediately.  |" << std::endl;
        std::cout << "+----------------------------------------------------------------------+" << std::endl;
        std::cout << std::endl;
        s_bannerShown = true;
    }

    // Drive the manager and wait for readiness. The manager's worker thread
    // does DNA collection, seed attestations, and PoW; we poll the snapshot
    // and log progress as the mine-gate reason changes.
    auto tipHeight = (g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0);
    s_registrationManager->Tick(tipHeight, g_node_state.running.load());

    using State = CRegistrationManager::State;
    using Reason = CRegistrationManager::MineGateReason;
    Reason lastReason = Reason::BLOCKED_UNINITIALIZED;
    while (g_node_state.running.load()) {
        auto snap = s_registrationManager->GetSnapshot();

        if (snap->state == State::CONFIRMED ||
            snap->state == State::READY ||
            snap->state == State::SUBMITTED) {
            return true;
        }
        if (snap->state == State::FAILED_FATAL) {
            std::cerr << "[Mining] Registration fatal error: " << snap->lastError << std::endl;
            return false;
        }
        if (snap->state == State::LONG_BACKOFF_USER_ACTIONABLE) {
            std::cerr << "[Mining] Registration blocked: " << snap->lastError << std::endl;
            if (!snap->userActionHint.empty()) {
                std::cerr << "[Mining]   -> " << snap->userActionHint << std::endl;
            }
            return false;
        }

        if (snap->mineGate != lastReason) {
            auto status = s_registrationManager->GetStatusForUI();
            std::cout << "  [Mining] Phase: " << status.phase
                      << " — " << status.message;
            if (!status.etaText.empty()) std::cout << " (" << status.etaText << ")";
            std::cout << std::endl;
            lastReason = snap->mineGate;
        }

        // ⚠️ OFFLINE (round-8 F47, found by the guard's ONE-HOP pass). EnsureMIKRegistered polls once a second waiting for the MIK to register, and it is called BOTH at startup (:8006) AND from inside the main loop (:8391). The in-loop call runs with the loop's epoch published.
        //
        // ⚠️ THIS IS WHY ONE HOP WAS WORTH ADDING. The by-function version could not
        // see this: the checkpoint is in the main loop, this sleep is a frame below
        // it, and a pin belongs to the THREAD rather than to the function that
        // happens to contain the checkpoint.
        {
            EpochOfflineScope offline(&g_chainstate);
        std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        s_registrationManager->Tick(tipHeight, g_node_state.running.load());
    }
    return false;
}

/**
 * Build mining template for next block
 * @param blockchain Reference to blockchain database
 * @param wallet Reference to wallet (for coinbase reward address)
 * @param verbose If true, print detailed template information
 * @param mining_address_override Optional address to override wallet address (for --mining-address flag)
 * @return Optional containing template if successful, nullopt if error
 */
static std::optional<CBlockTemplate> BuildMiningTemplateUnchecked(CBlockchainDB& blockchain, CWallet& wallet, bool verbose, const std::string& mining_address_override, const TemplateExclusion& excludedTxids) {
    // Get blockchain tip to build on
    uint256 hashBestBlock;
    uint32_t nHeight = 0;

    // BUG #65 FIX: Add logging to diagnose template build failures
    std::cout << "[Mining] Building template - reading best block from DB..." << std::endl;

    if (!blockchain.ReadBestBlock(hashBestBlock)) {
        std::cerr << "[Mining] ERROR: Cannot read best block from blockchain database" << std::endl;
        return std::nullopt;
    }

    // BUG #65: Always log the best block hash for debugging
    std::cout << "[Mining] Building template on best block: "
              << hashBestBlock.GetHex().substr(0, 16) << "..." << std::endl;

    if (verbose) {
        std::cout << "  Best block hash: " << hashBestBlock.GetHex().substr(0, 16) << "..." << std::endl;
    }

    // CRITICAL FIX: Use g_chainstate.GetTip() for difficulty calculation
    // Database reads return CBlockIndex without pprev linkage, breaking
    // GetNextWorkRequired() which needs to walk back 2015 blocks via pprev.
    const CBlockIndex* pindexPrev = g_chainstate.GetTip();
    if (pindexPrev != nullptr && pindexPrev->GetBlockHash() == hashBestBlock) {
        nHeight = pindexPrev->nHeight + 1;  // New block height
        if (verbose) {
            std::cout << "  Building on block height " << pindexPrev->nHeight << std::endl;
            std::cout << "  Mining block height " << nHeight << std::endl;
        }
    } else if (pindexPrev != nullptr) {
        // Chain tip doesn't match DB - use chain tip anyway (has pprev linkage)
        std::cerr << "[Mining] WARNING: Chain tip doesn't match DB best block" << std::endl;
        hashBestBlock = pindexPrev->GetBlockHash();
        nHeight = pindexPrev->nHeight + 1;
        if (verbose) {
            std::cout << "  Using chain tip at height " << pindexPrev->nHeight << std::endl;
        }
    } else {
        if (verbose) {
            std::cout << "  WARNING: Chain state has no tip" << std::endl;
            std::cout << "  Assuming best block is genesis, mining block 1" << std::endl;
        }
        nHeight = 1;  // Mining block 1 (after genesis at 0)
    }

    // Create block header
    CBlock block;
    block.nVersion = 1;
    block.hashPrevBlock = hashBestBlock;
    // CID 1675302 FIX: Use safe 64-to-32 bit time conversion
    // Block timestamps are uint32_t per blockchain protocol (valid until year 2106)
    time_t currentTime = std::time(nullptr);
    block.nTime = static_cast<uint32_t>(currentTime & 0xFFFFFFFF);

    // MTP validation: block timestamp must exceed Median-Time-Past.
    // If current time is behind MTP (e.g. clock skew), bump to MTP + 1
    // to avoid mining a block that consensus would reject.
    // Same approach as Bitcoin Core's CreateNewBlock().
    if (pindexPrev) {
        int64_t nMedianTimePast = GetMedianTimePast(pindexPrev);
        if (static_cast<int64_t>(block.nTime) <= nMedianTimePast) {
            block.nTime = static_cast<uint32_t>(nMedianTimePast + 1);
        }
    }

    // Pass block timestamp to GetNextWorkRequired for EDA (Emergency Difficulty Adjustment)
    // If the gap since the last block exceeds the EDA threshold, difficulty is reduced
    block.nBits = GetNextWorkRequired(pindexPrev, static_cast<int64_t>(block.nTime));

    block.nNonce = 0;

    // Get wallet address for coinbase reward
    CDilithiumAddress minerAddress;
    std::vector<uint8_t> minerPubKeyHash;

    if (!mining_address_override.empty()) {
        // Fixed address mode: use the override address
        minerAddress.SetString(mining_address_override);
        // Extract pubkey hash from address (skip version byte)
        const std::vector<uint8_t>& addrData = minerAddress.GetData();
        if (addrData.size() >= 21) {
            minerPubKeyHash.assign(addrData.begin() + 1, addrData.begin() + 21);
        }
    } else if (g_node_state.rotate_mining_address && wallet.IsHDWallet()) {
        // Rotating address mode: a new HD address after each block won (not per template)
        minerAddress = wallet.GetRotatingMiningAddress();
        if (!minerAddress.IsValid()) {
            // Fallback to default if HD derivation fails (e.g. wallet locked)
            minerAddress = wallet.GetNewAddress();
            minerPubKeyHash = wallet.GetPubKeyHash();
        } else {
            std::vector<uint8_t> addrData = minerAddress.GetData();
            if (addrData.size() >= 21) {
                minerPubKeyHash.assign(addrData.begin() + 1, addrData.begin() + 21);
            }
        }
    } else {
        // Default: use wallet's default address (same address every block)
        minerAddress = wallet.GetNewAddress();
        minerPubKeyHash = wallet.GetPubKeyHash();
    }

    // Calculate block subsidy using chain parameters (supports DIL and DilV)
    int64_t nSubsidy = Dilithion::g_chainParams ?
        static_cast<int64_t>(Dilithion::g_chainParams->initialReward) :
        Consensus::INITIAL_BLOCK_SUBSIDY;
    uint64_t halvingInterval = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->halvingInterval : Consensus::SUBSIDY_HALVING_INTERVAL;
    int nHalvings = static_cast<int>(nHeight / halvingInterval);
    if (nHalvings >= Consensus::SUBSIDY_HALVING_BITS) {
        nSubsidy = 0;
    } else {
        nSubsidy >>= nHalvings;
    }

    // Create coinbase transaction
    CTransaction coinbaseTx;
    coinbaseTx.nVersion = 1;
    coinbaseTx.nLockTime = 0;

    // Coinbase input (null prevout)
    CTxIn coinbaseIn;
    coinbaseIn.prevout.SetNull();

    // DFMP v2.0: Build coinbase scriptSig with MIK data
    // Format: [height: 1-4 bytes] [msg: ~30 bytes] [MIK_MARKER] [MIK_TYPE] [MIK_DATA] [signature]
    std::vector<uint8_t> scriptSig;

    // 1. Height encoding (BIP 34 style)
    if (nHeight < 17) {
        scriptSig.push_back(0x50 + nHeight);  // OP_1 through OP_16
    } else if (nHeight < 128) {
        scriptSig.push_back(0x01);
        scriptSig.push_back(static_cast<uint8_t>(nHeight));
    } else if (nHeight < 32768) {
        scriptSig.push_back(0x02);
        scriptSig.push_back(static_cast<uint8_t>(nHeight & 0xFF));
        scriptSig.push_back(static_cast<uint8_t>((nHeight >> 8) & 0xFF));
    } else {
        scriptSig.push_back(0x03);
        scriptSig.push_back(static_cast<uint8_t>(nHeight & 0xFF));
        scriptSig.push_back(static_cast<uint8_t>((nHeight >> 8) & 0xFF));
        scriptSig.push_back(static_cast<uint8_t>((nHeight >> 16) & 0xFF));
    }

    // 2. Coinbase message
    std::string coinbaseMsg = "Block " + std::to_string(nHeight) + " mined by Dilithion";
    scriptSig.insert(scriptSig.end(), coinbaseMsg.begin(), coinbaseMsg.end());

    // 3. DFMP v2.0 MIK data
    DFMP::Identity mikIdentity = wallet.GetMIKIdentity();
    std::vector<uint8_t> mikSignature;
    std::vector<uint8_t> mikData;
    bool mikDataIncluded = false;
    // Where the MIK data sits in the scriptSig, and what is needed to build it again (the
    // reserved-id re-sign below).
    size_t mikBegin = 0, mikEnd = 0;
    bool mikResignRegistration = false;
    std::vector<uint8_t> mikResignPubkey;
    uint64_t mikResignNonce = 0;

    // Generate MIK if wallet doesn't have one
    if (mikIdentity.IsNull()) {
        if (wallet.GenerateMIK()) {
            mikIdentity = wallet.GetMIKIdentity();
            std::cout << "[Mining] Generated new MIK identity: " << mikIdentity.GetHex() << std::endl;
        } else {
            std::cerr << "[Mining] WARNING: Failed to generate MIK" << std::endl;
        }
    }

    if (!mikIdentity.IsNull()) {
        // Sign with MIK (commits to prevHash, height, timestamp)
        if (wallet.SignWithMIK(hashBestBlock, nHeight, block.nTime, mikSignature)) {
            // Check if MIK is already registered
            bool isRegistered = DFMP::g_identityDb && DFMP::g_identityDb->HasMIKPubKey(mikIdentity);

            if (!isRegistered) {
                // Registration path — all registration material comes from the
                // RegistrationManager's snapshot. BuildMiningTemplate is a PURE
                // READER: no inline PoW mining, no DNA collection, no attestation
                // RPC, no state mutation. All that work happens in the manager's
                // worker thread, gated through CanMine().
                std::vector<uint8_t> mikPubkey;
                std::shared_ptr<const CRegistrationManager::Snapshot> regSnap;
                if (s_registrationManager) regSnap = s_registrationManager->GetSnapshot();

                if (!regSnap || !regSnap->hasRegNonce || !regSnap->hasDnaHash ||
                    regSnap->mikPubkey.empty()) {
                    if (verbose) {
                        std::cout << "  MIK: Skipped (registration manager not ready)" << std::endl;
                    }
                } else {
                    mikPubkey = regSnap->mikPubkey;
                    uint64_t regNonce = regSnap->regNonce;
                    mikResignRegistration = true;
                    mikResignPubkey = mikPubkey;
                    mikResignNonce = regNonce;
                    if (DFMP::BuildMIKScriptSigRegistration(mikPubkey, mikSignature, regNonce, mikData)) {
                        mikBegin = scriptSig.size();
                        scriptSig.insert(scriptSig.end(), mikData.begin(), mikData.end());
                        mikEnd = scriptSig.size();
                        mikDataIncluded = true;
                        if (verbose) {
                            std::cout << "  MIK: Registration (first block with this identity)" << std::endl;
                        }
                    }
                }
            } else {
                // MIK already registered - use reference format
                if (DFMP::BuildMIKScriptSigReference(mikIdentity, mikSignature, mikData)) {
                    mikBegin = scriptSig.size();
                        scriptSig.insert(scriptSig.end(), mikData.begin(), mikData.end());
                        mikEnd = scriptSig.size();
                    mikDataIncluded = true;
                    if (verbose) {
                        std::cout << "  MIK: Reference (identity already registered)" << std::endl;
                    }
                }
            }
        } else {
            std::cerr << "[Mining] WARNING: Failed to sign with MIK" << std::endl;
        }
    } else {
        std::cerr << "[Mining] WARNING: No MIK identity in wallet" << std::endl;
    }

    // Digital DNA commitment: append 0xDD + 32-byte hash after MIK data.
    // For registration blocks: use the manager's session DNA hash (consensus-
    // consistent with attestation + PoW since all three were locked together).
    // For normal blocks: use live DNA from collector.
    if (mikDataIncluded && Dilithion::g_chainParams &&
        static_cast<int>(nHeight) >= Dilithion::g_chainParams->dnaCommitmentActivationHeight) {
        bool isRegBlock = DFMP::g_identityDb && !mikIdentity.IsNull() &&
            !DFMP::g_identityDb->HasMIKPubKey(mikIdentity);

        std::shared_ptr<const CRegistrationManager::Snapshot> regSnap;
        if (s_registrationManager) regSnap = s_registrationManager->GetSnapshot();

        if (isRegBlock && regSnap && regSnap->hasDnaHash) {
            DFMP::BuildDNACommitment(regSnap->dnaHash, scriptSig);
            if (verbose) {
                std::cout << "  DNA: Registration commitment (session hash " << std::hex;
                for (int i = 0; i < 4; i++) std::cout << std::setfill('0') << std::setw(2) << (int)regSnap->dnaHash[i];
                std::cout << std::dec << "...)" << std::endl;
            }
        } else {
            auto collector = g_node_context.GetDNACollector();
            if (collector) {
                auto dna = collector->get_dna();
                if (dna) {
                    auto dnaHash = dna->hash();
                    DFMP::BuildDNACommitment(dnaHash, scriptSig);
                    if (verbose) {
                        std::cout << "  DNA: Commitment included (hash " << std::hex;
                        for (int i = 0; i < 4; i++) std::cout << (int)dnaHash[i];
                        std::cout << std::dec << "...)" << std::endl;
                    }
                }
            }
        }
    }

    // Phase 2+3: Append seed attestation data after DNA commitment (registration blocks only).
    // The CRegistrationManager owns attestation collection + freshness — BuildMiningTemplate
    // only READS the attestation set from the snapshot. Stale attestations are refreshed
    // automatically by the manager's worker (HandleReady_). If the manager doesn't have
    // a fresh attestation set, we return nullopt and the miner waits for the next template.
    bool isRegistrationBlock = mikDataIncluded &&
        DFMP::g_identityDb && !mikIdentity.IsNull() &&
        !DFMP::g_identityDb->HasMIKPubKey(mikIdentity);
    if (isRegistrationBlock) {
        int activationHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->seedAttestationActivationHeight : 999999999;

        std::shared_ptr<const CRegistrationManager::Snapshot> regSnap;
        if (s_registrationManager) regSnap = s_registrationManager->GetSnapshot();

        if (static_cast<int>(nHeight) >= activationHeight) {
            if (!regSnap || !regSnap->hasAttestations || !regSnap->attestations ||
                !regSnap->attestations->HasMinimum()) {
                std::cerr << "[Mining] Template deferred - registration block at height "
                          << nHeight << " waiting for seed attestations (manager state="
                          << StateToString(regSnap ? regSnap->state
                                                    : CRegistrationManager::State::UNINITIALIZED)
                          << ")" << std::endl;
                return std::nullopt;
            }
        }

        if (regSnap && regSnap->attestations && regSnap->attestations->HasMinimum()) {
            std::vector<uint8_t> attestData;
            if (Attestation::BuildAttestationScriptData(*regSnap->attestations, attestData)) {
                scriptSig.insert(scriptSig.end(), attestData.begin(), attestData.end());
                if (verbose) {
                    std::cout << "  Attestations: " << regSnap->attestations->Count()
                              << " seed attestations included ("
                              << attestData.size() << " bytes)" << std::endl;
                }
            }
        }
    }

    // BUG #257 FIX: Refuse to build template without MIK data for post-assume-valid heights.
    // Race condition: if registration PoW is in progress on another thread, MIK data
    // is skipped (regNonce = UINT64_MAX sentinel). Mining with such a template produces
    // blocks that fail CheckProofOfWorkDFMP() with "Missing or malformed MIK data".
    // Return nullopt so the miner keeps its previous valid template.
    if (!mikDataIncluded && Dilithion::g_chainParams) {
        int assumeValidHeight = Dilithion::g_chainParams->dfmpAssumeValidHeight;
        if (static_cast<int>(nHeight) > assumeValidHeight) {
            std::cerr << "[Mining] WARNING: Template rejected - no MIK data for height "
                      << nHeight << " (required above assume-valid height " << assumeValidHeight << ")" << std::endl;
            std::cerr << "[Mining] This can happen during MIK registration PoW mining. "
                      << "Template will be rebuilt once registration completes." << std::endl;
            return std::nullopt;
        }
    }

    coinbaseIn.scriptSig = scriptSig;
    coinbaseIn.nSequence = 0xffffffff;
    coinbaseTx.vin.push_back(coinbaseIn);

    // BUG #109 FIX: Include mempool transactions in mined blocks
    // Previously, this function only included the coinbase transaction.
    // Now we select valid transactions from mempool just like CreateBlockTemplate does.

    // Load mempool and UTXO set from global atomic pointers
    CTxMemPool* mempool = g_mempool.load();
    CUTXOSet* utxoSet = g_utxo_set.load();

    // Select transactions from mempool if available
    std::vector<CTransactionRef> selectedTxs;
    uint64_t totalFees = 0;

    if (mempool && utxoSet) {
        // Get transactions ordered by fee rate (highest first)
        std::vector<CTransactionRef> candidateTxs = mempool->GetOrderedTxs();

        // Limit candidates and set resource limits
        const size_t MAX_CANDIDATES = 50000;
        // chainParams->maxBlockSize is kept in lockstep with Consensus::MAX_BLOCK_SIZE (4 MB).
        const size_t chainMaxBlockSize = Dilithion::g_chainParams
            ? Dilithion::g_chainParams->maxBlockSize : Consensus::MAX_BLOCK_SIZE;
        // BUG-003 F-05: budget against the cap minus a safety margin so size-estimate
        // jitter never produces a block the storage/consensus layer rejects.
        const size_t MAX_BLOCK_SIZE = chainMaxBlockSize > Consensus::BLOCK_SIZE_SAFETY_MARGIN
            ? chainMaxBlockSize - Consensus::BLOCK_SIZE_SAFETY_MARGIN
            : chainMaxBlockSize;
        // BUG-003 Bug B: seed the budget from the coinbase's real size, not a flat
        // 200. The coinbase scriptSig is already finalized above; its outputs are
        // added after this loop but COINBASE_NON_SCRIPTSIG_OVERHEAD upper-bounds
        // version + vin framing + up to 3 outputs + locktime + tx-count varint.
        size_t currentBlockSize = scriptSig.size() + Consensus::COINBASE_NON_SCRIPTSIG_OVERHEAD;

        if (candidateTxs.size() > MAX_CANDIDATES) {
            candidateTxs.resize(MAX_CANDIDATES);
        }

        std::set<COutPoint> spentInBlock;
        CTransactionValidator validator;

        for (const auto& tx : candidateTxs) {
            if (tx->IsCoinBase()) continue;
            if (excludedTxids.Excludes(tx->GetHash())) continue;  // P1: named by the template self-check (or coinbase-only)

            size_t txSize = tx->GetSerializedSize();
            if (currentBlockSize + txSize > MAX_BLOCK_SIZE) continue;

            // ========================================================================
            // BUG #109 FIX (Part 4): Enhanced input availability logging
            // ========================================================================
            // Check inputs are available and not double-spent in this block
            bool allInputsAvailable = true;
            bool hasConflict = false;
            std::string missingInputInfo;  // For detailed logging

            for (const auto& txin : tx->vin) {
                if (spentInBlock.count(txin.prevout) > 0) {
                    hasConflict = true;
                    missingInputInfo = "input " + txin.prevout.hash.GetHex().substr(0, 16) +
                                      ":" + std::to_string(txin.prevout.n) + " already spent in this block";
                    break;
                }

                CUTXOEntry utxoEntry;
                bool foundInUTXO = utxoSet->GetUTXO(txin.prevout, utxoEntry);

                bool foundInBlock = false;
                for (const auto& selectedTx : selectedTxs) {
                    if (selectedTx->GetHash() == txin.prevout.hash &&
                        txin.prevout.n < selectedTx->vout.size()) {
                        foundInBlock = true;
                        break;
                    }
                }

                if (!foundInUTXO && !foundInBlock) {
                    allInputsAvailable = false;
                    missingInputInfo = "input " + txin.prevout.hash.GetHex().substr(0, 16) +
                                      ":" + std::to_string(txin.prevout.n) +
                                      " NOT in UTXO set and NOT in selected block txs";
                    break;
                }
            }

            if (hasConflict || !allInputsAvailable) {
                std::cout << "[Mining] Skipping tx " << tx->GetHash().GetHex().substr(0, 16)
                          << "...: " << (hasConflict ? "conflict" : missingInputInfo) << std::endl;
                continue;
            }

            // Validate transaction (signature, coinbase maturity, etc.)
            std::string validationError;
            CAmount txFee = 0;
            if (!validator.CheckTransaction(*tx, *utxoSet, nHeight, txFee, validationError)) {
                std::cerr << "[Mining] Rejecting tx " << tx->GetHash().GetHex().substr(0, 16)
                          << "... from template: " << validationError << std::endl;
                continue;
            }

            // Sanity check on fee
            const uint64_t MAX_REASONABLE_FEE = 10 * COIN;
            if (txFee > MAX_REASONABLE_FEE) {
                std::cerr << "[Mining] Rejecting tx " << tx->GetHash().GetHex().substr(0, 16)
                          << "... from template: fee too high (" << txFee << " ions)" << std::endl;
                continue;
            }

            // Add transaction to block
            selectedTxs.push_back(tx);
            currentBlockSize += txSize;
            totalFees += static_cast<uint64_t>(txFee);

            // Mark inputs as spent
            for (const auto& txin : tx->vin) {
                spentInBlock.insert(txin.prevout);
            }
        }

        if (!selectedTxs.empty()) {
            std::cout << "[Mining] Including " << selectedTxs.size()
                      << " mempool transactions, fees: " << totalFees << " ions" << std::endl;
        }
    }

    // =========================================================================
    // Mining Development Contribution (2% of subsidy, MAINNET ONLY)
    // - Dev Fund:   1% of subsidy (infrastructure, audits, community)
    // - Dev Reward: 1% of subsidy (core developer compensation)
    // - Miner:      98% of subsidy + 100% of fees (mainnet)
    //               100% of subsidy + 100% of fees (testnet)
    // =========================================================================
    bool isTestnet = Dilithion::g_chainParams && Dilithion::g_chainParams->IsTestnet();

    int64_t minerAmount = nSubsidy;
    int64_t devFundAmount = 0;
    int64_t devRewardAmount = 0;

    if (!isTestnet) {
        // MAINNET: Apply 2% mining tax (split 50/50 between dev fund and dev reward)
        int64_t taxTotal = (nSubsidy * Consensus::MINING_TAX_PERCENT) / 100;
        devFundAmount = (taxTotal * Consensus::DEV_FUND_SHARE) / 100;
        devRewardAmount = taxTotal - devFundAmount;  // Remainder avoids rounding loss
        minerAmount = nSubsidy - taxTotal;

        std::cout << "[Mining] Mainnet tax: subsidy=" << nSubsidy
                  << " miner=" << minerAmount
                  << " devFund=" << devFundAmount
                  << " devReward=" << devRewardAmount << std::endl;
    }

    // Add fees to miner amount (miner gets 100% of fees regardless of network)
    minerAmount += static_cast<int64_t>(totalFees);

    // OUTPUT 0: Miner reward
    CTxOut minerOut;
    minerOut.nValue = minerAmount;
    minerOut.scriptPubKey = WalletCrypto::CreateScriptPubKey(minerPubKeyHash);
    coinbaseTx.vout.push_back(minerOut);

    // MAINNET ONLY: Add dev fund and dev reward outputs
    if (!isTestnet && devFundAmount > 0) {
        // OUTPUT 1: Dev Fund (1% of subsidy) -> DJrywx4AsVQSPLZCKRdg8erZdPMNaRSrKq
        CTxOut devFundOut;
        devFundOut.nValue = devFundAmount;
        std::vector<uint8_t> devFundScript;
        devFundScript.push_back(0x76);  // OP_DUP
        devFundScript.push_back(0xa9);  // OP_HASH160
        devFundScript.push_back(0x14);  // Push 20 bytes
        devFundScript.insert(devFundScript.end(),
            Consensus::DEV_FUND_PUBKEY_HASH,
            Consensus::DEV_FUND_PUBKEY_HASH + 20);
        devFundScript.push_back(0x88);  // OP_EQUALVERIFY
        devFundScript.push_back(0xac);  // OP_CHECKSIG
        devFundOut.scriptPubKey = devFundScript;
        coinbaseTx.vout.push_back(devFundOut);

        // OUTPUT 2: Dev Reward (1% of subsidy) -> DRne9ygVbQJFKma1pyEMPpyRbjmVKNcbWe
        CTxOut devRewardOut;
        devRewardOut.nValue = devRewardAmount;
        std::vector<uint8_t> devRewardScript;
        devRewardScript.push_back(0x76);  // OP_DUP
        devRewardScript.push_back(0xa9);  // OP_HASH160
        devRewardScript.push_back(0x14);  // Push 20 bytes
        devRewardScript.insert(devRewardScript.end(),
            Consensus::DEV_REWARD_PUBKEY_HASH,
            Consensus::DEV_REWARD_PUBKEY_HASH + 20);
        devRewardScript.push_back(0x88);  // OP_EQUALVERIFY
        devRewardScript.push_back(0xac);  // OP_CHECKSIG
        devRewardOut.scriptPubKey = devRewardScript;
        coinbaseTx.vout.push_back(devRewardOut);

        std::cout << "[Mining] Coinbase outputs: " << coinbaseTx.vout.size()
                  << " (miner=" << minerAmount/100000000.0
                  << " DIL, devFund=" << devFundAmount/100000000.0
                  << " DIL -> DJrywx..., devReward=" << devRewardAmount/100000000.0
                  << " DIL -> DRne9y...)" << std::endl;
    }

    // The finished coinbase's id must stay out of the reserved range. While it is in the range,
    // sign the MIK data again and rebuild the scriptSig, at most 3 extra times; the pool
    // transactions are kept. If the id is still in the range when the turns are used up (or the
    // signing or rebuild failed, or there is no MIK data), this round is dropped here, at any
    // height; the template self-check is then a second line, not the only one.
    if (mikDataIncluded) {
        for (int resignTurn = 0; resignTurn < 3 && IsUndoRangeTxid(coinbaseTx.ComputeHash()); ++resignTurn) {
            std::vector<uint8_t> newSignature, newMikData;
            if (!wallet.SignWithMIK(hashBestBlock, nHeight, block.nTime, newSignature)) break;
            const bool rebuilt = mikResignRegistration
                ? DFMP::BuildMIKScriptSigRegistration(mikResignPubkey, newSignature, mikResignNonce, newMikData)
                : DFMP::BuildMIKScriptSigReference(mikIdentity, newSignature, newMikData);
            if (!rebuilt) break;
            std::vector<uint8_t>& cbScript = coinbaseTx.vin[0].scriptSig;
            std::vector<uint8_t> rebuiltScript(cbScript.begin(), cbScript.begin() + mikBegin);
            rebuiltScript.insert(rebuiltScript.end(), newMikData.begin(), newMikData.end());
            rebuiltScript.insert(rebuiltScript.end(), cbScript.begin() + mikEnd, cbScript.end());
            cbScript = rebuiltScript;
            if (verbose) {
                std::cout << "  MIK: signed again (coinbase id was in the reserved range)" << std::endl;
            }
        }
    }

    if (IsUndoRangeTxid(coinbaseTx.ComputeHash())) {
        std::cout << "[Mining] Coinbase id is in the reserved range after the re-sign turns; dropping this round" << std::endl;
        return std::nullopt;
    }

    // Store coinbase transaction globally for callback access
    {
        std::lock_guard<std::mutex> lock(g_coinbaseMutex);
        g_currentCoinbase = MakeTransactionRef(coinbaseTx);
    }

    // BUG #109 FIX: Serialize ALL transactions (coinbase + mempool) with proper count
    size_t txCount = 1 + selectedTxs.size();  // coinbase + selected transactions

    std::vector<uint8_t> coinbaseData = coinbaseTx.Serialize();
    block.vtx.clear();

    // Estimate total size and reserve
    size_t totalSize = 1 + coinbaseData.size();  // count + coinbase
    for (const auto& tx : selectedTxs) {
        totalSize += tx->GetSerializedSize();
    }
    block.vtx.reserve(totalSize + 10);

    // Write transaction count (compact size encoding)
    if (txCount < 253) {
        block.vtx.push_back(static_cast<uint8_t>(txCount));
    } else if (txCount <= 0xFFFF) {
        block.vtx.push_back(253);
        block.vtx.push_back(txCount & 0xFF);
        block.vtx.push_back((txCount >> 8) & 0xFF);
    } else {
        block.vtx.push_back(254);
        block.vtx.push_back(txCount & 0xFF);
        block.vtx.push_back((txCount >> 8) & 0xFF);
        block.vtx.push_back((txCount >> 16) & 0xFF);
        block.vtx.push_back((txCount >> 24) & 0xFF);
    }

    // Add coinbase transaction
    block.vtx.insert(block.vtx.end(), coinbaseData.begin(), coinbaseData.end());

    // Add all selected transactions
    for (const auto& tx : selectedTxs) {
        std::vector<uint8_t> txData = tx->Serialize();
        block.vtx.insert(block.vtx.end(), txData.begin(), txData.end());
    }

    // BUG-003 L-1: Final post-assembly block-size guard. The in-loop budget plus
    // the F-05 safety margin should keep the assembled blob within the cap, but
    // mirror controller.cpp:1251's independent final check so this daemon-side
    // path is not the only one without a backstop. Abort the template if it
    // overshoots — the miner keeps its previous valid template.
    if (block.vtx.size() > Consensus::MAX_BLOCK_SIZE) {
        std::cerr << "[Mining] Template rejected - assembled block size "
                  << block.vtx.size() << " exceeds consensus maximum "
                  << Consensus::MAX_BLOCK_SIZE << " bytes" << std::endl;
        return std::nullopt;
    }

    // BUG #109 FIX: Calculate merkle root from ALL transaction hashes
    // Build vector of all transactions for merkle computation
    std::vector<CTransactionRef> allTransactions;
    allTransactions.reserve(1 + selectedTxs.size());
    allTransactions.push_back(MakeTransactionRef(coinbaseTx));
    for (const auto& tx : selectedTxs) {
        allTransactions.push_back(tx);
    }

    // Use CBlockValidator to compute merkle root properly
    CBlockValidator blockValidator;
    block.hashMerkleRoot = blockValidator.BuildMerkleRoot(allTransactions);

    // Calculate target from nBits (compact format)
    uint256 hashTarget = CompactToBig(block.nBits);

    // DFMP v2.0: Apply difficulty penalty based on MIK identity
    // New miners get 3.0x penalty that decays over 360 blocks
    int dfmpActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpActivationHeight : 0;

    if (nHeight >= static_cast<uint32_t>(dfmpActivationHeight) && !mikIdentity.IsNull()) {
        // Get first-seen height (-1 for new identity)
        int firstSeen = -1;
        if (DFMP::g_identityDb != nullptr) {
            firstSeen = DFMP::g_identityDb->GetFirstSeen(mikIdentity);
        }

        // Get current heat from tracker
        int heat = 0;
        if (DFMP::g_heatTracker != nullptr) {
            heat = DFMP::g_heatTracker->GetHeat(mikIdentity);
        }

        // Phase 3b: Shared heat — augment own heat with DNA cluster members' heat
        int ownHeat = heat;
        if (g_node_state.shared_heat && heat > 0 &&
            g_node_context.dna_registry && DFMP::g_heatTracker) {
            std::array<uint8_t, 20> mikArr;
            std::memcpy(mikArr.data(), mikIdentity.data, 20);
            auto myDna = g_node_context.dna_registry->get_identity_by_mik(mikArr);
            if (myDna) {
                auto similar = g_node_context.dna_registry->find_similar(*myDna);
                int clusterHeat = heat;
                for (const auto& [dna, score] : similar) {
                    DFMP::Identity memberMik;
                    std::memcpy(memberMik.data, dna.mik_identity.data(), 20);
                    if (memberMik == mikIdentity) continue;  // Skip self
                    clusterHeat += DFMP::g_heatTracker->GetHeat(memberMik);
                }
                int cap = heat * DFMP::MAX_CLUSTER_HEAT_MULTIPLIER;
                heat = std::min(clusterHeat, cap);
            }
        }

        // Dynamic scaling: get unique miner count if active
        int dfmpDynamicScalingHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->dfmpDynamicScalingHeight : 999999999;
        int uniqueMiners = 0;
        if (static_cast<int>(nHeight) >= dfmpDynamicScalingHeight && DFMP::g_heatTracker) {
            uniqueMiners = DFMP::g_heatTracker->GetUniqueMinerCount();
        }

        // Calculate DFMP multiplier - must match validator (pow.cpp CheckProofOfWorkDFMP)
        int dfmpV3ActivationHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->dfmpV3ActivationHeight : 999999999;
        int dfmpV31ActivationHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->dfmpV31ActivationHeight : 999999999;
        int dfmpV32ActivationHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->dfmpV32ActivationHeight : 999999999;
        int dfmpV33ActivationHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->dfmpV33ActivationHeight : 999999999;
        int dfmpV34ActivationHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->dfmpV34ActivationHeight : 999999999;

        // C-3: saturating heat math gate — single-sourced with the validator.
        bool dfmpSat = DFMP::DfmpSaturatingMathActive(static_cast<int>(nHeight));

        int64_t multiplierFP;
        double payoutHeatMult = 1.0;

        if (static_cast<int>(nHeight) >= dfmpV34ActivationHeight) {
            // DFMP v3.4: Verification-aware free tier
            // Verified MIKs: 12 free blocks, Unverified: 3 free blocks

            // Simplified Option C (D-7): blind verification status — isVerified is forced false
            // so Q1=STRICT (everyone gets the unverified free-tier=3). The get_verification_status
            // read is dropped entirely.
            //
            // Safety premise: isVerified has ZERO live consensus effect outside this V34 gate.
            // Every CONSENSUS reader of isVerified / get_verification_status is enumerated here
            // (pow.cpp, dilithion-node.cpp, dilv-node.cpp — all inside `height >= dfmpV34ActivationHeight`
            // guards). The only other reader is NON-consensus: an RPC reporter at src/rpc/server.cpp:5623
            // (getdfmpstatus display) — it still reads real status, so if v3.4 is ever activated its
            // reported penalty must also be blinded to match consensus (tracked pre-activation item).
            // dfmpV34ActivationHeight=999999999 on all chains (src/core/chainparams.cpp:96 DIL,
            // :315 testnet, :468 DilV) — this branch is dead code today. Blinding in place is not a live
            // consensus change; it is safe-by-construction if v3.4 ever activates.
            bool isVerified = false;

            // MIK identity heat penalty (v3.4 - verification-aware)
            int64_t mikHeatPenalty = DFMP::CalculateHeatMultiplierFP_V34(heat, isVerified, dfmpSat);

            // Payout address heat penalty (uses same verification status as the MIK)
            int64_t payoutHeatPenalty = DFMP::FP_SCALE;  // 1.0x default
            if (DFMP::g_payoutHeatTracker && !coinbaseTx.vout.empty()) {
                DFMP::Identity payoutIdentity = DFMP::DeriveIdentityFromScript(
                    coinbaseTx.vout[0].scriptPubKey);
                int payoutHeat = DFMP::g_payoutHeatTracker->GetHeat(payoutIdentity);
                payoutHeatPenalty = DFMP::CalculateHeatMultiplierFP_V34(payoutHeat, isVerified, dfmpSat);
                payoutHeatMult = static_cast<double>(payoutHeatPenalty) / DFMP::FP_SCALE;
            }

            // Effective heat = max(MIK heat, payout heat)
            int64_t effectiveHeatPenalty = std::max(mikHeatPenalty, payoutHeatPenalty);

            // Maturity penalty (same as v3.3)
            int64_t maturityPenalty = DFMP::CalculatePendingPenaltyFP_V34(nHeight, firstSeen);

            // Total = maturity x heat
            multiplierFP = DFMP::CombineMaturityHeatFP(maturityPenalty, effectiveHeatPenalty, dfmpSat);

        } else if (static_cast<int>(nHeight) >= dfmpV33ActivationHeight) {
            // DFMP v3.3: No dynamic scaling, linear+exponential penalty (must match validator exactly)
            int64_t mikHeatPenalty = DFMP::CalculateHeatMultiplierFP_V33(heat, dfmpSat);

            // Payout address heat penalty (v3.3, no dynamic scaling)
            int64_t payoutHeatPenalty = DFMP::FP_SCALE;  // 1.0x default
            if (DFMP::g_payoutHeatTracker && !coinbaseTx.vout.empty()) {
                DFMP::Identity payoutIdentity = DFMP::DeriveIdentityFromScript(
                    coinbaseTx.vout[0].scriptPubKey);
                int payoutHeat = DFMP::g_payoutHeatTracker->GetHeat(payoutIdentity);
                payoutHeatPenalty = DFMP::CalculateHeatMultiplierFP_V33(payoutHeat, dfmpSat);
                payoutHeatMult = static_cast<double>(payoutHeatPenalty) / DFMP::FP_SCALE;
            }

            // Effective heat = max(MIK heat, payout heat)
            int64_t effectiveHeatPenalty = std::max(mikHeatPenalty, payoutHeatPenalty);

            // Maturity penalty (v3.3 = same as v3.2)
            int64_t maturityPenalty = DFMP::CalculatePendingPenaltyFP_V33(nHeight, firstSeen);

            // Total = maturity × effective heat
            multiplierFP = DFMP::CombineMaturityHeatFP(maturityPenalty, effectiveHeatPenalty, dfmpSat);

        } else if (static_cast<int>(nHeight) >= dfmpV32ActivationHeight) {
            // DFMP v3.2: Tightened anti-whale (must match validator exactly)
            int64_t mikHeatPenalty = DFMP::CalculateHeatMultiplierFP_V32(heat, uniqueMiners, dfmpSat);

            // Payout address heat penalty (v3.2 aggressive)
            int64_t payoutHeatPenalty = DFMP::FP_SCALE;  // 1.0x default
            if (DFMP::g_payoutHeatTracker && !coinbaseTx.vout.empty()) {
                DFMP::Identity payoutIdentity = DFMP::DeriveIdentityFromScript(
                    coinbaseTx.vout[0].scriptPubKey);
                int payoutHeat = DFMP::g_payoutHeatTracker->GetHeat(payoutIdentity);
                int payoutUniqueMiners = 0;
                if (static_cast<int>(nHeight) >= dfmpDynamicScalingHeight) {
                    payoutUniqueMiners = DFMP::g_payoutHeatTracker->GetUniqueMinerCount();
                }
                payoutHeatPenalty = DFMP::CalculateHeatMultiplierFP_V32(payoutHeat, payoutUniqueMiners, dfmpSat);
                payoutHeatMult = static_cast<double>(payoutHeatPenalty) / DFMP::FP_SCALE;
            }

            // Effective heat = max(MIK heat, payout heat)
            int64_t effectiveHeatPenalty = std::max(mikHeatPenalty, payoutHeatPenalty);

            // Maturity penalty (v3.2 moderate)
            int64_t maturityPenalty = DFMP::CalculatePendingPenaltyFP_V32(nHeight, firstSeen);

            // Total = maturity × effective heat
            multiplierFP = DFMP::CombineMaturityHeatFP(maturityPenalty, effectiveHeatPenalty, dfmpSat);

        } else if (static_cast<int>(nHeight) >= dfmpV31ActivationHeight) {
            // DFMP v3.1: Softened parameters (must match validator exactly)
            int64_t mikHeatPenalty = DFMP::CalculateHeatMultiplierFP_V31(heat, uniqueMiners, dfmpSat);

            // Payout address heat penalty (v3.1 softened)
            int64_t payoutHeatPenalty = DFMP::FP_SCALE;  // 1.0x default
            if (DFMP::g_payoutHeatTracker && !coinbaseTx.vout.empty()) {
                DFMP::Identity payoutIdentity = DFMP::DeriveIdentityFromScript(
                    coinbaseTx.vout[0].scriptPubKey);
                int payoutHeat = DFMP::g_payoutHeatTracker->GetHeat(payoutIdentity);
                int payoutUniqueMiners = 0;
                if (static_cast<int>(nHeight) >= dfmpDynamicScalingHeight) {
                    payoutUniqueMiners = DFMP::g_payoutHeatTracker->GetUniqueMinerCount();
                }
                payoutHeatPenalty = DFMP::CalculateHeatMultiplierFP_V31(payoutHeat, payoutUniqueMiners, dfmpSat);
                payoutHeatMult = static_cast<double>(payoutHeatPenalty) / DFMP::FP_SCALE;
            }

            // Effective heat = max(MIK heat, payout heat)
            int64_t effectiveHeatPenalty = std::max(mikHeatPenalty, payoutHeatPenalty);

            // Maturity penalty (v3.1 softened)
            int64_t maturityPenalty = DFMP::CalculatePendingPenaltyFP_V31(nHeight, firstSeen);

            // Total = maturity × effective heat
            multiplierFP = DFMP::CombineMaturityHeatFP(maturityPenalty, effectiveHeatPenalty, dfmpSat);

        } else if (static_cast<int>(nHeight) >= dfmpV3ActivationHeight) {
            // DFMP v3.0: Multi-layer penalty (must match validator exactly)
            int64_t mikHeatPenalty = DFMP::CalculateHeatMultiplierFP(heat, uniqueMiners, dfmpSat);

            // Payout address heat penalty
            int64_t payoutHeatPenalty = DFMP::FP_SCALE;  // 1.0x default
            if (DFMP::g_payoutHeatTracker && !coinbaseTx.vout.empty()) {
                DFMP::Identity payoutIdentity = DFMP::DeriveIdentityFromScript(
                    coinbaseTx.vout[0].scriptPubKey);
                int payoutHeat = DFMP::g_payoutHeatTracker->GetHeat(payoutIdentity);
                int payoutUniqueMiners = 0;
                if (static_cast<int>(nHeight) >= dfmpDynamicScalingHeight) {
                    payoutUniqueMiners = DFMP::g_payoutHeatTracker->GetUniqueMinerCount();
                }
                payoutHeatPenalty = DFMP::CalculateHeatMultiplierFP(payoutHeat, payoutUniqueMiners, dfmpSat);
                payoutHeatMult = static_cast<double>(payoutHeatPenalty) / DFMP::FP_SCALE;
            }

            // Effective heat = max(MIK heat, payout heat)
            int64_t effectiveHeatPenalty = std::max(mikHeatPenalty, payoutHeatPenalty);

            // Maturity penalty
            int64_t maturityPenalty = DFMP::CalculatePendingPenaltyFP(nHeight, firstSeen);

            // Total = maturity × effective heat
            multiplierFP = DFMP::CombineMaturityHeatFP(maturityPenalty, effectiveHeatPenalty, dfmpSat);
        } else {
            // DFMP v2.0: Standard penalty
            multiplierFP = DFMP::CalculateTotalMultiplierFP(nHeight, firstSeen, heat, uniqueMiners);
        }

        // Apply multiplier to get effective target (harder target = smaller value)
        hashTarget = DFMP::CalculateEffectiveTarget(hashTarget, multiplierFP);

        // Log DFMP info
        double multiplier = static_cast<double>(multiplierFP) / DFMP::FP_SCALE;
        if (multiplier > 1.01) {
            const char* versionTag;
            double maturityMult, heatMult;
            // Simplified Option C (D-7): log-path mirrors dispatch — logIsVerified forced false
            // (see dispatch-site comment above for full safety premise).
            bool logIsVerified = false;
            if (static_cast<int>(nHeight) >= dfmpV34ActivationHeight) {
                versionTag = "v3.4";
                maturityMult = DFMP::GetPendingPenalty_V34(nHeight, firstSeen);
                heatMult = DFMP::GetHeatMultiplier_V34(heat, logIsVerified);
            } else if (static_cast<int>(nHeight) >= dfmpV33ActivationHeight) {
                versionTag = "v3.3";
                maturityMult = DFMP::GetPendingPenalty_V33(nHeight, firstSeen);
                heatMult = DFMP::GetHeatMultiplier_V33(heat);
            } else if (static_cast<int>(nHeight) >= dfmpV32ActivationHeight) {
                versionTag = "v3.2";
                maturityMult = DFMP::GetPendingPenalty_V32(nHeight, firstSeen);
                heatMult = DFMP::GetHeatMultiplier_V32(heat, uniqueMiners);
            } else if (static_cast<int>(nHeight) >= dfmpV31ActivationHeight) {
                versionTag = "v3.1";
                maturityMult = DFMP::GetPendingPenalty_V31(nHeight, firstSeen);
                heatMult = DFMP::GetHeatMultiplier_V31(heat, uniqueMiners);
            } else {
                versionTag = "v3.0";
                maturityMult = DFMP::GetPendingPenalty(nHeight, firstSeen);
                heatMult = DFMP::GetHeatMultiplier(heat, uniqueMiners);
            }

            std::cout << "[Mining] DFMP " << versionTag << " penalty: MIK " << mikIdentity.GetHex().substr(0, 8) << "..."
                      << " firstSeen=" << firstSeen
                      << " heat=" << ownHeat
                      << (heat != ownHeat ? (" clusterHeat=" + std::to_string(heat)) : "")
                      << " maturity=" << std::fixed << std::setprecision(2) << maturityMult << "x"
                      << " mikHeat=" << heatMult << "x"
                      << " payoutHeat=" << payoutHeatMult << "x"
                      << " total=" << multiplier << "x";
            if (static_cast<int>(nHeight) >= dfmpV34ActivationHeight) {
                std::cout << " verified=" << (logIsVerified ? "YES" : "NO")
                          << " (freeTier=" << (logIsVerified ? DFMP::FREE_TIER_THRESHOLD_V34_VERIFIED : DFMP::FREE_TIER_THRESHOLD_V34_UNVERIFIED) << ")";
            } else if (static_cast<int>(nHeight) >= dfmpV33ActivationHeight) {
                std::cout << " (freeTier=12 fixed)";
            } else if (uniqueMiners > 0) {
                int freeTierBase;
                if (static_cast<int>(nHeight) >= dfmpV32ActivationHeight) freeTierBase = DFMP::FREE_TIER_THRESHOLD_V32;
                else if (static_cast<int>(nHeight) >= dfmpV31ActivationHeight) freeTierBase = DFMP::FREE_TIER_THRESHOLD_V31;
                else freeTierBase = DFMP::FREE_TIER_THRESHOLD;
                int effectiveFree = std::max(freeTierBase,
                    DFMP::OBSERVATION_WINDOW / std::max(1, uniqueMiners));
                std::cout << " (dynamic: " << uniqueMiners << " miners, free=" << effectiveFree << ")";
            }
            std::cout << std::endl;
        } else if (static_cast<int>(nHeight) < dfmpV33ActivationHeight && uniqueMiners > 0) {
            // Log dynamic scaling even when no penalty (so miners see it's working)
            // v3.3+ has no dynamic scaling, so skip this
            int freeTierBase;
            if (static_cast<int>(nHeight) >= dfmpV32ActivationHeight) freeTierBase = DFMP::FREE_TIER_THRESHOLD_V32;
            else if (static_cast<int>(nHeight) >= dfmpV31ActivationHeight) freeTierBase = DFMP::FREE_TIER_THRESHOLD_V31;
            else freeTierBase = DFMP::FREE_TIER_THRESHOLD;
            int effectiveFree = std::max(freeTierBase,
                DFMP::OBSERVATION_WINDOW / std::max(1, uniqueMiners));
            if (effectiveFree > freeTierBase) {
                std::cout << "[Mining] DFMP dynamic scaling: " << uniqueMiners
                          << " active miners, free tier=" << effectiveFree
                          << " (heat=" << heat << ")" << std::endl;
            }
        }
    }

    if (verbose) {
        std::cout << "  Block height: " << nHeight << std::endl;
        std::cout << "  Previous block: " << hashBestBlock.GetHex().substr(0, 16) << "..." << std::endl;
        // CID 1675194/1675256 FIX: Save and restore ostream format state
        // This prevents format state leakage to subsequent output operations
        std::ios_base::fmtflags oldFlags = std::cout.flags();
        std::cout << "  Difficulty (nBits): 0x" << std::hex << block.nBits;
        std::cout.flags(oldFlags);  // Restore original format flags
        std::cout << std::endl;
        std::cout << "  Target: " << hashTarget.GetHex().substr(0, 16) << "..." << std::endl;
        std::cout << "  Coinbase: " << coinbaseMsg << std::endl;
        std::cout << "  Merkle root: " << block.hashMerkleRoot.GetHex().substr(0, 16) << "..." << std::endl;
    }

    // Create and return block template
    // BUG #109 FIX: Increment and set template version for race detection
    uint64_t version = ++g_node_state.template_version;
    return CBlockTemplate(block, hashTarget, nHeight, version);
}

// P1 (v4.6.0 activation discipline, INV-5 "miner = validator"): every template
// this node mines first passes the node's own connect checks at its height
// (Bitcoin Core's TestBlockValidity). A transaction the check names is evicted
// and the template rebuilt; a template that fails as a block is never mined.
std::optional<CBlockTemplate> BuildMiningTemplate(CBlockchainDB& blockchain, CWallet& wallet, bool verbose = false, const std::string& mining_address_override = "") {
    return BuildSelfCheckedTemplate(
        [&](const TemplateExclusion& excluded) {
            return BuildMiningTemplateUnchecked(blockchain, wallet, verbose, mining_address_override, excluded);
        },
        g_utxo_set.load());
}

int main(int argc, char* argv[]) {
    // FIRST local in main, so it is the LAST thing destroyed on the way out.
    // This node starts RandomX FULL-mode init in a background thread on any host
    // with >=8GB RAM (see the IBD-speedup branch below) whether or not it mines,
    // and that thread lives in a namespace-scope std::thread. Left joinable, its
    // destructor runs at static-destruction time and calls std::terminate() --
    // after main has returned, so the process aborts (exit 3 on Windows, 134 on
    // Linux) instead of exiting with the code the code below chose. The wallet
    // guard's `return 1` was one of the casualties.
    RandomXShutdownGuard randomx_shutdown_guard;

    // End the process when an allocation fails, instead of throwing bad_alloc
    // (Bitcoin Core init.cpp new_handler_terminate). Installed before any worker
    // thread exists, so no code path ever runs a catch handler or a rollback with
    // the allocator exhausted. See InstallNewHandlerTerminate in util/system.h. The only statement before this is the
    // construction of randomx_shutdown_guard, whose constructor is defaulted (crypto/randomx_hash.h): it starts no
    // thread and updates no state, and it stays the first local of main so that it is destroyed last.
    InstallNewHandlerTerminate();

#ifdef _WIN32
    // Register crash handler to log crash info before terminating
    SetUnhandledExceptionFilter(CrashHandler);
#endif

    // Limit glibc malloc arenas to reduce memory fragmentation.
    // Default is 8*ncpus which causes RSS to grow unboundedly on long-running
    // multi-threaded nodes (OOM after ~4 days on 4GB servers).
#ifdef __linux__
    mallopt(M_ARENA_MAX, 4);
#endif

    // Quick Start Mode: If no arguments provided, use beginner-friendly defaults
    bool quick_start_mode = (argc == 1);

    // Parse configuration
    NodeConfig config;

    if (quick_start_mode) {
        // Smart defaults - MAINNET by default
        std::cout << "\033[1;32m" << std::endl;  // Green bold
        std::cout << "======================================" << std::endl;
        std::cout << "  DILITHION QUICK START MODE" << std::endl;
        std::cout << "======================================" << std::endl;
        std::cout << "\033[0m" << std::endl;  // Reset color
        std::cout << "No arguments detected - using defaults:" << std::endl;
        std::cout << "  • Network:    MAINNET (real coins with value)" << std::endl;
        std::cout << "  • Seed node:  138.197.68.128:8444 (NYC - official)" << std::endl;
        std::cout << "  • Mining:     ENABLED" << std::endl;
        std::cout << "  • Threads:    AUTO-DETECT (50-75% of your CPU)" << std::endl;
        std::cout << std::endl;
        std::cout << "For testnet (practice coins), run: " << argv[0] << " --testnet" << std::endl;
        std::cout << "To customize settings, run: " << argv[0] << " --help" << std::endl;
        std::cout << "To stop mining anytime: Press Ctrl+C" << std::endl;
        std::cout << std::endl;
        std::cout << "Starting in 3 seconds..." << std::endl;
        // EPOCH-WAIT-EXEMPT: startup banner countdown, long before the main loop publishes an epoch
        std::this_thread::sleep_for(std::chrono::seconds(3));
        std::cout << std::endl;

        // Apply smart defaults - MAINNET
        config.testnet = false;
        config.start_mining = true;
        config.mining_threads = 0;  // 0 = auto-detect
        config.add_nodes.push_back("138.197.68.128:8444");  // NYC mainnet seed node
    }
    else if (!config.ParseArgs(argc, argv)) {
        config.PrintUsage(argv[0]);
        return 1;
    }
    if (config.mute_block_announce) {
        CAsyncBroadcaster::SetRegtestMuteBlockAnnounce(true);
        std::cout << "[Regtest] block announcements are muted (--regtest-mute-block-announce)" << std::endl;
    }

    // Phase 10: Load configuration from dilithion.conf
    // Determine initial data directory based on command-line testnet flag
    // (Config file may override testnet, but we need initial location to load config)
    std::string initial_datadir = config.datadir;
    if (initial_datadir.empty()) {
        initial_datadir = GetDefaultDataDir(config.testnet);
    }
    
    // Load config file from initial datadir
    std::string config_file = GetConfigFilePath(initial_datadir);
    CConfigParser config_parser;
    if (!config_parser.LoadConfigFile(config_file)) {
        std::cerr << "ERROR: Failed to load configuration file: " << config_file << std::endl;
        return 1;
    }
    
    // Apply config file and environment variable settings (only if not set via command-line)
    // Priority: Command-line > Environment > Config file > Default
    
    // Testnet (only if not set via command-line)
    // Note: This may change the datadir location, but we've already loaded config from initial location
    if (!config.testnet) {
        config.testnet = config_parser.GetBool("testnet", false);
    }
    
    // Data directory (only if not set via command-line)
    // If testnet changed, update datadir accordingly
    if (config.datadir.empty()) {
        std::string conf_datadir = config_parser.GetString("datadir", "");
        if (!conf_datadir.empty()) {
            config.datadir = conf_datadir;
        } else {
            // Use default based on current testnet setting
            config.datadir = GetDefaultDataDir(config.testnet);
        }
    }
    
    // RPC port (only if not set via command-line)
    if (config.rpcport == 0) {
        int64_t conf_rpcport = config_parser.GetInt64("rpcport", 0);
        if (conf_rpcport > 0 && conf_rpcport <= 65535) {
            config.rpcport = static_cast<uint16_t>(conf_rpcport);
        }
    }
    
    // P2P port (only if not set via command-line)
    if (config.p2pport == 0) {
        int64_t conf_p2pport = config_parser.GetInt64("port", 0);
        if (conf_p2pport > 0 && conf_p2pport <= 65535) {
            config.p2pport = static_cast<uint16_t>(conf_p2pport);
        }
    }
    
    // Mining (only if not set via command-line)
    if (!config.start_mining) {
        config.start_mining = config_parser.GetBool("mine", false);
    }
    
    // Mining threads (only if not set via command-line)
    if (config.mining_threads == 0) {
        std::string conf_threads = config_parser.GetString("threads", "");
        if (!conf_threads.empty()) {
            if (conf_threads == "auto" || conf_threads == "AUTO") {
                config.mining_threads = 0;  // Auto-detect
            } else {
                int64_t threads = config_parser.GetInt64("threads", 0);
                if (threads > 0 && threads <= 256) {
                    config.mining_threads = static_cast<int>(threads);
                }
            }
        }
    }
    
    // Add nodes from config file (append to command-line nodes)
    std::vector<std::string> conf_addnodes = config_parser.GetList("addnode");
    for (const auto& node : conf_addnodes) {
        if (std::find(config.add_nodes.begin(), config.add_nodes.end(), node) == config.add_nodes.end()) {
            config.add_nodes.push_back(node);
        }
    }
    
    // Connect nodes from config file (append to command-line nodes)
    std::vector<std::string> conf_connect = config_parser.GetList("connect");
    for (const auto& node : conf_connect) {
        if (std::find(config.connect_nodes.begin(), config.connect_nodes.end(), node) == config.connect_nodes.end()) {
            config.connect_nodes.push_back(node);
        }
    }
    
    // Reindex (only if not set via command-line)
    if (!config.reindex) {
        config.reindex = config_parser.GetBool("reindex", false);
    }
    
    // Attestation seed declaration (only if not set via command-line)
    if (config.attestation_seed == Attestation::SeedIntent::UNDECLARED) {
        const std::string conf_att = config_parser.GetString("attestation_seed", "");
        if (conf_att == "1") {
            config.attestation_seed = Attestation::SeedIntent::DECLARED_SEED;
        } else if (conf_att == "0") {
            config.attestation_seed = Attestation::SeedIntent::DECLARED_NOT_SEED;
        } else if (!conf_att.empty()) {
            std::cerr << "ERROR: attestation_seed in config must be 0 or 1" << std::endl;
            return 1;
        }
    }
    // RPCH L288 (M-1, hoisted to config validation): --attestation-seed=1 declares this
    // node a seed, but the attestation block runs only on a seed-capable node
    // (--relay-only or --public-api). A declared seed that is neither would boot as an
    // ordinary node and silently drop out of the quorum: fail loud, before any network
    // or wallet start.
    if (config.attestation_seed == Attestation::SeedIntent::DECLARED_SEED && !(config.relay_only || config.public_api)) {
        std::cerr << "[Attestation] FATAL: --attestation-seed=1 requires --relay-only or "
                     "--public-api (a seed node runs one of them). Aborting startup." << std::endl;
        return 1;
    }

    // Rescan (only if not set via command-line)
    if (!config.rescan) {
        config.rescan = config_parser.GetBool("rescan", false);
    }

    // Verbose mode (only if not set via command-line)
    if (!config.verbose) {
        config.verbose = config_parser.GetBool("verbose", false);

        // wallet-rpc-login-restore: merge conf-file rpcallowhost entries with CLI
        // --rpcallowhost. CLI entries already populated config.rpc_allow_hosts.
        for (const auto& h : config_parser.GetList("rpcallowhost")) {
            if (!h.empty()) config.rpc_allow_hosts.push_back(h);
        }
    }

    // Set global verbose flag for debug output
    g_verbose.store(config.verbose, std::memory_order_relaxed);
    // Set global quiet flag for minimal output
    g_quiet.store(config.quiet, std::memory_order_relaxed);

    if (config_parser.IsLoaded()) {
        LogPrintf(ALL, INFO, "Configuration loaded from: %s", config_file.c_str());
    }
    
    // UX: Validate configuration values
    std::vector<ConfigValidationResult> validation_results = CConfigValidator::ValidateAll(config_parser);
    bool has_errors = false;
    for (const auto& result : validation_results) {
        if (!result.valid) {
            has_errors = true;
            ErrorMessage error = CErrorFormatter::ConfigError(result.field_name, result.error_message);
            error.recovery_steps = result.suggestions;
            std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
        }
    }
    if (has_errors) {
        std::cerr << std::endl << "Please fix configuration errors and restart the node." << std::endl;
        return 1;
    }

    std::cout << "======================================" << std::endl;
    std::cout << "Dilithion Node" << std::endl;
    std::cout << "Post-Quantum Cryptocurrency" << std::endl;
    std::cout << "======================================" << std::endl;
    std::cout << std::endl;

    // Initialize chain parameters based on network
    if (config.regtest) {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::Regtest());
        std::cout << "Network: REGTEST (Phase 5 byte-equivalence integration testing)" << std::endl;
    } else if (config.testnet) {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::Testnet());
        std::cout << "Network: TESTNET (production difficulty, ~60s blocks)" << std::endl;
    } else {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        std::cout << "Network: MAINNET" << std::endl;
    }

    // LOW-1 (VDF connect-path re-review): fail loud at startup if any
    // assume-valid boundary (script or VDF) is set > 0 without a hash-anchored
    // checkpoint at that exact height — an unpinned boundary is an IBD theft
    // window. NOT inert: DilV ships vdfAssumeValidHeight = scriptAssumeValid-
    // Height = 218800 and DIL ships 84931, each pinned by a checkpoint at that
    // exact height, so this check PASSES on live values rather than skipping.
    // (Corrected: it previously read "Inert at the shipped defaults (all
    // boundaries 0)", which was true only of the fresh-genesis relaunch profile
    // and would have told the next reader this guard never fires.) A tripwire
    // for any future misconfiguration.
    {
        std::string assumeValidErr;
        if (!Dilithion::g_chainParams->ValidateAssumeValidCheckpoints(assumeValidErr)) {
            std::cerr << "FATAL: unsafe assume-valid configuration: " << assumeValidErr << std::endl;
            return 1;
        }
    }

    // v4.6.0 activation discipline (D-DIL-2026-09-24-7): one activation height
    // per chain. Refuse to start when a height coupled to v460ActivationHeight
    // disagrees with it (a re-pin that moved one number without the others).
    {
        // Fold round 3 (P4): a null g_chainParams refuses too, never a crash.
        std::string activationErr = "no chain params loaded";
        if (Dilithion::g_chainParams == nullptr ||
            !Dilithion::g_chainParams->ValidateActivationHeights(activationErr)) {
            std::cerr << "FATAL: inconsistent activation heights: " << activationErr << std::endl;
            return 1;
        }
    }

    // Phase 10: Set default datadir, ports from chain params if not specified
    // (Config file values already applied above, now apply chain params as final fallback)
    if (config.datadir.empty()) {
        config.datadir = Dilithion::g_chainParams->dataDir;
    }
    if (config.rpcport == 0) {
        config.rpcport = Dilithion::g_chainParams->rpcPort;
    }
    if (config.p2pport == 0) {
        config.p2pport = Dilithion::g_chainParams->p2pPort;
    }

    // Publish datadir globally so MIK registration persistence + other
    // utilities can find the right path without threading it through
    // every call site.
    g_datadir = config.datadir;

    // ------------------------------------------------------------------
    // GUARD (F5/F6): a non-mainnet network pointed at ANY mainnet data
    // directory. Placed HERE -- the first point at which config.datadir is
    // final, and BEFORE --reset-chain, before the auto_rebuild wipe, and
    // before the blocks LevelDB is opened -- because every one of those
    // writes to or deletes from the directory this guard is protecting.
    //
    // ParseArgs has a pre-existing gap: `--regtest` does not set
    // config.testnet and chainparams' own regtest dataDir is never applied,
    // so `--regtest` with no --datadir resolves to this binary's DEFAULT
    // data directory -- a MAINNET one. `--regtest --reset-chain` then wipes
    // a synced mainnet chain on a typo, and automatic migration would do the
    // same unattended.
    //
    // Two review findings reshaped this guard:
    //  F5 -- it used to compare against GetDefaultDataDir(false), the DIL
    //        mainnet directory, on BOTH binaries. dilv-node's own default is
    //        GetDataDir(DILV), so the two could never be equal and the guard
    //        could not fire on dilv-node at all: `dilv-node --regtest` with
    //        no --datadir would auto-wipe a synced DilV mainnet chain, and
    //        the comment claiming otherwise was factually false for that
    //        binary. Each binary now guards against every mainnet datadir on
    //        the host, its own included.
    //  F6 -- it used raw string equality (defeated by a trailing separator, a
    //        relative spelling, a symlink, a Windows case difference, or a
    //        datadir arriving from the config file or DILITHION_DATADIR), and
    //        on a hit it merely set a flag and let startup CONTINUE. Running
    //        non-mainnet consensus against a mainnet datadir corrupts it with
    //        or without the migration module, so the outcome is now REFUSE
    //        AND EXIT, and the comparison is canonicalised.
    //
    // std::cerr rather than LogPrintf: this runs before the log subsystem is
    // guaranteed up, and the operator must see it either way.
    // ------------------------------------------------------------------
    {
        const std::vector<std::string> mainnet_datadirs = {
            GetDataDir(),                    // DIL mainnet  (~/.dilithion)
            GetDataDir(Dilithion::DILV),     // DilV mainnet (~/.dilv)
        };
        // A DIFFERENT Dilithion chain's data directory, on any network.
        //
        // The earlier guard only covered the non-mainnet-network direction
        // (--regtest/--testnet aimed at a mainnet dir). It does nothing for
        // `dilithion-node --datadir=~/.dilv`, which is mainnet->mainnet: the scan
        // then proves a foreign root and the migration WIPES a synced DilV
        // chain. Catch it here, before the datadir is opened at all.
        //
        // `own` is the directory this binary legitimately uses on the selected
        // network; every other known Dilithion datadir is foreign to it.
        {
            const std::string own = config.testnet ? GetDataDir(true) : GetDataDir();
            const std::vector<std::pair<std::string, std::string>> known = {
                { "DIL mainnet",  GetDataDir() },
                { "DIL testnet",  GetDataDir(true) },
                { "DilV mainnet", GetDataDir(Dilithion::DILV) },
            };
            for (const auto& entry : known) {
                if (entry.second.empty()) continue;
                if (Dilithion::PathsNameSameDir(own, entry.second)) continue;  // our own
                if (!Dilithion::PathsNameSameDir(config.datadir, entry.second)) continue;
                std::cerr
                    << "\n=========================================================="
                    << "\nREFUSING TO START: this is another Dilithion chain's data directory"
                    << "\n=========================================================="
                    << "\n  Requested data directory : " << config.datadir
                    << "\n  That directory belongs to: " << entry.first
                    << "\n  This binary is           : dilithion-node (DIL)"
                    << "\n"
                    << "\n  Starting here would treat that chain as a stale copy of this one."
                    << "\n  It would not be deleted without --allow-chain-migration, but the"
                    << "\n  wrong datadir is reason enough to stop. Point --datadir at this"
                    << "\n  chain's own directory."
                    << "\n"
                    << "\nNOTHING HAS BEEN DELETED."
                    << "\n=========================================================="
                    << std::endl;
                return 1;
            }
        }

        const Dilithion::NetworkDatadirGuard datadir_guard =
            Dilithion::CheckNonMainnetDatadir(
                config.testnet || config.regtest,
                config.regtest ? "--regtest" : "--testnet",
                config.datadir, mainnet_datadirs);
        if (datadir_guard.refuse) {
            std::cerr << datadir_guard.message << std::endl;
            return 1;
        }
    }

    // --reset-chain: wipe chain-derived state and exit. Preserves wallet.dat
    // and mik_registration.dat so miners don't lose keys or re-solve PoW.
    if (config.reset_chain) {
        if (!std::filesystem::exists(config.datadir)) {
            std::cerr << "Data directory does not exist: " << config.datadir << std::endl;
            return 1;
        }
        if (!Dilithion::ConfirmChainReset(config.datadir, config.yes_flag)) {
            return 1;
        }
        // F8: the reset removes whole DIRECTORIES, so a wallet an operator put
        // (or symlinked) inside chainstate/, blocks/, wal/ ... goes with them.
        // The confirmation prompt cannot be informed consent for destroying key
        // material the operator does not know is in there, and key loss is
        // unrecoverable where chain loss is a resync. Refuse; they can move the
        // file out and run this again.
        {
            const auto km = Dilithion::ScanRemovalRootsForKeyMaterial(config.datadir);
            if (!km.safe_to_delete) {
                std::cerr << "\n=== --reset-chain REFUSED: key material inside chain state ==="
                          << std::endl;
                if (!km.scan_error.empty()) {
                    std::cerr << "  Problem : " << km.scan_error << std::endl;
                }
                for (const auto& f : km.findings) {
                    std::cerr << "  FOUND : " << f << std::endl;
                }
                std::cerr << "\nThe reset removes those directories WHOLE, and anything above "
                             "would go\nwith them. NOTHING HAS BEEN DELETED. Move the file(s) "
                             "somewhere outside\nthe chain directories (the data directory "
                             "itself is never touched) and\nrun --reset-chain again."
                          << std::endl;
                return 1;
            }
        }
        auto report = Dilithion::ResetChainState(config.datadir);
        std::cout << "\n=== Reset complete ===" << std::endl;
        std::cout << "Removed:" << std::endl;
        if (report.removed.empty()) std::cout << "  (nothing - chain state already absent)" << std::endl;
        for (const auto& p : report.removed) std::cout << "  - " << p << std::endl;
        std::cout << "\nPreserved:" << std::endl;
        if (report.preserved.empty()) std::cout << "  (none found)" << std::endl;
        for (const auto& p : report.preserved) std::cout << "  + " << p << std::endl;
        if (!report.errors.empty()) {
            std::cerr << "\nErrors:" << std::endl;
            for (const auto& e : report.errors) std::cerr << "  ! " << e << std::endl;
        }
        std::cout << "\nRun the node again (without --reset-chain) to resync." << std::endl;
        return 0;
    }

    // Initialize logging system (Bitcoin Core style)
    if (!CLogger::GetInstance().Initialize(config.datadir)) {
        std::cerr << "Warning: Failed to initialize logging system" << std::endl;
    }
    InstallTimestampedStreams();
    LogPrintf(ALL, INFO, "Dilithion Node starting");
    {
        // Platform/architecture diagnostic. macOS ships an x86_64-only release
        // binary; on Apple Silicon it runs under Rosetta 2. Logging the build
        // arch + translation status makes platform-specific bug reports (e.g.
        // MIK registration failures) diagnosable without a round-trip.
#if defined(__aarch64__) || defined(__arm64__)
        const char* kBuildArch = "arm64";
#elif defined(__x86_64__)
        const char* kBuildArch = "x86_64";
#else
        const char* kBuildArch = "unknown";
#endif
        std::string archMsg = std::string("Build architecture: ") + kBuildArch;
#ifdef __APPLE__
        int translated = 0;
        size_t tsz = sizeof(translated);
        if (sysctlbyname("sysctl.proc_translated", &translated, &tsz, nullptr, 0) == 0
            && translated == 1) {
            archMsg += " (running under Rosetta 2 translation on Apple Silicon)";
        } else {
            archMsg += " (running natively)";
        }
#endif
        LogPrintf(ALL, INFO, "%s", archMsg.c_str());
    }
    LogPrintf(ALL, INFO, "Data directory: %s", config.datadir.c_str());
    LogPrintf(ALL, INFO, "P2P port: %d", config.p2pport);
    LogPrintf(ALL, INFO, "RPC port: %d", config.rpcport);

    std::cout << "Data directory: " << config.datadir << std::endl;
    std::cout << "P2P port: " << config.p2pport << std::endl;
    std::cout << "RPC port: " << config.rpcport << std::endl;
    std::cout << "Difficulty fork: height " << Dilithion::g_chainParams->difficultyForkHeight
              << " (interval " << Dilithion::g_chainParams->difficultyAdjustment
              << " -> " << Dilithion::g_chainParams->difficultyAdjustmentV2
              << ", max change " << Dilithion::g_chainParams->difficultyMaxChange << "x)" << std::endl;

    if (!config.connect_nodes.empty()) {
        std::cout << "Connect to: ";
        for (size_t i = 0; i < config.connect_nodes.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << config.connect_nodes[i];
        }
        std::cout << std::endl;
    }
    if (!config.add_nodes.empty()) {
        std::cout << "Additional nodes: ";
        for (size_t i = 0; i < config.add_nodes.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << config.add_nodes[i];
        }
        std::cout << std::endl;
    }
    std::cout << std::endl;

    // Setup signal handlers
    // CID 1675274 FIX: Check return value of std::signal to ensure handlers are installed
    // std::signal returns the previous handler or SIG_ERR on error
    if (std::signal(SIGINT, SignalHandler) == SIG_ERR) {
        std::cerr << "WARNING: Failed to install SIGINT handler" << std::endl;
        LogPrintf(ALL, WARN, "Failed to install SIGINT handler");
    }
    if (std::signal(SIGTERM, SignalHandler) == SIG_ERR) {
        std::cerr << "WARNING: Failed to install SIGTERM handler" << std::endl;
        LogPrintf(ALL, WARN, "Failed to install SIGTERM handler");
    }
#ifndef _WIN32
    // Ignore SIGPIPE. Without this, a peer socket closing mid-send() terminates
    // the process with exit code 141. Bitcoin Core does the same in init.cpp.
    if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        std::cerr << "WARNING: Failed to install SIGPIPE handler" << std::endl;
        LogPrintf(ALL, WARN, "Failed to install SIGPIPE handler");
    }
#endif
#ifdef _WIN32
    // Windows console close handler — catches X button, logoff, shutdown.
    // Without this, closing the console window kills the process immediately,
    // leaving stale PID files and potentially corrupting LevelDB.
    // Ported from Bitcoin Core init.cpp consoleCtrlHandler: EVERY console control
    // event (C, BREAK, CLOSE, LOGOFF, SHUTDOWN) requests the normal shutdown, then
    // this handler thread parks forever and returns TRUE. It never returns, so the
    // OS never runs its default routine (ExitProcess from the handler thread, which
    // skipped main's shutdown sequence and hung in global destructors for BREAK).
    // main runs the full shutdown and exits; ExitProcess then ends this parked
    // thread. For CLOSE/LOGOFF/SHUTDOWN the OS timeout is the only bound.
    SetConsoleCtrlHandler([](DWORD dwCtrlType) -> BOOL {
        (void)dwCtrlType;
        // No I/O here: a write to a redirected stdout whose reader has stalled can
        // block before the request is made. main reports the signal via LogShutdownSignal().
        SignalHandler(SIGINT);
        // EPOCH-WAIT-EXEMPT: ⚠️ WINDOWS CONSOLE CONTROL HANDLER THREAD (Sleep parks it), at SHUTDOWN -- NOT the main thread and NOT startup. This thread is created by the OS for the handler, parks forever after requesting shutdown (Bitcoin Core consoleCtrlHandler does the same), and is ended by ExitProcess when main finishes. It never checkpoints and publishes no epoch, so it pins nothing. (Round-8 F50: an exemption reason must name the THREAD THAT EXECUTES IT, not the code it is printed next to.)
        Sleep(INFINITE);
        return TRUE;
    }, TRUE);
#endif

    // BUG #88: Windows startup crash diagnostics
    std::cerr.flush();

    // BUG #3 FIX: Create data directory on first run
    // Without this, PID file creation fails on fresh installs
    if (!EnsureDataDirExists(config.datadir)) {
        std::cerr << "ERROR: Failed to create data directory: " << config.datadir << std::endl;
        return 1;
    }

    try {
        // STRESS TEST FIX: Acquire PID file lock and clean up stale locks
        // This must happen before opening databases to handle crashed process locks
        std::cout << "Checking for existing instance..." << std::endl;
        CPidFile pidfile(config.datadir);
        if (!pidfile.TryAcquire()) {
            // Check if the lock is stale (crashed process)
            std::string pidfilePath = config.datadir + "/dilithion.pid";
            if (CPidFile::IsStale(pidfilePath)) {
                // Clean up stale database locks from crashed process
                std::cout << "  Detected crashed process, cleaning up stale locks..." << std::endl;
                CPidFile::RemoveStaleLocks(config.datadir);

                // Retry acquiring PID file
                if (!pidfile.TryAcquire()) {
                    std::cerr << "ERROR: Failed to acquire lock after cleanup" << std::endl;
                    return 1;
                }
            } else {
                std::cerr << "ERROR: Another instance is already running" << std::endl;
                std::cerr << "If you believe this is an error, delete: " << pidfilePath << std::endl;
                return 1;
            }
        }
        std::cout << "  [OK] PID file lock acquired" << std::endl;

        // Store mining config in global state for callbacks to access
        g_node_state.mining_address_override = config.mining_address_override;
        g_node_state.rotate_mining_address = config.rotate_mining_address;
        g_node_state.shared_heat = config.shared_heat;

        // =================================================================
        // BUG #277: Auto-rebuild after UTXO corruption
        // =================================================================
        // Check for auto_rebuild marker (written by IBD coordinator when
        // UTXO corruption is detected). Wipe blocks+chainstate and resync.
        {
            std::string markerPath = config.datadir + "/auto_rebuild";
            std::ifstream marker(markerPath);
            if (marker.is_open()) {
                std::string reason;
                std::getline(marker, reason);
                marker.close();

                std::cout << "\n==========================================================" << std::endl;
                std::cout << "AUTO-REBUILD: UTXO corruption recovery in progress" << std::endl;
                if (!reason.empty()) {
                    std::cout << "Reason: " << reason << std::endl;
                }
                std::cout << "Wiping chain-derived state for clean resync" << std::endl;
                std::cout << "(wallet.dat and mik_registration.dat are preserved)" << std::endl;
                std::cout << "==========================================================" << std::endl;

                // F8: the reset removes whole DIRECTORIES, so anything an operator
                // put inside one dies with it. Key loss is unrecoverable where
                // chain loss is a resync, so refuse rather than trade one for the
                // other. Same pre-flight the chain-relaunch migration runs.
                {
                    const auto km = Dilithion::ScanRemovalRootsForKeyMaterial(config.datadir);
                    if (!km.safe_to_delete) {
                        std::cerr << "\n[AUTO-REBUILD] REFUSED: key material sits inside the "
                                     "chain directories this wipe would remove.\n";
                        if (!km.scan_error.empty()) {
                            std::cerr << "  Problem : " << km.scan_error << "\n";
                        }
                        for (const auto& f : km.findings) {
                            std::cerr << "  FOUND : " << f << "\n";
                        }
                        std::cerr << "\nNOTHING HAS BEEN DELETED. Move those file(s) out of the "
                                     "chain directories\nand restart; the auto_rebuild marker is "
                                     "still in place.\n";
                        LogPrintf(ALL, ERROR,
                                  "Auto-rebuild refused: key material inside chain state");
                        pidfile.Release();
                        return 1;
                    }
                }

                // Shared preserve-list logic -- never touches wallet.dat / peers.dat /
                // mik_registration.dat. The auto_rebuild marker is removed dead last,
                // and only if every other removal succeeded.
                auto report = Dilithion::ResetChainState(config.datadir);
                for (const auto& p : report.removed) {
                    std::cout << "  [OK] Removed: " << p << std::endl;
                }
                for (const auto& p : report.preserved) {
                    std::cout << "  [OK] Preserved: " << p << std::endl;
                }
                if (!report.errors.empty()) {
                    // A PARTIAL wipe is the worst outcome available: startup would
                    // otherwise continue and build a fresh chain on top of whatever
                    // survived. The auto_rebuild marker is deliberately still on disk
                    // (it is removed only when errors are empty), so the next start
                    // retries rather than starting a new chain on the leftovers.
                    std::cerr << "\n[AUTO-REBUILD] FAILED -- chain state is only PARTIALLY "
                                 "removed:\n";
                    for (const auto& e : report.errors) {
                        std::cerr << "    " << e << "\n";
                    }
                    std::cerr << "  Wallet files were not touched.\n"
                                 "  The auto_rebuild marker has been LEFT IN PLACE so the next "
                                 "start\n  retries instead of building a new chain on the "
                                 "leftovers.\n"
                                 "  Stop any other node using this data directory, then "
                                 "restart.\n";
                    LogPrintf(ALL, ERROR,
                              "Auto-rebuild wipe partially failed (%zu error(s)); exiting",
                              report.errors.size());
                    pidfile.Release();
                    return 1;
                }
                std::cout << "  Resyncing from network..." << std::endl;
                std::cout << "==========================================================" << std::endl;
            }
        }

        // Phase 1: Initialize blockchain storage and mempool
        std::cerr.flush();
        LogPrintf(ALL, INFO, "Initializing blockchain storage...");
        std::cout << "Initializing blockchain storage..." << std::endl;
        CBlockchainDB blockchain;
        if (!blockchain.Open(config.datadir + "/blocks")) {
            ErrorMessage error = CErrorFormatter::DatabaseError("open blockchain database", config.datadir + "/blocks");
            std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
            LogPrintf(ALL, ERROR, "%s", CErrorFormatter::FormatForLog(error).c_str());
            pidfile.Release();  // Release PID file on error
            return 1;
        }
        LogPrintf(ALL, INFO, "Blockchain database opened successfully");
        std::cout << "  [OK] Blockchain database opened" << std::endl;

        // =================================================================
        // CHAIN-RELAUNCH MIGRATION (genesis mismatch -> automatic reset)
        // =================================================================
        // A relaunched chain ships a binary with a NEW compiled genesis. Met
        // with a datadir holding the OLD chain, the genesis-init block further
        // down takes its "genesis absent -> write it" branch: it writes the new
        // genesis, activates it as the tip and overwrites the `bestblock`
        // pointer, while every old block, the whole old UTXO set, headers/,
        // dna_registry/, dfmp_identity/, the heat files and the WAL survive
        // untouched and unreferenced. The node then reports height 0 on the new
        // chain while carrying an old-chain UTXO set. Detect that here and wipe
        // chain-derived state properly instead -- but ONLY with the operator's
        // consent (--allow-chain-migration). An operator who merely updates
        // their binary now gets a full report and a clean exit, NOT a silent
        // wipe; this comment used to promise "no manual step", which was the
        // pre-opt-in behaviour and is exactly the expectation the consent gate
        // was added to remove.
        //
        // POSITION IS LOAD-BEARING: this runs while ONLY the blocks LevelDB is
        // open. The reset deletes chainstate/, dfmp_identity/ and wal/, and on
        // Windows a live LevelDB handle inside those directories would make the
        // delete fail and leave the datadir half-wiped. Do not move this below
        // the utxo_set.Open() / InitializeDFMP() / InitializeWAL() calls.
        {
            // DELIBERATELY NOT Genesis::GetGenesisHash() HERE.
            //
            // RandomX is not initialised yet at this point in startup (that
            // happens ~200 lines below, right before the genesis load), and on a
            // legacy chain -- MAINNET -- the genesis hash is a RandomX hash:
            // randomx_hash_fast() throws "RandomX VM not initialized" when the VM
            // is absent (crypto/randomx_hash.cpp). Worse, GetGenesisHash() wraps
            // its compute in std::call_once, and its own comment records that a
            // throw out of that lambda DEADLOCKS later callers under MinGW
            // winpthreads. Priming that memo early would therefore be a
            // node-bricking bug on Windows mainnet.
            //
            // Instead: use the chainparams PIN when there is one (mainnet, DilV),
            // which is the canonical value GetGenesisHash() itself trusts over its
            // own recompute and which needs no VM. Fall back to a direct compute
            // only on VDF-from-genesis chains (testnet, regtest), whose genesis
            // hashes with SHA3-256 and needs no RandomX either. A legacy chain
            // with no pin cannot be judged this early -- so we skip, and skipping
            // never deletes anything.
            uint256 compiledGenesis;
            bool haveCompiledGenesis = false;
            if (Dilithion::g_chainParams != nullptr) {
                if (!Dilithion::g_chainParams->genesisHash.empty()) {
                    compiledGenesis = uint256S(Dilithion::g_chainParams->genesisHash);
                    haveCompiledGenesis = !compiledGenesis.IsNull();
                } else if (Dilithion::g_chainParams->IsVdfFromGenesis()) {
                    try {
                        compiledGenesis = Genesis::CreateGenesisBlockForChain().GetHash();
                        haveCompiledGenesis = !compiledGenesis.IsNull();
                    } catch (const std::exception& e) {
                        std::cerr << "[CHAIN MIGRATION] skipped: genesis compute failed ("
                                  << e.what() << ")" << std::endl;
                    }
                }
            }
            if (!haveCompiledGenesis) {
                // No trustworthy expectation => no business judging the datadir,
                // and certainly no business deleting anything.
                std::cerr << "[CHAIN MIGRATION] skipped: this binary's genesis hash is "
                             "not available this early in startup" << std::endl;
            }

            // The --regtest/--testnet-against-a-mainnet-datadir guard (F5/F6)
            // does NOT live here: it runs much earlier, right after
            // config.datadir is finalised, so that it also covers
            // --reset-chain and the auto_rebuild wipe. Search for
            // CheckNonMainnetDatadir.

            if (haveCompiledGenesis) {
                Dilithion::MigrationOptions migopts;
                migopts.refuse = config.no_chain_migration;
                migopts.backup = config.backup_chain_on_migration;
                migopts.skip_scan = config.skip_chain_migration_check;
                migopts.consent_to_delete = config.allow_chain_migration;

                Dilithion::MigrationOutcome mig = Dilithion::MaybeMigrateForChainRelaunch(
                    blockchain, config.datadir, config.datadir + "/blocks",
                    compiledGenesis, migopts, std::cout, std::cerr);

                switch (mig.action) {
                    case Dilithion::MigrationAction::None:
                        break;  // datadir agrees with this binary (or is fresh)
                    case Dilithion::MigrationAction::Migrated:
                        LogPrintf(ALL, INFO,
                                  "Chain-relaunch migration: reset chain state (stored genesis %s, "
                                  "binary genesis %s); wallet and MIK registration preserved",
                                  mig.scan.stored_genesis.GetHex().c_str(),
                                  mig.scan.expected_genesis.GetHex().c_str());
                        break;
                    case Dilithion::MigrationAction::RefusedByOperator:
                        LogPrintf(ALL, WARN,
                                  "Chain-relaunch migration refused (no --allow-chain-migration consent, or --no-chain-migration set); nothing deleted; exiting");
                        pidfile.Release();
                        return 1;
                    case Dilithion::MigrationAction::Failed:
                        LogPrintf(ALL, ERROR, "Chain-relaunch migration failed: %s",
                                  mig.error.c_str());
                        pidfile.Release();
                        return 1;
                }
            }
        }

        // NOTE: this used to claim blocks are "stored with dual hashes (FastHash +
        // RandomX)". They are not, and have not been: CBlockchainDB::WriteBlock
        // stores each block under exactly ONE "b" key -- "SIMPLIFICATION: Store
        // block under the hash passed to us... We use RandomX hash everywhere,
        // eliminating hash type mismatch issues" (blockchain_storage.cpp). The
        // stale comment is worth naming because a reviewer read it,
        // believed the block store held a second height-0 entry under a FastHash
        // alias, and reported a fleet-wide auto-wipe that does not exist.

        std::cout << "Initializing mempool..." << std::endl;
        CTxMemPool mempool;
        g_mempool.store(&mempool);  // BUG #108 FIX: Set global pointer for TX relay
        std::cout << "  [OK] Mempool initialized" << std::endl;

        // Initialize UTXO set
        std::cout << "Initializing UTXO set..." << std::endl;
        CUTXOSet utxo_set;
        if (!utxo_set.Open(config.datadir + "/chainstate")) {
            ErrorMessage error = CErrorFormatter::DatabaseError("open UTXO database", config.datadir + "/chainstate");
            std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
            LogPrintf(ALL, ERROR, "%s", CErrorFormatter::FormatForLog(error).c_str());
            return 1;
        }
        std::cout << "  [OK] UTXO set opened" << std::endl;
        g_utxo_set.store(&utxo_set);  // BUG #108 FIX: Set global pointer for TX validation

        // v4.4 Block 8: ChainstateIntegrityMonitor lifecycle.
        // Constructed AFTER the startup integrity check passes (below); started
        // via main-loop poll once g_utxo_sync_enabled.load() == true (i.e. IBD
        // has fully exited). Destructor (Stop() + join) runs when this scope
        // exits at end of main().
        std::unique_ptr<Dilithion::ChainstateIntegrityMonitor> integrity_monitor;
        bool integrity_monitor_started = false;

        // Initialize transaction validator
        CTransactionValidator tx_validator;
        g_tx_validator.store(&tx_validator);  // BUG #108 FIX: Set global pointer for TX validation

        // Initialize chain state
        std::cout << "Initializing chain state..." << std::endl;
        g_chainstate.SetDatabase(&blockchain);
        g_chainstate.SetUTXOSet(&utxo_set);
        g_chainstate.SetMemPool(&mempool);  // BUG #109 FIX: Enable mempool cleanup on block connect

        // DFMP: Initialize Fair Mining Protocol subsystem
        std::cout << "Initializing DFMP (Fair Mining Protocol)..." << std::endl;
        if (!DFMP::InitializeDFMP(config.datadir)) {
            std::cerr << "[ERROR] Failed to initialize DFMP subsystem" << std::endl;
            return 1;
        }
        std::cout << "  [OK] DFMP subsystem initialized" << std::endl;

        // Phase 1.5: MIK pubkey cache. Reads through to DFMP::g_identityDb
        // for missing keys; populated by block-connect callbacks for the
        // hot path. Must be constructed after InitializeDFMP returns.
        g_node_context.mik_pubkey_cache =
            std::make_unique<digital_dna::MikPubkeyCache>(DFMP::g_identityDb);

        // P1-4 FIX: Initialize Write-Ahead Log for atomic reorganizations
        if (!g_chainstate.InitializeWAL(config.datadir)) {
            if (g_chainstate.RequiresReindex()) {
                if (config.reindex) {
                    // User requested reindex - delete corrupted data and rebuild
                    std::cout << "\n==========================================================" << std::endl;
                    std::cout << "REINDEX: Incomplete reorg detected, rebuilding chain..." << std::endl;
                    std::cout << "==========================================================" << std::endl;

                    // The reorg WAL record is deleted LAST, below, after the chain
                    // data it describes: a crash in between must leave the record
                    // in place, so the next start refuses again instead of
                    // adopting a half-deleted datadir. (This used to be a
                    // std::remove() of the "wal" DIRECTORY, which fails while the
                    // record is inside it: the record was never deleted, and
                    // -reindex wiped the chain and then refused to start again.)

                    // Delete chainstate and blocks directories.
                    //
                    // ORDER IS LOAD-BEARING, for the same reason it is in
                    // util/chain_reset.cpp: blocks/ holds the only evidence of
                    // WHICH chain this data directory held, and chainstate/ is
                    // state derived from it. Deleting blocks/ first (which this
                    // did) left a window in which a crash produced no blocks and
                    // a surviving old UTXO set -- the silent-corruption shape,
                    // with the evidence already destroyed. Derived state first,
                    // blocks/ last.
                    std::string blocksPath = config.datadir + "/blocks";
                    std::string chainstPath = config.datadir + "/chainstate";

                    std::error_code reidx_ec;
                    std::filesystem::remove_all(chainstPath, reidx_ec);
                    if (reidx_ec) {
                        std::cerr << "[ERROR] REINDEX: could not delete " << chainstPath
                                  << " (" << reidx_ec.message() << "). blocks/ has NOT been "
                                     "touched, so nothing is half-removed. Stop any other node "
                                     "using this data directory and restart." << std::endl;
                        return 1;
                    }
                    std::cout << "  [OK] Deleted chainstate directory" << std::endl;

                    std::filesystem::remove_all(blocksPath, reidx_ec);
                    if (reidx_ec) {
                        std::cerr << "[ERROR] REINDEX: could not delete " << blocksPath
                                  << " (" << reidx_ec.message() << ")." << std::endl;
                        return 1;
                    }
                    std::cout << "  [OK] Deleted blocks directory" << std::endl;

                    if (!CReorgWAL::DiscardRecordFiles(config.datadir)) {
                        std::cerr << "[ERROR] REINDEX: could not delete the reorg WAL record under "
                                  << config.datadir << "/wal. Delete reorg_pending.dat there by hand "
                                     "and restart." << std::endl;
                        return 1;
                    }
                    std::cout << "  [OK] Deleted incomplete reorg WAL" << std::endl;
                    std::cout << "  [OK] Chain data cleared - will sync fresh from network" << std::endl;
                    std::cout << "==========================================================" << std::endl;

                    // Re-initialize databases (they will be recreated)
                    if (!blockchain.Open(blocksPath)) {
                        std::cerr << "[ERROR] Failed to reinitialize blockchain database after reindex" << std::endl;
                        return 1;
                    }

                    if (!utxo_set.Open(chainstPath)) {
                        std::cerr << "[ERROR] Failed to reinitialize UTXO database after reindex" << std::endl;
                        return 1;
                    }

                    // Re-initialize WAL (should succeed now with clean state)
                    if (!g_chainstate.InitializeWAL(config.datadir)) {
                        std::cerr << "[ERROR] Failed to reinitialize WAL after reindex" << std::endl;
                        return 1;
                    }
                } else {
                    std::cerr << "========================================" << std::endl;
                    std::cerr << "CRITICAL: Incomplete reorganization detected!" << std::endl;
                    std::cerr << "The database may be in an inconsistent state." << std::endl;
                    std::cerr << "" << std::endl;
                    std::cerr << "Please restart with --reindex flag:" << std::endl;
                    std::cerr << "  dilithion-node --reindex" << std::endl;
                    std::cerr << "========================================" << std::endl;
                    return 1;
                }
            }
        }
        std::cout << "  [OK] Chain state initialized" << std::endl;

        // Initialize RandomX (required for block hashing)
        std::cout << "Initializing RandomX..." << std::endl;
        const char* rx_key = "Dilithion-RandomX-v1";

        // Auto-detect RAM to choose appropriate RandomX mode
        // LIGHT mode: ~256MB RAM, ~3-10 H/s (works on 2GB nodes)
        // FULL mode: ~2.5GB RAM, ~100 H/s (requires 4GB+ nodes)
        size_t total_ram_mb = 0;

#ifdef _WIN32
        // Windows: Use GlobalMemoryStatusEx()
        MEMORYSTATUSEX memInfo;
        memInfo.dwLength = sizeof(MEMORYSTATUSEX);
        if (GlobalMemoryStatusEx(&memInfo)) {
            total_ram_mb = memInfo.ullTotalPhys / (1024 * 1024);  // Convert bytes to MB
        }
#else
        // Linux: Read /proc/meminfo
        std::ifstream meminfo("/proc/meminfo");
        if (meminfo.is_open()) {
            std::string line;
            while (std::getline(meminfo, line)) {
                if (line.substr(0, 9) == "MemTotal:") {
                    size_t ram_kb = std::stoull(line.substr(9));
                    total_ram_mb = ram_kb / 1024;
                    break;
                }
            }
            meminfo.close();
        }
#endif

        // ========================================================================
        // BUG #55 FIX: Monero-Style Dual-Mode RandomX Architecture
        // ========================================================================
        // Following Monero's proven pattern for instant node startup:
        // - LIGHT mode (256MB): Used for ALL block validation - instant startup
        // - FULL mode (2GB): Used ONLY for mining - async background init
        //
        // This allows nodes to:
        // 1. Start validating blocks immediately (LIGHT mode)
        // 2. Mining starts with LIGHT mode, upgrades to FULL when ready
        // 3. No more 30-60s hang on high-RAM nodes like NYC (3.9GB)
        // ========================================================================
        std::cout << "  Detected RAM: " << total_ram_mb << " MB" << std::endl;

        // Step 1: Always initialize LIGHT mode first for validation (fast, 1-2 seconds)
        std::cout << "  Initializing validation mode (LIGHT)..." << std::endl;
        randomx_init_validation_mode(rx_key, strlen(rx_key));
        // Validation mode is now ready - node can verify blocks immediately

        // Step 2: Check if FULL mode will be available (RAM >= 3GB)
        // NOTE: Actual mining init is deferred until AFTER sync completes (BUG #97 fix)
        bool full_mode_available = (total_ram_mb >= 3072);
        if (config.start_mining && full_mode_available) {
            std::cout << "  Mining mode: FULL (will initialize after sync)" << std::endl;
        } else if (config.start_mining) {
            std::cout << "  Mining mode: LIGHT only (RAM < 3GB)" << std::endl;
        }

        // Step 3: For 8GB+ systems, start FULL mode init NOW for faster IBD verification
        // This makes IBD ~20x faster since FULL mode verifies at ~100 H/s vs ~5 H/s
        if (total_ram_mb >= 8192) {
            // Large pages only if this node actually mines. This branch also fires on
            // relay-only nodes, which would otherwise pin ~2GB of non-swappable memory
            // for an IBD speedup they do not need.
            randomx_set_large_pages_allowed(config.start_mining ? 1 : 0);
            std::cout << "  Starting FULL mode init for faster IBD (8GB+ RAM detected)..." << std::endl;
            randomx_init_mining_mode_async(rx_key, strlen(rx_key));
        }

        // NO WAIT - node continues immediately, can validate blocks right away

        // Load and verify genesis block
load_genesis_block:  // Bug #29: Label for automatic retry after blockchain wipe
        std::cout << "[1/6] Loading genesis block..." << std::flush;
        // Dispatch on the chain's real VDF configuration rather than hard-coding
        // the legacy constructor. Hard-coding CreateGenesisBlock() here made
        // `--testnet` and `--regtest` unbootable: both are VDF-from-genesis
        // chains, so IsGenesisBlock() below expected a VDF (v4) genesis and was
        // handed a legacy (v1) one -> "Genesis block verification failed".
        CBlock genesis = Genesis::CreateGenesisBlockForChain();

        if (!Genesis::IsGenesisBlock(genesis)) {
            ErrorMessage error = CErrorFormatter::ValidationError("genesis block", 
                "Genesis block verification failed. This indicates a critical configuration problem.");
            error.severity = ErrorSeverity::CRITICAL;
            error.recovery_steps = {
                "Verify you are using the correct network (mainnet/testnet)",
                "Check that blockchain data directory is correct",
                "Run `dilithion-node --reset-chain` to wipe chain data while preserving wallet and MIK registration",
                "Report this issue if it persists"
            };
            std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
            LogPrintf(ALL, ERROR, "%s", CErrorFormatter::FormatForLog(error).c_str());
            delete Dilithion::g_chainParams;
            return 1;
        }

        std::cout << "  Network: " << Dilithion::g_chainParams->GetNetworkName() << std::endl;
        std::cout << "  Genesis hash: " << Genesis::GetGenesisHash().GetHex() << std::endl;
        std::cout << "  Genesis time: " << genesis.nTime << std::endl;
        std::cout << " ✓" << std::endl;
        std::cout << "  [OK] Genesis block verified" << std::endl;

        // Initialize blockchain with genesis block if needed.
        // Use the single-source, integrity-validated accessor (Genesis::GetGenesisHash)
        // instead of recomputing genesis.GetHash() here: it self-corrects a transient
        // genesis miscompute to the chainparams-pinned value, so the DB key can never
        // be a wrong genesis (which would strand the node on a private chain peers
        // ban for `invalid_genesis`). See node/genesis.cpp GetGenesisHash().
        uint256 genesisHash = Genesis::GetGenesisHash();

        if (!blockchain.BlockExists(genesisHash)) {
            // ---- GATE: never bootstrap a genesis on top of an existing chain --
            //
            // BlockExists() is `return status.ok()` (blockchain_storage.cpp),
            // which is false for NotFound, Corruption AND IOError alike. So a
            // transient read error on the genesis key -- or a genesis record
            // lost while the rest of the store survived -- lands here on a
            // datadir holding a fully synced chain. Without this gate the
            // branch below then writes a genesis, indexes it at height 0 with
            // a null parent, and calls WriteBestBlock(genesisHash), resetting
            // the tip to height 0 ON TOP OF ~85,000 blocks whose index and
            // UTXO set are still on disk.
            //
            // The chain-migration scan cannot be relied on to have caught
            // this: it correctly returns Match here (the chain IS ours, and
            // must not be reset), and it is skipped entirely when this binary
            // has no usable compiled genesis. The check therefore lives at the
            // point of danger rather than being plumbed to it from a distance.
            //
            // "No genesis record" and "fresh data directory" are different
            // claims. Only the second one licenses writing a genesis.
            {
                uint256 existingBest;
                const bool haveBest =
                    blockchain.ReadBestBlock(existingBest) && !existingBest.IsNull();
                std::vector<uint256> storedBlocks;
                const bool enumerated = blockchain.GetAllBlockHashes(storedBlocks);

                const std::string residue = Dilithion::DatadirChainResidue(config.datadir);
                if (!Dilithion::GenesisBootstrapIsSafe(
                        /*genesis_record_present=*/false, haveBest,
                        enumerated, storedBlocks.size(), residue)) {
                    std::cerr
                        << "\n=========================================================="
                        << "\nREFUSING TO START: genesis block record is missing, but this"
                        << "\ndata directory is NOT empty."
                        << "\n=========================================================="
                        << "\n  Data directory : " << config.datadir
                        << "\n  Expected genesis: " << genesisHash.GetHex()
                        << "\n  Best-block ptr  : "
                        << (haveBest ? existingBest.GetHex() : std::string("(none)"))
                        << "\n  Other chain data: "
                        << (residue.empty() ? std::string("(none)") : residue)
                        << "\n  Blocks in store : "
                        << (enumerated ? std::to_string(storedBlocks.size())
                                       : std::string("could not enumerate"))
                        << "\n"
                        << "\n  Writing a new genesis here would reset this node's tip to"
                        << "\n  height 0 on top of the chain that is still stored, which is"
                        << "\n  silent corruption. That is not being done."
                        << "\n"
                        << "\nNOTHING HAS BEEN DELETED OR WRITTEN."
                        << "\n"
                        << "\n  Most likely this is a read error on the block database"
                        << "\n  rather than genuinely missing data. Check the disk and the"
                        << "\n  filesystem first, and restore from backup if it is failing."
                        << "\n  If you intend to discard the chain here and resync, say so"
                        << "\n  explicitly with --reset-chain (wallet.dat and"
                        << "\n  mik_registration.dat are preserved)."
                        << "\n==========================================================\n";
                    LogPrintf(ALL, ERROR,
                              "Refusing to bootstrap genesis over a non-empty datadir "
                              "(best=%s, blocks=%s)",
                              haveBest ? existingBest.GetHex().c_str() : "none",
                              enumerated ? std::to_string(storedBlocks.size()).c_str()
                                         : "unenumerable");
                    delete Dilithion::g_chainParams;
                    return 1;
                }
            }

            std::cout << "Initializing blockchain with genesis block..." << std::endl;

            // Save genesis block
            if (!blockchain.WriteBlock(genesisHash, genesis)) {
                ErrorMessage error = CErrorFormatter::DatabaseError("write genesis block", 
                    "Failed to write genesis block to database");
                error.severity = ErrorSeverity::CRITICAL;
                std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
                LogPrintf(ALL, ERROR, "%s", CErrorFormatter::FormatForLog(error).c_str());
                delete Dilithion::g_chainParams;
                return 1;
            }
            std::cout << "  [OK] Genesis block saved to database" << std::endl;

            // HIGH-C001 FIX: Use smart pointer for automatic RAII cleanup
            auto pgenesisIndex = std::make_unique<CBlockIndex>(genesis);
            pgenesisIndex->phashBlock = genesisHash;
            pgenesisIndex->nHeight = 0;
            pgenesisIndex->pprev = nullptr;
            pgenesisIndex->pnext = nullptr;
            pgenesisIndex->nChainWork = pgenesisIndex->GetBlockProof();
            pgenesisIndex->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;

            // Save to database
            if (!blockchain.WriteBlockIndex(genesisHash, *pgenesisIndex)) {
                std::cerr << "ERROR: Failed to write genesis block index!" << std::endl;
                // HIGH-C001 FIX: No manual delete needed - smart pointer auto-destructs
                delete Dilithion::g_chainParams;
                return 1;
            }
            std::cout << "  [OK] Genesis block index saved (height 0)" << std::endl;

            // Add to chain state and set as tip (transfer ownership with std::move)
            if (!g_chainstate.AddBlockIndex(genesisHash, std::move(pgenesisIndex))) {
                std::cerr << "ERROR: Failed to add genesis to chain state!" << std::endl;
                // HIGH-C001 FIX: No manual delete - ownership already transferred to map
                delete Dilithion::g_chainParams;
                return 1;
            }

            // HIGH-C001 FIX: After move, retrieve pointer from chain state
            CBlockIndex* pgenesisIndexPtr = g_chainstate.GetBlockIndex(genesisHash);
            if (pgenesisIndexPtr == nullptr) {
                std::cerr << "ERROR: Genesis block index not found after adding!" << std::endl;
                delete Dilithion::g_chainParams;
                return 1;
            }

            bool reorgOccurred = false;
            if (!g_chainstate.ActivateBestChain(pgenesisIndexPtr, genesis, reorgOccurred)) {
                std::cerr << "ERROR: Failed to activate genesis block!" << std::endl;
                delete Dilithion::g_chainParams;
                return 1;
            }

            // Set genesis as best block in database
            if (!blockchain.WriteBestBlock(genesisHash)) {
                std::cerr << "ERROR: Failed to set genesis as best block!" << std::endl;
                delete Dilithion::g_chainParams;
                return 1;
            }
            std::cout << "  [OK] Genesis block set as blockchain tip" << std::endl;
        } else {
            std::cout << "  [OK] Genesis block already in database" << std::endl;

            // Phase 4.2: Handle -reindex flag
            if (config.reindex) {
                LogPrintf(ALL, INFO, "Rebuilding block index from blocks on disk (--reindex)");
                std::cout << "\n==========================================================" << std::endl;
                std::cout << "REINDEX: Rebuilding block index from blocks on disk..." << std::endl;
                std::cout << "==========================================================" << std::endl;
                
                // Clear existing block index (but keep blocks)
                // We'll rebuild the index by reading all blocks
                std::cout << "  Clearing existing block index..." << std::endl;
                
                // Get all block hashes
                std::vector<uint256> all_blocks;
                if (!blockchain.GetAllBlockHashes(all_blocks)) {
                    std::cerr << "ERROR: Failed to enumerate blocks for reindex" << std::endl;
                    delete Dilithion::g_chainParams;
                    return 1;
                }
                
                std::cout << "  Found " << all_blocks.size() << " blocks to reindex" << std::endl;
                
                // Rebuild index
                if (!blockchain.RebuildBlockIndex()) {
                    std::cerr << "ERROR: Failed to rebuild block index" << std::endl;
                    delete Dilithion::g_chainParams;
                    return 1;
                }
                
                std::cout << "  [OK] Block index rebuilt successfully" << std::endl;
                std::cout << "==========================================================" << std::endl;
            }

            // Load existing chain state from database
            std::cout << "[2/6] Loading chain state from database..." << std::flush;

            // Load genesis block index first
            CBlockIndex genesisIndexFromDB;
            if (blockchain.ReadBlockIndex(genesisHash, genesisIndexFromDB)) {
                // HIGH-C001 FIX: Use smart pointer for automatic RAII cleanup
                auto pgenesisIndex = std::make_unique<CBlockIndex>(genesisIndexFromDB);
                // IBD DEADLOCK FIX #10: Set phashBlock to prevent GetBlockHash from computing RandomX
                pgenesisIndex->phashBlock = genesisHash;
                pgenesisIndex->pprev = nullptr;
                g_chainstate.AddBlockIndex(genesisHash, std::move(pgenesisIndex));
                std::cout << " ✓" << std::endl;
                std::cout << "  Loaded genesis block index (height 0)" << std::endl;
            } else {
                std::cerr << "ERROR: Cannot load genesis block index from database!" << std::endl;
                delete Dilithion::g_chainParams;
                return 1;
            }

            // Load current best block
            uint256 hashBestBlock;

            // BUG #5 FIX: If best block not set, initialize it to genesis
            // This handles the case where genesis block exists but best block pointer is missing
            if (!blockchain.ReadBestBlock(hashBestBlock)) {
                // GATE: the sibling of the genesis-bootstrap gate above.
                // ReadBestBlock is false for NotFound, Corruption, IOError AND
                // an empty value alike, so "no tip pointer" can mean "the disk
                // hiccuped" on a datadir holding a synced chain. Answering that
                // with WriteBestBlock(genesisHash) resets the tip to height 0
                // while the whole index and UTXO set stay on disk -- the same
                // corruption the genesis gate prevents, through the other door.
                // The legitimate BUG #5 shape has exactly one block in the
                // store: more than one block with no tip pointer is damage, not
                // a fresh bootstrap, and truncating a chain to genesis is never
                // the right answer to a failed READ.
                //
                // (An earlier version of this comment justified the bound by
                // citing WriteBlockWithIndex's atomic block+bestblock batch.
                // That function has ZERO production callers and its body never
                // populates the values it writes -- it is a stub. The gate
                // direction was right; the reason given for it was not.)
                std::vector<uint256> bbBlocks;
                const bool bbEnumerated = blockchain.GetAllBlockHashes(bbBlocks);
                const std::string bbResidue =
                    Dilithion::DatadirChainResidue(config.datadir);
                if (!Dilithion::BestBlockRepairIsSafe(/*best_pointer_present=*/false,
                                                      bbEnumerated, bbBlocks.size(),
                                                      bbResidue)) {
                    std::cerr
                        << "\n=========================================================="
                        << "\nREFUSING TO START: the best-block pointer could not be read,"
                        << "\nbut this data directory holds a chain."
                        << "\n=========================================================="
                        << "\nData directory : " << config.datadir
                        << "\nBlocks in store : "
                        << (bbEnumerated ? std::to_string(bbBlocks.size())
                                         : std::string("could not enumerate"))
                        << "\n"
                        << "\nSetting the tip to genesis here would declare this chain to"
                        << "\nbe one block long while its index and UTXO set remain on"
                        << "\ndisk. That is not being done."
                        << "\n"
                        << "\nNOTHING HAS BEEN DELETED OR WRITTEN."
                        << "\n"
                        << "\nThis is far more likely to be a read error than genuinely"
                        << "\nmissing data: the pointer is rewritten every time the tip"
                        << "\nadvances, so a chain this size has stored one many times over."
                        << "\nCheck the disk first. If the database really is damaged,"
                        << "\ndiscard the chain here and resync with --reset-chain"
                        << "\n(wallet.dat and mik_registration.dat are preserved)."
                        << "\nNOT --reindex: RebuildBlockIndex enumerates the block keys,"
                        << "\nlogs success and rebuilds nothing, and the reindex branch runs"
                        << "\nbefore this read anyway -- it would loop you back here."
                        << "\n==========================================================\n";
                    LogPrintf(ALL, ERROR,
                              "Refusing to reset the tip to genesis over a %s-block store",
                              bbEnumerated ? std::to_string(bbBlocks.size()).c_str()
                                           : "unenumerable");
                    delete Dilithion::g_chainParams;
                    return 1;
                }
                std::cout << "  Best block not set, initializing to genesis..." << std::endl;
                if (!blockchain.WriteBestBlock(genesisHash)) {
                    std::cerr << "ERROR: Failed to set genesis as best block!" << std::endl;
                    delete Dilithion::g_chainParams;
                    return 1;
                }
                hashBestBlock = genesisHash;
                std::cout << "  [OK] Genesis set as best block" << std::endl;
            }

            if (hashBestBlock == genesisHash) {
                // Only genesis block exists - set it as tip
                CBlockIndex* pgenesisIndexPtr = g_chainstate.GetBlockIndex(genesisHash);
                if (pgenesisIndexPtr == nullptr) {
                    std::cerr << "ERROR: Genesis block index not found in chain state!" << std::endl;
                    delete Dilithion::g_chainParams;
                    return 1;
                }
                g_chainstate.SetTip(pgenesisIndexPtr);
                // v4.3.1: seed candidate set after tip established. Without
                // this, m_setBlockIndexCandidates stays empty after disk load
                // — under env-var=1 path, FindMostWorkChainImpl returns
                // whichever single block was last inserted, never comparing
                // against tip's chainwork. Caused LDN tip-going-backwards /
                // dual-hash deadlock 2026-05-04.
                g_chainstate.RecomputeCandidates();
                std::cout << " ✓" << std::endl;
                std::cout << "  [OK] Loaded chain state: 1 block (height 0)" << std::endl;
            } else if (!(hashBestBlock.IsNull())) {
                std::cout << "  Best block hash: " << hashBestBlock.GetHex().substr(0, 16) << "..." << std::endl;

                // Load best block index and rebuild chain backwards to genesis
                std::vector<uint256> chainHashes;
                uint256 currentHash = hashBestBlock;

                while (!(currentHash == genesisHash)) {
                    chainHashes.push_back(currentHash);

                    CBlockIndex blockIndexFromDB;
                    if (!blockchain.ReadBlockIndex(currentHash, blockIndexFromDB)) {
                        std::cerr << "ERROR: Cannot load block index " << currentHash.GetHex().substr(0, 16) << std::endl;
                        std::cerr << "To recover, run dilithion-node --reset-chain (with the same network and --datadir options you normally start it with, such as --testnet), then start the node again to resync from the network. wallet.dat and mik_registration.dat are not touched." << std::endl;
                        delete Dilithion::g_chainParams;
                        return 1;
                    }

                    // If this block's previous hash is null/zero, it's the genesis block - stop here
                    if (blockIndexFromDB.header.hashPrevBlock.IsNull()) {
                        break;
                    }

                    currentHash = blockIndexFromDB.header.hashPrevBlock;
                }

                // Now load all blocks in forward order (genesis to tip)
                // Genesis already loaded, so start from the chain
                for (auto it = chainHashes.rbegin(); it != chainHashes.rend(); ++it) {
                    const uint256& blockHash = *it;

                    CBlockIndex blockIndexFromDB;
                    if (!blockchain.ReadBlockIndex(blockHash, blockIndexFromDB)) {
                        std::cerr << "ERROR: Cannot load block index " << blockHash.GetHex().substr(0, 16) << std::endl;
                        std::cerr << "To recover, run dilithion-node --reset-chain (with the same network and --datadir options you normally start it with, such as --testnet), then start the node again to resync from the network. wallet.dat and mik_registration.dat are not touched." << std::endl;
                        delete Dilithion::g_chainParams;
                        return 1;
                    }

                    // HIGH-C001 FIX: Use smart pointer for automatic RAII cleanup
                    auto pblockIndex = std::make_unique<CBlockIndex>(blockIndexFromDB);
                    // IBD DEADLOCK FIX #10: Set phashBlock to prevent GetBlockHash from computing RandomX
                    pblockIndex->phashBlock = blockHash;
                    pblockIndex->pprev = g_chainstate.GetBlockIndex(pblockIndex->header.hashPrevBlock);

                    // PNEXT FIX: Set pnext on parent to enable forward chain traversal
                    // This is needed for GETHEADERS to serve headers from genesis
                    if (pblockIndex->pprev != nullptr) {
                        pblockIndex->pprev->pnext = pblockIndex.get();
                    }

                    if (pblockIndex->pprev == nullptr && !(blockHash == genesisHash)) {
                        std::cerr << "ERROR: Cannot find parent block for " << blockHash.GetHex().substr(0, 16) << std::endl;

                        // CHAIN INTEGRITY: Auto-wipe for testnet, manual intervention for mainnet
                        if (config.testnet) {
                            std::cout << "\n==========================================================" << std::endl;
                            std::cout << "TESTNET: Chain corruption detected during startup" << std::endl;
                            std::cout << "TESTNET: Missing parent block - database inconsistent" << std::endl;
                            std::cout << "TESTNET: Attempting automatic recovery..." << std::endl;
                            std::cout << "==========================================================" << std::endl;

                            // Bug #25 FIX: Close ALL databases before wiping to release file locks (Windows)
                            blockchain.Close();
                            utxo_set.Close();  // CRITICAL: Also close UTXO database (chainstate directory)

                            CChainVerifier verifier;
                            if (!verifier.RepairChain(true)) {
                                std::cerr << "ERROR: Failed to repair testnet blockchain data" << std::endl;
                                delete Dilithion::g_chainParams;
                                return 1;
                            }

                            std::cout << "==========================================================" << std::endl;
                            std::cout << "TESTNET: Blockchain data wiped successfully" << std::endl;
                            std::cout << "TESTNET: Reopening databases and continuing..." << std::endl;
                            std::cout << "==========================================================" << std::endl;

                            // Bug #29 Fix: Close and reopen databases instead of exiting
                            // Close existing databases first
                            blockchain.Close();
                            utxo_set.Close();

                            // Reopen blockchain database
                            std::string blocksPath = config.datadir + "/blocks";
                            if (!blockchain.Open(blocksPath)) {
                                std::cerr << "ERROR: Failed to reopen blockchain database after wipe" << std::endl;
                                delete Dilithion::g_chainParams;
                                return 1;
                            }

                            // Clear mempool (P0-5 FIX: use .load() for atomic)
                            auto* mempool = g_mempool.load();
                            if (mempool) mempool->Clear();

                            // Reopen UTXO set database
                            std::string chainstatePath = config.datadir + "/chainstate";
                            if (!utxo_set.Open(chainstatePath)) {
                                std::cerr << "ERROR: Failed to reopen UTXO database after wipe" << std::endl;
                                delete Dilithion::g_chainParams;
                                return 1;
                            }

                            // Reset chain state
                            g_chainstate.Cleanup();
                            g_chainstate.SetTip(nullptr);

                            // Jump back to genesis loading (will trigger IBD after handshake)
                            goto load_genesis_block;
                        } else {
                            std::cerr << "\n==========================================================" << std::endl;
                            std::cerr << "ERROR: Corrupted blockchain database detected" << std::endl;
                            std::cerr << "Missing parent block - database inconsistent" << std::endl;
                            std::cerr << "==========================================================" << std::endl;
                            std::cerr << "\nThis usually indicates:" << std::endl;
                            std::cerr << "  1. Database corruption from unclean shutdown" << std::endl;
                            std::cerr << "  2. Incomplete blockchain download" << std::endl;
                            std::cerr << "  3. Running different code versions" << std::endl;
                            std::cerr << "\nTo recover:" << std::endl;
                            std::cerr << "  Delete blockchain data for full re-sync:" << std::endl;
                            std::cerr << "    ./dilithion-node --reset-chain" << std::endl;
                            std::cerr << "    ./dilithion-node" << std::endl;
                            std::cerr << "  (--reset-chain preserves wallet.dat and mik_registration.dat)" << std::endl;
                            std::cerr << "\nFor more information, see docs/troubleshooting.md\n" << std::endl;

                            delete Dilithion::g_chainParams;
                            return 1;
                        }
                    }

                    // Rebuild chain work
                    pblockIndex->BuildChainWork();

                    // Add to chain state (transfer ownership with std::move)
                    if (!g_chainstate.AddBlockIndex(blockHash, std::move(pblockIndex))) {
                        std::cerr << "ERROR: Failed to add block index to chain state" << std::endl;
                        // HIGH-C001 FIX: No manual delete - ownership transferred
                        delete Dilithion::g_chainParams;
                        return 1;
                    }

                    // HIGH-C001 FIX: After move, retrieve pointer from chain state
                    CBlockIndex* pblockIndexPtr = g_chainstate.GetBlockIndex(blockHash);
                    // Set pnext pointer on parent to maintain chain
                    if (pblockIndexPtr->pprev != nullptr) {
                        pblockIndexPtr->pprev->pnext = pblockIndexPtr;
                    }
                }

                // Set the tip
                CBlockIndex* pindexTip = g_chainstate.GetBlockIndex(hashBestBlock);
                if (pindexTip == nullptr) {
                    std::cerr << "ERROR: Cannot find tip block index after loading!" << std::endl;
                    delete Dilithion::g_chainParams;
                    return 1;
                }

                g_chainstate.SetTip(pindexTip);
                // v4.3.1: seed candidate set after tip established. Without
                // this, m_setBlockIndexCandidates stays empty after disk load
                // — under env-var=1 path, FindMostWorkChainImpl returns
                // whichever single block was last inserted, never comparing
                // against tip's chainwork. Caused LDN tip-going-backwards /
                // dual-hash deadlock 2026-05-04.
                g_chainstate.RecomputeCandidates();
                // Issue #83: g_chain_height.store removed — tx validation now reads g_chainstate.GetHeight() directly.

                // BUG #270 FIX: Ensure all blocks on the active chain have BLOCK_VALID_CHAIN set.
                // Bootstrap imports store blocks with only BLOCK_HAVE_DATA (status=8),
                // missing the BLOCK_VALID_CHAIN flag that IBD orphan resolution depends on.
                // Walk from tip to genesis and fix any blocks missing the flag.
                {
                    CBlockIndex* pwalker = pindexTip;
                    int fixed_count = 0;
                    while (pwalker) {
                        if (!(pwalker->nStatus & CBlockIndex::BLOCK_VALID_CHAIN)) {
                            pwalker->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN;
                            fixed_count++;
                        }
                        pwalker = pwalker->pprev;
                    }
                    if (fixed_count > 0) {
                        std::cout << "  [FIX] Set BLOCK_VALID_CHAIN on " << fixed_count
                                  << " blocks in active chain (bootstrap fix)" << std::endl;
                    }
                }

                // v4.4 Block 5: Startup chainstate-integrity check (rolling window).
                // Replaces the v4.0.19 fixed-depth (100-block) probe. Walks every block
                // in [highest_checkpoint+1 .. tip] via pprev (RT F-1 pattern), verifying
                // each has a present, SHA3-checksummed undo record. Detects both the
                // missing-undo-data mode (incident 2026-04-25) and silent checksum
                // corruption that the v4.0.19 path missed. Window-floor at the highest
                // checkpoint because (a) deeper history is consensus-anchored,
                // (b) operators recover by chain-rebuild and the rebuild restart-time
                // floor IS the checkpoint, so verifying below the checkpoint adds no
                // operational value. O(N) where N = (tipHeight - highestCheckpoint).
                {
                    int highestCheckpoint = -1;
                    if (Dilithion::g_chainParams) {
                        for (const auto& cp : Dilithion::g_chainParams->checkpoints) {
                            if (cp.nHeight > highestCheckpoint) highestCheckpoint = cp.nHeight;
                        }
                    }

                    const int tipHeight = pindexTip->nHeight;
                    if (highestCheckpoint < 0) {
                        std::cout << "  [v4.4] No checkpoints configured — startup integrity check skipped" << std::endl;
                    } else if (tipHeight <= highestCheckpoint) {
                        std::cout << "  [v4.4] Tip at height " << tipHeight
                                  << " not above highest checkpoint " << highestCheckpoint
                                  << " — startup integrity check skipped" << std::endl;
                    } else {
                        const int fromHeight = highestCheckpoint + 1;
                        const int toHeight = tipHeight;
                        std::cout << "  [v4.4] Startup integrity check: verifying undo data "
                                  << "for blocks [" << fromHeight << ".." << toHeight
                                  << "] via pprev walk..." << std::endl;
                        UndoIntegrityFailure failure;
                        if (!utxo_set.VerifyUndoDataInRange(pindexTip, fromHeight, toHeight, failure)) {
                            std::cerr << "\n==========================================================" << std::endl;
                            std::cerr << "[CRITICAL] Startup integrity check FAILED at height "
                                      << failure.height << " hash=" << failure.blockHash.GetHex()
                                      << " cause=" << failure.cause << std::endl;
                            std::cerr << "This node cannot perform reorgs without manual recovery."
                                      << std::endl;
                            std::cerr << "==========================================================" << std::endl;

                            // ⚠️ CON-11 (2026-09-09): this used to write the wipe
                            // marker so the NEXT launch destroyed the datadir. A
                            // failed startup integrity check is a statement about
                            // THIS NODE's stored data — damaged undo records — and
                            // never a verdict on any block, so it is a LOCAL fault
                            // like the other ten.
                            //
                            // Fail-stopping in-process while still wiping on the
                            // next boot would have been cosmetic for exactly the
                            // operator who restarts, which is the whole point of
                            // the class ruling.
                            std::cerr << "[CRITICAL] RECOVERY REQUIRED: this node will NOT start "
                                      << "and has written NOTHING — your chain data is untouched. "
                                      << "Investigate the disk/filesystem first. If you conclude "
                                      << "the local chain data really is damaged, resync "
                                      << "deliberately with -reindex." << std::endl;

                            delete Dilithion::g_chainParams;
                            return 2;  // Distinguishable exit code; node refuses to start
                        }
                        std::cout << "  [OK] Startup integrity check passed: "
                                  << (toHeight - fromHeight + 1)
                                  << " blocks verified clean (pprev walk, O(N))" << std::endl;

                        // v4.4 Block 8: construct the periodic integrity monitor
                        // ONLY when the startup check actually walked (real chain
                        // past first checkpoint). Skipped on regtest (no checkpoints)
                        // and on chains whose tip is at-or-below the highest
                        // checkpoint, per contract scope item 5.
                        // Throws std::runtime_error if a second instance is
                        // constructed in the same process — the unique_ptr scope
                        // guarantees exactly-one for the lifetime of this run.
                        // Start() is deferred until the main-loop poll sees
                        // g_utxo_sync_enabled == true.
                        integrity_monitor = std::make_unique<Dilithion::ChainstateIntegrityMonitor>(
                            g_chainstate, utxo_set, config.datadir, &g_node_state.running);
                    }
                }

                std::cout << "  [OK] Loaded chain state: " << chainHashes.size() + 1 << " blocks (height "
                          << pindexTip->nHeight << ")" << std::endl;
            } else {
                std::cerr << "ERROR: Cannot read best block from database!" << std::endl;
                delete Dilithion::g_chainParams;
                return 1;
            }
        }

        // ========================================================================
        // CHAIN INTEGRITY VALIDATION (Bug #17)
        // Following Bitcoin Core, Ethereum Geth, Monero best practices
        // Prevents "Cannot find parent block" errors during systemd auto-restart
        // ========================================================================
        {
            std::cout << "Validating blockchain integrity..." << std::endl;

            CChainVerifier verifier;
            std::string error;

            // Quick validation on every startup (1-10 seconds)
            // Checks: genesis exists, best block valid, no missing parents
            if (!verifier.VerifyChainIntegrity(CChainVerifier::LEVEL_QUICK, error)) {

                if (config.testnet) {
                    // TESTNET: Auto-wipe corrupted data (following Ethereum Geth pattern)
                    std::cout << "==========================================================" << std::endl;
                    std::cout << "TESTNET: Chain corruption detected" << std::endl;
                    std::cout << "Error: " << error << std::endl;
                    std::cout << "TESTNET: Attempting automatic recovery..." << std::endl;
                    std::cout << "==========================================================" << std::endl;

                    // Bug #25 FIX: Close ALL databases before wiping to release file locks (Windows)
                    blockchain.Close();
                    utxo_set.Close();  // CRITICAL: Also close UTXO database (chainstate directory)

                    if (!verifier.RepairChain(true)) {
                        std::cerr << "ERROR: Failed to repair testnet blockchain data" << std::endl;
                        delete Dilithion::g_chainParams;
                        return 1;
                    }

                    std::cout << "==========================================================" << std::endl;
                    std::cout << "TESTNET: Blockchain data wiped successfully" << std::endl;
                    std::cout << "TESTNET: Please restart the node" << std::endl;
                    std::cout << "TESTNET: Node will rebuild from genesis block" << std::endl;
                    std::cout << "TESTNET: This is normal after code updates" << std::endl;
                    std::cout << "==========================================================" << std::endl;

                    // Exit gracefully - systemd will auto-restart
                    delete Dilithion::g_chainParams;
                    return 0;  // Clean exit for systemd restart

                } else {
                    // MAINNET: Conservative approach (following Bitcoin Core pattern)
                    std::cerr << "\n==========================================================" << std::endl;
                    std::cerr << "ERROR: Corrupted blockchain database detected" << std::endl;
                    std::cerr << "Error: " << error << std::endl;
                    std::cerr << "==========================================================" << std::endl;
                    std::cerr << "\nThis usually indicates:" << std::endl;
                    std::cerr << "  1. Database corruption from unclean shutdown" << std::endl;
                    std::cerr << "  2. Incomplete blockchain download" << std::endl;
                    std::cerr << "  3. Disk corruption" << std::endl;
                    std::cerr << "\nTo recover:" << std::endl;
                    std::cerr << "  Option 1: Reset chain state for full re-sync" << std::endl;
                    std::cerr << "    ./dilithion-node --reset-chain" << std::endl;
                    std::cerr << "    ./dilithion-node" << std::endl;
                    std::cerr << "  (preserves wallet.dat and mik_registration.dat)" << std::endl;
                    std::cerr << "\nFor more information, see docs/troubleshooting.md\n" << std::endl;

                    delete Dilithion::g_chainParams;
                    return 1;
                }
            }

            std::cout << "  [OK] Chain integrity validation passed" << std::endl;
        }

        // Set network magic for P2P protocol
        if (config.testnet) {
            NetProtocol::g_network_magic = NetProtocol::TESTNET_MAGIC;
        } else {
            NetProtocol::g_network_magic = NetProtocol::MAINNET_MAGIC;
        }

        // Phase 2: Initialize P2P networking (prepare for later)
        std::cout << "Initializing P2P components..." << std::endl;

        // Phase 1.2: Initialize NodeContext using explicit Init() (Bitcoin Core pattern)
        std::cout << "Initializing NodeContext..." << std::endl;
        if (!g_node_context.Init(config.datadir, &g_chainstate)) {
            std::cerr << "ERROR: Failed to initialize NodeContext" << std::endl;
            return 1;
        }
        std::cout << "  [OK] NodeContext initialized" << std::endl;

        // g_node_context is a namespace-scope global that OWNS worker threads
        // (CConnman's socket/message/open-connections/headers/blocks threads, the
        // validation queue, the headers manager). NodeContext::Shutdown() is called
        // exactly once, on the normal shutdown path at the bottom of main. Every
        // early `return` after this point therefore left those threads to be torn
        // down at STATIC-destruction time, after main had already returned — the
        // same shape as the RandomX init threads, one level of indirection down.
        //
        // Declared HERE, not at the top of main, and that placement is the point:
        // destruction is reverse of declaration, so this runs AFTER everything
        // declared below it (the RPC/HTTP servers, the maintenance thread) and
        // BEFORE the chain database and UTXO set declared above it — which is
        // exactly the order the threads' references require. A guard at the top of
        // main would shut the network down after its database had been closed.
        //
        // Shutdown() is idempotent (every step is null-guarded and resets its
        // pointer), so the explicit call on the normal path leaves this a no-op.
        //
        // K2-(2): the NORMAL shutdown sequence arms a deadline and names every
        // stage it enters. Early returns and exception unwinds do not run that
        // sequence -- they land here instead, and used to call
        // g_node_context.Shutdown() (and through it CConnman::Stop(), the very
        // call measured hanging past 120s) with no bound and no stage logging.
        // That traded a deterministic abort for a potentially unbounded,
        // invisible hang on exactly the paths an operator is least able to
        // diagnose. Arm the same instrumented bound here.
        //
        // ArmWatchdog() returns false -- so this stays a silent no-op -- when
        // the normal sequence already ran (Disarmed) or is still in flight
        // (Armed). Only a genuine unwind takes ownership.
        struct NodeContextShutdownGuard {
            int timeout_seconds;
            ~NodeContextShutdownGuard() {
                // Lane E fold (E3): a signal whose flag the main loop never saw
                // (the scope ended by an early exit) is logged here, since the
                // handler itself does no I/O. A no-op when the main loop
                // already logged it or no signal arrived.
                LogShutdownSignal();
                const bool owned = Dilithion::ShutdownProgress::ArmWatchdog(timeout_seconds);
                // Lane E fold (E1): on an unwind the first NodeQuiesceGuard's
                // StopProducers() normally owns the watchdog already (it runs
                // BEFORE this guard); name this stage whenever the unwind owns it.
                if (owned || g_node_context.unwind_owns_shutdown.load()) {
                    Dilithion::ShutdownProgress::Stage(
                        "NodeContext::Shutdown (early-return / unwind path)");
                }
                // Frees the CNodes (CConnman::StopNodes) -- AFTER every local
                // declared below this guard is destroyed, including the P2P
                // maintenance thread's joiner, the async broadcaster and the
                // RPC server, all of which hold raw CNode* (lane E, E2).
                g_node_context.Shutdown();
                // No Disarm even when owned: RandomXShutdownGuard destructs
                // after this guard and owns the final Disarm, so the deadline
                // also covers its randomx thread joins on the unwind path.
            }
        } node_context_shutdown_guard{config.shutdown_timeout};

        // v4.6.0 lane E fold (E1, E5, E6): BEFORE the first NodeQuiesceGuard.
        // The first StopProducers() reached on an early return or an exception
        // arms the watchdog with this deadline and names each join as a stage;
        // a producer stop that cannot be confirmed ends the process without
        // teardown instead of freeing under a live thread; and every detach
        // also clears this main's legacy g_node_state / g_async_broadcaster
        // copies. scripts/check_shutdown_order.sh pins this line.
        g_node_context.AdoptNodeMainShutdownPolicy(config.shutdown_timeout, &DetachLegacyNodeState);

        // Phase 2: Initialize async block validation queue for IBD performance
        std::cout << "Initializing async block validation queue..." << std::endl;
        g_node_context.validation_queue = std::make_unique<CBlockValidationQueue>(g_chainstate, blockchain);
        // PR #129 MEDIUM-2: register the queue's pending-block-hash provider so
        // cap eviction pins queued/in-flight blocks AND their ancestors (prevents
        // a cascade from freeing a queued block's parent and stalling fork
        // adoption). Registered BEFORE Start() so the provider is live for the
        // first eviction. The captured raw pointer is valid for the queue's
        // lifetime; on shutdown the queue is reset before g_chainstate is torn
        // down. (If the queue is ever reset earlier, clear the provider first.)
        {
            CBlockValidationQueue* vq = g_node_context.validation_queue.get();
            g_chainstate.RegisterPendingBlockHashProvider(
                [vq]() -> std::set<uint256> { return vq->GetPendingBlockHashes(); });
        }
        if (g_node_context.validation_queue->Start()) {
            std::cout << "  [OK] Async block validation queue started" << std::endl;
        } else {
            std::cerr << "  [WARN] Failed to start validation queue (will use synchronous validation)" << std::endl;
        }

        // Phase 3.2: Initialize batch signature verifier for parallel verification
        std::cout << "Initializing batch signature verifier..." << std::endl;
        InitSignatureVerifier(4);  // 4 worker threads for parallel verification
        std::cout << "  [OK] Batch signature verifier started with 4 workers" << std::endl;

        // IBD HANG FIX #14: Register blockchain_db for block serving
        g_node_context.blockchain_db = &blockchain;

        // Panel 16b8b807 (L1): ONE scope-exit teardown for both indexes. It
        // is declared HERE -- after `blockchain` and `utxo_set`, before the
        // first index is created, in main's try-scope -- so on EVERY exit
        // from this scope (each early `return` below, any added later, or an
        // exception) it stops and releases g_tx_index and g_coin_stats_index
        // BEFORE `utxo_set` and `blockchain` are destroyed (reverse
        // declaration order). The normal teardown still resets both
        // explicitly before blockchain.Close(); the guard is then a no-op.
        // An early exit that deletes Dilithion::g_chainParams calls
        // ReleaseNodeIndexes() BEFORE the delete (the guard would run after
        // it). Position pinned by scripts/check_index_teardown_guard.sh.
        NodeIndexTeardownGuard index_teardown_guard;

        // PR-3: Optional transaction index. Default OFF; --txindex opts in.
        // On a non-empty chain a cold index requires --reindex to acknowledge
        // the multi-hour rebuild (N2). Callbacks register with chain so future
        // connect/disconnect events flow through to the index. Reset() runs
        // BEFORE blockchain.Close() in shutdown (N4).
        if (config.txindex_enabled) {
            g_tx_index = std::make_unique<CTxIndex>();
            std::string txindex_dir = config.datadir + "/indexes/txindex";
            std::error_code _txi_ec;
            std::filesystem::create_directories(txindex_dir, _txi_ec);
            if (_txi_ec) {
                std::cerr << "[txindex] could not create " << txindex_dir
                          << ": " << _txi_ec.message() << std::endl;
                // continue — Init() will fail and emit its own error too; we just want operator-visible cause
            }
            if (!g_tx_index->Init(txindex_dir, &blockchain)) {
                std::cerr << "[txindex] Init failed; aborting." << std::endl;
                return 1;
            }
            int last = g_tx_index->LastIndexedHeight();
            int tip = g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0;
            // Fold r1 (MEDIUM-2): the N2 predicate lives in the class so both
            // binaries share it, and a schema-v1 migration (Init wiped the
            // index "wipe AND rebuild") is exempt: the rebuild is
            // automatic, the node keeps starting, the index resyncs behind.
            if (g_tx_index->WipedThisStart()) {
                // Fold r2 (MEDIUM-3): name the ACTUAL reason; the N2 gate below
                // is exempt because the rebuild is already unavoidable.
                std::cerr << "[txindex] index wiped at startup (" << g_tx_index->StartupWipeReason()
                          << "); rebuilding the index from genesis in the background (chain tip "
                          << tip << ")" << std::endl;
            }
            if (g_tx_index->RequiresReindexAcknowledgement(tip, config.reindex)) {
                std::cerr << "[txindex] -txindex=1 on a non-empty chain requires -reindex "
                          << "to acknowledge a multi-hour rebuild. Aborting." << std::endl;
                ReleaseTxIndexGlobal();   // lane A (A2): never a bare reset
                return 1;
            }
            if (last >= 0 && tip > last) {
                std::cout << "[txindex] resuming from height " << last
                          << " (chain tip " << tip << ", gap=" << (tip - last)
                          << " blocks)" << std::endl;
            }
            // PR-7G R1: live connect/disconnect callbacks are GATED on the
            // index's m_synced latch (and !m_corrupted; not IsSynced(), which
            // is the readers' check -- panel 16b8b807 R11). While the reindex
            // thread is catching up
            // (m_synced=false), incoming chain blocks are NOT written by
            // the callbacks — the sync thread's cs_main-held final
            // re-check catches them. This is the Bitcoin Core BaseIndex
            // pattern; it closes the FA-HI-1 leapfrog vector by separating
            // reindex and live writers temporally rather than relying on
            // the C1 monotonicity guard alone. The callback BODIES live in
            // CTxIndex (BlockConnected / BlockDisconnected) so both node
            // binaries register the same code from ONE site.
            CTxIndex::RegisterChainCallbacks(g_chainstate);
            g_tx_index->StartBackgroundSync();
            std::cout << "  [OK] Transaction index initialized" << std::endl;
        }

        // PR-EF-2: Fee estimator init. Default ON.
        //
        // PR-EF-2 fixup F#9: corrected ordering rationale.
        //
        // We allocate the CBlockPolicyEstimator and call LoadFeeEstimates
        // BEFORE LoadMempool. The reason is NOT "before P2P listens" --
        // P2P-listen happens later regardless. The actual reason is that
        // LoadMempool replays each persisted tx through CTxMemPool::AddTx
        // with bypass_fee_check=true, which the AddTx wiring maps to
        // valid_fee_estimate=false. For that skip to take effect, the
        // estimator must already exist when the replay runs; and for the
        // restored on-disk estimator state to NOT see those replays as
        // duplicate-admit attempts, LoadFeeEstimates must populate
        // m_tracked first. Ordering: alloc -> LoadFeeEstimates ->
        // (later) LoadMempool replay.
        //
        // Shutdown ordering (DumpMempool -> DumpFeeEstimates) is set in
        // the Shutdown body and mirrors Bitcoin Core init.cpp Shutdown.
        //
        // The chainstate BlockConnect callback registered below walks
        // each connected block's transactions and feeds confirmed-tx
        // hashes to processBlock(). It runs from CChainState::ConnectTip
        // BEFORE RemoveConfirmedTxs (BUG #109 path), so the estimator
        // sees the confirms first; the order is irrelevant since
        // processBlock only inspects its own tracked-set, not the mempool.
        std::unique_ptr<policy::fee_estimator::CBlockPolicyEstimator> fee_estimator_owner;
        // v4.6.0 lane E: scope-exit quiesce for the local above (g_fee_estimator; read by mempool callers, the expiration thread and a chain callback).
        NodeQuiesceGuard quiesce_fee_estimator{NodeContext::DETACH_FEE_ESTIMATOR};
        if (config.feeestimates) {
            fee_estimator_owner = std::make_unique<policy::fee_estimator::CBlockPolicyEstimator>();
            g_fee_estimator = fee_estimator_owner.get();

            // Load fee_estimates.dat. Cold-start (file missing / corrupt
            // / version mismatch) is logged but never aborts: the
            // estimator simply starts a fresh accumulation window.
            const auto load_result = policy::fee_persist::LoadFeeEstimates(
                *fee_estimator_owner, std::filesystem::path(config.datadir));
            if (!load_result.success) {
                std::cerr << "[fee_estimator] LoadFeeEstimates hard error: "
                          << load_result.error_message
                          << " -- continuing with fresh estimator" << std::endl;
            } else if (load_result.cold_start) {
                std::cout << "[fee_estimator] LoadFeeEstimates: "
                          << load_result.cold_start_reason
                          << " -- starting fresh" << std::endl;
            } else {
                std::cout << "[fee_estimator] LoadFeeEstimates: restored "
                          << load_result.tracked_tx_count
                          << " tracked txs" << std::endl;
            }

            // Register the chainstate connect callback. Runs once per
            // ConnectTip; deserializes block.vtx, extracts non-coinbase
            // tx hashes, calls processBlock. Coinbase txs are filtered
            // out -- they are minted, not admitted, so they are never in
            // the estimator's tracked set anyway, but skipping them
            // avoids needless map lookups. height comes through as int;
            // we cast to unsigned (height is always >= 0 for connected
            // blocks).
            // PR-EF-2 fixup F#2: IBD gate. processBlock unconditionally
            // decays + ages the histograms, so feeding it every block during
            // IBD blows the accumulation window: after 25 IBD blocks the
            // gate releases on a fully-decayed (effectively empty) state and
            // operators see "no bucket met success_threshold" instead of the
            // accurate "still accumulating". Mirrors the pattern at
            // g_tx_index's callback above (which gates on its m_synced latch).
            // We use the IBD coordinator since it owns the canonical
            // synced-vs-still-catching-up signal for the live chain.
            // During IBD the live mempool admit path is also degenerate
            // (peer relays gated by IBD), so the estimator's tracked-set
            // does not advance either -- skipping processBlock keeps both
            // sides of the equation aligned.
            g_chainstate.RegisterBlockConnectCallback(
                [](const CBlock& b, int h, const uint256& /*hh*/) {
                    if (!g_fee_estimator || h < 0) return;
                    // F#2: skip during IBD. If coordinator missing (very
                    // early init), skip too -- estimator state should not
                    // advance until we've registered the coordinator.
                    if (!g_node_context.ibd_coordinator ||
                        !g_node_context.ibd_coordinator->IsSynced()) {
                        return;
                    }
                    CBlockValidator validator;
                    std::vector<CTransactionRef> txs;
                    std::string err;
                    if (!validator.DeserializeBlockTransactions(b, txs, err)) {
                        std::cerr << "[fee_estimator] block-connect: "
                                  << "DeserializeBlockTransactions failed at "
                                  << "height " << h << ": " << err
                                  << " -- estimator skips this block" << std::endl;
                        return;
                    }
                    std::vector<uint256> confirmed;
                    confirmed.reserve(txs.size());
                    for (const auto& tx : txs) {
                        if (!tx) continue;
                        if (tx->IsCoinBase()) continue;
                        confirmed.push_back(tx->GetHash());
                    }
                    g_fee_estimator->processBlock(static_cast<unsigned int>(h),
                                                  confirmed);
                });
            std::cout << "  [OK] Fee estimator initialized" << std::endl;
        }

        // PR-BA-2: Optional UTXO-set statistics index. Default OFF;
        // --coinstatsindex opts in. Mirrors the txindex lifecycle exactly:
        // -reindex required for cold rebuild on warm chain (N2); live
        // callbacks gated on the m_synced latch (PR-7G R1); reset() runs BEFORE
        // blockchain.Close() and BEFORE chainParams cleanup (R3).
        if (config.coinstatsindex_enabled) {
            g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
            std::string cs_dir = config.datadir + "/indexes/coinstats";
            std::error_code _cs_ec;
            std::filesystem::create_directories(cs_dir, _cs_ec);
            if (_cs_ec) {
                std::cerr << "[coinstatsindex] could not create " << cs_dir
                          << ": " << _cs_ec.message() << std::endl;
            }
            if (!g_coin_stats_index->Init(cs_dir, &blockchain, &utxo_set)) {
                std::cerr << "[coinstatsindex] Init failed; aborting." << std::endl;
                return 1;
            }
            int last_cs = g_coin_stats_index->LastIndexedHeight();
            int tip_cs = g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0;
            if (g_coin_stats_index->WipedThisStart()) {
                std::cerr << "[coinstatsindex] index wiped at startup ("
                          << g_coin_stats_index->StartupWipeReason()
                          << "); rebuilding the index from genesis in the background (chain tip "
                          << tip_cs << ")" << std::endl;
            }
            if (g_coin_stats_index->RequiresReindexAcknowledgement(tip_cs, config.reindex)) {
                std::cerr << "[coinstatsindex] -coinstatsindex=1 on a non-empty "
                          << "chain requires -reindex to acknowledge a multi-hour "
                          << "rebuild. Aborting." << std::endl;
                ReleaseCoinStatsIndexGlobal();   // lane A (A2): never a bare reset
                return 1;
            }
            if (last_cs >= 0 && tip_cs > last_cs) {
                std::cout << "[coinstatsindex] resuming from height " << last_cs
                          << " (chain tip " << tip_cs << ", gap=" << (tip_cs - last_cs)
                          << " blocks)" << std::endl;
            }
            // Live callbacks gated on the m_synced latch (BaseIndex pattern); bodies live
            // in CCoinStatsIndex, registered from ONE site for both binaries.
            CCoinStatsIndex::RegisterChainCallbacks(g_chainstate);
            g_coin_stats_index->StartBackgroundSync();
            std::cout << "  [OK] Coinstatsindex initialized" << std::endl;
        }

        // PR-MP-2: Mempool persistence. Default ON. Restores the saved mempool
        // (mempool.dat) at startup so unconfirmed txs survive node restarts.
        // Runs AFTER chainstate has loaded (we need a current_height) and
        // BEFORE P2P starts listening (so peers can't relay txs while we're
        // mid-load). Failures fall back to cold-start; never aborts the node.
        if (config.persistmempool) {
            // current_height is the height of the NEXT block (Bitcoin Core
            // convention) -- the tx is a candidate for inclusion at this
            // height. Cold-start (tip nHeight=0) maps to load_height=1,
            // which AddTx accepts (it rejects height==0 as a sentinel).
            const unsigned int load_height =
                g_chainstate.GetTip()
                    ? static_cast<unsigned int>(g_chainstate.GetTip()->nHeight) + 1
                    : 1;
            const auto load_result = mempool_persist::LoadMempool(
                mempool, std::filesystem::path(config.datadir), load_height);
            if (!load_result.success) {
                std::cerr << "[mempool] LoadMempool hard error: "
                          << load_result.error_message
                          << " -- continuing with empty mempool" << std::endl;
            }
        }

        // Phase 11 A1: now that blockchain_db is wired, enable fork-staging
        // dispatch on the port chain selector adapter. This routes port-path
        // ProcessNewBlock through ForkManager (validate-before-disconnect)
        // instead of calling ActivateBestChain directly.
        // Post v4.3.4 cut: the port::CPeerManager bypass concern is moot
        // (class deleted, flag retired) — only the legacy block-arrival path
        // reaches ProcessNewBlock now, and it always traverses ForkManager.
        if (!g_node_context.WireForkStaging()) {
            std::cerr << "[startup] WARN: WireForkStaging failed — port path will not stage forks" << std::endl;
        }

        // Keep legacy globals for backward compatibility during migration
        // REMOVED: g_peer_manager assignment - CBlockFetcher now uses dependency injection
        // REMOVED: Legacy global assignments - use NodeContext directly

        // Initialize transaction relay manager (global)
        // P0-5 FIX: Use .store() for atomic pointer
        g_tx_relay_manager.store(new CTxRelayManager());

        // Initialize IBD managers (Bug #12 - Phase 4.1)
        std::cout << "Initializing IBD managers..." << std::endl;
        std::cout << "  [OK] Headers manager initialized" << std::endl;
        std::cout << "  [OK] Orphan manager initialized (max 100 blocks / 100 MB)" << std::endl;
        std::cout << "  [OK] Block fetcher initialized (max 16 blocks in-flight)" << std::endl;

        // Bug #40 fix: Register HeadersManager callback for chain tip updates
        // P2P-14/15: takes the header and hash BY VALUE. The callback used to
        // receive a CBlockIndex* and dereference it here; that pointer is now
        // gone by construction, so this consumer can take cs_headers (inside
        // OnBlockActivated) without inverting against cs_main.
        g_chainstate.RegisterTipUpdateCallback([](const CBlockHeader& header, const uint256& hash) {
            if (g_node_context.headers_manager) {
                // The block index is the record of height and chainwork. Read
                // both by value (cs_main taken and released inside the accessor),
                // then hand them to the manager, which takes cs_headers. The two
                // locks are never held together. No index entry (-1, null) keeps
                // the manager's parent-derived fallback.
                int indexHeight = -1;
                uint256 indexChainWork;
                if (!g_chainstate.GetBlockHeightAndChainWorkByHash(hash, indexHeight, indexChainWork)) {
                    indexHeight = -1;
                    indexChainWork = uint256();
                }
                // Only the final tip of an ActivateBestChain call reaches this callback: back-fill the
                // intermediate blocks of a body-only reorg first (cs_main and cs_headers never nested).
                g_node_context.headers_manager->BackfillActivatedAncestors(g_chainstate, header);
                g_node_context.headers_manager->OnBlockActivated(header, hash, indexHeight, indexChainWork);
            }
            // R4-2 (Core v28.0 UpdatedBlockTip m_recent_rejects.reset()): verdicts
            // taken against the old tip are void. Runs from the drain with
            // cs_main RELEASED; ClearRecentlyRejected takes only the relay's own
            // leaf mutex, so it adds no lock edge.
            if (auto* relay = g_tx_relay_manager.load()) relay->ClearRecentlyRejected();
        });
        std::cout << "  [OK] Chain tip callback registered for HeadersManager" << std::endl;

        // BUG #32 FIX: Register callback for mining template updates on chain tip change
        SetChainTipUpdateCallback([&blockchain](CBlockchainDB& db, int new_height, bool is_reorg) {
            // Only update if mining is enabled and not in IBD. BUG #278's extra
            // "skip during PoW" guard is no longer needed — BuildMiningTemplate
            // now returns nullopt when the CRegistrationManager isn't READY, so
            // concurrent calls during registration PoW are harmless no-ops.
            if (g_node_state.miner && g_node_state.wallet && g_node_state.mining_enabled.load()
                && !IsInitialBlockDownload()) {
                std::cout << "[Mining] " << (is_reorg ? "Reorg" : "New tip")
                          << " detected - updating template immediately..." << std::endl;
                auto templateOpt = BuildMiningTemplate(db, *g_node_state.wallet, false, g_node_state.mining_address_override);
                if (templateOpt) {
                    g_node_state.miner->UpdateTemplate(*templateOpt);
                    std::cout << "[Mining] Template updated to height " << templateOpt->nHeight << std::endl;
                }
            }
        });
        std::cout << "  [OK] Mining template update callback registered" << std::endl;

        // Bug #41 fix: Initialize HeadersManager with existing chain from database
        // This ensures HeadersManager can serve historical headers, not just newly mined ones
        {
            std::cout << "Populating HeadersManager with existing chain..." << std::endl;
            // P2P-16 F2: the chain walk happens INSIDE cs_main and only values
            // come back. This used to call GetTip() -- which releases cs_main
            // before returning -- and then walk pprev on the released pointer,
            // handing raw pointers to BulkLoadHeaders to dereference under
            // cs_headers. Latent here (startup, P2P not yet running) but it is
            // the released-pointer shape, in the blast radius the P2P-16 guard
            // is supposed to describe.
            const std::vector<ActiveChainHeader> chain = g_chainstate.GetActiveChainHeaders();

            if (!chain.empty()) {
                // Bulk-load all headers at once (skips per-block logging and comparisons)
                g_node_context.headers_manager->BulkLoadHeaders(chain);
            } else {
                std::cout << "  [WARN] No chain tip - HeadersManager empty (expected for fresh node)" << std::endl;
            }
        }

        // =========================================================================
        // BUG #252 FIX: Populate heat tracker from existing chain on startup
        // =========================================================================
        // Without this, nodes loading existing chain data have empty heat trackers,
        // while nodes syncing fresh have fully populated heat trackers. This causes
        // DFMP penalty calculation to differ between nodes, leading to consensus
        // failures where one node rejects valid blocks due to wrong penalty calculation.
        //
        // Solution: On startup, scan the last OBSERVATION_WINDOW blocks and
        // populate the heat tracker by calling OnBlockConnected for each block.
        //
        // CRITICAL: All blocks in the window MUST be readable and parseable for
        // deterministic consensus. Missing or corrupt blocks cause divergent penalties.
        // =========================================================================
        if (DFMP::g_heatTracker != nullptr) {
            CBlockIndex* pindexTip = g_chainstate.GetTip();
            if (pindexTip != nullptr && pindexTip->nHeight > 0) {
                // Try loading persisted heat tracker from disk (fast path)
                bool loadedFromFile = false;
                std::string mikHeatPath = config.datadir + "/dfmp_heat.dat";
                std::string payoutHeatPath = config.datadir + "/dfmp_payout_heat.dat";

                if (DFMP::g_heatTracker->LoadFromFile(mikHeatPath, pindexTip->nHeight)) {
                    bool payoutLoaded = !DFMP::g_payoutHeatTracker ||
                        DFMP::g_payoutHeatTracker->LoadFromFile(payoutHeatPath, pindexTip->nHeight);
                    if (payoutLoaded) {
                        loadedFromFile = true;
                        std::cout << "  [OK] Loaded heat tracker from disk ("
                                  << DFMP::g_heatTracker->GetWindowSize() << " entries, tip="
                                  << pindexTip->nHeight << ")" << std::endl;
                    } else {
                        // MIK loaded but payout failed - clear both and rebuild
                        DFMP::g_heatTracker->Clear();
                        std::cout << "  [INFO] Payout heat tracker file stale/missing, rebuilding both from chain" << std::endl;
                    }
                }

                if (!loadedFromFile) {
                std::cout << "Populating heat tracker from existing chain..." << std::endl;

                // CURSOR FIX #2: Use canonical constant instead of hardcoded value
                const int windowSize = DFMP::OBSERVATION_WINDOW;
                std::vector<CBlockIndex*> recentBlocks;
                CBlockIndex* pindex = pindexTip;
                int startHeight = std::max(1, pindexTip->nHeight - windowSize + 1);

                // Walk back to start height
                while (pindex != nullptr && pindex->nHeight >= startHeight) {
                    recentBlocks.push_back(pindex);
                    pindex = pindex->pprev;
                }

                // CURSOR FIX #3: Clear heat tracker before population to avoid accumulation
                // This ensures deterministic state even if startup flow changes
                DFMP::g_heatTracker->Clear();

                // DFMP v3.0: Clear payout heat tracker alongside MIK heat tracker
                if (DFMP::g_payoutHeatTracker) {
                    DFMP::g_payoutHeatTracker->Clear();
                }

                // Process from oldest to newest to maintain proper window ordering
                int populated = 0;
                int readFailed = 0;
                int parseFailed = 0;
                int dfmpActivationHeight = Dilithion::g_chainParams ?
                    Dilithion::g_chainParams->dfmpActivationHeight : 0;

                for (auto it = recentBlocks.rbegin(); it != recentBlocks.rend(); ++it) {
                    CBlockIndex* blockIndex = *it;

                    // Only process blocks after DFMP activation
                    if (blockIndex->nHeight < dfmpActivationHeight) {
                        continue;
                    }

                    // Read block data to extract miner identity
                    CBlock block;
                    if (!blockchain.ReadBlock(blockIndex->GetBlockHash(), block) || block.vtx.empty()) {
                        // CURSOR FIX #1: Log when ReadBlock fails - this causes divergent heat!
                        std::cerr << "[DFMP] WARNING: Cannot read block " << blockIndex->nHeight
                                  << " for heat tracker - consensus may diverge!" << std::endl;
                        readFailed++;
                        continue;
                    }

                    CBlockValidator validator;
                    std::vector<CTransactionRef> transactions;
                    std::string error;

                    if (!validator.DeserializeBlockTransactions(block, transactions, error) ||
                        transactions.empty() || transactions[0]->vin.empty()) {
                        // CURSOR FIX #4: Log when deserialization fails
                        std::cerr << "[DFMP] WARNING: Cannot deserialize block " << blockIndex->nHeight
                                  << " for heat tracker: " << error << std::endl;
                        parseFailed++;
                        continue;
                    }

                    DFMP::CMIKScriptData mikData;
                    if (!DFMP::ParseMIKFromScriptSig(transactions[0]->vin[0].scriptSig, mikData) ||
                        mikData.identity.IsNull()) {
                        // CURSOR FIX #4: Log when MIK parsing fails
                        std::cerr << "[DFMP] WARNING: Cannot parse MIK from block " << blockIndex->nHeight
                                  << " for heat tracker" << std::endl;
                        parseFailed++;
                        continue;
                    }

                    DFMP::g_heatTracker->OnBlockConnected(blockIndex->nHeight, mikData.identity);

                    // DFMP v3.0: Rebuild payout heat tracker
                    if (DFMP::g_payoutHeatTracker && !transactions[0]->vout.empty()) {
                        DFMP::Identity payoutId = DFMP::DeriveIdentityFromScript(
                            transactions[0]->vout[0].scriptPubKey);
                        DFMP::g_payoutHeatTracker->OnBlockConnected(blockIndex->nHeight, payoutId);
                    }

                    // DFMP v3.0: Rebuild last-mined heights for dormancy
                    if (DFMP::g_identityDb) {
                        DFMP::g_identityDb->SetLastMined(mikData.identity, blockIndex->nHeight);
                    }

                    populated++;
                }

                // Report results with failure counts for debugging
                std::cout << "  [OK] Populated heat tracker with " << populated
                          << " block(s) from height " << startHeight
                          << " to " << pindexTip->nHeight;
                if (readFailed > 0 || parseFailed > 0) {
                    std::cout << " (WARNING: " << readFailed << " read failures, "
                              << parseFailed << " parse failures)";
                }
                std::cout << std::endl;

                // FATAL: If any blocks failed to read, heat tracker is incomplete.
                // Nodes with incomplete heat trackers compute different DFMP multipliers,
                // causing chain splits. This is NOT recoverable without fixing the block DB.
                if (readFailed > 0) {
                    std::cerr << "[DFMP] FATAL: " << readFailed << " block(s) could not be read from database!" << std::endl;
                    std::cerr << "[DFMP] Heat tracker is INCOMPLETE - node CANNOT achieve consensus." << std::endl;
                    std::cerr << "[DFMP] This usually means block database corruption (e.g., from a crash)." << std::endl;
                    std::cerr << "[DFMP] To fix: restart with -reindex to rebuild the block database," << std::endl;
                    std::cerr << "[DFMP]   or delete blocks/ and chainstate/ directories and resync." << std::endl;
                    return 1;
                }
                } // end if (!loadedFromFile)
            } else {
                std::cout << "  [INFO] No existing chain - heat tracker will populate during sync" << std::endl;
            }
        }

        // =========================================================================
        // BUG #263 FIX: Rebuild identity DB from full chain when empty (bootstrap fix)
        // =========================================================================
        // When a node starts from a bootstrap snapshot, the dfmp_identity/ database
        // may be missing or empty. Without MIK pubkeys, blocks above dfmpAssumeValidHeight
        // fail validation because the miner's pubkey can't be found.
        // Fix: Scan ALL blocks from dfmpActivationHeight to tip and store all MIK
        // registrations (firstSeen + pubkey) in the identity database.
        if (DFMP::g_identityDb != nullptr) {
            CBlockIndex* pindexTip = g_chainstate.GetTip();
            if (pindexTip != nullptr && pindexTip->nHeight > 0) {
                size_t identityCount = DFMP::g_identityDb->GetIdentityCount();
                if (identityCount == 0) {
                    std::cout << "Rebuilding identity database from chain (bootstrap detected)..." << std::endl;

                    int dfmpActivation = Dilithion::g_chainParams ?
                        Dilithion::g_chainParams->dfmpActivationHeight : 0;
                    int tipHeight = pindexTip->nHeight;

                    // Walk the active chain from tip backward to collect all blocks
                    std::vector<CBlockIndex*> chainBlocks;
                    CBlockIndex* pindex = pindexTip;
                    while (pindex != nullptr && pindex->nHeight >= dfmpActivation) {
                        chainBlocks.push_back(pindex);
                        pindex = pindex->pprev;
                    }

                    int registered = 0;
                    int skipped = 0;

                    // Process from oldest to newest
                    for (auto it = chainBlocks.rbegin(); it != chainBlocks.rend(); ++it) {
                        CBlockIndex* blockIndex = *it;

                        CBlock block;
                        if (!blockchain.ReadBlock(blockIndex->GetBlockHash(), block) || block.vtx.empty()) {
                            skipped++;
                            continue;
                        }

                        CBlockValidator validator;
                        std::vector<CTransactionRef> transactions;
                        std::string error;
                        if (!validator.DeserializeBlockTransactions(block, transactions, error) ||
                            transactions.empty() || transactions[0]->vin.empty()) {
                            skipped++;
                            continue;
                        }

                        DFMP::CMIKScriptData mikData;
                        if (!DFMP::ParseMIKFromScriptSig(transactions[0]->vin[0].scriptSig, mikData) ||
                            mikData.identity.IsNull()) {
                            skipped++;
                            continue;
                        }

                        // Store first-seen height
                        if (!DFMP::g_identityDb->Exists(mikData.identity)) {
                            DFMP::g_identityDb->SetFirstSeen(mikData.identity, blockIndex->nHeight);
                        }

                        // Store MIK public key on registration
                        if (mikData.isRegistration && !DFMP::g_identityDb->HasMIKPubKey(mikData.identity)) {
                            DFMP::g_identityDb->SetMIKPubKey(mikData.identity, mikData.pubkey);
                            registered++;
                        }
                    }

                    std::cout << "  [OK] Rebuilt identity database: " << registered
                              << " MIK pubkey(s) registered from " << chainBlocks.size()
                              << " block(s) (height " << dfmpActivation << " to " << tipHeight << ")"
                              << std::endl;
                    if (skipped > 0) {
                        std::cerr << "  [WARN] " << skipped
                                  << " block(s) could not be parsed during identity rebuild" << std::endl;
                    }
                } else {
                    std::cout << "  [OK] Identity database has " << identityCount
                              << " known identities" << std::endl;
                }
            }
        }

        // Create message processor and connection manager (local, using NodeContext peer manager)
        CNetMessageProcessor message_processor(*g_node_context.peer_manager);
        
        // Phase 5: Replace CConnectionManager with CConnman (event-driven networking)
        auto connman = std::make_unique<CConnman>();
        CConnmanOptions connman_opts;
        connman_opts.fListen = true;
        connman_opts.nListenPort = config.p2pport;
        connman_opts.nMaxOutbound = 8;
        connman_opts.nMaxInbound = 117;
        connman_opts.nMaxTotal = 125;
        connman_opts.upnp_enabled = config.upnp_enabled;  // UPnP automatic port mapping
        connman_opts.nMaxInboundPerIP = config.max_connections_per_ip;  // Per-IP limit (default 2)

        // Apply --maxconnections override if specified
        if (config.max_connections > 0) {
            connman_opts.nMaxTotal = config.max_connections;
            // Adjust inbound/outbound proportionally
            if (config.max_connections <= 8) {
                connman_opts.nMaxOutbound = config.max_connections;
                connman_opts.nMaxInbound = 0;  // No inbound if very limited
                connman_opts.fListen = false;  // Disable listen socket entirely for single-peer mode
            } else {
                connman_opts.nMaxOutbound = std::min(8, config.max_connections / 2);
                connman_opts.nMaxInbound = config.max_connections - connman_opts.nMaxOutbound;
            }
            std::cout << "  [INFO] Max connections limited to " << config.max_connections
                      << " (outbound=" << connman_opts.nMaxOutbound
                      << ", inbound=" << connman_opts.nMaxInbound
                      << ", listen=" << (connman_opts.fListen ? "yes" : "no") << ")" << std::endl;
        }

        // BUG #138 FIX: Set g_node_context pointers BEFORE starting threads
        // This allows handlers to access connman immediately when messages arrive
        // Start() is called AFTER handlers are registered (see below after SetHeadersHandler)

        // Set global pointers for transaction announcement (NW-005)
        // P0-5 FIX: Use .store() for atomic pointers
        g_message_processor.store(&message_processor);

        // Phase 1.2: Store in NodeContext (Bitcoin Core pattern)
        g_node_context.connman = std::move(connman);
        g_node_context.message_processor = &message_processor;
        // v4.6.0 lane E: scope-exit quiesce for the local above (net threads and RPC relay read it through g_node_context and g_message_processor).
        NodeQuiesceGuard quiesce_message_processor{NodeContext::DETACH_MESSAGE_PROCESSOR};

        // Phase 5: Create and start async broadcaster for non-blocking message broadcasting
        // Now uses CConnman instead of CConnectionManager
        CAsyncBroadcaster async_broadcaster(g_node_context.connman.get());
        g_async_broadcaster = &async_broadcaster;  // Legacy global
        g_node_context.async_broadcaster = &async_broadcaster;
        // v4.6.0 lane E: scope-exit quiesce for the local above (the VDF block-found callback reads it; StopProducers() stops it through this pointer).
        NodeQuiesceGuard quiesce_async_broadcaster{NodeContext::DETACH_ASYNC_BROADCASTER};

        // Phase 1.2: Store node state flags in NodeContext
        // Note: atomic values must use .load() when copying
        g_node_context.running.store(g_node_state.running.load());
        g_node_context.mining_enabled.store(g_node_state.mining_enabled.load());

        // Phase 5: Start async broadcaster
        if (!async_broadcaster.Start()) {
            std::cerr << "Failed to start async broadcaster" << std::endl;
            return 1;
        }

        // Phase 5: Create feeler connection manager (Bitcoin Core-style eclipse attack protection)
        // Now uses CConnman instead of CConnectionManager
        CFeelerManager feeler_manager(*g_node_context.peer_manager, g_node_context.connman.get(), &message_processor);

        // REMOVED: CMessageProcessorQueue - CConnman::ThreadMessageHandler handles messages directly
        // The async queue was created but never received messages (only deprecated CConnectionManager used it)
        std::cout << "  [OK] Message processing via CConnman::ThreadMessageHandler" << std::endl;

        // Create and start HTTP API server for dashboard
        // Use port 18334 for testnet, 8334 for mainnet (Bitcoin convention)
        int api_port = config.testnet ? 18334 : 8334;
        // CVE-2026-RPC-CORS: gate all-interfaces bind on --public-api
        CHttpServer http_server(api_port, config.public_api);
        g_node_state.http_server = &http_server;
        g_node_context.http_server = &http_server;  // lane E: StopProducers() stops it
        // v4.6.0 lane E: scope-exit quiesce for the local above (StopProducers() stops the HTTP server through this pointer).
        NodeQuiesceGuard quiesce_http_server{NodeContext::DETACH_HTTP_SERVER};

        // STRESS TEST FIX: Create cached stats for lock-free API responses
        // Stats are updated every 1 second by background thread, never blocking API
        CCachedChainStats cached_stats;
        // v4.6.0 lane E: scope-exit quiesce for the local above (the HTTP stats handler captures it by reference; the HTTP workers must stop first).
        NodeQuiesceGuard quiesce_cached_stats{NodeContext::DETACH_NONE};
        cached_stats.Start([]() -> CCachedChainStats::UpdateData {
            CCachedChainStats::UpdateData data;

            // Get current stats from chain state
            CBlockIndex* tip = g_chainstate.GetTip();
            data.block_height = tip ? tip->nHeight : 0;
            data.difficulty = tip ? tip->nBits : 0;
            data.last_block_time = tip ? static_cast<int64_t>(tip->nTime) : 0;

            // Compute actual average block time from last 20 blocks
            // This gives a realistic hashrate instead of assuming 240s target
            if (tip && tip->nHeight >= 20) {
                CBlockIndex* older = tip;
                for (int i = 0; i < 20 && older->pprev; i++) {
                    older = older->pprev;
                }
                int64_t time_span = static_cast<int64_t>(tip->nTime) - static_cast<int64_t>(older->nTime);
                int block_span = tip->nHeight - older->nHeight;
                if (block_span > 0 && time_span > 0) {
                    data.actual_block_time = static_cast<double>(time_span) / block_span;
                }
            }

            // Get headers height
            if (g_node_context.headers_manager) {
                data.headers_height = g_node_context.headers_manager->GetBestHeight();
            }

            // Get peer count
            if (g_node_context.peer_manager) {
                data.peer_count = static_cast<int>(g_node_context.peer_manager->GetConnectedPeers().size());
            }

            // Check if syncing
            data.is_syncing = (data.headers_height > data.block_height + 10);

            return data;
        });

        // Set stats handler that returns cached statistics as JSON (never blocks)
        std::string network_name = config.testnet ? "testnet" : "mainnet";
        http_server.SetStatsHandler([&cached_stats, network_name]() -> std::string {
            return cached_stats.ToJSON(network_name);
        });

        // Set network name for Prometheus metrics labeling
        g_metrics.SetNetworkName(network_name);

        // Set metrics handler for Prometheus scraping
        http_server.SetMetricsHandler([&mempool]() -> std::string {
            // Update current metrics from live state
            CBlockIndex* tip = g_chainstate.GetTip();
            g_metrics.block_height = tip ? tip->nHeight : 0;
            g_metrics.last_block_time = tip ? static_cast<int64_t>(tip->nTime) : 0;

            if (g_node_context.headers_manager) {
                g_metrics.headers_height = g_node_context.headers_manager->GetBestHeight();
            }

            if (g_node_context.peer_manager) {
                auto peers = g_node_context.peer_manager->GetConnectedPeers();
                g_metrics.peer_count = peers.size();
                // TODO: Track inbound/outbound separately when CConnman tracks this
                g_metrics.inbound_peers = 0;
                g_metrics.outbound_peers = peers.size();
            }

            // Update mempool metrics
            g_metrics.mempool_size = mempool.Size();

            // Sync bandwidth metrics from g_network_stats
            g_metrics.bytes_received_total.store(g_network_stats.bytes_recv);
            g_metrics.bytes_sent_total.store(g_network_stats.bytes_sent);

            // Return Prometheus-format metrics
            return g_metrics.ToPrometheus();
        });

        // Set up REST API handler for light wallet support (/api/v1/*)
        // This allows light wallets to query balance, UTXOs, and broadcast transactions
        static CRestAPI rest_api;
        rest_api.RegisterMempool(&mempool);
        rest_api.RegisterBlockchain(&blockchain);
        rest_api.RegisterUTXOSet(&utxo_set);
        rest_api.RegisterChainState(&g_chainstate);
        rest_api.SetTestnet(config.testnet);
        // LP-12: wire a per-IP rate limiter onto the standalone HTTP server's
        // REST instance. Previously this was left null ("optional"), so the
        // public REST broadcast endpoint (ENDPOINT_BROADCAST) returned "allow"
        // for every request on a --public-api node. The CHttpServer now plumbs
        // the real peer IP (see http_server.cpp), so this limiter keys per-IP.
        static CRateLimiter http_rest_rate_limiter;
        rest_api.RegisterRateLimiter(&http_rest_rate_limiter);
        // LP-12 (M-01): also hand the limiter to the HTTP server so it runs the
        // periodic CleanupOldRecords() maintenance (mirrors the RPC server's
        // cleanup thread). Without this the per-IP record map grows unbounded as
        // source IPs rotate (slow memory-DoS) on a --public-api node.
        http_server.SetRateLimiter(&http_rest_rate_limiter);

        // LP-12 (H-01): configure the anti-DNS-rebinding Host allowlist on the
        // HTTP server's REST surface, reusing the SAME source as the RPC server
        // (config.rpc_allow_hosts / --rpcallowhost; loopback always allowed).
        // Must run before Start() so worker threads see a ready, fail-closed gate.
        http_server.ConfigureHostAllowlist(config.rpc_allow_hosts);

        http_server.SetRestApiHandler([](const std::string& method,
                                         const std::string& path,
                                         const std::string& body,
                                         const std::string& clientIP) -> std::string {
            return rest_api.HandleRequest(method, path, body, clientIP);
        });
        std::cout << "[HttpServer] REST API enabled for light wallet support" << std::endl;

        // BUG #140 FIX: Make HTTP server failure non-fatal
        // The stats endpoint is optional - core P2P functionality should continue
        bool http_started = http_server.Start();
        if (!http_started) {
            std::cerr << "[HttpServer] WARNING: Failed to start HTTP API server on port " << api_port << std::endl;
            std::cerr << "[HttpServer] Stats endpoint will be unavailable, but P2P will continue" << std::endl;
        } else {
            std::cout << "[HttpServer] API server started on port " << api_port << std::endl;
            std::cout << "[HttpServer] Dashboard endpoint: http://localhost:" << api_port << "/api/stats" << std::endl;
            std::cout << "[HttpServer] Prometheus metrics: http://localhost:" << api_port << "/metrics" << std::endl;
        }

        // Verify global pointers are properly initialized (audit recommendation)
        assert(g_node_context.connman != nullptr && "connman must be initialized");
        assert(g_node_context.message_processor != nullptr && "message_processor must be initialized");
        assert(g_node_context.peer_manager != nullptr && "peer_manager must be initialized");
        assert(g_tx_relay_manager != nullptr && "g_tx_relay_manager must be initialized");

        // Register version handler to automatically respond with version + verack
        // Bitcoin handshake: A->B: VERSION, B->A: VERSION + VERACK, A->B: VERACK
        message_processor.SetVersionHandler([](int peer_id, const NetProtocol::CVersionMessage& msg) {
            // BUG #62 FIX: Store peer's starting height for later header sync decision
            if (g_node_context.headers_manager) {
                g_node_context.headers_manager->SetPeerStartHeight(peer_id, msg.start_height);
            }

            // PEER DISCOVERY FIX: Learn our external IP from what peer sees us as
            // The peer's addr_recv field contains THEIR view of OUR address
            // This helps us learn our public IP for advertising to other peers
            if (g_node_context.connman) {
                std::string peerSeesUsAs = msg.addr_recv.ToStringIP();
                if (!peerSeesUsAs.empty() && peerSeesUsAs != "0.0.0.0") {
                    g_node_context.connman->RecordExternalIP(peerSeesUsAs, peer_id);
                }
            }

            // BUG #129 FIX: Only send VERSION for inbound connections (state < VERSION_SENT)
            // For outbound connections, we already sent VERSION in ConnectAndHandshake()
            // Sending VERSION again causes an infinite VERSION ping-pong loop
            auto peer = g_node_context.peer_manager->GetPeer(peer_id);

            if (peer && peer->state < CPeer::STATE_VERSION_SENT) {
                // Create and send version message for inbound peer
                // PEER DISCOVERY FIX: Use learned external IP instead of 0.0.0.0
                NetProtocol::CAddress local_addr;
                local_addr.services = NetProtocol::NODE_NETWORK;
                if (g_node_context.connman) {
                    std::string externalIP = g_node_context.connman->GetExternalIP();
                    if (!externalIP.empty()) {
                        local_addr.SetFromString(externalIP);
                        local_addr.port = 8444;  // Mainnet P2P port
                    } else {
                        local_addr.SetIPv4(0);
                        local_addr.port = 0;
                    }
                } else {
                    local_addr.SetIPv4(0);
                    local_addr.port = 0;
                }
                CNetMessage version_msg = g_node_context.message_processor->CreateVersionMessage(peer->addr, local_addr);
                if (g_node_context.connman) {
                    g_node_context.connman->PushMessage(peer_id, version_msg);
                    peer->state = CPeer::STATE_VERSION_SENT;
                    // BUG #148 FIX: Also update CNode::state to prevent state drift
                    // This ensures both CPeer and CNode states stay synchronized
                    if (g_node_context.peer_manager) {
                        auto node = g_node_context.peer_manager->GetNode(peer_id);
                        if (node && node->state.load() < CNode::STATE_VERSION_SENT) {
                            node->state.store(CNode::STATE_VERSION_SENT);
                        }
                    }
                }
            }

            // Always send VERACK to acknowledge their VERSION
            if (g_node_context.connman && g_node_context.message_processor) {
                CNetMessage verack_msg = g_node_context.message_processor->CreateVerackMessage();
                g_node_context.connman->PushMessage(peer_id, verack_msg);
            }
        });

        // Register verack handler to trigger IBD when handshake completes
        message_processor.SetVerackHandler([](int peer_id) {
            LogPrintf(NET, INFO, "Handshake complete with peer %d\n", peer_id);

            // BUG #36 FIX: Register peer with BlockFetcher so it can download blocks
            if (g_node_context.block_fetcher) {
                g_node_context.block_fetcher->OnPeerConnected(peer_id);
            }
            // v4.3.4 cut Block 5 (errata E2): verack-path dynamic_cast +
            // OnPeerConnected dispatch to port::CPeerManager removed. Block 4
            // already deleted the port-side per-peer state that this hook
            // initialized. Block 7 retires the class entirely.

            // Phase C FIX: Notify CPeerManager of handshake completion
            // This is CRITICAL for IsPeerSuitableForDownload() to return true
            if (g_node_context.peer_manager && g_node_context.headers_manager) {
                int peerHeight = g_node_context.headers_manager->GetPeerStartHeight(peer_id);
                g_node_context.peer_manager->OnPeerHandshakeComplete(peer_id, peerHeight, false);
            }

            // Request addresses from peer (Bitcoin Core pattern for peer discovery)
            if (g_node_context.connman && g_node_context.message_processor) {
                CNetMessage getaddr_msg = g_node_context.message_processor->CreateGetAddrMessage();
                g_node_context.connman->PushMessage(peer_id, getaddr_msg);
            }

            // Phase 5: Mark peer's address as "good" on successful handshake
            // This moves the address from "new" to "tried" table in AddrMan
            // CRITICAL: Only for OUTBOUND connections! Inbound peers have ephemeral
            // source ports (e.g., 46420) not their listening port (18444).
            // Bitcoin Core never adds inbound addresses to AddrMan for this reason.
            if (g_node_context.peer_manager) {
                auto peer = g_node_context.peer_manager->GetPeer(peer_id);
                auto node = g_node_context.peer_manager->GetNode(peer_id);
                if (peer && node && !node->fInbound && peer->addr.IsRoutable()) {
                    g_node_context.peer_manager->MarkAddressGood(peer->addr);
                }
            }

            // Check if headers_manager is initialized
            if (!g_node_context.headers_manager) {
                return;
            }

            // Ask this peer for headers once when the node is synced (the per-peer GETHEADERS limit applies).
            // While not synced the IBD coordinator's single headers sync peer keeps the pipeline, and
            // CIbdCoordinator::UpdateState asks every connected peer once when the node becomes synced.
            RequestHeadersOnHandshake(g_node_context, peer_id);

            // BIP 130: Send sendheaders to request HEADERS instead of INV for new blocks
            // This reduces latency by 1 round trip when peer announces new blocks
            if (g_node_context.connman && g_node_context.message_processor) {
                auto node = g_node_context.connman->GetNode(peer_id);
                if (node && !node->fSentSendHeaders.load()) {
                    CNetMessage sendheaders_msg = g_node_context.message_processor->CreateSendHeadersMessage();
                    g_node_context.connman->PushMessage(peer_id, sendheaders_msg);
                    node->fSentSendHeaders.store(true);
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[P2P] Sent sendheaders to peer " << peer_id << std::endl;
                }
            }

            // BIP 152: Send sendcmpct to signal we support compact blocks
            // high_bandwidth=true means we want unsolicited compact blocks for new blocks
            // version=1 is the only supported version (version 2 is for segwit)
            if (g_node_context.connman && g_node_context.message_processor) {
                auto node = g_node_context.connman->GetNode(peer_id);
                if (node && !node->fSentSendCmpct.load()) {
                    // Request high-bandwidth mode: peer sends cmpctblock immediately on new blocks
                    CNetMessage sendcmpct_msg = g_node_context.message_processor->CreateSendCmpctMessage(true, 1);
                    g_node_context.connman->PushMessage(peer_id, sendcmpct_msg);
                    node->fSentSendCmpct.store(true);
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[BIP152] Sent sendcmpct (high_bandwidth=true, version=1) to peer " << peer_id << std::endl;
                }
            }
        });

        // Register ping handler to automatically respond with pong
        message_processor.SetPingHandler([](int peer_id, uint64_t nonce) {
            // Silently respond with pong - keepalive is automatic
            if (g_node_context.connman && g_node_context.message_processor) {
                CNetMessage pong_msg = g_node_context.message_processor->CreatePongMessage(nonce);
                g_node_context.connman->PushMessage(peer_id, pong_msg);
            }
        });

        // Register pong handler (keepalive response received)
        message_processor.SetPongHandler([](int peer_id, uint64_t nonce) {
            // Silently acknowledge - keepalive working
        });

        // Register ADDR handler to receive addresses from peers
        message_processor.SetAddrHandler([](int peer_id, const std::vector<NetProtocol::CAddress>& addrs) {
            if (addrs.empty()) {
                return;
            }

            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] Received " << addrs.size() << " addresses from peer " << peer_id << std::endl;

            // Add each address to AddrMan via peer manager
            int added = 0;
            for (const auto& addr : addrs) {
                // Skip non-routable addresses
                if (!addr.IsRoutable()) {
                    continue;
                }

                // Skip localhost
                std::string ip = addr.ToStringIP();
                if (ip == "127.0.0.1" || ip == "::1" || ip.empty()) {
                    continue;
                }

                // Add to address manager
                if (g_node_context.peer_manager) {
                    g_node_context.peer_manager->AddPeerAddress(addr);
                    added++;
                }
            }

            if (added > 0 && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[P2P] Added " << added << " new addresses to AddrMan from peer " << peer_id << std::endl;
            }
        });

        // Register inv handler to request announced blocks
        message_processor.SetInvHandler([&blockchain](
            int peer_id, const std::vector<NetProtocol::CInv>& inv_items) {

            bool hasUnknownBlocks = false;
            std::vector<NetProtocol::CInv> getdata;

            for (const auto& item : inv_items) {
                if (item.type == NetProtocol::MSG_BLOCK_INV) {
                    // DEBUG: Log every block INV received
                    bool exists = blockchain.BlockExists(item.hash);
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[INV-DEBUG] Peer " << peer_id << " announced block "
                                  << item.hash.GetHex().substr(0, 16) << "... exists="
                                  << (exists ? "YES" : "NO") << std::endl;

                    // Check if we already have this block
                    if (!exists) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[P2P] Peer " << peer_id << " announced new block: "
                                      << item.hash.GetHex().substr(0, 16) << "..." << std::endl;
                        hasUnknownBlocks = true;
                        getdata.push_back(item);
                    }
                }
            }

            // BUG #62 FIX: Request headers when peer announces unknown blocks
            // When a peer announces a block via INV, they have blocks we don't know about.
            // Request headers from them - use a large assumed height since peer will only
            // send headers they actually have. The peer's best_known_height will be updated
            // automatically when we receive their headers (in headers_manager.cpp).
            // NOTE: The dedup check is bypassed - INV announcements indicate new blocks exist that we
            // haven't requested yet, regardless of tracking state. The request goes through the per-peer
            // GETHEADERS limiter (POLLGAP D1-6): a peer with a request outstanding is not asked again.
            if (hasUnknownBlocks && g_node_context.headers_manager) {
                int our_header_height = g_node_context.headers_manager->GetBestHeight();
                // Use large number - peer sends whatever they actually have (up to 2000 per batch)
                int assumed_peer_height = our_header_height + 2000;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[INV-SYNC] Unknown block announced by peer " << peer_id
                              << ", requesting headers" << std::endl;
                g_node_context.headers_manager->RequestHeadersOnAnnouncement(peer_id, assumed_peer_height);
            }

            // DISABLED: Legacy inv-based block requests
            // Bitcoin Core uses headers-first download for ALL block fetching.
            // Blocks announced via INV trigger header sync (above), which discovers
            // the new block and requests it through the IBD coordinator with proper
            // CBlockFetcher tracking.
            //
            // This legacy path bypassed tracking, breaking chunk-based downloads.
            // It is now permanently disabled - all block requests go through
            // headers-first download exclusively.
            if (!getdata.empty() && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[P2P] Ignoring INV-announced blocks (using headers-first approach)" << std::endl;
            }
        });

        // Register getdata handler to serve blocks to requesting peers
        // NETH-1 R2i: the serving logic is the shared HandleGetData (block_processing.cpp),
        // registered by both node binaries; the tests drive the same function.
        message_processor.SetGetDataHandler([&blockchain](
            int peer_id, const std::vector<NetProtocol::CInv>& requested_items) {
            HandleGetData(g_node_context, blockchain, peer_id, requested_items);
        });

        // Register block handler to validate and save received blocks
        // Uses ProcessNewBlock() extracted function for reusability (BIP 152 compact blocks)
        message_processor.SetBlockHandler([&blockchain](int peer_id, const CBlock& block, const CPeerDownloadClock::Stamp& stamp) {
            auto result = ProcessNewBlock(g_node_context, blockchain, peer_id, block);
            // a held block releases every cmpctblock in-flight mark for
            // it (Core 5064 + 3622): the getdata-pending mark this block answers,
            // and any other peer's parked partial. A block pooled as an ORPHAN is a good
            // delivery and ends the slot the same way; only a block that validation
            // REJECTED is judged by the slot state (E11 / E12a).
            ReleaseCmpctInFlightOrReject(g_node_context, blockchain, peer_id, block.GetHash(), result, stamp);
            // Note: Invalid PoW tracking is handled inside ProcessNewBlock
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BLOCK-HANDLER] Result: " << BlockProcessResultToString(result) << std::endl;
        });

        // Register GETHEADERS handler - respond with block headers from our chain (Bug #12 - Phase 4.2)
        message_processor.SetGetHeadersHandler([&blockchain](
            int peer_id, const NetProtocol::CGetHeadersMessage& msg) {

            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Peer " << peer_id << " requested headers (locator size: "
                          << msg.locator.size() << ")" << std::endl;

            // Find the best common block between us and the peer
            uint256 hashStart;
            bool found = false;

            // Search through locator hashes to find first one we have
            for (const uint256& hash : msg.locator) {
                if (g_chainstate.HasBlockIndex(hash)) {
                    hashStart = hash;
                    found = true;
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[IBD] Found common block: " << hash.GetHex().substr(0, 16) << "..." << std::endl;
                    break;
                }
            }

            if (!found) {
                // Bitcoin Core approach: empty locator means "send from genesis"
                // FIX: Use computed genesis hash, not hardcoded chainparams string
                // (The hardcoded string may not match the actual RandomX hash)
                hashStart = Genesis::GetGenesisHash();
                found = true;

                if (g_verbose.load(std::memory_order_relaxed)) {
                    if (msg.locator.empty()) {
                        std::cout << "[IBD] Empty locator - sending from genesis: "
                                  << hashStart.GetHex().substr(0,16) << "..." << std::endl;
                    } else {
                        std::cout << "[IBD] No common block in locator - falling back to genesis: "
                                  << hashStart.GetHex().substr(0,16) << "..." << std::endl;
                    }
                }
            }

            // Collect up to MAX_HEADERS_RESULTS headers after the common block
            CBlockIndex* pindex = g_chainstate.GetBlockIndex(hashStart);
            CBlockIndex* pTip = pindex ? g_chainstate.GetTip() : nullptr;

            // Always send HEADERS response, even if empty (Bitcoin Core protocol requirement).
            // A repeat of a deep window already served twice in the window gets no reply (GetHeadersBrake).
            auto send = [peer_id](const std::vector<CBlockHeader>& headers) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Sending " << headers.size() << " header(s) to peer " << peer_id << std::endl;
                if (g_node_context.connman && g_node_context.message_processor) {
                    CNetMessage headersMsg = g_node_context.message_processor->CreateHeadersMessage(headers);
                    g_node_context.connman->PushMessage(peer_id, headersMsg);
                }
            };
            if (g_node_context.connman) {
                g_node_context.connman->WithPinnedNode(peer_id, [&](CNode& node) {
                    if (!ServeGetHeaders(pTip, pindex, msg.hashStop, node.m_getheaders_brake, GetTime(), send, nullptr) &&
                        node.m_getheaders_brake.ShouldLogRefusal()) {
                        LogPrintf(NET, INFO, "[IBD] GETHEADERS from peer %d: the same range was already served %d times in %d s; no reply to repeats until the window ends\n",
                                  peer_id, GetHeadersBrake::kServesPerWindow, static_cast<int>(GetHeadersBrake::kWindowSecs));
                    }
                });
            }
        });

        // Register HEADERS handler - process received headers (Bug #12 - Phase 4.2)
        // ASYNC HEADER PROCESSING: P2P thread returns immediately (<1ms)
        // Background thread handles hash computation and validation
        message_processor.SetHeadersHandler([](int peer_id, const std::vector<CBlockHeader>& headers) {
            if (headers.empty()) {
                // POLLGAP P1: an empty HEADERS message is the peer's answer to our request (upstream clears on it).
                if (g_node_context.headers_manager) g_node_context.headers_manager->OnEmptyHeadersReply(peer_id);
                return;
            }

            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Received " << headers.size() << " header(s) from peer " << peer_id << std::endl;

            // FULLY ASYNC: Queue raw headers for background processing
            // P2P thread doesn't compute any hashes - just queues and returns immediately
            // Background HeaderProcessorThread handles hash computation + validation
            bool success = g_node_context.headers_manager->QueueRawHeadersForProcessing(
                peer_id, std::vector<CBlockHeader>(headers)  // Copy for async processing
            );

            if (success) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Headers queued for async processing (P2P thread released)" << std::endl;

                // Note: Best height will be updated by background thread after processing
                // Peer height update moved to background thread completion
            } else {
                std::cerr << "[IBD] Failed to queue headers for processing" << std::endl;
            }
        });

        // BIP 130: Handle sendheaders from peers
        // When a peer sends sendheaders, they want us to announce new blocks via HEADERS
        // instead of INV (saves 1 round trip)
        message_processor.SetSendHeadersHandler([](int peer_id) {
            if (g_node_context.connman) {
                auto node = g_node_context.connman->GetNode(peer_id);
                if (node) {
                    node->fPreferHeaders.store(true);
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[P2P] Peer " << peer_id << " now prefers HEADERS announcements" << std::endl;
                }
            }
        });

        // BIP 152: Handle sendcmpct from peers
        // When a peer sends sendcmpct, they support compact blocks and want us to send them
        message_processor.SetSendCmpctHandler([](int peer_id, bool high_bandwidth, uint64_t version) {
            if (version != 1) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[BIP152] Peer " << peer_id << " sent sendcmpct with unsupported version "
                              << version << " (ignoring)" << std::endl;
                return;
            }

            if (g_node_context.connman) {
                auto node = g_node_context.connman->GetNode(peer_id);
                if (node) {
                    node->fSupportsCompactBlocks.store(true);
                    node->fHighBandwidth.store(high_bandwidth);
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[BIP152] Peer " << peer_id << " supports compact blocks (high_bandwidth="
                                  << (high_bandwidth ? "true" : "false") << ")" << std::endl;
                }
            }
        });

        // BIP 152: Handle cmpctblock (compact block) from peers
        // Phase 4: Full mempool-based block reconstruction
        message_processor.SetCmpctBlockHandler([&blockchain](int peer_id, const CBlockHeaderAndShortTxIDs& cmpctblock) {
            HandleCmpctBlock(g_node_context, blockchain, peer_id, cmpctblock);
        });

        // BIP 152: Handle getblocktxn (request for missing transactions)
        // Peer needs specific transactions from a block we sent as compact
        message_processor.SetGetBlockTxnHandler([&blockchain](int peer_id, const BlockTransactionsRequest& req) {
            // NETH-1 R2d: the serving logic is the shared HandleGetBlockTxn
            // (block_processing.cpp), so a test drives the production code.
            HandleGetBlockTxn(g_node_context, blockchain, peer_id, req);
        });

        // BIP 152: Handle blocktxn (missing transactions response)
        // Phase 4: Complete block reconstruction with received transactions
        message_processor.SetBlockTxnHandler([&blockchain](int peer_id, const BlockTransactions& resp, const CPeerDownloadClock::Stamp& stamp) {
            // Only THIS peer's PARKED entry is eligible (Core 3639-3651).
            HandleBlockTxn(g_node_context, blockchain, peer_id, resp, stamp);
        });

        // Digital DNA P2P Handlers: Clock drift and bandwidth measurement protocol
        // dnalping: Peer wants to measure latency -> respond with pong
        message_processor.SetDNALatencyPingHandler([&message_processor](int peer_id, uint64_t nonce) {
            if (g_node_context.connman) {
                CNetMessage pong = message_processor.CreateDNALatencyPongMessage(nonce);
                g_node_context.connman->PushMessage(peer_id, pong);
            }
        });

        // dnalpong: Latency pong received -> feed RTT to clock drift collector
        message_processor.SetDNALatencyPongHandler([](int peer_id, uint64_t nonce, uint64_t recv_ts_us) {
            // RTT measured by the nonce system; for DNA latency we just log it
            // Clock drift uses dnatsync, not dnalping/pong (those are for raw RTT only)
            (void)peer_id; (void)nonce; (void)recv_ts_us;
        });

        // dnatsync: Time synchronization exchange for clock drift measurement
        message_processor.SetDNATimeSyncHandler([&message_processor](int peer_id,
            uint64_t sender_ts_us, uint64_t sender_wall_ms, uint64_t nonce,
            bool is_response, uint64_t local_send_ts_us)
        {
            if (is_response) {
                // This is a response to our request - feed to collector
                // local_send_ts_us is the real send timestamp retrieved from nonce tracking
                auto collector = g_node_context.GetDNACollector();
                if (collector && local_send_ts_us > 0) {
                    std::array<uint8_t, 20> peer_addr{};
                    peer_addr[0] = static_cast<uint8_t>(peer_id & 0xFF);
                    peer_addr[1] = static_cast<uint8_t>((peer_id >> 8) & 0xFF);

                    auto local_now_us = static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::steady_clock::now().time_since_epoch()).count());
                    collector->on_time_sync_response(
                        peer_addr, local_send_ts_us, sender_ts_us, local_now_us);
                }
            } else {
                // Peer is requesting a time sync - respond with our timestamps
                if (g_node_context.connman) {
                    auto ts_us = static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::steady_clock::now().time_since_epoch()).count());
                    auto wall_ms = static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count());
                    CNetMessage resp = message_processor.CreateDNATimeSyncMessage(
                        ts_us, wall_ms, nonce, true);
                    g_node_context.connman->PushMessage(peer_id, resp);
                }
            }
        });

        // dnabwtest: Peer sent bandwidth test payload -> measure and respond
        message_processor.SetDNABWTestHandler([&message_processor](int peer_id,
            uint32_t payload_size, uint64_t nonce, uint64_t send_wall_ms)
        {
            if (g_node_context.connman) {
                // Compute elapsed from sender's wall clock to our wall clock
                auto recv_wall_ms = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count());
                uint64_t elapsed_ms = (recv_wall_ms > send_wall_ms) ?
                    (recv_wall_ms - send_wall_ms) : 1;
                if (elapsed_ms < 1) elapsed_ms = 1;  // Floor to 1ms

                double throughput_mbps = digital_dna::BandwidthProofCollector::compute_throughput_mbps(
                    payload_size, elapsed_ms);
                // Receiver's download = sender's upload. Report as sender's upload.
                CNetMessage result = message_processor.CreateDNABWResultMessage(
                    nonce, throughput_mbps, 0.0);
                g_node_context.connman->PushMessage(peer_id, result);
            }
        });

        // dnabwres: Bandwidth test result from peer
        message_processor.SetDNABWResultHandler([](int peer_id, uint64_t nonce,
            double upload_mbps, double download_mbps)
        {
            auto collector = g_node_context.GetDNACollector();
            if (collector) {
                std::array<uint8_t, 20> peer_addr{};
                peer_addr[0] = static_cast<uint8_t>(peer_id & 0xFF);
                peer_addr[1] = static_cast<uint8_t>((peer_id >> 8) & 0xFF);
                collector->on_bandwidth_result(
                    peer_addr, upload_mbps, download_mbps);
            }
        });

        // DNA identity request handler: respond with serialized DNA from registry
        message_processor.SetDNAIdentReqHandler([&message_processor](int peer_id,
            const std::array<uint8_t, 20>& mik)
        {
            if (!g_node_context.dna_registry) return;
            auto dna = g_node_context.dna_registry->get_identity_by_mik(mik);
            if (dna) {
                auto data = dna->serialize();
                auto msg = message_processor.CreateDNAIdentResMessage(mik, true, data);
                if (g_node_context.connman) {
                    g_node_context.connman->PushMessage(peer_id, msg);
                }
            } else {
                auto msg = message_processor.CreateDNAIdentResMessage(mik, false, {});
                if (g_node_context.connman) {
                    g_node_context.connman->PushMessage(peer_id, msg);
                }
            }
        });

        // DNA identity response handler: store received DNA in registry.
        //
        // Phase 1.5 staged 6-stage pipeline:
        //   1. Structural parse — done in ProcessDNAIdentResMessage (net.cpp).
        //      DNA deserialization + MIK match also happens here below.
        //   2. Per-peer token bucket — consume before any crypto work.
        //   3. Route by plausibility — mapped / signed-unmapped / unsigned-unmapped.
        //   4. Signature verification (signed paths only).
        //   5. MIK-scoped checks — timestamp skew, replay cache, MIK rate limits.
        //   6. Accept — append_sample + commit replay + commit MIK limits.
        //
        // Silent drops on failure everywhere except stage 1 (structural),
        // where misbehaviour is already assigned by the parser in net.cpp.
        message_processor.SetDNAIdentResHandler([](int peer_id,
            const std::array<uint8_t, 20>& mik, bool found,
            const std::vector<uint8_t>& dna_data,
            const digital_dna::SampleEnvelope& envelope)
        {
            if (!g_node_context.dna_registry) return;
            if (!found || dna_data.empty()) return;

            // Stage 1 continuation — DNA deserialize + MIK match.
            auto dna = digital_dna::DigitalDNA::deserialize(dna_data);
            if (!dna || !dna->is_valid) return;
            if (dna->mik_identity != mik) return;

            uint64_t now_sec = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());

            // Check by MIK (not address) to match how discovery decides what to request.
            auto existing = g_node_context.dna_registry->get_identity_by_mik(mik);
            if (!existing) {
                // H-1: rate-cap unsolicited new-MIK registrations per peer.
                // The first-seen path otherwise returns before the existing-MIK
                // pipeline's per-peer token bucket, letting one peer send a stream of distinct
                // MIKs (each = a permanent registry write + Sybil-compare work). A
                // legitimate miner broadcasting its own single registration consumes
                // one token; a stream of them is held to the bucket rate.
                //
                // The bucket is keyed by peer_id and is the SAME per-peer bucket the
                // existing-MIK path below spends from (consume_peer_bucket, one
                // shared state). Effect: a peer that sends many samples of any kind
                // uses up its own tokens and so throttles only ITS OWN first-seen
                // registrations; other peers' buckets are untouched.
                if (!g_dna_sample_limiter.consume_peer_bucket(peer_id, now_sec)) {
                    // Log at most one line per peer per 60 s so a stream of drops
                    // cannot itself fill the log.
                    static digital_dna::DropLogThrottle s_drop_log;
                    const bool log_it = s_drop_log.should_log(peer_id, now_sec);
                    if (log_it) {
                        std::cout << "[DNA] RATE-LIMITED: dropped first-seen DNA registration from peer "
                                  << peer_id << " (per-peer sample budget spent; at most one such line per peer per 60s)"
                                  << std::endl;
                    }
                    return;
                }
                // First time seeing this MIK: registered once the peer's bucket
                // allows it. The miner's initial-registration broadcast establishes
                // the peer_id→MIK mapping that subsequent samples rely on for
                // plausibility.
                //
                // Signed trailer is intentionally ignored on first-registration:
                // the pubkey may not be in our identity DB yet (if the chain hasn't
                // processed the registration block) and we'd otherwise reject
                // legitimate initial broadcasts. Later samples use the registered
                // pubkey to verify the signed-full-replacement path.
                auto result = g_node_context.dna_registry->register_identity(*dna);
                const bool stored =
                    (result == digital_dna::IDNARegistry::RegisterResult::SUCCESS ||
                     result == digital_dna::IDNARegistry::RegisterResult::SYBIL_FLAGGED);
                if (stored) {
                    std::lock_guard<std::mutex> lock(g_mik_peer_mutex);
                    g_mik_peer_map[mik] = peer_id;
                    char hex[9];
                    snprintf(hex, sizeof(hex), "%02x%02x%02x%02x", mik[0], mik[1], mik[2], mik[3]);
                    std::cout << "[DNA] Stored DNA for MIK " << hex << "... from peer "
                              << peer_id << " (registry=" << g_node_context.dna_registry->count()
                              << ")" << std::endl;
                }
                return;
            }

            // ----- Existing-MIK path: the staged 6-stage pipeline. -----

            // Stage 2: per-peer token bucket. Caps verification work a single
            // peer can force on us regardless of MIK spread. Silent drop.
            if (!g_dna_sample_limiter.consume_peer_bucket(peer_id, now_sec)) {
                return;
            }

            // Stage 3: route by plausibility.
            bool mapped = false;
            {
                std::lock_guard<std::mutex> lock(g_mik_peer_mutex);
                auto it = g_mik_peer_map.find(mik);
                mapped = (it != g_mik_peer_map.end() && it->second == peer_id);
            }
            const bool signed_envelope = !envelope.signature.empty();

            // Fast path: mapped + unsigned → full replacement, skip crypto.
            // This preserves Phase 1 trust for the miner's own connection.
            if (mapped && !signed_envelope) {
                if (!g_dna_sample_limiter.check_mik_limits(peer_id, mik, now_sec)) return;
                auto result = g_node_context.dna_registry->append_sample(*dna);
                if (result == digital_dna::IDNARegistry::RegisterResult::UPDATED ||
                    result == digital_dna::IDNARegistry::RegisterResult::DNA_CHANGED) {
                    g_dna_sample_limiter.commit_mik_limits(peer_id, mik, now_sec);
                    char hex[9];
                    snprintf(hex, sizeof(hex), "%02x%02x%02x%02x",
                             mik[0], mik[1], mik[2], mik[3]);
                    std::cout << "[DNA] Appended sample for MIK " << hex
                              << "... from peer " << peer_id << std::endl;
                }
                return;
            }

            // Merge-fill path: unmapped + unsigned → Phase 1.1 behaviour.
            if (!mapped && !signed_envelope) {
                int filled = 0;
                auto merged = digital_dna::merge_fill_missing_dims(*existing, *dna, &filled);
                if (filled == 0) return;  // Nothing to add — silent drop.
                if (!g_dna_sample_limiter.check_mik_limits(peer_id, mik, now_sec)) return;
                auto result = g_node_context.dna_registry->append_sample(merged);
                if (result == digital_dna::IDNARegistry::RegisterResult::UPDATED ||
                    result == digital_dna::IDNARegistry::RegisterResult::DNA_CHANGED) {
                    g_dna_sample_limiter.commit_mik_limits(peer_id, mik, now_sec);
                    char hex[9];
                    snprintf(hex, sizeof(hex), "%02x%02x%02x%02x",
                             mik[0], mik[1], mik[2], mik[3]);
                    std::cout << "[DNA] Filled " << filled << " dim(s) for MIK "
                              << hex << "... from peer " << peer_id
                              << " (unmapped)" << std::endl;
                }
                return;
            }

            // Signed path: stage 4 — pubkey lookup + post-hit sanity check + verify.
            if (!g_node_context.mik_pubkey_cache) return;

            std::vector<uint8_t> pubkey;
            if (!g_node_context.mik_pubkey_cache->Lookup(mik, pubkey)) {
                return;  // Unknown MIK; peer may be ahead of our chain. Silent drop.
            }
            // Post-hit sanity check: DB must still know this MIK. If a reorg has
            // dropped it, evict our stale cache entry and silent-drop.
            if (!g_node_context.mik_pubkey_cache->DbStillHasMIK(mik)) {
                g_node_context.mik_pubkey_cache->Evict(mik);
                return;
            }
            if (!digital_dna::SampleEnvelope::Verify(
                    pubkey, mik, envelope.timestamp_sec, envelope.nonce,
                    dna_data, envelope.signature)) {
                return;
            }

            // Stage 5: MIK-scoped checks — skew, replay, MIK rate limits.
            // Timestamp skew (±600s relative to our wall clock).
            constexpr uint64_t SKEW_BOUND_SEC = 600;
            int64_t skew = static_cast<int64_t>(now_sec) -
                           static_cast<int64_t>(envelope.timestamp_sec);
            if (skew < -static_cast<int64_t>(SKEW_BOUND_SEC) ||
                skew >  static_cast<int64_t>(SKEW_BOUND_SEC)) {
                return;
            }
            if (g_dna_sample_limiter.replay_seen(mik, envelope.timestamp_sec, envelope.nonce)) {
                return;
            }
            if (!g_dna_sample_limiter.check_mik_limits(peer_id, mik, now_sec)) {
                return;
            }

            // Stage 6: accept + commit replay/limits.
            // Authoritative-merge with existing record: signed sample's
            // populated dims overwrite (MIK is authoritative for what they
            // assert), dims not asserted preserve the receiver's existing
            // value (preserves network-enriched data the MIK didn't include
            // in this broadcast). Without this, the dim-loss guard in
            // append_sample silently rejects signed samples whenever the
            // receiver has been enriched beyond what the MIK currently
            // knows.
            digital_dna::DigitalDNA to_store = digital_dna::merge_authoritative_dims(*existing, *dna);

            // Log every signed-verify-pass with the registry outcome — gives
            // operators end-to-end observability of the signed Phase 1.5 path
            // even when the sample doesn't update the registry.
            auto result = g_node_context.dna_registry->append_sample(to_store);
            char hex[9];
            snprintf(hex, sizeof(hex), "%02x%02x%02x%02x",
                     mik[0], mik[1], mik[2], mik[3]);
            const char* outcome = "OTHER";
            switch (result) {
                case digital_dna::IDNARegistry::RegisterResult::SUCCESS:        outcome = "SUCCESS"; break;
                case digital_dna::IDNARegistry::RegisterResult::UPDATED:        outcome = "UPDATED"; break;
                case digital_dna::IDNARegistry::RegisterResult::DNA_CHANGED:    outcome = "DNA_CHANGED"; break;
                case digital_dna::IDNARegistry::RegisterResult::INVALID_DNA:    outcome = "INVALID_DNA (dim-loss guard)"; break;
                case digital_dna::IDNARegistry::RegisterResult::ALREADY_REGISTERED: outcome = "ALREADY_REGISTERED"; break;
                case digital_dna::IDNARegistry::RegisterResult::SYBIL_FLAGGED:  outcome = "SYBIL_FLAGGED"; break;
                case digital_dna::IDNARegistry::RegisterResult::SYBIL_REJECTED: outcome = "SYBIL_REJECTED"; break;
                case digital_dna::IDNARegistry::RegisterResult::DB_ERROR:       outcome = "DB_ERROR"; break;
            }
            std::cout << "[DNA] Signed accept for MIK " << hex
                      << "... from peer " << peer_id
                      << (mapped ? " (mapped)" : " (unmapped)")
                      << " result=" << outcome
                      << std::endl;
            // Commit replay + MIK limits ONLY when the registry actually
            // accepted the change. INVALID_DNA / DB_ERROR do not consume the
            // per-MIK rate-limit budget so honest signed pushes can retry.
            if (result == digital_dna::IDNARegistry::RegisterResult::UPDATED ||
                result == digital_dna::IDNARegistry::RegisterResult::DNA_CHANGED) {
                g_dna_sample_limiter.commit_mik_limits(peer_id, mik, now_sec);
                g_dna_sample_limiter.replay_record(
                    mik, envelope.timestamp_sec, envelope.nonce, now_sec);
            }
        });

        // Phase 2: DNA Verification & Attestation P2P handlers
        // dnavchall: Verification challenge received (we are the target)
        message_processor.SetDNAVerifyChallengeHandler([](int peer_id,
            const std::vector<uint8_t>& data)
        {
            if (g_node_context.verification_manager) {
                g_node_context.verification_manager->OnChallengeReceived(peer_id, data);
            }
        });

        // dnavresp: Verification response received (we are the verifier)
        message_processor.SetDNAVerifyResponseHandler([](int peer_id,
            const std::vector<uint8_t>& data)
        {
            if (g_node_context.verification_manager) {
                g_node_context.verification_manager->OnResponseReceived(peer_id, data);
            }
        });

        // dnavatts: Attestation broadcast received
        message_processor.SetDNAVerifyAttestHandler([](int peer_id,
            const std::vector<uint8_t>& data)
        {
            if (g_node_context.verification_manager) {
                g_node_context.verification_manager->OnAttestationReceived(peer_id, data);
            }
        });

        // PEER DISCOVERY: UPnP prompt - ask user permission for automatic port mapping
        if (!config.upnp_prompted && !config.relay_only) {
            std::cout << std::endl;
            std::cout << "======================================" << std::endl;
            std::cout << "  NETWORK CONNECTIVITY" << std::endl;
            std::cout << "======================================" << std::endl;
            std::cout << std::endl;
            std::cout << "For best mining performance, your node needs to accept" << std::endl;
            std::cout << "incoming connections from other miners." << std::endl;
            std::cout << std::endl;
            std::cout << "Would you like to enable automatic port mapping (UPnP)?" << std::endl;
            std::cout << std::endl;
            std::cout << "  YES - Automatically open port " << config.p2pport << " on your router" << std::endl;
            std::cout << "        (Recommended for home miners)" << std::endl;
            std::cout << std::endl;
            std::cout << "  NO  - I'll configure port forwarding manually" << std::endl;
            std::cout << "        (For advanced users or if UPnP is disabled)" << std::endl;
            std::cout << std::endl;
            std::cout << "Enable automatic port mapping? [Y/n]: ";

            std::string response;
            std::getline(std::cin, response);

            if (response.empty() || response[0] == 'Y' || response[0] == 'y') {
                config.upnp_enabled = true;
                connman_opts.upnp_enabled = true;
                std::cout << "  [OK] UPnP enabled - will attempt automatic port mapping" << std::endl;
            } else {
                config.upnp_enabled = false;
                connman_opts.upnp_enabled = false;
                std::cout << "  [OK] UPnP disabled - manual port forwarding required" << std::endl;
            }
            std::cout << std::endl;
        }

        // Handle external IP: --externalip takes priority, then UPnP
        std::string effectiveExternalIP;

        // Check for manual external IP first (manual port forwarding)
        if (!config.external_ip.empty()) {
            effectiveExternalIP = config.external_ip;
            std::cout << "  [OK] Using manual external IP: " << effectiveExternalIP << std::endl;
            std::cout << "    [INFO] Ensure port " << connman_opts.nListenPort
                      << " is forwarded on your router" << std::endl;
        }
        // Attempt UPnP port mapping if enabled (and no manual IP)
        else if (connman_opts.upnp_enabled) {
            std::cout << "  Attempting automatic port mapping (UPnP)..." << std::endl;
            std::string upnpExternalIP;
            if (UPnP::MapPort(connman_opts.nListenPort, upnpExternalIP)) {
                std::cout << "    [OK] Port " << connman_opts.nListenPort << " mapped via UPnP" << std::endl;
                if (!upnpExternalIP.empty()) {
                    effectiveExternalIP = upnpExternalIP;
                    std::cout << "    [OK] External IP: " << upnpExternalIP << std::endl;
                }
            } else {
                std::cout << "    [WARN] UPnP port mapping failed: " << UPnP::GetLastError() << std::endl;
                std::cout << "    [INFO] You may need to manually forward port "
                          << connman_opts.nListenPort << " on your router" << std::endl;
                std::cout << "    [INFO] Use --externalip=<your-public-ip> to enable inbound connections" << std::endl;
            }
        }

        // NOTE: CConnman::Start is DELAYED until after wallet initialization
        // This ensures interactive prompts happen before network threads start outputting logs

        // Phase 3: Initialize mining controller
        std::cout << "Initializing mining controller..." << std::endl;
        int mining_threads = config.mining_threads > 0 ?
                            config.mining_threads :
                            std::thread::hardware_concurrency();
        CMiningController miner(mining_threads);
        g_node_state.miner = &miner;
        g_node_context.miner = &miner;  // lane E: StopProducers() stops it
        // v4.6.0 lane E: scope-exit quiesce for the local above (StopProducers() stops the RandomX miner through this pointer).
        NodeQuiesceGuard quiesce_miner{NodeContext::DETACH_MINER};
        std::cout << "  [OK] Mining controller initialized (" << mining_threads << " threads)" << std::endl;

        // Phase 3b: Initialize VDF mining subsystem
        bool vdf_available = vdf::init();
        if (vdf_available) {
            std::cout << "  [OK] VDF library initialized (" << vdf::version() << ")" << std::endl;
        } else {
            std::cout << "  [--] VDF library not available (VDF mining disabled)" << std::endl;
        }

        int vdf_cooldown_window = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->vdfCooldownActiveWindow : CCooldownTracker::ACTIVE_WINDOW;
        CCooldownTracker cooldown_tracker(vdf_cooldown_window);
        g_node_context.cooldown_tracker = &cooldown_tracker;
        // v4.6.0 lane E: scope-exit quiesce for the local above (ConnectTip gates the VDF cooldown consensus check on it, under cs_main).
        NodeQuiesceGuard quiesce_cooldown_tracker{NodeContext::DETACH_COOLDOWN_TRACKER};

        CVDFMiner vdf_miner;
        g_node_context.vdf_miner = &vdf_miner;
        // v4.6.0 lane E: scope-exit quiesce for the local above (StopProducers() stops the VDF miner through this pointer).
        NodeQuiesceGuard quiesce_vdf_miner{NodeContext::DETACH_VDF_MINER};

        // VDF miner configuration (set up later after wallet is ready)
        uint64_t vdf_iterations = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->vdfIterations : 200'000'000;
        int vdf_activation = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->vdfActivationHeight : 999999999;
        vdf_miner.SetIterations(vdf_iterations);
        vdf_miner.SetCooldownTracker(&cooldown_tracker);
        if (Dilithion::g_chainParams) {
            vdf_miner.SetMinBlockTime(Dilithion::g_chainParams->vdfMinBlockTime);
        }

        // =========================================================================
        // Populate cooldown tracker from existing chain on startup.
        //
        // Without this, the tracker starts empty after every restart, meaning
        // cooldown is effectively disabled for vdfCooldownActiveWindow blocks.
        // Pattern follows the DFMP heat tracker population (lines 2330-2440).
        // =========================================================================
        if (g_node_context.cooldown_tracker != nullptr) {
            CBlockIndex* pindexTip = g_chainstate.GetTip();
            if (pindexTip != nullptr && pindexTip->nHeight > 0) {
                const int windowSize = cooldown_tracker.GetActiveWindow();
                int startHeight = std::max(vdf_activation, pindexTip->nHeight - windowSize + 1);

                // Only attempt population if we're past VDF activation
                if (pindexTip->nHeight >= vdf_activation) {
                    std::cout << "Populating VDF cooldown tracker from existing chain..." << std::endl;

                    // Walk back from tip to startHeight
                    std::vector<CBlockIndex*> recentBlocks;
                    CBlockIndex* pindex = pindexTip;
                    while (pindex != nullptr && pindex->nHeight >= startHeight) {
                        recentBlocks.push_back(pindex);
                        pindex = pindex->pprev;
                    }

                    // Clear tracker before population for deterministic state
                    g_node_context.cooldown_tracker->Clear();

                    // Process oldest-to-newest to maintain proper window ordering
                    int populated = 0;
                    int readFailed = 0;

                    for (auto it = recentBlocks.rbegin(); it != recentBlocks.rend(); ++it) {
                        CBlockIndex* blockIndex = *it;

                        // Read block from disk
                        CBlock block;
                        if (!blockchain.ReadBlock(blockIndex->GetBlockHash(), block)) {
                            std::cerr << "[VDF] WARNING: Cannot read block " << blockIndex->nHeight
                                      << " for cooldown tracker" << std::endl;
                            readFailed++;
                            continue;
                        }

                        // Only process VDF blocks
                        if (!block.IsVDFBlock()) continue;

                        // Extract MIK identity from coinbase (falls back to payout address for pre-MIK blocks)
                        std::array<uint8_t, 20> mikId{};
                        if (!ExtractCoinbaseMIKIdentity(block, mikId)) continue;

                        g_node_context.cooldown_tracker->OnBlockConnected(
                            blockIndex->nHeight, mikId);
                        populated++;
                    }

                    std::cout << "  [OK] Populated cooldown tracker with " << populated
                              << " VDF block(s) from height " << startHeight
                              << " to " << pindexTip->nHeight;
                    if (readFailed > 0) {
                        std::cout << " (WARNING: " << readFailed << " read failures)";
                    }
                    std::cout << std::endl;

                    if (readFailed > 0) {
                        std::cerr << "[VDF] CRITICAL: " << readFailed << " blocks could not be read!"
                                  << " Cooldown tracker may be incomplete." << std::endl;
                        std::cerr << "[VDF] Consider running with -reindex to rebuild block database." << std::endl;
                    }
                }
            }
        }

        // Helper lambda: check if VDF mining should be used at given height
        auto shouldUseVDF = [&vdf_available, &vdf_activation](uint32_t height) -> bool {
            return vdf_available && static_cast<int>(height) >= vdf_activation;
        };

        // Phase 4: Initialize wallet (before mining callback setup)
        // BUG #56 FIX: Full wallet persistence with Bitcoin Core pattern
        CWallet wallet;
        g_node_state.wallet = &wallet;
        // v4.6.0 lane E: scope-exit quiesce for the local above (the [&wallet] chain callbacks and the miners' block-found callbacks capture it by reference, and the validation queue fires them: E4).
        NodeQuiesceGuard quiesce_wallet{NodeContext::DETACH_WALLET};
        // LP-7 L1 (opt-in, default OFF): when --require-seed-migration is set, the
        // wallet refuses to sign spends while the HD seed is still plaintext-at-rest.
        wallet.SetRequireSeedMigration(config.require_seed_migration);
        // Phase 1.5: also wire the wallet into NodeContext so BroadcastDNASample
        // can find the MIK private key for signing. Without this, signed-DNA
        // broadcasts are silently skipped and Phase 1.5 has no effect on the wire.
        g_node_context.wallet = &wallet;
        std::string wallet_path = config.datadir + "/wallet.dat";
        bool wallet_loaded = false;

        if (config.relay_only) {
            // T5: the relay-only branch never creates or restores a wallet, so a
            // --restore-mnemonic here used to be dropped without a word. Say so and
            // stop (same operator-recovery contract as the L-1 gate in the full-wallet branch).
            if (!config.restore_mnemonic.empty()) {
                std::cerr << "[Wallet] FATAL: --restore-mnemonic was given but --relay-only never "
                             "creates or restores a wallet. Run without --relay-only to restore (move "
                             "any existing wallet.dat aside, do not delete it), or pass no "
                             "--restore-mnemonic. Aborting startup." << std::endl;
                return 1;
            }
            // Relay-only mode: load existing wallet but skip interactive creation
            if (std::filesystem::exists(wallet_path) &&
                ClassifyWalletFileOnce(wallet_path, nullptr) == WalletFileState::NewerFormat) {
                // Made by a newer Dilithion: say so, copy nothing, change nothing,
                // and carry on as a relay without a wallet. A relay node must relay.
                std::cerr << "  WARNING: " << kNewerWalletMessage
                          << " Continuing relay-only WITHOUT a wallet." << std::endl;
                std::cerr.flush();
            } else if (std::filesystem::exists(wallet_path)) {
                std::cout << "Initializing wallet (relay-only, load-only)..." << std::endl;
                if (wallet.Load(wallet_path)) {
                    wallet_loaded = true;
                    std::cout << "  [OK] Wallet loaded (" << wallet.GetAddresses().size() << " addresses)" << std::endl;

                    // Enable auto-save and register chain callbacks (required for sendtoaddress)
                    wallet.SetWalletFile(wallet_path);
                    g_chainstate.RegisterBlockConnectCallback([&wallet](const CBlock& block, int height, const uint256& hash) {
                        wallet.blockConnected(block, height, hash);
                    });
                    g_chainstate.RegisterBlockDisconnectCallback([&wallet](const CBlock& block, int height, const uint256& hash) {
                        wallet.blockDisconnected(block, height, hash);
                    });
                    std::cout << "  [OK] Wallet chain callbacks registered" << std::endl;

                    // Incremental rescan to sync wallet with chain tip
                    int32_t wallet_height = wallet.GetBestBlockHeight();
                    int chain_height = g_chainstate.GetHeight();
                    // WAL-1: same discovery-then-scan sequence as the full-wallet branch
                    // (an existing wallet.dat may be HD; --rescan must discover before scanning).
                    const WalletRescan::SyncResult relay_sync = WalletRescan::SyncWalletAtLoad(wallet, utxo_set, g_chainstate, blockchain, false, config.rescan, wallet_height, chain_height);
                    if (relay_sync.mode != WalletRescan::SyncMode::NONE && !relay_sync.scanOk) {
                        std::cerr << "  WARNING: Rescan failed" << std::endl;
                    }
                    unsigned int h = static_cast<unsigned int>(g_chainstate.GetHeight());
                    int64_t mature = wallet.GetAvailableBalance(utxo_set, h);
                    std::cout << "  [OK] Wallet synced - balance: " << std::fixed << std::setprecision(8)
                              << (static_cast<double>(mature) / 100000000.0) << " DIL" << std::endl;
                } else {
                    // Relay-only deliberately does NOT abort: seed nodes run in this
                    // mode and an unreadable wallet must not take the fleet down on a
                    // rolling deploy. There is no overwrite risk here — SetWalletFile()
                    // is only reached on the success path, so nothing will write back
                    // to wallet_path — but preserve a copy and say so plainly.
                    const std::string preserved = PreserveUnreadableWallet(wallet_path);
                    std::cerr << "  WARNING: wallet.dat exists but could not be loaded."
                              << " Continuing relay-only WITHOUT a wallet." << std::endl;
                    std::cerr << "           The file has not been modified." << std::endl;
                    if (!preserved.empty()) {
                        std::cerr << "           Preserved copy: " << preserved << std::endl;
                    }
                    std::cerr.flush();
                }
            } else {
                std::cout << "Initializing wallet... SKIPPED (relay-only, no wallet.dat)" << std::endl;
            }
        } else {
        std::cout << "Initializing wallet..." << std::endl;

        // Build wallet file path
        std::cout << "  Wallet file: " << wallet_path << std::endl;

        // Classify the file on disk BEFORE handing it to CWallet::Load().
        // Load() returns one undifferentiated `false` for a 0-byte file, a file
        // held open by an antivirus scanner, and a genuinely corrupt wallet —
        // and only the last of those is worth refusing to start over. Treating
        // all three as corruption bricked the node on EVERY subsequent start,
        // with a message that told the user not to remove the blocking file.
        // See wallet/wallet_load_guard.h.
        std::string wallet_probe_detail;
        const WalletFileState wallet_state =
            ClassifyWalletFileWithRetry(wallet_path, &wallet_probe_detail);

        // Fail-closed cases only. `wallet_locked` picks the wording: a lock is
        // not corruption and must not be described as such.
        bool wallet_unreadable = false;
        bool wallet_locked = false;

        switch (wallet_state) {
            case WalletFileState::Absent:
                std::cout << "  No existing wallet found." << std::endl;
                break;
            case WalletFileState::Empty:
                // Shorter than the 8-byte magic, so it cannot contain a key in
                // any wallet format this project has ever written. Nothing can
                // be lost by proceeding. This is the installer-pre-creates-the-
                // file / unhydrated-cloud-placeholder / interrupted-first-run
                // case, which used to be permanently fatal.
                std::cout << "  Existing wallet.dat is empty (no wallet header), "
                          << "treating as no wallet found." << std::endl;
                break;
            case WalletFileState::Unopenable:
                wallet_unreadable = true;
                wallet_locked = true;
                break;
            case WalletFileState::NewerFormat:
                // Made by a newer Dilithion. Stop before anything is copied,
                // created or replaced, and do not suggest either flag that
                // would replace the file.
                std::cerr << std::endl << "  ERROR: " << kNewerWalletMessage << std::endl;
                std::cerr.flush();
                return 1;
            case WalletFileState::Invalid:
                wallet_unreadable = true;
                break;
            case WalletFileState::Present:
                std::cout << "[3/6] Loading wallet..." << std::flush;
                std::cout.flush();
                if (wallet.Load(wallet_path)) {
                    wallet_loaded = true;
                    std::cout << " ✓" << std::endl;
                    std::cout << "  [OK] Wallet loaded (" << wallet.GetAddresses().size() << " addresses)" << std::endl;
                    std::cout << "       Best block: height " << wallet.GetBestBlockHeight() << std::endl;
                    std::cout.flush();
                } else {
                    wallet_unreadable = true;
                }
                break;
        }

        if (wallet_unreadable) {
            // An existing-but-unreadable wallet must NEVER fall through to
            // creation: the create path ends in Save(wallet_path), which
            // atomically renames over this file and destroys the keys.
            // Preserve a copy, tell the user what to do, and stop.
            const std::string preserved = PreserveUnreadableWallet(wallet_path);
            // Both overrides are explicit, destructive-by-request instructions
            // from the user, and both are honoured ONLY after a copy exists.
            const bool user_override =
                !config.restore_mnemonic.empty() || config.force_new_wallet;
            if (user_override) {
                // The user explicitly asked to restore from a phrase, or to
                // start a new wallet anyway. Those are the remedies this guard
                // advertises. Honour them: the path below will Save() over
                // wallet_path, so this IS destructive — but it is destruction
                // the user asked for, and only after a copy has been preserved.
                // Refusing here would make the printed instructions impossible
                // to follow.
                if (preserved.empty()) {
                    std::cerr << std::endl;
                    std::cerr << "  ERROR: wallet.dat could not be loaded, and no backup copy" << std::endl;
                    std::cerr << "         could be written. Refusing to write over it." << std::endl;
                    std::cerr << "         Copy wallet.dat somewhere safe, then retry." << std::endl;
                    std::cerr.flush();
                    return 1;
                }
                std::cerr << std::endl;
                std::cerr << "  NOTE: the existing wallet.dat could not be loaded." << std::endl;
                std::cerr << "        A copy has been preserved at:" << std::endl;
                std::cerr << "          " << preserved << std::endl;
                if (!config.restore_mnemonic.empty()) {
                    std::cerr << "        Continuing with the requested restore, which will replace" << std::endl;
                    std::cerr << "        wallet.dat with a wallet derived from your recovery phrase." << std::endl;
                } else {
                    std::cerr << "        Continuing because --force-new-wallet was given, which will" << std::endl;
                    std::cerr << "        replace wallet.dat with a NEW, EMPTY wallet. The old file is" << std::endl;
                    std::cerr << "        kept only at the path above — keep it safe." << std::endl;
                }
                std::cerr.flush();
            } else if (wallet_locked) {
                // Nothing is known about the contents: the file could not be
                // opened at all, after retries. That reads as a lock or a
                // permissions problem, NOT as corruption, and saying "corrupt"
                // here sends users to recovery procedures they do not need.
                std::cerr << std::endl;
                std::cerr << "  ERROR: wallet.dat exists but could not be OPENED." << std::endl;
                if (!wallet_probe_detail.empty()) {
                    std::cerr << "         Reason: " << wallet_probe_detail << std::endl;
                }
                std::cerr << "         This usually means another process is holding the file" << std::endl;
                std::cerr << "         (a second node, antivirus, a backup or cloud-sync client)," << std::endl;
                std::cerr << "         or that the file is not readable by this user." << std::endl;
                std::cerr << "         It does NOT mean your wallet is damaged, and nothing was" << std::endl;
                std::cerr << "         written to it. Retried several times before giving up." << std::endl;
                std::cerr << "         Try: close any other Dilithion node, make sure the file has" << std::endl;
                std::cerr << "         hydrated if it lives in OneDrive/Dropbox/iCloud, check the" << std::endl;
                std::cerr << "         file's permissions, then start again." << std::endl;
                std::cerr << "         Stopping now. This is a deliberate stop, not a crash —" << std::endl;
                std::cerr << "         your wallet file was left exactly as it was." << std::endl;
                std::cerr.flush();
                return 1;
            } else {
                std::cerr << std::endl;
                std::cerr << "  ERROR: wallet.dat exists but could not be loaded." << std::endl;
                std::cerr << "         Refusing to start, because creating a new wallet here would" << std::endl;
                std::cerr << "         overwrite this file and destroy the keys in it." << std::endl;
                if (!preserved.empty()) {
                    std::cerr << "         A copy has been preserved at:" << std::endl;
                    std::cerr << "           " << preserved << std::endl;
                } else {
                    std::cerr << "         WARNING: a backup copy could NOT be written. Copy" << std::endl;
                    std::cerr << "         wallet.dat somewhere safe before doing anything else." << std::endl;
                }
                std::cerr << "         Your coins live on the chain, not in this file." << std::endl;
                std::cerr << "         If you HAVE your 24-word recovery phrase, rerun with:" << std::endl;
                std::cerr << "           --restore-mnemonic=\"<your 24 words>\"" << std::endl;
                std::cerr << "         which will restore over this file (the preserved copy is kept)." << std::endl;
                std::cerr << "         If you never had a wallet here and just want to start with a" << std::endl;
                std::cerr << "         fresh one, rerun with:" << std::endl;
                std::cerr << "           --force-new-wallet" << std::endl;
                std::cerr << "         which also keeps the preserved copy. Do NOT use it if this" << std::endl;
                std::cerr << "         file might hold coins you have no recovery phrase for." << std::endl;
                std::cerr << "         If you do NOT have the phrase, do not delete wallet.dat —" << std::endl;
                std::cerr << "         keep it and report this with the version you upgraded from." << std::endl;
                std::cerr << "         Stopping now. This is a deliberate stop, not a crash —" << std::endl;
                std::cerr << "         your wallet file was left exactly as it was." << std::endl;
                std::cerr.flush();
                return 1;
            }
        }

        // WAL-1: set when a recovery-phrase restore succeeds on this boot; drives
        // gap-limit address discovery + a full rescan at the BUG #56 site below.
        bool restored_this_boot = false;

        // L-1: --restore-mnemonic over an existing, loadable wallet.dat used to be ignored
        // without a word (the restore branch below runs only for an empty wallet). Say so and
        // stop, so an operator recovering funds is never left on the wrong wallet.
        if (!config.restore_mnemonic.empty() && !wallet.GetAddresses().empty()) {
            std::cerr << "[Wallet] FATAL: --restore-mnemonic was given but wallet.dat already exists and "
                         "loaded (" << wallet.GetAddresses().size() << " addresses). Move wallet.dat "
                         "aside (do not delete it), or pass no --restore-mnemonic to use the existing "
                         "wallet. Aborting startup." << std::endl;
            return 1;
        }

        // Generate HD wallet if wallet is empty (new wallet creation) or restore from mnemonic
        if (wallet.GetAddresses().empty()) {
            // Check if restoring from mnemonic via command line
            if (!config.restore_mnemonic.empty()) {
                std::cout << "  Restoring wallet from provided recovery phrase..." << std::endl;
                if (wallet.InitializeHDWallet(config.restore_mnemonic, "")) {
                    restored_this_boot = true;
                    std::cout << "  [OK] Wallet restored successfully from recovery phrase!" << std::endl;

                    // Generate and display first receiving address
                    CDilithiumAddress addr = wallet.GetNewHDAddress();
                    std::string addrStr = addr.ToString();
                    std::cout << "  First address from restored wallet: " << addrStr << std::endl;
                    std::cout << std::endl;
                } else {
                    std::cerr << "  ERROR: Failed to restore wallet from mnemonic" << std::endl;
                    std::cerr << "  Please check that your recovery phrase is correct" << std::endl;
                    return 1;
                }
            } else {
            // Interactive prompt: Create new or restore?
            // NOTE: Network threads may already be running, but we need user input here
            // Clear any buffered input before prompting
            std::cin.clear();

            // v4.1-rc2 ISSUE-2 fix: detect non-interactive stdin and exit cleanly
            // instead of looping forever printing "Invalid choice" on empty reads.
            // Common cause: nohup, systemd, or other non-TTY launches without
            // --relay-only. Without this guard, a user's log can grow to GB-scale
            // within minutes (we observed 2.2 GB in ~10 min during v4.1-rc1 testing).
#ifdef _WIN32
            const bool stdin_is_tty = (_isatty(_fileno(stdin)) != 0);
#else
            const bool stdin_is_tty = (isatty(fileno(stdin)) != 0);
#endif
            if (!stdin_is_tty) {
                std::cerr << std::endl
                          << "ERROR: Wallet setup requires an interactive terminal." << std::endl
                          << "stdin is not a TTY — cannot prompt for wallet creation." << std::endl
                          << std::endl
                          << "Options:" << std::endl
                          << "  1. For seed/relay-only operation:" << std::endl
                          << "       Add --relay-only to skip wallet creation entirely." << std::endl
                          << "  2. For mining:" << std::endl
                          << "       Run interactively (in a terminal) once to create" << std::endl
                          << "       the wallet, then move to non-interactive operation" << std::endl
                          << "       (nohup, systemd, etc.)." << std::endl
                          << std::endl;
                return 1;
            }

            std::cout << std::endl;
            std::cout << "+==============================================================================+" << std::endl;
            std::cout << "|                        WALLET SETUP                                         |" << std::endl;
            std::cout << "+==============================================================================+" << std::endl;
            std::cout << "|                                                                              |" << std::endl;
            std::cout << "|  1 - CREATE a new wallet (generates new 24-word recovery phrase)            |" << std::endl;
            std::cout << "|  2 - RESTORE wallet from existing recovery phrase                           |" << std::endl;
            std::cout << "|                                                                              |" << std::endl;
            std::cout << "+==============================================================================+" << std::endl;
            std::cout << std::endl;

            std::string wallet_choice;
            while (true) {
                std::cout << "Enter choice (1 or 2): ";
                std::cout.flush();
                std::getline(std::cin, wallet_choice);

                // v4.1-rc2 ISSUE-2 defense-in-depth: if stdin closes mid-prompt
                // (TTY check passed but EOF/fail now), exit instead of looping.
                if (std::cin.eof() || std::cin.fail()) {
                    std::cerr << std::endl
                              << "ERROR: stdin closed during wallet setup. Aborting." << std::endl;
                    return 1;
                }

                // Trim whitespace
                size_t start = wallet_choice.find_first_not_of(" \t\r\n");
                size_t end = wallet_choice.find_last_not_of(" \t\r\n");
                if (start != std::string::npos && end != std::string::npos) {
                    wallet_choice = wallet_choice.substr(start, end - start + 1);
                } else {
                    wallet_choice.clear();
                }

                if (wallet_choice == "1" || wallet_choice == "2") {
                    break;  // Valid input
                }
                std::cout << "  Invalid choice. Please enter 1 or 2." << std::endl;
            }

            if (wallet_choice == "2") {
                // Restore from mnemonic
                std::cout << std::endl;
                std::cout << "Enter your 24-word recovery phrase (words separated by spaces):" << std::endl;
                std::cout << std::endl;

                std::string normalized;
                while (true) {
                    std::cout << "> ";
                    std::cout.flush();

                    std::string mnemonic_input;
                    std::getline(std::cin, mnemonic_input);

                    // Normalize the mnemonic (trim, lowercase, collapse spaces)
                    normalized.clear();
                    bool last_was_space = false;
                    for (char c : mnemonic_input) {
                        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                            if (!last_was_space && !normalized.empty()) {
                                normalized += ' ';
                                last_was_space = true;
                            }
                        } else {
                            normalized += std::tolower(c);
                            last_was_space = false;
                        }
                    }
                    // Trim trailing space
                    if (!normalized.empty() && normalized.back() == ' ') {
                        normalized.pop_back();
                    }

                    // Count words
                    int word_count = 0;
                    if (!normalized.empty()) {
                        word_count = 1;
                        for (char c : normalized) {
                            if (c == ' ') word_count++;
                        }
                    }

                    if (word_count == 24) {
                        break;  // Valid 24-word phrase
                    }

                    if (normalized.empty()) {
                        std::cout << "  Please enter your recovery phrase." << std::endl;
                    } else {
                        std::cout << "  Invalid: Expected 24 words, got " << word_count << ". Please try again." << std::endl;
                    }
                }

                std::cout << std::endl;
                std::cout << "  Restoring wallet from recovery phrase..." << std::endl;

                if (wallet.InitializeHDWallet(normalized, "")) {
                    restored_this_boot = true;
                    std::cout << "  [OK] Wallet restored successfully!" << std::endl;

                    CDilithiumAddress addr = wallet.GetNewHDAddress();
                    std::string addrStr = addr.ToString();
                    std::cout << "  First address: " << addrStr << std::endl;
                    std::cout << std::endl;

                    // Prompt for wallet encryption
                    std::cout << "+==============================================================================+" << std::endl;
                    std::cout << "|                    WALLET ENCRYPTION (RECOMMENDED)                           |" << std::endl;
                    std::cout << "+==============================================================================+" << std::endl;
                    std::cout << "|  Encrypting your wallet adds an extra layer of security.                     |" << std::endl;
                    std::cout << "|  You will need to enter a password to unlock the wallet for transactions.    |" << std::endl;
                    std::cout << "+------------------------------------------------------------------------------+" << std::endl;
                    std::cout << std::endl;

                    std::string encrypt_choice;
                    std::cout << "  Encrypt wallet with password? [Y/n]: ";
                    std::cout.flush();
                    std::getline(std::cin, encrypt_choice);

                    if (encrypt_choice.empty() || encrypt_choice == "Y" || encrypt_choice == "y" ||
                        encrypt_choice == "yes" || encrypt_choice == "YES") {
                        // Prompt for password
                        std::string password1, password2;
                        PassphraseValidator validator;
                        while (true) {
                            std::cout << std::endl;
                            std::cout << "  Enter encryption password (min 8 characters): ";
                            std::cout.flush();
                            std::getline(std::cin, password1);

                            // Validate at prompt level so user gets clear feedback
                            PassphraseValidationResult validation = validator.Validate(password1);
                            if (!validation.is_valid) {
                                std::cout << "  " << validation.error_message << std::endl;
                                continue;
                            }

                            // Show strength tips (advisory, not required)
                            for (const auto& warning : validation.warnings) {
                                std::cout << "  [TIP] " << warning << std::endl;
                            }

                            std::cout << "  Confirm password: ";
                            std::cout.flush();
                            std::getline(std::cin, password2);

                            if (password1 != password2) {
                                std::cout << "  Passwords do not match. Please try again." << std::endl;
                                continue;
                            }
                            break;
                        }

                        std::cout << std::endl;
                        std::cout << "  Encrypting wallet..." << std::endl;
                        if (wallet.EncryptWallet(password1)) {
                            std::cout << "  [OK] Wallet encrypted successfully!" << std::endl;
                            std::cout << "       You will need this password to unlock the wallet." << std::endl;
                        } else {
                            std::cout << "  [WARN] Failed to encrypt wallet. Continuing without encryption." << std::endl;
                            std::cout << "         You can encrypt later with 'encryptwallet' RPC command." << std::endl;
                        }
                        std::cout << std::endl;
                    } else {
                        std::cout << "  [INFO] Wallet not encrypted. You can encrypt later with 'encryptwallet' RPC." << std::endl;
                        std::cout << std::endl;
                    }
                } else {
                    std::cerr << "  ERROR: Failed to restore wallet. Check your recovery phrase." << std::endl;
                    return 1;
                }
            } else {  // wallet_choice == "1"
            // Create new wallet
            std::cout << "  Generating HD wallet with 24-word recovery phrase..." << std::endl;
            std::string mnemonic;
            if (wallet.GenerateHDWallet(mnemonic, "")) {
                // Display mnemonic prominently - this is CRITICAL for user to backup
                // BUG #97 FIX: Use ASCII box characters for Windows compatibility
                std::cout << std::endl;
                std::cout << "+==============================================================================+" << std::endl;
                std::cout << "|              IMPORTANT: YOUR 24-WORD RECOVERY PHRASE                        |" << std::endl;
                std::cout << "+==============================================================================+" << std::endl;
                std::cout << "|  Write these words on paper and store in a safe place.                      |" << std::endl;
                std::cout << "|  This is the ONLY way to recover your wallet if you lose access.            |" << std::endl;
                std::cout << "|  NEVER share this phrase with anyone or store it digitally.                 |" << std::endl;
                std::cout << "+------------------------------------------------------------------------------+" << std::endl;

                // Parse and display words in a formatted grid (6 words per line)
                std::istringstream iss(mnemonic);
                std::vector<std::string> words;
                std::string word;
                while (iss >> word) {
                    words.push_back(word);
                }

                for (size_t i = 0; i < words.size(); i += 6) {
                    std::cout << "|  ";
                    for (size_t j = i; j < std::min(i + 6, words.size()); ++j) {
                        // Format: "NN.word      " (right-pad word to 10 chars)
                        std::ostringstream entry;
                        entry << (j + 1) << "." << std::setw(10) << std::left << words[j];
                        std::cout << std::setw(13) << std::left << entry.str();
                    }
                    // Pad remaining space to fill the row
                    size_t printed = std::min(size_t(6), words.size() - i);
                    for (size_t k = printed; k < 6; ++k) {
                        std::cout << "             ";  // 13 chars padding per missing word
                    }
                    std::cout << "|" << std::endl;
                }

                std::cout << "+==============================================================================+" << std::endl;
                std::cout << std::endl;
                std::cout << "  [OK] HD Wallet created successfully!" << std::endl;
                std::cout << std::endl;

                // Display the wallet's primary address (same one shown by check-wallet-balance)
                auto walletAddresses = wallet.GetAddresses();
                CDilithiumAddress addr = walletAddresses.empty() ? wallet.GetNewAddress() : walletAddresses[0];
                std::string addrStr = addr.ToString();

                // SECURITY: Seed phrase is displayed on screen only — never saved to disk.
                // Users must write it down on paper. Digital copies are a theft vector.

                std::cout << "+==============================================================================+" << std::endl;
                std::cout << "|              YOUR MINING WALLET                                             |" << std::endl;
                std::cout << "+------------------------------------------------------------------------------+" << std::endl;
                std::cout << "|  All mining rewards go to your wallet. You control them with your seed.     |" << std::endl;
                std::cout << "|                                                                              |" << std::endl;
                std::cout << "|  PRIVACY MODE (Default):                                                     |" << std::endl;
                std::cout << "|  - Each mined block uses a NEW address from your wallet                     |" << std::endl;
                std::cout << "|  - This prevents others from tracking your total mining income              |" << std::endl;
                std::cout << "|  - All addresses belong to YOU - check balance with 'getbalance' RPC        |" << std::endl;
                std::cout << "|                                                                              |" << std::endl;
                std::cout << "|  FIXED ADDRESS MODE (Optional):                                              |" << std::endl;
                std::cout << "|  - Use --mining-address=Dxxx to send ALL rewards to one address             |" << std::endl;
                std::cout << "|  - Useful for: pools, public transparency, or personal preference           |" << std::endl;
                std::cout << "|  - Less private: anyone can see your total mining income                    |" << std::endl;
                std::cout << "|                                                                              |" << std::endl;
                std::cout << "|  Example address from your wallet:                                          |" << std::endl;
                std::cout << "|  " << addrStr << std::string(76 - addrStr.length(), ' ') << "|" << std::endl;
                std::cout << "+==============================================================================+" << std::endl;
                std::cout << std::endl;

                // CRITICAL: Pause to let user write down recovery phrase
                std::cout << "+==============================================================================+" << std::endl;
                std::cout << "|  IMPORTANT: Have you written down your 24-word recovery phrase?             |" << std::endl;
                std::cout << "|                                                                              |" << std::endl;
                std::cout << "|  This is your ONLY backup. If you lose it, your funds are GONE FOREVER.     |" << std::endl;
                std::cout << "|  Store it safely on PAPER - never digitally!                                |" << std::endl;
                std::cout << "+==============================================================================+" << std::endl;
                std::cout << std::endl;

                // Require explicit Y confirmation to ensure user has read and saved the phrase
                std::string confirm;
                while (true) {
                    std::cout << "  >>> Type 'Y' to confirm you have saved your recovery phrase: ";
                    std::cout.flush();
                    std::getline(std::cin, confirm);
                    if (confirm == "Y" || confirm == "y" || confirm == "yes" || confirm == "YES") {
                        break;
                    }
                    std::cout << "  Please type 'Y' to confirm. Your recovery phrase is critical!" << std::endl;
                }
                std::cout << std::endl;

                // Prompt for wallet encryption
                std::cout << "+==============================================================================+" << std::endl;
                std::cout << "|                    WALLET ENCRYPTION (RECOMMENDED)                           |" << std::endl;
                std::cout << "+==============================================================================+" << std::endl;
                std::cout << "|  Encrypting your wallet adds an extra layer of security.                     |" << std::endl;
                std::cout << "|  You will need to enter a password to unlock the wallet for transactions.    |" << std::endl;
                std::cout << "+------------------------------------------------------------------------------+" << std::endl;
                std::cout << std::endl;

                std::string encrypt_choice;
                std::cout << "  Encrypt wallet with password? [Y/n]: ";
                std::cout.flush();
                std::getline(std::cin, encrypt_choice);

                if (encrypt_choice.empty() || encrypt_choice == "Y" || encrypt_choice == "y" ||
                    encrypt_choice == "yes" || encrypt_choice == "YES") {
                    // Prompt for password
                    std::string password1, password2;
                    while (true) {
                        std::cout << std::endl;
                        std::cout << "  Enter encryption password (min 8 characters): ";
                        std::cout.flush();
                        std::getline(std::cin, password1);

                        if (password1.length() < 8) {
                            std::cout << "  Password too short. Please use at least 8 characters." << std::endl;
                            continue;
                        }

                        std::cout << "  Confirm password: ";
                        std::cout.flush();
                        std::getline(std::cin, password2);

                        if (password1 != password2) {
                            std::cout << "  Passwords do not match. Please try again." << std::endl;
                            continue;
                        }
                        break;
                    }

                    std::cout << std::endl;
                    std::cout << "  Encrypting wallet..." << std::endl;
                    if (wallet.EncryptWallet(password1)) {
                        std::cout << "  [OK] Wallet encrypted successfully!" << std::endl;
                        std::cout << "       You will need this password to unlock the wallet." << std::endl;
                    } else {
                        std::cout << "  [WARN] Failed to encrypt wallet. Continuing without encryption." << std::endl;
                    }
                    std::cout << std::endl;
                } else {
                    std::cout << "  [INFO] Wallet not encrypted. You can encrypt later with 'encryptwallet' RPC." << std::endl;
                    std::cout << std::endl;
                }

                std::cout << "  [OK] Continuing with node startup..." << std::endl;
                std::cout << std::endl;
            } else {
                // Fallback to legacy key generation if HD fails
                std::cerr << "  WARNING: HD wallet generation failed, using legacy key" << std::endl;
                wallet.GenerateNewKey();
                CDilithiumAddress addr = wallet.GetNewAddress();
                std::cout << "  [OK] Initial address (legacy): " << addr.ToString() << std::endl;
            }
            }  // end else (create new wallet)
            }  // end else (interactive mode - not command line restore)
        }

        // Enable auto-save (CRITICAL: must be done after Load or key generation)
        wallet.SetWalletFile(wallet_path);
        std::cout << "  [OK] Auto-save enabled" << std::endl;
        std::cout.flush();

        // BUG #56 FIX: Register wallet callbacks with chain state (Bitcoin Core pattern)
        // Wallet will receive blockConnected/blockDisconnected notifications automatically
        // IBD OPTIMIZATION: Pass hash to avoid RandomX recomputation in wallet
        g_chainstate.RegisterBlockConnectCallback([&wallet](const CBlock& block, int height, const uint256& hash) {
            wallet.blockConnected(block, height, hash);
        });
        g_chainstate.RegisterBlockDisconnectCallback([&wallet](const CBlock& block, int height, const uint256& hash) {
            wallet.blockDisconnected(block, height, hash);
        });
        std::cout << "  [OK] Registered chain notification callbacks" << std::endl;
        std::cout.flush();

        // BUG #56 FIX: Incremental rescan based on best block pointer (Bitcoin Core pattern)
        int32_t wallet_height = wallet.GetBestBlockHeight();
        int chain_height = g_chainstate.GetHeight();
        std::cout << "  Wallet best block: " << wallet_height << ", Chain height: " << chain_height << std::endl;
        std::cout.flush();

        // WAL-1: after a recovery-phrase restore (or --rescan) first discover every
        // used receive/change address (gap limit 20) from the UTXO set, THEN scan
        // the chain from genesis so the discovered addresses' history is found.
        const WalletRescan::SyncResult wallet_sync = WalletRescan::SyncWalletAtLoad(wallet, utxo_set, g_chainstate, blockchain, restored_this_boot, config.rescan, wallet_height, chain_height);
        std::cout.flush();
        if (wallet_sync.mode == WalletRescan::SyncMode::FULL) {
            if (wallet_sync.scanOk) {
                unsigned int height = static_cast<unsigned int>(chain_height);
                // BUG #114 FIX: Use GetAvailableBalance() for consistency with RPC
                // Previously used GetBalance() - GetImmatureBalance() which could differ
                int64_t mature = wallet.GetAvailableBalance(utxo_set, height);
                int64_t immature = wallet.GetImmatureBalance(utxo_set, height);
                int64_t total = mature + immature;
                std::cout << "  [OK] Full scan complete" << std::endl;
                std::cout << "       Mature (spendable): " << std::fixed << std::setprecision(8)
                          << (static_cast<double>(mature) / 100000000.0) << " DIL" << std::endl;
                std::cout << "       Immature (coinbase): " << std::fixed << std::setprecision(8)
                          << (static_cast<double>(immature) / 100000000.0) << " DIL" << std::endl;
                std::cout << "       Total: " << std::fixed << std::setprecision(8)
                          << (static_cast<double>(total) / 100000000.0) << " DIL" << std::endl;
                std::cout.flush();
            } else {
                std::cerr << "  WARNING: Rescan failed" << std::endl;
            }
        } else if (wallet_sync.mode == WalletRescan::SyncMode::INCREMENTAL) {
            // Incremental rescan ran inside SyncWalletAtLoad: only blocks since the wallet's last sync
            if (wallet_sync.scanOk) {
                unsigned int height = static_cast<unsigned int>(chain_height);
                // BUG #114 FIX: Use GetAvailableBalance() for consistency with RPC
                int64_t mature = wallet.GetAvailableBalance(utxo_set, height);
                int64_t immature = wallet.GetImmatureBalance(utxo_set, height);
                int64_t total = mature + immature;
                std::cout << "  [OK] Incremental scan complete" << std::endl;
                std::cout << "       Mature (spendable): " << std::fixed << std::setprecision(8)
                          << (static_cast<double>(mature) / 100000000.0) << " DIL" << std::endl;
                std::cout << "       Immature (coinbase): " << std::fixed << std::setprecision(8)
                          << (static_cast<double>(immature) / 100000000.0) << " DIL" << std::endl;
                std::cout << "       Total: " << std::fixed << std::setprecision(8)
                          << (static_cast<double>(total) / 100000000.0) << " DIL" << std::endl;
                std::cout.flush();
            } else {
                std::cerr << "  WARNING: Rescan failed" << std::endl;
            }
        } else {
            // wallet_height == chain_height: Already synced, no scan needed
            unsigned int height = static_cast<unsigned int>(chain_height);
            // BUG #114 FIX: Use GetAvailableBalance() for consistency with RPC
            int64_t mature = wallet.GetAvailableBalance(utxo_set, height);
            int64_t immature = wallet.GetImmatureBalance(utxo_set, height);
            int64_t total = mature + immature;
            std::cout << "  [OK] Wallet already synced to chain tip" << std::endl;
            std::cout << "       Mature (spendable): " << std::fixed << std::setprecision(8)
                      << (static_cast<double>(mature) / 100000000.0) << " DIL" << std::endl;
            std::cout << "       Immature (coinbase): " << std::fixed << std::setprecision(8)
                      << (static_cast<double>(immature) / 100000000.0) << " DIL" << std::endl;
            std::cout << "       Total: " << std::fixed << std::setprecision(8)
                      << (static_cast<double>(total) / 100000000.0) << " DIL" << std::endl;
            std::cout.flush();
        }

        // Save wallet if newly created
        if (!wallet_loaded) {
            if (wallet.Save(wallet_path)) {
                std::cout << "  [OK] New wallet saved" << std::endl;
            } else {
                std::cerr << "  WARNING: Failed to save new wallet" << std::endl;
            }
        }

        // MAINNET FIX: If mining enabled with encrypted wallet, unlock NOW before threads start
        // Must happen BEFORE CConnman starts to avoid log spam during password entry
        if (config.start_mining && wallet.IsCrypted() && wallet.IsLocked()) {
            std::cout << std::endl;
            std::cout << "========================================================================" << std::endl;
            std::cout << "========================================================================" << std::endl;
            std::cout << std::endl;
            std::cout << "+----------------------------------------------------------------------+" << std::endl;
            std::cout << "| WALLET UNLOCK REQUIRED                                               |" << std::endl;
            std::cout << "+----------------------------------------------------------------------+" << std::endl;
            std::cout << std::endl;
            std::cout << "  Your wallet is encrypted. Mining requires wallet access to sign" << std::endl;
            std::cout << "  blocks with your Mining Identity Key (MIK)." << std::endl;
            std::cout << std::endl;
            std::cout << "  NOTE: Password will be visible as you type." << std::endl;
            std::cout << std::endl;

            // Try up to 3 times
            bool unlocked = false;
            for (int attempt = 1; attempt <= 3 && !unlocked; ++attempt) {
                std::cout << "  >>> Enter wallet password (attempt " << attempt << "/3): ";
                std::cout.flush();

                std::string password;
                std::getline(std::cin, password);

                // Trim whitespace
                size_t start = password.find_first_not_of(" \t\r\n");
                size_t end = password.find_last_not_of(" \t\r\n");
                if (start != std::string::npos && end != std::string::npos) {
                    password = password.substr(start, end - start + 1);
                } else {
                    password.clear();
                }

                if (password.empty()) {
                    std::cout << "  Password cannot be empty." << std::endl;
                    continue;
                }

                // Try to unlock (0 timeout = unlock until node stops)
                if (wallet.Unlock(password, 0)) {
                    unlocked = true;
                    std::cout << "  [OK] Wallet unlocked for mining session" << std::endl;
                    std::cout << std::endl;
                } else {
                    std::cout << "  Incorrect password." << std::endl;
                }
            }

            if (!unlocked) {
                std::cerr << std::endl;
                std::cerr << "  ERROR: Failed to unlock wallet after 3 attempts." << std::endl;
                std::cerr << "  Mining requires wallet access for MIK signing." << std::endl;
                std::cerr << "  Options:" << std::endl;
                std::cerr << "    1. Restart node and enter correct password" << std::endl;
                std::cerr << "    2. Unlock via RPC: walletpassphrase <password> <timeout>" << std::endl;
                std::cerr << "    3. Run without --mine flag and unlock later" << std::endl;
                std::cerr << std::endl;
                std::cerr << "  Continuing without mining..." << std::endl;
                config.start_mining = false;
                g_node_state.mining_enabled = false;
            }
        }

        // LP-7 L1 (opt-in --require-seed-migration, default OFF): when the operator
        // has opted in, REFUSE to mine while the HD seed is still plaintext-at-rest.
        // (Unlocking above normally drives the one-time v7 migration and clears this;
        // we still gate here for the case it did not complete — e.g. unlock failed, or
        // migration could not persist.) Default OFF preserves the warn-only behavior:
        // the operator is surfaced the state but not blocked.
        if (config.require_seed_migration && config.start_mining && wallet.NeedsSeedMigration()) {
            std::cerr << std::endl;
            std::cerr << "  ERROR (--require-seed-migration): wallet HD seed is still stored" << std::endl;
            std::cerr << "  UNENCRYPTED at rest (fixed bug LP-7). Refusing to mine." << std::endl;
            std::cerr << "  Unlock the wallet ONCE to complete the one-time security upgrade:" << std::endl;
            std::cerr << "    walletpassphrase <password> <timeout>" << std::endl;
            std::cerr << "  Then restart with --mine. (Omit --require-seed-migration to run" << std::endl;
            std::cerr << "  in warn-only mode.)" << std::endl;
            std::cerr << std::endl;
            config.start_mining = false;
            g_node_state.mining_enabled = false;
        }

        }  // end else (!relay_only)

        // =========================================================================
        // DFMP v2.0: Register block connect/disconnect callbacks for fair mining protocol
        // CRITICAL: Must run for ALL modes (including relay-only) because:
        //   1. Relay-only nodes still validate blocks
        //   2. Block validation requires MIK identity lookup
        //   3. Identity DB must be populated during ConnectTip
        // Previously this was inside the wallet block, causing relay-only nodes to fail
        // MIK validation after checkpoint (Bug #251)
        // =========================================================================
        g_chainstate.RegisterBlockConnectCallback([](const CBlock& block, int height, const uint256& hash) {
            // Get DFMP activation height from chain params
            int activationHeight = Dilithion::g_chainParams ? Dilithion::g_chainParams->dfmpActivationHeight : 0;

            // Only process blocks after DFMP activation
            if (height >= activationHeight && !block.vtx.empty()) {
                // Deserialize block transactions to get coinbase
                CBlockValidator validator;
                std::vector<CTransactionRef> transactions;
                std::string error;

                if (validator.DeserializeBlockTransactions(block, transactions, error) && !transactions.empty()) {
                    // DFMP v2.0: Parse MIK from coinbase scriptSig
                    const CTransaction& coinbaseTx = *transactions[0];
                    const std::vector<uint8_t>& scriptSig = coinbaseTx.vin[0].scriptSig;

                    DFMP::CMIKScriptData mikData;
                    if (DFMP::ParseMIKFromScriptSig(scriptSig, mikData) && !mikData.identity.IsNull()) {
                        DFMP::Identity identity = mikData.identity;

                        // Record first-seen height if this is a new identity
                        if (DFMP::g_identityDb && !DFMP::g_identityDb->Exists(identity)) {
                            DFMP::g_identityDb->SetFirstSeen(identity, height);
                        }

                        // Store MIK public key on registration (first block with this MIK)
                        if (mikData.isRegistration && DFMP::g_identityDb) {
                            if (!DFMP::g_identityDb->HasMIKPubKey(identity)) {
                                DFMP::g_identityDb->SetMIKPubKey(identity, mikData.pubkey);
                            }
                            // Phase 1.5: warm the in-memory pubkey cache from the
                            // canonical block-connect path so signed-DNA verifies don't
                            // pay a LevelDB read on first use. Cache is internally
                            // idempotent on duplicate inserts.
                            if (g_node_context.mik_pubkey_cache) {
                                std::array<uint8_t, 20> mikArr{};
                                std::memcpy(mikArr.data(), identity.data, 20);
                                g_node_context.mik_pubkey_cache->Insert(mikArr, mikData.pubkey);
                            }
                        }

                        // Update heat tracker
                        if (DFMP::g_heatTracker) {
                            DFMP::g_heatTracker->OnBlockConnected(height, identity);
                        }

                        // DFMP v3.0: Track payout address heat
                        if (DFMP::g_payoutHeatTracker && !coinbaseTx.vout.empty()) {
                            DFMP::Identity payoutId = DFMP::DeriveIdentityFromScript(
                                coinbaseTx.vout[0].scriptPubKey);
                            DFMP::g_payoutHeatTracker->OnBlockConnected(height, payoutId);
                        }

                        // DFMP v3.0: Track last-mined height for dormancy
                        if (DFMP::g_identityDb) {
                            DFMP::g_identityDb->SetLastMined(mikData.identity, height);
                        }
                    }
                }
            }
        });

        g_chainstate.RegisterBlockDisconnectCallback([](const CBlock& block, int height, const uint256& hash) {
            // Update heat tracker on disconnect (reorg)
            // Note: Identity DB removal happens in chain.cpp DisconnectTip (first-seen gated)
            if (DFMP::g_heatTracker) {
                DFMP::g_heatTracker->OnBlockDisconnected(height);
            }

            // DFMP v3.0: Disconnect payout address heat
            if (DFMP::g_payoutHeatTracker) {
                DFMP::g_payoutHeatTracker->OnBlockDisconnected(height);
            }
        });
        std::cout << "  [OK] DFMP chain notification callbacks registered" << std::endl;

        // =========================================================================
        // Session accepted-blocks counter: mirror the canonical chain.
        //
        // Increment when a block connects whose coinbase MIK == ours.
        // Decrement when a block with our MIK disconnects (reorg).
        // Resets on process start — the wallet's tx history is the source of
        // truth for lifetime.
        // =========================================================================
        g_chainstate.RegisterBlockConnectCallback([&wallet](const CBlock& block, int /*height*/, const uint256& /*hash*/) {
            if (!g_node_state.rpc_server) return;
            DFMP::Identity ourMik = wallet.GetMIKIdentity();
            if (ourMik.IsNull()) return;
            std::array<uint8_t, 20> blockMik{};
            if (!ExtractCoinbaseMIKIdentity(block, blockMik)) return;
            if (std::memcmp(blockMik.data(), ourMik.data, 20) == 0) {
                g_node_state.rpc_server->IncrementAcceptedSession();
            }
        });
        g_chainstate.RegisterBlockDisconnectCallback([&wallet](const CBlock& block, int /*height*/, const uint256& /*hash*/) {
            if (!g_node_state.rpc_server) return;
            DFMP::Identity ourMik = wallet.GetMIKIdentity();
            if (ourMik.IsNull()) return;
            std::array<uint8_t, 20> blockMik{};
            if (!ExtractCoinbaseMIKIdentity(block, blockMik)) return;
            if (std::memcmp(blockMik.data(), ourMik.data, 20) == 0) {
                g_node_state.rpc_server->DecrementAcceptedSession();
            }
        });
        std::cout << "  [OK] Session accepted-blocks callbacks registered" << std::endl;

        // =========================================================================
        // VDF: Register block connect/disconnect callbacks for cooldown tracker.
        //
        // Fires for ALL blocks (self-mined and peer-received) via ConnectTip/
        // DisconnectTip in chain.cpp.  Only VDF blocks are processed.
        // Must run for ALL modes (including relay-only) so that the cooldown
        // tracker state is accurate on every node.
        // =========================================================================
        g_chainstate.RegisterBlockConnectCallback([](const CBlock& block, int height, const uint256& hash) {
            if (!block.IsVDFBlock()) return;
            if (g_node_context.cooldown_tracker) {
                std::array<uint8_t, 20> mikId{};
                if (ExtractCoinbaseMIKIdentity(block, mikId)) {
                    g_node_context.cooldown_tracker->OnBlockConnected(height, mikId);
                }
            }
        });

        g_chainstate.RegisterBlockDisconnectCallback([](const CBlock& block, int height, const uint256& hash) {
            if (!block.IsVDFBlock()) return;
            if (g_node_context.cooldown_tracker) {
                g_node_context.cooldown_tracker->OnBlockDisconnected(height);
            }
        });
        std::cout << "  [OK] VDF cooldown chain notification callbacks registered" << std::endl;

        // =========================================================================
        // v4.0.17: Deferred BLOCK CONFIRMED / BLOCK ORPHANED notifications.
        //
        // The previous "BLOCK CONFIRMED!" message fired at submit time when our
        // mined block became the chain tip. While DIL (RandomX) is far less
        // reorg-prone than DilV, brief same-height races still occur. The
        // user-experience contract is "if we say CONFIRMED, the block is settled".
        // We queue the win at submit time and only print CONFIRMED once a child
        // block has been connected on top. If the pending block is no longer
        // ancestor of the new tip at its height (a reorg displaced it), we fire
        // BLOCK ORPHANED instead.
        // =========================================================================
        g_chainstate.RegisterBlockConnectCallback([](const CBlock& /*block*/, int height, const uint256& /*hash*/) {
            std::lock_guard<std::mutex> lock(g_pendingMinerWinsMutex);
            auto it = g_pendingMinerWins.begin();
            while (it != g_pendingMinerWins.end()) {
                if (it->height >= height) { ++it; continue; }  // not yet settled

                CBlockIndex* tip    = g_chainstate.GetTip();
                CBlockIndex* ourIdx = g_chainstate.GetBlockIndex(it->blockHash);
                bool isCanonical = false;
                if (ourIdx && tip) {
                    CBlockIndex* ancestor = tip->GetAncestor(it->height);
                    isCanonical = (ancestor == ourIdx);
                }

                if (isCanonical) {
                    std::cout << std::endl
                              << "======================================" << std::endl
                              << "  BLOCK CONFIRMED!" << std::endl
                              << "  Height: " << it->height << std::endl
                              << "======================================" << std::endl;
                } else {
                    std::cout << std::endl
                              << "======================================" << std::endl
                              << "  BLOCK NOT SELECTED" << std::endl
                              << "  Another miner's block won at height "
                              << it->height << "." << std::endl
                              << "  This is normal - better luck next block!" << std::endl
                              << "======================================" << std::endl;
                }
                it = g_pendingMinerWins.erase(it);
            }
        });
        std::cout << "  [OK] Deferred mining-outcome callback registered" << std::endl;

        // Digital DNA: Behavioral profile + trust scoring block hook
        g_chainstate.RegisterBlockConnectCallback([](const CBlock& block, int height, const uint256& hash) {
            int dnaAct = Dilithion::g_chainParams ?
                Dilithion::g_chainParams->digitalDnaActivationHeight : 999999999;
            if (height < dnaAct) return;

            // Behavioral profile hook
            auto collector = g_node_context.GetDNACollector();
            if (collector) {
                collector->on_block_received(static_cast<uint32_t>(height));
            }

            // Trust scoring: heartbeat for registered miners
            if (g_node_context.trust_manager && g_node_context.dna_registry) {
                std::array<uint8_t, 20> minerAddr{};
                if (ExtractCoinbaseAddress(block, minerAddr) &&
                    g_node_context.dna_registry->is_registered(minerAddr)) {
                    g_node_context.trust_manager->on_heartbeat_success(
                        minerAddr, static_cast<uint32_t>(height));
                }

                // Block relay credit for our own registered identity.
                // Cheap address-only accessor — NOT the full get_dna() (~440KB deep-copy).
                // Same hot-path allocator-churn fix as dilv-node (DIL churns slower, but
                // the waste — copying 440KB to read a 20-byte address — is identical).
                if (collector) {
                    auto my_addr = collector->get_address_if_ready();
                    if (my_addr && g_node_context.dna_registry->is_registered(*my_addr)) {
                        g_node_context.trust_manager->on_block_relayed(
                            *my_addr, static_cast<uint32_t>(height));
                    }
                }
            }

            // Phase 2: Trigger DNA verification for new registrations
            // When a miner's DNA is first registered, selected verifiers initiate challenges
            if (g_node_context.verification_manager && g_node_context.dna_registry) {
                // Check if this block contains a new DNA registration
                // (Look for MIK in coinbase that just registered in trust scoring above)
                std::array<uint8_t, 20> minerMik{};
                CBlockValidator validator_v;
                std::vector<CTransactionRef> txs_v;
                std::string err_v;
                if (validator_v.DeserializeBlockTransactions(block, txs_v, err_v) && !txs_v.empty()) {
                    DFMP::CMIKScriptData mikData_v;
                    if (DFMP::ParseMIKFromScriptSig(txs_v[0]->vin[0].scriptSig, mikData_v)) {
                        if (mikData_v.isRegistration) {
                            // New MIK registration — trigger verification
                            std::copy(mikData_v.identity.data,
                                      mikData_v.identity.data + 20, minerMik.begin());
                            std::array<uint8_t, 32> blockHash{};
                            std::copy(hash.begin(), hash.begin() + 32, blockHash.begin());
                            g_node_context.verification_manager->OnNewRegistration(
                                minerMik, static_cast<uint32_t>(height), blockHash);
                        }
                    }
                }
            }

            // DNA commitment soft integrity check (VDF blocks post-activation)
            int dnaCommitAct = Dilithion::g_chainParams ?
                Dilithion::g_chainParams->dnaCommitmentActivationHeight : 999999999;
            if (height >= dnaCommitAct && block.IsVDFBlock() && g_node_context.dna_registry) {
                CBlockValidator validator;
                std::vector<CTransactionRef> txs;
                std::string err;
                if (validator.DeserializeBlockTransactions(block, txs, err) && !txs.empty()) {
                    DFMP::CMIKScriptData mikData;
                    if (DFMP::ParseMIKFromScriptSig(txs[0]->vin[0].scriptSig, mikData)) {
                        if (mikData.has_dna_hash) {
                            std::array<uint8_t, 20> mikArr{};
                            std::copy(mikData.identity.data, mikData.identity.data + 20, mikArr.begin());
                            auto existing = g_node_context.dna_registry->get_identity_by_mik(mikArr);
                            if (existing) {
                                auto localHash = existing->hash();
                                // Mismatch is EXPECTED with the current DNA maturity (per-node
                                // behavioural registries legitimately disagree — the reason
                                // dnaHashEnforcementHeight is disabled) and it fires on a large
                                // fraction of blocks, so it is noise for operators, not signal.
                                // Verbose-only; the DNA reliability review is
                                // tracked on the operations board.
                                if (localHash != mikData.dna_hash &&
                                    g_verbose.load(std::memory_order_relaxed)) {
                                    std::cout << "[DNA] Block " << height
                                              << ": DNA commitment mismatch for MIK (soft check, not rejected)"
                                              << std::endl;
                                }
                            }
                        }
                    }
                }
            }
        });

        // HOSTLOOP C5: give each stamped child of the active tip one full connect under the rules this release
        // applies. Once, on this thread, after the last block-connect callback and before the network starts, so
        // nothing else can move the chain while it runs; g_node_context.sync_coordinator is still unset here.
        (void)RejudgeStampedTipChildren(g_node_context, blockchain, g_chainstate);

        // TEST-ONLY: DILITHION_TEST_LOG_DEBUG=1 raises the log level to DEBUG before the network starts.
        if (TestLogDebugRequested(std::getenv("DILITHION_TEST_LOG_DEBUG"))) {
            CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_DEBUG);
            LogPrintf(ALL, INFO, "DILITHION_TEST_LOG_DEBUG=1: log level raised to DEBUG (test run)\n");
        }

        // TEST-ONLY: DILITHION_TEST_DNA_PUSH_SECS changes the DNA re-broadcast interval; say so once.
        if (DnaPushIntervalSecs() != DNA_PUSH_DEFAULT_SECS) {
            LogPrintf(ALL, INFO, "DILITHION_TEST_DNA_PUSH_SECS: DNA broadcast interval is %lld seconds (test run)\n",
                      static_cast<long long>(DnaPushIntervalSecs()));
        }

        // NOW start CConnman (after all interactive wallet prompts are complete)
        // This runs for BOTH normal mode and relay-only mode
        // CRITICAL: Must be after wallet init to prevent network log spam during interactive prompts
        if (!g_node_context.connman->Start(*g_node_context.peer_manager, message_processor, connman_opts)) {
            std::cerr << "Failed to start CConnman" << std::endl;
            return 1;
        }

        // Set external IP if we have one (for advertising to peers)
        if (!effectiveExternalIP.empty()) {
            g_node_context.connman->SetExternalIP(effectiveExternalIP);
        }

        std::cout << "  [OK] P2P networking started" << std::endl;

        // BUG #275: Start resource monitor to prevent OOM crashes
        CResourceMonitor resource_monitor;
        size_t mem_limit = resource_monitor.AutoDetectMemoryLimit(0.85);
        resource_monitor.SetCleanupCallback([](int level) {
            if (level >= 2) {
                if (g_node_context.orphan_manager) {
                    g_node_context.orphan_manager->Clear();
                }
                if (g_node_context.headers_manager) {
                    g_node_context.headers_manager->PruneOrphanedHeaders();
                    g_node_context.headers_manager->ClearRejectedHashes();
                }
            } else if (level == 1) {
                if (g_node_context.orphan_manager) {
                    g_node_context.orphan_manager->EraseExpiredOrphans();
                }
                if (g_node_context.headers_manager) {
                    g_node_context.headers_manager->PruneOrphanedHeaders();
                }
            }
        });
        resource_monitor.Start();
        g_resource_monitor = &resource_monitor;
        std::cout << "  [OK] Resource monitor started (" << (mem_limit / (1024 * 1024)) << "MB limit, 85% of system RAM)" << std::endl;

        // Set up block found callback to save mined blocks and credit wallet
        miner.SetBlockFoundCallback([&blockchain, &wallet, &utxo_set](const CBlock& block) {
            // CRITICAL: Check shutdown flag FIRST to prevent database corruption during shutdown
            if (!g_node_state.running) {
                // Shutting down - discard this block to prevent race condition
                return;
            }

            uint256 blockHash = block.GetHash();
            std::cout << std::endl;
            std::cout << "======================================" << std::endl;
            std::cout << "  BLOCK SUBMITTED" << std::endl;
            std::cout << "  Waiting for network confirmation..." << std::endl;
            std::cout << "======================================" << std::endl;
            std::cout << "Block hash: " << blockHash.GetHex() << std::endl;
            std::cout << "Block time: " << block.nTime << std::endl;
            std::cout << "Nonce: " << block.nNonce << std::endl;
            // CID 1675194 FIX: Save and restore ostream format state to prevent affecting subsequent output
            std::ios_base::fmtflags oldFlags = std::cout.flags();
            std::cout << "Difficulty: 0x" << std::hex << block.nBits;
            std::cout.flags(oldFlags);  // Restore original format flags
            std::cout << std::endl;
            std::cout << "======================================" << std::endl;
            std::cout << std::endl;

            // BUG #84 FIX: Extract coinbase from actual block, not global
            // Race condition: g_currentCoinbase might be overwritten by template updates
            // before the block is found, causing hash mismatch between wallet and UTXO set
            CTransactionRef coinbase;
            {
                CBlockValidator validator;
                std::vector<CTransactionRef> transactions;
                std::string error;
                if (validator.DeserializeBlockTransactions(block, transactions, error) && !transactions.empty()) {
                    coinbase = transactions[0];  // Coinbase is always first transaction
                } else {
                    std::cerr << "[Wallet] ERROR: Failed to deserialize coinbase from block: " << error << std::endl;
                }
            }

            // BUG #95 FIX: Wallet crediting moved to AFTER chain tip decision below
            // Only credit when block actually becomes chain tip, not for orphaned/stale blocks

            // Save block to blockchain database
            if (!blockchain.WriteBlock(blockHash, block)) {
                std::cerr << "[Blockchain] ERROR: Failed to save block to database!" << std::endl;
                return;
            }
            std::cout << "[Blockchain] Block saved to database" << std::endl;

            // Create block index with proper chain linkage
            // HIGH-C001 FIX: Use smart pointer for automatic RAII cleanup
            auto pblockIndex = std::make_unique<CBlockIndex>(block);
            pblockIndex->phashBlock = blockHash;
            // v4.3.3 F14: canonical block-receipt flag-setter (F1 + F7 combined).
            pblockIndex->MarkBlockReceived();

            // Link to parent block
            pblockIndex->pprev = g_chainstate.GetBlockIndex(block.hashPrevBlock);
            if (pblockIndex->pprev == nullptr) {
                std::cerr << "[Blockchain] ERROR: Cannot find parent block "
                          << block.hashPrevBlock.GetHex().substr(0, 16) << "..." << std::endl;
                // HIGH-C001 FIX: No manual delete needed - smart pointer auto-destructs
                return;
            }

            // Calculate height and chain work
            pblockIndex->nHeight = pblockIndex->pprev->nHeight + 1;
            pblockIndex->BuildChainWork();

            std::cout << "[Blockchain] Block index created (height " << pblockIndex->nHeight << ")" << std::endl;

            // Save block index to database
            if (!blockchain.WriteBlockIndex(blockHash, *pblockIndex)) {
                std::cerr << "[Blockchain] ERROR: Failed to save block index" << std::endl;
                // HIGH-C001 FIX: No manual delete needed - smart pointer auto-destructs
                return;
            }

            // Add to chain state memory map (transfer ownership with std::move)
            if (!g_chainstate.AddBlockIndex(blockHash, std::move(pblockIndex))) {
                std::cerr << "[Blockchain] ERROR: Failed to add block to chain state" << std::endl;
                // HIGH-C001 FIX: No manual delete needed - ownership transferred
                return;
            }

            // HIGH-C001 FIX: After move, retrieve pointer from chain state
            CBlockIndex* pblockIndexPtr = g_chainstate.GetBlockIndex(blockHash);
            if (pblockIndexPtr == nullptr) {
                std::cerr << "[Blockchain] CRITICAL ERROR: Block index not found after adding!" << std::endl;
                return;
            }

            // Activate best chain (handles reorg if needed)
            bool reorgOccurred = false;
            if (g_chainstate.ActivateBestChain(pblockIndexPtr, block, reorgOccurred)) {
                if (g_chainstate.GetTip() == pblockIndexPtr) {
                    // v4.0.17: our block became tip. Queue for deferred
                    // CONFIRMED message — only print after a child block has
                    // settled the round, in case a reorg displaces ours.
                    {
                        std::lock_guard<std::mutex> lock(g_pendingMinerWinsMutex);
                        g_pendingMinerWins.push_back({blockHash, pblockIndexPtr->nHeight});
                    }
                    (void)reorgOccurred;

                    // Session accepted-blocks counter is maintained via
                    // RegisterBlockConnectCallback below. Do NOT increment
                    // here or we'd double-count.

                    // BUG #95 FIX: Only credit wallet when block actually becomes chain tip
                    // This prevents crediting for orphaned/stale blocks on competing chains
                    if (coinbase && !coinbase->vout.empty()) {
                        const CTxOut& coinbaseOut = coinbase->vout[0];
                        std::vector<uint8_t> pubkey_hash = WalletCrypto::ExtractPubKeyHash(coinbaseOut.scriptPubKey);
                        std::vector<uint8_t> our_hash = wallet.GetPubKeyHash();

                        if (!pubkey_hash.empty() && pubkey_hash == our_hash) {
                            CDilithiumAddress our_address = wallet.GetNewAddress();
                            wallet.AddTxOut(coinbase->GetHash(), 0, coinbaseOut.nValue, our_address, pblockIndexPtr->nHeight, true);  // true = coinbase

                            double amountDIL = static_cast<double>(coinbaseOut.nValue) / 100000000.0;
                            std::cout << "[Wallet] Coinbase credited: " << std::fixed << std::setprecision(8)
                                      << amountDIL << " DIL (immature for 100 blocks)" << std::endl;

                            // Get current height for maturity calculation
                            unsigned int current_height = static_cast<unsigned int>(g_chainstate.GetHeight());

                            // BUG #114 FIX: Use GetAvailableBalance() for consistency with RPC
                            // Mature balance (spendable) - verified against UTXO set
                            int64_t mature_balance = wallet.GetAvailableBalance(utxo_set, current_height);
                            double matureDIL = static_cast<double>(mature_balance) / 100000000.0;

                            // Immature balance (coinbase not yet mature)
                            int64_t immature_balance = wallet.GetImmatureBalance(utxo_set, current_height);
                            double immatureDIL = static_cast<double>(immature_balance) / 100000000.0;

                            // Total balance
                            int64_t total_balance = mature_balance + immature_balance;
                            double totalDIL = static_cast<double>(total_balance) / 100000000.0;

                            std::cout << "[Wallet] Balance: " << std::fixed << std::setprecision(8)
                                      << matureDIL << " DIL (mature/spendable)" << std::endl;
                            std::cout << "[Wallet]          " << std::fixed << std::setprecision(8)
                                      << immatureDIL << " DIL (immature coinbase)" << std::endl;
                            std::cout << "[Wallet]          " << std::fixed << std::setprecision(8)
                                      << totalDIL << " DIL (total)" << std::endl;
                        }
                    }

                    // BUG #32 FIX: Immediately update mining template for locally mined blocks
                    // BUG #65 FIX: Skip IBD check for locally mined blocks - we KNOW we're at chain tip
                    // because we just mined this block ourselves. The IBD check fails when peers
                    // are connected but haven't completed handshake (version=0), which incorrectly
                    // prevents mining from resuming after finding a block.
                    bool immediate_update_succeeded = false;
                    if (g_node_state.miner && g_node_state.wallet && g_node_state.mining_enabled.load()) {
                        std::cout << "[Mining] Locally mined block became new tip - updating template immediately..." << std::endl;
                        auto templateOpt = BuildMiningTemplate(blockchain, *g_node_state.wallet, false, g_node_state.mining_address_override);
                        if (templateOpt) {
                            g_node_state.miner->UpdateTemplate(*templateOpt);
                            std::cout << "[Mining] Template updated to height " << templateOpt->nHeight << std::endl;
                            immediate_update_succeeded = true;
                        } else {
                            std::cerr << "[Mining] ERROR: Immediate template build failed" << std::endl;
                        }
                    }

                    // Broadcast block to network (P2P block relay) - Using async broadcaster
                    auto connected_peers = g_node_context.peer_manager->GetConnectedPeers();

                    if (!connected_peers.empty()) {
                        // Collect peer IDs with completed handshakes
                        std::vector<int> peer_ids;
                        for (const auto& peer : connected_peers) {
                            if (peer && peer->IsHandshakeComplete()) {
                                peer_ids.push_back(peer->id);
                            }
                        }

                        if (!peer_ids.empty()) {
                            // Phase 4: Sort relay peers by trust score (highest first)
                            if (g_node_context.GetPeerTrustScore) {
                                int chainHeight = g_chainstate.GetHeight();
                                bool trustActive = Dilithion::g_chainParams &&
                                    chainHeight >= Dilithion::g_chainParams->trustWeightedNetworkHeight;
                                if (trustActive) {
                                    std::sort(peer_ids.begin(), peer_ids.end(),
                                        [](int a, int b) {
                                            double ta = g_node_context.GetPeerTrustScore(a);
                                            double tb = g_node_context.GetPeerTrustScore(b);
                                            // Unknown (-1) treated as neutral (50.0)
                                            if (ta < 0) ta = 50.0;
                                            if (tb < 0) tb = 50.0;
                                            return ta > tb;  // Higher trust first
                                        });
                                }
                            }

                            // DEBUG: Log which peers we're broadcasting to
                            if (g_verbose.load(std::memory_order_relaxed)) {
                                std::cout << "[P2P-DEBUG] Broadcasting block to peers: ";
                                for (int id : peer_ids) {
                                    auto peer = g_node_context.peer_manager->GetPeer(id);
                                    std::cout << id;
                                    if (peer) {
                                        std::cout << "(" << peer->addr.ToStringIP() << ")";
                                    }
                                    std::cout << " ";
                                }
                                std::cout << std::endl;
                            }

                            // Queue block broadcast asynchronously (non-blocking!)
                            // BIP 130: Pass header to enable HEADERS vs INV routing by peer preference
                            if (g_node_context.async_broadcaster->BroadcastBlock(blockHash, block, peer_ids)) {
                                std::cout << "[P2P] Queued block broadcast to " << peer_ids.size()
                                          << " peer(s) (async)" << std::endl;
                            } else {
                                std::cerr << "[P2P] ERROR: Failed to queue block broadcast" << std::endl;
                            }
                        } else {
                            std::cout << "[P2P] WARNING: No peers with completed handshakes" << std::endl;
                        }
                    } else {
                        std::cout << "[P2P] WARNING: No connected peers to broadcast block" << std::endl;
                    }

                    // Check if VDF mining should activate for next height.
                    // The immediate update path only updates the RandomX template,
                    // so we must force the main loop handler to run for VDF switching.
                    unsigned int next_h = pblockIndexPtr->nHeight + 1;
                    int vdf_act = Dilithion::g_chainParams ?
                        Dilithion::g_chainParams->vdfActivationHeight : 999999999;
                    if (static_cast<int>(next_h) >= vdf_act) {
                        std::cout << "[Mining] VDF activation height reached (next=" << next_h
                                  << ", activation=" << vdf_act << ") - signaling main loop" << std::endl;
                        g_node_state.new_block_found = true;
                    } else if (!immediate_update_succeeded) {
                        // BUG #65 FIX: Only signal main loop if immediate update failed
                        g_node_state.new_block_found = true;
                    }
                } else {
                    // v4.0.17: print BLOCK NOT SELECTED immediately. We KNOW
                    // we lost right now (block is valid but did not become
                    // tip), so deferring would just hide the outcome behind
                    // the next round's BLOCK CANDIDATE PRODUCED message. Height
                    // label distinguishes from any concurrently-firing deferred
                    // notification for an earlier round.
                    std::cout << std::endl
                              << "======================================" << std::endl
                              << "  BLOCK NOT SELECTED" << std::endl
                              << "  Another miner's block won at height "
                              << pblockIndexPtr->nHeight << "." << std::endl
                              << "  This is normal - better luck next block!" << std::endl
                              << "======================================" << std::endl;
                    g_node_state.new_block_found = true;
                }
            } else {
                std::cerr << "[Blockchain] ERROR: Failed to activate mined block in chain" << std::endl;
            }
        });

        // Set up VDF miner callbacks (same block found handler, plus template provider)
        vdf_miner.SetBlockFoundCallback([&blockchain, &wallet, &utxo_set](const CBlock& block) {
            // Reuse the same block processing logic as RandomX miner.
            // The block found callback above (for RandomX) handles saving, chain activation,
            // wallet crediting, etc. We replicate the reference to the same callback.
            if (!g_node_state.running) return;

            uint256 blockHash = block.GetHash();
            std::cout << "[VDF] Processing mined VDF block: " << blockHash.GetHex().substr(0, 16) << "..." << std::endl;

            // Save block
            if (!blockchain.WriteBlock(blockHash, block)) {
                std::cerr << "[VDF] ERROR: Failed to save block" << std::endl;
                return;
            }

            // Create block index
            auto pblockIndex = std::make_unique<CBlockIndex>(block);
            pblockIndex->phashBlock = blockHash;
            // v4.3.3 F14: canonical block-receipt flag-setter for the DIL
            // local-mining path (F1 + F7 combined).
            pblockIndex->MarkBlockReceived();
            pblockIndex->pprev = g_chainstate.GetBlockIndex(block.hashPrevBlock);
            if (!pblockIndex->pprev) {
                std::cerr << "[VDF] ERROR: Cannot find parent block" << std::endl;
                return;
            }
            pblockIndex->nHeight = pblockIndex->pprev->nHeight + 1;
            pblockIndex->BuildChainWork();

            if (!blockchain.WriteBlockIndex(blockHash, *pblockIndex)) {
                std::cerr << "[VDF] ERROR: Failed to save block index" << std::endl;
                return;
            }

            if (!g_chainstate.AddBlockIndex(blockHash, std::move(pblockIndex))) {
                std::cerr << "[VDF] ERROR: Failed to add block to chain state" << std::endl;
                return;
            }

            CBlockIndex* pblockIndexPtr = g_chainstate.GetBlockIndex(blockHash);
            if (!pblockIndexPtr) return;

            bool reorgOccurred = false;
            if (g_chainstate.ActivateBestChain(pblockIndexPtr, block, reorgOccurred)) {
                if (g_chainstate.GetTip() == pblockIndexPtr) {
                    // v4.0.17: defer the BLOCK CONFIRMED message — queue and
                    // let the deferred-outcome callback print once the round
                    // is settled (see callback registration ~line 5350).
                    {
                        std::lock_guard<std::mutex> lock(g_pendingMinerWinsMutex);
                        g_pendingMinerWins.push_back({blockHash, pblockIndexPtr->nHeight});
                    }
                    std::cout << "[VDF] Block submitted at height "
                              << pblockIndexPtr->nHeight
                              << " - awaiting settlement..." << std::endl;

                    // Session accepted-blocks counter maintained via
                    // RegisterBlockConnectCallback (don't double-count here).

                    // NOTE: Cooldown tracker is now updated via chainstate
                    // RegisterBlockConnectCallback (fires for ALL blocks including
                    // self-mined).  Do NOT call OnBlockConnected here — it would
                    // double-count this block since ConnectTip already fired the
                    // callback above.

                    // BUG FIX: Broadcast VDF block to peers
                    // (Previously missing - VDF blocks were saved locally but never sent to network)
                    if (g_node_context.peer_manager && g_node_context.async_broadcaster) {
                        auto connected_peers = g_node_context.peer_manager->GetConnectedPeers();
                        if (!connected_peers.empty()) {
                            std::vector<int> peer_ids;
                            for (const auto& peer : connected_peers) {
                                if (peer && peer->IsHandshakeComplete()) {
                                    peer_ids.push_back(peer->id);
                                }
                            }
                            // Phase 4: Sort relay peers by trust score (highest first)
                            if (!peer_ids.empty() && g_node_context.GetPeerTrustScore) {
                                int chainHeight = g_chainstate.GetHeight();
                                bool trustActive = Dilithion::g_chainParams &&
                                    chainHeight >= Dilithion::g_chainParams->trustWeightedNetworkHeight;
                                if (trustActive) {
                                    std::sort(peer_ids.begin(), peer_ids.end(),
                                        [](int a, int b) {
                                            double ta = g_node_context.GetPeerTrustScore(a);
                                            double tb = g_node_context.GetPeerTrustScore(b);
                                            // Unknown (-1) treated as neutral (50.0)
                                            if (ta < 0) ta = 50.0;
                                            if (tb < 0) tb = 50.0;
                                            return ta > tb;  // Higher trust first
                                        });
                                }
                            }

                            if (!peer_ids.empty()) {
                                if (g_node_context.async_broadcaster->BroadcastBlock(blockHash, block, peer_ids)) {
                                    std::cout << "[VDF] Queued block broadcast to " << peer_ids.size()
                                              << " peer(s) (async)" << std::endl;
                                } else {
                                    std::cerr << "[VDF] ERROR: Failed to queue block broadcast" << std::endl;
                                }
                            } else {
                                std::cout << "[VDF] WARNING: No peers with completed handshakes" << std::endl;
                            }
                        } else {
                            std::cout << "[VDF] WARNING: No connected peers to broadcast block" << std::endl;
                        }
                    }

                    // Credit wallet
                    CBlockValidator validator;
                    std::vector<CTransactionRef> transactions;
                    std::string error;
                    if (validator.DeserializeBlockTransactions(block, transactions, error) && !transactions.empty()) {
                        auto& coinbase = transactions[0];
                        if (!coinbase->vout.empty()) {
                            std::vector<uint8_t> pubkey_hash = WalletCrypto::ExtractPubKeyHash(coinbase->vout[0].scriptPubKey);
                            std::vector<uint8_t> our_hash = wallet.GetPubKeyHash();
                            if (!pubkey_hash.empty() && pubkey_hash == our_hash) {
                                CDilithiumAddress our_address = wallet.GetNewAddress();
                                wallet.AddTxOut(coinbase->GetHash(), 0, coinbase->vout[0].nValue,
                                               our_address, pblockIndexPtr->nHeight, true);
                            }
                        }
                    }
                }
                g_node_state.new_block_found = true;
            }
        });

        vdf_miner.SetTemplateProvider([&blockchain, &wallet]() -> std::optional<CBlockTemplate> {
            return BuildMiningTemplate(blockchain, wallet, false, g_node_state.mining_address_override);
        });

        // VDF Distribution: Provide current tip's VDF output for pre-submission comparison.
        // GetTip() acquires cs_main internally, so this is thread-safe.
        vdf_miner.SetTipOutputProvider([]() -> std::pair<int, uint256> {
            auto* tip = g_chainstate.GetTip();
            if (!tip) return {-1, uint256()};
            return {tip->nHeight, tip->header.vdfOutput};
        });

        // Phase 2.5: Start P2P networking server
        std::cerr.flush();
        std::cout << "[4/6] Starting P2P networking server..." << std::flush;

        // Set running flag before starting threads
        g_node_state.running = true;
        std::cerr.flush();

        // Initialize socket layer (required for Windows)
        std::cerr.flush();
        CSocketInit socket_init;
        // v4.6.0 lane E: scope-exit quiesce for the local above (its destructor tears the socket layer down; every socket user must stop first).
        NodeQuiesceGuard quiesce_socket_init{NodeContext::DETACH_NONE};
        std::cerr.flush();

        // Phase 5: CConnman handles socket binding and listening internally
        // The old CSocket p2p_socket code is removed - CConnman already bound to port in NodeContext init
        // g_node_state.p2p_socket is no longer used - kept as nullptr for backward compatibility

        std::cout << " ✓" << std::endl;
        std::cout << "  [OK] P2P server listening on port " << config.p2pport << " (CConnman)" << std::endl;

        // Phase 5: CConnman handles accept internally via ThreadSocketHandler
        // No need for separate p2p_thread - accept is handled in CConnman::SocketHandler()
        std::cout << "  [OK] P2P accept handled by CConnman::ThreadSocketHandler" << std::endl;

        // Helper to parse address string (IPv4, IPv6, or hostname) with port
        auto parseAddress = [](const std::string& node_addr, NetProtocol::CAddress& addr) -> bool {
            std::string ip;
            uint16_t port;
            if (!CSock::ParseEndpoint(node_addr, ip, port)) return false;
            if (port < Consensus::MIN_PORT || port > static_cast<uint16_t>(Consensus::MAX_PORT)) return false;
            if (ip == "localhost") ip = "127.0.0.1";
            if (!addr.SetFromString(ip)) return false;
            addr.port = port;
            addr.services = NetProtocol::NODE_NETWORK;
            addr.time = static_cast<uint32_t>(std::time(nullptr) & 0xFFFFFFFF);
            return true;
        };

        // Initiate outbound connections for --connect nodes (manual=true for auto-reconnect)
        if (!config.connect_nodes.empty()) {
            // --connect mode: ONLY connect to specified peers — skip hardcoded seeds + AddrMan.
            // Ported from dilv-node d690e7db (2026-03-25); the shared connman guard existed but
            // dilithion-node never SET the flag, so --connect nodes still reached mainnet seeds
            // (surfaced 2026-08-14 when an isolated test node connected to live seeds in ~20s).
            g_node_context.connman->m_connect_only = true;
            std::cout << "Initiating outbound connections (connect-only mode)..." << std::endl;
            for (const auto& node_addr : config.connect_nodes) {
                std::cout << "  Connecting to " << node_addr << "..." << std::endl;

                NetProtocol::CAddress addr;
                if (!parseAddress(node_addr, addr)) {
                    std::cerr << "    [FAIL] Invalid address: " << node_addr
                              << " (expected ip:port or [ipv6]:port)" << std::endl;
                    continue;
                }

                // Register for auto-reconnect (Bitcoin Core manual connection pattern)
                g_node_context.connman->AddManualNode(addr);

                // Phase 5: Use CConnman to connect (manual=true for eviction protection)
                int peer_id = ConnectAndHandshake(addr, true);
                if (peer_id >= 0) {
                    std::cout << "    [OK] Initiated connection to " << node_addr << " (peer_id=" << peer_id << ", manual)" << std::endl;
                    std::cout << "    [INFO] VERSION will be sent after connection completes" << std::endl;
                } else {
                    std::cout << "    [FAIL] Failed to connect to " << node_addr << " (will auto-reconnect)" << std::endl;
                }
            }
        }

        // Add additional nodes (non-exclusive, manual=true for auto-reconnect)
        if (!config.add_nodes.empty()) {
            std::cout << "Adding additional peer nodes..." << std::endl;
            for (const auto& node_addr : config.add_nodes) {
                std::cout << "  Adding node " << node_addr << "..." << std::endl;

                NetProtocol::CAddress addr;
                if (!parseAddress(node_addr, addr)) {
                    std::cerr << "    [FAIL] Invalid address: " << node_addr
                              << " (expected ip:port or [ipv6]:port)" << std::endl;
                    continue;
                }

                // Register for auto-reconnect (Bitcoin Core manual connection pattern)
                g_node_context.connman->AddManualNode(addr);

                // Phase 5: Use CConnman to initiate connection (manual=true)
                int peer_id = ConnectAndHandshake(addr, true);
                if (peer_id >= 0) {
                    std::cout << "    [OK] Added node " << node_addr << " (peer_id=" << peer_id << ", manual)" << std::endl;
                    std::cout << "    [INFO] VERSION will be sent after connection completes" << std::endl;
                } else {
                    std::cout << "    [FAIL] Failed to add node " << node_addr << " (will auto-reconnect)" << std::endl;
                }
            }
        }

        // Seed node connections are handled by CConnman::ThreadOpenConnections (Phase 1).
        // Removed manual seed connection code that raced with ThreadOpenConnections,
        // causing duplicate connections to each seed node.
        if (config.connect_nodes.empty()) {
            std::cout << "Seed node connections will be established by CConnman..." << std::endl;
        }

        // Phase 5: CConnman handles message receiving internally via ThreadSocketHandler and ThreadMessageHandler
        // No need for separate p2p_recv_thread
        std::cout << "  [OK] P2P receive handled by CConnman::ThreadSocketHandler and ThreadMessageHandler" << std::endl;

        // Launch P2P maintenance thread (ping/pong keepalive, reconnection, score decay)
        // BUG #49 FIX: Add automatic peer reconnection and misbehavior score decay
        // BUG #85 FIX: Add exception handling to prevent std::terminate
        // BUG #88: Windows startup crash fix - wrap thread creation in try/catch
        // Phase 5: Updated to use CConnman instead of CConnectionManager
        std::cerr.flush();
        std::thread p2p_maint_thread;
        // SAME DEFECT CLASS AS THE RANDOMX INIT THREADS, one scope down: this
        // std::thread is joined exactly once, at the bottom of main on the normal
        // shutdown path. Every `return` between here and there — the seed-attestation
        // FATAL a few hundred lines below is a live example, and it fires on any
        // relay whose seed key is plaintext — destroys it while still joinable, and
        // a joinable std::thread destructor calls std::terminate(). Observed: exit 3
        // and "terminate called without an active exception" in place of the
        // intended exit 1. A joiner declared immediately after the thread runs on
        // every path out of this scope; on the normal path the explicit join below
        // has already run and this is a no-op.
        struct MaintThreadJoiner {
            std::thread& t;
            ~MaintThreadJoiner() {
                if (t.joinable()) {
                    g_node_state.running = false;  // break the maintenance loop
                    // EPOCH-WAIT-EXEMPT: MAIN THREAD, SHUTDOWN, AND THE BOUND IS CHECKABLE: the P2P-maintenance thread sleeps in 1 SECOND STEPS and re-tests g_node_state.running each step (see its loop), so this join returns within ~1 s of the flag clearing. ⚠️ The earlier reason was "nothing drains after this" -- true, but unfalsifiable from the site and therefore worthless to the next reader; round-9 F58. The 1 s tick is the fact that can be read and can become false
                    t.join();
                    // v4.6.0 lane E: COMPLETION marker (a CNode* holder has
                    // exited); the unwind-order arm asserts it precedes the
                    // CNode free. A destructor must not throw.
                    try { LogPrintf(ALL, INFO, "[Shutdown] joined: P2P maintenance thread"); } catch (...) {}
                }
            }
        } p2p_maint_joiner{p2p_maint_thread};
        try {
            p2p_maint_thread = std::thread([&feeler_manager]() {
            // Phase 1.1: Wrap thread entry point in try/catch to prevent silent crashes
            try {
                std::cout << "  [OK] P2P maintenance thread started" << std::endl;

                while (g_node_state.running) {
                    try {
                    // Seed reconnection is handled entirely by CConnman::ThreadOpenConnections()
                    // which runs every 60 seconds in a dedicated thread. Do NOT duplicate
                    // that logic here — it caused a TOCTOU race creating 2 outbound connections
                    // per seed, exhausting the per-IP inbound limit and blocking new nodes.

                    // BUG #49: Decay misbehavior scores (reduce by 1 point per minute)
                    // This happens every 30 seconds, so decay by 0.5 points
                    if (g_node_context.peer_manager) {
                        g_node_context.peer_manager->DecayMisbehaviorScores();
                        // Periodic maintenance: evict peers if needed, save peers
                        g_node_context.peer_manager->PeriodicMaintenance();
                    }

                    // Periodic transaction rebroadcast (every 60 seconds)
                    // Only rebroadcast txs older than 2 minutes (already had a chance to propagate).
                    // BATCHED: Send up to 8 txs per cycle as a single INV message per peer
                    // to keep one message per peer per cycle; the receiving side allows 200 INV messages per peer per second.
                    // The batch is the next 8 by txid after a cursor (wrapping), so over successive cycles every waiting tx is reached.
                    {
                        static auto last_tx_rebroadcast = std::chrono::steady_clock::now();
                        static uint256 rebroadcast_cursor;
                        auto now = std::chrono::steady_clock::now();
                        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - last_tx_rebroadcast).count();
                        if (elapsed >= 60) {
                            last_tx_rebroadcast = now;
                            auto* mempool = g_mempool.load();
                            if (mempool && g_node_context.peer_manager && g_node_context.connman && g_node_context.message_processor) {
                                auto txs = mempool->GetUnconfirmedOlderThan(120);
                                if (!txs.empty()) {
                                    const size_t MAX_REBROADCAST = 8;
                                    auto batch = SelectRebroadcastBatch(txs, rebroadcast_cursor, MAX_REBROADCAST);
                                    std::vector<NetProtocol::CInv> inv_vec;
                                    size_t count = 0;
                                    for (const auto& tx : batch) {
                                        inv_vec.push_back(NetProtocol::CInv(NetProtocol::MSG_TX_INV, tx->GetHash()));
                                        if (auto coll = g_node_context.GetDNACollector()) {
                                            auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                                std::chrono::system_clock::now().time_since_epoch()).count();
                                            coll->on_tx_relayed(static_cast<uint64_t>(now_ms));
                                        }
                                        ++count;
                                    }
                                    // Send single batched INV to all peers
                                    if (!inv_vec.empty()) {
                                        CNetMessage inv_msg = g_node_context.message_processor->CreateInvMessage(inv_vec);
                                        auto peers = g_node_context.peer_manager->GetConnectedPeers();
                                        for (const auto& peer : peers) {
                                            if (peer->IsHandshakeComplete() && peer->relay) {
                                                g_node_context.connman->PushMessage(peer->id, inv_msg);
                                            }
                                        }
                                    }
                                    std::cout << "[TX-RELAY] Rebroadcast " << count
                                              << " unconfirmed mempool transaction(s)" << std::endl;
                                }
                            }
                        }
                    }

                    // Digital DNA: Progressive registration (every ~60s)
                    {
                        static auto last_dna_check = std::chrono::steady_clock::now();
                        auto now_dna = std::chrono::steady_clock::now();
                        auto dna_elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                            now_dna - last_dna_check).count();
                        auto dna_coll = g_node_context.GetDNACollector();
                        if (dna_elapsed >= 60 && dna_coll &&
                            g_node_context.dna_registry) {
                            int dnaAct = Dilithion::g_chainParams ?
                                Dilithion::g_chainParams->digitalDnaActivationHeight : 999999999;
                            int curHeight = g_chainstate.GetHeight();
                            if (curHeight >= dnaAct) {
                                last_dna_check = now_dna;
                                auto dna_opt = dna_coll->get_dna();
                                if (dna_opt) {
                                    dna_opt->registration_height = static_cast<uint32_t>(curHeight);
                                    if (!g_node_context.dna_registry->is_registered(dna_opt->address)) {
                                        auto res = g_node_context.dna_registry->register_identity(*dna_opt);
                                        if (res == digital_dna::IDNARegistry::RegisterResult::SUCCESS ||
                                            res == digital_dna::IDNARegistry::RegisterResult::SYBIL_FLAGGED) {
                                            int dims = 3 + (dna_opt->memory ? 1 : 0) +
                                                (dna_opt->clock_drift ? 1 : 0) +
                                                (dna_opt->bandwidth ? 1 : 0) +
                                                (dna_opt->thermal ? 1 : 0) +
                                                (dna_opt->behavioral ? 1 : 0);
                                            std::cout << "[DNA] Registered identity at height "
                                                      << curHeight << " (dims: " << dims
                                                      << ")" << std::endl;
                                            // Initialize trust score for new identity
                                            if (g_node_context.trust_manager) {
                                                g_node_context.trust_manager->on_registration(
                                                    dna_opt->address, static_cast<uint32_t>(curHeight));
                                            }
                                            // Broadcast DNA to all connected peers.
                                            BroadcastDNASample(*dna_opt);
                                        }
                                    } else {
                                        // DNA Propagation Phase 1: drop the "new_dims > old_dims" gate
                                        // that silently discarded same-dim value changes. append_sample
                                        // accepts any non-shrinking sample, archives the old canonical
                                        // to history, and caps history at 100 entries per MIK. On
                                        // successful update, re-broadcast to peers so the network stays
                                        // converged — the original code only broadcast on initial
                                        // registration, which is why bandwidth/drift/perspective coverage
                                        // stuck at 1-15% despite miners collecting the data locally.
                                        auto result = g_node_context.dna_registry->append_sample(*dna_opt);
                                        if (result == digital_dna::IDNARegistry::RegisterResult::UPDATED ||
                                            result == digital_dna::IDNARegistry::RegisterResult::DNA_CHANGED) {
                                            BroadcastDNASample(*dna_opt);
                                            // Phase 5: Apply trust penalty on DNA dimension changes.
                                            // core_dimensions_changed gates on timing >10% or latency
                                            // >20ms — bandwidth/drift/perspective/thermal value changes
                                            // do NOT trigger this path.
                                            if (result == digital_dna::IDNARegistry::RegisterResult::DNA_CHANGED &&
                                                g_node_context.trust_manager) {
                                                int rotationHeight = Dilithion::g_chainParams ?
                                                    Dilithion::g_chainParams->dnaRotationActivationHeight : 999999999;
                                                if (curHeight >= rotationHeight) {
                                                    g_node_context.trust_manager->on_dna_changed(
                                                        dna_opt->address, static_cast<uint32_t>(curHeight));
                                                    std::cout << "[DNA] Core dimensions changed at height " << curHeight
                                                              << " - trust penalty applied (-10)" << std::endl;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Phase 1.5: periodic re-broadcast of our own DNA every 15
                    // minutes, regardless of enrichment. Paired with the signed
                    // envelope + version-gated send in BroadcastDNASample, this
                    // keeps the network converged on our current sample without
                    // requiring a dimension change to trigger broadcast.
                    // Seeds without a wallet MIK still benefit — the unsigned
                    // path still propagates via merge-fill on receivers.
                    {
                        static auto last_dna_push = std::chrono::steady_clock::now();
                        auto now_push = std::chrono::steady_clock::now();
                        auto push_elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                            now_push - last_dna_push).count();
                        if (push_elapsed >= DnaPushIntervalSecs() &&
                            g_node_context.dna_registry &&
                            g_node_context.connman &&
                            g_node_context.message_processor) {
                            auto dna_coll_push = g_node_context.GetDNACollector();
                            if (dna_coll_push) {
                                auto dna_push = dna_coll_push->get_dna();
                                if (dna_push &&
                                    dna_push->mik_identity != std::array<uint8_t, 20>{}) {
                                    last_dna_push = now_push;
                                    BroadcastDNASample(*dna_push);
                                }
                            }
                        }
                    }

                    // Digital DNA Discovery: Request DNA from peers for known miners
                    // Fixed: round-robin across peers, rotating offset to cover all MIKs
                    {
                        static auto last_dna_discovery = std::chrono::steady_clock::now();
                        static size_t dna_disc_offset = 0;
                        auto now_disc = std::chrono::steady_clock::now();
                        auto disc_elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                            now_disc - last_dna_discovery).count();

                        if (disc_elapsed >= 60 && g_node_context.dna_registry &&
                            g_node_context.connman && g_node_context.message_processor) {
                            int dnaActDisc = Dilithion::g_chainParams ?
                                Dilithion::g_chainParams->digitalDnaActivationHeight : 999999999;
                            if (g_chainstate.GetHeight() >= dnaActDisc) {
                                last_dna_discovery = now_disc;
                                // Phase 1.2: source MIKs from dna_registry (always populated
                                // once DNA has been received) unioned with cooldown_tracker
                                // (VDF-only — empty on DIL). Pre-fix, DIL's discovery loop
                                // iterated over an empty cooldown_tracker and never sent a
                                // single dnaireq; bandwidth/clock_drift coverage stayed ~1%.
                                std::vector<std::array<uint8_t, 20>> known_miks =
                                    g_node_context.dna_registry->get_all_miks();
                                if (g_node_context.cooldown_tracker) {
                                    auto ct_miks = g_node_context.cooldown_tracker->GetKnownAddresses();
                                    for (const auto& m : ct_miks) {
                                        bool dup = false;
                                        for (const auto& e : known_miks) {
                                            if (e == m) { dup = true; break; }
                                        }
                                        if (!dup) known_miks.push_back(m);
                                    }
                                }
                                std::vector<int> peer_ids;
                                {
                                    auto nodes = g_node_context.connman->GetNodes();
                                    for (const CNodeRef& n : nodes) {
                                        if (n && n->IsConnected()) peer_ids.push_back(n->id);
                                    }
                                }

                                if (!peer_ids.empty()) {
                                    // Collect MIKs missing OR stale from our DNA registry.
                                    // Phase 1 propagation fix: we now also re-request DNA for
                                    // MIKs whose stored record has fewer than 8 populated
                                    // dimensions. Under mixed-version propagation, a miner's
                                    // early (sparse) broadcast may have been accepted before
                                    // bandwidth/drift/perspective collection caught up; a
                                    // later fresh request gives the enriched sample a path in.
                                    std::vector<std::array<uint8_t, 20>> missing_miks;
                                    for (const auto& mik : known_miks) {
                                        if (mik == std::array<uint8_t, 20>{}) continue;
                                        auto existing = g_node_context.dna_registry->get_identity_by_mik(mik);
                                        if (!existing) {
                                            missing_miks.push_back(mik);
                                            continue;
                                        }
                                        int dims = 2   // latency + timing (always on valid DNA)
                                            + ((existing->perspective.total_unique_peers() > 0 ||
                                                !existing->perspective.snapshots.empty()) ? 1 : 0)
                                            + (existing->memory      ? 1 : 0)
                                            + (existing->clock_drift ? 1 : 0)
                                            + (existing->bandwidth   ? 1 : 0)
                                            + (existing->thermal     ? 1 : 0)
                                            + (existing->behavioral  ? 1 : 0);
                                        if (dims < 8) missing_miks.push_back(mik);
                                    }

                                    if (!missing_miks.empty()) {
                                        if (dna_disc_offset >= missing_miks.size())
                                            dna_disc_offset = 0;

                                        // Send at most 1 request per peer (round-robin)
                                        size_t max_requests = std::min(peer_ids.size(), missing_miks.size());
                                        int requested = 0;
                                        for (size_t i = 0; i < max_requests; ++i) {
                                            size_t mik_idx = (dna_disc_offset + i) % missing_miks.size();
                                            int target = peer_ids[i % peer_ids.size()];
                                            auto msg = g_node_context.message_processor->CreateDNAIdentReqMessage(
                                                missing_miks[mik_idx]);
                                            g_node_context.connman->PushMessage(target, msg);
                                            ++requested;
                                        }
                                        dna_disc_offset += requested;

                                        std::cout << "[DNA] Discovery: requested " << requested
                                                  << " of " << missing_miks.size() << " missing MIKs"
                                                  << " (registered=" << g_node_context.dna_registry->count()
                                                  << ", total_known=" << known_miks.size() << ")"
                                                  << std::endl;
                                    }
                                }
                            }
                        }
                    }

                    // Digital DNA P2P: Periodic clock drift + bandwidth measurement initiators
                    // Gated by DNA activation height and collector existence
                    {
                        static auto last_tsync = std::chrono::steady_clock::now();
                        static auto last_bwtest = std::chrono::steady_clock::now();
                        auto now_p2p = std::chrono::steady_clock::now();
                        int dnaActP2P = Dilithion::g_chainParams ?
                            Dilithion::g_chainParams->digitalDnaActivationHeight : 999999999;
                        int curHeightP2P = g_chainstate.GetHeight();

                        if (curHeightP2P >= dnaActP2P &&
                            g_node_context.GetDNACollector() &&
                            g_node_context.connman && g_node_context.message_processor) {

                            // Collect peer IDs once for both operations
                            std::vector<int> peer_ids;
                            {
                                auto nodes = g_node_context.connman->GetNodes();
                                for (const CNodeRef& n : nodes) {
                                    if (n && n->IsConnected()) peer_ids.push_back(n->id);
                                }
                            }

                            // Clock drift: send dnatsync to random peer every 5 minutes
                            auto tsync_elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                                now_p2p - last_tsync).count();
                            if (tsync_elapsed >= 300 && !peer_ids.empty()) {
                                last_tsync = now_p2p;
                                std::mt19937 rng(std::random_device{}());
                                int target = peer_ids[rng() % peer_ids.size()];
                                auto ts_us = static_cast<uint64_t>(
                                    std::chrono::duration_cast<std::chrono::microseconds>(
                                        std::chrono::steady_clock::now().time_since_epoch()).count());
                                auto wall_ms = static_cast<uint64_t>(
                                    std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::system_clock::now().time_since_epoch()).count());
                                uint64_t nonce = (static_cast<uint64_t>(rng()) << 32) | rng();
                                g_node_context.message_processor->RegisterDNANonce(nonce, target, ts_us);
                                CNetMessage msg = g_node_context.message_processor->CreateDNATimeSyncMessage(
                                    ts_us, wall_ms, nonce, false);
                                g_node_context.connman->PushMessage(target, msg);
                            }

                            // Bandwidth: send dnabwtest to random peer every 15 minutes
                            auto bwtest_elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                                now_p2p - last_bwtest).count();
                            if (bwtest_elapsed >= 900 && !peer_ids.empty()) {
                                last_bwtest = now_p2p;
                                std::mt19937 rng(std::random_device{}());
                                int target = peer_ids[rng() % peer_ids.size()];
                                uint64_t nonce = (static_cast<uint64_t>(rng()) << 32) | rng();
                                g_node_context.message_processor->RegisterDNANonce(nonce, target);
                                // Use smaller payload for testnet (256KB) vs mainnet (1MB)
                                bool is_testnet = Dilithion::g_chainParams &&
                                    Dilithion::g_chainParams->digitalDnaActivationHeight == 1;
                                uint32_t payload_sz = is_testnet ? 256 * 1024 : 1024 * 1024;
                                CNetMessage msg = g_node_context.message_processor->CreateDNABWTestMessage(
                                    nonce, payload_sz);
                                g_node_context.connman->PushMessage(target, msg);
                            }

                            // Cleanup expired nonces periodically
                            g_node_context.message_processor->CleanupDNANonces();
                        }
                    }

                    // Phase 2: DNA Verification manager tick (timeouts + queued verifications)
                    if (g_node_context.verification_manager) {
                        int verifyHeight = g_chainstate.GetHeight();
                        g_node_context.verification_manager->Tick(
                            static_cast<uint32_t>(verifyHeight));
                    }

                    // Process feeler connections (Bitcoin Core-style eclipse attack protection)
                    // Feeler connections test addresses we haven't tried recently
                    // Phase 5: Re-enabled after CFeelerManager migration to CConnman
                    feeler_manager.ProcessFeelerConnections();

                    // Periodic memory defragmentation (every 5 minutes).
                    // glibc malloc arenas fragment over time on long-running nodes,
                    // causing RSS to grow from ~300MB to 3+GB and trigger OOM kills.
                    // malloc_trim returns free pages to the OS (like Bitcoin Core does).
#ifdef __linux__
                    {
                        static int trim_counter = 0;
                        if (++trim_counter >= 10) {  // 10 × 30s = 5 minutes
                            trim_counter = 0;
                            malloc_trim(0);
                        }
                    }
#endif

                    // Sleep for 30 seconds between maintenance cycles, polled in
                    // 100 ms steps. This thread is JOINED on the way out (see the
                    // joiner where it is declared); an uninterruptible 30s sleep
                    // would add up to 30s to every exit, error returns included.
                    for (int maint_tick = 0; maint_tick < 300 && g_node_state.running; ++maint_tick) {
                        // EPOCH-WAIT-EXEMPT: ⚠️ P2P-MAINTENANCE THREAD, a long-lived concurrent thread that runs AFTER start -- NOT the main thread and NOT before any checkpoint. It sleeps 300 x 100 ms between maintenance cycles. It never calls EpochCheckpoint and resolves no CBlockIndex*, so it publishes no epoch and pins nothing; the 100 ms stepping exists so a join at exit is prompt. (Round-8 F50: was labelled "before the main loop's first checkpoint", which described where the code SITS, not which thread runs it.)
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    }
                } catch (const std::system_error& e) {
                    std::cerr << "[P2P-Maint] System error in maintenance loop: " << e.what()
                              << " (code: " << e.code() << ")" << std::endl;
                    // Error backoff: 5 s total, polled in 100 ms steps so a join at exit stays prompt.
                    for (int backoff_tick = 0; backoff_tick < 50 && g_node_state.running; ++backoff_tick) {
                        // EPOCH-WAIT-EXEMPT: ⚠️ P2P-MAINTENANCE THREAD, a long-lived concurrent thread that runs AFTER start -- NOT the main thread and NOT before any checkpoint. This is its error backoff: 50 x 100 ms (5 s) after a caught exception, re-testing the run flag each step so a join at exit is prompt. It never calls EpochCheckpoint and resolves no CBlockIndex*, so it publishes no epoch and pins nothing.
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    }
                } catch (const std::exception& e) {
                    std::cerr << "[P2P-Maint] Exception in maintenance loop: " << e.what() << std::endl;
                    // Error backoff: 5 s total, polled in 100 ms steps so a join at exit stays prompt.
                    for (int backoff_tick = 0; backoff_tick < 50 && g_node_state.running; ++backoff_tick) {
                        // EPOCH-WAIT-EXEMPT: ⚠️ P2P-MAINTENANCE THREAD, a long-lived concurrent thread that runs AFTER start -- NOT the main thread and NOT before any checkpoint. This is its error backoff: 50 x 100 ms (5 s) after a caught exception, re-testing the run flag each step so a join at exit is prompt. It never calls EpochCheckpoint and resolves no CBlockIndex*, so it publishes no epoch and pins nothing.
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    }
                } catch (...) {
                    std::cerr << "[P2P-Maint] Unknown exception in maintenance loop" << std::endl;
                    // Error backoff: 5 s total, polled in 100 ms steps so a join at exit stays prompt.
                    for (int backoff_tick = 0; backoff_tick < 50 && g_node_state.running; ++backoff_tick) {
                        // EPOCH-WAIT-EXEMPT: ⚠️ P2P-MAINTENANCE THREAD, a long-lived concurrent thread that runs AFTER start -- NOT the main thread and NOT before any checkpoint. This is its error backoff: 50 x 100 ms (5 s) after a caught exception, re-testing the run flag each step so a join at exit is prompt. It never calls EpochCheckpoint and resolves no CBlockIndex*, so it publishes no epoch and pins nothing.
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    }
                }
                }

                std::cout << "  P2P maintenance thread stopping..." << std::endl;
            } catch (const std::exception& e) {
                // Phase 1.1: Prevent silent thread crashes
                LogPrintf(NET, ERROR, "P2P maintenance thread exception: %s", e.what());
                std::cerr << "[P2P-Maintenance] FATAL: Thread exception: " << e.what() << std::endl;
            } catch (...) {
                LogPrintf(NET, ERROR, "P2P maintenance thread unknown exception");
                std::cerr << "[P2P-Maintenance] FATAL: Unknown thread exception" << std::endl;
            }
            });
            std::cerr.flush();
        } catch (const std::exception& e) {
            std::cerr.flush();
            g_node_state.running = false;
            throw;
        } catch (...) {
            std::cerr.flush();
            g_node_state.running = false;
            throw;
        }

        // BUG #88: All P2P threads created successfully
        std::cerr.flush();

        // Phase 4: Initialize RPC server
        std::cerr.flush();
        std::cout << "[4/6] Initializing RPC server..." << std::flush;
        CRPCServer rpc_server(config.rpcport);
        g_node_state.rpc_server = &rpc_server;
        g_node_context.rpc_server = &rpc_server;  // lane E: StopProducers() stops it
        // v4.6.0 lane E: scope-exit quiesce for the local above (StopProducers() stops the RPC server through this pointer; the session-accepted chain callbacks read g_node_state.rpc_server).
        NodeQuiesceGuard quiesce_rpc_server{NodeContext::DETACH_RPC_SERVER};

        // Register components with RPC server
        rpc_server.RegisterWallet(&wallet);
        rpc_server.RegisterMiner(&miner);
        rpc_server.RegisterBlockchain(&blockchain);
        rpc_server.RegisterChainState(&g_chainstate);
        rpc_server.RegisterMempool(&mempool);
        rpc_server.RegisterUTXOSet(&utxo_set);
        rpc_server.SetTestnet(config.testnet);
        rpc_server.SetPublicAPI(config.public_api);  // Light wallet REST API (for seed nodes)
        rpc_server.SetAttestationRateLimit(config.attestation_rate_limit);  // Sybil defense Phase 0
        // OPS-1/WAL-4 fix: pass config.datadir, NOT g_chainParams->dataDir —
        // the chainparams field ignores --datadir=PATH (same class as the
        // MaybeTriggerChainRebuild fix below, M1 H1 / RT F-5).
        rpc_server.SetDataDir(config.datadir);  // For swap state persistence
        rpc_server.SetPersistMempool(config.persistmempool);  // PR-MP-FIX F#8: gate savemempool RPC

        // T1.B: wake any RPC worker parked on the wait-* condition variable.
        // Static dispatch so the callback never holds a stale CRPCServer
        // pointer; NotifyBlockTipChanged is exception-safe.
        g_chainstate.RegisterBlockConnectCallback(
            [](const CBlock& /*block*/, int /*height*/, const uint256& /*hash*/) {
                CRPCServer::NotifyBlockTipChanged();
            });

        // Phase 2+3: Seed attestation initialization (DIL seed-capable nodes)
        // Loads ASN database and attestation signing key so seeds can serve
        // getmikattestation RPC requests from miners.
        //
        // LP-13 (DIL parity with the dilv-node H-3 fix): gate on
        // `relay_only || public_api`, NOT bare `relay_only`. Verified live
        // 2026-06-14: NYC's DIL node runs `--public-api` WITHOUT `--relay-only`
        // (it is the bridge host), so under the prior bare-relay_only gate NYC's
        // seed_attestation_key.dat existed on disk but was never loaded —
        // getmikattestation returned "only available on seed nodes" — leaving DIL
        // at exactly 3-of-4 functional attestation (MIN_ATTESTATIONS=3) with ZERO
        // margin. This is the SAME failure mode the DilV v4.3 fix (2026-05-04)
        // addressed for DilV but which was never applied to DIL. Every DIL seed
        // runs --public-api (NYC included) to serve light wallets; a plain miner
        // runs neither flag. Bridge ops are unaffected: init only registers an RPC
        // handler + loads keys.
        const bool seedCapable = config.relay_only || config.public_api;
        static Attestation::CSeedAttestationKey seedAttestKey;
        static CASNDatabase asnDatabase;
        if (seedCapable && Dilithion::g_chainParams) {
            // OPS-1/WAL-4 fix: pass config.datadir, NOT g_chainParams->dataDir
            // — the chainparams field ignores --datadir=PATH, so with
            // --generate-seed-key this previously minted a NEW consensus
            // attestation key into the compiled-default directory instead of
            // the operator's --datadir (same class as the MaybeTriggerChain
            // Rebuild fix below, M1 H1 / RT F-5).
            std::string dataDir = config.datadir;

            // Load ASN database from data directory (or project root)
            std::string asnPath = dataDir + "/ip2asn-v4.tsv";
            if (!asnDatabase.LoadDatabase(asnPath)) {
                std::cerr << "[Attestation] ASN database not found at " << asnPath
                          << ", trying ./ip2asn-v4.tsv" << std::endl;
                if (!asnDatabase.LoadDatabase("ip2asn-v4.tsv")) {
                    std::cerr << "[Attestation] WARNING: ASN database not loaded. "
                              << "getmikattestation RPC will be unavailable." << std::endl;
                }
            }

            if (asnDatabase.IsLoaded()) {
                // Finding B + Fix 1 (external review): the datacenter ASN list is a
                // SEPARATE defense from attestation capacity — it powers the
                // datacenter-IP Sybil ban via IsDatacenterIP(). An EMPTY datacenter
                // set makes IsDatacenterIP() fail OPEN (always false). On a
                // datacenter-ban chain a seed would then sign attestations for
                // datacenter miners it must reject; the gate folded into
                // ResolveSeedIdentity below DEGRADES that case instead. DIL is a
                // NON-ban chain (attestationDatacenterBan==false), so the datacenter
                // list is not a consensus input here and a missing list is inert —
                // the gate never demotes a DIL seed. We load the list (no-op effect
                // on DIL) and let ResolveSeedIdentity decide.
                std::string dcPath = dataDir + "/datacenter-asns.txt";
                if (!asnDatabase.LoadDatacenterList(dcPath)) {
                    asnDatabase.LoadDatacenterList("datacenter-asns.txt");
                }
                std::cout << "  [OK] ASN database loaded (" << asnDatabase.RangeCount()
                          << " ranges, " << asnDatabase.DatacenterASNCount()
                          << " datacenter ASNs)" << std::endl;
            }

            // Load or generate attestation key (LP-13: minting gated behind
            // --generate-seed-key so a reprovisioned seed fails loud).
            //
            // LP-13 M-1 (fail-stop on GENUINE failure): a key file PRESENT but
            // unusable (corrupt / decrypt-or-parse failure / wrong-or-missing
            // passphrase / plaintext-when-encryption-required), OR a requested
            // mint that could not be persisted, is a real attestation outage. On
            // a seed-capable node we ABORT startup rather than run silently
            // without attestation. The ONLY benign (non-fatal) case is: NO key
            // file AND no --generate-seed-key — the relay simply doesn't attest
            // (status-quo missing-key path: boot non-attesting, no fatal).
            //
            // LP-13 CL-1: LoadOrGenerate enforces default-on encryption — a loaded
            // v1 plaintext key is migrated to v2 when the passphrase is set, and
            // refused (fatal) when no passphrase + no --allow-plaintext-seed-key.
            //
            // LP-13 (review): PRESENCE test (stat), not ifstream::good()
            // readability — a present-but-unreadable key must still be treated as
            // present so genuineFailure fires (fail loud, M-1). See SeedKeyFilePresent.
            bool keyFileExists = Attestation::SeedKeyFilePresent(dataDir);
            bool attestOk = seedAttestKey.LoadOrGenerate(
                dataDir, config.generate_seed_key, config.allow_plaintext_seed_key);
            if (!attestOk) {
                bool genuineFailure = keyFileExists || config.generate_seed_key;
                if (genuineFailure) {
                    std::cerr << "[Attestation] FATAL: seed attestation key initialization FAILED "
                                 "(key file present but unreadable/corrupt, decrypt/parse failure, "
                                 "wrong/missing " << Attestation::SEED_KEY_PASSPHRASE_ENV
                              << ", plaintext key without --allow-plaintext-seed-key, or a "
                                 "requested mint that could not be persisted). A seed must not run "
                                 "without a usable consensus signing key. Aborting startup." << std::endl;
                    return 1;
                }
                // RPCH L288: absent key is INFO (LoadOrGenerate already logged it),
                // unless the operator declared --attestation-seed=1.
                if (Attestation::ResolveSeedIdentity(
                        Dilithion::g_chainParams->seedAttestationIPs,
                        Dilithion::g_chainParams->seedAttestationPubkeys,
                        config.external_ip, std::vector<uint8_t>(),
                        asnDatabase.IsLoaded(),
                        Dilithion::g_chainParams->attestationDatacenterBan,
                        asnDatabase.DatacenterASNCount() > 0,
                        config.attestation_seed, /*keyPresent=*/false).decision ==
                    Attestation::SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED) {
                    std::cerr << "[Attestation] FATAL: --attestation-seed=1 was given but there is no "
                                 "usable seed attestation key. Provision one (--generate-seed-key) or "
                                 "drop the flag. Aborting startup." << std::endl;
                    return 1;
                }
                std::cerr << "[Attestation] INFO: this node will not serve attestations "
                             "(no seed key at " << dataDir << "/" << Attestation::SEED_KEY_FILENAME
                          << ", minting not requested; pass --generate-seed-key to provision a "
                             "seed key)." << std::endl;
            } else {
                // M-1/M-2 (seed key-identity validation, fail-LOUD) + HIGH-1/HIGH-2
                // fold. Resolve our --externalip to a seed_id and decide the
                // disposition. seedAttestationIPs[i] and seedAttestationPubkeys[i]
                // are index-aligned (NYC/London/Singapore/Sydney), so a resolved
                // index is also the index into the consensus pubkey set. The
                // resolve+validate decision is a pure, unit-tested helper
                // (ResolveSeedIdentity) so the FATAL/SKIP/REGISTER glue is covered
                // by tests, not only the pubkey-equality primitive.
                const auto& seedIPs = Dilithion::g_chainParams->seedAttestationIPs;
                const auto& seedPubkeys = Dilithion::g_chainParams->seedAttestationPubkeys;
                // Fix 1: pass the datacenter-ban chain flag and whether the
                // datacenter ASN list actually loaded. On DIL (non-ban) the flag is
                // false, so this is inert and a DIL seed REGISTERs on identity match
                // exactly as before.
                Attestation::SeedIdentityResult ident = Attestation::ResolveSeedIdentity(
                    seedIPs, seedPubkeys, config.external_ip, seedAttestKey.GetPubKey(),
                    asnDatabase.IsLoaded(),
                    Dilithion::g_chainParams->attestationDatacenterBan,
                    asnDatabase.DatacenterASNCount() > 0,
                    config.attestation_seed, /*keyPresent=*/true,
                    /*keyIsV1Plaintext=*/seedAttestKey.LoadedPlaintext());

                bool registerSeed = false;
                switch (ident.decision) {
                    case Attestation::SeedIdentityDecision::FATAL_MISMATCH:
                        // Genuine misconfig: externalip resolved to a real seed slot
                        // but the loaded/minted key's pubkey does NOT match
                        // seedAttestationPubkeys[seed_id]. This key cannot produce
                        // attestations consensus accepts for this seed_id. Fail loud.
                        std::cerr << "[Attestation] FATAL: loaded/minted seed key pubkey does NOT "
                                     "match seedAttestationPubkeys[" << ident.seedId << "] for the "
                                     "resolved seed_id. This key cannot produce attestations consensus "
                                     "accepts for this seed_id (wrong key file, wrong seed_id, or a "
                                     "minted key not registered in chainparams). Aborting startup."
                                  << std::endl;
                        return 1;
                    case Attestation::SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED:
                        // RPCH L288: a key is loaded but --externalip matches no
                        // configured seed slot. A real seed would silently leave the
                        // attestation quorum; fail loud with both remedies.
                        {
                            std::string slotList;
                            for (const auto& slotIp : seedIPs) {
                                if (!slotList.empty()) slotList += ", ";
                                slotList += slotIp;
                            }
                            std::cerr << "[Attestation] Configured seed slots (seedAttestationIPs): "
                                      << (slotList.empty() ? std::string("(none)") : slotList)
                                      << std::endl;
                        }
                        std::cerr << "[Attestation] FATAL: a seed attestation key is loaded but "
                                     "--externalip (\"" << config.external_ip << "\") matches no "
                                     "configured seed slot (seedAttestationIPs, listed above). Either set "
                                     "--externalip to this seed's configured public IP, or pass "
                                     "--attestation-seed=0 if this node is NOT an attestation seed. "
                                     "Relay-only nodes running v4.4.x minted this key automatically "
                                     "(" << dataDir << "/" << Attestation::SEED_KEY_FILENAME << "); if "
                                     "this node is not one of the configured seeds, start it with "
                                     "--attestation-seed=0 or remove that file. "
                                     "Aborting startup." << std::endl;
                        return 1;
                    case Attestation::SeedIdentityDecision::SKIP_NOT_A_SEED:
                        // HIGH-1 fix: a configured seed set is present but this node's
                        // --externalip matches no configured seed slot. This node is
                        // NOT one of the seeds (e.g. a third-party --public-api
                        // explorer/exchange/former-seed that merely carries a key
                        // file). Do NOT register and do NOT abort — a non-seed's
                        // attestations are rejected by consensus anyway, so skipping
                        // is correct and keeps the node available (zero security loss).
                        if (ident.legacyKeyNotSeed) {
                            std::cerr << "[Attestation] WARNING: an old seed attestation key (created "
                                         "automatically by v4.4.x relay builds) is loaded, but "
                                         "--externalip matches no configured seed, so this node is not a "
                                         "seed and will not sign attestations. Start with "
                                         "--attestation-seed=0 to silence this; do not delete "
                                      << dataDir << "/" << Attestation::SEED_KEY_FILENAME << "."
                                      << std::endl;
                            break;
                        }
                        if (ident.seedId >= 0) {
                            // --attestation-seed=0 wins even when the identity resolved.
                            std::cerr << "[Attestation] WARNING: --externalip resolved to configured "
                                         "seed slot " << ident.seedId << ", but --attestation-seed=0 "
                                         "declares this node is not a seed; not registering as an "
                                         "attestation seed (continuing to run normally)."
                                      << std::endl;
                            break;
                        }
                        std::cerr << "[Attestation] WARNING: this node's --externalip does not match a "
                                     "configured seed; not registering as an attestation seed "
                                     "(continuing to run normally). Set --externalip=<this seed's "
                                     "configured public IP> only if this node IS one of the seeds."
                                  << std::endl;
                        break;
                    case Attestation::SeedIdentityDecision::DEGRADED_NO_ASN:
                        // H-3 (consolidated): identity is VALID for this seed, but the
                        // ASN database failed to load -> zero attestation capacity.
                        // Do NOT abort (that would take relay/P2P/--public-api offline
                        // for an attestation-only fault — the rejected over-correction,
                        // fatal on the known ASN-file-lost-on-rotation incident). Do NOT
                        // silently skip (the original H-3 bug — a "healthy"-looking seed
                        // with zero capacity). Instead: log a LOUD persistent ERROR with
                        // operator guidance, keep the node ONLINE, leave attestation
                        // UNregistered, and register a degraded marker so
                        // getmikattestation returns a DISTINCT diagnosable error.
                        std::cerr << "[Attestation] ERROR: seed identity is valid (seed_id="
                                  << ident.seedId << ") but the ASN database FAILED to load "
                                     "(missing/unparseable " << dataDir << "/ip2asn-v4.tsv or "
                                     "./ip2asn-v4.tsv). Attestation is DISABLED — this seed has zero "
                                     "attestation capacity and getmikattestation will report "
                                     "\"ASN database not loaded\". The node continues to run for "
                                     "relay/P2P. Fix ip2asn-v4.tsv (e.g. restore after a data-dir "
                                     "rotation) and restart to restore attestation." << std::endl;
                        rpc_server.RegisterSeedAttestationDegraded(
                            ident.seedId, CRPCServer::SeedDegradedReason::NO_ASN);
                        break;
                    case Attestation::SeedIdentityDecision::DEGRADED_NO_DATACENTER_LIST:
                        // Fix 1 (external review): valid identity, ASN DB loaded,
                        // but a datacenter-ban chain with an EMPTY datacenter ASN list
                        // (IsDatacenterIP would fail OPEN). Mirror DEGRADED_NO_ASN: do
                        // NOT abort, do NOT register attestation, loud ERROR, distinct
                        // diagnosable marker. INERT on DIL (non-ban) — this case is
                        // unreachable there because ResolveSeedIdentity never returns
                        // it when attestationDatacenterBan==false; present for parity
                        // with dilv-node so the two glues stay identical.
                        std::cerr << "[Attestation] ERROR: seed identity is valid (seed_id="
                                  << ident.seedId << ") and ip2asn loaded, but the datacenter "
                                     "ASN list is EMPTY on a datacenter-ban chain "
                                     "(missing/unparseable " << dataDir << "/datacenter-asns.txt "
                                     "or ./datacenter-asns.txt). IsDatacenterIP() would fail OPEN, "
                                     "so attestation is DISABLED rather than sign attestations for "
                                     "datacenter miners that the datacenter Sybil ban must reject. "
                                     "getmikattestation will report \"datacenter ASN list not "
                                     "loaded\". The node continues to run for relay/P2P. Restore "
                                     "datacenter-asns.txt (e.g. after a data-dir rotation) and "
                                     "restart to restore attestation." << std::endl;
                        rpc_server.RegisterSeedAttestationDegraded(
                            ident.seedId, CRPCServer::SeedDegradedReason::NO_DATACENTER_LIST);
                        break;
                    case Attestation::SeedIdentityDecision::REGISTER:
                        if (ident.usedTestnetDefault) {
                            std::cerr << "[Attestation] WARNING: Could not determine seed ID "
                                         "(no configured seed set). Defaulting to seed_id=0" << std::endl;
                        }
                        registerSeed = true;
                        break;
                }

                // REGISTER already implies asnDatabase.IsLoaded() — the helper folds
                // the ASN-DB state into the decision, routing a valid identity with a
                // failed ASN DB to DEGRADED_NO_ASN above. So no extra IsLoaded() guard.
                if (registerSeed) {
                    rpc_server.RegisterSeedAttestation(&seedAttestKey, &asnDatabase, ident.seedId);
                    std::cout << "  [OK] Seed attestation ready (seed_id=" << ident.seedId
                              << ", key=" << seedAttestKey.GetPubKeyHex().substr(0, 16) << "...)"
                              << std::endl;
                }
            }
        }

        // Register Digital DNA RPC commands
        std::unique_ptr<digital_dna::DigitalDNARpc> dna_rpc;
        // v4.6.0 lane E: scope-exit quiesce for the local above (the RPC handlers registered from it capture a raw pointer; the RPC workers must stop first).
        NodeQuiesceGuard quiesce_dna_rpc{NodeContext::DETACH_NONE};
        if (g_node_context.dna_registry) {
            dna_rpc = std::make_unique<digital_dna::DigitalDNARpc>(*g_node_context.dna_registry);
            dna_rpc->register_commands();
            rpc_server.RegisterDNARpc(dna_rpc.get());
            std::cout << "  [OK] Digital DNA RPC commands registered" << std::endl;

            // Initialize DNA collector (miners AND relay-only nodes)
            int dnaActivation = Dilithion::g_chainParams ?
                Dilithion::g_chainParams->digitalDnaActivationHeight : 999999999;
            int tipHeight = g_chainstate.GetHeight();

            if (tipHeight >= dnaActivation) {
                std::array<uint8_t, 20> address{};
                bool have_mik = false;
                std::array<uint8_t, 20> mikArr{};

                if (!config.relay_only && wallet.GetAddresses().size() > 0) {
                    // Mining node: use wallet address + MIK
                    std::vector<uint8_t> pubKeyHash = wallet.GetPubKeyHash();
                    if (pubKeyHash.size() == 20) {
                        std::copy(pubKeyHash.begin(), pubKeyHash.end(), address.begin());
                        digital_dna::DigitalDNARpc::set_my_address(address);
                    }
                    DFMP::Identity mikId = wallet.GetMIKIdentity();
                    if (!mikId.IsNull()) {
                        std::copy(mikId.data, mikId.data + 20, mikArr.begin());
                        have_mik = true;
                    }
                }
                // Relay-only nodes: use zero address (latency/timing still measured)

                digital_dna::DigitalDNACollector::Config dna_config;
                dna_config.testnet = config.testnet;
                auto new_collector = std::make_shared<digital_dna::DigitalDNACollector>(address, dna_config);

                if (have_mik) {
                    new_collector->set_mik_identity(mikArr);
                }

                new_collector->start_collection();
                g_node_context.SetDNACollector(std::move(new_collector));

                std::ostringstream addr_hex;
                for (int i = 0; i < 4; ++i)
                    addr_hex << std::hex << std::setfill('0') << std::setw(2) << (int)address[i];
                std::cout << "  [OK] Digital DNA collection started (auto"
                          << (config.relay_only ? ", relay-only" : "")
                          << ", address: " << addr_hex.str() << "...)" << std::endl;
            }
        }

        // Phase 2: Wire DNA Verification Manager (MIK identity + P2P callbacks)
        if (g_node_context.verification_manager) {
            // Set this node's MIK identity for signing attestations
            DFMP::Identity vmMikId = wallet.GetMIKIdentity();
            if (!vmMikId.IsNull()) {
                std::array<uint8_t, 20> vmMikArr{};
                std::copy(vmMikId.data, vmMikId.data + 20, vmMikArr.begin());
                std::vector<uint8_t> vmPubkey;
                if (wallet.GetMIKPubKey(vmPubkey)) {
                    g_node_context.verification_manager->SetMyMIK(
                        vmMikArr, vmPubkey, wallet.GetMIKKeyPtr());
                    std::cout << "  [OK] DNA verification manager: MIK identity set" << std::endl;
                }
            }

            // Set P2P message sending callbacks
            g_node_context.verification_manager->SetSendChallenge(
                [](int peer_id, const std::vector<uint8_t>& data) {
                    if (g_node_context.connman && g_node_context.message_processor) {
                        auto msg = g_node_context.message_processor->CreateDNAVerifyChallengeMessage(data);
                        g_node_context.connman->PushMessage(peer_id, msg);
                    }
                });
            g_node_context.verification_manager->SetSendResponse(
                [](int peer_id, const std::vector<uint8_t>& data) {
                    if (g_node_context.connman && g_node_context.message_processor) {
                        auto msg = g_node_context.message_processor->CreateDNAVerifyResponseMessage(data);
                        g_node_context.connman->PushMessage(peer_id, msg);
                    }
                });
            g_node_context.verification_manager->SetBroadcastAttestation(
                [](const std::vector<uint8_t>& data) {
                    if (g_node_context.connman && g_node_context.message_processor) {
                        auto msg = g_node_context.message_processor->CreateDNAVerifyAttestMessage(data);
                        auto peers = g_node_context.peer_manager ?
                            g_node_context.peer_manager->GetConnectedPeers() :
                            std::vector<std::shared_ptr<CPeer>>{};
                        for (const auto& peer : peers) {
                            if (peer->IsHandshakeComplete()) {
                                g_node_context.connman->PushMessage(peer->id, msg);
                            }
                        }
                    }
                });
            g_node_context.verification_manager->SetFindPeerByMik(
                [](const std::array<uint8_t, 20>& mik) -> int {
                    // Look up peer by MIK from the identity response cache
                    std::lock_guard<std::mutex> lock(g_mik_peer_mutex);
                    auto it = g_mik_peer_map.find(mik);
                    if (it != g_mik_peer_map.end()) {
                        // Verify peer is still connected
                        if (g_node_context.peer_manager) {
                            auto peer = g_node_context.peer_manager->GetPeer(it->second);
                            if (peer && peer->IsHandshakeComplete()) {
                                return it->second;
                            }
                        }
                        g_mik_peer_map.erase(it);  // Stale entry
                    }
                    return -1;  // Not found or disconnected
                });

            std::cout << "  [OK] DNA verification manager: P2P callbacks wired" << std::endl;
        }

        // Phase 4: Wire trust score callback for P2P layer
        g_node_context.GetPeerTrustScore = [](int peer_id) -> double {
            // Reverse lookup: find MIK for this peer_id
            std::array<uint8_t, 20> mik{};
            bool found = false;
            {
                std::lock_guard<std::mutex> lock(g_mik_peer_mutex);
                for (const auto& [m, pid] : g_mik_peer_map) {
                    if (pid == peer_id) {
                        mik = m;
                        found = true;
                        break;
                    }
                }
            }
            if (!found) return -1.0;  // Unknown peer (grace period)

            // Look up trust score
            if (!g_node_context.trust_manager) return -1.0;
            if (!g_node_context.trust_manager->has_score(mik)) return -1.0;
            return g_node_context.trust_manager->get_score(mik).current_score;
        };

        // Phase 1: Initialize authentication and permissions
        std::string rpcuser = config_parser.GetString("rpcuser", "");
        std::string rpcpassword = config_parser.GetString("rpcpassword", "");
        std::string rpc_permissions_file = config.datadir + "/rpc_permissions.json";

        // M-03 (F-002): __token__ and __cookie__ are RESERVED usernames on the
        // auth surface — __token__ is the session-token sentinel (server.cpp) and
        // __cookie__ is the cookie-auth user. Reject them at config time so an
        // operator cannot configure a real rpcuser that collides with the
        // sentinel branch (which would hijack/lock-out their login).
        if (rpcuser == "__token__" || rpcuser == "__cookie__") {
            std::cerr << "ERROR: rpcuser '" << rpcuser << "' is a reserved username "
                      << "(used internally for session-token / cookie auth). "
                      << "Choose a different rpcuser. Aborting startup." << std::endl;
            return 1;
        }

        if (!rpcuser.empty() && !rpcpassword.empty()) {
            // CVE-2026-RPC-AUTH: previously only InitializePermissions was called.
            // The auth gate at server.cpp checks RPCAuth::IsAuthConfigured(),
            // which is only set by RPCAuth::InitializeAuth — and that was never
            // called in production. Wire both, and abort on either failure.
            if (!rpc_server.InitializePermissions(rpc_permissions_file, rpcuser, rpcpassword)) {
                std::cerr << "ERROR: Failed to initialize RPC permissions. Aborting startup." << std::endl;
                return 1;
            }
            if (!RPCAuth::InitializeAuth(rpcuser, rpcpassword)) {
                std::cerr << "ERROR: Failed to initialize RPC authentication. Aborting startup." << std::endl;
                return 1;
            }
            std::cout << "  [AUTH] RPC authentication enabled" << std::endl;
        } else if (config.public_api) {
            // v4.1-rc2 ISSUE-1 fix: auto-generate secure random RPC credentials
            // for --public-api when none configured, instead of refusing to start.
            // The auto-generated dilithion.conf created by the binary on first
            // startup is empty, so a fresh seed/server with --public-api would
            // crash with "ERROR: --public-api requires RPC authentication" and
            // call terminate() — terrible UX. Now we generate random creds
            // (32-byte hex password), persist them to <datadir>/dilithion.conf
            // mode 0600, and use them. Operator can edit the config later to
            // change them.
            // FINDING-1 (red-team rc2 review): GenerateSalt() resizes to
            // WALLET_CRYPTO_SALT_SIZE=16, only filling 16 bytes (128 bits).
            // Use GetStrongRandBytes directly for the full 32 bytes (256 bits)
            // promised in the comments.
            extern bool GetStrongRandBytes(uint8_t* buf, size_t len);
            std::vector<uint8_t> pw_bytes(32);
            if (!GetStrongRandBytes(pw_bytes.data(), pw_bytes.size())) {
                std::cerr << "ERROR: --public-api requires RPC authentication, and "
                          << "auto-generation of random credentials failed.\n"
                          << "Add these lines to " << config.datadir << "/dilithion.conf:\n"
                          << "  rpcuser=<choose any username>\n"
                          << "  rpcpassword=<choose a strong password>\n"
                          << "Then restart." << std::endl;
                return 1;
            }
            std::string pw_hex;
            pw_hex.reserve(64);
            for (auto b : pw_bytes) {
                char hex[3];
                snprintf(hex, sizeof(hex), "%02x", b);
                pw_hex += hex;
            }
            rpcuser = "dilithion";
            rpcpassword = pw_hex;

            // Append to dilithion.conf for persistence across restarts.
            std::string conf_path = config.datadir + "/dilithion.conf";
            std::ofstream conf_file(conf_path, std::ios::app);
            if (conf_file.is_open()) {
                conf_file << "\n# v4.1-rc2: auto-generated for --public-api\n";
                conf_file << "rpcuser=" << rpcuser << "\n";
                conf_file << "rpcpassword=" << rpcpassword << "\n";
                conf_file.close();
#ifndef _WIN32
                chmod(conf_path.c_str(), 0600);
#endif
                std::cout << "  [AUTH] --public-api: auto-generated RPC credentials "
                          << "written to " << conf_path << " (mode 0600)" << std::endl;
                std::cout << "  [AUTH] rpcuser=" << rpcuser
                          << " (rpcpassword in conf file)" << std::endl;
            } else {
                std::cerr << "WARNING: --public-api auto-credentials generated but failed to "
                          << "persist to " << conf_path << ". They will work this session only "
                          << "and won't survive restart." << std::endl;
            }

            if (!rpc_server.InitializePermissions(rpc_permissions_file, rpcuser, rpcpassword)) {
                std::cerr << "ERROR: Failed to initialize RPC permissions with auto-generated credentials" << std::endl;
                return 1;
            }
            // CVE-2026-RPC-AUTH: wire RPCAuth so the auth gate actually runs.
            if (!RPCAuth::InitializeAuth(rpcuser, rpcpassword)) {
                std::cerr << "ERROR: Failed to initialize RPC authentication. Aborting startup." << std::endl;
                return 1;
            }
            std::cout << "  [AUTH] RPC authentication enabled (auto-generated)" << std::endl;
        } else {
            // CVE-2026-RPC-AUTH: previously this path could fail SILENTLY and
            // leave the node serving RPC with NO authentication. Now any
            // failure aborts startup. Bitcoin Core's .cookie model.
            std::string cookie_path = config.datadir + "/.cookie";
            std::vector<uint8_t> cookie_bytes(32);
            extern bool GenerateSalt(std::vector<uint8_t>&);
            if (!GenerateSalt(cookie_bytes)) {
                std::cerr << "ERROR: Failed to generate RPC cookie (random source unavailable). "
                          << "Aborting startup. Configure rpcuser/rpcpassword in "
                          << config.datadir << "/dilithion.conf to bypass cookie generation."
                          << std::endl;
                return 1;
            }

            // Convert to hex string for use as password
            std::string cookie_password;
            for (auto b : cookie_bytes) {
                char hex[3];
                snprintf(hex, sizeof(hex), "%02x", b);
                cookie_password += hex;
            }
            rpcuser = "__cookie__";
            rpcpassword = cookie_password;

            // CVE-2026-RPC-AUTH (H-A2): write cookie file at mode 0600
            // ATOMICALLY on Unix to close the race between ofstream creation
            // (which uses umask-default, typically 0644) and the chmod 0600
            // that previously fired only AFTER write+close. In that window
            // the cookie was world-readable; on a shared host an attacker
            // with `inotify` could win that race.
            // Approach: tighten the process umask, write, restore. Belt and
            // braces: explicit chmod 0600 after close (in case the FS / mount
            // ignores umask).
            // On Windows the per-user %APPDATA% datadir provides equivalent
            // protection at the directory level (Windows ACLs are not
            // affected by umask).
#ifndef _WIN32
            mode_t prev_umask = umask(077);
#endif
            std::ofstream cookie_file(cookie_path);
            if (!cookie_file.is_open()) {
#ifndef _WIN32
                umask(prev_umask);
#endif
                std::cerr << "ERROR: Failed to write RPC cookie file at "
                          << cookie_path << ". Aborting startup. "
                          << "Check filesystem permissions or configure "
                          << "rpcuser/rpcpassword in dilithion.conf." << std::endl;
                return 1;
            }
            cookie_file << rpcuser << ":" << rpcpassword;
            cookie_file.close();
#ifndef _WIN32
            umask(prev_umask);
            chmod(cookie_path.c_str(), 0600);
#endif

            if (!rpc_server.InitializePermissions(rpc_permissions_file, rpcuser, rpcpassword)) {
                std::cerr << "ERROR: Failed to initialize RPC permissions with cookie credentials. Aborting startup." << std::endl;
                return 1;
            }
            if (!RPCAuth::InitializeAuth(rpcuser, rpcpassword)) {
                std::cerr << "ERROR: Failed to initialize RPC authentication with cookie credentials. Aborting startup." << std::endl;
                return 1;
            }
            std::cout << "  [AUTH] RPC cookie authentication enabled (credentials in "
                      << cookie_path << ")" << std::endl;
        }

        // wallet-rpc-login-restore: register the REAL configured credentials so a
        // valid same-origin session token can resolve to them and run through the
        // existing RPCAuth + permissions path (token = credential alias, never a
        // skip-auth bypass). rpcuser/rpcpassword now hold the final creds from
        // whichever auth branch ran above (configured / public-api auto / cookie).
        rpc_server.SetSessionAuthCredentials(rpcuser, rpcpassword);

        // wallet-rpc-login-restore: populate the anti-DNS-rebinding Host allowlist
        // for RPC/REST. Loopback is ALWAYS allowed by the validator itself; here
        // we add ONLY operator-explicit --rpcallowhost / rpcallowhost= entries.
        //
        // C-01 (F-002): we DELIBERATELY do NOT auto-add the node's own
        // --externalip. Auto-allowing the public IP is the line that converts
        // "operator opt-in" into "default remote exposure" — and combined with
        // the wallet-HTML token mint it issued an admin token to any remote
        // client that knew the seed IP. A --public-api operator who genuinely
        // wants remote light-wallet REST on the raw IP must list it explicitly
        // (--rpcallowhost=<ip>); even then it only governs RPC/REST and NEVER
        // the loopback-only wallet-HTML/token path (see server.cpp GET /wallet).
        for (const auto& h : config.rpc_allow_hosts) {
            // L-03 (F-002): a bare (unbracketed) IPv6 literal with a trailing
            // ":port" is silently mis-parsed by the allowlist (the port is not
            // stripped, so a dead entry is inserted that never matches a real
            // request). Warn the operator to use the bracketless+portless form.
            if (h.find("::") != std::string::npos && h.find('[') == std::string::npos) {
                size_t lastColon = h.rfind(':');
                if (lastColon != std::string::npos && lastColon + 1 < h.size()) {
                    bool tail_digits = true;
                    for (size_t i = lastColon + 1; i < h.size(); ++i)
                        if (h[i] < '0' || h[i] > '9') { tail_digits = false; break; }
                    if (tail_digits) {
                        std::cerr << "WARNING: --rpcallowhost='" << h << "' looks like a "
                                  << "bare IPv6 literal with a port. Pass IPv6 hosts "
                                  << "bracketless AND portless (e.g. 2001:db8::5) or this "
                                  << "entry will never match a request." << std::endl;
                    }
                }
            }
            rpc_server.AddRpcAllowHost(h);
        }

        // Phase 1: Initialize request logging
        std::string rpc_log_file = config.datadir + "/rpc.log";
        std::string rpc_audit_file = config.datadir + "/rpc_audit.log";
        rpc_server.InitializeLogging(rpc_log_file, rpc_audit_file, CRPCLogger::LogLevel::INFO);

        // Phase 3: Initialize SSL/TLS if configured
        std::string rpc_cert_file = config_parser.GetString("rpcsslcertificatechainfile", "");
        std::string rpc_key_file = config_parser.GetString("rpcsslprivatekeyfile", "");
        if (!rpc_cert_file.empty() && !rpc_key_file.empty()) {
            std::string rpc_ca_file = config_parser.GetString("rpcsslcapath", "");
            if (!rpc_server.InitializeSSL(rpc_cert_file, rpc_key_file, rpc_ca_file)) {
                std::cerr << "WARNING: Failed to initialize SSL/TLS, continuing without encryption" << std::endl;
            }
        }

        // Phase 4: Initialize WebSocket server if configured. It authenticates
        // like the HTTP RPC and refuses browser pages whose Origin is not
        // listed in rpcwebsocketorigin= (see CRPCServer::InitializeWebSocket).
        int64_t ws_port = config_parser.GetInt64("rpcwebsocketport", 0);
        if (ws_port > 0 && ws_port <= 65535) {
            if (!rpc_server.InitializeWebSocket(static_cast<uint16_t>(ws_port),
                                                config_parser.GetList("rpcwebsocketorigin"))) {
                std::cerr << "WARNING: Failed to initialize WebSocket server, continuing without WebSocket" << std::endl;
            }
        }

        if (!rpc_server.Start()) {
            std::cerr << "Failed to start RPC server on port " << config.rpcport << std::endl;
            return 1;
        }
        std::cout << "  [OK] RPC server listening on port " << config.rpcport << std::endl;
#ifdef DILITHION_SHUTDOWN_UNWIND_SEAM
        // TEST BINARY ONLY: dilithion-node-unwindtest, built by `make
        // shutdown_unwind_order_test` from this file with the macro; the
        // production dilithion-node is compiled without it. It leaves main's
        // try-scope HERE -- CConnman, the P2P maintenance thread, the async
        // broadcaster and the RPC workers (every CNode* holder) are all live --
        // by an early return or an exception, so
        // scripts/shutdown_unwind_order_test.sh can pin the real unwind order on
        // this binary (lane E fold, E1/E2). Neither exit is reachable from real
        // inputs at this point: no natural input exits here, and none throws.
        if (const char* unwind_test = std::getenv("DILITHION_TEST_UNWIND")) {
            // Let every CNode* holder's threads reach their loops first (the
            // RPC workers were created by the Start() just above): the arm
            // requires each holder to report "running when the stop began" >= 1,
            // and must measure the stop order, not thread start-up latency.
            // VEU fold R1: a BOUNDED POLL (30 s) for each holder's expected live
            // population (not just nonzero) on every holder the arm measures, replacing the fixed 1 s settle.
            // On timeout it says so loudly and the arm FAILS the case; it never
            // passes it.
            {
                // VEU fold R1: the barrier waits for each holder's EXPECTED
                // population, not merely a nonzero count: CConnman's 5 thread
                // identities, the RPC pool's announced size, the headers
                // manager's spawned hash workers + processor (>= 2), the
                // broadcaster 1 and the validation queue 1.
                const auto barrier_start = std::chrono::steady_clock::now();
                // kConnmanThreads = 5: the five CConnman thread bodies that hold a LiveThreadScope
                // (src/net/connman.cpp: ThreadSocketHandler:1033, ThreadMessageHandler:1075,
                // HeadersWorkerThread:1285, BlocksWorkerThread:1347 (NUM_BLOCK_WORKERS=1, connman.h:481),
                // ThreadOpenConnections:1445), spawned in CConnman::Start at connman.cpp:284-334.
                constexpr int kConnmanThreads = 5;
                const int rpc_expected = static_cast<int>(rpc_server.WorkerPoolSize());
                const auto live_all = [&]() {
                    if (!g_node_context.connman || !g_node_context.headers_manager || !g_node_context.validation_queue) return false;
                    const int hm_expected = g_node_context.headers_manager->SpawnedThreadCount();
                    return g_node_context.connman->LiveThreadCount() == kConnmanThreads
                        && async_broadcaster.LiveThreadCount() == 1
                        && hm_expected >= 2 && g_node_context.headers_manager->LiveThreadCount() == hm_expected
                        && g_node_context.validation_queue->LiveThreadCount() == 1
                        && rpc_expected >= 1 && rpc_server.LiveThreadCount() == rpc_expected;
                };
                while (!live_all() && std::chrono::steady_clock::now() - barrier_start < std::chrono::seconds(30)) {
                    // EPOCH-WAIT-EXEMPT: TEST BINARY ONLY (DILITHION_SHUTDOWN_UNWIND_SEAM, absent from the production node): the MAIN thread, before its main loop, polls every 20 ms for at most 30 s, then leaves main's try-scope for good -- a bounded pause on an exit path, never a steady-state pin.
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                }
                const long long barrier_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - barrier_start).count();
                std::ostringstream pops;
                pops << "connman=" << (g_node_context.connman ? g_node_context.connman->LiveThreadCount() : -1) << "/" << kConnmanThreads
                     << " broadcaster=" << async_broadcaster.LiveThreadCount() << "/1"
                     << " headers=" << (g_node_context.headers_manager ? g_node_context.headers_manager->LiveThreadCount() : -1) << "/"
                     << (g_node_context.headers_manager ? g_node_context.headers_manager->SpawnedThreadCount() : -1)
                     << " queue=" << (g_node_context.validation_queue ? g_node_context.validation_queue->LiveThreadCount() : -1) << "/1"
                     << " rpc=" << rpc_server.LiveThreadCount() << "/" << rpc_expected;
                if (live_all()) {
                    std::cout << "[unwind-test] startup barrier: every holder at its expected population after " << barrier_ms << " ms (" << pops.str() << ")" << std::endl;
                } else {
                    std::cout << "[unwind-test] STARTUP BARRIER TIMEOUT after " << barrier_ms << " ms: a holder never reached its expected population (" << pops.str() << ")" << std::endl;
                }
            }
            if (std::strcmp(unwind_test, "return") == 0) {
                std::cout << "[unwind-test] early return from main's try-scope" << std::endl;
                return 1;
            }
            if (std::strcmp(unwind_test, "throw") == 0) {
                throw std::runtime_error("[unwind-test] exception out of main's try-scope");
            }
        }
#endif

        // Start mining if requested
        // BUG #54 FIX: Don't block here - let main loop run for block downloads
        // Mining will start inside main loop after IBD completes
        bool mining_deferred_for_ibd = false;  // Track if we're waiting for IBD
        if (config.start_mining) {
            g_node_state.mining_enabled = true;  // Track that mining was requested
            std::cout << std::endl;

            // Display mining mode info
            if (!config.mining_address_override.empty()) {
                // Explicit address mode
                std::cout << "+----------------------------------------------------------------------+" << std::endl;
                std::cout << "| Mining Mode: FIXED ADDRESS                                          |" << std::endl;
                std::cout << "+----------------------------------------------------------------------+" << std::endl;
                std::cout << "  Mining to: " << config.mining_address_override << std::endl;
                std::cout << std::endl;
            } else if (config.rotate_mining_address) {
                // Rotating address mode (privacy)
                std::cout << "+----------------------------------------------------------------------+" << std::endl;
                std::cout << "| Mining Mode: ROTATING ADDRESS (new HD address per block)             |" << std::endl;
                std::cout << "+----------------------------------------------------------------------+" << std::endl;
                std::cout << "  Rewards go to your wallet (seed phrase controls all addresses)" << std::endl;
                std::cout << "  Check balance: 'getbalance' RPC or wallet.html" << std::endl;
                std::cout << "  For fixed address: restart with --mining-address=Dxxx" << std::endl;
                std::cout << std::endl;
            } else {
                // Default: wallet's default address — show it so miners know where rewards go
                std::string defaultAddr = "(unknown)";
                if (g_node_state.wallet) {
                    CDilithiumAddress addr = g_node_state.wallet->GetNewAddress();
                    if (addr.IsValid()) defaultAddr = addr.ToString();
                }
                std::cout << "+----------------------------------------------------------------------+" << std::endl;
                std::cout << "| Mining Mode: WALLET DEFAULT ADDRESS                                  |" << std::endl;
                std::cout << "+----------------------------------------------------------------------+" << std::endl;
                std::cout << "  Mining to: " << defaultAddr << std::endl;
                std::cout << "  For privacy: restart with --rotate-mining-address" << std::endl;
                std::cout << "  For explicit: restart with --mining-address=Dxxx" << std::endl;
                std::cout << std::endl;
            }

            std::cout << "Mining enabled - checking sync status..." << std::endl;

            // Wait for --connect peers to handshake before checking IBD
            // Without this, fresh --mine --connect=relay nodes see connections=0 and
            // incorrectly start mining on their own chain (Bitcoin Core pattern)
            if (config.start_mining && !config.connect_nodes.empty()) {
                std::cout << "  [SYNC] Waiting for --connect peers to handshake..." << std::endl;
                bool handshake_ok = false;
                for (int i = 0; i < 40; i++) {  // 40 x 250ms = 10s max
                    if (g_node_context.peer_manager && g_node_context.peer_manager->HasCompletedHandshakes()) {
                        std::cout << "  [OK] Peer handshake complete" << std::endl;
                        handshake_ok = true;
                        break;
                    }
                    // EPOCH-WAIT-EXEMPT: startup: pre-loop settle, before the main loop's first checkpoint
                    std::this_thread::sleep_for(std::chrono::milliseconds(250));
                }
                if (!handshake_ok) {
                    std::cout << "  [WARN] No handshakes completed after 10s (peers will auto-reconnect)" << std::endl;
                }
            }

            // BUG #52 FIX: Check IBD before starting mining (Bitcoin pattern)
            // This prevents fresh nodes from mining on their own chain before syncing
            // BUG #54 FIX: Don't BLOCK here - just defer mining and let main loop run
            // Note: config.start_mining may have been set to false above if wallet unlock failed
            if (config.start_mining && IsInitialBlockDownload()) {
                std::cout << "  [IBD] Node is syncing - mining will start after sync" << std::endl;
                std::cout << "  [IBD] Main loop will handle block downloads, mining deferred..." << std::endl;
                mining_deferred_for_ibd = true;
                // DO NOT block here - main loop needs to run for block downloads!
            } else if (config.start_mining) {
                std::cout << "  [OK] Already synced with network" << std::endl;

                // BUG #72 FIX: Wait for FULL mode before starting mining threads
                // Following XMRig's proven pattern: "dataset ready" before thread creation
                // Mining threads created in LIGHT mode get LIGHT VMs and never upgrade
                if (!randomx_is_mining_mode_ready()) {
                    // BUG #98 FIX: Must INITIALIZE FULL mode before waiting for it!
                    // The "already synced" path was waiting but never calling init_mining_mode_async
                    std::cout << "  Initializing RandomX mining mode (FULL)..." << std::endl;
                    randomx_set_large_pages_allowed(1);  // this path only runs when mining
                    randomx_init_mining_mode_async(rx_key, strlen(rx_key));
                    std::cout << "  [WAIT] Waiting for RandomX FULL mode..." << std::endl;
                    auto wait_start = std::chrono::steady_clock::now();
                    while (!randomx_is_mining_mode_ready() && g_node_state.running) {
                        // EPOCH-WAIT-EXEMPT: startup: pre-loop settle, before the main loop's first checkpoint
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                        auto elapsed = std::chrono::steady_clock::now() - wait_start;
                        if (std::chrono::duration_cast<std::chrono::seconds>(elapsed).count() > 600) {
                            std::cerr << "  [WARN] FULL mode init timeout (10min), starting with LIGHT mode" << std::endl;
                            break;
                        }
                        // Show progress every 60 seconds
                        auto elapsed_sec = std::chrono::duration_cast<std::chrono::seconds>(elapsed).count();
                        if (elapsed_sec > 0 && elapsed_sec % 60 == 0) {
                            std::cout << "  [WAIT] Still initializing FULL mode... (" << elapsed_sec << "s)" << std::endl;
                        }
                    }
                    auto wait_time = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now() - wait_start).count();
                    std::cout << "  [OK] Mining mode ready (FULL, " << wait_time << "s)" << std::endl;
                } else {
                    std::cout << "  [OK] Mining mode ready (FULL mode)" << std::endl;
                }

                // Now safe to start mining (synced with network)
                unsigned int current_height = g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0;
                std::cout << "  [OK] Current blockchain height: " << current_height << std::endl;

                // Ensure MIK identity is registered before mining. If this
                // fails (wallet locked, seeds unreachable, etc.), do NOT start
                // any miner — Handler 1's CanMine() gate in the main loop
                // will start it once RegistrationManager reaches READY.
                if (EnsureMIKRegistered(wallet, current_height + 1)) {
                    if (shouldUseVDF(current_height + 1)) {
                        // VDF mining mode
                        std::cout << "  [VDF] VDF mining active (activation height: " << vdf_activation << ")" << std::endl;
                        std::cout << "  [VDF] Iterations: " << vdf_iterations << std::endl;

                        // Set miner address from wallet
                        std::vector<uint8_t> pubKeyHash = wallet.GetPubKeyHash();
                        if (pubKeyHash.size() >= 20) {
                            std::array<uint8_t, 20> addr{};
                            std::copy(pubKeyHash.begin(), pubKeyHash.begin() + 20, addr.begin());
                            vdf_miner.SetMinerAddress(addr);
                        }

                        vdf_miner.Start();
                        std::cout << "  [OK] VDF mining started (single-threaded, deterministic)" << std::endl;
                    } else {
                        // RandomX mining mode
                        auto templateOpt = BuildMiningTemplate(blockchain, wallet, true, config.mining_address_override);
                        if (!templateOpt) {
                            // Retry up to 3 times (safety net — registration should already be done)
                            for (int attempt = 1; attempt <= 3 && !templateOpt; attempt++) {
                                std::cerr << "[Mining] Template build failed, retrying (" << attempt << "/3)..." << std::endl;
                                // EPOCH-WAIT-EXEMPT: startup: pre-loop settle, before the main loop's first checkpoint
                                std::this_thread::sleep_for(std::chrono::seconds(1));
                                templateOpt = BuildMiningTemplate(blockchain, wallet, true, config.mining_address_override);
                            }
                            if (!templateOpt) {
                                std::cerr << "ERROR: Failed to build mining template after retries" << std::endl;
                                return 1;
                            }
                        }

                        miner.StartMining(*templateOpt);

                        std::cout << "  [OK] RandomX mining started with " << mining_threads << " threads" << std::endl;
                        std::cout << "  Expected hash rate: ~" << (mining_threads * 65) << " H/s" << std::endl;
                    }
                } else {
                    std::cerr << "[Mining] MIK registration not ready — mining NOT started." << std::endl;
                    std::cerr << "[Mining] Main loop will retry via RegistrationManager; see manager status." << std::endl;
                }
            }
        }

        // Node is ready
        std::cout << std::endl;
        std::cout << "======================================" << std::endl;
        std::cout << "Node Status: RUNNING" << std::endl;
        std::cout << "======================================" << std::endl;
        std::cout << std::endl;
        std::cout << "RPC Interface:" << std::endl;
        std::cout << "  URL: http://localhost:" << config.rpcport << std::endl;
        std::cout << "  Methods: getnewaddress, getbalance, getmininginfo, help" << std::endl;
        std::cout << std::endl;
        std::cout << "Press Ctrl+C to stop" << std::endl;
        std::cout << std::endl;

        // Phase 5.1: Initialize IBD Coordinator (must be after all components are ready)
        CIbdCoordinator ibd_coordinator(g_chainstate, g_node_context);
        g_node_context.ibd_coordinator = &ibd_coordinator;  // Register for IsSynced() access
        // v4.6.0 lane E: scope-exit quiesce for the local above (ibd_coordinator and the sync_coordinator adapter over it; the validation queue reads the adapter outside cs_main: E2).
        NodeQuiesceGuard quiesce_ibd_coordinator{NodeContext::DETACH_IBD_COORDINATOR};

        // v4.3.4 cut Block 7+8: sync_coordinator always backs onto legacy
        // CIbdCoordinator via CIbdCoordinatorAdapter. port::CPeerManager
        // class was deleted (Block 7); --usenewpeerman flag retired (Block 8).
        // Closes audit gaps G08-G11.
        g_node_context.sync_coordinator =
            std::make_unique<dilithion::net::port::CIbdCoordinatorAdapter>(ibd_coordinator);
        LogPrintf(IBD, INFO, "IBD Coordinator initialized");

        // Solo mining prevention state - declared before new_block_found handler
        // so that the handler can check mining_paused_no_peers before restarting
        static int counter = 0;
        static auto no_peers_since = std::chrono::steady_clock::time_point{};  // When peers dropped to 0
        static bool mining_paused_no_peers = false;  // Whether we auto-paused mining
        static bool mining_paused_fork = false;  // Whether we auto-paused for fork resolution
        static int last_remaining_logged = -1;  // For countdown logging
        static constexpr int SOLO_MINING_GRACE_PERIOD_SECONDS = 120;  // 2 minute grace period

        // Consensus fork detection state - detects when miner is solo on a fork
        // by tracking consecutive blocks mined by our address with no peer blocks
        static uint256 last_checked_tip_hash;
        static int consecutive_self_mined = 0;
        static bool mining_paused_consensus_fork = false;
        static bool solo_warning_shown = false;
        static constexpr int SOLO_WARNING_THRESHOLD = 5;   // Warn after 5 consecutive self-mined blocks
        static constexpr int SOLO_PAUSE_THRESHOLD = 10;    // Pause after 10 consecutive self-mined blocks

        // Tip divergence detection state - compares our tip hash vs peers' tips
        // Catches the case where we have peers but are on a different chain
        static auto divergence_since = std::chrono::steady_clock::time_point{};
        static bool mining_paused_tip_divergence = false;
        static bool tip_divergence_warned = false;
        static auto last_divergence_check = std::chrono::steady_clock::now();
        static constexpr int TIP_CHECK_INTERVAL_S = 30;    // Check every 30 seconds
        static constexpr int TIP_DIVERGE_WARN_S = 120;     // Warn after 2 minutes
        static constexpr int TIP_DIVERGE_PAUSE_S = 300;    // Pause after 5 minutes
        static constexpr int TIP_FRESHNESS_S = 300;        // Ignore stale peer data (>5 min old)

        // Rolling window for self-mined block ratio (Phase 3)
        struct RecentBlock { bool self_mined; };
        static std::deque<RecentBlock> recent_blocks;
        static constexpr size_t RECENT_BLOCK_WINDOW = 20;
        static constexpr float SOLO_WARN_RATIO = 0.80f;
        static constexpr float SOLO_PAUSE_RATIO = 0.90f;

        // ── DEFERRED-RECLAMATION STARTUP CENSUS ────────────────────────────
        // Every thread that resolves a CBlockIndex* must publish an epoch at a
        // boundary where it holds none; a thread that never does pins the whole
        // graveyard for the process lifetime. That leak is SILENT — the node runs
        // correctly and memory grows — so it is refused at startup instead.
        //
        // Two things are checked (see CChainState::EpochRegistrationComplete):
        // a DECLARED thread that never checkpointed, named; and any thread that
        // has held a CBlockIndex* while never having checkpointed, observed at the
        // resolve rather than read off a list. The second is what catches a thread
        // added later by someone who never saw this comment.
        //
        // This main thread is itself a participant (the loop below resolves the
        // tip on nearly every iteration), so it declares and checkpoints here,
        // where startup is finished and it holds nothing.
        // ⚠️ ONE-SHOT ASSERTION: NOTHING ON THIS THREAD MAY HAVE CHECKPOINTED
        // BEFORE HERE (round-8 F50, predicate spelled out per round-9 F58).
        //
        // THE PREDICATE: `IsEpochParticipant()` returns true once THIS THREAD has
        // published an epoch -- i.e. once it holds a slot from a named checkpoint.
        // Asserting its negation here says: control has reached the main loop's
        // declaration point without this thread ever having checkpointed. It is
        // written out because the last two review packs omitted the predicate and
        // the seats could not evaluate the assertion from the excerpt.
        //
        // WHAT RESTS ON IT: the exemption markers on the sleeps that run ON THIS
        // THREAD BEFORE ITS FIRST CHECKPOINT -- stated by thread, not by line
        // number, because "sixteen sleeps above this line" counts by LOCATION and
        // the thing that matters is which thread executes them. That is an
        // assumption about control flow, and it stops being true silently when
        // someone adds a checkpointing call above it.
        //
        // The exemption markers cannot check themselves; this can. If a future
        // change checkpoints the main thread earlier, every one of those sixteen
        // exemptions becomes a false reason beside a live pin -- the precise
        // failure this round's triage found five of. Cheap: one atomic load, once,
        // at startup.
        ConsensusInvariant(!g_chainstate.IsEpochParticipant());
        g_chainstate.DeclareEpochParticipant("node-main-loop");
        g_chainstate.EpochCheckpoint("node-main-loop");
        {
            std::string epoch_why;
            if (!g_chainstate.AwaitEpochRegistration(60000, epoch_why)) {
                throw std::runtime_error(
                    "REFUSING TO START -- " + epoch_why);
            }
            std::cout << "[Chain] deferred reclamation: all "
                      << g_chainstate.DeclaredEpochParticipants()
                      << " declared epoch participants have checkpointed"
                      << std::endl;
        }

        uint64_t epoch_census_ticks = 0;
        // Main loop
        while (g_node_state.running) {
            // DEFERRED-RECLAMATION CHECKPOINT — the top of the node main loop.
            // This thread resolves index pointers on nearly every iteration (the
            // GetTip() below is the first), so it is a participant; the pin bound
            // is one loop iteration. Placed BEFORE the per-iteration sleep, which
            // is the instant it provably holds nothing.
            g_chainstate.EpochCheckpoint("node-main-loop");

            // ── THE DRAIN. ⚠️ THIS WAS MISSING FOR A COMMIT, AND ITS ABSENCE WAS
            // A SILENT UNBOUNDED LEAK: every checkpoint was wired, the graveyard
            // filled on every eviction, and NOTHING IN PRODUCTION EVER FREED IT.
            // The node behaved perfectly and grew. Found by an external reviewer,
            // not by this branch's own tests — every one of which called
            // DrainGraveyard() itself, which is exactly how a test can confirm a
            // mechanism works while nothing invokes it.
            //
            // Here, once a second, is the right place: it takes cs_main briefly,
            // frees only what every registered thread has passed, and is off every
            // hot path. A stalled main loop stops the drain rather than corrupting
            // anything — the graveyard grows, and the tripwire in the evictor says
            // so in the log.
            g_chainstate.DrainGraveyard();

            // Threads started AFTER the startup census (the miners, which only
            // spawn when mining begins) are not covered by it, and neither is a
            // thread added later that resolves without checkpointing. Re-run the
            // census periodically and say so LOUDLY: at this point the node is
            // live, so refusing to run is not on the table -- the graveyard simply
            // stops draining, which is safe and unbounded, and an operator seeing
            // memory grow needs this line in the log to know why.
            if (++epoch_census_ticks % 300 == 0) {
                std::string epoch_why;
                if (!g_chainstate.EpochRegistrationComplete(epoch_why)) {
                    std::cerr << "[Chain] ⚠️  GRAVEYARD PINNED: " << epoch_why
                              << std::endl;
                }

                // ⚠️ THE OFFLINE-RESOLVE COUNTER HAD NO PRODUCTION OBSERVER, so a
                // mispaired quiesce/checkpoint was recorded and never read outside
                // the bench. A non-zero value means some thread resolved a
                // CBlockIndex* after publishing "I hold nothing" — made safe at the
                // resolve, but it says a scope pairing is wrong somewhere, and that
                // only gets fixed if it is said out loud. Reported on each increase,
                // not every tick.
                static uint64_t s_reported_offline_resolves = 0;
                const uint64_t offline_resolves = CChainState::OfflineResolveCount();
                if (offline_resolves > s_reported_offline_resolves) {
                    std::cerr << "[Chain] ⚠️  " << offline_resolves
                              << " resolve(s) happened while a thread was OFFLINE. "
                              << "A quiesce/checkpoint pairing is wrong: some thread "
                              << "takes a CBlockIndex* after publishing that it holds "
                              << "none. Safe at the resolve, wrong by design."
                              << std::endl;
                    s_reported_offline_resolves = offline_resolves;
                }
            }

            // ⚠️ OFFLINE ACROSS THE MAIN LOOP'S OWN SLEEP (round-8 F46). This
            // loop checkpoints at its top and then sleeps one second EVERY
            // ITERATION, so the node's main thread spent essentially all of its
            // life holding an epoch it published a second ago -- capping
            // DrainGraveyard's minimum continuously, on every node, forever.
            //
            // ⚠️ FOUND BY scripts/check_participant_waits.sh ON ITS FIRST RUN,
            // not by review: it is the same shape as F45 and F46 and it survived
            // both of those rounds because a one-second sleep does not look like
            // a defect next to a two-minute one.
            //
            // ⚠️ PRECISELY WHAT IT COSTS, because the first version of this
            // comment overstated it (round-8 LOW). The loop re-checkpoints every
            // iteration, so this is BOUNDED LAG -- the reclamation floor trails
            // the true epoch by about one second, permanently -- and NOT
            // indefinite accumulation. It never stops reclamation; it keeps it
            // one second behind, on every node, forever. That is worth fixing and
            // is not the unbounded freeze a parked thread causes. The scope stays;
            // the claim is corrected.
            {
                EpochOfflineScope offline(&g_chainstate);
                // One-second tick in 50 ms slices: a shutdown request clears
                // g_node_state.running and is seen within 50 ms, not up to 1 s.
                for (int tick_slice = 0; tick_slice < 20 && g_node_state.running; ++tick_slice) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            }

            // v4.0.18: keep the RegistrationManager driving on every iteration.
            // Non-blocking: just publishes fresh inputs and wakes its worker.
            if (s_registrationManager) {
                auto tipH = g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0;
                s_registrationManager->Tick(static_cast<uint32_t>(tipH),
                                             g_node_state.running.load());
            }

            // Check if new block was found and mining template needs update
            if (g_node_state.new_block_found.load()) {
                std::cout << "[Mining] New block found, updating template..." << std::endl;

                // Determine current height for VDF/RandomX decision
                unsigned int next_height = g_chainstate.GetTip() ?
                    g_chainstate.GetTip()->nHeight + 1 : 1;

                if (vdf_miner.IsRunning()) {
                    // VDF mining mode: signal epoch change (VDF miner handles restart internally)
                    // VDF Distribution: pass current tip height so miner can decide whether to
                    // abort (new height) or continue (same height — distribution opportunity)
                    int newTipHeight = g_chainstate.GetHeight();
                    vdf_miner.OnNewBlock(newTipHeight);
                } else if (miner.IsMining()) {
                    // ========================================================================
                    // BUG #109 FIX: Stop mining and WAIT for threads to fully stop
                    // ========================================================================
                    miner.StopMining();
                    int wait_count = 0;
                    while (miner.IsMining() && wait_count < 20) {
                        // ⚠️ OFFLINE: this sleep is INSIDE the main loop, AFTER its checkpoint, so the
                        // node's epoch is published and frozen for its whole duration (round-8 F47
                        // triage: waiting up to 2 s (20 x 100 ms) for the miner to stop, inside the loop).
                        //
                        // ⚠️ THESE FIVE WERE ASSUMED TO BE STARTUP/SHUTDOWN AND ARE NOT. The triage
                        // brief said the node-main residue was "sleeps that run before the loop
                        // publishes anything"; brace-matching the loop (opens :8134, closes :8918)
                        // put five of them INSIDE it. Exempting on the assumption would have written
                        // a false reason next to a live defect -- which is worse than no marker,
                        // because the marker is what stops the next reader looking.
                        {
                            EpochOfflineScope offline(&g_chainstate);
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                        }
                        wait_count++;
                    }
                    if (wait_count >= 20) {
                        std::cerr << "[Mining] WARNING: Mining threads slow to stop" << std::endl;
                    }
                }
                // Additional small delay to ensure any in-flight block submission completes
                // ⚠️ OFFLINE: this sleep is INSIDE the main loop, AFTER its checkpoint, so the
                // node's epoch is published and frozen for its whole duration (round-8 F47
                // triage: in-flight block-submission settle, 50 ms inside the main loop).
                //
                // ⚠️ THESE FIVE WERE ASSUMED TO BE STARTUP/SHUTDOWN AND ARE NOT. The triage
                // brief said the node-main residue was "sleeps that run before the loop
                // publishes anything"; brace-matching the loop (opens :8134, closes :8918)
                // put five of them INSIDE it. Exempting on the assumption would have written
                // a false reason next to a live defect -- which is worse than no marker,
                // because the marker is what stops the next reader looking.
                {
                    EpochOfflineScope offline(&g_chainstate);
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }

                // Restart mining if appropriate (skip if paused or VDF miner handles itself)
                if (g_node_state.mining_enabled.load() && !IsInitialBlockDownload()
                    && !mining_paused_no_peers && !mining_paused_fork && !mining_paused_consensus_fork
                    && !mining_paused_tip_divergence && !vdf_miner.IsRunning()) {

                    if (shouldUseVDF(next_height)) {
                        // Switch to VDF mining (if not already running)
                        std::cout << "[Mining] Switching to VDF mining at height " << next_height << std::endl;
                        std::vector<uint8_t> pubKeyHash = wallet.GetPubKeyHash();
                        if (pubKeyHash.size() >= 20) {
                            std::array<uint8_t, 20> addr{};
                            std::copy(pubKeyHash.begin(), pubKeyHash.begin() + 20, addr.begin());
                            vdf_miner.SetMinerAddress(addr);
                        }
                        vdf_miner.Start();
                    } else {
                        // RandomX mining: rebuild template and restart
                        std::optional<CBlockTemplate> templateOpt;
                        constexpr int MAX_TEMPLATE_RETRIES = 3;
                        for (int attempt = 1; attempt <= MAX_TEMPLATE_RETRIES; attempt++) {
                            templateOpt = BuildMiningTemplate(blockchain, wallet, false, config.mining_address_override);
                            if (templateOpt) break;
                            std::cerr << "[Mining] Template build failed (attempt " << attempt << "/" << MAX_TEMPLATE_RETRIES << ")" << std::endl;
                            if (attempt < MAX_TEMPLATE_RETRIES) {
                                // ⚠️ OFFLINE: this sleep is INSIDE the main loop, AFTER its checkpoint, so the
                                // node's epoch is published and frozen for its whole duration (round-8 F47
                                // triage: template-build retry, 500 ms inside the main loop -- ⚠️ this said
                                // "50 ms" until round-8 F50 caught it: the call is
                                // milliseconds(500). A wrong duration in the comment
                                // that fixes wrong-duration comments.)
                                //
                                // ⚠️ THESE FIVE WERE ASSUMED TO BE STARTUP/SHUTDOWN AND ARE NOT. The triage
                                // brief said the node-main residue was "sleeps that run before the loop
                                // publishes anything"; brace-matching the loop (opens :8134, closes :8918)
                                // put five of them INSIDE it. Exempting on the assumption would have written
                                // a false reason next to a live defect -- which is worse than no marker,
                                // because the marker is what stops the next reader looking.
                                {
                                    EpochOfflineScope offline(&g_chainstate);
                                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                                }
                            }
                        }
                        if (templateOpt) {
                            miner.StartMining(*templateOpt);
                            std::cout << "[Mining] Resumed mining on block height " << templateOpt->nHeight << std::endl;
                        } else {
                            std::cerr << "[ERROR] Failed to build mining template after " << MAX_TEMPLATE_RETRIES << " attempts!" << std::endl;
                        }
                    }
                }

                // Clear flag
                g_node_state.new_block_found = false;
            }

            // ========================================
            // BUG #54 FIX: Deferred mining startup after IBD
            // ========================================
            // If mining was deferred due to IBD, check if we can start now
            if (mining_deferred_for_ibd && !miner.IsMining() && !vdf_miner.IsRunning()) {
                static int ibd_progress_counter = 0;
                ibd_progress_counter++;

                if (!IsInitialBlockDownload()) {
                    // IBD complete - start mining!
                    std::cout << "[5/6] IBD sync complete!" << std::endl;
                    std::cout << "[6/6] Starting mining..." << std::endl;

                    // BUG #97 FIX: Initialize mining mode AFTER sync completes (not during startup)
                    // This prevents "[MINING] Initializing dataset..." messages during wallet setup
                    if (!randomx_is_mining_mode_ready()) {
                        std::cout << "  Initializing RandomX mining mode (FULL)..." << std::endl;
                        randomx_set_large_pages_allowed(1);  // this path only runs when mining
                        randomx_init_mining_mode_async(rx_key, strlen(rx_key));
                        std::cout << "  [WAIT] Waiting for dataset initialization..." << std::endl;
                        auto wait_start = std::chrono::steady_clock::now();
                        while (!randomx_is_mining_mode_ready() && g_node_state.running) {
                            // ⚠️ OFFLINE: this sleep is INSIDE the main loop, AFTER its checkpoint, so the
                            // node's epoch is published and frozen for its whole duration (round-8 F47
                            // triage: RandomX DATASET INITIALISATION wait -- this one can run for MINUTES on a cold start, and it polls at 100 ms with the loop's epoch published).
                            //
                            // ⚠️ THESE FIVE WERE ASSUMED TO BE STARTUP/SHUTDOWN AND ARE NOT. The triage
                            // brief said the node-main residue was "sleeps that run before the loop
                            // publishes anything"; brace-matching the loop (opens :8134, closes :8918)
                            // put five of them INSIDE it. Exempting on the assumption would have written
                            // a false reason next to a live defect -- which is worse than no marker,
                            // because the marker is what stops the next reader looking.
                            {
                                EpochOfflineScope offline(&g_chainstate);
                            std::this_thread::sleep_for(std::chrono::milliseconds(100));
                            }
                            auto elapsed = std::chrono::steady_clock::now() - wait_start;
                            if (std::chrono::duration_cast<std::chrono::seconds>(elapsed).count() > 120) {
                                std::cerr << "  [WARN] FULL mode init timeout, starting with LIGHT mode" << std::endl;
                                break;
                            }
                        }
                        auto wait_time = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::steady_clock::now() - wait_start).count();
                        std::cout << "  [OK] Mining mode ready (FULL, " << wait_time << "s)" << std::endl;
                    } else {
                        std::cout << "  [OK] Mining mode ready (FULL mode)" << std::endl;
                    }

                    unsigned int current_height = g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0;
                    std::cout << "  [OK] Current blockchain height: " << current_height << std::endl;

                    // Ensure MIK identity is registered before mining. If this
                    // fails (wallet locked, seeds unreachable, etc.), do NOT
                    // start any miner — Handler 1's CanMine() gate in the
                    // main loop will start it once RegistrationManager
                    // reaches READY.
                    if (EnsureMIKRegistered(wallet, current_height + 1)) {
                        if (shouldUseVDF(current_height + 1)) {
                            std::cout << "  [VDF] Starting VDF mining after IBD" << std::endl;
                            std::vector<uint8_t> pubKeyHash = wallet.GetPubKeyHash();
                            if (pubKeyHash.size() >= 20) {
                                std::array<uint8_t, 20> addr{};
                                std::copy(pubKeyHash.begin(), pubKeyHash.begin() + 20, addr.begin());
                                vdf_miner.SetMinerAddress(addr);
                            }
                            vdf_miner.Start();
                            mining_deferred_for_ibd = false;
                        } else {
                            auto templateOpt = BuildMiningTemplate(blockchain, wallet, true, config.mining_address_override);
                            if (!templateOpt) {
                                // Retry up to 3 times with 1s delays
                                for (int attempt = 1; attempt <= 3 && !templateOpt; attempt++) {
                                    std::cerr << "[Mining] Template build failed, retrying (" << attempt << "/3)..." << std::endl;
                                    // ⚠️ OFFLINE: this sleep is INSIDE the main loop, AFTER its checkpoint, so the
                                    // node's epoch is published and frozen for its whole duration (round-8 F47
                                    // triage: template-build retry, 3 x 1 s inside the main loop).
                                    //
                                    // ⚠️ THESE FIVE WERE ASSUMED TO BE STARTUP/SHUTDOWN AND ARE NOT. The triage
                                    // brief said the node-main residue was "sleeps that run before the loop
                                    // publishes anything"; brace-matching the loop (opens :8134, closes :8918)
                                    // put five of them INSIDE it. Exempting on the assumption would have written
                                    // a false reason next to a live defect -- which is worse than no marker,
                                    // because the marker is what stops the next reader looking.
                                    {
                                        EpochOfflineScope offline(&g_chainstate);
                                    std::this_thread::sleep_for(std::chrono::seconds(1));
                                    }
                                    templateOpt = BuildMiningTemplate(blockchain, wallet, true, config.mining_address_override);
                                }
                            }
                            if (templateOpt) {
                                miner.StartMining(*templateOpt);
                                std::cout << "  [OK] Mining started with " << mining_threads << " threads" << std::endl;
                                mining_deferred_for_ibd = false;
                            } else {
                                std::cerr << "[ERROR] Failed to build mining template after retries!" << std::endl;
                            }
                        }
                    } else {
                        std::cerr << "[Mining] MIK registration not ready after IBD — mining deferred." << std::endl;
                        std::cerr << "[Mining] Main loop will retry via RegistrationManager." << std::endl;
                        mining_deferred_for_ibd = false;
                    }
                } else if (ibd_progress_counter % 10 == 0) {
                    // Show progress every 10 seconds
                    int height = g_chainstate.GetTip() ? g_chainstate.GetTip()->nHeight : 0;
                    int peerHeight = g_node_context.peer_manager ? g_node_context.peer_manager->GetBestPeerHeight() : 0;
                    bool hasHandshakes = g_node_context.peer_manager && g_node_context.peer_manager->HasCompletedHandshakes();
                    if (peerHeight > 0 || hasHandshakes) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "  [IBD] Progress: height=" << height
                                      << " peers_best=" << peerHeight << std::endl;

                        // Diagnostic: warn if stuck at height 0 for >10 minutes despite having peers
                        if (height == 0 && peerHeight > 0) {
                            static auto stuck_since = std::chrono::steady_clock::now();
                            static auto last_warning = std::chrono::steady_clock::time_point();
                            auto now = std::chrono::steady_clock::now();
                            auto stuck_mins = std::chrono::duration_cast<std::chrono::minutes>(now - stuck_since).count();
                            auto since_warning = std::chrono::duration_cast<std::chrono::minutes>(now - last_warning).count();
                            if (stuck_mins >= 10 && since_warning >= 5) {
                                last_warning = now;
                                int hdrHeight = g_node_context.headers_manager ? g_node_context.headers_manager->GetBestHeight() : -1;
                                int syncPeer = g_node_context.sync_coordinator ? g_node_context.sync_coordinator->GetHeadersSyncPeer() : -1;
                                std::cout << "\n  [WARN] Node stuck at height 0 for " << stuck_mins << " minutes despite having peers." << std::endl;
                                std::cout << "  [WARN] Headers height: " << hdrHeight << ", sync peer: " << syncPeer << std::endl;
                                std::cout << "  [WARN] If headers=0, the seed may not be responding to GETHEADERS." << std::endl;
                                std::cout << "  [WARN] Try these fixes:" << std::endl;
                                std::cout << "  [WARN]   1. Download bootstrap from https://github.com/dilithion/dilithion/releases" << std::endl;
                                std::cout << "  [WARN]   2. Run `dilithion-node --reset-chain` to wipe chain data (preserves wallet.dat + mik_registration.dat)" << std::endl;
                                std::cout << "  [WARN]   3. Use --addnode=138.197.68.128:8444 to connect directly to seed nodes" << std::endl;
                                std::cout << "  [WARN]   4. If in a country with internet restrictions, use a VPN\n" << std::endl;
                            }
                        }
                    } else {
                        if (g_verbose.load(std::memory_order_relaxed)) {
                            size_t peerCount = g_node_context.peer_manager ? g_node_context.peer_manager->GetConnectionCount() : 0;
                            std::cout << "  [IBD] Waiting for peer handshakes... (connections=" << peerCount << ")" << std::endl;
                        }
                    }
                }
            }

            // Periodic tasks
            // - Update mempool
            // - Process P2P messages
            // - Update mining stats
            // - Block download coordination (IBD)

            // ========================================
            // BLOCK DOWNLOAD COORDINATION (IBD)
            // ========================================
            // Phase 5.1: Use IBD Coordinator instead of inline logic.
            // This encapsulates all IBD logic (backoff, queueing, fetching, retries).
            // Phase 6 PR6.5a fix-up 2026-04-27: route Tick() through
            // ISyncCoordinator. Post v4.3.4 cut, this always routes to
            // CIbdCoordinator::Tick via CIbdCoordinatorAdapter (the
            // alternate port::CPeerManager Tick was retired in Block 7).
            if (g_node_context.sync_coordinator) {
                g_node_context.sync_coordinator->Tick();
            }

            // v4.3.2 M1 fix: poll chainstate's UTXO/chain rebuild flags and
            // surface auto_rebuild + shutdown if either fires. Lifted out of
            // CIbdCoordinator::Tick so it runs in BOTH legacy (flag=0) and
            // port (flag=1) sync-coordinator configurations. Single helper,
            // single call site, single point of truth for the recovery path.
            // See dilv-node.cpp main loop for full context.
            //
            // v4.3.2 M1 H1 (Layer-3 review 2026-05-04): pass config.datadir,
            // NOT g_chainParams->dataDir — chainparams field ignores
            // --datadir=PATH; startup marker detection reads config.datadir.
            // Divergent paths silently sever recovery on non-default datadirs.
            Dilithion::MaybeTriggerChainRebuild(g_chainstate, config.datadir, &g_node_state.running);

            // v4.4 Block 8: start the periodic integrity monitor once IBD has
            // fully exited (g_utxo_sync_enabled == true). Lifecycle gate per
            // RT F-4 — the monitor would otherwise see read-merged LevelDB
            // state during IBD-tail that masks partial-write durability gaps.
            // Construction happened post-startup-integrity-check above; we just
            // need to flip the start-flag once the IBD exit signal fires.
            if (integrity_monitor && !integrity_monitor_started &&
                g_utxo_sync_enabled.load(std::memory_order_relaxed)) {
                integrity_monitor->Start();
                integrity_monitor_started = true;
                std::cout << "[v4.4] ChainstateIntegrityMonitor started "
                          << "(6h cycle, last 500 blocks, snapshot-then-walk)" << std::endl;
            }

            // IBD DEBUG: Log that Tick() returned and main loop continues
            static int main_loop_count = 0;
            if (g_verbose.load(std::memory_order_relaxed) && (++main_loop_count <= 5 || main_loop_count % 60 == 0)) {
                std::cerr << "[MAIN-LOOP-DEBUG] Tick() returned, loop iteration #" << main_loop_count << std::endl;
            }

            // Print mining stats every 10 seconds if mining
            // BUG #181 FIX: Use miner.IsMining() instead of config.start_mining
            // config.start_mining is only true for --mine flag. If mining was started
            // via RPC (startmining) or wallet UI, template refresh and mempool tx
            // inclusion never fired, causing transactions to never be mined.
            if (miner.IsMining() && ++counter % 10 == 0) {
                auto stats = miner.GetStats();
                std::cout << "[Mining] Hash rate: " << miner.GetHashRate() << " H/s, "
                         << "Total hashes: " << stats.nHashesComputed << std::endl;

                // Update mining metrics for Prometheus
                g_metrics.mining_active.store(miner.IsMining() ? 1 : 0);
                g_metrics.hashrate.store(miner.GetHashRate());
                g_metrics.hashes_total.store(stats.nHashesComputed);

                // ========================================================================
                // BUG #109 FIX: Periodic template refresh to include mempool transactions
                // ========================================================================
                // Previously, templates were only rebuilt when a new block was found.
                // This caused transactions to never be mined because the miner kept
                // using stale templates without mempool transactions.
                //
                // Now we refresh the template every 10 seconds if:
                // 1. Mining is active
                // 2. Mempool has transactions
                // 3. We're not in IBD
                //
                // This is similar to Bitcoin Core's getblocktemplate behavior.
                // Template refresh is active: rebuilds on mempool changes and
                // EDA gap detection (every 60s when gap > 6 blocks).
                if (miner.IsMining()) {
                    bool shouldRefresh = false;

                    // Refresh for mempool transactions
                    CTxMemPool* mempool = g_mempool.load();
                    if (mempool && mempool->Size() > 0) {
                        std::cout << "[Mining] Mempool has " << mempool->Size()
                                  << " tx(s), refreshing template..." << std::endl;
                        shouldRefresh = true;
                    }

                    // EDA template refresh: rebuild template every 60s so EDA difficulty
                    // steps down as the gap grows. Without this, the miner uses stale nBits
                    // from when the template was first built and never benefits from further
                    // EDA reductions.
                    static auto lastEdaRefresh = std::chrono::steady_clock::now();
                    if (!shouldRefresh && Dilithion::g_chainParams) {
                        int64_t blockTime = static_cast<int64_t>(Dilithion::g_chainParams->blockTime);
                        int64_t edaThreshold = 6 * blockTime;  // Same as EDA_THRESHOLD_BLOCKS * blockTime
                        CBlockIndex* pTip = g_chainstate.GetTip();
                        if (pTip) {
                            int64_t gap = static_cast<int64_t>(std::time(nullptr)) - static_cast<int64_t>(pTip->nTime);
                            auto timeSinceRefresh = std::chrono::steady_clock::now() - lastEdaRefresh;
                            if (gap > edaThreshold && timeSinceRefresh > std::chrono::seconds(60)) {
                                shouldRefresh = true;
                                lastEdaRefresh = std::chrono::steady_clock::now();
                            }
                        }
                    }

                    if (shouldRefresh) {
                        auto templateOpt = BuildMiningTemplate(blockchain, wallet, false, config.mining_address_override);
                        if (templateOpt) {
                            miner.UpdateTemplate(*templateOpt);
                        }
                    }
                }

                // ========================================================================
                // BUG #49 + BUG #180: Solo mining prevention with 120s grace period
                // ========================================================================
                // After IBD completes, if peers disconnect:
                // - Start 120 second countdown
                // - If no peer reconnects within 120s, auto-pause mining
                // - When peer reconnects, auto-resume mining
                // This prevents accidentally creating a fork while disconnected.
                size_t peer_count = g_node_context.peer_manager ? g_node_context.peer_manager->GetConnectionCount() : 0;
                auto now = std::chrono::steady_clock::now();

                if (peer_count == 0) {
                    // No peers - check if we need to start countdown or pause mining
                    if (no_peers_since == std::chrono::steady_clock::time_point{}) {
                        // Just lost peers - start the countdown
                        no_peers_since = now;
                        if (miner.IsMining()) {
                            std::cout << "[Mining] WARNING: No connected peers - " << SOLO_MINING_GRACE_PERIOD_SECONDS
                                      << "s grace period started" << std::endl;
                        }
                    } else if (miner.IsMining() && !mining_paused_no_peers) {
                        // Check if grace period expired
                        auto seconds_without_peers = std::chrono::duration_cast<std::chrono::seconds>(now - no_peers_since).count();

                        if (seconds_without_peers >= SOLO_MINING_GRACE_PERIOD_SECONDS) {
                            // Grace period expired - pause mining
                            std::cout << "[Mining] PAUSING: No peers for " << seconds_without_peers << " seconds" << std::endl;
                            std::cout << "[Mining] Mining will resume automatically when a peer connects" << std::endl;
                            if (vdf_miner.IsRunning()) vdf_miner.Stop();
                            miner.StopMining();
                            mining_paused_no_peers = true;
                        } else {
                            // Still in grace period - show countdown every 30 seconds
                            int remaining = SOLO_MINING_GRACE_PERIOD_SECONDS - static_cast<int>(seconds_without_peers);
                            if ((remaining % 30 == 0 || remaining <= 10) && remaining != last_remaining_logged) {
                                std::cout << "[Mining] WARNING: No peers - mining will pause in " << remaining << "s" << std::endl;
                                last_remaining_logged = remaining;
                            }
                        }
                    }
                } else {
                    // Have peers - reset countdown and resume if paused
                    if (no_peers_since != std::chrono::steady_clock::time_point{}) {
                        if (miner.IsMining() || mining_paused_no_peers) {
                            std::cout << "[Mining] Peer connected - grace period cancelled" << std::endl;
                        }
                        no_peers_since = std::chrono::steady_clock::time_point{};
                        last_remaining_logged = -1;
                    }

                    if (mining_paused_no_peers) {
                        // Was paused due to no peers - resume mining
                        std::cout << "[Mining] Peer connectivity restored - resuming mining" << std::endl;
                        mining_paused_no_peers = false;

                        // Rebuild template and restart mining
                        unsigned int resume_height = g_chainstate.GetTip() ?
                            g_chainstate.GetTip()->nHeight + 1 : 1;
                        if (shouldUseVDF(resume_height) && !vdf_miner.IsRunning()) {
                            vdf_miner.Start();
                            std::cout << "[Mining] VDF mining resumed" << std::endl;
                        } else if (!shouldUseVDF(resume_height)) {
                            auto templateOpt = BuildMiningTemplate(blockchain, wallet, false, config.mining_address_override);
                            if (templateOpt) {
                                miner.StartMining(*templateOpt);
                                std::cout << "[Mining] Mining resumed with fresh template" << std::endl;
                            } else {
                                std::cerr << "[Mining] ERROR: Failed to build template for resume" << std::endl;
                            }
                        }
                    }
                }

                // ========================================================================
                // Fork detection: Pause RandomX mining during fork resolution
                // ========================================================================
                // When a competing chain is detected (headers with unknown parent),
                // pause RandomX mining to avoid wasting hashpower on potentially orphaned blocks.
                // VDF miner is NOT stopped: VDF blocks are deterministic (no wasted work),
                // sequential (can't parallelize), and can help resolve the fork by advancing
                // the chain. Stopping VDF miners during fork detection caused chain stalls
                // when multiple VDF miners produced simultaneous blocks.
                if (g_node_context.fork_detected.load() && miner.IsMining() && !mining_paused_fork) {
                    std::cout << "[Mining] PAUSING RandomX: Fork detected - resolving competing chain..." << std::endl;
                    std::cout << "[Mining] Mining will resume automatically when fork is resolved" << std::endl;
                    miner.StopMining();
                    mining_paused_fork = true;
                }

                // Resume mining when fork is resolved
                if (mining_paused_fork && !g_node_context.fork_detected.load()) {
                    std::cout << "[Mining] Fork resolved - resuming mining" << std::endl;
                    mining_paused_fork = false;

                    // Rebuild template and restart mining
                    unsigned int fork_resume_height = g_chainstate.GetTip() ?
                        g_chainstate.GetTip()->nHeight + 1 : 1;
                    if (shouldUseVDF(fork_resume_height) && !vdf_miner.IsRunning()) {
                        vdf_miner.Start();
                        std::cout << "[Mining] VDF mining resumed after fork resolution" << std::endl;
                    } else if (!shouldUseVDF(fork_resume_height)) {
                        auto templateOpt = BuildMiningTemplate(blockchain, wallet, false, config.mining_address_override);
                        if (templateOpt) {
                            miner.StartMining(*templateOpt);
                            std::cout << "[Mining] Mining resumed with fresh template after fork resolution" << std::endl;
                        } else {
                            std::cerr << "[Mining] ERROR: Failed to build template after fork resolution" << std::endl;
                        }
                    }
                }
            }

            // ========================================================================
            // Consensus fork detection: Solo mining on private fork
            // ========================================================================
            // Detects when we've mined many consecutive blocks with no blocks from
            // other miners - a strong signal of a consensus fork. Our blocks are
            // valid locally but rejected by the network, causing wasted work.
            // Runs every iteration (cheap hash comparison, heavy work only on tip change).
            // Placed OUTSIDE the miner.IsMining() block so resume works when paused.
            {
                CBlockIndex* tipIndex = g_chainstate.GetTip();
                if (tipIndex && g_node_state.mining_enabled.load()) {
                    uint256 tipHash = tipIndex->GetBlockHash();

                    if (tipHash != last_checked_tip_hash) {
                        last_checked_tip_hash = tipHash;

                        // Read the tip block to identify the miner
                        CBlock tipBlock;
                        if (blockchain.ReadBlock(tipHash, tipBlock)) {
                            CBlockValidator validator;
                            std::vector<CTransactionRef> transactions;
                            std::string error;

                            if (validator.DeserializeBlockTransactions(tipBlock, transactions, error)
                                && !transactions.empty() && !transactions[0]->vout.empty()) {

                                std::vector<uint8_t> tipMinerPkh = WalletCrypto::ExtractPubKeyHash(
                                    transactions[0]->vout[0].scriptPubKey);

                                // Determine our mining pubkey hash
                                std::vector<uint8_t> ourPkh;
                                if (!config.mining_address_override.empty()) {
                                    CDilithiumAddress addr;
                                    addr.SetString(config.mining_address_override);
                                    const std::vector<uint8_t>& addrData = addr.GetData();
                                    if (addrData.size() >= 21) {
                                        ourPkh.assign(addrData.begin() + 1, addrData.begin() + 21);
                                    }
                                } else {
                                    ourPkh = wallet.GetPubKeyHash();
                                }

                                if (!tipMinerPkh.empty() && !ourPkh.empty()) {
                                    bool is_self_mined = (tipMinerPkh == ourPkh);

                                    // Rolling window: track self-mined ratio over last N blocks
                                    recent_blocks.push_back({is_self_mined});
                                    if (recent_blocks.size() > RECENT_BLOCK_WINDOW) {
                                        recent_blocks.pop_front();
                                    }

                                    // Check rolling window ratio (independent of sequential counter)
                                    if (recent_blocks.size() >= 10) {
                                        int self_count = 0;
                                        for (const auto& rb : recent_blocks) {
                                            if (rb.self_mined) self_count++;
                                        }
                                        float ratio = static_cast<float>(self_count) / static_cast<float>(recent_blocks.size());
                                        size_t peer_cnt = g_node_context.peer_manager ? g_node_context.peer_manager->GetConnectionCount() : 0;

                                        if (ratio >= SOLO_PAUSE_RATIO && peer_cnt > 0
                                            && !mining_paused_consensus_fork) {
                                            std::cout << std::endl;
                                            std::cout << "[Mining] WARNING: " << static_cast<int>(ratio * 100)
                                                      << "% of last " << recent_blocks.size()
                                                      << " blocks are self-mined (with " << peer_cnt << " peers)" << std::endl;
                                            std::cout << "[Mining] This strongly suggests a fork - pausing mining" << std::endl;
                                            std::cout << std::endl;
                                            if (miner.IsMining()) miner.StopMining();
                                            mining_paused_consensus_fork = true;
                                        } else if (ratio >= SOLO_WARN_RATIO && peer_cnt > 0
                                                   && !solo_warning_shown) {
                                            std::cout << "[Mining] WARNING: " << static_cast<int>(ratio * 100)
                                                      << "% of last " << recent_blocks.size()
                                                      << " blocks are self-mined" << std::endl;
                                        }
                                    }

                                    if (is_self_mined) {
                                        // Sequential counter (existing logic)
                                        consecutive_self_mined++;

                                        if (consecutive_self_mined >= SOLO_PAUSE_THRESHOLD
                                            && !mining_paused_consensus_fork) {
                                            // CRITICAL: Auto-pause mining
                                            std::cout << std::endl;
                                            std::cout << "[Mining] ================================================" << std::endl;
                                            std::cout << "[Mining] CRITICAL: " << consecutive_self_mined
                                                      << " consecutive blocks mined solo" << std::endl;
                                            std::cout << "[Mining] You appear to be on a CONSENSUS FORK" << std::endl;
                                            std::cout << "[Mining] Your blocks are NOT being accepted by the network" << std::endl;
                                            std::cout << "[Mining] ================================================" << std::endl;
                                            std::cout << "[Mining] Mining PAUSED to prevent further wasted work" << std::endl;
                                            std::cout << "[Mining] Please update to the latest version at dilithion.org" << std::endl;
                                            std::cout << "[Mining] Mining will resume when blocks from other miners arrive" << std::endl;
                                            std::cout << "[Mining] ================================================" << std::endl;
                                            std::cout << std::endl;
                                            if (miner.IsMining()) miner.StopMining();
                                            mining_paused_consensus_fork = true;
                                        } else if (consecutive_self_mined >= SOLO_WARNING_THRESHOLD
                                                   && !solo_warning_shown) {
                                            // Warning: unusual solo mining pattern
                                            std::cout << std::endl;
                                            std::cout << "[Mining] WARNING: You have mined " << consecutive_self_mined
                                                      << " consecutive blocks with no blocks from other miners" << std::endl;
                                            std::cout << "[Mining] This is unusual and may indicate a consensus fork" << std::endl;
                                            std::cout << "[Mining] Ensure you are running the latest version from dilithion.org" << std::endl;
                                            std::cout << std::endl;
                                            solo_warning_shown = true;
                                        }
                                    } else {
                                        // Another miner's block - healthy network activity
                                        if (consecutive_self_mined >= SOLO_WARNING_THRESHOLD) {
                                            std::cout << "[Mining] Block from another miner received - solo mining counter reset" << std::endl;
                                        }
                                        consecutive_self_mined = 0;
                                        solo_warning_shown = false;

                                        // Resume mining if paused due to consensus fork
                                        if (mining_paused_consensus_fork) {
                                            std::cout << std::endl;
                                            std::cout << "[Mining] ================================================" << std::endl;
                                            std::cout << "[Mining] Block from another miner detected!" << std::endl;
                                            std::cout << "[Mining] Consensus fork appears resolved - resuming mining" << std::endl;
                                            std::cout << "[Mining] ================================================" << std::endl;
                                            std::cout << std::endl;
                                            mining_paused_consensus_fork = false;

                                            unsigned int resume_height = tipIndex->nHeight + 1;
                                            if (shouldUseVDF(resume_height) && !vdf_miner.IsRunning()) {
                                                vdf_miner.Start();
                                                std::cout << "[Mining] VDF mining resumed after consensus fork resolved" << std::endl;
                                            } else if (!shouldUseVDF(resume_height)) {
                                                auto templateOpt = BuildMiningTemplate(blockchain, wallet, false, config.mining_address_override);
                                                if (templateOpt) {
                                                    miner.StartMining(*templateOpt);
                                                    std::cout << "[Mining] Mining resumed after consensus fork resolved" << std::endl;
                                                } else {
                                                    std::cerr << "[Mining] ERROR: Failed to build template for consensus fork resume" << std::endl;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // ========================================================================
            // Tip Divergence Detection: Compare our chain tip vs peers' chain tips
            // ========================================================================
            // Detects when our tip hash diverges from all connected peers, even when
            // peers are connected and some blocks arrive. This catches the case where
            // we're mining on a minority fork (e.g. Captain Brown's scenario: 3 peers
            // connected, 26 blocks mined, 0 on main chain).
            {
                auto now_div = std::chrono::steady_clock::now();
                auto secs_since_check = std::chrono::duration_cast<std::chrono::seconds>(
                    now_div - last_divergence_check).count();

                if (secs_since_check >= TIP_CHECK_INTERVAL_S
                    && g_node_state.mining_enabled.load()
                    && !IsInitialBlockDownload()) {

                    last_divergence_check = now_div;

                    CBlockIndex* pTip = g_chainstate.GetTip();
                    if (pTip && g_node_context.peer_manager) {
                        uint256 our_hash = pTip->GetBlockHash();
                        int our_height = pTip->nHeight;

                        auto connected_peers = g_node_context.peer_manager->GetConnectedPeers();
                        int peers_with_data = 0;
                        int peers_at_our_level = 0;
                        int peers_agree = 0;

                        for (const auto& peer : connected_peers) {
                            if (peer->best_known_hash.IsNull()) continue;

                            // Skip peers with stale tip data
                            auto tip_age = std::chrono::duration_cast<std::chrono::seconds>(
                                now_div - peer->last_tip_update).count();
                            if (tip_age > TIP_FRESHNESS_S) continue;

                            peers_with_data++;

                            // Only compare peers within ±2 of our height
                            if (std::abs(peer->best_known_height - our_height) <= 2) {
                                peers_at_our_level++;

                                if (peer->best_known_hash == our_hash) {
                                    peers_agree++;
                                } else {
                                    // Check if peer is slightly behind us on the same chain
                                    CBlockIndex* pidx = g_chainstate.GetBlockIndex(peer->best_known_hash);
                                    if (pidx && pidx->nHeight <= pTip->nHeight) {
                                        CBlockIndex* atHeight = pTip->GetAncestor(pidx->nHeight);
                                        if (atHeight == pidx) {
                                            peers_agree++;
                                        }
                                    }
                                }
                            }
                        }

                        // Only assess if we have meaningful data
                        if (peers_with_data >= 1 && peers_at_our_level >= 1) {
                            if (peers_agree == 0) {
                                // DIVERGENCE: No peer at our height shares our chain
                                if (divergence_since == std::chrono::steady_clock::time_point{}) {
                                    divergence_since = now_div;
                                }
                                auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                                    now_div - divergence_since).count();

                                if (elapsed >= TIP_DIVERGE_PAUSE_S && !mining_paused_tip_divergence) {
                                    std::cout << std::endl;
                                    std::cout << "[Mining] ================================================" << std::endl;
                                    std::cout << "[Mining] CRITICAL: Chain tip differs from ALL peers" << std::endl;
                                    std::cout << "[Mining] for " << elapsed << " seconds (" << peers_at_our_level
                                              << " peers at height ~" << our_height << ", 0 agree)" << std::endl;
                                    std::cout << "[Mining] You appear to be mining on a MINORITY FORK" << std::endl;
                                    std::cout << "[Mining] Mined blocks will NOT be accepted by the network" << std::endl;
                                    std::cout << "[Mining] ================================================" << std::endl;
                                    std::cout << "[Mining] Mining PAUSED - will resume when chain agreement is restored" << std::endl;
                                    std::cout << "[Mining] Please check your version at dilithion.org" << std::endl;
                                    std::cout << "[Mining] ================================================" << std::endl;
                                    std::cout << std::endl;

                                    // Only stop RandomX miner during tip divergence.
                                    // VDF miner continues: deterministic blocks can resolve
                                    // the divergence by advancing the chain.
                                    if (miner.IsMining()) miner.StopMining();
                                    mining_paused_tip_divergence = true;
                                    g_node_context.tip_diverged.store(true);

                                } else if (elapsed >= TIP_DIVERGE_WARN_S && !tip_divergence_warned) {
                                    std::cout << std::endl;
                                    std::cout << "[Mining] WARNING: No peers share your chain tip for "
                                              << elapsed << " seconds" << std::endl;
                                    std::cout << "[Mining] " << peers_at_our_level << " peer(s) at height ~"
                                              << our_height << " have different chain tips" << std::endl;
                                    std::cout << "[Mining] If this persists, mining will be paused in "
                                              << (TIP_DIVERGE_PAUSE_S - elapsed) << "s" << std::endl;
                                    std::cout << std::endl;
                                    tip_divergence_warned = true;
                                }
                            } else {
                                // Agreement found - clear divergence state
                                if (mining_paused_tip_divergence) {
                                    std::cout << std::endl;
                                    std::cout << "[Mining] ================================================" << std::endl;
                                    std::cout << "[Mining] Peer chain agreement restored! (" << peers_agree
                                              << "/" << peers_at_our_level << " peers agree)" << std::endl;
                                    std::cout << "[Mining] Resuming mining..." << std::endl;
                                    std::cout << "[Mining] ================================================" << std::endl;
                                    std::cout << std::endl;

                                    mining_paused_tip_divergence = false;
                                    g_node_context.tip_diverged.store(false);

                                    unsigned int resume_height = pTip->nHeight + 1;
                                    if (shouldUseVDF(resume_height) && !vdf_miner.IsRunning()) {
                                        vdf_miner.Start();
                                        std::cout << "[Mining] VDF mining resumed after tip divergence resolved" << std::endl;
                                    } else if (!shouldUseVDF(resume_height) && g_node_state.mining_enabled.load()) {
                                        auto templateOpt = BuildMiningTemplate(blockchain, wallet, false, config.mining_address_override);
                                        if (templateOpt) {
                                            miner.StartMining(*templateOpt);
                                            std::cout << "[Mining] Mining resumed after tip divergence resolved" << std::endl;
                                        }
                                    }
                                }
                                divergence_since = std::chrono::steady_clock::time_point{};
                                tip_divergence_warned = false;
                            }
                        }
                    }
                }
            }
        }

        // Shutdown
        // Lane E fold (E3): the main loop saw the flag; say which signal set
        // it, if one did (the handler itself does no I/O).
        LogShutdownSignal();
        std::cout << std::endl;
        std::cout << "[Shutdown] Initiating graceful shutdown..." << std::endl;
        // J1: from here on, every stage boundary is recorded and timed, and a
        // deadline thread is armed. Before this, a stall anywhere below was
        // invisible -- the process simply never exited and the operator had no
        // way to tell which subsystem was holding it. See
        // src/util/shutdown_progress.h.
        Dilithion::ShutdownProgress::ArmWatchdog(config.shutdown_timeout);
        Dilithion::ShutdownProgress::Stage("miners + VDF");

        // v4.6.0 lane E (E1, E2): NOTHING is nulled or reset in this stage any
        // more. It used to null g_node_context.cooldown_tracker and
        // ibd_coordinator and reset sync_coordinator HERE -- before CConnman,
        // RPC and the block validation queue were stopped, and without cs_main.
        // ConnectTip reads cooldown_tracker under cs_main as the GATE of the VDF
        // cooldown consensus check and then dereferences it; a VDF block
        // connected in that window either skipped the check (null at the gate)
        // or dereferenced null. The queue worker dereferences sync_coordinator
        // after every connect, outside cs_main. Those pointers are now detached
        // by g_node_context.QuiesceAndDetach() below, AFTER every producer is
        // joined, under cs_main.

        // Ask the DNA collection thread to wind down NOW (non-blocking). It is
        // joined, as before, when NodeContext::Shutdown() releases the collector;
        // without this the join waited out whatever measurement step was running
        // (seconds, in the first minute after start).
        if (auto dna_collector = g_node_context.GetDNACollector()) {
            dna_collector->request_stop();
        }

        if (vdf_miner.IsRunning()) {
            std::cout << "[Shutdown] Stopping VDF miner..." << std::flush;
            vdf_miner.Stop();
            std::cout << " done" << std::endl;
        }
        if (miner.IsMining()) {
            std::cout << "[Shutdown] Stopping mining..." << std::flush;
            miner.StopMining();
            std::cout << " done" << std::endl;
        }
        // The MIK registration worker holds a CWallet& into `wallet`; it used
        // to run until static destruction.
        if (s_registrationManager) {
            s_registrationManager->Shutdown();
        }
        if (vdf_available) {
            vdf::shutdown();
        }

        // REMOVED: CMessageProcessorQueue shutdown (no longer used)

        // BUG #275: Stop resource monitor
        if (g_resource_monitor) {
            resource_monitor.Stop();
            g_resource_monitor = nullptr;
        }

        // Moved up from after NodeContext::Shutdown(), and ahead of CConnman:
        // this thread reads peer_manager, connman, message_processor,
        // dna_registry, trust_manager, verification_manager, cooldown_tracker
        // and (through BroadcastDNASample) wallet, and it drives feeler
        // connects and INV pushes through connman. Shutdown() frees or nulls
        // those and QuiesceAndDetach() below nulls cooldown_tracker and wallet.
        // The flag is cleared first so the join is bounded on every way out of
        // the main loop, as MaintThreadJoiner does on the unwind path.
        Dilithion::ShutdownProgress::Stage("p2p maintenance thread join");
        g_node_state.running = false;
        if (p2p_maint_thread.joinable()) {
            // EPOCH-WAIT-EXEMPT: MAIN THREAD, SHUTDOWN SEQUENCE (ShutdownProgress::Stage brackets it). Bounded the same way: the thread being joined ticks in 1 s steps against the run flag, so the join is ~1 s, not unbounded. Stated as a readable fact rather than "nothing drains after this"
            p2p_maint_thread.join();
        }

        // PR-MP-2: Stop the RPC server BEFORE DumpMempool so a tx admitted
        // via `sendrawtransaction` between the two cannot land in the
        // mempool but be missed by the dump. Mirrors Bitcoin Core's
        // shutdown sequence (init.cpp Shutdown()).
        // Lane E fold (E2): and BEFORE CConnman, as in Core (StopHTTPRPC /
        // StopRPC / StopHTTPServer precede connman->Stop()): an RPC handler
        // holds raw CNode* (getpeerinfo's and getpeertrust's pnode->fInbound). This used to stop
        // CConnman -- and free every CNode -- with the RPC workers still live.
        Dilithion::ShutdownProgress::Stage("CRPCServer::Stop (RPC + WebSocket threads)");
        std::cout << "[Shutdown] Stopping RPC server..." << std::flush;
        rpc_server.Stop();
        std::cout << " done" << std::endl;

        // v4.6.0 lane E: the REST/HTTP server was never stopped on this path --
        // only by the signal handler -- so after an RPC `stop` its workers kept
        // serving through DFMP persist, the database closes and the
        // g_chainParams delete, and the stats thread read peer_manager /
        // headers_manager after NodeContext::Shutdown() freed them.
        Dilithion::ShutdownProgress::Stage("HTTP API server + stats thread");
        http_server.Stop();
        cached_stats.Stop();

        // Lane E fold (E2): the net THREADS only. The CNodes are freed by
        // CConnman::StopNodes() below the quiesce, once the async broadcaster
        // and the headers-manager threads -- which also hold raw CNode* -- are
        // joined too. CConnman::Stop() here used to free them under both.
        Dilithion::ShutdownProgress::Stage("CConnman net threads (P2P; CNodes freed after the quiesce)");
        std::cout << "[Shutdown] Stopping P2P server..." << std::flush;
        if (g_node_context.connman) {
            g_node_context.connman->StopThreads();
        }
        std::cout << " done" << std::endl;

        // v4.6.0 lane E (E2, E3): the block validation queue used to be stopped
        // only inside NodeContext::Shutdown(), i.e. AFTER the fee estimator and
        // the batch signature verifier were freed and after sync_coordinator was
        // reset -- all of which its worker reads.
        Dilithion::ShutdownProgress::Stage("block validation queue + headers-manager threads");
        if (g_node_context.validation_queue) {
            g_node_context.validation_queue->Stop();
        }
        if (g_node_context.headers_manager) {
            g_node_context.headers_manager->StopValidationThread();
        }

        // The periodic integrity walk reads the UTXO set; it was stopped only
        // by its destructor at scope end, i.e. after utxo_set.Close().
        Dilithion::ShutdownProgress::Stage("chainstate integrity monitor");
        if (integrity_monitor) {
            integrity_monitor->Stop();
        }

        // v4.6.0 lane E (E1, E2, E3): every producer is joined above;
        // QuiesceAndDetach() re-runs StopProducers() (a no-op now, and the
        // reason no reordering above can detach under a live producer), then
        // detaches -- under cs_main -- cooldown_tracker, ibd_coordinator +
        // sync_coordinator, g_fee_estimator and the other producer pointers,
        // and destroys sync_coordinator outside the lock. Everything below
        // this line may free what it likes. (Lane E fold, E5: if a producer
        // cannot be confirmed stopped, StopProducers() ends the process
        // without teardown under this main's policy, so it never returns here
        // to free under a live thread.)
        Dilithion::ShutdownProgress::Stage("quiesce + detach chain readers (cs_main)");
        g_node_context.QuiesceAndDetach(NodeContext::DETACH_ALL);

        // Lane E fold (E2): NOW free the CNodes -- every CNode* holder is
        // stopped: the maintenance thread (joined above), the RPC workers, the
        // net threads, the headers-manager threads and the async broadcaster
        // (the last two inside the quiesce).
        Dilithion::ShutdownProgress::Stage("CConnman CNode free (P2P sockets)");
        // Forget the peer manager's node index first, so CPeerManager::GetNode cannot pin a
        // node StopNodes is about to free (port-review F-1).
        if (g_node_context.peer_manager) {
            g_node_context.peer_manager->DetachAllNodes();
        }
        if (g_node_context.connman) {
            g_node_context.connman->StopNodes();
        }

        // PR-MP-2: Save mempool to disk. Runs AFTER P2P + RPC stops (no new
        // txs can arrive while we dump) and BEFORE blockchain.Close(). The
        // persist module logs `[mempool] DumpMempool: wrote N transactions`
        // on success, so the wrapper here is silent on the success path to
        // avoid a duplicate log line. Best-effort: a failure is logged but
        // does not block shutdown -- worst case the operator restarts with
        // an empty mempool.
        if (config.persistmempool) {
            const auto dump_result = mempool_persist::DumpMempool(
                mempool, std::filesystem::path(config.datadir));
            if (!dump_result.success) {
                std::cerr << "[mempool] DumpMempool failed: "
                          << dump_result.error_message
                          << " -- prior mempool.dat retained" << std::endl;
            }
        }

        // PR-EF-2: Save fee estimator state. Runs AFTER mempool dump --
        // mirrors Bitcoin Core init.cpp Shutdown ordering. Rationale: the
        // estimator must never observe a tx that the mempool has already
        // dumped (otherwise on the next start, LoadMempool would replay
        // the tx and the estimator would see a duplicate-admit attempt).
        // By dumping the estimator AFTER the mempool, we guarantee the
        // estimator's tracked-tx set is a superset of (or equal to) the
        // mempool's at the moment of the dump.
        //
        // PR-EF-2 fixup F#1: stack destruction order is LIFO of construction.
        // mempool was constructed BEFORE fee_estimator_owner, so on plain
        // unwind the estimator destructs FIRST. CTxMemPool's expiration
        // thread (CleanupExpiredTransactions) snapshots g_fee_estimator
        // and dereferences it; without the stop-then-free sequence below,
        // the thread can use-after-free between its g_fee_estimator
        // snapshot and our null-set. We therefore:
        //
        //   (1) Stop the mempool expiration thread (joins it) BEFORE
        //       touching the estimator. After this returns, no further
        //       est->removeTx(...) call can originate from the expiration
        //       thread.
        //   (2) Dump fee estimates (estimator still alive, expiration
        //       thread joined: no concurrent mutators).
        //   (3) g_fee_estimator is ALREADY null: QuiesceAndDetach() above
        //       nulled it under cs_main after joining every producer.
        //   (4) Explicitly reset() fee_estimator_owner so the destructor
        //       runs INSIDE this shutdown block, not on stack unwind --
        //       removes any residual ordering ambiguity.
        //
        // Best-effort: a dump failure is logged but never blocks shutdown.
        // Worst case the operator restarts with a fresh accumulation
        // window; estimates simply take ~25 blocks to come back.
        //
        // v4.6.0 lane E (E3): this used to say "P2P + RPC are already
        // stopped; stopping the expiration thread closes the last live
        // caller". It did not: the block validation queue was still running
        // (it stopped only inside NodeContext::Shutdown()), and its connects
        // feed the estimator through a chain callback. The queue is joined
        // above now, before anything here runs.
        mempool.StopExpirationThread();
        if (config.feeestimates && fee_estimator_owner) {
            const auto dump_result = policy::fee_persist::DumpFeeEstimates(
                *fee_estimator_owner, std::filesystem::path(config.datadir));
            if (!dump_result.success) {
                std::cerr << "[fee_estimator] DumpFeeEstimates failed: "
                          << dump_result.error_message
                          << " -- prior fee_estimates.dat retained" << std::endl;
            } else {
                std::cout << "[fee_estimator] DumpFeeEstimates: wrote "
                          << dump_result.bytes_written << " bytes ("
                          << dump_result.tracked_tx_count << " tracked txs)"
                          << std::endl;
            }
            fee_estimator_owner.reset();  // F#1: force destruction now
        }

        // Remove UPnP port mapping on shutdown
        if (connman_opts.upnp_enabled) {
            std::cout << "[Shutdown] Removing UPnP port mapping..." << std::flush;
            UPnP::UnmapPort(connman_opts.nListenPort);
            std::cout << " done" << std::endl;
        }

        // Phase 3.2: Shutdown batch signature verifier
        Dilithion::ShutdownProgress::Stage("batch signature verifier");
        std::cout << "[Shutdown] Stopping batch signature verifier..." << std::endl;
        ShutdownSignatureVerifier();

        // Save trust scores before shutdown
        if (g_node_context.trust_manager) {
            std::string trust_path = config.datadir + "/dna_trust";
            if (g_node_context.trust_manager->save(trust_path)) {
                std::cout << "[Shutdown] Trust scores saved ("
                          << g_node_context.trust_manager->count() << " identities)" << std::endl;
            }
        }

        // Phase 1.2: Shutdown NodeContext (Bitcoin Core pattern)
        Dilithion::ShutdownProgress::Stage("NodeContext::Shutdown (validation queue, headers/blocks managers)");
        std::cout << "[Shutdown] NodeContext shutdown complete" << std::endl;
        g_node_context.Shutdown();
        
        // Phase 5: p2p_thread and p2p_recv_thread removed - handled by CConnman.
        // The maintenance thread is joined BEFORE this point (lane E).

        // Clear global P2P networking pointers (NW-005)
        // P0-5 FIX: Use .store() for atomic pointers
        g_message_processor.store(nullptr);

        // Clean up transaction relay manager (P0-5 FIX: use load/store for atomic)
        delete g_tx_relay_manager.load();
        g_tx_relay_manager.store(nullptr);

        // Clear peer manager pointer (ownership in g_node_context)
        // REMOVED: g_peer_manager cleanup - no longer used

        // DFMP: Shutdown Fair Mining Protocol subsystem (persist heat trackers)
        Dilithion::ShutdownProgress::Stage("DFMP persist");
        std::cout << "  Shutting down DFMP..." << std::endl;
        DFMP::ShutdownDFMP(config.datadir, g_chainstate.GetHeight());

        // PR-3 N4: tx_index must be released BEFORE blockchain.Close() so that
        // the destructor's [txindex] shutting down log line precedes any
        // chain-shutdown line and so the index never holds a dangling
        // CBlockchainDB* across blockchain teardown.
        // PR-BA-2: the coinstats index has the same requirement.
        //
        // Panel fold 4 (item 3): and BEFORE utxo_set.Close() too. The reset
        // is what JOINS each index's sync thread (the destructor Stop()s it),
        // and the coinstats sync thread READS the UTXO set -- so closing the
        // UTXO database first left a live thread reading a closed CUTXOSet
        // for the length of that join. The two main-locals the index threads
        // read are `utxo_set` and `blockchain`; both are now closed AFTER
        // this release, and the NodeIndexTeardownGuard (declared after both)
        // keeps that true on every early exit, where these lines never run.
        Dilithion::ShutdownProgress::Stage("index release (sync-thread join)");
        std::cout << "  Releasing transaction / coinstats indexes..." << std::endl;
        ReleaseNodeIndexes();

        Dilithion::ShutdownProgress::Stage("UTXO database close");
        std::cout << "  Closing UTXO database..." << std::endl;
        utxo_set.Close();

        Dilithion::ShutdownProgress::Stage("blockchain database close");
        std::cout << "  Closing blockchain database..." << std::endl;
        blockchain.Close();

        // Phase 1.2: IBD managers are owned by NodeContext and cleaned up by Shutdown()
        // No manual cleanup needed - NodeContext.Shutdown() handles it

        std::cout << "  Cleaning up chain parameters..." << std::endl;
        delete Dilithion::g_chainParams;
        Dilithion::g_chainParams = nullptr;

        std::cout << std::endl;
        // Deliberately NO Disarm() here: RandomXShutdownGuard (first local of
        // main, destructs last) joins the RandomX threads AFTER this line and
        // owns the final Disarm, so the shutdown deadline covers those joins.
        // Disarming here re-opens the unbounded-hang window at the last step.
        // Name the newly-covered region so a hang in the try-scope local
        // destructors is reported against the right stage, not the last
        // database stage (fold: red-team M-1).
        Dilithion::ShutdownProgress::Stage("main-scope teardown (locals)");
        std::cout << "Dilithion node stopped cleanly" << std::endl;

    } catch (const std::exception& e) {
        // Phase 2.2: Enhanced crash diagnostics
        LogPrintf(ALL, ERROR, "===========================================================");
        LogPrintf(ALL, ERROR, "FATAL ERROR: Unhandled exception in main()");
        LogPrintf(ALL, ERROR, "Exception type: std::exception");
        LogPrintf(ALL, ERROR, "Exception message: %s", e.what());
        
        // Log stack trace in debug builds
        #ifdef DEBUG
        try {
            std::string stackTrace = GetStackTrace(1);  // Skip this frame
            LogPrintf(ALL, ERROR, "Stack trace:");
            LogPrintf(ALL, ERROR, "%s", stackTrace.c_str());
        } catch (...) {
            LogPrintf(ALL, ERROR, "Failed to capture stack trace");
        }
        #endif
        
        LogPrintf(ALL, ERROR, "===========================================================");
        
        // Also print to stderr for immediate visibility
        std::cerr << "\n===========================================================" << std::endl;
        std::cerr << "FATAL ERROR: Unhandled exception in main()" << std::endl;
        std::cerr << "Exception type: std::exception" << std::endl;
        std::cerr << "Exception message: " << e.what() << std::endl;
        #ifdef DEBUG
        try {
            std::string stackTrace = GetStackTrace(1);
            std::cerr << "\nStack trace:\n" << stackTrace << std::endl;
        } catch (...) {
            std::cerr << "Failed to capture stack trace" << std::endl;
        }
        #endif
        std::cerr << "===========================================================" << std::endl;

        // PR-7G R3: release tx_index before chainParams cleanup so the
        // reindex thread (which reads g_chainstate.GetBlocksAtHeight /
        // GetBlockIndex) is joined before any global it depends on can
        // be torn down by the static destructor sequence. Mirrors the
        // normal-shutdown ordering at line 7725.
        // PR-BA-2: same R3 ordering applies to coinstatsindex. v4.6.0 lane A
        // (A2): both through ReleaseNodeIndexes() -- detach under cs_main,
        // destroy outside it -- never a bare reset.
        ReleaseNodeIndexes();

        // Cleanup on error (P0-5 FIX: use load/store for atomic)
        auto* relay_mgr = g_tx_relay_manager.load();
        if (relay_mgr) {
            delete relay_mgr;
            g_tx_relay_manager.store(nullptr);
        }
        // Phase 1.2: All cleanup handled by NodeContext.Shutdown()
        // No manual cleanup needed

        if (Dilithion::g_chainParams) {
            delete Dilithion::g_chainParams;
            Dilithion::g_chainParams = nullptr;
        }

        // Shutdown logging system
        CLogger::GetInstance().Shutdown();

        return 1;
    } catch (...) {
        // Phase 2.2: Catch all other exceptions (non-std::exception)
        LogPrintf(ALL, ERROR, "===========================================================");
        LogPrintf(ALL, ERROR, "FATAL ERROR: Unknown exception in main()");
        LogPrintf(ALL, ERROR, "Exception type: unknown (not std::exception)");
        
        // Log stack trace in debug builds
        #ifdef DEBUG
        try {
            std::string stackTrace = GetStackTrace(1);  // Skip this frame
            LogPrintf(ALL, ERROR, "Stack trace:");
            LogPrintf(ALL, ERROR, "%s", stackTrace.c_str());
        } catch (...) {
            LogPrintf(ALL, ERROR, "Failed to capture stack trace");
        }
        #endif
        
        LogPrintf(ALL, ERROR, "===========================================================");
        
        // Also print to stderr for immediate visibility
        std::cerr << "\n===========================================================" << std::endl;
        std::cerr << "FATAL ERROR: Unknown exception in main()" << std::endl;
        std::cerr << "Exception type: unknown (not std::exception)" << std::endl;
        #ifdef DEBUG
        try {
            std::string stackTrace = GetStackTrace(1);
            std::cerr << "\nStack trace:\n" << stackTrace << std::endl;
        } catch (...) {
            std::cerr << "Failed to capture stack trace" << std::endl;
        }
        #endif
        std::cerr << "===========================================================" << std::endl;

        // PR-7G R3: release tx_index before chainParams cleanup. See the
        // matching note in the std::exception catch above.
        ReleaseNodeIndexes();

        // Cleanup on error (P0-5 FIX: use load/store for atomic)
        auto* relay_mgr = g_tx_relay_manager.load();
        if (relay_mgr) {
            delete relay_mgr;
            g_tx_relay_manager.store(nullptr);
        }
        // Phase 1.2: All cleanup handled by NodeContext.Shutdown()
        if (Dilithion::g_chainParams) {
            delete Dilithion::g_chainParams;
            Dilithion::g_chainParams = nullptr;
        }

        // Shutdown logging system
        CLogger::GetInstance().Shutdown();

        return 1;
    }

    // Shutdown logging system on successful exit
    LogPrintf(ALL, INFO, "Dilithion node shutting down normally");
    CLogger::GetInstance().Shutdown();

    return 0;
}
