// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NET_NET_H
#define DILITHION_NET_NET_H

#include <net/peer_download_clock.h>  // FrameStamp (the receipt stamp the wire hook issues)
#include <net/protocol.h>
#include <net/serialize.h>
#include <net/peers.h>
#include <net/socket.h>
#include <net/bandwidth_throttle.h>  // Network: Bandwidth throttling
#include <net/partition_detector.h>  // Network: Partition detection
#include <net/blockencodings.h>      // BIP 152: Compact blocks
#include <digital_dna/sample_envelope.h>  // Phase 1.5: SMP1 trailer on dnaires
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <array>
#include <string>
#include <vector>
#include <functional>
#include <memory>
#include <map>
#include <mutex>
#include <atomic>
#include <chrono>
#include <set>
#include <new>

class CConnman;  // NETH-1 R2i: ReleaseServedStateIfPeerGone / RecordBlockTxnServed take one by pointer

/**
 * CNetMessage - Network message processor
 *
 * Handles incoming and outgoing network messages, maintains P2P state machine
 */
class CNetMessageProcessor {
public:
    // Message handler callbacks
    using VersionHandler = std::function<void(int peer_id, const NetProtocol::CVersionMessage&)>;
    using VerackHandler = std::function<void(int peer_id)>;
    using PingHandler = std::function<void(int peer_id, uint64_t nonce)>;
    using PongHandler = std::function<void(int peer_id, uint64_t nonce)>;
    using AddrHandler = std::function<void(int peer_id, const std::vector<NetProtocol::CAddress>&)>;
    using InvHandler = std::function<void(int peer_id, const std::vector<NetProtocol::CInv>&)>;
    using GetDataHandler = std::function<void(int peer_id, const std::vector<NetProtocol::CInv>&)>;
    // D5: the handlers of the two frames the wire hook stamps take the receipt stamp (matched == false: none).
    using FrameStamp = CPeerDownloadClock::Stamp;
    using BlockHandler = std::function<void(int peer_id, const CBlock&, const FrameStamp&)>;
    using LegacyBlockHandler = std::function<void(int peer_id, const CBlock&)>;   // stamp-blind callers (tests)
    using TxHandler = std::function<void(int peer_id, const CTransaction&)>;
    using GetHeadersHandler = std::function<void(int peer_id, const NetProtocol::CGetHeadersMessage&)>;
    using HeadersHandler = std::function<void(int peer_id, const std::vector<CBlockHeader>&)>;
    using SendHeadersHandler = std::function<void(int peer_id)>;  // BIP 130
    // BIP 152: Compact block handlers
    using SendCmpctHandler = std::function<void(int peer_id, bool high_bandwidth, uint64_t version)>;
    using CmpctBlockHandler = std::function<void(int peer_id, const CBlockHeaderAndShortTxIDs&)>;
    using GetBlockTxnHandler = std::function<void(int peer_id, const BlockTransactionsRequest&)>;
    using BlockTxnHandler = std::function<void(int peer_id, const BlockTransactions&, const FrameStamp&)>;
    using LegacyBlockTxnHandler = std::function<void(int peer_id, const BlockTransactions&)>;
    // Digital DNA: P2P identity measurement protocol
    using DNALatencyPingHandler = std::function<void(int peer_id, uint64_t nonce)>;
    using DNALatencyPongHandler = std::function<void(int peer_id, uint64_t nonce, uint64_t recv_timestamp_us)>;
    using DNATimeSyncHandler = std::function<void(int peer_id, uint64_t sender_ts_us,
        uint64_t sender_wall_ms, uint64_t nonce, bool is_response, uint64_t local_send_ts_us)>;
    using DNABWTestHandler = std::function<void(int peer_id, uint32_t payload_size,
        uint64_t nonce, uint64_t send_wall_ms)>;
    using DNABWResultHandler = std::function<void(int peer_id, uint64_t nonce,
        double upload_mbps, double download_mbps)>;
    // DNA identity propagation: request/response for full DNA data.
    // Phase 1.5: receiver handler also gets the parsed SMP1 trailer (envelope
    // with populated `signature` if signed; empty signature = unsigned/no-trailer).
    using DNAIdentReqHandler = std::function<void(int peer_id, const std::array<uint8_t, 20>& mik)>;
    using DNAIdentResHandler = std::function<void(int peer_id, const std::array<uint8_t, 20>& mik,
        bool found, const std::vector<uint8_t>& dna_data,
        const digital_dna::SampleEnvelope& envelope)>;
    // Phase 2: DNA Verification & Attestation handlers
    using DNAVerifyChallengeHandler = std::function<void(int peer_id, const std::vector<uint8_t>& data)>;
    using DNAVerifyResponseHandler = std::function<void(int peer_id, const std::vector<uint8_t>& data)>;
    using DNAVerifyAttestHandler = std::function<void(int peer_id, const std::vector<uint8_t>& data)>;

    CNetMessageProcessor(CPeerManager& peer_mgr);

    // Process incoming message
    /// `stamp`: the receipt stamp the socket thread issued for this frame (nullptr: none), threaded to the block and
    /// blocktxn handlers only.
    bool ProcessMessage(int peer_id, const CNetMessage& message, const CPeerDownloadClock::Stamp* stamp = nullptr);

    // Create outgoing messages
    CNetMessage CreateVersionMessage(const NetProtocol::CAddress& addr_recv, const NetProtocol::CAddress& addr_from);
    CNetMessage CreateVerackMessage();
    CNetMessage CreatePingMessage(uint64_t nonce);
    CNetMessage CreatePongMessage(uint64_t nonce);
    CNetMessage CreateGetAddrMessage();
    CNetMessage CreateAddrMessage(const std::vector<NetProtocol::CAddress>& addrs);
    CNetMessage CreateInvMessage(const std::vector<NetProtocol::CInv>& inv);
    CNetMessage CreateGetDataMessage(const std::vector<NetProtocol::CInv>& inv);
    CNetMessage CreateBlockMessage(const CBlock& block);
    CNetMessage CreateTxMessage(const CTransaction& tx);
    CNetMessage CreateGetHeadersMessage(const NetProtocol::CGetHeadersMessage& msg);
    CNetMessage CreateHeadersMessage(const std::vector<CBlockHeader>& headers);
    CNetMessage CreateSendHeadersMessage();  // BIP 130
    // BIP 152: Compact block messages
    CNetMessage CreateSendCmpctMessage(bool high_bandwidth, uint64_t version);
    CNetMessage CreateCmpctBlockMessage(const CBlockHeaderAndShortTxIDs& cmpctblock);
    CNetMessage CreateGetBlockTxnMessage(const BlockTransactionsRequest& req);
    CNetMessage CreateBlockTxnMessage(const BlockTransactions& resp);
    // Digital DNA: P2P measurement messages
    CNetMessage CreateDNALatencyPingMessage(uint64_t nonce);
    CNetMessage CreateDNALatencyPongMessage(uint64_t nonce);
    CNetMessage CreateDNATimeSyncMessage(uint64_t sender_ts_us, uint64_t sender_wall_ms,
                                          uint64_t nonce, bool is_response);
    CNetMessage CreateDNABWTestMessage(uint64_t nonce, uint32_t payload_size);
    CNetMessage CreateDNABWResultMessage(uint64_t nonce, double upload_mbps, double download_mbps);
    // DNA identity propagation messages.
    // Phase 1.5: `peer_version` selects whether to append an SMP1 trailer when
    // `envelope` is signed. Pass `envelope=nullptr` for unsigned (pre-1.5)
    // shape; pass a signed envelope + a peer version >= DNA_SMP1_MIN_PROTOCOL_VERSION
    // to append the trailer. Mixed: signed envelope + too-old peer version
    // falls back to unsigned silently so a single sender can broadcast to a
    // mixed-version network without version-gating at every call site.
    CNetMessage CreateDNAIdentReqMessage(const std::array<uint8_t, 20>& mik);
    CNetMessage CreateDNAIdentResMessage(const std::array<uint8_t, 20>& mik, bool found,
                                          const std::vector<uint8_t>& dna_data,
                                          const digital_dna::SampleEnvelope* envelope = nullptr,
                                          int peer_version = 0);
    // Phase 2: DNA Verification messages
    CNetMessage CreateDNAVerifyChallengeMessage(const std::vector<uint8_t>& data);
    CNetMessage CreateDNAVerifyResponseMessage(const std::vector<uint8_t>& data);
    CNetMessage CreateDNAVerifyAttestMessage(const std::vector<uint8_t>& data);

    // Register handlers
    void SetVersionHandler(VersionHandler handler) { on_version = handler; }
    void SetVerackHandler(VerackHandler handler) { on_verack = handler; }
    void SetPingHandler(PingHandler handler) { on_ping = handler; }
    void SetPongHandler(PongHandler handler) { on_pong = handler; }
    void SetAddrHandler(AddrHandler handler) { on_addr = handler; }
    void SetInvHandler(InvHandler handler) { on_inv = handler; }
    void SetGetDataHandler(GetDataHandler handler) { on_getdata = handler; }
    void SetBlockHandler(BlockHandler handler) { on_block = handler; }
    void SetBlockHandler(LegacyBlockHandler handler) {
        on_block = [handler](int peer_id, const CBlock& b, const FrameStamp&) { handler(peer_id, b); };
    }
    void SetTxHandler(TxHandler handler) { on_tx = handler; }
    void SetGetHeadersHandler(GetHeadersHandler handler) { on_getheaders = handler; }
    void SetHeadersHandler(HeadersHandler handler) { on_headers = handler; }
    void SetSendHeadersHandler(SendHeadersHandler handler) { on_sendheaders = handler; }  // BIP 130
    // BIP 152: Compact block handler setters
    void SetSendCmpctHandler(SendCmpctHandler handler) { on_sendcmpct = handler; }
    void SetCmpctBlockHandler(CmpctBlockHandler handler) { on_cmpctblock = handler; }
    void SetGetBlockTxnHandler(GetBlockTxnHandler handler) { on_getblocktxn = handler; }
    /**
     * Queue a full-block response for `hash` through the ordinary getdata serving path
     * (rate limit, per-peer re-send dedup and byte backstop all apply), exactly as if the
     * peer had sent a one-item getdata. NETH-1 R2e: Core pushes the same inv onto the
     * peer's getdata queue for a getblocktxn that is deeper than MAX_BLOCKTXN_DEPTH.
     */
    bool ServeBlockViaGetData(int peer_id, const uint256& hash);
    /**
     * NETH-1 R2f/R2h: rate gate for a FIRST-TIME getblocktxn served within depth (a blocktxn
     * built from a block-database read). Charges the SAME per-peer getdata rate limiter
     * (MAX_GETDATA_PER_SECOND). Returns true when the read may proceed; false when over the
     * limit: the request is refused with NO score (NETH-1 R2i; getdata's own over-limit score
     * is unchanged). The charge is not refunded. The caller first asks IsBlockServedToPeer and routes a repeat to
     * ServeBlockViaGetData, so a repeat is never charged here.
     */
    bool AdmitBlockTxnServe(int peer_id);
    /** True when `hash` is in this peer's served-block set (the getdata dedup set). */
    bool IsBlockServedToPeer(int peer_id, const uint256& hash);
    /**
     * Record a blocktxn as served; the caller does so only after the enqueue succeeded. `connman`
     * (may be null) is used to release the state again when the peer was reaped between the
     * enqueue and this record (NETH-1 R2i; see ReleaseServedStateIfPeerGone).
     */
    void RecordBlockTxnServed(int peer_id, const uint256& hash, const CConnman* connman);
    /**
     * NETH-1 R2k: called by the getdata serving handler for a requested block it did NOT serve (read
     * failed, block unknown, enqueue refused). ProcessGetDataMessage records only the blocks that
     * were served, so an honest retry of an unserved block is served, not cooldown-skipped. The
     * handler runs synchronously on the message-handler thread inside ProcessGetDataMessage; the set
     * is taken (and cleared) around each handler call.
     */
    void ReportGetDataUnserved(const uint256& hash);
    /**
     * NETH-2: resume serving a peer's getdata backlog (items left unserved because its send buffer
     * filled). Called by the message handler for a peer that is no longer send-paused, before any
     * further message from that peer is processed (Core net_processing.cpp:5405-5409).
     */
    void ProcessPendingGetData(int peer_id);
    void SetBlockTxnHandler(BlockTxnHandler handler) { on_blocktxn = handler; }
    void SetBlockTxnHandler(LegacyBlockTxnHandler handler) {
        on_blocktxn = [handler](int peer_id, const BlockTransactions& r, const FrameStamp&) { handler(peer_id, r); };
    }
    // Digital DNA handler setters
    void SetDNALatencyPingHandler(DNALatencyPingHandler handler) { on_dna_latency_ping = handler; }
    void SetDNALatencyPongHandler(DNALatencyPongHandler handler) { on_dna_latency_pong = handler; }
    void SetDNATimeSyncHandler(DNATimeSyncHandler handler) { on_dna_time_sync = handler; }
    void SetDNABWTestHandler(DNABWTestHandler handler) { on_dna_bw_test = handler; }
    void SetDNABWResultHandler(DNABWResultHandler handler) { on_dna_bw_result = handler; }
    void SetDNAIdentReqHandler(DNAIdentReqHandler handler) { on_dna_ident_req = handler; }
    void SetDNAIdentResHandler(DNAIdentResHandler handler) { on_dna_ident_res = handler; }
    // Phase 2: DNA Verification handler setters
    void SetDNAVerifyChallengeHandler(DNAVerifyChallengeHandler handler) { on_dna_verify_challenge = handler; }
    void SetDNAVerifyResponseHandler(DNAVerifyResponseHandler handler) { on_dna_verify_response = handler; }
    void SetDNAVerifyAttestHandler(DNAVerifyAttestHandler handler) { on_dna_verify_attest = handler; }
    // DNA nonce management (public for initiator logic in node)
    void RegisterDNANonce(uint64_t nonce, int peer_id, uint64_t send_timestamp_us = 0);
    bool ValidateDNANonce(uint64_t nonce, int peer_id);
    uint64_t GetDNANonceSendTimestamp(uint64_t nonce) const;  // Read without erasing
    void CleanupDNANonces();

    // FIX (residual leak): release every peer-keyed rate-limit /
    // nonce map entry owned by `peer_id`. CleanupPeerRateLimitState (the free
    // function below) only ever touched the `g_peer_*` maps that live in this
    // translation unit at namespace scope; the maps that are private MEMBERS
    // of this class (peer_inv_timestamps, peer_addr_timestamps, the six
    // peer_dna_*_timestamps maps, and dna_pending_nonces_) had no disconnect-
    // time erase anywhere — `peer_id` is monotonic (CPeerManager::next_peer_id),
    // so on a churning seed these grew without bound. Called from
    // CPeerManager::OnPeerDisconnected via the process-global
    // `g_message_processor`, right next to the existing
    // CleanupPeerRateLimitState(peer_id) call, so both classes of per-peer
    // state are released at the one chokepoint every disconnect path already
    // funnels through (CConnman::DisconnectNodes / CPeerManager::
    // EvictPeersIfNeeded's orphan fallback -> DispatchPeerDisconnected).
    void CleanupPeerState(int peer_id);

    // --- A-13 test-only seams (mirror CPeerManager::GetAddrManagerForTest /
    // CMempool::SetMaxMempoolCountForTesting) ---------------------------------
    // peer_eviction_gate_tests.cpp needs to (1) put an entry for a synthetic
    // peer into every map CleanupPeerState is responsible for, without hand-
    // building valid wire messages for eight different P2P commands, and
    // (2) read every map's size back to prove it returns to baseline after a
    // disconnect. Both are additive, test-only, and touch no production path.
    struct PeerStateMapSizes {
        size_t inv_timestamps = 0;
        size_t addr_timestamps = 0;
        size_t dna_ping_timestamps = 0;
        size_t dna_tsync_timestamps = 0;
        size_t dna_bwtest_timestamps = 0;
        size_t dna_ident_timestamps = 0;
        size_t dna_verify_timestamps = 0;
        size_t dna_attest_timestamps = 0;
        size_t dna_pending_nonces = 0;
        size_t mempool_response_timestamps = 0;  // P2P-13
    };
    PeerStateMapSizes GetPeerStateMapSizesForTest() const;
    void SeedPeerStateForTest(int peer_id);
    // PML F-2 isolation: drives the VERSION handler directly, past the ProcessMessage
    // entry guard (the reap-between-guard-and-handler window). Behaviour-neutral wrapper.
    bool ProcessVersionMessageForTest(int peer_id, CDataStream& stream) { return ProcessVersionMessage(peer_id, stream); }

private:
    friend struct NethParserTestAccess;   // test-only: isolated parser-bound arms
    CPeerManager& peer_manager;

    // NET-006 & NET-007 FIX: Rate limiting for INV and ADDR messages
    // Track recent INV/ADDR messages per peer to prevent flooding
    std::map<int, std::vector<int64_t>> peer_inv_timestamps;   // peer_id -> timestamps
    std::map<int, std::vector<int64_t>> peer_addr_timestamps;  // peer_id -> timestamps
    mutable std::mutex cs_inv_rate_limit;
    mutable std::mutex cs_addr_rate_limit;

    // Digital DNA: Rate limiting and nonce tracking for DNA messages
    std::map<int, int64_t> peer_dna_ping_timestamps;   // peer_id -> last dnalping time
    std::map<int, int64_t> peer_dna_tsync_timestamps;  // peer_id -> last dnatsync time
    std::map<int, int64_t> peer_dna_bwtest_timestamps; // peer_id -> last dnabwtest time
    std::map<int, int64_t> peer_dna_ident_timestamps;  // peer_id -> last dnaireq time
    std::atomic<int> dna_bwtest_global_count_{0};       // Global concurrent BW tests
    // Phase 2: Verification rate limiting
    std::map<int, int64_t> peer_dna_verify_timestamps;  // peer_id -> last dnavchall time
    std::map<int, int64_t> peer_dna_attest_timestamps; // peer_id -> last dnavatts time
    std::atomic<int> dna_verify_global_count_{0};       // Global concurrent verifications
    mutable std::mutex cs_dna_rate_limit;
    // Nonce tracking: nonce -> {peer_id, send_time_sec, send_timestamp_us}
    struct DNANonceInfo {
        int peer_id;
        int64_t send_time_sec;      // For expiry checks
        uint64_t send_timestamp_us; // For clock drift calculation
    };
    std::map<uint64_t, DNANonceInfo> dna_pending_nonces_;
    mutable std::mutex cs_dna_nonces;

    // P2P-13 FIX: was a function-local `static std::map<int, ...>` inside
    // ProcessMempoolMessage (net.cpp) — same peer-keyed-leak class as the
    // maps above (peer_id never erased on disconnect), just harder to spot
    // because it lived inside the function body instead of the class. Moved
    // to a member so CleanupPeerState can reach it, same pattern as every
    // other peer_* rate-limit map in this class.
    std::map<int, std::chrono::steady_clock::time_point> last_mempool_response;
    mutable std::mutex cs_mempool_rate_limit;

    // Message handlers
    VersionHandler on_version;
    VerackHandler on_verack;
    PingHandler on_ping;
    PongHandler on_pong;
    AddrHandler on_addr;
    InvHandler on_inv;
    GetDataHandler on_getdata;
    std::mutex m_unserved_mutex;                 // NETH-1 R2k
    std::set<uint256> m_getdata_unserved;        // NETH-1 R2k: see ReportGetDataUnserved
    std::set<uint256> TakeGetDataUnserved();     // NETH-1 R2k: returns and clears
    BlockHandler on_block;
    TxHandler on_tx;
    GetHeadersHandler on_getheaders;
    HeadersHandler on_headers;
    SendHeadersHandler on_sendheaders;  // BIP 130
    // BIP 152: Compact block handlers
    SendCmpctHandler on_sendcmpct;
    CmpctBlockHandler on_cmpctblock;
    GetBlockTxnHandler on_getblocktxn;
    BlockTxnHandler on_blocktxn;
    // Digital DNA handlers
    DNALatencyPingHandler on_dna_latency_ping;
    DNALatencyPongHandler on_dna_latency_pong;
    DNATimeSyncHandler on_dna_time_sync;
    DNABWTestHandler on_dna_bw_test;
    DNABWResultHandler on_dna_bw_result;
    DNAIdentReqHandler on_dna_ident_req;
    DNAIdentResHandler on_dna_ident_res;
    // Phase 2: DNA Verification handlers
    DNAVerifyChallengeHandler on_dna_verify_challenge;
    DNAVerifyResponseHandler on_dna_verify_response;
    DNAVerifyAttestHandler on_dna_verify_attest;

    // Process specific message types
    bool ProcessVersionMessage(int peer_id, CDataStream& stream);
    bool ProcessVerackMessage(int peer_id);
    bool ProcessPingMessage(int peer_id, CDataStream& stream);
    bool ProcessPongMessage(int peer_id, CDataStream& stream);
    bool ProcessGetAddrMessage(int peer_id);
    bool ProcessAddrMessage(int peer_id, CDataStream& stream);
    bool ProcessInvMessage(int peer_id, CDataStream& stream);
    // `from_getblocktxn`: the request originated from a getblocktxn served through the full-block
    // fallback (ServeBlockViaGetData). Over the shared rate limit it is then refused UNSCORED
    // (NETH-1 R2j); a peer's own getdata keeps its score of 2.
    bool ProcessGetDataMessage(int peer_id, CDataStream& stream, bool from_getblocktxn = false);
    // NETH-2: queue the items on the peer's backlog and serve it as Core ProcessGetData does: tx items
    // while the send buffer is not full, then at most ONE block item per call (the handler resumes the
    // rest, one block per pass, while the peer is unpaused).
    bool ServeGetData(int peer_id, std::vector<NetProtocol::CInv>&& items);
    bool ServeGetDataItem(int peer_id, const NetProtocol::CInv& inv);
    void RecordGetDataServed(int peer_id, const uint256& hash);
    bool ProcessBlockMessage(int peer_id, CDataStream& stream, const FrameStamp& stamp);
    bool ProcessTxMessage(int peer_id, CDataStream& stream);
    bool ProcessGetHeadersMessage(int peer_id, CDataStream& stream);
    bool ProcessHeadersMessage(int peer_id, CDataStream& stream);
    bool ProcessSendHeadersMessage(int peer_id);  // BIP 130
    // BIP 152: Compact block message processing
    bool ProcessSendCmpctMessage(int peer_id, CDataStream& stream);
    bool ProcessCmpctBlockMessage(int peer_id, CDataStream& stream);
    bool ProcessGetBlockTxnMessage(int peer_id, CDataStream& stream);
    bool ProcessBlockTxnMessage(int peer_id, CDataStream& stream, const FrameStamp& stamp);
    // Mempool request handler
    bool ProcessMempoolMessage(int peer_id);
    // BIP 61: incoming reject notice (upgrade-instruction path). See net.cpp.
    bool ProcessRejectMessage(int peer_id, CDataStream& stream);
    // Digital DNA message processing
    bool ProcessDNALatencyPingMessage(int peer_id, CDataStream& stream);
    bool ProcessDNALatencyPongMessage(int peer_id, CDataStream& stream);
    bool ProcessDNATimeSyncMessage(int peer_id, CDataStream& stream);
    bool ProcessDNABWTestMessage(int peer_id, CDataStream& stream);
    bool ProcessDNABWResultMessage(int peer_id, CDataStream& stream);
    bool ProcessDNAIdentReqMessage(int peer_id, CDataStream& stream);
    bool ProcessDNAIdentResMessage(int peer_id, CDataStream& stream);
    // Phase 2: DNA Verification message processing
    bool ProcessDNAVerifyChallengeMessage(int peer_id, CDataStream& stream);
    bool ProcessDNAVerifyResponseMessage(int peer_id, CDataStream& stream);
    bool ProcessDNAVerifyAttestMessage(int peer_id, CDataStream& stream);

    // Serialization helpers
    std::vector<uint8_t> SerializeVersionMessage(const NetProtocol::CVersionMessage& msg);
    std::vector<uint8_t> SerializePingPong(uint64_t nonce);
    std::vector<uint8_t> SerializeAddrMessage(const std::vector<NetProtocol::CAddress>& addrs);
    std::vector<uint8_t> SerializeInvMessage(const std::vector<NetProtocol::CInv>& inv);
};

// REMOVED: CConnectionManager class - replaced by CConnman
// All code now uses CConnman for connection management and message sending

/**
 * Network statistics
 */
struct CNetworkStats {
    // Atomic: g_network_stats is bumped from every thread that builds or reads a
    // message (message handler, BlocksWorkerThreads via BroadcastBlock, feeler,
    // connect). Plain size_t counters were a data race (UB, lossy stats). The
    // counters are independent statistics, so relaxed ordering is enough.
    std::atomic<size_t> total_peers;
    std::atomic<size_t> connected_peers;
    std::atomic<size_t> handshake_complete;
    std::atomic<size_t> bytes_sent;
    std::atomic<size_t> bytes_recv;
    std::atomic<size_t> messages_sent;
    std::atomic<size_t> messages_recv;

    CNetworkStats()
        : total_peers(0), connected_peers(0), handshake_complete(0),
          bytes_sent(0), bytes_recv(0), messages_sent(0), messages_recv(0) {}

    // Snapshot copy (atomics are not copyable): each field is read once.
    CNetworkStats(const CNetworkStats& o) { *this = o; }
    CNetworkStats& operator=(const CNetworkStats& o) {
        total_peers = o.total_peers.load(std::memory_order_relaxed);
        connected_peers = o.connected_peers.load(std::memory_order_relaxed);
        handshake_complete = o.handshake_complete.load(std::memory_order_relaxed);
        bytes_sent = o.bytes_sent.load(std::memory_order_relaxed);
        bytes_recv = o.bytes_recv.load(std::memory_order_relaxed);
        messages_sent = o.messages_sent.load(std::memory_order_relaxed);
        messages_recv = o.messages_recv.load(std::memory_order_relaxed);
        return *this;
    }

    std::string ToString() const;
};

/**
 * A fresh random 64-bit VERSION nonce (self-connection detection). Thread-safe:
 * OS entropy per call, no shared engine state (Core's GetRand(UINT64_MAX)).
 */
uint64_t GenerateVersionNonce() noexcept;

/**
 * TEST-ONLY (DILITHION_TEST_HOOKS, like SetTestStoredBytesPause): make the OS
 * entropy source fail (GetStrongRandBytes fails, std::random_device throws) so
 * the nonce fallback can be driven. Declared AND defined only under
 * DILITHION_TEST_HOOKS (test_dilithion's net object and net_hygiene_tests.o);
 * the node binaries carry no such symbol (`make check-no-test-hooks`).
 * TestOnlyVersionNonceFallbackEntries() counts calls that entered the fallback
 * (positive control: it must not move while the hook is off).
 */
#ifdef DILITHION_TEST_HOOKS
void SetTestVersionNonceEntropyFailure(bool fail);
uint64_t TestOnlyVersionNonceFallbackEntries();
#endif

/**
 * Global network statistics
 */
extern CNetworkStats g_network_stats;

/**
 * Global transaction relay manager (Phase 5.3)
 * P0-5 FIX: Use std::atomic to prevent initialization race conditions
 */
class CTxRelayManager;
extern std::atomic<CTxRelayManager*> g_tx_relay_manager;

/**
 * Global pointers for transaction relay (Phase 5.3)
 * P0-5 FIX: Use std::atomic to prevent initialization race conditions
 */
class CTxMemPool;
class CTransactionValidator;
class CUTXOSet;
extern std::atomic<CTxMemPool*> g_mempool;
extern std::atomic<CTransactionValidator*> g_tx_validator;
extern std::atomic<CUTXOSet*> g_utxo_set;
// Issue #83: g_chain_height removed — consumers read g_chainstate.GetHeight() (see consensus/chain.h).

// Global P2P networking pointers (NW-005)
// P0-5 FIX: Use std::atomic to prevent initialization race conditions
// Phase 5: Removed g_connection_manager - use CConnman via NodeContext instead
extern std::atomic<CNetMessageProcessor*> g_message_processor;

/**
 * Announce a transaction to all connected peers (Phase 5.3)
 * @param txid Transaction hash to announce
 * @param exclude_peer Peer ID to exclude (e.g., originating peer), -1 for none
 * @param force_reannounce If true, skip "already announced" check (for periodic rebroadcast)
 */
void AnnounceTransactionToPeers(const uint256& txid, int64_t exclude_peer, bool force_reannounce = false);

/**
 * Test observer: when set, AnnounceTransactionToPeers calls it first with (txid, exclude_peer), whether or not
 * any peer is connected, so a test can count announcements without a live network. Null in production; the
 * call is one relaxed load. (Same shape as rpc_test_hooks.)
 */
namespace net_test_hooks {
extern std::atomic<void (*)(const uint256&, int64_t)> g_announce_observer;
// Test clock for AnnounceLocalTransaction's one-second window (seconds). Null in production: the window then uses GetTime().
extern std::atomic<int64_t (*)()> g_local_announce_clock;
}

/**
 * Announce a transaction that this node's own RPC, REST or x402 submission just put in the pool.
 * At most kMaxLocalAnnouncesPerSecond announcements are made per one-second window, process-wide; a peer counts
 * INV messages per sender (200 in a window that can span about two seconds), and each announcement is one INV
 * message per peer. Within the allowance this is AnnounceTransactionToPeers(txid, -1) and returns true; over it
 * nothing is sent and it returns false (the transaction stays in the pool and the periodic rebroadcast loop
 * carries it later). Used by those three submission paths only.
 */
static const int kMaxLocalAnnouncesPerSecond = 50;
bool AnnounceLocalTransaction(const uint256& txid);

/**
 * A4/A5: Send a reject message to a peer before banning/disconnecting.
 * Best-effort delivery - peer may disconnect before receiving.
 * Helps miners understand WHY they were banned.
 * Uses Bitcoin BIP 61 wire format: var_str(cmd) + uint8(code) + var_str(reason)
 */
// Bitcoin BIP 61 reject codes
static constexpr uint8_t REJECT_MALFORMED   = 0x01;
static constexpr uint8_t REJECT_INVALID     = 0x10;
static constexpr uint8_t REJECT_OBSOLETE    = 0x11;

/**
 * How many DISTINCT peer-supplied reject reasons may reach the console in one
 * throttle window. Exposed so the regression suite can assert this exact number
 * instead of an upper bound: an assertion of "<= 12" against a budget of 8 is
 * satisfied by a budget of 12, and so pins nothing.
 *
 * Note this budget is GLOBAL, not per-peer. That is why the reject WARN log is
 * emitted BEFORE this gate and why REJECT_OBSOLETE draws on its own reserved
 * domain of REJECT_OBSOLETE_CONSOLE_BUDGET slots -- see ProcessRejectMessage.
 * NOT A TRUST BOUNDARY: `ccode` is peer-supplied. It bounds unrelated
 * traffic, nothing more; the guarantee that matters is the
 * one-per-window line emitted from the LOCAL domain, whose keys are fixed
 * strings. It is NOT "one bypass slot on this shared budget".
 */
static constexpr size_t REJECT_NOTICE_REMOTE_BUDGET = 8;

/**
 * Budget for the reject WARN LOG, independent of and larger than the console
 * budget above. The log deliberately sits ahead of the console gate so that the
 * console budget cannot also hide a seed node's reject from the log -- but
 * ahead-of-the-gate is not unbounded, and `reject` has NO
 * upstream per-peer rate limiter (ProcessMessage limits addr, inv and the dna
 * messages, and nothing else). Exposed so the suite can assert both halves:
 * bounded ABOVE by this, and reaching BEYOND the console budget.
 */
static constexpr size_t REJECT_LOG_BUDGET = 64;

/**
 * Console slots RESERVED for REJECT_OBSOLETE, in a domain non-obsolete traffic
 * cannot enter. Obsolete is the one code carrying an action the operator must
 * take, so unrelated reasons must not crowd it out.
 *
 * This is a FAIRNESS measure, NOT a trust boundary -- `ccode` is peer-supplied.
 * An editor who reads it as a security property will build on a guarantee it
 * does not provide.
 */
static constexpr size_t REJECT_OBSOLETE_CONSOLE_BUDGET = 4;
static constexpr uint8_t REJECT_DUPLICATE   = 0x12;

void SendRejectMessage(int peer_id, const std::string& command, const std::string& reason,
                       uint8_t code = REJECT_INVALID);

/**
 * Scrub peer-supplied text before it is rendered to an operator's console.
 *
 * Keeps printable 7-bit ASCII (0x20..0x7E) and substitutes '?' for EVERYTHING
 * else — C0 controls (including 0x1B ESC, the ANSI/CSI introducer), DEL, and
 * all high-bit bytes (0x9B is a single-byte C1 CSI on terminals that decode
 * C1). Truncates to `max_len`; if `truncated` is non-null it is set to whether
 * truncation occurred. Exposed (rather than file-local) so the regression suite
 * can assert the scrub directly, not only through the console path.
 */
std::string SanitizeRejectText(const std::string& in, size_t max_len,
                               bool* truncated = nullptr);

/**
 * Scrub a peer-supplied user-agent string for display, using the same
 * printable-ASCII-only substitution as SanitizeRejectText and a display cap.
 *
 * Declared here rather than left as a TU-local extern the test file redeclares
 * for itself. That arrangement is how a signature drift becomes a silently
 * mis-linked test, and this is precisely the surface where a test that stops
 * testing the real function costs an operator a hijacked terminal.
 */
std::string SanitizePeerAgentForDisplay(const std::string& agent);

/**
 * TEST-ONLY: clear the reject-notice throttle state (both the peer-supplied and
 * the locally-generated domains). Node code never calls this; it exists so
 * suites can assert throttle behaviour deterministically without a 10-minute
 * wall-clock wait. It clears ALL FIVE throttle maps (the remote console domain,
 * the locally-generated domain, the obsolete console reserve, the WARN log and
 * its obsolete reserve) plus both budget-hit flags -- not "two maps", as this
 * line said while the domains grew around it. A reset that clears only some of
 * them leaves a suite inheriting state from the previous case, which is how a
 * throttle test starts passing for reasons unrelated to throttling.
 */
void ResetRejectNoticeThrottleForTest();

// dilv-dedup-livelock-fix (NEW-1 / F-007): leak-class cleanups for the per-peer
// GETDATA/HEADERS rate-limit + dedup/re-send maps. Declared here so the normal
// disconnect path (CPeerManager::OnPeerDisconnected, peers.cpp) and the periodic
// ThreadSocketHandler sweep (connman.cpp) can call them — they were previously
// file-local to net.cpp and so were never wired to those paths.
//
// LOCK ORDER (dilv-dedup-livelock NEW-1 + F-009 BLOCKER-1 fix; EXTENDED by
// P2P-14/15, 2026-09-07, PR #183). Global acquisition order:
//
//     cs_headers → cs_vNodes → cs_peers → cs_nodes
//                → {cs_getdata_rate, cs_headers_rate, cs_served_blocks}
//                → block_tracker.m_mutex
//
// POLLGAP P6(c): CHeadersManager::m_evidence_commit_mutex is taken at the top of CommitHeadersEvidence (the headers
// thread and the message-handler thread's HandleCmpctBlock both call it) with cs_headers released, and is held across
// that function's cs_headers section and its tracker commit:
//     m_evidence_commit_mutex -> cs_headers (released before the commit) -> tracker m_mutex -> clock
// Neither caller holds a tracker, clock or cs_peers mutex when it enters; one new edge, no cycle.
// CommitHeadersEvidence also takes cs_peers while it holds m_evidence_commit_mutex, so the edge is
//     m_evidence_commit_mutex -> cs_peers
// and it closes no cycle: neither caller holds cs_peers when it enters.
//
// D5 (v4.6.0, route C): the per-peer download clock is a LEAF below every mutex in this order. Two edges are cited here
// so that a change to either shows up in review:
//     cs_vRecv -> clock          the socket thread: CConnman::ExtractMessages holds the node's cs_vRecv and makes at
//                                most one CPeerDownloadClock::OnFrame call per iteration (ObserveFrameLocked), which
//                                takes the clock mutex. Nothing under the clock mutex takes cs_vRecv.
//     {tracker m_mutex, cs_cmpct_in_flight} -> clock
//                                the handler thread's stamped ends (NodeContext::EndSlot, HandleBlockTxn's E10): they
//                                hold no cs_vRecv, take the tracker / compact-block mutexes and then open one Txn.
// The two paths never hold each other's outer mutex, so the clock cannot sit in a cycle.
//
// TXRELAY: CTxRelayManager::cs is a LEAF. Nothing is called with it held except CTxMemPool::Exists
// (AlreadyHave: relay cs -> mempool cs). No path holds the mempool lock and calls the relay
// (net.cpp inv/tx handlers, wallet.cpp, the rebroadcast loop; GetUnconfirmedOlderThan copies under
// its lock and releases it before any relay call). Its two sweeps are called with no net lock
// held: CleanupExpired from PeriodicRateLimitCleanup (ThreadSocketHandler, outside cs_vNodes) and
// PeerDisconnected from CPeerManager::OnPeerDisconnected (after cs_vNodes and cs_peers are released).
//
// NETH-2 (I-2): CNode::m_getdata_mutex is a LEAF (a std::deque of invs; nothing is taken inside it, and
// only atomics are read under it). Edges that exist: cs_vNodes -> m_getdata_mutex (the handler's
// collection walk asks HasPendingGetData with cs_vNodes held) and cs_vNodes -> cs_vProcessMsg
// (pre-existing). The two async-queue mutexes (m_headers_queue_mutex, m_blocks_queue_mutex) are taken
// briefly BEFORE cs_vNodes by MessageHandlerPass (room count) and never together with it.
// ProcessPendingGetData / ServeGetDataBacklog run with no connman lock held.
// CNode::cs_vSendMsg is a LEAF too (every holder is a CNode accessor in node.cpp that takes nothing
// else). Edge that exists: cs_vNodes -> cs_vSendMsg (MessageHandlerPass reads GetSendMemUsage for the
// mutual-pause relief ceiling at the top of each pop). It is never read inside the PopProcessMsgIf
// lambda: cs_vProcessMsg is held there, and that would add cs_vProcessMsg -> cs_vSendMsg.
//
// ⚠️ cs_headers's POSITION IS RATIFIED HERE, BY P2P-14/15 — it is not inherited.
// Before that change NO document in src/net ordered cs_headers against cs_vNodes
// or cs_peers: this block omitted it entirely, and block_tracker.h:480 wrote
// {cs_vNodes, cs_peers, cs_headers} as an UNORDERED SET, which constrains none of
// the three against each other. Both directions existed in live code, which is
// what made the deadlock possible. ABOVE was chosen because six existing sites
// already hold it that way (headers_manager.cpp:351/498/530/674/2917/2987, via
// Misbehaving and PushMessage) against one that did not — the disconnect
// dispatch, which this change fixed. That is a CHOICE justified by cost, not a
// rule recovered from somewhere else. Do not re-cite it as pre-existing.
//
// ⚠️ cs_main has no position WITHIN this four-mutex order, and exactly ONE edge
// to it: cs_headers → cs_main (FORWARD = cs_headers -> cs_main; the one rule, chain.h MainLockGuard
// "LOCK ORDER"). Both cs_headers → cs_main and cs_main → cs_headers existed on
// live paths (P2P-14/15); the reverse is now gone. cs_main is a
// chainstate-private mutex below cs_headers, with no edge into or out of
// cs_vNodes, cs_peers or cs_nodes, so it is omitted from the diagram because
// it belongs to CChainState and the single edge is documented there, not
// because its position is unknown. Do not draw cs_main into this chain to make
// the diagram tidy: a documented order the code violates is worse than an
// acknowledged gap.
//
// A node from CConnman::GetNode/GetNodes/ConnectNode or CPeerManager::GetNode is a
// CNodeRef (node.h): a pin taken under the lookup's lock, released when the handle
// goes out of scope. The reaper keeps a pinned node alive, so the handle may be
// used after the lock is released; there is no conversion to a raw CNode*.
//
// CleanupPeerRateLimitState acquires the three rate-limit mutexes (last in the order),
// so it is safe to call from OnPeerDisconnected. NOTE (corrected by P2P-14/15): the
// disconnect dispatch is NO LONGER made while holding cs_vNodes/cs_peers —
// CConnman::DisconnectNodes detaches under cs_vNodes and dispatches after
// releasing it, precisely so that cs_headers is not acquired beneath them.
// The ONLY way this inverts is if some path takes a rate-limit mutex and THEN cs_peers.
// cs_peers is reached via CPeerManager::Misbehaving → GetPeer. INVARIANT (enforced):
// no code calls Misbehaving (or otherwise acquires cs_peers) while holding any
// rate-limit mutex — the GETDATA rate limiter (net.cpp) and the Part B dedup branch
// both decide under the lock and penalize only after releasing it. F-009 BLOCKER-1
// was exactly such an inversion (Misbehaving inside cs_getdata_rate) and was fixed by
// hoisting that call out of the lock. cs_headers_rate never penalizes; cs_served_blocks
// penalizes only after release. Do not reintroduce a Misbehaving call inside any of
// these three scopes.
void CleanupPeerRateLimitState(int peer_id);

/**
 * NETH-1 R2i: call AFTER writing per-peer served state from a thread that can race the
 * peer's teardown. If `connman` no longer lists the peer as live, the state is erased again,
 * so a record can never leave state behind for a reaped peer. No-op when `connman` is null.
 * Takes no lock on entry.
 */
void ReleaseServedStateIfPeerGone(int peer_id, const CConnman* connman);

/**
 * NETH-1 R2k: live-node admission for the serving paths (getdata, getblocktxn). False when
 * `connman` lists the peer as not live (fDisconnect set, or detached); the request is then refused
 * UNSCORED before any serving state is created or any disk is read. True when `connman` is null
 * (unit rigs: no reaper exists either). Takes only cs_vNodes, no lock held by the caller.
 */
bool PeerAdmittedForServing(int peer_id, const CConnman* connman);

/**
 * NETH-1 R2k TEST-ONLY fault sites of ProcessGetDataMessage. SetTestGetDataFaultSite(site) makes
 * that site throw std::bad_alloc (0 = off). Declared and defined only in test_dilithion's net
 * object (DILITHION_CONNMAN_FDSET_TEST_ACCESS, like PeerServingStateExistsForTest).
 */
constexpr int kGetDataFaultRateCharge   = 1;
constexpr int kGetDataFaultParseReserve = 2;
constexpr int kGetDataFaultCollapse     = 3;
constexpr int kGetDataFaultBlockTxnReserve = 4;
#ifdef DILITHION_CONNMAN_FDSET_TEST_ACCESS
void SetTestGetDataFaultSite(int site);
/** Run `fn` once, the next time `site` is reached (e.g. to tear a peer down mid-request). */
void SetTestGetDataSiteCallback(int site, std::function<void()> fn);
#endif

/**
 * NETH-1 R2j: scope guard that runs ReleaseServedStateIfPeerGone on EVERY exit of a serving
 * path (success, early return, failure, exception). Construct it at the top of the path, before
 * any per-peer state is created. Takes no lock itself; the destructor never throws.
 */
class ServedStateReleaseScope {
public:
    ServedStateReleaseScope(int peer_id, const CConnman* connman) noexcept
        : m_peer_id(peer_id), m_connman(connman) {}
    ~ServedStateReleaseScope() {
        try { ReleaseServedStateIfPeerGone(m_peer_id, m_connman); } catch (...) {}
    }
    ServedStateReleaseScope(const ServedStateReleaseScope&) = delete;
    ServedStateReleaseScope& operator=(const ServedStateReleaseScope&) = delete;
private:
    int m_peer_id;
    const CConnman* m_connman;
};
void PeriodicRateLimitCleanup();

// Panel LF-7: forget every peer's POLICY_ONLY classification budget (tests: a
// case starts from full buckets whatever earlier cases spent; peer ids repeat).
void ResetPolicyOnlyBudgetForTest();
// NETH-1 R2j TEST-ONLY: true when ANY per-peer getdata rate / served-block / re-send state exists
// for `peer_id` (the state CleanupPeerRateLimitState erases). Lets a test observe that a serving
// exit left nothing behind for a reaped peer.
#ifdef DILITHION_CONNMAN_FDSET_TEST_ACCESS
bool PeerServingStateExistsForTest(int peer_id);
#endif
// L5 FR2 TEST-ONLY: charge `inputs` to `peer_id`'s budget; true if within it.
// Defined only in the DILITHION_CONNMAN_FDSET_TEST_ACCESS object (net_fdsettest.o).
bool TestOnlyChargePolicyOnlyBudget(int peer_id, size_t inputs);

#endif // DILITHION_NET_NET_H
