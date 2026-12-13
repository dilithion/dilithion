// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license
//
// CNode - Unified peer node with socket and message queues (Bitcoin Core pattern)
// Combines socket management with peer state for event-driven I/O
// See: docs/developer/LIBEVENT-NETWORKING-PORT-PLAN.md

#ifndef DILITHION_NET_NODE_H
#define DILITHION_NET_NODE_H

#include <net/peer_download_clock.h>  // FrameStamp: the receipt stamp a block / blocktxn frame carries (D5)
#include <net/protocol.h>
#include <atomic>
#include <functional>
#include <cassert>
#include <cstdint>
#include <deque>
#include <list>
#include <mutex>
#include <string>
#include <type_traits>
#include <vector>

/**
 * CProcessedMsg - Complete network message ready for processing
 * (Named to avoid conflict with CNetMessage in serialize.h)
 */
/// The stamp the socket thread issues for a block / blocktxn frame (D5 E5): matched is false for every other message.
using FrameStamp = CPeerDownloadClock::Stamp;

/**
 * NETH-2 (register P2P-4): byte-based send / receive backpressure, ported from Bitcoin Core
 * (net.h DEFAULT_MAXRECEIVEBUFFER / DEFAULT_MAXSENDBUFFER, net.cpp nSendBufferMaxSize /
 * nReceiveFloodSize). Defaults are Core's: 1000 KB send, 5000 KB receive, where KB is 1000 bytes.
 * Process-wide, like Core's CConnman options; -maxsendbuffer / -maxreceivebuffer (in KB) set them.
 */
namespace NetBackpressure {
constexpr size_t DEFAULT_MAXSENDBUFFER_KB = 1000;      // Core net.h:93 (1 * 1000)
constexpr size_t DEFAULT_MAXRECEIVEBUFFER_KB = 5000;   // Core net.h:92 (5 * 1000)
/// Parses "--maxsendbuffer=<KB>" / "--maxreceivebuffer=<KB>" (Core -maxsendbuffer / -maxreceivebuffer,
/// per-connection, KB of 1000 bytes) and applies it. Returns 0 if `arg` is neither option, 1 if applied,
/// -1 if it is one of them with an invalid value (1..1048576).
int ApplyBufferArg(const std::string& arg);
size_t SendBufferMaxBytes();
size_t ReceiveFloodBytes();
/// C: the peer send-memory level above which the mutual-pause relief stops popping messages,
/// 2 x the send bound + MAX_PROTOCOL_MESSAGE_LENGTH (CConnman::ThreadMessageHandler). Pure.
size_t ReliefCeilingBytes();
/// H: the hard cap on one peer's queued send memory, 2 x C + the receive bound + MAX_PROTOCOL_MESSAGE_LENGTH.
/// CNode::PushSendMsg refuses a message that would take the queue past H and marks the peer for
/// disconnect. What was requested stays below H for two reasons: responses to requests stop at the
/// send pause, and the replies to messages popped by the mutual-pause relief stop at the relief
/// ceiling C plus the replies to the last pass, because relief reads the send memory before each pop
/// and pushes the replies after the walk (CConnman::MessageHandlerPass).
/// H is above both (2 x C, plus the receive bound, plus one maximum-size message). It bounds the
/// queue whatever a handler pushes: a peer that reads more slowly than we push unsolicited messages
/// (relay, ping) reaches H and is disconnected, with one log line and no ban. Core has no such
/// cap. Pure.
size_t SendHardCapBytes();
void SetLimitsKB(size_t send_kb, size_t recv_kb);
void SetLimitsBytes(size_t send_bytes, size_t recv_bytes);   // tests
/// Test hook (N2): when set, the NEXT queue insertion in CNode::PushProcessMsg / PushSendMsg throws
/// std::bad_alloc before it touches any state, so a test can prove the byte counters and the pause
/// flags stay consistent when the insertion fails. One relaxed load per push in production.
extern std::atomic<bool> g_test_fail_next_insert;
/// NETH-2 / N10: requests whose response can be large (a 2000-header batch is ~290 KB, a block up to
/// MAX_BLOCK_SIZE, a getaddr / mempool reply a long list). The message handler takes at most one such
/// request per peer per pass so the send-buffer pause is re-read before the next is served. This list
/// is LOAD-BEARING: Core takes one message per peer per pass; Dilithion pops up to 50, so this is what
/// keeps the send bound at "max + one response". Pinned by send_buffer_backpressure_tests
/// (large_response_list_covers_every_handler_that_can_exceed_one_message). "getblocks" is not a
/// handled command (ProcessMessage has no branch for it), so it is deliberately absent.
bool RequestElicitsLargeResponse(const std::string& cmd);
/// Test counter (N9): node lookups made by the getdata backlog serving path.
extern std::atomic<uint64_t> g_getdata_node_lookups;
/// Test counter: pushes CNode::PushSendMsg refused because they would take the queue past the hard cap H.
extern std::atomic<uint64_t> g_send_cap_refusals;
/// Test counters, written by CNode::PushSendMsg under cs_vSendMsg: the highest queued send memory any
/// peer has reached since the last reset, and the smallest margin below H at which a push was
/// accepted (UINT64_MAX before the first). All three counters are process-wide test counters, not
/// per-peer values: the suite fixture resets the last two at the start of every arm and reports
/// them at its end, and no arm attributes them to one peer.
extern std::atomic<uint64_t> g_peak_send_memusage;
extern std::atomic<uint64_t> g_min_send_cap_margin;
void RaiseTo(std::atomic<uint64_t>& a, uint64_t v);   // a = max(a, v)
void LowerTo(std::atomic<uint64_t>& a, uint64_t v);   // a = min(a, v)
}

struct CProcessedMsg {
    std::string command;
    std::vector<uint8_t> data;
    int64_t nTime = 0;  // Time message was received
    FrameStamp stamp;   // issued at the frame's prefix observation; carried to the handler (matched == false: none)

    CProcessedMsg() = default;
    CProcessedMsg(std::string cmd, std::vector<uint8_t> payload)
        : command(std::move(cmd)), data(std::move(payload)), nTime(0) {}
};

/**
 * CSerializedNetMsg - Serialized message ready for sending
 */
struct CSerializedNetMsg {
    std::string command;
    std::vector<uint8_t> data;  // Full serialized message including header

    CSerializedNetMsg() = default;
    CSerializedNetMsg(std::string cmd, std::vector<uint8_t> payload)
        : command(std::move(cmd)), data(std::move(payload)) {}

    // Move semantics
    CSerializedNetMsg(CSerializedNetMsg&&) = default;
    CSerializedNetMsg& operator=(CSerializedNetMsg&&) = default;

    // No copy (large data)
    CSerializedNetMsg(const CSerializedNetMsg&) = delete;
    CSerializedNetMsg& operator=(const CSerializedNetMsg&) = delete;
};

/**
 * GetHeadersBrake - how often one connection is served the same deep range of headers.
 *
 * A reply to a start far below the tip is a full batch. A peer that asks again for a window whose
 * top height does not rise is served K = 2 times per W = 120 s and not answered after that, until
 * the window turns; a clock step backwards also starts a new window. A request whose window top
 * is higher than any served so far is never refused.
 * A counted serve below that mark opens a re-walk, unless its window is the window last served (the top of
 * the open re-walk, or the mark when none is open) or one header below it: that serve is counted and uses
 * no re-walk. While a re-walk is open, a request that starts at or above the top of the last window served
 * in it is served and not counted, so a requester that refills headers it was already served is not held
 * to K per W. A connection gets at most P = 8 re-walks per L = 6 h (a long window that turns like the
 * short one, and drops an open re-walk); from the ninth every request is counted as above. Progress above
 * the mark closes the re-walk; a refusal changes nothing.
 * A request within one batch of the tip is not counted. The connection stays as it is: the
 * request gets no reply, and the state goes with the connection.
 *
 * Only the message-handler thread touches the fields. The clock is the caller's (GetTime()).
 */
struct GetHeadersBrake {
    static constexpr int kServesPerWindow = 2;
    static constexpr int64_t kWindowSecs = 120;
    // One full batch of headers, as an int (the consensus constant is unsigned).
    static constexpr int kBatch = int(Consensus::MAX_HEADERS_RESULTS);
    // A requester that steps back and then re-walks upward may do so this many times (P) per long window (L).
    static constexpr int kPassesPerWindow = 8;
    static constexpr int64_t kPassWindowSecs = 21600;

    int max_top_served = -1;
    int serves = 0;
    int64_t window_start = -1;
    // Top of the last window served in the open re-walk (-1: none); re-walks opened in the long window
    // (saturating at kPassesPerWindow + 1); start of the long window (-1: none).
    int pass_top = -1;
    int passes = 0;
    int64_t pass_window_start = -1;
    bool refusal_logged = false;

    // base: the common height the reply starts after; tip: the tip height; now: seconds.
    // True: serve the request. False: refuse it (send nothing).
    bool Admit(int base, int tip, int64_t now)
    {
        // A reply shorter than a full batch (following the tip) is admitted and not counted.
        if (tip - base < kBatch) return true;
        // Top height of the window this request draws.
        const int top = base + kBatch;
        if (window_start < 0 || now < window_start || now - window_start >= kWindowSecs) {
            window_start = now;
            serves = 0;
            refusal_logged = false;
        }
        if (pass_window_start < 0 || now < pass_window_start || now - pass_window_start >= kPassWindowSecs) {
            pass_window_start = now;
            passes = 0;
            pass_top = -1;
        }
        if (top > max_top_served) {
            max_top_served = top;
            serves = 1;
            pass_top = -1;
            return true;
        }
        // A re-walk: the request starts at or above the top of the window just served in it.
        if (pass_top >= 0 && base >= pass_top && passes <= kPassesPerWindow) {
            pass_top = top;
            return true;
        }
        if (serves < kServesPerWindow) {
            ++serves;
            // A re-ask of the window last served, or one header below it, is counted but is not a new re-walk.
            // The window last served is the one at the top of the open re-walk, or at the high-water mark when
            // none is open.
            const int ref = pass_top >= 0 ? pass_top : max_top_served;
            if (top < ref - 1) {
                pass_top = top;
                if (passes <= kPassesPerWindow) ++passes;
            }
            return true;
        }
        return false;
    }

    // True the first time it is called after a refusal in a window, then false until the window turns.
    bool ShouldLogRefusal()
    {
        if (refusal_logged) return false;
        refusal_logged = true;
        return true;
    }
};

/**
 * CNode - Unified peer node (Bitcoin Core pattern)
 *
 * Combines:
 * - Socket handle and I/O state
 * - Message receive/send queues
 * - Peer protocol state
 * - Connection statistics
 *
 * Key design:
 * - Socket I/O handled by CConnman::ThreadSocketHandler
 * - Messages processed by CConnman::ThreadMessageHandler
 * - All socket access protected by m_sock_mutex
 * - Message queues protected by cs_vProcessMsg / cs_vSendMsg
 */
class CNode {
public:
    //
    // Connection state (mirrors CPeer::State)
    //
    enum State {
        STATE_DISCONNECTED,
        STATE_CONNECTING,
        STATE_CONNECTED,
        STATE_VERSION_SENT,
        STATE_HANDSHAKE_COMPLETE,
        STATE_BANNED,
    };

    //
    // Identity
    //
    const int id;                           // Unique node ID
    NetProtocol::CAddress addr;             // Remote address
    bool fInbound = false;                  // True if inbound connection
    bool fManual = false;                   // True if --connect/--addnode/RPC addnode (Bitcoin Core pattern)

    // Phase 4 port: connection class (Bitcoin Core's four-class outbound
    // typology). Inbound nodes are class-irrelevant; outbound class is set
    // by ThreadOpenConnections at construction. Matches the FROZEN
    // OutboundClass enum from iaddress_manager.h so addrman->Select(class)
    // and per-class accounting use the same vocabulary.
    //
    // Usage:
    //   FullRelay  — default outbound; exchanges blocks + tx + addrs
    //   BlockRelay — anti-eclipse: blocks only, no tx, no addr gossip
    //   Manual     — --connect/--addnode (mirrors fManual=true)
    //   Feeler     — brief connect to refresh AddrMan freshness (Phase 5+)
    enum class OutboundClass : uint8_t {
        FullRelay,
        BlockRelay,
        Manual,
        Feeler,
    };
    OutboundClass m_outbound_class = OutboundClass::FullRelay;

    //
    // Connection state
    //
    // SSOT FIX #2: CNode::state is the single source of truth for peer connection state
    // CPeer::state is deprecated - all code should check CNode::state
    std::atomic<State> state{STATE_DISCONNECTED};
    std::atomic<bool> fDisconnect{false};   // Set to trigger disconnect
    // Once-per-peer latch for the send hard cap message (CConnman::PushMessage): the refusal is
    // reported outside cs_vSendMsg, once, however many pushes are refused before the disconnect runs.
    std::atomic<bool> fSendCapLogged{false};
    // SSOT FIX #2: fSuccessfullyConnected is redundant with state == STATE_HANDSHAKE_COMPLETE
    // Kept for backward compatibility but state is authoritative
    std::atomic<bool> fSuccessfullyConnected{false};  // DEPRECATED: Use state == STATE_HANDSHAKE_COMPLETE
    std::atomic<bool> fVersionSent{false};  // VERSION message sent (BUG #139)

    //
    // Protocol state
    //
    int nVersion = 0;                       // Protocol version
    std::string strSubVer;                  // User agent
    int nStartingHeight = 0;                // Peer's starting height
    bool fRelay = true;                     // Whether peer relays tx

    //
    // BIP 130: sendheaders preference
    //
    std::atomic<bool> fPreferHeaders{false};    // Peer sent sendheaders (wants HEADERS not INV)
    std::atomic<bool> fSentSendHeaders{false};  // We sent sendheaders to this peer

    //
    // BIP 152: Compact block preference
    //
    std::atomic<bool> fSupportsCompactBlocks{false};  // Peer supports compact blocks
    std::atomic<bool> fHighBandwidth{false};          // High-bandwidth mode (unsolicited cmpctblock)
    std::atomic<bool> fSentSendCmpct{false};          // We sent sendcmpct to this peer

    //
    // Timestamps
    //
    int64_t nTimeConnected = 0;             // Connection time
    std::atomic<int64_t> nLastRecv{0};      // Last receive time
    std::atomic<int64_t> nLastSend{0};      // Last send time
    std::atomic<int64_t> nLastTXTime{0};    // Last transaction time

    //
    // DoS protection
    //
    std::atomic<int> nMisbehavior{0};       // Misbehavior score
    int64_t nBanTime = 0;                   // Ban expiry time

    //
    // I/O pause flags (for flow control)
    //
    // NETH-2 (Core net.h:733-734). fPauseSend: the queued-but-unsent bytes exceed the send bound
    // (set by PushSendMsg, recomputed after every send); the message handler does not process or
    // serve a paused peer. fPauseRecv: unprocessed received bytes exceed the receive bound (set by
    // PushProcessMsg, recomputed on pop); the select() read set excludes a paused peer.
    std::atomic<bool> fPauseRecv{false};
    std::atomic<bool> fPauseSend{false};

    //
    // Statistics
    //
    std::atomic<uint64_t> nSendBytes{0};    // Total bytes sent
    std::atomic<uint64_t> nRecvBytes{0};    // Total bytes received

    // NOTE: Block sync state is managed by CPeer, NOT CNode.
    // This avoids duplicate state that can get out of sync.

    //
    // Constructor
    //
    explicit CNode(int id_in, const NetProtocol::CAddress& addr_in, bool inbound = false);
    ~CNode();

    // No copy
    CNode(const CNode&) = delete;
    CNode& operator=(const CNode&) = delete;

    //
    // Lifetime (ported from Bitcoin Core net.h: CNode::nRefCount, AddRef,
    // Release, GetRefCount). A thread that uses a CNode* without holding
    // CConnman::cs_vNodes pins it: AddRef() while cs_vNodes is held and the node
    // is still in m_nodes, Release() when done. CConnman::DisconnectNodes deletes
    // a reaped node only once its count is zero, so a pinned node outlives its
    // disconnect. A node that has left m_nodes cannot be newly pinned, so the
    // count of a reaped node only falls.
    //
    int GetRefCount() const {
        assert(nRefCount >= 0);
        return nRefCount;
    }
    CNode* AddRef() {
        nRefCount++;
        return this;
    }
    // An unbalanced Release() (count already 0) aborts in every build (node.cpp).
    // Core asserts nRefCount >= 0 in GetRefCount and refuses to compile with
    // NDEBUG; here the check sits at the decrement and does not depend on NDEBUG,
    // so a double release cannot wrap the count silently.
    void Release();

    //
    // Socket management
    //

    /**
     * Set socket handle
     * @param sock Socket file descriptor (takes ownership)
     */
    void SetSocket(int sock);

    /**
     * Get socket handle
     * @return Socket fd or -1 if invalid
     */
    int GetSocket() const;

    /**
     * Check if socket is valid
     */
    bool HasValidSocket() const;

    /**
     * Close socket
     */
    void CloseSocket();

    //
    // Receive buffer (raw bytes from socket)
    // Accessed by ThreadSocketHandler
    //

    /**
     * Append received bytes to buffer
     * @param data Pointer to received data
     * @param len Length of data
     */
    void AppendRecvBytes(const uint8_t* data, size_t len);

    /**
     * Get receive buffer for processing (DEPRECATED - use GetLockedRecvBuffer)
     * Returns reference, caller must hold lock from GetRecvMutex()
     * @warning This is not thread-safe by itself - use GetLockedRecvBuffer() instead
     */
    std::vector<uint8_t>& GetRecvBuffer();

    /**
     * Lock for receive buffer access
     */
    std::mutex& GetRecvMutex() { return cs_vRecv; }

    /**
     * Thread-safe locked access to receive buffer
     * Returns a pair of lock guard and buffer reference
     * Lock is held for the lifetime of the returned lock_guard
     */
    std::pair<std::unique_lock<std::mutex>, std::vector<uint8_t>&> GetLockedRecvBuffer() {
        std::unique_lock<std::mutex> lock(cs_vRecv);
        return {std::move(lock), vRecvMsg};
    }

    //
    // Message queues
    //

    /**
     * Push complete message to processing queue
     * Called by ReceiveMsgBytes when message is complete
     */
    void PushProcessMsg(CProcessedMsg&& msg);

    /**
     * Pop message from processing queue
     * Called by ThreadMessageHandler
     * @return Message or empty if queue empty
     */
    bool PopProcessMsg(CProcessedMsg& msg);
    /// N1: pops the front message only if `admit(front.command)` returns true; otherwise the message
    /// stays queued (and charged) and false is returned. The decision and the pop are one critical
    /// section, so a refused message is never reordered.
    bool PopProcessMsgIf(CProcessedMsg& msg, const std::function<bool(const std::string&)>& admit);

    /**
     * Check if messages waiting
     */
    bool HasProcessMsgs() const;

    /**
     * Push message to send queue.
     * @return true if the message was queued. false if it would have taken the queued send memory
     *         past NetBackpressure::SendHardCapBytes(): the message is then not queued (and is left
     *         unmoved) and fDisconnect is set. Takes only cs_vSendMsg and writes no log line, so
     *         callers may hold other locks; the caller reports the refusal.
     */
    bool PushSendMsg(CSerializedNetMsg&& msg);

    /**
     * Get next message to send (peek, doesn't remove)
     * @return Pointer to message or nullptr
     */
    const CSerializedNetMsg* GetSendMsg() const;

    /**
     * Get current send offset (for partial sends)
     * @return Current offset into first message
     */
    size_t GetSendOffset() const;

    /**
     * Mark bytes as sent, remove message if complete
     * @param bytes Number of bytes sent
     */
    void MarkBytesSent(size_t bytes);

    /**
     * Check if messages waiting to send
     */
    bool HasSendMsgs() const;

    /// H-1 (Core net.cpp InactivityCheck "socket sending timeout"): the time the send queue last made
    /// progress while non-empty: the later of the last byte written and the moment the queue became
    /// non-empty. 0 when nothing is queued. A peer that keeps sending but never reads leaves this
    /// stale while HasSendMsgs() stays true.
    int64_t SendProgressTime() const;
    /// Test seam (H-1): moves both send-progress clocks `secs` into the past, as if the queue had been
    /// stalled that long, without sleeping.
    void TestBackdateSendProgress(int64_t secs);

    /// NETH-2: bytes queued for send and not yet fully sent (Core m_send_memusage). Includes a
    /// partially sent front message.
    size_t GetSendMemUsage() const;
    /// NETH-2: bytes of received messages not yet popped for processing (Core m_msg_process_queue_size).
    size_t GetRecvMemUsage() const;

    /// Memory charged for one queued message (payload plus the fixed struct). Pure, so the
    /// charge at push and the credit at pop are the same number.
    static size_t SendMsgMemUsage(const CSerializedNetMsg& msg);
    static size_t ProcessMsgMemUsage(const CProcessedMsg& msg);

    //
    // Per-peer getdata backlog (Core Peer::m_getdata_requests). A getdata that cannot be served in
    // one pass because the send buffer filled keeps its unserved items here, in order; the message
    // handler serves the backlog before it processes another message from this peer (Core
    // net_processing.cpp:5405-5409), which keeps the responses in order and bounds the backlog to one
    // request's items.
    //
    void QueueGetData(std::vector<NetProtocol::CInv>&& items);
    /// Abandons the remaining backlog (a serving failure aborts the request, as before NETH-2).
    void ClearGetData();
    /// Pops the front item unless the peer is send-paused or the backlog is empty.
    /// Core ProcessGetData serves transaction items while unpaused and then AT MOST ONE other (block)
    /// item per call (net_processing.cpp:2663-2665): `allow_non_tx` false leaves a non-transaction
    /// item at the front.
    bool PopGetDataUnlessPaused(NetProtocol::CInv& out, bool allow_non_tx = true);
    bool HasPendingGetData() const;
    size_t PendingGetDataCount() const;

    //
    // State helpers
    //

    bool IsConnected() const {
        State s = state.load();
        return s >= STATE_CONNECTED && s < STATE_BANNED && !fDisconnect.load();
    }

    bool IsHandshakeComplete() const {
        return state.load() == STATE_HANDSHAKE_COMPLETE;
    }

    bool IsBanned() const {
        return state.load() == STATE_BANNED;
    }

    /**
     * Mark node for disconnection
     */
    void MarkDisconnect() {
        fDisconnect.store(true);
    }

    /**
     * Get string representation
     */
    std::string ToString() const;

private:
    //
    // Socket
    //
    int m_socket = -1;
    mutable std::mutex m_sock_mutex;

    //
    // Receive buffer (raw bytes)
    //
    std::vector<uint8_t> vRecvMsg;
    mutable std::mutex cs_vRecv;

public:
    // Per-peer GETHEADERS brake (HDRREPLY): repeats of a deep window are answered at most twice per 120 s.
    GetHeadersBrake m_getheaders_brake;

    /// The per-frame cursor of the frame at the FRONT of vRecvMsg (D5, route C). Guarded by cs_vRecv: only
    /// CConnman::ExtractMessages touches it, with GetLockedRecvBuffer() held. Reset when the frame is extracted, whenever
    /// the buffer is cleared, and by the destructor (it is a member).
    struct FrameCursor {
        size_t last_obs_size = 0;     // buffer size at the last observation of this frame
        bool have_off = false;        // the prefix length (bytes after the 24-byte header) is known
        size_t off = 0;               // 80 / 144 for block, 32 for blocktxn
        bool prefix_seen = false;     // the prefix observation has been made (once per frame)
        FrameStamp stamp;             // the stamp that observation returned
        void Reset() { *this = FrameCursor(); }
    };
    FrameCursor& FrameCursorLocked() { return m_frame_cursor; }   // caller holds cs_vRecv

private:
    FrameCursor m_frame_cursor;

    //
    // Processing queue (complete messages)
    //
    std::list<CProcessedMsg> vProcessMsg;
    mutable std::mutex cs_vProcessMsg;

    // NETH-2: the receive-side bound is BYTES (m_recv_memusage, guarded by cs_vProcessMsg), not a
    // message count: the BUG #275 drop-oldest count cap is replaced by fPauseRecv.
    size_t m_recv_memusage = 0;

    //
    // Send queue
    //
    std::deque<CSerializedNetMsg> vSendMsg;
    size_t nSendOffset = 0;  // Offset into first message
    mutable std::mutex cs_vSendMsg;

    // NETH-2: the send-side bound is BYTES (m_send_memusage, guarded by cs_vSendMsg), not a
    // message count: the BUG #275 drop-newest count cap is replaced by fPauseSend for requested
    // traffic plus the hard cap H (NetBackpressure::SendHardCapBytes) for all traffic.
    size_t m_send_memusage = 0;
    int64_t m_send_nonempty_since = 0;   // H-1: GetTime() when vSendMsg went from empty to non-empty (cs_vSendMsg)

    std::deque<NetProtocol::CInv> m_getdata_requests;
    mutable std::mutex m_getdata_mutex;

    std::atomic<int> nRefCount{0};
};

class CConnman;
class CPeerManager;

/**
 * CNodeRef: a move-only pin on a CNode (Bitcoin Core's NodesSnapshot pin as a type).
 *
 * It holds a CNode* on which AddRef() was already called and calls Release() in
 * its destructor. It is a pin, not an owner: the last Release() never frees; the
 * free stays in CConnman::DisconnectNodes and StopNodes, so no destructor runs on
 * a caller's thread or under a caller's lock. Release() is a lock-free atomic
 * decrement, so a pin may be dropped under any lock.
 *
 * There is NO conversion to CNode* and no get(): the only way to use the node is
 * through operator-> / operator*. Two conventions remain: a CNode* or CNode& taken
 * from a named handle (&*h, *h, or h.operator->()) must not be stored or used after
 * the handle is gone, and an element of a temporary container (*c.GetNodes()[0])
 * must not be bound to a CNode& or CNode*. Only
 * CConnman and CPeerManager create one (the pin is taken under their locks).
 * A CNodeRef lives on the stack; it is never stored in a member, a static or a
 * queue.
 */
class CNodeRef {
public:
    CNodeRef() noexcept = default;
    CNodeRef(const CNodeRef&) = delete;
    CNodeRef& operator=(const CNodeRef&) = delete;
    CNodeRef(CNodeRef&& other) noexcept : m_node(other.m_node) { other.m_node = nullptr; }
    CNodeRef& operator=(CNodeRef&& other) noexcept {
        if (this != &other) {
            Reset();
            m_node = other.m_node;
            other.m_node = nullptr;
        }
        return *this;
    }
    ~CNodeRef() { Reset(); }

    // Usable on a named handle only: a temporary (`*c.GetNode(id)`, `c.GetNode(id)->x`) would hand
    // out a reference or pointer with no pin once the statement ends, so the rvalue forms are deleted.
    CNode* operator->() const& noexcept { return m_node; }
    CNode* operator->() const&& = delete;
    CNode& operator*() const& noexcept { return *m_node; }
    CNode& operator*() const&& = delete;
    explicit operator bool() const noexcept { return m_node != nullptr; }

private:
    friend class CConnman;
    friend class CPeerManager;
    // Adopts a pin already taken with AddRef() (under the creator's lock).
    explicit CNodeRef(CNode* pinned) noexcept : m_node(pinned) {}
    void Reset() noexcept {
        if (m_node) {
            CNode* n = m_node;
            m_node = nullptr;
            n->Release();
        }
    }
    CNode* m_node{nullptr};
};
static_assert(!std::is_convertible_v<CNodeRef, CNode*>, "CNodeRef must not convert to CNode*");
static_assert(!std::is_copy_constructible_v<CNodeRef>, "CNodeRef is move-only");
static_assert(std::is_nothrow_move_constructible_v<CNodeRef>, "CNodeRef move must not throw");

#endif // DILITHION_NET_NODE_H
