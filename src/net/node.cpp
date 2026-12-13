// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license
//
// CNode - Unified peer node implementation
// See: docs/developer/LIBEVENT-NETWORKING-PORT-PLAN.md

#include <net/node.h>
#include <algorithm>
#include <new>
#include <util/time.h>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <unistd.h>
#endif

#include <cstdio>
#include <cstdlib>
#include <sstream>

namespace NetBackpressure {
namespace {
std::atomic<size_t> g_send_buffer_max{DEFAULT_MAXSENDBUFFER_KB * 1000};
std::atomic<size_t> g_receive_flood{DEFAULT_MAXRECEIVEBUFFER_KB * 1000};
}
size_t SendBufferMaxBytes() { return g_send_buffer_max.load(std::memory_order_relaxed); }
size_t ReceiveFloodBytes() { return g_receive_flood.load(std::memory_order_relaxed); }
size_t ReliefCeilingBytes() {
    return 2 * SendBufferMaxBytes() + NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH;
}
size_t SendHardCapBytes() {
    return 2 * ReliefCeilingBytes() + ReceiveFloodBytes() + NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH;
}
int ApplyBufferArg(const std::string& arg) {
    const std::string send_prefix = "--maxsendbuffer=";
    const std::string recv_prefix = "--maxreceivebuffer=";
    const bool is_send = arg.compare(0, send_prefix.size(), send_prefix) == 0;
    const bool is_recv = arg.compare(0, recv_prefix.size(), recv_prefix) == 0;
    if (!is_send && !is_recv) return 0;
    const std::string value = arg.substr(is_send ? send_prefix.size() : recv_prefix.size());
    if (value.empty() || value.size() > 7 || value.find_first_not_of("0123456789") != std::string::npos) return -1;
    const size_t kb = static_cast<size_t>(std::stoul(value));
    if (kb < 1 || kb > 1048576) return -1;
    if (is_send) SetLimitsBytes(kb * 1000, ReceiveFloodBytes());
    else SetLimitsBytes(SendBufferMaxBytes(), kb * 1000);
    return 1;
}
std::atomic<bool> g_test_fail_next_insert{false};
std::atomic<uint64_t> g_getdata_node_lookups{0};
std::atomic<uint64_t> g_send_cap_refusals{0};
std::atomic<uint64_t> g_peak_send_memusage{0};
std::atomic<uint64_t> g_min_send_cap_margin{UINT64_MAX};
void RaiseTo(std::atomic<uint64_t>& a, uint64_t v)
{
    uint64_t cur = a.load(std::memory_order_relaxed);
    while (v > cur && !a.compare_exchange_weak(cur, v, std::memory_order_relaxed)) {}
}
void LowerTo(std::atomic<uint64_t>& a, uint64_t v)
{
    uint64_t cur = a.load(std::memory_order_relaxed);
    while (v < cur && !a.compare_exchange_weak(cur, v, std::memory_order_relaxed)) {}
}
bool RequestElicitsLargeResponse(const std::string& cmd)
{
    return cmd == "getdata" || cmd == "getblocktxn" || cmd == "getheaders" || cmd == "getaddr" || cmd == "mempool";
}
void SetLimitsKB(size_t send_kb, size_t recv_kb) { SetLimitsBytes(send_kb * 1000, recv_kb * 1000); }
void SetLimitsBytes(size_t send_bytes, size_t recv_bytes) {
    g_send_buffer_max.store(send_bytes, std::memory_order_relaxed);
    g_receive_flood.store(recv_bytes, std::memory_order_relaxed);
}
}  // namespace NetBackpressure


CNode::CNode(int id_in, const NetProtocol::CAddress& addr_in, bool inbound)
    : id(id_in)
    , addr(addr_in)
    , fInbound(inbound)
    , nTimeConnected(GetTime())
{
    // NOTE: Block sync state is managed by CPeer / CBlockTracker, not CNode.
}

CNode::~CNode() {
    CloseSocket();
}

void CNode::Release() {
    const int prev = nRefCount.fetch_sub(1);
    if (prev <= 0) {
        // A holder released a pin it never took. The count no longer says whether
        // the node is in use, so the reaper could free a node another thread still
        // holds. Fail stop, as Core's assert(nRefCount >= 0) does. fprintf, not
        // LogPrintf: nothing on the way to abort() may allocate or throw.
        std::fprintf(stderr, "[CNode] FATAL: refcount underflow on node %d (count was %d): "
                             "unbalanced Release, aborting\n", id, prev);
        std::fflush(stderr);
        std::abort();
    }
}

void CNode::SetSocket(int sock) {
    std::lock_guard<std::mutex> lock(m_sock_mutex);
    if (m_socket >= 0) {
        // Close existing socket
#ifdef _WIN32
        closesocket(m_socket);
#else
        close(m_socket);
#endif
    }
    m_socket = sock;
}

int CNode::GetSocket() const {
    std::lock_guard<std::mutex> lock(m_sock_mutex);
    return m_socket;
}

bool CNode::HasValidSocket() const {
    std::lock_guard<std::mutex> lock(m_sock_mutex);
#ifdef _WIN32
    return m_socket != static_cast<int>(INVALID_SOCKET) && m_socket >= 0;
#else
    return m_socket >= 0;
#endif
}

void CNode::CloseSocket() {
    std::lock_guard<std::mutex> lock(m_sock_mutex);
    if (m_socket >= 0) {
#ifdef _WIN32
        closesocket(m_socket);
#else
        close(m_socket);
#endif
        m_socket = -1;
    }
}

void CNode::AppendRecvBytes(const uint8_t* data, size_t len) {
    std::lock_guard<std::mutex> lock(cs_vRecv);
    vRecvMsg.insert(vRecvMsg.end(), data, data + len);
}

std::vector<uint8_t>& CNode::GetRecvBuffer() {
    // Caller must hold cs_vRecv lock
    return vRecvMsg;
}

size_t CNode::ProcessMsgMemUsage(const CProcessedMsg& msg) {
    return sizeof(CProcessedMsg) + msg.command.size() + msg.data.size();
}

size_t CNode::SendMsgMemUsage(const CSerializedNetMsg& msg) {
    return sizeof(CSerializedNetMsg) + msg.command.size() + msg.data.size();
}

void CNode::PushProcessMsg(CProcessedMsg&& msg) {
    std::lock_guard<std::mutex> lock(cs_vProcessMsg);
    // NETH-2: no message is dropped here. The BUG #275 count cap (drop-oldest at 1000 messages)
    // silently lost honest messages and bounded memory only by count. The bound is bytes, as in
    // Core (net.cpp:3786, 3798): past the receive bound fPauseRecv stops the socket thread reading
    // this peer (the select() read set excludes it) until the handler drains the backlog.
    msg.nTime = GetTime();
    // N2: the insertion comes FIRST and the counters change only after it succeeded, so an allocation
    // failure in push_back leaves the byte count, the pause flag and the queue exactly as they were.
    const size_t usage = ProcessMsgMemUsage(msg);
    if (NetBackpressure::g_test_fail_next_insert.load(std::memory_order_relaxed) &&
        NetBackpressure::g_test_fail_next_insert.exchange(false)) {
        throw std::bad_alloc();
    }
    vProcessMsg.push_back(std::move(msg));
    m_recv_memusage += usage;
    fPauseRecv.store(m_recv_memusage > NetBackpressure::ReceiveFloodBytes());
}

bool CNode::PopProcessMsg(CProcessedMsg& msg) {
    return PopProcessMsgIf(msg, [](const std::string&) { return true; });
}

bool CNode::PopProcessMsgIf(CProcessedMsg& msg, const std::function<bool(const std::string&)>& admit) {
    std::lock_guard<std::mutex> lock(cs_vProcessMsg);
    if (vProcessMsg.empty()) {
        return false;
    }
    if (!admit(vProcessMsg.front().command)) {
        return false;
    }
    const size_t usage = ProcessMsgMemUsage(vProcessMsg.front());
    msg = std::move(vProcessMsg.front());
    vProcessMsg.pop_front();
    m_recv_memusage = (usage <= m_recv_memusage) ? m_recv_memusage - usage : 0;
    fPauseRecv.store(m_recv_memusage > NetBackpressure::ReceiveFloodBytes());
    return true;
}

bool CNode::HasProcessMsgs() const {
    std::lock_guard<std::mutex> lock(cs_vProcessMsg);
    return !vProcessMsg.empty();
}

bool CNode::PushSendMsg(CSerializedNetMsg&& msg) {
    std::lock_guard<std::mutex> lock(cs_vSendMsg);
    // NETH-2: a message is queued unless it would take the queue past the hard cap H
    // (NetBackpressure::SendHardCapBytes); that one is refused, never silently: the peer is marked
    // for disconnect and the caller is told (return false). The BUG #275 guard here (drop the NEW
    // message at 1000 queued) bounded memory by count (1000 x up to 4 MiB of blocks) and lost
    // honest responses with no signal. The bound is bytes, as in Core (net.cpp:3836-3837): past
    // the send bound fPauseSend stops the message handler processing or serving this peer, so a
    // peer that does not read cannot ask for more, and the flag is recomputed after every send.
    // fPauseSend cannot stop a push the handler does not govern (a relay announcement, a ping, a
    // reply to a message popped by the mutual-pause relief), and the H-1 timeout only fires after a
    // stall, so H is what bounds the queue in between. What was requested stays below H for two
    // reasons: responses to requests stop at the send pause, and the replies to messages popped by
    // the mutual-pause relief stop at the relief ceiling C plus the replies to the last pass, because
    // relief reads the send memory before each pop and pushes the replies after the walk
    // (CConnman::MessageHandlerPass). A peer that reads more slowly than we push
    // unsolicited messages reaches H and is disconnected, with one log line and no ban, even if
    // every byte it reads refreshes the H-1 timeout. Core has no such cap and its send timeout
    // resets on any byte, so Core's queue to such a peer has no bound; the peer reconnects and
    // resumes.
    // This function only sets the flag and counts; it takes no other lock and writes no log line,
    // so cs_vSendMsg stays a leaf. The caller logs (CConnman::PushMessage).
    // N2: insert first, charge after (see PushProcessMsg). N7: the pause is stored as the comparison,
    // exactly as MarkBytesSent and PopProcessMsg do, never only set.
    const size_t usage = SendMsgMemUsage(msg);
    const size_t cap = NetBackpressure::SendHardCapBytes();
    if (m_send_memusage + usage > cap) {
        // Counted before the flag is set, so anything that sees the flag also sees the count.
        NetBackpressure::g_send_cap_refusals.fetch_add(1, std::memory_order_relaxed);
        fDisconnect.store(true);
        return false;
    }
    if (NetBackpressure::g_test_fail_next_insert.load(std::memory_order_relaxed) &&
        NetBackpressure::g_test_fail_next_insert.exchange(false)) {
        throw std::bad_alloc();
    }
    const bool was_empty = vSendMsg.empty();
    vSendMsg.push_back(std::move(msg));
    if (was_empty) m_send_nonempty_since = GetTime();
    m_send_memusage += usage;
    fPauseSend.store(m_send_memusage > NetBackpressure::SendBufferMaxBytes());
    NetBackpressure::RaiseTo(NetBackpressure::g_peak_send_memusage, m_send_memusage);
    NetBackpressure::LowerTo(NetBackpressure::g_min_send_cap_margin, cap - m_send_memusage);
    return true;
}

const CSerializedNetMsg* CNode::GetSendMsg() const {
    std::lock_guard<std::mutex> lock(cs_vSendMsg);
    if (vSendMsg.empty()) {
        return nullptr;
    }
    return &vSendMsg.front();
}

size_t CNode::GetSendOffset() const {
    std::lock_guard<std::mutex> lock(cs_vSendMsg);
    return nSendOffset;
}

void CNode::MarkBytesSent(size_t bytes) {
    std::lock_guard<std::mutex> lock(cs_vSendMsg);
    if (vSendMsg.empty()) return;

    nSendOffset += bytes;
    if (nSendOffset >= vSendMsg.front().data.size()) {
        // Message fully sent, remove it (and credit exactly what PushSendMsg charged)
        const size_t usage = SendMsgMemUsage(vSendMsg.front());
        vSendMsg.pop_front();
        nSendOffset = 0;
        m_send_memusage = (usage <= m_send_memusage) ? m_send_memusage - usage : 0;
    }
    // Core net.cpp:1639: recomputed after every send, so a pause always clears once the peer reads.
    fPauseSend.store(m_send_memusage > NetBackpressure::SendBufferMaxBytes());
}

size_t CNode::GetSendMemUsage() const {
    std::lock_guard<std::mutex> lock(cs_vSendMsg);
    return m_send_memusage;
}

size_t CNode::GetRecvMemUsage() const {
    std::lock_guard<std::mutex> lock(cs_vProcessMsg);
    return m_recv_memusage;
}

void CNode::QueueGetData(std::vector<NetProtocol::CInv>&& items) {
    std::lock_guard<std::mutex> lock(m_getdata_mutex);
    for (auto& inv : items) m_getdata_requests.push_back(inv);
}

void CNode::ClearGetData() {
    std::lock_guard<std::mutex> lock(m_getdata_mutex);
    m_getdata_requests.clear();
}

bool CNode::PopGetDataUnlessPaused(NetProtocol::CInv& out, bool allow_non_tx) {
    std::lock_guard<std::mutex> lock(m_getdata_mutex);
    if (m_getdata_requests.empty() || fPauseSend.load() || fDisconnect.load()) return false;
    if (!allow_non_tx && m_getdata_requests.front().type != NetProtocol::MSG_TX_INV) return false;
    out = m_getdata_requests.front();
    m_getdata_requests.pop_front();
    return true;
}

bool CNode::HasPendingGetData() const {
    std::lock_guard<std::mutex> lock(m_getdata_mutex);
    return !m_getdata_requests.empty();
}

size_t CNode::PendingGetDataCount() const {
    std::lock_guard<std::mutex> lock(m_getdata_mutex);
    return m_getdata_requests.size();
}

void CNode::TestBackdateSendProgress(int64_t secs) {
    std::lock_guard<std::mutex> lock(cs_vSendMsg);
    nLastSend.store(GetTime() - secs);
    m_send_nonempty_since = GetTime() - secs;
}

int64_t CNode::SendProgressTime() const {
    std::lock_guard<std::mutex> lock(cs_vSendMsg);
    if (vSendMsg.empty()) return 0;
    return std::max<int64_t>(nLastSend.load(), m_send_nonempty_since);
}

bool CNode::HasSendMsgs() const {
    std::lock_guard<std::mutex> lock(cs_vSendMsg);
    return !vSendMsg.empty();
}

std::string CNode::ToString() const {
    std::ostringstream ss;
    ss << "CNode{id=" << id
       << ", addr=" << addr.ip << ":" << addr.port
       << ", state=" << static_cast<int>(state.load())
       << ", inbound=" << (fInbound ? "true" : "false")
       << ", version=" << nVersion
       << "}";
    return ss.str();
}
