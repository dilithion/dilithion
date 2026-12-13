// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// NETH-2 (register P2P-4): byte-based send / receive backpressure, ported from Bitcoin Core,
// replacing the BUG #275 count drop (d48c9300: PushSendMsg silently dropped the NEW message once
// 1000 were queued; PushProcessMsg dropped the OLDEST).
//
// Every arm drives the REAL path. A peer is a loopback TCP pair whose server end is a CNode in a
// CConnman; the peer's request bytes are serialized wire frames (24-byte header + payload) written
// to the peer end of the socket; the node reads them with the PRODUCTION CConnman::SocketHandler
// (select, recv, ExtractMessages, send) and handles them with the PRODUCTION message-handler pass
// (collect, pause checks, getdata backlog, ProcessMessage). Nothing calls ProcessMessage with a
// literal command, and nothing re-implements the pause logic: the test thread only runs the two
// connman thread bodies in turn. Seams: CConnmanFdSetTestAccess (fdset_guard_tests.cpp).
//
// R-COORD-1 proof arms (the OOM property BUG #275 protected, shown BEFORE the count drop goes):
//   (a) stalled_reader_cannot_grow_send_queue_past_byte_bound
//   (b) honest_slow_peer_loses_nothing / honest_ibd_transfer_*  (zero dropped responses)
//   (c) the mutant that removes the byte bound turns (a) RED (recorded in the lane mutation record)

#include <core/node_context.h>
#include <net/async_broadcaster.h>
#include <net/block_tracker.h>
#include <net/connman.h>
#include <net/net.h>
#include <net/node.h>
#include <net/peers.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <test/slot_clock_violation_fixture.h>
#include <util/time.h>
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <new>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

extern NodeContext g_node_context;

// Defined in fdset_guard_tests.cpp (owner of CConnmanFdSetTestAccess).
CNode* NethAddNode(CConnman& c, int id);
bool NethOpenLoopbackPair(CNode* n, int& client);
bool NethSendRaw(int fd, const uint8_t* data, size_t len);
void NethCloseSocket(int fd);
void NethSocketPass(CConnman& c);
bool NethHandlerPass(CConnman& c);
void NethShrinkBuffers(CNode* n, int client, int bytes);
size_t NethRecvSome(int fd, uint8_t* buf, size_t cap);

// F1 seams (fdset_guard_tests.cpp).
void NethInactivityCheck(CConnman& c);
void NethReapNodes(CConnman& c);
size_t NethAsyncSize(CConnman& c, bool headers);
size_t NethAsyncCap(bool headers);
std::vector<std::pair<int, std::vector<uint8_t>>> NethAsyncPop(
    CConnman& c, bool headers, size_t max);
bool NethWakeFlag(CConnman& c);
void NethClearWake(CConnman& c);
void NethShutdownSocket(int fd);
void NethAdoptSocket(CNode* n, int client);

// R2 seams (fdset_guard_tests.cpp): the real async worker bodies on a thread, a direct enqueue, stop.
std::thread NethStartWorker(CConnman& c, bool headers);
void NethPushAsync(CConnman& c, bool headers, int node_id, const std::string& cmd,
    const std::vector<uint8_t>& data);
void NethStopWorker(CConnman& c, std::thread& t);

namespace {

using Clock = std::chrono::steady_clock;

// The 24-byte wire header exactly as ExtractMessages() parses it.
std::vector<uint8_t> WireHeader(const std::string& cmd, uint32_t payload_size, uint32_t checksum)
{
    std::vector<uint8_t> h(24, 0);
    const uint32_t magic = NetProtocol::g_network_magic;
    std::memcpy(h.data(), &magic, 4);
    std::memcpy(h.data() + 4, cmd.data(), cmd.size());
    std::memcpy(h.data() + 16, &payload_size, 4);
    std::memcpy(h.data() + 20, &checksum, 4);
    return h;
}

std::vector<uint8_t> Frame(const std::string& cmd, const std::vector<uint8_t>& payload)
{
    auto f = WireHeader(
        cmd, static_cast<uint32_t>(payload.size()), CDataStream::CalculateChecksum(payload));
    f.insert(f.end(), payload.begin(), payload.end());
    return f;
}

void PutCompactSize(std::vector<uint8_t>& out, uint64_t n)
{
    if (n < 253) {
        out.push_back(static_cast<uint8_t>(n));
    } else {
        out.push_back(0xfd);
        out.push_back(static_cast<uint8_t>(n & 0xff));
        out.push_back(static_cast<uint8_t>(n >> 8));
    }
}

uint32_t BpLe32(const uint8_t* p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
        (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

// getheaders: CompactSize(0) locator + 32-byte stop hash = 33 bytes (the smallest legal request).
std::vector<uint8_t> GetHeadersFrame()
{
    return Frame("getheaders", std::vector<uint8_t>(33, 0));
}

// getdata for blocks whose hash is tag-encoded: hash[0..3] = index (LE), the rest 0xB1.
// The served-block record is process-global and keyed by peer id, so each rig uses its own hash
// space.
uint32_t g_hash_salt = 0;
uint256 TagHash(uint32_t tag)
{
    uint256 h;
    std::memset(h.data, 0xb1, 32);
    h.data[0] = static_cast<uint8_t>(tag);
    h.data[1] = static_cast<uint8_t>(tag >> 8);
    h.data[2] = static_cast<uint8_t>(tag >> 16);
    h.data[3] = static_cast<uint8_t>(tag >> 24);
    h.data[4] = static_cast<uint8_t>(g_hash_salt);
    h.data[5] = static_cast<uint8_t>(g_hash_salt >> 8);
    return h;
}
uint32_t TagOf(const uint256& h)
{
    return BpLe32(h.data);
}

std::vector<uint8_t> GetDataPayload(uint32_t first, uint32_t count)
{
    std::vector<uint8_t> p;
    PutCompactSize(p, count);
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t type = NetProtocol::MSG_BLOCK_INV;
        const uint256 h = TagHash(first + i);
        for (int b = 0; b < 4; ++b)
            p.push_back(static_cast<uint8_t>(type >> (8 * b)));
        p.insert(p.end(), h.data, h.data + 32);
    }
    return p;
}

std::vector<uint8_t> GetDataFrame(uint32_t first, uint32_t count)
{
    return Frame("getdata", GetDataPayload(first, count));
}

// RAII: swap a fresh CConnman into g_node_context (ProcessGetDataMessage reaches the node through
// it).
struct ConnmanSwap
{
    std::unique_ptr<CConnman> saved;
    ConnmanSwap()
    {
        saved = std::move(g_node_context.connman);
        g_node_context.connman = std::make_unique<CConnman>();
    }
    ~ConnmanSwap()
    {
        g_node_context.connman = std::move(saved);
    }
};

// RAII: restore the process-wide buffer limits.
struct LimitsGuard
{
    size_t send = NetBackpressure::SendBufferMaxBytes();
    size_t recv = NetBackpressure::ReceiveFloodBytes();
    ~LimitsGuard()
    {
        NetBackpressure::SetLimitsBytes(send, recv);
    }
};

// One peer: the node's end (a CNode in the connman, real socket) and the remote end (`client`).
struct Rig
{
    ConnmanSwap swap;
    CPeerManager pm{""};
    CNetMessageProcessor proc{pm};
    CConnman& connman{*g_node_context.connman};
    CNode* node{nullptr};
    int client{-1};
    static constexpr int kPeerId = 1;

    explicit Rig(int sockbuf = 8192)
    {
        ++g_hash_salt;
        BOOST_REQUIRE(pm.AddPeerWithId(kPeerId));
        connman.SetTestPeerManager(pm);
        connman.SetTestMsgProcessor(proc);
        node = NethAddNode(connman, kPeerId);
        BOOST_REQUIRE(node != nullptr);
        BOOST_REQUIRE(NethOpenLoopbackPair(node, client));
        node->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
        if (sockbuf > 0)
            NethShrinkBuffers(node, client, sockbuf);
    }
    ~Rig()
    {
        if (client >= 0)
            NethCloseSocket(client);
    }
    // One turn of each connman thread body.
    bool Turn()
    {
        NethSocketPass(connman);
        return NethHandlerPass(connman);
    }
};

// Writes `bytes` to the peer end from a helper thread (the send blocks while the node's receive
// buffer is full, exactly as a remote peer's would).
struct Sender
{
    std::thread t;
    std::atomic<bool> done{false};
    int fd_;
    Sender(int fd, std::vector<uint8_t> bytes) : fd_(fd)
    {
        t = std::thread([this, fd, b = std::move(bytes)]() {
            NethSendRaw(fd, b.data(), b.size());
            done.store(true);
        });
    }
    // F1 (N12): an assertion that fires before the drain must fail the test, not hang it until the
    // suite timeout: shut the socket down so a send() stuck on a full buffer returns, then join.
    ~Sender()
    {
        if (t.joinable()) {
            if (!done.load())
                NethShutdownSocket(fd_);
            t.join();
        }
    }
};

// Parses a stream of the node's responses on the peer end: counts complete frames and calls
// `on_frame(command, payload_prefix)` for each.
struct ResponseReader
{
    std::vector<uint8_t> buf;
    size_t frames = 0;
    size_t bytes = 0;
    std::vector<uint8_t> tmp = std::vector<uint8_t>(1 << 20);
    template <typename F>
    size_t Pump(int fd, size_t max_read, F&& on_frame)
    {
        const size_t n = NethRecvSome(fd, tmp.data(), std::min(max_read, tmp.size()));
        buf.insert(buf.end(), tmp.begin(), tmp.begin() + n);
        bytes += n;
        for (;;) {
            if (buf.size() < 24)
                break;
            const uint32_t len = BpLe32(buf.data() + 16);
            if (buf.size() < 24 + static_cast<size_t>(len))
                break;
            std::string cmd(reinterpret_cast<const char*>(buf.data() + 4),
                strnlen(reinterpret_cast<const char*>(buf.data() + 4), 12));
            on_frame(cmd, buf.data() + 24, len);
            ++frames;
            buf.erase(buf.begin(), buf.begin() + 24 + len);
        }
        return n;
    }
};

// Honest 2000-header response body (3-byte CompactSize + 2000 x 145), tagged with `seq` at
// bytes 3..6.
std::vector<uint8_t> HeadersBody(uint32_t seq)
{
    std::vector<uint8_t> p(3 + 2000 * 145, 0x11);
    p[0] = 0xfd;
    p[1] = 2000 & 0xff;
    p[2] = 2000 >> 8;
    p[3] = static_cast<uint8_t>(seq);
    p[4] = static_cast<uint8_t>(seq >> 8);
    p[5] = static_cast<uint8_t>(seq >> 16);
    p[6] = static_cast<uint8_t>(seq >> 24);
    return p;
}

// Bites only on failure; generous so a sanitizer build (about 10x slower) still finishes.
constexpr auto kDeadline = std::chrono::seconds(240);

// A block-sized push for the arms that stall a peer: twenty times the default send bound
// (1,000,000), and under the hard cap H at the default limits (21,673,392), so it is queued rather
// than refused. The arms that use it run at the default limits.
constexpr size_t kBigBlock = 20 * 1000 * 1000;

}  // namespace

// Suite fixture: the slot-clock check, plus the send hard cap (H) accounting every arm gets. Each arm
// starts with the process-wide send counters reset and, on exit, reports the highest send memory any
// peer reached and the closest a push came to H (the F5PEAK lines). An arm that has not set
// `expect_cap_refusals` fails if the cap refused anything, so an honest arm cannot pass while the cap
// is disconnecting its peer.
namespace {
struct BackpressureFixture : SlotClockViolationFixture
{
    // g_send_cap_refusals is never reset, so the fixture snapshots it here (member initialiser, before
    // the body zeroes the peak counters) and every report below is the delta since this arm started.
    const uint64_t refusals_at_start = NetBackpressure::g_send_cap_refusals.load();
    bool expect_cap_refusals = false;
    BackpressureFixture()
    {
        NetBackpressure::g_peak_send_memusage.store(0);
        NetBackpressure::g_min_send_cap_margin.store(UINT64_MAX);
    }
    ~BackpressureFixture()
    {
        const uint64_t refused = NetBackpressure::g_send_cap_refusals.load() - refusals_at_start;
        const uint64_t peak = NetBackpressure::g_peak_send_memusage.load();
        const uint64_t margin = NetBackpressure::g_min_send_cap_margin.load();
        std::ostringstream line;
        line << "F5PEAK arm=" << boost::unit_test::framework::current_test_case().p_name.get()
             << " peak_send_memusage=" << peak << " min_margin_to_H=";
        if (margin == UINT64_MAX)
            line << "none";
        else
            line << margin;
        line << " cap_refusals=" << refused;
        BOOST_TEST_MESSAGE(line.str());
        BOOST_CHECK_MESSAGE(expect_cap_refusals || refused == 0,
            "the send hard cap refused " << refused << " push(es) in an arm that expects none");
    }
};
}  // namespace

BOOST_FIXTURE_TEST_SUITE(send_buffer_backpressure_tests, BackpressureFixture)

// ---------------------------------------------------------------------------
// Accounting arms (CNode level; the pause rule itself)
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(send_pause_is_strictly_above_the_byte_bound_and_clears_on_drain)
{
    LimitsGuard guard;
    NetProtocol::CAddress addr;
    CNode node(7, addr, false);

    // A bound exactly equal to the queued bytes is NOT over it (Core: memusage > max).
    CSerializedNetMsg probe("x", std::vector<uint8_t>(1000, 0));
    const size_t one = CNode::SendMsgMemUsage(probe);
    NetBackpressure::SetLimitsBytes(one, NetBackpressure::ReceiveFloodBytes());
    node.PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(1000, 0)));
    BOOST_CHECK_EQUAL(node.GetSendMemUsage(), one);
    BOOST_CHECK(!node.fPauseSend.load());
    node.PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(1, 0)));
    BOOST_CHECK(node.fPauseSend.load());

    // Bytes, not messages: one big message pauses where 1000 tiny ones do not.
    CNode small(8, addr, false);
    NetBackpressure::SetLimitsBytes(1000 * 1000, NetBackpressure::ReceiveFloodBytes());
    for (int i = 0; i < 1000; ++i)
        small.PushSendMsg(CSerializedNetMsg("p", std::vector<uint8_t>(8, 0)));
    BOOST_CHECK(!small.fPauseSend.load());
    BOOST_CHECK(small.HasSendMsgs());
    CNode big(9, addr, false);
    big.PushSendMsg(CSerializedNetMsg("b", std::vector<uint8_t>(1000 * 1000 + 1, 0)));
    BOOST_CHECK(big.fPauseSend.load());

    // A partial send leaves the pause set; the send that completes the message clears it.
    big.MarkBytesSent(10);
    BOOST_CHECK(big.fPauseSend.load());
    big.MarkBytesSent(1000 * 1000 + 1 - 10);
    BOOST_CHECK(!big.fPauseSend.load());
    BOOST_CHECK_EQUAL(big.GetSendMemUsage(), 0u);
    BOOST_CHECK(!big.HasSendMsgs());
}

BOOST_AUTO_TEST_CASE(recv_pause_is_strictly_above_the_flood_bound_and_clears_on_pop)
{
    LimitsGuard guard;
    NetProtocol::CAddress addr;
    CNode node(7, addr, false);
    CProcessedMsg probe("inv", std::vector<uint8_t>(500, 0));
    const size_t one = CNode::ProcessMsgMemUsage(probe);
    NetBackpressure::SetLimitsBytes(NetBackpressure::SendBufferMaxBytes(), 2 * one);
    node.PushProcessMsg(CProcessedMsg("inv", std::vector<uint8_t>(500, 0)));
    node.PushProcessMsg(CProcessedMsg("inv", std::vector<uint8_t>(500, 0)));
    BOOST_CHECK(!node.fPauseRecv.load());
    node.PushProcessMsg(CProcessedMsg("inv", std::vector<uint8_t>(500, 0)));
    BOOST_CHECK(node.fPauseRecv.load());
    CProcessedMsg out;
    BOOST_REQUIRE(node.PopProcessMsg(out));
    BOOST_CHECK(!node.fPauseRecv.load());
    BOOST_CHECK_EQUAL(node.GetRecvMemUsage(), 2 * one);
    while (node.PopProcessMsg(out)) {
    }
    BOOST_CHECK_EQUAL(node.GetRecvMemUsage(), 0u);
}

BOOST_AUTO_TEST_CASE(buffer_args_parse_in_kb_and_reject_garbage)
{
    LimitsGuard guard;
    BOOST_CHECK_EQUAL(NetBackpressure::ApplyBufferArg("--maxconnections=5"), 0);
    BOOST_CHECK_EQUAL(NetBackpressure::ApplyBufferArg("--maxsendbuffer=200"), 1);
    BOOST_CHECK_EQUAL(NetBackpressure::SendBufferMaxBytes(), 200u * 1000);
    BOOST_CHECK_EQUAL(NetBackpressure::ApplyBufferArg("--maxreceivebuffer=7000"), 1);
    BOOST_CHECK_EQUAL(NetBackpressure::ReceiveFloodBytes(), 7000u * 1000);
    BOOST_CHECK_EQUAL(NetBackpressure::SendBufferMaxBytes(), 200u * 1000);  // independent
    for (const char* bad :
        {"--maxsendbuffer=", "--maxsendbuffer=0", "--maxsendbuffer=-5", "--maxsendbuffer=12x",
            "--maxreceivebuffer=99999999999", "--maxreceivebuffer=1048577"}) {
        BOOST_CHECK_EQUAL(NetBackpressure::ApplyBufferArg(bad), -1);
    }
    BOOST_CHECK_EQUAL(
        NetBackpressure::SendBufferMaxBytes(), 200u * 1000);  // a rejected value changes nothing
    // Core's defaults: 1000 KB send, 5000 KB receive.
    BOOST_CHECK_EQUAL(NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, 1000u);
    BOOST_CHECK_EQUAL(NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB, 5000u);
}

// ---------------------------------------------------------------------------
// A-2.1 / R-COORD-1 (a): a peer that sends 1000 getheaders and never reads.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(stalled_reader_cannot_grow_send_queue_past_byte_bound)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/65536);
    std::atomic<uint32_t> calls{0};
    rig.proc.SetGetHeadersHandler([&](int pid, const NetProtocol::CGetHeadersMessage&) {
        const uint32_t seq = calls.fetch_add(1);
        rig.connman.PushMessage(pid, CNetMessage("headers", HeadersBody(seq)));
    });

    constexpr uint32_t kRequests = 1000;
    std::vector<uint8_t> flood;
    const auto one_req = GetHeadersFrame();
    for (uint32_t i = 0; i < kRequests; ++i)
        flood.insert(flood.end(), one_req.begin(), one_req.end());
    const uint64_t flood_bytes = flood.size();
    Sender sender(rig.client, std::move(flood));

    // The largest single response (header + 2000 headers), as the node charges it.
    const size_t one_msg = CNode::SendMsgMemUsage(
        CSerializedNetMsg("headers", std::vector<uint8_t>(24 + 3 + 2000 * 145)));
    const size_t bound = NetBackpressure::SendBufferMaxBytes();
    size_t peak = 0;

    // Phase 1: the peer never reads. Run until every request byte is in the node, then a long idle
    // tail.
    const auto start = Clock::now();
    while (rig.node->nRecvBytes.load() < flood_bytes && Clock::now() - start < kDeadline) {
        rig.Turn();
        peak = std::max(peak, rig.node->GetSendMemUsage());
    }
    BOOST_REQUIRE_EQUAL(rig.node->nRecvBytes.load(), flood_bytes);
    const uint32_t calls_when_filled = calls.load();
    // The idle tail runs the two thread bodies one at a time, so each handler pass is matched with the
    // send pause it began under (MessageHandlerPass reads fPauseSend once per peer, at the top).
    uint32_t paused_passes = 0;
    uint32_t served_while_paused = 0;
    for (int i = 0; i < 300; ++i) {
        NethSocketPass(rig.connman);
        const bool paused = rig.node->fPauseSend.load();
        const uint32_t before = calls.load();
        NethHandlerPass(rig.connman);
        if (paused) {
            ++paused_passes;
            if (calls.load() != before)
                ++served_while_paused;
        }
        peak = std::max(peak, rig.node->GetSendMemUsage());
    }
    // The OOM property: queued bytes never pass the bound by more than the one response in flight.
    BOOST_CHECK_MESSAGE(peak <= bound + one_msg,
        "peak send memusage " << peak << " exceeds bound+one " << (bound + one_msg));
    // The serving node stopped serving: the handler is never invoked in a pass that began with the peer
    // send-paused. The pause clears only when send() completes a queued response (CNode::MarkBytesSent),
    // and how much a kernel takes from a peer that reads nothing, and when, is the platform's: the macOS 15
    // runner completed two responses during this tail, Linux and Windows none. So the count rises by one
    // per unpaused pass and by nothing else, and where no response has completed it does not rise at all.
    BOOST_CHECK_EQUAL(served_while_paused, 0u);
    BOOST_CHECK_EQUAL(calls.load() - calls_when_filled, 300u - paused_passes);
    const uint64_t one_wire = 24 + 3 + 2000 * 145;
    if (rig.node->nSendBytes.load() < one_wire)
        BOOST_CHECK_EQUAL(calls.load(), calls_when_filled);
    BOOST_CHECK_LT(calls.load(), 20u);
    BOOST_CHECK(rig.node->fPauseSend.load());
    // Neither banned nor disconnected, and not scored.
    BOOST_CHECK(!rig.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(rig.pm.GetMisbehaviorScore(Rig::kPeerId), 0);
    // The requests are held, not dropped: the process queue still holds the unserved ones.
    BOOST_CHECK(rig.node->HasProcessMsgs());

    // Phase 2: the peer starts reading. Every response arrives, in order.
    ResponseReader reader;
    uint32_t next_tag = 0;
    bool in_order = true;
    const auto t2 = Clock::now();
    while (reader.frames < kRequests && Clock::now() - t2 < kDeadline) {
        rig.Turn();
        peak = std::max(peak, rig.node->GetSendMemUsage());
        reader.Pump(
            rig.client, 1 << 20, [&](const std::string& cmd, const uint8_t* payload, uint32_t len) {
                if (cmd != "headers" || len < 7 || BpLe32(payload + 3) != next_tag)
                    in_order = false;
                ++next_tag;
            });
    }
    BOOST_CHECK_EQUAL(reader.frames, kRequests);
    BOOST_CHECK(in_order);
    BOOST_CHECK_EQUAL(calls.load(), kRequests);
    BOOST_CHECK_MESSAGE(peak <= bound + one_msg,
        "peak send memusage " << peak << " exceeds bound+one " << (bound + one_msg));
    BOOST_CHECK(!rig.node->fPauseSend.load());
    BOOST_CHECK_EQUAL(rig.node->GetSendMemUsage(), 0u);
    BOOST_CHECK(!rig.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(rig.pm.GetMisbehaviorScore(Rig::kPeerId), 0);
}

// ---------------------------------------------------------------------------
// A-2.2 / R-COORD-1 (b): an honest slow reader loses nothing.
// ---------------------------------------------------------------------------

// 1200 small blocks: well under the byte bound, well over the old 1000-message count cap. The old
// drop discarded the last 200 with no signal; here every one arrives.
BOOST_AUTO_TEST_CASE(honest_slow_peer_loses_nothing_past_the_old_count_cap)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig;
    rig.proc.SetGetDataHandler([&](int pid, const std::vector<NetProtocol::CInv>& items) {
        for (const auto& inv : items) {
            if (inv.type != NetProtocol::MSG_BLOCK_INV)
                continue;
            std::vector<uint8_t> body(300, 0x22);
            std::memcpy(body.data(), inv.hash.data, 32);
            rig.connman.PushMessage(pid, CNetMessage("block", body));
        }
    });
    constexpr uint32_t kBlocks = 1200;
    Sender sender(rig.client, GetDataFrame(0, kBlocks));

    ResponseReader reader;
    std::set<uint32_t> seen;
    bool in_order = true;
    uint32_t next = 0;
    const auto start = Clock::now();
    while (seen.size() < kBlocks && Clock::now() - start < kDeadline) {
        rig.Turn();
        // A slow link: at most 2 KB per turn.
        reader.Pump(
            rig.client, 2048, [&](const std::string& cmd, const uint8_t* payload, uint32_t len) {
                if (cmd != "block" || len != 300) {
                    in_order = false;
                    return;
                }
                uint256 h;
                std::memcpy(h.data, payload, 32);
                if (TagOf(h) != next)
                    in_order = false;
                ++next;
                seen.insert(TagOf(h));
            });
    }
    BOOST_CHECK_EQUAL(
        seen.size(), static_cast<size_t>(kBlocks));  // hash-set equality: nothing dropped
    for (uint32_t i = 0; i < kBlocks; ++i)
        BOOST_CHECK(seen.count(i));
    BOOST_CHECK(in_order);
    BOOST_CHECK(!rig.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(rig.pm.GetMisbehaviorScore(Rig::kPeerId), 0);
}

// 32 blocks of 400 KB over a slow reader: the byte bound pauses the node mid-request, the unserved
// items wait on the peer's backlog (Core m_getdata_requests), and every block still arrives in
// order.
BOOST_AUTO_TEST_CASE(honest_slow_peer_gets_every_large_block_in_order_through_the_backlog)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/65536);
    constexpr size_t kBlockBytes = 400 * 1000;
    rig.proc.SetGetDataHandler([&](int pid, const std::vector<NetProtocol::CInv>& items) {
        for (const auto& inv : items) {
            if (inv.type != NetProtocol::MSG_BLOCK_INV)
                continue;
            std::vector<uint8_t> body(kBlockBytes, 0x33);
            std::memcpy(body.data(), inv.hash.data, 32);
            rig.connman.PushMessage(pid, CNetMessage("block", body));
        }
    });
    constexpr uint32_t kBlocks = 32;
    Sender sender(rig.client, GetDataFrame(0, kBlocks));

    const size_t one_msg =
        CNode::SendMsgMemUsage(CSerializedNetMsg("block", std::vector<uint8_t>(24 + kBlockBytes)));
    const size_t bound = NetBackpressure::SendBufferMaxBytes();
    size_t peak = 0, peak_backlog = 0;
    ResponseReader reader;
    std::set<uint32_t> seen;
    bool in_order = true;
    uint32_t next = 0;
    const auto start = Clock::now();
    while (seen.size() < kBlocks && Clock::now() - start < kDeadline) {
        rig.Turn();
        peak = std::max(peak, rig.node->GetSendMemUsage());
        peak_backlog = std::max(peak_backlog, rig.node->PendingGetDataCount());
        reader.Pump(rig.client, 64 * 1024,
            [&](const std::string& cmd, const uint8_t* payload, uint32_t len) {
                if (cmd != "block" || len != kBlockBytes) {
                    in_order = false;
                    return;
                }
                uint256 h;
                std::memcpy(h.data, payload, 32);
                if (TagOf(h) != next)
                    in_order = false;
                ++next;
                seen.insert(TagOf(h));
            });
    }
    BOOST_CHECK_EQUAL(seen.size(), static_cast<size_t>(kBlocks));
    BOOST_CHECK(in_order);
    BOOST_CHECK_GT(peak_backlog, 0u);  // the pause really split the request
    BOOST_CHECK_MESSAGE(peak <= bound + one_msg,
        "peak send memusage " << peak << " exceeds bound+one " << (bound + one_msg));
    BOOST_CHECK(!rig.node->HasPendingGetData());
    BOOST_CHECK(!rig.node->fPauseSend.load());
    BOOST_CHECK_EQUAL(rig.node->GetSendMemUsage(), 0u);
    BOOST_CHECK(!rig.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(rig.pm.GetMisbehaviorScore(Rig::kPeerId), 0);
}

// ---------------------------------------------------------------------------
// A-2.3: receive pause. A peer streaming > 5000 KB of unprocessed inv leaves the read set.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(recv_flood_pauses_reading_until_the_backlog_drains_then_resumes)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/0);
    std::atomic<int> invs{0};
    rig.proc.SetInvHandler([&](int, const std::vector<NetProtocol::CInv>&) { invs.fetch_add(1); });

    // 150 well-formed inv messages of 5000 items (180,003 bytes each): 27 MB, more than loopback
    // buffering can absorb.
    std::vector<uint8_t> payload;
    PutCompactSize(payload, 5000);
    for (uint32_t i = 0; i < 5000; ++i) {
        const uint32_t type = NetProtocol::MSG_BLOCK_INV;
        for (int b = 0; b < 4; ++b)
            payload.push_back(static_cast<uint8_t>(type >> (8 * b)));
        const uint256 h = TagHash(i);
        payload.insert(payload.end(), h.data, h.data + 32);
    }
    const auto inv = Frame("inv", payload);
    constexpr int kMsgs = 150;
    std::vector<uint8_t> flood;
    for (int i = 0; i < kMsgs; ++i)
        flood.insert(flood.end(), inv.begin(), inv.end());
    Sender sender(rig.client, std::move(flood));

    // The socket pass only: nothing processes the backlog, so it grows until the node stops
    // reading.
    const auto start = Clock::now();
    while (!rig.node->fPauseRecv.load() && Clock::now() - start < kDeadline)
        NethSocketPass(rig.connman);
    BOOST_REQUIRE(rig.node->fPauseRecv.load());
    BOOST_CHECK_GT(rig.node->GetRecvMemUsage(), NetBackpressure::ReceiveFloodBytes());
    // Overshoot is at most one message plus the partial frame being read.
    BOOST_CHECK_LE(
        rig.node->GetRecvMemUsage(), NetBackpressure::ReceiveFloodBytes() + 2 * inv.size());

    // Excluded from the read set: more passes read nothing, however much the peer still has to
    // send.
    const uint64_t recv_at_pause = rig.node->nRecvBytes.load();
    for (int i = 0; i < 60; ++i)
        NethSocketPass(rig.connman);
    BOOST_CHECK_EQUAL(rig.node->nRecvBytes.load(), recv_at_pause);
    BOOST_CHECK(!rig.node->fDisconnect.load());

    // The handler drains the backlog (inv handling is a no-op), the flag clears, reading resumes.
    const auto t2 = Clock::now();
    while (invs.load() < kMsgs && Clock::now() - t2 < kDeadline)
        rig.Turn();
    BOOST_CHECK_GT(rig.node->nRecvBytes.load(), recv_at_pause);  // reading resumed
    BOOST_CHECK_EQUAL(invs.load(), kMsgs);  // nothing lost
    BOOST_CHECK(!rig.node->fPauseRecv.load());
    BOOST_CHECK(!rig.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(rig.pm.GetMisbehaviorScore(Rig::kPeerId), 0);
}

// ---------------------------------------------------------------------------
// A-2.4 (C++ arm): an IBD-shaped transfer completes, with defaults and with a tight send bound.
// 500 blocks of 100 KB are requested 16 at a time by a reader that keeps up. Every block arrives
// in order, and the pause never leaves the peer stuck. (The full-node arm is
// test/functional/p2p_backpressure.py.)
// ---------------------------------------------------------------------------
namespace {
void RunIbdShapedTransfer(size_t send_kb, size_t* peak_backlog_out, size_t* pauses_out)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(send_kb, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/65536);
    constexpr size_t kBlockBytes = 100 * 1000;
    rig.proc.SetGetDataHandler([&](int pid, const std::vector<NetProtocol::CInv>& items) {
        for (const auto& inv : items) {
            if (inv.type != NetProtocol::MSG_BLOCK_INV)
                continue;
            std::vector<uint8_t> body(kBlockBytes, 0x44);
            std::memcpy(body.data(), inv.hash.data, 32);
            rig.connman.PushMessage(pid, CNetMessage("block", body));
        }
    });
    constexpr uint32_t kTotal = 500, kWindow = 16;
    ResponseReader reader;
    uint32_t requested = 0, got = 0;
    bool in_order = true;
    size_t pauses = 0, peak_backlog = 0;
    bool was_paused = false;
    const auto start = Clock::now();
    while (got < kTotal && Clock::now() - start < kDeadline) {
        // The IBD requester: keep up to kWindow blocks outstanding, one getdata per refill.
        if (requested < kTotal && requested - got + kWindow <= 2 * kWindow) {
            const uint32_t n = std::min(kWindow, kTotal - requested);
            const auto f = GetDataFrame(requested, n);
            BOOST_REQUIRE(NethSendRaw(rig.client, f.data(), f.size()));
            requested += n;
        }
        rig.Turn();
        const bool paused = rig.node->fPauseSend.load();
        if (paused && !was_paused)
            ++pauses;
        was_paused = paused;
        peak_backlog = std::max(peak_backlog, rig.node->PendingGetDataCount());
        reader.Pump(
            rig.client, 1 << 20, [&](const std::string& cmd, const uint8_t* payload, uint32_t len) {
                uint256 h;
                std::memcpy(h.data, payload, 32);
                if (cmd != "block" || len != kBlockBytes || TagOf(h) != got)
                    in_order = false;
                ++got;
            });
    }
    if (got != kTotal)
        BOOST_TEST_MESSAGE("IBD stall: requested="
            << requested << " got=" << got << " pauseSend=" << rig.node->fPauseSend.load()
            << " sendmem=" << rig.node->GetSendMemUsage()
            << " pending=" << rig.node->PendingGetDataCount()
            << " hasSend=" << rig.node->HasSendMsgs() << " readerbuf=" << reader.buf.size());
    BOOST_CHECK_EQUAL(got, kTotal);
    BOOST_CHECK(in_order);
    // Zero paused-forever: with the reader keeping up, everything drains.
    for (int i = 0; i < 50; ++i)
        rig.Turn();
    BOOST_CHECK(!rig.node->fPauseSend.load());
    BOOST_CHECK(!rig.node->HasPendingGetData());
    BOOST_CHECK_EQUAL(rig.node->GetSendMemUsage(), 0u);
    BOOST_CHECK(!rig.node->fDisconnect.load());
    *peak_backlog_out = peak_backlog;
    *pauses_out = pauses;
}
}  // namespace

BOOST_AUTO_TEST_CASE(honest_ibd_transfer_completes_with_default_send_bound)
{
    size_t backlog = 0, pauses = 0;
    RunIbdShapedTransfer(NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, &backlog, &pauses);
}

BOOST_AUTO_TEST_CASE(honest_ibd_transfer_completes_with_a_tight_send_bound)
{
    size_t backlog = 0, pauses = 0;
    // --maxsendbuffer=50: a 100 KB block exceeds the bound on its own. (With one block served per
    // pass, as Core does, a bound of 200 KB is never crossed by a reader that keeps up.)
    RunIbdShapedTransfer(50, &backlog, &pauses);
    BOOST_CHECK_GT(pauses, 0u);  // the bound really bit, and every pause cleared
    BOOST_CHECK_GT(backlog, 0u);
}

// ---------------------------------------------------------------------------
// The wire carries no per-message count limit any more: more than the old 1000 requests in flight
// are all answered (no silent drop at 1000 queued messages).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(more_than_the_old_count_cap_of_small_requests_are_all_answered)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig;
    std::atomic<uint32_t> calls{0};
    rig.proc.SetGetHeadersHandler([&](int pid, const NetProtocol::CGetHeadersMessage&) {
        std::vector<uint8_t> p(10, 0);
        const uint32_t seq = calls.fetch_add(1);
        p[0] = static_cast<uint8_t>(seq);
        p[1] = static_cast<uint8_t>(seq >> 8);
        rig.connman.PushMessage(pid, CNetMessage("headers", p));
    });
    constexpr uint32_t kRequests = 3000;
    std::vector<uint8_t> flood;
    const auto one_req = GetHeadersFrame();
    for (uint32_t i = 0; i < kRequests; ++i)
        flood.insert(flood.end(), one_req.begin(), one_req.end());
    Sender sender(rig.client, std::move(flood));
    ResponseReader reader;
    uint32_t next = 0;
    bool in_order = true;
    const auto start = Clock::now();
    while (reader.frames < kRequests && Clock::now() - start < kDeadline) {
        rig.Turn();
        reader.Pump(rig.client, 1 << 16, [&](const std::string&, const uint8_t* payload, uint32_t) {
            const uint32_t tag = payload[0] | (static_cast<uint32_t>(payload[1]) << 8);
            if (tag != next)
                in_order = false;
            ++next;
        });
    }
    BOOST_CHECK_EQUAL(reader.frames, kRequests);
    BOOST_CHECK(in_order);
}

// ===========================================================================
// FOLD R1 (panel + layer-3 findings). Every arm drives the production passes; each has a mutant
// recorded in the lane F1 mutation record.
// ===========================================================================

namespace {

// Several peers on ONE connman: peer ids 1..n, each a loopback pair.
struct MultiRig
{
    ConnmanSwap swap;
    CPeerManager pm{""};
    CNetMessageProcessor proc{pm};
    CConnman& connman{*g_node_context.connman};
    std::vector<CNode*> nodes;
    std::vector<int> clients;
    explicit MultiRig(int n, int sockbuf = 8192)
    {
        ++g_hash_salt;
        connman.SetTestPeerManager(pm);
        connman.SetTestMsgProcessor(proc);
        for (int i = 0; i < n; ++i) {
            const int id = i + 1;
            BOOST_REQUIRE(pm.AddPeerWithId(id));
            CNode* node = NethAddNode(connman, id);
            BOOST_REQUIRE(node != nullptr);
            int client = -1;
            BOOST_REQUIRE(NethOpenLoopbackPair(node, client));
            node->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
            if (sockbuf > 0)
                NethShrinkBuffers(node, client, sockbuf);
            nodes.push_back(node);
            clients.push_back(client);
        }
    }
    ~MultiRig()
    {
        for (int c : clients) {
            if (c >= 0)
                NethCloseSocket(c);
        }
    }
    bool Turn()
    {
        NethSocketPass(connman);
        return NethHandlerPass(connman);
    }
};

std::vector<uint8_t> HeadersTagFrame(uint32_t tag)
{
    std::vector<uint8_t> p(8, 0);
    for (int b = 0; b < 4; ++b)
        p[b] = static_cast<uint8_t>(tag >> (8 * b));
    return Frame("headers", p);
}

std::vector<uint8_t> InvFrame(uint32_t tag)
{
    std::vector<uint8_t> p;
    PutCompactSize(p, 1);
    const uint32_t type = NetProtocol::MSG_BLOCK_INV;
    for (int b = 0; b < 4; ++b)
        p.push_back(static_cast<uint8_t>(type >> (8 * b)));
    const uint256 h = TagHash(tag);
    p.insert(p.end(), h.data, h.data + 32);
    return Frame("inv", p);
}

// A getdata whose items have the given types; hashes are tag-encoded (index = position + first).
std::vector<uint8_t> GetDataFrameTyped(const std::vector<uint32_t>& types, uint32_t first)
{
    std::vector<uint8_t> p;
    PutCompactSize(p, types.size());
    for (size_t i = 0; i < types.size(); ++i) {
        const uint256 h = TagHash(first + static_cast<uint32_t>(i));
        for (int b = 0; b < 4; ++b)
            p.push_back(static_cast<uint8_t>(types[i] >> (8 * b)));
        p.insert(p.end(), h.data, h.data + 32);
    }
    return Frame("getdata", p);
}

void RunTurnsUntilRead(MultiRig& rig, size_t idx, uint64_t bytes)
{
    const auto start = Clock::now();
    while (rig.nodes[idx]->nRecvBytes.load() < bytes && Clock::now() - start < kDeadline)
        rig.Turn();
    BOOST_REQUIRE_EQUAL(rig.nodes[idx]->nRecvBytes.load(), bytes);
}

std::filesystem::path BpFindSrcDir()
{
    if (const char* env = std::getenv("DILITHION_SRC_ROOT"))
        return std::filesystem::path(env);
    std::filesystem::path dir = std::filesystem::current_path();
    for (int i = 0; i < 6; i++) {
        if (std::filesystem::exists(dir / "src" / "net" / "connman.cpp"))
            return dir / "src";
        if (!dir.has_parent_path() || dir.parent_path() == dir)
            break;
        dir = dir.parent_path();
    }
    throw std::runtime_error(
        "could not locate repo src/ (run from the repo root or set DILITHION_SRC_ROOT)");
}

}  // namespace

// ---------------------------------------------------------------------------
// N1: the headers / block async queues no longer drop. A full queue HOLDS the peer's message in its
// receive accounting (the socket is backpressured by fPauseRecv); later messages wait behind it, in
// order; another peer is not stalled; when a worker frees slots everything resumes, nothing lost.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(full_async_queue_holds_the_peer_drops_nothing_and_resumes_in_order)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    MultiRig rig(2, /*sockbuf=*/0);
    std::atomic<int> peer2_getheaders{0};
    rig.proc.SetGetHeadersHandler([&](int pid, const NetProtocol::CGetHeadersMessage&) {
        if (pid == 2)
            peer2_getheaders.fetch_add(1);
    });
    const size_t cap = NethAsyncCap(/*headers=*/true);
    const uint32_t total = static_cast<uint32_t>(cap) + 150;
    std::vector<uint8_t> flood;
    for (uint32_t i = 0; i < total; ++i) {
        const auto f = HeadersTagFrame(i);
        flood.insert(flood.end(), f.begin(), f.end());
    }
    const uint64_t flood_bytes = flood.size();
    Sender sender(rig.clients[0], std::move(flood));
    const auto gh = GetHeadersFrame();
    BOOST_REQUIRE(NethSendRaw(rig.clients[1], gh.data(), gh.size()));

    RunTurnsUntilRead(rig, 0, flood_bytes);
    for (int i = 0; i < 60; ++i)
        rig.Turn();
    // The queue is full and was not overfilled; the 150 over the cap are held, not dropped.
    BOOST_CHECK_EQUAL(NethAsyncSize(rig.connman, true), cap);
    BOOST_CHECK(rig.nodes[0]->HasProcessMsgs());
    BOOST_CHECK_GT(rig.nodes[0]->GetRecvMemUsage(), 0u);
    // No other peer stalled behind the held one.
    BOOST_CHECK_EQUAL(peer2_getheaders.load(), 1);
    BOOST_CHECK(!rig.nodes[0]->fDisconnect.load());

    // A worker frees slots; the handler is woken; everything arrives, in order, exactly once.
    std::vector<uint32_t> got;
    size_t peak = 0;
    const auto start = Clock::now();
    while (got.size() < total && Clock::now() - start < kDeadline) {
        for (const auto& e : NethAsyncPop(rig.connman, true, 300)) {
            BOOST_CHECK_EQUAL(e.first, 1);
            got.push_back(BpLe32(e.second.data()));
        }
        rig.Turn();
        peak = std::max(peak, NethAsyncSize(rig.connman, true));
    }
    BOOST_CHECK_EQUAL(got.size(), static_cast<size_t>(total));
    bool in_order = got.size() == total;
    for (size_t i = 0; i < got.size() && in_order; ++i)
        in_order = (got[i] == i);
    BOOST_CHECK(in_order);
    BOOST_CHECK_LE(peak, cap);
    BOOST_CHECK(!rig.nodes[0]->HasProcessMsgs());
}

// ---------------------------------------------------------------------------
// N2: the byte counters and the pause flags change only after the insertion succeeds.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_failed_insertion_leaves_counters_and_pause_unchanged)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsBytes(3000, 3000);
    NetProtocol::CAddress addr;
    CNode node(21, addr, false);
    node.PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(1500, 0)));
    node.PushProcessMsg(CProcessedMsg("y", std::vector<uint8_t>(1500, 0)));
    const size_t send_before = node.GetSendMemUsage();
    const size_t recv_before = node.GetRecvMemUsage();
    BOOST_REQUIRE(!node.fPauseSend.load());
    BOOST_REQUIRE(!node.fPauseRecv.load());

    // An insertion that WOULD cross the bound, with an injected allocation failure.
    NetBackpressure::g_test_fail_next_insert.store(true);
    BOOST_CHECK_THROW(
        node.PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(4000, 0))), std::bad_alloc);
    BOOST_CHECK_EQUAL(node.GetSendMemUsage(), send_before);
    BOOST_CHECK(!node.fPauseSend.load());
    NetBackpressure::g_test_fail_next_insert.store(true);
    BOOST_CHECK_THROW(
        node.PushProcessMsg(CProcessedMsg("y", std::vector<uint8_t>(4000, 0))), std::bad_alloc);
    BOOST_CHECK_EQUAL(node.GetRecvMemUsage(), recv_before);
    BOOST_CHECK(!node.fPauseRecv.load());
    BOOST_CHECK(!NetBackpressure::g_test_fail_next_insert.load());  // the hook fires once

    // The queues still balance: draining returns both counters to zero, never negative or stuck.
    node.MarkBytesSent(node.GetSendMsg()->data.size());
    CProcessedMsg out;
    BOOST_REQUIRE(node.PopProcessMsg(out));
    BOOST_CHECK_EQUAL(node.GetSendMemUsage(), 0u);
    BOOST_CHECK_EQUAL(node.GetRecvMemUsage(), 0u);
    BOOST_CHECK(!node.HasSendMsgs());
    BOOST_CHECK(!node.HasProcessMsgs());

    // And a later insertion works normally.
    node.PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(4000, 0)));
    BOOST_CHECK(node.fPauseSend.load());
}

// ---------------------------------------------------------------------------
// N7: the send pause is stored as the comparison (as MarkBytesSent / PopProcessMsg do), so a
// push under the bound clears a pause that no longer applies instead of leaving it set.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(push_stores_the_pause_symmetrically)
{
    LimitsGuard guard;
    NetProtocol::CAddress addr;
    CNode node(22, addr, false);
    NetBackpressure::SetLimitsBytes(1000, NetBackpressure::ReceiveFloodBytes());
    node.PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(3000, 0)));
    BOOST_CHECK(node.fPauseSend.load());
    NetBackpressure::SetLimitsBytes(1000 * 1000, NetBackpressure::ReceiveFloodBytes());
    node.PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(10, 0)));
    BOOST_CHECK(!node.fPauseSend.load());  // the comparison now says "not over"
}

// ---------------------------------------------------------------------------
// N3 (Core ProcessGetData net_processing.cpp:2642-2665): transaction items while unpaused, then AT
// MOST ONE block item per call; the rest stays on the backlog and the pass reports more work.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(getdata_serves_transactions_then_at_most_one_block_per_pass)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/0);
    std::vector<uint32_t> served;
    rig.proc.SetGetDataHandler([&](int, const std::vector<NetProtocol::CInv>& items) {
        for (const auto& inv : items)
            served.push_back(TagOf(inv.hash));
    });
    const std::vector<uint32_t> types = {NetProtocol::MSG_TX_INV, NetProtocol::MSG_TX_INV,
        NetProtocol::MSG_TX_INV, NetProtocol::MSG_BLOCK_INV, NetProtocol::MSG_BLOCK_INV,
        NetProtocol::MSG_BLOCK_INV, NetProtocol::MSG_BLOCK_INV, NetProtocol::MSG_BLOCK_INV};
    const auto f = GetDataFrameTyped(types, 0);
    BOOST_REQUIRE(NethSendRaw(rig.client, f.data(), f.size()));
    const auto start = Clock::now();
    while (rig.node->nRecvBytes.load() < f.size() && Clock::now() - start < kDeadline)
        NethSocketPass(rig.connman);
    BOOST_REQUIRE_EQUAL(rig.node->nRecvBytes.load(), static_cast<uint64_t>(f.size()));

    // Pass 1: the getdata message itself. Three tx items (no handler call: not in a mempool) and
    // ONE block.
    BOOST_CHECK(NethHandlerPass(rig.connman));  // more work: an unpaused backlog remains
    BOOST_CHECK_EQUAL(served.size(), 1u);
    BOOST_CHECK_EQUAL(served.front(), 3u);
    BOOST_CHECK_EQUAL(rig.node->PendingGetDataCount(), 4u);
    // Each further pass serves exactly one more block, in order.
    for (uint32_t i = 4; i < 8; ++i) {
        const bool more = NethHandlerPass(rig.connman);
        BOOST_CHECK_EQUAL(served.size(), static_cast<size_t>(i - 2));
        BOOST_CHECK_EQUAL(served.back(), i);
        BOOST_CHECK_EQUAL(more, i < 7);
    }
    BOOST_CHECK(!rig.node->HasPendingGetData());
}

// ---------------------------------------------------------------------------
// N4: a ready peer beyond the 500-message batch cutoff is reached on the next pass, not starved by
// the peers at the front of m_nodes.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_ready_peer_beyond_the_batch_cutoff_is_served_within_a_few_passes)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    constexpr int kHogs = 10;  // 10 x 50 = the 500-message batch
    constexpr int kPeers = 12;  // peers 11 and 12 sit behind the cutoff
    MultiRig rig(kPeers, /*sockbuf=*/0);
    std::map<int, int> invs;
    rig.proc.SetInvHandler([&](int pid, const std::vector<NetProtocol::CInv>&) { invs[pid]++; });

    std::vector<uint8_t> hog;
    for (uint32_t i = 0; i < 1500; ++i) {
        const auto f = InvFrame(i);
        hog.insert(hog.end(), f.begin(), f.end());
    }
    const uint64_t hog_bytes = hog.size();
    std::vector<std::unique_ptr<Sender>> senders;
    for (int i = 0; i < kHogs; ++i)
        senders.push_back(std::make_unique<Sender>(rig.clients[i], hog));
    const auto one = InvFrame(0);
    for (int i = kHogs; i < kPeers; ++i)
        BOOST_REQUIRE(NethSendRaw(rig.clients[i], one.data(), one.size()));

    // Socket passes only, until every peer's bytes are in (nothing is handled yet).
    const auto start = Clock::now();
    auto all_read = [&]() {
        for (int i = 0; i < kHogs; ++i)
            if (rig.nodes[i]->nRecvBytes.load() < hog_bytes)
                return false;
        for (int i = kHogs; i < kPeers; ++i)
            if (rig.nodes[i]->nRecvBytes.load() < one.size())
                return false;
        return true;
    };
    while (!all_read() && Clock::now() - start < kDeadline)
        NethSocketPass(rig.connman);
    BOOST_REQUIRE(all_read());

    // The hogs hold 15000 messages (30 passes of 500). The two peers behind the cutoff are reached
    // within a few passes (rotation), where front-first iteration would make them wait ~30.
    int passes = 0;
    while ((invs[kPeers - 1] == 0 || invs[kPeers] == 0) && passes < 6) {
        NethHandlerPass(rig.connman);
        ++passes;
    }
    BOOST_CHECK_MESSAGE(invs[kPeers - 1] == 1 && invs[kPeers] == 1,
        "peers behind the cutoff served after " << passes << " passes");
    BOOST_CHECK_LE(passes, 3);
    // No peer is served out of proportion: the hogs advanced about 50 per pass they were visited
    // in.
    for (int i = 1; i <= kHogs; ++i)
        BOOST_CHECK_LE(invs[i], 50 * passes);
}

// ---------------------------------------------------------------------------
// N6: the RAW receive buffer never accumulates. ReceiveMsgBytes appends one <= 4096 byte read and
// extracts in the same call, on every socket pass for every node, so what is left in the raw buffer
// is at most one partial frame (itself capped at its command's size row). The overshoot of the
// receive bound is therefore one read plus one frame, named in PORT_LEDGER.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(raw_receive_buffer_holds_at_most_one_partial_frame)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/0);
    std::vector<uint8_t> stream;
    for (uint32_t i = 0; i < 300; ++i) {
        const auto f = HeadersTagFrame(i);
        stream.insert(stream.end(), f.begin(), f.end());
    }
    // ... followed by the first 30000 bytes of a 100000-byte frame.
    auto partial = WireHeader("headers", 100000, 0);
    partial.resize(24 + 30000, 0x5a);
    stream.insert(stream.end(), partial.begin(), partial.end());
    const uint64_t total = stream.size();
    Sender sender(rig.client, std::move(stream));
    size_t peak_raw = 0;
    const auto start = Clock::now();
    while (rig.node->nRecvBytes.load() < total && Clock::now() - start < kDeadline) {
        NethSocketPass(rig.connman);
        auto [lock, buffer] = rig.node->GetLockedRecvBuffer();
        peak_raw = std::max(peak_raw, buffer.size());
    }
    BOOST_REQUIRE_EQUAL(rig.node->nRecvBytes.load(), total);
    auto [lock, buffer] = rig.node->GetLockedRecvBuffer();
    BOOST_CHECK_EQUAL(buffer.size(), static_cast<size_t>(24 + 30000));  // exactly the partial frame
    // Never more than the partial frame plus the one read that was being extracted.
    BOOST_CHECK_LE(peak_raw, static_cast<size_t>(24 + 100000));
    BOOST_CHECK_LE(peak_raw, static_cast<size_t>(24 + 30000 + 4096));
}

// ---------------------------------------------------------------------------
// N8: a getdata backlog with no message processor to serve it is cleared (not a stuck peer).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_backlog_with_no_processor_is_cleared_not_stuck)
{
    CConnman connman;
    CNode* node = NethAddNode(connman, 31);
    node->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
    std::vector<NetProtocol::CInv> items(3);
    for (auto& i : items) {
        i.type = NetProtocol::MSG_BLOCK_INV;
        i.hash = TagHash(1);
    }
    node->QueueGetData(std::move(items));
    BOOST_REQUIRE(node->HasPendingGetData());
    NethHandlerPass(connman);
    BOOST_CHECK(!node->HasPendingGetData());
}

// ---------------------------------------------------------------------------
// X2 (Core ProcessGetData net_processing.cpp:2642, 2665): a send-paused peer is served nothing from its
// getdata backlog, not even transactions; the items wait and are served once the pause clears.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_send_paused_peer_is_served_nothing_from_its_getdata_backlog)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsBytes(1000, NetBackpressure::ReceiveFloodBytes());
    NetProtocol::CAddress addr;
    CNode node(43, addr, false);
    std::vector<NetProtocol::CInv> items(5);
    for (auto& i : items) {
        i.type = NetProtocol::MSG_TX_INV;
        i.hash = TagHash(7);
    }
    node.QueueGetData(std::move(items));
    node.PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(3000, 0)));
    BOOST_REQUIRE(node.fPauseSend.load());
    NetProtocol::CInv out;
    BOOST_CHECK(!node.PopGetDataUnlessPaused(out, /*allow_non_tx=*/true));
    BOOST_CHECK(!node.PopGetDataUnlessPaused(out, /*allow_non_tx=*/false));
    BOOST_CHECK_EQUAL(node.PendingGetDataCount(), 5u);
    // The peer reads: the pause clears and the backlog is served, in order.
    node.MarkBytesSent(node.GetSendMsg()->data.size());
    BOOST_REQUIRE(!node.fPauseSend.load());
    size_t n = 0;
    while (node.PopGetDataUnlessPaused(out, /*allow_non_tx=*/true))
        ++n;
    BOOST_CHECK_EQUAL(n, 5u);
}

// ---------------------------------------------------------------------------
// N9: the getdata path makes ONE node lookup to queue the request and ONE to serve it, however many
// items the request holds (it used to look the node up per item, under cs_vNodes).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(getdata_serving_looks_the_node_up_once_per_call_not_per_item)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/0);
    const std::vector<uint32_t> types(60, NetProtocol::MSG_TX_INV);
    const auto f = GetDataFrameTyped(types, 0);
    BOOST_REQUIRE(NethSendRaw(rig.client, f.data(), f.size()));
    const auto start = Clock::now();
    while (rig.node->nRecvBytes.load() < f.size() && Clock::now() - start < kDeadline)
        NethSocketPass(rig.connman);
    const uint64_t before = NetBackpressure::g_getdata_node_lookups.load();
    NethHandlerPass(rig.connman);
    const uint64_t lookups = NetBackpressure::g_getdata_node_lookups.load() - before;
    BOOST_CHECK(!rig.node->HasPendingGetData());
    BOOST_CHECK_LE(lookups, 2u);
    BOOST_CHECK_GE(lookups, 1u);
}

// ---------------------------------------------------------------------------
// N10: the large-response list is load-bearing. Every command ProcessMessage dispatches is
// classified here; the list must say "large" for exactly those whose response can exceed one
// message, and a newly dispatched command fails this test until someone classifies it.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(large_response_list_covers_every_handler_that_can_exceed_one_message)
{
    // true: the reply can be more than one message (headers batch, many blocks, address list,
    // mempool inv). false: at most one reply of bounded size, or none (dna* replies are fixed-size
    // records).
    const std::map<std::string, bool> expect = {{"version", false}, {"verack", false},
        {"ping", false}, {"pong", false}, {"getaddr", true}, {"addr", false}, {"inv", false},
        {"getdata", true}, {"block", false}, {"tx", false}, {"getheaders", true},
        {"headers", false}, {"sendheaders", false}, {"sendcmpct", false}, {"cmpctblock", false},
        {"getblocktxn", true}, {"blocktxn", false}, {"mempool", true}, {"reject", false},
        {"dnalping", false}, {"dnalpong", false}, {"dnatsync", false}, {"dnabwtest", false},
        {"dnabwres", false}, {"dnaireq", false}, {"dnaires", false}, {"dnavchall", false},
        {"dnavresp", false}, {"dnavatts", false}};
    for (const auto& [cmd, large] : expect) {
        BOOST_CHECK_MESSAGE(NetBackpressure::RequestElicitsLargeResponse(cmd) == large,
            "classification of '" << cmd << "'");
    }
    // "getblocks" is not a handled command and must not sit in the list as if it were.
    BOOST_CHECK(!NetBackpressure::RequestElicitsLargeResponse("getblocks"));

    // Source pin: the dispatch in ProcessMessage names exactly the commands above.
    std::ifstream f(BpFindSrcDir() / "net" / "net.cpp", std::ios::binary);
    BOOST_REQUIRE(f.good());
    std::ostringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    const size_t begin = src.find("bool CNetMessageProcessor::ProcessMessage(");
    BOOST_REQUIRE(begin != std::string::npos);
    const size_t end = src.find("// Unknown message type", begin);
    BOOST_REQUIRE(end != std::string::npos);
    const std::string body = src.substr(begin, end - begin);
    std::set<std::string> dispatched;
    // Every spelling of "the command is this literal": command == "x", command != "x",
    // "x" == command, "x" != command, command.compare("x"), command.rfind("x", 0). A literal
    // reached by any of them is a dispatched command, so a handler added in another spelling is
    // not invisible to this pin. The pattern is deliberately wider than "dispatch": a != test or a
    // find() on a literal that is not a dispatch arm is counted as one. That false positive is
    // intended. It fails loud and the author classifies the literal (or moves the test out of
    // ProcessMessage), where the narrower pattern would let a real handler written in an unmatched
    // spelling pass unclassified.
    const std::regex re(
        "command\\s*[!=]=\\s*\"([a-z0-9]+)\"|\"([a-z0-9]+)\"\\s*[!=]=\\s*command\\b|"
        "command\\s*\\.\\s*(?:compare|rfind|find)\\s*\\(\\s*\"([a-z0-9]+)\"");
    for (auto it = std::sregex_iterator(body.begin(), body.end(), re); it != std::sregex_iterator();
        ++it) {
        for (size_t g = 1; g <= 3; ++g) {
            if ((*it)[g].matched)
                dispatched.insert((*it)[g].str());
        }
    }
    for (const auto& cmd : dispatched) {
        BOOST_CHECK_MESSAGE(expect.count(cmd) == 1,
            "ProcessMessage dispatches '" << cmd << "' but this test does not classify it");
    }
    for (const auto& [cmd, large] : expect) {
        (void)large;
        BOOST_CHECK_MESSAGE(dispatched.count(cmd) == 1,
            "'" << cmd << "' is classified here but ProcessMessage no longer dispatches it");
    }
}

// ---------------------------------------------------------------------------
// N11: a serving failure abandons the REST of that request (pre-NETH-2 policy, kept). Items before
// it were served; the failed item and the abandoned ones are not recorded as served, so an honest
// retry is admissible; a disconnect releases whatever backlog remains.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_serving_failure_abandons_the_rest_but_a_retry_is_admissible)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/0);
    std::vector<uint32_t> seen;
    bool fail = true;
    rig.proc.SetGetDataHandler([&](int, const std::vector<NetProtocol::CInv>& items) {
        for (const auto& inv : items) {
            const uint32_t tag = TagOf(inv.hash);
            seen.push_back(tag);
            if (fail && tag == 2)
                throw std::runtime_error("injected serving failure");
        }
    });
    const auto f = GetDataFrame(0, 6);
    BOOST_REQUIRE(NethSendRaw(rig.client, f.data(), f.size()));
    const auto start = Clock::now();
    while (rig.node->nRecvBytes.load() < f.size() && Clock::now() - start < kDeadline)
        NethSocketPass(rig.connman);
    for (int i = 0; i < 10; ++i)
        NethHandlerPass(rig.connman);
    // 0 and 1 served, 2 failed, 3..5 abandoned: never attempted, and the backlog is gone.
    BOOST_CHECK((seen == std::vector<uint32_t>{0, 1, 2}));
    BOOST_CHECK(!rig.node->HasPendingGetData());
    BOOST_CHECK(!rig.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(rig.pm.GetMisbehaviorScore(Rig::kPeerId), 0);

    // Retry the unserved items: admitted and served (they were not recorded as served).
    fail = false;
    seen.clear();
    const auto retry = GetDataFrame(2, 4);
    const uint64_t have = rig.node->nRecvBytes.load();
    BOOST_REQUIRE(NethSendRaw(rig.client, retry.data(), retry.size()));
    const auto t2 = Clock::now();
    while (rig.node->nRecvBytes.load() < have + retry.size() && Clock::now() - t2 < kDeadline)
        NethSocketPass(rig.connman);
    for (int i = 0; i < 10; ++i)
        NethHandlerPass(rig.connman);
    BOOST_CHECK((seen == std::vector<uint32_t>{2, 3, 4, 5}));

    // Disconnect releases a remaining backlog.
    std::vector<NetProtocol::CInv> items(5);
    for (auto& i : items) {
        i.type = NetProtocol::MSG_BLOCK_INV;
        i.hash = TagHash(77);
    }
    rig.node->QueueGetData(std::move(items));
    CNode* pinned = rig.node->AddRef();
    BOOST_REQUIRE(rig.node->HasPendingGetData());
    rig.node->MarkDisconnect();
    NethReapNodes(rig.connman);
    BOOST_CHECK_EQUAL(pinned->PendingGetDataCount(), 0u);
    pinned->Release();
}

// ---------------------------------------------------------------------------
// N12: the handler is woken by the send that clears the pause (deterministic: the wake flag is
// observed in the same socket pass that clears the pause; deleting the wake leaves the handler
// asleep for its 100 ms backstop on every block served one at a time).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(the_send_that_clears_the_pause_wakes_the_handler)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/65536);
    rig.node->PushSendMsg(CSerializedNetMsg("block", std::vector<uint8_t>(1500 * 1000, 0x66)));
    BOOST_REQUIRE(rig.node->fPauseSend.load());
    ResponseReader reader;
    int transitions = 0;
    const auto start = Clock::now();
    while (rig.node->HasSendMsgs() && Clock::now() - start < kDeadline) {
        const bool was_paused = rig.node->fPauseSend.load();
        NethClearWake(rig.connman);
        NethSocketPass(rig.connman);
        if (was_paused && !rig.node->fPauseSend.load()) {
            ++transitions;
            BOOST_CHECK_MESSAGE(
                NethWakeFlag(rig.connman), "pause cleared without waking the message handler");
        }
        reader.Pump(rig.client, 1 << 16, [](const std::string&, const uint8_t*, uint32_t) {});
    }
    BOOST_CHECK_EQUAL(transitions, 1);
    BOOST_CHECK(!rig.node->fPauseSend.load());
}

// ---------------------------------------------------------------------------
// N1 wake (R2): the REAL async worker bodies wake the handler when they free a slot. The N1 arm above
// pops the queue by hand, so it passes with or without the wake; here the production worker thread
// does the pop. headers=true covers the site in HeadersWorkerThread, headers=false the site in
// BlocksWorkerThread. The wake flag is cleared first and must be set once the queue has been emptied
// by the worker (the wake follows the pop, so the flag gets a short grace; it returns at once when set).
// ---------------------------------------------------------------------------
namespace {
void CheckWorkerWakesHandler(bool headers)
{
    ConnmanSwap swap;
    CConnman& connman = *g_node_context.connman;
    NethPushAsync(connman, headers, /*node_id=*/1, "nosuchcmd", std::vector<uint8_t>(8, 0));
    BOOST_REQUIRE_EQUAL(NethAsyncSize(connman, headers), 1u);
    NethClearWake(connman);
    BOOST_REQUIRE(!NethWakeFlag(connman));
    std::thread worker = NethStartWorker(connman, headers);
    const auto start = Clock::now();
    while (NethAsyncSize(connman, headers) != 0 && Clock::now() - start < kDeadline)
        std::this_thread::yield();
    const auto popped = Clock::now();
    while (!NethWakeFlag(connman) && Clock::now() - popped < std::chrono::seconds(5))
        std::this_thread::yield();
    const bool woken = NethWakeFlag(connman);
    NethStopWorker(connman, worker);
    BOOST_CHECK_EQUAL(NethAsyncSize(connman, headers), 0u);
    BOOST_CHECK_MESSAGE(woken,
        (headers ? "headers" : "blocks") << " worker freed a slot without waking the message handler");
}
}  // namespace

BOOST_AUTO_TEST_CASE(the_headers_worker_freeing_a_slot_wakes_the_handler)
{
    CheckWorkerWakesHandler(/*headers=*/true);
}

BOOST_AUTO_TEST_CASE(the_blocks_worker_freeing_a_slot_wakes_the_handler)
{
    CheckWorkerWakesHandler(/*headers=*/false);
}

// ---------------------------------------------------------------------------
// M-1 exclusion (R2): a peer that is send-paused AND recv-paused is let drain only messages that
// cannot elicit a large response. A getheaders at the front of its queue (a large-response request)
// is NOT handed to the processor while the send pause lasts, and IS processed once it clears.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_large_response_request_is_held_while_send_and_receive_are_both_paused)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsBytes(1000, 1000);
    Rig rig(/*sockbuf=*/0);
    std::atomic<int> getheaders_seen{0};
    rig.proc.SetGetHeadersHandler([&](int, const NetProtocol::CGetHeadersMessage&) {
        getheaders_seen.fetch_add(1);
    });
    // Front: the large-response request. Behind it: padding that takes the receive side over its bound.
    rig.node->PushProcessMsg(CProcessedMsg("getheaders", std::vector<uint8_t>(33, 0)));
    rig.node->PushProcessMsg(CProcessedMsg("pong", std::vector<uint8_t>(2000, 0)));
    rig.node->PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(3000, 0)));
    BOOST_REQUIRE(rig.node->fPauseSend.load());
    BOOST_REQUIRE(rig.node->fPauseRecv.load());

    for (int i = 0; i < 10; ++i)
        NethHandlerPass(rig.connman);
    BOOST_CHECK_EQUAL(getheaders_seen.load(), 0);
    BOOST_CHECK(rig.node->HasProcessMsgs());

    // The send side drains: the pause clears and the held request is served.
    rig.node->MarkBytesSent(rig.node->GetSendMsg()->data.size());
    BOOST_REQUIRE(!rig.node->fPauseSend.load());
    for (int i = 0; i < 10; ++i)
        NethHandlerPass(rig.connman);
    BOOST_CHECK_EQUAL(getheaders_seen.load(), 1);
}

// ---------------------------------------------------------------------------
// T-2: the mutual-pause relief is itself bounded. A peer that floods a message the relief admits
// (a plain ping: each one queues a pong) and never reads holds BOTH pause flags, so the relief
// keeps popping its pings to drain the receive backlog, and every pong lands in the send queue it
// is not reading. The relief must stop once the peer's send memory passes
// C = 2 x send bound + MAX_PROTOCOL_MESSAGE_LENGTH. The queue then stays within C plus the
// responses to one batch of popped messages (they are pushed after the walk, so the check cannot
// see them), every ping is still answered once the peer reads, and the relief demonstrably
// popped (a send-paused peer is skipped outright otherwise).
// The pings are placed in the node's process queue directly, as the M-1 exclusion test above does:
// through the socket a receive-paused node is read only once per 50 ms select timeout, which would
// make the 4 MB the ceiling holds take minutes. The wire path is covered by the arms above.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(mutual_pause_relief_stops_popping_at_the_send_memory_ceiling)
{
    LimitsGuard guard;
    constexpr size_t kLimit = 20 * 1000;
    NetBackpressure::SetLimitsBytes(kLimit, kLimit);
    Rig rig(/*sockbuf=*/65536);
    std::atomic<uint64_t> handled{0};
    // The production ping handler: answer with a pong.
    rig.proc.SetPingHandler([&](int pid, uint64_t nonce) {
        handled.fetch_add(1);
        rig.connman.PushMessage(pid, rig.proc.CreatePongMessage(nonce));
    });

    const size_t ceiling =
        2 * NetBackpressure::SendBufferMaxBytes() + NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH;
    // A pong as the node charges it (24-byte header + 8-byte nonce).
    const size_t pong = CNode::SendMsgMemUsage(CSerializedNetMsg("pong", std::vector<uint8_t>(32)));
    constexpr size_t kBatch = 50;  // MAX_MSGS_PER_NODE_PER_BATCH (MessageHandlerPass)
    constexpr int kTailPasses = 300;
    const size_t bound = ceiling + kBatch * pong;
    // More pings than the ceiling can hold pongs, with room for the tail: an unbounded relief
    // would answer all of them while the peer reads nothing. The peer keeps flooding: the socket
    // passes below hand pongs to the kernel, and how many a kernel takes from a peer that reads
    // nothing is the platform's (about 20,000 pongs on the macOS 15 runner at these socket sizes),
    // so the flood is topped up whenever fewer than kTopUp unanswered pings remain, rather than
    // sized in advance.
    constexpr uint64_t kTopUp = kTailPasses * kBatch + 5000;
    uint64_t pings = 0;
    const auto flood = [&](uint64_t n) {
        for (uint64_t i = 0; i < n; ++i)
            rig.node->PushProcessMsg(CProcessedMsg("ping", std::vector<uint8_t>(8, 0x42)));
        pings += n;
    };
    flood(ceiling / pong + kTopUp);
    BOOST_REQUIRE(rig.node->fPauseRecv.load());

    // Phase 1: the peer never reads. Handler passes until the send memory passes the ceiling,
    // then a long tail of passes (the sockets are serviced now and then, as the socket thread would).
    uint64_t relief_handled = 0;  // pings handled by passes that began with both flags held
    size_t peak = 0;
    bool reached = false;
    int tail = 0;
    const auto start = Clock::now();
    for (int pass = 0; Clock::now() - start < kDeadline; ++pass) {
        if (pings - handled.load() < kTopUp)
            flood(kTopUp);
        if (pass % 50 == 0)
            NethSocketPass(rig.connman);
        const bool held = rig.node->fPauseSend.load() && rig.node->fPauseRecv.load();
        const uint64_t before = handled.load();
        NethHandlerPass(rig.connman);
        if (held)
            relief_handled += handled.load() - before;
        const size_t usage = rig.node->GetSendMemUsage();
        peak = std::max(peak, usage);
        if (usage > ceiling)
            reached = true;
        if (reached && ++tail >= kTailPasses)
            break;
    }
    BOOST_REQUIRE_MESSAGE(reached,
        "the flood never took the send memory past the ceiling " << ceiling << " (peak " << peak << ", "
            << rig.node->nSendBytes.load() << " bytes taken by the kernel, " << (pings - handled.load())
            << " pings unanswered, disconnect " << rig.node->fDisconnect.load() << ")");
    BOOST_CHECK_MESSAGE(peak <= bound,
        "peak send memory " << peak << " exceeds the relief ceiling " << ceiling
                            << " plus one batch of pongs (" << bound << ")");
    // Not vacuous: most of the queued bytes arrived through the relief, and both flags were held
    // while they did.
    BOOST_CHECK_MESSAGE(relief_handled * pong >= ceiling / 2,
        "only " << relief_handled << " pings were handled by passes that began send- and receive-paused");
    BOOST_CHECK(rig.node->fPauseSend.load());
    BOOST_CHECK(rig.node->fPauseRecv.load());
    BOOST_CHECK(!rig.node->fDisconnect.load());

    // Phase 2: the peer starts reading. The ceiling must not wedge the node: every ping is answered.
    ResponseReader reader;
    size_t pongs = 0;
    const auto t2 = Clock::now();
    while (pongs < pings && Clock::now() - t2 < kDeadline) {
        rig.Turn();
        peak = std::max(peak, rig.node->GetSendMemUsage());
        reader.Pump(rig.client, 1 << 20, [&](const std::string& cmd, const uint8_t*, uint32_t len) {
            if (cmd == "pong" && len == 8)
                ++pongs;
        });
    }
    BOOST_CHECK_EQUAL(pongs, pings);
    BOOST_CHECK_EQUAL(handled.load(), pings);
    BOOST_CHECK_MESSAGE(peak <= bound, "peak send memory " << peak << " exceeds " << bound);
    BOOST_CHECK(!rig.node->fPauseSend.load());
    BOOST_CHECK_EQUAL(rig.node->GetSendMemUsage(), 0u);
    BOOST_CHECK(!rig.node->fDisconnect.load());
}

// ---------------------------------------------------------------------------
// The relief ceiling is read at the top of each pop, never inside the PopProcessMsgIf lambda:
// GetSendMemUsage takes cs_vSendMsg, and the lambda runs with cs_vProcessMsg held, so a read there
// would add a cs_vProcessMsg -> cs_vSendMsg edge that the lock-order notes (net.h) do not allow.
// A behavioural test cannot see the difference, so this pins the placement in the source.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(the_relief_ceiling_is_read_outside_the_pop_lambda)
{
    std::ifstream f(BpFindSrcDir() / "net" / "connman.cpp", std::ios::binary);
    BOOST_REQUIRE(f.good());
    std::ostringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    const size_t pass = src.find("bool CConnman::MessageHandlerPass()");
    BOOST_REQUIRE(pass != std::string::npos);
    const size_t loop = src.find("while (true) {", pass);
    BOOST_REQUIRE(loop != std::string::npos);
    const size_t pop = src.find("PopProcessMsgIf(", loop);
    BOOST_REQUIRE(pop != std::string::npos);
    const size_t lambda_end = src.find("})) {", pop);
    BOOST_REQUIRE(lambda_end != std::string::npos);
    // The check sits between the top of the pop loop and the pop itself.
    const std::string before_pop = src.substr(loop, pop - loop);
    BOOST_CHECK_MESSAGE(before_pop.find("relief && node->GetSendMemUsage() > relief_ceiling") !=
            std::string::npos,
        "the relief ceiling check is no longer at the top of the pop loop");
    // Nothing that takes cs_vSendMsg runs inside the lambda.
    const std::string lambda = src.substr(pop, lambda_end - pop);
    for (const char* taker : {"GetSendMemUsage", "GetSendMsg", "GetSendOffset", "HasSendMsgs",
             "SendProgressTime", "PushSendMsg", "MarkBytesSent", "PushMessage", "relief_ceiling"}) {
        BOOST_CHECK_MESSAGE(lambda.find(taker) == std::string::npos,
            "the PopProcessMsgIf lambda (cs_vProcessMsg held) calls " << taker);
    }
}

// ---------------------------------------------------------------------------
// R-COORD-1 (a), the hard cap H (CNode::PushSendMsg). C = the relief ceiling, H = 2 x C + the receive
// bound + MAX_PROTOCOL_MESSAGE_LENGTH. fPauseSend stops the handler, not an unsolicited push, and the
// relief admits replies the ceiling cannot see, so H is what bounds a peer's queue: a push that
// would take it past H is refused, the peer is marked for disconnect, and nothing else happens (no
// ban, no score).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(the_hard_cap_is_built_from_the_relief_ceiling_and_the_receive_bound)
{
    LimitsGuard guard;
    const size_t M = NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH;
    const std::pair<size_t, size_t> limits[] = {{1000, 1000}, {20 * 1000, 20 * 1000},
        {NetBackpressure::DEFAULT_MAXSENDBUFFER_KB * 1000,
            NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB * 1000},
        {1048576 * 1000, 1048576 * 1000}};
    for (const auto& [send, recv] : limits) {
        NetBackpressure::SetLimitsBytes(send, recv);
        const size_t C = 2 * send + M;  // derived here, independently of the helper
        BOOST_CHECK_EQUAL(NetBackpressure::ReliefCeilingBytes(), C);
        BOOST_CHECK_EQUAL(NetBackpressure::SendHardCapBytes(), 2 * C + recv + M);
        BOOST_CHECK_GT(NetBackpressure::SendHardCapBytes(), NetBackpressure::ReliefCeilingBytes());
    }
}

BOOST_AUTO_TEST_CASE(a_push_that_would_pass_the_hard_cap_is_refused_and_one_that_reaches_it_is_not)
{
    expect_cap_refusals = true;
    LimitsGuard guard;
    NetBackpressure::SetLimitsBytes(1000, 1000);
    const size_t cap = NetBackpressure::SendHardCapBytes();
    NetProtocol::CAddress addr;
    CNode node(31, addr, false);
    const uint64_t refusals0 = NetBackpressure::g_send_cap_refusals.load();
    const size_t fixed = CNode::SendMsgMemUsage(CSerializedNetMsg("x", {}));

    // A message charged exactly H is queued.
    CSerializedNetMsg exact("x", std::vector<uint8_t>(cap - fixed, 0));
    BOOST_REQUIRE_EQUAL(CNode::SendMsgMemUsage(exact), cap);
    BOOST_CHECK(node.PushSendMsg(std::move(exact)));
    BOOST_CHECK_EQUAL(node.GetSendMemUsage(), cap);
    BOOST_CHECK(!node.fDisconnect.load());
    BOOST_CHECK_EQUAL(NetBackpressure::g_send_cap_refusals.load(), refusals0);

    // One more byte is refused: not queued, left unmoved, counted, and the node is marked.
    CSerializedNetMsg one_more("x", std::vector<uint8_t>(1, 7));
    BOOST_CHECK(!node.PushSendMsg(std::move(one_more)));
    BOOST_CHECK_EQUAL(one_more.data.size(), 1u);
    BOOST_CHECK_EQUAL(node.GetSendMemUsage(), cap);
    BOOST_CHECK(node.fDisconnect.load());
    BOOST_CHECK_EQUAL(NetBackpressure::g_send_cap_refusals.load(), refusals0 + 1);
    // Still refused, still not queued, however often it is tried.
    for (int i = 0; i < 10; ++i) {
        CSerializedNetMsg again("x", std::vector<uint8_t>(1, 7));
        BOOST_CHECK(!node.PushSendMsg(std::move(again)));
    }
    BOOST_CHECK_EQUAL(node.GetSendMemUsage(), cap);
    BOOST_CHECK_EQUAL(NetBackpressure::g_send_cap_refusals.load(), refusals0 + 11);
}

namespace {
// Pushes unsolicited messages to a peer through the production CConnman::PushMessage(int, ...) from
// its own thread, as a relay announcement or a reply from another thread would be pushed. Runs until
// `refusals_wanted` pushes have been refused, `max_pushes` have been made, or stop. The push budget
// is what keeps a build WITHOUT the cap from queueing for the whole deadline: it bounds the memory
// this test can ask for at a few times H, whatever the code under test does.
struct UnsolicitedProducer
{
    std::thread t;
    std::atomic<bool> stop{false};
    std::atomic<bool> finished{false};
    std::atomic<uint64_t> accepted{0};
    std::atomic<uint64_t> refused{0};
    UnsolicitedProducer(CConnman& c, int id, size_t payload, uint64_t refusals_wanted,
        uint64_t max_pushes, std::chrono::milliseconds pace)
    {
        t = std::thread([this, &c, id, payload, refusals_wanted, max_pushes, pace]() {
            const std::vector<uint8_t> body(payload, 0x5a);
            while (!stop.load() && refused.load() < refusals_wanted &&
                accepted.load() + refused.load() < max_pushes) {
                if (c.PushMessage(id, CNetMessage("inv", body)))
                    accepted.fetch_add(1);
                else
                    refused.fetch_add(1);
                if (pace.count() > 0)
                    std::this_thread::sleep_for(pace);
                else
                    std::this_thread::yield();
            }
            finished.store(true);
        });
    }
    void Join()
    {
        stop.store(true);
        if (t.joinable())
            t.join();
    }
    ~UnsolicitedProducer() { Join(); }
};

// Samples a node's send memory from its own thread: a reader that races the socket thread and the
// producer for the node's lock.
struct SendMemSampler
{
    std::thread t;
    std::atomic<bool> stop{false};
    std::atomic<size_t> max_seen{0};
    explicit SendMemSampler(CNode* n)
    {
        t = std::thread([this, n]() {
            while (!stop.load()) {
                const size_t u = n->GetSendMemUsage();
                size_t cur = max_seen.load();
                while (u > cur && !max_seen.compare_exchange_weak(cur, u)) {
                }
                std::this_thread::yield();
            }
        });
    }
    void Join()
    {
        stop.store(true);
        if (t.joinable())
            t.join();
    }
    ~SendMemSampler() { Join(); }
};
}  // namespace

// A real socket pair, a producer thread pushing 200 KB announcements through CConnman::PushMessage,
// and a peer that reads nothing (or, for the slow arm, a few KB every few milliseconds, so bytes keep
// draining and the H-1 timeout never fires). Smallest bounds, so C and H are as small as they get.
static void RunSendCapArm(BackpressureFixture& fx, const bool slow_reader)
{
    fx.expect_cap_refusals = true;
    LimitsGuard guard;
    NetBackpressure::SetLimitsBytes(1000, 1000);
    const size_t relief = NetBackpressure::ReliefCeilingBytes();
    const size_t cap = NetBackpressure::SendHardCapBytes();
    constexpr size_t kPayload = 200 * 1000;
    constexpr uint64_t kRefusals = 50;
    Rig rig(/*sockbuf=*/8192);
    CNode* node = rig.node;
    const uint64_t refusals0 = NetBackpressure::g_send_cap_refusals.load();
    // The charge for one announcement as the node makes it.
    const size_t one =
        CNode::SendMsgMemUsage(CSerializedNetMsg("inv", std::vector<uint8_t>(24 + kPayload)));

    // Room for H worth of announcements, the refusals, and the same again: a run that has not seen
    // its refusals by then has no working cap, and must stop rather than keep queueing.
    const uint64_t max_pushes = 2 * cap / one + kRefusals + 8;
    SendMemSampler sampler(node);
    UnsolicitedProducer producer(rig.connman, Rig::kPeerId, kPayload, kRefusals, max_pushes,
        std::chrono::milliseconds(slow_reader ? 1 : 0));
    ResponseReader reader;
    uint64_t trickled = 0;
    bool flagged_without_the_cap = false;
    const auto start = Clock::now();
    while (!producer.finished.load() && Clock::now() - start < kDeadline) {
        NethSocketPass(rig.connman);
        if (slow_reader) {
            trickled += reader.Pump(
                rig.client, 2048, [](const std::string&, const uint8_t*, uint32_t) {});
            // The H-1 timeout sees a peer that drains, however slowly: it must not be what ends this.
            NethInactivityCheck(rig.connman);
            if (node->fDisconnect.load() &&
                NetBackpressure::g_send_cap_refusals.load() == refusals0)
                flagged_without_the_cap = true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    producer.Join();
    // The queue is static from here (a flagged node is not serviced), so give the sampler a few
    // thousand looks at it before it stops.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    sampler.Join();

    BOOST_REQUIRE_MESSAGE(producer.refused.load() >= kRefusals,
        "the cap refused " << producer.refused.load() << " of the " << kRefusals
                           << " pushes expected after " << producer.accepted.load()
                           << " were queued (budget " << max_pushes << ")");
    const size_t final_usage = node->GetSendMemUsage();
    const uint64_t peak = NetBackpressure::g_peak_send_memusage.load();

    // The property: the queue never passes H, sampled from outside and counted on every push.
    BOOST_CHECK_MESSAGE(sampler.max_seen.load() <= cap,
        "sampled send memory " << sampler.max_seen.load() << " exceeds H " << cap);
    BOOST_CHECK_MESSAGE(peak <= cap, "peak send memory " << peak << " exceeds H " << cap);
    BOOST_CHECK_MESSAGE(
        final_usage <= cap, "final send memory " << final_usage << " exceeds H " << cap);
    // The peer is dropped, and only by the cap.
    BOOST_CHECK(node->fDisconnect.load());
    BOOST_CHECK(node->fSendCapLogged.load());
    BOOST_CHECK(!flagged_without_the_cap);
    BOOST_CHECK_EQUAL(
        NetBackpressure::g_send_cap_refusals.load() - refusals0, producer.refused.load());
    BOOST_CHECK_EQUAL(rig.pm.GetMisbehaviorScore(Rig::kPeerId), 0);
    // Not vacuous: the queue passed the relief ceiling C before the cap stopped it, and what stopped
    // it was H, not some earlier limit: the next announcement would not have fitted.
    BOOST_CHECK_MESSAGE(peak > relief, "peak " << peak << " never passed C " << relief);
    BOOST_CHECK_MESSAGE(sampler.max_seen.load() > relief,
        "the sampler never saw the queue past C " << relief << " (saw " << sampler.max_seen.load()
                                                  << ")");
    BOOST_CHECK_MESSAGE(final_usage + one > cap,
        "final send memory " << final_usage << " leaves room for another announcement under H "
                             << cap);
    BOOST_CHECK_GT(producer.accepted.load(), 0u);
    if (slow_reader)
        BOOST_CHECK_MESSAGE(trickled > 0 && node->nSendBytes.load() > 0,
            "the slow reader made no progress, so this is not the slow-reader arm");
}

BOOST_AUTO_TEST_CASE(a_peer_that_reads_nothing_cannot_hold_more_than_the_hard_cap_of_unsolicited_pushes)
{
    RunSendCapArm(*this, /*slow_reader=*/false);
}

BOOST_AUTO_TEST_CASE(a_peer_that_reads_slowly_is_bounded_by_the_hard_cap_not_the_send_timeout)
{
    RunSendCapArm(*this, /*slow_reader=*/true);
}

// ---------------------------------------------------------------------------
// The lock position of the cap. cs_vSendMsg stays a leaf: PushSendMsg takes it alone, sets the flag
// and counts, and writes no log line; the refusal is reported by CConnman::PushMessage after the
// lock is gone. Behaviour cannot show an extra lock or a log call inside the critical section, so
// this pins the source.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(the_hard_cap_check_keeps_the_send_lock_a_leaf_and_the_report_sits_outside_it)
{
    auto slurp = [](const std::filesystem::path& p) {
        std::ifstream f(p, std::ios::binary);
        BOOST_REQUIRE_MESSAGE(f.good(), "cannot open " << p.string());
        std::ostringstream ss;
        ss << f.rdbuf();
        return ss.str();
    };
    const std::filesystem::path src = BpFindSrcDir();

    const std::string node_cpp = slurp(src / "net" / "node.cpp");
    const size_t begin = node_cpp.find("bool CNode::PushSendMsg(");
    BOOST_REQUIRE(begin != std::string::npos);
    const size_t end = node_cpp.find("const CSerializedNetMsg* CNode::GetSendMsg()", begin);
    BOOST_REQUIRE(end != std::string::npos);
    const std::string body = node_cpp.substr(begin, end - begin);
    BOOST_CHECK_MESSAGE(body.find("SendHardCapBytes()") != std::string::npos,
        "PushSendMsg no longer checks the hard cap");
    size_t guards = 0;
    for (size_t at = body.find("lock_guard"); at != std::string::npos;
        at = body.find("lock_guard", at + 1))
        ++guards;
    BOOST_CHECK_MESSAGE(
        guards == 1, "PushSendMsg takes " << guards << " lock_guards, expected exactly cs_vSendMsg");
    for (const char* forbidden : {"LogPrintf", "std::cout", "std::cerr", "fprintf", "printf(",
             "cs_vNodes", "cs_vProcessMsg", "GetSendMemUsage", "WakeMessageHandler", "unique_lock",
             "scoped_lock"}) {
        BOOST_CHECK_MESSAGE(body.find(forbidden) == std::string::npos,
            "PushSendMsg (cs_vSendMsg held) uses " << forbidden);
    }

    // The report: after PushSendMsg returns, once per node, and no ban or score.
    const std::string connman_cpp = slurp(src / "net" / "connman.cpp");
    const size_t pm = connman_cpp.find("bool CConnman::PushMessage(CNode* pnode, CSerializedNetMsg&& msg)");
    BOOST_REQUIRE(pm != std::string::npos);
    const size_t pm_end =
        connman_cpp.find("bool CConnman::PushMessage(int nodeid, CSerializedNetMsg&& msg)", pm);
    BOOST_REQUIRE(pm_end != std::string::npos);
    const std::string report = connman_cpp.substr(pm, pm_end - pm);
    const size_t push = report.find("pnode->PushSendMsg(");
    const size_t latch = report.find("fSendCapLogged.exchange(true)");
    BOOST_REQUIRE(push != std::string::npos);
    BOOST_REQUIRE(latch != std::string::npos);
    BOOST_CHECK_MESSAGE(push < latch, "the cap report is no longer after PushSendMsg returns");
    for (const char* penalty : {"Misbehaving", "Ban(", "AddBan", "MisbehaviorScore"})
        BOOST_CHECK_MESSAGE(report.find(penalty) == std::string::npos,
            "the cap refusal must not score or ban the peer (" << penalty << ")");

    // Nothing outside node.cpp locks cs_vSendMsg: the lock is a leaf only while its holders are
    // the CNode accessors.
    const std::regex locks(R"(\b(lock_guard|unique_lock|scoped_lock|LOCK|WAIT_LOCK)\b[^;]*cs_vSendMsg)");
    for (const auto& entry : std::filesystem::recursive_directory_iterator(src)) {
        if (!entry.is_regular_file())
            continue;
        const auto ext = entry.path().extension().string();
        if (ext != ".cpp" && ext != ".h")
            continue;
        const std::string rel = std::filesystem::relative(entry.path(), src).generic_string();
        if (rel == "net/node.cpp" || rel.rfind("test/", 0) == 0)
            continue;
        BOOST_CHECK_MESSAGE(
            !std::regex_search(slurp(entry.path()), locks), rel << " locks cs_vSendMsg outside node.cpp");
    }
}

// ---------------------------------------------------------------------------
// H-1 (Core net.cpp InactivityCheck "socket sending timeout"): a peer that keeps bytes queued for
// us and drains none of them for the timeout is disconnected, whatever it sends us. Controls:
// progress recently made, an empty queue, and a message queued after a long quiet spell are all
// left alone.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_peer_that_never_reads_is_disconnected_by_the_send_timeout)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    MultiRig rig(4, /*sockbuf=*/65536);
    CNode* stalled = rig.nodes[0];
    CNode* progressing = rig.nodes[1];
    CNode* quiet = rig.nodes[2];
    CNode* late = rig.nodes[3];
    for (CNode* n : rig.nodes)
        n->nLastRecv.store(
            GetTime());  // each also keeps sending to us: the receive timeout stays quiet
    stalled->PushSendMsg(CSerializedNetMsg("block", std::vector<uint8_t>(kBigBlock, 0x77)));
    progressing->PushSendMsg(
        CSerializedNetMsg("block", std::vector<uint8_t>(kBigBlock, 0x77)));
    // No socket pass runs, so nothing drains: the queue state does not depend on kernel buffer
    // sizes.
    BOOST_REQUIRE(stalled->HasSendMsgs());
    BOOST_REQUIRE(progressing->HasSendMsgs());

    // Fresh stall: not yet a timeout.
    NethInactivityCheck(rig.connman);
    BOOST_CHECK(!stalled->fDisconnect.load());

    // The stalled peer's clocks are 200 s old; the progressing peer's last byte was 5 s ago.
    stalled->TestBackdateSendProgress(200);
    progressing->TestBackdateSendProgress(5);
    // quiet: empty queue and an ancient last send; late: ancient last send, a message queued just
    // now.
    quiet->nLastSend.store(GetTime() - 5000);
    late->nLastSend.store(GetTime() - 5000);
    late->PushSendMsg(CSerializedNetMsg("ping", std::vector<uint8_t>(32, 0)));
    for (CNode* n : rig.nodes)
        n->nLastRecv.store(GetTime());
    NethInactivityCheck(rig.connman);
    BOOST_CHECK(stalled->fDisconnect.load());
    BOOST_CHECK(!progressing->fDisconnect.load());
    BOOST_CHECK(!quiet->fDisconnect.load());
    BOOST_CHECK(!late->fDisconnect.load());
}

// ---------------------------------------------------------------------------
// L-4 (decision: Core parity, no code change). The in-flight block clock runs from the request to
// the block's PROCESSING, so a send pause on the serving peer counts toward the tracker timeout
// exactly as Core's does (net_processing.cpp BLOCK_DOWNLOAD_TIMEOUT runs from the request while a
// paused peer's messages are not processed). This pins it: the pause neither extends nor resets the
// clock, and nothing is scored or disconnected; the timed-out entry is simply eligible for
// re-request elsewhere.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_send_pause_counts_toward_the_block_tracker_timeout_unscored)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsKB(
        NetBackpressure::DEFAULT_MAXSENDBUFFER_KB, NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB);
    Rig rig(/*sockbuf=*/65536);
    CBlockTracker tracker;
    BOOST_REQUIRE(tracker.AddBlock(5, TagHash(5), Rig::kPeerId));
    rig.node->PushSendMsg(CSerializedNetMsg("block", std::vector<uint8_t>(kBigBlock, 0x11)));
    BOOST_REQUIRE(rig.node->fPauseSend.load());
    // No socket pass runs, so the queue (and the pause) cannot drain whatever the kernel buffers
    // hold.
    std::this_thread::sleep_for(std::chrono::milliseconds(1300));
    BOOST_CHECK(rig.node->fPauseSend.load());
    const auto timed_out = tracker.CheckTimeouts(1);
    BOOST_REQUIRE_EQUAL(timed_out.size(), 1u);
    BOOST_CHECK_EQUAL(timed_out[0].first, 5);
    BOOST_CHECK_EQUAL(timed_out[0].second, Rig::kPeerId);
    BOOST_CHECK(!rig.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(rig.pm.GetMisbehaviorScore(Rig::kPeerId), 0);
}

// ---------------------------------------------------------------------------
// M-1 (construct-or-refute): two honest peers each serve the other 16 large blocks at the same
// time. Each side's handler skips a send-paused peer and serves its backlog before any other
// message, and each side stops reading a peer whose unprocessed backlog passed the receive bound: A
// waits for B to read, B waits for A, neither reads. The handler's relief rule (a peer that is
// send-paused AND recv-paused still has its response-free messages popped) breaks the cycle.
// Without it both transfers stall at the same point and sit until the socket timeout.
// ---------------------------------------------------------------------------
namespace {
struct DuoSide
{
    std::unique_ptr<CConnman> c = std::make_unique<CConnman>();
    CPeerManager pm{""};
    CNetMessageProcessor proc{pm};
    CNode* node = nullptr;
    size_t blocks = 0;
};
struct DuoActive
{
    std::unique_ptr<CConnman>& slot;
    explicit DuoActive(std::unique_ptr<CConnman>& s) : slot(s)
    {
        g_node_context.connman = std::move(slot);
    }
    ~DuoActive()
    {
        slot = std::move(g_node_context.connman);
    }
};
}  // namespace

// `block_bytes` per block, `kBlocks` blocks each way, the given bounds (default: the shipped ones).
static void RunMutualTransfer(const size_t block_bytes, const uint32_t kBlocks,
    const size_t send_bytes = NetBackpressure::DEFAULT_MAXSENDBUFFER_KB * 1000,
    const size_t recv_bytes = NetBackpressure::DEFAULT_MAXRECEIVEBUFFER_KB * 1000)
{
    LimitsGuard guard;
    NetBackpressure::SetLimitsBytes(send_bytes, recv_bytes);
    ++g_hash_salt;
    auto saved = std::move(g_node_context.connman);
    struct Restore
    {
        std::unique_ptr<CConnman>& saved;
        ~Restore()
        {
            g_node_context.connman = std::move(saved);
        }
    } restore{saved};

    DuoSide a, b;
    DuoSide* sides[2] = {&a, &b};
    for (DuoSide* s : sides) {
        BOOST_REQUIRE(s->pm.AddPeerWithId(1));
        s->c->SetTestPeerManager(s->pm);
        s->c->SetTestMsgProcessor(s->proc);
        s->node = NethAddNode(*s->c, 1);
        BOOST_REQUIRE(s->node != nullptr);
        s->node->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
        s->proc.SetGetDataHandler([block_bytes](int pid, const std::vector<NetProtocol::CInv>& items) {
            for (const auto& inv : items) {
                if (inv.type != NetProtocol::MSG_BLOCK_INV)
                    continue;
                std::vector<uint8_t> body(block_bytes, 0x5c);
                std::memcpy(body.data(), inv.hash.data, 32);
                g_node_context.connman->PushMessage(
                    pid, CNetMessage("block", body));  // the side whose pass is running
            }
        });
    }
    int client = -1;
    BOOST_REQUIRE(NethOpenLoopbackPair(a.node, client));
    NethShrinkBuffers(a.node, client, 65536);
    NethAdoptSocket(b.node, client);
    NethShrinkBuffers(b.node, a.node->GetSocket(), 65536);

    // Each side asks the other for its own range of blocks (the served-block record is per
    // process).
    a.c->PushMessage(1, CNetMessage("getdata", GetDataPayload(0, kBlocks)));
    b.c->PushMessage(1, CNetMessage("getdata", GetDataPayload(1000, kBlocks)));

    auto progress = [&]() {
        return a.node->nRecvBytes.load() + a.node->nSendBytes.load() + b.node->nRecvBytes.load() +
            b.node->nSendBytes.load() + a.blocks + b.blocks;
    };
    uint64_t last = 0;
    int idle_rounds = 0;
    const auto start = Clock::now();
    while ((a.blocks < kBlocks || b.blocks < kBlocks) && Clock::now() - start < kDeadline &&
        idle_rounds < 200) {
        for (DuoSide* s : sides) {
            DuoActive active(s->c);
            NethSocketPass(*g_node_context.connman);
            NethHandlerPass(*g_node_context.connman);
            for (const auto& e : NethAsyncPop(*g_node_context.connman, false, 1000)) {
                (void)e;
                ++s->blocks;
            }
        }
        const uint64_t now = progress();
        idle_rounds = (now == last) ? idle_rounds + 1 : 0;
        last = now;
    }
    BOOST_CHECK_MESSAGE(a.blocks == kBlocks && b.blocks == kBlocks,
        "mutual transfer stalled: A received "
            << a.blocks << "/" << kBlocks << ", B received " << b.blocks << "/" << kBlocks
            << " (A send-paused=" << a.node->fPauseSend.load() << " recv-paused="
            << a.node->fPauseRecv.load() << ", B send-paused=" << b.node->fPauseSend.load()
            << " recv-paused=" << b.node->fPauseRecv.load() << ")");
    BOOST_CHECK(!a.node->fDisconnect.load());
    BOOST_CHECK(!b.node->fDisconnect.load());
}

BOOST_AUTO_TEST_CASE(two_peers_serving_each_other_large_blocks_both_complete)
{
    // 1200 KB: above the 1000 KB send bound, so every block pauses its sender.
    RunMutualTransfer(1200 * 1000, 16);
}

// The largest block consensus accepts (Consensus::MAX_BLOCK_SIZE, 4 MiB) is more than twice the
// default send bound, so one queued block already holds a peer far past any small multiple of the
// bound. The mutual-pause relief must still break the cycle for it: an honest pair exchanging
// full-size blocks may not wait out the socket timeout.
BOOST_AUTO_TEST_CASE(two_peers_serving_each_other_maximum_size_blocks_both_complete)
{
    RunMutualTransfer(4 * 1024 * 1024, 6);
}

// The smallest bounds the options accept (--maxsendbuffer=1 and --maxreceivebuffer=1, 1000 bytes
// each) with the largest block payload a peer can honestly send (144-byte header + CompactSize +
// MAX_BLOCK_SIZE). Every block pauses both sides, the relief ceiling is then 2000 bytes plus
// MAX_PROTOCOL_MESSAGE_LENGTH, and a queued maximum block must still sit under it.
BOOST_AUTO_TEST_CASE(
    two_peers_serving_each_other_maximum_size_blocks_at_the_smallest_bounds_both_complete)
{
    RunMutualTransfer(144 + 5 + 4 * 1024 * 1024, 6, 1000, 1000);
}

// ---------------------------------------------------------------------------
// The exact boundary. A single message charged H + 1 on a fresh node is refused (counter +1, the node
// marked, nothing queued); one charged exactly H is queued. Mutant M-h turns `> cap` into
// `> cap + 1`: the H + 1 message is then queued and this arm goes red (the arm above reaches the
// boundary only through a second push of fixed + 1 bytes, which that mutant also lets through, but
// it is this one that names the byte).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a_single_message_charged_one_byte_over_the_hard_cap_is_refused_and_one_at_the_cap_is_not)
{
    expect_cap_refusals = true;
    LimitsGuard guard;
    NetBackpressure::SetLimitsBytes(1000, 1000);
    const size_t cap = NetBackpressure::SendHardCapBytes();
    const size_t fixed = CNode::SendMsgMemUsage(CSerializedNetMsg("x", {}));
    NetProtocol::CAddress addr;

    {
        CNode node(41, addr, false);
        const uint64_t refusals0 = NetBackpressure::g_send_cap_refusals.load();
        CSerializedNetMsg over("x", std::vector<uint8_t>(cap - fixed + 1, 0));
        BOOST_REQUIRE_EQUAL(CNode::SendMsgMemUsage(over), cap + 1);
        BOOST_CHECK(!node.PushSendMsg(std::move(over)));
        BOOST_CHECK_EQUAL(NetBackpressure::g_send_cap_refusals.load(), refusals0 + 1);
        BOOST_CHECK(node.fDisconnect.load());
        BOOST_CHECK(!node.HasSendMsgs());
        BOOST_CHECK_EQUAL(node.GetSendMemUsage(), 0u);
    }
    {
        CNode node(42, addr, false);
        const uint64_t refusals0 = NetBackpressure::g_send_cap_refusals.load();
        CSerializedNetMsg exact("x", std::vector<uint8_t>(cap - fixed, 0));
        BOOST_REQUIRE_EQUAL(CNode::SendMsgMemUsage(exact), cap);
        BOOST_CHECK(node.PushSendMsg(std::move(exact)));
        BOOST_CHECK_EQUAL(NetBackpressure::g_send_cap_refusals.load(), refusals0);
        BOOST_CHECK(!node.fDisconnect.load());
        BOOST_CHECK(node.HasSendMsgs());
        BOOST_CHECK_EQUAL(node.GetSendMemUsage(), cap);
    }
}

// ---------------------------------------------------------------------------
// NETH-2 fold 6b, FIX site async_broadcaster.cpp ProcessTask. A push the send queue refused is a
// failed send: it is counted as failed, not sent, and the retry logic sees it. Before the fix
// success_count counted every push that was attempted, so a refused push looked delivered and was
// never retried. Mutant: the count restored to "attempted" -> total_sent is 1 and nothing is retried.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(the_async_broadcaster_counts_a_refused_push_as_failed_and_retries_it)
{
    expect_cap_refusals = true;
    LimitsGuard guard;
    NetBackpressure::SetLimitsBytes(1000, 1000);
    CPeerManager pm{""};
    CNetMessageProcessor proc{pm};
    CConnman connman;
    CNode* full = NethAddNode(connman, 1);
    BOOST_REQUIRE(full != nullptr);
    {
        const size_t cap = NetBackpressure::SendHardCapBytes();
        const size_t fixed = CNode::SendMsgMemUsage(CSerializedNetMsg("x", {}));
        BOOST_REQUIRE(full->PushSendMsg(CSerializedNetMsg("x", std::vector<uint8_t>(cap - fixed, 0))));
    }
    CAsyncBroadcaster bc{&connman};
    bc.SetMaxRetries(1);
    bc.SetRetryDelay(1);
    BOOST_REQUIRE(bc.Start());
    const uint64_t refusals0 = NetBackpressure::g_send_cap_refusals.load();
    const std::vector<NetProtocol::CInv> inv{NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, TagHash(9001))};
    BOOST_REQUIRE(bc.QueueBroadcast(proc.CreateInvMessage(inv), std::vector<int>{1}));

    const auto deadline = Clock::now() + std::chrono::seconds(60);
    CAsyncBroadcaster::Stats st = bc.GetStats();
    while (Clock::now() < deadline && st.total_sent + st.total_failed < 1) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        st = bc.GetStats();
    }
    // The retry is asynchronous (1 ms backoff); the mutant never reaches it, so the wait is short.
    const auto retry_deadline = Clock::now() + std::chrono::seconds(5);
    while (Clock::now() < retry_deadline && st.total_failed < 2) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        st = bc.GetStats();
    }
    bc.Stop();
    BOOST_CHECK_MESSAGE(NetBackpressure::g_send_cap_refusals.load() > refusals0,
        "the push was refused by the hard cap (the arm exercises the refusal)");
    BOOST_CHECK_EQUAL(st.total_sent, 0u);
    BOOST_CHECK_MESSAGE(st.total_failed >= 1, "the refused task is counted as failed (total_failed " << st.total_failed << ")");
    BOOST_CHECK_MESSAGE(st.total_retried == 1,
        "the refused task was retried once (total_retried " << st.total_retried << ")");

    // Control: the same broadcast to a peer with room is sent.
    CNode* roomy = NethAddNode(connman, 2);
    BOOST_REQUIRE(roomy != nullptr);
    CAsyncBroadcaster bc2{&connman};
    bc2.SetMaxRetries(0);
    BOOST_REQUIRE(bc2.Start());
    BOOST_REQUIRE(bc2.QueueBroadcast(proc.CreateInvMessage(inv), std::vector<int>{2}));
    CAsyncBroadcaster::Stats st2 = bc2.GetStats();
    const auto deadline2 = Clock::now() + std::chrono::seconds(60);
    while (Clock::now() < deadline2 && st2.total_sent + st2.total_failed < 1) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        st2 = bc2.GetStats();
    }
    bc2.Stop();
    BOOST_CHECK_EQUAL(st2.total_sent, 1u);
    BOOST_CHECK_EQUAL(st2.total_failed, 0u);
    BOOST_CHECK(roomy->HasSendMsgs());
}

// ---------------------------------------------------------------------------
// The leaf lock, extended to every holder. cs_vSendMsg is a leaf only while every function that
// holds it takes nothing else and writes no log line. node.cpp has exactly eight function bodies that
// lock it (PushSendMsg, GetSendMsg, GetSendOffset, MarkBytesSent, GetSendMemUsage,
// TestBackdateSendProgress, SendProgressTime, HasSendMsgs); each must take exactly that one lock, and
// no body of any other kind may lock it. Behaviour cannot show a second lock or a log call inside a
// critical section, so this pins the source. The lock-token match is lock_guard, unique_lock,
// scoped_lock, LOCK( and WAIT_LOCK(; no using/typedef alias of a lock type may exist in node.cpp or
// node.h, because an alias would let a lock hide from the token match. A cross-check ties the
// file-wide count of lock sites (and of mentions of the mutex) to the count inside the recognised
// bodies, so a lock in a body the parser does not recognise cannot escape the per-body checks.
// ---------------------------------------------------------------------------
namespace {

// The text with // and /* */ comments blanked (newlines kept), so a word in a comment is not a use.
std::string BlankComments(const std::string& s)
{
    std::string out = s;
    for (size_t i = 0; i < out.size(); ++i) {
        if (out[i] == '/' && i + 1 < out.size() && out[i + 1] == '/') {
            while (i < out.size() && out[i] != '\n')
                out[i++] = ' ';
        } else if (out[i] == '/' && i + 1 < out.size() && out[i + 1] == '*') {
            const size_t end = out.find("*/", i + 2);
            const size_t stop = end == std::string::npos ? out.size() : end + 2;
            for (; i < stop; ++i)
                if (out[i] != '\n')
                    out[i] = ' ';
            --i;
        }
    }
    return out;
}

struct FnBody
{
    std::string head;  // the signature line
    std::string text;  // signature line through the closing brace
};

// Function definitions at column 0 whose signature line names CNode:: and ends with '{', through the
// first line that is exactly "}".
std::vector<FnBody> CNodeBodies(const std::string& src)
{
    std::vector<FnBody> out;
    std::istringstream in(src);
    std::string line;
    bool inside = false;
    FnBody cur;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.pop_back();
        if (!inside) {
            if (!line.empty() && !std::isspace(static_cast<unsigned char>(line[0])) &&
                line.find("CNode::") != std::string::npos && line.back() == '{') {
                inside = true;
                cur = FnBody{line, line + "\n"};
            }
        } else {
            cur.text += line + "\n";
            if (line == "}") {
                out.push_back(cur);
                inside = false;
            }
        }
    }
    return out;
}

size_t CountMatches(const std::string& s, const std::regex& re)
{
    return static_cast<size_t>(std::distance(std::sregex_iterator(s.begin(), s.end(), re), std::sregex_iterator()));
}

}  // namespace

BOOST_AUTO_TEST_CASE(every_function_that_locks_the_send_mutex_in_node_cpp_takes_no_other_lock_and_logs_nothing)
{
    auto slurp = [](const std::filesystem::path& p) {
        std::ifstream f(p, std::ios::binary);
        BOOST_REQUIRE_MESSAGE(f.good(), "cannot open " << p.string());
        std::ostringstream ss;
        ss << f.rdbuf();
        return ss.str();
    };
    const std::filesystem::path src = BpFindSrcDir();
    const std::string node_cpp = BlankComments(slurp(src / "net" / "node.cpp"));
    const std::string node_h = BlankComments(slurp(src / "net" / "node.h"));

    // The lock-token match, and the same match for an expression that names the send mutex.
    const std::regex token(R"(\b(lock_guard|unique_lock|scoped_lock)\b|\b(LOCK|WAIT_LOCK)\()");
    const std::regex send_lock(
        R"((\b(lock_guard|unique_lock|scoped_lock)\b|\b(LOCK|WAIT_LOCK)\()[^;]*cs_vSendMsg)");

    // Aliases of a lock type would hide a lock from the token match: there are none.
    const std::regex alias(
        R"((\busing\s+\w+\s*=[^;]*\b(lock_guard|unique_lock|scoped_lock)\b)|(\btypedef\b[^;]*\b(lock_guard|unique_lock|scoped_lock)\b))");
    BOOST_CHECK_MESSAGE(CountMatches(node_cpp, alias) == 0, "node.cpp aliases a lock type");
    BOOST_CHECK_MESSAGE(CountMatches(node_h, alias) == 0, "node.h aliases a lock type");

    // Exactly eight lock expressions on the send mutex in node.cpp, each inside a parsed CNode:: body.
    const size_t total = CountMatches(node_cpp, send_lock);
    BOOST_CHECK_MESSAGE(total == 8, "node.cpp has " << total << " lock expressions on cs_vSendMsg, expected 8");
    size_t holders = 0;
    size_t sites_in_bodies = 0;   // cs_vSendMsg lock expressions found inside the recognised bodies
    size_t names_in_bodies = 0;   // every mention of cs_vSendMsg found inside the recognised bodies
    const std::regex bare(R"(\bcs_vSendMsg\b)");
    std::vector<std::string> names;
    for (const FnBody& fn : CNodeBodies(node_cpp)) {
        if (fn.text.find("cs_vSendMsg") == std::string::npos)
            continue;
        ++holders;
        sites_in_bodies += CountMatches(fn.text, send_lock);
        names_in_bodies += CountMatches(fn.text, bare);
        names.push_back(fn.head);
        BOOST_CHECK_MESSAGE(CountMatches(fn.text, send_lock) == 1,
            fn.head << " does not take exactly one lock on cs_vSendMsg");
        BOOST_CHECK_MESSAGE(CountMatches(fn.text, token) == 1,
            fn.head << " takes a lock other than cs_vSendMsg, or more than one");
        for (const char* forbidden : {"LogPrintf", "LogPrint", "std::cout", "std::cerr", "fprintf", "printf(",
                 "cs_vNodes", "cs_vProcessMsg", "cs_main", "m_getdata_mutex", "GetSendMemUsage(", "GetSendMsg(",
                 "HasSendMsgs(", "SendProgressTime(", "WakeMessageHandler"}) {
            // A function may name itself in its own signature; look at the body after the signature line.
            const std::string body = fn.text.substr(fn.head.size());
            BOOST_CHECK_MESSAGE(body.find(forbidden) == std::string::npos,
                fn.head << " (cs_vSendMsg held) uses " << forbidden);
        }
    }
    BOOST_CHECK_MESSAGE(holders == 8, "node.cpp has " << holders << " function bodies that lock cs_vSendMsg, expected 8");
    // Cross-check. The body parser recognises only a single-line CNode:: signature at column 0, so a
    // lock in a body it does not recognise (another signature shape, an indented function, a lambda,
    // a nested scope) would escape every per-body check above. Every lock site in node.cpp must sit
    // inside a recognised body, and so must every other mention of the mutex (an alias or a
    // reference to it could hide a lock from the token match).
    BOOST_CHECK_MESSAGE(sites_in_bodies == total,
        "node.cpp has " << total << " lock expressions on cs_vSendMsg but only " << sites_in_bodies
        << " are inside a recognised function body");
    const size_t names_total = CountMatches(node_cpp, bare);
    BOOST_CHECK_MESSAGE(names_in_bodies == names_total,
        "node.cpp mentions cs_vSendMsg " << names_total << " times but only " << names_in_bodies
        << " are inside a recognised function body");
    const std::set<std::string> want{"PushSendMsg", "GetSendMsg", "GetSendOffset", "MarkBytesSent",
        "GetSendMemUsage", "TestBackdateSendProgress", "SendProgressTime", "HasSendMsgs"};
    std::set<std::string> have;
    for (const std::string& head : names)
        for (const std::string& w : want)
            if (head.find("CNode::" + w + "(") != std::string::npos)
                have.insert(w);
    BOOST_CHECK_MESSAGE(have == want, "the set of cs_vSendMsg holders in node.cpp changed (found " << have.size() << " of 8)");
}

BOOST_AUTO_TEST_SUITE_END()
