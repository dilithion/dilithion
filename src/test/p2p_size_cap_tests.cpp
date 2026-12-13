// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// NETH-1 (register P2P-5): the payload-size caps are enforced at HEADER PARSE,
// before the payload is accumulated. Invariant: at the first examination of a
// newly arrived header, at most 24 + one recv chunk is buffered (the chunk is
// 4096 bytes: ReceiveMsgBytes does one recv, one append, one ExtractMessages;
// pinned by r2c_receive_loop_appends_one_chunk_per_extract). Every arm
// drives the REAL wire path: a
// serialized 24-byte message header (+ payload bytes) is appended to a CNode's
// receive buffer exactly as ReceiveMessages() does, and the PRIVATE production
// CConnman::ExtractMessages() loop runs on it (friend seam in
// fdset_guard_tests.cpp). The tests never call the message processor with a
// literal command string.

#include <boost/test/unit_test.hpp>
#include <test/slot_clock_violation_fixture.h>
#include <consensus/params.h>
#include <digital_dna/dna_verification.h>
#include <net/blockencodings.h>
#include <net/connman.h>
#include <net/net.h>
#include <net/peers.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <net/node.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <util/time.h>
#include <util/bench.h>   // R2j: CBenchmark counts completed CBlockchainDB::ReadBlock calls

#include <net/async_broadcaster.h>
#include <core/node_context.h>
#include <net/block_fetcher.h>
#include <net/headers_manager.h>
#include <consensus/chain.h>
#include <core/chainparams.h>
#include <test/scoped_chain_params.h>
#include <net/orphan_manager.h>
#include <node/block_validation_queue.h>
#include <node/block_processing.h>
#include <node/blockchain_storage.h>
#include <dfmp/mik.h>
#include <digital_dna/sample_envelope.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <future>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <map>

extern CChainState g_chainstate;

// Defined in fdset_guard_tests.cpp (owner of CConnmanFdSetTestAccess).
void NethExtractMessages(CConnman& c, CNode* n);
CNode* NethAddNode(CConnman& c, int id);
void NethRemoveNode(CConnman& c, int id);   // R2l
bool NethReceiveMsgBytes(CConnman& c, CNode* n);
void NethExtractUnderVNodes(CConnman& c, CNode* n);
bool NethOpenLoopbackPair(CNode* n, int& client);
bool NethSendRaw(int fd, const uint8_t* data, size_t len);
void NethCloseSocket(int fd);

// Largest legitimate message: a block-carrying message at MAX_BLOCK_SIZE (see
// protocol.h). Spelled out here, independently of the production constants.
static_assert(NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH == Consensus::MAX_BLOCK_SIZE + 144 + 8 + 3 + 10000 * 3 + 5,
              "NETH-1: the cap is derived from consensus, one constant");
// Core's literal 4,000,000 would reject a legal max-size block.
static_assert(NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH > 4000000u,
              "NETH-1: Core-exact 4,000,000 is below MAX_BLOCK_SIZE");

namespace {

// Independent of the production constant on purpose: block header 144 + the
// widest cmpctblock framing (nonce 8 + 3-byte prefilled count + 10000 prefilled
// indexes of <= 3 bytes + 5-byte shortid count) + the vtx bytes, so a
// production cap that drifts from the serializer turns the arms red.
constexpr uint32_t CAP = static_cast<uint32_t>(Consensus::MAX_BLOCK_SIZE) + 144 + 8 + 3 + 10000 * 3 + 5;
// One ReceiveMsgBytes() recv() chunk (connman.cpp).
constexpr size_t RECV_CHUNK = 4096;

// The 24-byte wire header exactly as ExtractMessages() parses it:
// magic(4) command(12) payload_size(4) checksum(4).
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

struct Wire {
    CConnman connman;
    std::unique_ptr<CNode> node{new CNode(1, NetProtocol::CAddress(), false)};

    // Largest receive-buffer size observed after any Append, i.e. what
    // ExtractMessages() sees BEFORE it can clear() anything.
    size_t peak = 0;
    void Append(const std::vector<uint8_t>& bytes) {
        node->AppendRecvBytes(bytes.data(), bytes.size());
        peak = std::max(peak, BufferSize());
    }
    void Extract() { NethExtractMessages(connman, node.get()); }
    size_t BufferSize() { auto locked = node->GetLockedRecvBuffer(); return locked.second.size(); }
    size_t Queued() {
        size_t n = 0;
        CProcessedMsg m;
        while (node->PopProcessMsg(m)) ++n;
        return n;
    }
    // A complete, checksum-valid message through the real path.
    void SendComplete(const std::string& cmd, size_t payload_size) {
        std::vector<uint8_t> payload(payload_size, 0x5a);
        auto h = WireHeader(cmd, static_cast<uint32_t>(payload_size), CDataStream::CalculateChecksum(payload));
        Append(h);
        Append(payload);
        Extract();
    }
    // A message built by the PRODUCTION Create*Message serializer, pushed through
    // the real header-parse/buffering path exactly as it would arrive on the wire.
    void SendMessage(const CNetMessage& m) {
        Append(m.Serialize());
        Extract();
    }
    // Only the 24-byte header (plus an optional first recv() chunk of junk):
    // models the attack, where the payload is never sent.
    void SendHeaderOnly(const std::string& cmd, uint32_t claimed, size_t trailing = 0) {
        auto h = WireHeader(cmd, claimed, 0);
        h.resize(24 + trailing, 0x5a);
        Append(h);
        Extract();
    }
};

} // namespace

// Test-only access to the private locator parser (declared a friend in net.h).
struct NethParserTestAccess {
    static bool GetHeaders(CNetMessageProcessor& p, int peer, CDataStream& s) { return p.ProcessGetHeadersMessage(peer, s); }
};

BOOST_FIXTURE_TEST_SUITE(p2p_size_cap_tests, SlotClockViolationFixture)

// A-1.1 -- a payload of exactly the cap is buffered and dispatched; cap + 1
// disconnects at header parse with at most header + one receive chunk buffered.
BOOST_AUTO_TEST_CASE(a11_block_at_cap_dispatched)
{
    Wire w;
    w.SendComplete("block", CAP);
    BOOST_CHECK(!w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(w.Queued(), 1u);
    BOOST_CHECK_EQUAL(w.BufferSize(), 0u);
}

BOOST_AUTO_TEST_CASE(a11_block_cap_plus_one_refused_peak_buffer_is_header_plus_one_chunk)
{
    Wire w;
    // Header + the rest of the first recv() chunk (4072 + 24 = 4096 bytes, one
    // ReceiveMsgBytes() chunk) appended before ExtractMessages() runs.
    w.SendHeaderOnly("block", CAP + 1, RECV_CHUNK - 24);
    BOOST_CHECK(w.node->fDisconnect.load());
    // PEAK (observed before any clear()): header + one chunk; the payload is never accumulated.
    BOOST_CHECK_EQUAL(w.peak, RECV_CHUNK);
    BOOST_CHECK_LE(w.peak, 24u + RECV_CHUNK);
    BOOST_CHECK_EQUAL(w.BufferSize(), 0u);   // and cleared after the verdict
    BOOST_CHECK_EQUAL(w.Queued(), 0u);
}

// The verdict needs only the 24-byte header: with no payload byte at all the
// peer is already disconnected and the peak buffer is the header alone.
BOOST_AUTO_TEST_CASE(a11_block_cap_plus_one_refused_on_header_alone)
{
    Wire w;
    w.SendHeaderOnly("block", CAP + 1);
    BOOST_CHECK(w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(w.peak, 24u);
    BOOST_CHECK_EQUAL(w.BufferSize(), 0u);
}

BOOST_AUTO_TEST_CASE(a11_old_8mib_row_is_gone)
{
    for (const char* cmd : {"block", "cmpctblock", "blocktxn"}) {
        Wire w;
        w.SendHeaderOnly(cmd, 8u * 1024 * 1024);
        BOOST_CHECK_MESSAGE(w.node->fDisconnect.load(), cmd << " at 8 MiB must be refused at header parse");
        BOOST_CHECK_LE(w.peak, 24u);
    }
}

// A-1.2 -- the per-command table is consulted BEFORE buffering. The payload is
// never sent: a post-buffer check would just wait for it and never disconnect.
BOOST_AUTO_TEST_CASE(a12_headers_max_accepted)
{
    Wire w;
    w.SendComplete("headers", 2000 * 145 + 9);
    BOOST_CHECK(!w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(w.Queued(), 1u);
}

BOOST_AUTO_TEST_CASE(a12_headers_over_row_rejected_before_buffering)
{
    Wire w;
    w.SendHeaderOnly("headers", 2000 * 145 + 10);
    BOOST_CHECK(w.node->fDisconnect.load());
    BOOST_CHECK_LE(w.peak, 24u);
}

BOOST_AUTO_TEST_CASE(a12_ping_9_bytes_rejected_before_buffering)
{
    Wire w;
    w.SendHeaderOnly("ping", 9);
    BOOST_CHECK(w.node->fDisconnect.load());
    BOOST_CHECK_LE(w.peak, 24u);
    BOOST_CHECK_EQUAL(w.Queued(), 0u);
}

BOOST_AUTO_TEST_CASE(a12_ping_8_bytes_accepted)
{
    Wire w;
    w.SendComplete("ping", 8);
    BOOST_CHECK(!w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(w.Queued(), 1u);
}

BOOST_AUTO_TEST_CASE(a12_below_min_rejected_before_buffering)
{
    Wire w;
    w.SendHeaderOnly("headers", 0);   // row min is 1
    BOOST_CHECK(w.node->fDisconnect.load());
}

// A-1.3 -- unknown commands get the global cap, are buffered, then ignored.
BOOST_AUTO_TEST_CASE(a13_unknown_command_within_cap_buffered_peer_kept)
{
    Wire w;
    w.SendComplete("futuremsg", CAP);
    BOOST_CHECK(!w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(w.Queued(), 1u);
}

BOOST_AUTO_TEST_CASE(a13_unknown_command_over_cap_disconnected_at_header)
{
    Wire w;
    w.SendHeaderOnly("futuremsg", CAP + 1, RECV_CHUNK - 24);
    BOOST_CHECK(w.node->fDisconnect.load());
    BOOST_CHECK_LE(w.peak, 24u + RECV_CHUNK);
    BOOST_CHECK_EQUAL(w.BufferSize(), 0u);
}

// A-1.4 -- run-time companion of the production static_asserts (net.cpp rows,
// protocol.h cap): no known command's row admits more than the global cap, and
// the lookup honours exact row bounds.
BOOST_AUTO_TEST_CASE(a14_table_lookup_bounds)
{
    static const char* kCommands[] = {
        "ping", "pong", "verack", "version", "getaddr", "addr", "inv", "getdata", "block", "tx",
        "getheaders", "headers", "mempool", "reject", "sendheaders", "sendcmpct",
        "cmpctblock", "getblocktxn", "blocktxn", "dnalping", "dnalpong", "dnatsync", "dnabwtest",
        "dnabwres", "dnaireq", "dnaires", "dnavchall", "dnavresp", "dnavatts"};
    for (const char* cmd : kCommands) {
        BOOST_CHECK_MESSAGE(!NetProtocol::IsPayloadSizeAllowedForCommand(cmd, CAP + 1),
                            cmd << " row must not admit more than the global cap");
    }
    BOOST_CHECK(NetProtocol::IsPayloadSizeAllowedForCommand("block", CAP));
    BOOST_CHECK(!NetProtocol::IsPayloadSizeAllowedForCommand("block", CAP + 1));
    BOOST_CHECK(NetProtocol::IsPayloadSizeAllowedForCommand("zzunknown", CAP));
    BOOST_CHECK_EQUAL(NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH, CAP);
    BOOST_CHECK(NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH <= NetProtocol::MAX_MESSAGE_SIZE);
}

// ---------------------------------------------------------------------------
// NETH-1 fold R1 -- HONEST-ENVELOPE arms. Each builds the largest message an
// honest peer can send with the PRODUCTION serializer (CNetMessageProcessor::
// Create*Message / SerializeVersionPayload) and pushes it through the real
// ExtractMessages seam. The expected size is the serializer's own output, never
// a re-derived constant, so a row narrower than an honest message fails here.
// ---------------------------------------------------------------------------
namespace {

struct Proc {
    CPeerManager pm{""};
    CNetMessageProcessor proc{pm};
};

void ExpectAccepted(const CNetMessage& m, const char* what)
{
    Wire w;
    w.SendMessage(m);
    BOOST_CHECK_MESSAGE(!w.node->fDisconnect.load(), what << " (" << m.payload.size() << " bytes) must not disconnect");
    BOOST_CHECK_MESSAGE(w.Queued() == 1u, what << " must be queued for dispatch");
}

void ExpectRejected(const CNetMessage& m, const char* what)
{
    Wire w;
    w.SendMessage(m);
    BOOST_CHECK_MESSAGE(w.node->fDisconnect.load(), what << " (" << m.payload.size() << " bytes) must disconnect");
    BOOST_CHECK_EQUAL(w.Queued(), 0u);
}

std::vector<NetProtocol::CInv> MakeInv(size_t n)
{
    std::vector<NetProtocol::CInv> v;
    v.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        uint256 h;
        h.data[0] = static_cast<uint8_t>(i);
        h.data[1] = static_cast<uint8_t>(i >> 8);
        v.emplace_back(NetProtocol::MSG_BLOCK_INV, h);
    }
    return v;
}

CBlock MakeBlock(size_t vtx_bytes)
{
    CBlock b;
    b.nVersion = 4;   // VDF block: 144-byte header, the widest
    BOOST_REQUIRE(b.IsVDFBlock());
    b.vtx.assign(vtx_bytes, 0x5a);
    return b;
}

} // namespace

// The panel's BLOCKER: a max-size block needs a 5-byte vtx CompactSize.
BOOST_AUTO_TEST_CASE(r1_real_max_block_accepted)
{
    Proc p;
    CNetMessage m = p.proc.CreateBlockMessage(MakeBlock(Consensus::MAX_BLOCK_SIZE));
    // 144-byte VDF header + 5-byte CompactSize + vtx, from the serializer.
    BOOST_CHECK_EQUAL(m.payload.size(), 144u + 5u + Consensus::MAX_BLOCK_SIZE);
    ExpectAccepted(m, "max-size block");
}

BOOST_AUTO_TEST_CASE(r1_real_block_over_cap_rejected)
{
    Proc p;
    // One byte beyond the global cap: 144 header + 5 CompactSize + vtx.
    CNetMessage m = p.proc.CreateBlockMessage(MakeBlock(CAP + 1 - 149));
    BOOST_CHECK_EQUAL(m.payload.size(), CAP + 1u);
    ExpectRejected(m, "block at the cap + 1");
}

BOOST_AUTO_TEST_CASE(r1_real_max_headers)
{
    Proc p;
    std::vector<CBlockHeader> hs(NetProtocol::MAX_HEADERS_SIZE);
    for (auto& h : hs) h.nVersion = 4;
    ExpectAccepted(p.proc.CreateHeadersMessage(hs), "2000-header message");
    hs.emplace_back();
    hs.back().nVersion = 4;
    ExpectRejected(p.proc.CreateHeadersMessage(hs), "2001-header message");
}

BOOST_AUTO_TEST_CASE(r1_real_max_inv_and_getdata)
{
    Proc p;
    auto inv = MakeInv(NetProtocol::MAX_INV_SIZE);
    CNetMessage i = p.proc.CreateInvMessage(inv);
    CNetMessage g = p.proc.CreateGetDataMessage(inv);
    // 3-byte CompactSize (50000 > 252) + 50000 * 36: the panel's HIGH finding.
    BOOST_CHECK_EQUAL(i.payload.size(), 3u + 50000u * 36u);
    ExpectAccepted(i, "50000-item inv");
    ExpectAccepted(g, "50000-item getdata");
    inv.push_back(NetProtocol::CInv(NetProtocol::MSG_TX_INV, uint256()));
    ExpectRejected(p.proc.CreateInvMessage(inv), "50001-item inv");
    ExpectRejected(p.proc.CreateGetDataMessage(inv), "50001-item getdata");
}

BOOST_AUTO_TEST_CASE(r1_real_max_addr)
{
    Proc p;
    // The parser accepts count <= 50000 (ProcessAddrMessage); the row must admit
    // everything the parser would, so a full list is accepted.
    std::vector<NetProtocol::CAddress> addrs(NetProtocol::MAX_INV_SIZE);
    ExpectAccepted(p.proc.CreateAddrMessage(addrs), "50000-entry addr");
    addrs.emplace_back();
    ExpectRejected(p.proc.CreateAddrMessage(addrs), "50001-entry addr");
}

BOOST_AUTO_TEST_CASE(r1_real_max_version)
{
    NetProtocol::CVersionMessage v(0);
    v.user_agent.assign(256, 'a');   // the parser's own bound (ReadString default / explicit > 256 check)
    CNetMessage m("version", NetProtocol::SerializeVersionPayload(v));
    ExpectAccepted(m, "version with a 256-byte user agent");
    // One byte past the row (400) is refused at header parse.
    Wire w;
    w.SendHeaderOnly("version", 401);
    BOOST_CHECK(w.node->fDisconnect.load());
}

BOOST_AUTO_TEST_CASE(r1_real_max_tx)
{
    Proc p;
    // mempool.cpp admits tx_size <= 1,000,000 (GetSerializedSize); relay only
    // serves mempool txs (net.cpp getdata path), so that is the honest max.
    auto build = [](size_t spk) {
        CTransaction tx;
        tx.nVersion = 1;
        tx.vin.emplace_back(uint256(), 0u);
        tx.vout.emplace_back(1u, std::vector<uint8_t>(spk, 0x51));
        return tx;
    };
    size_t spk = 999000;
    CTransaction tx = build(spk);
    spk += 1000000 - tx.GetSerializedSize();
    tx = build(spk);
    BOOST_REQUIRE_EQUAL(tx.GetSerializedSize(), 1000000u);
    CNetMessage m = p.proc.CreateTxMessage(tx);
    BOOST_CHECK_EQUAL(m.payload.size(), tx.GetSerializedSize());   // wire == serialized size
    ExpectAccepted(m, "1,000,000-byte tx");
    // Row boundary is 1 MiB: a tx one byte over it is refused.
    spk += 1048576 + 1 - tx.GetSerializedSize();
    CTransaction big = build(spk);
    BOOST_REQUIRE_EQUAL(big.GetSerializedSize(), 1048577u);
    ExpectRejected(p.proc.CreateTxMessage(big), "1 MiB + 1 tx");
}

// ---------------------------------------------------------------------------
// NETH-1 fold R2 -- every remaining row re-derived from its production
// serializer. Row values below are spelled out independently of net.cpp.
// ---------------------------------------------------------------------------
namespace {

// A tx of exactly `target` serialized bytes: one input, outputs with scripts of
// at most 10000 bytes (the transaction deserializer's scriptPubKey bound),
// sized to split the remainder evenly.
CTransaction MakeTxOfSize(size_t target)
{
    CTransaction tx;
    tx.nVersion = 1;
    tx.vin.emplace_back(uint256(), 0u);
    const size_t base = tx.GetSerializedSize();   // zero outputs: count prefix is 1 byte
    const size_t out_max = 8 + 3 + 10000;
    size_t k = (target - base + out_max - 1) / out_max;
    const size_t prefix_extra = (k >= 253) ? 2 : 0;   // output count needs a 3-byte CompactSize
    const size_t rest = target - base - prefix_extra;
    k = (rest + out_max - 1) / out_max;
    for (size_t i = 0; i < k; ++i) {
        const size_t sz = rest / k + (i < rest % k ? 1 : 0);
        tx.vout.emplace_back(1u, std::vector<uint8_t>(sz - 11, 0x51));
    }
    BOOST_REQUIRE_EQUAL(tx.GetSerializedSize(), target);
    return tx;
}

// Header-only: the verdict at header parse with no payload sent. A size inside
// the row waits for payload (peer kept); outside it, disconnect.
void ExpectHeaderVerdict(const std::string& cmd, uint32_t claimed, bool disconnect)
{
    Wire w;
    w.SendHeaderOnly(cmd, claimed);
    BOOST_CHECK_MESSAGE(w.node->fDisconnect.load() == disconnect,
                        cmd << " claiming " << claimed << " bytes: expected "
                            << (disconnect ? "disconnect" : "kept"));
    BOOST_CHECK_LE(w.peak, 24u);
}

BlockTransactionsRequest MakeGbtRequest(size_t n, uint16_t first)
{
    BlockTransactionsRequest r;
    for (size_t i = 0; i < n; ++i) r.indexes.push_back(static_cast<uint16_t>(first + i));
    return r;
}

} // namespace

// 1. getblocktxn. Indexes are uint16_t absolute values written as CompactSize
// (CreateGetBlockTxnMessage), 1 byte below 253 and 3 bytes above; the sender is
// bounded by the uint16 domain (65536 indexes, count prefix 5 bytes).
BOOST_AUTO_TEST_CASE(r2_getblocktxn_max_honest_accepted_and_row_plus_one_refused)
{
    Proc p;
    constexpr uint32_t ROW = 32 + 9 + 65536u * 3u;   // 196,649
    // Largest honest request: every uint16 index.
    CNetMessage all = p.proc.CreateGetBlockTxnMessage(MakeGbtRequest(65536, 0));
    BOOST_CHECK_EQUAL(all.payload.size(), 32u + 5u + 253u * 1u + (65536u - 253u) * 3u);
    BOOST_CHECK_LE(all.payload.size(), ROW);
    ExpectAccepted(all, "65536-index getblocktxn");
    // Worst width: 50000 indexes all >= 253 (3 bytes each), the parser's own count bound.
    CNetMessage wide = p.proc.CreateGetBlockTxnMessage(MakeGbtRequest(50000, 15536));
    BOOST_CHECK_EQUAL(wide.payload.size(), 32u + 3u + 50000u * 3u);
    ExpectAccepted(wide, "50000 three-byte-index getblocktxn");
    // The row itself: ROW admitted at header parse, ROW + 1 refused.
    ExpectHeaderVerdict("getblocktxn", ROW, false);
    ExpectHeaderVerdict("getblocktxn", ROW + 1, true);
}

BOOST_AUTO_TEST_CASE(r2_getblocktxn_min_accepted)
{
    Proc p;
    CNetMessage none = p.proc.CreateGetBlockTxnMessage(BlockTransactionsRequest(uint256()));
    BOOST_CHECK_EQUAL(none.payload.size(), 33u);   // hash + 1-byte count
    ExpectAccepted(none, "zero-index getblocktxn");
    ExpectHeaderVerdict("getblocktxn", 32, true);
}

// 2. cmpctblock. Production path: CBlockHeaderAndShortTxIDs(block) prefills the
// coinbase only (blockencodings.cpp:227); here one coinbase fills the whole vtx
// budget (MAX_BLOCK_SIZE), the largest message that constructor can emit.
BOOST_AUTO_TEST_CASE(r2_cmpctblock_production_ctor_max_accepted)
{
    Proc p;
    CBlock b;
    b.nVersion = 4;
    CTransaction cb = MakeTxOfSize(Consensus::MAX_BLOCK_SIZE - 1);
    b.vtx.push_back(1);   // CompactSize(1 tx)
    const std::vector<uint8_t> raw = cb.Serialize();
    b.vtx.insert(b.vtx.end(), raw.begin(), raw.end());
    BOOST_REQUIRE_EQUAL(b.vtx.size(), static_cast<size_t>(Consensus::MAX_BLOCK_SIZE));
    CBlockHeaderAndShortTxIDs cmpct(b);
    BOOST_REQUIRE_EQUAL(cmpct.prefilledtxn.size(), 1u);
    CNetMessage m = p.proc.CreateCmpctBlockMessage(cmpct);
    // header 144 + nonce 8 + prefilled count 1 + index 1 + tx + shortid count 1
    BOOST_CHECK_EQUAL(m.payload.size(), 144u + 8u + 1u + 1u + (Consensus::MAX_BLOCK_SIZE - 1u) + 1u);
    ExpectAccepted(m, "max coinbase-prefilled cmpctblock");
}

// SYNTHETIC FRAMING STRESS TEST, not an honest message: no production path
// emits it (the production constructor prefills the coinbase only) and its
// indexes (300..10299) do not describe the 10000-tx block. It proves the global
// cap's cmpctblock framing budget covers the parser's widest accepted framing
// (10000 prefilled, every index >= 253 so each costs 3 bytes beyond the vtx
// budget); the pre-R2 framing (8 + 3 * 9) refuses it. The structurally valid
// near-max arm is r2c_cmpctblock_structurally_valid_near_max.
BOOST_AUTO_TEST_CASE(r2_cmpctblock_all_prefilled_framing_stress_synthetic)
{
    Proc p;
    CBlockHeaderAndShortTxIDs c;
    c.header.nVersion = 4;
    size_t tx_bytes = 0;
    for (uint32_t i = 0; i < 10000; ++i) {
        CTransaction tx;
        tx.nVersion = 1;
        tx.vin.emplace_back(uint256(), 0u);
        // 420 bytes (script 358) for the first 4301 txs, 419 (script 357) for the
        // rest: the txs sum to MAX_BLOCK_SIZE - 3 (vtx = CompactSize(10000) + txs).
        tx.vout.emplace_back(1u, std::vector<uint8_t>(i < 4301 ? 358 : 357, 0x51));
        tx_bytes += tx.GetSerializedSize();
        c.prefilledtxn.push_back(PrefilledTransaction(static_cast<uint16_t>(300 + i), tx));
    }
    BOOST_REQUIRE_EQUAL(tx_bytes, static_cast<size_t>(Consensus::MAX_BLOCK_SIZE) - 3u);
    CNetMessage m = p.proc.CreateCmpctBlockMessage(c);
    // header 144 + nonce 8 + count (3) + 10000 * 3-byte index + txs + shortid count (1)
    BOOST_CHECK_EQUAL(m.payload.size(), 144u + 8u + 3u + 10000u * 3u + tx_bytes + 1u);
    BOOST_CHECK_GT(m.payload.size(), Consensus::MAX_BLOCK_SIZE + 144u + 8u + 27u);   // beyond the pre-R2 cap
    BOOST_CHECK_LE(m.payload.size(), CAP);
    ExpectAccepted(m, "synthetic all-prefilled cmpctblock (framing stress)");
}

// Shortid-heavy: the parser's shortid bound (100000), 6 bytes each + 5-byte count.
BOOST_AUTO_TEST_CASE(r2_cmpctblock_max_shortids_accepted)
{
    Proc p;
    CBlockHeaderAndShortTxIDs c;
    c.header.nVersion = 4;
    c.shorttxids.assign(65536, 0x112233445566ULL);   // the uint16 index domain (NETH-1 R2b)
    CNetMessage m = p.proc.CreateCmpctBlockMessage(c);
    BOOST_CHECK_EQUAL(m.payload.size(), 144u + 8u + 1u + 5u + 65536u * 6u);
    ExpectAccepted(m, "65536-shortid cmpctblock");
}

BOOST_AUTO_TEST_CASE(r2_cmpctblock_min_and_cap_plus_one)
{
    Proc p;
    CBlockHeaderAndShortTxIDs c;
    c.header.nVersion = 1;   // non-VDF: 80-byte header, the smallest
    CNetMessage m = p.proc.CreateCmpctBlockMessage(c);
    BOOST_CHECK_EQUAL(m.payload.size(), 80u + 8u + 1u + 1u);
    ExpectAccepted(m, "smallest cmpctblock");
    ExpectHeaderVerdict("cmpctblock", 79, true);
    ExpectHeaderVerdict("cmpctblock", 80, false);
    ExpectHeaderVerdict("cmpctblock", CAP, false);
    ExpectHeaderVerdict("cmpctblock", CAP + 1, true);
}

// R2b -- BIP 152 index domain. The parsers go through ProcessMessage with the
// real serializers; the verdict is read from the handler and the peer's score.
namespace {

struct ParseProbe {
    Proc p;
    int peer_id = 0;
    int gbt_calls = 0;
    size_t gbt_count = 0;
    std::vector<uint16_t> gbt_idx;      // the indexes the handler received
    int gh_calls = 0;                   // getheaders handler
    size_t gh_locator = 0;
    int cmpct_calls = 0;
    bool cmpct_flag = false;            // index_domain_exceeded as handed to the handler
    size_t cmpct_prefilled = 0, cmpct_shortids = 0;
    int blocktxn_calls = 0;
    size_t blocktxn_count = 0;
    int block_calls = 0;
    CBlock last_block;                  // the block the block handler received (R2i)
    BlockTransactions last_blocktxn;    // the blocktxn the blocktxn handler received (R2j)
    ParseProbe() {
        p.proc.SetBlockHandler([this](int, const CBlock& b) { ++block_calls; last_block = b; });
        NetProtocol::CAddress addr;
        addr.SetIPv4(0xCB007109);   // 203.0.113.9, not a seed
        addr.port = 8444;
        auto peer = p.pm.AddPeer(addr);
        BOOST_REQUIRE(peer != nullptr);
        peer_id = peer->id;
        p.proc.SetGetBlockTxnHandler([this](int, const BlockTransactionsRequest& r) {
            ++gbt_calls; gbt_count = r.indexes.size(); gbt_idx = r.indexes;
        });
        p.proc.SetGetHeadersHandler([this](int, const NetProtocol::CGetHeadersMessage& g) {
            ++gh_calls; gh_locator = g.locator.size();
        });
        p.proc.SetCmpctBlockHandler([this](int, const CBlockHeaderAndShortTxIDs& c) {
            ++cmpct_calls;
            cmpct_flag = c.index_domain_exceeded;
            cmpct_prefilled = c.prefilledtxn.size();
            cmpct_shortids = c.shorttxids.size();
        });
        p.proc.SetBlockTxnHandler([this](int, const BlockTransactions& r) {
            ++blocktxn_calls; blocktxn_count = r.txn.size(); last_blocktxn = r;
        });
    }
    int Score() { return p.pm.GetMisbehaviorScore(peer_id); }
    bool Send(const CNetMessage& m) { return p.proc.ProcessMessage(peer_id, m); }
};

CNetMessage RawGbt(uint64_t count, const std::vector<uint64_t>& idx)
{
    CDataStream s;
    s.WriteUint256(uint256());
    s.WriteCompactSize(count);
    for (uint64_t i : idx) s.WriteCompactSize(i);
    return CNetMessage("getblocktxn", s.GetData());
}

CNetMessage CmpctWithShortIds(size_t shortids, size_t prefilled)
{
    Proc p;
    CBlockHeaderAndShortTxIDs c;
    c.header.nVersion = 1;
    c.shorttxids.assign(shortids, 0x112233445566ULL);
    for (size_t i = 0; i < prefilled; ++i) {
        CTransaction tx;
        tx.nVersion = 1;
        tx.vin.emplace_back(uint256(), 0u);
        tx.vout.emplace_back(1u, std::vector<uint8_t>(1, 0x51));
        c.prefilledtxn.push_back(PrefilledTransaction(static_cast<uint16_t>(i), tx));
    }
    return p.proc.CreateCmpctBlockMessage(c);
}

} // namespace

BOOST_AUTO_TEST_CASE(r2b_getblocktxn_50001_and_65536_accepted_without_penalty)
{
    for (size_t n : {50000u, 50001u, 65535u, 65536u}) {
        ParseProbe t;
        CNetMessage m = t.p.proc.CreateGetBlockTxnMessage(MakeGbtRequest(n, 0));
        BOOST_CHECK_MESSAGE(t.Send(m), n << " indexes must parse");
        BOOST_CHECK_EQUAL(t.gbt_calls, 1);
        BOOST_CHECK_EQUAL(t.gbt_count, n);
        BOOST_CHECK_EQUAL(t.Score(), 0);
    }
}

BOOST_AUTO_TEST_CASE(r2b_getblocktxn_65537_refused)
{
    ParseProbe t;
    BOOST_CHECK(!t.Send(RawGbt(65537, {})));
    BOOST_CHECK_EQUAL(t.gbt_calls, 0);
    BOOST_CHECK_GT(t.Score(), 0);
}

BOOST_AUTO_TEST_CASE(r2b_getblocktxn_index_0x10000_refused_not_truncated)
{
    {
        ParseProbe t;   // 0x10000 would truncate to 0 under a bare uint16_t cast
        BOOST_CHECK(!t.Send(RawGbt(1, {0x10000})));
        BOOST_CHECK_EQUAL(t.gbt_calls, 0);
        BOOST_CHECK_GT(t.Score(), 0);
    }
    {
        ParseProbe t;   // 0xFFFF is the last legal index
        BOOST_CHECK(t.Send(RawGbt(1, {0xFFFF})));
        BOOST_CHECK_EQUAL(t.gbt_calls, 1);
        BOOST_CHECK_EQUAL(t.Score(), 0);
    }
}

// The announcing peer's cmpctblock drives the sender: every missing index it
// requests lies inside the domain the cmpctblock parser admits.
BOOST_AUTO_TEST_CASE(r2b_roundtrip_sender_request_parses_with_no_penalty)
{
    ParseProbe t;
    BlockTransactionsRequest req = MakeGbtRequest(60000, 5000);   // > 50000, last index 64999
    BOOST_CHECK(t.Send(t.p.proc.CreateGetBlockTxnMessage(req)));
    BOOST_CHECK_EQUAL(t.gbt_calls, 1);
    BOOST_CHECK_EQUAL(t.gbt_count, 60000u);
    BOOST_CHECK_EQUAL(t.Score(), 0);
}

// R2c (DECLARED DIVERGENCE FROM CORE): a cmpctblock whose shortids + prefilled
// exceed the uint16 index domain is NOT misbehaviour. The parser returns true with
// score 0 and hands the handler a flagged, list-empty object; HandleCmpctBlock then
// takes the READ_STATUS_FAILED full-block path (vdf_connect_tests.cpp
// cmpctblock_pregate_r2c_index_domain_exceeded_requests_full_block).
BOOST_AUTO_TEST_CASE(r2b_cmpctblock_total_65536_accepted_65537_falls_back_without_penalty)
{
    struct Case { size_t sid, pre; bool over; };
    for (Case c : {Case{65536, 0, false}, Case{65535, 1, false}, Case{65537, 0, true}, Case{65536, 1, true}}) {
        ParseProbe t;
        CNetMessage m = CmpctWithShortIds(c.sid, c.pre);
        BOOST_CHECK(t.Send(m));
        BOOST_CHECK_EQUAL(t.cmpct_calls, 1);
        BOOST_CHECK_EQUAL(t.cmpct_flag, c.over);
        BOOST_CHECK_EQUAL(t.Score(), 0);
        if (c.over) {
            BOOST_CHECK_EQUAL(t.cmpct_prefilled, 0u);   // handed over empty: only the header matters
            BOOST_CHECK_EQUAL(t.cmpct_shortids, 0u);
        } else {
            BOOST_CHECK_EQUAL(t.cmpct_prefilled, c.pre);
            BOOST_CHECK_EQUAL(t.cmpct_shortids, c.sid);
        }
        BOOST_CHECK(t.p.pm.GetPeer(t.peer_id) != nullptr);   // peer kept
    }
}

// The count sanity limits are unchanged: more than 100000 shortids is still malformed.
BOOST_AUTO_TEST_CASE(r2c_cmpctblock_100001_shortids_still_scored)
{
    ParseProbe t;
    BOOST_CHECK(!t.Send(CmpctWithShortIds(100001, 0)));
    BOOST_CHECK_EQUAL(t.cmpct_calls, 0);
    BOOST_CHECK_GT(t.Score(), 0);
}

BOOST_AUTO_TEST_CASE(r2b_cmpctblock_prefilled_index_0x10000_refused)
{
    ParseProbe t;
    CNetMessage ok = CmpctWithShortIds(0, 1);   // non-VDF: header 80 + nonce 8, count at 88, index at 89
    std::vector<uint8_t> pl = ok.payload;
    BOOST_REQUIRE_EQUAL(pl[88], 1);
    BOOST_REQUIRE_EQUAL(pl[89], 0);
    pl.erase(pl.begin() + 89);
    const uint8_t wide[] = {0xFE, 0x00, 0x00, 0x01, 0x00};   // CompactSize(65536)
    pl.insert(pl.begin() + 89, wide, wide + 5);
    BOOST_CHECK(!t.Send(CNetMessage("cmpctblock", pl)));
    BOOST_CHECK_EQUAL(t.cmpct_calls, 0);
    BOOST_CHECK_EQUAL(t.Score(), 10);   // malformed (PARSE_FAILURE), not truncated (20)
}

// 3. blocktxn: hash 32 + CompactSize(count) + txs (a subset of the block's vtx).
BOOST_AUTO_TEST_CASE(r2_blocktxn_max_accepted_and_cap_plus_one_refused)
{
    Proc p;
    // One tx filling the vtx budget.
    BlockTransactions one{uint256()};
    one.txn.push_back(MakeTxOfSize(Consensus::MAX_BLOCK_SIZE - 1));
    CNetMessage m1 = p.proc.CreateBlockTxnMessage(one);
    BOOST_CHECK_EQUAL(m1.payload.size(), 32u + 1u + (Consensus::MAX_BLOCK_SIZE - 1u));
    ExpectAccepted(m1, "one-tx blocktxn at the vtx budget");
    // The most txs a block can hold: 60-byte txs, count needs a 5-byte CompactSize.
    BlockTransactions many{uint256()};
    CTransaction min_tx;
    min_tx.nVersion = 1;
    min_tx.vin.emplace_back(uint256(), 0u);
    min_tx.vout.emplace_back(1u, std::vector<uint8_t>());
    BOOST_REQUIRE_EQUAL(min_tx.GetSerializedSize(), 60u);
    many.txn.assign(69904, min_tx);   // 69904 * 60 + 5 <= MAX_BLOCK_SIZE
    CNetMessage m2 = p.proc.CreateBlockTxnMessage(many);
    BOOST_CHECK_EQUAL(m2.payload.size(), 32u + 5u + 69904u * 60u);
    ExpectAccepted(m2, "69904-tx blocktxn");
    // Smallest, and the cap boundary.
    CNetMessage none = p.proc.CreateBlockTxnMessage(BlockTransactions(uint256()));
    BOOST_CHECK_EQUAL(none.payload.size(), 33u);
    ExpectAccepted(none, "zero-tx blocktxn");
    ExpectHeaderVerdict("blocktxn", 32, true);
    ExpectHeaderVerdict("blocktxn", CAP, false);
    ExpectHeaderVerdict("blocktxn", CAP + 1, true);
}

namespace {

// The locator the production path sends at the height where the exponential walk reaches
// the builder cap: GetLocatorImpl (the builder) plus the hashStart prepend RequestHeaders
// applies (PrependLocatorStart).
std::vector<uint256> ProductionMaxLocator()
{
    dilithion_test::ScopedChainParams params(Dilithion::ChainParams::Regtest());
    CHeadersManager mgr;
    const int kStart = 10000000;   // the pattern has 33 entries here; the builder stops at its cap
    std::map<int, uint256> resolved;
    for (int h : hdrtest::LocatorHeightPatternForTest(kStart)) {
        uint256 fake;
        fake.data[0] = static_cast<uint8_t>(h & 0xff);
        fake.data[1] = static_cast<uint8_t>((h >> 8) & 0xff);
        fake.data[2] = static_cast<uint8_t>((h >> 16) & 0xff);
        fake.data[31] = 0x7f;
        resolved[h] = fake;
    }
    std::vector<uint256> loc = mgr.GetLocatorImplForTest(uint256(), kStart, resolved, kStart);
    BOOST_REQUIRE_EQUAL(loc.size(), NetProtocol::LOCATOR_BUILDER_MAX_HASHES);   // the walk hit the cap
    uint256 start;
    start.data[0] = 0xEE;   // differs from locator[0]: the prepend fires
    BOOST_REQUIRE(CHeadersManager::PrependLocatorStart(loc, start));
    return loc;
}

} // namespace

// 4. getheaders. (getblocks has no serializer, parser or handler and no size row: it is
// an unknown command, limited by the global cap only and ignored at dispatch. NETH-1 R2f.)
BOOST_AUTO_TEST_CASE(r2_getheaders_max_locator_accepted_and_row_plus_one_refused)
{
    Proc p;
    constexpr uint32_t ROW = 32 + 9 + NetProtocol::MAX_LOCATOR_HASHES * 32;   // 1,097
    // NETH-1 R2e (F-2): the maximal locator is what the production path builds (the
    // exponential walk at its cap plus RequestHeaders' prepended hashStart), not a
    // hand-assembled vector, so this arm tracks the builder.
    NetProtocol::CGetHeadersMessage g;
    g.locator = ProductionMaxLocator();
    BOOST_REQUIRE_EQUAL(g.locator.size(), NetProtocol::MAX_LOCATOR_HASHES);
    CNetMessage full = p.proc.CreateGetHeadersMessage(g);
    BOOST_CHECK_EQUAL(full.payload.size(), 1u + NetProtocol::MAX_LOCATOR_HASHES * 32u + 32u);
    ExpectAccepted(full, "builder-max getheaders");
    CNetMessage none = p.proc.CreateGetHeadersMessage(NetProtocol::CGetHeadersMessage());
    BOOST_CHECK_EQUAL(none.payload.size(), 33u);
    ExpectAccepted(none, "empty-locator getheaders");
    for (const char* cmd : {"getheaders"}) {
        ExpectHeaderVerdict(cmd, 32, true);
        ExpectHeaderVerdict(cmd, 33, false);   // empty locator + stop hash: the smallest honest message
        ExpectHeaderVerdict(cmd, ROW, false);
        ExpectHeaderVerdict(cmd, ROW + 1, true);
    }
    // getblocks has no row: only the global cap applies.
    BOOST_CHECK(NetProtocol::IsPayloadSizeAllowedForCommand("getblocks", 0));
    BOOST_CHECK(NetProtocol::IsPayloadSizeAllowedForCommand("getblocks", CAP));
    BOOST_CHECK(NetProtocol::IsPayloadSizeAllowedForCommand("getblocks", ROW + 1));
}

// 5. reject: command <= 12 bytes, reason <= 200 (SerializeRejectPayload, the
// serializer SendRejectMessage uses).
BOOST_AUTO_TEST_CASE(r2_reject_max_honest_accepted_and_row_plus_one_refused)
{
    auto big = NetProtocol::SerializeRejectPayload(std::string(40, 'c'), 0x10, std::string(500, 'r'));
    BOOST_CHECK_EQUAL(big.size(), 1u + 12u + 1u + 1u + 200u);   // over-long inputs are truncated
    ExpectAccepted(CNetMessage("reject", big), "maximal reject");
    auto small = NetProtocol::SerializeRejectPayload("", 0x10, "");
    BOOST_CHECK_EQUAL(small.size(), 3u);
    ExpectAccepted(CNetMessage("reject", small), "empty reject");
    ExpectHeaderVerdict("reject", 1024, false);
    ExpectHeaderVerdict("reject", 1025, true);
}

// 6. dnavchall / dnavresp / dnavatts: the opaque payload is the DNA verifier's
// serializer output, handed to CreateDNAVerify*Message unchanged.
BOOST_AUTO_TEST_CASE(r2_dnavchall_exact_size_and_row_plus_one_refused)
{
    Proc p;
    digital_dna::verification::VerificationChallenge c{};
    auto data = c.serialize();
    BOOST_CHECK_EQUAL(data.size(), digital_dna::verification::VerificationChallenge::WIRE_SIZE);
    BOOST_CHECK_EQUAL(data.size(), 92u);
    ExpectAccepted(p.proc.CreateDNAVerifyChallengeMessage(data), "dnavchall");
    ExpectHeaderVerdict("dnavchall", 91, true);
    ExpectHeaderVerdict("dnavchall", 8192, false);
    ExpectHeaderVerdict("dnavchall", 8193, true);
}

BOOST_AUTO_TEST_CASE(r2_dnavresp_honest_size_and_row_plus_one_refused)
{
    Proc p;
    digital_dna::verification::VerificationResponse r{};
    r.vdf_proof.assign(200, 0x5a);   // vdf::verify requires 2 * CHIAVDF_FORM_SIZE (vdf.cpp:165)
    auto data = r.serialize();
    BOOST_CHECK_EQUAL(data.size(), 70u + 200u);
    ExpectAccepted(p.proc.CreateDNAVerifyResponseMessage(data), "dnavresp");
    digital_dna::verification::VerificationResponse floor_r{};
    auto fdata = floor_r.serialize();
    BOOST_CHECK_EQUAL(fdata.size(), 70u);   // the parser floor
    ExpectAccepted(p.proc.CreateDNAVerifyResponseMessage(fdata), "dnavresp at the parser floor");
    ExpectHeaderVerdict("dnavresp", 69, true);
    ExpectHeaderVerdict("dnavresp", 8192, false);
    ExpectHeaderVerdict("dnavresp", 8193, true);
}

BOOST_AUTO_TEST_CASE(r2_dnavatts_honest_size_and_row_plus_one_refused)
{
    Proc p;
    digital_dna::verification::DNAAttestation a{};
    a.signature.assign(3309, 0x5a);        // verify_signature() requires exactly these sizes
    a.verifier_pubkey.assign(1952, 0x5a);
    auto data = a.serialize();
    BOOST_CHECK_EQUAL(data.size(), 112u + 2u + 3309u + 2u + 1952u);
    ExpectAccepted(p.proc.CreateDNAVerifyAttestMessage(data), "dnavatts");
    digital_dna::verification::DNAAttestation unsigned_a{};
    BOOST_CHECK_EQUAL(unsigned_a.serialize().size(), 116u);   // body + two empty length prefixes
    ExpectAccepted(p.proc.CreateDNAVerifyAttestMessage(unsigned_a.serialize()), "unsigned dnavatts");
    ExpectHeaderVerdict("dnavatts", 111, true);
    ExpectHeaderVerdict("dnavatts", 112, false);
    ExpectHeaderVerdict("dnavatts", 8192, false);
    ExpectHeaderVerdict("dnavatts", 8193, true);
}

// 7. Remaining fixed-size rows: the production serializer's output is accepted;
// one byte more is refused, and for the exact-size rows one byte fewer too.
BOOST_AUTO_TEST_CASE(r2_fixed_size_rows_match_their_serializers)
{
    Proc p;
    struct Case { CNetMessage m; const char* what; bool exact; };
    const Case cases[] = {
        {p.proc.CreatePingMessage(1), "ping", true},
        {p.proc.CreatePongMessage(1), "pong", true},
        {p.proc.CreateVerackMessage(), "verack", true},
        {p.proc.CreateGetAddrMessage(), "getaddr", true},
        {p.proc.CreateSendHeadersMessage(), "sendheaders", true},
        {p.proc.CreateSendCmpctMessage(true, 1), "sendcmpct", true},
        {p.proc.CreateDNALatencyPingMessage(1), "dnalping", true},
        {p.proc.CreateDNALatencyPongMessage(1), "dnalpong", true},
        {p.proc.CreateDNATimeSyncMessage(1, 2, 3, true), "dnatsync", true},
        {p.proc.CreateDNABWResultMessage(1, 1.0, 2.0), "dnabwres", true},
        {p.proc.CreateDNAIdentReqMessage(std::array<uint8_t, 20>{}), "dnaireq", true},
        {p.proc.CreateDNABWTestMessage(1, 1024 * 1024), "dnabwtest (mainnet 1 MiB)", false},
    };
    for (const auto& c : cases) {
        ExpectAccepted(c.m, c.what);
        const std::string cmd = c.m.header.GetCommand();
        const uint32_t n = static_cast<uint32_t>(c.m.payload.size());
        ExpectHeaderVerdict(cmd, n + 1, true);
        if (c.exact && n > 0) ExpectHeaderVerdict(cmd, n - 1, true);
    }
}

// Unknown command, end to end: queued by ExtractMessages (global cap only), then
// ProcessMessage returns true (ignored), scores nothing, and the peer is kept.
BOOST_AUTO_TEST_CASE(r2_unknown_command_ignored_at_dispatch_and_peer_kept)
{
    Proc p;
    BOOST_REQUIRE(p.pm.AddPeerWithId(7));
    Wire w;
    w.SendComplete("futuremsg", 100000);
    BOOST_CHECK(!w.node->fDisconnect.load());
    CProcessedMsg queued;
    BOOST_REQUIRE(w.node->PopProcessMsg(queued));
    BOOST_CHECK_EQUAL(queued.command, "futuremsg");
    BOOST_CHECK(p.proc.ProcessMessage(7, CNetMessage(queued.command, queued.data)));   // ignored, not an error
    BOOST_CHECK_EQUAL(p.pm.GetMisbehaviorScore(7), 0);                                 // not scored
    BOOST_CHECK(p.pm.GetPeer(7) != nullptr);                                           // peer still registered
    BOOST_CHECK(!w.node->fDisconnect.load());                                          // connection kept
}

// ---------------------------------------------------------------------------
// NETH-1 fold R2c
// ---------------------------------------------------------------------------
namespace {

std::filesystem::path FindSrcDir()
{
    if (const char* env = std::getenv("DILITHION_SRC_ROOT")) return std::filesystem::path(env);
    std::filesystem::path dir = std::filesystem::current_path();
    for (int i = 0; i < 6; i++) {
        if (std::filesystem::exists(dir / "src" / "net" / "connman.cpp")) return dir / "src";
        if (!dir.has_parent_path() || dir.parent_path() == dir) break;
        dir = dir.parent_path();
    }
    throw std::runtime_error("could not locate repo src/ (run from the repo root or set DILITHION_SRC_ROOT)");
}

std::string ReadFile(const std::filesystem::path& p)
{
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + p.string());
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

size_t CountOf(const std::string& hay, const std::string& needle)
{
    size_t n = 0, pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) { ++n; pos += needle.size(); }
    return n;
}

CTransaction MinTx()
{
    CTransaction t;
    t.nVersion = 1;
    t.vin.emplace_back(uint256(), 0u);
    t.vout.emplace_back(1u, std::vector<uint8_t>());
    BOOST_REQUIRE_EQUAL(t.GetSerializedSize(), 60u);
    return t;
}

void AppendCompactSize(std::vector<uint8_t>& v, uint64_t n)
{
    if (n < 253) { v.push_back(static_cast<uint8_t>(n)); }
    else if (n <= 0xFFFF) { v.push_back(253); v.push_back(n & 0xFF); v.push_back((n >> 8) & 0xFF); }
    else { v.push_back(254); for (int i = 0; i < 4; ++i) v.push_back((n >> (8 * i)) & 0xFF); }
}

// A VDF block whose vtx holds exactly `n` minimum-size (60-byte) transactions.
// 69,904 of them fit in MAX_BLOCK_SIZE, which is more than the uint16 domain.
CBlock BlockOfMinTxs(size_t n)
{
    CBlock b;
    b.nVersion = 4;
    const std::vector<uint8_t> raw = MinTx().Serialize();
    AppendCompactSize(b.vtx, n);
    b.vtx.reserve(b.vtx.size() + n * raw.size());
    for (size_t i = 0; i < n; ++i) b.vtx.insert(b.vtx.end(), raw.begin(), raw.end());
    BOOST_REQUIRE_LE(b.vtx.size(), static_cast<size_t>(Consensus::MAX_BLOCK_SIZE));
    return b;
}

// NETH-1 R2j: a block whose transactions are all DIFFERENT (each 60 bytes, like MinTx, but with its
// own prevout hash, prevout index and output value) and whose header carries non-zero values in
// every field, including the VDF extension fields. A wrong-index selection cannot hide behind
// identical transactions, and a dropped header or VDF field cannot hide behind zeros.
CBlock BlockOfDistinctTxs(size_t n)
{
    CBlock b;
    b.nVersion = 4;
    std::memset(b.hashPrevBlock.data, 0xa1, 32);
    std::memset(b.hashMerkleRoot.data, 0xb2, 32);
    b.nTime = 1700000123u;
    b.nBits = 0x1d00ffffu;
    b.nNonce = 0xdeadbeefu;
    std::memset(b.vdfOutput.data, 0xc3, 32);
    std::memset(b.vdfProofHash.data, 0xd4, 32);
    AppendCompactSize(b.vtx, n);
    for (size_t i = 0; i < n; ++i) {
        CTransaction t;
        t.nVersion = 1;
        uint256 ph;
        ph.data[0] = static_cast<uint8_t>(i);
        ph.data[1] = static_cast<uint8_t>(i >> 8);
        ph.data[2] = static_cast<uint8_t>(i >> 16);
        t.vin.emplace_back(ph, static_cast<uint32_t>(i));
        t.vout.emplace_back(static_cast<uint64_t>(i) + 1u, std::vector<uint8_t>());
        const std::vector<uint8_t> raw = t.Serialize();
        BOOST_REQUIRE_EQUAL(raw.size(), 60u);
        b.vtx.insert(b.vtx.end(), raw.begin(), raw.end());
    }
    BOOST_REQUIRE_LE(b.vtx.size(), static_cast<size_t>(Consensus::MAX_BLOCK_SIZE));
    return b;
}

} // namespace

// 3. Buffering invariant, source-pinned: the receive loop appends AT MOST ONE recv
// chunk (4096 bytes) before each ExtractMessages, and ExtractMessages has no other
// caller. With the header examined as soon as 24 bytes are present, this is what
// makes "at the first examination of a newly arrived header, at most 24 + one recv
// chunk is buffered" true of the real node (the Wire seam appends chunks by hand
// and cannot show it).
BOOST_AUTO_TEST_CASE(r2c_receive_loop_appends_one_chunk_per_extract)
{
    const std::string src = ReadFile(FindSrcDir() / "net" / "connman.cpp");
    const size_t b = src.find("bool CConnman::ReceiveMsgBytes(CNode* pnode) {");
    BOOST_REQUIRE(b != std::string::npos);
    const size_t e = src.find("bool CConnman::SendMessages(CNode* pnode)", b);
    BOOST_REQUIRE(e != std::string::npos);
    const std::string body = src.substr(b, e - b);
    BOOST_CHECK_EQUAL(CountOf(body, "uint8_t buf[4096];"), 1u);          // the chunk
    BOOST_CHECK_EQUAL(CountOf(body, "recv(sock"), 2u);                     // _WIN32 + POSIX arms, one call each
    BOOST_CHECK_EQUAL(CountOf(body, "sizeof(buf)"), 2u);                   // both bounded by the chunk
    BOOST_CHECK_EQUAL(CountOf(body, "AppendRecvBytes(buf, nBytes)"), 1u);  // one append per call
    BOOST_CHECK_EQUAL(CountOf(body, "ExtractMessages(pnode);"), 1u);       // then exactly one extract
    const size_t app = body.find("AppendRecvBytes(buf, nBytes)");
    const size_t ext = body.find("ExtractMessages(pnode);");
    BOOST_CHECK(app != std::string::npos && ext != std::string::npos && app < ext);
    // No other appender or extractor in connman.cpp, and a single caller of ReceiveMsgBytes.
    BOOST_CHECK_EQUAL(CountOf(src, "AppendRecvBytes("), 1u);
    BOOST_CHECK_EQUAL(CountOf(src, "ExtractMessages(pnode)"), 1u);
    BOOST_CHECK_EQUAL(CountOf(src, "ReceiveMsgBytes(node.get())"), 1u);
}

// 2. Header-parse scoring arm: a REAL peer manager attached to the CConnman the
// Wire seam drives. A per-command table violation at header parse scores exactly
// one Misbehaving(20) (INVALID_MESSAGE_SIZE) and disconnects; nothing reaches
// ProcessMessage afterwards, so no second score is added. The global-cap branch
// scores NOTHING (it only disconnects): pinned as it is.
BOOST_AUTO_TEST_CASE(r2c_header_parse_scoring_table_violation_scores_exactly_once)
{
    Proc p;
    Wire w;
    w.connman.SetTestPeerManager(p.pm);
    BOOST_REQUIRE(p.pm.AddPeerWithId(1));   // Wire's node has id 1
    BOOST_CHECK_EQUAL(p.pm.GetMisbehaviorScore(1), 0);
    w.SendHeaderOnly("ping", 9);            // ping row is {8, 8}
    BOOST_CHECK(w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(p.pm.GetMisbehaviorScore(1), 20);   // exactly one Misbehaving(20)
    BOOST_CHECK_EQUAL(w.Queued(), 0u);                    // nothing dispatched: no ProcessMessage, no second score
    BOOST_CHECK_EQUAL(w.BufferSize(), 0u);
    w.Extract();                                          // re-running over the cleared buffer adds nothing
    BOOST_CHECK_EQUAL(p.pm.GetMisbehaviorScore(1), 20);
}

BOOST_AUTO_TEST_CASE(r2c_header_parse_scoring_each_table_violation_is_one_score)
{
    for (auto cs : {std::make_pair("ping", 7u), std::make_pair("verack", 1u), std::make_pair("block", 79u),
                    std::make_pair("getheaders", 32u)}) {
        Proc p;
        Wire w;
        w.connman.SetTestPeerManager(p.pm);
        BOOST_REQUIRE(p.pm.AddPeerWithId(1));
        w.SendHeaderOnly(cs.first, cs.second);
        BOOST_CHECK_MESSAGE(w.node->fDisconnect.load(), cs.first);
        BOOST_CHECK_MESSAGE(p.pm.GetMisbehaviorScore(1) == 20, cs.first << " scored " << p.pm.GetMisbehaviorScore(1));
    }
}

BOOST_AUTO_TEST_CASE(r2c_header_parse_scoring_global_cap_branch_scores_zero)
{
    for (const char* cmd : {"block", "futuremsg"}) {
        Proc p;
        Wire w;
        w.connman.SetTestPeerManager(p.pm);
        BOOST_REQUIRE(p.pm.AddPeerWithId(1));
        w.SendHeaderOnly(cmd, CAP + 1);
        BOOST_CHECK_MESSAGE(w.node->fDisconnect.load(), cmd);
        BOOST_CHECK_MESSAGE(p.pm.GetMisbehaviorScore(1) == 0, cmd << " global-cap branch scored " << p.pm.GetMisbehaviorScore(1));
        BOOST_CHECK_EQUAL(w.Queued(), 0u);
    }
}

// A well-formed message through the same attached-peer-manager seam is not scored.
BOOST_AUTO_TEST_CASE(r2c_header_parse_scoring_honest_message_not_scored)
{
    Proc p;
    Wire w;
    w.connman.SetTestPeerManager(p.pm);
    BOOST_REQUIRE(p.pm.AddPeerWithId(1));
    w.SendMessage(p.proc.CreatePingMessage(7));
    BOOST_CHECK(!w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(w.Queued(), 1u);
    BOOST_CHECK_EQUAL(p.pm.GetMisbehaviorScore(1), 0);
}

// 4. Row-arm gaps. Smallest honest messages come from the production serializers.
BOOST_AUTO_TEST_CASE(r2c_row_mempool_empty_only)
{
    ExpectAccepted(CNetMessage("mempool", std::vector<uint8_t>()), "empty mempool");
    ExpectHeaderVerdict("mempool", 0, false);
    ExpectHeaderVerdict("mempool", 1, true);
}

BOOST_AUTO_TEST_CASE(r2c_row_dnaires_smallest_largest_and_row_plus_one)
{
    Proc p;
    const std::array<uint8_t, 20> mik{};
    // Smallest honest: not found = mik(20) + found(1).
    CNetMessage small = p.proc.CreateDNAIdentResMessage(mik, false, {});
    BOOST_CHECK_EQUAL(small.payload.size(), 21u);
    ExpectAccepted(small, "dnaires not-found");
    ExpectHeaderVerdict("dnaires", 20, true);
    ExpectHeaderVerdict("dnaires", 21, false);
    // Largest honest: 4096 data bytes + a signed SMP1 trailer (magic 4 + ts 8 + nonce 8 + sig_len 2 + 3309).
    digital_dna::SampleEnvelope env;
    env.timestamp_sec = 1;
    env.nonce = 2;
    BOOST_REQUIRE_EQUAL(DFMP::MIK_SIGNATURE_SIZE, 3309u);
    env.signature.assign(DFMP::MIK_SIGNATURE_SIZE, 0x5a);
    CNetMessage big = p.proc.CreateDNAIdentResMessage(mik, true, std::vector<uint8_t>(5000, 0x11), &env,
                                                      NetProtocol::DNA_SMP1_MIN_PROTOCOL_VERSION);
    BOOST_CHECK_EQUAL(big.payload.size(), 20u + 1u + 2u + 4096u + 4u + 8u + 8u + 2u + 3309u);   // 7450
    ExpectAccepted(big, "largest honest dnaires");
    // The row itself: 8192 admitted, 8193 (+1) refused at header parse.
    ExpectHeaderVerdict("dnaires", 8192, false);
    ExpectHeaderVerdict("dnaires", 8193, true);
}

BOOST_AUTO_TEST_CASE(r2c_row_version_smallest_honest)
{
    NetProtocol::CVersionMessage v(0);
    v.user_agent.clear();
    std::vector<uint8_t> payload = NetProtocol::SerializeVersionPayload(v);
    // The smallest message SerializeVersionPayload emits (118 bytes) sits above the row
    // minimum 85 (the parser's floor), so the row never refuses an honest version.
    BOOST_CHECK_EQUAL(payload.size(), 118u);
    BOOST_CHECK_GE(payload.size(), 85u);
    ExpectAccepted(CNetMessage("version", payload), "smallest honest version");
    ExpectHeaderVerdict("version", 84, true);
    ExpectHeaderVerdict("version", 85, false);
}

BOOST_AUTO_TEST_CASE(r2c_row_dnabwtest_min)
{
    Proc p;
    CNetMessage m = p.proc.CreateDNABWTestMessage(1, 0);
    BOOST_CHECK_EQUAL(m.payload.size(), 20u);
    ExpectAccepted(m, "zero-payload dnabwtest");
    ExpectHeaderVerdict("dnabwtest", 19, true);
}

BOOST_AUTO_TEST_CASE(r2c_row_smallest_honest_tx_block_addr_inv_getdata_headers)
{
    Proc p;
    // tx: a one-input, one-empty-output transaction is 60 bytes.
    CNetMessage tx = p.proc.CreateTxMessage(MinTx());
    BOOST_CHECK_EQUAL(tx.payload.size(), 60u);
    ExpectAccepted(tx, "60-byte tx");
    ExpectHeaderVerdict("tx", 59, true);
    // block: non-VDF 80-byte header + CompactSize + a one-transaction vtx.
    CBlock b;
    b.nVersion = 1;
    b.vtx.push_back(1);
    const std::vector<uint8_t> raw = MinTx().Serialize();
    b.vtx.insert(b.vtx.end(), raw.begin(), raw.end());
    CNetMessage blk = p.proc.CreateBlockMessage(b);
    BOOST_CHECK_EQUAL(blk.payload.size(), 80u + 1u + 61u);
    ExpectAccepted(blk, "smallest honest block");
    ExpectHeaderVerdict("block", 79, true);
    // Empty lists: one CompactSize byte.
    CNetMessage addr = p.proc.CreateAddrMessage({});
    CNetMessage inv = p.proc.CreateInvMessage({});
    CNetMessage gd = p.proc.CreateGetDataMessage({});
    CNetMessage hdr = p.proc.CreateHeadersMessage({});
    for (const CNetMessage* m : {&addr, &inv, &gd, &hdr}) {
        const std::string cmd = m->header.GetCommand();
        BOOST_CHECK_EQUAL(m->payload.size(), 1u);
        ExpectAccepted(*m, cmd.c_str());
        ExpectHeaderVerdict(cmd, 0, true);
    }
}

// 5. A STRUCTURALLY VALID near-max cmpctblock: a real 65,536-transaction block
// (the whole index domain) built by the production constructor, coinbase
// prefilled, 65,535 short ids, the coinbase taking the rest of MAX_BLOCK_SIZE.
BOOST_AUTO_TEST_CASE(r2c_cmpctblock_structurally_valid_near_max)
{
    ParseProbe t;
    const size_t n = NetProtocol::BIP152_INDEX_DOMAIN;
    const std::vector<uint8_t> raw = MinTx().Serialize();
    CBlock b;
    b.nVersion = 4;
    // vtx = CompactSize(65536) (5 bytes) + coinbase + 65535 * 60.
    const size_t cb_bytes = Consensus::MAX_BLOCK_SIZE - 5 - (n - 1) * raw.size();
    CTransaction cb = MakeTxOfSize(cb_bytes);
    AppendCompactSize(b.vtx, n);
    const std::vector<uint8_t> cbraw = cb.Serialize();
    b.vtx.insert(b.vtx.end(), cbraw.begin(), cbraw.end());
    for (size_t i = 1; i < n; ++i) b.vtx.insert(b.vtx.end(), raw.begin(), raw.end());
    BOOST_REQUIRE_EQUAL(b.vtx.size(), static_cast<size_t>(Consensus::MAX_BLOCK_SIZE));
    CBlockHeaderAndShortTxIDs c(b);
    BOOST_REQUIRE_EQUAL(c.prefilledtxn.size(), 1u);
    BOOST_REQUIRE_EQUAL(c.shorttxids.size(), n - 1);
    BOOST_CHECK_EQUAL(c.prefilledtxn.size() + c.shorttxids.size(), static_cast<size_t>(NetProtocol::BIP152_INDEX_DOMAIN));
    CNetMessage m = t.p.proc.CreateCmpctBlockMessage(c);
    // header 144 + nonce 8 + prefilled count 1 + index 1 + coinbase + shortid count 3 + 65535 * 6
    BOOST_CHECK_EQUAL(m.payload.size(), 144u + 8u + 1u + 1u + cb_bytes + 3u + (n - 1) * 6u);
    BOOST_CHECK_LE(m.payload.size(), CAP);
    ExpectAccepted(m, "structurally valid 65536-tx cmpctblock");
    BOOST_CHECK(t.Send(m));
    BOOST_CHECK_EQUAL(t.cmpct_calls, 1);
    BOOST_CHECK(!t.cmpct_flag);                       // inside the domain: decoded normally
    BOOST_CHECK_EQUAL(t.cmpct_prefilled, 1u);
    BOOST_CHECK_EQUAL(t.cmpct_shortids, n - 1);
    BOOST_CHECK_EQUAL(t.Score(), 0);
}

// getblocktxn (the whole 65536 domain) -> blocktxn round trip through ProcessMessage
// and the real header-parse path, no score at any step.
BOOST_AUTO_TEST_CASE(r2c_getblocktxn_65536_to_blocktxn_roundtrip_no_score)
{
    ParseProbe t;
    // Request: every uint16 index (the boundary, including 0xFFFF).
    CNetMessage req = t.p.proc.CreateGetBlockTxnMessage(MakeGbtRequest(65536, 0));
    ExpectAccepted(req, "65536-index getblocktxn");
    BOOST_CHECK(t.Send(req));
    BOOST_REQUIRE_EQUAL(t.gbt_calls, 1);
    BOOST_REQUIRE_EQUAL(t.gbt_count, 65536u);
    BOOST_CHECK_EQUAL(t.Score(), 0);
    // Response: one tx per requested index (60 bytes each, 3.9 MB).
    BlockTransactions resp{uint256()};
    resp.txn.assign(t.gbt_count, MinTx());
    CNetMessage rsp = t.p.proc.CreateBlockTxnMessage(resp);
    BOOST_CHECK_EQUAL(rsp.payload.size(), 32u + 5u + 65536u * 60u);
    ExpectAccepted(rsp, "65536-tx blocktxn");
    BOOST_CHECK(t.Send(rsp));
    BOOST_CHECK_EQUAL(t.blocktxn_calls, 1);
    BOOST_CHECK_EQUAL(t.blocktxn_count, 65536u);
    BOOST_CHECK_EQUAL(t.Score(), 0);
}

// 6. Sender (fold 1a): a block with more transactions than the index domain is
// announced to a high-bandwidth peer as HEADERS, never as a cmpctblock; a block at
// exactly the domain is a cmpctblock. Drives the production
// CAsyncBroadcaster::BroadcastBlock through its worker into a registered node's
// send queue.
namespace {

struct SenderRig {
    CConnman connman;
    Proc p;
    CAsyncBroadcaster bc{&connman};
    CNode* node = nullptr;
    CNetMessageProcessor* prev = nullptr;
    SenderRig() {
        prev = g_message_processor.exchange(&p.proc);
        node = NethAddNode(connman, 1);
        node->fSupportsCompactBlocks.store(true);
        node->fHighBandwidth.store(true);
        BOOST_REQUIRE(bc.Start());
    }
    ~SenderRig() {
        bc.Stop();
        g_message_processor.store(prev);
    }
    // Deterministic completion: BroadcastBlock queues its messages synchronously,
    // so total_queued is final when it returns; the worker bumps total_sent/failed
    // AFTER it has pushed the message to the node. Wait on that counter (event, not
    // a fixed sleep) until every queued task has been delivered.
    void Drain(size_t tasks) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        while (std::chrono::steady_clock::now() < deadline) {
            const CAsyncBroadcaster::Stats st = bc.GetStats();
            if (st.total_queued == tasks && st.total_sent + st.total_failed == tasks) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        BOOST_FAIL("broadcaster did not deliver exactly " << tasks << " task(s) in 60 s");
    }
    // Every command queued on the node, in order (call after Drain).
    std::vector<std::string> Delivered() {
        std::vector<std::string> cmds;
        while (const CSerializedNetMsg* m = node->GetSendMsg()) {
            cmds.push_back(m->command);
            node->MarkBytesSent(m->data.size() - node->GetSendOffset());
        }
        return cmds;
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(r2c_sender_over_domain_block_sends_headers_not_cmpctblock)
{
    SenderRig r;
    CBlock b = BlockOfMinTxs(NetProtocol::BIP152_INDEX_DOMAIN + 1);
    BOOST_CHECK(r.bc.BroadcastBlock(uint256(), b, std::vector<int>{1}));
    r.Drain(1);                           // exactly one task was queued: no cmpctblock follows
    BOOST_CHECK((r.Delivered() == std::vector<std::string>{"headers"}));
}

BOOST_AUTO_TEST_CASE(r2c_sender_block_at_exactly_the_domain_sends_cmpctblock)
{
    SenderRig r;
    CBlock b = BlockOfMinTxs(NetProtocol::BIP152_INDEX_DOMAIN);
    BOOST_CHECK(r.bc.BroadcastBlock(uint256(), b, std::vector<int>{1}));
    r.Drain(1);
    BOOST_CHECK((r.Delivered() == std::vector<std::string>{"cmpctblock"}));
}

// Control: an ordinary small block keeps the cmpctblock announcement.
BOOST_AUTO_TEST_CASE(r2c_sender_small_block_unchanged_cmpctblock)
{
    SenderRig r;
    CBlock b = BlockOfMinTxs(10);
    BOOST_CHECK(r.bc.BroadcastBlock(uint256(), b, std::vector<int>{1}));
    r.Drain(1);
    BOOST_CHECK((r.Delivered() == std::vector<std::string>{"cmpctblock"}));
}

// ---------------------------------------------------------------------------
// NETH-1 fold R2d
// ---------------------------------------------------------------------------

namespace {

// The payload of a production cmpctblock with `shortids` ids and `prefilled`
// prefilled txs, as a mutable byte vector.
std::vector<uint8_t> CmpctPayload(size_t shortids, size_t prefilled)
{
    return CmpctWithShortIds(shortids, prefilled).payload;
}

} // namespace

// Item 1. An over-domain cmpctblock reaches the no-penalty full-block fallback
// ONLY when it is structurally valid: the remaining length after shortid_count is
// exactly shortid_count x 6. Wire order (net.cpp ProcessCmpctBlockMessage): header,
// nonce, prefilled list, shortid_count, short ids. Anything else keeps the existing
// malformed handling and score.
BOOST_AUTO_TEST_CASE(r2d_cmpctblock_over_domain_truncated_is_scored_not_fallback)
{
    for (size_t cut : {1u, 3u, 6u, 7u, 100000u}) {
        ParseProbe t;
        std::vector<uint8_t> pl = CmpctPayload(65537, 0);
        BOOST_REQUIRE_GT(pl.size(), cut);
        pl.resize(pl.size() - cut);
        BOOST_CHECK_MESSAGE(!t.Send(CNetMessage("cmpctblock", pl)), "cut " << cut);
        BOOST_CHECK_EQUAL(t.cmpct_calls, 0);          // never handed to the handler
        BOOST_CHECK_MESSAGE(t.Score() == 20, "cut " << cut << " scored " << t.Score());   // TRUNCATED_MESSAGE
    }
}

BOOST_AUTO_TEST_CASE(r2d_cmpctblock_over_domain_trailing_bytes_is_scored_not_fallback)
{
    for (size_t extra : {1u, 6u, 4096u}) {
        ParseProbe t;
        std::vector<uint8_t> pl = CmpctPayload(65537, 0);
        pl.insert(pl.end(), extra, 0xAB);
        BOOST_CHECK_MESSAGE(!t.Send(CNetMessage("cmpctblock", pl)), "extra " << extra);
        BOOST_CHECK_EQUAL(t.cmpct_calls, 0);
        BOOST_CHECK_MESSAGE(t.Score() == 10, "extra " << extra << " scored " << t.Score());   // PARSE_FAILURE
    }
}

// Over-domain through the prefilled side (65536 shortids + 1 prefilled), truncated
// and with trailing bytes: same verdicts.
BOOST_AUTO_TEST_CASE(r2d_cmpctblock_over_domain_with_prefilled_truncated_and_trailing)
{
    {
        ParseProbe t;
        std::vector<uint8_t> pl = CmpctPayload(65536, 1);
        pl.pop_back();
        BOOST_CHECK(!t.Send(CNetMessage("cmpctblock", pl)));
        BOOST_CHECK_EQUAL(t.cmpct_calls, 0);
        BOOST_CHECK_EQUAL(t.Score(), 20);
    }
    {
        ParseProbe t;
        std::vector<uint8_t> pl = CmpctPayload(65536, 1);
        pl.push_back(0);
        BOOST_CHECK(!t.Send(CNetMessage("cmpctblock", pl)));
        BOOST_CHECK_EQUAL(t.cmpct_calls, 0);
        BOOST_CHECK_EQUAL(t.Score(), 10);
    }
}

// A short-id count that claims far more than the payload carries (the cheap attack:
// a few bytes announcing 100000 ids) is truncated, not a fallback.
BOOST_AUTO_TEST_CASE(r2d_cmpctblock_over_domain_count_without_bytes_is_scored)
{
    ParseProbe t;
    std::vector<uint8_t> pl = CmpctPayload(65537, 0);
    // Drop every short id and the count (65537 needs the 0xFE + uint32 form), then
    // claim 100000 ids with none behind them.
    const size_t ids_bytes = 65537u * 6u;
    const size_t count_len = 5;
    pl.resize(pl.size() - ids_bytes - count_len);
    pl.push_back(0xFE);
    for (int i = 0; i < 4; ++i) pl.push_back(static_cast<uint8_t>((100000u >> (8 * i)) & 0xFF));
    BOOST_CHECK(!t.Send(CNetMessage("cmpctblock", pl)));
    BOOST_CHECK_EQUAL(t.cmpct_calls, 0);
    BOOST_CHECK_EQUAL(t.Score(), 20);
}

// Control: the structurally valid over-domain message still takes the fallback, with score 0.
BOOST_AUTO_TEST_CASE(r2d_cmpctblock_over_domain_valid_still_falls_back_without_penalty)
{
    ParseProbe t;
    BOOST_CHECK(t.Send(CNetMessage("cmpctblock", CmpctPayload(65537, 0))));
    BOOST_CHECK_EQUAL(t.cmpct_calls, 1);
    BOOST_CHECK(t.cmpct_flag);
    BOOST_CHECK_EQUAL(t.Score(), 0);
    BOOST_CHECK(t.p.pm.GetPeer(t.peer_id) != nullptr);
}

// The parser keeps its wire order: the prefilled list is read BEFORE shortid_count,
// so the prefilled bytes cannot be skipped by an early domain check. Source pin on the
// order in ProcessCmpctBlockMessage and on the structural checks preceding the
// no-penalty return.
BOOST_AUTO_TEST_CASE(r2d_cmpctblock_parser_wire_order_and_structure_check_source_pin)
{
    const std::string src = ReadFile(FindSrcDir() / "net" / "net.cpp");
    const size_t b = src.find("bool CNetMessageProcessor::ProcessCmpctBlockMessage(");
    BOOST_REQUIRE(b != std::string::npos);
    const size_t e = src.find("bool CNetMessageProcessor::ProcessGetBlockTxnMessage(", b);
    BOOST_REQUIRE(e != std::string::npos);
    const std::string body = src.substr(b, e - b);
    const size_t pre = body.find("uint64_t prefilled_count = stream.ReadCompactSize();");
    const size_t sid = body.find("uint64_t shortid_count = stream.ReadCompactSize();");
    const size_t dom = body.find("shortid_count + prefilled_count > NetProtocol::BIP152_INDEX_DOMAIN");
    const size_t rem_lt = body.find("stream.remaining() < need");
    const size_t rem_gt = body.find("stream.remaining() > need");
    const size_t flag = body.find("cmpctblock.index_domain_exceeded = true;");
    BOOST_REQUIRE(pre != std::string::npos && sid != std::string::npos && dom != std::string::npos &&
                  rem_lt != std::string::npos && rem_gt != std::string::npos && flag != std::string::npos);
    BOOST_CHECK(pre < sid && sid < dom);                       // wire order: prefilled, count, then judged
    BOOST_CHECK(dom < rem_lt && rem_lt < rem_gt && rem_gt < flag);   // both length checks precede the flag
    BOOST_CHECK_EQUAL(CountOf(body, "index_domain_exceeded = true;"), 1u);
    BOOST_CHECK_EQUAL(CountOf(body, "The lists are not read"), 0u);
}

// Item 2. The flag is routed to the full-block fallback BEFORE the mempool snapshot
// (GetOrderedTxs) and before the decode counter. Source pin on the order inside
// HandleCmpctBlock; the behavioural arm (decode counter unchanged) is
// cmpctblock_pregate_r2c_index_domain_exceeded_requests_full_block.
BOOST_AUTO_TEST_CASE(r2d_over_domain_flag_routed_before_mempool_snapshot_source_pin)
{
    const std::string src = ReadFile(FindSrcDir() / "node" / "block_processing.cpp");
    const size_t b = src.find("void HandleCmpctBlock(");
    BOOST_REQUIRE(b != std::string::npos);
    const size_t e = src.find("void HandleGetBlockTxn(", b);
    BOOST_REQUIRE(e != std::string::npos);
    const std::string body = src.substr(b, e - b);
    const size_t mark = body.find("ctx.MarkCmpctInFlight(blockHash, peer_id, height, &admission, /*provisional=*/true)");
    const size_t live = body.find("CmpctPeerStillConnected(ctx, peer_id)");
    const size_t flag = body.find("if (cmpctblock.index_domain_exceeded) {");
    const size_t cnt = body.find("++g_test_cmpct_decode_count;");
    const size_t snap = body.find("mempool->GetOrderedTxs()");
    BOOST_REQUIRE(mark != std::string::npos && live != std::string::npos && flag != std::string::npos &&
                  cnt != std::string::npos && snap != std::string::npos);
    BOOST_CHECK(mark < live && live < flag && flag < cnt && cnt < snap);
    BOOST_CHECK_EQUAL(CountOf(body, "cmpctblock.index_domain_exceeded"), 1u);   // no second consumer
    BOOST_CHECK_EQUAL(CountOf(body, "mempool->GetOrderedTxs()"), 1u);
}

// Item 3. Sender coverage, source-pinned. The ONLY production call of
// CreateCmpctBlockMessage is in async_broadcaster.cpp (BroadcastBlock), behind the
// domain guard; getdata does not serve MSG_CMPCT_BLOCK anywhere.
BOOST_AUTO_TEST_CASE(r2d_exactly_one_production_cmpctblock_call_site_source_pin)
{
    namespace fs = std::filesystem;
    size_t calls = 0, defs = 0;
    std::string call_file;
    size_t msg_cmpct_code_uses = 0;
    for (const auto& ent : fs::recursive_directory_iterator(FindSrcDir())) {
        if (!ent.is_regular_file()) continue;
        const fs::path& fp = ent.path();
        const std::string ext = fp.extension().string();
        if (ext != ".cpp" && ext != ".h" && ext != ".hpp" && ext != ".cc") continue;
        const std::string rel = fp.generic_string();
        if (rel.find("/src/test/") != std::string::npos) continue;
        const std::string t = ReadFile(fp);
        const size_t a = CountOf(t, "->CreateCmpctBlockMessage(") + CountOf(t, ".CreateCmpctBlockMessage(");
        if (a) { calls += a; call_file = fp.filename().string(); }
        defs += CountOf(t, "CNetMessageProcessor::CreateCmpctBlockMessage(");
        // Code (non-comment) uses of the MSG_CMPCT_BLOCK enumerator outside its own
        // definition and its name table.
        const std::string fn = fp.filename().string();
        if (fn == "protocol.h" || fn == "protocol.cpp") continue;
        std::istringstream in(t);
        std::string line;
        while (std::getline(in, line)) {
            if (line.find("MSG_CMPCT_BLOCK") == std::string::npos) continue;
            const size_t first = line.find_first_not_of(" \t");
            if (first != std::string::npos && line.compare(first, 2, "//") == 0) continue;   // comment line
            ++msg_cmpct_code_uses;
        }
    }
    BOOST_CHECK_EQUAL(calls, 1u);
    BOOST_CHECK_EQUAL(call_file, "async_broadcaster.cpp");
    BOOST_CHECK_EQUAL(defs, 1u);
    BOOST_CHECK_EQUAL(msg_cmpct_code_uses, 0u);   // getdata never serves a cmpctblock

    // And the one call sits behind the index-domain guard in BroadcastBlock.
    const std::string ab = ReadFile(FindSrcDir() / "net" / "async_broadcaster.cpp");
    const size_t guard = ab.find("cmpct_index_count > NetProtocol::BIP152_INDEX_DOMAIN");
    const size_t call = ab.find("msg_processor->CreateCmpctBlockMessage(cmpctblock)");
    BOOST_REQUIRE(guard != std::string::npos && call != std::string::npos);
    BOOST_CHECK(guard < call);
    BOOST_CHECK(ab.find("cmpctblock_peers.clear();", guard) < call);
}

// Item 4. Lock state at the socket-thread Misbehaving(20). Chain: SocketHandler holds
// cs_vNodes for its node loop -> ReceiveMsgBytes -> ExtractMessages, whose per-iteration
// cs_vRecv is released before the score. Misbehaving takes cs_peers (recursive), then
// cs_nodes (recursive), and the scorer / ban list / address manager leaf mutexes: no
// cs_headers, no cs_vNodes. That is cs_vNodes -> cs_peers -> cs_nodes, the ratified
// direction (net.h LOCK ORDER). See the NETH-1 implementation record, fold R2d, for the full enumeration.
BOOST_AUTO_TEST_CASE(r2d_misbehaving_lock_set_and_score_site_source_pin)
{
    const std::string cm = ReadFile(FindSrcDir() / "net" / "connman.cpp");
    const size_t eb = cm.find("void CConnman::ExtractMessages(CNode* pnode) {");
    const size_t ee = cm.find("void CConnman::DisconnectNodes() {", eb);
    BOOST_REQUIRE(eb != std::string::npos && ee != std::string::npos);
    const std::string ext = cm.substr(eb, ee - eb);
    // One receive-buffer lock, taken inside the loop body (destroyed at its close).
    BOOST_CHECK_EQUAL(CountOf(ext, "GetLockedRecvBuffer()"), 1u);
    const size_t lk = ext.find("GetLockedRecvBuffer()");
    const size_t whl = ext.find("while (true) {");
    const size_t push = ext.find("pnode->PushProcessMsg(std::move(processed_msg));");
    const size_t sc = ext.find("if (size_violation && m_peer_manager) {");
    BOOST_REQUIRE(lk != std::string::npos && whl != std::string::npos && push != std::string::npos && sc != std::string::npos);
    BOOST_CHECK(whl < lk && lk < push && push < sc);
    // Between the last statement of the loop and the score, the loop's closing brace
    // (4-space indent) ends the scope that owns `lock`.
    BOOST_CHECK(ext.substr(push, sc - push).find("\n    }\n") != std::string::npos);
    // Exactly one table-violation score (the checksum site is a separate, pre-existing one).
    BOOST_CHECK_EQUAL(CountOf(ext, "Misbehaving(pnode->id, 20, MisbehaviorType::INVALID_MESSAGE_SIZE)"), 1u);
    // The only caller enters under cs_vNodes and nothing else is taken before it.
    const size_t call = cm.find("ReceiveMsgBytes(node.get())");
    BOOST_REQUIRE(call != std::string::npos);
    const size_t gl = cm.rfind("std::lock_guard<std::mutex> lock(cs_vNodes);", call);
    BOOST_REQUIRE(gl != std::string::npos);
    BOOST_CHECK(call - gl < 5000);
    BOOST_CHECK_EQUAL(CountOf(cm.substr(gl, call - gl), "lock_guard"), 1u);   // cs_vNodes only
    BOOST_CHECK_EQUAL(CountOf(cm.substr(gl, call - gl), "unique_lock"), 0u);

    // Misbehaving's own lock set: no cs_vNodes, no headers manager.
    const std::string pr = ReadFile(FindSrcDir() / "net" / "peers.cpp");
    const size_t mb = pr.find("void CPeerManager::Misbehaving(int peer_id, int howmuch, MisbehaviorType type) {");
    BOOST_REQUIRE(mb != std::string::npos);
    const size_t me = pr.find("void CPeerManager::DecayMisbehaviorScores() {", mb);
    BOOST_REQUIRE(me != std::string::npos);
    const std::string mis = pr.substr(mb, me - mb);
    for (const char* bad : {"cs_vNodes", "cs_headers", "headers_manager", "g_node_context", "connman"})
        BOOST_CHECK_MESSAGE(mis.find(bad) == std::string::npos, "Misbehaving must not reach " << bad);
    // Its callees' translation units reach neither.
    for (const char* f : {"banman.cpp", "addrman.cpp"}) {
        const std::string t = ReadFile(FindSrcDir() / "net" / f);
        for (const char* bad : {"cs_vNodes", "cs_headers", "headers_manager"})
            BOOST_CHECK_MESSAGE(t.find(bad) == std::string::npos, f << " must not reach " << bad);
    }
    const std::string ps = ReadFile(FindSrcDir() / "net" / "port" / "peer_scorer.cpp");
    for (const char* bad : {"cs_vNodes", "cs_headers", "headers_manager", "connman"})
        BOOST_CHECK_MESSAGE(ps.find(bad) == std::string::npos, "peer_scorer.cpp must not reach " << bad);
    // The documented order this analysis is checked against is still the documented one.
    const std::string nh = ReadFile(FindSrcDir() / "net" / "net.h");
    BOOST_CHECK(nh.find("cs_headers \xE2\x86\x92 cs_vNodes \xE2\x86\x92 cs_peers \xE2\x86\x92 cs_nodes") != std::string::npos);
}

// Item 4, behavioural: the score is taken exactly as SocketHandler enters the loop,
// with cs_vNodes HELD by the calling thread (a non-recursive mutex: any reacquisition
// under Misbehaving would self-deadlock). A watchdog turns a hang into a failure.
BOOST_AUTO_TEST_CASE(r2d_header_parse_score_runs_under_cs_vnodes_without_deadlock)
{
    Proc p;
    Wire w;
    w.connman.SetTestPeerManager(p.pm);
    BOOST_REQUIRE(p.pm.AddPeerWithId(1));
    std::vector<uint8_t> h = WireHeader("ping", 9, 0);
    w.Append(h);
    std::promise<void> done;
    std::future<void> fut = done.get_future();
    std::thread th([&] { NethExtractUnderVNodes(w.connman, w.node.get()); done.set_value(); });
    const bool finished = fut.wait_for(std::chrono::seconds(60)) == std::future_status::ready;
    if (!finished) {
        th.detach();
        BOOST_FAIL("Misbehaving under cs_vNodes did not return (lock-order or self-deadlock)");
        return;
    }
    th.join();
    BOOST_CHECK(w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(p.pm.GetMisbehaviorScore(1), 20);
    // The receive-buffer lock is free once the call returns, and the buffer is empty.
    BOOST_CHECK(w.node->GetRecvMutex().try_lock());
    w.node->GetRecvMutex().unlock();
    BOOST_CHECK_EQUAL(w.BufferSize(), 0u);
}

// Item 5. getblocktxn served by the PRODUCTION handler (HandleGetBlockTxn, the code both
// node mains register), end to end: request built by the production serializer ->
// ProcessMessage -> handler -> blocktxn built by the production serializer -> the
// connection manager's send queue -> the real header-parse path -> ProcessMessage on the
// requester. The block holds 65536 minimum-size txs, stored in a real database.
namespace {

struct ServeRig {
    std::filesystem::path dir;
    CBlockchainDB db;
    NodeContext ctx;
    ParseProbe t;                      // the serving peer's processor
    ParseProbe req;                    // the requesting peer's processor (parses the reply)
    uint256 h;
    uint256 tip_hash;
    std::vector<uint256> chain_hashes;   // CBlockIndex::phashBlock points into this; outlives the index
    int getdata_calls = 0;
    size_t getdata_items = 0;            // R2j: items handed to the getdata handler, in total
    uint256 getdata_hash;
    uint256 getdata_first_hash;          // NETH-2: items are served one per handler call; the first call's hash
    bool getdata_block_inv = false;
    // NETH-1 R2l: the NodeContext the serving handlers run against. Null = this rig's own `ctx`
    // (the unit-rig shape). GlobalConnmanHold points it at g_node_context, the production shape in
    // which the context that admission consults is the very one that serves.
    NodeContext* serve_ctx = nullptr;
    NodeContext& ServingCtx() { return serve_ctx != nullptr ? *serve_ctx : ctx; }
    // NETH-1 R2i: the getdata handler is the PRODUCTION HandleGetData (block_processing.cpp, the
    // function both node mains register), so a getdata/getblocktxn fallback is observable as the
    // real block bytes in the send queue; getdata_calls/getdata_hash only observe the call.
    // `block_height` is the stored block's height in the global chainstate index;
    // `tip_height` is the active tip's. Defaults: the block IS the tip (depth 0).
    explicit ServeRig(size_t ntx, int block_height = 20, int tip_height = 20, bool add_node = true) {
        g_chainstate.SetTipForTest(nullptr);
        g_chainstate.Cleanup();
        CleanupPeerRateLimitState(t.peer_id);   // the limiter and dedup maps are process-global
        dir = std::filesystem::temp_directory_path() /
              ("neth1_r2d_serve_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        BOOST_REQUIRE(db.Open(dir.string(), true));
        std::memset(h.data, 0x7e, 32);
        BOOST_REQUIRE(db.WriteBlock(h, BlockOfDistinctTxs(ntx)));
        ctx.connman = std::make_unique<CConnman>();
        ctx.message_processor = &t.p.proc;
        if (add_node) NethAddNode(*ctx.connman, t.peer_id);   // R2h: false -> every enqueue to the peer fails
        ctx.peer_manager.reset(&t.p.pm);   // alias; released in the destructor
        // A real chain 0..tip_height (AddBlockIndex requires each parent in the map and
        // height = parent + 1); the stored block's hash sits at block_height.
        BOOST_REQUIRE(block_height >= 0 && block_height <= tip_height);
        chain_hashes.resize(static_cast<size_t>(tip_height) + 1);
        CBlockIndex* prev = nullptr;
        for (int ht = 0; ht <= tip_height; ++ht) {
            uint256& hh = chain_hashes[static_cast<size_t>(ht)];
            if (ht == block_height) {
                hh = h;
            } else {
                std::memset(hh.data, 0x55, 32);
                hh.data[0] = static_cast<uint8_t>(ht);
                hh.data[1] = static_cast<uint8_t>(ht >> 8);
            }
            auto pidx = std::make_unique<CBlockIndex>();
            pidx->phashBlock = hh;
            pidx->pprev = prev;
            pidx->nHeight = ht;
            pidx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(pidx)));
            prev = g_chainstate.GetBlockIndex(hh);
        }
        tip_hash = chain_hashes.back();
        g_chainstate.SetTipForTest(g_chainstate.GetBlockIndex(tip_hash));
        t.p.proc.SetGetBlockTxnHandler([this](int pid, const BlockTransactionsRequest& r) {
            HandleGetBlockTxn(ServingCtx(), db, pid, r);
        });
        ResetDbReads();   // R2j: count only the reads the test provokes
        t.p.proc.SetGetDataHandler([this](int, const std::vector<NetProtocol::CInv>& items) {
            ++getdata_calls;
            if (!items.empty() && getdata_items == 0) getdata_first_hash = items[0].hash;
            getdata_items += items.size();
            if (!items.empty()) {
                getdata_hash = items[0].hash;
                getdata_block_inv = items[0].type == NetProtocol::MSG_BLOCK_INV;
            }
            HandleGetData(ServingCtx(), db, t.peer_id, items);
        });
    }
    ~ServeRig() {
        CleanupPeerRateLimitState(t.peer_id);
        g_chainstate.SetTipForTest(nullptr);
        g_chainstate.Cleanup();
        (void)ctx.peer_manager.release();
        ctx.connman.reset();
        db.Close();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    CNodeRef ServerNode() { return ctx.connman->GetNode(t.peer_id); }
    // R2k: CBlockchainDB::ReadBlock ATTEMPTS since ResetDbReads: an entry-level counter
    // (CBenchmark "db_read_block_attempt", recorded on every call, including a read of a missing
    // key or a failed one). R2j counted completed reads only ("db_read_block").
    static void ResetDbReads() {
        CBenchmark::GetInstance().Reset("db_read_block");
        CBenchmark::GetInstance().Reset("db_read_block_attempt");
    }
    static size_t DbReads() {
        double avg = 0, mn = 0, mx = 0;
        size_t n = 0;
        CBenchmark::GetInstance().GetStats("db_read_block_attempt", avg, mn, mx, n);
        return n;
    }
    // Number of replies queued to the requester; removes them.
    size_t DrainReplies() {
        size_t n = 0;
        auto node = ServerNode();
        while (const CSerializedNetMsg* m = node->GetSendMsg()) {
            ++n;
            node->MarkBytesSent(m->data.size() - node->GetSendOffset());
        }
        return n;
    }
    // The commands of the replies queued to the requester, in order; removes them.
    std::vector<std::string> DrainCommands() {
        std::vector<std::string> cmds;
        auto node = ServerNode();
        if (!node) return cmds;
        while (const CSerializedNetMsg* m = node->GetSendMsg()) {
            cmds.push_back(m->command);
            node->MarkBytesSent(m->data.size() - node->GetSendOffset());
        }
        return cmds;
    }
    // The (command, payload) of the replies queued to the requester, in order; removes them.
    std::vector<std::pair<std::string, std::vector<uint8_t>>> DrainMessages() {
        std::vector<std::pair<std::string, std::vector<uint8_t>>> out;
        auto node = ServerNode();
        if (!node) return out;
        while (const CSerializedNetMsg* m = node->GetSendMsg()) {
            std::vector<uint8_t> payload;
            if (m->data.size() > 24) payload.assign(m->data.begin() + 24, m->data.end());   // 24-byte wire header
            out.emplace_back(m->command, std::move(payload));
            node->MarkBytesSent(m->data.size() - node->GetSendOffset());
        }
        return out;
    }
    // Feeds a queued block reply to the requesting peer's real processor and checks the
    // deserialized block is byte-for-byte the block stored under the requested hash.
    void ExpectFullBlock(const std::pair<std::string, std::vector<uint8_t>>& msg, size_t ntx) {
        BOOST_REQUIRE_EQUAL(msg.first, "block");
        const int before = req.block_calls;
        BOOST_REQUIRE(req.Send(CNetMessage("block", msg.second)));
        BOOST_REQUIRE_EQUAL(req.block_calls, before + 1);
        const CBlock want = BlockOfDistinctTxs(ntx);
        BOOST_REQUIRE(want.vdfOutput != uint256() && want.vdfProofHash != uint256());   // the fixture exercises the VDF fields
        BOOST_CHECK_EQUAL(req.last_block.nVersion, want.nVersion);
        BOOST_CHECK(req.last_block.hashPrevBlock == want.hashPrevBlock);
        BOOST_CHECK(req.last_block.hashMerkleRoot == want.hashMerkleRoot);
        BOOST_CHECK_EQUAL(req.last_block.nTime, want.nTime);
        BOOST_CHECK_EQUAL(req.last_block.nBits, want.nBits);
        BOOST_CHECK_EQUAL(req.last_block.nNonce, want.nNonce);
        BOOST_CHECK(req.last_block.vdfOutput == want.vdfOutput);
        BOOST_CHECK(req.last_block.vdfProofHash == want.vdfProofHash);
        BOOST_CHECK(req.last_block.vtx == want.vtx);
        // the same bytes the database holds under the requested hash
        CBlock stored;
        BOOST_REQUIRE(db.ReadBlock(h, stored));
        BOOST_CHECK(req.last_block.vtx == stored.vtx);
        // R2j: the FULL serialized block, every header field and the VDF extension included: the
        // reply bytes, the block the requester parsed from them, the stored block and the fixture
        // all serialize to one and the same payload.
        const std::vector<uint8_t> parsed_bytes = t.p.proc.CreateBlockMessage(req.last_block).payload;
        BOOST_CHECK(msg.second == parsed_bytes);
        BOOST_CHECK(parsed_bytes == t.p.proc.CreateBlockMessage(stored).payload);
        BOOST_CHECK(parsed_bytes == t.p.proc.CreateBlockMessage(want).payload);
        BOOST_CHECK_EQUAL(req.Score(), 0);
    }
    // A getdata for `hash`, built by the production serializer.
    CNetMessage GetDataFor(const uint256& hash) {
        std::vector<NetProtocol::CInv> inv;
        inv.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, hash));
        return t.p.proc.CreateGetDataMessage(inv);
    }
    // A getblocktxn for the stored block, built by the production serializer.
    CNetMessage Request(size_t count, size_t start) {
        BlockTransactionsRequest rq = MakeGbtRequest(count, start);
        rq.blockhash = h;
        return t.p.proc.CreateGetBlockTxnMessage(rq);
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(r2d_getblocktxn_served_by_production_handler_roundtrip)
{
    ServeRig r(65536);
    BOOST_CHECK(r.t.Send(r.Request(65536, 0)));
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
    auto n = r.ServerNode();
    BOOST_REQUIRE(static_cast<bool>(n));
    // The handler pushed the reply, as a full wire message.
    const CSerializedNetMsg* m = n->GetSendMsg();
    BOOST_REQUIRE(m != nullptr);
    BOOST_CHECK_EQUAL(m->command, "blocktxn");
    BOOST_CHECK_EQUAL(m->data.size(), 24u + 32u + 5u + 65536u * 60u);
    // Feed the reply through the real header-parse path and then ProcessMessage.
    Wire w;
    w.Append(m->data);
    w.Extract();
    BOOST_CHECK(!w.node->fDisconnect.load());
    CProcessedMsg pm;
    BOOST_REQUIRE(w.node->PopProcessMsg(pm));
    BOOST_CHECK_EQUAL(pm.command, "blocktxn");
    BOOST_CHECK(r.req.Send(CNetMessage("blocktxn", pm.data)));
    BOOST_CHECK_EQUAL(r.req.blocktxn_calls, 1);
    BOOST_CHECK_EQUAL(r.req.blocktxn_count, 65536u);
    BOOST_CHECK_EQUAL(r.req.Score(), 0);
}

BOOST_AUTO_TEST_CASE(r2d_getblocktxn_handler_index_past_block_scores_and_sends_nothing)
{
    ServeRig r(10);
    BOOST_CHECK(r.t.Send(r.Request(1, 20)));   // index 20 of a 10-tx block
    // NETH-1 R2e (audit S-3): Core v28 Misbehaving() discourages at once; 100 is the ban threshold.
    BOOST_CHECK_EQUAL(r.t.Score(), 100);
    {
        auto sn = r.ServerNode();  // a named handle: the pin lives for the read
        BOOST_CHECK(sn->GetSendMsg() == nullptr);
    }
}


// ---------------------------------------------------------------------------
// NETH-1 R2e.
// ---------------------------------------------------------------------------


// S-1. BIP 152 differential encoding makes every index strictly greater than the
// previous one (Core blockencodings.h DifferenceFormatter). The absolute wire format
// checks the same invariant: a repeated or descending index is a malformed message,
// scored and refused exactly like an over-domain index.
BOOST_AUTO_TEST_CASE(r2e_getblocktxn_duplicate_and_descending_indexes_refused)
{
    // NETH-1 R2f: ONE score for the whole malformed-request class (see r2f_malformed_class_scores_one_value).
    const int over_domain_score = 100;
    {
        ParseProbe t;
        BOOST_CHECK(!t.Send(RawGbt(1, {0x10000})));
        BOOST_CHECK_EQUAL(t.Score(), over_domain_score);
    }
    const std::vector<std::vector<uint64_t>> bad = {
        {5, 5}, {0, 0}, {7, 3}, {1, 2, 1}, {1, 2, 2}, {65535, 65535}, {65535, 0}, {300, 299}, {3, 4, 5, 5, 6},
    };
    for (const auto& idx : bad) {
        ParseProbe t;
        BOOST_CHECK_MESSAGE(!t.Send(RawGbt(idx.size(), idx)), "refused: count " << idx.size());
        BOOST_CHECK_EQUAL(t.gbt_calls, 0);
        BOOST_CHECK_EQUAL(t.Score(), over_domain_score);   // same path and score as the over-domain throw
    }
    {   // a maximal count of one repeated index (the request that fits the size row) is refused
        ParseProbe t;
        BOOST_CHECK(!t.Send(RawGbt(65536, std::vector<uint64_t>(65536, 0))));
        BOOST_CHECK_EQUAL(t.gbt_calls, 0);
        BOOST_CHECK_EQUAL(t.Score(), over_domain_score);
    }
}

// Honest ascending requests are untouched: they parse, reach the handler with exactly the
// indexes sent, and re-serialize to the same bytes. Boundary: 65535 as the last index.
BOOST_AUTO_TEST_CASE(r2e_getblocktxn_ascending_requests_roundtrip_byte_exact)
{
    const std::vector<std::vector<uint16_t>> good = {
        {}, {0}, {65535}, {0, 1}, {65534, 65535}, {0, 1, 2, 252, 253, 254, 255, 1000, 65534, 65535},
    };
    for (const auto& idx : good) {
        ParseProbe t;
        BlockTransactionsRequest rq;
        rq.blockhash = uint256();
        rq.indexes = idx;
        CNetMessage m = t.p.proc.CreateGetBlockTxnMessage(rq);
        BOOST_CHECK(t.Send(m));
        BOOST_CHECK_EQUAL(t.gbt_calls, 1);
        BOOST_CHECK(t.gbt_idx == idx);
        BOOST_CHECK_EQUAL(t.Score(), 0);
        BlockTransactionsRequest back;
        back.blockhash = uint256();
        back.indexes = t.gbt_idx;
        BOOST_CHECK(t.p.proc.CreateGetBlockTxnMessage(back).payload == m.payload);
    }
    {   // the whole domain, 0..65535 ascending, ends on the boundary index
        ParseProbe t;
        BOOST_CHECK(t.Send(t.p.proc.CreateGetBlockTxnMessage(MakeGbtRequest(65536, 0))));
        BOOST_REQUIRE_EQUAL(t.gbt_idx.size(), 65536u);
        BOOST_CHECK_EQUAL(t.gbt_idx.back(), 65535u);
        BOOST_CHECK_EQUAL(t.Score(), 0);
    }
}

// S-2. Core net_processing.cpp:4430: served as blocktxn iff height >= tip - MAX_BLOCKTXN_DEPTH.
BOOST_AUTO_TEST_CASE(r2e_blocktxn_depth_boundary_pure)
{
    BOOST_CHECK_EQUAL(NetProtocol::MAX_BLOCKTXN_DEPTH, 10);
    BOOST_CHECK(BlockTxnWithinServeDepth(100, 100));
    BOOST_CHECK(BlockTxnWithinServeDepth(90, 100));    // exactly MAX_BLOCKTXN_DEPTH deep: served
    BOOST_CHECK(!BlockTxnWithinServeDepth(89, 100));   // one deeper: not served
    BOOST_CHECK(BlockTxnWithinServeDepth(110, 100));   // a fork block above the tip height
    BOOST_CHECK(BlockTxnWithinServeDepth(0, 10));
    BOOST_CHECK(!BlockTxnWithinServeDepth(0, 11));
}

// Both sides of the boundary through the production handler.
BOOST_AUTO_TEST_CASE(r2e_getblocktxn_depth_boundary_through_production_handler)
{
    {   // exactly MAX_BLOCKTXN_DEPTH deep: blocktxn, no full-block request
        ServeRig r(10, 40, 50);
        BOOST_CHECK(r.t.Send(r.Request(2, 0)));
        auto sn = r.ServerNode();
        const CSerializedNetMsg* m = sn->GetSendMsg();
        BOOST_REQUIRE(m != nullptr);
        BOOST_CHECK_EQUAL(m->command, "blocktxn");
        BOOST_CHECK_EQUAL(r.getdata_calls, 0);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
    }
    {   // one block deeper: no blocktxn; the full block is requested through the getdata path
        ServeRig r(10, 39, 50);
        BOOST_CHECK(r.t.Send(r.Request(2, 0)));
        {   // R2i: the production getdata handler answers with the real block bytes, no blocktxn
            const auto msgs = r.DrainMessages();
            BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
            r.ExpectFullBlock(msgs[0], 10);
        }
        BOOST_CHECK_EQUAL(r.getdata_calls, 1);
        BOOST_CHECK(r.getdata_hash == r.h);
        BOOST_CHECK(r.getdata_block_inv);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
    }
    {   // a zero-index request for a deep block also gets the full block, not a 37-byte reply
        ServeRig r(10, 0, 50);
        BOOST_CHECK(r.t.Send(r.Request(0, 0)));
        {
            const auto msgs = r.DrainMessages();
            BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
            r.ExpectFullBlock(msgs[0], 10);
        }
        BOOST_CHECK_EQUAL(r.getdata_calls, 1);
    }
    {   // no index entry for the hash: we do not have the block (Core 4424-4428), nothing at all
        ServeRig r(10);
        BlockTransactionsRequest rq = MakeGbtRequest(1, 0);
        std::memset(rq.blockhash.data, 0x11, 32);
        BOOST_CHECK(r.t.Send(r.t.p.proc.CreateGetBlockTxnMessage(rq)));
        {
            auto sn = r.ServerNode();
            BOOST_CHECK(sn->GetSendMsg() == nullptr);
        }
        BOOST_CHECK_EQUAL(r.getdata_calls, 0);
    }
}

// F-1. One constant bounds the builder, the parser and the size row. The builder's largest
// output, plus the hashStart RequestHeaders prepends, must pass the size row and the real
// parser; one hash more is refused by the parser.
BOOST_AUTO_TEST_CASE(r2e_getheaders_builder_max_passes_parser_and_size_row)
{
    static_assert(NetProtocol::LOCATOR_BUILDER_MAX_HASHES + 1 == NetProtocol::MAX_LOCATOR_HASHES,
                  "the builder leaves exactly one slot for the prepended hashStart");
    static_assert(NetProtocol::MAX_LOCATOR_HASHES <= 101, "within Core's MAX_LOCATOR_SZ");
    std::vector<uint256> loc = ProductionMaxLocator();
    BOOST_CHECK_EQUAL(loc.size(), NetProtocol::MAX_LOCATOR_HASHES);

    ParseProbe t;
    NetProtocol::CGetHeadersMessage g(loc, uint256());
    CNetMessage m = t.p.proc.CreateGetHeadersMessage(g);
    BOOST_CHECK_EQUAL(m.payload.size(), 1u + NetProtocol::MAX_LOCATOR_HASHES * 32u + 32u);
    ExpectAccepted(m, "builder-max getheaders");   // size row, header level
    ExpectHeaderVerdict("getheaders", static_cast<uint32_t>(m.payload.size()), false);
    BOOST_CHECK(t.Send(m));                         // the real parser
    BOOST_CHECK_EQUAL(t.gh_calls, 1);
    BOOST_CHECK_EQUAL(t.gh_locator, NetProtocol::MAX_LOCATOR_HASHES);
    BOOST_CHECK_EQUAL(t.Score(), 0);

    {   // one hash past the bound is refused by the parser
        ParseProbe o;
        NetProtocol::CGetHeadersMessage over;
        over.locator.assign(NetProtocol::MAX_LOCATOR_HASHES + 1, uint256());
        BOOST_CHECK(!o.Send(o.p.proc.CreateGetHeadersMessage(over)));
        BOOST_CHECK_EQUAL(o.gh_calls, 0);
        BOOST_CHECK_GT(o.Score(), 0);
    }
    // The prepend is idempotent for a hashStart that is already first, and skips null.
    BOOST_CHECK(!CHeadersManager::PrependLocatorStart(loc, loc[0]));
    BOOST_CHECK(!CHeadersManager::PrependLocatorStart(loc, uint256()));
    BOOST_CHECK_EQUAL(loc.size(), NetProtocol::MAX_LOCATOR_HASHES);
}

// ---------------------------------------------------------------------------
// NETH-1 R2f.
// ---------------------------------------------------------------------------

// Item 5. The malformed getblocktxn class is scored ONE way: a count over the domain, an index
// over the domain, a repeated and a descending index all score 100 (unreachable from the honest
// sender). A stream error keeps its ordinary 10 and is not part of the class.
BOOST_AUTO_TEST_CASE(r2f_malformed_class_scores_one_value)
{
    const std::vector<CNetMessage> bad = {
        RawGbt(65537, {}),            // count over the cap
        RawGbt(1, {0x10000}),         // index over the domain
        RawGbt(2, {5, 5}),            // duplicate
        RawGbt(2, {7, 3}),            // descending
    };
    for (const CNetMessage& m : bad) {
        ParseProbe t;
        BOOST_CHECK(!t.Send(m));
        BOOST_CHECK_EQUAL(t.gbt_calls, 0);
        BOOST_CHECK_EQUAL(t.Score(), 100);
    }
    {   // truncated (declares two indexes, carries one): the stream error keeps its ordinary parse-failure score
        ParseProbe t;
        BOOST_CHECK(!t.Send(RawGbt(2, {1})));
        BOOST_CHECK_EQUAL(t.gbt_calls, 0);
        BOOST_CHECK_EQUAL(t.Score(), 10);
    }
}

// Item 2. An exception thrown by the SERVING handler is not a parse failure of the requester.
BOOST_AUTO_TEST_CASE(r2f_handler_exception_is_not_scored_on_the_requester)
{
    ParseProbe t;
    int calls = 0;
    t.p.proc.SetGetBlockTxnHandler([&](int, const BlockTransactionsRequest&) {
        ++calls;
        throw std::runtime_error("block database read failed");
    });
    BOOST_CHECK(!t.Send(RawGbt(1, {0})));      // the message was not served
    BOOST_CHECK_EQUAL(calls, 1);
    BOOST_CHECK_EQUAL(t.Score(), 0);           // and the requester is not blamed
    // A parse failure on the same processor is still scored.
    BOOST_CHECK(!t.Send(RawGbt(2, {9, 9})));
    BOOST_CHECK_EQUAL(calls, 1);
    BOOST_CHECK_EQUAL(t.Score(), 100);
}

// Item 1. An honest request (one getblocktxn for a block within depth) is served and costs
// nothing; the limiter's capacity is far above that (50 per second per peer, shared with getdata).
BOOST_AUTO_TEST_CASE(r2f_within_depth_honest_request_served_unscored)
{
    ServeRig r(10);
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    BOOST_CHECK_EQUAL(r.DrainReplies(), 1u);
    BOOST_CHECK_EQUAL(r.getdata_calls, 0);
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
}

// A repeat for a block already served to this peer is no longer dropped (NETH-1 R2h, updated
// from r2f_within_depth_repeat_is_dropped): it is routed to the getdata path (full block), which
// serves the first re-send and bounds the rest by its cooldown. No blocktxn is built again, no score.
BOOST_AUTO_TEST_CASE(r2f_within_depth_repeat_is_routed_to_getdata_not_dropped)
{
    ServeRig r(10);
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    BOOST_CHECK_EQUAL(r.DrainReplies(), 1u);
    BOOST_CHECK_EQUAL(r.getdata_calls, 0);
    for (int i = 0; i < 5; ++i) BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    {   // no second blocktxn; the one free re-send is the full block (R2i: real bytes)
        const auto msgs = r.DrainMessages();
        BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
        r.ExpectFullBlock(msgs[0], 10);
    }
    BOOST_CHECK_EQUAL(r.getdata_calls, 1);          // the first re-send reached the getdata handler; the rest are in cooldown
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
}

// The dedup set is the getdata one: a block served as a full block is not read again for a
// blocktxn. NETH-1 R2h (updated): the getblocktxn is answered with the full block again, through
// the getdata path (first re-send is free), not dropped and not as a blocktxn.
BOOST_AUTO_TEST_CASE(r2f_within_depth_shares_the_getdata_dedup_set)
{
    ServeRig r(10);
    BOOST_CHECK(r.t.p.proc.ServeBlockViaGetData(r.t.peer_id, r.h));   // served once as a block
    BOOST_CHECK_EQUAL(r.getdata_calls, 1);
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    {   // no blocktxn: the block served first, then the full block again (R2i: real bytes both times)
        const auto msgs = r.DrainMessages();
        BOOST_REQUIRE_EQUAL(msgs.size(), 2u);
        r.ExpectFullBlock(msgs[0], 10);
        r.ExpectFullBlock(msgs[1], 10);
    }
    BOOST_CHECK_EQUAL(r.getdata_calls, 2);       // the full block is re-sent through getdata
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
}

namespace {
// NETH-1 R2l/R2m. There is no mock clock (GetTime() is the wall clock, whole seconds), so an arm
// whose outcome depends on the limiter window runs as a function that RETURNS its observations;
// it is repeated (at most 5 times) unless the whole run sat inside one clock second, and only the
// observations of such a run are checked.
//
// Correspondence with ChargeGetDataRate (net.cpp): it erases a timestamp ts when
// `now - ts > 1`. A run is accepted only when GetTime() read after it equals the value read
// before it (t1 == t0). Assuming the wall clock does not step forward and back again DURING a
// run, every timestamp the run stamped is then exactly t0 and every check ran at exactly t0, so
// no entry can have expired mid-run. Equal endpoints cannot rule out such an excursion (e.g. an
// NTP step 5 -> 7 -> 5); it could only expire entries early, which lets MORE requests through,
// and every arm using this helper asserts the limiter still refuses (0 replies, or exactly 2),
// so an undetected excursion can only fail an arm spuriously, never pass it falsely. A run
// that crossed a second boundary (t1 == t0 + 1) or ended behind its start (t1 < t0) is
// retried, not accepted.
inline bool RunInsideOneClockSecond(int64_t t0, int64_t t1) { return t1 == t0; }

template <class Obs, class F, class Clock>
bool TryInOneLimiterWindow(F arm, Clock clock, Obs& out)
{
    for (int attempt = 0; attempt < 5; ++attempt) {
        const int64_t t0 = clock();
        Obs o = arm();
        if (RunInsideOneClockSecond(t0, clock())) { out = o; return true; }
    }
    return false;
}

template <class Obs, class F>
Obs InOneLimiterWindow(F arm)
{
    Obs o;
    if (!TryInOneLimiterWindow<Obs>(arm, [] { return GetTime(); }, o))
        BOOST_FAIL("could not finish an arm inside one limiter window");
    return o;
}
}  // namespace

// The window helper itself, on a scripted clock (deterministic; no wall clock involved).
BOOST_AUTO_TEST_CASE(r2m_limiter_window_helper_accepts_only_a_single_second_run)
{
    auto run = [](std::vector<int64_t> ticks, int& arms, int& out) {
        size_t i = 0;
        arms = 0;
        return TryInOneLimiterWindow<int>(
            [&] { return ++arms; },
            [&] { return ticks.at(std::min(i++, ticks.size() - 1)); }, out);
    };
    int arms = 0, out = 0;
    // same second before and after: accepted on the first run
    BOOST_CHECK(run({5, 5}, arms, out)); BOOST_CHECK_EQUAL(arms, 1); BOOST_CHECK_EQUAL(out, 1);
    // boundary crossed (5 -> 6): rejected, the retry (6,6) is accepted
    BOOST_CHECK(run({5, 6, 6, 6}, arms, out)); BOOST_CHECK_EQUAL(arms, 2); BOOST_CHECK_EQUAL(out, 2);
    // clock moved backwards (5 -> 4): rejected, the retry (4,4) is accepted
    BOOST_CHECK(run({5, 4, 4, 4}, arms, out)); BOOST_CHECK_EQUAL(arms, 2);
    // every run crosses a boundary: bounded at 5 runs, then reports failure
    BOOST_CHECK(!run({1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, arms, out)); BOOST_CHECK_EQUAL(arms, 5);
}

// The rate limiter is the getdata one: a peer at the getdata limit gets no within-depth read
// and is NOT scored for it (NETH-1 R2i); one request below the limit is served.
BOOST_AUTO_TEST_CASE(r2f_within_depth_shares_the_getdata_rate_limiter)
{
    auto fill = [](ServeRig& r, int n) {
        for (int i = 0; i < n; ++i) {
            uint256 other;
            std::memset(other.data, 0x21, 32);
            other.data[0] = static_cast<uint8_t>(i);
            BOOST_REQUIRE(r.t.p.proc.ServeBlockViaGetData(r.t.peer_id, other));
        }
    };
    {   // 49 getdata in the second: the 50th request is still under the limit
        ServeRig r(10);
        fill(r, 49);
        BOOST_CHECK(r.t.Send(r.Request(3, 0)));
        BOOST_CHECK_EQUAL(r.DrainReplies(), 1u);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
    }
    struct Obs { bool sent = false; size_t replies = 99; int score = -1; };
    {   // 50 getdata: the next request is over the limit (R2l: inside one limiter window)
        const Obs o = InOneLimiterWindow<Obs>([&] {
            ServeRig r(10);
            fill(r, 50);
            Obs x;
            x.sent = r.t.Send(r.Request(3, 0));
            x.replies = r.DrainReplies();
            x.score = r.t.Score();
            return x;
        });
        BOOST_CHECK(o.sent);
        BOOST_CHECK_EQUAL(o.replies, 0u);
        BOOST_CHECK_EQUAL(o.score, 0);
    }
    {   // a burst of getblocktxn alone is bounded the same way (repeats count against the limit)
        const Obs o = InOneLimiterWindow<Obs>([&] {
            ServeRig r(10);
            for (int i = 0; i < 80; ++i) r.t.Send(r.Request(3, 0));
            Obs x;
            x.replies = r.DrainReplies();
            x.score = r.t.Score();
            return x;
        });
        BOOST_CHECK_EQUAL(o.replies, 2u);    // one blocktxn + the one free full-block re-send
        // R2j: the repeats are served through the getdata fallback; over the limit they are refused
        // UNSCORED (the requester asked for a blocktxn, not a getdata).
        BOOST_CHECK_EQUAL(o.score, 0);
    }
}

// Item 3. No tip to measure from: not within depth, so the full block goes through getdata
// (Core 4446-4457) and no blocktxn is built.
BOOST_AUTO_TEST_CASE(r2f_null_tip_takes_the_deep_arm)
{
    ServeRig r(10);
    g_chainstate.SetTipForTest(nullptr);
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    {
        const auto msgs = r.DrainMessages();
        BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
        r.ExpectFullBlock(msgs[0], 10);
    }
    BOOST_CHECK_EQUAL(r.getdata_calls, 1);
    BOOST_CHECK(r.getdata_hash == r.h);
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
}

// Item 4. A deep request for a header-only entry (no block data held) is refused before it
// reaches getdata, so it records nothing in the dedup set; once the data is held it is served.
BOOST_AUTO_TEST_CASE(r2f_deep_header_only_entry_is_not_forwarded)
{
    ServeRig r(10, 0, 50);
    CBlockIndex* pidx = g_chainstate.GetBlockIndex(r.h);
    BOOST_REQUIRE(pidx != nullptr);
    pidx->nStatus &= ~CBlockIndex::BLOCK_HAVE_DATA;
    BOOST_CHECK(r.t.Send(r.Request(1, 0)));
    BOOST_CHECK_EQUAL(r.getdata_calls, 0);
    BOOST_CHECK_EQUAL(r.DrainReplies(), 0u);
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
    pidx->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    BOOST_CHECK(r.t.Send(r.Request(1, 0)));
    BOOST_CHECK_EQUAL(r.getdata_calls, 1);
}

// NETH-1 R2g, item 1. A within-depth request for a header-only entry (no block data held) is
// refused before the limiter is charged and before the dedup is touched: it costs the peer no
// rate slot, records nothing, and once the data is held the same request is served.
BOOST_AUTO_TEST_CASE(r2g_within_depth_header_only_entry_charges_and_records_nothing)
{
    ServeRig r(10);
    CBlockIndex* pidx = g_chainstate.GetBlockIndex(r.h);
    BOOST_REQUIRE(pidx != nullptr);
    pidx->nStatus &= ~CBlockIndex::BLOCK_HAVE_DATA;
    // Far more header-only requests than the limiter allows in a second: none is charged, none scored.
    for (int i = 0; i < 80; ++i) BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    BOOST_CHECK_EQUAL(r.DrainReplies(), 0u);
    BOOST_CHECK_EQUAL(r.getdata_calls, 0);
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
    pidx->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));      // no slot burned, no record: served
    BOOST_CHECK_EQUAL(r.DrainReplies(), 1u);
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
}

// NETH-1 R2g, item 2. The dedup record is written only after the read and deserialize succeed.
// A failed read leaves no record, so the retry is served once the block can be read; the rate
// charge is still taken for each attempt; a successful serve followed by a repeat is dropped.
BOOST_AUTO_TEST_CASE(r2g_failed_read_leaves_no_dedup_record_and_retry_is_served)
{
    ServeRig r(10);
    CBlock saved;
    BOOST_REQUIRE(r.db.ReadBlock(r.h, saved));
    BOOST_REQUIRE(r.db.EraseBlock(r.h));         // index says HAVE_DATA, the read fails
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    BOOST_CHECK_EQUAL(r.DrainReplies(), 0u);
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
    BOOST_REQUIRE(r.db.WriteBlock(r.h, saved));  // the honest retry
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    BOOST_CHECK_EQUAL(r.DrainReplies(), 1u);
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
    for (int i = 0; i < 3; ++i) BOOST_CHECK(r.t.Send(r.Request(3, 0)));   // served: repeats get no second blocktxn (R2h: routed to getdata)
    {   // R2i: the one free re-send is the real full block
        const auto msgs = r.DrainMessages();
        BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
        r.ExpectFullBlock(msgs[0], 10);
    }
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
}

// The charge is not refunded by a failed read: failing requests alone still hit the limiter, so a
// peer cannot get repeated block-database reads for free.
BOOST_AUTO_TEST_CASE(r2g_failed_reads_are_still_rate_charged)
{
    // R2l: the arm depends on the 1 s limiter window, so it returns its observations and is repeated
    // if the second rolled over mid-arm.
    struct Obs { size_t failed_replies = 99; int failed_score = -1; size_t after_replies = 99; int after_score = -1; };
    const Obs o = InOneLimiterWindow<Obs>([&] {
        ServeRig r(10);
        CBlock saved;
        BOOST_REQUIRE(r.db.ReadBlock(r.h, saved));
        BOOST_REQUIRE(r.db.EraseBlock(r.h));
        Obs x;
        for (int i = 0; i < 80; ++i) r.t.Send(r.Request(3, 0));
        x.failed_replies = r.DrainReplies();
        x.failed_score = r.t.Score();
        // The 80 failed attempts used the limiter's window: with the block restored, the next
        // request inside the same second is still refused (no read, no reply, no score).
        BOOST_REQUIRE(r.db.WriteBlock(r.h, saved));
        r.t.Send(r.Request(3, 0));
        x.after_replies = r.DrainReplies();
        x.after_score = r.t.Score();
        return x;
    });
    BOOST_CHECK_EQUAL(o.failed_replies, 0u);
    BOOST_CHECK_EQUAL(o.failed_score, 0);   // R2i: over the limit is refused, not scored
    BOOST_CHECK_EQUAL(o.after_replies, 0u);
    BOOST_CHECK_EQUAL(o.after_score, 0);
}

// ---------------------------------------------------------------------------
// NETH-1 R2h.
// ---------------------------------------------------------------------------

// Item 4a. A blocktxn is served; the requester's getdata(H) fallback for the same hash receives
// the FULL block through the real getdata dedup path (first re-send is free): no score, no strike.
BOOST_AUTO_TEST_CASE(r2h_blocktxn_then_getdata_fallback_receives_full_block_unscored)
{
    ServeRig r(10);
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    BOOST_REQUIRE_EQUAL(r.DrainCommands().size(), 1u);          // the blocktxn
    BOOST_CHECK(r.t.Send(r.GetDataFor(r.h)));                   // the fallback
    const auto msgs = r.DrainMessages();
    BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
    r.ExpectFullBlock(msgs[0], 10);                             // R2i: the full block bytes, not just the command
    BOOST_CHECK_EQUAL(r.t.Score(), 0);                          // free re-send: no score ...
    BOOST_CHECK_EQUAL(r.getdata_calls, 1);                      // ... and it went through the dedup path to the handler
}

// Item 4b. A repeat getblocktxn for an already-served hash receives the full block, through the
// real getdata path, charged ONCE: the limiter slot count proves it (a double charge would
// breach one request early).
BOOST_AUTO_TEST_CASE(r2h_repeat_getblocktxn_receives_full_block_charged_once)
{
    struct Obs { std::vector<std::string> first; std::vector<std::pair<std::string, std::vector<uint8_t>>> repeat; int score_after_two = -1, score_after_extra = -1; bool ok = false; };
    auto run = [&]() {
        Obs o;
        ServeRig r(10);
        const int64_t t0 = GetTime();
        // 46 getdata of other hashes (46 slots), then the first getblocktxn (47), the repeat (48).
        for (int i = 0; i < 46; ++i) {
            uint256 other;
            std::memset(other.data, 0x31, 32);
            other.data[0] = static_cast<uint8_t>(i);
            r.t.p.proc.ServeBlockViaGetData(r.t.peer_id, other);
        }
        r.DrainCommands();
        r.t.Send(r.Request(3, 0));
        o.first = r.DrainCommands();
        r.t.Send(r.Request(3, 0));
        o.repeat = r.DrainMessages();
        if (o.repeat.size() == 1u) r.ExpectFullBlock(o.repeat[0], 10);   // R2i: the full block bytes
        // Two more new getdata (49, 50) must both be under the limit; a double-charged repeat would
        // have used 49 slots by now and refused the second one.
        for (int i = 0; i < 2; ++i) {
            uint256 other;
            std::memset(other.data, 0x32, 32);
            other.data[0] = static_cast<uint8_t>(i);
            r.t.p.proc.ServeBlockViaGetData(r.t.peer_id, other);
        }
        o.score_after_two = r.t.Score();
        uint256 over;
        std::memset(over.data, 0x33, 32);
        r.t.Send(r.GetDataFor(over));   // the 51st slot, a REAL getdata: refused and scored 2 (R2j: the fallback itself is unscored)
        o.score_after_extra = r.t.Score();
        o.ok = GetTime() - t0 <= 1;   // the 1 s limiter window did not roll over mid-arm
        return o;
    };
    Obs o = run();
    for (int attempt = 0; !o.ok && attempt < 4; ++attempt) o = run();
    BOOST_REQUIRE_MESSAGE(o.ok, "could not complete the arm inside one limiter window");
    BOOST_REQUIRE_EQUAL(o.first.size(), 1u);
    BOOST_CHECK_EQUAL(o.first[0], "blocktxn");
    BOOST_REQUIRE_EQUAL(o.repeat.size(), 1u);
    BOOST_CHECK_EQUAL(o.repeat[0].first, "block");
    BOOST_CHECK_EQUAL(o.score_after_two, 0);       // charged once: 50 slots, none refused
    BOOST_CHECK_EQUAL(o.score_after_extra, 2);     // the 51st is over the limit
}

// Item 4c. An out-of-range index leaves NO served record: the score stays 100 and nothing is sent,
// and a following valid request for the same hash is served as a blocktxn (not routed as a repeat).
BOOST_AUTO_TEST_CASE(r2h_out_of_range_index_leaves_no_record)
{
    ServeRig r(10);
    BOOST_CHECK(r.t.Send(r.Request(1, 20)));            // index 20 of a 10-tx block
    BOOST_CHECK_EQUAL(r.t.Score(), 100);
    BOOST_CHECK(r.DrainCommands().empty());
    BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));             // valid
    const std::vector<std::string> cmds = r.DrainCommands();
    BOOST_REQUIRE_EQUAL(cmds.size(), 1u);
    BOOST_CHECK_EQUAL(cmds[0], "blocktxn");
    BOOST_CHECK_EQUAL(r.getdata_calls, 0);
    BOOST_CHECK(r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));   // recorded only now
}

// Item 4c. An enqueue failure leaves no record; once the peer is connected the same request is
// served as a blocktxn. NETH-1 R2l: the failure is induced AFTER admission, as in production (a
// peer that is not live is refused at admission and never reaches the enqueue): the peer is live
// at the request, and its node leaves the connection manager at the rate-charge site (after the
// admission check, before the read and the enqueue), so PushMessage reports failure.
BOOST_AUTO_TEST_CASE(r2h_enqueue_failure_leaves_no_record)
{
    ServeRig r(10);
    ServeRig::ResetDbReads();
    CConnman* cm = r.ctx.connman.get();
    const int pid = r.t.peer_id;
    bool fired = false;
    SetTestGetDataSiteCallback(kGetDataFaultRateCharge, [&fired, cm, pid] {
        fired = true;
        NethRemoveNode(*cm, pid);
    });
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    SetTestGetDataSiteCallback(0, nullptr);
    BOOST_CHECK_MESSAGE(fired, "the node left the manager after admission");
    BOOST_CHECK_EQUAL(ServeRig::DbReads(), 1u);          // admitted and read: the failure is at the enqueue
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
    BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
    CleanupPeerRateLimitState(r.t.peer_id);
    NethAddNode(*r.ctx.connman, r.t.peer_id);
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    const std::vector<std::string> cmds = r.DrainCommands();
    BOOST_REQUIRE_EQUAL(cmds.size(), 1u);
    BOOST_CHECK_EQUAL(cmds[0], "blocktxn");              // served, not routed as a repeat
    BOOST_CHECK_EQUAL(r.getdata_calls, 0);
    BOOST_CHECK(r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
}

// Item 3. A serving-handler exception is a local fault. ProcessMessage returns false, but the
// requester is not scored, so CConnman::ProcessQueuedMessage (which disconnects only over the ban
// threshold, source-pinned below) keeps the peer. The peer is still known to the manager.
BOOST_AUTO_TEST_CASE(r2h_handler_exception_keeps_the_peer)
{
    // NETH-1 R2i: EXECUTES the real CConnman::ProcessQueuedMessage (its disconnect rule is run,
    // not source-pinned): the queued getblocktxn reaches the throwing handler through the real
    // processor, the call returns false, the requester is not scored and its node stays live.
    ParseProbe t;
    CConnman cm;
    cm.SetTestPeerManager(t.p.pm);
    cm.SetTestMsgProcessor(t.p.proc);
    CNode* node = NethAddNode(cm, t.peer_id);
    BOOST_REQUIRE(node != nullptr);
    t.p.proc.SetGetBlockTxnHandler([&](int, const BlockTransactionsRequest&) {
        throw std::runtime_error("block database read failed");
    });
    const CNetMessage m = RawGbt(1, {0});
    BOOST_CHECK(!cm.TestProcessQueuedMessage(t.peer_id, "getblocktxn", m.payload));
    BOOST_CHECK_EQUAL(t.Score(), 0);
    BOOST_CHECK(t.p.pm.GetPeer(t.peer_id) != nullptr);
    BOOST_CHECK(!node->fDisconnect.load());
    BOOST_CHECK(cm.IsNodeLive(t.peer_id));
    // Control: the same path DOES disconnect a peer scored over the ban threshold, so the
    // assertions above can fail.
    t.p.proc.SetGetBlockTxnHandler([&](int pid, const BlockTransactionsRequest&) {
        t.p.pm.Misbehaving(pid, 101, MisbehaviorType::PARSE_FAILURE);
        throw std::runtime_error("scored then threw");
    });
    BOOST_CHECK(!cm.TestProcessQueuedMessage(t.peer_id, "getblocktxn", m.payload));
    BOOST_CHECK(node->fDisconnect.load());
    BOOST_CHECK(!cm.IsNodeLive(t.peer_id));
}

// Item 4d. The locator parser's own bound, with the size row bypassed (the parser is called
// directly): 33 hashes accepted, 34 refused and scored.
BOOST_AUTO_TEST_CASE(r2h_locator_parser_bound_isolated_from_the_size_row)
{
    auto payload = [](size_t n) {
        std::vector<uint8_t> b;
        b.push_back(static_cast<uint8_t>(n));            // CompactSize < 253
        b.resize(1 + n * 32 + 32, 0x44);                 // locator hashes + stop hash
        return b;
    };
    {
        ParseProbe t;
        CDataStream s(payload(NetProtocol::MAX_LOCATOR_HASHES));
        BOOST_CHECK(NethParserTestAccess::GetHeaders(t.p.proc, t.peer_id, s));
        BOOST_CHECK_EQUAL(t.gh_calls, 1);
        BOOST_CHECK_EQUAL(t.gh_locator, NetProtocol::MAX_LOCATOR_HASHES);
        BOOST_CHECK_EQUAL(t.Score(), 0);
    }
    {
        ParseProbe t;
        CDataStream s(payload(NetProtocol::MAX_LOCATOR_HASHES + 1));
        BOOST_CHECK(!NethParserTestAccess::GetHeaders(t.p.proc, t.peer_id, s));
        BOOST_CHECK_EQUAL(t.gh_calls, 0);
        BOOST_CHECK_GT(t.Score(), 0);
    }
}

// Item 4e / NETH-1 R2i. DECLARED (shared limiter): the getblocktxn rate gate is the getdata
// limiter, so a peer that has just filled its 50/s getdata window and then sends a first-time
// getblocktxn in the same window has that request REFUSED BEFORE ANY READ, with score 0 (the
// getdata path's own over-limit score is unchanged). This pins the actual outcome. The arm is deterministic: it is repeated if the 1 s real-time
// window rolled over mid-arm (there is no mock clock).
BOOST_AUTO_TEST_CASE(r2h_mixed_traffic_getdata_burst_then_getblocktxn_is_refused_unscored)
{
    struct Obs { size_t replies = 99; int score = -1; bool ok = false; };
    auto run = [&]() {
        Obs o;
        ServeRig r(10);
        const int64_t t0 = GetTime();
        for (int i = 0; i < 50; ++i) {
            uint256 other;
            std::memset(other.data, 0x41, 32);
            other.data[0] = static_cast<uint8_t>(i);
            r.t.p.proc.ServeBlockViaGetData(r.t.peer_id, other);
        }
        r.t.Send(r.Request(3, 0));
        o.replies = r.DrainReplies();
        o.score = r.t.Score();
        o.ok = GetTime() - t0 <= 1;
        return o;
    };
    Obs o = run();
    for (int attempt = 0; !o.ok && attempt < 4; ++attempt) o = run();
    BOOST_REQUIRE_MESSAGE(o.ok, "could not complete the arm inside one limiter window");
    BOOST_CHECK_EQUAL(o.replies, 0u);
    BOOST_CHECK_EQUAL(o.score, 0);   // refused, score 0
}

// The two node mains register the shared handler and nothing else.
BOOST_AUTO_TEST_CASE(r2d_node_mains_register_the_shared_getblocktxn_handler_source_pin)
{
    for (const char* rel : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string t = ReadFile(FindSrcDir() / "node" / rel);
        const size_t a = t.find("message_processor.SetGetBlockTxnHandler(");
        BOOST_REQUIRE_MESSAGE(a != std::string::npos, rel);
        const size_t c = t.find("HandleGetBlockTxn(g_node_context, blockchain, peer_id, req);", a);
        BOOST_CHECK_MESSAGE(c != std::string::npos && c - a < 400, rel);
        BOOST_CHECK_EQUAL(CountOf(t, "SetGetBlockTxnHandler("), 1u);
        BOOST_CHECK_EQUAL(CountOf(t, "CreateBlockTxnMessage("), 0u);   // serving lives in one place
    }
}

// ---------------------------------------------------------------------------
// NETH-1 R2i.
// ---------------------------------------------------------------------------

// Item 1. Both node mains register the SHARED production getdata handler and nothing else
// serves blocks; the block-serving body lives in block_processing.cpp only.
BOOST_AUTO_TEST_CASE(r2i_node_mains_register_the_shared_getdata_handler_source_pin)
{
    for (const char* rel : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string t = ReadFile(FindSrcDir() / "node" / rel);
        const size_t a = t.find("message_processor.SetGetDataHandler(");
        BOOST_REQUIRE_MESSAGE(a != std::string::npos, rel);
        const size_t c = t.find("HandleGetData(g_node_context, blockchain, peer_id, requested_items);", a);
        BOOST_CHECK_MESSAGE(c != std::string::npos && c - a < 400, rel);
        BOOST_CHECK_EQUAL(CountOf(t, "SetGetDataHandler("), 1u);
        BOOST_CHECK_EQUAL(CountOf(t, "requested unknown block"), 0u);   // the serving body lives in one place
    }
    const std::string bp = ReadFile(FindSrcDir() / "node" / "block_processing.cpp");
    BOOST_CHECK_EQUAL(CountOf(bp, "requested unknown block"), 1u);
}

// Item 1. The production handler: a stored block is pushed as the real block message; an unknown
// hash and a non-block inv push nothing.
BOOST_AUTO_TEST_CASE(r2i_shared_getdata_handler_serves_stored_block_only)
{
    ServeRig r(10);
    std::vector<NetProtocol::CInv> items;
    items.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, r.h));
    HandleGetData(r.ctx, r.db, r.t.peer_id, items);
    auto msgs = r.DrainMessages();
    BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
    r.ExpectFullBlock(msgs[0], 10);
    {   // unknown block hash
        uint256 unknown;
        std::memset(unknown.data, 0x66, 32);
        std::vector<NetProtocol::CInv> u;
        u.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, unknown));
        HandleGetData(r.ctx, r.db, r.t.peer_id, u);
        BOOST_CHECK(r.DrainMessages().empty());
    }
    {   // several items in one request: an unknown hash and a tx inv in front do not stop the stored block being served
        uint256 unknown;
        std::memset(unknown.data, 0x67, 32);
        std::vector<NetProtocol::CInv> many;
        many.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, unknown));
        many.push_back(NetProtocol::CInv(NetProtocol::MSG_TX_INV, r.h));
        many.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, r.h));
        HandleGetData(r.ctx, r.db, r.t.peer_id, many);
        const auto got = r.DrainMessages();
        BOOST_REQUIRE_EQUAL(got.size(), 1u);
        r.ExpectFullBlock(got[0], 10);
    }
    {   // a non-block inventory type is ignored even when the hash is stored
        std::vector<NetProtocol::CInv> tx;
        tx.push_back(NetProtocol::CInv(NetProtocol::MSG_TX_INV, r.h));
        HandleGetData(r.ctx, r.db, r.t.peer_id, tx);
        BOOST_CHECK(r.DrainMessages().empty());
    }
    {   // no connection manager: nothing to push with, no crash
        r.ctx.connman.reset();
        HandleGetData(r.ctx, r.db, r.t.peer_id, items);
    }
}

// Item 3, blocktxn record. Teardown (node detached, then CleanupPeerRateLimitState) lands
// between the successful enqueue and the record: the record must not leave state for the reaped
// peer. Controls: a live peer's record is kept, and so is a record with no connman to ask.
BOOST_AUTO_TEST_CASE(r2i_record_after_teardown_does_not_resurrect_peer_state)
{
    ServeRig r(10);
    BOOST_REQUIRE(static_cast<bool>(r.ServerNode()));
    // control: live peer
    r.t.p.proc.RecordBlockTxnServed(r.t.peer_id, r.h, r.ctx.connman.get());
    BOOST_CHECK(r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
    CleanupPeerRateLimitState(r.t.peer_id);
    BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
    // control: no connman to ask (null) -> recorded as before
    r.t.p.proc.RecordBlockTxnServed(r.t.peer_id, r.h, nullptr);
    BOOST_CHECK(r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
    CleanupPeerRateLimitState(r.t.peer_id);
    // teardown between the enqueue and the record: fDisconnect set (reaper), cleanup ran
    {
        auto sn = r.ServerNode();
        sn->MarkDisconnect();
    }
    CleanupPeerRateLimitState(r.t.peer_id);
    r.t.p.proc.RecordBlockTxnServed(r.t.peer_id, r.h, r.ctx.connman.get());
    BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
    // a node already removed from the manager (the post-DisconnectNodes state) behaves the same
    ServeRig r2(10, 20, 20, /*add_node=*/false);
    r2.t.p.proc.RecordBlockTxnServed(r2.t.peer_id, r2.h, r2.ctx.connman.get());
    BOOST_CHECK(!r2.t.p.proc.IsBlockServedToPeer(r2.t.peer_id, r2.h));
}

// Item 3, getdata record (the same pattern pre-exists in ProcessGetDataMessage's post-serve
// record). The serving handler tears the peer down mid-request; the record that follows must
// leave nothing behind. The control run (no teardown) must be recorded.
BOOST_AUTO_TEST_CASE(r2i_getdata_record_after_teardown_does_not_resurrect_peer_state)
{
    struct ConnmanSwap {
        std::unique_ptr<CConnman> saved;
        ConnmanSwap() { saved = std::move(g_node_context.connman); g_node_context.connman = std::make_unique<CConnman>(); }
        ~ConnmanSwap() { g_node_context.connman = std::move(saved); }
    } swap;
    ParseProbe t;
    CleanupPeerRateLimitState(t.peer_id);
    CNode* node = NethAddNode(*g_node_context.connman, t.peer_id);
    BOOST_REQUIRE(node != nullptr);
    uint256 hash;
    std::memset(hash.data, 0x77, 32);
    bool teardown = false;
    t.p.proc.SetGetDataHandler([&](int pid, const std::vector<NetProtocol::CInv>&) {
        if (!teardown) return;
        node->MarkDisconnect();            // the reaper's first step ...
        CleanupPeerRateLimitState(pid);    // ... and OnPeerDisconnected's erase
    });
    BOOST_CHECK(t.p.proc.ServeBlockViaGetData(t.peer_id, hash));   // control: nothing torn down
    BOOST_CHECK(t.p.proc.IsBlockServedToPeer(t.peer_id, hash));
    CleanupPeerRateLimitState(t.peer_id);
    teardown = true;
    BOOST_CHECK(t.p.proc.ServeBlockViaGetData(t.peer_id, hash));
    BOOST_CHECK(!t.p.proc.IsBlockServedToPeer(t.peer_id, hash));   // not resurrected
    CleanupPeerRateLimitState(t.peer_id);
}

// Item 3, blocktxn record through the PRODUCTION handler (HandleGetBlockTxn). The twin of the
// getdata arm above: the peer is torn down (fDisconnect set by the reaper, per-peer state
// erased) before the handler's record runs, while the enqueue still succeeds (the node is still
// in the manager). Nothing may be left behind for the dead peer. The control, a live peer, must
// be recorded, so the assertion cannot pass by the record never happening.
BOOST_AUTO_TEST_CASE(r2i_blocktxn_record_after_teardown_does_not_resurrect_peer_state)
{
    {   // control: live peer, the production handler records the served blocktxn
        ServeRig r(10);
        BOOST_REQUIRE(static_cast<bool>(r.ServerNode()));
        BOOST_CHECK(r.t.Send(r.Request(10, 0)));
        BOOST_CHECK_EQUAL(r.DrainCommands().size(), 1u);
        BOOST_CHECK(r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
        CleanupPeerRateLimitState(r.t.peer_id);
    }
    {   // teardown ahead of the record: reply still enqueued, served state absent afterwards.
        // R2k: a peer already gone at the request is refused at admission, so the teardown is
        // landed MID-REQUEST, at the rate-charge site (after admission, before the enqueue).
        ServeRig r(10);
        auto n = r.ServerNode();
        BOOST_REQUIRE(static_cast<bool>(n));
        const int pid = r.t.peer_id;
        SetTestGetDataSiteCallback(kGetDataFaultRateCharge, [&n, pid] {
            n->MarkDisconnect();               // the reaper's first step
            CleanupPeerRateLimitState(pid);    // ... and OnPeerDisconnected's erase
        });
        BOOST_CHECK(r.t.Send(r.Request(10, 0)));
        SetTestGetDataSiteCallback(0, nullptr);
        BOOST_CHECK(!r.ctx.connman->IsNodeLive(r.t.peer_id));
        BOOST_CHECK_EQUAL(r.DrainCommands().size(), 1u);   // the enqueue did succeed
        BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));   // not resurrected
        CleanupPeerRateLimitState(r.t.peer_id);
    }
}

// Item 3, source pins: the two record sites route through the release check, and the check runs
// AFTER the record and outside cs_served_blocks (it takes cs_vNodes, which sits above the
// rate-limit mutexes).
BOOST_AUTO_TEST_CASE(r2i_peer_lifetime_release_source_pin)
{
    const std::string bp = ReadFile(FindSrcDir() / "node" / "block_processing.cpp");
    BOOST_CHECK(bp.find("RecordBlockTxnServed(peer_id, req.blockhash, ctx.connman.get())") != std::string::npos);
    const std::string n = ReadFile(FindSrcDir() / "net" / "net.cpp");
    // R2j: both serving paths hold the all-exit scope guard as their first statement, and the
    // guard's destructor is the release call.
    const size_t g = n.find("bool CNetMessageProcessor::ProcessGetDataMessage(int peer_id, CDataStream& stream, bool from_getblocktxn) {");
    BOOST_REQUIRE(g != std::string::npos);
    const size_t gs = n.find("ServedStateReleaseScope release_scope(peer_id, g_node_context.connman.get());", g);
    BOOST_CHECK(gs != std::string::npos && gs - g < 1600);
    // R2k: live-node admission precedes the guard (a refused peer created nothing to release).
    const size_t gadm = n.find("PeerAdmittedForServing(peer_id, g_node_context.connman.get())", g);
    BOOST_CHECK(gadm != std::string::npos && gadm < gs);
    // NETH-2: the resumed-backlog path (ProcessPendingGetData) holds the same guard, after the same admission.
    BOOST_CHECK_EQUAL(CountOf(n, "ServedStateReleaseScope release_scope("), 2u);
    const size_t hg = bp.find("void HandleGetBlockTxn(NodeContext& ctx, CBlockchainDB& db, int peer_id,");
    BOOST_REQUIRE(hg != std::string::npos);
    const size_t hs = bp.find("ServedStateReleaseScope release_scope(peer_id, ctx.connman.get());", hg);
    BOOST_CHECK(hs != std::string::npos && hs - hg < 1400);
    const size_t hadm = bp.find("PeerAdmittedForServing(peer_id, ctx.connman.get())", hg);
    BOOST_CHECK(hadm != std::string::npos && hadm < hs);
    const std::string nh = ReadFile(FindSrcDir() / "net" / "net.h");
    BOOST_CHECK(nh.find("try { ReleaseServedStateIfPeerGone(m_peer_id, m_connman); } catch (...) {}") != std::string::npos);
    const size_t f = n.find("void ReleaseServedStateIfPeerGone(int peer_id, const CConnman* connman) {");
    BOOST_REQUIRE(f != std::string::npos);
    const size_t fe = n.find("\n}\n", f);
    BOOST_REQUIRE(fe != std::string::npos);
    const std::string body = n.substr(f, fe - f);
    BOOST_CHECK(body.find("IsNodeLive(peer_id)") != std::string::npos);
    BOOST_CHECK(body.find("CleanupPeerRateLimitState(peer_id)") != std::string::npos);
    BOOST_CHECK(body.find("lock_guard") == std::string::npos && body.find("unique_lock") == std::string::npos);   // takes no lock itself
    const size_t rb = n.find("void CNetMessageProcessor::RecordBlockTxnServed(");
    BOOST_REQUIRE(rb != std::string::npos);
    const size_t rbe = n.find("\n}\n", rb);
    const std::string rbody = n.substr(rb, rbe - rb);
    // the release is called after (outside) the lock_guard's block
    const size_t lg = rbody.find("lock_guard");
    const size_t close_scope = rbody.find("\n    }\n", lg);
    const size_t rel = rbody.find("ReleaseServedStateIfPeerGone(peer_id, connman);");
    BOOST_REQUIRE(lg != std::string::npos && close_scope != std::string::npos && rel != std::string::npos);
    BOOST_CHECK(rel > close_scope);
}

// ---------------------------------------------------------------------------
// NETH-1 R2j.
// ---------------------------------------------------------------------------

namespace {

// `n` real getdata messages for distinct unknown block hashes: `n` limiter slots, no reply, no score.
void FillGetDataSlots(ServeRig& r, int n)
{
    for (int i = 0; i < n; ++i) {
        uint256 other;
        std::memset(other.data, 0x61, 32);
        other.data[0] = static_cast<uint8_t>(i);
        BOOST_REQUIRE(r.t.Send(r.GetDataFor(other)));
    }
    BOOST_REQUIRE_EQUAL(r.t.Score(), 0);
}

// Teardown as the reaper performs it: fDisconnect set, then the per-peer state erased.
void TearDownPeer(ServeRig& r)
{
    auto n = r.ServerNode();
    BOOST_REQUIRE(static_cast<bool>(n));
    n->MarkDisconnect();
    CleanupPeerRateLimitState(r.t.peer_id);
    BOOST_REQUIRE(!r.ctx.connman->IsNodeLive(r.t.peer_id));
    BOOST_REQUIRE(!PeerServingStateExistsForTest(r.t.peer_id));
}

enum class FallbackArm { Deep, NullTip, Repeat };

ServeRig* MakeFallbackRig(FallbackArm arm, std::unique_ptr<ServeRig>& hold, int& primed_slots)
{
    primed_slots = 0;
    if (arm == FallbackArm::Deep) {
        hold.reset(new ServeRig(10, 0, 50));          // 50 blocks deep: the full-block fallback
    } else if (arm == FallbackArm::NullTip) {
        hold.reset(new ServeRig(10));
        g_chainstate.SetTipForTest(nullptr);          // no tip to measure from: the fallback
    } else {
        hold.reset(new ServeRig(10));
        BOOST_REQUIRE(hold->t.Send(hold->Request(3, 0)));   // first request: a blocktxn, one slot
        BOOST_REQUIRE_EQUAL(hold->DrainCommands().size(), 1u);
        primed_slots = 1;                              // the next getblocktxn is a repeat: the fallback
    }
    return hold.get();
}

} // namespace

// Item 1. A getblocktxn-originated serve that meets the shared limiter is refused UNSCORED on EVERY
// fallback arm (deep, null-tip, repeat), and is charged exactly once. getdata's own score is
// unchanged. Phase A: with the limiter full, the fallback is refused with no reply and no score.
// Phase B: one slot left, the fallback is served and consumes exactly that one slot, so the next
// real getdata (a distinct request) is over the limit and scores 2.
BOOST_AUTO_TEST_CASE(r2j_fallback_over_limit_is_unscored_on_every_arm_and_charged_once)
{
    for (FallbackArm arm : {FallbackArm::Deep, FallbackArm::NullTip, FallbackArm::Repeat}) {
        struct Obs { size_t replies = 99; int score = -1; size_t reads = 99; bool ok = false; };
        auto at_limit = [&]() {
            Obs o;
            const int64_t t0 = GetTime();
            std::unique_ptr<ServeRig> hold;
            int primed = 0;
            ServeRig& r = *MakeFallbackRig(arm, hold, primed);
            FillGetDataSlots(r, 50 - primed);
            ServeRig::ResetDbReads();
            r.t.Send(r.Request(3, 0));
            o.replies = r.DrainReplies();
            o.score = r.t.Score();
            o.reads = ServeRig::DbReads();
            o.ok = GetTime() - t0 <= 1;
            return o;
        };
        Obs a = at_limit();
        for (int attempt = 0; !a.ok && attempt < 4; ++attempt) a = at_limit();
        BOOST_REQUIRE_MESSAGE(a.ok, "arm " << static_cast<int>(arm) << ": could not finish inside one limiter window");
        BOOST_CHECK_MESSAGE(a.replies == 0u, "arm " << static_cast<int>(arm) << ": refused, no reply");
        BOOST_CHECK_MESSAGE(a.score == 0, "arm " << static_cast<int>(arm) << ": refused unscored");
        BOOST_CHECK_MESSAGE(a.reads == 0u, "arm " << static_cast<int>(arm) << ": refused before any read");

        struct ObsB { size_t blocks = 99; int serve_score = -1; int next_score = -1; bool ok = false; };
        auto one_slot = [&]() {
            ObsB o;
            const int64_t t0 = GetTime();
            std::unique_ptr<ServeRig> hold;
            int primed = 0;
            ServeRig& r = *MakeFallbackRig(arm, hold, primed);
            FillGetDataSlots(r, 49 - primed);
            r.t.Send(r.Request(3, 0));
            const auto msgs = r.DrainMessages();
            o.blocks = msgs.size();
            if (msgs.size() == 1u) r.ExpectFullBlock(msgs[0], 10);
            o.serve_score = r.t.Score();
            uint256 over;
            std::memset(over.data, 0x62, 32);
            r.t.Send(r.GetDataFor(over));          // a real getdata: the limiter is now full
            o.next_score = r.t.Score();
            o.ok = GetTime() - t0 <= 1;
            return o;
        };
        ObsB b = one_slot();
        for (int attempt = 0; !b.ok && attempt < 4; ++attempt) b = one_slot();
        BOOST_REQUIRE_MESSAGE(b.ok, "arm " << static_cast<int>(arm) << ": could not finish inside one limiter window");
        BOOST_CHECK_MESSAGE(b.blocks == 1u, "arm " << static_cast<int>(arm) << ": served with one slot left (charged at most once)");
        BOOST_CHECK_MESSAGE(b.serve_score == 0, "arm " << static_cast<int>(arm) << ": served unscored");
        BOOST_CHECK_MESSAGE(b.next_score == 2, "arm " << static_cast<int>(arm) << ": charged at least once; getdata's own score unchanged");
    }
}

// Item 2. A serving exception is a local fault: never scored, on the getdata path and on the
// getblocktxn fallback, driven through the real CConnman::ProcessQueuedMessage. A genuine parse
// failure on the same path is still scored.
BOOST_AUTO_TEST_CASE(r2j_serving_exception_is_never_scored)
{
    ServeRig r(10, 0, 50);       // deep: a getblocktxn takes the full-block fallback
    CConnman& cm = *r.ctx.connman;
    cm.SetTestPeerManager(r.t.p.pm);
    cm.SetTestMsgProcessor(r.t.p.proc);
    auto node = r.ServerNode();
    BOOST_REQUIRE(static_cast<bool>(node));
    int thrown = 0;
    r.t.p.proc.SetGetDataHandler([&](int, const std::vector<NetProtocol::CInv>&) {
        ++thrown;
        // The first call throws a std::out_of_range (the type the PARSE phase scores 20 for): a
        // serving exception of that type must still be unscored. The second is a runtime_error.
        if (thrown == 1) throw std::out_of_range("serving lookup failed");
        throw std::runtime_error("block database read failed");
    });
    {   // the getdata path
        const CNetMessage gd = r.GetDataFor(r.h);
        BOOST_CHECK(!cm.TestProcessQueuedMessage(r.t.peer_id, "getdata", gd.payload));
        BOOST_CHECK_EQUAL(thrown, 1);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
        BOOST_CHECK(!node->fDisconnect.load());
        BOOST_CHECK(cm.IsNodeLive(r.t.peer_id));
    }
    {   // the getblocktxn fallback (deep arm) reaches the same throwing handler
        const CNetMessage gb = r.Request(3, 0);
        (void)cm.TestProcessQueuedMessage(r.t.peer_id, "getblocktxn", gb.payload);
        BOOST_CHECK_EQUAL(thrown, 2);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
        BOOST_CHECK(!node->fDisconnect.load());
        BOOST_CHECK(cm.IsNodeLive(r.t.peer_id));
    }
    {   // control: a truncated getdata is a PARSE failure and is scored
        const std::vector<uint8_t> truncated = {0x01};   // one item announced, none present
        BOOST_CHECK(!cm.TestProcessQueuedMessage(r.t.peer_id, "getdata", truncated));
        BOOST_CHECK_GT(r.t.Score(), 0);
        BOOST_CHECK_EQUAL(thrown, 2);                      // it never reached the serving phase
    }
}

// Item 3. One read and one send per DISTINCT item per request: 50,000 copies of one hash are one
// read and one send (getdata path), and repeats of an already-served hash collapse to one re-send.
BOOST_AUTO_TEST_CASE(r2j_duplicate_hashes_in_one_getdata_are_one_read_one_send)
{
    ServeRig r(10);
    {   // 50,000 copies of the stored block: one read, one send, one handler item
        std::vector<NetProtocol::CInv> many(NetProtocol::MAX_INV_SIZE, NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, r.h));
        BOOST_REQUIRE_EQUAL(many.size(), 50000u);
        const CNetMessage m = r.t.p.proc.CreateGetDataMessage(many);
        ServeRig::ResetDbReads();
        BOOST_CHECK(r.t.Send(m));
        const size_t reads = ServeRig::DbReads();
        const auto msgs = r.DrainMessages();
        BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
        BOOST_CHECK_EQUAL(reads, 1u);
        BOOST_CHECK_EQUAL(r.getdata_calls, 1);
        BOOST_CHECK_EQUAL(r.getdata_items, 1u);
        r.ExpectFullBlock(msgs[0], 10);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
        // the same 50,000-copy request again: the hash is now served, so at most the one free
        // re-send, not 50,000
        ServeRig::ResetDbReads();
        BOOST_CHECK(r.t.Send(m));
        BOOST_CHECK_EQUAL(ServeRig::DbReads(), 1u);
        BOOST_CHECK_EQUAL(r.DrainMessages().size(), 1u);
        BOOST_CHECK_EQUAL(r.getdata_items, 2u);
        // and a third one, inside the per-hash cooldown, reads and sends nothing
        ServeRig::ResetDbReads();
        BOOST_CHECK(r.t.Send(m));
        BOOST_CHECK_EQUAL(ServeRig::DbReads(), 0u);
        BOOST_CHECK_EQUAL(r.DrainMessages().size(), 0u);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
    }
    {   // interleaved copies of two items are two items, first-occurrence order kept
        ServeRig r2(10);
        uint256 unknown;
        std::memset(unknown.data, 0x63, 32);
        std::vector<NetProtocol::CInv> mix;
        for (int i = 0; i < 1000; ++i) {
            mix.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, unknown));
            mix.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, r2.h));
        }
        ServeRig::ResetDbReads();
        BOOST_CHECK(r2.t.Send(r2.t.p.proc.CreateGetDataMessage(mix)));
        BOOST_CHECK_EQUAL(r2.getdata_items, 2u);
        BOOST_CHECK(r2.getdata_first_hash == unknown);         // the first occurrence leads
        BOOST_CHECK_EQUAL(ServeRig::DbReads(), 2u);            // R2k: attempts: the unknown key and the stored block, once each
        BOOST_CHECK_EQUAL(r2.DrainMessages().size(), 1u);
    }
}

// Item 5a. Admission happens before any block-database read: a refusal (limiter, cooldown) is a
// zero-read outcome on every path, and the controls (admitted requests) each read exactly once,
// so the counter can fail. "Reads" are completed ReadBlock calls of the stored block.
BOOST_AUTO_TEST_CASE(r2j_admission_precedes_any_read)
{
    // Each arm builds its own rig and must finish inside one limiter window (no mock clock): it is
    // repeated if the 1 s window rolled over mid-arm.
    auto reads_within_window = [](const std::function<size_t()>& arm) {
        for (int attempt = 0; attempt < 5; ++attempt) {
            const int64_t t0 = GetTime();
            const size_t v = arm();
            if (GetTime() - t0 <= 1) return v;
        }
        BOOST_FAIL("could not finish an arm inside one limiter window");
        return size_t(0);
    };
    // getdata over the limit
    BOOST_CHECK_EQUAL(reads_within_window([] {
        ServeRig r(10);
        FillGetDataSlots(r, 50);
        ServeRig::ResetDbReads();
        r.t.Send(r.GetDataFor(r.h));
        return ServeRig::DbReads();
    }), 0u);
    // first-time within-depth getblocktxn over the limit
    BOOST_CHECK_EQUAL(reads_within_window([] {
        ServeRig r(10);
        FillGetDataSlots(r, 50);
        ServeRig::ResetDbReads();
        r.t.Send(r.Request(3, 0));
        return ServeRig::DbReads();
    }), 0u);
    // deep fallback over the limit
    BOOST_CHECK_EQUAL(reads_within_window([] {
        ServeRig r(10, 0, 50);
        FillGetDataSlots(r, 50);
        ServeRig::ResetDbReads();
        r.t.Send(r.Request(3, 0));
        return ServeRig::DbReads();
    }), 0u);
    // controls: admitted requests each read the block exactly once, so the counter can fail
    BOOST_CHECK_EQUAL(reads_within_window([] {
        ServeRig r(10);
        ServeRig::ResetDbReads();
        r.t.Send(r.Request(3, 0));
        return ServeRig::DbReads();
    }), 1u);
    BOOST_CHECK_EQUAL(reads_within_window([] {
        ServeRig r(10);
        ServeRig::ResetDbReads();
        r.t.Send(r.GetDataFor(r.h));
        return ServeRig::DbReads();
    }), 1u);
    {   // a re-request inside the per-hash cooldown reads nothing (the first re-send is free)
        ServeRig r(10);
        r.t.Send(r.GetDataFor(r.h));                  // served
        r.t.Send(r.GetDataFor(r.h));                  // the free re-send
        ServeRig::ResetDbReads();
        for (int i = 0; i < 5; ++i) r.t.Send(r.GetDataFor(r.h));
        BOOST_CHECK_EQUAL(ServeRig::DbReads(), 0u);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
    }
}

// Item 5b. Distinct-transaction fixture: the blocktxn carries exactly the transactions at the
// requested indexes, in request order. With identical transactions a wrong-index selection is
// invisible; here every transaction differs.
BOOST_AUTO_TEST_CASE(r2j_blocktxn_carries_the_requested_distinct_transactions)
{
    const CBlock blk = BlockOfDistinctTxs(12);
    std::vector<CTransaction> all;
    BOOST_REQUIRE(DeserializeTransactionsFromVtx(blk.vtx, all));
    BOOST_REQUIRE_EQUAL(all.size(), 12u);
    for (size_t i = 0; i < all.size(); ++i)
        for (size_t j = i + 1; j < all.size(); ++j)
            BOOST_REQUIRE_MESSAGE(all[i].Serialize() != all[j].Serialize(), "fixture tx " << i << " == tx " << j);
    const std::vector<std::vector<uint16_t>> sets = {{0}, {11}, {3, 7, 9}, {1, 2, 4, 8}, {0, 11}, {5}};
    for (const auto& set : sets) {
        ServeRig r(12);    // a fresh rig per set: a second request for the same hash is a repeat
        BlockTransactionsRequest rq;
        rq.blockhash = r.h;
        rq.indexes = set;
        BOOST_CHECK(r.t.Send(r.t.p.proc.CreateGetBlockTxnMessage(rq)));
        const auto msgs = r.DrainMessages();
        BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
        BOOST_REQUIRE_EQUAL(msgs[0].first, "blocktxn");
        BOOST_REQUIRE(r.req.Send(CNetMessage("blocktxn", msgs[0].second)));
        BOOST_CHECK(r.req.last_blocktxn.blockhash == r.h);
        BOOST_REQUIRE_EQUAL(r.req.last_blocktxn.txn.size(), set.size());
        for (size_t k = 0; k < set.size(); ++k)
            BOOST_CHECK_MESSAGE(r.req.last_blocktxn.txn[k].Serialize() == all[set[k]].Serialize(),
                                "reply slot " << k << " must be tx " << set[k]);
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
    }
}

// Item 4. The scope guard releases served state on EVERY exit, not only on a successful record.
// Teardown has run (fDisconnect set, state erased) before the request is handled, as if it had
// landed after the caller's liveness check. Each failure exit below creates per-peer state before
// it fails; none may leave any behind. The paired live-peer control runs the SAME request and
// must leave state (so the probe can see it).
BOOST_AUTO_TEST_CASE(r2j_every_serving_exit_releases_state_for_a_reaped_peer)
{
    struct Arm {
        const char* name;
        bool deep;                                    // 50 blocks deep: a getblocktxn takes the full-block fallback
        bool global_connman;                          // ProcessGetDataMessage asks g_node_context.connman (production: ctx IS g_node_context)
        std::function<void(ServeRig&)> setup;
        std::function<void(ServeRig&)> act;
    };
    auto throwing_handler = [](ServeRig& r) {
        r.t.p.proc.SetGetDataHandler([](int, const std::vector<NetProtocol::CInv>&) { throw std::runtime_error("serve failed"); });
    };
    std::vector<Arm> arms;
    arms.push_back({"getblocktxn out-of-range index", false, false,
        [](ServeRig&) {},
        [](ServeRig& r) { r.t.Send(r.Request(1, 20)); }});
    arms.push_back({"getblocktxn failed read", false, false,
        [](ServeRig& r) { BOOST_REQUIRE(r.db.EraseBlock(r.h)); },
        [](ServeRig& r) { r.t.Send(r.Request(3, 0)); }});
    arms.push_back({"getdata parse failure", false, true,
        [](ServeRig&) {},
        [](ServeRig& r) { r.t.Send(CNetMessage("getdata", std::vector<uint8_t>{0x01})); }});
    arms.push_back({"getdata serving exception", false, true,
        throwing_handler,
        [](ServeRig& r) { r.t.Send(r.GetDataFor(r.h)); }});
    arms.push_back({"getblocktxn fallback serving exception", true, false,
        throwing_handler,
        [](ServeRig& r) { r.t.Send(r.Request(3, 0)); }});
    // The rig owns its connman in ctx; ProcessGetDataMessage reads the process-wide one. For the
    // getdata arms hand the rig's connman to the global for the duration of the request, as in production.
    struct GlobalConnman {
        ServeRig& r;
        std::unique_ptr<CConnman> saved;
        explicit GlobalConnman(ServeRig& rig) : r(rig), saved(std::move(g_node_context.connman)) {
            g_node_context.connman = std::move(r.ctx.connman);
        }
        ~GlobalConnman() {
            r.ctx.connman = std::move(g_node_context.connman);
            g_node_context.connman = std::move(saved);
        }
    };
    auto act = [](const Arm& a, ServeRig& r) {
        if (a.global_connman) { GlobalConnman g(r); a.act(r); }
        else a.act(r);
    };
    for (const Arm& arm : arms) {
        {   // control: live peer, the same exit leaves its (rate) state in place, so the probe can see it
            ServeRig r(10, arm.deep ? 0 : 20, arm.deep ? 50 : 20);
            arm.setup(r);
            act(arm, r);
            BOOST_CHECK_MESSAGE(PeerServingStateExistsForTest(r.t.peer_id), arm.name << ": live-peer control keeps its state");
        }
        {   // reaped peer: nothing is left behind
            ServeRig r(10, arm.deep ? 0 : 20, arm.deep ? 50 : 20);
            arm.setup(r);
            // R2k: a peer already gone at the request is refused at admission (separate test), so
            // the teardown lands MID-REQUEST at the rate-charge site: after admission, before the
            // charge creates its state, and before the exit under test runs.
            auto node = r.ServerNode();
            BOOST_REQUIRE(static_cast<bool>(node));
            const int pid = r.t.peer_id;
            bool fired = false;
            SetTestGetDataSiteCallback(kGetDataFaultRateCharge, [&fired, &node, pid] {
                fired = true;
                node->MarkDisconnect();
                CleanupPeerRateLimitState(pid);
            });
            act(arm, r);
            SetTestGetDataSiteCallback(0, nullptr);
            BOOST_CHECK_MESSAGE(fired, arm.name << ": the mid-request teardown ran");
            BOOST_CHECK_MESSAGE(!PeerServingStateExistsForTest(r.t.peer_id), arm.name << ": no state for a reaped peer");
        }
    }
}

// Item 6. HandleGetData serializes the block message for the log line only inside the verbose
// gate (PushMessage serializes once for the wire).
BOOST_AUTO_TEST_CASE(r2j_getdata_handler_serializes_only_when_verbose_source_pin)
{
    const std::string bp = ReadFile(FindSrcDir() / "node" / "block_processing.cpp");
    const size_t h = bp.find("void HandleGetData(NodeContext& ctx, CBlockchainDB& db, int peer_id,");
    BOOST_REQUIRE(h != std::string::npos);
    const size_t e = bp.find("// BIP 152 getblocktxn serving handler", h);
    BOOST_REQUIRE(e != std::string::npos);
    const std::string body = bp.substr(h, e - h);
    BOOST_CHECK_EQUAL(CountOf(body, "blockMsg.Serialize()"), 1u);
    const size_t s = body.find("blockMsg.Serialize()");
    BOOST_REQUIRE(s != std::string::npos);
    const size_t gate = body.rfind("g_verbose.load(std::memory_order_relaxed)", s);
    BOOST_REQUIRE(gate != std::string::npos);
    BOOST_CHECK(s - gate < 120);   // the serialization sits directly inside the verbose gate
}

// Item 6. The buffering invariant through the REAL receive loop (ReceiveMsgBytes over a
// loopback TCP socket): a header fragmented across chunks, messages coalesced into one
// chunk, and one recv chunk per call.
namespace {

struct RecvRig {
    Proc p;
    Wire w;
    int client = -1;
    RecvRig() {
        w.connman.SetTestPeerManager(p.pm);
        BOOST_REQUIRE(p.pm.AddPeerWithId(1));
        BOOST_REQUIRE(NethOpenLoopbackPair(w.node.get(), client));
    }
    ~RecvRig() { NethCloseSocket(client); }
    void Put(const std::vector<uint8_t>& b) { BOOST_REQUIRE(NethSendRaw(client, b.data(), b.size())); }
    // Run the receive loop until `done()` holds (event-driven, 30 s bound).
    template <class F> void Pump(F done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (!done() && std::chrono::steady_clock::now() < deadline) {
            NethReceiveMsgBytes(w.connman, w.node.get());
            if (!done()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        BOOST_REQUIRE_MESSAGE(done(), "receive loop did not reach the expected state");
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(r2d_receive_loop_fragmented_violating_header_scores_once_after_24th_byte)
{
    RecvRig r;
    const std::vector<uint8_t> h = WireHeader("ping", 9, 0);   // ping row is {8, 8}
    r.Put(std::vector<uint8_t>(h.begin(), h.begin() + 10));
    r.Pump([&] { return r.w.BufferSize() == 10; });
    BOOST_CHECK(!r.w.node->fDisconnect.load());                 // a partial header is not judged
    BOOST_CHECK_EQUAL(r.p.pm.GetMisbehaviorScore(1), 0);
    r.Put(std::vector<uint8_t>(h.begin() + 10, h.end()));
    r.Pump([&] { return r.w.node->fDisconnect.load(); });
    BOOST_CHECK_EQUAL(r.p.pm.GetMisbehaviorScore(1), 20);       // exactly one score
    BOOST_CHECK_EQUAL(r.w.BufferSize(), 0u);
    BOOST_CHECK_EQUAL(r.w.Queued(), 0u);
}

BOOST_AUTO_TEST_CASE(r2d_receive_loop_coalesced_messages_in_one_chunk)
{
    RecvRig r;
    const CNetMessage ping = r.p.proc.CreatePingMessage(7);
    std::vector<uint8_t> chunk = ping.Serialize();
    const std::vector<uint8_t> second = ping.Serialize();
    chunk.insert(chunk.end(), second.begin(), second.end());
    const std::vector<uint8_t> h = WireHeader("ping", 8, 0);
    chunk.insert(chunk.end(), h.begin(), h.begin() + 5);        // start of a third header
    r.Put(chunk);
    size_t queued = 0;
    CProcessedMsg pm;
    r.Pump([&] { while (r.w.node->PopProcessMsg(pm)) ++queued; return queued == 2; });
    BOOST_CHECK_EQUAL(r.w.BufferSize(), 5u);                    // only the partial header remains
    BOOST_CHECK(!r.w.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(r.p.pm.GetMisbehaviorScore(1), 0);
}

BOOST_AUTO_TEST_CASE(r2d_receive_loop_message_then_violating_header_in_one_chunk)
{
    RecvRig r;
    std::vector<uint8_t> chunk = r.p.proc.CreatePingMessage(7).Serialize();
    const std::vector<uint8_t> bad = WireHeader("ping", 9, 0);
    chunk.insert(chunk.end(), bad.begin(), bad.end());
    r.Put(chunk);
    r.Pump([&] { return r.w.node->fDisconnect.load(); });
    BOOST_CHECK_EQUAL(r.w.Queued(), 1u);                        // the honest one was dispatched
    BOOST_CHECK_EQUAL(r.p.pm.GetMisbehaviorScore(1), 20);       // the violation scored once
    BOOST_CHECK_EQUAL(r.w.BufferSize(), 0u);
}

// One recv chunk per call: a violating header followed by far more than a chunk of
// junk is judged after at most RECV_CHUNK bytes were received, and the rest is never read.
BOOST_AUTO_TEST_CASE(r2d_receive_loop_appends_at_most_one_chunk_before_the_verdict)
{
    RecvRig r;
    std::vector<uint8_t> chunk = WireHeader("ping", 9, 0);
    chunk.resize(24 + 3 * RECV_CHUNK, 0x5a);
    r.Put(chunk);
    r.Pump([&] { return r.w.node->fDisconnect.load(); });
    BOOST_CHECK_LE(static_cast<size_t>(r.w.node->nRecvBytes.load()), RECV_CHUNK);   // one recv, then the verdict
    BOOST_CHECK_GE(static_cast<size_t>(r.w.node->nRecvBytes.load()), 24u);
    BOOST_CHECK_EQUAL(r.p.pm.GetMisbehaviorScore(1), 20);
    BOOST_CHECK_EQUAL(r.w.BufferSize(), 0u);
}

// ---------------------------------------------------------------------------------------------
// NETH-1 R2k.
// ---------------------------------------------------------------------------------------------

namespace {
// The process-wide connman is what ProcessGetDataMessage asks for liveness (production: ctx IS
// g_node_context). Hand the rig's connman and processor to the global for the scope AND make the
// rig's serving handlers run against the global (R2l), exactly as production has it: the context
// that admission consults is the one that serves, so a live peer is admitted AND answered. While
// the hold is active the rig's own ctx has no connman (ServerNode() is null): read the replies
// after the scope ends.
struct GlobalConnmanHold {
    ServeRig& r;
    std::unique_ptr<CConnman> saved;
    CNetMessageProcessor* saved_proc;
    explicit GlobalConnmanHold(ServeRig& rig)
        : r(rig), saved(std::move(g_node_context.connman)), saved_proc(g_node_context.message_processor) {
        g_node_context.connman = std::move(r.ctx.connman);
        g_node_context.message_processor = r.ctx.message_processor;
        r.serve_ctx = &g_node_context;
    }
    ~GlobalConnmanHold() {
        r.serve_ctx = nullptr;
        r.ctx.connman = std::move(g_node_context.connman);
        g_node_context.connman = std::move(saved);
        g_node_context.message_processor = saved_proc;
    }
};
}  // namespace

// Item 1. Exception containment, one fault per site, driven through the real
// CConnman::ProcessQueuedMessage. A std::bad_alloc at the rate charge, in the PARSE phase
// (getdata reserve, getblocktxn reserve) or in the distinct-collapse (SERVE phase) is a local
// fault: unscored, node live, the handler never reached. Truncation and parse failures keep their
// scores (20 and 10); with the fault off the same request is served.
BOOST_AUTO_TEST_CASE(r2k_local_allocation_failures_are_never_scored)
{
    struct Site { int site; const char* name; bool blocktxn; };
    const Site sites[] = {
        {kGetDataFaultRateCharge, "rate charge", false},
        {kGetDataFaultParseReserve, "getdata parse reserve", false},
        {kGetDataFaultCollapse, "distinct collapse", false},
        {kGetDataFaultBlockTxnReserve, "getblocktxn parse reserve", true},
        // R2l: the rate charge on the getblocktxn arm (AdmitBlockTxnServe -> ChargeGetDataRate).
        {kGetDataFaultRateCharge, "getblocktxn rate charge", true},
    };
    for (const Site& st : sites) {
        ServeRig r(10);
        CConnman& cm = *r.ctx.connman;
        cm.SetTestPeerManager(r.t.p.pm);
        cm.SetTestMsgProcessor(r.t.p.proc);
        auto node = r.ServerNode();
        BOOST_REQUIRE(static_cast<bool>(node));
        const CNetMessage msg = st.blocktxn ? r.Request(3, 0) : r.GetDataFor(r.h);
        const char* cmd = st.blocktxn ? "getblocktxn" : "getdata";
        ServeRig::ResetDbReads();
        SetTestGetDataFaultSite(st.site);
        bool threw = false;
        try { (void)cm.TestProcessQueuedMessage(r.t.peer_id, cmd, msg.payload); }
        catch (...) { threw = true; }
        SetTestGetDataFaultSite(0);
        BOOST_CHECK_MESSAGE(!threw, st.name << ": no exception escapes the serving path");
        BOOST_CHECK_MESSAGE(r.t.Score() == 0, st.name << ": unscored, score " << r.t.Score());
        BOOST_CHECK_MESSAGE(!node->fDisconnect.load() && cm.IsNodeLive(r.t.peer_id), st.name << ": peer kept");
        BOOST_CHECK_MESSAGE(r.getdata_calls == 0, st.name << ": the handler was never reached");
        BOOST_CHECK_MESSAGE(ServeRig::DbReads() == 0u, st.name << ": no block read");
        BOOST_CHECK_MESSAGE(r.DrainMessages().empty(), st.name << ": nothing was sent");
        BOOST_CHECK_MESSAGE(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h), st.name << ": nothing recorded as served");
        // control: the fault off, the very same request is served
        BOOST_CHECK(cm.TestProcessQueuedMessage(r.t.peer_id, cmd, msg.payload));
        BOOST_CHECK_MESSAGE(!r.DrainMessages().empty(), st.name << ": control request served");
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
        CleanupPeerRateLimitState(r.t.peer_id);
    }
    {   // scores kept: truncation 20, an invalid item type 10; neither reaches the handler
        ServeRig r(10);
        CConnman& cm = *r.ctx.connman;
        cm.SetTestPeerManager(r.t.p.pm);
        cm.SetTestMsgProcessor(r.t.p.proc);
        BOOST_CHECK(!cm.TestProcessQueuedMessage(r.t.peer_id, "getdata", std::vector<uint8_t>{0x01}));
        const int truncated_score = r.t.Score();
        // R2l: exactly 10. CDataStream reads past the end with std::runtime_error, not out_of_range, so
        // a truncated getdata reaches the generic parse catch (10); the out_of_range catch (20) is not
        // reachable by a short CDataStream read.
        BOOST_CHECK_EQUAL(truncated_score, 10);      // scored as before (not a local fault)
        std::vector<NetProtocol::CInv> bad;
        bad.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, r.h));
        CNetMessage gd = r.t.p.proc.CreateGetDataMessage(bad);
        gd.payload[1] = 0x09;    // item type 9 (little endian uint32 at offset 1): out of range
        (void)cm.TestProcessQueuedMessage(r.t.peer_id, "getdata", gd.payload);
        BOOST_CHECK_EQUAL(r.t.Score(), truncated_score + 10);   // the invalid type keeps its 10
        CleanupPeerRateLimitState(r.t.peer_id);
    }
}

// Item 2. Live-node admission on both paths. A disconnect-marked peer that is still REGISTERED
// (and one already detached) is refused unscored: no limiter / dedup state is created, no block
// is read, nothing is sent. Controls: the same request from a live peer is served.
BOOST_AUTO_TEST_CASE(r2k_not_live_peer_is_refused_before_any_state_or_read)
{
    for (int arm = 0; arm < 4; ++arm) {
        const bool getdata = (arm % 2) == 0;
        const bool detached = arm >= 2;        // 0,1: registered but fDisconnect; 2,3: not in the manager
        ServeRig r(10, 20, 20, /*add_node=*/!detached);
        auto node = detached ? CNodeRef() : r.ServerNode();
        if (!detached) {
            BOOST_REQUIRE(static_cast<bool>(node));
            node->MarkDisconnect();
        }
        CleanupPeerRateLimitState(r.t.peer_id);
        BOOST_REQUIRE(!PeerServingStateExistsForTest(r.t.peer_id));
        ServeRig::ResetDbReads();
        if (getdata) {
            GlobalConnmanHold g(r);
            r.t.Send(r.GetDataFor(r.h));
        } else {
            r.t.Send(r.Request(3, 0));
        }
        BOOST_CHECK_MESSAGE(r.t.Score() == 0, "arm " << arm << ": unscored");
        BOOST_CHECK_MESSAGE(!PeerServingStateExistsForTest(r.t.peer_id), "arm " << arm << ": no serving state created");
        BOOST_CHECK_MESSAGE(ServeRig::DbReads() == 0u, "arm " << arm << ": no block read");
        BOOST_CHECK_MESSAGE(r.getdata_calls == 0, "arm " << arm << ": handler not reached");
        if (static_cast<bool>(node)) BOOST_CHECK_MESSAGE(r.DrainMessages().empty(), "arm " << arm << ": nothing sent");
        CleanupPeerRateLimitState(r.t.peer_id);
    }
    for (int arm = 0; arm < 2; ++arm) {   // controls: a live peer is served by the same call
        ServeRig r(10);
        ServeRig::ResetDbReads();
        if (arm == 0) {
            // R2l: the production shape. Admission consults g_node_context.connman and the handler
            // serves through the same g_node_context, so the live peer is admitted and answered.
            GlobalConnmanHold g(r);
            BOOST_CHECK_MESSAGE(PeerAdmittedForServing(r.t.peer_id, g_node_context.connman.get()), "control 0: admitted");
            r.t.Send(r.GetDataFor(r.h));
        } else {
            r.t.Send(r.Request(3, 0));
        }
        BOOST_CHECK_MESSAGE(ServeRig::DbReads() == 1u, "control " << arm << ": one read");
        BOOST_CHECK_MESSAGE(r.getdata_calls == (arm == 0 ? 1 : 0), "control " << arm << ": handler call count");
        const auto msgs = r.DrainMessages();          // the ACTUAL response bytes, after the hold
        BOOST_REQUIRE_MESSAGE(msgs.size() == 1u, "control " << arm << ": one reply");
        if (arm == 0) {
            r.ExpectFullBlock(msgs[0], 10);
            BOOST_CHECK_MESSAGE(r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h), "control 0: recorded after the serve");
        } else {
            BOOST_CHECK_EQUAL(msgs[0].first, "blocktxn");
        }
        BOOST_CHECK_EQUAL(r.t.Score(), 0);
        CleanupPeerRateLimitState(r.t.peer_id);
    }
}

// Item 3. getdata records a block as served only after it was served. Two failed reads in a row
// followed by an immediate retry: before the fix the first failure recorded the hash, the second
// request was a "duplicate" (approved once, cooldown started) and the third, inside the cooldown,
// was silently skipped with no read. Now nothing is recorded for a failed read, so the retry is
// read and served. Also pins the entry-level attempt counter (failed reads of a missing key count).
BOOST_AUTO_TEST_CASE(r2k_failed_getdata_read_is_not_recorded_and_immediate_retry_is_served)
{
    ServeRig r(10);
    BOOST_REQUIRE(r.db.EraseBlock(r.h));
    for (int i = 0; i < 2; ++i) {
        ServeRig::ResetDbReads();
        BOOST_CHECK(r.t.Send(r.GetDataFor(r.h)));
        BOOST_CHECK_EQUAL(ServeRig::DbReads(), 1u);                  // attempted, though the key is missing
        BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
        BOOST_CHECK_EQUAL(r.DrainMessages().size(), 0u);
    }
    BOOST_REQUIRE(r.db.WriteBlock(r.h, BlockOfDistinctTxs(10)));     // the block is back
    ServeRig::ResetDbReads();
    BOOST_CHECK(r.t.Send(r.GetDataFor(r.h)));                         // immediate retry
    BOOST_CHECK_EQUAL(ServeRig::DbReads(), 1u);
    const auto msgs = r.DrainMessages();
    BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
    r.ExpectFullBlock(msgs[0], 10);
    BOOST_CHECK(r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));    // recorded now, after the serve
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
    CleanupPeerRateLimitState(r.t.peer_id);
}

// Item 3, the enqueue arm: the block is read but the connection manager refuses the enqueue (no
// such node), so it was not served and must not be recorded as served.
BOOST_AUTO_TEST_CASE(r2k_getdata_block_that_was_not_enqueued_is_not_recorded)
{
    ServeRig r(10, 20, 20, /*add_node=*/false);
    ServeRig::ResetDbReads();
    BOOST_CHECK(r.t.Send(r.GetDataFor(r.h)));
    BOOST_CHECK_EQUAL(ServeRig::DbReads(), 1u);                      // read, but the enqueue was refused
    BOOST_CHECK_EQUAL(r.getdata_calls, 1);
    BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
    CleanupPeerRateLimitState(r.t.peer_id);
}

// Item 3, no connection manager in the handler's context: nothing can be enqueued, so the block
// that was read is not served and must not be recorded.
BOOST_AUTO_TEST_CASE(r2k_getdata_block_with_no_connman_is_not_recorded)
{
    ServeRig r(10);
    NodeContext bare;                                  // processor set, no connection manager
    bare.message_processor = &r.t.p.proc;
    r.t.p.proc.SetGetDataHandler([&r, &bare](int, const std::vector<NetProtocol::CInv>& items) {
        HandleGetData(bare, r.db, r.t.peer_id, items);
    });
    BOOST_CHECK(r.t.Send(r.GetDataFor(r.h)));
    BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
    BOOST_CHECK_EQUAL(r.DrainMessages().size(), 0u);
    CleanupPeerRateLimitState(r.t.peer_id);
}

// Item 3, the deep getblocktxn fallback arm of the same rule.
BOOST_AUTO_TEST_CASE(r2k_failed_fallback_read_is_not_recorded_and_retry_is_served)
{
    ServeRig r(10, 0, 50);
    BOOST_REQUIRE(r.db.EraseBlock(r.h));
    for (int i = 0; i < 2; ++i) {
        BOOST_CHECK(r.t.Send(r.Request(3, 0)));
        BOOST_CHECK(!r.t.p.proc.IsBlockServedToPeer(r.t.peer_id, r.h));
        BOOST_CHECK_EQUAL(r.DrainMessages().size(), 0u);
    }
    BOOST_REQUIRE(r.db.WriteBlock(r.h, BlockOfDistinctTxs(10)));
    BOOST_CHECK(r.t.Send(r.Request(3, 0)));
    const auto msgs = r.DrainMessages();
    BOOST_REQUIRE_EQUAL(msgs.size(), 1u);
    r.ExpectFullBlock(msgs[0], 10);
    BOOST_CHECK_EQUAL(r.t.Score(), 0);
    CleanupPeerRateLimitState(r.t.peer_id);
}

// Item 5. The test probe and fault seams sit behind the same test-only guard as their neighbour.
BOOST_AUTO_TEST_CASE(r2k_test_seams_are_test_only_source_pin)
{
    const std::string nh = ReadFile(FindSrcDir() / "net" / "net.h");
    const std::string guard = "#ifdef DILITHION_CONNMAN_FDSET_TEST_ACCESS\n";
    BOOST_CHECK(nh.find(guard + "bool PeerServingStateExistsForTest(int peer_id);") != std::string::npos);
    BOOST_CHECK(nh.find(guard + "void SetTestGetDataFaultSite(int site);") != std::string::npos);
    const std::string n = ReadFile(FindSrcDir() / "net" / "net.cpp");
    BOOST_CHECK(n.find(guard + "bool PeerServingStateExistsForTest(int peer_id)") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
