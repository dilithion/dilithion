// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// v4.6.0 D5 phase 2: the wire. A block / blocktxn frame is observed ONCE per arrival of bytes at the socket thread
// (CConnman::ExtractMessages -> ObserveFrameLocked -> CPeerDownloadClock::OnFrame): the credit, the stamp and the
// completion are one operation under cs_vRecv and the clock mutex. Every frame in this file goes through the real
// ExtractMessages (or, where a row needs the size refusal out of the way, through the same hook alone), against the
// process-wide download clock with the clock frozen.
#include <net/connman.h>
#include <net/node.h>
#include <net/peer_download_clock.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <core/node_context.h>
#include <net/blockencodings.h>
#include <node/block_processing.h>
#include <node/blockchain_storage.h>
#include <primitives/block.h>
#include <test/slot_clock_violation_fixture.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

void NethExtractMessages(CConnman& c, CNode* n);
void NethObserveFrame(CConnman& c, CNode* n, const std::string& cmd, uint32_t payload_size);

namespace {
using C = CPeerDownloadClock;

constexpr int32_t LEGACY_VERSION = 1;
constexpr int32_t VDF_VER = 4;   // CBlockHeader::VDF_VERSION

// Independent known-hash vectors: SHA3-256 of the explicit header bytes below, computed outside this code base.
const char* kLegacyHash = "6a46bea66e74c5a0e6034f7afeb2cc58bac58985cfc0f140dc9eb1d2e44b6a1c";   // version 1, 80 bytes
const char* kVdfHash = "21aadc9b0240e4d5bf26c17aa7f636f0560164954ad0460b83746e01dd008f58";      // version 4, 144 bytes

/// The 32 raw digest bytes of a hex string (NOT uint256S, which reverses the display order).
uint256 RawHash(const char* hex)
{
    uint256 u;
    for (int i = 0; i < 32; ++i) u.data[i] = uint8_t(std::stoi(std::string(hex + 2 * i, 2), nullptr, 16));
    return u;
}

void PutLE(std::vector<uint8_t>& v, uint32_t x) { for (int i = 0; i < 4; ++i) v.push_back(uint8_t(x >> (8 * i))); }

/// The header bytes exactly as a block frame carries them: 80 (legacy) or 144 (VDF).
std::vector<uint8_t> HeaderBytes(int32_t version, uint8_t salt = 0)
{
    std::vector<uint8_t> b;
    PutLE(b, uint32_t(version));
    b.insert(b.end(), 32, uint8_t(0x11 + salt));
    b.insert(b.end(), 32, uint8_t(0x22));
    PutLE(b, 0x5f000001u); PutLE(b, 0x1d00ffffu); PutLE(b, 0xdeadbeefu);
    if (version >= VDF_VER) { b.insert(b.end(), 32, uint8_t(0x33)); b.insert(b.end(), 32, uint8_t(0x44)); }
    return b;
}

uint256 FastHash(const std::vector<uint8_t>& hdr)
{
    CBlockHeader h;
    size_t i = 0;
    auto rd32 = [&]() { uint32_t x = 0; for (int k = 0; k < 4; ++k) x |= uint32_t(hdr[i++]) << (8 * k); return x; };
    auto rd256 = [&](uint256& u) { std::memcpy(u.data, hdr.data() + i, 32); i += 32; };
    h.nVersion = int32_t(rd32()); rd256(h.hashPrevBlock); rd256(h.hashMerkleRoot);
    h.nTime = rd32(); h.nBits = rd32(); h.nNonce = rd32();
    if (h.nVersion >= VDF_VER) { rd256(h.vdfOutput); rd256(h.vdfProofHash); }
    return h.GetFastHash();
}

/// A wire frame: 24-byte header + a payload of `payload_size` bytes starting with `prefix` (truncated / padded 0xAB).
std::vector<uint8_t> Frame(const std::string& cmd, uint32_t payload_size, const std::vector<uint8_t>& prefix)
{
    std::vector<uint8_t> payload(payload_size, 0xAB);
    // An empty prefix (or a zero-length payload) has a null data(); memcpy requires non-null pointers even for 0 bytes.
    const size_t prefix_len = std::min<size_t>(prefix.size(), payload_size);
    if (prefix_len != 0) std::memcpy(payload.data(), prefix.data(), prefix_len);
    std::vector<uint8_t> f(24, 0);
    const uint32_t magic = NetProtocol::g_network_magic;
    const uint32_t ck = CDataStream::CalculateChecksum(payload);
    std::memcpy(f.data(), &magic, 4);
    std::memcpy(f.data() + 4, cmd.data(), cmd.size());
    std::memcpy(f.data() + 16, &payload_size, 4);
    std::memcpy(f.data() + 20, &ck, 4);
    f.insert(f.end(), payload.begin(), payload.end());
    return f;
}
std::vector<uint8_t> HashBytes(const uint256& h) { return std::vector<uint8_t>(h.data, h.data + 32); }

int g_next_peer = 9000;
int g_next_height = 500000;

struct WireFx : SlotClockViolationFixture {
    C& clk;
    CConnman connman;
    int peer;
    std::unique_ptr<CNode> node;
    std::vector<FrameHookRecord> recs;

    WireFx() : clk(*g_node_context.download_clock), peer(g_next_peer++)
    {
        PeerDownloadClockTestMode::Enable();
        clk.FreezeForTest();
        node.reset(new CNode(peer, NetProtocol::CAddress(), false));
        SetFrameHookObserverForTest([this](const FrameHookRecord& r) { recs.push_back(r); });
    }
    ~WireFx()
    {
        SetFrameHookObserverForTest(nullptr);
        std::vector<C::Delta> d;
        C::Txn t(clk, static_cast<C::Held>(3), CPeerDownloadClock::WriterKey::ForTest());
        t.OnPeerDisconnected(peer, d);
    }

    void ArmFetch(const uint256& h)
    {
        std::vector<C::Delta> d;
        const uint64_t tok = clk.BeginWalk(peer).best_known_token;   // before the Txn: a Txn holds the clock mutex
        C::Txn t(clk, C::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(t.AdmitFetch(peer, h, g_next_height++, false, tok, d) == C::Admission::ADMITTED);
    }
    /// Announced fetch slot (S3, the judged states): the one a `Snapshot` front can name. Not asserting: callable from a thread.
    C::Admission AdmitRaw(const uint256& h, int height)
    {
        std::vector<C::Delta> d;
        const uint64_t tok = clk.BeginWalk(peer).best_known_token;
        C::Txn t(clk, C::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        return t.AdmitFetch(peer, h, height, true, tok, d);
    }
    void ArmFetchAnnounced(const uint256& h, int height)
    {
        BOOST_REQUIRE(AdmitRaw(h, height) == C::Admission::ADMITTED);
    }
    /// A fresh peer and node: the old peer is disconnected through the one E18 transaction.
    void NewPeer()
    {
        std::vector<C::Delta> d;
        { C::Txn t(clk, static_cast<C::Held>(3), CPeerDownloadClock::WriterKey::ForTest()); t.OnPeerDisconnected(peer, d); }
        peer = g_next_peer++;
        node.reset(new CNode(peer, NetProtocol::CAddress(), false));
        recs.clear();
    }
    void ArmMark(const uint256& h)
    {
        std::vector<C::Delta> d;
        C::Txn t(clk, C::Held::CMPCT, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(t.AdmitMark(peer, h, g_next_height++, d) == C::Admission::ADMITTED);
    }
    void Feed(const std::vector<uint8_t>& b, size_t from, size_t to)
    {
        node->AppendRecvBytes(b.data() + from, to - from);
        NethExtractMessages(connman, node.get());
    }
    void Feed(const std::vector<uint8_t>& b) { Feed(b, 0, b.size()); }
    void Observe(const std::vector<uint8_t>& b, const std::string& cmd, uint32_t payload_size)
    {
        node->AppendRecvBytes(b.data(), b.size());
        NethObserveFrame(connman, node.get(), cmd, payload_size);
    }
    bool HasLm() const { auto m = clk.Snapshot(); auto it = m.find(peer); return it != m.end() && it->second.has_lm; }
    C::time_point Lm() const { return clk.Snapshot().at(peer).lm; }
    C::State St(const uint256& h) const { return clk.PreRead(peer, h).state; }
    C::Stamp CursorStamp() { auto l = node->GetLockedRecvBuffer(); return node->FrameCursorLocked().stamp; }
    size_t BufSize() { auto l = node->GetLockedRecvBuffer(); return l.second.size(); }
    std::vector<CProcessedMsg> Drain()
    {
        std::vector<CProcessedMsg> out;
        CProcessedMsg m;
        while (node->PopProcessMsg(m)) out.push_back(m);
        return out;
    }
    std::vector<FrameHookRecord> OnFrames() const
    {
        std::vector<FrameHookRecord> o;
        for (auto& r : recs) if (r.type == FrameHookRecord::ONFRAME) o.push_back(r);
        return o;
    }
    size_t Count(FrameHookRecord::Type t) const { size_t n = 0; for (auto& r : recs) n += (r.type == t); return n; }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(d5_wire_tests, WireFx)

// ---- item 1: one key at every writer; the hook's hash over the raw bytes equals the known vector ----
BOOST_AUTO_TEST_CASE(hash_identity_tracker_key_equals_wire_match)
{
    for (int vdf = 0; vdf < 2; ++vdf) {
        const auto hdr = HeaderBytes(vdf ? VDF_VER : LEGACY_VERSION);
        BOOST_REQUIRE_EQUAL(hdr.size(), vdf ? 144u : 80u);
        const uint256 vec = RawHash(vdf ? kVdfHash : kLegacyHash);
        BOOST_CHECK(FastHash(hdr) == vec);   // GetFastHash over the deserialised header: the vector is the production key
        WireFx f;
        f.ArmFetch(vec);                     // the fetch writer's key is that very hash
        f.Feed(Frame("block", uint32_t(hdr.size()) + 7, hdr));
        auto m = f.Drain();
        BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK(m[0].stamp.matched);
        BOOST_CHECK(m[0].stamp.hash == vec);
        BOOST_CHECK(m[0].stamp.kind == C::Kind::BLOCK);
    }
    // blocktxn: the 32 bytes at offset 24 are the key as they stand
    WireFx f;
    const uint256 vec = RawHash(kLegacyHash);
    f.ArmMark(vec);
    f.Feed(Frame("blocktxn", 33, HashBytes(vec)));
    auto m = f.Drain();
    BOOST_REQUIRE_EQUAL(m.size(), 1u);
    BOOST_CHECK(m[0].stamp.matched && m[0].stamp.hash == vec && m[0].stamp.kind == C::Kind::BLOCKTXN);
}

// ---- the three size matrices (frame sizes = total_size) ----
BOOST_AUTO_TEST_CASE(matrix_block_legacy_104_prefix)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION);
    const uint256 h = FastHash(hdr);
    {   // 103: payload 79 < the row minimum 80. NETH-1 refuses it; the hook alone refuses it too (size refusal bypassed).
        WireFx f; f.ArmFetch(h);
        f.Observe(Frame("block", 79, hdr), "block", 79);
        BOOST_CHECK(!f.CursorStamp().matched);
        BOOST_CHECK(!f.HasLm());
        BOOST_CHECK(f.recs.empty() || f.Count(FrameHookRecord::ONFRAME) == 0);
    }
    for (uint32_t payload : {80u, 81u}) {   // 104, 105: match
        WireFx f; f.ArmFetch(h);
        f.Feed(Frame("block", payload, hdr));
        auto m = f.Drain();
        BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK_MESSAGE(m[0].stamp.matched && m[0].stamp.hash == h, "payload " << payload);
        BOOST_CHECK(f.HasLm());
    }
}

BOOST_AUTO_TEST_CASE(matrix_block_vdf_168_prefix)
{
    const auto hdr = HeaderBytes(VDF_VER);
    const uint256 h = FastHash(hdr);
    for (uint32_t payload : {80u, 143u}) {   // 104, 167: pass NETH-1, below the VDF prefix: the hook alone refuses
        WireFx f; f.ArmFetch(h);
        f.Feed(Frame("block", payload, hdr));
        auto m = f.Drain();
        BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK_MESSAGE(!m[0].stamp.matched, "payload " << payload);
        BOOST_CHECK_MESSAGE(!f.HasLm(), "payload " << payload << ": nothing credited");
        BOOST_CHECK_EQUAL(f.Count(FrameHookRecord::ONFRAME), 0u);
        BOOST_CHECK(!C::IsC(f.St(h)));
    }
    for (uint32_t payload : {144u, 145u}) {   // 168, 169
        WireFx f; f.ArmFetch(h);
        f.Feed(Frame("block", payload, hdr));
        auto m = f.Drain();
        BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK_MESSAGE(m[0].stamp.matched && m[0].stamp.hash == h, "payload " << payload);
    }
}

BOOST_AUTO_TEST_CASE(matrix_blocktxn_56_prefix_33_minimum)
{
    const uint256 h = RawHash(kLegacyHash);
    for (uint32_t payload : {31u, 32u}) {   // 55, 56: below the minimum 33 (frame 57); the hook alone refuses
        WireFx f; f.ArmMark(h);
        f.Observe(Frame("blocktxn", payload, HashBytes(h)), "blocktxn", payload);
        BOOST_CHECK_MESSAGE(!f.CursorStamp().matched, "payload " << payload);
        BOOST_CHECK(!f.HasLm());
    }
    WireFx f; f.ArmMark(h);                 // 57: match
    f.Feed(Frame("blocktxn", 33, HashBytes(h)));
    BOOST_CHECK(f.Drain().at(0).stamp.matched);
}

// ---- item 15: a frame ending inside its own prefix is never matched or credited ----
BOOST_AUTO_TEST_CASE(total_size_below_prefix_never_matches_or_credits)
{
    const auto hdr = HeaderBytes(VDF_VER);
    WireFx f; f.ArmFetch(FastHash(hdr));
    f.Feed(Frame("block", 100, hdr));       // payload 100 >= 80 but total 124 < 168
    BOOST_CHECK(!f.HasLm());
    BOOST_CHECK(!f.Drain().at(0).stamp.matched);
}

// A frame that ends inside its own prefix is judged on its OWN total_size, not on the bytes of the frame behind it.
BOOST_AUTO_TEST_CASE(frame_ending_inside_prefix_is_not_completed_by_the_next_frames_bytes)
{
    const auto hdr = HeaderBytes(VDF_VER);
    WireFx f; f.ArmFetch(FastHash(hdr));
    auto bytes = Frame("block", 100, hdr);               // total 124 < 168
    const auto next = Frame("tx", 100, {});              // 124 more bytes: the buffer now exceeds 24 + 144
    bytes.insert(bytes.end(), next.begin(), next.end());
    f.Feed(bytes);
    BOOST_CHECK_EQUAL(f.Count(FrameHookRecord::ONFRAME), 0u);
    BOOST_CHECK(!f.HasLm());
    const auto m = f.Drain();
    BOOST_REQUIRE_EQUAL(m.size(), 2u);
    BOOST_CHECK(!m[0].stamp.matched);
}

// ---- version-read split: nVersion is read once, at 28 bytes, never earlier (PR3-3 reader seam) ----
BOOST_AUTO_TEST_CASE(hook_version_reads_zero_below_28_exactly_one_at_28)
{
    for (int vdf = 0; vdf < 2; ++vdf) {
        const auto hdr = HeaderBytes(vdf ? VDF_VER : LEGACY_VERSION);
        const auto fr = Frame("block", 200, hdr);
        WireFx f; f.ArmFetch(FastHash(hdr));
        for (size_t n : {24u, 25u, 26u, 27u}) {
            f.Feed(fr, n == 24 ? 0 : n - 1, n);
            BOOST_CHECK_EQUAL(f.Count(FrameHookRecord::VERSION_READ), 0u);
            BOOST_CHECK(!f.HasLm());
            BOOST_CHECK(!f.CursorStamp().matched);
        }
        f.Feed(fr, 27, 28);
        BOOST_REQUIRE_EQUAL(f.Count(FrameHookRecord::VERSION_READ), 1u);
        BOOST_CHECK_EQUAL(f.recs[0].buffer_size, 28u);
        BOOST_CHECK_EQUAL(f.recs[0].prefix_chosen, vdf ? 144u : 80u);
        BOOST_CHECK(!f.HasLm());            // prefix not yet held: no stamp, no credit
        NethExtractMessages(f.connman, f.node.get());   // no new bytes: no further read
        f.Feed(fr, 28, 60);
        BOOST_CHECK_EQUAL(f.Count(FrameHookRecord::VERSION_READ), 1u);   // once per frame, not per call
    }
}

// ---- split header and the prefix arriving across three reads: ONE stamp, credit from the completing observation ----
BOOST_AUTO_TEST_CASE(split_prefix_three_reads_one_stamp)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION);
    const uint256 h = FastHash(hdr);
    const auto fr = Frame("block", 120, hdr);
    WireFx f; f.ArmFetch(h);
    f.Feed(fr, 0, 23); f.Feed(fr, 23, 24);
    f.Feed(fr, 24, 50);
    BOOST_CHECK(!f.HasLm());                // bytes before the prefix count for nothing
    f.Feed(fr, 50, 103);
    BOOST_CHECK(!f.HasLm());                // 24 + off - 1
    BOOST_CHECK_EQUAL(f.Count(FrameHookRecord::ONFRAME), 0u);
    f.Feed(fr, 103, 104);                   // +1: the prefix is held
    BOOST_CHECK(f.HasLm());
    BOOST_REQUIRE_EQUAL(f.Count(FrameHookRecord::ONFRAME), 1u);
    BOOST_CHECK(f.recs.back().prefix_now_visible);
    BOOST_CHECK(f.CursorStamp().matched);
    f.Feed(fr, 104, 130);                   // more bytes: grew, no second stamp
    BOOST_CHECK_EQUAL(f.Count(FrameHookRecord::ONFRAME), 2u);
    BOOST_CHECK(!f.recs.back().prefix_now_visible);
    BOOST_CHECK(!C::IsC(f.St(h)));
    f.Feed(fr, 130, fr.size());
    BOOST_CHECK(C::IsC(f.St(h)));           // completed in the observation that held the last byte
    BOOST_CHECK(f.Drain().at(0).stamp.matched);
}

// ---- no new bytes: no OnFrame call, no clock mutex ----
BOOST_AUTO_TEST_CASE(no_new_bytes_makes_no_onframe_call)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION);
    const auto fr = Frame("block", 300, hdr);
    WireFx f; f.ArmFetch(FastHash(hdr));
    f.Feed(fr, 0, 150);
    const size_t calls = f.Count(FrameHookRecord::ONFRAME);
    BOOST_REQUIRE_EQUAL(calls, 1u);
    for (int i = 0; i < 3; ++i) NethExtractMessages(f.connman, f.node.get());
    BOOST_CHECK_EQUAL(f.Count(FrameHookRecord::ONFRAME), calls);
}

// ---- item 3: coalesced frames: one observation each, each stamp on its own message ----
BOOST_AUTO_TEST_CASE(coalesced_three_frames_three_observations)
{
    const auto h1 = HeaderBytes(LEGACY_VERSION, 1), h2 = HeaderBytes(VDF_VER, 2);
    const uint256 k1 = FastHash(h1), k2 = FastHash(h2), kt = RawHash(kLegacyHash);
    WireFx f; f.ArmFetch(k1); f.ArmFetch(k2); f.ArmMark(kt);
    std::vector<uint8_t> all = Frame("block", 90, h1);
    for (auto& part : {Frame("blocktxn", 40, HashBytes(kt)), Frame("block", 200, h2)}) all.insert(all.end(), part.begin(), part.end());
    f.Feed(all);
    BOOST_CHECK_EQUAL(f.Count(FrameHookRecord::ONFRAME), 3u);
    auto m = f.Drain();
    BOOST_REQUIRE_EQUAL(m.size(), 3u);
    BOOST_CHECK(m[0].stamp.matched && m[0].stamp.hash == k1);
    BOOST_CHECK(m[1].stamp.matched && m[1].stamp.hash == kt && m[1].stamp.kind == C::Kind::BLOCKTXN);
    BOOST_CHECK(m[2].stamp.matched && m[2].stamp.hash == k2);
    for (const auto* k : {&k1, &kt, &k2}) BOOST_CHECK(C::IsC(f.St(*k)));
    for (auto& r : f.OnFrames()) BOOST_CHECK(r.complete);   // each matched and completed in one section
}

BOOST_AUTO_TEST_CASE(complete_frame_then_partial_with_prefix_visible_two_observations_in_order)
{
    const auto h1 = HeaderBytes(LEGACY_VERSION, 1), h2 = HeaderBytes(LEGACY_VERSION, 2);
    WireFx f; f.ArmFetch(FastHash(h1)); f.ArmFetch(FastHash(h2));
    std::vector<uint8_t> all = Frame("block", 90, h1);
    const auto second = Frame("block", 400, h2);
    all.insert(all.end(), second.begin(), second.begin() + 110);
    f.Feed(all);
    const auto of = f.OnFrames();
    BOOST_REQUIRE_EQUAL(of.size(), 2u);
    BOOST_CHECK(of[0].complete && of[0].prefix_now_visible);
    BOOST_CHECK(!of[1].complete && of[1].prefix_now_visible);
    BOOST_CHECK(C::IsC(f.St(FastHash(h1))));
    BOOST_CHECK(!C::IsC(f.St(FastHash(h2))));
}

// ---- item 4: complete at the first observation: match and complete in one call (boundary: frame ends at the prefix) ----
BOOST_AUTO_TEST_CASE(complete_at_first_observation_matches_and_completes_in_one_call)
{
    for (int vdf = 0; vdf < 2; ++vdf) {
        const auto hdr = HeaderBytes(vdf ? VDF_VER : LEGACY_VERSION);
        const uint256 h = FastHash(hdr);
        WireFx f; f.ArmFetch(h);
        f.Feed(Frame("block", uint32_t(hdr.size()), hdr));   // total_size == 24 + off
        const auto of = f.OnFrames();
        BOOST_REQUIRE_EQUAL(of.size(), 1u);
        BOOST_CHECK(of[0].prefix_now_visible && of[0].complete);
        BOOST_CHECK(C::IsC(f.St(h)));
        BOOST_CHECK(f.Drain().at(0).stamp.matched);
    }
}

// ---- items 21 and 15: hash-free credit; only the two block commands ever credit ----
BOOST_AUTO_TEST_CASE(unrequested_block_frame_advances_lm_and_is_never_stamped)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 9);
    WireFx f;                                   // nothing armed for this hash
    f.Feed(Frame("block", 200, hdr));
    BOOST_CHECK(f.HasLm());
    BOOST_CHECK(!f.Drain().at(0).stamp.matched);
}

// E6 control (x_credit_any_frame): a stream of unrelated block frames, none of which matches any slot, advances lm at
// the prefix and again at every integer increase after it, and is never stamped. The mutant that keys the credit on a
// stamp (x_credit_matched_only) gives such a stream no credit at all.
BOOST_AUTO_TEST_CASE(junk_stream_credited)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 77);
    WireFx f;                                   // nothing armed: no slot for this hash, no stamp possible
    const auto fr = Frame("block", 400, hdr);
    auto lm = [&]() { const auto m = f.clk.Snapshot(); const auto it = m.find(f.peer); return it == m.end() ? C::time_point{} : it->second.lm; };
    f.Feed(fr, 0, 24 + 80 + 10);                // the prefix is visible
    BOOST_REQUIRE(f.HasLm());
    const auto t1 = lm();
    f.clk.AdvanceForTest(std::chrono::seconds(1));
    f.Feed(fr, 24 + 80 + 10, 24 + 80 + 60);     // an integer increase after the prefix
    const auto t2 = lm();
    BOOST_CHECK_MESSAGE(t2 > t1, "growth after the prefix credits an unmatched frame");
    f.clk.AdvanceForTest(std::chrono::seconds(1));
    f.Feed(fr, 24 + 80 + 60, fr.size());
    BOOST_CHECK_MESSAGE(lm() > t2, "the completing bytes credit too");
    const auto m = f.Drain();
    BOOST_REQUIRE_EQUAL(m.size(), 1u);
    BOOST_CHECK(!m[0].stamp.matched);
}

BOOST_AUTO_TEST_CASE(other_commands_never_credit)
{
    WireFx f;
    f.Feed(Frame("tx", 100, {}));
    f.Feed(Frame("headers", 30, {}));
    BOOST_CHECK(!f.HasLm());
    BOOST_CHECK(f.recs.empty());
}

BOOST_AUTO_TEST_CASE(kind_mismatch_credits_but_never_stamps)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION);
    const uint256 h = FastHash(hdr);
    WireFx f; f.ArmMark(h);                     // a blocktxn is owed for h; a BLOCK frame for h arrives
    f.Feed(Frame("block", 120, hdr));
    BOOST_CHECK(f.HasLm());
    BOOST_CHECK(!f.Drain().at(0).stamp.matched);
    BOOST_CHECK(!C::IsC(f.St(h)));
}

// ---- buffer reset ----
BOOST_AUTO_TEST_CASE(size_violation_after_completed_frame_keeps_its_stamp_and_resets_cursor)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION);
    WireFx f; f.ArmFetch(FastHash(hdr));
    auto bytes = Frame("block", 90, hdr);
    const auto bad = Frame("ping", 3, {});      // ping must be exactly 8 bytes: refused at header parse
    bytes.insert(bytes.end(), bad.begin(), bad.begin() + 24);
    f.Feed(bytes);
    BOOST_CHECK(f.node->fDisconnect.load());
    BOOST_CHECK_EQUAL(f.BufSize(), 0u);
    BOOST_CHECK(!f.CursorStamp().matched);      // the cursor died with the buffer
    BOOST_CHECK(f.Drain().at(0).stamp.matched); // the completed frame's stamp was already attached
}

BOOST_AUTO_TEST_CASE(pending_stamp_dies_with_disconnect_no_completion)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION);
    const uint256 h = FastHash(hdr);
    WireFx f; f.ArmFetch(h);
    f.Feed(Frame("block", 400, hdr), 0, 120);
    BOOST_CHECK(f.CursorStamp().matched);
    BOOST_CHECK(!C::IsC(f.St(h)));
    f.node.reset();                             // teardown mid-frame: the stamp and cursor are gone with the CNode
    BOOST_CHECK(!C::IsC(f.St(h)));              // E18 (the disconnect fan-out) is the only thing that ends the slot
}

// ===== v4.6.0 D5 phase 2: the handler order (TRANSITIONS section 6, E8-E12d) taken through the REAL stamp =====
// Every case feeds a frame through the real ExtractMessages (frozen clock), takes the stamp the socket thread attached
// to the extracted message, and hands it to the handler-side release the node mains call. No stamp is synthesised.
namespace {
const BlockProcessResult kResAccepted = BlockProcessResult::ACCEPTED;

/// Feed one complete `block` frame for `hdr` and return the stamp it carries.
C::Stamp WireBlockStamp(WireFx& f, const std::vector<uint8_t>& hdr)
{
    f.Feed(Frame("block", 120, hdr));
    auto m = f.Drain();
    BOOST_REQUIRE_EQUAL(m.size(), 1u);
    return m[0].stamp;
}
bool Handler(WireFx& f, const uint256& h, BlockProcessResult r, const C::Stamp& st)
{
    CBlockchainDB db;   // unopened: BlockExists is false, so the end takes the result switch
    return ReleaseCmpctInFlightOrReject(g_node_context, db, f.peer, h, r, st);
}
} // namespace

// E9: matched_now, good -> accepted: the slot ends and the memo is written.
BOOST_AUTO_TEST_CASE(matched_now_good_is_e9_accepted_memo_written)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 41);
    const uint256 h = FastHash(hdr);
    ArmFetch(h);
    const C::Stamp st = WireBlockStamp(*this, hdr);
    BOOST_REQUIRE(st.matched);
    BOOST_REQUIRE(C::IsC(St(h)));
    BOOST_CHECK(Handler(*this, h, kResAccepted, st));
    BOOST_CHECK(St(h) == C::State::S0);
    BOOST_CHECK_MESSAGE(clk.AlreadyHave(h), "E9 writes the completed memo");
}

// E8: matched_now, good, AlreadyHave -> ignored: the slot ends, NO memo (nothing new was delivered).
BOOST_AUTO_TEST_CASE(matched_now_good_already_have_is_e8_ignored)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 42);
    const uint256 h = FastHash(hdr);
    ArmFetch(h);
    const C::Stamp st = WireBlockStamp(*this, hdr);
    BOOST_REQUIRE(st.matched);
    BOOST_CHECK(Handler(*this, h, BlockProcessResult::ALREADY_HAVE, st));
    BOOST_CHECK(St(h) == C::State::S0);
    BOOST_CHECK_MESSAGE(!clk.AlreadyHave(h), "E8 writes no memo");
}

// E11: matched_now, garbage block -> rejected: the tombstone.
BOOST_AUTO_TEST_CASE(matched_now_garbage_block_is_e11_tombstone)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 43);
    const uint256 h = FastHash(hdr);
    ArmFetch(h);
    const C::Stamp st = WireBlockStamp(*this, hdr);
    BOOST_REQUIRE(st.matched);
    BOOST_CHECK(!Handler(*this, h, BlockProcessResult::VALIDATION_ERROR, st));
    BOOST_CHECK(St(h) == C::State::S13);
    BOOST_CHECK(!clk.AlreadyHave(h));
}

// E12a: NOT matched_now, garbage block: no slot effect (the S9 mark of the owed blocktxn stays live).
BOOST_AUTO_TEST_CASE(unmatched_garbage_block_no_slot_effect)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 44);
    const uint256 h = FastHash(hdr);
    ArmMark(h);
    const C::Stamp st = WireBlockStamp(*this, hdr);     // kind mismatch: a block frame against a blocktxn key
    BOOST_REQUIRE(!st.matched);
    BOOST_CHECK(!Handler(*this, h, BlockProcessResult::VALIDATION_ERROR, st));
    BOOST_CHECK_MESSAGE(St(h) == C::State::S9, "no reject, no tombstone, no key erase");
}

// E12b: NOT matched_now, good block, not held -> accepted by hash: the slot (whatever its kind) ends, memo written.
BOOST_AUTO_TEST_CASE(unmatched_good_block_is_e12b_ends_by_hash_with_memo)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 45);
    const uint256 h = FastHash(hdr);
    ArmMark(h);
    const C::Stamp st = WireBlockStamp(*this, hdr);
    BOOST_REQUIRE(!st.matched);
    BOOST_CHECK(Handler(*this, h, kResAccepted, st));
    BOOST_CHECK(St(h) == C::State::S0);
    BOOST_CHECK(clk.AlreadyHave(h));
}

// E12c: NOT matched_now, good block, AlreadyHave -> ignored: the slot ends, NO memo.
BOOST_AUTO_TEST_CASE(unmatched_good_already_have_is_e12c_ends_slot_no_memo)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 46);
    const uint256 h = FastHash(hdr);
    ArmMark(h);
    const C::Stamp st = WireBlockStamp(*this, hdr);
    BOOST_REQUIRE(!st.matched);
    BOOST_CHECK(Handler(*this, h, BlockProcessResult::ALREADY_HAVE, st));
    BOOST_CHECK(St(h) == C::State::S0);
    BOOST_CHECK(!clk.AlreadyHave(h));
}

// E12d: NOT matched_now blocktxn (an unmatched stamp): the handler changes nothing and does not punish.
BOOST_AUTO_TEST_CASE(unmatched_blocktxn_is_e12d_noop)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 47);
    const uint256 h = FastHash(hdr);
    ArmFetch(h);                                         // a block-kind key; a blocktxn frame for it is the wrong kind
    Feed(Frame("blocktxn", 40, HashBytes(h)));
    auto m = Drain();
    BOOST_REQUIRE_EQUAL(m.size(), 1u);
    BOOST_REQUIRE(!m[0].stamp.matched);
    const auto before = St(h);
    CBlockchainDB db;
    BlockTransactions resp;
    resp.blockhash = h;
    HandleBlockTxn(g_node_context, db, peer, resp, m[0].stamp);
    BOOST_CHECK(St(h) == before);
    BOOST_CHECK(!clk.AlreadyHave(h));
}

// E10 by the real stamp: a matched blocktxn frame completes the S9 mark to S10; the stamped fallback re-phases it to S11
// (generation 2). The same stamp again, and a stamp of another incarnation, re-phase nothing and raise no violation.
BOOST_AUTO_TEST_CASE(matched_blocktxn_stamp_e10_fallback_once_stale_stamp_nothing)
{
    const auto hdr = HeaderBytes(LEGACY_VERSION, 48);
    const uint256 h = FastHash(hdr);
    ArmMark(h);
    Feed(Frame("blocktxn", 40, HashBytes(h)));
    auto m = Drain();
    BOOST_REQUIRE_EQUAL(m.size(), 1u);
    const C::Stamp st = m[0].stamp;
    BOOST_REQUIRE(st.matched && st.kind == C::Kind::BLOCKTXN);
    BOOST_REQUIRE(St(h) == C::State::S10);
    C::Stamp other_incarnation = st;
    ++other_incarnation.epoch;
    BOOST_CHECK_MESSAGE(!g_node_context.FallbackMarkOnBlockTxn(h, peer, other_incarnation), "a stale stamp re-phases nothing in S10");
    BOOST_REQUIRE(St(h) == C::State::S10);
    BOOST_CHECK(g_node_context.FallbackMarkOnBlockTxn(h, peer, st));
    BOOST_CHECK(St(h) == C::State::S11);
    BOOST_CHECK_MESSAGE(!g_node_context.FallbackMarkOnBlockTxn(h, peer, st), "a duplicate stamp re-opens nothing (E12d)");
    C::Stamp stale = st;
    ++stale.epoch;
    BOOST_CHECK(!g_node_context.FallbackMarkOnBlockTxn(h, peer, stale));
    BOOST_CHECK(St(h) == C::State::S11);
}

// =====================================================================================================================
// Phase 2 segment 5: the hook concurrency arms. Thread A feeds the real CNode receive buffer through the real
// ExtractMessages; thread B runs the named cell on the same peer and hash. Rendezvous is by atomics and the hook's own
// observer seam (which runs on A just before OnFrame, holding cs_vRecv and NOT the clock mutex); no sleep synchronises
// anything. Assertions are made on the main thread from values the threads recorded.
// =====================================================================================================================
namespace {
std::atomic<uint32_t> g_hdr_n{0x70000000u};
/// A header whose hash is unique within the process (the nonce differs), so a completed memo never blocks a later arm.
std::vector<uint8_t> UniqueHeader(int32_t version)
{
    auto b = HeaderBytes(version);
    const uint32_t n = g_hdr_n.fetch_add(1);
    for (int i = 0; i < 4; ++i) b[76 + i] = uint8_t(n >> (8 * i));
    return b;
}
struct Rv {   // a one-shot rendezvous flag
    std::atomic<bool> f{false};
    void Set() { f.store(true, std::memory_order_release); }
    bool Is() const { return f.load(std::memory_order_acquire); }
    void Wait() const { while (!Is()) std::this_thread::yield(); }
};
/// A deadlock turns into a loud process exit instead of a hung test run (a timeout here is never a pass).
class Watchdog {
public:
    explicit Watchdog(const char* what) : m_thr([this, what] {
        std::unique_lock<std::mutex> l(m_m);
        if (!m_cv.wait_for(l, std::chrono::seconds(120), [this] { return m_done; })) {
            std::fprintf(stderr, "HOOK ARM DEADLOCK in %s: lock order violated or a thread wedged\n", what);
            std::fflush(stderr);
            std::_Exit(97);
        }
    }) {}
    ~Watchdog() { { std::lock_guard<std::mutex> l(m_m); m_done = true; } m_cv.notify_all(); m_thr.join(); }
private:
    std::mutex m_m;
    std::condition_variable m_cv;
    bool m_done{false};
    std::thread m_thr;
};
struct CheckerReset {
    ~CheckerReset() { if (g_node_context.download_clock) g_node_context.download_clock->SetProjectionCheckerForTest(nullptr); }
};
} // namespace

// ---- hook_vs_admission: B admits the hash whose prefix A is observing; a stamp is issued iff the key was live at the observation ----
BOOST_AUTO_TEST_CASE(hook_vs_admission_stamp_iff_key_live_at_observation)
{
    Watchdog wd("hook_vs_admission");
    using namespace std::chrono_literals;
    // staged: the observation precedes the admission -> no stamp, the credit still lands, the later key stays requested
    {
        NewPeer();
        const auto hdr = UniqueHeader(LEGACY_VERSION); const uint256 h = FastHash(hdr);
        BOOST_REQUIRE(clk.AdvanceForTest(1s)); const auto t1 = clk.Now();
        Feed(Frame("block", uint32_t(hdr.size() + 16), hdr));
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK(!m[0].stamp.matched);
        BOOST_CHECK(HasLm() && Lm() == t1);
        ArmFetchAnnounced(h, g_next_height++);
        BOOST_CHECK_MESSAGE(St(h) == C::State::S3, "a key admitted after the observation is not completed by it");
    }
    // staged: the admission precedes the observation -> stamped and completed in the one section
    {
        NewPeer();
        const auto hdr = UniqueHeader(VDF_VER); const uint256 h = FastHash(hdr);
        ArmFetchAnnounced(h, g_next_height++);
        Feed(Frame("block", uint32_t(hdr.size()), hdr));
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK(m[0].stamp.matched && m[0].stamp.hash == h);
        BOOST_CHECK(C::IsC(St(h)));
    }
    // staged: B admits while A sits at the observer seam (decision made, OnFrame not yet entered) -> the key is live AT the observation
    {
        NewPeer();
        const auto hdr = UniqueHeader(LEGACY_VERSION); const uint256 h = FastHash(hdr);
        Rv at_obs, admitted;
        SetFrameHookObserverForTest([&](const FrameHookRecord& r) {
            if (r.type == FrameHookRecord::ONFRAME) { at_obs.Set(); admitted.Wait(); }
        });
        const auto fr = Frame("block", uint32_t(hdr.size() + 16), hdr);
        std::thread a([&] { Feed(fr); });
        at_obs.Wait();
        ArmFetchAnnounced(h, g_next_height++);
        admitted.Set();
        a.join();
        SetFrameHookObserverForTest(nullptr);
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK_MESSAGE(m[0].stamp.matched && m[0].stamp.hash == h, "the key was live when OnFrame ran: stamped");
        BOOST_CHECK(C::IsC(St(h)));
    }
    // racing: every outcome is one of the two legal ones; the credit never depends on the key
    SetFrameHookObserverForTest(nullptr);
    size_t matched = 0, unmatched = 0;
    for (int i = 0; i < 300; ++i) {
        NewPeer();
        const auto hdr = UniqueHeader((i & 1) ? VDF_VER : LEGACY_VERSION); const uint256 h = FastHash(hdr);
        BOOST_REQUIRE(clk.AdvanceForTest(1s)); const auto t = clk.Now();
        const auto fr = Frame("block", uint32_t(hdr.size() + ((i % 3) ? 16 : 0)), hdr);
        const int height = g_next_height++;
        Rv go; std::atomic<int> ready{0}; C::Admission adm = C::Admission::RETRY;
        std::thread a([&] { ready.fetch_add(1); go.Wait(); Feed(fr); });
        std::thread b([&] { ready.fetch_add(1); go.Wait(); adm = AdmitRaw(h, height); });
        while (ready.load() < 2) std::this_thread::yield();
        go.Set(); a.join(); b.join();
        BOOST_REQUIRE(adm == C::Admission::ADMITTED);
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK(HasLm() && Lm() == t);
        if (m[0].stamp.matched) {
            ++matched;
            BOOST_CHECK(m[0].stamp.hash == h);
            BOOST_CHECK_MESSAGE(C::IsC(St(h)), "a stamp for a key implies the same section completed it");
        } else {
            ++unmatched;
            BOOST_CHECK_MESSAGE(St(h) == C::State::S3, "no stamp: the later key stays a requested key");
        }
        BOOST_CHECK(clk.CheckInvariants().empty());
    }
    BOOST_TEST_MESSAGE("hook_vs_admission racing: matched=" << matched << " unmatched=" << unmatched);
}

// ---- hook_vs_fallback: B re-phases the mark (E10) while A observes the blocktxn; the stale stamp completes nothing ----
BOOST_AUTO_TEST_CASE(hook_vs_fallback_stale_stamp_completes_nothing)
{
    Watchdog wd("hook_vs_fallback");
    SetFrameHookObserverForTest(nullptr);
    auto txn_frame = [](const uint256& h) { return Frame("blocktxn", 40, HashBytes(h)); };
    // staged: prefix observed (stamp of the S9 incarnation), B fallback -> S11 gen 2, then the rest of the frame
    {
        NewPeer();
        const uint256 h = FastHash(UniqueHeader(LEGACY_VERSION));
        ArmMark(h);
        const auto fr = txn_frame(h);
        std::thread a([&] { Feed(fr, 0, 24 + 32); });
        a.join();
        BOOST_REQUIRE(CursorStamp().matched);
        BOOST_REQUIRE(St(h) == C::State::S9);
        BOOST_REQUIRE(g_node_context.FallbackMarkOnBlockTxn(h, peer));
        BOOST_REQUIRE(St(h) == C::State::S11);
        std::thread a2([&] { Feed(fr, 24 + 32, fr.size()); });
        a2.join();
        const auto v = clk.PreRead(peer, h);
        BOOST_CHECK_MESSAGE(v.state == C::State::S11 && v.gen == 2 && v.kind == C::Kind::BLOCK,
                            "the stale blocktxn stamp completed the generation-2 key");
    }
    // staged: ABA - the mark is withdrawn and re-admitted (same kind, same generation, fresh epoch) between prefix and completion
    {
        NewPeer();
        const uint256 h = FastHash(UniqueHeader(LEGACY_VERSION));
        ArmMark(h);
        const auto fr = txn_frame(h);
        std::thread a([&] { Feed(fr, 0, 24 + 32); });
        a.join();
        BOOST_REQUIRE(CursorStamp().matched);
        const auto e1 = clk.PreRead(peer, h).epoch;
        g_node_context.UnmarkCmpctInFlight(h, peer);
        BOOST_REQUIRE(St(h) == C::State::S0);
        ArmMark(h);
        BOOST_REQUIRE(clk.PreRead(peer, h).epoch != e1);
        std::thread a2([&] { Feed(fr, 24 + 32, fr.size()); });
        a2.join();
        BOOST_CHECK_MESSAGE(St(h) == C::State::S9, "a stamp of an earlier incarnation completed the re-admitted key");
    }
    // racing: whichever the order, the key ends re-phased (S11, generation 2) and nothing else
    for (int i = 0; i < 300; ++i) {
        NewPeer();
        const uint256 h = FastHash(UniqueHeader(LEGACY_VERSION));
        ArmMark(h);
        const auto fr = txn_frame(h);
        Rv go; std::atomic<int> ready{0}; std::atomic<bool> fb{false};
        std::thread a([&] { ready.fetch_add(1); go.Wait(); Feed(fr, 0, 24 + 32); Feed(fr, 24 + 32, fr.size()); });
        std::thread b([&] { ready.fetch_add(1); go.Wait(); fb.store(g_node_context.FallbackMarkOnBlockTxn(h, peer)); });
        while (ready.load() < 2) std::this_thread::yield();
        go.Set(); a.join(); b.join();
        const auto v = clk.PreRead(peer, h);
        BOOST_CHECK(fb.load());
        BOOST_CHECK_MESSAGE(v.state == C::State::S11 && v.gen == 2 && v.kind == C::Kind::BLOCK, "racing fallback left the key in the wrong state");
        BOOST_CHECK(clk.CheckInvariants().empty());
    }
}

// ---- hook_vs_handler_end: B ends the slot by hash (the real owner route) while A completes the frame ----
BOOST_AUTO_TEST_CASE(hook_vs_handler_end_either_end_sees_C_or_completion_finds_no_key)
{
    Watchdog wd("hook_vs_handler_end");
    CheckerReset reset_checker;
    {   // earlier tests in this process leave compact-block tombstones behind (their fixtures erase the clock side only)
        std::lock_guard<std::mutex> l(g_node_context.cs_cmpct_in_flight);
        g_node_context.cmpct_in_flight.clear();
    }
    g_node_context.InstallProjectionCheckerForTest();   // every Txn close compares the owners' projections with the clock
    SetFrameHookObserverForTest(nullptr);
    auto mark = [&](const uint256& h) {
        BOOST_REQUIRE(g_node_context.MarkCmpctInFlight(h, peer, g_next_height++, nullptr, false) == NodeContext::MarkResult::MARKED);
    };
    auto settled = [&](const uint256& h, const char* what) {
        BOOST_CHECK_MESSAGE(St(h) == C::State::S0, what << ": a key survived the end");
        BOOST_CHECK_MESSAGE(g_node_context.CountCmpctInFlight(h) == 0, what << ": the compact-block projection kept an entry");
        BOOST_CHECK_MESSAGE(clk.AlreadyHave(h), what << ": the completed memo was not written");
        BOOST_CHECK_MESSAGE(clk.CheckInvariants().empty(), what << ": " << clk.CheckInvariants());
    };
    auto txn_frame = [](const uint256& h) { return Frame("blocktxn", 40, HashBytes(h)); };
    // staged: A completes (the end then sees C)
    {
        NewPeer();
        const uint256 h = FastHash(UniqueHeader(LEGACY_VERSION)); mark(h);
        const auto fr = txn_frame(h);
        std::thread a([&] { Feed(fr); });
        a.join();
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK(m[0].stamp.matched);
        BOOST_REQUIRE(St(h) == C::State::S10);
        std::thread b([&] { g_node_context.ReleaseCmpctInFlight(h, peer); });
        b.join();
        settled(h, "A then B");
    }
    // staged: B ends while A is at the observer seam (decision made, OnFrame not yet entered) -> the completion finds no key
    {
        NewPeer();
        const uint256 h = FastHash(UniqueHeader(LEGACY_VERSION)); mark(h);
        const auto fr = txn_frame(h);
        Rv at_obs, ended;
        SetFrameHookObserverForTest([&](const FrameHookRecord& r) {
            if (r.type == FrameHookRecord::ONFRAME) { at_obs.Set(); ended.Wait(); }
        });
        std::thread a([&] { Feed(fr); });
        at_obs.Wait();
        g_node_context.ReleaseCmpctInFlight(h, peer);
        ended.Set();
        a.join();
        SetFrameHookObserverForTest(nullptr);
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK_MESSAGE(!m[0].stamp.matched, "a key ended before OnFrame must not be stamped");
        settled(h, "B then A");
    }
    // staged: the real stamp ends its own incarnation (E9 by stamp) while A is already feeding the next frame on the same peer
    {
        NewPeer();
        const uint256 h = FastHash(UniqueHeader(LEGACY_VERSION)); mark(h);
        const uint256 h2 = FastHash(UniqueHeader(LEGACY_VERSION)); mark(h2);
        std::thread a([&] { Feed(txn_frame(h)); });
        a.join();
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        const C::Stamp st = m[0].stamp; BOOST_REQUIRE(st.matched);
        std::thread a2([&] { Feed(txn_frame(h2)); });
        g_node_context.ReleaseCmpctInFlight(h, peer, nullptr, &st);
        a2.join();
        settled(h, "stamped end beside the next frame");
        BOOST_CHECK(C::IsC(St(h2)));
        g_node_context.ReleaseCmpctInFlight(h2, peer);
    }
    // racing: A completes while B ends; never both absent, never a stuck key
    for (int i = 0; i < 300; ++i) {
        NewPeer();
        const uint256 h = FastHash(UniqueHeader(LEGACY_VERSION)); mark(h);
        const auto fr = txn_frame(h);
        Rv go; std::atomic<int> ready{0};
        std::thread a([&] { ready.fetch_add(1); go.Wait(); Feed(fr); });
        std::thread b([&] { ready.fetch_add(1); go.Wait(); g_node_context.ReleaseCmpctInFlight(h, peer); });
        while (ready.load() < 2) std::this_thread::yield();
        go.Set(); a.join(); b.join();
        settled(h, "racing");
    }
}

// ---- hook_vs_reorg: B clears above the fork height while A observes the frame; the frame ends by hash, no cut ----
BOOST_AUTO_TEST_CASE(hook_vs_reorg_frame_ends_by_hash_no_cut)
{
    Watchdog wd("hook_vs_reorg");
    SetFrameHookObserverForTest(nullptr);
    auto reorg = [&](int x) { std::vector<C::Delta> d; C::Txn t(clk, C::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest()); t.ClearAbove(x, d); };
    // staged: stamp at the prefix, reorg, completion: the stamp names nothing, the handler ends by hash
    {
        NewPeer();
        const auto hdr = UniqueHeader(LEGACY_VERSION); const uint256 h = FastHash(hdr);
        const uint256 low = FastHash(UniqueHeader(LEGACY_VERSION));
        const int H = g_next_height++ + 100;
        ArmFetchAnnounced(low, H - 50); ArmFetchAnnounced(h, H);
        const auto fr = Frame("block", uint32_t(hdr.size() + 16), hdr);
        std::thread a([&] { Feed(fr, 0, 24 + hdr.size()); });
        a.join();
        BOOST_REQUIRE(CursorStamp().matched);
        reorg(H - 1);
        std::thread a2([&] { Feed(fr, 24 + hdr.size(), fr.size()); });
        a2.join();
        BOOST_CHECK(St(h) == C::State::S0);
        BOOST_CHECK_MESSAGE(clk.RingHas(peer, h), "an announced key above the fork is re-recorded, never dropped");
        BOOST_CHECK_MESSAGE(St(low) == C::State::S3, "a key below the fork height was disturbed");
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK(Handler(*this, h, kResAccepted, m[0].stamp));   // by hash: no slot, no violation (the fixture checks), no cut
        BOOST_CHECK(St(h) == C::State::S0);
        BOOST_CHECK(clk.CheckInvariants().empty());
    }
    // racing
    for (int i = 0; i < 300; ++i) {
        NewPeer();
        const auto hdr = UniqueHeader((i & 1) ? VDF_VER : LEGACY_VERSION); const uint256 h = FastHash(hdr);
        const uint256 low = FastHash(UniqueHeader(LEGACY_VERSION));
        const int H = g_next_height++ + 100;
        ArmFetchAnnounced(low, H - 50); ArmFetchAnnounced(h, H);
        const auto fr = Frame("block", uint32_t(hdr.size() + ((i % 3) ? 16 : 0)), hdr);
        Rv go; std::atomic<int> ready{0};
        std::thread a([&] { ready.fetch_add(1); go.Wait(); Feed(fr, 0, 24 + hdr.size()); Feed(fr, 24 + hdr.size(), fr.size()); });
        std::thread b([&] { ready.fetch_add(1); go.Wait(); reorg(H - 1); });
        while (ready.load() < 2) std::this_thread::yield();
        go.Set(); a.join(); b.join();
        auto m = Drain(); BOOST_REQUIRE_EQUAL(m.size(), 1u);
        BOOST_CHECK(St(h) == C::State::S0);
        BOOST_CHECK(St(low) == C::State::S3);
        BOOST_CHECK(Handler(*this, h, kResAccepted, m[0].stamp));
        BOOST_CHECK(St(h) == C::State::S0);
        BOOST_CHECK(clk.CheckInvariants().empty());
    }
}

// ---- hook_vs_pass: B runs Snapshot in a loop; it never sees a credited-but-still-requested front, nor a requested front after the call returned ----
BOOST_AUTO_TEST_CASE(hook_vs_pass_snapshot_never_sees_a_requested_front_for_a_complete_frame)
{
    Watchdog wd("hook_vs_pass");
    using namespace std::chrono_literals;
    SetFrameHookObserverForTest(nullptr);
    // non-front completion never moves the front
    {
        NewPeer();
        const uint256 f = FastHash(UniqueHeader(LEGACY_VERSION));
        const auto hdr = UniqueHeader(LEGACY_VERSION); const uint256 g = FastHash(hdr);
        ArmFetchAnnounced(f, g_next_height++); ArmFetchAnnounced(g, g_next_height++);
        const auto before = clk.Snapshot().at(peer);
        BOOST_REQUIRE(before.has_front && before.front_hash == f);
        Feed(Frame("block", uint32_t(hdr.size()), hdr));
        const auto after = clk.Snapshot().at(peer);
        BOOST_CHECK(after.has_front && after.front_hash == f && after.front_seq == before.front_seq && after.front_anchor == before.front_anchor);
        BOOST_CHECK(C::IsC(St(g)) && St(f) == C::State::S3);
    }
    NewPeer();
    constexpr int N = 3000;
    std::vector<uint256> ha(N), hb(N);
    std::vector<std::vector<uint8_t>> fr(N);
    std::vector<C::time_point> ts(N);
    for (int i = 0; i < N; ++i) {
        const int ver = (i & 2) ? VDF_VER : LEGACY_VERSION;
        const auto a = UniqueHeader(ver), b = UniqueHeader(ver);
        ha[i] = FastHash(a); hb[i] = FastHash(b);
        if (i & 1) {   // coalesced: two complete frames in one read
            fr[i] = Frame("block", uint32_t(a.size()), a);
            const auto f2 = Frame("block", uint32_t(b.size() + 16), b);
            fr[i].insert(fr[i].end(), f2.begin(), f2.end());
        } else {       // boundary: the frame ends exactly at its prefix
            fr[i] = Frame("block", uint32_t(a.size()), a);
        }
    }
    std::atomic<int> armed{-1}, returned{-1};
    std::atomic<bool> stop{false};
    std::atomic<size_t> torn{0}, after_return{0}, polls{0};
    // The readers overlap the feed by construction, not by scheduling luck (a rate check, "more Snapshots than
    // frames", failed on a Windows release runner): the feed starts only once both readers have taken a Snapshot,
    // and after each ExtractMessages it waits until both have taken one INSIDE that frame (`returned` equal to the
    // frame before and after the Snapshot). Each reader counts the frames it saw that way; the self-check below
    // reads those counts, so it still fails if the readers do not run beside the feed.
    struct Reader { std::atomic<int> last_frame{-1}; std::atomic<int> frames{0}; };
    Reader rd[2];
    std::atomic<int> started{0};
    auto poll = [&](int k) {
        Reader& me = rd[k];
        bool counted = false;
        unsigned spins = 0;
        while (!stop.load(std::memory_order_acquire)) {
            const int i = armed.load(std::memory_order_acquire);
            const int r = returned.load(std::memory_order_acquire);
            const auto s = clk.Snapshot();
            const bool inside_r = returned.load(std::memory_order_acquire) == r;
            if (!counted) { counted = true; started.fetch_add(1, std::memory_order_acq_rel); }
            bool fresh = false;
            const auto it = s.find(peer);
            if (it != s.end()) {
                const auto& ps = it->second;
                polls.fetch_add(1, std::memory_order_relaxed);
                if (i >= 0 && ps.has_lm && ps.lm >= ts[i] && ps.has_front && ps.front_hash == ha[i]) torn.fetch_add(1);
                if (r >= 0 && ps.has_front && (ps.front_hash == ha[r] || ps.front_hash == hb[r])) after_return.fetch_add(1);
                if (r >= 0 && inside_r && r > me.last_frame.load(std::memory_order_relaxed)) {
                    me.frames.fetch_add(1, std::memory_order_relaxed);
                    me.last_frame.store(r, std::memory_order_release);
                    fresh = true;
                }
            }
            // On one CPU the feed needs the core back: after a new frame and every 64 Snapshots. Not after every
            // Snapshot, which would halve the Snapshot rate on a many-core machine.
            if (fresh || (++spins & 63u) == 0) std::this_thread::yield();
        }
    };
    std::thread p1(poll, 0), p2(poll, 1);
    while (started.load(std::memory_order_acquire) < 2) std::this_thread::yield();
    for (int i = 0; i < N; ++i) {
        BOOST_REQUIRE(clk.AdvanceForTest(1s)); ts[i] = clk.Now();
        ArmFetchAnnounced(ha[i], g_next_height++);
        if (i & 1) ArmFetchAnnounced(hb[i], g_next_height++);
        armed.store(i, std::memory_order_release);
        node->AppendRecvBytes(fr[i].data(), fr[i].size());
        NethExtractMessages(connman, node.get());
        returned.store(i, std::memory_order_release);
        for (const auto& k : rd) while (k.last_frame.load(std::memory_order_acquire) < i) std::this_thread::yield();
        Drain();
        g_node_context.ReleaseCmpctInFlight(ha[i], peer);
        if (i & 1) g_node_context.ReleaseCmpctInFlight(hb[i], peer);
    }
    stop.store(true, std::memory_order_release);
    p1.join(); p2.join();
    BOOST_TEST_MESSAGE("hook_vs_pass readers: frames seen " << rd[0].frames.load() << " and " << rd[1].frames.load()
                       << " of " << N << ", Snapshots " << polls.load());
    BOOST_CHECK_MESSAGE(rd[0].frames.load() == N && rd[1].frames.load() == N && polls.load() > size_t(N),
                        "the Snapshot threads did not run concurrently with the feed: they saw " << rd[0].frames.load()
                        << " and " << rd[1].frames.load() << " of " << N << " frames inside the feed ("
                        << polls.load() << " Snapshots)");
    BOOST_CHECK_MESSAGE(torn.load() == 0, torn.load() << " Snapshot(s) saw a credited front still requested for a complete frame");
    BOOST_CHECK_MESSAGE(after_return.load() == 0, after_return.load() << " Snapshot(s) saw a requested front after ExtractMessages returned");
    BOOST_CHECK(clk.CheckInvariants().empty());
}

// ---- the lock order: cs_vRecv -> clock, never the reverse. B takes them in the socket thread's order while A runs the hook ----
BOOST_AUTO_TEST_CASE(hook_lock_order_cs_vRecv_then_clock_never_inverted)
{
    Watchdog wd("hook_lock_order");
    SetFrameHookObserverForTest(nullptr);
    for (int round = 0; round < 40; ++round) {
        NewPeer();
        const auto hdr = UniqueHeader(LEGACY_VERSION); const uint256 h = FastHash(hdr);
        ArmFetchAnnounced(h, g_next_height++);
        const auto fr = Frame("block", uint32_t(hdr.size() + 16), hdr);
        node->AppendRecvBytes(fr.data(), fr.size());
        std::thread a;
        {
            auto held = node->GetLockedRecvBuffer();            // cs_vRecv first
            a = std::thread([&] { NethExtractMessages(connman, node.get()); });
            for (int k = 0; k < 150000; ++k) (void)clk.PreRead(peer, h);   // then the clock, over and over, while A tries
        }
        a.join();
        BOOST_CHECK(C::IsC(St(h)));
    }
}


BOOST_AUTO_TEST_SUITE_END()
