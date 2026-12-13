// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DILITHION_NET_PEER_DOWNLOAD_CLOCK_H
#define DILITHION_NET_PEER_DOWNLOAD_CLOCK_H

/**
 * @file peer_download_clock.h
 * @brief The v4.6.0 D5 slot table (IMPL_R6_PLAN section 2): ONE state machine per
 *        (connection, hash), driven through a scoped transaction.
 *
 * Authority: the lane D5 transition table (normative) and the R6 implementation plan, section 2.
 *
 * LOCKING. One leaf mutex. A Txn takes it in its constructor and releases it in its destructor.
 * The owners' locks (tracker m_mutex, then cs_cmpct_in_flight) are taken BEFORE the Txn and are
 * declared to it. The clock acquires nothing else and calls nothing outside this header.
 * Every cell is a method on Txn, so no cell runs without the lock and the lock cannot be
 * released between a cell and the owner's projection writes (the Delta list it returns).
 */

#include <uint256.h>
#include <type_traits>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

/**
 * Fold R5 item 2: process-wide TEST MODE for the download clock's mutating seams.
 *
 * The seams (FreezeForTest, AdvanceForTest, RewindForTest, SetSnapshotHookForTest,
 * SetLockedHookForTest) are compiled into every translation unit that includes this header
 * (they cannot be #ifdef'd per TU without an ODR split of a header-only class). They are
 * therefore GATED AT RUN TIME: each one is a no-op that reports an error unless
 * PeerDownloadClockTestMode::Enable() ran in this process. Enable() is called only from test
 * code (test_dilithion.cpp's global fixture); a source guard (vdf_connect_tests, d5r5_*)
 * fails if any non-test file under src/ calls it, and `make check-no-test-hooks` proves the
 * node binaries do not contain the Enable() marker string.
 * One errant production call to Freeze would otherwise pin the node's only time source and
 * silently disable every timeout; with the gate it is refused and reported.
 */
class PeerDownloadClockTestMode {
public:
    static void Enable() {
        Flag().store(true, std::memory_order_release);
        std::fputs("PEER_DL_CLOCK_TEST_MODE_ENABLED\n", stderr);
    }
    /// Test only: lets the gate's own arm prove the seams are inert with test mode off.
    static void DisableForTest() { Flag().store(false, std::memory_order_release); }
    static bool IsEnabled() { return Flag().load(std::memory_order_acquire); }
    /// Used by every gated seam: true if allowed, otherwise reports and returns false.
    static bool Allow(const char* seam) {
        if (IsEnabled()) return true;
        std::fprintf(stderr, "ERROR: download clock test seam %s refused (test mode off)\n", seam);
        return false;
    }
private:
    static std::atomic<bool>& Flag() {
        static std::atomic<bool> f{false};
        return f;
    }
};

class CBlockTracker;
class CConnman;
struct NodeContext;

/**
 * F6-R9 item 5: the compile-time writer key. Every operation that can MOVE a slot (a Txn, and the socket thread's OnFrame)
 * takes one, and only the three owners of the table can make one: the tracker, the node context and the connection manager.
 * A translation unit that is not one of them cannot open a transaction or feed a frame, whatever it names the clock, so a
 * new writer cannot appear without editing this class. ForTest() is the tests' way in: it is gated by the process-wide test
 * mode, so it is refused (and the process stops) in the node binaries. Readers (Now, Snapshot, PreRead, Count, ...) take no
 * key: the clock is a leaf, so a reader can neither create a lock cycle nor move a slot.
 * The constructor is user-provided on purpose: `WriterKey{}` must not be aggregate initialisation.
 */
class PeerDownloadClockWriterKey {
    PeerDownloadClockWriterKey() {}
    friend class CBlockTracker;
    friend struct NodeContext;
    friend class CConnman;
public:
    static PeerDownloadClockWriterKey ForTest() {
        if (!PeerDownloadClockTestMode::Allow("WriterKey::ForTest")) std::abort();
        return PeerDownloadClockWriterKey();
    }
};

class CPeerDownloadClock {
public:
    using Clock = std::chrono::steady_clock;
    using WriterKey = PeerDownloadClockWriterKey;
    using time_point = Clock::time_point;

    // ---- bounds (TRANSITIONS 1.6) ----
    static constexpr size_t MAX_FETCH_PER_PEER = 128;
    static constexpr size_t MAX_MARKS_PER_PEER = 16;
    static constexpr size_t MAX_TRANSIT_PER_PEER = 32;
    static constexpr size_t MAX_TOTAL_LIVE_ENTRIES = 256;
    static constexpr size_t MAX_MARKS_PER_BLOCK = 3;
    static constexpr size_t MAX_TOMBSTONES_PER_PEER = 64;
    static constexpr size_t RING_CAPACITY = 128;
    static constexpr int TOMBSTONE_TTL_SECONDS = 120;
    static constexpr int COMPLETED_TTL_SECONDS = 120;

    enum class Kind { BLOCK, BLOCKTXN };
    enum class Origin { FETCH, MARK };
    // TRANSITIONS 1.1 numbering
    enum class State : uint8_t { S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13 };
    enum class Admission { ADMITTED, RETRY, ALREADY_HAVE, DUP_HEIGHT, TRANSIT, PER_PEER, TOTAL, PER_BLOCK, SLOT_EXISTS, TOMBSTONE };
    enum class Outcome { ACCEPTED, IGNORED, REJECTED };
    enum class Held : uint8_t { NONE = 0, TRACKER = 1, CMPCT = 2 };

private:
    struct Slot {
        State state = State::S0;
        int height = -1;
        uint64_t seq = 0;
        time_point anchor{};
        uint64_t epoch = 0;
        Origin origin = Origin::FETCH;
        Kind kind = Kind::BLOCK;
        uint8_t gen = 1;
        time_point tomb_t{};
        uint64_t tomb_n = 0;   // creation order of a tombstone: the E20 tie-break (equal tomb_t is ordinary)
        bool prov = false;     // an inline mark with no request sent to the peer for it yet: counted in live, never the judged front
    };
    struct PeerData {
        std::map<uint256, Slot> slots;
        time_point lm{};
        bool has_lm = false;
        uint64_t next_epoch = 0;
        uint64_t best_known_token = 0;
        uint256 best_known;                 // the hash the token names (storage of record: E[p] = {best_known, ring}); valid iff has_best_known
        bool has_best_known = false;
        std::deque<std::pair<uint256, bool>> ring;   // newest last; (hash, known)
    };

public:

    struct Stamp {
        bool matched = false;
        uint256 hash;
        Kind kind = Kind::BLOCK;
        uint8_t gen = 1;
        uint64_t epoch = 0;
    };
    /// R3-1: the admission token returned by the first acquisition of an E2.c / E2.d (the slot generation and epoch).
    /// The second acquisition ends the mark only when the slot at (peer, hash) is this same incarnation.
    struct AdmissionToken {
        bool valid = false;
        uint8_t gen = 1;
        uint64_t epoch = 0;
    };
    struct SlotView {
        State state = State::S0;
        int height = -1;
        uint64_t seq = 0;
        time_point anchor{};
        Kind kind = Kind::BLOCK;
        uint8_t gen = 1;
        uint64_t epoch = 0;
        Origin origin = Origin::FETCH;
        bool prov = false;   // an unpublished inline mark (F6-R8)
    };
    struct Delta {
        enum Op { ENTRY_ADD, ENTRY_ERASE, ENTRY_TO_ROW, ENTRY_RESEQ, MARK_ADD, MARK_ERASE, MARK_FALLBACK, MARK_RESEQ, TOMB_ADD, TOMB_ERASE } op;
        int peer = 0;
        uint256 hash;
        int height = -1;
        uint64_t seq = 0;
        uint64_t epoch = 0;
    };
    struct PeerSnap {
        uint64_t front_seq = 0;
        time_point front_anchor{};
        time_point lm{};
        bool has_lm = false;
        size_t live = 0;
        uint256 front_hash;
        int front_height = -1;
        bool has_front = false;
    };
    /// A peer's unannounced slot as the first clock section of an E4 walk read it: (hash, height, epoch).
    struct USlot {
        uint256 hash;
        int height = -1;
        uint64_t epoch = 0;
    };
    /// P6 first section (E1 / E4): the token, the hash it names, the peer's unannounced slots in ascending seq, and the
    /// peer's epoch counter w at the read (the E4 epoch watermark).
    struct Watch {
        uint64_t best_known_token = 0;
        uint256 best_known;          // valid iff has_best_known
        bool has_best_known = false;
        std::vector<USlot> u_slots;
        uint64_t epoch_watermark = 0;
    };
    struct FrameObs {
        Kind kind = Kind::BLOCK;
        bool prefix_now_visible = false;
        uint256 hash;       // valid iff prefix_now_visible
        bool grew = false;  // integer increase of the receive buffer at/after the prefix
        bool complete = false;
    };
    struct EndResult {
        bool ended = false;        // a slot of (peer, hash) went to S0 (or S13 for REJECTED)
        bool tombstoned = false;
        bool noop = false;         // contract-violating or duplicate call: nothing changed
        size_t relieved = 0;       // other peers' fetch holders moved to rows (E13)
        bool own = false;          // the call ended its OWN slot; false is the not-found end (the slot, if any, is a newer incarnation)
    };

    // ---- state predicates (TRANSITIONS 1.1 families) ----
    static bool IsLive(State s) { return (s >= State::S1 && s <= State::S4) || (s >= State::S9 && s <= State::S12); }
    static bool IsFetchLive(State s) { return s >= State::S1 && s <= State::S4; }
    static bool IsRow(State s) { return s >= State::S5 && s <= State::S8; }
    static bool IsFetch(State s) { return s >= State::S1 && s <= State::S8; }
    static bool IsMark(State s) { return s >= State::S9 && s <= State::S12; }
    static bool IsObligation(State s) { return s >= State::S1 && s <= State::S12; }
    static bool IsJudged(State s) { return s == State::S3 || s == State::S7 || s == State::S9 || s == State::S11; }
    static bool IsC(State s) {
        return s == State::S2 || s == State::S4 || s == State::S6 || s == State::S8 || s == State::S10 || s == State::S12;
    }
    static bool IsUnannounced(State s) { return s == State::S1 || s == State::S2 || s == State::S5 || s == State::S6; }
    static State Promoted(State s) { return IsUnannounced(s) ? State(uint8_t(s) + 2) : s; }
    static State ToRow(State s) { return IsFetchLive(s) ? State(uint8_t(s) + 4) : s; }

    // ---- time (the clock owns it) ----
    time_point Now() const { std::lock_guard<std::mutex> l(m_mutex); return NowLocked(); }
    /// The test-mode gate as seen by the node code that hosts a test seam (those files never name the mode itself, so the
    /// source guard "only test code references PeerDownloadClockTestMode" holds for them): same answer as the mode.
    static bool TestSeamEnabled() { return PeerDownloadClockTestMode::IsEnabled(); }
    static bool TestSeamAllow(const char* seam) { return PeerDownloadClockTestMode::Allow(seam); }
    void FreezeForTest() {
        if (!PeerDownloadClockTestMode::Allow("CPeerDownloadClock::FreezeForTest")) return;
        std::lock_guard<std::mutex> l(m_mutex);
        if (!m_frozen) { m_frozen = true; m_frozen_at = Clock::now(); }
    }
    bool AdvanceForTest(std::chrono::nanoseconds d) {
        if (!PeerDownloadClockTestMode::Allow("CPeerDownloadClock::AdvanceForTest")) return false;
        std::lock_guard<std::mutex> l(m_mutex);
        if (!m_frozen || d < std::chrono::nanoseconds(0)) return false;   // refused: frozen and d >= 0 only
        m_frozen_at += d;
        return true;
    }
    /// Test only: runs under the clock mutex at the points a Txn marks (after the clock write,
    /// before the owner's Delta apply). The hook must take no lock.
    void SetTxnHookForTest(std::function<void()> h) {
        if (!PeerDownloadClockTestMode::Allow("CPeerDownloadClock::SetTxnHookForTest")) return;
        std::lock_guard<std::mutex> l(m_mutex);
        m_txn_hook = std::move(h);
    }
    /// What the owners' projections must agree with, read by the release-boundary projection checker while the
    /// clock mutex is held by THIS thread (it must not be called from anywhere else).
    struct CheckerView {
        std::map<int, std::pair<int, uint256>> height_owner;   ///< height -> (peer, hash) of every live fetch slot
        std::set<std::pair<int, uint256>> marks;               ///< (peer, hash) of every live mark slot (S9-S12)
        std::set<std::pair<int, uint256>> tombs;               ///< (peer, hash) of every tombstone (S13)
        bool tracker_held = false;                             ///< the closing Txn declared the tracker lock
        bool cmpct_held = false;                               ///< the closing Txn declared the compact-block lock
    };
    CheckerView CheckerViewLocked() const {
        CheckerView v;
        v.height_owner = m_height_owner;
        for (const auto& pe : m_peers)
            for (const auto& se : pe.second.slots) {
                if (IsMark(se.second.state)) v.marks.insert({pe.first, se.first});
                else if (se.second.state == State::S13) v.tombs.insert({pe.first, se.first});
            }
        v.tracker_held = (m_cur_held & uint8_t(Held::TRACKER)) != 0;
        v.cmpct_held = (m_cur_held & uint8_t(Held::CMPCT)) != 0;
        return v;
    }
    /// Test only: how many Txn scopes this thread has open right now (0 at every message send).
    static int OpenTxnsOnThreadForTest() { return TxnDepth(); }
    /// Test only: the EXACT number of contract violations this clock has raised (a counter, not the retained strings).
    size_t ContractViolationsForTest() const { std::lock_guard<std::mutex> l(m_mutex); return static_cast<size_t>(m_violation_count); }
    /// Violation storage is bounded in every build. The clock keeps an exact count, the last VIOLATION_KEEP strings (a
    /// diagnostic tail: the distinct messages are a short fixed set, so 16 holds the recent mix of any burst) and writes
    /// to stderr for the first VIOLATION_LOG_FIRST violations and then for every VIOLATION_LOG_EVERY-th, with the count.
    static constexpr size_t VIOLATION_KEEP = 16;
    static constexpr uint64_t VIOLATION_LOG_FIRST = 5;
    static constexpr uint64_t VIOLATION_LOG_EVERY = 1000;
    /// Test only: how many violation strings are retained right now (never more than VIOLATION_KEEP).
    size_t RetainedViolationsForTest() const { std::lock_guard<std::mutex> l(m_mutex); return m_last_violations.size(); }
    /// Test only: how many violation lines were written to stderr.
    uint64_t ViolationLogLinesForTest() const { std::lock_guard<std::mutex> l(m_mutex); return m_violation_log_lines; }
    /// Test only: declares how many contract violations this clock's test intends to provoke. A violation beyond
    /// the declared count raises the process-wide undeclared counter that the per-test fixture
    /// (src/test/slot_clock_violation_fixture.h) turns into a failure of the test that caused it.
    void ExpectViolationsForTest(size_t n) {
        std::lock_guard<std::mutex> l(m_mutex);
        m_expected_violations = n;
    }
    /// Test only (gated): forces the state of an existing slot, key and epoch untouched. Builds the "moved" states that the
    /// frame rules make unreachable, so a tripwire that guards them can still be exercised.
    bool ForceStateForTest(int peer, const uint256& h, State s) {
        if (!PeerDownloadClockTestMode::Allow("CPeerDownloadClock::ForceStateForTest")) return false;
        std::lock_guard<std::mutex> l(m_mutex);
        auto pit = m_peers.find(peer);
        if (pit == m_peers.end()) return false;
        auto it = pit->second.slots.find(h);
        if (it == pit->second.slots.end()) return false;
        it->second.state = s;
        return true;
    }
    // The process-wide count of contract violations a test did not declare via ExpectViolationsForTest. Violation()
    // (production code) increments it under its own non-test name; the tests read and reset it through the
    // ...ForTest accessor below, so no production source calls a ...ForTest function.
    static std::atomic<size_t>& UndeclaredViolationCounter() { static std::atomic<size_t> c{0}; return c; }
    static std::atomic<size_t>& UndeclaredViolationsForTest() { return UndeclaredViolationCounter(); }
    std::string LastViolationForTest() const { std::lock_guard<std::mutex> l(m_mutex); return m_last_violations.empty() ? std::string() : m_last_violations.back(); }
    /// Registered projection check (the owner's by-height map / cmpct vector against the slot table).
    /// Runs at every Txn release in test mode, under the clock mutex, owner state read by test-friend access.
    void SetProjectionCheckerForTest(std::function<std::string(const CPeerDownloadClock&)> c) {
        if (!PeerDownloadClockTestMode::Allow("CPeerDownloadClock::SetProjectionCheckerForTest")) return;
        std::lock_guard<std::mutex> l(m_mutex);
        m_projection_checker = std::move(c);
    }
    /// Invariants I9/I11/I12/I15/I16/I17/I18 over the whole table; empty string = ok.
    std::string CheckInvariants() const { std::lock_guard<std::mutex> l(m_mutex); return CheckLocked(); }

    // ---- single-acquisition reads ----
    std::map<int, PeerSnap> Snapshot() const {
        std::lock_guard<std::mutex> l(m_mutex);
        std::map<int, PeerSnap> out;
        for (const auto& pe : m_peers) {
            PeerSnap ps;
            ps.lm = pe.second.lm;
            ps.has_lm = pe.second.has_lm;
            for (const auto& se : pe.second.slots) {
                const Slot& s = se.second;
                if (IsLive(s.state)) ++ps.live;
                if (IsJudged(s.state) && !s.prov && (!ps.has_front || s.seq < ps.front_seq)) {
                    ps.has_front = true;
                    ps.front_seq = s.seq;
                    ps.front_anchor = s.anchor;
                    ps.front_hash = se.first;
                    ps.front_height = s.height;
                }
            }
            out[pe.first] = ps;
        }
        return out;
    }
    SlotView PreRead(int peer, const uint256& h) const {
        std::lock_guard<std::mutex> l(m_mutex);
        SlotView v;
        auto pit = m_peers.find(peer);
        if (pit == m_peers.end()) return v;
        auto it = pit->second.slots.find(h);
        if (it == pit->second.slots.end()) return v;
        const Slot& s = it->second;
        v.state = s.state; v.height = s.height; v.seq = s.seq; v.anchor = s.anchor;
        v.kind = s.kind; v.gen = s.gen; v.epoch = s.epoch; v.origin = s.origin; v.prov = s.prov;
        return v;
    }
    bool AlreadyHave(const uint256& h) const { std::lock_guard<std::mutex> l(m_mutex); return AlreadyHaveLocked(h); }
    /// True iff (peer, hash) holds an obligation (S1-S12): the strike term and the fetcher's checks.
    bool Owes(int peer, const uint256& h) const {
        std::lock_guard<std::mutex> l(m_mutex);
        auto pit = m_peers.find(peer);
        if (pit == m_peers.end()) return false;
        auto it = pit->second.slots.find(h);
        return it != pit->second.slots.end() && IsObligation(it->second.state);
    }
    /// Anchor of the least-seq OWED row (S7) of `peer`, or time_point{} if none.
    time_point OldestOwedAnchor(int peer) const {
        std::lock_guard<std::mutex> l(m_mutex);
        auto pit = m_peers.find(peer);
        time_point best{};
        uint64_t best_seq = 0;
        if (pit == m_peers.end()) return best;
        for (const auto& se : pit->second.slots)
            if (se.second.state == State::S7 && (best_seq == 0 || se.second.seq < best_seq)) { best_seq = se.second.seq; best = se.second.anchor; }
        return best;
    }
    size_t Count(int peer, Origin o) const {
        std::lock_guard<std::mutex> l(m_mutex);
        auto pit = m_peers.find(peer);
        size_t n = 0;
        if (pit == m_peers.end()) return 0;
        for (const auto& se : pit->second.slots)
            if (o == Origin::FETCH ? IsFetch(se.second.state) : IsMark(se.second.state)) ++n;
        return n;
    }
    size_t TombstoneCount(int peer) const {
        std::lock_guard<std::mutex> l(m_mutex);
        auto pit = m_peers.find(peer);
        return pit == m_peers.end() ? 0 : CountState(pit->second, State::S13);
    }
    Watch BeginWalk(int peer) const {
        std::lock_guard<std::mutex> l(m_mutex);
        Watch w;
        auto pit = m_peers.find(peer);
        if (pit == m_peers.end()) return w;
        const PeerData& pd = pit->second;
        w.best_known_token = pd.best_known_token;
        w.best_known = pd.best_known;
        w.has_best_known = pd.has_best_known;
        w.epoch_watermark = pd.next_epoch;
        std::vector<std::pair<uint64_t, USlot>> us;
        for (const auto& se : pd.slots)
            if (IsUnannounced(se.second.state)) us.push_back({se.second.seq, USlot{se.first, se.second.height, se.second.epoch}});
        std::sort(us.begin(), us.end(), [](const std::pair<uint64_t, USlot>& a, const std::pair<uint64_t, USlot>& b) { return a.first < b.first; });
        for (const auto& u : us) w.u_slots.push_back(u.second);
        return w;
    }
    size_t LiveEntriesTotal() const { std::lock_guard<std::mutex> l(m_mutex); return TotalFetchLive(); }
    size_t RingSize(int peer) const {
        std::lock_guard<std::mutex> l(m_mutex);
        auto pit = m_peers.find(peer);
        return pit == m_peers.end() ? 0 : pit->second.ring.size();
    }
    bool RingHas(int peer, const uint256& h) const {
        std::lock_guard<std::mutex> l(m_mutex);
        auto pit = m_peers.find(peer);
        if (pit == m_peers.end()) return false;
        for (const auto& e : pit->second.ring) if (e.first == h) return true;
        return false;
    }

    // ---- socket thread (P4): ONE acquisition per observation of a frame; no projection ----
    /// E5 + E6 + E7 in one section (TRANSITIONS 3). `prior` is the stamp the frame already carries.
    Stamp OnFrame(int peer, const FrameObs& o, const Stamp* prior, WriterKey) {
        std::lock_guard<std::mutex> l(m_mutex);
        const time_point now = NowLocked();
        PeerData& pd = m_peers[peer];
        Stamp st = prior ? *prior : Stamp{};
        if (o.prefix_now_visible || o.grew) { pd.lm = now; pd.has_lm = true; }   // E5 / E6: hash-free credit
        // F6-R9 (2): a PROVISIONAL mark (an inline admission or a finalised fallback whose request has not been published) is
        // invisible to E5 and E7: no frame stamps it and no frame advances it. It can be moved only by its own handler call
        // (attach, publish, finalise, end), E17 or E18. The E6 hash-free credit above is unchanged: an unsolicited frame
        // still proves the peer is alive. (Core: a BLOCKTXN for a block not in flight from that peer is a no-op.)
        if (o.prefix_now_visible && !st.matched) {                                  // E5: stamp iff a live R key of (hash, kind)
            auto it = pd.slots.find(o.hash);
            if (it != pd.slots.end() && IsObligation(it->second.state) && !IsC(it->second.state) && !it->second.prov &&
                it->second.kind == o.kind) {
                st.matched = true; st.hash = o.hash; st.kind = o.kind; st.gen = it->second.gen; st.epoch = it->second.epoch;
            }
        }
        if (o.complete && st.matched) {                                             // E7: stamp must equal the CURRENT key
            auto it = pd.slots.find(st.hash);
            if (it != pd.slots.end() && IsObligation(it->second.state) && !IsC(it->second.state) && !it->second.prov &&
                it->second.kind == st.kind && it->second.gen == st.gen && it->second.epoch == st.epoch)
                it->second.state = State(uint8_t(it->second.state) + 1);
        }
        return st;
    }

    // =====================================================================================
    class Txn {
    public:
        Txn(CPeerDownloadClock& c, Held outer, WriterKey) : m_c(c), m_lock(c.m_mutex), m_held(uint8_t(outer)) { c.m_cur_held = m_held; }
        Txn(const Txn&) = delete;
        Txn& operator=(const Txn&) = delete;
        Txn(Txn&&) = delete;
        Txn& operator=(Txn&&) = delete;
        ~Txn() {
            if (!PeerDownloadClockTestMode::IsEnabled()) return;
            if ((m_need & ~m_held) != 0) m_c.Violation("a Delta for a projection whose lock was not declared");
            std::string bad = m_c.CheckLocked();
            if (bad.empty() && m_c.m_projection_checker) bad = m_c.m_projection_checker(m_c);
            if (!bad.empty()) m_c.Violation("release-boundary: " + bad);
        }

        // E1
        Admission AdmitFetch(int peer, const uint256& h, int height, bool ancestry_announced, uint64_t best_known_token,
                             std::vector<Delta>& d) {
            CPeerDownloadClock& c = m_c;
            PeerData& pd = c.m_peers[peer];
            if (pd.best_known_token != best_known_token) return Admission::RETRY;
            auto it = pd.slots.find(h);
            if (it != pd.slots.end()) return it->second.state == State::S13 ? Admission::TOMBSTONE : Admission::SLOT_EXISTS;
            if (c.AlreadyHaveLocked(h)) return Admission::ALREADY_HAVE;
            if (c.m_height_owner.count(height)) return Admission::DUP_HEIGHT;
            size_t transit = 0, fetch = 0;
            for (const auto& se : pd.slots) { if (IsFetchLive(se.second.state)) ++transit; if (IsFetch(se.second.state)) ++fetch; }
            if (transit >= MAX_TRANSIT_PER_PEER) return Admission::TRANSIT;
            if (fetch >= MAX_FETCH_PER_PEER) return Admission::PER_PEER;
            if (c.TotalFetchLive() >= MAX_TOTAL_LIVE_ENTRIES) return Admission::TOTAL;
            const bool announced = ancestry_announced || c.InRing(pd, h);
            Slot s;
            s.state = announced ? State::S3 : State::S1;
            s.height = height; s.origin = Origin::FETCH; s.kind = Kind::BLOCK; s.gen = 1;
            s.seq = ++c.m_next_seq; s.anchor = c.NowLocked(); s.epoch = ++pd.next_epoch;
            pd.slots[h] = s;
            c.m_height_owner[height] = {peer, h};
            Emit(d, Delta::ENTRY_ADD, peer, h, height, s.seq, s.epoch, TRACKER);
            return Admission::ADMITTED;
        }
        // E2 step 3 (steps 1-2 are RecordAnnouncement)
        // `provisional`: an inline admission (compact block processed in the handler). The slot occupies the key and counts in
        // live, but no request was sent to the peer, so it is not judged until RequestSent / FailedAdmissionToFallback.
        Admission AdmitMark(int peer, const uint256& h, std::optional<int> height, std::vector<Delta>& d,
                            AdmissionToken* tok = nullptr, bool provisional = false) {
            CPeerDownloadClock& c = m_c;
            PeerData& pd = c.m_peers[peer];
            auto it = pd.slots.find(h);
            if (it != pd.slots.end()) return it->second.state == State::S13 ? Admission::TOMBSTONE : Admission::SLOT_EXISTS;
            if (c.AlreadyHaveLocked(h)) return Admission::ALREADY_HAVE;
            auto mc = c.m_mark_count.find(h);
            if (mc != c.m_mark_count.end() && mc->second >= MAX_MARKS_PER_BLOCK) return Admission::PER_BLOCK;
            size_t marks = 0;
            for (const auto& se : pd.slots) if (IsMark(se.second.state)) ++marks;
            if (marks >= MAX_MARKS_PER_PEER) return Admission::PER_PEER;
            Slot s;
            s.state = State::S9; s.height = height ? *height : -1; s.origin = Origin::MARK; s.kind = Kind::BLOCKTXN; s.gen = 1;
            s.prov = provisional;
            s.seq = ++c.m_next_seq; s.anchor = c.NowLocked(); s.epoch = ++pd.next_epoch;
            pd.slots[h] = s;
            ++c.m_mark_count[h];
            Emit(d, Delta::MARK_ADD, peer, h, s.height, s.seq, s.epoch, CMPCT);
            if (tok) { tok->valid = true; tok->gen = s.gen; tok->epoch = s.epoch; }
            return Admission::ADMITTED;
        }
        // E2 steps 1-2 / E3: record, then promote every U slot of the peer the ring now announces (closed under ring membership)
        void RecordAnnouncement(int peer, const uint256& h, bool known, std::vector<Delta>& d) {
            PeerData& pd = m_c.m_peers[peer];
            m_c.Record(pd, h, known);
            PromoteLocked(peer, pd, d);
        }
        /// E4 (clock half), one transaction per headers message (and per watermark repeat). The caller computed `connects`,
        /// `more_work` and the ancestry outside the clock and under no clock (P6): `recorded` are the ring records in
        /// message order (the last header only when the message advances best_known, every header when it connects and does
        /// not, one `unknown` entry when it does not connect); `known_refresh` are hashes of a connecting message whose
        /// ring flag becomes known; `ancestry` is (h, announced-by-ancestry) for the Watch's U slots against the best_known
        /// the Watch named. Step 2: best_known := last iff connects AND more_work (token bumped). Step 3: every U slot of
        /// the peer whose hash is in the FINAL ring, or whose snapshot epoch still matches and whose ancestry bit is set,
        /// is promoted (ascending old seq). The P1-4 watermark: after the promotion, `repeat_needed` is true iff a U slot
        /// remains whose epoch is above w.epoch_watermark (admitted during the walk). Returns true iff best_known advanced.
        bool CommitHeaders(int peer, const Watch& w, const uint256& last, bool connects, bool more_work,
                           const std::vector<std::pair<uint256, bool>>& recorded, const std::vector<uint256>& known_refresh,
                           const std::vector<std::pair<uint256, bool>>& ancestry, std::vector<Delta>& d, bool& repeat_needed) {
            PeerData& pd = m_c.m_peers[peer];
            repeat_needed = false;
            for (const auto& r : recorded) m_c.Record(pd, r.first, r.second);
            for (const uint256& h : known_refresh)
                for (auto& e : pd.ring) if (e.first == h) e.second = true;
            const bool advanced = connects && more_work;
            if (advanced) { pd.best_known = last; pd.has_best_known = true; ++pd.best_known_token; }
            // A9b: a non-connecting message (connects false WITH a record) performs step 1 only; a watermark repeat
            // (connects false, nothing recorded) runs step 3.
            if (connects || recorded.empty()) PromoteLocked(peer, pd, d, &w, &ancestry);
            for (const auto& se : pd.slots)
                if (IsUnannounced(se.second.state) && se.second.epoch > w.epoch_watermark) { repeat_needed = true; break; }
            return advanced;
        }
        // THE end-and-relief cell. E8/E9/E11 by stamp; E12b/E12c by hash (stamp == nullptr, a stamp whose key is gone, or not
        // matched_now).
        // `tok` (R3-1, the hash-ended second acquisition of an E2.c only): the own cleanup runs only when the slot at
        // (peer, h) is the token incarnation; any other slot is left untouched. The memo and the relief still run.
        EndResult EndAndRelieve(int peer, const uint256& h, const Stamp* stamp, Outcome oc, std::vector<Delta>& d,
                                const AdmissionToken* tok = nullptr) {
            EndResult r;
            CPeerDownloadClock& c = m_c;
            if (m_held != (uint8_t(Held::TRACKER) | uint8_t(Held::CMPCT))) {
                c.Violation("EndAndRelieve without Held == TRACKER|CMPCT");
                r.noop = true;
                return r;
            }
            const std::pair<std::pair<int, uint256>, uint64_t> rec{{peer, h}, stamp ? stamp->epoch : 0};
            if (stamp && stamp->matched && m_ended.count(rec) > 0) {          // second end in the same scope
                c.Violation("second EndAndRelieve for the same (peer, hash) in one scope");
                r.noop = true;
                return r;
            }
            auto pit = c.m_peers.find(peer);
            if (pit == c.m_peers.end()) {
                // E18 guard: the peer left (the reaper erased it) between the two acquisitions. There is no slot of its own
                // to end and no record to re-create; the by-hash effects of an acceptance still run.
                if (oc == Outcome::ACCEPTED) { c.m_completed[h] = {c.CompletedHeight(h), c.NowLocked()}; r.relieved = ReliefLocked(tok ? -1 : peer, h, d); }
                else r.noop = true;
                Suspend();
                return r;
            }
            PeerData& pd = pit->second;
            auto it = pd.slots.find(h);
            const bool have = it != pd.slots.end();
            // A stamp dies with its key (I12). A matched stamp whose (peer, hash) key is ABSENT (state S0) is for a slot that
            // something else already ended: the delivery's own by-hash end (CBlockFetcher::MarkBlockReceived ->
            // CBlockTracker::OnBlockReceived runs before the handler), E17, E18, expiry or the peer reaper. The end then runs
            // as an UNSTAMPED end in THIS transaction, so no other thread can admit a mark for the same (peer, hash)
            // between the drop and the end. With the key absent there is no slot to end, so: ACCEPTED runs as E12b (it
            // still writes the completed memo and runs relief), IGNORED runs as E12c (nothing changes), and REJECTED takes
            // the E12a noop (no tombstone, no memo). A key that is present (the same live incarnation, a newer
            // incarnation, a tombstone) keeps its stamp and is read as before. The scope record is kept, so a second end
            // with the same stamp in this one Txn stays a Violation: the drop below records the scope for every outcome, the
            // REJECTED one included (that end then takes the E12a noop). The absent-peer early return above records
            // nothing, so a second end for a departed peer in one Txn raises no
            // Violation. A second stamped end from a SEPARATE Txn raises no
            // Violation (there is no longer a per-peer record across transactions); it leaves the state the first one
            // left: ReliefLocked finds no fetch-live holder of h on a second run, and the memo keeps its height (its time is
            // the later end's).
            if (stamp && stamp->matched && !have) { m_ended.insert(rec); stamp = nullptr; }
            bool matched_now = false;
            if (stamp && stamp->matched && have && IsObligation(it->second.state) && IsC(it->second.state) &&
                it->second.kind == stamp->kind && it->second.gen == stamp->gen && it->second.epoch == stamp->epoch)
                matched_now = true;
            int height = have ? it->second.height : -1;
            if (matched_now) {
                if (oc == Outcome::REJECTED) {
                    State st = it->second.state;
                    if (st == State::S10) { c.Violation("E11 at a blocktxn key"); r.noop = true; return r; }
                    c.EraseSlot(peer, pd, it, d, *this);
                    TombLocked(peer, pd, h, height, d);
                    r.ended = r.tombstoned = r.own = true;
                } else {
                    c.EraseSlot(peer, pd, it, d, *this);
                    r.ended = r.own = true;
                    if (oc == Outcome::ACCEPTED) { c.m_completed[h] = {height, c.NowLocked()}; r.relieved = ReliefLocked(peer, h, d); }
                }
                m_ended.insert(rec);
            } else {
                if (oc == Outcome::REJECTED) {
                    // E12a: an unmatched garbage frame changes no slot (no reject, no fallback, no key erase, no
                    // tombstone), whatever state the slot is in, a mark included.
                    r.noop = true;
                    return r;
                }
                // E12b / E12c: the end by hash. A stamped end that is not matched_now (a newer incarnation of the same
                // (peer, hash)) lands here and ends whatever obligation the peer holds for h, which is correct for the two
                // outcomes that reach this line (REJECTED returned above): at site B an ACCEPTED or IGNORED end means the
                // node holds the block's bytes (ReleaseCmpctInFlightIfHeld: indexed or stored; or a good delivery:
                // ACCEPTED, ACCEPTED_ASYNC, ALREADY_HAVE, ORPHAN; IGNORED is exactly ALREADY_HAVE). A held block owes no
                // delivery, so the peer's obligation for the hash is over whichever incarnation it was; leaving the newer
                // incarnation live would leave an obligation that only a second delivery of a block we already hold
                // could end. This is Core's by-hash MarkBlockReceived.
                if (have && IsObligation(it->second.state) && (!tok || SameIncarnation(it->second, *tok))) {
                    c.EraseSlot(peer, pd, it, d, *this);
                    r.ended = r.own = true;
                    if (stamp && stamp->matched) m_ended.insert(rec);
                }
                if (oc == Outcome::ACCEPTED) { c.m_completed[h] = {height >= 0 ? height : c.CompletedHeight(h), c.NowLocked()}; r.relieved = ReliefLocked(tok ? -1 : peer, h, d); }   // R3-1: a token end that did not own the slot also relieves the same peer's newer entry (a row, key and epoch kept)
                if (!r.ended) r.noop = (oc == Outcome::IGNORED);
            }
            Suspend();
            return r;
        }
        // E10: S10 -> S11, fresh epoch. F6-R8 (4): like E2.b the mark stays PROVISIONAL in this transaction (it takes no new seq
        // and no new anchor); it is judged from the instant its full-block GETDATA is enqueued, by the same token-checked
        // publication (RequestSent, with the token this call hands back: the new incarnation's gen and epoch).
        bool Fallback(int peer, const uint256& h, const Stamp& st, std::vector<Delta>& d, AdmissionToken* out = nullptr) {
            CPeerDownloadClock& c = m_c;
            PeerData& pd = c.m_peers[peer];
            auto it = pd.slots.find(h);
            if (it == pd.slots.end() || it->second.state != State::S10 || !st.matched || st.kind != Kind::BLOCKTXN ||
                st.epoch != it->second.epoch) { c.Violation("Fallback outside S10 or with a stale stamp"); return false; }
            Slot& s = it->second;
            s.state = State::S11; s.kind = Kind::BLOCK; s.gen = 2; s.prov = true;
            s.epoch = ++pd.next_epoch;
            Emit(d, Delta::MARK_FALLBACK, peer, h, s.height, s.seq, s.epoch, CMPCT);
            if (out) { out->valid = true; out->gen = s.gen; out->epoch = s.epoch; }
            return true;
        }
        // PUBLICATION (E2.a GETBLOCKTXN, E2.b / E10 full-block GETDATA): the request for the provisional own mark is enqueued, so
        // the mark is judged from now. The activation is ONE-SHOT and token-checked: it requires the own incarnation still
        // PROVISIONAL (a second call is a no-op: no anchor, seq or key change) and takes a FRESH seq together with anchor = now,
        // so an obligation of the same peer created in the unpublished window keeps the earlier seq and the earlier anchor
        // (the front stays the earliest deadline, I27).
        bool RequestSent(int peer, const uint256& h, const AdmissionToken& tok, std::vector<Delta>& d) {
            CPeerDownloadClock& c = m_c;
            auto pit = c.m_peers.find(peer);
            if (pit == c.m_peers.end()) return false;
            auto it = pit->second.slots.find(h);
            if (it == pit->second.slots.end() || !IsMark(it->second.state) || !SameIncarnation(it->second, tok) || !it->second.prov) return false;
            Slot& s = it->second;
            s.prov = false;
            s.seq = ++c.m_next_seq;
            s.anchor = c.NowLocked();
            Emit(d, Delta::MARK_RESEQ, peer, h, s.height, s.seq, s.epoch, CMPCT);
            return true;
        }
        // F6-R7: is the own mark at (peer, h) still the incarnation this admission created? Read-only; the E2.a attach and send
        // are part of the token-checked end, so a stale token attaches nothing and sends nothing.
        bool IsAdmittedIncarnation(int peer, const uint256& h, const AdmissionToken& tok) const {
            auto pit = m_c.m_peers.find(peer);
            if (pit == m_c.m_peers.end()) return false;
            auto it = pit->second.slots.find(h);
            return it != pit->second.slots.end() && IsMark(it->second.state) && SameIncarnation(it->second, tok);
        }
        // F6-R8 (1): the publication check. The own incarnation, still UNPUBLISHED (provisional). Read-only; a failed check sends nothing.
        bool IsAdmittedUnpublished(int peer, const uint256& h, const AdmissionToken& tok) const {
            auto pit = m_c.m_peers.find(peer);
            if (pit == m_c.m_peers.end()) return false;
            auto it = pit->second.slots.find(h);
            return it != pit->second.slots.end() && IsMark(it->second.state) && SameIncarnation(it->second, tok) && it->second.prov;
        }
        // E2.b: the admitted S9 mark whose decode FAILED (READ_STATUS_FAILED / merkle mismatch / over-domain) is
        // born S11. The E10 effects at the admission instant, no S9/S10 interval, no E10 (a slot born at generation 2
        // has no bump, I21). False when the own admission is gone (an E17 / E18 / expiry landed between the two
        // acquisitions): nothing is owed, nothing is to be requested, and no Violation.
        // R4-3: with a token the end is taken only for the incarnation the first acquisition created, still the admitted S9
        // mark; a slot that is absent or a NEWER incarnation is NOT-FOUND: false, nothing written, no Violation.
        // F6-R9 (3): the SAME incarnation in any other state is a counted Violation (false, nothing written): a frame can no
        // longer move an unpublished mark (OnFrame E5 / E7), so that branch is unreachable, and it is here so that any future
        // path that moves one fails a test instead of stranding a slot.
        bool FailedAdmissionToFallback(int peer, const uint256& h, std::vector<Delta>& d, AdmissionToken* tok = nullptr) {
            CPeerDownloadClock& c = m_c;
            auto pit = c.m_peers.find(peer);
            if (pit == c.m_peers.end()) return false;
            PeerData& pd = pit->second;
            auto it = pd.slots.find(h);
            if (it == pd.slots.end()) return false;
            Slot& s = it->second;
            if (tok) {
                if (!SameIncarnation(s, *tok)) return false;
                if (!(s.state == State::S9 && s.kind == Kind::BLOCKTXN && s.prov)) {
                    c.Violation("E2.b on a moved admitted mark");
                    return false;
                }
            }
            if (s.state != State::S9 || s.kind != Kind::BLOCKTXN || s.gen != 1) {
                c.Violation("E2.b outside an admitted S9 mark");
                return false;
            }
            // F6-R6: the mark stays PROVISIONAL here; it is judged from the instant the full-block request is published
            // (RequestSent, with the token this call hands back: the new incarnation's gen and epoch). F6-R8 (2): the seq and
            // the anchor are written at that publication only, not here (the admission's seq keeps the slot unique meanwhile).
            s.state = State::S11; s.kind = Kind::BLOCK; s.gen = 2;
            s.epoch = ++pd.next_epoch;
            Emit(d, Delta::MARK_FALLBACK, peer, h, s.height, s.seq, s.epoch, CMPCT);
            if (tok) { tok->gen = s.gen; tok->epoch = s.epoch; }
            return true;
        }
        // E2.d: the admitted S9 mark whose announcement was INVALID, or whose inline reconstruction was REJECTED by
        // validation, becomes the tombstone (E20 in the same transaction). No request was sent, so nothing is relieved.
        // Node-side not-found fallback: the node takes two acquisitions (admit, then this end). An E17 / E18 between
        // them erases the own admission; the end then finds no mark and returns false: NO tombstone, NO E20 eviction,
        // no Violation (the caller still applies `punish(p)`, which does not depend on the slot). A present slot that
        // is not an admitted S9 mark is a Violation.
        // R3-1: with a token the end is taken only for that same incarnation in S9; an absent slot or another incarnation is
        // the not-found fallback: false, nothing written, never a Violation. F6-R9 (3): the SAME incarnation in any other
        // state is a counted Violation (unreachable since a frame cannot move an unpublished mark; see FailedAdmissionToFallback).
        // A false from the node's E2.d call sites is therefore the not-found end.
        bool RejectAdmittedMark(int peer, const uint256& h, std::vector<Delta>& d, const AdmissionToken* tok = nullptr) {
            CPeerDownloadClock& c = m_c;
            auto pit = c.m_peers.find(peer);
            if (pit == c.m_peers.end()) return false;
            PeerData& pd = pit->second;
            auto it = pd.slots.find(h);
            if (it == pd.slots.end()) return false;
            if (tok) {
                if (!SameIncarnation(it->second, *tok)) return false;
                if (!(it->second.state == State::S9 && it->second.kind == Kind::BLOCKTXN && it->second.prov)) {
                    c.Violation("E2.d on a moved admitted mark");
                    return false;
                }
            }
            if (it->second.state != State::S9 || it->second.kind != Kind::BLOCKTXN || it->second.gen != 1) {
                c.Violation("E2.d outside an admitted S9 mark");
                return false;
            }
            const int height = it->second.height;
            c.EraseSlot(peer, pd, it, d, *this);
            TombLocked(peer, pd, h, height, d);
            Suspend();
            return true;
        }
        // E10 at the handler for a matched garbage blocktxn. The frame stamp is emulated here until the socket
        // thread stamps (P2): an S9 mark is completed to S10 (E5/E7), then the fallback applies. False when the slot
        // is not an S9/S10 blocktxn key (gone, or another incarnation): nothing is re-phased, no Violation.
        // P2: with `real` (the stamp the socket thread issued) nothing is emulated: the fallback applies only while the
        // slot is still that stamp incarnation in S10 (second reading of TRANSITIONS section 6 step 2); else false.
        bool FallbackFromReply(int peer, const uint256& h, std::vector<Delta>& d, const Stamp* real = nullptr, AdmissionToken* out = nullptr) {
            CPeerDownloadClock& c = m_c;
            auto pit = c.m_peers.find(peer);
            if (pit == c.m_peers.end()) return false;
            PeerData& pd = pit->second;
            auto it = pd.slots.find(h);
            if (it == pd.slots.end() || it->second.kind != Kind::BLOCKTXN) return false;
            if (real) {
                if (!real->matched || real->kind != Kind::BLOCKTXN || it->second.state != State::S10 ||
                    it->second.gen != real->gen || it->second.epoch != real->epoch) return false;
                return Fallback(peer, h, *real, d, out);
            }
            if (it->second.state == State::S9) it->second.state = State::S10;
            if (it->second.state != State::S10) return false;
            Stamp st; st.matched = true; st.hash = h; st.kind = Kind::BLOCKTXN; st.gen = it->second.gen; st.epoch = it->second.epoch;
            return Fallback(peer, h, st, d, out);
        }
        // E14-E16 / E21: live fetch entry -> row (never dropped)
        bool Withdraw(int peer, const uint256& h, std::vector<Delta>& d) {
            PeerData& pd = m_c.m_peers[peer];
            auto it = pd.slots.find(h);
            if (it == pd.slots.end() || !IsFetchLive(it->second.state)) return false;
            ToRowLocked(peer, h, it->second, d);
            return true;
        }
        size_t WithdrawAll(int peer, std::vector<Delta>& d) {
            PeerData& pd = m_c.m_peers[peer];
            size_t n = 0;
            for (auto& se : pd.slots) if (IsFetchLive(se.second.state)) { ToRowLocked(peer, se.first, se.second, d); ++n; }
            return n;
        }
        /// Erase one mark or tombstone of (peer, hash) with no receipt and no memo (a mark whose connection was gone).
        bool WithdrawMark(int peer, const uint256& h, std::vector<Delta>& d, const AdmissionToken* tok = nullptr) {
            auto pit = m_c.m_peers.find(peer);
            if (pit == m_c.m_peers.end()) return false;   // E18 guard: a peer that left is not re-created by a stale end
            PeerData& pd = pit->second;
            auto it = pd.slots.find(h);
            if (it == pd.slots.end() || !(IsMark(it->second.state) || it->second.state == State::S13)) return false;
            if (tok && !SameIncarnation(it->second, *tok)) return false;
            m_c.EraseSlot(peer, pd, it, d, *this);
            return true;
        }
        // E17
        void ClearAbove(int x, std::vector<Delta>& d) {
            CPeerDownloadClock& c = m_c;
            for (auto& pe : c.m_peers) {
                PeerData& pd = pe.second;
                std::vector<std::pair<uint64_t, std::pair<uint256, bool>>> rerecord;   // (old seq, hash)
                for (auto it = pd.slots.begin(); it != pd.slots.end();) {
                    if (it->second.height > x) {
                        if (it->second.state != State::S13 && IsAnnouncedState(it->second.state))
                            rerecord.push_back({it->second.seq, {it->first, true}});
                        const uint256 hh = it->first;
                        auto cur = it++;
                        c.EraseSlot(pe.first, pd, cur, d, *this);
                        (void)hh;
                    } else ++it;
                }
                std::sort(rerecord.begin(), rerecord.end());
                for (const auto& r : rerecord) c.Record(pd, r.second.first, r.second.second);
            }
            Suspend();
        }
        // E18: the ONE transaction; both projections' Delta lists are produced here
        void OnPeerDisconnected(int peer, std::vector<Delta>& d) {
            CPeerDownloadClock& c = m_c;
            auto pit = c.m_peers.find(peer);
            if (pit == c.m_peers.end()) return;
            PeerData& pd = pit->second;
            for (auto it = pd.slots.begin(); it != pd.slots.end();) {
                auto cur = it++;
                c.EraseSlot(peer, pd, cur, d, *this);
            }
            Suspend();
            c.m_peers.erase(pit);
        }
        // E19
        size_t ExpireTombstones(std::vector<Delta>& d) {
            CPeerDownloadClock& c = m_c;
            const time_point now = c.NowLocked();
            size_t n = 0;
            for (auto& pe : c.m_peers)
                for (auto it = pe.second.slots.begin(); it != pe.second.slots.end();) {
                    auto cur = it++;
                    if (cur->second.state == State::S13 && now > cur->second.tomb_t + std::chrono::seconds(TOMBSTONE_TTL_SECONDS)) {
                        c.EraseSlot(pe.first, pe.second, cur, d, *this);
                        ++n;
                    }
                }
            return n;
        }
        size_t ExpireCompleted() {
            CPeerDownloadClock& c = m_c;
            const time_point now = c.NowLocked();
            size_t n = 0;
            for (auto it = c.m_completed.begin(); it != c.m_completed.end();)
                if (now > it->second.second + std::chrono::seconds(COMPLETED_TTL_SECONDS)) { it = c.m_completed.erase(it); ++n; }
                else ++it;
            return n;
        }
        void MarkCompleted(const uint256& h, int height) { m_c.m_completed[h] = {height, m_c.NowLocked()}; }
        /// Erase every by-hash memo whose stored height lies in [lo, hi]. Returns how many were erased.
        size_t EraseCompletedInRange(int lo, int hi) {
            size_t n = 0;
            for (auto it = m_c.m_completed.begin(); it != m_c.m_completed.end();) {
                if (it->second.first >= lo && it->second.first <= hi) { it = m_c.m_completed.erase(it); ++n; }
                else ++it;
            }
            return n;
        }
        /// Marks the point inside the cell where the clock write is done and the owner has not applied its Deltas.
        void Suspend() { if (m_c.m_txn_hook && PeerDownloadClockTestMode::IsEnabled()) m_c.m_txn_hook(); }

    private:
        friend class CPeerDownloadClock;
        void Emit(std::vector<Delta>& d, Delta::Op op, int peer, const uint256& h, int height, uint64_t seq, uint64_t epoch, Held need) {
            Delta x; x.op = op; x.peer = peer; x.hash = h; x.height = height; x.seq = seq; x.epoch = epoch;
            d.push_back(x);
            m_need |= uint8_t(need);
        }
        void NoteNeed(Held need) { m_need |= uint8_t(need); }
        static bool IsAnnouncedState(State s) { return s == State::S3 || s == State::S4 || s == State::S7 || s == State::S8 || IsMark(s); }
        void ToRowLocked(int peer, const uint256& h, Slot& s, std::vector<Delta>& d) {
            m_c.m_height_owner.erase(s.height);
            s.state = ToRow(s.state);
            Emit(d, Delta::ENTRY_TO_ROW, peer, h, s.height, s.seq, s.epoch, TRACKER);
        }
        static bool SameIncarnation(const Slot& s, const AdmissionToken& t) { return t.valid && s.gen == t.gen && s.epoch == t.epoch; }
        // E13: every OTHER peer's fetch holder of h becomes a row
        size_t ReliefLocked(int from_peer, const uint256& h, std::vector<Delta>& d) {
            size_t n = 0;
            for (auto& pe : m_c.m_peers) {
                if (pe.first == from_peer) continue;
                auto it = pe.second.slots.find(h);
                if (it != pe.second.slots.end() && IsFetchLive(it->second.state)) { ToRowLocked(pe.first, h, it->second, d); ++n; }
            }
            return n;
        }
        void TombLocked(int peer, PeerData& pd, const uint256& h, int height, std::vector<Delta>& d) {
            Slot t;
            t.state = State::S13; t.height = height; t.seq = 0; t.tomb_t = m_c.NowLocked(); t.tomb_n = ++m_c.m_next_tomb;
            pd.slots[h] = t;
            Emit(d, Delta::TOMB_ADD, peer, h, height, 0, 0, CMPCT);
            // E20: the 65th evicts the oldest (least tomb_t)
            size_t n = CountState(pd, State::S13);
            if (n > MAX_TOMBSTONES_PER_PEER) {
                auto oldest = pd.slots.end();
                for (auto it = pd.slots.begin(); it != pd.slots.end(); ++it)
                    if (it->second.state == State::S13 && it->first != h &&
                        (oldest == pd.slots.end() || it->second.tomb_t < oldest->second.tomb_t ||
                         (it->second.tomb_t == oldest->second.tomb_t && it->second.tomb_n < oldest->second.tomb_n))) oldest = it;
                if (oldest != pd.slots.end()) m_c.EraseSlot(peer, pd, oldest, d, *this);
            }
        }
        /// Promote every U slot the FINAL ring announces, plus (E4) those whose ancestry bit is set and whose snapshot
        /// epoch still equals the slot's (P5: a re-incarnated slot is skipped). Ascending old seq, fresh seqs in that order.
        void PromoteLocked(int peer, PeerData& pd, std::vector<Delta>& d, const Watch* w = nullptr,
                           const std::vector<std::pair<uint256, bool>>* ancestry = nullptr) {
            using It = std::map<uint256, Slot>::iterator;
            std::vector<std::pair<uint64_t, It>> order;
            for (It it = pd.slots.begin(); it != pd.slots.end(); ++it) if (IsUnannounced(it->second.state)) order.push_back({it->second.seq, it});
            std::sort(order.begin(), order.end(), [](const std::pair<uint64_t, It>& a, const std::pair<uint64_t, It>& b) { return a.first < b.first; });
            for (auto& o : order) {
                Slot& s = o.second->second;
                const uint256* hp = &o.second->first;
                bool ann = m_c.InRing(pd, *hp);
                if (!ann && w && ancestry) {
                    bool snap = false;
                    for (const USlot& u : w->u_slots) if (u.hash == *hp && u.epoch == s.epoch) { snap = true; break; }
                    if (snap) for (const auto& a : *ancestry) if (a.first == *hp && a.second) { ann = true; break; }
                }
                if (!ann) continue;
                s.state = Promoted(s.state);
                s.seq = ++m_c.m_next_seq; s.anchor = m_c.NowLocked();
                if (IsFetchLive(s.state)) Emit(d, Delta::ENTRY_RESEQ, peer, *hp, s.height, s.seq, s.epoch, TRACKER);
            }
        }

        CPeerDownloadClock& m_c;
        std::lock_guard<std::mutex> m_lock;
        struct DepthGuard { DepthGuard() { ++TxnDepth(); } ~DepthGuard() { --TxnDepth(); } } m_depth;
        uint8_t m_held;
        uint8_t m_need = 0;
        static constexpr Held TRACKER = Held::TRACKER;
        static constexpr Held CMPCT = Held::CMPCT;
        std::set<std::pair<std::pair<int, uint256>, uint64_t>> m_ended;
    };

private:
    friend class Txn;
    static int& TxnDepth() {
        thread_local int d = 0;
        static_assert(std::is_trivially_destructible<int>::value,
                      "a thread_local's destructor would run on freed storage here");
        return d;
    }
    static size_t CountState(const PeerData& pd, State st) {
        size_t n = 0;
        for (const auto& se : pd.slots) if (se.second.state == st) ++n;
        return n;
    }
    time_point NowLocked() const { return m_frozen ? m_frozen_at : Clock::now(); }
    void Violation(const std::string& what) {
        ++m_violation_count;
        m_last_violations.push_back(what);
        if (m_last_violations.size() > VIOLATION_KEEP) m_last_violations.pop_front();
        if (m_violation_count > m_expected_violations) UndeclaredViolationCounter().fetch_add(1);
        // Error level in every build, rate-limited: a violation that recurs per message must not flood the log.
        if (m_violation_count <= VIOLATION_LOG_FIRST || m_violation_count % VIOLATION_LOG_EVERY == 0) {
            ++m_violation_log_lines;
            std::fprintf(stderr, "ERROR: CPeerDownloadClock contract violation #%llu: %s\n",
                         static_cast<unsigned long long>(m_violation_count), what.c_str());
        }
    }
    bool AlreadyHaveLocked(const uint256& h) const {
        auto it = m_completed.find(h);
        return it != m_completed.end() && NowLocked() <= it->second.second + std::chrono::seconds(COMPLETED_TTL_SECONDS);
    }
    int CompletedHeight(const uint256& h) const { auto it = m_completed.find(h); return it == m_completed.end() ? -1 : it->second.first; }
    size_t TotalFetchLive() const {
        size_t n = 0;
        for (const auto& pe : m_peers) for (const auto& se : pe.second.slots) if (IsFetchLive(se.second.state)) ++n;
        return n;
    }
    static bool InRing(const PeerData& pd, const uint256& h) {
        for (const auto& e : pd.ring) if (e.first == h) return true;
        return false;
    }
    /// record(p, H, known): dedup; append; at capacity evict the oldest unknown, else the oldest; never the incoming.
    static void Record(PeerData& pd, const uint256& h, bool known) {
        for (auto it = pd.ring.begin(); it != pd.ring.end(); ++it)
            if (it->first == h) { known = known || it->second; pd.ring.erase(it); pd.ring.emplace_back(h, known); return; }
        if (pd.ring.size() >= RING_CAPACITY) {
            auto victim = pd.ring.end();
            for (auto it = pd.ring.begin(); it != pd.ring.end(); ++it) if (!it->second) { victim = it; break; }
            if (victim == pd.ring.end()) victim = pd.ring.begin();
            pd.ring.erase(victim);
        }
        pd.ring.emplace_back(h, known);
    }
    /// Erase one slot with its projection effects (key, entry/row/mark/tombstone, counts).
    void EraseSlot(int peer, PeerData& pd, std::map<uint256, Slot>::iterator it, std::vector<Delta>& d, Txn& t) {
        const Slot& s = it->second;
        if (PeerDownloadClockTestMode::IsEnabled() && (s.state == State::S0)) Violation("EndSlot on a dead slot");
        if (IsFetchLive(s.state)) { m_height_owner.erase(s.height); t.Emit(d, Delta::ENTRY_ERASE, peer, it->first, s.height, s.seq, s.epoch, Held::TRACKER); }
        else if (IsMark(s.state)) {
            auto mc = m_mark_count.find(it->first);
            if (mc != m_mark_count.end() && --mc->second == 0) m_mark_count.erase(mc);
            t.Emit(d, Delta::MARK_ERASE, peer, it->first, s.height, s.seq, s.epoch, Held::CMPCT);
        } else if (s.state == State::S13) t.Emit(d, Delta::TOMB_ERASE, peer, it->first, s.height, 0, 0, Held::CMPCT);
        pd.slots.erase(it);
    }
    std::string CheckLocked() const {
        std::map<int, std::pair<int, uint256>> owners;
        std::map<uint256, size_t> marks;
        std::set<uint64_t> seqs;
        for (const auto& pe : m_peers) {
            size_t fetch = 0, mk = 0, transit = 0, tomb = 0;
            for (const auto& se : pe.second.slots) {
                const Slot& s = se.second;
                if (s.state == State::S0) return "I15: an S0 slot is stored";
                if (IsFetch(s.state)) ++fetch;
                if (IsMark(s.state)) { ++mk; ++marks[se.first]; }
                if (IsFetchLive(s.state)) {
                    ++transit;
                    if (owners.count(s.height)) return "I18: two live entries at one height";
                    owners[s.height] = {pe.first, se.first};
                }
                if (s.state == State::S13) { ++tomb; if (s.seq != 0) return "I11: a tombstone carries a seq"; }
                else if (s.seq == 0 || !seqs.insert(s.seq).second) return "I12: obligation without a unique seq";
            }
            if (fetch > MAX_FETCH_PER_PEER) return "I17: fetch bound";
            if (mk > MAX_MARKS_PER_PEER) return "I17: mark bound";
            if (transit > MAX_TRANSIT_PER_PEER) return "I17: transit bound";
            if (tomb > MAX_TOMBSTONES_PER_PEER) return "I11: tombstone bound";
            if (pe.second.ring.size() > RING_CAPACITY) return "I9: ring bound";
        }
        if (owners.size() != m_height_owner.size()) return "I18: by-height index disagrees with the slot table";
        for (const auto& o : owners) {
            auto it = m_height_owner.find(o.first);
            if (it == m_height_owner.end() || it->second != o.second) return "I18: by-height index disagrees with the slot table";
        }
        if (marks != m_mark_count) return "I12: per-block mark counts disagree with the slot table";
        return std::string();
    }

    mutable std::mutex m_mutex;
    std::map<int, PeerData> m_peers;
    std::map<int, std::pair<int, uint256>> m_height_owner;         // height -> (peer, hash): the tracker's by-height projection
    std::map<uint256, size_t> m_mark_count;                         // per-block mark count over all peers
    std::map<uint256, std::pair<int, time_point>> m_completed;      // by HASH (R8)
    uint64_t m_next_seq = 0;
    uint64_t m_next_tomb = 0;                                       // tombstone creation counter (E20 tie-break)
    bool m_frozen = false;
    time_point m_frozen_at{};
    std::function<void()> m_txn_hook;
    uint8_t m_cur_held = 0;   // the locks the open Txn declared (written under m_mutex by the Txn ctor)
    std::function<std::string(const CPeerDownloadClock&)> m_projection_checker;
    uint64_t m_violation_count = 0;                 // exact
    std::deque<std::string> m_last_violations;      // at most VIOLATION_KEEP
    uint64_t m_violation_log_lines = 0;
    size_t m_expected_violations = 0;
};

inline CPeerDownloadClock::Held operator|(CPeerDownloadClock::Held a, CPeerDownloadClock::Held b) {
    return CPeerDownloadClock::Held(uint8_t(a) | uint8_t(b));
}

#endif // DILITHION_NET_PEER_DOWNLOAD_CLOCK_H
