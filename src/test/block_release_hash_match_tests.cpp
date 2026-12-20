// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Hash-matched by-height block release (the Bitcoin Core #27608 class).
//
// INVARIANT UNDER TEST. A block delivery releases only the download request for
// THAT block. The by-height release in CBlockFetcher::OnBlockReceived releases
// only when the tracked hash equals the delivered hash, so a delivery never
// clears download state that belongs to a different block HASH. The peer is
// not compared: a request for the same hash is released regardless of peer.
// Plus the pieces that keep that safe and live:
//   * the hash release clears EVERY request for the held block (one hash can be
//     tracked at two heights) and the hash index stays sound;
//   * success credit follows the release AND the sender;
//   * a timeout snapshot hands out generation tokens, and a requeue only removes
//     the exact request instance the LATEST snapshot saw;
//   * while synced, a node-driven sweep from CIbdCoordinator::Tick removes any
//     request aged >= STALE_REQUEST_SECONDS (120 s), at most once per 10 s;
//   * verbose, rate-bounded diagnostics.
//
// ONE FILE, TWO TREES. This file must also COMPILE against the unmodified base
// tree (the inverse control): arms that must fail there fail on a named check,
// never by compile error. Every API that exists only after the change (the
// tracker clock seam, SweepStaleRequestsIfDue, GetSyncedSweepCount, RemoveStale,
// CheckTimeoutsWithGeneration, RemoveIfGeneration, STALE_REQUEST_SECONDS, the
// two-argument OnBlockReceivedByHeight) is reached only through a C++17
// detection trait plus `if constexpr` inside a template whose types are the
// template parameters, so the discarded branch is never instantiated. On a tree
// without the API such an arm reports BOOST_CHECK_MESSAGE(false, "<arm>: <API>
// absent"). A characterization arm never touches such an API.
//
// Each sub-assertion is its own test case (fresh fetcher, tracker, peer manager,
// and coordinator where used), so the per-tree verdict matrix is read straight
// off the case verdicts. Each arm asserts its starting tracker state before the
// stimulus and proves the production branch ran by result code AND tracker
// state; a log line is never the only proof.
//
// Ages: where an exact age matters the tracker clock is frozen, the entry is
// inserted, and the clock is advanced by exactly the stated amount. Seam-free
// arms (which must behave the same on both trees) age entries with a 2 ms real
// sleep and a 0 s timeout instead.

#include <boost/test/unit_test.hpp>

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <node/block_index.h>
#include <node/block_processing.h>
#include <node/blockchain_storage.h>
#include <node/genesis.h>
#include <node/fork_manager.h>
#include <node/ibd_coordinator.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <amount.h>
#include <util/logging.h>
#include <test/reward_shape_fixture.h>
#include <test/scoped_chain_params.h>
#include <test/slot_clock_violation_fixture.h>

// NodeContext holds unique_ptr members whose complete types are needed wherever
// a NodeContext is default-constructed/destructed.
#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/blockencodings.h>
#include <net/connman.h>
#include <net/headers_manager.h>
#include <net/net.h>
#include <net/orphan_manager.h>
#include <net/peers.h>
#include <net/socket.h>
#include <node/block_validation_queue.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

extern CChainState g_chainstate;

namespace {

// ===========================================================================
// Detection traits for the APIs the change adds.
// ===========================================================================
template <typename T, typename = void> struct HasClockSeam : std::false_type {};
template <typename T>
struct HasClockSeam<T, std::void_t<decltype(std::declval<T&>().FreezeClockForTest()),
                                   decltype(std::declval<T&>().AdvanceClockForTest(std::chrono::nanoseconds(0))),
                                   decltype(std::declval<const T&>().Now())>> : std::true_type {};

template <typename T, typename = void> struct HasStaleConstant : std::false_type {};
template <typename T> struct HasStaleConstant<T, std::void_t<decltype(T::STALE_REQUEST_SECONDS)>> : std::true_type {};

template <typename T, typename = void> struct HasWithdrawStale : std::false_type {};
template <typename T> struct HasWithdrawStale<T, std::void_t<decltype(std::declval<T&>().WithdrawStale(0))>> : std::true_type {};

template <typename T, typename = void> struct HasOneArgByHeight : std::false_type {};
template <typename T>
struct HasOneArgByHeight<T, std::void_t<decltype(std::declval<T&>().OnBlockReceivedByHeight(0))>> : std::true_type {};

template <typename T, typename = void> struct HasTwoArgByHeight : std::false_type {};
template <typename T>
struct HasTwoArgByHeight<T, std::void_t<decltype(std::declval<T&>().OnBlockReceivedByHeight(0, std::declval<const uint256&>()))>>
    : std::true_type {};

template <typename F, typename = void> struct HasSyncedSweep : std::false_type {};
template <typename F>
struct HasSyncedSweep<F, std::void_t<decltype(std::declval<F&>().SweepStaleRequestsIfDue(std::chrono::seconds(0),
                                                                                         std::chrono::seconds(0))),
                                     decltype(std::declval<const F&>().GetSyncedSweepCount())>> : std::true_type {};

template <typename TR, typename FE>
constexpr bool kHasSweepAndSeam = HasClockSeam<TR>::value && HasStaleConstant<TR>::value &&
                                  HasWithdrawStale<TR>::value && HasSyncedSweep<FE>::value;

// The global tracker as a DEPENDENT type (so calls on it are only checked when
// the enclosing template branch is instantiated).
template <typename TR> TR& TrackerAs() { return static_cast<TR&>(*g_node_context.block_tracker); }

// ===========================================================================
// Small helpers.
// ===========================================================================
uint256 Hx(uint8_t tag) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = tag;
    h.data[1] = 0xA7;
    h.data[31] = 0x3C;
    return h;
}

std::string Fmt(const std::map<int, NodeId>& m) {
    std::ostringstream o;
    o << "{";
    bool first = true;
    for (const auto& [h, p] : m) {
        if (!first) o << ",";
        first = false;
        o << h << ":" << p;
    }
    o << "}";
    return o.str();
}

std::string FmtPairs(const std::vector<std::pair<int, NodeId>>& v) {
    std::ostringstream o;
    o << "[";
    for (size_t i = 0; i < v.size(); ++i) o << (i ? "," : "") << "(" << v[i].first << "," << v[i].second << ")";
    o << "]";
    return o.str();
}

bool Contains(const std::vector<std::pair<int, NodeId>>& v, int h, NodeId p) {
    return std::find(v.begin(), v.end(), std::make_pair(h, p)) != v.end();
}

void SleepMs(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

// std::cout / std::cerr capture by rdbuf swap.
struct StreamCapture {
    std::ostream& os;
    std::ostringstream buf;
    std::streambuf* old;
    explicit StreamCapture(std::ostream& s) : os(s), old(s.rdbuf(buf.rdbuf())) {}
    ~StreamCapture() { os.rdbuf(old); }
    std::string str() const { return buf.str(); }
};

struct VerboseOn {
    bool old;
    VerboseOn() : old(g_verbose.exchange(true)) {}
    ~VerboseOn() { g_verbose.store(old); }
};

std::vector<std::string> LinesContaining(const std::string& text, const std::string& needle) {
    std::vector<std::string> out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (line.find(needle) != std::string::npos) out.push_back(line);
    }
    return out;
}

// "key=value" field of a log line ("" if absent).
std::string Field(const std::string& line, const std::string& key) {
    const std::string k = " " + key + "=";
    auto pos = line.find(k);
    if (pos == std::string::npos) return "";
    pos += k.size();
    auto end = line.find(' ', pos);
    return line.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
}

const char* const kSkippedTag = "[BlockFetcher] by-height release skipped: height=";
const char* const kSuppressedTag = "[BlockFetcher] by-height release skipped: suppressed=";

// ===========================================================================
// Unit rig: a fresh tracker (installed as the global the fetcher reads), a
// fresh peer manager and a fresh fetcher, per arm.
// ===========================================================================
struct UnitRig {
    std::unique_ptr<CBlockTracker> saved_tracker;
    CPeerManager pm{""};
    std::unique_ptr<CBlockFetcher> fetcher;

    UnitRig() {
        saved_tracker = std::move(g_node_context.block_tracker);
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
        fetcher = std::make_unique<CBlockFetcher>(&pm);
    }
    ~UnitRig() {
        fetcher.reset();
        g_node_context.block_tracker = std::move(saved_tracker);
    }
    CBlockTracker& tracker() { return *g_node_context.block_tracker; }

    int AddPeer(uint8_t octet) {
        NetProtocol::CAddress addr;
        addr.SetIPv4(0x0A0B0C00u | octet);  // 10.11.12.x -- never a seed
        addr.port = 19444;
        auto peer = pm.AddPeer(addr);
        BOOST_REQUIRE(peer != nullptr);
        return peer->id;
    }
};

struct PeerSnap {
    int downloaded;
    std::chrono::steady_clock::time_point last_success;
    int best_height;
    uint256 best_hash;
    std::chrono::steady_clock::time_point last_tip;
};

PeerSnap Snap(CPeerManager& pm, int id) {
    auto p = pm.GetPeer(id);
    BOOST_REQUIRE(p != nullptr);
    return PeerSnap{p->nBlocksDownloaded, p->lastSuccessTime, p->best_known_height, p->best_known_hash,
                    p->last_tip_update};
}
bool SameCredit(const PeerSnap& a, const PeerSnap& b) {
    return a.downloaded == b.downloaded && a.last_success == b.last_success;
}
bool SameTip(const PeerSnap& a, const PeerSnap& b) {
    return a.best_height == b.best_height && a.best_hash == b.best_hash && a.last_tip == b.last_tip;
}

// Arms one request through the production creator and asserts it landed.
void Arm(UnitRig& rig, NodeId peer, int height, const uint256& hash) {
    BOOST_REQUIRE_MESSAGE(rig.fetcher->RequestBlockFromPeer(peer, height, hash),
                          "setup: RequestBlockFromPeer(" << peer << "," << height << ") must be accepted");
}

// Suite fixture: Regtest params for every case, restored afterwards.
struct LaneTParams : SlotClockViolationFixture {
    dilithion_test::ScopedChainParams scope{Dilithion::ChainParams::Regtest()};
};

}  // namespace

// D5 test seam (friend of CIbdCoordinator): drives the strike block of RetryTimeoutsAndStalls on a chosen sync peer.
struct IbdStrikeTestAccess {
    static void SetSyncPeer(CIbdCoordinator& c, int p) { c.m_blocks_sync_peer = p; c.m_blocks_sync_peer_consecutive_timeouts = 0; }
    static int SyncPeer(const CIbdCoordinator& c) { return c.m_blocks_sync_peer; }
    static int Strikes(const CIbdCoordinator& c) { return c.m_blocks_sync_peer_consecutive_timeouts; }
    static void Retry(CIbdCoordinator& c) { c.RetryTimeoutsAndStalls(); }
};

BOOST_FIXTURE_TEST_SUITE(block_release_hash_match_tests, LaneTParams)

// ===========================================================================
// A-01: a delivery of X at H must NOT release A's request for Y at H.
// ===========================================================================
namespace {
struct A01Setup {
    UnitRig rig;
    int A = -1, B = -1;
    const int H = 10;
    const uint256 X = Hx(0x11), Y = Hx(0x22);
    PeerSnap b0{};
    bool result = true;
    A01Setup() {
        A = rig.AddPeer(1);
        B = rig.AddPeer(2);
        Arm(rig, A, H, Y);
        BOOST_REQUIRE_EQUAL(Fmt(rig.tracker().GetTrackedHeights()), Fmt({{H, A}}));
        BOOST_REQUIRE_EQUAL(rig.tracker().GetHeightForHash(Y), H);
        BOOST_REQUIRE_EQUAL(rig.tracker().GetTotalInFlight(), 1);
        b0 = Snap(rig.pm, B);
        result = rig.fetcher->OnBlockReceived(B, H, X);  // the stimulus
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(A01a_conflicting_delivery_returns_false) {
    A01Setup s;
    BOOST_CHECK_MESSAGE(!s.result, "A-01(a): OnBlockReceived(B,H,X) must return false while (A,H,Y) is tracked");
}
BOOST_AUTO_TEST_CASE(A01b_conflicting_delivery_keeps_the_entry) {
    A01Setup s;
    auto tracked = s.rig.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(s.rig.tracker().GetHeightForHash(s.Y) == s.H && tracked.count(s.H) && tracked[s.H] == s.A,
                        "A-01(b): (A,H,Y) must stay tracked and indexed; tracked=" << Fmt(tracked)
                        << " idx(Y)=" << s.rig.tracker().GetHeightForHash(s.Y));
}
BOOST_AUTO_TEST_CASE(A01c_conflicting_delivery_keeps_counts) {
    A01Setup s;
    BOOST_CHECK_MESSAGE(s.rig.tracker().GetTotalInFlight() == 1 && s.rig.tracker().GetPeerInFlightCount(s.A) == 1,
                        "A-01(c): total and A's in-flight count must be unchanged (total="
                        << s.rig.tracker().GetTotalInFlight() << " A=" << s.rig.tracker().GetPeerInFlightCount(s.A) << ")");
}
BOOST_AUTO_TEST_CASE(A01d_conflicting_delivery_leaves_sender_tip) {
    A01Setup s;
    PeerSnap b1 = Snap(s.rig.pm, s.B);
    BOOST_CHECK_MESSAGE(SameTip(s.b0, b1), "A-01(d): B's best_known_height/hash must be unchanged (height "
                        << s.b0.best_height << " -> " << b1.best_height << ")");
}

// ===========================================================================
// A-02: the matched release.
// ===========================================================================
BOOST_AUTO_TEST_CASE(A02_matched_release) {
    UnitRig rig;
    const int A = rig.AddPeer(1);
    const int H = 12;
    const uint256 X = Hx(0x31);
    Arm(rig, A, H, X);
    BOOST_REQUIRE_EQUAL(rig.tracker().GetPeerInFlightCount(A), 1);
    BOOST_REQUIRE(Snap(rig.pm, A).best_height < H);

    const bool r = rig.fetcher->OnBlockReceived(A, H, X);
    BOOST_CHECK_MESSAGE(r, "A-02: matched OnBlockReceived must return true");
    BOOST_CHECK_MESSAGE(rig.tracker().GetTrackedHeights().count(H) == 0, "A-02: H must no longer be tracked");
    BOOST_CHECK_MESSAGE(rig.tracker().GetHeightForHash(X) == -1, "A-02: hash index must be erased");
    BOOST_CHECK_MESSAGE(rig.tracker().GetPeerInFlightCount(A) == 0, "A-02: A's in-flight count must drop by 1");
    PeerSnap a = Snap(rig.pm, A);
    BOOST_CHECK_MESSAGE(a.best_height == H && a.best_hash == X, "A-02: A's best-known tip must become (H,X)");
}

// ===========================================================================
// A-03: the held block releases the request whoever delivered it.
// ===========================================================================
BOOST_AUTO_TEST_CASE(A03_by_height_other_sender_same_hash_releases) {
    UnitRig rig;
    const int A = rig.AddPeer(1), B = rig.AddPeer(2);
    const int H = 13;
    const uint256 X = Hx(0x32);
    Arm(rig, A, H, X);
    const bool r = rig.fetcher->OnBlockReceived(B, H, X);
    BOOST_CHECK_MESSAGE(r && rig.tracker().GetTotalInFlight() == 0,
                        "A-03: OnBlockReceived(B,H,X) must release A's request for the same block");
}
BOOST_AUTO_TEST_CASE(A03_hash_release_other_sender_releases) {
    UnitRig rig;
    const int A = rig.AddPeer(1), B = rig.AddPeer(2);
    const int H = 13;
    const uint256 X = Hx(0x33);
    Arm(rig, A, H, X);
    rig.fetcher->MarkBlockReceived(B, X);
    BOOST_CHECK_MESSAGE(rig.tracker().GetTotalInFlight() == 0 && rig.tracker().GetHeightForHash(X) == -1,
                        "A-03: MarkBlockReceived(B,X) must release A's request (held block => clear every request)");
}

// ===========================================================================
// A-04 (a)/(d): API shape, via the detection idiom.
// ===========================================================================
BOOST_AUTO_TEST_CASE(A04a_no_one_argument_by_height_release) {
    BOOST_CHECK_MESSAGE(!HasOneArgByHeight<CBlockTracker>::value,
                        "A-04(a): a one-argument (hash-blind) CBlockTracker::OnBlockReceivedByHeight still exists");
}
BOOST_AUTO_TEST_CASE(A04d_two_argument_by_height_release_detected) {
    BOOST_CHECK_MESSAGE(HasTwoArgByHeight<CBlockTracker>::value,
                        "A-04(d): OnBlockReceivedByHeight(int, const uint256&) absent");
}

// ===========================================================================
// A-05 .. A-08, A-14, A-15, A-12/C (e)-(h): E2E through the real ProcessNewBlock.
// Harness: a REAL temp CBlockchainDB and the REAL global g_chainstate with a
// real genesis index; ConnectTip/DisconnectTip replaced by the test-hook
// stand-ins (they set VALID_CHAIN|HAVE_DATA and pnext as the real ones do).
// Same recipe as process_new_block_fixture_tests. Adds what the synced-branch
// and orphan paths need: an orphan manager, a (never started) CConnman, a
// message processor, ctx.block_tracker aliasing the global tracker the fetcher
// reads, and a CIbdCoordinator on demand.
// ===========================================================================
namespace {

CTransactionRef MakeCoinbaseLikeTx(uint8_t fill) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 nullPrev;
    std::vector<uint8_t> sig{0xCB, fill};
    tx.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, sig, CTxIn::SEQUENCE_FINAL));
    std::vector<uint8_t> scriptPubKey(20, fill);
    AddRewardOutputs(tx, 1, scriptPubKey);
    return MakeTransactionRef(std::move(tx));
}

CTransactionRef MakeInputlessTx(uint8_t fill, uint64_t amount = 10 * COIN) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    std::vector<uint8_t> scriptPubKey(20, fill);
    tx.vout.push_back(CTxOut(amount, scriptPubKey));
    return MakeTransactionRef(std::move(tx));
}

void WriteCompactSizeInline(std::vector<uint8_t>& data, uint64_t size) {
    if (size < 253) {
        data.push_back(static_cast<uint8_t>(size));
    } else if (size <= 0xFFFF) {
        data.push_back(253);
        data.push_back(static_cast<uint8_t>(size & 0xFF));
        data.push_back(static_cast<uint8_t>((size >> 8) & 0xFF));
    } else {
        data.push_back(254);
        for (int i = 0; i < 4; ++i) data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
    }
}

std::vector<uint8_t> SerializeTxs(const std::vector<CTransactionRef>& txs) {
    std::vector<uint8_t> vtx;
    WriteCompactSizeInline(vtx, txs.size());
    for (const auto& tx : txs) {
        auto data = tx->Serialize();
        vtx.insert(vtx.end(), data.begin(), data.end());
    }
    return vtx;
}

// A legacy (nVersion=1) child of `parent` with a real merkle root and the live
// expected nBits.
CBlock MakeChildBlock(const CBlockIndex* parent, const std::vector<CTransactionRef>& txs, uint32_t nonce) {
    CBlockValidator v;
    CBlock b;
    b.nVersion = 1;
    b.hashPrevBlock = parent->GetBlockHash();
    b.hashMerkleRoot = v.BuildMerkleRoot(txs);
    b.nTime = parent->nTime + 60;
    b.nBits = GetNextWorkRequired(parent, static_cast<int64_t>(b.nTime));
    b.nNonce = nonce;
    b.vtx = SerializeTxs(txs);
    return b;
}

// A child of a header that is known only to the headers manager (no index).
CBlock MakeChildOfHeader(const CBlockHeader& parent, const uint256& parentHash,
                         const std::vector<CTransactionRef>& txs, uint32_t nonce) {
    CBlockValidator v;
    CBlock b;
    b.nVersion = 1;
    b.hashPrevBlock = parentHash;
    b.hashMerkleRoot = v.BuildMerkleRoot(txs);
    b.nTime = parent.nTime + 60;
    b.nBits = parent.nBits;
    b.nNonce = nonce;
    b.vtx = SerializeTxs(txs);
    return b;
}

// Hashes for the precomputed-hash (Phase 2 live) mode: below / above any target.
uint256 SmallHash(uint8_t tag) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = tag;
    h.data[1] = 0x42;
    return h;
}
uint256 HugeHash(uint8_t tag) {
    uint256 h;
    std::memset(h.data, 0xFF, 32);
    h.data[0] = tag;
    return h;
}

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& tag) {
        std::random_device rd;
        std::ostringstream oss;
        oss << "dilithion-lane-t-" << tag << "-" << rd();
        path = std::filesystem::temp_directory_path() / oss.str();
        std::error_code ec;
        std::filesystem::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::string str() const { return path.string(); }
};

enum class IdentityMode {
    HeadersManagerBelowCheckpoint,  // identity from a real CHeadersManager, Phase 2 skipped (sync shape)
    PrecomputedNoCheckpoint,        // precomputed identity, Phase 2 LIVE (post-sync shape)
};

struct RelHarness {
    Dilithion::ChainParams params;
    dilithion_test::ChainParamsRestorer paramsRestore;
    // Takes the ambient global tracker out for the harness's lifetime and puts
    // it back afterwards (also when the constructor throws). Declared before
    // ctx, so it is destroyed after the alias below has released ctx's copy.
    struct GlobalTrackerRestorer {
        std::unique_ptr<CBlockTracker> saved{std::move(g_node_context.block_tracker)};
        ~GlobalTrackerRestorer() { g_node_context.block_tracker = std::move(saved); }
    } trackerRestore;
    TempDir dir;
    CBlockchainDB db;
    NodeContext ctx;
    // Declared AFTER ctx so it is destroyed first: ctx.block_tracker aliases the
    // global tracker and must never delete it.
    struct TrackerAlias {
        NodeContext& c;
        ~TrackerAlias() { (void)c.block_tracker.release(); }
    } alias{ctx};
    std::unique_ptr<CNetMessageProcessor> processor;
    std::unique_ptr<CIbdCoordinator> coordinator;
    CBlock genesis;
    uint256 genesisHash;
    CBlockIndex* pGenesis{nullptr};

    RelHarness(const std::string& tag, IdentityMode mode)
        : params(Dilithion::ChainParams::Regtest()), dir(tag)
    {
        params.vdfActivationHeight = 999999999;
        params.vdfExclusiveHeight = 999999999;
        params.timestampValidationHeight = 999999999;
        params.dfmpActivationHeight = 0;
        params.dfmpAssumeValidHeight = 1000;
        params.checkpoints.clear();
        if (mode == IdentityMode::HeadersManagerBelowCheckpoint) {
            uint256 sentinel;
            std::memset(sentinel.data, 0xEE, 32);
            params.checkpoints.emplace_back(100, sentinel);
        } else {
            params.network = Dilithion::TESTNET;
            params.blockTime = 60;
            // DFMP is not under test here: its blocks carry MIK-less coinbases.
            // The "below assume-valid" floor above needs IBD or checkpoint
            // evidence (round 2b), which this synced, checkpoint-free mode lacks,
            // so DFMP judges these blocks in full; since the v4.6.0 activation
            // discipline (D-15) the identity half of that verdict rejects at
            // arrival. A pre-activation DFMP height keeps them DFMP-free.
            params.dfmpActivationHeight = 999999999;
        }
        Dilithion::g_chainParams = &params;
        g_node_context.headers_chain_invalid.store(false);
        BOOST_REQUIRE_MESSAGE(!ForkManager::GetInstance().HasActiveFork(),
                              "harness precondition: no active fork in the process-wide ForkManager");

        BOOST_REQUIRE_MESSAGE(db.Open(dir.str(), true), "temp CBlockchainDB must open");
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(&db);
        g_chainstate.SetTestConnectTipOverride([](CBlockIndex* p, const CBlock&) {
            p->nStatus |= CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            if (p->pprev) p->pprev->pnext = p;
            return true;
        });
        g_chainstate.SetTestDisconnectTipOverride([](CBlockIndex* p) {
            p->nStatus &= ~static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_CHAIN);
            if (p->pprev) p->pprev->pnext = nullptr;
            return true;
        });

        genesis = Genesis::CreateGenesisBlockForChain();
        BOOST_REQUIRE_NO_THROW(genesisHash = Genesis::GetGenesisHash());
        BOOST_REQUIRE(db.WriteBlock(genesisHash, genesis));
        {
            auto pidx = std::make_unique<CBlockIndex>(genesis);
            pidx->phashBlock = genesisHash;
            pidx->pprev = nullptr;
            pidx->nHeight = 0;
            pidx->nChainWork = pidx->GetBlockProof();
            pidx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(db.WriteBlockIndex(genesisHash, *pidx));
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(genesisHash, std::move(pidx)));
        }
        pGenesis = g_chainstate.GetBlockIndex(genesisHash);
        BOOST_REQUIRE(pGenesis != nullptr);
        bool reorg = false;
        BOOST_REQUIRE(g_chainstate.ActivateBestChain(pGenesis, genesis, reorg));
        BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 0);

        ctx.chainstate = &g_chainstate;
        ctx.blockchain_db = &db;
        ctx.peer_manager = std::make_unique<CPeerManager>("");
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
        g_node_context.block_tracker->AttachDownloadClock(ctx.download_clock);  // D5: the coordinator reads ctx's clock
        ctx.block_tracker.reset(g_node_context.block_tracker.get());  // alias, released by TrackerAlias
        ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
        ctx.orphan_manager = std::make_unique<COrphanManager>();
        ctx.connman = std::make_unique<CConnman>();  // never started: PushMessage to any peer returns false
        processor = std::make_unique<CNetMessageProcessor>(*ctx.peer_manager);
        ctx.message_processor = processor.get();
        if (mode == IdentityMode::HeadersManagerBelowCheckpoint) {
            ctx.headers_manager = std::make_unique<CHeadersManager>();
        }
    }

    ~RelHarness() {
        coordinator.reset();
        ctx.message_processor = nullptr;
        processor.reset();
        ctx.connman.reset();
        ctx.orphan_manager.reset();
        ctx.headers_manager.reset();
        ctx.block_fetcher.reset();
        ctx.peer_manager.reset();
        (void)ctx.block_tracker.release();
        g_node_context.block_tracker.reset();
        g_chainstate.SetTestConnectTipOverride(nullptr);
        g_chainstate.SetTestDisconnectTipOverride(nullptr);
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.Cleanup();
        db.Close();
        g_node_context.headers_chain_invalid.store(false);
        Dilithion::g_chainParams = paramsRestore.saved();
    }

    CBlockTracker& tracker() { return *g_node_context.block_tracker; }
    CBlockFetcher& fetcher() { return *ctx.block_fetcher; }

    uint256 SeedHeader(const CBlockHeader& h, int expectedHeight) {
        BOOST_REQUIRE(ctx.headers_manager);
        BOOST_REQUIRE_MESSAGE(ctx.headers_manager->ProcessHeaders(/*peer=*/0, {h}),
                              "headers manager must accept the header below the checkpoint");
        uint256 id = ctx.headers_manager->GetRandomXHashAtHeight(expectedHeight);
        BOOST_REQUIRE_MESSAGE(id == h.GetHash(), "identity at height " << expectedHeight << " must be the seeded header");
        return id;
    }

    BlockProcessResult Deliver(const CBlock& b, const uint256* precomputed = nullptr, int peer = -1) {
        return ProcessNewBlock(ctx, db, peer, b, precomputed);
    }

    int AddPeer(uint8_t octet) {
        NetProtocol::CAddress addr;
        addr.SetIPv4(0x0A010200u | octet);
        addr.port = 19444;
        auto peer = ctx.peer_manager->AddPeer(addr);
        BOOST_REQUIRE(peer != nullptr);
        return peer->id;
    }

    uint256 TipHash() const {
        const CBlockIndex* t = g_chainstate.GetTip();
        return t ? t->GetBlockHash() : uint256();
    }

    CIbdCoordinator& Coordinator() {
        if (!coordinator) coordinator = std::make_unique<CIbdCoordinator>(g_chainstate, ctx);
        return *coordinator;
    }

    // Header-mode chain: genesis -> B1 at height 1, connected through the real
    // ProcessNewBlock. Headers and chain both at height 1 (synced).
    CBlock B1;
    uint256 H1;
    void ConnectB1() {
        B1 = MakeChildBlock(pGenesis, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 11);
        H1 = SeedHeader(B1, 1);
        BlockProcessResult r = Deliver(B1);
        BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ACCEPTED,
                              "setup: B1 must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
        BOOST_REQUIRE(TipHash() == H1);
        BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 1);
    }
    // The connect left a by-hash memo for B1 (the slot table refuses a fresh ask of a held hash until it ages
    // out, COMPLETED_TTL_SECONDS). The cases that arm a request for B1 AFTER connecting it age the memo out first.
    void AgeOutMemo() {
        tracker().FreezeClockForTest();
        BOOST_REQUIRE(tracker().AdvanceClockForTest(std::chrono::seconds(CPeerDownloadClock::COMPLETED_TTL_SECONDS + 1)));
    }

    // A competing header at height 1 (sibling of B1), known to the headers
    // manager only -- not in chainstate. Returns its hash.
    CBlock Yb;
    uint256 Yh;
    void SeedCompetingHeaderAt1() {
        Yb = MakeChildBlock(pGenesis, {MakeCoinbaseLikeTx(0x61), MakeInputlessTx(0x62)}, 31);
        BOOST_REQUIRE_MESSAGE(ctx.headers_manager->ProcessHeaders(/*peer=*/0, {Yb}),
                              "headers manager must accept the competing header at height 1");
        Yh = Yb.GetHash();
        BOOST_REQUIRE(Yh != H1);
        BOOST_REQUIRE_EQUAL(ctx.headers_manager->GetHeightForHash(Yh), 1);
        BOOST_REQUIRE(g_chainstate.GetBlockIndex(Yh) == nullptr);
        BOOST_REQUIRE_EQUAL(ctx.headers_manager->GetBestHeight(), 1);
    }
};

}  // namespace

// A-05: :1310 ALREADY_HAVE must not release another block's request at H.
BOOST_AUTO_TEST_CASE(A05_already_have_keeps_other_blocks_request) {
    RelHarness h("a05", IdentityMode::HeadersManagerBelowCheckpoint);
    h.ConnectB1();
    const int A = h.AddPeer(1), B = h.AddPeer(2);
    const uint256 Y = Hx(0x5E);  // the fork-recovery request for a different block at H=1
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, 1, Y));
    BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{1, A}}));

    BlockProcessResult r = h.Deliver(h.B1, nullptr, B);  // B re-sends the held block
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ALREADY_HAVE,
                        "A-05: re-sent held block must be ALREADY_HAVE (got " << BlockProcessResultToString(r) << ")");
    auto tracked = h.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(tracked.count(1) && tracked[1] == A && h.tracker().GetHeightForHash(Y) == 1,
                        "A-05: A's request for Y at H must survive; tracked=" << Fmt(tracked));
    BOOST_CHECK_MESSAGE(h.tracker().GetTotalInFlight() == 1, "A-05: in-flight must be 1");
}

// A-06: :1342 stuck re-activation must not release another block's request.
BOOST_AUTO_TEST_CASE(A06_stuck_reactivation_keeps_other_blocks_request) {
    RelHarness h("a06", IdentityMode::HeadersManagerBelowCheckpoint);
    h.ConnectB1();
    // Sibling Z at height 1: stored with data but not active (equal work).
    CBlock Z = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0x5A), MakeInputlessTx(0x5B)}, 21);
    const uint256 Zh = Z.GetHash();
    BOOST_REQUIRE(Zh != h.H1);
    (void)h.Deliver(Z);  // peer -1: store Z; nothing tracked yet
    CBlockIndex* pz = g_chainstate.GetBlockIndex(Zh);
    BOOST_REQUIRE_MESSAGE(pz != nullptr && pz->HaveData(), "setup: Z must be stored with data");
    BOOST_REQUIRE_MESSAGE(!(pz->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) && h.TipHash() == h.H1,
                          "setup: Z must not be active");
    const int A = h.AddPeer(1), B = h.AddPeer(2);
    const uint256 Y = Hx(0x6E);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, 1, Y));
    BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{1, A}}));

    BlockProcessResult r;
    std::string out;
    {
        VerboseOn v;
        StreamCapture cap(std::cout);
        r = h.Deliver(Z, nullptr, B);
        out = cap.str();
    }
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
                        "A-06: stuck re-activation must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    const auto lines = LinesContaining(out, "Successfully activated previously stuck block");
    BOOST_CHECK_MESSAGE(lines.size() == 1, "A-06: the :1337 line must appear exactly once (got " << lines.size() << ")");
    auto tracked = h.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(tracked.count(1) && tracked[1] == A && h.tracker().GetHeightForHash(Y) == 1,
                        "A-06: A's request for Y at H must survive; tracked=" << Fmt(tracked));
}

// Lane L1's A-17 (CON-10): ProcessNewBlock adopts a caller's precomputed hash
// only when the headers manager holds, under that hash, a header field-equal
// to the block's; otherwise it computes the block's own hash. A fixture that
// delivers under a synthetic identity therefore files the header under it
// first (the record a headers sync leaves for a block known by that hash). The
// headers manager is created only when the mode has none. (COORD ruling
// 2026-10-01, contract Amendment L1-D: the fixture is fixed, not the
// expectation.)
static void FileSyntheticIdentity(RelHarness& h, const CBlock& b, const uint256& id) {
    if (!h.ctx.headers_manager) h.ctx.headers_manager = std::make_unique<CHeadersManager>();
    h.ctx.headers_manager->OnBlockActivated(b, id);
    CBlockHeader stored;
    BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->GetHeader(id, stored) && stored.hashMerkleRoot == b.hashMerkleRoot &&
                              stored.nNonce == b.nNonce,
                          "setup: the header must be filed under its synthetic identity");
}

// A-07: :768 zero-work sibling (Phase 2 live) must not release A's request.
BOOST_AUTO_TEST_CASE(A07_zero_work_sibling_keeps_request_and_sender_tip) {
    RelHarness h("a07", IdentityMode::PrecomputedNoCheckpoint);
    CBlock A1 = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0xA1), MakeInputlessTx(0xA2)}, 1);
    uint256 hA1 = SmallHash(0xA1);
    FileSyntheticIdentity(h, A1, hA1);
    BOOST_REQUIRE_EQUAL(static_cast<int>(h.Deliver(A1, &hA1)), static_cast<int>(BlockProcessResult::ACCEPTED));
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 1);
    const int PA = h.AddPeer(1), PB = h.AddPeer(2);
    const uint256 X = SmallHash(0x77);  // the node asked PA for X at tip+1
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 2, X));
    BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{2, PA}}));
    const PeerSnap b0 = Snap(*h.ctx.peer_manager, PB);

    CBlock noWork = MakeChildBlock(g_chainstate.GetTip(), {MakeCoinbaseLikeTx(0xE1)}, 99);
    uint256 hNoWork = HugeHash(0xE1);  // expected nBits, hash fails the target
    FileSyntheticIdentity(h, noWork, hNoWork);
    BlockProcessResult r;
    std::string err;
    {
        StreamCapture cap(std::cerr);
        r = h.Deliver(noWork, &hNoWork, PB);
        err = cap.str();
    }
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::INVALID_POW,
                        "A-07: zero-work sibling must be INVALID_POW (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(LinesContaining(err, "invalid basic PoW at height").size() == 1,
                        "A-07: the :756 line must appear exactly once");
    BOOST_CHECK_MESSAGE(Fmt(h.tracker().GetTrackedHeights()) == Fmt({{2, PA}}),
                        "A-07: PA's request must still be tracked; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
    const PeerSnap b1 = Snap(*h.ctx.peer_manager, PB);
    BOOST_CHECK_MESSAGE(b1.best_height == b0.best_height,
                        "A-07: PB's best_known_height must be unchanged (" << b0.best_height << " -> " << b1.best_height << ")");
}

// A-08: honest controls through the same harness.
BOOST_AUTO_TEST_CASE(A08a_honest_delivery_releases) {
    RelHarness h("a08a", IdentityMode::HeadersManagerBelowCheckpoint);
    CBlock B = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 11);
    const uint256 X = h.SeedHeader(B, 1);
    const int A = h.AddPeer(1);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, 1, X));
    BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{1, A}}));
    BlockProcessResult r = h.Deliver(B, nullptr, A);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED,
                        "A-08(a): honest block must be ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.tracker().GetTotalInFlight() == 0, "A-08(a): tracker must be empty");
    BOOST_CHECK_MESSAGE(h.tracker().GetHeightForHash(X) == -1, "A-08(a): index must be erased");
}
BOOST_AUTO_TEST_CASE(A08b_already_have_releases_its_own_request) {
    RelHarness h("a08b", IdentityMode::HeadersManagerBelowCheckpoint);
    h.ConnectB1();
    h.AgeOutMemo();
    const int A = h.AddPeer(1), B = h.AddPeer(2);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, 1, h.H1));
    BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{1, A}}));
    BlockProcessResult r = h.Deliver(h.B1, nullptr, B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ALREADY_HAVE,
                        "A-08(b): must be ALREADY_HAVE (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.tracker().GetTotalInFlight() == 0 && h.tracker().GetHeightForHash(h.H1) == -1,
                        "A-08(b): the request for the held block itself must be released at :1310");
}

// A-14(a): wrong-height ALREADY_HAVE leaves the guessed-height entry.
BOOST_AUTO_TEST_CASE(A14a_wrong_height_entry_survives_already_have) {
    RelHarness h("a14a", IdentityMode::HeadersManagerBelowCheckpoint);
    h.ConnectB1();
    h.AgeOutMemo();  // X = B1 held at Hr = 1
    const int A = h.AddPeer(1), B = h.AddPeer(2);
    const int Hg = 5;
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, Hg, h.H1));
    BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{Hg, A}}));
    BlockProcessResult r = h.Deliver(h.B1, nullptr, B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ALREADY_HAVE,
                        "A-14(a): must be ALREADY_HAVE (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(Fmt(h.tracker().GetTrackedHeights()) == Fmt({{Hg, A}}),
                        "A-14(a): the guessed-height entry must remain; tracked=" << Fmt(h.tracker().GetTrackedHeights()));
}

// A-15, re-characterized to lane L1's contracted behaviour (A-14 / A-20(a);
// COORD ruling 2026-10-01, contract Amendment L1-D). A body-gate refusal
// releases NOTHING: the refusal returns before BlockTrackerGuard, so A's
// in-flight request for H stays tracked against A, and the sender is not
// credited. Liveness: the request is not stranded. It is listed as stalled once
// its age passes the timeout (0 s here, A-09's mechanism), requeued, and
// re-assigned to another peer.
BOOST_AUTO_TEST_CASE(A15_body_gate_refusal_keeps_the_request_until_its_timeout_requeue) {
    RelHarness h("a15", IdentityMode::HeadersManagerBelowCheckpoint);
    std::vector<CTransactionRef> honest{MakeCoinbaseLikeTx(0x11), MakeInputlessTx(0x22), MakeInputlessTx(0x33)};
    CBlock Bh = MakeChildBlock(h.pGenesis, honest, 7);
    CBlock M = Bh;  // identical header (self-paired merkle), last tx duplicated
    M.vtx = SerializeTxs({honest[0], honest[1], honest[2], honest[2]});
    {
        CBlockValidator v;
        BOOST_REQUIRE_MESSAGE(v.BuildMerkleRoot({honest[0], honest[1], honest[2], honest[2]}) == Bh.hashMerkleRoot,
                              "setup: the body-gate twin must share the honest header");
    }
    const uint256 H = h.SeedHeader(Bh, 1);
    const int A = h.AddPeer(1), B = h.AddPeer(2);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, 1, H));
    BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{1, A}}));
    const PeerSnap b0 = Snap(*h.ctx.peer_manager, B);
    BlockProcessResult r = h.Deliver(M, nullptr, B);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::VALIDATION_ERROR,
                        "A-15: body-gate refusal must be VALIDATION_ERROR (got " << BlockProcessResultToString(r) << ")");
    auto tracked = h.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(tracked.count(1) && tracked[1] == A && h.tracker().GetHeightForHash(H) == 1 &&
                            h.tracker().GetTotalInFlight() == 1,
                        "A-15: a body-gate refusal releases nothing: A's request for H stays tracked; tracked="
                            << Fmt(tracked));
    const PeerSnap b1 = Snap(*h.ctx.peer_manager, B);
    BOOST_CHECK_MESSAGE(SameCredit(b0, b1) && b1.best_height == b0.best_height,
                        "A-15: the sender is neither credited nor moved (tip " << b0.best_height << " -> "
                                                                                << b1.best_height << ")");
    // Liveness: the kept request is not stranded.
    SleepMs(2);
    auto stalled = h.fetcher().GetStalledBlocks(std::chrono::seconds(0));
    BOOST_CHECK_MESSAGE(Contains(stalled, 1, A), "A-15: past its timeout the request is listed as stalled; got "
                                                     << FmtPairs(stalled));
    h.fetcher().RequeueBlock(1);
    BOOST_CHECK_MESSAGE(h.tracker().GetTrackedHeights().count(1) == 0, "A-15: the timeout requeue removes it");
    const int C = h.AddPeer(3);
    BOOST_CHECK_MESSAGE(h.fetcher().RequestBlockFromPeer(C, 1, H), "A-15: H is re-requested from another peer");
}

// ===========================================================================
// A-09 / A-10: the leftover is cleared by the timer and by disconnect.
// ===========================================================================
BOOST_AUTO_TEST_CASE(A09i_leftover_cleared_by_timeout) {
    A01Setup s;
    auto tracked = s.rig.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(tracked.count(s.H) && tracked[s.H] == s.A,
                        "A-09(i): leftover present after refused release; tracked=" << Fmt(tracked));
    SleepMs(2);
    auto stalled = s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
    BOOST_CHECK_MESSAGE(Contains(stalled, s.H, s.A), "A-09(i): GetStalledBlocks(0s) must list (H,A); got " << FmtPairs(stalled));
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.rig.tracker().GetTrackedHeights().count(s.H) == 0, "A-09(i): RequeueBlock must remove it");
    const int C = s.rig.AddPeer(3);
    BOOST_CHECK_MESSAGE(s.rig.fetcher->RequestBlockFromPeer(C, s.H, s.Y), "A-09(i): re-assignment to C must succeed");
}
BOOST_AUTO_TEST_CASE(A09ii_standalone_timeout_requeue) {
    UnitRig rig;
    const int A = rig.AddPeer(1), C = rig.AddPeer(3);
    const int H = 20;
    const uint256 Y = Hx(0x44);
    Arm(rig, A, H, Y);
    SleepMs(2);
    auto stalled = rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
    BOOST_CHECK_MESSAGE(Contains(stalled, H, A), "A-09(ii): GetStalledBlocks(0s) must list (H,A); got " << FmtPairs(stalled));
    rig.fetcher->RequeueBlock(H);
    BOOST_CHECK_MESSAGE(rig.tracker().GetTotalInFlight() == 0 && rig.tracker().GetHeightForHash(Y) == -1 &&
                        rig.tracker().GetPeerInFlightCount(A) == 0,
                        "A-09(ii): RequeueBlock must remove the entry and every index");
    BOOST_CHECK_MESSAGE(rig.fetcher->RequestBlockFromPeer(C, H, Y), "A-09(ii): C's re-request must succeed");
}
BOOST_AUTO_TEST_CASE(A10i_leftover_cleared_by_disconnect) {
    A01Setup s;
    auto tracked = s.rig.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(tracked.count(s.H) && tracked[s.H] == s.A,
                        "A-10(i): leftover present after refused release; tracked=" << Fmt(tracked));
    auto heights = s.rig.tracker().OnPeerDisconnected(s.A);
    BOOST_CHECK_MESSAGE(heights == std::vector<int>{s.H}, "A-10(i): OnPeerDisconnected(A) must return {H}");
    BOOST_CHECK_MESSAGE(s.rig.tracker().GetTotalInFlight() == 0, "A-10(i): tracker must be empty");
}
BOOST_AUTO_TEST_CASE(A10ii_standalone_disconnect) {
    UnitRig rig;
    const int A = rig.AddPeer(1);
    const int H = 21;
    const uint256 Y = Hx(0x45);
    Arm(rig, A, H, Y);
    auto heights = rig.tracker().OnPeerDisconnected(A);
    BOOST_CHECK_MESSAGE(heights == std::vector<int>{H}, "A-10(ii): OnPeerDisconnected(A) must return {H}");
    BOOST_CHECK_MESSAGE(rig.tracker().GetTotalInFlight() == 0 && rig.tracker().GetHeightForHash(Y) == -1 &&
                        rig.tracker().GetPeerInFlightCount(A) == 0,
                        "A-10(ii): every index must be empty");
}

// ===========================================================================
// A-11: success credit, both directions, both receipt paths.
// ===========================================================================
namespace {
struct CreditRig {
    UnitRig rig;
    int A = -1, B = -1;
    const int H = 30;
    const uint256 X = Hx(0x51), Y = Hx(0x52);
    CreditRig() {
        A = rig.AddPeer(1);
        B = rig.AddPeer(2);
        SleepMs(1);  // so a credit visibly moves lastSuccessTime
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(A11a_hash_path_matched_sender_credited_once) {
    CreditRig c;
    Arm(c.rig, c.A, c.H, c.X);
    const PeerSnap a0 = Snap(c.rig.pm, c.A), b0 = Snap(c.rig.pm, c.B);
    c.rig.fetcher->MarkBlockReceived(c.A, c.X);
    const PeerSnap a1 = Snap(c.rig.pm, c.A), b1 = Snap(c.rig.pm, c.B);
    BOOST_CHECK_MESSAGE(a1.downloaded == a0.downloaded + 1, "A-11(a): A must be credited exactly once");
    BOOST_CHECK_MESSAGE(SameCredit(b0, b1), "A-11(a): B must be unchanged");
}
BOOST_AUTO_TEST_CASE(A11b_hash_path_other_sender_releases_but_credits_nobody) {
    CreditRig c;
    Arm(c.rig, c.A, c.H, c.X);
    const PeerSnap a0 = Snap(c.rig.pm, c.A), b0 = Snap(c.rig.pm, c.B);
    c.rig.fetcher->MarkBlockReceived(c.B, c.X);
    BOOST_CHECK_MESSAGE(c.rig.tracker().GetHeightForHash(c.X) == -1 && c.rig.tracker().GetTotalInFlight() == 0,
                        "A-11(b): the request must be released");
    BOOST_CHECK_MESSAGE(SameCredit(b0, Snap(c.rig.pm, c.B)), "A-11(b): B (the sender) must not be credited");
    BOOST_CHECK_MESSAGE(SameCredit(a0, Snap(c.rig.pm, c.A)), "A-11(b): A (the released peer) must not be credited");
}
BOOST_AUTO_TEST_CASE(A11c_hash_path_unsolicited_no_credit) {
    CreditRig c;
    BOOST_REQUIRE_EQUAL(c.rig.tracker().GetTotalInFlight(), 0);
    const PeerSnap b0 = Snap(c.rig.pm, c.B);
    c.rig.fetcher->MarkBlockReceived(c.B, c.X);
    BOOST_CHECK_MESSAGE(SameCredit(b0, Snap(c.rig.pm, c.B)), "A-11(c): an unsolicited delivery must earn no credit");
}
BOOST_AUTO_TEST_CASE(A11d_hash_path_duplicate_credited_once) {
    CreditRig c;
    Arm(c.rig, c.A, c.H, c.X);
    const PeerSnap a0 = Snap(c.rig.pm, c.A);
    c.rig.fetcher->MarkBlockReceived(c.A, c.X);
    c.rig.fetcher->MarkBlockReceived(c.A, c.X);
    BOOST_CHECK_MESSAGE(Snap(c.rig.pm, c.A).downloaded == a0.downloaded + 1,
                        "A-11(d): a duplicate receipt must credit A exactly once (got +"
                        << (Snap(c.rig.pm, c.A).downloaded - a0.downloaded) << ")");
}
BOOST_AUTO_TEST_CASE(A11e_height_path_matched_sender_tip_no_credit) {
    CreditRig c;
    Arm(c.rig, c.A, c.H, c.X);
    const PeerSnap a0 = Snap(c.rig.pm, c.A);
    BOOST_REQUIRE(a0.best_height < c.H);
    BOOST_CHECK_MESSAGE(c.rig.fetcher->OnBlockReceived(c.A, c.H, c.X), "A-11(e): matched release must return true");
    const PeerSnap a1 = Snap(c.rig.pm, c.A);
    BOOST_CHECK_MESSAGE(a1.best_height == c.H && a1.best_hash == c.X, "A-11(e): A's tip must become (H,X)");
    BOOST_CHECK_MESSAGE(SameCredit(a0, a1), "A-11(e): the height path must never credit");
}
BOOST_AUTO_TEST_CASE(A11f_height_path_other_sender_tip_no_credit) {
    CreditRig c;
    Arm(c.rig, c.A, c.H, c.X);
    const PeerSnap a0 = Snap(c.rig.pm, c.A), b0 = Snap(c.rig.pm, c.B);
    BOOST_CHECK_MESSAGE(c.rig.fetcher->OnBlockReceived(c.B, c.H, c.X), "A-11(f): same-block release must return true");
    const PeerSnap a1 = Snap(c.rig.pm, c.A), b1 = Snap(c.rig.pm, c.B);
    BOOST_CHECK_MESSAGE(b1.best_height == c.H && b1.best_hash == c.X, "A-11(f): B holds X, so B's tip becomes (H,X)");
    BOOST_CHECK_MESSAGE(SameTip(a0, a1), "A-11(f): A's tip must be unchanged");
    BOOST_CHECK_MESSAGE(SameCredit(a0, a1) && SameCredit(b0, b1), "A-11(f): no credit on the height path");
}
BOOST_AUTO_TEST_CASE(A11g_height_path_untracked_no_tip) {
    CreditRig c;
    const PeerSnap b0 = Snap(c.rig.pm, c.B);
    BOOST_CHECK_MESSAGE(!c.rig.fetcher->OnBlockReceived(c.B, c.H, c.X), "A-11(g): untracked must return false");
    BOOST_CHECK_MESSAGE(SameTip(b0, Snap(c.rig.pm, c.B)), "A-11(g): no tip change");
}
BOOST_AUTO_TEST_CASE(A11h_height_path_conflicting_entry_no_tip) {
    CreditRig c;
    Arm(c.rig, c.A, c.H, c.Y);
    const PeerSnap b0 = Snap(c.rig.pm, c.B);
    (void)c.rig.fetcher->OnBlockReceived(c.B, c.H, c.X);
    BOOST_CHECK_MESSAGE(SameTip(b0, Snap(c.rig.pm, c.B)),
                        "A-11(h): a conflicting delivery must leave B's tip unchanged");
}
BOOST_AUTO_TEST_CASE(A11i_height_path_duplicate_no_second_update) {
    CreditRig c;
    Arm(c.rig, c.A, c.H, c.X);
    BOOST_REQUIRE(c.rig.fetcher->OnBlockReceived(c.A, c.H, c.X));
    BOOST_CHECK_MESSAGE(!c.rig.fetcher->OnBlockReceived(c.A, c.H, c.X), "A-11(i): the duplicate must return false");
    // The duplicate from a peer whose tip is still BELOW H: a tip update on a
    // non-release would be visible here (A's own tip is already H, where the
    // update is a no-op whether or not it runs).
    const PeerSnap b0 = Snap(c.rig.pm, c.B);
    BOOST_REQUIRE(b0.best_height < c.H);
    BOOST_CHECK_MESSAGE(!c.rig.fetcher->OnBlockReceived(c.B, c.H, c.X), "A-11(i): B's duplicate must return false");
    BOOST_CHECK_MESSAGE(SameTip(b0, Snap(c.rig.pm, c.B)), "A-11(i): no tip update on a duplicate that released nothing");
}

// ===========================================================================
// A-13: one hash at two heights.
// ===========================================================================
namespace {
struct TwinRig {
    UnitRig rig;
    int A = -1, Q = -1;
    int Hg, Hr;
    const uint256 X = Hx(0x71);
    TwinRig(int hg, int hr) : Hg(hg), Hr(hr) {
        A = rig.AddPeer(1);
        Q = rig.AddPeer(2);
        Arm(rig, A, Hg, X);  // guessed height, inserted first
        Arm(rig, Q, Hr, X);  // real height, inserted second (indexed)
        BOOST_REQUIRE_EQUAL(Fmt(rig.tracker().GetTrackedHeights()), Fmt({{Hg, A}, {Hr, Q}}));
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(A13a_two_heights_tracked_index_at_latest) {
    TwinRig t(50, 40);
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetHeightForHash(t.X) == t.Hr, "A-13(a): the index must map X to Hr");
}
BOOST_AUTO_TEST_CASE(A13b_hash_release_clears_both_twins) {
    TwinRig t(50, 40);
    t.rig.fetcher->MarkBlockReceived(t.Q, t.X);
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetTotalInFlight() == 0,
                        "A-13(b): MarkBlockReceived must release BOTH twins; tracked=" << Fmt(t.rig.tracker().GetTrackedHeights()));
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetPeerInFlightCount(t.A) == 0 && t.rig.tracker().GetPeerInFlightCount(t.Q) == 0,
                        "A-13(b): both peers' counts must drop");
}
BOOST_AUTO_TEST_CASE(A13c_requeue_unindexed_twin_keeps_index) {
    TwinRig t(50, 40);
    SleepMs(2);
    auto stalled = t.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
    BOOST_REQUIRE_MESSAGE(Contains(stalled, t.Hg, t.A) && Contains(stalled, t.Hr, t.Q), "setup: snapshot lists both");
    t.rig.fetcher->RequeueBlock(t.Hg);
    auto tracked = t.rig.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(tracked.count(t.Hr) == 1 && tracked.count(t.Hg) == 0, "A-13(c): Hr stays, Hg goes; " << Fmt(tracked));
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetHeightForHash(t.X) == t.Hr,
                        "A-13(c): the index must still map X to Hr (got " << t.rig.tracker().GetHeightForHash(t.X) << ")");
}
BOOST_AUTO_TEST_CASE(A13d_disconnect_unindexed_twin_keeps_index) {
    TwinRig t(50, 40);
    (void)t.rig.tracker().OnPeerDisconnected(t.A);
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetTrackedHeights().count(t.Hr) == 1, "A-13(d): Hr must stay tracked");
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetHeightForHash(t.X) == t.Hr,
                        "A-13(d): the index must still map X to Hr (got " << t.rig.tracker().GetHeightForHash(t.X) << ")");
}
BOOST_AUTO_TEST_CASE(A13e1_clear_above_unindexed_twin_keeps_index) {
    TwinRig t(50, 40);  // Hg > Hr
    BOOST_REQUIRE_EQUAL(t.rig.fetcher->ClearAboveHeight(45), 1);
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetHeightForHash(t.X) == t.Hr,
                        "A-13(e1): removing only the unindexed twin must leave X -> Hr (got "
                        << t.rig.tracker().GetHeightForHash(t.X) << ")");
}
BOOST_AUTO_TEST_CASE(A13e2_clear_above_indexed_twin_leaves_survivor_unindexed) {
    TwinRig t(40, 50);  // Hr > Hg
    BOOST_REQUIRE_EQUAL(t.rig.fetcher->ClearAboveHeight(45), 1);
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetTrackedHeights().count(t.Hg) == 1, "A-13(e2): the survivor at Hg must remain");
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetHeightForHash(t.X) == -1,
                        "A-13(e2): the survivor is unindexed (sound, incomplete)");
}
BOOST_AUTO_TEST_CASE(A13h_by_height_release_of_unindexed_twin_keeps_index) {
    TwinRig t(50, 40);
    BOOST_CHECK_MESSAGE(t.rig.fetcher->OnBlockReceived(t.A, t.Hg, t.X), "A-13(h): the by-height release of Hg must succeed");
    // OLD: Hg released, index still X -> Hr (the surviving twin stayed live).
    // NEW: a by-height release is an ACCEPTED end of hash X, which also relieves the other holder of X to a
    // row, so neither twin is live and the index holds no stale pointer (sound), with the memo set.
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetTrackedHeights().count(t.Hg) == 0, "A-13(h): Hg must be released");
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetTrackedHeights().count(t.Hr) == 0, "A-13(h): the twin at Hr is relieved too");
    BOOST_CHECK_MESSAGE(t.rig.tracker().GetHeightForHash(t.X) == -1,
                        "A-13(h): the index holds no pointer to a released height (got " << t.rig.tracker().GetHeightForHash(t.X) << ")");
    BOOST_CHECK_MESSAGE(t.rig.tracker().AlreadyHave(t.X), "A-13(h): the by-hash memo holds X");
}

// ===========================================================================
// A-16: snapshot-then-act interleavings (sequential simulation).
// ===========================================================================
namespace {
struct SnapRig {
    UnitRig rig;
    int A = -1, B = -1, C = -1;
    const int H = 60;
    const uint256 Y = Hx(0x81), Z = Hx(0x82);
    SnapRig() {
        A = rig.AddPeer(1);
        B = rig.AddPeer(2);
        C = rig.AddPeer(3);
    }
    // Arm (A,H,Y), age it 2 ms, and take the coordinator snapshot S.
    void ArmAndSnapshot() {
        Arm(rig, A, H, Y);
        SleepMs(2);
        auto s = rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
        BOOST_REQUIRE_MESSAGE(s.size() == 1 && Contains(s, H, A), "setup: S must list (H,A); got " << FmtPairs(s));
    }
    bool FreshSurvives(NodeId peer) {
        auto t = rig.tracker().GetTrackedHeights();
        return t.count(H) == 1 && t[H] == peer;
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(A16a_release_interleave_fresh_survives) {
    SnapRig s;
    s.ArmAndSnapshot();
    s.rig.fetcher->MarkBlockReceived(s.B, s.Y);
    Arm(s.rig, s.C, s.H, s.Z);
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.FreshSurvives(s.C), "A-16(a): (C,H,Z) must survive the stale requeue");
}
BOOST_AUTO_TEST_CASE(A16b_disconnect_interleave_fresh_survives) {
    SnapRig s;
    s.ArmAndSnapshot();
    (void)s.rig.tracker().OnPeerDisconnected(s.A);
    Arm(s.rig, s.C, s.H, s.Z);
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.FreshSurvives(s.C), "A-16(b): (C,H,Z) must survive the stale requeue");
}
BOOST_AUTO_TEST_CASE(A16c_same_hash_reinsert_survives_by_generation) {
    SnapRig s;
    s.ArmAndSnapshot();
    s.rig.fetcher->MarkBlockReceived(s.B, s.Y);
    // The release left a memo for Y, which refuses a same-hash re-insert until it ages out (COMPLETED_TTL_SECONDS).
    s.rig.tracker().FreezeClockForTest();
    BOOST_REQUIRE(s.rig.tracker().AdvanceClockForTest(std::chrono::seconds(CPeerDownloadClock::COMPLETED_TTL_SECONDS + 1)));
    Arm(s.rig, s.C, s.H, s.Y);
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.FreshSurvives(s.C), "A-16(c): (C,H,Y) must survive (checked by generation, not hash)");
}
BOOST_AUTO_TEST_CASE(A16d_orphan_parent_remover_characterization) {
    SnapRig s;
    Arm(s.rig, s.A, s.H, s.Y);
    const int age = s.rig.tracker().GetTrackingAge(s.H);  // the snapshot step, whatever its value
    BOOST_TEST_MESSAGE("A-16(d): GetTrackingAge(H) = " << age);
    s.rig.fetcher->MarkBlockReceived(s.B, s.Y);
    Arm(s.rig, s.C, s.H, s.Z);
    (void)s.rig.tracker().WithdrawHeight(s.H);  // direct, bypassing the coordinator's age guard
    BOOST_CHECK_MESSAGE(s.rig.tracker().GetTrackedHeights().count(s.H) == 0,
                        "A-16(d): the direct WithdrawHeight erases the fresh entry (residual, pinned)");
}
BOOST_AUTO_TEST_CASE(A16e_second_snapshot_omitting_fresh_entry) {
    SnapRig s;
    s.ArmAndSnapshot();
    s.rig.fetcher->MarkBlockReceived(s.B, s.Y);
    Arm(s.rig, s.C, s.H, s.Z);
    auto s2 = s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(60));  // the RPC poll's threshold
    BOOST_REQUIRE_MESSAGE(!Contains(s2, s.H, s.C), "setup: S2 must not list H");
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.FreshSurvives(s.C), "A-16(e): (C,H,Z) must survive; a missing token never falls back to a hash-blind removal");
}
BOOST_AUTO_TEST_CASE(A16f_second_snapshot_empty_refuses_then_next_pass_removes) {
    SnapRig s;
    s.ArmAndSnapshot();
    auto s2 = s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(3600));
    BOOST_REQUIRE_MESSAGE(s2.empty(), "setup: S2 (3600 s) must be empty");
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.FreshSurvives(s.A), "A-16(f): the requeue must be refused, (H,A) remains");
    SleepMs(1);
    auto s3 = s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
    BOOST_CHECK_MESSAGE(Contains(s3, s.H, s.A), "A-16(f): S3 must list (H,A)");
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.rig.tracker().GetTotalInFlight() == 0, "A-16(f): S3's requeue must remove it");
}
BOOST_AUTO_TEST_CASE(A16g_repeated_snapshot_removes) {
    SnapRig s;
    s.ArmAndSnapshot();
    auto s2 = s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
    BOOST_REQUIRE(Contains(s2, s.H, s.A));
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.rig.tracker().GetTotalInFlight() == 0, "A-16(g): a repeated snapshot keeps the token: removed");
}
BOOST_AUTO_TEST_CASE(A16i_token_consumed_second_requeue_leaves_fresh) {
    SnapRig s;
    s.ArmAndSnapshot();
    (void)s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_REQUIRE_EQUAL(s.rig.tracker().GetTotalInFlight(), 0);
    Arm(s.rig, s.C, s.H, s.Z);
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.FreshSurvives(s.C), "A-16(i): a second RequeueBlock must leave the fresh (C,H,Z)");
}
BOOST_AUTO_TEST_CASE(A16k_deferral_equals_interfered_passes) {
    SnapRig s;
    Arm(s.rig, s.A, s.H, s.Y);
    SleepMs(2);
    int deferrals = 0;
    // Pass 1: coordinator snapshot, an RPC-style 60 s snapshot omits H, requeue.
    BOOST_REQUIRE(Contains(s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0)), s.H, s.A));
    BOOST_REQUIRE(!Contains(s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(60)), s.H, s.A));
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.FreshSurvives(s.A),
                        "A-16(k): pass 1's requeue must be refused (an omitting snapshot replaced the token)");
    if (s.FreshSurvives(s.A)) ++deferrals;
    // Pass 2: an RPC-style snapshot that returns nothing.
    BOOST_CHECK_MESSAGE(Contains(s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0)), s.H, s.A),
                        "A-16(k): pass 2's coordinator snapshot must still list (H,A)");
    BOOST_CHECK_MESSAGE(s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(3600)).empty(),
                        "A-16(k): pass 2's RPC-style snapshot returns nothing");
    s.rig.fetcher->RequeueBlock(s.H);
    if (s.FreshSurvives(s.A)) ++deferrals;
    // Pass 3: no interference.
    auto s3 = s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(deferrals == 2, "A-16(k): deferral count must equal the interfered passes (2), got " << deferrals);
    BOOST_CHECK_MESSAGE(Contains(s3, s.H, s.A) && s.rig.tracker().GetTotalInFlight() == 0,
                        "A-16(k): removal must succeed on the first uninterrupted pass");
}
BOOST_AUTO_TEST_CASE(A16k2_three_polls_in_one_window_defer_once) {
    SnapRig s;
    Arm(s.rig, s.A, s.H, s.Y);
    SleepMs(2);
    int deferrals = 0;
    BOOST_REQUIRE(Contains(s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0)), s.H, s.A));
    (void)s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(60));
    (void)s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(3600));
    (void)s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(60));
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(s.FreshSurvives(s.A), "A-16(k2): the requeue after three omitting polls must be refused");
    if (s.FreshSurvives(s.A)) ++deferrals;
    BOOST_CHECK_MESSAGE(Contains(s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0)), s.H, s.A),
                        "A-16(k2): the next coordinator snapshot must still list (H,A)");
    s.rig.fetcher->RequeueBlock(s.H);
    BOOST_CHECK_MESSAGE(deferrals == 1, "A-16(k2): three polls in one window must defer by exactly one pass, got " << deferrals);
    BOOST_CHECK_MESSAGE(s.rig.tracker().GetTotalInFlight() == 0, "A-16(k2): removed on the next uninterrupted pass");
}

// A-16(h): the sweep removes H between snapshot and requeue (seam + sweep).
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA16h() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        SnapRig s;
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(*s.rig.fetcher);
        t.FreezeClockForTest();
        Arm(s.rig, s.A, s.H, s.Y);
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::STALE_REQUEST_SECONDS)));
        BOOST_REQUIRE(Contains(s.rig.fetcher->GetStalledBlocks(std::chrono::seconds(0)), s.H, s.A));
        BOOST_REQUIRE_EQUAL(f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS),
                                                      std::chrono::seconds(10)), 1);
        Arm(s.rig, s.C, s.H, s.Z);
        s.rig.fetcher->RequeueBlock(s.H);
        BOOST_CHECK_MESSAGE(s.FreshSurvives(s.C), "A-16(h): (C,H,Z) must survive the token left by a swept entry");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-16(h): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A16h_sweep_between_snapshot_and_requeue) { RunA16h<>(); }

// ===========================================================================
// A-17: the skipped-release log line.
// ===========================================================================
BOOST_AUTO_TEST_CASE(A17a_conflict_logs_one_skipped_line) {
    UnitRig rig;
    const int A = rig.AddPeer(1), B = rig.AddPeer(2);
    const int H = 70;
    const uint256 X = Hx(0x91), Y = Hx(0x92);
    std::string out;
    {
        VerboseOn v;
        StreamCapture cap(std::cout);
        Arm(rig, A, H, Y);
        (void)rig.fetcher->OnBlockReceived(B, H, X);
        out = cap.str();
    }
    const auto skipped = LinesContaining(out, kSkippedTag);
    BOOST_CHECK_MESSAGE(skipped.size() == 1, "A-17(a): exactly one skipped line (got " << skipped.size() << ")");
    if (skipped.size() == 1) {
        const std::string& l = skipped[0];
        BOOST_CHECK_MESSAGE(Field(l, "tracked") == Y.GetHex() && Field(l, "delivered") == X.GetHex() &&
                            Field(l, "holder") == std::to_string(A) && Field(l, "sender") == std::to_string(B),
                            "A-17(a): line must carry tracked/holder/delivered/sender: " << l);
        BOOST_CHECK_MESSAGE(l.find("height=" + std::to_string(H) + " ") != std::string::npos, "A-17(a): height field: " << l);
        const auto added = LinesContaining(out, "[BlockFetcher] request-added height=");
        BOOST_CHECK_MESSAGE(added.size() == 1 && !Field(l, "gen").empty() && Field(l, "gen") == Field(added[0], "gen"),
                            "A-17(a): gen must equal the tracked entry's generation (request-added line)");
    }
}
BOOST_AUTO_TEST_CASE(A17b_no_line_when_untracked_or_matched) {
    UnitRig rig;
    const int A = rig.AddPeer(1), B = rig.AddPeer(2);
    const uint256 X = Hx(0x93);
    std::string out;
    {
        VerboseOn v;
        StreamCapture cap(std::cout);
        (void)rig.fetcher->OnBlockReceived(B, 71, X);  // untracked
        Arm(rig, A, 72, X);
        (void)rig.fetcher->OnBlockReceived(A, 72, X);  // matched
        out = cap.str();
    }
    BOOST_CHECK_MESSAGE(LinesContaining(out, "by-height release skipped").empty(),
                        "A-17(b): no skipped line for an untracked height or a matched release");
}
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA17c() {
    if constexpr (HasClockSeam<TR>::value) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        const int A = rig.AddPeer(1), B = rig.AddPeer(2);
        const uint256 X = Hx(0x94), Y = Hx(0x95);
        t.FreezeClockForTest();
        Arm(rig, A, 73, Y);
        std::string first, second;
        {
            VerboseOn v;
            {
                StreamCapture cap(std::cout);
                for (int i = 0; i < 100; ++i) (void)rig.fetcher->OnBlockReceived(B, 73, X);
                first = cap.str();
            }
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(60)));
            {
                StreamCapture cap(std::cout);
                (void)rig.fetcher->OnBlockReceived(B, 73, X);
                second = cap.str();
            }
        }
        const size_t n = LinesContaining(first, kSkippedTag).size();
        BOOST_CHECK_MESSAGE(n >= 1 && n <= 20, "A-17(c): 100 calls in one window must yield <= 20 lines (got " << n << ")");
        BOOST_CHECK_MESSAGE(LinesContaining(first, kSuppressedTag).size() == 1,
                            "A-17(c): exactly one suppressed= line in the window");
        BOOST_CHECK_MESSAGE(LinesContaining(second, kSkippedTag).size() == 1,
                            "A-17(c): after the 60 s seam advance one more call must log again");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-17(c): tracker clock seam absent");
    }
}
BOOST_AUTO_TEST_CASE(A17c_rate_bound_on_seam_clock) { RunA17c<>(); }

// ===========================================================================
// A-12/C unit arms: the sweep itself.
// ===========================================================================
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12Ca(bool via_remove_stale) {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(*rig.fetcher);
        const int A = rig.AddPeer(1), B = rig.AddPeer(2), C = rig.AddPeer(3);
        const uint256 X = Hx(0xA1), Z = Hx(0xA3);
        t.FreezeClockForTest();
        Arm(rig, A, 1, X);                                                    // will be 500 s
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(380)));
        Arm(rig, B, 2, X);                                                    // same-hash twin, 120 s
        Arm(rig, C, 3, Z);                                                    // different hash, 120 s
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::STALE_REQUEST_SECONDS)));
        BOOST_REQUIRE_EQUAL(Fmt(rig.tracker().GetTrackedHeights()), Fmt({{1, A}, {2, B}, {3, C}}));
        if (via_remove_stale) {
            auto removed = t.WithdrawStale(TR::STALE_REQUEST_SECONDS);
            std::sort(removed.begin(), removed.end());
            BOOST_CHECK_MESSAGE(removed == (std::vector<std::pair<int, NodeId>>{{1, A}, {2, B}, {3, C}}),
                                "A-12/C(a): WithdrawStale must return the three (height, peer); got " << FmtPairs(removed));
        } else {
            const int n = f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10));
            BOOST_CHECK_MESSAGE(n == 3, "A-12/C(a): the sweep must remove 500 s and exactly-120 s entries (returned " << n << ")");
        }
        BOOST_CHECK_MESSAGE(rig.tracker().GetTotalInFlight() == 0, "A-12/C(a): tracker must be empty");
        BOOST_CHECK_MESSAGE(rig.tracker().GetHeightForHash(X) == -1 && rig.tracker().GetHeightForHash(Z) == -1,
                            "A-12/C(a): every hash index erased");
        BOOST_CHECK_MESSAGE(rig.tracker().GetPeerInFlightCount(A) == 0 && rig.tracker().GetPeerInFlightCount(B) == 0 &&
                            rig.tracker().GetPeerInFlightCount(C) == 0,
                            "A-12/C(a): every per-peer count erased");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(a): clock seam / WithdrawStale / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Ca_sweep_removes_aged_entries) { RunA12Ca<>(false); }
BOOST_AUTO_TEST_CASE(A12Ca_remove_stale_reports_removed) { RunA12Ca<>(true); }

template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12Cb() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(*rig.fetcher);
        const int A = rig.AddPeer(1);
        const uint256 X = Hx(0xA4);
        t.FreezeClockForTest();
        Arm(rig, A, 1, X);
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::STALE_REQUEST_SECONDS - 1)));
        const int n = f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10));
        BOOST_CHECK_MESSAGE(n == 0 && Fmt(rig.tracker().GetTrackedHeights()) == Fmt({{1, A}}) &&
                            rig.tracker().GetHeightForHash(X) == 1,
                            "A-12/C(b): an entry aged exactly STALE - 1 s must be kept");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(b): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Cb_sweep_keeps_119s_entry) { RunA12Cb<>(); }

template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12Cc1() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(*rig.fetcher);
        // The completed flag per height is now a by-hash memo (AlreadyHave); the sweep still ages it out.
        const uint256 H20 = Hx(0x20), H21 = Hx(0x21);
        t.FreezeClockForTest();
        rig.tracker().MarkCompleted(H20, 20);                                // will be 500 s
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(470)));
        rig.tracker().MarkCompleted(H21, 21);                                // will be 30 s
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(30)));
        BOOST_REQUIRE(rig.tracker().AlreadyHave(H21));
        std::string out;
        {
            VerboseOn v;
            StreamCapture cap(std::cout);
            (void)f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10));
            out = cap.str();
        }
        BOOST_CHECK_MESSAGE(!LinesContaining(out, "completed_cleared=1").empty(),
                            "A-12/C(c1): a completed hash aged 500 s must be cleared by the sweep (exactly one); " << out);
        BOOST_CHECK_MESSAGE(!rig.tracker().AlreadyHave(H20), "A-12/C(c1): the 500 s memo is gone");
        BOOST_CHECK_MESSAGE(rig.tracker().AlreadyHave(H21), "A-12/C(c1): a completed hash aged 30 s must stay");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(c1): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Cc1_sweep_ages_out_stuck_completed_heights) { RunA12Cc1<>(); }

template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12Cc2() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(*rig.fetcher);
        const uint256 H30 = Hx(0x30), H31 = Hx(0x31);
        t.FreezeClockForTest();
        rig.tracker().MarkCompleted(H31, 31);                                // will be 120 s + 1 ns
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::nanoseconds(1)));
        rig.tracker().MarkCompleted(H30, 30);                                // will be exactly 120 s
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::COMPLETED_HEIGHT_TTL_SECONDS)));
        std::string out;
        {
            VerboseOn v;
            StreamCapture cap(std::cout);
            (void)f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10));
            out = cap.str();
        }
        BOOST_CHECK_MESSAGE(rig.tracker().AlreadyHave(H30), "A-12/C(c2): a completed hash aged exactly 120 s must stay (strict >)");
        BOOST_CHECK_MESSAGE(!rig.tracker().AlreadyHave(H31), "A-12/C(c2): a completed hash aged 120 s + 1 ns must be cleared");
        BOOST_CHECK_MESSAGE(!LinesContaining(out, "completed_cleared=1").empty(),
                            "A-12/C(c2): the sweep erased exactly the 120 s + 1 ns memo; " << out);
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(c2): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Cc2_completed_ttl_exact_boundary) { RunA12Cc2<>(); }

template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12Ci() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(*rig.fetcher);
        const int A = rig.AddPeer(1);
        const int H = 1;
        const uint256 Y = Hx(0xA9);
        t.FreezeClockForTest();
        Arm(rig, A, H, Y);
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::STALE_REQUEST_SECONDS)));
        BOOST_REQUIRE_EQUAL(f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS),
                                                      std::chrono::seconds(10)), 1);
        BOOST_REQUIRE_EQUAL(rig.tracker().GetTotalInFlight(), 0);
        SleepMs(1);
        const PeerSnap a0 = Snap(rig.pm, A);
        std::string out;
        {
            VerboseOn v;
            StreamCapture cap(std::cout);
            rig.fetcher->MarkBlockReceived(A, Y);
            (void)rig.fetcher->OnBlockReceived(A, H, Y);
            out = cap.str();
        }
        const PeerSnap a1 = Snap(rig.pm, A);
        BOOST_CHECK_MESSAGE(SameCredit(a0, a1), "A-12/C(i): no credit for a delivery after the sweep freed the slot");
        BOOST_CHECK_MESSAGE(SameTip(a0, a1), "A-12/C(i): no tip update");
        BOOST_CHECK_MESSAGE(LinesContaining(out, "by-height release skipped").empty(), "A-12/C(i): no skipped line");
        BOOST_CHECK_MESSAGE(rig.tracker().GetTotalInFlight() == 0, "A-12/C(i): tracker unchanged");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(i): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Ci_delivery_after_sweep_earns_nothing) { RunA12Ci<>(); }

// ===========================================================================
// A-12/C E2E arms through the real CIbdCoordinator::Tick synced branch, and
// A-14(b). Precondition asserted first in every synced arm: header height <=
// chain height (the chain tip was set by a real activation, never SetTipForTest).
// ===========================================================================
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12Ce(bool run_f) {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        RelHarness h(run_f ? "a12cf" : "a12ce", IdentityMode::HeadersManagerBelowCheckpoint);
        h.ConnectB1();
        h.SeedCompetingHeaderAt1();
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(h.fetcher());
        const NodeId PA = 7, PB = 8, PC = 9, PD = 10;  // raw ids: the peer manager holds no peers
        BOOST_REQUIRE_EQUAL(h.ctx.peer_manager->GetAllPeers().size(), 0u);
        t.FreezeClockForTest();
        BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PA, 1, h.Yh));        // the stale (H, Y, A)
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::nanoseconds(1)));
        const uint256 V = Hx(0xAD);
        BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PD, 7, V));           // will be 120 s - 1 ns
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(CBlockTracker::STALE_REQUEST_SECONDS - 30) - std::chrono::nanoseconds(1)));
        const uint256 W = Hx(0xAE);
        BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(PC, 6, W));           // a 30 s entry
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(30)));      // Y aged exactly 120 s
        BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{1, PA}, {6, PC}, {7, PD}}));

        if (run_f) {
            // Control: before the sweep an orphan child of Y is skipped at the
            // parent_in_flight check (the parent height is tracked).
            CBlock C1 = MakeChildOfHeader(h.Yb, h.Yh, {MakeCoinbaseLikeTx(0xC1), MakeInputlessTx(0xC2)}, 41);
            BlockProcessResult r1 = h.Deliver(C1, nullptr, PB);
            BOOST_CHECK_MESSAGE(r1 == BlockProcessResult::ORPHAN,
                                "A-12/C(f) control: the child must be stored as ORPHAN (got " << BlockProcessResultToString(r1) << ")");
            BOOST_CHECK_MESSAGE(Fmt(h.tracker().GetTrackedHeights()) == Fmt({{1, PA}, {6, PC}, {7, PD}}),
                                "A-12/C(f) control: tracker unchanged before the sweep; " << Fmt(h.tracker().GetTrackedHeights()));
        }

        BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->GetBestHeight() <= g_chainstate.GetHeight(),
                              "precondition: the fixture must be SYNCED (headers " << h.ctx.headers_manager->GetBestHeight()
                              << " <= chain " << g_chainstate.GetHeight() << ")");
        BOOST_REQUIRE_EQUAL(f.GetSyncedSweepCount(), 0u);
        h.Coordinator().Tick();

        if (!run_f) {
            // The call site's age must be exactly STALE_REQUEST_SECONDS: an entry
            // at exactly 120 s goes, one at 120 s - 1 ns stays.
            BOOST_CHECK_MESSAGE(Fmt(h.tracker().GetTrackedHeights()) == Fmt({{6, PC}, {7, PD}}),
                                "A-12/C(e): the first synced Tick must remove the 120 s entry and keep the "
                                "120 s - 1 ns and 30 s ones; " << Fmt(h.tracker().GetTrackedHeights()));
            BOOST_CHECK_MESSAGE(f.GetSyncedSweepCount() == 1u, "A-12/C(e): GetSyncedSweepCount() must be 1");
            // Every CPeer the manager holds, connected or not (AddPeer creates a
            // not-yet-connected peer, which a connection count would not see).
            BOOST_CHECK_MESSAGE(h.ctx.peer_manager->GetAllPeers().size() == 0u, "A-12/C(j): the sweep adds no peer");
        } else {
            CBlock C2 = MakeChildOfHeader(h.Yb, h.Yh, {MakeCoinbaseLikeTx(0xC3), MakeInputlessTx(0xC4)}, 42);
            BlockProcessResult r2 = h.Deliver(C2, nullptr, PB);
            BOOST_CHECK_MESSAGE(r2 == BlockProcessResult::ORPHAN,
                                "A-12/C(f): the child must be ORPHAN (got " << BlockProcessResultToString(r2) << ")");
            auto tracked = h.tracker().GetTrackedHeights();
            BOOST_CHECK_MESSAGE(tracked.count(1) && tracked[1] == PB && h.tracker().GetHeightForHash(h.Yh) == 1,
                                "A-12/C(f): after the sweep the #279 branch must request Y from the child's sender; "
                                << Fmt(tracked));
            BOOST_CHECK_MESSAGE(tracked.count(7) && tracked[7] == PD,
                                "A-12/C(f): the 120 s - 1 ns entry must survive the first synced Tick; " << Fmt(tracked));
        }
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(e/f): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Ce_first_synced_tick_sweeps) { RunA12Ce<>(false); }
BOOST_AUTO_TEST_CASE(A12Cf_orphan_child_rerequests_parent_after_sweep) { RunA12Ce<>(true); }

template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12Cg() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        {
            RelHarness h("a12cg1", IdentityMode::HeadersManagerBelowCheckpoint);
            h.ConnectB1();
            TR& t = TrackerAs<TR>();
            FE& f = static_cast<FE&>(h.fetcher());
            BOOST_REQUIRE(h.ctx.headers_manager->GetBestHeight() <= g_chainstate.GetHeight());
            t.FreezeClockForTest();
            h.Coordinator().Tick();
            BOOST_CHECK_MESSAGE(f.GetSyncedSweepCount() == 1u, "A-12/C(g): Tick at T0 must sweep (count 1)");
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(5)));
            h.Coordinator().Tick();
            BOOST_CHECK_MESSAGE(f.GetSyncedSweepCount() == 1u, "A-12/C(g): Tick at T0+5 s must not sweep (count 1)");
            // The call site's period must be exactly 10 s: no sweep 1 ns before it.
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(5) - std::chrono::nanoseconds(1)));
            h.Coordinator().Tick();
            BOOST_CHECK_MESSAGE(f.GetSyncedSweepCount() == 1u, "A-12/C(g): Tick at T0+10 s - 1 ns must not sweep (count 1)");
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::nanoseconds(1)));
            h.Coordinator().Tick();
            BOOST_CHECK_MESSAGE(f.GetSyncedSweepCount() == 2u, "A-12/C(g): Tick at T0+10 s must sweep (inclusive period, count 2)");
        }
        {
            RelHarness h("a12cg2", IdentityMode::HeadersManagerBelowCheckpoint);
            h.ConnectB1();
            TR& t = TrackerAs<TR>();
            FE& f = static_cast<FE&>(h.fetcher());
            t.FreezeClockForTest();
            h.Coordinator().Tick();
            BOOST_CHECK_MESSAGE(f.GetSyncedSweepCount() == 1u,
                                "A-12/C(g): a fresh coordinator and fetcher must sweep on their first synced Tick");
        }
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(g): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Cg_limiter_on_seam_clock) { RunA12Cg<>(); }

template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12Ch() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        RelHarness h("a12ch", IdentityMode::HeadersManagerBelowCheckpoint);
        h.ConnectB1();
        // A header at height 2 whose block is not delivered: headers ahead.
        CBlockIndex* p1 = g_chainstate.GetBlockIndex(h.H1);
        BOOST_REQUIRE(p1 != nullptr);
        CBlock B2 = MakeChildBlock(p1, {MakeCoinbaseLikeTx(0xB5), MakeInputlessTx(0xB6)}, 12);
        (void)h.SeedHeader(B2, 2);
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(h.fetcher());
        BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->GetBestHeight() > g_chainstate.GetHeight(),
                              "precondition: the fixture must be DOWNLOADING (headers ahead of chain)");
        // One connected peer, so Tick passes the no-peers exit and runs
        // DownloadBlocks -> RetryTimeoutsAndStalls (the downloading branch
        // proper), not HandleNoPeers.
        {
            NetProtocol::CAddress addr;
            addr.SetIPv4(0x0A010209u);
            addr.port = 19444;
            auto peer = h.ctx.peer_manager->AddPeer(addr);
            BOOST_REQUIRE(peer != nullptr);
            peer->state = CPeer::STATE_HANDSHAKE_COMPLETE;
        }
        BOOST_REQUIRE_EQUAL(h.ctx.peer_manager->GetConnectionCount(), 1u);
        // Positive proof RetryTimeoutsAndStalls ran: its M-2 backstop ages out a
        // completed height stuck for more than 120 s and says so. (The sweep
        // clears the same flags, which is why the sweep count must also stay
        // unchanged, below.)
        t.FreezeClockForTest();
        const uint256 H60 = Hx(0x60);
        h.tracker().MarkCompleted(H60, 60);
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::COMPLETED_HEIGHT_TTL_SECONDS + 10)));
        const auto before = f.GetSyncedSweepCount();
        std::string out;
        {
            VerboseOn v;
            StreamCapture cap(std::cout);
            h.Coordinator().Tick();
            out = cap.str();
        }
        BOOST_CHECK_MESSAGE(!h.tracker().AlreadyHave(H60) &&
                            !LinesContaining(out, "[IBD] M-2 liveness: aged out 2 stale completed-height").empty(),
                            "A-12/C(h): the downloading branch must have run RetryTimeoutsAndStalls; Tick output: "
                            << out.substr(0, 3000));
        for (int i = 0; i < 3; ++i) {
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(10)));
            h.Coordinator().Tick();
        }
        BOOST_CHECK_MESSAGE(f.GetSyncedSweepCount() == before,
                            "A-12/C(h): Tick must never call the sweep while downloading (count "
                            << before << " -> " << f.GetSyncedSweepCount() << ")");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(h): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Ch_no_sweep_while_downloading) { RunA12Ch<>(); }

// A-12/C(h), the no-peer run: downloading with no connected peer takes the
// no-peers exit (HandleNoPeers) and the backoff exit, and neither may sweep.
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA12ChNoPeers() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        RelHarness h("a12ch-nopeer", IdentityMode::HeadersManagerBelowCheckpoint);
        h.ConnectB1();
        CBlockIndex* p1 = g_chainstate.GetBlockIndex(h.H1);
        BOOST_REQUIRE(p1 != nullptr);
        CBlock B2 = MakeChildBlock(p1, {MakeCoinbaseLikeTx(0xB7), MakeInputlessTx(0xB8)}, 13);
        (void)h.SeedHeader(B2, 2);
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(h.fetcher());
        BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->GetBestHeight() > g_chainstate.GetHeight(),
                              "precondition: the fixture must be DOWNLOADING (headers ahead of chain)");
        BOOST_REQUIRE_EQUAL(h.ctx.peer_manager->GetConnectionCount(), 0u);
        t.FreezeClockForTest();
        const auto before = f.GetSyncedSweepCount();
        std::string out;
        {
            StreamCapture cap(std::cout);
            for (int i = 0; i < 3; ++i) {
                h.Coordinator().Tick();
                BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(10)));
            }
            out = cap.str();
        }
        BOOST_CHECK_MESSAGE(!LinesContaining(out, "No peers available for block download").empty(),
                            "A-12/C(h) no-peer run: HandleNoPeers must have run (positive proof); Tick output: "
                            << out.substr(0, 2000));
        BOOST_CHECK_MESSAGE(f.GetSyncedSweepCount() == before,
                            "A-12/C(h) no-peer run: the no-peers and backoff exits must never sweep (count "
                            << before << " -> " << f.GetSyncedSweepCount() << ")");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-12/C(h) no-peer run: clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A12Ch_no_sweep_in_no_peers_exit) { RunA12ChNoPeers<>(); }

template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA14b() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        RelHarness h("a14b", IdentityMode::HeadersManagerBelowCheckpoint);
        h.ConnectB1();
        h.AgeOutMemo();
        TR& t = TrackerAs<TR>();
        const int A = h.AddPeer(1), B = h.AddPeer(2);
        const int Hg = 5;
        t.FreezeClockForTest();
        BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, Hg, h.H1));
        BOOST_REQUIRE(h.Deliver(h.B1, nullptr, B) == BlockProcessResult::ALREADY_HAVE);
        BOOST_REQUIRE_EQUAL(Fmt(h.tracker().GetTrackedHeights()), Fmt({{Hg, A}}));
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::STALE_REQUEST_SECONDS)));
        BOOST_REQUIRE_MESSAGE(h.ctx.headers_manager->GetBestHeight() <= g_chainstate.GetHeight(),
                              "precondition: the fixture must be SYNCED");
        h.Coordinator().Tick();
        BOOST_CHECK_MESSAGE(h.tracker().GetTotalInFlight() == 0,
                            "A-14(b): the synced sweep must remove the guessed-height leftover at 120 s; "
                            << Fmt(h.tracker().GetTrackedHeights()));
    } else {
        BOOST_CHECK_MESSAGE(false, "A-14(b): clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(A14b_guessed_height_leftover_swept_when_synced) { RunA14b<>(); }

// ===========================================================================
// Supplementary arms (outside the contract's assertion table; they exist so
// every changed line of the production diff has a killer for V-02).
// ===========================================================================

// The hash release reports the lowest released height; MarkBlockReceived
// returns whether it released an entry at a height above 0.
template <typename T, typename = void> struct HasHashReleaseReport : std::false_type {};
template <typename T>
struct HasHashReleaseReport<T, std::void_t<decltype(std::declval<T&>().OnBlockReceived(
    std::declval<const uint256&>(), std::declval<NodeId>(), static_cast<std::vector<std::pair<int, NodeId>>*>(nullptr)))>> : std::true_type {};

template <typename TR = CBlockTracker>
void RunSuppHashRelease() {
    if constexpr (HasHashReleaseReport<TR>::value) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        const int A = rig.AddPeer(1), Q = rig.AddPeer(2);
        // Each released hash is memoed, so each later arm uses a fresh hash (W2, X2).
        const uint256 X = Hx(0xC1), W = Hx(0xC2), W2 = Hx(0xC3), X2 = Hx(0xC4);
        BOOST_CHECK_MESSAGE(!rig.fetcher->MarkBlockReceived(A, W), "SUPP: nothing tracked -> MarkBlockReceived returns false");
        Arm(rig, A, 40, X);
        Arm(rig, Q, 50, X);  // index -> 50
        std::vector<std::pair<int, NodeId>> released;
        const int h = t.OnBlockReceived(X, A, &released);
        std::sort(released.begin(), released.end());
        BOOST_CHECK_MESSAGE(h == 40, "SUPP: the hash release returns the lowest released height (got " << h << ")");
        BOOST_CHECK_MESSAGE(released == (std::vector<std::pair<int, NodeId>>{{40, A}, {50, Q}}),
                            "SUPP: the hash release reports every released (height, peer): " << FmtPairs(released));
        Arm(rig, A, 41, W2);
        BOOST_CHECK_MESSAGE(rig.fetcher->MarkBlockReceived(Q, W2), "SUPP: releasing an entry at 41 -> MarkBlockReceived returns true");
        // Lowest wins even when a twin sits at height 0.
        Arm(rig, A, 0, X2);
        Arm(rig, Q, 7, X2);
        released.clear();
        const int h0 = t.OnBlockReceived(X2, A, &released);
        BOOST_CHECK_MESSAGE(h0 == 0 && released.size() == 2,
                            "SUPP: twins at 0 and 7 -> the hash release returns 0 (got " << h0 << ")");
    } else {
        BOOST_CHECK_MESSAGE(false, "SUPP: hash release with a released-entry report absent");
    }
}
BOOST_AUTO_TEST_CASE(SUPP_hash_release_return_values) { RunSuppHashRelease<>(); }

// Shared tokens, one requeuing consumer. A (the coordinator) snapshots H at
// instance G1; H is replaced by G2; B (another snapshot taker) snapshots; A
// requeues H. The stated bound: A's requeue is either refused (the height
// waits one pass) or removes an instance B's own snapshot saw as stale. With B
// at the read-only RPC's 60 s threshold, that instance is past 60 s, beyond the
// coordinator's threshold. A hypothetical second requeuing consumer at 0 s
// would let A remove a FRESH replacement, which is why RequeueBlock keeps a
// single production caller (checked by the lane's caller-count check).
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunSuppSharedTokenBound() {
    if constexpr (HasClockSeam<TR>::value) {
        const int H = 90;
        const uint256 Y = Hx(0xE1), Z = Hx(0xE2);
        auto setup = [&](UnitRig& rig, TR& t, int A_, int C_) {
            t.FreezeClockForTest();
            Arm(rig, A_, H, Y);                                               // G1
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(20)));
            auto sa = rig.fetcher->GetStalledBlocks(std::chrono::seconds(15));  // A: coordinator snapshot
            BOOST_REQUIRE_MESSAGE(Contains(sa, H, A_), "setup: A's snapshot must list H@G1");
            rig.fetcher->MarkBlockReceived(A_, Y);                            // G1 released ...
            Arm(rig, C_, H, Z);                                               // ... replaced by G2
        };
        {   // B = the RPC's 60 s snapshot, G2 fresh: A's requeue is refused (one-pass deferral).
            UnitRig rig;
            TR& t = TrackerAs<TR>();
            const int A_ = rig.AddPeer(1), C_ = rig.AddPeer(3);
            setup(rig, t, A_, C_);
            auto sb = rig.fetcher->GetStalledBlocks(std::chrono::seconds(60));
            BOOST_CHECK_MESSAGE(!Contains(sb, H, C_), "shared-token bound: B (60 s) must not list the fresh G2");
            rig.fetcher->RequeueBlock(H);
            auto tr = rig.tracker().GetTrackedHeights();
            BOOST_CHECK_MESSAGE(tr.count(H) && tr[H] == C_,
                                "shared-token bound: A's requeue must be refused and the fresh G2 survive; " << Fmt(tr));
        }
        {   // B = the RPC's 60 s snapshot, G2 already past 60 s: A's requeue removes
            // exactly the instance B saw as stale, and it is past the coordinator's threshold.
            UnitRig rig;
            TR& t = TrackerAs<TR>();
            const int A_ = rig.AddPeer(1), C_ = rig.AddPeer(3);
            setup(rig, t, A_, C_);
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(61)));
            auto sb = rig.fetcher->GetStalledBlocks(std::chrono::seconds(60));
            BOOST_CHECK_MESSAGE(Contains(sb, H, C_), "shared-token bound: B (60 s) lists G2 once it is past 60 s");
            const int age = rig.tracker().GetTrackingAge(H);
            rig.fetcher->RequeueBlock(H);
            BOOST_CHECK_MESSAGE(rig.tracker().GetTrackedHeights().count(H) == 0 && age >= 60,
                                "shared-token bound: A's requeue removes only the instance B saw as stale (age " << age
                                << " s >= 60 s, past the coordinator's 15/60 s threshold)");
        }
        {   // Characterization of the excluded case: a SECOND requeuing consumer at 0 s.
            UnitRig rig;
            TR& t = TrackerAs<TR>();
            const int A_ = rig.AddPeer(1), C_ = rig.AddPeer(3);
            setup(rig, t, A_, C_);
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::nanoseconds(1)));
            auto sb = rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
            BOOST_REQUIRE(Contains(sb, H, C_));
            rig.fetcher->RequeueBlock(H);
            BOOST_CHECK_MESSAGE(rig.tracker().GetTrackedHeights().count(H) == 0,
                                "shared-token bound (excluded case): a 0 s second consumer's snapshot lets A remove the "
                                "fresh G2; this is why RequeueBlock has exactly one production caller");
        }
    } else {
        BOOST_CHECK_MESSAGE(false, "shared-token bound: tracker clock seam absent");
    }
}
BOOST_AUTO_TEST_CASE(SUPP_shared_token_single_consumer_bound) { RunSuppSharedTokenBound<>(); }

// Characterization, both trees: at a paired site (hash release, then the
// by-height call) an honest delivery never updated the sender's best-known tip,
// because the hash release had already removed the entry when the by-height
// call ran. The tip is maintained by headers processing instead.
BOOST_AUTO_TEST_CASE(SUPP_paired_site_honest_delivery_leaves_sender_tip) {
    RelHarness h("tip-paired", IdentityMode::HeadersManagerBelowCheckpoint);
    CBlock B = MakeChildBlock(h.pGenesis, {MakeCoinbaseLikeTx(0xF1), MakeInputlessTx(0xF2)}, 17);
    const uint256 X = h.SeedHeader(B, 1);
    const int A = h.AddPeer(1);
    BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, 1, X));
    const PeerSnap a0 = Snap(*h.ctx.peer_manager, A);
    BOOST_REQUIRE(a0.best_height < 1);
    BlockProcessResult r = h.Deliver(B, nullptr, A);
    BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ACCEPTED, "setup: honest delivery ACCEPTED (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(h.tracker().GetTotalInFlight() == 0, "the request is released");
    const PeerSnap a1 = Snap(*h.ctx.peer_manager, A);
    BOOST_CHECK_MESSAGE(a1.best_height == a0.best_height && a1.best_hash == a0.best_hash,
                        "paired site: the sender's best-known tip is not moved by an honest delivery (" << a0.best_height
                        << " -> " << a1.best_height << ")");
}

// The clock seam's own contract.
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunSeamContract() {
    if constexpr (HasClockSeam<TR>::value) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        // D5-P1-NOTE (production gap, reported): CPeerDownloadClock::AdvanceForTest auto-freezes and accepts a
        // negative d, so the next two refusal assertions (unfrozen advance, negative advance) hold only if the
        // tracker wrapper (or the clock seam) restores the "frozen and d >= 0" contract its header documents.
        BOOST_CHECK_MESSAGE(!t.AdvanceClockForTest(std::chrono::seconds(1)), "SUPP seam: advancing an unfrozen clock is refused");
        t.FreezeClockForTest();
        const auto t0 = t.Now();
        BOOST_CHECK_MESSAGE(!t.AdvanceClockForTest(std::chrono::nanoseconds(-1)), "SUPP seam: a negative advance is refused");
        BOOST_CHECK_MESSAGE(t.AdvanceClockForTest(std::chrono::nanoseconds(0)) && t.Now() == t0,
                            "SUPP seam: a zero advance is accepted and moves nothing");
        BOOST_CHECK_MESSAGE(t.AdvanceClockForTest(std::chrono::nanoseconds(1)) &&
                            t.Now() - t0 == std::chrono::nanoseconds(1),
                            "SUPP seam: a 1 ns advance moves Now() by exactly 1 ns");
        SleepMs(2);
        t.FreezeClockForTest();
        BOOST_CHECK_MESSAGE(t.Now() - t0 == std::chrono::nanoseconds(1), "SUPP seam: re-freezing does not move the clock");
        // Every tracker age reads the seam: GetTrackingAge included.
        const int A = rig.AddPeer(1);
        Arm(rig, A, 3, Hx(0xC5));
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(30)));
        BOOST_CHECK_MESSAGE(rig.tracker().GetTrackingAge(3) == 30,
                            "SUPP seam: GetTrackingAge reads the seam clock (got " << rig.tracker().GetTrackingAge(3) << ")");
        BOOST_CHECK_MESSAGE(rig.tracker().CheckTimeouts(29).size() == 1 && rig.tracker().CheckTimeouts(30).empty(),
                            "SUPP seam: CheckTimeouts reads the seam clock (strict > at exactly 30 s)");
        // A peer whose last entry is released leaves no empty per-peer set behind.
        rig.fetcher->MarkBlockReceived(A, Hx(0xC5));
        BOOST_CHECK_MESSAGE(rig.tracker().GetStatus() == "InFlight=0 peers=0",
                            "SUPP: status after a full release: " << rig.tracker().GetStatus());
    } else {
        BOOST_CHECK_MESSAGE(false, "SUPP seam: tracker clock seam absent");
    }
}
BOOST_AUTO_TEST_CASE(SUPP_clock_seam_contract) { RunSeamContract<>(); }

// F-8: the verbose release counters, their 60 s cadence (seam clock), the
// stale-entry dump at >= 120 s, and the synced-sweep line.
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunF8() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        UnitRig rig;
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(*rig.fetcher);
        const int A = rig.AddPeer(1), B = rig.AddPeer(2);
        const uint256 X = Hx(0xD1), Y = Hx(0xD2), Z = Hx(0xD3), W = Hx(0xD4);
        const std::string kStats = "[BlockFetcher] release-stats ";
        const std::string kStale = "[BlockFetcher] stale-entry ";
        const std::string kSweep = "[BlockFetcher] synced-sweep ";
        t.FreezeClockForTest();
        // Verbose OFF: no [BlockFetcher] line of any kind.
        {
            StreamCapture cap(std::cout);
            Arm(rig, A, 9, W);
            (void)rig.fetcher->OnBlockReceived(B, 9, X);
            rig.fetcher->MarkBlockReceived(A, W);
            BOOST_CHECK_MESSAGE(LinesContaining(cap.str(), "[BlockFetcher]").empty(), "F-8: verbose off -> no lines");
        }
        std::string out;
        auto run = [&](const std::function<void()>& fn) {
            VerboseOn v;
            StreamCapture cap(std::cout);
            fn();
            out = cap.str();
        };
        // First call emits the stats line (counters include the verbose-off calls above).
        run([&] { Arm(rig, A, 5, Y); });
        auto stats = LinesContaining(out, kStats);
        BOOST_CHECK_MESSAGE(stats.size() == 1 && stats[0].find("requests_added=2 hash_releases=1 by_height_matched=0 by_height_skipped=1") != std::string::npos,
                            "F-8(a): first stats line with exact counters: " << (stats.empty() ? "" : stats[0]));
        BOOST_CHECK_MESSAGE(LinesContaining(out, "[BlockFetcher] request-added height=5 ").size() == 1, "F-8(c): request-added line");
        run([&] { (void)rig.fetcher->OnBlockReceived(B, 5, X); });
        BOOST_CHECK_MESSAGE(LinesContaining(out, kStats).empty(), "F-8(a): no stats line inside the 60 s interval");
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(59)));
        run([&] { (void)rig.fetcher->OnBlockReceived(B, 5, X); });
        BOOST_CHECK_MESSAGE(LinesContaining(out, kStats).empty(), "F-8(a): no stats line at +59 s");
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(1)));
        run([&] { Arm(rig, A, 6, Z); });
        stats = LinesContaining(out, kStats);
        BOOST_CHECK_MESSAGE(stats.size() == 1 && stats[0].find("requests_added=3 hash_releases=1 by_height_matched=0 by_height_skipped=3") != std::string::npos,
                            "F-8(a): stats line at exactly +60 s with exact counters: " << (stats.empty() ? "" : stats[0]));
        BOOST_CHECK_MESSAGE(LinesContaining(out, kStale).empty(), "F-8(b): no stale-entry line below 120 s");
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(60)));  // (A,5,Y) aged exactly 120 s
        run([&] { rig.fetcher->MarkBlockReceived(B, X); });                 // releases nothing
        const auto stale = LinesContaining(out, kStale);
        BOOST_CHECK_MESSAGE(stale.size() == 1 && stale[0].find("height=5 hash=" + Y.GetHex() + " peer=" + std::to_string(A)) != std::string::npos &&
                            Field(stale[0], "age") == "120" && !Field(stale[0], "gen").empty(),
                            "F-8(b): exactly one stale-entry line, for the entry aged exactly 120 s");
        run([&] { rig.fetcher->MarkBlockReceived(A, Z); (void)rig.fetcher->OnBlockReceived(A, 5, Y); });
        BOOST_CHECK_MESSAGE(LinesContaining(out, kStats).empty(), "F-8(a): no stats line inside the interval");
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(60)));
        run([&] { (void)f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10)); });
        stats = LinesContaining(out, kStats);
        BOOST_CHECK_MESSAGE(stats.size() == 1 && stats[0].find("requests_added=3 hash_releases=2 by_height_matched=1 by_height_skipped=3") != std::string::npos,
                            "F-8(a): the sweep path also emits on cadence: " << (stats.empty() ? "" : stats[0]));
        // Under the slot table a release leaves a by-hash memo, so this first sweep (t = 180 s) ages out the
        // 180 s old memo of W (released at t = 0) and says so: removed=0 completed_cleared=1.
        auto sweep = LinesContaining(out, kSweep);
        BOOST_CHECK_MESSAGE(sweep.size() == 1 && sweep[0].find("removed=0 completed_cleared=1") != std::string::npos,
                            "F-6: the first sweep clears only the aged memo of W: " << (sweep.empty() ? "" : sweep[0]));
        // Control (kept from the old no-line check): a sweep that removes and clears nothing prints no line.
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(11)));
        run([&] { (void)f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10)); });
        BOOST_CHECK_MESSAGE(LinesContaining(out, kSweep).empty(), "F-6: no synced-sweep line when nothing is removed");
        // A sweep that removes an entry (and the three memos of X, Y and Z, 191 s old by then: a by-hash end that
        // holds no slot is still an accepted end of the hash and leaves a memo, so X, whose end at +120 s released
        // nothing, is memoed too), then one that clears only a completed hash.
        const uint256 V = Hx(0xD5);
        Arm(rig, B, 7, V);
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::STALE_REQUEST_SECONDS)));
        run([&] { (void)f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10)); });
        sweep = LinesContaining(out, kSweep);
        BOOST_CHECK_MESSAGE(sweep.size() == 1 && sweep[0].find("removed=1 completed_cleared=3") != std::string::npos,
                            "F-6: one synced-sweep line for a removal: " << (sweep.empty() ? "" : sweep[0]));
        rig.tracker().MarkCompleted(Hx(0xD6), 8);
        BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::seconds(TR::COMPLETED_HEIGHT_TTL_SECONDS + 1)));
        run([&] { (void)f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10)); });
        sweep = LinesContaining(out, kSweep);
        BOOST_CHECK_MESSAGE(sweep.size() == 1 && sweep[0].find("removed=0 completed_cleared=1") != std::string::npos,
                            "F-6: one synced-sweep line for a completed-height clear: " << (sweep.empty() ? "" : sweep[0]));
    } else {
        BOOST_CHECK_MESSAGE(false, "F-8: clock seam / SweepStaleRequestsIfDue absent");
    }
}
BOOST_AUTO_TEST_CASE(SUPP_F8_release_stats_cadence_and_stale_dump) { RunF8<>(); }

// V-03 deterministic injection (the class oracle's in-process arm): a
// tracked != delivered delivery at :1310 yields exactly one skipped line, whose
// tracked and delivered hashes are both known headers at H (class K), and the
// entry is then cleared by the timer. If LANE_T_V03_INJECTION_OUT names a file,
// the captured line and the two header facts are written there for the
// classifier.
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunV03Injection() {
    if constexpr (HasTwoArgByHeight<TR>::value) {
        RelHarness h("v03inj", IdentityMode::HeadersManagerBelowCheckpoint);
        h.ConnectB1();
        h.SeedCompetingHeaderAt1();
        const int A = h.AddPeer(1), B = h.AddPeer(2);
        std::string out;
        BlockProcessResult r;
        {
            VerboseOn v;
            StreamCapture cap(std::cout);
            BOOST_REQUIRE(h.fetcher().RequestBlockFromPeer(A, 1, h.Yh));
            r = h.Deliver(h.B1, nullptr, B);
            out = cap.str();
        }
        BOOST_CHECK(r == BlockProcessResult::ALREADY_HAVE);
        const auto skipped = LinesContaining(out, kSkippedTag);
        BOOST_CHECK_MESSAGE(skipped.size() == 1, "V-03 injection: exactly one skipped line (got " << skipped.size() << ")");
        if (skipped.size() == 1) {
            BOOST_CHECK(Field(skipped[0], "tracked") == h.Yh.GetHex());
            BOOST_CHECK(Field(skipped[0], "delivered") == h.H1.GetHex());
            if (const char* path = std::getenv("LANE_T_V03_INJECTION_OUT")) {
                std::ofstream f(path);
                for (const auto& l : LinesContaining(out, "[BlockFetcher]")) f << l << "\n";
                f << "HEADER " << h.H1.GetHex() << " 1\n";
                f << "HEADER " << h.Yh.GetHex() << " 1\n";
            }
            BOOST_TEST_MESSAGE("V03-INJECTION " << skipped[0]);
        }
        SleepMs(2);
        auto stalled = h.fetcher().GetStalledBlocks(std::chrono::seconds(0));
        BOOST_CHECK(Contains(stalled, 1, A));
        h.fetcher().RequeueBlock(1);
        BOOST_CHECK_MESSAGE(h.tracker().GetTotalInFlight() == 0, "V-03 injection: the timer must then clear the entry");
    } else {
        BOOST_CHECK_MESSAGE(false, "V-03 injection: two-argument OnBlockReceivedByHeight absent");
    }
}
BOOST_AUTO_TEST_CASE(V03_injection_skipped_line_is_class_K_and_timer_clears) { RunV03Injection<>(); }

// ===========================================================================
// A-18: model-based sequence test against an independent reference model.
// The model below was written from the contract text alone, by an author who
// did not read the tracker or fetcher sources; it shares no code with them.
// ===========================================================================
namespace {

// ---- BEGIN independent reference model ----
// Independent reference model for the hash-matched release, assertion A-18.
//
// PROVENANCE. Written ONLY from the approved change contract (v460-hash-matched-block-release,
//   G7 = C): F-1 (i)-(viii), F-2, F-3, F-6, F-7 (incl. "The delay bound"),
//   L-5, A-12/C, A-13, A-16, A-18, R1.1 M-d/M-e/M-f, the section-2 "What no-op means" footnote,
// plus the base (e18dd399) facts restated in its task description. The author did NOT read
// src/net/block_tracker.h, src/net/block_fetcher.cpp or src/net/block_fetcher.h in any tree, nor
// the tree under change. It shares no code with the subject (a property oracle must not share
// code with its subject).
//
// USAGE. Pasted inside an anonymous namespace. It deliberately contains NO #include
// lines (a standard header first included inside a namespace block would be declared inside that
// namespace). The includer MUST include, at file scope and BEFORE opening the namespace:
//   <algorithm> <cstdint> <map> <optional> <set> <string> <utility> <vector>
// No global mutable state; no Boost; no project headers.
//
// TIME. An int64 nanosecond counter starting at 0. The test freezes the real seam clock and advances
// both by identical amounts, so every age below is exact to the nanosecond (F-1(iv), TT4).
//
// CLAUSE MAP.
//   RequestBlockFromPeer  -> base facts (fetcher cap 32 before insert; one request per height;
//                            completed height refused; MAX_PER_PEER 128; MAX_TOTAL 256), M-e (insert
//                            time never refreshed), F-1(v) (fresh never-reused generation), M-f
//                            (index overwritten; no de-dup by hash).
//   MarkBlockReceived     -> F-1(ii) (release EVERY in-flight entry carrying the hash; sender-blind, G2)
//                            + F-1(iii) index discipline.
//   OnBlockReceived       -> F-1(i) (release only if the tracked hash == delivered hash; untracked ->
//                            false) + F-1(iii); G1 (no sender check).
//   GetStalledBlocks      -> F-1(viii) (strict >) + F-7 (REPLACE the token record: clear then fill,
//                            never merge; also when the snapshot is empty).
//   RequeueBlock          -> F-7 (absent token: no removal; present: consume, RemoveIfGeneration).
//   OnPeerDisconnected    -> base facts + F-1(iii).
//   ClearAboveHeight      -> base facts (height > fork_point) + F-1(iii).
//   SweepStaleRequestsIfDue -> F-6 (limiter: unset or now - last >= period; RemoveStale inclusive >=;
//                            then RetryStaleCompleted with its default TTL, strict >; set last = now;
//                            ++count; return in-flight removals only) + F-1(vi) + F-1(iii).
//
// AMBIGUITIES RESOLVED (most literal reading chosen):
//   Q1  Does MAX_TOTAL count completed heights?  Chosen: in-flight entries only ("entries"). Moot in
//       practice: no model operation creates a completed height, so the completed set is always empty.
//   Q2  Order of the insert refusals. Only the fetcher cap is stated to come first (before the tracker
//       insert); the tracker's checks all return the same `false` with no side effect, so their order
//       is unobservable. MAX_PER_PEER (128) is unreachable through RequestBlockFromPeer because the
//       fetcher cap (32) refuses first; it is still modelled.
//   Q3  A refused insert changes nothing: no entry, no index write, no generation consumed.
//       (Generation values are never observable through this interface; only "never reused" matters.)
//   Q4  Advance(ns) with ns < 0 violates AdvanceClockForTest's d >= 0 precondition; the model ignores it
//       (no change). Advance(0) is a no-op.
//   Q5  Age comparisons are at nanosecond resolution: stalled iff (now - insert) > t * 1e9 (strict);
//       RemoveStale removes iff (now - insert) >= min_age * 1e9 (inclusive). "Aged exactly 120 s" is
//       exact (A-12/C(a)/(b), mC3). R2.3 TT4: "Integer-second quantization was not chosen", so the
//       model never truncates an age to whole seconds before comparing (a subject that does would
//       disagree with the model after sub-second advances: that is a real finding, not model noise).
//       A negative threshold is applied literally.
//   Q6  GetStalledBlocks REPLACES the token record even when it returns nothing (F-7 "clear, then fill";
//       A-16(f)). Tokens map height -> generation for exactly the returned entries.
//   Q7  Removers other than RequeueBlock (hash release, by-height release, disconnect, ClearAboveHeight,
//       the sweep) do NOT touch the token record. Their stale tokens can never match again because
//       generations are never reused; they are consumed by a requeue or discarded at the next snapshot
//       (F-7 "Heights removed by any other remover"; A-16(h)).
//   Q8  RequeueBlock with a present token but no in-flight entry at that height (or a different
//       generation there): the token is consumed and nothing is removed.
//   Q9  The `p` argument of MarkBlockReceived and OnBlockReceived does not affect TRACKER state: the hash
//       release is sender-blind (G2 A) and the by-height predicate has no sender check (G1). Credit and
//       best-known tip (F-3, G5, G6) are fetcher/peer-manager effects outside this model's observers.
//   Q10 Neither receipt path creates a "completed" height (per the dispatch facts), so the completed
//       set stays empty; OnBlockReceived at a completed height would return false (not in flight).
//   Q11 The sweep's limiter: the first call on a fresh model always sweeps; a sweep that runs sets
//       last = now and increments the count even when it removes nothing; a limiter-refused call returns
//       0 and changes nothing (A-12/C(g), L-5).
//   Q12 RetryStaleCompleted uses its default TTL (COMPLETED_HEIGHT_TTL_SECONDS = 120, strict >), NOT the
//       sweep's min_age argument (F-6 step 2 calls "the existing RetryStaleCompleted()" with no argument).
//       Its clears are not in the return value (F-6 step 3).
//   Q13 ClearAboveHeight returns the number of IN-FLIGHT entries removed and does not touch completed
//       heights (the dispatch facts define it over "every entry"; completed is empty, so moot).
//   Q14 No height-range validation is modelled (the contract states none); any int is a valid key.
//   Q15 HeightForHash returns -1 when the hash is not indexed, even if an unindexed entry still carries
//       it (F-1(iii): the index may be incomplete; only soundness is an invariant).
//   Q16 A-12/C(a) "a same-hash entry and a different-hash entry": read as one entry whose hash is shared
//       with another tracked entry (a twin) and one with a distinct hash. The sweep is hash-blind either
//       way (R2.1), so the model needs no chain notion to honour it.
//   Q17 TrackedHeights and TotalInFlight cover in-flight entries only (not completed heights).

struct LaneTRefModel {
  using Hash = int;
  using Peer = int;

  // Constants restated from the contract / dispatch facts (not imported from the subject).
  static constexpr int kFetcherPerPeerCap = 32;             // MAX_BLOCKS_IN_TRANSIT_PER_PEER (fetcher)
  static constexpr int kTrackerPerPeerCap = 128;            // MAX_PER_PEER (tracker insert)
  static constexpr int kTrackerTotalCap = 256;              // MAX_TOTAL (tracker insert)
  static constexpr int kStaleRequestSeconds = 90;           // STALE_REQUEST_SECONDS (D5 fold R1: 90, was 120), F-1(vii)
  static constexpr int kCompletedTtlSeconds = 120;          // COMPLETED_HEIGHT_TTL_SECONDS, R3.1
  static constexpr int kProductionSweepPeriodSeconds = 10;  // F-6 call site
  static constexpr int64_t kNsPerSecond = 1000000000LL;

  // ---- operations ----

  void Advance(int64_t ns) {
    if (ns > 0) now_ns_ += ns;  // Q4
  }

  bool RequestBlockFromPeer(Peer p, int h, Hash x) {
    // Fetcher: per-peer transit cap, checked BEFORE the tracker insert (M-d).
    if (PeerInFlightCount(p) >= kFetcherPerPeerCap) return false;
    // Tracker insert (AddBlock) rules.
    if (entries_.count(h) != 0) return false;    // one request per height
    if (completed_.count(h) != 0) return false;  // completed height
    if (MemoHeld(x)) return false;               // slot-table: a by-hash memo refuses the re-ask (E22 ALREADY_HAVE)
    for (const auto& kv : entries_) {            // slot-table: one slot per (peer, hash) (E22 SLOT_EXISTS)
      if (kv.second.peer == p && kv.second.hash == x) return false;
    }
    if (rows_.count({p, x}) != 0) return false;  // a withdrawn or relieved slot is a ROW and still occupies (peer, hash)
    if (PeerInFlightCount(p) >= kTrackerPerPeerCap) return false;
    if (TotalInFlight() >= kTrackerTotalCap) return false;
    Entry e;
    e.hash = x;
    e.peer = p;
    e.insert_ns = now_ns_;     // age origin, never refreshed (M-e)
    e.gen = next_gen_++;       // fresh, never reused (F-1(v))
    entries_[h] = e;
    index_[x] = h;             // most recent insert wins (M-f, F-1(iii))
    return true;
  }

  void MarkBlockReceived(Peer p, Hash x) {
    EndHash(p, x);  // F-1(ii): EVERY in-flight entry carrying x leaves the live set (see EndHash)
  }

  bool OnBlockReceived(Peer p, int h, Hash x) {
    (void)p;  // Q9: G1, no sender check
    const auto it = entries_.find(h);
    if (it == entries_.end()) return false;  // untracked (or completed, Q10)
    if (it->second.hash != x) return false;  // conflicting hash: nothing released
    EndHash(it->second.peer, x);  // slot-table: the holder's receipt; the by-height release is an accepted end of x
    return true;
  }

  std::vector<std::pair<int, Peer>> GetStalledBlocks(int t_seconds) {
    const int64_t threshold = static_cast<int64_t>(t_seconds) * kNsPerSecond;
    std::vector<std::pair<int, Peer>> out;
    tokens_.clear();  // F-7: REPLACE, never merge (Q6)
    for (const auto& kv : entries_) {  // std::map iterates in ascending height
      if (now_ns_ - kv.second.insert_ns > threshold) {  // strict >
        out.emplace_back(kv.first, kv.second.peer);
        tokens_[kv.first] = kv.second.gen;
      }
    }
    return out;
  }

  void RequeueBlock(int h) {
    const auto tok = tokens_.find(h);
    if (tok == tokens_.end()) return;  // F-7: absent token -> no removal
    const uint64_t gen = tok->second;
    tokens_.erase(tok);  // consumed whatever the outcome
    const auto it = entries_.find(h);
    if (it != entries_.end() && it->second.gen == gen) ToRowAt(h);  // WithdrawIfGeneration: the slot becomes a row
  }

  std::vector<int> OnPeerDisconnected(Peer p) {
    std::vector<int> heights;
    for (const auto& kv : entries_) {
      if (kv.second.peer == p) heights.push_back(kv.first);  // ascending
    }
    for (int h : heights) RemoveAt(h);
    for (auto it = rows_.begin(); it != rows_.end();) {  // E18 erases every slot of the peer, rows included
      if (it->first.first == p) it = rows_.erase(it);
      else ++it;
    }
    return heights;
  }

  int ClearAboveHeight(int fork_point) {
    std::vector<int> heights;
    for (const auto& kv : entries_) {
      if (kv.first > fork_point) heights.push_back(kv.first);
    }
    for (int h : heights) RemoveAt(h);
    for (auto it = rows_.begin(); it != rows_.end();) {  // E17 erases every slot above the fork point, rows included
      if (it->second > fork_point) it = rows_.erase(it);
      else ++it;
    }
    return static_cast<int>(heights.size());
  }

  int SweepStaleRequestsIfDue(int min_age_seconds, int period_seconds) {
    const int64_t period = static_cast<int64_t>(period_seconds) * kNsPerSecond;
    if (last_sweep_ns_.has_value() && now_ns_ - *last_sweep_ns_ < period) return 0;  // limiter (Q11)
    // RemoveStale(min_age): inclusive >= (F-1(vi)).
    const int64_t min_age = static_cast<int64_t>(min_age_seconds) * kNsPerSecond;
    std::vector<int> heights;
    for (const auto& kv : entries_) {
      if (now_ns_ - kv.second.insert_ns >= min_age) heights.push_back(kv.first);
    }
    for (int h : heights) ToRowAt(h);  // WithdrawStale: the stale slots become rows
    // RetryStaleCompleted(): default TTL, strict > (Q12).
    const int64_t ttl = static_cast<int64_t>(kCompletedTtlSeconds) * kNsPerSecond;
    for (auto it = completed_.begin(); it != completed_.end();) {
      if (now_ns_ - it->second > ttl) {
        it = completed_.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = memo_.begin(); it != memo_.end();) {  // the memo ages out under the same strict TTL
      if (now_ns_ - it->second > ttl) it = memo_.erase(it);
      else ++it;
    }
    last_sweep_ns_ = now_ns_;
    ++synced_sweep_count_;
    return static_cast<int>(heights.size());  // in-flight removals only (F-6 step 3)
  }

  // ---- observers ----

  std::map<int, Peer> TrackedHeights() const {
    std::map<int, Peer> out;
    for (const auto& kv : entries_) out[kv.first] = kv.second.peer;
    return out;
  }

  int PeerInFlightCount(Peer p) const {
    int n = 0;
    for (const auto& kv : entries_) {
      if (kv.second.peer == p) ++n;
    }
    return n;
  }

  int HeightForHash(Hash x) const {
    const auto it = index_.find(x);
    return it == index_.end() ? -1 : it->second;
  }

  int SyncedSweepCount() const { return synced_sweep_count_; }

  int TotalInFlight() const { return static_cast<int>(entries_.size()); }

  // F-1(iii) invariant: index x -> H implies an in-flight entry at H with hash x.
  bool IndexSound() const {
    for (const auto& kv : index_) {
      const auto it = entries_.find(kv.second);
      if (it == entries_.end() || it->second.hash != kv.first) return false;
    }
    return true;
  }

  bool HashAt(int h, Hash* out) const {
    const auto it = entries_.find(h);
    if (it == entries_.end()) return false;
    if (out != nullptr) *out = it->second.hash;
    return true;
  }

 private:
  struct Entry {
    Hash hash = 0;
    Peer peer = 0;
    int64_t insert_ns = 0;
    uint64_t gen = 0;
  };

  // The one removal primitive every remover uses: entry out, and the index erased ONLY when it maps
  // this hash to this height (F-1(iii)).
  void RemoveAt(int h) {
    const auto it = entries_.find(h);
    if (it == entries_.end()) return;
    const auto idx = index_.find(it->second.hash);
    if (idx != index_.end() && idx->second == h) index_.erase(idx);
    entries_.erase(it);
  }

  // A withdrawal: the live entry leaves the tracker view and the slot stays as a ROW (peer, hash, height).
  void ToRowAt(int h) {
    const auto it = entries_.find(h);
    if (it == entries_.end()) return;
    rows_[{it->second.peer, it->second.hash}] = h;
    RemoveAt(h);
  }
  // An accepted end of hash x by peer p (the holder, for a by-height release): p's own slot (live or row) is
  // erased, every OTHER peer's live holder of x becomes a row (E13 relief), and the by-hash memo is set even
  // when nothing was held.
  void EndHash(Peer p, Hash x) {
    std::vector<int> heights;
    for (const auto& kv : entries_) {
      if (kv.second.hash == x) heights.push_back(kv.first);
    }
    for (int h : heights) {
      if (entries_[h].peer == p) RemoveAt(h);
      else ToRowAt(h);
    }
    rows_.erase({p, x});
    memo_[x] = now_ns_;
  }
  std::map<std::pair<Peer, Hash>, int> rows_;  // slot-table rows: (peer, hash) -> height
  bool MemoHeld(Hash x) const {
    const auto it = memo_.find(x);
    return it != memo_.end() && now_ns_ <= it->second + static_cast<int64_t>(kCompletedTtlSeconds) * kNsPerSecond;
  }
  std::map<Hash, int64_t> memo_;          // slot-table by-hash memo: hash -> end time
  int64_t now_ns_ = 0;
  uint64_t next_gen_ = 1;
  std::map<int, Entry> entries_;          // in-flight, one per height
  std::map<int, int64_t> completed_;      // completed height -> completion time; never populated (Q10)
  std::map<Hash, int> index_;             // hash -> height of most recent insert (sound, maybe incomplete)
  std::map<int, uint64_t> tokens_;        // F-7 latest-snapshot tokens: height -> generation
  std::optional<int64_t> last_sweep_ns_;  // F-6 limiter (fetcher instance member, TT5)
  int synced_sweep_count_ = 0;
};

// Hand-written sequences taken from the contract's arms. Returns false with "<arm>: <check>" in *why
// on the first disagreement with the contract's stated outcome. On success *why receives a positive
// count ("PASS: N checks in M arms") so a caller can prove the self-test actually ran.
inline bool LaneTRefModelSelfTest(std::string* why) {
  using M = LaneTRefModel;
  using SV = std::vector<std::pair<int, M::Peer>>;
  using TH = std::map<int, M::Peer>;
  const int64_t kSec = M::kNsPerSecond;
  const int64_t kTwoMs = 2LL * 1000 * 1000;  // the arms' "sleep 2 ms"
  const int kStale = M::kStaleRequestSeconds;
  const int kPeriod = M::kProductionSweepPeriodSeconds;
  const M::Peer A = 1, B = 2, C = 3, Q = 4;
  const M::Hash X = 101, Y = 102, Z = 103;
  const int H = 50;

  std::string arm;
  int checks = 0;
  int arms = 0;
  auto ok = [&](bool cond, const char* what) -> bool {
    ++checks;
    if (!cond && why != nullptr) *why = arm + ": " + what;
    return cond;
  };
  auto begin = [&](const char* name) {
    arm = name;
    ++arms;
  };
  auto hash_at = [](const M& m, int h) -> M::Hash {
    M::Hash x = -1;
    return m.HashAt(h, &x) ? x : -1;
  };

  // ===================== base facts (from the task description) =====================
  {
    begin("base/one-request-per-height");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, 10, X), "first insert succeeds")) return false;
    if (!ok(!m.RequestBlockFromPeer(B, 10, Y), "insert at an in-flight height fails")) return false;
    if (!ok(m.TrackedHeights() == TH{{10, A}}, "holder unchanged")) return false;
    if (!ok(hash_at(m, 10) == X, "hash unchanged")) return false;
    if (!ok(m.HeightForHash(Y) == -1, "refused insert wrote no index")) return false;
    if (!ok(m.PeerInFlightCount(B) == 0, "refused peer count 0")) return false;
  }
  {
    begin("base/fetcher-cap-32");
    M m;
    for (int i = 0; i < 32; ++i) {
      if (!ok(m.RequestBlockFromPeer(A, 100 + i, 1000 + i), "insert below cap")) return false;
    }
    if (!ok(!m.RequestBlockFromPeer(A, 200, 2000), "33rd request to one peer refused")) return false;
    if (!ok(m.PeerInFlightCount(A) == 32, "peer at 32")) return false;
    if (!ok(m.HeightForHash(2000) == -1, "refused request wrote no index")) return false;
    if (!ok(m.RequestBlockFromPeer(B, 200, 2000), "another peer may take the height")) return false;
    if (!ok(m.TotalInFlight() == 33 && m.HeightForHash(2000) == 200, "total 33, index set")) return false;
  }
  {
    begin("base/max-total-256");
    M m;
    for (int p = 0; p < 8; ++p) {
      for (int i = 0; i < 32; ++i) {
        if (!ok(m.RequestBlockFromPeer(10 + p, p * 100 + i, 5000 + p * 100 + i), "fill")) return false;
      }
    }
    if (!ok(m.TotalInFlight() == 256, "tracker full at 256")) return false;
    if (!ok(!m.RequestBlockFromPeer(99, 9999, 9999), "257th entry refused (MAX_TOTAL)")) return false;
    if (!ok(m.TotalInFlight() == 256 && m.PeerInFlightCount(99) == 0, "no side effect")) return false;
  }
  {
    begin("base/stall-strict-and-ascending");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, 10, X), "insert")) return false;
    m.Advance(5 * kSec);
    if (!ok(m.GetStalledBlocks(5).empty(), "age exactly 5 s is NOT > 5 s")) return false;
    m.Advance(1);
    if (!ok(m.GetStalledBlocks(5) == SV{{10, A}}, "age 5 s + 1 ns is > 5 s")) return false;
    if (!ok(m.RequestBlockFromPeer(B, 5, Y), "insert lower height")) return false;
    m.Advance(1);
    if (!ok(m.GetStalledBlocks(0) == SV{{5, B}, {10, A}}, "ascending height order")) return false;
  }
  {
    begin("base/age-never-refreshed");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, 10, X), "insert")) return false;
    m.Advance(100 * kSec);
    if (!ok(!m.RequestBlockFromPeer(B, 10, Y), "re-request refused")) return false;
    m.Advance(20 * kSec);
    if (!ok(m.GetStalledBlocks(119) == SV{{10, A}}, "age counts from first insert")) return false;
    if (!ok(m.GetStalledBlocks(120).empty(), "exactly 120 s is not > 120 s")) return false;
  }
  {
    begin("base/index-overwrite");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, 10, X) && m.RequestBlockFromPeer(B, 20, X), "twin inserts")) return false;
    if (!ok(m.HeightForHash(X) == 20, "index points at the most recent insert")) return false;
    if (!ok(hash_at(m, 10) == X && m.IndexSound(), "older twin still carries X; index sound")) return false;
  }
  {
    begin("base/disconnect-and-clear");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, 30, X) && m.RequestBlockFromPeer(A, 10, Y) &&
                m.RequestBlockFromPeer(B, 20, Z) && m.RequestBlockFromPeer(C, 15, 104),
            "setup")) return false;
    if (!ok(m.OnPeerDisconnected(A) == std::vector<int>{10, 30}, "disconnect returns ascending heights")) return false;
    if (!ok(m.OnPeerDisconnected(A).empty(), "second disconnect returns nothing")) return false;
    if (!ok(m.HeightForHash(X) == -1 && m.HeightForHash(Y) == -1, "disconnect erased index")) return false;
    if (!ok(m.ClearAboveHeight(15) == 1, "ClearAboveHeight is strictly above the fork point")) return false;
    if (!ok(m.TrackedHeights() == TH{{15, C}} && m.IndexSound(), "height 15 survives")) return false;
  }

  // ===================== A-01 / A-02 / A-03 (the choke predicate) =====================
  {
    begin("A-01");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "setup")) return false;
    if (!ok(!m.OnBlockReceived(B, H, X), "(a) mismatched delivery returns false")) return false;
    if (!ok(m.HeightForHash(Y) == H && m.TrackedHeights() == TH{{H, A}}, "(b) entry and index intact")) return false;
    if (!ok(m.TotalInFlight() == 1 && m.PeerInFlightCount(A) == 1, "(c) counts unchanged")) return false;
  }
  {
    begin("A-02");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, X), "setup")) return false;
    if (!ok(m.OnBlockReceived(A, H, X), "matched delivery returns true")) return false;
    if (!ok(m.TotalInFlight() == 0 && m.HeightForHash(X) == -1 && m.PeerInFlightCount(A) == 0,
            "released with index and per-peer erase")) return false;
    if (!ok(!m.OnBlockReceived(A, H, X), "A-11(i) duplicate returns false")) return false;
  }
  {
    begin("A-03");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, X), "setup")) return false;
    if (!ok(m.OnBlockReceived(B, H, X), "other sender, same hash releases (no sender check)")) return false;
    if (!ok(m.TotalInFlight() == 0, "released")) return false;
    M m2;
    if (!ok(m2.RequestBlockFromPeer(A, H, X), "setup hash path")) return false;
    m2.MarkBlockReceived(B, X);
    if (!ok(m2.TotalInFlight() == 0 && m2.HeightForHash(X) == -1, "A-11(b) sender-blind hash release")) return false;
  }

  // ===================== A-13: one hash at two heights =====================
  // Setup: RequestBlockFromPeer(A, Hg, X) first (unindexed), then RequestBlockFromPeer(Q, Hr, X) (indexed).
  auto setup13 = [&](M& m, int hg, int hr) -> bool {
    return m.RequestBlockFromPeer(A, hg, X) && m.RequestBlockFromPeer(Q, hr, X);
  };
  {
    begin("A-13(a)");
    M m;
    if (!ok(setup13(m, 10, 20), "setup")) return false;
    if (!ok(m.TrackedHeights() == TH{{10, A}, {20, Q}}, "both twins tracked")) return false;
    if (!ok(m.HeightForHash(X) == 20, "index -> Hr (inserted second)")) return false;
    if (!ok(m.IndexSound(), "(f) index sound")) return false;
  }
  {
    begin("A-13(b)");
    M m;
    if (!ok(setup13(m, 10, 20), "setup")) return false;
    m.MarkBlockReceived(Q, X);
    if (!ok(m.TotalInFlight() == 0, "hash release clears BOTH twins")) return false;
    if (!ok(m.PeerInFlightCount(A) == 0 && m.PeerInFlightCount(Q) == 0, "both peers' counts drop")) return false;
    if (!ok(m.HeightForHash(X) == -1 && m.IndexSound(), "(f) index erased and sound")) return false;
  }
  {
    begin("A-13(c)");
    M m;
    if (!ok(setup13(m, 10, 20), "setup")) return false;
    m.Advance(kTwoMs);
    if (!ok(m.GetStalledBlocks(0) == SV{{10, A}, {20, Q}}, "snapshot lists both")) return false;
    m.RequeueBlock(10);
    if (!ok(m.TrackedHeights() == TH{{20, Q}}, "Hg requeued away, Hr stays tracked")) return false;
    if (!ok(m.HeightForHash(X) == 20, "index still -> Hr")) return false;
    if (!ok(m.IndexSound(), "(f) index sound")) return false;
  }
  {
    begin("A-13(d)");
    M m;
    if (!ok(setup13(m, 10, 20), "setup")) return false;
    if (!ok(m.OnPeerDisconnected(A) == std::vector<int>{10}, "disconnect returns {Hg}")) return false;
    if (!ok(m.TrackedHeights() == TH{{20, Q}} && m.HeightForHash(X) == 20, "Hr tracked and indexed")) return false;
    if (!ok(m.IndexSound(), "(f) index sound")) return false;
  }
  {
    begin("A-13(e1)");
    M m;
    if (!ok(setup13(m, 20, 10), "setup Hg=20 > Hr=10")) return false;
    if (!ok(m.ClearAboveHeight(15) == 1, "removes only the unindexed twin")) return false;
    if (!ok(m.TrackedHeights() == TH{{10, Q}} && m.HeightForHash(X) == 10, "index still -> Hr")) return false;
    if (!ok(m.IndexSound(), "(f) index sound")) return false;
  }
  {
    begin("A-13(e2)");
    M m;
    if (!ok(setup13(m, 10, 20), "setup Hr=20 > Hg=10")) return false;
    if (!ok(m.ClearAboveHeight(15) == 1, "removes only the indexed twin")) return false;
    if (!ok(m.TrackedHeights() == TH{{10, A}} && hash_at(m, 10) == X, "survivor at Hg")) return false;
    if (!ok(m.HeightForHash(X) == -1, "survivor is unindexed")) return false;
    if (!ok(m.IndexSound(), "(f) index sound")) return false;
  }
  {
    begin("A-13(h)");
    M m;
    if (!ok(setup13(m, 10, 20), "setup")) return false;
    if (!ok(m.OnBlockReceived(A, 10, X), "by-height release of the unindexed twin")) return false;
    // OLD: TrackedHeights == {{20, Q}} && HeightForHash(X) == 20 (the surviving twin stayed live).
    // NEW: the by-height release is an accepted end of X, which relieves the other holder too; the memo is set.
    if (!ok(m.TrackedHeights().empty() && m.HeightForHash(X) == -1, "twin relieved, index holds no stale pointer")) return false;
    if (!ok(m.IndexSound(), "(f) index sound")) return false;
  }

  // ===================== A-16: snapshot-then-act interleavings =====================
  {
    begin("A-16(a)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(kTwoMs);
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S lists (H,A)")) return false;
    m.MarkBlockReceived(B, Y);
    if (!ok(m.TotalInFlight() == 0, "interleaved release")) return false;
    if (!ok(m.RequestBlockFromPeer(C, H, Z), "fresh (C,H,Z)")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TrackedHeights() == TH{{H, C}} && hash_at(m, H) == Z, "(C,H,Z) survives")) return false;
  }
  {
    begin("A-16(b)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(kTwoMs);
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S lists (H,A)")) return false;
    if (!ok(m.OnPeerDisconnected(A) == std::vector<int>{H}, "interleaved disconnect")) return false;
    if (!ok(m.RequestBlockFromPeer(C, H, Z), "fresh (C,H,Z)")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TrackedHeights() == TH{{H, C}}, "(C,H,Z) survives")) return false;
  }
  {
    begin("A-16(c)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(kTwoMs);
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S lists (H,A)")) return false;
    m.MarkBlockReceived(B, Y);
    m.Advance(static_cast<int64_t>(M::kCompletedTtlSeconds + 1) * M::kNsPerSecond);  // the release memo must age out first
    if (!ok(m.RequestBlockFromPeer(C, H, Y), "same-hash re-insert (C,H,Y)")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TrackedHeights() == TH{{H, C}} && hash_at(m, H) == Y, "(C,H,Y) survives (generation, not hash)")) return false;
    if (!ok(m.HeightForHash(Y) == H && m.IndexSound(), "index intact")) return false;
  }
  {
    begin("A-16(e)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(kTwoMs);
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S1 lists (H,A)")) return false;
    m.MarkBlockReceived(B, Y);
    if (!ok(m.RequestBlockFromPeer(C, H, Z), "fresh (C,H,Z)")) return false;
    if (!ok(m.GetStalledBlocks(60).empty(), "S2 (60 s, RPC poll) omits H")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TrackedHeights() == TH{{H, C}}, "(C,H,Z) survives: absent token never falls back")) return false;
  }
  {
    begin("A-16(f)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(kTwoMs);
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S1 lists (H,A)")) return false;
    if (!ok(m.GetStalledBlocks(3600).empty(), "S2 (3600 s) returns empty")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TrackedHeights() == TH{{H, A}}, "requeue refused: (H,A) remains")) return false;
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S3 lists (H,A)")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TotalInFlight() == 0 && m.HeightForHash(Y) == -1, "S3's requeue removes it")) return false;
  }
  {
    begin("A-16(g)+(i)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(kTwoMs);
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S1 lists (H,A)")) return false;
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S2 repeats S1")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TotalInFlight() == 0, "(g) repeated snapshot keeps the token current: removed")) return false;
    if (!ok(m.RequestBlockFromPeer(C, H, Z), "(i) fresh (C,H,Z)")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TrackedHeights() == TH{{H, C}}, "(i) second requeue leaves the fresh entry")) return false;
  }
  {
    begin("A-16(h)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(static_cast<int64_t>(kStale) * kSec);
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "S lists (H,A)")) return false;
    if (!ok(m.SweepStaleRequestsIfDue(kStale, kPeriod) == 1, "sweep removes H at exactly 120 s")) return false;
    if (!ok(m.SyncedSweepCount() == 1 && m.TotalInFlight() == 0, "sweep ran")) return false;
    if (!ok(m.RequestBlockFromPeer(C, H, Z), "fresh (C,H,Z)")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TrackedHeights() == TH{{H, C}}, "(C,H,Z) survives the stale token")) return false;
    m.RequeueBlock(H);
    if (!ok(m.TrackedHeights() == TH{{H, C}}, "token consumed: second requeue is a no-op")) return false;
  }
  {
    begin("A-16(k)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(kTwoMs);
    int deferrals = 0;
    // Pass 1: coordinator snapshot, then an RPC-style 60 s snapshot omitting H.
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "pass 1 coordinator snapshot lists (H,A)")) return false;
    if (!ok(m.GetStalledBlocks(60).empty(), "pass 1 RPC 60 s omits H")) return false;
    m.RequeueBlock(H);
    if (m.TotalInFlight() == 1) ++deferrals;
    m.Advance(1 * kSec);
    // Pass 2: coordinator snapshot, then an RPC-style 3600 s snapshot returning nothing.
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "pass 2 coordinator snapshot lists (H,A)")) return false;
    if (!ok(m.GetStalledBlocks(3600).empty(), "pass 2 RPC 3600 s returns nothing")) return false;
    m.RequeueBlock(H);
    if (m.TotalInFlight() == 1) ++deferrals;
    m.Advance(1 * kSec);
    // Pass 3: no interference.
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "pass 3 coordinator snapshot lists (H,A)")) return false;
    m.RequeueBlock(H);
    if (!ok(deferrals == 2, "deferral count == passes with an omitting snapshot (2)")) return false;
    if (!ok(m.TotalInFlight() == 0, "removed on the first uninterrupted pass")) return false;
  }
  {
    begin("A-16(k2)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, H, Y), "arm")) return false;
    m.Advance(kTwoMs);
    int deferrals = 0;
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "pass 1 coordinator snapshot")) return false;
    if (!ok(m.GetStalledBlocks(60).empty(), "RPC 1 omits")) return false;
    if (!ok(m.GetStalledBlocks(3600).empty(), "RPC 2 omits")) return false;
    if (!ok(m.GetStalledBlocks(60).empty(), "RPC 3 omits")) return false;
    m.RequeueBlock(H);
    if (m.TotalInFlight() == 1) ++deferrals;
    if (!ok(m.GetStalledBlocks(0) == SV{{H, A}}, "pass 2 coordinator snapshot")) return false;
    m.RequeueBlock(H);
    if (!ok(deferrals == 1, "three polls in one window defer by exactly one pass")) return false;
    if (!ok(m.TotalInFlight() == 0, "removed on pass 2")) return false;
  }

  // ===================== A-12/C: the node-driven synced sweep =====================
  {
    begin("A-12/C(a)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, 1, X), "arm the 500 s entry")) return false;
    m.Advance(380 * kSec);
    if (!ok(m.RequestBlockFromPeer(B, 2, X), "arm a same-hash twin")) return false;
    if (!ok(m.RequestBlockFromPeer(C, 3, Z), "arm a different-hash entry")) return false;
    m.Advance(static_cast<int64_t>(kStale) * kSec);  // ages now 500 s, 120 s, 120 s exactly
    if (!ok(m.SweepStaleRequestsIfDue(kStale, kPeriod) == 3, "all three removed (>= inclusive at 120 s)")) return false;
    if (!ok(m.TotalInFlight() == 0, "tracker empty")) return false;
    if (!ok(m.PeerInFlightCount(A) == 0 && m.PeerInFlightCount(B) == 0 && m.PeerInFlightCount(C) == 0,
            "every per-peer count 0")) return false;
    if (!ok(m.HeightForHash(X) == -1 && m.HeightForHash(Z) == -1 && m.IndexSound(), "every index erased")) return false;
    if (!ok(m.SyncedSweepCount() == 1, "sweep count 1")) return false;
  }
  {
    begin("A-12/C(b)");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, 1, X), "arm")) return false;
    m.Advance((kStale - 1) * kSec);
    if (!ok(m.SweepStaleRequestsIfDue(kStale, kPeriod) == 0, "stale - 1 s entry kept")) return false;
    if (!ok(m.TrackedHeights() == TH{{1, A}} && m.HeightForHash(X) == 1, "entry and index intact")) return false;
    if (!ok(m.SyncedSweepCount() == 1, "the sweep still ran (count 1)")) return false;
    M m2;
    if (!ok(m2.RequestBlockFromPeer(A, 1, X), "arm 120 s - 1 ns")) return false;
    m2.Advance(static_cast<int64_t>(kStale) * kSec - 1);
    if (!ok(m2.SweepStaleRequestsIfDue(kStale, kPeriod) == 0, "120 s - 1 ns kept")) return false;
    M m3;
    if (!ok(m3.RequestBlockFromPeer(A, 1, X), "arm exactly 120 s")) return false;
    m3.Advance(static_cast<int64_t>(kStale) * kSec);
    if (!ok(m3.SweepStaleRequestsIfDue(kStale, kPeriod) == 1, "exactly 120 s removed (mC3 boundary)")) return false;
  }
  {
    begin("A-12/C(g)");
    M m;
    m.SweepStaleRequestsIfDue(kStale, kPeriod);
    if (!ok(m.SyncedSweepCount() == 1, "T0: first eligible call sweeps")) return false;
    m.Advance(5 * kSec);
    m.SweepStaleRequestsIfDue(kStale, kPeriod);
    if (!ok(m.SyncedSweepCount() == 1, "T0+5 s: limited")) return false;
    m.Advance(5 * kSec);
    m.SweepStaleRequestsIfDue(kStale, kPeriod);
    if (!ok(m.SyncedSweepCount() == 2, "T0+10 s: inclusive period sweeps")) return false;
    M fresh;
    fresh.Advance(3 * kSec);
    fresh.SweepStaleRequestsIfDue(kStale, kPeriod);
    if (!ok(fresh.SyncedSweepCount() == 1, "fresh instance sweeps on its first call")) return false;
  }
  {
    begin("L-5/limiter-defers-to-previous-sweep+10s");
    M m;
    if (!ok(m.RequestBlockFromPeer(A, 1, X), "arm at t=0")) return false;
    m.Advance((kStale - 5) * kSec);
    if (!ok(m.SweepStaleRequestsIfDue(kStale, kPeriod) == 0 && m.SyncedSweepCount() == 1, "t=stale-5: sweep runs, entry too young")) return false;
    m.Advance(5 * kSec);
    if (!ok(m.SweepStaleRequestsIfDue(kStale, kPeriod) == 0, "t=stale: limiter refuses (5 s < 10 s)")) return false;
    if (!ok(m.TotalInFlight() == 1 && m.SyncedSweepCount() == 1, "entry kept, count unchanged")) return false;
    m.Advance(5 * kSec);
    if (!ok(m.SweepStaleRequestsIfDue(kStale, kPeriod) == 1 && m.SyncedSweepCount() == 2,
            "t=stale+5: removed at max(insert+stale, prev sweep+10)")) return false;
  }

  if (why != nullptr) {
    *why = "PASS: " + std::to_string(checks) + " checks in " + std::to_string(arms) + " arms";
  }
  return true;
}
// ---- END independent reference model ----

// Maps the model's small ints onto real hashes / peer ids.
uint256 ModelHash(int k) { return Hx(static_cast<uint8_t>(0x40 + k)); }

struct A18Coverage {
    long requests_ok = 0, requests_refused = 0, cap32_refusals = 0, twins_created = 0;
    long hash_release_multi = 0, by_height_matched = 0, by_height_conflicts = 0;
    long passes = 0, passes_interfered = 0, deferrals = 0, first_pass_removals = 0;
    long gen_mismatch_refusals = 0, sweeps_run = 0, sweep_removals = 0, clock_advances = 0;
    long disconnects = 0, clears = 0, max_in_flight = 0;
};

// Compares every observable of the real tracker/fetcher with the model.
template <typename TR, typename FE>
bool A18StateMatches(UnitRig& rig, FE& f, const LaneTRefModel& m, int nhash, int npeer, std::string* why) {
    const auto real = rig.tracker().GetTrackedHeights();
    const auto model = m.TrackedHeights();
    if (real != model) { *why = "tracked " + Fmt(real) + " != model " + Fmt(model); return false; }
    if (rig.tracker().GetTotalInFlight() != m.TotalInFlight()) { *why = "total"; return false; }
    for (int p = 1; p <= npeer; ++p) {
        if (rig.tracker().GetPeerInFlightCount(p) != m.PeerInFlightCount(p)) {
            *why = "peer count " + std::to_string(p);
            return false;
        }
    }
    for (int k = 1; k <= nhash; ++k) {
        const int ri = rig.tracker().GetHeightForHash(ModelHash(k));
        if (ri != m.HeightForHash(k)) {
            *why = "index hash " + std::to_string(k) + ": real " + std::to_string(ri) + " model " +
                   std::to_string(m.HeightForHash(k));
            return false;
        }
        if (ri >= 0) {  // index soundness of the REAL tracker, read through the model's hash at that height
            int hk = -1;
            if (!m.HashAt(ri, &hk) || hk != k) {
                *why = "real index unsound for hash " + std::to_string(k);
                return false;
            }
        }
    }
    if (!m.IndexSound()) { *why = "model index unsound"; return false; }
    if (f.GetSyncedSweepCount() != static_cast<uint64_t>(m.SyncedSweepCount())) { *why = "sweep count"; return false; }
    return true;
}

}  // namespace

template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA18() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        std::string why;
        BOOST_REQUIRE_MESSAGE(LaneTRefModelSelfTest(&why), "A-18: reference model self-test failed: " << why);
        BOOST_TEST_MESSAGE("A-18 reference model self-test: " << why);

        uint32_t seed = 0x7A1E5EEDu;
        if (const char* s = std::getenv("LANE_T_A18_SEED")) seed = static_cast<uint32_t>(std::strtoul(s, nullptr, 0));
        int ops = 10000;
        if (const char* s = std::getenv("LANE_T_A18_OPS")) ops = std::atoi(s);
        BOOST_TEST_MESSAGE("A-18 seed=" << seed << " ops=" << ops);

        UnitRig rig;
        TR& t = TrackerAs<TR>();
        FE& f = static_cast<FE&>(*rig.fetcher);
        t.FreezeClockForTest();
        LaneTRefModel m;
        std::mt19937 rng(seed);
        auto pick = [&](int lo, int hi) { return std::uniform_int_distribution<int>(lo, hi)(rng); };
        const int kHeights = 40, kHashes = 6, kPeers = 3;
        // The slot table holds ONE slot per (peer, hash), so a peer can hold at most as many live entries as there
        // are distinct hashes. The burst therefore draws from a wider hash domain (kBurstHashes) so the 32-per-peer
        // fetcher cap is still reachable (the cap32 coverage control); every other op keeps the 6-hash domain.
        const int kBurstHashes = 48;
        const std::vector<int64_t> kAdvanceNs = {0, 1, 1000000, 1000000000LL, 5000000000LL, 10000000000LL,
                                                 30000000000LL, 60000000000LL, 119000000000LL, 120000000000LL,
                                                 121000000000LL};
        const std::vector<int> kSnapT = {0, 15, 60, 119, 120, 3600};
        A18Coverage cov;
        std::string hist;

        for (int step = 0; step < ops; ++step) {
            const int roll = pick(0, 99);
            std::string op;
            bool ok = true;
            std::string detail;
            if (roll < 30) {
                const int p = pick(1, kPeers), h = pick(0, kHeights - 1), x = pick(1, kHashes);
                op = "RequestBlockFromPeer(" + std::to_string(p) + "," + std::to_string(h) + "," + std::to_string(x) + ")";
                const bool twin_before = m.HeightForHash(x) >= 0;
                const bool at_cap = m.PeerInFlightCount(p) >= 32;
                const bool mr = m.RequestBlockFromPeer(p, h, x);
                const bool rr = rig.fetcher->RequestBlockFromPeer(p, h, ModelHash(x));
                if (mr != rr) { ok = false; detail = "return real=" + std::to_string(rr) + " model=" + std::to_string(mr); }
                if (mr) { ++cov.requests_ok; if (twin_before) ++cov.twins_created; }
                else { ++cov.requests_refused; if (at_cap) ++cov.cap32_refusals; }
            } else if (roll < 36) {
                const int p = pick(1, kPeers), x = pick(1, kHashes);
                op = "MarkBlockReceived(" + std::to_string(p) + "," + std::to_string(x) + ")";
                int carrying = 0;
                for (const auto& kv : m.TrackedHeights()) {
                    int hx = -1;
                    if (m.HashAt(kv.first, &hx) && hx == x) ++carrying;
                }
                if (carrying > 1) ++cov.hash_release_multi;
                m.MarkBlockReceived(p, x);
                rig.fetcher->MarkBlockReceived(p, ModelHash(x));
            } else if (roll < 46) {
                const int p = pick(1, kPeers), h = pick(0, kHeights - 1);
                int x = pick(1, kHashes);
                int hx = -1;
                if (m.HashAt(h, &hx) && pick(0, 1) == 0) x = hx;  // half the time deliver the tracked block
                op = "OnBlockReceived(" + std::to_string(p) + "," + std::to_string(h) + "," + std::to_string(x) + ")";
                const bool conflict = m.HashAt(h, &hx) && hx != x;
                const bool mr = m.OnBlockReceived(p, h, x);
                const bool rr = rig.fetcher->OnBlockReceived(p, h, ModelHash(x));
                if (mr != rr) { ok = false; detail = "return"; }
                if (mr) ++cov.by_height_matched;
                if (conflict) ++cov.by_height_conflicts;
            } else if (roll < 50) {
                const int ts = kSnapT[pick(0, static_cast<int>(kSnapT.size()) - 1)];
                op = "GetStalledBlocks(" + std::to_string(ts) + ")";
                const auto ms = m.GetStalledBlocks(ts);
                const auto rs = rig.fetcher->GetStalledBlocks(std::chrono::seconds(ts));
                if (ms != rs) { ok = false; detail = "real " + FmtPairs(rs) + " model " + FmtPairs(ms); }
            } else if (roll < 54) {
                const int h = pick(0, kHeights - 1);
                op = "RequeueBlock(" + std::to_string(h) + ")";
                m.RequeueBlock(h);
                rig.fetcher->RequeueBlock(h);
            } else if (roll < 64) {
                // A coordinator pass: snapshot, 0-3 RPC-style interfering snapshots,
                // then a requeue for every height the coordinator snapshot listed.
                const int tc = std::vector<int>{0, 15, 60}[pick(0, 2)];
                const int k = pick(0, 3);
                op = "Pass(t=" + std::to_string(tc) + ",k=" + std::to_string(k) + ")";
                const auto ms = m.GetStalledBlocks(tc);
                const auto rs = rig.fetcher->GetStalledBlocks(std::chrono::seconds(tc));
                if (ms != rs) { ok = false; detail = "coordinator snapshot real " + FmtPairs(rs) + " model " + FmtPairs(ms); }
                std::vector<std::pair<int, LaneTRefModel::Peer>> last = ms;
                for (int i = 0; ok && i < k; ++i) {
                    const int ti = (pick(0, 1) == 0) ? 60 : 3600;
                    const auto mi = m.GetStalledBlocks(ti);
                    const auto ri = rig.fetcher->GetStalledBlocks(std::chrono::seconds(ti));
                    if (mi != ri) { ok = false; detail = "interfering snapshot mismatch"; }
                    last = mi;
                }
                if (ok) {
                    ++cov.passes;
                    if (k > 0) ++cov.passes_interfered;
                    for (const auto& e : ms) {
                        m.RequeueBlock(e.first);
                        rig.fetcher->RequeueBlock(e.first);
                    }
                    // The delay bound: a listed height is removed iff the LAST snapshot
                    // of the window listed it; with no interference it is always removed.
                    const auto after = rig.tracker().GetTrackedHeights();
                    for (const auto& e : ms) {
                        const int h = e.first;
                        const bool in_last = std::find_if(last.begin(), last.end(),
                                                          [h](const std::pair<int, int>& q) { return q.first == h; }) != last.end();
                        const bool still = after.count(h) == 1;
                        if (in_last == still) { ok = false; detail = "delay bound violated at height " + std::to_string(h); }
                        if (still) ++cov.deferrals;
                        if (!still && k == 0) ++cov.first_pass_removals;
                    }
                }
            } else if (roll < 67) {
                const int p = pick(1, kPeers);
                op = "OnPeerDisconnected(" + std::to_string(p) + ")";
                ++cov.disconnects;
                // E18 returns the heights of the live entries erased, in slot order, which is hash
                // order, not height order: compare as sorted sets (OLD: ascending live heights only).
                auto mv = m.OnPeerDisconnected(p);
                auto rv = rig.tracker().OnPeerDisconnected(p);
                std::sort(mv.begin(), mv.end());
                std::sort(rv.begin(), rv.end());
                if (mv != rv) { std::string a1, b1; for (int x : mv) a1 += std::to_string(x) + ","; for (int x : rv) b1 += std::to_string(x) + ","; ok = false; detail = "returned heights model=" + a1 + " real=" + b1; }
            } else if (roll < 70) {
                const int fp = pick(-1, kHeights - 1);
                op = "ClearAboveHeight(" + std::to_string(fp) + ")";
                ++cov.clears;
                if (m.ClearAboveHeight(fp) != rig.fetcher->ClearAboveHeight(fp)) { ok = false; detail = "count"; }
            } else if (roll < 86) {
                const int64_t d = kAdvanceNs[pick(0, static_cast<int>(kAdvanceNs.size()) - 1)];
                op = "Advance(" + std::to_string(d) + "ns)";
                ++cov.clock_advances;
                m.Advance(d);
                if (!t.AdvanceClockForTest(std::chrono::nanoseconds(d))) { ok = false; detail = "seam refused"; }
            } else if (roll < 92) {
                op = "SweepStaleRequestsIfDue(120s,10s)";
                const int before = m.SyncedSweepCount();
                // The model uses its own constant, not the subject's (the oracle
                // shares no code or value source with the tracker).
                const int mr = m.SweepStaleRequestsIfDue(LaneTRefModel::kStaleRequestSeconds, 10);
                const int rr = f.SweepStaleRequestsIfDue(std::chrono::seconds(TR::STALE_REQUEST_SECONDS), std::chrono::seconds(10));
                if (mr != rr) { ok = false; detail = "removed real " + std::to_string(rr) + " model " + std::to_string(mr); }
                if (m.SyncedSweepCount() > before) ++cov.sweeps_run;
                cov.sweep_removals += mr;
            } else if (roll < 94) {
                // A burst to one peer across every height, so the 32-per-peer
                // fetcher cap is reached.
                const int p = pick(1, kPeers);
                op = "Burst(peer=" + std::to_string(p) + ")";
                for (int h = 0; ok && h < kHeights; ++h) {
                    const int x = pick(1, kBurstHashes);
                    const bool at_cap = m.PeerInFlightCount(p) >= 32;
                    const bool mr = m.RequestBlockFromPeer(p, h, x);
                    const bool rr = rig.fetcher->RequestBlockFromPeer(p, h, ModelHash(x));
                    if (mr != rr) { ok = false; detail = "burst return at height " + std::to_string(h) + " x=" + std::to_string(x) + " real=" + std::to_string(rr) + " model=" + std::to_string(mr) + " real_tracked=" + Fmt(rig.tracker().GetTrackedHeights()) + " model_tracked=" + Fmt(m.TrackedHeights()); }
                    if (mr) ++cov.requests_ok;
                    else { ++cov.requests_refused; if (at_cap) ++cov.cap32_refusals; }
                }
            } else {
                // A requeue of a height whose entry was replaced after the latest snapshot.
                const int h = pick(0, kHeights - 1);
                op = "SnapshotReplaceRequeue(" + std::to_string(h) + ")";
                const auto ms = m.GetStalledBlocks(0);
                const auto rs = rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
                if (ms != rs) { ok = false; detail = "snapshot"; }
                int hx = -1;
                if (ok && m.HashAt(h, &hx)) {
                    const int p = pick(1, kPeers);
                    (void)m.OnBlockReceived(p, h, hx);
                    (void)rig.fetcher->OnBlockReceived(p, h, ModelHash(hx));
                    const int x = pick(1, kHashes);
                    const bool mr = m.RequestBlockFromPeer(p, h, x);
                    const bool rr = rig.fetcher->RequestBlockFromPeer(p, h, ModelHash(x));
                    if (mr != rr) { ok = false; detail = "re-insert"; }
                    m.RequeueBlock(h);
                    rig.fetcher->RequeueBlock(h);
                    // A TRUE generation-mismatch refusal: the snapshot listed h (so
                    // a token for the old instance exists), a new instance replaced
                    // it, and the requeue left the replacement in place. An entry the
                    // snapshot did not list has no token at all, which is a
                    // different refusal and is not counted here.
                    const bool listed = std::find_if(rs.begin(), rs.end(), [h](const std::pair<int, NodeId>& q) {
                                            return q.first == h;
                                        }) != rs.end();
                    if (mr && listed && rig.tracker().GetTrackedHeights().count(h) == 1) ++cov.gen_mismatch_refusals;
                }
            }
            cov.max_in_flight = std::max<long>(cov.max_in_flight, m.TotalInFlight());
            if (ok && !A18StateMatches<TR, FE>(rig, f, m, kBurstHashes, kPeers, &detail)) ok = false;
            hist += op + "; ";
            if (!ok) {
                BOOST_ERROR("A-18: divergence at step " << step << " op " << op << " seed " << seed << ": " << detail
                            << " history: " << hist.substr(hist.size() > 1500 ? hist.size() - 1500 : 0));
                return;
            }
        }
        BOOST_TEST_MESSAGE("A-18 coverage: requests_ok=" << cov.requests_ok << " refused=" << cov.requests_refused
                           << " cap32=" << cov.cap32_refusals << " twins=" << cov.twins_created
                           << " multi_twin_hash_releases=" << cov.hash_release_multi
                           << " by_height_matched=" << cov.by_height_matched << " conflicts=" << cov.by_height_conflicts
                           << " passes=" << cov.passes << " interfered=" << cov.passes_interfered
                           << " deferrals=" << cov.deferrals << " first_pass_removals=" << cov.first_pass_removals
                           << " gen_mismatch_refusals=" << cov.gen_mismatch_refusals << " sweeps_run=" << cov.sweeps_run
                           << " sweep_removals=" << cov.sweep_removals << " advances=" << cov.clock_advances
                           << " disconnects=" << cov.disconnects << " clears=" << cov.clears
                           << " max_in_flight=" << cov.max_in_flight);
        // Positive proof the run reached the states it is meant to judge.
        BOOST_CHECK_MESSAGE(cov.twins_created > 0 && cov.hash_release_multi > 0 && cov.by_height_conflicts > 0 &&
                            cov.deferrals > 0 && cov.first_pass_removals > 0 && cov.gen_mismatch_refusals > 0 &&
                            cov.sweep_removals > 0 && cov.cap32_refusals > 0,
                            "A-18: the generated sequence did not reach every targeted state (see coverage line)");
    } else {
        BOOST_CHECK_MESSAGE(false, "A-18: clock seam / SweepStaleRequestsIfDue absent (T-only arm)");
    }
}
BOOST_AUTO_TEST_CASE(A18_model_based_sequence_against_reference_model) { RunA18<>(); }

// A-13(f): index soundness after every step of the A-13 scenarios, checked
// through the reference model (the real tracker and the model in lockstep).
template <typename TR = CBlockTracker, typename FE = CBlockFetcher>
void RunA13f() {
    if constexpr (kHasSweepAndSeam<TR, FE>) {
        struct Scenario { const char* name; int hg, hr; int action; };
        // action: 0 none, 1 hash release, 2 requeue Hg, 3 disconnect A, 4 clear(45), 5 by-height release Hg
        const std::vector<Scenario> scenarios = {{"a", 50, 40, 0}, {"b", 50, 40, 1}, {"c", 50, 40, 2},
                                                 {"d", 50, 40, 3}, {"e1", 50, 40, 4}, {"e2", 40, 50, 4},
                                                 {"h", 50, 40, 5}};
        for (const auto& sc : scenarios) {
            UnitRig rig;
            TR& t = TrackerAs<TR>();
            FE& f = static_cast<FE&>(*rig.fetcher);
            t.FreezeClockForTest();
            LaneTRefModel m;
            std::string why;
            auto check = [&](const char* step) {
                BOOST_CHECK_MESSAGE((A18StateMatches<TR, FE>(rig, f, m, 6, 3, &why)),
                                    "A-13(f) " << sc.name << " after " << step << ": " << why);
            };
            const int x = 1;
            BOOST_REQUIRE(m.RequestBlockFromPeer(1, sc.hg, x) && rig.fetcher->RequestBlockFromPeer(1, sc.hg, ModelHash(x)));
            check("insert Hg");
            BOOST_REQUIRE(m.RequestBlockFromPeer(2, sc.hr, x) && rig.fetcher->RequestBlockFromPeer(2, sc.hr, ModelHash(x)));
            check("insert Hr");
            m.Advance(2000000);
            BOOST_REQUIRE(t.AdvanceClockForTest(std::chrono::milliseconds(2)));
            switch (sc.action) {
                case 1:
                    m.MarkBlockReceived(2, x);
                    rig.fetcher->MarkBlockReceived(2, ModelHash(x));
                    break;
                case 2:
                    (void)m.GetStalledBlocks(0);
                    (void)rig.fetcher->GetStalledBlocks(std::chrono::seconds(0));
                    m.RequeueBlock(sc.hg);
                    rig.fetcher->RequeueBlock(sc.hg);
                    break;
                case 3:
                    (void)m.OnPeerDisconnected(1);
                    (void)rig.tracker().OnPeerDisconnected(1);
                    break;
                case 4:
                    (void)m.ClearAboveHeight(45);
                    (void)rig.fetcher->ClearAboveHeight(45);
                    break;
                case 5:
                    (void)m.OnBlockReceived(1, sc.hg, x);
                    (void)rig.fetcher->OnBlockReceived(1, sc.hg, ModelHash(x));
                    break;
                default:
                    break;
            }
            check("action");
        }
    } else {
        BOOST_CHECK_MESSAGE(false, "A-13(f): clock seam absent (T-only arm)");
    }
}
BOOST_AUTO_TEST_CASE(A13f_index_soundness_through_reference_model) { RunA13f<>(); }

// ===========================================================================
// v4.6.0 lane D5: the in-flight timeout through the REAL wire path (A-05, A-09).
// A framed BLOCK goes through CNetMessageProcessor::ProcessMessage into the node-main
// handler shape (ProcessNewBlock + ReleaseCmpctInFlightIfHeld); the timeout check runs
// on the same tracker (frozen clock) the fetcher armed. Nothing calls the tracker
// directly to deliver or to release.
// ===========================================================================
namespace {
struct D5Listener {
    socket_t fd;
    uint16_t port = 0;
#ifdef _WIN32
    bool wsa = false;
#endif
    D5Listener() {
#ifdef _WIN32
        WSADATA wsa_data;
        wsa = (WSAStartup(MAKEWORD(2, 2), &wsa_data) == 0);
#endif
        fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (!CSock::IsValid(fd)) return;
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(fd, 8) != 0) { CSock::Close(fd); return; }
        socklen_t len = sizeof(a);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) { CSock::Close(fd); return; }
        port = ntohs(a.sin_port);
    }
    ~D5Listener() {
        if (CSock::IsValid(fd)) CSock::Close(fd);
#ifdef _WIN32
        if (wsa) WSACleanup();
#endif
    }
    bool ok() const { return CSock::IsValid(fd) && port != 0; }
};
}  // namespace
namespace {
struct D5Wire {
    RelHarness h;
    std::vector<std::unique_ptr<D5Listener>> listeners;
    int peer;
    BlockProcessResult last = BlockProcessResult::VALIDATION_ERROR;
    int handled = 0;
    // A REAL CNode on the harness's CConnman: the timeout counts only peers whose
    // connection is live (fold R1 C-3), so a peer-manager-only id would not be cut.
    int Node() {
        auto l = std::make_unique<D5Listener>();
        BOOST_REQUIRE_MESSAGE(l->ok(), "loopback listener");
        NetProtocol::CAddress addr;
        addr.services = NetProtocol::NODE_NETWORK;
        addr.SetIPv4(0x7F000001);
        addr.port = l->port;
        auto n = h.ctx.connman->ConnectNode(addr);
        BOOST_REQUIRE_MESSAGE(static_cast<bool>(n), "ConnectNode");
        listeners.push_back(std::move(l));
        BOOST_REQUIRE(h.ctx.peer_manager->AddPeerWithId(n->id) != nullptr);
        return n->id;
    }
    bool Live(int id) const { return h.ctx.connman->IsNodeLive(id); }
    // A peer must be ANNOUNCED the hash before the pass judges its slot (an unannounced slot is never judged).
    // Recording the announcement before the request admits the slot already announced.
    void Announce(int id, const uint256& hash) {
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::Txn txn(*h.tracker().DownloadClock(), CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        txn.RecordAnnouncement(id, hash, /*known=*/true, d);
    }
    // Announce, then request: the slot is judged from the request instant.
    bool Req(int id, int height, const uint256& hash) {
        Announce(id, hash);
        return h.fetcher().RequestBlockFromPeer(id, height, hash);
    }
    explicit D5Wire(const char* tag) : h(tag, IdentityMode::HeadersManagerBelowCheckpoint) {
        h.tracker().FreezeClockForTest();
        // These cases expect a CUT; production keeps the gate off (kD5EnforceCut = false).
        h.Coordinator().SetEnforceCutForTest(true);
        peer = Node();
        h.processor->SetBlockHandler([this](int pid, const CBlock& b) {
            last = ProcessNewBlock(h.ctx, h.db, pid, b);
            // The node-main BLOCK handler's call (fold R1 A-2).
            ReleaseCmpctInFlightOrReject(h.ctx, h.db, pid, b.GetHash(), BlockProcessResult::ACCEPTED);
            ++handled;
        });
    }
    CNetMessage Frame(const CBlock& b) { return h.processor->CreateBlockMessage(b); }
    bool Send(const CBlock& b) { return h.processor->ProcessMessage(peer, Frame(b)); }
    std::vector<int> Check(std::chrono::nanoseconds after = std::chrono::nanoseconds(0)) {
        // Fold R5: the pass samples the clock itself; time moves only through the frozen clock.
        if (after.count() > 0) BOOST_REQUIRE(h.tracker().AdvanceClockForTest(after));
        return h.Coordinator().CheckInFlightTimeouts();
    }
    static std::chrono::nanoseconds T0() {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(CIbdCoordinator::InFlightTimeout(0));
    }
    void Adv(std::chrono::nanoseconds d) { BOOST_REQUIRE(h.tracker().AdvanceClockForTest(d)); }
};
}  // namespace

// A-09 honest control: the peer answers its request with the real block; however long
// the clock then runs, it is never cut.
BOOST_AUTO_TEST_CASE(D5_wire_honest_control_delivered_block_is_never_cut) {
    D5Wire w("d5wh");
    CBlock B = MakeChildBlock(w.h.pGenesis, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 11);
    const uint256 X = w.h.SeedHeader(B, 1);
    BOOST_REQUIRE(w.Req(w.peer, 1, X));
    w.Adv(D5Wire::T0() / 2);
    BOOST_REQUIRE_MESSAGE(w.Send(B) && w.handled == 1, "the framed BLOCK reached the handler");
    BOOST_CHECK_MESSAGE(w.last == BlockProcessResult::ACCEPTED, "control: the block is accepted");
    BOOST_CHECK_EQUAL(w.h.tracker().GetTotalInFlight(), 0);
    w.Adv(D5Wire::T0() * 100);
    BOOST_CHECK_MESSAGE(w.Check().empty(), "a peer that delivered is never cut, however late");
}

// P1 delivering-peer end: the three OnBlockDeliveredKeepEntry calls in block_processing are gone, so the
// delivering peer's slot now ends ONLY through the by-hash release. A delivered, accepted block leaves the
// delivering peer with no slot in ANY state (no S1-S4 live entry, no S5-S8 row, no mark, no tombstone), the
// tracker with no entry, no per-peer count, and the key in the by-hash memo. Mutant M-P1-REL (the tracker release in
// CBlockFetcher::MarkBlockReceived/OnBlockReceived removed) leaves the slot live and fails every line below.
BOOST_AUTO_TEST_CASE(D5_delivering_peer_slot_ends_on_delivery) {
    D5Wire w("d5dend");
    CBlock B = MakeChildBlock(w.h.pGenesis, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 11);
    const uint256 X = w.h.SeedHeader(B, 1);
    BOOST_REQUIRE(w.Req(w.peer, 1, X));
    auto& clock = *w.h.tracker().DownloadClock();
    BOOST_REQUIRE_MESSAGE(clock.Owes(w.peer, X) && clock.Count(w.peer, CPeerDownloadClock::Origin::FETCH) == 1,
                          "premise: the request is a live fetch slot of the peer");
    w.Adv(D5Wire::T0() / 2);
    // ProcessNewBlock DIRECTLY, not through the node-main handler: the handler's own ReleaseCmpctInFlightOrReject is a
    // second end route that would mask a missing release inside ProcessNewBlock (the back-to-back ends of audit item 3).
    const BlockProcessResult r = ProcessNewBlock(w.h.ctx, w.h.db, w.peer, B);
    BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ACCEPTED, "the block is accepted (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(clock.PreRead(w.peer, X).state == CPeerDownloadClock::State::S0, "the delivering peer's slot is gone (S0), not a row or a mark");
    BOOST_CHECK_MESSAGE(!clock.Owes(w.peer, X), "the delivering peer owes nothing for X");
    BOOST_CHECK_MESSAGE(clock.Count(w.peer, CPeerDownloadClock::Origin::FETCH) == 0 &&
                        clock.Count(w.peer, CPeerDownloadClock::Origin::MARK) == 0, "no fetch slot and no mark of the peer remains");
    const auto snap = clock.Snapshot();
    BOOST_CHECK_MESSAGE(snap.find(w.peer) == snap.end() || snap.at(w.peer).live == 0, "no live S1-S4 residue in the pass's view");
    BOOST_CHECK_EQUAL(w.h.tracker().GetTotalInFlight(), 0);
    BOOST_CHECK_MESSAGE(w.h.tracker().GetPeerInFlightCount(w.peer) == 0 && w.h.tracker().GetHeightForHash(X) == -1,
                        "no tracker entry or index pointer remains");
    BOOST_CHECK_MESSAGE(w.h.tracker().AlreadyHave(X), "the key went to the by-hash memo");
}

// Audit item 3 (P1 part): ProcessNewBlock used to end the same (peer, hash) twice back to back (a by-hash release,
// then a by-height release of the entry the first had already freed). The 11 pairs now make ONE by-hash end. This pins
// that the second end of the old pair was inert, which is why dropping it changes nothing: after the by-hash end the
// by-height call finds nothing, changes no state, books no stat and raises no clock contract violation.
BOOST_AUTO_TEST_CASE(D5_back_to_back_by_height_end_after_by_hash_end_is_inert) {
    D5Wire w("d5btb");
    CBlock B = MakeChildBlock(w.h.pGenesis, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 11);
    const uint256 X = w.h.SeedHeader(B, 1);
    BOOST_REQUIRE(w.Req(w.peer, 1, X));
    w.h.fetcher().MarkBlockReceived(w.peer, X);
    auto& clock = *w.h.tracker().DownloadClock();
    const auto before = clock.Snapshot();
    BOOST_REQUIRE(clock.PreRead(w.peer, X).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_MESSAGE(!w.h.fetcher().OnBlockReceived(w.peer, 1, X), "the by-height end finds nothing after the by-hash end");
    const auto after = clock.Snapshot();
    BOOST_CHECK_MESSAGE(after.size() == before.size() && w.h.tracker().GetTotalInFlight() == 0 && w.h.tracker().AlreadyHave(X),
                        "no state change: the slot stays ended and the memo stays");
    // (a second end raising a contract violation would fail this test through the fixture)
}

// A-09 positive: the peer answers with a DIFFERENT block (a sibling); the request for X
// stays outstanding, the clock keeps running, and the peer is cut at T + 1 ns (not at T).
// The headers are AHEAD of the tip (syncing). The synced shape is a judged row now (a stale-swept
// request still owes the block), so there is no separate synced arm.
BOOST_AUTO_TEST_CASE(D5_wire_unsatisfied_request_is_cut_at_T) {
    D5Wire w("d5wp");
    CBlock B = MakeChildBlock(w.h.pGenesis, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 11);
    const uint256 X = w.h.SeedHeader(B, 1);
    CBlock S = MakeChildBlock(w.h.pGenesis, {MakeCoinbaseLikeTx(0x61), MakeInputlessTx(0x62)}, 31);
    BOOST_REQUIRE(S.GetHash() != X);
    BOOST_REQUIRE(w.Req(w.peer, 1, X));
    w.Adv(D5Wire::T0() / 2);
    (void)w.Send(S);   // a real framed BLOCK, but not the one requested
    BOOST_REQUIRE_MESSAGE(w.h.tracker().GetHeightForHash(X) == 1, "premise: the request for X is still outstanding");
    CBlock ahead = MakeChildOfHeader(B, X, {MakeCoinbaseLikeTx(0xC1), MakeInputlessTx(0xC2)}, 41);
    BOOST_REQUIRE(w.h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {ahead}));
    BOOST_REQUIRE(w.h.ctx.headers_manager->GetBestHeight() > g_chainstate.GetHeight());
    w.Adv(D5Wire::T0() / 2);
    BOOST_CHECK_MESSAGE(w.Check().empty(), "exactly T after the request: not cut (strict >)");
    BOOST_CHECK_MESSAGE(w.Check(std::chrono::nanoseconds(1)) == std::vector<int>{w.peer}, "syncing, T + 1 ns: cut");
}

// A-05: the BLOCK is routed to the validation queue and the queue's worker is held (it
// needs cs_main, which the test thread holds). Receipt - the tracker release - already
// happened at the hand-off, so 2 x T of stalled validation cuts nobody. The control is
// the same stall with the request NOT delivered: that peer IS cut.
BOOST_AUTO_TEST_CASE(D5_receipt_precedes_validation_stalled_queue_cuts_nobody) {
    D5Wire w("d5a05");
    // 13 headers: B at height 1 plus 12 synthetic descendants -> blocks_behind = 13 > 10.
    CBlock B = MakeChildBlock(w.h.pGenesis, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 11);
    std::vector<CBlock> hdrs{B};
    for (int i = 2; i <= 13; ++i) {
        hdrs.push_back(MakeChildOfHeader(hdrs.back(), hdrs.back().GetHash(),
                                         {MakeCoinbaseLikeTx(uint8_t(0xC0 + i)), MakeInputlessTx(uint8_t(0xD0 + i))}, 100 + i));
    }
    for (const CBlock& b : hdrs) {
        BOOST_REQUIRE_MESSAGE(w.h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {b}), "header accepted");
    }
    const uint256 X = B.GetHash();
    BOOST_REQUIRE_EQUAL(w.h.ctx.headers_manager->GetBestHeight(), 13);
    w.h.ctx.validation_queue = std::make_unique<CBlockValidationQueue>(g_chainstate, w.h.db);
    CBlockValidationQueue* q = w.h.ctx.validation_queue.get();
    g_chainstate.RegisterPendingBlockHashProvider([q]() { return q->GetPendingBlockHashes(); });
    struct ProviderReset { ~ProviderReset() { g_chainstate.RegisterPendingBlockHashProvider(nullptr); } } provider_reset;
    BOOST_REQUIRE(w.h.ctx.validation_queue->Start());
    const int ctl = w.Node();
    CBlock Y = hdrs[1];
    const uint256 Yh = Y.GetHash();
    BOOST_REQUIRE(w.Req(w.peer, 1, X));
    BOOST_REQUIRE(w.Req(ctl, 2, Yh));   // control: never delivered
    {
        // The latch: the queue worker cannot validate while this thread holds cs_main. The handler
        // runs on this thread (QueueBlock and ProcessNewBlock need cs_main too, which a recursive
        // hold here lets through), and it takes the fork stage lock. Production orders the two
        // stage -> cs_main (fork_manager.h, "stage is OUTERMOST"), so this thread takes them in
        // that order as well; taking cs_main first would record the reverse edge in the process-wide
        // lock-order graph and a later test that follows the documented order would trip the
        // ThreadSanitizer lock-order check.
        StageGuard stage(ForkManager::GetInstance().StageMutex());
        CChainState::MainLockGuard hold(g_chainstate);
        w.Adv(D5Wire::T0() / 2);
        BOOST_REQUIRE_MESSAGE(w.Send(B) && w.handled == 1, "the framed BLOCK reached the handler");
        BOOST_REQUIRE_MESSAGE(w.last == BlockProcessResult::ACCEPTED_ASYNC,
                              "premise: routed to the queue (got " << BlockProcessResultToString(w.last) << ")");
        BOOST_CHECK_MESSAGE(w.h.tracker().GetHeightForHash(X) == -1, "receipt: the request is released at the hand-off, before validation");
        BOOST_CHECK_EQUAL(g_chainstate.GetHeight(), 0);   // validation has not run
        w.Adv(D5Wire::T0() * 2);
        const auto cut = w.Check();
        BOOST_CHECK_MESSAGE(std::find(cut.begin(), cut.end(), w.peer) == cut.end(),
                            "the delivering peer is NOT cut while validation is stalled for 2 x T");
        BOOST_CHECK_MESSAGE(cut == std::vector<int>{ctl}, "control: the peer that never delivered IS cut (the arm can fail)");
    }
    w.h.ctx.validation_queue->Stop();
    g_chainstate.RegisterPendingBlockHashProvider(nullptr);
    w.h.ctx.validation_queue.reset();
}


// ===========================================================================
// BUG #262 (f763f0ef): an ORPHAN delivery must not be re-requested while its parent is missing.
// Why it exists: a block that arrived before its parent was cleared from the tracker, the next
// pass saw the height untracked and sent the same request again, the peer did not resend, and
// the sync stalled for good. The old fix kept the orphan's tracker entry live (so the height
// stayed in flight) via OnBlockDeliveredKeepEntry. Under the slot table the delivering peer's
// slot ENDS with the delivery (a receipt is a receipt, whatever the block's later fate), and
// the intent is held by the by-hash memo instead: ProcessNewBlock marks the hash completed, and
// an admission of that hash is refused (ALREADY_HAVE) for COMPLETED_TTL_SECONDS. The assertions
// are re-pointed from "the tracker entry is kept" to "no entry survives, the memo refuses the
// re-ask, and the delivering peer is not cut".
// Rig: headers B(1) C(2) E(3) -> NOT synced. ctl holds the PARENT B (so the orphan path does not
// push a parent request to P); P holds C and delivers it. Both peers are announced their hash.
// ===========================================================================
namespace {
struct D5Orphan {
    D5Wire w;
    CBlock B, C;
    uint256 X, Ch;
    int ctl = -1;
    explicit D5Orphan(const char* tag) : w(tag) {
        B = MakeChildBlock(w.h.pGenesis, {MakeCoinbaseLikeTx(0xB1), MakeInputlessTx(0xB2)}, 11);
        X = w.h.SeedHeader(B, 1);
        C = MakeChildOfHeader(B, X, {MakeCoinbaseLikeTx(0xC1), MakeInputlessTx(0xC2)}, 41);
        Ch = C.GetHash();
        BOOST_REQUIRE(w.h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {C}));
        CBlock E = MakeChildOfHeader(C, Ch, {MakeCoinbaseLikeTx(0xE1), MakeInputlessTx(0xE2)}, 42);
        BOOST_REQUIRE(w.h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {E}));
        BOOST_REQUIRE(w.h.ctx.headers_manager->GetBestHeight() > g_chainstate.GetHeight());
        ctl = w.Node();
        BOOST_REQUIRE(w.Req(ctl, 1, X));        // the parent, held by ctl
        BOOST_REQUIRE(w.Req(w.peer, 2, Ch));    // the child, held by P
    }
    // True while P still owes anything (a live slot of any kind).
    bool PLive() {
        const auto snap = w.h.tracker().DownloadClock()->Snapshot();
        const auto it = snap.find(w.peer);
        return it != snap.end() && it->second.live > 0;
    }
};
bool Contains(const std::vector<int>& v, int x) { return std::find(v.begin(), v.end(), x) != v.end(); }

// The shared assertions: P delivered the orphan C (height 2, parent B missing) and the delivery
// ended P's slot; nothing keeps height 2 in flight, the memo refuses a second ask of C for the
// memo's TTL, P is not cut 2 x T later, and ctl (which never delivered) is.
void CheckOrphanDeliveryIntent(D5Orphan& o) {
    // OLD (c): GetHeightForHash(Ch) == 2; GetTrackedHeights().count(2) == 1; !AddBlock(2, Ch, ctl)
    // NEW: the entry is gone (no leak), the memo is what blocks the re-ask.
    BOOST_CHECK_MESSAGE(o.w.h.tracker().GetHeightForHash(o.Ch) == -1, "BUG #262: the delivery ended P's entry (no leaked entry)");
    BOOST_CHECK_MESSAGE(o.w.h.tracker().GetTrackedHeights().count(2) == 0, "BUG #262: no live entry holds height 2");
    BOOST_CHECK_MESSAGE(Fmt(o.w.h.tracker().GetTrackedHeights()) == Fmt({{1, o.ctl}}),
                        "BUG #262: only ctl's request for the parent is still in flight; " << Fmt(o.w.h.tracker().GetTrackedHeights()));
    BOOST_CHECK_MESSAGE(o.w.h.tracker().GetPeerInFlightCount(o.w.peer) == 0, "BUG #262: P holds no entry");
    BOOST_CHECK_MESSAGE(!o.PLive(), "P owes nothing after its delivery (the slot ended)");
    BOOST_CHECK_MESSAGE(o.w.h.tracker().AlreadyHave(o.Ch), "BUG #262: the orphan's hash is in the by-hash memo");
    BOOST_CHECK_MESSAGE(o.w.h.tracker().AdmitBlock(2, o.Ch, o.ctl) == CPeerDownloadClock::Admission::ALREADY_HAVE,
                        "BUG #262: height 2 cannot be requested again (admission refuses the memoed hash)");
    BOOST_CHECK_MESSAGE(!o.w.h.fetcher().RequestBlockFromPeer(o.ctl, 2, o.Ch),
                        "BUG #262: the fetch path refuses a second ask of the orphan");
    BOOST_CHECK_MESSAGE(o.w.h.tracker().GetHeightForHash(o.Ch) == -1, "BUG #262: the refused ask left no entry behind");
    // The memo is held for exactly COMPLETED_TTL_SECONDS (strict: still held AT the boundary).
    o.w.Adv(std::chrono::seconds(CPeerDownloadClock::COMPLETED_TTL_SECONDS));
    BOOST_CHECK_MESSAGE(o.w.h.tracker().AlreadyHave(o.Ch), "the memo still holds at exactly the TTL");
    o.w.Adv(std::chrono::nanoseconds(1));
    BOOST_CHECK_MESSAGE(!o.w.h.tracker().AlreadyHave(o.Ch), "the memo is released 1 ns past the TTL");
    // The delivering peer is not cut however long the clock then runs; ctl, which never delivered, is.
    o.w.Adv(D5Wire::T0() * 2);
    const auto cut = o.w.Check();
    BOOST_CHECK_MESSAGE(!Contains(cut, o.w.peer), "the delivering peer is NOT cut 2 x T after an orphan delivery");
    BOOST_CHECK_MESSAGE(cut == std::vector<int>{o.ctl}, "control inside the arm: ctl, which never delivered the parent, IS cut");
    BOOST_CHECK_MESSAGE(o.w.h.tracker().GetHeightForHash(o.Ch) == -1, "still no entry for the orphan after the check");
    // After the TTL the ask is admitted again (the guard is bounded, not permanent).
    const int p3 = o.w.Node();
    BOOST_CHECK_MESSAGE(o.w.h.fetcher().RequestBlockFromPeer(p3, 2, o.Ch), "after the memo's TTL height 2 is requestable again");
}
}  // namespace

// BUG #262 re-pointed (was R6_orphan_delivery_is_a_receipt_peer_not_cut_entry_kept).
BOOST_AUTO_TEST_CASE(BUG262_orphan_delivery_ends_slot_and_memo_blocks_reask_for_ttl) {
    D5Orphan o("d5r6a");
    o.w.Adv(D5Wire::T0() / 2);
    BOOST_REQUIRE_MESSAGE(o.w.Send(o.C) && o.w.handled == 1, "the framed BLOCK reached the handler");
    BOOST_REQUIRE_MESSAGE(o.w.last == BlockProcessResult::ORPHAN,
                          "premise: stored as an orphan (got " << BlockProcessResultToString(o.w.last) << ")");
    CheckOrphanDeliveryIntent(o);
}
// BUG #262 re-pointed, pool-refusal branch (was R6_orphan_pool_refusal_is_still_a_receipt_entry_kept):
// the orphan POOL refuses the block (per-peer limit); it is delivered all the same, so the slot ends
// and the memo holds (kills the failure-branch release path).
BOOST_AUTO_TEST_CASE(BUG262_orphan_pool_refusal_ends_slot_and_memo_blocks_reask) {
    D5Orphan o("d5r6d");
    for (uint32_t i = 0; i < 256; ++i) {
        CBlock f = MakeChildOfHeader(o.B, o.X, {MakeCoinbaseLikeTx(uint8_t(i & 0xFF)), MakeInputlessTx(uint8_t((i >> 8) + 1))}, 1000 + i);
        BOOST_REQUIRE_MESSAGE(o.w.h.ctx.orphan_manager->AddOrphanBlock(o.w.peer, f), "filler orphan " << i);
    }
    BOOST_REQUIRE_EQUAL(o.w.h.ctx.orphan_manager->GetOrphanCountForPeer(o.w.peer), 256u);
    o.w.Adv(D5Wire::T0() / 2);
    BOOST_REQUIRE(o.w.Send(o.C));
    BOOST_REQUIRE_MESSAGE(o.w.last == BlockProcessResult::ORPHAN, "premise: ORPHAN result (got " << BlockProcessResultToString(o.w.last) << ")");
    BOOST_REQUIRE_MESSAGE(!o.w.h.ctx.orphan_manager->HaveOrphanBlock(o.Ch), "premise: the pool refused the block");
    CheckOrphanDeliveryIntent(o);
}


// A-13: the check runs on every Tick whatever the sync state (it precedes UpdateState).
// Three shapes - synced (headers == tip), near-tip (3 headers ahead), IBD (13 ahead) - each
// with one overdue request held by a REAL CNode; Tick() must set its fDisconnect in all three.
static void RunD5StateShape(int extra_headers, const char* tag) {
    D5Wire w(tag);
    w.h.ConnectB1();
    CBlock prev = w.h.B1;
    for (int i = 0; i < extra_headers; ++i) {
        CBlock n = MakeChildOfHeader(prev, prev.GetHash(),
                                     {MakeCoinbaseLikeTx(uint8_t(0xE0 + i)), MakeInputlessTx(uint8_t(0xF0 + i))}, 200 + i);
        BOOST_REQUIRE(w.h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {n}));
        prev = n;
    }
    BOOST_REQUIRE_EQUAL(w.h.ctx.headers_manager->GetBestHeight(), 1 + extra_headers);
    D5Listener l;
    BOOST_REQUIRE_MESSAGE(l.ok(), "loopback listener");
    NetProtocol::CAddress addr;
    addr.services = NetProtocol::NODE_NETWORK;
    addr.SetIPv4(0x7F000001);
    addr.port = l.port;
    auto node = w.h.ctx.connman->ConnectNode(addr);
    BOOST_REQUIRE_MESSAGE(static_cast<bool>(node), "ConnectNode");
    const int id = node->id;
    BOOST_REQUIRE(w.h.ctx.peer_manager->AddPeerWithId(id) != nullptr);
    w.Announce(id, Hx(0x77));   // an unannounced slot is never judged
    BOOST_REQUIRE(w.h.tracker().AddBlock(1000, Hx(0x77), id));
    // A live compact-block mark (never swept) sits behind the tracker request. There is no pre-check
    // sweep: in every shape the check judges the tracker request (the front) first, and the cut proves
    // the check ran in that state.
    BOOST_REQUIRE(w.h.ctx.MarkCmpctInFlight(Hx(0x7B), id, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    // One step to T + 1 ns: the first Tick that sees the front overdue.
    w.Adv(D5Wire::T0() + std::chrono::nanoseconds(1));
    w.h.Coordinator().Tick();
    BOOST_CHECK_MESSAGE(node->fDisconnect.load(),
                        tag << " (" << extra_headers << " headers ahead): Tick() did not run the timeout check");
    if (extra_headers == 0) {
        BOOST_CHECK_MESSAGE(w.h.tracker().GetTotalInFlight() == 0,
                            tag << ": synced, the stale sweep (after the check) withdrew the tracker request to a row");
    }
}
BOOST_AUTO_TEST_CASE(D5_state_sweep_synced) { RunD5StateShape(0, "d5s0"); }
BOOST_AUTO_TEST_CASE(D5_state_sweep_near_tip) { RunD5StateShape(3, "d5s3"); }
BOOST_AUTO_TEST_CASE(D5_state_sweep_ibd) { RunD5StateShape(13, "d5s13"); }


// ---------------------------------------------------------------------------
// The strike block (IMPL_R6_PLAN 1.7) on a DownloadBlocks rig: a real harness with headers 25 ahead of the chain (so the
// stall timeout is 60 s and three strikes force a reselection), one live sync peer holding a stalled request.
// ---------------------------------------------------------------------------
namespace {
struct StrikeWire {
    D5Wire w;
    explicit StrikeWire(const char* tag) : w(tag) {
        w.h.ConnectB1();
        CBlock prev = w.h.B1;
        for (int i = 0; i < 25; ++i) {
            CBlock n = MakeChildOfHeader(prev, prev.GetHash(),
                                         {MakeCoinbaseLikeTx(uint8_t(0xE0 + i)), MakeInputlessTx(uint8_t(0xF0 + i))}, 200 + i);
            BOOST_REQUIRE(w.h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {n}));
            prev = n;
        }
        BOOST_REQUIRE_EQUAL(w.h.ctx.headers_manager->GetBestHeight(), 26);
        IbdStrikeTestAccess::SetSyncPeer(w.h.Coordinator(), w.peer);
    }
    void Retry() { IbdStrikeTestAccess::Retry(w.h.Coordinator()); }
    int Strikes() { return IbdStrikeTestAccess::Strikes(w.h.Coordinator()); }
    void AdvS(long long s) { w.Adv(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::seconds(s))); }
    bool Req(int height) { return w.Req(w.peer, height, Hx(0x300 + height)); }
};
}  // namespace

// strike_once_per_period: two stalled batches 30 s apart yield ONE strike per timeout period. (Mutant strike_every_tick
// removes the period gate: the second pass strikes again.)
BOOST_AUTO_TEST_CASE(strike_once_per_period) {
    StrikeWire s("strike1");
    s.w.h.tracker().FreezeClockForTest();
    BOOST_REQUIRE(s.Req(1001));                  // batch 1 at t = 0
    s.AdvS(30);
    BOOST_REQUIRE(s.Req(1002));                  // batch 2 at t = 30
    s.AdvS(31);                                  // t = 61: batch 1 is past the 60 s stall timeout
    s.Retry();
    BOOST_CHECK_EQUAL(s.Strikes(), 1);
    s.AdvS(30);                                  // t = 91: batch 2 is stalled too, but 30 s < one period since the strike
    s.Retry();
    BOOST_CHECK_MESSAGE(s.Strikes() == 1, "a second stalled batch inside the period is not a second strike (got " << s.Strikes() << ")");
    s.AdvS(30);                                  // t = 121: a full period since the strike; the owed rows are older than the period
    s.Retry();
    BOOST_CHECK_MESSAGE(s.Strikes() == 2, "the next period strikes once more (got " << s.Strikes() << ")");
    BOOST_CHECK_EQUAL(IbdStrikeTestAccess::SyncPeer(s.w.h.Coordinator()), s.w.peer);   // two strikes: not yet reselected
}

// strike_on_oldest_owed_row_age: a requeue turns the stalled entry into an owed row; the strike is judged from the row's
// ORIGINAL anchor, so the peer is still struck once the row is older than the period. (Mutant
// control_height_only_rotated_never_cut drops the row term: the peer is rotated on heights alone and never struck.)
BOOST_AUTO_TEST_CASE(strike_on_oldest_owed_row_age) {
    StrikeWire s("strike2");
    s.w.h.tracker().FreezeClockForTest();
    BOOST_REQUIRE(s.Req(1001));                                                 // t = 0
    s.AdvS(59);
    (void)s.w.h.fetcher().GetStalledBlocks(std::chrono::seconds(58));          // requeue it out of the pass: a row anchored at t = 0
    s.w.h.fetcher().RequeueBlock(1001);
    BOOST_REQUIRE_EQUAL(s.w.h.tracker().GetTotalInFlight(), 0);
    s.Retry();                                                                   // nothing stalled; the row is 59 s old: no strike
    BOOST_CHECK_MESSAGE(s.Strikes() == 0, "a row younger than the period does not strike (got " << s.Strikes() << ")");
    s.AdvS(2);                                                                   // t = 61: the row is older than the period
    s.Retry();
    BOOST_CHECK_MESSAGE(s.Strikes() == 1, "the owed row older than the period strikes the sync peer (got " << s.Strikes() << ")");
}

// requeue_generation_mismatch_still_strikes: between the stall snapshot and the requeue the entry is replaced by a newer
// request instance (another peer's). The requeue is refused (generation mismatch), the newer entry survives, and the
// stall is still the evidence that strikes the sync peer. (Mutant requeue_ignores_generation removes the newer entry.)
BOOST_AUTO_TEST_CASE(requeue_generation_mismatch_still_strikes) {
    StrikeWire s("strike3");
    s.w.h.tracker().FreezeClockForTest();
    const int other = s.w.Node();
    BOOST_REQUIRE(s.Req(1001));
    const uint256 X = Hx(0x300 + 1001);
    s.AdvS(61);
    s.w.h.fetcher().SetStallHookForTest([&] {
        s.w.h.tracker().WithdrawHeight(1001);
        BOOST_REQUIRE(s.w.h.tracker().AdmitBlock(1001, X, other) == CPeerDownloadClock::Admission::ADMITTED);
    });
    s.Retry();
    s.w.h.fetcher().SetStallHookForTest(nullptr);
    BOOST_CHECK_MESSAGE(s.Strikes() == 1, "the generation mismatch refuses the requeue but the stall still strikes (got " << s.Strikes() << ")");
    auto tracked = s.w.h.tracker().GetTrackedHeights();
    BOOST_CHECK_MESSAGE(tracked.count(1001) && tracked[1001] == other, "the newer request instance survives the refused requeue");
}

// txn_never_held_across_send: the fetcher's getdata is pushed after every transaction scope is closed and with no
// tracker / clock / fetcher lock held. The send observer (a test-mode seam in front of the push) records, at the send, the
// thread's open Txn count and whether the three locks can be taken by another thread. Mutant txn_held_across_send
// (a Txn left open around the push) is killed by this case.
BOOST_AUTO_TEST_CASE(txn_never_held_across_send) {
    D5Wire w("nhas");
    w.h.ConnectB1();
    CBlock prev = w.h.B1;
    for (int i = 0; i < 3; ++i) {
        CBlock n = MakeChildOfHeader(prev, prev.GetHash(),
                                     {MakeCoinbaseLikeTx(uint8_t(0xE0 + i)), MakeInputlessTx(uint8_t(0xF0 + i))}, 200 + i);
        BOOST_REQUIRE(w.h.ctx.headers_manager->ProcessHeaders(/*peer=*/0, {n}));
        prev = n;
    }
    // The sync peer the coordinator will send to: a handshaken node registered with the peer manager, covering the headers.
    NetProtocol::CAddress saddr;
    saddr.SetIPv4(0x0A010277u);
    saddr.port = 19444;
    CNode snode(/*id=*/7001, saddr, /*inbound=*/true);
    snode.state.store(CNode::STATE_HANDSHAKE_COMPLETE);
    BOOST_REQUIRE(w.h.ctx.peer_manager->RegisterNode(7001, &snode, saddr, /*inbound=*/true));
    w.h.ctx.peer_manager->GetPeer(7001)->best_known_height = 100;
    IbdStrikeTestAccess::SetSyncPeer(w.h.Coordinator(), 7001);
    int sends = 0, open_txns_at_send = 0;
    bool locks_free = true, written_at_send = false;
    std::vector<std::thread> probes;
    w.h.Coordinator().SetSendObserverForTest([&] {
        ++sends;
        const int open_here = CPeerDownloadClock::OpenTxnsOnThreadForTest();
        open_txns_at_send += open_here;
        // Bounded: a transaction left open on this thread holds the clock lock, so the lock probes below (and any later
        // transaction this thread opens) would wait on it for ever. With a transaction open the violation is recorded and
        // the send is abandoned by an exception, which closes the scope; the case then fails on the checks below.
        if (open_here != 0) { locks_free = false; throw std::runtime_error("txn_never_held_across_send: transaction open at the send"); }
        if (w.h.tracker().GetTotalInFlight() >= 1) written_at_send = true;
        auto done = std::make_shared<std::atomic<bool>>(false);
        probes.emplace_back([&w, done] {
            (void)w.h.tracker().GetTotalInFlight();                     // tracker m_mutex
            (void)w.h.tracker().Now();                                   // clock mutex
            (void)w.h.fetcher().GetPeerBlocksInFlight(w.peer);          // fetcher + tracker
            done->store(true);
        });
        for (int i = 0; i < 400 && !done->load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        if (!done->load()) locks_free = false;
    });
    std::string tick_out;
    {
        VerboseOn v;
        StreamCapture cap(std::cout);
        try { w.h.Coordinator().Tick(); } catch (const std::runtime_error&) {}
        tick_out = cap.str();
    }
    for (auto& t : probes) t.join();
    w.h.Coordinator().SetSendObserverForTest(nullptr);
    w.h.ctx.peer_manager->RemoveNode(7001);
    BOOST_REQUIRE_MESSAGE(sends >= 1, "premise: the Tick reached the getdata send; Tick output: " << tick_out.substr(0, 3000));
    BOOST_CHECK_EQUAL(open_txns_at_send, 0);
    BOOST_CHECK_MESSAGE(locks_free, "a tracker / clock / fetcher lock was held at the send");
    BOOST_CHECK_MESSAGE(written_at_send, "the requests were written before the send");
}

BOOST_AUTO_TEST_SUITE_END()
