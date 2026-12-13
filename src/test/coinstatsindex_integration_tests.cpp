// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Coinstatsindex integration tests -- PR-BA-2.
 *
 *   - getindexinfo registers coinstatsindex alongside txindex (schema-lock).
 *   - Reindex outer-loop catches a tip advance during the inner walk
 *     (R1 / E.2 mirror -- exercises the BaseIndex pattern that closes
 *     FA-HI-1).
 *   - Reorg-during-rebuild: mid-walk reorg via a contested-height fixture
 *     (E.6 mirror) -- walk bails, m_synced stays false, m_last_height is
 *     not advanced past the contested height.
 */

#include <boost/test/unit_test.hpp>

#include <index/coinstatsindex.h>
#include <index/index_teardown.h>
#include <index/tx_index.h>
#include <kernel/coinstats.h>
#include <rpc/server.h>
#include <3rdparty/json.hpp>
#include <leveldb/db.h>
#include <leveldb/options.h>

#include <consensus/chain.h>
#include <consensus/validation.h>
#include <dfmp/dfmp.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/utxo_set.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

extern CChainState g_chainstate;

namespace coin_stats_index_test_hooks {
extern std::atomic<uint64_t> g_walk_iteration_count;
extern std::atomic<int>      g_pause_before_write_at_height;
extern std::atomic<uint64_t> g_pause_reached_write;
void ResetChainCallbackLatch();
}
namespace tx_index_test_hooks {
extern std::atomic<int>      g_pause_before_write_at_height;
extern std::atomic<uint64_t> g_pause_reached_write;
void ResetChainCallbackLatch();
}

BOOST_AUTO_TEST_SUITE(coinstatsindex_integration_tests)

namespace {

std::string MakeTempDir(const std::string& tag) {
    auto base = std::filesystem::temp_directory_path();
    auto path = base / ("cs_int_" + tag + "_" +
        std::to_string(static_cast<long long>(
            std::chrono::steady_clock::now().time_since_epoch().count())));
    std::filesystem::create_directories(path);
    return path.string();
}

void CleanupTempDir(const std::string& path) {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
}

class TempDbScope {
public:
    explicit TempDbScope(const std::string& tag) : m_path(MakeTempDir(tag)) {}
    ~TempDbScope() { CleanupTempDir(m_path); }
    const std::string& path() const { return m_path; }
    TempDbScope(const TempDbScope&) = delete;
    TempDbScope& operator=(const TempDbScope&) = delete;
private:
    std::string m_path;
};

void WriteCompactSize(std::vector<uint8_t>& data, uint64_t size) {
    if (size < 253) {
        data.push_back(static_cast<uint8_t>(size));
    } else if (size <= 0xFFFF) {
        data.push_back(253);
        data.push_back(static_cast<uint8_t>(size & 0xFF));
        data.push_back(static_cast<uint8_t>((size >> 8) & 0xFF));
    } else if (size <= 0xFFFFFFFF) {
        data.push_back(254);
        for (int i = 0; i < 4; ++i) {
            data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
        }
    } else {
        data.push_back(255);
        for (int i = 0; i < 8; ++i) {
            data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
        }
    }
}

uint256 HashForHeight(int height) {
    uint256 h;
    std::memset(h.data, 0, 32);
    uint32_t height_u = static_cast<uint32_t>(height);
    std::memcpy(h.data, &height_u, 4);
    h.data[31] = 0xCC;
    return h;
}

uint256 MakeHash(uint8_t seed) {
    uint256 h;
    std::memset(h.data, seed, 32);
    return h;
}

CTransactionRef MakeCoinbase(uint32_t height_marker, uint64_t reward, uint8_t spk_seed) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    std::vector<uint8_t> sig;
    sig.push_back(0x04);
    sig.push_back(static_cast<uint8_t>(height_marker & 0xFF));
    sig.push_back(static_cast<uint8_t>((height_marker >> 8) & 0xFF));
    sig.push_back(static_cast<uint8_t>((height_marker >> 16) & 0xFF));
    sig.push_back(static_cast<uint8_t>((height_marker >> 24) & 0xFF));
    tx.vin.push_back(CTxIn(COutPoint(), sig));
    std::vector<uint8_t> spk(25, spk_seed);
    spk[0] = 0x76; spk[1] = 0xa9; spk[2] = 0x14;
    spk[23] = 0x88; spk[24] = 0xac;
    tx.vout.push_back(CTxOut(reward, spk));
    return MakeTransactionRef(tx);
}

CBlock MakeBlock(const std::vector<CTransactionRef>& txs) {
    CBlock block;
    block.nVersion = 1;
    block.nTime = 1700000000;
    block.nBits = 0x1d00ffff;
    block.nNonce = 0;

    std::vector<uint8_t> vtx_data;
    WriteCompactSize(vtx_data, txs.size());
    for (const auto& tx : txs) {
        auto data = tx->Serialize();
        vtx_data.insert(vtx_data.end(), data.begin(), data.end());
    }
    block.vtx = std::move(vtx_data);

    CBlockValidator validator;
    block.hashMerkleRoot = validator.BuildMerkleRoot(txs);
    return block;
}

struct ChainFixture {
    std::vector<CTransactionRef> per_height_coinbase;
    std::vector<uint256>         per_height_hash;
    std::vector<CBlock>          per_height_block;

    void Build(int n_blocks, CBlockchainDB& chain_db, CUTXOSet& utxo_set) {
        per_height_coinbase.clear();
        per_height_hash.clear();
        per_height_block.clear();
        per_height_coinbase.reserve(n_blocks);
        per_height_hash.reserve(n_blocks);
        per_height_block.reserve(n_blocks);

        g_chainstate.Cleanup();

        CBlockIndex* prev_idx = nullptr;
        for (int h = 0; h < n_blocks; ++h) {
            uint256 block_hash = HashForHeight(h);
            per_height_hash.push_back(block_hash);

            auto cb = MakeCoinbase(static_cast<uint32_t>(h),
                                   5000ULL + h,
                                   static_cast<uint8_t>(0xC0 + (h & 0x3F)));
            per_height_coinbase.push_back(cb);

            CBlock block = MakeBlock({cb});
            block.hashPrevBlock = (h == 0) ? uint256() : per_height_hash[h - 1];

            BOOST_REQUIRE(chain_db.WriteBlock(block_hash, block));
            BOOST_REQUIRE(utxo_set.ApplyBlock(block, h, block_hash));
            per_height_block.push_back(block);

            auto pidx = std::make_unique<CBlockIndex>();
            pidx->nHeight = h;
            pidx->phashBlock = block_hash;
            pidx->pprev = prev_idx;
            pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                            CBlockIndex::BLOCK_HAVE_DATA;
            CBlockIndex* raw = pidx.get();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(block_hash, std::move(pidx)));
            if (prev_idx != nullptr) {
                prev_idx->pnext = raw;
            }
            prev_idx = raw;
        }

        if (prev_idx != nullptr) {
            g_chainstate.SetTipForTest(prev_idx);
        }
        BOOST_REQUIRE(utxo_set.Flush());
    }
};

bool WaitForSync(CCoinStatsIndex& idx, std::chrono::milliseconds timeout) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (idx.IsSynced()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return idx.IsSynced();
}

} // namespace

// ===========================================================================
// getindexinfo schema-lock with coinstatsindex registered.
//
// Three response shapes covered:
//   (a) no indexes registered                              -> "{}"
//   (b) coinstatsindex enabled, mid-sync                   -> {"coinstatsindex":{...}}
//   (c) coinstatsindex enabled + synced                    -> with best_block_height=N
//   (d) BOTH txindex and coinstatsindex synced             -> both keys
// ===========================================================================
BOOST_AUTO_TEST_CASE(getindexinfo_schema_lock_in_coinstats) {
    // Pre-state: ensure no globals leak from prior tests in this process.
    g_tx_index.reset();
    g_coin_stats_index.reset();

    // (a) No index registered.
    BOOST_CHECK_EQUAL(CRPCServer::RPC_GetIndexInfo(""), std::string("{}"));

    TempDbScope scope_cs("gisidx");
    TempDbScope scope_chain("gischain");
    TempDbScope scope_utxo("gisutxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
    BOOST_REQUIRE(g_coin_stats_index->Init(scope_cs.path(), &chain_db, &utxo_set));

    // (b) Cold-start. Schema includes the M2 `corrupted` field.
    BOOST_CHECK(!g_coin_stats_index->IsSynced());
    BOOST_CHECK_EQUAL(g_coin_stats_index->LastIndexedHeight(), -1);
    BOOST_CHECK(!g_coin_stats_index->IsCorrupted());
    BOOST_CHECK_EQUAL(
        CRPCServer::RPC_GetIndexInfo(""),
        std::string("{\"coinstatsindex\":{\"synced\":false,\"best_block_height\":-1,\"corrupted\":false,\"wiped_this_start\":false,\"wipe_reason\":\"\",\"last_wipe_reason\":\"\",\"last_wipe_time\":0,\"sync_stopped_reason\":\"\",\"sync_stopped_time\":0}}"));

    // (c) Synced.
    g_coin_stats_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_coin_stats_index, std::chrono::seconds(5)));
    BOOST_CHECK_EQUAL(
        CRPCServer::RPC_GetIndexInfo(""),
        std::string("{\"coinstatsindex\":{\"synced\":true,\"best_block_height\":2,\"corrupted\":false,\"wiped_this_start\":false,\"wipe_reason\":\"\",\"last_wipe_reason\":\"\",\"last_wipe_time\":0,\"sync_stopped_reason\":\"\",\"sync_stopped_time\":0}}"));

    // (d) Add txindex too. Must be listed BEFORE coinstatsindex per the
    // handler's ordering (txindex first, coinstatsindex second).
    TempDbScope scope_tx("txfortest");
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(scope_tx.path(), &chain_db));
    g_tx_index->StartBackgroundSync();
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline) {
            if (g_tx_index->IsSynced()) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    BOOST_REQUIRE(g_tx_index->IsSynced());

    BOOST_CHECK_EQUAL(
        CRPCServer::RPC_GetIndexInfo(""),
        std::string("{\"txindex\":{\"synced\":true,\"best_block_height\":2,\"corrupted\":false,\"wiped_this_start\":false,\"wipe_reason\":\"\",\"last_wipe_reason\":\"\",\"last_wipe_time\":0,\"sync_stopped_reason\":\"\",\"sync_stopped_time\":0},"
                    "\"coinstatsindex\":{\"synced\":true,\"best_block_height\":2,\"corrupted\":false,\"wiped_this_start\":false,\"wipe_reason\":\"\",\"last_wipe_reason\":\"\",\"last_wipe_time\":0,\"sync_stopped_reason\":\"\",\"sync_stopped_time\":0}}"));

    // Teardown.
    g_tx_index->Stop();
    g_tx_index.reset();
    g_coin_stats_index->Stop();
    g_coin_stats_index.reset();

    BOOST_CHECK_EQUAL(CRPCServer::RPC_GetIndexInfo(""), std::string("{}"));

    g_chainstate.Cleanup();
}

// Fold r4 (MEDIUM-3 r4): coinstatsindex half of the escape round-trip -- see
// tx_index_tests/startup_wipe_reason_round_trips_through_getindexinfo. The
// marker path embeds MarkCorrupted's stored text in the wipe reason; the
// getindexinfo JSON must parse and return it byte for byte.
BOOST_AUTO_TEST_CASE(startup_wipe_reason_round_trips_through_getindexinfo_coinstats) {
    g_tx_index.reset();
    g_coin_stats_index.reset();

    TempDbScope scope_cs("r4escidx");
    TempDbScope scope_chain("r4escchain");
    TempDbScope scope_utxo("r4escutxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_cs.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
    }
    // Plant the persisted corruption marker (the key MarkCorrupted writes:
    // NUL + "corrupt", 8 bytes) with a given value, on the CLOSED index db.
    auto plant = [&](const std::string& value) {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_cs.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);
        const std::string key("\0corrupt", 8);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(), key, value).ok());
    };
    auto printable_ascii = [](const std::string& s) {
        for (char ch : s) {
            const unsigned char c = static_cast<unsigned char>(ch);
            if (c < 0x20 || c >= 0x7F) return false;
        }
        return true;
    };
    auto round_trip = [&](const std::string& reason) {
        const std::string json = CRPCServer::RPC_GetIndexInfo("");
        nlohmann::json parsed;
        BOOST_REQUIRE_NO_THROW(parsed = nlohmann::json::parse(json));
        BOOST_REQUIRE_MESSAGE(parsed.contains("coinstatsindex"), "json was: " << json);
        BOOST_CHECK_EQUAL(parsed["coinstatsindex"]["wiped_this_start"].get<bool>(), true);
        BOOST_CHECK_EQUAL(parsed["coinstatsindex"]["wipe_reason"].get<std::string>(), reason);
        BOOST_CHECK_EQUAL(parsed["coinstatsindex"]["corrupted"].get<bool>(), false);   // the wipe consumed the marker
    };

    // (1) `"`, `\`, a TAB and a byte >= 0x80: the accessor maps the two
    // non-printables to '?' (r5 LOW-2) and the JSON round-trips the rest.
    std::string hostile = "why \"quoted\" and back\\slash\ttab";
    hostile.push_back(static_cast<char>(0x80));
    hostile += "end";
    plant(hostile);
    g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
    BOOST_REQUIRE(g_coin_stats_index->Init(scope_cs.path(), &chain_db, &utxo_set));
    BOOST_REQUIRE_EQUAL(g_coin_stats_index->LastIndexedHeight(), -1);        // REACHED: the marker wiped
    BOOST_REQUIRE(g_coin_stats_index->WipedThisStart());
    {
        const std::string reason = g_coin_stats_index->StartupWipeReason();
        BOOST_REQUIRE_MESSAGE(reason.find("index was marked corrupt in a previous run (why \"quoted\" and back\\slash?tab?end") != std::string::npos,
                              "reason was: " << reason);
        BOOST_CHECK_MESSAGE(printable_ascii(reason), "reason carries a non-printable byte: " << reason);
        round_trip(reason);
    }
    g_coin_stats_index->Stop();
    g_coin_stats_index.reset();

    // (2) a 1 KB marker value: capped at 256 bytes + the truncation tag.
    plant(std::string(1024, 'A'));
    g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
    BOOST_REQUIRE(g_coin_stats_index->Init(scope_cs.path(), &chain_db, &utxo_set));
    BOOST_REQUIRE_EQUAL(g_coin_stats_index->LastIndexedHeight(), -1);
    BOOST_REQUIRE(g_coin_stats_index->WipedThisStart());
    {
        const std::string reason = g_coin_stats_index->StartupWipeReason();
        BOOST_CHECK_LE(reason.size(), 256u + std::strlen("...[truncated]"));
        BOOST_CHECK_MESSAGE(reason.size() >= std::strlen("...[truncated]") &&
                            reason.compare(reason.size() - std::strlen("...[truncated]"),
                                           std::strlen("...[truncated]"), "...[truncated]") == 0,
                            "reason was not truncated: " << reason);
        BOOST_CHECK(printable_ascii(reason));
        round_trip(reason);
    }
    g_coin_stats_index->Stop();
    g_coin_stats_index.reset();
    g_chainstate.Cleanup();
}


// ===========================================================================
// A tip advance during the walk is caught. Mirrors tx_index_tests E.2; the
// load-bearing assertion is that the per-height records for ALL N+M heights
// are written. Since the BaseIndex port there is no outer loop: the sync
// thread follows pnext under cs_main and re-checks "at tip" with cs_main
// held before storing m_synced (see tx_index_tests for the full note).
// ===========================================================================
BOOST_AUTO_TEST_CASE(reindex_outer_loop_catches_tip_advance) {
    TempDbScope scope_idx("e2idx");
    TempDbScope scope_chain("e2chain");
    TempDbScope scope_utxo("e2utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN_initial = 1500;
    constexpr int kM_extra   = 25;
    ChainFixture fix;
    fix.Build(kN_initial, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));

    // FLAKE FIX 2026-09-18, second cut (test-side; NOT a production defect).
    // MEASURED on Windows, n=20 per cell: waiting only for the walk counter to
    // advance is a LOST timing bet -- tx 7/20 and cs 2/20 failed with
    // `[kN-1 != kN+kM-1]`, and wrapping the append in one continuous cs_main
    // hold (which does mirror ActivateBestChain, and is kept below) did NOT
    // change that: 3/20 and 6/20. The window is not the half-linked chain; it
    // is that on a fast build the walker finishes all 1500 original heights and
    // legitimately latches m_synced -- it really IS at the tip, the extension
    // does not exist yet -- BEFORE the append lands. Nothing restarts it: these
    // hand-poked blocks fire no BlockConnected callback in this fixture, so
    // WaitForSync returns immediately on the stale latch.
    //
    // So park the walker on the gated seam instead of betting on the clock
    // (same technique as pick_write_window_reorg_is_rewound): it stops before
    // writing kParkAt, holding NO locks, and cannot reach the tip while parked.
    // This STRENGTHENS the coverage this arm exists for -- the extension is now
    // GUARANTEED to land mid-walk, not probably -- and the non-vacuity control
    // (mutant `staletip`: cache the tip once instead of re-reading it under
    // cs_main each step) still fails this arm 5/5.
    constexpr int kParkAt = 50;
    struct ParkGuard {
        ~ParkGuard() { coin_stats_index_test_hooks::g_pause_before_write_at_height.store(-1); }
    } park_guard;
    coin_stats_index_test_hooks::g_pause_before_write_at_height.store(kParkAt);
    const uint64_t pre_park = coin_stats_index_test_hooks::g_pause_reached_write.load();
    const uint64_t pre_walk_count =
        coin_stats_index_test_hooks::g_walk_iteration_count.load();
    idx.StartBackgroundSync();

    // Wait until the walker is PARKED mid-walk (it stops before writing
    // kParkAt), then extend the chain. REACHED, not assumed.
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (coin_stats_index_test_hooks::g_pause_reached_write.load() == pre_park &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(coin_stats_index_test_hooks::g_pause_reached_write.load() == pre_park + 1,
                          "UNMEASURED: the walker never parked at height " << kParkAt);
    BOOST_REQUIRE(coin_stats_index_test_hooks::g_walk_iteration_count.load() > pre_walk_count);

    // Extend chainstate by kM_extra blocks. Manually append (not Build,
    // which wipes prior state).
    {
        // FLAKE FIX 2026-09-18 (test-side; NOT a production defect). ONE
        // continuously-held cs_main across the whole append AND the SetTip
        // below, mirroring CChainState::ActivateBestChain (chain.cpp:2441),
        // which takes cs_main once at :2452 and holds it across every
        // ConnectTip `pnext` write AND the tip move -- so no reader can ever
        // observe a half-linked chain in production. Appending through M
        // separate acquire/release cycles with the tip move deferred to an
        // (M+1)-th call DOES expose that state, and since the BaseIndex port
        // NextSyncStep reads it as "pbest == tip" -> AtTip -> m_synced, so the
        // walker exits with the extension unindexed (MEASURED 7/20 on the
        // merged tip, 0/20 pre-port; always `[kN-1 != kN+kM-1]`). cs_main is a
        // recursive_mutex, so AddBlockIndex's and SetTip's internal locks nest
        // safely inside this hold; the utxo/leveldb writes take their own
        // mutexes in the same order the BlockConnected callback does
        // (cs_main -> cs_utxo), so no inversion is introduced.
        //
        // This does NOT weaken the test: the walker is still unpaused and
        // mid-walk when the extension lands (the g_walk_iteration_count wait
        // above is unchanged) -- it just cannot see a state no production
        // caller can create. Waiting for LastIndexedHeight()==kN_initial-1
        // instead would let the walker declare sync on the ORIGINAL chain and
        // would delete this test's entire reason to exist.
        CChainState::MainLockGuard cs_append(g_chainstate);
        CBlockIndex* prev_idx =
            g_chainstate.GetBlockIndex(fix.per_height_hash[kN_initial - 1]);
        BOOST_REQUIRE(prev_idx != nullptr);

        for (int h = kN_initial; h < kN_initial + kM_extra; ++h) {
            uint256 block_hash = HashForHeight(h);
            fix.per_height_hash.push_back(block_hash);
            auto cb = MakeCoinbase(static_cast<uint32_t>(h),
                                   5000ULL + h,
                                   static_cast<uint8_t>(0xC0 + (h & 0x3F)));
            fix.per_height_coinbase.push_back(cb);
            CBlock block = MakeBlock({cb});
            block.hashPrevBlock = fix.per_height_hash[h - 1];
            BOOST_REQUIRE(chain_db.WriteBlock(block_hash, block));
            BOOST_REQUIRE(utxo_set.ApplyBlock(block, h, block_hash));
            fix.per_height_block.push_back(block);

            auto pidx = std::make_unique<CBlockIndex>();
            pidx->nHeight = h;
            pidx->phashBlock = block_hash;
            pidx->pprev = prev_idx;
            pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                            CBlockIndex::BLOCK_HAVE_DATA;
            CBlockIndex* raw = pidx.get();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(block_hash, std::move(pidx)));
            prev_idx->pnext = raw;
            prev_idx = raw;
        }
        // SetTip, not SetTipForTest: the CCoinStatsIndex sync thread started by
        // StartBackgroundSync() above is mid-walk and re-reads the tip via
        // GetTip() under cs_main after each pass (SyncLoop, coinstatsindex.cpp),
        // so this write must take cs_main too; SetTipForTest assigns pindexTip
        // unlocked. Same pattern as PR #215 (tx_index_tests, this test's
        // structural twin) and PR #219 (rpc_small_cluster_tests).
        //
        // MEASURED (CI-faithful TSan build, TSAN_OPTIONS=suppress_equal_addresses=0
        // so dedup cannot hide a sibling): the unlocked write in the order this
        // test had before -- write, then utxo_set.Flush() -- gave 0 reports in
        // 3/3 runs. That is NOT the absence of a race: Flush() releases cs_utxo
        // after the write, and the walk thread acquires cs_utxo in
        // ReadUndoBlock (ComputeBlockStats) before its next GetTip(), so TSan
        // sees a happens-before edge that is an accident of the test's next
        // statement. Probe (not committed): the same unlocked write with
        // Flush() ordered BEFORE it -> 1 report in 3/3 runs, this line
        // (SetTipForTest, chain.h) vs GetTip() in SyncLoop (coinstatsindex.cpp).
        // SetTip turns that incidental ordering into a lock; with SetTip the
        // probe ordering reports 0/3.
        //
        // The `prev_idx->pnext = raw` writes above stay unlocked (cs_main is
        // private to tests); since the BaseIndex port the sync thread reads
        // pnext ONLY under cs_main, so this SetTip is also what orders those
        // writes before the reads. The production pairing is measured by the
        // standalone harness src/test/tx_index_pnext_race_tsan.cpp.
        //
        // SetTip's invariants hold: every index above went through
        // AddBlockIndex, nHeight >= kN_initial, and nothing in this file reads
        // GetHeight() (which SetTip now keeps current) before Cleanup().
        g_chainstate.SetTip(prev_idx);
        BOOST_REQUIRE(utxo_set.Flush());
    }
    // Release the park: the walker resumes at kParkAt with the extension
    // already linked AND authoritative, and must follow pnext to the new tip.
    coin_stats_index_test_hooks::g_pause_before_write_at_height.store(-1);

    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(20)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN_initial + kM_extra - 1);

    // Per-height records for all N+M heights are present.
    for (int h = 0; h < kN_initial + kM_extra; ++h) {
        CoinStats s;
        BOOST_REQUIRE_MESSAGE(idx.LookupStats(h, s),
                              "missing per-height record at h=" << h);
    }

    idx.Stop();
    g_chainstate.Cleanup();
}

// ===========================================================================
// R6 / FA-MD-5: the walk never guesses. A competing block at height 1 and
// the main block unlinked (pnext cleared) contradict the tip's ancestry;
// the sync thread reaches block 1 from genesis, finds it neither the tip
// nor linked onward, and BAILS: m_last_height is NOT advanced past the
// contested height; m_synced stays false. Mirrors tx_index_tests E.6.
// ===========================================================================
// Name kept (mirrors tx_index_tests): the mechanism is now SyncStep::Kind::Bail.
BOOST_AUTO_TEST_CASE(reindex_skips_height_with_no_main_chain) {
    TempDbScope scope_idx("e6idx");
    TempDbScope scope_chain("e6chain");
    TempDbScope scope_utxo("e6utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 3;       // heights 0, 1, 2
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    constexpr int kContested = 1;
    CBlockIndex* prev_idx = g_chainstate.GetBlockIndex(fix.per_height_hash[0]);
    CBlockIndex* main_at_contested =
        g_chainstate.GetBlockIndex(fix.per_height_hash[kContested]);
    BOOST_REQUIRE(prev_idx != nullptr);
    BOOST_REQUIRE(main_at_contested != nullptr);

    // Inject a competing block at the contested height (not on main chain).
    auto cb_competitor = MakeCoinbase(static_cast<uint32_t>(kContested),
                                      99999ULL, 0xEE);
    CBlock blk_competitor = MakeBlock({cb_competitor});
    blk_competitor.hashPrevBlock = fix.per_height_hash[0];

    uint256 hash_competitor = MakeHash(0x71);
    BOOST_REQUIRE(chain_db.WriteBlock(hash_competitor, blk_competitor));

    auto pidx_competitor = std::make_unique<CBlockIndex>();
    pidx_competitor->nHeight = kContested;
    pidx_competitor->phashBlock = hash_competitor;
    pidx_competitor->pprev = prev_idx;
    pidx_competitor->pnext = nullptr;
    pidx_competitor->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                               CBlockIndex::BLOCK_HAVE_DATA;
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash_competitor,
                                             std::move(pidx_competitor)));

    // Clear pnext on the original height-1 block so neither candidate
    // reports IsOnMainChain.
    main_at_contested->pnext = nullptr;

    g_chainstate.SetTipForTest(
        g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 1]));

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();

    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    idx.Stop();

    // m_last_height was NOT advanced past the contested height.
    BOOST_CHECK_LT(idx.LastIndexedHeight(), kContested);

    // The walk bailed; m_synced stays false.
    BOOST_CHECK(!idx.IsSynced());

    g_chainstate.Cleanup();
}

// Review 16b8b807 (L1): the node mains returned early (coinstats Init failure,
// the reindex-acknowledgement refusal, a wallet refusal, a failed RPC/P2P
// start, ...) with an index sync thread still RUNNING while main's locals --
// the chain database and UTXO set that thread reads -- were destroyed.
// NodeIndexTeardownGuard is the one scope-exit teardown both mains now
// declare after those locals (its position is pinned by
// scripts/check_index_teardown_guard.sh). This arm drives the guard on both
// exit kinds with BOTH sync threads parked mid-walk (so "released" means a
// running thread was stopped and joined), inside a scope whose own locals the
// threads read.
//   REACHED   each sync thread parked at its write seam before the exit.
//   mutant "guardtxonly" (the guard releases g_tx_index only) -> the
//   coinstats index outlives the scope on both exits.
BOOST_AUTO_TEST_CASE(index_teardown_guard_releases_both_indexes_on_every_exit) {
    g_tx_index.reset();
    g_coin_stats_index.reset();
    TempDbScope scope_chain("l1chain");
    TempDbScope scope_utxo("l1utxo");
    TempDbScope scope_tx("l1tx");
    TempDbScope scope_cs("l1cs");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 40;
    constexpr int kParkAt = 20;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    // Declared AFTER chain_db / utxo_set, so it runs first: a failed arm must
    // never leave a parked thread to resume against destroyed locals.
    struct Cleanup {
        ~Cleanup() {
            g_tx_index.reset();
            g_coin_stats_index.reset();
            tx_index_test_hooks::g_pause_before_write_at_height.store(-1);
            coin_stats_index_test_hooks::g_pause_before_write_at_height.store(-1);
        }
    } cleanup;
    tx_index_test_hooks::g_pause_before_write_at_height.store(kParkAt);
    coin_stats_index_test_hooks::g_pause_before_write_at_height.store(kParkAt);

    auto wait_above = [](const std::atomic<uint64_t>& c, uint64_t base) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (c.load() <= base && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return c.load() > base;
    };
    bool parked_tx = false;
    bool parked_cs = false;
    // The shape of main: the guard is declared, the indexes are created and
    // started, then the scope is left early.
    auto run_and_exit_early = [&](bool via_throw) -> int {
        NodeIndexTeardownGuard guard;
        const uint64_t tx0 = tx_index_test_hooks::g_pause_reached_write.load();
        const uint64_t cs0 = coin_stats_index_test_hooks::g_pause_reached_write.load();
        g_tx_index = std::make_unique<CTxIndex>();
        BOOST_REQUIRE(g_tx_index->Init(scope_tx.path(), &chain_db));
        g_tx_index->StartBackgroundSync();
        g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
        BOOST_REQUIRE(g_coin_stats_index->Init(scope_cs.path(), &chain_db, &utxo_set));
        g_coin_stats_index->StartBackgroundSync();
        parked_tx = wait_above(tx_index_test_hooks::g_pause_reached_write, tx0);
        parked_cs = wait_above(coin_stats_index_test_hooks::g_pause_reached_write, cs0);
        if (via_throw) throw std::runtime_error("early exit (test)");
        return 1;   // the early return the guard exists for
    };

    BOOST_CHECK_EQUAL(run_and_exit_early(false), 1);
    BOOST_REQUIRE_MESSAGE(parked_tx && parked_cs, "UNMEASURED: a sync thread never parked (return arm)");
    BOOST_CHECK_MESSAGE(g_tx_index == nullptr, "g_tx_index outlived the scope on an early return");
    BOOST_CHECK_MESSAGE(g_coin_stats_index == nullptr,
                        "g_coin_stats_index outlived the scope on an early return");

    parked_tx = parked_cs = false;
    BOOST_CHECK_THROW(run_and_exit_early(true), std::runtime_error);
    BOOST_REQUIRE_MESSAGE(parked_tx && parked_cs, "UNMEASURED: a sync thread never parked (throw arm)");
    BOOST_CHECK_MESSAGE(g_tx_index == nullptr, "g_tx_index outlived the scope on an exception");
    BOOST_CHECK_MESSAGE(g_coin_stats_index == nullptr,
                        "g_coin_stats_index outlived the scope on an exception");

    // ReleaseNodeIndexes() is the explicit form (an exit that deletes a
    // global the threads read calls it first).
    g_tx_index = std::make_unique<CTxIndex>();
    g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
    ReleaseNodeIndexes();
    BOOST_CHECK(g_tx_index == nullptr && g_coin_stats_index == nullptr);
    g_chainstate.Cleanup();
}

// v4.6.0 lane A (A2), register row INDEX-CALLBACK-LAMBDA-READS-GLOBAL-UNIQUE-
// PTR-UNSYNCHRONISED-AT-SHUTDOWN. The chain callbacks read g_tx_index /
// g_coin_stats_index and call into the index under cs_main; the release was a
// bare reset() -- a write racing that read, and a destructor that joins the
// sync thread but not a callback already inside the index. The release now
// DETACHES under cs_main and destroys outside it.
//
// The arm drives the REAL registered lambdas through the real firing site:
// g_chainstate.DisconnectTip() under a MainLockGuard, exactly as
// ActivateBestChain / DisconnectToHeight hold it. A probe callback,
// registered BEFORE the index callbacks, runs first inside that one cs_main
// hold -- the callback loop is IN FLIGHT -- and starts BOTH release threads
// (one per index, so each twin's release is judged on its own). It then keeps
// the hold for kWindow. The index lambdas run AFTER the releases have started,
// still inside the same hold.
//
// What is deterministic, and what is bounded, stated:
//   * The FIXED release cannot finish while the hold lasts -- the mutex
//     forbids it -- so every assertion on the fixed code holds whatever the
//     scheduling. No timing can turn this arm red on a correct tree.
//   * An UNLOCKED release finishes in microseconds (neither index has a
//     running sync thread to join: both are synced and their walkers have
//     returned). The arm kills it as long as that thread is scheduled within
//     kWindow (2 s) of being released -- the only bound in the arm.
//
//   REACHED   the probe ran inside the hold; both index lambdas then reached
//             their LIVE index (each erased its tip block: height kN-2).
//   mutant "barereset" (either helper back to a bare reset of its global) ->
//             the release completes inside the hold: "a release COMPLETED
//             while a chain callback held cs_main".
BOOST_AUTO_TEST_CASE(index_release_waits_out_a_chain_callback_in_flight) {
    g_tx_index.reset();
    g_coin_stats_index.reset();
    BOOST_REQUIRE(DFMP::g_identityDb == nullptr);   // DisconnectTip's identity undo stays off
    TempDbScope scope_chain("a2chain");
    TempDbScope scope_utxo("a2utxo");
    TempDbScope scope_tx("a2tx");
    TempDbScope scope_cs("a2cs");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 8;
    constexpr auto kWindow = std::chrono::milliseconds(2000);
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);   // starts with g_chainstate.Cleanup(): no callbacks

    struct ProbeState {
        std::atomic<int>  mode{0};              // 1 = hold and release, anything else = count only
        std::atomic<int>  hits{0};
        std::atomic<bool> start_release{false};
        std::atomic<bool> tx_released{false};
        std::atomic<bool> cs_released{false};
        // Written by the probe on the test thread, read after the hold on the
        // same thread.
        bool released_in_hold = false;
        bool globals_moved_in_hold = false;
        long long released_after_ms = -1;
        CTxIndex* tx_seen = nullptr;
        CCoinStatsIndex* cs_seen = nullptr;
    };
    auto st = std::make_shared<ProbeState>();
    auto wait_for_start = [st] {
        while (!st->start_release.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };
    std::thread r_tx([st, wait_for_start] {
        wait_for_start();
        ReleaseTxIndexGlobal();
        st->tx_released.store(true);
    });
    std::thread r_cs([st, wait_for_start] {
        wait_for_start();
        ReleaseCoinStatsIndexGlobal();
        st->cs_released.store(true);
    });
    // Declared AFTER the threads and every local the indexes read, so it runs
    // FIRST on any exit: no release thread is left waiting, no callback or
    // index outlives chain_db / utxo_set, and later cases start unwired.
    struct Teardown {
        std::shared_ptr<ProbeState> st;
        std::thread& a;
        std::thread& b;
        ~Teardown() {
            st->start_release.store(true);
            if (a.joinable()) a.join();
            if (b.joinable()) b.join();
            ReleaseNodeIndexes();
            g_chainstate.SetDatabase(nullptr);
            g_chainstate.Cleanup();   // drops the probe and both index lambdas
            tx_index_test_hooks::ResetChainCallbackLatch();
            coin_stats_index_test_hooks::ResetChainCallbackLatch();
        }
    } teardown{st, r_tx, r_cs};

    // Registration order IS the firing order: the probe first.
    tx_index_test_hooks::ResetChainCallbackLatch();
    coin_stats_index_test_hooks::ResetChainCallbackLatch();
    g_chainstate.RegisterBlockDisconnectCallback([st, kWindow](const CBlock&, int, const uint256&) {
        st->hits.fetch_add(1);
        if (st->mode.load() != 1) return;
        // Inside DisconnectTip's callback loop, under the caller's cs_main.
        st->tx_seen = g_tx_index.get();
        st->cs_seen = g_coin_stats_index.get();
        const auto t0 = std::chrono::steady_clock::now();
        st->start_release.store(true);
        while (!st->tx_released.load() && !st->cs_released.load() &&
               std::chrono::steady_clock::now() - t0 < kWindow) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        st->released_in_hold = st->tx_released.load() || st->cs_released.load();
        if (st->released_in_hold) {
            st->released_after_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
        }
        st->globals_moved_in_hold = g_tx_index.get() != st->tx_seen ||
                                    g_coin_stats_index.get() != st->cs_seen;
    });
    CTxIndex::RegisterChainCallbacks(g_chainstate);
    CCoinStatsIndex::RegisterChainCallbacks(g_chainstate);

    // Both indexes live, synced at the tip, their walkers returned.
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(scope_tx.path(), &chain_db));
    g_tx_index->StartBackgroundSync();
    g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
    BOOST_REQUIRE(g_coin_stats_index->Init(scope_cs.path(), &chain_db, &utxo_set));
    g_coin_stats_index->StartBackgroundSync();
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!(g_tx_index->IsSynced() && g_coin_stats_index->IsSynced()) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    BOOST_REQUIRE(g_tx_index->IsSynced() && g_coin_stats_index->IsSynced());
    BOOST_REQUIRE_EQUAL(g_tx_index->LastIndexedHeight(), kN - 1);
    BOOST_REQUIRE_EQUAL(g_coin_stats_index->LastIndexedHeight(), kN - 1);
    g_chainstate.SetDatabase(&chain_db);   // DisconnectTip hands the lambdas the real block

    st->mode.store(1);
    {
        CChainState::MainLockGuard cs(g_chainstate);   // as ActivateBestChain holds it
        CBlockIndex* tip = g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 1]);
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE(g_chainstate.DisconnectTip(tip, /*force_skip_utxo=*/false));
        // Still inside the ONE hold the whole callback loop ran in.
        BOOST_REQUIRE_MESSAGE(st->hits.load() == 1, "UNMEASURED: the probe never ran in the callback loop");
        BOOST_REQUIRE_MESSAGE(st->tx_seen != nullptr && st->cs_seen != nullptr,
                              "UNMEASURED: an index global was already null when the probe ran");
        BOOST_REQUIRE_MESSAGE(!st->released_in_hold,
                              "a release COMPLETED while a chain callback held cs_main (txindex="
                                  << st->tx_released.load() << ", coinstatsindex="
                                  << st->cs_released.load() << ", after " << st->released_after_ms
                                  << " ms): the index can be destroyed under an in-flight callback");
        BOOST_REQUIRE_MESSAGE(!st->globals_moved_in_hold,
                              "an index global changed inside one cs_main hold");
        BOOST_REQUIRE(g_tx_index.get() == st->tx_seen);
        BOOST_REQUIRE(g_coin_stats_index.get() == st->cs_seen);
        // The index lambdas ran AFTER both releases had started, and reached
        // the LIVE indexes: each erased the tip block.
        BOOST_CHECK_EQUAL(g_tx_index->LastIndexedHeight(), kN - 2);
        BOOST_CHECK_EQUAL(g_coin_stats_index->LastIndexedHeight(), kN - 2);
        BOOST_CHECK(!g_tx_index->IsCorrupted());
        BOOST_CHECK(!g_coin_stats_index->IsCorrupted());
    }
    // The hold is over: both releases complete.
    r_tx.join();
    r_cs.join();
    BOOST_CHECK(st->tx_released.load() && st->cs_released.load());
    BOOST_CHECK(g_tx_index == nullptr);
    BOOST_CHECK(g_coin_stats_index == nullptr);

    // After the release, the same registered lambdas read null and return.
    st->mode.store(2);
    {
        CChainState::MainLockGuard cs(g_chainstate);
        CBlockIndex* next = g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 2]);
        BOOST_REQUIRE(next != nullptr);
        BOOST_CHECK(g_chainstate.DisconnectTip(next, /*force_skip_utxo=*/false));
    }
    BOOST_CHECK_EQUAL(st->hits.load(), 2);
}

BOOST_AUTO_TEST_SUITE_END()
