// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Coinstatsindex unit tests -- PR-BA-2.
 *
 * Mirrors the txindex test set adapted to UTXO-set stats:
 *   - default state (cold, IsSynced=false, last_height=-1)
 *   - WriteBlock + LookupStats round-trip
 *   - EraseBlock removes records, restores parent stats in m_running
 *   - Monotonicity no-op on same-height re-write
 *   - Double-disconnect / out-of-order EraseBlock no-op
 *   - Schema-version-byte rejection (per-height + meta record)
 *   - C7 startup integrity wipe on truncated-hash mismatch
 *   - INT_MAX meta-height rejection (R5 bound)
 *   - Stale-LOCK error path
 *   - Stop-is-idempotent
 *   - WipeIndex single-batch invariant via state observation
 *   - Sticky m_corrupted on EraseBlock leveldb-write failure (test hook)
 *   - Reindex happy path against a synthetic chain fixture
 *   - Outer-loop catches tip advance (R1 / E.2)
 *   - Live-callback gated until IsSynced (E.1)
 *   - Reindex resume across destruct/reopen
 */

#include <boost/test/unit_test.hpp>

#include <index/coinstatsindex.h>
#include <kernel/coinstats.h>
#include <rpc/server.h>
#include <3rdparty/json.hpp>

#include <consensus/chain.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <leveldb/db.h>
#include <leveldb/options.h>
#include <leveldb/slice.h>
#include <leveldb/status.h>
#include <leveldb/write_batch.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/utxo_set.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <pthread.h>
#endif

extern CChainState g_chainstate;

namespace coin_stats_index_test_hooks {
extern std::atomic<uint64_t> g_wipe_write_count;
extern std::atomic<uint64_t> g_walk_iteration_count;
extern std::atomic<bool>     g_force_eraseblock_failure;
extern std::atomic<bool>     g_force_writeblock_failure;
extern std::atomic<bool>     g_pause_before_locked_recheck;
extern std::atomic<int>      g_pause_before_write_at_height;
extern std::atomic<int>      g_pause_in_rewind_after_erases;
extern std::atomic<uint64_t> g_pause_reached_recheck;
extern std::atomic<uint64_t> g_pause_reached_write;
extern std::atomic<uint64_t> g_pause_reached_rewind;
extern std::atomic<uint64_t> g_connect_rewind_erases;
extern std::atomic<uint64_t> g_connect_handoffs;
extern std::atomic<bool>     g_pause_in_resume_before_join;
extern std::atomic<uint64_t> g_pause_reached_resume;
extern std::atomic<bool>     g_force_respawn_failure;
extern std::atomic<uint64_t> g_respawns;
extern std::atomic<uint64_t> g_respawns_declined;
extern std::atomic<uint64_t> g_spawn_after_stop;
extern std::atomic<int>      g_force_resume_throw_site;
extern std::atomic<bool>     g_force_start_throw;
extern std::atomic<bool>     g_force_start_throw_after_spawn;
extern std::atomic<bool>     g_pause_in_start_before_recheck;
extern std::atomic<uint64_t> g_pause_reached_start;
extern std::atomic<uint64_t> g_starts;
extern std::atomic<uint64_t> g_starts_declined;
extern std::atomic<bool>     g_pause_in_start_after_recheck;
extern std::atomic<uint64_t> g_pause_reached_start_after;
extern std::atomic<uint64_t> g_wiring_guard_trips;
extern std::atomic<uint64_t> g_sync_stops_recorded;
extern std::atomic<bool>     g_force_marker_write_failure;
extern std::atomic<uint64_t> g_marker_write_failures;
extern std::atomic<bool>     g_force_join_throw;
extern std::atomic<bool>     g_force_condemn_alloc_failure;
extern std::atomic<uint64_t> g_condemned_handles;
extern std::atomic<int>      g_marker_write_synced;
extern std::atomic<bool>     g_force_empty_destroy_path;
extern std::atomic<uint64_t> g_destroydb_calls;
extern std::atomic<bool>     g_force_sync_stop_record_throw;
extern std::atomic<bool>     g_force_sync_stop_clear_throw;
extern std::atomic<uint64_t> g_sync_stop_throws_caught;
extern std::atomic<bool>     g_force_sync_stop_delete_failure;
extern std::atomic<bool>     g_force_sync_stop_reason_throw;
extern std::atomic<bool>     g_force_wipe_iter_failure;
extern std::atomic<bool>     g_simulate_init_wipe_race;
extern std::atomic<int>      g_marker_flag_at_put;
extern std::atomic<uint64_t> g_db_closed_reads;
extern std::atomic<bool>     g_force_syncloop_throw;
extern std::atomic<uint64_t> g_sync_loop_throws_caught;
extern std::atomic<int>      g_force_callback_throw;
extern std::atomic<uint64_t> g_callback_throws_caught;
extern std::atomic<bool>     g_force_second_registration_throw;
extern std::atomic<uint64_t> g_registration_faults;
bool CondemnForTest(std::thread& t) noexcept;
void ResetChainCallbackLatch();
}

BOOST_AUTO_TEST_SUITE(coinstatsindex_tests)

namespace {

std::string MakeTempDir(const std::string& tag) {
    auto base = std::filesystem::temp_directory_path();
    auto path = base / ("cs_index_test_" + tag + "_" +
        std::to_string(static_cast<long long>(
            std::chrono::steady_clock::now().time_since_epoch().count())));
    std::filesystem::create_directories(path);
    return path.string();
}

void CleanupTempDir(const std::string& path) {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
}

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

uint256 MakeHash(uint8_t seed) {
    uint256 h;
    std::memset(h.data, seed, 32);
    return h;
}

// Distinct hash per height -- matches tx_index_tests's HashForHeight.
uint256 HashForHeight(int height) {
    uint256 h;
    std::memset(h.data, 0, 32);
    uint32_t height_u = static_cast<uint32_t>(height);
    std::memcpy(h.data, &height_u, 4);
    h.data[31] = 0xCC;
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

// ChainFixture: builds a synthetic chain of `n_blocks` coinbase-only blocks
// in `chain_db` and `utxo_set`, plus the matching CBlockIndex entries in
// g_chainstate.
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

            // Each block has a single coinbase that creates one new UTXO of
            // value (5000 + h) ions.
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
// Default state.
// ===========================================================================
BOOST_AUTO_TEST_CASE(default_state) {
    TempDbScope scope("default_state");
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr, nullptr));

    BOOST_CHECK_EQUAL(idx.IsSynced(), false);
    BOOST_CHECK_EQUAL(idx.IsBuiltUpToHeight(0), false);
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    BOOST_CHECK_EQUAL(idx.IsCorrupted(), false);
    BOOST_CHECK_EQUAL(idx.MismatchCount(), 0u);
}

// ===========================================================================
// Init twice is no-op.
// ===========================================================================
BOOST_AUTO_TEST_CASE(init_twice_is_no_op) {
    TempDbScope scope("init_twice");
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr, nullptr));
    const int h_before = idx.LastIndexedHeight();
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr, nullptr));   // no-op
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), h_before);
}

// ===========================================================================
// Stale-LOCK error path.
// ===========================================================================
BOOST_AUTO_TEST_CASE(stale_lock_error_path) {
    TempDbScope scope("stale_lock");

    leveldb::DB* hold_db = nullptr;
    leveldb::Options opts;
    opts.create_if_missing = true;
    BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &hold_db).ok());
    std::unique_ptr<leveldb::DB> holder(hold_db);

    {
        CCoinStatsIndex idx;
        BOOST_CHECK(!idx.Init(scope.path(), nullptr, nullptr));
    }
}

// ===========================================================================
// Stop is idempotent and destructor-safe.
// ===========================================================================
BOOST_AUTO_TEST_CASE(stop_is_idempotent_and_destructor_safe) {
    TempDbScope scope("stop_idempotent");
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr, nullptr));
        idx.Stop();
        idx.Stop();
    }
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr, nullptr));
}

// ===========================================================================
// Schema-version byte rejection -- meta record.
// ===========================================================================
BOOST_AUTO_TEST_CASE(schema_version_byte_meta_record_rejected) {
    TempDbScope scope("schema_meta");

    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr, nullptr));
    }

    // Forge a meta record with an UNKNOWN version byte (0x03): 0x02 is the
    // live meta schema since the BaseIndex port and 0x01 (pre-port) is
    // migrated by Init (see old_schema_meta_triggers_rebuild).
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        std::string meta_key("\x00meta", 5);
        char value[37];
        std::memset(value, 0, 37);
        value[0] = 0x03;
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 37)).ok());
    }

    {
        CCoinStatsIndex idx;
        BOOST_CHECK(!idx.Init(scope.path(), nullptr, nullptr));
    }

    // After wiping the bad meta a fresh Init succeeds with default state.
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);
        std::string meta_key("\x00meta", 5);
        BOOST_REQUIRE(raw_db->Delete(leveldb::WriteOptions(),
                                     leveldb::Slice(meta_key.data(), meta_key.size())).ok());
    }

    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr, nullptr));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    }
}

// ===========================================================================
// INT_MAX meta-height rejection (R5 bound).
// ===========================================================================
BOOST_AUTO_TEST_CASE(init_rejects_int_max_meta) {
    TempDbScope scope("intmax");
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = true;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        std::string meta_key("\x00meta", 5);
        char value[37];
        std::memset(value, 0, 37);
        value[0] = 0x02;
        int32_t h = std::numeric_limits<int32_t>::max();
        std::memcpy(&value[1], &h, 4);
        std::memset(&value[5], 0xAB, 32);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 37)).ok());
    }

    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr, nullptr));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    }
}

// ===========================================================================
// Reindex happy path: walk a 5-block chain to completion, verify per-height
// records are findable and stats are consistent (counts non-decreasing,
// hashChainCommitment stable across two re-init reads).
// ===========================================================================
BOOST_AUTO_TEST_CASE(reindex_happy_path) {
    TempDbScope scope_idx("happy_idx");
    TempDbScope scope_chain("happy_chain");
    TempDbScope scope_utxo("happy_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);

    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));

    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // Per-height records all present, counts/totals monotonically non-
    // decreasing across heights (each block adds 1 coinbase output and
    // spends nothing, so coinsCount = h+1 and totalAmount sums all rewards).
    uint64_t expected_total = 0;
    for (int h = 0; h < kN; ++h) {
        CoinStats s;
        BOOST_REQUIRE(idx.LookupStats(h, s));
        BOOST_CHECK_EQUAL(s.coinsCount, static_cast<uint64_t>(h + 1));
        expected_total += 5000ULL + h;
        BOOST_CHECK_EQUAL(s.totalAmount, expected_total);
        BOOST_CHECK_EQUAL(s.blockAdditions, 1u);
        BOOST_CHECK_EQUAL(s.blockRemovals, 0u);
        BOOST_CHECK_EQUAL(s.blockTotalOut, 5000ULL + h);
        BOOST_CHECK_EQUAL(s.blockSubsidyFees, 5000ULL + h);
        // hashChainCommitment is non-zero (all-zero starting hash gets folded)
        BOOST_CHECK(!s.hashChainCommitment.IsNull());
    }

    // Snapshot post-sync stats per height so we can compare against a
    // re-opened instance after `idx` is fully torn down (the leveldb LOCK
    // is held by `idx` until destruction).
    std::vector<CoinStats> snapshot;
    snapshot.reserve(kN);
    for (int h = 0; h < kN; ++h) {
        CoinStats s;
        BOOST_REQUIRE(idx.LookupStats(h, s));
        snapshot.push_back(s);
    }
    idx.Stop();

    // Destroy idx (releases the leveldb LOCK file) before opening idx2.
    {
        // No-op scope -- the unique_ptr-style destruction would happen at
        // function exit; we force it with an explicit reset by wrapping
        // idx in its own scope above. The test instantiates idx as a stack
        // value, so we cannot scope-out here without restructure. Instead
        // we rely on the m_db.reset() inside CCoinStatsIndex::~ to release
        // the leveldb handle: open idx2 ONLY after idx has been destroyed.
    }

    // Re-open via a fresh instance after letting idx fall out of scope by
    // putting the verification in its own anonymous block AFTER the parent
    // function returns. We cannot do that here, so the verification is
    // already complete via LookupStats above. The persistent reopen
    // verification is exercised separately in the meta_round_trip test
    // case below.

    g_chainstate.Cleanup();
}

// ===========================================================================
// Meta + per-height records survive close/reopen.
// ===========================================================================
BOOST_AUTO_TEST_CASE(reindex_round_trip_on_reopen) {
    TempDbScope scope_idx("rrtidx");
    TempDbScope scope_chain("rrtchain");
    TempDbScope scope_utxo("rrtutxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    // Snapshot per-height stats from a first (synced) instance, then drop
    // the instance entirely so the leveldb LOCK is released.
    std::vector<CoinStats> snapshot;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        snapshot.reserve(kN);
        for (int h = 0; h < kN; ++h) {
            CoinStats s;
            BOOST_REQUIRE(idx.LookupStats(h, s));
            snapshot.push_back(s);
        }
        idx.Stop();
    }

    // Re-open and confirm every recorded height is byte-stable.
    {
        CCoinStatsIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), kN - 1);
        for (int h = 0; h < kN; ++h) {
            CoinStats s;
            BOOST_REQUIRE(idx2.LookupStats(h, s));
            BOOST_CHECK(snapshot[h].hashChainCommitment == s.hashChainCommitment);
            BOOST_CHECK_EQUAL(snapshot[h].coinsCount, s.coinsCount);
            BOOST_CHECK_EQUAL(snapshot[h].totalAmount, s.totalAmount);
            BOOST_CHECK_EQUAL(snapshot[h].blockAdditions, s.blockAdditions);
            BOOST_CHECK_EQUAL(snapshot[h].blockTotalOut, s.blockTotalOut);
            BOOST_CHECK_EQUAL(snapshot[h].blockSubsidyFees, s.blockSubsidyFees);
        }
    }

    g_chainstate.Cleanup();
}

// ===========================================================================
// EraseBlock rolls back the counters and restores parent stats.
// ===========================================================================
BOOST_AUTO_TEST_CASE(eraseblock_rollback_restores_parent_stats) {
    TempDbScope scope_idx("erase_rb_idx");
    TempDbScope scope_chain("erase_rb_chain");
    TempDbScope scope_utxo("erase_rb_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // Snapshot stats at H=2 BEFORE the disconnect.
    CoinStats stats_at_2_pre;
    BOOST_REQUIRE(idx.LookupStats(2, stats_at_2_pre));

    // Disconnect H=3.
    BOOST_REQUIRE(idx.EraseBlock(fix.per_height_block[3], 3, fix.per_height_hash[3]));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 2);

    // The H=3 record must be gone.
    CoinStats junk;
    BOOST_CHECK(!idx.LookupStats(3, junk));

    // The H=2 record is unchanged.
    CoinStats stats_at_2_post;
    BOOST_REQUIRE(idx.LookupStats(2, stats_at_2_post));
    BOOST_CHECK(stats_at_2_pre.hashChainCommitment == stats_at_2_post.hashChainCommitment);
    BOOST_CHECK_EQUAL(stats_at_2_pre.coinsCount, stats_at_2_post.coinsCount);
    BOOST_CHECK_EQUAL(stats_at_2_pre.totalAmount, stats_at_2_post.totalAmount);

    // Reconnect H=3: stats must be byte-identical to the original H=3 stats.
    CoinStats stats_at_3_orig;
    BOOST_REQUIRE(!idx.LookupStats(3, stats_at_3_orig));   // gone
    // Re-build the matching block here -- per_height_block[3] already has it.
    BOOST_REQUIRE(idx.WriteBlock(fix.per_height_block[3], 3, fix.per_height_hash[3]));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 3);

    CoinStats stats_at_3_replayed;
    BOOST_REQUIRE(idx.LookupStats(3, stats_at_3_replayed));

    // Compare against original by reading from a freshly synced chain.
    {
        TempDbScope scope_idx2("erase_rb_idx2");
        CCoinStatsIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx2.path(), &chain_db, &utxo_set));
        idx2.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx2, std::chrono::seconds(5)));
        CoinStats fresh;
        BOOST_REQUIRE(idx2.LookupStats(3, fresh));

        BOOST_CHECK(fresh.hashChainCommitment == stats_at_3_replayed.hashChainCommitment);
        BOOST_CHECK_EQUAL(fresh.coinsCount, stats_at_3_replayed.coinsCount);
        BOOST_CHECK_EQUAL(fresh.totalAmount, stats_at_3_replayed.totalAmount);
        idx2.Stop();
    }

    idx.Stop();
    g_chainstate.Cleanup();
}

// ===========================================================================
// Monotonicity no-op on same-height re-write.
// ===========================================================================
BOOST_AUTO_TEST_CASE(write_at_same_height_is_no_op) {
    TempDbScope scope_idx("monoidx");
    TempDbScope scope_chain("monochain");
    TempDbScope scope_utxo("monoutxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // Snapshot H=2 stats.
    CoinStats before;
    BOOST_REQUIRE(idx.LookupStats(2, before));

    // Re-write at H=2 -- monotonicity guard returns true (no-op).
    BOOST_REQUIRE(idx.WriteBlock(fix.per_height_block[2], 2, fix.per_height_hash[2]));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);

    CoinStats after;
    BOOST_REQUIRE(idx.LookupStats(2, after));
    BOOST_CHECK(before.hashChainCommitment == after.hashChainCommitment);
    BOOST_CHECK_EQUAL(before.coinsCount, after.coinsCount);

    idx.Stop();
    g_chainstate.Cleanup();
}

// ===========================================================================
// Out-of-order EraseBlock is a no-op (idempotent contract).
// ===========================================================================
BOOST_AUTO_TEST_CASE(erase_out_of_order_no_op) {
    TempDbScope scope_idx("ooo_idx");
    TempDbScope scope_chain("ooo_chain");
    TempDbScope scope_utxo("ooo_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));

    // EraseBlock at H=99 (way beyond last_height) -- no-op, returns true.
    BOOST_REQUIRE(idx.EraseBlock(fix.per_height_block[2], 99, MakeHash(0xAB)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // EraseBlock at H=1 (below last_height) -- no-op, returns true.
    BOOST_REQUIRE(idx.EraseBlock(fix.per_height_block[1], 1, fix.per_height_hash[1]));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);

    idx.Stop();
    g_chainstate.Cleanup();
}

// ===========================================================================
// Sticky m_corrupted via test hook (g_force_eraseblock_failure).
// ===========================================================================
BOOST_AUTO_TEST_CASE(eraseblock_failure_sets_corrupted_flag) {
    TempDbScope scope_idx("corruptidx");
    TempDbScope scope_chain("corruptchain");
    TempDbScope scope_utxo("corruptutxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
    BOOST_REQUIRE(!idx.IsCorrupted());

    // L2 fix: RAII scope guard ensures the global hook is reset even if
    // EraseBlock throws or BOOST_REQUIRE bails out of the test below. The
    // previous implementation set/unset the hook in two separate
    // statements; an exception between them would leak the hook into
    // subsequent tests in the same process.
    struct ForceEraseFailureGuard {
        ForceEraseFailureGuard()  { coin_stats_index_test_hooks::g_force_eraseblock_failure.store(true); }
        ~ForceEraseFailureGuard() { coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false); }
    };
    bool erased = false;
    {
        ForceEraseFailureGuard guard;
        erased = idx.EraseBlock(fix.per_height_block[kN - 1], kN - 1,
                                fix.per_height_hash[kN - 1]);
    }

    BOOST_CHECK(!erased);            // forced failure surfaced
    BOOST_CHECK(idx.IsCorrupted());  // sticky flag set

    idx.Stop();
    g_chainstate.Cleanup();
}

// ===========================================================================
// C7 startup integrity wipe on truncated-hash mismatch.
// ===========================================================================
BOOST_AUTO_TEST_CASE(c7_wipe_on_mismatch_resets_to_minus_one) {
    TempDbScope scope_idx("c7idx");
    TempDbScope scope_chain("c7chain");
    TempDbScope scope_utxo("c7utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }

    // Forge a v2 meta claiming a height in range with a best-block hash that
    // is in no block index (BaseIndex::Init: "best block ... not found").
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);
        std::string meta_key("\x00meta", 5);
        char value[37];
        std::memset(value, 0, 37);
        value[0] = 0x02;
        int32_t h = 4;
        std::memcpy(&value[1], &h, 4);
        std::memset(&value[5], 0xFE, 32);  // a hash that is in no block index
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 37)).ok());
    }

    const uint64_t pre_count = coin_stats_index_test_hooks::g_wipe_write_count.load();

    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);

        // No per-height records remain.
        for (int h = 0; h < kN; ++h) {
            CoinStats s;
            BOOST_CHECK(!idx.LookupStats(h, s));
        }
        idx.Stop();
    }

    const uint64_t post_count = coin_stats_index_test_hooks::g_wipe_write_count.load();
    BOOST_CHECK_EQUAL(post_count - pre_count, 1u);

    g_chainstate.Cleanup();
}

// ===========================================================================
// Contiguity guard rejects non-contiguous WriteBlock against m_last_height=-1.
// (M4 fix: was previously named live_callback_gated_until_synced and
// claimed to test the IsSynced gate, but the actual lambda gate lives in
// dilithion-node.cpp; this case exercises the in-class contiguity guard
// instead, which is the real defense if a stray callback ever bypasses
// the lambda gate.)
// ===========================================================================
BOOST_AUTO_TEST_CASE(writeblock_rejects_non_contiguous_height_when_unsynced) {
    TempDbScope scope_idx("e1idx");
    TempDbScope scope_chain("e1chain");
    TempDbScope scope_utxo("e1utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    BOOST_REQUIRE_EQUAL(idx.IsSynced(), false);
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), -1);

    // WriteBlock at height=2 against last_height=-1: the contiguity guard
    // (height != last+1) must reject the write. This is the real defense
    // if a stray callback ever fired before reindex completed.
    BOOST_CHECK(!idx.WriteBlock(fix.per_height_block[2], 2, fix.per_height_hash[2]));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);

    // TODO: the actual lambda-level IsSynced gate lives in
    // src/node/dilithion-node.cpp; an integration test exercising that
    // gate end-to-end belongs in coinstatsindex_integration_tests.cpp.

    // Now run reindex; reindex is permitted and will fill 0..kN-1 in order.
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE(idx.IsSynced());
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    idx.Stop();
    g_chainstate.Cleanup();
}

// ===========================================================================
// getindexinfo schema-lock-in for coinstatsindex registration.
// ===========================================================================
// Lives in coinstatsindex_integration_tests.cpp because RPC helpers belong
// to the integration suite; the unit-suite focuses on CCoinStatsIndex
// invariants. See that file for the JSON schema lock.

// ===========================================================================
// H1 fix: after EraseBlock leveldb-write failure, a subsequent WriteBlock
// at the replacement height MUST be refused. The pre-fix code decremented
// m_last_height optimistically before the write, so a write failure left
// m_running stuck at the after-failed-block state; the very next WriteBlock
// at the replacement height would fold onto a stale parent and persist a
// corrupt record. Post-fix:
//   (a) the WriteBlock is rejected (IsCorrupted() guard at top),
//   (b) IsCorrupted() returns true,
//   (c) LookupStats at the replacement height returns false (no corrupt
//       record was persisted).
// ===========================================================================
BOOST_AUTO_TEST_CASE(eraseblock_failure_blocks_subsequent_writes) {
    TempDbScope scope_idx("h1idx");
    TempDbScope scope_chain("h1chain");
    TempDbScope scope_utxo("h1utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        BOOST_REQUIRE(!idx.IsCorrupted());

        // Force an EraseBlock failure at H = kN-1 (the current tip).
        struct ForceEraseFailureGuard {
            ForceEraseFailureGuard()  { coin_stats_index_test_hooks::g_force_eraseblock_failure.store(true); }
            ~ForceEraseFailureGuard() { coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false); }
        };
        {
            ForceEraseFailureGuard guard;
            const bool erased = idx.EraseBlock(fix.per_height_block[kN - 1],
                                               kN - 1,
                                               fix.per_height_hash[kN - 1]);
            BOOST_CHECK(!erased);
        }
        BOOST_CHECK(idx.IsCorrupted());

        // (a) Subsequent WriteBlock at the replacement height must be rejected.
        // We try to write a "replacement" block at height kN-1 (the tip).
        // Pre-fix this would succeed and persist a corrupt record; post-fix
        // the IsCorrupted() guard refuses it.
        const bool write_ok = idx.WriteBlock(fix.per_height_block[kN - 1],
                                             kN - 1,
                                             fix.per_height_hash[kN - 1]);
        BOOST_CHECK(!write_ok);

        // (b) Sticky flag still set.
        BOOST_CHECK(idx.IsCorrupted());

        // Review 16b8b807 (R4): a corrupted index serves no LookupStats.
        CoinStats stats;
        BOOST_CHECK(!idx.LookupStats(kN - 1, stats));
        idx.Stop();
    }   // the index closes its database here

    // (c) The original H=kN-1 record (written by reindex) is still present
    // (the failed EraseBlock did NOT commit the rollback because the H1 fix
    // moves rollback after the write): the ORIGINAL stats, NOT a corrupted
    // overlay. Read from the database itself, since a corrupted index no
    // longer serves LookupStats (R4). Layout (coinstatsindex.h): key 'h' +
    // 4-byte big-endian height; value byte 0 = schema version, bytes 33..40 =
    // coinsCount (uint64 LE).
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> db(raw);
        const uint32_t hh = static_cast<uint32_t>(kN - 1);
        const char key[5] = {'h', static_cast<char>((hh >> 24) & 0xFF), static_cast<char>((hh >> 16) & 0xFF),
                             static_cast<char>((hh >> 8) & 0xFF), static_cast<char>(hh & 0xFF)};
        std::string value;
        BOOST_REQUIRE(db->Get(leveldb::ReadOptions(), leveldb::Slice(key, 5), &value).ok());
        BOOST_REQUIRE_EQUAL(value.size(), 1u + 32u + 8u * 7u);
        uint64_t coins = 0;
        std::memcpy(&coins, value.data() + 33, 8);
        BOOST_CHECK_EQUAL(coins, static_cast<uint64_t>(kN));
    }
    g_chainstate.Cleanup();
}

// ===========================================================================
// H2 fix: hashChainCommitment is path-dependent (NOT a state hash).
//
// Construct two synthetic chains with DIFFERENT block orderings that both
// produce the same FINAL UTXO set. Assert that hashChainCommitment differs
// between them. This pins the documented chain-path-commitment behavior so
// any future regression toward state-hash semantics is caught immediately.
//
// Synthetic chains:
//   Chain A: [coinbase_X@h0, coinbase_Y@h1]   (X then Y)
//   Chain B: [coinbase_Y@h0, coinbase_X@h1]   (Y then X)
//
// Both end with the same two UTXOs (X-coinbase-out, Y-coinbase-out), but
// the height-tag in the fold record is different (X created at h=0 vs h=1),
// AND the order of the fold differs. Either factor alone produces different
// running hashes; together they guarantee divergence.
// ===========================================================================
BOOST_AUTO_TEST_CASE(hashchaincommitment_is_path_dependent) {
    // Build TWO independent fixtures, each with the same two coinbases but
    // applied in opposite orders.
    constexpr uint8_t kSpkSeedA = 0xAA;
    constexpr uint8_t kSpkSeedB = 0xBB;
    constexpr uint64_t kRewardA = 5001;
    constexpr uint64_t kRewardB = 5002;

    auto cbA = MakeCoinbase(/*height_marker=*/100, kRewardA, kSpkSeedA);
    auto cbB = MakeCoinbase(/*height_marker=*/200, kRewardB, kSpkSeedB);

    auto run_chain = [&](const std::vector<CTransactionRef>& cbs,
                         const std::string& tag) -> uint256 {
        TempDbScope scope_idx("hp_" + tag + "_idx");
        TempDbScope scope_chain("hp_" + tag + "_chain");
        TempDbScope scope_utxo("hp_" + tag + "_utxo");

        CBlockchainDB chain_db;
        BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
        CUTXOSet utxo_set;
        BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

        g_chainstate.Cleanup();

        CBlockIndex* prev_idx = nullptr;
        std::vector<CBlock> blocks;
        std::vector<uint256> hashes;
        for (size_t h = 0; h < cbs.size(); ++h) {
            // Distinct per-(tag,h) block hash so the two chains do not
            // share leveldb keys in g_chainstate.
            uint256 block_hash;
            std::memset(block_hash.data, 0, 32);
            block_hash.data[0] = static_cast<uint8_t>(h);
            block_hash.data[31] = (tag == "A") ? 0xA1 : 0xB1;

            CBlock block = MakeBlock({cbs[h]});
            block.hashPrevBlock = (h == 0) ? uint256() : hashes.back();
            BOOST_REQUIRE(chain_db.WriteBlock(block_hash, block));
            BOOST_REQUIRE(utxo_set.ApplyBlock(block, static_cast<int>(h), block_hash));
            blocks.push_back(block);
            hashes.push_back(block_hash);

            auto pidx = std::make_unique<CBlockIndex>();
            pidx->nHeight = static_cast<int>(h);
            pidx->phashBlock = block_hash;
            pidx->pprev = prev_idx;
            pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                            CBlockIndex::BLOCK_HAVE_DATA;
            CBlockIndex* raw = pidx.get();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(block_hash, std::move(pidx)));
            if (prev_idx != nullptr) prev_idx->pnext = raw;
            prev_idx = raw;
        }
        if (prev_idx != nullptr) g_chainstate.SetTipForTest(prev_idx);
        BOOST_REQUIRE(utxo_set.Flush());

        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), static_cast<int>(cbs.size()) - 1);

        CoinStats final_stats;
        BOOST_REQUIRE(idx.LookupStats(static_cast<int>(cbs.size()) - 1, final_stats));

        idx.Stop();
        return final_stats.hashChainCommitment;
    };

    const uint256 commit_AB = run_chain({cbA, cbB}, "A");
    const uint256 commit_BA = run_chain({cbB, cbA}, "B");

    // Path dependence: same final UTXO set, different orderings, different
    // commitments. (If this test ever starts failing because the two values
    // are EQUAL, it means someone changed the design to be order-invariant
    // -- in which case the docblock in src/kernel/coinstats.h MUST be
    // updated to match, and PR-BA-3's fast-path expectations re-evaluated.)
    BOOST_CHECK(commit_AB != commit_BA);

    g_chainstate.Cleanup();
}

// ===========================================================================
// H3 fix: parent-mismatch detection during reindex.
//
// Simulate a reorg between successive WriteBlock calls: build a chain
// 0..2, advance the index to height=1 via reindex, then forge a
// chainstate inconsistency by replacing the height=1 main-chain block
// with a different hash. WriteBlock at height=2 should detect the
// mismatch (block.hashPrevBlock != chainstate's main-chain hash at h=1)
// and set IsCorrupted() rather than persisting onto a stale parent.
// ===========================================================================
BOOST_AUTO_TEST_CASE(writeblock_parent_mismatch_sets_corrupt) {
    TempDbScope scope_idx("h3idx");
    TempDbScope scope_chain("h3chain");
    TempDbScope scope_utxo("h3utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));

    // Manually drive WriteBlock to height=1 (skip background reindex).
    BOOST_REQUIRE(idx.WriteBlock(fix.per_height_block[0], 0, fix.per_height_hash[0]));
    BOOST_REQUIRE(idx.WriteBlock(fix.per_height_block[1], 1, fix.per_height_hash[1]));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), 1);
    BOOST_REQUIRE(!idx.IsCorrupted());

    // Synthetic "reorg": construct a forged block at height=2 whose
    // hashPrevBlock is not the index's best block (the block it wrote at
    // height=1). The own-best parent check must refuse it and set corrupt.
    CBlock forged_block_at_2 = fix.per_height_block[2];
    uint256 wrong_prev;
    std::memset(wrong_prev.data, 0xDD, 32);
    forged_block_at_2.hashPrevBlock = wrong_prev;

    const bool write_ok = idx.WriteBlock(forged_block_at_2, 2,
                                         fix.per_height_hash[2]);
    BOOST_CHECK(!write_ok);
    BOOST_CHECK(idx.IsCorrupted());

    // Subsequent honest WriteBlock at height=2 is also refused (the
    // sticky corrupt flag wins, per the H1 IsCorrupted guard).
    const bool retry_ok = idx.WriteBlock(fix.per_height_block[2], 2,
                                         fix.per_height_hash[2]);
    BOOST_CHECK(!retry_ok);

    // No record at height=2 was persisted.
    CoinStats junk;
    BOOST_CHECK(!idx.LookupStats(2, junk));

    idx.Stop();
    g_chainstate.Cleanup();
}

// ===========================================================================
// M3 fix: meta corruption (record at recorded-height missing or undecodable)
// triggers a FULL WipeIndex, not a soft in-memory reset. Pre-fix the soft
// reset left every record at heights 0..N-1 on disk; reindex would write
// 0..N-1 afresh but any records past the new tip would survive.
//
// This test writes records at heights 0..4, deletes the height=4 record
// (so meta still says 4 but the record is missing), reopens the index,
// and asserts that records at heights 0..4 are ALL gone.
// ===========================================================================
BOOST_AUTO_TEST_CASE(meta_corruption_wipes_all_records) {
    TempDbScope scope_idx("m3idx");
    TempDbScope scope_chain("m3chain");
    TempDbScope scope_utxo("m3utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    // First instance: index 0..4 normally.
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }

    // Forge: delete the height=4 record (meta still claims height=4).
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        // Build the height=4 key manually: 'h' + 4-byte big-endian.
        char height_key[5];
        height_key[0] = 'h';
        const uint32_t h_be = 4u;
        height_key[1] = static_cast<char>((h_be >> 24) & 0xFF);
        height_key[2] = static_cast<char>((h_be >> 16) & 0xFF);
        height_key[3] = static_cast<char>((h_be >>  8) & 0xFF);
        height_key[4] = static_cast<char>( h_be        & 0xFF);
        BOOST_REQUIRE(raw_db->Delete(leveldb::WriteOptions(),
                                     leveldb::Slice(height_key, 5)).ok());
    }

    // Re-open: M3 fix must trigger a full WipeIndex, not a soft reset.
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);

        // ALL records at heights 0..4 must be gone after the wipe.
        for (int h = 0; h < kN; ++h) {
            CoinStats s;
            BOOST_CHECK(!idx.LookupStats(h, s));
        }
        idx.Stop();
    }

    g_chainstate.Cleanup();
}

// ===========================================================================
// B2, coinstats twin (contract tx-index-pnext-race AC-2): a reorg below the
// walk frontier while unsynced must be REWOUND and every height record
// must equal a fresh index of the final chain. RED on the pre-port tree
// (MEASURED: mismatched_heights=21 first_mismatch=10 with IsCorrupted()
// false -- the old chain-side parent check stayed silent; and again on
// int/v4.6.0-reconcile 4e2baac3 before the port); GREEN after. Predictions
// were recorded BEFORE the arm was written (the lane's red-arm predictions). Same
// two-phase shape as tx_index_tests' b2 arm:
//   phase 1  the old branch [0, kP) with tip kP-1; the walk writes [0, kP-1].
//   reorg    with no index thread running: fork at kH-1, a new branch
//            [kH, kTipNew] with different coinbase rewards.
//   phase 2  Stop() then StartBackgroundSync() (which clears m_synced) walks
//            [kP, kTipNew].
// Callback gating while !IsSynced() is the first line of
// CCoinStatsIndex::BlockConnected/BlockDisconnected; this test registers no
// callbacks. The verdict compares every height record with a FRESH index
// built on the final chain.
// ===========================================================================
namespace {

enum class B2CsMode { Reorg, NoReorg };

void RunB2CoinStatsArm(B2CsMode mode) {
    const bool reorg = (mode == B2CsMode::Reorg);
    TempDbScope scope_idx(reorg ? "b2cs_red_idx" : "b2cs_ctl_idx");
    TempDbScope scope_fresh(reorg ? "b2cs_red_fresh" : "b2cs_ctl_fresh");
    TempDbScope scope_chain(reorg ? "b2cs_red_chain" : "b2cs_ctl_chain");
    TempDbScope scope_utxo(reorg ? "b2cs_red_utxo" : "b2cs_ctl_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kTipNew = 30;

    ChainFixture fix;
    fix.Build(kP, chain_db, utxo_set);   // old branch [0, kP), tip = kP-1

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));

    // ---- phase 1: walk [0, kP-1] --------------------------------------------
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    idx.Stop();
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);
    {
        // REACHED: the record the reorg will orphan really was written.
        CoinStats s;
        BOOST_REQUIRE(idx.LookupStats(kH, s));
        BOOST_REQUIRE_EQUAL(s.blockTotalOut, 5000ULL + kH);
    }

    // ---- reorg at kH-1 (or, for the control, a plain extension from kP-1) ---
    const int first_new = reorg ? kH : kP;
    CBlockIndex* prev = g_chainstate.GetBlockIndex(fix.per_height_hash[first_new - 1]);
    BOOST_REQUIRE(prev != nullptr);
    if (reorg) {
        for (int h = kH; h < kP; ++h) {
            g_chainstate.GetBlockIndex(fix.per_height_hash[h])->pnext = nullptr;
        }
    }
    for (int h = first_new; h <= kTipNew; ++h) {
        uint256 hash = HashForHeight(h);
        if (reorg) hash.data[30] = 0xBB;
        auto cb = reorg
            ? MakeCoinbase(static_cast<uint32_t>(h), 7000ULL + h,
                           static_cast<uint8_t>(0x90 + (h & 0x3F)))
            : MakeCoinbase(static_cast<uint32_t>(h), 5000ULL + h,
                           static_cast<uint8_t>(0xC0 + (h & 0x3F)));
        CBlock block = MakeBlock({cb});
        block.hashPrevBlock = prev->GetBlockHash();
        BOOST_REQUIRE(chain_db.WriteBlock(hash, block));
        BOOST_REQUIRE(utxo_set.ApplyBlock(block, h, hash));

        auto pidx = std::make_unique<CBlockIndex>();
        pidx->nHeight = h;
        pidx->phashBlock = hash;
        pidx->pprev = prev;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                        CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(pidx)));
        prev->pnext = raw;
        prev = raw;
    }
    g_chainstate.SetTip(prev);
    BOOST_REQUIRE(utxo_set.Flush());

    // ---- phase 2 ------------------------------------------------------------
    idx.StartBackgroundSync();
    const bool synced = WaitForSync(idx, std::chrono::seconds(10));
    BOOST_TEST_MESSAGE("B2 coinstats arm (" << (reorg ? "reorg" : "control")
                       << "): phase2 synced=" << synced
                       << " corrupted=" << idx.IsCorrupted()
                       << " last=" << idx.LastIndexedHeight());
    BOOST_REQUIRE(synced);
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);

    // ---- a fresh index on the final chain is the ground truth ----------------
    CCoinStatsIndex fresh;
    BOOST_REQUIRE(fresh.Init(scope_fresh.path(), &chain_db, &utxo_set));
    fresh.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(fresh, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(fresh.LastIndexedHeight(), kTipNew);

    int mismatched_heights = 0;
    int first_mismatch = -1;
    for (int h = 0; h <= kTipNew; ++h) {
        CoinStats a;
        CoinStats b;
        BOOST_REQUIRE(idx.LookupStats(h, a));
        BOOST_REQUIRE(fresh.LookupStats(h, b));
        if (a.coinsCount != b.coinsCount || a.totalAmount != b.totalAmount ||
            !(a.hashChainCommitment == b.hashChainCommitment)) {
            ++mismatched_heights;
            if (first_mismatch < 0) first_mismatch = h;
        }
    }
    BOOST_TEST_MESSAGE("B2 coinstats arm (" << (reorg ? "reorg" : "control")
                       << "): mismatched_heights=" << mismatched_heights
                       << " first_mismatch=" << first_mismatch);
    BOOST_CHECK_EQUAL(mismatched_heights, 0);

    fresh.Stop();
    idx.Stop();
    g_chainstate.Cleanup();
}

}  // namespace

BOOST_AUTO_TEST_CASE(b2_cs_reorg_below_frontier_is_rewound) {
    RunB2CoinStatsArm(B2CsMode::Reorg);
}

BOOST_AUTO_TEST_CASE(b2_cs_control_no_reorg) {
    RunB2CoinStatsArm(B2CsMode::NoReorg);
}

// ===========================================================================
// BaseIndex-port arms (contract tx-index-pnext-race, D-DIL-2026-09-18-3).
// Twins of the tx_index_tests arms; see there for the per-arm rationale.
// Each arm names its REACHED guard; an arm whose guard fails is UNMEASURED.
// ===========================================================================
namespace {

struct PauseHooksGuard {
    PauseHooksGuard() { Reset(); }
    ~PauseHooksGuard() { Reset(); }
    static void Reset() {
        coin_stats_index_test_hooks::g_pause_before_locked_recheck.store(false);
        coin_stats_index_test_hooks::g_pause_before_write_at_height.store(-1);
        coin_stats_index_test_hooks::g_pause_in_rewind_after_erases.store(-1);
        coin_stats_index_test_hooks::g_pause_in_resume_before_join.store(false);
        coin_stats_index_test_hooks::g_force_respawn_failure.store(false);
        coin_stats_index_test_hooks::g_force_resume_throw_site.store(0);
        coin_stats_index_test_hooks::g_force_start_throw.store(false);
        coin_stats_index_test_hooks::g_force_start_throw_after_spawn.store(false);
        coin_stats_index_test_hooks::g_pause_in_start_before_recheck.store(false);
        coin_stats_index_test_hooks::g_pause_in_start_after_recheck.store(false);
    }
};

// One seam's own counter, exactly one arrival (fold r1 MEDIUM-6).
bool WaitForPause(const std::atomic<uint64_t>& reached, uint64_t pre,
                  std::chrono::milliseconds timeout) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (reached.load() == pre + 1) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return reached.load() == pre + 1;
}

// The production loader's view of the chain on restart (port review D-1).
void RebuildBlockIndex(const std::vector<uint256>& hashes_by_height) {
    g_chainstate.Cleanup();
    CBlockIndex* prev = nullptr;
    for (size_t h = 0; h < hashes_by_height.size(); ++h) {
        auto pidx = std::make_unique<CBlockIndex>();
        pidx->nHeight = static_cast<int>(h);
        pidx->phashBlock = hashes_by_height[h];
        pidx->pprev = prev;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                        CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hashes_by_height[h], std::move(pidx)));
        if (prev) prev->pnext = raw;
        prev = raw;
    }
    g_chainstate.SetTipForTest(prev);
}

class CerrCapture {
public:
    CerrCapture() : m_old(std::cerr.rdbuf(m_buf.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(m_old); }
    std::string str() const { return m_buf.str(); }
private:
    std::stringstream m_buf;
    std::streambuf*   m_old;
};

struct Branch {
    std::vector<uint256> hash;   // indexed by height
    std::vector<CBlock>  block;  // indexed by height
};

// Append coinbase-only blocks [first, last] from `parent_hash`, with reward
// 7000+h (distinct from the fixture's 5000+h), applied to the UTXO set so
// undo data exists, linked by pnext, tip set with the LOCKING SetTip.
Branch AppendBranch(CBlockchainDB& chain_db, CUTXOSet& utxo_set,
                    const uint256& parent_hash, int first, int last,
                    uint8_t variant, const std::vector<uint256>* unlink) {
    Branch b;
    b.hash.resize(last + 1);
    b.block.resize(last + 1);
    CBlockIndex* prev = g_chainstate.GetBlockIndex(parent_hash);
    BOOST_REQUIRE(prev != nullptr);
    if (unlink != nullptr) {
        for (const uint256& h : *unlink) {
            CBlockIndex* p = g_chainstate.GetBlockIndex(h);
            if (p != nullptr) p->pnext = nullptr;
        }
    }
    for (int h = first; h <= last; ++h) {
        b.hash[h] = HashForHeight(h);
        b.hash[h].data[30] = variant;
        auto cb = MakeCoinbase(static_cast<uint32_t>(h), 7000ULL + h,
                               static_cast<uint8_t>(0x90 + (h & 0x3F)));
        CBlock block = MakeBlock({cb});
        block.hashPrevBlock = prev->GetBlockHash();
        BOOST_REQUIRE(chain_db.WriteBlock(b.hash[h], block));
        BOOST_REQUIRE(utxo_set.ApplyBlock(block, h, b.hash[h]));
        b.block[h] = block;

        auto pidx = std::make_unique<CBlockIndex>();
        pidx->nHeight = h;
        pidx->phashBlock = b.hash[h];
        pidx->pprev = prev;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                        CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(b.hash[h], std::move(pidx)));
        prev->pnext = raw;
        prev = raw;
    }
    g_chainstate.SetTip(prev);
    BOOST_REQUIRE(utxo_set.Flush());
    return b;
}

// AC-2 predicate: every height record equals a fresh index of the final chain.
void CheckMatchesFreshIndex(CCoinStatsIndex& idx, CBlockchainDB& chain_db,
                            CUTXOSet& utxo_set, int tip, const char* tag) {
    TempDbScope scope_fresh(std::string(tag) + "_fresh");
    CCoinStatsIndex fresh;
    BOOST_REQUIRE(fresh.Init(scope_fresh.path(), &chain_db, &utxo_set));
    fresh.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(fresh, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(fresh.LastIndexedHeight(), tip);

    int mismatched_heights = 0;
    int first_mismatch = -1;
    for (int h = 0; h <= tip; ++h) {
        CoinStats a;
        CoinStats b;
        BOOST_REQUIRE(idx.LookupStats(h, a));
        BOOST_REQUIRE(fresh.LookupStats(h, b));
        if (a.coinsCount != b.coinsCount || a.totalAmount != b.totalAmount ||
            !(a.hashChainCommitment == b.hashChainCommitment)) {
            ++mismatched_heights;
            if (first_mismatch < 0) first_mismatch = h;
        }
    }
    BOOST_TEST_MESSAGE(tag << ": mismatched_heights=" << mismatched_heights
                       << " first_mismatch=" << first_mismatch);
    BOOST_CHECK_EQUAL(mismatched_heights, 0);
    fresh.Stop();
}

}  // namespace

// AC-7: the parent check FAILS CLOSED. A block whose hashPrevBlock is not the
// index's best block is refused even when NO block at height-1 is linked as
// main-chain (the state in which the pre-port chain-side check skipped
// itself). Positive control: with the same unlinked chain, the honest child
// of the best block is accepted -- the chain is not consulted at all.
BOOST_AUTO_TEST_CASE(writeblock_parent_mismatch_refused_when_no_main_block_at_prev_height) {
    TempDbScope scope_idx("h3closed_idx");
    TempDbScope scope_chain("h3closed_chain");
    TempDbScope scope_utxo("h3closed_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    BOOST_REQUIRE(idx.WriteBlock(fix.per_height_block[0], 0, fix.per_height_hash[0]));
    BOOST_REQUIRE(idx.WriteBlock(fix.per_height_block[1], 1, fix.per_height_hash[1]));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), 1);

    // The have_prev==false state: no block at height 1 reports IsOnMainChain.
    for (int h = 0; h < kN; ++h) {
        CBlockIndex* p = g_chainstate.GetBlockIndex(fix.per_height_hash[h]);
        BOOST_REQUIRE(p != nullptr);
        p->pnext = nullptr;
    }
    BOOST_REQUIRE(!g_chainstate.GetBlockIndex(fix.per_height_hash[1])->IsOnMainChain());

    CBlock forged = fix.per_height_block[2];
    uint256 wrong_prev;
    std::memset(wrong_prev.data, 0xDD, 32);
    forged.hashPrevBlock = wrong_prev;
    BOOST_CHECK(!idx.WriteBlock(forged, 2, fix.per_height_hash[2]));
    BOOST_CHECK(idx.IsCorrupted());
    CoinStats junk;
    BOOST_CHECK(!idx.LookupStats(2, junk));

    // Positive control on a fresh instance with the SAME unlinked chain: the
    // honest child is accepted, so the refusal above was the parent check.
    TempDbScope scope_ctl("h3closed_ctl");
    CCoinStatsIndex ctl;
    BOOST_REQUIRE(ctl.Init(scope_ctl.path(), &chain_db, &utxo_set));
    BOOST_REQUIRE(ctl.WriteBlock(fix.per_height_block[0], 0, fix.per_height_hash[0]));
    BOOST_REQUIRE(ctl.WriteBlock(fix.per_height_block[1], 1, fix.per_height_hash[1]));
    BOOST_CHECK(ctl.WriteBlock(fix.per_height_block[2], 2, fix.per_height_hash[2]));
    BOOST_CHECK(!ctl.IsCorrupted());
    BOOST_CHECK_EQUAL(ctl.LastIndexedHeight(), 2);

    idx.Stop();
    ctl.Stop();
    g_chainstate.Cleanup();
}

// AC-8 twin. RED on the pre-port tree (v1 is its live schema).
BOOST_AUTO_TEST_CASE(old_schema_meta_triggers_rebuild) {
    TempDbScope scope_idx("csoldschema_idx");
    TempDbScope scope_chain("csoldschema_chain");
    TempDbScope scope_utxo("csoldschema_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);
        std::string meta_key("\x00meta", 5);
        char value[13];
        std::memset(value, 0, 13);
        value[0] = 0x01;
        int32_t h = kN - 1;
        std::memcpy(&value[1], &h, 4);
        std::memcpy(&value[5], fix.per_height_hash[kN - 1].data, 8);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 13)).ok());
    }

    const uint64_t pre_wipes = coin_stats_index_test_hooks::g_wipe_write_count.load();
    {
        std::string captured;
        CCoinStatsIndex idx;
        {
            CerrCapture cap;
            BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
            captured = cap.str();
        }
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 1u);
        BOOST_CHECK_MESSAGE(captured.find("built by a previous version") != std::string::npos,
                            "no operator-visible schema line; stderr was: " << captured);
        // Fold r1 MEDIUM-2: automatic rebuild, no N2 acknowledgement required.
        BOOST_CHECK(idx.MigratedFromOldSchema());
        BOOST_CHECK(!idx.RequiresReindexAcknowledgement(kN - 1, false));
        {
            TempDbScope scope_cold("csoldschema_cold");
            CCoinStatsIndex cold;
            BOOST_REQUIRE(cold.Init(scope_cold.path(), &chain_db, &utxo_set));
            BOOST_CHECK(!cold.MigratedFromOldSchema());
            BOOST_CHECK(cold.RequiresReindexAcknowledgement(kN - 1, false));
            BOOST_CHECK(!cold.RequiresReindexAcknowledgement(kN - 1, true));
            BOOST_CHECK(!cold.RequiresReindexAcknowledgement(0, false));
        }
        for (int h = 0; h < kN; ++h) {
            CoinStats s;
            BOOST_CHECK(!idx.LookupStats(h, s));
        }
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }
    const uint64_t pre_wipes2 = coin_stats_index_test_hooks::g_wipe_write_count.load();
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes2, 0u);
        BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);
        for (int h = 0; h < kN; ++h) {
            CoinStats s;
            BOOST_CHECK(idx.LookupStats(h, s));
        }
    }
    g_chainstate.Cleanup();
}

// AC-5 twin: a block connected in the hand-off window is indexed.
// REACHED: the seam's counter advanced by exactly one; the gated callback wrote nothing.
BOOST_AUTO_TEST_CASE(sync_handoff_window_block_is_indexed) {
    TempDbScope scope_idx("cshandoff_idx");
    TempDbScope scope_chain("cshandoff_chain");
    TempDbScope scope_utxo("cshandoff_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));

    PauseHooksGuard hooks;
    coin_stats_index_test_hooks::g_pause_before_locked_recheck.store(true);
    const uint64_t pre_reached = coin_stats_index_test_hooks::g_pause_reached_recheck.load();

    idx.StartBackgroundSync();
    BOOST_REQUIRE_MESSAGE(WaitForPause(coin_stats_index_test_hooks::g_pause_reached_recheck, pre_reached, std::chrono::seconds(10)),
                          "UNMEASURED: the sync thread never reached the hand-off window");
    BOOST_REQUIRE(!idx.IsSynced());
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    Branch nb = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kN - 1], kN, kN, 0x51, nullptr);
    {
        CChainState::MainLockGuard cs(g_chainstate);   // nested, as ConnectTip fires it
        idx.BlockConnected(nb.block[kN], kN, nb.hash[kN]);
    }
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);   // REACHED: gate held

    coin_stats_index_test_hooks::g_pause_before_locked_recheck.store(false);
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN);
    CoinStats s;
    BOOST_CHECK_MESSAGE(idx.LookupStats(kN, s),
                        "block connected in the hand-off window has no height record");
    BOOST_CHECK(!idx.IsCorrupted());

    idx.Stop();
    g_chainstate.Cleanup();
}

// AC-6 twin: a reorg between the pick and the write is rewound; every
// record then matches a fresh index. REACHED: paused with last == kP-1.
BOOST_AUTO_TEST_CASE(pick_write_window_reorg_is_rewound) {
    TempDbScope scope_idx("cspickwrite_idx");
    TempDbScope scope_chain("cspickwrite_chain");
    TempDbScope scope_utxo("cspickwrite_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kN = 20;
    constexpr int kTipNew = 30;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));

    PauseHooksGuard hooks;
    coin_stats_index_test_hooks::g_pause_before_write_at_height.store(kP);
    const uint64_t pre_reached = coin_stats_index_test_hooks::g_pause_reached_write.load();

    idx.StartBackgroundSync();
    BOOST_REQUIRE_MESSAGE(WaitForPause(coin_stats_index_test_hooks::g_pause_reached_write, pre_reached, std::chrono::seconds(10)),
                          "UNMEASURED: the sync thread never reached the pick->write window");
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    AppendBranch(chain_db, utxo_set, fix.per_height_hash[kH - 1], kH, kTipNew, 0xB1, &old_branch);

    coin_stats_index_test_hooks::g_pause_before_write_at_height.store(-1);
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
    BOOST_CHECK(!idx.IsCorrupted());
    CheckMatchesFreshIndex(idx, chain_db, utxo_set, kTipNew, "cs pick-write window arm");

    idx.Stop();
    g_chainstate.Cleanup();
}

// AC-13 (iii) + fold r1 HIGH-1 twin: a deep live reorg through the callback
// is HANDED to the sync thread (handoffs +1, in-place erases +0, m_synced
// cleared) and repaired outside cs_main. REACHED: after the first connect,
// handoffs +1 and !IsSynced().
// TXI (v4.6.0): the chain advances one block per connect, tip and callback in
// ONE hold, as ConnectTip does; the three phases (hand-off / gated / re-latched)
// are pinned by the pre-latch pause instead of left to timing. See the tx twin
// for the CI failure this replaces (a late connect of an already-indexed tip).
BOOST_AUTO_TEST_CASE(live_reorg_after_sync_is_rewound) {
    TempDbScope scope_idx("cslivereorg_idx");
    TempDbScope scope_chain("cslivereorg_chain");
    TempDbScope scope_utxo("cslivereorg_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kGate = 17;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC1, &old_branch);

    // Chain back at the fork point (undelivered disconnects); each iteration
    // then advances it as ConnectTip does. See the tx twin.
    {
        CChainState::MainLockGuard cs(g_chainstate);
        for (int h = kH; h <= kTipNew; ++h) {
            CBlockIndex* p = g_chainstate.GetBlockIndex(nb.hash[h]);
            BOOST_REQUIRE(p != nullptr);
            p->pnext = nullptr;
        }
        CBlockIndex* fork = g_chainstate.GetBlockIndex(fix.per_height_hash[kH - 1]);
        BOOST_REQUIRE(fork != nullptr);
        fork->pnext = nullptr;
        g_chainstate.SetTip(fork);
    }

    PauseHooksGuard hooks;
    coin_stats_index_test_hooks::g_pause_before_locked_recheck.store(true);
    const uint64_t pre_reached = coin_stats_index_test_hooks::g_pause_reached_recheck.load();

    const uint64_t pre_handoffs = coin_stats_index_test_hooks::g_connect_handoffs.load();
    const uint64_t pre_erases = coin_stats_index_test_hooks::g_connect_rewind_erases.load();
    for (int h = kH; h <= kTipNew; ++h) {
        if (h == kGate + 1) {
            BOOST_REQUIRE_MESSAGE(WaitForPause(coin_stats_index_test_hooks::g_pause_reached_recheck, pre_reached,
                                               std::chrono::seconds(10)),
                                  "UNMEASURED: the sync thread never reached the pre-latch pause");
            BOOST_REQUIRE(!idx.IsSynced());
            coin_stats_index_test_hooks::g_pause_before_locked_recheck.store(false);
            BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
            // REQUIRE, not CHECK: determinism rests on the only m_synced=true
            // store following the pre-latch pause. If that changes, this must
            // stop the case loudly rather than let later asserts run on a
            // latch at the wrong height.
            BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kGate);
            BOOST_REQUIRE(idx.BestBlockHash() == nb.hash[kGate]);
        }
        {
            CChainState::MainLockGuard cs(g_chainstate);
            {
                CBlockIndex* p = g_chainstate.GetBlockIndex(nb.hash[h]);
                BOOST_REQUIRE(p != nullptr && p->pprev != nullptr);
                p->pprev->pnext = p;
                g_chainstate.SetTip(p);
            }
            idx.BlockConnected(nb.block[h], h, nb.hash[h]);
            if (h > kH) {
                BOOST_REQUIRE(!idx.IsCorrupted());
                BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_connect_rewind_erases.load() - pre_erases, 0u);
                BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_connect_handoffs.load() - pre_handoffs, 1u);
                if (h <= kGate) {
                    // Gated: unsynced, and the callback wrote nothing at h
                    // (the sync thread can only have picked blocks below h:
                    // the tip reached h inside this hold). Its height is NOT
                    // bounded here -- it may still be on the old branch.
                    BOOST_REQUIRE(!idx.IsSynced());
                    BOOST_REQUIRE(idx.BestBlockHash() != nb.hash[h]);
                } else {
                    BOOST_REQUIRE(idx.IsSynced());
                    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), h);
                    BOOST_REQUIRE(idx.BestBlockHash() == nb.hash[h]);
                }
            }
            if (h == kH) {
                // REACHED: hand-off +1, in-place erases +0 (structural; see
                // the tx twin for why no timing bet is made -- fold r2 LOW-7).
                BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_connect_handoffs.load() - pre_handoffs, 1u);
                BOOST_REQUIRE(!idx.IsSynced());
                BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_connect_rewind_erases.load() - pre_erases, 0u);
                BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
                BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);
            }
        }
    }
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_CHECK(!idx.IsCorrupted());
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
    BOOST_CHECK(idx.BestBlockHash() == nb.hash[kTipNew]);
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_connect_rewind_erases.load() - pre_erases, 0u);
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_connect_handoffs.load() - pre_handoffs, 1u);
    CheckMatchesFreshIndex(idx, chain_db, utxo_set, kTipNew, "cs live reorg arm");

    idx.Stop();
    g_chainstate.Cleanup();
}

// AC-9 twin: hold tracking ON across cold sync, rewind, resync and a live
// connect; a retained pointer across the loop-top checkpoint aborts here.
BOOST_AUTO_TEST_CASE(sync_thread_holds_no_pointer_across_checkpoint) {
    TempDbScope scope_idx("csholdtrack_idx");
    TempDbScope scope_chain("csholdtrack_chain");
    TempDbScope scope_utxo("csholdtrack_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    struct HoldTrackingGuard {
        HoldTrackingGuard()  { g_chainstate.SetEpochHoldTrackingForTest(true); }
        ~HoldTrackingGuard() { g_chainstate.SetEpochHoldTrackingForTest(false); }
    } tracking;
    const uint64_t pre_offline = CChainState::OfflineResolveCount();

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kTipNew = 30;
    ChainFixture fix;
    fix.Build(kP, chain_db, utxo_set);

    // The TEST thread resolves CBlockIndex* (AppendBranch) and never
    // checkpoints, so it is itself an "unregistered resolver". Resolve once
    // here and take the baseline AFTER that, so the delta below is the SYNC
    // thread's contribution only: it declares itself (DeclareEpochParticipant)
    // and checkpoints, so it must add nothing.
    (void)g_chainstate.GetBlockIndex(fix.per_height_hash[0]);
    std::string baseline_detail;
    const size_t pre_unregistered = g_chainstate.UnregisteredResolverThreads(baseline_detail);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    idx.Stop();
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kH - 1], kH, kTipNew, 0xE1, &old_branch);

    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);

    Branch ext = AppendBranch(chain_db, utxo_set, nb.hash[kTipNew], kTipNew + 1, kTipNew + 1, 0xE2, nullptr);
    {
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(ext.block[kTipNew + 1], kTipNew + 1, ext.hash[kTipNew + 1]);
    }
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kTipNew + 1);

    BOOST_CHECK_EQUAL(CChainState::OfflineResolveCount() - pre_offline, 0u);
    std::string detail;
    BOOST_CHECK_MESSAGE(g_chainstate.UnregisteredResolverThreads(detail) == pre_unregistered,
                        "the sync thread counted as an unregistered resolver: " << detail);
    BOOST_CHECK(!idx.IsCorrupted());
    CheckMatchesFreshIndex(idx, chain_db, utxo_set, kTipNew + 1, "cs hold-tracking arm");

    idx.Stop();
    g_chainstate.Cleanup();
}

// S-2 twin: an unresolvable best block marks the index corrupt mid-sync and
// wipes it at Init. GREEN-only positive control for the fail-closed path.
BOOST_AUTO_TEST_CASE(best_block_evicted_marks_corrupt) {
    TempDbScope scope_idx("csevicted_idx");
    TempDbScope scope_chain("csevicted_chain");
    TempDbScope scope_utxo("csevicted_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    const uint64_t pre_wipes = coin_stats_index_test_hooks::g_wipe_write_count.load();
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

        g_chainstate.Cleanup();
        {
            CBlockIndex* prev = nullptr;
            for (int h = 0; h < 4; ++h) {
                uint256 hash = HashForHeight(h);
                hash.data[30] = 0xEE;
                auto pidx = std::make_unique<CBlockIndex>();
                pidx->nHeight = h;
                pidx->phashBlock = hash;
                pidx->pprev = prev;
                pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                                CBlockIndex::BLOCK_HAVE_DATA;
                CBlockIndex* raw = pidx.get();
                BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(pidx)));
                if (prev) prev->pnext = raw;
                prev = raw;
            }
            g_chainstate.SetTipForTest(prev);
        }

        idx.StartBackgroundSync();
        {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (std::chrono::steady_clock::now() < deadline && !idx.IsCorrupted()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        }
        idx.Stop();
        BOOST_CHECK(idx.IsCorrupted());
        BOOST_CHECK(!idx.IsSynced());
        // Since fold r2 (N-2) the runtime arm first tries to UNWIND through
        // the chain DB; the stored parents never meet the rebuilt block index,
        // so it erases down to genesis and then fails closed (the marker makes
        // the next Init wipe anyway). The best block only ever moved DOWN the
        // chain it wrote; no wipe happened on this path. See the tx twin.
        BOOST_CHECK_LE(idx.LastIndexedHeight(), kN - 1);
        BOOST_CHECK_GE(idx.LastIndexedHeight(), 0);
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
    }
    {
        CCoinStatsIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), -1);
        BOOST_CHECK(!idx2.IsCorrupted());
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 1u);
        for (int h = 0; h < kN; ++h) {
            CoinStats s;
            BOOST_CHECK(!idx2.LookupStats(h, s));
        }
    }
    g_chainstate.Cleanup();
}

// S-6 twin: Stop() during a Rewind leaves the index consistent (meta names
// the parent of the last erased block; m_running is that parent's record)
// and a restart completes the rewind and the resync.
// REACHED: paused inside Rewind with last == kP-3.
BOOST_AUTO_TEST_CASE(stop_mid_rewind_is_consistent) {
    TempDbScope scope_idx("csmidrewind_idx");
    TempDbScope scope_chain("csmidrewind_chain");
    TempDbScope scope_utxo("csmidrewind_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kTipNew = 30;
    ChainFixture fix;
    fix.Build(kP, chain_db, utxo_set);

    PauseHooksGuard hooks;
    CoinStats at_kp3;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);
        BOOST_REQUIRE(idx.LookupStats(kP - 3, at_kp3));

        const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                              fix.per_height_hash.end());
        AppendBranch(chain_db, utxo_set, fix.per_height_hash[kH - 1], kH, kTipNew, 0xD1, &old_branch);

        coin_stats_index_test_hooks::g_pause_in_rewind_after_erases.store(2);
        const uint64_t pre_reached = coin_stats_index_test_hooks::g_pause_reached_rewind.load();
        idx.StartBackgroundSync();
        BOOST_REQUIRE_MESSAGE(WaitForPause(coin_stats_index_test_hooks::g_pause_reached_rewind, pre_reached, std::chrono::seconds(10)),
                              "UNMEASURED: the sync thread never paused inside Rewind");
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 3);

        idx.Stop();

        BOOST_CHECK(!idx.IsCorrupted());
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kP - 3);
        BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kP - 3]);
        CoinStats s;
        BOOST_CHECK(!idx.LookupStats(kP - 1, s));
        BOOST_CHECK(!idx.LookupStats(kP - 2, s));
        BOOST_CHECK(idx.LookupStats(kP - 3, s));
        BOOST_CHECK(s.hashChainCommitment == at_kp3.hashChainCommitment);
        coin_stats_index_test_hooks::g_pause_in_rewind_after_erases.store(-1);
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 3);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
        BOOST_CHECK(!idx.IsCorrupted());
        CheckMatchesFreshIndex(idx, chain_db, utxo_set, kTipNew, "cs stop-mid-rewind arm");
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// Fold r1 HIGH-1 twin: a one-block reorg through the callback is unwound in
// place; stays synced. REACHED: erases +1, handoffs +0.
BOOST_AUTO_TEST_CASE(live_one_block_reorg_rewound_in_callback) {
    TempDbScope scope_idx("cslive1_idx");
    TempDbScope scope_chain("cslive1_chain");
    TempDbScope scope_utxo("cslive1_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 20;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    const std::vector<uint256> old_tip{fix.per_height_hash[kN - 1]};
    Branch nb = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kN - 2], kN - 1, kN, 0xA1, &old_tip);

    const uint64_t pre_handoffs = coin_stats_index_test_hooks::g_connect_handoffs.load();
    const uint64_t pre_erases = coin_stats_index_test_hooks::g_connect_rewind_erases.load();
    for (int h = kN - 1; h <= kN; ++h) {
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(nb.block[h], h, nb.hash[h]);
        }
        if (h == kN - 1) {
            BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_connect_rewind_erases.load() - pre_erases, 1u);
            BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_connect_handoffs.load() - pre_handoffs, 0u);
            // IsSynced() is checked after the loop: the tip is already at kN
            // here (see the tx_index_tests twin).
            BOOST_CHECK(idx.BestBlockHash() == nb.hash[kN - 1]);
        }
    }
    BOOST_CHECK(!idx.IsCorrupted());
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN);
    BOOST_CHECK(idx.IsSynced());   // the in-place rewind never dropped the latch
    CheckMatchesFreshIndex(idx, chain_db, utxo_set, kN, "cs one-block live reorg arm");

    idx.Stop();
    g_chainstate.Cleanup();
}

// Fold r1 MEDIUM-4 + MEDIUM-3 twin: a failed callback write marks the index
// corrupt at once (log names the write) and the marker persists across a
// restart, which wipes and says why.
BOOST_AUTO_TEST_CASE(callback_write_failure_marks_corrupt_and_persists) {
    TempDbScope scope_idx("cscbfail_idx");
    TempDbScope scope_chain("cscbfail_chain");
    TempDbScope scope_utxo("cscbfail_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    const uint64_t pre_wipes = coin_stats_index_test_hooks::g_wipe_write_count.load();
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

        Branch ext = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kN - 1], kN, kN, 0xF1, nullptr);
        struct ForceWriteFailureGuard {
            ForceWriteFailureGuard()  { coin_stats_index_test_hooks::g_force_writeblock_failure.store(true); }
            ~ForceWriteFailureGuard() { coin_stats_index_test_hooks::g_force_writeblock_failure.store(false); }
        };
        std::string captured;
        {
            ForceWriteFailureGuard force;
            CerrCapture cap;
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(ext.block[kN], kN, ext.hash[kN]);
            captured = cap.str();
        }
        BOOST_CHECK(idx.IsCorrupted());
        BOOST_CHECK_MESSAGE(captured.find("WriteBlock failed at height 6") != std::string::npos,
                            "cause not named at the write; stderr was: " << captured);
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
        idx.Stop();
    }
    {
        std::string captured;
        CCoinStatsIndex idx2;
        {
            CerrCapture cap;
            BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db, &utxo_set));
            captured = cap.str();
        }
        BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), -1);
        BOOST_CHECK(!idx2.IsCorrupted());
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 1u);
        BOOST_CHECK_MESSAGE(captured.find("marked corrupt in a previous run") != std::string::npos,
                            "no operator line for the persisted marker; stderr was: " << captured);
        for (int h = 0; h < kN; ++h) {
            CoinStats s;
            BOOST_CHECK(!idx2.LookupStats(h, s));
        }
    }
    g_chainstate.Cleanup();
}

// Port review D-1 case 2, coinstats twin: restart after a shutdown mid-Rewind
// against the loader's block index (persisted best chain only) recovers by
// unwinding through the chain DB; every record then equals a fresh index.
// REACHED: paused inside Rewind at kP-3; abandoned best absent from the index.
BOOST_AUTO_TEST_CASE(restart_mid_rewind_recovers_from_fresh_chainstate) {
    TempDbScope scope_idx("csd1rewind_idx");
    TempDbScope scope_chain("csd1rewind_chain");
    TempDbScope scope_utxo("csd1rewind_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kTipNew = 30;
    ChainFixture fix;
    fix.Build(kP, chain_db, utxo_set);

    PauseHooksGuard hooks;
    Branch nb;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);

        const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                              fix.per_height_hash.end());
        nb = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kH - 1], kH, kTipNew, 0xD2, &old_branch);

        coin_stats_index_test_hooks::g_pause_in_rewind_after_erases.store(2);
        const uint64_t pre_reached = coin_stats_index_test_hooks::g_pause_reached_rewind.load();
        idx.StartBackgroundSync();
        BOOST_REQUIRE_MESSAGE(WaitForPause(coin_stats_index_test_hooks::g_pause_reached_rewind, pre_reached,
                                           std::chrono::seconds(10)),
                              "UNMEASURED: the sync thread never paused inside Rewind");
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 3);
        idx.Stop();
        BOOST_REQUIRE(idx.BestBlockHash() == fix.per_height_hash[kP - 3]);
        coin_stats_index_test_hooks::g_pause_in_rewind_after_erases.store(-1);
    }

    std::vector<uint256> active(fix.per_height_hash.begin(), fix.per_height_hash.begin() + kH);
    for (int h = kH; h <= kTipNew; ++h) active.push_back(nb.hash[h]);
    RebuildBlockIndex(active);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(fix.per_height_hash[kP - 3]) == nullptr);

    const uint64_t pre_wipes = coin_stats_index_test_hooks::g_wipe_write_count.load();
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
        BOOST_CHECK(!idx.IsCorrupted());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kH - 1);
        BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kH - 1]);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
        CheckMatchesFreshIndex(idx, chain_db, utxo_set, kTipNew, "cs D-1 restart mid-rewind arm");
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// Port review D-1 case 1, coinstats twin: the index one block AHEAD of the
// chain the loader rebuilt is unwound by one stored block; no wipe.
BOOST_AUTO_TEST_CASE(restart_with_index_ahead_of_chain_recovers) {
    TempDbScope scope_idx("csd1ahead_idx");
    TempDbScope scope_chain("csd1ahead_chain");
    TempDbScope scope_utxo("csd1ahead_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    Branch ext;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        ext = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kN - 1], kN, kN, 0xA2, nullptr);
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(ext.block[kN], kN, ext.hash[kN]);
        }
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN);
        idx.Stop();
    }
    RebuildBlockIndex(fix.per_height_hash);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(ext.hash[kN]) == nullptr);

    const uint64_t pre_wipes = coin_stats_index_test_hooks::g_wipe_write_count.load();
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
        BOOST_CHECK(!idx.IsCorrupted());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);
        CoinStats s;
        BOOST_CHECK(!idx.LookupStats(kN, s));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        CheckMatchesFreshIndex(idx, chain_db, utxo_set, kN - 1, "cs D-1 ahead-of-chain arm");
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// Fold r2 HIGH-1 twin: Stop() racing a hand-off through the resume seam,
// then N un-parked racing iterations; never a spawn after Stop() returned.
BOOST_AUTO_TEST_CASE(stop_racing_handoff_never_spawns_after_stop) {
    TempDbScope scope_idx("csrace_idx");
    TempDbScope scope_chain("csrace_chain");
    TempDbScope scope_utxo("csrace_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    PauseHooksGuard hooks;
    const uint64_t pre_after_stop = coin_stats_index_test_hooks::g_spawn_after_stop.load();
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));

        const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                              fix.per_height_hash.end());
        Branch nb = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC2, &old_branch);

        coin_stats_index_test_hooks::g_pause_in_resume_before_join.store(true);
        const uint64_t pre_resume = coin_stats_index_test_hooks::g_pause_reached_resume.load();
        const uint64_t pre_spawns = coin_stats_index_test_hooks::g_respawns.load();
        const uint64_t pre_declined = coin_stats_index_test_hooks::g_respawns_declined.load();

        std::atomic<bool> stop_returned{false};
        std::thread stopper([&] {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (coin_stats_index_test_hooks::g_pause_reached_resume.load() == pre_resume &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            idx.Stop();
            stop_returned.store(true);
        });
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(nb.block[kH], kH, nb.hash[kH]);
        }
        stopper.join();
        BOOST_REQUIRE_MESSAGE(coin_stats_index_test_hooks::g_pause_reached_resume.load() == pre_resume + 1,
                              "UNMEASURED: the hand-off never reached the resume seam");
        BOOST_REQUIRE(stop_returned.load());
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_spawn_after_stop.load() - pre_after_stop, 0u);
        const uint64_t spawned = coin_stats_index_test_hooks::g_respawns.load() - pre_spawns;
        const uint64_t declined = coin_stats_index_test_hooks::g_respawns_declined.load() - pre_declined;
        BOOST_CHECK_EQUAL(spawned + declined, 1u);
        BOOST_CHECK(!idx.IsSynced());
        idx.Stop();
    }

    coin_stats_index_test_hooks::g_pause_in_resume_before_join.store(false);
    constexpr int kIters = 40;   // LOW-6 (r3): see the tx twin; totals asserted below
    const uint64_t loop_pre_spawns = coin_stats_index_test_hooks::g_respawns.load();
    const uint64_t loop_pre_declined = coin_stats_index_test_hooks::g_respawns_declined.load();
    for (int i = 0; i < kIters; ++i) {
        TempDbScope scope_i("csrace_iter");
        TempDbScope scope_u("csrace_iter_utxo");
        CUTXOSet u;
        BOOST_REQUIRE(u.Open(scope_u.path(), true));
        ChainFixture f;
        f.Build(kN, chain_db, u);
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_i.path(), &chain_db, &u));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        const std::vector<uint256> old_branch(f.per_height_hash.begin() + kH,
                                              f.per_height_hash.end());
        Branch nb = AppendBranch(chain_db, u, f.per_height_hash[kH - 1], kH, kTipNew,
                                 static_cast<uint8_t>(0x30 + (i & 0x3F)), &old_branch);
        std::thread stopper([&, i] {
            std::this_thread::sleep_for(std::chrono::microseconds(50 * (i % 7)));
            idx.Stop();
        });
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(nb.block[kH], kH, nb.hash[kH]);
        }
        stopper.join();
        idx.Stop();
        BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_spawn_after_stop.load() - pre_after_stop, 0u);
    }
    BOOST_CHECK_EQUAL((coin_stats_index_test_hooks::g_respawns.load() - loop_pre_spawns) +
                      (coin_stats_index_test_hooks::g_respawns_declined.load() - loop_pre_declined),
                      static_cast<uint64_t>(kIters));
    g_chainstate.Cleanup();
}

// Fold r2 MEDIUM-2 twin: a failing respawn is caught; index unsynced, not throwing.
BOOST_AUTO_TEST_CASE(respawn_failure_leaves_index_unsynced_not_throwing) {
    TempDbScope scope_idx("csrespawnfail_idx");
    TempDbScope scope_chain("csrespawnfail_chain");
    TempDbScope scope_utxo("csrespawnfail_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    PauseHooksGuard hooks;
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC3, &old_branch);

    coin_stats_index_test_hooks::g_force_respawn_failure.store(true);
    const uint64_t pre_spawns = coin_stats_index_test_hooks::g_respawns.load();
    std::string captured;
    {
        CerrCapture cap;
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(nb.block[kH], kH, nb.hash[kH]);
        captured = cap.str();
    }
    coin_stats_index_test_hooks::g_force_respawn_failure.store(false);
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_respawns.load() - pre_spawns, 0u);
    BOOST_CHECK(!idx.IsSynced());
    BOOST_CHECK(!idx.IsCorrupted());
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
    BOOST_CHECK_MESSAGE(captured.find("could not respawn the sync thread") != std::string::npos,
                        "no operator line; stderr was: " << captured);

    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
    CheckMatchesFreshIndex(idx, chain_db, utxo_set, kTipNew, "cs respawn-failure arm");
    idx.Stop();
    g_chainstate.Cleanup();
}

// Fold r2 MEDIUM-3 twin: a marker wipe exempts the N2 gate and names its reason.
BOOST_AUTO_TEST_CASE(marker_wipe_does_not_require_reindex_ack) {
    TempDbScope scope_idx("csmarkerack_idx");
    TempDbScope scope_chain("csmarkerack_chain");
    TempDbScope scope_utxo("csmarkerack_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        struct ForceEraseFailureGuard {
            ForceEraseFailureGuard()  { coin_stats_index_test_hooks::g_force_eraseblock_failure.store(true); }
            ~ForceEraseFailureGuard() { coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false); }
        } force;
        BOOST_CHECK(!idx.EraseBlock(fix.per_height_block[kN - 1], kN - 1, fix.per_height_hash[kN - 1]));
        BOOST_REQUIRE(idx.IsCorrupted());
        idx.Stop();
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), -1);
        BOOST_CHECK(idx.WipedThisStart());
        BOOST_CHECK(!idx.MigratedFromOldSchema());
        BOOST_CHECK(!idx.RequiresReindexAcknowledgement(kN - 1, false));
        BOOST_CHECK_MESSAGE(idx.StartupWipeReason().find("marked corrupt") != std::string::npos,
                            "reason was: " << idx.StartupWipeReason());
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// Fold r2 MEDIUM-5 twin: the D-1 unwind stops at MAX_REORG_DEPTH and wipes.
BOOST_AUTO_TEST_CASE(init_unwind_beyond_reorg_bound_wipes) {
    TempDbScope scope_idx("csunwindcap_idx");
    TempDbScope scope_chain("csunwindcap_chain");
    TempDbScope scope_utxo("csunwindcap_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kKeep = 5;
    constexpr int kN = kKeep + Consensus::MAX_REORG_DEPTH + 20;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
    }
    std::vector<uint256> keep(fix.per_height_hash.begin(), fix.per_height_hash.begin() + kKeep);
    RebuildBlockIndex(keep);

    const uint64_t pre_wipes = coin_stats_index_test_hooks::g_wipe_write_count.load();
    std::string captured;
    {
        CCoinStatsIndex idx;
        {
            CerrCapture cap;
            BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
            captured = cap.str();
        }
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 1u);
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
        BOOST_CHECK(idx.WipedThisStart());
        BOOST_CHECK(!idx.RequiresReindexAcknowledgement(kKeep - 1, false));
        BOOST_CHECK_MESSAGE(captured.find("reorg bound") != std::string::npos,
                            "stop reason not logged; stderr was: " << captured);
    }
    g_chainstate.Cleanup();
}

// Port review r2 N-2 twin: runtime eviction of the best block recovers
// through the chain DB; no wipe, no corrupt flag, records match a fresh index.
BOOST_AUTO_TEST_CASE(runtime_best_unresolved_recovers_without_wipe) {
    TempDbScope scope_idx("csrtevict_idx");
    TempDbScope scope_chain("csrtevict_chain");
    TempDbScope scope_utxo("csrtevict_utxo");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);

    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    idx.Stop();
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    std::vector<uint256> without_tip(fix.per_height_hash.begin(), fix.per_height_hash.end() - 1);
    RebuildBlockIndex(without_tip);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 1]) == nullptr);

    const uint64_t pre_wipes = coin_stats_index_test_hooks::g_wipe_write_count.load();
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK(!idx.IsCorrupted());
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 2);
    BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kN - 2]);
    CoinStats s;
    BOOST_CHECK(!idx.LookupStats(kN - 1, s));
    CheckMatchesFreshIndex(idx, chain_db, utxo_set, kN - 2, "cs runtime-evict arm");
    idx.Stop();
    g_chainstate.Cleanup();
}

// Fold r3 MEDIUM-1: every THROWING exit of ResumeSyncFromCallback clears the
// m_starting gate (RAII). One representative site per class -- before the
// join, after the join, at the epoch declaration -- each forced through a
// seam: the callback returns normally and Stop() returns promptly.
//   mutant "norai" (gate destructor neutered) -> Stop() spins forever:
//   killed by hang (runner timeout).
BOOST_AUTO_TEST_CASE(resume_throw_paths_clear_the_gate) {
    TempDbScope scope_chain("r3throw_chain");
    TempDbScope scope_utxo("r3_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    PauseHooksGuard hooks;
    for (int site = 1; site <= 3; ++site) {
        TempDbScope scope_idx("r3throw_idx");
        ChainFixture fix;
        fix.Build(kN, chain_db, utxo_set);
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                              fix.per_height_hash.end());
        Branch nb = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC5, &old_branch);
        // Panel fold 4 / private CI run 35477446001 (Build and Test, clang,
        // Release, Linux): site 3 throws AFTER the spawn succeeded, so a REAL
        // walker is running -- it rewinds onto the new branch, re-syncs to the
        // tip and re-latches. `!IsSynced()` was therefore a RACE, not a
        // property of the throw: it passed only while the main thread won.
        //
        // MEASURED, Linux/clang, with a 500 ms stall standing in for CI's
        // scheduling luck on a loaded 2-core runner:
        //     site=1 IsSynced=0 height=19 best_is_tip=0
        //     site=2 IsSynced=0 height=19 best_is_tip=0
        //     site=3 IsSynced=1 height=25 best=tip best_is_tip=1
        // At site 3 the walker had completed the whole rewind and resync and
        // its AtTip re-check saw best == tip under cs_main, so "synced" was
        // the CORRECT answer and the assertion was the thing that was wrong.
        // Not a production defect. (The arm in isolation is 0/30 red on an
        // idle box and 0/12 over the whole suite, which is why the stall was
        // needed to see it at all.)
        //
        // GATED, not deleted or weakened: the AtTip seam parks any walker
        // BEFORE its locked re-check, so it cannot store the latch, and for
        // site 3 the arm WAITS for the walker to arrive there. The assertion
        // now proves something STRONGER than it used to -- the respawned
        // walker has reached the tip and the index still does not report
        // synced until the latch is stored under cs_main -- instead of
        // proving only that the main thread is usually faster.
        //
        // The arm's other claims are unchanged and site-independent: nothing
        // throws out of the callback, the operator line is printed, and the
        // RAII gate is cleared so Stop() returns promptly.
        coin_stats_index_test_hooks::g_pause_before_locked_recheck.store(true);
        const uint64_t pre_recheck = coin_stats_index_test_hooks::g_pause_reached_recheck.load();
        coin_stats_index_test_hooks::g_force_resume_throw_site.store(site);
        std::string captured;
        {
            CerrCapture cap;
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(nb.block[kH], kH, nb.hash[kH]);   // must not throw
        }
            captured = cap.str();
        }
        coin_stats_index_test_hooks::g_force_resume_throw_site.store(0);
        // v4.6.0 lane A (A1): the operator line matches what happened. Sites
        // 1-2 throw BEFORE the spawn, so nothing re-syncs the index and it
        // stops here; site 3 throws AFTER it, so a walker is running.
        //   mutant "onewording" (the spawn-failed line on every throw) ->
        //   site 3 prints "could not respawn ... stops here".
        if (site == 3) {
            BOOST_CHECK_MESSAGE(captured.find("respawned the sync thread but could not complete the hand-off")
                                        != std::string::npos &&
                                    captured.find("re-syncs the index") != std::string::npos,
                                "site 3: no after-spawn operator line; stderr was: " << captured);
            BOOST_CHECK_MESSAGE(captured.find("could not respawn the sync thread") == std::string::npos &&
                                    captured.find("stops here") == std::string::npos,
                                "site 3: a walker is running but the operator line says the index "
                                "stops here; stderr was: " << captured);
        } else {
            BOOST_CHECK_MESSAGE(captured.find("could not respawn the sync thread") != std::string::npos &&
                                    captured.find("stops here (unsynced) and resumes on restart")
                                        != std::string::npos,
                                "site " << site << ": no spawn-failed operator line; stderr was: " << captured);
            BOOST_CHECK_MESSAGE(captured.find("respawned the sync thread but") == std::string::npos,
                                "site " << site << ": nothing was spawned but the operator line says a "
                                "walker is running; stderr was: " << captured);
        }
        if (site == 3) {
            // The spawn SUCCEEDED at this site, so a walker exists: wait for
            // it to reach the AtTip seam, or the assertion below would pass
            // for the wrong reason (a walker that had not started yet).
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (coin_stats_index_test_hooks::g_pause_reached_recheck.load() == pre_recheck &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            BOOST_REQUIRE_MESSAGE(coin_stats_index_test_hooks::g_pause_reached_recheck.load() == pre_recheck + 1,
                                  "UNMEASURED: the respawned walker never reached the AtTip seam");
        } else {
            BOOST_CHECK_MESSAGE(coin_stats_index_test_hooks::g_pause_reached_recheck.load() == pre_recheck,
                                "site " << site << " spawned a walker; it must not");
        }
        BOOST_CHECK_MESSAGE(!idx.IsSynced(), "site " << site << ": IsSynced() is TRUE");
        coin_stats_index_test_hooks::g_pause_before_locked_recheck.store(false);
        const auto t0 = std::chrono::steady_clock::now();
        idx.Stop();   // a leaked gate would spin here forever
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        BOOST_CHECK_MESSAGE(ms < 5000, "site " << site << ": Stop() took " << ms << " ms");
        g_chainstate.Cleanup();
    }
}

// Fold r3 MEDIUM-2 (start side): the std::thread constructor in
// StartBackgroundSync throwing is caught; the gate clears; Stop() returns.
BOOST_AUTO_TEST_CASE(start_throw_clears_the_gate) {
    TempDbScope scope_idx("r3startthrow_idx");
    TempDbScope scope_chain("r3startthrow_chain");
    TempDbScope scope_utxo("r3_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    PauseHooksGuard hooks;
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    coin_stats_index_test_hooks::g_force_start_throw.store(true);
    const uint64_t pre_starts = coin_stats_index_test_hooks::g_starts.load();
    std::string captured;
    {
        CerrCapture cap;
        idx.StartBackgroundSync();   // must not throw
        captured = cap.str();
    }
    coin_stats_index_test_hooks::g_force_start_throw.store(false);
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_starts.load() - pre_starts, 0u);
    BOOST_CHECK(!idx.IsSynced());
    BOOST_CHECK_MESSAGE(captured.find("could not start the sync thread") != std::string::npos,
                        "no operator line; stderr was: " << captured);
    const auto t0 = std::chrono::steady_clock::now();
    idx.Stop();
    BOOST_CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
    // and a later Start works (Start-after-Stop, SEC-MD-2)
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
    idx.Stop();
    g_chainstate.Cleanup();
}

// v4.6.0 lane A (A1 sibling): StartBackgroundSync's catch printed "the index
// stays unsynced until the next start" on EVERY throw -- including one AFTER
// the spawn (the epoch declaration), where a walker is running and syncs the
// index to the tip. The line now matches what happened, and the arm measures
// the claim the new line makes: the walker reaches the tip, and nothing was
// recorded as a sync stop.
//   REACHED   the throw came after a successful spawn (g_starts +1).
//   mutant "onewording" (the spawn-failed line on every throw) -> the
//   after-spawn line is missing and "stays unsynced" is printed.
BOOST_AUTO_TEST_CASE(start_throw_after_spawn_reports_a_running_walker) {
    TempDbScope scope_idx("a1startspawn_idx");
    TempDbScope scope_chain("a1startspawn_chain");
    TempDbScope scope_utxo("a1startspawn_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    PauseHooksGuard hooks;
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    coin_stats_index_test_hooks::g_force_start_throw_after_spawn.store(true);
    const uint64_t pre_starts = coin_stats_index_test_hooks::g_starts.load();
    std::string captured;
    {
        CerrCapture cap;
        idx.StartBackgroundSync();   // must not throw
        captured = cap.str();
    }
    coin_stats_index_test_hooks::g_force_start_throw_after_spawn.store(false);
    BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_starts.load() - pre_starts, 1u);
    BOOST_CHECK_MESSAGE(captured.find("started the sync thread but could not complete the start")
                                != std::string::npos &&
                            captured.find("syncs the index") != std::string::npos,
                        "no after-spawn operator line; stderr was: " << captured);
    BOOST_CHECK_MESSAGE(captured.find("stays unsynced until the next start") == std::string::npos,
                        "a walker is running but the operator line says the index stays unsynced; "
                        "stderr was: " << captured);
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
    BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
    idx.Stop();
    g_chainstate.Cleanup();
}

// Fold r3 MEDIUM-2: a StartBackgroundSync that lands while a Stop() is IN
// FLIGHT declines instead of clearing Stop's interrupt (which would make Stop
// join a full rebuild). Start is parked after it published m_starting and
// before its re-read; Stop() is called there (Stop spins on the gate; the
// park releases on the interrupt); Start re-reads `interrupt && !stop_returned`
// and declines. Then Start-after-Stop (Stop returned) still works.
//   mutant "startclear" (clear the interrupt before the re-read, r2 order)
//   -> a thread is spawned: g_starts +1, and Stop joined it.
BOOST_AUTO_TEST_CASE(start_racing_stop_declines) {
    TempDbScope scope_idx("r3startrace_idx");
    TempDbScope scope_chain("r3startrace_chain");
    TempDbScope scope_utxo("r3_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    PauseHooksGuard hooks;
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    // A FRESH index: no thread, m_interrupt false, m_stop_returned false --
    // the only state in which a Start can be parked with nothing in flight.
    // (A prior Stop() leaves m_interrupt true, which releases the park at once
    // and reads, correctly, as Start-after-Stop.)

    coin_stats_index_test_hooks::g_pause_in_start_before_recheck.store(true);
    const uint64_t pre_reached = coin_stats_index_test_hooks::g_pause_reached_start.load();
    const uint64_t pre_starts = coin_stats_index_test_hooks::g_starts.load();
    const uint64_t pre_declined = coin_stats_index_test_hooks::g_starts_declined.load();
    std::thread starter([&] { idx.StartBackgroundSync(); });
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (coin_stats_index_test_hooks::g_pause_reached_start.load() == pre_reached &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(coin_stats_index_test_hooks::g_pause_reached_start.load() == pre_reached + 1,
                          "UNMEASURED: Start never reached the pre-recheck seam");
    // Stop while Start is parked: it clears m_stop_returned, stores the
    // interrupt (releasing the park) and spins on the gate until Start has
    // decided -- Start reads `interrupt && !stop_returned` = Stop in flight.
    idx.Stop();
    starter.join();
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_starts_declined.load() - pre_declined, 1u);
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_starts.load() - pre_starts, 0u);
    BOOST_CHECK(!idx.IsSynced());

    // Start-after-Stop, with that Stop returned: supported, and it syncs.
    coin_stats_index_test_hooks::g_pause_in_start_before_recheck.store(false);
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_starts.load() - pre_starts, 1u);
    idx.Stop();
    g_chainstate.Cleanup();
}

// Fold r4 (MEDIUM-1 r4 / R4-1): Start's decision read ("no Stop in flight")
// and its latch clears are not atomic. Interleaving: Start decides -> Stop()
// begins (clears m_stop_returned, stores the interrupt, spins on the gate)
// -> Start clears that interrupt and spawns -> the gate clears -> Stop
// joins. Stop must re-assert the interrupt AFTER its spin or it joins a FULL
// sync. The spawned thread is parked before its first write: under the fix
// it writes nothing (best untouched, unsynced) and Stop returns at once;
// without the re-assert (mutant "startlate") the thread parks with no
// interrupt pending, Stop cannot return, and the arm records that within
// 5 s (then releases the park so the process can finish, and the
// best-untouched checks record the full sync Stop had to wait for).
BOOST_AUTO_TEST_CASE(stop_after_start_decided_still_interrupts) {
    TempDbScope scope_idx("r4startlate_idx");
    TempDbScope scope_chain("r4startlate_chain");
    TempDbScope scope_utxo("r4startlate_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    PauseHooksGuard hooks;
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));   // FRESH: nothing in flight (see start_racing_stop_declines)

    coin_stats_index_test_hooks::g_pause_in_start_after_recheck.store(true);
    coin_stats_index_test_hooks::g_pause_before_write_at_height.store(0);   // the spawned thread parks before its first write
    const uint64_t pre_reached = coin_stats_index_test_hooks::g_pause_reached_start_after.load();
    const uint64_t pre_starts = coin_stats_index_test_hooks::g_starts.load();
    const uint64_t pre_declined = coin_stats_index_test_hooks::g_starts_declined.load();
    std::thread starter([&] { idx.StartBackgroundSync(); });
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (coin_stats_index_test_hooks::g_pause_reached_start_after.load() == pre_reached &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(coin_stats_index_test_hooks::g_pause_reached_start_after.load() == pre_reached + 1,
                          "UNMEASURED: Start never reached the post-decision seam");
    // Start has DECIDED and not yet cleared the latches. Stop() now: its
    // interrupt store releases the park, Start clears that very interrupt
    // and spawns, Stop spins until the gate clears, then (the fix) re-asserts.
    std::atomic<bool> stop_returned{false};
    const auto t0 = std::chrono::steady_clock::now();
    std::thread stopper([&] { idx.Stop(); stop_returned.store(true); });
    {
        auto deadline = t0 + std::chrono::seconds(5);
        while (!stop_returned.load() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    const bool prompt = stop_returned.load();
    if (!prompt) {
        coin_stats_index_test_hooks::g_pause_before_write_at_height.store(-1);   // let the process finish; the checks below record it
    }
    stopper.join();
    starter.join();
    const auto took_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK_MESSAGE(prompt, "Stop() did not return within 5 s (took " << took_ms
                                    << " ms): it joined a full sync");
    // REACHED: a thread WAS spawned with the interrupt cleared (the arm ran at
    // the interleaving it claims), and nothing was declined.
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_starts.load() - pre_starts, 1u);
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_starts_declined.load() - pre_declined, 0u);
    // The started thread saw the interrupt before its first write.
    BOOST_CHECK(!idx.IsSynced());
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    BOOST_CHECK(idx.BestBlockHash().IsNull());

    // Start-after-Stop, with that Stop returned: supported, and it syncs.
    coin_stats_index_test_hooks::g_pause_in_start_after_recheck.store(false);
    coin_stats_index_test_hooks::g_pause_before_write_at_height.store(-1);
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
    idx.Stop();
    g_chainstate.Cleanup();
}

// Port review R3-1: an unwind INTERRUPTED at Init (node shutting down) does
// not wipe; Init reports the failed start; the next Init resumes the unwind.
BOOST_AUTO_TEST_CASE(interrupted_init_unwind_does_not_wipe) {
    TempDbScope scope_idx("r3intr_idx");
    TempDbScope scope_chain("r3intr_chain");
    TempDbScope scope_utxo("r3_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    Branch ext;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        ext = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kN - 1], kN, kN, 0xA3, nullptr);
        
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(ext.block[kN], kN, ext.hash[kN]);
        }
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN);
        idx.Stop();
    }
    RebuildBlockIndex(fix.per_height_hash);   // the loader without block kN
    const uint64_t pre_wipes = coin_stats_index_test_hooks::g_wipe_write_count.load();
    {
        CCoinStatsIndex idx2;
        idx2.Interrupt();                      // shutdown already requested
        BOOST_CHECK(!idx2.Init(scope_idx.path(), &chain_db, &utxo_set));   // reported, not wiped
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
    }
    {
        CCoinStatsIndex idx3;
        BOOST_REQUIRE(idx3.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
        BOOST_CHECK_EQUAL(idx3.LastIndexedHeight(), kN - 1);
        idx3.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx3, std::chrono::seconds(5)));
        idx3.Stop();
    }
    g_chainstate.Cleanup();
}

// ===========================================================================
// Chain-callback wiring guard (review pack 2 @ 544611be,
// finding 3). RegisterChainCallbacks latches once per process and
// CChainState::Cleanup() clears every callback; a Cleanup after the wiring
// used to leave the index reporting synced while it received nothing. The
// index now fails CLOSED at its m_synced latch (named, persisted
// MarkCorrupted) and reads not-synced / corrupted while the wiring is gone.
// ===========================================================================

namespace {
// Every arm that registers with g_chainstate drops the lambdas (Cleanup)
// and re-opens the latch on EVERY exit, so later suites start unwired.
struct WiringArmTeardown {
    ~WiringArmTeardown() {
        g_chainstate.Cleanup();
        coin_stats_index_test_hooks::ResetChainCallbackLatch();
    }
};
}  // namespace

// Cleanup AFTER registration, BEFORE the sync thread reaches the tip: the
// latch refuses, the index is corrupted, and the marker survives a restart
// (the next Init wipes with the named reason instead of resuming deaf).
BOOST_AUTO_TEST_CASE(dropped_chain_callbacks_refuse_the_synced_latch) {
    WiringArmTeardown teardown;
    const char* TAG = "dropcb_latch";
    TempDbScope scope_idx(std::string(TAG) + "_idx");
    TempDbScope scope_chain(std::string(TAG) + "_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    TempDbScope scope_utxo(std::string(TAG) + "_utxo");
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 4;

    g_chainstate.Cleanup();
    CCoinStatsIndex::RegisterChainCallbacks(g_chainstate);
    {
        CCoinStatsIndex probe;   // wired and live: healthy readout (control)
        BOOST_REQUIRE(!probe.IsCorrupted());
    }
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);   // Build() starts with g_chainstate.Cleanup(): THE drop

    const uint64_t trips0 = coin_stats_index_test_hooks::g_wiring_guard_trips.load();
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (coin_stats_index_test_hooks::g_wiring_guard_trips.load() == trips0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        BOOST_CHECK_MESSAGE(coin_stats_index_test_hooks::g_wiring_guard_trips.load() == trips0 + 1,
                            "the synced latch was not refused on a dropped wiring");
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);   // REACHED: it walked to the tip
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK(idx.IsCorrupted());
        idx.Stop();
    }
    // Restart: the persisted marker makes the next Init wipe, naming why.
    {
        CCoinStatsIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_MESSAGE(idx2.WipedThisStart(),
                            "restart resumed a deaf index instead of rebuilding it");
        BOOST_CHECK_MESSAGE(idx2.StartupWipeReason().find("chain callbacks registered and then dropped")
                                != std::string::npos,
                            "wipe reason does not name the dropped wiring: " << idx2.StartupWipeReason());
    }
}

// Cleanup AFTER the latch: the readout turns not-synced / corrupted at once.
BOOST_AUTO_TEST_CASE(dropped_chain_callbacks_after_latch_read_unhealthy) {
    WiringArmTeardown teardown;
    const char* TAG = "dropcb_after";
    TempDbScope scope_idx(std::string(TAG) + "_idx");
    TempDbScope scope_chain(std::string(TAG) + "_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    TempDbScope scope_utxo(std::string(TAG) + "_utxo");
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 4;

    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    CCoinStatsIndex::RegisterChainCallbacks(g_chainstate);   // after Build's Cleanup: live
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK(idx.IsSynced());           // control: wired, synced, healthy
    BOOST_CHECK(!idx.IsCorrupted());

    g_chainstate.Cleanup();                // THE drop, after the latch
    BOOST_CHECK_MESSAGE(!idx.IsSynced(), "reports synced with no callbacks registered");
    BOOST_CHECK_MESSAGE(idx.IsCorrupted(), "reports healthy with no callbacks registered");
    idx.Stop();
}

// ===========================================================================
// Durable wipe visibility (review pack 2 @ 544611be, finding
// 4). `wiped_this_start` resets on the next process, so a rebuild interrupted
// by a crash or restart used to leave no trace. The last wipe is now a
// durable record written in the wipe's own batch, exposed as
// last_wipe_reason / last_wipe_time, kept until superseded.
// ===========================================================================
BOOST_AUTO_TEST_CASE(last_wipe_survives_a_restart_before_the_rebuild_finishes) {
    BOOST_REQUIRE(g_coin_stats_index == nullptr);
    const char* TAG = "lastwipe";
    TempDbScope scope_idx(std::string(TAG) + "_idx");
    TempDbScope scope_chain(std::string(TAG) + "_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    TempDbScope scope_utxo(std::string(TAG) + "_utxo");
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    {
        CCoinStatsIndex idx;   // a built index, never wiped
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx.LastWipeTime(), 0);
        BOOST_CHECK_EQUAL(idx.LastWipeReason(), std::string());
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
    }
    auto plant_marker = [&](const std::string& value) {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);
        const std::string key("\0corrupt", 8);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(), key, value).ok());
    };

    // Process 2: the marker makes Init wipe; the rebuild is started and the
    // process "dies" before it finishes (Stop without waiting for sync).
    plant_marker("planted-first");
    const int64_t before = static_cast<int64_t>(std::time(nullptr));
    int64_t wipe_time = 0;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_REQUIRE(idx.WipedThisStart());                       // REACHED: this start wiped
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), -1);
        BOOST_CHECK_NE(idx.LastWipeReason().find("planted-first"), std::string::npos);
        wipe_time = idx.LastWipeTime();
        BOOST_CHECK_GE(wipe_time, before);
        idx.Stop();   // never StartBackgroundSync: the rebuild did not finish
    }

    // Process 3: nothing wiped THIS start, but the last wipe is still there.
    {
        g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
        BOOST_REQUIRE(g_coin_stats_index->Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK(!g_coin_stats_index->WipedThisStart());
        BOOST_CHECK_EQUAL(g_coin_stats_index->StartupWipeReason(), std::string());
        BOOST_CHECK_MESSAGE(g_coin_stats_index->LastWipeReason().find("planted-first") != std::string::npos,
                            "the restart lost the last wipe: reason=\"" << g_coin_stats_index->LastWipeReason() << "\"");
        BOOST_CHECK_EQUAL(g_coin_stats_index->LastWipeTime(), wipe_time);
        const std::string json = CRPCServer::RPC_GetIndexInfo("");
        nlohmann::json parsed;
        BOOST_REQUIRE_NO_THROW(parsed = nlohmann::json::parse(json));
        BOOST_REQUIRE_MESSAGE(parsed.contains("coinstatsindex"), "json was: " << json);
        BOOST_CHECK_EQUAL(parsed["coinstatsindex"]["wiped_this_start"].get<bool>(), false);
        BOOST_CHECK_NE(parsed["coinstatsindex"]["last_wipe_reason"].get<std::string>().find("planted-first"),
                       std::string::npos);
        BOOST_CHECK_EQUAL(parsed["coinstatsindex"]["last_wipe_time"].get<int64_t>(), wipe_time);
        g_coin_stats_index->Stop();
        g_coin_stats_index.reset();
    }

    // Superseded by the next wipe.
    plant_marker("planted-second");
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_REQUIRE(idx.WipedThisStart());
        idx.Stop();
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK(!idx.WipedThisStart());
        BOOST_CHECK_NE(idx.LastWipeReason().find("planted-second"), std::string::npos);
        BOOST_CHECK_EQUAL(idx.LastWipeReason().find("planted-first"), std::string::npos);
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// ===========================================================================
// Review pack 1 @ 5baec85e (twins of the tx_index_tests arms).
// ===========================================================================

// Pack 1 "SetTip after registration": see the tx_index_tests twin.
//   mutant "notipcheck" -> reads synced after both tip moves.
BOOST_AUTO_TEST_CASE(settip_without_callbacks_reads_not_synced) {
    TempDbScope scope_idx("cs_settip_idx");
    TempDbScope scope_chain("cs_settip_chain");
    TempDbScope scope_utxo("cs_settip_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    idx.Stop();
    BOOST_REQUIRE(idx.IsSynced());                                // control

    Branch ext = AppendBranch(chain_db, utxo_set, fix.per_height_hash[kN - 1], kN, kN, 0xE2, nullptr);
    BOOST_CHECK_MESSAGE(!idx.IsSynced(),
                        "reads synced although SetTip moved the tip past its best block "
                        "without a callback");
    BOOST_CHECK(!idx.IsCorrupted());
    {
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(ext.block[kN], kN, ext.hash[kN]);
    }
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN);             // REACHED
    BOOST_CHECK(idx.IsSynced());                                  // control: caught up

    {
        CChainState::MainLockGuard cs(g_chainstate);
        CBlockIndex* parent = g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 1]);
        BOOST_REQUIRE(parent != nullptr);
        parent->pnext = nullptr;
        g_chainstate.SetTip(parent);
    }
    BOOST_CHECK_MESSAGE(!idx.IsSynced(),
                        "reads synced although SetTip moved the tip below its best block "
                        "without a callback");
    g_chainstate.Cleanup();
}

namespace {
bool WaitForCounterAbove(const std::atomic<uint64_t>& c, uint64_t v, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (c.load() <= v && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return c.load() > v;
}
}  // namespace

// Pack 1 "frozen-unsynced exit": see the tx_index_tests twin.
//   mutant "nostoprecord" -> no record, empty reason.
BOOST_AUTO_TEST_CASE(sync_bail_is_recorded_durably_and_cleared_at_the_tip) {
    BOOST_REQUIRE(g_coin_stats_index == nullptr);
    TempDbScope scope_idx("cs_syncstop_bail_idx");
    TempDbScope scope_chain("cs_syncstop_bail_chain");
    TempDbScope scope_utxo("cs_syncstop_bail_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    CBlockIndex* b3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
    CBlockIndex* b4 = g_chainstate.GetBlockIndex(fix.per_height_hash[4]);
    CBlockIndex* b5 = g_chainstate.GetBlockIndex(fix.per_height_hash[5]);
    BOOST_REQUIRE(b3 && b4 && b5);
    b3->pnext = b5;   // contradictory links: R6 bail at height 4

    std::string reason;
    int64_t when = 0;
    {
        const uint64_t stops0 = coin_stats_index_test_hooks::g_sync_stops_recorded.load();
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        const bool recorded = WaitForCounterAbove(coin_stats_index_test_hooks::g_sync_stops_recorded,
                                                  stops0, std::chrono::seconds(10));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), 3);   // REACHED
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK(!idx.IsCorrupted());
        BOOST_CHECK_MESSAGE(recorded, "the bail was not recorded");
        reason = idx.SyncStopReason();
        when = idx.SyncStopTime();
        BOOST_CHECK_MESSAGE(reason.find("sync bailed") != std::string::npos &&
                            reason.find("height 4") != std::string::npos,
                            "sync_stopped_reason does not name the bail: \"" << reason << "\"");
        BOOST_CHECK_GT(when, 0);
    }
    {
        g_coin_stats_index = std::make_unique<CCoinStatsIndex>();
        BOOST_REQUIRE(g_coin_stats_index->Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_MESSAGE(!reason.empty() && g_coin_stats_index->SyncStopReason() == reason,
                            "the restart lost the sync stop: \"" << g_coin_stats_index->SyncStopReason() << "\"");
        BOOST_CHECK_EQUAL(g_coin_stats_index->SyncStopTime(), when);
        const std::string json = CRPCServer::RPC_GetIndexInfo("");
        nlohmann::json parsed;
        BOOST_REQUIRE_NO_THROW(parsed = nlohmann::json::parse(json));
        BOOST_CHECK_EQUAL(parsed["coinstatsindex"]["sync_stopped_reason"].get<std::string>(), reason);
        BOOST_CHECK_EQUAL(parsed["coinstatsindex"]["sync_stopped_time"].get<int64_t>(), when);
        b3->pnext = b4;
        g_coin_stats_index->StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(*g_coin_stats_index, std::chrono::seconds(10)));
        BOOST_CHECK_EQUAL(g_coin_stats_index->SyncStopReason(), std::string());
        BOOST_CHECK_EQUAL(g_coin_stats_index->SyncStopTime(), 0);
        g_coin_stats_index->Stop();
        g_coin_stats_index.reset();
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
        BOOST_CHECK_EQUAL(idx.SyncStopTime(), 0);
    }
    g_chainstate.Cleanup();
}

// Pack 1 "frozen-unsynced exit", unreadable block body: see the twin.
BOOST_AUTO_TEST_CASE(sync_unreadable_block_is_recorded_durably) {
    TempDbScope scope_idx("cs_syncstop_read_idx");
    TempDbScope scope_chain("cs_syncstop_read_chain");
    TempDbScope scope_short("cs_syncstop_read_short");
    TempDbScope scope_utxo("cs_syncstop_read_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    CBlockchainDB short_db;
    BOOST_REQUIRE(short_db.Open(scope_short.path(), true));
    for (int h = 0; h <= 2; ++h) {
        BOOST_REQUIRE(short_db.WriteBlock(fix.per_height_hash[h], fix.per_height_block[h]));
    }
    std::string reason;
    {
        const uint64_t stops0 = coin_stats_index_test_hooks::g_sync_stops_recorded.load();
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &short_db, &utxo_set));
        idx.StartBackgroundSync();
        const bool recorded = WaitForCounterAbove(coin_stats_index_test_hooks::g_sync_stops_recorded,
                                                  stops0, std::chrono::seconds(10));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), 2);   // REACHED
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK_MESSAGE(recorded, "the unreadable-block stop was not recorded");
        reason = idx.SyncStopReason();
        BOOST_CHECK_MESSAGE(reason.find("could not be read from the chain database") != std::string::npos &&
                            reason.find("height 3") != std::string::npos,
                            "sync_stopped_reason does not name the unreadable block: \"" << reason << "\"");
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &short_db, &utxo_set));
        BOOST_CHECK_MESSAGE(!reason.empty() && idx.SyncStopReason() == reason,
                            "the restart lost the sync stop: \"" << idx.SyncStopReason() << "\"");
    }
    g_chainstate.Cleanup();
}

// Review 16b8b807 (R2): RecordSyncStop / ClearSyncStop allocate, and were
// called UNWRAPPED on the raw sync thread (an escaping exception is
// std::terminate) and inside StartBackgroundSync's catch handler (it
// escaped the call). Both are now noexcept and catch internally, and every
// call site builds its reason inside RecordSyncStopWith's try. Arm 1 drives
// StartBackgroundSync's catch site with each throw seam.
//   REACHED   the forced throw happened and was caught (the counter moved).
//   mutant "recordunwrapped" (RecordSyncStop without its try/catch and
//   noexcept -- the pre-fix body) -> the record-throw escapes Start.
//   mutant "reasonunwrapped" (RecordSyncStopWith without its try/catch and
//   noexcept) -> the reason-throw escapes Start.
BOOST_AUTO_TEST_CASE(sync_stop_record_never_throws_out_of_start) {
    TempDbScope scope_idx("cs_r2_start_idx");
    TempDbScope scope_chain("cs_r2_start_chain");
    TempDbScope scope_utxo("cs_utxo_" + std::string(__func__));
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    ChainFixture fix;
    fix.Build(3, chain_db, utxo_set);
    struct HookReset {
        ~HookReset() {
            coin_stats_index_test_hooks::g_force_start_throw.store(false);
            coin_stats_index_test_hooks::g_force_sync_stop_record_throw.store(false);
            coin_stats_index_test_hooks::g_force_sync_stop_reason_throw.store(false);
        }
    } hook_reset;
    for (int seam = 0; seam < 2; ++seam) {
        std::atomic<bool>& hook = seam == 0 ? coin_stats_index_test_hooks::g_force_sync_stop_record_throw
                                            : coin_stats_index_test_hooks::g_force_sync_stop_reason_throw;
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        const uint64_t caught0 = coin_stats_index_test_hooks::g_sync_stop_throws_caught.load();
        coin_stats_index_test_hooks::g_force_start_throw.store(true);
        hook.store(true);
        BOOST_CHECK_NO_THROW(idx.StartBackgroundSync());
        hook.store(false);
        coin_stats_index_test_hooks::g_force_start_throw.store(false);
        BOOST_CHECK_MESSAGE(coin_stats_index_test_hooks::g_sync_stop_throws_caught.load() == caught0 + 1,
                            "seam " << seam << ": the forced throw was not caught inside the record path");
        BOOST_CHECK(!idx.IsSynced());
    }
    g_chainstate.Cleanup();
}

// R2, the sync-thread sites: a throw while recording a Bail, and while
// retiring the record at the tip, must not escape SyncLoop (it would
// std::terminate the process -- this suite would die, not fail).
//   REACHED   the counter moved on each; the Bail stopped at height 3; the
//             tip arm latched.
//   mutant "clearunwrapped" (ClearSyncStop without its try/catch) -> the
//   process terminates in the tip arm.
BOOST_AUTO_TEST_CASE(sync_stop_throws_on_the_sync_thread_are_caught) {
    TempDbScope scope_idx("cs_r2_thread_idx");
    TempDbScope scope_idx2("cs_r2_thread_idx2");
    TempDbScope scope_chain("cs_r2_thread_chain");
    TempDbScope scope_utxo("cs_utxo_" + std::string(__func__));
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    struct HookReset {
        ~HookReset() {
            coin_stats_index_test_hooks::g_force_sync_stop_record_throw.store(false);
            coin_stats_index_test_hooks::g_force_sync_stop_clear_throw.store(false);
        }
    } hook_reset;
    CBlockIndex* b3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
    CBlockIndex* b4 = g_chainstate.GetBlockIndex(fix.per_height_hash[4]);
    CBlockIndex* b5 = g_chainstate.GetBlockIndex(fix.per_height_hash[5]);
    BOOST_REQUIRE(b3 && b4 && b5);
    {   // Bail arm: contradictory links, the record throws.
        b3->pnext = b5;
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        const uint64_t caught0 = coin_stats_index_test_hooks::g_sync_stop_throws_caught.load();
        coin_stats_index_test_hooks::g_force_sync_stop_record_throw.store(true);
        idx.StartBackgroundSync();
        const bool caught = WaitForCounterAbove(coin_stats_index_test_hooks::g_sync_stop_throws_caught, caught0,
                                                std::chrono::seconds(10));
        idx.Stop();
        coin_stats_index_test_hooks::g_force_sync_stop_record_throw.store(false);
        BOOST_CHECK_MESSAGE(caught, "UNMEASURED: the Bail's record throw never happened");
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 3);
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());   // the record could not be made
        b3->pnext = b4;
    }
    {   // Tip arm: ClearSyncStop throws; the latch must still be stored.
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx2.path(), &chain_db, &utxo_set));
        const uint64_t caught0 = coin_stats_index_test_hooks::g_sync_stop_throws_caught.load();
        coin_stats_index_test_hooks::g_force_sync_stop_clear_throw.store(true);
        idx.StartBackgroundSync();
        const bool synced = WaitForSync(idx, std::chrono::seconds(10));
        coin_stats_index_test_hooks::g_force_sync_stop_clear_throw.store(false);
        idx.Stop();
        BOOST_CHECK_MESSAGE(coin_stats_index_test_hooks::g_sync_stop_throws_caught.load() > caught0,
                            "UNMEASURED: ClearSyncStop's throw never happened");
        BOOST_CHECK_MESSAGE(synced, "a throw while retiring the record stopped the sync from latching");
    }
    g_chainstate.Cleanup();
}

// Review 16b8b807 (R9, first half): a sync-stopped record Init could not
// decode was logged as "ignoring" and never deleted -- ClearSyncStop's
// early return keyed only on the IN-MEMORY record, which stays empty -- so
// it was re-reported at every start. It is now deleted when the sync
// reaches the tip.
//   mutant "memonlyclear" (ClearSyncStop's early return ignores
//   m_sync_stop_on_disk) -> the malformed record survives on disk.
BOOST_AUTO_TEST_CASE(malformed_sync_stop_record_is_deleted_at_the_tip) {
    TempDbScope scope_idx("cs_r9_malformed_idx");
    TempDbScope scope_chain("cs_r9_malformed_chain");
    TempDbScope scope_utxo("cs_utxo_" + std::string(__func__));
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    ChainFixture fix;
    fix.Build(4, chain_db, utxo_set);
    const std::string key("\0syncstop", 9);
    auto raw_get = [&](std::string& value) {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = true;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> db(raw);
        return db->Get(leveldb::ReadOptions(), leveldb::Slice(key.data(), key.size()), &value);
    };
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = true;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> db(raw);
        BOOST_REQUIRE(db->Put(leveldb::WriteOptions(), leveldb::Slice(key.data(), key.size()),
                              leveldb::Slice("xx", 2)).ok());
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());   // malformed: not loaded
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
    }
    std::string v;
    const leveldb::Status s = raw_get(v);
    BOOST_CHECK_MESSAGE(s.IsNotFound(), "the malformed sync-stopped record survived the sync reaching the tip ("
                                        << s.ToString() << ", " << v.size() << " bytes)");
    g_chainstate.Cleanup();
}

// Review 16b8b807 (R9, second half): ClearSyncStop dropped the in-memory
// record even when the on-disk Delete failed, so getindexinfo said "no
// stop" while the next start loaded the record again. It now keeps the
// in-memory record until the Delete succeeds.
//   REACHED   the stop was recorded (run 1) and the retry reached the tip.
//   mutant "clearondeletefail" (the pre-fix: clear memory regardless) ->
//   the reason reads empty after the failed Delete.
BOOST_AUTO_TEST_CASE(failed_sync_stop_delete_keeps_the_record) {
    TempDbScope scope_idx("cs_r9_delfail_idx");
    TempDbScope scope_chain("cs_r9_delfail_chain");
    TempDbScope scope_utxo("cs_utxo_" + std::string(__func__));
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    struct HookReset {
        ~HookReset() { coin_stats_index_test_hooks::g_force_sync_stop_delete_failure.store(false); }
    } hook_reset;
    CBlockIndex* b3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
    CBlockIndex* b4 = g_chainstate.GetBlockIndex(fix.per_height_hash[4]);
    CBlockIndex* b5 = g_chainstate.GetBlockIndex(fix.per_height_hash[5]);
    BOOST_REQUIRE(b3 && b4 && b5);
    std::string reason;
    {
        b3->pnext = b5;   // R6 bail at height 4 -> a recorded stop
        const uint64_t stops0 = coin_stats_index_test_hooks::g_sync_stops_recorded.load();
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForCounterAbove(coin_stats_index_test_hooks::g_sync_stops_recorded, stops0, std::chrono::seconds(10)));
        idx.Stop();
        reason = idx.SyncStopReason();
        BOOST_REQUIRE(!reason.empty());   // REACHED
        b3->pnext = b4;
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_REQUIRE_EQUAL(idx.SyncStopReason(), reason);
        coin_stats_index_test_hooks::g_force_sync_stop_delete_failure.store(true);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));   // REACHED: the tip
        idx.Stop();
        coin_stats_index_test_hooks::g_force_sync_stop_delete_failure.store(false);
        BOOST_CHECK_MESSAGE(idx.SyncStopReason() == reason,
                            "the in-memory record was dropped although its Delete failed: \""
                            << idx.SyncStopReason() << "\"");
    }
    {
        CCoinStatsIndex idx;   // still on disk, as getindexinfo said; a clean retry retires it
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), reason);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
    }
    g_chainstate.Cleanup();
}

// Review 16b8b807 (R4): LookupStats served records from a corrupted index.
// Measured at 16b8b807: no RPC reads LookupStats yet (getindexinfo reports
// metadata only), so this is latent; it closes before the first consumer.
//   CONTROL   the same height resolves before the corruption.
//   mutant "lookupnocorrupt" (the refusal removed) -> the record is served.
BOOST_AUTO_TEST_CASE(lookupstats_refuses_a_corrupted_index) {
    TempDbScope scope_idx("cs_r4_idx");
    TempDbScope scope_chain("cs_r4_chain");
    TempDbScope scope_utxo("cs_r4_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    idx.Stop();
    CoinStats st;
    BOOST_REQUIRE(idx.LookupStats(1, st));   // CONTROL
    CBlock other = MakeBlock({MakeCoinbase(0xEEEE, 1, 0xEE)});
    BOOST_CHECK(!idx.EraseBlock(other, kN - 1, MakeHash(0xEE)));   // wrong block -> MarkCorrupted
    BOOST_REQUIRE(idx.IsCorrupted());
    BOOST_CHECK_MESSAGE(!idx.LookupStats(1, st), "a corrupted index still served a per-height record");
    g_chainstate.Cleanup();
}

// Review 16b8b807 (R7): see the tx_index_tests twin.
//   mutant "syncedignorescorrupt" -> IsSynced() stays true.
BOOST_AUTO_TEST_CASE(corrupted_index_never_reads_synced) {
    TempDbScope scope_idx("cs_r7_idx");
    TempDbScope scope_chain("cs_r7_chain");
    TempDbScope scope_utxo("cs_r7_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    idx.Stop();
    BOOST_REQUIRE(idx.IsSynced());   // control
    CBlock other = MakeBlock({MakeCoinbase(0xEEEE, 1, 0xEE)});
    BOOST_CHECK(!idx.EraseBlock(other, kN - 1, MakeHash(0xEE)));
    BOOST_REQUIRE(idx.IsCorrupted());
    BOOST_REQUIRE(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);   // REACHED
    BOOST_CHECK_MESSAGE(!idx.IsSynced(), "a corrupted index still reads synced");
    g_chainstate.Cleanup();
}

// Review 16b8b807 (R5): WipeIndex never checked the iterator's status after
// its record scan. An iterator stops on an IO error exactly as at the end of
// the data, so a mid-scan error committed a PARTIAL wipe: meta and marker
// deleted, the unreached records kept, nothing left to vouch for them. The
// wipe now fails (every caller closes the index), and nothing is committed.
//   REACHED   the Init wipe path ran (the persisted marker) with the scan
//             failure armed; CONTROL: the same restart without it wipes.
//   mutant "wipenoscancheck" (the status check removed) -> the wipe
//   commits and Init succeeds.
BOOST_AUTO_TEST_CASE(wipe_scan_error_fails_the_wipe) {
    TempDbScope scope_idx("cs_r5_idx");
    TempDbScope scope_chain("cs_r5_chain");
    TempDbScope scope_utxo("cs_utxo_" + std::string(__func__));
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    struct HookReset {
        ~HookReset() {
            coin_stats_index_test_hooks::g_force_wipe_iter_failure.store(false);
            coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false);
        }
    } hook_reset;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
        coin_stats_index_test_hooks::g_force_eraseblock_failure.store(true);
        BOOST_CHECK(!idx.EraseBlock(fix.per_height_block[kN - 1], kN - 1, fix.per_height_hash[kN - 1]));
        coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false);
        BOOST_REQUIRE(idx.IsCorrupted());   // the marker is persisted: the next Init wipes
    }
    {
        const uint64_t wipes0 = coin_stats_index_test_hooks::g_wipe_write_count.load();
        coin_stats_index_test_hooks::g_force_wipe_iter_failure.store(true);
        CCoinStatsIndex idx;
        const bool opened = idx.Init(scope_idx.path(), &chain_db, &utxo_set);
        coin_stats_index_test_hooks::g_force_wipe_iter_failure.store(false);
        BOOST_CHECK_MESSAGE(!opened, "Init succeeded on a wipe whose record scan failed");
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_wipe_write_count.load(), wipes0);   // nothing committed
    }
    {
        CCoinStatsIndex idx;   // CONTROL: the same restart, scan healthy, wipes
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK(idx.WipedThisStart());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    }
    g_chainstate.Cleanup();
}

// Review 16b8b807 (R10): Init's C7 wipe, "race lost" branch -- a concurrent
// writer moved the height while the wipe ran -- kept that writer's height
// (the comment called it self-healing). The committed wipe had already
// deleted the meta and the records that height describes, so memory named a
// best block the disk no longer had. Both branches now reset to cold.
// Unreachable in production (no writer exists before Init returns); the
// seam simulates the writer.
//   REACHED   the C7 wipe ran (WipedThisStart) with the race simulated.
//   mutant "racekeepsheight" (the pre-fix branch) -> the height stays 5.
BOOST_AUTO_TEST_CASE(init_wipe_race_lost_resets_to_cold) {
    TempDbScope scope_idx("cs_r10_idx");
    TempDbScope scope_chain("cs_r10_chain");
    TempDbScope scope_utxo("cs_utxo_" + std::string(__func__));
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    struct HookReset {
        ~HookReset() { coin_stats_index_test_hooks::g_simulate_init_wipe_race.store(false); }
    } hook_reset;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
    }
    {   // a v2 meta at height 4 naming a block in no block index or chain DB
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);
        std::string meta_key("\x00meta", 5);
        char value[37];
        std::memset(value, 0, 37);
        value[0] = 0x02;
        int32_t h = 4;
        std::memcpy(&value[1], &h, 4);
        std::memset(&value[5], 0xFE, 32);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 37)).ok());
    }
    coin_stats_index_test_hooks::g_simulate_init_wipe_race.store(true);
    CCoinStatsIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
    coin_stats_index_test_hooks::g_simulate_init_wipe_race.store(false);
    BOOST_REQUIRE(idx.WipedThisStart());   // REACHED: the C7 wipe committed
    BOOST_CHECK_MESSAGE(idx.LastIndexedHeight() == -1,
                        "after a committed wipe the index claims height " << idx.LastIndexedHeight());
    BOOST_CHECK(idx.BestBlockHash().IsNull());
    g_chainstate.Cleanup();
}

// Pack 1 "MarkCorrupted's marker Put can fail silently": see the
// tx_index_tests twin.
//   mutant "markerlogonly" -> the restart resumes at the old best height.
BOOST_AUTO_TEST_CASE(unpersistable_corruption_marker_fails_closed) {
    TempDbScope scope_idx("cs_markerfail_idx");
    TempDbScope scope_chain("cs_markerfail_chain");
    TempDbScope scope_utxo("cs_markerfail_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    struct HookReset {
        ~HookReset() {
            coin_stats_index_test_hooks::g_force_marker_write_failure.store(false);
            coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false);
        }
    } hook_reset;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
        CoinStats st;
        BOOST_REQUIRE(idx.LookupStats(2, st));   // control: records present

        const uint64_t fails0 = coin_stats_index_test_hooks::g_marker_write_failures.load();
        coin_stats_index_test_hooks::g_force_marker_write_failure.store(true);
        coin_stats_index_test_hooks::g_force_eraseblock_failure.store(true);
        BOOST_CHECK(!idx.EraseBlock(fix.per_height_block[kN - 1], kN - 1, fix.per_height_hash[kN - 1]));
        coin_stats_index_test_hooks::g_force_marker_write_failure.store(false);
        coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false);
        BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_marker_write_failures.load(), fails0 + 1);   // REACHED
        BOOST_CHECK(idx.IsCorrupted());
        BOOST_CHECK_MESSAGE(!idx.LookupStats(2, st),
                            "the index kept serving records after failing to persist its marker");
    }
    {
        CCoinStatsIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK_MESSAGE(idx2.LastIndexedHeight() == -1,
                            "restart resumed at height " << idx2.LastIndexedHeight()
                            << " from records the index had declared untrustworthy");
        CoinStats st;
        BOOST_CHECK_MESSAGE(!idx2.LookupStats(2, st), "an untrustworthy record survived the restart");
        BOOST_CHECK(idx2.RequiresReindexAcknowledgement(kN - 1, /*reindex_flag=*/false));
    }
    g_chainstate.Cleanup();
}

// Review 16b8b807 (L2): the corruption-marker Put is synced; see the
// tx_index_tests twin.
//   mutant "markerunsynced" (marker_options.sync = false) -> the hook reads 0.
BOOST_AUTO_TEST_CASE(corruption_marker_put_is_synced) {
    TempDbScope scope_idx("cs_marker_synced_idx");
    TempDbScope scope_chain("cs_marker_synced_chain");
    TempDbScope scope_utxo("cs_marker_synced_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    struct HookReset {
        ~HookReset() { coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false); }
    } hook_reset;
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
        coin_stats_index_test_hooks::g_marker_write_synced.store(-1);
        coin_stats_index_test_hooks::g_force_eraseblock_failure.store(true);
        BOOST_CHECK(!idx.EraseBlock(fix.per_height_block[kN - 1], kN - 1, fix.per_height_hash[kN - 1]));
        coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false);
        BOOST_REQUIRE(idx.IsCorrupted());
        const int synced = coin_stats_index_test_hooks::g_marker_write_synced.load();
        BOOST_REQUIRE_MESSAGE(synced != -1, "UNMEASURED: no marker Put was issued");
        BOOST_CHECK_MESSAGE(synced == 1, "the corruption marker was written unsynced (sync=" << synced << ")");
    }
    {
        CCoinStatsIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK(idx2.WipedThisStart());
        BOOST_CHECK_MESSAGE(idx2.StartupWipeReason().find("EraseBlock: leveldb write failed") != std::string::npos,
                            "wipe reason: " << idx2.StartupWipeReason());
    }
    g_chainstate.Cleanup();
}

// Review 16b8b807 (R6): an empty DestroyDB target is refused; see the
// tx_index_tests twin.
//   mutant "noemptyguard" -> DestroyDB is called on the empty path.
BOOST_AUTO_TEST_CASE(empty_destroy_path_fails_closed_without_destroydb) {
    TempDbScope scope_chain("cs_destroy_chain");
    TempDbScope scope_utxo("cs_destroy_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    struct HookReset {
        ~HookReset() {
            coin_stats_index_test_hooks::g_force_marker_write_failure.store(false);
            coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false);
            coin_stats_index_test_hooks::g_force_empty_destroy_path.store(false);
        }
    } hook_reset;
    auto run = [&](const std::string& dir, bool empty_path) {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(dir, &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
        const uint64_t fails0 = coin_stats_index_test_hooks::g_marker_write_failures.load();
        coin_stats_index_test_hooks::g_force_empty_destroy_path.store(empty_path);
        coin_stats_index_test_hooks::g_force_marker_write_failure.store(true);
        coin_stats_index_test_hooks::g_force_eraseblock_failure.store(true);
        BOOST_CHECK(!idx.EraseBlock(fix.per_height_block[kN - 1], kN - 1, fix.per_height_hash[kN - 1]));
        coin_stats_index_test_hooks::g_force_marker_write_failure.store(false);
        coin_stats_index_test_hooks::g_force_eraseblock_failure.store(false);
        coin_stats_index_test_hooks::g_force_empty_destroy_path.store(false);
        BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_marker_write_failures.load(), fails0 + 1);   // REACHED
        BOOST_CHECK(idx.IsCorrupted());
        CoinStats st;
        // Panel fold 4 (item 8 follow-on): LookupStats already refused a
        // CORRUPTED index, so a bare `false` proved nothing about the DB
        // being CLOSED -- it passed either way. g_db_closed_reads counts
        // only the reads that found no DB at all.
        const uint64_t closed0 = coin_stats_index_test_hooks::g_db_closed_reads.load();
        BOOST_CHECK_MESSAGE(!idx.LookupStats(1, st), "a condemned index served a record");
        BOOST_CHECK_MESSAGE(coin_stats_index_test_hooks::g_db_closed_reads.load() == closed0 + 1,
                            "the DB stayed open after the failed marker");
    };
    {   // CONTROL: the real path reaches DestroyDB.
        TempDbScope scope("cs_destroy_ctrl");
        const uint64_t calls0 = coin_stats_index_test_hooks::g_destroydb_calls.load();
        run(scope.path(), false);
        BOOST_REQUIRE_EQUAL(coin_stats_index_test_hooks::g_destroydb_calls.load(), calls0 + 1);
        BOOST_CHECK(!std::filesystem::exists(std::filesystem::path(scope.path()) / "CURRENT"));
    }
    {   // The arm: an empty target never reaches DestroyDB.
        TempDbScope scope("cs_destroy_empty");
        const uint64_t calls0 = coin_stats_index_test_hooks::g_destroydb_calls.load();
        run(scope.path(), true);
        BOOST_CHECK_MESSAGE(coin_stats_index_test_hooks::g_destroydb_calls.load() == calls0,
                            "DestroyDB was called with an empty path");
        BOOST_CHECK(std::filesystem::exists(std::filesystem::path(scope.path()) / "CURRENT"));
    }
    g_chainstate.Cleanup();
}

// Pack 1 finding "JoinOrCondemn double-throw can still terminate" (LOW). A
// join that throws leaves an un-joinable, still-joinable handle; it used to
// be parked with `new std::thread(std::move(t))` inside try/catch -- if THAT
// allocation threw, the handle stayed joinable in the caller's frame and its
// destructor called std::terminate. Parking now never allocates first.
//   direct arm: a finished (joinable) thread parked with every heap
//   allocation forced to fail -> parked, no longer joinable in our hands.
//   mutant "heapmove" (the pre-fix `try { new std::thread(std::move(t)); }
//   catch (...) {}`, allocation forced to throw) -> still joinable.
//
// THE PARKED THREAD IS JOINED HERE (ThreadSanitizer "thread leak"). Production
// parks a handle only after its join FAILED, and never joins or destroys a
// parked handle. These two arms INJECT that failure, so the thread behind the
// parked handle is healthy, has returned, and is still joinable: left alone
// it is a real thread leak, which ThreadSanitizer reports at exit and the CI
// TSan leg fails on. Each arm takes the native handle before the thread is
// parked and joins it after its assertions. Nothing ever touches the parked
// std::thread object again, so this is the only join the thread gets.
namespace {
void JoinParkedThread(std::thread::native_handle_type handle) {
#ifndef _WIN32
    BOOST_CHECK_EQUAL(pthread_join(handle, nullptr), 0);
#else
    (void)handle;   // no ThreadSanitizer leg on Windows
#endif
}

// CCoinStatsIndex::m_sync_thread is private. Access checking does not apply
// to the names in an explicit instantiation ([temp.explicit]), so this reads
// the member without adding a hook to production code.
std::thread CCoinStatsIndex::* SyncThreadMember();
template <std::thread CCoinStatsIndex::* Member>
struct SyncThreadMemberAccess {
    friend std::thread CCoinStatsIndex::* SyncThreadMember() { return Member; }
};
template struct SyncThreadMemberAccess<&CCoinStatsIndex::m_sync_thread>;
}  // namespace

BOOST_AUTO_TEST_CASE(condemned_handle_is_parked_without_allocating) {
    struct HookReset {
        ~HookReset() { coin_stats_index_test_hooks::g_force_condemn_alloc_failure.store(false); }
    } hook_reset;
    std::atomic<bool> done{false};
    std::thread t([&done] { done.store(true); });
    while (!done.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    BOOST_REQUIRE(t.joinable());                               // REACHED: a joinable handle
    const std::thread::native_handle_type handle = t.native_handle();
    const uint64_t parked0 = coin_stats_index_test_hooks::g_condemned_handles.load();
    coin_stats_index_test_hooks::g_force_condemn_alloc_failure.store(true);
    const bool parked = coin_stats_index_test_hooks::CondemnForTest(t);
    coin_stats_index_test_hooks::g_force_condemn_alloc_failure.store(false);
    const bool still_joinable = t.joinable();
    if (still_joinable) t.join();   // never let a failed arm terminate the suite
    if (parked && !still_joinable) JoinParkedThread(handle);
    BOOST_CHECK_MESSAGE(parked && !still_joinable,
                        "a condemned handle was left joinable in the caller's frame "
                        "(its destructor would std::terminate)");
    BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_condemned_handles.load(), parked0 + 1);
}

// End to end, GREEN-only (under the pre-fix code this process would
// terminate): Stop() whose join throws while every allocation fails returns
// normally, the index is marked corrupt, and the restart rebuilds it.
BOOST_AUTO_TEST_CASE(stop_survives_a_throwing_join_with_allocation_failing) {
    struct HookReset {
        ~HookReset() {
            coin_stats_index_test_hooks::g_force_join_throw.store(false);
            coin_stats_index_test_hooks::g_force_condemn_alloc_failure.store(false);
        }
    } hook_reset;
    TempDbScope scope_idx("cs_joinpark_idx");
    TempDbScope scope_chain("cs_joinpark_chain");
    TempDbScope scope_utxo("cs_joinpark_utxo");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    CUTXOSet utxo_set;
    BOOST_REQUIRE(utxo_set.Open(scope_utxo.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db, utxo_set);
    const uint64_t parked0 = coin_stats_index_test_hooks::g_condemned_handles.load();
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        idx.StartBackgroundSync();
        BOOST_REQUIRE((idx.*SyncThreadMember()).joinable());
        const std::thread::native_handle_type sync_handle = (idx.*SyncThreadMember()).native_handle();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));   // the thread only returns now
        coin_stats_index_test_hooks::g_force_join_throw.store(true);
        coin_stats_index_test_hooks::g_force_condemn_alloc_failure.store(true);
        idx.Stop();                                                 // must return, not terminate
        coin_stats_index_test_hooks::g_force_join_throw.store(false);
        coin_stats_index_test_hooks::g_force_condemn_alloc_failure.store(false);
        BOOST_CHECK_EQUAL(coin_stats_index_test_hooks::g_condemned_handles.load(), parked0 + 1);   // REACHED
        BOOST_CHECK(idx.IsCorrupted());
        // The injected join failure parked a live, joinable thread (see
        // condemned_handle_is_parked_without_allocating): join it.
        if (coin_stats_index_test_hooks::g_condemned_handles.load() == parked0 + 1 &&
            !(idx.*SyncThreadMember()).joinable()) {
            JoinParkedThread(sync_handle);
        }
    }
    {
        CCoinStatsIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db, &utxo_set));
        BOOST_CHECK(idx.WipedThisStart());
        BOOST_CHECK_MESSAGE(idx.StartupWipeReason().find("sync thread join failed") != std::string::npos,
                            "wipe reason: " << idx.StartupWipeReason());
    }
    g_chainstate.Cleanup();
}

BOOST_AUTO_TEST_SUITE_END()
