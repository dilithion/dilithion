// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <boost/test/unit_test.hpp>

#include <index/tx_index.h>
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
#include <random>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <pthread.h>
#endif

extern CChainState g_chainstate;

namespace tx_index_test_hooks {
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
extern std::atomic<uint64_t> g_respawns_declined_busy_latch;
extern std::atomic<bool>     g_hold_start_latch;
extern std::atomic<bool>     g_release_start_latch;
extern std::atomic<uint64_t> g_start_latch_held;
extern std::atomic<uint64_t> g_stop_entered;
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
extern std::atomic<uint64_t> g_writeblock_owner_resolutions;
extern std::atomic<uint64_t> g_duplicate_txids_kept;
extern std::atomic<bool>     g_force_writeblock_owner_read_failure;
extern std::atomic<uint64_t> g_sync_stops_recorded;
extern std::atomic<bool>     g_force_marker_write_failure;
extern std::atomic<uint64_t> g_marker_write_failures;
extern std::atomic<bool>     g_force_erase_owner_read_failure;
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
extern std::atomic<bool>     g_force_findtx_read_failure;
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

BOOST_AUTO_TEST_SUITE(tx_index_tests)

namespace {

std::string MakeTempDir(const std::string& tag) {
    auto base = std::filesystem::temp_directory_path();
    auto path = base / ("tx_index_test_" + tag + "_" +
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

// Coinbase-form input (null prevout): the shared block decoder refuses a block
// whose FIRST transaction is not coinbase-form, and these fixtures place a
// MakeUniqueTx at index 0. The seeds stay in the scriptSig and the output, so
// every txid remains unique; the index does not care whether a transaction is
// a coinbase.
CTransactionRef MakeUniqueTx(uint8_t seed_a, uint8_t seed_b) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    std::vector<uint8_t> sig{seed_a, seed_b, 0xAA};
    CTxIn in;
    in.prevout.SetNull();
    in.scriptSig = sig;
    in.nSequence = CTxIn::SEQUENCE_FINAL;
    tx.vin.push_back(in);
    std::vector<uint8_t> spk{0x76, 0xa9, 0x14, seed_a, seed_b};
    tx.vout.push_back(CTxOut(1000ULL + seed_a, spk));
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
    return block;
}

uint256 MakeBlockHash(uint8_t seed) {
    uint256 h;
    std::memset(h.data, seed, 32);
    return h;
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

} // namespace

BOOST_AUTO_TEST_CASE(default_state) {
    TempDbScope scope("default_state");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    BOOST_CHECK_EQUAL(idx.IsSynced(), false);
    BOOST_CHECK_EQUAL(idx.IsBuiltUpToHeight(0), false);
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    BOOST_CHECK_EQUAL(idx.MismatchCount(), 0u);
}

BOOST_AUTO_TEST_CASE(write_then_findtx) {
    TempDbScope scope("write_findtx");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    auto tx0 = MakeUniqueTx(0x11, 0x01);
    auto tx1 = MakeUniqueTx(0x22, 0x02);
    auto tx2 = MakeUniqueTx(0x33, 0x03);
    auto block = MakeBlock({tx0, tx1, tx2});
    auto block_hash = MakeBlockHash(0xAB);

    BOOST_REQUIRE(idx.WriteBlock(block, 100, block_hash));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 100);

    uint256 found_block;
    uint32_t found_pos = 0xFFFFFFFF;
    BOOST_REQUIRE(idx.FindTx(tx0->GetHash(), found_block, found_pos));
    BOOST_CHECK(found_block == block_hash);
    BOOST_CHECK_EQUAL(found_pos, 0u);

    BOOST_REQUIRE(idx.FindTx(tx1->GetHash(), found_block, found_pos));
    BOOST_CHECK(found_block == block_hash);
    BOOST_CHECK_EQUAL(found_pos, 1u);

    BOOST_REQUIRE(idx.FindTx(tx2->GetHash(), found_block, found_pos));
    BOOST_CHECK(found_block == block_hash);
    BOOST_CHECK_EQUAL(found_pos, 2u);
}

BOOST_AUTO_TEST_CASE(erase_block_removes_records) {
    TempDbScope scope("erase");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    auto tx0 = MakeUniqueTx(0x44, 0x10);
    auto tx1 = MakeUniqueTx(0x55, 0x20);
    auto tx2 = MakeUniqueTx(0x66, 0x30);
    auto block = MakeBlock({tx0, tx1, tx2});
    auto block_hash = MakeBlockHash(0xCD);

    BOOST_REQUIRE(idx.WriteBlock(block, 5, block_hash));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 5);

    BOOST_REQUIRE(idx.EraseBlock(block, 5, block_hash));

    uint256 fb;
    uint32_t fp;
    BOOST_CHECK(!idx.FindTx(tx0->GetHash(), fb, fp));
    BOOST_CHECK(!idx.FindTx(tx1->GetHash(), fb, fp));
    BOOST_CHECK(!idx.FindTx(tx2->GetHash(), fb, fp));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 4);
}

BOOST_AUTO_TEST_CASE(erase_first_block_resets_height_to_minus_one) {
    TempDbScope scope("erase_first");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    auto tx0 = MakeUniqueTx(0x77, 0x40);
    auto block = MakeBlock({tx0});
    auto block_hash = MakeBlockHash(0xEF);

    BOOST_REQUIRE(idx.WriteBlock(block, 0, block_hash));
    BOOST_REQUIRE(idx.EraseBlock(block, 0, block_hash));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
}

BOOST_AUTO_TEST_CASE(monotonicity_no_op) {
    TempDbScope scope("monotonicity");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    auto tx0 = MakeUniqueTx(0x88, 0x50);
    auto block = MakeBlock({tx0});
    auto block_hash = MakeBlockHash(0x12);

    BOOST_REQUIRE(idx.WriteBlock(block, 10, block_hash));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 10);

    // Second WriteBlock at same height: returns true but is a no-op.
    auto tx_other = MakeUniqueTx(0x99, 0x60);
    auto block_other = MakeBlock({tx_other});
    auto block_hash_other = MakeBlockHash(0x34);
    BOOST_REQUIRE(idx.WriteBlock(block_other, 10, block_hash_other));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 10);

    // The second block's tx must NOT have been written.
    uint256 fb;
    uint32_t fp;
    BOOST_CHECK(!idx.FindTx(tx_other->GetHash(), fb, fp));

    // Original tx still findable and points at original block.
    BOOST_REQUIRE(idx.FindTx(tx0->GetHash(), fb, fp));
    BOOST_CHECK(fb == block_hash);
}

BOOST_AUTO_TEST_CASE(erase_block_double_disconnect_no_op) {
    TempDbScope scope("erase_double_disconnect");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    auto tx0 = MakeUniqueTx(0xA1, 0xB1);
    auto block = MakeBlock({tx0});
    auto block_hash = MakeBlockHash(0xC1);

    BOOST_REQUIRE(idx.WriteBlock(block, 5, block_hash));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 5);

    // First EraseBlock at H=5: succeeds, height drops to 4.
    BOOST_REQUIRE(idx.EraseBlock(block, 5, block_hash));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 4);

    // Second EraseBlock at the same H=5: must be a no-op.
    // Returns true (idempotent contract), height stays 4, no crash, no
    // backward walk. Guard form `height != m_last_height` catches the
    // double-disconnect; an out-of-order erase at H=99 would hit the same
    // guard and also be a no-op.
    BOOST_REQUIRE(idx.EraseBlock(block, 5, block_hash));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 4);

    BOOST_REQUIRE(idx.EraseBlock(block, 99, block_hash));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 4);
}

BOOST_AUTO_TEST_CASE(meta_round_trip_on_reopen) {
    TempDbScope scope("meta_round_trip");
    auto tx0 = MakeUniqueTx(0xAA, 0x70);
    auto tx1 = MakeUniqueTx(0xBB, 0x71);
    auto block = MakeBlock({tx0, tx1});
    auto block_hash = MakeBlockHash(0x42);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(block, 7, block_hash));
        BOOST_CHECK(idx.IsBuiltUpToHeight(7));
        BOOST_CHECK(!idx.IsBuiltUpToHeight(8));
    }

    // Reopen on same datadir.
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 7);
        BOOST_CHECK(idx.IsBuiltUpToHeight(7));
        BOOST_CHECK(!idx.IsBuiltUpToHeight(8));

        uint256 fb;
        uint32_t fp;
        BOOST_REQUIRE(idx.FindTx(tx0->GetHash(), fb, fp));
        BOOST_CHECK(fb == block_hash);
        BOOST_CHECK_EQUAL(fp, 0u);
        BOOST_REQUIRE(idx.FindTx(tx1->GetHash(), fb, fp));
        BOOST_CHECK_EQUAL(fp, 1u);
    }
}

BOOST_AUTO_TEST_CASE(schema_version_byte_tx_record_rejected) {
    TempDbScope scope("schema_tx");
    auto tx0 = MakeUniqueTx(0xCC, 0x80);
    auto block = MakeBlock({tx0});
    auto block_hash = MakeBlockHash(0x55);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(block, 1, block_hash));
        uint256 fb;
        uint32_t fp;
        BOOST_REQUIRE(idx.FindTx(tx0->GetHash(), fb, fp));
    }

    // Forge a tx record with version byte 0x02 directly via leveldb (CTxIndex closed).
    uint256 forged_txid;
    std::memset(forged_txid.data, 0xF0, 32);
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        std::string key;
        key.push_back('t');
        key.append(reinterpret_cast<const char*>(forged_txid.data), 32);

        char value[40];
        std::memset(value, 0, 40);
        value[0] = 0x02;
        std::memcpy(&value[1], block_hash.data, 32);
        uint32_t pos = 7;
        std::memcpy(&value[33], &pos, 4);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(key.data(), key.size()),
                                  leveldb::Slice(value, 40)).ok());
    }

    // Reopen txindex and verify FindTx rejects the forged record.
    CTxIndex idx2;
    BOOST_REQUIRE(idx2.Init(scope.path(), nullptr));
    uint256 fb;
    uint32_t fp;
    BOOST_CHECK(!idx2.FindTx(forged_txid, fb, fp));
    // Original valid record is still findable.
    BOOST_REQUIRE(idx2.FindTx(tx0->GetHash(), fb, fp));
}

BOOST_AUTO_TEST_CASE(schema_version_byte_meta_record_rejected) {
    TempDbScope scope("schema_meta");
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        auto tx0 = MakeUniqueTx(0xDD, 0x90);
        auto block = MakeBlock({tx0});
        BOOST_REQUIRE(idx.WriteBlock(block, 3, MakeBlockHash(0x66)));
    }

    // Forge a meta record with an UNKNOWN version byte (0x03). 0x02 is the
    // live meta schema since the BaseIndex port and 0x01 is the pre-port
    // schema, which Init migrates (see old_schema_meta_triggers_rebuild);
    // only a version Init has never heard of must close the DB.
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        std::string meta_key("\x00meta", 5);
        char value[37];
        std::memset(value, 0, 37);
        value[0] = 0x03;  // unknown schema
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 37)).ok());
    }

    {
        CTxIndex idx;
        BOOST_CHECK(!idx.Init(scope.path(), nullptr));
    }

    // After wiping the bad meta record, a fresh Init succeeds with default state.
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
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    }
}

BOOST_AUTO_TEST_CASE(meta_key_isolation_t_prefix_scan) {
    TempDbScope scope("meta_isolation");
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

        auto tx0 = MakeUniqueTx(0x12, 0x01);
        auto tx1 = MakeUniqueTx(0x34, 0x02);
        auto tx2 = MakeUniqueTx(0x56, 0x03);
        auto block = MakeBlock({tx0, tx1, tx2});
        BOOST_REQUIRE(idx.WriteBlock(block, 1, MakeBlockHash(0x77)));
    }

    leveldb::DB* raw = nullptr;
    leveldb::Options opts;
    opts.create_if_missing = false;
    BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &raw).ok());
    std::unique_ptr<leveldb::DB> raw_db(raw);

    std::unique_ptr<leveldb::Iterator> it(raw_db->NewIterator(leveldb::ReadOptions()));
    int t_count = 0;
    for (it->Seek("t"); it->Valid(); it->Next()) {
        leveldb::Slice k = it->key();
        if (k.size() == 0 || k.data()[0] != 't') break;
        BOOST_CHECK_EQUAL(k.size(), 33u);
        ++t_count;
    }
    BOOST_CHECK_EQUAL(t_count, 3);
}

BOOST_AUTO_TEST_CASE(stop_is_idempotent_and_destructor_safe) {
    TempDbScope scope("stop_idempotent");
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        idx.Stop();
        idx.Stop();  // calling twice must be safe
        // destructor will call Stop() a third time
    }
    // Reopen confirms DB was closed cleanly.
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
}

BOOST_AUTO_TEST_CASE(interrupt_sets_flag) {
    TempDbScope scope("interrupt");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
    idx.Interrupt();
    // No public getter — but Interrupt() must not crash, and Stop() is still safe afterward.
    idx.Stop();
}

BOOST_AUTO_TEST_CASE(increment_mismatches) {
    TempDbScope scope("mismatches");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
    BOOST_CHECK_EQUAL(idx.MismatchCount(), 0u);
    for (int i = 0; i < 17; ++i) idx.IncrementMismatches();
    BOOST_CHECK_EQUAL(idx.MismatchCount(), 17u);
}

// U1 (Cursor 2nd-pass): concurrent readers MUST assert FindTx returns
// the correct (block_hash, tx_pos) when it returns true — not just liveness.
// Per-reader minimum successful reads ensures a timing-skewed reader cannot
// silently pass with zero observations.
BOOST_AUTO_TEST_CASE(concurrent_findtx_and_writeblock) {
    TempDbScope scope("concurrent");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    constexpr int kIterations = 1000;
    constexpr int kReaders = 4;
    constexpr int kMinSuccessesPerReader = 100;

    std::vector<CTransactionRef> txs;
    txs.reserve(kIterations);
    for (int i = 0; i < kIterations; ++i) {
        txs.push_back(MakeUniqueTx(static_cast<uint8_t>(i & 0xFF),
                                   static_cast<uint8_t>((i >> 8) & 0xFF)));
    }

    std::atomic<bool> stop_readers{false};
    std::atomic<int>  reader_failures{0};
    std::vector<std::atomic<int>> per_reader_successes(kReaders);
    for (int i = 0; i < kReaders; ++i) per_reader_successes[i].store(0);

    auto reader = [&](int reader_id) {
        std::mt19937_64 rng(static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count()) +
            static_cast<uint64_t>(reader_id));
        while (!stop_readers.load(std::memory_order_relaxed)) {
            int idx_i = static_cast<int>(rng() % kIterations);
            uint256 fb;
            uint32_t fp = 0xFFFFFFFFu;
            if (idx.FindTx(txs[idx_i]->GetHash(), fb, fp)) {
                // Writer wrote this tx at height idx_i with block hash
                // MakeBlockHash(idx_i & 0xFF) at tx position 0 (block has
                // a single tx). Any deviation = mutex-protected read
                // observed inconsistent state — counts as a failure.
                const uint256 expected_hash =
                    MakeBlockHash(static_cast<uint8_t>(idx_i & 0xFF));
                if (!(fb == expected_hash) || fp != 0u) {
                    reader_failures.fetch_add(1, std::memory_order_relaxed);
                } else {
                    per_reader_successes[reader_id].fetch_add(
                        1, std::memory_order_relaxed);
                }
            }
        }
    };

    std::vector<std::thread> readers;
    readers.reserve(kReaders);
    for (int i = 0; i < kReaders; ++i) readers.emplace_back(reader, i);

    for (int i = 0; i < kIterations; ++i) {
        auto block = MakeBlock({txs[i]});
        BOOST_REQUIRE(idx.WriteBlock(block, i, MakeBlockHash(static_cast<uint8_t>(i & 0xFF))));
    }

    // Give readers a moment after the writer finishes so they see the
    // fully-populated index (helps small-N successful-read counts).
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    stop_readers.store(true, std::memory_order_relaxed);
    for (auto& t : readers) t.join();

    BOOST_CHECK_EQUAL(reader_failures.load(), 0);
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kIterations - 1);

    for (int i = 0; i < kReaders; ++i) {
        BOOST_CHECK_GE(per_reader_successes[i].load(), kMinSuccessesPerReader);
    }

    uint256 fb;
    uint32_t fp = 0;
    BOOST_REQUIRE(idx.FindTx(txs[kIterations - 1]->GetHash(), fb, fp));
}

#ifndef _WIN32
// Atomicity test via filesystem write-failure: revoke write permission on the
// datadir, attempt WriteBlock, observe that the call fails AND no per-tx
// records are visible AND meta is unchanged. POSIX-only because Windows
// permission semantics differ.
BOOST_AUTO_TEST_CASE(atomicity_via_filesystem_failure) {
    TempDbScope scope("atomicity");
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

        auto tx0 = MakeUniqueTx(0x01, 0xAA);
        auto block = MakeBlock({tx0});
        BOOST_REQUIRE(idx.WriteBlock(block, 1, MakeBlockHash(0xAA)));
        // close
    }

    // Make datadir read-only.
    std::error_code ec;
    std::filesystem::permissions(scope.path(),
        std::filesystem::perms::owner_read | std::filesystem::perms::group_read,
        std::filesystem::perm_options::replace, ec);

    {
        CTxIndex idx;
        // Init may succeed reading the existing DB read-only; either way, WriteBlock should fail.
        if (!idx.Init(scope.path(), nullptr)) {
            // Init failed — that's also an acceptable outcome for read-only datadir.
        } else {
            auto tx1 = MakeUniqueTx(0x02, 0xBB);
            auto block2 = MakeBlock({tx1});
            (void)idx.WriteBlock(block2, 2, MakeBlockHash(0xBB));
            // Whether the call returns true or false depends on leveldb buffering, but the
            // observable post-state must still satisfy the atomicity invariant.
            uint256 fb;
            uint32_t fp = 0;
            // tx1 must NOT be findable via the filesystem after a forced shutdown:
            // we'll re-open below to verify the persistent state.
        }
    }

    // Restore permissions and verify persistent state via fresh Init.
    std::filesystem::permissions(scope.path(),
        std::filesystem::perms::owner_all,
        std::filesystem::perm_options::replace, ec);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
    // Persistent height must not have advanced past 1 (the only successfully-written block).
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 1);

    // The first block's tx must still be findable.
    auto tx_first = MakeUniqueTx(0x01, 0xAA);
    uint256 fb;
    uint32_t fp = 0;
    BOOST_REQUIRE(idx.FindTx(tx_first->GetHash(), fb, fp));
}
#endif

// "Crash-without-explicit-close" atomicity: write a block, drop the CTxIndex
// without calling Stop() explicitly (destructor handles it), reopen and verify
// either ALL txids of the block are findable AND height==H, OR NONE are findable
// AND height is the pre-write value. No partial state.
BOOST_AUTO_TEST_CASE(single_batch_invariant_via_state_observation) {
    TempDbScope scope("single_batch");
    auto tx0 = MakeUniqueTx(0xA1, 0x01);
    auto tx1 = MakeUniqueTx(0xA2, 0x02);
    auto tx2 = MakeUniqueTx(0xA3, 0x03);
    auto block = MakeBlock({tx0, tx1, tx2});
    auto block_hash = MakeBlockHash(0xCC);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(block, 42, block_hash));
        // No explicit Stop(); destructor closes leveldb cleanly.
    }

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        const int h = idx.LastIndexedHeight();
        uint256 fb;
        uint32_t fp = 0;
        const bool f0 = idx.FindTx(tx0->GetHash(), fb, fp);
        const bool f1 = idx.FindTx(tx1->GetHash(), fb, fp);
        const bool f2 = idx.FindTx(tx2->GetHash(), fb, fp);

        // Either all three are findable AND height == 42, OR none are AND height == -1.
        const bool all_in   = (f0 && f1 && f2 && h == 42);
        const bool none_in  = (!f0 && !f1 && !f2 && h == -1);
        BOOST_CHECK(all_in || none_in);
    }
}

// ===========================================================================
// PR-4 fixtures + tests: reindex thread, C7 startup integrity check, etc.
// ===========================================================================

namespace {

// Compute a deterministic block hash from height. Distinct for every
// height in [0, 2^32). MakeBlockHash uses a single byte and would collide
// at height 256 in the larger fixtures, so we lay the height into the
// first 4 bytes here.
uint256 HashForHeight(int height) {
    uint256 h;
    std::memset(h.data, 0, 32);
    uint32_t height_u = static_cast<uint32_t>(height);
    std::memcpy(h.data, &height_u, 4);
    // High bytes set to a non-zero pattern so the hash is never the all-zero
    // sentinel that means "null".
    h.data[31] = 0xCC;
    return h;
}

// Seed g_chainstate with N blocks at heights [0, n_blocks). Caller must
// have already called g_chainstate.Cleanup() to reset prior state.
// Also writes each block to the supplied CBlockchainDB so the reindex
// thread can ReadBlock(hash, ...) successfully.
struct ChainFixture {
    std::vector<CTransactionRef> per_height_tx;       // one tx per block
    std::vector<uint256>         per_height_hash;     // hash for height i

    void Build(int n_blocks, CBlockchainDB& chain_db) {
        per_height_tx.clear();
        per_height_hash.clear();
        per_height_tx.reserve(n_blocks);
        per_height_hash.reserve(n_blocks);

        // Reset chainstate (global) so prior tests don't pollute.
        g_chainstate.Cleanup();

        CBlockIndex* prev_idx = nullptr;
        for (int h = 0; h < n_blocks; ++h) {
            uint256 block_hash = HashForHeight(h);
            per_height_hash.push_back(block_hash);

            // Synthesize a unique tx for this block.
            auto tx = MakeUniqueTx(static_cast<uint8_t>(h & 0xFF),
                                   static_cast<uint8_t>((h >> 8) & 0xFF));
            per_height_tx.push_back(tx);

            // Build the block, persist it to chain_db.
            CBlock block = MakeBlock({tx});
            if (h == 0) {
                block.hashPrevBlock = uint256();
            } else {
                block.hashPrevBlock = per_height_hash[h - 1];
            }
            BOOST_REQUIRE(chain_db.WriteBlock(block_hash, block));

            // Build a minimal CBlockIndex.
            auto pidx = std::make_unique<CBlockIndex>();
            pidx->nHeight = h;
            pidx->phashBlock = block_hash;
            pidx->pprev = prev_idx;
            pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                            CBlockIndex::BLOCK_HAVE_DATA;

            CBlockIndex* raw = pidx.get();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(block_hash, std::move(pidx)));

            // Wire pnext on the previous so IsOnMainChain() returns true.
            if (prev_idx != nullptr) {
                prev_idx->pnext = raw;
            }
            prev_idx = raw;
        }

        // Set the tip so g_chainstate.GetTip() works for R2 precondition.
        if (prev_idx != nullptr) {
            g_chainstate.SetTipForTest(prev_idx);
        }
    }
};

// Helper: poll IsSynced() until true or timeout.
bool WaitForSync(CTxIndex& idx, std::chrono::milliseconds timeout) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (idx.IsSynced()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return idx.IsSynced();
}

} // namespace

// Reindex happy path: seed chainstate + chain_db with N blocks, start
// background sync, wait for IsSynced, verify all txs findable.
BOOST_AUTO_TEST_CASE(reindex_happy_path) {
    TempDbScope scope_idx("reindex_happy_idx");
    TempDbScope scope_chain("reindex_happy_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 12;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);

    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));

    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
    for (int h = 0; h < kN; ++h) {
        uint256 fb;
        uint32_t fp = 0;
        BOOST_REQUIRE(idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
        BOOST_CHECK(fb == fix.per_height_hash[h]);
        BOOST_CHECK_EQUAL(fp, 0u);
    }

    idx.Stop();
    g_chainstate.Cleanup();
}

// Reindex resume across destruct/reopen. Interrupt mid-walk, reopen, finish.
BOOST_AUTO_TEST_CASE(reindex_resume_across_destruct) {
    TempDbScope scope_idx("reindex_resume_idx");
    TempDbScope scope_chain("reindex_resume_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 10;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    int K = -1;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        // Interrupt almost immediately; some blocks may already be indexed.
        idx.Interrupt();
        idx.Stop();
        K = idx.LastIndexedHeight();
        BOOST_CHECK(K >= -1 && K <= kN - 1);
    }

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        // Resume must NOT regress.
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), K);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);

        for (int h = 0; h < kN; ++h) {
            uint256 fb;
            uint32_t fp = 0;
            BOOST_REQUIRE(idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
            BOOST_CHECK(fb == fix.per_height_hash[h]);
        }
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// C7 wipe atomicity: meta says height=4 with mismatched truncated hash;
// chainstate has a different real hash at height 4. Init must wipe + reset.
//
// PR-7G A1: kN bumped from 5 to 10. With kN=5 the forged meta height (4)
// equaled the chain tip's height, which masked an earlier off-by-one when
// validating the wipe path; raising kN to 10 forges meta at a height
// strictly below tip, exercising the more interesting "indexed too far"
// shape. The U3 counter assertion (`post - pre == 1`) is unaffected.
BOOST_AUTO_TEST_CASE(c7_wipe_on_mismatch_resets_to_minus_one) {
    TempDbScope scope_idx("c7_wipe_idx");
    TempDbScope scope_chain("c7_wipe_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 10;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    // First, seed the index with real data through height 4 — this writes
    // the matching meta record. Then we forge a sentinel meta record to
    // induce a mismatch on reopen.
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }

    // Forge a v2 meta claiming height=4 with a best-block hash that is not in
    // the block index at all (BaseIndex::Init: "best block ... not found").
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
        // Sentinel pattern guaranteed not to be any HashForHeight().
        std::memset(&value[5], 0xFE, 32);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 37)).ok());
    }

    const uint64_t pre_count = tx_index_test_hooks::g_wipe_write_count.load();

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);

        // No t-prefix records remain.
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        // Re-open via a separate handle is unsafe while idx holds the DB; so
        // instead, attempt FindTx for every fixture tx — none should be
        // findable.
        (void)raw; (void)opts;
        for (int h = 0; h < kN; ++h) {
            uint256 fb;
            uint32_t fp = 0;
            BOOST_CHECK(!idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
        }
        idx.Stop();
    }

    // U3: exactly ONE additional Write call from WipeIndex.
    const uint64_t post_count = tx_index_test_hooks::g_wipe_write_count.load();
    BOOST_CHECK_EQUAL(post_count - pre_count, 1u);

    g_chainstate.Cleanup();
}

// C7 wipe single-batch invariant via state observation. After a wipe, the
// post-restart state is either fully pre-wipe or fully post-wipe; never
// partial. (Verifies the wipe is committed as a single WriteBatch.)
BOOST_AUTO_TEST_CASE(c7_wipe_single_batch_state_observation) {
    TempDbScope scope_idx("c7_state_idx");
    TempDbScope scope_chain("c7_state_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
    }

    // Forge a v2 meta whose best-block hash is not in the block index.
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
        std::memset(&value[5], 0xFE, 32);
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 37)).ok());
    }

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        // No explicit Stop; destructor closes leveldb cleanly.
    }

    // Reopen + observe: state is fully post-wipe (no t-prefix keys + meta
    // reset). The wipe was committed as a single WriteBatch, so partial
    // state is impossible. We observe the post-wipe outcome only — the
    // pre-wipe outcome would only be observed if the wipe Write hadn't
    // completed before the destructor ran. Either is acceptable per the
    // contract.
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        const int h = idx.LastIndexedHeight();
        bool any_found = false;
        for (int i = 0; i < kN; ++i) {
            uint256 fb;
            uint32_t fp = 0;
            if (idx.FindTx(fix.per_height_tx[i]->GetHash(), fb, fp)) {
                any_found = true;
                break;
            }
        }
        const bool pre_wipe  = (h == kN - 1) && any_found;
        const bool post_wipe = (h == -1) && !any_found;
        BOOST_CHECK(pre_wipe || post_wipe);
    }

    g_chainstate.Cleanup();
}

// Stale-LOCK error path (U4): if leveldb at the same datadir is held by
// another process, Init returns false with a stderr log mentioning the
// path and remediation. We simulate by opening a second leveldb on the
// same dir; the second handle should fail to open.
BOOST_AUTO_TEST_CASE(stale_lock_error_path) {
    TempDbScope scope("stale_lock");

    leveldb::DB* hold_db = nullptr;
    leveldb::Options opts;
    opts.create_if_missing = true;
    BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &hold_db).ok());
    std::unique_ptr<leveldb::DB> holder(hold_db);

    {
        CTxIndex idx;
        BOOST_CHECK(!idx.Init(scope.path(), nullptr));
    }
    // holder destructor releases the lock.
}

// Stop() while reindex is mid-walk completes within 5s.
//
// PR-7a hardening (PR4-C4): the prior version used kN=1000 and asserted only
// the timing bound. On fast hardware the reindex thread completed all 1000
// blocks within the 50ms sleep window, making the timing assertion vacuous
// (it would have passed even if Stop() were a no-op, because the thread
// already finished naturally).
//
// Fix: Approach (c) from contract — raise kN to 5000 so the per-block work
// (chain_db.ReadBlock + deserialize + leveldb write) cannot complete within
// the 50ms window -- a bet the BaseIndex port lost (see the case body), so
// the case now parks the thread on a gated pause and asserts the exact
// height it was interrupted at.
BOOST_AUTO_TEST_CASE(stop_mid_walk_completes_promptly) {
    TempDbScope scope_idx("stop_mid_walk_idx");
    TempDbScope scope_chain("stop_mid_walk_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    // Since the BaseIndex port the walk is one cs_main hold per block (the
    // per-height GetBlocksAtHeight scan of mapBlockIndex -- O(N) per height,
    // O(N^2) per reindex -- is gone), and 5000 blocks DID complete inside the
    // old 50 ms sleep window on this hardware. "Mid-walk" is therefore no
    // longer a timing bet: the gated pause g_pause_before_write_at_height
    // parks the sync thread at a known height, and Stop() must return
    // promptly from there (the pause loop honours m_interrupt).
    constexpr int kN = 500;
    constexpr int kPauseAt = kN / 2;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    struct PauseGuard {
        ~PauseGuard() { tx_index_test_hooks::g_pause_before_write_at_height.store(-1); }
    } pause_guard;
    tx_index_test_hooks::g_pause_before_write_at_height.store(kPauseAt);
    const uint64_t pre_reached = tx_index_test_hooks::g_pause_reached_write.load();

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();

    // REACHED: the thread is parked mid-walk, strictly before the final block.
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (std::chrono::steady_clock::now() < deadline &&
               tx_index_test_hooks::g_pause_reached_write.load() == pre_reached) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_pause_reached_write.load() == pre_reached + 1,
                          "UNMEASURED: the sync thread never reached the pause");
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kPauseAt - 1);

    auto t0 = std::chrono::steady_clock::now();
    idx.Stop();
    auto t1 = std::chrono::steady_clock::now();

    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0);
    BOOST_CHECK_LT(elapsed.count(), 5000);

    // Non-vacuity: Stop() interrupted the walk where it was parked. If Stop()
    // were a no-op or Interrupt() were broken, the thread would still be
    // parked (Stop would hang past the bound above) or, with the pause
    // released, run to completion.
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kPauseAt - 1);
    BOOST_CHECK(!idx.IsSynced());

    g_chainstate.Cleanup();
}

// U2 (Cursor 2nd-pass): Init twice on same instance is a no-op. State
// snapshots before/after second Init must be identical.
BOOST_AUTO_TEST_CASE(init_twice_is_no_op) {
    TempDbScope scope("init_twice");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    // Write some state so the snapshots are non-trivial.
    auto tx0 = MakeUniqueTx(0xE1, 0xF1);
    auto block = MakeBlock({tx0});
    BOOST_REQUIRE(idx.WriteBlock(block, 3, MakeBlockHash(0x77)));
    idx.IncrementMismatches();
    idx.IncrementMismatches();

    const int      h_before     = idx.LastIndexedHeight();
    const bool     synced_before = idx.IsSynced();
    const uint64_t mm_before    = idx.MismatchCount();

    // Second Init must return true and be a no-op.
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), h_before);
    BOOST_CHECK_EQUAL(idx.IsSynced(), synced_before);
    BOOST_CHECK_EQUAL(idx.MismatchCount(), mm_before);
}

// R2 (Cursor 2nd-pass): StartBackgroundSync called before Init must NOT
// spawn a thread and must log an error.
BOOST_AUTO_TEST_CASE(start_sync_before_init_does_not_spawn) {
    CTxIndex idx;
    // No Init call. m_db, m_chain_db are both null.
    idx.StartBackgroundSync();
    // No way to directly observe thread spawn; the load-bearing assertion
    // is that the destructor runs cleanly without joining a never-spawned
    // thread (idx.Stop() called from dtor must be a no-op).
    // If a thread had been spawned, it would deadlock on the un-set
    // m_chain_db pointer or crash; the test would never return.
    idx.Stop();
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
}

// R2 second variant: StartBackgroundSync called after Init but with empty
// chainstate (GetTip()==nullptr) must NOT spawn.
BOOST_AUTO_TEST_CASE(start_sync_with_empty_chainstate_does_not_spawn) {
    TempDbScope scope_idx("r2_empty_idx");
    TempDbScope scope_chain("r2_empty_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    g_chainstate.Cleanup(); // ensure tip is nullptr

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    // Brief wait; if a thread had spawned, IsSynced might flip.
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    idx.Stop();
    g_chainstate.Cleanup();
}

// SEC-MD-2 regression: a Start → Stop → Start sequence must produce a
// thread that actually runs to completion. Before the fix, the second
// Start observed m_interrupt latched true from the first Stop and the
// new thread exited at its first interrupt check — a silent no-op.
BOOST_AUTO_TEST_CASE(start_stop_start_resumes_sync_after_interrupt_clear) {
    TempDbScope scope_idx("md2_idx");
    TempDbScope scope_chain("md2_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

    // First cycle: full sync.
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
    idx.Stop();
    BOOST_CHECK(idx.IsSynced());

    // Extend the chain so the second cycle has new work to do.
    fix.Build(kN + 4, chain_db);   // height 0..(kN+3) now
    constexpr int kN2 = kN + 4;

    // SEC-MD-2: re-Start must clear m_interrupt and spawn a working thread.
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN2 - 1);

    // Verify the new blocks were actually indexed (substantive work).
    for (int h = kN; h < kN2; ++h) {
        uint256 fb;
        uint32_t fp = 0;
        BOOST_REQUIRE(idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
        BOOST_CHECK(fb == fix.per_height_hash[h]);
    }

    idx.Stop();
    g_chainstate.Cleanup();
}

// SEC-MD-1 regression: two concurrent StartBackgroundSync calls must NOT
// both reach the m_sync_thread assignment (which would terminate the
// program). The m_starting gate makes the second concurrent caller a
// no-op even when the first is between mutex release and thread assign.
BOOST_AUTO_TEST_CASE(concurrent_start_no_double_spawn) {
    TempDbScope scope_idx("md1_idx");
    TempDbScope scope_chain("md1_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

    // Hammer Start from 4 threads simultaneously. Without the m_starting
    // gate, two concurrent threads passing the joinable() check would
    // both reach `m_sync_thread = std::thread(...)` — std::terminate.
    // With the gate, exactly one wins; the others see m_starting==true
    // or m_sync_thread.joinable()==true and bail.
    constexpr int kStarters = 4;
    std::vector<std::thread> starters;
    starters.reserve(kStarters);
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    for (int i = 0; i < kStarters; ++i) {
        starters.emplace_back([&]() {
            ready.fetch_add(1);
            while (!go.load()) std::this_thread::yield();
            idx.StartBackgroundSync();
        });
    }
    while (ready.load() < kStarters) std::this_thread::yield();
    go.store(true);
    for (auto& t : starters) t.join();

    // If any of the 4 starters double-spawned, std::terminate would have
    // killed the test process. Reaching here proves the gate works.
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);

    idx.Stop();
    g_chainstate.Cleanup();
}

// ===========================================================================
// PR-7G: BaseIndex-pattern tests (R1) and defensive-fix tests (R2-R6, L3).
// ===========================================================================

// PR-7G E.1: live connect callback gated on IsSynced. With m_synced=false,
// firing a connect callback for height H must NOT write the index. The
// callback path is deliberately mimicked here (the lambda body is small
// and lives in dilithion-node.cpp / dilv-node.cpp). Without the IsSynced
// gate, FindTx(txid_in_H) would return true after the simulated callback.
BOOST_AUTO_TEST_CASE(live_callback_gated_until_synced) {
    TempDbScope scope_idx("e1_idx");
    TempDbScope scope_chain("e1_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

    // m_synced is false at Init time; verify the gate.
    BOOST_REQUIRE_EQUAL(idx.IsSynced(), false);

    // Simulate the live connect callback for height 0. The lambda's body
    // (see dilithion-node.cpp PR-7G R1 callback) is:
    //     if (g_tx_index && g_tx_index->IsSynced() &&
    //         !g_tx_index->WriteBlock(b, h, hh)) { ... }
    // We mimic the gate at the test boundary so the test exercises the
    // semantic, not the lambda's literal text.
    const int h_gated = 0;
    CBlock blk0 = MakeBlock({fix.per_height_tx[h_gated]});
    blk0.hashPrevBlock = uint256();
    if (idx.IsSynced()) {
        BOOST_REQUIRE(idx.WriteBlock(blk0, h_gated, fix.per_height_hash[h_gated]));
    }
    // After the gated callback, FindTx must return false — the index has
    // not yet seen this tx.
    {
        uint256 fb;
        uint32_t fp = 0;
        BOOST_CHECK(!idx.FindTx(fix.per_height_tx[h_gated]->GetHash(), fb, fp));
    }

    // Now run the reindex thread to completion so m_synced flips to true.
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE(idx.IsSynced());
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // Synthesize a NEW block at height kN and fire the (now ungated)
    // callback. The gate should now be open; FindTx must succeed.
    auto tx_kN = MakeUniqueTx(0xAB, 0xCD);
    CBlock blk_kN = MakeBlock({tx_kN});
    blk_kN.hashPrevBlock = fix.per_height_hash[kN - 1];
    uint256 hash_kN = HashForHeight(kN);

    if (idx.IsSynced()) {
        BOOST_REQUIRE(idx.WriteBlock(blk_kN, kN, hash_kN));
    }
    {
        uint256 fb;
        uint32_t fp = 0;
        BOOST_CHECK(idx.FindTx(tx_kN->GetHash(), fb, fp));
        BOOST_CHECK(fb == hash_kN);
    }

    idx.Stop();
    g_chainstate.Cleanup();
}

// PR-7G E.2: a tip advance during the walk is caught. Use the
// g_walk_iteration_count test seam to detect when the walk has started;
// inject M new blocks at that point; assert all N+M blocks end up in the
// index.
//
// MECHANISM, since the BaseIndex port: there is no per-height outer loop
// any more. The sync thread follows the best block's `pnext` under cs_main
// one step at a time, so blocks appended (and linked) before it reaches the
// old tip are walked like any other; and when it does reach the tip it
// re-checks "still at tip" WITH cs_main held before storing m_synced. The
// assertion below (all N+M txs findable) is unchanged: it is the INTENT of
// this test, not the old loop shape.
BOOST_AUTO_TEST_CASE(reindex_outer_loop_catches_tip_advance) {
    TempDbScope scope_idx("e2_idx");
    TempDbScope scope_chain("e2_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    // kN_initial only has to be comfortably above kParkAt below: the
    // "extension lands mid-walk" precondition is no longer bought with
    // walk-duration (that was the lost timing bet -- see the FLAKE FIX note
    // below) but with the gated pause, which holds the walker at kParkAt
    // until this thread releases it. The load-bearing assertion is
    // unchanged: all N+M txs are findable.
    constexpr int kN_initial = 2000;
    constexpr int kM_extra   = 50;
    ChainFixture fix;
    fix.Build(kN_initial, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

    // FLAKE FIX 2026-09-18, second cut (test-side; NOT a production defect).
    // MEASURED on Windows, n=20 per cell: waiting only for the walk counter to
    // advance is a LOST timing bet -- tx 7/20 and cs 2/20 failed with
    // `[kN-1 != kN+kM-1]`, and wrapping the append in one continuous cs_main
    // hold (which does mirror ActivateBestChain, and is kept below) did NOT
    // change that: 3/20 and 6/20. The window is not the half-linked chain; it
    // is that on a fast build the walker finishes all 2000 original heights and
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
        ~ParkGuard() { tx_index_test_hooks::g_pause_before_write_at_height.store(-1); }
    } park_guard;
    tx_index_test_hooks::g_pause_before_write_at_height.store(kParkAt);
    const uint64_t pre_park = tx_index_test_hooks::g_pause_reached_write.load();
    const uint64_t pre_walk_count =
        tx_index_test_hooks::g_walk_iteration_count.load();
    idx.StartBackgroundSync();

    // Wait until the walker is PARKED mid-walk (it stops before writing
    // kParkAt), then extend the chain. REACHED, not assumed.
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (tx_index_test_hooks::g_pause_reached_write.load() == pre_park &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_pause_reached_write.load() == pre_park + 1,
                          "UNMEASURED: the walker never parked at height " << kParkAt);
    BOOST_REQUIRE(tx_index_test_hooks::g_walk_iteration_count.load() > pre_walk_count);

    // Extend chainstate by kM_extra blocks. ChainFixture::Build wipes prior
    // state, so we manually append below — preserving the tx_index's
    // already-running thread state.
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
        // Find current tip pointer.
        CBlockIndex* prev_idx =
            g_chainstate.GetBlockIndex(fix.per_height_hash[kN_initial - 1]);
        BOOST_REQUIRE(prev_idx != nullptr);

        for (int h = kN_initial; h < kN_initial + kM_extra; ++h) {
            uint256 block_hash = HashForHeight(h);
            fix.per_height_hash.push_back(block_hash);
            auto tx = MakeUniqueTx(static_cast<uint8_t>(h & 0xFF),
                                   static_cast<uint8_t>((h >> 8) & 0xFF));
            fix.per_height_tx.push_back(tx);

            CBlock block = MakeBlock({tx});
            block.hashPrevBlock = fix.per_height_hash[h - 1];
            BOOST_REQUIRE(chain_db.WriteBlock(block_hash, block));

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
        // SetTip, not SetTipForTest: the sync thread is already running and reads the
        // tip via GetTip() under cs_main, so this write must take cs_main too
        // (SetTipForTest assigns pindexTip unlocked -- a data race under TSan).
        //
        // The `pnext = raw` writes above are still unlocked (cs_main is private to
        // tests), and the sync thread now reads pnext ONLY under cs_main, so this
        // lock is also what orders those writes before the reads. The production
        // pairing (DisconnectTip writer vs the sync reader) is measured by the
        // standalone harness src/test/tx_index_pnext_race_tsan.cpp, not here.
        g_chainstate.SetTip(prev_idx);
    }
    // Release the park: the walker resumes at kParkAt with the extension
    // already linked AND authoritative, and must follow pnext to the new tip.
    tx_index_test_hooks::g_pause_before_write_at_height.store(-1);

    // The walk must catch the tip advance. Wait for IsSynced.
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN_initial + kM_extra - 1);

    // All N+M blocks' txs must be findable.
    for (int h = 0; h < kN_initial + kM_extra; ++h) {
        uint256 fb;
        uint32_t fp = 0;
        BOOST_REQUIRE_MESSAGE(idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp),
                              "missing tx at height " << h);
        BOOST_CHECK(fb == fix.per_height_hash[h]);
    }

    idx.Stop();
    g_chainstate.Cleanup();
}

// PR-7G E.3: meta-height resume invariant. Verifies that a reindex
// thread spawned with m_last_height already at a non-zero seed value
// (from prior on-disk meta) walks from m_last_height+1 to tip without
// re-walking blocks below the seed.
//
// Naming history (PR-7G C3 rename): originally posed as a "leapfrog
// regression" test, but review noted that THIS test
// does not actually exercise the FA-HI-1 racing-callback vector --
// the non-vacuous proof of R1 is E.2 (`reindex_outer_loop_catches_
// tip_advance`), which DOES exercise the racing-tip-advance path via
// the g_walk_iteration_count test seam. This test asserts a different
// (also valuable) invariant: meta-height resume correctness. The
// docstring no longer claims "would fail without R1" because the
// scenario here would pass under both pre- and post-fix code -- the
// pre-fix bug was the racing callback, not meta resume.
BOOST_AUTO_TEST_CASE(reindex_resumes_from_meta_height_after_high_seed) {
    TempDbScope scope_idx("e3_idx");
    TempDbScope scope_chain("e3_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 20;
    constexpr int kLeapfrogHeight = 15;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    // Step 1: open the index, force-write the high-height block via
    // direct WriteBlock to push m_last_height to 15 and persist that
    // value in the on-disk meta. This sets up a "seeded" index whose
    // next reindex must resume from height 16 (m_last_height + 1) and
    // walk to tip, without re-walking heights 0..15.
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

        CBlock blk_leap;
        BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[kLeapfrogHeight], blk_leap));
        BOOST_REQUIRE(idx.WriteBlock(blk_leap, kLeapfrogHeight,
                                     fix.per_height_hash[kLeapfrogHeight]));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kLeapfrogHeight);
        // No Stop() needed — destructor closes leveldb.
    }

    // Step 2: re-open and run the reindex thread. SyncLoop must:
    //   (a) read the persisted m_last_height (=15) from on-disk meta
    //   (b) start the inner walk at m_last_height + 1 = 16
    //   (c) write heights 16..tip (the sync thread follows pnext under cs_main)
    //   (d) NOT re-walk heights 0..15 (already-indexed range)
    //   (e) reach m_synced=true once tip is stable across a full pass
    //
    // Heights 0..14 are deliberately absent from the index in this
    // test. In production the only way to reach this state is via the
    // C7 startup integrity wipe (which would zero m_last_height) -- the
    // gap is recoverable, not silently persistent. This test asserts
    // the resume-mechanic, not the gap-handling policy.
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kLeapfrogHeight);

        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

        // Heights 16..kN-1 must be findable (walked by the reindex).
        for (int h = kLeapfrogHeight + 1; h < kN; ++h) {
            uint256 fb;
            uint32_t fp = 0;
            BOOST_REQUIRE_MESSAGE(
                idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp),
                "post-resume tx missing at height " << h);
        }

        // The seed block itself (15) is findable -- we wrote it directly.
        {
            uint256 fb;
            uint32_t fp = 0;
            BOOST_CHECK(idx.FindTx(fix.per_height_tx[kLeapfrogHeight]->GetHash(),
                                   fb, fp));
        }

        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// PR-7G E.4: EraseBlock failure sets the sticky m_corrupted flag.
// Uses the g_force_eraseblock_failure test-hook seam to inject a
// leveldb write failure without filesystem fragility. Asserts:
//   (a) IsCorrupted() flips to true after the failure;
//   (b) IsCorrupted() is sticky across subsequent successful operations;
//   (c) WipeIndex() (the C7 / --reindex path) clears the flag.
BOOST_AUTO_TEST_CASE(eraseblock_failure_sets_corrupted_flag) {
    TempDbScope scope_idx("e4_idx");
    TempDbScope scope_chain("e4_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

        // Write block at height 0 so EraseBlock has something to undo.
        CBlock blk0 = MakeBlock({fix.per_height_tx[0]});
        blk0.hashPrevBlock = uint256();
        BOOST_REQUIRE(idx.WriteBlock(blk0, 0, fix.per_height_hash[0]));
        BOOST_REQUIRE(!idx.IsCorrupted());

        // Inject leveldb-failure into EraseBlock.
        tx_index_test_hooks::g_force_eraseblock_failure.store(true);
        const bool erased = idx.EraseBlock(blk0, 0, fix.per_height_hash[0]);
        tx_index_test_hooks::g_force_eraseblock_failure.store(false);

        BOOST_CHECK(!erased);          // EraseBlock surfaced the leveldb failure
        BOOST_CHECK(idx.IsCorrupted()); // sticky flag is set

        // Stickiness: subsequent successful WriteBlock at height 1 does NOT
        // clear the flag. (The flag is intentionally sticky; only WipeIndex
        // or process restart clears it.)
        CBlock blk1 = MakeBlock({fix.per_height_tx[1]});
        blk1.hashPrevBlock = fix.per_height_hash[0];
        (void)idx.WriteBlock(blk1, 1, fix.per_height_hash[1]);
        BOOST_CHECK(idx.IsCorrupted());

        idx.Stop();
        // idx destructs at scope exit, releasing the leveldb LOCK file
        // so the raw-DB::Open below can acquire it.
    }

    // PR-7G C2: extend the test to actually exercise the C7 wipe path.
    // The pre-fix docstring promised "WipeIndex() clears the flag" but
    // the body never exercised it. Now we forge a best-block hash that
    // is in no block index, so the C7 startup integrity check (Init: the
    // best block named by meta must resolve) invokes WipeIndex() on
    // re-open. C7 only fires when the chainstate has a tip (otherwise it
    // leaves the index untouched).
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = false;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> raw_db(raw);

        std::string meta_key("\x00meta", 5);
        char value[37];
        std::memset(value, 0, 37);
        value[0] = 0x02;       // META_SCHEMA_VERSION
        int32_t h = 0;
        std::memcpy(&value[1], &h, 4);
        std::memset(&value[5], 0xCC, 32);  // a hash that is in no block index
        BOOST_REQUIRE(raw_db->Put(leveldb::WriteOptions(),
                                  leveldb::Slice(meta_key.data(), meta_key.size()),
                                  leveldb::Slice(value, 37)).ok());
    }

    // Re-open via a fresh CTxIndex. Init() reads forged meta, runs C7,
    // detects truncated-hash mismatch against chainstate, calls
    // WipeIndex() which (per R2) sets m_corrupted=false on success.
    // Observable proof that WipeIndex actually ran: LastIndexedHeight is
    // reset to -1 (Init line 287). The flag-clears claim is the
    // post-condition `!idx2.IsCorrupted()` -- on a fresh instance the
    // flag starts false, but a buggy WipeIndex that mistakenly raised
    // the flag (or a regression that skipped the store(false) line)
    // would surface here.
    {
        CTxIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), -1);
        BOOST_CHECK(!idx2.IsCorrupted());
        idx2.Stop();
    }

    g_chainstate.Cleanup();
}

// PR-7G E.5: Init rejects pathological INT_MAX meta height. Without the
// R5 bound check, SyncLoop's `current = m_last_height + 1` overflows and
// wraps to INT_MIN, causing a near-2^31-iteration hang. The R5 fix
// detects the out-of-bounds value, wipes, and treats as cold-start.
BOOST_AUTO_TEST_CASE(init_rejects_int_max_meta) {
    TempDbScope scope_idx("e5_idx");
    TempDbScope scope_chain("e5_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 3;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    // Open the leveldb directly and forge a meta with last_indexed=INT_MAX.
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        opts.create_if_missing = true;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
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

    // Re-open via CTxIndex::Init. R5 must detect, wipe, and reset to -1.
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);

        // Run a brief reindex pass to confirm the sync starts cold (from
        // genesis) after the wipe and completes.
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// PR-7G E.6 (R6 / FA-MD-5): the walk never guesses. Build a 3-block
// fixture (heights 0..2), inject a SECOND block at height 1 alongside the
// main-chain one, and clear pnext on the original height-1 block so the
// chain links contradict the tip's ancestry (block 2's pprev is block 1,
// but block 1 is not linked as main-chain). Since the BaseIndex port the
// walk follows the best block's pnext under cs_main: from genesis it
// reaches block 1 and finds it is neither the tip nor linked onward, and
// BAILS (SyncStep::Kind::Bail) rather than write it. The assertions are
// unchanged: nothing at height 1 is indexed, m_last_height stays below it,
// m_synced stays false.
// Name kept: the contract's R6/FA-MD-5 row cites this exact case name; the
// mechanism it now drives is SyncStep::Kind::Bail (fold r1 LOW-8).
BOOST_AUTO_TEST_CASE(reindex_skips_height_with_no_main_chain) {
    TempDbScope scope_idx("e6_idx");
    TempDbScope scope_chain("e6_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 3;       // heights 0, 1, 2
    ChainFixture fix;
    fix.Build(kN, chain_db);

    constexpr int kContested = 1;
    CBlockIndex* prev_idx = g_chainstate.GetBlockIndex(fix.per_height_hash[0]);
    CBlockIndex* main_at_contested =
        g_chainstate.GetBlockIndex(fix.per_height_hash[kContested]);
    BOOST_REQUIRE(prev_idx != nullptr);
    BOOST_REQUIRE(main_at_contested != nullptr);

    // Inject a second competing block at the contested height.
    auto tx_competitor = MakeUniqueTx(0xA1, 0x10);
    CBlock blk_competitor = MakeBlock({tx_competitor});
    blk_competitor.hashPrevBlock = fix.per_height_hash[0];

    uint256 hash_competitor = MakeBlockHash(0x71);
    BOOST_REQUIRE(chain_db.WriteBlock(hash_competitor, blk_competitor));

    auto pidx_competitor = std::make_unique<CBlockIndex>();
    pidx_competitor->nHeight = kContested;
    pidx_competitor->phashBlock = hash_competitor;
    pidx_competitor->pprev = prev_idx;
    pidx_competitor->pnext = nullptr;       // !IsOnMainChain
    pidx_competitor->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                               CBlockIndex::BLOCK_HAVE_DATA;
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash_competitor,
                                              std::move(pidx_competitor)));

    // Clear pnext on the original height-1 block so it ALSO reports
    // !IsOnMainChain. Now both blocks at height 1 have pnext=nullptr.
    main_at_contested->pnext = nullptr;

    // Tip is still the height-2 block (its pnext is null naturally).
    g_chainstate.SetTipForTest(
        g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 1]));

    // Run the reindex. The sync thread will:
    //   - genesis: write it (m_last_height = 0)
    //   - next: genesis->pnext is block 1, which is neither the tip nor
    //           linked as main-chain -> Bail
    // SyncLoop returns without setting m_synced; m_last_height stays at 0.
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();

    // Wait briefly for the walk to bail. Without success there is no
    // m_synced=true to wait for; we just need the thread to complete.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    idx.Stop();

    // The contested-height records (both candidates) must NOT be found.
    {
        uint256 fb;
        uint32_t fp = 0;
        BOOST_CHECK(!idx.FindTx(tx_competitor->GetHash(), fb, fp));
        BOOST_CHECK(!idx.FindTx(fix.per_height_tx[kContested]->GetHash(),
                                fb, fp));
    }

    // Height 0 IS findable (it was unambiguous and walked first).
    {
        uint256 fb;
        uint32_t fp = 0;
        BOOST_CHECK(idx.FindTx(fix.per_height_tx[0]->GetHash(), fb, fp));
    }

    // m_last_height was NOT advanced past the contested height.
    BOOST_CHECK_LT(idx.LastIndexedHeight(), kContested);

    // The walk bailed; m_synced stays false so operators detect.
    BOOST_CHECK(!idx.IsSynced());

    g_chainstate.Cleanup();
}

// getindexinfo schema-lock-in test (review concern from the
// getindexinfo PR diff audit). The handler is a pure formatter on the
// already-tested CTxIndex APIs (IsSynced, LastIndexedHeight); this test
// locks the JSON shape against accidental future drift -- the case that
// would silently break Explorer/wallet/exchange health pages without
// any compiler warning.
//
// Three response shapes covered:
//   (a) g_tx_index == nullptr            -> "{}"
//   (b) txindex enabled, mid-sync        -> {"txindex":{"synced":false,"best_block_height":-1,"corrupted":false}}
//   (c) txindex enabled, synced+at-tip   -> {"txindex":{"synced":true,"best_block_height":N,"corrupted":false}}
// `corrupted` was added by the BaseIndex port's fold r1 (port review D-4);
// `wiped_this_start` / `wipe_reason` by fold r3 (port review R3-2).
//
// The handler is `static` precisely so this test can call it directly
// without standing up an HTTP server.
BOOST_AUTO_TEST_CASE(getindexinfo_schema_lock_in) {
    // (a) No index registered.
    BOOST_REQUIRE(g_tx_index == nullptr);
    BOOST_CHECK_EQUAL(CRPCServer::RPC_GetIndexInfo(""), std::string("{}"));

    TempDbScope scope_idx("getindexinfo_idx");
    TempDbScope scope_chain("getindexinfo_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    // Stand up g_tx_index as the global the handler reads.
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(scope_idx.path(), &chain_db));

    // (b) Cold-start: registered but no rows written yet.
    BOOST_CHECK(!g_tx_index->IsSynced());
    BOOST_CHECK_EQUAL(g_tx_index->LastIndexedHeight(), -1);
    BOOST_CHECK_EQUAL(
        CRPCServer::RPC_GetIndexInfo(""),
        std::string("{\"txindex\":{\"synced\":false,\"best_block_height\":-1,\"corrupted\":false,\"wiped_this_start\":false,\"wipe_reason\":\"\",\"last_wipe_reason\":\"\",\"last_wipe_time\":0,\"sync_stopped_reason\":\"\",\"sync_stopped_time\":0}}"));

    // (c) Run the reindex to completion, then check the synced shape.
    g_tx_index->StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(5)));
    BOOST_CHECK(g_tx_index->IsSynced());
    BOOST_CHECK_EQUAL(g_tx_index->LastIndexedHeight(), kN - 1);
    BOOST_CHECK_EQUAL(
        CRPCServer::RPC_GetIndexInfo(""),
        std::string("{\"txindex\":{\"synced\":true,\"best_block_height\":3,\"corrupted\":false,\"wiped_this_start\":false,\"wipe_reason\":\"\",\"last_wipe_reason\":\"\",\"last_wipe_time\":0,\"sync_stopped_reason\":\"\",\"sync_stopped_time\":0}}"));

    // Tear down: g_tx_index destruction joins the reindex thread.
    g_tx_index->Stop();
    g_tx_index.reset();

    // Post-teardown: back to the {} shape.
    BOOST_CHECK_EQUAL(CRPCServer::RPC_GetIndexInfo(""), std::string("{}"));

    g_chainstate.Cleanup();
}

// Fold r4 (MEDIUM-3 r4): the R3-2 lock-in sites compare defaults with
// defaults. This arm drives a startup wipe whose reason carries `"`, `\`
// and a control byte -- the marker path: MarkCorrupted's stored text is
// embedded in the reason at the next Init -- and asserts the getindexinfo
// JSON parses and round-trips it through the SHARED CRPCServer::EscapeJSON.
// Mutant "hardcodefields" (both fields emitted as their defaults) ->
// wiped_this_start reads false and the reason comes back empty.
BOOST_AUTO_TEST_CASE(startup_wipe_reason_round_trips_through_getindexinfo) {
    BOOST_REQUIRE(g_tx_index == nullptr);
    // The shared escaper on the bytes it must transform.
    BOOST_CHECK_EQUAL(CRPCServer::EscapeJSON("a\"b\\c\n"), std::string("a\\\"b\\\\c\\n"));

    TempDbScope scope_idx("r4escape_idx");
    TempDbScope scope_chain("r4escape_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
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
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope_idx.path(), &raw).ok());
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
        BOOST_REQUIRE_MESSAGE(parsed.contains("txindex"), "json was: " << json);
        BOOST_CHECK_EQUAL(parsed["txindex"]["wiped_this_start"].get<bool>(), true);
        BOOST_CHECK_EQUAL(parsed["txindex"]["wipe_reason"].get<std::string>(), reason);
        BOOST_CHECK_EQUAL(parsed["txindex"]["corrupted"].get<bool>(), false);   // the wipe consumed the marker
    };

    // (1) `"`, `\`, a TAB and a byte >= 0x80: the accessor maps the two
    // non-printables to '?' (r5 LOW-2) and the JSON round-trips the rest.
    std::string hostile = "why \"quoted\" and back\\slash\ttab";
    hostile.push_back(static_cast<char>(0x80));
    hostile += "end";
    plant(hostile);
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(scope_idx.path(), &chain_db));
    BOOST_REQUIRE_EQUAL(g_tx_index->LastIndexedHeight(), -1);        // REACHED: the marker wiped
    BOOST_REQUIRE(g_tx_index->WipedThisStart());
    {
        const std::string reason = g_tx_index->StartupWipeReason();
        BOOST_REQUIRE_MESSAGE(reason.find("marked corrupt in a previous run: why \"quoted\" and back\\slash?tab?end") != std::string::npos,
                              "reason was: " << reason);
        BOOST_CHECK_MESSAGE(printable_ascii(reason), "reason carries a non-printable byte: " << reason);
        round_trip(reason);
    }
    g_tx_index->Stop();
    g_tx_index.reset();

    // (2) a 1 KB marker value: capped at 256 bytes + the truncation tag.
    plant(std::string(1024, 'A'));
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(scope_idx.path(), &chain_db));
    BOOST_REQUIRE_EQUAL(g_tx_index->LastIndexedHeight(), -1);
    BOOST_REQUIRE(g_tx_index->WipedThisStart());
    {
        const std::string reason = g_tx_index->StartupWipeReason();
        BOOST_CHECK_LE(reason.size(), 256u + std::strlen("...[truncated]"));
        BOOST_CHECK_MESSAGE(reason.size() >= std::strlen("...[truncated]") &&
                            reason.compare(reason.size() - std::strlen("...[truncated]"),
                                           std::strlen("...[truncated]"), "...[truncated]") == 0,
                            "reason was not truncated: " << reason);
        BOOST_CHECK(printable_ascii(reason));
        round_trip(reason);
    }
    g_tx_index->Stop();
    g_tx_index.reset();
    g_chainstate.Cleanup();
}

// ===========================================================================
// B2 (contract tx-index-pnext-race AC-1): a reorg that lands BELOW the walk
// frontier while the index is not yet synced must be REWOUND. RED on the
// pre-port tree; GREEN after.
//
// Production reaches the interleaving inside one sync. To make it
// deterministic, the arm splits it into two walks on ONE CTxIndex instance:
//   phase 1  the old branch [0, kP) with tip kP-1; the walk writes [0, kP-1].
//   reorg    with no index thread running: fork at kH-1, a new branch
//            [kH, kTipNew], the tip set via the LOCKING SetTip.
//   phase 2  Stop() (joins) then StartBackgroundSync() (which clears m_synced)
//            walks [kP, kTipNew].
// Phase 2 runs the same SyncLoop code. Init (and its C7 check) is
// deliberately NOT re-run, matching production's in-process continuation.
// What this arm does NOT show: that the connect/disconnect callbacks are
// gated off while !IsSynced() (so nothing erases the orphan) -- that gate is
// CTxIndex::BlockConnected/BlockDisconnected's first line and is exercised
// by sync_handoff_window_block_is_indexed. (A first version aborted the walk
// with a pprev-less placeholder tip, which trips AddBlockIndex's invariant.)
// ===========================================================================
namespace {

enum class B2Mode { Reorg, NoReorg };

void RunB2TxArm(B2Mode mode) {
    const bool reorg = (mode == B2Mode::Reorg);
    TempDbScope scope_idx(reorg ? "b2_red_idx" : "b2_ctl_idx");
    TempDbScope scope_chain(reorg ? "b2_red_chain" : "b2_ctl_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;        // first height the reorg replaces
    constexpr int kP = 15;        // walk frontier after phase 1
    constexpr int kTipNew = 30;   // tip after the reorg (or the extension)

    ChainFixture fix;
    fix.Build(kP, chain_db);      // old branch [0, kP), tip = kP-1

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

    // ---- phase 1: walk [0, kP-1] --------------------------------------------
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    idx.Stop();
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);
    {
        // REACHED: the block the reorg will orphan really was written.
        uint256 fb;
        uint32_t fp = 0;
        BOOST_REQUIRE(idx.FindTx(fix.per_height_tx[kH]->GetHash(), fb, fp));
        BOOST_REQUIRE(fb == fix.per_height_hash[kH]);
    }

    // ---- reorg at kH-1 (or, for the control, a plain extension from kP-1) ---
    std::vector<CTransactionRef> new_tx(kTipNew + 1);
    std::vector<uint256>         new_hash(kTipNew + 1);
    const int first_new = reorg ? kH : kP;
    CBlockIndex* prev = g_chainstate.GetBlockIndex(fix.per_height_hash[first_new - 1]);
    BOOST_REQUIRE(prev != nullptr);
    if (reorg) {
        for (int h = kH; h < kP; ++h) {
            g_chainstate.GetBlockIndex(fix.per_height_hash[h])->pnext = nullptr;
        }
    }
    for (int h = first_new; h <= kTipNew; ++h) {
        new_hash[h] = HashForHeight(h);
        if (reorg) new_hash[h].data[30] = 0xBB;   // distinct from the old branch
        new_tx[h] = reorg ? MakeUniqueTx(static_cast<uint8_t>(h & 0xFF), 0x77)
                          : MakeUniqueTx(static_cast<uint8_t>(h & 0xFF),
                                         static_cast<uint8_t>((h >> 8) & 0xFF));
        CBlock block = MakeBlock({new_tx[h]});
        block.hashPrevBlock = prev->GetBlockHash();
        BOOST_REQUIRE(chain_db.WriteBlock(new_hash[h], block));

        auto pidx = std::make_unique<CBlockIndex>();
        pidx->nHeight = h;
        pidx->phashBlock = new_hash[h];
        pidx->pprev = prev;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER |
                        CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(new_hash[h], std::move(pidx)));
        prev->pnext = raw;
        prev = raw;
    }
    g_chainstate.SetTip(prev);

    // ---- phase 2 ------------------------------------------------------------
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);

    // ---- verdict ------------------------------------------------------------
    int orphans_still_indexed = 0;   // old-branch txs at [kH, kP) that still resolve
    int active_missing = 0;          // active-chain txs at [kH, kTipNew] not resolving to their block
    for (int h = kH; h <= kTipNew; ++h) {
        uint256 fb;
        uint32_t fp = 0;
        if (reorg && h < kP && idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp)) {
            ++orphans_still_indexed;
        }
        const CTransactionRef& active_tx = (h < first_new) ? fix.per_height_tx[h] : new_tx[h];
        const uint256& active_hash = (h < first_new) ? fix.per_height_hash[h] : new_hash[h];
        uint256 fb2;
        uint32_t fp2 = 0;
        if (!idx.FindTx(active_tx->GetHash(), fb2, fp2) || !(fb2 == active_hash)) {
            ++active_missing;
        }
    }
    BOOST_TEST_MESSAGE("B2 tx arm (" << (reorg ? "reorg" : "control")
                       << "): orphans_still_indexed=" << orphans_still_indexed
                       << " active_missing=" << active_missing);
    BOOST_CHECK_EQUAL(orphans_still_indexed, 0);
    BOOST_CHECK_EQUAL(active_missing, 0);

    idx.Stop();
    g_chainstate.Cleanup();
}

}  // namespace

BOOST_AUTO_TEST_CASE(b2_reorg_below_frontier_is_rewound) {
    RunB2TxArm(B2Mode::Reorg);
}

BOOST_AUTO_TEST_CASE(b2_control_no_reorg) {
    RunB2TxArm(B2Mode::NoReorg);
}

// ===========================================================================
// BaseIndex-port arms (contract tx-index-pnext-race, D-DIL-2026-09-18-3).
// Each arm names its REACHED guard; an arm whose guard fails is UNMEASURED,
// never PASS or FAIL.
// ===========================================================================
namespace {

// Resets every gated pause on scope exit, including on a BOOST_REQUIRE
// failure, so a stuck hook cannot leak into the next test.
struct PauseHooksGuard {
    PauseHooksGuard() { Reset(); }
    ~PauseHooksGuard() { Reset(); }
    static void Reset() {
        tx_index_test_hooks::g_pause_before_locked_recheck.store(false);
        tx_index_test_hooks::g_pause_before_write_at_height.store(-1);
        tx_index_test_hooks::g_pause_in_rewind_after_erases.store(-1);
        tx_index_test_hooks::g_pause_in_resume_before_join.store(false);
        tx_index_test_hooks::g_force_respawn_failure.store(false);
        tx_index_test_hooks::g_force_resume_throw_site.store(0);
        tx_index_test_hooks::g_force_start_throw.store(false);
        tx_index_test_hooks::g_force_start_throw_after_spawn.store(false);
        tx_index_test_hooks::g_pause_in_start_before_recheck.store(false);
        tx_index_test_hooks::g_pause_in_start_after_recheck.store(false);
    }
};

// Poll ONE seam's arrival counter until it reads exactly pre+1: the sync
// thread arrived at THAT seam, once (fold r1 MEDIUM-6: one counter per seam,
// so an arm cannot pass on some other armed seam).
bool WaitForPause(const std::atomic<uint64_t>& reached, uint64_t pre,
                  std::chrono::milliseconds timeout) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (reached.load() == pre + 1) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return reached.load() == pre + 1;
}

// Rebuild g_chainstate's block index from ONE list of hashes by height --
// what the production loader does on restart: it walks back from the
// PERSISTED best block only, so side branches and anything above the
// persisted tip are absent (port review D-1). Block bodies stay in chain_db.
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

// RAII cerr capture for operator-visible log lines.
class CerrCapture {
public:
    CerrCapture() : m_old(std::cerr.rdbuf(m_buf.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(m_old); }
    std::string str() const { return m_buf.str(); }
private:
    std::stringstream m_buf;
    std::streambuf*   m_old;
};

// A branch appended to the chain: per-height tx and hash, indexed by height.
struct Branch {
    std::vector<CTransactionRef> tx;
    std::vector<uint256>         hash;
};

// Append blocks [first, last] descending from the block `parent_hash`. When
// `unlink` is given, those (old-branch) blocks have their pnext cleared
// first, which is what DisconnectTip does. Every new block is written to
// chain_db, inserted into the block index and linked by pnext; the tip is
// set with the LOCKING SetTip so a running sync thread (which reads the tip
// and pnext only under cs_main) observes a consistent chain.
Branch AppendBranch(CBlockchainDB& chain_db, const uint256& parent_hash,
                    int first, int last, uint8_t variant,
                    const std::vector<uint256>* unlink) {
    Branch b;
    b.tx.resize(last + 1);
    b.hash.resize(last + 1);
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
        b.tx[h] = MakeUniqueTx(static_cast<uint8_t>(h & 0xFF), variant);
        CBlock block = MakeBlock({b.tx[h]});
        block.hashPrevBlock = prev->GetBlockHash();
        BOOST_REQUIRE(chain_db.WriteBlock(b.hash[h], block));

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
    return b;
}

// AC-1 predicates after a reorg that replaced [first_new, old_end) of `fix`
// with `nb` up to `tip`: zero old-branch txids resolve, and every active
// txid resolves to its own block.
void CheckRewoundPredicates(CTxIndex& idx, const ChainFixture& fix, const Branch& nb,
                            int first_new, int old_end, int tip, const char* tag) {
    int orphans_still_indexed = 0;
    int active_missing = 0;
    for (int h = first_new; h <= tip; ++h) {
        uint256 fb;
        uint32_t fp = 0;
        if (h < old_end && idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp)) {
            ++orphans_still_indexed;
        }
        uint256 fb2;
        uint32_t fp2 = 0;
        if (!idx.FindTx(nb.tx[h]->GetHash(), fb2, fp2) || !(fb2 == nb.hash[h])) {
            ++active_missing;
        }
    }
    for (int h = 0; h < first_new; ++h) {
        uint256 fb;
        uint32_t fp = 0;
        if (!idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp) ||
            !(fb == fix.per_height_hash[h])) {
            ++active_missing;
        }
    }
    BOOST_TEST_MESSAGE(tag << ": orphans_still_indexed=" << orphans_still_indexed
                       << " active_missing=" << active_missing);
    BOOST_CHECK_EQUAL(orphans_still_indexed, 0);
    BOOST_CHECK_EQUAL(active_missing, 0);
}

}  // namespace

// AC-8: an index DB written by the OLD binary (meta schema v1: height + 8
// truncated hash bytes) is wiped on first start with the new schema, with an
// operator-visible line, and rebuilt; a second start finds the v2 meta and
// does NOT rebuild. RED on the pre-port tree (v1 is its live schema, so Init
// keeps the records and LastIndexedHeight() == kN-1).
BOOST_AUTO_TEST_CASE(old_schema_meta_triggers_rebuild) {
    TempDbScope scope_idx("oldschema_idx");
    TempDbScope scope_chain("oldschema_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }

    // Forge EXACTLY the meta the old binary wrote: version 0x01, the real
    // height, and the first 8 bytes of the real best-block hash. Nothing
    // about it is "wrong" by the old rules -- that is the point.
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

    // First start with the new schema: wipe + operator line + rebuild.
    const uint64_t pre_wipes = tx_index_test_hooks::g_wipe_write_count.load();
    {
        std::string captured;
        CTxIndex idx;
        {
            CerrCapture cap;
            BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
            captured = cap.str();
        }
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 1u);
        BOOST_CHECK_MESSAGE(captured.find("built by a previous version") != std::string::npos,
                            "no operator-visible schema line; stderr was: " << captured);
        // Fold r1 MEDIUM-2: the node keeps STARTING. The N2 gate the mains
        // apply (RequiresReindexAcknowledgement) must be false for a start
        // that wiped a v1 index -- the rebuild is automatic (grill Q-5).
        BOOST_CHECK(idx.MigratedFromOldSchema());
        BOOST_CHECK(!idx.RequiresReindexAcknowledgement(kN - 1, /*reindex_flag=*/false));
        {
            // Control: a genuinely cold index on the same non-empty chain
            // still requires the acknowledgement, and --reindex satisfies it.
            TempDbScope scope_cold("oldschema_cold");
            CTxIndex cold;
            BOOST_REQUIRE(cold.Init(scope_cold.path(), &chain_db));
            BOOST_CHECK(!cold.MigratedFromOldSchema());
            BOOST_CHECK(cold.RequiresReindexAcknowledgement(kN - 1, false));
            BOOST_CHECK(!cold.RequiresReindexAcknowledgement(kN - 1, true));
            BOOST_CHECK(!cold.RequiresReindexAcknowledgement(0, false));
        }
        for (int h = 0; h < kN; ++h) {
            uint256 fb;
            uint32_t fp = 0;
            BOOST_CHECK(!idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
        }
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }

    // Second start: the v2 meta reopens without a rebuild.
    const uint64_t pre_wipes2 = tx_index_test_hooks::g_wipe_write_count.load();
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes2, 0u);
        BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);
        for (int h = 0; h < kN; ++h) {
            uint256 fb;
            uint32_t fp = 0;
            BOOST_CHECK(idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
        }
    }
    g_chainstate.Cleanup();
}

// AC-5 (defect C): a block connected BETWEEN the sync thread's unlocked
// "no next block" observation and its cs_main-held re-check is indexed. The
// gated pause g_pause_before_locked_recheck is that window. The block is
// connected the way production does it -- linked, tip set under cs_main,
// then the connect callback body (BlockConnected) called -- and the callback
// is GATED (the index is not yet synced), so only the locked re-check can
// catch it. Mutant (ii) "store m_synced on the first null" leaves the block
// unindexed: RED.
// REACHED: the seam's counter advanced by exactly one; the callback wrote nothing.
BOOST_AUTO_TEST_CASE(sync_handoff_window_block_is_indexed) {
    TempDbScope scope_idx("handoff_idx");
    TempDbScope scope_chain("handoff_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

    PauseHooksGuard hooks;
    tx_index_test_hooks::g_pause_before_locked_recheck.store(true);
    const uint64_t pre_reached = tx_index_test_hooks::g_pause_reached_recheck.load();

    idx.StartBackgroundSync();
    BOOST_REQUIRE_MESSAGE(WaitForPause(tx_index_test_hooks::g_pause_reached_recheck, pre_reached, std::chrono::seconds(10)),
                          "UNMEASURED: the sync thread never reached the hand-off window");
    BOOST_REQUIRE(!idx.IsSynced());
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // Connect block kN in the window, through the callback body.
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kN - 1], kN, kN, 0x51, nullptr);
    CBlock blk;
    BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kN], blk));
    {
        // Nested under cs_main, as ConnectTip fires it (review note).
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(blk, kN, nb.hash[kN]);
    }
    // REACHED: the gate held -- the callback wrote nothing while unsynced.
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    tx_index_test_hooks::g_pause_before_locked_recheck.store(false);
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));

    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN);
    {
        uint256 fb;
        uint32_t fp = 0;
        BOOST_CHECK_MESSAGE(idx.FindTx(nb.tx[kN]->GetHash(), fb, fp) && fb == nb.hash[kN],
                            "block connected in the hand-off window was not indexed");
    }
    idx.Stop();
    g_chainstate.Cleanup();
}

// AC-6 (defect B1): a reorg that lands BETWEEN the pick and WriteBlock is
// rewound. The gated pause g_pause_before_write_at_height is that window:
// the thread has chosen the old-branch block at kP and not yet written it.
// The reorg replaces [kH, kN) with a new branch to kTipNew. After release the
// thread writes the ORPHAN at kP (the write it had already decided on), then
// its next step finds the best block off the active chain, rewinds to the
// fork and walks the new branch.
// REACHED: the seam's counter advanced by exactly one with LastIndexedHeight() == kP-1.
BOOST_AUTO_TEST_CASE(pick_write_window_reorg_is_rewound) {
    TempDbScope scope_idx("pickwrite_idx");
    TempDbScope scope_chain("pickwrite_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kN = 20;
    constexpr int kTipNew = 30;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));

    PauseHooksGuard hooks;
    tx_index_test_hooks::g_pause_before_write_at_height.store(kP);
    const uint64_t pre_reached = tx_index_test_hooks::g_pause_reached_write.load();

    idx.StartBackgroundSync();
    BOOST_REQUIRE_MESSAGE(WaitForPause(tx_index_test_hooks::g_pause_reached_write, pre_reached, std::chrono::seconds(10)),
                          "UNMEASURED: the sync thread never reached the pick->write window");
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xB1, &old_branch);

    tx_index_test_hooks::g_pause_before_write_at_height.store(-1);
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
    BOOST_CHECK(!idx.IsCorrupted());
    CheckRewoundPredicates(idx, fix, nb, kH, kN, kTipNew, "pick-write window arm");

    idx.Stop();
    g_chainstate.Cleanup();
}

// AC-13 (iii) + fold r1 HIGH-1: a SYNCED index, a reorg DEEPER THAN ONE BLOCK
// delivered through the connect callback only (the disconnects were not
// delivered -- the case BaseIndex::BlockConnected's Rewind exists for). The
// callback runs under ConnectTip's cs_main, so it must NOT unwind ten blocks
// there: it hands the rewind to the sync thread (g_connect_handoffs +1,
// g_connect_rewind_erases +0, m_synced cleared, best block untouched) and
// the sync thread repairs the index OUTSIDE cs_main. Every later connect is
// gated until it re-latches.
//   mutant "delete the backstop"      -> m_synced never clears: REACHED fails
//   mutant "always rewind in place"   -> erases == 10, not 0
//   mutant "callback ignores the gate"-> phase 2 connects act while unsynced
// REACHED: after the first connect, handoffs +1 and !IsSynced().
//
// TXI (v4.6.0 CI run 37635875016, clang Release): the chain advances the way
// ConnectTip advances it -- ONE block per connect, the tip moved and the
// callback fired inside the SAME cs_main hold. This arm used to store the
// whole new branch with the tip already at kTipNew, so a sync thread that
// caught up between two iterations indexed blocks whose connects had not
// been delivered yet, and the late connect of kTipNew then found the index
// best EQUAL to the block it carried: a one-block in-place rewind (erases 1)
// that production cannot produce. The three phases below pin each
// interleaving deterministically instead of betting on one:
//   1. h == kH: the hand-off (unchanged).
//   2. (kH, kGate]: the sync thread is held at its pre-latch pause, so every
//      connect is GATED -- no erase, no second hand-off, still unsynced.
//   3. (kGate, kTipNew]: the sync thread has re-latched at kGate (the exact
//      "caught up between connects" interleaving that failed CI), so every
//      connect extends the index directly -- no erase, no hand-off.
BOOST_AUTO_TEST_CASE(live_reorg_after_sync_is_rewound) {
    TempDbScope scope_idx("livereorg_idx");
    TempDbScope scope_chain("livereorg_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kGate = 17;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC1, &old_branch);

    // AppendBranch linked the whole branch and set the tip to kTipNew. Put the
    // chain back at the fork point -- the disconnects of the old branch, whose
    // callbacks this case deliberately does not deliver -- so each iteration
    // below moves the tip exactly as ConnectTip does. No sync thread is
    // running (the first sync latched and returned), and the hold makes that
    // irrelevant anyway.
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

    // Phase 2's gate: the respawned sync thread may rewind and index, but it
    // cannot re-latch m_synced (the only m_synced=true store follows this
    // pause) until the flag clears.
    PauseHooksGuard hooks;
    tx_index_test_hooks::g_pause_before_locked_recheck.store(true);
    const uint64_t pre_reached = tx_index_test_hooks::g_pause_reached_recheck.load();

    const uint64_t pre_handoffs = tx_index_test_hooks::g_connect_handoffs.load();
    const uint64_t pre_erases = tx_index_test_hooks::g_connect_rewind_erases.load();
    for (int h = kH; h <= kTipNew; ++h) {
        if (h == kGate + 1) {
            // Release the gate and let the sync thread catch up and re-latch
            // at kGate BEFORE the next connect: the interleaving CI hit by
            // chance, here by construction.
            BOOST_REQUIRE_MESSAGE(WaitForPause(tx_index_test_hooks::g_pause_reached_recheck, pre_reached,
                                               std::chrono::seconds(10)),
                                  "UNMEASURED: the sync thread never reached the pre-latch pause");
            BOOST_REQUIRE(!idx.IsSynced());
            tx_index_test_hooks::g_pause_before_locked_recheck.store(false);
            BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
            // REQUIRE, not CHECK: determinism rests on the only m_synced=true
            // store following the pre-latch pause. If that changes, this must
            // stop the case loudly rather than let later asserts run on a
            // latch at the wrong height.
            BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kGate);
            BOOST_REQUIRE(idx.BestBlockHash() == nb.hash[kGate]);
        }
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[h], blk));
        {
            CChainState::MainLockGuard cs(g_chainstate);   // as ConnectTip fires it
            {
                // ConnectTip: link, move the tip, then fire -- one hold.
                CBlockIndex* p = g_chainstate.GetBlockIndex(nb.hash[h]);
                BOOST_REQUIRE(p != nullptr && p->pprev != nullptr);
                p->pprev->pnext = p;
                g_chainstate.SetTip(p);
            }
            idx.BlockConnected(blk, h, nb.hash[h]);
            if (h > kH) {
                // Phases 2 and 3: never an in-place rewind, never a second
                // hand-off -- in every interleaving, not just the likely one.
                BOOST_REQUIRE(!idx.IsCorrupted());
                BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_connect_rewind_erases.load() - pre_erases, 0u);
                BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_connect_handoffs.load() - pre_handoffs, 1u);
                if (h <= kGate) {
                    // Gated: unsynced, and the callback wrote nothing at h
                    // (the sync thread can only have picked blocks below h:
                    // the tip reached h inside this hold). Its height is NOT
                    // bounded here -- it may still be on the old branch.
                    BOOST_REQUIRE(!idx.IsSynced());
                    BOOST_REQUIRE(idx.BestBlockHash() != nb.hash[h]);
                } else {
                    // Re-latched: the callback itself extended the index.
                    BOOST_REQUIRE(idx.IsSynced());
                    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), h);
                    BOOST_REQUIRE(idx.BestBlockHash() == nb.hash[h]);
                }
            }
            if (h == kH) {
                // REACHED: the hand-off fired (counter +1) and nothing was
                // unwound in the callback (erases +0 -- an in-place rewind
                // increments that counter synchronously before returning).
                // The structural fact that the respawned thread cannot touch
                // the index while this hold lasts lives in tx_index.cpp, not
                // here: Rewind is reachable only from Kind::Rewind, which only
                // NextSyncStep produces, which SyncLoop calls under
                // MainLockGuard. (Fold r2 LOW-7: no timing bet is made.)
                BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_connect_handoffs.load() - pre_handoffs, 1u);
                BOOST_REQUIRE(!idx.IsSynced());
                BOOST_CHECK_EQUAL(tx_index_test_hooks::g_connect_rewind_erases.load() - pre_erases, 0u);
                BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
                BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);
            }
        }
        // cs_main released: the respawned sync thread (the only other writer)
        // performs the rewind now, outside any callback and outside the hold.
    }
    // Phase 2's connects were gated and the sync thread did the repair;
    // phase 3's connects extended the index directly. Already synced: the
    // wait returns at once and only guards against a regression that
    // unlatches after the last connect.
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_CHECK(!idx.IsCorrupted());
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
    BOOST_CHECK(idx.BestBlockHash() == nb.hash[kTipNew]);
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_connect_rewind_erases.load() - pre_erases, 0u);
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_connect_handoffs.load() - pre_handoffs, 1u);
    CheckRewoundPredicates(idx, fix, nb, kH, kN, kTipNew, "live reorg arm");

    idx.Stop();
    g_chainstate.Cleanup();
}

// AC-9 (epoch contract, grill Q-3): with test-time hold tracking ON, the sync
// thread's EpochCheckpoint asserts it holds no resolved CBlockIndex*. Runs
// the B2 sequence (cold sync, reorg below the frontier, resync) plus a live
// connect, so Next / AtTip / Rewind / BlockConnected all execute under
// tracking. A retained pointer across the loop-top checkpoint aborts the
// process here. Also asserts no offline resolve and no unregistered
// resolver thread.
BOOST_AUTO_TEST_CASE(sync_thread_holds_no_pointer_across_checkpoint) {
    TempDbScope scope_idx("holdtrack_idx");
    TempDbScope scope_chain("holdtrack_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    struct HoldTrackingGuard {
        HoldTrackingGuard()  { g_chainstate.SetEpochHoldTrackingForTest(true); }
        ~HoldTrackingGuard() { g_chainstate.SetEpochHoldTrackingForTest(false); }
    } tracking;
    const uint64_t pre_offline = CChainState::OfflineResolveCount();

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kTipNew = 30;
    ChainFixture fix;
    fix.Build(kP, chain_db);

    // The TEST thread resolves CBlockIndex* (AppendBranch) and never
    // checkpoints, so it is itself an "unregistered resolver". Resolve once
    // here and take the baseline AFTER that, so the delta below is the SYNC
    // thread's contribution only: it declares itself (DeclareEpochParticipant)
    // and checkpoints, so it must add nothing.
    (void)g_chainstate.GetBlockIndex(fix.per_height_hash[0]);
    std::string baseline_detail;
    const size_t pre_unregistered = g_chainstate.UnregisteredResolverThreads(baseline_detail);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    idx.Stop();
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xE1, &old_branch);

    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);

    // One live connect through the callback body, under tracking.
    Branch ext = AppendBranch(chain_db, nb.hash[kTipNew], kTipNew + 1, kTipNew + 1, 0xE2, nullptr);
    {
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(ext.hash[kTipNew + 1], blk));
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(blk, kTipNew + 1, ext.hash[kTipNew + 1]);
    }
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kTipNew + 1);

    BOOST_CHECK_EQUAL(CChainState::OfflineResolveCount() - pre_offline, 0u);
    std::string detail;
    BOOST_CHECK_MESSAGE(g_chainstate.UnregisteredResolverThreads(detail) == pre_unregistered,
                        "the sync thread counted as an unregistered resolver: " << detail);
    BOOST_CHECK(!idx.IsCorrupted());
    CheckRewoundPredicates(idx, fix, nb, kH, kP, kTipNew, "hold-tracking arm");

    idx.Stop();
    g_chainstate.Cleanup();
}

// S-2 (grill Q-6): the index never serves what it cannot vouch for. When the
// best block is no longer in the block index (evicted), the sync thread
// marks the index corrupt and stops -- it does not guess a block by height;
// and a fresh Init on the same DB wipes it (C7 by identity). A positive
// control for the fail-closed path; GREEN-only by construction (the pre-port
// tree tracks no best block).
BOOST_AUTO_TEST_CASE(best_block_evicted_marks_corrupt) {
    TempDbScope scope_idx("evicted_idx");
    TempDbScope scope_chain("evicted_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    const uint64_t pre_wipes = tx_index_test_hooks::g_wipe_write_count.load();
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        BOOST_REQUIRE(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);

        // "Evict": replace the block index with a chain that does not
        // contain the best block (different hashes at every height).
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

        // Mid-sync path: the same instance resumes and cannot resolve its
        // best block.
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
        // Nothing was guessed. Since fold r2 (N-2) the runtime arm first tries
        // to UNWIND through the chain DB; here the stored parents never meet
        // the rebuilt block index, so it erases the stored blocks down to
        // genesis and then fails closed (the marker makes the next Init wipe
        // anyway). What must hold: no record was written for the foreign
        // chain, the best block only ever moved DOWN the chain it wrote, and
        // no wipe happened on this path.
        BOOST_CHECK_LE(idx.LastIndexedHeight(), kN - 1);
        BOOST_CHECK_GE(idx.LastIndexedHeight(), 0);
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
    }

    // Init path: a fresh instance on the same DB against the same chainstate
    // wipes (the meta's best block is not in the block index).
    {
        CTxIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), -1);
        BOOST_CHECK(!idx2.IsCorrupted());
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 1u);
        for (int h = 0; h < kN; ++h) {
            uint256 fb;
            uint32_t fp = 0;
            BOOST_CHECK(!idx2.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
        }
    }
    g_chainstate.Cleanup();
}

// S-6: Stop() during a Rewind leaves the index consistent -- the meta names
// the parent of the last fully-erased block, the erased blocks' txids are
// gone and the kept ones remain -- and a restart completes the rewind and
// the resync. The gated pause g_pause_in_rewind_after_erases holds the
// thread after two erases.
// REACHED: the seam's counter advanced by exactly one with LastIndexedHeight() == kP-3.
BOOST_AUTO_TEST_CASE(stop_mid_rewind_is_consistent) {
    TempDbScope scope_idx("midrewind_idx");
    TempDbScope scope_chain("midrewind_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kTipNew = 30;
    ChainFixture fix;
    fix.Build(kP, chain_db);

    PauseHooksGuard hooks;
    Branch nb;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);

        const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                              fix.per_height_hash.end());
        nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xD1, &old_branch);

        tx_index_test_hooks::g_pause_in_rewind_after_erases.store(2);
        const uint64_t pre_reached = tx_index_test_hooks::g_pause_reached_rewind.load();
        idx.StartBackgroundSync();
        BOOST_REQUIRE_MESSAGE(WaitForPause(tx_index_test_hooks::g_pause_reached_rewind, pre_reached, std::chrono::seconds(10)),
                              "UNMEASURED: the sync thread never paused inside Rewind");
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 3);

        idx.Stop();   // interrupt mid-rewind

        BOOST_CHECK(!idx.IsCorrupted());
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kP - 3);
        BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kP - 3]);
        uint256 fb;
        uint32_t fp = 0;
        BOOST_CHECK(!idx.FindTx(fix.per_height_tx[kP - 1]->GetHash(), fb, fp));
        BOOST_CHECK(!idx.FindTx(fix.per_height_tx[kP - 2]->GetHash(), fb, fp));
        BOOST_CHECK(idx.FindTx(fix.per_height_tx[kP - 3]->GetHash(), fb, fp));
        tx_index_test_hooks::g_pause_in_rewind_after_erases.store(-1);
    }

    // Restart: the persisted meta names the parent of the last erased block;
    // the rewind and the resync complete.
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 3);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
        BOOST_CHECK(!idx.IsCorrupted());
        CheckRewoundPredicates(idx, fix, nb, kH, kP, kTipNew, "stop-mid-rewind arm");
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// Fold r1 HIGH-1, the other half: a ONE-block reorg through the callback is
// unwound in place (the same cost the disconnect callback already pays under
// cs_main), stays synced, and the replacement block lands.
// REACHED: erases +1, handoffs +0 after the first connect.
BOOST_AUTO_TEST_CASE(live_one_block_reorg_rewound_in_callback) {
    TempDbScope scope_idx("live1_idx");
    TempDbScope scope_chain("live1_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 20;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // Replace only the tip block: new branch [kN-1, kN] from kN-2.
    const std::vector<uint256> old_tip{fix.per_height_hash[kN - 1]};
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kN - 2], kN - 1, kN, 0xA1, &old_tip);

    const uint64_t pre_handoffs = tx_index_test_hooks::g_connect_handoffs.load();
    const uint64_t pre_erases = tx_index_test_hooks::g_connect_rewind_erases.load();
    for (int h = kN - 1; h <= kN; ++h) {
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[h], blk));
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(blk, h, nb.hash[h]);
        }
        if (h == kN - 1) {
            BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_connect_rewind_erases.load() - pre_erases, 1u);
            BOOST_CHECK_EQUAL(tx_index_test_hooks::g_connect_handoffs.load() - pre_handoffs, 0u);
            // (IsSynced() is checked after the loop, not here: AppendBranch
            // already moved the tip to kN, and since panel pack 1 "synced"
            // also means "best block == chain tip". Production never shows
            // the two apart -- the tip moves with each callback.)
            BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
            BOOST_CHECK(idx.BestBlockHash() == nb.hash[kN - 1]);
        }
    }
    BOOST_CHECK(!idx.IsCorrupted());
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN);
    BOOST_CHECK(idx.IsSynced());   // the in-place rewind never dropped the latch
    CheckRewoundPredicates(idx, fix, nb, kN - 1, kN, kN, "one-block live reorg arm");

    idx.Stop();
    g_chainstate.Cleanup();
}

// Fold r1 MEDIUM-4 + MEDIUM-3: a failed write INSIDE the connect callback is
// the corruption event -- m_corrupted is set immediately, the log names the
// write -- and the marker is PERSISTED: a fresh instance on the same DB wipes
// at Init (the --reindex path) and says why, instead of silently resuming.
BOOST_AUTO_TEST_CASE(callback_write_failure_marks_corrupt_and_persists) {
    TempDbScope scope_idx("cbfail_idx");
    TempDbScope scope_chain("cbfail_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    const uint64_t pre_wipes = tx_index_test_hooks::g_wipe_write_count.load();
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

        Branch ext = AppendBranch(chain_db, fix.per_height_hash[kN - 1], kN, kN, 0xF1, nullptr);
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(ext.hash[kN], blk));

        struct ForceWriteFailureGuard {
            ForceWriteFailureGuard()  { tx_index_test_hooks::g_force_writeblock_failure.store(true); }
            ~ForceWriteFailureGuard() { tx_index_test_hooks::g_force_writeblock_failure.store(false); }
        };
        std::string captured;
        {
            ForceWriteFailureGuard force;
            CerrCapture cap;
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(blk, kN, ext.hash[kN]);
            captured = cap.str();
        }
        BOOST_CHECK(idx.IsCorrupted());
        BOOST_CHECK_MESSAGE(captured.find("WriteBlock failed at height 6") != std::string::npos,
                            "cause not named at the write; stderr was: " << captured);
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
        idx.Stop();
    }
    // Restart on the same DB: the persisted marker forces the wipe.
    {
        std::string captured;
        CTxIndex idx2;
        {
            CerrCapture cap;
            BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db));
            captured = cap.str();
        }
        BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), -1);
        BOOST_CHECK(!idx2.IsCorrupted());
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 1u);
        BOOST_CHECK_MESSAGE(captured.find("marked corrupt in a previous run") != std::string::npos,
                            "no operator line for the persisted marker; stderr was: " << captured);
        for (int h = 0; h < kN; ++h) {
            uint256 fb;
            uint32_t fp = 0;
            BOOST_CHECK(!idx2.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
        }
    }
    g_chainstate.Cleanup();
}

// Fold r1 MEDIUM-3: once corrupt, tx_index refuses writes, erases and the
// disconnect callback alike (parity with coinstats' H1 fail-fast).
BOOST_AUTO_TEST_CASE(corrupt_index_refuses_writes_erases_and_disconnects) {
    TempDbScope scope_idx("refuse_idx");
    TempDbScope scope_chain("refuse_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    CBlock tip_blk;
    BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[kN - 1], tip_blk));
    {
        struct ForceEraseFailureGuard {
            ForceEraseFailureGuard()  { tx_index_test_hooks::g_force_eraseblock_failure.store(true); }
            ~ForceEraseFailureGuard() { tx_index_test_hooks::g_force_eraseblock_failure.store(false); }
        } force;
        BOOST_CHECK(!idx.EraseBlock(tip_blk, kN - 1, fix.per_height_hash[kN - 1]));
    }
    BOOST_REQUIRE(idx.IsCorrupted());
    const int last_after_failure = idx.LastIndexedHeight();
    const uint256 best_after_failure = idx.BestBlockHash();

    // A replacement write at the next height is refused ...
    Branch ext = AppendBranch(chain_db, best_after_failure, last_after_failure + 1,
                              last_after_failure + 1, 0xF2, nullptr);
    CBlock nb;
    BOOST_REQUIRE(chain_db.ReadBlock(ext.hash[last_after_failure + 1], nb));
    BOOST_CHECK(!idx.WriteBlock(nb, last_after_failure + 1, ext.hash[last_after_failure + 1]));
    // ... an erase at the best height is refused ...
    CBlock best_blk;
    BOOST_REQUIRE(chain_db.ReadBlock(best_after_failure, best_blk));
    BOOST_CHECK(!idx.EraseBlock(best_blk, last_after_failure, best_after_failure));
    // ... and the disconnect callback moves nothing.
    idx.BlockDisconnected(best_blk, last_after_failure, best_after_failure);
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), last_after_failure);
    BOOST_CHECK(idx.BestBlockHash() == best_after_failure);

    idx.Stop();
    g_chainstate.Cleanup();
}

// Port review D-1, case 2: a shutdown that interrupts a Rewind leaves the
// persisted best block on the ABANDONED branch. On restart the production
// loader rebuilds the block index from the persisted best chain only, so
// that best block does not resolve. The index must recover by unwinding
// through the chain database (block bodies survive on disk), NOT wipe.
// Mutant "delete the DB walk" -> wipe (+1) and LastIndexedHeight() == -1.
// REACHED: paused inside Rewind at kP-3; block index rebuilt WITHOUT the
// abandoned blocks (their lookups return nullptr).
BOOST_AUTO_TEST_CASE(restart_mid_rewind_recovers_from_fresh_chainstate) {
    TempDbScope scope_idx("d1rewind_idx");
    TempDbScope scope_chain("d1rewind_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kP = 15;
    constexpr int kTipNew = 30;
    ChainFixture fix;
    fix.Build(kP, chain_db);

    PauseHooksGuard hooks;
    Branch nb;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 1);

        const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                              fix.per_height_hash.end());
        nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xD2, &old_branch);

        tx_index_test_hooks::g_pause_in_rewind_after_erases.store(2);
        const uint64_t pre_reached = tx_index_test_hooks::g_pause_reached_rewind.load();
        idx.StartBackgroundSync();
        BOOST_REQUIRE_MESSAGE(WaitForPause(tx_index_test_hooks::g_pause_reached_rewind, pre_reached,
                                           std::chrono::seconds(10)),
                              "UNMEASURED: the sync thread never paused inside Rewind");
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kP - 3);
        idx.Stop();   // "shutdown" mid-rewind
        BOOST_REQUIRE(idx.BestBlockHash() == fix.per_height_hash[kP - 3]);
        tx_index_test_hooks::g_pause_in_rewind_after_erases.store(-1);
    }

    // The loader's view: persisted best chain only = [0, kH) + new branch.
    std::vector<uint256> active(fix.per_height_hash.begin(), fix.per_height_hash.begin() + kH);
    for (int h = kH; h <= kTipNew; ++h) active.push_back(nb.hash[h]);
    RebuildBlockIndex(active);
    // REACHED: the abandoned best block is absent from the block index.
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(fix.per_height_hash[kP - 3]) == nullptr);

    const uint64_t pre_wipes = tx_index_test_hooks::g_wipe_write_count.load();
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
        BOOST_CHECK(!idx.IsCorrupted());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kH - 1);
        BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kH - 1]);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
        CheckRewoundPredicates(idx, fix, nb, kH, kP, kTipNew, "D-1 restart mid-rewind arm");
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// Port review D-1, case 1: the connect callback commits the index best block
// BEFORE the chain persists its own best pointer; a crash between the two
// leaves the index one block AHEAD of the chain the loader rebuilds. Recover
// by unwinding that one stored block; no wipe.
BOOST_AUTO_TEST_CASE(restart_with_index_ahead_of_chain_recovers) {
    TempDbScope scope_idx("d1ahead_idx");
    TempDbScope scope_chain("d1ahead_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    Branch ext;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        ext = AppendBranch(chain_db, fix.per_height_hash[kN - 1], kN, kN, 0xA2, nullptr);
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(ext.hash[kN], blk));
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(blk, kN, ext.hash[kN]);
        }
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN);   // committed, one block ahead
        idx.Stop();
    }
    // "Crash" before the chain persisted block kN: the loader rebuilds [0, kN).
    RebuildBlockIndex(fix.per_height_hash);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(ext.hash[kN]) == nullptr);

    const uint64_t pre_wipes = tx_index_test_hooks::g_wipe_write_count.load();
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
        BOOST_CHECK(!idx.IsCorrupted());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);
        uint256 fb;
        uint32_t fp = 0;
        BOOST_CHECK(!idx.FindTx(ext.tx[kN]->GetHash(), fb, fp));
        for (int h = 0; h < kN; ++h) {
            BOOST_CHECK(idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
        }
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// Fold r2 HIGH-1: Stop() racing a hand-off. The respawn is parked at a named
// seam AFTER it published m_starting and re-read m_interrupt (the Dekker
// pair), a second thread calls Stop() there, the seam is released. With the
// handshake, Stop() spins on m_starting; the resumed hand-off either joins
// and spawns (Stop then joins the new thread, which exits at once) or, if
// it read the interrupt, declined. What may NEVER happen: a spawn after
// Stop() returned (g_spawn_after_stop stays 0), a throw, a terminate. Then
// N un-parked iterations with Stop() at a random offset, same invariants.
//   mutant "dekker" (publish m_starting AFTER the join, interrupt read before)
//   -> Stop() does not spin, returns, the parked hand-off resumes and spawns
//      after Stop(): g_spawn_after_stop == 1 (or a second join throws).
// REACHED: the resume seam was reached (counter +1) with Stop in flight.
BOOST_AUTO_TEST_CASE(stop_racing_handoff_never_spawns_after_stop) {
    TempDbScope scope_idx("race_idx");
    TempDbScope scope_chain("race_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    PauseHooksGuard hooks;
    const uint64_t pre_after_stop = tx_index_test_hooks::g_spawn_after_stop.load();

    // ---- deterministic interleaving through the seam ----------------------
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));

        const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                              fix.per_height_hash.end());
        Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC2, &old_branch);
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kH], blk));

        tx_index_test_hooks::g_pause_in_resume_before_join.store(true);
        const uint64_t pre_resume = tx_index_test_hooks::g_pause_reached_resume.load();
        const uint64_t pre_spawns = tx_index_test_hooks::g_respawns.load();
        const uint64_t pre_declined = tx_index_test_hooks::g_respawns_declined.load();

        std::atomic<bool> stop_returned{false};
        std::thread stopper([&] {
            // wait for the hand-off to park, then Stop() while it is parked
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (tx_index_test_hooks::g_pause_reached_resume.load() == pre_resume &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            idx.Stop();
            stop_returned.store(true);
        });

        // The hand-off. The PauseWhile in ResumeSyncFromCallback honours
        // m_interrupt, so Stop()'s interrupt releases the park by itself; the
        // callback returns without any test-side release.
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(blk, kH, nb.hash[kH]);
        }
        stopper.join();
        BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_pause_reached_resume.load() == pre_resume + 1,
                              "UNMEASURED: the hand-off never reached the resume seam");
        BOOST_REQUIRE(stop_returned.load());
        // Structural: nothing spawned after Stop() returned; exactly one of
        // {spawned, declined} happened.
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_spawn_after_stop.load() - pre_after_stop, 0u);
        const uint64_t spawned = tx_index_test_hooks::g_respawns.load() - pre_spawns;
        const uint64_t declined = tx_index_test_hooks::g_respawns_declined.load() - pre_declined;
        BOOST_CHECK_EQUAL(spawned + declined, 1u);
        BOOST_CHECK(!idx.IsSynced());
        idx.Stop();   // idempotent; joins a spawned-then-interrupted thread if any
    }

    // ---- N racing iterations, no seam ----------------------------------------
    tx_index_test_hooks::g_pause_in_resume_before_join.store(false);
    // LOW-6 (r3): the deterministic arm above carries the anti-vacuity
    // control (it PARKS the hand-off and proves Stop landed inside it); this
    // loop only stresses the un-parked path. It still proves it exercised the
    // hand-off every time: spawned + declined must total kIters.
    constexpr int kIters = 60;
    const uint64_t loop_pre_spawns = tx_index_test_hooks::g_respawns.load();
    const uint64_t loop_pre_declined = tx_index_test_hooks::g_respawns_declined.load();
    for (int i = 0; i < kIters; ++i) {
        TempDbScope scope_i("race_iter");
        ChainFixture f;
        f.Build(kN, chain_db);
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_i.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        const std::vector<uint256> old_branch(f.per_height_hash.begin() + kH,
                                              f.per_height_hash.end());
        Branch nb = AppendBranch(chain_db, f.per_height_hash[kH - 1], kH, kTipNew,
                                 static_cast<uint8_t>(0x30 + (i & 0x3F)), &old_branch);
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kH], blk));
        std::thread stopper([&, i] {
            std::this_thread::sleep_for(std::chrono::microseconds(50 * (i % 7)));
            idx.Stop();
        });
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(blk, kH, nb.hash[kH]);
        }
        stopper.join();
        idx.Stop();
        BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_spawn_after_stop.load() - pre_after_stop, 0u);
    }
    BOOST_CHECK_EQUAL((tx_index_test_hooks::g_respawns.load() - loop_pre_spawns) +
                      (tx_index_test_hooks::g_respawns_declined.load() - loop_pre_declined),
                      static_cast<uint64_t>(kIters));
    g_chainstate.Cleanup();
}

// Fold r2 MEDIUM-2: std::thread construction failing inside the hand-off is
// caught; the callback returns normally, the index stays unsynced (correct
// degradation), and a restart-equivalent StartBackgroundSync recovers.
//   mutant "nocatch" -> std::system_error escapes BlockConnected: Boost marks
//   the case failed with an uncaught exception.
BOOST_AUTO_TEST_CASE(respawn_failure_leaves_index_unsynced_not_throwing) {
    TempDbScope scope_idx("respawnfail_idx");
    TempDbScope scope_chain("respawnfail_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    PauseHooksGuard hooks;
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC3, &old_branch);
    CBlock blk;
    BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kH], blk));

    tx_index_test_hooks::g_force_respawn_failure.store(true);
    const uint64_t pre_spawns = tx_index_test_hooks::g_respawns.load();
    std::string captured;
    {
        CerrCapture cap;
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(blk, kH, nb.hash[kH]);   // must not throw
        captured = cap.str();
    }
    tx_index_test_hooks::g_force_respawn_failure.store(false);
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_respawns.load() - pre_spawns, 0u);
    BOOST_CHECK(!idx.IsSynced());
    BOOST_CHECK(!idx.IsCorrupted());
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
    BOOST_CHECK_MESSAGE(captured.find("could not respawn the sync thread") != std::string::npos,
                        "no operator line; stderr was: " << captured);

    // Restart-equivalent: the sync resumes from the persisted best block.
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kTipNew);
    CheckRewoundPredicates(idx, fix, nb, kH, kN, kTipNew, "respawn-failure arm");
    idx.Stop();
    g_chainstate.Cleanup();
}

// Fold r2 MEDIUM-3: a persisted corruption marker wipes at Init; the node
// must then START (the N2 predicate is false: the rebuild is already
// unavoidable) and the operator line names the actual reason.
//   mutant "nowipeflag" -> predicate true -> the node would `return 1`.
BOOST_AUTO_TEST_CASE(marker_wipe_does_not_require_reindex_ack) {
    TempDbScope scope_idx("markerack_idx");
    TempDbScope scope_chain("markerack_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        CBlock tip_blk;
        BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[kN - 1], tip_blk));
        struct ForceEraseFailureGuard {
            ForceEraseFailureGuard()  { tx_index_test_hooks::g_force_eraseblock_failure.store(true); }
            ~ForceEraseFailureGuard() { tx_index_test_hooks::g_force_eraseblock_failure.store(false); }
        } force;
        BOOST_CHECK(!idx.EraseBlock(tip_blk, kN - 1, fix.per_height_hash[kN - 1]));
        BOOST_REQUIRE(idx.IsCorrupted());
        idx.Stop();
    }
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), -1);       // REACHED: the marker wiped
        BOOST_CHECK(idx.WipedThisStart());
        BOOST_CHECK(!idx.MigratedFromOldSchema());
        BOOST_CHECK(!idx.RequiresReindexAcknowledgement(kN - 1, /*reindex_flag=*/false));
        BOOST_CHECK_MESSAGE(idx.StartupWipeReason().find("marked corrupt") != std::string::npos,
                            "reason was: " << idx.StartupWipeReason());
        // and it rebuilds
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// Fold r2 MEDIUM-4: EraseBlock deletes a txid record only if it names THIS
// block. A block handed to EraseBlock that lists a txid another block owns
// must leave that record alone. (Consensus does not enforce the coinbase
// height bytes, so duplicate txids are not excluded by the rules.)
//   mutant "eraseall" (delete by txid alone) -> T's record is gone.
BOOST_AUTO_TEST_CASE(erase_leaves_records_owned_by_other_blocks) {
    TempDbScope scope("erase_owner");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));

    auto T = MakeUniqueTx(0xE1, 0x01);
    auto U = MakeUniqueTx(0xE2, 0x02);
    CBlock b1 = MakeBlock({T});
    CBlock b2 = MakeBlock({U});
    const uint256 h1 = MakeBlockHash(0x51);
    const uint256 h2 = MakeBlockHash(0x52);
    b2.hashPrevBlock = h1;
    BOOST_REQUIRE(idx.WriteBlock(b1, 5, h1));
    BOOST_REQUIRE(idx.WriteBlock(b2, 6, h2));

    // Erase "block 2" described as containing BOTH T and U (T is b1's).
    CBlock b2_claiming_T = MakeBlock({T, U});
    b2_claiming_T.hashPrevBlock = h1;
    BOOST_REQUIRE(idx.EraseBlock(b2_claiming_T, 6, h2));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 5);

    uint256 fb;
    uint32_t fp = 0;
    BOOST_CHECK(!idx.FindTx(U->GetHash(), fb, fp));        // ours: erased
    BOOST_REQUIRE(idx.FindTx(T->GetHash(), fb, fp));        // b1's: untouched
    BOOST_CHECK(fb == h1);
}

// Fold r2 MEDIUM-5: the D-1 unwind is bounded by MAX_REORG_DEPTH; a best
// block that would need more than that to meet the block index takes the
// wipe path instead of walking the meta height.
BOOST_AUTO_TEST_CASE(init_unwind_beyond_reorg_bound_wipes) {
    TempDbScope scope_idx("unwindcap_idx");
    TempDbScope scope_chain("unwindcap_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kKeep = 5;
    constexpr int kN = kKeep + Consensus::MAX_REORG_DEPTH + 20;   // needs > MAX_REORG_DEPTH erases
    ChainFixture fix;
    fix.Build(kN, chain_db);
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }
    // The loader knows only [0, kKeep): the persisted best is kN-1-(kKeep-1) > cap away.
    std::vector<uint256> keep(fix.per_height_hash.begin(), fix.per_height_hash.begin() + kKeep);
    RebuildBlockIndex(keep);

    const uint64_t pre_wipes = tx_index_test_hooks::g_wipe_write_count.load();
    std::string captured;
    {
        CTxIndex idx;
        {
            CerrCapture cap;
            BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
            captured = cap.str();
        }
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 1u);
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
        BOOST_CHECK(idx.WipedThisStart());
        BOOST_CHECK(!idx.RequiresReindexAcknowledgement(kKeep - 1, false));
        BOOST_CHECK_MESSAGE(captured.find("reorg bound") != std::string::npos,
                            "stop reason not logged; stderr was: " << captured);
    }
    g_chainstate.Cleanup();
}

// Port review r2 N-2: the best block leaves the block index while the node
// RUNS (a side-branch leaf evicted). The sync thread's BestUnresolved arm
// unwinds through the chain DB like Init does; no wipe, no corrupt flag.
//   mutant "nowalkruntime" -> MarkCorrupted, IsCorrupted() true.
BOOST_AUTO_TEST_CASE(runtime_best_unresolved_recovers_without_wipe) {
    TempDbScope scope_idx("rtevict_idx");
    TempDbScope scope_chain("rtevict_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    idx.Stop();
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // "Evict" the tip from the block index while the index object lives on.
    std::vector<uint256> without_tip(fix.per_height_hash.begin(), fix.per_height_hash.end() - 1);
    RebuildBlockIndex(without_tip);
    BOOST_REQUIRE(g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 1]) == nullptr);

    const uint64_t pre_wipes = tx_index_test_hooks::g_wipe_write_count.load();
    idx.StartBackgroundSync();   // resumes: NextSyncStep -> BestUnresolved -> unwind
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK(!idx.IsCorrupted());
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 2);
    BOOST_CHECK(idx.BestBlockHash() == fix.per_height_hash[kN - 2]);
    uint256 fb;
    uint32_t fp = 0;
    BOOST_CHECK(!idx.FindTx(fix.per_height_tx[kN - 1]->GetHash(), fb, fp));
    for (int h = 0; h < kN - 1; ++h) {
        BOOST_CHECK(idx.FindTx(fix.per_height_tx[h]->GetHash(), fb, fp));
    }
    idx.Stop();
    g_chainstate.Cleanup();
}

// Fold r2 LOW-6, MEASURED (the two reviewers disagreed): a respawn that is
// interrupted before it does anything still registers with the epoch census
// because SyncLoop checkpoints BEFORE its interrupt check. The respawn is
// parked at the resume seam, Interrupt() (not Stop) is set so the thread
// spawns with the flag already up, then the census is read: the "declared
// threads that never checkpointed" list must not name txindex-sync.
//   mutant "low6" (interrupt check before the checkpoint) -> the list names
//   "txindex-sync (N of N+1 threads)".
BOOST_AUTO_TEST_CASE(interrupted_respawn_still_registers_with_epoch_census) {
    TempDbScope scope_idx("census_idx");
    TempDbScope scope_chain("census_chain");

    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    PauseHooksGuard hooks;
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC4, &old_branch);
    CBlock blk;
    BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kH], blk));

    tx_index_test_hooks::g_pause_in_resume_before_join.store(true);
    const uint64_t pre_resume = tx_index_test_hooks::g_pause_reached_resume.load();
    const uint64_t pre_spawns = tx_index_test_hooks::g_respawns.load();
    std::thread interrupter([&] {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (tx_index_test_hooks::g_pause_reached_resume.load() == pre_resume &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        idx.Interrupt();   // flag up BEFORE the spawn; the park releases on it
    });
    {
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(blk, kH, nb.hash[kH]);
    }
    interrupter.join();
    BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_pause_reached_resume.load() == pre_resume + 1,
                          "UNMEASURED: the hand-off never reached the resume seam");
    // REACHED: a thread was spawned with m_interrupt already set.
    BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_respawns.load() - pre_spawns, 1u);
    idx.Stop();   // joins it; it returned at its first interrupt check

    std::string why;
    (void)g_chainstate.EpochRegistrationComplete(why);   // false in tests: the TEST thread is a rogue resolver
    BOOST_CHECK_MESSAGE(why.find("txindex-sync (") == std::string::npos,
                        "census names txindex-sync as declared-but-never-checkpointed: " << why);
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
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    PauseHooksGuard hooks;
    for (int site = 1; site <= 3; ++site) {
        TempDbScope scope_idx("r3throw_idx");
        ChainFixture fix;
        fix.Build(kN, chain_db);
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                              fix.per_height_hash.end());
        Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xC5, &old_branch);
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
        tx_index_test_hooks::g_pause_before_locked_recheck.store(true);
        const uint64_t pre_recheck = tx_index_test_hooks::g_pause_reached_recheck.load();
        tx_index_test_hooks::g_force_resume_throw_site.store(site);
        std::string captured;
        {
            CerrCapture cap;
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kH], blk));
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(blk, kH, nb.hash[kH]);   // must not throw
        }
            captured = cap.str();
        }
        tx_index_test_hooks::g_force_resume_throw_site.store(0);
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
            while (tx_index_test_hooks::g_pause_reached_recheck.load() == pre_recheck &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_pause_reached_recheck.load() == pre_recheck + 1,
                                  "UNMEASURED: the respawned walker never reached the AtTip seam");
        } else {
            BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_pause_reached_recheck.load() == pre_recheck,
                                "site " << site << " spawned a walker; it must not");
        }
        BOOST_CHECK_MESSAGE(!idx.IsSynced(), "site " << site << ": IsSynced() is TRUE");
        tx_index_test_hooks::g_pause_before_locked_recheck.store(false);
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
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    PauseHooksGuard hooks;
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    tx_index_test_hooks::g_force_start_throw.store(true);
    const uint64_t pre_starts = tx_index_test_hooks::g_starts.load();
    std::string captured;
    {
        CerrCapture cap;
        idx.StartBackgroundSync();   // must not throw
        captured = cap.str();
    }
    tx_index_test_hooks::g_force_start_throw.store(false);
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_starts.load() - pre_starts, 0u);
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
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    PauseHooksGuard hooks;
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    tx_index_test_hooks::g_force_start_throw_after_spawn.store(true);
    const uint64_t pre_starts = tx_index_test_hooks::g_starts.load();
    std::string captured;
    {
        CerrCapture cap;
        idx.StartBackgroundSync();   // must not throw
        captured = cap.str();
    }
    tx_index_test_hooks::g_force_start_throw_after_spawn.store(false);
    BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_starts.load() - pre_starts, 1u);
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
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    PauseHooksGuard hooks;
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    // A FRESH index: no thread, m_interrupt false, m_stop_returned false --
    // the only state in which a Start can be parked with nothing in flight.
    // (A prior Stop() leaves m_interrupt true, which releases the park at once
    // and reads, correctly, as Start-after-Stop.)

    tx_index_test_hooks::g_pause_in_start_before_recheck.store(true);
    const uint64_t pre_reached = tx_index_test_hooks::g_pause_reached_start.load();
    const uint64_t pre_starts = tx_index_test_hooks::g_starts.load();
    const uint64_t pre_declined = tx_index_test_hooks::g_starts_declined.load();
    std::thread starter([&] { idx.StartBackgroundSync(); });
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (tx_index_test_hooks::g_pause_reached_start.load() == pre_reached &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_pause_reached_start.load() == pre_reached + 1,
                          "UNMEASURED: Start never reached the pre-recheck seam");
    // Stop while Start is parked: it clears m_stop_returned, stores the
    // interrupt (releasing the park) and spins on the gate until Start has
    // decided -- Start reads `interrupt && !stop_returned` = Stop in flight.
    idx.Stop();
    starter.join();
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_starts_declined.load() - pre_declined, 1u);
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_starts.load() - pre_starts, 0u);
    BOOST_CHECK(!idx.IsSynced());

    // Start-after-Stop, with that Stop returned: supported, and it syncs.
    tx_index_test_hooks::g_pause_in_start_before_recheck.store(false);
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_starts.load() - pre_starts, 1u);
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
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    PauseHooksGuard hooks;
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));   // FRESH: nothing in flight (see start_racing_stop_declines)

    tx_index_test_hooks::g_pause_in_start_after_recheck.store(true);
    tx_index_test_hooks::g_pause_before_write_at_height.store(0);   // the spawned thread parks before its first write
    const uint64_t pre_reached = tx_index_test_hooks::g_pause_reached_start_after.load();
    const uint64_t pre_starts = tx_index_test_hooks::g_starts.load();
    const uint64_t pre_declined = tx_index_test_hooks::g_starts_declined.load();
    std::thread starter([&] { idx.StartBackgroundSync(); });
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (tx_index_test_hooks::g_pause_reached_start_after.load() == pre_reached &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_pause_reached_start_after.load() == pre_reached + 1,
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
        tx_index_test_hooks::g_pause_before_write_at_height.store(-1);   // let the process finish; the checks below record it
    }
    stopper.join();
    starter.join();
    const auto took_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK_MESSAGE(prompt, "Stop() did not return within 5 s (took " << took_ms
                                    << " ms): it joined a full sync");
    // REACHED: a thread WAS spawned with the interrupt cleared (the arm ran at
    // the interleaving it claims), and nothing was declined.
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_starts.load() - pre_starts, 1u);
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_starts_declined.load() - pre_declined, 0u);
    // The started thread saw the interrupt before its first write.
    BOOST_CHECK(!idx.IsSynced());
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    BOOST_CHECK(idx.BestBlockHash().IsNull());

    // Start-after-Stop, with that Stop returned: supported, and it syncs.
    tx_index_test_hooks::g_pause_in_start_after_recheck.store(false);
    tx_index_test_hooks::g_pause_before_write_at_height.store(-1);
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
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    Branch ext;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        ext = AppendBranch(chain_db, fix.per_height_hash[kN - 1], kN, kN, 0xA3, nullptr);
        CBlock blk; BOOST_REQUIRE(chain_db.ReadBlock(ext.hash[kN], blk));
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(blk, kN, ext.hash[kN]);
        }
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN);
        idx.Stop();
    }
    RebuildBlockIndex(fix.per_height_hash);   // the loader without block kN
    const uint64_t pre_wipes = tx_index_test_hooks::g_wipe_write_count.load();
    {
        CTxIndex idx2;
        idx2.Interrupt();                      // shutdown already requested
        BOOST_CHECK(!idx2.Init(scope_idx.path(), &chain_db));   // reported, not wiped
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
    }
    {
        CTxIndex idx3;
        BOOST_REQUIRE(idx3.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load() - pre_wipes, 0u);
        BOOST_CHECK_EQUAL(idx3.LastIndexedHeight(), kN - 1);
        idx3.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx3, std::chrono::seconds(5)));
        idx3.Stop();
    }
    g_chainstate.Cleanup();
}

// ===========================================================================
// Chain-callback wiring guard (external review, pack 2, finding 3).
// RegisterChainCallbacks latches once per process and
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
        tx_index_test_hooks::ResetChainCallbackLatch();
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
    constexpr int kN = 4;

    g_chainstate.Cleanup();
    CTxIndex::RegisterChainCallbacks(g_chainstate);
    {
        CTxIndex probe;   // wired and live: healthy readout (control)
        BOOST_REQUIRE(!probe.IsCorrupted());
    }
    ChainFixture fix;
    fix.Build(kN, chain_db);   // Build() starts with g_chainstate.Cleanup(): THE drop

    const uint64_t trips0 = tx_index_test_hooks::g_wiring_guard_trips.load();
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (tx_index_test_hooks::g_wiring_guard_trips.load() == trips0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_wiring_guard_trips.load() == trips0 + 1,
                            "the synced latch was not refused on a dropped wiring");
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);   // REACHED: it walked to the tip
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK(idx.IsCorrupted());
        idx.Stop();
    }
    // Restart: the persisted marker makes the next Init wipe, naming why.
    {
        CTxIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db));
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
    constexpr int kN = 4;

    ChainFixture fix;
    fix.Build(kN, chain_db);
    CTxIndex::RegisterChainCallbacks(g_chainstate);   // after Build's Cleanup: live
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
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
// Durable wipe visibility (external review, pack 2, finding 4).
// `wiped_this_start` resets on the next process, so a rebuild interrupted
// by a crash or restart used to leave no trace. The last wipe is now a
// durable record written in the wipe's own batch, exposed as
// last_wipe_reason / last_wipe_time, kept until superseded.
// ===========================================================================
BOOST_AUTO_TEST_CASE(last_wipe_survives_a_restart_before_the_rebuild_finishes) {
    BOOST_REQUIRE(g_tx_index == nullptr);
    const char* TAG = "lastwipe";
    TempDbScope scope_idx(std::string(TAG) + "_idx");
    TempDbScope scope_chain(std::string(TAG) + "_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    {
        CTxIndex idx;   // a built index, never wiped
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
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
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_REQUIRE(idx.WipedThisStart());                       // REACHED: this start wiped
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), -1);
        BOOST_CHECK_NE(idx.LastWipeReason().find("planted-first"), std::string::npos);
        wipe_time = idx.LastWipeTime();
        BOOST_CHECK_GE(wipe_time, before);
        idx.Stop();   // never StartBackgroundSync: the rebuild did not finish
    }

    // Process 3: nothing wiped THIS start, but the last wipe is still there.
    {
        g_tx_index = std::make_unique<CTxIndex>();
        BOOST_REQUIRE(g_tx_index->Init(scope_idx.path(), &chain_db));
        BOOST_CHECK(!g_tx_index->WipedThisStart());
        BOOST_CHECK_EQUAL(g_tx_index->StartupWipeReason(), std::string());
        BOOST_CHECK_MESSAGE(g_tx_index->LastWipeReason().find("planted-first") != std::string::npos,
                            "the restart lost the last wipe: reason=\"" << g_tx_index->LastWipeReason() << "\"");
        BOOST_CHECK_EQUAL(g_tx_index->LastWipeTime(), wipe_time);
        const std::string json = CRPCServer::RPC_GetIndexInfo("");
        nlohmann::json parsed;
        BOOST_REQUIRE_NO_THROW(parsed = nlohmann::json::parse(json));
        BOOST_REQUIRE_MESSAGE(parsed.contains("txindex"), "json was: " << json);
        BOOST_CHECK_EQUAL(parsed["txindex"]["wiped_this_start"].get<bool>(), false);
        BOOST_CHECK_NE(parsed["txindex"]["last_wipe_reason"].get<std::string>().find("planted-first"),
                       std::string::npos);
        BOOST_CHECK_EQUAL(parsed["txindex"]["last_wipe_time"].get<int64_t>(), wipe_time);
        g_tx_index->Stop();
        g_tx_index.reset();
    }

    // Superseded by the next wipe.
    plant_marker("planted-second");
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_REQUIRE(idx.WipedThisStart());
        idx.Stop();
    }
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK(!idx.WipedThisStart());
        BOOST_CHECK_NE(idx.LastWipeReason().find("planted-second"), std::string::npos);
        BOOST_CHECK_EQUAL(idx.LastWipeReason().find("planted-first"), std::string::npos);
        idx.Stop();
    }
    g_chainstate.Cleanup();
}

// ===========================================================================
// External panel, pack 1 @ 5baec85e. One section per folded finding.
// ===========================================================================

namespace {

// ChainFixture with ONE deliberate duplicate: the block at `dup_height`
// carries the very same transaction (same txid) as the block at
// `first_height` -- the repeated-coinbase shape consensus does not exclude.
// Block hashes are synthetic (HashForHeight), so the two blocks stay
// distinct while their txids collide.
void BuildChainWithDuplicateTx(ChainFixture& fix, int n_blocks, int first_height,
                               int dup_height, CBlockchainDB& chain_db) {
    fix.per_height_tx.clear();
    fix.per_height_hash.clear();
    g_chainstate.Cleanup();
    CBlockIndex* prev_idx = nullptr;
    for (int h = 0; h < n_blocks; ++h) {
        const uint256 block_hash = HashForHeight(h);
        fix.per_height_hash.push_back(block_hash);
        auto tx = (h == dup_height) ? fix.per_height_tx[first_height]
                                    : MakeUniqueTx(static_cast<uint8_t>(h & 0xFF), 0xD7);
        fix.per_height_tx.push_back(tx);
        CBlock block = MakeBlock({tx});
        block.hashPrevBlock = (h == 0) ? uint256() : fix.per_height_hash[h - 1];
        BOOST_REQUIRE(chain_db.WriteBlock(block_hash, block));
        auto pidx = std::make_unique<CBlockIndex>();
        pidx->nHeight = h;
        pidx->phashBlock = block_hash;
        pidx->pprev = prev_idx;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(block_hash, std::move(pidx)));
        if (prev_idx != nullptr) prev_idx->pnext = raw;
        prev_idx = raw;
    }
    g_chainstate.SetTip(prev_idx);
}

// Disconnect the tip block exactly as DisconnectTip does, as seen by the
// index: under cs_main, unlink it, move the tip to its parent, fire the
// disconnect callback.
void DisconnectTipForIndex(CTxIndex& idx, CBlockchainDB& chain_db, const ChainFixture& fix, int h) {
    CChainState::MainLockGuard cs(g_chainstate);
    CBlockIndex* parent = g_chainstate.GetBlockIndex(fix.per_height_hash[h - 1]);
    BOOST_REQUIRE(parent != nullptr);
    parent->pnext = nullptr;
    g_chainstate.SetTip(parent);
    CBlock block;
    BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[h], block));
    idx.BlockDisconnected(block, h, fix.per_height_hash[h]);
}

}  // namespace

// Pack 1 finding "SetTip after registration has no detector" (MEDIUM). A
// tip move that bypasses the callbacks (CChainState::SetTip) used to leave a
// latched index reading synced while it no longer followed the chain. Every
// production SetTip precedes the registration today, so the arm plays the
// latent case: sync, then move the tip with SetTip only.
//   control   synced at the tip; after the connect callback catches up.
//   forward   SetTip one block past the best block -> not synced.
//   backward  SetTip below the best block -> not synced.
//   mutant "notipcheck" (IsSynced without BestIsChainTip) -> reads synced
//   after both tip moves.
BOOST_AUTO_TEST_CASE(settip_without_callbacks_reads_not_synced) {
    TempDbScope scope_idx("settip_idx");
    TempDbScope scope_chain("settip_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    idx.Stop();
    BOOST_REQUIRE(idx.IsSynced());                                // control: latched at the tip

    Branch ext = AppendBranch(chain_db, fix.per_height_hash[kN - 1], kN, kN, 0xE2, nullptr);
    BOOST_CHECK_MESSAGE(!idx.IsSynced(),
                        "reads synced although SetTip moved the tip past its best block "
                        "without a callback");
    BOOST_CHECK(!idx.IsCorrupted());                              // a lag is not corruption
    {
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(ext.hash[kN], blk));
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(blk, kN, ext.hash[kN]);
    }
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN);             // REACHED: the callback wrote it
    BOOST_CHECK(idx.IsSynced());                                  // control: caught up

    {
        CChainState::MainLockGuard cs(g_chainstate);
        CBlockIndex* parent = g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 1]);
        BOOST_REQUIRE(parent != nullptr);
        parent->pnext = nullptr;
        g_chainstate.SetTip(parent);                              // backward, no disconnect callback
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

// Pack 1 finding "frozen-unsynced exit" (MEDIUM/LOW): a Bail
// (R6, inconsistent chain links) used to stop the sync with nothing but
// `synced:false`. The stop is now recorded with its reason, durably, shown
// by getindexinfo, and retired when a later sync reaches the tip.
//   mutant "nostoprecord" (the RecordSyncStop calls at the Bail and the
//   unreadable-block exits removed) -> no record, empty reason.
BOOST_AUTO_TEST_CASE(sync_bail_is_recorded_durably_and_cleared_at_the_tip) {
    BOOST_REQUIRE(g_tx_index == nullptr);
    TempDbScope scope_idx("syncstop_bail_idx");
    TempDbScope scope_chain("syncstop_bail_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    // Contradictory links: block 3's pnext names block 5, whose pprev is 4.
    CBlockIndex* b3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
    CBlockIndex* b4 = g_chainstate.GetBlockIndex(fix.per_height_hash[4]);
    CBlockIndex* b5 = g_chainstate.GetBlockIndex(fix.per_height_hash[5]);
    BOOST_REQUIRE(b3 && b4 && b5);
    b3->pnext = b5;

    std::string reason;
    int64_t when = 0;
    {
        const uint64_t stops0 = tx_index_test_hooks::g_sync_stops_recorded.load();
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
        idx.StartBackgroundSync();
        const bool recorded = WaitForCounterAbove(tx_index_test_hooks::g_sync_stops_recorded, stops0,
                                                  std::chrono::seconds(10));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), 3);   // REACHED: the walk bailed at height 4
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK(!idx.IsCorrupted());                    // a stop is not corruption
        BOOST_CHECK_MESSAGE(recorded, "the bail was not recorded");
        reason = idx.SyncStopReason();
        when = idx.SyncStopTime();
        BOOST_CHECK_MESSAGE(reason.find("sync bailed") != std::string::npos &&
                            reason.find("height 4") != std::string::npos,
                            "sync_stopped_reason does not name the bail: \"" << reason << "\"");
        BOOST_CHECK_GT(when, 0);
    }
    // Restart: the record survived, and getindexinfo shows it.
    {
        g_tx_index = std::make_unique<CTxIndex>();
        BOOST_REQUIRE(g_tx_index->Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_MESSAGE(!reason.empty() && g_tx_index->SyncStopReason() == reason,
                            "the restart lost the sync stop: \"" << g_tx_index->SyncStopReason() << "\"");
        BOOST_CHECK_EQUAL(g_tx_index->SyncStopTime(), when);
        const std::string json = CRPCServer::RPC_GetIndexInfo("");
        nlohmann::json parsed;
        BOOST_REQUIRE_NO_THROW(parsed = nlohmann::json::parse(json));
        BOOST_CHECK_EQUAL(parsed["txindex"]["synced"].get<bool>(), false);
        BOOST_CHECK_EQUAL(parsed["txindex"]["sync_stopped_reason"].get<std::string>(), reason);
        BOOST_CHECK_EQUAL(parsed["txindex"]["sync_stopped_time"].get<int64_t>(), when);

        // The operator repairs the chain; the next sync reaches the tip and
        // retires the record.
        b3->pnext = b4;
        g_tx_index->StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(*g_tx_index, std::chrono::seconds(10)));
        BOOST_CHECK_EQUAL(g_tx_index->SyncStopReason(), std::string());
        BOOST_CHECK_EQUAL(g_tx_index->SyncStopTime(), 0);
        g_tx_index->Stop();
        g_tx_index.reset();
    }
    {
        CTxIndex idx;   // the retirement was durable
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
        BOOST_CHECK_EQUAL(idx.SyncStopTime(), 0);
    }
    g_chainstate.Cleanup();
}

// Panel fold 4, item 2. ResumeSyncFromCallback used to clear m_synced as its
// FIRST statement, before it knew whether it was going to spawn anything.
// The three declines that follow -- a concurrent spawner, a Stop() in
// flight, a spawn after Stop() returned -- then returned having unlatched an
// index that nothing was going to sync, with no sync-stop reason anywhere:
// `synced:false` and silence. The order is now decide-then-unlatch, and the
// two declines that really do leave THIS index behind record why.
//
// The arm plays the Stop-in-flight decline: a synced index is handed a
// 16-block reorg through the connect callback with an interrupt already
// stored.
//   mutant "syncedfirst" (m_synced.store(false) back as the first statement,
//   the declines returning bare) -> the index is unsynced with an empty
//   sync_stopped_reason.
// REACHED: handoffs +1 and respawns_declined +1 (the decline really ran).
BOOST_AUTO_TEST_CASE(resume_declined_by_a_stop_in_flight_records_why) {
    TempDbScope scope_idx("resume_decline_idx");
    TempDbScope scope_chain("resume_decline_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
    BOOST_REQUIRE_EQUAL(idx.SyncStopReason(), std::string());

    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xD4,
                             &old_branch);

    // A Stop() is in flight when the deep reorg arrives: the hand-off cannot
    // respawn, so it must unlatch AND say why.
    idx.Interrupt();
    const uint64_t declined0 = tx_index_test_hooks::g_respawns_declined.load();
    const uint64_t handoffs0 = tx_index_test_hooks::g_connect_handoffs.load();
    {
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kH], blk));
        CChainState::MainLockGuard cs(g_chainstate);   // as ConnectTip fires it
        idx.BlockConnected(blk, kH, nb.hash[kH]);
    }
    BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_connect_handoffs.load() - handoffs0, 1u);
    BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_respawns_declined.load() - declined0, 1u);
    BOOST_CHECK(!idx.IsSynced());
    const std::string reason = idx.SyncStopReason();
    BOOST_CHECK_MESSAGE(!reason.empty(),
                        "an unsynced index with no spawner and no sync-stop reason");
    BOOST_CHECK_MESSAGE(reason.find("shutdown was already in flight") != std::string::npos,
                        "sync_stopped_reason does not name the decline: \"" << reason << "\"");
    BOOST_CHECK_GT(idx.SyncStopTime(), 0);
    BOOST_CHECK(!idx.IsCorrupted());   // a decline is not corruption
    idx.Stop();
    g_chainstate.Cleanup();
}

// Panel fold 4, item 12. The sync retired a recorded stop on the UNLOCKED
// "at tip" observation, before the locked re-check that can refute it. A
// block connected in that window makes the re-check answer Next, so the loop
// carries on -- still stopped short of the tip -- with the record that said
// WHY already deleted.
//
// The arm forces exactly that interleaving: a Bail records a stop; the
// operator repairs the chain; the resync is parked at the AC-5 seam (the
// window between the unlocked observation and the locked re-check); a new
// block is appended while it is parked, so the re-check refutes; and the
// record is read again at the NEXT seam (the write of that block).
//   mutant "clearearly" (ClearSyncStop back above the MainLockGuard) -> the
//   reason is empty at the write seam, i.e. retired on an observation the
//   re-check refuted.
BOOST_AUTO_TEST_CASE(sync_stop_is_retired_only_after_the_locked_at_tip_recheck) {
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_pause_before_locked_recheck.store(false);
            tx_index_test_hooks::g_pause_before_write_at_height.store(-1);
        }
    } hook_reset;
    TempDbScope scope_idx("syncstop_recheck_idx");
    TempDbScope scope_chain("syncstop_recheck_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    // Contradictory links (the Bail shape): block 3's pnext names block 5.
    CBlockIndex* b3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
    CBlockIndex* b4 = g_chainstate.GetBlockIndex(fix.per_height_hash[4]);
    CBlockIndex* b5 = g_chainstate.GetBlockIndex(fix.per_height_hash[5]);
    BOOST_REQUIRE(b3 && b4 && b5);
    b3->pnext = b5;

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    const uint64_t stops0 = tx_index_test_hooks::g_sync_stops_recorded.load();
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForCounterAbove(tx_index_test_hooks::g_sync_stops_recorded, stops0,
                                      std::chrono::seconds(10)));
    idx.Stop();
    const std::string recorded = idx.SyncStopReason();
    BOOST_REQUIRE_MESSAGE(!recorded.empty(), "the bail was not recorded");   // REACHED

    // The operator repairs the chain. Park the resync at the AC-5 seam and
    // at the write of the block that has not been appended yet.
    b3->pnext = b4;
    tx_index_test_hooks::g_pause_before_locked_recheck.store(true);
    tx_index_test_hooks::g_pause_before_write_at_height.store(kN);
    const uint64_t recheck0 = tx_index_test_hooks::g_pause_reached_recheck.load();
    const uint64_t write0 = tx_index_test_hooks::g_pause_reached_write.load();
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForCounterAbove(tx_index_test_hooks::g_pause_reached_recheck, recheck0,
                                      std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);   // REACHED: it reached the tip
    BOOST_CHECK_EQUAL(idx.SyncStopReason(), recorded);      // nothing retired yet

    // A block connects while the thread is parked: the re-check will refute
    // the observation the thread is holding.
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kN - 1], kN, kN, 0xE7, nullptr);
    tx_index_test_hooks::g_pause_before_locked_recheck.store(false);

    // Next seam: the write of the new block, i.e. AFTER the re-check refuted
    // "at tip" and BEFORE the sync can reach it.
    BOOST_REQUIRE(WaitForCounterAbove(tx_index_test_hooks::g_pause_reached_write, write0,
                                      std::chrono::seconds(10)));
    BOOST_CHECK_MESSAGE(idx.SyncStopReason() == recorded,
                        "the stop record was retired on an observation the locked re-check "
                        "refuted (reason now: \"" << idx.SyncStopReason() << "\")");

    // Released: the sync really does reach the tip, and THAT retires it.
    tx_index_test_hooks::g_pause_before_write_at_height.store(-1);
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN);
    BOOST_CHECK(idx.BestBlockHash() == nb.hash[kN]);
    BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
    BOOST_CHECK_EQUAL(idx.SyncStopTime(), 0);
    idx.Stop();
    g_chainstate.Cleanup();
}

// Frozen-unsynced exit, the other named cause: a block body the chain
// database cannot return. The index is handed a chain DB holding only
// blocks [0, 2]; the walk stops at 3, and the stop is recorded durably.
BOOST_AUTO_TEST_CASE(sync_unreadable_block_is_recorded_durably) {
    TempDbScope scope_idx("syncstop_read_idx");
    TempDbScope scope_chain("syncstop_read_chain");
    TempDbScope scope_short("syncstop_read_short");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    CBlockchainDB short_db;   // bodies [0, 2] only
    BOOST_REQUIRE(short_db.Open(scope_short.path(), true));
    for (int h = 0; h <= 2; ++h) {
        CBlock b;
        BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[h], b));
        BOOST_REQUIRE(short_db.WriteBlock(fix.per_height_hash[h], b));
    }
    std::string reason;
    {
        const uint64_t stops0 = tx_index_test_hooks::g_sync_stops_recorded.load();
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &short_db));
        idx.StartBackgroundSync();
        const bool recorded = WaitForCounterAbove(tx_index_test_hooks::g_sync_stops_recorded, stops0,
                                                  std::chrono::seconds(10));
        idx.Stop();
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), 2);   // REACHED: stopped at the missing body
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK_MESSAGE(recorded, "the unreadable-block stop was not recorded");
        reason = idx.SyncStopReason();
        BOOST_CHECK_MESSAGE(reason.find("could not be read from the chain database") != std::string::npos &&
                            reason.find("height 3") != std::string::npos,
                            "sync_stopped_reason does not name the unreadable block: \"" << reason << "\"");
    }
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &short_db));
        BOOST_CHECK_MESSAGE(!reason.empty() && idx.SyncStopReason() == reason,
                            "the restart lost the sync stop: \"" << idx.SyncStopReason() << "\"");
    }
    g_chainstate.Cleanup();
}

// Panel 16b8b807 (R2): RecordSyncStop / ClearSyncStop allocate, and were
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
    TempDbScope scope_idx("r2_start_idx");
    TempDbScope scope_chain("r2_start_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    ChainFixture fix;
    fix.Build(3, chain_db);
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_force_start_throw.store(false);
            tx_index_test_hooks::g_force_sync_stop_record_throw.store(false);
            tx_index_test_hooks::g_force_sync_stop_reason_throw.store(false);
        }
    } hook_reset;
    for (int seam = 0; seam < 2; ++seam) {
        std::atomic<bool>& hook = seam == 0 ? tx_index_test_hooks::g_force_sync_stop_record_throw
                                            : tx_index_test_hooks::g_force_sync_stop_reason_throw;
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        const uint64_t caught0 = tx_index_test_hooks::g_sync_stop_throws_caught.load();
        tx_index_test_hooks::g_force_start_throw.store(true);
        hook.store(true);
        BOOST_CHECK_NO_THROW(idx.StartBackgroundSync());
        hook.store(false);
        tx_index_test_hooks::g_force_start_throw.store(false);
        BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_sync_stop_throws_caught.load() == caught0 + 1,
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
    TempDbScope scope_idx("r2_thread_idx");
    TempDbScope scope_idx2("r2_thread_idx2");
    TempDbScope scope_chain("r2_thread_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_force_sync_stop_record_throw.store(false);
            tx_index_test_hooks::g_force_sync_stop_clear_throw.store(false);
        }
    } hook_reset;
    CBlockIndex* b3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
    CBlockIndex* b4 = g_chainstate.GetBlockIndex(fix.per_height_hash[4]);
    CBlockIndex* b5 = g_chainstate.GetBlockIndex(fix.per_height_hash[5]);
    BOOST_REQUIRE(b3 && b4 && b5);
    {   // Bail arm: contradictory links, the record throws.
        b3->pnext = b5;
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        const uint64_t caught0 = tx_index_test_hooks::g_sync_stop_throws_caught.load();
        tx_index_test_hooks::g_force_sync_stop_record_throw.store(true);
        idx.StartBackgroundSync();
        const bool caught = WaitForCounterAbove(tx_index_test_hooks::g_sync_stop_throws_caught, caught0,
                                                std::chrono::seconds(10));
        idx.Stop();
        tx_index_test_hooks::g_force_sync_stop_record_throw.store(false);
        BOOST_CHECK_MESSAGE(caught, "UNMEASURED: the Bail's record throw never happened");
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 3);
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());   // the record could not be made
        b3->pnext = b4;
    }
    {   // Tip arm: ClearSyncStop throws; the latch must still be stored.
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx2.path(), &chain_db));
        const uint64_t caught0 = tx_index_test_hooks::g_sync_stop_throws_caught.load();
        tx_index_test_hooks::g_force_sync_stop_clear_throw.store(true);
        idx.StartBackgroundSync();
        const bool synced = WaitForSync(idx, std::chrono::seconds(10));
        tx_index_test_hooks::g_force_sync_stop_clear_throw.store(false);
        idx.Stop();
        BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_sync_stop_throws_caught.load() > caught0,
                            "UNMEASURED: ClearSyncStop's throw never happened");
        BOOST_CHECK_MESSAGE(synced, "a throw while retiring the record stopped the sync from latching");
    }
    g_chainstate.Cleanup();
}

// Panel 16b8b807 (R9, first half): a sync-stopped record Init could not
// decode was logged as "ignoring" and never deleted -- ClearSyncStop's
// early return keyed only on the IN-MEMORY record, which stays empty -- so
// it was re-reported at every start. It is now deleted when the sync
// reaches the tip.
//   mutant "memonlyclear" (ClearSyncStop's early return ignores
//   m_sync_stop_on_disk) -> the malformed record survives on disk.
BOOST_AUTO_TEST_CASE(malformed_sync_stop_record_is_deleted_at_the_tip) {
    TempDbScope scope_idx("r9_malformed_idx");
    TempDbScope scope_chain("r9_malformed_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    ChainFixture fix;
    fix.Build(4, chain_db);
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
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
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

// Panel 16b8b807 (R9, second half): ClearSyncStop dropped the in-memory
// record even when the on-disk Delete failed, so getindexinfo said "no
// stop" while the next start loaded the record again. It now keeps the
// in-memory record until the Delete succeeds.
//   REACHED   the stop was recorded (run 1) and the retry reached the tip.
//   mutant "clearondeletefail" (the pre-fix: clear memory regardless) ->
//   the reason reads empty after the failed Delete.
BOOST_AUTO_TEST_CASE(failed_sync_stop_delete_keeps_the_record) {
    TempDbScope scope_idx("r9_delfail_idx");
    TempDbScope scope_chain("r9_delfail_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_sync_stop_delete_failure.store(false); }
    } hook_reset;
    CBlockIndex* b3 = g_chainstate.GetBlockIndex(fix.per_height_hash[3]);
    CBlockIndex* b4 = g_chainstate.GetBlockIndex(fix.per_height_hash[4]);
    CBlockIndex* b5 = g_chainstate.GetBlockIndex(fix.per_height_hash[5]);
    BOOST_REQUIRE(b3 && b4 && b5);
    std::string reason;
    {
        b3->pnext = b5;   // R6 bail at height 4 -> a recorded stop
        const uint64_t stops0 = tx_index_test_hooks::g_sync_stops_recorded.load();
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForCounterAbove(tx_index_test_hooks::g_sync_stops_recorded, stops0, std::chrono::seconds(10)));
        idx.Stop();
        reason = idx.SyncStopReason();
        BOOST_REQUIRE(!reason.empty());   // REACHED
        b3->pnext = b4;
    }
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_REQUIRE_EQUAL(idx.SyncStopReason(), reason);
        tx_index_test_hooks::g_force_sync_stop_delete_failure.store(true);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));   // REACHED: the tip
        idx.Stop();
        tx_index_test_hooks::g_force_sync_stop_delete_failure.store(false);
        BOOST_CHECK_MESSAGE(idx.SyncStopReason() == reason,
                            "the in-memory record was dropped although its Delete failed: \""
                            << idx.SyncStopReason() << "\"");
    }
    {
        CTxIndex idx;   // still on disk, as getindexinfo said; a clean retry retires it
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), reason);
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
    }
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
    }
    g_chainstate.Cleanup();
}

// Panel 16b8b807 (R5): WipeIndex never checked the iterator's status after
// its record scan. An iterator stops on an IO error exactly as at the end of
// the data, so a mid-scan error committed a PARTIAL wipe: meta and marker
// deleted, the unreached records kept, nothing left to vouch for them. The
// wipe now fails (every caller closes the index), and nothing is committed.
//   REACHED   the Init wipe path ran (the persisted marker) with the scan
//             failure armed; CONTROL: the same restart without it wipes.
//   mutant "wipenoscancheck" (the status check removed) -> the wipe
//   commits and Init succeeds.
BOOST_AUTO_TEST_CASE(wipe_scan_error_fails_the_wipe) {
    TempDbScope scope_idx("r5_idx");
    TempDbScope scope_chain("r5_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_force_wipe_iter_failure.store(false);
            tx_index_test_hooks::g_force_eraseblock_failure.store(false);
        }
    } hook_reset;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
        tx_index_test_hooks::g_force_eraseblock_failure.store(true);
        BOOST_CHECK(!idx.EraseBlock([&] { CBlock b; BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[kN - 1], b)); return b; }(), kN - 1, fix.per_height_hash[kN - 1]));
        tx_index_test_hooks::g_force_eraseblock_failure.store(false);
        BOOST_REQUIRE(idx.IsCorrupted());   // the marker is persisted: the next Init wipes
    }
    {
        const uint64_t wipes0 = tx_index_test_hooks::g_wipe_write_count.load();
        tx_index_test_hooks::g_force_wipe_iter_failure.store(true);
        CTxIndex idx;
        const bool opened = idx.Init(scope_idx.path(), &chain_db);
        tx_index_test_hooks::g_force_wipe_iter_failure.store(false);
        BOOST_CHECK_MESSAGE(!opened, "Init succeeded on a wipe whose record scan failed");
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_wipe_write_count.load(), wipes0);   // nothing committed
    }
    {
        CTxIndex idx;   // CONTROL: the same restart, scan healthy, wipes
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK(idx.WipedThisStart());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), -1);
    }
    g_chainstate.Cleanup();
}

// Panel 16b8b807 (R10): Init's C7 wipe, "race lost" branch -- a concurrent
// writer moved the height while the wipe ran -- kept that writer's height
// (the comment called it self-healing). The committed wipe had already
// deleted the meta and the records that height describes, so memory named a
// best block the disk no longer had. Both branches now reset to cold.
// Unreachable in production (no writer exists before Init returns); the
// seam simulates the writer.
//   REACHED   the C7 wipe ran (WipedThisStart) with the race simulated.
//   mutant "racekeepsheight" (the pre-fix branch) -> the height stays 5.
BOOST_AUTO_TEST_CASE(init_wipe_race_lost_resets_to_cold) {
    TempDbScope scope_idx("r10_idx");
    TempDbScope scope_chain("r10_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 8;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_simulate_init_wipe_race.store(false); }
    } hook_reset;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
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
    tx_index_test_hooks::g_simulate_init_wipe_race.store(true);
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    tx_index_test_hooks::g_simulate_init_wipe_race.store(false);
    BOOST_REQUIRE(idx.WipedThisStart());   // REACHED: the C7 wipe committed
    BOOST_CHECK_MESSAGE(idx.LastIndexedHeight() == -1,
                        "after a committed wipe the index claims height " << idx.LastIndexedHeight());
    BOOST_CHECK(idx.BestBlockHash().IsNull());
    g_chainstate.Cleanup();
}

// Pack 1 finding "MarkCorrupted's marker Put can fail silently" (MEDIUM). A
// disk-full marker write used to be logged and forgotten, so the next start
// resumed from the very records the index had declared untrustworthy. Now
// the index fails closed: it destroys its own database (DestroyDB needs no
// free space), so the next start finds nothing to resume from.
//   REACHED   the forced marker failure was taken exactly once, via a real
//             MarkCorrupted caller (EraseBlock's write failure).
//   mutant "markerlogonly" (the pre-fix body: log and return) -> the restart
//   resumes at the old best height with the old records.
BOOST_AUTO_TEST_CASE(unpersistable_corruption_marker_fails_closed) {
    TempDbScope scope_idx("markerfail_idx");
    TempDbScope scope_chain("markerfail_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    const uint256 tx2 = fix.per_height_tx[2]->GetHash();
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_force_marker_write_failure.store(false);
            tx_index_test_hooks::g_force_eraseblock_failure.store(false);
        }
    } hook_reset;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
        idx.Stop();
        uint256 fb;
        uint32_t fp = 0;
        BOOST_REQUIRE(idx.FindTx(tx2, fb, fp));   // control: records present

        const uint64_t fails0 = tx_index_test_hooks::g_marker_write_failures.load();
        tx_index_test_hooks::g_force_marker_write_failure.store(true);
        tx_index_test_hooks::g_force_eraseblock_failure.store(true);
        CBlock tip_block;
        BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[kN - 1], tip_block));
        BOOST_CHECK(!idx.EraseBlock(tip_block, kN - 1, fix.per_height_hash[kN - 1]));
        tx_index_test_hooks::g_force_marker_write_failure.store(false);
        tx_index_test_hooks::g_force_eraseblock_failure.store(false);
        BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_marker_write_failures.load(), fails0 + 1);   // REACHED
        BOOST_CHECK(idx.IsCorrupted());
        BOOST_CHECK_MESSAGE(!idx.FindTx(tx2, fb, fp),
                            "the index kept serving records after failing to persist its marker");
    }
    // Restart: nothing to resume from.
    {
        CTxIndex idx2;
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_MESSAGE(idx2.LastIndexedHeight() == -1,
                            "restart resumed at height " << idx2.LastIndexedHeight()
                            << " from records the index had declared untrustworthy");
        uint256 fb;
        uint32_t fp = 0;
        BOOST_CHECK_MESSAGE(!idx2.FindTx(tx2, fb, fp), "an untrustworthy record survived the restart");
        // Loud, not silent: the node's N2 gate demands -reindex for the rebuild.
        BOOST_CHECK(idx2.RequiresReindexAcknowledgement(kN - 1, /*reindex_flag=*/false));
    }
    g_chainstate.Cleanup();
}

// Panel 16b8b807 (L2, load-bearing): the corruption-marker Put was issued
// with default WriteOptions (sync=false). A Put that "succeeds" can still
// be lost by a crash before the OS flushes it, and the next start then
// resumes from the records the marker condemned -- the case the marker
// exists for. It is now written with sync=true.
//   REACHED   the marker Put ran (the hook moved off -1) via a real
//             MarkCorrupted caller (EraseBlock's write failure), and the
//             marker landed (the restart wipes, naming it).
//   mutant "markerunsynced" (marker_options.sync = false) -> the hook reads 0.
BOOST_AUTO_TEST_CASE(corruption_marker_put_is_synced) {
    TempDbScope scope("marker_synced");
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_eraseblock_failure.store(false); }
    } hook_reset;
    auto T = MakeUniqueTx(0xA1, 0x01);
    CBlock b = MakeBlock({T});
    const uint256 h = MakeBlockHash(0x81);
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(b, 0, h));
        tx_index_test_hooks::g_marker_write_synced.store(-1);
        tx_index_test_hooks::g_force_eraseblock_failure.store(true);
        BOOST_CHECK(!idx.EraseBlock(b, 0, h));
        tx_index_test_hooks::g_force_eraseblock_failure.store(false);
        BOOST_REQUIRE(idx.IsCorrupted());
        const int synced = tx_index_test_hooks::g_marker_write_synced.load();
        BOOST_REQUIRE_MESSAGE(synced != -1, "UNMEASURED: no marker Put was issued");
        BOOST_CHECK_MESSAGE(synced == 1, "the corruption marker was written unsynced (sync=" << synced << ")");
    }
    {
        CTxIndex idx2;   // the marker landed: Init wipes and names it
        BOOST_REQUIRE(idx2.Init(scope.path(), nullptr));
        BOOST_CHECK(idx2.WipedThisStart());
        BOOST_CHECK_MESSAGE(idx2.StartupWipeReason().find("EraseBlock: leveldb write failed") != std::string::npos,
                            "wipe reason: " << idx2.StartupWipeReason());
    }
}

// Panel 16b8b807 (R6): MarkCorruptedLocked's fail-closed path hands the
// index's path to leveldb::DestroyDB. An EMPTY path would resolve against
// the filesystem root / working directory, not the index. Unreachable today
// (Init sets the path first); guarded anyway: an empty target skips
// DestroyDB, the DB stays closed, the flag stays set, and the operator line
// says what to delete.
//   CONTROL   with the real path the same failure DOES reach DestroyDB (the
//             counter can move) and the directory is gone.
//   mutant "noemptyguard" (the empty-path check removed) -> DestroyDB is
//   called on the empty path: the counter rises.
BOOST_AUTO_TEST_CASE(empty_destroy_path_fails_closed_without_destroydb) {
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_force_marker_write_failure.store(false);
            tx_index_test_hooks::g_force_eraseblock_failure.store(false);
            tx_index_test_hooks::g_force_empty_destroy_path.store(false);
        }
    } hook_reset;
    auto T = MakeUniqueTx(0xA2, 0x02);
    CBlock b = MakeBlock({T});
    const uint256 h = MakeBlockHash(0x82);
    // CONTROL: the real path reaches DestroyDB.
    {
        TempDbScope scope("destroy_ctrl");
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(b, 0, h));
        const uint64_t calls0 = tx_index_test_hooks::g_destroydb_calls.load();
        tx_index_test_hooks::g_force_marker_write_failure.store(true);
        tx_index_test_hooks::g_force_eraseblock_failure.store(true);
        BOOST_CHECK(!idx.EraseBlock(b, 0, h));
        tx_index_test_hooks::g_force_marker_write_failure.store(false);
        tx_index_test_hooks::g_force_eraseblock_failure.store(false);
        BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_destroydb_calls.load(), calls0 + 1);
        BOOST_CHECK(!std::filesystem::exists(std::filesystem::path(scope.path()) / "CURRENT"));
    }
    // The arm: an empty target never reaches DestroyDB.
    {
        TempDbScope scope("destroy_empty");
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(b, 0, h));
        const uint64_t calls0 = tx_index_test_hooks::g_destroydb_calls.load();
        const uint64_t fails0 = tx_index_test_hooks::g_marker_write_failures.load();
        tx_index_test_hooks::g_force_empty_destroy_path.store(true);
        tx_index_test_hooks::g_force_marker_write_failure.store(true);
        tx_index_test_hooks::g_force_eraseblock_failure.store(true);
        BOOST_CHECK(!idx.EraseBlock(b, 0, h));
        tx_index_test_hooks::g_force_marker_write_failure.store(false);
        tx_index_test_hooks::g_force_eraseblock_failure.store(false);
        tx_index_test_hooks::g_force_empty_destroy_path.store(false);
        BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_marker_write_failures.load(), fails0 + 1);   // REACHED
        BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_destroydb_calls.load() == calls0,
                            "DestroyDB was called with an empty path");
        BOOST_CHECK(idx.IsCorrupted());
        uint256 fb;
        uint32_t fp = 0;
        // Panel fold 4 (item 8): FindTx refuses a CORRUPTED index too, so a
        // bare `false` no longer proves the DB was CLOSED -- it would pass
        // either way. g_db_closed_reads counts only the reads that found no
        // DB at all, which is the fact this line is here to assert.
        const uint64_t closed0 = tx_index_test_hooks::g_db_closed_reads.load();
        BOOST_CHECK_MESSAGE(!idx.FindTx(T->GetHash(), fb, fp), "a condemned index served a record");
        BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_db_closed_reads.load() == closed0 + 1,
                            "the DB stayed open after the failed marker");
        BOOST_CHECK(std::filesystem::exists(std::filesystem::path(scope.path()) / "CURRENT"));   // untouched
    }
}

// Pack 1 finding "EraseBlock ownership read conflates NotFound with an IO
// error" (LOW). The read that decides whether a txid record belongs to the
// block being erased used to `continue` on ANY non-OK status. On an IO
// error that silently kept a record the erased block owns. Now NotFound is
// skipped and an IO error fails closed, before anything moves.
//   mutant "readerrskip" (`if (!g.ok()) continue;`, the pre-fix line) ->
//   EraseBlock succeeds, the height moves, no marker.
BOOST_AUTO_TEST_CASE(erase_owner_read_io_error_fails_closed) {
    TempDbScope scope("erase_readerr");
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_erase_owner_read_failure.store(false); }
    } hook_reset;
    auto T = MakeUniqueTx(0xE7, 0x11);
    CBlock b = MakeBlock({T});
    const uint256 h = MakeBlockHash(0x71);
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(b, 5, h));
        tx_index_test_hooks::g_force_erase_owner_read_failure.store(true);
        const bool erased = idx.EraseBlock(b, 5, h);
        tx_index_test_hooks::g_force_erase_owner_read_failure.store(false);
        BOOST_CHECK_MESSAGE(!erased, "EraseBlock treated an unreadable ownership record as absent");
        BOOST_CHECK(idx.IsCorrupted());
        // Nothing moved AND nothing was deleted: EraseBlock issues its
        // deletes and the new meta in ONE batch, so an unmoved height proves
        // the batch never committed. (This used to be read back through
        // FindTx; panel fold 4 item 8 makes a condemned index refuse to
        // serve, which is asserted on the next line.)
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 5);
        uint256 fb;
        uint32_t fp = 0;
        bool read_error = false;
        BOOST_CHECK_MESSAGE(!idx.FindTx(T->GetHash(), fb, fp, &read_error),
                            "a condemned index served a record");
        BOOST_CHECK_MESSAGE(read_error,
                            "the refusal read as a proven absence, not as \"cannot answer\"");
        // NotFound is still "nothing to erase": control on a clean instance
        // happens below after the restart.
    }
    {
        CTxIndex idx2;   // the marker names the cause; Init wipes
        BOOST_REQUIRE(idx2.Init(scope.path(), nullptr));
        BOOST_CHECK(idx2.WipedThisStart());
        BOOST_CHECK_MESSAGE(idx2.StartupWipeReason().find("ownership read failed") != std::string::npos,
                            "wipe reason does not name the read failure: " << idx2.StartupWipeReason());
        // Control: a txid with NO record is skipped, not a failure.
        auto U = MakeUniqueTx(0xE8, 0x12);
        CBlock bu = MakeBlock({U});
        const uint256 hu = MakeBlockHash(0x72);
        BOOST_REQUIRE(idx2.WriteBlock(bu, 0, hu));
        CBlock claims_more = MakeBlock({U, T});   // T has no record after the wipe
        BOOST_CHECK(idx2.EraseBlock(claims_more, 0, hu));
        BOOST_CHECK(!idx2.IsCorrupted());
        BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), -1);
    }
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

// CTxIndex::m_sync_thread is private. Access checking does not apply to the
// names in an explicit instantiation ([temp.explicit]), so this reads the
// member without adding a hook to production code.
std::thread CTxIndex::* SyncThreadMember();
template <std::thread CTxIndex::* Member>
struct SyncThreadMemberAccess {
    friend std::thread CTxIndex::* SyncThreadMember() { return Member; }
};
template struct SyncThreadMemberAccess<&CTxIndex::m_sync_thread>;
}  // namespace

BOOST_AUTO_TEST_CASE(condemned_handle_is_parked_without_allocating) {
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_condemn_alloc_failure.store(false); }
    } hook_reset;
    std::atomic<bool> done{false};
    std::thread t([&done] { done.store(true); });
    while (!done.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    BOOST_REQUIRE(t.joinable());                               // REACHED: a joinable handle
    const std::thread::native_handle_type handle = t.native_handle();
    const uint64_t parked0 = tx_index_test_hooks::g_condemned_handles.load();
    tx_index_test_hooks::g_force_condemn_alloc_failure.store(true);
    const bool parked = tx_index_test_hooks::CondemnForTest(t);
    tx_index_test_hooks::g_force_condemn_alloc_failure.store(false);
    const bool still_joinable = t.joinable();
    if (still_joinable) t.join();   // never let a failed arm terminate the suite
    if (parked && !still_joinable) JoinParkedThread(handle);
    BOOST_CHECK_MESSAGE(parked && !still_joinable,
                        "a condemned handle was left joinable in the caller's frame "
                        "(its destructor would std::terminate)");
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_condemned_handles.load(), parked0 + 1);
}

// End to end, GREEN-only (under the pre-fix code this process would
// terminate): Stop() whose join throws while every allocation fails returns
// normally, the index is marked corrupt, and the restart rebuilds it.
BOOST_AUTO_TEST_CASE(stop_survives_a_throwing_join_with_allocation_failing) {
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_force_join_throw.store(false);
            tx_index_test_hooks::g_force_condemn_alloc_failure.store(false);
        }
    } hook_reset;
    TempDbScope scope_idx("joinpark_idx");
    TempDbScope scope_chain("joinpark_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    const uint64_t parked0 = tx_index_test_hooks::g_condemned_handles.load();
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE((idx.*SyncThreadMember()).joinable());
        const std::thread::native_handle_type sync_handle = (idx.*SyncThreadMember()).native_handle();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));   // the thread only returns now
        tx_index_test_hooks::g_force_join_throw.store(true);
        tx_index_test_hooks::g_force_condemn_alloc_failure.store(true);
        idx.Stop();                                                 // must return, not terminate
        tx_index_test_hooks::g_force_join_throw.store(false);
        tx_index_test_hooks::g_force_condemn_alloc_failure.store(false);
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_condemned_handles.load(), parked0 + 1);   // REACHED
        BOOST_CHECK(idx.IsCorrupted());
        // The injected join failure parked a live, joinable thread (see
        // condemned_handle_is_parked_without_allocating): join it.
        if (tx_index_test_hooks::g_condemned_handles.load() == parked0 + 1 &&
            !(idx.*SyncThreadMember()).joinable()) {
            JoinParkedThread(sync_handle);
        }
    }
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK(idx.WipedThisStart());
        BOOST_CHECK_MESSAGE(idx.StartupWipeReason().find("sync thread join failed") != std::string::npos,
                            "wipe reason: " << idx.StartupWipeReason());
    }
    g_chainstate.Cleanup();
}

// Pack 1 finding "duplicate-txid overwrite-then-erase" (MEDIUM). T sits in
// block A (height 2) and again in block B (height 5). The sync writes both;
// T must name A (first owner, still active). Disconnecting B must leave T
// resolving to A -- before the fix B's write overwrote T -> B and B's
// rewind then deleted it. Disconnecting down through A (A's branch
// abandoned) must then remove T.
//   mutant "blindput" (WriteBlock Puts every txid unconditionally) -> T names
//   B after the sync, and is GONE after B is disconnected.
BOOST_AUTO_TEST_CASE(duplicate_txid_survives_rewind_of_the_later_block) {
    TempDbScope scope_idx("duptx_idx");
    TempDbScope scope_chain("duptx_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 7;
    constexpr int kA = 2;
    constexpr int kB = 5;
    ChainFixture fix;
    BuildChainWithDuplicateTx(fix, kN, kA, kB, chain_db);
    const uint256 T = fix.per_height_tx[kA]->GetHash();
    BOOST_REQUIRE(fix.per_height_tx[kB]->GetHash() == T);   // REACHED: the txids collide

    const uint64_t res0 = tx_index_test_hooks::g_writeblock_owner_resolutions.load();
    const uint64_t kept0 = tx_index_test_hooks::g_duplicate_txids_kept.load();
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    idx.Stop();   // the sync thread has returned; the callbacks below are the writer
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
    // REACHED: the write of B saw the collision and resolved its owner.
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_writeblock_owner_resolutions.load(), res0 + 1);
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_duplicate_txids_kept.load(), kept0 + 1);

    uint256 fb;
    uint32_t fp = 0;
    BOOST_REQUIRE(idx.FindTx(T, fb, fp));
    BOOST_CHECK_MESSAGE(fb == fix.per_height_hash[kA],
                        "T names " << fb.GetHex() << ", not the first active block A");

    // Both on chain -> disconnect B (and the block above it).
    DisconnectTipForIndex(idx, chain_db, fix, 6);
    DisconnectTipForIndex(idx, chain_db, fix, kB);
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kB - 1);   // REACHED: B was erased
    BOOST_CHECK(!idx.FindTx(fix.per_height_tx[6]->GetHash(), fb, fp));
    const bool t_found = idx.FindTx(T, fb, fp);
    BOOST_CHECK_MESSAGE(t_found, "T vanished when the later block B was rewound; A is still active");
    BOOST_CHECK(t_found && fb == fix.per_height_hash[kA]);

    // A's branch abandoned: disconnect down through A; T goes with A.
    for (int h = kB - 1; h >= kA; --h) DisconnectTipForIndex(idx, chain_db, fix, h);
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kA - 1);
    BOOST_CHECK_MESSAGE(!idx.FindTx(T, fb, fp), "T outlived the rewind of its only owner A");
    BOOST_CHECK(!idx.IsCorrupted());
    g_chainstate.Cleanup();
}

// Panel fold 4, item 1: the TWO-REORG sequence. Ownership used to be judged
// against the ACTIVE chain alone, so a reorg landing inside the owner-
// resolution window made the index's OWN best block read as a stale owner.
//
//   T is in A (height 2) and again in A's child B (height 3). The index is
//   written up to A: best = A, record T -> A.
//   REORG 1: the active chain moves off A (tip drops to height 1, A's pnext
//            cleared). A is still the INDEX's best -- the index still
//            vouches for T -> A -- but it is no longer "active".
//   The writer writes B. Pre-fix: A reads inactive, so B overwrites T -> B.
//   REORG 2: the chain returns to A, so B is rewound. EraseBlock(B) deletes
//            T (B's name is on it) and the best returns to A: A is indexed
//            and T has NO record at all.
//
// Post-fix A is an ancestor-or-equal of snap_best, so T -> A is KEPT at the
// write and survives the erase of B.
//   mutant "activeonly" (owner_active = (po == tip || po->IsOnMainChain()),
//   the pre-fix line) -> T names B after the write, and is GONE after B is
//   erased.
BOOST_AUTO_TEST_CASE(duplicate_txid_owner_on_the_index_chain_survives_a_reorg_window) {
    TempDbScope scope_idx("duptx_idxchain_idx");
    TempDbScope scope_chain("duptx_idxchain_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 4;
    constexpr int kA = 2;   // A carries T
    constexpr int kB = 3;   // B is A's child and carries T again
    ChainFixture fix;
    BuildChainWithDuplicateTx(fix, kN, kA, kB, chain_db);
    const uint256 T = fix.per_height_tx[kA]->GetHash();
    BOOST_REQUIRE(fix.per_height_tx[kB]->GetHash() == T);   // REACHED: the txids collide
    const uint256 hA = fix.per_height_hash[kA];
    const uint256 hB = fix.per_height_hash[kB];

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    // Write 0..A by hand: the sync thread is not the subject here, the
    // owner decision is, and this keeps the reorg window deterministic.
    for (int h = 0; h <= kA; ++h) {
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[h], blk));
        BOOST_REQUIRE(idx.WriteBlock(blk, h, fix.per_height_hash[h]));
    }
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kA);
    uint256 fb;
    uint32_t fp = 0;
    BOOST_REQUIRE(idx.FindTx(T, fb, fp));
    BOOST_REQUIRE(fb == hA);   // REACHED: the record names A

    // REORG 1: the active chain leaves A. A stays in the block index (it is
    // still the index's best), but it is neither the tip nor on the chain.
    {
        CChainState::MainLockGuard cs(g_chainstate);
        CBlockIndex* pA = g_chainstate.GetBlockIndex(hA);
        CBlockIndex* p1 = g_chainstate.GetBlockIndex(fix.per_height_hash[1]);
        BOOST_REQUIRE(pA != nullptr && p1 != nullptr);
        pA->pnext = nullptr;
        p1->pnext = nullptr;
        g_chainstate.SetTip(p1);
        BOOST_REQUIRE(!pA->IsOnMainChain());   // REACHED: A reads "inactive"
        BOOST_REQUIRE(g_chainstate.GetTip() != pA);
    }

    // The write of B lands in that window.
    const uint64_t res0 = tx_index_test_hooks::g_writeblock_owner_resolutions.load();
    const uint64_t kept0 = tx_index_test_hooks::g_duplicate_txids_kept.load();
    {
        CBlock blkB;
        BOOST_REQUIRE(chain_db.ReadBlock(hB, blkB));
        BOOST_REQUIRE(idx.WriteBlock(blkB, kB, hB));
    }
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_writeblock_owner_resolutions.load(), res0 + 1);
    BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_duplicate_txids_kept.load() == kept0 + 1,
                        "the index's own best block was judged a stale owner");
    BOOST_REQUIRE(idx.FindTx(T, fb, fp));
    BOOST_CHECK_MESSAGE(fb == hA,
                        "T names " << fb.GetHex().substr(0, 16)
                                   << "..., not A (the index's own best block)");

    // REORG 2: the chain returns to A, so B is rewound.
    BOOST_REQUIRE(idx.LastIndexedHeight() == kB);
    {
        CBlock blkB;
        BOOST_REQUIRE(chain_db.ReadBlock(hB, blkB));
        BOOST_REQUIRE(idx.EraseBlock(blkB, kB, hB));
    }
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kA);
    const bool t_found = idx.FindTx(T, fb, fp);
    BOOST_CHECK_MESSAGE(t_found,
                        "T vanished with B: A is indexed and has no record for its own tx");
    BOOST_CHECK(t_found && fb == hA);
    BOOST_CHECK(!idx.IsCorrupted());
    g_chainstate.Cleanup();
}

// The other two branches of the owner decision, driven through WriteBlock
// directly with an EMPTY block index: (1) a colliding record whose owner the
// block index does not know is stale and is overwritten; (2) an ownership
// read that fails with an IO error refuses the write (never a blind Put).
//
// Panel 16b8b807 (R3, sibling of 4776a74b): branch (2) used to REFUSE only,
// leaving the index "healthy" with an unreadable record it owns; it now
// also marks the index corrupt (persisted: the restart wipes, naming it).
// (1) runs first because (2) now ends the instance's write life.
//   mutant "ownerreadnomark" (refuse without MarkCorruptedLocked -- the
//   pre-fix branch) -> IsCorrupted() stays false, the restart does not wipe.
BOOST_AUTO_TEST_CASE(duplicate_txid_stale_owner_overwritten_and_unreadable_owner_refused) {
    g_chainstate.Cleanup();
    TempDbScope scope("duptx_stale");
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_writeblock_owner_read_failure.store(false); }
    } hook_reset;
    auto T = MakeUniqueTx(0xD1, 0x01);
    CBlock bx = MakeBlock({T});
    CBlock by = MakeBlock({T});
    CBlock bz = MakeBlock({T});
    const uint256 hx = MakeBlockHash(0x61);
    const uint256 hy = MakeBlockHash(0x62);
    const uint256 hz = MakeBlockHash(0x63);
    by.hashPrevBlock = hx;
    bz.hashPrevBlock = hy;
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(bx, 0, hx));

        // (1) hx is not in the (empty) block index: stale -> overwritten.
        const uint64_t kept0 = tx_index_test_hooks::g_duplicate_txids_kept.load();
        BOOST_REQUIRE(idx.WriteBlock(by, 1, hy));
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_duplicate_txids_kept.load(), kept0);
        uint256 fb;
        uint32_t fp = 0;
        BOOST_REQUIRE(idx.FindTx(T->GetHash(), fb, fp));
        BOOST_CHECK(fb == hy);

        // (2) the ownership read fails -> refused, nothing moves, and the
        // index fails closed.
        tx_index_test_hooks::g_force_writeblock_owner_read_failure.store(true);
        const bool wrote = idx.WriteBlock(bz, 2, hz);
        tx_index_test_hooks::g_force_writeblock_owner_read_failure.store(false);
        BOOST_CHECK_MESSAGE(!wrote, "WriteBlock put blind over an unreadable owner record");
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), 1);
        BOOST_CHECK_MESSAGE(idx.IsCorrupted(),
                            "an unreadable ownership record left the index claiming it is healthy");
    }
    {
        CTxIndex idx2;   // the marker names the cause; Init wipes
        BOOST_REQUIRE(idx2.Init(scope.path(), nullptr));
        BOOST_CHECK(idx2.WipedThisStart());
        BOOST_CHECK_MESSAGE(idx2.StartupWipeReason().find("WriteBlock: txid ownership read failed") !=
                                std::string::npos,
                            "wipe reason: " << idx2.StartupWipeReason());
    }
}

// FindTx: an IO error on the record read was returned
// as a plain `false`, indistinguishable from "no such txid", and the
// callers answered "not found". FindTx now reports the IO case through
// `read_error`, and every caller reports the index as unreadable.
//   CONTROL   a genuine miss leaves read_error false; a hit still resolves.
//   mutant "findtxnoreaderr" (read_error never set) -> the IO case reads as
//   a miss.
BOOST_AUTO_TEST_CASE(findtx_read_error_is_distinguished_from_not_found) {
    TempDbScope scope("findtx_readerr");
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_findtx_read_failure.store(false); }
    } hook_reset;
    auto T = MakeUniqueTx(0xF1, 0x01);
    auto U = MakeUniqueTx(0xF2, 0x02);
    CBlock b = MakeBlock({T});
    const uint256 h = MakeBlockHash(0x91);
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
    BOOST_REQUIRE(idx.WriteBlock(b, 0, h));
    uint256 fb;
    uint32_t fp = 0;
    bool read_error = true;
    BOOST_CHECK(!idx.FindTx(U->GetHash(), fb, fp, &read_error));
    BOOST_CHECK_MESSAGE(!read_error, "a genuine miss was reported as a read error");
    read_error = true;
    BOOST_CHECK(idx.FindTx(T->GetHash(), fb, fp, &read_error) && fb == h);
    BOOST_CHECK(!read_error);
    tx_index_test_hooks::g_force_findtx_read_failure.store(true);
    read_error = false;
    const bool found = idx.FindTx(T->GetHash(), fb, fp, &read_error);
    tx_index_test_hooks::g_force_findtx_read_failure.store(false);
    BOOST_CHECK(!found);
    BOOST_CHECK_MESSAGE(read_error, "an IO error on the record read was reported as not-found");
    BOOST_CHECK(idx.FindTx(T->GetHash(), fb, fp));   // the 2-argument form is unchanged
}

// A lookup that reaches FindTx after the index database was closed (the failed-marker condemn destroys it) must
// say so through `read_error`: a closed database is not proof that the transaction is absent.
//   REACHED   g_db_closed_reads counts the read that found no database.
//   CONTROL   a genuine miss on an open index leaves read_error false.
BOOST_AUTO_TEST_CASE(findtx_on_a_closed_database_reports_a_read_error) {
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_force_marker_write_failure.store(false);
            tx_index_test_hooks::g_force_eraseblock_failure.store(false);
        }
    } hook_reset;
    auto T = MakeUniqueTx(0xA7, 0x07);
    auto U = MakeUniqueTx(0xA8, 0x08);
    CBlock b = MakeBlock({T});
    const uint256 h = MakeBlockHash(0x87);
    TempDbScope scope("findtx_closed_db");
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
    BOOST_REQUIRE(idx.WriteBlock(b, 0, h));
    uint256 fb;
    uint32_t fp = 0;
    bool read_error = true;
    BOOST_CHECK(!idx.FindTx(U->GetHash(), fb, fp, &read_error));
    BOOST_CHECK_MESSAGE(!read_error, "a genuine miss on an open index was reported as a read error");
    tx_index_test_hooks::g_force_marker_write_failure.store(true);
    tx_index_test_hooks::g_force_eraseblock_failure.store(true);
    BOOST_CHECK(!idx.EraseBlock(b, 0, h));
    tx_index_test_hooks::g_force_marker_write_failure.store(false);
    tx_index_test_hooks::g_force_eraseblock_failure.store(false);
    const uint64_t closed0 = tx_index_test_hooks::g_db_closed_reads.load();
    read_error = false;
    BOOST_CHECK(!idx.FindTx(T->GetHash(), fb, fp, &read_error));
    BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_db_closed_reads.load(), closed0 + 1);   // REACHED: the database is closed
    BOOST_CHECK_MESSAGE(read_error, "a closed index database was reported as a definitive miss");
}

// Panel 16b8b807 (R7): IsSynced() could read true beside IsCorrupted() --
// m_synced stays latched when MarkCorrupted fires without moving the best
// block (EraseBlock's wrong-block refusal is one such path), so getindexinfo
// said `synced:true, corrupted:true` until the next block moved the tip.
//   REACHED   corrupted with the best block still the tip.
//   mutant "syncedignorescorrupt" (IsSynced without the m_corrupted term)
//   -> IsSynced() stays true.
BOOST_AUTO_TEST_CASE(corrupted_index_never_reads_synced) {
    TempDbScope scope_idx("r7_idx");
    TempDbScope scope_chain("r7_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db);
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(5)));
    idx.Stop();
    BOOST_REQUIRE(idx.IsSynced());   // control: latched, best == tip
    CBlock other = MakeBlock({MakeUniqueTx(0xEE, 0xEE)});
    BOOST_CHECK(!idx.EraseBlock(other, kN - 1, MakeBlockHash(0xEE)));
    BOOST_REQUIRE(idx.IsCorrupted());
    BOOST_REQUIRE(idx.BestBlockHash() == fix.per_height_hash[kN - 1]);   // REACHED: best not moved
    BOOST_CHECK_MESSAGE(!idx.IsSynced(), "a corrupted index still reads synced");
    g_chainstate.Cleanup();
}


// ===========================================================================
// External panel, fold 4. One section per folded item.
// ===========================================================================

// Item 4. The sync thread is a RAW std::thread: an exception leaving SyncLoop
// is std::terminate for the whole node, and the body allocates everywhere
// (NextSyncStep's detail strings, the rewind vector, every log line's
// GetHex()/substr, MarkCorrupted's marker). The fault is injected UNDER
// cs_main and outside every reason builder, so the arm also proves the chain
// lock is released while unwinding and that the reason is still recorded.
//   mutant "nosyncboundary" (delete the function-try-block) -> std::terminate:
//   the test binary aborts instead of reporting.
BOOST_AUTO_TEST_CASE(an_exception_in_the_sync_thread_never_leaves_it) {
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_syncloop_throw.store(false); }
    } hook_reset;
    TempDbScope scope_idx("syncthrow_idx");
    TempDbScope scope_chain("syncthrow_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    const uint64_t caught0 = tx_index_test_hooks::g_sync_loop_throws_caught.load();
    tx_index_test_hooks::g_force_syncloop_throw.store(true);
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForCounterAbove(tx_index_test_hooks::g_sync_loop_throws_caught, caught0,
                                      std::chrono::seconds(10)));   // REACHED
    tx_index_test_hooks::g_force_syncloop_throw.store(false);
    idx.Stop();

    BOOST_CHECK(!idx.IsSynced());
    BOOST_CHECK_MESSAGE(!idx.IsCorrupted(), "an allocation failure is not a corrupt record");
    const std::string reason = idx.SyncStopReason();
    BOOST_CHECK_MESSAGE(reason.find("stopped on an exception") != std::string::npos,
                        "sync_stopped_reason does not name the exception: \"" << reason << "\"");
    BOOST_CHECK_GT(idx.SyncStopTime(), 0);

    // cs_main was released while unwinding: this would block forever if not.
    {
        CChainState::MainLockGuard cs(g_chainstate);
        BOOST_CHECK(g_chainstate.GetTip() != nullptr);
    }
    // And the index still works: the next sync reaches the tip and retires it.
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_CHECK_EQUAL(idx.SyncStopReason(), std::string());
    idx.Stop();
    g_chainstate.Cleanup();
}

// Item 4, the callback half. BlockConnected / BlockDisconnected run INSIDE
// ConnectTip / DisconnectTip with cs_main held; an exception leaving either
// one unwinds through the middle of chain activation. The boundary fails
// CLOSED -- after a throw the index cannot say whether its write landed.
//   mutant "nocallbackboundary" (delete either function-try-block) -> the
//   bad_alloc escapes into the caller: BOOST_CHECK_NO_THROW fails.
BOOST_AUTO_TEST_CASE(an_exception_in_a_callback_never_reaches_the_caller) {
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_callback_throw.store(0); }
    } hook_reset;
    TempDbScope scope_chain("cbthrow_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    // (1) BlockConnected.
    {
        TempDbScope scope_idx("cbthrow_connect_idx");
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
        const uint64_t caught0 = tx_index_test_hooks::g_callback_throws_caught.load();
        tx_index_test_hooks::g_force_callback_throw.store(1);
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[kN - 1], blk));
        BOOST_CHECK_NO_THROW({
            CChainState::MainLockGuard cs(g_chainstate);   // as ConnectTip fires it
            idx.BlockConnected(blk, kN - 1, fix.per_height_hash[kN - 1]);
        });
        tx_index_test_hooks::g_force_callback_throw.store(0);
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_callback_throws_caught.load(), caught0 + 1);
        BOOST_CHECK_MESSAGE(idx.IsCorrupted(),
                            "a callback that threw mid-write left the index claiming health");
        BOOST_CHECK(!idx.IsSynced());
    }
    // (2) BlockDisconnected, on a fresh instance (a corrupted one no-ops).
    {
        TempDbScope scope_idx("cbthrow_disconnect_idx");
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        idx.Stop();
        const uint64_t caught0 = tx_index_test_hooks::g_callback_throws_caught.load();
        tx_index_test_hooks::g_force_callback_throw.store(2);
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(fix.per_height_hash[kN - 1], blk));
        BOOST_CHECK_NO_THROW({
            CChainState::MainLockGuard cs(g_chainstate);   // as DisconnectTip fires it
            idx.BlockDisconnected(blk, kN - 1, fix.per_height_hash[kN - 1]);
        });
        tx_index_test_hooks::g_force_callback_throw.store(0);
        BOOST_CHECK_EQUAL(tx_index_test_hooks::g_callback_throws_caught.load(), caught0 + 1);
        BOOST_CHECK(idx.IsCorrupted());
    }
    g_chainstate.Cleanup();
}

// Item 5. BlockConnected's one-block in-place rewind marked the index CORRUPT
// whenever Rewind returned false -- including when it returned false because
// m_interrupt was set, which is every Rewind during a shutdown. A shutdown
// racing a one-block reorg therefore persisted a corruption marker (an fsync,
// and DestroyDB if that fsync failed) on a healthy index, costing a full
// rebuild on the next start. The siblings already discriminate.
//   mutant "interruptcorrupts" (drop the m_interrupt check) -> IsCorrupted()
//   is true and the restart wipes.
// REACHED: the connect really did take the one-block rewind path.
BOOST_AUTO_TEST_CASE(a_shutdown_racing_a_one_block_reorg_is_not_corruption) {
    TempDbScope scope_idx("interrupt_rewind_idx");
    TempDbScope scope_chain("interrupt_rewind_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 6;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();

        // A sibling of the tip: the connect must rewind ONE block in place.
        const std::vector<uint256> old_tip{fix.per_height_hash[kN - 1]};
        Branch sib = AppendBranch(chain_db, fix.per_height_hash[kN - 2], kN - 1, kN - 1,
                                  0xB5, &old_tip);
        // Stop() above already stored the interrupt; Rewind refuses on it.
        const uint64_t erases0 = tx_index_test_hooks::g_connect_rewind_erases.load();
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(sib.hash[kN - 1], blk));
        {
            CChainState::MainLockGuard cs(g_chainstate);
            idx.BlockConnected(blk, kN - 1, sib.hash[kN - 1]);
        }
        BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_connect_rewind_erases.load() - erases0, 1u);
        BOOST_CHECK_MESSAGE(!idx.IsCorrupted(),
                            "a shutdown racing a one-block reorg was called corruption");
        BOOST_CHECK(!idx.IsSynced());
        BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);   // Rewind refused before erasing
    }
    {
        CTxIndex idx2;   // the damage that matters: no marker, so no wipe
        BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db));
        BOOST_CHECK_MESSAGE(!idx2.WipedThisStart(),
                            "the next start rebuilt from genesis: " << idx2.StartupWipeReason());
        BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), kN - 1);
    }
    g_chainstate.Cleanup();
}

// Item 6. RegisterChainCallbacks claimed the once-per-process latch BEFORE
// both liveness tokens existed. If the second registration threw, the latch
// stayed claimed (so nobody registers again), s_callbacks_registered stayed
// false, and the wiring guard's "never registered is not a fault" exemption
// read the permanent half-wiring as no fault at all: an index answering
// normally while receiving only connects. The fault is now NAMED.
//   mutant "faultunnamed" (delete s_registration_failed.store(true) from the
//   catch) -> IsCorrupted() is false and IsSynced() can latch.
// This arm claims the process-wide latch, so it resets it on the way out.
BOOST_AUTO_TEST_CASE(a_half_made_callback_registration_is_a_named_fault) {
    struct LatchReset {
        ~LatchReset() {
            tx_index_test_hooks::g_force_second_registration_throw.store(false);
            g_chainstate.Cleanup();
            tx_index_test_hooks::ResetChainCallbackLatch();
        }
    } latch_reset;
    g_chainstate.Cleanup();
    tx_index_test_hooks::ResetChainCallbackLatch();

    TempDbScope scope_idx("halfwire_idx");
    TempDbScope scope_chain("halfwire_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 4;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    BOOST_REQUIRE(!idx.IsCorrupted());   // control: a never-wired index is fine

    const uint64_t faults0 = tx_index_test_hooks::g_registration_faults.load();
    tx_index_test_hooks::g_force_second_registration_throw.store(true);
    BOOST_CHECK_THROW(CTxIndex::RegisterChainCallbacks(g_chainstate), std::bad_alloc);
    tx_index_test_hooks::g_force_second_registration_throw.store(false);
    BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_registration_faults.load(), faults0 + 1);   // REACHED

    BOOST_CHECK_MESSAGE(idx.IsCorrupted(),
                        "a permanently half-wired index reported itself healthy");
    BOOST_CHECK(!idx.IsSynced());
    // The latch is claimed, so a retry changes nothing -- which is exactly why
    // the fault has to be named rather than unclaimed.
    CTxIndex::RegisterChainCallbacks(g_chainstate);
    BOOST_CHECK(idx.IsCorrupted());
}

// Item 7a. The DURABLE marker is written BEFORE the in-memory flag. The flag
// used to go first, so a crash in the window between them left a process that
// had disowned its records and a disk that had not -- and the next start
// resumed from exactly the records the marker exists to condemn. The
// instrument is the value of m_corrupted as the Put is issued.
//   mutant "flagfirst" (m_corrupted.store(true) back above the Put) ->
//   g_marker_flag_at_put reads 1.
BOOST_AUTO_TEST_CASE(the_corruption_marker_reaches_the_disk_before_the_flag) {
    TempDbScope scope("markerorder");
    auto T = MakeUniqueTx(0xA7, 0x01);
    CBlock b = MakeBlock({T});
    const uint256 h = MakeBlockHash(0x7A);
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
    BOOST_REQUIRE(idx.WriteBlock(b, 0, h));
    BOOST_REQUIRE(!idx.IsCorrupted());
    tx_index_test_hooks::g_marker_flag_at_put.store(-1, std::memory_order_relaxed);

    // Any first corruption: the block at the best height is not the best block.
    CBlock other = MakeBlock({MakeUniqueTx(0xA8, 0x02)});
    BOOST_CHECK(!idx.EraseBlock(other, 0, MakeBlockHash(0x7B)));
    BOOST_REQUIRE(idx.IsCorrupted());   // REACHED: the marker path really ran
    BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_marker_flag_at_put.load() == 0,
                        "the in-memory flag was set before the marker reached the disk "
                        "(flag at Put = " << tx_index_test_hooks::g_marker_flag_at_put.load()
                        << ")");
}

// Item 9. A record that IS on disk but cannot be DECODED -- wrong size, or a
// schema version this build does not know -- came back as a bare `false`,
// indistinguishable from "no such txid". gettxoutproof printed "First txid
// not found in any block" for a txid whose record exists.
// The record here is planted through raw leveldb, not through a hook, so the
// arm exercises the real decode branch.
//   CONTROL   a genuine miss leaves read_error false.
//   mutant "decodenotfound" (the two decode branches back to a bare `return
//   false`) -> the malformed record reads as a proven absence.
BOOST_AUTO_TEST_CASE(findtx_decode_failure_is_not_a_proven_absence) {
    TempDbScope scope("findtx_decode");
    auto T = MakeUniqueTx(0xD9, 0x01);
    auto U = MakeUniqueTx(0xDA, 0x02);
    CBlock b = MakeBlock({T});
    const uint256 h = MakeBlockHash(0x93);
    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
        BOOST_REQUIRE(idx.WriteBlock(b, 0, h));
    }
    // Plant a record of the RIGHT key and the WRONG shape.
    {
        leveldb::DB* raw = nullptr;
        leveldb::Options opts;
        BOOST_REQUIRE(leveldb::DB::Open(opts, scope.path(), &raw).ok());
        std::unique_ptr<leveldb::DB> owned(raw);
        std::string key;
        key.push_back('t');
        key.append(reinterpret_cast<const char*>(T->GetHash().data), 32);
        const std::string truncated(9, '\x01');   // right key, wrong size
        BOOST_REQUIRE(owned->Put(leveldb::WriteOptions(),
                                 leveldb::Slice(key.data(), key.size()),
                                 leveldb::Slice(truncated.data(), truncated.size())).ok());
    }
    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope.path(), nullptr));
    BOOST_REQUIRE(!idx.IsCorrupted());
    uint256 fb;
    uint32_t fp = 0;
    bool read_error = true;
    // CONTROL: a txid with no record at all is a proven absence.
    BOOST_CHECK(!idx.FindTx(U->GetHash(), fb, fp, &read_error));
    BOOST_CHECK_MESSAGE(!read_error, "a genuine miss was reported as unreadable");
    // The undecodable record is not.
    read_error = false;
    BOOST_CHECK(!idx.FindTx(T->GetHash(), fb, fp, &read_error));   // REACHED
    BOOST_CHECK_MESSAGE(read_error,
                        "an undecodable record read as \"no such txid\"");
}

// Item 11. A recovery unwind that stopped on a FAILED EraseBlock had already
// applied that erase's optimistic in-memory decrement, so m_last_height sat
// one BELOW the walk position Init recorded. Init's SEC-MD-3 re-check read
// the difference as "a concurrent writer advanced the state", skipped the
// wipe of an index that had just declared itself corrupt, and logged a cause
// that did not happen -- reporting a height that had gone DOWN as an advance.
//
// The shape: a persisted best block that is NOT in the block index (so Init
// tries the chain-DB unwind) whose only stored block CANNOT be erased.
//   mutant "walkposition" (expect_height = cur_h, the pre-fix line) -> the
//   wipe is skipped and the index keeps records it cannot vouch for.
BOOST_AUTO_TEST_CASE(a_failed_recovery_erase_does_not_look_like_a_second_writer) {
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_eraseblock_failure.store(false); }
    } hook_reset;
    TempDbScope scope_idx("initwipe_idx");
    TempDbScope scope_chain("initwipe_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));
    constexpr int kN = 5;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    {
        CTxIndex idx;
        BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
        idx.StartBackgroundSync();
        BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
        BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);
        idx.Stop();
    }
    // The persisted best block leaves the block index (#129, a leaf evicted):
    // rebuild the chainstate with one block fewer. The hashes are a pure
    // function of the height, so the index's persisted best still names a
    // block whose BODY is in the chain DB -- which is what sends Init down
    // the D-1 unwind path. Then make that unwind's first EraseBlock fail.
    ChainFixture shorter;
    shorter.Build(kN - 1, chain_db);
    {
        CChainState::MainLockGuard cs(g_chainstate);
        BOOST_REQUIRE(g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 1]) == nullptr);
        BOOST_REQUIRE(g_chainstate.GetBlockIndex(fix.per_height_hash[kN - 2]) != nullptr);
    }
    tx_index_test_hooks::g_force_eraseblock_failure.store(true);
    CTxIndex idx2;
    BOOST_REQUIRE(idx2.Init(scope_idx.path(), &chain_db));
    tx_index_test_hooks::g_force_eraseblock_failure.store(false);
    BOOST_CHECK_MESSAGE(idx2.WipedThisStart(),
                        "the wipe was skipped as though a second writer had moved the state; "
                        "the index kept records it cannot vouch for (height "
                        << idx2.LastIndexedHeight() << ")");
    BOOST_CHECK_EQUAL(idx2.LastIndexedHeight(), -1);
    g_chainstate.Cleanup();
}


// Panel fold 4, item 2 -- the DECLINE CHAIN (COORD ruling). With the declines
// above no longer clearing the latch-holder's state, a chain is reachable and
// leaves NOBODY spawning while m_synced is still true:
//
//   * Stop() moves the sync-thread handle out and stores the interrupt. It
//     does NOT clear m_synced, so the callbacks are still on the fast path.
//   * A StartBackgroundSync lands in that window: the handle is gone, so it
//     gets past the joinable() check, CLAIMS the spawn latch, and is on its
//     way to declining (`m_interrupt && !m_stop_returned` -- a Stop in
//     flight, spinning on the very latch this Start holds).
//   * A connect callback sees a deep reorg and calls ResumeSyncFromCallback,
//     which finds the latch BUSY and declines too.
//
// Nobody spawned. Pre-ruling, m_synced stayed true, so every later callback
// took the synced fast path on an index whose best block is on an abandoned
// branch -- and the FIRST such callback fails the ancestor check and marks
// the index corrupt, i.e. a spurious full rebuild. The invariant is "not
// synced until a walker says so".
//
// The window between the latch claim and the decline is instruction-wide and
// the existing pre-recheck seam cannot park in it (its escape is m_interrupt,
// which is already set in every state that declines), so the arm holds the
// latch with g_hold_start_latch -- the one seam added for this.
//
//   mutant "busylatchkeepssynced" (the m_starting decline leaves m_synced
//   alone and records nothing, as it did before the ruling) -> the next
//   callback takes the fast path and condemns the index, and
//   sync_stopped_reason is empty.
// REACHED: the busy-latch decline really ran (counter +1) and the Start
// really declined (g_starts_declined +1, g_starts +0).
BOOST_AUTO_TEST_CASE(a_decline_chain_leaves_the_index_unsynced_and_says_why) {
    struct HookReset {
        ~HookReset() {
            tx_index_test_hooks::g_hold_start_latch.store(false);
            tx_index_test_hooks::g_release_start_latch.store(true);
        }
    } hook_reset;
    TempDbScope scope_idx("declinechain_idx");
    TempDbScope scope_chain("declinechain_chain");
    CBlockchainDB chain_db;
    BOOST_REQUIRE(chain_db.Open(scope_chain.path(), true));

    constexpr int kH = 10;
    constexpr int kN = 20;
    constexpr int kTipNew = 25;
    ChainFixture fix;
    fix.Build(kN, chain_db);

    CTxIndex idx;
    BOOST_REQUIRE(idx.Init(scope_idx.path(), &chain_db));
    idx.StartBackgroundSync();
    BOOST_REQUIRE(WaitForSync(idx, std::chrono::seconds(10)));
    BOOST_REQUIRE_EQUAL(idx.LastIndexedHeight(), kN - 1);

    // Stop() joins the walker and moves the handle out -- and leaves m_synced
    // TRUE, which is the premise of the whole chain. Assert the observable
    // part rather than assume it.
    idx.Stop();
    BOOST_REQUIRE_MESSAGE(idx.BestBlockHash() == fix.per_height_hash[kN - 1],
                          "Stop moved the best block");

    // The reorg the callback will report.
    const std::vector<uint256> old_branch(fix.per_height_hash.begin() + kH,
                                          fix.per_height_hash.end());
    Branch nb = AppendBranch(chain_db, fix.per_height_hash[kH - 1], kH, kTipNew, 0xDC,
                             &old_branch);

    // A Start claims the spawn latch and is held there.
    tx_index_test_hooks::g_release_start_latch.store(false);
    tx_index_test_hooks::g_hold_start_latch.store(true);
    const uint64_t held0 = tx_index_test_hooks::g_start_latch_held.load();
    const uint64_t starts0 = tx_index_test_hooks::g_starts.load();
    const uint64_t sdecl0 = tx_index_test_hooks::g_starts_declined.load();
    // Panel R1 (timeout cleanup): a BOOST_REQUIRE below can fire while either
    // thread is live. Unwinding would destroy a joinable std::thread
    // (std::terminate) or leave the Start parked on the latch. The guard is
    // declared AFTER the threads so it runs FIRST: it releases the latch (the
    // Start declines or spawns, the Stop's spin ends) and joins whatever is
    // still joinable. The normal path joins explicitly below, so this is a
    // no-op there.
    std::thread starter, stopper;
    struct ThreadGuard {
        std::thread& a;
        std::thread& b;
        ~ThreadGuard() {
            tx_index_test_hooks::g_hold_start_latch.store(false);
            tx_index_test_hooks::g_release_start_latch.store(true);
            if (a.joinable()) a.join();
            if (b.joinable()) b.join();
        }
    } thread_guard{starter, stopper};
    starter = std::thread([&] { idx.StartBackgroundSync(); });
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (tx_index_test_hooks::g_start_latch_held.load() == held0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_start_latch_held.load() == held0 + 1,
                          "UNMEASURED: the Start never reached the latch-hold seam");

    // A Stop begins while the Start holds the latch: it stores the interrupt
    // and spins on that latch, which is what makes the Start decline.
    const uint64_t stop0 = tx_index_test_hooks::g_stop_entered.load();
    // g_stop_entered is process-global. The exact `== stop0 + 1` below is
    // intentional: in this window only the stopper calls Stop() on any index,
    // so a stray Stop would make the count 2 and fail loudly rather than be
    // absorbed by a `>=`.
    stopper = std::thread([&] { idx.Stop(); });
    // HANDSHAKE, not a scheduling bet: the Start declines only when it reads
    // `m_interrupt && !m_stop_returned`, and after the earlier Stop() returned
    // that pair is (true, true) until THIS Stop clears m_stop_returned. If the
    // release below ran before the stopper thread got that far, the Start would
    // see "Stop returned" and legitimately spawn a walker (CI 37812432942).
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (tx_index_test_hooks::g_stop_entered.load() == stop0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    BOOST_REQUIRE_MESSAGE(tx_index_test_hooks::g_stop_entered.load() == stop0 + 1,
                          "UNMEASURED: the Stop never reached its in-flight state");

    // The deep reorg arrives and finds the latch busy.
    const uint64_t busy0 = tx_index_test_hooks::g_respawns_declined_busy_latch.load();
    const uint64_t handoffs0 = tx_index_test_hooks::g_connect_handoffs.load();
    {
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kH], blk));
        CChainState::MainLockGuard cs(g_chainstate);   // as ConnectTip fires it
        idx.BlockConnected(blk, kH, nb.hash[kH]);
    }
    BOOST_REQUIRE_EQUAL(tx_index_test_hooks::g_connect_handoffs.load() - handoffs0, 1u);
    BOOST_REQUIRE_MESSAGE(
        tx_index_test_hooks::g_respawns_declined_busy_latch.load() == busy0 + 1,
        "UNMEASURED: the Resume did not take the busy-latch decline");

    const std::string reason = idx.SyncStopReason();
    BOOST_CHECK_MESSAGE(!reason.empty(),
                        "the chain left the index with no spawner and no reason");
    BOOST_CHECK_MESSAGE(reason.find("held the spawn latch") != std::string::npos,
                        "sync_stopped_reason does not name the busy latch: " << reason);

    // THE DAMAGE, and the assertion the mutant fails: with the latch down,
    // the next callback on the new branch is gated out. With it still up it
    // takes the fast path, fails the ancestor check against a best block on
    // the abandoned branch, and condemns the index.
    {
        CBlock blk;
        BOOST_REQUIRE(chain_db.ReadBlock(nb.hash[kH + 1], blk));
        CChainState::MainLockGuard cs(g_chainstate);
        idx.BlockConnected(blk, kH + 1, nb.hash[kH + 1]);
    }
    BOOST_CHECK_MESSAGE(!idx.IsCorrupted(),
                        "a later callback took the synced fast path on an index whose best "
                        "block is on an abandoned branch, and condemned it");
    BOOST_CHECK_EQUAL(idx.LastIndexedHeight(), kN - 1);   // nothing was written

    // Release the chain: the Start declines, the Stop's spin ends.
    tx_index_test_hooks::g_hold_start_latch.store(false);
    tx_index_test_hooks::g_release_start_latch.store(true);
    starter.join();
    stopper.join();
    BOOST_CHECK_MESSAGE(tx_index_test_hooks::g_starts.load() == starts0,
                        "a walker was spawned after all -- the chain did not happen");
    BOOST_CHECK_EQUAL(tx_index_test_hooks::g_starts_declined.load() - sdecl0, 1u);
    g_chainstate.Cleanup();
}

BOOST_AUTO_TEST_SUITE_END()
