// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <index/coinstatsindex.h>

#include <consensus/chain.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/undo_data.h>
#include <node/utxo_set.h>
#include <primitives/transaction.h>

#include <leveldb/db.h>
#include <leveldb/iterator.h>
#include <leveldb/options.h>
#include <leveldb/slice.h>
#include <leveldb/status.h>
#include <leveldb/write_batch.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <new>
#include <stdexcept>
#include <system_error>
#include <thread>

extern CChainState g_chainstate;

std::unique_ptr<CCoinStatsIndex> g_coin_stats_index;

const std::string CCoinStatsIndex::META_KEY = std::string("\x00meta", 5);
const std::string CCoinStatsIndex::LAST_WIPE_KEY = std::string("\0lastwipe", 9);   // panel pack 2 finding 4
const std::string CCoinStatsIndex::CORRUPT_KEY = std::string("\0corrupt", 8);   // fold r4: see CTxIndex::CORRUPT_KEY
const std::string CCoinStatsIndex::SYNC_STOP_KEY = std::string("\0syncstop", 9);   // panel pack 1

// Test-observability hooks. Mirrors `tx_index_test_hooks` exactly (same
// names, same semantics — see tx_index.cpp for the per-hook description and
// for why they are runtime-armed atomics rather than DILITHION_TEST_HOOKS
// (port review D-6): coinstatsindex.o is a CORE object shared with the node
// binaries; the macro exists for one recompile of chain.cpp only).
// Off by default; production code never writes them.
namespace coin_stats_index_test_hooks {
std::atomic<uint64_t> g_wipe_write_count{0};
std::atomic<uint64_t> g_walk_iteration_count{0};
std::atomic<bool>     g_force_eraseblock_failure{false};
std::atomic<bool>     g_force_writeblock_failure{false};
std::atomic<bool>     g_pause_before_locked_recheck{false};
std::atomic<int>      g_pause_before_write_at_height{-1};
std::atomic<int>      g_pause_in_rewind_after_erases{-1};
std::atomic<uint64_t> g_pause_reached_recheck{0};
std::atomic<uint64_t> g_pause_reached_write{0};
std::atomic<uint64_t> g_pause_reached_rewind{0};
std::atomic<uint64_t> g_connect_rewind_erases{0};
std::atomic<uint64_t> g_connect_handoffs{0};
std::atomic<bool>     g_pause_in_resume_before_join{false};
std::atomic<uint64_t> g_pause_reached_resume{0};
std::atomic<bool>     g_force_respawn_failure{false};
std::atomic<uint64_t> g_respawns{0};
std::atomic<uint64_t> g_respawns_declined{0};
// Panel fold 4 (item 2, COORD ruling); see tx_index_test_hooks.
std::atomic<uint64_t> g_respawns_declined_busy_latch{0};
std::atomic<uint64_t> g_spawn_after_stop{0};
// Fold r3: throw seams and the Start-side handshake seams.
//   g_force_resume_throw_site   1 = before the join, 2 = after the join
//                               (before the spawn), 3 = after the spawn
//                               (at the epoch declaration); 0 = off
//   g_force_start_throw         the std::thread ctor in StartBackgroundSync throws
//   g_force_start_throw_after_spawn  StartBackgroundSync throws AFTER its spawn
//                               (at the epoch declaration; v4.6.0 lane A)
//   g_pause_in_start_before_recheck / g_pause_reached_start
//                               park StartBackgroundSync after it published
//                               m_starting and BEFORE its interrupt re-read
//   g_starts / g_starts_declined  StartBackgroundSync spawns / declines (Stop in flight)
std::atomic<int>      g_force_resume_throw_site{0};
std::atomic<bool>     g_force_start_throw{false};
std::atomic<bool>     g_force_start_throw_after_spawn{false};
std::atomic<bool>     g_pause_in_start_before_recheck{false};
std::atomic<uint64_t> g_pause_reached_start{0};
std::atomic<uint64_t> g_starts{0};
std::atomic<uint64_t> g_starts_declined{0};
// Fold r4 (MEDIUM-1 r4 / R4-1): park StartBackgroundSync AFTER its decision
// read (`m_interrupt && !m_stop_returned`) and BEFORE it clears the latches:
// the window in which a Stop() that begins now stores an interrupt that
// Start is about to clear.
std::atomic<bool>     g_pause_in_start_after_recheck{false};
std::atomic<uint64_t> g_pause_reached_start_after{0};
// Panel pack 2 finding 3: times the sync thread refused to latch m_synced
// because the chain-callback wiring had been dropped (ChainCallbackWiringFault).
std::atomic<uint64_t> g_wiring_guard_trips{0};
// Panel pack 1 (frozen-unsynced exit): sync stops recorded by RecordSyncStop.
std::atomic<uint64_t> g_sync_stops_recorded{0};
// Panel pack 1 (MarkCorrupted marker Put can fail silently):
//   g_force_marker_write_failure  the marker Put returns an IO error
//   g_marker_write_failures       marker Puts that failed (fail-closed path taken)
std::atomic<bool>     g_force_marker_write_failure{false};
std::atomic<uint64_t> g_marker_write_failures{0};
// Panel pack 1 (JoinOrCondemn double-throw):
//   g_force_join_throw             JoinOrCondemn's join throws (the thread is not joined)
//   g_force_condemn_alloc_failure  any heap allocation for parking a handle fails
//   g_condemned_handles            handles parked (never joined, never destroyed)
std::atomic<bool>     g_force_join_throw{false};
std::atomic<bool>     g_force_condemn_alloc_failure{false};
std::atomic<uint64_t> g_condemned_handles{0};
// Panel 16b8b807 (L2 / R6), MarkCorruptedLocked:
//   g_marker_write_synced          the `sync` option of the LAST marker Put
//                                  (-1 = no marker Put yet, 0 = unsynced, 1 = synced)
//   g_force_empty_destroy_path     treat the DestroyDB target as empty
//   g_destroydb_calls              DestroyDB invocations (fail-closed path reached it)
std::atomic<int>      g_marker_write_synced{-1};
std::atomic<bool>     g_force_empty_destroy_path{false};
std::atomic<uint64_t> g_destroydb_calls{0};
// Panel 16b8b807 (R2 / R9), the sync-stop record:
//   g_force_sync_stop_record_throw  RecordSyncStop throws std::bad_alloc inside
//   g_force_sync_stop_clear_throw   ClearSyncStop throws std::bad_alloc inside
//   g_sync_stop_throws_caught       exceptions the two caught (never escaped)
//   g_force_sync_stop_delete_failure  ClearSyncStop's Delete returns an IO error
std::atomic<bool>     g_force_sync_stop_record_throw{false};
std::atomic<bool>     g_force_sync_stop_clear_throw{false};
std::atomic<uint64_t> g_sync_stop_throws_caught{0};
std::atomic<bool>     g_force_sync_stop_delete_failure{false};
//   g_force_sync_stop_reason_throw  RecordSyncStopWith throws while building the reason
std::atomic<bool>     g_force_sync_stop_reason_throw{false};
// Panel 16b8b807 (R5 / R10):
//   g_force_wipe_iter_failure   WipeIndex's record scan ends with an IO error
//   g_simulate_init_wipe_race   Init's C7 wipe sees a concurrent writer move the
//                               height during the wipe (the "race lost" branch)
std::atomic<bool>     g_force_wipe_iter_failure{false};
std::atomic<bool>     g_simulate_init_wipe_race{false};
// Panel fold 4 (item 4): see tx_index_test_hooks for the reasoning.
//   g_force_syncloop_throw     SyncLoop throws mid-step, under cs_main
//   g_sync_loop_throws_caught  exceptions the sync thread's boundary caught
//   g_force_callback_throw     1 = BlockConnected throws, 2 = BlockDisconnected
//   g_callback_throws_caught   exceptions the callbacks' boundary caught
// Panel fold 4 (item 8 follow-on): LookupStats refuses on a corrupted index
// too, so "it returned false" does not prove the DB was closed. See
// tx_index_test_hooks::g_db_closed_reads.
// Panel fold 4 (item 7a): the value of m_corrupted AS THE MARKER PUT IS
// ISSUED (-1 = no Put yet). 0 proves the DURABLE marker is written before
// the in-memory flag, which is the whole ordering: a crash in the other
// window left a process that had disowned its records and a disk that had
// not.
std::atomic<int>      g_marker_flag_at_put{-1};
std::atomic<uint64_t> g_db_closed_reads{0};
std::atomic<bool>     g_force_syncloop_throw{false};
std::atomic<uint64_t> g_sync_loop_throws_caught{0};
std::atomic<int>      g_force_callback_throw{0};
std::atomic<uint64_t> g_callback_throws_caught{0};
}

// Spin at a gated pause while `armed` holds and no interrupt is pending.
// `reached` is the seam's own arrival counter.
//
// ⚠️ FILE SCOPE, NOT THE ANONYMOUS NAMESPACE, AND THAT IS LOAD-BEARING (2026-09-18).
// check-participant-waits records the blocks that open at depth 0 and names each
// one from the `identifier(` above its brace. An anonymous namespace opens such a
// block and can never be named, so everything nested in it -- including this
// wait -- is invisible to the guard as a callee, which it reports as an
// unparsable coverage hole and FAILS closed on
// (scripts/check_participant_waits.awk:237). Putting the function at file scope
// makes the recorded block this function, so the guard can match it as a one-hop
// callee of SyncLoop (which checkpoints) and actually judge the wait below.
// Moving it back inside the anonymous namespace turns `make tests-fast` red.
template <typename Armed>
static void PauseWhile(std::atomic<uint64_t>& reached, const std::atomic<bool>& interrupt, Armed armed) {
    reached.fetch_add(1, std::memory_order_relaxed);
    while (armed() && !interrupt.load()) {
        // EPOCH-WAIT-EXEMPT: BOUNDED AT ZERO ITERATIONS IN PRODUCTION -- the loop is entered only while armed() holds, and every armed() predicate reads a coin_stats_index_test_hooks::g_pause_* atomic that NO non-test translation unit writes (the hooks are set by src/test/ only; see the seam census in the header). It is NOT wrapped in an EpochOfflineScope, deliberately: two of the six call sites run on the CALLER's thread -- ResumeSyncFromCallback is reached from ConnectTip with cs_main held and a live CBlockIndex* in the caller's frame -- so publishing "I hold nothing" here would UNPIN A HOLDER, the use-after-free direction, which is worse than a pin. On the sync thread the wait is between steps and pins only that thread's own epoch, for as long as a TEST holds it.
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

namespace {

// Fold r3 (MEDIUM-1/MEDIUM-2 r3): ONE gate object for the four spawn paths.
// Publishing m_starting is the `exchange(true)` the caller does first; this
// object clears it on EVERY exit -- return, throw, or fall-through -- so
// Stop()'s spin on m_starting can never be left waiting on a path nobody
// wrote a clear for. Five hand-maintained clears were the standing
// invitation for the next round to forget one; there are now none.
struct StartingGate {
    std::atomic<bool>& flag;
    explicit StartingGate(std::atomic<bool>& f) : flag(f) {}
    ~StartingGate() { flag.store(false); }
    StartingGate(const StartingGate&) = delete;
    StartingGate& operator=(const StartingGate&) = delete;
};

// Fold r5 (LOW-2 r5): the startup-wipe reason can carry the persisted
// marker's stored VALUE (arbitrary bytes, uncapped in the DB). Cap and
// sanitise at the accessor, so every consumer -- getindexinfo's JSON (whose
// EscapeJSON passes bytes >= 0x80 raw) and the mains' stderr line -- sees
// printable ASCII of bounded length.
std::string SanitizeOperatorText(const std::string& in) {
    constexpr size_t kCap = 256;
    std::string out;
    out.reserve(kCap + 16);
    for (size_t i = 0; i < in.size() && i < kCap; ++i) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        out.push_back((c < 0x20 || c >= 0x7F) ? '?' : static_cast<char>(c));
    }
    if (in.size() > kCap) out += "...[truncated]";
    return out;
}


// Durable last-wipe record (panel pack 2 finding 4); same layout as
// CTxIndex's: ver(1)=0x01 | unix seconds (int64 LE, 8) | sanitised reason.
constexpr uint8_t kLastWipeRecordVersion = 0x01;
constexpr size_t  kLastWipeHeaderSize = 9;

std::string EncodeLastWipeRecord(int64_t unix_seconds, const std::string& reason) {
    std::string v;
    v.push_back(static_cast<char>(kLastWipeRecordVersion));
    char t[8];
    std::memcpy(t, &unix_seconds, 8);
    v.append(t, 8);
    v += SanitizeOperatorText(reason);
    return v;
}

bool DecodeLastWipeRecord(const std::string& v, int64_t& unix_seconds, std::string& reason) {
    if (v.size() < kLastWipeHeaderSize ||
        static_cast<uint8_t>(v[0]) != kLastWipeRecordVersion) {
        return false;
    }
    std::memcpy(&unix_seconds, v.data() + 1, 8);
    reason = SanitizeOperatorText(v.substr(kLastWipeHeaderSize));
    return true;
}

int64_t NowUnixSeconds() {
    return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

}  // namespace

// ---- Chain-callback wiring guard
// Same mechanism and reasoning as CTxIndex (tx_index.cpp, "Chain-callback
// wiring guard"): each registered lambda owns a liveness token, Cleanup()'s
// clear() destroys them, and the index then refuses to latch m_synced (fails
// closed with a named, persisted MarkCorrupted) and reads IsSynced() false /
// IsCorrupted() true. Separate state per index: each registers its own pair.
namespace {
std::atomic<bool> s_registration_claimed{false};   // the once-per-process latch
std::atomic<bool> s_callbacks_registered{false};   // set once BOTH lambdas are registered
std::atomic<bool> s_registration_failed{false};    // a registration threw part-way
std::atomic<int>  s_live_callbacks{0};             // tokens still owned by the chainstate
constexpr int     kCallbacksPerRegistration = 2;   // connect + disconnect

struct CallbackLivenessToken {
    CallbackLivenessToken() { s_live_callbacks.fetch_add(1); }
    ~CallbackLivenessToken() { s_live_callbacks.fetch_sub(1); }
    CallbackLivenessToken(const CallbackLivenessToken&) = delete;
    CallbackLivenessToken& operator=(const CallbackLivenessToken&) = delete;
};

const char* ChainCallbackWiringFault() {
    // Panel fold 4 (item 6): a half-made registration is a PERMANENT fault,
    // not "never registered"; see CTxIndex's twin.
    if (s_registration_failed.load()) {
        return "the chain-callback registration threw part-way and the once-per-process "
               "latch is claimed, so the index is permanently half-wired";
    }
    if (!s_callbacks_registered.load()) return nullptr;
    if (s_live_callbacks.load() == kCallbacksPerRegistration) return nullptr;
    return "chain callbacks registered and then dropped (CChainState::Cleanup after "
           "RegisterChainCallbacks?) -- the index would receive no blocks";
}
}  // namespace

namespace coin_stats_index_test_hooks {
// See tx_index_test_hooks::ResetChainCallbackLatch.
void ResetChainCallbackLatch() {
    s_callbacks_registered.store(false);
    s_registration_claimed.store(false);
    s_registration_failed.store(false);
}
// Panel fold 4 (item 6): see tx_index_test_hooks.
std::atomic<bool>     g_force_second_registration_throw{false};
std::atomic<uint64_t> g_registration_faults{0};
}

CCoinStatsIndex::CCoinStatsIndex() = default;

CCoinStatsIndex::~CCoinStatsIndex() {
    Stop();
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_db) {
        std::cout << "[coinstatsindex] shutting down" << std::endl;
    }
    m_db.reset();
}

std::string CCoinStatsIndex::MakeHeightKey(int height) {
    // Big-endian height so leveldb's lex order matches numeric order.
    std::string key;
    key.reserve(H_KEY_SIZE);
    key.push_back('h');
    const uint32_t h_be = static_cast<uint32_t>(height);
    key.push_back(static_cast<char>((h_be >> 24) & 0xFF));
    key.push_back(static_cast<char>((h_be >> 16) & 0xFF));
    key.push_back(static_cast<char>((h_be >>  8) & 0xFF));
    key.push_back(static_cast<char>( h_be        & 0xFF));
    return key;
}

void CCoinStatsIndex::EncodeHeightValue(const CoinStats& s, char out[H_VALUE_SIZE]) {
    std::memset(out, 0, H_VALUE_SIZE);
    out[0] = static_cast<char>(SCHEMA_VERSION);
    std::memcpy(&out[1], s.hashChainCommitment.data, 32);

    auto put_u64 = [out](size_t offset, uint64_t v) {
        for (int i = 0; i < 8; ++i) {
            out[offset + i] = static_cast<char>((v >> (i * 8)) & 0xFF);
        }
    };

    put_u64(33, s.coinsCount);
    put_u64(41, s.totalAmount);
    put_u64(49, s.blockAdditions);
    put_u64(57, s.blockRemovals);
    put_u64(65, s.blockTotalOut);
    put_u64(73, s.blockTotalIn);
    put_u64(81, s.blockSubsidyFees);
}

bool CCoinStatsIndex::DecodeHeightValue(const std::string& v, CoinStats& s) {
    if (v.size() != H_VALUE_SIZE) return false;
    if (static_cast<uint8_t>(v[0]) != SCHEMA_VERSION) return false;

    std::memcpy(s.hashChainCommitment.data, v.data() + 1, 32);

    auto get_u64 = [&v](size_t offset) -> uint64_t {
        uint64_t r = 0;
        for (int i = 0; i < 8; ++i) {
            r |= (static_cast<uint64_t>(static_cast<uint8_t>(v[offset + i])) << (i * 8));
        }
        return r;
    };

    s.coinsCount       = get_u64(33);
    s.totalAmount      = get_u64(41);
    s.blockAdditions   = get_u64(49);
    s.blockRemovals    = get_u64(57);
    s.blockTotalOut    = get_u64(65);
    s.blockTotalIn     = get_u64(73);
    s.blockSubsidyFees = get_u64(81);
    return true;
}

// Meta record, v2: ver(1) | height(4, int32 LE) | best block hash(32).
bool CCoinStatsIndex::WriteMeta(leveldb::WriteBatch& batch, int height, const uint256& hash) {
    char value[META_VALUE_SIZE];
    std::memset(value, 0, META_VALUE_SIZE);
    value[0] = static_cast<char>(META_SCHEMA_VERSION);
    int32_t h_le = static_cast<int32_t>(height);
    std::memcpy(&value[1], &h_le, 4);
    std::memcpy(&value[5], hash.data, 32);
    batch.Put(leveldb::Slice(META_KEY.data(), META_KEY.size()),
              leveldb::Slice(value, META_VALUE_SIZE));
    return true;
}

bool CCoinStatsIndex::WriteHeightRecord(leveldb::WriteBatch& batch,
                                        int height,
                                        const CoinStats& s) {
    std::string key = MakeHeightKey(height);
    char value[H_VALUE_SIZE];
    EncodeHeightValue(s, value);
    batch.Put(leveldb::Slice(key.data(), key.size()),
              leveldb::Slice(value, H_VALUE_SIZE));
    return true;
}

bool CCoinStatsIndex::Init(const std::string& datadir,
                           CBlockchainDB* chain_db,
                           const CUTXOSet* utxo_set) {
    std::unique_lock<std::mutex> lock(m_mutex);

    if (m_db) {
        // Idempotent: already initialised. Mirrors txindex U2 contract.
        return true;
    }

    m_chain_db = chain_db;
    m_datadir = datadir;   // panel pack 1: MarkCorruptedLocked's last resort needs it
    m_utxo_set = utxo_set;

    leveldb::Options options;
    options.create_if_missing = true;
    options.write_buffer_size = 4 * 1024 * 1024;
    options.max_open_files    = 100;

    leveldb::DB* db = nullptr;
    leveldb::Status status = leveldb::DB::Open(options, datadir, &db);
    if (!status.ok()) {
        const std::string status_str = status.ToString();
        const bool likely_lock =
            status.IsIOError() ||
            status_str.find("lock") != std::string::npos ||
            status_str.find("LOCK") != std::string::npos ||
            status_str.find("Resource temporarily unavailable") != std::string::npos;
        if (likely_lock) {
            std::cerr << "[coinstatsindex] failed to open index database "
                      << "(likely stale LOCK file from previous unclean shutdown -- "
                      << "remove " << datadir << "/LOCK and retry): "
                      << status_str << std::endl;
        } else {
            std::cerr << "[coinstatsindex] Failed to open index database at "
                      << datadir << ": " << status_str << std::endl;
        }
        return false;
    }
    m_db.reset(db);

    // Panel pack 2 finding 4: load the durable last-wipe record BEFORE any
    // wipe path below can supersede it; see CTxIndex::Init.
    {
        std::string rec;
        leveldb::Status ws = m_db->Get(leveldb::ReadOptions(),
                                       leveldb::Slice(LAST_WIPE_KEY.data(), LAST_WIPE_KEY.size()),
                                       &rec);
        if (ws.ok()) {
            int64_t t = 0;
            std::string why;
            if (DecodeLastWipeRecord(rec, t, why)) {
                m_last_wipe_time = t;
                m_last_wipe_reason = why;
            } else {
                std::cerr << "[coinstatsindex] ignoring a malformed last-wipe record ("
                          << rec.size() << " bytes)" << std::endl;
            }
        } else if (!ws.IsNotFound()) {
            std::cerr << "[coinstatsindex] could not read the last-wipe record: " << ws.ToString()
                      << " (continuing; it is operator information only)" << std::endl;
        }
    }
    // Panel pack 1: the durable sync-stopped record, same layout as the
    // last-wipe record (operator information, never index state).
    {
        std::string rec;
        leveldb::Status ss = m_db->Get(leveldb::ReadOptions(),
                                       leveldb::Slice(SYNC_STOP_KEY.data(), SYNC_STOP_KEY.size()),
                                       &rec);
        if (ss.ok()) {
            m_sync_stop_on_disk = true;   // panel 16b8b807 (R9): decodable or not
            int64_t t = 0;
            std::string why;
            if (DecodeLastWipeRecord(rec, t, why)) {
                m_sync_stop_time = t;
                m_sync_stop_reason = why;
                std::cerr << "[coinstatsindex] the previous sync stopped short of the tip: " << why
                          << " (the sync resumes from the best block; this clears once it "
                          << "reaches the tip)" << std::endl;
            } else {
                std::cerr << "[coinstatsindex] ignoring a malformed sync-stopped record ("
                          << rec.size() << " bytes); it is deleted when the sync reaches "
                          << "the tip" << std::endl;
            }
        } else if (!ss.IsNotFound()) {
            std::cerr << "[coinstatsindex] could not read the sync-stopped record: " << ss.ToString()
                      << " (continuing; it is operator information only)" << std::endl;
        }
    }

    // Local helper: wipe (with m_mutex RELEASED) and reset to cold. Returns
    // false when the wipe itself failed and the index has been closed.
    auto wipe_to_cold = [&](const char* why) -> bool {
        std::cerr << "[coinstatsindex] " << why << std::endl;
        lock.unlock();
        const bool wiped = WipeIndex(why);
        lock.lock();
        if (!wiped) {
            std::cerr << "[coinstatsindex] integrity wipe failed; closing index"
                      << std::endl;
            m_db.reset();
            return false;
        }
        m_last_height.store(-1);
        m_best_hash = uint256();
        m_synced.store(false);
        m_running = CoinStats{};
        m_wiped_this_start.store(true);        // fold r2 MEDIUM-3
        m_startup_wipe_reason = why;
        return true;
    };

    // Fold r1 (MEDIUM-3): a corruption marker persisted by MarkCorrupted in a
    // previous run; never resume from it. See CTxIndex::Init.
    {
        std::string why;
        leveldb::Status cs = m_db->Get(leveldb::ReadOptions(),
                                       leveldb::Slice(CORRUPT_KEY.data(), CORRUPT_KEY.size()),
                                       &why);
        if (cs.ok()) {
            return wipe_to_cold(("index was marked corrupt in a previous run (" + SanitizeOperatorText(why) +
                                 ") -- wiping the index; it will be rebuilt from genesis").c_str());
        }
        if (!cs.IsNotFound()) {
            std::cerr << "[coinstatsindex] Failed to read corruption marker: "
                      << cs.ToString() << std::endl;
            m_db.reset();
            return false;
        }
    }

    std::string meta_value;
    leveldb::Status meta_status = m_db->Get(
        leveldb::ReadOptions(),
        leveldb::Slice(META_KEY.data(), META_KEY.size()),
        &meta_value);

    if (meta_status.IsNotFound()) {
        m_last_height.store(-1);
        m_best_hash = uint256();
        m_synced.store(false);
        m_running = CoinStats{};
        return true;
    }

    if (!meta_status.ok()) {
        std::cerr << "[coinstatsindex] Failed to read meta record: "
                  << meta_status.ToString() << std::endl;
        m_db.reset();
        return false;
    }

    // Schema migration: a v1 meta was written by a
    // binary without best-block tracking. Wipe and rebuild AUTOMATICALLY (no
    // --reindex gate for a rebuild the operator never asked for); see
    // CTxIndex::Init.
    if (meta_value.size() == META_V1_VALUE_SIZE &&
        static_cast<uint8_t>(meta_value[0]) == META_SCHEMA_V1) {
        const bool ok = wipe_to_cold(
            "index was built by a previous version (meta schema v1: no best-block "
            "tracking, records from a reorged branch cannot be ruled out) -- wiping "
            "the index; it is being rebuilt from genesis automatically (no --reindex "
            "needed; expect a full resync of the index in the background)");
        if (ok) m_migrated_from_v1.store(true);
        return ok;
    }

    if (meta_value.size() != META_VALUE_SIZE) {
        std::cerr << "[coinstatsindex] Meta record has wrong size: "
                  << meta_value.size() << " (expected " << META_VALUE_SIZE
                  << ")" << std::endl;
        m_db.reset();
        return false;
    }

    if (static_cast<uint8_t>(meta_value[0]) != META_SCHEMA_VERSION) {
        std::cerr << "[coinstatsindex] Meta record has unknown schema version: "
                  << static_cast<int>(static_cast<uint8_t>(meta_value[0]))
                  << std::endl;
        m_db.reset();
        return false;
    }

    int32_t height = 0;
    std::memcpy(&height, &meta_value[1], 4);
    uint256 best_hash;
    std::memcpy(best_hash.data, &meta_value[5], 32);

    // R5 bound check. Mirrors txindex.
    constexpr int32_t kMaxReasonableHeight = 100'000'000;
    if (height < -1 || height > kMaxReasonableHeight) {
        return wipe_to_cold(("meta height " + std::to_string(height) +
                             " is out of bounds [-1, " +
                             std::to_string(kMaxReasonableHeight) +
                             "] -- treating as corrupt and wiping").c_str());
    }
    if (height >= 0 && best_hash.IsNull()) {
        return wipe_to_cold(("meta height " + std::to_string(height) +
                             " carries a null best-block hash -- treating as "
                             "corrupt and wiping").c_str());
    }

    m_last_height.store(height);
    m_best_hash = (height >= 0) ? best_hash : uint256();
    m_synced.store(false);

    // Repopulate m_running from the on-disk last-indexed record so live
    // WriteBlock can fold incrementally without re-reading every time.
    //
    // M3 FIX: when the meta claims height=N but the record at N is missing
    // or undecodable, do a full WipeIndex (mirroring the C7 / R5 path)
    // rather than a soft in-memory reset. The soft reset left every record
    // at heights 0..N-1 on disk; a subsequent reindex would write 0..N-1
    // afresh but ANY records past the new tip would survive forever
    // (since WriteBlock's monotonicity guard short-circuits at last+1).
    // A full wipe guarantees no stale records past the new tip.
    if (height >= 0) {
        std::string key = MakeHeightKey(height);
        std::string value;
        leveldb::Status s2 = m_db->Get(leveldb::ReadOptions(),
                                       leveldb::Slice(key.data(), key.size()),
                                       &value);
        if (s2.ok()) {
            CoinStats restored;
            if (DecodeHeightValue(value, restored)) {
                m_running = restored;
            } else {
                return wipe_to_cold(("last-indexed record at height " +
                                     std::to_string(height) +
                                     " did not decode; wiping index to guarantee "
                                     "no stale records past the new tip.").c_str());
            }
        } else if (s2.IsNotFound()) {
            return wipe_to_cold(("meta says height " + std::to_string(height) +
                                 " but no record present; wiping index to "
                                 "guarantee no stale records past the new tip.").c_str());
        } else {
            std::cerr << "[coinstatsindex] error reading last-indexed record: "
                      << s2.ToString() << std::endl;
            m_db.reset();
            return false;
        }
    } else {
        m_running = CoinStats{};
    }

    // C7 startup integrity check on the best-block identity. Mirrors txindex:
    // the best block must exist in the live block index at the recorded
    // height; if the chainstate is populated and it does not, wipe (S-2).
    // If the chainstate has no tip, leave the index alone.
    if (height >= 0) {
        lock.unlock();

        bool chain_populated = false;
        bool resolved = false;
        int resolved_height = -1;
        {
            CChainState::MainLockGuard cs(g_chainstate);
            EpochPointerHold hold;
            chain_populated = (g_chainstate.GetTip() != nullptr);
            if (chain_populated) {
                const CBlockIndex* pi = g_chainstate.GetBlockIndex(best_hash);
                if (pi != nullptr) {
                    resolved = true;
                    resolved_height = pi->nHeight;
                }
            }
        }

        bool need_wipe = false;
        std::string why;
        int expect_height = height;
        if (chain_populated && !resolved) {
            need_wipe = true;
            why = "best block " + best_hash.GetHex().substr(0, 16) +
                  "... (height " + std::to_string(height) +
                  ") is not in the block index";
        } else if (resolved && resolved_height != height) {
            need_wipe = true;
            why = "best block " + best_hash.GetHex().substr(0, 16) +
                  "... is at height " + std::to_string(resolved_height) +
                  " but meta says " + std::to_string(height);
        }

        // D-1 (port review, fold r1): unwind through the chain database to the
        // block index instead of wiping; see CTxIndex::Init for the reasoning.
        // EraseBlock restores m_running from the parent record as it goes.
        if (need_wipe && chain_populated && !resolved && m_chain_db != nullptr) {
            uint256 cur = best_hash;
            int cur_h = height;
            int erased = 0;
            std::string stop_reason;
            if (UnwindThroughChainDB(cur, cur_h, erased, stop_reason)) {
                std::cout << "[coinstatsindex] startup: best block " << best_hash.GetHex().substr(0, 16)
                          << "... (height " << height << ") was not in the block index; "
                          << "recovered by unwinding " << erased << " stored block(s) to "
                          << cur.GetHex().substr(0, 16) << "... (height " << cur_h
                          << "); the sync thread resumes from there" << std::endl;
                need_wipe = false;
            } else if (stop_reason == "interrupted") {
                // R3-1: shutting down mid-Init; see CTxIndex::Init.
                std::cerr << "[coinstatsindex] startup: unwind interrupted after " << erased
                          << " block(s); not wiping -- the next start resumes" << std::endl;
                lock.lock();
                m_db.reset();
                return false;
            } else {
                std::cerr << "[coinstatsindex] startup: could not unwind to the block index ("
                          << stop_reason << ", " << erased << " block(s) erased first)"
                          << std::endl;
                expect_height = cur_h;
            }
        }

        if (need_wipe) {
            lock.lock();
            if (m_last_height.load() != expect_height) {
                // Panel fold 4 (item 11): only a genuine second writer can
                // reach this now, so the line no longer has to guess a cause.
                std::cerr << "[coinstatsindex] integrity wipe skipped: another "
                          << "writer moved the index state during init (recorded="
                          << expect_height << ", now=" << m_last_height.load()
                          << ") -- leaving index intact" << std::endl;
            } else {
                lock.unlock();
                std::cerr << "[coinstatsindex] startup integrity check failed: " << why
                          << " -- the index cannot vouch for its records; wiping "
                          << "and resetting to -1 (rebuild requires --reindex)"
                          << std::endl;
                const bool wiped = WipeIndex("startup integrity check: " + why);
                lock.lock();
                if (!wiped) {
                    std::cerr << "[coinstatsindex] integrity wipe failed; closing index"
                              << std::endl;
                    m_db.reset();
                    return false;
                }
                // LOW-4 (fold r3): the wipe happened either way; record it in
                // both branches (wipe paths: wipe_to_cold callers + this C7
                // branch, race won or lost).
                m_wiped_this_start.store(true);
                m_startup_wipe_reason = "startup integrity check: " + why;
                if (coin_stats_index_test_hooks::g_simulate_init_wipe_race.load(std::memory_order_relaxed)) {
                    m_last_height.store(expect_height + 1);   // test seam: a writer moved it
                }
                // Panel 16b8b807 (R10): the wipe committed, so reset to cold in
                // BOTH branches; the race-lost branch used to keep a height
                // (and m_running) the disk no longer had. See CTxIndex::Init.
                if (m_last_height.load() != expect_height) {
                    std::cerr << "[coinstatsindex] integrity wipe raced a concurrent write "
                              << "(recorded=" << expect_height << ", now=" << m_last_height.load()
                              << ") -- resetting to cold; the wipe removed what that state "
                              << "described" << std::endl;
                }
                m_last_height.store(-1);
                m_best_hash = uint256();
                m_synced.store(false);
                m_running = CoinStats{};
            }
        } else {
            lock.lock();
        }
    }

    return true;
}

// D-1 (port review r1) + N-2 (port review r2): unwind the index's best block
// through the CHAIN DATABASE until a parent resolves in the block index.
// Used by Init (a best block the restart loader did not rebuild) and by
// SyncLoop's BestUnresolved arm (a best block evicted at runtime -- leaf-only
// eviction #129 can take a side-branch leaf), so both sites have the same
// outcome: unwind, never wipe when the bodies are on disk. Called with NO
// lock held (cs_main is taken per step, EraseBlock takes m_mutex per block).
// Bounded by MAX_REORG_DEPTH (fold r2 MEDIUM-5). On success `best_hash` /
// `best_height` name the recovered best (resolvable) and the return is true.
bool CCoinStatsIndex::UnwindThroughChainDB(uint256& best_hash, int& best_height, int& erased,
                                     std::string& stop_reason) {
    constexpr int kMaxUnwind = Consensus::MAX_REORG_DEPTH;
    uint256 cur = best_hash;
    int cur_h = best_height;
    erased = 0;
    while (true) {
        if (erased >= kMaxUnwind) {
            stop_reason = "unwind reached the reorg bound (" + std::to_string(kMaxUnwind) +
                          " blocks) without meeting the block index";
            break;
        }
        if (m_interrupt.load()) {
            stop_reason = "interrupted";
            break;
        }
        CBlock blk;
        if (!m_chain_db->ReadBlock(cur, blk)) {
            stop_reason = "block " + cur.GetHex().substr(0, 16) + "... (height " +
                          std::to_string(cur_h) + ") is not in the chain database";
            break;
        }
        if (cur_h <= 0) {
            stop_reason = "walked down to genesis without meeting the block index";
            break;
        }
        const uint256 prev = blk.hashPrevBlock;
        const int prev_h = cur_h - 1;
        bool prev_resolves = false;
        {
            CChainState::MainLockGuard cs(g_chainstate);
            EpochPointerHold hold;
            const CBlockIndex* pp = g_chainstate.GetBlockIndex(prev);
            prev_resolves = (pp != nullptr && pp->nHeight == prev_h);
        }
        if (!EraseBlock(blk, cur_h, cur)) {
            stop_reason = "EraseBlock failed at height " + std::to_string(cur_h);
            break;
        }
        ++erased;
        cur = prev;
        cur_h = prev_h;
        if (prev_resolves) {
            best_hash = cur;
            best_height = cur_h;
            return true;
        }
    }
    best_hash = cur;
    best_height = cur_h;
    return false;
}

bool CCoinStatsIndex::WipeIndex(const std::string& why) {
    if (!m_db) return false;

    leveldb::WriteBatch batch;
    {
        std::unique_ptr<leveldb::Iterator> it(
            m_db->NewIterator(leveldb::ReadOptions()));
        for (it->Seek("h"); it->Valid(); it->Next()) {
            leveldb::Slice k = it->key();
            if (k.size() == 0 || k.data()[0] != 'h') break;
            batch.Delete(k);
        }
        // Panel 16b8b807 (R5): an IO error ends the scan like end-of-data;
        // never commit a partial wipe (see CTxIndex::WipeIndex).
        const leveldb::Status scan =
            coin_stats_index_test_hooks::g_force_wipe_iter_failure.load(std::memory_order_relaxed)
                ? leveldb::Status::IOError("forced wipe scan failure (test)")
                : it->status();
        if (!scan.ok()) {
            std::cerr << "[coinstatsindex] WipeIndex: the record scan failed (" << scan.ToString()
                      << "); not committing a partial wipe" << std::endl;
            return false;
        }
    }
    batch.Delete(leveldb::Slice(META_KEY.data(), META_KEY.size()));
    batch.Delete(leveldb::Slice(CORRUPT_KEY.data(), CORRUPT_KEY.size()));
    batch.Delete(leveldb::Slice(SYNC_STOP_KEY.data(), SYNC_STOP_KEY.size()));   // panel pack 1
    // Panel pack 2 finding 4: the durable last-wipe record rides in the SAME
    // batch (see CTxIndex::WipeIndex).
    const int64_t wiped_at = NowUnixSeconds();
    const std::string record = EncodeLastWipeRecord(wiped_at, why);
    batch.Put(leveldb::Slice(LAST_WIPE_KEY.data(), LAST_WIPE_KEY.size()),
              leveldb::Slice(record.data(), record.size()));

    leveldb::Status status = m_db->Write(leveldb::WriteOptions(), &batch);
    if (!status.ok()) {
        std::cerr << "[coinstatsindex] WipeIndex write failed: "
                  << status.ToString() << std::endl;
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_last_wipe_time = wiped_at;
        m_last_wipe_reason = SanitizeOperatorText(why);
        m_sync_stop_time = 0;          // panel pack 1: the wipe retires a recorded stop
        m_sync_stop_reason.clear();
        m_sync_stop_on_disk = false;   // panel 16b8b807 (R9): the batch deleted it
    }
    coin_stats_index_test_hooks::g_wipe_write_count.fetch_add(
        1, std::memory_order_relaxed);
    m_corrupted.store(false);
    return true;
}

bool CCoinStatsIndex::ComputeBlockStats(const CBlock& block,
                                        int height,
                                        const uint256& block_hash,
                                        CoinStats& parent_stats,
                                        CoinStats& after_stats) const {
    if (m_utxo_set == nullptr) {
        std::cerr << "[coinstatsindex] ComputeBlockStats: utxo_set not wired"
                  << std::endl;
        return false;
    }

    // Read the on-disk undo data for this block.
    CBlockUndo undo;
    // Genesis block (height 0) has no spent inputs and need not have an
    // undo record on disk; treat missing-undo at height 0 as "empty" and
    // proceed. Any other height with missing undo is a hard error.
    const bool got_undo = m_utxo_set->ReadUndoBlock(block_hash, undo);
    if (!got_undo && height != 0) {
        std::cerr << "[coinstatsindex] ComputeBlockStats: undo data missing "
                  << "for block at height " << height << " (hash "
                  << block_hash.GetHex().substr(0, 16) << "...)" << std::endl;
        return false;
    }

    // Deserialise the block transactions.
    std::vector<CTransactionRef> txs;
    std::string err;
    CBlockValidator validator;
    if (!validator.DeserializeBlockTransactions(block, txs, err)) {
        std::cerr << "[coinstatsindex] ComputeBlockStats: deserialize failed at "
                  << "height " << height << ": " << err << std::endl;
        return false;
    }

    // Apply.
    after_stats = parent_stats;
    if (!CoinStatsApplyBlock(after_stats, block, undo, txs,
                             static_cast<uint32_t>(height))) {
        std::cerr << "[coinstatsindex] ComputeBlockStats: ApplyBlock failed at "
                  << "height " << height << std::endl;
        return false;
    }
    return true;
}

bool CCoinStatsIndex::WriteBlock(const CBlock& block, int height, const uint256& block_hash) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_db) return false;

    // H1 fail-fast: a corrupted index refuses further writes. Without this
    // guard, an EraseBlock leveldb-write failure that left m_corrupted=true
    // would still admit subsequent WriteBlocks that fold onto a stale parent
    // and persist further-corrupt records. Operator must --reindex to
    // recover.
    if (m_corrupted.load()) {
        std::cerr << "[coinstatsindex] WriteBlock refused at height " << height
                  << ": index is in corrupted state -- restart with --reindex"
                  << std::endl;
        return false;
    }

    if (height <= m_last_height.load()) {
        // Already indexed; monotonicity no-op.
        return true;
    }

    // Block must immediately follow the last-indexed height. If it doesn't,
    // refuse the write -- the reindex thread is responsible for filling in
    // gaps. This is the cold-rebuild contract.
    if (height != m_last_height.load() + 1) {
        std::cerr << "[coinstatsindex] WriteBlock: non-contiguous height "
                  << height << " (last=" << m_last_height.load() << ")"
                  << std::endl;
        return false;
    }

    // Parent check (upstream CoinStatsIndex::CustomAppend: "previous block
    // header belongs to unexpected block %s; expected %s", compared against
    // m_current_block_hash — the index's OWN best block). The block being
    // folded must be the child of the block whose stats m_running holds;
    // anything else folds onto the wrong parent and poisons every later
    // record. This replaces the pre-port H3 check, which compared against
    // the CHAIN's main-chain block at height-1 and passed on exactly the
    // interleaving that matters (a reorg below the walk frontier), and
    // skipped itself when no candidate at height-1 was on the main chain.
    // There is no chain-side comparison and no escape: FAIL CLOSED.
    // (AC-11 ledger, fold r1 MEDIUM-5: this check is strictly stronger than
    // H3 for every case H3 caught; the one property only H3 had -- a
    // ground-truth comparison that would notice the index's OWN best-block
    // record being wrong -- is retained at Init, by identity: the meta's best
    // hash must resolve in the block index AT the recorded height.)
    if (height > 0 && !(block.hashPrevBlock == m_best_hash)) {
        std::cerr << "[coinstatsindex] WriteBlock parent-mismatch at "
                  << "height " << height << ": index best block is "
                  << m_best_hash.GetHex().substr(0, 16) << "..., block's parent is "
                  << block.hashPrevBlock.GetHex().substr(0, 16)
                  << "... -- setting corrupt flag and refusing write; restart "
                  << "with --reindex" << std::endl;
        MarkCorruptedLocked("WriteBlock: block's parent is not the index's best block");
        return false;
    }

    CoinStats parent = m_running;
    CoinStats after;
    if (!ComputeBlockStats(block, height, block_hash, parent, after)) {
        return false;
    }

    leveldb::WriteBatch batch;
    if (!WriteHeightRecord(batch, height, after)) return false;
    if (!WriteMeta(batch, height, block_hash))    return false;

    const bool force_write_fail =
        coin_stats_index_test_hooks::g_force_writeblock_failure.load(std::memory_order_relaxed);
    leveldb::Status status =
        force_write_fail ? leveldb::Status::IOError("forced WriteBlock failure (test)")
                         : m_db->Write(leveldb::WriteOptions(), &batch);
    if (!status.ok()) {
        std::cerr << "[coinstatsindex] WriteBlock failed at height " << height
                  << ": " << status.ToString() << std::endl;
        return false;
    }

    m_running = after;
    m_last_height.store(height);
    m_best_hash = block_hash;
    return true;
}

bool CCoinStatsIndex::EraseBlock(const CBlock& block, int height, const uint256& block_hash) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_db) return false;

    // H1 fail-fast: a corrupted index refuses further erases too. (The
    // sticky m_corrupted flag is set by an earlier failure; only WipeIndex
    // / restart can clear it.) We deliberately fail rather than no-op so
    // operators see the corruption signal.
    if (m_corrupted.load()) {
        std::cerr << "[coinstatsindex] EraseBlock refused at height " << height
                  << ": index is in corrupted state -- restart with --reindex"
                  << std::endl;
        return false;
    }

    // Stray double-disconnect or out-of-order: idempotent no-op (mirrors
    // txindex C1).
    if (height != m_last_height.load()) return true;

    // The block being erased at our best height must BE our best block
    // (mirrors txindex). Fail closed otherwise.
    if (!(block_hash == m_best_hash)) {
        std::cerr << "[coinstatsindex] EraseBlock refused at height " << height
                  << ": block " << block_hash.GetHex().substr(0, 16)
                  << "... is not the index's best block "
                  << m_best_hash.GetHex().substr(0, 16)
                  << "... -- index now in corrupted state; restart with --reindex"
                  << std::endl;
        MarkCorruptedLocked("EraseBlock: the block at the best height is not the index's best block");
        return false;
    }

    leveldb::WriteBatch batch;

    // Delete the per-height record at H.
    {
        std::string key = MakeHeightKey(height);
        batch.Delete(leveldb::Slice(key.data(), key.size()));
    }

    // Restore the parent-height record's hashChainCommitment into m_running on
    // commit. Read it now so we have a consistent snapshot to roll back to.
    CoinStats restored;
    int new_height = (height > 0) ? (height - 1) : -1;
    uint256 prev_hash;
    if (height > 0) {
        prev_hash = block.hashPrevBlock;
        std::string prev_key = MakeHeightKey(new_height);
        std::string prev_val;
        leveldb::Status s = m_db->Get(leveldb::ReadOptions(),
                                      leveldb::Slice(prev_key.data(), prev_key.size()),
                                      &prev_val);
        // Panel pack 1 (LOW, the tx_index ownership-read twin): every outcome
        // other than a decodable record already failed closed here; the reason
        // now says WHICH (missing record vs IO error vs undecodable), so the
        // marker names the real fault.
        const char* fault = nullptr;
        if (s.IsNotFound()) {
            fault = "EraseBlock: parent record missing";
        } else if (!s.ok()) {
            fault = "EraseBlock: parent record read failed (IO error)";
        } else if (!DecodeHeightValue(prev_val, restored)) {
            fault = "EraseBlock: parent record does not decode";
        }
        if (fault != nullptr) {
            std::cerr << "[coinstatsindex] EraseBlock: cannot read parent "
                      << "record at height " << new_height << " ("
                      << (s.ok() ? std::string("undecodable") : s.ToString())
                      << "); setting corrupt" << std::endl;
            MarkCorruptedLocked(fault);
            return false;
        }
    } else {
        // Erasing genesis: rolling back to the empty pre-chain state.
        restored = CoinStats{};
    }

    if (!WriteMeta(batch, new_height, prev_hash)) return false;

    // H1 FIX: write FIRST, then commit the in-memory rollback. The previous
    // implementation decremented m_last_height optimistically BEFORE writing,
    // and on write failure left m_running pointing at the after-failed-block
    // state -- so a subsequent WriteBlock at H folded onto a stale parent and
    // persisted a corrupt record. Now: snapshot pre-rollback state, attempt
    // write, commit rollback only on success; on failure leave both
    // m_last_height and m_running unchanged and set m_corrupted=true. The
    // IsCorrupted() guard at the top of WriteBlock / EraseBlock then
    // refuses further writes until WipeIndex / --reindex.
    const bool force_fail =
        coin_stats_index_test_hooks::g_force_eraseblock_failure.load(
            std::memory_order_relaxed);

    leveldb::Status status =
        force_fail ? leveldb::Status::IOError("forced EraseBlock failure (test)")
                   : m_db->Write(leveldb::WriteOptions(), &batch);
    if (!status.ok()) {
        std::cerr << "[coinstatsindex] EraseBlock failed at height " << height
                  << ": " << status.ToString() << " -- index now in corrupted "
                  << "state; restart with --reindex" << std::endl;
        MarkCorruptedLocked("EraseBlock: leveldb write failed");
        // Leave m_last_height, m_best_hash and m_running unchanged.
        return false;
    }

    // Commit rollback only after the write succeeded.
    m_last_height.store(new_height);
    m_best_hash = prev_hash;
    m_running = restored;
    return true;
}

bool CCoinStatsIndex::LookupStats(int height, CoinStats& out) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_db) {
        coin_stats_index_test_hooks::g_db_closed_reads.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    if (height < 0) return false;
    // Panel 16b8b807 (R4): a corrupted index serves nothing. Measured at
    // 16b8b807: no RPC reads LookupStats yet (getindexinfo reports metadata
    // only), so this closes a latent path before its first consumer lands.
    // IsCorrupted() also covers a dropped callback wiring.
    if (IsCorrupted()) return false;

    std::string key = MakeHeightKey(height);
    std::string value;
    leveldb::Status status = m_db->Get(leveldb::ReadOptions(),
                                       leveldb::Slice(key.data(), key.size()),
                                       &value);
    if (!status.ok()) return false;
    return DecodeHeightValue(value, out);
}

int  CCoinStatsIndex::LastIndexedHeight() const { return m_last_height.load(); }
bool CCoinStatsIndex::IsBuiltUpToHeight(int h) const { return m_last_height.load() >= h; }
// Panel pack 2 finding 3: a dropped callback wiring is never synced/healthy.
// Panel pack 1 (SetTip after registration): nor is an index whose best block
// is not the chain tip -- see BestIsChainTip / CTxIndex::BestIsChainTip.
bool CCoinStatsIndex::IsSynced() const {
    // Panel 16b8b807 (R7): never synced while corrupted; see CTxIndex::IsSynced.
    return m_synced.load() && !m_corrupted.load() && ChainCallbackWiringFault() == nullptr &&
           BestIsChainTip();
}
// Mirrors CTxIndex::BestIsChainTip (the reasoning is there): the best block
// and the tip are read under ONE cs_main hold; cs_main -> m_mutex.
bool CCoinStatsIndex::BestIsChainTip() const {
    CChainState::MainLockGuard cs(g_chainstate);
    EpochPointerHold hold;
    const CBlockIndex* tip = g_chainstate.GetTip();
    if (tip == nullptr) return false;
    const uint256 tip_hash = tip->GetBlockHash();
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_best_hash == tip_hash;
}
bool CCoinStatsIndex::IsCorrupted() const {
    return m_corrupted.load() || ChainCallbackWiringFault() != nullptr;
}
bool CCoinStatsIndex::MigratedFromOldSchema() const { return m_migrated_from_v1.load(); }
bool CCoinStatsIndex::WipedThisStart() const { return m_wiped_this_start.load(); }
std::string CCoinStatsIndex::StartupWipeReason() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return SanitizeOperatorText(m_startup_wipe_reason);   // r5 LOW-2: capped, printable ASCII
}
std::string CCoinStatsIndex::LastWipeReason() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_last_wipe_reason;   // sanitised on the way in (both writers)
}
int64_t CCoinStatsIndex::LastWipeTime() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_last_wipe_time;
}

std::string CCoinStatsIndex::SyncStopReason() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_sync_stop_reason;   // sanitised on the way in
}

int64_t CCoinStatsIndex::SyncStopTime() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_sync_stop_time;
}

// Panel pack 1: the durable sync-stopped record; see CTxIndex::RecordSyncStop
// for the reasoning (why not the corruption marker, why no respawn).
void CCoinStatsIndex::RecordSyncStop(const std::string& why) noexcept {
    // Panel 16b8b807 (R2): NOTHING escapes. This runs on the raw sync thread
    // (an escaping exception is std::terminate for the whole node) and
    // inside StartBackgroundSync's catch handler; the body allocates (the
    // record, the sanitised reason, the log line). A stop that cannot be
    // recorded leaves the index unsynced, which is what the stop already
    // means; the operator loses only the reason.
    try {
        if (coin_stats_index_test_hooks::g_force_sync_stop_record_throw.load(std::memory_order_relaxed)) {
            throw std::bad_alloc();
        }
        const int64_t now = NowUnixSeconds();
        const std::string record = EncodeLastWipeRecord(now, why);
        std::lock_guard<std::mutex> lock(m_mutex);
        std::cerr << "[coinstatsindex] sync stopped short of the tip: " << SanitizeOperatorText(why)
                  << " -- the index is consistent up to its best block (height "
                  << m_last_height.load() << ") and stays unsynced; restart the node to resume"
                  << std::endl;
        m_sync_stop_time = now;
        m_sync_stop_reason = SanitizeOperatorText(why);
        coin_stats_index_test_hooks::g_sync_stops_recorded.fetch_add(1, std::memory_order_relaxed);
        if (!m_db) return;
        const leveldb::Status s = m_db->Put(leveldb::WriteOptions(),
                                            leveldb::Slice(SYNC_STOP_KEY.data(), SYNC_STOP_KEY.size()),
                                            leveldb::Slice(record.data(), record.size()));
        if (!s.ok()) {
            std::cerr << "[coinstatsindex] could not persist the sync-stopped record: " << s.ToString()
                      << " (getindexinfo shows it for this process only)" << std::endl;
        } else {
            m_sync_stop_on_disk = true;
        }
    } catch (...) {
        coin_stats_index_test_hooks::g_sync_stop_throws_caught.fetch_add(1, std::memory_order_relaxed);
        std::fputs("[coinstatsindex] could not record why the sync stopped (exception); the index "
                   "stays unsynced\n", stderr);
    }
}

// Panel 16b8b807 (R2): the one way a call site records a stop. The reason
// is BUILT inside the try -- every call site concatenates, an allocation that
// can throw on the raw sync thread (where an escaping exception is
// std::terminate) or inside StartBackgroundSync's catch handler -- so neither
// building nor recording it can escape. Call-site census, this file:
// StartBackgroundSync's catch; SyncLoop's Bail, unreadable-block and
// WriteBlock-failure arms; ResumeSyncFromCallback's catch. RecordSyncStop has
// no other caller. Used only in this translation unit.
template <typename MakeReason>
void CCoinStatsIndex::RecordSyncStopWith(MakeReason&& make_reason) noexcept {
    try {
        if (coin_stats_index_test_hooks::g_force_sync_stop_reason_throw.load(std::memory_order_relaxed)) {
            throw std::bad_alloc();
        }
        RecordSyncStop(make_reason());
    } catch (...) {
        coin_stats_index_test_hooks::g_sync_stop_throws_caught.fetch_add(1, std::memory_order_relaxed);
        std::fputs("[coinstatsindex] could not build the reason the sync stopped (exception); the "
                   "index stays unsynced\n", stderr);
    }
}

void CCoinStatsIndex::ClearSyncStop() noexcept {
    // Panel 16b8b807 (R2): noexcept, catches internally (see RecordSyncStop).
    // Panel 16b8b807 (R9): (1) the in-memory record is dropped only once the
    // on-disk one is gone -- if the Delete fails, getindexinfo keeps showing
    // what the next start will load, instead of reporting "no stop" while
    // the record survives on disk; (2) a record Init could not decode is
    // deleted too (m_sync_stop_on_disk), not left to be re-reported at
    // every start.
    try {
        if (coin_stats_index_test_hooks::g_force_sync_stop_clear_throw.load(std::memory_order_relaxed)) {
            throw std::bad_alloc();
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_sync_stop_on_disk && m_sync_stop_time == 0 && m_sync_stop_reason.empty()) {
            return;   // the common case: no I/O
        }
        if (m_db) {
            const leveldb::Status s =
                coin_stats_index_test_hooks::g_force_sync_stop_delete_failure.load(std::memory_order_relaxed)
                    ? leveldb::Status::IOError("forced sync-stop delete failure (test)")
                    : m_db->Delete(leveldb::WriteOptions(),
                                   leveldb::Slice(SYNC_STOP_KEY.data(), SYNC_STOP_KEY.size()));
            if (!s.ok()) {
                std::cerr << "[coinstatsindex] could not delete the sync-stopped record: " << s.ToString()
                          << " (getindexinfo keeps showing it; it is still on disk and will be "
                          << "reported again at the next start)" << std::endl;
                return;
            }
        }
        m_sync_stop_on_disk = false;
        m_sync_stop_time = 0;
        m_sync_stop_reason.clear();
    } catch (...) {
        coin_stats_index_test_hooks::g_sync_stop_throws_caught.fetch_add(1, std::memory_order_relaxed);
        std::fputs("[coinstatsindex] could not retire the sync-stopped record (exception)\n", stderr);
    }
}
bool CCoinStatsIndex::RequiresReindexAcknowledgement(int tip_height, bool reindex_flag) const {
    return m_last_height.load() == -1 && tip_height > 0 && !reindex_flag &&
           !m_migrated_from_v1.load() && !m_wiped_this_start.load();   // fold r2 MEDIUM-3
}

uint256 CCoinStatsIndex::BestBlockHash() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_best_hash;
}

void CCoinStatsIndex::StartBackgroundSync() {
    // R2 (second-pass review): preconditions checked BEFORE thread spawn.
    // GetTip() acquires cs_main internally (R1); m_mutex is not held there.
    //
    // Fold r3 (MEDIUM-2 r3): this is the SECOND spawner and it now runs the
    // same handshake as ResumeSyncFromCallback. Publish m_starting first
    // (under m_mutex, so it cannot interleave with the joinable() check),
    // THEN decide. "A Stop() is in flight" is `m_interrupt && !m_stop_returned`
    // (Stop clears m_stop_returned at its entry and sets it at its exit): a
    // Start that lands in Stop's spin window sees that and DECLINES -- it
    // never clears an interrupt that belongs to a Stop still running, so
    // Stop cannot end up joining a full rebuild. Start-after-Stop (SEC-MD-2,
    // both latches true) stays supported: a returned Stop has nothing in
    // flight to race, so clearing its latches here is safe. The StartingGate
    // clears m_starting on every exit, including a throw from the thread
    // constructor (previously uncaught here).
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_db || !m_chain_db || !m_utxo_set) {
            std::cerr << "[coinstatsindex] StartBackgroundSync called before "
                      << "chainstate / utxo_set initialised; reindex skipped"
                      << std::endl;
            return;
        }
        if (m_sync_thread.joinable()) {
            // A thread is already running (or finished and not yet joined).
            return;
        }
        if (m_starting.exchange(true)) {
            // A ResumeSyncFromCallback is mid-spawn; it will run the sync.
            return;
        }
    }
    StartingGate gate(m_starting);
    bool spawned = false;
    try {
        if (coin_stats_index_test_hooks::g_pause_in_start_before_recheck.load(std::memory_order_relaxed)) {
            PauseWhile(coin_stats_index_test_hooks::g_pause_reached_start, m_interrupt, [] {
                return coin_stats_index_test_hooks::g_pause_in_start_before_recheck.load(std::memory_order_relaxed);
            });
        }
        if (m_interrupt.load() && !m_stop_returned.load()) {
            // Stop() is in flight (it stored the interrupt and is spinning on
            // the gate): decline; it joins whatever exists and returns.
            coin_stats_index_test_hooks::g_starts_declined.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (coin_stats_index_test_hooks::g_pause_in_start_after_recheck.load(std::memory_order_relaxed)) {
            PauseWhile(coin_stats_index_test_hooks::g_pause_reached_start_after, m_interrupt, [] {
                return coin_stats_index_test_hooks::g_pause_in_start_after_recheck.load(std::memory_order_relaxed);
            });
        }
        // First start, or Start-after-Stop with that Stop RETURNED. The read
        // above and the clears below are NOT atomic: a Stop() that begins in
        // between stores an interrupt these clears erase. That is fold r4's
        // MEDIUM-1: Stop() closes it by re-asserting the interrupt AFTER its
        // spin on the gate (i.e. after this function has exited) and before
        // it moves the handle out, so the thread spawned below sees the
        // interrupt at its NEXT check whatever the order was -- within one
        // block, not necessarily its first check: the thread may already be
        // past the loop-top check, mid-step (panel 16b8b807 R11).
        m_stop_returned.store(false);
        m_interrupt.store(false);   // SEC-MD-2: a re-spawn clears the stale latch
        m_synced.store(false);      // SEC-MD-2 follow-on: mirror Bitcoin Core BaseIndex

        // The tip pointer is used for ONE null check and dropped; the sync
        // thread re-resolves everything under its own cs_main holds.
        if (g_chainstate.GetTip() == nullptr) {
            std::cerr << "[coinstatsindex] StartBackgroundSync called before chainstate "
                      << "initialized; reindex skipped" << std::endl;
            return;
        }
        if (coin_stats_index_test_hooks::g_force_start_throw.load(std::memory_order_relaxed)) {
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                    "forced start failure (test)");
        }
        {
            std::thread fresh(&CCoinStatsIndex::SyncLoop, this);
            std::lock_guard<std::mutex> lock(m_mutex);
            m_sync_thread = std::move(fresh);   // N-1: handle assigned under m_mutex
        }
        spawned = true;
        coin_stats_index_test_hooks::g_starts.fetch_add(1, std::memory_order_relaxed);
        if (coin_stats_index_test_hooks::g_force_start_throw_after_spawn.load(std::memory_order_relaxed)) {
            throw std::runtime_error("forced throw (test) at the epoch declaration");
        }
        // D-2: declare AFTER the spawn succeeds; the spawned thread checkpoints
        // before its interrupt check (LOW-6), so declared == registered.
        g_chainstate.DeclareEpochParticipant("coinstatsindex-sync");
    } catch (const std::exception& e) {
        // v4.6.0 lane A (A1 sibling): the same two cases as the respawn
        // handler. A throw after the spawn (the epoch declaration) leaves a
        // RUNNING walker that syncs the index, so "stays unsynced until the
        // next start" would be false there.
        if (spawned) {
            std::cerr << "[coinstatsindex] started the sync thread but could not complete the "
                      << "start (" << e.what() << "); the sync thread is running and "
                      << "syncs the index (it is not stopped here)" << std::endl;
        } else {
            std::cerr << "[coinstatsindex] could not start the sync thread (" << e.what()
                      << "); the index stays unsynced until the next start" << std::endl;
        }
        if (!spawned) {   // panel pack 1: say so durably
            RecordSyncStopWith([&] {
                return std::string("the sync thread could not be started: ") + e.what();
            });
        }
    }
}

// Mirrors CTxIndex::NextSyncStep line for line; see tx_index.cpp for the
// mapping onto BaseIndex's NextSyncBlock and the R6 rationale.
CCoinStatsIndex::SyncStep CCoinStatsIndex::NextSyncStep(const uint256& best_hash,
                                                        int best_height) const {
    SyncStep s;
    EpochPointerHold hold;

    const CBlockIndex* tip = g_chainstate.GetTip();
    if (tip == nullptr) {
        s.kind = SyncStep::Kind::NoTip;
        return s;
    }
    s.tip_height = tip->nHeight;

    if (best_height < 0) {
        const CBlockIndex* genesis = tip->GetAncestor(0);
        if (genesis == nullptr) {
            s.kind = SyncStep::Kind::Bail;
            s.detail = "tip has no ancestor at height 0";
            return s;
        }
        s.kind = SyncStep::Kind::Next;
        s.next_hash = genesis->GetBlockHash();
        s.next_height = 0;
        return s;
    }

    const CBlockIndex* pbest = g_chainstate.GetBlockIndex(best_hash);
    if (pbest == nullptr) {
        s.kind = SyncStep::Kind::BestUnresolved;
        s.detail = "best block " + best_hash.GetHex().substr(0, 16) +
                   "... (height " + std::to_string(best_height) +
                   ") is not in the block index";
        return s;
    }
    if (pbest->nHeight != best_height) {
        s.kind = SyncStep::Kind::BestUnresolved;
        s.detail = "best block " + best_hash.GetHex().substr(0, 16) +
                   "... is at height " + std::to_string(pbest->nHeight) +
                   " but the index recorded " + std::to_string(best_height);
        return s;
    }

    if (pbest == tip) {
        s.kind = SyncStep::Kind::AtTip;
        return s;
    }

    if (pbest->IsOnMainChain()) {
        const CBlockIndex* next = pbest->pnext;
        const bool next_links_back = (next->pprev == pbest) &&
                                     (next->nHeight == best_height + 1);
        const bool next_on_chain = (next == tip) || next->IsOnMainChain();
        if (!next_links_back || !next_on_chain) {
            s.kind = SyncStep::Kind::Bail;
            s.detail = "no consistent main-chain block at height " +
                       std::to_string(best_height + 1) +
                       " (mid-reorg?) -- bailing walk; never guess";
            return s;
        }
        s.kind = SyncStep::Kind::Next;
        s.next_hash = next->GetBlockHash();
        s.next_height = next->nHeight;
        return s;
    }

    const CBlockIndex* fork = CChainState::FindFork(
        const_cast<CBlockIndex*>(pbest), const_cast<CBlockIndex*>(tip));
    if (fork == nullptr) {
        s.kind = SyncStep::Kind::BestUnresolved;
        s.detail = "best block " + best_hash.GetHex().substr(0, 16) +
                   "... shares no ancestor with the tip";
        return s;
    }
    if (fork == pbest) {
        s.kind = SyncStep::Kind::Bail;
        s.detail = "best block at height " + std::to_string(best_height) +
                   " is an ancestor of the tip but is not linked as main-chain "
                   "(mid-reorg?) -- bailing walk; never guess";
        return s;
    }
    for (const CBlockIndex* p = pbest; p != fork; p = p->pprev) {
        if (p == nullptr) {
            s.kind = SyncStep::Kind::BestUnresolved;
            s.detail = "pprev chain from the best block ended before the fork";
            s.rewind.clear();
            return s;
        }
        s.rewind.emplace_back(p->GetBlockHash(), p->nHeight);
    }
    s.kind = SyncStep::Kind::Rewind;
    s.fork_hash = fork->GetBlockHash();
    s.fork_height = fork->nHeight;
    return s;
}

// Mirrors CTxIndex::Rewind. Upstream CoinStatsIndex overrides CustomRemove
// (RevertBlock); EraseBlock is its Dilithion analogue and restores the
// parent record into m_running.
bool CCoinStatsIndex::Rewind(const RewindList& blocks, const uint256& new_best) {
    int erased = 0;
    for (const auto& entry : blocks) {
        const uint256& hash = entry.first;
        const int height = entry.second;

        if (m_interrupt.load()) return false;

        if (coin_stats_index_test_hooks::g_pause_in_rewind_after_erases.load(std::memory_order_relaxed) == erased) {
            PauseWhile(coin_stats_index_test_hooks::g_pause_reached_rewind, m_interrupt, [erased] {
                return coin_stats_index_test_hooks::g_pause_in_rewind_after_erases.load(
                           std::memory_order_relaxed) == erased;
            });
            if (m_interrupt.load()) return false;
        }

        CBlock block;
        if (!m_chain_db->ReadBlock(hash, block)) {
            std::cerr << "[coinstatsindex] rewind: cannot read block "
                      << hash.GetHex().substr(0, 16) << "... at height " << height
                      << " from the chain database; cannot unwind it" << std::endl;
            return false;
        }
        if (!EraseBlock(block, height, hash)) {
            std::cerr << "[coinstatsindex] rewind: EraseBlock failed at height "
                      << height << std::endl;
            return false;
        }
        ++erased;
    }

    if (!(BestBlockHash() == new_best)) {
        std::cerr << "[coinstatsindex] rewind: best block after unwinding " << erased
                  << " block(s) is " << BestBlockHash().GetHex().substr(0, 16)
                  << "..., expected " << new_best.GetHex().substr(0, 16) << "..."
                  << std::endl;
        return false;
    }
    if (erased > 0) {
        std::cout << "[coinstatsindex] rewound " << erased << " block(s) to "
                  << new_best.GetHex().substr(0, 16) << "... (height "
                  << m_last_height.load() << ")" << std::endl;
    }
    return true;
}

// Mirrors CTxIndex::SyncLoop (BaseIndex::Sync). See tx_index.cpp for the
// lock discipline, the per-case rationale, and (panel fold 4 item 4) why a
// raw thread function needs a function-try-block.
void CCoinStatsIndex::SyncLoop() try {
    while (true) {
        // DEFERRED-RECLAMATION CHECKPOINT — loop top, BEFORE the interrupt
        // check (fold r2 LOW-6; see CTxIndex::SyncLoop). This thread holds no
        // CBlockIndex* here (every resolve lives inside a MainLockGuard scope
        // and only hashes and heights leave it).
        g_chainstate.EpochCheckpoint("coinstatsindex-sync");

        if (m_interrupt.load()) return;

        int best_height = -1;
        uint256 best_hash;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            best_height = m_last_height.load();
            best_hash = m_best_hash;
        }

        SyncStep step;
        {
            CChainState::MainLockGuard cs(g_chainstate);
            step = NextSyncStep(best_hash, best_height);
            if (coin_stats_index_test_hooks::g_force_syncloop_throw.load(std::memory_order_relaxed)) {
                throw std::bad_alloc();   // panel fold 4 (item 4) seam, under cs_main
            }
        }

        switch (step.kind) {
        case SyncStep::Kind::NoTip:
            return;

        case SyncStep::Kind::BestUnresolved: {
            // N-2 (port review r2): the runtime sibling of Init's D-1 case --
            // the best block left the block index while the node ran (a
            // side-branch leaf evicted, #129). Unwind through the chain DB
            // exactly as Init does, with no lock held; only if the bodies are
            // gone does the index fail closed (S-2 / Q-6).
            uint256 cur = best_hash;
            int cur_h = best_height;
            int erased = 0;
            std::string stop_reason;
            if (UnwindThroughChainDB(cur, cur_h, erased, stop_reason)) {
                std::cout << "[coinstatsindex] reindex: " << step.detail
                          << "; recovered by unwinding " << erased << " stored block(s) to "
                          << cur.GetHex().substr(0, 16) << "... (height " << cur_h << ")"
                          << std::endl;
                continue;   // re-resolve from the recovered best under a fresh hold
            }
            if (m_interrupt.load()) return;
            std::cerr << "[coinstatsindex] reindex: " << step.detail << " (" << stop_reason
                      << ") -- index now in corrupted state; restart with --reindex"
                      << std::endl;
            MarkCorrupted("sync: best block could not be resolved");
            return;
        }

        case SyncStep::Kind::Bail:
            std::cerr << "[coinstatsindex] reindex: " << step.detail << std::endl;
            RecordSyncStopWith([&] { return "sync bailed: " + step.detail; });   // panel pack 1
            return;

        case SyncStep::Kind::Rewind:
            if (!Rewind(step.rewind, step.fork_hash)) {
                if (m_interrupt.load()) return;
                std::cerr << "[coinstatsindex] reindex: failed to rewind to fork at "
                          << "height " << step.fork_height
                          << " -- index now in corrupted state; restart with --reindex"
                          << std::endl;
                MarkCorrupted("sync: rewind to the fork failed");
                return;
            }
            continue;

        case SyncStep::Kind::AtTip: {
            if (coin_stats_index_test_hooks::g_pause_before_locked_recheck.load(std::memory_order_relaxed)) {
                PauseWhile(coin_stats_index_test_hooks::g_pause_reached_recheck, m_interrupt, [] {
                    return coin_stats_index_test_hooks::g_pause_before_locked_recheck.load(
                        std::memory_order_relaxed);
                });
                if (m_interrupt.load()) return;
            }

            CChainState::MainLockGuard cs(g_chainstate);
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                best_height = m_last_height.load();
                best_hash = m_best_hash;
            }
            const SyncStep again = NextSyncStep(best_hash, best_height);
            if (again.kind == SyncStep::Kind::AtTip) {
                // Panel pack 2 finding 3: see CTxIndex::SyncLoop.
                if (const char* fault = ChainCallbackWiringFault()) {
                    std::cerr << "[coinstatsindex] reindex reached the tip but " << fault
                              << " -- index now in corrupted state; restart rebuilds it"
                              << std::endl;
                    MarkCorrupted(fault);
                    coin_stats_index_test_hooks::g_wiring_guard_trips.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                std::cout << "[coinstatsindex] indexed " << best_height
                          << "/" << best_height << " blocks (sync complete)"
                          << std::endl;
                // Panel pack 1 / panel fold 4 item 12: retire a recorded
                // stop AFTER the locked re-check confirmed "at tip" and
                // BEFORE the m_synced store. See CTxIndex::SyncLoop.
                ClearSyncStop();
                // INVARIANT (fold r2 LOW-8): the ONLY m_synced=true store;
                // nothing may follow it -- ResumeSyncFromCallback joins this
                // thread on that promise. See CTxIndex::SyncLoop.
                m_synced.store(true);
                return;
            }
            continue;
        }

        case SyncStep::Kind::Next:
            break;
        }

        coin_stats_index_test_hooks::g_walk_iteration_count.fetch_add(
            1, std::memory_order_relaxed);

        if (coin_stats_index_test_hooks::g_pause_before_write_at_height.load(std::memory_order_relaxed) == step.next_height) {
            const int h = step.next_height;
            PauseWhile(coin_stats_index_test_hooks::g_pause_reached_write, m_interrupt, [h] {
                return coin_stats_index_test_hooks::g_pause_before_write_at_height.load(
                           std::memory_order_relaxed) == h;
            });
            if (m_interrupt.load()) return;
        }

        CBlock block;
        if (!m_chain_db->ReadBlock(step.next_hash, block)) {
            std::cerr << "[coinstatsindex] reindex: failed to read block "
                      << step.next_hash.GetHex().substr(0, 16) << "... at height "
                      << step.next_height << " from the chain database; "
                      << "stopping (m_synced stays false)" << std::endl;
            RecordSyncStopWith([&] {
                return "block " + step.next_hash.GetHex().substr(0, 16) + "... at height " +
                       std::to_string(step.next_height) +
                       " could not be read from the chain database";
            });
            return;
        }

        if (!WriteBlock(block, step.next_height, step.next_hash)) {
            std::cerr << "[coinstatsindex] reindex: WriteBlock failed at height "
                      << step.next_height << "; stopping (m_synced stays false)"
                      << std::endl;
            RecordSyncStopWith([&] {
                return "WriteBlock failed at height " + std::to_string(step.next_height);
            });
            return;
        }

        if ((step.next_height % 1000) == 0) {
            std::cout << "[coinstatsindex] indexed " << step.next_height
                      << "/" << step.tip_height << " blocks" << std::endl;
        }
    }
} catch (const std::exception& e) {
    // Panel fold 4 (item 4); see CTxIndex::SyncLoop.
    coin_stats_index_test_hooks::g_sync_loop_throws_caught.fetch_add(1, std::memory_order_relaxed);
    RecordSyncStopWith([&] {
        return std::string("the sync thread stopped on an exception: ") + e.what();
    });
} catch (...) {
    coin_stats_index_test_hooks::g_sync_loop_throws_caught.fetch_add(1, std::memory_order_relaxed);
    RecordSyncStopWith([] {
        return std::string("the sync thread stopped on a non-standard exception");
    });
}

// Mirrors CTxIndex::BlockConnected (BaseIndex::BlockConnected). Panel fold 4
// (item 4): the same function-try-block -- this runs inside ConnectTip under
// cs_main, and it fails CLOSED.
void CCoinStatsIndex::BlockConnected(const CBlock& block, int height, const uint256& block_hash) try {
    if (!m_synced.load()) return;
    if (m_corrupted.load()) return;
    if (coin_stats_index_test_hooks::g_force_callback_throw.load(std::memory_order_relaxed) == 1) {
        throw std::bad_alloc();   // panel fold 4 (item 4) seam
    }

    {
        CChainState::MainLockGuard cs(g_chainstate);

        int best_height = -1;
        uint256 best_hash;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            best_height = m_last_height.load();
            best_hash = m_best_hash;
        }

        if (best_height < 0) {
            if (height != 0) {
                std::cerr << "[coinstatsindex] first block connected is not the genesis "
                          << "block (height=" << height << ") -- index now in "
                          << "corrupted state; restart with --reindex" << std::endl;
                MarkCorrupted("BlockConnected: first block is not genesis");
                return;
            }
        } else {
            EpochPointerHold hold;
            const CBlockIndex* pbest = g_chainstate.GetBlockIndex(best_hash);
            if (pbest == nullptr) {
                std::cerr << "[coinstatsindex] best block " << best_hash.GetHex().substr(0, 16)
                          << "... (height " << best_height << ") is not in the block "
                          << "index -- index now in corrupted state; restart with "
                          << "--reindex" << std::endl;
                MarkCorrupted("BlockConnected: best block could not be resolved");
                return;
            }
            const CBlockIndex* pindex = g_chainstate.GetBlockIndex(block_hash);
            if (pindex == nullptr) {
                std::cerr << "[coinstatsindex] connected block "
                          << block_hash.GetHex().substr(0, 16) << "... (height "
                          << height << ") is not in the block index -- index now in "
                          << "corrupted state; restart with --reindex" << std::endl;
                MarkCorrupted("BlockConnected: connected block could not be resolved");
                return;
            }
            if (pbest->GetAncestor(height - 1) != pindex->pprev) {
                std::cerr << "[coinstatsindex] block " << block_hash.GetHex().substr(0, 16)
                          << "... (height " << height << ") does not connect to an "
                          << "ancestor of the index's best chain (best "
                          << best_hash.GetHex().substr(0, 16) << "..., height "
                          << best_height << ") -- not updating index; index now in "
                          << "corrupted state; restart with --reindex" << std::endl;
                MarkCorrupted("BlockConnected: block does not connect to the index's chain");
                return;
            }
            if (pbest != pindex->pprev) {
                // The backstop; HIGH-1 (fold r1): one block in place, deeper
                // rewinds handed to the sync thread. See CTxIndex::BlockConnected.
                RewindList list;
                for (const CBlockIndex* p = pbest; p != pindex->pprev; p = p->pprev) {
                    list.emplace_back(p->GetBlockHash(), p->nHeight);
                }
                const uint256 parent_hash = pindex->pprev ? pindex->pprev->GetBlockHash()
                                                          : uint256();
                if (list.size() == 1) {
                    coin_stats_index_test_hooks::g_connect_rewind_erases.fetch_add(
                        list.size(), std::memory_order_relaxed);
                    if (!Rewind(list, parent_hash)) {
                        // Panel fold 4 (item 5): an INTERRUPT is not
                        // corruption; see CTxIndex::BlockConnected.
                        if (m_interrupt.load()) {
                            m_synced.store(false);
                            return;
                        }
                        std::cerr << "[coinstatsindex] failed to rewind to the parent of "
                                  << "block " << block_hash.GetHex().substr(0, 16)
                                  << "... (height " << height << ") -- index now in "
                                  << "corrupted state; restart with --reindex" << std::endl;
                        MarkCorrupted("BlockConnected: one-block rewind failed");
                        return;
                    }
                } else {
                    std::cout << "[coinstatsindex] block " << block_hash.GetHex().substr(0, 16)
                              << "... (height " << height << ") needs a " << list.size()
                              << "-block rewind (index best "
                              << best_hash.GetHex().substr(0, 16) << "..., height "
                              << best_height << "); handing it to the sync thread"
                              << std::endl;
                    coin_stats_index_test_hooks::g_connect_handoffs.fetch_add(1, std::memory_order_relaxed);
                    ResumeSyncFromCallback();
                    return;
                }
            }
        }
    }

    // Fold r1 (MEDIUM-4): a failed callback write IS the corruption event.
    if (!WriteBlock(block, height, block_hash)) {
        std::cerr << "[coinstatsindex] WriteBlock failed at height "
                  << height << " (hash " << block_hash.GetHex().substr(0, 16) << "...)"
                  << " -- index now in corrupted state; restart with --reindex" << std::endl;
        MarkCorrupted("BlockConnected: WriteBlock failed");
    }
} catch (...) {
    coin_stats_index_test_hooks::g_callback_throws_caught.fetch_add(1, std::memory_order_relaxed);
    try {
        m_synced.store(false);
        MarkCorrupted("BlockConnected: an exception escaped the callback");
        std::cerr << "[coinstatsindex] an exception escaped BlockConnected; the index is "
                  << "marked corrupt (rebuilt on the next start) rather than unwound into "
                  << "ConnectTip" << std::endl;
    } catch (...) {
        std::fputs("[coinstatsindex] an exception escaped BlockConnected and could not be "
                   "reported; the index is unsynced\n", stderr);
    }
}

// Fold r2 (HIGH-1 / MEDIUM-2): the Dekker handshake with Stop() and the
// caught spawn; mirrors CTxIndex::ResumeSyncFromCallback line for line --
// including panel fold 4 item 2 (decide first, then unlatch; the two
// declines that leave the index behind record why). The reasoning is there.
void CCoinStatsIndex::ResumeSyncFromCallback() {
    if (m_starting.exchange(true)) {
        // COORD ruling on panel fold 4 item 2: unlatch and record here too --
        // the latch holder can DECLINE, so a decline chain leaves nobody
        // spawning while m_synced stays true. The reasoning, and why the
        // record is self-retiring, is on CTxIndex::ResumeSyncFromCallback.
        // The decline-chain arm lives on the txindex twin: the seam that
        // holds the spawn latch is only needed where a test drives it.
        m_synced.store(false);
        coin_stats_index_test_hooks::g_respawns_declined_busy_latch.fetch_add(
            1, std::memory_order_relaxed);
        RecordSyncStopWith([] {
            return std::string("a deep reorg needed a sync-thread respawn while another starter "
                               "held the spawn latch; if that starter also declined, nothing "
                               "resumes the index until a restart (a sync that reaches the tip "
                               "retires this record)");
        });
        return;
    }
    StartingGate gate(m_starting);   // fold r3: cleared on EVERY exit below
    // Declared OUTSIDE the try: a joinable std::thread destroyed during
    // unwinding calls std::terminate, so the catch below must be able to
    // join whatever was moved out (JoinOrCondemn; never detach -- LOW-2 r4).
    std::thread previous;
    bool spawned = false;
    try {
        if (m_interrupt.load()) {
            // Re-read AFTER publishing m_starting (the Dekker pair): Stop() has
            // begun; it is spinning on the gate and will join whatever exists.
            coin_stats_index_test_hooks::g_respawns_declined.fetch_add(1, std::memory_order_relaxed);
            // The index IS behind and nothing will respawn: unlatch and say
            // so durably (panel fold 4 item 2).
            m_synced.store(false);
            RecordSyncStopWith([] {
                return std::string("a deep reorg needed a sync-thread respawn, but a shutdown "
                                   "was already in flight; the index stops here (unsynced) and "
                                   "resumes on restart");
            });
            return;
        }
        if (coin_stats_index_test_hooks::g_pause_in_resume_before_join.load(std::memory_order_relaxed)) {
            PauseWhile(coin_stats_index_test_hooks::g_pause_reached_resume, m_interrupt, [] {
                return coin_stats_index_test_hooks::g_pause_in_resume_before_join.load(std::memory_order_relaxed);
            });
        }
        if (m_stop_returned.load()) {
            // Structural assertion kept as a production guard: with the
            // handshake above this is unreachable (Stop cannot return while
            // the gate is published). Spawning here would construct a thread
            // on an object whose destructor may be running.
            coin_stats_index_test_hooks::g_spawn_after_stop.fetch_add(1, std::memory_order_relaxed);
            std::cerr << "[coinstatsindex] refused to respawn the sync thread after Stop() returned"
                      << std::endl;
            m_synced.store(false);
            RecordSyncStopWith([] {
                return std::string("a deep reorg needed a sync-thread respawn after Stop() had "
                                   "returned; refused -- the index stops here (unsynced)");
            });
            return;
        }
        // From here this call IS the spawner, so the latch comes down: the
        // sync thread is about to become the sole writer again, and every
        // callback must no-op until it re-latches at the tip.
        m_synced.store(false);
        // N-1: ownership move under m_mutex, join OUTSIDE it (the joinee takes
        // m_mutex in WriteBlock/EraseBlock). One joiner per handle; Stop()
        // does the same.
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            previous = std::move(m_sync_thread);
        }
        if (coin_stats_index_test_hooks::g_force_resume_throw_site.load(std::memory_order_relaxed) == 1) {
            throw std::runtime_error("forced throw (test) before the join");
        }
        if (previous.joinable()) {
            // The previous sync thread stored m_synced=true under cs_main and
            // released it before this callback could run under the same lock,
            // so it is only tearing down: the join is O(thread exit) -- see the
            // INVARIANT at SyncLoop's m_synced store.
            previous.join();
        }
        if (coin_stats_index_test_hooks::g_force_resume_throw_site.load(std::memory_order_relaxed) == 2) {
            throw std::runtime_error("forced throw (test) after the join");
        }
        if (coin_stats_index_test_hooks::g_force_respawn_failure.load(std::memory_order_relaxed)) {
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                    "forced respawn failure (test)");
        }
        {
            std::thread fresh(&CCoinStatsIndex::SyncLoop, this);
            std::lock_guard<std::mutex> lock(m_mutex);
            m_sync_thread = std::move(fresh);
        }
        spawned = true;
        coin_stats_index_test_hooks::g_respawns.fetch_add(1, std::memory_order_relaxed);
        if (coin_stats_index_test_hooks::g_force_resume_throw_site.load(std::memory_order_relaxed) == 3) {
            throw std::runtime_error("forced throw (test) at the epoch declaration");
        }
        // D-2: declare AFTER the spawn succeeds. LOW-6: the spawned thread
        // checkpoints BEFORE its interrupt check, so declared == registered
        // even if Stop() interrupts it at once.
        g_chainstate.DeclareEpochParticipant("coinstatsindex-sync");
    } catch (const std::exception& e) {
        // MEDIUM-2 (r2) widened by r3, made literally true by r4 (LOW-2 r4):
        // nothing escapes into ConnectTip -- this body logs and calls
        // JoinOrCondemn, which catches its own join failure. A spawn that
        // failed leaves the index unsynced (every callback no-ops) until a
        // restart resumes from the persisted best block; a throw after the
        // spawn leaves a running thread that Stop() joins normally.
        //
        // v4.6.0 lane A (A1): the operator line says WHICH of those two it
        // is. It used to print the spawn-failed wording on every throw, so a
        // throw AFTER the spawn (the epoch declaration; forced site 3) told
        // the operator "the index stops here" while a live walker was
        // re-syncing it. `spawned` is set only once the new handle is in
        // m_sync_thread, so it is exactly "a walker exists".
        if (spawned) {
            std::cerr << "[coinstatsindex] respawned the sync thread but could not complete the "
                      << "hand-off (" << e.what() << "); the new sync thread is running "
                      << "and re-syncs the index (it is not stopped here)" << std::endl;
        } else {
            std::cerr << "[coinstatsindex] could not respawn the sync thread (" << e.what()
                      << "); the index stops here (unsynced) and resumes on restart"
                      << std::endl;
        }
        // The moved-out thread is only tearing down (see the INVARIANT at
        // SyncLoop's m_synced store). It is JOINED here, never detached.
        JoinOrCondemn(previous, "respawn");
        // Panel pack 1: a respawn that never happened freezes the index
        // unsynced -- record why (cs_main -> m_mutex; one small write on a
        // path only a thread-creation failure reaches). Never escapes.
        if (!spawned) {
            RecordSyncStopWith([&] {
                return std::string("the sync thread could not be respawned after a "
                                   "deep reorg: ") + e.what();
            });
        }
    }
}

// Panel pack 1 @ 5baec85e (LOW): park a sync-thread handle whose join threw.
// The handle cannot be joined (the join just failed), must not be detached
// (fold r4: a detached SyncLoop outlives *this), and must not be destroyed
// while joinable (std::terminate). The previous parking was
// `try { new std::thread(std::move(t)); } catch (...) {}` -- if that
// allocation threw, the handle stayed joinable in the caller's frame and its
// destructor terminated the process: a throwing join followed by a throwing
// heap-move. Parking now never allocates first: the handle is MOVED
// (noexcept) into never-destroyed static storage by placement new (which
// does not allocate). Only if all kCondemnedSlots are used does it fall back
// to std::malloc, which returns null instead of throwing. It returns false
// only when both are exhausted -- 16 failed joins in one process, each of
// which has already marked the index corrupt -- and the caller says so.
namespace {
constexpr int kCondemnedSlots = 16;
alignas(std::thread) unsigned char s_condemned_storage[kCondemnedSlots][sizeof(std::thread)];
std::atomic<int> s_condemned_used{0};

bool ParkCondemnedHandle(std::thread& t) noexcept {
    if (!t.joinable()) return true;
    const int slot = s_condemned_used.fetch_add(1);
    if (slot < kCondemnedSlots) {
        ::new (static_cast<void*>(s_condemned_storage[slot])) std::thread(std::move(t));
        coin_stats_index_test_hooks::g_condemned_handles.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    void* heap = coin_stats_index_test_hooks::g_force_condemn_alloc_failure.load(std::memory_order_relaxed)
                     ? nullptr : std::malloc(sizeof(std::thread));
    if (heap == nullptr) return false;
    ::new (heap) std::thread(std::move(t));
    coin_stats_index_test_hooks::g_condemned_handles.fetch_add(1, std::memory_order_relaxed);
    return true;
}
}  // namespace

namespace coin_stats_index_test_hooks {
// Test entry: park `t` exactly as JoinOrCondemn does after a failed join.
bool CondemnForTest(std::thread& t) noexcept { return ParkCondemnedHandle(t); }
}

// Fold r4 (LOW-2 r4): the ONLY way a sync-thread handle leaves this object
// is a join. Never detach: a detached SyncLoop keeps dereferencing *this
// after the destructor ran (it takes m_mutex, reads m_interrupt, uses m_db)
// and nothing anywhere waits for it; and detach() on a handle whose join
// failed because it was not joinable throws inside a catch handler. A join
// that throws on a joinable, non-self handle (pthread_join ESRCH/EINVAL --
// self-join is impossible: callbacks never run on the sync thread) means
// the handle is invalid. That is FATAL FOR THE INDEX: the marker is
// persisted (the next start rebuilds), the operator line names the site,
// and the handle is PARKED (ParkCondemnedHandle, never-destroyed storage)
// rather than detached or destroyed (libstdc++ leaves the id set after a
// failed join, so its destructor would std::terminate a process that is
// otherwise healthy).
void CCoinStatsIndex::JoinOrCondemn(std::thread& t, const char* where) noexcept {
    if (!t.joinable()) return;
    try {
        if (coin_stats_index_test_hooks::g_force_join_throw.load(std::memory_order_relaxed)) {
            throw std::system_error(std::make_error_code(std::errc::invalid_argument),
                                    "forced join failure (test)");
        }
        t.join();
    } catch (const std::exception& e) {
        // Panel pack 1 (LOW): park the handle FIRST, with nothing that can
        // throw; only then log and mark (each wrapped -- this function is
        // noexcept and runs inside catch handlers).
        const bool parked = ParkCondemnedHandle(t);
        try {
            MarkCorrupted("sync thread join failed");
            std::cerr << "[coinstatsindex] " << where << ": join of the sync thread threw (" << e.what()
                      << "); the index is marked corrupt (rebuilt on the next start); the "
                      << "handle is abandoned un-joined, never detached" << std::endl;
            if (!parked) {
                std::cerr << "[coinstatsindex] " << where << ": the un-joinable handle could not be "
                          << "parked (every slot used, allocation failed); the process "
                          << "terminates when it is destroyed" << std::endl;
            }
        } catch (...) {}
    } catch (...) {
        const bool parked = ParkCondemnedHandle(t);
        try {
            MarkCorrupted("sync thread join failed");
            std::cerr << "[coinstatsindex] " << where << ": join of the sync thread threw a non-standard "
                      << "exception; the index is marked corrupt"
                      << (parked ? "" : "; the handle could not be parked") << std::endl;
        } catch (...) {}
    }
}

// Set the sticky flag and PERSIST the marker; if the marker cannot be
// written, FAIL CLOSED by destroying the index database. Mirrors
// CTxIndex::MarkCorruptedLocked (panel pack 1; the reasoning is there).
void CCoinStatsIndex::MarkCorrupted(const char* why) {
    std::lock_guard<std::mutex> lock(m_mutex);
    MarkCorruptedLocked(why);
}

// Panel fold 4 (item 7): the durable marker is written BEFORE the in-memory
// flag, and nothing allocates between closing the DB and DestroyDB. The
// reasoning is on CTxIndex::MarkCorruptedLocked.
void CCoinStatsIndex::MarkCorruptedLocked(const char* why) {
    if (!m_db) {
        m_corrupted.store(true);
        return;
    }
    // Panel 16b8b807 (L2): the marker Put is SYNCED; see CTxIndex::MarkCorruptedLocked.
    leveldb::WriteOptions marker_options;
    marker_options.sync = true;
    coin_stats_index_test_hooks::g_marker_write_synced.store(marker_options.sync ? 1 : 0,
                                                             std::memory_order_relaxed);
    coin_stats_index_test_hooks::g_marker_flag_at_put.store(m_corrupted.load() ? 1 : 0,
                                                   std::memory_order_relaxed);
    const leveldb::Status s =
        coin_stats_index_test_hooks::g_force_marker_write_failure.load(std::memory_order_relaxed)
            ? leveldb::Status::IOError("forced corruption-marker write failure (test)")
            : m_db->Put(marker_options,
                        leveldb::Slice(CORRUPT_KEY.data(), CORRUPT_KEY.size()),
                        leveldb::Slice(why, std::strlen(why)));
    m_corrupted.store(true);   // (a): the disk is told first
    if (s.ok()) return;
    coin_stats_index_test_hooks::g_marker_write_failures.fetch_add(1, std::memory_order_relaxed);
    std::cerr << "[coinstatsindex] could not persist the corruption marker (" << s.ToString()
              << ") -- a restart would resume from records this index has declared it "
              << "cannot vouch for; destroying the index database at " << m_datadir
              << " instead (the next start rebuilds it and requires -reindex)" << std::endl;
    // Panel 16b8b807 (R6): never hand DestroyDB an empty path; see
    // CTxIndex::MarkCorruptedLocked. Fail closed without it.
    // (b): a const reference to one of two LVALUES -- no copy, no
    // allocation -- so nothing separates the close from the DestroyDB.
    static const std::string kUnknownPath;
    const bool force_empty_path =
        coin_stats_index_test_hooks::g_force_empty_destroy_path.load(std::memory_order_relaxed);
    const std::string& destroy_target = force_empty_path ? kUnknownPath : m_datadir;
    m_db.reset();
    if (destroy_target.empty()) {
        std::cerr << "[coinstatsindex] the index database path is unknown (empty); refusing to "
                  << "call DestroyDB on it. DELETE the coinstats index directory "
                  << "(<datadir>/indexes/coinstats) BEFORE RESTARTING -- otherwise the next start "
                  << "resumes from untrustworthy records" << std::endl;
        return;
    }
    coin_stats_index_test_hooks::g_destroydb_calls.fetch_add(1, std::memory_order_relaxed);
    const leveldb::Status d = leveldb::DestroyDB(destroy_target, leveldb::Options());
    if (!d.ok()) {
        std::cerr << "[coinstatsindex] could not destroy the index database either (" << d.ToString()
                  << "); DELETE " << m_datadir << " BEFORE RESTARTING -- otherwise the next "
                  << "start resumes from untrustworthy records" << std::endl;
    }
}

// Panel fold 4 (item 4): same boundary; this one runs inside DisconnectTip.
void CCoinStatsIndex::BlockDisconnected(const CBlock& block, int height, const uint256& block_hash) try {
    if (!m_synced.load()) return;
    if (m_corrupted.load()) return;   // same posture as BlockConnected (fold r1)
    if (coin_stats_index_test_hooks::g_force_callback_throw.load(std::memory_order_relaxed) == 2) {
        throw std::bad_alloc();   // panel fold 4 (item 4) seam
    }
    if (!EraseBlock(block, height, block_hash)) {
        std::cerr << "[coinstatsindex] EraseBlock failed at height "
                  << height << " (hash " << block_hash.GetHex().substr(0, 16) << "...)"
                  << " -- index may contain stale entries" << std::endl;
    }
} catch (...) {
    coin_stats_index_test_hooks::g_callback_throws_caught.fetch_add(1, std::memory_order_relaxed);
    try {
        m_synced.store(false);
        MarkCorrupted("BlockDisconnected: an exception escaped the callback");
        std::cerr << "[coinstatsindex] an exception escaped BlockDisconnected; the index is "
                  << "marked corrupt (rebuilt on the next start) rather than unwound into "
                  << "DisconnectTip" << std::endl;
    } catch (...) {
        std::fputs("[coinstatsindex] an exception escaped BlockDisconnected and could not be "
                   "reported; the index is unsynced\n", stderr);
    }
}

void CCoinStatsIndex::RegisterChainCallbacks(CChainState& chainstate) {
    // Fold r1 (LOW-10): once per process; see CTxIndex::RegisterChainCallbacks
    // for the Cleanup() ordering note and the liveness-token guard.
    if (s_registration_claimed.exchange(true)) return;
    // Panel fold 4 (item 6): both tokens made before either registration, and
    // a throw records a NAMED permanent fault rather than leaving a claimed
    // latch that reads as "never registered". Unclaiming would let a retry
    // double-register the first callback. See CTxIndex::RegisterChainCallbacks.
    try {
        auto connect_token = std::make_shared<CallbackLivenessToken>();
        auto disconnect_token = std::make_shared<CallbackLivenessToken>();
        chainstate.RegisterBlockConnectCallback(
            [token = std::move(connect_token)](const CBlock& b, int h, const uint256& hh) {
                // v4.6.0 lane A (A2): read the global ONCE and call inside ONE
                // cs_main hold -- recursive, the firing site (ConnectTip)
                // already holds it, so this adds no lock edge.
                // ReleaseCoinStatsIndexGlobal() detaches the global under this same
                // lock, so the object cannot be destroyed while this call is
                // inside it.
                CChainState::MainLockGuard cs(g_chainstate);
                if (CCoinStatsIndex* idx = g_coin_stats_index.get()) idx->BlockConnected(b, h, hh);
            });
        if (coin_stats_index_test_hooks::g_force_second_registration_throw.load(
                std::memory_order_relaxed)) {
            throw std::bad_alloc();
        }
        chainstate.RegisterBlockDisconnectCallback(
            [token = std::move(disconnect_token)](const CBlock& b, int h, const uint256& hh) {
                CChainState::MainLockGuard cs(g_chainstate);   // as the connect lambda
                if (CCoinStatsIndex* idx = g_coin_stats_index.get()) idx->BlockDisconnected(b, h, hh);
            });
    } catch (...) {
        s_registration_failed.store(true);
        coin_stats_index_test_hooks::g_registration_faults.fetch_add(1, std::memory_order_relaxed);
        std::cerr << "[coinstatsindex] registering the chain callbacks threw; the index is "
                  << "permanently half-wired and reports itself unusable" << std::endl;
        throw;
    }
    s_callbacks_registered.store(true);   // only once BOTH tokens exist
}

// v4.6.0 lane A (A2), register row INDEX-CALLBACK-LAMBDA-READS-GLOBAL-UNIQUE-
// PTR-UNSYNCHRONISED-AT-SHUTDOWN. Detach under cs_main, destroy outside it.
// The contract is on the declaration (coinstatsindex.h).
//
// Firing-site census (read-only, src/consensus/chain.cpp @ e7d95ee5): both
// callback loops (ConnectTip's and DisconnectTip's) run with cs_main held by
// every production caller -- ActivateBestChain (lock at function scope),
// ActivateBestChainStep (function scope) and DisconnectToHeight (which drops
// the lock only BETWEEN batches, never around a DisconnectTip). The lambdas
// take it again anyway (recursive), so the exclusion below does not depend on
// that census staying true.
void ReleaseCoinStatsIndexGlobal() noexcept {
    std::unique_ptr<CCoinStatsIndex> owned;
    {
        CChainState::MainLockGuard cs(g_chainstate);
        // No callback is inside the index now, and every later one reads null.
        owned = std::move(g_coin_stats_index);
    }
    owned.reset();   // ~CCoinStatsIndex: Stop() joins the sync thread, which takes
                     // cs_main each step -- so NOT under the lock above
}

void CCoinStatsIndex::Interrupt() { m_interrupt.store(true); }

void CCoinStatsIndex::Stop() {
    m_stop_returned.store(false);   // fold r3: see CTxIndex::Stop
    m_interrupt.store(true);
    while (m_starting.load()) std::this_thread::yield();
    // Fold r4 (MEDIUM-1 r4 / R4-1): re-assert AFTER the spin -- see
    // CTxIndex::Stop for the interleaving this closes.
    m_interrupt.store(true);
    std::thread t;   // N-1 (fold r2): move out under m_mutex, join outside
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        t = std::move(m_sync_thread);
    }
    JoinOrCondemn(t, "Stop");   // LOW-2 (r4): joined, never detached
    m_stop_returned.store(true);
}

void CCoinStatsIndex::IncrementMismatches() {
    m_mismatches_observed.fetch_add(1, std::memory_order_relaxed);
}

uint64_t CCoinStatsIndex::MismatchCount() const {
    return m_mismatches_observed.load(std::memory_order_relaxed);
}
