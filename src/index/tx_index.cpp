// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <index/tx_index.h>

#include <consensus/chain.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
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

std::unique_ptr<CTxIndex> g_tx_index;

const std::string CTxIndex::META_KEY = std::string("\x00meta", 5);
const std::string CTxIndex::LAST_WIPE_KEY = std::string("\0lastwipe", 9);   // panel pack 2 finding 4
const std::string CTxIndex::CORRUPT_KEY = std::string("\0corrupt", 8);   // fold r4: "\0", not "\x00" -- a hex escape swallows the c
const std::string CTxIndex::SYNC_STOP_KEY = std::string("\0syncstop", 9);   // panel pack 1

// Test-observability hooks. Live in a dedicated namespace so production
// code never reads them. Cost in production: a few bytes of static
// storage and one relaxed atomic touch per gated event. All hooks are
// inert (no behavior change) unless tests explicitly set the gating
// atomic.
//
// - g_wipe_write_count (U3): counts the number of m_db->Write() calls
//   issued by WipeIndex AFTER the leveldb status is OK (PR-7G A4). The
//   counter proves the wipe is implemented as a SINGLE WriteBatch and
//   measures committed writes, not attempts.
//
// - g_walk_iteration_count (PR-7G E.2): incremented each time the sync
//   thread picks a block to write. Tests can poll this counter to inject
//   blocks mid-walk deterministically.
//
// - g_force_eraseblock_failure (PR-7G E.4): when set true by a test,
//   makes EraseBlock skip the leveldb write and return false (as if the
//   underlying leveldb write had failed). Drives the m_corrupted-on-
//   failure path without filesystem fragility on Windows MSYS2.
//
// - Gated PAUSES (this port; contract AC-5 / AC-6 / S-6). Each is a point
//   the sync thread passes through; while the gate is armed the thread
//   spins there (1 ms sleeps, honouring m_interrupt) and the seam's OWN
//   counter (g_pause_reached_recheck / _write / _rewind -- one per seam, so
//   a REACHED guard can name which seam it hit; fold r1 MEDIUM-6) counts
//   every arrival so a test can prove the seam was hit before it acts.
//   Production cost: one relaxed load per pass.
//
// - g_force_writeblock_failure (fold r1, MEDIUM-4): the WriteBlock twin of
//   g_force_eraseblock_failure.
//
// - g_connect_rewind_erases / g_connect_handoffs (fold r1, HIGH-1): how many
//   blocks the connect callback erased IN PLACE (under cs_main) and how many
//   times it handed a deep rewind to the sync thread instead.
//
// WHY THESE ARE NOT UNDER DILITHION_TEST_HOOKS (port review D-6): that macro
// is defined for ONE dedicated recompile of consensus/chain.cpp
// (Makefile TEST_HOOKS_CHAIN_OBJ); tx_index.o is a CORE object shared by
// test_dilithion and both node binaries, so gating the seams would strip
// them from the very binary the suites link. They follow this file's
// pre-existing convention (g_force_eraseblock_failure): external-linkage
// atomics with inert defaults that no production code, RPC or config ever
// writes (grep: writers live only in src/test/). Cost: three relaxed loads
// per indexed block.
//     g_pause_before_locked_recheck   between the unlocked "at tip"
//                                     observation and the locked re-check
//     g_pause_before_write_at_height  after the block at this height was
//                                     picked, before it is written (-1 = off)
//     g_pause_in_rewind_after_erases  inside Rewind, once this many blocks
//                                     have been erased (-1 = off)
namespace tx_index_test_hooks {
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
// Fold r2 (HIGH-1 / MEDIUM-2): thread-lifecycle seams for the respawn.
//   g_pause_in_resume_before_join  park ResumeSyncFromCallback after it has
//                                  published m_starting and re-read
//                                  m_interrupt, before the join
//   g_force_respawn_failure        make the std::thread construction throw
//   g_respawns                     successful respawns
//   g_respawns_declined            hand-offs that saw m_interrupt after publishing
//   g_spawn_after_stop             respawns attempted AFTER Stop() returned
//                                  (must stay 0; the structural assertion)
std::atomic<bool>     g_pause_in_resume_before_join{false};
std::atomic<uint64_t> g_pause_reached_resume{0};
std::atomic<bool>     g_force_respawn_failure{false};
std::atomic<uint64_t> g_respawns{0};
std::atomic<uint64_t> g_respawns_declined{0};
// Panel fold 4 (item 2, COORD ruling): Resume declines because the spawn
// latch is already held (the decline-chain path).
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
// Panel pack 1 (EraseBlock ownership read): the Get returns an IO error.
std::atomic<bool>     g_force_erase_owner_read_failure{false};
// Panel pack 1 (JoinOrCondemn double-throw):
//   g_force_join_throw             JoinOrCondemn's join throws (the thread is not joined)
//   g_force_condemn_alloc_failure  any heap allocation for parking a handle fails
//   g_condemned_handles            handles parked (never joined, never destroyed)
std::atomic<bool>     g_force_join_throw{false};
std::atomic<bool>     g_force_condemn_alloc_failure{false};
std::atomic<uint64_t> g_condemned_handles{0};
// Panel pack 1 (duplicate-txid first-owner-wins, WriteBlock):
//   g_writeblock_owner_resolutions  times WriteBlock saw a colliding txid and
//                                   resolved its owners under cs_main
//   g_duplicate_txids_kept          txid records kept for an earlier active owner
//   g_force_writeblock_owner_read_failure  the ownership Get returns an IO error
std::atomic<uint64_t> g_writeblock_owner_resolutions{0};
std::atomic<uint64_t> g_duplicate_txids_kept{0};
std::atomic<bool>     g_force_writeblock_owner_read_failure{false};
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
// Panel 16b8b807 (R3): FindTx's record read returns an IO error.
std::atomic<bool>     g_force_findtx_read_failure{false};
// Panel 16b8b807 (R5 / R10):
//   g_force_wipe_iter_failure   WipeIndex's record scan ends with an IO error
//   g_simulate_init_wipe_race   Init's C7 wipe sees a concurrent writer move the
//                               height during the wipe (the "race lost" branch)
std::atomic<bool>     g_force_wipe_iter_failure{false};
std::atomic<bool>     g_simulate_init_wipe_race{false};
// Panel fold 4 (item 4): the raw sync thread and the two callbacks had no
// exception boundary, so any allocation inside them (a SyncStep detail
// string, the rewind vector, a log's GetHex()/substr temporary, the
// corruption marker) was one std::terminate / one unwind into ConnectTip
// under cs_main away.
//   g_force_syncloop_throw     SyncLoop throws mid-step, UNDER cs_main and
//                              OUTSIDE any reason builder
//   g_sync_loop_throws_caught  exceptions the sync thread's boundary caught
//   g_force_callback_throw     1 = BlockConnected throws, 2 = BlockDisconnected
//   g_callback_throws_caught   exceptions the callbacks' boundary caught
// Panel fold 4 (item 8 follow-on): FindTx now refuses on a CORRUPTED index
// as well as a closed one, so `FindTx returned false` no longer proves the
// DB was closed -- the arm that asserts MarkCorruptedLocked closed it needs
// an instrument that still distinguishes the two. This counts the reads that
// found no DB at all.
// Panel fold 4 (item 7a): the value of m_corrupted AS THE MARKER PUT IS
// ISSUED (-1 = no Put yet). 0 proves the DURABLE marker is written before
// the in-memory flag, which is the whole ordering: a crash in the other
// window left a process that had disowned its records and a disk that had
// not.
std::atomic<int>      g_marker_flag_at_put{-1};
std::atomic<uint64_t> g_db_closed_reads{0};
// Panel fold 4 (item 2, COORD ruling): the ONE seam that can hold the spawn
// latch while a Resume arrives, so the DECLINE CHAIN is drivable.
// StartBackgroundSync declines only when `m_interrupt && !m_stop_returned`,
// and PauseWhile's escape IS m_interrupt -- so the existing pre-recheck seam
// can never park in a state that goes on to decline, and the chain is
// otherwise an instruction-wide window no test can enter. Armed by src/test/
// only; released through its own flag, which the arm clears from an RAII
// guard exactly as every other pause seam in this file is cleared.
//   g_hold_start_latch      hold m_starting after the claim, before the recheck
//   g_release_start_latch   the escape PauseWhile watches (set to release)
//   g_start_latch_held      arrivals at the seam
std::atomic<bool>     g_hold_start_latch{false};
std::atomic<bool>     g_release_start_latch{false};
std::atomic<uint64_t> g_start_latch_held{0};
//   g_stop_entered          Stop() entries, bumped AFTER it has cleared
//                           m_stop_returned and stored the interrupt, i.e. once
//                           "a Stop is in flight" is true. A test hand-shakes on
//                           it instead of betting on thread scheduling.
std::atomic<uint64_t> g_stop_entered{0};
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
        // EPOCH-WAIT-EXEMPT: BOUNDED AT ZERO ITERATIONS IN PRODUCTION -- the loop is entered only while armed() holds, and every armed() predicate reads a tx_index_test_hooks::g_pause_* atomic that NO non-test translation unit writes (the hooks are set by src/test/ only; see the seam census in the header). It is NOT wrapped in an EpochOfflineScope, deliberately: two of the six call sites run on the CALLER's thread -- ResumeSyncFromCallback is reached from ConnectTip with cs_main held and a live CBlockIndex* in the caller's frame -- so publishing "I hold nothing" here would UNPIN A HOLDER, the use-after-free direction, which is worse than a pin. On the sync thread the wait is between steps and pins only that thread's own epoch, for as long as a TEST holds it.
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

// Durable last-wipe record (panel pack 2 finding 4): ver(1)=0x01 |
// unix seconds (int64 LE, 8) | sanitised reason (rest). Written by
// WipeIndex in the wipe's own WriteBatch.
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
//
// RegisterChainCallbacks registers once per process (the latch below), and
// CChainState::Cleanup() clears every registered callback. A Cleanup AFTER
// the wiring would leave the index answering "synced" while it receives no
// block at all. Not reachable today (the only production Cleanup, the
// load-recovery `goto load_genesis_block` in both mains, precedes the single
// registration -- COORD measured), but that was enforced only by layout.
//
// The guard: each registered lambda owns a CallbackLivenessToken, so the
// chainstate's callback vectors are the ONLY owners; Cleanup's clear()
// destroys them and s_live_callbacks drops. The index then:
//   (1) refuses to latch m_synced at the sync thread's locked re-check and
//       fails CLOSED -- MarkCorrupted with a named reason, persisted, so the
//       next start wipes and rebuilds instead of resuming deaf; and
//   (2) reports IsSynced() false and IsCorrupted() true while the wiring is
//       broken, which also covers a Cleanup landing AFTER the latch (the
//       RPC fast path already skips a corrupted index).
// Both checks read cs_main-serialised state: callbacks are cleared under
// cs_main (Cleanup) and (1) runs under cs_main.
//
// Why this and not "Cleanup() resets the latch": Cleanup lives in
// src/consensus/ (comment-only in this fold) and would have to reach into
// src/index/ to reset a latch it does not own; and a reset latch helps only
// if somebody registers AGAIN after the Cleanup -- a missing re-registration
// would still be silent. The assertion fails closed whether or not anybody
// re-registers.
//
// "Never registered" is NOT a fault: unit tests drive the index without
// chain callbacks, and the node mains register before StartBackgroundSync.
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

// nullptr when the wiring is sound (or was never made); else the reason.
const char* ChainCallbackWiringFault() {
    // Panel fold 4 (item 6): a registration that threw between the two
    // registrations is a PERMANENT half-wiring -- the once-latch is claimed,
    // so nobody registers again -- and it used to read as "never registered",
    // i.e. no fault at all. It is named first, before the never-registered
    // exemption, because it is exactly the state that exemption hides.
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

namespace tx_index_test_hooks {
// A test that registers with g_chainstate must, after its own Cleanup()
// (which destroys the lambdas), re-open both flags so the next test -- and
// later suites in the same binary -- start never-wired.
void ResetChainCallbackLatch() {
    s_callbacks_registered.store(false);
    s_registration_claimed.store(false);
    s_registration_failed.store(false);
}
// Panel fold 4 (item 6): make the NEXT RegisterChainCallbacks throw where the
// panel's half-wiring begins -- between the two registrations, with the first
// token already owned by the chainstate.
std::atomic<bool>     g_force_second_registration_throw{false};
std::atomic<uint64_t> g_registration_faults{0};
}

CTxIndex::CTxIndex() = default;

CTxIndex::~CTxIndex() {
    Stop();
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_db) {
        std::cout << "[txindex] shutting down" << std::endl;
    }
    m_db.reset();
}

std::string CTxIndex::MakeTxKey(const uint256& txid) {
    std::string key;
    key.reserve(TX_KEY_SIZE);
    key.push_back('t');
    key.append(reinterpret_cast<const char*>(txid.data), 32);
    return key;
}

// Meta record, v2: ver(1) | height(4, int32 LE) | best block hash(32).
// The hash is the FULL hash so Init and every sync step can resolve the
// best block by identity (BaseIndex stores a locator for the same reason).
bool CTxIndex::WriteMeta(leveldb::WriteBatch& batch, int height, const uint256& hash) {
    char value[META_VALUE_SIZE];
    value[0] = static_cast<char>(META_SCHEMA_VERSION);
    int32_t h_le = static_cast<int32_t>(height);
    std::memcpy(&value[1], &h_le, 4);
    std::memcpy(&value[5], hash.data, 32);
    batch.Put(leveldb::Slice(META_KEY.data(), META_KEY.size()),
              leveldb::Slice(value, META_VALUE_SIZE));
    return true;
}

// U2 (Cursor 2nd-pass): calling Init twice on the same instance returns true
// AND is a no-op. No leveldb re-open, no meta re-read, no state mutation, no
// thread spawn. The early-return on m_db != nullptr below pins this contract;
// any future change to Init must preserve it (PR-3 callback wiring depends on
// idempotent Init across paths).
//
// R1 (second-pass review): the startup integrity check calls into g_chainstate
// (which acquires cs_main internally) and holds cs_main itself through a
// MainLockGuard. m_mutex is NEVER held across those calls. Init is
// single-threaded by contract — it runs once during node startup before any
// worker or callback can enter CTxIndex — so we use a unique_lock and
// explicitly drop it before the chainstate query and the wipe, then re-take
// it only to set state. This honors the lock-order invariant explicitly
// rather than relying on the startup single-thread property.
bool CTxIndex::Init(const std::string& datadir, CBlockchainDB* chain_db) {
    std::unique_lock<std::mutex> lock(m_mutex);

    if (m_db) {
        // Already initialized — U2 no-op path.
        return true;
    }

    m_chain_db = chain_db;
    m_datadir = datadir;   // panel pack 1: MarkCorruptedLocked's last resort needs it

    leveldb::Options options;
    options.create_if_missing = true;
    options.write_buffer_size = 4 * 1024 * 1024;
    options.max_open_files = 100;

    leveldb::DB* db = nullptr;
    leveldb::Status status = leveldb::DB::Open(options, datadir, &db);
    if (!status.ok()) {
        // U4 (Cursor 2nd-pass): stale-LOCK path — when leveldb fails to open
        // because another process holds the LOCK file, surface the exact path
        // and remediation step. No retry, no crash, no infinite loop.
        //
        // PR-7G A2: prefer the typed predicate IsIOError() — leveldb returns
        // an IOError status whenever it cannot acquire the LOCK file (see
        // depends/leveldb/util/env_*.cc PosixEnv::LockFile / WindowsEnv).
        // Substring fallback is retained for portability across leveldb
        // versions whose error text we cannot inspect at compile time, but
        // the typed predicate is the primary signal.
        const std::string status_str = status.ToString();
        const bool likely_lock =
            status.IsIOError() ||
            status_str.find("lock") != std::string::npos ||
            status_str.find("LOCK") != std::string::npos ||
            status_str.find("Resource temporarily unavailable") != std::string::npos;
        if (likely_lock) {
            std::cerr << "[txindex] failed to open index database "
                      << "(likely stale LOCK file from previous unclean shutdown -- "
                      << "remove " << datadir << "/LOCK and retry): "
                      << status_str << std::endl;
        } else {
            std::cerr << "[txindex] Failed to open index database at " << datadir
                      << ": " << status_str << std::endl;
        }
        return false;
    }
    m_db.reset(db);

    // Panel pack 2 finding 4: load the durable last-wipe record BEFORE any
    // wipe path below can supersede it. A malformed record is reported and
    // ignored (it is operator information, not index state).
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
                std::cerr << "[txindex] ignoring a malformed last-wipe record ("
                          << rec.size() << " bytes)" << std::endl;
            }
        } else if (!ws.IsNotFound()) {
            std::cerr << "[txindex] could not read the last-wipe record: " << ws.ToString()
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
                std::cerr << "[txindex] the previous sync stopped short of the tip: " << why
                          << " (the sync resumes from the best block; this clears once it "
                          << "reaches the tip)" << std::endl;
            } else {
                std::cerr << "[txindex] ignoring a malformed sync-stopped record ("
                          << rec.size() << " bytes); it is deleted when the sync reaches "
                          << "the tip" << std::endl;
            }
        } else if (!ss.IsNotFound()) {
            std::cerr << "[txindex] could not read the sync-stopped record: " << ss.ToString()
                      << " (continuing; it is operator information only)" << std::endl;
        }
    }

    // Fold r1 (MEDIUM-3): a corruption marker persisted by MarkCorrupted in a
    // previous run. The in-memory flag died with that process; the marker did
    // not. Never resume from records the index declared it cannot vouch for:
    // wipe (the --reindex path) and say why.
    {
        std::string why;
        leveldb::Status cs = m_db->Get(leveldb::ReadOptions(),
                                       leveldb::Slice(CORRUPT_KEY.data(), CORRUPT_KEY.size()),
                                       &why);
        if (cs.ok()) {
            std::cerr << "[txindex] index was marked corrupt in a previous run ("
                      << SanitizeOperatorText(why) << ") -- wiping the index; it will be rebuilt from genesis"
                      << std::endl;
            const std::string reason = "marked corrupt in a previous run: " + why;
            lock.unlock();
            const bool wiped = WipeIndex(reason);
            lock.lock();
            if (!wiped) {
                std::cerr << "[txindex] corruption-marker wipe failed; closing index" << std::endl;
                m_db.reset();
                return false;
            }
            m_last_height.store(-1);
            m_best_hash = uint256();
            m_synced.store(false);
            NoteStartupWipe(reason);
            return true;
        }
        if (!cs.IsNotFound()) {
            std::cerr << "[txindex] Failed to read corruption marker: " << cs.ToString() << std::endl;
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
        return true;
    }

    if (!meta_status.ok()) {
        std::cerr << "[txindex] Failed to read meta record: " << meta_status.ToString() << std::endl;
        m_db.reset();
        return false;
    }

    // Schema migration. A v1 meta was written by a
    // binary without best-block tracking: the index may hold records from an
    // abandoned branch that nothing can see, and its 8-byte hash prefix cannot
    // resolve a block to rewind from. Wipe and rebuild; the operator-visible
    // line names why. The rebuild is AUTOMATIC (wipe and
    // rebuild): m_migrated_from_v1 makes RequiresReindexAcknowledgement
    // false for this start, so the node mains' N2 gate does not refuse to
    // start a node whose operator never asked for a rebuild. The second start
    // finds a v2 meta and does NOT rebuild again.
    if (meta_value.size() == META_V1_VALUE_SIZE &&
        static_cast<uint8_t>(meta_value[0]) == META_SCHEMA_V1) {
        std::cerr << "[txindex] index was built by a previous version (meta schema v1: "
                  << "no best-block tracking, records from a reorged branch cannot "
                  << "be ruled out) -- wiping the index; it is being rebuilt from "
                  << "genesis automatically (no --reindex needed; expect a full "
                  << "resync of the index in the background)" << std::endl;
        lock.unlock();
        const bool wiped = WipeIndex("index schema v1 (built by a previous version)");
        lock.lock();
        if (!wiped) {
            std::cerr << "[txindex] schema-migration wipe failed; closing index" << std::endl;
            m_db.reset();
            return false;
        }
        m_last_height.store(-1);
        m_best_hash = uint256();
        m_synced.store(false);
        m_migrated_from_v1.store(true);
        NoteStartupWipe("index schema v1 (built by a previous version)");
        return true;
    }

    if (meta_value.size() != META_VALUE_SIZE) {
        std::cerr << "[txindex] Meta record has wrong size: " << meta_value.size()
                  << " (expected " << META_VALUE_SIZE << ")" << std::endl;
        m_db.reset();
        return false;
    }

    if (static_cast<uint8_t>(meta_value[0]) != META_SCHEMA_VERSION) {
        std::cerr << "[txindex] Meta record has unknown schema version: "
                  << static_cast<int>(static_cast<uint8_t>(meta_value[0])) << std::endl;
        m_db.reset();
        return false;
    }

    int32_t height = 0;
    std::memcpy(&height, &meta_value[1], 4);
    uint256 best_hash;
    std::memcpy(best_hash.data, &meta_value[5], 32);

    // PR-7G R5: bound-check the meta height. The on-disk value is a signed
    // 32-bit int; the only legitimate values are -1 (cold) or [0, tip].
    // Anything outside [-1, kMaxReasonableHeight] is provable corruption
    // (e.g. a forged INT_MAX would overflow `height + 1`). Wipe and treat as
    // cold-start. The 100M cap is well above any plausible chain depth in
    // this lifetime.
    constexpr int32_t kMaxReasonableHeight = 100'000'000;
    if (height < -1 || height > kMaxReasonableHeight) {
        std::cerr << "[txindex] meta height " << height
                  << " is out of bounds [-1, " << kMaxReasonableHeight
                  << "] -- treating as corrupt and wiping" << std::endl;
        lock.unlock();
        const bool wiped = WipeIndex("meta height " + std::to_string(height) + " out of bounds");
        lock.lock();
        if (!wiped) {
            std::cerr << "[txindex] integrity wipe failed; closing index" << std::endl;
            m_db.reset();
            return false;
        }
        m_last_height.store(-1);
        m_best_hash = uint256();
        m_synced.store(false);
        NoteStartupWipe("meta height " + std::to_string(height) + " out of bounds");
        return true;
    }

    if (height >= 0 && best_hash.IsNull()) {
        // A height with no best block is not a state this index ever writes.
        std::cerr << "[txindex] meta height " << height
                  << " carries a null best-block hash -- treating as corrupt and wiping"
                  << std::endl;
        lock.unlock();
        const bool wiped = WipeIndex("meta height " + std::to_string(height) +
                                     " with a null best-block hash");
        lock.lock();
        if (!wiped) {
            std::cerr << "[txindex] integrity wipe failed; closing index" << std::endl;
            m_db.reset();
            return false;
        }
        m_last_height.store(-1);
        m_best_hash = uint256();
        m_synced.store(false);
        NoteStartupWipe("meta height " + std::to_string(height) + " with a null best-block hash");
        return true;
    }

    m_last_height.store(height);
    m_best_hash = (height >= 0) ? best_hash : uint256();
    m_synced.store(false);

    // C7 (plan §5), re-expressed on the best-block identity (BaseIndex::Init:
    // "best block of %s not found. Please rebuild the index."). If meta names
    // a best block, that block must exist in the live block index at the
    // recorded height. If it is NOT on the active chain the sync thread will
    // rewind to the fork point (upstream does the same). If it does not exist
    // at all — evicted (#129, leaf-only) or a different chain — the index
    // cannot vouch for a single record (S-2): wipe, never guess.
    //
    // If the chainstate has NO tip (not yet populated, or a unit test that
    // doesn't seed mapBlockIndex), leave the index alone — we cannot prove a
    // mismatch without ground truth, and an unwarranted wipe would lose work.
    if (height >= 0) {
        // Release m_mutex before the chainstate query (R1 invariant).
        lock.unlock();

        bool chain_populated = false;
        bool resolved = false;
        int resolved_height = -1;
        {
            // ONE cs_main hold: resolve-then-consume shares one snapshot, and
            // the pointer dies before the guard does.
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
        int expect_height = height;   // what m_last_height must still be for a wipe to be valid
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

        // D-1 (port review, fold r1). Upstream never lets the persisted index
        // best get ahead of, or off, the flushed chainstate: Commit() refuses
        // unless the best is an ancestor of the last flushed block
        // (upstream_ref/base.cpp:277-304). This port commits every WriteBlock
        // immediately (one WriteBatch, S-5), so two ordinary events leave the
        // persisted best OFF the chain the loader rebuilds on restart -- the
        // loader walks back from the persisted best block ONLY (dilithion-
        // node.cpp, LoadBlockIndex), so a side-branch or above-tip best does
        // not resolve here: (1) a crash between the connect callback's
        // commit and the chain's own best-block write (the index is one
        // block ahead); (2) a shutdown that interrupts a Rewind between
        // erases (the best is on the abandoned branch). Wiping on either
        // costs the operator a full rebuild for a state that IS recoverable:
        // the chain database keeps every block body it ever stored,
        // including side branches, so the rewind upstream would have done
        // in memory can be done here from disk -- walk hashPrevBlock
        // through m_chain_db, erasing each block (EraseBlock, one batch
        // each), until a parent resolves in the block index; that parent is
        // the fork, the sync thread continues from it. The wipe stays as the
        // fall-back when a body is missing. This keeps S-5 (no deferred
        // commits, every batch self-vouching) and gives upstream's outcome:
        // a restart loses at most the un-flushed delta and resumes.
        if (need_wipe && chain_populated && !resolved && m_chain_db != nullptr) {
            uint256 cur = best_hash;
            int cur_h = height;
            int erased = 0;
            std::string stop_reason;
            if (UnwindThroughChainDB(cur, cur_h, erased, stop_reason)) {
                std::cout << "[txindex] startup: best block " << best_hash.GetHex().substr(0, 16)
                          << "... (height " << height << ") was not in the block index; "
                          << "recovered by unwinding " << erased << " stored block(s) to "
                          << cur.GetHex().substr(0, 16) << "... (height " << cur_h
                          << "); the sync thread resumes from there" << std::endl;
                need_wipe = false;
            } else if (stop_reason == "interrupted") {
                // R3-1 (port review r3): the node is shutting down mid-Init.
                // The partial unwind is self-vouching (one batch per block,
                // meta names the parent); the next Init resumes it. Do NOT
                // wipe, do not count a wipe; report the failed start.
                std::cerr << "[txindex] startup: unwind interrupted after " << erased
                          << " block(s); not wiping -- the next start resumes" << std::endl;
                lock.lock();
                m_db.reset();
                return false;
            } else {
                std::cerr << "[txindex] startup: could not unwind to the block index ("
                          << stop_reason << ", " << erased << " block(s) erased first)"
                          << std::endl;
                // Panel fold 4 (item 11): expect_height must be the state
                // THIS Init actually left behind, not the walk position. A
                // recovery that stopped on a FAILED EraseBlock has already
                // applied that erase's optimistic in-memory decrement (see
                // EraseBlock, PR-7G R2) and marked the index corrupt, so
                // m_last_height sits one BELOW cur_h. The SEC-MD-3 re-check
                // below then read the difference as "a concurrent writer
                // advanced the state", skipped the wipe of an index that had
                // just declared itself corrupt, and logged a cause that did
                // not happen -- reporting a height that had gone DOWN as an
                // advance. Re-reading the real state here keeps the re-check
                // detecting exactly what it is for: a writer that moves the
                // height AFTER this point.
                {
                    std::lock_guard<std::mutex> relock(m_mutex);
                    expect_height = m_last_height.load();
                }
            }
        }

        if (need_wipe) {
            // SEC-MD-3: re-verify state before destructive wipe. The lock
            // was released for the chainstate query (R1); during that
            // window a concurrent WriteBlock (e.g. from a prematurely-
            // registered callback) could have advanced m_last_height. If
            // it did, the staleness assumption underlying need_wipe no
            // longer holds — abort the wipe rather than discard new work.
            // Today's PR-3 wiring registers callbacks AFTER Init returns,
            // so this race is not exploitable, but the class header does
            // not enforce that ordering — defense in depth.
            lock.lock();
            if (m_last_height.load() != expect_height) {
                // Panel fold 4 (item 11): only a genuine second writer can
                // reach this now, so the line no longer has to guess a cause.
                std::cerr << "[txindex] integrity wipe skipped: another writer moved "
                          << "the index state during init (recorded=" << expect_height
                          << ", now=" << m_last_height.load()
                          << ") -- leaving index intact" << std::endl;
            } else {
                lock.unlock();   // wipe doesn't need m_mutex (leveldb own mutex)
                std::cerr << "[txindex] startup integrity check failed: " << why
                          << " -- the index cannot vouch for its records; wiping "
                          << "and resetting to -1 (rebuild requires --reindex)"
                          << std::endl;
                const bool wiped = WipeIndex("startup integrity check: " + why);
                lock.lock();
                if (!wiped) {
                    std::cerr << "[txindex] integrity wipe failed; closing index" << std::endl;
                    m_db.reset();
                    return false;
                }
                // LOW-4 (fold r3): the wipe HAPPENED whether or not the state
                // re-check below wins, so record it in both branches. Census
                // of CTxIndex::Init wipe paths, all six call NoteStartupWipe:
                // (1) persisted corruption marker, (2) meta schema v1,
                // (3) meta height out of bounds, (4) null best hash with a
                // height, (5) C7 identity, race won, (6) C7 identity, race
                // lost during the wipe (this branch; reset to cold like (5),
                // panel 16b8b807 R10).
                NoteStartupWipe("startup integrity check: " + why);
                if (tx_index_test_hooks::g_simulate_init_wipe_race.load(std::memory_order_relaxed)) {
                    m_last_height.store(expect_height + 1);   // test seam: a writer moved it
                }
                // Panel 16b8b807 (R10): the wipe COMMITTED, so the in-memory
                // state is reset to cold in BOTH branches. The "race lost"
                // branch used to keep the concurrent writer's height and call
                // that self-healing -- it was not: the committed batch deleted
                // the meta and the records that height describes, so memory
                // claimed a best block the disk no longer had, and the sync
                // thread would have resumed ABOVE a hole. Unreachable today
                // (no writer exists before Init returns: the callbacks are
                // registered after it, the sync thread is started after it);
                // if it ever happens, cold matches the disk, and the rebuild
                // from genesis rewrites anything written after the wipe.
                if (m_last_height.load() != expect_height) {
                    std::cerr << "[txindex] integrity wipe raced a concurrent write (recorded="
                              << expect_height << ", now=" << m_last_height.load()
                              << ") -- resetting to cold; the wipe removed what that state "
                              << "described" << std::endl;
                }
                m_last_height.store(-1);
                m_best_hash = uint256();
                m_synced.store(false);
            }
        } else {
            lock.lock();
        }
    }

    return true;
}

// Fold r2 (MEDIUM-3): record that THIS start wiped the index, and why. Every
// wipe path in Init calls this; the node mains' N2 gate exempts it and prints
// the reason instead of "-txindex=1 … requires -reindex", which would name a
// cause that is not the cause.
void CTxIndex::NoteStartupWipe(const std::string& why) {
    // Init holds m_mutex (unique_lock) on the paths that call this; the string
    // is only ever written here, during single-threaded startup.
    m_wiped_this_start.store(true);
    m_startup_wipe_reason = why;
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
bool CTxIndex::UnwindThroughChainDB(uint256& best_hash, int& best_height, int& erased,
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

bool CTxIndex::WipeIndex(const std::string& why) {
    // No lock acquired here — Init calls WipeIndex without holding m_mutex
    // (see C7 path). Init runs single-threaded during startup; no callback
    // or reindex thread can enter CTxIndex before Init returns.
    if (!m_db) {
        return false;
    }

    leveldb::WriteBatch batch;

    {
        std::unique_ptr<leveldb::Iterator> it(
            m_db->NewIterator(leveldb::ReadOptions()));
        for (it->Seek("t"); it->Valid(); it->Next()) {
            leveldb::Slice k = it->key();
            if (k.size() == 0 || k.data()[0] != 't') break;
            batch.Delete(k);
        }
        // Panel 16b8b807 (R5): an iterator stops (Valid() == false) on an IO
        // error exactly as it does at the end of the data. Committing that
        // batch would delete the meta and the marker while every record the
        // scan never reached survives -- records with no meta to vouch for
        // them. Fail the wipe instead; every caller closes the index.
        const leveldb::Status scan =
            tx_index_test_hooks::g_force_wipe_iter_failure.load(std::memory_order_relaxed)
                ? leveldb::Status::IOError("forced wipe scan failure (test)")
                : it->status();
        if (!scan.ok()) {
            std::cerr << "[txindex] WipeIndex: the record scan failed (" << scan.ToString()
                      << "); not committing a partial wipe" << std::endl;
            return false;
        }
    }

    batch.Delete(leveldb::Slice(META_KEY.data(), META_KEY.size()));
    batch.Delete(leveldb::Slice(CORRUPT_KEY.data(), CORRUPT_KEY.size()));
    batch.Delete(leveldb::Slice(SYNC_STOP_KEY.data(), SYNC_STOP_KEY.size()));   // panel pack 1
    // Panel pack 2 finding 4: the durable last-wipe record rides in the SAME
    // batch, so it exists iff the wipe committed, and it survives the restart
    // that interrupts the rebuild (WipedThisStart does not).
    const int64_t wiped_at = NowUnixSeconds();
    const std::string record = EncodeLastWipeRecord(wiped_at, why);
    batch.Put(leveldb::Slice(LAST_WIPE_KEY.data(), LAST_WIPE_KEY.size()),
              leveldb::Slice(record.data(), record.size()));

    leveldb::Status status = m_db->Write(leveldb::WriteOptions(), &batch);
    if (!status.ok()) {
        std::cerr << "[txindex] WipeIndex write failed: "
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
    // PR-7G A4: counter measures committed writes only (post-status.ok()),
    // not attempts. Failed writes shouldn't bump the counter; otherwise
    // U3's "exactly 1 db->Write call" assertion is inflated by failures.
    tx_index_test_hooks::g_wipe_write_count.fetch_add(1, std::memory_order_relaxed);
    // PR-7G R2 (CONCERN-B2): the only legitimate runtime reset for the
    // sticky m_corrupted flag is a successful wipe (C7 / --reindex). The
    // index has just been reduced to a clean cold-start state on disk;
    // any prior staleness has been erased.
    m_corrupted.store(false);
    return true;
}

bool CTxIndex::WriteBlock(const CBlock& block, int height, const uint256& block_hash) {
    std::unique_lock<std::mutex> lock(m_mutex);

    if (!m_db) {
        return false;
    }

    // Fold r1 (MEDIUM-3), mirroring coinstats' H1 fail-fast: a corrupted
    // index refuses further writes. Operator must --reindex to recover.
    if (m_corrupted.load()) {
        std::cerr << "[txindex] WriteBlock refused at height " << height
                  << ": index is in corrupted state -- restart with --reindex"
                  << std::endl;
        return false;
    }

    if (height <= m_last_height.load()) {
        // Already indexed (or earlier height); monotonicity no-op (C1).
        return true;
    }

    std::vector<CTransactionRef> txs;
    std::string err;
    CBlockValidator validator;
    if (!validator.DeserializeBlockTransactions(block, txs, err)) {
        std::cerr << "[txindex] Failed to deserialize block transactions at height "
                  << height << ": " << err << std::endl;
        return false;
    }

    // Duplicate txids: FIRST OWNER WINS.
    // A txid can repeat across blocks -- consensus does not enforce the
    // BIP34-style height bytes in the coinbase scriptSig (see EraseBlock's
    // ownership note) -- and the record is keyed by txid alone. Writing
    // unconditionally let a later block B overwrite `T -> A`; rewinding B
    // then deleted T (EraseBlock's ownership check correctly sees B's name
    // on it) while A was still active, and T vanished from the index. The
    // erase side already refuses to delete a record another block owns; this
    // is the write-side sibling: Get before Put, and keep an existing record
    // that names a DIFFERENT block still on the active chain OR still on the
    // index's own chain (panel fold 4 item 1; the counterexample is in the
    // resolution block below). A record whose owner is unknown to the block
    // index, or on NEITHER chain, is stale for the RPC's purposes and is
    // overwritten. The reorg
    // table is in the commit that introduced this (every shape composes
    // with the erase-side check); a FindTx hit on a duplicated txid now
    // names the EARLIEST active block carrying it. Upstream differs, and not
    // by "overwriting" (panel 16b8b807 R11 -- that described only Core's
    // LEGACY txid->position format): the pinned upstream
    // (src/index/upstream_ref/txindex.cpp, TxIndex::DB::WriteTxs / FindTx)
    // keeps ONE entry per (txid, block) and, on lookup, prefers a block on
    // the active chain, then the later-connected block. It never erases on
    // a rewind, so it never loses an entry; this index keeps one entry per
    // txid and does erase, hence first-owner-wins here.
    //
    // Cost: one Get per transaction on every write. Owner resolution needs
    // cs_main, which must never be taken under m_mutex (R1 / AC-10): only
    // when a collision is seen does this release m_mutex, resolve every
    // colliding owner under ONE cs_main hold (no pointer leaves it), and
    // re-take m_mutex -- then the index state must be exactly what it was,
    // or the write is refused (there is ONE writer at a time: the sync
    // thread, or the callbacks under cs_main once synced).
    struct Collision { size_t tx_pos; uint256 owner; bool owner_active; };
    std::vector<Collision> collisions;
    for (size_t i = 0; i < txs.size(); ++i) {
        const std::string key = MakeTxKey(txs[i]->GetHash());
        std::string val;
        const leveldb::Status g =
            tx_index_test_hooks::g_force_writeblock_owner_read_failure.load(std::memory_order_relaxed)
                ? leveldb::Status::IOError("forced WriteBlock ownership read failure (test)")
                : m_db->Get(leveldb::ReadOptions(), leveldb::Slice(key.data(), key.size()), &val);
        if (g.IsNotFound()) continue;
        if (!g.ok()) {
            // An unreadable record cannot be judged; refuse the write rather
            // than guess (a blind Put is the defect this block removes).
            // Panel 16b8b807 (R3, sibling of EraseBlock's 4776a74b): and FAIL
            // CLOSED -- an IO error on a record this index owns means it can
            // no longer vouch for its records. Refusing alone left the index
            // "healthy" and the next write retrying the same unreadable read.
            std::cerr << "[txindex] WriteBlock refused at height " << height
                      << ": cannot read the existing record for a txid ("
                      << g.ToString() << ") -- index now in corrupted state; restart "
                      << "rebuilds it" << std::endl;
            MarkCorruptedLocked("WriteBlock: txid ownership read failed (IO error)");
            return false;
        }
        if (val.size() != TX_VALUE_SIZE || static_cast<uint8_t>(val[0]) != SCHEMA_VERSION) {
            continue;   // unparseable: FindTx ignores it; overwrite
        }
        uint256 owner;
        std::memcpy(owner.data, &val[1], 32);
        if (owner == block_hash) continue;   // our own record (idempotent rewrite)
        collisions.push_back({i, owner, false});
    }
    if (!collisions.empty()) {
        const int snap_height = m_last_height.load();
        const uint256 snap_best = m_best_hash;
        lock.unlock();
        {
            CChainState::MainLockGuard cs(g_chainstate);
            EpochPointerHold hold;
            const CBlockIndex* tip = g_chainstate.GetTip();
            // Panel fold 4 (item 1): "worth keeping" is NOT only "on the
            // ACTIVE chain". An owner is ALSO protected while it is part of
            // the INDEX's OWN chain -- an ancestor-or-equal of snap_best,
            // the block this index last vouched for -- because the record
            // being judged is exactly one the index still vouches for.
            //
            // The counterexample this closes: index best = A (A contains T,
            // record T -> A); the writer is writing A's child B (B also
            // contains T); a reorg moves the active chain off A INSIDE this
            // resolution window, so the owner reads "inactive" and B
            // overwrites T -> B. The chain later returns to A: EraseBlock(B)
            // correctly deletes T (B's name is on it) and the best returns
            // to A -- A is indexed and T has NO record at all. Judged
            // against snap_best, A is kept and the erase of B leaves T
            // alone. Resolved inside this SAME cs_main hold, so the two
            // questions share one chain snapshot (no pointer leaves it) and
            // the re-check below still refuses if the index state moved.
            //
            // First-owner-wins is unchanged otherwise: an owner on NEITHER
            // chain is still stale and is still overwritten.
            const CBlockIndex* pbest =
                (snap_height >= 0 && !snap_best.IsNull())
                    ? g_chainstate.GetBlockIndex(snap_best)
                    : nullptr;
            for (auto& c : collisions) {
                const CBlockIndex* po = g_chainstate.GetBlockIndex(c.owner);
                if (po == nullptr) {
                    c.owner_active = false;   // unknown to the block index: stale
                    continue;
                }
                const bool on_active_chain = (po == tip || po->IsOnMainChain());
                const bool on_index_chain =
                    pbest != nullptr && po->nHeight <= pbest->nHeight &&
                    pbest->GetAncestor(po->nHeight) == po;
                c.owner_active = on_active_chain || on_index_chain;
            }
        }
        tx_index_test_hooks::g_writeblock_owner_resolutions.fetch_add(1, std::memory_order_relaxed);
        lock.lock();
        if (!m_db || m_corrupted.load() || m_last_height.load() != snap_height ||
            !(m_best_hash == snap_best)) {
            std::cerr << "[txindex] WriteBlock refused at height " << height
                      << ": the index state moved while duplicate-txid owners were "
                      << "being resolved (a second writer?)" << std::endl;
            return false;
        }
    }

    leveldb::WriteBatch batch;

    char value[TX_VALUE_SIZE];
    std::memset(value, 0, TX_VALUE_SIZE);
    value[0] = static_cast<char>(SCHEMA_VERSION);
    std::memcpy(&value[1], block_hash.data, 32);

    size_t next_collision = 0;
    for (size_t i = 0; i < txs.size(); ++i) {
        if (next_collision < collisions.size() && collisions[next_collision].tx_pos == i) {
            const Collision& c = collisions[next_collision++];
            if (c.owner_active) {
                tx_index_test_hooks::g_duplicate_txids_kept.fetch_add(1, std::memory_order_relaxed);
                continue;   // first owner wins: A is still active, keep T -> A
            }
        }
        uint32_t pos_le = static_cast<uint32_t>(i);
        std::memcpy(&value[33], &pos_le, 4);
        std::string key = MakeTxKey(txs[i]->GetHash());
        batch.Put(leveldb::Slice(key.data(), key.size()),
                  leveldb::Slice(value, TX_VALUE_SIZE));
    }

    // The best-block hash is written in the SAME batch as the records it
    // vouches for (S-5).
    if (!WriteMeta(batch, height, block_hash)) {
        return false;
    }

    const bool force_write_fail =
        tx_index_test_hooks::g_force_writeblock_failure.load(std::memory_order_relaxed);
    leveldb::Status status =
        force_write_fail ? leveldb::Status::IOError("forced WriteBlock failure (test)")
                         : m_db->Write(leveldb::WriteOptions(), &batch);
    if (!status.ok()) {
        std::cerr << "[txindex] WriteBlock failed at height " << height
                  << ": " << status.ToString() << std::endl;
        return false;
    }

    m_last_height.store(height);
    m_best_hash = block_hash;
    return true;
}

bool CTxIndex::EraseBlock(const CBlock& block, int height, const uint256& block_hash) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_db) {
        return false;
    }

    // Fold r1 (MEDIUM-3), mirroring coinstats: a corrupted index refuses
    // erases too -- an erase rewrites the meta record, i.e. moves the
    // persisted best block of an index that has announced it cannot vouch
    // for its records. We fail rather than no-op so operators see the signal.
    if (m_corrupted.load()) {
        std::cerr << "[txindex] EraseBlock refused at height " << height
                  << ": index is in corrupted state -- restart with --reindex"
                  << std::endl;
        return false;
    }

    // C1 (PR-3 fold-in): a stray double-disconnect or out-of-order erase
    // becomes a no-op rather than walking m_last_height backwards. Returns
    // true to keep callers idempotent — no leveldb write is issued.
    if (height != m_last_height.load()) {
        return true;
    }

    // The block being erased at our best height must BE our best block. If it
    // is not, the chain and the index disagree about which block sits at
    // this height, and erasing this block's txids would erase records that
    // belong to a different block. Fail closed.
    if (!(block_hash == m_best_hash)) {
        std::cerr << "[txindex] EraseBlock refused at height " << height
                  << ": block " << block_hash.GetHex().substr(0, 16)
                  << "... is not the index's best block "
                  << m_best_hash.GetHex().substr(0, 16)
                  << "... -- index now in corrupted state; restart with --reindex"
                  << std::endl;
        MarkCorruptedLocked("EraseBlock: the block at the best height is not the index's best block");
        return false;
    }

    std::vector<CTransactionRef> txs;
    std::string err;
    CBlockValidator validator;
    if (!validator.DeserializeBlockTransactions(block, txs, err)) {
        std::cerr << "[txindex] Failed to deserialize block transactions during EraseBlock at height "
                  << height << ": " << err << std::endl;
        return false;
    }

    // Fold r2 (MEDIUM-4): delete a txid record ONLY if it names THIS block.
    // The write is keyed by txid and stamped with the block hash; an erase
    // keyed by txid alone would also delete a record that a different block
    // (at or below the fork) legitimately owns. Consensus does not enforce
    // the BIP34-style height bytes miners put in the coinbase scriptSig
    // (CheckCoinbase checks size and pinned outputs only), so a repeated
    // coinbase txid is not excluded by the rules -- the check is mandatory,
    // not defensive. One Get per tx, on the (rare) erase path only. Since
    // WriteBlock became first-owner-wins (panel pack 1), a record naming an
    // EARLIER block is the normal outcome for a repeated txid, and this
    // check is what keeps it when the later block is rewound.
    leveldb::WriteBatch batch;
    for (const auto& tx : txs) {
        std::string key = MakeTxKey(tx->GetHash());
        std::string val;
        const leveldb::Status g =
            tx_index_test_hooks::g_force_erase_owner_read_failure.load(std::memory_order_relaxed)
                ? leveldb::Status::IOError("forced EraseBlock ownership read failure (test)")
                : m_db->Get(leveldb::ReadOptions(), leveldb::Slice(key.data(), key.size()), &val);
        if (g.IsNotFound()) continue;                  // nothing to erase
        if (!g.ok()) {
            // Panel pack 1 (LOW): an IO error is not "nothing to erase". Skipping
            // it would leave a record this block owns while the meta moves below
            // the block -- a txid pointing at a rewound block, served until the
            // next wipe. Fail closed BEFORE anything moves (no batch written,
            // m_last_height / m_best_hash untouched), with a named reason.
            std::cerr << "[txindex] EraseBlock refused at height " << height
                      << ": cannot read a txid record to check its owner ("
                      << g.ToString() << ") -- index now in corrupted state; restart "
                      << "rebuilds it" << std::endl;
            MarkCorruptedLocked("EraseBlock: txid ownership read failed (IO error)");
            return false;
        }
        if (val.size() == TX_VALUE_SIZE &&
            std::memcmp(&val[1], block_hash.data, 32) != 0) {
            continue;                                  // owned by another block
        }
        batch.Delete(leveldb::Slice(key.data(), key.size()));
    }

    int new_height = (height > 0) ? (height - 1) : -1;
    uint256 prev_hash;
    if (height > 0) {
        prev_hash = block.hashPrevBlock;
    }
    if (!WriteMeta(batch, new_height, prev_hash)) {
        return false;
    }

    // PR-7G R2: optimistic m_last_height decrement BEFORE issuing the
    // leveldb write. Without this, a write failure leaves m_last_height==H
    // while the (intended) on-disk state is height H-1; a subsequent
    // connect-replacement at height H would hit the C1 monotonicity guard
    // (`height <= m_last_height` is `H <= H` = true) and silently no-op,
    // so the replacement block's tx records would never be written.
    // Decrementing first allows the replacement WriteBlock to succeed
    // (its height becomes > new_height); we then set the sticky m_corrupted
    // flag to give RPC operators a signal that the on-disk index may
    // contain stale records for the failed-erase block. The best hash moves
    // with the height so the two never disagree.
    m_last_height.store(new_height);
    m_best_hash = prev_hash;

    // PR-7G E.4 test-hook seam: when set, simulate a leveldb write failure
    // without touching the filesystem. Production cost is one relaxed
    // atomic load on the EraseBlock path, fired only on real disconnects.
    const bool force_fail =
        tx_index_test_hooks::g_force_eraseblock_failure.load(std::memory_order_relaxed);

    leveldb::Status status =
        force_fail ? leveldb::Status::IOError("forced EraseBlock failure (test)")
                   : m_db->Write(leveldb::WriteOptions(), &batch);
    if (!status.ok()) {
        std::cerr << "[txindex] EraseBlock failed at height " << height
                  << ": " << status.ToString() << std::endl;
        // PR-7G R2: sticky flag — the on-disk records for `height` may be
        // stale (the optimistic m_last_height already decremented but the
        // delete-batch never landed). Operators see corruption via RPC
        // mismatch counters and the IsCorrupted() getter; recovery is
        // --reindex (which calls WipeIndex and clears the flag).
        MarkCorruptedLocked("EraseBlock: leveldb write failed");
        return false;
    }
    return true;
}

bool CTxIndex::FindTx(const uint256& txid, uint256& block_hash, uint32_t& tx_pos,
                      bool* read_error) const {
    if (read_error != nullptr) *read_error = false;
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_db) {
        tx_index_test_hooks::g_db_closed_reads.fetch_add(1, std::memory_order_relaxed);
        // A closed database is not proof that the transaction is absent (a condemn can close it between a
        // caller's gate and this read), so the caller must not answer "no such transaction".
        if (read_error != nullptr) *read_error = true;
        return false;
    }

    // Panel fold 4 (item 8): a CONDEMNED index serves nothing, the way
    // LookupStats already refuses. Measured at this commit, all four FindTx
    // call sites in src/rpc/server.cpp already gate on IsCorrupted() --
    // RPC_GetTransaction (server.cpp:4055), RPC_GetRawTransaction
    // (server.cpp:7555, both `if (g_tx_index && !g_tx_index->IsCorrupted())`)
    // and gettxoutproof, which throws on a corrupted index before either of
    // its two FindTx calls (server.cpp:10888 guarding 10895 and 10904) --
    // so the consumers are not the hole. Two things are:
    //   * the gate and the call are not atomic. MarkCorrupted fires from the
    //     sync thread and from the callbacks; an RPC that passed the gate a
    //     microsecond earlier still serves a record from a DB the index has
    //     since disowned. Checking HERE, inside the same m_mutex hold that
    //     reads the record, closes that window -- m_corrupted is set under
    //     m_mutex by MarkCorruptedLocked, so the two are serialised.
    //   * four hand-written gates are enforced only by layout, which is the
    //     shape every other finding in this fold turned out to be. A fifth
    //     consumer inherits the refusal instead of having to remember it.
    // The consumer gates stay: they skip the whole fast path (block read,
    // deserialize) rather than just the record read, and gettxoutproof's
    // message names the condition. `read_error` is set because this is NOT a
    // proven absence -- a caller must not print "not found".
    if (IsCorrupted()) {
        if (read_error != nullptr) *read_error = true;
        return false;
    }

    std::string key = MakeTxKey(txid);
    std::string value;
    leveldb::Status status =
        tx_index_test_hooks::g_force_findtx_read_failure.load(std::memory_order_relaxed)
            ? leveldb::Status::IOError("forced FindTx read failure (test)")
            : m_db->Get(leveldb::ReadOptions(), leveldb::Slice(key.data(), key.size()), &value);
    if (!status.ok()) {
        // Panel 16b8b807 (R3). An IO error is NOT "no record". Every caller
        // (getrawtransaction, gettransaction, REST /tx and gettxoutproof)
        // reads `read_error` and reports the index as unreadable instead of
        // "not found". (The tip-walk that once answered these callers was
        // removed in c84341a2.)
        if (!status.IsNotFound()) {
            if (read_error != nullptr) *read_error = true;
            std::cerr << "[txindex] FindTx: could not read the record for txid "
                      << txid.GetHex().substr(0, 16) << "... (" << status.ToString()
                      << "); reported to callers as an unreadable index, not as a missing transaction" << std::endl;
        }
        return false;
    }

    // Panel fold 4 (item 9): a record that IS there but cannot be decoded --
    // wrong size, or a schema version this build does not know -- is not
    // "no such txid" either. It used to return a bare false, so
    // gettxoutproof reported "First txid not found in any block" for a txid
    // whose record exists. Flagged like the IO case: every caller reports
    // the index as unreadable.
    if (value.size() != TX_VALUE_SIZE ||
        static_cast<uint8_t>(value[0]) != SCHEMA_VERSION) {
        if (read_error != nullptr) *read_error = true;
        std::cerr << "[txindex] FindTx: the record for txid "
                  << txid.GetHex().substr(0, 16) << "... could not be decoded (size "
                  << value.size() << ", expected " << TX_VALUE_SIZE << "; schema "
                  << (value.empty() ? -1 : static_cast<int>(static_cast<uint8_t>(value[0])))
                  << ", expected " << static_cast<int>(SCHEMA_VERSION)
                  << "); reported to callers as an unreadable index, not as a missing transaction" << std::endl;
        return false;
    }

    std::memcpy(block_hash.data, &value[1], 32);
    uint32_t pos_le = 0;
    std::memcpy(&pos_le, &value[33], 4);
    tx_pos = pos_le;

    return true;
}

int CTxIndex::LastIndexedHeight() const {
    return m_last_height.load();
}

bool CTxIndex::IsBuiltUpToHeight(int h) const {
    return m_last_height.load() >= h;
}

bool CTxIndex::IsSynced() const {
    // Panel pack 2 finding 3: a dropped callback wiring is never "synced".
    // Panel pack 1 (SetTip after registration): nor is an index whose best
    // block is not the chain tip -- see BestIsChainTip.
    // Panel 16b8b807 (R7): nor a corrupted one. m_synced stays latched when
    // MarkCorrupted fires without moving the best block (e.g. EraseBlock's
    // wrong-block refusal), so getindexinfo read `synced:true` beside
    // `corrupted:true` until the next block moved the tip.
    return m_synced.load() && !m_corrupted.load() && ChainCallbackWiringFault() == nullptr &&
           BestIsChainTip();
}

// Panel pack 1 @ 5baec85e (MEDIUM, sibling of the Cleanup() wiring guard).
// Once m_synced is latched the index relies on the connect / disconnect
// callbacks to follow every tip move. CChainState::SetTip moves the tip
// WITHOUT firing them. Every production SetTip precedes the index
// registration today (both mains, startup load; COORD measured), so this is
// latent -- enforced only by layout, as the Cleanup ordering was. The
// detector: "synced" is re-derived at every read as "the best block IS the
// chain tip", both read under ONE cs_main hold. Every other production tip
// move (the pindexTip assignments in ActivateBestChain, ActivateBestChainStep
// and DisconnectToHeight -- read 2026-09-19) directly follows a ConnectTip /
// DisconnectTip whose callback fired inside the SAME cs_main hold, so an
// observer that takes cs_main never sees the two apart (inside ConnectTip
// the tip still names the parent while the callback runs; the caller moves
// it before releasing). A SetTip that bypasses the callbacks leaves them
// apart, and the
// index reads not-synced for as long as that lasts (a forward jump stays
// apart: the next connect fails the ancestor check and marks the index
// corrupt; a backward one is rewound by the next connect).
// src/consensus/ is untouched: SetTip cannot be made to notify the index
// from here, so the index checks the invariant it depends on instead.
// Lock order: cs_main -> m_mutex, the edge every callback already creates;
// no caller holds m_mutex (it is private). A caller that already holds
// cs_main (a callback) re-enters the recursive mutex.
bool CTxIndex::BestIsChainTip() const {
    CChainState::MainLockGuard cs(g_chainstate);
    EpochPointerHold hold;
    const CBlockIndex* tip = g_chainstate.GetTip();
    if (tip == nullptr) return false;
    const uint256 tip_hash = tip->GetBlockHash();
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_best_hash == tip_hash;
}

uint256 CTxIndex::BestBlockHash() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_best_hash;
}

bool CTxIndex::IsCorrupted() const {
    // Panel pack 2 finding 3: a dropped callback wiring cannot vouch for
    // anything after the drop, so the index reads corrupted (the RPC callers
    // then report the index as unusable).
    return m_corrupted.load() || ChainCallbackWiringFault() != nullptr;
}

bool CTxIndex::MigratedFromOldSchema() const {
    return m_migrated_from_v1.load();
}

bool CTxIndex::WipedThisStart() const {
    return m_wiped_this_start.load();
}

std::string CTxIndex::StartupWipeReason() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return SanitizeOperatorText(m_startup_wipe_reason);   // r5 LOW-2: capped, printable ASCII
}

std::string CTxIndex::LastWipeReason() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_last_wipe_reason;   // sanitised on the way in (both writers)
}

int64_t CTxIndex::LastWipeTime() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_last_wipe_time;
}

std::string CTxIndex::SyncStopReason() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_sync_stop_reason;   // sanitised on the way in
}

int64_t CTxIndex::SyncStopTime() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_sync_stop_time;
}

// Panel pack 1 @ 5baec85e: a sync that stops short
// of the tip WITHOUT declaring the index corrupt -- Kind::Bail (R6: the chain
// links contradict each other; never guess), a block body the chain database
// cannot return, a failed WriteBlock, or a sync thread that could not be
// (re)spawned -- used to leave only `synced:false`. The stop is now VISIBLE
// (stderr line + getindexinfo `sync_stopped_reason` / `sync_stopped_time`)
// and DURABLE (a record in the index DB, same layout as the last-wipe
// record), so a restart, or an operator arriving later, can see why.
//
// Not the corruption marker, deliberately: MarkCorrupted makes the next
// start WIPE, but none of these stops says anything is wrong with the
// index's records -- it is consistent up to its best block. A wipe would
// cost a full rebuild and then stop at the same block.
//
// No in-process respawn, deliberately: Bail and an unreadable body are
// deterministic on the chain state that produced them (every state
// observable under cs_main is a self-consistent chain, so Bail means the
// links are corrupt, not a reorg in flight), so an immediate respawn stops
// again at the same place, and a timed retry would add a thread and a
// polling loop for a condition only an operator can fix (a -reindex of the
// chain, a restored block file). A later block cannot restart it either:
// the callbacks are gated off while unsynced. A restart resumes from the
// persisted best block, and the record says what to fix first.
void CTxIndex::RecordSyncStop(const std::string& why) noexcept {
    // Panel 16b8b807 (R2): NOTHING escapes. This runs on the raw sync thread
    // (an escaping exception is std::terminate for the whole node) and
    // inside StartBackgroundSync's catch handler; the body allocates (the
    // record, the sanitised reason, the log line). A stop that cannot be
    // recorded leaves the index unsynced, which is what the stop already
    // means; the operator loses only the reason.
    try {
        if (tx_index_test_hooks::g_force_sync_stop_record_throw.load(std::memory_order_relaxed)) {
            throw std::bad_alloc();
        }
        const int64_t now = NowUnixSeconds();
        const std::string record = EncodeLastWipeRecord(now, why);
        std::lock_guard<std::mutex> lock(m_mutex);
        std::cerr << "[txindex] sync stopped short of the tip: " << SanitizeOperatorText(why)
                  << " -- the index is consistent up to its best block (height "
                  << m_last_height.load() << ") and stays unsynced; restart the node to resume"
                  << std::endl;
        m_sync_stop_time = now;
        m_sync_stop_reason = SanitizeOperatorText(why);
        tx_index_test_hooks::g_sync_stops_recorded.fetch_add(1, std::memory_order_relaxed);
        if (!m_db) return;
        const leveldb::Status s = m_db->Put(leveldb::WriteOptions(),
                                            leveldb::Slice(SYNC_STOP_KEY.data(), SYNC_STOP_KEY.size()),
                                            leveldb::Slice(record.data(), record.size()));
        if (!s.ok()) {
            std::cerr << "[txindex] could not persist the sync-stopped record: " << s.ToString()
                      << " (getindexinfo shows it for this process only)" << std::endl;
        } else {
            m_sync_stop_on_disk = true;
        }
    } catch (...) {
        tx_index_test_hooks::g_sync_stop_throws_caught.fetch_add(1, std::memory_order_relaxed);
        std::fputs("[txindex] could not record why the sync stopped (exception); the index "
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
void CTxIndex::RecordSyncStopWith(MakeReason&& make_reason) noexcept {
    try {
        if (tx_index_test_hooks::g_force_sync_stop_reason_throw.load(std::memory_order_relaxed)) {
            throw std::bad_alloc();
        }
        RecordSyncStop(make_reason());
    } catch (...) {
        tx_index_test_hooks::g_sync_stop_throws_caught.fetch_add(1, std::memory_order_relaxed);
        std::fputs("[txindex] could not build the reason the sync stopped (exception); the "
                   "index stays unsynced\n", stderr);
    }
}

void CTxIndex::ClearSyncStop() noexcept {
    // Panel 16b8b807 (R2): noexcept, catches internally (see RecordSyncStop).
    // Panel 16b8b807 (R9): (1) the in-memory record is dropped only once the
    // on-disk one is gone -- if the Delete fails, getindexinfo keeps showing
    // what the next start will load, instead of reporting "no stop" while
    // the record survives on disk; (2) a record Init could not decode is
    // deleted too (m_sync_stop_on_disk), not left to be re-reported at
    // every start.
    try {
        if (tx_index_test_hooks::g_force_sync_stop_clear_throw.load(std::memory_order_relaxed)) {
            throw std::bad_alloc();
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_sync_stop_on_disk && m_sync_stop_time == 0 && m_sync_stop_reason.empty()) {
            return;   // the common case: no I/O
        }
        if (m_db) {
            const leveldb::Status s =
                tx_index_test_hooks::g_force_sync_stop_delete_failure.load(std::memory_order_relaxed)
                    ? leveldb::Status::IOError("forced sync-stop delete failure (test)")
                    : m_db->Delete(leveldb::WriteOptions(),
                                   leveldb::Slice(SYNC_STOP_KEY.data(), SYNC_STOP_KEY.size()));
            if (!s.ok()) {
                std::cerr << "[txindex] could not delete the sync-stopped record: " << s.ToString()
                          << " (getindexinfo keeps showing it; it is still on disk and will be "
                          << "reported again at the next start)" << std::endl;
                return;
            }
        }
        m_sync_stop_on_disk = false;
        m_sync_stop_time = 0;
        m_sync_stop_reason.clear();
    } catch (...) {
        tx_index_test_hooks::g_sync_stop_throws_caught.fetch_add(1, std::memory_order_relaxed);
        std::fputs("[txindex] could not retire the sync-stopped record (exception)\n", stderr);
    }
}

bool CTxIndex::RequiresReindexAcknowledgement(int tip_height, bool reindex_flag) const {
    // Fold r2 (MEDIUM-3): ANY wipe on this start is exempt -- the rebuild is
    // no longer something to acknowledge in advance, Init already made it
    // unavoidable; the mains print StartupWipeReason() instead.
    return m_last_height.load() == -1 && tip_height > 0 && !reindex_flag &&
           !m_migrated_from_v1.load() && !m_wiped_this_start.load();
}

void CTxIndex::StartBackgroundSync() {
    // R2 (Cursor 2nd-pass): preconditions checked BEFORE thread spawn.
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
        if (!m_db || !m_chain_db) {
            std::cerr << "[txindex] StartBackgroundSync called before chainstate "
                      << "initialized; reindex skipped" << std::endl;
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
        // Panel fold 4 (item 2, COORD ruling): hold the claimed latch here so
        // a Resume can be driven into its m_starting decline while THIS call
        // is on its way to declining too. Test-only; see the seam census.
        if (tx_index_test_hooks::g_hold_start_latch.load(std::memory_order_acquire)) {
            PauseWhile(tx_index_test_hooks::g_start_latch_held,
                       tx_index_test_hooks::g_release_start_latch, [] {
                return tx_index_test_hooks::g_hold_start_latch.load(std::memory_order_acquire);
            });
        }
        if (tx_index_test_hooks::g_pause_in_start_before_recheck.load(std::memory_order_relaxed)) {
            PauseWhile(tx_index_test_hooks::g_pause_reached_start, m_interrupt, [] {
                return tx_index_test_hooks::g_pause_in_start_before_recheck.load(std::memory_order_relaxed);
            });
        }
        if (m_interrupt.load() && !m_stop_returned.load()) {
            // Stop() is in flight (it stored the interrupt and is spinning on
            // the gate): decline; it joins whatever exists and returns.
            tx_index_test_hooks::g_starts_declined.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (tx_index_test_hooks::g_pause_in_start_after_recheck.load(std::memory_order_relaxed)) {
            PauseWhile(tx_index_test_hooks::g_pause_reached_start_after, m_interrupt, [] {
                return tx_index_test_hooks::g_pause_in_start_after_recheck.load(std::memory_order_relaxed);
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
            std::cerr << "[txindex] StartBackgroundSync called before chainstate "
                      << "initialized; reindex skipped" << std::endl;
            return;
        }
        if (tx_index_test_hooks::g_force_start_throw.load(std::memory_order_relaxed)) {
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                    "forced start failure (test)");
        }
        {
            std::thread fresh(&CTxIndex::SyncLoop, this);
            std::lock_guard<std::mutex> lock(m_mutex);
            m_sync_thread = std::move(fresh);   // N-1: handle assigned under m_mutex
        }
        spawned = true;
        tx_index_test_hooks::g_starts.fetch_add(1, std::memory_order_relaxed);
        if (tx_index_test_hooks::g_force_start_throw_after_spawn.load(std::memory_order_relaxed)) {
            throw std::runtime_error("forced throw (test) at the epoch declaration");
        }
        // D-2: declare AFTER the spawn succeeds; the spawned thread checkpoints
        // before its interrupt check (LOW-6), so declared == registered.
        g_chainstate.DeclareEpochParticipant("txindex-sync");
    } catch (const std::exception& e) {
        // v4.6.0 lane A (A1 sibling): the same two cases as the respawn
        // handler. A throw after the spawn (the epoch declaration) leaves a
        // RUNNING walker that syncs the index, so "stays unsynced until the
        // next start" would be false there.
        if (spawned) {
            std::cerr << "[txindex] started the sync thread but could not complete the "
                      << "start (" << e.what() << "); the sync thread is running and "
                      << "syncs the index (it is not stopped here)" << std::endl;
        } else {
            std::cerr << "[txindex] could not start the sync thread (" << e.what()
                      << "); the index stays unsynced until the next start" << std::endl;
        }
        if (!spawned) {   // panel pack 1: say so durably
            RecordSyncStopWith([&] {
                return std::string("the sync thread could not be started: ") + e.what();
            });
        }
    }
}

// Port of BaseIndex's NextSyncBlock(pindex_prev, chain), plus the fork
// bookkeeping upstream's Sync() does with the returned pointer:
//
//   !pindex_prev                 -> genesis
//   chain.Next(*pindex_prev)     -> the next block            (Kind::Next)
//   pindex_prev == chain.Tip()   -> nullptr, "might be synced" (Kind::AtTip)
//   else FindFork, rewind to it  ->                           (Kind::Rewind)
//
// Dilithion has no CChain, so "on the active chain" is `pnext != nullptr ||
// == tip` (IsOnMainChain, read HERE under cs_main and nowhere else) and
// chain.Next is `pnext`. FindFork is CChainState::FindFork, a pprev walk with
// no lock annotation of its own; it is only ever called from here, under the
// caller's hold.
//
// R6 (FA-MD-5) is kept as Kind::Bail: if the links contradict each other —
// the best block's pnext names a block that does not name it as pprev, or a
// block that is itself neither the tip nor on the chain — the thread stops
// rather than guess. A consistent chain never trips it. (Port review r2 N-4:
// this used to claim "ActivateBestChain holds cs_main for the whole reorg";
// DisconnectToHeight releases cs_main between batches, chain.cpp ~5008. What
// holds tree-wide is weaker and sufficient: every state observable under
// cs_main is a self-consistent chain -- the pnext links of the blocks still
// on it are intact -- so an inconsistent link means corruption, not a reorg
// in flight, and Bail is the right answer either way.)
CTxIndex::SyncStep CTxIndex::NextSyncStep(const uint256& best_hash, int best_height) const {
    SyncStep s;

    // Every pointer below is resolved and consumed under the caller's cs_main
    // hold; this declares the hold for the test-time epoch tracker (AC-9).
    EpochPointerHold hold;

    const CBlockIndex* tip = g_chainstate.GetTip();
    if (tip == nullptr) {
        s.kind = SyncStep::Kind::NoTip;
        return s;
    }
    s.tip_height = tip->nHeight;

    if (best_height < 0) {
        // Cold: start at genesis. GetAncestor is a pprev walk in this tree
        // (pskip is inert), so this is O(tip) ONCE per cold sync.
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

    // The best block is not on the active chain: find the fork and hand back
    // the blocks above it, top-down, so the caller can rewind (upstream:
    // chain.Next(*chain.FindFork(*pindex_prev)) + Rewind(pindex, next->pprev)).
    const CBlockIndex* fork = CChainState::FindFork(
        const_cast<CBlockIndex*>(pbest), const_cast<CBlockIndex*>(tip));
    if (fork == nullptr) {
        s.kind = SyncStep::Kind::BestUnresolved;
        s.detail = "best block " + best_hash.GetHex().substr(0, 16) +
                   "... shares no ancestor with the tip";
        return s;
    }
    if (fork == pbest) {
        // pbest is an ancestor of the tip but its pnext is unset: the links
        // contradict the ancestry. Never guess (R6).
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

// Port of BaseIndex::Rewind: walk from the current best block down to the new
// best, removing each block's records (upstream: CustomRemove; here:
// EraseBlock, so tx_index ERASES orphaned txids — a deliberate divergence
// from upstream TxIndex, which keeps them and relies on the RPC's active-
// chain check). Each erase is one WriteBatch whose meta names the
// erased block's parent, so an interrupt between erases leaves a consistent
// index (S-6). No CBlockIndex* is touched: the list was resolved by the
// caller under cs_main and the blocks are read from the chain DB by hash.
bool CTxIndex::Rewind(const RewindList& blocks, const uint256& new_best) {
    int erased = 0;
    for (const auto& entry : blocks) {
        const uint256& hash = entry.first;
        const int height = entry.second;

        if (m_interrupt.load()) return false;

        // S-6 test seam: pause once `erased` blocks are gone.
        if (tx_index_test_hooks::g_pause_in_rewind_after_erases.load(std::memory_order_relaxed) == erased) {
            PauseWhile(tx_index_test_hooks::g_pause_reached_rewind, m_interrupt, [erased] {
                return tx_index_test_hooks::g_pause_in_rewind_after_erases.load(
                           std::memory_order_relaxed) == erased;
            });
            if (m_interrupt.load()) return false;
        }

        CBlock block;
        if (!m_chain_db->ReadBlock(hash, block)) {
            std::cerr << "[txindex] rewind: cannot read block "
                      << hash.GetHex().substr(0, 16) << "... at height " << height
                      << " from the chain database; cannot unwind it" << std::endl;
            return false;
        }
        if (!EraseBlock(block, height, hash)) {
            std::cerr << "[txindex] rewind: EraseBlock failed at height " << height
                      << std::endl;
            return false;
        }
        ++erased;
    }

    if (!(BestBlockHash() == new_best)) {
        std::cerr << "[txindex] rewind: best block after unwinding " << erased
                  << " block(s) is " << BestBlockHash().GetHex().substr(0, 16)
                  << "..., expected " << new_best.GetHex().substr(0, 16) << "..."
                  << std::endl;
        return false;
    }
    if (erased > 0) {
        std::cout << "[txindex] rewound " << erased << " block(s) to "
                  << new_best.GetHex().substr(0, 16) << "... (height "
                  << m_last_height.load() << ")" << std::endl;
    }
    return true;
}

// R3 (Cursor 2nd-pass) — load-bearing comment, NOT decoration:
// Chain reads (`g_chainstate.GetTip()`, `g_chainstate.GetBlockIndex(hash)`)
// acquire `cs_main` internally, and this loop holds cs_main itself through
// MainLockGuard around each resolve. `m_mutex` MUST NOT be held across any
// of that. The callback path only enters CTxIndex through `BlockConnected` /
// `BlockDisconnected`, whose writes acquire `m_mutex` themselves; this thread
// acquires `m_mutex` only via the same `WriteBlock` / `EraseBlock` call sites
// and the short best-block snapshot.
//
// Port of BaseIndex::Sync (the reference text is in src/index/upstream_ref/).
// Live callbacks short-circuit while the m_synced LATCH is false (they read
// m_synced / m_corrupted directly, not IsSynced()), so this thread is the
// SOLE writer to the index until catch-up completes — closing the FA-HI-1
// leapfrog vector by separating reindex and live writers temporally rather
// than relying on the C1 monotonicity guard alone.
// Panel fold 4 (item 4): a FUNCTION-TRY-BLOCK, because this is a RAW thread
// function -- an exception that leaves it is std::terminate for the whole
// node, and this body allocates all over: NextSyncStep's `detail` strings,
// the rewind vector's emplace_back, every log line's GetHex()/substr
// temporary, MarkCorrupted's marker. None of that is on a "cannot happen"
// list; under memory pressure any of it throws. The boundary records the
// stop with its reason (durably, like every other named stop) and returns,
// which is the same degradation a Bail already produces: the index stays
// consistent up to its best block, stays unsynced, and a restart resumes.
// It is NOT marked corrupt -- nothing here says a record is wrong.
//
// Placed as a function-try-block rather than an inner try so the body keeps
// its indentation and its early `return`s, and so check_participant_waits
// still names this block SyncLoop (it takes the last identifier before '('
// in the signature window; `try` carries no parentheses).
void CTxIndex::SyncLoop() try {
    while (true) {
        // DEFERRED-RECLAMATION CHECKPOINT — loop top, BEFORE the interrupt
        // check (fold r2 LOW-6): the named checkpoint is what registers this
        // thread with the epoch census; a thread spawned and interrupted
        // before its first checkpoint would leave declared > registered and
        // a permanent false "GRAVEYARD PINNED" line. This thread holds no
        // CBlockIndex* here: every resolve below lives inside a MainLockGuard
        // scope and only hashes and heights leave it. Pin duration is
        // therefore ONE STEP, not the life of the sync (AC-9's
        // hold-tracking arm asserts exactly this).
        g_chainstate.EpochCheckpoint("txindex-sync");

        if (m_interrupt.load()) {
            return;
        }

        int best_height = -1;
        uint256 best_hash;
        {
            // Snapshot the best block under m_mutex, then RELEASE before
            // taking cs_main (R1 / AC-10: never m_mutex across cs_main).
            std::lock_guard<std::mutex> lock(m_mutex);
            best_height = m_last_height.load();
            best_hash = m_best_hash;
        }

        SyncStep step;
        {
            CChainState::MainLockGuard cs(g_chainstate);
            step = NextSyncStep(best_hash, best_height);
            if (tx_index_test_hooks::g_force_syncloop_throw.load(std::memory_order_relaxed)) {
                // Panel fold 4 (item 4) seam: an allocation failure mid-step,
                // UNDER cs_main and nowhere near the reason builder -- so the
                // arm proves the guard releases the chain lock while
                // unwinding and still records why it stopped.
                throw std::bad_alloc();
            }
        }

        switch (step.kind) {
        case SyncStep::Kind::NoTip:
            // Chainstate vanished (shutdown in progress?) — bail without
            // setting m_synced.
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
                std::cout << "[txindex] reindex: " << step.detail
                          << "; recovered by unwinding " << erased << " stored block(s) to "
                          << cur.GetHex().substr(0, 16) << "... (height " << cur_h << ")"
                          << std::endl;
                continue;   // re-resolve from the recovered best under a fresh hold
            }
            if (m_interrupt.load()) return;
            std::cerr << "[txindex] reindex: " << step.detail << " (" << stop_reason
                      << ") -- index now in corrupted state; restart with --reindex"
                      << std::endl;
            MarkCorrupted("sync: best block could not be resolved");
            return;
        }

        case SyncStep::Kind::Bail:
            // R6: stop here. m_last_height is NOT advanced; m_synced stays
            // false, and (panel pack 1) the stop is recorded durably with its
            // reason, so getindexinfo says why and not just `synced:false`.
            std::cerr << "[txindex] reindex: " << step.detail << std::endl;
            RecordSyncStopWith([&] { return "sync bailed: " + step.detail; });
            return;

        case SyncStep::Kind::Rewind:
            if (!Rewind(step.rewind, step.fork_hash)) {
                if (m_interrupt.load()) return;
                std::cerr << "[txindex] reindex: failed to rewind to fork at height "
                          << step.fork_height
                          << " -- index now in corrupted state; restart with --reindex"
                          << std::endl;
                MarkCorrupted("sync: rewind to the fork failed");
                return;
            }
            continue;   // re-resolve from the fork under a fresh hold

        case SyncStep::Kind::AtTip: {
            // AC-5 seam: the window between the unlocked "at tip" observation
            // and the locked re-check.
            if (tx_index_test_hooks::g_pause_before_locked_recheck.load(std::memory_order_relaxed)) {
                PauseWhile(tx_index_test_hooks::g_pause_reached_recheck, m_interrupt, [] {
                    return tx_index_test_hooks::g_pause_before_locked_recheck.load(
                        std::memory_order_relaxed);
                });
                if (m_interrupt.load()) return;
            }

            // Upstream: "It is important for cs_main to be locked while
            // setting m_synced = true, otherwise a new block could be
            // attached while m_synced is still false, and it would not be
            // indexed." The connect callback reads m_synced under the same
            // cs_main (ConnectTip holds it), so the two are serialised: a
            // block connected before this hold is seen by the re-check; one
            // connected after it sees m_synced == true.
            CChainState::MainLockGuard cs(g_chainstate);
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                best_height = m_last_height.load();
                best_hash = m_best_hash;
            }
            const SyncStep again = NextSyncStep(best_hash, best_height);
            if (again.kind == SyncStep::Kind::AtTip) {
                // Panel pack 2 finding 3: never latch synced on a dropped
                // wiring -- fail closed with a named, persisted reason.
                // Under cs_main, so no Cleanup can interleave with the read.
                if (const char* fault = ChainCallbackWiringFault()) {
                    std::cerr << "[txindex] reindex reached the tip but " << fault
                              << " -- index now in corrupted state; restart rebuilds it"
                              << std::endl;
                    MarkCorrupted(fault);
                    tx_index_test_hooks::g_wiring_guard_trips.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                std::cout << "[txindex] indexed " << best_height
                          << "/" << best_height << " blocks (sync complete)"
                          << std::endl;
                // Panel pack 1: a sync that reaches the tip retires a
                // recorded stop. Panel fold 4 (item 12): HERE, after the
                // LOCKED re-check has confirmed "at tip" -- it used to run
                // on the UNLOCKED observation above, so a stop reason could
                // be retired on an observation this re-check then refuted
                // (the loop continues, the stop stays true, and the record
                // that said why is gone). Still BEFORE the m_synced store,
                // whose INVARIANT below is that nothing may follow it.
                // cs_main -> m_mutex is the edge every callback already
                // creates; ClearSyncStop returns without I/O when there is
                // no record, which is the common case.
                ClearSyncStop();
                // INVARIANT (fold r2 LOW-8): this is the ONLY m_synced=true
                // store, and NOTHING may follow it in this function --
                // ResumeSyncFromCallback joins this thread (under the
                // callback's cs_main) on the promise that after this line
                // the thread only returns; anything here that took m_mutex
                // would self-deadlock the joiner, anything slow would stall
                // validation.
                m_synced.store(true);
                return;
            }
            // The chain moved between the two looks: loop and act on it
            // (the guard releases at the end of this scope).
            continue;
        }

        case SyncStep::Kind::Next:
            break;
        }

        // One block picked: write it. m_chain_db reads are independent of
        // both locks; WriteBlock takes m_mutex itself.
        tx_index_test_hooks::g_walk_iteration_count.fetch_add(1, std::memory_order_relaxed);

        // AC-6 seam: the window between the pick and the write.
        if (tx_index_test_hooks::g_pause_before_write_at_height.load(std::memory_order_relaxed) == step.next_height) {
            const int h = step.next_height;
            PauseWhile(tx_index_test_hooks::g_pause_reached_write, m_interrupt, [h] {
                return tx_index_test_hooks::g_pause_before_write_at_height.load(
                           std::memory_order_relaxed) == h;
            });
            if (m_interrupt.load()) return;
        }

        CBlock block;
        if (!m_chain_db->ReadBlock(step.next_hash, block)) {
            // Upstream FatalErrors ("Failed to read block from disk"). The
            // pointer walk cannot skip a block — the best block would no
            // longer be the parent of the next — so stop with m_synced
            // false; the index stays consistent up to its best block.
            std::cerr << "[txindex] reindex: failed to read block "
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

        // PR-7G R4: a WriteBlock failure during reindex is unrecoverable
        // for THIS walk pass — the local meta is now inconsistent with
        // the writer's intent. Stop without setting m_synced=true so
        // operators detect via `IsSynced()` polling that the index is
        // not fully built. (Under the callback gating, a C1 same-height
        // no-op is impossible during reindex because live callbacks are
        // gated off — so a `false` return here is always a real disk error.)
        if (!WriteBlock(block, step.next_height, step.next_hash)) {
            std::cerr << "[txindex] reindex: WriteBlock failed at height "
                      << step.next_height << "; stopping (m_synced stays false)"
                      << std::endl;
            RecordSyncStopWith([&] {
                return "WriteBlock failed at height " + std::to_string(step.next_height);
            });
            return;
        }

        if ((step.next_height % 1000) == 0) {
            std::cout << "[txindex] indexed " << step.next_height
                      << "/" << step.tip_height << " blocks" << std::endl;
        }
    }
} catch (const std::exception& e) {
    // Panel fold 4 (item 4). Every RAII scope above (MainLockGuard,
    // lock_guard, EpochPointerHold) has already run its destructor by the
    // time this handler does, so cs_main and m_mutex are released here.
    // RecordSyncStopWith builds the reason INSIDE its own try and is
    // noexcept, so a second throw -- the likely case when the first was
    // bad_alloc -- cannot escape either.
    tx_index_test_hooks::g_sync_loop_throws_caught.fetch_add(1, std::memory_order_relaxed);
    RecordSyncStopWith([&] {
        return std::string("the sync thread stopped on an exception: ") + e.what();
    });
} catch (...) {
    tx_index_test_hooks::g_sync_loop_throws_caught.fetch_add(1, std::memory_order_relaxed);
    RecordSyncStopWith([] {
        return std::string("the sync thread stopped on a non-standard exception");
    });
}

// Port of BaseIndex::BlockConnected. Fires with cs_main HELD by ConnectTip
// (recursive); the MainLockGuard below makes that explicit and makes a
// direct call from a test safe. Order of checks is upstream's:
//   1. gate on m_synced (the sync thread is the sole writer until then);
//   2. the new block must connect to an ancestor of the index's best block;
//   3. if the best block is not the new block's parent, rewind to the parent;
//   4. write the block and advance the best block.
//
// Panel fold 4 (item 4): a FUNCTION-TRY-BLOCK. This runs INSIDE ConnectTip
// with cs_main held; an exception leaving it unwinds through the middle of
// chain activation, which is a far worse outcome than any index failure.
// The body allocates (the rewind list, every log line's GetHex()/substr,
// MarkCorrupted's marker, the respawn), so the boundary is not theoretical.
// The handler FAILS CLOSED -- after a throw this index cannot say whether
// its write landed, and a rebuild is recoverable where serving a wrong
// record is not.
void CTxIndex::BlockConnected(const CBlock& block, int height, const uint256& block_hash) try {
    if (!m_synced.load()) {
        return;
    }
    if (m_corrupted.load()) {
        // Never build on records the index cannot vouch for.
        return;
    }
    if (tx_index_test_hooks::g_force_callback_throw.load(std::memory_order_relaxed) == 1) {
        throw std::bad_alloc();   // panel fold 4 (item 4) seam
    }

    {
        CChainState::MainLockGuard cs(g_chainstate);

        int best_height = -1;
        uint256 best_hash;
        {
            // cs_main -> m_mutex: the edge every callback already creates.
            std::lock_guard<std::mutex> lock(m_mutex);
            best_height = m_last_height.load();
            best_hash = m_best_hash;
        }

        if (best_height < 0) {
            if (height != 0) {
                std::cerr << "[txindex] first block connected is not the genesis block "
                          << "(height=" << height << ") -- index now in corrupted "
                          << "state; restart with --reindex" << std::endl;
                MarkCorrupted("BlockConnected: first block is not genesis");
                return;
            }
        } else {
            EpochPointerHold hold;
            const CBlockIndex* pbest = g_chainstate.GetBlockIndex(best_hash);
            if (pbest == nullptr) {
                std::cerr << "[txindex] best block " << best_hash.GetHex().substr(0, 16)
                          << "... (height " << best_height << ") is not in the block "
                          << "index -- index now in corrupted state; restart with "
                          << "--reindex" << std::endl;
                MarkCorrupted("BlockConnected: best block could not be resolved");
                return;
            }
            const CBlockIndex* pindex = g_chainstate.GetBlockIndex(block_hash);
            if (pindex == nullptr) {
                std::cerr << "[txindex] connected block " << block_hash.GetHex().substr(0, 16)
                          << "... (height " << height << ") is not in the block "
                          << "index -- index now in corrupted state; restart with "
                          << "--reindex" << std::endl;
                MarkCorrupted("BlockConnected: connected block could not be resolved");
                return;
            }
            // Ensure the block connects to an ancestor of the current best
            // block. Upstream logs a warning and lets its notification queue
            // clear; Dilithion's callbacks are synchronous, so there is no
            // backlog to wait for — a block that does not extend the index's
            // chain means the index is behind a chain it cannot rewind onto.
            // Fail closed. (Fold r1 MEDIUM-4: the one reachable predecessor
            // of this state, a failed callback write, now marks the index
            // corrupt at the write itself, so this line names the true cause
            // when it fires.)
            if (pbest->GetAncestor(height - 1) != pindex->pprev) {
                std::cerr << "[txindex] block " << block_hash.GetHex().substr(0, 16)
                          << "... (height " << height << ") does not connect to an "
                          << "ancestor of the index's best chain (best "
                          << best_hash.GetHex().substr(0, 16) << "..., height "
                          << best_height << ") -- not updating index; index now in "
                          << "corrupted state; restart with --reindex" << std::endl;
                MarkCorrupted("BlockConnected: block does not connect to the index's chain");
                return;
            }
            if (pbest != pindex->pprev) {
                // The backstop: a reorg whose disconnects this index did not
                // erase (the plan keeps the disconnect callback as the fast
                // path; this is what makes it optional for correctness).
                //
                // HIGH-1 (fold r1). This callback runs INSIDE ConnectTip under
                // ActivateBestChain's cs_main (chain.cpp:4671-4679; the
                // recursive MainLockGuard above only nests). Upstream's
                // BlockConnected (upstream_ref/base.cpp:344-395) is a
                // CValidationInterface callback: it is queued by
                // RegisterValidationInterface (base.cpp:118) and run by the
                // scheduler thread WITHOUT cs_main (base.cpp:460 drains that
                // queue), so upstream's Rewind here never holds the chain
                // lock. Ours would, and Rewind is one ReadBlock plus one
                // WriteBatch PER BLOCK with no depth bound -- a stall on the
                // hottest lock in the process. So: ONE block is unwound in
                // place (the same cost the disconnect callback already pays
                // under cs_main for a one-block reorg); anything deeper is
                // handed to the sync thread, which rewinds outside cs_main
                // (SyncLoop, Kind::Rewind) and re-latches m_synced under it.
                // That is upstream's effective behaviour: the callback
                // never blocks validation on index I/O.
                RewindList list;
                for (const CBlockIndex* p = pbest; p != pindex->pprev; p = p->pprev) {
                    list.emplace_back(p->GetBlockHash(), p->nHeight);
                }
                const uint256 parent_hash = pindex->pprev ? pindex->pprev->GetBlockHash()
                                                          : uint256();
                if (list.size() == 1) {
                    tx_index_test_hooks::g_connect_rewind_erases.fetch_add(
                        list.size(), std::memory_order_relaxed);
                    if (!Rewind(list, parent_hash)) {
                        // Panel fold 4 (item 5): an INTERRUPT is not
                        // corruption. Rewind returns false on m_interrupt at
                        // every one of its checks, so a shutdown racing a
                        // one-block reorg used to persist a corruption
                        // marker -- an fsync, and DestroyDB if that fsync
                        // fails -- on a perfectly healthy index, costing a
                        // full rebuild on the next start. The siblings
                        // already discriminate (SyncLoop's Kind::Rewind and
                        // BestUnresolved arms, and Init's "interrupted"
                        // branch); this one did not. The index is left
                        // unsynced at its persisted best block, which the
                        // next start resumes from.
                        if (m_interrupt.load()) {
                            m_synced.store(false);
                            return;
                        }
                        std::cerr << "[txindex] failed to rewind to the parent of block "
                                  << block_hash.GetHex().substr(0, 16) << "... (height "
                                  << height << ") -- index now in corrupted state; "
                                  << "restart with --reindex" << std::endl;
                        MarkCorrupted("BlockConnected: one-block rewind failed");
                        return;
                    }
                } else {
                    std::cout << "[txindex] block " << block_hash.GetHex().substr(0, 16)
                              << "... (height " << height << ") needs a " << list.size()
                              << "-block rewind (index best "
                              << best_hash.GetHex().substr(0, 16) << "..., height "
                              << best_height << "); handing it to the sync thread"
                              << std::endl;
                    tx_index_test_hooks::g_connect_handoffs.fetch_add(1, std::memory_order_relaxed);
                    ResumeSyncFromCallback();
                    return;
                }
            }
        }
    }

    // Fold r1 (MEDIUM-4): a failed callback write IS the corruption event.
    // The index is now one block behind a chain it cannot catch up with from
    // this path (every later callback would fail the ancestor check above),
    // so say so here, under the true cause, rather than two events later.
    if (!WriteBlock(block, height, block_hash)) {
        std::cerr << "[txindex] WriteBlock failed at height " << height
                  << " (hash " << block_hash.GetHex().substr(0, 16) << "...) "
                  << "-- index now in corrupted state; restart with --reindex" << std::endl;
        MarkCorrupted("BlockConnected: WriteBlock failed");
    }
} catch (...) {
    // NOTHING leaves this function into ConnectTip. Every log and mark below
    // is itself wrapped, because the first throw was probably bad_alloc and
    // the second would be too; the counter is the one thing that cannot
    // throw, so it goes first.
    tx_index_test_hooks::g_callback_throws_caught.fetch_add(1, std::memory_order_relaxed);
    try {
        m_synced.store(false);
        MarkCorrupted("BlockConnected: an exception escaped the callback");
        std::cerr << "[txindex] an exception escaped BlockConnected; the index is marked "
                  << "corrupt (rebuilt on the next start) rather than unwound into "
                  << "ConnectTip" << std::endl;
    } catch (...) {
        std::fputs("[txindex] an exception escaped BlockConnected and could not be "
                   "reported; the index is unsynced\n", stderr);
    }
}

// Fold r2 (HIGH-1): m_sync_thread has TWO joiners -- Stop() and this -- so
// the hand-off must be a proper handshake, not a check-then-act. The pair
// is Dekker-shaped on two seq_cst atomics: this side PUBLISHES m_starting
// and only then re-reads m_interrupt; Stop() STORES m_interrupt and only
// then spins on m_starting. Whichever order the two threads interleave in,
// at least one of them sees the other's write: either Stop spins until this
// side is done (and then joins whatever it spawned, which exits at once on
// m_interrupt), or this side sees the interrupt and declines. Stop() is
// deliberately NOT given m_mutex around its join (the joinee takes m_mutex
// in WriteBlock/EraseBlock; that would turn UB into a deadlock), and the
// join here is NOT under m_mutex either.
//
// Fold r2 (MEDIUM-2): std::thread's constructor throws std::system_error
// under thread/fd pressure; on this path that would unwind out of
// BlockConnected into ConnectTip mid-reorg with cs_main held. Caught here:
// the index stays unsynced (every callback no-ops), which is the correct
// degradation -- a restart resumes from the persisted best block.
//
// Panel fold 4 (item 2): DECIDE FIRST, then clear m_synced -- the shape
// StartBackgroundSync already has. The clear used to be the very first
// statement, so the three DECLINES below returned having unlatched an index
// that nothing was going to sync and with no reason recorded anywhere: an
// unsynced index, no spawner, no sync-stop record, and getindexinfo saying
// only `synced:false`. Now the m_starting decline leaves the latch alone
// (the spawner that owns it clears it), and the two declines that really do
// leave this index behind -- a Stop() in flight, and the unreachable
// spawn-after-Stop guard -- clear it AND record why, so the stop is visible
// and durable like every other one.
void CTxIndex::ResumeSyncFromCallback() {
    if (m_starting.exchange(true)) {
        // A concurrent Start/Resume holds the spawn latch. COORD ruling on
        // panel fold 4 item 2: UNLATCH HERE TOO. Leaving m_synced alone
        // assumed the latch holder would sync -- but the holder can DECLINE,
        // and with the declines above no longer clearing the latch a decline
        // CHAIN is reachable: a Start claims the latch and declines because a
        // Stop is in flight, this Resume sees the busy latch and declines as
        // well, and NOBODY spawns. Stop() never clears m_synced, so the index
        // would go on reporting synced while its best block sits on an
        // abandoned branch -- every later callback taking the synced fast
        // path. That is the failure item 2 names, one step along. The
        // invariant is "not synced until a walker says so".
        //
        // The reason is recorded as well, because this call cannot tell
        // whether the holder will spawn or decline. It is self-retiring: a
        // sync that does reach the tip calls ClearSyncStop there (SyncLoop's
        // AtTip arm), so a holder that really does run erases it.
        m_synced.store(false);
        tx_index_test_hooks::g_respawns_declined_busy_latch.fetch_add(1, std::memory_order_relaxed);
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
            tx_index_test_hooks::g_respawns_declined.fetch_add(1, std::memory_order_relaxed);
            // The index IS behind (a deep reorg was handed to a sync thread
            // that will not be respawned) and no later callback may build on
            // it: unlatch, and say so durably.
            m_synced.store(false);
            RecordSyncStopWith([] {
                return std::string("a deep reorg needed a sync-thread respawn, but a shutdown "
                                   "was already in flight; the index stops here (unsynced) and "
                                   "resumes on restart");
            });
            return;
        }
        if (tx_index_test_hooks::g_pause_in_resume_before_join.load(std::memory_order_relaxed)) {
            PauseWhile(tx_index_test_hooks::g_pause_reached_resume, m_interrupt, [] {
                return tx_index_test_hooks::g_pause_in_resume_before_join.load(std::memory_order_relaxed);
            });
        }
        if (m_stop_returned.load()) {
            // Structural assertion kept as a production guard: with the
            // handshake above this is unreachable (Stop cannot return while
            // the gate is published). Spawning here would construct a thread
            // on an object whose destructor may be running.
            tx_index_test_hooks::g_spawn_after_stop.fetch_add(1, std::memory_order_relaxed);
            std::cerr << "[txindex] refused to respawn the sync thread after Stop() returned"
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
        if (tx_index_test_hooks::g_force_resume_throw_site.load(std::memory_order_relaxed) == 1) {
            throw std::runtime_error("forced throw (test) before the join");
        }
        if (previous.joinable()) {
            // The previous sync thread stored m_synced=true under cs_main and
            // released it before this callback could run under the same lock,
            // so it is only tearing down: the join is O(thread exit) -- see the
            // INVARIANT at SyncLoop's m_synced store.
            previous.join();
        }
        if (tx_index_test_hooks::g_force_resume_throw_site.load(std::memory_order_relaxed) == 2) {
            throw std::runtime_error("forced throw (test) after the join");
        }
        if (tx_index_test_hooks::g_force_respawn_failure.load(std::memory_order_relaxed)) {
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                    "forced respawn failure (test)");
        }
        {
            std::thread fresh(&CTxIndex::SyncLoop, this);
            std::lock_guard<std::mutex> lock(m_mutex);
            m_sync_thread = std::move(fresh);
        }
        spawned = true;
        tx_index_test_hooks::g_respawns.fetch_add(1, std::memory_order_relaxed);
        if (tx_index_test_hooks::g_force_resume_throw_site.load(std::memory_order_relaxed) == 3) {
            throw std::runtime_error("forced throw (test) at the epoch declaration");
        }
        // D-2: declare AFTER the spawn succeeds. LOW-6: the spawned thread
        // checkpoints BEFORE its interrupt check, so declared == registered
        // even if Stop() interrupts it at once.
        g_chainstate.DeclareEpochParticipant("txindex-sync");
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
            std::cerr << "[txindex] respawned the sync thread but could not complete the "
                      << "hand-off (" << e.what() << "); the new sync thread is running "
                      << "and re-syncs the index (it is not stopped here)" << std::endl;
        } else {
            std::cerr << "[txindex] could not respawn the sync thread (" << e.what()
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
        tx_index_test_hooks::g_condemned_handles.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    void* heap = tx_index_test_hooks::g_force_condemn_alloc_failure.load(std::memory_order_relaxed)
                     ? nullptr : std::malloc(sizeof(std::thread));
    if (heap == nullptr) return false;
    ::new (heap) std::thread(std::move(t));
    tx_index_test_hooks::g_condemned_handles.fetch_add(1, std::memory_order_relaxed);
    return true;
}
}  // namespace

namespace tx_index_test_hooks {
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
void CTxIndex::JoinOrCondemn(std::thread& t, const char* where) noexcept {
    if (!t.joinable()) return;
    try {
        if (tx_index_test_hooks::g_force_join_throw.load(std::memory_order_relaxed)) {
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
            std::cerr << "[txindex] " << where << ": join of the sync thread threw (" << e.what()
                      << "); the index is marked corrupt (rebuilt on the next start); the "
                      << "handle is abandoned un-joined, never detached" << std::endl;
            if (!parked) {
                std::cerr << "[txindex] " << where << ": the un-joinable handle could not be "
                          << "parked (every slot used, allocation failed); the process "
                          << "terminates when it is destroyed" << std::endl;
            }
        } catch (...) {}
    } catch (...) {
        const bool parked = ParkCondemnedHandle(t);
        try {
            MarkCorrupted("sync thread join failed");
            std::cerr << "[txindex] " << where << ": join of the sync thread threw a non-standard "
                      << "exception; the index is marked corrupt"
                      << (parked ? "" : "; the handle could not be parked") << std::endl;
        } catch (...) {}
    }
}

// Set the sticky flag and PERSIST the marker, so a restart wipes instead of
// resuming from records the index has declared it cannot vouch for.
//
// Panel pack 1 @ 5baec85e (MEDIUM): the marker Put used to fail with a log
// line only ("a restart will resume from the persisted best block") -- on a
// full disk, exactly the records the index had just declared untrustworthy
// were served again after a restart. Now it FAILS CLOSED: if the marker
// cannot be written, the index database is closed and DESTROYED
// (leveldb::DestroyDB deletes files; it needs no free space, which is the
// case that matters). That is the end state the marker would have produced
// -- the next start finds no index and rebuilds it -- reached one restart
// early. What is lost: the durable last-wipe record, and the N2 exemption a
// marker wipe earns, so the next start requires -reindex (loud, not silent).
// If even DestroyDB fails, the operator line says to delete the directory.
// In this process the index is gone at once: FindTx / WriteBlock / EraseBlock
// see no DB, IsCorrupted() is true, and the RPC fast path skips it.
//
// Every m_db user now holds m_mutex (FindTx, WriteBlock, EraseBlock, the
// sync-stop record, this), so closing the DB here cannot race a reader;
// WipeIndex and Init's own reads run before any thread or callback exists.
void CTxIndex::MarkCorrupted(const char* why) {
    std::lock_guard<std::mutex> lock(m_mutex);
    MarkCorruptedLocked(why);
}

// Panel fold 4 (item 7), two orderings inside this function:
//
//  (a) The DURABLE marker is written FIRST and the in-memory flag stored
//      after it. The flag used to be stored first, so a crash in the window
//      between the two left a process that had declared itself corrupt and a
//      DISK that had not -- the next start resumed from exactly the records
//      the marker exists to condemn. The reverse window (marker on disk,
//      flag not yet set) costs at most one unnecessary wipe at the next
//      start, and is invisible in-process: every m_db user holds m_mutex,
//      which this function's callers already hold, so no reader can observe
//      the gap.
//
//  (b) NOTHING ALLOCATES between closing the DB and DestroyDB. The
//      empty-path guard took its target by value -- a std::string copy of
//      m_datadir, made AFTER m_db.reset() -- so a bad_alloc there left the
//      DB closed, no marker on disk and no destroy: the exact end state the
//      fail-closed path exists to prevent, reached by the fail-closed path
//      itself. The target is now bound by REFERENCE to one of two lvalues,
//      which allocates nothing.
void CTxIndex::MarkCorruptedLocked(const char* why) {
    if (!m_db) {
        m_corrupted.store(true);
        return;
    }
    // Panel 16b8b807 (L2): the marker Put is SYNCED. An unsynced Put that
    // "succeeds" sits in the OS page cache; a crash before it reaches the
    // disk loses it, and the next start resumes from the very records the
    // marker condemned -- the one case the marker exists for. The records
    // themselves are written unsynced (a lost tail is re-derived by the
    // sync); the marker is not re-derivable, so it pays for an fsync.
    leveldb::WriteOptions marker_options;
    marker_options.sync = true;
    tx_index_test_hooks::g_marker_write_synced.store(marker_options.sync ? 1 : 0,
                                                     std::memory_order_relaxed);
    tx_index_test_hooks::g_marker_flag_at_put.store(m_corrupted.load() ? 1 : 0,
                                                   std::memory_order_relaxed);
    const leveldb::Status s =
        tx_index_test_hooks::g_force_marker_write_failure.load(std::memory_order_relaxed)
            ? leveldb::Status::IOError("forced corruption-marker write failure (test)")
            : m_db->Put(marker_options,
                        leveldb::Slice(CORRUPT_KEY.data(), CORRUPT_KEY.size()),
                        leveldb::Slice(why, std::strlen(why)));
    m_corrupted.store(true);   // (a): the disk is told first
    if (s.ok()) return;
    tx_index_test_hooks::g_marker_write_failures.fetch_add(1, std::memory_order_relaxed);
    std::cerr << "[txindex] could not persist the corruption marker (" << s.ToString()
              << ") -- a restart would resume from records this index has declared it "
              << "cannot vouch for; destroying the index database at " << m_datadir
              << " instead (the next start rebuilds it and requires -reindex)" << std::endl;
    // Panel 16b8b807 (R6): never hand DestroyDB an empty path. Init sets
    // m_datadir before the DB exists, so this is unreachable today (COORD
    // measured, row INDEX-DESTROYDB-HAS-NO-EMPTY-PATH-GUARD); an empty
    // target would resolve against the filesystem root / working directory
    // instead of the index. Fail closed without it: the DB is closed, the
    // flag stays set, and the operator is told what to delete.
    //
    // (b): a const reference to one of two LVALUES -- no copy, no
    // allocation, nothing that can throw -- so the close below and the
    // DestroyDB after it are separated by nothing.
    static const std::string kUnknownPath;
    const bool force_empty_path =
        tx_index_test_hooks::g_force_empty_destroy_path.load(std::memory_order_relaxed);
    const std::string& destroy_target = force_empty_path ? kUnknownPath : m_datadir;
    m_db.reset();
    if (destroy_target.empty()) {
        std::cerr << "[txindex] the index database path is unknown (empty); refusing to call "
                  << "DestroyDB on it. DELETE the txindex directory (<datadir>/indexes/txindex) "
                  << "BEFORE RESTARTING -- otherwise the next start resumes from untrustworthy "
                  << "records" << std::endl;
        return;
    }
    tx_index_test_hooks::g_destroydb_calls.fetch_add(1, std::memory_order_relaxed);
    const leveldb::Status d = leveldb::DestroyDB(destroy_target, leveldb::Options());
    if (!d.ok()) {
        std::cerr << "[txindex] could not destroy the index database either (" << d.ToString()
                  << "); DELETE " << m_datadir << " BEFORE RESTARTING -- otherwise the next "
                  << "start resumes from untrustworthy records" << std::endl;
    }
}

// The disconnect callback (Dilithion's own; upstream has none and relies on
// Rewind in BlockConnected). Kept as the fast path for the common one-block
// reorg. EraseBlock is idempotent on a height mismatch (C1), so
// this path and Rewind cannot double-erase.
// Panel fold 4 (item 4): same boundary as BlockConnected -- this one runs
// inside DisconnectTip, also under cs_main.
void CTxIndex::BlockDisconnected(const CBlock& block, int height, const uint256& block_hash) try {
    if (!m_synced.load()) {
        return;
    }
    if (m_corrupted.load()) {
        // Same posture as BlockConnected (fold r1, MEDIUM-3).
        return;
    }
    if (tx_index_test_hooks::g_force_callback_throw.load(std::memory_order_relaxed) == 2) {
        throw std::bad_alloc();   // panel fold 4 (item 4) seam
    }
    if (!EraseBlock(block, height, block_hash)) {
        std::cerr << "[txindex] EraseBlock failed at height " << height
                  << " (hash " << block_hash.GetHex().substr(0, 16) << "...) "
                  << "-- index may contain stale entries" << std::endl;
    }
} catch (...) {
    tx_index_test_hooks::g_callback_throws_caught.fetch_add(1, std::memory_order_relaxed);
    try {
        m_synced.store(false);
        MarkCorrupted("BlockDisconnected: an exception escaped the callback");
        std::cerr << "[txindex] an exception escaped BlockDisconnected; the index is marked "
                  << "corrupt (rebuilt on the next start) rather than unwound into "
                  << "DisconnectTip" << std::endl;
    } catch (...) {
        std::fputs("[txindex] an exception escaped BlockDisconnected and could not be "
                   "reported; the index is unsynced\n", stderr);
    }
}

void CTxIndex::RegisterChainCallbacks(CChainState& chainstate) {
    // Fold r1 (LOW-10): registered once per process. A second registration
    // would be net-correct but would erase-and-rewrite every connected block
    // and log a one-block "rewound" line that reads as a phantom reorg.
    // NOTE: CChainState::Cleanup() clears every registered callback
    // (chain.cpp, Cleanup); it runs during chainstate LOAD, before the index
    // wiring in both node mains. A Cleanup after this call is no longer
    // silent: each lambda owns a liveness token, and the index refuses to
    // report synced/healthy once the tokens are gone (ChainCallbackWiringFault,
    // panel pack 2 finding 3).
    if (s_registration_claimed.exchange(true)) return;   // once per process
    // Panel fold 4 (item 6): the once-latch is claimed BEFORE the two
    // registrations, and either of them can throw (make_shared, and the
    // chainstate's own callback vector growing). The published flag then
    // stayed false while the latch stayed claimed, so nobody registered
    // again AND the wiring guard read "never registered" = no fault: a
    // permanent, silent half-wiring on an index that keeps answering.
    //
    // Unclaiming is NOT the fix. If the FIRST registration succeeded, its
    // token is already owned by the chainstate and a retry would register a
    // SECOND connect callback on top of it -- every block indexed twice, and
    // the liveness count wrong forever. So: both tokens are made before
    // either registration (a token allocation failure then registers
    // nothing), and a throw records a NAMED, permanent fault that
    // ChainCallbackWiringFault reports, which makes the index refuse to
    // report synced and makes IsCorrupted() true. The exception is rethrown:
    // the caller is a node main at startup, and this is not a condition to
    // continue past quietly.
    try {
        auto connect_token = std::make_shared<CallbackLivenessToken>();
        auto disconnect_token = std::make_shared<CallbackLivenessToken>();
        chainstate.RegisterBlockConnectCallback(
            [token = std::move(connect_token)](const CBlock& b, int h, const uint256& hh) {
                // v4.6.0 lane A (A2): read the global ONCE and call inside ONE
                // cs_main hold -- recursive, the firing site (ConnectTip)
                // already holds it, so this adds no lock edge.
                // ReleaseTxIndexGlobal() detaches the global under this same
                // lock, so the object cannot be destroyed while this call is
                // inside it.
                CChainState::MainLockGuard cs(g_chainstate);
                if (CTxIndex* idx = g_tx_index.get()) idx->BlockConnected(b, h, hh);
            });
        if (tx_index_test_hooks::g_force_second_registration_throw.load(std::memory_order_relaxed)) {
            throw std::bad_alloc();
        }
        chainstate.RegisterBlockDisconnectCallback(
            [token = std::move(disconnect_token)](const CBlock& b, int h, const uint256& hh) {
                CChainState::MainLockGuard cs(g_chainstate);   // as the connect lambda
                if (CTxIndex* idx = g_tx_index.get()) idx->BlockDisconnected(b, h, hh);
            });
    } catch (...) {
        s_registration_failed.store(true);
        tx_index_test_hooks::g_registration_faults.fetch_add(1, std::memory_order_relaxed);
        std::cerr << "[txindex] registering the chain callbacks threw; the index is "
                  << "permanently half-wired and reports itself unusable" << std::endl;
        throw;
    }
    // Published only once BOTH tokens exist, so the guard never sees a
    // half-made wiring as a dropped one.
    s_callbacks_registered.store(true);
}

// v4.6.0 lane A (A2), register row INDEX-CALLBACK-LAMBDA-READS-GLOBAL-UNIQUE-
// PTR-UNSYNCHRONISED-AT-SHUTDOWN. Detach under cs_main, destroy outside it.
// The contract is on the declaration (tx_index.h).
//
// Firing-site census (read-only, src/consensus/chain.cpp @ e7d95ee5): both
// callback loops (ConnectTip's and DisconnectTip's) run with cs_main held by
// every production caller -- ActivateBestChain (lock at function scope),
// ActivateBestChainStep (function scope) and DisconnectToHeight (which drops
// the lock only BETWEEN batches, never around a DisconnectTip). The lambdas
// take it again anyway (recursive), so the exclusion below does not depend on
// that census staying true.
void ReleaseTxIndexGlobal() noexcept {
    std::unique_ptr<CTxIndex> owned;
    {
        CChainState::MainLockGuard cs(g_chainstate);
        // No callback is inside the index now, and every later one reads null.
        owned = std::move(g_tx_index);
    }
    owned.reset();   // ~CTxIndex: Stop() joins the sync thread, which takes
                     // cs_main each step -- so NOT under the lock above
}

void CTxIndex::Interrupt() {
    m_interrupt.store(true);
}

void CTxIndex::Stop() {
    // Fold r3: "a Stop is in flight" == m_interrupt && !m_stop_returned; the
    // spawners read that pair after publishing m_starting (see
    // StartBackgroundSync). Clear the returned-latch FIRST, then interrupt.
    m_stop_returned.store(false);
    m_interrupt.store(true);
    tx_index_test_hooks::g_stop_entered.fetch_add(1);   // test seam: Stop is now in flight
    // SEC-MD-1: wait for any in-progress StartBackgroundSync to finish
    // assigning m_sync_thread before checking joinable(). Without this,
    // a Stop racing a Start could observe joinable()==false during the
    // brief window between m_mutex release and m_sync_thread assignment,
    // skip the join, and leak an unjoined thread.
    while (m_starting.load()) {
        std::this_thread::yield();
    }
    // Fold r4 (MEDIUM-1 r4 / R4-1): re-assert the interrupt AFTER the spin.
    // A Start that read "no Stop in flight" BEFORE the store above, then
    // cleared the latches and spawned while this Stop was spinning, has
    // just released the gate with m_interrupt == false: without this store
    // the join below would wait for a FULL sync (Start's decision read and
    // its clears are not atomic). Once the gate is clear no spawner can
    // clear the interrupt again -- both read `m_interrupt && !m_stop_returned`
    // after publishing, and m_stop_returned stays false until the last
    // line -- so from here the order in which Start and Stop began is
    // irrelevant: the thread sees the interrupt at its next check.
    m_interrupt.store(true);
    // N-1 (fold r2): move the handle out under m_mutex, join OUTSIDE it (the
    // joinee takes m_mutex in WriteBlock/EraseBlock) -- one joiner per handle.
    std::thread t;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        t = std::move(m_sync_thread);
    }
    JoinOrCondemn(t, "Stop");   // LOW-2 (r4): joined, never detached
    m_stop_returned.store(true);
}

void CTxIndex::IncrementMismatches() {
    m_mismatches_observed.fetch_add(1, std::memory_order_relaxed);
}

uint64_t CTxIndex::MismatchCount() const {
    return m_mismatches_observed.load(std::memory_order_relaxed);
}
