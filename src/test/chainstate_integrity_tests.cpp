// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// v4.4 chainstate-integrity hardening — startup-walk regression tests.
//
// PURPOSE
// =======
// Validate CUTXOSet::VerifyUndoDataInRange returns:
//   - true  when every block in [fromHeight, toHeight] has a present, framed undo entry
//   - false (cause="missing")            when an in-window block has no undo entry
//   - false (cause="checksum_mismatch")  when an in-window block's entry has corrupted bytes
//   - true  when the corrupted/missing block is OUTSIDE [fromHeight, toHeight]
//
// HISTORY
// =======
// The 2026-04-25 incident on NYC + LDN exhibited the missing-undo-data corruption
// mode: chainstate had advanced past blocks whose undo entries were never durably
// written. UndoBlock could not disconnect them; reorg attempts failed; nodes
// crash-looped trying to reorg a chain they could not undo. v4.0.19 added
// CChainState::VerifyRecentUndoIntegrity (a fixed 100-block startup probe). v4.4
// generalises it to a rolling window from highest-checkpoint to tip via
// CUTXOSet::VerifyUndoDataInRange and adds SHA3-256 checksum verification that
// the v4.0.19 path lacked.

#include <node/utxo_set.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <node/block_index.h>
#include <node/chainstate_integrity_monitor.h>
#include <node/blockchain_storage.h>
#include <consensus/chain.h>
#include <consensus/validation.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <algorithm>
#include <leveldb/db.h>
#include <test/source_scan_helpers.h>

namespace {

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& tag) {
        std::random_device rd;
        std::ostringstream oss;
        oss << "dilithion-v44-integrity-" << tag << "-" << rd();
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

uint256 MakeBlockHash(int seed) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = static_cast<uint8_t>(seed & 0xFF);
    h.data[1] = static_cast<uint8_t>((seed >> 8) & 0xFF);
    h.data[31] = 0x42;  // sentinel — never produces an all-zero hash
    return h;
}

// Build a synthetic CBlockIndex chain of `count` blocks at heights 1..count.
// Returns the tip; chainOut owns the indices.
CBlockIndex* BuildSyntheticChain(int count,
                                 std::vector<std::unique_ptr<CBlockIndex>>& chainOut) {
    chainOut.clear();
    chainOut.reserve(count);
    for (int h = 1; h <= count; ++h) {
        auto pi = std::make_unique<CBlockIndex>();
        pi->nHeight = h;
        pi->phashBlock = MakeBlockHash(h);
        pi->pprev = (h > 1) ? chainOut.back().get() : nullptr;
        chainOut.push_back(std::move(pi));
    }
    return chainOut.back().get();
}

void WriteValidUndoForChain(CUTXOSet& utxo,
                            const std::vector<std::unique_ptr<CBlockIndex>>& chain) {
    for (const auto& pi : chain) {
        // Minimum-viable payload: 4-byte spentCount = 0. WriteFramedUndoForTesting
        // appends the SHA3-256 checksum so VerifyUndoChecksum returns Valid on read.
        std::vector<uint8_t> payload(4, 0);
        bool ok = utxo.WriteFramedUndoForTesting(pi->phashBlock, payload);
        assert(ok && "WriteFramedUndoForTesting must succeed");
    }
}

// =============================================================================
// Test 1: clean chainstate — every in-window block has a valid undo record,
// walk passes, no failure populated.
// =============================================================================
void test_integrity_passes_on_clean_chainstate() {
    std::cout << "  test_integrity_passes_on_clean_chainstate..." << std::flush;
    TempDir td("clean");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true) && "open clean utxo db");

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(100, chain);
    WriteValidUndoForChain(utxo, chain);

    UndoIntegrityFailure failure;
    bool ok = utxo.VerifyUndoDataInRange(tip, 1, 100, failure);
    assert(ok && "clean chain must verify");
    assert(failure.height == -1 && "no failure on clean chain");
    assert(failure.cause.empty() && "no cause on clean chain");

    std::cout << " OK\n";
}

// =============================================================================
// Test 2: missing undo — delete one in-window block's entry; walk fails with
// cause="missing", failure_out populated with the deleted height + hash.
// =============================================================================
void test_integrity_fails_on_missing_undo() {
    std::cout << "  test_integrity_fails_on_missing_undo..." << std::flush;
    TempDir td("missing");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true) && "open utxo db");

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(100, chain);
    WriteValidUndoForChain(utxo, chain);

    const uint256 victim = chain[49]->phashBlock;  // height 50 (chain[0] is height 1)
    assert(utxo.DeleteUndoForTesting(victim) && "delete undo entry");

    UndoIntegrityFailure failure;
    bool ok = utxo.VerifyUndoDataInRange(tip, 1, 100, failure);
    assert(!ok && "missing undo entry must surface as failure");
    assert(failure.height == 50 && "failure must be reported at the deleted height");
    assert(failure.blockHash == victim && "failure hash must match");
    assert(failure.cause == "missing" && "cause must be 'missing'");

    std::cout << " OK\n";
}

// =============================================================================
// Test 3: checksum corruption — flip one payload byte; walk fails with
// cause="checksum_mismatch".
// =============================================================================
void test_integrity_fails_on_checksum_corruption() {
    std::cout << "  test_integrity_fails_on_checksum_corruption..." << std::flush;
    TempDir td("corruption");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true) && "open utxo db");

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(100, chain);
    WriteValidUndoForChain(utxo, chain);

    const uint256 victim = chain[49]->phashBlock;  // height 50
    assert(utxo.CorruptUndoForTesting(victim) && "corrupt undo entry");

    UndoIntegrityFailure failure;
    bool ok = utxo.VerifyUndoDataInRange(tip, 1, 100, failure);
    assert(!ok && "corrupted undo entry must surface as failure");
    assert(failure.height == 50 && "failure must be reported at the corrupted height");
    assert(failure.blockHash == victim && "failure hash must match");
    assert(failure.cause == "checksum_mismatch" && "cause must be 'checksum_mismatch'");

    std::cout << " OK\n";
}

std::string ReadMarker(const std::filesystem::path& p) {
    std::ifstream in(p);
    if (!in.is_open()) return "";
    std::ostringstream oss;
    oss << in.rdbuf();
    std::string s = oss.str();
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}

// =============================================================================
// Test 4: window discipline — corrupt a block BELOW [fromHeight, toHeight]; walk
// must skip it and report success. Validates the "rolling window from
// highest_checkpoint+1 to tip" semantic.
// =============================================================================
void test_integrity_short_window_skips_below_checkpoint() {
    std::cout << "  test_integrity_short_window_skips_below_checkpoint..." << std::flush;
    TempDir td("window");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true) && "open utxo db");

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(100, chain);
    WriteValidUndoForChain(utxo, chain);

    // Delete the entry at height 30 (BELOW the [51, 100] verification window).
    const uint256 below_window = chain[29]->phashBlock;
    assert(utxo.DeleteUndoForTesting(below_window) && "delete below-window undo entry");

    UndoIntegrityFailure failure;
    bool ok = utxo.VerifyUndoDataInRange(tip, 51, 100, failure);
    assert(ok && "h=30 below window must not surface as failure");
    assert(failure.height == -1 && "no failure on in-window walk");
    assert(failure.cause.empty() && "no cause when window-bounded walk passes");

    std::cout << " OK\n";
}

// =============================================================================
// Periodic-monitor tests (Block 7)
// =============================================================================
// Exercise ChainstateIntegrityMonitor's RunOneCycleForTesting path plus the
// full snapshot → walk → revalidate sequence in the orphan-skip configuration
// that requires manual driving (mid-cycle tip swap is not exposed via a test
// hook on the monitor itself).

// =============================================================================
// Test 5: periodic monitor on a clean chain — single cycle returns true,
// running flag preserved, no marker file produced.
// =============================================================================
void test_periodic_monitor_passes_on_clean_chain() {
    std::cout << "  test_periodic_monitor_passes_on_clean_chain..." << std::flush;
    TempDir td("monitor-clean");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true));

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(100, chain);
    WriteValidUndoForChain(utxo, chain);

    CChainState cs;
    cs.SetUTXOSet(&utxo);
    cs.SetTipForTest(tip);

    std::atomic<bool> running{true};
    Dilithion::ChainstateIntegrityMonitor monitor(cs, utxo, td.str(), &running);

    bool result = monitor.RunOneCycleForTesting();
    assert(result && "clean chain cycle must return true");
    assert(running.load() && "running flag must NOT be flipped on clean chain");

    auto markerPath = std::filesystem::path(td.str()) / "auto_rebuild";
    assert(!std::filesystem::exists(markerPath) && "no marker on clean chain");

    std::cout << " OK\n";
}

// =============================================================================
// Test 6: periodic monitor against runtime corruption — corrupt one undo
// entry in the active-chain window, run one cycle, assert (a) cycle returns
// false (corruption confirmed), (b) marker file written with structured
// reason, (c) running flag flipped to false.
// =============================================================================
void test_periodic_monitor_fails_on_runtime_corruption() {
    std::cout << "  test_periodic_monitor_fails_on_runtime_corruption..." << std::flush;
    TempDir td("monitor-corrupt");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true));

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(100, chain);
    WriteValidUndoForChain(utxo, chain);

    // Corrupt block at h=80. Monitor's 500-block window covers all 100 blocks.
    const uint256 victim = chain[79]->phashBlock;
    assert(utxo.CorruptUndoForTesting(victim) && "corrupt undo entry");

    CChainState cs;
    cs.SetUTXOSet(&utxo);
    cs.SetTipForTest(tip);

    std::atomic<bool> running{true};
    Dilithion::ChainstateIntegrityMonitor monitor(cs, utxo, td.str(), &running);
    // Zero the retry backoff so the 3-attempt self-heal loop doesn't add 60s.
    // A checksum mismatch is reproducible, so it still fails all 3 attempts and
    // confirms corruption exactly as before the self-heal change.
    monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());

    bool result = monitor.RunOneCycleForTesting();
    assert(!result && "corrupted chain cycle must return false");
    assert(!running.load() && "running flag must be flipped on confirmed corruption");

    // ⚠️ EXPECTATION INVERTED 2026-09-09 — CON-11 class ruling. This is the
    // FIFTH test on this branch found pinning a contract the release deletes,
    // and the most consequential: it asserted that monitor-detected corruption
    // WRITES THE DATADIR-WIPE MARKER.
    //
    // A checksum mismatch or a missing undo key says this node's stored data is
    // damaged. It says nothing about any block being invalid. By design
    // that is a LOCAL fault, and a local fault may never destroy the
    // operator's chain — so the monitor now FAILS STOP and writes nothing.
    //
    // This site mattered disproportionately: it wrote the marker DIRECTLY,
    // consulting neither rebuild flag, so it was invisible to any fix aimed at
    // FlagChainRebuild and would have survived the class change unnoticed.
    auto markerPath = std::filesystem::path(td.str()) / "auto_rebuild";
    assert(!std::filesystem::exists(markerPath) &&
           "CON-11: monitor-detected corruption must NOT write the wipe marker — "
           "damaged local data is a fault on THIS NODE, not a verdict on a block, "
           "and the operator's chain is not the node's to destroy");

    assert(cs.IsActivationHalted() &&
           "CON-11: it must FAIL-STOP instead — the node stops advancing and says "
           "so, which is loud and recoverable where a wipe is neither");

    std::cout << " OK (fail-stop, no marker written)\n";
}

// =============================================================================
// Test 7: periodic monitor clean shutdown — Start() spawns worker, Stop()
// interrupts the cv-wait promptly, worker thread joined within 5s.
// Validates trap-8 / RT F-11: condition_variable::wait_for(predicate)
// rather than sleep_for(6h).
// =============================================================================
void test_periodic_monitor_clean_shutdown() {
    std::cout << "  test_periodic_monitor_clean_shutdown..." << std::flush;
    TempDir td("monitor-shutdown");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true));

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(100, chain);
    WriteValidUndoForChain(utxo, chain);

    CChainState cs;
    cs.SetUTXOSet(&utxo);
    cs.SetTipForTest(tip);

    std::atomic<bool> running{true};
    Dilithion::ChainstateIntegrityMonitor monitor(cs, utxo, td.str(), &running);

    monitor.Start();
    assert(monitor.IsRunningForTesting() && "worker thread should be alive after Start()");

    // Brief sleep so the worker definitely entered cv.wait_for.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    auto t0 = std::chrono::steady_clock::now();
    monitor.Stop();
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0).count();

    assert(!monitor.IsRunningForTesting() && "worker thread must be joined after Stop()");
    // cv.notify_all should interrupt the 6h wait_for in milliseconds, not 6h.
    assert(elapsed_ms < 5000 && "Stop() must be fast — cv interrupt should be ~ms");

    std::cout << " OK (Stop took " << elapsed_ms << "ms)\n";
}

// =============================================================================
// Test 8: orphan-skip on reorg — the snapshot is taken against chain A but a
// reorg supersedes A with chain B before the walk. The walk hits a "missing"
// entry (one we deleted to simulate UndoBlock having removed it during the
// reorg), and the revalidation gate verifies that the snapshotted hash is
// no longer on the active chain → orphan-skip, no marker, no shutdown.
//
// Validates Cursor F-1 + Inverse Adversarial trap 2A. We drive the three
// monitor primitives manually because the monitor's RunOneCycleForTesting
// does not expose a hook for swapping the tip mid-cycle.
// =============================================================================
void test_periodic_monitor_skips_orphan_on_reorg() {
    std::cout << "  test_periodic_monitor_skips_orphan_on_reorg..." << std::flush;
    TempDir td("monitor-orphan");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true));

    // Chain A: heights 1..100, hashes from MakeBlockHash.
    std::vector<std::unique_ptr<CBlockIndex>> chainA;
    CBlockIndex* tipA = BuildSyntheticChain(100, chainA);
    WriteValidUndoForChain(utxo, chainA);

    // Chain B: forks at h=50 (shared parent chainA[49]). Different hashes for
    // h=51..100 via a chain-B marker byte. We do NOT write undo entries for
    // chain B — irrelevant to this test (we never walk against B's hashes).
    std::vector<std::unique_ptr<CBlockIndex>> chainB_extension;
    chainB_extension.reserve(50);
    CBlockIndex* prevB = chainA[49].get();  // parent at h=50 shared with A
    for (int h = 51; h <= 100; ++h) {
        auto pi = std::make_unique<CBlockIndex>();
        pi->nHeight = h;
        uint256 hash;
        std::memset(hash.data, 0, 32);
        hash.data[0] = static_cast<uint8_t>(h & 0xFF);
        hash.data[1] = static_cast<uint8_t>((h >> 8) & 0xFF);
        hash.data[2] = 0xFE;  // chain-B marker byte distinguishes from A
        hash.data[31] = 0x42;
        pi->phashBlock = hash;
        pi->pprev = prevB;
        chainB_extension.push_back(std::move(pi));
        prevB = chainB_extension.back().get();
    }
    CBlockIndex* tipB = chainB_extension.back().get();

    CChainState cs;
    cs.SetUTXOSet(&utxo);
    cs.SetTipForTest(tipA);

    // Step 1 — snapshot the integrity window against chain A.
    auto snapshot = cs.SnapshotIntegrityWindow(500);
    assert(!snapshot.empty() && "snapshot non-empty");

    // Step 2 — simulate UndoBlock deleting chain A's h=80 undo entry as part
    // of the reorg that's about to land.
    const uint256 victimHash = chainA[79]->phashBlock;
    assert(utxo.DeleteUndoForTesting(victimHash) && "delete h=80 undo entry");

    // Step 3 — reorg happens: tip switches to chain B.
    cs.SetTipForTest(tipB);

    // Step 4 — walk the snapshot. Walk fails at h=80 (missing entry) since
    // the snapshot still contains chain A's h=80 hash.
    UndoIntegrityFailure failure;
    bool walkOk = utxo.VerifyUndoDataFromSnapshot(snapshot, failure);
    assert(!walkOk && "walk must report missing undo entry");
    assert(failure.cause == "missing" && "cause must be 'missing'");
    assert(failure.height == 80 && "failure at the deleted height");
    assert(failure.blockHash == victimHash && "failure hash matches deleted entry");

    // Step 5 — revalidation gate. Fresh tip is chain B; walking pprev to h=80
    // arrives at chain B's h=80 (different hash from chain A's). The gate
    // returns false (orphan-skip), the callback is NOT invoked, no marker.
    bool callbackFired = false;
    bool genuine = cs.RevalidateUnderCsMain(failure.height, failure.blockHash,
                                            [&callbackFired] { callbackFired = true; });
    assert(!genuine && "block was reorged out — revalidation must report orphan-skip");
    assert(!callbackFired && "marker-write callback must NOT fire on orphan-skip");

    // Step 6 — no marker file should exist in datadir.
    auto markerPath = std::filesystem::path(td.str()) / "auto_rebuild";
    assert(!std::filesystem::exists(markerPath) && "no marker on orphan-skip");

    std::cout << " OK\n";
}

// =============================================================================
// Test 9: transient-classification — genuine corruption modes (missing key,
// checksum mismatch) must be classified transient=false so the self-heal loop
// NEVER tolerates real corruption. (The inverse direction — a true IsIOError
// being classified transient=true — cannot be exercised without LevelDB fault
// injection; this test locks in the safety-critical direction: real corruption
// is never mislabelled transient.)
// =============================================================================
void test_transient_classification_never_masks_real_corruption() {
    std::cout << "  test_transient_classification_never_masks_real_corruption..."
              << std::flush;
    TempDir td("transient-class");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true));

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(20, chain);
    WriteValidUndoForChain(utxo, chain);

    // Case A: clean missing key (IsNotFound) — transient must be false.
    {
        const uint256 victim = chain[9]->phashBlock;
        assert(utxo.DeleteUndoForTesting(victim));
        std::vector<std::pair<int, uint256>> snapshot;
        snapshot.emplace_back(chain[9]->nHeight, victim);
        UndoIntegrityFailure failure;
        bool ok = utxo.VerifyUndoDataFromSnapshot(snapshot, failure);
        assert(!ok && "missing key must fail the walk");
        assert(failure.cause == "missing" && "clean absent key => 'missing'");
        assert(failure.transient == false &&
               "a genuinely-missing key must NEVER be classified transient");
        // restore for next case
        WriteValidUndoForChain(utxo, chain);
    }

    // Case B: checksum mismatch — transient must be false.
    {
        const uint256 victim = chain[9]->phashBlock;
        assert(utxo.CorruptUndoForTesting(victim));
        std::vector<std::pair<int, uint256>> snapshot;
        snapshot.emplace_back(chain[9]->nHeight, victim);
        UndoIntegrityFailure failure;
        bool ok = utxo.VerifyUndoDataFromSnapshot(snapshot, failure);
        assert(!ok && "checksum mismatch must fail the walk");
        assert(failure.cause == "checksum_mismatch");
        assert(failure.transient == false &&
               "a checksum mismatch must NEVER be classified transient");
    }

    (void)tip;
    std::cout << " OK\n";
}

// =============================================================================
// Test 9b: classifier unit — the (cause, transient) mapping at the LevelDB-
// status seam. This is the EXACT line that shipped the BLOCKER: IsCorruption()
// was bucketed transient=true, so real on-disk corruption would be tolerated
// forever. A no-op classifier (or one that buckets IsCorruption with IsIOError)
// MUST fail these asserts. Drives synthetic leveldb::Status values directly —
// the dangerous direction (IsCorruption) that Test 9 admitted it couldn't reach.
// =============================================================================
void test_classify_undo_fetch_status_mapping() {
    std::cout << "  test_classify_undo_fetch_status_mapping..." << std::flush;

    // IsCorruption() => HARD FAIL. Real on-disk damage reproduces on every read;
    // it must route to the corruption gate (marker + shutdown), NOT tolerate.
    {
        UndoIntegrityFailure f;
        ClassifyUndoFetchStatus(leveldb::Status::Corruption("bad SST CRC32C"), f);
        assert(f.transient == false &&
               "IsCorruption MUST be non-transient (real on-disk corruption, not a blip)");
        assert(f.cause == "io_corruption" && "IsCorruption => cause 'io_corruption'");
    }

    // IsIOError() => transient. A recoverable storage blip may clear on retry.
    {
        UndoIntegrityFailure f;
        ClassifyUndoFetchStatus(leveldb::Status::IOError("EIO blip"), f);
        assert(f.transient == true &&
               "IsIOError MUST be transient (recoverable storage-layer blip)");
        assert(f.cause == "io_error" && "IsIOError => cause 'io_error'");
    }

    // NotFound / any other non-ok status => fail-safe non-transient "missing".
    {
        UndoIntegrityFailure f;
        ClassifyUndoFetchStatus(leveldb::Status::NotFound("absent key"), f);
        assert(f.transient == false &&
               "a genuinely-absent key must be non-transient ('missing')");
        assert(f.cause == "missing" && "IsNotFound => cause 'missing'");
    }

    std::cout << " OK\n";
}

// =============================================================================
// Test 9c: end-to-end monitor routing through the undo-fetch fault injector.
// Proves the DANGEROUS direction the BLOCKER was about — a persistent
// IsCorruption is NEVER tolerated; it confirms across retries -> marker +
// shutdown. And the SAFE-but-tolerant direction — a transient IsIOError that
// clears on retry IS tolerated (node keeps running, no marker). A no-op
// classifier (IsCorruption mislabelled transient) fails the persistent-
// corruption case: it would take the tolerate branch, leave running=true, and
// write no marker.
// =============================================================================
void test_monitor_routes_injected_faults() {
    std::cout << "  test_monitor_routes_injected_faults..." << std::flush;

    // --- Case A: persistent IsCorruption -> shut down WITH marker (NOT tolerated).
    {
        TempDir td("inject-corruption");
        CUTXOSet utxo;
        assert(utxo.Open(td.str(), true));
        std::vector<std::unique_ptr<CBlockIndex>> chain;
        CBlockIndex* tip = BuildSyntheticChain(50, chain);
        WriteValidUndoForChain(utxo, chain);  // chain is otherwise CLEAN on disk
        CChainState cs;
        cs.SetUTXOSet(&utxo);
        cs.SetTipForTest(tip);

        // Inject a persistent (every-call) IsCorruption at the fetch seam.
        int corruptionCalls = 0;
        g_undo_fetch_fault_injector = [&corruptionCalls]() {
            ++corruptionCalls;
            return leveldb::Status::Corruption("persistent SST CRC failure");
        };

        std::atomic<bool> running{true};
        Dilithion::ChainstateIntegrityMonitor monitor(cs, utxo, td.str(), &running);
        monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());
        bool cyclePass = monitor.RunOneCycleForTesting();
        g_undo_fetch_fault_injector = nullptr;  // clear before asserts/destructors

        assert(!cyclePass &&
               "persistent IsCorruption must NOT pass the cycle (real corruption)");
        assert(!running.load() &&
               "persistent IsCorruption MUST flip running=false (shutdown), NOT tolerate");
        // CON-11 class ruling (2026-09-09), same inversion as Test 6 above.
        // A persistent LevelDB IsCorruption is the clearest possible statement
        // that THIS NODE's storage is damaged — and the clearest possible
        // non-statement about whether any block is valid. It fails stop; it
        // does not ask for the chain to be destroyed.
        auto markerPath = std::filesystem::path(td.str()) / "auto_rebuild";
        assert(!std::filesystem::exists(markerPath) &&
               "CON-11: persistent IsCorruption must NOT write the wipe marker");
        assert(cs.IsActivationHalted() &&
               "CON-11: persistent IsCorruption must FAIL-STOP instead");
        assert(corruptionCalls >= 1 && "injector must have been consulted");
    }

    // --- Case B: transient IsIOError that CLEARS on retry -> tolerated (running).
    {
        TempDir td("inject-ioerror-clears");
        CUTXOSet utxo;
        assert(utxo.Open(td.str(), true));
        std::vector<std::unique_ptr<CBlockIndex>> chain;
        CBlockIndex* tip = BuildSyntheticChain(50, chain);
        WriteValidUndoForChain(utxo, chain);  // clean on disk
        CChainState cs;
        cs.SetUTXOSet(&utxo);
        cs.SetTipForTest(tip);

        // Deterministic one-shot: fail the very FIRST fetch with IsIOError, then
        // clear. The walk short-circuits on first failure, so attempt 1 fails
        // (transient IOError); the post-backoff (zero) retry walk reads the
        // healthy on-disk data and passes -> the fault is tolerated, no marker.
        std::atomic<int> calls{0};
        g_undo_fetch_fault_injector = [&calls]() {
            if (calls.fetch_add(1) == 0) {
                return leveldb::Status::IOError("transient EIO (one-shot)");
            }
            return leveldb::Status::OK();
        };

        std::atomic<bool> running{true};
        Dilithion::ChainstateIntegrityMonitor monitor(cs, utxo, td.str(), &running);
        monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());
        bool cyclePass = monitor.RunOneCycleForTesting();
        g_undo_fetch_fault_injector = nullptr;

        assert(calls.load() >= 2 &&
               "injector must have been consulted on attempt 1 (fail) and a retry");
        assert(cyclePass &&
               "transient IsIOError that clears on retry MUST pass (tolerated)");
        assert(running.load() &&
               "transient IsIOError that clears MUST keep running (no shutdown)");
        auto markerPath = std::filesystem::path(td.str()) / "auto_rebuild";
        assert(!std::filesystem::exists(markerPath) &&
               "no marker for a transient fault that cleared on retry");
        (void)tip;
    }

    std::cout << " OK\n";
}

// =============================================================================
// Test 10: retry loop confirms reproducible corruption only after exhausting
// all attempts (with zeroed backoff) — and a clean chain still passes through
// the multi-attempt loop with no false positive.
// =============================================================================
void test_retry_loop_confirms_reproducible_corruption() {
    std::cout << "  test_retry_loop_confirms_reproducible_corruption..."
              << std::flush;

    // Clean chain: must pass even though the loop now runs up to 3 attempts.
    {
        TempDir td("retry-clean");
        CUTXOSet utxo;
        assert(utxo.Open(td.str(), true));
        std::vector<std::unique_ptr<CBlockIndex>> chain;
        CBlockIndex* tip = BuildSyntheticChain(50, chain);
        WriteValidUndoForChain(utxo, chain);
        CChainState cs;
        cs.SetUTXOSet(&utxo);
        cs.SetTipForTest(tip);
        std::atomic<bool> running{true};
        Dilithion::ChainstateIntegrityMonitor monitor(cs, utxo, td.str(), &running);
        monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());
        assert(monitor.RunOneCycleForTesting() && "clean chain must pass loop");
        assert(running.load() && "running flag preserved on clean chain");
    }

    // Reproducible corruption: fails all attempts, confirms, writes marker.
    {
        TempDir td("retry-corrupt");
        CUTXOSet utxo;
        assert(utxo.Open(td.str(), true));
        std::vector<std::unique_ptr<CBlockIndex>> chain;
        CBlockIndex* tip = BuildSyntheticChain(50, chain);
        WriteValidUndoForChain(utxo, chain);
        assert(utxo.CorruptUndoForTesting(chain[24]->phashBlock));
        CChainState cs;
        cs.SetUTXOSet(&utxo);
        cs.SetTipForTest(tip);
        std::atomic<bool> running{true};
        Dilithion::ChainstateIntegrityMonitor monitor(cs, utxo, td.str(), &running);
        monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());
        assert(!monitor.RunOneCycleForTesting() &&
               "reproducible corruption must confirm after retries");
        assert(!running.load() && "running flag flipped on confirmed corruption");
        // CON-11 class ruling (2026-09-09) — third and last inversion in this
        // file. Reproducible corruption confirmed after retries is still a
        // statement about local storage, so it fail-stops and writes nothing.
        auto markerPath = std::filesystem::path(td.str()) / "auto_rebuild";
        assert(!std::filesystem::exists(markerPath) &&
               "CON-11: confirmed corruption must NOT write the wipe marker");
        assert(cs.IsActivationHalted() && "CON-11: it must FAIL-STOP instead");
    }

    std::cout << " OK\n";
}

// =============================================================================
// Test 11 (external review B1): a PERSISTENT IsIOError that
// never clears is tolerated forever — NEVER writes the marker, NEVER shuts the
// node down — but after kEscalateAfterCycles consecutive cycles it escalates the
// observable degraded-health flag. And a healthy cycle clears that flag.
// =============================================================================
void test_persistent_ioerror_escalates_but_never_bricks() {
    std::cout << "  test_persistent_ioerror_escalates_but_never_bricks..."
              << std::flush;

    namespace D = Dilithion;
    constexpr int kN = D::ChainstateIntegrityMonitor::kEscalateAfterCycles;

    TempDir td("persistent-ioerror");
    CUTXOSet utxo;
    assert(utxo.Open(td.str(), true));
    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = BuildSyntheticChain(50, chain);
    WriteValidUndoForChain(utxo, chain);  // chain is CLEAN on disk
    CChainState cs;
    cs.SetUTXOSet(&utxo);
    cs.SetTipForTest(tip);

    std::atomic<bool> running{true};
    D::ChainstateIntegrityMonitor monitor(cs, utxo, td.str(), &running);
    monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());
    auto markerPath = std::filesystem::path(td.str()) / "auto_rebuild";

    // Persistent (every-call) IsIOError at the fetch seam — never clears.
    g_undo_fetch_fault_injector = []() {
        return leveldb::Status::IOError("persistent EIO (failing disk)");
    };

    // Cycles 1..N-1: tolerated, NOT yet escalated, flag stays clean.
    for (int cycle = 1; cycle < kN; ++cycle) {
        bool cyclePass = monitor.RunOneCycleForTesting();
        assert(cyclePass &&
               "persistent IsIOError must be TOLERATED every cycle (cyclePass)");
        assert(running.load() &&
               "persistent IsIOError must NEVER flip running=false (no shutdown)");
        assert(!std::filesystem::exists(markerPath) &&
               "persistent IsIOError must NEVER write the auto_rebuild marker");
        assert(!D::ChainstateIntegrityMonitor::IsIntegrityHealthDegraded() &&
               "must NOT escalate before kEscalateAfterCycles consecutive cycles");
        assert(monitor.GetConsecutiveTransientCyclesForTesting() == cycle &&
               "consecutive-transient counter must increment each cycle");
    }

    // Cycle N: still tolerated + still running + still no marker, but NOW the
    // observable degraded-health flag is raised.
    {
        bool cyclePass = monitor.RunOneCycleForTesting();
        assert(cyclePass && "Nth persistent IsIOError still TOLERATED (no brick)");
        assert(running.load() &&
               "Nth persistent IsIOError must still NOT shut down");
        assert(!std::filesystem::exists(markerPath) &&
               "Nth persistent IsIOError must still NOT write the marker");
        assert(D::ChainstateIntegrityMonitor::IsIntegrityHealthDegraded() &&
               "after kEscalateAfterCycles consecutive cycles, health = degraded");
        assert(monitor.GetConsecutiveTransientCyclesForTesting() == kN &&
               "counter must equal kEscalateAfterCycles at escalation");
    }

    // Now let the fault clear: a healthy cycle must reset the counter AND clear
    // the degraded-health flag.
    g_undo_fetch_fault_injector = nullptr;  // reads now hit clean on-disk data
    {
        bool cyclePass = monitor.RunOneCycleForTesting();
        assert(cyclePass && "healthy cycle passes");
        assert(running.load() && "healthy cycle keeps running");
        assert(!D::ChainstateIntegrityMonitor::IsIntegrityHealthDegraded() &&
               "a healthy cycle MUST clear the degraded-health flag");
        assert(monitor.GetConsecutiveTransientCyclesForTesting() == 0 &&
               "a healthy cycle MUST reset the consecutive-transient counter");
    }

    g_undo_fetch_fault_injector = nullptr;  // belt-and-braces before destructors
    (void)tip;
    std::cout << " OK\n";
}


// ---------------------------------------------------------------------------
// CON-21(a) — post-commit flush failure.
//
// ApplyBlock commits its own WriteBatch at step 7 and then calls Flush() at
// step 8. Before CON-21(a) a Flush() failure returned FALSE from ApplyBlock
// even though the block's spends were already durable, and `stats` reached disk
// only via that same Flush(). Two consequences, both fixed and both asserted
// here:
//   part (1) stats are folded into the step-7 batch, so they are durable even
//            when the flush fails;
//   part (2) ApplyBlock returns TRUE, because the block genuinely was applied.
//
// This fault CANNOT be produced environmentally: step 7 and step 8 write
// through the SAME open leveldb handle and permissions are checked at open, so
// a read-only dir either affects neither write or kills the commit first —
// destroying the precondition (commit OK, flush FAILED). Hence the injector,
// which is compiled out of production.
// ---------------------------------------------------------------------------

uint256 Con21MakeHash(uint8_t seed) {
    uint256 h;
    std::memset(h.data, seed, 32);
    return h;
}

void Con21WriteCompactSize(std::vector<uint8_t>& data, uint64_t size) {
    if (size < 253) {
        data.push_back(static_cast<uint8_t>(size));
    } else {
        data.push_back(253);
        data.push_back(static_cast<uint8_t>(size & 0xFF));
        data.push_back(static_cast<uint8_t>((size >> 8) & 0xFF));
    }
}

CBlock Con21MakeCoinbaseBlock(uint32_t height_marker, uint64_t reward) {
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
    std::vector<uint8_t> spk(25, 0x5a);
    spk[0] = 0x76; spk[1] = 0xa9; spk[2] = 0x14;
    spk[23] = 0x88; spk[24] = 0xac;
    tx.vout.push_back(CTxOut(reward, spk));

    CBlock block;
    block.nVersion = 1;
    block.nTime = 1700000000u;
    block.nBits = 0x1d00ffff;
    block.nNonce = 0;

    std::vector<uint8_t> vtx_data;
    Con21WriteCompactSize(vtx_data, 1);
    auto data = tx.Serialize();
    vtx_data.insert(vtx_data.end(), data.begin(), data.end());
    block.vtx = std::move(vtx_data);
    return block;
}

void test_con21_post_commit_flush_failure_does_not_fail_applyblock() {
    std::cout << "  test_con21_post_commit_flush_failure..." << std::flush;

    TempDir td("con21-flush-fault");
    const uint32_t kHeight = 4242;
    const uint64_t kReward = 5000000000ull;
    const uint256 kHash = Con21MakeHash(0x77);

    int flushCalls = 0;
    {
        CUTXOSet utxo;
        assert(utxo.Open(td.path.string(), true) && "open utxo db");

        CBlock block = Con21MakeCoinbaseBlock(kHeight, kReward);

        // Fault lands ONLY after the step-7 commit has already succeeded.
        g_flush_fault_injector = [&flushCalls]() {
            ++flushCalls;
            return leveldb::Status::IOError("injected post-commit flush failure");
        };
        bool applied = utxo.ApplyBlock(block, kHeight, kHash);

        // NOTE: the injector stays ARMED through the closing brace on purpose.
        // ~CUTXOSet() calls Close(), which ALSO persists the stats key — so a
        // clean destructor masks part (1) exactly as a healthy Flush() would,
        // and an earlier version of this test passed with the stats fold
        // REMOVED for precisely that reason. Simulating the crash this fold
        // exists for means suppressing BOTH write-backs, leaving the step-7
        // commit batch as the only surviving path to disk.

        assert(flushCalls >= 1 &&
               "the injector must actually have been consulted — otherwise this "
               "test proves nothing and would pass on the unfixed code");

        // part (2): the block WAS applied; a later flush failure is not its failure.
        assert(applied &&
               "CON-21(a) part (2): ApplyBlock MUST return true when only the "
               "POST-COMMIT flush failed — returning false is the lie that makes a "
               "later NOT_FOUND look like a judgement about the block");
    }

    g_flush_fault_injector = nullptr;  // disarm only AFTER the destructor ran

    // Reopen from disk: Open() re-reads `utxo_stats`, so this is durability, not
    // a memory read.
    {
        CUTXOSet reopened;
        assert(reopened.Open(td.path.string(), false) && "reopen utxo db");

        // part (1): stats rode the step-7 batch, so they survived the failed flush.
        CUTXOStats stats = reopened.GetStats();
        assert(stats.nHeight == kHeight &&
               "CON-21(a) part (1): stats MUST be durable from the step-7 batch "
               "even though the flush failed — if this fails, stats and UTXO data "
               "can diverge across a crash and a valid block re-applies as NOT_FOUND");

        // and the block's own data committed too, so the two are consistent.
        assert(reopened.HasUndoData(kHash) &&
               "the block's undo data must be durable from the same batch");
    }

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// CON-21(a), UNDO SIDE — post-commit flush failure in UndoBlock.
//
// UndoBlock had the SAME shape ApplyBlock had before CON-21(a): commit its
// WriteBatch (sync=true), then Flush(), and return FALSE if the flush fails —
// after the undo is already durable. Same lie, disconnect side. Its only
// caller is CChainState::DisconnectTip (chain.cpp), which on `false` records
// an undo failure and returns BEFORE its steps 3-5 (clear pnext, clear
// BLOCK_VALID_CHAIN): the block index still says "connected" over a UTXO set
// that has already undone the block, and three such failures halt activation.
//
// Both halves are mirrored from the apply side and both are asserted:
//   part (1) stats ride UndoBlock's OWN batch, so the on-disk `utxo_stats`
//            record is atomically consistent with the UTXO set even when the
//            flush fails (before: it reached disk only via Flush()/Close(), so
//            a crash after the commit left it one block AHEAD). No production
//            reader consults that record today — CUTXOSet::GetStats() has no
//            non-test caller and the startup walk uses the block index — so
//            this is a storage-of-record guarantee for future readers, not a
//            live fault (review 2026-09-17);
//   part (2) UndoBlock returns TRUE, because the block genuinely was undone.
//
// The first arm drives the REAL CChainState::DisconnectTip (this suite links
// the production chain.o — no test hooks) against a real CBlockchainDB and a
// real CUTXOSet, so the consumer's behaviour is measured, not inferred. The
// second arm covers UndoBlock's other commit site: the coinbase-only
// reconstruction path taken when the undo record is missing (BUG #271).
//
// Same injector, same reason a seam is unavoidable: the commit and the flush
// go through one open leveldb handle, so no environmental fault can land
// between them (see utxo_set.h).
//
// MUTATION RECORD (2026-09-17, against commit e5b86425, restored from the
// COMMITTED file after each mutant and verified identical to HEAD):
//   RED on the unfixed UndoBlock (seam + arms only): the first arm fails at
//        `disconnected` after the real DisconnectTip logged
//        "UndoBlock failure #1 at height 4243".
//   M1  `return false` re-inserted after the WARN at both UndoBlock sites
//        (part 2 reverted)            -> RED at `disconnected`.
//   M2  both `batch.Put(stats_key, ...)` folds removed (part 1 reverted)
//                                      -> RED at `stats.nHeight == kHeight - 1`.
//   Restored                           -> 16/16 GREEN.
// Each half is therefore measured by its own assertion, not inferred from the
// other: M2 passes the part-(2) assertion and fails only part (1).
// ---------------------------------------------------------------------------

uint256 Con21CoinbaseTxid(const CBlock& block) {
    CBlockValidator validator;
    std::vector<CTransactionRef> txs;
    std::string err;
    bool ok = validator.DeserializeBlockTransactions(block, txs, err);
    assert(ok && !txs.empty() && "fixture block must deserialize");
    return txs[0]->GetHash();
}

void test_con21_undo_post_commit_flush_failure_does_not_fail_disconnecttip() {
    std::cout << "  test_con21_undo_post_commit_flush_failure (real DisconnectTip)..." << std::flush;

    TempDir td("con21-undo-flush-fault");
    const uint32_t kHeight = 4243;
    const uint64_t kReward = 5000000000ull;
    const uint256 kHash = Con21MakeHash(0x78);
    const uint256 kParentHash = Con21MakeHash(0x70);

    CBlock block = Con21MakeCoinbaseBlock(kHeight, kReward);
    const uint256 kCoinbaseTxid = Con21CoinbaseTxid(block);

    // Two-entry block index, parent (kHeight-1) -> tip (kHeight), both on the
    // main chain: exactly the state DisconnectTip expects to unwind.
    auto parent = std::make_unique<CBlockIndex>();
    parent->nHeight = static_cast<int>(kHeight) - 1;
    parent->phashBlock = kParentHash;
    parent->nStatus = CBlockIndex::BLOCK_VALID_CHAIN;
    auto tip = std::make_unique<CBlockIndex>();
    tip->nHeight = static_cast<int>(kHeight);
    tip->phashBlock = kHash;
    tip->pprev = parent.get();
    tip->nStatus = CBlockIndex::BLOCK_VALID_CHAIN;
    parent->pnext = tip.get();

    // Real block storage: DisconnectTip loads the block via pdb->ReadBlock
    // (the ReadBlock test override is consulted only in ActivateBestChainStep).
    CBlockchainDB blockdb;
    assert(blockdb.Open((td.path / "blocks").string(), true) && "open block db");
    assert(blockdb.WriteBlock(kHash, block) && "store the block to be disconnected");

    const std::string chainstatePath = (td.path / "chainstate").string();
    int flushCalls = 0;
    {
        CUTXOSet utxo;
        assert(utxo.Open(chainstatePath, true) && "open utxo db");

        // Healthy connect: injector NOT armed, so ApplyBlock's flush succeeds
        // and the pre-disconnect state is fully on disk.
        assert(utxo.ApplyBlock(block, kHeight, kHash) && "apply the block first");
        assert(utxo.HasUndoData(kHash) && "undo record must exist before disconnect");
        assert(utxo.HaveUTXO(COutPoint(kCoinbaseTxid, 0)) &&
               "coinbase output must exist before disconnect");

        // Declared AFTER utxo/blockdb so it is destroyed BEFORE them.
        CChainState cs;
        cs.SetUTXOSet(&utxo);
        cs.SetDatabase(&blockdb);
        cs.SetTipForTest(tip.get());

        // Fault lands ONLY after UndoBlock's commit has already succeeded.
        g_flush_fault_injector = [&flushCalls]() {
            ++flushCalls;
            return leveldb::Status::IOError("injected post-commit undo flush failure");
        };
        bool disconnected = cs.DisconnectTip(tip.get());

        // NOTE: the injector stays ARMED through the closing brace, as in the
        // apply-side arm: ~CUTXOSet() -> Close() also persists the stats key
        // and would mask part (1) exactly as a healthy Flush() does.

        assert(flushCalls >= 1 &&
               "the injector must actually have been consulted — otherwise this "
               "test proves nothing and would pass on the unfixed code");

        // part (2), observed at the CONSUMER: the block WAS undone; a later
        // flush failure is not the disconnect's failure.
        assert(disconnected &&
               "CON-21(a) undo side, part (2): DisconnectTip MUST succeed when only "
               "UndoBlock's POST-COMMIT flush failed — returning false here leaves "
               "the block index saying 'connected' over a UTXO set that has already "
               "undone the block");

        // DisconnectTip's later steps ran: the index no longer calls this
        // block main-chain, and no undo failure was recorded against it.
        assert((tip->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0 &&
               "DisconnectTip step 5 must have cleared BLOCK_VALID_CHAIN");
        assert(parent->pnext == nullptr && tip->pnext == nullptr &&
               "DisconnectTip steps 3-4 must have cleared pnext");
        assert(cs.GetLastUndoFailureHash() == uint256() &&
               "a successful undo must not be recorded as an undo failure");
    }

    g_flush_fault_injector = nullptr;  // disarm only AFTER the destructor ran

    // Reopen from disk: Open() re-reads `utxo_stats`, so this is durability,
    // not a memory read.
    {
        CUTXOSet reopened;
        assert(reopened.Open(chainstatePath, false) && "reopen utxo db");

        // part (1): stats rode UndoBlock's own batch, so they survived the
        // failed flush AND the suppressed Close() write-back.
        CUTXOStats stats = reopened.GetStats();
        assert(stats.nHeight == kHeight - 1 &&
               "CON-21(a) undo side, part (1): stats MUST be durable from UndoBlock's "
               "own batch even though the flush failed — otherwise nHeight sits one "
               "block AHEAD of the UTXO data across a crash");
        assert(stats.nUTXOs == 0 && stats.nTotalAmount == 0 &&
               "the undone coinbase output must be gone from the durable stats");

        // and the undo itself committed, so index side and UTXO side agree.
        assert(!reopened.HasUndoData(kHash) &&
               "the undo record must be deleted by the same batch");
        assert(!reopened.HaveUTXO(COutPoint(kCoinbaseTxid, 0)) &&
               "the coinbase output must be gone from the durable UTXO set");
    }

    std::cout << " OK\n";
}

void test_con21_undo_reconstruct_post_commit_flush_failure_does_not_fail_undoblock() {
    std::cout << "  test_con21_undo_reconstruct_post_commit_flush_failure..." << std::flush;

    TempDir td("con21-undo-reconstruct-flush-fault");
    const uint32_t kHeight = 4244;
    const uint64_t kReward = 5000000000ull;
    const uint256 kHash = Con21MakeHash(0x79);

    CBlock block = Con21MakeCoinbaseBlock(kHeight, kReward);
    // The BUG #271 fallback computes block.GetHash() before it reconstructs. A
    // v1 header hashes with RandomX and this harness initialises no VM, so the
    // fixture is a VDF-version header (SHA3 of the header, no VM) — the same
    // fixture shape chain_case_2_5_equivalence_tests uses. The computed hash
    // differs from kHash, which is exactly the hash-mismatch case that path
    // exists for.
    block.nVersion = CBlockHeader::VDF_VERSION;
    std::memset(block.vdfOutput.data, 0, 32);
    block.vdfOutput.data[31] = 0x79;
    std::memset(block.vdfProofHash.data, 0, 32);
    block.vdfProofHash.data[0] = 0x79;
    const uint256 kCoinbaseTxid = Con21CoinbaseTxid(block);

    int flushCalls = 0;
    {
        CUTXOSet utxo;
        assert(utxo.Open(td.str(), true) && "open utxo db");
        assert(utxo.ApplyBlock(block, kHeight, kHash) && "apply the block first");

        // Force the BUG #271 reconstruction path: no undo record on disk for
        // a coinbase-only block, so UndoBlock rebuilds the undo from the block.
        assert(utxo.DeleteUndoForTesting(kHash) && "delete the undo record");
        assert(!utxo.HasUndoData(kHash) && "undo record must be gone");

        g_flush_fault_injector = [&flushCalls]() {
            ++flushCalls;
            return leveldb::Status::IOError("injected post-commit undo flush failure");
        };
        bool undone = utxo.UndoBlock(block, kHash);

        assert(flushCalls >= 1 &&
               "the injector must actually have been consulted — otherwise this "
               "test proves nothing and would pass on the unfixed code");
        assert(undone &&
               "CON-21(a) undo side, part (2), reconstruction path: UndoBlock MUST "
               "return true when only the POST-COMMIT flush failed — the reconstructed "
               "undo is already durable");
    }

    g_flush_fault_injector = nullptr;  // disarm only AFTER the destructor ran

    {
        CUTXOSet reopened;
        assert(reopened.Open(td.str(), false) && "reopen utxo db");

        CUTXOStats stats = reopened.GetStats();
        assert(stats.nHeight == kHeight - 1 &&
               "CON-21(a) undo side, part (1), reconstruction path: stats MUST be "
               "durable from the reconstructed-undo batch even though the flush failed");
        assert(stats.nUTXOs == 0 && stats.nTotalAmount == 0 &&
               "the undone coinbase output must be gone from the durable stats");
        assert(!reopened.HaveUTXO(COutPoint(kCoinbaseTxid, 0)) &&
               "the coinbase output must be gone from the durable UTXO set");
    }

    std::cout << " OK\n";
}

// =============================================================================
// W: integrity readers. A walk that finds no record at block H accepts the gap
// iff a block above H on the walked chain has a footer-valid record that lists
// H's exact record key. Rows W1-W10, W14, W16 (W11 is the
// source guard). Each row asserts both walkers unless it says otherwise.
// A failed check is counted and printed; the suite exits non-zero at the end.
// =============================================================================
int g_w_checks = 0;
int g_w_fail = 0;
#define W_ROW(id, cond, msg)                                                           \
    do {                                                                               \
        ++g_w_checks;                                                                  \
        if (!(cond)) { ++g_w_fail; std::cout << "\n    FAIL " << (id) << ": " << msg << std::endl; } \
    } while (0)

struct WCapture {
    std::ostringstream buf;
    std::streambuf* so;
    std::streambuf* se;
    WCapture() : so(std::cout.rdbuf(buf.rdbuf())), se(std::cerr.rdbuf(buf.rdbuf())) {}
    ~WCapture() { std::cout.rdbuf(so); std::cerr.rdbuf(se); }
    std::string Str() const { return buf.str(); }
};

size_t WCount(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size())) ++n;
    return n;
}
bool WHas(const std::string& hay, const std::string& needle) { return hay.find(needle) != std::string::npos; }

std::string WUndoKey(const uint256& h) {
    std::string k = "undo_";
    k.append(reinterpret_cast<const char*>(h.data), 32);
    return k;
}

// Raw write/read at a key of a CLOSED set's directory.
void WRawPut(const std::string& path, const std::string& key, const std::string& val) {
    leveldb::DB* db = nullptr;
    leveldb::Options o;
    o.create_if_missing = false;
    leveldb::Status s = leveldb::DB::Open(o, path, &db);
    assert(s.ok() && "raw open");
    std::unique_ptr<leveldb::DB> own(db);
    s = own->Put(leveldb::WriteOptions(), key, val);
    assert(s.ok() && "raw put");
}
std::string WRawGet(const std::string& path, const std::string& key) {
    leveldb::DB* db = nullptr;
    leveldb::Options o;
    o.create_if_missing = false;
    leveldb::Status s = leveldb::DB::Open(o, path, &db);
    assert(s.ok() && "raw open");
    std::unique_ptr<leveldb::DB> own(db);
    std::string v;
    s = own->Get(leveldb::ReadOptions(), key, &v);
    assert(s.ok() && "raw get");
    return v;
}

// ReferenceRecord: undo data with one entry, the in-range outpoint derived from hashH.
// (the entry W looks for when H's own undo record is absent).
// flipTxid (0..27) changes one of the 28 suffix bytes of the txid part; flipIdx
// (0..3) changes one byte of the index part.
std::vector<uint8_t> WVoucherPayload(const uint256& hashH, int flipTxid = -1, int flipIdx = -1) {
    const std::string key = WUndoKey(hashH);   // 37 bytes: "undo_" + hash
    std::vector<uint8_t> p;
    const uint32_t count = 1;
    for (int i = 0; i < 4; ++i) p.push_back(static_cast<uint8_t>((count >> (8 * i)) & 0xFF));
    for (int i = 1; i <= 36; ++i) {
        uint8_t b = static_cast<uint8_t>(key[i]);
        if (flipTxid >= 0 && i == 5 + flipTxid) b ^= 0x01;
        if (flipIdx >= 0 && i == 33 + flipIdx) b ^= 0x01;
        p.push_back(b);
    }
    const uint64_t value = 5;
    for (int i = 0; i < 8; ++i) p.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xFF));
    const uint32_t slen = 25;
    for (int i = 0; i < 4; ++i) p.push_back(static_cast<uint8_t>((slen >> (8 * i)) & 0xFF));
    for (uint32_t i = 0; i < slen; ++i) p.push_back(0x51);
    const uint32_t height = 1;
    for (int i = 0; i < 4; ++i) p.push_back(static_cast<uint8_t>((height >> (8 * i)) & 0xFF));
    p.push_back(0);
    return p;
}

struct WFix {
    TempDir td;
    CUTXOSet utxo;
    std::vector<std::unique_ptr<CBlockIndex>> chain;
    CBlockIndex* tip = nullptr;
    int k;
    explicit WFix(const std::string& tag, int k_ = 30) : td(tag), k(k_) {
        bool opened = utxo.Open(td.str(), true);
        assert(opened);
        (void)opened;
        tip = BuildSyntheticChain(k, chain);
        WriteValidUndoForChain(utxo, chain);
    }
    uint256 H(int h) const { return chain[h - 1]->phashBlock; }
    CBlockIndex* At(int h) const { return chain[h - 1].get(); }
    void Voucher(int d, int h, int flipTxid = -1, int flipIdx = -1) {
        bool ok = utxo.WriteFramedUndoForTesting(H(d), WVoucherPayload(H(h), flipTxid, flipIdx));
        assert(ok);
        (void)ok;
    }
    void Remove(int h) {
        bool ok = utxo.DeleteUndoForTesting(H(h));
        assert(ok);
        (void)ok;
    }
    // tip-first snapshot of heights top..bottom
    std::vector<std::pair<int, uint256>> Snap(int top, int bottom = 1) const {
        std::vector<std::pair<int, uint256>> s;
        for (int h = top; h >= bottom; --h) s.emplace_back(h, H(h));
        return s;
    }
    void ReopenAfterRaw() {
        bool ok = utxo.Open(td.str(), false);
        assert(ok);
        (void)ok;
    }
};

struct WOut {
    bool ok = false;
    UndoIntegrityFailure f;
    std::string log;
    size_t lines() const { return WCount(log, "record state accepted"); }
    bool failsMissingAt(int h, const uint256& hh) const {
        return !ok && f.cause == "missing" && f.height == h && f.blockHash == hh && !f.transient;
    }
};
WOut WRange(WFix& x, int from, int lo, int hi) {
    WOut o;
    WCapture c;
    o.ok = x.utxo.VerifyUndoDataInRange(x.At(from), lo, hi, o.f);
    o.log = c.Str();
    return o;
}
WOut WSnap(WFix& x, int top, int bottom = 1, const std::atomic<bool>* abortFlag = nullptr) {
    WOut o;
    WCapture c;
    o.ok = x.utxo.VerifyUndoDataFromSnapshot(x.Snap(top, bottom), o.f, abortFlag);
    o.log = c.Str();
    return o;
}
bool WSame(const WOut& a, const WOut& b) {
    if (a.ok != b.ok || a.lines() != b.lines()) return false;
    if (a.ok) return true;
    return a.f.cause == b.f.cause && a.f.height == b.f.height && a.f.blockHash == b.f.blockHash &&
           a.f.transient == b.f.transient;
}
std::string WLine(int h, int d) {
    return "height=" + std::to_string(h) + " record state accepted (reference height=" + std::to_string(d) + ")";
}

// ---- integrity_walk_record_gap_accounted_for: W1, W10 ----
void test_integrity_walk_record_gap_accounted_for() {
    std::cout << "  test_integrity_walk_record_gap_accounted_for..." << std::flush;
    {   // W1(a)
        WFix x("w1a");
        x.Remove(10);
        x.Voucher(20, 10);
        const WOut r = WRange(x, 30, 1, 30);
        const WOut s = WSnap(x, 30);
        W_ROW("W1a", r.ok && r.lines() == 1 && WHas(r.log, WLine(10, 20)), "range walk passes with exactly one accepted line naming 10 and 20 (ok=" << r.ok << " lines=" << r.lines() << " cause=" << r.f.cause << ")");
        W_ROW("W1a", s.ok && s.lines() == 1 && WHas(s.log, WLine(10, 20)), "snapshot walk passes with exactly one accepted line naming 10 and 20 (ok=" << s.ok << " lines=" << s.lines() << " cause=" << s.f.cause << ")");
        W_ROW("W7", WSame(r, s), "W1(a): both walkers answer alike");
        CChainState cs;
        cs.SetUTXOSet(&x.utxo);
        cs.SetTipForTest(x.tip);
        std::atomic<bool> running{true};
        Dilithion::ChainstateIntegrityMonitor monitor(cs, x.utxo, x.td.str(), &running);
        monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());
        std::string log;
        bool cyc = false;
        {
            WCapture c;
            cyc = monitor.RunOneCycleForTesting();
            log = c.Str();
        }
        W_ROW("W1a", cyc && running.load() && !cs.IsActivationHalted(), "the monitor cycle passes and the node is not halted");
        W_ROW("W1a", WCount(log, "record state accepted") == 1, "the cycle logs one accepted line (" << WCount(log, "record state accepted") << ")");
    }
    {   // W1(b): two gaps, each with its own voucher
        WFix x("w1b");
        x.Remove(10);  x.Voucher(20, 10);
        x.Remove(5);   x.Voucher(22, 5);
        const WOut r = WRange(x, 30, 1, 30);
        const WOut s = WSnap(x, 30);
        W_ROW("W1b", r.ok && r.lines() == 2 && WHas(r.log, WLine(10, 20)) && WHas(r.log, WLine(5, 22)), "range walk: two gaps, two accepted lines (ok=" << r.ok << " lines=" << r.lines() << " cause=" << r.f.cause << ")");
        W_ROW("W1b", s.ok && s.lines() == 2 && WHas(s.log, WLine(10, 20)) && WHas(s.log, WLine(5, 22)), "snapshot walk: two gaps, two accepted lines (ok=" << s.ok << " lines=" << s.lines() << " cause=" << s.f.cause << ")");
        W_ROW("W7", WSame(r, s), "W1(b): both walkers answer alike");
    }
    {   // W10: range [1, d-1], D above the range and intact
        WFix x("w10");
        x.Remove(10);
        x.Voucher(20, 10);
        const WOut r = WRange(x, 30, 1, 19);
        W_ROW("W10", r.ok && r.lines() == 1 && WHas(r.log, WLine(10, 20)), "range [1,19], voucher above the range: passes with one line (ok=" << r.ok << " lines=" << r.lines() << " cause=" << r.f.cause << ")");
    }
    std::cout << " done\n";
}

// ---- integrity_walk_record_gap_still_fails_otherwise: W2-W9, W14 ----
void test_integrity_walk_record_gap_still_fails_otherwise() {
    std::cout << "  test_integrity_walk_record_gap_still_fails_otherwise..." << std::flush;
    {   // W2: no voucher
        WFix x("w2");
        x.Remove(10);
        const WOut r = WRange(x, 30, 1, 30);
        const WOut s = WSnap(x, 30);
        W_ROW("W2", r.f.notFound && s.f.notFound, "a clean not-found sets the notFound field on both walkers");
        W_ROW("W2", r.failsMissingAt(10, x.H(10)) && r.lines() == 0, "range walk fails missing at 10 (cause=" << r.f.cause << " h=" << r.f.height << ")");
        W_ROW("W2", s.failsMissingAt(10, x.H(10)) && s.lines() == 0, "snapshot walk fails missing at 10 (cause=" << s.f.cause << " h=" << s.f.height << ")");
        W_ROW("W7", WSame(r, s), "W2: both walkers answer alike");
        CChainState cs;
        cs.SetUTXOSet(&x.utxo);
        cs.SetTipForTest(x.tip);
        std::atomic<bool> running{true};
        Dilithion::ChainstateIntegrityMonitor monitor(cs, x.utxo, x.td.str(), &running);
        monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());
        bool cyc = false;
        {
            WCapture c;
            cyc = monitor.RunOneCycleForTesting();
        }
        W_ROW("W2", !cyc && cs.IsActivationHalted(), "the monitor cycle halts (cyc=" << cyc << ")");
    }
    for (int arm = 0; arm < 2; ++arm) {   // W3: one byte of the voucher's key differs
        const int n = arm == 0 ? 28 : 4;
        for (int i = 0; i < n; ++i) {
            WFix x("w3");
            x.Remove(10);
            if (arm == 0) x.Voucher(20, 10, i, -1); else x.Voucher(20, 10, -1, i);
            const WOut r = WRange(x, 30, 1, 30);
            const WOut s = WSnap(x, 30);
            W_ROW(arm == 0 ? "W3a" : "W3b", r.failsMissingAt(10, x.H(10)) && s.failsMissingAt(10, x.H(10)) && r.lines() == 0 && s.lines() == 0,
                  (arm == 0 ? "txid" : "index") << " suffix byte " << i << " differs: both walkers fail (range ok=" << r.ok << " snap ok=" << s.ok << ")");
            W_ROW("W7", WSame(r, s), "W3: both walkers answer alike");
        }
    }
    {   // W4: the only record listing H's key is that of a block not on the walked chain
        WFix x("w4");
        x.Remove(10);
        const uint256 stale = MakeBlockHash(9999);
        bool ok = x.utxo.WriteFramedUndoForTesting(stale, WVoucherPayload(x.H(10)));
        assert(ok);
        (void)ok;
        const WOut r = WRange(x, 30, 1, 30);
        const WOut s = WSnap(x, 30);
        W_ROW("W4", r.failsMissingAt(10, x.H(10)) && s.failsMissingAt(10, x.H(10)), "a voucher off the walked chain does not count (range ok=" << r.ok << " snap ok=" << s.ok << ")");
        W_ROW("W7", WSame(r, s), "W4: both walkers answer alike");
    }
    {   // W5: range [1, d-1], D above the range, D's record changed in its last byte
        WFix x("w5");
        x.Remove(10);
        x.Voucher(20, 10);
        x.utxo.Close();
        std::string v = WRawGet(x.td.str(), WUndoKey(x.H(20)));
        v.back() = static_cast<char>(v.back() ^ 0x01);
        WRawPut(x.td.str(), WUndoKey(x.H(20)), v);
        x.ReopenAfterRaw();
        const WOut r = WRange(x, 30, 1, 19);
        W_ROW("W5", r.failsMissingAt(10, x.H(10)) && r.lines() == 0, "a voucher whose footer fails does not count (ok=" << r.ok << " cause=" << r.f.cause << ")");
    }
    for (int arm = 0; arm < 2; ++arm) {   // W6: present but altered, a voucher lists it
        WFix x("w6");
        x.Voucher(20, 10);
        x.utxo.Close();
        WRawPut(x.td.str(), WUndoKey(x.H(10)), std::string(arm == 0 ? 25 : 60, '\x07'));
        x.ReopenAfterRaw();
        const char* want = arm == 0 ? "size_invalid" : "checksum_mismatch";
        const WOut r = WRange(x, 30, 1, 30);
        const WOut s = WSnap(x, 30);
        W_ROW("W6", !r.ok && r.f.cause == want && r.f.height == 10 && r.lines() == 0, "range walk keeps today's class " << want << " (ok=" << r.ok << " cause=" << r.f.cause << ")");
        W_ROW("W6", !s.ok && s.f.cause == want && s.f.height == 10 && s.lines() == 0, "snapshot walk keeps today's class " << want << " (ok=" << s.ok << " cause=" << s.f.cause << ")");
        W_ROW("W7", WSame(r, s), "W6: both walkers answer alike");
        if (arm == 1) {
            CChainState cs;
            cs.SetUTXOSet(&x.utxo);
            cs.SetTipForTest(x.tip);
            std::atomic<bool> running{true};
            Dilithion::ChainstateIntegrityMonitor monitor(cs, x.utxo, x.td.str(), &running);
            monitor.SetRevalidateBackoffForTesting(std::chrono::milliseconds::zero());
            bool cyc = false;
            {
                WCapture c;
                cyc = monitor.RunOneCycleForTesting();
            }
            W_ROW("W6", !cyc && cs.IsActivationHalted(), "the monitor cycle halts (cyc=" << cyc << ")");
        }
    }
    {   // W8: a block below H lists H's key
        WFix x("w8");
        x.Remove(10);
        x.Voucher(7, 10);
        const WOut r = WRange(x, 30, 1, 30);
        const WOut s = WSnap(x, 30);
        W_ROW("W8", r.failsMissingAt(10, x.H(10)) && s.failsMissingAt(10, x.H(10)), "a voucher below H does not count (range ok=" << r.ok << " snap ok=" << s.ok << ")");
        W_ROW("W7", WSame(r, s), "W8: both walkers answer alike");
        {   // the helper itself ignores a block at or below H, whatever its caller passes (M35)
            const std::vector<std::pair<int, uint256>> lower = {{7, x.H(7)}, {10, x.H(10)}, {5, x.H(5)}};
            int reads = 0;
            bool aborted = false;
            W_ROW("W8", !x.utxo.IsRecordGapAccountedFor(10, x.H(10), lower, reads, nullptr, aborted) && !aborted,
                  "the helper does not accept a voucher at or below H when handed one (aborted=" << aborted << ")");
        }
    }
    {   // W9: the status the walk's own read returned decides
        struct Arm { const char* name; leveldb::Status st; };
        const Arm arms[] = {
            {"io_error", leveldb::Status::IOError("injected")},
            {"io_corruption", leveldb::Status::Corruption("injected")},
            {"unmapped", leveldb::Status::NotSupported("injected")},
            {"not_found", leveldb::Status::NotFound("injected")},
        };
        for (const Arm& a : arms) {
            for (int walker = 0; walker < 2; ++walker) {
                WFix x("w9");
                x.Voucher(20, 10);                // H's record is PRESENT; D lists it
                int calls = 0;
                const int at = walker == 0 ? 0 : 20;   // range [1,10] reads H first; the snapshot reads H at index 20
                const leveldb::Status st = a.st;
                g_undo_fetch_fault_injector = [&calls, at, st]() { return calls++ == at ? st : leveldb::Status::OK(); };
                const WOut o = walker == 0 ? WRange(x, 30, 1, 10) : WSnap(x, 30);
                g_undo_fetch_fault_injector = nullptr;
                const std::string nm = std::string(a.name) + (walker == 0 ? " (range)" : " (snapshot)");
                if (std::string(a.name) == "io_error") {
                    W_ROW("W9", !o.ok && o.f.cause == "io_error" && o.f.transient && o.lines() == 0, nm << ": io_error, transient, not accepted (ok=" << o.ok << " cause=" << o.f.cause << ")");
                } else if (std::string(a.name) == "io_corruption") {
                    W_ROW("W9", !o.ok && o.f.cause == "io_corruption" && !o.f.transient && o.lines() == 0, nm << ": io_corruption, not accepted (ok=" << o.ok << " cause=" << o.f.cause << ")");
                } else if (std::string(a.name) == "unmapped") {
                    W_ROW("W9", !o.f.notFound, nm << ": an unmapped status is not a not-found");
                    W_ROW("W9", !o.ok && o.f.cause == "missing" && !o.f.transient && o.lines() == 0, nm << ": missing, not transient, not accepted (ok=" << o.ok << " cause=" << o.f.cause << " lines=" << o.lines() << ")");
                } else {
                    W_ROW("W9", o.ok && o.lines() == 1 && WHas(o.log, WLine(10, 20)), nm << ": the injected not-found is accepted with one line (ok=" << o.ok << " cause=" << o.f.cause << " lines=" << o.lines() << ")");
                }
            }
        }
    }
    {   // W14: H accounted for, and a block below it with no voucher still fails
        WFix x("w14");
        x.Remove(10);
        x.Voucher(20, 10);
        x.Remove(3);
        const WOut r = WRange(x, 30, 1, 30);
        const WOut s = WSnap(x, 30);
        W_ROW("W14", r.failsMissingAt(3, x.H(3)) && r.lines() == 1 && WHas(r.log, WLine(10, 20)), "range walk: one line for H, then fails missing at 3 (ok=" << r.ok << " lines=" << r.lines() << " h=" << r.f.height << ")");
        W_ROW("W14", s.failsMissingAt(3, x.H(3)) && s.lines() == 1 && WHas(s.log, WLine(10, 20)), "snapshot walk: one line for H, then fails missing at 3 (ok=" << s.ok << " lines=" << s.lines() << " h=" << s.f.height << ")");
        W_ROW("W7", WSame(r, s), "W14: both walkers answer alike");
    }
    std::cout << " done\n";
}

// ---- integrity_walk_guards: W11 (source) and W16 (stop flag) ----
std::string WBodyOf(const std::string& code, const std::string& sig) {
    const size_t at = code.find(sig);
    if (at == std::string::npos) return std::string();
    const size_t open = code.find('{', at);
    int depth = 0;
    for (size_t i = open; i < code.size(); ++i) {
        if (code[i] == '{') ++depth;
        else if (code[i] == '}' && --depth == 0) return code.substr(open, i - open + 1);
    }
    return std::string();
}

void test_integrity_walk_guards() {
    std::cout << "  test_integrity_walk_guards..." << std::flush;
    namespace fs = std::filesystem;
    {   // W16: the stop flag reaches the voucher search
        WFix x("w16");
        x.Remove(22);   // snapshot index 8 (tip 30 first), no voucher
        std::atomic<bool> stop{true};
        const WOut a = WSnap(x, 30, 1, &stop);
        W_ROW("W16", !a.ok && a.f.cause == "aborted_for_shutdown" && a.lines() == 0, "abort flag set: the walk returns aborted_for_shutdown with no accepted line (ok=" << a.ok << " cause=" << a.f.cause << ")");
        const WOut b = WSnap(x, 30, 1, nullptr);
        W_ROW("W16", !b.ok && b.f.cause == "missing" && b.f.height == 22, "control, no flag: fails missing at 22 (cause=" << b.f.cause << " h=" << b.f.height << ")");
    }
    const std::string src = SourceScan::FindSrcDir();
    const std::string utxo = SourceScan::StripComments(SourceScan::ReadFile(src + "/node/utxo_set.cpp"));
    const std::string chainSrc = SourceScan::StripComments(SourceScan::ReadFile(src + "/consensus/chain.cpp"));
    const std::string helper = WBodyOf(utxo, "bool CUTXOSet::IsRecordGapAccountedFor(");
    const std::string rangeW = WBodyOf(utxo, "bool CUTXOSet::VerifyUndoDataInRange(");
    const std::string snapW = WBodyOf(utxo, "bool CUTXOSet::VerifyUndoDataFromSnapshot(");
    const std::string fetchW = WBodyOf(utxo, "bool FetchAndVerifyUndo(");
    W_ROW("W11", !rangeW.empty() && !snapW.empty() && !fetchW.empty() && !helper.empty(), "(setup) found the helper, both walkers and the fetch primitive");
    // (a) every non-test reader of a record's presence goes through the helper for an absent record.
    for (auto& e : fs::recursive_directory_iterator(src)) {
        if (!e.is_regular_file()) continue;
        const std::string p = e.path().generic_string();
        if (p.find("/test/") != std::string::npos) continue;
        const std::string ext = e.path().extension().string();
        if (ext != ".cpp" && ext != ".h") continue;
        const std::string code = SourceScan::StripComments(SourceScan::ReadFile(p));
        if (!WHas(code, "FetchAndVerifyUndo(") && !WHas(code, "HasUndoData(")) continue;
        const bool allowed = p.find("/node/utxo_set.") != std::string::npos || p.find("/consensus/chain.cpp") != std::string::npos;
        W_ROW("W11", allowed, "(a) " << p << " reads a record's presence outside the known set");
    }
    W_ROW("W11", WCount(chainSrc, "HasUndoData(") == 2, "(a) chain.cpp has exactly the two known presence reads (" << WCount(chainSrc, "HasUndoData(") << ")");
    {
        const size_t at = chainSrc.find("HasUndoData(p->GetBlockHash())");
        const size_t fl = chainSrc.find("FlagChainRebuild(", at == std::string::npos ? 0 : at);
        W_ROW("W11", at != std::string::npos && fl != std::string::npos &&
                     chainSrc.substr(at, fl - at).find("if (pUTXOSet->IsRecordGapAccountedFor(") != std::string::npos &&
                     chainSrc.substr(at, fl - at).find("false &&") == std::string::npos,
              "(a) the rollback check asks the helper before it flags a rebuild");
    }
    W_ROW("W11", WCount(utxo, "FetchAndVerifyUndo(") == 3, "(a) FetchAndVerifyUndo: its definition and the two walk loops only (" << WCount(utxo, "FetchAndVerifyUndo(") << ")");
    {
        const std::string r = SourceScan::StripComments(SourceScan::ReadFile(src + "/node/chainstate_integrity_monitor.cpp"));
        W_ROW("W11", WCount(r, "VerifyUndoDataFromSnapshot(") == 1 && !WHas(r, "HasUndoData(") && !WHas(r, "FetchAndVerifyUndo("), "(a) the monitor calls only the snapshot walker");
        for (const char* n : {"dilithion-node.cpp", "dilv-node.cpp"}) {
            const std::string m = SourceScan::NodeCode(n);
            W_ROW("W11", WCount(m, "VerifyUndoDataInRange(") == 1 && !WHas(m, "HasUndoData(") && !WHas(m, "FetchAndVerifyUndo("), "(a) " << n << " start-up calls only the range walker");
        }
    }
    // (b) the helper and both walkers read no activation height, chain parameters or gate token.
    for (const std::string* b : {&helper, &rangeW, &snapW, &fetchW}) {
        W_ROW("W11", !WHas(*b, "g_chainParams") && !WHas(*b, "Activation") && !WHas(*b, "v460") && !WHas(*b, "ChainParams"),
              "(b) no activation height, chain parameters or gate token in the helper or a walker");
    }
    // (c) one helper, called from both walk loops and the rollback check.
    W_ROW("W11", WCount(utxo, "IsRecordGapAccountedFor(") == 3 && WCount(rangeW, "IsRecordGapAccountedFor(") == 1 && WCount(snapW, "IsRecordGapAccountedFor(") == 1,
          "(c) one definition, one call in each walk loop (" << WCount(utxo, "IsRecordGapAccountedFor(") << " in utxo_set.cpp)");
    W_ROW("W11", WCount(chainSrc, "IsRecordGapAccountedFor(") == 1, "(c) one call in chain.cpp, at the rollback check");
    // each walk loop's call is live: the helper is asked under the plain not-found test, with no other term
    W_ROW("W11", WCount(rangeW, "if (failure_out.notFound) {") == 1 && WCount(snapW, "if (failure_out.notFound) {") == 1,
          "(c) each walk loop asks the helper under the plain not-found test");
    std::cout << " done\n";
}

}  // namespace

int main() {
    std::cout << "\n=== v4.4 chainstate-integrity tests ===\n"
              << "    Block 4 (startup walk): CUTXOSet::VerifyUndoDataInRange\n"
              << "    Block 7 (periodic monitor): ChainstateIntegrityMonitor\n"
              << std::endl;
    try {
        std::cout << "[startup walk]" << std::endl;
        test_integrity_passes_on_clean_chainstate();
        test_integrity_fails_on_missing_undo();
        test_integrity_fails_on_checksum_corruption();
        test_integrity_short_window_skips_below_checkpoint();

        std::cout << "[periodic monitor]" << std::endl;
        test_periodic_monitor_passes_on_clean_chain();
        test_periodic_monitor_fails_on_runtime_corruption();
        test_periodic_monitor_clean_shutdown();
        test_periodic_monitor_skips_orphan_on_reorg();

        std::cout << "[self-heal / transient tolerance]" << std::endl;
        test_transient_classification_never_masks_real_corruption();
        test_classify_undo_fetch_status_mapping();
        test_monitor_routes_injected_faults();
        test_retry_loop_confirms_reproducible_corruption();
        test_persistent_ioerror_escalates_but_never_bricks();

        std::cout << "[CON-21(a) post-commit flush]" << std::endl;
        test_con21_post_commit_flush_failure_does_not_fail_applyblock();

        std::cout << "[CON-21(a) post-commit flush — undo side]" << std::endl;
        test_con21_undo_post_commit_flush_failure_does_not_fail_disconnecttip();
        test_con21_undo_reconstruct_post_commit_flush_failure_does_not_fail_undoblock();

        std::cout << "[W integrity readers]" << std::endl;
        test_integrity_walk_record_gap_accounted_for();
        test_integrity_walk_record_gap_still_fails_otherwise();
        test_integrity_walk_guards();
        std::cout << "  W checks: " << g_w_checks << " run, " << g_w_fail << " failed" << std::endl;
        if (g_w_fail != 0) return 1;

        std::cout << "\n=== All 16 tests passed ===\n" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Test failed: " << e.what() << std::endl;
        return 1;
    } catch (...) {
        std::cerr << "Test failed (unknown)" << std::endl;
        return 1;
    }
}
