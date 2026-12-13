// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// REORG-WAL ABORT SEMANTICS — resolved BY CONSTRUCTION, not by opinion.
//
// WHY THIS FILE EXISTS. Two independent reviews of the branch
// reached OPPOSITE conclusions about the same line — the AbortReorg() call on
// the port path's unjudged-failure arm, which deletes the reorg WAL after
// disconnects have already been committed:
//
//   Reader A: a PRECONDITION VIOLATION. reorg_wal.h documents AbortReorg for
//             "when reorg is rolled back in-memory BEFORE any changes
//             persisted", assuming "the in-memory rollback should have restored
//             the original state". Here disconnects HAVE persisted and no
//             rollback occurred, so deleting the crash record destroys the only
//             evidence a reorg was abandoned mid-flight.
//
//   Reader B: CORRECT AS WRITTEN. The WAL has no replay or repair path — its
//             only reader is InitializeWAL, which on HasIncompleteReorg()
//             refuses to start the node and demands -reindex. So leaving it
//             armed would impose a full reindex over a TRANSIENT local fault,
//             which is precisely the permanent-harm-for-a-node-fault outcome
//             CON-11 exists to prevent.
//
// A third opinion would just be a third opinion. Both claims are about
// OBSERVABLE BEHAVIOUR — what does a node actually do on restart with the WAL
// left armed — so the disagreement is decidable by running it. That is what
// this file does. The design choice follows from the measurement rather than
// the measurement being chosen to fit a design.
//
// These tests deliberately assert the BEHAVIOUR, not either reader's framing,
// so they stay valid whichever way the design question is later settled.

#include <consensus/chain.h>
#include <consensus/reorg_wal.h>
#include <primitives/block.h>
#include <test/test_only_selector.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

namespace {

// Each case gets its own directory so an armed WAL from one cannot leak into
// another and silently make a later assertion pass or fail for the wrong
// reason.
std::string MakeScratchDir(const char* tag)
{
    std::filesystem::path base =
        std::filesystem::temp_directory_path() / (std::string("dil_wal_") + tag);
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base, ec);
    return base.string();
}

uint256 SeedHash(uint8_t seed)
{
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = seed;
    return h;
}

// Arm a WAL exactly as the port path does before a connect failure: begin the
// reorg, enter the disconnect phase, and record one COMMITTED disconnect.
void ArmWALWithCommittedDisconnect(CReorgWAL& wal)
{
    const std::vector<uint256> disconnects{SeedHash(0x11)};
    const std::vector<uint256> connects{SeedHash(0x22)};
    bool ok = wal.BeginReorg(SeedHash(0x01), SeedHash(0x11), SeedHash(0x22),
                             disconnects, connects);
    assert(ok && "precondition: BeginReorg must succeed or the arm is not armed");
    ok = wal.EnterDisconnectPhase();
    assert(ok && "precondition: EnterDisconnectPhase must succeed");
    ok = wal.UpdateDisconnectProgress(1);
    assert(ok && "precondition: one disconnect must be recorded as committed");
    assert(wal.IsActive() && "precondition: the WAL must be ACTIVE, else this "
                             "measures nothing");
}

// ---------------------------------------------------------------------------
// MEASUREMENT 1 — what does startup do when the WAL is LEFT ARMED?
//
// This is Reader B's claim under test: that leaving it armed refuses startup.
// ---------------------------------------------------------------------------
void test_wal_left_armed_refuses_startup()
{
    std::cout << "  test_wal_left_armed_refuses_startup..." << std::flush;

    const std::string dir = MakeScratchDir("armed");
    {
        CReorgWAL wal(dir);
        ArmWALWithCommittedDisconnect(wal);
        // NO AbortReorg, NO CompleteReorg — the process "dies" here, or the
        // code simply declines to clear it. This is the state under dispute.
    }

    // Restart: a fresh chainstate initialising against the same datadir.
    CChainState cs;
    const bool initOk = cs.InitializeWAL(dir);

    assert(!initOk &&
           "MEASURED: an armed reorg WAL makes InitializeWAL FAIL — the node "
           "does not start");
    assert(cs.RequiresReindex() &&
           "MEASURED: and it sets m_requiresReindex, i.e. the operator is "
           "required to rebuild the entire blockchain from scratch");

    std::cout << " OK (armed WAL => startup refused + reindex demanded)\n";
}

// ---------------------------------------------------------------------------
// MEASUREMENT 2 — what does startup do after AbortReorg, i.e. the code as it
// actually ships?
// ---------------------------------------------------------------------------
void test_wal_aborted_allows_startup()
{
    std::cout << "  test_wal_aborted_allows_startup..." << std::flush;

    const std::string dir = MakeScratchDir("aborted");
    {
        CReorgWAL wal(dir);
        ArmWALWithCommittedDisconnect(wal);
        const bool aborted = wal.AbortReorg();
        assert(aborted && "precondition: AbortReorg must succeed");
        assert(!wal.IsActive() && "precondition: the WAL must be cleared");
    }

    CChainState cs;
    const bool initOk = cs.InitializeWAL(dir);

    assert(initOk &&
           "MEASURED: after AbortReorg the node STARTS normally");
    assert(!cs.RequiresReindex() &&
           "MEASURED: and no reindex is demanded");

    std::cout << " OK (aborted WAL => normal startup)\n";
}

// ---------------------------------------------------------------------------
// MEASUREMENT 3 — NON-VACUITY. Measurements 1 and 2 differ only if the WAL is
// genuinely the thing deciding startup. If a clean datadir also refused, or if
// an armed one also started, one of the two above would be passing for an
// unrelated reason. This pins that the WAL is the discriminator.
// ---------------------------------------------------------------------------
void test_clean_datadir_allows_startup_control()
{
    std::cout << "  test_clean_datadir_allows_startup_control..." << std::flush;

    const std::string dir = MakeScratchDir("clean");

    CChainState cs;
    const bool initOk = cs.InitializeWAL(dir);

    assert(initOk && !cs.RequiresReindex() &&
           "control: a datadir with NO WAL must start cleanly — otherwise "
           "measurement 2 proves nothing, because startup would succeed or fail "
           "regardless of the abort");

    std::cout << " OK (control — a clean datadir starts; the WAL is the discriminator)\n";
}

// ---------------------------------------------------------------------------
// Retarget: the Case 2.5 re-apply re-plans the replacement's open record as a
// connect of the displaced tip. What a restart reads must name that plan (the
// fork point stays, the current tip becomes the fork point, the target is the
// displaced tip, the connect phase is entered), and a restart refuses it.
// ---------------------------------------------------------------------------
void test_retarget_replans_the_open_reorg_as_a_connect()
{
    std::cout << "  test_retarget_replans_the_open_reorg_as_a_connect..." << std::flush;

    const std::string dir = MakeScratchDir("retarget");
    const uint256 fork = SeedHash(0x01), oldTip = SeedHash(0x11), sibling = SeedHash(0x22);
    {
        CReorgWAL wal(dir);
        // The replacement's record: disconnect the old tip, connect the sibling.
        assert(wal.BeginReorg(fork, oldTip, sibling, {oldTip}, {sibling}) &&
               wal.EnterDisconnectPhase() && "precondition: the replacement's record");
        // The sibling is refused; the old tip is to be connected again.
        assert(wal.Retarget(oldTip, {oldTip}) && "Retarget on an open reorg writes");
        assert(wal.EnterConnectPhase());
        // Not completed: the process "dies" here with the record on disk.
    }

    CReorgWAL seen(dir);
    assert(seen.HasIncompleteReorg() && "the re-planned record is on disk and incomplete");
    assert(seen.GetPhase() == ReorgPhase::CONNECTING && "and in the connect phase");
    assert(seen.GetForkPointHash() == fork && "the fork point is unchanged");
    assert(seen.GetTargetTipHash() == oldTip && "the target is now the displaced tip, not the sibling");
    const std::string info = seen.GetIncompleteReorgInfo();
    assert(info.find("Current tip: " + fork.GetHex().substr(0, 16)) != std::string::npos &&
           "the current tip is the fork point (the disconnect side is finished)");
    assert(info.find("CONNECTING (0/1 blocks)") != std::string::npos &&
           "one block to connect, none connected");

    CChainState cs;
    assert(!cs.InitializeWAL(dir) && cs.RequiresReindex() &&
           "a restart refuses the re-planned record");

    std::cout << " OK\n";
}

// Control: Retarget needs an open reorg. With none it refuses and writes
// nothing, so it cannot create a record on its own.
void test_retarget_without_an_open_reorg_refuses_and_writes_nothing()
{
    std::cout << "  test_retarget_without_an_open_reorg_refuses_and_writes_nothing..." << std::flush;

    const std::string dir = MakeScratchDir("retarget_none");
    {
        CReorgWAL wal(dir);
        assert(!wal.Retarget(SeedHash(0x11), {SeedHash(0x11)}) && "no open reorg: refused");
        assert(!wal.IsActive());
    }
    CChainState cs;
    assert(cs.InitializeWAL(dir) && !cs.RequiresReindex() &&
           "nothing was written, so a restart is clean");

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// FOLD2, MEDIUM-2: the record survives a crash during its own rewrite.
//
// WriteWAL used to truncate the live record and rewrite it in place, and the
// constructor DELETED a file it could not read. A power cut during any rewrite
// (every phase transition and every progress update is a rewrite) therefore
// left no record, and the node adopted a best-block pointer that a reorg had
// left behind the UTXO set, silently. Now every write goes to a temp file next
// to the record, is committed to stable storage, and replaces the record in one
// step; an unreadable record is KEPT and refuses the restart; a leftover temp
// file is removed and is never the record.
// ---------------------------------------------------------------------------

std::string WalDir(const std::string& dir) { return dir + "/wal"; }
std::string RecordPath(const std::string& dir) { return dir + "/wal/reorg_pending.dat"; }
std::string TempPath(const std::string& dir) { return dir + "/wal/reorg_pending.dat.tmp"; }

std::string ReadAll(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

void WriteRaw(const std::string& path, const std::string& bytes)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

// Captures what the WAL prints to std::cerr while it is in scope.
struct CerrCapture {
    std::streambuf* old;
    std::ostringstream ss;
    CerrCapture() : old(std::cerr.rdbuf(ss.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(old); }
    std::string str() const { return ss.str(); }
};

// An armed record (DISCONNECTING, one disconnect committed) left on disk.
void LeaveArmedRecord(const std::string& dir)
{
    CReorgWAL wal(dir);
    ArmWALWithCommittedDisconnect(wal);
}

// Control (GREEN before and after): a successful write leaves the record and
// no temp file, and a fresh reader sees the latest phase.
void test_wal_every_write_leaves_the_record_and_no_temp_file()
{
    std::cout << "  test_wal_every_write_leaves_the_record_and_no_temp_file..." << std::flush;

    const std::string dir = MakeScratchDir("atomic_ok");
    CReorgWAL wal(dir);
    ArmWALWithCommittedDisconnect(wal);
    assert(std::filesystem::exists(RecordPath(dir)) && "the record is on disk");
    assert(!std::filesystem::exists(TempPath(dir)) && "and no temp file is left behind");
    assert(wal.EnterConnectPhase() && wal.UpdateConnectProgress(1));
    assert(!std::filesystem::exists(TempPath(dir)) && "still none after later rewrites");

    CReorgWAL seen(dir);
    assert(seen.HasIncompleteReorg() && seen.GetPhase() == ReorgPhase::CONNECTING &&
           "a reader sees the latest rewrite");

    std::cout << " OK\n";
}

// A record file that cannot be read is KEPT, refuses the restart, and the message
// names the file and says it could not be read.
void test_wal_unreadable_record_is_kept_and_refuses_the_restart()
{
    std::cout << "  test_wal_unreadable_record_is_kept_and_refuses_the_restart..." << std::flush;

    struct Variant {
        const char* name;
        std::function<std::string(const std::string&)> damage;
    };
    const std::vector<Variant> variants = {
        {"empty file (a truncate that never got its bytes)",
         [](const std::string&) { return std::string(); }},
        {"torn after 50 bytes",
         [](const std::string& v) { return v.substr(0, 50); }},
        {"last checksum byte flipped",
         [](const std::string& v) {
             std::string d = v;
             d.back() = static_cast<char>(d.back() ^ 0x01);
             return d;
         }},
        {"disconnect count claims 4 billion hashes",
         [](const std::string& v) {
             std::string d = v;
             for (int i = 0; i < 4; ++i) d[117 + i] = static_cast<char>(0xFF);
             return d;
         }},
        {"not a record at all",
         [](const std::string&) { return std::string(300, 'x'); }},
    };

    int n = 0;
    for (const Variant& v : variants) {
        const std::string dir = MakeScratchDir((std::string("unreadable") + std::to_string(n++)).c_str());
        LeaveArmedRecord(dir);
        const std::string valid = ReadAll(RecordPath(dir));
        assert(valid.size() > 120 && "precondition: a valid record is on disk");
        const std::string damaged = v.damage(valid);
        WriteRaw(RecordPath(dir), damaged);

        CerrCapture cap;
        CChainState cs;
        const bool initOk = cs.InitializeWAL(dir);
        const std::string printed = cap.str();

        assert(!initOk && cs.RequiresReindex() && "an unreadable record refuses the restart and asks for -reindex");
        assert(std::filesystem::exists(RecordPath(dir)) && "and the file is KEPT");
        assert(ReadAll(RecordPath(dir)) == damaged && "byte for byte as it was found");
        assert(printed.find("reorg_pending.dat") != std::string::npos &&
               printed.find("could not be read") != std::string::npos &&
               "the message names the file and says it could not be read");
        (void)v.name;
    }

    std::cout << " OK (" << variants.size() << " kinds of damage)\n";
}

// A leftover temp file is debris of a write that did not finish: removed at
// startup, never refused on, and never mistaken for the record.
void test_wal_stray_temp_file_is_removed_and_never_refuses()
{
    std::cout << "  test_wal_stray_temp_file_is_removed_and_never_refuses..." << std::flush;

    {   // no record, a stray temp: a clean start
        const std::string dir = MakeScratchDir("stray_none");
        std::filesystem::create_directories(WalDir(dir));
        WriteRaw(TempPath(dir), std::string(200, 'z'));
        CChainState cs;
        assert(cs.InitializeWAL(dir) && !cs.RequiresReindex() && "a stray temp alone does not refuse the restart");
        assert(!std::filesystem::exists(TempPath(dir)) && "and it is removed");
        assert(!std::filesystem::exists(RecordPath(dir)) && "no record was invented from it");
    }
    {   // a valid record plus a stray temp (the crash fell before the rename): the
        // record wins, whole, and the temp goes.
        const std::string dir = MakeScratchDir("stray_rec");
        LeaveArmedRecord(dir);
        const std::string valid = ReadAll(RecordPath(dir));
        WriteRaw(TempPath(dir), valid.substr(0, 70));
        CChainState cs;
        assert(!cs.InitializeWAL(dir) && cs.RequiresReindex() && "the record itself still refuses");
        assert(!std::filesystem::exists(TempPath(dir)) && "the temp is removed");
        assert(ReadAll(RecordPath(dir)) == valid && "the record is untouched");
    }

    std::cout << " OK\n";
}

// A rewrite whose temp file cannot be created fails, and the previous record on
// disk is unchanged: the same phase, readable. (A directory at the temp path
// makes the temp uncreatable on every platform, with no test seam.)
void test_wal_rewrite_whose_temp_cannot_be_created_fails_and_keeps_the_previous_record()
{
    std::cout << "  test_wal_rewrite_whose_temp_cannot_be_created_fails_and_keeps_the_previous_record..." << std::flush;

    const std::string dir = MakeScratchDir("temp_blocked");
    CReorgWAL wal(dir);
    ArmWALWithCommittedDisconnect(wal);                  // DISCONNECTING, 1 block disconnected
    const std::string before = ReadAll(RecordPath(dir));

    std::filesystem::create_directories(TempPath(dir));  // the temp cannot be created
    {
        CerrCapture cap;
        const bool ok = wal.UpdateDisconnectProgress(7);
        assert(!ok && "the rewrite fails when its temp file cannot be created");
        assert(cap.str().find("unchanged") != std::string::npos &&
               "the failure says the previous record is unchanged");
    }
    assert(ReadAll(RecordPath(dir)) == before && "and the previous record is byte for byte as it was");
    {
        CReorgWAL seen(dir);
        assert(seen.HasIncompleteReorg() && seen.GetPhase() == ReorgPhase::DISCONNECTING &&
               "the previous record is still readable, in the same phase");
    }
    assert(wal.GetPhase() == ReorgPhase::DISCONNECTING && wal.IsActive() && "the open record stays open");

    // The fault clears: the next rewrite lands and carries the new progress.
    std::filesystem::remove(TempPath(dir));
    assert(wal.UpdateDisconnectProgress(7) && "once the temp can be created the rewrite lands");
    assert(ReadAll(RecordPath(dir)) != before && "and the record changed");

    // The first write of a record is atomic too: with its temp blocked, no record appears.
    const std::string dir2 = MakeScratchDir("temp_blocked_begin");
    CReorgWAL fresh(dir2);
    std::filesystem::create_directories(TempPath(dir2));
    {
        CerrCapture cap;
        assert(!fresh.BeginReorg(SeedHash(1), SeedHash(2), SeedHash(3), {SeedHash(2)}, {SeedHash(3)}) &&
               "a first write that cannot create its temp fails");
    }
    assert(!std::filesystem::exists(RecordPath(dir2)) && "and leaves no record file at all");

    std::cout << " OK\n";
}

// The in-memory phase is the phase a restart would read. A phase write that
// fails leaves the previous record on disk, so the object goes back to it: the
// "may I close this record" test (HasIncompleteReorg) is then about the record
// that is really there.
void test_wal_failed_phase_write_restores_the_in_memory_state()
{
    std::cout << "  test_wal_failed_phase_write_restores_the_in_memory_state..." << std::flush;

    const std::string dir = MakeScratchDir("restore_phase");
    CReorgWAL wal(dir);
    assert(wal.BeginReorg(SeedHash(1), SeedHash(2), SeedHash(3), {SeedHash(2)}, {SeedHash(3)}));
    assert(!wal.HasIncompleteReorg() && "INITIALIZED is not an incomplete reorg");

    std::filesystem::create_directories(TempPath(dir));
    {
        CerrCapture cap;
        assert(!wal.EnterDisconnectPhase() && "the phase write fails");
    }
    assert(wal.GetPhase() == ReorgPhase::INITIALIZED &&
           "the object still reports INITIALIZED: that is what is on disk");
    assert(!wal.HasIncompleteReorg() && "so the record is not mistaken for one a restart refuses");

    // Retarget: a failed write keeps the previous plan.
    std::filesystem::remove(TempPath(dir));
    assert(wal.EnterDisconnectPhase() && wal.EnterConnectPhase());
    std::filesystem::create_directories(TempPath(dir));
    {
        CerrCapture cap;
        assert(!wal.Retarget(SeedHash(9), {SeedHash(9)}) && "the retarget write fails");
    }
    assert(wal.GetPhase() == ReorgPhase::CONNECTING && wal.GetTargetTipHash() == SeedHash(3) &&
           "and the plan stays the one on disk");
    CReorgWAL seen(dir);
    assert(seen.GetPhase() == ReorgPhase::CONNECTING && seen.GetTargetTipHash() == SeedHash(3));

    std::cout << " OK\n";
}

// -reindex deletes the record. It used to std::remove() the "wal" DIRECTORY,
// which fails while the record is inside it (so the record stayed, the chain data
// was wiped, and the node refused to start again). An unreadable record, which a
// restart now keeps, must be recoverable the same way.
void test_wal_reindex_discards_the_record_and_the_node_can_start()
{
    std::cout << "  test_wal_reindex_discards_the_record_and_the_node_can_start..." << std::flush;

    for (int kind = 0; kind < 2; ++kind) {
        const std::string dir = MakeScratchDir(kind == 0 ? "reindex_armed" : "reindex_unreadable");
        LeaveArmedRecord(dir);
        if (kind == 1) WriteRaw(RecordPath(dir), "torn");
        {
            CChainState cs;
            assert(!cs.InitializeWAL(dir) && cs.RequiresReindex() && "precondition: the restart refuses");
        }
        // What the old reindex did: remove the directory path. It fails, and the record stays.
        assert(std::remove(WalDir(dir).c_str()) != 0 && "the old remove() of the directory fails");
        assert(std::filesystem::exists(RecordPath(dir)) && "and the record is still there");

        WriteRaw(TempPath(dir), "debris");
        assert(CReorgWAL::DiscardRecordFiles(dir) && "the discard deletes the record");
        assert(!std::filesystem::exists(RecordPath(dir)) && !std::filesystem::exists(TempPath(dir)) &&
               "and any temp file");
        CChainState cs2;
        assert(cs2.InitializeWAL(dir) && !cs2.RequiresReindex() && "and the node can start");

        assert(CReorgWAL::DiscardRecordFiles(dir) && "discarding with nothing there is not an error");
    }

    std::cout << " OK\n";
}

} // namespace

int main(int argc, char** argv)
{
    test_only::Selector only(argc, argv);
    std::cout << "\n=== Reorg-WAL abort semantics — measured, not argued ===\n"
              << std::endl;

    if (only.ShouldRun("test_clean_datadir_allows_startup_control")) test_clean_datadir_allows_startup_control();
    if (only.ShouldRun("test_wal_left_armed_refuses_startup")) test_wal_left_armed_refuses_startup();
    if (only.ShouldRun("test_wal_aborted_allows_startup")) test_wal_aborted_allows_startup();
    if (only.ShouldRun("test_retarget_replans_the_open_reorg_as_a_connect")) test_retarget_replans_the_open_reorg_as_a_connect();
    if (only.ShouldRun("test_retarget_without_an_open_reorg_refuses_and_writes_nothing")) test_retarget_without_an_open_reorg_refuses_and_writes_nothing();
    if (only.ShouldRun("test_wal_every_write_leaves_the_record_and_no_temp_file")) test_wal_every_write_leaves_the_record_and_no_temp_file();
    if (only.ShouldRun("test_wal_unreadable_record_is_kept_and_refuses_the_restart")) test_wal_unreadable_record_is_kept_and_refuses_the_restart();
    if (only.ShouldRun("test_wal_stray_temp_file_is_removed_and_never_refuses")) test_wal_stray_temp_file_is_removed_and_never_refuses();
    if (only.ShouldRun("test_wal_rewrite_whose_temp_cannot_be_created_fails_and_keeps_the_previous_record")) test_wal_rewrite_whose_temp_cannot_be_created_fails_and_keeps_the_previous_record();
    if (only.ShouldRun("test_wal_failed_phase_write_restores_the_in_memory_state")) test_wal_failed_phase_write_restores_the_in_memory_state();
    if (only.ShouldRun("test_wal_reindex_discards_the_record_and_the_node_can_start")) test_wal_reindex_discards_the_record_and_the_node_can_start();

    std::cout << "\n=== All reorg-WAL startup measurements passed ===\n";
    std::cout
        << "\nOBSERVED BEHAVIOUR, for the design decision:\n"
        << "  armed WAL   -> InitializeWAL returns FALSE and RequiresReindex is TRUE.\n"
        << "                 The node refuses to start and demands a full reindex.\n"
        << "  AbortReorg  -> the node starts normally.\n"
        << "\nThe WAL is a fail-stop tripwire, not a redo log: nothing replays or\n"
        << "repairs from it. So the cost of leaving it armed after a TRANSIENT\n"
        << "local fault is a refused startup plus a full chain rebuild — the\n"
        << "same permanent harm CON-11 removed from the wipe path, arriving by a\n"
        << "different door. The residue to weigh is the opposite case: a genuine\n"
        << "mid-reorg crash whose record is now discarded, bounded by the fact\n"
        << "that every disconnect persists its own best-block as it goes, so the\n"
        << "node comes up at a truncated-but-consistent tip rather than a torn one.\n";
    return only.Finish();
}
