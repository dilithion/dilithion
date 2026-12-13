// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Chain-relaunch migration tests (node/chain_migration.h).
//
// Part of the main Boost test suite -- no BOOST_TEST_MODULE here, it is defined
// in test_dilithion.cpp.
//
// `relaunch_rehearsal_unattended` builds a datadir on one genesis, then runs the
// detection with a DIFFERENT compiled genesis and asserts the chain state is
// reset while wallet.dat and mik_registration.dat survive byte-identical.
//
// Its name is now historical and the header used to compound that: it claimed
// the reset happened "with zero operator input". It does not. Deletion is
// OPT-IN (MigrationOptions::consent_to_delete, --allow-chain-migration), that
// case passes ConsentingOptions(), and what it actually rehearses is the
// MECHANICS of a consented relaunch.
//
// The centrepiece for the DEFAULT behaviour is
// `proven_mismatch_deletes_nothing_without_consent`, which passes
// MigrationOptions{} and is the case that goes red if the default ever flips
// back. Read that one first.
//
// The false-positive guard (`matching_genesis_is_never_reset`) is the test that
// protects every correctly-synced node in the world; it must never be weakened.

#include <boost/test/unit_test.hpp>

#include <core/chainparams.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/chain_migration.h>
#include <node/genesis.h>
#include <primitives/block.h>
#include <test/scoped_chain_params.h>
#include <uint256.h>

#include <chrono>
#include <cstdlib>
#include <map>
#include <iostream>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

// --------------------------------------------------------------------------
// Fixtures / helpers (anonymous namespace: this TU links into the shared
// test_dilithion binary alongside ~45 other suites).
// --------------------------------------------------------------------------

struct MigTempDir {
    fs::path path;
    explicit MigTempDir(const std::string& tag) {
        const auto base = fs::temp_directory_path() / "chain_migration_tests";
        fs::create_directories(base);
        const auto stamp = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        path = base / (tag + "_" + std::to_string(stamp));
        fs::create_directories(path);
    }
    ~MigTempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);  // best-effort
    }
    MigTempDir(const MigTempDir&) = delete;
    MigTempDir& operator=(const MigTempDir&) = delete;
    std::string str() const { return path.string(); }
    std::string blocks() const { return (path / "blocks").string(); }
};

/** Point g_chainParams at regtest for the duration of a test, then restore. */
struct RegtestFixture {
    Dilithion::ChainParams params;
    Dilithion::ChainParams* saved{nullptr};
    RegtestFixture() : params(Dilithion::ChainParams::Regtest()) {
        saved = Dilithion::g_chainParams;
        Dilithion::g_chainParams = &params;
    }
    ~RegtestFixture() { Dilithion::g_chainParams = saved; }
};

/**
 * This binary's "compiled" genesis for the test.
 *
 * Deliberately NOT Genesis::GetGenesisHash(): that accessor memoises on the
 * first call anywhere in the process, and this TU shares a process with every
 * other suite. CreateGenesisBlockForChain() reads g_chainParams each call, so
 * under RegtestFixture it always yields the regtest genesis.
 */
uint256 CompiledGenesisHash() {
    CBlock g = Genesis::CreateGenesisBlockForChain();
    return g.GetHash();
}

/** A genesis block that is NOT this binary's, made by shifting nTime. */
CBlock ForeignGenesisBlock(uint32_t time_delta) {
    CBlock g = Genesis::CreateGenesisBlockForChain();
    g.nTime += time_delta;
    g.InvalidateCache();
    return g;
}

void WriteFile(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream f(p.string(), std::ios::binary | std::ios::trunc);
    f << content;
}

std::string ReadFile(const fs::path& p) {
    std::ifstream f(p.string(), std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

/** Write one block + its index under `hash`. */
bool StoreBlock(CBlockchainDB& db, const CBlock& blk, int height) {
    const uint256 h = blk.GetHash();
    if (!db.WriteBlock(h, blk)) return false;
    CBlockIndex idx(blk);
    idx.phashBlock = h;
    idx.nHeight = height;
    idx.nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
    return db.WriteBlockIndex(h, idx);
}

/** Build a child header on top of `parent`. */
CBlock ChildOf(const CBlock& parent, uint32_t bump) {
    CBlock b = parent;
    b.hashPrevBlock = parent.GetHash();
    b.nTime = parent.nTime + 1 + bump;
    b.InvalidateCache();
    return b;
}

struct FakeChain {
    uint256 genesis;
    uint256 tip;
    int tip_height = 0;
    std::vector<uint256> hashes;
};

/**
 * Fabricate a stored chain inside <datadir>/blocks.
 *
 * @param time_delta 0 -> the chain is rooted at THIS binary's genesis (control);
 *                   non-zero -> rooted at a foreign genesis (relaunch scenario).
 * @param extra      number of blocks above genesis.
 * @param skip_index_at  if >=0, deliberately omit the block index for the block
 *                   at that height, to simulate corrupt chain state.
 */
FakeChain FabricateChain(const std::string& blocks_path, uint32_t time_delta,
                         int extra, int skip_index_at = -1) {
    FakeChain fc;
    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(blocks_path));

    CBlock g = (time_delta == 0) ? Genesis::CreateGenesisBlockForChain()
                                 : ForeignGenesisBlock(time_delta);
    fc.genesis = g.GetHash();
    fc.hashes.push_back(fc.genesis);
    if (skip_index_at == 0) {
        BOOST_REQUIRE(db.WriteBlock(fc.genesis, g));
    } else {
        BOOST_REQUIRE(StoreBlock(db, g, 0));
    }

    CBlock prev = g;
    for (int h = 1; h <= extra; ++h) {
        CBlock b = ChildOf(prev, static_cast<uint32_t>(h));
        const uint256 bh = b.GetHash();
        fc.hashes.push_back(bh);
        if (skip_index_at == h) {
            BOOST_REQUIRE(db.WriteBlock(bh, b));
        } else {
            BOOST_REQUIRE(StoreBlock(db, b, h));
        }
        prev = b;
    }

    fc.tip = prev.GetHash();
    fc.tip_height = extra;
    BOOST_REQUIRE(db.WriteBestBlock(fc.tip));
    db.Close();
    return fc;
}

/** Fill a datadir with the non-chain state a real node has. */
void PopulateUserState(const fs::path& dir) {
    WriteFile(dir / "wallet.dat",             "WALLET-KEYS-DO-NOT-TOUCH-0123456789");
    WriteFile(dir / "wallet.dat.bak",         "WALLET-BACKUP-KEYS");
    WriteFile(dir / "wallet.json",            "{\"keys\":\"secret\"}");
    WriteFile(dir / "mik_registration.dat",   "MIK-REGISTRATION-POW-RESULT");
    WriteFile(dir / "peers.dat",              "PEER-ADDRESS-BOOK");
    WriteFile(dir / "banlist.dat",            "OLD-CHAIN-BANS");
    WriteFile(dir / "dilithion.conf",         "rpcuser=x\n");
    WriteFile(dir / "my_notes.txt",           "arbitrary user file");
    WriteFile(dir / "backups" / "wallet_2026.dat", "OFFLINE-WALLET-BACKUP");
}

/** Chain-derived state that is NOT inside blocks/ -- must be wiped on migrate. */
void PopulateChainDerived(const fs::path& dir) {
    for (const char* d : {"chainstate", "headers", "dna_registry", "dfmp_identity",
                          "dna_trust", "wal"}) {
        WriteFile(dir / d / "marker", "old-chain-derived-state");
    }
    WriteFile(dir / "mempool.dat",           "old mempool");
    WriteFile(dir / "fee_estimates.dat",     "old fees");
    WriteFile(dir / "dfmp_heat.dat",         "old heat");
    WriteFile(dir / "dfmp_payout_heat.dat",  "old payout heat");
}

/** Every file whose bytes MUST be identical before and after any migration. */
const char* const kMustSurvive[] = {
    "wallet.dat", "wallet.dat.bak", "wallet.json", "mik_registration.dat",
    "peers.dat", "dilithion.conf", "my_notes.txt", "backups/wallet_2026.dat",
};

std::vector<std::string> SnapshotSurvivors(const fs::path& dir) {
    std::vector<std::string> v;
    for (const char* n : kMustSurvive) v.push_back(ReadFile(dir / n));
    return v;
}

void AssertSurvivorsIntact(const fs::path& dir, const std::vector<std::string>& before) {
    for (size_t i = 0; i < sizeof(kMustSurvive) / sizeof(kMustSurvive[0]); ++i) {
        const fs::path p = dir / kMustSurvive[i];
        BOOST_REQUIRE_MESSAGE(fs::exists(p),
                              std::string("must survive but is GONE: ") + kMustSurvive[i]);
        BOOST_CHECK_MESSAGE(ReadFile(p) == before[i],
                            std::string("must survive byte-identical but CHANGED: ")
                            + kMustSurvive[i]);
    }
}

/** Discard the module's log output in tests that do not inspect it. */
struct NullSink {
    std::ostringstream out, err;
};

/**
 * Deleting chain state on a proven mismatch is OPT-IN
 * (MigrationOptions::consent_to_delete, `--allow-chain-migration`). A
 * default-constructed MigrationOptions REFUSES and deletes nothing.
 *
 * So the suite splits in two, deliberately:
 *  * cases about the migration MECHANICS -- what is removed, what is preserved,
 *    what is renamed instead of deleted, in what order -- consent explicitly
 *    via this helper, because otherwise they would never reach the machinery
 *    they exist to test and would pass for the wrong reason;
 *  * cases about the CONSENT GATE itself construct MigrationOptions{} directly.
 *
 * If you find yourself adding ConsentingOptions() to make a red test green,
 * check which of those two things the test is actually about first.
 */
static Dilithion::MigrationOptions ConsentingOptions()
{
    Dilithion::MigrationOptions o;
    o.consent_to_delete = true;
    return o;
}

} // namespace

BOOST_AUTO_TEST_SUITE(chain_migration_tests)

// ---------------------------------------------------------------------------
// THE GENESIS-BOOTSTRAP GATE. The last check in front of an irreversible write.
//
// Startup bootstraps genesis when BlockExists(genesisHash) is false, and that
// call is `return status.ok()` -- false for NotFound, Corruption AND IOError
// alike. So "genesis not found" can mean "the disk hiccuped", on a datadir
// holding ~85,000 blocks. Bootstrapping there writes a genesis, indexes it at
// height 0 with a null parent, and calls WriteBestBlock(genesisHash): the
// node's tip is reset to height 0 on top of a live index and UTXO set.
//
// The chain-migration scan does NOT catch this and is not supposed to: it
// correctly returns Match (the chain IS ours and must not be reset), and it is
// skipped entirely when the binary has no usable compiled genesis. Hence a
// separate gate, here, at the point of danger.
//
// MUTATION CONTRACTS -- each of these must turn this case RED:
//   (a) make GenesisBootstrapIsSafe return true unconditionally;
//   (b) drop the `have_best_pointer` arm;
//   (c) drop the `stored_block_count > 0` arm;
//   (d) make an un-enumerable block store resolve to "safe".
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(genesis_is_never_bootstrapped_over_an_existing_chain)
{
    using Dilithion::GenesisBootstrapIsSafe;

    const std::string kNoResidue;                       // a genuinely clean datadir
    const std::string kResidue = "chainstate/ (12 files)";   // shape DatadirChainResidue returns

    // THE ONLY shape that licenses writing a genesis: it is missing, there is
    // no tip pointer, the block store enumerated and was empty, AND no
    // chain-derived state survives outside blocks/.
    BOOST_CHECK(GenesisBootstrapIsSafe(/*present=*/false, /*best=*/false,
                                       /*enumerated=*/true, /*count=*/0, kNoResidue));

    // A tip pointer means a chain is present. Never bootstrap over it.
    BOOST_CHECK(!GenesisBootstrapIsSafe(false, /*best=*/true,  true, 0,     kNoResidue));
    BOOST_CHECK(!GenesisBootstrapIsSafe(false, /*best=*/true,  true, 84931, kNoResidue));

    // Blocks on disk mean a chain is present, tip pointer or not -- an
    // interrupted sync legitimately has blocks and no usable bestblock.
    BOOST_CHECK(!GenesisBootstrapIsSafe(false, false, true, /*count=*/1,     kNoResidue));
    BOOST_CHECK(!GenesisBootstrapIsSafe(false, false, true, /*count=*/84931, kNoResidue));

    // Could not enumerate the store at all. That is an inspection FAILURE, not
    // evidence of emptiness, and it must resolve toward refusing -- the same
    // direction every other inspection failure in this module resolves.
    BOOST_CHECK(!GenesisBootstrapIsSafe(false, false, /*enumerated=*/false, 0, kNoResidue));

    // AN EMPTY BLOCK STORE IS NOT AN EMPTY DATA DIRECTORY. blocks/ deleted or
    // recreated while a populated chainstate/ survived passes every block-store
    // test above; bootstrapping there leaves a fresh genesis coexisting with an
    // old UTXO set. The migration scan refuses this shape too, but it is skipped
    // entirely when the binary has no usable compiled genesis, so this gate
    // must not lean on it.
    BOOST_CHECK(!GenesisBootstrapIsSafe(false, false, true, 0, kResidue));

    // NON-VACUITY CONTROL. If genesis reads back fine, startup never reaches
    // the bootstrap branch, so the gate must not block an ordinary start --
    // otherwise "always return false" would satisfy every check above and
    // brick every node on the network.
    BOOST_CHECK(GenesisBootstrapIsSafe(/*present=*/true, true, true, 84931, kResidue));
    BOOST_CHECK(GenesisBootstrapIsSafe(/*present=*/true, false, false, 0,   kNoResidue));
}

// ---------------------------------------------------------------------------
// RESIDUE IS FAIL-CLOSED ON AN UNINSPECTABLE DATADIR.
//
// DatadirChainResidue used to return "" — "no residue" — when the datadir
// itself could not be stat'ed, while the leaf probe it calls (DirHoldsRealData)
// fails CLOSED on the same class of error. The leaf said "assume it holds
// something"; its caller said "assume there is nothing here".
//
// The consequence is the one this module exists to prevent: blocks/ enumerating
// empty over a surviving populated chainstate/ is a HALF-WIPED datadir, and with
// a transient NFS or permissions error the scan could reach NoStoredChain and
// GenesisBootstrapIsSafe would then permit writing a genesis over a live UTXO
// set.
//
// A non-empty return is what every caller reads as "residue present", so the
// fail-closed answer is a sentinel string.
//
// The decision is a PURE PREDICATE (DatadirInspectionResidue) for the same
// reason the two startup gates are: it is only reachable when
// std::filesystem errors, which no fixture here can force. Tested inline, a
// revert to the fail-OPEN shape stayed green — mutation M29 survived exactly
// that way before the extraction.
//
// MUTATION CONTRACTS -- each must turn this case RED:
//   (a) make DatadirInspectionResidue return "" when inspect_failed;
//   (b) make it return non-empty unconditionally (would refuse every start).
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(uninspectable_datadir_reports_residue_not_emptiness, RegtestFixture)
{
    using Dilithion::DatadirInspectionResidue;

    // THE LOAD-BEARING ARM: an inspection failure is residue, never emptiness.
    BOOST_CHECK(!DatadirInspectionResidue(true, "Input/output error").empty());
    BOOST_CHECK(!DatadirInspectionResidue(true, "").empty());
    // ...and it carries the reason, so the operator banner says why.
    BOOST_CHECK(DatadirInspectionResidue(true, "Permission denied")
                    .find("Permission denied") != std::string::npos);

    // NON-VACUITY: a successful inspection is NOT residue on its own, or every
    // node would refuse to start on a perfectly good empty datadir.
    BOOST_CHECK(DatadirInspectionResidue(false, "").empty());
    BOOST_CHECK(DatadirInspectionResidue(false, "ignored").empty());

    // A path that cannot be a directory: a REGULAR FILE standing where the
    // datadir should be. is_directory() answers false without error, which is a
    // genuine "not a directory" and must NOT be reported as residue...
    MigTempDir td("residue_failclosed");
    const fs::path as_file = td.path / "a_file_not_a_dir";
    { std::ofstream f(as_file.string()); f << "x"; }
    BOOST_CHECK(Dilithion::DatadirChainResidue(as_file.string()).empty());

    // ...and an EMPTY datadir string stays empty (nothing to inspect).
    BOOST_CHECK(Dilithion::DatadirChainResidue(std::string()).empty());

    // A real, empty datadir genuinely has no residue.
    BOOST_CHECK(Dilithion::DatadirChainResidue(td.str()).empty());

    // NON-VACUITY: a populated chainstate/ IS residue, so "empty" above is a
    // real discrimination and not this function always returning "".
    fs::create_directories(td.path / "chainstate");
    { std::ofstream f((td.path / "chainstate" / "000001.log").string()); f << "data"; }
    BOOST_CHECK(!Dilithion::DatadirChainResidue(td.str()).empty());

    // And the gate must refuse a bootstrap on any non-empty residue, which is
    // the property the sentinel relies on to be fail-closed.
    BOOST_CHECK(!Dilithion::GenesisBootstrapIsSafe(false, false, true, 0,
                                                   "<data directory could not be inspected: x>"));
}

// ---------------------------------------------------------------------------
// THE TWO FAIL-CLOSED PRE-DELETION GATES.
//
// Both used to live inline inside a 200-line function, where no mutation could
// reach them: three review rounds named them as load-bearing and untested, and
// a one-line revert to the old fail-OPEN shape would have stayed green. They
// are pure predicates now for exactly that reason — the same extraction that
// made the two main() gates testable.
//
// MUTATION CONTRACTS -- each must turn this case RED:
//   (a) FreeSpacePermitsReset ignoring space_query_failed (the old fail-open);
//   (b) KeyMaterialScanPermitsReset ignoring had_scan_error (the old
//       `|| ec) continue`, which left roots unscanned that the reset deleted);
//   (c) either returning a constant.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(pre_deletion_gates_fail_closed_on_an_inspection_failure)
{
    using Dilithion::FreeSpacePermitsReset;
    using Dilithion::KeyMaterialScanPermitsReset;
    using Dilithion::kReopenFloorBytes;

    // ---- free space -------------------------------------------------------
    // An ERRORING space() refuses, whatever number came back beside it.
    // CBlockchainDB::Open treats the same error as fatal, so on such a volume
    // the post-wipe reopen can never succeed: proceeding destroys the chain AND
    // leaves the node unbootable, with the marker re-running the wipe forever.
    BOOST_CHECK(!FreeSpacePermitsReset(/*query_failed=*/true, 0));
    BOOST_CHECK(!FreeSpacePermitsReset(/*query_failed=*/true, kReopenFloorBytes * 10));

    // Below the floor the reopen fails too. Refuse before deleting.
    BOOST_CHECK(!FreeSpacePermitsReset(false, 0));
    BOOST_CHECK(!FreeSpacePermitsReset(false, kReopenFloorBytes - 1));

    // NON-VACUITY: the ordinary case must PROCEED, or "always refuse" would
    // satisfy every check above while blocking every legitimate migration.
    BOOST_CHECK(FreeSpacePermitsReset(false, kReopenFloorBytes));
    BOOST_CHECK(FreeSpacePermitsReset(false, kReopenFloorBytes * 100));

    // ---- key material -----------------------------------------------------
    // A finding refuses: a wallet or a symlink inside a removal root would be
    // deleted with it, and key loss is unrecoverable where chain loss is a
    // resync.
    BOOST_CHECK(!KeyMaterialScanPermitsReset(/*clean=*/false, /*findings=*/true,
                                             /*scan_error=*/false));
    // An inspection ERROR refuses just as hard. "I could not look" is not
    // "there is nothing there" — that conflation left removal roots unscanned
    // which the reset then deleted anyway.
    BOOST_CHECK(!KeyMaterialScanPermitsReset(/*clean=*/false, /*findings=*/false,
                                             /*scan_error=*/true));
    // ...including when the scan otherwise believed itself clean.
    BOOST_CHECK(!KeyMaterialScanPermitsReset(/*clean=*/true, /*findings=*/false,
                                             /*scan_error=*/true));

    // NON-VACUITY: a scan that completed clean permits the reset.
    BOOST_CHECK(KeyMaterialScanPermitsReset(/*clean=*/true, false, false));
}

// ---------------------------------------------------------------------------
// CONSENT COVERS THE RESUME PATH TOO. Finishing an interrupted reset is still
// deletion, and the in-progress marker cannot establish that anyone consented
// to the run that wrote it.
//
// This matters more than it looks, because MigrationMarkerPresent deliberately
// FAILS CLOSED -- a stat error on the marker path returns "present". That was
// the right call when a reset was the default (its own comment reasoned it
// costs "at worst a repeated, idempotent reset"), but under opt-in it meant a
// permissions or I/O blip on the marker path, plus a chain the scan could not
// certify, was enough to wipe a datadir nobody had ever reset. Fail-closed
// there and consent here are safe together; either alone is not.
//
// MUTATION CONTRACT: drop the consent check from the marker-resume branch of
// MaybeMigrateForChainRelaunch and this case goes RED.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(interrupted_reset_is_not_finished_without_consent, RegtestFixture)
{
    MigTempDir td("resume_no_consent");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/7171, /*extra=*/3);
    const auto before = SnapshotSurvivors(td.path);

    // Stage exactly what a stat error on the marker path produces: the resume
    // branch is entered on a datadir whose chain is entirely intact.
    std::string werr;
    BOOST_REQUIRE(Dilithion::WriteMigrationMarker(td.str(), "test: staged marker", werr));

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);

    BOOST_CHECK(mig.action == Dilithion::MigrationAction::RefusedByOperator);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate"));
    BOOST_CHECK(db.BlockExists(fc.genesis));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// THE BEST-BLOCK REPAIR GATE -- the sibling of the one above, and the reason
// gating only the genesis write was not enough.
//
// Both startup paths answer a FAILED READ of a different key with a WRITE that
// redefines the chain, and both reads are the same three-way conflation.
// ReadBestBlock returns false for NotFound, Corruption, IOError and an empty
// value alike; the "BUG #5 FIX" answers that with WriteBestBlock(genesisHash),
// which on a synced datadir declares an ~85,000-block chain to be one block
// long while its index and UTXO set stay on disk.
//
// The legitimate shape is narrow: genesis has just been written and no tip
// exists yet, so the store holds at most one block. A larger store with no
// pointer is damage, not a fresh bootstrap, and truncating a chain to genesis
// is never the right answer to a failed READ.
//
// This comment used to justify the bound by citing WriteBlockWithIndex's atomic
// block+bestblock batch, and used to name --reindex as the remedy. Both were
// asserted without checking and both were false: that function has no
// production callers and its body is a stub, and RebuildBlockIndex rebuilds
// nothing. The bound was right; the reasons were not.
//
// MUTATION CONTRACTS -- each must turn this case RED:
//   (a) make BestBlockRepairIsSafe return true unconditionally;
//   (b) relax `stored_block_count <= 1` to any larger bound;
//   (c) make an un-enumerable store resolve to "safe".
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(best_block_is_never_reset_to_genesis_over_a_real_chain)
{
    using Dilithion::BestBlockRepairIsSafe;

    const std::string kNoResidue;
    const std::string kResidue = "chainstate/ (12 files)";

    // The genuine just-bootstrapped shape: genesis alone, no tip pointer yet.
    BOOST_CHECK(BestBlockRepairIsSafe(/*present=*/false, /*enumerated=*/true, /*count=*/1, kNoResidue));
    // A store that enumerates empty is degenerate but harmless -- there is no
    // chain to truncate, and refusing here would block a first run.
    BOOST_CHECK(BestBlockRepairIsSafe(false, true, 0, kNoResidue));

    // A REAL CHAIN with an unreadable tip pointer. Never rewrite the tip.
    BOOST_CHECK(!BestBlockRepairIsSafe(false, true, /*count=*/2, kNoResidue));
    BOOST_CHECK(!BestBlockRepairIsSafe(false, true, /*count=*/84931, kNoResidue));

    // Could not enumerate: an inspection failure is not evidence that the chain
    // is one block long.
    BOOST_CHECK(!BestBlockRepairIsSafe(false, /*enumerated=*/false, 0, kNoResidue));
    BOOST_CHECK(!BestBlockRepairIsSafe(false, /*enumerated=*/false, 84931, kNoResidue));

    // Chain-derived state outside blocks/ while the store holds at most genesis
    // is INCONSISTENT: a populated chainstate/ means blocks were connected, so
    // the block store should hold them. Rewriting the tip to genesis over a
    // live UTXO set is the mixed-state corruption the SIBLING gate refuses --
    // leaving this argument out of here was the same asymmetry that left the
    // best-block write ungated in the first place.
    //
    // THIS PINS A DELIBERATE TRADE, NOT AN IMPOSSIBLE STATE. The count==1 case
    // below is reachable: a crash in the milliseconds between genesis
    // ConnectTip writing the coinbase batch into chainstate/ and the pointer
    // write leaves exactly {genesis, residue, no pointer}, and before this arm
    // existed that self-healed. It is refused now because such a node holds a
    // partially applied UTXO batch nobody verified, and `--reset-chain` at
    // height 0 costs nothing. Trusting a pointer-less store BECAUSE it is small
    // is the same "small must mean fresh" inference that produced the original
    // bug. If that trade is ever revisited, change it deliberately -- do not
    // discover it by watching this assertion go red.
    BOOST_CHECK(!BestBlockRepairIsSafe(false, true, 0, kResidue));
    BOOST_CHECK(!BestBlockRepairIsSafe(false, true, 1, kResidue));

    // NON-VACUITY CONTROL. When the pointer reads back fine, startup never
    // enters the repair branch at all, so the gate must not block an ordinary
    // start -- otherwise "always refuse" would satisfy every check above and
    // brick every node that has one.
    BOOST_CHECK(BestBlockRepairIsSafe(/*present=*/true, true, 84931, kResidue));
    BOOST_CHECK(BestBlockRepairIsSafe(/*present=*/true, false, 0, kNoResidue));
}

// ---------------------------------------------------------------------------
// THE CONSENT GATE. A proven mismatch does NOT delete anything unless the
// operator asked for it. This binary ships no new genesis, so it has no chain
// relaunch to migrate across: every proven mismatch it can meet is a wrong
// --datadir or a defect in the scan, and neither should cost anyone a synced
// chain while nobody is watching.
//
// MUTATION CONTRACT: default `consent_to_delete` to true in MigrationOptions
// and this case goes RED on the action check.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(proven_mismatch_deletes_nothing_without_consent, RegtestFixture)
{
    MigTempDir td("consent_gate");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/4242, /*extra=*/3);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);

    // The RIGHT answer, not merely the absence of the worst one.
    BOOST_CHECK(mig.action == Dilithion::MigrationAction::RefusedByOperator);
    BOOST_CHECK(mig.scan.result == Dilithion::GenesisScanResult::Mismatch);

    // Nothing removed, and the foreign chain is still exactly where it was:
    // refusing must not be a quieter way of doing the same damage.
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate"));
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    BOOST_CHECK(db.BlockExists(fc.genesis));
    AssertSurvivorsIntact(td.path, before);
}

// ...and the same datadir with consent DOES migrate, so the case above is
// pinning the gate rather than a migration that silently stopped working.
BOOST_FIXTURE_TEST_CASE(proven_mismatch_migrates_once_consent_is_given, RegtestFixture)
{
    MigTempDir td("consent_given");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/4243, /*extra=*/3);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);

    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated, mig.error);
    BOOST_CHECK(!fs::exists(td.path / "chainstate"));
    BOOST_CHECK(!db.BlockExists(fc.genesis));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// THE FALSE-POSITIVE GUARD. This is the test that protects every correctly
// synced node on the network. A change that makes this go red is a change that
// wipes healthy nodes.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(matching_genesis_is_never_reset, RegtestFixture)
{
    MigTempDir td("match");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/4);
    BOOST_REQUIRE(fc.genesis == CompiledGenesisHash());
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));

    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_CHECK(scan.result == Dilithion::GenesisScanResult::Match);
    // (2026-08 review): a Match must be PROVEN, not assumed. The scan now
    // walks the stored tip back to its root and requires that root to BE our
    // genesis, so the healthy path costs one block-index read per block of
    // height, plus one for the tip's own index (5 for a height-4 chain),
    // instead of the two gets it used to cost. That is the price of ruling out
    // a datadir where our genesis is present but `bestblock` still names
    // another chain's tip. Bounded by the tip height and by
    // kGenesisScanMaxReads, and paid once, at startup.
    BOOST_CHECK_EQUAL(scan.walk_steps, 4 + 1);
    BOOST_CHECK_EQUAL(scan.stored_tip_height, 4);
    BOOST_CHECK(scan.stored_genesis == CompiledGenesisHash());

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);

    BOOST_CHECK(mig.action == Dilithion::MigrationAction::None);
    BOOST_CHECK(mig.reset.removed.empty());
    // Nothing chain-derived was touched either.
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    BOOST_CHECK(fs::exists(td.path / "dfmp_heat.dat"));
    BOOST_CHECK(fs::exists(td.path / "banlist.dat"));
    BOOST_CHECK(db.BlockExists(fc.genesis));
    BOOST_CHECK(db.BlockExists(fc.tip));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// THE REHEARSAL: old-genesis datadir + new-genesis binary, no operator input.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(relaunch_rehearsal_unattended, RegtestFixture)
{
    MigTempDir td("rehearsal");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    // Datadir built on a DIFFERENT genesis than this binary's.
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/7777, /*extra=*/5);
    BOOST_REQUIRE(!(fc.genesis == CompiledGenesisHash()));
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));

    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash());
    BOOST_REQUIRE_MESSAGE(scan.result == Dilithion::GenesisScanResult::Mismatch,
                          "detection failed: " + scan.detail);
    BOOST_CHECK(scan.stored_genesis == fc.genesis);
    BOOST_CHECK(scan.stored_tip == fc.tip);
    BOOST_CHECK_EQUAL(scan.stored_tip_height, 5);

    // CONSENT IS GIVEN HERE, and this comment used to deny it: it read "No
    // flags, no prompts, default options -- exactly what a miner who only
    // updated their binary gets." That stopped being true when deletion became
    // opt-in. A miner who only updates their binary now hits the consent gate
    // and EXITS, deleting nothing; the case that pins THAT is
    // proven_mismatch_deletes_nothing_without_consent, which passes
    // MigrationOptions{} and is the one that goes red if the default flips.
    //
    // What this case rehearses is the MECHANICS of a consented relaunch: that
    // the wipe completes, and that wallet.dat and mik_registration.dat survive
    // it byte-identical. That is worth a test. It is just not the unattended
    // path its name implies, and leaving the comment claiming otherwise is how
    // a passing test comes to argue for a contract the code abandoned.
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);

    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated,
                          "migration failed: " + mig.error);
    BOOST_CHECK(mig.reset.errors.empty());

    // The old chain is gone from the reopened DB...
    BOOST_REQUIRE(db.IsOpen());
    BOOST_CHECK(!db.BlockExists(fc.genesis));
    BOOST_CHECK(!db.BlockExists(fc.tip));
    uint256 leftover_tip;
    BOOST_CHECK(!db.ReadBestBlock(leftover_tip));

    // ...and so is every other piece of chain-derived state.
    for (const char* d : {"chainstate", "headers", "dna_registry", "dfmp_identity",
                          "dna_trust", "wal"}) {
        BOOST_CHECK_MESSAGE(!fs::exists(td.path / d),
                            std::string("stale chain-derived dir survived: ") + d);
    }
    for (const char* f : {"mempool.dat", "fee_estimates.dat", "dfmp_heat.dat",
                          "dfmp_payout_heat.dat"}) {
        BOOST_CHECK_MESSAGE(!fs::exists(td.path / f),
                            std::string("stale chain-derived file survived: ") + f);
    }

    // Wallet and MIK registration are byte-identical.
    AssertSurvivorsIntact(td.path, before);

    // The operator can see what happened after the fact.
    const std::string log = s.out.str();
    BOOST_CHECK(log.find("CHAIN RELAUNCH MIGRATION") != std::string::npos);
    BOOST_CHECK(log.find(fc.genesis.GetHex()) != std::string::npos);
    BOOST_CHECK(log.find(CompiledGenesisHash().GetHex()) != std::string::npos);
    BOOST_CHECK(log.find("WILL BE PRESERVED") != std::string::npos);
}

// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(wallet_files_are_byte_identical_after_migration, RegtestFixture)
{
    MigTempDir td("wallet");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    FabricateChain(td.blocks(), 4242, 3);

    const std::string wallet_before = ReadFile(td.path / "wallet.dat");
    const std::string mik_before    = ReadFile(td.path / "mik_registration.dat");
    BOOST_REQUIRE(!wallet_before.empty());
    BOOST_REQUIRE(!mik_before.empty());

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_REQUIRE(mig.action == Dilithion::MigrationAction::Migrated);

    BOOST_REQUIRE(fs::exists(td.path / "wallet.dat"));
    BOOST_REQUIRE(fs::exists(td.path / "mik_registration.dat"));
    BOOST_CHECK_EQUAL(ReadFile(td.path / "wallet.dat"), wallet_before);
    BOOST_CHECK_EQUAL(ReadFile(td.path / "mik_registration.dat"), mik_before);
    BOOST_CHECK(fs::exists(td.path / "wallet.json"));
    BOOST_CHECK(fs::exists(td.path / "backups" / "wallet_2026.dat"));
}

// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(escape_hatch_refuses_and_deletes_nothing, RegtestFixture)
{
    MigTempDir td("refuse");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), 31337, 3);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));

    Dilithion::MigrationOptions opts;
    opts.refuse = true;  // --no-chain-migration
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(), opts, s.out, s.err);

    BOOST_REQUIRE(mig.action == Dilithion::MigrationAction::RefusedByOperator);
    BOOST_CHECK(mig.reset.removed.empty());
    // NOTHING deleted -- chain state and user state both fully intact.
    BOOST_CHECK(db.IsOpen());
    BOOST_CHECK(db.BlockExists(fc.genesis));
    BOOST_CHECK(db.BlockExists(fc.tip));
    for (const char* d : {"chainstate", "headers", "dna_registry", "dfmp_identity",
                          "dna_trust", "wal"}) {
        BOOST_CHECK_MESSAGE(fs::exists(td.path / d),
                            std::string("escape hatch deleted: ") + d);
    }
    BOOST_CHECK(fs::exists(td.path / "dfmp_heat.dat"));
    BOOST_CHECK(fs::exists(td.path / "banlist.dat"));
    AssertSurvivorsIntact(td.path, before);
    BOOST_CHECK(s.err.str().find("NOTHING HAS BEEN DELETED") != std::string::npos);
}

// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(fresh_datadir_takes_normal_first_run_path, RegtestFixture)
{
    MigTempDir td("fresh");
    PopulateUserState(td.path);   // e.g. a restored wallet in a new datadir

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));   // creates an empty LevelDB
    const auto before = SnapshotSurvivors(td.path);

    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash());
    BOOST_CHECK(scan.result == Dilithion::GenesisScanResult::NoStoredChain);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);

    BOOST_CHECK(mig.action == Dilithion::MigrationAction::None);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(s.out.str().empty());
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// Corrupt chain state must FAIL LOUD, never silently wipe.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(corrupt_bestblock_pointer_fails_loud, RegtestFixture)
{
    MigTempDir td("corrupt_tip");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        // A best-block pointer naming a block that was never stored.
        uint256 phantom;
        phantom.SetHex("dead00000000000000000000000000000000000000000000000000000000beef");
        BOOST_REQUIRE(db.WriteBestBlock(phantom));
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash());
    BOOST_CHECK(scan.result == Dilithion::GenesisScanResult::Indeterminate);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);

    BOOST_REQUIRE(mig.action == Dilithion::MigrationAction::Failed);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    BOOST_CHECK(s.err.str().find("NOTHING HAS BEEN DELETED") != std::string::npos);
    AssertSurvivorsIntact(td.path, before);
}

BOOST_FIXTURE_TEST_CASE(broken_chain_link_fails_loud, RegtestFixture)
{
    MigTempDir td("corrupt_link");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    // Foreign chain of height 4 with the height-2 block index missing.
    FabricateChain(td.blocks(), 555, 4, /*skip_index_at=*/2);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash());
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Indeterminate,
                        "expected Indeterminate, got: " + scan.detail);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_REQUIRE(mig.action == Dilithion::MigrationAction::Failed);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// A datadir an UNPATCHED new-genesis binary already ran against: our genesis
// was written over the old chain and `bestblock` clobbered, leaving the old
// blocks and the whole old UTXO set behind. Must still be caught.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(residue_from_unpatched_binary_is_detected, RegtestFixture)
{
    MigTempDir td("residue");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), 9001, 3);
    {
        // Replay exactly what today's startup code does on this datadir.
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        CBlock ours = Genesis::CreateGenesisBlockForChain();
        BOOST_REQUIRE(StoreBlock(db, ours, 0));
        BOOST_REQUIRE(db.WriteBestBlock(ours.GetHash()));
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash());
    BOOST_REQUIRE_MESSAGE(scan.result == Dilithion::GenesisScanResult::Mismatch,
                          "residue not detected: " + scan.detail);
    BOOST_CHECK(scan.stored_genesis == fc.genesis);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_REQUIRE(mig.action == Dilithion::MigrationAction::Migrated);
    BOOST_CHECK(!fs::exists(td.path / "chainstate"));
    AssertSurvivorsIntact(td.path, before);
}

// A node killed mid-IBD holds many unconnected blocks at height 0 but NO second
// genesis. It must NOT be wiped -- this is the other half of the false-positive
// guard for the residue scan.
BOOST_FIXTURE_TEST_CASE(partial_sync_at_height_zero_is_not_reset, RegtestFixture)
{
    MigTempDir td("partial");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        CBlock g = Genesis::CreateGenesisBlockForChain();
        BOOST_REQUIRE(StoreBlock(db, g, 0));
        BOOST_REQUIRE(db.WriteBestBlock(g.GetHash()));
        // Downloaded-but-unconnected blocks at heights 1..6.
        CBlock prev = g;
        for (int h = 1; h <= 6; ++h) {
            CBlock b = ChildOf(prev, static_cast<uint32_t>(h));
            BOOST_REQUIRE(StoreBlock(db, b, h));
            prev = b;
        }
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash());
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match,
                        "partial sync misjudged: " + scan.detail);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action == Dilithion::MigrationAction::None);
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(backup_moves_chain_state_instead_of_deleting, RegtestFixture)
{
    MigTempDir td("backup");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), 1234, 2);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    Dilithion::MigrationOptions opts;
    opts.backup = true;
    opts.consent_to_delete = true;   // deletion is opt-in
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(), opts, s.out, s.err);

    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated, mig.error);
    BOOST_REQUIRE(!mig.backup_dir.empty());
    const fs::path bak(mig.backup_dir);
    BOOST_CHECK(fs::exists(bak / "blocks"));
    BOOST_CHECK(fs::exists(bak / "chainstate" / "marker"));
    BOOST_CHECK(fs::exists(bak / "wal" / "marker"));
    // Live datadir has a fresh empty chain again.
    BOOST_CHECK(!fs::exists(td.path / "chainstate"));
    BOOST_CHECK(db.IsOpen());
    BOOST_CHECK(!db.BlockExists(fc.genesis));
    AssertSurvivorsIntact(td.path, before);
    // Nothing was backed up under a name the reset then deleted.
    BOOST_CHECK(mig.reset.removed.empty());
}

// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(banlist_is_set_aside_not_deleted, RegtestFixture)
{
    MigTempDir td("banlist");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    FabricateChain(td.blocks(), 2468, 2);
    const std::string bans_before = ReadFile(td.path / "banlist.dat");

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_REQUIRE(mig.action == Dilithion::MigrationAction::Migrated);

    BOOST_CHECK(!fs::exists(td.path / "banlist.dat"));
    BOOST_REQUIRE(!mig.banlist_quarantined_to.empty());
    BOOST_CHECK(fs::exists(fs::path(mig.banlist_quarantined_to)));
    BOOST_CHECK_EQUAL(ReadFile(fs::path(mig.banlist_quarantined_to)), bans_before);
    // peers.dat is deliberately kept: addresses are chain-independent.
    BOOST_CHECK(fs::exists(td.path / "peers.dat"));

    // ...and it can be turned off.
    MigTempDir td2("banlist_keep");
    PopulateUserState(td2.path);
    FabricateChain(td2.blocks(), 2468, 2);
    CBlockchainDB db2;
    BOOST_REQUIRE(db2.Open(td2.blocks()));
    Dilithion::MigrationOptions keep;
    keep.consent_to_delete = true;   // deletion is opt-in
    keep.quarantine_banlist = false;
    NullSink s2;
    const auto mig2 = Dilithion::MaybeMigrateForChainRelaunch(
        db2, td2.str(), td2.blocks(), CompiledGenesisHash(), keep, s2.out, s2.err);
    BOOST_REQUIRE(mig2.action == Dilithion::MigrationAction::Migrated);
    BOOST_CHECK(fs::exists(td2.path / "banlist.dat"));
}

// ---------------------------------------------------------------------------
// Degenerate inputs must never reach the delete.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(null_expected_genesis_never_resets, RegtestFixture)
{
    MigTempDir td("nullgen");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    FabricateChain(td.blocks(), 13, 2);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, uint256());
    BOOST_CHECK(scan.result == Dilithion::GenesisScanResult::Indeterminate);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), uint256(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action == Dilithion::MigrationAction::Failed);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

BOOST_FIXTURE_TEST_CASE(empty_datadir_string_never_resets, RegtestFixture)
{
    MigTempDir td("emptydir");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    FabricateChain(td.blocks(), 99, 2);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    // An empty datadir would make ResetChainState build RELATIVE paths and
    // delete "blocks"/"chainstate" out of the process's working directory.
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, /*datadir=*/"", td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_CHECK(mig.action == Dilithion::MigrationAction::Failed);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// Process-level rehearsal support.
//
// These two cases are inert unless DILITHION_REHEARSAL_DATADIR is set. They
// exist so a real dilithion-node process can be pointed at a datadir built on
// a DIFFERENT genesis than the binary's -- which is the only way to observe the
// behaviour end to end, since the regtest genesis is a compile-time constant
// with no runtime knob (verified: no genesis env var / conf key exists).
//
//   fabricate: build <dir> holding a foreign-genesis chain + user state
//   inspect  : report what survived, for a before/after diff
// ---------------------------------------------------------------------------
namespace {
const char* RehearsalDir() { return std::getenv("DILITHION_REHEARSAL_DATADIR"); }

/** Marker key written into <dir>/chainstate so we can tell a stale old-chain
 *  UTXO database from a freshly created one. */
uint256 ChainstateMarkerHash() {
    uint256 h;
    h.SetHex("00000000000000000000000000000000000000000000000000000000c0ffee01");
    return h;
}
} // namespace

BOOST_FIXTURE_TEST_CASE(rehearsal_fabricate_datadir, RegtestFixture)
{
    const char* dir = RehearsalDir();
    if (dir == nullptr) {
        BOOST_TEST_MESSAGE("DILITHION_REHEARSAL_DATADIR not set; nothing to fabricate");
        return;
    }
    const fs::path d(dir);
    std::error_code ec;
    fs::remove_all(d, ec);
    fs::create_directories(d);

    PopulateUserState(d);
    const FakeChain fc = FabricateChain((d / "blocks").string(), /*time_delta=*/123456,
                                        /*extra=*/6);

    // A real LevelDB at <dir>/chainstate carrying an identifiable old-chain
    // entry, so we can see whether a run leaves the old UTXO database in place.
    {
        CBlockchainDB cs;
        BOOST_REQUIRE(cs.Open((d / "chainstate").string()));
        CBlock marker = ForeignGenesisBlock(123456);
        BOOST_REQUIRE(cs.WriteBlock(ChainstateMarkerHash(), marker));
        cs.Close();
    }
    for (const char* sub : {"headers", "dna_registry", "dna_trust", "wal"}) {
        WriteFile(d / sub / "marker", "old-chain-derived-state");
    }
    WriteFile(d / "dfmp_heat.dat", "old heat");

    std::cout << "REHEARSAL_FABRICATED datadir=" << d.string() << "\n"
              << "REHEARSAL_OLD_GENESIS=" << fc.genesis.GetHex() << "\n"
              << "REHEARSAL_OLD_TIP=" << fc.tip.GetHex() << " height=" << fc.tip_height << "\n"
              << "REHEARSAL_BINARY_GENESIS=" << CompiledGenesisHash().GetHex() << std::endl;
    BOOST_CHECK(!(fc.genesis == CompiledGenesisHash()));
}

BOOST_FIXTURE_TEST_CASE(rehearsal_inspect_datadir, RegtestFixture)
{
    const char* dir = RehearsalDir();
    if (dir == nullptr) {
        BOOST_TEST_MESSAGE("DILITHION_REHEARSAL_DATADIR not set; nothing to inspect");
        return;
    }
    const fs::path d(dir);
    std::cout << "REHEARSAL_INSPECT datadir=" << d.string() << std::endl;

    bool stale_chainstate = false;
    if (fs::exists(d / "chainstate")) {
        CBlockchainDB cs;
        if (cs.Open((d / "chainstate").string())) {
            stale_chainstate = cs.BlockExists(ChainstateMarkerHash());
            cs.Close();
        }
    }
    std::cout << "  old_chain_utxo_marker_present=" << (stale_chainstate ? "YES" : "no")
              << std::endl;

    if (fs::exists(d / "blocks")) {
        CBlockchainDB db;
        if (db.Open((d / "blocks").string())) {
            uint256 tip;
            const bool have = db.ReadBestBlock(tip);
            std::cout << "  bestblock=" << (have ? tip.GetHex() : std::string("<none>"))
                      << std::endl;
            std::cout << "  binary_genesis_present="
                      << (db.BlockExists(CompiledGenesisHash()) ? "YES" : "no") << std::endl;
            std::vector<uint256> all;
            db.GetAllBlockHashes(all);
            std::cout << "  blocks_in_store=" << all.size() << std::endl;
            int foreign_roots = 0;
            for (const uint256& h : all) {
                if (h == CompiledGenesisHash()) continue;
                CBlockIndex ix;
                if (db.ReadBlockIndex(h, ix) && ix.nHeight == 0) ++foreign_roots;
            }
            std::cout << "  foreign_genesis_blocks_present=" << foreign_roots << std::endl;
            db.Close();
        }
    } else {
        std::cout << "  blocks/ ABSENT" << std::endl;
    }

    for (const char* n : {"wallet.dat", "mik_registration.dat", "peers.dat",
                          "banlist.dat", "headers", "dna_registry", "wal",
                          "dfmp_heat.dat"}) {
        std::cout << "  " << n << "=" << (fs::exists(d / n) ? "present" : "GONE") << std::endl;
    }
    std::cout << "  wallet.dat_sha_proxy_len=" << ReadFile(d / "wallet.dat").size()
              << " content=" << ReadFile(d / "wallet.dat") << std::endl;
    std::cout << "  mik_registration.dat content=" << ReadFile(d / "mik_registration.dat")
              << std::endl;
}


// ===========================================================================
// 2026-08 review fold. Eight findings from independent reviews; the tests
// below cover the classes the reviewers unanimously identified as untested.
// ===========================================================================

namespace {

/**
 * A ChainEvidence the test drives directly.
 *
 * Exists for one reason: CBlockchainDB's read API returns a bare bool, so no
 * fixture built against a real LevelDB can express "the read FAILED" as
 * distinct from "the key is not there". F3 is exactly that conflation, and a
 * test that cannot state the difference cannot prove it was fixed.
 */
struct FakeEvidence : public Dilithion::ChainEvidence {
    bool open = true;
    Dilithion::DbLookup has_block = Dilithion::DbLookup::Unknown;
    Dilithion::DbLookup best      = Dilithion::DbLookup::Unknown;
    uint256 best_value;
    Dilithion::DbLookup all       = Dilithion::DbLookup::Found;
    std::vector<uint256> all_value;

    bool IsOpen() const override { return open; }
    Dilithion::DbLookup HasBlock(const uint256&) override { return has_block; }
    Dilithion::DbLookup BestBlock(uint256& out) override {
        if (best == Dilithion::DbLookup::Found) out = best_value;
        return best;
    }
    // Optional synthetic chain: hash -> (height, prev). Empty => the walk
    // cannot read anything, which is the default several cases rely on.
    struct Node { int64_t height; uint256 prev; bool prev_is_null; };
    std::map<std::string, Node> nodes;

    void AddBlock(const uint256& h, int64_t height, const uint256& prev, bool prev_is_null) {
        nodes[h.GetHex()] = Node{height, prev, prev_is_null};
        all_value.push_back(h);
    }

    Dilithion::DbLookup ReadIndex(const uint256& h, CBlockIndex& out) override {
        auto it = nodes.find(h.GetHex());
        if (it == nodes.end()) return Dilithion::DbLookup::Unknown;
        out.nHeight = static_cast<int>(it->second.height);
        out.header.hashPrevBlock = it->second.prev_is_null ? uint256() : it->second.prev;
        return Dilithion::DbLookup::Found;
    }
    Dilithion::DbLookup ReadBlockPrev(const uint256& h, uint256& prev_out) override {
        auto it = nodes.find(h.GetHex());
        if (it == nodes.end()) return Dilithion::DbLookup::Unknown;
        prev_out = it->second.prev_is_null ? uint256() : it->second.prev;
        return Dilithion::DbLookup::Found;
    }
    Dilithion::DbLookup AllBlockHashes(std::vector<uint256>& out) override {
        if (all == Dilithion::DbLookup::Found) out = all_value;
        return all;
    }
};

uint256 SomeHash(const std::string& hex_tail) {
    uint256 h;
    h.SetHex(std::string(64 - hex_tail.size(), '0') + hex_tail);
    return h;
}

} // namespace

// ---------------------------------------------------------------------------
// F1 -- CRASH SAFETY. The most important test in this file.
//
// A reset that dies between deletion steps used to leave blocks/ gone and
// chainstate/ alive. The next start saw no blocks, concluded "fresh datadir",
// and wrote the new genesis on top of a surviving old UTXO set -- the silent
// corruption this whole module exists to prevent, with the evidence destroyed.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(interrupted_reset_is_forced_to_completion, RegtestFixture)
{
    MigTempDir td("crash_resume");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    FabricateChain(td.blocks(), /*time_delta=*/4321, /*extra=*/4);
    const auto before = SnapshotSurvivors(td.path);

    // Simulate the crash: a migration that wrote its durable marker and then
    // died with blocks/ already removed but every derived directory alive.
    std::string werr;
    BOOST_REQUIRE_MESSAGE(
        Dilithion::WriteMigrationMarker(td.str(), "simulated crash mid-reset", werr), werr);
    BOOST_REQUIRE(fs::exists(Dilithion::MigrationMarkerPath(td.str())));
    {
        std::error_code ec;
        fs::remove_all(td.path / "blocks", ec);
        BOOST_REQUIRE(!ec);
    }
    // The surviving old state that must NOT be built on top of.
    BOOST_REQUIRE(fs::exists(td.path / "chainstate" / "marker"));

    // Restart. Startup reopens blocks/, which LevelDB recreates EMPTY -- the
    // exact shape in which the old code concluded "fresh data directory".
    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);

    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated,
                          "interrupted reset was not completed: " + mig.error);
    BOOST_CHECK(mig.resumed_interrupted_reset);
    BOOST_CHECK(s.out.str().find("INTERRUPTED RESET DETECTED") != std::string::npos);

    // NO MIXED STATE: every derived directory is gone, not just blocks/.
    for (const char* d : {"chainstate", "headers", "dna_registry", "dfmp_identity",
                          "dna_trust", "wal"}) {
        BOOST_CHECK_MESSAGE(!fs::exists(td.path / d),
                            std::string("old-chain state survived the resumed reset: ") + d);
    }
    for (const char* f : {"mempool.dat", "fee_estimates.dat", "dfmp_heat.dat",
                          "dfmp_payout_heat.dat"}) {
        BOOST_CHECK_MESSAGE(!fs::exists(td.path / f),
                            std::string("old-chain file survived the resumed reset: ") + f);
    }
    // The marker is cleared only after the reset AND the DB reopen succeeded.
    BOOST_CHECK(!fs::exists(Dilithion::MigrationMarkerPath(td.str())));
    BOOST_CHECK(db.IsOpen());
    AssertSurvivorsIntact(td.path, before);
}

// A second start over an already-completed reset is a harmless no-op.
BOOST_FIXTURE_TEST_CASE(interrupted_reset_resume_is_idempotent, RegtestFixture)
{
    MigTempDir td("crash_idem");
    PopulateUserState(td.path);
    const auto before = SnapshotSurvivors(td.path);
    std::string werr;
    BOOST_REQUIRE(Dilithion::WriteMigrationMarker(td.str(), "already finished", werr));

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated, mig.error);
    BOOST_CHECK(!fs::exists(Dilithion::MigrationMarkerPath(td.str())));
    AssertSurvivorsIntact(td.path, before);
}

// --no-chain-migration must NOT let a half-wiped datadir boot: starting on it
// is the corruption case. Refuse, delete nothing, exit.
BOOST_FIXTURE_TEST_CASE(interrupted_reset_with_refuse_flag_exits_without_deleting, RegtestFixture)
{
    MigTempDir td("crash_refuse");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const auto before = SnapshotSurvivors(td.path);
    std::string werr;
    BOOST_REQUIRE(Dilithion::WriteMigrationMarker(td.str(), "half done", werr));

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    Dilithion::MigrationOptions opts;
    opts.refuse = true;
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(), opts, s.out, s.err);

    BOOST_CHECK(mig.action == Dilithion::MigrationAction::RefusedByOperator);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    BOOST_CHECK(fs::exists(Dilithion::MigrationMarkerPath(td.str())));
    BOOST_CHECK(s.err.str().find("NOTHING HAS BEEN DELETED") != std::string::npos);
    AssertSurvivorsIntact(td.path, before);
}

// --skip-chain-migration-check must not become a way to boot a half-wiped
// datadir either.
BOOST_FIXTURE_TEST_CASE(skip_scan_still_resumes_an_interrupted_reset, RegtestFixture)
{
    MigTempDir td("crash_skip");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    std::string werr;
    BOOST_REQUIRE(Dilithion::WriteMigrationMarker(td.str(), "half done", werr));

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    Dilithion::MigrationOptions opts;
    opts.consent_to_delete = true;   // finishing a reset IS deletion
    opts.skip_scan = true;
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(), opts, s.out, s.err);
    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated, mig.error);
    BOOST_CHECK(mig.resumed_interrupted_reset);
    BOOST_CHECK(!fs::exists(td.path / "chainstate"));
}

// --skip-chain-migration-check downgrades exactly ONE outcome: the
// Indeterminate refusal. It must NOT switch detection off.
//
// Skipping the scan outright on a PROVEN mismatch drops startup into
// "genesis absent -> write genesis" over a live old UTXO set -- the corruption
// this module exists to prevent -- and the flag would then sit in a systemd
// unit disabling the protection forever.
BOOST_FIXTURE_TEST_CASE(skip_scan_still_migrates_a_proven_mismatch, RegtestFixture)
{
    MigTempDir td("skip_mismatch");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/8888, /*extra=*/3);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    Dilithion::MigrationOptions opts = ConsentingOptions();
    opts.skip_scan = true;
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(), opts, s.out, s.err);

    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated,
                          "--skip-chain-migration-check must not disable detection of a "
                          "PROVEN mismatch: " + mig.error);
    BOOST_CHECK(!fs::exists(td.path / "chainstate"));
    BOOST_CHECK(!db.BlockExists(fc.genesis));
    AssertSurvivorsIntact(td.path, before);
}

// ...but --skip-chain-migration-check is NOT a consent flag, and must never be
// mistaken for one. It downgrades an INDETERMINATE verdict to a warning; it
// does not authorise deleting a proven mismatch. An operator who set it to get
// past an unverifiable datadir has not thereby agreed to lose a chain.
//
// MUTATION CONTRACT: make skip_scan imply consent_to_delete in
// MaybeMigrateForChainRelaunch and this case goes RED.
BOOST_FIXTURE_TEST_CASE(skip_scan_alone_is_not_consent_to_delete, RegtestFixture)
{
    MigTempDir td("skip_not_consent");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/8889, /*extra=*/3);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    Dilithion::MigrationOptions opts;      // NO consent
    opts.skip_scan = true;
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(), opts, s.out, s.err);

    BOOST_CHECK(mig.action == Dilithion::MigrationAction::RefusedByOperator);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate"));
    BOOST_CHECK(db.BlockExists(fc.genesis));
    AssertSurvivorsIntact(td.path, before);
}

// ...and on a datadir the scan cannot certify, it starts anyway (loudly)
// instead of leaving the node unbootable -- deleting nothing.
BOOST_FIXTURE_TEST_CASE(skip_scan_downgrades_indeterminate_to_a_warning, RegtestFixture)
{
    MigTempDir td("skip_indet");
    PopulateUserState(td.path);
    CBlock foreign = ForeignGenesisBlock(31415);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        BOOST_REQUIRE(StoreBlock(db, foreign, 0));   // blocks, but no bestblock pointer
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    // Without the flag this datadir is unbootable.
    {
        NullSink s0;
        CBlockchainDB probe_db;
        const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
        BOOST_REQUIRE(scan.result == Dilithion::GenesisScanResult::Indeterminate);
        (void)probe_db; (void)s0;
    }
    Dilithion::MigrationOptions opts;
    opts.skip_scan = true;
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(), opts, s.out, s.err);

    BOOST_CHECK(mig.action == Dilithion::MigrationAction::None);
    BOOST_CHECK(mig.reset.removed.empty());
    // NOTHING deleted, and the operator was told plainly that it is on them.
    BOOST_CHECK(db.BlockExists(foreign.GetHash()));
    BOOST_CHECK(fs::exists(td.path / "blocks"));
    BOOST_CHECK(s.err.str().find("AT YOUR RISK") != std::string::npos);
    AssertSurvivorsIntact(td.path, before);
}

// F1 defence 3, independent of the marker: an old binary that crashed mid-reset
// before markers existed leaves blocks/ empty and chainstate/ populated. That
// is not a fresh datadir and must never be treated as one.
BOOST_FIXTURE_TEST_CASE(empty_blocks_with_surviving_chainstate_is_not_a_fresh_datadir,
                        RegtestFixture)
{
    MigTempDir td("residue");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);   // chainstate/, headers/, wal/, ... all populated
    const auto before = SnapshotSurvivors(td.path);
    BOOST_REQUIRE(!fs::exists(Dilithion::MigrationMarkerPath(td.str())));

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));   // empty blocks/
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Indeterminate,
                        "half-reset datadir judged as: " + scan.detail);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action == Dilithion::MigrationAction::Failed);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// A genuinely fresh datadir whose first run merely created empty LevelDB
// shells must still boot -- the residue probe tests for DATA, not existence.
BOOST_FIXTURE_TEST_CASE(empty_leveldb_shells_still_count_as_a_fresh_datadir, RegtestFixture)
{
    MigTempDir td("shells");
    PopulateUserState(td.path);
    for (const char* d : {"chainstate", "headers", "dna_registry"}) {
        fs::create_directories(td.path / d);
        WriteFile(td.path / d / "CURRENT", "MANIFEST-000001\n");
        WriteFile(td.path / d / "LOCK", "");
        WriteFile(td.path / d / "MANIFEST-000001", "");
        WriteFile(td.path / d / "000003.log", "");
    }
    BOOST_CHECK(Dilithion::DatadirChainResidue(td.str()).empty());

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::NoStoredChain,
                        "fresh datadir misjudged: " + scan.detail);
}

// F1(a): the deletion ORDER itself. blocks/ holds the only evidence of which
// chain lived here, so it must be removed LAST.
BOOST_AUTO_TEST_CASE(reset_removes_blocks_last)
{
    MigTempDir td("order");
    PopulateChainDerived(td.path);
    WriteFile(td.path / "blocks" / "000001.ldb", "block data");

    const auto rep = Dilithion::ResetChainState(td.str());
    BOOST_REQUIRE(rep.errors.empty());
    BOOST_REQUIRE(!rep.removed.empty());
    const std::string last = rep.removed.back();
    BOOST_CHECK_MESSAGE(last.size() >= 6 && last.compare(last.size() - 6, 6, "blocks") == 0,
                        "blocks/ must be removed LAST, but the last removal was: " + last);
    for (const char* d : {"chainstate", "headers", "dna_registry", "dfmp_identity",
                          "dna_trust", "wal"}) {
        BOOST_CHECK(!fs::exists(td.path / d));
    }
}

// The reset must never be able to eat the crash-safety marker.
BOOST_AUTO_TEST_CASE(reset_never_removes_the_in_progress_marker)
{
    MigTempDir td("marker_survives");
    PopulateChainDerived(td.path);
    std::string werr;
    BOOST_REQUIRE(Dilithion::WriteMigrationMarker(td.str(), "must survive the wipe", werr));
    const auto rep = Dilithion::ResetChainState(td.str());
    BOOST_REQUIRE(rep.errors.empty());
    BOOST_CHECK(fs::exists(Dilithion::MigrationMarkerPath(td.str())));
    for (const auto& p : rep.removed) {
        BOOST_CHECK(p.find(Dilithion::kMigrationMarkerName) == std::string::npos);
    }
}

// ---------------------------------------------------------------------------
// F2 -- a block-index entry claiming nHeight == 0 is not a genesis unless its
// parent is null. Believing the height field alone wipes a healthy node whose
// index holds one mislabelled entry.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(height_zero_claim_with_a_parent_is_not_a_foreign_genesis,
                        RegtestFixture)
{
    MigTempDir td("f2");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    CBlock ours = Genesis::CreateGenesisBlockForChain();
    CBlock liar = ChildOf(ours, 1);          // hashPrevBlock = our genesis, NOT null
    BOOST_REQUIRE(!liar.hashPrevBlock.IsNull());
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        BOOST_REQUIRE(StoreBlock(db, ours, 0));
        BOOST_REQUIRE(StoreBlock(db, liar, /*height=*/0));   // index LIES about the height
        BOOST_REQUIRE(db.WriteBestBlock(ours.GetHash()));
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_CHECK_MESSAGE(scan.result != Dilithion::GenesisScanResult::Mismatch,
                        "a height-0 claim with a NON-NULL parent was treated as a foreign "
                        "genesis: " + scan.detail);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK_MESSAGE(mig.action != Dilithion::MigrationAction::Migrated,
                        "NO RESET may follow an unproven height-0 claim");
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    BOOST_CHECK(db.BlockExists(ours.GetHash()));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// F3 -- "key absent" and "LevelDB read error" are not the same fact.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(bestblock_read_error_is_never_no_stored_chain)
{
    const uint256 genesis = SomeHash("11");

    // (a) The dangerous case: the read FAILED and the store holds blocks.
    //     The old code returned NoStoredChain here, and startup then wrote a
    //     new genesis over whatever survived.
    {
        FakeEvidence ev;
        ev.has_block = Dilithion::DbLookup::Unknown;   // our genesis: absent OR unreadable
        ev.best      = Dilithion::DbLookup::Unknown;   // READ ERROR
        ev.all       = Dilithion::DbLookup::Found;
        ev.all_value = { SomeHash("aa"), SomeHash("bb"), SomeHash("cc") };
        const auto r = Dilithion::ScanChainEvidence(ev, genesis, /*residue=*/"", /*checkpoints=*/{});
        BOOST_CHECK_MESSAGE(r.result == Dilithion::GenesisScanResult::Indeterminate,
                            "unreadable bestblock over a non-empty block store must be "
                            "Indeterminate, got: " + r.detail);
    }

    // (b) The store could not even be enumerated: emptiness is unproven.
    {
        FakeEvidence ev;
        ev.has_block = Dilithion::DbLookup::Unknown;
        ev.best      = Dilithion::DbLookup::Unknown;
        ev.all       = Dilithion::DbLookup::Unknown;
        const auto r = Dilithion::ScanChainEvidence(ev, genesis, "", /*checkpoints=*/{});
        BOOST_CHECK(r.result == Dilithion::GenesisScanResult::Indeterminate);
    }

    // (c) Chain-derived residue on disk vetoes NoStoredChain outright.
    {
        FakeEvidence ev;
        ev.has_block = Dilithion::DbLookup::NotFound;
        ev.best      = Dilithion::DbLookup::NotFound;
        ev.all       = Dilithion::DbLookup::Found;     // store genuinely empty
        const auto r = Dilithion::ScanChainEvidence(ev, genesis, "chainstate/", /*checkpoints=*/{});
        BOOST_CHECK_MESSAGE(r.result == Dilithion::GenesisScanResult::Indeterminate,
                            "residue must veto NoStoredChain, got: " + r.detail);
    }

    // (d) The genuine first run still has to work: proven absent, proven empty,
    //     no residue.
    {
        FakeEvidence ev;
        ev.has_block = Dilithion::DbLookup::NotFound;
        ev.best      = Dilithion::DbLookup::NotFound;
        ev.all       = Dilithion::DbLookup::Found;
        const auto r = Dilithion::ScanChainEvidence(ev, genesis, "", /*checkpoints=*/{});
        BOOST_CHECK_MESSAGE(r.result == Dilithion::GenesisScanResult::NoStoredChain,
                            "a genuinely fresh datadir must boot, got: " + r.detail);
    }

    // (e) A stored but NULL bestblock pointer is nonsense, not "no pointer".
    {
        FakeEvidence ev;
        ev.has_block  = Dilithion::DbLookup::Unknown;
        ev.best       = Dilithion::DbLookup::Found;
        ev.best_value = uint256();
        const auto r = Dilithion::ScanChainEvidence(ev, genesis, "", /*checkpoints=*/{});
        BOOST_CHECK(r.result == Dilithion::GenesisScanResult::Indeterminate);
    }
}

// The same thing through the real database: blocks on disk, no bestblock key.
BOOST_FIXTURE_TEST_CASE(blocks_without_a_bestblock_pointer_is_indeterminate, RegtestFixture)
{
    MigTempDir td("f3_real");
    PopulateUserState(td.path);
    CBlock foreign = ForeignGenesisBlock(24680);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        BOOST_REQUIRE(StoreBlock(db, foreign, 0));   // deliberately no WriteBestBlock
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Indeterminate,
                        "blocks present with no usable tip must be Indeterminate: "
                        + scan.detail);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action == Dilithion::MigrationAction::Failed);
    // `reset.removed` is default-constructed on every non-migrating path, so
    // asserting it is empty proves nothing on its own (M-6). Check the
    // filesystem and the block store directly.
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "blocks"));
    BOOST_CHECK(db.BlockExists(foreign.GetHash()));
    BOOST_CHECK(!fs::exists(Dilithion::MigrationMarkerPath(td.str())));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// Our genesis being present does NOT prove the tip descends from it.
// An aborted migration leaves our genesis written while `bestblock` still
// names the old chain's tip; the old Path A called that a Match and skipped
// the migration on a genuinely mixed data directory.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(our_genesis_present_but_tip_rooted_foreign_is_not_a_match,
                        RegtestFixture)
{
    MigTempDir td("f4");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    // A foreign chain of height 3, with `bestblock` still naming its tip...
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/5150, /*extra=*/3);
    // ...and our genesis written into the same store, bestblock untouched.
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        CBlock ours = Genesis::CreateGenesisBlockForChain();
        BOOST_REQUIRE(StoreBlock(db, ours, 0));
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    BOOST_REQUIRE(db.BlockExists(CompiledGenesisHash()));   // Path A precondition
    uint256 tip;
    BOOST_REQUIRE(db.ReadBestBlock(tip));
    BOOST_REQUIRE(tip == fc.tip);

    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_REQUIRE_MESSAGE(scan.result != Dilithion::GenesisScanResult::Match,
                          "a tip rooted at a FOREIGN genesis was certified as ours: "
                          + scan.detail);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Mismatch,
                        "expected a proven mismatch, got: " + scan.detail);
    BOOST_CHECK(scan.stored_genesis == fc.genesis);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated, mig.error);
    BOOST_CHECK(!fs::exists(td.path / "chainstate"));
    AssertSurvivorsIntact(td.path, before);
}

// The other half of the genesis-descent check: a tip that DOES descend from our genesis must still be
// a certain Match. This is the false-positive guard for the new walk.
BOOST_FIXTURE_TEST_CASE(tip_descending_from_our_genesis_is_proven_match, RegtestFixture)
{
    MigTempDir td("f4_ok");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/7);
    BOOST_REQUIRE(fc.genesis == CompiledGenesisHash());
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match, scan.detail);
    BOOST_CHECK_EQUAL(scan.stored_tip_height, 7);
    BOOST_CHECK_EQUAL(scan.walk_steps, 7 + 1);   // one index read per hop, plus the tip's own

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action == Dilithion::MigrationAction::None);
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// F5 / F6 -- the --regtest / --testnet datadir guard.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(non_mainnet_against_a_mainnet_datadir_refuses)
{
    MigTempDir td("guard");
    const fs::path dil   = td.path / "dilithion";    // stands in for ~/.dilithion
    const fs::path dilv  = td.path / "dilv";         // stands in for ~/.dilv
    const fs::path other = td.path / "regtest";
    fs::create_directories(dil);
    fs::create_directories(dilv);
    fs::create_directories(other);
    const std::vector<std::string> mainnet = { dil.string(), dilv.string() };

    // Exact spelling.
    BOOST_CHECK(Dilithion::CheckNonMainnetDatadir(true, "--regtest", dil.string(), mainnet).refuse);

    // F5: dilv-node's OWN mainnet directory. The old guard compared against the
    // DIL mainnet dir only, so this case could never fire on that binary.
    {
        const auto g = Dilithion::CheckNonMainnetDatadir(true, "--regtest", dilv.string(), mainnet);
        BOOST_CHECK(g.refuse);
        BOOST_CHECK_EQUAL(g.collided_with, dilv.string());
    }

    // F6: spellings that raw string equality lets straight through.
    const std::vector<std::string> spellings = {
        dil.string() + "/",
        dil.string() + "//",
        (dil / ".").string(),
        (dil / ".." / "dilithion").string(),
        (td.path / "." / "dilithion").string(),
    };
    for (const std::string& spelling : spellings) {
        BOOST_CHECK_MESSAGE(
            Dilithion::CheckNonMainnetDatadir(true, "--regtest", spelling, mainnet).refuse,
            "guard bypassed by the spelling: " + spelling);
    }
#ifdef _WIN32
    {
        std::string upper = dil.string();
        std::transform(upper.begin(), upper.end(), upper.begin(),
                       [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        BOOST_CHECK_MESSAGE(
            Dilithion::CheckNonMainnetDatadir(true, "--regtest", upper, mainnet).refuse,
            "guard bypassed by a Windows case difference: " + upper);
        BOOST_CHECK(Dilithion::CheckNonMainnetDatadir(
            true, "--regtest", dil.string() + "\\", mainnet).refuse);
    }
#endif

    // A real, distinct regtest directory is fine.
    BOOST_CHECK(!Dilithion::CheckNonMainnetDatadir(true, "--regtest", other.string(), mainnet).refuse);
    // A directory that does not exist yet and does not collide is fine.
    BOOST_CHECK(!Dilithion::CheckNonMainnetDatadir(
        true, "--testnet", (td.path / "nope").string(), mainnet).refuse);
    // MAINNET itself is obviously allowed to use the mainnet directory.
    BOOST_CHECK(!Dilithion::CheckNonMainnetDatadir(false, "--regtest", dil.string(), mainnet).refuse);
    // Empty inputs never refuse (and never crash).
    BOOST_CHECK(!Dilithion::CheckNonMainnetDatadir(true, "--regtest", "", mainnet).refuse);
    BOOST_CHECK(!Dilithion::CheckNonMainnetDatadir(true, "--regtest", dil.string(),
                                                   std::vector<std::string>{}).refuse);

    // The refusal carries an operator-readable explanation.
    const auto g = Dilithion::CheckNonMainnetDatadir(true, "--regtest", dil.string(), mainnet);
    BOOST_CHECK(g.message.find("REFUSING TO START") != std::string::npos);
    BOOST_CHECK(g.message.find("NOTHING HAS BEEN DELETED") != std::string::npos);
}

// ---------------------------------------------------------------------------
// F8 -- key material inside a directory the reset removes WHOLE.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(key_material_inside_chain_state_refuses_migration, RegtestFixture)
{
    MigTempDir td("f8");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    FabricateChain(td.blocks(), /*time_delta=*/777, /*extra=*/2);
    // An operator (or a bad tutorial) put a wallet inside chainstate/.
    WriteFile(td.path / "chainstate" / "wallet.dat", "KEYS-THAT-CANNOT-BE-RESYNCED");
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);

    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Failed,
                          "migration must REFUSE when key material sits in a removal root");
    BOOST_CHECK(!mig.key_material_found.empty());
    BOOST_CHECK(mig.reset.removed.empty());
    // Nothing was deleted -- not the wallet, not the chain, and no marker was left.
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "wallet.dat"));
    BOOST_CHECK_EQUAL(ReadFile(td.path / "chainstate" / "wallet.dat"),
                      std::string("KEYS-THAT-CANNOT-BE-RESYNCED"));
    BOOST_CHECK(fs::exists(td.path / "blocks"));
    BOOST_CHECK(!fs::exists(Dilithion::MigrationMarkerPath(td.str())));
    BOOST_CHECK(s.err.str().find("NOTHING HAS BEEN DELETED") != std::string::npos);
    AssertSurvivorsIntact(td.path, before);
}

BOOST_AUTO_TEST_CASE(key_material_scan_recognises_wallets_and_ignores_leveldb)
{
    // Must fire.
    for (const char* n : {"wallet.dat", "wallet.json", "WALLET.DAT", "wallet_backup",
                          "mik_registration.dat", "node.key", "server.pem",
                          "my_privkey", "masterkey.bin", "mnemonic.txt"}) {
        BOOST_CHECK_MESSAGE(Dilithion::LooksLikeKeyMaterial(n),
                            std::string("must be treated as key material: ") + n);
    }
    // Must NOT fire -- these are ordinary LevelDB / WAL / chain internals, and
    // a false positive here makes migration impossible forever.
    for (const char* n : {"CURRENT", "LOCK", "LOG", "LOG.old", "MANIFEST-000001",
                          "000123.ldb", "000124.log", "000125.sst", "marker",
                          "reorg_wal.000001", "heat.dat", "peers.dat"}) {
        BOOST_CHECK_MESSAGE(!Dilithion::LooksLikeKeyMaterial(n),
                            std::string("false positive on chain internals: ") + n);
    }
}

BOOST_AUTO_TEST_CASE(key_material_scan_passes_a_clean_datadir)
{
    MigTempDir td("f8_clean");
    PopulateUserState(td.path);      // wallets at the datadir ROOT: never removed
    PopulateChainDerived(td.path);
    WriteFile(td.path / "blocks" / "000001.ldb", "chain data");
    const auto rep = Dilithion::ScanRemovalRootsForKeyMaterial(td.str());
    BOOST_CHECK_MESSAGE(rep.safe_to_delete,
                        "clean datadir refused: " + rep.scan_error
                        + (rep.findings.empty() ? std::string() : (" / " + rep.findings.front())));
}


// ---------------------------------------------------------------------------
// H-4 (adversarial review fold): proving ancestry is NOT enough on its own.
//
// If an UNPATCHED new-genesis binary ran here and connected even ONE block of
// the new chain, the tip legitimately descends from our genesis while the
// ENTIRE old chain and the old UTXO set still sit in the data directory. Path
// C only catches that shape while the tip is still AT our genesis; above
// height 0 this residue check is the only thing that sees it.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(new_chain_started_on_top_of_an_old_one_is_still_caught,
                        RegtestFixture)
{
    MigTempDir td("h4_mixed");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    // The old chain, still entirely present.
    const FakeChain old_chain = FabricateChain(td.blocks(), /*time_delta=*/6060, /*extra=*/3);

    // What an unpatched new-genesis binary did next: wrote our genesis, then
    // connected one block of the NEW chain and pointed bestblock at it.
    CBlock ours = Genesis::CreateGenesisBlockForChain();
    CBlock ours_1 = ChildOf(ours, 11);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        BOOST_REQUIRE(StoreBlock(db, ours, 0));
        BOOST_REQUIRE(StoreBlock(db, ours_1, 1));
        BOOST_REQUIRE(db.WriteBestBlock(ours_1.GetHash()));
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());

    // The tip genuinely DOES descend from our genesis -- that is exactly why
    // ancestry alone is not a sufficient certificate.
    BOOST_REQUIRE_MESSAGE(scan.result != Dilithion::GenesisScanResult::Match,
                          "a datadir mixing a new chain on top of an old one was certified "
                          "clean: " + scan.detail);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Mismatch,
                        "expected a proven mismatch, got: " + scan.detail);
    BOOST_CHECK(scan.stored_genesis == old_chain.genesis);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::Migrated, mig.error);
    BOOST_CHECK(!fs::exists(td.path / "chainstate"));   // the stale old UTXO set is gone
    BOOST_CHECK(!db.BlockExists(old_chain.genesis));
    AssertSurvivorsIntact(td.path, before);
}

// The false-positive guard for that residue check. A healthy synced node holds
// side-branch and orphan blocks above height 0; none of them is a chain root,
// and none of them may cost the operator a resync.
BOOST_FIXTURE_TEST_CASE(orphans_and_side_branches_are_not_foreign_residue, RegtestFixture)
{
    MigTempDir td("h4_orphans");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/5);
    BOOST_REQUIRE(fc.genesis == CompiledGenesisHash());

    // Blocks the store legitimately holds that are NOT on the active chain:
    // a competing branch off height 2, and a batch of unconnected downloads.
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        CBlock g = Genesis::CreateGenesisBlockForChain();
        CBlock side = ChildOf(g, 900);
        BOOST_REQUIRE(StoreBlock(db, side, 1));
        CBlock prev = side;
        for (int h = 2; h <= 6; ++h) {
            CBlock b = ChildOf(prev, static_cast<uint32_t>(900 + h));
            BOOST_REQUIRE(StoreBlock(db, b, h));
            prev = b;
        }
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match,
                        "a healthy node with side-branch blocks was misjudged: " + scan.detail);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action == Dilithion::MigrationAction::None);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    BOOST_CHECK(db.BlockExists(fc.tip));
    AssertSurvivorsIntact(td.path, before);
}

// H-1 (adversarial review fold): a marker is written just BEFORE the first
// destructive step, so a run that died between the two -- or an operator who
// restored a good data directory underneath a stale marker -- leaves a
// perfectly coherent datadir wearing an alarming flag. Wiping it would destroy
// a correct, fully-synced chain with no scan and no consent.
BOOST_FIXTURE_TEST_CASE(stale_marker_over_an_intact_chain_deletes_nothing, RegtestFixture)
{
    MigTempDir td("stale_marker");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    // A correct, fully-synced chain on THIS binary's genesis.
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/6);
    BOOST_REQUIRE(fc.genesis == CompiledGenesisHash());
    std::string werr;
    BOOST_REQUIRE(Dilithion::WriteMigrationMarker(td.str(), "stale: nothing was deleted", werr));
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);

    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::None,
                          "an intact chain was wiped because of a stale marker: " + mig.error);
    BOOST_CHECK(!mig.resumed_interrupted_reset);
    BOOST_CHECK(mig.reset.removed.empty());
    // The chain, the derived state, and the marker: chain kept, marker cleared.
    BOOST_CHECK(db.BlockExists(fc.genesis));
    BOOST_CHECK(db.BlockExists(fc.tip));
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    BOOST_CHECK(fs::exists(td.path / "wal" / "marker"));
    BOOST_CHECK(!fs::exists(Dilithion::MigrationMarkerPath(td.str())));
    AssertSurvivorsIntact(td.path, before);
}

// B-2 (adversarial review fold): re-writing an inherited marker must never be
// able to destroy it. Presence is the load-bearing fact, so a marker that is
// already there is left exactly as it is.
BOOST_AUTO_TEST_CASE(rewriting_an_existing_marker_preserves_it)
{
    MigTempDir td("marker_rewrite");
    std::string werr;
    BOOST_REQUIRE(Dilithion::WriteMigrationMarker(td.str(), "ORIGINAL-CONTENT", werr));
    const std::string first = Dilithion::ReadMigrationMarker(td.str());
    BOOST_CHECK(first.find("ORIGINAL-CONTENT") != std::string::npos);

    // A second write (what the resume path does) must be a no-op, not a
    // truncate-then-maybe-fail.
    BOOST_REQUIRE(Dilithion::WriteMigrationMarker(td.str(), "SECOND", werr));
    BOOST_CHECK(Dilithion::MigrationMarkerPresent(td.str()));
    BOOST_CHECK_EQUAL(Dilithion::ReadMigrationMarker(td.str()), first);
}

// L-3: a torn marker write must not garble an operator's terminal.
BOOST_AUTO_TEST_CASE(marker_content_is_scrubbed_before_display)
{
    std::string torn = "stored_genesis=abc";
    torn.push_back(0x1b); torn += "[2J";
    torn.push_back(0x00);
    torn.push_back(static_cast<char>(0xff));
    const std::string safe = Dilithion::SanitizeMarkerForDisplay(torn);
    for (char c : safe) {
        const unsigned char u = static_cast<unsigned char>(c);
        BOOST_CHECK(u >= 0x20 && u <= 0x7E);
    }
    BOOST_CHECK(Dilithion::SanitizeMarkerForDisplay(std::string(5000, 'x')).size() < 300u);
}


// ---------------------------------------------------------------------------
// M-2 (adversarial review fold): a removal root that resolves OUTSIDE the data
// directory.
//
// std::filesystem::remove_all follows a resolved directory. If <datadir>/blocks
// is a link or a Windows junction pointing at, say, the user's home directory,
// the wipe deletes the TARGET's contents -- outside the datadir, wallet files
// included. is_symlink is not a reliable answer for a Windows junction across
// libstdc++ and MSVC, so the scan tests CONTAINMENT instead of the mechanism.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(removal_root_resolving_outside_the_datadir_is_refused)
{
    MigTempDir td("escape");
    const fs::path datadir  = td.path / "node";
    const fs::path outside  = td.path / "somewhere_else";
    fs::create_directories(datadir);
    fs::create_directories(outside);
    WriteFile(outside / "wallet.dat", "KEYS-OUTSIDE-THE-DATADIR");

    const std::string canon_base =
        Dilithion::detail::NormalisePathForCompare(datadir.string());
    BOOST_REQUIRE(!canon_base.empty());

    // Contained paths are fine, in every spelling.
    BOOST_CHECK(!Dilithion::EscapesDatadir(datadir / "blocks", canon_base));
    BOOST_CHECK(!Dilithion::EscapesDatadir(datadir / "blocks" / "000001.ldb", canon_base));
    BOOST_CHECK(!Dilithion::EscapesDatadir(datadir / "." / "chainstate", canon_base));
    BOOST_CHECK(!Dilithion::EscapesDatadir(datadir, canon_base));

    // Anything resolving out of the datadir is not.
    BOOST_CHECK(Dilithion::EscapesDatadir(outside, canon_base));
    BOOST_CHECK(Dilithion::EscapesDatadir(outside / "wallet.dat", canon_base));
    BOOST_CHECK(Dilithion::EscapesDatadir(datadir / ".." / "somewhere_else", canon_base));
    BOOST_CHECK(Dilithion::EscapesDatadir(datadir / ".." / "somewhere_else" / "wallet.dat",
                                          canon_base));

    // A sibling whose name merely STARTS with the datadir's name must not be
    // mistaken for something inside it ("/data" does not contain "/database").
    const fs::path lookalike = fs::path(datadir.string() + "_backup");
    fs::create_directories(lookalike);
    BOOST_CHECK_MESSAGE(Dilithion::EscapesDatadir(lookalike, canon_base),
                        "prefix-only match treated as contained: " + lookalike.string());
    BOOST_CHECK(Dilithion::EscapesDatadir(lookalike / "wallet.dat", canon_base));
}

// A real link, where the platform lets the test create one. Skipped rather than
// failed where it does not (unprivileged Windows), so the suite stays honest
// about what it actually proved.
BOOST_AUTO_TEST_CASE(symlinked_removal_root_refuses_migration)
{
    MigTempDir td("escape_link");
    const fs::path datadir = td.path / "node";
    const fs::path outside = td.path / "real_chainstate";
    fs::create_directories(datadir);
    fs::create_directories(outside);
    WriteFile(outside / "wallet.dat", "KEYS-REACHED-THROUGH-A-LINK");

    std::error_code lec;
    fs::create_directory_symlink(outside, datadir / "chainstate", lec);
    if (lec) {
        BOOST_TEST_MESSAGE("symlink creation not permitted here ("
                           + lec.message() + "); containment is covered by "
                           "removal_root_resolving_outside_the_datadir_is_refused");
        return;
    }

    const auto rep = Dilithion::ScanRemovalRootsForKeyMaterial(datadir.string());
    BOOST_CHECK_MESSAGE(!rep.safe_to_delete,
                        "a chainstate/ symlink pointing out of the datadir was accepted "
                        "as safe to delete");
    BOOST_CHECK(!rep.findings.empty());
    // And the file behind the link is still there, untouched.
    BOOST_CHECK(fs::exists(outside / "wallet.dat"));
}


// H-2 (adversarial review fold): the auto_rebuild marker is itself an
// in-progress record -- its presence is what tells the next start that a wipe
// is owed (BUG #277 recovery). Removing it in the first pass re-opened the very
// window the kRemoveDirs ordering closes, for the ONE caller that has no other
// marker. It must outlive everything it promises to remove.
BOOST_AUTO_TEST_CASE(reset_removes_the_auto_rebuild_marker_dead_last)
{
    MigTempDir td("order_marker");
    PopulateChainDerived(td.path);
    WriteFile(td.path / "blocks" / "000001.ldb", "block data");
    WriteFile(td.path / "auto_rebuild", "UTXO corruption at height 42");

    const auto rep = Dilithion::ResetChainState(td.str());
    BOOST_REQUIRE(rep.errors.empty());
    BOOST_REQUIRE(!rep.removed.empty());

    const std::string last = rep.removed.back();
    BOOST_CHECK_MESSAGE(
        last.size() >= 12 && last.compare(last.size() - 12, 12, "auto_rebuild") == 0,
        "the auto_rebuild marker must be removed LAST, after blocks/, but the last "
        "removal was: " + last);

    // ...and it must come strictly after blocks/, which itself comes after the
    // derived directories.
    size_t idx_blocks = rep.removed.size(), idx_marker = rep.removed.size();
    for (size_t i = 0; i < rep.removed.size(); ++i) {
        const std::string& r = rep.removed[i];
        if (r.size() >= 6 && r.compare(r.size() - 6, 6, "blocks") == 0) idx_blocks = i;
        if (r.size() >= 12 && r.compare(r.size() - 12, 12, "auto_rebuild") == 0) idx_marker = i;
    }
    BOOST_REQUIRE(idx_blocks < rep.removed.size());
    BOOST_REQUIRE(idx_marker < rep.removed.size());
    BOOST_CHECK_MESSAGE(idx_marker > idx_blocks,
                        "auto_rebuild was removed BEFORE blocks/ -- a crash in between "
                        "leaves a full block store, an empty UTXO set, and no marker");
    BOOST_CHECK(!fs::exists(td.path / "auto_rebuild"));
}


// ===========================================================================
// CHECKPOINT-BOUNDED ANCESTRY WALK
//
// A checkpoint is a (height, hash) pair compiled into THIS binary asserting
// "our canonical chain has this block at this height". Reaching one during the
// walk is therefore a complete proof of ancestry -- our checkpoint descends
// from our genesis by construction -- so the walk can stop there instead of
// grinding to height 0.
//
// The MISS is the half that must NOT be load-bearing, and this comment used to
// say the opposite -- that a different block at a pinned height "is positive
// proof of a foreign chain". That sentence is the exact reasoning that once
// shipped a defect here, GREEN, pinned by a test written to match it.
//
// It is wrong. A checkpoint miss proves disagreement with this binary's
// preferred HISTORICAL chain. It does not prove a foreign GENESIS -- different
// claims. DIL's highest pin sits at height 84,931, taken AT the live tip and
// so zero blocks deep, while Consensus::MAX_REORG_DEPTH is 60: consensus
// permits honest reorgs straight across that pin, so an ordinary node that
// lost an orphan race is legitimately "refuted" by it. Treating that as proof
// of a foreign chain would have deleted a healthy node's ~85,000 blocks, and
// on a re-pin at an orphaned cutover tip it would have done so fleet-wide.
//
// So: a MATCH may short-circuit the walk (it proves ancestry, and the failure
// direction is merely a longer walk). A MISS records a diagnostic and the walk
// CONTINUES to the root. Depth is not the discriminator at any value -- a
// same-genesis fork deeper than any margin is still same-genesis -- the root
// is. The cases below pin exactly that, and they assert the verdict that is
// CORRECT, not merely that the worst verdict is absent.
// ===========================================================================

namespace {

/** A checkpoint pinning the REAL hash of `chain`'s block at `height`. */
Dilithion::ScanCheckpoint TruthfulCheckpoint(const FakeChain& chain, int64_t height)
{
    Dilithion::ScanCheckpoint cp;
    cp.height = height;
    cp.hash = chain.hashes.at(static_cast<size_t>(height));
    return cp;
}

/** A checkpoint pinning a hash that is NOT what the datadir holds. */
Dilithion::ScanCheckpoint LyingCheckpoint(int64_t height, const std::string& tail)
{
    Dilithion::ScanCheckpoint cp;
    cp.height = height;
    cp.hash = SomeHash(tail);
    return cp;
}

} // namespace

// ---------------------------------------------------------------------------
// (a) A checkpoint MATCH short-circuits the walk -- and the saving is measured,
//     not asserted in the abstract.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(checkpoint_match_bounds_the_ancestry_walk, RegtestFixture)
{
    MigTempDir td("cp_bound");
    PopulateUserState(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/40);
    BOOST_REQUIRE(fc.genesis == CompiledGenesisHash());
    BOOST_REQUIRE_EQUAL(fc.tip_height, 40);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));

    // Baseline: no checkpoints configured (testnet/regtest shape) -- the walk
    // runs all the way to the root.
    const auto without =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(),
                                      std::vector<Dilithion::ScanCheckpoint>{});
    BOOST_REQUIRE_MESSAGE(without.result == Dilithion::GenesisScanResult::Match,
                          without.detail);

    // With a checkpoint at height 30, the walk stops 10 hops below the tip.
    const std::vector<Dilithion::ScanCheckpoint> cps = { TruthfulCheckpoint(fc, 30) };
    const auto with =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);
    BOOST_REQUIRE_MESSAGE(with.result == Dilithion::GenesisScanResult::Match, with.detail);

    // One index read for the tip itself, then one per hop.
    BOOST_CHECK_EQUAL(without.walk_steps, 40 + 1);
    BOOST_CHECK_EQUAL(with.walk_steps, 10 + 1);
    BOOST_CHECK_MESSAGE(with.walk_steps < without.walk_steps,
                        "the checkpoint did not bound the walk");
    BOOST_CHECK(with.detail.find("checkpoint at height 30") != std::string::npos);
    // The tip height reported is the TIP's, not the number of hops walked.
    BOOST_CHECK_EQUAL(with.stored_tip_height, 40);

    BOOST_TEST_MESSAGE("MEASURED walk_steps: no checkpoints=" << without.walk_steps
                       << "  checkpoint@30=" << with.walk_steps
                       << "  ratio=" << (double)without.walk_steps / (double)with.walk_steps
                       << "x");
}

// ---------------------------------------------------------------------------
// (b) A checkpoint MISS MUST NOT WIPE. This replaces three tests that pinned
//     the opposite and shipped green on the defect.
//
// A miss proves the stored chain disagrees with our preferred HISTORY at one
// height. It does NOT prove a different GENESIS, and only a different genesis
// justifies deleting a chain. With DIL's pin at 84,931 taken AT the live tip
// and MAX_REORG_DEPTH == 60 permitting reorgs across it, a miner who lost an
// ordinary orphan race and shut down before reorging refutes the pin while
// being a perfectly valid same-genesis node.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(same_genesis_fork_below_a_shallow_pin_is_never_wiped,
                        RegtestFixture)
{
    MigTempDir td("cp_fork");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    // A chain rooted at OUR genesis -- an honest node on the losing side of an
    // orphan race at a pinned height.
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/12);
    BOOST_REQUIRE(fc.genesis == CompiledGenesisHash());
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));

    // This binary pins a DIFFERENT block at height 8 than this node holds --
    // exactly the orphan-race shape, and only 4 blocks below the tip, well
    // inside MAX_REORG_DEPTH.
    const std::vector<Dilithion::ScanCheckpoint> cps = { LyingCheckpoint(8, "5eed") };
    const auto scan =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);

    BOOST_REQUIRE_MESSAGE(scan.result != Dilithion::GenesisScanResult::Mismatch,
                          "a same-genesis fork below a shallow checkpoint was marked for "
                          "DELETION: " + scan.detail);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match,
                        "the walk should have continued past the refuted pin to the root "
                        "and found our genesis, got: " + scan.detail);
    // It continued to the root rather than short-circuiting on the miss.
    BOOST_CHECK_EQUAL(scan.walk_steps, 12 + 1);
    BOOST_CHECK(scan.stored_genesis == CompiledGenesisHash());

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_REQUIRE_MESSAGE(mig.action == Dilithion::MigrationAction::None,
                          "an honest forked node was migrated: " + mig.error);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(db.BlockExists(fc.tip));
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// Path B (our genesis reads as ABSENT) gets the same treatment, and the reason
// is verifiable rather than inferred: DbChainEvidence::HasBlock maps ANY
// failure of CBlockchainDB::BlockExists to Unknown, and BlockExists returns
// status.ok() -- false for NotFound, Corruption AND IOError alike. So a
// transient read error on the genesis key routes a fully healthy, fully synced,
// same-genesis node down Path B. Absence of our genesis corroborates nothing.
BOOST_FIXTURE_TEST_CASE(checkpoint_miss_on_path_b_does_not_wipe, RegtestFixture)
{
    MigTempDir td("cp_miss_b");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/9);
    BOOST_REQUIRE(fc.genesis == CompiledGenesisHash());
    // Erase the genesis BLOCK record, keeping its index: our genesis now reads
    // as absent, which is what a corrupt/IO-erroring read looks like here.
    {
        CBlockchainDB db0;
        BOOST_REQUIRE(db0.Open(td.blocks()));
        BOOST_REQUIRE(db0.EraseBlock(fc.genesis));
        db0.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const std::vector<Dilithion::ScanCheckpoint> cps = { LyingCheckpoint(6, "b00d") };
    const auto scan =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);
    BOOST_REQUIRE_MESSAGE(scan.result != Dilithion::GenesisScanResult::Mismatch,
                          "a checkpoint miss on Path B authorised a wipe: " + scan.detail);
    // Assert the CORRECT verdict, not merely the absence of the worst one. A
    // test that accepts any non-Mismatch also accepts a false refusal, and it
    // let a mutation of this exact path through undetected on the first run.
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match,
                        "the walk should have continued past the refuted pin to the root "
                        "and certified this same-genesis chain, got: " + scan.detail);
    BOOST_CHECK_EQUAL(scan.walk_steps, 9 + 1);   // continued to the root, no short-circuit

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action != Dilithion::MigrationAction::Migrated);
    BOOST_CHECK(mig.reset.removed.empty());
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// A genuine relaunch still IS caught -- the walk continues past the refuted pin
// and decides on the ROOT, which is the only sound genesis test.
BOOST_FIXTURE_TEST_CASE(foreign_root_below_a_refuted_pin_is_still_detected, RegtestFixture)
{
    MigTempDir td("cp_foreign_root");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/4711, /*extra=*/9);
    BOOST_REQUIRE(!(fc.genesis == CompiledGenesisHash()));
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const std::vector<Dilithion::ScanCheckpoint> cps = { LyingCheckpoint(6, "b00d") };
    const auto scan =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Mismatch,
                        "a genuine foreign-genesis chain was not detected: " + scan.detail);
    BOOST_CHECK(scan.stored_genesis == fc.genesis);
    // Tip index + 9 hops to the root, plus one block read to PROVE that root
    // really is a root (height 0 AND null parent) before it can justify a wipe.
    BOOST_CHECK_EQUAL(scan.walk_steps, 9 + 1 + 1);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_REQUIRE(mig.action == Dilithion::MigrationAction::Migrated);
    AssertSurvivorsIntact(td.path, before);
}

// ---------------------------------------------------------------------------
// Degradation cases.
// ---------------------------------------------------------------------------

// A tip BELOW the highest checkpoint must match a LOWER one.
BOOST_FIXTURE_TEST_CASE(tip_below_highest_checkpoint_matches_a_lower_one, RegtestFixture)
{
    MigTempDir td("cp_lower");
    PopulateUserState(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/15);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    // Checkpoints at 5, 10 and 900 -- the tip is at 15, so 900 is unreachable
    // and 10 is the one the walk meets first.
    std::vector<Dilithion::ScanCheckpoint> cps = {
        TruthfulCheckpoint(fc, 5), TruthfulCheckpoint(fc, 10), LyingCheckpoint(900, "fa11"),
    };
    const auto scan =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match, scan.detail);
    BOOST_CHECK_EQUAL(scan.walk_steps, 5 + 1);          // stopped at height 10
    BOOST_CHECK(scan.detail.find("checkpoint at height 10") != std::string::npos);
}

// No checkpoint at or below the tip: fall back to the full walk to the root.
// This is every node under the lowest checkpoint height.
BOOST_FIXTURE_TEST_CASE(tip_below_every_checkpoint_falls_back_to_walk_to_root, RegtestFixture)
{
    MigTempDir td("cp_below");
    PopulateUserState(td.path);
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/6);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    // Every checkpoint is far above this node's tip.
    std::vector<Dilithion::ScanCheckpoint> cps = {
        LyingCheckpoint(1000, "aaa1"), LyingCheckpoint(2000, "bbb2"),
    };
    const auto scan =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match, scan.detail);
    BOOST_CHECK_EQUAL(scan.walk_steps, 6 + 1);          // full walk to the root
    BOOST_CHECK(scan.detail.find("to our genesis") != std::string::npos);
    BOOST_CHECK(scan.stored_genesis == CompiledGenesisHash());
}

// A chain with NO checkpoints configured at all -- testnet and regtest -- must
// keep working exactly as before.
BOOST_FIXTURE_TEST_CASE(no_checkpoints_configured_still_proves_ancestry, RegtestFixture)
{
    MigTempDir td("cp_none");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);

    // The healthy case: rooted at our genesis, proven by the walk.
    const FakeChain ours = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/5);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        const auto scan = Dilithion::ScanDatadirGenesis(
            db, CompiledGenesisHash(), td.str(), std::vector<Dilithion::ScanCheckpoint>{});
        BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match, scan.detail);
        BOOST_CHECK(scan.stored_genesis == CompiledGenesisHash());
        BOOST_CHECK_EQUAL(scan.walk_steps, 5 + 1);
    }
    (void)ours;

    // The relaunch case: a foreign root, still detected with no checkpoints.
    MigTempDir td2("cp_none_foreign");
    PopulateUserState(td2.path);
    const FakeChain foreign = FabricateChain(td2.blocks(), /*time_delta=*/2024, /*extra=*/5);
    {
        CBlockchainDB db2;
        BOOST_REQUIRE(db2.Open(td2.blocks()));
        const auto scan = Dilithion::ScanDatadirGenesis(
            db2, CompiledGenesisHash(), td2.str(), std::vector<Dilithion::ScanCheckpoint>{});
        BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Mismatch, scan.detail);
        BOOST_CHECK(scan.stored_genesis == foreign.genesis);
    }
}

// A checkpoint height the walk never REACHES must not count as a match. The
// check only ever fires on a block actually visited and read.
BOOST_FIXTURE_TEST_CASE(checkpoint_height_never_reached_is_not_a_match, RegtestFixture)
{
    MigTempDir td("cp_unreached");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    // Height-8 chain with the index for the block at height 5 missing, so the
    // walk breaks at 6 and can never reach the checkpoint pinned at height 2.
    const FakeChain fc = FabricateChain(td.blocks(), /*time_delta=*/0, /*extra=*/8,
                                        /*skip_index_at=*/5);
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    std::vector<Dilithion::ScanCheckpoint> cps = { TruthfulCheckpoint(fc, 2) };
    const auto scan =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Indeterminate,
                        "a checkpoint the walk never reached was treated as evidence: "
                        + scan.detail);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action != Dilithion::MigrationAction::Migrated);
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// An index whose heights do not decrement by one per hop is incoherent, and the
// walk must reject it rather than draw any conclusion from it. Walking to the
// root used to catch this implicitly (root height 0 AND hops == claimed
// height); stopping early at a checkpoint does not, so the check is explicit.
BOOST_FIXTURE_TEST_CASE(height_must_decrement_by_one_per_hop, RegtestFixture)
{
    MigTempDir td("cp_heightlie");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    CBlock g = Genesis::CreateGenesisBlockForChain();
    CBlock b1 = ChildOf(g, 1);
    CBlock b2 = ChildOf(b1, 2);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        BOOST_REQUIRE(StoreBlock(db, g, 0));
        BOOST_REQUIRE(StoreBlock(db, b1, 6));    // LIE: really height 1
        BOOST_REQUIRE(StoreBlock(db, b2, 8));    // tip claims 8; 8 -> 6 is not a decrement
        BOOST_REQUIRE(db.WriteBestBlock(b2.GetHash()));
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    std::vector<Dilithion::ScanCheckpoint> cps = { LyingCheckpoint(6, "dead") };
    const auto scan =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Indeterminate,
                        "an incoherent height chain produced a verdict: " + scan.detail);
    BOOST_CHECK(scan.detail.find("decrement") != std::string::npos);

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        Dilithion::MigrationOptions{}, s.out, s.err);
    BOOST_CHECK(mig.action != Dilithion::MigrationAction::Migrated);
    BOOST_CHECK(fs::exists(td.path / "chainstate" / "marker"));
    AssertSurvivorsIntact(td.path, before);
}

// THE SEMANTICS OF A MISS -- this case previously asserted the OPPOSITE and
// went green on a defect that four reviewers later called blocking. Kept, with
// its assertion inverted, as the regression lock.
//
// The old text read: "a chain whose heights decrement correctly from the tip to
// a height THIS BINARY has pinned, and which holds a different block there, is
// not our chain, whatever is below it." That is false. It is not our preferred
// HISTORY; it may still be our chain. Only the root decides.
BOOST_FIXTURE_TEST_CASE(checkpoint_miss_never_short_circuits_to_a_wipe, RegtestFixture)
{
    MigTempDir td("cp_miss_early");
    PopulateUserState(td.path);
    CBlock g = Genesis::CreateGenesisBlockForChain();
    CBlock b1 = ChildOf(g, 1);
    CBlock b2 = ChildOf(b1, 2);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        BOOST_REQUIRE(StoreBlock(db, g, 0));
        BOOST_REQUIRE(StoreBlock(db, b1, 1));
        BOOST_REQUIRE(StoreBlock(db, b2, 2));
        BOOST_REQUIRE(db.WriteBestBlock(b2.GetHash()));
        db.Close();
    }

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    // A pin at height 1 that this datadir refutes -- one hop below the tip.
    std::vector<Dilithion::ScanCheckpoint> cps = { LyingCheckpoint(1, "dead") };
    const auto scan =
        Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str(), cps);
    BOOST_REQUIRE_MESSAGE(scan.result != Dilithion::GenesisScanResult::Mismatch,
                          "a checkpoint miss short-circuited to a wipe verdict: "
                          + scan.detail);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match, scan.detail);
    // Proof it did not stop at the pin: it read the tip plus both hops.
    BOOST_CHECK_EQUAL(scan.walk_steps, 2 + 1);
}

// A stored chain rooted at ANOTHER Dilithion chain's genesis is somebody's
// synced node reached by the wrong --datadir, not a stale copy of ours.
// Refuse; never wipe. (`dilithion-node --datadir=~/.dilv`.)
BOOST_AUTO_TEST_CASE(sibling_chain_genesis_is_refused_not_wiped)
{
    // Both are compiled constants; testnet/regtest compute theirs and are empty.
    const Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
    const Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    BOOST_REQUIRE(!dil.genesisHash.empty());
    BOOST_REQUIRE(!dilv.genesisHash.empty());
    const uint256 dil_genesis = uint256S(dil.genesisHash);
    const uint256 dilv_genesis = uint256S(dilv.genesisHash);
    BOOST_REQUIRE(!(dil_genesis == dilv_genesis));

    // A DIL binary meeting DilV's genesis: sibling, must refuse.
    BOOST_CHECK(Dilithion::IsKnownSiblingChainGenesis(dilv_genesis, dil_genesis));
    // A DilV binary meeting DIL's genesis: likewise.
    BOOST_CHECK(Dilithion::IsKnownSiblingChainGenesis(dil_genesis, dilv_genesis));
    // Our OWN genesis is never a sibling.
    BOOST_CHECK(!Dilithion::IsKnownSiblingChainGenesis(dil_genesis, dil_genesis));
    BOOST_CHECK(!Dilithion::IsKnownSiblingChainGenesis(dilv_genesis, dilv_genesis));
    // An unrelated old genesis -- the real relaunch case -- still migrates.
    BOOST_CHECK(!Dilithion::IsKnownSiblingChainGenesis(SomeHash("01dc4a17"), dil_genesis));
}

// Driven through the scan: a datadir rooted at a sibling chain's genesis must
// come back Indeterminate (refuse and explain), never Mismatch (wipe).
BOOST_AUTO_TEST_CASE(datadir_holding_a_sibling_chain_is_not_migrated)
{
    const uint256 dil_genesis = uint256S(Dilithion::ChainParams::Mainnet().genesisHash);
    const uint256 dilv_genesis = uint256S(Dilithion::ChainParams::DilV().genesisHash);

    // Path B shape: our genesis absent, a two-block chain rooted at the
    // SIBLING chain's genesis -- i.e. a synced DilV datadir met by a DIL binary.
    const uint256 child = SomeHash("c41d");
    FakeEvidence ev;
    ev.has_block = Dilithion::DbLookup::NotFound;   // our genesis is not here
    ev.best = Dilithion::DbLookup::Found;
    ev.best_value = child;
    ev.all = Dilithion::DbLookup::Found;
    ev.AddBlock(dilv_genesis, 0, uint256(), /*prev_is_null=*/true);
    ev.AddBlock(child, 1, dilv_genesis, /*prev_is_null=*/false);

    const auto r = Dilithion::ScanChainEvidence(ev, dil_genesis, "", {});
    BOOST_CHECK_MESSAGE(r.result != Dilithion::GenesisScanResult::Mismatch,
                        "a synced sibling-chain datadir was marked for deletion: " + r.detail);
    BOOST_CHECK_MESSAGE(r.result == Dilithion::GenesisScanResult::Indeterminate,
                        "expected a refusal, got: " + r.detail);
}

// ---------------------------------------------------------------------------
// The PRODUCTION plumbing, not just the test seam: the real chain parameters
// must actually reach the scan. A silently-empty checkpoint set would be
// invisible -- every test above would still pass on the explicit overload.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(real_chainparams_checkpoints_reach_the_scan)
{
    // Every install goes through a scoped guard that owns a copy of the params
    // and restores the previous pointer on every exit, exception included. This
    // case used to point g_chainParams at its own stack locals and restore it by
    // hand on the last line, so any exception in between left the global aimed
    // at destroyed locals for the rest of the process (register row
    // FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-CHAINPARAMS).
    const auto scanUnder = [](const Dilithion::ChainParams* p) {
        if (p == nullptr) {
            dilithion_test::ScopedChainParams none(nullptr);
            return Dilithion::CheckpointsFromChainParams();
        }
        dilithion_test::ScopedChainParams scope(*p);
        return Dilithion::CheckpointsFromChainParams();
    };

    Dilithion::ChainParams mainnet = Dilithion::ChainParams::Mainnet();
    const auto dil = scanUnder(&mainnet);
    BOOST_CHECK_MESSAGE(!dil.empty(), "DIL mainnet checkpoints did not reach the scan");
    BOOST_CHECK_EQUAL(dil.size(), mainnet.checkpoints.size());
    int64_t dil_max = -1;
    for (const auto& cp : dil) {
        BOOST_CHECK(cp.height >= 0);
        BOOST_CHECK(!cp.hash.IsNull());
        if (cp.height > dil_max) dil_max = cp.height;
    }

    Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    const auto dv = scanUnder(&dilv);
    BOOST_CHECK_MESSAGE(!dv.empty(), "DilV checkpoints did not reach the scan");
    BOOST_CHECK_EQUAL(dv.size(), dilv.checkpoints.size());
    int64_t dv_max = -1;
    for (const auto& cp : dv) if (cp.height > dv_max) dv_max = cp.height;

    // NOTE, and it is a live doc-vs-code discrepancy: chainparams.h:26 and
    // :517-519 both state "Testnet: No checkpoints (allows testing reorgs)".
    // That is FALSE -- ChainParams::Testnet() populates 10 of them
    // (chainparams.cpp), highest 86,000. REGTEST is the real no-checkpoint
    // chain: it derives from Testnet() and then explicitly clears the list.
    // Assert what the code does, not what the comment claims.
    Dilithion::ChainParams testnet = Dilithion::ChainParams::Testnet();
    const auto tn = scanUnder(&testnet);
    BOOST_CHECK_MESSAGE(!tn.empty(),
                        "testnet checkpoint set changed; re-check the walk bound");
    BOOST_CHECK_EQUAL(tn.size(), testnet.checkpoints.size());

    // Regtest: genuinely none -- this is the fallback path every other test in
    // this suite runs on.
    Dilithion::ChainParams regtest = Dilithion::ChainParams::Regtest();
    BOOST_CHECK(scanUnder(&regtest).empty());

    // A null g_chainParams must not crash the scan.
    BOOST_CHECK(scanUnder(nullptr).empty());

    BOOST_TEST_MESSAGE("PRODUCTION checkpoints reaching the scan: DIL mainnet="
                       << dil.size() << " (highest height " << dil_max << ")"
                       << "  DilV=" << dv.size() << " (highest height " << dv_max << ")"
                       << "  testnet=" << tn.size() << "  regtest=0");
}


// ---------------------------------------------------------------------------
// F-4: an unreadable best-block pointer must not switch residue detection off.
//
// The same datadir got the foreign-residue check when `bestblock` was readable
// and skipped it when it was not -- so a single unreadable key silently
// disabled the detector that catches an unpatched binary's leftovers.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(no_tip_pointer_still_checks_for_foreign_residue, RegtestFixture)
{
    MigTempDir td("f4_notip");
    PopulateUserState(td.path);
    PopulateChainDerived(td.path);
    CBlock ours = Genesis::CreateGenesisBlockForChain();
    CBlock foreign = ForeignGenesisBlock(31337);
    BOOST_REQUIRE(foreign.hashPrevBlock.IsNull());
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        BOOST_REQUIRE(StoreBlock(db, ours, 0));
        BOOST_REQUIRE(StoreBlock(db, foreign, 0));
        // Deliberately NO WriteBestBlock: the pointer is absent/unreadable.
        db.Close();
    }
    const auto before = SnapshotSurvivors(td.path);

    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_REQUIRE_MESSAGE(scan.result != Dilithion::GenesisScanResult::Match,
                          "a datadir holding a foreign genesis was certified clean just "
                          "because its best-block pointer was unreadable: " + scan.detail);
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Mismatch,
                        "expected the foreign root to be found, got: " + scan.detail);
    BOOST_CHECK(scan.stored_genesis == foreign.GetHash());

    NullSink s;
    const auto mig = Dilithion::MaybeMigrateForChainRelaunch(
        db, td.str(), td.blocks(), CompiledGenesisHash(),
        ConsentingOptions(), s.out, s.err);
    BOOST_REQUIRE(mig.action == Dilithion::MigrationAction::Migrated);
    AssertSurvivorsIntact(td.path, before);
}

// The other side of F-4: no tip pointer and NO foreign residue is still a
// Match, so a node whose bestblock needs the downstream BUG #5 repair boots.
BOOST_FIXTURE_TEST_CASE(no_tip_pointer_without_residue_is_still_a_match, RegtestFixture)
{
    MigTempDir td("f4_clean");
    PopulateUserState(td.path);
    CBlock ours = Genesis::CreateGenesisBlockForChain();
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(td.blocks()));
        BOOST_REQUIRE(StoreBlock(db, ours, 0));
        db.Close();
    }
    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(td.blocks()));
    const auto scan = Dilithion::ScanDatadirGenesis(db, CompiledGenesisHash(), td.str());
    BOOST_CHECK_MESSAGE(scan.result == Dilithion::GenesisScanResult::Match, scan.detail);
}

// ---------------------------------------------------------------------------
// F-5: the residue fast path compares a count of `b` keys against a height
// derived from `i` records. A store MISSING block records for main-chain blocks
// deflates that count; with a `<=` test it slipped under the threshold and the
// foreign residue was never looked for.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(residue_fast_path_requires_an_exact_count)
{
    const uint256 our_genesis = SomeHash("a006");
    const uint256 foreign     = SomeHash("f00e");

    FakeEvidence ev;
    ev.has_block = Dilithion::DbLookup::Found;      // our genesis IS present
    ev.all = Dilithion::DbLookup::Found;

    // A 5-block chain on our genesis, plus a foreign root sitting alongside it.
    ev.AddBlock(our_genesis, 0, uint256(), /*prev_is_null=*/true);
    uint256 prev = our_genesis;
    std::vector<uint256> chain;
    for (int h = 1; h <= 5; ++h) {
        uint256 b = SomeHash(std::string("b") + static_cast<char>('0' + h));
        ev.AddBlock(b, h, prev, /*prev_is_null=*/false);
        chain.push_back(b);
        prev = b;
    }
    ev.AddBlock(foreign, 0, uint256(), /*prev_is_null=*/true);
    ev.best = Dilithion::DbLookup::Found;
    ev.best_value = prev;                            // tip at height 5

    // The `b` keyspace is MISSING records for the main-chain blocks, so the
    // count (2) sits well below the tip height + 1 (6) even though a foreign
    // root is present. A `<=` test waves this straight past.
    ev.all_value = { our_genesis, foreign };

    const auto r = Dilithion::ScanChainEvidence(ev, our_genesis, "", {});
    BOOST_REQUIRE_MESSAGE(r.result != Dilithion::GenesisScanResult::Match,
                          "a deflated block count let the residue scan be skipped while a "
                          "foreign root was present: " + r.detail);
    BOOST_CHECK_MESSAGE(r.result == Dilithion::GenesisScanResult::Mismatch,
                        "expected the foreign root to be found, got: " + r.detail);
    BOOST_CHECK(r.stored_genesis == foreign);
}

// ...and the exact-count case still takes the zero-read fast path, so healthy
// nodes do not start paying for a full enumeration.
BOOST_AUTO_TEST_CASE(residue_fast_path_still_fires_on_an_exact_count)
{
    const uint256 our_genesis = SomeHash("a007");
    FakeEvidence ev;
    ev.has_block = Dilithion::DbLookup::Found;
    ev.all = Dilithion::DbLookup::Found;
    ev.AddBlock(our_genesis, 0, uint256(), /*prev_is_null=*/true);
    uint256 prev = our_genesis;
    for (int h = 1; h <= 4; ++h) {
        uint256 b = SomeHash(std::string("c") + static_cast<char>('0' + h));
        ev.AddBlock(b, h, prev, /*prev_is_null=*/false);
        prev = b;
    }
    ev.best = Dilithion::DbLookup::Found;
    ev.best_value = prev;                      // tip at height 4, store holds 5 blocks

    const auto r = Dilithion::ScanChainEvidence(ev, our_genesis, "", {});
    BOOST_CHECK_MESSAGE(r.result == Dilithion::GenesisScanResult::Match, r.detail);
    // Tip index + 4 hops, and NOT one read per block for a residue sweep.
    BOOST_CHECK_EQUAL(r.walk_steps, 4 + 1);
}

BOOST_AUTO_TEST_SUITE_END()
