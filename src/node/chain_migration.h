// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_CHAIN_MIGRATION_H
#define DILITHION_NODE_CHAIN_MIGRATION_H

/**
 * Chain-relaunch migration (automatic genesis-mismatch detection + reset).
 *
 * WHY THIS EXISTS
 * ---------------
 * When the project relaunches a chain with a fresh genesis, an updated binary
 * meets a datadir that still holds the OLD chain. Before this module, the
 * startup path in dilithion-node.cpp / dilv-node.cpp did:
 *
 *     if (!blockchain.BlockExists(newGenesisHash)) { write genesis; ActivateBestChain;
 *                                                    WriteBestBlock(newGenesisHash); }
 *     else                                         { load chain state from DB; }
 *
 * With a new-genesis binary on an old datadir the new genesis is simply absent,
 * so the FIRST branch runs: it writes the new genesis, activates it as the tip
 * and clobbers the `bestblock` pointer -- while every old block, every old block
 * index, the ENTIRE old UTXO set (chainstate/), headers/, dna_registry/,
 * dfmp_identity/, the heat files and the WAL all remain in place, unreferenced
 * and unvalidated. The node then reports height 0 on the new chain while
 * carrying an old-chain UTXO set. That is silent state corruption, not a clean
 * start. (Established empirically -- see the module's rehearsal test.)
 *
 * WHAT THIS MODULE DOES
 * ---------------------
 * Detects that condition explicitly and precisely at startup. On a PROVEN
 * mismatch it REFUSES TO START and deletes nothing, unless the operator has
 * consented with --allow-chain-migration (MigrationOptions::consent_to_delete).
 * With consent it performs the same wipe `--reset-chain` performs -- reusing
 * Dilithion::ResetChainState() so wallet.dat and mik_registration.dat are
 * preserved by exactly the same code path -- then lets startup continue so the
 * node syncs the new chain.
 *
 * DELETION IS OPT-IN. This paragraph used to end "syncs the new chain
 * unattended", describing a default that no longer exists, and it is the first
 * thing a reader of this 2,600-line header sees. Anything here that contradicts
 * the consent gate is not a stale nicety -- it is how the next false comment
 * gets written and then pinned by a passing test.
 *
 * SAFETY POSTURE (read before changing anything here)
 * ---------------------------------------------------
 *  * This module NEVER calls remove()/remove_all() itself. The only deletion is
 *    delegated to Dilithion::ResetChainState(), whose remove-list is a fixed
 *    allow-list of chain-derived paths (util/chain_reset.cpp) and which cannot
 *    name wallet.dat, wallet.json, mik_registration.dat or any key material.
 *  * The reset fires ONLY on GenesisScanResult::Mismatch -- a state in which we
 *    have positively READ a height-0, null-parent block out of the datadir and
 *    compared it, byte for byte, against this binary's compiled genesis.
 *    "Our genesis is missing" alone is NOT sufficient.
 *  * Every state we cannot prove is Indeterminate, and Indeterminate NEVER
 *    resets. It fails loud and tells the operator what to do.
 *  * The one non-ResetChainState filesystem mutation is a RENAME (never a
 *    delete) of banlist.dat -> banlist.dat.pre-migration-<epoch>. See
 *    MigrationOptions::quarantine_banlist.
 *
 * CRASH SAFETY (F1 -- unanimous review blocker, 2026-08)
 * -----------------------------------------------------
 * The evidence that a foreign chain lived here is stored INSIDE blocks/. If the
 * process dies part-way through the wipe with blocks/ already gone but
 * chainstate/ still present, the next start sees no blocks, concludes "fresh
 * datadir", writes the new genesis -- and lands on exactly the silent
 * corruption this module exists to prevent, on a 599 MB datadir with a
 * seconds-to-minutes window.
 *
 * Three independent defences, in order of strength:
 *
 *  1. An fsynced IN-PROGRESS MARKER at the datadir ROOT (never inside a
 *     directory the reset removes), written and made durable BEFORE any
 *     destructive step and removed only after a successful reset AND a
 *     successful reopen of the blocks DB. On startup a present marker means a reset
 *     was STARTED here and did not finish -- it does NOT force completion. The
 *     scan still runs and a Match exonerates the datadir (the marker is cleared
 *     and the node starts normally); otherwise completion requires the same
 *     --allow-chain-migration consent as any other deletion.
 *     See MigrationMarkerPath() / MaybeMigrateForChainRelaunch().
 *  2. Dilithion::ResetChainState() now removes derived state (chainstate/,
 *     headers/, wal/, ...) BEFORE blocks/, so the evidence outlives the
 *     state that depends on it. See util/chain_reset.cpp.
 *  3. The scan refuses to return NoStoredChain while chain-derived residue is
 *     visible in the datadir outside blocks/. See DatadirChainResidue().
 *
 * PLACEMENT REQUIREMENT
 * ---------------------
 * MaybeMigrateForChainRelaunch() must be called immediately after the blocks
 * LevelDB is opened and BEFORE chainstate/, dfmp_identity/ or the WAL are
 * opened. ResetChainState() deletes those directories; on Windows a live
 * LevelDB handle holds a LOCK file inside them and the delete would fail,
 * leaving a half-wiped datadir. The function closes and reopens the blocks DB
 * itself because that one IS already open at the call site.
 */

#include <core/chainparams.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <uint256.h>
#include <util/chain_reset.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <ostream>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
  #include <io.h>       // _commit, _fileno
#else
  #include <fcntl.h>    // open, O_RDONLY, O_DIRECTORY
  #include <unistd.h>   // fsync, close
#endif

namespace Dilithion {

// ---------------------------------------------------------------------------
// Evidence source
//
// CBlockchainDB's read API returns a bare `bool`. `false` conflates THREE
// distinct facts: "the key is not there", "LevelDB failed to read it", and
// "the database is not open". F3 turns on exactly
// that conflation: a read ERROR on `bestblock` used to be read as "no chain
// stored here", which routes startup into the write-genesis-over-old-state
// path this module exists to prevent.
//
// blockchain_storage.h is out of scope for this change, so the distinction is
// reintroduced HERE, in two parts:
//   * a 3-valued DbLookup that the production adapter fills in truthfully --
//     it reports Unknown, never NotFound, because the underlying API genuinely
//     cannot tell the two apart; and
//   * a scan that never converts Unknown into NoStoredChain unless emptiness
//     is proven by an INDEPENDENT source (a successful, empty enumeration of
//     the block store plus the absence of chain-derived residue on disk).
//
// The interface also gives the test suite a seam to express "the DB returned
// a read error" -- something no amount of fixture-building against a real
// LevelDB can express reliably.
// ---------------------------------------------------------------------------

enum class DbLookup {
    Found,     ///< The record exists and was read.
    NotFound,  ///< PROVEN absent. Only a source that can distinguish says this.
    Unknown,   ///< Absent OR unreadable -- the source cannot tell. Never trusted.
};

/** Read-only evidence about a datadir's stored chain. */
class ChainEvidence {
public:
    virtual ~ChainEvidence() = default;
    virtual bool IsOpen() const = 0;
    /** Found => the block record exists. */
    virtual DbLookup HasBlock(const uint256& hash) = 0;
    /** Found => `out` holds the stored best-block pointer. */
    virtual DbLookup BestBlock(uint256& out) = 0;
    /** Found => `out` holds the block index record. */
    virtual DbLookup ReadIndex(const uint256& hash, CBlockIndex& out) = 0;
    /** Found => `prev_out` holds hashPrevBlock as read from the STORED BLOCK
     *  (not the index), which is what proves a block is a true chain root. */
    virtual DbLookup ReadBlockPrev(const uint256& hash, uint256& prev_out) = 0;
    /** Found => `out` holds every block hash in the store (may be empty). */
    virtual DbLookup AllBlockHashes(std::vector<uint256>& out) = 0;
};

/** Production adapter over CBlockchainDB. Every failure is Unknown: the
 *  underlying API cannot prove absence, so this adapter never claims it. */
class DbChainEvidence final : public ChainEvidence {
public:
    explicit DbChainEvidence(CBlockchainDB& db) : m_db(db) {}

    bool IsOpen() const override { return m_db.IsOpen(); }

    DbLookup HasBlock(const uint256& hash) override {
        return m_db.BlockExists(hash) ? DbLookup::Found : DbLookup::Unknown;
    }
    DbLookup BestBlock(uint256& out) override {
        return m_db.ReadBestBlock(out) ? DbLookup::Found : DbLookup::Unknown;
    }
    DbLookup ReadIndex(const uint256& hash, CBlockIndex& out) override {
        return m_db.ReadBlockIndex(hash, out) ? DbLookup::Found : DbLookup::Unknown;
    }
    DbLookup ReadBlockPrev(const uint256& hash, uint256& prev_out) override {
        // DELIBERATELY the stored BLOCK, with no fallback to the index record.
        //
        // This is the second half of the F2 proof, and it only means anything
        // if it comes from a DIFFERENT record than the nHeight claim it is
        // checking. Falling back to CBlockIndex::header.hashPrevBlock would
        // read the parent hash out of the very record that said "height 0", so
        // a single corrupt or forged index entry could satisfy both halves at
        // once and drive a wipe. An unreadable block record therefore yields
        // Unknown -> Unverifiable -> Indeterminate: refuse, never delete.
        CBlock blk;
        if (m_db.ReadBlock(hash, blk)) { prev_out = blk.hashPrevBlock; return DbLookup::Found; }
        return DbLookup::Unknown;
    }
    DbLookup AllBlockHashes(std::vector<uint256>& out) override {
        return m_db.GetAllBlockHashes(out) ? DbLookup::Found : DbLookup::Unknown;
    }

private:
    CBlockchainDB& m_db;
};

// ---------------------------------------------------------------------------
// Scan result
// ---------------------------------------------------------------------------

/** Outcome of inspecting a datadir's stored chain against the compiled genesis. */
enum class GenesisScanResult {
    /** No chain has ever been stored here. Normal first run. NEVER resets. */
    NoStoredChain,
    /** The stored chain is PROVEN rooted at this binary's genesis. NEVER resets. */
    Match,
    /** PROVEN: the datadir holds a height-0, null-parent block that is not ours. */
    Mismatch,
    /** Could not prove either way (corruption, unreadable index, broken link,
     *  absurd height, scan budget exhausted). NEVER resets -- fail loud. */
    Indeterminate,
};

struct GenesisScanReport {
    GenesisScanResult result = GenesisScanResult::Indeterminate;
    uint256 expected_genesis;   // this binary's compiled genesis
    uint256 stored_genesis;     // the datadir's height-0 block, when proven
    uint256 stored_tip;         // datadir's `bestblock` pointer, when present
    int64_t stored_tip_height = -1;
    int64_t walk_steps = 0;     // block-index reads performed
    std::string detail;         // human-readable reason, always populated

    // DIAGNOSTIC ONLY -- authorises nothing, and no verdict above reads it.
    // Set when the walk passed a height this binary pins and found a DIFFERENT
    // block there: this node is on a fork below one of our checkpoints. That is
    // a same-genesis condition, so it must not (and does not) change the
    // verdict -- but it is the single most useful thing an operator can be told
    // about their node, and it was previously written into the walk result and
    // then dropped on the floor, unread by anything. RunChainMigration prints
    // it; see the fork-diagnostic block there.
    int64_t fork_below_checkpoint_height = -1;
    uint256 fork_checkpoint_expected;   // the hash THIS binary pins at that height
    uint256 fork_checkpoint_observed;   // the hash this datadir actually stores

    bool has_fork_diagnostic() const { return fork_below_checkpoint_height >= 0; }

    /**
     * Set on a Match that was proven WITHOUT reading this binary's genesis
     * block record -- either a checkpoint match, or an index whose root is our
     * genesis while the genesis `b` record itself could not be read.
     *
     * Match means "this chain is ours, do not reset it", and that judgement is
     * correct in both cases. But it is NOT the same as "the datadir is
     * consistent": startup's own genesis bootstrap is gated on
     * `BlockExists(genesisHash)`, which is `status.ok()` and so false for
     * NotFound, Corruption and IOError alike. A bare Match therefore hands a
     * node with an unreadable genesis record straight into "genesis absent ->
     * write genesis", which re-initialises the tip to height 0 ON TOP OF an
     * intact chain -- the exact silent corruption this module exists to
     * prevent, reached through its own safe verdict.
     *
     * REPORTING ONLY. Be precise about what this field does and does not do,
     * because an earlier revision of this comment claimed "startup must not run
     * its genesis bootstrap when it is set" -- describing a behaviour that does
     * not exist. Nothing reads this flag to decide anything; RunChainMigration
     * prints it, and that is all.
     *
     * The actual protection is GenesisBootstrapIsSafe(), applied at the point of
     * the dangerous write in both node binaries. It is deliberately NOT plumbed
     * from this flag: the scan is skipped entirely when the binary has no usable
     * compiled genesis, so a gate that depended on a scan output would be absent
     * exactly when it was needed. The gate re-establishes the facts itself.
     *
     * A comment that describes a protection the code does not implement is worse
     * than no comment: it is the reason the next reader does not go looking.
     */
    bool genesis_record_unverified = false;
};

/**
 * Hard cap on block-index reads performed by a single scan. Bounds the worst
 * case on a garbage/adversarial DB; exceeding it yields Indeterminate (which
 * never resets), not a wipe.
 */
inline constexpr int64_t kGenesisScanMaxReads = 2000000;

/** Sanity ceiling on a stored tip height. Above this the index is garbage. */
inline constexpr int64_t kGenesisScanMaxHeight = 100000000;

/** Cap on entries visited by the pre-deletion key-material scan. */
inline constexpr int64_t kKeyMaterialScanMaxEntries = 500000;

// ---------------------------------------------------------------------------
// Chain-derived residue detection (defence 3 for F1)
//
// A datadir whose blocks/ store is empty but which still carries a populated
// chainstate/ (or headers/, wal/, ...) is NOT a fresh datadir. It is either a
// reset that died half-way or a datadir an unpatched binary mangled. Either
// way, writing a new genesis on top of it is the corruption case. Refuse.
//
// The test is deliberately "populated", not "exists": a first run that crashed
// after LevelDB created an empty chainstate/ must still be able to start.
// LevelDB creates CURRENT / LOCK / LOG / MANIFEST-* eagerly and only writes
// *.ldb / *.sst / a non-empty *.log once real data lands.
// ---------------------------------------------------------------------------

/** Chain-derived directories, matching util/chain_reset.cpp's kRemoveDirs.
 *  `blocks` is deliberately excluded from the residue probe -- it is the store
 *  the scan is reading directly. */
inline const char* const kResidueDirs[] = {
    "chainstate", "headers", "dna_registry", "dfmp_identity", "dna_trust", "wal",
};

/** Chain-derived files, matching util/chain_reset.cpp's kRemoveFiles. */
inline const char* const kResidueFiles[] = {
    "mempool.dat", "fee_estimates.dat", "dfmp_heat.dat", "dfmp_payout_heat.dat",
};

/** True when `p` carries actual data rather than being an empty LevelDB shell. */
inline bool DirHoldsRealData(const std::filesystem::path& p)
{
    std::error_code ec;
    if (!std::filesystem::is_directory(p, ec) || ec) return false;
    std::filesystem::directory_iterator it(p, std::filesystem::directory_options::none, ec);
    if (ec) return true;  // cannot inspect it => assume it holds something
    const std::filesystem::directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec) return true;  // ditto
        const std::filesystem::path& f = it->path();
        std::error_code sec;
        if (std::filesystem::is_directory(f, sec) && !sec) return true;
        std::string ext = f.extension().string();
        std::transform(ext.begin(), ext.end(), ext.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (ext == ".ldb" || ext == ".sst") return true;
        const std::uintmax_t sz = std::filesystem::file_size(f, sec);
        // A .log we cannot stat counts as REAL DATA. Every other error branch
        // in this function already resolves toward "holds something"; this was
        // the one probe where an I/O error resolved toward "fresh datadir",
        // and "fresh" is the direction that permits writing a new genesis over
        // whatever is actually there.
        if (sec && ext == ".log") return true;
        if (!sec && ext == ".log" && sz > 0) return true;
        // Anything that is not a recognised empty-LevelDB artefact counts.
        const std::string name = f.filename().string();
        if (name != "CURRENT" && name != "LOCK" && name != "LOG" && name != "LOG.old" &&
            ext != ".log" && name.rfind("MANIFEST-", 0) != 0) {
            return true;
        }
    }
    return false;
}

/**
 * Names any chain-derived state found in `datadir` OUTSIDE blocks/.
 * Empty string => none. Empty `datadir` => none (nothing to inspect).
 */
/**
 * Fail-closed answer for whether the DATA DIRECTORY ITSELF could be inspected.
 *
 * Extracted as a pure predicate for the reason the two startup gates were: the
 * decision is only reachable when std::filesystem errors, which no fixture here
 * can force, so inline it could not be mutation-tested and a revert to the
 * fail-OPEN shape stayed green. A gate nobody can prove still works is not a
 * gate.
 *
 * Returns NON-EMPTY when the datadir could not be inspected. Every caller reads
 * a non-empty residue string as "chain-derived state is present", so that is the
 * fail-closed answer: an uninspectable datadir must never be reported as an
 * EMPTY one, because "empty" is what licenses writing a genesis over it.
 *
 * Returns empty both for "genuinely not a directory" and for "an inspectable
 * directory" — the caller separates those; neither is residue on its own.
 */
inline std::string DatadirInspectionResidue(bool inspect_failed,
                                            const std::string& error_text)
{
    if (inspect_failed) {
        return std::string("<data directory could not be inspected: ") + error_text + ">";
    }
    return std::string();
}

inline std::string DatadirChainResidue(const std::string& datadir)
{
    if (datadir.empty()) return std::string();
    const std::filesystem::path base(datadir);
    std::error_code ec;
    const bool is_dir = std::filesystem::is_directory(base, ec);
    // AN INSPECTION ERROR IS NOT AN ABSENCE OF RESIDUE, and this line used to
    // treat it as one: `if (!is_directory(base, ec) || ec) return "";` handed
    // back "no residue" when the datadir itself could not be stat'ed.
    //
    // That fail-OPEN sat directly above DirHoldsRealData, which fails CLOSED on
    // exactly the same class of error — the leaf probe said "assume it holds
    // something", its own caller said "assume there is nothing here". The
    // recurring shape: a check aimed slightly beside the thing it guards.
    //
    // Why it mattered: blocks/ enumerating empty while a populated chainstate/
    // survives is the half-wiped datadir this probe exists to catch. With a
    // transient NFS or permissions error on the datadir it returned "", the scan
    // could reach NoStoredChain, and GenesisBootstrapIsSafe would then permit
    // writing a genesis over a live UTXO set — the corruption this whole module
    // exists to prevent, through its own evidence-gatherer.
    //
    // A non-empty return is what every caller treats as "residue present", so
    // returning a sentinel is the fail-closed answer AND reads correctly in the
    // operator banner that prints this string.
    const std::string uninspectable =
        DatadirInspectionResidue(static_cast<bool>(ec), ec.message());
    if (!uninspectable.empty()) return uninspectable;
    if (!is_dir) return std::string();

    for (const char* d : kResidueDirs) {
        if (DirHoldsRealData(base / d)) return std::string(d) + "/";
        // ...and the same name as a non-empty regular FILE. `wal` in particular
        // is a directory to consensus/reorg_wal.cpp but the --reindex path
        // unlinks it as if it were a file, so the codebase is not self-consistent
        // about it. Count either shape as residue rather than assume one.
        std::error_code fec;
        const std::filesystem::path fp = base / d;
        if (std::filesystem::is_regular_file(fp, fec) && !fec) {
            const std::uintmax_t sz = std::filesystem::file_size(fp, fec);
            if (!fec && sz > 0) return std::string(d);
        }
    }
    for (const char* f : kResidueFiles) {
        std::error_code fec;
        const std::filesystem::path p = base / f;
        // Inspection errors resolve toward RESIDUE, matching DirHoldsRealData
        // and DatadirInspectionResidue. These files alone cannot license a
        // genesis write -- chainstate/ is the load-bearing evidence and is
        // probed fail-closed -- so this is consistency rather than a hole. But a
        // probe set where some members fail open and others fail closed is
        // exactly how the next reader picks the wrong one to copy.
        const bool present = std::filesystem::exists(p, fec);
        if (fec) return std::string(f) + " (could not be inspected)";
        if (!present) continue;
        const std::uintmax_t sz = std::filesystem::file_size(p, fec);
        if (fec) return std::string(f) + " (size could not be read)";
        if (sz > 0) return std::string(f);
    }
    return std::string();
}

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

/**
 * CHECKPOINT DEPTH POLICY -- read before adding a checkpoint-derived verdict.
 *
 * DIL's highest pin sits at height 84,931 and its own comment in
 * core/chainparams.cpp reads "PHASE-1 STOPGAP checkpoint at the live tip
 * (2026-08-14, height 84,931)" -- taken AT the tip, zero blocks deep -- and
 * instructs "Re-pin to the actual cutover tip at deploy time".
 * Consensus::MAX_REORG_DEPTH is 60 (consensus/params.h:185), so consensus
 * permits reorgs straight across that pin.
 *
 * A pin shallower than MAX_REORG_DEPTH is therefore routinely refutable by
 * honest nodes losing an ordinary orphan race. There is no place in THIS
 * module to enforce a minimum depth honestly: the scan does not know the
 * network's canonical tip (only the local stored tip, which a fork or an
 * attacker influences), and the tip is not knowable at build time either. A
 * runtime assertion or a static_assert here would be theatre.
 *
 * So the invariant is enforced by CONSTRUCTION instead, and this is the
 * property to preserve: NOTHING IN THIS MODULE DERIVES A DESTRUCTIVE VERDICT
 * FROM A CHECKPOINT. A checkpoint MATCH may prove ancestry (and so avoid a
 * wipe, which is safe in the failing direction). A checkpoint MISS is recorded
 * for diagnostics and changes no verdict. Consequently pin depth cannot cost
 * anyone their chain state here, whatever depth policy consensus adopts.
 *
 * Shallow pins remain a CONSENSUS concern (reorg rejection across the pin);
 * that lives in consensus/, not here.
 */

/**
 * One hardcoded (height, hash) checkpoint from this binary's chain parameters.
 *
 * Passed into the scan explicitly rather than read from the g_chainParams
 * global, so the test suite can drive every checkpoint case -- match, miss,
 * none configured, tip below the lowest checkpoint -- without mutating global
 * chain state. ScanDatadirGenesis() fills it from g_chainParams for production
 * callers; see CheckpointsFromChainParams().
 */
struct ScanCheckpoint {
    int64_t height = -1;
    uint256 hash;
};

/**
 * The free-space floor CBlockchainDB::Open enforces before it will open the
 * block database. Duplicated here as a named constant rather than a bare
 * literal so the two cannot drift apart silently; see FreeSpacePermitsReset.
 */
// kReopenFloorBytes now lives in node/blockchain_storage.h, beside the Open()
// check that enforces it, so the two cannot drift. Included above.

/**
 * May a reset proceed, given what `std::filesystem::space()` reported?
 *
 * Extracted as a pure predicate for one reason: a decision this consequential
 * that lives inline inside a 200-line function cannot be mutation-tested, and a
 * gate nobody can prove still works is not a gate. The two `main()` gates in
 * this file taught that lesson twice.
 *
 * An ERRORING space() refuses. The earlier code waved it through, reasoning
 * "the post-wipe reopen still fails loudly" — which is precisely backwards.
 * CBlockchainDB::Open runs the same check and treats the same error as fatal
 * (`if (ec || space.available < 5GB) return false`), so on a volume where
 * space() errors the reopen can NEVER succeed. Proceeding there does not
 * "unblock a migration that would otherwise work": it guarantees the chain is
 * deleted and the node is then unbootable, with the in-progress marker
 * re-running the wipe on every restart.
 *
 * KNOWN LIMIT, stated rather than glossed: the predicate is mutation-tested,
 * but the CALL SITE is not, and cannot be by a unit test. Reverting the caller
 * to the old split form -- `if (!sec && !FreeSpacePermitsReset(false, ...))` --
 * leaves every test green, because on a healthy filesystem `sec` is never set
 * and no fixture here can make `std::filesystem::space()` fail. Killing that
 * mutation needs a filesystem-error injection harness, which this suite does
 * not have.
 *
 * What IS structural: the caller takes ONE decision from this predicate and
 * branches on the result only to choose a diagnostic. It never guards the
 * decision on `sec` itself -- that split is exactly what let an erroring
 * space() through before, and re-introducing it now means deliberately
 * re-adding a condition, not forgetting one.
 *
 * @param space_query_failed  the std::error_code from space() was set
 * @param bytes_available     space().available (meaningless if the query failed)
 */
inline bool FreeSpacePermitsReset(bool space_query_failed, std::uintmax_t bytes_available)
{
    if (space_query_failed) return false;          // cannot reopen => must not wipe
    return bytes_available >= kReopenFloorBytes;
}

/**
 * May a reset proceed, given the pre-deletion key-material scan?
 *
 * Pure predicate for the same reason as above. The scan refuses on ANY finding
 * (a wallet or a symlink inside a removal root) and on ANY inspection error —
 * "I could not look" is not "there is nothing there", and the three `|| ec)
 * continue` branches that used to conflate them left roots unscanned that the
 * reset would still delete. Key loss is unrecoverable where chain loss is a
 * resync, so this is the one place that must fail closed hardest.
 */
inline bool KeyMaterialScanPermitsReset(bool scan_completed_clean,
                                        bool had_findings,
                                        bool had_scan_error)
{
    if (had_scan_error) return false;
    if (had_findings) return false;
    return scan_completed_clean;
}

/**
 * May startup "repair" a missing best-block pointer by setting it to genesis?
 *
 * This is the SIBLING of GenesisBootstrapIsSafe, and it exists because gating
 * only that one was the same mistake this codebase keeps making: a check aimed
 * slightly beside the thing it guards. Both functions answer a failed read of a
 * different key with a write that redefines the chain, and both reads are the
 * same three-way conflation. `ReadBestBlock` returns false for `!status.ok()`
 * -- NotFound, Corruption and IOError alike -- and again for an empty value.
 *
 * The startup path (the "BUG #5 FIX") answers that false with
 * `WriteBestBlock(genesisHash)`. On a datadir holding a synced chain whose
 * bestblock key merely could not be READ, that resets the node's tip to height
 * 0 while the full index and UTXO set remain on disk -- the identical
 * corruption GenesisBootstrapIsSafe was added to prevent, reached through the
 * other door.
 *
 * The legitimate case is narrow and checkable: genesis has just been written
 * and no tip pointer exists yet, so the store holds at most one block. More
 * than one block with no pointer is damage, not a fresh bootstrap, and
 * truncating a chain to genesis is never the right answer to a failed READ.
 *
 * Two corrections worth keeping, because both were asserted here without being
 * checked and both were wrong:
 *  * this justification used to cite `WriteBlockWithIndex` writing the block
 *    and `bestblock` in one atomic batch. That function has ZERO production
 *    callers and its body never populates the values it writes -- it is a stub
 *    (`blockchain_storage.cpp:918`). The bound is right; that reason was not.
 *  * the refusal used to tell the operator to run `--reindex`.
 *    `CBlockchainDB::RebuildBlockIndex` enumerates the block keys, logs
 *    "rebuild complete" and rebuilds nothing, and the reindex branch runs
 *    BEFORE the failing read anyway -- so the advice looped the operator back
 *    to the same refusal forever. The real remedy is `--reset-chain`.
 *
 * @param best_pointer_present  ReadBestBlock() succeeded (caller need not gate)
 * @param blocks_enumerated     the block keyspace could be listed at all
 * @param stored_block_count    how many blocks that listing found
 */
inline bool BestBlockRepairIsSafe(bool best_pointer_present,
                                  bool blocks_enumerated,
                                  size_t stored_block_count,
                                  const std::string& datadir_residue)
{
    // Pointer read fine: startup does not repair anything. Nothing to gate.
    if (best_pointer_present) return true;
    // Could not enumerate the store: an inspection failure is not evidence that
    // the chain is one block long. Refuse, as everywhere else in this module.
    if (!blocks_enumerated) return false;
    // Chain-derived state outside blocks/ while the block store is empty or
    // holds only genesis is INCONSISTENT: a populated chainstate/ means blocks
    // were connected, so the block store should hold them. That is damage, and
    // rewriting the tip to genesis over a live UTXO set is exactly the
    // mixed-state corruption the sibling gate refuses.
    //
    // This argument is the sibling's, and leaving it out of here was the same
    // asymmetry that left the best-block write ungated in the first place.
    //
    // THE TRADE THIS MAKES, stated because the comment here previously DENIED
    // it. It claimed a genuine first run "never reaches this branch at all".
    // That is false in one window: genesis ConnectTip calls ApplyBlock with no
    // height-0 exemption, which writes the coinbase batch into chainstate/'s
    // LevelDB `.log` BEFORE the pointer write, and DirHoldsRealData counts a
    // non-empty `.log` as residue. So a crash in the milliseconds between those
    // two writes leaves {genesis, chainstate residue, no pointer} — reachable,
    // and refused here, where before this arm it self-healed.
    //
    // That refusal is kept deliberately, not by accident. A node in that state
    // has one block and a partially applied UTXO batch; continuing on it means
    // building on state nobody verified, and the remedy costs nothing at that
    // height (`--reset-chain`, which terminates rather than loops). The
    // alternative — trusting a pointer-less store because it is small — is the
    // same "small must mean fresh" inference that produced the original bug.
    //
    // What IS true unconditionally: an empty LevelDB shell is not residue
    // (DirHoldsRealData whitelists CURRENT/LOCK/LOG/MANIFEST-), and no healthy
    // node can reach a MULTI-block store with the pointer absent — WriteBestBlock
    // overwrites a fixed key that nothing deletes, so after the first successful
    // write a crash leaves the OLD pointer readable, never an absent one.
    if (!datadir_residue.empty()) return false;
    // The genuine just-bootstrapped shape: genesis alone, no tip yet.
    return stored_block_count <= 1;
}

/**
 * May startup write a fresh genesis block into this data directory?
 *
 * Startup bootstraps genesis when `BlockExists(genesisHash)` is false. That
 * call is `return status.ok()` in CBlockchainDB, which is false for NotFound,
 * Corruption AND IOError alike -- so "false" means "I could not read our
 * genesis", which is NOT the same claim as "this data directory is empty".
 * Only the second one licenses writing a genesis, indexing it at height 0 with
 * a null parent, and pointing bestblock at it: doing that over a datadir that
 * still holds a chain resets the node's tip to height 0 on top of a live index
 * and UTXO set.
 *
 * Deliberately a pure predicate over facts the caller has already gathered,
 * rather than logic buried in main(): this is the last gate in front of an
 * irreversible write, and a gate that cannot be unit-tested is a gate nobody
 * can prove still works. See the mutation contracts in chain_migration_tests.
 *
 * An empty BLOCK STORE is not the same as an empty DATA DIRECTORY, which is why
 * `datadir_residue` is a required input rather than an optional extra. A datadir
 * whose blocks/ was deleted or recreated while a populated chainstate/ survived
 * satisfies every block-store test here -- no genesis, no tip pointer, zero
 * blocks enumerated -- and bootstrapping there writes a fresh genesis that then
 * coexists with an old UTXO set, which is the same mixed-state corruption in a
 * different costume. The migration scan already refuses that shape, but it is
 * skipped entirely when the binary has no usable compiled genesis, so this gate
 * cannot lean on it.
 *
 * @param genesis_record_present  BlockExists(genesisHash) -- note the caveat above
 * @param have_best_pointer       a non-null bestblock pointer was read
 * @param blocks_enumerated       the block keyspace could be listed at all
 * @param stored_block_count      how many blocks that listing found
 * @param datadir_residue         DatadirChainResidue(datadir): names chain-derived
 *                                state found OUTSIDE blocks/, empty if none
 */
inline bool GenesisBootstrapIsSafe(bool genesis_record_present,
                                   bool have_best_pointer,
                                   bool blocks_enumerated,
                                   size_t stored_block_count,
                                   const std::string& datadir_residue)
{
    // Genesis is readable: startup will not bootstrap at all. Nothing to gate.
    if (genesis_record_present) return true;
    // A chain is demonstrably present. Never write a genesis over it.
    if (have_best_pointer) return false;
    if (blocks_enumerated && stored_block_count > 0) return false;
    // Chain-derived state outside blocks/ -- an empty block store over a live
    // chainstate/ is a half-wiped datadir, not a fresh one.
    if (!datadir_residue.empty()) return false;
    // We could not even enumerate the block store. That is an inspection
    // failure, not evidence of emptiness, and it resolves the same way every
    // other inspection failure in this module resolves: refuse.
    if (!blocks_enumerated) return false;
    // Genesis absent, no tip pointer, and the store enumerates empty: a
    // genuinely fresh data directory. This is the ordinary first run.
    return true;
}

namespace detail {

/** The checkpoint pinned at exactly `height`, or nullptr. */
inline const ScanCheckpoint* CheckpointAtHeight(const std::vector<ScanCheckpoint>& cps,
                                                int64_t height)
{
    for (const ScanCheckpoint& cp : cps) {
        if (cp.height == height) return &cp;
    }
    return nullptr;
}

enum class WalkOutcome {
    Failed,               ///< Could not trace the chain. NEVER deletes.
    ReachedRoot,          ///< Walked all the way to a null-parent root.
    ProvenByCheckpoint,   ///< Hit one of OUR checkpoints, hash matched. Ancestry proven.
};

// NOTE FOR ANYONE ADDING A "RefutedByCheckpoint" BACK.
//
// An earlier revision of this file treated a checkpoint MISS as proof of a
// foreign chain and returned Mismatch, which DELETES. That was wrong, and it
// shipped green through mutation testing because a test was written to pin the
// wrong semantics. The reasoning error: a checkpoint miss proves the stored
// chain disagrees with our preferred HISTORY at one height. It does not prove a
// different GENESIS, and only a different genesis justifies a wipe.
//
// Concretely, with DIL's checkpoint at height 84,931 pinned AT the live tip
// (chainparams.cpp: "PHASE-1 STOPGAP checkpoint at the live tip") and
// Consensus::MAX_REORG_DEPTH == 60 permitting reorgs across it, a miner who
// lost an ordinary orphan race at a pinned height and shut down before
// reorging is a SAME-GENESIS node that refutes the pin. Wiping them destroys a
// valid chain. Re-pinning at the cutover tip generalises this to every
// upgrading node at once.
//
// Depth-based softening ("only refuse within MAX_REORG_DEPTH of the tip") does
// not rescue it either: a same-genesis fork deeper than any margin is still
// same-genesis and still must not be wiped. Depth is not the discriminator;
// the ROOT is. So a miss is recorded for diagnostics and the walk CONTINUES to
// the root, which is the only sound genesis test.

struct RootWalk {
    WalkOutcome outcome = WalkOutcome::Failed;
    uint256 root;
    int64_t root_height = -1;
    int64_t hops = 0;
    int64_t tip_height = -1;
    // Populated when a checkpoint MATCHED (ProvenByCheckpoint).
    int64_t checkpoint_height = -1;
    uint256 checkpoint_expected;   ///< the hash pinned in THIS binary
    uint256 checkpoint_observed;   ///< the hash actually stored at that height
    // DIAGNOSTIC ONLY -- never feeds a verdict. Set when the walk passed a
    // pinned height holding a different block, i.e. this node is on a fork
    // below one of our checkpoints. Copied out by RecordForkDiagnostic() into
    // GenesisScanReport and printed by RunChainMigration; it authorises
    // nothing. (It previously claimed to be "surfaced in `detail`" and was in
    // fact read by nothing at all -- a diagnostic that informed no one.)
    int64_t refuted_checkpoint_height = -1;
    uint256 refuted_expected;
    uint256 refuted_observed;
    std::string error;

    bool ok() const { return outcome != WalkOutcome::Failed; }
};

/**
 * Walk `tip` back toward its root via hashPrevBlock, stopping early at a
 * CHECKPOINT.
 *
 * Bounded three ways: by this binary's hardcoded checkpoints, by the height the
 * tip claims (a coherent chain reaches its root in exactly that many hops), and
 * by the global read budget. Any broken link, unreadable index, height that
 * does not decrement by one, or hop-count disagreement is reported as Failed --
 * which every caller turns into Indeterminate, never into a wipe.
 *
 * WHY CHECKPOINTS BOUND THIS. A checkpoint is a (height, hash) pair compiled
 * into this binary asserting "our canonical chain has THIS block at THIS
 * height". So when the walk reaches a height we hold a checkpoint for:
 *
 *   * hash MATCHES  -> the walk is standing on a block that IS our canonical
 *     block at that height. Our checkpoint descends from our genesis by
 *     construction, so ancestry is PROVEN and there is nothing left to learn
 *     by continuing to height 0. Stop.
 *
 *   * hash DIFFERS  -> RECORDED, and the walk CONTINUES. This proves the
 *     stored chain disagrees with our preferred HISTORY at one height. It does
 *     NOT prove a different GENESIS, and only a different genesis justifies
 *     deleting anything -- an honest node that lost an orphan race at a pinned
 *     height refutes the pin while being perfectly valid. See the note above
 *     WalkOutcome for why an earlier revision got this wrong.
 *
 * So the checkpoint is a BOUND, not a detector: it can only ever end the walk
 * EARLY AND SAFELY (proving ancestry), never end it destructively.
 *
 * Absence is never a match: the check only fires on a block the walk actually
 * visited and read, so a chain that breaks before reaching a checkpoint height
 * yields Failed, not ProvenByCheckpoint.
 *
 * With no checkpoint MATCH at or below the tip -- a node under the lowest
 * checkpoint height, a node on a fork below every pin, or a chain configured
 * with none at all (regtest clears the list; testnet, despite the comment in
 * chainparams.h, does populate one) -- this degrades exactly to the previous
 * walk-to-root behaviour.
 */
/** Copy the walk's fork-below-a-pin diagnostic into the report. Diagnostic
 *  only: it is deliberately read by nothing that produces a verdict. */
inline void RecordForkDiagnostic(GenesisScanReport& r, const RootWalk& w)
{
    if (w.refuted_checkpoint_height < 0) return;
    r.fork_below_checkpoint_height = w.refuted_checkpoint_height;
    r.fork_checkpoint_expected     = w.refuted_expected;
    r.fork_checkpoint_observed     = w.refuted_observed;
}

inline RootWalk WalkToRoot(ChainEvidence& ev, const uint256& tip, int64_t tip_height,
                           const std::vector<ScanCheckpoint>& checkpoints,
                           int64_t& walk_steps)
{
    RootWalk w;
    CBlockIndex idx;
    ++walk_steps;
    if (ev.ReadIndex(tip, idx) != DbLookup::Found) {
        w.error = "best-block pointer names " + tip.GetHex()
                  + " but its block index is unreadable (corrupt chain state)";
        return w;
    }
    if (idx.nHeight < 0 || idx.nHeight > kGenesisScanMaxHeight) {
        w.error = "stored tip claims implausible height " + std::to_string(idx.nHeight);
        return w;
    }
    if (tip_height >= 0 && idx.nHeight != tip_height) {
        w.error = "stored tip height disagrees with the caller's expectation";
        return w;
    }
    w.tip_height = idx.nHeight;

    const int64_t expected_hops = idx.nHeight;
    uint256 cur = tip;
    uint256 cur_prev = idx.header.hashPrevBlock;
    int64_t cur_height = idx.nHeight;
    int64_t hops = 0;

    // Test every block the walk actually stands on, the tip included.
    auto check_checkpoint = [&](const uint256& hash, int64_t height) -> bool {
        const ScanCheckpoint* cp = CheckpointAtHeight(checkpoints, height);
        if (cp == nullptr) return false;
        if (!(hash == cp->hash)) {
            // A MISS. Record it and KEEP WALKING -- see the note on
            // WalkOutcome. This is a fork below one of our pins, which is a
            // same-genesis condition until the root says otherwise.
            if (w.refuted_checkpoint_height < 0) {
                w.refuted_checkpoint_height = height;
                w.refuted_expected = cp->hash;
                w.refuted_observed = hash;
            }
            return false;
        }
        w.checkpoint_height = height;
        w.checkpoint_expected = cp->hash;
        w.checkpoint_observed = hash;
        w.root = hash;
        w.root_height = height;
        w.hops = hops;
        w.outcome = WalkOutcome::ProvenByCheckpoint;
        return true;
    };
    if (check_checkpoint(cur, cur_height)) return w;

    while (!cur_prev.IsNull()) {
        if (hops >= expected_hops || walk_steps >= kGenesisScanMaxReads) {
            w.error = "walking the stored chain back from its tip did not reach a root "
                      "within the height the tip claims (" + std::to_string(expected_hops)
                      + "); chain state is inconsistent";
            return w;
        }
        const uint256 prev = cur_prev;
        CBlockIndex prev_idx;
        ++walk_steps;
        if (ev.ReadIndex(prev, prev_idx) != DbLookup::Found) {
            w.error = "stored chain link broken: block index for " + prev.GetHex()
                      + " is missing or unreadable (corrupt chain state)";
            return w;
        }
        // Heights must decrement by exactly one per hop. Without this the
        // checkpoint short-circuit would trust a height claim it never
        // cross-checked: a corrupt index could label an arbitrary block with a
        // checkpoint height and be compared against the wrong pin. Walking to
        // the root used to get this implicitly (root height 0 AND hops ==
        // claimed height); stopping early does not, so make it explicit. It
        // also strengthens the walk-to-root path.
        if (prev_idx.nHeight != cur_height - 1) {
            w.error = "stored chain height does not decrement by one at "
                      + prev.GetHex() + " (claims height "
                      + std::to_string(prev_idx.nHeight) + " below height "
                      + std::to_string(cur_height) + "); chain state is inconsistent";
            return w;
        }
        cur = prev;
        cur_prev = prev_idx.header.hashPrevBlock;
        cur_height = prev_idx.nHeight;
        ++hops;

        if (check_checkpoint(cur, cur_height)) return w;
    }

    if (cur_height != 0) {
        w.error = "stored chain's root block " + cur.GetHex() + " claims height "
                  + std::to_string(cur_height) + ", not 0; chain state is inconsistent";
        return w;
    }
    if (hops != expected_hops) {
        w.error = "stored chain root reached in " + std::to_string(hops)
                  + " hops but the tip claims height " + std::to_string(expected_hops)
                  + "; chain state is inconsistent";
        return w;
    }

    w.outcome = WalkOutcome::ReachedRoot;
    w.root = cur;
    w.root_height = cur_height;
    w.hops = hops;
    return w;
}

/**
 * F2: a block-index entry claiming nHeight == 0 is NOT by itself a genesis.
 * A true chain root also has a NULL hashPrevBlock, and that field is read back
 * from the stored BLOCK, not from the same index record that made the height
 * claim. Anything we cannot read is Unknown and must never become Mismatch.
 */
enum class RootProof { IsRoot, NotRoot, Unverifiable };

inline RootProof ProveIsChainRoot(ChainEvidence& ev, const uint256& hash, int64_t& walk_steps)
{
    uint256 prev;
    ++walk_steps;
    if (ev.ReadBlockPrev(hash, prev) != DbLookup::Found) return RootProof::Unverifiable;
    return prev.IsNull() ? RootProof::IsRoot : RootProof::NotRoot;
}

enum class ResidueVerdict {
    NoForeignRoot,     ///< Enumerated the store; nothing but our genesis roots it.
    ForeignRootFound,  ///< PROVEN second root: height 0 AND null parent.
    Inconclusive,      ///< A height-0 claim we could neither confirm nor refute.
    NotEnumerable,     ///< The store could not be listed.
    BudgetExceeded,    ///< Too many blocks to inspect within the read budget.
};

struct ResidueScan {
    ResidueVerdict verdict = ResidueVerdict::NotEnumerable;
    uint256 foreign_root;
    int64_t inconsistent = 0;   // index says height 0, the block has a parent
    int64_t unverifiable = 0;   // index says height 0, the block cannot be read
    size_t total_blocks = 0;
};

/**
 * Search the block store for a SECOND chain root.
 *
 * This is the only evidence that catches a datadir an UNPATCHED new-genesis
 * binary already ran against: it wrote our genesis over the old chain and
 * clobbered `bestblock`, leaving every old block and the whole old UTXO set
 * behind. A mid-IBD node can hold thousands of unconnected blocks, but it can
 * never hold a second genesis -- production only ever writes a block index
 * with nHeight == pprev->nHeight + 1, so nothing but a real chain root can
 * carry nHeight == 0.
 *
 * `known_connected` lets the caller skip the expensive part: when the store
 * holds exactly the blocks of the proven chain (root + `known_connected` more)
 * there is nothing else in it to be residue, and the answer comes from one
 * key-space iteration with no per-block reads.
 */
inline ResidueScan ScanForForeignRoot(ChainEvidence& ev, const uint256& expected_genesis,
                                      int64_t known_connected, int64_t& walk_steps)
{
    ResidueScan s;
    std::vector<uint256> all;
    if (ev.AllBlockHashes(all) != DbLookup::Found) {
        s.verdict = ResidueVerdict::NotEnumerable;
        return s;
    }
    s.total_blocks = all.size();

    // Fast path: the store holds exactly the chain we already proved. Nothing
    // is left over, so nothing can be foreign residue. Costs zero reads, and
    // this is every healthy node.
    // F-5, stated honestly: this compares a count of `b` (block) keys against a
    // height established from `i` (index) records. The two keyspaces are
    // written together but nothing HERE proves they agree, so the comparison is
    // `==`, not `<=`: a disagreement in either direction falls through to the
    // full scan rather than being waved past. A store with MORE `b` keys than
    // chain blocks -- exactly what dual-hash storage produces, since it writes
    // each block under two keys -- therefore gets the full scan, the safe
    // direction.
    //
    // Residual, and it is a real one: a store MISSING block records for
    // main-chain blocks could land on the exact count while holding foreign
    // residue. That failure mode is a MISSED migration (a false Match), never a
    // wipe -- a false Match deletes nothing. Path C, where the unpatched-binary
    // case is caught while the tip is still at height 0, always runs the full
    // scan regardless.
    if (known_connected >= 0 &&
        static_cast<int64_t>(all.size()) == known_connected + 1) {
        s.verdict = ResidueVerdict::NoForeignRoot;
        return s;
    }

    if (static_cast<int64_t>(all.size()) > kGenesisScanMaxReads) {
        s.verdict = ResidueVerdict::BudgetExceeded;
        return s;
    }

    for (const uint256& h : all) {
        if (h == expected_genesis) continue;
        CBlockIndex idx;
        ++walk_steps;
        if (ev.ReadIndex(h, idx) != DbLookup::Found) {
            // A block with no index is ordinary during IBD. Not evidence.
            continue;
        }
        if (idx.nHeight != 0) continue;

        // F2: nHeight == 0 alone is NOT a genesis. Require a null parent, read
        // back from the stored BLOCK -- a different record than the one that
        // made the height claim.
        const RootProof proof = ProveIsChainRoot(ev, h, walk_steps);
        if (proof == RootProof::IsRoot) {
            s.verdict = ResidueVerdict::ForeignRootFound;
            s.foreign_root = h;
            return s;
        }
        if (proof == RootProof::NotRoot) ++s.inconsistent;
        else                             ++s.unverifiable;
    }

    s.verdict = (s.inconsistent > 0 || s.unverifiable > 0)
                    ? ResidueVerdict::Inconclusive
                    : ResidueVerdict::NoForeignRoot;
    return s;
}

} // namespace detail

/**
 * Genesis hashes of OTHER Dilithion chains this binary knows about.
 *
 * Reviewers asked for a compiled allowlist of LEGACY genesis hashes, so that
 * auto-migration only ever fires against a known previous genesis of THIS
 * chain. No such constant exists in this tree -- verified: ChainParams carries
 * exactly one `genesisHash` per chain and nothing records superseded ones. An
 * allowlist would have to be invented, and inventing the set that GATES A WIPE
 * is worse than not having one.
 *
 * What does exist, and is verifiable: DIL mainnet and DilV each pin their
 * genesis as a compiled constant (core/chainparams.cpp). Testnet and regtest
 * compute theirs at startup and carry an empty string, so they cannot
 * contribute here.
 *
 * So this is the inverse -- a DENYLIST. A stored chain rooted at another live
 * Dilithion chain's genesis is not a stale copy of ours awaiting migration; it
 * is somebody's synced DilV (or DIL) node reached by the wrong --datadir.
 * Refuse and explain, never wipe. `dilithion-node --datadir=~/.dilv` is the
 * case reviewers raised.
 */
inline std::vector<uint256> KnownSiblingChainGenesisHashes(const uint256& expected_genesis)
{
    std::vector<uint256> out;
    auto add = [&](const std::string& hex) {
        if (hex.empty()) return;                            // computed-at-startup chains
        const uint256 h = uint256S(hex);
        if (h.IsNull() || h == expected_genesis) return;    // not a SIBLING
        out.push_back(h);
    };
    add(ChainParams::Mainnet().genesisHash);
    add(ChainParams::DilV().genesisHash);
    return out;
}

inline bool IsKnownSiblingChainGenesis(const uint256& root, const uint256& expected_genesis)
{
    for (const uint256& h : KnownSiblingChainGenesisHashes(expected_genesis)) {
        if (root == h) return true;
    }
    return false;
}

/**
 * Decide whether the datadir's stored chain is rooted at `expected_genesis`.
 *
 * Read-only: performs no writes and no filesystem mutation.
 *
 * @param ev                     evidence source (production: DbChainEvidence).
 * @param expected_genesis       this binary's compiled genesis hash.
 * @param chain_residue_outside_blocks
 *        Non-empty when the datadir carries populated chain-derived state
 *        outside blocks/ (see DatadirChainResidue). Used ONLY to veto
 *        NoStoredChain; it can never cause a reset.
 *
 * Paths:
 *
 *  A. Our genesis IS in the store and the tip is above height 0
 *     -> walk the tip back to its root and require that root to BE our
 *        genesis. Costs one index read per block of height (F4: presence of
 *        our genesis does NOT prove the tip descends from it -- an aborted
 *        migration leaves our genesis written while `bestblock` still names
 *        the old chain's tip).
 *
 *  B. Our genesis is NOT in the store
 *     -> With no usable `bestblock` pointer, NoStoredChain ONLY if the store
 *        enumerates successfully AND empty AND no residue is visible on disk.
 *        Otherwise walk tip -> root. A root that is a PROVEN height-0,
 *        null-parent block differing from ours is the only Mismatch here.
 *
 *  C. Our genesis IS in the store and the tip IS our genesis (height 0)
 *     -> Ambiguous: either a genuinely fresh node, or a datadir an UNPATCHED
 *        new-genesis binary already ran against. Enumerate the block store
 *        looking for a second PROVEN root (height 0 AND null parent). Finding
 *        one is decisive: a mid-IBD node can hold thousands of unconnected
 *        blocks but can never hold a second genesis.
 */
inline GenesisScanReport ScanChainEvidence(ChainEvidence& ev,
                                           const uint256& expected_genesis,
                                           const std::string& chain_residue_outside_blocks,
                                           const std::vector<ScanCheckpoint>& checkpoints)
{
    GenesisScanReport r;
    r.expected_genesis = expected_genesis;

    if (!ev.IsOpen()) {
        r.result = GenesisScanResult::Indeterminate;
        r.detail = "blockchain database is not open";
        return r;
    }
    if (expected_genesis.IsNull()) {
        // Refuse to make any decision against a null expectation -- comparing
        // a real stored genesis against 0 would "prove" a mismatch on every
        // datadir on earth.
        r.result = GenesisScanResult::Indeterminate;
        r.detail = "compiled genesis hash is null; refusing to judge the datadir";
        return r;
    }

    const DbLookup ours = ev.HasBlock(expected_genesis);
    const bool ours_present = (ours == DbLookup::Found);

    uint256 tip;
    const DbLookup best = ev.BestBlock(tip);
    if (best == DbLookup::Found && tip.IsNull()) {
        // A stored, explicitly-null best-block pointer is not "no pointer";
        // it is a nonsense pointer. Never let it read as a fresh datadir.
        r.result = GenesisScanResult::Indeterminate;
        r.detail = "best-block pointer is present but null; chain state is inconsistent";
        return r;
    }
    const bool have_tip = (best == DbLookup::Found);
    if (have_tip) r.stored_tip = tip;

    // ---- No usable tip and our genesis is not present ----------------------
    // F3: `best != Found` may mean "key absent" OR "LevelDB read error". The
    // old code collapsed both into NoStoredChain, which routes startup into
    // writing a new genesis on top of whatever survived. NoStoredChain is now
    // only reachable via POSITIVE proof of emptiness from two independent
    // sources.
    if (!ours_present && !have_tip) {
        if (!chain_residue_outside_blocks.empty()) {
            r.result = GenesisScanResult::Indeterminate;
            r.detail = "no usable best-block pointer in blocks/, but the data directory "
                       "still holds chain-derived state (" + chain_residue_outside_blocks
                       + "). This is a half-finished reset or a mangled data directory, "
                         "not a fresh one";
            return r;
        }
        std::vector<uint256> all;
        const DbLookup enumerated = ev.AllBlockHashes(all);
        if (enumerated != DbLookup::Found) {
            r.result = GenesisScanResult::Indeterminate;
            r.detail = "no usable best-block pointer and the block store could not be "
                       "enumerated; cannot prove this data directory is empty";
            return r;
        }
        if (!all.empty()) {
            r.result = GenesisScanResult::Indeterminate;
            r.detail = "no usable best-block pointer but the block store holds "
                       + std::to_string(all.size())
                       + " block(s); cannot prove this data directory is empty";
            return r;
        }
        if (ours == DbLookup::Unknown && best == DbLookup::Unknown) {
            // Both probes were ambiguous, but an independent enumeration proved
            // the store empty and the datadir carries no residue. There is
            // nothing here to destroy, so a first run is safe.
            r.result = GenesisScanResult::NoStoredChain;
            r.detail = "block store enumerates empty and no chain-derived state is present: "
                       "fresh data directory";
            return r;
        }
        r.result = GenesisScanResult::NoStoredChain;
        r.detail = "no genesis block and no best-block pointer: fresh data directory";
        return r;
    }

    // ---- Path A / C: our genesis is present -------------------------------
    if (ours_present) {
        if (!have_tip) {
            // Genesis written but bestblock pointer missing/unreadable. The
            // existing BUG #5 path downstream repairs this by pointing
            // bestblock at genesis, so this is not a reset on its own.
            //
            // F-4: this used to return Match here with ZERO enumeration, so the
            // SAME datadir got the foreign-residue check when bestblock was
            // readable and skipped it when it was not -- an unreadable pointer
            // silently switched detection off. There is no tip to bound the
            // scan with, so pass -1 (no fast path) and pay the full
            // enumeration; this branch is rare by construction.
            const detail::ResidueScan res = detail::ScanForForeignRoot(
                ev, expected_genesis, /*known_connected=*/-1, r.walk_steps);
            r.stored_genesis = expected_genesis;
            if (res.verdict == detail::ResidueVerdict::ForeignRootFound) {
                if (IsKnownSiblingChainGenesis(res.foreign_root, expected_genesis)) {
                    r.result = GenesisScanResult::Indeterminate;
                    r.detail = "our genesis is present with no usable best-block pointer, and "
                               "the store also holds another Dilithion chain's genesis "
                               + res.foreign_root.GetHex();
                    return r;
                }
                r.result = GenesisScanResult::Mismatch;
                r.stored_genesis = res.foreign_root;
                r.detail = "our genesis is present with no usable best-block pointer, and the "
                           "block store holds a second chain rooted at "
                           + res.foreign_root.GetHex();
                return r;
            }
            if (res.verdict == detail::ResidueVerdict::NoForeignRoot) {
                r.result = GenesisScanResult::Match;
                r.detail = "our genesis is present, best-block pointer missing (repaired "
                           "downstream), and no second chain root is present";
                return r;
            }
            r.result = GenesisScanResult::Indeterminate;
            r.detail = "our genesis is present but the best-block pointer is unusable and the "
                       "block store could not be cleared of foreign residue";
            return r;
        }

        if (!(tip == expected_genesis)) {
            // ---- Path A (F4) ----------------------------------------------
            // Our genesis being in the store does NOT prove the stored tip
            // descends from it. Prove ancestry by walking, or say nothing.
            //
            // COST: one LevelDB index read per block of tip height, once per
            // startup, before the node does anything else. On today's mainnet
            // (~85k) that is well under a second warm. Paying it is the price
            // of a Match that is justified rather than assumed.
            const detail::RootWalk w =
                detail::WalkToRoot(ev, tip, /*tip_height=*/-1, checkpoints, r.walk_steps);
            detail::RecordForkDiagnostic(r, w);
            if (!w.ok()) {
                r.result = GenesisScanResult::Indeterminate;
                r.detail = "our genesis is present but the stored tip could not be traced "
                           "back toward any root: " + w.error;
                return r;
            }
            r.stored_tip_height = w.tip_height;

            const bool ancestry_proven =
                (w.outcome == detail::WalkOutcome::ProvenByCheckpoint) ||
                (w.outcome == detail::WalkOutcome::ReachedRoot && w.root == expected_genesis);
            if (w.outcome == detail::WalkOutcome::ReachedRoot) r.stored_genesis = w.root;
            else                                              r.stored_genesis = expected_genesis;
            if (ancestry_proven) {
                // Ancestry is proven -- but that alone does NOT make the datadir
                // clean. If an UNPATCHED new-genesis binary ran here and managed
                // to connect even ONE block of the new chain before this fix
                // shipped, the tip is legitimately above our genesis while the
                // entire old chain AND the old UTXO set still sit in the
                // datadir, undetected forever. Path C catches that shape only
                // while the tip is still AT our genesis; above height 0 it is
                // this check or nothing.
                //
                // Cheap for every healthy node: when the store holds exactly the
                // chain we just walked, one key-space iteration answers it with
                // no per-block reads.
                // known_connected is the TIP's height, not the number of hops
                // walked: a checkpoint short-circuit proves the whole chain
                // from genesis to tip is ours, so tip_height + 1 blocks of the
                // store are legitimately accounted for.
                const detail::ResidueScan res =
                    detail::ScanForForeignRoot(ev, expected_genesis, w.tip_height, r.walk_steps);
                switch (res.verdict) {
                    case detail::ResidueVerdict::ForeignRootFound:
                        if (IsKnownSiblingChainGenesis(res.foreign_root, expected_genesis)) {
                            r.result = GenesisScanResult::Indeterminate;
                            r.stored_genesis = res.foreign_root;
                            r.detail = "the block store also holds another Dilithion chain's "
                                       "genesis " + res.foreign_root.GetHex()
                                       + "; refusing to judge this data directory";
                            return r;
                        }
                        r.result = GenesisScanResult::Mismatch;
                        r.stored_genesis = res.foreign_root;
                        r.detail = "the stored tip descends from our genesis, but the block "
                                   "store ALSO holds a second chain rooted at "
                                   + res.foreign_root.GetHex()
                                   + " -- an unpatched binary started a new chain on top of "
                                     "an old one and the old UTXO set is still here";
                        return r;
                    case detail::ResidueVerdict::Inconclusive:
                        r.result = GenesisScanResult::Indeterminate;
                        r.detail = "the stored tip's ancestry is proven, but "
                                   + std::to_string(res.inconsistent) + " block(s) claim "
                                     "height 0 with a non-null parent and "
                                   + std::to_string(res.unverifiable)
                                   + " could not be read back; chain state is inconsistent";
                        return r;
                    case detail::ResidueVerdict::NotEnumerable:
                        r.result = GenesisScanResult::Indeterminate;
                        r.detail = "the stored tip descends from our genesis but the block "
                                   "store could not be enumerated to rule out a second chain";
                        return r;
                    case detail::ResidueVerdict::BudgetExceeded:
                        // Ancestry IS proven; we simply could not also rule out
                        // residue within the read budget. Refusing to start on a
                        // very large but demonstrably-ours chain would be a
                        // self-inflicted outage, so accept and say so.
                        r.result = GenesisScanResult::Match;
                        r.detail = "stored tip ancestry is proven (" + std::to_string(w.hops)
                                   + " hop(s)); the store holds "
                                   + std::to_string(res.total_blocks)
                                   + " blocks, too many to also rule out foreign residue "
                                     "within the scan budget";
                        return r;
                    case detail::ResidueVerdict::NoForeignRoot:
                        break;
                }
                r.result = GenesisScanResult::Match;
                r.detail = (w.outcome == detail::WalkOutcome::ProvenByCheckpoint)
                               ? ("stored tip traced back " + std::to_string(w.hops)
                                  + " block(s) to this binary's checkpoint at height "
                                  + std::to_string(w.checkpoint_height)
                                  + ", and no second chain root is present")
                               : ("stored tip traced back " + std::to_string(w.hops)
                                  + " block(s) to our genesis, and no second chain root "
                                    "is present");
                return r;
            }
            // The tip's chain is rooted somewhere else while our genesis also
            // sits in the store: a genuinely MIXED data directory. Confirm the
            // root really is a root before treating it as decisive.
            const detail::RootProof proof = detail::ProveIsChainRoot(ev, w.root, r.walk_steps);
            if (proof != detail::RootProof::IsRoot) {
                r.result = GenesisScanResult::Indeterminate;
                r.detail = "our genesis is present but the stored tip traces back to "
                           + w.root.GetHex()
                           + ", whose status as a chain root could not be confirmed";
                return r;
            }
            if (IsKnownSiblingChainGenesis(w.root, expected_genesis)) {
                r.result = GenesisScanResult::Indeterminate;
                r.detail = "the stored tip is rooted at " + w.root.GetHex()
                           + ", which is ANOTHER Dilithion chain's genesis -- this looks "
                             "like the wrong --datadir, not a stale copy of this chain";
                return r;
            }
            r.result = GenesisScanResult::Mismatch;
            r.detail = "our genesis is present but the stored tip is rooted at a DIFFERENT "
                       "genesis " + w.root.GetHex()
                       + " -- this data directory holds a mixture of two chains";
            return r;
        }

        // ---- Path C -- tip == our genesis ---------------------------------
        // Ambiguous: either a genuinely fresh node, or a datadir an UNPATCHED
        // new-genesis binary already ran against. Same evidence as Path A's
        // residue check, via the same helper: a second PROVEN root. Only
        // reachable on a height-0 node, so the enumeration cost is paid once,
        // on a datadir that has nothing to lose anyway.
        r.stored_genesis = expected_genesis;
        r.stored_tip_height = 0;
        const detail::ResidueScan res =
            detail::ScanForForeignRoot(ev, expected_genesis, /*known_connected=*/0, r.walk_steps);
        switch (res.verdict) {
            case detail::ResidueVerdict::ForeignRootFound:
                if (IsKnownSiblingChainGenesis(res.foreign_root, expected_genesis)) {
                    r.result = GenesisScanResult::Indeterminate;
                    r.stored_genesis = res.foreign_root;
                    r.detail = "the block store also holds another Dilithion chain's genesis "
                               + res.foreign_root.GetHex()
                               + "; refusing to judge this data directory";
                    return r;
                }
                r.result = GenesisScanResult::Mismatch;
                r.stored_genesis = res.foreign_root;
                r.detail = "block store holds a second height-0 block "
                           + res.foreign_root.GetHex()
                           + " with a null parent -- a foreign chain was synced into this "
                             "data directory";
                return r;
            case detail::ResidueVerdict::Inconclusive:
                // No proven foreign genesis, but the index is demonstrably
                // lying or unreadable about at least one block's height. Do not
                // reset, and do not certify the datadir either.
                r.result = GenesisScanResult::Indeterminate;
                r.detail = "tip is our genesis and no foreign genesis was proven, but "
                           + std::to_string(res.inconsistent)
                           + " block(s) claim height 0 with a non-null parent and "
                           + std::to_string(res.unverifiable)
                           + " could not be read back; chain state is inconsistent";
                return r;
            case detail::ResidueVerdict::NotEnumerable:
                r.result = GenesisScanResult::Indeterminate;
                r.detail = "tip is our genesis but the block store could not be enumerated";
                return r;
            case detail::ResidueVerdict::BudgetExceeded:
                r.result = GenesisScanResult::Indeterminate;
                r.detail = "tip is our genesis but the block store holds "
                           + std::to_string(res.total_blocks)
                           + " blocks, above the scan budget; refusing to judge";
                return r;
            case detail::ResidueVerdict::NoForeignRoot:
                break;
        }
        r.result = GenesisScanResult::Match;
        r.detail = (res.total_blocks <= 1)
                       ? std::string("our genesis is the only block present: freshly "
                                     "initialised chain")
                       : ("our genesis is present with "
                          + std::to_string(res.total_blocks - 1)
                          + " unconnected block(s) and no foreign genesis: normal partial sync");
        return r;
    }

    // ---- Path B: our genesis is absent but a chain is stored --------------
    // This is the chain-relaunch shape. Prove what that chain is rooted at.
    const detail::RootWalk w =
        detail::WalkToRoot(ev, tip, /*tip_height=*/-1, checkpoints, r.walk_steps);
    detail::RecordForkDiagnostic(r, w);
    if (!w.ok()) {
        r.result = GenesisScanResult::Indeterminate;
        r.detail = w.error;
        return r;
    }
    r.stored_tip_height = w.tip_height;
    r.stored_genesis = w.root;

    // A checkpoint MATCH proves the stored chain IS ours, even though the
    // genesis block record could not be read. Degrade to "no reset".
    if (w.outcome == detail::WalkOutcome::ProvenByCheckpoint) {
        r.result = GenesisScanResult::Match;
        r.stored_genesis = expected_genesis;
        r.genesis_record_unverified = true;   // proven WITHOUT reading genesis
        r.detail = "stored chain matches this binary's checkpoint at height "
                   + std::to_string(w.checkpoint_height)
                   + " (genesis block record absent or unreadable)";
        return r;
    }

    if (w.root == expected_genesis) {
        // Reachable when HasBlock() returned Unknown for a genesis that is in
        // fact present (a read error, or a future storage change that
        // desynchronises the `b` and `i` key spaces). Degrade to "no reset".
        r.result = GenesisScanResult::Match;
        r.genesis_record_unverified = true;   // proven WITHOUT reading genesis
        r.detail = "stored chain is rooted at our genesis (block record unreadable, index present)";
        return r;
    }

    const detail::RootProof proof = detail::ProveIsChainRoot(ev, w.root, r.walk_steps);
    if (proof != detail::RootProof::IsRoot) {
        r.result = GenesisScanResult::Indeterminate;
        r.detail = "stored chain traces back to " + w.root.GetHex()
                   + " but its status as a chain root could not be confirmed";
        return r;
    }

    if (IsKnownSiblingChainGenesis(w.root, expected_genesis)) {
        r.result = GenesisScanResult::Indeterminate;
        r.detail = "the stored chain is rooted at " + w.root.GetHex()
                   + ", which is ANOTHER Dilithion chain's genesis -- this looks like the "
                     "wrong --datadir, not a stale copy of this chain";
        return r;
    }
    r.result = GenesisScanResult::Mismatch;
    r.detail = "stored chain is rooted at genesis " + w.root.GetHex()
               + " but this binary's genesis is " + expected_genesis.GetHex();
    return r;
}

/**
 * Convenience overload over a live CBlockchainDB.
 *
 * `datadir` is optional ONLY so that existing call sites which have no datadir
 * keep compiling; production callers MUST pass it, because the residue probe it
 * enables is one of the three defences against the F1 crash window.
 */
inline std::vector<ScanCheckpoint> CheckpointsFromChainParams()
{
    std::vector<ScanCheckpoint> out;
    if (Dilithion::g_chainParams == nullptr) return out;
    out.reserve(Dilithion::g_chainParams->checkpoints.size());
    for (const CCheckpoint& cp : Dilithion::g_chainParams->checkpoints) {
        ScanCheckpoint sc;
        sc.height = cp.nHeight;
        sc.hash = cp.hashBlock;
        if (sc.height < 0 || sc.hash.IsNull()) continue;   // never judge against a null pin
        out.push_back(sc);
    }
    return out;
}

inline GenesisScanReport ScanDatadirGenesis(CBlockchainDB& db, const uint256& expected_genesis,
                                            const std::string& datadir = std::string())
{
    DbChainEvidence ev(db);
    return ScanChainEvidence(ev, expected_genesis, DatadirChainResidue(datadir),
                             CheckpointsFromChainParams());
}

/** Overload for tests that need to drive the checkpoint set explicitly. */
inline GenesisScanReport ScanDatadirGenesis(CBlockchainDB& db, const uint256& expected_genesis,
                                            const std::string& datadir,
                                            const std::vector<ScanCheckpoint>& checkpoints)
{
    DbChainEvidence ev(db);
    return ScanChainEvidence(ev, expected_genesis, DatadirChainResidue(datadir), checkpoints);
}

// ---------------------------------------------------------------------------
// F1: the in-progress marker
// ---------------------------------------------------------------------------

/**
 * Name of the crash-safety marker. Lives at the datadir ROOT.
 *
 * MUST NOT be inside any directory ResetChainState() removes, and MUST NOT
 * appear in util/chain_reset.cpp's kRemoveDirs / kRemoveFiles -- if the reset
 * could delete it, it could not survive the window it exists to cover.
 */
inline constexpr const char* kMigrationMarkerName = "chain-migration-in-progress";

inline std::filesystem::path MigrationMarkerPath(const std::string& datadir)
{
    return std::filesystem::path(datadir) / kMigrationMarkerName;
}

namespace detail {

inline int FsyncFdCompat(int fd)
{
#ifdef _WIN32
    return _commit(fd);
#else
    return ::fsync(fd);
#endif
}

/** fsync the directory holding `filepath` so the new dirent is durable.
 *  POSIX-only; Windows persists dirents via the file handle close. */
inline bool FsyncDirOf(const std::filesystem::path& filepath)
{
#ifdef _WIN32
    (void)filepath;
    return true;
#else
    const auto parent = filepath.parent_path();
    if (parent.empty()) return true;
    int dir_fd = ::open(parent.c_str(), O_RDONLY
#ifdef O_DIRECTORY
                                            | O_DIRECTORY
#endif
                       );
    if (dir_fd == -1) return false;
    const int rc = ::fsync(dir_fd);
    ::close(dir_fd);
    return rc == 0;
#endif
}

} // namespace detail

/**
 * Write the in-progress marker and make it DURABLE before returning true.
 *
 * Written straight to its final name rather than via tmp+rename: presence, not
 * content, is what the recovery path reads, so a torn write still fails in the
 * safe direction (marker present => force completion). A failure to fsync is a
 * hard failure -- a marker that might not survive the power cut is no marker,
 * and the caller must abort before deleting anything.
 */
inline bool WriteMigrationMarker(const std::string& datadir, const std::string& content,
                                 std::string& error_out)
{
    if (datadir.empty()) { error_out = "empty datadir"; return false; }
    const std::filesystem::path p = MigrationMarkerPath(datadir);

    // Was a marker ALREADY here? On the resume path it is, and it is the only
    // record that this datadir is half-wiped. This function must never be the
    // thing that destroys it: if the write below fails we clean up only a
    // marker WE created, never one we inherited. (Without this, a re-write
    // that hit ENOSPC deleted the inherited marker, and the next start -- now
    // with no marker over a half-wiped datadir -- could reach NoStoredChain
    // and write a genesis over the survivors: the exact corruption the marker
    // exists to prevent, caused by the marker code.)
    bool pre_existing = false;
    {
        std::error_code ec;
        pre_existing = std::filesystem::exists(p, ec);
        if (ec) pre_existing = true;   // cannot tell => assume it is there
    }
    if (pre_existing) {
        // Already durable and already sufficient. Presence, not content, is
        // what the recovery path reads, so there is nothing to gain by
        // rewriting it and a marker to lose if the rewrite fails.
        return true;
    }

    std::FILE* fp = std::fopen(p.string().c_str(), "wb");
    if (fp == nullptr) { error_out = "could not create " + p.string(); return false; }

    bool ok = (std::fprintf(fp, "%s\n", content.c_str()) >= 0) && (std::fflush(fp) == 0);
    if (ok) {
#ifdef _WIN32
        const int fd = _fileno(fp);
#else
        const int fd = ::fileno(fp);
#endif
        ok = (fd >= 0) && (detail::FsyncFdCompat(fd) == 0);
        if (!ok) error_out = "fsync of " + p.string() + " failed";
    } else {
        error_out = "write to " + p.string() + " failed";
    }
    std::fclose(fp);

    if (!ok) {
        std::error_code ec;
        std::filesystem::remove(p, ec);
        return false;
    }
    if (!detail::FsyncDirOf(p)) {
        error_out = "fsync of the directory holding " + p.string() + " failed";
        std::error_code ec;
        std::filesystem::remove(p, ec);
        return false;
    }
    return true;
}

inline bool MigrationMarkerPresent(const std::string& datadir)
{
    if (datadir.empty()) return false;
    std::error_code ec;
    const bool present = std::filesystem::exists(MigrationMarkerPath(datadir), ec);
    // FAIL CLOSED. This is the one check that must not be missed: an
    // unreadable marker (permissions, IO error) treated as "absent" would let
    // startup build a new chain on top of a half-wiped datadir.
    //
    // What treating it as present COSTS has changed, and the old wording here
    // ("at worst a repeated, idempotent reset") is no longer true. Deletion is
    // now opt-in, so a stat error on this path used to be enough to reach the
    // resume branch and finish a wipe on a datadir nobody ever reset. The
    // resume branch therefore requires consent as well -- see
    // MaybeMigrateForChainRelaunch. Fail-closed here plus consent there is
    // safe in both directions; either alone is not.
    if (ec) return true;
    return present;
}

inline std::string ReadMigrationMarker(const std::string& datadir)
{
    if (datadir.empty()) return std::string();
    std::FILE* fp = std::fopen(MigrationMarkerPath(datadir).string().c_str(), "rb");
    if (fp == nullptr) return std::string();
    std::string out;
    char buf[512];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), fp)) > 0) {
        out.append(buf, n);
        if (out.size() > 8192) break;
    }
    std::fclose(fp);
    return out;
}

/**
 * Scrub marker content before echoing it to the operator's console.
 *
 * The marker is written by this process, not by a peer, so this is not an
 * injection defence -- it is a torn-write defence. A marker interrupted
 * mid-fsync can hold arbitrary bytes, and printing those raw into a banner
 * that an operator is reading during an incident is the wrong time to garble a
 * terminal. Printable 7-bit ASCII only, bounded.
 */
inline std::string SanitizeMarkerForDisplay(const std::string& in)
{
    static constexpr size_t kMax = 200;
    const size_t n = std::min(in.size(), kMax);
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        out.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '?');
    }
    if (in.size() > kMax) out += "...";
    return out;
}

/** Remove the marker. Only ever called after a reset AND a successful reopen. */
inline bool RemoveMigrationMarker(const std::string& datadir, std::string& error_out)
{
    if (datadir.empty()) { error_out = "empty datadir"; return false; }
    const std::filesystem::path p = MigrationMarkerPath(datadir);
    std::error_code ec;
    std::filesystem::remove(p, ec);
    if (ec) { error_out = ec.message(); return false; }
    (void)detail::FsyncDirOf(p);
    return true;
}

namespace detail {

/** Normalised, comparable form of a path: symlinks and ".." resolved where the
 *  filesystem allows, trailing separators dropped, case-folded on Windows. */
inline std::string NormalisePathForCompare(const std::string& in)
{
    std::error_code ec;
    std::filesystem::path p = std::filesystem::weakly_canonical(std::filesystem::path(in), ec);
    if (ec || p.empty()) {
        ec.clear();
        p = std::filesystem::absolute(std::filesystem::path(in), ec);
        if (ec || p.empty()) p = std::filesystem::path(in);
        p = p.lexically_normal();
    }
    std::string s = p.generic_string();
    while (s.size() > 1 && (s.back() == '/' || s.back() == '\\')) s.pop_back();
#ifdef _WIN32
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
#endif
    return s;
}

} // namespace detail

// ---------------------------------------------------------------------------
// F8: refuse to delete a directory that contains key material
// ---------------------------------------------------------------------------

/** Chain-derived directories the reset REMOVES WHOLE. Anything inside one of
 *  these dies with it, so they are scanned for key material first. */
inline const char* const kRemovalRootDirs[] = {
    "blocks", "chainstate", "headers", "dna_registry", "dfmp_identity", "dna_trust", "wal",
};

/** Chain-derived FILES the reset removes. Scanned only for "is it a symlink". */
inline const char* const kRemovalRootFiles[] = {
    "mempool.dat", "auto_rebuild", "auto_rebuild.tmp",
    "fee_estimates.dat", "dfmp_heat.dat", "dfmp_payout_heat.dat",
};

/**
 * Heuristic: does this filename look like wallet / key material?
 *
 * Deliberately narrow enough never to fire on LevelDB internals (CURRENT,
 * LOCK, LOG, MANIFEST-*, *.ldb, *.log, *.sst) or WAL segments, and broad
 * enough to catch a wallet an operator dropped or symlinked into a chain
 * directory. Firing REFUSES the migration; it never deletes, so a false
 * positive costs an operator message, not data.
 */
inline bool LooksLikeKeyMaterial(const std::string& filename)
{
    std::string n = filename;
    std::transform(n.begin(), n.end(), n.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    static const char* const kNeedles[] = {
        "wallet", "mik_registration", "privkey", "private_key", "masterkey",
        "mnemonic", "seedphrase", "keystore", "keyring",
    };
    for (const char* needle : kNeedles) {
        if (n.find(needle) != std::string::npos) return true;
    }
    static const char* const kExts[] = { ".key", ".pem", ".p12", ".pfx", ".jks", ".asc" };
    for (const char* ext : kExts) {
        const size_t el = std::char_traits<char>::length(ext);
        if (n.size() >= el && n.compare(n.size() - el, el, ext) == 0) return true;
    }
    return false;
}

/**
 * True when `p` is a link of any kind, OR resolves to somewhere that is not
 * underneath `canonical_base`.
 *
 * WHY NOT JUST is_symlink. On Windows a directory JUNCTION
 * (IO_REPARSE_TAG_MOUNT_POINT -- what `mklink /J` creates, and the usual way a
 * Windows user relocates a large chain directory onto another volume) is not
 * reliably reported as a symlink across MinGW's libstdc++ and MSVC. If it
 * reports false, the scan descends through it and std::filesystem::remove_all
 * then deletes the TARGET's contents -- outside the datadir, wallet files
 * included if the target happens to be a user directory. The one invariant
 * that cannot be traded ("no wallet is ever deleted") must not rest on an
 * implementation-defined classification.
 *
 * So this tests the PROPERTY that actually matters rather than the mechanism:
 * after resolution, is this path still inside the data directory? That answer
 * is portable, needs no <windows.h> (which would drag in a `#define ERROR 0`
 * that collides with this codebase's LogPrintf severity enum), and catches
 * junctions, symlinks, mount points and hard-link trickery alike.
 */
inline bool EscapesDatadir(const std::filesystem::path& p,
                           const std::string& canonical_base)
{
    std::error_code ec;
    if (std::filesystem::is_symlink(p, ec) && !ec) return true;

    ec.clear();
    const std::filesystem::path resolved = std::filesystem::weakly_canonical(p, ec);
    if (ec) return true;   // cannot resolve it => cannot prove it is contained

    const std::string r = detail::NormalisePathForCompare(resolved.string());
    if (r == canonical_base) return false;
    // Must be a genuine path-component prefix: "/data" must not "contain"
    // "/database".
    if (r.size() <= canonical_base.size()) return true;
    if (r.compare(0, canonical_base.size(), canonical_base) != 0) return true;
    const char sep = r[canonical_base.size()];
    return !(sep == '/' || sep == '\\');
}

struct KeyMaterialScanReport {
    bool safe_to_delete = false;          ///< true ONLY when the scan completed clean
    std::vector<std::string> findings;    ///< paths that must not be destroyed
    std::string scan_error;               ///< why the scan could not complete
};

/**
 * Walk every path the reset would remove and refuse if key material -- or any
 * symlink, which could point at key material -- is found inside.
 *
 * Symlinks are NOT followed (directory_options::none). A symlink encountered
 * inside a removal root is itself a finding: std::filesystem::remove_all()
 * removes the link rather than the target, but a wallet reachable only through
 * that link would still be lost to the operator, and a link is never something
 * this module put there.
 *
 * Any error, or an implausible number of entries, is a REFUSAL: absence of key
 * material must be proven, not assumed.
 */
inline KeyMaterialScanReport ScanRemovalRootsForKeyMaterial(const std::string& datadir)
{
    KeyMaterialScanReport rep;
    if (datadir.empty()) { rep.scan_error = "empty datadir"; return rep; }
    const std::filesystem::path base(datadir);
    int64_t entries = 0;

    // Every path the reset would touch is measured against THIS. A removal root
    // (or anything under one) that resolves outside it can reach files the
    // datadir does not own -- wallets included -- and remove_all follows the
    // resolved directory, so containment is checked, not assumed.
    const std::string canon_base = detail::NormalisePathForCompare(datadir);
    if (canon_base.empty()) {
        rep.scan_error = "could not resolve the data directory to a canonical path";
        return rep;
    }

    // An inspection error is NOT absence. The contract of this scan is that it
    // refuses to delete anything it could not inspect; `|| ec) continue` broke
    // that contract by turning "I could not look" into "there is nothing
    // there", leaving safe_to_delete true for a root that was never scanned for
    // wallet or key material -- and which the reset would then still delete.
    for (const char* name : kRemovalRootFiles) {
        const std::filesystem::path p = base / name;
        std::error_code fec;
        const bool present = std::filesystem::exists(p, fec);
        if (fec) {
            rep.scan_error = "could not determine whether " + p.string()
                             + " exists (" + fec.message()
                             + "); refusing to delete what could not be inspected";
            return rep;
        }
        if (!present) continue;
        if (EscapesDatadir(p, canon_base)) {
            rep.findings.push_back(p.string() + " (link, or resolves outside the data directory)");
        }
    }

    for (const char* name : kRemovalRootDirs) {
        const std::filesystem::path root = base / name;
        std::error_code ec;
        const bool present = std::filesystem::exists(root, ec);
        if (ec) {
            rep.scan_error = "could not determine whether " + root.string()
                             + " exists (" + ec.message()
                             + "); refusing to delete what could not be inspected";
            return rep;
        }
        if (!present) continue;
        if (EscapesDatadir(root, canon_base)) {
            rep.findings.push_back(root.string()
                                   + " (link, or resolves outside the data directory)");
            continue;   // do not descend through a link out of the datadir
        }
        const bool is_dir = std::filesystem::is_directory(root, ec);
        if (ec) {
            rep.scan_error = "could not determine whether " + root.string()
                             + " is a directory (" + ec.message()
                             + "); refusing to delete what could not be inspected";
            return rep;
        }
        if (!is_dir) continue;

        std::error_code it_ec;
        std::filesystem::recursive_directory_iterator it(
            root, std::filesystem::directory_options::none, it_ec);
        if (it_ec) {
            rep.scan_error = "could not scan " + root.string() + ": " + it_ec.message();
            return rep;
        }
        const std::filesystem::recursive_directory_iterator end;
        for (; it != end; it.increment(it_ec)) {
            if (it_ec) {
                rep.scan_error = "error while scanning " + root.string() + ": " + it_ec.message();
                return rep;
            }
            if (++entries > kKeyMaterialScanMaxEntries) {
                rep.scan_error = "gave up scanning " + root.string() + " after "
                                 + std::to_string(kKeyMaterialScanMaxEntries)
                                 + " entries; refusing to delete what could not be inspected";
                return rep;
            }
            const std::filesystem::path& p = it->path();
            if (EscapesDatadir(p, canon_base)) {
                rep.findings.push_back(p.string()
                                       + " (link, or resolves outside the data directory)");
                it.disable_recursion_pending();
                continue;
            }
            if (LooksLikeKeyMaterial(p.filename().string())) {
                rep.findings.push_back(p.string());
            }
        }
    }

    rep.safe_to_delete = rep.findings.empty();
    return rep;
}

// ---------------------------------------------------------------------------
// F5 / F6: non-mainnet network pointed at a mainnet data directory
// ---------------------------------------------------------------------------

/**
 * True when `a` and `b` name the same directory.
 *
 * F6: raw string equality (what this guard used to do) is bypassed by a
 * trailing separator, a relative spelling, a symlink, a Windows case
 * difference, or a datadir arriving from the config file or DILITHION_DATADIR
 * rather than the command line. Canonicalise first, and prefer the
 * filesystem's own notion of identity (`equivalent`, which sees through hard
 * links and mount aliases) when both paths exist.
 */
inline bool PathsNameSameDir(const std::string& a, const std::string& b)
{
    if (a.empty() || b.empty()) return false;
    std::error_code ec;
    const std::filesystem::path pa(a), pb(b);
    if (std::filesystem::exists(pa, ec) && !ec) {
        std::error_code ec2;
        if (std::filesystem::exists(pb, ec2) && !ec2) {
            std::error_code eq_ec;
            const bool eq = std::filesystem::equivalent(pa, pb, eq_ec);
            if (!eq_ec && eq) return true;
        }
    }
    return detail::NormalisePathForCompare(a) == detail::NormalisePathForCompare(b);
}

struct NetworkDatadirGuard {
    bool refuse = false;          ///< caller MUST print `message` and exit non-zero
    std::string collided_with;    ///< the mainnet datadir `datadir` resolves to
    std::string message;          ///< ready-to-print operator explanation
};

/**
 * Refuse to run a non-mainnet network against ANY mainnet data directory.
 *
 * F5: dilv-node compared its datadir against GetDefaultDataDir(false) -- the
 * DIL mainnet directory -- while its own default is GetDataDir(DILV). The two
 * can never be equal, so the guard could not fire on that binary at all, and
 * `dilv-node --regtest` with no --datadir would auto-wipe a synced DilV
 * mainnet chain.
 *
 * F6: the outcome is now a REFUSAL TO START, not a flag that downgrades the
 * migration and lets startup continue. Running regtest consensus against a
 * mainnet datadir corrupts it with or without this module.
 *
 * @param non_mainnet   true for --testnet / --regtest.
 * @param network_label "--regtest" / "--testnet", for the message.
 * @param datadir       the datadir actually resolved, from any source.
 * @param mainnet_dirs  every mainnet default this host knows: at minimum
 *                      GetDataDir() (DIL) and GetDataDir(Dilithion::DILV).
 */
inline NetworkDatadirGuard CheckNonMainnetDatadir(bool non_mainnet,
                                                  const std::string& network_label,
                                                  const std::string& datadir,
                                                  const std::vector<std::string>& mainnet_dirs)
{
    NetworkDatadirGuard g;
    if (!non_mainnet || datadir.empty()) return g;

    for (const std::string& m : mainnet_dirs) {
        if (m.empty()) continue;
        if (!PathsNameSameDir(datadir, m)) continue;
        g.refuse = true;
        g.collided_with = m;
        g.message =
            "\n==========================================================\n"
            "REFUSING TO START: " + network_label + " against a MAINNET data directory\n"
            "==========================================================\n"
            "  Requested data directory : " + datadir + "\n"
            "  Resolves to MAINNET dir  : " + m + "\n"
            "\n"
            "  Running a non-mainnet network here would write non-mainnet consensus\n"
            "  state into a mainnet chain. Chain migration would not delete that chain\n"
            "  without --allow-chain-migration, but the mixed consensus state alone is\n"
            "  reason enough to refuse.\n"
            "\n"
            "NOTHING HAS BEEN DELETED. Pass an explicit --datadir=<path> for "
            + network_label + ".\n"
            "==========================================================\n";
        return g;
    }
    return g;
}

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

struct MigrationOptions {
    /**
     * Escape hatch: `--no-chain-migration`. When set, a detected mismatch is
     * reported in full and the node REFUSES to start, touching nothing. For
     * operators who want to inspect or archive the old chain first.
     */
    bool refuse = false;

    /**
     * `--backup-chain-on-migration`. Instead of letting the chain directories
     * be deleted, RENAME them into <datadir>/old-chain-<epoch>/ first.
     * A rename costs no additional disk space and is instantly reversible.
     * Opt-in -- see the rationale on kBackupDirs below.
     */
    bool backup = false;

    /**
     * Rename <datadir>/banlist.dat aside on a migration. Default ON.
     *
     * Every ban in that file was earned against the OLD chain, and during a
     * relaunch the dominant entry becomes `invalid_genesis` bans against peers
     * that simply had not updated yet. Those peers update -- and we stay unable
     * to talk to them. Clearing bans on a relaunch removes that trap; genuinely
     * abusive peers re-earn their ban in minutes. It is a RENAME, never a
     * delete, so a manually-curated ban list is recoverable.
     */
    bool quarantine_banlist = true;

    /**
     * `--skip-chain-migration-check`. NOTE the name overpromises and this
     * sentence used to as well ("Skip detection entirely: do not scan, do not
     * judge, do not delete"). It does none of those things. Scope is exactly one
     * outcome: Indeterminate stops being a refusal and becomes a warning. It is
     * NOT a no-delete switch -- omitting --allow-chain-migration is. Historic
     * wording, kept only so the retraction is legible: skip detection, do
     * not judge, do not delete, do not refuse. The release valve for an
     * operator whose datadir the scan cannot certify but who knows it is fine
     * -- without it, an Indeterminate verdict is an unbootable node.
     *
     * Scope, precisely (both were previously mis-documented):
     *  * It does NOT switch detection off. The scan still runs, and a PROVEN
     *    mismatch is still migrated (given --allow-chain-migration) -- deleting
     *    chain state -- because skipping
     *    that would drop startup into writing a new genesis over a live old
     *    UTXO set, which is the corruption this module exists to prevent.
     *  * It does NOT skip an interrupted reset -- but nor does it authorise
     *    finishing one. Since deletion became opt-in, a datadir carrying the
     *    in-progress marker has its reset completed ONLY with
     *    consent_to_delete; without it the node reports the marker and exits,
     *    deleting nothing. (This bullet claimed the reset was completed
     *    regardless, which stopped being true when the consent gate was
     *    extended to the resume path.)
     */
    bool skip_scan = false;

    /**
     * `--allow-chain-migration`. CONSENT to unattended deletion on a PROVEN
     * mismatch. Default false, which means a proven mismatch is announced in
     * full and the node REFUSES to start, deleting nothing.
     *
     * Why deletion is opt-in rather than opt-out. This binary ships no new
     * genesis -- neither DIL's nor DilV's genesis changes in this release --
     * so there is no legitimate chain relaunch for it to migrate ACROSS. Every
     * proven mismatch a node running this build can encounter is therefore an
     * operator mistake (the wrong --datadir) or a defect in this scan. Neither
     * is well answered by deleting tens of thousands of blocks with nobody
     * watching. The relaunch build turns this on deliberately, at a cutover
     * whose tip is known and against which the behaviour can be tested.
     *
     * This does NOT weaken the corruption defence: refusing to start is
     * strictly safer than migrating, and startup never proceeds onto a datadir
     * whose chain was not certified.
     */
    bool consent_to_delete = false;
};

enum class MigrationAction {
    None,             // nothing detected, startup continues unchanged
    Migrated,         // chain state reset, DB reopened, startup should continue
    RefusedByOperator,// mismatch found but --no-chain-migration set: caller must exit
    Failed,           // something went wrong; caller MUST exit non-zero
};

struct MigrationOutcome {
    MigrationAction action = MigrationAction::None;
    GenesisScanReport scan;
    ChainResetReport reset;
    std::string backup_dir;                  // populated when backup ran
    std::vector<std::string> backed_up;      // paths renamed into backup_dir
    std::string banlist_quarantined_to;      // populated when banlist.dat was renamed
    std::string error;                       // populated when action == Failed
    bool resumed_interrupted_reset = false;  // the in-progress marker forced this
    std::vector<std::string> key_material_found;  // F8 refusal detail
};

/**
 * Chain-derived directories the opt-in backup RENAMES aside rather than
 * deletes. Deliberately a subset of util/chain_reset.cpp's kRemoveDirs: this
 * list can only ever go stale in the safe direction, because ResetChainState()
 * still runs afterwards and sweeps anything not listed here. When it does so,
 * MaybeMigrateForChainRelaunch reports those paths as "removed, not backed up"
 * so the drift is visible rather than silent.
 *
 * ORDER MATTERS: derived state moves aside BEFORE blocks/, mirroring the
 * deletion order in util/chain_reset.cpp, so an interrupted backup leaves the
 * genesis evidence behind rather than the state that depends on it.
 */
inline const char* const kBackupDirs[] = {
    "chainstate", "headers", "dna_registry", "dfmp_identity", "dna_trust", "wal", "blocks",
};

/** Chain-derived FILES the opt-in backup renames aside. Same contract as
 *  kBackupDirs: a subset of util/chain_reset.cpp's kRemoveFiles, with any
 *  drift surfaced as a "removed, NOT backed up" warning rather than hidden. */
inline const char* const kBackupFiles[] = {
    "mempool.dat", "auto_rebuild", "auto_rebuild.tmp",
    "fee_estimates.dat", "dfmp_heat.dat", "dfmp_payout_heat.dat",
};

namespace detail {

/** Shared destructive core: pre-flight guards, marker, optional backup, wipe,
 *  banlist quarantine, DB reopen, marker removal. Used by both the normal
 *  mismatch path and the forced-completion path. */
inline bool RunChainStateReset(CBlockchainDB& db,
                               const std::string& datadir,
                               const std::string& blocks_path,
                               const MigrationOptions& opts,
                               const std::string& marker_content,
                               MigrationOutcome& o,
                               std::ostream& out,
                               std::ostream& err)
{
    // ---- Guards that must hold before ANY deletion -------------------------
    // ResetChainState(datadir) builds paths as `datadir / "blocks"` etc. An
    // empty datadir would make those RELATIVE paths and delete whatever
    // happens to sit in the process's working directory.
    if (datadir.empty()) {
        err << "[CHAIN MIGRATION] refusing to reset: data directory is empty\n";
        o.action = MigrationAction::Failed;
        o.error = "empty datadir";
        return false;
    }
    {
        std::error_code ec;
        if (!std::filesystem::is_directory(std::filesystem::path(datadir), ec) || ec) {
            err << "[CHAIN MIGRATION] refusing to reset: '" << datadir
                << "' is not a directory\n";
            o.action = MigrationAction::Failed;
            o.error = "datadir is not a directory";
            return false;
        }
    }

    // ---- F8: nothing that looks like key material may be inside a removal
    // root. The allow-list removes whole DIRECTORIES; a wallet dropped or
    // symlinked into one would go with it, and key loss is unrecoverable
    // where chain loss is a resync.
    const KeyMaterialScanReport km = ScanRemovalRootsForKeyMaterial(datadir);
    if (!KeyMaterialScanPermitsReset(km.safe_to_delete, !km.findings.empty(),
                                     !km.scan_error.empty())) {
        err << "\n==========================================================\n"
            << "CHAIN MIGRATION REFUSED: key material inside chain state\n"
            << "==========================================================\n"
            << "  Data directory : " << datadir << "\n";
        if (!km.scan_error.empty()) {
            err << "  Problem : " << km.scan_error << "\n";
        }
        for (const std::string& f : km.findings) {
            err << "  FOUND : " << f << "\n";
        }
        err << "\n"
            << "The chain reset removes those directories WHOLE. Anything above would\n"
            << "be destroyed with them, and key material cannot be resynced.\n"
            << "\n"
            << "NOTHING HAS BEEN DELETED BY THIS RUN. Move the file(s) out of the chain directories\n"
            << "(<datadir> itself is never touched by the reset) and restart.\n"
            << "==========================================================\n";
        o.action = MigrationAction::Failed;
        o.error = km.scan_error.empty()
                      ? ("key material found inside chain state ("
                         + std::to_string(km.findings.size()) + " path(s))")
                      : ("key-material pre-scan failed: " + km.scan_error);
        o.key_material_found = km.findings;
        return false;
    }

    // ---- Enough free space to REOPEN the database after the wipe -----------
    // CBlockchainDB::Open() hard-fails below a 5 GB free-space floor. Checking
    // that only after the wipe means a low-disk host loses its chain AND is
    // left unbootable: every restart resumes, wipes nothing, fails the same
    // check and exits. Check before the marker, before anything is deleted.
    {
        std::error_code sec;
        const auto space = std::filesystem::space(std::filesystem::path(datadir), sec);

        // ONE decision, taken by the predicate; the branch below only chooses
        // which diagnostic to print. Splitting the decision across two
        // conditions is how the earlier arrangement let an ERRORING space()
        // through: the low-space test was guarded by `!sec`, and the error case
        // was a separate afterthought.
        //
        // An erroring space() is fatal HERE, and the reasoning for waving it
        // through ("the post-wipe reopen still fails loudly") was wrong in the
        // one way that matters. CBlockchainDB::Open runs the same check and
        // treats the same error as fatal --
        //   blockchain_storage.cpp: if (ec || space.available < 5GB) return false
        // -- so on a volume where space() errors the reopen can NEVER succeed.
        // Proceeding does not "unblock a migration that would otherwise work":
        // it guarantees the chain is deleted and the node is then unbootable,
        // with the in-progress marker re-running the wipe on every restart.
        if (!FreeSpacePermitsReset(/*space_query_failed=*/static_cast<bool>(sec),
                                   space.available)) {
            if (sec) {
                err << "\n[CHAIN MIGRATION] refusing to reset: free space on the volume holding "
                    << datadir << " could not be determined (" << sec.message() << ").\n"
                    << "  The database reopen after a reset performs this same check and fails\n"
                    << "  on the same error, so resetting now would destroy the chain AND leave\n"
                    << "  this node unable to start.\n"
                    << "NOTHING HAS BEEN DELETED BY THIS RUN. Resolve the filesystem error and "
                       "restart.\n";
                o.error = "could not determine free space before a reset: " + sec.message();
            } else {
                err << "\n[CHAIN MIGRATION] refusing to reset: only "
                    << (space.available / (1024 * 1024)) << " MB free on the volume holding "
                    << datadir << ".\n"
                    << "  The blocks database cannot be reopened below "
                    << (kReopenFloorBytes / (1024ULL * 1024 * 1024))
                    << " GB free, so resetting\n"
                    << "  now would destroy the chain AND leave this node unable to start.\n"
                    << "NOTHING HAS BEEN DELETED BY THIS RUN. Free some space and restart.\n";
                o.error = "insufficient free space to reopen the database after a reset";
            }
            o.action = MigrationAction::Failed;
            return false;
        }
    }

    // ---- F1: durable in-progress marker BEFORE anything destructive --------
    // If this cannot be made durable we must not start deleting: without the
    // marker a crash mid-wipe is exactly the silent-corruption case.
    {
        std::string marker_err;
        if (!WriteMigrationMarker(datadir, marker_content, marker_err)) {
            err << "[CHAIN MIGRATION] refusing to reset: could not write a durable "
                << "in-progress marker at " << MigrationMarkerPath(datadir).string()
                << " (" << marker_err << ").\n"
                << "NOTHING HAS BEEN DELETED BY THIS RUN. Without that marker a crash mid-reset "
                << "could leave this data directory silently mixing two chains.\n";
            o.action = MigrationAction::Failed;
            o.error = "could not write in-progress marker: " + marker_err;
            return false;
        }
    }

    // ---- Release the LevelDB handle so the directory can be removed --------
    db.Close();

    // ---- Optional backup: RENAME aside, do not copy -------------------------
    if (opts.backup) {
        const auto stamp = std::to_string(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        const std::filesystem::path backup =
            std::filesystem::path(datadir) / ("old-chain-" + stamp);
        std::error_code ec;
        std::filesystem::create_directories(backup, ec);
        if (ec) {
            err << "[CHAIN MIGRATION] refusing to continue: could not create backup "
                << "directory " << backup.string() << " (" << ec.message() << ")\n"
                << "NOTHING HAS BEEN DELETED BY THIS RUN.\n";
            o.action = MigrationAction::Failed;
            o.error = "backup directory creation failed: " + ec.message();
            return false;
        }
        o.backup_dir = backup.string();
        bool backup_ok = true;
        auto move_aside = [&](const char* name) -> bool {
            const std::filesystem::path src = std::filesystem::path(datadir) / name;
            std::error_code x;
            const bool present = std::filesystem::exists(src, x);
            // An exists() ERROR is not "nothing to move". This returned true --
            // "handled, continue" -- on a stat failure, and ResetChainState then
            // DELETED the very path the operator asked to RENAME. The
            // rename-failure arm immediately below already refuses for exactly
            // that reason ("would silently void the backup the operator asked
            // for"); the inspection-failure arm sailed straight past it. Same
            // fail-open beside a fail-closed sibling, in the one option whose
            // entire purpose is not deleting anything.
            if (x) {
                err << "[CHAIN MIGRATION] refusing to continue: could not determine "
                    << "whether " << src.string() << " exists (" << x.message() << ").\n"
                    << "--backup-chain-on-migration was requested, and continuing would "
                    << "risk DELETING a path that should have been renamed.\n"
                    << "NOTHING HAS BEEN DELETED BY THIS RUN.\n";
                // SET THE OUTCOME, not just the local flag. `backup_ok` aborts
                // the loop, but MigrationOutcome::action defaults to None and
                // both callers return with `// action/error already set` -- true
                // for every other refusal in this function and false here until
                // this line existed. A None reaching the binaries is read as
                // "datadir agrees, continue" (dilithion-node.cpp, dilv-node.cpp),
                // so startup carried on with the in-progress marker written, the
                // blocks DB closed, and part of kBackupDirs already renamed
                // aside. Nothing was deleted, but the node only stopped further
                // downstream, by accident, printing a second and wrong banner --
                // and a restart re-ran the backup under a fresh stamp, silently
                // splitting the operator's backup across two directories.
                //
                // This arm was added one commit ago to CLOSE a fail-open of
                // exactly this class, and reproduced it by copying the
                // neighbouring refusal's shape without its outcome contract.
                o.action = MigrationAction::Failed;
                o.error = "backup existence check failed for " + src.string()
                          + ": " + x.message();
                backup_ok = false;
                return false;
            }
            if (!present) return true;
            std::error_code rc;
            std::filesystem::rename(src, backup / name, rc);
            if (rc) {
                // A rename that fails leaves the source in place; ResetChainState
                // would then DELETE it, silently voiding the backup the operator
                // asked for. Stop instead.
                err << "[CHAIN MIGRATION] refusing to continue: could not move "
                    << src.string() << " into the backup (" << rc.message() << ")\n"
                    << "Free the file (is another node running?) and restart; the "
                    << "in-progress marker will resume this migration.\n";
                o.action = MigrationAction::Failed;
                o.error = "backup rename failed for " + src.string() + ": " + rc.message();
                return false;
            }
            o.backed_up.push_back(src.string());
            out << "  [OK] Backed up: " << src.string() << " -> "
                << (backup / name).string() << "\n";
            return true;
        };
        for (const char* name : kBackupDirs)  { if (!move_aside(name)) { backup_ok = false; break; } }
        if (backup_ok) {
            for (const char* name : kBackupFiles) { if (!move_aside(name)) { backup_ok = false; break; } }
        }
        if (!backup_ok) return false;
    }

    // ---- The wipe. Shared with --reset-chain; wallet-safe by construction. --
    o.reset = Dilithion::ResetChainState(datadir);
    for (const auto& p : o.reset.removed) {
        if (opts.backup) {
            out << "  [WARN] Removed (NOT backed up -- not in the backup list): " << p << "\n";
        } else {
            out << "  [OK] Removed: " << p << "\n";
        }
    }
    for (const auto& p : o.reset.preserved) {
        out << "  [OK] Preserved: " << p << "\n";
    }
    if (!o.reset.errors.empty()) {
        // A partial wipe is the worst possible outcome: new genesis on top of
        // surviving old-chain state. Never continue from here. The marker stays
        // on disk so the next start resumes instead of writing a genesis.
        err << "\n[CHAIN MIGRATION] FAILED -- chain state is only PARTIALLY removed:\n";
        for (const auto& e : o.reset.errors) err << "    " << e << "\n";
        err << "  Wallet files were not touched.\n"
            << "  The in-progress marker at " << MigrationMarkerPath(datadir).string()
            << " has been LEFT IN PLACE so the next start finishes this reset\n"
            << "  instead of starting a new chain on top of the leftovers.\n"
            << "  Stop any other node using this data directory, then restart.\n";
        o.action = MigrationAction::Failed;
        o.error = "ResetChainState reported " + std::to_string(o.reset.errors.size())
                  + " failure(s)";
        return false;
    }

    // ---- Quarantine the old chain's ban list (rename, never delete) --------
    if (opts.quarantine_banlist) {
        const std::filesystem::path ban = std::filesystem::path(datadir) / "banlist.dat";
        std::error_code ec;
        if (std::filesystem::exists(ban, ec) && !ec) {
            const auto stamp = std::to_string(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
            const std::filesystem::path aside =
                std::filesystem::path(datadir) / ("banlist.dat.pre-migration-" + stamp);
            std::error_code rc;
            std::filesystem::rename(ban, aside, rc);
            if (rc) {
                // Non-fatal: a stale ban list costs connectivity, not integrity.
                err << "  [WARN] Could not set aside banlist.dat (" << rc.message()
                    << "); old-chain bans remain in force.\n";
            } else {
                o.banlist_quarantined_to = aside.string();
                out << "  [OK] Old-chain ban list set aside: " << ban.string()
                    << " -> " << aside.string() << "\n"
                    << "       (bans earned against the old chain would otherwise keep this\n"
                    << "        node from reconnecting to peers as they migrate)\n";
            }
        }
    }

    // ---- Reopen the blocks DB so startup can continue ----------------------
    if (!db.Open(blocks_path)) {
        err << "[CHAIN MIGRATION] chain state was reset but the blocks database at "
            << blocks_path << " could not be reopened. Restart the node.\n"
            << "  The in-progress marker has been LEFT IN PLACE; the next start will "
            << "finish this migration.\n";
        o.action = MigrationAction::Failed;
        o.error = "reopen of blocks database failed";
        return false;
    }

    // ---- Only now is the datadir coherent again: drop the marker -----------
    {
        std::string rm_err;
        if (!RemoveMigrationMarker(datadir, rm_err)) {
            // The reset itself succeeded, so the datadir is coherent -- but a
            // marker we cannot remove would force a (harmless, idempotent)
            // repeat wipe on every start. Say so loudly rather than hide it.
            err << "[CHAIN MIGRATION] chain state was reset successfully but the "
                << "in-progress marker at " << MigrationMarkerPath(datadir).string()
                << " could not be removed (" << rm_err << "). Delete it by hand, or "
                << "every restart will repeat the (now empty) reset.\n";
            o.action = MigrationAction::Failed;
            o.error = "could not remove in-progress marker: " + rm_err;
            return false;
        }
    }

    return true;
}

} // namespace detail

/**
 * Detect a chain-relaunch genesis mismatch and, if found, migrate.
 *
 * @param db               OPEN blocks LevelDB. Closed and reopened internally
 *                         when a migration runs.
 * @param datadir          Node data directory. Must be a non-empty, existing
 *                         directory -- enforced before anything is deleted.
 * @param blocks_path      Path `db` was opened at (reopened after the wipe).
 * @param expected_genesis This binary's compiled genesis hash.
 * @param opts             Escape hatch / backup / banlist policy.
 * @param out, err         Log sinks (std::cout / std::cerr in production).
 */
/**
 * Normalise a FAILED RunChainStateReset return into a refusal the callers cannot
 * misread.
 *
 * Every refusal arm inside RunChainStateReset is supposed to set
 * `o.action = Failed` and `o.error` before returning false, and both call sites
 * carry the comment "action/error already set". That was true of nine arms and
 * false of a tenth, which set only its local `backup_ok` flag -- and
 * MigrationOutcome::action defaults to None, which both node binaries read as
 * "datadir agrees, continue". A refusal therefore became a silent proceed, on a
 * datadir with the in-progress marker written and the blocks DB closed.
 *
 * Relying on ten arms to each remember is the arrangement that produced the bug.
 * This is the choke point instead: if the reset said it failed, the outcome IS a
 * failure, whichever arm returned and whatever it forgot. A future arm cannot
 * reintroduce the class.
 */
namespace detail {

inline void NormaliseFailedReset(MigrationOutcome& o, std::ostream& err)
{
    if (o.action == MigrationAction::Failed
        || o.action == MigrationAction::RefusedByOperator) {
        return;   // the arm set its own, more specific, outcome
    }
    err << "[CHAIN MIGRATION] internal: the chain-state reset refused without "
           "recording an outcome. Treating it as a failure and stopping. This is "
           "a bug in the refusal path -- please report it with the lines above.\n";
    o.action = MigrationAction::Failed;
    if (o.error.empty()) {
        o.error = "chain-state reset refused without setting an outcome";
    }
}

}  // namespace detail

inline MigrationOutcome MaybeMigrateForChainRelaunch(CBlockchainDB& db,
                                                     const std::string& datadir,
                                                     const std::string& blocks_path,
                                                     const uint256& expected_genesis,
                                                     const MigrationOptions& opts,
                                                     std::ostream& out,
                                                     std::ostream& err)
{
    MigrationOutcome o;

    // ---- F1 step (c): an interrupted reset outranks everything -------------
    // The marker means a previous run was PART-WAY through deleting chain
    // state. Whatever the scan would say about the leftovers is meaningless:
    // blocks/ may already be gone while chainstate/ survives, in which case
    // the scan sees "fresh datadir" and startup would write a new genesis over
    // a live old UTXO set. Finish the job instead.
    if (MigrationMarkerPresent(datadir)) {
        const std::string marker = SanitizeMarkerForDisplay(ReadMigrationMarker(datadir));
        out << "\n==========================================================\n"
            << "CHAIN RELAUNCH MIGRATION -- INTERRUPTED RESET DETECTED\n"
            << "==========================================================\n"
            << "  Data directory : " << datadir << "\n"
            << "  An in-progress marker is present at "
            << MigrationMarkerPath(datadir).string() << ":\n"
            << "    " << marker << "\n"
            << "  A previous run reached the point of deleting chain state. This data\n"
            << "  directory may hold a MIXTURE of two chains.\n"
            << "==========================================================\n";

        // A marker is not by itself proof that anything was deleted. It is
        // written just BEFORE the first destructive step, so a run that died
        // between the marker and the first delete -- or an operator who
        // restored a good data directory underneath a stale marker -- leaves a
        // perfectly coherent datadir wearing an alarming flag.
        //
        // So: give the scan one chance to EXONERATE the datadir, and accept
        // only the strongest verdict. A proven Match means our genesis is
        // present AND the stored tip walks all the way back to it -- a state a
        // half-wiped datadir cannot reach, because the wipe removes derived
        // state first and blocks/ last (so a partial wipe leaves the OLD chain
        // in blocks/, which scans as Mismatch, not Match). Anything other than
        // Match -- Mismatch, Indeterminate, NoStoredChain -- still forces
        // completion, because in none of those cases can we rule out
        // leftovers, and starting on leftovers is the corruption case.
        o.scan = ScanDatadirGenesis(db, expected_genesis, datadir);
        if (o.scan.result == GenesisScanResult::Match) {
            // F-3: this used to claim "nothing was deleted by the interrupted
            // run", which the marker cannot establish. A marker means a wipe
            // REACHED its first destructive step; it records nothing about how
            // far that wipe got, and a stale marker left by an earlier
            // COMPLETED migration sits over a datadir whose old chain really was
            // destroyed. Say only what is actually known: the chain present NOW
            // is intact and ours, and THIS run has deleted nothing.
            out << "  [OK] The chain in this data directory is intact and rooted at THIS\n"
                << "       binary's genesis (" << o.scan.detail << ").\n"
                << "       Clearing the stale marker and starting normally.\n"
                << "       THIS run has deleted nothing. (The marker records only that a\n"
                << "        previous run began a reset, not how much of one it finished --\n"
                << "        chain-derived files it had already removed will simply be\n"
                << "        rebuilt.)\n"
                << "==========================================================\n";
            std::string rm_err;
            if (!RemoveMigrationMarker(datadir, rm_err)) {
                err << "[CHAIN MIGRATION] the data directory is intact but the stale marker at "
                    << MigrationMarkerPath(datadir).string()
                    << " could not be removed (" << rm_err << "). Delete it by hand.\n";
                o.action = MigrationAction::Failed;
                o.error = "could not remove stale in-progress marker: " + rm_err;
                return o;
            }
            o.action = MigrationAction::None;
            return o;
        }

        o.resumed_interrupted_reset = true;
        // STATE THE FINDING, NOT THE OUTCOME. This banner used to announce
        // "Finishing the reset before anything else happens" -- BEFORE the
        // consent check below, which then refuses and prints that nothing was
        // deleted. Two contradictory banners in one run: a log scraper records
        // the wipe, and an operator reading in a hurry believes it happened.
        // Nothing may be claimed here that the code has not yet decided.
        out << "  The chain here could NOT be certified as intact (" << o.scan.detail << ").\n"
            << "  A reset was started here previously and did not finish.\n"
            << "\n"
            << "  IF it is completed, WILL BE PRESERVED: wallet.dat and every wallet\n"
            << "  file, mik_registration.dat, peers.dat, your config, your logs.\n"
            << "==========================================================\n";

        // CONSENT APPLIES HERE TOO. Finishing an interrupted reset is still
        // deletion, and the marker cannot establish that anyone consented to
        // the run that wrote it -- MigrationMarkerPresent deliberately FAILS
        // CLOSED, returning "present" on a stat error, so a permissions or I/O
        // blip on the marker path plus a chain the scan cannot certify is
        // enough to reach this branch on a datadir nobody ever reset.
        //
        // That fail-closed choice was right when deletion was the default: its
        // own comment reasons that treating an unreadable marker as present
        // "costs at worst a repeated, idempotent reset". Under opt-in it costs
        // a chain instead, so the two must be read together.
        //
        // Refusing here is safe in the failing direction: a genuinely
        // half-reset datadir stays exactly as it is, and the operator is told
        // the one flag that finishes it.
        if (!opts.consent_to_delete) {
            err << "\nThis data directory carries an INTERRUPTED-RESET marker, but no\n"
                << "consent to delete chain state was given.\n"
                << "NOTHING HAS BEEN DELETED BY THIS RUN. The node will now exit.\n"
                << "\n"
                << "  * If a reset really was interrupted here, finish it with\n"
                << "    --allow-chain-migration. Wallet files and mik_registration.dat\n"
                << "    are preserved either way.\n"
                << "  * If you did NOT start a reset, do not pass that flag. The marker\n"
                << "    may be unreadable rather than present (this check deliberately\n"
                << "    treats an unreadable marker as present), in which case the chain\n"
                << "    here is intact and the problem is the filesystem. Check the disk\n"
                << "    and the permissions on the data directory first.\n"
                << "==========================================================\n";
            o.action = MigrationAction::RefusedByOperator;
            return o;
        }

        if (opts.refuse) {
            err << "\n--no-chain-migration is set, but this data directory is HALF-RESET.\n"
                << "Starting on it would build a new chain on top of old-chain leftovers.\n"
                << "NOTHING HAS BEEN DELETED BY THIS RUN. The node will now exit.\n"
                << "\n"
                << "Restart WITHOUT --no-chain-migration to finish the reset, or restore\n"
                << "the data directory from a backup.\n"
                << "==========================================================\n";
            o.action = MigrationAction::RefusedByOperator;
            return o;
        }

        if (!detail::RunChainStateReset(db, datadir, blocks_path, opts,
                                        "resumed: " + marker, o, out, err)) {
            detail::NormaliseFailedReset(o, err);
            return o;
        }
        out << "  [OK] Interrupted reset completed. Syncing the new chain from genesis.\n"
            << "==========================================================\n";
        o.action = MigrationAction::Migrated;
        return o;
    }

    DbChainEvidence ev(db);
    o.scan = ScanChainEvidence(ev, expected_genesis, DatadirChainResidue(datadir),
                               CheckpointsFromChainParams());

    // ---- Operator override, applied to the VERDICT and not to the scan -----
    // --skip-chain-migration-check exists to un-brick a node whose datadir the
    // scan cannot certify. It must NOT also switch off detection: skipping the
    // scan entirely on a PROVEN mismatch drops startup straight into
    // "genesis absent -> write genesis" over a live old UTXO set, which is the
    // corruption this module exists to prevent -- and the flag would sit in a
    // systemd unit forever, disabling the protection permanently.
    //
    // So the flag downgrades exactly one outcome: Indeterminate stops being a
    // refusal and becomes a loud warning. A proven Mismatch is still DETECTED,
    // and still migrates WHERE CONSENT WAS GIVEN -- without
    // --allow-chain-migration the consent gate below refuses it like any other
    // deletion. This sentence used to stop at "still migrates", which reads as
    // an unconditional wipe and is the pre-opt-in contract.
    if (opts.skip_scan && o.scan.result == GenesisScanResult::Indeterminate) {
        err << "\n[CHAIN MIGRATION] --skip-chain-migration-check is set.\n"
            << "  This data directory could NOT be verified: " << o.scan.detail << "\n"
            << "  Starting anyway, AT YOUR RISK, because you asked. Nothing has been\n"
            << "  deleted -- but if this directory does hold another chain's state, the\n"
            << "  node is about to build on top of it. Check `getblockchaininfo` height\n"
            << "  and hash against a known-good peer immediately after startup.\n";
        o.action = MigrationAction::None;
        return o;
    }

    switch (o.scan.result) {
        case GenesisScanResult::NoStoredChain:
        case GenesisScanResult::Match:
            // Overwhelmingly the common path. Say nothing, do nothing -- with
            // two exceptions, both of which the operator is the only one who
            // can act on, and both of which were previously computed and then
            // discarded without ever reaching them.
            if (o.scan.has_fork_diagnostic()) {
                out << "\n[CHAIN] This node is on a FORK below one of this binary's\n"
                    << "        checkpoints. Its chain is still ours and nothing has been\n"
                    << "        or will be deleted -- a checkpoint disagreement is not\n"
                    << "        evidence of a foreign chain -- but this node is not on the\n"
                    << "        chain this binary prefers and will not follow it until it\n"
                    << "        reorgs across the pin.\n"
                    << "          Height           : " << o.scan.fork_below_checkpoint_height
                    << "\n"
                    << "          This binary pins : "
                    << o.scan.fork_checkpoint_expected.GetHex() << "\n"
                    << "          This node stores : "
                    << o.scan.fork_checkpoint_observed.GetHex() << "\n"
                    << "        Compare `getblockchaininfo` against a known-good peer.\n";
            }
            if (o.scan.genesis_record_unverified) {
                out << "\n[CHAIN] This chain was proven to be ours WITHOUT reading the\n"
                    << "        genesis block record, which is missing or unreadable.\n"
                    << "        The chain itself is intact and is NOT being reset.\n";
            }
            o.action = MigrationAction::None;
            return o;

        case GenesisScanResult::Indeterminate:
            // WE DO NOT DELETE WHAT WE CANNOT EXPLAIN.
            err << "\n==========================================================\n"
                << "CHAIN STATE: cannot verify which chain this data directory holds\n"
                << "==========================================================\n"
                << "  Data directory : " << datadir << "\n"
                << "  This binary's genesis : " << expected_genesis.GetHex() << "\n"
                << "  Problem : " << o.scan.detail << "\n"
                << "\n"
                << "NOTHING HAS BEEN DELETED. Refusing to start rather than guess.\n"
                << "\n"
                << "If this node is meant to follow the current chain, wipe chain\n"
                << "state manually (wallet.dat and mik_registration.dat are kept):\n"
                << "    <node> --reset-chain\n"
                << "As a LAST RESORT, --skip-chain-migration-check downgrades this\n"
                << "refusal to a warning and starts anyway. That does NOT make the\n"
                << "directory safe: if it does hold another chain's state, the node will\n"
                << "build on top of it. A proven mismatch is still migrated even with\n"
                << "that flag set -- but only if --allow-chain-migration is ALSO given;\n"
                << "without it nothing is deleted at all.\n"
                << "Prefer --reset-chain or a restore from backup.\n"
                << "==========================================================\n";
            o.action = MigrationAction::Failed;
            o.error = "indeterminate chain state: " + o.scan.detail;
            return o;

        case GenesisScanResult::Mismatch:
            break;  // fall through to the migration below
    }

    // ---- Proven mismatch. Announce it in full BEFORE touching anything. ----
    out << "\n==========================================================\n"
        << "CHAIN RELAUNCH MIGRATION\n"
        << "==========================================================\n"
        << "  This data directory holds a DIFFERENT chain than this binary.\n"
        << "    Data directory        : " << datadir << "\n"
        << "    Stored chain genesis  : " << o.scan.stored_genesis.GetHex() << "\n"
        << "    This binary's genesis : " << o.scan.expected_genesis.GetHex() << "\n";
    if (o.scan.stored_tip_height >= 0) {
        out << "    Stored chain tip      : " << o.scan.stored_tip.GetHex()
            << " (height " << o.scan.stored_tip_height << ")\n";
    }
    out << "    Evidence              : " << o.scan.detail << "\n"
        << "\n"
        << "  WILL BE REMOVED (chain-derived state only, all of it re-syncable):\n"
        << "    chainstate/ headers/ dna_registry/ dfmp_identity/ dna_trust/\n"
        << "    wal/ blocks/ mempool.dat fee_estimates.dat dfmp_heat.dat\n"
        << "    dfmp_payout_heat.dat auto_rebuild\n"
        << "\n"
        << "  WILL BE PRESERVED:\n"
        << "    wallet.dat and every wallet file -- your keys and coins are NOT touched\n"
        << "    mik_registration.dat -- you will NOT re-solve the registration PoW\n"
        << "    peers.dat, your config, your logs, and anything else you put here\n"
        << "==========================================================\n";

    // ---- Consent gate: unattended deletion is OPT-IN -----------------------
    // Default is to refuse. See MigrationOptions::consent_to_delete: this
    // binary ships no new genesis, so it has no relaunch to migrate across,
    // and every proven mismatch it can meet is a wrong --datadir or a defect
    // in this scan. Neither is well answered by deleting a synced chain with
    // nobody watching.
    if (!opts.consent_to_delete) {
        err << "\nREFUSING TO DELETE CHAIN STATE WITHOUT CONSENT.\n"
            << "NOTHING HAS BEEN DELETED. The node will now exit.\n"
            << "\n"
            << "This binary ships no new genesis, so it has no chain relaunch to\n"
            << "migrate across. A proven mismatch here is far more likely to be the\n"
            << "wrong --datadir than a relaunch, and the wrong --datadir must never\n"
            << "cost you a synced chain.\n"
            << "\n"
            << "  * If this is the WRONG data directory (most likely), pass the right\n"
            << "    one with --datadir=<path>. Nothing here has been touched.\n"
            << "  * If you really do want the chain in this directory deleted and\n"
            << "    resynced, re-run with --allow-chain-migration (or --reset-chain,\n"
            << "    which does the same thing explicitly).\n"
            << "==========================================================\n";
        o.action = MigrationAction::RefusedByOperator;
        return o;
    }

    // ---- Escape hatch ------------------------------------------------------
    if (opts.refuse) {
        err << "\n--no-chain-migration is set: refusing to reset chain state.\n"
            << "NOTHING HAS BEEN DELETED. The node will now exit.\n"
            << "\n"
            << "To keep the old chain, copy the data directory somewhere safe,\n"
            << "then restart WITHOUT --no-chain-migration to join the new chain.\n"
            << "==========================================================\n";
        o.action = MigrationAction::RefusedByOperator;
        return o;
    }

    const std::string marker_content =
        "stored_genesis=" + o.scan.stored_genesis.GetHex()
        + " binary_genesis=" + o.scan.expected_genesis.GetHex()
        + " datadir=" + datadir;

    if (!detail::RunChainStateReset(db, datadir, blocks_path, opts, marker_content,
                                    o, out, err)) {
        detail::NormaliseFailedReset(o, err);
        return o;
    }

    out << "  [OK] Chain state reset. Syncing the new chain from genesis.\n"
        << "==========================================================\n";
    o.action = MigrationAction::Migrated;
    return o;
}

} // namespace Dilithion

#endif // DILITHION_NODE_CHAIN_MIGRATION_H
