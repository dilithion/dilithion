// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <net/headers_manager.h>

#include <atomic>
#include <net/net.h>
#include <net/connman.h>
#include <net/protocol.h>
#include <net/peers.h>
#include <net/port/header_proof_checkers.h>  // Phase 3: VDF + RandomX impls
#include <consensus/chain_work.h>             // Phase 3 BLOCKER fix: shared chain-work helper
#include <consensus/params.h>
#include <consensus/pow.h>
#include <consensus/activation.h>  // v4.6.0 activation discipline: G9, the PoW-chain floor below
#include <consensus/chain.h>
#include <util/time.h>
#include <util/logging.h>  // For g_verbose flag
#include <util/live_thread_count.h>
#include <node/genesis.h>
#include <net/port/sync_coordinator.h>  // Phase 6 PR6.5a: IsSynced() via adapter
#include <consensus/ichain_selector.h>  // Phase 6 PR6.1: chain_selector wiring
#include <node/fork_manager.h>  // NETH-4 fold R5: SetHeaderForkPending only (leaf publish, no stage lock)
// PR5.5 (2026-04-26): node/fork_manager.h include retired from
// HeadersManager. ForkManager-driven fork-cancellation defensive cleanup
// during header invalidation has been removed in favor of relying on the
// block-validation layer for fork resolution. ForkManager file remains
// (Phase 7 deletes it) for ibd_coordinator + block_processing callers.
#include <core/node_context.h>
#include <core/chainparams.h>
#include <net/banman.h>   // v4.1: MisbehaviorType for header checkpoint enforcement
#include <net/peers.h>    // v4.1: CPeerManager::Misbehaving (already pulled by net/net.h but explicit for clarity)
#include <api/metrics.h>  // Fork detection metrics
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <future>
#include <iostream>
#include <string>

// Format a 32-bit value as lower-case hex into a LOCAL buffer. Streaming the
// hex / dec manipulators into the shared std::cerr changes the stream's global
// format state, which races with every other thread writing to it; these
// refusal lines are reachable from several threads at once. "%x" with no
// padding prints exactly what the manipulator printed, so the text is unchanged.
static std::string HexU32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%x", static_cast<unsigned int>(v));
    return buf;
}

// BUG #150 FIX: Access to validated chainstate for fork-safe locator building
extern CChainState g_chainstate;

// BUG #261 FIX: Fork detection only when synced
// Prevents false fork detection when peers send headers during initial startup.
// Uses IsSynced() instead of time-based grace period - won't miss genuine forks.

// =============================================================================
// v4.1 — Header-time checkpoint enforcement helper
// =============================================================================
//
// Direct hash compare against any embedded checkpoint at the EXACT batch
// height. NO GetAncestor walk in the headers code path (Layer-2 v0.2 HIGH-5
// fix: GetAncestor walks pskip pointers that are mutated outside cs_main,
// which is unsafe in headers context where only cs_headers is held).
//
// Returns true if the header is acceptable (no checkpoint at this height,
// or the checkpoint matches). Returns false if the header violates an
// embedded checkpoint.
//
// Called from FIVE ingress sites in this file before each
// `mapHeaders[...] = headerData` write:
//   1. ProcessHeaders FAST PATH 1 (below-checkpoint)
//   2. ProcessHeaders slow path (above-checkpoint, after ValidateHeader)
//   3. ProcessHeadersWithDoSProtection (DoS-protected redownload)
//   4. QueueHeadersForValidation STEP 2 (below-checkpoint)
//   5. QueueHeadersForValidation STEP 2 (above-checkpoint)
//
// On rejection, the caller should bump peer misbehavior via
// CPeerManager::Misbehaving(peer, 20, MisbehaviorType::INVALID_BLOCK_HEADER)
// and return false to abort the batch.
static bool CheckpointCheckHeader(int height, const uint256& headerHash) {
    if (!Dilithion::g_chainParams) return true;
    for (const auto& cp : Dilithion::g_chainParams->checkpoints) {
        if (cp.nHeight == height) {
            if (headerHash != cp.hashBlock) {
                LogPrintf(NET, WARN,
                    "[HeadersManager] v4.1 header-time check: checkpoint violation at height %d "
                    "(got %s, expected %s) -- rejecting batch\n",
                    height,
                    headerHash.GetHex().substr(0, 16).c_str(),
                    cp.hashBlock.GetHex().substr(0, 16).c_str());
                return false;
            }
            return true;
        }
    }
    return true;  // no checkpoint at this height
}

// =============================================================================
// v4.5.3 parity (DilV / regtest): the fixed-nBits header rule
// =============================================================================
//
// On a fixed-nBits chain (DilV, regtest) GetNextWorkRequired returns
// genesisNBits for every block (pow.cpp, `IsDilV() || IsRegtest()`), and the
// ConnectTip work gate refuses any other value. The work a header adds to the
// header chain is derived from its own nBits, so a header carrying any other
// value is refused at admission, whatever its version. The rule has no knob and
// no height term: it is parent-independent and safe at every height, below the
// highest checkpoint included, because every canonical DilV header at h >= 1
// carries genesisNBits whatever its version.
//
// ENFORCED at one point, CHeadersManager::AdmitHeader, which every insertion
// into the header store goes through. ValidateHeader and the ProcessHeaders
// unknown-parent branch also call it first, as early refusals; neither is
// relied on for the guarantee.
//
// NO PEER PENALTY on a refusal: every peer-facing caller aborts the batch and
// nothing else (OnBlockActivated and BulkLoadHeaders handle local data). A
// not-yet-upgraded honest node can store and relay such a header, so a penalty
// here could make upgraded nodes ban honest older peers. Refusing it stores
// nothing; a penalty would add nothing.
static bool FixedNBitsHeaderCheck(const CBlockHeader& header, const char* door) {
    // Fail closed: without chain parameters the rule cannot be evaluated, so
    // nothing is admitted.
    if (!Dilithion::g_chainParams) {
        std::cerr << "[HeadersManager] " << door << " FAILED: no chain parameters" << std::endl;
        return false;
    }
    const bool fixedNBitsChain =
        Dilithion::g_chainParams->IsDilV() || Dilithion::g_chainParams->IsRegtest();
    if (fixedNBitsChain && header.nBits != Dilithion::g_chainParams->genesisNBits) {
        std::cerr << "[HeadersManager] " << door << " FAILED: header nBits 0x"
                  << HexU32(header.nBits) << " != fixed genesisNBits 0x"
                  << HexU32(Dilithion::g_chainParams->genesisNBits)
                  << (header.IsVDFBlock() ? "" : " (non-VDF version)") << std::endl;
        return false;
    }
    return true;
}

// =============================================================================
// v4.5.3 parity: THE header-admission choke point
// =============================================================================
// EVERY insertion of a header into the header store (mapHeaders) goes through
// this one function, so the fixed-nBits rule holds for the store as a whole,
// not door by door. Do not write `mapHeaders[...] = ...` anywhere else.
// Callers (the eight doors):
//   ProcessHeaders FAST PATH 1 (below checkpoint)        - aborts the batch
//   ProcessHeaders slow path                             - aborts the batch
//   ProcessHeadersWithDoSProtection (redownload store)   - aborts the batch
//   OnBlockActivated (chain-tip callback)                - stores nothing
//   BackfillActivatedAncestors (tip callback, before it) - stops the back-fill
//   BulkLoadHeaders (startup replay of the active chain) - stops the replay
//   QueueHeadersForValidation STEP 2, below checkpoint   - aborts the batch
//   QueueHeadersForValidation STEP 2, above checkpoint   - aborts the batch
// The one exemption is the constructor's genesis seed: it stores exactly the
// chain's own genesis header, alone. Every honest header passes, so no honest
// path is refused. Each caller's later `mapHeaders[hash]` read follows an
// admitted store of that key under the same cs_headers scope, so it never
// default-inserts.
// PRECONDITION: the caller holds cs_headers (a std::lock_guard on it in an
// enclosing scope). All eight doors do. scripts/check_admitheader_lock.py
// verifies it for every call site and runs in `make tests-fast` /
// `make tests-full` (target check-admitheader-lock). There is deliberately no
// runtime assertion: the try_lock idiom is undefined behaviour on a
// std::mutex the calling thread owns.
// Returns false, storing nothing, if the header fails the rule.
bool CHeadersManager::AdmitHeader(const uint256& hash, const HeaderWithChainWork& headerData,
                                  const char* door)
{
    if (!FixedNBitsHeaderCheck(headerData.header, door)) {
        return false;
    }
    mapHeaders[hash] = headerData;
    return true;
}

// LP-10 deliverable 0b: explicit-threshold construction. Delegates to the
// production constructor so there is exactly ONE initialisation path (a second
// copy would drift, and the genesis/mapHeaders seeding below is load-bearing),
// then overrides the one value -- so on THIS path the member is written twice,
// not once ("write-once" was inaccurate for the delegating constructor).
// It is not written after construction
// and read-only afterwards, so no lock is involved here or in the accessor.
CHeadersManager::CHeadersManager(const uint256& minimum_chain_work)
    : CHeadersManager()
{
    nMinimumChainWork = minimum_chain_work;
}

uint256 CHeadersManager::GetMinimumChainWork() const
{
    // Deliberately NOT taking cs_headers: the field is written ONLY DURING
    // construction and is immutable afterwards (on the delegating path it is
    // written twice -- see the constructor above; "write-once" was wrong there
    // and was wrong here, eight lines apart, in the same edit), and a lock here would be a deadlock hazard for any caller
    // that already holds it (cs_headers is a non-recursive std::mutex).
    return nMinimumChainWork;
}

CHeadersManager::CHeadersManager()
    : nBestHeight(-1)
{
    hashBestHeader = uint256();

    // Phase 3: read minimum chain work from chainparams (was hardcoded 0).
    nMinimumChainWork = (Dilithion::g_chainParams != nullptr)
        ? Dilithion::g_chainParams->nMinimumChainWork
        : uint256();

    // Phase 3: pick the chain-agnostic proof checker. DilV (VDF-only chain)
    // ships VDFHeaderProofChecker; DIL ships RandomXHeaderProofChecker.
    // The HeadersSyncState instances we construct below get a non-owning
    // pointer to this; lifetime: owned by manager, outlives all states.
    // ⚠️ WHAT THIS SITE USED TO SELECT ON, AND WHY THAT IS NOT THE ANSWER.
    // It selected on IsDilV(). That was wrong: the comment fifteen lines below
    // already diagnosed the identical hazard for the genesis-hash key --
    // "Selecting on IsDilV() alone disagreed with it on TESTNET and REGTEST
    // (both VDF-from-genesis but network != DILV) ... Route through the shared
    // dispatcher" -- and that site was repaired while THIS one, two lines above
    // it, was not, with the explanation sitting between them.
    //
    // WHAT IT BROKE: regtest is a VDF chain whose network is not DILV, so it was
    // handed RandomXHeaderProofChecker, which calls
    // CheckProofOfWork(header.GetHash(), nBits) on a VDF header. A VDF header's
    // hash is not mined against a target, so honest regtest VDF headers failed
    // their proof check.
    //
    // ⛔ AND THE OBVIOUS REPAIR -- "route through IsVdfFromGenesis() like the
    // dispatcher below" -- IS ALSO WRONG. An earlier draft of this very commit
    // did exactly that. The paragraph that said so has been REMOVED rather than
    // left standing above its own correction: a superseded instruction carrying
    // the same ⛔ marker as the rule that replaced it is worse than no comment,
    // and leaving it here would have been this mission's own sibling defect in
    // its comment form. The reasoning is preserved below, where it is correct.

    // ⛔ MIRROR THE PRODUCER'S PREDICATE EXACTLY. NOT IsVdfFromGenesis().
    //
    // The VDF checker enforces nBits == genesisNBits, and that rule is only
    // sound where the PRODUCER emits a constant. GetNextWorkRequired's constant
    // branch is `IsDilV() || IsRegtest()` (pow.cpp:1142-1146) -- TESTNET IS NOT
    // IN IT. Testnet has vdfActivationHeight = 0 and vdfExclusiveHeight = 0, so
    // IsVdfFromGenesis() is TRUE for it, but it falls through to ASERT
    // RETARGETING and its honest headers carry non-genesis nBits.
    //
    // Selecting on IsVdfFromGenesis() would therefore hand testnet a checker
    // whose equality rule its own honest headers violate -- banning honest peers,
    // the exact defect this class of guard exists to avoid. An earlier draft of
    // this fix did precisely that; an external seat caught it.
    //
    // THE RULE: the checker's predicate must mirror the producer's, because the
    // checker is asserting a property only the producer can guarantee. Two
    // predicates verified separately against different things are not the same
    // predicate.
    //
    // ⚠️ TESTNET IS LEFT ON THE RandomX CHECKER AND REMAINS BROKEN — knowingly.
    // Its VDF headers fail CheckProofOfWork either way, so this change does not
    // regress it; it declines to swap one breakage for a subtler one. Testnet
    // headers-sync needs its own rule (equality does not apply under retargeting)
    // and that is an activation prerequisite, tracked separately.
    m_uses_vdf_proof_checker =
        Dilithion::g_chainParams &&
        (Dilithion::g_chainParams->IsDilV() || Dilithion::g_chainParams->IsRegtest());

    // ⛔ THE TESTNET GAP, MADE MACHINE-ENFORCED INSTEAD OF SILENT.
    //
    // Testnet is VDF-from-genesis (vdfActivationHeight = 0, vdfExclusiveHeight
    // = 0) but is NOT in the producer's constant branch, so NEITHER checker is
    // correct for it: the VDF checker's nBits-equality rule is violated by its
    // own honest, ASERT-retargeted headers, and the RandomX checker demands a
    // hash under target from a header that was never mined against one.
    //
    // Selecting the lesser-wrong checker and saying so in a comment is what the
    // previous draft did. A comment is not a guard — this mission has now had
    // three claims-in-comments turn out to be stale — so the gap is recorded in
    // a FLAG that the sync entry point refuses on. If someone arms the gate on
    // testnet, they get a refusal naming the reason, not a peer-banning header
    // sync that looks like it works.
    //
    // A-3 owns the real rule: a predicate that mirrors ASERT rather than
    // asserting a constant. Until it exists, this network is unsupported and
    // says so.
    // ⛔ F2 — WHY THE REFUSAL IS SUFFICIENT, CENSUSED RATHER THAN ASSERTED.
    //
    // A seat's MEDIUM asked the fair question: this flag guards
    // InitializeDoSProtectedSync, but the constructor above STILL BUILDS a
    // RandomX checker for testnet. Does anything else reach a header proof check?
    //
    // ⛔ THIS BLOCK CITED LINE NUMBERS UNTIL 2026-09-12, AND A SEAT FOUND THEM
    // STALE. They were measured at a60fe10d and had rotted by 186b2b89 — in a
    // block that explicitly offers itself as re-runnable evidence, which makes
    // stale coordinates worse here than anywhere else in this file: they invite
    // the next reader to check, hand them wrong numbers, and the natural reading
    // is that the CENSUS is wrong rather than that its citations rotted.
    //
    // ⛔ AND ONE OF THE PUBLISHED PATTERNS WAS SELF-CONFIRMING. The old step (1)
    // grep was `make_unique<VDFHeaderProofChecker>`; the code constructs through
    // the fully-qualified `::dilithion::net::port::` form, so at 186b2b89 that
    // pattern matched NOTHING BUT THIS COMMENT'S OWN TEXT. Re-running it would
    // have "confirmed" the census by finding the census. A check that can only
    // match its own prose is not a check.
    //
    // SO THE EVIDENCE IS NOW THE COMMANDS, NOT THE COORDINATES. Paste any of
    // these at any sha; a census whose evidence is a grep does not rot, and one
    // whose evidence is a line number rots silently and on someone else's time.
    // Outputs shown are from 186b2b89.
    //
    //   (1) checker CONSTRUCTION — is the branch above the only one?
    //         git grep -n "make_unique<.*HeaderProofChecker>" -- src ':!src/test'
    //       -> TWO code hits, both in the if/else directly above, one per checker.
    //          Nothing else in non-test code builds either. NO LINE NUMBERS ON
    //          PURPOSE — see the note at the end. The pattern wildcards the
    //          namespace, so a re-qualification cannot hide a site the way it hid
    //          these from the previous version of this census.
    //
    //   (2) CheckHeaderProof CALL sites — note `-e`, since `->` parses as a switch:
    //         git grep -n -e "->CheckHeaderProof(" -- src ':!src/test'
    //       -> TWO code hits, both in headerssync.cpp, both through m_proof_checker
    //          inside HeadersSyncState. A proof check REQUIRES a HeadersSyncState.
    //
    //   (3) HeadersSyncState CREATION — exactly one site:
    //         git grep -n "make_shared<HeadersSyncState>" -- src ':!src/test'
    //       -> ONE code hit, in this file, inside InitializeDoSProtectedSync and
    //          AFTER the refusal, which returns false before it. So
    //          ProcessHeadersWithDoSProtection cannot create state — it only looks
    //          up an existing entry, and the bypass a panel asked about does not
    //          exist. (Independently censused by COORD, same conclusion.)
    //
    //   (4) CALLS to either entry point, definitions and comments excluded:
    //         git grep -nE "(InitializeDoSProtectedSync|ProcessHeadersWithDoSProtection)\s*\("     //             -- src ':!src/test'     //           | grep -vE ":[0-9]+:[[:space:]]*//"     //           | grep -vE ":[0-9]+:bool CHeadersManager::"     //           | grep -vE "\.h:[0-9]+:"
    //       -> ZERO code hits. Every remaining non-test hit is a comment or a
    //          declaration.
    //
    //       ⛔ THE FILTER'S FIRST VERSION COULD HIDE THE THING IT COUNTS, and two
    //       seats found it independently. It excluded any line containing `bool `,
    //       so a REAL call site written `bool ok = mgr.InitializeDoSProtectedSync(...)`
    //       would have been filtered out and the ZERO would still have printed.
    //       Measured on a fixture carrying exactly that line: the old filter kept
    //       1 of 2 real calls; this one keeps 2 of 2, drops the comment-only line,
    //       and drops both definitions and the header declaration — and still
    //       returns ZERO on the tree, so the claim survives the stricter filter.
    //
    //       The repair is the shape, not the spelling: exclude COMMENT-ONLY lines
    //       (anchored `:<lineno>:` then whitespace then `//`), never any line that
    //       merely CONTAINS a comment or a type name.
    //
    //       SECOND instance of one class in this block — the first was a pattern
    //       that matched only its own comment text. Both are checks whose success
    //       condition can be satisfied by something other than the claim being
    //       true. **Hostile-reading your own evidence commands is a separate step
    //       from writing them**, and in this block it has now paid twice.
    //
    // So the testnet checker object the constructor builds is UNREACHABLE twice
    // over: nothing creates the state that would use it, and if a future caller
    // tries, the refusal stops it before the state exists.
    //
    // ⚠️ TWO NOTES ON READING THE OUTPUT, both learned by getting them wrong here:
    //   * NO LINE NUMBERS ARE QUOTED ABOVE, only counts and files. Rewriting this
    //     very comment shifted every line it had just cited — the rot reappeared
    //     inside the commit that was fixing it. Counts and filenames survive an
    //     edit; coordinates do not.
    //   * EACH COMMAND ALSO MATCHES THE LINE OF THIS COMMENT THAT PRINTS IT.
    //     That is harmless but you must not count it: the claim is about the CODE
    //     hits. Add `| grep -v "^src/net/headers_manager.cpp:.*//"` if you want
    //     the commands to exclude their own documentation.
    //
    // ⚠️ IF (4) EVER STOPS BEING TRUE — i.e. A-3 wires a real caller — step (4)
    // is gone and the refusal at that caller becomes the ONLY thing standing
    // between testnet and a checker that rejects its own honest headers. Re-run
    // this census then; do not inherit it.
    m_proof_checker_supports_network =
        Dilithion::g_chainParams != nullptr &&
        !(Dilithion::g_chainParams->IsVdfFromGenesis() && !m_uses_vdf_proof_checker);
    if (m_uses_vdf_proof_checker) {
        m_proof_checker =
            std::make_unique<::dilithion::net::port::VDFHeaderProofChecker>();
    } else {
        m_proof_checker =
            std::make_unique<::dilithion::net::port::RandomXHeaderProofChecker>();
    }

    // BUG FIX: Add genesis to mapHeaders so block 1 can accumulate chain work properly
    // Without this, block 1's pprev is nullptr and chainWork doesn't include genesis work
    // Must use the SAME predicate as Genesis::GetGenesisHash(), which keys this
    // map entry two lines down. Selecting on IsDilV() alone disagreed with it on
    // TESTNET and REGTEST (both VDF-from-genesis but network != DILV): we stored
    // a legacy (v1) genesis header under the VDF genesis hash, so mapHeaders'
    // key did not hash to its value. Route through the shared dispatcher.
    CBlock genesis = Genesis::CreateGenesisBlockForChain();
    // Single-source, integrity-validated genesis hash (see node/genesis.cpp
    // GetGenesisHash): keeps the headers-manager key consistent with the DB key
    // and the P2P-advertised hash, and never keys off a transient miscompute.
    uint256 genesisHash = Genesis::GetGenesisHash();
    uint256 genesisWork = GetBlockWork(genesis.nBits);

    HeaderWithChainWork genesisData(static_cast<CBlockHeader>(genesis), 0);  // height 0
    genesisData.chainWork = genesisWork;
    mapHeaders[genesisHash] = genesisData;   // the one store not via AdmitHeader: genesis, alone
    AddToHeightIndex(genesisHash, 0);

    // Phase 6 PR6.1 (v1.5 fix-up 2026-04-27 per Cursor verification follow-up):
    // Genesis is NOT wired to chain_selector here. Same justification as
    // BulkLoadHeaders below: chain_selector's mapBlockIndex receives genesis
    // through CChainState's own AddBlockIndex call during chainstate init,
    // which happens BEFORE g_node_context.chain_selector is even
    // constructed. Wiring here would either fail (chain_selector pointer
    // is null at HeadersManager construction time) or be redundant once
    // chain_selector is up. If init order ever changes such that
    // chain_selector outlives HeadersManager construction, add the wiring
    // here in a guarded block.

    // Set genesis as initial best header
    hashBestHeader = genesisHash;
    nBestHeight = 0;

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Genesis added to mapHeaders: " << genesisHash.GetHex().substr(0, 16)
                  << " chainWork=" << genesisWork.GetHex().substr(genesisWork.GetHex().length() > 16 ? genesisWork.GetHex().length() - 16 : 0)
                  << std::endl;
}

CHeadersManager::~CHeadersManager()
{
    // Ensure threads are stopped (idempotent - safe to call multiple times)
    StopValidationThread();

    // Explicitly clear containers in a controlled order to prevent
    // any potential issues with default destruction order
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        mapHeadersSyncStates.clear();
        mapHeaders.clear();
        mapHeightIndex.clear();
        setChainTips.clear();
        m_chainTipsLastSeen.clear();  // Phase 6 PR6.2
        mapPeerStates.clear();
        mapPeerStartHeight.clear();
        m_rejectedHashes.clear();
        m_unscoredRefusedHashes.clear();   // a subset of the list above: cleared with it
        m_refusedChildren.clear();
        m_bestChainCache.clear();
    }

    // PR5.2.B: m_chainTipsTracker retired — setChainTips above already
    // serves as the canonical leaf set; no separate cache to clear.
}

// ============================================================================
// Public API: Header Processing
// ============================================================================

// Phase 6 PR6.1 (v1.5 §4 PR6.1 + DoS guards): per-peer header rate limit.
// Sliding-by-reset window. Caller MUST already hold cs_headers.
//
// Window + limit pulled from chainparams (Cursor v1.5+ per-spec fix B1):
//   * ChainParams.nHeaderRateWindowSec
//   * ChainParams.nHeaderRateLimitPerWindow
// Defaults (60s / 1000 headers) match the prior hardcoded values, so
// behavior is unchanged unless a factory overrides. If g_chainParams
// is null (test fixtures without setup), fall back to the same defaults.
bool CHeadersManager::HeaderMeetsFixedNBitsRule(const CBlockHeader& header) const
{
    return FixedNBitsHeaderCheck(header, "cmpctblock pre-gate");
}

bool CHeadersManager::HeaderMeetsCheckpoint(int height, const uint256& hash) const
{
    return CheckpointCheckHeader(height, hash);
}

bool CHeadersManager::ChargeHeaderBudget(NodeId peer, size_t n)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return CheckPeerHeaderRateLimit(peer, n);
}

bool CHeadersManager::CheckPeerHeaderRateLimit(NodeId peer, size_t batchSize)
{
    const int64_t now_sec = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    int window_sec = 60;
    int limit      = 5000;  // v4.1: bumped 1000->5000 to match chainparams default + standard MAX_HEADERS_RESULTS=2000 batch
    if (Dilithion::g_chainParams) {
        if (Dilithion::g_chainParams->nHeaderRateWindowSec > 0) {
            window_sec = Dilithion::g_chainParams->nHeaderRateWindowSec;
        }
        if (Dilithion::g_chainParams->nHeaderRateLimitPerWindow > 0) {
            limit = Dilithion::g_chainParams->nHeaderRateLimitPerWindow;
        }
    }

    auto& rate = m_peerHeaderRate[peer];
    if (now_sec - rate.window_start_unix_sec >= window_sec) {
        // Window expired — start a fresh window.
        rate.window_start_unix_sec = now_sec;
        rate.headers_in_window = 0;
    }
    rate.headers_in_window += static_cast<int>(batchSize);
    return rate.headers_in_window <= limit;
}

bool CHeadersManager::ProcessHeaders(NodeId peer, const std::vector<CBlockHeader>& headers, bool budget_charged)
{
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] ProcessHeaders called: peer=" << peer
                  << ", count=" << headers.size() << std::endl;

    // [HISTORICAL: this used to read "DEADLOCK FIX: Get chainstate tip BEFORE
    // acquiring cs_headers ... avoid calling GetTip() (which needs cs_main) while
    // holding cs_headers". Taking cs_main under cs_headers is the ratified FORWARD
    // direction (FORWARD = cs_headers -> cs_main; chain.h MainLockGuard "LOCK
    // ORDER"); the deadlock was the REVERSE edge, removed by #183.] The pre-fetch
    // survives for POINTER LIFETIME (P2P-16), not lock order.
    // P2P-16: this site held the released CBlockIndex* across the ENTIRE batch —
    // a far wider window than GetLocator's, since everything below runs between
    // the pre-fetch and the eventual GetLocatorImpl call. Resolve to values here
    // instead; nothing downstream holds a chainstate pointer any more.
    // ADMISSION CHECKS FIRST (external review r3, G4). These used to run AFTER
    // the chainstate resolve below, so a batch that was about to be REJECTED
    // still paid for a full descending walk of the active chain under cs_main.
    // At DilV's current height (~250k) that resolve walks from the tip down to
    // the oldest scheduled locator height (118920), i.e. ~131,000 pprev
    // dereferences with cs_main held - and a peer already over its header
    // budget could make the node pay that on every rejected batch. None of the
    // three checks needs the chainstate, so none of them belongs after it.
    //
    // The rate-limit check is NOT duplicated up here: it MUTATES the per-peer
    // window (m_peerHeaderRate), so calling it in both places would count every
    // batch twice and silently halve the effective limit. It moves into the
    // cs_headers scope that already exists for the height peek, which adds no
    // new lock edge - that scope is taken and released before cs_main.
    if (headers.empty()) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] Empty headers, returning true" << std::endl;
        return true;  // Empty is valid (no new headers)
    }

    if (headers.size() > MAX_HEADERS_BUFFER) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] Too many headers (" << headers.size()
                      << " > " << MAX_HEADERS_BUFFER << "), returning false" << std::endl;
        return false;
    }

    int headersHeightPreFetched = 0;
    {
        std::lock_guard<std::mutex> peek(cs_headers);

        // Phase 6 PR6.1: per-peer rate limit. Drop the batch if peer is over budget.
        // v4.1 audit fix: promote log to always-on WARN. This is one of two twins
        // of the bug that hid the rate-limit reject from operators during IBD.
        // Always log so the diagnostic trail is visible without --verbose.
        //
        // headers is known non-empty here, so the old `!headers.empty() &&`
        // guard is gone. NOT CHANGED, and worth naming rather than leaving
        // implicit: an EMPTY batch returns above without touching the window, so
        // empty HEADERS messages are still not counted against the header
        // budget. That is pre-existing and reasonable - an empty HEADERS is the
        // normal end-of-chain reply - but it means this budget bounds HEADERS,
        // not MESSAGES. Whether empty messages need their own bound is a
        // separate question, and not one to answer inside a lock-order fix.
        if (!budget_charged && !CheckPeerHeaderRateLimit(peer, headers.size())) {
            LogPrintf(NET, WARN,
                "[HeadersManager] Rate-limit reject (Process): peer=%d batch=%zu "
                "(window limit = %d/%ds)\n",
                static_cast<int>(peer),
                headers.size(),
                Dilithion::g_chainParams ? Dilithion::g_chainParams->nHeaderRateLimitPerWindow : 5000,
                Dilithion::g_chainParams ? Dilithion::g_chainParams->nHeaderRateWindowSec : 60);
            return false;
        }

        headersHeightPreFetched = BestHeaderHeightLocked();
    }

    int chainstateHeightPreFetched = 0;
    const std::map<int, uint256> chainstateHashesPreFetched =
        ResolveChainstateHashes(headersHeightPreFetched, &chainstateHeightPreFetched);

    std::lock_guard<std::mutex> lock(cs_headers);

    // The rate-limit, empty and over-size checks used to sit here. They moved
    // ABOVE the chainstate resolve (external review r3, G4) so a rejected batch
    // no longer pays for a chain walk under cs_main. They are deliberately not
    // repeated here - the rate-limit check mutates the per-peer window.
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Lock acquired" << std::endl;

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Processing " << headers.size() << " headers" << std::endl;

    // COMMON ANCESTOR OPTIMIZATION: Find where incoming chain diverges from ours.
    // Headers below the common ancestor are identical on both chains - skip hash computation.
    // Only compute expensive RandomX hashes for headers ABOVE the divergence point.
    int commonAncestorHeight = -1;
    const HeaderWithChainWork* commonAncestor = nullptr;

    // Check first header's parent to find common ancestor
    if (!headers.empty()) {
        const uint256& firstParent = headers[0].hashPrevBlock;
        auto parentIt = mapHeaders.find(firstParent);
        if (parentIt != mapHeaders.end()) {
            commonAncestorHeight = parentIt->second.height;
            commonAncestor = &parentIt->second;
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] Common ancestor found at height " << commonAncestorHeight
                          << " - will skip hash computation for heights <= " << commonAncestorHeight << std::endl;
        }
    }

    // Process each header sequentially
    const HeaderWithChainWork* pprev = commonAncestor;  // Start from common ancestor if found
    uint256 prevHash;  // Track previous header's hash for sequential iteration
    int heightStart = commonAncestorHeight;

    // Get checkpoint height once
    int highestCheckpoint = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->GetHighestCheckpointHeight() : 0;

    // Independent height tracker: headers in GETHEADERS responses are sequential,
    // so we can track height even when pprev can't advance (e.g. below-checkpoint
    // headers where mapHeightIndex is missing entries from compact block sync).
    int sequentialHeight = (commonAncestorHeight >= 0) ? (commonAncestorHeight + 1) : 1;

    for (size_t i = 0; i < headers.size(); i++) {
        const CBlockHeader& header = headers[i];

        // Calculate expected height - use pprev when available, fall back to sequential tracker
        int expectedHeight = pprev ? (pprev->height + 1) : sequentialHeight;
        sequentialHeight = expectedHeight + 1;  // Always advance for next iteration

        auto heightIt = mapHeightIndex.find(expectedHeight);
        bool heightHasHeaders = (heightIt != mapHeightIndex.end() && !heightIt->second.empty());

        // FAST PATH 1: Below checkpoint - skip PoW validation but still store.
        // Checkpoints are hardcoded guarantees of the canonical chain.
        // No competing header below a checkpoint can ever produce a valid reorg,
        // so there's no reason to compute expensive RandomX PoW hashes.
        // But we MUST still store headers so the chain walk in
        // GetBestChainHashAtHeight() works during IBD block fetching.
        //
        // Phase 3 disposition (Q3 plan recommended PR3.4 deletion): Patch H
        // STAYS until Phase 5 retires the legacy `ProcessHeaders` path. The
        // upstream-pattern HeadersSyncStateV2 (Phase 3) bypasses this code
        // entirely (its `pow_validated_headers` get pushed into mapHeaders
        // through ProcessHeadersWithDoSProtection's success path), but
        // ProcessHeaders is still reachable for non-DoS-protected callers.
        // Deleting Patch H now would re-introduce the silent-drop bug for
        // any flow that lands here. Phase 5's chain-selection rewrite is the
        // natural retirement point.
        if (expectedHeight <= highestCheckpoint) {
            // Patch H (v4.0.22) -- Compute incoming hash and check for true
            // duplicate. PRIOR BUG: if mapHeightIndex already had ANY header
            // at this height, the incoming header was silently dropped via
            // *heightIt->second.begin() picking the first-arrived sibling.
            // That left competing siblings unstored, so when a node received
            // the canonical sibling AFTER committing to a wrong-fork sibling
            // (LDN/SGP at 44468 during the 2026-04-25 incident), the canonical
            // header was never seen by chain selection. UpdateBestHeader could
            // not reorg because the alternative chain did not exist in
            // mapHeaders. Fix: store every distinct sibling and let cumulative
            // chain work decide via UpdateBestHeader. Checkpoint at the next
            // height (or above) still enforces which sibling is canonical via
            // the parent-hash link from the checkpoint header.
            uint256 storageHash = header.GetHash();

            // True duplicate: same hash already stored - advance pprev and skip.
            auto existingIt = mapHeaders.find(storageHash);
            if (existingIt != mapHeaders.end()) {
                pprev = &existingIt->second;
                prevHash = storageHash;
                heightStart = existingIt->second.height;
                continue;
            }

            // New header at this height (either empty slot or competing sibling).
            // Skip the expensive RandomX PoW check (below checkpoint, trust
            // anchor handles validity) but DO store and register the header so
            // cumulative chain-work comparison can pick the canonical chain
            // over a stuck wrong-fork sibling.
            int height = pprev ? (pprev->height + 1) : expectedHeight;
            // v4.1 site 1/5: header-time checkpoint enforcement (BEFORE store)
            if (!CheckpointCheckHeader(height, storageHash)) {
                if (g_node_context.peer_manager) {
                    g_node_context.peer_manager->Misbehaving(peer, 20, MisbehaviorType::INVALID_BLOCK_HEADER);
                }
                return false;
            }
            uint256 chainWork = CalculateChainWork(header, pprev);
            HeaderWithChainWork headerData(header, height);
            headerData.chainWork = chainWork;
            if (!AdmitHeader(storageHash, headerData, "ProcessHeaders below-checkpoint")) {
                return false;
            }
            AddToHeightIndex(storageHash, height);
            UpdateChainTips(storageHash);   // Patch H -- register competing tip
            UpdateBestHeader(storageHash);  // Patch H -- re-evaluate active chain

            // Phase 6 PR6.1: chain_selector wiring. Every accepted header
            // populates chain_selector's mapBlockIndex with a pre-validation
            // entry so chain_selector can authoritatively answer fork-detection
            // queries. Failure return is non-fatal (orphan / invalid parent);
            // chain_selector's own DoS guards apply.
            if (g_node_context.chain_selector) {
                (void)g_node_context.chain_selector->ProcessNewHeader(header);
            }

            pprev = &mapHeaders[storageHash];
            prevHash = storageHash;
            if (heightStart < 0) heightStart = height;
            continue;  // Skip PoW validation but header is now stored
        }

        // FAST PATH 2: Below common ancestor height, headers are identical on both chains
        // Skip hash computation - use our existing headers instead
        if (commonAncestorHeight > 0 && expectedHeight <= commonAncestorHeight && heightHasHeaders) {
            uint256 existingHash = *heightIt->second.begin();
            auto existingIt = mapHeaders.find(existingHash);
            if (existingIt != mapHeaders.end()) {
                pprev = &existingIt->second;
                prevHash = existingHash;
                heightStart = existingIt->second.height;
                // Don't update best header - just traversing common history
                continue;  // Skip without computing hash
            }
        }

        // SLOW PATH: Above common ancestor - compute hash for fork detection and work comparison
        uint256 storageHash = header.GetHash();

        // Skip if this hash was previously rejected (block failed validation)
        if (m_rejectedHashes.count(storageHash)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] Skipping rejected header at height " << expectedHeight
                          << " hash=" << storageHash.GetHex().substr(0, 16) << "..." << std::endl;
            continue;
        }

        // Skip TRUE duplicates (same hash already exists)
        if (mapHeaders.find(storageHash) != mapHeaders.end()) {
            auto it = mapHeaders.find(storageHash);
            // BUG FIX: Recalculate chainwork if pprev gives higher work.
            // Stale headers stored with pprev=NULL have tiny chainwork.
            if (pprev) {
                uint256 newChainWork = CalculateChainWork(header, pprev);
                if (ChainWorkGreaterThan(newChainWork, it->second.chainWork)) {
                    it->second.chainWork = newChainWork;
                    SetEntryHeight(it->second, storageHash, pprev->height + 1);
                }
            }
            pprev = &it->second;
            prevHash = storageHash;
            heightStart = it->second.height;
            UpdateBestHeader(storageHash);
            continue;
        }

        // v4.5.3 parity: the parent-independent fixed-nBits rule, BEFORE the
        // parent lookup. The unknown-parent branch below records the parent as
        // pending, sends GETHEADERS and may set fork_detected; a header the rule
        // refuses must cause none of that. Same refusal as ValidateHeader's:
        // abort the batch, no peer penalty (FixedNBitsHeaderCheck says why).
        if (!FixedNBitsHeaderCheck(header, "ProcessHeaders before parent lookup")) {
            return false;
        }

        // FORK DETECTION: Only relevant above checkpoint
        if (heightHasHeaders && expectedHeight > highestCheckpoint) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] Fork header received at height " << expectedHeight
                          << " - processing competing chain" << std::endl;
        }

        // SIMPLIFIED PARENT LOOKUP: With RandomX-only storage, hashPrevBlock directly
        // references the parent's storage hash (no mapping needed)

        // Check if parent is genesis block
        uint256 genesisHash = Genesis::GetGenesisHash();
        if (header.hashPrevBlock == genesisHash || header.hashPrevBlock.IsNull()) {
            if (i == 0 && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[HeadersManager] Parent is genesis, startHeight=1 (prevBlock="
                          << header.hashPrevBlock.GetHex().substr(0, 16) << ", genesisHash="
                          << genesisHash.GetHex().substr(0, 16) << ")" << std::endl;
            }
            // BUG FIX: Look up genesis in mapHeaders to get cumulative chain work
            // Previously set pprev = nullptr, causing chainWork to not accumulate
            auto genesisIt = mapHeaders.find(genesisHash);
            if (genesisIt != mapHeaders.end()) {
                pprev = &genesisIt->second;
            } else {
                // Genesis not in mapHeaders yet - use nullptr (first block case)
                pprev = nullptr;
            }
        }
        // Direct parent lookup (hashPrevBlock = parent's RandomX hash = parent's storage hash)
        else {
            auto parentIt = mapHeaders.find(header.hashPrevBlock);
            if (parentIt != mapHeaders.end()) {
                pprev = &parentIt->second;
            } else {
                // Parent not found - this is a competing chain (fork on PoW, normal on VDF)

                // STALE FORK FILTER: If the expected height is far below our chain tip,
                // this fork can never trigger an automatic reorg (its depth exceeds the
                // consensus reorg cap Consensus::MAX_REORG_DEPTH, which the in-place
                // auto-reorg bound MAX_AUTO_REORG_DEPTH also tracks). Skip fork detection
                // to avoid log noise, unnecessary GETHEADERS, and wasted CPU on
                // obviously-stale competing chains. Keep in lockstep with the reorg cap.
                static const int STALE_FORK_THRESHOLD = Consensus::MAX_REORG_DEPTH;
                if (chainstateHeightPreFetched > 0 && expectedHeight > 0 &&
                    (chainstateHeightPreFetched - expectedHeight) > STALE_FORK_THRESHOLD) {
                    if (g_verbose.load(std::memory_order_relaxed)) {
                        std::cout << "[HeadersManager] Ignoring stale fork header at height " << expectedHeight
                                  << " (chain at " << chainstateHeightPreFetched << ", depth="
                                  << (chainstateHeightPreFetched - expectedHeight) << ")" << std::endl;
                    }
                    continue;
                }

                // Check if we already requested this parent (avoid duplicate requests)
                if (m_pendingParentRequests.find(header.hashPrevBlock) == m_pendingParentRequests.end()) {
                    std::cout << "[HeadersManager] FORK: Parent " << header.hashPrevBlock.GetHex().substr(0, 16)
                              << " unknown (peer=" << peer << ")" << std::endl;

                    // POLLGAP P2 (D-DIL-2026-10-03-1, R2-1): the request for an unknown parent is NOT made here.
                    // Production never reached the send that used to sit in this block (the validation thread owns
                    // the parent resolution and returns ORPHAN before ProcessHeaders runs), and the only callers
                    // that reached it were tests and the no-thread fallback. The request is made at the ORPHAN
                    // return of QueueHeadersForValidation, through the per-peer limiter only; that return records
                    // nothing here and raises no fork signal (the batch has passed no header check yet). In
                    // production the pending-parent set is written only by the orphan-block path. This synchronous path (the no-thread fallback, and the headers-sync fallback
                    // entry, tests only) therefore makes none. The m_pendingParentRequests check above and its
                    // `continue` below are bookkeeping on this path, not a live guard.
                }

                // Continue - remaining headers will also fail to connect, that's expected
                continue;
            }
        }

        // Calculate height first: ValidateHeader selects its proof arm by chain
        // AND height, so the height is an input to validation,
        // not just to storage.
        int height = pprev ? (pprev->height + 1) : 1;

        // Validate header
        if (!ValidateHeader(header, pprev ? &pprev->header : nullptr, height)) {
            return false;
        }

        // Calculate chain work
        uint256 chainWork = CalculateChainWork(header, pprev);

        // v4.1 site 2/5: header-time checkpoint enforcement (BEFORE store)
        if (!CheckpointCheckHeader(height, storageHash)) {
            if (g_node_context.peer_manager) {
                g_node_context.peer_manager->Misbehaving(peer, 20, MisbehaviorType::INVALID_BLOCK_HEADER);
            }
            return false;
        }

        // Store header
        HeaderWithChainWork headerData(header, height);
        headerData.chainWork = chainWork;
        if (!AdmitHeader(storageHash, headerData, "ProcessHeaders")) {
            return false;
        }
        AddToHeightIndex(storageHash, height);

        UpdateChainTips(storageHash);
        UpdateBestHeader(storageHash);

        // Phase 6 PR6.1: chain_selector wiring (normal path).
        if (g_node_context.chain_selector) {
            (void)g_node_context.chain_selector->ProcessNewHeader(header);
        }

        // FORK RESOLUTION: Check if this header was a pending parent
        // If so, the fork is resolving - clear from pending and check if fully resolved
        // (ErasePendingParentLocked clears the header fork signal when that empties the map).
        if (ErasePendingParentLocked(storageHash)) {
            std::cout << "[HeadersManager] Pending parent " << storageHash.GetHex().substr(0, 16)
                      << " arrived at height " << height << " - fork resolving" << std::endl;

            // The last pending parent has arrived. The header fork signal is a metrics
            // gauge only (ForkManager::SetHeaderForkPending); it never pauses mining, so
            // there is nothing to resume. Say what happened.
            if (m_pendingParentRequests.empty()) {
                std::cout << "[HeadersManager] All requested fork parents have arrived - header fork signal cleared" << std::endl;
            }
        }

        // Update for next iteration
        pprev = &mapHeaders[storageHash];
        prevHash = storageHash;

        if (heightStart < 0) {
            heightStart = height;
        }
    }

    // Update peer state
    if (!headers.empty() && !prevHash.IsNull()) {
        auto it = mapHeaders.find(prevHash);
        if (it != mapHeaders.end()) {
            UpdatePeerState(peer, prevHash, it->second.height);
        }
    }

    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[HeadersManager] ProcessHeaders: " << headers.size()
                  << " headers, best=" << nBestHeight << std::endl;
    }

    // Bug #150: Trigger periodic orphan pruning
    m_headers_since_last_prune += headers.size();
    if (m_headers_since_last_prune >= PRUNE_BATCH_SIZE) {
        // Note: PruneOrphanedHeaders acquires its own lock, so we must release first
        // We can't call it here while holding cs_headers. Instead, we set a flag
        // and the caller can check if pruning is needed.
        // For now, just reset the counter - pruning will be triggered by external call
        m_headers_since_last_prune = 0;
    }

    return true;
}

// ============================================================================
// DoS-Protected Header Sync (Bitcoin Core two-phase)
// ============================================================================

// Test/diagnostic observable: which PHASE a peer's DoS-protected session is in,
// or nullopt when it has none.
//
// It reports the STATE MACHINE'S OWN FIELD, not a proxy inferred from a return
// value. ProcessHeadersWithDoSProtection returns `true` both when a sync is
// progressing and when it has just been terminated by a non-full headers message
// — the termination sets success = true deliberately, because the headers in that
// batch were valid. A test reading only the return value therefore cannot see the
// abort at all, which is how the hardcoded `true` above survived unnoticed.
std::optional<HeadersSyncState::State>
CHeadersManager::GetHeadersSyncPhase(NodeId peer) const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    auto it = mapHeadersSyncStates.find(peer);
    if (it == mapHeadersSyncStates.end() || !it->second) return std::nullopt;
    return it->second->GetState();
}

bool CHeadersManager::ProcessHeadersWithDoSProtection(NodeId peer, const std::vector<CBlockHeader>& headers)
{
    // Phase 6 PR6.1: per-peer rate limit. Same policy as ProcessHeaders.
    // We hold cs_headers for the rate-limit check (same lock).
    // v4.1 audit fix (twin of headers_manager.cpp:2495 fix in commit 3c5e0eb):
    // log the reject so operators can see the cause. Was completely silent.
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        if (!headers.empty() && !CheckPeerHeaderRateLimit(peer, headers.size())) {
            LogPrintf(NET, WARN,
                "[HeadersManager] Rate-limit reject (DoS): peer=%d batch=%zu "
                "(window limit = %d/%ds)\n",
                static_cast<int>(peer),
                headers.size(),
                Dilithion::g_chainParams ? Dilithion::g_chainParams->nHeaderRateLimitPerWindow : 5000,
                Dilithion::g_chainParams ? Dilithion::g_chainParams->nHeaderRateWindowSec : 60);
            return false;
        }
    }

    // LP-10 §2.1b — LOCK DISCIPLINE. Everything below used to touch
    // mapHeadersSyncStates with NO lock held (the guard above is scoped and
    // released), while OnPeerDisconnected erases from the same map under
    // cs_headers on the net thread. A disconnect concurrent with the
    // ProcessNextHeaders call below destroyed the state mid-dereference: a
    // use-after-free, not merely a race. Fixed before wiring, not after,
    // because wiring this into the live header path is what would have made it
    // reachable.
    //
    // The shape: take a SHARED reference under the lock, drop the lock, then do
    // the expensive call. A concurrent erase now only drops the map's
    // reference; the local one keeps the object alive for the duration.
    std::shared_ptr<HeadersSyncState> sync_state;
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        auto it = mapHeadersSyncStates.find(peer);
        if (it == mapHeadersSyncStates.end()) {
            // No DoS-protected session for this peer.
            // NOTE: ProcessHeaders takes cs_headers itself and cs_headers is a
            // NON-RECURSIVE std::mutex, so it must be called AFTER this scope
            // closes -- never from inside it.
            sync_state = nullptr;
        } else {
            sync_state = it->second;
            if (!sync_state || sync_state->GetState() == HeadersSyncState::State::FINAL) {
                // Erase-by-key is SAFE HERE, unlike the two sites further down:
                // cs_headers has been held continuously since the find() two
                // lines above, so no other thread can have replaced the entry.
                // The A-1 compare-and-erase is needed only where the lock was
                // RELEASED across the expensive call. Recorded so this site is
                // neither "fixed" unnecessarily nor copied as a pattern to the
                // sites where it is wrong.
                mapHeadersSyncStates.erase(peer);
                sync_state = nullptr;
            }
        }
    }
    if (!sync_state) {
        return ProcessHeaders(peer, headers);
    }

    // Process through HeadersSyncState. Deliberately OUTSIDE cs_headers: this
    // validates headers and is expensive, and holding the global header lock
    // across it would serialise the header path. Safe now only because
    // sync_state is a shared_ptr taken above.
    // ⛔ LP-10 F5 / D-1, THE CALLER'S HALF — this argument was hardcoded `true`.
    //
    // `full_headers_available` is the SYNC-TERMINATION SIGNAL: a NON-full headers
    // message means the peer has nothing more to give (PRESYNC) or is declining to
    // re-serve the chain it claimed (REDOWNLOAD), and HeadersSyncState aborts the
    // sync on it. Passing a constant `true` told it every message was full, so
    // BOTH aborts were unreachable from the only caller that exists — the signal
    // was restored inside the state machine and still could not fire.
    //
    // Fixing the callee alone would have been the "wired" mistake in its purest
    // form: a correct check no production path can reach.
    //
    // Core v28.0 net_processing.cpp:2787 derives it exactly this way:
    //     ProcessNextHeaders(headers, headers.size() == MAX_HEADERS_RESULTS)
    // A peer that fills the message to the protocol maximum has more to send; any
    // shorter answer is the end of what it has.
    const bool full_headers_message =
        (headers.size() == Consensus::MAX_HEADERS_RESULTS);

    auto result = sync_state->ProcessNextHeaders(headers, full_headers_message);

    if (!result.success) {
        std::lock_guard<std::mutex> lock(cs_headers);
        // LP-10 A-1 (H-3 / invariant I6): COMPARE-AND-ERASE, never erase by key.
        //
        // The lock was RELEASED for the expensive ProcessNextHeaders call above.
        // In that window another thread can disconnect this peer (erasing S1) and
        // re-initialise it (creating S2). An erase by NodeId here would then
        // destroy S2 -- a session this thread never processed, whose owner is
        // still using it. The §2.1b shared_ptr keeps S2's MEMORY alive, so this
        // is not a use-after-free and TSan cannot see it: it is a silent, wrong
        // DESTRUCTION of live session state. The A-9 harness drove this exact
        // interleaving 24,002 times under TSan and correctly reported clean.
        //
        // MEASURED (A-1): erase-by-key destroyed 44 of 44 sessions in the ABA
        // window; compare-and-erase destroyed 0 of 74 windows hit.
        auto it = mapHeadersSyncStates.find(peer);
        if (it != mapHeadersSyncStates.end() && it->second == sync_state) {
            mapHeadersSyncStates.erase(it);
        }
        return false;
    }

    // If we got validated headers back, store them
    if (!result.pow_validated_headers.empty()) {

        // Store validated headers using existing logic (but without re-validation)
        std::lock_guard<std::mutex> lock(cs_headers);
        for (const auto& header : result.pow_validated_headers) {
            uint256 hash = header.GetHash();

            // Skip if already stored
            if (mapHeaders.find(hash) != mapHeaders.end()) {
                continue;
            }

            // Find parent
            auto parentIt = mapHeaders.find(header.hashPrevBlock);
            const HeaderWithChainWork* pprev = nullptr;
            int height = 1;

            if (parentIt != mapHeaders.end()) {
                pprev = &parentIt->second;
                height = pprev->height + 1;
            }

            // Calculate chain work and store
            uint256 chainWork = CalculateChainWork(header, pprev);

            // v4.1 site 3/5: header-time checkpoint enforcement (BEFORE store)
            // NOTE: this site uses `hash` (declared at start of loop body),
            // NOT `storageHash` — Layer-2 v0.3 #2 caught this distinction.
            if (!CheckpointCheckHeader(height, hash)) {
                if (g_node_context.peer_manager) {
                    g_node_context.peer_manager->Misbehaving(peer, 20, MisbehaviorType::INVALID_BLOCK_HEADER);
                }
                return false;
            }

            HeaderWithChainWork headerData(header, height);
            headerData.chainWork = chainWork;

            if (!AdmitHeader(hash, headerData, "DoS-protected redownload")) {
                return false;
            }
            AddToHeightIndex(hash, height);
            UpdateChainTips(hash);
            UpdateBestHeader(hash);

            // Phase 6 PR6.1: chain_selector wiring (DoS-protected REDOWNLOAD).
            if (g_node_context.chain_selector) {
                (void)g_node_context.chain_selector->ProcessNewHeader(header);
            }
        }

    }

    // Check if sync is complete. Erase under the lock: this is a map mutation,
    // and it previously ran unlocked (LP-10 §2.1b).
    if (sync_state->GetState() == HeadersSyncState::State::FINAL) {
        std::lock_guard<std::mutex> lock(cs_headers);
        // LP-10 A-1 (H-3 / invariant I6): COMPARE-AND-ERASE. Same reasoning as
        // the !result.success site above -- this is its SIBLING, and fixing one
        // without the other is the shape this mission has hit repeatedly.
        auto it = mapHeadersSyncStates.find(peer);
        if (it != mapHeadersSyncStates.end() && it->second == sync_state) {
            mapHeadersSyncStates.erase(it);
        }
    }

    return true;
}

bool CHeadersManager::ShouldUseDoSProtection(NodeId peer) const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    // Check if peer already has active HeadersSyncState
    if (mapHeadersSyncStates.find(peer) != mapHeadersSyncStates.end()) {
        return true;
    }

    // Bug #150: Lower threshold for DoS protection activation
    // If peer claims significantly more headers, use protected sync
    auto heightIt = mapPeerStartHeight.find(peer);
    if (heightIt != mapPeerStartHeight.end()) {
        int peerHeight = heightIt->second;
        // Bug #150: Reduced from 2000 to 500 blocks for earlier protection
        if (peerHeight > nBestHeight + 500) {
            std::cout << "[HeadersManager] DoS protection activated for peer " << peer
                      << " (claims height " << peerHeight << " vs our " << nBestHeight << ")" << std::endl;
            return true;
        }
    }

    // Bug #150: Also activate if we have competing forks
    // This helps protect against fork flooding attacks.
    // PR5.2.B: setChainTips replaces m_chainTipsTracker as the canonical
    // leaf set — size > 1 means competing forks exist.
    if (setChainTips.size() > 1) {
        std::cout << "[HeadersManager] DoS protection activated due to competing forks ("
                  << setChainTips.size() << " tips)" << std::endl;
        return true;
    }

    return false;
}

bool CHeadersManager::InitializeDoSProtectedSync(NodeId peer, const uint256& minimum_work)
{
    // Refuse before any state is created. See m_proof_checker_supports_network
    // in the constructor: on a VDF-from-genesis network outside the producer's
    // constant branch (testnet today) neither checker is correct, and starting a
    // DoS-protected sync there would reject every honest header.
    if (!m_proof_checker_supports_network) {
        // ⚠️ LOG ONCE PER PROCESS, NOT PER CALL. The REFUSAL stays
        // per-call and unconditional — only the log is deduplicated. On an armed
        // node every inbound peer would otherwise emit an identical WARN, turning a
        // configuration fact that cannot change for the life of the process into
        // per-peer log spam that buries whatever else is happening.
        //
        // atomic exchange rather than a plain bool: this becomes reachable from
        // more than one thread once the gate is wired, and the cost of being
        // correct here is one word.
        static std::atomic<bool> already_logged{false};
        if (!already_logged.exchange(true)) {
            LogPrintf(NET, WARN,
                "[HeadersManager] DoS-protected header sync REFUSED (logged once "
                "per process; first refusal was peer=%d): no correct proof checker "
                "exists for this network (VDF from genesis, but difficulty "
                "retargets). A-3 owns the retargeting rule.\n",
                static_cast<int>(peer));
        }
        return false;
    }

    std::lock_guard<std::mutex> lock(cs_headers);

    // Don't reinitialize if already exists
    if (mapHeadersSyncStates.find(peer) != mapHeadersSyncStates.end()) {
        return true;
    }

    // Create HeadersSyncState parameters
    HeadersSyncParams params;
    // Use defaults from HeadersSyncParams

    // Get chain start (our current best header or genesis)
    uint256 chainStartHash = hashBestHeader;
    int64_t chainStartHeight = nBestHeight;

    if (chainStartHash.IsNull()) {
        // Start from genesis
        chainStartHash = Genesis::GetGenesisHash();
        chainStartHeight = 0;
    }

    // LP-10 §2.0: the CUMULATIVE work at the chain start must be handed to
    // HeadersSyncState, or its accumulator starts at zero while its start point
    // is our local tip -- see the constructor comment. Read it from mapHeaders,
    // which stores "accumulated PoW from genesis" per header.
    //
    // NOTE ON LOCKING: we already hold cs_headers (taken at the top of this
    // function) and it is a NON-RECURSIVE std::mutex, so this must NOT call
    // GetBestHeaderChainWork() -- that takes cs_headers itself and would
    // self-deadlock. Read the map directly. (LP-10 red-team BLOCKER-3 names the
    // wider lock discipline problem on this path; this is one instance of it.)
    uint256 chainStartWork;
    auto itWork = mapHeaders.find(chainStartHash);
    if (itWork != mapHeaders.end()) {
        chainStartWork = itWork->second.chainWork;
    } else if (chainStartHeight == 0) {
        // Genesis is not necessarily in mapHeaders (it is not received over the
        // wire). Its cumulative work is its own block work.
        // NOT `g_chainParams ? genesisNBits : 0`. A zero nBits has a zero
        // mantissa, and ComputeChainWork SATURATES to MAX work on that -- so the
        // IsNull() fail-closed check below would PASS and PRESYNC would start
        // already above any threshold. That is fail-OPEN wearing a fail-closed
        // comment, in the one function whose whole point is refusing to seed
        // wrong. Found by two external seats. Leave chainStartWork null instead
        // and let the refusal below fire.
        if (Dilithion::g_chainParams != nullptr) {
            chainStartWork = ::dilithion::consensus::ComputeChainWork(
                Dilithion::g_chainParams->genesisNBits);
        }
    }

    // FAIL CLOSED. Passing zero for an unknown start would silently reinstate
    // the exact defect §2.0 exists to remove, and it would present as a stalled
    // sync rather than an error. Refusing to start DoS-protected sync leaves the
    // peer on the ordinary path instead of on a gate that cannot pass.
    if (chainStartWork.IsNull()) {
        LogPrintf(NET, WARN,
            "[HeadersManager] DoS-protected sync NOT started for peer=%d: no chain work "
            "known for start hash %s at height %lld. Refusing to seed the PRESYNC "
            "accumulator with zero.\n",
            static_cast<int>(peer), chainStartHash.GetHex().c_str(),
            static_cast<long long>(chainStartHeight));
        return false;
    }

    // Create the state — Phase 3: pass the chain-agnostic proof checker.
    auto state = std::make_shared<HeadersSyncState>(  // LP-10 §2.1b: shared, see the map decl
        peer,
        params,
        chainStartHash,
        chainStartHeight,
        chainStartWork,     // LP-10 §2.0: was implicitly zero
        minimum_work,
        m_proof_checker.get()
    );

    mapHeadersSyncStates[peer] = std::move(state);


    return true;
}

bool CHeadersManager::ValidateHeader(const CBlockHeader& header, const CBlockHeader* pprev, int height)
{
    // v4.5.3 parity: the fixed-nBits header rule, first, ahead of every early
    // `return true` below (an early refusal; AdmitHeader enforces it).
    if (!FixedNBitsHeaderCheck(header, "ValidateHeader")) {
        return false;
    }

    // Proof arm selected by CHAIN and HEIGHT, never by the header's version byte
    // alone. The door (QuickValidateHeader /
    // FullValidateHeader) already chooses its arm by chain and height; this is the
    // same rule at the legacy site:
    //   * VDF header where VDF is NOT active at this height -> invalid (version
    //     rule, same verdict FullValidateHeader / IsBlockVersionValidAtHeight give).
    //   * VDF header where VDF IS active -> RandomX skipped; the Wesolowski proof
    //     is checked at block validation (CheckVDFProof).
    //   * Non-VDF header -> RandomX hash must satisfy nBits, on every chain.
    // Net effect on DIL (activation 999999999): EVERY header that survives this
    // function satisfies CheckProofOfWork(hash, nBits), whatever its version byte.
    const Dilithion::ChainParams* params = Dilithion::g_chainParams;
    const bool vdfActive = params &&
                           params->vdfActivationHeight >= 0 &&
                           height >= params->vdfActivationHeight;
    if (header.IsVDFBlock() && !vdfActive) {
        std::cerr << "[HeadersManager] ValidateHeader FAILED: VDF-version header at height "
                  << height << " but VDF is not active there (activation="
                  << (params ? params->vdfActivationHeight : -1) << ")" << std::endl;
        return false;
    }
    if (!header.IsVDFBlock() || !vdfActive) {
        uint256 hash = header.GetHash();

        // 1. Check Proof of Work
        if (!CheckProofOfWork(hash, header.nBits)) {
            // Compute target for debug
            uint256 target = CompactToBig(header.nBits);
            std::cerr << "  hash=   " << hash.GetHex() << std::endl;
            std::cerr << "  target= " << target.GetHex() << std::endl;
            std::cerr << "  Hash must be < target to be valid" << std::endl;
            return false;
        }
    }

    // If this is genesis block (no parent), that's all we need to check
    if (pprev == nullptr) {
        return true;
    }

    // Get parent header data for additional checks
    uint256 parentHash = pprev->GetHash();
    auto parentIt = mapHeaders.find(parentHash);
    if (parentIt == mapHeaders.end()) {
        // Parent not in our map yet - this shouldn't happen if ProcessHeaders calls us correctly
        return true;  // Allow it for now, parent checks will catch issues
    }

    const HeaderWithChainWork* pprevData = &parentIt->second;

    // 2. Check timestamp is valid (fork-aware: 600s limit post-timestampValidationHeight)
    if (!CheckTimestamp(header, pprevData, pprevData->height + 1)) {
        return false;
    }

    // 3. Check difficulty transition (simplified - full implementation would check retarget logic)
    //
    // ⛔ nBits must be usable for WORK ACCOUNTING, not merely non-zero. The old
    // `nBits == 0` test missed a zero MANTISSA (0x1e000000: non-zero word, zero
    // mantissa), and CalculateChainWork below feeds this straight into
    // ComputeChainWork, which SATURATES to max work on exactly that input.
    // VDF headers skip CheckProofOfWork (:905), so nothing else constrains nBits
    // on that path. MEASURED (probe P4): a zero-mantissa VDF sibling overtook an
    // honest sibling as best header with newWork = 0xffff... Peer-triggerable.
    if (!::dilithion::consensus::NBitsUsableForWork(header.nBits)) {
        return false;
    }

    // 3b. ⛔ AND BOUND THE MAGNITUDE, which the saturation guard above does NOT do.
    // A SECOND, DIFFERENT PREDICATE — see the two-contract note in chain_work.h.
    // MEASURED: nBits 0x01000001 has mantissa 1, so it passes the saturation guard,
    // and ComputeChainWork returns ~2^248 for it because a small `size` byte puts the
    // quotient at the top of the 256-bit word. 0x00000001 and 0x03000001 are the same
    // class. One peer header could therefore still claim near-maximum work with the
    // guard above in place.
    //
    // The bound already existed and was reachable from NOTHING in production: it lived
    // in headerssync.cpp's anonymous namespace, serving only the DoS-protected sync
    // path, which has no production caller. This is the header-validation path.
    //
    // Inert when nMinimumChainWork is zero (regtest/testnet), so it cannot reject
    // honest headers on an unconfigured chain.
    if (!::dilithion::consensus::SingleHeaderWorkIsWithinBound(header.nBits,
                                                               nMinimumChainWork)) {
        return false;
    }

    // 4. Check version (should be > 0)
    if (header.nVersion <= 0) {
        return false;
    }

    return true;
}

bool CHeadersManager::PrependLocatorStart(std::vector<uint256>& locator, const uint256& hashStart)
{
    if (hashStart.IsNull() || (!locator.empty() && locator[0] == hashStart)) return false;
    locator.insert(locator.begin(), hashStart);
    return true;
}

#ifdef DILITHION_TEST_HOOKS
// TEST-ONLY send seam (see headers_manager.h). File-static storage, so the class layout is the same in every
// object that includes the header; defined only in test_dilithion's headers_manager object.
static std::mutex g_getheaders_send_hook_mutex;
static std::function<bool(NodeId, const std::vector<uint256>&)> g_getheaders_send_hook;
void CHeadersManager::SetGetHeadersSendHookForTest(std::function<bool(NodeId, const std::vector<uint256>&)> hook)
{
    std::lock_guard<std::mutex> hl(g_getheaders_send_hook_mutex);
    g_getheaders_send_hook = std::move(hook);
}
#endif

uint64_t CHeadersManager::ReserveGetHeadersLocked(NodeId peer)
{
    const uint64_t token = ++m_getHeadersTokenNext;
    m_getHeadersOutstanding[peer] = GetHeadersEntry{std::chrono::steady_clock::now(), token};
    return token;
}

void CHeadersManager::ClearGetHeadersOutstandingLocked(NodeId peer)
{
    m_getHeadersOutstanding.erase(peer);
}

void CHeadersManager::ClearGetHeadersOutstanding(NodeId peer)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    ClearGetHeadersOutstandingLocked(peer);
}

void CHeadersManager::OnEmptyHeadersReply(NodeId peer)
{
    ClearGetHeadersOutstanding(peer);
}

size_t CHeadersManager::SweepGetHeadersOutstanding(int max_age_secs)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    const auto now = std::chrono::steady_clock::now();
    size_t erased = 0;
    for (auto it = m_getHeadersOutstanding.begin(); it != m_getHeadersOutstanding.end();) {
        if (now - it->second.when > std::chrono::seconds(max_age_secs)) {
            it = m_getHeadersOutstanding.erase(it);
            ++erased;
        } else {
            ++it;
        }
    }
    return erased;
}

bool CHeadersManager::MaybeSendGetHeaders(NodeId peer, const uint256& hashStart)
{
    // Port of Bitcoin Core MaybeSendGetHeaders (net_processing.cpp:2926-2943): a request to this peer that is
    // outstanding and at most HEADERS_RESPONSE_TIME_SECS old refuses; an older entry is overwritten. Upstream's
    // check-then-stamp is one critical section here (check-and-reserve under cs_headers); the push is outside it.
    uint64_t token;
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        auto it = m_getHeadersOutstanding.find(peer);
        if (it != m_getHeadersOutstanding.end()) {
            const auto age = std::chrono::steady_clock::now() - it->second.when;
            if (age <= std::chrono::seconds(HEADERS_RESPONSE_TIME_SECS)) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[HeadersManager] GETHEADERS to peer " << peer << " not sent: a request is outstanding ("
                              << std::chrono::duration_cast<std::chrono::seconds>(age).count() << "s old)" << std::endl;
                return false;
            }
        }
        token = ReserveGetHeadersLocked(peer);
    }
    return RequestHeadersReserved(peer, hashStart, token);
}

bool CHeadersManager::MaybeSendGetHeadersFromBestParent(NodeId peer)
{
    uint256 start;  // null = the ordinary locator from our tip (genesis: the best header has no parent)
    CBlockHeader best;
    if (GetHeader(GetBestHeaderHash(), best)) start = best.hashPrevBlock;
    return MaybeSendGetHeaders(peer, start);
}

bool CHeadersManager::RequestHeaders(NodeId peer, const uint256& hashStart)
{
    // The pipeline's entry point: ungated (SyncHeadersFromPeer does its own dedup), but it reserves the
    // peer's entry BEFORE the push so a discovery request to the same peer is refused while it is outstanding.
    uint64_t token;
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        token = ReserveGetHeadersLocked(peer);
    }
    return RequestHeadersReserved(peer, hashStart, token);
}

std::optional<uint64_t> CHeadersManager::ReserveGetHeadersIfIdleLocked(NodeId peer)
{
    // The P1 check-and-reserve of MaybeSendGetHeaders as one locked helper: an entry for this peer that is at most
    // HEADERS_RESPONSE_TIME_SECS old refuses; an absent or older one is overwritten. Touches no other state and does
    // not push (the caller has to release cs_headers first).
    auto it = m_getHeadersOutstanding.find(peer);
    if (it != m_getHeadersOutstanding.end() &&
        std::chrono::steady_clock::now() - it->second.when <= std::chrono::seconds(HEADERS_RESPONSE_TIME_SECS)) {
        return std::nullopt;
    }
    return ReserveGetHeadersLocked(peer);
}

bool CHeadersManager::RequestHeadersReserved(NodeId peer, const uint256& hashStart, uint64_t token)
{
    // Build locator and send request. The entry for `peer` was written (with `token`) before this call and is
    // never written here; on a refused push it is erased, but only if it is still ours.
    auto erase_if_ours = [&]() {
        std::lock_guard<std::mutex> lock(cs_headers);
        auto it = m_getHeadersOutstanding.find(peer);
        if (it != m_getHeadersOutstanding.end() && it->second.token == token)
            m_getHeadersOutstanding.erase(it);
    };

    // BUG #178 FIX (Part 2): Always use full exponential locator
    //
    // Old bug: Used single-hash locator when hashStart was provided.
    // Problem: If peer doesn't have that hash (we're on a fork), peer falls
    // back to genesis instead of finding the common ancestor.
    //
    // Fix: Always build exponential locator. If hashStart is provided,
    // prepend it so peer tries that first, but has fallback hashes.
    // This allows peers to find the fork point instead of starting from genesis.
    std::vector<uint256> locator = GetLocator(hashStart);

    // Prepend hashStart if it's not already first in locator
    if (PrependLocatorStart(locator, hashStart)) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] RequestHeaders: Prepended hashStart to exponential locator" << std::endl;
    } else {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] RequestHeaders: Using exponential locator (size=" << locator.size() << ")" << std::endl;
    }

#ifdef DILITHION_TEST_HOOKS
    {
        std::function<bool(NodeId, const std::vector<uint256>&)> hook;
        {
            std::lock_guard<std::mutex> hl(g_getheaders_send_hook_mutex);
            hook = g_getheaders_send_hook;
        }
        if (hook) {
            const bool queued = hook(peer, locator);
            if (!queued) erase_if_ours();
            return queued;
        }
    }
#endif
    auto* connman = g_node_context.connman.get();
    auto* msg_proc = g_message_processor.load();
    if (connman && msg_proc) {
        NetProtocol::CGetHeadersMessage msg(locator, uint256());
        CNetMessage getheaders = msg_proc->CreateGetHeadersMessage(msg);
        if (connman->PushMessage(peer, getheaders)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] RequestHeaders: Sent GETHEADERS to peer " << peer << std::endl;
            return true;
        }
    }
    // A refused push (or no connection manager) sent nothing: it must not hold off a later request to this peer.
    erase_if_ours();
    return false;
}

bool CHeadersManager::RequestHeadersOnAnnouncement(NodeId peer, int peer_height)
{
    // POLLGAP D1-6: the INV-triggered request. Same locator and tracking as the forced SyncHeadersFromPeer it replaces
    // (the dedup check is bypassed: an announcement means a block we have not asked for), but behind the per-peer
    // check-and-reserve of MaybeSendGetHeaders (upstream sends this request through it): a peer with a request
    // outstanding for at most HEADERS_RESPONSE_TIME_SECS is not asked again.
    return SyncHeadersFromPeerImpl(peer, peer_height, /*force=*/true, /*gated=*/true);
}

bool CHeadersManager::SyncHeadersFromPeer(NodeId peer, int peer_height, bool force)
{
    return SyncHeadersFromPeerImpl(peer, peer_height, force, /*gated=*/false);
}

bool CHeadersManager::SyncHeadersFromPeerImpl(NodeId peer, int peer_height, bool force, bool gated)
{
    // SSOT: Single entry point for all header requests
    // Handles dedup, correct locator hash, and tracking

    // =========================================================================
    // PHASE 1: SYNCED STATE - SIMPLE HEADER REQUEST
    // =========================================================================
    // When node is synced (not in IBD), bypass dedup logic entirely.
    // In steady-state, we want to immediately request headers when:
    // - We receive an INV for an unknown block
    // - A peer announces a higher height
    // The dedup logic is only needed during IBD to prevent request spam.
    // =========================================================================

    if (g_node_context.sync_coordinator && g_node_context.sync_coordinator->IsSynced()) {
        // Synced state: Use m_last_request_hash to continue fork chain sync
        // Bug #179 Fix: If we received headers from a fork, hashBestHeader won't update
        // (fork has less work), but m_last_request_hash has the last received fork header.
        //
        // Bug #181 Fix: Add dedup to prevent flooding peer with duplicate requests.
        // Only send a new request if the locator hash has CHANGED since last request.
        uint256 request_from;
        std::optional<uint64_t> token;   // set only on the gated path: the reservation made before the push
        {
            std::lock_guard<std::mutex> lock(cs_headers);
            request_from = m_last_request_hash.IsNull() ? hashBestHeader : m_last_request_hash;

            // Dedup: Skip if we already sent a request with this same hash
            if (request_from == m_last_sent_locator_hash && !force) {
                return false;  // Already requested from this point
            }

            // D1-6: a request to this peer that is still outstanding refuses, before any tracking is touched.
            if (gated) {
                token = ReserveGetHeadersIfIdleLocked(peer);
                if (!token) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[HeadersManager] GETHEADERS to peer " << peer
                                  << " not sent: a request is outstanding" << std::endl;
                    return false;
                }
            }

            // Update tracking BEFORE sending (prevents duplicate requests)
            m_last_sent_locator_hash = request_from;
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[SYNCED] Requesting headers from peer " << peer
                      << " (peer_height=" << peer_height
                      << ", locator=" << request_from.GetHex().substr(0, 16) << "...)" << std::endl;

        if (token) return RequestHeadersReserved(peer, request_from, *token);
        RequestHeaders(peer, request_from);
        return true;
    }

    // =========================================================================
    // IBD MODE: DEDUP LOGIC TO PREVENT REQUEST SPAM
    // =========================================================================

    std::optional<uint64_t> token;   // set only on the gated path: the reservation made before the push
    if (gated) {
        std::lock_guard<std::mutex> lock(cs_headers);
        token = ReserveGetHeadersIfIdleLocked(peer);
        if (!token) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] GETHEADERS to peer " << peer << " not sent: a request is outstanding" << std::endl;
            return false;
        }
    }

    int requested = m_headers_requested_height.load();

    // Already requested up to peer's height? Skip (unless forced).
    // Force is used when receiving INV for unknown blocks - we MUST request
    // headers even if our tracking says we already requested "enough".
    if (!force && peer_height <= requested) {
        return false;
    }

    // Calculate target (cap at requested + 2000 to limit pipeline depth)
    int expected_new_height = std::min(peer_height, requested + 2000);

    // Update tracking BEFORE sending request (prevents duplicate requests)
    m_headers_requested_height.store(expected_new_height);

    // Use last request hash if we have one, otherwise validated tip
    // m_last_request_hash moves after a received batch has been processed (it is set to the last stored hash, line ~4380, or the stored hash at the end height on the shared-history path), and is cleared on reset; queuing raw headers does not move it
    uint256 request_from;
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        request_from = m_last_request_hash.IsNull() ? hashBestHeader : m_last_request_hash;
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[IBD-SYNC] Requesting headers (requested=" << requested
                  << " -> " << expected_new_height << ", peer_height=" << peer_height
                  << ", locator=" << request_from.GetHex().substr(0, 16) << "...)" << std::endl;

    if (token) return RequestHeadersReserved(peer, request_from, *token);
    RequestHeaders(peer, request_from);
    return true;
}

void CHeadersManager::OnBlockActivated(const CBlockHeader& header, const uint256& hash,
                                       int indexHeight, const uint256& indexChainWork)
{
    std::lock_guard<std::mutex> lock(cs_headers);

    // The block index is the record of an activated block's height and chainwork.
    // A caller without a chainstate entry passes indexHeight < 0 or a null
    // indexChainWork and gets the parent-derived behaviour.
    const bool haveIndex = (indexHeight >= 0) && !indexChainWork.IsNull();

    // Check if we already have this header
    auto it = mapHeaders.find(hash);
    if (it != mapHeaders.end()) {
        // Recalculate chainwork if the parent is available. Headers stored from
        // a previous sync may have pprev=NULL (tiny chainwork) because their
        // parent wasn't in mapHeaders at the time.
        auto parentIt = mapHeaders.find(header.hashPrevBlock);
        if (parentIt != mapHeaders.end()) {
            uint256 newChainWork = CalculateChainWork(header, &parentIt->second);
            if (ChainWorkGreaterThan(newChainWork, it->second.chainWork)) {
                it->second.chainWork = newChainWork;
                SetEntryHeight(it->second, hash, parentIt->second.height + 1);
            }
        }
        // Monotone, from the block index: the stored chainwork never falls
        // below the index value, and the stored height is the index height.
        if (haveIndex) {
            if (ChainWorkGreaterThan(indexChainWork, it->second.chainWork)) {
                it->second.chainWork = indexChainWork;
            }
            if (it->second.height != indexHeight) {
                std::cout << "[HeadersManager] WARNING: OnBlockActivated height mismatch for "
                          << hash.GetHex().substr(0, 16) << ": stored " << it->second.height
                          << ", index " << indexHeight << "; corrected" << std::endl;
                SetEntryHeight(it->second, hash, indexHeight);
            }
        }
        UpdateBestHeader(hash);
        return;
    }

    // Find parent to determine height
    auto parentIt = mapHeaders.find(header.hashPrevBlock);
    int height = 1;  // Default for block 1 (parent is genesis at height 0)
    const HeaderWithChainWork* pprev = nullptr;

    if (parentIt != mapHeaders.end()) {
        pprev = &parentIt->second;
        height = pprev->height + 1;
    } else if (header.hashPrevBlock.IsNull()) {
        height = 0;  // Genesis block
    }

    // Chainwork and height: the block index when the caller has it, otherwise
    // the map parent (the fallback for callers without a chainstate). The map
    // parent can be absent when the block arrived as a body with no preceding
    // headers message (compact block); deriving the work from it then gives one
    // block's work and freezes the best header.
    uint256 chainWork;
    if (haveIndex) {
        height = indexHeight;
        chainWork = indexChainWork;
    } else {
        chainWork = CalculateChainWork(header, pprev);
    }

    // Store header. If it fails the admission rule nothing is stored and the
    // height index and best header are untouched.
    HeaderWithChainWork headerData(header, height);
    headerData.chainWork = chainWork;
    if (!AdmitHeader(hash, headerData, "OnBlockActivated")) {
        return;
    }

    // Add to height index
    AddToHeightIndex(hash, height);

    // Update best header
    UpdateBestHeader(hash);

    // Phase 6 PR6.1: chain_selector wiring (post-activation hook).
    // Idempotent on re-call (chain_selector handles dup as no-op).
    if (g_node_context.chain_selector) {
        (void)g_node_context.chain_selector->ProcessNewHeader(header);
    }
}

void CHeadersManager::BackfillActivatedAncestors(const CChainState& chainstate, const CBlockHeader& tipHeader)
{
    const uint256 parentHash = tipHeader.hashPrevBlock;
    if (parentHash.IsNull()) return;
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        if (mapHeaders.count(parentHash) > 0) return;   // the common case: nothing is missing
    }
    // cs_headers released: the index read takes cs_main alone.
    const std::vector<ActivatedAncestor> ancestors =
        chainstate.GetActivatedAncestors(parentHash, Consensus::MAX_REORG_DEPTH);
    std::lock_guard<std::mutex> lock(cs_headers);
    // Nearest first: the missing ones are those before the first entry the map already holds.
    size_t missing = 0;
    while (missing < ancestors.size() && mapHeaders.count(ancestors[missing].hash) == 0) ++missing;
    for (size_t k = missing; k-- > 0;) {
        const ActivatedAncestor& a = ancestors[k];
        // Height and chainwork: the block index when it has both, otherwise the map parent. This is the same rule
        // OnBlockActivated applies (its haveIndex test): a null index chainwork is never stored. The shape is
        // DERIVE, not skip: skipping the ancestor would leave a gap under a present header, which the invariant
        // stated on the declaration (headers_manager.h) forbids. Oldest first, so the parent of every ancestor
        // handled here is in the map already, EXCEPT for the oldest fetched ancestor when the run was capped at
        // the reorg depth and no fetched ancestor was present. If the index values are missing there and the map
        // holds no parent, nothing can anchor the height or the work: stop (the refusal shape: nothing nearer is
        // inserted), never store a made-up height or a work computed without a parent. A null parent hash
        // (genesis) with missing index values is the same case: no map parent exists, so it also stops.
        int height = a.height;
        uint256 chainWork = a.chainWork;
        if (!(a.height >= 0 && !a.chainWork.IsNull())) {
            auto parentIt = mapHeaders.find(a.header.hashPrevBlock);
            if (parentIt == mapHeaders.end()) break;
            const HeaderWithChainWork* pprev = &parentIt->second;
            height = pprev->height + 1;
            chainWork = CalculateChainWork(a.header, pprev);
        }
        HeaderWithChainWork headerData(a.header, height);
        headerData.chainWork = chainWork;
        if (!AdmitHeader(a.hash, headerData, "OnBlockActivated.backfill")) break;
        AddToHeightIndex(a.hash, height);
        if (g_node_context.chain_selector) {
            (void)g_node_context.chain_selector->ProcessNewHeader(a.header);
        }
    }
}

void CHeadersManager::BulkLoadHeaders(const std::vector<ActiveChainHeader>& chain)
{
    std::lock_guard<std::mutex> lock(cs_headers);

    // Reserve nothing — std::map doesn't support reserve, but this is still
    // orders of magnitude faster than OnBlockActivated per-block because we
    // skip logging, chain work comparison, and fork detection.

    const HeaderWithChainWork* pprev = nullptr;
    const ActiveChainHeader* lastLoaded = nullptr;
    size_t admitted = 0;

    // P2P-16 F2: values, not pointers. These used to be CBlockIndex* that the
    // caller walked from GetTip() with cs_main RELEASED and this function then
    // dereferenced under cs_headers — the released-pointer shape, in the very TU
    // the P2P-16 guard watches. CChainState::GetActiveChainHeaders() now does
    // the walk under cs_main and hands over copies.
    for (const ActiveChainHeader& entry : chain) {
        const uint256& hash = entry.hash;
        const CBlockHeader& header = entry.header;
        int height = entry.height;

        // Calculate chain work from parent
        uint256 chainWork = CalculateChainWork(header, pprev);

        // Insert directly — no duplicate check needed (chain is linear).
        // A persisted active-chain header that fails the admission rule can
        // only be a block activated before the rule existed. Stop the replay
        // there (its descendants would link to it), so the header chain ends at
        // the last admitted header, and say so loudly.
        HeaderWithChainWork headerData(header, height);
        headerData.chainWork = chainWork;
        if (!AdmitHeader(hash, headerData, "BulkLoadHeaders")) {
            std::cerr << "[HeadersManager] CRITICAL: the persisted active chain holds a header"
                      << " that fails the fixed-nBits rule at height " << height
                      << " (" << hash.GetHex().substr(0, 16) << "...): header chain loaded only"
                      << " to height " << (lastLoaded ? lastLoaded->height : -1)
                      << ". This datadir activated a block that fails the header rule;"
                      << " it needs operator recovery." << std::endl;
            break;
        }
        lastLoaded = &entry;
        ++admitted;

        // Height index for peer serving
        mapHeightIndex[height].insert(hash);

        // Track pointer for next iteration's chain work calculation
        pprev = &mapHeaders[hash];

        // Phase 6 PR6.1 (v1.5 fix-up 2026-04-27 per Cursor "fix or document"):
        // BulkLoadHeaders is the chain-replay path called at startup from
        // CChainState's existing block index. chain_selector's mapBlockIndex
        // is populated by CChainState's own AddBlockIndex during the same
        // startup, so calling ProcessNewHeader here would be redundant
        // (idempotent on chain_selector's side, but a wasted lookup per
        // block). Intentionally NOT wired. If CChainState init order ever
        // changes such that BulkLoadHeaders runs BEFORE chain_selector's
        // own population, add the wiring here.
    }

    // Set best header to the tip: the LAST ADMITTED header, not chain.back().
    if (lastLoaded != nullptr) {
        const ActiveChainHeader& tip = *lastLoaded;
        hashBestHeader = tip.hash;
        nBestHeight = tip.height;
        InvalidateBestChainCache();
    }

    // Report the count ADMITTED, not the count offered.
    const bool complete = (admitted == chain.size());
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "  [" << (complete ? "OK" : "INCOMPLETE") << "] Bulk-loaded " << admitted
                  << (complete ? std::string() : " of " + std::to_string(chain.size()))
                  << " headers (height 0 to " << nBestHeight << ")"
                  << (complete ? "" : ": incomplete, stopped at the first header that fails the fixed-nBits rule")
                  << std::endl;
}

// P2P-16 helper. The heights a locator walk visits, given a start height.
//
// SINGLE SOURCE OF TRUTH for the step schedule: the caller uses this to decide
// which heights to resolve from the chainstate (by value, under cs_main), and
// GetLocatorImpl walks the same schedule and looks the answers up by height. If
// these two ever disagreed, the Impl would silently fall back to a null hash, so
// they are deliberately not two copies of the same loop.
//
// The cap is 64, not the locator's 32. The Impl's 32 is a cap on ENTRIES, and a
// height that resolves to nothing adds no entry while still consuming a step, so
// the number of heights VISITED can exceed the number of entries.
//
// Why 64 is enough, corrected: this used to say "doubling reaches genesis from
// height 10^7 in ~34 steps". The count is about right, the REASON was wrong -
// [measured] a start of 10^7 yields 33 heights and stops at 1611384, having
// never reached genesis. The schedule terminates because the doubling
// OVERSHOOTS zero, not because it arrives at it. The conclusion survives the
// correction: ~33 heights worst case against a cap of 64 is a comfortable
// superset, and this stays a bounded pre-resolve.
// Forward declaration: ResolveChainstateHashes below calls this, and the
// definition sits further down next to GetLocator, where the walk it mirrors
// lives. Declaring rather than reordering keeps the schedule and the walk
// adjacent in the file.
static std::vector<int> LocatorHeightPattern(int startHeight);

int CHeadersManager::BestHeaderHeightLocked() const
{
    // Caller holds cs_headers. Extracted from GetLocatorImpl so the two P2P-16
    // call sites and the Impl agree on what "headers height" means instead of
    // each re-deriving it.
    if (hashBestHeader.IsNull()) return 0;
    auto it = mapHeaders.find(hashBestHeader);
    return (it != mapHeaders.end()) ? it->second.height : 0;
}

std::map<int, uint256> CHeadersManager::ResolveChainstateHashes(int headersHeight,
                                                                int* chainstateHeightOut) const
{
    // P2P-16. ONE cs_main acquisition (inside ResolveLocatorHashes), values out.
    // Only the heights the locator walk can actually reach at or below the
    // chainstate tip are asked for — above that the walk uses headers-manager
    // data, which is safe under cs_headers.
    std::map<int, uint256> resolved;

    // ONE cs_main acquisition, and now the comment is true. This used to probe
    // for the tip height, release, then resolve — TWO acquisitions, with the tip
    // free to move in between, under a comment claiming they were coherent. That
    // is the same false-invariant defect as the dropped-entry bug this row fixed,
    // one level down, and it was caught by the same reviewer for the same reason.
    //
    // The schedule is passed IN so the chainstate stays ignorant of locator
    // semantics while the resolver and the walk keep exactly one definition of
    // which heights matter.
    std::vector<int> heights;
    int tipHeight = 0;
    const std::vector<uint256> hashes =
        g_chainstate.ResolveLocatorHashes(headersHeight, &LocatorHeightPattern, heights, tipHeight);

    // F3: the RESOLVER distinguishes -1 (no tip at all) from 0 (a genesis-only
    // chain, which is a real chain whose genesis entry must still reach the
    // locator). Collapsing the two is how a height-0 chainstate silently
    // produced an empty locator.
    //
    // ⚠️ THIS LINE RE-COLLAPSES THEM, deliberately and only here: the locator
    // API downstream speaks in heights where 0 is the floor, so "no tip" is
    // reported to it as height 0. The distinction is preserved where it matters
    // (inside ResolveLocatorHashes, which returns -1 and an empty vector, so a
    // no-tip chainstate contributes NO entries rather than a bogus genesis
    // entry). This remap is the wrapper's own behaviour, not the resolver's, and
    // p2p16_wrapper_agrees_with_one_resolver_snapshot pins it.
    if (chainstateHeightOut) *chainstateHeightOut = (tipHeight < 0) ? 0 : tipHeight;

    // Contract check, kept: mismatched vectors would attribute hashes to the
    // WRONG heights, which is worse than an empty locator.
    if (hashes.size() != heights.size()) {
        std::cerr << "[HeadersManager] WARN: ResolveLocatorHashes returned "
                  << hashes.size() << " hashes for " << heights.size()
                  << " heights — contract violated, locator degraded to empty"
                  << " rather than risk mis-attributing hashes (P2P-16)" << std::endl;
        return resolved;
    }

    for (size_t k = 0; k < heights.size(); ++k) {
        if (!hashes[k].IsNull()) resolved[heights[k]] = hashes[k];
    }
    return resolved;
}

static std::vector<int> LocatorHeightPattern(int startHeight)
{
    std::vector<int> heights;
    // startHeight == 0 is a real chain (genesis only) and must still yield the
    // genesis entry — external review, PR #194. Only a NEGATIVE start is empty.
    if (startHeight < 0) return heights;

    // ⚠️ GENESIS IS ALMOST NEVER EMITTED, and the 64-entry cap is not what stops
    // it. [censused, every start 0..200000 against this exact loop] genesis is
    // emitted if and only if
    //     startHeight <= 10   OR   startHeight == 8 + 2^m  (m >= 2)
    // i.e. exactly {0..10} and {12, 16, 24, 40, 72, 136, 264, 520, 1032, 2056,
    // 4104, 8200, 16392, 32776, 65544, 131080, ...}. 27 values below 200000.
    // Ten unit steps land on startHeight-10, after which the step doubles
    // (2,4,8,...), so 0 is hit only when startHeight-10 is one less than a power
    // of two; otherwise `height` skips past 0, goes negative, and the loop exits
    // on `height >= 0` having never emitted it. Oldest entry by start: 11->1,
    // 13->1, 25->1, 100->28, 1000->480, 250000->118920, 10^7->1611384. The cap
    // is never reached (33 entries at 10^7), so it is not the cause.
    //
    // ⚠️ AN EARLIER VERSION OF THIS COMMENT SAID "if and only if startHeight <=
    // 10". That was FALSE - 12 reaches genesis - and it was false because it was
    // read off a SAMPLE {0,1,5,10,11,13,25,100,1000,250000,10^7} that happened
    // to skip 12. The set above is a census. A boundary is not a measurement
    // until every value on both sides of it has been checked.
    //
    // Consequence: a peer whose fork point lies BELOW the oldest entry cannot
    // find a common ancestor from this locator. Bitcoin Core's locator always
    // terminates at genesis for exactly that reason.
    //
    // NOT introduced by PR #194 and deliberately NOT changed by it: origin/main's
    // GetLocatorImpl runs a structurally identical loop (same `while (height >= 0)`,
    // same `if (height == 0) break;`, same doubling), so this is pre-existing
    // wire behaviour, not a regression from the P2P-16 refactor. Appending
    // genesis would change what every locator this node emits puts on the wire.
    // That belongs in its own change with its own review — not folded into a
    // lock-order fix.

    int height = startHeight;
    int step = 1;
    int nStep = 0;
    while (height >= 0) {
        heights.push_back(height);
        if (height == 0) break;
        if (nStep >= 10) step *= 2;
        height -= step;
        nStep++;
        if (heights.size() >= 64) break;
    }
    return heights;
}

namespace hdrtest {
std::vector<int> LocatorHeightPatternForTest(int startHeight)
{
    return LocatorHeightPattern(startHeight);
}
}  // namespace hdrtest

std::vector<uint256> CHeadersManager::GetLocator(const uint256& hashTip)
{
    // DEADLOCK FIX: Get chainstate tip BEFORE acquiring cs_headers
    // to avoid cs_headers/cs_main lock order inversion.
    //
    // ⚠️ RATIONALE CORRECTED BY P2P-14/15. This used to read "(OnBlockActivated
    // holds cs_main and wants cs_headers; GetLocatorImpl would hold cs_headers
    // and want cs_main via GetTip)". The first half is NO LONGER TRUE —
    // OnBlockActivated now runs with cs_main released, which is the entire point
    // of that change. Left uncorrected it would be a stale safety rationale
    // justifying live code: exactly the shape this mission excavated 100 lines
    // above (the "cs_main is already held" comment at the GetBlockIndex deref).
    //
    // The pre-fetch is still CORRECT and still wanted, for the surviving half:
    // GetLocatorImpl holds cs_headers, and calling GetTip() under it would hand
    // out a CBlockIndex* across a cs_main release; the nested acquisition itself
    // is permitted (FORWARD = cs_headers -> cs_main).
    //
    // ✅ RESIDUAL NOW FIXED (register P2P-16). This block used to read "RESIDUAL,
    // NOT FIXED HERE" and describe the walk below dereferencing a released
    // CBlockIndex*. Both external cross-family seats on the merged P2P-14/15 diff
    // independently rated that reachable TODAY — an inbound peer drives locator
    // construction while the header thread can evict the index — so it is fixed
    // rather than left disclosed. A comment saying "not audited-safe" is not a
    // mitigation; it is a note that the defect is known.
    //
    // The fix is values, not a wider lock: the hazard is a CBlockIndex* outliving
    // its cs_main release (the nested acquisition itself is the permitted FORWARD
    // direction, FORWARD = cs_headers -> cs_main), so the DATA leaves the lock
    // instead of the pointer. See ResolveChainstateHashes() above.
    //
    // STILL TRUE, and still LP10 A-5's: the ~205-site released-pointer CLASS
    // (see the pointer-API census), whose root
    // cause is upstream — runtime eviction exists only because nMinimumChainWork
    // was zeroed. A-5 removes the trigger; this row removed one live instance.
    // P2P-16: resolve the chainstate side to VALUES before cs_headers is taken.
    // The height we start from is max(chainstate, headers), and the headers half
    // needs cs_headers — so read it in its own short scope, release, then do the
    // one cs_main resolve, then take cs_headers for the real work. At no point
    // is cs_main held under cs_headers, which is the constraint P2P-14/15 left.
    int headersHeight = 0;
    {
        std::lock_guard<std::mutex> peek(cs_headers);
        headersHeight = BestHeaderHeightLocked();
    }

    // ONE snapshot: the start, the chainstate height and the hashes are captured
    // together and threaded through as a coherent triple. GetLocatorImpl must NOT
    // re-derive any of them — see the banner there (external review, PR #194).
    int chainstateHeight = 0;
    const std::map<int, uint256> chainstateHashes =
        ResolveChainstateHashes(headersHeight, &chainstateHeight);
    const int startHeight = std::max(chainstateHeight, headersHeight);

    std::lock_guard<std::mutex> lock(cs_headers);
    return GetLocatorImpl(hashTip, startHeight, chainstateHashes, chainstateHeight);
}

std::vector<uint256> CHeadersManager::GetLocatorImpl(const uint256& hashTip,
                                                     int startHeight,
                                                     const std::map<int, uint256>& chainstateHashes,
                                                     int chainstateHeight) const
{
    // NOTE: Caller MUST hold cs_headers lock
    // This is the implementation of GetLocator without lock acquisition.
    //
    // hashTip IS INTENTIONALLY UNUSED, and removing it would be the wrong fix.
    // BUG #178 (Part 2) made the locator ALWAYS exponential and never rooted at
    // a caller-supplied hash: rooting it there meant a peer that does not have
    // that hash falls back to genesis instead of finding the fork point. The
    // caller-supplied start still takes effect — RequestHeaders PREPENDS it to
    // the finished locator (see the prepend just after the GetLocator call), so
    // the peer tries it first and keeps the exponential tail as fallback. The
    // parameter is kept so that call path reads coherently end to end.
    // Used by internal functions that already hold the lock to avoid deadlock.
    //
    // DEADLOCK FIX: the chainstate data must be obtained BEFORE acquiring
    // cs_headers to avoid lock order inversion with cs_main. P2P-16: it is now
    // obtained as VALUES (height->hash), so there is nothing here whose target
    // can be freed while this runs.

    // Says to the compiler what the comment above says to the reader, and
    // silences -Wunused-parameter without removing a parameter the caller
    // path still needs to read coherently.
    (void)hashTip;

    std::vector<uint256> locator;
    locator.reserve(NetProtocol::MAX_LOCATOR_HASHES);  // Pre-allocate for efficiency

    // BUG #150 FIX (Part 3): Build locator from MAX(chainstate, headers_manager)
    //
    // Problem: If we build locator ONLY from chainstate and headers_manager has
    // more headers, we'll keep re-requesting the same headers we already have.
    //
    // Solution:
    // 1. Start from MAX(chainstate height, headers_manager best header height)
    // 2. For heights <= chainstate: use chainstate hashes (verified fork-safe)
    // 3. For heights > chainstate: use headers_manager best chain hashes
    //
    // This ensures we don't re-request headers while maintaining fork safety.
    //
    // ⚠️ QUALIFIED (external review F5). That "don't re-request" property holds
    // for the locator GetLocator() builds fresh. It does NOT hold for the
    // continuation send inside ProcessHeaders, which passes a start captured
    // before its batch was processed and so CAN re-request up to a batch per
    // round during headers-first IBD. See the note at that call site; the
    // deferred-send fix is a follow-up PR, not this one.
    // Note: chainstateHashes and chainstateHeight are resolved BY VALUE before
    // the cs_headers lock (P2P-16) — no chainstate pointer survives into here.

    // Get headers_manager's best header height
    // ⛔ DO NOT RE-DERIVE THE START HERE. External review, PR #194, convergent
    // HIGH: this used to recompute headersHeight under cs_headers and walk its
    // own loop from max(chainstateHeight, that). The caller had already resolved
    // chainstateHashes against the start it PEEKED a moment earlier, so whenever
    // the header height advanced in between — which is every advancing batch
    // during IBD — the two walks visited different heights, every lookup below
    // the chainstate tip missed, and locator entries were SILENTLY DROPPED.
    //
    // The start is now captured ONCE by the caller and threaded in, and the walk
    // below iterates the SAME LocatorHeightPattern() used to build the map. One
    // walk, one source of truth. That is what the helper's own comment claimed
    // and what this function then quietly violated across the lock boundary.

    // Start from the HIGHER of the two (the caller resolved that as startHeight).
    //
    // ⚠️ The "to avoid re-requesting headers" half of this line was removed
    // because it is FALSE at one of the two call sites. It holds for the locator
    // GetLocator() builds fresh. It does NOT hold for the continuation send in
    // ProcessHeaders, which passes a start captured BEFORE its batch was
    // processed - see the KNOWN COST note at that call site. Leaving the claim
    // here made the code assert the opposite of the note two hundred lines up.
    for (int height : LocatorHeightPattern(startHeight)) {
        uint256 hashAtHeight;

        if (height <= chainstateHeight) {
            // P2P-16: resolved BY VALUE under cs_main before this lock was taken.
            // A miss behaves exactly as GetAncestor() returning nullptr did.
            auto it = chainstateHashes.find(height);
            if (it != chainstateHashes.end()) {
                hashAtHeight = it->second;
            }
        } else {
            hashAtHeight = GetBestChainHashAtHeight(height);
        }

        if (!hashAtHeight.IsNull()) {
            locator.push_back(hashAtHeight);
            // NETH-1 R2e: stop one short of the wire bound; RequestHeaders may prepend
            // hashStart, so the sent locator is at most MAX_LOCATOR_HASHES.
            if (locator.size() >= NetProtocol::LOCATOR_BUILDER_MAX_HASHES) break;
        }
    }

    {
        if (!locator.empty()) {
            return locator;
        }
    }

    // Fallback: fresh node with no chainstate and no headers
    // Return empty locator - peer will send headers from genesis
    return locator;
}

// ============================================================================
// Public API: State Queries
// ============================================================================

bool CHeadersManager::IsSyncing() const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    // Check if any peer is actively syncing
    for (const auto& pair : mapPeerStates) {
        if (pair.second.syncing) {
            return true;
        }
    }

    return false;
}

double CHeadersManager::GetSyncProgress() const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    if (mapPeerStates.empty()) {
        return 0.0;
    }

    // Find highest claimed height from peers
    int maxPeerHeight = nBestHeight;
    for (const auto& pair : mapPeerStates) {
        if (pair.second.nSyncHeight > maxPeerHeight) {
            maxPeerHeight = pair.second.nSyncHeight;
        }
    }

    if (maxPeerHeight <= 0) {
        return 0.0;
    }

    return static_cast<double>(nBestHeight) / static_cast<double>(maxPeerHeight);
}

const CBlockHeader* CHeadersManager::GetBestHeader() const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    if (hashBestHeader.IsNull()) {
        return nullptr;
    }

    auto it = mapHeaders.find(hashBestHeader);
    if (it == mapHeaders.end()) {
        return nullptr;
    }

    return &it->second.header;
}

uint256 CHeadersManager::GetBestHeaderHash() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return hashBestHeader;
}

int CHeadersManager::GetBestHeight() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return nBestHeight;
}

CHeadersManager::SyncSnapshot CHeadersManager::GetSyncSnapshot() const
{
    // Phase 10 PR10.2: atomic snapshot under a SINGLE cs_headers acquisition.
    // Eliminates Phase 9 PR9.6-RT-MEDIUM-2 (a) multi-lock tip-skew race.
    //
    // Body composes the same logic as GetSyncProgress() + GetBestHeight()
    // + GetBestHeaderHash() but reads all three protected fields once
    // under the lock. No new state is added; the lock-acquisition pattern
    // matches the existing three getters (same mutex, same scope) — no
    // new lock-ordering interaction with other subsystems.
    std::lock_guard<std::mutex> lock(cs_headers);

    SyncSnapshot snap;
    snap.best_height = nBestHeight;
    snap.best_hash = hashBestHeader;

    // Progress: walk peer states for max claimed height, divide by ours.
    if (mapPeerStates.empty()) {
        snap.progress = 0.0;
    } else {
        int maxPeerHeight = nBestHeight;
        for (const auto& pair : mapPeerStates) {
            if (pair.second.nSyncHeight > maxPeerHeight) {
                maxPeerHeight = pair.second.nSyncHeight;
            }
        }
        snap.progress = (maxPeerHeight <= 0)
            ? 0.0
            : static_cast<double>(nBestHeight) / static_cast<double>(maxPeerHeight);
    }

    return snap;
}

uint256 CHeadersManager::GetBestHash() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    // PR5.2.B: walk setChainTips for max-work tip. setChainTips is small
    // (typically O(1) tips, with rare O(N) during fork events); per-tip
    // mapHeaders lookup is O(1). Net O(K) where K = tip count.
    uint256 bestHash;
    uint256 bestWork;
    for (const auto& tipHash : setChainTips) {
        auto it = mapHeaders.find(tipHash);
        if (it == mapHeaders.end()) continue;
        if (bestHash.IsNull() || ChainWorkGreaterThan(it->second.chainWork, bestWork)) {
            bestHash = tipHash;
            bestWork = it->second.chainWork;
        }
    }
    return bestHash;
}

uint256 CHeadersManager::GetBestHeaderChainWork() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    uint256 bestWork;
    for (const auto& tipHash : setChainTips) {
        auto it = mapHeaders.find(tipHash);
        if (it == mapHeaders.end()) continue;
        if (bestWork.IsNull() || ChainWorkGreaterThan(it->second.chainWork, bestWork)) {
            bestWork = it->second.chainWork;
        }
    }
    return bestWork;
}

std::vector<CHeadersManager::HeaderTipInfo> CHeadersManager::GetCompetingHeaderTips() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    std::vector<HeaderTipInfo> out;
    out.reserve(setChainTips.size());
    for (const auto& tipHash : setChainTips) {
        auto it = mapHeaders.find(tipHash);
        if (it == mapHeaders.end()) continue;
        out.push_back({tipHash, it->second.height, it->second.chainWork});
    }
    return out;
}

bool CHeadersManager::GetChainBreak(int& height, uint256& missing_parent) const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    if (m_chainBreakHeight < 0) return false;
    height = m_chainBreakHeight;
    missing_parent = m_chainBreakMissing;
    return true;
}

void CHeadersManager::ClearPendingSync(const char* why)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    ClearPendingSyncLocked(why);
}

CHeadersManager::GapRecoveryResult CHeadersManager::RecoverHeaderGap(NodeId peer, const uint256& hashStart)
{
    uint64_t token;
    uint256 missing;
    bool memo_erased = false;
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        // The one limiter rule: a request to this peer outstanding for at most HEADERS_RESPONSE_TIME_SECS refuses, and a
        // refusal touches nothing (no pending-state clear, no memo work, no reply count).
        const std::optional<uint64_t> reserved = ReserveGetHeadersIfIdleLocked(peer);
        if (!reserved) return GapRecoveryResult::DEFERRED;
        token = *reserved;
        ClearPendingSyncLocked("header gap");
        if (m_chainBreakHeight >= 0) {
            missing = m_chainBreakMissing;
            memo_erased = m_rejectedHashes.erase(missing) > 0;
            m_unscoredRefusedHashes.erase(missing);   // a subset of the list above: erased with it
        }
        m_gapRecoveryPeer = peer;
        m_gapAwaitingReply = true;
    }
    if (memo_erased) {
        // HOSTLOOP-LOG
        std::cout << "[HeadersManager] header gap recovery: the missing parent " << missing.GetHex().substr(0, 16)
                  << " was in the rejected-header memo and is erased, peer=" << peer << std::endl;
    }
    if (!RequestHeadersReserved(peer, hashStart, token)) {
        std::lock_guard<std::mutex> lock(cs_headers);
        m_gapAwaitingReply = false;
        return GapRecoveryResult::PUSH_FAILED;
    }
    return GapRecoveryResult::SENT;
}

int CHeadersManager::GapRecoveryConnectedReplies() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return m_gapConnectedReplies;
}

void CHeadersManager::ResetGapRecoveryReplies()
{
    std::lock_guard<std::mutex> lock(cs_headers);
    m_gapConnectedReplies = 0;
    m_gapAwaitingReply = false;
}

void CHeadersManager::NoteConnectingReplyLocked(NodeId peer)
{
    if (m_gapAwaitingReply && peer == m_gapRecoveryPeer) {
        m_gapAwaitingReply = false;
        ++m_gapConnectedReplies;
    }
}

void CHeadersManager::ClearPendingSyncLocked(const char* why)
{

    // Bug #195 FIX: Clear request tracking state when switching peers after a stall.
    // This allows the next SyncHeadersFromPeer() call to:
    // 1. Use hashBestHeader (our validated tip) instead of stale m_last_request_hash
    // 2. Pass the dedup check (m_last_sent_locator_hash won't match the new locator)
    // (The per-peer GETHEADERS entries are unaffected: they track what is outstanding to each peer.)

    // HOSTLOOP C1: prints on a default run, at most once per 60 s, and only when a request was pending.
    const auto clearNow = std::chrono::steady_clock::now();
    const bool somethingPending = !m_last_request_hash.IsNull() || !m_last_sent_locator_hash.IsNull();
    if (somethingPending && (!m_clearPendingLogged ||
        std::chrono::duration_cast<std::chrono::seconds>(clearNow - m_clearPendingLogTime).count() >= 60)) {
        // HOSTLOOP-LOG
        std::cout << "[HeadersManager] pending header request cleared: why=" << (why ? why : "unspecified")
                  << " best=" << nBestHeight << " last_request="
                  << (m_last_request_hash.IsNull() ? std::string("none") : m_last_request_hash.GetHex().substr(0, 16))
                  << std::endl;
        m_clearPendingLogged = true;
        m_clearPendingLogTime = clearNow;
    }

    m_last_request_hash = uint256();
    m_last_sent_locator_hash = uint256();
}

bool CHeadersManager::GetHeader(const uint256& hash, CBlockHeader& header) const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    auto it = mapHeaders.find(hash);
    if (it == mapHeaders.end()) {
        return false;
    }

    header = it->second.header;
    return true;
}

bool CHeadersManager::HaveHeader(const uint256& hash) const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return mapHeaders.find(hash) != mapHeaders.end();
}

int CHeadersManager::GetHeightForHash(const uint256& hash) const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    auto it = mapHeaders.find(hash);
    if (it != mapHeaders.end()) {
        return it->second.height;
    }
    return -1;  // Not found
}

std::vector<uint256> CHeadersManager::GetHeadersAtHeight(int height) const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    std::vector<uint256> result;

    auto it = mapHeightIndex.find(height);
    if (it != mapHeightIndex.end()) {
        result.insert(result.end(), it->second.begin(), it->second.end());
    }

    // P5-LOW FIX: Return without std::move to allow RVO
    return result;
}

uint256 CHeadersManager::GetRandomXHashAtHeight(int height) const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    // Bug #150 Fix: Use fork-safe lookup that follows best-work chain
    // Previously used *heightIt->second.begin() which selected by hash order,
    // NOT by chain work. This caused wrong block downloads during forks.
    return GetBestChainHashAtHeight(height);
}

// ============================================================================
// Public API: Peer Management
// ============================================================================

void CHeadersManager::OnPeerConnected(NodeId peer)
{
    std::lock_guard<std::mutex> lock(cs_headers);

    mapPeerStates[peer] = PeerSyncState();

}

void CHeadersManager::OnPeerDisconnected(NodeId peer)
{
    std::lock_guard<std::mutex> lock(cs_headers);

    mapPeerStates.erase(peer);
    mapPeerStartHeight.erase(peer);  // BUG #62: Clean up peer height tracking
    // Erase-by-key is CORRECT and DELIBERATE here: on disconnect we want to drop
    // whatever session currently exists for this NodeId, regardless of identity.
    // This is the one site where the A-1 compare-and-erase would be WRONG.
    mapHeadersSyncStates.erase(peer);  // Clean up DoS protection state
    m_peerHeaderRate.erase(peer);  // Phase 6 PR6.1 fix-up (subagent v1.5+ BLOCKER): prevent monotonic
                                   // memory leak under Bitcoin-level peer churn
    m_getHeadersOutstanding.erase(peer);  // POLLGAP P1: by key; a push that succeeds after this leaves no entry
}

void CHeadersManager::SetPeerStartHeight(NodeId peer, int height)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    mapPeerStartHeight[peer] = height;
}

int CHeadersManager::GetPeerStartHeight(NodeId peer) const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    auto it = mapPeerStartHeight.find(peer);
    return (it != mapPeerStartHeight.end()) ? it->second : 0;
}

bool CHeadersManager::ShouldFetchHeaders(NodeId peer) const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    auto it = mapPeerStates.find(peer);
    if (it == mapPeerStates.end()) {
        return false;
    }

    // Rate limiting: Don't request more than once per 30 seconds
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - it->second.lastUpdate);

    return elapsed.count() >= 30;
}

void CHeadersManager::UpdatePeerState(NodeId peer, const uint256& hash, int height)
{
    // BUG #35 FIX: Do NOT lock here - ProcessHeaders already holds cs_headers
    // Locking again causes deadlock since std::mutex is not recursive
    // NOTE: This function is ONLY called from ProcessHeaders which holds the lock

    auto it = mapPeerStates.find(peer);
    if (it == mapPeerStates.end()) {
        mapPeerStates[peer] = PeerSyncState();
        it = mapPeerStates.find(peer);
    }

    it->second.hashLastHeader = hash;
    it->second.nSyncHeight = height;
    it->second.lastUpdate = std::chrono::steady_clock::now();
    it->second.syncing = true;
}

// ============================================================================
// Public API: Diagnostics
// ============================================================================

size_t CHeadersManager::GetHeaderCount() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return mapHeaders.size();
}

size_t CHeadersManager::GetMemoryUsage() const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    // Rough estimate: 80 bytes per header + overhead
    return mapHeaders.size() * 128;  // Conservative estimate
}

void CHeadersManager::Clear()
{
    std::lock_guard<std::mutex> lock(cs_headers);

    mapHeaders.clear();
    m_anc_chain.clear();
    mapHeightIndex.clear();
    mapPeerStates.clear();
    hashBestHeader = uint256();
    nBestHeight = -1;
    setChainTips.clear();
    m_chainTipsLastSeen.clear();  // Phase 6 PR6.2: keep TTL map in sync with setChainTips
    // PR5.2.B: m_chainTipsTracker retired; setChainTips.clear() above is sufficient.
    InvalidateBestChainCache();

    // Clear rejected hashes on full reset
    m_rejectedHashes.clear();
    m_unscoredRefusedHashes.clear();   // a subset of the list above: cleared with it
    m_refusedChildren.clear();

    // Reset request tracking state (critical for resync after fork)
    m_headers_requested_height.store(0);
    m_last_request_hash = uint256();
}

void CHeadersManager::ClearAboveHeight(int keepHeight, const uint256& preferredHash)
{
    std::lock_guard<std::mutex> lock(cs_headers);

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Clearing headers above height " << keepHeight << std::endl;

    // Collect hashes to remove (heights > keepHeight)
    std::vector<uint256> hashesToRemove;
    for (auto it = mapHeightIndex.begin(); it != mapHeightIndex.end(); ) {
        if (it->first > keepHeight) {
            // Add all hashes at this height to removal list
            for (const auto& hash : it->second) {
                hashesToRemove.push_back(hash);
            }
            it = mapHeightIndex.erase(it);
        } else {
            ++it;
        }
    }

    // Remove headers from mapHeaders
    for (const auto& hash : hashesToRemove) {
        mapHeaders.erase(hash);
        m_anc_chain.clear();
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Removed " << hashesToRemove.size() << " headers above height " << keepHeight << std::endl;

    // Find the new best header at or below keepHeight
    hashBestHeader = uint256();
    nBestHeight = -1;

    // Look for the header at keepHeight (should be the fork point)
    auto heightIt = mapHeightIndex.find(keepHeight);
    if (heightIt != mapHeightIndex.end() && !heightIt->second.empty()) {
        // BUG #194 FIX: If preferredHash is provided and exists at this height, use it
        // This ensures we select the header matching chainstate, not arbitrary hash order
        if (!preferredHash.IsNull() && heightIt->second.count(preferredHash) > 0) {
            hashBestHeader = preferredHash;
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] Using preferred hash (chainstate match) at height " << keepHeight << std::endl;
        } else {
            // Fall back to first hash (original behavior)
            hashBestHeader = *heightIt->second.begin();
            if (heightIt->second.size() > 1 && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[HeadersManager] WARNING: Multiple headers at height " << keepHeight
                          << ", selecting " << hashBestHeader.GetHex().substr(0, 16) << "... (no preferred hash provided)" << std::endl;
            }
        }
        nBestHeight = keepHeight;
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] New best header at height " << nBestHeight
                      << " hash=" << hashBestHeader.GetHex().substr(0, 16) << "..." << std::endl;
    } else {
        // Fall back to finding the highest header below keepHeight
        for (auto it = mapHeightIndex.rbegin(); it != mapHeightIndex.rend(); ++it) {
            if (it->first <= keepHeight && !it->second.empty()) {
                hashBestHeader = *it->second.begin();
                nBestHeight = it->first;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[HeadersManager] Best header found at height " << nBestHeight << std::endl;
                break;
            }
        }
    }

    // Clear chain tips and rebuild with just the best header
    // PR5.2.B: m_chainTipsTracker retired; setChainTips alone is canonical.
    setChainTips.clear();
    m_chainTipsLastSeen.clear();  // Phase 6 PR6.2: keep TTL map in sync
    if (!hashBestHeader.IsNull()) {
        setChainTips.insert(hashBestHeader);
        const int64_t now_sec = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        m_chainTipsLastSeen[hashBestHeader] = now_sec;  // Phase 6 PR6.2: stamp the rebuilt tip
    }

    // Invalidate cache
    InvalidateBestChainCache();

    // Reset request tracking to continue from the new best header
    // Note: Do NOT reserve a per-peer GETHEADERS entry here - this is initialization, not an active request
    m_headers_requested_height.store(nBestHeight);
    m_last_request_hash = hashBestHeader;

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Headers pruned to height " << nBestHeight
                  << ", mapHeaders.size=" << mapHeaders.size() << std::endl;
}

// ============================================================================
// Bug #150 Fix: Fork Management API
// ============================================================================

bool CHeadersManager::HasCompetingForks() const
{
    // PR5.2.B: setChainTips.size() > 1 ⇔ competing tips exist.
    std::lock_guard<std::mutex> lock(cs_headers);
    return setChainTips.size() > 1;
}

size_t CHeadersManager::GetForkCount() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return setChainTips.size();
}

std::string CHeadersManager::GetForkDebugInfo() const
{
    // PR5.2.B: format from setChainTips + mapHeaders rather than the
    // retired m_chainTipsTracker. Same data, different source of truth.
    std::lock_guard<std::mutex> lock(cs_headers);
    std::string out = "Tips (" + std::to_string(setChainTips.size()) + "):\n";
    for (const auto& tipHash : setChainTips) {
        auto it = mapHeaders.find(tipHash);
        if (it == mapHeaders.end()) continue;
        out += "  hash=" + tipHash.GetHex().substr(0, 16) + "...";
        out += " height=" + std::to_string(it->second.height);
        out += " work=" + it->second.chainWork.GetHex().substr(0, 16) + "...\n";
    }
    return out;
}

bool CHeadersManager::GetParentHash(const uint256& hash, uint256& parentHash) const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    auto it = mapHeaders.find(hash);
    if (it == mapHeaders.end()) {
        return false;
    }

    parentHash = it->second.hashPrevBlock;
    return !parentHash.IsNull();
}

bool CHeadersManager::BuildForkAncestryHashes(const uint256& tipHash, int32_t forkPointHeight,
                                               std::map<int32_t, uint256>& ancestryHashes) const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    ancestryHashes.clear();

    // Walk from tip back to fork point
    uint256 currentHash = tipHash;

    while (!currentHash.IsNull()) {
        auto it = mapHeaders.find(currentHash);
        if (it == mapHeaders.end()) {
            // Hash not found - broken chain
            std::cerr << "[HeadersManager] BuildForkAncestryHashes: hash not found "
                      << currentHash.GetHex().substr(0, 16) << "..." << std::endl;
            // NETH-4 fold R3: all-or-nothing. A broken chain leaves NO partial
            // map behind (a gap would give the fork candidate a mixed
            // hash-mapped / unmapped range).
            ancestryHashes.clear();
            return false;
        }

        int32_t height = it->second.height;

        // Stop if we've reached or passed the fork point
        if (height <= forkPointHeight) {
            break;
        }

        // Add this hash to the ancestry map
        ancestryHashes[height] = currentHash;

        // Move to parent
        currentHash = it->second.hashPrevBlock;
    }

    if (ancestryHashes.empty()) {
        std::cerr << "[HeadersManager] BuildForkAncestryHashes: no ancestry found "
                  << "(tip=" << tipHash.GetHex().substr(0, 16)
                  << ", forkPoint=" << forkPointHeight << ")" << std::endl;
        return false;
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] BuildForkAncestryHashes: built " << ancestryHashes.size()
                  << " hashes from height " << forkPointHeight + 1
                  << " to " << ancestryHashes.rbegin()->first << std::endl;

    return true;
}

void CHeadersManager::InsertPendingParentLocked(const uint256& parent)
{
    if (m_pendingParentRequests.size() >= MAX_PENDING_PARENT_REQUESTS) {
        auto oldest = m_pendingParentRequests.begin();
        for (auto it = m_pendingParentRequests.begin(); it != m_pendingParentRequests.end(); ++it) {
            if (it->second < oldest->second) oldest = it;
        }
        m_pendingParentRequests.erase(oldest);
    }
    m_pendingParentRequests[parent] = std::chrono::steady_clock::now();
}

bool CHeadersManager::ErasePendingParentLocked(const uint256& parent)
{
    if (m_pendingParentRequests.erase(parent) == 0) return false;
    if (m_pendingParentRequests.empty()) {
        ForkManager::GetInstance().SetHeaderForkPending(false);   // clears only the header bit
    }
    return true;
}

void CHeadersManager::RecordUnknownParentRequest(const uint256& parent)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    // The caller queues the GETHEADERS first and records afterwards, in a separate cs_headers
    // section. The parent's header can arrive in between, and its arrival erase would then find
    // nothing to erase. Recording it after that would leave an entry for a parent we already
    // have: ProcessHeaders would skip its own request for that parent from every peer, and the
    // header fork signal would stay raised until the entry expires. A stored parent is neither
    // recorded nor signalled. (mapHeaders and this map are both keyed by the header hash.)
    if (mapHeaders.find(parent) != mapHeaders.end()) {
        return;
    }
    if (m_pendingParentRequests.find(parent) == m_pendingParentRequests.end()) {
        InsertPendingParentLocked(parent);
    }
    ForkManager::GetInstance().SetHeaderForkPending(true);   // gauge only; the stage lock is never taken here
}

size_t CHeadersManager::ExpirePendingParentRequests()
{
    // NETH-4 fold R6 (F7). Lock order: cs_headers, then the leaf ForkManager publish mutex
    // (SetHeaderForkPending), exactly as ProcessHeaders does. The stage lock is never taken here.
    std::lock_guard<std::mutex> lock(cs_headers);
    if (m_pendingParentRequests.empty()) return 0;
    const auto now = std::chrono::steady_clock::now();
    size_t expired = 0;
    for (auto it = m_pendingParentRequests.begin(); it != m_pendingParentRequests.end();) {
        const auto age = std::chrono::duration_cast<std::chrono::seconds>(now - it->second).count();
        if (age >= FORK_PARENT_REQUEST_TIMEOUT_SECS) {
            it = m_pendingParentRequests.erase(it);
            ++expired;
        } else {
            ++it;
        }
    }
    if (expired > 0 && m_pendingParentRequests.empty()) {
        std::cout << "[HeadersManager] FORK: " << expired
                  << " requested parent(s) never arrived - header-level fork signal cleared" << std::endl;
        ForkManager::GetInstance().SetHeaderForkPending(false);   // gauge only; never unpauses a staged pause
    }
    return expired;
}

size_t CHeadersManager::PruneOrphanedHeaders()
{
    std::lock_guard<std::mutex> lock(cs_headers);

    if (nBestHeight < ORPHAN_HEADER_EXPIRY_BLOCKS) {
        return 0;  // Chain too short for pruning
    }

    // Get the minimum height to keep (best - expiry blocks)
    int minHeightToKeep = nBestHeight - ORPHAN_HEADER_EXPIRY_BLOCKS;

    // Get current best chain work for comparison
    uint256 bestWork;
    if (!hashBestHeader.IsNull()) {
        auto it = mapHeaders.find(hashBestHeader);
        if (it != mapHeaders.end()) {
            bestWork = it->second.chainWork;
        }
    }

    // Build set of hashes on best chain (these are NOT orphans)
    std::set<uint256> onBestChain;
    uint256 current = hashBestHeader;
    while (!current.IsNull()) {
        onBestChain.insert(current);
        auto it = mapHeaders.find(current);
        if (it == mapHeaders.end()) break;
        current = it->second.hashPrevBlock;
    }

    // Find headers to prune
    std::vector<uint256> toPrune;
    for (const auto& pair : mapHeaders) {
        const uint256& hash = pair.first;
        const HeaderWithChainWork& header = pair.second;

        // Skip if on best chain
        if (onBestChain.count(hash)) {
            continue;
        }

        // Keep chain tips that still have significant work
        // (Simplified: keep tips that are close to best work)
        // PR5.2.B: setChainTips replaces m_chainTipsTracker as canonical leaf set.
        if (setChainTips.count(hash) > 0) {
            // Keep this tip if it has at least some work (non-null)
            // More sophisticated pruning can compare work percentages later
            if (!header.chainWork.IsNull()) {
                continue;
            }
        }

        // Prune if height is below threshold
        if (header.height < minHeightToKeep) {
            toPrune.push_back(hash);
        }
    }

    // Actually remove the orphaned headers
    size_t pruned = 0;
    for (const uint256& hash : toPrune) {
        auto it = mapHeaders.find(hash);
        if (it != mapHeaders.end()) {
            int height = it->second.height;

            // Remove from height index
            RemoveFromHeightIndex(hash, height);

            // Remove from chain tips (if present)
            // PR5.2.B: m_chainTipsTracker retired; setChainTips alone.
            setChainTips.erase(hash);
            m_chainTipsLastSeen.erase(hash);  // Phase 6 PR6.2

            // Remove the header itself
            mapHeaders.erase(it);
            m_anc_chain.clear();
            pruned++;
        }
    }

    if (pruned > 0) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] Pruned " << pruned << " orphaned headers"
                      << " (below height " << minHeightToKeep << " or <"
                      << ORPHAN_HEADER_MIN_WORK_PERCENT << "% best work)" << std::endl;
        InvalidateBestChainCache();  // Cache may be affected
    }

    // Reset prune counter
    m_headers_since_last_prune = 0;

    return pruned;
}

size_t CHeadersManager::GetOrphanedHeaderCount() const
{
    std::lock_guard<std::mutex> lock(cs_headers);

    // Build set of hashes on best chain
    std::set<uint256> onBestChain;
    uint256 current = hashBestHeader;
    while (!current.IsNull()) {
        onBestChain.insert(current);
        auto it = mapHeaders.find(current);
        if (it == mapHeaders.end()) break;
        current = it->second.hashPrevBlock;
    }

    // Count headers not on best chain
    size_t orphaned = 0;
    for (const auto& pair : mapHeaders) {
        if (!onBestChain.count(pair.first)) {
            orphaned++;
        }
    }

    return orphaned;
}

// ============================================================================
// Rejected Hash Tracking (blocks that failed validation)
// ============================================================================

size_t CHeadersManager::InvalidateHeader(const uint256& hash)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return InvalidateHeaderLocked(hash);
}

// v4.6.0 panel R2-1 (LF-1 action window): the premise and the invalidation
// share ONE cs_headers hold, and the premise calls `commit` from inside its own
// cs_main scope, so nothing that mutates under cs_main (ConnectTip, DisconnectTip
// and their identity-DB callbacks) can land between the verdict and the action.
// Order: cs_headers here, then cs_main inside the premise (chain.h "LOCK ORDER").
bool CHeadersManager::InvalidateHeaderIf(
    const uint256& hash, const std::function<void(const std::function<void()>& commit)>& premise)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    bool committed = false;
    premise([&] {
        if (committed) return;
        committed = true;
        InvalidateHeaderLocked(hash);
    });
    return committed;
}

size_t CHeadersManager::InvalidateHeaderUnscored(const uint256& hash)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return InvalidateHeaderLocked(hash, /*scored=*/false);
}

void CHeadersManager::TrimRejectedLocked()
{
    // Caller holds cs_headers.
    // BUG #275: Evict oldest half when limit exceeded
    if (m_rejectedHashes.size() <= MAX_REJECTED_HASHES) return;
    auto it = m_rejectedHashes.begin();
    std::advance(it, m_rejectedHashes.size() / 2);
    // The unscored subset follows, so it stays a subset (and stays bounded by the list it is part of).
    for (auto e = m_rejectedHashes.begin(); e != it; ++e) m_unscoredRefusedHashes.erase(*e);
    m_rejectedHashes.erase(m_rejectedHashes.begin(), it);
}

void CHeadersManager::AddRejectedLocked(const uint256& hash, bool scored)
{
    // Caller holds cs_headers. A hash already on the list keeps the kind it has, except that a scoring reason makes it
    // scored (InvalidateHeaderLocked does that before it gets here).
    const bool added = m_rejectedHashes.insert(hash).second;
    if (added && !scored) m_unscoredRefusedHashes.insert(hash);
    TrimRejectedLocked();
}

bool CHeadersManager::RefuseChildOfUnscored(const uint256& parent, const uint256& hash)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return RefuseChildOfUnscoredLocked(parent, hash);
}

bool CHeadersManager::RefuseChildOfUnscoredLocked(const uint256& parent, const uint256& hash)
{
    // Caller holds cs_headers. On DIL, and on DilV below the reward rule's height, the unscored list is always empty.
    if (m_unscoredRefusedHashes.count(parent) == 0) return false;
    if (m_rejectedHashes.count(hash)) return true;   // known already, with the kind it has
    InvalidateHeaderLocked(hash, /*scored=*/false);
    m_refusedChildren.push_back(hash);
    while (m_refusedChildren.size() > MAX_REFUSED_CHILDREN) {
        // One that was refused for a scoring reason since then stays.
        if (m_unscoredRefusedHashes.erase(m_refusedChildren.front()) > 0) m_rejectedHashes.erase(m_refusedChildren.front());
        m_refusedChildren.pop_front();
    }
    return true;
}

void CHeadersManager::RefuseLinkedFromLocked(const std::vector<CBlockHeader>& headers, const std::vector<uint256>& hashes,
                                             size_t from)
{
    // Caller holds cs_headers.
    for (size_t i = from; i < headers.size() && i < hashes.size(); ++i) {
        if (i > from && !(headers[i].hashPrevBlock == hashes[i - 1])) return;
        if (!RefuseChildOfUnscoredLocked(headers[i].hashPrevBlock, hashes[i])) return;
    }
}

size_t CHeadersManager::InvalidateHeaderLocked(const uint256& hash, bool scored)
{
    // Caller holds cs_headers.

    // Already rejected? A scoring reason makes it scored from now on, even if it was first refused only for its shape;
    // an unscored refusal never makes a scored hash unscored.
    if (m_rejectedHashes.count(hash)) {
        if (scored) m_unscoredRefusedHashes.erase(hash);
        return 0;
    }

    size_t removedCount = 0;

    // Find header
    auto it = mapHeaders.find(hash);
    if (it != mapHeaders.end()) {
        int invalidHeight = it->second.height;
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] Invalidating header at height " << invalidHeight
                      << " hash=" << hash.GetHex().substr(0, 16) << "..." << std::endl;

        // Find all descendants (headers whose hashPrevBlock is this hash or any descendant)
        std::vector<uint256> toRemove;
        toRemove.push_back(hash);

        std::set<uint256> removeSet;
        removeSet.insert(hash);

        // The walk reads the whole table under cs_headers. A scored refusal always runs it, as v4.6.0 does. An unscored one
        // (a wrong reward shape) costs its sender nothing, so it skips the walk when nothing is stored at the next height:
        // a child is stored one above its parent, except when the parent's height was corrected after the child was stored
        // (SetEntryHeight moves one header only). Such a child then stays, as a header with no stored parent, unless the best
        // header stands on it: then the walk runs, so the best header is chosen again. That is read by following the best
        // header down while it has more work than this one (a child always has more than the parent it was counted from), so
        // it costs the few headers above this one and not the table.
        bool foundMore = scored || mapHeightIndex.find(invalidHeight + 1) != mapHeightIndex.end();
        for (auto at = foundMore ? mapHeaders.end() : mapHeaders.find(hashBestHeader);
             at != mapHeaders.end() && ChainWorkGreaterThan(at->second.chainWork, it->second.chainWork);
             at = mapHeaders.find(at->second.hashPrevBlock)) {
            if (at->second.hashPrevBlock == hash) { foundMore = true; break; }
        }
        while (foundMore) {
            foundMore = false;
            for (const auto& pair : mapHeaders) {
                if (removeSet.count(pair.first)) continue;
                if (removeSet.count(pair.second.hashPrevBlock)) {
                    removeSet.insert(pair.first);
                    toRemove.push_back(pair.first);
                    foundMore = true;
                }
            }
        }

        // Remove all from mapHeaders and track as rejected
        for (const auto& h : toRemove) {
            auto headerIt = mapHeaders.find(h);
            if (headerIt != mapHeaders.end()) {
                int height = headerIt->second.height;

                // Remove from height index
                auto heightIt = mapHeightIndex.find(height);
                if (heightIt != mapHeightIndex.end()) {
                    heightIt->second.erase(h);
                    if (heightIt->second.empty()) {
                        mapHeightIndex.erase(heightIt);
                    }
                }

                // Remove from chain tips
                // PR5.2.B: m_chainTipsTracker retired; setChainTips alone.
                setChainTips.erase(h);
                m_chainTipsLastSeen.erase(h);  // Phase 6 PR6.2

                // Remove from mapHeaders
                mapHeaders.erase(headerIt);
                m_anc_chain.clear();
                removedCount++;
            }

            // Track as rejected (the descendants are refused the same way as the header itself)
            AddRejectedLocked(h, scored);
        }

        // Update best header if needed
        if (removeSet.count(hashBestHeader)) {
            hashBestHeader = uint256();
            nBestHeight = -1;
            uint256 bestWork;

            for (const auto& pair : mapHeaders) {
                if (ChainWorkGreaterThan(pair.second.chainWork, bestWork)) {
                    bestWork = pair.second.chainWork;
                    hashBestHeader = pair.first;
                    nBestHeight = pair.second.height;
                }
            }

            if (!hashBestHeader.IsNull() && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[HeadersManager] Best header updated after invalidation: height="
                          << nBestHeight << " hash=" << hashBestHeader.GetHex().substr(0, 16)
                          << "..." << std::endl;
            }
        }

        InvalidateBestChainCache();

        // PR5.5 (2026-04-26): HeadersManager-side ForkManager retirement.
        //
        // Previously: when a header was invalidated, query ForkManager singleton
        // for an active fork covering this height range and explicitly cancel
        // it (CancelFork + ClearInFlightState) as defensive cleanup.
        //
        // Phase 5 retirement rationale:
        //   * ForkManager is being retired across the codebase (Phase 7
        //     deletes the file). Its remaining 52 call sites are in
        //     ibd_coordinator + block_processing + block_fetcher (Phase 6
        //     scope per plan §12 Q6).
        //   * The 5 HeadersManager-side calls were a defensive cleanup path:
        //     ensure fork state gets cancelled when a header on that fork
        //     gets invalidated. Without these, fork state stays "active" a
        //     bit longer until block-validation downstream detects the
        //     invalidity and clears state itself.
        //   * Net effect of retirement: minor delay in fork-state cleanup
        //     during invalidation. Consensus correctness unaffected — the
        //     block-validation layer is the authority for fork resolution,
        //     not HeadersManager's defensive cleanup.
        //
        // Phase 6 will replace this with index-tree-driven fork detection
        // via chain_selector once HeadersManager is wired to populate
        // CChainState::mapBlockIndex on header receipt.
        // (No-op intentional.)
    } else {
        // Header not in map, just track hash as rejected
        AddRejectedLocked(hash, scored);
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Removed " << removedCount
                  << " header(s) (rejected " << m_rejectedHashes.size() << " total)" << std::endl;

    return removedCount;
}

bool CHeadersManager::IsHashRejected(const uint256& hash) const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return m_rejectedHashes.count(hash) > 0;
}

bool CHeadersManager::IsHashRejectedScored(const uint256& hash) const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return m_rejectedHashes.count(hash) > 0 && m_unscoredRefusedHashes.count(hash) == 0;
}

bool CHeadersManager::IsHashRejectedUnscored(const uint256& hash) const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return m_rejectedHashes.count(hash) > 0 && m_unscoredRefusedHashes.count(hash) > 0;
}

size_t CHeadersManager::GetRejectedHashCount() const
{
    std::lock_guard<std::mutex> lock(cs_headers);
    return m_rejectedHashes.size();
}

void CHeadersManager::ClearRejectedHashes()
{
    std::lock_guard<std::mutex> lock(cs_headers);
    m_rejectedHashes.clear();
    m_unscoredRefusedHashes.clear();   // a subset of the list above: cleared with it
    m_refusedChildren.clear();
}

// ============================================================================
// Note: Orphan header storage was removed (KISS approach)
// Fork handling now uses direct ancestor requests instead of storing orphans.
// See QueueHeadersForValidation() - when the parent is not found, the ORPHAN return asks the sender for the
// ancestors through the per-peer request limiter (POLLGAP P1/P2).
// ============================================================================

// ============================================================================
// Private: Chain Work Calculations
// ============================================================================

uint256 CHeadersManager::CalculateChainWork(const CBlockHeader& header, const HeaderWithChainWork* pprev) const
{
    uint256 blockWork = GetBlockWork(header.nBits);

    if (pprev == nullptr) {
        return blockWork;  // Genesis/first block: chain work = block work
    }

    // Bug #46 Fix: Add parent's accumulated work + this block's work
    return AddChainWork(blockWork, pprev->chainWork);
}

uint256 CHeadersManager::GetBlockWork(uint32_t nBits) const
{
    // Phase 3 Cursor BLOCKER fix (2026-04-26): consolidated through the
    // shared helper `dilithion::consensus::ComputeChainWork`. Previously
    // this method had its own full formula copy — third copy missed
    // during Phase 3 Day 1 Day 1 helper extraction. Drift risk between
    // headers-manager work and block-index work eliminated.
    return dilithion::consensus::ComputeChainWork(nBits);
}

// Bug #47 Fix: Use consensus PoW functions instead of custom implementation
// The custom GetTarget() had incorrect byte ordering due to memcpy usage
bool CHeadersManager::CheckProofOfWork(const uint256& hash, uint32_t nBits) const
{
    // Use the consensus CheckProofOfWork which:
    // 1. Validates nBits range (MIN_DIFFICULTY_BITS to MAX_DIFFICULTY_BITS)
    // 2. Uses CompactToBig() for correct target expansion
    // 3. Performs proper big-endian comparison
    return ::CheckProofOfWork(hash, nBits);
}

bool CHeadersManager::CheckTimestamp(const CBlockHeader& header, const HeaderWithChainWork* pprev, int headerHeight) const
{
    // 1. Check not too far in future
    // Fork-aware: 600s post-fork (timestampValidationHeight), 7200s pre-fork
    // CID 1675246 FIX: Safe 64-to-32 bit time conversion (valid until 2106)
    uint32_t now = static_cast<uint32_t>(std::time(nullptr) & 0xFFFFFFFF);
    int tsValHeight = (Dilithion::g_chainParams)
        ? Dilithion::g_chainParams->timestampValidationHeight : 999999999;
    uint32_t maxFuture = (headerHeight >= 0 && headerHeight >= tsValHeight)
        ? static_cast<uint32_t>(Consensus::MAX_FUTURE_BLOCK_TIME_V2)   // 600s post-fork
        : MAX_HEADERS_AGE_SECONDS;                                      // 7200s pre-fork
    if (header.nTime > now + maxFuture) {
        return false;
    }

    // 2. Check greater than median of last 11 blocks
    if (pprev != nullptr) {
        uint32_t medianPast = GetMedianTimePast(pprev, MEDIAN_TIME_SPAN);
        if (header.nTime <= medianPast) {
            return false;
        }
    }

    return true;
}

uint32_t CHeadersManager::GetMedianTimePast(const HeaderWithChainWork* pprev, int span) const
{
    std::vector<uint32_t> times;

    const HeaderWithChainWork* pindex = pprev;
    for (int i = 0; i < span && pindex != nullptr; i++) {
        times.push_back(pindex->header.nTime);

        // Get parent
        uint256 parentHash = pindex->header.hashPrevBlock;
        auto it = mapHeaders.find(parentHash);
        if (it == mapHeaders.end()) {
            break;
        }
        pindex = &it->second;
    }

    if (times.empty()) {
        return 0;
    }

    // Sort and return median
    std::sort(times.begin(), times.end());
    return times[times.size() / 2];
}

bool CHeadersManager::UpdateBestHeader(const uint256& hash)
{
    auto it = mapHeaders.find(hash);
    if (it == mapHeaders.end()) {
        static int notfound_count = 0;
        if (notfound_count++ < 5 && g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[UpdateBestHeader] Header not found: " << hash.GetHex().substr(0, 16) << "..." << std::endl;
        }
        return false;
    }

    int newHeight = it->second.height;

    // Bug #46 Fix: Compare cumulative work, not height!
    // This is critical for chain reorganization

    // Check if this header has more work than current best
    if (hashBestHeader.IsNull()) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[UpdateBestHeader] First header: height=" << newHeight << std::endl;
        hashBestHeader = hash;
        nBestHeight = newHeight;
        return true;
    }

    auto bestIt = mapHeaders.find(hashBestHeader);
    if (bestIt == mapHeaders.end()) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[UpdateBestHeader] Best header missing, updating: height=" << newHeight << std::endl;
        hashBestHeader = hash;
        nBestHeight = newHeight;
        return true;
    }

    // Bug #46 Fix: Use ChainWorkGreaterThan() for proper cumulative work comparison
    // This enables reorganization to chains with more work but fewer blocks
    bool hasMoreWork = ChainWorkGreaterThan(it->second.chainWork, bestIt->second.chainWork);

    // Log chain work comparison only when relevant (competitive heights or verbose mode)
    // Suppress log noise from obviously-stale headers (e.g. height 25 vs 3600).
    // OPS-5: the `hasMoreWork ||` disjunct made this fire on every IBD header (every
    // header has more work than the current best during IBD, by construction --
    // 92,388/92,388 measured) -- dropped. Dropping it does NOT by itself quiet the
    // IBD stream: a header that extends the tip has newHeight > nBestHeight, so
    // (nBestHeight - newHeight) < 200 is still true and the block still runs.
    // The saving is the DEBUG demotion: the line is now routed through
    // LogPrintNet(DEBUG, ...), so it is not emitted at the default log level, and
    // it no longer goes to a raw std::cout, which also bypassed --quiet entirely.
    bool isCompetitive = (newHeight > 0 && nBestHeight > 0 &&
                          (nBestHeight - newHeight) < 200);
    if (isCompetitive || g_verbose.load(std::memory_order_relaxed)) {
        std::string newWorkHex = it->second.chainWork.GetHex();
        std::string bestWorkHex = bestIt->second.chainWork.GetHex();
        LogPrintNet(DEBUG,
            "[UpdateBestHeader] Comparing heights: %d vs %d bestWork=%s newWork=%s hasMoreWork=%s\n",
            nBestHeight, newHeight,
            bestWorkHex.substr(bestWorkHex.length() > 16 ? bestWorkHex.length() - 16 : 0).c_str(),
            newWorkHex.substr(newWorkHex.length() > 16 ? newWorkHex.length() - 16 : 0).c_str(),
            hasMoreWork ? "YES" : "NO");
    }

    // FALLBACK: If both chainWork values are zero (IBD below checkpoint), use height comparison
    // This ensures proper header chain progression during initial sync
    if (!hasMoreWork && it->second.chainWork.IsNull() && bestIt->second.chainWork.IsNull()) {
        hasMoreWork = (newHeight > nBestHeight);
    }

    // Log updates and periodic comparisons (show LSB of chainWork)
    static int compare_count = 0;
    if (g_verbose.load(std::memory_order_relaxed)) {
        if (hasMoreWork) {
            std::cout << "[UpdateBestHeader] UPDATING: " << nBestHeight << " -> " << newHeight << std::endl;
        } else if (compare_count++ % 1000 == 0) {
            std::string bestHex = bestIt->second.chainWork.GetHex();
            std::string forkHex = it->second.chainWork.GetHex();
            std::cout << "[UpdateBestHeader] Comparing: height=" << nBestHeight << " vs fork=" << newHeight
                      << " bestWork(LSB)=" << bestHex.substr(bestHex.length() > 16 ? bestHex.length() - 16 : 0)
                      << " forkWork(LSB)=" << forkHex.substr(forkHex.length() > 16 ? forkHex.length() - 16 : 0) << std::endl;
        }
    }

    if (hasMoreWork) {
        hashBestHeader = hash;
        nBestHeight = newHeight;
        InvalidateBestChainCache();  // Bug #150: Cache is stale after chain tip change
        return true;
    }

    return false;
}

// ============================================================================
// Bug #150 Fix: Fork-Safe Height Lookup
// ============================================================================

void CHeadersManager::InvalidateBestChainCache()
{
    // Already holding cs_headers (called from UpdateBestHeader)
    m_bestChainCacheDirty = true;
    m_bestChainCache.clear();
}

uint256 CHeadersManager::GetBestChainHashAtHeight(int height) const
{
    // Already holding cs_headers (called from GetRandomXHashAtHeight/GetLocator)

    if (hashBestHeader.IsNull() || height < 0 || height > nBestHeight) {
        return uint256();
    }

    // Check cache first
    if (!m_bestChainCacheDirty) {
        auto cacheIt = m_bestChainCache.find(height);
        if (cacheIt != m_bestChainCache.end()) {
            return cacheIt->second;
        }
    }

    // Walk backward from best header to find block at target height
    // This ensures we follow the BEST-WORK chain, not arbitrary fork members
    uint256 current = hashBestHeader;
    int currentHeight = nBestHeight;

    // DEBUG: Detect infinite loops
    int loopCount = 0;
    const int MAX_LOOP = nBestHeight + 10;  // Should never exceed this

    // Build cache as we walk (we'll likely need nearby heights too)
    while (!current.IsNull() && currentHeight >= 0) {
        loopCount++;
        if (loopCount > MAX_LOOP) {
            std::cerr << "[GetBestChainHashAtHeight] INFINITE LOOP DETECTED at height " << currentHeight
                      << " after " << loopCount << " iterations!" << std::endl;
            break;
        }

        auto it = mapHeaders.find(current);
        if (it == mapHeaders.end()) {
            // v4.0.22 — Chain walk broken (parent hash not in mapHeaders).
            //
            // BUG #282 originally added a mapHeightIndex fallback here to "fix"
            // tight request loops. That fallback violates chain coherence: it
            // returns the highest-work header AT THIS HEIGHT, which may belong
            // to a DIFFERENT branch than the heights adjacent to it. The IBD
            // scheduler then assembles mixed-fork GETDATA batches, blocks from
            // different forks get applied to the same UTXO set, and we hit
            // "Input references non-existent UTXO" errors mid-IBD (fresh nodes)
            // or unable-to-reorg deadlock (existing nodes — incident 2026-04-25).
            //
            // Correct behaviour: return null. Caller (ibd_coordinator) MUST treat
            // null as "header chain incomplete here" and stop building the batch
            // at this height — never substitute a same-height header from a
            // different branch.
            // HOSTLOOP C1: record the break (read by the stall report) and print it at most once per 60 s,
            // with the missing parent and the number of null returns since the last print.
            m_chainBreakHeight = currentHeight;
            m_chainBreakMissing = current;
            ++m_chainBreakSinceLog;
            const auto breakNow = std::chrono::steady_clock::now();
            if (!m_chainBreakLogged ||
                std::chrono::duration_cast<std::chrono::seconds>(breakNow - m_chainBreakLogTime).count() >= 60) {
                // HOSTLOOP-LOG
                std::cerr << "[HeadersManager] header chain break: height=" << currentHeight
                          << " missing=" << current.GetHex().substr(0, 16) << " target=" << height
                          << " returns=" << m_chainBreakSinceLog
                          << " -- returning null; the caller pauses block requests here and asks for the missing headers"
                          << std::endl;
                m_chainBreakLogged = true;
                m_chainBreakLogTime = breakNow;
                m_chainBreakSinceLog = 0;
            }
            return uint256();
        }

        // BUG FIX: Return RandomX hash, not SHA256 hash
        // The mapHeaders key is SHA256, but peers use RandomX hashes for locators
        uint256 randomXHash = it->second.randomXHash;
        if (randomXHash.IsNull()) {
            // Fallback: If no RandomX hash, use the storage hash
            // This happens for headers below checkpoint where RandomX wasn't computed
            randomXHash = current;
        }

        // Cache this height (with RandomX hash for peer communication)
        m_bestChainCache[currentHeight] = randomXHash;

        if (currentHeight == height) {
            m_bestChainCacheDirty = false;  // Cache is now valid
            return randomXHash;
        }

        if (currentHeight < height) {
            // Overshot - should not happen if height <= nBestHeight
            break;
        }

        // Move to parent
        current = it->second.hashPrevBlock;
        currentHeight--;
    }

    // Fully populated cache from best header to genesis
    m_bestChainCacheDirty = false;

    // v4.0.22 — Height not found on the best-header-chain ancestry path.
    // BUG #282's mapHeightIndex fallback is removed for the same reason as
    // the in-walk fallback above (chain coherence). If the best-header chain
    // doesn't have a header at this height on its actual ancestry, the
    // caller MUST NOT request some other branch's header at this height --
    // doing so would assemble a mixed-fork GETDATA batch (incident
    // 2026-04-25). Return null so the caller pauses block fetching here.
    return uint256();
}

void CHeadersManager::AddToHeightIndex(const uint256& hash, int height)
{
    mapHeightIndex[height].insert(hash);

    // Log when multiple headers exist at same height
    if (mapHeightIndex[height].size() > 1 && g_verbose.load(std::memory_order_relaxed)) {
        size_t count = mapHeightIndex[height].size();
        if (Dilithion::g_chainParams && Dilithion::g_chainParams->IsDilV()) {
            // DilV: competing VDF blocks at same height is normal — all miners produce one
            std::cout << "[HeadersManager] VDF competition at height " << height
                      << " - " << count << " competing blocks. Determining lowest hash." << std::endl;
        } else {
            // DIL (PoW): multiple headers at same height is an actual fork
            std::cout << "[HeadersManager] FORK DETECTED at height " << height
                      << " - " << count << " competing headers" << std::endl;
        }
    }
}

void CHeadersManager::RemoveFromHeightIndex(const uint256& hash, int height)
{
    auto it = mapHeightIndex.find(height);
    if (it != mapHeightIndex.end()) {
        it->second.erase(hash);
        if (it->second.empty()) {
            mapHeightIndex.erase(it);
        }
    }
}

void CHeadersManager::SetEntryHeight(HeaderWithChainWork& entry, const uint256& hash, int newHeight)
{
    // Caller holds cs_headers.
    if (entry.height == newHeight) {
        return;
    }
    RemoveFromHeightIndex(hash, entry.height);
    entry.height = newHeight;
    AddToHeightIndex(hash, newHeight);
    // The best header's cached height and the best-chain cache walk from
    // nBestHeight without reading entry heights; keep them in step.
    if (hash == hashBestHeader) {
        nBestHeight = newHeight;
        InvalidateBestChainCache();
    }
}

// ============================================================================
// Bug #46 Fix: Chain Reorganization Support
// ============================================================================

void CHeadersManager::UpdateChainTips(const uint256& hashNew)
{
    // Add the new header as a chain tip (legacy set)
    setChainTips.insert(hashNew);

    // Phase 6 PR6.2: stamp last-seen for TTL aging.
    const int64_t now_sec = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    m_chainTipsLastSeen[hashNew] = now_sec;

    // Remove its parent from chain tips (no longer a leaf)
    // PR5.2.B: m_chainTipsTracker retired; setChainTips alone is canonical.
    auto it = mapHeaders.find(hashNew);
    if (it != mapHeaders.end()) {
        const HeaderWithChainWork& header = it->second;
        if (!header.hashPrevBlock.IsNull()) {
            setChainTips.erase(header.hashPrevBlock);
            m_chainTipsLastSeen.erase(header.hashPrevBlock);
        }
    }

    // Phase 6 PR6.2: TTL aging — evict tips not re-seen within
    // 30 blocks worth of time (KISS: derived from chainparams.blockTime,
    // no new config required). DIL (240s blocks) → 7200s = 2 hours;
    // DilV (60s blocks) → 1800s = 30 minutes. Per-peer admission
    // limit DEFERRED to Phase 6.x (needs canonical peer-attribution
    // source — see v1.5 plan §3.3). Runs BEFORE the cap eviction
    // below: if TTL drops the count under the cap, no further
    // eviction needed.
    if (Dilithion::g_chainParams) {
        const int blockTime = Dilithion::g_chainParams->blockTime;
        const int64_t ttl_sec = static_cast<int64_t>(blockTime) * 30;
        const int64_t cutoff = now_sec - ttl_sec;
        // Don't evict the just-inserted tip; only stale ones.
        for (auto lsit = m_chainTipsLastSeen.begin();
             lsit != m_chainTipsLastSeen.end(); ) {
            if (lsit->first == hashNew) { ++lsit; continue; }
            if (lsit->second < cutoff) {
                setChainTips.erase(lsit->first);
                lsit = m_chainTipsLastSeen.erase(lsit);
            } else {
                ++lsit;
            }
        }
    }

    // CONCERN #2 fix (red-team audit 2026-04-26): bound setChainTips
    // size with eviction-by-lowest-work. Without this cap, an attacker
    // who feeds disjoint forks can grow setChainTips monotonically;
    // each ibd_coordinator tick then walks O(K) entries. At K >> 1000
    // this becomes a DoS amplifier.
    //
    // 256 is a balance: well above realistic tip-counts during normal
    // operation (typically 1-2; rare bursts to ~10 during fork events)
    // but well below pathological growth. When the cap is exceeded,
    // evict the LOWEST-work tip — these are the least useful for any
    // future reorg consideration.
    //
    // Validation pass 2026-04-26: tiebreaker concern — when multiple
    // tips share the same chainWork, an attacker who grinds nonces can
    // control which uint256 hash sorts lowest in std::set iteration.
    // Mitigation: NEVER evict any tip whose chainWork equals the best
    // chainWork — protect honest tips against same-work attackers.
    static constexpr size_t MAX_CHAIN_TIPS = 256;
    if (setChainTips.size() > MAX_CHAIN_TIPS) {
        // First pass: compute best chainWork (we MUST NOT evict any
        // tip at this work level).
        uint256 bestWork;
        for (const auto& tipHash : setChainTips) {
            auto tipIt = mapHeaders.find(tipHash);
            if (tipIt == mapHeaders.end()) continue;
            if (bestWork.IsNull() || ChainWorkGreaterThan(tipIt->second.chainWork, bestWork)) {
                bestWork = tipIt->second.chainWork;
            }
        }

        // Second pass: collect orphans (purge ALL of them, not just first)
        // and find lowest-strictly-below-best work.
        std::vector<uint256> orphans;
        uint256 worstHash;
        uint256 worstWork;
        bool worstSet = false;
        for (const auto& tipHash : setChainTips) {
            if (std::memcmp(tipHash.data, hashNew.data, 32) == 0) continue;
            auto tipIt = mapHeaders.find(tipHash);
            if (tipIt == mapHeaders.end()) {
                orphans.push_back(tipHash);
                continue;
            }
            // Skip tips whose work equals best — attacker-influenceable
            // tiebreaker would otherwise let them target honest tips.
            if (!ChainWorkGreaterThan(bestWork, tipIt->second.chainWork)) {
                continue;
            }
            if (!worstSet || ChainWorkGreaterThan(worstWork, tipIt->second.chainWork)) {
                worstHash = tipHash;
                worstWork = tipIt->second.chainWork;
                worstSet = true;
            }
        }

        // Sweep orphans first (free cleanup, lowest-priority entries).
        for (const auto& o : orphans) {
            setChainTips.erase(o);
            m_chainTipsLastSeen.erase(o);  // Phase 6 PR6.2: keep timestamp map in sync
        }
        // If still over cap and we found a strictly-below-best target, evict it.
        if (setChainTips.size() > MAX_CHAIN_TIPS && worstSet) {
            setChainTips.erase(worstHash);
            m_chainTipsLastSeen.erase(worstHash);  // Phase 6 PR6.2: keep timestamp map in sync
        }
        // Edge case: if EVERY non-just-inserted tip is at best chainWork
        // (extreme stress under nonce-grinding attack), no eviction
        // happens — set grows above cap until honest activity introduces
        // a new best. Prefer this over evicting honest tips.
    }
}

uint256 CHeadersManager::AddChainWork(const uint256& blockProof, const uint256& parentChainWork) const
{
    // Phase 3 Cursor BLOCKER fix (2026-04-26): consolidated through the
    // shared helper. Sum is commutative; argument-order is irrelevant.
    return dilithion::consensus::AddChainWork(blockProof, parentChainWork);
}

// ============================================================================
// BUG #125: Async Header Validation
// ============================================================================

bool CHeadersManager::QuickValidateHeader(const CBlockHeader& header, const CBlockHeader* pprev, int headerHeight) const
{
    // Quick structural validation - NO RandomX PoW check
    // This runs in <1ms per header

    // 1. Check version (should be > 0)
    if (header.nVersion <= 0) {
        std::cerr << "[HeadersManager] Quick validate FAILED: version <= 0" << std::endl;
        return false;
    }

    // 2. nBits must be a CANONICAL compact target, judged by the same rule
    //    consensus applies to every block (IsValidPoWTarget, consensus/pow.cpp):
    //    non-zero mantissa, size in range, and target <= powLimit.
    //
    //    The previous check here was only `nBits != 0`. That admitted encodings
    //    such as 0x01000000 — non-zero as a word, but with a ZERO mantissa — and
    //    ComputeChainWork treats a zero mantissa as MAXIMUM work. So a header that
    //    no block could ever satisfy was being admitted with more claimed work than
    //    the entire honest chain, and promoted to best-work before any proof ran
    //    (2026-09-02 audit, P2P-1 / CON-3). On DilV the async proof step never
    //    verifies anything for VDF headers, so this door check is the only bound.
    //
    //    Reusing IsValidPoWTarget rather than re-deriving the rule keeps the header
    //    layer and the block layer in agreement by construction: a header this
    //    accepts is one CheckProofOfWork could in principle accept.
    {
        uint256 target;
        if (!IsValidPoWTarget(header.nBits, target)) {
            std::cerr << "[HeadersManager] Quick validate FAILED: nBits is not a canonical "
                      << "compact target (0x" << HexU32(header.nBits) << ")"
                      << std::endl;
            return false;
        }

        // 2b. Bound the WORK a header may claim, not just the target's easiness.
        //     IsValidPoWTarget bounds the target from ABOVE (no easier than powLimit);
        //     it says nothing about a target that is absurdly HARD, and chain work is
        //     the inverse of the target. `0x03000001` is canonical (target = 1) and
        //     claims ~2^253 work in a single header — the same class as the zero-
        //     mantissa case, just spelled differently (review F-3).
        //
        //     Both chains give a rule that no valid header can violate:
        //       * VDF chains (DilV, and regtest which GetNextWorkRequired treats as
        //         VDF) return genesisNBits for EVERY block, and nBits == expected is
        //         enforced on the connect path (block_validation_queue.cpp). So a VDF
        //         header's nBits must equal genesisNBits exactly. This makes work per
        //         VDF header a constant and closes the class on DilV, where the async
        //         proof step verifies nothing.
        //       * PoW chains clamp every retarget to [MIN_DIFFICULTY_BITS,
        //         MAX_DIFFICULTY_BITS] (pow.cpp), so no rule-conformant header above
        //         the checkpoint carries a target harder than MIN_DIFFICULTY_BITS.
        //         Verified 2026-09-02 against live DIL heights 84,932..92,403 (all
        //         inside the clamp). Reject a harder target; work per PoW header is
        //         then bounded by one honest block's worth.
        //     This door only runs above the highest checkpoint, so pre-clamp history
        //     never reaches it.
        //     Review R2-2: the arm is chosen by CHAIN, not by the header's version
        //     byte. A header can claim nVersion>=4 on any chain, and that claim must
        //     not buy an exemption from the PoW work bound. `vdfChain` mirrors the
        //     PRODUCER's constant-nBits branch in GetNextWorkRequired (pow.cpp:1245,
        //     `IsDilV() || IsRegtest()` -> genesisNBits): only a chain whose producer
        //     never retargets may hold VDF headers to nBits == genesisNBits.
        //       * Testnet is NOT such a chain even though its vdfActivationHeight
        //         is 0: its nBits retargets (legacy + EDA, edaActivationHeight 0;
        //         ASERT is off, asertActivationHeight 999999999), so it takes the
        //         PoW arm. Widening `vdfChain` to testnet would reject honest
        //         retargeted testnet headers.
        //       * Mainnet (DIL) is not a VDF chain at all (vdfActivationHeight
        //         999999999), so a version-byte claim there is meaningless.
        const bool vdfChain = Dilithion::g_chainParams &&
            (Dilithion::g_chainParams->IsDilV() || Dilithion::g_chainParams->IsRegtest());
        if (vdfChain && header.IsVDFBlock()) {
            if (header.nBits != Dilithion::g_chainParams->genesisNBits) {
                std::cerr << "[HeadersManager] Quick validate FAILED: VDF header nBits 0x"
                          << HexU32(header.nBits) << " != fixed genesisNBits 0x"
                          << HexU32(Dilithion::g_chainParams->genesisNBits) << std::endl;
                return false;
            }
        } else {
            // Tier G9 (v4.6.0 activation discipline, D-DIL-2026-09-24-7): this
            // floor is a TIGHTENING against the deployed v4.5.2 / v4.5.3 doors
            // (neither has it; v4.5.3 names it as deliberately not ported), and
            // refusing a header decides what headers-first downloads. So it
            // applies from the activation height, judged at THIS header's
            // height, in all three states of the seam:
            //   ACTIVE   -> the floor is a verdict: refuse.
            //   INACTIVE -> not judged (v4.5.x parity). Below the activation
            //               height the door's over-hard bound is the ungated
            //               single-header work bound (2c, tier U5).
            //   UNKNOWN  -> (no chain parameters, or no known height while the
            //               activation height is above genesis) FAIL CLOSED and
            //               RETRYABLE: a header the floor would refuse is refused
            //               now, with nothing recorded (the door is stateless: no
            //               rejected-hash entry, no invalidation, no peer score),
            //               so the same header is judged again when it arrives
            //               with a known height. A header the floor passes is not
            //               affected.
            // DilV and regtest never reach this arm for a VDF header, and every
            // header they admit must carry genesisNBits (AdmitHeader, ungated).
            const V460RuleState g9 = V460RulesStateAtSeam(Dilithion::g_chainParams, headerHeight);
            if (V460RulesMayApply(g9)) {
                static const uint256 hardestAllowed = CompactToBig(MIN_DIFFICULTY_BITS);
                if (HashLessThan(target, hardestAllowed)) {   // target harder than the clamp floor
                    if (g9 == V460RuleState::UNKNOWN) {
                        std::cerr << "[HeadersManager] Quick validate REFUSED (not judged): nBits 0x"
                                  << HexU32(header.nBits) << " is harder than the "
                                  << "retarget floor and the floor's activation state is unknown at "
                                  << "header height " << headerHeight
                                  << " - refused for now, nothing recorded" << std::endl;
                    } else {
                        std::cerr << "[HeadersManager] Quick validate FAILED: nBits 0x"
                                  << HexU32(header.nBits) << " is harder than the retarget floor "
                                  << "(MIN_DIFFICULTY_BITS); no rule-conformant header can carry it"
                                  << std::endl;
                    }
                    return false;
                }
            }
        }

        // 2c. DEFENCE IN DEPTH, per D-DIL-2026-09-13-1: main
        //     fixed this same class with two predicates in chain_work.h. They are
        //     kept ALONGSIDE the rules above rather than instead of them.
        //
        //     ⛔ MEASURED 2026-09-13, AND THE ANSWER IS STRONGER THAN "SECOND
        //     OPINION": BOTH PREDICATES ARE CURRENTLY UNREACHABLE HERE.
        //     Probe (chain_work.h + the nMinimumChainWork literals from
        //     chainparams.cpp), with a control that FIRES so the measurement
        //     discriminates:
        //         DIL  @ hardest nBits 2b permits (0x1d00ffff) -> both PASS
        //         DilV @ hardest nBits 2b permits (0x1d00ffff) -> both PASS
        //         CONTROL 0x01000001 (mantissa-1 inflation)    -> SingleHeader...
        //                                                        REJECTS (fires)
        //     Rule 2 (IsValidPoWTarget) already rejects a zero mantissa, which is
        //     the only thing NBitsUsableForWork rejects. Rule 2b already rejects
        //     an absurdly HARD target (0x03000001 / 0x01000001) by chain-derived
        //     rules, before SingleHeaderWorkIsWithinBound is reached. And on
        //     testnet/regtest nMinimumChainWork is ZERO (D-DIL-2026-09-10-5), so
        //     that predicate returns true unconditionally there.
        //
        //     KEPT DELIBERATELY ANYWAY: they are cheap, they
        //     cost nothing while unreachable, and they stop being unreachable the
        //     moment 2b is ever loosened or a chain ships without it. But they are
        //     NOT what closes the class today, and this comment says so rather
        //     than letting a future reader infer protection that is not load-
        //     bearing.
        //     ⚠️ An earlier summary stated the OPPOSITE — that
        //     IsValidPoWTarget admits 0x01000001 and only main's bound closes it.
        //     That was wrong: 2b names that exact case.
        //     ⚠️ UPDATE (v4.6.0 activation discipline): 2b's PoW-chain floor is
        //     now tier G9 and applies only from the activation height, so BELOW
        //     it on DIL (non-zero nMinimumChainWork) SingleHeaderWorkIsWithinBound
        //     (tier U5, ungated) is the door's bound on an over-hard nBits again,
        //     as in v4.5.x: load-bearing below that height.
        if (!::dilithion::consensus::NBitsUsableForWork(header.nBits)) {
            std::cerr << "[HeadersManager] Quick validate FAILED: nBits unusable for "
                         "work accounting (zero mantissa saturates ComputeChainWork)"
                      << std::endl;
            return false;
        }
        if (!::dilithion::consensus::SingleHeaderWorkIsWithinBound(header.nBits,
                                                                   nMinimumChainWork)) {
            std::cerr << "[HeadersManager] Quick validate FAILED: single-header work "
                         "reaches nMinimumChainWork on its own (nBits work inflation)"
                      << std::endl;
            return false;
        }
    }

    // 3. If we have a parent, check timestamp validity
    if (pprev != nullptr) {
        // Fork-aware: 600s post-fork (timestampValidationHeight), 7200s pre-fork
        uint32_t now = static_cast<uint32_t>(std::time(nullptr) & 0xFFFFFFFF);
        int tsValHeight = (Dilithion::g_chainParams)
            ? Dilithion::g_chainParams->timestampValidationHeight : 999999999;
        uint32_t maxFuture = (headerHeight >= 0 && headerHeight >= tsValHeight)
            ? static_cast<uint32_t>(Consensus::MAX_FUTURE_BLOCK_TIME_V2)   // 600s post-fork
            : MAX_HEADERS_AGE_SECONDS;                                      // 7200s pre-fork
        if (header.nTime > now + maxFuture) {
            std::cerr << "[HeadersManager] Quick validate FAILED: timestamp too far in future"
                      << " (limit: " << maxFuture << "s)" << std::endl;
            return false;
        }
    }

    // Structure is valid - PoW will be validated async
    return true;
}

bool CHeadersManager::FullValidateHeader(const CBlockHeader& header, int height)
{
    // CHECKPOINT OPTIMIZATION: Skip expensive PoW validation for headers at/before
    // the highest checkpoint. These headers are trusted by the hardcoded checkpoint.
    // This dramatically speeds up IBD (~100ms -> <1ms per header for checkpointed blocks).

    if (Dilithion::g_chainParams) {
        int highestCheckpoint = Dilithion::g_chainParams->GetHighestCheckpointHeight();
        if (highestCheckpoint >= 0 && height <= highestCheckpoint) {
            // PoW validation skipped - block is at/before checkpoint
            return true;
        }
    }

    // VDF blocks (version >= 4) use SHA3-256, not RandomX PoW.
    // Their proof is validated during full block validation (CheckVDFProof).
    // Here we just check they're above VDF activation height.
    if (header.IsVDFBlock()) {
        if (Dilithion::g_chainParams && height >= Dilithion::g_chainParams->vdfActivationHeight) {
            return true;  // VDF proof checked during block validation
        }
        return false;  // VDF block before activation height
    }

    // Full PoW validation - this is the expensive operation (50-250ms)
    uint256 hash = header.GetHash();
    return CheckProofOfWork(hash, header.nBits);
}

bool CHeadersManager::QueueHeadersForValidation(NodeId peer, const std::vector<CBlockHeader>& headers, bool budget_charged,
                                                 HeadersMessageFacts* facts, bool from_headers_message)
{
    // Phase 6 PR6.1: per-peer rate limit. Same policy as ProcessHeaders.
    // v4.1: added log message — previously silent return false here hid the
    // cause when the limit was set too low (1000 vs MAX_HEADERS_RESULTS=2000),
    // making IBD failures untraceable. Always log the rate-limit reject.
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        if (!budget_charged && !headers.empty() && !CheckPeerHeaderRateLimit(peer, headers.size())) {
            LogPrintf(NET, WARN,
                "[HeadersManager] Rate-limit reject (Queue): peer=%d batch=%zu "
                "(window limit = %d/%ds)\n",
                static_cast<int>(peer),
                headers.size(),
                Dilithion::g_chainParams ? Dilithion::g_chainParams->nHeaderRateLimitPerWindow : 5000,
                Dilithion::g_chainParams ? Dilithion::g_chainParams->nHeaderRateWindowSec : 60);
            return false;
        }
    }

    if (!m_validation_running.load()) {
        std::cerr << "[HeadersManager] Validation thread not running, falling back to sync" << std::endl;
        return ProcessHeaders(peer, headers, budget_charged);
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Queueing " << headers.size()
                  << " headers for async validation from peer " << peer << std::endl;

    if (headers.empty()) {
        return true;
    }

    if (headers.size() > MAX_HEADERS_BUFFER) {
        std::cerr << "[HeadersManager] Too many headers (" << headers.size() << ")" << std::endl;
        return false;
    }

    // =========================================================================
    // PROGRESSIVE HEADER PROCESSING (Compute & Store Immediately)
    // =========================================================================
    // Problem: Batch processing waits for ALL hashes before storing ANY headers.
    // This means blocks can't download new headers until entire batch is done.
    //
    // Solution: Process headers progressively in small batches.
    // - Compute hash for batch of N headers (lock-free)
    // - Store batch immediately (brief lock)
    // - Repeat until all headers processed
    //
    // This allows block downloading to start as soon as first headers are stored,
    // rather than waiting for all 2000 hashes to complete.
    // =========================================================================

    const size_t BATCH_SIZE = 100;  // Process 100 headers at a time
    int checkpointHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->GetHighestCheckpointHeight() : 0;

    // Get initial parent info (brief lock)
    uint256 prevHash;
    int startHeight = 1;
    bool orphan_exit = false;
    bool refused_parent = false;   // the parent is "refused, not scored": so is this batch
    std::optional<uint64_t> orphan_token;
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        uint256 genesisHash = Genesis::GetGenesisHash();

        if (headers[0].hashPrevBlock == genesisHash || headers[0].hashPrevBlock.IsNull()) {
            // POLLGAP P1: a CONNECTING HEADERS message is the peer's reply to our request. Clear that peer's entry
            // here, before validation and before either continuation reserves again (upstream :3142 order).
            if (from_headers_message) { ClearGetHeadersOutstandingLocked(peer); NoteConnectingReplyLocked(peer); }
            startHeight = 1;

            // BUG #178 FIX: REMOVED early "duplicate batch" optimization
            //
            // Old buggy code assumed any headers starting from genesis are duplicates
            // if we already have headers at height 1. This is WRONG because:
            //
            // 1. A competing fork ALSO starts from genesis
            // 2. Both forks may share headers 1-N, then diverge at height N+1
            // 3. Comparing only height 1 cannot detect forks at higher heights
            //
            // Example: London stuck at 5569, NYC at 5660 on different fork
            // - Both share headers 1-5568 (same hashes)
            // - Diverged at height 5569 (different hashes)
            // - NYC sends headers from genesis (London's locator unknown)
            // - Old code: "We have height 1, skip!" → London stays stuck
            // - Fixed code: Process all headers, per-header logic detects fork at 5569
            //
            // The per-header logic at lines ~1609-1623 correctly handles:
            // - True duplicates (same hash): continue, update pprev
            // - Fork headers (different hash at same height): detect and track
            //
            // Cost: ~50ms to compute 2000 hashes in parallel (acceptable)
            // Benefit: Fork safety - nodes can always sync to best chain
            if (nBestHeight > 0 && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[HeadersManager] Headers start from genesis, nBestHeight="
                          << nBestHeight << " - processing to check for forks" << std::endl;
            }

            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] Parent is genesis, startHeight=1" << std::endl;
        } else {
            // DEBUG: Log the parent lookup attempt
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] Looking up parent: " << headers[0].hashPrevBlock.GetHex().substr(0, 16)
                          << "... mapHeaders.size=" << mapHeaders.size() << std::endl;

            auto parentIt = mapHeaders.find(headers[0].hashPrevBlock);
            if (parentIt != mapHeaders.end()) {
                // POLLGAP P1: the connecting reply clears here (see the genesis arm), before the below-checkpoint
                // return, the FAST PATH decision and both continuations (SyncHeadersFromPeer re-reserves later).
                if (from_headers_message) { ClearGetHeadersOutstandingLocked(peer); NoteConnectingReplyLocked(peer); }
                startHeight = parentIt->second.height + 1;
                prevHash = headers[0].hashPrevBlock;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[HeadersManager] Parent found at height " << parentIt->second.height
                              << ", startHeight=" << startHeight << std::endl;

                // BUG FIX: Skip stale fork header batches below last checkpoint
                // Headers below checkpoints are guaranteed by checkpoint validation.
                // Processing them wastes time on expensive RandomX hash computation.
                int lastCheckpointHeight = Dilithion::g_chainParams ?
                    Dilithion::g_chainParams->GetHighestCheckpointHeight() : 0;
                int chainstateHeight = g_chainstate.GetHeight();
                if (lastCheckpointHeight > 0 && startHeight < lastCheckpointHeight &&
                    chainstateHeight >= lastCheckpointHeight) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[HeadersManager] Skipping stale fork header batch starting at height "
                                  << startHeight << " (below checkpoint " << lastCheckpointHeight << ")" << std::endl;
                    return true;  // Not an error, just nothing useful to process
                }
            } else if (m_unscoredRefusedHashes.count(headers[0].hashPrevBlock)) {
                // The peer has answered (or announced); there is nothing to ask it for.
                if (from_headers_message) ClearGetHeadersOutstandingLocked(peer);
                refused_parent = true;
            } else {
                std::cerr << "[HeadersManager] ORPHAN: Parent " << headers[0].hashPrevBlock.GetHex().substr(0, 16)
                          << " not found (best=" << nBestHeight << ")" << std::endl;
                if (facts) facts->kind = HeadersMessageFacts::Kind::ORPHAN;   // D5 E4: a non-connecting message
                // POLLGAP P2: the one ORPHAN exit. Only the sender's own P1 check-and-reserve happens under this
                // critical section (as upstream HandleUnconnectingHeaders); nothing is recorded in the pending-parent
                // set and no fork signal is raised, because the batch has passed no header check yet. The push
                // happens after the lock is released.
                orphan_exit = true;
                orphan_token = ReserveGetHeadersIfIdleLocked(peer);
            }
        }
    }
    if (refused_parent) {
        // Remembered, no score, no request (RefuseChildOfUnscored). Hashed with no lock held, and only as far as the headers
        // are delay-proof ones: the hash of an older kind is slow, and the rule's chain has none of them.
        std::vector<uint256> hashes;
        hashes.reserve(headers.size());
        for (const CBlockHeader& h : headers) {
            if (!h.IsVDFBlock()) break;
            hashes.push_back(h.GetHash());
        }
        std::lock_guard<std::mutex> lock(cs_headers);
        RefuseLinkedFromLocked(headers, hashes, 0);
        return false;
    }
    if (orphan_exit) {
        const char* refused = nullptr;
        if (!orphan_token) {
            refused = "limiter outstanding";
        } else if (!RequestHeadersReserved(peer, uint256(), *orphan_token)) {
            refused = "push refused";
        }
        if (refused) {
            // Not verbose-gated: every ORPHAN line is accounted for by a GETHEADERS to that peer or this line.
            std::cerr << "[HeadersManager] ORPHAN: request to peer " << peer << " not sent (" << refused << ")" << std::endl;
        }
        return false;
    }

    auto total_start = std::chrono::steady_clock::now();
    size_t totalProcessed = 0;

    // =========================================================================
    // COMMON ANCESTOR OPTIMIZATION (Bug #180)
    // =========================================================================
    // If all headers in this batch are below our current best height AND we can
    // verify a sample matches, skip the expensive hash computation entirely.
    // This dramatically speeds up fork chain sync through shared history.
    int endHeight = startHeight + static_cast<int>(headers.size()) - 1;
    bool skipHashComputation = false;

    // CHECK ALL HEADERS for duplicate detection
    // =========================================================================
    // If all headers in this batch are below our current best height AND all
    // headers' hashPrevBlock match our stored hashes, skip hash computation.
    // This is O(n) map lookups (microseconds) vs O(n) hash computations (100+ seconds).
    // =========================================================================

    // Track the stored hash at endHeight for FAST PATH m_last_request_hash update
    uint256 storedHashAtEndHeight;
    std::vector<uint256> storedHashes;   // D5 E4: the shared-history path's per-header hashes (used only if the path is taken)

    if (endHeight <= nBestHeight && startHeight > 0) {
        std::lock_guard<std::mutex> lock(cs_headers);
        bool allMatch = true;

        for (size_t i = 0; i < headers.size(); ++i) {
            int height = startHeight + static_cast<int>(i);
            int prevHeight = height - 1;

            // Every header's hashPrevBlock must match our stored hash at prevHeight
            auto prevHeightIt = mapHeightIndex.find(prevHeight);
            if (prevHeightIt == mapHeightIndex.end() || prevHeightIt->second.empty()) {
                allMatch = false;
                break;
            }

            uint256 storedPrevHash = *prevHeightIt->second.begin();
            if (headers[i].hashPrevBlock != storedPrevHash) {
                allMatch = false;
                break;
            }

            // BUG FIX #182: Also verify the header at THIS height matches the incoming header
            // Two different blocks can have the same parent (fork scenario), so we must
            // verify the actual header content matches, not just the parent hash.
            auto heightIt = mapHeightIndex.find(height);
            if (heightIt == mapHeightIndex.end() || heightIt->second.empty()) {
                // No header stored at this height - cannot skip
                allMatch = false;
                break;
            }

            uint256 storedHashAtHeight = *heightIt->second.begin();
            auto storedIt = mapHeaders.find(storedHashAtHeight);
            if (storedIt == mapHeaders.end()) {
                allMatch = false;
                break;
            }

            // Compare ALL header fields to confirm it's truly the same header
            const CBlockHeader& stored = storedIt->second.header;
            if (headers[i].nVersion != stored.nVersion ||
                headers[i].hashPrevBlock != stored.hashPrevBlock ||
                headers[i].hashMerkleRoot != stored.hashMerkleRoot ||
                headers[i].nTime != stored.nTime ||
                headers[i].nBits != stored.nBits ||
                headers[i].nNonce != stored.nNonce) {
                // Header fields differ - this is a FORK, cannot skip
                allMatch = false;
                break;
            }

            // Track the last (endHeight) stored hash for FAST PATH
            storedHashAtEndHeight = storedHashAtHeight;
            if (facts) storedHashes.push_back(storedHashAtHeight);
        }

        if (allMatch) {
            skipHashComputation = true;
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] OPTIMIZATION: Skipping hash computation for heights "
                          << startHeight << "-" << endHeight << " (shared history)" << std::endl;
        }
    }

    // FAST PATH: If all headers are shared history, return immediately
    // Do this BEFORE allocating allHashes to avoid unnecessary memory allocation
    if (skipHashComputation) {
        // BUG FIX #183: Update m_last_request_hash with our STORED hash at endHeight
        // This ensures the next GETHEADERS uses a hash we KNOW exists in our chain,
        // rather than the hash computed from incoming headers (which may differ).
        {
            std::lock_guard<std::mutex> lock(cs_headers);
            m_last_request_hash = storedHashAtEndHeight;
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] FAST PATH: Updated m_last_request_hash to stored hash at height "
                          << endHeight << " (" << storedHashAtEndHeight.GetHex().substr(0, 16) << "...)" << std::endl;
        }
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] FAST PATH: Skipped " << headers.size()
                      << " shared history headers (already stored)" << std::endl;

        // BUG FIX #183 Part 2: Request more headers NOW with the updated m_last_request_hash
        // The previous GETHEADERS was sent before this update, so we need to send another.
        // BUG FIX: Use dynamic best_known_height instead of static start_height.
        int peer_height = GetPeerStartHeight(peer);
        if (g_node_context.peer_manager) {
            auto p = g_node_context.peer_manager->GetPeer(peer);
            if (p && p->best_known_height > peer_height) {
                peer_height = p->best_known_height;
            }
        }
        if (peer_height > 0 && endHeight < peer_height) {
            SyncHeadersFromPeer(peer, peer_height, true);  // force=true to bypass dedup
        }

        if (facts) { facts->kind = HeadersMessageFacts::Kind::CONNECTED; facts->hashes = std::move(storedHashes); }
        return true;
    }

    // =========================================================================
    // STEP 1: Compute ALL hashes in PARALLEL using N worker threads
    // =========================================================================
    // Use fixed number of threads (= CPU cores) to avoid thread creation overhead.
    // Each thread processes a chunk of headers, reusing its thread-local RandomX VM.
    // This is MUCH faster than spawning 100 threads per batch.

    const size_t numWorkers = std::min(size_t(8), headers.size());  // Cap at 8 workers
    const size_t chunkSize = (headers.size() + numWorkers - 1) / numWorkers;

    std::vector<uint256> allHashes(headers.size());
    std::vector<std::future<void>> workers;
    workers.reserve(numWorkers);

    auto hash_start = std::chrono::steady_clock::now();

    for (size_t w = 0; w < numWorkers; ++w) {
        size_t start = w * chunkSize;
        size_t end = std::min(start + chunkSize, headers.size());
        if (start >= end) break;

        workers.push_back(std::async(std::launch::async, [&headers, &allHashes, start, end]() {
            // Each worker processes its chunk sequentially, reusing thread-local RandomX VM
            for (size_t i = start; i < end; ++i) {
                allHashes[i] = headers[i].GetHash();
            }
        }));
    }

    // Wait for all workers to complete
    for (auto& worker : workers) {
        worker.get();
    }

    auto hash_end = std::chrono::steady_clock::now();
    auto hash_ms = std::chrono::duration_cast<std::chrono::milliseconds>(hash_end - hash_start).count();

    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[HeadersManager] Parallel hash computation: " << headers.size()
                  << " headers, " << numWorkers << " workers, " << hash_ms << "ms" << std::endl;
    }

    // =========================================================================
    // STEP 2: Store ALL headers progressively in batches (for block download)
    // =========================================================================
    // Even though hashes are already computed, we store in batches to release
    // cs_headers lock periodically, allowing block processing to proceed.

    size_t prevTotalProcessed = 0;  // For incremental processed count updates
    for (size_t batchStart = 0; batchStart < headers.size(); batchStart += BATCH_SIZE) {
        size_t batchEnd = std::min(batchStart + BATCH_SIZE, headers.size());
        size_t batchSize = batchEnd - batchStart;

        // STEP 2: Store this batch (brief lock)
        {
            std::lock_guard<std::mutex> lock(cs_headers);

            const HeaderWithChainWork* pprev = nullptr;

            // Find parent for first header in batch
            if (batchStart == 0) {
                uint256 genesisHash = Genesis::GetGenesisHash();
                if (headers[0].hashPrevBlock == genesisHash || headers[0].hashPrevBlock.IsNull()) {
                    // BUG FIX: Look up genesis in mapHeaders to get cumulative chain work
                    // Previously left pprev=nullptr, causing chainWork to not accumulate
                    auto genesisIt = mapHeaders.find(genesisHash);
                    if (genesisIt != mapHeaders.end()) {
                        pprev = &genesisIt->second;
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[HeadersManager] Batch 0: Genesis found, chainWork="
                                      << pprev->chainWork.GetHex().substr(pprev->chainWork.GetHex().length() > 16 ? pprev->chainWork.GetHex().length() - 16 : 0)
                                      << std::endl;
                    } else {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[HeadersManager] Batch 0: Genesis not in mapHeaders, pprev=NULL" << std::endl;
                    }
                } else {
                    auto parentIt = mapHeaders.find(headers[0].hashPrevBlock);
                    if (parentIt != mapHeaders.end()) {
                        pprev = &parentIt->second;
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[HeadersManager] Batch 0: Parent found at height " << pprev->height << std::endl;
                    } else {
                        // BUG: This should have been caught by the initial lookup!
                        std::cerr << "[HeadersManager] BUG: Batch 0 parent lookup failed but initial lookup succeeded!" << std::endl;
                        std::cerr << "[HeadersManager] BUG: hashPrevBlock=" << headers[0].hashPrevBlock.GetHex().substr(0, 16)
                                  << " mapHeaders.size=" << mapHeaders.size() << std::endl;
                        // Don't return false here - we already validated in initial lookup
                        // This might indicate a race condition
                    }
                }
            } else if (!prevHash.IsNull()) {
                auto parentIt = mapHeaders.find(prevHash);
                if (parentIt != mapHeaders.end()) {
                    pprev = &parentIt->second;
                } else {
                    std::cerr << "[HeadersManager] BUG: Subsequent batch parent lookup failed!" << std::endl;
                    std::cerr << "[HeadersManager] BUG: prevHash=" << prevHash.GetHex().substr(0, 16)
                              << " mapHeaders.size=" << mapHeaders.size() << std::endl;
                }
            }

            // The parent was stored when this message (or the batch before) was looked at, and was refused, not scored,
            // since then. Stored now, these headers would stand on nothing, at height 1.
            if (pprev == nullptr && m_unscoredRefusedHashes.count(headers[batchStart].hashPrevBlock)) {
                RefuseLinkedFromLocked(headers, allHashes, batchStart);
                return false;
            }

            for (size_t i = 0; i < batchSize; ++i) {
                const CBlockHeader& header = headers[batchStart + i];
                int expectedHeight = startHeight + batchStart + i;

                // Check if height exists
                auto heightIt = mapHeightIndex.find(expectedHeight);
                bool heightHasHeaders = (heightIt != mapHeightIndex.end() && !heightIt->second.empty());

                // Patch H (v4.0.22) -- Same silent-drop bug as ProcessHeaders
                // FAST PATH 1. PRIOR BUG: when below checkpoint and we already
                // had ANY header at this height, code picked
                // *heightIt->second.begin() (first-arrived sibling) and dropped
                // the incoming header without comparing hashes. Competing
                // siblings were never stored, so chain selection could not
                // reorg from a wrong-fork sibling to the canonical sibling.
                // Fix: use the actual incoming hash for true-duplicate check;
                // store competing siblings so UpdateBestHeader can compare
                // cumulative chain work and pick the canonical chain.
                uint256 storageHash = allHashes[batchStart + i];

                if (expectedHeight <= checkpointHeight) {
                    auto existingIt = mapHeaders.find(storageHash);
                    if (existingIt != mapHeaders.end()) {
                        // True duplicate (same hash) -- advance pprev and skip.
                        UpdateBestHeader(storageHash);
                        pprev = &existingIt->second;
                        prevHash = storageHash;
                        continue;
                    }
                    // New header at this height (empty slot or competing sibling).
                    // Store with cumulative chain work but skip PoW validation
                    // (below checkpoint, trust anchor handles validity).
                    int height = pprev ? (pprev->height + 1) : expectedHeight;
                    // v4.1 site 4/5: header-time checkpoint enforcement (BEFORE store)
                    if (!CheckpointCheckHeader(height, storageHash)) {
                        if (g_node_context.peer_manager) {
                            g_node_context.peer_manager->Misbehaving(peer, 20, MisbehaviorType::INVALID_BLOCK_HEADER);
                        }
                        return false;
                    }
                    uint256 chainWork = CalculateChainWork(header, pprev);
                    HeaderWithChainWork headerData(header, height);
                    headerData.chainWork = chainWork;
                    if (!AdmitHeader(storageHash, headerData, "Queue below-checkpoint")) {
                        return false;
                    }
                    AddToHeightIndex(storageHash, height);
                    UpdateChainTips(storageHash);   // register competing tip
                    UpdateBestHeader(storageHash);  // re-evaluate active chain

                    // Phase 6 PR6.1 (v1.5 fix-up 2026-04-27 per dual-validation):
                    // chain_selector wiring on the QueueHeadersForValidation
                    // below-checkpoint async path. Both reviewers (Cursor +
                    // subagent) flagged the original overnight diff missed
                    // these mapHeaders writes — this is the busiest path
                    // during IBD.
                    if (g_node_context.chain_selector) {
                        (void)g_node_context.chain_selector->ProcessNewHeader(header);
                    }

                    pprev = &mapHeaders[storageHash];
                    prevHash = storageHash;
                    totalProcessed++;
                    continue;  // Skip PoW validation but header is now stored
                }


                // Skip TRUE duplicates (same hash already exists)
                if (mapHeaders.find(storageHash) != mapHeaders.end()) {
                    // BUG FIX: Recalculate chainwork if pprev gives higher work.
                    // Headers stored from a previous sync may have pprev=NULL (tiny
                    // chainwork) because their parent wasn't in mapHeaders at the time.
                    // Now pprev is available — recalculate and update if higher.
                    auto& stored = mapHeaders[storageHash];
                    if (pprev) {
                        uint256 newChainWork = CalculateChainWork(headers[batchStart + i], pprev);
                        if (ChainWorkGreaterThan(newChainWork, stored.chainWork)) {
                            stored.chainWork = newChainWork;
                            SetEntryHeight(stored, storageHash, pprev->height + 1);
                        }
                    }
                    UpdateBestHeader(storageHash);
                    pprev = &stored;
                    prevHash = storageHash;
                    continue;
                }

                // FORK DETECTION: Only relevant above checkpoint
                if (heightHasHeaders && expectedHeight > checkpointHeight) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[HeadersManager] Fork header queued at height " << expectedHeight << std::endl;
                }

                // Quick validate (structure only - fast, fork-aware timestamp limit)
                if (!QuickValidateHeader(header, pprev ? &pprev->header : nullptr, expectedHeight)) {
                    return false;
                }

                // Calculate height and chain work
                int height = pprev ? (pprev->height + 1) : 1;
                uint256 chainWork = CalculateChainWork(header, pprev);

                // v4.1 site 5/5: header-time checkpoint enforcement (BEFORE store)
                if (!CheckpointCheckHeader(height, storageHash)) {
                    if (g_node_context.peer_manager) {
                        g_node_context.peer_manager->Misbehaving(peer, 20, MisbehaviorType::INVALID_BLOCK_HEADER);
                    }
                    return false;
                }

                // 2026-09-02 (review F-4): a header this node has already REJECTED —
                // failed proof, invalidated with its descendants — must not be
                // re-admitted here. m_rejectedHashes was consulted only on the
                // synchronous ProcessHeaders fallback (:396), never on this wired
                // path, so "cannot be re-admitted" was untrue for every header that
                // actually arrives from the network. Same hash => same verdict.
                if (m_rejectedHashes.count(storageHash)) {
                    // "Refused, not scored" (a wrong reward shape, remembered by InvalidateHeaderUnscored): the header is
                    // dropped with no score. A node that has not updated passes such a block on honestly, and an updated
                    // node must not ban it for that. Every other refused hash is scored 20, as before.
                    const bool scoreIt = m_unscoredRefusedHashes.count(storageHash) == 0;
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[HeadersManager] Refusing previously-rejected header at height "
                                  << height << " hash=" << storageHash.GetHex().substr(0, 16)
                                  << "... from peer " << peer << (scoreIt ? "" : " (not scored)") << std::endl;
                    if (scoreIt && g_node_context.peer_manager) {
                        g_node_context.peer_manager->Misbehaving(peer, 20, MisbehaviorType::INVALID_BLOCK_HEADER);
                    }
                    if (!scoreIt) RefuseLinkedFromLocked(headers, allHashes, batchStart + i + 1);   // and what stands on it
                    return false;
                }

                // Store header
                HeaderWithChainWork headerData(header, height);
                headerData.chainWork = chainWork;
                if (!AdmitHeader(storageHash, headerData, "Queue above-checkpoint")) {
                    return false;
                }
                AddToHeightIndex(storageHash, height);
                UpdateChainTips(storageHash);
                UpdateBestHeader(storageHash);

                // Phase 6 PR6.1 (v1.5 fix-up 2026-04-27 per dual-validation):
                // chain_selector wiring on the QueueHeadersForValidation
                // above-checkpoint path. Companion to the below-checkpoint
                // wiring ~50 lines above. Both reviewers flagged this gap.
                if (g_node_context.chain_selector) {
                    (void)g_node_context.chain_selector->ProcessNewHeader(header);
                }

                // Queue for background PoW validation (only for blocks above checkpoint)
                if (expectedHeight > checkpointHeight) {
                    std::lock_guard<std::mutex> vlock(m_validation_mutex);
                    m_validation_queue.emplace(peer, header, height, chainWork);
                }

                // Update for next iteration
                pprev = &mapHeaders[storageHash];
                prevHash = storageHash;
                totalProcessed++;
            }
        }  // Release cs_headers lock after each batch - allows block downloading to progress

        // BUG FIX: Update processed count incrementally after each batch.
        // Previously only updated after ALL 2000 headers finished (~74s on seed servers).
        // The IBD stall detector checks GetProcessedCount() for progress, but saw zero
        // during the entire processing window. On any CPU slower than seed servers,
        // this exceeded the 81s stall timeout → infinite stall/retry loop at height=0.
        if (totalProcessed > prevTotalProcessed) {
            m_headers_processed_count.fetch_add(totalProcessed - prevTotalProcessed);
            prevTotalProcessed = totalProcessed;
        }

        // Log batch progress
        if (batchStart > 0 && batchStart % 500 == 0 && g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[HeadersManager] Batch progress: " << totalProcessed
                      << "/" << headers.size() << " headers stored" << std::endl;
        }
    }  // End batch loop

    // Update peer state (final update after all batches)
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        if (!headers.empty() && !prevHash.IsNull()) {
            auto it = mapHeaders.find(prevHash);
            if (it != mapHeaders.end()) {
                UpdatePeerState(peer, prevHash, it->second.height);
            }
        }
    }

    // D5 E4: the message connected and was stored; every header's hash, in message order
    if (facts) { facts->kind = HeadersMessageFacts::Kind::CONNECTED; facts->hashes = allHashes; }

    // Wake up validation thread (only if we queued any for validation)
    m_validation_cv.notify_one();

    auto total_end = std::chrono::steady_clock::now();
    auto total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(total_end - total_start).count();
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Progressive processing complete: " << totalProcessed
                  << " headers stored in " << total_ms << "ms (hashes: " << hash_ms << "ms)" << std::endl;

    // Note: m_headers_processed_count already updated incrementally in batch loop above.
    // Final update for any remainder not covered by batch boundaries.
    if (totalProcessed > prevTotalProcessed) {
        m_headers_processed_count.fetch_add(totalProcessed - prevTotalProcessed);
    }

    // BUG FIX #183: Update m_last_request_hash AFTER successful processing
    // Use the hash of the last stored header (prevHash tracks this during processing)
    if (!prevHash.IsNull()) {
        std::lock_guard<std::mutex> lock(cs_headers);
        m_last_request_hash = prevHash;
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] Updated m_last_request_hash to last stored hash: "
                      << prevHash.GetHex().substr(0, 16) << "..." << std::endl;
    }

    // BUG FIX #184: Request more headers AFTER processing completes (SSOT)
    // This ensures m_last_request_hash is set correctly before the request is sent.
    // Previously, the request was sent from QueueRawHeadersForProcessing BEFORE
    // processing, causing infinite loops with stale hash values.
    // BUG FIX: Use dynamic best_known_height instead of static start_height.
    // start_height is set at VERSION handshake and never updates - if the peer's
    // chain grows during our sync, we'd stop requesting headers prematurely.
    int peer_height = GetPeerStartHeight(peer);
    if (g_node_context.peer_manager) {
        auto p = g_node_context.peer_manager->GetPeer(peer);
        if (p && p->best_known_height > peer_height) {
            peer_height = p->best_known_height;
        }
    }
    if (peer_height > 0 && !prevHash.IsNull()) {
        SyncHeadersFromPeer(peer, peer_height);
    }

    return true;
}

bool CHeadersManager::StartValidationThread()
{
    if (m_validation_running.load()) {
        std::cerr << "[HeadersManager] Validation thread pool already running" << std::endl;
        return false;
    }

    // IBD Redesign Phase 2: Spawn N worker threads where N = CPU cores
    // This parallelizes RandomX hash computation for massive speedup
    m_hash_worker_count = std::thread::hardware_concurrency();
    if (m_hash_worker_count == 0) {
        m_hash_worker_count = 4;  // Fallback if detection fails
    }
    // Cap at 8 threads to avoid memory contention with RandomX VMs
    if (m_hash_worker_count > 8) {
        m_hash_worker_count = 8;
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Starting " << m_hash_worker_count
                  << " hash worker threads (Phase 2 parallel validation)..." << std::endl;

    m_validation_running.store(true);
    m_processor_running.store(true);
    m_spawned_threads.store(0);

    try {
        // Start hash worker threads
        m_hash_workers.reserve(m_hash_worker_count);
        for (size_t i = 0; i < m_hash_worker_count; ++i) {
            m_hash_workers.emplace_back(&CHeadersManager::ValidationWorkerThread, this);
            m_spawned_threads.fetch_add(1);  // observability: counted at launch
        }
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] " << m_hash_worker_count << " hash workers started" << std::endl;

        // Start header processor thread (offloads P2P thread)
        m_header_processor_thread = std::thread(&CHeadersManager::HeaderProcessorThread, this);
        m_spawned_threads.fetch_add(1);  // observability: counted at launch
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] Header processor thread started" << std::endl;

        // ⚠️ DECLARED AFTER THE SPAWNS SUCCEED, NOT BEFORE THEM. A declaration made
        // before a std::thread constructor that then THROWS leaves a name nobody will
        // ever answer for, and the startup census refuses to start the node over a
        // thread that does not exist — a false positive that bricks a node. Declaring
        // after the spawn is safe in the other direction: a thread that checkpoints
        // before its declaration lands is simply already in the registered set, and
        // the census only ever asks for declared-minus-registered.
        // The hash-worker pool declares its size: one worker's checkpoint must not
        // stand in for its siblings (the registry counts threads, not names).
        g_chainstate.DeclareEpochParticipant("headers-validation",
                                             m_hash_workers.size());
        g_chainstate.DeclareEpochParticipant("headers-processor");

        return true;
    } catch (const std::exception& e) {
        m_validation_running.store(false);
        m_processor_running.store(false);
        // Join any threads that were started
        for (auto& thread : m_hash_workers) {
            if (thread.joinable()) {
                thread.join();
            }
        }
        m_hash_workers.clear();
        if (m_header_processor_thread.joinable()) {
            m_raw_queue_cv.notify_all();
            m_header_processor_thread.join();
        }
        std::cerr << "[HeadersManager] Failed to start threads: " << e.what() << std::endl;
        return false;
    }
}

void CHeadersManager::StopValidationThread()
{
    if (!m_validation_running.load() && !m_processor_running.load()) {
        return;
    }
    // v4.6.0 lane E: how many of these threads were still running when this
    // stop began (read BEFORE the flags are cleared), for the marker below.
    const int running_at_stop = m_live_threads.load();

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Stopping " << m_hash_workers.size()
                  << " hash worker threads and header processor..." << std::endl;

    // Stop all threads. v4.6.0 lane E (lost wakeup): each flag is written
    // under the mutex its waiters hold while they check their predicate
    // (m_validation_mutex for the hash workers, m_raw_queue_mutex for the
    // header processor), and the notify follows the release. Both waits are
    // UNTIMED, so a store + notify landing between a waiter's check and its
    // wait was lost and the join below never returned.
    {
        std::lock_guard<std::mutex> lock(m_validation_mutex);
        m_validation_running.store(false);
    }
    {
        std::lock_guard<std::mutex> lock(m_raw_queue_mutex);
        m_processor_running.store(false);
    }
    m_validation_cv.notify_all();  // Wake all validation workers
    m_raw_queue_cv.notify_all();   // Wake header processor

    // VEU fold R1: N, the number of threads spawned (hash workers plus the
    // processor), is the LAUNCH-time counter, not a stop-time read of the
    // vector / joinable(): an earlier detach or removal lowers J but not N.
    const int spawned = m_spawned_threads.load();
    // Join hash worker threads
    int joined = 0;
    for (auto& thread : m_hash_workers) {
        if (thread.joinable()) {
            thread.join();
            ++joined;
        }
    }
    m_hash_workers.clear();

    // Join header processor thread
    if (m_header_processor_thread.joinable()) {
        m_header_processor_thread.join();
        ++joined;
    }
    // v4.6.0 lane E: a COMPLETION marker -- every headers-manager thread (the
    // hash workers and the header processor, CNode* holders) has exited.
    // Logged only when threads were spawned (spawned > 0), with the live
    // count read at the start.
    // The unwind-order arm (scripts/shutdown_unwind_order_test.sh) asserts
    // it precedes the CNode free and that the live count is at least 1.
    if (spawned > 0) {
        try {
            LogPrintf(ALL, INFO, "[Shutdown] joined: headers-manager threads (%d joined, %d spawned, %d running when the stop began)",
                      joined, spawned, running_at_stop);
        } catch (...) {}
    }

    // Clear remaining queues
    {
        std::lock_guard<std::mutex> lock(m_validation_mutex);
        while (!m_validation_queue.empty()) {
            m_validation_queue.pop();
        }
    }
    {
        std::lock_guard<std::mutex> lock(m_raw_queue_mutex);
        while (!m_raw_header_queue.empty()) {
            m_raw_header_queue.pop();
        }
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] All threads stopped. Validated: "
                  << m_validated_count.load() << ", Failures: "
                  << m_validation_failures.load() << std::endl;
}

void CHeadersManager::PauseHeaderProcessing()
{
    if (m_processing_paused.load()) {
        return;  // Already paused
    }

    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[HeadersManager] Pausing header processing for fork recovery..." << std::endl;
        std::cout.flush();
    }

    // Set paused flag - workers will check this before starting new work
    m_processing_paused.store(true);

    // Wait for any active workers to finish (with timeout to prevent deadlock)
    {
        std::unique_lock<std::mutex> lock(m_pause_mutex);
        auto timeout = std::chrono::seconds(10);
        bool finished = m_pause_cv.wait_for(lock, timeout, [this] {
            return m_active_workers.load() == 0;
        });

        if (!finished) {
            std::cerr << "[HeadersManager] WARNING: Timeout waiting for workers, continuing anyway ("
                      << m_active_workers.load() << " workers still active)" << std::endl;
        }
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Header processing paused" << std::endl;
}

void CHeadersManager::ResumeHeaderProcessing()
{
    if (!m_processing_paused.load()) {
        return;  // Not paused
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Resuming header processing..." << std::endl;
    m_processing_paused.store(false);

    // Wake up any waiting workers
    m_validation_cv.notify_all();
    m_raw_queue_cv.notify_all();
}

size_t CHeadersManager::GetValidationQueueDepth() const
{
    std::lock_guard<std::mutex> lock(m_validation_mutex);
    return m_validation_queue.size();
}

void CHeadersManager::ValidationWorkerThread()
{
    LiveThreadScope live_scope(m_live_threads);  // v4.6.0 lane E: see StopValidationThread()
    // IBD Redesign Phase 2: This runs in N parallel threads
    // Each thread has its own RandomX VM via thread-local storage in randomx_hash_thread()

    while (m_validation_running.load()) {
        // Check if paused for fork recovery - wait until unpaused
        if (m_processing_paused.load()) {
            // ⚠️ THE PAUSE PATH PINNED ONLINE FOR AS LONG AS THE PAUSE LASTED,
            // and "never the duration of a wait" was false here. A fork recovery can
            // hold this pause open indefinitely; the loop then spins 10 ms at a time
            // with this thread's epoch frozen at its last checkpoint, pinning every
            // entry unlinked meanwhile. It holds nothing in this branch -- it has not
            // dequeued anything -- so it should not be in the calculation at all.
            // Scoped to the sleep, so the next iteration re-enters before it can
            // dequeue.
            //
            // (Round-4 panel named ONE of these. There are TWO, in
            // ValidationWorkerThread and HeaderProcessorThread, with identical
            // bodies -- the sibling was found by grepping the shape rather than
            // fixing the line that was reported.)
            EpochOfflineScope offline(&g_chainstate);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }

        PendingValidation pending;

        // DEFERRED-RECLAMATION CHECKPOINT — before the wait, not after the work.
        // At the loop top this thread has finished the previous unit and started
        // no new one, so it holds no CBlockIndex*. Publishing here means a thread
        // that then sleeps (idle node, empty queue) pins NOTHING while it sleeps;
        // the pin is one unit of work, never the duration of a wait.
        g_chainstate.EpochCheckpoint("headers-validation");

        // Wait for work
        {
            std::unique_lock<std::mutex> lock(m_validation_mutex);

            {
                // OFFLINE FOR THE DURATION OF THE WAIT. Checkpointing before the wait
                // publishes an epoch that then FREEZES while this thread is parked, pinning
                // every entry unlinked afterwards -- a server asleep in accept() for an hour
                // pins an hour of evictions, which is what made the design note's "parked
                // threads pin nothing" false. Going offline removes this thread from the
                // quiescent-state calculation entirely, exactly as an exited thread is
                // removed; the scope re-enters on EVERY exit path, before anything is
                // resolved.
                EpochOfflineScope offline(&g_chainstate);
                m_validation_cv.wait(lock, [this] {
                    return !m_validation_running.load() || !m_validation_queue.empty() || m_processing_paused.load();
                });
            }

            if (!m_validation_running.load()) {
                break;
            }

            // Recheck pause state after waking
            if (m_processing_paused.load() || m_validation_queue.empty()) {
                continue;
            }

            pending = m_validation_queue.front();
            m_validation_queue.pop();

            // RACE FIX: Increment INSIDE lock scope so pause can't miss us
            m_active_workers++;
        }

        // Validate PoW (expensive - runs outside lock, unless checkpointed)
        bool valid = FullValidateHeader(pending.header, pending.height);

        // 2026-09-02 (review F-5/F-7): act on a FAILED proof BEFORE signalling this
        // worker idle. The decrement below is what a pause-waiter observes; if the
        // mutation ran after it, a paused caller could proceed while this worker
        // was still removing headers underneath it (F-7). And the score depends on
        // WHY FullValidateHeader failed (F-5): a non-VDF header can only fail on
        // the proof itself, which no honest peer can relay -> ban threshold. A
        // VDF-version header below vdfActivationHeight (on DIL that height is
        // 999999999, so ANY nVersion>=4 header) fails for a version/activation
        // reason, not a forged proof -> remove it, score it, do not ban.
        if (!valid) {
            m_validation_failures++;
            const bool proofFailure = !pending.header.IsVDFBlock();
            std::cerr << "[HeadersManager] " << (proofFailure ? "PoW FAILED" : "VDF header below activation")
                      << " for header at height " << pending.height
                      << " hash=" << pending.header.GetHash().GetHex().substr(0, 16) << "..."
                      << " from peer " << pending.peer << std::endl;
            // Remove the header and every descendant, record the hash as rejected
            // (consulted at admission since F-4), re-select best. mapHeaders is
            // keyed by header.GetHash() at both store sites, so this is exact.
            InvalidateHeader(pending.header.GetHash());
            if (g_node_context.peer_manager && pending.peer >= 0) {
                g_node_context.peer_manager->Misbehaving(
                    pending.peer, proofFailure ? 100 : 20, MisbehaviorType::INVALID_BLOCK_HEADER);
            }
        }

        // Decrement active workers and notify pause waiter if needed
        if (--m_active_workers == 0 && m_processing_paused.load()) {
            std::lock_guard<std::mutex> lock(m_pause_mutex);
            m_pause_cv.notify_all();
        }

        if (valid) {
            m_validated_count++;

            // Log progress periodically
            size_t count = m_validated_count.load();
            if (count % 100 == 0 && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[HeadersManager] Validated " << count << " headers (height "
                          << pending.height << ")" << std::endl;
            }
        }
        // (failure handling moved ABOVE the idle-signal decrement — see F-5/F-7 note)
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Validation worker thread stopped" << std::endl;
}

// ============================================================================
// Async Raw Header Processing (P2P Thread Offload)
// ============================================================================

bool CHeadersManager::QueueRawHeadersForProcessing(NodeId peer, std::vector<CBlockHeader> headers)
{
    // Instant return - just queue the headers for background processing
    // P2P thread only computes ONE hash (for prefetch locator)

    if (headers.empty()) {
        return true;
    }

    size_t header_count = headers.size();
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Queueing " << header_count
                  << " raw headers from peer " << peer << " for async processing" << std::endl;

    // Note: We no longer compute the last header's hash here.
    // m_last_request_hash is updated by AddHeaders AFTER validation.
    // This avoids the premature hash update that caused sync loops.

    {
        std::lock_guard<std::mutex> lock(m_raw_queue_mutex);
        m_raw_header_queue.push({peer, std::move(headers)});
    }

    m_raw_queue_cv.notify_one();

    // BUG FIX #184: DO NOT request headers here (before processing)!
    // The async worker will call SyncHeadersFromPeer AFTER processing completes,
    // using the correct m_last_request_hash (SSOT principle).
    // Requesting here caused infinite loops because m_last_request_hash was stale.

    return true;
}

bool CHeadersManager::IsAncestorAt(const uint256& best_known, int h, const uint256& hash)
{
    std::lock_guard<std::mutex> lock(cs_headers);
    // E1 domain: the requested hash is in the tree at exactly h, best_known at or above h.
    auto hit = mapHeaders.find(hash);
    if (hit == mapHeaders.end() || hit->second.height != h) return false;
    auto tit = mapHeaders.find(best_known);
    if (tit == mapHeaders.end() || tit->second.height < h) return false;
    if (best_known == hash) return true;

    const auto in_cache = [&](const uint256& x, int xh) {
        const long i = static_cast<long>(m_anc_top_h) - xh;
        return i >= 0 && static_cast<size_t>(i) < m_anc_chain.size() && m_anc_chain[static_cast<size_t>(i)] == x;
    };
    // Walk down from best_known until height h, or until a node the cached path already holds.
    std::vector<uint256> walked;
    uint256 cur = best_known;
    int ch = tit->second.height;
    bool hit_cache = false;
    while (ch > h) {
        if (in_cache(cur, ch)) { hit_cache = true; break; }
        auto it = mapHeaders.find(cur);
        if (it == mapHeaders.end() || it->second.height != ch) return false;
        walked.push_back(cur);
        cur = it->second.hashPrevBlock;
        --ch;
    }
    if (hit_cache) {
        // cur is on the cached path at height ch > h: extend the path downward to h if it stops short.
        while (m_anc_top_h - static_cast<int>(m_anc_chain.size()) + 1 > h) {
            const int bottom_h = m_anc_top_h - static_cast<int>(m_anc_chain.size()) + 1;
            auto it = mapHeaders.find(m_anc_chain.back());
            if (it == mapHeaders.end() || it->second.height != bottom_h) { m_anc_chain.clear(); return false; }
            if (m_anc_chain.size() >= kAncestryCacheMax) return false;   // too long to keep: answer "not announced"
            m_anc_chain.push_back(it->second.hashPrevBlock);
        }
        return m_anc_chain[static_cast<size_t>(m_anc_top_h - h)] == hash;
    }
    // ch == h: cur must be the tree node at h.
    auto it = mapHeaders.find(cur);
    if (it == mapHeaders.end() || it->second.height != h) return false;
    if (walked.size() >= kAncestryCacheMinWalk && walked.size() < kAncestryCacheMax) {
        walked.push_back(cur);
        m_anc_top_h = tit->second.height;
        m_anc_chain = std::move(walked);
    }
    return cur == hash;
}

void CHeadersManager::CommitHeadersEvidence(CBlockTracker* tracker, NodeId peer, const std::vector<CBlockHeader>& headers,
                                            const HeadersMessageFacts& facts,
                                            const std::function<void(bool)>& between_sections)
{
    if (!tracker || headers.empty() || facts.kind == HeadersMessageFacts::Kind::NONE) return;
    std::lock_guard<std::mutex> commit_lock(m_evidence_commit_mutex);   // held across the walk, the cs_headers section and the commit
    bool repeat = false;
    if (facts.kind == HeadersMessageFacts::Kind::ORPHAN) {
        // A9b: a non-connecting message writes ONE `unknown` ring entry (its last header) and nothing else.
        const uint256 last = headers.back().GetHash();
        tracker->CommitHeaders(peer, CPeerDownloadClock::Watch{}, last, /*connects=*/false, /*more_work=*/false,
                               {{last, false}}, {}, {}, repeat);
        return;
    }
    if (facts.hashes.empty()) return;
    const uint256 last = facts.hashes.back();
    CPeerDownloadClock::Watch w = tracker->BeginWalk(peer);   // first clock section (P6); the clock is released here
    bool first = true;
    for (;;) {
        bool more_work = false;
        int last_height = -1;
        std::vector<std::pair<uint256, bool>> ancestry;
        {
            // The tree facts, under cs_headers and with the clock released; cs_headers is released before the commit.
            std::lock_guard<std::mutex> lock(cs_headers);
            uint256 bk;
            bool have_bk = false;
            if (first) {
                auto lit = mapHeaders.find(last);
                if (lit != mapHeaders.end()) {
                    last_height = lit->second.height;
                    auto bit = w.has_best_known ? mapHeaders.find(w.best_known) : mapHeaders.end();
                    more_work = bit == mapHeaders.end() || ChainWorkGreaterThan(lit->second.chainWork, bit->second.chainWork);
                }
            }
            if (more_work) { bk = last; have_bk = true; }
            else if (w.has_best_known) { bk = w.best_known; have_bk = true; }
            if (have_bk && !w.u_slots.empty()) {
                // ancestor_at(best_known, h) for each unannounced slot: ONE walk down from best_known
                int min_h = w.u_slots.front().height;
                for (const auto& u : w.u_slots) min_h = std::min(min_h, u.height);
                std::map<int, uint256> at;
                uint256 cur = bk;
                for (;;) {
                    auto it = mapHeaders.find(cur);
                    if (it == mapHeaders.end() || it->second.height < min_h) break;
                    at[it->second.height] = cur;
                    if (it->second.height == 0 || it->second.hashPrevBlock.IsNull()) break;
                    cur = it->second.hashPrevBlock;
                }
                for (const auto& u : w.u_slots) {
                    auto a = at.find(u.height);
                    ancestry.emplace_back(u.hash, a != at.end() && a->second == u.hash);
                }
            }
        }   // cs_headers released
        if (between_sections) between_sections(first);   // the P6 seam between the two clock sections (tests only)
        std::vector<std::pair<uint256, bool>> recorded;
        std::vector<uint256> refresh;
        if (first) {
            if (more_work) recorded.emplace_back(last, true);                   // A4: the last header only
            else for (const uint256& h : facts.hashes) recorded.emplace_back(h, true);   // P1-3: every header
            refresh = facts.hashes;                                             // step 4: ring flags -> known
        }
        const bool advanced = tracker->CommitHeaders(peer, w, last, /*connects=*/first, /*more_work=*/more_work,
                                                     recorded, refresh, ancestry, repeat);
        if (advanced && g_node_context.peer_manager && last_height >= 0)
            g_node_context.peer_manager->UpdatePeerBestKnownTip(peer, last_height, last);   // the peer's own last header
        if (!repeat) break;
        w = tracker->BeginWalk(peer);   // P1-4: slots admitted during the walk; their ancestry against the new best_known
        first = false;
    }
}

void CHeadersManager::HeaderProcessorThread()
{
    LiveThreadScope live_scope(m_live_threads);  // v4.6.0 lane E: see StopValidationThread()
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Header processor thread started" << std::endl;

    while (m_processor_running.load()) {
        // DEFERRED-RECLAMATION CHECKPOINT — before the wait, not after the work.
        // At the loop top this thread has finished the previous unit and started
        // no new one, so it holds no CBlockIndex*. Publishing here means a thread
        // that then sleeps (idle node, empty queue) pins NOTHING while it sleeps;
        // the pin is one unit of work, never the duration of a wait.
        g_chainstate.EpochCheckpoint("headers-processor");

        // Check if paused for fork recovery - wait until unpaused
        if (m_processing_paused.load()) {
            // ⚠️ THE PAUSE PATH PINNED ONLINE FOR AS LONG AS THE PAUSE LASTED,
            // and "never the duration of a wait" was false here. A fork recovery can
            // hold this pause open indefinitely; the loop then spins 10 ms at a time
            // with this thread's epoch frozen at its last checkpoint, pinning every
            // entry unlinked meanwhile. It holds nothing in this branch -- it has not
            // dequeued anything -- so it should not be in the calculation at all.
            // Scoped to the sleep, so the next iteration re-enters before it can
            // dequeue.
            //
            // (Round-4 panel named ONE of these. There are TWO, in
            // ValidationWorkerThread and HeaderProcessorThread, with identical
            // bodies -- the sibling was found by grepping the shape rather than
            // fixing the line that was reported.)
            EpochOfflineScope offline(&g_chainstate);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }

        PendingHeaders pending;

        // Wait for raw headers
        {
            std::unique_lock<std::mutex> lock(m_raw_queue_mutex);

            // ⚠️ AN IDLE PROCESSOR PINNED THE WHOLE GRAVEYARD (round-7 F45). The
            // PAUSE path a few lines above goes offline across its sleep; this
            // wait -- the one a HEALTHY, IDLE node sits in essentially all the
            // time -- did not. So a node with no headers arriving kept this
            // thread's epoch frozen at its last loop-top checkpoint, and
            // DrainGraveyard's minimum froze with it: nothing unlinked during the
            // idle period could ever be freed. That is the exact shape of the
            // parked-participant defect the round-1 panel found in the RPC server
            // (47.60 MB and climbing over 15 s), reached by a different door, and
            // the proof's own wiring table disclosed the gap with a "—" rather
            // than closing it.
            //
            // ⚠️ POINTER-FREE IS NOT PIN-FREE. This thread holds nothing here --
            // it has not dequeued anything yet -- and that is precisely why the
            // old reasoning felt safe and was wrong: a thread pins by its
            // PUBLISHED EPOCH, not by holding a pointer.
            //
            // No inverse-scope subtlety: this predicate reads two atomics and a
            // queue emptiness flag, and resolves no CBlockIndex*, so the plain
            // offline scope is correct here (compare the wait-* RPC handlers,
            // whose predicates DO resolve and therefore need EpochOnlineWindow).
            // The scope is braced to the WAIT, not to the enclosing block, so the
            // thread is back online before it can dequeue anything.
            {
                EpochOfflineScope offline(&g_chainstate);
                m_raw_queue_cv.wait(lock, [this] {
                    return !m_processor_running.load() || !m_raw_header_queue.empty() || m_processing_paused.load();
                });
            }

            if (!m_processor_running.load()) {
                break;
            }

            // Recheck pause state after waking
            if (m_processing_paused.load() || m_raw_header_queue.empty()) {
                continue;
            }

            pending = std::move(m_raw_header_queue.front());
            m_raw_header_queue.pop();

            // RACE FIX: Increment INSIDE lock scope so pause can't miss us
            m_active_workers++;
        }

        // Process headers - hash computation happens HERE, not in P2P thread
        // This calls QueueHeadersForValidation which does hash computation + stores headers
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[HeadersManager] Processing " << pending.headers.size()
                      << " headers from peer " << pending.peer_id << std::endl;

        HeadersMessageFacts facts;
        bool success = QueueHeadersForValidation(pending.peer_id, pending.headers, /*budget_charged=*/false, &facts,
                                                /*from_headers_message=*/true);

        // D5 E4: the headers-evidence commit, once per message, with cs_headers released (it is not held here).
        CommitHeadersEvidence(g_node_context.block_tracker.get(), pending.peer_id, pending.headers, facts);

        // Decrement active workers and notify pause waiter if needed
        if (--m_active_workers == 0 && m_processing_paused.load()) {
            std::lock_guard<std::mutex> lock(m_pause_mutex);
            m_pause_cv.notify_all();
        }

        if (success) {
            // Update peer's best known tip (height + hash) for fork divergence detection
            // D5 W1 retired: this site used to credit the PEER with OUR best tip on a successful queue step. The peer's
            // best_known is now the last header the PEER named, advanced only by CommitHeadersEvidence (strictly more work).
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[HeadersManager] Headers processed. Best height: " << GetBestHeight() << std::endl;
        } else {
            std::cerr << "[HeadersManager] Failed to process headers from peer "
                      << pending.peer_id << std::endl;
        }
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[HeadersManager] Header processor thread stopped" << std::endl;
}
