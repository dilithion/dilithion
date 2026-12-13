// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_CONSENSUS_CONNECT_CHECKS_H
#define DILITHION_CONSENSUS_CONNECT_CHECKS_H

#include <primitives/block.h>
#include <primitives/transaction.h>
#include <node/utxo_set.h>
#include <amount.h>
#include <uint256.h>
#include <string>

namespace Dilithion { class ChainParams; }

/**
 * M10 instrument (log only): the number of accepted coinbase spends made below
 * depth Consensus::COINBASE_MATURITY on the connect path (pFailedTxIdx ==
 * nullptr) in the current block day, not yet written to the log. When a
 * connect-path block of a later day arrives, the previous day's count is
 * written as one line "[M10] day=<D> early_legacy_spends=<K>" (only when K > 0)
 * and the counter restarts. No effect on any verdict.
 */
uint64_t ConnectM10PendingCount();
/** Test hook: clear the M10 counter and its day. */
void ConnectM10ResetForTest();

/**
 * ConnectBlockChecks — unified connect-path block validator (C-R3 remediation).
 *
 * A single READ-ONLY consensus gate invoked from CChainState::ConnectTip
 * immediately BEFORE CUTXOSet::ApplyBlock mutates the UTXO set. ApplyBlock has
 * exactly one production caller (chain.cpp), and every block-acceptance path
 * (normal sync, async QueueBlock/IBD, reorg via ActivateBestChainStep, and
 * fork-activation) converges on ConnectTip -> ApplyBlock, so one seam covers
 * all of them. Placed LAST among the ConnectTip gates (after the cheap PoW/MIK/
 * DNA/attestation/cooldown checks) so the expensive signature step runs only
 * after the cheap gates have culled bad blocks (DoS ordering).
 *
 * Historically the connect path enforced only input-existence and duplicate-txid
 * (CUTXOSet::ApplyBlock); it verified NO spend signatures, NO value conservation,
 * NO in-block double-spend, NO coinbase maturity, and NO merkle-root commitment —
 * it trusted that a block's transactions had been validated when they transited
 * the mempool, an assumption a self-mined / never-relayed block violates.
 *
 * Enforced here (see connect_checks.cpp for the load-bearing constraints):
 *   1. Merkle root         — BuildMerkleRoot(vtx) == block.hashMerkleRoot.
 *   2. Spend signatures     — real VerifyScript against the SPENT output's
 *                             committed scriptPubKey (pubkey<->coin binding).
 *                             Gated by fVerifyScripts (assumevalid).
 *   3. Value conservation   — Sigma(in) >= Sigma(out) per non-coinbase tx;
 *                             coinbase <= subsidy + fees. Unconditional.
 *   4. In-block double-spend — an outpoint may be spent at most once per block.
 *   5. Coinbase maturity     — no spend of a coinbase output younger than its
 *                             maturity, CoinbaseMaturityForCoin(params, the
 *                             output's creation height): the chain's legacy
 *                             window for a reward created below
 *                             v460ActivationHeight, 100 at or above it.
 *                             Ungated: judged on the coin, not on this block.
 *   6. Canonical scriptSig   — every non-coinbase P2PKH input's scriptSig is the
 *                             single canonical layout (IsCanonicalP2PKHScriptSig,
 *                             the SAME single-source predicate the mempool path
 *                             uses). Closes txid malleability on blocks (finding
 *                             #4). UNCONDITIONAL — enforced regardless of
 *                             fVerifyScripts, matching the mempool path so the two
 *                             surfaces never diverge. The interpreter's
 *                             MINIMALDATA+CLEANSTACK flags (general/scriptV2
 *                             defense-in-depth) ride inside check 2's VerifyScript.
 *
 * Load-bearing correctness detail: a per-block output overlay resolves an input
 * that spends a parent transaction EARLIER IN THE SAME BLOCK. Without it a valid
 * in-block-chained block would be falsely rejected (the parent's outputs are not
 * yet in the on-disk UTXO set at pre-ApplyBlock time) — a consensus split.
 *
 * Consensus-only: value conservation is checked directly (Sigma(in) >= Sigma(out),
 * range/overflow guards) and NOT via the relay-policy CheckFee bundle, which
 * would newly reject low/high-fee blocks and split the chain.
 *
 * @param block          The block being connected (block.vtx is raw bytes).
 * @param utxoSet        UTXO set in its pre-ApplyBlock-for-this-block state.
 * @param nHeight        Height at which the block is being connected.
 * @param fVerifyScripts When true, verify ML-DSA spend signatures. Set false only
 *                       for blocks at/below the script-assumevalid height (their
 *                       signatures are anchored by a checkpoint hash commitment).
 *                       Value conservation, merkle, double-spend, maturity and the
 *                       canonical-scriptSig gate are enforced REGARDLESS of this flag.
 * @param error          Human-readable rejection reason on failure.
 * @param pfStateUnavailable (REQUIRED out) set to TRUE
 *                       when the false return was caused by the UTXO layer
 *                       being unable to ANSWER — database closed, LevelDB IO
 *                       error, or a corrupt stored record (CUTXOSet::
 *                       LookupResult::UNAVAILABLE) — rather than by anything
 *                       wrong with the block. Callers MUST NOT persist
 *                       BLOCK_FAILED_VALID in that case; route it to the
 *                       BUG #277 non-permanent UTXO-corruption recovery path
 *                       instead. Left FALSE for every genuine consensus
 *                       rejection, including a true NOT_FOUND input (a spend
 *                       of a non-existent output IS a block verdict).
 * v4.6.0 activation discipline (D-DIL-2026-09-24-7; consensus/activation.h):
 * the v4.6.0 tightenings here — transaction version (G1), both BIP-68 arms
 * (G2/G3), the full coinbase check (G5) and height-type nLockTime finality
 * (G10) — apply only at and above the chain's v460ActivationHeight, judged at
 * nHeight. Below it this function accepts exactly what v4.5.2's did on those
 * rules. Coinbase FORM (CHECK 0) is not gated (D-DIL-2026-09-26-4 item 2).
 * With no chain params loaded the gated rules are evaluated and a failure of
 * one of them sets *pfStateUnavailable.
 *
 * Fold round 3 (P7): pfStateUnavailable has NO default. With a default of
 * nullptr a caller that forgot it turned "state unavailable" (a UTXO read
 * fault, or a gated rule judged with no params) into a block verdict. Every
 * production caller passes the address of a local (pinned by
 * scripts/check_activation_gates.py); unit tests that only want the verdict
 * use the five-argument overload in test/connect_checks_test_util.h, which no
 * production file may include.
 *
 * @param pFailedTxIdx   (optional out) on a false return: the index of the
 *                       transaction the failure is about (0 = coinbase), or -1
 *                       for a block-level failure. Used by the template
 *                       self-check to evict the offending transaction.
 * @return true if the block passes every enforced check; false (with error set)
 *         otherwise. A false return must abort the connect BEFORE ApplyBlock.
 */
bool ConnectBlockChecks(const CBlock& block,
                        CUTXOSet& utxoSet,
                        int nHeight,
                        bool fVerifyScripts,
                        std::string& error,
                        bool* pfStateUnavailable,
                        int* pFailedTxIdx = nullptr);

/**
 * v4.5.2's connect-time coinbase rule: Sigma(out)(coinbase) <= subsidy + fees,
 * genesis exempt. What ConnectBlockChecks runs below the v4.6.0 activation
 * height in place of the full CBlockValidator::CheckCoinbase (tier G5).
 */
bool CheckCoinbaseValueCap(const CTransaction& coinbase, int nHeight,
                           CAmount totalFees, std::string& error);

/**
 * Template self-check (INV-5, miner = validator; Bitcoin Core's
 * TestBlockValidity). Runs ConnectBlockChecks on a block template at the
 * height it will be connected at, with fVerifyScripts=false (every template
 * transaction already passed full policy validation). The caller must hold
 * cs_main so the UTXO view does not move under the check.
 *
 *   PASS              the template connects
 *   FAIL_TX           transaction *pOffendingTxid makes it fail: evict it and
 *                     rebuild
 *   FAIL_BLOCK        the block fails as a whole (coinbase or header-level):
 *                     do not mine it
 *   STATE_UNAVAILABLE the UTXO layer could not answer: do not mine it now
 */
enum class TemplateCheckResult { PASS, FAIL_TX, FAIL_BLOCK, STATE_UNAVAILABLE };
TemplateCheckResult CheckBlockTemplate(const CBlock& block,
                                       CUTXOSet& utxoSet,
                                       int nHeight,
                                       std::string& error,
                                       uint256* pOffendingTxid);

/**
 * ConnectPathMaySkipScriptVerify — assume-valid gate for the ML-DSA signature step.
 *
 * HIGH-1 remediation. The connect path may skip the expensive (~2 ms/input)
 * spend-signature verification ONLY when ALL of the following hold, mirroring
 * Bitcoin Core's assumevalid (which never skips at the tip):
 *
 *   1. scriptAssumeValidHeight > 0  — the chain is CONFIGURED with a positive
 *      script-assume-valid height. A relaunch/reset chain that leaves this at 0
 *      (or negative) verifies EVERY block from height 1 — no dormant window.
 *   2. nHeight <= scriptAssumeValidHeight — the block is at/below that height,
 *      i.e. its signatures are anchored by the shipped checkpoint hash chain.
 *   3. fInitialBlockDownload — the node is still catching up to the network.
 *      A freshly-mined block being connected AT THE TIP (post-IBD) is NEVER
 *      skipped, even if its height is below scriptAssumeValidHeight — closing
 *      the "self-mined low-height tip block skips signatures" theft vector.
 *
 * When it returns false, the caller MUST verify signatures. The default is
 * fail-safe: any caller that cannot determine IBD state passes
 * fInitialBlockDownload=false, which verifies signatures unconditionally.
 *
 * Pure function of its arguments (no globals) so it is directly unit-testable.
 *
 * @param nHeight                  Height at which the block is being connected.
 * @param scriptAssumeValidHeight  Configured script-assume-valid height (<=0 disables skipping).
 * @param fInitialBlockDownload    True iff the node is in initial block download.
 * @return true iff signature verification may be skipped for this block.
 */
bool ConnectPathMaySkipScriptVerify(int nHeight,
                                    int scriptAssumeValidHeight,
                                    bool fInitialBlockDownload);

/**
 * ConnectPathVerifyScripts — the SINGLE decision point for whether ConnectTip
 * verifies ML-DSA spend signatures for a block at nHeight.
 *
 * Reads the connect-path assume-valid height from
 * `params->scriptAssumeValidHeight` — a dedicated consensus parameter (default 0
 * on every network and every relaunch) that is DELIBERATELY SEPARATE from
 * `params->dfmpAssumeValidHeight` (which gates only the DFMP/MIK/cooldown/DNA
 * skip). Because the signature gate no longer reads the DFMP knob:
 *   - With the default scriptAssumeValidHeight == 0, this returns true for EVERY
 *     block => signatures are verified from height 1 on every network and any
 *     relaunch, closing BOTH the relaunch-IBD theft window AND the
 *     synced-vs-IBD consensus partition the coupled knob created.
 *   - Raising dfmpAssumeValidHeight (which can only ever be raised, never zeroed,
 *     on the live chains) can NEVER silently disable signature verification.
 *
 * Fail-safe: a null `params` yields scriptAssumeValidHeight = 0 => verify.
 *
 * @param params                 Active chain params (may be null => verify).
 * @param nHeight                Height at which the block is being connected.
 * @param fInitialBlockDownload  True iff the node is in initial block download.
 * @return true iff the caller MUST verify ML-DSA spend signatures for this block.
 */
bool ConnectPathVerifyScripts(const Dilithion::ChainParams* params,
                              int nHeight,
                              bool fInitialBlockDownload);

/**
 * ConnectPathMaySkipVDFVerify — assume-valid gate for the Wesolowski VDF-proof
 * verification step.
 *
 * EXACT structural mirror of ConnectPathMaySkipScriptVerify, applied to the
 * ~44 ms/block CheckVDFProof call the connect path runs for v4+ blocks. The
 * expensive class-group verify may be skipped ONLY when ALL of the following
 * hold (Bitcoin-Core assumevalid semantics — never skips at the tip):
 *
 *   1. vdfAssumeValidHeight > 0  — the chain is CONFIGURED with a positive
 *      VDF-assume-valid height. A relaunch/reset chain that leaves this at 0
 *      (or negative) verifies EVERY v4 block from height 1 — no dormant window.
 *   2. nHeight <= vdfAssumeValidHeight — the block is at/below that height, i.e.
 *      its VDF proof is anchored by the shipped checkpoint hash chain.
 *   3. fInitialBlockDownload — the node is still catching up. A freshly-mined or
 *      reorg block being connected AT THE TIP (post-IBD) is NEVER skipped, even
 *      below vdfAssumeValidHeight — a tip/reorg block always has its
 *      VDF proof verified.
 *
 * When it returns false, the caller MUST verify the VDF proof. Pure function of
 * its arguments (no globals) so it is directly unit-testable.
 *
 * @param nHeight                Height at which the block is being connected.
 * @param vdfAssumeValidHeight   Configured VDF-assume-valid height (<=0 disables skipping).
 * @param fInitialBlockDownload  True iff the node is in initial block download.
 * @return true iff VDF-proof verification may be skipped for this block.
 */
bool ConnectPathMaySkipVDFVerify(int nHeight,
                                 int vdfAssumeValidHeight,
                                 bool fInitialBlockDownload);

/**
 * ConnectPathVerifyVDF — the SINGLE decision point for whether the connect path
 * runs CheckVDFProof for a v4+ block at nHeight.
 *
 * Reads `params->vdfAssumeValidHeight` — a dedicated consensus parameter
 * (default 0 on every network and every relaunch) DELIBERATELY SEPARATE from
 * `params->scriptAssumeValidHeight` and `params->dfmpAssumeValidHeight`. With
 * the default 0 this returns true for EVERY block => VDF proofs verified from
 * height 1. Raising the DFMP or script knobs can NEVER silently disable VDF
 * verification. Fail-safe: a null `params` yields vdfAssumeValidHeight = 0 =>
 * verify.
 *
 * @param params                 Active chain params (may be null => verify).
 * @param nHeight                Height at which the block is being connected.
 * @param fInitialBlockDownload  True iff the node is in initial block download.
 * @return true iff the caller MUST verify the VDF proof for this block.
 */
bool ConnectPathVerifyVDF(const Dilithion::ChainParams* params,
                          int nHeight,
                          bool fInitialBlockDownload);

/**
 * ConnectPathMaySkipDFMPChecks — assume-valid gate for the DFMP/MIK family of
 * connect-time checks (MIK expiration, seed attestation, consensus cooldown,
 * consecutive-miner, per-MIK window cap, registration rate limit).
 *
 * ConnectTip's `assumeValid` was HEIGHT-ONLY
 * (`dfmpAssumeValidHeight > 0 && nHeight <= dfmpAssumeValidHeight`) with no IBD
 * guard, unlike the script and VDF gates. A SYNCED node connecting a block
 * at/below the DFMP assume-valid height (a low-height fork candidate delivered
 * post-IBD) skipped every DFMP rule. This predicate mirrors the script gate:
 * the skip needs (1) a POSITIVE configured height, (2) nHeight <= that height,
 * and (3) EITHER the node is still in IBD, OR the block is CHECKPOINT-ANCHORED
 * (proven to be an ancestor of a shipped checkpoint hash — the caller resolves
 * that against the block index and passes it in). The anchored arm keeps a
 * synced node that legitimately (re)connects a canonical historical block from
 * running identity-DB / tracker-state-dependent checks that the network never
 * enforced on that block (dfmpAssumeValidHeight exists precisely because those
 * checks fail on canonical incident-range history) — so the guard tightens the
 * unanchored case only and cannot reject canonical history.
 *
 * Pure function of its arguments (no globals) so it is directly unit-testable.
 *
 * @param nHeight                 Height at which the block is being connected.
 * @param dfmpAssumeValidHeight   Configured DFMP assume-valid height (<=0 disables skipping).
 * @param fInitialBlockDownload   True iff the node is in initial block download.
 * @param fCheckpointAnchored     True iff the block is a proven ancestor of a
 *                                shipped checkpoint at height >= nHeight.
 * @return true iff the DFMP-family checks may be skipped for this block.
 */
bool ConnectPathMaySkipDFMPChecks(int nHeight,
                                  int dfmpAssumeValidHeight,
                                  bool fInitialBlockDownload,
                                  bool fCheckpointAnchored);

/** Outcome of the REORG-path identity verdict (ReorgPathIdentityOutcome). */
enum class ReorgIdentityOutcome {
    PASS,               // not applicable here, or the identity verdict passes
    REFUSE_RETRYABLE,   // identity DB (or params) unavailable: refuse, persist nothing
    REFUSE_BRAND        // a verdict: refuse and brand the block failed
};

/**
 * v4.6.0 (reorg-identity; approved, D-DIL-2026-10-09-1). The IDENTITY half of the
 * DFMP verdict on the REORG connect path (ConnectTip skipValidation=true), gated
 * at THIS block's height by v460ActivationHeight: below it, always PASS (this path
 * is byte-identical to v4.5.3/4). Identity only (CheckDFMPIdentity); not the heat
 * half. The activation predicate lives here, in connect_checks, not in chain.cpp.
 */
ReorgIdentityOutcome ReorgPathIdentityOutcome(const CBlock& block,
                                              const uint256& blockHash,
                                              int nHeight,
                                              int dfmpActivationHeight,
                                              bool fInitialBlockDownload,
                                              bool fCheckpointAnchored);

/**
 * ShouldRunVDFArrivalPreflight — arrival-time (ProcessNewBlock) decision for the
 * defense-in-depth VDF preflight (VDF_WIRING_REREVIEW3 MEDIUM-2 remediation).
 *
 * ProcessNewBlock runs an OPTIONAL arrival-time CheckVDFProof in front of the
 * authoritative ConnectTip verify, so an invalid v4 block is rejected + its sending
 * peer scored BEFORE the block is stored/relayed. That preflight is the same
 * ~tens-of-ms class-group Wesolowski verify, so it is placed AFTER the cheap
 * duplicate/already-have dedup: this predicate hoists the dedup ahead of the
 * expensive verify, and an already-known block short-circuits.
 *
 * Runs the preflight ONLY when ALL hold:
 *   1. isVDFBlock            — v4+ block (only these carry a VDF proof to verify).
 *   2. parentOnActiveChain   — the block's parent is on the active chain, so the
 *      height/challenge derivation is authoritative and a failing proof is
 *      honest-impossible (safe to score the peer). An orphan/competing-fork block
 *      whose height we guessed is NEVER preflighted/scored (BUG #246 discipline);
 *      it defers to the authoritative ConnectTip verify.
 *   3. !alreadyHaveBlockData — we do NOT already hold this block's data (in the DB
 *      or a data-bearing index entry). A block we already have was verified at
 *      ConnectTip (or will be when it activates), and a known-forged block is
 *      culled by the Phase-3 IsInvalid() gate — re-running the verify buys nothing.
 *      Skip the preflight for blocks whose data is already held; a block with
 *      neither DB data nor a data-bearing index still runs the preflight and is
 *      rejected + scored on failure.
 *   4. !fInitialBlockDownload — outside IBD only, so it never doubles the
 *      from-genesis IBD VDF cost nor scores peers while our own sync is behind.
 *
 * Pure function of its arguments (no globals) so it is directly unit-testable and
 * mutation-provable. Authoritative enforcement ALWAYS remains at ConnectTip; this
 * gates only the redundant arrival-time filter in front of it.
 *
 * @param isVDFBlock             block.IsVDFBlock() — the block is v4+.
 * @param parentOnActiveChain    The block's parent is on the active chain.
 * @param alreadyHaveBlockData   We already hold this block's data (DB or index HaveData).
 * @param fInitialBlockDownload  True iff the node is in initial block download.
 * @return true iff the arrival-time VDF preflight should run for this block.
 */
bool ShouldRunVDFArrivalPreflight(bool isVDFBlock,
                                  bool parentOnActiveChain,
                                  bool alreadyHaveBlockData,
                                  bool fInitialBlockDownload);

class CBlockIndex;

/**
 * ConnectGateVerdict — the CON-6 tri-state for a connect-time gate.
 *
 *   PASS              the rule is satisfied, or is not in force at this height.
 *   REJECT            a VERDICT on the block: the rule is in force and the block
 *                     breaks it. The caller stamps BLOCK_FAILED_VALID.
 *   STATE_UNAVAILABLE the gate could not be EVALUATED (no chain params loaded,
 *                     parent index missing on a non-genesis block). NOT a
 *                     verdict: the caller must refuse the connect, persist
 *                     nothing, and leave the block retryable. Never treated as
 *                     PASS — that is the fail-open class this audit closes.
 */
enum class ConnectGateVerdict { PASS, REJECT, STATE_UNAVAILABLE };

/**
 * What the ARRIVAL preflight is permitted to do with a gate verdict.
 *
 * CON-23's whole content is the routing, not the gate: a gate that returns the
 * right verdict is worthless if the caller punishes on the wrong one. That
 * routing used to live inline in ProcessNewBlock, tangled with the peer
 * manager, headers manager, metrics and the block fetcher — so proving it
 * correct meant standing all of those up, which was judged disproportionate on
 * the release path and left the routing ARGUED rather than MEASURED.
 *
 * Extracting the decision makes it a pure total function of one enum, and the
 * property CON-23 actually claims — "only a verdict about the BLOCK may punish
 * the sender" — becomes exhaustively checkable: three inputs is a CENSUS, not a
 * sample, so a test over all of them proves the routing for every input that
 * can ever reach it, which is exactly what a ProcessNewBlock fixture could not
 * have done any better.
 */
enum class VDFPreflightAction {
    PROCEED,      //!< Gate passed. Continue processing the block normally.
    REPORT_ONLY,  //!< OUR node could not evaluate the rule. Log it and move on:
                  //!< no ban, no header invalidation, no invalid-block metric,
                  //!< no BLOCK_FAILED_VALID. The sender did nothing wrong.
    PUNISH,       //!< A verdict about the BLOCK. The full ladder is warranted.
};

/**
 * Map an arrival-preflight gate verdict to the action the caller may take.
 *
 * INVARIANT (the one CON-23 exists to enforce): PUNISH is returned for REJECT
 * and for nothing else. Anything the node could not evaluate — now or after any
 * future widening of ConnectGateVerdict — is REPORT_ONLY, because punishing a
 * peer for our own missing state is the CON-11 defect class.
 */
VDFPreflightAction ClassifyVDFPreflightVerdict(ConnectGateVerdict verdict);

/**
 * ConnectPathCheckTimestampGap — Rule 3 (minimum timestamp gap) at the CONNECT
 * site, on every path.
 *
 * WHY HERE. Rule 3 lived only in CheckBlockTimestamp, called at ARRIVAL
 * (ProcessNewBlock) and guarded by `pindexPrev != nullptr` — so a block whose
 * parent was not yet indexed when it arrived (an orphan later resolved, or a
 * competing-branch block that reaches ConnectTip through the reorg loop with
 * skipValidation=true) was never judged against it. At ConnectTip the parent is
 * always indexed (pindex->pprev), so the SAME predicate
 * (CheckMinTimestampGap) is decisive here and cheap: two integer reads, no
 * state, so it runs first among the connect gates (DoS ordering) and cannot be
 * confused by identity-DB / tracker undo state during a reorg.
 *
 * Verdicts:
 *   - height 0 (genesis)                        -> PASS (no parent to gap from)
 *   - params == nullptr                         -> STATE_UNAVAILABLE (DC-U2: a
 *     rule that cannot be read is not a rule that passed)
 *   - rule not in force (minGap<=0 or height below activation) -> PASS, judged
 *     BEFORE the parent check so an inactive rule never refuses a connect
 *   - rule in force, pindex->pprev == nullptr   -> STATE_UNAVAILABLE
 *   - CheckMinTimestampGap(...) false           -> REJECT (error set)
 *   - otherwise                                 -> PASS
 *
 * Pure function of its arguments (no globals) so it is directly unit-testable.
 *
 * @param params  Active chain params (may be null => STATE_UNAVAILABLE).
 * @param pindex  Index of the block being connected (pprev = parent).
 * @param nTime   The block's own timestamp (block.nTime).
 * @param error   Human-readable reason on REJECT / STATE_UNAVAILABLE.
 */
ConnectGateVerdict ConnectPathCheckTimestampGap(const Dilithion::ChainParams* params,
                                                const CBlockIndex* pindex,
                                                int64_t nTime,
                                                std::string& error);

#endif // DILITHION_CONSENSUS_CONNECT_CHECKS_H
