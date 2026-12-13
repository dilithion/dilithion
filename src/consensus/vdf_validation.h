#ifndef DILITHION_CONSENSUS_VDF_VALIDATION_H
#define DILITHION_CONSENSUS_VDF_VALIDATION_H

#include <primitives/block.h>
#include <consensus/connect_checks.h>   // ConnectGateVerdict (CON-23)
#include <array>
#include <string>
#include <vector>

class CTransaction;

/**
 * VDF consensus validation.
 *
 * Called by the PoW dispatcher when a block has version >= 4 (VDF block).
 * Validates:
 *   1. VDF proof is present in coinbase and matches header's vdfProofHash
 *   2. VDF proof verifies against the expected challenge
 *   3. VDF output in header matches the proof's output
 *
 * Note: Cooldown was miner-side policy until dfmpCooldownConsensusHeight.
 * After that height, LegacyTrackerCheckVDFCooldown() enforces cooldown at consensus.
 */

/**
 * Full VDF block validation.
 *
 * @param block         The candidate block (must be IsVDFBlock())
 * @param height        Block height
 * @param prevHash      Hash of the previous block (for challenge derivation)
 * @param vdfIterations Expected iteration count (from chainparams)
 * @param error         Human-readable error string on failure
 * @return true if VDF proof is valid and all consensus checks pass
 */
bool CheckVDFProof(
    const CBlock& block,
    int height,
    const uint256& prevHash,
    uint64_t vdfIterations,
    std::string& error
);

/**
 * Connect-path VDF enforcement seam.
 *
 * The SINGLE decision the connect path (CChainState::ConnectTip) makes about a
 * block's VDF proof, composed in one testable place:
 *   - Non-VDF (pre-v4) blocks and genesis (height 0) are exempt (return true).
 *   - The ~44 ms Wesolowski verify is skipped only when the assume-valid gate
 *     (ConnectPathVerifyVDF, reading vdfAssumeValidHeight) says so — i.e. a
 *     historical at/below-boundary block during IBD. Default vdfAssumeValidHeight
 *     == 0 => verify EVERY block from height 1; a tip/reorg block is never skipped.
 *   - Otherwise CheckVDFProof runs, covering BOTH the coinbase commitment
 *     (vdfProofHash == SHA3(proof)) and the class-group Wesolowski proof.
 *
 * Iteration count and the assume-valid height are read from Dilithion::g_chainParams.
 * ** CORRECTED. This block used to read
 * "fail-safe: null params => iterations 0 and vdfAssumeValidHeight 0 =>
 * verify". THAT IS NOT WHAT THE BODY DOES, and it describes the very CON-11
 * behaviour CON-23 removed: treating a fault in OUR OWN NODE as a statement
 * about the block. Null chainparams yields STATE_UNAVAILABLE -- the gate
 * REFUSES TO JUDGE, leaving the block retryable and unstamped, rather than
 * manufacturing a verdict from absent local state. The stale wording is called
 * out rather than merely deleted because someone "restoring" it would
 * reintroduce the defect. **
 * Called from the reorg-safe section of ConnectTip so it runs for normal AND
 * reorg/fork-activation connects — a VDF block with an invalid proof arriving
 * as a reorg candidate must be refused.
 *
 * @param block                  The candidate block (block.vtx carries the coinbase).
 * @param nHeight                Height at which the block is being connected.
 * @param prevHash               Hash of the previous block (for challenge derivation).
 * @param fInitialBlockDownload  True iff the node is in initial block download.
 * @param error                  Human-readable rejection reason on failure.
 * @return CON-23 tri-state, mirroring ConnectPathCheckTimestampGap:
 *   PASS              proof valid, or verification exempt/skipped.
 *   REJECT            a VERDICT ABOUT THE BLOCK — forged/invalid proof. Stamp it.
 *   STATE_UNAVAILABLE a statement about OUR NODE, not the block: chainparams are
 *                     absent, so the iteration count is unknowable. Refuse the
 *                     connect, persist NOTHING, leave the block retryable.
 *
 * WHICH CALL SITE THIS ACTUALLY PROTECTS — measured 2026-09-07, and the
 * opposite of what the introducing commit implied:
 *
 *   PRIMARY, and reachable: the ARRIVAL PREFLIGHT (block_processing.cpp:883).
 *     ShouldRunVDFArrivalPreflight (connect_checks.cpp:497-514) takes no
 *     chainparams and consults none, and nothing null-guards g_chainParams
 *     before that call — so a node with absent chainparams DOES reach this gate
 *     on the arrival path. Without the tri-state, an HONEST block there yields
 *     RecordInvalidBlock() + a reject message + InvalidateHeader(): we punish a
 *     peer and blacklist a valid header for OUR missing configuration.
 *
 *   DEFENCE IN DEPTH, currently unreachable: the CONNECT path (chain.cpp:2283).
 *     ConnectPathCheckTimestampGap runs FIRST at chain.cpp:1514 and already
 *     returns STATE_UNAVAILABLE on params == nullptr, so ConnectTip refuses
 *     before this gate is consulted; at height <= 0 both gates PASS. No input
 *     reaches this arm today. It is kept as protection against a future
 *     reordering or removal of that earlier gate — NOT as live coverage, and a
 *     ConnectTip-level test for it would pass for the wrong reason.
 *
 * Why the third state is not optional. With g_chainParams == nullptr the old
 * code took iters = 0 while vdfAssumeValidHeight also defaults to 0, so the gate
 * VERIFIES rather than skips — and an honest block checked against zero
 * iterations FAILS. That returned false, and the call site stamped
 * BLOCK_FAILED_VALID. A node-local condition thereby became a permanent verdict
 * on a valid block: the exact CON-11 defect class this release removes.
 */
ConnectGateVerdict ConnectPathCheckVDF(
    const CBlock& block,
    int nHeight,
    const uint256& prevHash,
    bool fInitialBlockDownload,
    std::string& error
);

/**
 * ConnectPathCheckVDFMIKSig — VDF coinbase MIK signature, connect-path seam.
 *
 * Ported from LP-10's CheckVDFBlockMIKSignature into the tri-state seam
 * (2026-09-13). CheckProofOfWorkDFMP early-returns for VDF
 * blocks, so without this nothing on the connect path verifies a VDF block's
 * coinbase MIK signature.
 *
 * Returns STATE_UNAVAILABLE — never REJECT — when the node cannot resolve the
 * identity pubkey, so a local gap is never stamped as a verdict on the block.
 *
 * Gated by vdfMIKSigEnforcementHeight, which is 999999999 (OFF) on every
 * network pending a full history replay. See the chainparams comment.
 */
ConnectGateVerdict ConnectPathCheckVDFMIKSig(
    const CBlock& block,
    int nHeight,
    std::string& error
);

/**
 * Compute the per-miner VDF challenge.
 *
 * challenge = SHA3-256( prevHash || height_le32 || minerAddress )
 *
 * Each miner gets a unique challenge derived from the previous block
 * and their payout address, ensuring independent VDF computations.
 */
std::array<uint8_t, 32> ComputeVDFChallenge(
    const uint256& prevHash,
    int height,
    const std::array<uint8_t, 20>& minerAddress
);

/**
 * Extract the miner's payout address (first 20 bytes of first output's
 * scriptPubKey) from the coinbase transaction.
 *
 * @param block  The block containing the coinbase
 * @param addr   Output: 20-byte address
 * @return true if extraction succeeded
 */
bool ExtractCoinbaseAddress(
    const CBlock& block,
    std::array<uint8_t, 20>& addr
);

/**
 * Extract the miner's MIK identity (20 bytes) from the coinbase scriptSig.
 *
 * Parses the MIK_MARKER (0xDF) section of the coinbase and returns the
 * 20-byte MIK identity.  Falls back to payout address if MIK is not present
 * (pre-MIK blocks or blocks without MIK data).
 *
 * @param block  The block containing the coinbase
 * @param mikId  Output: 20-byte MIK identity
 * @return true if extraction succeeded
 */
bool ExtractCoinbaseMIKIdentity(
    const CBlock& block,
    std::array<uint8_t, 20>& mikId
);

/**
 * The same extraction from an already-deserialized coinbase transaction.
 * ExtractCoinbaseMIKIdentity is exactly: deserialize, then this on txs[0].
 * DeriveVDFBlockFact calls it on the very transaction whose merkle commitment
 * it has just checked, so the MIK is bound to the block hash explicitly
 * (W fold round 4, A2), not through a second deserialization.
 */
bool ExtractMIKIdentityFromCoinbase(
    const CTransaction& coinbase,
    std::array<uint8_t, 20>& mikId
);

// Forward declarations
class CCooldownTracker;
namespace digital_dna { class IDNARegistry; }

// ===========================================================================
// LEGACY TRACKER VERDICTS — Testnet() only.
//
// The four LegacyTracker* functions below judge a block from CCooldownTracker,
// a node-local map keyed by height whose contents depend on the order this
// node saw blocks in. They are called ONLY on networks where
// VDFWindowRulesEnabled() is false (Testnet(); DIL mainnet has no VDF blocks).
// DilV and regtest decide the same rules with EvaluateVDFWindowRules
// (consensus/vdf_window_rules.h), a pure function of the block and its
// hash-verified ancestry. They were renamed from CheckVDFCooldown /
// CheckConsecutiveMiner / CheckMIKWindowCap / CheckVDFReplacementPreflight so
// no new caller picks up a tracker verdict by its old name.
// ===========================================================================

/**
 * Check VDF cooldown consensus rule (hard fork). LEGACY TRACKER PATH.
 *
 * After dfmpCooldownConsensusHeight, rejects blocks where the miner's MIK
 * identity has mined within the cooldown period.
 *
 * @param block          The candidate block
 * @param height         Block height
 * @param tracker        Cooldown tracker with current chain state
 * @param error          Human-readable error string on failure
 * @param blockTimestamp Block's nTime for time-based cooldown expiry (0 = disabled)
 * @return true if block passes cooldown check (or not yet enforced)
 */
bool LegacyTrackerCheckVDFCooldown(
    const CBlock& block,
    int height,
    CCooldownTracker& tracker,
    std::string& error,
    int64_t blockTimestamp = 0
);

/**
 * Check DNA commitment in VDF block coinbase (Phase 3).
 *
 * After dnaCommitmentActivationHeight, VDF blocks must include a 0xDD + 32-byte
 * DNA hash in their coinbase scriptSig (after MIK data).
 *
 * @param block         The candidate VDF block
 * @param height        Block height
 * @param error         Human-readable error string on failure
 * @return true if block passes DNA commitment check (or pre-activation)
 */
bool CheckDNACommitment(
    const CBlock& block,
    int height,
    std::string& error
);

/**
 * Check DNA hash equality at consensus (Phase 5A).
 *
 * After dnaHashEnforcementHeight, the DNA hash committed in the coinbase
 * must match the hash of the DNA stored in the local registry for that MIK.
 * If the MIK has no DNA on file, the check passes (can't verify).
 *
 * @param block         The candidate VDF block
 * @param height        Block height
 * @param registry      DNA registry with stored identities
 * @param error         Human-readable error string on failure
 * @return true if hash matches or cannot be verified (no local DNA)
 */
bool CheckDNAHashEquality(
    const CBlock& block,
    int height,
    const digital_dna::IDNARegistry& registry,
    std::string& error
);

// Forward declaration
class CBlockchainDB;
class CBlockIndex;

/**
 * Check for consecutive same-miner blocks (hard fork). LEGACY TRACKER PATH.
 *
 * After consecutiveMinerCheckHeight, rejects VDF blocks where the same
 * MIK identity has mined more than MAX_CONSECUTIVE_SAME_MINER consecutive
 * blocks. Exception: solo miner (1 active miner in cooldown window).
 *
 * @param block         The candidate VDF block
 * @param pindex        Block index with parent chain linkage
 * @param db            Blockchain database (to load previous blocks)
 * @param tracker       Cooldown tracker (for active miner count)
 * @param error         Human-readable error string on failure
 * @return true if block passes consecutive miner check
 */
bool LegacyTrackerCheckConsecutiveMiner(
    const CBlock& block,
    const CBlockIndex* pindex,
    CBlockchainDB* db,
    CCooldownTracker& tracker,
    std::string& error,
    bool* pfStateUnavailable = nullptr
);

/**
 * Check per-MIK window cap (hard fork). LEGACY TRACKER PATH.
 *
 * Rejects blocks where the miner's MIK identity has already mined
 * mikWindowCapFloor blocks in the trailing mikWindowCapWindow blocks.
 *
 * Exemptions:
 *   - Solo miner (activeMiners <= 1): cap disabled to prevent chain stall
 *   - Liveness timeout: if no block for livenessTimeoutSec seconds, cap
 *     suspended until chain advances (prevents deadlock when all miners capped)
 *
 * @param block          The candidate VDF block
 * @param height         Block height
 * @param tracker        Cooldown tracker with current chain state
 * @param prevBlockTime  Timestamp of the previous block (for liveness check)
 * @param blockTime      Timestamp of the candidate block
 * @param error          Human-readable error string on failure
 * @return true if block passes window cap check
 */
bool LegacyTrackerCheckMIKWindowCap(
    const CBlock& block,
    int height,
    CCooldownTracker& tracker,
    int64_t prevBlockTime,
    int64_t blockTime,
    std::string& error
);

/**
 * Check seed attestations in MIK registration block (Phase 2+3).
 *
 * After seedAttestationActivationHeight, MIK registration blocks must include
 * 3+ valid attestations signed by known seed node public keys. Attestations
 * prove the miner's IP was verified as non-datacenter at registration time.
 *
 * Only applies to MIK registration blocks (type 0x01). Reference blocks
 * (type 0x02) do not need attestations — the MIK was already attested.
 *
 * @param block         The candidate VDF block
 * @param height        Block height
 * @param error         Human-readable error string on failure
 * @return true if block passes attestation check (or pre-activation, or not registration)
 */
bool CheckMIKAttestations(
    const CBlock& block,
    int height,
    std::string& error
);

/**
 * Check MIK expiration (Layer 2 Sybil Defense, hard fork).
 *
 * After mikExpirationActivationHeight, reference blocks (type 0x02) from
 * MIK identities that haven't mined in mikExpirationThreshold blocks are
 * rejected. The MIK must re-register with a full registration block (0x01).
 *
 * Registration blocks always pass. Depends on identity DB (GetLastMined).
 *
 * FAILS CLOSED post-activation: an empty vtx, unparseable tx-count/coinbase,
 * non-coinbase-form first tx, missing MIK data, or unavailable identity DB
 * returns false (with error set) — the block has not proven its identity is
 * unexpired. Pre-activation always returns true. NOT reorg-safe (identity-DB
 * dependent) — callers keep it inside the !skipValidation gate.
 *
 * @param pfStateUnavailable  (optional out) set to TRUE
 *        when the false return means "this node cannot evaluate the rule"
 *        (identity DB not loaded) rather than "this block is invalid". A
 *        caller MUST NOT persist BLOCK_FAILED_VALID in that case — a
 *        misconfigured/unloaded identity DB would otherwise permanently exile
 *        perfectly valid blocks, and the failure is retryable once the DB is
 *        attached. Same policy as ConnectTip's null-UTXO-set guard. Left
 *        FALSE (or untouched, when null) for every genuine block-invalid
 *        verdict, including the "unknown identity using reference block" case
 *        — an identity DB that IS loaded and has no record of the MIK is a
 *        statement about the block, not about this node.
 */
bool CheckMIKExpiration(
    const CBlock& block,
    int height,
    std::string& error,
    bool* pfStateUnavailable = nullptr
);

class CCooldownTracker;  // forward declaration

/**
 * Check MIK registration rate limit (Layer 3 Sybil Defense, hard fork).
 *
 * After mikRegistrationRateLimitHeight, reject registration blocks if more
 * than mikRegistrationMaxPerWindow new registrations have occurred in the
 * trailing mikRegistrationRateWindow blocks.
 *
 * Reference blocks always pass. Uses cooldown tracker (reorg-safe).
 */
bool CheckRegistrationRateLimit(
    const CBlock& block,
    int height,
    CCooldownTracker& tracker,
    std::string& error
);

/**
 * Option C preflight for VDF same-height replacement/tiebreak:
 * checks replacement block against DFMP rules using simulated tracker state
 * with the current tip height excluded. LEGACY TRACKER PATH (see above);
 * DilV and regtest run CChainState::VDFReplacementPreflight on the block's own
 * ancestry instead.
 */
bool LegacyTrackerVDFReplacementPreflight(
    const CBlock& block,
    const CBlockIndex* pindexNew,
    const CBlockIndex* pindexTip,
    CBlockchainDB* db,
    int height,
    CCooldownTracker& tracker,
    std::string& error
);

#endif // DILITHION_CONSENSUS_VDF_VALIDATION_H
