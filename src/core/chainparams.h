#ifndef DILITHION_CHAINPARAMS_H
#define DILITHION_CHAINPARAMS_H

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>
#include <uint256.h>
#include <consensus/params.h>

namespace Dilithion {

// Fixed underlying type (panel LF-13, 2026-10-08): without one an unscoped
// enum's valid values are only 0..3, so the fail-closed "network identity
// matches none" control (ValidateActivationHeights, exactly one) could only be
// reached through undefined behaviour (UBSan: load of value 7). With `: int`
// every int is a valid Network and an identity outside the four is a value the
// checks see. Network is never serialised or persisted (only compared), and
// its size is unchanged (pinned below).
enum Network : int {
    MAINNET,
    TESTNET,
    DILV,       // DilV: VDF distribution payment chain
    REGTEST     // Phase 5: regression-test mode for byte-equivalence integration tests
};
static_assert(sizeof(Network) == sizeof(int), "Network's size must not change (LF-13)");

/**
 * MAINNET SECURITY: Blockchain Checkpoint
 *
 * Checkpoints are hardcoded trusted block hashes that:
 * 1. Prevent deep chain reorganizations (51% attack protection)
 * 2. Speed up initial block download (skip signature verification before checkpoint)
 * 3. Protect users - coins received in old blocks are safe from reorgs
 *
 * Testnet: No checkpoints (allows testing reorgs)
 * Mainnet: Populated after launch, updated with each release
 */
struct CCheckpoint {
    int nHeight;
    uint256 hashBlock;

    CCheckpoint(int height, const uint256& hash)
        : nHeight(height), hashBlock(hash) {}
};

class ChainParams {
public:
    Network network;

    // Network identification
    uint32_t networkMagic;          // Message start bytes for P2P protocol
    uint32_t chainID;               // Chain ID for replay protection (included in tx signatures)

    // Genesis block parameters
    uint32_t genesisTime;           // Genesis block timestamp
    uint32_t genesisNonce;          // Genesis block nonce (0 = not mined yet)
    uint32_t genesisNBits;          // Genesis block difficulty target
    std::string genesisHash;        // Genesis block hash (empty = not mined yet)
    std::string genesisCoinbaseMsg; // Genesis coinbase message

    // Network ports
    uint16_t p2pPort;               // Peer-to-peer network port
    uint16_t rpcPort;               // RPC server port

    // Data directory
    std::string dataDir;            // Default data directory name

    // Consensus parameters
    uint32_t blockTime;             // Target seconds per block
    uint64_t halvingInterval;       // Blocks between reward halvings
    uint64_t difficultyAdjustment;  // Blocks between difficulty adjustments (pre-fork)
    uint64_t difficultyAdjustmentV2; // Blocks between difficulty adjustments (post-fork)
    int difficultyForkHeight;       // Height at which v2 difficulty rules activate
    int difficultyMaxChange;        // Max difficulty change factor per retarget (2 = 2x, 4 = 4x)
    int difficultyV3ForkHeight;     // Height where v3 rules activate (4x clamp, 15-block EDA threshold)
    uint32_t maxBlockSize;          // Maximum block size in bytes

    // Mining parameters
    uint64_t initialReward;         // Initial block reward in ions (1 DIL = 100,000,000 ions)

    // Testnet-only: Allow minimum difficulty blocks if no block for 2x target time
    // SECURITY: Must be FALSE for mainnet (prevents difficulty gaming attacks)
    // When enabled, if a block takes > 2x target time (e.g., 120s for 60s testnet),
    // miners can submit blocks at minimum difficulty. This prevents testnet from
    // getting stuck when miners leave, but would be exploitable on mainnet.
    // NOTE: Superseded by EDA (Emergency Difficulty Adjustment) which is consensus-safe.
    bool fPowAllowMinDifficultyBlocks;

    // Emergency Difficulty Adjustment (EDA) activation height
    // Prevents death spiral when hashrate drops between 2016-block adjustments.
    // When a block takes more than 6x target time, difficulty progressively decreases.
    // -1 = EDA disabled
    int edaActivationHeight;

    // DFMP (Fair Mining Protocol) activation height
    // Before this height: Standard PoW (no identity penalties)
    // After this height: DFMP active (pending + heat penalties apply)
    // Mainnet: Activate from genesis (0) or early block to establish fair mining
    // Testnet: Activate from genesis (0) for testing
    int dfmpActivationHeight;

    // DFMP Assume-Valid Height (IBD optimization)
    // Blocks at or below this height skip DFMP penalty multiplier verification.
    // PoW and MIK signature are STILL verified - only penalty calculation is skipped.
    // This fixes IBD where in-memory state (identity DB, heat tracker) differs from
    // when blocks were originally mined.
    // Updated with each release as chain grows.
    // 0 = validate everything (no optimization)
    int dfmpAssumeValidHeight;

    // ------------------------------------------------------------------------
    // nBits CONNECT-INVARIANT ACTIVATION HEIGHT
    // ------------------------------------------------------------------------
    // At and above this height, CChainState::ConnectTip enforces, for EVERY
    // connect (first arrival, reorg, fork activation, rollback-reconnect):
    //
    //     block.nBits == GetNextWorkRequired(pindex->pprev, block.nTime)
    //
    // This is the only check that bounds nBits from the HARD side. nChainWork
    // is derived from nBits, so without it an over-hard nBits inflates a fork's
    // chainwork and can win fork choice — and before this fold a VDF block two
    // or more deep on a fork received NO nBits validation at all (the arrival
    // seams gate their equality check on parentOnActiveChain, and ConnectTip's
    // CheckProofOfWorkDFMP call sits inside `if (!skipValidation)`).
    //
    // <= 0 disables the invariant. It MUST stay disabled — or be set above the
    // last divergence — on any network where the shipped difficulty algorithm
    // does NOT reproduce every canonical block's nBits, because enforcing it
    // over such history is a chain split. Each network's value below is backed
    // by a full read-only re-walk of the live chain (see the round-2c fold
    // record for exact ranges and mismatch counts); do NOT lower one without
    // repeating that walk.
    int nBitsConnectInvariantHeight = 0;

    // ------------------------------------------------------------------------
    // v4.6.0 ACTIVATION HEIGHT: one height per chain for the v4.6.0
    // tightenings (D-DIL-2026-09-24-7; predicate in consensus/activation.h).
    // ------------------------------------------------------------------------
    // At and above this height the v4.6.0 connect-time tightenings are
    // consensus on every connect path: transaction version range, both BIP-68
    // arms, height-type nLockTime finality and the full coinbase check (dev
    // outputs) at connect; on DIL also the C-3 heat math and the connect-time
    // nBits equality (the coupled heights below). Below it each of those
    // seams judges exactly as v4.5.2 did, so a block the not-yet-upgraded
    // network accepts is accepted here too. Mempool, relay, RPC submission
    // and block templates apply the full rules at EVERY height and never read
    // this field. One exception: coinbase maturity (coinbaseMaturityV460) is
    // read by every seam, policy included, through CoinbaseMaturityForCoin(). NOT gated (active from release): coinbase form
    // (D-DIL-2026-09-26-4 item 2) and the proof-of-work-validity rules,
    // including the powLimit bound (IsValidPoWTarget; v4.5.3 parity).
    //
    // Coupled heights, refused at startup when they disagree
    // (ValidateActivationHeights below): on DIL, dfmpOverflowFixActivationHeight
    // and nBitsConnectInvariantHeight equal this value, so a re-pin moves one
    // number.
    //
    // A released height can move only by shipping another release before it.
    // scripts/check_activation_runway.py fails the tag when a height leaves
    // fewer than 28 days of runway at the measured block rate.
    int v460ActivationHeight = 0;

    // Script Assume-Valid Height (ML-DSA spend-signature skip during IBD)
    // DELIBERATELY SEPARATE from dfmpAssumeValidHeight (decoupling).
    // Gates ONLY the expensive ML-DSA signature step on the connect path (see
    // ConnectPathVerifyScripts / ConnectPathMaySkipScriptVerify in
    // consensus/connect_checks.h). dfmpAssumeValidHeight, by contrast, gates the
    // DFMP/MIK/cooldown/DNA skip and can only be raised (never zeroed) on the live
    // chains — so reusing it for the signature gate would make "verify signatures
    // from block 1" and "skip MIK for bypassed history" unsatisfiable from one knob.
    // Default 0 on EVERY network and EVERY relaunch => every block verifies ML-DSA
    // signatures from height 1 (closes the relaunch-IBD theft window AND the
    // synced-vs-IBD consensus partition). May ONLY ever be set > 0 together with a
    // hash-anchored checkpoint at that exact height (Bitcoin-Core assumevalid
    // semantics); raising dfmpAssumeValidHeight must NEVER disable signatures.
    int scriptAssumeValidHeight = 0;

    // VDF Assume-Valid Height (Wesolowski VDF-proof verification skip during IBD)
    // DEDICATED knob, INDEPENDENT of both dfmpAssumeValidHeight and
    // scriptAssumeValidHeight. Gates ONLY the ~44 ms/block CheckVDFProof call on
    // the connect path (see ConnectPathVerifyVDF / ConnectPathMaySkipVDFVerify in
    // consensus/connect_checks.h). Default 0 on EVERY network and EVERY relaunch
    // => every v4 block's VDF proof (Wesolowski proof + coinbase commitment) is
    // verified from height 1, so the proof is required on every connect path. The skip fires only when this is > 0 AND the
    // block is at/below it AND the node is still in IBD — a tip/reorg block is
    // NEVER skipped. May ONLY be set > 0 alongside a hash-anchored checkpoint at
    // that exact height (Bitcoin-Core assumevalid semantics).
    int vdfAssumeValidHeight = 0;

    // VDF coinbase MIK-signature enforcement height (LP-10, ported into the
    // tri-state connect seam 2026-09-13 under D-DIL-2026-09-13:
    // the capability is kept rather than dropped with LP-10's proof gate).
    //
    // ⛔ DEFAULT 999999999 = OFF ON EVERY NETWORK, DELIBERATELY. Turning this on
    // is a CONNECT-TIME RULE APPLIED OVER EXISTING HISTORY, and this project has
    // already been bitten by exactly that: LP-10's own replay measured MIK
    // fail-open on 5.39%-9.16% of stored DilV blocks (106 identities never
    // verified), and the "verify from height 1" plan was struck on 2026-09-10
    // after a replay showed it would halt a fresh sync.
    //
    // So: DO NOT raise this without replaying 100% of stored blocks for BOTH
    // chains at the candidate height first, and anchoring it the way
    // vdfAssumeValidHeight is anchored. Until then the code is present,
    // reviewable and testable, and enforces nothing — which is exactly the
    // state main shipped it in, now expressed in the tri-state seam instead of
    // a bool that stamped nStatus at the call site.
    int vdfMIKSigEnforcementHeight = 999999999;

    // DFMP v3.0 Activation Height
    // Before this height: DFMP v2.0 rules (20-block free tier, 3.0x maturity, no payout heat)
    // After this height: DFMP v3.0 rules (5-block free tier, 5.0x maturity, payout heat, dormancy, registration PoW)
    // This is a consensus-critical change - all nodes must upgrade before this height
    int dfmpV3ActivationHeight;

    // Registration PoW difficulty (leading zero bits required)
    // DIL mainnet: 24 bits (~1-2 min) — existing chain, cannot change without hard fork
    // DilV mainnet: 30 bits (~40-60 min) — production strength from genesis
    int registrationPowBits;

    // DFMP Dynamic Scaling Activation Height
    // Before this height: Static free tier thresholds (12 for v3.0, 20 for v2.0)
    // After this height: Free tier scales by active miner count:
    //   effectiveFreeThreshold = max(staticThreshold, observationWindow / uniqueMiners)
    // This prevents DFMP from punishing normal mining when few miners are active
    int dfmpDynamicScalingHeight;

    // DFMP v3.1 Activation Height (emergency parameter softening)
    // Before this height: DFMP v3.0 rules (12-block free tier, 1.58x growth, 5.0x maturity)
    // After this height: DFMP v3.1 rules (36-block free tier, 1.08x growth, 2.0x maturity)
    // Same structure as v3.0 (payout heat, dormancy, registration PoW) but gentler parameters
    int dfmpV31ActivationHeight;

    // DFMP v3.2 Activation Height (tightened anti-whale)
    // Before this height: DFMP v3.1 rules (36-block free tier, 1.08x growth, 2.0x maturity)
    // After this height: DFMP v3.2 rules (12-block free tier, 1.58x growth, 2.5x maturity)
    // Returns to v3.0 heat aggressiveness with moderate maturity penalty
    int dfmpV32ActivationHeight;

    // DFMP v3.3 Activation Height (remove dynamic scaling, linear+exponential penalty)
    // Before this height: DFMP v3.2 rules (dynamic scaling inflates free tier in small networks)
    // After this height: DFMP v3.3 rules (fixed 12-block free tier, linear to 4x at 24, exponential)
    int dfmpV33ActivationHeight;

    // DFMP v3.4 Activation Height (verification-aware free tier)
    // Before this height: all MIKs get 12 free blocks (v3.3 rules)
    // After this height: verified MIKs get 12, unverified get 3 free blocks
    int dfmpV34ActivationHeight;

    // C-3 overflow fix: below = legacy heat math (frozen); at/above = saturating. OFF until set at deploy.
    int dfmpOverflowFixActivationHeight;

    // Phase 3 port: minimum chain-work threshold for HeadersSync PRESYNC
    // gating. A peer's claimed header chain must accumulate at least this
    // much work in PRESYNC before transitioning to REDOWNLOAD. Mainnet:
    // recent-checkpoint chain-work value. Testnet/regtest: zero (no gate).
    // Pre-Phase-3 the gate was hardcoded to zero in CHeadersManager;
    // chainparams now owns the value per chain.
    uint256 nMinimumChainWork;

    // Phase 4 port: outbound connection class targets. Bitcoin Core's
    // ThreadOpenConnections maintains separate counts for each class.
    //   nOutboundFullRelayTarget — exchanges blocks + tx + addrs (default 8)
    //   nOutboundBlockRelayTarget — anti-eclipse, blocks only (per Phase 0
    //                                §10 Q4: 4 for DilV's 45s blocks where
    //                                propagation latency matters more, 2 for
    //                                DIL's 240s where propagation absorbs)
    int nOutboundFullRelayTarget;
    int nOutboundBlockRelayTarget;

    // Phase 6 PR6.1 (v1.5 §3.2 + Cursor CONCERN 1 fix): per-chain cap on
    // chain_selector's mapBlockIndex (pre-validation block index entries).
    // Without this cap, an attacker that floods rejected-parent descendant
    // headers can grow mapBlockIndex monotonically. Cap is enforced in
    // chain_selector_impl::ProcessNewHeader; eviction is by lowest-work-
    // not-on-best-chain (mirrors setChainTips eviction discipline).
    //
    // Values sized to ~one week of attacker headers at maximum sustained
    // rate. DIL (240s blocks): 500K = ~14 weeks at 1 header/sec attack.
    // DilV (60s blocks): 5M ≈ same window scaled to faster blocks.
    // Regtest: 1000 (small enough to test cap-saturation in unit tests).
    // Default-init to 0 = "no cap" — chain_selector treats cap<=0 as
    // disabled (per `if (cap > 0 && ...)` guard in ProcessNewHeader).
    // Subagent v1.5+ MINOR fix: prevent UB if ChainParams ever
    // default-constructed without going through a factory.
    int nMapBlockIndexCap{0};

    // Phase 6 PR6.1 (v1.5 §4 PR6.1 + Cursor v1.5+ per-spec fix B1):
    // per-peer header rate limit. Prior implementation hardcoded these
    // constants in headers_manager.h. SSOT discipline + per-chain
    // tunability says they belong here. Defaults match the prior
    // hardcoded values (1000 headers / 60s window) so behavior is
    // unchanged across DIL/Testnet/DilV/Regtest unless a factory
    // overrides.
    int nHeaderRateWindowSec{60};
    // v4.1: bumped 1000 -> 5000. The rate limit is per-peer per-window. Standard
    // MAX_HEADERS_RESULTS = 2000 per batch (Bitcoin Core idiom), so 1000/60s
    // would silently reject every legitimate headers batch in QueueHeadersForValidation
    // (line 2495, no verbose log). Discovered during SYD mainnet IBD test 2026-05-02
    // where SYD couldn't sync from any v4.0.x peer because every 2000-header batch
    // hit the limit. 5000 allows 2.5 standard batches per 60s = ~83 headers/sec
    // sustained, well above legitimate IBD throughput, while still rejecting a peer
    // that floods more than 5x normal pace.
    int nHeaderRateLimitPerWindow{5000};

    // VDF Fair Mining parameters
    // vdfActivationHeight: Hybrid period starts (accept both RandomX and VDF blocks)
    // vdfExclusiveHeight:  VDF-only period (reject RandomX blocks after this)
    // vdfIterations:       Target squarings per VDF round
    // 0 = VDF not active (default for both networks until fork is scheduled)
    int vdfActivationHeight;
    int vdfExclusiveHeight;
    uint64_t vdfIterations;

    // VDF Distribution parameters
    // vdfLotteryActivationHeight: Height at which "lowest output wins" activates
    // vdfLotteryGracePeriod: Seconds after first block at a height during which
    //                        a lower-output VDF block can replace the tip
    int vdfLotteryActivationHeight;
    int vdfLotteryGracePeriod;   // seconds

    // rewardShapeHeight: from this height the reward transaction must have exactly three
    // outputs (miner, Dev Fund, Dev Reward), the two development outputs exact, and the first
    // output at least the subsidy less those two (CBlockValidator::CheckRewardShape).
    // DilV 312000; DIL and DilV-testnet 999999999 (off); regtest 0.
    int rewardShapeHeight{999999999};

    // VDF Minimum Block Time (seconds)
    // After the chain advances to a new height, miners wait this long before
    // starting the next VDF computation. Ensures all miners finish current-height
    // VDF and participate in the distribution before the chain moves on.
    // 0 = no minimum (legacy behavior)
    int vdfMinBlockTime;

    // VDF cooldown active window (blocks)
    // How many recent blocks to scan when counting "active miners" for the
    // cooldown formula.  Should approximate 24 hours of blocks.
    // DIL mainnet/testnet: 360  (360 × 240s ≈ 24h)
    // DilV:               1920  (1920 × 45s  ≈ 24h)
    int vdfCooldownActiveWindow;

    // Consensus-enforced cooldown activation height (HARD FORK)
    // Before this height: Cooldown is miner-side policy only (voluntary)
    // After this height: Blocks violating cooldown are REJECTED at consensus
    // All nodes must upgrade before this height or they will fork off.
    // 999999999 = disabled
    int dfmpCooldownConsensusHeight;

    // Tightened stall exemption activation height (HARD FORK)
    // After this height: stall threshold raised from 300s to 600s AND
    // stall bypass requires a different miner from the previous block
    // (unless only 1 active miner exists — solo mining scenario).
    // Prevents private fork mining via stall exemption abuse.
    // 999999999 = disabled
    int stallExemptionV2Height;

    // Consecutive miner check activation height (HARD FORK)
    // After this height: reject VDF blocks where the same MIK identity
    // has mined more than 3 consecutive blocks (unless solo mining).
    // Prevents private fork chain construction by a single miner.
    // 999999999 = disabled
    int consecutiveMinerCheckHeight;

    // v4.0.21 — Patch A: After this height, the 1-hour stall exemption in
    // CheckConsecutiveMiner and CheckVDFReplacementPreflight is RETIRED.
    // The exemption was an attack surface during the 2026-04-25 incident:
    // chain stalls during fork churn allowed consecutive-miner bypass which
    // compounded with cooldown self-reinforcement. With 50+ active miners
    // on mainnet, a 1-hour gap is not a real failure mode; if it does happen,
    // operator action (forcerebuild RPC) is the right response, not a quiet
    // rule bypass. Set to a future height (DilV mainnet = 44600) so v4.0.21
    // is forward-only and existing chain history retains the prior rule.
    // 999999999 = disabled
    int consecutiveMinerStallExemptionRetiredHeight;

    // v4.0.21 — Patch C: After this height, the solo-miner exemption in
    // CheckConsecutiveMiner only applies if BOTH activeMiners <= 1 AND the
    // chain has had <= kBootstrapMinerThreshold (5) distinct MIKs in its
    // entire history. Prevents the "active window dominated → activeMiners
    // reports 1 → solo exemption fires" self-reinforcing exploit.
    // 999999999 = disabled
    int soloExemptionLifetimeGateHeight;

    // v4.0.22 -- Height at which the time-based cooldown expiry in
    // CCooldownTracker is RETIRED. Above this height, only block-based
    // cooldown applies (a miner must wait N blocks regardless of elapsed
    // time). Was added to fix the same-miner concentration observed during
    // 2026-04-25 incident: time-based expiry (cooldown_blocks * targetBlockTime
    // = ~360s for cooldown=8) let one miner win 3 consecutive blocks because
    // each block was just over the threshold. 999999999 = never retired.
    int timeBasedCooldownExpiryRetiredHeight;

    // v4.2.0 — Time-decay cooldown activation height (HARD FORK).
    // After this height, the legacy block-only cooldown + V2 stall exemption
    // tier system at chain.cpp is REPLACED by a single self-correcting rule:
    //
    //   miner is in cooldown if blocks_since_last_win < max(0,
    //       cooldown_blocks - max(0, time_since_last_win) / cooldownTimeDecaySeconds)
    //
    // Equivalent: every miner currently in cooldown has their effective
    // cooldown reduced by 1 block for every cooldownTimeDecaySeconds of
    // wall-clock that passes. Naturally rate-limits attackers (1 block per
    // ~43 min for single-miner concentration) while recovering automatically
    // from low-hashpower stalls.
    //
    // Replaces brittle stall-exemption-tier system (chain.cpp:1339-1500 v4.1).
    // Does NOT replace CheckConsecutiveMiner or CheckMIKWindowCap — those run
    // independently and remain active.
    //
    // 999999999 = disabled (legacy cooldown path active; default for any chain
    //             not yet activated)
    int timeDecayCooldownActivationHeight{999999999};

    // v4.2.0 — Decay rate for time-decay cooldown.
    // 60 = mainnet default (1 block of cooldown drains per 60 seconds wall-clock).
    // Smaller = faster recovery but more attack-permissive for slow chains.
    // Larger = slower recovery but more conservative attack rate cap.
    // See the v4.2 cooldown sensitivity analysis (internal) for the sensitivity table.
    int cooldownTimeDecaySeconds{60};

    // v4.1 deterministic snapshot: number of distinct MIK identities that
    // had mined at least one block by height 44232 on the canonical pre-fork
    // chain. Embedded for the v4.1 mandatory rollback so every v4.1 node
    // can verify (in startup_checkpoint_validator) that its populator-
    // computed lifetime miner count matches the canonical value at the
    // activation height — closes the non-determinism risk where pre-44233
    // history could be ingested differently across nodes.
    //
    // 0 = disabled (placeholder used during the pass-1 build that captures
    // the count from a v4.0.x chain; must be > 0 in any tagged release).
    int lifetimeMinerCountAt44232 = 0;


    // VDF cooldown short window (blocks) for dual-window cooldown.
    // After stabilizationForkHeight, effective cooldown = min(longCooldown, shortCooldown).
    // Short window tracks recent participation; long window prevents gaming.
    // 0 = disabled (single-window only)
    int vdfCooldownShortWindow;

    // Stabilization fork activation height (HARD FORK)
    // Activates: dual-window cooldown, time-based cooldown expiry,
    // stall exemption removal.  Single height for all stabilization changes.
    // 999999999 = disabled
    int stabilizationForkHeight;

    // Per-MIK window cap.
    //
    // mikWindowCapFloor is the cap: a non-escape block is rejected when its
    // MIK already holds this many blocks in the counted window. 0 = disabled.
    //
    // mikWindowCapWindow is read ONLY by the legacy tracker path (networks
    // with vdfWindowCapLookback == 0, i.e. Testnet). It never counted the
    // window it names: the tracker keeps vdfCooldownActiveWindow heights, so
    // the query covered at most that many. Networks on the chain-derived rule
    // set it to 0.
    //
    // The cap keys on the CLAIMED coinbase MIK, which the connect path does
    // not authenticate (vdfMIKSigEnforcementHeight; CON-17, CON-24): it bounds
    // how often one claimed identity appears and is not a Sybil defence.
    int mikWindowCapWindow;
    int mikWindowCapFloor;

    // Chain-derived window-cap / cooldown / consecutive rules
    // (consensus/vdf_window_rules.h, D-DIL-2026-09-24-4). 0 = the network does
    // not run them: DIL mainnet has no VDF blocks, and Testnet keeps its
    // tracker-based legacy path unchanged.
    //
    // vdfWindowCapLookback: CONSENSUS lookback for both the cap count and the
    //   active-miner count (DilV and regtest: 140 = 200 - MAX_REORG_DEPTH).
    // vdfProductionCapLookback / vdfProductionActiveLookback: the local
    //   miner's PRODUCTION POLICY (not consensus) — today's direct-extension
    //   view, cap over 200 ancestors and active count over 199, so an upgraded
    //   miner only produces blocks not-yet-upgraded nodes accept.
    int vdfWindowCapLookback{0};
    int vdfProductionCapLookback{0};
    int vdfProductionActiveLookback{0};

    // Liveness escape: if no block for this many seconds, cap is suspended.
    // Prevents deadlock when all eligible miners are capped.
    // 0 = disabled
    int livenessTimeoutSec;           // seconds (300 = ~6.7× target block time)

    // Minimum block timestamp gap (seconds).
    // Consensus rule: block.nTime >= prevBlock.nTime + minBlockTimestampGap.
    // Enforces minimum block spacing at the consensus level regardless of
    // miner behavior.  Interacts with MTP and future-time checks.
    // 0 = disabled (legacy behavior)
    int minBlockTimestampGap;
    int minBlockTimestampGapHeight;    // Activation height for the gap rule (0 = from genesis)

    // Coinbase maturity (blocks before mining rewards are spendable).
    // The value depends on the height at which the coin was created:
    //   coinbaseMaturity     - coins created BELOW v460ActivationHeight (legacy).
    //                          DIL mainnet/testnet/regtest: 100. DilV: 6, kept
    //                          for pre-activation coins only.
    //   coinbaseMaturityV460 - coins created AT OR ABOVE v460ActivationHeight.
    //                          100 on every chain, so a reward cannot be spent
    //                          before it is deeper than the automatic reorg cap
    //                          (Consensus::MAX_REORG_DEPTH). Checked at startup
    //                          by ValidateActivationHeights.
    // Read both through CoinbaseMaturityForCoin() (consensus/activation.h).
    int coinbaseMaturity{100};
    int coinbaseMaturityV460{100};

    // Script V2 activation height
    // Before this height: Only standard P2PKH scripts are accepted
    // After this height: All script types (HTLC, multisig, etc.) are valid
    // This gates new script types while the interpreter handles all scripts
    // DIL mainnet: 999999999 (disabled until fork is scheduled)
    // DIL testnet: 0 (immediate)
    // DilV: 0 (from genesis)
    int scriptV2ActivationHeight;

    // Digital DNA activation height
    // Before this height: DNA collection and registration disabled
    // After this height: DNA auto-collection starts for miners, registration active
    // Mainnet: 999999999 (disabled until fork is scheduled)
    // Testnet: 1 (active from near-genesis)
    int digitalDnaActivationHeight;

    // DNA commitment activation height (VDF blocks only)
    // After this height: VDF coinbase must include 0xDD + 32-byte DNA hash
    // Miners commit SHA3-256(serialized_DNA) to prove identity continuity
    // Mainnet/Testnet: 999999999 (disabled until fork is scheduled)
    // DilV: 999999999 (disabled until fork is scheduled)
    int dnaCommitmentActivationHeight;

    // DNA hash-equality enforcement height (VDF blocks only)
    // After this height: committed DNA hash must match the DNA hash in
    // the local registry for that MIK identity.  Blocks with mismatching
    // hashes are rejected at consensus.  If the MIK has no DNA on file,
    // the check passes (cannot verify without data).
    // Mainnet/Testnet/DilV: 999999999 (disabled until calibration complete)
    int dnaHashEnforcementHeight;

    // Trust-weighted network activation height (Phase 4 Sybil Defense)
    // After this height: peer eviction, relay priority, and outbound selection
    // are influenced by DNA trust scores. Purely P2P policy — no consensus impact.
    int trustWeightedNetworkHeight;

    // Phase 5: DNA rotation detection activation height
    // After this height: DNA changes trigger trust penalties and stabilization
    int dnaRotationActivationHeight;

    // MIK Expiration (Layer 2 Sybil Defense, hard fork)
    // After this height: reference blocks (type 0x02) from MIKs idle for
    // mikExpirationThreshold blocks are rejected. Must re-register (type 0x01).
    int mikExpirationActivationHeight;
    int mikExpirationThreshold;          // Blocks of inactivity before expiry

    // Registration Rate Limit (Layer 3 Sybil Defense, hard fork)
    // After this height: no more than mikRegistrationMaxPerWindow new MIK
    // registrations in a rolling window of mikRegistrationRateWindow blocks.
    int mikRegistrationRateLimitHeight;
    int mikRegistrationRateWindow;       // Rolling window in blocks
    int mikRegistrationMaxPerWindow;     // Max new registrations per window

    // Seed-attested MIK registration activation height (Phase 2+3)
    // After this height: MIK registration blocks must include 3+ valid
    // attestations signed by known seed node keys (hardcoded below).
    // 999999999 = disabled
    int seedAttestationActivationHeight;

    // Whether seeds should reject attestation requests from datacenter IPs.
    // true on DilV (VDF Sybil defense — VM farms are the primary threat).
    // false on DIL (PoW — hashrate is the limiting factor, not MIK count;
    // banning datacenter IPs would shrink the miner pool without meaningful
    // security gain since DFMP heat penalties + registration PoW already
    // limit MIK rotation attacks).
    bool attestationDatacenterBan;

    // Seed node public keys for attestation verification (Dilithium3, 1952 bytes each)
    // Ordered by seed index (0-3): NYC, London, Singapore, Sydney
    // Populated for both DIL mainnet and DilV mainnet. Empty for testnet.
    std::vector<std::vector<uint8_t>> seedAttestationPubkeys;

    // Seed node IPs and RPC port (used by miners to request attestations)
    std::vector<std::string> seedAttestationIPs;
    uint16_t seedAttestationRPCPort;

    // Pre-funded addresses for chain reset (balance restoration)
    // Each entry: {base58_address, amount_in_smallest_units}
    std::vector<std::pair<std::string, uint64_t>> preFundAddresses;

    // Compact encoding fix activation height
    // Before this height: BigToCompact has a sign bit bug where bit 23 of the
    // mantissa collides with the sign bit, causing ~2x difficulty corruption on
    // round-trip through BigToCompact/CompactToBig. Discovered when the retarget
    // at block 18144 produced nBits with bit 23 set, making the chain 18x harder
    // than intended after cascading through EDA steps.
    // After this height: GetNextWorkRequired applies the sign bit fix to all
    // compact encoding outputs, matching Bitcoin Core's GetCompact() behavior.
    // -1 = fix disabled
    int compactEncodingFixHeight;

    // ASERT (Absolutely Scheduled Exponential Rising Targets) activation height
    //
    // Replaces periodic retarget + EDA with a per-block exponential formula.
    // Based on Bitcoin Cash's aserti3-2d algorithm (active since Nov 2020).
    //
    // Every block's target is computed from a fixed anchor block:
    //   exponent = (time_delta - blockTime * height_delta) / halflife
    //   next_target = anchor_target * 2^exponent
    //
    // Key properties:
    //   - Path-independent: depends only on anchor + current height/time
    //   - No oscillation: smooth exponential response to hashrate changes
    //   - No separate EDA needed: handles hashrate drops natively
    //   - Symmetric response to increases and decreases
    //
    // Anchor block: The block at (asertActivationHeight - 1).
    //   Its nBits, nTime, and nHeight define the reference point.
    //   Deterministic: all nodes derive the same anchor from the active chain.
    //
    // Timestamp domain: Uses raw nTime (same as legacy GetNextWorkRequired).
    //   MTP validation remains separate in CheckBlockTimestamp().
    //
    // Pre-activation: Legacy periodic retarget + EDA rules apply unchanged.
    // Post-activation: Only ASERT executes; EDA and periodic retarget are dead code.
    //
    // 999999999 = ASERT disabled
    int asertActivationHeight;

    // ASERT halflife in seconds
    // Controls responsiveness: time for difficulty to halve/double when blocks
    // are consistently 2x too slow/fast. Scaled from BCH's 2-day halflife
    // proportionally to block time.
    // Mainnet (240s blocks): 34560s = 144 blocks * 240s = 9.6 hours
    // Testnet (60s blocks):  8640s  = 144 blocks * 60s  = 2.4 hours
    int64_t asertHalflife;

    // Timestamp validation hard fork
    // Activates CheckBlockTimestamp() in ProcessNewBlock and reduces
    // MAX_FUTURE_BLOCK_TIME from 7200s to 600s. Also re-anchors ASERT
    // at (timestampValidationHeight - 1) to eliminate accumulated drift.
    int timestampValidationHeight;

    // MAINNET SECURITY: Checkpoints to prevent deep reorganizations
    // Testnet: empty (no checkpoint protection, allows testing reorgs)
    // Mainnet: populated after launch, updated with each software release
    std::vector<CCheckpoint> checkpoints;

    // ASSUME-VALID: Skip DFMP penalty validation below this block (Bitcoin Core pattern)
    // This is a performance optimization for IBD - blocks still have PoW verified.
    // Set via --assumevalid CLI parameter or use this default.
    // Empty string = validate everything (no assumevalid optimization)
    // Updated with each software release after mainnet has established blocks.
    std::string defaultAssumeValid;

    // Factory methods
    static ChainParams Mainnet();
    static ChainParams Testnet();
    static ChainParams DilV();
    static ChainParams Regtest();  // Phase 5: regression-test mode

    // Helper methods
    const char* GetNetworkName() const {
        switch (network) {
            case MAINNET: return "mainnet";
            case TESTNET: return "testnet";
            case DILV:    return "dilv";
            case REGTEST: return "regtest";
            default:      return "unknown";
        }
    }

    bool IsMainnet() const { return network == MAINNET; }
    bool IsTestnet() const { return network == TESTNET; }
    bool IsDilV() const { return network == DILV; }
    bool IsRegtest() const { return network == REGTEST; }

    /**
     * True when this chain runs VDF consensus from height 0, i.e. its genesis
     * block is a VDF block (CBlockHeader::VDF_VERSION) rather than a legacy
     * RandomX block.
     *
     * WHY THIS EXISTS: `IsDilV()` was used across the codebase as a proxy for
     * "is a VDF chain". That proxy is WRONG for TESTNET (converted to VDF-only
     * from genesis in d6e67172, 2026-03-25) and for REGTEST (which derives from
     * Testnet). Each site that got bitten patched itself independently
     * (pow.cpp::GetNextWorkRequired added `|| IsRegtest()`; genesis.cpp inlined
     * the height check) while other sites silently kept the wrong answer —
     * which is exactly how `dilithion-node --testnet` / `--regtest` came to
     * build a legacy genesis and fail its own IsGenesisBlock() check.
     *
     * Use this predicate for any "which genesis / which consensus" question.
     * Do NOT re-derive it inline.
     */
    bool IsVdfFromGenesis() const {
        return IsDilV() || (vdfActivationHeight == 0 && vdfExclusiveHeight == 0);
    }

    /**
     * MAINNET SECURITY: Get the last checkpoint at or before given height
     *
     * Used during chain reorganization to reject reorgs that would
     * disconnect blocks before the last checkpoint.
     *
     * @param height Current chain height
     * @return Pointer to last checkpoint before height, or nullptr if none
     */
    const CCheckpoint* GetLastCheckpoint(int height) const {
        // Find highest checkpoint at or below given height
        const CCheckpoint* result = nullptr;
        for (const auto& cp : checkpoints) {
            if (cp.nHeight <= height) {
                if (!result || cp.nHeight > result->nHeight) {
                    result = &cp;
                }
            }
        }
        return result;
    }

    /**
     * Check if a block hash matches a checkpoint at the given height
     *
     * @param height Block height
     * @param hash Block hash
     * @return true if no checkpoint at height, or if hash matches checkpoint
     */
    bool CheckpointCheck(int height, const uint256& hash) const {
        for (const auto& cp : checkpoints) {
            if (cp.nHeight == height) {
                return cp.hashBlock == hash;
            }
        }
        return true;  // No checkpoint at this height
    }

    /**
     * Get the height of the highest checkpoint
     *
     * Used by HeadersManager to skip PoW validation for headers at/before this height.
     * This dramatically speeds up IBD by skipping expensive RandomX validation for
     * headers that are protected by checkpoints.
     *
     * @return Highest checkpoint height, or -1 if no checkpoints
     */
    int GetHighestCheckpointHeight() const {
        int highest = -1;
        for (const auto& cp : checkpoints) {
            if (cp.nHeight > highest) {
                highest = cp.nHeight;
            }
        }
        return highest;
    }

    /**
     * True iff a hash-anchored checkpoint exists at EXACTLY this height.
     *
     * Distinct from GetLastCheckpoint (at-or-before) and CheckpointCheck
     * (hash match at height) — this asks only "is this exact height pinned?".
     */
    bool HasCheckpointAtHeight(int height) const {
        for (const auto& cp : checkpoints) {
            if (cp.nHeight == height) {
                return true;
            }
        }
        return false;
    }

    /**
     * LOW-1 (VDF connect-path re-review) — config-hazard guard.
     *
     * An assume-valid height > 0 that is NOT pinned by a hash-anchored
     * checkpoint at that EXACT height is a theft window: at/below the boundary,
     * a node still in IBD skips the corresponding verify (ML-DSA signatures for
     * scriptAssumeValidHeight, the Wesolowski VDF proof for vdfAssumeValidHeight),
     * so a forged historical block below an unpinned boundary would be accepted.
     * Bitcoin-Core assume-valid semantics require the boundary to sit under a
     * checkpoint the attacker cannot rewrite. Both knobs default to 0 on every
     * network and relaunch (skip unreachable), so this guard is inert today; it
     * fails loud the moment someone raises a boundary without pairing a
     * checkpoint.
     *
     * ADDS a third, weaker rule for
     * dfmpAssumeValidHeight. It is deliberately NOT the exact-height rule above
     * — the DFMP knob gates a penalty/identity-check skip, not a
     * signature/proof skip, and its anchoring predicate
     * (CChainState::IsCheckpointAnchored) asks for the LOWEST checkpoint at
     * height >= the block's height. So the requirement is COVERAGE: the highest
     * shipped checkpoint must be at or above the assume-valid boundary.
     * Otherwise blocks in the band (highest checkpoint, AVH] can never be
     * proven anchored, and a synced node re-connecting that canonical history
     * runs identity-DB/tracker-dependent checks the network never enforced on
     * it — the exact false-reject class F2 reported (testnet shipped AVH 86,850
     * against a highest checkpoint of 86,000: an 850-block dead zone).
     *
     * @param error set to a human-readable reason when the config is unsafe
     * @return true if the assume-valid configuration is safe
     */
    bool ValidateAssumeValidCheckpoints(std::string& error) const {
        if (scriptAssumeValidHeight > 0 &&
            !HasCheckpointAtHeight(scriptAssumeValidHeight)) {
            error = "scriptAssumeValidHeight=" +
                    std::to_string(scriptAssumeValidHeight) +
                    " has no hash-anchored checkpoint at that exact height "
                    "(unpinned assume-valid boundary is a signature-skip theft window)";
            return false;
        }
        if (vdfAssumeValidHeight > 0 &&
            !HasCheckpointAtHeight(vdfAssumeValidHeight)) {
            error = "vdfAssumeValidHeight=" +
                    std::to_string(vdfAssumeValidHeight) +
                    " has no hash-anchored checkpoint at that exact height "
                    "(unpinned assume-valid boundary is a VDF-proof-skip theft window)";
            return false;
        }
        // DFMP assume-valid COVERAGE rule.
        if (dfmpAssumeValidHeight > 0 &&
            GetHighestCheckpointHeight() < dfmpAssumeValidHeight) {
            error = "dfmpAssumeValidHeight=" +
                    std::to_string(dfmpAssumeValidHeight) +
                    " exceeds the highest shipped checkpoint (" +
                    std::to_string(GetHighestCheckpointHeight()) +
                    ") — blocks in that band can never be proven "
                    "checkpoint-anchored, so a synced node runs identity-dependent "
                    "DFMP checks on canonical history the network never enforced "
                    "them on (false-reject window)";
            return false;
        }
        return true;
    }

    /**
     * The "never activates" sentinel for every height-style activation member
     * (the 999999999 written throughout chainparams.cpp). Named once so a test
     * can assert "deliberately disabled" without duplicating the literal.
     */
    static constexpr int kActivationDisabledHeight = 999999999;

    /**
     * Design-time tips: each chain's tip when the v4.6.0 rules were decided
     * (D-DIL-2026-09-24-7), measured 2026-09-23 22:40Z (activation proposal
     * section 3.1, re-pin rule, from REPIN section 2 [M]). Every block at or
     * below it was mined before those rules existed, so
     * ValidateActivationHeights refuses an activation height at or below it:
     * a bad cut must never activate tier G over history.
     */
    static constexpr int kDilMainnetV460DesignTipHeight = 99746;
    static constexpr int kDilVV460DesignTipHeight = 265361;
    // On DIL the connect-time nBits equality is coupled to the activation
    // height and must never apply below the ASERT-v2 re-anchor (24,500); the
    // DIL design-tip floor implies that bound.
    static_assert(kDilMainnetV460DesignTipHeight >= 24500,
                  "the DIL activation floor must stay above the ASERT-v2 re-anchor (24,500)");

    /**
     * Startup self-check for the v4.6.0 activation height and the heights
     * coupled to it (see v460ActivationHeight). One height per chain: a re-pin
     * that moves one member of a coupled set without the others is refused
     * here, before any block is judged.
     *
     *  - Every network: v460ActivationHeight >= 0.
     *  - DIL mainnet: v460ActivationHeight > 99,746, the DIL design-time tip
     *    (kDilMainnetV460DesignTipHeight); dfmpOverflowFixActivationHeight ==
     *    v460ActivationHeight and nBitsConnectInvariantHeight ==
     *    v460ActivationHeight (the C-3 heat math and the connect-time nBits
     *    equality are tier-G rules on DIL). The floor also keeps the equality
     *    above the ASERT-v2 re-anchor (24,500: canonical history below 24,476
     *    carries 25 nBits the retarget rule does not reproduce).
     *  - DilV: nBitsConnectInvariantHeight == 1 (the fixed-nBits rule is a
     *    proof-of-work-validity rule, active from release, not gated),
     *    v460ActivationHeight > 265,361, the DilV design-time tip
     *    (kDilVV460DesignTipHeight), and dfmpOverflowFixActivationHeight ==
     *    v460ActivationHeight (panel LF-12: deployed v4.5.x has C-3 OFF on
     *    DilV, so it must not activate behind the tip).
     *  - Testnet (a DIL-family chain): dfmpOverflowFixActivationHeight ==
     *    v460ActivationHeight, as on DIL mainnet, and
     *    nBitsConnectInvariantHeight == 0: fPowAllowMinDifficultyBlocks makes
     *    the retarget equality not the testnet rule.
     *  - Regtest (a VDF chain, like DilV): nBitsConnectInvariantHeight == 1.
     *  - Exactly one network: IsMainnet / IsTestnet / IsDilV / IsRegtest each
     *    compare the ONE `network` field with a distinct enumerator, so at
     *    most one holds; a value outside the enum (none holds) is refused.
     *
     * Fold round 3 (P4) added the last four bullets: before it Testnet and
     * Regtest got only the >= 0 floor, so a one-sided re-pin there started.
     * Fold round 4 replaced DIL's >= 24,500 floor with the design-tip floor:
     * before it a coupled DIL re-pin into 24,500..99,746 started and applied
     * tier G to history.
     *
     * DESIGN FLOORS ARE NOT RUNWAY CHECKS (panel R2). The floors above are the
     * design-time tips, fixed when the rules were decided; they prove only that
     * no shipped height activates over blocks mined before the rules existed.
     * They do NOT prove the height is still ahead of the LIVE tip: the DilV
     * floor is 265,361 while the DilV tip was 269,509 on 2026-10-07, so a DilV
     * height in 265,362..269,509 passes here and would still activate behind
     * the chain. A startup check cannot know the live tip of a network it has
     * not synced, so the runway check (height minus live tip, per chain) is a
     * release-cut gate (activation proposal section 10), done by hand against
     * live RPC at the cut, not here. Heights remain PROPOSED until the release cut.
     *
     * @param error set to a human-readable reason on failure
     * @return true iff the coupled set is consistent
     */
    bool ValidateActivationHeights(std::string& error) const {
        if (v460ActivationHeight < 0) {
            error = "v460ActivationHeight=" + std::to_string(v460ActivationHeight) +
                    " is negative";
            return false;
        }
        // The reward shape rule never starts before the v4.6.0 rules do. ConnectBlockChecks judges the shape in its
        // v4.6.0 arm through CheckCoinbase, and in its other arm by a separate call that only runs while those rules are
        // off; with this check no chain has the shape rule on while they are off, so the second call is a backstop that
        // cannot be reached. Height 0 (the genesis block) is never judged, so a start at 0 counts as 1 (regtest).
        if (std::max(rewardShapeHeight, 1) < v460ActivationHeight) {
            error = "rewardShapeHeight=" + std::to_string(rewardShapeHeight) +
                    " is below v460ActivationHeight=" + std::to_string(v460ActivationHeight) +
                    " (the reward shape rule never starts before the v4.6.0 rules)";
            return false;
        }
        // F-08 at runtime: the post-activation coinbase maturity must be at
        // least the automatic reorg cap, must never loosen the legacy value,
        // and both values must be positive. The legacy DilV value (6, below
        // the cap) is not refused: it applies only to coins created below
        // v460ActivationHeight.
        if (coinbaseMaturityV460 < static_cast<int>(Consensus::MAX_REORG_DEPTH)) {
            error = "F-08: coinbaseMaturityV460=" + std::to_string(coinbaseMaturityV460) +
                    " is below MAX_REORG_DEPTH=" +
                    std::to_string(static_cast<int>(Consensus::MAX_REORG_DEPTH)) +
                    " (a reorg could un-spend a matured coinbase)";
            return false;
        }
        if (coinbaseMaturityV460 < coinbaseMaturity) {
            error = "coinbaseMaturityV460=" + std::to_string(coinbaseMaturityV460) +
                    " is below coinbaseMaturity=" + std::to_string(coinbaseMaturity) +
                    " (the change never loosens a chain)";
            return false;
        }
        if (coinbaseMaturity < 1 || coinbaseMaturityV460 < 1) {
            error = "coinbase maturity must be positive (coinbaseMaturity=" +
                    std::to_string(coinbaseMaturity) + ", coinbaseMaturityV460=" +
                    std::to_string(coinbaseMaturityV460) + ")";
            return false;
        }
        const int networksMatched = static_cast<int>(IsMainnet()) + static_cast<int>(IsTestnet()) +
                                    static_cast<int>(IsDilV()) + static_cast<int>(IsRegtest());
        if (networksMatched != 1) {
            error = "network identity " + std::to_string(static_cast<int>(network)) +
                    " matches " + std::to_string(networksMatched) +
                    " of mainnet/testnet/dilv/regtest (must be exactly one)";
            return false;
        }
        if (IsMainnet()) {
            if (v460ActivationHeight <= kDilMainnetV460DesignTipHeight) {
                error = "DIL v460ActivationHeight=" + std::to_string(v460ActivationHeight) +
                        " is at or below 99,746, the DIL tip when the v4.6.0 rules were "
                        "decided (it would judge history mined before them)";
                return false;
            }
            if (dfmpOverflowFixActivationHeight != v460ActivationHeight) {
                error = "DIL dfmpOverflowFixActivationHeight=" +
                        std::to_string(dfmpOverflowFixActivationHeight) +
                        " != v460ActivationHeight=" + std::to_string(v460ActivationHeight) +
                        " (coupled: one activation height per chain)";
                return false;
            }
            if (nBitsConnectInvariantHeight != v460ActivationHeight) {
                error = "DIL nBitsConnectInvariantHeight=" +
                        std::to_string(nBitsConnectInvariantHeight) +
                        " != v460ActivationHeight=" + std::to_string(v460ActivationHeight) +
                        " (coupled: one activation height per chain)";
                return false;
            }
        }
        if (IsDilV()) {
            if (nBitsConnectInvariantHeight != 1) {
                error = "DilV nBitsConnectInvariantHeight=" +
                        std::to_string(nBitsConnectInvariantHeight) +
                        " != 1 (the fixed-nBits rule is active from release, not gated)";
                return false;
            }
            if (v460ActivationHeight <= kDilVV460DesignTipHeight) {
                error = "DilV v460ActivationHeight=" + std::to_string(v460ActivationHeight) +
                        " is at or below 265,361, the DilV tip when the v4.6.0 rules were "
                        "decided (it would judge history mined before them)";
                return false;
            }
            if (dfmpOverflowFixActivationHeight != v460ActivationHeight) {
                error = "DilV dfmpOverflowFixActivationHeight=" +
                        std::to_string(dfmpOverflowFixActivationHeight) +
                        " != v460ActivationHeight=" + std::to_string(v460ActivationHeight) +
                        " (coupled: one activation height per chain)";
                return false;
            }
        }
        if (IsTestnet()) {
            if (dfmpOverflowFixActivationHeight != v460ActivationHeight) {
                error = "Testnet dfmpOverflowFixActivationHeight=" +
                        std::to_string(dfmpOverflowFixActivationHeight) +
                        " != v460ActivationHeight=" + std::to_string(v460ActivationHeight) +
                        " (coupled: one activation height per chain)";
                return false;
            }
            if (nBitsConnectInvariantHeight != 0) {
                error = "Testnet nBitsConnectInvariantHeight=" +
                        std::to_string(nBitsConnectInvariantHeight) +
                        " != 0 (min-difficulty blocks: the retarget equality is not the testnet rule)";
                return false;
            }
        }
        if (IsRegtest() && nBitsConnectInvariantHeight != 1) {
            error = "Regtest nBitsConnectInvariantHeight=" +
                    std::to_string(nBitsConnectInvariantHeight) +
                    " != 1 (a VDF chain: the fixed-nBits rule applies from block 1)";
            return false;
        }
        return true;
    }

    /**
     * Whether the connect-time nBits equality (block.nBits ==
     * GetNextWorkRequired(prev, nTime); tier G7 on DIL, the fixed-nBits rule on
     * DilV and regtest) is judged at nHeight. The ONE predicate for every seam
     * that judges it: ConnectTip's work belt (consensus/chain.cpp) and the
     * fork-recovery backing-block verifier (node/ibd_coordinator.cpp), which
     * STAMPS BLOCK_FAILED_VALID and so must never judge a block that connect
     * accepts (fold round 3, P2). <= 0 = never (testnet).
     */
    bool NBitsConnectEqualityInForce(int nHeight) const {
        return nBitsConnectInvariantHeight > 0 && nHeight >= nBitsConnectInvariantHeight;
    }
};

// Global chain parameters (initialized at startup)
extern ChainParams* g_chainParams;

} // namespace Dilithion

#endif // DILITHION_CHAINPARAMS_H
