// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_CONSENSUS_ACTIVATION_H
#define DILITHION_CONSENSUS_ACTIVATION_H

#include <core/chainparams.h>

/**
 * v4.6.0 activation discipline (D-DIL-2026-09-24-7).
 *
 * The v4.6.0 tightenings ("tier G") are consensus only at and above ONE height
 * per chain, ChainParams::v460ActivationHeight. Below it every gated seam
 * judges a block exactly as v4.5.2 did, so v4.6.0 accepts every block the
 * not-yet-upgraded network accepts and the release cannot split it. This is
 * Bitcoin Core's rule for tightenings: policy now, consensus at activation.
 *
 * Tier G (each seam reads the predicate at the block's OWN height):
 *   G1 transaction version 1..255 at connect (coinbase included)
 *   G2 BIP-68 time-type relative lock rejected at connect
 *   G3 BIP-68 block-type relative lock enforced at connect
 *   G5 the full coinbase check (structure + dev outputs) at connect; below
 *      the height only v4.5.2's value cap (CheckCoinbaseValueCap)
 *   G6 DFMP C-3 heat math           (the DFMP overflow-fix height, coupled)
 *   G7 DIL nBits equality at connect (nBitsConnectInvariantHeight, coupled)
 *   G9 DIL header difficulty floor, by header height (header door; lands
 *      with the headers_manager work, V460RulesStateAtSeam below)
 *   G10 height-type nLockTime finality at connect
 *   G11 reserved transaction-id range at connect: no transaction id and no spent
 *      outpoint in the range (consensus from the v4.6.0 activation height)
 *
 * NOT gated (active from release):
 *   - coinbase FORM (G4 in the proposal): D-DIL-2026-09-26-4 item 2, "enforced
 *     right away"; v4.5.3 rejects it in the shared decoder at every height;
 *   - the powLimit bound (G8 in the proposal): v4.5.3 applies IsValidPoWTarget
 *     unconditionally at ConnectTip on every chain, so gating it would loosen a
 *     rule on upgrade (COORD ruling under D-DIL-2026-09-24-7 Q2);
 *   - the other proof-of-work-validity rules (non-zero target including VDF
 *     blocks, DilV fixed nBits, block version at height, single-header work
 *     bound, hash under target, timestamp gap), the empty-input guards,
 *     and the DilV window-cap redesign.
 * Mempool, relay, RPC submission and template selection apply the full rules
 * at EVERY height and never read this predicate. The exception is coinbase
 * maturity: every seam, policy included, reads CoinbaseMaturityForCoin()
 * below, keyed on the height the coin was created at.
 *
 * Tri-state. With no chain params loaded the rule set cannot be read:
 * UNKNOWN. A connect seam then applies the full rules but reports a failure
 * as STATE_UNAVAILABLE (refuse, do not stamp), matching the CON-23 tri-state:
 * an unreadable activation height is neither "active" nor "inactive".
 */
enum class V460RuleState { INACTIVE, ACTIVE, UNKNOWN };

inline V460RuleState V460RulesState(const Dilithion::ChainParams* p, int nHeight)
{
    if (p == nullptr) {
        return V460RuleState::UNKNOWN;
    }
    return nHeight >= p->v460ActivationHeight ? V460RuleState::ACTIVE
                                              : V460RuleState::INACTIVE;
}

/** Coinbase maturity for a coin created at coinHeight. Legacy below
 *  v460ActivationHeight, coinbaseMaturityV460 at and above it. Null params:
 *  Consensus::COINBASE_MATURITY, today's fallback at every seam.
 *  uint32_t throughout, no narrowing: ValidateActivationHeights (run at
 *  startup by both node mains) guarantees v460ActivationHeight >= 0, so the
 *  cast below is exact. */
inline uint32_t CoinbaseMaturityForCoin(const Dilithion::ChainParams* p, uint32_t coinHeight)
{
    if (p == nullptr) return Consensus::COINBASE_MATURITY;
    return coinHeight >= static_cast<uint32_t>(p->v460ActivationHeight)
         ? static_cast<uint32_t>(p->coinbaseMaturityV460)
         : static_cast<uint32_t>(p->coinbaseMaturity);
}

/** True iff params are loaded and nHeight is at or above the activation height. */
inline bool V460RulesActive(const Dilithion::ChainParams* p, int nHeight)
{
    return V460RulesState(p, nHeight) == V460RuleState::ACTIVE;
}

/**
 * True unless the rules are provably INACTIVE at this height: the seam must
 * evaluate the gated rule (ACTIVE), or evaluate it and treat a failure as
 * state-unavailable (UNKNOWN).
 */
inline bool V460RulesMayApply(V460RuleState s)
{
    return s != V460RuleState::INACTIVE;
}

/**
 * Pre-connect seams (the G9 header door, which lands with the headers_manager
 * work in Phase B): the SAME tri-state as the connect path, extended to a
 * header whose height is not known yet (nHeight < 0, its parent unresolved).
 *
 *   - no params loaded              -> UNKNOWN (as at connect: never ACTIVE)
 *   - nHeight >= 0                  -> V460RulesState(p, nHeight), exactly
 *   - nHeight < 0, activation <= 0  -> ACTIVE: the rules apply from genesis on
 *                                      this network, so every height is at or
 *                                      above activation (testnet)
 *   - nHeight < 0, activation > 0   -> UNKNOWN: the height cannot be compared
 *
 * UNKNOWN is not a verdict. A seam that must decide anyway judges the header
 * with the full rules and treats a failure as "state unavailable" (refuse
 * now, cache nothing), exactly as ConnectBlockChecks does. Fold round 3, P5:
 * this used to return a bool that counted null params as ACTIVE and an
 * unknown height as INACTIVE even where the rules are on from genesis.
 */
inline V460RuleState V460RulesStateAtSeam(const Dilithion::ChainParams* p, int nHeight)
{
    if (p == nullptr) {
        return V460RuleState::UNKNOWN;
    }
    if (nHeight < 0) {
        return p->v460ActivationHeight <= 0 ? V460RuleState::ACTIVE
                                            : V460RuleState::UNKNOWN;
    }
    return V460RulesState(p, nHeight);
}

#endif // DILITHION_CONSENSUS_ACTIVATION_H
