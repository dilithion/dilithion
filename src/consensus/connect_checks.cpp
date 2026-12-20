// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <consensus/connect_checks.h>

#include <consensus/validation.h>       // CBlockValidator (deserialize, merkle, subsidy)
#include <consensus/tx_validation.h>    // CTransactionValidator::VerifyScript, IsCanonicalP2PKHScriptSig, TxValidation::*
#include <core/chainparams.h>           // Dilithion::g_chainParams
#include <consensus/params.h>            // Consensus::COINBASE_SCRIPTSIG_{MIN,MAX}_SIZE
#include <consensus/pow.h>              // CheckMinTimestampGap (Rule 3, shared with arrival)
#include <consensus/activation.h>       // V460RulesState (v4.6.0 activation discipline)
#include <node/block_index.h>           // CBlockIndex (ConnectPathCheckTimestampGap)
#include <primitives/transaction.h>
#include <script/script.h>              // CScript::IsPayToPublicKeyHash (malleability gate predicate)
#include <amount.h>

#include <cstdint>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace {

// A coin created by an EARLIER transaction in the SAME block. The overlay lets a
// later transaction spend a same-block parent (which is not yet in the on-disk
// UTXO set at pre-ApplyBlock time). Mirrors ApplyBlock's incidental in-block
// chaining (it adds each tx's outputs to the cache as it iterates).
struct OverlayCoin {
    CTxOut   out;        // scriptPubKey + nValue of the created output
    uint32_t nHeight;    // creation height (== this block's height)
    bool     fCoinBase;  // whether the creating tx was the coinbase
};

// Consensus money range. Matches CTransactionValidator::MoneyRange /
// TxValidation::MAX_MONEY (21,000,000 * COIN). Kept local so this validator does
// not depend on any private predicate.
inline bool CC_MoneyRange(CAmount v) {
    return v >= 0 && v <= TxValidation::MAX_MONEY;
}

// M10 instrument (log only, no effect on any verdict): per-day count of
// accepted coinbase spends made before the reward was 100 deep, i.e. under a
// maturity shorter than Consensus::COINBASE_MATURITY. Process-wide, guarded.
std::mutex g_m10Mutex;
int64_t    g_m10Day   = -1;   // block day (nTime / 86400) the count belongs to
uint64_t   g_m10Count = 0;

// Add one connect-path block's count; on the first block of a later day write
// the previous day's total as one line (only when it is non-zero) and reset.
// Limits, accepted because the counter is log-only: the day comes from the
// producer's block time (nTime), not from when this node connected the block,
// and a block connected again after a reorg is counted again. Neither affects
// any verdict.
void M10Record(int64_t day, uint64_t blockCount)
{
    std::string line;   // built under the lock, printed after it is released
    {
        std::lock_guard<std::mutex> lock(g_m10Mutex);
        if (g_m10Day >= 0 && day > g_m10Day) {
            if (g_m10Count > 0) {
                line = "[M10] day=" + std::to_string(g_m10Day) +
                       " early_legacy_spends=" + std::to_string(g_m10Count);
            }
            g_m10Count = 0;
            g_m10Day = day;
        } else if (g_m10Day < 0) {
            g_m10Day = day;
        }
        g_m10Count += blockCount;
    }
    if (!line.empty()) {
        std::cout << line << std::endl;
    }
}

} // namespace

uint64_t ConnectM10PendingCount()
{
    std::lock_guard<std::mutex> lock(g_m10Mutex);
    return g_m10Count;
}

void ConnectM10ResetForTest()
{
    std::lock_guard<std::mutex> lock(g_m10Mutex);
    g_m10Day = -1;
    g_m10Count = 0;
}

bool CheckCoinbaseValueCap(const CTransaction& coinbase, int nHeight,
                           CAmount totalFees, std::string& error)
{
    // v4.5.2's connect-time coinbase rule, semantically identical (extracted
    // from ConnectBlockChecks :265-298 @ 21524477; panel LF-8 census):
    // Sigma(out)(coinbase) <= subsidy + Sigma(fees), genesis exempt, uint64
    // arithmetic with overflow refusal. The structure and
    // dev-output halves of CBlockValidator::CheckCoinbase are tier G5.
    if (nHeight == 0) {
        return true;
    }
    const uint64_t subsidy =
        CBlockValidator::CalculateBlockSubsidy(static_cast<uint32_t>(nHeight));
    uint64_t maxValue = subsidy;
    if (totalFees > 0) {
        const uint64_t feesU = static_cast<uint64_t>(totalFees);
        if (maxValue + feesU < maxValue) {
            error = "ConnectBlockChecks: coinbase max-value overflow (subsidy + fees)";
            return false;
        }
        maxValue += feesU;
    }

    uint64_t coinbaseOut = 0;
    for (const auto& txout : coinbase.vout) {
        if (coinbaseOut + txout.nValue < coinbaseOut) {
            error = "ConnectBlockChecks: coinbase output value overflow";
            return false;
        }
        coinbaseOut += txout.nValue;
    }

    if (coinbaseOut > maxValue) {
        error = "ConnectBlockChecks: coinbase value exceeds subsidy + fees";
        return false;
    }
    return true;
}

bool ConnectBlockChecks(const CBlock& block,
                        CUTXOSet& utxoSet,
                        int nHeight,
                        bool fVerifyScripts,
                        std::string& error,
                        bool* pfStateUnavailable,
                        int* pFailedTxIdx)
{
    // Every exit below is a BLOCK verdict except the
    // UTXO-layer UNAVAILABLE case (and, since the v4.6.0 activation
    // discipline, a gated rule judged with no chain params loaded), which set
    // this flag.
    if (pfStateUnavailable) {
        *pfStateUnavailable = false;
    }
    // Which transaction a failure is about: -1 = the block as a whole, 0 = the
    // coinbase, k > 0 = txs[k]. Set at the top of each per-tx iteration, so
    // every exit inside the loop reports its transaction (template self-check).
    if (pFailedTxIdx) {
        *pFailedTxIdx = -1;
    }

    // =========================================================================
    // v4.6.0 ACTIVATION DISCIPLINE (D-DIL-2026-09-24-7).
    // =========================================================================
    // The v4.6.0 tightenings in this function — G1 transaction version, G2/G3
    // BIP-68, G5 full coinbase check, G10 height-type nLockTime finality —
    // are consensus only at and above the chain's
    // v460ActivationHeight, judged at THIS block's height. Below it this
    // function accepts exactly what v4.5.2's ConnectBlockChecks accepted, so a
    // block the not-yet-upgraded network mines cannot split v4.6.0 off it.
    // Every other check here is ungated. Check 5 (coinbase maturity) is the
    // one ungated check whose value changed: it keys on the creation height of
    // the spent coin (CoinbaseMaturityForCoin), not on this block's height, so
    // it needs no gate. With no params loaded
    // (UNKNOWN) the gated rules are still evaluated, but a failure is reported
    // as state-unavailable, not as a verdict.
    const V460RuleState v460 = V460RulesState(Dilithion::g_chainParams, nHeight);
    const bool v460Apply = V460RulesMayApply(v460);
    auto GatedReject = [&](const std::string& why) -> bool {
        error = why;
        if (v460 == V460RuleState::UNKNOWN && pfStateUnavailable) {
            *pfStateUnavailable = true;
        }
        return false;
    };

    CBlockValidator       blockValidator;
    CTransactionValidator txValidator;

    // --- Deserialize the block's transactions ONCE (block.vtx is raw bytes). ---
    std::vector<CTransactionRef> txs;
    if (!blockValidator.DeserializeBlockTransactions(block, txs, error)) {
        error = "ConnectBlockChecks: failed to deserialize block transactions: " + error;
        return false;
    }
    if (txs.empty()) {
        error = "ConnectBlockChecks: block has no transactions";
        return false;
    }

    // =========================================================================
    // CHECK 1 (keystone) — Merkle root commitment.
    // Recompute the merkle root from the deserialized vtx and require it equals
    // the header's hashMerkleRoot: the merkle root is recomputed and must match
    // the header on the connect path. Cheap; run first so a block whose body
    // does not match its header is rejected before any per-tx work.
    // =========================================================================
    {
        uint256 recomputed = blockValidator.BuildMerkleRoot(txs);
        if (!(recomputed == block.hashMerkleRoot)) {
            error = "ConnectBlockChecks: merkle root mismatch "
                    "(block body does not match header commitment)";
            return false;
        }
    }

    // =========================================================================
    // CHECK 0 — coinbase STRUCTURE by FORM, not by POSITION. The loop below (and CUTXOSet::ApplyBlock) treats txs[0] as "the
    // coinbase" — i.e. it skips input resolution / value conservation for it.
    // If txs[0] is NOT actually coinbase-form, a normal spend placed at index 0
    // would have its inputs neither resolved nor value-checked: it could mint
    // arbitrary value (the coinbase value cap below only bounds it against
    // subsidy+fees) or, in ApplyBlock, "spend" nothing while creating outputs.
    // So: txs[0] MUST satisfy IsCoinBase() (exactly one input, null prevout),
    // and its scriptSig MUST be within the consensus size bounds BEFORE any of
    // the downstream parsers (MIK / attestation / VDF-proof extraction) touch it
    // — that is the connect-seam size cap (round-2 #8; the wire deserializer
    // independently bounds every scriptSig at 20000 bytes and the VDF-proof
    // extractor at MAX_PROOF_SIZE, so this makes the coinbase bound explicit
    // and pre-parse rather than incidental). Structural, height-free,
    // context-free => reorg-safe. Runs BEFORE the per-tx loop so a malformed
    // block is culled before any signature work.
    //
    // v4.6.0 activation discipline: CHECK 0 is NOT gated. The coinbase-form
    // rule is enforced right away on every network (D-DIL-2026-09-26-4 item
    // 2): v4.5.3, which the seeds run, rejects a non-coinbase-form txs[0] and
    // a zero-output coinbase in the shared block decoder at every height, so
    // gating it here would LOOSEN a rule on upgrade. ApplyBlock's belt and the
    // DFMP identity prefix apply the same form rule ungated.
    // =========================================================================
    if (pFailedTxIdx) {
        *pFailedTxIdx = 0;
    }
    {
        const CTransaction& cb = *txs[0];
        if (!cb.IsCoinBase()) {
            error = "ConnectBlockChecks: first transaction is not coinbase-form "
                    "(must have exactly one input with null prevout)";
            return false;
        }
        const size_t ssLen = cb.vin[0].scriptSig.size();
        if (ssLen < Consensus::COINBASE_SCRIPTSIG_MIN_SIZE ||
            ssLen > Consensus::COINBASE_SCRIPTSIG_MAX_SIZE) {
            error = "ConnectBlockChecks: coinbase scriptSig size out of bounds ("
                    + std::to_string(ssLen) + " bytes)";
            return false;
        }
        if (cb.vout.empty()) {
            error = "ConnectBlockChecks: coinbase has no outputs";
            return false;
        }
    }

    // M10: accepted coinbase spends below depth 100 in this block (local until
    // the function returns true).
    uint64_t m10EarlySpends = 0;

    // G11 log-only counters: while the rule is inactive, how many inputs spend an
    // outpoint in the reserved range and how many transaction ids are in it.
    uint64_t g11Inputs = 0;
    uint64_t g11Ids    = 0;

    // Per-block output overlay (load-bearing: prevents a false-reject chain split
    // on in-block-chained spends). Resolve every input against {overlay U utxoSet},
    // overlay first.
    std::map<COutPoint, OverlayCoin> overlay;
    // In-block spent set: an outpoint may be spent at most once within one block
    // (CHECK 4 — the ApplyBlock stale-read otherwise allows a second spend).
    std::set<COutPoint> spentInBlock;
    // Duplicate-txid guard (keeps the overlay sound and mirrors ApplyBlock's
    // CVE-2012-2459 defence; a duplicate txid would otherwise silently overwrite
    // overlay entries).
    std::set<uint256> seenTxids;

    CAmount totalFees = 0;

    for (size_t txIdx = 0; txIdx < txs.size(); ++txIdx) {
        const CTransactionRef& tx = txs[txIdx];
        const bool isCoinbase = (txIdx == 0);
        const uint256 txid = tx->GetHash();
        if (pFailedTxIdx) {
            *pFailedTxIdx = static_cast<int>(txIdx);
        }

        if (!seenTxids.insert(txid).second) {
            error = "ConnectBlockChecks: duplicate transaction in block (CVE-2012-2459)";
            return false;
        }

        // ---- R4: transaction version range, at the CONNECT seam ----
        // CheckTransactionBasic (which carries the mempool version check) runs
        // on NO block path — CBlockValidator::CheckBlock has zero callers — so
        // without this line a block carrying a version -1 / 0 / 300 transaction
        // connects on every node while the mempool refuses the same bytes. Same
        // single-source predicate (TxRules::IsValidTxVersion), coinbase
        // included. Canonical history: every stored transaction on both chains
        // is version 1 (A-05 walk).
        //
        // Tier G1 (v4.6.0 activation discipline): v4.5.2 has no version rule at
        // connect, and stock v4.5.2 signrawtransaction + sendrawtransaction
        // produce a version -1 transaction its mempool relays (D-01). So this
        // is consensus only from the activation height; policy
        // (CheckTransactionBasic) refuses it at every height.
        if (v460Apply && !TxRules::IsValidTxVersion(tx->nVersion)) {
            return GatedReject("ConnectBlockChecks: transaction " + std::to_string(txIdx) +
                               " version out of range (" + std::to_string(tx->nVersion) +
                               "; must be 1..255)");
        }

        // Tier G11 (consensus/activation.h): a transaction id in the reserved
        // range, or an input spending an outpoint with such an id, is refused from
        // the activation height. Coinbase included.
        if (v460Apply && IsUndoRangeTxid(txid)) {
            return GatedReject("ConnectBlockChecks: transaction " + std::to_string(txIdx) +
                               " id is in the reserved range");
        }
        if (v460 == V460RuleState::INACTIVE && IsUndoRangeTxid(txid)) {
            ++g11Ids;
        }

        if (!isCoinbase) {
            // CHECK 0 (continued): only txs[0] may be coinbase-form. A second
            // coinbase-form tx at idx>0 would resolve its null prevout against
            // the UTXO set (input-not-found => rejected below anyway), but make
            // it explicit and structural (Bitcoin Core CheckBlock "bad-cb-multiple")
            // so the position/form invariant ApplyBlock relies on is asserted
            // here, not incidentally.
            if (tx->IsCoinBase()) {
                error = "ConnectBlockChecks: coinbase-form transaction at index "
                        + std::to_string(txIdx) + " (only index 0 may be coinbase)";
                return false;
            }

            // ---- G10: height-type nLockTime finality, at the CONNECT seam ----
            // Neither v4.5.2 nor v4.6.0 before this rule judged nLockTime at
            // connect, so a miner could include a transaction whose height lock
            // has not been reached (for example an HTLC's CLTV refund). Same
            // single-source predicate the mempool and the templates apply
            // (TxRules::HeightLockTimeSatisfied), judged at this block's height.
            // Time-type nLockTime is not judged here (no median-time-past at
            // this seam). Consensus from the activation height (Q4,
            // D-DIL-2026-09-24-7).
            if (v460Apply && !TxRules::HeightLockTimeSatisfied(*tx, static_cast<uint32_t>(nHeight))) {
                return GatedReject("ConnectBlockChecks: transaction " + std::to_string(txIdx) +
                                   " is not final at height " + std::to_string(nHeight) +
                                   " (nLockTime " + std::to_string(tx->nLockTime) + ")");
            }

            // DoS cap on signature-verification work (mirrors CheckTransaction).
            if (tx->vin.size() > TxValidation::MAX_INPUT_COUNT_PER_TX) {
                error = "ConnectBlockChecks: transaction has too many inputs (DoS limit)";
                return false;
            }

            CAmount totalIn = 0;

            for (size_t i = 0; i < tx->vin.size(); ++i) {
                const CTxIn& txin = tx->vin[i];

                // ---- CHECK 4: in-block double-spend ----
                // An outpoint (confirmed OR created earlier in this block) may be
                // spent at most once per block. This also catches duplicate inputs
                // within a single transaction.
                if (!spentInBlock.insert(txin.prevout).second) {
                    error = "ConnectBlockChecks: double-spend of the same outpoint within block";
                    return false;
                }

                // Tier G11 (consensus/activation.h): a transaction id in the reserved
                // range, or an input spending an outpoint with such an id, is refused
                // from the activation height.
                if (v460Apply && IsUndoRangeOutpoint(txin.prevout)) {
                    return GatedReject("ConnectBlockChecks: input not found "
                                       "(spends a non-existent output)");
                }
                if (v460 == V460RuleState::INACTIVE && IsUndoRangeOutpoint(txin.prevout)) {
                    ++g11Inputs;
                }

                // ---- Resolve the spent output: overlay first, then confirmed set ----
                CTxOut   spentOut;
                uint32_t spentHeight   = 0;
                bool     spentCoinbase = false;

                auto ov = overlay.find(txin.prevout);
                if (ov != overlay.end()) {
                    spentOut      = ov->second.out;
                    spentHeight   = ov->second.nHeight;
                    spentCoinbase = ov->second.fCoinBase;
                } else {
                    CUTXOEntry entry;
                    const CUTXOSet::LookupResult lookup =
                        utxoSet.LookupUTXO(txin.prevout, entry);
                    if (lookup == CUTXOSet::LookupResult::UNAVAILABLE) {
                        // The UTXO layer could not
                        // ANSWER (db closed / LevelDB IO error / corrupt
                        // record). Still a HARD reject — the block is not
                        // connected — but it is NOT a verdict on the block, so
                        // the caller must not brand it permanently invalid.
                        // This is the same failure class BUG #277 handles at
                        // the ApplyBlock site, and it is materially reachable
                        // on the REORG path, where DisconnectTip has just
                        // rolled the set back before ConnectTip runs.
                        error = "ConnectBlockChecks: UTXO lookup unavailable "
                                "(chainstate not readable — not a block verdict)";
                        if (pfStateUnavailable) {
                            *pfStateUnavailable = true;
                        }
                        return false;
                    }
                    if (lookup != CUTXOSet::LookupResult::FOUND) {
                        // Genuine NOT_FOUND: the coin is provably absent from
                        // the unspent set. Spending a non-existent output IS a
                        // block verdict. This also covers the
                        // null/incomplete-UTXO-set case for any block that has
                        // non-coinbase inputs (never a silent downgrade).
                        error = "ConnectBlockChecks: input not found "
                                "(spends a non-existent output)";
                        return false;
                    }
                    spentOut      = entry.out;
                    spentHeight   = entry.nHeight;
                    spentCoinbase = entry.fCoinBase;
                }

                // ---- CHECK 6: canonical P2PKH scriptSig (malleability closure) ----
                // A malleated (non-canonical) scriptSig re-encodes the SAME spend to
                // a DIFFERENT txid without invalidating the ML-DSA signature (which
                // commits to no scriptSig bytes) — the classic pre-segwit txid-
                // malleability vector (finding #4). The mempool/relay path already
                // rejects it in CheckTransactionInputs; enforcing the SAME single-
                // source predicate here (IsCanonicalP2PKHScriptSig, exported from
                // tx_validation) closes it on the block-connect path. Every block-
                // acceptance path (normal sync, self-mined, reorg) funnels through
                // ConnectTip -> ConnectBlockChecks, so a malleated scriptSig mined
                // into a block is REJECTED by every node identically — the C-R3
                // connect-path gap the mempool gate could not cover.
                //
                // UNCONDITIONAL (independent of fVerifyScripts): the mempool path
                // enforces it unconditionally, so gating it behind assume-valid here
                // would let the connect surface accept byte-strings the mempool
                // surface rejects — the very mempool/connect split this closure is
                // meant to avoid. It is an O(1) structural check (a length plus two
                // uint16 field compares), so unlike the ~2 ms ML-DSA verify there is
                // no cost reason to skip it; running it BEFORE CHECK 2 also rejects a
                // non-canonical scriptSig before the expensive signature step (DoS
                // ordering). The interpreter's MINIMALDATA + CLEANSTACK flags
                // (defense-in-depth for the general/scriptV2 surface) ride inside
                // CHECK 2's VerifyScript. Keyed on the SPENT output type (P2PKH),
                // resolved above from {overlay U utxoSet}; coinbase never reaches
                // this loop (isCoinbase skip).
                {
                    CScript spk(spentOut.scriptPubKey.begin(),
                                spentOut.scriptPubKey.end());
                    if (spk.IsPayToPublicKeyHash() &&
                        !IsCanonicalP2PKHScriptSig(txin.scriptSig)) {
                        error = "ConnectBlockChecks: non-canonical scriptSig for "
                                "P2PKH input " + std::to_string(i) + " (malleability)";
                        return false;
                    }
                }

                // ---- CHECK 5: coinbase maturity ----
                // Signed-64 delta via the single-source
                // predicate (the previous clamp-to-0 was already wrap-safe; this
                // makes the mempool and connect seams judge the identical
                // expression).
                // The maturity is per coin: it depends on the height the coin
                // was created at (CoinbaseMaturityForCoin).
                if (spentCoinbase) {
                    const uint32_t coinbaseMaturity =
                        CoinbaseMaturityForCoin(Dilithion::g_chainParams, spentHeight);
                    if (!TxRules::CoinbaseMatured(static_cast<uint32_t>(nHeight), spentHeight,
                                                  coinbaseMaturity)) {
                        error = "ConnectBlockChecks: spends an immature coinbase output";
                        return false;
                    }
                    if (pFailedTxIdx == nullptr &&
                        !TxRules::CoinbaseMatured(static_cast<uint32_t>(nHeight), spentHeight,
                                                  Consensus::COINBASE_MATURITY)) {
                        ++m10EarlySpends;
                    }
                }

                // ---- CHECK 7: BIP-68 relative lock, at the CONNECT seam ----
                // The mempool path has enforced
                // block-based relative locks since P3-C1, but the connect path
                // never did — a miner could include a spend that violates its own
                // BIP-68 lock and every node would connect it. Same predicates as
                // CheckTransactionInputs: a time-based lock (no per-UTXO MTP) is
                // rejected, not ignored; a block-based lock is judged on the
                // signed delta against the coin height resolved from
                // {overlay U utxoSet} above. Canonical history: 0 version>=2
                // transactions on either chain (A-05 walk).
                //
                // Tiers G2 (time arm) and G3 (block arm), v4.6.0 activation
                // discipline: v4.5.2 judged neither at connect, and stock v4.5.2
                // RPCs produce a time-type lock its mempool relays (D-03). So
                // both are consensus only from the activation height; policy
                // (CheckTransactionInputs) refuses them at every height.
                if (v460Apply && TxRules::RelativeLockApplies(tx->nVersion, txin.nSequence)) {
                    if (TxRules::IsTimeBasedRelativeLock(tx->nVersion, txin.nSequence)) {
                        return GatedReject("ConnectBlockChecks: BIP-68 time-based relative locktime on input "
                                           + std::to_string(i) + " is not evaluable (rejected, not ignored)");
                    }
                    const uint32_t req = txin.nSequence & TxRules::SEQUENCE_LOCKTIME_MASK;
                    if (!TxRules::RelativeBlockLockSatisfied(static_cast<uint32_t>(nHeight),
                                                             spentHeight, req)) {
                        return GatedReject("ConnectBlockChecks: BIP-68 relative locktime not satisfied for input "
                                           + std::to_string(i));
                    }
                }

                // ---- CHECK 3 (accumulate inputs) with range/overflow guards ----
                // X13: judged on the unsigned wire type BEFORE the CAmount cast.
                if (!TxRules::TxOutValueInRange(spentOut.nValue)) {
                    error = "ConnectBlockChecks: spent output value out of range";
                    return false;
                }
                totalIn += static_cast<CAmount>(spentOut.nValue);
                if (!CC_MoneyRange(totalIn)) {
                    error = "ConnectBlockChecks: total input value out of range/overflow";
                    return false;
                }

                // ---- CHECK 2: spend-signature verification (pubkey<->coin bind) ----
                // Verify against the RESOLVED spent scriptPubKey, never against a
                // key the spender supplies. Overlay-resolved parents feed the same
                // interpreter as confirmed ones. Gated by fVerifyScripts so blocks
                // at/below the script-assumevalid height (checkpoint-anchored) can
                // skip the ~2 ms/input ML-DSA cost during IBD.
                if (fVerifyScripts) {
                    std::string sigErr;
                    if (!txValidator.VerifyScript(*tx, i, txin.scriptSig,
                                                  spentOut.scriptPubKey, sigErr)) {
                        error = "ConnectBlockChecks: script/signature verification failed "
                                "for input " + std::to_string(i) + ": " + sigErr;
                        return false;
                    }
                }
            }

            // ---- CHECK 3 (per-tx value conservation: Sigma(in) >= Sigma(out)) ----
            CAmount totalOut = 0;
            for (const auto& txout : tx->vout) {
                // X13: unsigned range check BEFORE the CAmount promotion.
                if (!TxRules::TxOutValueInRange(txout.nValue)) {
                    error = "ConnectBlockChecks: output value out of range";
                    return false;
                }
                totalOut += static_cast<CAmount>(txout.nValue);
                if (!CC_MoneyRange(totalOut)) {
                    error = "ConnectBlockChecks: total output value out of range/overflow";
                    return false;
                }
            }
            if (totalIn < totalOut) {
                error = "ConnectBlockChecks: transaction inputs less than outputs "
                        "(value creation / mint)";
                return false;
            }

            const CAmount fee = totalIn - totalOut;
            totalFees += fee;
            if (!CC_MoneyRange(totalFees)) {
                error = "ConnectBlockChecks: accumulated fees out of range";
                return false;
            }
        }

        // Add this transaction's outputs to the overlay so later same-block
        // transactions can spend them. Coinbase outputs are included too — a
        // same-block spend of them is rejected by CHECK 5 (0 confirmations).
        for (uint32_t n = 0; n < tx->vout.size(); ++n) {
            OverlayCoin oc;
            oc.out       = tx->vout[n];
            oc.nHeight   = static_cast<uint32_t>(nHeight);
            oc.fCoinBase = isCoinbase;
            overlay[COutPoint(txid, n)] = oc;
        }
    }

    // =========================================================================
    // CHECK 3 (coinbase value + structure + tax) — the SINGLE-SOURCE coinbase
    // rule, CBlockValidator::CheckCoinbase, run at connect:
    //   * coinbase FORM (IsCoinBase, one input, null prevout), scriptSig bounds,
    //     at least one output                       (structure)
    //   * Sigma(out)(coinbase) <= subsidy + Sigma(fees)   (anti-inflation)
    //   * mainnet/DilV Dev-Fund + Dev-Reward outputs present and sufficient
    //     (the 2% mining development contribution)   (tax)
    // Genesis (height 0) keeps CheckCoinbase's structure-only treatment (pre-
    // funded genesis coinbase).
    //
    // Before this fold the structure + tax rules were
    // ARRIVAL-ONLY (block_processing.cpp coinbase-tax section), skipped for
    // forkPreValidated / skipPoWCheck blocks and downgraded to structure-only
    // when feeCalcReliable=false; the connect seam enforced ONLY the value cap.
    // A miner could therefore connect a block whose coinbase omits the tax
    // outputs (self-mined, or delivered through the fork path). Running the
    // same predicate here makes it unconditional on EVERY connect, including
    // reorg/skipValidation connects. It is context-free (block + height +
    // chainparams only) => reorg-safe. Verified non-history-rejecting against
    // the local DIL (0..55,819) and DilV (0..83,769) block DBs: 0 canonical
    // coinbases fail CheckCoinbase(structure+tax); the arrival gate has run the
    // same predicate on every non-fork block since both chains' genesis.
    // Unconditional (independent of fVerifyScripts and of any relay-fee flag).
    //
    // Tier G5 (v4.6.0 activation discipline): v4.5.2 checked only the value
    // cap here, and the structure + dev-output rule only at arrival, which the
    // fork path skips (D-06). Below the activation height this seam therefore
    // runs exactly v4.5.2's value cap (CheckCoinbaseValueCap); from it, the
    // full single-source CheckCoinbase. With no params loaded the value cap is
    // still a verdict and a full-check failure is state-unavailable.
    // =========================================================================
    if (pFailedTxIdx) {
        *pFailedTxIdx = 0;
    }
    if (v460 == V460RuleState::ACTIVE) {
        std::string cbErr;
        if (!blockValidator.CheckCoinbase(*txs[0], static_cast<uint32_t>(nHeight),
                                          totalFees, cbErr)) {
            error = "ConnectBlockChecks: coinbase check failed: " + cbErr;
            return false;
        }
    } else {
        if (!CheckCoinbaseValueCap(*txs[0], nHeight, totalFees, error)) {
            return false;
        }
        {
            std::string shapeErr;
            if (!CBlockValidator::CheckRewardShape(*txs[0], static_cast<uint32_t>(nHeight), shapeErr)) {
                error = "ConnectBlockChecks: coinbase check failed: " + shapeErr;
                return false;
            }
        }
        if (v460 == V460RuleState::UNKNOWN) {
            std::string cbErr;
            if (!blockValidator.CheckCoinbase(*txs[0], static_cast<uint32_t>(nHeight),
                                              totalFees, cbErr)) {
                return GatedReject("ConnectBlockChecks: coinbase check failed: " + cbErr);
            }
        }
    }

    if (pFailedTxIdx) {
        *pFailedTxIdx = -1;
    } else {
        M10Record(static_cast<int64_t>(block.nTime) / 86400, m10EarlySpends);
        if (g11Inputs + g11Ids >= 1) {
            std::cout << "[G11] height=" << nHeight << " inputs=" << g11Inputs
                      << " ids=" << g11Ids << " (rules not active)" << std::endl;
        }
    }
    return true;
}

TemplateCheckResult CheckBlockTemplate(const CBlock& block,
                                       CUTXOSet& utxoSet,
                                       int nHeight,
                                       std::string& error,
                                       uint256* pOffendingTxid)
{
    // INV-5 (miner = validator), Bitcoin Core's TestBlockValidity: a template
    // must pass the node's own connect checks at the height it will be
    // connected at. Templates select transactions with the mempool policy
    // (CheckTransaction at the template height), which is at least as strict
    // as connect at every height, so a failure here means policy and consensus
    // drifted, or the view moved (a reorg re-added a transaction, a lock
    // matured backwards). Never mine such a template: evict the transaction it
    // names, or refuse the template when the block itself fails.
    // fVerifyScripts=false: every template transaction already passed the full
    // script check at admission and again at selection.
    bool fStateUnavailable = false;
    int failedIdx = -1;
    if (ConnectBlockChecks(block, utxoSet, nHeight, /*fVerifyScripts=*/false,
                           error, &fStateUnavailable, &failedIdx)) {
        return TemplateCheckResult::PASS;
    }
    if (fStateUnavailable) {
        return TemplateCheckResult::STATE_UNAVAILABLE;
    }
    if (failedIdx > 0) {
        CBlockValidator v;
        std::vector<CTransactionRef> txs;
        std::string derr;
        if (v.DeserializeBlockTransactions(block, txs, derr) &&
            static_cast<size_t>(failedIdx) < txs.size()) {
            if (pOffendingTxid) {
                *pOffendingTxid = txs[static_cast<size_t>(failedIdx)]->GetHash();
            }
            return TemplateCheckResult::FAIL_TX;
        }
    }
    return TemplateCheckResult::FAIL_BLOCK;
}

bool ConnectPathMaySkipScriptVerify(int nHeight,
                                    int scriptAssumeValidHeight,
                                    bool fInitialBlockDownload)
{
    // Skip signatures ONLY for a historical block (at/below a POSITIVE
    // assume-valid height) while still in IBD. A block at the tip, a height
    // above the assume-valid height, or a chain configured with
    // scriptAssumeValidHeight <= 0 always verifies. See the header for the
    // full safety rationale (HIGH-1).
    return scriptAssumeValidHeight > 0
        && nHeight <= scriptAssumeValidHeight
        && fInitialBlockDownload;
}

bool ConnectPathVerifyScripts(const Dilithion::ChainParams* params,
                              int nHeight,
                              bool fInitialBlockDownload)
{
    // Read the DEDICATED script-assume-valid height — NOT dfmpAssumeValidHeight.
    // This one line is the decoupling: the signature gate and the
    // DFMP/MIK skip now draw from independent knobs. Default 0 (fail-safe, and the
    // value on every network / relaunch) => ConnectPathMaySkipScriptVerify is
    // always false => verify from block 1. A null params likewise verifies.
    const int scriptAssumeValidHeight = params ? params->scriptAssumeValidHeight : 0;
    return !ConnectPathMaySkipScriptVerify(nHeight, scriptAssumeValidHeight,
                                           fInitialBlockDownload);
}

bool ConnectPathMaySkipVDFVerify(int nHeight,
                                 int vdfAssumeValidHeight,
                                 bool fInitialBlockDownload)
{
    // Skip the ~44 ms Wesolowski verify ONLY for a historical block (at/below a
    // POSITIVE assume-valid height) while still in IBD. A block at the tip, a
    // height above the assume-valid height, or a chain configured with
    // vdfAssumeValidHeight <= 0 always verifies. Exact mirror of the ML-DSA
    // script gate — see the header for the full safety rationale.
    return vdfAssumeValidHeight > 0
        && nHeight <= vdfAssumeValidHeight
        && fInitialBlockDownload;
}

bool ConnectPathVerifyVDF(const Dilithion::ChainParams* params,
                          int nHeight,
                          bool fInitialBlockDownload)
{
    // Read the DEDICATED VDF-assume-valid height — NOT scriptAssumeValidHeight
    // and NOT dfmpAssumeValidHeight. Default 0 (the value on every network /
    // relaunch, and the null-params fail-safe) => ConnectPathMaySkipVDFVerify is
    // always false => verify every v4 block's VDF proof from height 1.
    const int vdfAssumeValidHeight = params ? params->vdfAssumeValidHeight : 0;
    return !ConnectPathMaySkipVDFVerify(nHeight, vdfAssumeValidHeight,
                                        fInitialBlockDownload);
}

bool ConnectPathMaySkipDFMPChecks(int nHeight,
                                  int dfmpAssumeValidHeight,
                                  bool fInitialBlockDownload,
                                  bool fCheckpointAnchored)
{
    // Skip the DFMP-family checks ONLY for a historical block (at/below a
    // POSITIVE assume-valid height) AND (still in IBD OR proven checkpoint-
    // anchored). A block at the tip / above the height / on a chain configured
    // with dfmpAssumeValidHeight <= 0 is always checked. Same shape as the
    // script/VDF gates plus the anchored arm — see the header.
    return dfmpAssumeValidHeight > 0
        && nHeight <= dfmpAssumeValidHeight
        && (fInitialBlockDownload || fCheckpointAnchored);
}

ReorgIdentityOutcome ReorgPathIdentityOutcome(const CBlock& block,
                                              const uint256& blockHash,
                                              int nHeight,
                                              int dfmpActivationHeight,
                                              bool fInitialBlockDownload,
                                              bool fCheckpointAnchored)
{
    if (nHeight <= 0 || nHeight < dfmpActivationHeight) {
        return ReorgIdentityOutcome::PASS;           // genesis / pre-DFMP: never judged
    }
    const V460RuleState v460 = V460RulesState(Dilithion::g_chainParams, nHeight);
    if (!V460RulesMayApply(v460)) {
        return ReorgIdentityOutcome::PASS;           // below activation: v4.5.x bytes
    }
    const DFMPIdentityVerdict idv = CheckDFMPIdentity(block, blockHash, block.nBits, nHeight,
                                                      dfmpActivationHeight, fInitialBlockDownload,
                                                      fCheckpointAnchored);
    if (idv == DFMPIdentityVerdict::STATE_UNAVAILABLE ||
        (idv != DFMPIdentityVerdict::PASS && v460 == V460RuleState::UNKNOWN)) {
        return ReorgIdentityOutcome::REFUSE_RETRYABLE;   // F6 policy: node state, not a verdict
    }
    return idv == DFMPIdentityVerdict::FAIL ? ReorgIdentityOutcome::REFUSE_BRAND
                                            : ReorgIdentityOutcome::PASS;
}

bool ShouldRunVDFArrivalPreflight(bool isVDFBlock,
                                  bool parentOnActiveChain,
                                  bool alreadyHaveBlockData,
                                  bool fInitialBlockDownload)
{
    // The arrival-time preflight is a
    // defense-in-depth filter, NOT the authoritative verify. Run it only for a
    // FRESH v4 block on the authoritative-height path, outside IBD. The
    // !alreadyHaveBlockData term: a block we already hold
    // must NOT re-run the expensive Wesolowski verify — that is redundant with
    // ConnectTip. A block with no stored data still runs the
    // preflight and its peer is still scored on failure.
    return isVDFBlock
        && parentOnActiveChain
        && !alreadyHaveBlockData
        && !fInitialBlockDownload;
}

// ---------------------------------------------------------------------------
// ClassifyVDFPreflightVerdict — CON-23's routing, as a pure total function.
//
// Deliberately written as an explicit switch with no default label, so that
// adding a fourth ConnectGateVerdict cannot silently inherit another verdict's
// routing — a new "we could not evaluate this" case inheriting PUNISH would be
// precisely the CON-11 defect.
//
// ⚠️ -Wswitch ALONE IS NOT ENOUGH, and an earlier version of this comment
// claimed otherwise. This tree builds with `-Wall -Wextra` and **no -Werror
// anywhere** (Makefile:33), so -Wswitch would emit a warning into a build log
// nobody fails on. A guard that depends on a flag the build does not set is not
// a guard. The pragma below makes it an error for THIS function specifically,
// independent of global flags, so the protection cannot be lost by someone
// tuning CXXFLAGS.
// ---------------------------------------------------------------------------
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch"
#endif
VDFPreflightAction ClassifyVDFPreflightVerdict(ConnectGateVerdict verdict)
{
    switch (verdict) {
        case ConnectGateVerdict::PASS:
            return VDFPreflightAction::PROCEED;
        case ConnectGateVerdict::STATE_UNAVAILABLE:
            // OUR state, not the sender's fault. Never punish.
            return VDFPreflightAction::REPORT_ONLY;
        case ConnectGateVerdict::REJECT:
            // The only verdict that is a claim about the BLOCK.
            return VDFPreflightAction::PUNISH;
    }
    // Unreachable for any declared enumerator; reached only via a cast of an
    // out-of-range value. Fail SAFE, not silent: never punish on a value we do
    // not understand.
    return VDFPreflightAction::REPORT_ONLY;
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

// ---------------------------------------------------------------------------
// ConnectPathCheckTimestampGap — Rule 3 at connect, every path
// ---------------------------------------------------------------------------
ConnectGateVerdict ConnectPathCheckTimestampGap(const Dilithion::ChainParams* params,
                                                const CBlockIndex* pindex,
                                                int64_t nTime,
                                                std::string& error)
{
    if (pindex == nullptr) {
        error = "timestamp-gap gate: no block index (state unavailable)";
        return ConnectGateVerdict::STATE_UNAVAILABLE;
    }
    if (pindex->nHeight <= 0) {
        return ConnectGateVerdict::PASS;   // genesis: nothing to gap from
    }
    if (params == nullptr) {
        // DC-U2: with no chain params loaded the rule cannot be READ. Every
        // other `? : fallback` arm in this file's callers turns that into
        // "rule inactive"; this gate does not — an unreadable rule is not a
        // rule that passed.
        error = "timestamp-gap gate: chain params unavailable (state unavailable, not a verdict)";
        return ConnectGateVerdict::STATE_UNAVAILABLE;
    }
    const int minGap = params->minBlockTimestampGap;
    const int gapActivation = params->minBlockTimestampGapHeight;
    if (minGap <= 0 || pindex->nHeight < gapActivation) {
        return ConnectGateVerdict::PASS;   // rule not in force at this height
    }
    if (pindex->pprev == nullptr) {
        // Rule in force but the parent is not indexed: cannot be judged here.
        // Production never reaches this (AddBlockIndex refuses a parentless
        // non-genesis entry); refuse without a verdict rather than pass.
        error = "timestamp-gap gate: parent index missing at height "
                + std::to_string(pindex->nHeight) + " (state unavailable, not a verdict)";
        return ConnectGateVerdict::STATE_UNAVAILABLE;
    }
    const int64_t prevTime = static_cast<int64_t>(pindex->pprev->nTime);
    if (!CheckMinTimestampGap(nTime, prevTime, pindex->nHeight, minGap, gapActivation)) {
        error = "block timestamp gap too small (block time " + std::to_string(nTime)
                + ", prev time " + std::to_string(prevTime)
                + ", gap " + std::to_string(nTime - prevTime)
                + "s, required " + std::to_string(minGap) + "s)";
        return ConnectGateVerdict::REJECT;
    }
    return ConnectGateVerdict::PASS;
}
