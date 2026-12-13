// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_CONSENSUS_TX_VALIDATION_H
#define DILITHION_CONSENSUS_TX_VALIDATION_H

#include <primitives/transaction.h>
#include <node/utxo_set.h>
#include <amount.h>
#include <functional>
#include <string>
#include <set>

/**
 * Transaction validation constants
 */
namespace TxValidation {
    /** Maximum transaction size (1 MB) */
    static const size_t MAX_TRANSACTION_SIZE = 1000000;

    /** Maximum total money supply (21 million coins) */
    static const CAmount MAX_MONEY = 21000000LL * COIN;

    /** Minimum transaction fee (0.00001 DIL = 1000 ions) */
    static const CAmount MIN_TX_FEE = 1000;

    /** Coinbase maturity requirement (must wait 100 blocks) */
    static const uint32_t COINBASE_MATURITY = 100;

    /** Maximum number of signature operations per transaction */
    static const size_t MAX_TX_SIGOPS = 20000;

    /**
     * Maximum number of inputs per transaction (DoS protection)
     *
     * SCRIPT-008 FIX: Rate limiting for signature verification
     * Dilithium3 signature verification takes ~2ms per input.
     * Limiting to 10,000 inputs caps verification time at ~20 seconds.
     * This prevents computational DoS attacks via high-input-count transactions.
     */
    static const size_t MAX_INPUT_COUNT_PER_TX = 10000;

    /**
     * Maximum transaction size the wallet is allowed to construct (bytes).
     *
     * Mempool admission rejects txs > 1,000,000 bytes (node/mempool.cpp). With
     * Dilithium3 scriptSigs at ~5,308 bytes per input, a send that pulls in
     * thousands of tiny UTXOs easily exceeds that cap. Capping selection here
     * produces a clean "consolidate first" error instead of signing a 50+ MB
     * transaction that will be rejected downstream.
     *
     * 1 KB margin left for serialization overhead / future output variants.
     */
    static const size_t MAX_WALLET_TX_SIZE = 999000;
}

/**
 * IsCanonicalP2PKHScriptSig — the SINGLE canonical P2PKH scriptSig layout
 * (transaction-malleability closure, finding #4).
 *
 * Pre-scriptV2 the only spend type is P2PKH, and the ML-DSA signature commits to
 * NO scriptSig bytes (GetSigningHash blanks every scriptSig) while the txid commits
 * to ALL of them. Any scriptSig re-encoding that still verifies therefore mutates
 * the txid without invalidating the signature (classic pre-segwit malleability).
 * Exactly one byte-string is accepted per (sig, pk):
 *
 *   [sig_len == 3309 (2 LE)] [sig (3309)] [pk_len == 1952 (2 LE)] [pk (1952)] = 5265 bytes
 *
 * This is byte-for-byte what WalletCrypto::CreateScriptSig already emits, so no
 * honest spend is rejected. Exported (single-source) so both the mempool/relay
 * path (CTransactionValidator::CheckTransactionInputs) and the block-connect path
 * (ConnectBlockChecks) enforce the identical predicate — no drift, no consensus
 * split between the two surfaces. Coinbase inputs are exempt (both call sites skip
 * them).
 *
 * @param scriptSig The unlocking script bytes of a non-coinbase P2PKH input.
 * @return true iff scriptSig is the single canonical layout above.
 */
bool IsCanonicalP2PKHScriptSig(const std::vector<uint8_t>& scriptSig);

/**
 * TxRules — the tx-validation belt predicates (R2, R4, X11, X12/X13). Pure, header-only, single-source: the mempool/relay
 * path (CTransactionValidator), the block-connect path (ConnectBlockChecks)
 * and the history-replay tool (tools/check_tx_rules_history) all call THESE,
 * so the three surfaces cannot drift. Each predicate was replayed over 100% of
 * both stored chains (DIL + DilV datadir copies) and read 0 violations BEFORE
 * being wired to reject — see the A-05 report.
 */
namespace TxRules {
    /**
     * R4 — transaction version range. CTransaction::nVersion is int32_t (the
     * wire uint32 is cast on deserialize), so a wire value 0xFFFFFFFF is -1.
     * Valid iff 1 <= nVersion <= 255, judged as a SIGNED int32.
     */
    inline bool IsValidTxVersion(int32_t nVersion) {
        return nVersion >= 1 && nVersion <= 255;
    }

    /**
     * X13 / X12 — output value range judged on the UNSIGNED wire type, BEFORE
     * any promotion to CAmount. CTxOut::nValue is uint64_t; a value >= 2^63
     * promotes to a negative CAmount, and a running `CAmount += uint64_t` sum
     * wraps. Every output — including OP_RETURN data carriers — must satisfy
     * nValue <= MAX_MONEY.
     */
    inline bool TxOutValueInRange(uint64_t nValue) {
        return nValue <= static_cast<uint64_t>(TxValidation::MAX_MONEY);
    }

    /**
     * R2 — height arithmetic in SIGNED 64-bit. `currentHeight - entry.nHeight`
     * on uint32_t wraps to ~4e9 when the coin's recorded creation height is
     * ABOVE the spend height (a stale UTXO entry, a reorg-window
     * artefact, or an in-block overlay coin judged against a lower height).
     * The delta is computed as int64 so a negative delta is negative.
     */
    inline int64_t HeightDelta(uint32_t spendHeight, uint32_t coinHeight) {
        return static_cast<int64_t>(spendHeight) - static_cast<int64_t>(coinHeight);
    }
    inline bool CoinbaseMatured(uint32_t spendHeight, uint32_t coinHeight, uint32_t maturity) {
        return HeightDelta(spendHeight, coinHeight) >= static_cast<int64_t>(maturity);
    }
    inline bool RelativeBlockLockSatisfied(uint32_t spendHeight, uint32_t coinHeight,
                                           uint32_t requiredBlocks) {
        return HeightDelta(spendHeight, coinHeight) >= static_cast<int64_t>(requiredBlocks);
    }

    /** BIP-68 nSequence field layout. */
    static const uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = (1U << 31);
    static const uint32_t SEQUENCE_LOCKTIME_TYPE_FLAG    = (1U << 22);
    static const uint32_t SEQUENCE_LOCKTIME_MASK         = 0x0000ffff;

    /** A BIP-68 relative lock is encoded on this input (version >= 2, disable bit clear). */
    inline bool RelativeLockApplies(int32_t nVersion, uint32_t nSequence) {
        return nVersion >= 2 && (nSequence & SEQUENCE_LOCKTIME_DISABLE_FLAG) == 0;
    }

    /**
     * X11 — TIME-based relative lock (type flag set). Dilithion tracks no
     * per-UTXO median-time-past, so this lock class CANNOT be evaluated at
     * either seam. An unevaluable lock is rejected, not
     * no-op'd. The wallet never emits one (it signs version-1, SEQUENCE_FINAL
     * inputs) and canonical history on both chains contains none (A-05 walk).
     */
    inline bool IsTimeBasedRelativeLock(int32_t nVersion, uint32_t nSequence) {
        return RelativeLockApplies(nVersion, nSequence) &&
               (nSequence & SEQUENCE_LOCKTIME_TYPE_FLAG) != 0;
    }

    /** nLockTime domain split: below = a block height, at/above = a Unix time. */
    static const uint32_t LOCKTIME_THRESHOLD = 500000000;

    /**
     * nLockTime is in force: it is non-zero and at least one input is not
     * SEQUENCE_FINAL (0xFFFFFFFF). This is the P3-C1 policy predicate.
     */
    inline bool LockTimeInForce(const CTransaction& tx) {
        if (tx.nLockTime == 0) return false;
        for (const auto& txin : tx.vin) {
            if (txin.nSequence != 0xFFFFFFFF) return true;
        }
        return false;
    }

    /**
     * Height-type nLockTime finality (Q4 of the activation proposal,
     * D-DIL-2026-09-24-7). A transaction whose nLockTime is in force and is a
     * block height may appear in a block at `height` only if
     * nLockTime <= height. Time-type nLockTime is not judged here (returns
     * true): the connect seam has no median-time-past to judge it against,
     * and policy keeps its own wall-clock arm.
     *
     * Single source for the mempool/template seam (CheckTransactionInputs,
     * called with the template's own height) and the connect seam
     * (ConnectBlockChecks, the block's height, gated at the v4.6.0 activation
     * height), so a template the miner builds always satisfies connect.
     */
    inline bool HeightLockTimeSatisfied(const CTransaction& tx, uint32_t height) {
        if (!LockTimeInForce(tx)) return true;
        if (tx.nLockTime >= LOCKTIME_THRESHOLD) return true;
        return tx.nLockTime <= height;
    }
}

/**
 * Why CheckTransaction refused a transaction, for the P2P handler's peer
 * scoring (P2 of the v4.6.0 activation discipline, D-DIL-2026-09-24-7).
 *   CONSENSUS    the tx fails a rule a v4.5.x mempool also enforces, so an
 *                honest v4.5.x peer does not relay it; relaying it is scored.
 *   POLICY_ONLY  the tx passes EVERY rule once the three v4.6.0 policy-only
 *                parts are waived, each as v4.5.x evaluated it: a negative
 *                version (G1, D-01), a BIP-68 time-type relative lock (G2,
 *                D-03), OP_RETURN values above MAX_MONEY, which v4.5.x never
 *                range-checked and summed modulo 2^64 (X13). A v4.5.x mempool
 *                admits and relays such a tx, so it is refused but never scored.
 * The class is decided by a second evaluation with only those parts waived,
 * never by which rule failed first (red-team M-1, 2026-09-27), so a tx that
 * also fails any other rule stays CONSENSUS.
 *   MISSING_INPUTS   an input is not in this node's UTXO set (panel LF-3).
 *   PREMATURE_SPEND  nLockTime, a BIP-68 block-type relative lock, or coinbase
 *                    maturity is not yet satisfied at this node's height.
 * Both are judgements about THIS node's view (its tip, its UTXO set), which
 * honest peers legitimately differ on by a block or by a parent tx they have
 * and we lack. Bitcoin Core v28.0 MaybePunishNodeForTx (net_processing.cpp)
 * punishes only TX_CONSENSUS and never TX_MISSING_INPUTS or
 * TX_PREMATURE_SPEND; so do we. Like Core (PreChecks fetches inputs and checks
 * finality before any script runs) these are the FIRST failure of the
 * evaluation that decides the class: the strict one, or, when the tx carries a
 * policy-only part, the waived one (a policy-only part plus a view-dependent
 * failure is not CONSENSUS either). A tx with a context-free defect (CheckTransactionBasic: duplicate inputs,
 * value ranges, sizes) fails before any of these and stays CONSENSUS.
 */
enum class TxRejectClass { CONSENSUS, POLICY_ONLY, MISSING_INPUTS, PREMATURE_SPEND };

/**
 * TEST-ONLY (DILITHION_TEST_HOOKS, defined only in tx_validation_testhooks.o):
 * called at named points of CheckTransaction after the HaveUTXO loop
 * ("canonical-gate", "bip68", "maturity", "total-in", "scripts",
 * "scripts-next-input", and "before-batch" on the batch-verifier path only).
 * The panel R2-2 arms spend a coin there, as a
 * concurrent ConnectTip would. Never defined in a production object.
 */
void SetTestTxInputsPause(std::function<void(const char* point)> pause);

/**
 * True when the tx carries one of the three v4.6.0 policy-only parts (G1, G2,
 * X13; see TxRejectClass). Cheap: no UTXO lookup, no script. Such a tx can never
 * pass CheckTransaction (each part is refused by the full rule set), so the
 * only work it causes is the classifier's waived second evaluation, which runs
 * every script. The P2P handler budgets that work per peer (panel LF-7).
 */
bool TxCarriesPolicyOnlyPart(const CTransaction& tx);

/**
 * CTransactionValidator
 *
 * Comprehensive transaction validation system for Dilithion cryptocurrency.
 * Validates individual transactions against consensus rules, UTXO set, and
 * cryptographic requirements.
 *
 * Thread Safety: Not thread-safe. Caller must ensure thread safety when
 * accessing shared UTXO set.
 */
class CTransactionValidator
{
public:
    CTransactionValidator() = default;
    ~CTransactionValidator() = default;

    /**
     * CheckTransactionBasic
     *
     * Performs basic structural validation of a transaction without
     * accessing the UTXO set. This is the first validation step.
     *
     * Checks:
     * - Non-empty inputs and outputs
     * - Positive output values
     * - No value overflow
     * - Reasonable transaction size
     * - No duplicate inputs
     * - Coinbase-specific rules
     *
     * @param tx The transaction to validate
     * @param error Reference to store error message if validation fails
     * @return true if valid, false otherwise
     */
    bool CheckTransactionBasic(const CTransaction& tx, std::string& error) const;

    /**
     * CheckTransactionConsensusBasic
     *
     * CheckTransactionBasic with ONLY the three v4.6.0 policy-only parts waived
     * (the same waiver the CheckTransaction classifier's second pass uses), so it
     * answers "is this tx free of CONSENSUS context-free defects?". Context-free,
     * no UTXO access, no scripts, admits nothing: it exists so the relay handler's
     * mempool-conflict pre-check (net.cpp) applies to a policy-only tx too, while a
     * tx with a genuine context-free defect (duplicate inputs) still fails it and
     * falls through to full validation and its score.
     */
    bool CheckTransactionConsensusBasic(const CTransaction& tx, std::string& error) const;

    /**
     * CheckTransactionInputs
     *
     * Validates transaction inputs against the UTXO set.
     * Verifies all inputs exist, are spendable, and calculates the fee.
     *
     * Checks:
     * - All inputs exist in UTXO set
     * - Coinbase maturity (100 blocks)
     * - Input values are valid
     * - Fee calculation (inputs - outputs)
     * - Non-negative fee
     *
     * @param tx The transaction to validate
     * @param utxoSet UTXO set to check inputs against
     * @param currentHeight Current blockchain height
     * @param txFee Output parameter to store calculated fee
     * @param error Reference to store error message if validation fails
     * @return true if valid, false otherwise
     */
    bool CheckTransactionInputs(const CTransaction& tx, CUTXOSet& utxoSet,
                                 uint32_t currentHeight, CAmount& txFee,
                                 std::string& error) const;

    /**
     * VerifyScript
     *
     * Validates transaction scripts with full Dilithium signature verification.
     *
     * Performs complete cryptographic validation:
     * - Parse signature and public key from scriptSig
     * - Extract public key hash from scriptPubKey
     * - Verify public key hashes to expected value
     * - Verify Dilithium3 signature over transaction
     *
     * @param tx The transaction being validated (for signature message)
     * @param inputIdx Index of the input being verified
     * @param scriptSig The signature script (unlocking script)
     * @param scriptPubKey The public key script (locking script)
     * @param error Reference to store error message if validation fails
     * @return true if valid, false otherwise
     */
    bool VerifyScript(const CTransaction& tx,
                      size_t inputIdx,
                      const std::vector<uint8_t>& scriptSig,
                      const std::vector<uint8_t>& scriptPubKey,
                      std::string& error) const;

    /**
     * CheckTransaction
     *
     * Complete transaction validation - combines all validation steps.
     * This is the main entry point for transaction validation.
     *
     * Performs:
     * 1. Basic structural validation
     * 2. Input validation against UTXO set
     * 3. Script verification for all inputs
     * 4. Fee calculation
     *
     * @param tx The transaction to validate
     * @param utxoSet UTXO set to check inputs against
     * @param currentHeight Current blockchain height
     * @param txFee Output parameter to store calculated fee
     * @param error Reference to store error message if validation fails
     * @param pRejectClass (optional out) on a false return, POLICY_ONLY when
     *                     the tx fails only a v4.6.0 policy-only part (see
     *                     TxRejectClass), CONSENSUS otherwise. Classifying costs
     *                     a second evaluation, so only a caller that scores
     *                     peers asks for it.
     * @return true if valid, false otherwise
     */
    bool CheckTransaction(const CTransaction& tx, CUTXOSet& utxoSet,
                          uint32_t currentHeight, CAmount& txFee,
                          std::string& error,
                          TxRejectClass* pRejectClass = nullptr) const;

    /**
     * IsStandardTransaction
     *
     * Check if transaction follows standard rules for relay and mempool.
     * Standard transactions are more restrictive than consensus rules.
     *
     * Checks:
     * - Transaction version is supported
     * - Output values meet dust threshold
     * - Scripts are standard types
     * - Transaction size is reasonable
     *
     * @param tx            The transaction to check
     * @param currentHeight Current chain height (used to check scriptV2ActivationHeight).
     *                      Defaults to 0, which is conservative: only chains where
     *                      scriptV2ActivationHeight == 0 (DilV, testnet) will accept HTLCs.
     * @return true if transaction is standard
     */
    bool IsStandardTransaction(const CTransaction& tx,
                               unsigned int currentHeight = 0) const;

    /**
     * GetTransactionWeight
     *
     * Calculate transaction weight for fee calculation.
     * Currently uses serialized size, but can be extended for witness data.
     *
     * @param tx The transaction
     * @return Transaction weight in weight units
     */
    size_t GetTransactionWeight(const CTransaction& tx) const;

    /**
     * GetMinimumFee
     *
     * Calculate minimum required fee for a transaction based on size.
     *
     * @param tx The transaction
     * @return Minimum fee in ions
     */
    CAmount GetMinimumFee(const CTransaction& tx) const;

    /**
     * CheckDoubleSpend
     *
     * Verify transaction does not double-spend any outputs.
     * Checks both within the transaction itself and against the UTXO set.
     *
     * @param tx The transaction to check
     * @param utxoSet UTXO set to check against
     * @return true if no double-spend detected
     */
    bool CheckDoubleSpend(const CTransaction& tx, CUTXOSet& utxoSet) const;

private:
    /**
     * The validation bodies. waivePolicyOnly == false is the full rule set
     * (every public entry point). waivePolicyOnly == true waives ONLY the three
     * v4.6.0 policy-only parts named in TxRejectClass, evaluated as v4.5.x did;
     * it exists for CheckTransaction's classifier and admits nothing.
     */
    bool CheckTransactionBasicImpl(const CTransaction& tx, std::string& error,
                                   bool waivePolicyOnly) const;
    // pFailClass (optional): set to MISSING_INPUTS / PREMATURE_SPEND when the
    // evaluation's first failure is view-dependent (TxRejectClass); left as
    // the caller initialised it (CONSENSUS) otherwise.
    bool CheckTransactionInputsImpl(const CTransaction& tx, CUTXOSet& utxoSet,
                                    uint32_t currentHeight, CAmount& txFee,
                                    std::string& error, bool waivePolicyOnly,
                                    TxRejectClass* pFailClass = nullptr) const;
    bool CheckTransactionImpl(const CTransaction& tx, CUTXOSet& utxoSet,
                              uint32_t currentHeight, CAmount& txFee,
                              std::string& error, bool waivePolicyOnly,
                              TxRejectClass* pFailClass = nullptr) const;

    /**
     * MoneyRange
     *
     * Check if an amount is within valid monetary range.
     *
     * @param nValue Amount to check
     * @return true if valid
     */
    bool MoneyRange(CAmount nValue) const {
        return (nValue >= 0 && nValue <= TxValidation::MAX_MONEY);
    }

    /**
     * CheckDuplicateInputs
     *
     * Verify transaction does not spend the same output twice.
     *
     * @param tx The transaction to check
     * @return true if no duplicates found
     */
    bool CheckDuplicateInputs(const CTransaction& tx) const;

    /**
     * CalculateTotalInputValue
     *
     * Calculate the total value of all transaction inputs.
     *
     * @param tx The transaction
     * @param utxoSet UTXO set to lookup input values
     * @param totalIn Output parameter for total input value
     * @param error Reference to store error message if lookup fails
     * @return true if successful
     */
    bool CalculateTotalInputValue(const CTransaction& tx, CUTXOSet& utxoSet,
                                   CAmount& totalIn, std::string& error,
                                   bool* pMissing = nullptr) const;   // R2-2: set on a lookup miss only

    /**
     * CheckCoinbaseMaturity
     *
     * Verify coinbase inputs have sufficient confirmations. The required
     * count is per coin (CoinbaseMaturityForCoin, keyed on the creation height).
     *
     * @param tx The transaction
     * @param utxoSet UTXO set to check coinbase status
     * @param currentHeight Current blockchain height
     * @param error Reference to store error message if immature
     * @return true if all coinbase inputs are mature
     */
    bool CheckCoinbaseMaturity(const CTransaction& tx, CUTXOSet& utxoSet,
                               uint32_t currentHeight, std::string& error,
                               bool* pMissing = nullptr) const;   // R2-2: set on a lookup miss only

    /**
     * BatchVerifyScripts
     *
     * Phase 3.2 Performance Optimization: Batch signature verification.
     * Verifies all input signatures in parallel using a thread pool.
     * Provides ~3-4x speedup for multi-input transactions.
     *
     * @param tx The transaction to verify
     * @param utxoSet UTXO set to lookup scriptPubKeys
     * @param error Reference to store error message if verification fails
     * @return true if all signatures are valid
     */
    bool BatchVerifyScripts(const CTransaction& tx, CUTXOSet& utxoSet,
                            std::string& error, bool* pMissing = nullptr) const;   // R2-2

    /**
     * PrepareSignatureData
     *
     * Extract signature verification data from a transaction input.
     * Parses scriptSig and constructs the message to be verified.
     *
     * @param tx The transaction
     * @param inputIdx Index of the input
     * @param scriptSig The signature script
     * @param scriptPubKey The public key script
     * @param signature Output: extracted signature bytes
     * @param message Output: constructed message hash
     * @param pubkey Output: extracted public key bytes
     * @param error Reference to store error message if parsing fails
     * @return true if data extracted successfully
     */
    bool PrepareSignatureData(const CTransaction& tx, size_t inputIdx,
                              const std::vector<uint8_t>& scriptSig,
                              const std::vector<uint8_t>& scriptPubKey,
                              std::vector<uint8_t>& signature,
                              std::vector<uint8_t>& message,
                              std::vector<uint8_t>& pubkey,
                              std::string& error) const;
};

#endif // DILITHION_CONSENSUS_TX_VALIDATION_H
