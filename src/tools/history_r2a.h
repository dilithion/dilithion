// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_TOOLS_HISTORY_R2A_H
#define DILITHION_TOOLS_HISTORY_R2A_H

#include <consensus/activation.h>
#include <consensus/tx_validation.h>
#include <core/chainparams.h>

#include <cstdint>

/**
 * R2a per-input judgement of the history-replay tool: true iff spending a
 * coinbase output created at coinH in a block at height h violates coinbase
 * maturity. The maturity is per coin (CoinbaseMaturityForCoin: keyed on the
 * height the coin was created at), judged with the same signed-delta
 * predicate the consensus seams use. The replay loop in
 * check_tx_rules_history.cpp calls exactly this function.
 */
inline bool R2aCoinbaseMaturityViolation(const Dilithion::ChainParams* params,
                                         uint32_t h, uint32_t coinH)
{
    return !TxRules::CoinbaseMatured(h, coinH, CoinbaseMaturityForCoin(params, coinH));
}

#endif // DILITHION_TOOLS_HISTORY_R2A_H
