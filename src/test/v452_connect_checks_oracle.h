// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_TEST_V452_CONNECT_CHECKS_ORACLE_H
#define DILITHION_TEST_V452_CONNECT_CHECKS_ORACLE_H

// TEST-ONLY: v4.5.2's ConnectBlockChecks (21524477), verbatim, as an oracle
// for the v4.6.0 activation-discipline differential (AC-11). See the .cpp.

#include <primitives/block.h>
#include <node/utxo_set.h>
#include <primitives/transaction.h>
#include <string>
#include <vector>

namespace v452_oracle {
bool ConnectBlockChecks(const CBlock& block,
                        CUTXOSet& utxoSet,
                        int nHeight,
                        bool fVerifyScripts,
                        std::string& error);
// v4.5.2's own block decoder (no coinbase-form rule): the transactions of
// `block`, for tests that must see a block the shared decoder now refuses.
bool DecodeTransactions(const CBlock& block, std::vector<CTransactionRef>& txs, std::string& error);
} // namespace v452_oracle

#endif // DILITHION_TEST_V452_CONNECT_CHECKS_ORACLE_H
