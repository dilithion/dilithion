// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_TEST_V453_CONNECT_CHECKS_ORACLE_H
#define DILITHION_TEST_V453_CONNECT_CHECKS_ORACLE_H

// TEST-ONLY: v4.5.3's ConnectBlockChecks (6c88b31c) with v4.5.3's own block
// decoder, verbatim, as an oracle for the v4.6.0 activation-discipline
// differential (AC-11). v4.5.4 (53d409a5, the seeds) is identical over the
// whole call closure. See the .cpp.

#include <primitives/block.h>
#include <node/utxo_set.h>
#include <string>

namespace v453_oracle {
bool ConnectBlockChecks(const CBlock& block,
                        CUTXOSet& utxoSet,
                        int nHeight,
                        bool fVerifyScripts,
                        std::string& error);
} // namespace v453_oracle

#endif // DILITHION_TEST_V453_CONNECT_CHECKS_ORACLE_H
