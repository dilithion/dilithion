// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_TEST_CONNECT_CHECKS_TEST_UTIL_H
#define DILITHION_TEST_CONNECT_CHECKS_TEST_UTIL_H

// TEST-ONLY. ConnectBlockChecks' state-unavailable out-param has no default
// (fold round 3, P7: a defaulted nullptr let a caller turn "state
// unavailable" into a block verdict). Unit tests that assert only the
// accept/reject verdict call this five-argument overload; tests that care
// about the tri-state pass the out-param themselves. No production file may
// include this header (scripts/check_activation_gates.py refuses it).

#include <consensus/connect_checks.h>

#include <string>

inline bool ConnectBlockChecks(const CBlock& block,
                               CUTXOSet& utxoSet,
                               int nHeight,
                               bool fVerifyScripts,
                               std::string& error)
{
    bool fStateUnavailable = false;
    return ConnectBlockChecks(block, utxoSet, nHeight, fVerifyScripts, error, &fStateUnavailable);
}

#endif // DILITHION_TEST_CONNECT_CHECKS_TEST_UTIL_H
