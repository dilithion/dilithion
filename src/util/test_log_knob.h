// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// TEST-ONLY knob: DILITHION_TEST_LOG_DEBUG=1 raises the node's log level to DEBUG at start-up, so a
// behavioural run can read DEBUG lines in a node's log. The logger starts at INFO and nothing else
// changes it. Any value other than exactly "1", or unset, changes nothing. Same family as
// DILITHION_TEST_UNWIND and DILITHION_TEST_DNA_PUSH_SECS.

#ifndef DILITHION_UTIL_TEST_LOG_KNOB_H
#define DILITHION_UTIL_TEST_LOG_KNOB_H

#include <cstring>

inline bool TestLogDebugRequested(const char* v) {
    return v != nullptr && std::strcmp(v, "1") == 0;
}

#endif // DILITHION_UTIL_TEST_LOG_KNOB_H
