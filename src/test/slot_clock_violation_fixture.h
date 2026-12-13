// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Per-test fixture for every suite that exercises CPeerDownloadClock (v4.6.0 D5): a contract violation the clock
// counts and logs instead of aborting must still fail the test that provoked it, unless the test declared
// the expected number with CPeerDownloadClock::ExpectViolationsForTest(n) before provoking it.
#ifndef DILITHION_TEST_SLOT_CLOCK_VIOLATION_FIXTURE_H
#define DILITHION_TEST_SLOT_CLOCK_VIOLATION_FIXTURE_H

#include <net/peer_download_clock.h>

#include <boost/test/unit_test.hpp>

struct SlotClockViolationFixture {
    SlotClockViolationFixture() { CPeerDownloadClock::UndeclaredViolationsForTest().store(0); }
    ~SlotClockViolationFixture() {
        const size_t n = CPeerDownloadClock::UndeclaredViolationsForTest().exchange(0);
        BOOST_CHECK_MESSAGE(n == 0, "CPeerDownloadClock: " << n << " undeclared contract violation(s) in this test");
    }
};

#endif
