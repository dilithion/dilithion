// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// TestLogDebugRequested (util/test_log_knob.h): only the exact value "1" turns the DEBUG log
// level on at node start-up.

#include <boost/test/unit_test.hpp>

#include <util/test_log_knob.h>

BOOST_AUTO_TEST_SUITE(test_log_knob_tests)

BOOST_AUTO_TEST_CASE(only_exactly_one_turns_it_on) {
    BOOST_CHECK(!TestLogDebugRequested(nullptr));
    BOOST_CHECK(!TestLogDebugRequested(""));
    BOOST_CHECK(!TestLogDebugRequested("0"));
    BOOST_CHECK(!TestLogDebugRequested("true"));
    BOOST_CHECK(!TestLogDebugRequested(" 1"));
    BOOST_CHECK(!TestLogDebugRequested("1 "));
    BOOST_CHECK(!TestLogDebugRequested("11"));
    BOOST_CHECK(TestLogDebugRequested("1"));
}

BOOST_AUTO_TEST_SUITE_END()
