// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// The cadence of the periodic DNA re-broadcast (node/dna_broadcast.h), which both node programs
// read through DnaPushIntervalSecs(). Unset, the interval is the 15 minutes the nodes have always
// used. DILITHION_TEST_DNA_PUSH_SECS shortens it for test runs; it can only shorten it.
//
// DnaPushIntervalSecs() reads the variable once and caches it, so the process-wide value cannot
// be varied inside one process. The tests therefore cover (a) ParseDnaPushSecs, the function the
// cached reader calls with the getenv result, for unset and set values, and (b) the cached reader
// itself, in whichever state this process was started: it must equal ParseDnaPushSecs of the
// variable as it is in the environment.

#include <boost/test/unit_test.hpp>

#include <node/dna_broadcast.h>

#include <cstdlib>

BOOST_AUTO_TEST_SUITE(dna_push_cadence_tests)

BOOST_AUTO_TEST_CASE(unset_is_fifteen_minutes) {
    BOOST_CHECK_EQUAL(DNA_PUSH_DEFAULT_SECS, 900);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs(nullptr), 900);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs(""), 900);
}

BOOST_AUTO_TEST_CASE(set_shortens_it) {
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("5"), 5);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("1"), 1);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("60"), 60);
}

BOOST_AUTO_TEST_CASE(the_knob_cannot_lengthen_the_interval) {
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("900"), 900);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("901"), 900);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("86400"), 900);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("99999999999999999999999999"), 900);
}

BOOST_AUTO_TEST_CASE(unusable_values_keep_the_default) {
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("0"), 900);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("-3"), 900);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("abc"), 900);
    BOOST_CHECK_EQUAL(ParseDnaPushSecs("12x"), 900);
}

BOOST_AUTO_TEST_CASE(the_reader_the_nodes_call_agrees_with_the_parser) {
    BOOST_CHECK_EQUAL(DnaPushIntervalSecs(), ParseDnaPushSecs(std::getenv("DILITHION_TEST_DNA_PUSH_SECS")));
}

BOOST_AUTO_TEST_SUITE_END()
