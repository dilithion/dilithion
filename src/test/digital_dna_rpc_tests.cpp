// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * DNA RPC seed_stats[0] bounds regression lock.
 *
 * digital_dna_rpc.cpp::cmd_validatedigitaldna() reads
 * dna->latency.seed_stats[0] when computing latency_valid only if the vector is
 * non-empty (digital_dna.cpp::deserialize accepts seed_count in [0,100], so an
 * identity with an EMPTY seed_stats vector is a valid input).
 *
 * Guard: `!seed_stats.empty() && seed_stats[0].samples > 0`.
 *
 * MUTATION CONTRACT: remove the non-empty check from the latency_valid
 * expression in digital_dna_rpc.cpp =>
 * dna_rpc_oob_empty_seed_stats_no_crash goes RED (sanitizer report, or on a
 * build without sanitizers, a wrong latency_valid read) while
 * dna_rpc_oob_positive_control_one_sample stays GREEN either way (positive
 * control does not exercise the empty-vector branch, so a RED result is
 * attributable to this guard and not a harness fault).
 */

#include <boost/test/unit_test.hpp>

#include <digital_dna/digital_dna.h>
#include <digital_dna/digital_dna_rpc.h>

#include <sstream>
#include <iomanip>
#include <string>

using namespace digital_dna;

namespace {

// Build a minimally-valid DigitalDNA so DigitalDNARegistry::register_identity
// (which requires is_valid==true) accepts it. Deliberately leaves
// latency.seed_stats at its default-constructed EMPTY state -- the shape a
// DNA2 envelope with seed_count==0 deserializes to.
DigitalDNA make_dna_with_seed_count(uint8_t addr_byte, size_t seed_count) {
    DigitalDNA dna;
    dna.address.fill(addr_byte);
    dna.mik_identity.fill(addr_byte);
    dna.registration_height = 12345;
    dna.registration_time = 1700000000ULL;
    dna.is_valid = true;

    dna.latency.seed_stats.resize(seed_count);
    for (size_t i = 0; i < seed_count; i++) {
        dna.latency.seed_stats[i].seed_name = "seed" + std::to_string(i);
        dna.latency.seed_stats[i].median_ms = 42.0;
        dna.latency.seed_stats[i].samples = 10;
    }

    dna.timing.iterations_per_second = 500000.0;
    return dna;
}

std::string hex_of(const std::array<uint8_t, 20>& addr) {
    std::ostringstream oss;
    for (auto b : addr) oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
    return oss.str();
}

} // namespace

BOOST_AUTO_TEST_SUITE(digital_dna_rpc_tests)

// Negative case: an identity with seed_stats.size()==0 goes through
// validatedigitaldna via the real RPC handler (registry -> resolve_identity
// -> cmd_validatedigitaldna) with no crash, and reports latency_valid:false.
BOOST_AUTO_TEST_CASE(dna_rpc_oob_empty_seed_stats_no_crash) {
    DigitalDNARegistry registry;
    DigitalDNARpc rpc(registry);
    rpc.register_commands();

    DigitalDNA dna = make_dna_with_seed_count(0xA1, /*seed_count=*/0);
    BOOST_REQUIRE(dna.latency.seed_stats.empty());
    auto reg_result = registry.register_identity(dna);
    BOOST_REQUIRE(reg_result == IDNARegistry::RegisterResult::SUCCESS ||
                  reg_result == IDNARegistry::RegisterResult::SYBIL_FLAGGED);

    JsonObject params;
    params["address"] = hex_of(dna.address);

    // Must not crash / must not read out of bounds.
    JsonObject result = rpc.execute("validatedigitaldna", params);

    auto it = result.find("error");
    BOOST_REQUIRE(it == result.end()); // identity was found, no RPC error
    auto lv = result.find("latency_valid");
    BOOST_REQUIRE(lv != result.end());
    BOOST_CHECK_EQUAL(lv->second, "false");
}

// Positive control: an identity with exactly one seed sample (samples > 0)
// still reports latency_valid:true -- proves the guard didn't just flip the
// answer to always-false.
BOOST_AUTO_TEST_CASE(dna_rpc_oob_positive_control_one_sample) {
    DigitalDNARegistry registry;
    DigitalDNARpc rpc(registry);
    rpc.register_commands();

    DigitalDNA dna = make_dna_with_seed_count(0xB2, /*seed_count=*/1);
    BOOST_REQUIRE_EQUAL(dna.latency.seed_stats.size(), 1u);
    BOOST_REQUIRE(dna.latency.seed_stats[0].samples > 0);
    auto reg_result = registry.register_identity(dna);
    BOOST_REQUIRE(reg_result == IDNARegistry::RegisterResult::SUCCESS ||
                  reg_result == IDNARegistry::RegisterResult::SYBIL_FLAGGED);

    JsonObject params;
    params["address"] = hex_of(dna.address);

    JsonObject result = rpc.execute("validatedigitaldna", params);

    auto lv = result.find("latency_valid");
    BOOST_REQUIRE(lv != result.end());
    BOOST_CHECK_EQUAL(lv->second, "true");
}

// Positive control 2: one seed present but samples==0 -- still no crash, and
// correctly reports invalid (samples>0 is part of the predicate, not just
// non-empty).
BOOST_AUTO_TEST_CASE(dna_rpc_oob_one_seed_zero_samples) {
    DigitalDNARegistry registry;
    DigitalDNARpc rpc(registry);
    rpc.register_commands();

    DigitalDNA dna = make_dna_with_seed_count(0xC3, /*seed_count=*/1);
    dna.latency.seed_stats[0].samples = 0;
    auto reg_result = registry.register_identity(dna);
    BOOST_REQUIRE(reg_result == IDNARegistry::RegisterResult::SUCCESS ||
                  reg_result == IDNARegistry::RegisterResult::SYBIL_FLAGGED);

    JsonObject params;
    params["address"] = hex_of(dna.address);

    JsonObject result = rpc.execute("validatedigitaldna", params);

    auto lv = result.find("latency_valid");
    BOOST_REQUIRE(lv != result.end());
    BOOST_CHECK_EQUAL(lv->second, "false");
}

BOOST_AUTO_TEST_SUITE_END()
