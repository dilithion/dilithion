// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * scoped_chain_params_tests -- the arms for src/test/scoped_chain_params.h.
 *
 * Every suite that points Dilithion::g_chainParams somewhere now does it through
 * that header (register row FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-
 * CHAINPARAMS), so its two promises are asserted directly rather than inferred
 * from the suites that use it passing:
 *
 *   1. the previous pointer comes back on EVERY scope exit -- normal, and by
 *      exception, and when a fixture constructor throws after installing;
 *   2. the pointer it publishes names storage the guard owns, so it cannot
 *      outlive what it points at.
 *
 * Each case wraps itself in its own ChainParamsRestorer and installs a sentinel
 * first, so "restored" is measured against a value no default could produce, and
 * the case leaves the global exactly as it found it (the ChainParamsLeakGuard in
 * test_dilithion.cpp checks that too).
 */

#include <boost/test/unit_test.hpp>

#include <core/chainparams.h>
#include <test/scoped_chain_params.h>

#include <stdexcept>

namespace {

// A fixture in the shape of process_new_block_fixture_tests' PnbHarness: it owns
// its params as a member, installs them in the constructor body, and can throw
// after installing. The restorer is the member right after the params.
struct ThrowingParamsFixture {
    Dilithion::ChainParams params;
    dilithion_test::ChainParamsRestorer restore;
    explicit ThrowingParamsFixture(bool throwAfterInstall)
        : params(Dilithion::ChainParams::Regtest()) {
        Dilithion::g_chainParams = &params;
        if (throwAfterInstall) throw std::runtime_error("fixture setup failed after installing params");
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(scoped_chain_params_tests)

BOOST_AUTO_TEST_CASE(scoped_restores_the_previous_pointer_on_normal_exit) {
    dilithion_test::ChainParamsRestorer outer;
    Dilithion::ChainParams sentinel = Dilithion::ChainParams::Mainnet();
    Dilithion::g_chainParams = &sentinel;
    {
        dilithion_test::ScopedChainParams scope(Dilithion::ChainParams::Regtest());
        BOOST_REQUIRE(Dilithion::g_chainParams != nullptr);
        BOOST_CHECK(Dilithion::g_chainParams != &sentinel);
        BOOST_CHECK(Dilithion::g_chainParams == scope.get());
        BOOST_CHECK(Dilithion::g_chainParams->network == Dilithion::ChainParams::Regtest().network);
    }
    BOOST_CHECK_MESSAGE(Dilithion::g_chainParams == &sentinel,
                        "ScopedChainParams did not put the previous pointer back on scope exit");
}

BOOST_AUTO_TEST_CASE(scoped_restores_the_previous_pointer_when_the_scope_throws) {
    dilithion_test::ChainParamsRestorer outer;
    Dilithion::ChainParams sentinel = Dilithion::ChainParams::Mainnet();
    Dilithion::g_chainParams = &sentinel;
    bool threw = false;
    try {
        dilithion_test::ScopedChainParams scope(Dilithion::ChainParams::DilV());
        BOOST_REQUIRE(Dilithion::g_chainParams == scope.get());
        throw std::runtime_error("assertion inside the scope failed");
    } catch (const std::runtime_error&) {
        threw = true;
    }
    BOOST_REQUIRE(threw);
    BOOST_CHECK_MESSAGE(Dilithion::g_chainParams == &sentinel,
                        "an exception inside the scope left g_chainParams pointing at the guard's params");
}

BOOST_AUTO_TEST_CASE(scoped_publishes_its_own_copy_not_the_argument) {
    dilithion_test::ChainParamsRestorer outer;
    Dilithion::ChainParams source = Dilithion::ChainParams::Regtest();
    const uint64_t original = source.halvingInterval;
    dilithion_test::ScopedChainParams scope(source);
    // The pointer must not name the argument: an argument that dies before the
    // scope does (a temporary, a caller's local) would leave it dangling.
    BOOST_CHECK(Dilithion::g_chainParams != &source);
    source.halvingInterval = original + 1;
    BOOST_CHECK_EQUAL(Dilithion::g_chainParams->halvingInterval, original);
}

BOOST_AUTO_TEST_CASE(scoped_value_initialised_params_are_zero) {
    // ibd_functional_tests and reject_notice_tests install
    // ScopedChainParams{Dilithion::ChainParams()} to keep what their old
    // `new ChainParams()` gave them. Pin that it is still value-initialised.
    dilithion_test::ChainParamsRestorer outer;
    dilithion_test::ScopedChainParams scope{Dilithion::ChainParams()};
    BOOST_REQUIRE(Dilithion::g_chainParams != nullptr);
    BOOST_CHECK_EQUAL(Dilithion::g_chainParams->halvingInterval, 0u);
    BOOST_CHECK_EQUAL(Dilithion::g_chainParams->initialReward, 0u);
    BOOST_CHECK_EQUAL(Dilithion::g_chainParams->blockTime, 0u);
}

BOOST_AUTO_TEST_CASE(scoped_null_installs_nullptr_and_restores) {
    dilithion_test::ChainParamsRestorer outer;
    Dilithion::ChainParams sentinel = Dilithion::ChainParams::Mainnet();
    Dilithion::g_chainParams = &sentinel;
    {
        dilithion_test::ScopedChainParams none(nullptr);
        BOOST_CHECK(Dilithion::g_chainParams == nullptr);
        BOOST_CHECK(none.get() == nullptr);
    }
    BOOST_CHECK(Dilithion::g_chainParams == &sentinel);
}

BOOST_AUTO_TEST_CASE(scopes_nest_and_unwind_in_order) {
    dilithion_test::ChainParamsRestorer outer;
    Dilithion::ChainParams sentinel = Dilithion::ChainParams::Mainnet();
    Dilithion::g_chainParams = &sentinel;
    {
        dilithion_test::ScopedChainParams a(Dilithion::ChainParams::Regtest());
        Dilithion::ChainParams* const pa = Dilithion::g_chainParams;
        {
            dilithion_test::ScopedChainParams b(Dilithion::ChainParams::DilV());
            BOOST_CHECK(Dilithion::g_chainParams == b.get());
            BOOST_CHECK(Dilithion::g_chainParams != pa);
        }
        BOOST_CHECK(Dilithion::g_chainParams == pa);
    }
    BOOST_CHECK(Dilithion::g_chainParams == &sentinel);
}

BOOST_AUTO_TEST_CASE(restorer_member_restores_when_the_fixture_constructor_throws) {
    dilithion_test::ChainParamsRestorer outer;
    Dilithion::ChainParams sentinel = Dilithion::ChainParams::Mainnet();
    Dilithion::g_chainParams = &sentinel;
    bool threw = false;
    try {
        ThrowingParamsFixture f(/*throwAfterInstall=*/true);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    BOOST_REQUIRE(threw);
    // The fixture's destructor body never ran and its `params` member is gone;
    // without the restorer member the global would still name that member.
    BOOST_CHECK_MESSAGE(Dilithion::g_chainParams == &sentinel,
                        "a fixture constructor that threw after installing left g_chainParams "
                        "pointing at its destroyed params member");
}

BOOST_AUTO_TEST_CASE(restorer_member_restores_on_normal_destruction) {
    dilithion_test::ChainParamsRestorer outer;
    Dilithion::ChainParams sentinel = Dilithion::ChainParams::Mainnet();
    Dilithion::g_chainParams = &sentinel;
    {
        ThrowingParamsFixture f(/*throwAfterInstall=*/false);
        BOOST_CHECK(Dilithion::g_chainParams == &f.params);
        BOOST_CHECK(f.restore.saved() == &sentinel);
    }
    BOOST_CHECK(Dilithion::g_chainParams == &sentinel);
}

BOOST_AUTO_TEST_SUITE_END()
