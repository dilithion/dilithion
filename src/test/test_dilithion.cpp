// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Main test entry point for Dilithion Test Suite
 *
 * This file initializes the Boost Unit Test Framework for all Dilithion tests.
 * Following Bitcoin Core's testing approach.
 */

#define BOOST_TEST_MODULE Dilithion Test Suite
#include <boost/test/included/unit_test.hpp>

#include <consensus/chain.h>   // CChainState::SetTestAllowConnectWithoutUTXOSet
#include <consensus/validation.h>  // CBlockValidator::CalculateBlockSubsidy (leak-guard self-test)
#include <core/chainparams.h>  // Dilithion::g_chainParams (leak guard)
#include <net/peer_download_clock.h>  // PeerDownloadClockTestMode (fold R5 item 2)
#include <test/scoped_randomx_key.h>  // RandomX key leak guard
#include <amount.h>            // COIN (leak-guard self-test)
#include <iostream>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

// RandomX initialization (with light mode support for testing)
extern "C" void randomx_init_for_hashing(const void* key, size_t key_len, int light_mode);

/**
 * Global test suite setup
 */
struct DilithionTestSetup {
    DilithionTestSetup() {
        std::cout << "Dilithion Test Suite Starting..." << std::endl;
        std::cout << "Using Boost.Test version "
                  << BOOST_VERSION / 100000 << "."
                  << BOOST_VERSION / 100 % 1000 << "."
                  << BOOST_VERSION % 100 << std::endl;

        // Initialize RandomX in light mode for tests
        // Light mode uses ~256MB vs full mode ~2GB (suitable for CI)
        const char* rx_key = "Dilithion-RandomX-Test";
        randomx_init_for_hashing(rx_key, strlen(rx_key), 1 /* light_mode=true */);
        std::cout << "✓ RandomX initialized (light mode)" << std::endl;

        // TEST-ONLY opt-in: many chain-selection / reorg suites drive
        // ActivateBestChain on header-only CChainState instances with no UTXO
        // set attached. Production ConnectTip FAILS CLOSED on a null UTXO set
        // (external round-2 HIGH); this switch is the explicit, process-wide
        // test exemption. Suites that assert the fail-closed behaviour itself
        // (connect_checks_tests cc_r2_null_utxoset_fails_closed) flip it off
        // locally and restore it.
        CChainState::SetTestAllowConnectWithoutUTXOSet(true);

        // Fold R5 item 2: the download clock's mutating test seams (Freeze/Advance/Rewind and the
        // hook setters) are inert unless this process opted in. ONLY test code calls Enable().
        PeerDownloadClockTestMode::Enable();
    }

    ~DilithionTestSetup() {
        std::cout << "Dilithion Test Suite Complete" << std::endl;
    }
};

BOOST_GLOBAL_FIXTURE(DilithionTestSetup);

// ============================================================================
// g_chainParams leak guard
// ============================================================================
// Dilithion::g_chainParams is ONE raw pointer shared by every suite in this
// process. A test unit that changes it and does not put it back leaks into every
// unit that runs after it, and nothing points at the culprit: the failure shows
// up wherever the leaked value is first read, suites away. Register row
// FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-CHAINPARAMS: two suites left a
// value-initialised ChainParams (halvingInterval == 0) behind, and the unfiltered
// Windows run died of an integer divide by zero entering
// consensus_validation_tests -- no Boost summary, and every suite after that
// point never ran. Each leaking suite passed when run alone.
//
// So the invariant is checked at EVERY test unit boundary instead of trusted:
// each suite and each case must end with g_chainParams exactly what it was when
// that unit started. A unit that breaks it is named on stderr the moment it
// finishes, the pointer is put back (nothing after it inherits the leak, so one
// leak cannot take the rest of the run down with it), and the run FAILS at
// teardown with one error per leaking unit. Checked per case, not only per
// suite, so the report names the case, and a case that only passes because an
// earlier case leaked into it is caught too.
//
// The fix for a unit it names is dilithion_test::ScopedChainParams
// (src/test/scoped_chain_params.h). The guard's own RED arms are the disabled
// chainparams_leak_guard_selftest* suites below, driven by
// scripts/check_chainparams_leak_guard.sh (make check-chainparams-leak-guard).
namespace {

const char* ChainParamsName(const Dilithion::ChainParams* p) {
    return p == nullptr ? "nullptr" : "non-null";
}

class ChainParamsLeakObserver : public boost::unit_test::test_observer {
public:
    void test_unit_start(boost::unit_test::test_unit const& tu) override {
        m_open.push_back(OpenUnit{tu.p_id, Dilithion::g_chainParams});
    }

    void test_unit_finish(boost::unit_test::test_unit const& tu, unsigned long /*elapsed*/) override {
        // A unit whose start this observer did not see is not ours to judge: the
        // master suite starts before the global fixture registers the observer.
        if (m_open.empty() || m_open.back().id != tu.p_id) return;
        Dilithion::ChainParams* const atStart = m_open.back().atStart;
        m_open.pop_back();
        Dilithion::ChainParams* const atFinish = Dilithion::g_chainParams;
        if (atFinish == atStart) return;

        std::ostringstream what;
        what << "g_chainParams LEAK: test "
             << (tu.p_type == boost::unit_test::TUT_SUITE ? "suite" : "case")
             << " \"" << tu.full_name() << "\" started with g_chainParams="
             << ChainParamsName(atStart) << " (" << static_cast<const void*>(atStart)
             << ") and finished with " << ChainParamsName(atFinish) << " ("
             << static_cast<const void*>(atFinish) << "). It changed the process-wide "
             << "chain params and did not restore them; every unit after it would "
             << "inherit them. Restored to the value at its start. Install params "
             << "with dilithion_test::ScopedChainParams (src/test/scoped_chain_params.h).";
        std::cerr << "\n*** " << what.str() << std::endl;
        m_leaks.push_back(what.str());
        Dilithion::g_chainParams = atStart;
    }

    const std::vector<std::string>& Leaks() const { return m_leaks; }

private:
    struct OpenUnit {
        boost::unit_test::test_unit_id id;
        Dilithion::ChainParams* atStart;
    };
    std::vector<OpenUnit> m_open;
    std::vector<std::string> m_leaks;
};

// A global FIXTURE (not a global configuration like DilithionTestSetup above):
// its teardown runs as a fixture of the master suite, so an assertion there is a
// failure of the test module and the process exits non-zero.
struct ChainParamsLeakGuard {
    ChainParamsLeakGuard() : m_baseline(Dilithion::g_chainParams) {
        boost::unit_test::framework::register_observer(m_observer);
    }
    ~ChainParamsLeakGuard() {
        boost::unit_test::framework::deregister_observer(m_observer);
    }
    void teardown() {
        boost::unit_test::framework::deregister_observer(m_observer);
        for (const std::string& leak : m_observer.Leaks()) {
            BOOST_ERROR(leak);
        }
        BOOST_CHECK_MESSAGE(Dilithion::g_chainParams == m_baseline,
                            "g_chainParams at the end of the run ("
                            << static_cast<const void*>(Dilithion::g_chainParams)
                            << ") differs from its value when the run started ("
                            << static_cast<const void*>(m_baseline)
                            << "): something outside every test unit changed it");
    }

    ChainParamsLeakObserver m_observer;
    Dilithion::ChainParams* const m_baseline;
};

} // namespace

BOOST_TEST_GLOBAL_FIXTURE(ChainParamsLeakGuard);

// ============================================================================
// RandomX key leak guard
// ============================================================================
// The process-global RandomX key is shared by every suite just as g_chainParams
// is. DilithionTestSetup installs "Dilithion-RandomX-Test"; vdf_connect_tests'
// DIL nonce hints are valid only under it. A suite that re-keys and does not
// restore (dilithion_test::ScopedRandomXKey, src/test/scoped_randomx_key.h) makes
// every later suite hash under the wrong key: hints miss (tries=1 -> thousands)
// and CI's single 600-s Boost step runs out of headroom. Register row
// TEST-RANDOMX-REKEY-ORDER-DEPENDENCY.
//
// Same shape as the chainparams guard: at every SUITE boundary, hash a fixed
// input and compare with the digest taken under the fixture key before the first
// unit ran. A suite that ends on a different key is named on stderr, the fixture
// key is put back, and the run FAILS at teardown. Suite level only: one light-mode
// hash per boundary, where per-case checking would cost thousands.
namespace {

class RandomXKeyLeakObserver : public boost::unit_test::test_observer {
public:
    void test_unit_start(boost::unit_test::test_unit const& tu) override {
        if (m_baseline.empty()) {
            const std::string fp = dilithion_test::RandomXKeyFingerprint();
            if (fp != "uninitialised") m_baseline = fp;  // fixture key, before any test body
        }
        if (tu.p_type == boost::unit_test::TUT_SUITE) {
            m_open.push_back(tu.p_id);
            m_suites_seen = true;
        }
    }

    void test_unit_finish(boost::unit_test::test_unit const& tu, unsigned long /*elapsed*/) override {
        CloseSuite(tu);
    }

    // A suite that aborts (fatal error / timeout) may not get test_unit_finish:
    // close it here so m_open stays balanced and the key is still checked.
    void test_unit_aborted(boost::unit_test::test_unit const& tu) override { CloseSuite(tu); }

    const std::vector<std::string>& Leaks() const { return m_leaks; }
    // True if suites ran but no baseline was ever captured: the guard compared
    // nothing and would have reported "clean" vacuously.
    bool NeverArmed() const { return m_suites_seen && m_baseline.empty(); }

private:
    void CloseSuite(boost::unit_test::test_unit const& tu) {
        if (tu.p_type != boost::unit_test::TUT_SUITE) return;
        if (m_open.empty() || m_open.back() != tu.p_id) return;
        m_open.pop_back();
        if (m_baseline.empty()) return;
        // Effective key (what randomx_hash_fast uses), and the validation VM on its
        // own: once validation is ready it shadows the legacy VM, so a suite that
        // re-keys only validation is masked unless validation is read directly. The
        // fixture key's digest is m_baseline; an un-readied validation VM is fine.
        const std::string eff = dilithion_test::RandomXKeyFingerprint();
        const std::string val = dilithion_test::RandomXValidationFingerprint();
        if (eff == m_baseline && (val == "uninitialised" || val == m_baseline)) return;

        std::ostringstream what;
        what << "RandomX KEY LEAK: suite \"" << tu.full_name() << "\" finished with a "
             << "different effective RandomX key than the fixture key \""
             << dilithion_test::FixtureRandomXKey() << "\". Every suite after it would "
             << "hash under the wrong key. Restored to the fixture key. Re-key with "
             << "dilithion_test::ScopedRandomXKey (src/test/scoped_randomx_key.h).";
        std::cerr << "\n*** " << what.str() << std::endl;
        m_leaks.push_back(what.str());
        dilithion_test::RestoreFixtureRandomXKey(/*validation_too=*/true);
        if (dilithion_test::RandomXKeyFingerprint() != m_baseline) {
            std::cerr << "*** RandomX key could not be restored to the fixture key" << std::endl;
        }
    }

    std::string m_baseline;
    bool m_suites_seen = false;
    std::vector<boost::unit_test::test_unit_id> m_open;
    std::vector<std::string> m_leaks;
};

// Registered once in the constructor, deregistered once in the destructor (the
// fixture's lifetime spans the whole run); teardown() only reports. The guard samples
// process-global RandomX state from the unit-test thread, so it assumes no hashing
// thread is running across a suite boundary (see scoped_randomx_key.h).
struct RandomXKeyLeakGuard {
    RandomXKeyLeakGuard() { boost::unit_test::framework::register_observer(m_observer); }
    ~RandomXKeyLeakGuard() { boost::unit_test::framework::deregister_observer(m_observer); }
    void teardown() {
        for (const std::string& leak : m_observer.Leaks()) {
            BOOST_ERROR(leak);
        }
        if (m_observer.NeverArmed()) {
            BOOST_ERROR("RandomX key leak guard never armed: suites ran but no fixture-key "
                        "baseline was captured (RandomX uninitialised before the first unit), "
                        "so no suite was checked.");
        }
    }
    RandomXKeyLeakObserver m_observer;
};

} // namespace

BOOST_TEST_GLOBAL_FIXTURE(RandomXKeyLeakGuard);

/**
 * Basic sanity check test
 */
BOOST_AUTO_TEST_SUITE(sanity_tests)

BOOST_AUTO_TEST_CASE(basic_sanity) {
    BOOST_CHECK_EQUAL(1 + 1, 2);
    BOOST_CHECK(true);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// The leak guard's own RED arms (see ChainParamsLeakGuard above).
// ============================================================================
// DISABLED by default: no ordinary run, filtered or unfiltered, executes them.
// Naming them enables them:
//   ./test_dilithion --run_test=chainparams_leak_guard_selftest
//                    --run_test=chainparams_leak_guard_selftest_suite_level
// That run MUST exit non-zero and name BOTH planted leaks, and the case that
// runs after the case-level plant MUST pass. scripts/check_chainparams_leak_guard.sh
// asserts exactly that, plus a GREEN control on a unit that leaks nothing.
namespace chainparams_leak_guard_selftest_detail {

Dilithion::ChainParams* g_before_plant = nullptr;

// Suite-level plant: a suite fixture that installs params and never restores
// them -- the leak is visible only at the SUITE boundary, since every case
// inside starts and ends with the planted pointer. Static storage, so the plant
// itself never leaves the global aimed at freed memory.
struct PlantedSuiteLevelLeak {
    void setup() {
        static Dilithion::ChainParams s_planted = Dilithion::ChainParams::Regtest();
        Dilithion::g_chainParams = &s_planted;
    }
    void teardown() {}
};

} // namespace chainparams_leak_guard_selftest_detail

BOOST_AUTO_TEST_SUITE(chainparams_leak_guard_selftest, *boost::unit_test::disabled())

// Case-level plant, in the register row's own shape: the global is aimed at a
// stack object and never restored, so the object dies under it at scope exit.
BOOST_AUTO_TEST_CASE(planted_leak_of_a_dying_local) {
    chainparams_leak_guard_selftest_detail::g_before_plant = Dilithion::g_chainParams;
    Dilithion::ChainParams local = Dilithion::ChainParams::Mainnet();
    Dilithion::g_chainParams = &local;
    BOOST_CHECK(Dilithion::g_chainParams == &local);
}

// The guard put the pointer back when the plant finished, so this case sees the
// value from before the plant -- not the destroyed local. Without the restore
// this assertion fails deterministically (the pointer still names the dead
// local), which is what makes the restore half of the guard killable.
BOOST_AUTO_TEST_CASE(next_case_does_not_inherit_the_leak) {
    BOOST_CHECK_MESSAGE(Dilithion::g_chainParams == chainparams_leak_guard_selftest_detail::g_before_plant,
                        "the leak from planted_leak_of_a_dying_local reached the next case");
    if (Dilithion::g_chainParams == nullptr) {
        BOOST_CHECK_EQUAL(CBlockValidator::CalculateBlockSubsidy(0), 50 * COIN);
    }
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(chainparams_leak_guard_selftest_suite_level,
                      *boost::unit_test::disabled()
                      * boost::unit_test::fixture<chainparams_leak_guard_selftest_detail::PlantedSuiteLevelLeak>())

BOOST_AUTO_TEST_CASE(case_inside_a_leaking_suite_fixture) {
    BOOST_CHECK(Dilithion::g_chainParams != nullptr);  // installed by the suite fixture
}

BOOST_AUTO_TEST_SUITE_END()
