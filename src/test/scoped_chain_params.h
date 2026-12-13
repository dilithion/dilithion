// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// scoped_chain_params.h — the ONE way a test points Dilithion::g_chainParams at
// something and gets the old value back.
//
// WHY THIS EXISTS
// ---------------
// Dilithion::g_chainParams is a process-wide raw pointer, and every suite in the
// test_dilithion aggregate shares it. A suite that installs params and does not
// put the old pointer back hands EVERY LATER SUITE in the process params it never
// asked for -- or, when the params lived on the stack or in a fixture member, a
// pointer to a destroyed object.
//
// Register row FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-CHAINPARAMS is the
// measured instance. ibd_functional_tests and reject_notice_tests each installed
// `new ChainParams()` -- VALUE-initialised, so halvingInterval == 0 -- when the
// pointer was null, and never restored it. consensus_validation_tests runs after
// both in the Windows registration order, and CalculateBlockSubsidy divides by
// halvingInterval whenever g_chainParams is non-null: an integer divide by zero
// that killed the unfiltered ./test_dilithion.exe with no Boost summary, so no
// suite after that point had ever run on Windows. Each suite passed when run by
// name, because run by name nothing leaked into it.
//
// CONTRACT
//   * ScopedChainParams(params) installs an OWNED COPY of `params` and restores
//     the previous pointer -- whatever it was, nullptr included -- on every scope
//     exit, exception included. The pointer it publishes cannot outlive the
//     storage it points at, because the guard owns both.
//   * ScopedChainParams(nullptr) installs "no params loaded" for the scope, for
//     the arms that assert the null-params behaviour, and restores the same way.
//   * ChainParamsRestorer installs nothing: it remembers the pointer at
//     construction and puts it back at destruction. For a fixture that owns its
//     params as a member and customises them before installing: declare the
//     restorer as the member immediately AFTER the params member, so the pointer
//     is restored before the params are destroyed and is restored even when the
//     fixture constructor throws after installing (a destructor body does not run
//     then; member destructors do).
//   * Want a value-initialised ChainParams (every scalar zero, what the old
//     `new ChainParams()` produced)? Pass Dilithion::ChainParams() -- WITH the
//     parentheses. `Dilithion::ChainParams p;` default-initialises and leaves the
//     scalars indeterminate.
//
// The test_dilithion global fixture (test_dilithion.cpp, ChainParamsLeakGuard)
// fails the run, naming the test unit, if any suite or case ends with
// g_chainParams different from what it was when that unit started. This header
// is how a test satisfies it.

#ifndef DILITHION_TEST_SCOPED_CHAIN_PARAMS_H
#define DILITHION_TEST_SCOPED_CHAIN_PARAMS_H

#include <core/chainparams.h>

#include <cstddef>
#include <memory>

namespace dilithion_test {

class ChainParamsRestorer {
public:
    ChainParamsRestorer() : m_saved(Dilithion::g_chainParams) {}
    ~ChainParamsRestorer() { Dilithion::g_chainParams = m_saved; }

    ChainParamsRestorer(const ChainParamsRestorer&) = delete;
    ChainParamsRestorer& operator=(const ChainParamsRestorer&) = delete;

    Dilithion::ChainParams* saved() const { return m_saved; }

private:
    Dilithion::ChainParams* const m_saved;
};

class ScopedChainParams {
public:
    explicit ScopedChainParams(const Dilithion::ChainParams& params)
        : m_owned(std::make_unique<Dilithion::ChainParams>(params)) {
        Dilithion::g_chainParams = m_owned.get();
    }
    explicit ScopedChainParams(std::nullptr_t) { Dilithion::g_chainParams = nullptr; }

    ScopedChainParams(const ScopedChainParams&) = delete;
    ScopedChainParams& operator=(const ScopedChainParams&) = delete;

    // The installed params (nullptr for the null form). Tests adjust fields
    // through this, never through a pointer they did not install.
    Dilithion::ChainParams* get() const { return m_owned.get(); }
    Dilithion::ChainParams* operator->() const { return m_owned.get(); }

private:
    // Declaration order is load-bearing. m_owned is allocated first, so a failed
    // allocation installs nothing. m_restore captures the pointer before the
    // constructor body installs, and -- declared after m_owned -- is destroyed
    // BEFORE it, so the global never points at freed params, not even between
    // the two member destructors.
    std::unique_ptr<Dilithion::ChainParams> m_owned;
    ChainParamsRestorer m_restore;
};

} // namespace dilithion_test

#endif // DILITHION_TEST_SCOPED_CHAIN_PARAMS_H
