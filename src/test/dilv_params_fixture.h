// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// dilv_params_fixture.h -- the DilV chain selector shared by the Boost suites.
//
// Lifted from vdf_connect_tests.cpp (v4.6.0 lane D5, COORD ruling R4) so a second
// suite can run a case under DilV parameters without copying the fixture. The body
// is unchanged: it installs an OWNED DilV ChainParams (fast VDF, window-cap lookback
// 0) for the lifetime of the fixture and puts the previous pointer back.

#ifndef DILITHION_TEST_DILV_PARAMS_FIXTURE_H
#define DILITHION_TEST_DILV_PARAMS_FIXTURE_H

#include <core/chainparams.h>
#include <vdf/vdf.h>

#include <cstdint>

namespace dilithion_test {

// Small iteration count keeps each VDF compute in the low-ms range while still
// producing a genuine Wesolowski proof that verify() accepts. The fixture pins
// g_chainParams->vdfIterations to the SAME value so CheckVDFProof verifies with
// the exact iteration count the honest proof was computed at.
inline constexpr uint64_t TEST_VDF_ITERS = 1000;

struct DilVParamsFixture {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    DilVParamsFixture() {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
        owned->vdfIterations = TEST_VDF_ITERS;  // fast VDF for the unit test
        // DilV window rules (D-DIL-2026-09-24-4): the ConnectTip case here uses
        // a synthetic index with no ancestry, which the chain-derived window
        // rule refuses before the VDF gate this suite pins. The tracker-based
        // checks it replaced never ran here (no tracker installed); lookback 0
        // keeps exactly that. The rules are pinned in vdf_window_rules_tests.
        owned->vdfWindowCapLookback = 0;
        Dilithion::g_chainParams = owned;
        vdf::init();
    }
    ~DilVParamsFixture() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

}  // namespace dilithion_test

#endif  // DILITHION_TEST_DILV_PARAMS_FIXTURE_H
