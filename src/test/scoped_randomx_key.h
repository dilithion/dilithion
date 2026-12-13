// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// scoped_randomx_key.h -- the ONE way a test_dilithion case re-keys the
// process-global RandomX state and gets the fixture key back.
//
// WHY THIS EXISTS
// ---------------
// RandomX lives in process-global state, and the test_dilithion aggregate runs
// every suite in ONE process. DilithionTestSetup (test_dilithion.cpp) installs
// the fixture key "Dilithion-RandomX-Test". A suite that re-keys to
// "Dilithion-RandomX-v1" (to check a genesis pin, say) and does not put the
// fixture key back makes every later suite hash under the wrong key. The DIL
// nonce hints in vdf_connect_tests are valid only under the fixture key, so they
// stop hitting (tries=1 becomes thousands) and the single-process Boost step
// slides toward its 600-s cap. Register row TEST-RANDOMX-REKEY-ORDER-DEPENDENCY.
//
// TWO places hold a key, and both matter:
//   * the legacy VM   (randomx_init_for_hashing)        -- g_randomx_*
//   * the validation VM (randomx_init_validation_mode)  -- g_validation_*
// randomx_hash_fast() prefers the validation VM whenever it is ready, so a suite
// that initialises validation mode with another key overrides the fixture's
// legacy VM for the rest of the process, and no public call un-readies it. The
// only restore is to re-key it to the fixture key (same hashes as the legacy VM).
//
// WHICH HASHING PATH CONSULTS WHICH VM (src/crypto/randomx_hash.cpp)
//   * randomx_hash_fast            validation VM if ready, else legacy VM (:561-580)
//     (CBlockHeader::ComputeHash, block.cpp:87 -> Genesis::GetGenesisHash memo)
//   * randomx_hash_for_validation  validation VM only; throws if not ready
//   * randomx_create_thread_vm     mining dataset, then validation cache, then legacy
//     (genesis.cpp CreateGenesisBlock hashing, miner controller per-thread VMs)
//   * randomx_hash_for_mining      mining VM, then validation VM
// Observable invariant: while the validation VM is ready the legacy VM is shadowed
// for every path above except the last-resort branch of randomx_create_thread_vm,
// so a legacy-only leak is NOT detectable through public API once validation is
// ready. The leak guard therefore fingerprints (a) the effective key
// (randomx_hash_fast) and (b) the validation VM on its own
// (randomx_hash_for_validation). A legacy-only leak is caught only while validation
// is not ready; once it is ready the legacy VM cannot influence a hash, which is the
// property that matters to later suites. The mining dataset (g_mining_*) is not
// observable and not restored here.
//
// CONTRACT
//   * ScopedRandomXKey(key, which) installs `key` and, on every scope exit
//     (exception included), puts the fixture key back in the VM(s) it touched.
//   * Use RandomXVm::Both for any case that hashes a block header or genesis: the
//     hash then does not depend on whether an earlier suite readied the validation
//     VM (order independence). Legacy-only is correct only for code that reads the
//     legacy VM directly.
//   * The destructor never throws.
//   * The test_dilithion global fixture (ChainParamsLeakGuard's sibling,
//     RandomXKeyLeakGuard in test_dilithion.cpp) fingerprints at every SUITE
//     boundary, names a suite that leaves the key changed, restores the fixture key
//     and fails the run at teardown. It also fails the run if it never armed.
//   * ASSUMPTION: no hashing thread is running across a suite boundary. The guard
//     samples process-global state from the unit-test thread; a worker thread still
//     hashing while a suite ends would race the fingerprint (and the re-key).
//     Suites must join their threads before returning.

#ifndef DILITHION_TEST_SCOPED_RANDOMX_KEY_H
#define DILITHION_TEST_SCOPED_RANDOMX_KEY_H

#include <crypto/randomx_hash.h>

#include <cstddef>
#include <cstring>
#include <string>

namespace dilithion_test {

// The key test_dilithion.cpp's DilithionTestSetup installs (light mode).
inline const char* FixtureRandomXKey() { return "Dilithion-RandomX-Test"; }
// The production key most re-keying suites need.
inline const char* ProductionRandomXKey() { return "Dilithion-RandomX-v1"; }

// Put the fixture key back in both VMs. validation_too: also re-key the
// validation VM (only needed if something initialised it). Never throws.
inline void RestoreFixtureRandomXKey(bool validation_too) noexcept {
    try {
        const char* k = FixtureRandomXKey();
        randomx_init_for_hashing(k, std::strlen(k), 1);  // light mode, as the fixture
        if (validation_too) randomx_init_validation_mode(k, std::strlen(k));
    } catch (...) {
    }
}

namespace detail {
inline std::string HexOf(const unsigned char* d, size_t n) {
    static const char* hex = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        s.push_back(hex[d[i] >> 4]);
        s.push_back(hex[d[i] & 15]);
    }
    return s;
}
inline const char* FingerprintInput() { return "scoped_randomx_key fingerprint input"; }
} // namespace detail

// A digest of a fixed input under the EFFECTIVE key (whichever VM
// randomx_hash_fast consults). Black-box: needs no production getter. Returns
// "uninitialised" if no VM is ready: randomx_hash_fast THROWS then (it never
// returns without writing -- randomx_hash.cpp:575-577), and `out` is zeroed first
// as a belt-and-braces so an unexpected silent return cannot yield stale bytes.
inline std::string RandomXKeyFingerprint() {
    try {
        const char* in = detail::FingerprintInput();
        unsigned char out[RANDOMX_HASH_SIZE] = {0};
        randomx_hash_fast(in, std::strlen(in), out);
        return detail::HexOf(out, sizeof(out));
    } catch (...) {
        return "uninitialised";
    }
}

// Same digest, taken from the VALIDATION VM alone (randomx_hash_for_validation).
// "uninitialised" while that VM is not ready.
inline std::string RandomXValidationFingerprint() {
    try {
        const char* in = detail::FingerprintInput();
        unsigned char out[RANDOMX_HASH_SIZE] = {0};
        randomx_hash_for_validation(in, std::strlen(in), out);
        return detail::HexOf(out, sizeof(out));
    } catch (...) {
        return "uninitialised";
    }
}

enum class RandomXVm { Legacy, Validation, Both };

class ScopedRandomXKey {
public:
    explicit ScopedRandomXKey(const char* key = nullptr, RandomXVm which = RandomXVm::Legacy)
        : m_validation(which != RandomXVm::Legacy) {
        const char* k = key ? key : ProductionRandomXKey();
        const size_t n = std::strlen(k);
        try {
            if (which != RandomXVm::Validation) randomx_init_for_hashing(k, n, 1);  // light mode
            if (m_validation) randomx_init_validation_mode(k, n);
        } catch (...) {
            // A throwing constructor runs no destructor: restore here.
            RestoreFixtureRandomXKey(m_validation);
            throw;
        }
    }
    ~ScopedRandomXKey() { RestoreFixtureRandomXKey(m_validation); }

    ScopedRandomXKey(const ScopedRandomXKey&) = delete;
    ScopedRandomXKey& operator=(const ScopedRandomXKey&) = delete;

private:
    const bool m_validation;
};

} // namespace dilithion_test

#endif // DILITHION_TEST_SCOPED_RANDOMX_KEY_H
