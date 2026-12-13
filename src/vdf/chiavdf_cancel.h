#ifndef DILITHION_VDF_CHIAVDF_CANCEL_H
#define DILITHION_VDF_CHIAVDF_CANCEL_H

#include <atomic>
#include <cstddef>
#include <cstdint>

#include <c_bindings/c_wrapper.h>  // ByteArray

// Phase markers written to the optional `phase` out-parameter below. They are a
// test seam: a test waits for the marker before requesting the cancel, so the
// cancel provably lands inside that phase. The marker only ever increases and is
// left at its last value when the call returns.
constexpr int kProvePhaseSquaring = 2;  // the sequential squaring loop
constexpr int kProvePhaseProof = 3;  // Wesolowski proof generation

// prove_wrapper() with a cancel flag (see chiavdf_cancel.cpp). Returns
// {nullptr, 0} when `cancel` (may be null) was set before the proof finished.
// For an uncancelled run the returned bytes equal prove_wrapper()'s.
// `phase` (may be null) receives kProvePhaseSquaring / kProvePhaseProof on entry
// to each phase.
ByteArray prove_wrapper_cancellable(const uint8_t* challenge_hash, size_t challenge_size,
    const uint8_t* x_s, size_t x_s_size, size_t discriminant_size_bits, uint64_t num_iterations,
    const std::atomic<bool>* cancel, std::atomic<int>* phase = nullptr);

#endif // DILITHION_VDF_CHIAVDF_CANCEL_H
