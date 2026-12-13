/**
 * Cancellable variant of the chiavdf prover, for the Digital DNA timing phase.
 *
 * The vendored prove_wrapper() runs its whole squaring loop and Wesolowski
 * proof with no way to stop it (about ten seconds for the 1M-iteration timing
 * signature), so a node shutdown during that phase had to wait it out.
 *
 * This translation unit is built IN PLACE OF depends/chiavdf/.../c_wrapper.cpp:
 * it includes that file unchanged (every original symbol, prove_wrapper()
 * included, is still defined, byte for byte) and adds prove_wrapper_cancellable().
 * The cancellable prover below is ProveSlow()/GenerateWesolowski() from
 * prover_slow.h with ONE difference: it polls a caller-owned atomic flag and
 * returns an empty result as soon as the flag is set. The arithmetic and the
 * order of operations are identical, so for an uncancelled run it returns the
 * same bytes as prove_wrapper().
 *
 * Third-party translation unit: built with the same hardcoded flags as before
 * (see the Makefile rule). Do not use this prover on the block-production or
 * validation paths; vdf::compute() there is unchanged.
 */

#include "c_bindings/c_wrapper.cpp"

#include "chiavdf_cancel.h"

namespace {

inline bool cancel_requested(const std::atomic<bool>* cancel) {
    return cancel != nullptr && cancel->load();
}

// GenerateWesolowski() from prover_slow.h, plus a cancel poll in the long block loop.
// Sets `cancelled` and returns an identity form if the flag was seen.
form GenerateWesolowskiCancellable(form &y, form &x_init,
                                   integer &D, PulmarkReducer& reducer,
                                   std::vector<form> const& intermediates,
                                   uint64_t num_iterations,
                                   uint64_t k, uint64_t l,
                                   const std::atomic<bool>* cancel, bool& cancelled) {
    // (k > 0 and l > 0 are preconditions, asserted below exactly as in the vendored
    // GenerateWesolowski(); ProveSlowCancellable() establishes them.)
    integer B = GetB(D, x_init, y);
    integer L=root(-D, 4);

    uint64_t k1 = k / 2;
    uint64_t k0 = k - k1;
    assert(k > 0);
    assert(l > 0);

    form x = form::identity(D);

    for (int64_t j = l - 1; j >= 0; j--) {
        x = FastPowFormNucomp(x, D, integer(1 << k), L, reducer);

        std::vector<form> ys((1ULL << k));
        for (uint64_t i = 0; i < (1ULL << k); i++)
            ys[i] = form::identity(D);

        for (uint64_t i = 0; i < (num_iterations + k * l - 1)  / (k * l); i++) {
            if ((i & 0x3FF) == 0 && cancel_requested(cancel)) {
                cancelled = true;
                return form::identity(D);
            }
            if (num_iterations >= k * (i * l + j + 1)) {
                uint64_t b = GetBlock(i*l + j, k, num_iterations, B);
                nucomp_form(ys[b], ys[b], intermediates[i], D, L);
            }
        }
        for (uint64_t b1 = 0; b1 < (1ULL << k1); b1++) {
            form z = form::identity(D);
            for (uint64_t b0 = 0; b0 < (1ULL << k0); b0++) {
                nucomp_form(z, z, ys[b1 * (1ULL << k0) + b0], D, L);
            }
            z = FastPowFormNucomp(z, D, integer(b1 * (1 << k0)), L, reducer);
            nucomp_form(x, x, z, D, L);
        }
        for (uint64_t b0 = 0; b0 < (1ULL << k0); b0++) {
            form z = form::identity(D);
            for (uint64_t b1 = 0; b1 < (1ULL << k1); b1++) {
                nucomp_form(z, z, ys[b1 * (1ULL << k0) + b0], D, L);
            }
            z = FastPowFormNucomp(z, D, integer(b0), L, reducer);
            nucomp_form(x, x, z, D, L);
        }
    }

    reducer.reduce(x);
    return x;
}

// ProveSlow() from prover_slow.h, with the shutdown-file check replaced by a
// cancel-flag poll every 4096 squarings (a few tens of milliseconds).
// The parameter block (ApproximateParameters, then the k/l clamp to >= 1) is the
// vendored one verbatim (prover_slow.h at the pinned chiavdf commit); a test
// compares the two source blocks.
std::vector<uint8_t> ProveSlowCancellable(integer& D, form& x, uint64_t num_iterations,
    const std::atomic<bool>* cancel, std::atomic<int>* phase)
{
    integer L = root(-D, 4);
    PulmarkReducer reducer;
    form y = form::from_abd(x.a, x.b, D);
    int d_bits = D.num_bits();

    int k, l;
    ApproximateParameters(num_iterations, l, k);
    if (k <= 0) k = 1;
    if (l <= 0) l = 1;
    int const kl = k * l;

    if (phase)
        phase->store(kProvePhaseSquaring);
    uint64_t const size_vec = (num_iterations + kl - 1) / kl;
    std::vector<form> intermediates(size_vec);
    form* cursor = intermediates.data();
    for (uint64_t i = 0; i < num_iterations; i++) {
        if (i % kl == 0) {
            *cursor = y;
            ++cursor;
        }
        nudupl_form(y, y, D, L);
        reducer.reduce(y);

        if ((i & 0xFFF) == 0 && cancel_requested(cancel)) {
            return {};
        }
    }

    if (phase)
        phase->store(kProvePhaseProof);
    bool cancelled = false;
    form proof = GenerateWesolowskiCancellable(y, x, D, reducer, intermediates, num_iterations, k, l,
                                               cancel, cancelled);
    if (cancelled) return {};
    std::vector<uint8_t> result = SerializeForm(y, d_bits);
    std::vector<uint8_t> proof_bytes = SerializeForm(proof, d_bits);
    result.insert(result.end(), proof_bytes.begin(), proof_bytes.end());
    return result;
}

} // namespace

ByteArray prove_wrapper_cancellable(const uint8_t* challenge_hash, size_t challenge_size,
    const uint8_t* x_s, size_t x_s_size, size_t discriminant_size_bits, uint64_t num_iterations,
    const std::atomic<bool>* cancel, std::atomic<int>* phase)
{
    try {
        std::vector<uint8_t> challenge_hash_bytes(challenge_hash, challenge_hash + challenge_size);
        integer discriminant = CreateDiscriminant(challenge_hash_bytes, discriminant_size_bits);
        form x = DeserializeForm(discriminant, x_s, x_s_size);
        std::vector<uint8_t> result =
            ProveSlowCancellable(discriminant, x, num_iterations, cancel, phase);
        if (result.empty()) {
            return ByteArray { nullptr, 0 };  // cancelled
        }

        uint8_t* resultData = new uint8_t[result.size()];
        std::copy(result.begin(), result.end(), resultData);

        return ByteArray  { resultData, result.size() };
    } catch (...) {
        return ByteArray { nullptr, 0 };
    }
}
