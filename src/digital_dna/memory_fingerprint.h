#ifndef DILITHION_MEMORY_FINGERPRINT_H
#define DILITHION_MEMORY_FINGERPRINT_H

/**
 * Memory Subsystem Fingerprinting
 *
 * Creates a hardware fingerprint by probing memory access patterns at
 * different working set sizes. Sharp jumps in access time reveal cache
 * boundaries (L1/L2/L3/DRAM), creating a unique "memory curve" per machine.
 *
 * Key properties:
 * - Different hardware classes (laptop/desktop/server) produce distinct curves
 * - Co-located VMs on same host produce identical curves (shared memory hierarchy)
 * - Cannot be faked (hardware physical constraints)
 * - Probing completes in ~5-10 seconds
 */

#include <atomic>
#include <vector>
#include <array>
#include <cstdint>
#include <string>

namespace digital_dna {

struct MemoryProbeResult {
    uint32_t working_set_kb;        // Size of working set for this probe
    double access_time_ns;          // Average random access time at this size
    double bandwidth_mbps;          // Sequential throughput at this size
};

struct MemoryFingerprint {
    // Access time curve at different working set sizes
    std::vector<MemoryProbeResult> access_curve;

    // Derived features (detected cache boundaries)
    double estimated_l1_kb = 0;
    double estimated_l2_kb = 0;
    double estimated_l3_kb = 0;
    double dram_latency_ns = 0;
    double peak_bandwidth_mbps = 0;

    // Comparison using Dynamic Time Warping on access curves
    static double similarity(const MemoryFingerprint& a, const MemoryFingerprint& b);

    // Serialization
    std::string to_json() const;
    std::vector<uint8_t> serialize() const;
    static MemoryFingerprint deserialize(const std::vector<uint8_t>& data);
};

class MemoryFingerprintCollector {
public:
    // Collect memory fingerprint (~5-10 seconds). A collect() that is cancelled
    // (request_cancel()) returns an EMPTY fingerprint promptly; the caller must
    // discard it.
    MemoryFingerprint collect();

    // Ask a running collect() to stop. Checked between probe sizes and inside
    // every long inner loop, at intervals of a few milliseconds.
    // Sequentially consistent on purpose (no explicit memory order on this flag):
    // the worker's discard gate relies on "saw the cancel => sees collecting_ ==
    // false", which needs the same ordering as the latency and timing collectors.
    void request_cancel()
    {
        cancel_.store(true);
    }

    // Clear a previous cancel request. Call ONLY at a serialized start boundary
    // (no collect() running), never from inside collect().
    void reset_cancel()
    {
        cancel_.store(false);
    }

    // Test seam: the number of probe sizes collect() has entered so far in the
    // current/last collect() (reset to 0 at its start). A test waits for it to
    // reach N before requesting the cancel, so the cancel provably lands inside
    // the collection phase and not before it.
    uint32_t probes_entered() const
    {
        return probes_entered_.load();
    }

private:
    std::atomic<bool> cancel_{false};
    std::atomic<uint32_t> probes_entered_{0};
    bool cancelled() const
    {
        return cancel_.load();
    }

    // Probe at specific working set size using pointer-chase pattern
    MemoryProbeResult probe_random_access(uint32_t working_set_kb, uint32_t iterations);

    // Probe sequential bandwidth at specific working set size
    double probe_bandwidth(uint32_t working_set_kb);

    // Detect cache boundaries from access curve inflection points
    void detect_cache_boundaries(MemoryFingerprint& fp);

    // Working set sizes to probe (KB)
    static const std::vector<uint32_t> PROBE_SIZES;

    // Number of random accesses per probe
    static constexpr uint32_t ACCESSES_PER_PROBE = 1000000;
};

} // namespace digital_dna

#endif // DILITHION_MEMORY_FINGERPRINT_H
