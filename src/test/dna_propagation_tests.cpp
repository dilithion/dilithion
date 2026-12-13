// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * DNA Propagation Phase 1 — Unit Tests
 *
 * Covers:
 *   1. IDNARegistry::append_sample() — accept, archive, dim-loss reject
 *   2. History 100-sample cap enforced on DNARegistryDB
 *   3. DNASampleRateLimiter — per-peer bucket, per-MIK global, per-MIK-per-peer
 *
 * Wire-level receiver handler rewrite (which uses both of the above plus
 * `g_mik_peer_map` plausibility) is exercised in-process when the node binary
 * runs; end-to-end two-node scenarios are deferred to manual deploy testing.
 *
 * Mapping semantics (post-`fix/mik-peer-map-semantics`, 2026-04-23):
 *   `g_mik_peer_map[mik] = peer_id` is set ONLY when `register_identity`
 *   succeeds on a previously-unseen MIK (SUCCESS or SYBIL_FLAGGED result).
 *   Merge-fill paths and silent-drop paths MUST NOT update the mapping.
 *   This prevents relays from promoting themselves to mapped-peer status
 *   simply by forwarding a benign `dnaires`. The signed-envelope path
 *   (Phase 1.5) is the authenticated route for unmapped peers to push
 *   full replacements.
 */

#include <digital_dna/digital_dna.h>
#include <digital_dna/dna_registry_db.h>
#include <digital_dna/sample_envelope.h>
#include <digital_dna/sample_rate_limiter.h>
#include <dfmp/mik.h>  // MIK_PRIVKEY_SIZE, MIK_PUBKEY_SIZE, MIK_SIGNATURE_SIZE
#include <net/net.h>     // CNetMessageProcessor + CNetMessage
#include <net/peers.h>   // CPeerManager
#include <net/protocol.h> // PROTOCOL_VERSION constants
#include <net/serialize.h> // CDataStream
#include <vdf/vdf.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

// Dilithium3 keypair — declared here because the test needs to fabricate
// a real keypair for sign/verify round-trips (not available via the public
// wallet path in a pure unit test).
extern "C" {
    int pqcrystals_dilithium3_ref_keypair(uint8_t *pk, uint8_t *sk);
}

#define RESET_  "\033[0m"
#define GREEN_  "\033[32m"
#define RED_    "\033[31m"
#define YELLOW_ "\033[33m"
#define BLUE_   "\033[34m"

int g_tests_passed = 0;
int g_tests_failed = 0;
// --only=<case>: run exactly the named case (CI runs the result-field race case alone
// under TSan). g_tests_selected counts the cases that were actually selected, so a
// name that matches nothing is a failure, not a silent pass.
std::string g_only_case;
int g_tests_selected = 0;

#define TEST(name) \
    void test_##name(); \
    void test_##name##_wrapper() { \
        if (!g_only_case.empty() && g_only_case != #name) return; \
        g_tests_selected++; \
        std::cout << BLUE_ << "[TEST] " << #name << RESET_ << std::endl; \
        try { \
            test_##name(); \
            std::cout << GREEN_ << "  PASSED" << RESET_ << std::endl; \
            g_tests_passed++; \
        } catch (const std::exception& e) { \
            std::cout << RED_ << "  FAILED: " << e.what() << RESET_ << std::endl; \
            g_tests_failed++; \
        } catch (...) { \
            std::cout << RED_ << "  FAILED: Unknown exception" << RESET_ << std::endl; \
            g_tests_failed++; \
        } \
    } \
    void test_##name()

#define ASSERT(cond, msg) \
    if (!(cond)) throw std::runtime_error(msg);

#define ASSERT_EQ(a, b, msg) \
    if ((a) != (b)) throw std::runtime_error(std::string(msg) + " (mismatch)");

namespace fs = std::filesystem;
using digital_dna::DigitalDNA;
using digital_dna::DNARegistryDB;
using digital_dna::DNASampleRateLimiter;
using digital_dna::IDNARegistry;

// ---------------------------------------------------------------------------
// Helpers: fabricate a minimally-valid DigitalDNA with selectable dimensions.
// ---------------------------------------------------------------------------

static DigitalDNA make_dna(uint8_t addr_seed,
                           bool with_memory = false,
                           bool with_thermal = false,
                           bool with_drift = false,
                           bool with_bandwidth = false,
                           bool with_behavioral = false,
                           uint32_t reg_height = 1)
{
    DigitalDNA d;
    for (size_t i = 0; i < d.address.size(); ++i) d.address[i] = static_cast<uint8_t>(addr_seed + i);
    d.mik_identity = d.address;  // use same bytes so MIK key path runs
    d.is_valid = true;
    d.registration_height = reg_height;
    d.registration_time = 1700000000;

    // Core dims: ensure latency + timing populate (defaults are already-present
    // objects; we just set identifying values).
    d.timing.iterations_per_second = 100000.0;

    if (with_memory) {
        digital_dna::MemoryFingerprint m;
        d.memory = m;
    }
    if (with_thermal) {
        digital_dna::ThermalProfile t;
        d.thermal = t;
    }
    if (with_drift) {
        digital_dna::ClockDriftFingerprint c;
        d.clock_drift = c;
    }
    if (with_bandwidth) {
        digital_dna::BandwidthFingerprint b;
        d.bandwidth = b;
    }
    if (with_behavioral) {
        digital_dna::BehavioralProfile bp;
        bp.observation_blocks = 10;  // non-empty so the registry treats it as populated
        d.behavioral = bp;
    }
    return d;
}

struct ScratchDir {
    fs::path path;
    explicit ScratchDir(const std::string& tag) {
        auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                      std::chrono::steady_clock::now().time_since_epoch()).count();
        path = fs::temp_directory_path() /
               ("dilithion_prop_" + tag + "_" + std::to_string(ns));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
        if (ec) throw std::runtime_error("scratch: " + ec.message());
    }
    ~ScratchDir() { std::error_code ec; fs::remove_all(path, ec); }
};

// ---------------------------------------------------------------------------
// append_sample tests
// ---------------------------------------------------------------------------

TEST(append_sample_unregistered_registers) {
    ScratchDir dir("asu");
    DNARegistryDB reg;
    ASSERT(reg.Open(dir.path.string()), "open db");
    auto d = make_dna(0x11);
    auto result = reg.append_sample(d);
    ASSERT(result == IDNARegistry::RegisterResult::SUCCESS, "Expected SUCCESS on first sample");
    ASSERT(reg.is_registered(d.address), "Address should be registered");
}

TEST(append_sample_enriches_and_archives) {
    ScratchDir dir("ase");
    DNARegistryDB reg;
    ASSERT(reg.Open(dir.path.string()), "open db");

    auto slim = make_dna(0x22);                                     // 2 core dims
    auto enriched = make_dna(0x22, true, true, false, false, false); // +memory +thermal

    ASSERT(reg.append_sample(slim) == IDNARegistry::RegisterResult::SUCCESS, "first sample");
    auto r = reg.append_sample(enriched);
    ASSERT(r == IDNARegistry::RegisterResult::UPDATED || r == IDNARegistry::RegisterResult::DNA_CHANGED,
           "second sample should update");

    // Canonical is now enriched.
    auto canonical = reg.get_identity(enriched.address);
    ASSERT(canonical.has_value(), "canonical present");
    ASSERT(canonical->memory.has_value(), "memory set on canonical");
    ASSERT(canonical->thermal.has_value(), "thermal set on canonical");

    // History has 1 entry (the old slim DNA).
    auto hist = reg.get_dna_history(enriched.mik_identity, 10);
    ASSERT_EQ(hist.size(), (size_t)1, "one history entry");
}

TEST(append_sample_rejects_dimension_loss) {
    ScratchDir dir("asl");
    DNARegistryDB reg;
    ASSERT(reg.Open(dir.path.string()), "open db");

    auto rich = make_dna(0x33, true, true, true, true, true);  // all optional dims
    auto thin = make_dna(0x33, false, false, false, false, false);  // just core

    ASSERT(reg.append_sample(rich) == IDNARegistry::RegisterResult::SUCCESS, "first");
    auto r = reg.append_sample(thin);
    ASSERT(r == IDNARegistry::RegisterResult::INVALID_DNA, "dim-loss must be rejected");

    // Canonical still has all dims.
    auto canonical = reg.get_identity(thin.address);
    ASSERT(canonical.has_value(), "canonical still present");
    ASSERT(canonical->memory.has_value(), "memory still set");
    ASSERT(canonical->thermal.has_value(), "thermal still set");
}

TEST(append_sample_same_dim_value_change_accepted) {
    ScratchDir dir("asv");
    DNARegistryDB reg;
    ASSERT(reg.Open(dir.path.string()), "open db");

    auto a = make_dna(0x44, true, true, false, false, false);
    ASSERT(reg.append_sample(a) == IDNARegistry::RegisterResult::SUCCESS, "first");

    // Same dimension set, value tweaked.
    auto b = a;
    b.timing.iterations_per_second = 110000.0;
    auto r = reg.append_sample(b);
    ASSERT(r == IDNARegistry::RegisterResult::UPDATED || r == IDNARegistry::RegisterResult::DNA_CHANGED,
           "same-dim value change accepted");

    auto canonical = reg.get_identity(a.address);
    ASSERT(canonical.has_value(), "canonical present");
    if (std::abs(canonical->timing.iterations_per_second - 110000.0) > 1.0)
        throw std::runtime_error("timing IPS not updated");
}

TEST(history_capped_at_max_per_mik) {
    ScratchDir dir("hc");
    DNARegistryDB reg;
    ASSERT(reg.Open(dir.path.string()), "open db");

    auto d = make_dna(0x55);
    ASSERT(reg.append_sample(d) == IDNARegistry::RegisterResult::SUCCESS, "first");

    // Push MAX_HISTORY_PER_MIK + 20 enriched samples, each distinguishable by
    // incrementing timing IPS to force core_dimensions_changed semantics but
    // not trigger the dim-loss guard.
    const size_t extra = IDNARegistry::MAX_HISTORY_PER_MIK + 20;
    for (size_t i = 1; i <= extra; ++i) {
        auto next = d;
        next.timing.iterations_per_second = 100000.0 + static_cast<double>(i);
        // Force timestamp diversity so history keys are unique.
        reg.append_sample(next);
    }

    auto hist = reg.get_dna_history(d.mik_identity, IDNARegistry::MAX_HISTORY_PER_MIK + 50);
    // Post-write count must not exceed MAX_HISTORY_PER_MIK.
    ASSERT(hist.size() <= IDNARegistry::MAX_HISTORY_PER_MIK,
           "history must be capped at MAX_HISTORY_PER_MIK, got " + std::to_string(hist.size()));
}

// ---------------------------------------------------------------------------
// DNASampleRateLimiter tests
// ---------------------------------------------------------------------------

static std::array<uint8_t, 20> make_mik(uint8_t seed) {
    std::array<uint8_t, 20> m{};
    for (size_t i = 0; i < m.size(); ++i) m[i] = static_cast<uint8_t>(seed + i);
    return m;
}

TEST(rate_limiter_peer_bucket_burst_then_refill) {
    DNASampleRateLimiter lim;
    uint64_t t = 1000;

    // Use distinct MIKs per call so the per-MIK / per-MIK-per-peer layers
    // never block us. This isolates layer 1 (peer bucket).
    for (int i = 0; i < static_cast<int>(DNASampleRateLimiter::PEER_BUCKET_BURST); ++i) {
        auto r = lim.allow_detail(42, make_mik(static_cast<uint8_t>(i + 1)), t);
        ASSERT(r == DNASampleRateLimiter::Reject::OK,
               "burst sample " + std::to_string(i) + " should pass");
    }

    // Now bucket is empty — 6th sample in the same second rejected.
    auto r = lim.allow_detail(42, make_mik(0xAA), t);
    ASSERT(r == DNASampleRateLimiter::Reject::PEER_BUCKET,
           "post-burst sample should be PEER_BUCKET-rejected");

    // After refill interval, one token available.
    t += DNASampleRateLimiter::PEER_BUCKET_REFILL_SEC;
    r = lim.allow_detail(42, make_mik(0xBB), t);
    ASSERT(r == DNASampleRateLimiter::Reject::OK, "refilled token accepts");
}

TEST(rate_limiter_per_mik_global) {
    DNASampleRateLimiter lim;
    auto mik = make_mik(0xCC);
    uint64_t t = 2000;

    // Accept one from peer 1.
    ASSERT(lim.allow(1, mik, t), "first sample passes");

    // Different peer 2, same MIK, within 10-min window → rejected by MIK_GLOBAL.
    auto r = lim.allow_detail(2, mik, t + 60);
    ASSERT(r == DNASampleRateLimiter::Reject::MIK_GLOBAL,
           "second-peer same-MIK sample rejected by MIK_GLOBAL");

    // After 10 min + 1s, accepted.
    r = lim.allow_detail(2, mik, t + DNASampleRateLimiter::MIK_GLOBAL_MIN_SEC + 1);
    ASSERT(r == DNASampleRateLimiter::Reject::OK,
           "after MIK_GLOBAL_MIN_SEC same-MIK sample accepted");
}

TEST(rate_limiter_per_mik_per_peer) {
    DNASampleRateLimiter lim;
    auto mik = make_mik(0xDD);
    uint64_t t = 3000;

    ASSERT(lim.allow(7, mik, t), "first");

    // Same peer, same MIK, after MIK_GLOBAL window but BEFORE MIK_PEER window
    // → should be rejected by MIK_PEER.
    uint64_t t_mid = t + DNASampleRateLimiter::MIK_GLOBAL_MIN_SEC + 1;
    auto r = lim.allow_detail(7, mik, t_mid);
    ASSERT(r == DNASampleRateLimiter::Reject::MIK_PEER,
           "same peer same MIK within 30 min rejected by MIK_PEER");

    // After the 30-min per-peer window, accepted.
    uint64_t t_late = t + DNASampleRateLimiter::MIK_PEER_MIN_SEC + 1;
    r = lim.allow_detail(7, mik, t_late);
    ASSERT(r == DNASampleRateLimiter::Reject::OK,
           "after MIK_PEER_MIN_SEC same peer same MIK accepted");
}

TEST(rate_limiter_reject_leaves_state_unchanged) {
    DNASampleRateLimiter lim;
    auto mik = make_mik(0xEE);
    uint64_t t = 4000;

    // Exhaust peer bucket on MIK A.
    for (int i = 0; i < static_cast<int>(DNASampleRateLimiter::PEER_BUCKET_BURST); ++i) {
        lim.allow(10, make_mik(static_cast<uint8_t>(i + 100)), t);
    }

    // Try to push MIK sample — rejected by peer bucket.
    ASSERT(!lim.allow(10, mik, t), "rejected by peer bucket");

    // Since it was rejected, MIK should not be in the global-last-accept map.
    // We can infer this by: a different peer submitting for the same MIK in
    // the same second should pass (no MIK_GLOBAL block).
    ASSERT(lim.allow(99, mik, t),
           "after rejected attempt, MIK state must be unchanged so another peer can accept");
}

// ---------------------------------------------------------------------------
// Phase 1.1 merge-fill tests
// ---------------------------------------------------------------------------

TEST(merge_fill_fills_missing_dimension) {
    // existing has no bandwidth; incoming has bandwidth → merged has bandwidth.
    auto existing = make_dna(0xA0, true, true, false, false, false);  // mem+thermal
    auto incoming = make_dna(0xA0, true, true, false, true,  false);  // mem+thermal+bw

    int filled = -1;
    auto merged = digital_dna::merge_fill_missing_dims(existing, incoming, &filled);

    ASSERT_EQ(filled, 1, "should fill exactly one dim (bandwidth)");
    ASSERT(merged.bandwidth.has_value(), "merged has bandwidth");
    ASSERT(merged.memory.has_value(), "merged keeps memory");
    ASSERT(merged.thermal.has_value(), "merged keeps thermal");
    ASSERT(!merged.clock_drift.has_value(), "merged doesn't invent clock_drift");
    ASSERT(!merged.behavioral.has_value(), "merged doesn't invent behavioral");
}

TEST(merge_fill_no_gap_returns_existing_with_zero_filled) {
    // Both have the same populated set → filled=0.
    auto existing = make_dna(0xA1, true, true, false, false, false);
    auto incoming = make_dna(0xA1, true, true, false, false, false);

    int filled = -1;
    auto merged = digital_dna::merge_fill_missing_dims(existing, incoming, &filled);

    ASSERT_EQ(filled, 0, "no dims to fill when both have same set");
    // merged should be equivalent to existing.
    ASSERT(merged.memory.has_value() == existing.memory.has_value(), "memory preserved");
    ASSERT(merged.thermal.has_value() == existing.thermal.has_value(), "thermal preserved");
    ASSERT(!merged.bandwidth.has_value(), "bandwidth still absent");
}

TEST(merge_fill_preserves_existing_values_on_conflict) {
    // existing has memory populated; incoming has memory populated with a
    // different marker. Merge must keep existing's value.
    auto existing = make_dna(0xA2, true, true, false, false, false);
    existing.timing.iterations_per_second = 100000.0;  // distinguishing marker

    auto incoming = make_dna(0xA2, true, true, false, true, false);
    incoming.timing.iterations_per_second = 777777.0;  // different value — must NOT win

    int filled = 0;
    auto merged = digital_dna::merge_fill_missing_dims(existing, incoming, &filled);

    ASSERT_EQ(filled, 1, "only bandwidth filled");
    ASSERT(merged.bandwidth.has_value(), "bandwidth now present");
    // Core field (timing.iterations_per_second) must come from existing.
    if (std::abs(merged.timing.iterations_per_second - 100000.0) > 1.0)
        throw std::runtime_error("timing IPS must be preserved from existing, not overwritten");
}

TEST(merge_fill_multiple_missing_dims) {
    auto existing = make_dna(0xA3, false, false, false, false, false);  // only core
    auto incoming = make_dna(0xA3, true,  true,  true,  true,  true);   // all enriched

    int filled = 0;
    auto merged = digital_dna::merge_fill_missing_dims(existing, incoming, &filled);

    // Counts: memory, thermal, clock_drift, bandwidth, behavioral = 5.
    ASSERT_EQ(filled, 5, "should fill 5 dims");
    ASSERT(merged.memory.has_value(), "memory filled");
    ASSERT(merged.thermal.has_value(), "thermal filled");
    ASSERT(merged.clock_drift.has_value(), "clock_drift filled");
    ASSERT(merged.bandwidth.has_value(), "bandwidth filled");
    ASSERT(merged.behavioral.has_value(), "behavioral filled");
}

TEST(merge_fill_then_append_sample_succeeds_with_dim_loss_guard) {
    // End-to-end: seed the registry with a thin DNA (mapped-peer-equivalent,
    // via append_sample on fresh MIK), then simulate an unmapped peer
    // providing an enriched sample. Call merge + append and verify the
    // canonical record has the new dim.
    ScratchDir dir("mf_e2e");
    DNARegistryDB reg;
    ASSERT(reg.Open(dir.path.string()), "open db");

    auto slim = make_dna(0xA4, true, true, false, false, false);   // 4 dims
    ASSERT(reg.append_sample(slim) == IDNARegistry::RegisterResult::SUCCESS, "seed");

    auto enriched_from_relay = make_dna(0xA4, true, true, false, true, false);  // +bw
    int filled = 0;
    auto merged = digital_dna::merge_fill_missing_dims(slim, enriched_from_relay, &filled);
    ASSERT_EQ(filled, 1, "relay fills bandwidth");

    auto r = reg.append_sample(merged);
    ASSERT(r == IDNARegistry::RegisterResult::UPDATED ||
           r == IDNARegistry::RegisterResult::DNA_CHANGED,
           "merged sample should be accepted by append_sample");

    auto canonical = reg.get_identity(slim.address);
    ASSERT(canonical.has_value(), "canonical present");
    ASSERT(canonical->bandwidth.has_value(), "canonical now has bandwidth after merge-append");
}

TEST(merge_fill_perspective_dim_is_fillable) {
    // perspective isn't optional<T> — it has its own populated predicate.
    // Verify merge treats it correctly.
    auto existing = make_dna(0xA5, false, false, false, false, false);
    // existing has zero peers in perspective by default.
    ASSERT_EQ(existing.perspective.total_unique_peers(), (size_t)0, "existing has no peer data");

    auto incoming = existing;  // same address
    // Simulate incoming perspective with a snapshot.
    digital_dna::PerspectiveSnapshot snap;
    snap.timestamp = 1700000000;
    snap.block_height = 100;
    for (size_t i = 0; i < 20; ++i) {
        std::array<uint8_t, 20> peer{};
        for (size_t j = 0; j < 20; ++j) peer[j] = static_cast<uint8_t>(i + j);
        snap.active_peers.push_back(peer);
    }
    incoming.perspective.snapshots.push_back(snap);

    int filled = 0;
    auto merged = digital_dna::merge_fill_missing_dims(existing, incoming, &filled);
    ASSERT(filled >= 1, "perspective should count as a filled dim");
    ASSERT(!merged.perspective.snapshots.empty(), "merged got the perspective snapshot");
}

// ---------------------------------------------------------------------------
// Phase 1.2 — discovery MIK source (dna_registry ∪ cooldown_tracker)
// ---------------------------------------------------------------------------

// Mirrors the linear-dedup union used in the discovery block of both node
// binaries. Tested here instead of extracted because the production site is
// six lines and co-locating the test with the inline code would pull the
// whole `g_node_context` graph into unit tests.
static std::vector<std::array<uint8_t, 20>>
union_dedupe_miks(std::vector<std::array<uint8_t, 20>> a,
                  const std::vector<std::array<uint8_t, 20>>& b) {
    for (const auto& m : b) {
        bool dup = false;
        for (const auto& e : a) { if (e == m) { dup = true; break; } }
        if (!dup) a.push_back(m);
    }
    return a;
}

TEST(discovery_source_dil_empty_cooldown_tracker_returns_registry_miks) {
    // DIL reality: cooldown_tracker is populated only via VDF block-connect
    // callbacks, so on RandomX chains GetKnownAddresses() is always empty.
    // The Phase 1.2 fix sources from dna_registry first so discovery can
    // still fire. This test asserts the in-memory path used by unit tests
    // and by relay-only nodes that haven't opened a LevelDB registry.
    digital_dna::DigitalDNARegistry reg;
    ASSERT(reg.register_identity(make_dna(0x10)) == IDNARegistry::RegisterResult::SUCCESS, "r1");
    ASSERT(reg.register_identity(make_dna(0x20)) == IDNARegistry::RegisterResult::SUCCESS, "r2");
    ASSERT(reg.register_identity(make_dna(0x30)) == IDNARegistry::RegisterResult::SUCCESS, "r3");

    std::vector<std::array<uint8_t, 20>> empty_cooldown;
    auto sourced = union_dedupe_miks(reg.get_all_miks(), empty_cooldown);

    ASSERT_EQ(sourced.size(), (size_t)3, "all three registry MIKs surface when cooldown is empty");
}

TEST(discovery_source_union_dedupes_overlap) {
    // MIKs appearing in both dna_registry and cooldown_tracker must be
    // emitted exactly once. With 120 live miners on mainnet today a
    // non-deduped source would blow up the round-robin window and fire
    // duplicate dnaireq messages at the same peer.
    digital_dna::DigitalDNARegistry reg;
    auto dna_a = make_dna(0xA0);
    auto dna_b = make_dna(0xB0);
    ASSERT(reg.register_identity(dna_a) == IDNARegistry::RegisterResult::SUCCESS, "ra");
    ASSERT(reg.register_identity(dna_b) == IDNARegistry::RegisterResult::SUCCESS, "rb");

    std::vector<std::array<uint8_t, 20>> cooldown{
        dna_a.mik_identity,              // overlap with registry
        make_mik(0xC0),                  // unique to cooldown
    };

    auto sourced = union_dedupe_miks(reg.get_all_miks(), cooldown);

    ASSERT_EQ(sourced.size(), (size_t)3, "A, B, C — A deduped to single copy");
    size_t count_a = 0;
    for (const auto& m : sourced) {
        if (m == dna_a.mik_identity) ++count_a;
    }
    ASSERT_EQ(count_a, (size_t)1, "A appears exactly once");
}

TEST(dna_registry_db_get_all_miks_returns_stored_miks) {
    // Parallel check: the LevelDB-backed registry (production path) exposes
    // get_all_miks via the IDNARegistry interface after Phase 1.2.
    ScratchDir dir("gam");
    DNARegistryDB reg;
    ASSERT(reg.Open(dir.path.string()), "open db");

    ASSERT(reg.append_sample(make_dna(0x70)) == IDNARegistry::RegisterResult::SUCCESS, "s1");
    ASSERT(reg.append_sample(make_dna(0x80)) == IDNARegistry::RegisterResult::SUCCESS, "s2");

    IDNARegistry* iface = &reg;  // go through the interface, not the concrete class
    auto miks = iface->get_all_miks();
    ASSERT_EQ(miks.size(), (size_t)2, "two MIKs surfaced via interface");
}

// ---------------------------------------------------------------------------
// Phase 1.5 — SampleEnvelope sign/verify, TryParse negatives,
//             replay cache, staged rate-limiter APIs.
// ---------------------------------------------------------------------------

namespace p15 {

struct Keypair {
    std::vector<uint8_t> pubkey;
    std::vector<uint8_t> privkey;
};

static Keypair make_keypair() {
    Keypair k;
    k.pubkey.resize(DFMP::MIK_PUBKEY_SIZE);
    k.privkey.resize(DFMP::MIK_PRIVKEY_SIZE);
    int rc = pqcrystals_dilithium3_ref_keypair(k.pubkey.data(), k.privkey.data());
    if (rc != 0) throw std::runtime_error("keypair generation failed");
    return k;
}

static std::array<uint8_t, 20> make_mik(uint8_t seed) {
    std::array<uint8_t, 20> m{};
    for (size_t i = 0; i < m.size(); ++i) m[i] = seed + static_cast<uint8_t>(i);
    return m;
}

static std::vector<uint8_t> make_dna_bytes(uint8_t seed, size_t len = 256) {
    std::vector<uint8_t> out(len);
    for (size_t i = 0; i < len; ++i) out[i] = static_cast<uint8_t>(seed ^ (i * 31));
    return out;
}

} // namespace p15

using digital_dna::SampleEnvelope;

TEST(envelope_sign_verify_roundtrip) {
    auto kp = p15::make_keypair();
    auto mik = p15::make_mik(0x01);
    auto dna = p15::make_dna_bytes(0x42);
    std::vector<uint8_t> sig;
    bool ok = SampleEnvelope::Sign(
        kp.privkey.data(), kp.privkey.size(), mik,
        1700000000ULL, 0xdeadbeefULL, dna, sig);
    ASSERT(ok, "Sign should succeed");
    ASSERT_EQ(sig.size(), DFMP::MIK_SIGNATURE_SIZE, "signature length");
    ASSERT(SampleEnvelope::Verify(
               kp.pubkey, mik, 1700000000ULL, 0xdeadbeefULL, dna, sig),
           "Verify of round-trip should pass");
}

TEST(envelope_verify_rejects_tampered_signature) {
    auto kp = p15::make_keypair();
    auto mik = p15::make_mik(0x02);
    auto dna = p15::make_dna_bytes(0x77);
    std::vector<uint8_t> sig;
    ASSERT(SampleEnvelope::Sign(kp.privkey.data(), kp.privkey.size(),
                                 mik, 1700000000ULL, 1ULL, dna, sig), "sign");
    sig[42] ^= 0x01;  // flip one bit
    ASSERT(!SampleEnvelope::Verify(kp.pubkey, mik, 1700000000ULL, 1ULL, dna, sig),
           "tampered signature must fail verify");
}

TEST(envelope_verify_rejects_tampered_dna_data) {
    auto kp = p15::make_keypair();
    auto mik = p15::make_mik(0x03);
    auto dna = p15::make_dna_bytes(0x11);
    std::vector<uint8_t> sig;
    ASSERT(SampleEnvelope::Sign(kp.privkey.data(), kp.privkey.size(),
                                 mik, 1700000000ULL, 2ULL, dna, sig), "sign");
    dna[7] ^= 0x01;
    ASSERT(!SampleEnvelope::Verify(kp.pubkey, mik, 1700000000ULL, 2ULL, dna, sig),
           "tampered dna_data must fail verify");
}

TEST(envelope_verify_rejects_wrong_mik) {
    auto kp = p15::make_keypair();
    auto mik1 = p15::make_mik(0x04);
    auto mik2 = p15::make_mik(0x05);  // different
    auto dna = p15::make_dna_bytes(0x22);
    std::vector<uint8_t> sig;
    ASSERT(SampleEnvelope::Sign(kp.privkey.data(), kp.privkey.size(),
                                 mik1, 1700000000ULL, 3ULL, dna, sig), "sign");
    ASSERT(!SampleEnvelope::Verify(kp.pubkey, mik2, 1700000000ULL, 3ULL, dna, sig),
           "verify under different mik must fail");
}

TEST(envelope_tryparse_empty_returns_none) {
    SampleEnvelope env;
    auto r = SampleEnvelope::TryParse({}, env);
    ASSERT(r == SampleEnvelope::ParseResult::NONE, "empty trailer = NONE");
    ASSERT(env.signature.empty(), "signature empty on NONE");
}

TEST(envelope_tryparse_unknown_magic_is_silent_ignore) {
    SampleEnvelope env;
    // 4 bytes not matching "SMP1"
    std::vector<uint8_t> t = {'X','X','X','X', 0,0,0,0, 0,0,0,0};
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::UNKNOWN_MAGIC,
           "unknown magic must be UNKNOWN_MAGIC (forward-compat), not malformed");
}

TEST(envelope_tryparse_truncated_magic_is_malformed) {
    SampleEnvelope env;
    // Fewer than 4 bytes = can't determine magic => malformed
    std::vector<uint8_t> t = {'S','M'};
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED, "truncated magic = MALFORMED");
}

TEST(envelope_tryparse_truncated_timestamp) {
    SampleEnvelope env;
    // SMP1 magic + 5 bytes of "timestamp" (truncated; need 8)
    std::vector<uint8_t> t = {'S','M','P','1', 1,2,3,4,5};
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED, "truncated ts = MALFORMED");
}

TEST(envelope_tryparse_truncated_nonce) {
    SampleEnvelope env;
    // SMP1 + 8-byte ts + 3 bytes of nonce (truncated; need 8)
    std::vector<uint8_t> t(4 + 8 + 3, 0);
    t[0]='S'; t[1]='M'; t[2]='P'; t[3]='1';
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED, "truncated nonce = MALFORMED");
}

TEST(envelope_tryparse_truncated_sig_len) {
    SampleEnvelope env;
    // SMP1 + ts(8) + nonce(8) + 1 byte of sig_len (need 2)
    std::vector<uint8_t> t(4 + 8 + 8 + 1, 0);
    t[0]='S'; t[1]='M'; t[2]='P'; t[3]='1';
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED, "truncated sig_len = MALFORMED");
}

TEST(envelope_tryparse_siglen_zero_is_malformed) {
    SampleEnvelope env;
    std::vector<uint8_t> t(4 + 8 + 8 + 2, 0);
    t[0]='S'; t[1]='M'; t[2]='P'; t[3]='1';
    // sig_len = 0 (already zeroed), remaining = 0 — still malformed per spec
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED,
           "sig_len=0 is meaningless with SMP1 — must be MALFORMED");
}

TEST(envelope_tryparse_wrong_sig_len) {
    SampleEnvelope env;
    // sig_len = 100 (not Dilithium3's 3309) but remaining matches to make sure
    // the length check fires before the remaining-bytes check.
    std::vector<uint8_t> t(4 + 8 + 8 + 2 + 100, 0);
    t[0]='S'; t[1]='M'; t[2]='P'; t[3]='1';
    t[4 + 8 + 8] = 100;  // sig_len LE low byte
    t[4 + 8 + 8 + 1] = 0;
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED,
           "sig_len != MIK_SIGNATURE_SIZE must be MALFORMED");
}

TEST(envelope_tryparse_sig_len_gt_remaining) {
    SampleEnvelope env;
    // sig_len = MIK_SIGNATURE_SIZE (3309) but only 10 bytes remain
    std::vector<uint8_t> t(4 + 8 + 8 + 2 + 10, 0);
    t[0]='S'; t[1]='M'; t[2]='P'; t[3]='1';
    uint16_t sig_len = static_cast<uint16_t>(DFMP::MIK_SIGNATURE_SIZE);
    t[4 + 8 + 8] = static_cast<uint8_t>(sig_len & 0xFF);
    t[4 + 8 + 8 + 1] = static_cast<uint8_t>(sig_len >> 8);
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED,
           "sig_len larger than remaining bytes = MALFORMED");
}

TEST(envelope_tryparse_trailing_bytes_after_sig) {
    SampleEnvelope env;
    // sig_len = MIK_SIGNATURE_SIZE, but trailer carries one extra byte after.
    std::vector<uint8_t> t(4 + 8 + 8 + 2 + DFMP::MIK_SIGNATURE_SIZE + 1, 0);
    t[0]='S'; t[1]='M'; t[2]='P'; t[3]='1';
    uint16_t sig_len = static_cast<uint16_t>(DFMP::MIK_SIGNATURE_SIZE);
    t[4 + 8 + 8] = static_cast<uint8_t>(sig_len & 0xFF);
    t[4 + 8 + 8 + 1] = static_cast<uint8_t>(sig_len >> 8);
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED,
           "extra bytes after declared signature must be MALFORMED (strict mode)");
}

TEST(envelope_tryparse_duplicate_magic) {
    SampleEnvelope env;
    // SMP1 header + a second SMP1 inside the signature region (place at an
    // offset that collides with what would otherwise be a valid trailer).
    std::vector<uint8_t> t(4 + 8 + 8 + 2 + DFMP::MIK_SIGNATURE_SIZE, 0);
    t[0]='S'; t[1]='M'; t[2]='P'; t[3]='1';
    uint16_t sig_len = static_cast<uint16_t>(DFMP::MIK_SIGNATURE_SIZE);
    t[4 + 8 + 8] = static_cast<uint8_t>(sig_len & 0xFF);
    t[4 + 8 + 8 + 1] = static_cast<uint8_t>(sig_len >> 8);
    // Place a second SMP1 at offset 100 (well inside the signature region)
    t[100]='S'; t[101]='M'; t[102]='P'; t[103]='1';
    auto r = SampleEnvelope::TryParse(t, env);
    ASSERT(r == SampleEnvelope::ParseResult::MALFORMED,
           "duplicate SMP1 markers in trailer region must be MALFORMED");
}

TEST(envelope_tryparse_valid_roundtrip_via_towire) {
    auto kp = p15::make_keypair();
    auto mik = p15::make_mik(0x06);
    auto dna = p15::make_dna_bytes(0x55);
    SampleEnvelope in;
    in.timestamp_sec = 1700000123ULL;
    in.nonce = 0xcafebabe12345678ULL;
    ASSERT(SampleEnvelope::Sign(kp.privkey.data(), kp.privkey.size(),
                                 mik, in.timestamp_sec, in.nonce, dna, in.signature),
           "sign roundtrip");

    auto wire = in.ToWireBytes();
    ASSERT(!wire.empty(), "wire bytes non-empty");

    SampleEnvelope out;
    auto r = SampleEnvelope::TryParse(wire, out);
    ASSERT(r == SampleEnvelope::ParseResult::SIGNED,
           "roundtrip via ToWireBytes -> TryParse must be SIGNED");
    ASSERT_EQ(out.timestamp_sec, in.timestamp_sec, "ts roundtrip");
    ASSERT_EQ(out.nonce, in.nonce, "nonce roundtrip");
    ASSERT_EQ(out.signature.size(), in.signature.size(), "sig size roundtrip");
    ASSERT(std::memcmp(out.signature.data(), in.signature.data(), in.signature.size()) == 0,
           "sig bytes roundtrip");

    // And the parsed envelope verifies against the original pubkey.
    ASSERT(SampleEnvelope::Verify(kp.pubkey, mik, out.timestamp_sec, out.nonce,
                                   dna, out.signature),
           "parsed sig verifies");
}

// ---- Replay cache -------------------------------------------------------

TEST(replay_cache_not_seen_before_record) {
    DNASampleRateLimiter lim;
    auto mik = p15::make_mik(0x10);
    ASSERT(!lim.replay_seen(mik, 100, 1), "unseen (mik,ts,nonce) is not in cache");
}

TEST(replay_cache_seen_after_record) {
    DNASampleRateLimiter lim;
    auto mik = p15::make_mik(0x11);
    lim.replay_record(mik, 100, 1, 1700000000ULL);
    ASSERT(lim.replay_seen(mik, 100, 1), "recorded (mik,ts,nonce) must be seen");
    ASSERT(!lim.replay_seen(mik, 100, 2), "different nonce not seen");
    ASSERT(!lim.replay_seen(mik, 101, 1), "different ts not seen");
}

TEST(replay_cache_expires_after_ttl) {
    DNASampleRateLimiter lim;
    auto mik = p15::make_mik(0x12);
    lim.replay_record(mik, 100, 42, 1700000000ULL);
    ASSERT(lim.replay_seen(mik, 100, 42), "seen at record time");
    // After record: entry expires at now_sec + REPLAY_TTL_SEC (1700000000 + 600)
    // A later record at a time past that will prune the expired entry.
    lim.replay_record(mik, 200, 99, 1700000000ULL + DNASampleRateLimiter::REPLAY_TTL_SEC + 1);
    ASSERT(!lim.replay_seen(mik, 100, 42), "original entry pruned after TTL");
    ASSERT(lim.replay_seen(mik, 200, 99), "new entry still present");
}

// ---- Staged rate-limiter APIs ------------------------------------------

TEST(staged_consume_peer_bucket_caps_at_burst) {
    DNASampleRateLimiter lim;
    // Peer 1 starts at full burst = 5 tokens. Staged API caps at burst.
    for (int i = 0; i < static_cast<int>(DNASampleRateLimiter::PEER_BUCKET_BURST); ++i) {
        ASSERT(lim.consume_peer_bucket(1, 1000), "burst consume");
    }
    ASSERT(!lim.consume_peer_bucket(1, 1000), "6th consume in same second must fail");
}

TEST(staged_peer_bucket_refills_over_time) {
    DNASampleRateLimiter lim;
    // Drain all 5 tokens.
    for (int i = 0; i < static_cast<int>(DNASampleRateLimiter::PEER_BUCKET_BURST); ++i) {
        lim.consume_peer_bucket(1, 1000);
    }
    // One refill tick is PEER_BUCKET_REFILL_SEC.
    ASSERT(lim.consume_peer_bucket(1, 1000 + DNASampleRateLimiter::PEER_BUCKET_REFILL_SEC),
           "one refill after refill-sec should allow one consume");
}

TEST(staged_check_mik_limits_is_non_mutating) {
    DNASampleRateLimiter lim;
    auto mik = p15::make_mik(0x20);
    // Fresh MIK — both layers pass. Call twice: idempotent / non-mutating.
    ASSERT(lim.check_mik_limits(1, mik, 1000), "first check passes");
    ASSERT(lim.check_mik_limits(1, mik, 1000), "second check still passes (non-mutating)");
}

TEST(staged_commit_mik_limits_persists) {
    DNASampleRateLimiter lim;
    auto mik = p15::make_mik(0x21);
    ASSERT(lim.check_mik_limits(1, mik, 1000), "initial check passes");
    lim.commit_mik_limits(1, mik, 1000);
    // Immediately after commit, per-MIK global should deny for MIK_GLOBAL_MIN_SEC.
    ASSERT(!lim.check_mik_limits(2, mik, 1001),
           "different peer within MIK global window must fail");
    ASSERT(!lim.check_mik_limits(1, mik, 1001),
           "same peer within MIK-per-peer window must fail");
    // After MIK_GLOBAL_MIN_SEC + 1, a different peer passes the global layer
    // but still fails MIK-per-peer on peer 1; peer 2 sees fresh state.
    uint64_t later = 1000 + DNASampleRateLimiter::MIK_GLOBAL_MIN_SEC + 1;
    ASSERT(lim.check_mik_limits(2, mik, later),
           "different peer after global min passes");
}

TEST(staged_allow_still_works_for_phase_1_callers) {
    // Regression: the atomic allow() / allow_detail() path must still be intact
    // after the split-API refactor so Phase 1.1 merge-fill callers don't break.
    DNASampleRateLimiter lim;
    auto mik = p15::make_mik(0x22);
    ASSERT(lim.allow(1, mik, 1000), "first allow accepts");
    ASSERT(!lim.allow(1, mik, 1001), "same peer within window rejects");
}

// ---------------------------------------------------------------------------
// Phase 1.5 — wire-format tests (CreateDNAIdentResMessage version gate +
//             ProcessDNAIdentResMessage trailer parser)
// ---------------------------------------------------------------------------

namespace p15wire {

// Helper: scan a payload for the SMP1 magic anywhere after the first
// (header + data_len) bytes. Used to assert that the version gate either
// did or did not append the trailer.
static bool ContainsSMP1MagicAfter(const std::vector<uint8_t>& payload, size_t offset) {
    if (payload.size() < offset + 4) return false;
    for (size_t i = offset; i + 4 <= payload.size(); ++i) {
        if (payload[i] == 'S' && payload[i+1] == 'M' &&
            payload[i+2] == 'P' && payload[i+3] == '1') {
            return true;
        }
    }
    return false;
}

// Build a fake but well-formed envelope (signature is zeros — content
// doesn't matter for the version-gate test, only its size + presence).
static digital_dna::SampleEnvelope MakeFakeEnvelope() {
    digital_dna::SampleEnvelope env;
    env.timestamp_sec = 1700000000ULL;
    env.nonce = 0x1234567890abcdefULL;
    env.signature.assign(DFMP::MIK_SIGNATURE_SIZE, 0xAB);
    return env;
}

// Build a minimal dnaires payload (mik + found + len + dna_data) without trailer.
// dna_data_len bytes of fill 0xCD. Used as a baseline body for the parser tests.
static std::vector<uint8_t> BuildDnairesBody(const std::array<uint8_t, 20>& mik,
                                              size_t dna_data_len)
{
    std::vector<uint8_t> body;
    body.insert(body.end(), mik.begin(), mik.end());      // mik(20)
    body.push_back(0x01);                                  // found = 1
    body.push_back(static_cast<uint8_t>(dna_data_len & 0xFF));        // len LE lo
    body.push_back(static_cast<uint8_t>((dna_data_len >> 8) & 0xFF)); // len LE hi
    for (size_t i = 0; i < dna_data_len; ++i) body.push_back(0xCD);   // dna_data fill
    return body;
}

} // namespace p15wire

TEST(create_dnaires_version_gate_emits_no_trailer_for_old_peer) {
    CPeerManager pm;  // empty datadir is fine for in-memory test
    CNetMessageProcessor processor(pm);

    auto mik = p15::make_mik(0xA1);
    auto env = p15wire::MakeFakeEnvelope();
    std::vector<uint8_t> dna_data(256, 0xCD);

    // Old peer (one less than the SMP1 minimum) — must NOT receive a trailer.
    int old_version = NetProtocol::DNA_SMP1_MIN_PROTOCOL_VERSION - 1;
    auto msg_old = processor.CreateDNAIdentResMessage(mik, true, dna_data, &env, old_version);

    // Expected legacy size: 20 (mik) + 1 (found) + 2 (len) + 256 (dna_data) = 279
    const size_t legacy_size = 20 + 1 + 2 + dna_data.size();
    ASSERT_EQ(msg_old.payload.size(), legacy_size,
              "legacy payload size for old peer");
    ASSERT(!p15wire::ContainsSMP1MagicAfter(msg_old.payload, 0),
           "old-peer payload must not contain SMP1 magic anywhere");
}

TEST(create_dnaires_version_gate_emits_trailer_for_new_peer) {
    CPeerManager pm;
    CNetMessageProcessor processor(pm);

    auto mik = p15::make_mik(0xA2);
    auto env = p15wire::MakeFakeEnvelope();
    std::vector<uint8_t> dna_data(256, 0xCD);

    // New peer at exactly the SMP1 minimum — MUST receive the trailer.
    int new_version = NetProtocol::DNA_SMP1_MIN_PROTOCOL_VERSION;
    auto msg_new = processor.CreateDNAIdentResMessage(mik, true, dna_data, &env, new_version);

    const size_t body_size = 20 + 1 + 2 + dna_data.size();
    ASSERT(msg_new.payload.size() > body_size,
           "new-peer payload must be larger than legacy (trailer present)");
    ASSERT(p15wire::ContainsSMP1MagicAfter(msg_new.payload, body_size),
           "SMP1 magic must appear at trailer offset = header + data_len");
}

TEST(create_dnaires_no_envelope_never_emits_trailer) {
    // Sanity: even at a new peer version, omitting the envelope (nullptr)
    // must produce the legacy unsigned shape — guards the seed-without-MIK case.
    CPeerManager pm;
    CNetMessageProcessor processor(pm);

    auto mik = p15::make_mik(0xA3);
    std::vector<uint8_t> dna_data(128, 0x77);

    auto msg = processor.CreateDNAIdentResMessage(
        mik, true, dna_data, nullptr,
        NetProtocol::DNA_SMP1_MIN_PROTOCOL_VERSION);

    const size_t expected = 20 + 1 + 2 + dna_data.size();
    ASSERT_EQ(msg.payload.size(), expected,
              "no-envelope path produces legacy payload regardless of peer version");
}

// ---- ProcessDNAIdentResMessage parser harness ---------------------------

// Captured-state shim — the handler writes here for assertion.
namespace p15wire {
struct CapturedRes {
    bool invoked = false;
    std::array<uint8_t, 20> mik{};
    bool found = false;
    std::vector<uint8_t> dna_data;
    digital_dna::SampleEnvelope envelope;
    void clear() { invoked = false; mik = {}; found = false; dna_data.clear(); envelope = {}; }
};
static CapturedRes g_captured;

static void Capture(int /*peer_id*/, const std::array<uint8_t, 20>& m, bool f,
                    const std::vector<uint8_t>& d,
                    const digital_dna::SampleEnvelope& env) {
    g_captured.invoked = true;
    g_captured.mik = m;
    g_captured.found = f;
    g_captured.dna_data = d;
    g_captured.envelope = env;
}
} // namespace p15wire

TEST(process_dnaires_unsigned_no_trailer_invokes_handler_no_penalty) {
    CPeerManager pm;
    CNetMessageProcessor processor(pm);
    processor.SetDNAIdentResHandler(p15wire::Capture);
    p15wire::g_captured.clear();

    auto mik = p15::make_mik(0xB1);
    auto body = p15wire::BuildDnairesBody(mik, 64);
    CNetMessage msg("dnaires", body);

    pm.AddPeerWithId(42);  // PML: ProcessMessage drops unknown peers (Core parity)
    bool ok = processor.ProcessMessage(/*peer_id=*/42, msg);
    ASSERT(ok, "process must succeed");
    ASSERT(p15wire::g_captured.invoked, "handler invoked");
    ASSERT(p15wire::g_captured.envelope.signature.empty(),
           "no trailer => empty signature on envelope");
    ASSERT_EQ(p15wire::g_captured.dna_data.size(), (size_t)64, "dna_data round-trips");
}

TEST(process_dnaires_unknown_magic_silent_ignore_no_penalty) {
    CPeerManager pm;
    CNetMessageProcessor processor(pm);
    processor.SetDNAIdentResHandler(p15wire::Capture);
    p15wire::g_captured.clear();

    auto mik = p15::make_mik(0xB2);
    auto body = p15wire::BuildDnairesBody(mik, 32);
    // Append an unknown 4-byte magic + zero filler at the trailer offset.
    body.insert(body.end(), {'X', 'X', 'X', 'X', 0, 0, 0, 0, 0, 0, 0, 0});
    CNetMessage msg("dnaires", body);

    // Forward-compat rule: unknown magic at trailer offset must NOT misbehave.
    pm.AddPeerWithId(43);  // PML: ProcessMessage drops unknown peers (Core parity)
    bool ok = processor.ProcessMessage(/*peer_id=*/43, msg);
    ASSERT(ok, "unknown magic must succeed without penalty");
    ASSERT(p15wire::g_captured.invoked, "handler invoked even with unknown trailer");
    ASSERT(p15wire::g_captured.envelope.signature.empty(),
           "unknown trailer => envelope stays unsigned");
}

TEST(process_dnaires_signed_roundtrip_populates_envelope) {
    CPeerManager pm;
    CNetMessageProcessor processor(pm);
    processor.SetDNAIdentResHandler(p15wire::Capture);
    p15wire::g_captured.clear();

    auto mik = p15::make_mik(0xB3);
    auto kp = p15::make_keypair();
    std::vector<uint8_t> dna(96, 0xCD);

    digital_dna::SampleEnvelope env;
    env.timestamp_sec = 1700000123ULL;
    env.nonce = 0xDEADBEEFCAFE0001ULL;
    ASSERT(digital_dna::SampleEnvelope::Sign(
               kp.privkey.data(), kp.privkey.size(), mik,
               env.timestamp_sec, env.nonce, dna, env.signature),
           "sign sample for parser test");

    // Build body: mik + found + len + dna + SMP1 trailer.
    auto body = p15wire::BuildDnairesBody(mik, dna.size());
    // Replace dna_data fill with the actual dna bytes used for signing.
    std::copy(dna.begin(), dna.end(), body.begin() + 20 + 1 + 2);
    auto trailer = env.ToWireBytes();
    body.insert(body.end(), trailer.begin(), trailer.end());

    CNetMessage msg("dnaires", body);
    pm.AddPeerWithId(44);  // PML: ProcessMessage drops unknown peers (Core parity)
    bool ok = processor.ProcessMessage(/*peer_id=*/44, msg);
    ASSERT(ok, "signed dnaires must parse");
    ASSERT(p15wire::g_captured.invoked, "handler invoked");
    ASSERT_EQ(p15wire::g_captured.envelope.timestamp_sec, env.timestamp_sec, "ts roundtrip");
    ASSERT_EQ(p15wire::g_captured.envelope.nonce, env.nonce, "nonce roundtrip");
    ASSERT_EQ(p15wire::g_captured.envelope.signature.size(),
              (size_t)DFMP::MIK_SIGNATURE_SIZE, "sig length roundtrip");
}

TEST(process_dnaires_malformed_smp1_misbehaviour_no_handler_invocation) {
    CPeerManager pm;
    CNetMessageProcessor processor(pm);
    processor.SetDNAIdentResHandler(p15wire::Capture);
    p15wire::g_captured.clear();

    auto mik = p15::make_mik(0xB4);
    auto body = p15wire::BuildDnairesBody(mik, 16);
    // Append SMP1 magic but truncate before the timestamp ends — MALFORMED.
    body.insert(body.end(), {'S', 'M', 'P', '1', 0x01, 0x02, 0x03});  // only 3 of 8 ts bytes
    CNetMessage msg("dnaires", body);

    pm.AddPeerWithId(45);  // PML: ProcessMessage drops unknown peers (Core parity)
    bool ok = processor.ProcessMessage(/*peer_id=*/45, msg);
    ASSERT(!ok, "malformed SMP1 must reject");
    ASSERT(!p15wire::g_captured.invoked,
           "handler must NOT be invoked when parser rejects");
}

// ---------------------------------------------------------------------------
// DigitalDNACollector lifecycle: stop latch + serialised start/stop
// ---------------------------------------------------------------------------

static digital_dna::DigitalDNACollector::Config QuickDnaConfig() {
    digital_dna::DigitalDNACollector::Config cfg;
    cfg.latency_samples = 1;
    cfg.latency_timeout_ms = 50;
    return cfg;
}

TEST(dna_collector_start_after_request_stop_is_refused) {
    std::array<uint8_t, 20> addr{};
    digital_dna::DigitalDNACollector c(addr, QuickDnaConfig());
    c.request_stop();
    ASSERT(!c.start_collection(), "start_collection() after request_stop() must be refused");
    ASSERT(!c.is_collecting(), "a refused start must not leave the collector running");
}

TEST(dna_collector_stop_collection_then_restart_still_allowed) {
    // stop_collection() is not a shutdown latch: only request_stop() latches.
    std::array<uint8_t, 20> addr{};
    digital_dna::DigitalDNACollector c(addr, QuickDnaConfig());
    ASSERT(c.start_collection(), "first start must succeed");
    c.stop_collection();
    ASSERT(!c.is_collecting(), "stop_collection() must leave the collector stopped");
    ASSERT(c.start_collection(), "restart after stop_collection() must succeed");
    c.request_stop();
    ASSERT(!c.is_collecting(), "request_stop() must clear the running flag");
}

TEST(dna_collector_concurrent_start_and_request_stop_never_leaves_running_worker) {
    std::array<uint8_t, 20> addr{};
    for (int iter = 0; iter < 200; ++iter) {
        digital_dna::DigitalDNACollector c(addr, QuickDnaConfig());
        std::atomic<bool> go{false};
        std::thread starter([&] {
            while (!go.load()) std::this_thread::yield();
            c.start_collection();
        });
        std::thread stopper([&] {
            while (!go.load()) std::this_thread::yield();
            c.request_stop();
        });
        go = true;
        starter.join();
        stopper.join();
        // Both calls have returned. Whatever the interleaving, the stop must
        // stand: no running, uncancelled worker.
        ASSERT(!c.is_collecting(), "a request_stop() that raced a start must not be erased");
    }
}

// ---------------------------------------------------------------------------
// Per-phase cancel latency: every phase of the collection worker must return
// promptly once a stop is requested, and a cancelled phase stores no result.
// DNA_CANCEL_TRIALS (default 6) sets the number of cancel points per phase;
// each trial prints a PHASE_LATENCY line for the measurement table.
// ---------------------------------------------------------------------------

namespace {
using SteadyClock = std::chrono::steady_clock;
// Asserted bound, every phase. DNA_CANCEL_BOUND_MS can only RAISE it (a host whose
// cores are saturated by other work delays every wake-up); the default is 250 ms.
double BoundFromEnv()
{
    const char* e = std::getenv("DNA_CANCEL_BOUND_MS");
    const double v = e ? std::atof(e) : 0.0;
    return v > 250.0 ? v : 250.0;
}
const double kCancelBoundMs = BoundFromEnv();

double MsSince(SteadyClock::time_point t0) {
    return std::chrono::duration<double, std::milli>(SteadyClock::now() - t0).count();
}
int CancelTrials() {
    const char* e = std::getenv("DNA_CANCEL_TRIALS");
    int n = e ? std::atoi(e) : 6;
    return n < 1 ? 1 : n;
}
void SleepMs(double ms) {
    std::this_thread::sleep_for(std::chrono::microseconds(static_cast<long long>(ms * 1000.0)));
}
// Spins until pred() holds (or the timeout expires). The seams are atomics, so
// this resolves in microseconds once the phase is entered.
template <typename Pred>
bool SpinUntil(Pred pred, double timeout_ms)
{
    auto t0 = SteadyClock::now();
    while (!pred()) {
        if (MsSince(t0) > timeout_ms)
            return false;
        std::this_thread::yield();
    }
    return true;
}
digital_dna::DigitalDNACollector::Config WorkerCancelConfig(bool memory) {
    digital_dna::DigitalDNACollector::Config cfg;
    cfg.latency_samples = 1;
    cfg.latency_timeout_ms = 50;
    cfg.timing_iterations = 2000;          // keeps the timing phase short
    cfg.timing_checkpoint_interval = 100;
    cfg.collect_memory = memory;
    return cfg;
}
// Waits until latency and timing are done (progress reaches 0.5): the worker is
// then in the memory phase (memory on) or the perspective phase (memory off).
bool WaitPastTiming(const digital_dna::DigitalDNACollector& c) {
    auto t0 = SteadyClock::now();
    while (c.get_progress() < 0.499) {
        if (MsSince(t0) > 60000.0) return false;
        SleepMs(2);
    }
    return true;
}
} // namespace

TEST(dna_cancel_memory_collector_returns_promptly_and_discards) {
    // Baseline: an uncancelled collect() completes and returns a full curve.
    digital_dna::MemoryFingerprintCollector base;
    auto t_base = SteadyClock::now();
    auto full = base.collect();
    double total_ms = MsSince(t_base);
    ASSERT(!full.access_curve.empty(), "an uncancelled memory collect() must return a curve");
    const uint32_t n_probes = base.probes_entered();
    ASSERT(n_probes == full.access_curve.size(),
        "the phase seam must count every probe a full collect() enters");

    // Each trial waits on the phase-entry seam until collect() has ENTERED probe
    // `target`, and only then requests the cancel: the cancel provably lands inside
    // the collection phase. A trial counts as mid-phase only when the seam showed
    // the target probe entered at the moment of the request AND the result was
    // discarded.
    const uint32_t targets[] = {1, 4, 8, n_probes};
    const int trials = std::max(CancelTrials(), 4);
    double worst = 0.0;
    int mid_phase = 0;
    int mid_by_target[4] = {0, 0, 0, 0};
    for (int i = 0; i < trials; ++i) {
        const int ti = i % 4;
        const uint32_t target = std::min(targets[ti], n_probes);
        digital_dna::MemoryFingerprintCollector m;
        digital_dna::MemoryFingerprint fp;
        std::atomic<double> returned_at_ms{-1.0};
        auto t0 = SteadyClock::now();
        std::thread t([&] { fp = m.collect(); returned_at_ms = MsSince(t0); });
        const bool entered = SpinUntil([&] { return m.probes_entered() >= target; }, 60000.0);
        const uint32_t entered_at_cancel = m.probes_entered();
        double cancel_at_ms = MsSince(t0);
        m.request_cancel();
        t.join();
        ASSERT(entered, "collect() must enter the target probe");
        double lat = std::max(0.0, returned_at_ms.load() - cancel_at_ms);
        worst = std::max(worst, lat);
        std::cout << "PHASE_LATENCY memory trial=" << i << " target_probe=" << target
                  << " entered_at_cancel=" << entered_at_cancel << " latency_ms=" << lat
                  << std::endl;
        // A collect() that finished before the cancel landed returns the whole
        // curve; a cancelled one returns none. Never a truncated curve.
        ASSERT(fp.access_curve.empty() || fp.access_curve.size() == full.access_curve.size(),
               "a cancelled memory collect() must return no curve (or the complete one)");
        if (entered_at_cancel >= target && fp.access_curve.empty()) {
            ++mid_phase;
            ++mid_by_target[ti];
        }
    }
    std::cout << "PHASE_LATENCY memory mid_phase_cancels=" << mid_phase << " of " << trials
              << " (by target probe 1/4/8/last: " << mid_by_target[0] << "/" << mid_by_target[1]
              << "/" << mid_by_target[2] << "/" << mid_by_target[3] << ")" << std::endl;
    for (int ti = 0; ti < 4; ++ti)
        ASSERT(
            mid_by_target[ti] >= 1, "a memory cancel must land mid-phase at every targeted probe");
    std::cout << "PHASE_LATENCY memory max_ms=" << worst << " bound_ms=" << kCancelBoundMs
              << " uncancelled_total_ms=" << total_ms << std::endl;
    ASSERT(worst < kCancelBoundMs, "memory cancel must return within the bound");
}

TEST(dna_cancel_memory_collector_cancel_before_start_is_honoured) {
    digital_dna::MemoryFingerprintCollector m;
    m.request_cancel();
    auto t0 = SteadyClock::now();
    auto fp = m.collect();
    ASSERT(fp.access_curve.empty(), "a pre-cancelled collect() must return no curve");
    ASSERT(MsSince(t0) < kCancelBoundMs, "a pre-cancelled collect() must return at once");
}

TEST(dna_cancel_timing_collector_returns_promptly_and_discards) {
    // Cancel points are spread over the checkpoint phase and the VDF phase.
    // DNA_TIMING_ITERS (default 200000) sets the size; the node default is 1000000.
    const char* it_env = std::getenv("DNA_TIMING_ITERS");
    const uint64_t iters = it_env ? std::strtoull(it_env, nullptr, 10) : 200000;
    const digital_dna::TimingConfig tcfg{iters, 10000, 10000};
    std::array<uint8_t, 32> challenge{};
    challenge[0] = 7;
    digital_dna::TimingSignatureCollector base(tcfg);
    auto t_base = SteadyClock::now();
    auto full = base.collect(challenge);
    double total_ms = MsSince(t_base);
    ASSERT(!full.vdf_proof.empty(), "an uncancelled timing collect() must produce a VDF proof");
    {
        // Same values as before the change: the pre-change collect() called plain
        // vdf::compute(); its output and proof must equal the collector's.
        vdf::VDFConfig vcfg;
        vcfg.target_iterations = iters;
        auto plain = vdf::compute(challenge, iters, vcfg, nullptr);
        ASSERT(plain.output == full.vdf_output, "timing VDF output must match plain vdf::compute()");
        ASSERT(plain.proof == full.vdf_proof, "timing VDF proof must match plain vdf::compute()");
        std::cout << "TIMING_EQUALITY iterations=" << iters << " output_and_proof_match=1 proof_bytes="
                  << plain.proof.size() << std::endl;
    }

    // Phase-entry seam: each trial waits until collect() has ENTERED the target
    // phase (benchmark checkpoints, VDF squaring loop, VDF proof generation) and
    // only then requests the cancel. A trial counts as mid-phase for a target only
    // when the seam read the target both when the request was made and after the
    // join (so the cancel was requested inside that phase and collect() never left
    // it) AND the partial result was discarded.
    using TSC = digital_dna::TimingSignatureCollector;
    const int phases[] = {TSC::PHASE_CHECKPOINTS, TSC::PHASE_VDF_SQUARING, TSC::PHASE_VDF_PROOF};
    const char* phase_names[] = {"checkpoints", "vdf-squaring", "vdf-proof"};
    const int per_phase = std::max(2, CancelTrials() / 3);
    double worst = 0.0;
    int mid_by_phase[3] = {0, 0, 0};
    int total_trials = 0;
    for (int pi = 0; pi < 3; ++pi) {
        for (int j = 0; j < per_phase; ++j) {
            ++total_trials;
            // The benchmark phase is short at the VDF test size, so the checkpoint
            // target runs a 10x longer benchmark (cancelled before the VDF starts)
            // to stay reachable on a loaded host.
            const digital_dna::TimingConfig run_cfg{pi == 0 ? iters * 10 : iters, 10000, 10000};
            TSC tc(run_cfg);
            digital_dna::TimingSignature sig;
            std::atomic<double> returned_at_ms{-1.0};
            auto t0 = SteadyClock::now();
            std::thread t([&] {
                sig = tc.collect(challenge);
                returned_at_ms = MsSince(t0);
            });
            const bool entered = SpinUntil([&] { return tc.phase() >= phases[pi]; }, 120000.0);
            if (j > 0 && pi < 2)
                SleepMs(5.0 * j);  // a later point inside the same phase
            const int phase_at_cancel = tc.phase();
            double cancel_at_ms = MsSince(t0);
            tc.request_cancel();
            t.join();
            ASSERT(entered, "collect() must enter the target phase");
            double lat = std::max(0.0, returned_at_ms.load() - cancel_at_ms);
            worst = std::max(worst, lat);
            std::cout << "PHASE_LATENCY timing trial=" << total_trials - 1
                      << " phase=" << phase_names[pi] << " cancel_at_ms=" << cancel_at_ms
                      << " latency_ms=" << lat << std::endl;
            // The VDF may legitimately finish between the phase being read and the
            // cancel landing (fast host). Then the result is the COMPLETE proof; a
            // cancelled run must otherwise carry none. A partial proof is never acceptable.
            if (!sig.vdf_proof.empty() && pi > 0) {
                ASSERT(sig.vdf_proof == full.vdf_proof && sig.vdf_output == full.vdf_output,
                    "a cancelled timing collect() must carry no VDF proof (or the complete one)");
            }
            if (sig.vdf_proof.empty()) {
                // A cancelled collect() returns early: it must not report completion
                // or go on to derive metrics from the partial run.
                ASSERT(tc.get_progress() < 0.999,
                    "a cancelled timing collect() must not report completion");
                ASSERT(sig.checkpoint_intervals_us.empty(),
                    "a cancelled timing collect() must not derive metrics");
            }
            if (phase_at_cancel == phases[pi] && tc.phase() == phases[pi] && sig.vdf_proof.empty())
                ++mid_by_phase[pi];
        }
    }
    std::cout << "PHASE_LATENCY timing mid_phase_cancels="
              << (mid_by_phase[0] + mid_by_phase[1] + mid_by_phase[2]) << " of " << total_trials
              << " (checkpoints/vdf-squaring/vdf-proof: " << mid_by_phase[0] << "/"
              << mid_by_phase[1] << "/" << mid_by_phase[2] << ")" << std::endl;
    for (int pi = 0; pi < 3; ++pi)
        ASSERT(mid_by_phase[pi] >= 1,
            "a timing cancel must land mid-phase in each of: checkpoints, VDF squaring, VDF proof");
    std::cout << "PHASE_LATENCY timing max_ms=" << worst << " bound_ms=" << kCancelBoundMs
              << " uncancelled_total_ms=" << total_ms << std::endl;
    ASSERT(worst < kCancelBoundMs, "timing cancel must return within the bound");
}

TEST(dna_cancellable_vdf_matches_plain_vdf_and_verifies) {
    std::array<uint8_t, 32> challenge{};
    for (size_t i = 0; i < challenge.size(); ++i) challenge[i] = static_cast<uint8_t>(i * 7 + 1);
    for (uint64_t iters : {1ull, 17ull, 4096ull, 20000ull, 60001ull}) {
        vdf::VDFConfig vcfg;
        vcfg.target_iterations = iters;
        std::atomic<bool> no_cancel{false};
        auto plain = vdf::compute(challenge, iters, vcfg, nullptr);
        auto canc = vdf::compute_cancellable(challenge, iters, vcfg, &no_cancel);
        ASSERT(!canc.proof.empty(), "an uncancelled cancellable VDF must produce a proof");
        ASSERT(plain.output == canc.output, "cancellable VDF output must equal plain compute()");
        ASSERT(plain.proof == canc.proof, "cancellable VDF proof must equal plain compute()");
        ASSERT(vdf::verify(challenge, canc, vcfg), "cancellable VDF proof must verify");
        auto nullflag = vdf::compute_cancellable(challenge, iters, vcfg, nullptr);
        ASSERT(nullflag.proof == plain.proof, "a null cancel flag must behave as no cancel");
    }
    // A pre-set flag stops it before the first proof is produced.
    vdf::VDFConfig vcfg;
    vcfg.target_iterations = 60001;
    std::atomic<bool> cancelled{true};
    auto c = vdf::compute_cancellable(challenge, 60001, vcfg, &cancelled);
    ASSERT(c.proof.empty(), "a cancelled VDF must return an empty proof");
}

namespace {
// A loopback TCP listener that is never accept()ed: the kernel completes each
// connect() into its backlog and nothing ever answers, so a latency probe against
// it succeeds quickly and the sampling loop keeps running. This makes the latency
// cancel test independent of outside routing (no external address is contacted).
class SilentLoopbackListener {
public:
    explicit SilentLoopbackListener(int backlog = 128)
    {
#ifdef _WIN32
        s_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);  // Winsock is up for the whole run (main)
        const bool bad = (s_ == INVALID_SOCKET);
#else
        s_ = socket(AF_INET, SOCK_STREAM, 0);
        const bool bad = (s_ < 0);
#endif
        if (bad)
            return;
        sockaddr_in a;
        std::memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;  // ephemeral
        if (bind(s_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(s_, backlog) != 0)
            return;
#ifdef _WIN32
        int len = static_cast<int>(sizeof(a));
#else
        socklen_t len = sizeof(a);
#endif
        if (getsockname(s_, reinterpret_cast<sockaddr*>(&a), &len) == 0)
            port_ = ntohs(a.sin_port);
    }
    ~SilentLoopbackListener()
    {
#ifdef _WIN32
        if (s_ != INVALID_SOCKET)
            closesocket(s_);
#else
        if (s_ >= 0)
            close(s_);
#endif
    }
    SilentLoopbackListener(const SilentLoopbackListener&) = delete;
    SilentLoopbackListener& operator=(const SilentLoopbackListener&) = delete;
    uint16_t port() const { return port_; }

private:
#ifdef _WIN32
    SOCKET s_ = INVALID_SOCKET;
#else
    int s_ = -1;
#endif
    uint16_t port_ = 0;
};
} // namespace

TEST(dna_cancel_latency_collector_returns_promptly_and_discards) {
    const int trials = CancelTrials();
    double worst = 0.0;
    for (int i = 0; i < trials; ++i) {
        SilentLoopbackListener listener;
        ASSERT(listener.port() != 0, "the loopback listener must bind");
        digital_dna::LatencyFingerprintCollector lc;
        lc.set_samples_per_seed(1000);
        lc.set_timeout_ms(5000);
        digital_dna::SeedNode seed{"cancel-test", "127.0.0.1", listener.port()};
        digital_dna::LatencyStats stats;
        std::atomic<double> returned_at_ms{-1.0};
        auto t0 = SteadyClock::now();
        std::thread t([&] { stats = lc.measure_seed(seed); returned_at_ms = MsSince(t0); });
        SleepMs(30.0 + 40.0 * i);
        double cancel_at_ms = MsSince(t0);
        lc.request_cancel();
        t.join();
        double lat = std::max(0.0, returned_at_ms.load() - cancel_at_ms);
        worst = std::max(worst, lat);
        std::cout << "PHASE_LATENCY latency trial=" << i << " cancel_at_ms=" << cancel_at_ms
                  << " latency_ms=" << lat << std::endl;
        // Mid-phase: the loop had taken at least one sample before the cancel landed
        // (the first probe completes at once and the loop then sleeps 50 ms per
        // sample), and it stopped far short of its 1000 samples.
        ASSERT(stats.samples + stats.failures >= 1, "the cancel must land after the sampling loop started");
        ASSERT(stats.samples + stats.failures < 1000, "a cancelled measure_seed() must not run all its samples");
    }
    std::cout << "PHASE_LATENCY latency max_ms=" << worst << " bound_ms=" << kCancelBoundMs << std::endl;
    ASSERT(worst < kCancelBoundMs, "latency cancel must return within the bound");
}

namespace {
// Non-blocking loopback client sockets kept open, to fill a listener's accept backlog
// so that the NEXT connect stays pending (the kernel completes none of it). Closed on
// destruction, so every failure path releases them.
class BacklogFillers {
public:
    BacklogFillers() = default;
    ~BacklogFillers()
    {
        for (auto s : socks_) {
#ifdef _WIN32
            closesocket(s);
#else
            close(s);
#endif
        }
    }
    BacklogFillers(const BacklogFillers&) = delete;
    BacklogFillers& operator=(const BacklogFillers&) = delete;
    size_t count() const { return socks_.size(); }

    // Opens one more non-blocking connect to 127.0.0.1:port and keeps it. Returns
    // true when it stayed PENDING (not writable, no error) for wait_ms.
    bool add_and_check_pending(uint16_t port, int wait_ms)
    {
#ifdef _WIN32
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET)
            return false;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
#else
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0)
            return false;
        fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
#endif
        socks_.push_back(s);
#ifndef _WIN32
        if (s >= FD_SETSIZE)
            return false;  // select() cannot hold it; kept in socks_, so still closed
#endif
        sockaddr_in a;
        std::memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(port);
        connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a));  // completes, pends or fails; probed below
        fd_set wr, ex;
        FD_ZERO(&wr);
        FD_ZERO(&ex);
        FD_SET(s, &wr);
        FD_SET(s, &ex);
        timeval tv;
        tv.tv_sec = wait_ms / 1000;
        tv.tv_usec = (wait_ms % 1000) * 1000;
        const int n = select(static_cast<int>(s) + 1, nullptr, &wr, &ex, &tv);
        return n == 0;  // neither writable nor errored within wait_ms
    }

private:
#ifdef _WIN32
    std::vector<SOCKET> socks_;
#else
    std::vector<int> socks_;
#endif
};
} // namespace

// The existing latency cancel test probes a listener whose connects complete at once, so
// its cancel lands BETWEEN probes. This one parks the collector INSIDE a pending connect
// (backlog full, the SYN goes unanswered) and cancels there: only the cancel check in the
// connect-wait slice loop can return it promptly (the probe's own timeout is 5 s).
TEST(dna_cancel_latency_collector_cancels_inside_connect_wait) {
    // An attempt LANDS when the cancel arrives while the first probe is in its connect
    // wait: that probe returns -1 and is the one failure, and nothing completed. A
    // collector thread that only started after the 300 ms cancel breaks out before
    // probing (samples 0, failures 0); that attempt proves nothing, so it is retried
    // rather than counted as a pass.
    const int kAttempts = 3;
    int landed = 0;
    for (int attempt = 0; attempt < kAttempts && landed == 0; ++attempt) {
        SilentLoopbackListener listener(0);
        ASSERT(listener.port() != 0, "the loopback listener must bind");
        BacklogFillers fillers;
        bool pending = false;
        for (int i = 0; i < 32 && !pending; ++i)
            pending = fillers.add_and_check_pending(listener.port(), 200);
        ASSERT(pending,
            "could not fill the loopback listener backlog: no connect stayed pending after 32 fillers");

        digital_dna::LatencyFingerprintCollector lc;
        lc.set_samples_per_seed(1000);
        lc.set_timeout_ms(5000);
        digital_dna::SeedNode seed{"cancel-test", "127.0.0.1", listener.port()};
        digital_dna::LatencyStats stats;
        std::atomic<double> returned_at_ms{-1.0};
        auto t0 = SteadyClock::now();
        std::thread t([&] { stats = lc.measure_seed(seed); returned_at_ms = MsSince(t0); });
        SleepMs(300.0);
        const double cancel_at_ms = MsSince(t0);
        lc.request_cancel();
        t.join();
        const double lat = std::max(0.0, returned_at_ms.load() - cancel_at_ms);
        std::cout << "PHASE_LATENCY latency-connect-wait attempt=" << attempt
                  << " cancel_at_ms=" << cancel_at_ms << " latency_ms=" << lat
                  << " fillers=" << fillers.count() << " samples=" << stats.samples
                  << " failures=" << stats.failures << " bound_ms=" << kCancelBoundMs << std::endl;
        ASSERT(lat < kCancelBoundMs, "a cancel inside the connect wait must return within the bound");
        // A cancel that landed anywhere else (between probes, or after a probe
        // finished) would show samples > 0, a second failure, or a longer wait. The
        // result must be discarded: no measurement kept.
        ASSERT(stats.samples == 0, "no probe may have completed: the cancel landed inside the first connect wait");
        ASSERT(stats.failures <= 1, "at most the one cancelled probe may be counted");
        ASSERT(stats.measurements.empty(), "a cancelled measure_seed() must discard its measurements");
        if (stats.failures == 1)
            ++landed;
    }
    ASSERT(landed == 1, "the cancel must land inside a pending connect (the one cancelled probe) in one of the attempts");
}

TEST(dna_cancel_worker_stop_during_memory_phase_returns_promptly_and_stores_nothing) {
    std::array<uint8_t, 20> addr{};
    // Reference: an uncancelled memory collect(), to tell a complete stored
    // result from a truncated one.
    digital_dna::MemoryFingerprintCollector ref_collector;
    const size_t full_curve = ref_collector.collect().access_curve.size();
    ASSERT(full_curve > 0, "reference memory collect() must return a curve");
    // The stop is requested only after the worker's memory collector has ENTERED
    // the target probe (phase-entry seam), so it provably lands inside the phase.
    const uint32_t targets[] = {1, 6, 11, static_cast<uint32_t>(full_curve)};
    const int trials = std::max(std::min(CancelTrials(), 8), 4);
    double worst = 0.0;
    int mid_phase = 0;
    for (int i = 0; i < trials; ++i) {
        const uint32_t target = targets[i % 4];
        digital_dna::DigitalDNACollector c(addr, WorkerCancelConfig(/*memory=*/true));
        ASSERT(c.start_collection(), "start must succeed");
        ASSERT(SpinUntil([&] { return c.memory_probes_entered() >= target; }, 120000.0),
            "worker must enter the target memory probe");
        const uint32_t entered_at_stop = c.memory_probes_entered();
        auto t0 = SteadyClock::now();
        c.request_stop();
        c.stop_collection();        // joins the worker
        double lat = MsSince(t0);
        worst = std::max(worst, lat);
        std::cout << "PHASE_LATENCY worker-memory trial=" << i << " target_probe=" << target
                  << " entered_at_stop=" << entered_at_stop << " latency_ms=" << lat << std::endl;
        auto dna = c.get_dna();
        // A stop that lands after a fast host already finished the phase may
        // legitimately find a COMPLETE result stored; what must never be stored
        // is an empty or truncated one from a cancelled probe.
        ASSERT(!dna || !dna->memory ||
                   (dna->memory->access_curve.size() == full_curve && dna->memory->dram_latency_ns > 0.0),
               "a stopped memory phase must store no partial memory result");
        if (entered_at_stop >= target && (!dna || !dna->memory))
            ++mid_phase;
        ASSERT(!c.is_collecting(), "worker must be stopped");
    }
    std::cout << "PHASE_LATENCY worker-memory mid_phase_cancels=" << mid_phase << " of " << trials << std::endl;
    ASSERT(mid_phase >= 1, "at least one worker stop must land mid-memory-phase so the discard gate runs");
    std::cout << "PHASE_LATENCY worker-memory max_ms=" << worst << " bound_ms=" << kCancelBoundMs << std::endl;
    ASSERT(worst < kCancelBoundMs, "worker stop during the memory phase must join within the bound");
}

TEST(dna_cancel_worker_stop_during_timing_phase_returns_promptly_and_stores_nothing) {
    std::array<uint8_t, 20> addr{};
    using TSC = digital_dna::TimingSignatureCollector;
    const int phases[] = {TSC::PHASE_CHECKPOINTS, TSC::PHASE_VDF_SQUARING, TSC::PHASE_VDF_PROOF};
    const char* phase_names[] = {"checkpoints", "vdf-squaring", "vdf-proof"};
    // The stop is requested only after the worker's timing collector has ENTERED
    // the target phase (phase-entry seam). Mid-phase = the seam read the target
    // at the stop request and again after the join, and nothing was stored.
    double worst = 0.0;
    int mid_by_phase[3] = {0, 0, 0};
    int trial = 0;
    for (int pi = 0; pi < 3; ++pi) {
        for (int j = 0; j < 2; ++j, ++trial) {
            auto cfg = WorkerCancelConfig(/*memory=*/false);
            cfg.timing_iterations =
                pi == 0 ? 2000000 : 200000;  // long benchmark for the checkpoint target
            cfg.timing_checkpoint_interval = 10000;
            digital_dna::DigitalDNACollector c(addr, cfg);
            ASSERT(c.start_collection(), "start must succeed");
            ASSERT(SpinUntil([&] { return c.timing_phase() >= phases[pi]; }, 120000.0),
                "worker must enter the target timing phase");
            if (j > 0 && pi < 2)
                SleepMs(20.0 * j);
            const int phase_at_stop = c.timing_phase();
            auto t0 = SteadyClock::now();
            c.request_stop();
            c.stop_collection();
            double lat = MsSince(t0);
            worst = std::max(worst, lat);
            std::cout << "PHASE_LATENCY worker-timing trial=" << trial
                      << " phase=" << phase_names[pi] << " latency_ms=" << lat << std::endl;
            auto dna = c.get_dna();
            // A stop that lands after a descheduled test thread let the worker finish
            // the timing phase may legitimately find a COMPLETE result stored (every
            // checkpoint and a proof); what must never be stored is a partial one from a
            // cancelled collect (both cancel returns leave the proof empty).
            const size_t full_checkpoints = static_cast<size_t>(
                (cfg.timing_iterations + cfg.timing_checkpoint_interval - 1) / cfg.timing_checkpoint_interval);
            ASSERT(!dna || (!dna->timing.vdf_proof.empty() && dna->timing.checkpoints.size() == full_checkpoints),
                   "a stopped timing phase must store no partial timing result");
            ASSERT(!c.is_collecting(), "worker must be stopped");
            if (!dna && phase_at_stop == phases[pi] && c.timing_phase() == phases[pi])
                ++mid_by_phase[pi];
        }
    }
    std::cout << "PHASE_LATENCY worker-timing mid_phase_cancels="
              << (mid_by_phase[0] + mid_by_phase[1] + mid_by_phase[2]) << " of " << trial
              << " (checkpoints/vdf-squaring/vdf-proof: " << mid_by_phase[0] << "/"
              << mid_by_phase[1] << "/" << mid_by_phase[2] << ")" << std::endl;
    for (int pi = 0; pi < 3; ++pi)
        ASSERT(mid_by_phase[pi] >= 1,
            "a worker stop must land mid-phase in each of: checkpoints, VDF squaring, VDF proof");
    std::cout << "PHASE_LATENCY worker-timing max_ms=" << worst << " bound_ms=" << kCancelBoundMs << std::endl;
    ASSERT(worst < kCancelBoundMs, "worker stop during the timing phase must join within the bound");
}

TEST(dna_cancel_worker_stop_during_perspective_phase_returns_promptly) {
    std::array<uint8_t, 20> addr{};
    const int trials = std::min(CancelTrials(), 8);
    double worst = 0.0;
    for (int i = 0; i < trials; ++i) {
        digital_dna::DigitalDNACollector c(addr, WorkerCancelConfig(/*memory=*/false));
        ASSERT(c.start_collection(), "start must succeed");
        ASSERT(WaitPastTiming(c), "worker must reach the perspective phase");
        SleepMs(20.0 + 37.0 * i);
        auto t0 = SteadyClock::now();
        c.request_stop();
        c.stop_collection();
        double lat = MsSince(t0);
        worst = std::max(worst, lat);
        std::cout << "PHASE_LATENCY worker-perspective trial=" << i << " latency_ms=" << lat << std::endl;
        ASSERT(!c.is_collecting(), "worker must be stopped");
    }
    std::cout << "PHASE_LATENCY worker-perspective max_ms=" << worst << " bound_ms=" << kCancelBoundMs << std::endl;
    ASSERT(worst < kCancelBoundMs, "worker stop during the perspective phase must join within the bound");
}

// ---------------------------------------------------------------------------
// Result-field locking: readers run while the worker publishes its results.
// get_dna()/get_progress()/get_address_if_ready() are called by RPC and node
// threads mid-collection. Two reader threads hammer them through a full
// collection and across a restart. Run 1 is held until the worker has published
// its memory result (the worker assigns memory_result_ only after the memory
// collect() returns), so the readers provably overlap that publish and
// memory_seen counts the snapshots that carried it. Run 2 restarts the worker
// and stops it shortly after the timing phase, so readers also overlap the
// latency/timing/thermal reassignment of a restart; it does not wait for a
// second memory publish. The plain build proves the readers see consistent
// snapshots; a TSan build reports a race on any unguarded *_result_ field.
// ---------------------------------------------------------------------------

TEST(dna_collector_result_readers_vs_worker_and_restart_are_race_free) {
    std::array<uint8_t, 20> addr{};
    digital_dna::DigitalDNACollector c(addr, WorkerCancelConfig(/*memory=*/true));

    std::atomic<bool> readers_go{true};
    std::atomic<uint64_t> reads{0};
    std::atomic<uint64_t> snapshots{0};
    std::atomic<uint64_t> memory_seen{0};
    std::atomic<uint64_t> inconsistent{0};
    // Reference memory collect(), to know the full probe count of a memory phase.
    digital_dna::MemoryFingerprintCollector ref_collector;
    const size_t full_curve = ref_collector.collect().access_curve.size();
    ASSERT(full_curve > 0, "reference memory collect() must return a curve");
    auto reader = [&] {
        while (readers_go.load()) {
            const double p = c.get_progress();
            if (p < 0.0 || p > 1.0) ++inconsistent;
            const auto addr_ready = c.get_address_if_ready();
            const auto dna = c.get_dna();
            if (dna) {
                ++snapshots;
                if (dna->memory) ++memory_seen;
                // A published DNA always carries timing's derived thermal profile
                // (published together with timing) and a latency result.
                if (!dna->thermal || dna->latency.seed_stats.empty()) ++inconsistent;
            }
            // get_address_if_ready() may legitimately lead or trail get_dna() by one
            // publish between the two calls, but never contradict the address.
            if (addr_ready && *addr_ready != addr) ++inconsistent;
            ++reads;
            std::this_thread::yield();
        }
    };
    std::thread r1(reader);
    std::thread r2(reader);

    bool ok = true;
    // Run 1: hold until the worker has entered every memory probe and then published
    // memory_result_ (bounded), so the readers run across the memory publish.
    ok = ok && c.start_collection();
    ok = ok && WaitPastTiming(c);
    const uint32_t full_probes = static_cast<uint32_t>(full_curve);
    ok = ok && SpinUntil([&] { return c.memory_probes_entered() >= full_probes; }, 120000.0);
    ok = ok && SpinUntil([&] { auto d = c.get_dna(); return d && d->memory; }, 120000.0);
    SleepMs(200.0);
    // Run 2: restart (joins the first worker, then restarts the collection).
    ok = ok && c.start_collection();
    ok = ok && WaitPastTiming(c);
    SleepMs(1500.0);
    c.request_stop();
    c.stop_collection();

    readers_go = false;
    r1.join();
    r2.join();

    ASSERT(ok, "both runs must start, and run 1 must publish its memory result");
    ASSERT(!c.is_collecting(), "worker must be stopped");
    std::cout << "RESULT_READERS reads=" << reads.load() << " snapshots=" << snapshots.load()
              << " memory_seen=" << memory_seen.load()
              << " inconsistent=" << inconsistent.load() << std::endl;
    ASSERT(reads.load() > 0, "readers must have run");
    ASSERT(snapshots.load() > 0, "readers must have observed a published DNA");
    ASSERT(memory_seen.load() > 0, "readers must have overlapped the memory publish");
    ASSERT(inconsistent.load() == 0, "readers must only see consistent result snapshots");
}

// ---------------------------------------------------------------------------
// Source-scan arms (cannot be shown by a runtime test on x86).
// ---------------------------------------------------------------------------

namespace {
// Reads a repo file, trying the repo root and the usual out-of-tree offsets.
// Fails the test (never silently passes) if the file cannot be found.
std::string ReadRepoFile(const std::string& rel)
{
    for (const char* prefix : {"", "../", "../../"}) {
        std::ifstream in(std::string(prefix) + rel, std::ios::binary);
        if (in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            return ss.str();
        }
    }
    throw std::runtime_error("source-scan: cannot open " + rel);
}
std::vector<std::string> CodeLines(const std::string& text)
{
    std::vector<std::string> out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        auto c = line.find("//");
        if (c != std::string::npos)
            line.resize(c);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.pop_back();
        size_t b = line.find_first_not_of(" \t");
        out.push_back(b == std::string::npos ? std::string() : line.substr(b));
    }
    return out;
}
// Comment-stripped code with every run of spaces, tabs and line breaks collapsed to
// one space, so a declaration split or padded differently reads the same.
std::string FlatCode(const std::string& text)
{
    std::string flat;
    for (const std::string& line : CodeLines(text)) {
        for (char ch : line) {
            if (ch == ' ' || ch == '\t') {
                if (!flat.empty() && flat.back() != ' ')
                    flat += ' ';
            } else {
                flat += ch;
            }
        }
        if (!flat.empty() && flat.back() != ' ')
            flat += ' ';
    }
    return flat;
}
// True when FlatCode text holds `type name` as a declaration: a whole-identifier
// `name` whose preceding token is exactly `type` ("double progress_ = 0.0;",
// "volatile double progress_;"). "std::atomic<double> progress_" has the preceding
// token "std::atomic<double>", and "progress_rate_similarity" is another identifier.
bool HasPlainDecl(const std::string& flat, const std::string& type, const std::string& name)
{
    auto is_ident = [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_'; };
    size_t p = 0;
    while ((p = flat.find(name, p)) != std::string::npos) {
        const size_t e = p + name.size();
        const bool whole = (p == 0 || !is_ident(flat[p - 1])) && (e >= flat.size() || !is_ident(flat[e]));
        if (whole) {
            size_t te = p;
            while (te > 0 && flat[te - 1] == ' ')
                --te;
            size_t tb = te;
            while (tb > 0 && flat[tb - 1] != ' ')
                --tb;
            if (te - tb == type.size() && flat.compare(tb, te - tb, type) == 0)
                return true;
        }
        p = e;
    }
    return false;
}
}  // namespace

TEST(dna_cancel_flags_use_default_seq_cst_ordering_source_scan)
{
    // The worker's discard gate (`if (!collecting_) return;`) relies on "saw the
    // cancel => sees collecting_ == false", which needs sequentially consistent
    // operations on every cancel flag and on collecting_. A relaxed operation
    // would still pass every runtime test on x86, so scan the source instead: no
    // explicit memory order on any line that touches a DNA cancel flag, the
    // collecting_ / stop_latched_ flags, or the prover's cancel pointer.
    const char* files[] = {
        "src/digital_dna/memory_fingerprint.h",
        "src/digital_dna/memory_fingerprint.cpp",
        "src/digital_dna/latency_fingerprint.h",
        "src/digital_dna/latency_fingerprint.cpp",
        "src/digital_dna/timing_signature.h",
        "src/digital_dna/timing_signature.cpp",
        "src/digital_dna/digital_dna.h",
        "src/digital_dna/digital_dna.cpp",
        "src/vdf/chiavdf_cancel.cpp",
        "src/vdf/vdf.cpp",
    };
    int flag_ops_seen = 0;
    for (const char* f : files) {
        for (const std::string& line : CodeLines(ReadRepoFile(f))) {
            const bool touches_flag = line.find("cancel_") != std::string::npos ||
                line.find("cancelled(") != std::string::npos ||
                line.find("cancel->") != std::string::npos ||
                line.find("collecting_") != std::string::npos ||
                line.find("stop_latched_") != std::string::npos;
            if (!touches_flag)
                continue;
            if (line.find(".load(") != std::string::npos ||
                line.find(".store(") != std::string::npos ||
                line.find("->load(") != std::string::npos)
                ++flag_ops_seen;
            ASSERT(line.find("memory_order") == std::string::npos,
                "a DNA cancel/collecting flag must use the default (seq_cst) ordering");
        }
    }
    ASSERT(flag_ops_seen >= 8,
        "source-scan must actually see the cancel flag operations (non-vacuous)");

    // The timing collector's progress_ and collecting_ are written by collect()
    // and read by get_progress()/is_collecting() from other threads: they must be
    // std::atomic (a plain field there is a data race).
    {
        // The detector itself, on the forms a real edit takes (extra spaces, a tab, a
        // line break, a qualifier, = or brace initialiser) and on the near misses it
        // must not match. A detector that matched nothing would pass every header.
        ASSERT(HasPlainDecl(FlatCode("double progress_ = 0.0;"), "double", "progress_") &&
               HasPlainDecl(FlatCode("    double   progress_{0.0};"), "double", "progress_") &&
               HasPlainDecl(FlatCode("double\tprogress_;"), "double", "progress_") &&
               HasPlainDecl(FlatCode("double\n    progress_;"), "double", "progress_") &&
               HasPlainDecl(FlatCode("volatile double progress_;"), "double", "progress_") &&
               HasPlainDecl(FlatCode("mutable bool  collecting_ = false;"), "bool", "collecting_"),
            "source-scan detector must flag a plain declaration in every spacing");
        ASSERT(!HasPlainDecl(FlatCode("std::atomic<double> progress_{0.0};"), "double", "progress_") &&
               !HasPlainDecl(FlatCode("static double progress_rate_similarity(int);"), "double", "progress_") &&
               !HasPlainDecl(FlatCode("double get_progress() const { return progress_.load(); }"), "double", "progress_") &&
               !HasPlainDecl(FlatCode("// double progress_ = 0.0;"), "double", "progress_") &&
               !HasPlainDecl(FlatCode("std::atomic<bool> collecting_{false};"), "bool", "collecting_"),
            "source-scan detector must not flag an atomic, a longer identifier, a use or a comment");

        const std::string hdr = FlatCode(ReadRepoFile("src/digital_dna/timing_signature.h"));
        ASSERT(hdr.find("std::atomic<double> progress_") != std::string::npos,
            "TimingSignatureCollector::progress_ must be std::atomic<double>");
        ASSERT(hdr.find("std::atomic<bool> collecting_") != std::string::npos,
            "TimingSignatureCollector::collecting_ must be std::atomic<bool>");
        ASSERT(!HasPlainDecl(hdr, "double", "progress_"), "no plain double progress_ field in timing_signature.h");
        ASSERT(!HasPlainDecl(hdr, "bool", "collecting_"), "no plain bool collecting_ field in timing_signature.h");
        const std::string dh = FlatCode(ReadRepoFile("src/digital_dna/digital_dna.h"));
        ASSERT(dh.find("std::atomic<bool> collecting_") != std::string::npos,
            "DigitalDNACollector::collecting_ must be std::atomic<bool>");
        ASSERT(!HasPlainDecl(dh, "bool", "collecting_"), "no plain bool collecting_ field in digital_dna.h");
    }
}

TEST(dna_prover_parameter_block_matches_vendored_prove_slow_source_scan)
{
    // ProveSlowCancellable() must keep the vendored ProveSlow()'s parameter setup
    // verbatim, including its clamp of k and l to >= 1 (no extra clamp, none removed).
    auto block = [](const std::string& text) {
        std::vector<std::string> lines = CodeLines(text), out;
        size_t i = 0;
        while (i < lines.size() &&
            lines[i].find("ApproximateParameters(num_iterations, l, k);") == std::string::npos)
            ++i;
        if (i >= lines.size())
            throw std::runtime_error("parameter block start not found");
        for (; i < lines.size(); ++i) {
            out.push_back(lines[i]);
            if (lines[i].find("int const kl = k * l;") != std::string::npos)
                return out;
        }
        throw std::runtime_error("parameter block end not found");
    };
    auto vendored = block(ReadRepoFile("depends/chiavdf/src/prover_slow.h"));
    auto ours = block(ReadRepoFile("src/vdf/chiavdf_cancel.cpp"));
    ASSERT(vendored.size() >= 4, "vendored parameter block must contain the clamp lines");
    ASSERT(vendored == ours,
        "the cancellable prover's k/l setup must equal the vendored ProveSlow()'s");
}

TEST(drop_log_throttle_bound_is_hard_and_throttles_per_peer)
{
    using digital_dna::DropLogThrottle;
    DropLogThrottle t;
    const uint64_t T0 = 1000000;
    ASSERT(t.should_log(1, T0), "first drop from a peer is logged");
    ASSERT(!t.should_log(1, T0 + 59), "a second drop within 60 s is not logged");
    ASSERT(t.should_log(1, T0 + 60), "a drop 60 s later is logged again");

    // Fill the map with peers all inside their 60 s window: the bound must hold.
    DropLogThrottle full;
    for (int i = 0; i < (int)DropLogThrottle::MAX_ENTRIES; ++i)
        ASSERT(full.should_log(i, T0), "entries below the bound are tracked");
    ASSERT_EQ(full.size(), DropLogThrottle::MAX_ENTRIES, "map is at the bound");
    ASSERT(!full.should_log(100000, T0 + 1), "a new peer is not tracked while the map is full");
    ASSERT_EQ(full.size(), DropLogThrottle::MAX_ENTRIES, "the map did not grow past the bound");

    // Once the entries expire, the purge makes room and a new peer is tracked again.
    ASSERT(full.should_log(100000, T0 + 61), "after expiry the purge frees room");
    ASSERT(full.size() <= DropLogThrottle::MAX_ENTRIES, "still within the bound");
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

#ifdef _WIN32
namespace {
// Winsock for the whole run, as the node process starts it at startup: the latency
// collector does no WSAStartup of its own (latency_fingerprint.cpp:28-31), so no
// test's result may depend on whether an earlier test happened to start it.
struct WinsockScope {
    bool ok = false;
    WinsockScope() { WSADATA w; ok = (WSAStartup(MAKEWORD(2, 2), &w) == 0); }
    ~WinsockScope() { if (ok) WSACleanup(); }
    WinsockScope(const WinsockScope&) = delete;
    WinsockScope& operator=(const WinsockScope&) = delete;
};
} // namespace
#endif

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a.rfind("--only=", 0) == 0) g_only_case = a.substr(7);
        else {
            std::cout << RED_ << "unknown argument: " << a << RESET_ << std::endl;
            return 2;
        }
    }
#ifdef _WIN32
    WinsockScope winsock;
    if (!winsock.ok) {
        std::cout << RED_ << "WSAStartup failed" << RESET_ << std::endl;
        return 1;
    }
#endif
    std::cout << "\n" << YELLOW_ << "=== DNA Propagation Phase 1 + 1.1 + 1.5 Tests ===" << RESET_ << "\n" << std::endl;

    test_append_sample_unregistered_registers_wrapper();
    test_append_sample_enriches_and_archives_wrapper();
    test_append_sample_rejects_dimension_loss_wrapper();
    test_append_sample_same_dim_value_change_accepted_wrapper();
    test_history_capped_at_max_per_mik_wrapper();

    test_rate_limiter_peer_bucket_burst_then_refill_wrapper();
    test_rate_limiter_per_mik_global_wrapper();
    test_rate_limiter_per_mik_per_peer_wrapper();
    test_rate_limiter_reject_leaves_state_unchanged_wrapper();

    // Phase 1.1 merge-fill tests
    test_merge_fill_fills_missing_dimension_wrapper();
    test_merge_fill_no_gap_returns_existing_with_zero_filled_wrapper();
    test_merge_fill_preserves_existing_values_on_conflict_wrapper();
    test_merge_fill_multiple_missing_dims_wrapper();
    test_merge_fill_then_append_sample_succeeds_with_dim_loss_guard_wrapper();
    test_merge_fill_perspective_dim_is_fillable_wrapper();

    test_dna_collector_start_after_request_stop_is_refused_wrapper();
    test_dna_collector_stop_collection_then_restart_still_allowed_wrapper();
    test_dna_collector_concurrent_start_and_request_stop_never_leaves_running_worker_wrapper();
    test_dna_cancel_memory_collector_returns_promptly_and_discards_wrapper();
    test_dna_cancel_memory_collector_cancel_before_start_is_honoured_wrapper();
    test_dna_cancel_timing_collector_returns_promptly_and_discards_wrapper();
    test_dna_cancellable_vdf_matches_plain_vdf_and_verifies_wrapper();
    test_dna_cancel_latency_collector_returns_promptly_and_discards_wrapper();
    test_dna_cancel_latency_collector_cancels_inside_connect_wait_wrapper();
    test_dna_cancel_worker_stop_during_memory_phase_returns_promptly_and_stores_nothing_wrapper();
    test_dna_cancel_worker_stop_during_timing_phase_returns_promptly_and_stores_nothing_wrapper();
    test_dna_cancel_worker_stop_during_perspective_phase_returns_promptly_wrapper();
    test_dna_collector_result_readers_vs_worker_and_restart_are_race_free_wrapper();
    test_dna_cancel_flags_use_default_seq_cst_ordering_source_scan_wrapper();
    test_dna_prover_parameter_block_matches_vendored_prove_slow_source_scan_wrapper();
    test_drop_log_throttle_bound_is_hard_and_throttles_per_peer_wrapper();

    // Phase 1.2 discovery source tests
    test_discovery_source_dil_empty_cooldown_tracker_returns_registry_miks_wrapper();
    test_discovery_source_union_dedupes_overlap_wrapper();
    test_dna_registry_db_get_all_miks_returns_stored_miks_wrapper();

    // Phase 1.5 envelope tests
    test_envelope_sign_verify_roundtrip_wrapper();
    test_envelope_verify_rejects_tampered_signature_wrapper();
    test_envelope_verify_rejects_tampered_dna_data_wrapper();
    test_envelope_verify_rejects_wrong_mik_wrapper();

    test_envelope_tryparse_empty_returns_none_wrapper();
    test_envelope_tryparse_unknown_magic_is_silent_ignore_wrapper();
    test_envelope_tryparse_truncated_magic_is_malformed_wrapper();
    test_envelope_tryparse_truncated_timestamp_wrapper();
    test_envelope_tryparse_truncated_nonce_wrapper();
    test_envelope_tryparse_truncated_sig_len_wrapper();
    test_envelope_tryparse_siglen_zero_is_malformed_wrapper();
    test_envelope_tryparse_wrong_sig_len_wrapper();
    test_envelope_tryparse_sig_len_gt_remaining_wrapper();
    test_envelope_tryparse_trailing_bytes_after_sig_wrapper();
    test_envelope_tryparse_duplicate_magic_wrapper();
    test_envelope_tryparse_valid_roundtrip_via_towire_wrapper();

    // Phase 1.5 replay cache tests
    test_replay_cache_not_seen_before_record_wrapper();
    test_replay_cache_seen_after_record_wrapper();
    test_replay_cache_expires_after_ttl_wrapper();

    // Phase 1.5 staged rate-limiter API tests
    test_staged_consume_peer_bucket_caps_at_burst_wrapper();
    test_staged_peer_bucket_refills_over_time_wrapper();
    test_staged_check_mik_limits_is_non_mutating_wrapper();
    test_staged_commit_mik_limits_persists_wrapper();
    test_staged_allow_still_works_for_phase_1_callers_wrapper();

    // Phase 1.5 follow-up: wire-format and parser harness tests
    test_create_dnaires_version_gate_emits_no_trailer_for_old_peer_wrapper();
    test_create_dnaires_version_gate_emits_trailer_for_new_peer_wrapper();
    test_create_dnaires_no_envelope_never_emits_trailer_wrapper();
    test_process_dnaires_unsigned_no_trailer_invokes_handler_no_penalty_wrapper();
    test_process_dnaires_unknown_magic_silent_ignore_no_penalty_wrapper();
    test_process_dnaires_signed_roundtrip_populates_envelope_wrapper();
    test_process_dnaires_malformed_smp1_misbehaviour_no_handler_invocation_wrapper();

    std::cout << "\n" << YELLOW_ << "=== Results ===" << RESET_ << std::endl;
    std::cout << GREEN_ << "Passed: " << g_tests_passed << RESET_ << std::endl;
    if (g_tests_failed > 0) {
        std::cout << RED_ << "Failed: " << g_tests_failed << RESET_ << std::endl;
        return 1;
    }
    if (!g_only_case.empty()) {
        // A name that selects nothing must fail, never pass silently.
        if (g_tests_selected == 0) {
            std::cout << RED_ << "--only=" << g_only_case << " selected no test case" << RESET_ << std::endl;
            return 1;
        }
        std::cout << "DNA_PROPAGATION_SELECTED_PASSED: " << g_tests_selected
                  << " case(s) selected and passed" << std::endl;
    }
    return 0;
}
