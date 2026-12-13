// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// ForkCandidate::GetExpectedHashAtHeight against UpdateExpectedHash, under ThreadSanitizer.
//
// THE CLAIM UNDER TEST. The block-processing thread rewrites a candidate's expected hash
// (UpdateExpectedHash, block_processing.cpp) while the Tick thread reads it through
// CIbdCoordinator::FetchHashAtHeight (the stale-entry clear and the request loop). Both methods take the
// fork stage mutex, so a read is never concurrent with a write: TSan reports 0 data races.
//
// ARM (one process, selected by argv):
//   race   One writer thread alternates the expected hash at one height between two values through
//          UpdateExpectedHash; two reader threads call GetExpectedHashAtHeight at that height and at an
//          untouched one. EXPECT: every read returns one of the two values (never a torn or foreign hash),
//          the reach counters are full, and TSan reports 0 data races. With the lock removed from
//          GetExpectedHashAtHeight (the mutation arm in docs/mutations) TSan reports a data race naming it.
//
// The sanitizer's ability to see this class of race is shown by the driver's canary (scripts/
// run_fork_candidate_expected_hash_tsan.sh): two threads ++ one plain int, built with and without TSan.
//
// Run under:  setarch $(uname -m) -R   (ASLR, else TSan aborts before main)

#include <node/fork_candidate.h>
#include <node/fork_stage_mutex.h>
#include <uint256.h>

#include <atomic>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <thread>

namespace {

const int kRounds = 20000;

// Every byte of the value depends on the tag, and two different tags differ in EVERY byte (the per-byte step is
// constant, so H(x)[i] - H(y)[i] == x - y for each i). A torn read of two values then shows as a mixed value that
// equals neither, whichever byte the tear falls on.
uint256 H(uint8_t tag) {
    uint256 h;
    for (int i = 0; i < 32; ++i) h.data[i] = static_cast<uint8_t>(tag + 37 * i + 11);
    return h;
}

// True when x and y differ in every one of the 32 bytes.
bool DifferEverywhere(const uint256& x, const uint256& y) {
    for (int i = 0; i < 32; ++i) {
        if (x.data[i] == y.data[i]) return false;
    }
    return true;
}

std::atomic<int> g_writes{0};
std::atomic<int> g_reads{0};
std::atomic<int> g_bad{0};
std::atomic<int> g_ready{0};
std::atomic<bool> g_go{false};

void WaitForGo() {
    g_ready.fetch_add(1);
    while (!g_go.load()) std::this_thread::yield();
}

} // namespace

int main(int argc, char** argv) {
    const std::string arm = argc > 1 ? argv[1] : "race";
    if (arm != "race") {
        std::cerr << "[fork-candidate-tsan] unknown arm " << arm << "\n";
        return 2;
    }

    ForkStageMutex stage;
    std::map<int32_t, uint256> expected;
    for (int32_t ht = 1; ht <= 4; ++ht) expected[ht] = H(static_cast<uint8_t>(ht));
    ForkCandidate fc(stage, H(0xF0), /*forkPointHeight=*/0, /*expectedTipHeight=*/4, expected);
    if (!fc.HasExpectedHashes()) {
        std::cerr << "[fork-candidate-tsan] HARNESS DEFECT: the candidate dropped its map\n";
        return 3;
    }
    const uint256 a = H(0xA1), b = H(0xB2), untouched = H(3);
    if (!DifferEverywhere(a, b) || !DifferEverywhere(a, H(2)) || !DifferEverywhere(b, H(2))) {
        std::cerr << "[fork-candidate-tsan] HARNESS DEFECT: the test values do not differ in every byte\n";
        return 3;
    }

    std::thread writer([&] {
        WaitForGo();
        for (int i = 0; i < kRounds; ++i) {
            fc.UpdateExpectedHash(2, (i & 1) ? a : b);
            g_writes.fetch_add(1);
        }
    });
    auto reader = [&] {
        WaitForGo();
        for (int i = 0; i < kRounds; ++i) {
            const uint256 v = fc.GetExpectedHashAtHeight(2);
            if (!(v == a || v == b || v == H(2))) g_bad.fetch_add(1);
            if (!(fc.GetExpectedHashAtHeight(3) == untouched)) g_bad.fetch_add(1);
            g_reads.fetch_add(1);
        }
    };
    std::thread r1(reader), r2(reader);
    while (g_ready.load() < 3) std::this_thread::yield();
    g_go.store(true);
    writer.join();
    r1.join();
    r2.join();

    std::cout << "[fork-candidate-tsan] REACH writes=" << g_writes.load() << " reads=" << g_reads.load()
              << " bad=" << g_bad.load() << std::endl;
    return (g_writes.load() == kRounds && g_reads.load() == 2 * kRounds && g_bad.load() == 0) ? 0 : 3;
}
