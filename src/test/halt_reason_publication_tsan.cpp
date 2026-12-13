// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// ACTIVATION-HALT-INVISIBLE-TO-RPC, red-team M4 (2026-09-18): the halt-reason
// PUBLICATION PROTOCOL, made falsifiable.
//
// WHAT IS UNDER TEST (chain.cpp HaltActivation / chain.h GetActivationHalt):
//   writer:  claimed.exchange(true) picks ONE writer
//            -> writes m_activation_halt_reason (a plain std::string)
//            -> m_activation_halted.store(true, memory_order_release)
//   reader:  m_activation_halted.load(memory_order_acquire) == true
//            -> copies the string
// The release/acquire pair is the ONLY thing that makes the string read safe.
// Every other test in the tree reads after both writes on the same thread,
// so hoisting the latch above the string write, or downgrading either
// ordering to relaxed, leaves the whole roster green. This harness exists so
// that mutation is killed by SOMETHING.
//
// THE OBSERVABLE IS THE SANITIZER REPORT, not the exit code. Run under TSan:
//   make TSAN=1 -j8 halt_reason_publication_tsan          (Linux / WSL)
//   setarch $(uname -m) -R ./halt_reason_publication_tsan  (ASLR off, or TSan
//                                                           aborts before main)
// Correct ordering: 0 "data race" reports, exit 0.
// Positive control (documented in the fold commit): move the latch store above
// the string write in HaltActivation -> TSan reports a data race on
// m_activation_halt_reason on the first round. A plain (non-TSan) build of
// this binary exits 0 on that mutant except by luck, which is why it is NOT
// rostered in scripts/run_test_suites.sh (see check_roster_completeness.sh).
//
// SHAPE. Per round: two WRITER threads race HaltActivation with DISTINCT
// causes (so the claim is actually contested, not ceremonially), one READER
// thread spins on GetActivationHalt until the latch is visible and asserts
// halted ==> reason is non-empty AND is exactly one of the two causes (never
// torn, never empty, never a mix). All three are joined, THEN the main thread
// calls ClearUTXORebuildFlag for the next round. The clear runs in a quiescent
// window on purpose: its reader race is documented and test-only (chain.h),
// and a clear concurrent with the reader would make TSan report on the
// HEALTHY tree, leaving the control unable to discriminate. Thread join gives
// the happens-before edge, so the clear is exercised (the claim must reset
// or round 2 never halts) without ever racing anything.
//
// WHAT TSAN CAN AND CANNOT SEE HERE (measured 2026-09-18, standalone control
// in the fold commit): libstdc++'s std::string members are NOT instrumented
// (extern template, out of line in libstdc++.so), so the sanitizer observes
// the string only through the memcpy INTERCEPTOR -- i.e. only when the reader
// copies a NON-EMPTY buffer. A reader that lands in the mutant's window sees
// length 0, does no memcpy, and is invisible. So after its first read (the
// assertion) the reader RE-READS until the reason is non-empty: in the
// correct tree that is the same happens-before-ordered read; in the hoisted
// mutant it is a memcpy read unordered against the writer's memcpy write,
// which TSan reports on the first such round. The first version of this
// harness exited at round 0 on the assertion and TSan printed nothing
// (EXIT=1, 0 reports): a control the sanitizer could not see.
// (-D_GLIBCXX_EXTERN_TEMPLATE=0 was measured too: it makes TSan blinder, not
// sharper -- 0 reports on the standalone hoisted control.)
//
// EXIT CODES: 0 = every round observed a correctly published halt;
//             1 = a PROPERTY assertion failed (torn / empty / foreign reason,
//                 or changed-after-publication). These are counted per round
//                 and DEFERRED: all rounds still run so the sanitizer sees
//                 every interleaving, and the verdict is given at the end.
//                 Two STRUCTURAL guards also return 1 immediately, aborting
//                 the remaining rounds: "not halted after both writers
//                 returned" and "still halted after clear" -- those mean the
//                 harness's own round protocol broke, not the property;
//             3 = reachability guard: the reader never saw a halt in some
//                 round (returns immediately), or over the whole run one
//                 writer never won the claim -- the harness did no work and
//                 must not read as a pass. (Review R3-3: an earlier
//                 version of this paragraph claimed every exit-1 path ran
//                 all rounds; only the property failures do.)

#include <consensus/chain.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

namespace {

constexpr int kRounds = 400;
constexpr auto kReaderTimeout = std::chrono::seconds(10);
constexpr auto kExposureBudget = std::chrono::milliseconds(20);

int RunProbe()
{
    CChainState cs;

    std::atomic<int> wins_a{0};
    std::atomic<int> wins_b{0};
    std::atomic<int> observed{0};
    std::atomic<int> failed_rounds{0};
    std::atomic<bool> timed_out{false};

    for (int round = 0; round < kRounds; ++round) {
        // Distinct per-round causes so a stale reason from the previous round
        // (a claim that did not reset, a string that did not clear) is
        // detectable, not just a wrong-but-plausible string.
        const std::string cause_a = "probe writer A round " + std::to_string(round);
        const std::string cause_b = "probe writer B round " + std::to_string(round);
        const int height = round;

        // The reader starts FIRST and spins, so it is already polling the
        // latch when the writers race -- the interleaving the protocol exists
        // to make safe.
        std::thread reader([&] {
            const auto deadline = std::chrono::steady_clock::now() + kReaderTimeout;
            std::string reason;
            while (!cs.GetActivationHalt(reason)) {
                if (std::chrono::steady_clock::now() > deadline) {
                    timed_out.store(true);
                    return;  // counted as unobserved below
                }
                std::this_thread::yield();
            }
            bool round_failed = false;
            // THE PROPERTY. halted ==> complete, non-empty, exactly one of the
            // two causes with its height. Anything else is a torn or unordered
            // read of the string.
            const std::string want_a = cause_a + " at height " + std::to_string(height);
            const std::string want_b = cause_b + " at height " + std::to_string(height);
            if (reason.empty()) {
                std::fprintf(stderr, "FAIL round %d: halted with EMPTY reason\n", round);
                round_failed = true;
            } else if (reason != want_a && reason != want_b) {
                std::fprintf(stderr, "FAIL round %d: halted with foreign/torn reason '%s'\n",
                             round, reason.c_str());
                round_failed = true;
            }
            // SANITIZER EXPOSURE + latch stability. Re-read until non-empty
            // (bounded). Correct tree: identical to the first read, ordered by
            // the acquire. Mutant: a memcpy read of a buffer the writer is
            // still writing, which is the access TSan can see.
            const auto exposure_deadline = std::chrono::steady_clock::now() + kExposureBudget;
            std::string again;
            do {
                (void)cs.GetActivationHalt(again);
                if (!again.empty()) break;
                std::this_thread::yield();
            } while (std::chrono::steady_clock::now() < exposure_deadline);
            if (again != reason) {
                std::fprintf(stderr, "FAIL round %d: reason CHANGED after publication ('%s' -> '%s')\n",
                             round, reason.c_str(), again.c_str());
                round_failed = true;
            }
            if (round_failed) failed_rounds.fetch_add(1);
            observed.fetch_add(1);
        });

        // START GATE. Without it, thread-spawn order decides the claim and
        // the writer spawned first wins every round (measured under TSan:
        // wins_a=400 wins_b=0, which tripped the contested-claim guard). Both
        // writers spin on `go` and are released together by the main thread
        // once both exist, so the claim exchange is actually raced.
        std::atomic<bool> go{false};
        auto gated = [&](const std::string& cause) {
            while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
            cs.HaltActivation(cause.c_str(), height);
        };
        std::thread writer_a([&] { gated(cause_a); });
        std::thread writer_b([&] { gated(cause_b); });
        go.store(true, std::memory_order_release);

        writer_a.join();
        writer_b.join();
        reader.join();

        if (timed_out.load()) {
            std::fprintf(stderr, "UNREACHED: reader never saw a halt in round %d -- harness broken, "
                                 "not a protocol verdict\n", round);
            return 3;
        }

        // Which writer won the claim? (Read after join: happens-before via the
        // joins, no race.) Both must win at least once over the run, or the
        // claim was never actually contested.
        std::string final_reason;
        if (!cs.GetActivationHalt(final_reason)) {
            std::fprintf(stderr, "FAIL round %d: not halted after both writers returned\n", round);
            return 1;
        }
        if (final_reason.rfind(cause_a, 0) == 0) wins_a.fetch_add(1);
        else if (final_reason.rfind(cause_b, 0) == 0) wins_b.fetch_add(1);

        // Quiescent clear (all three threads joined): exercises the claim
        // reset without racing a reader. If the claim did not reset, the next
        // round's reader times out and the guard below fails.
        cs.ClearUTXORebuildFlag();
        if (cs.IsActivationHalted()) {
            std::fprintf(stderr, "FAIL round %d: still halted after clear\n", round);
            return 1;
        }
    }

    std::printf("halt_reason_publication_tsan: rounds=%d observed=%d failed_rounds=%d wins_a=%d wins_b=%d\n",
                kRounds, observed.load(), failed_rounds.load(), wins_a.load(), wins_b.load());

    // REACHABILITY GUARD. Silence must not read as a pass.
    if (observed.load() != kRounds) {
        std::fprintf(stderr, "UNREACHED: reader observed %d of %d halts -- harness did no work\n",
                     observed.load(), kRounds);
        return 3;
    }
    if (wins_a.load() == 0 || wins_b.load() == 0) {
        std::fprintf(stderr, "UNREACHED: one writer never won the claim (a=%d b=%d) -- the claim "
                             "was not contested, the protocol was not exercised\n",
                     wins_a.load(), wins_b.load());
        return 3;
    }
    if (failed_rounds.load() != 0) {
        std::fprintf(stderr, "FAIL: %d of %d rounds observed an incompletely published reason\n",
                     failed_rounds.load(), kRounds);
        return 1;
    }
    std::printf("halt_reason_publication_tsan: PASS (every halt published a complete reason; "
                "check stderr for ThreadSanitizer reports -- 0 expected)\n");
    return 0;
}

}  // namespace

int main()
{
    return RunProbe();
}
