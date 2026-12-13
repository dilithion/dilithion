// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// NETH-4 fold R3 (design 5.4) -- the fork stage lock <-> cs_main ORDER, made to
// say itself to an instrument.
//
// THE CLAIM UNDER TEST. One recursive mutex (ForkManager::StageMutex()) guards
// all fork state. cs_main is a LEAF under it: PassesWorkGate takes
// CChainState::MainLockGuard inside the stage region (fork_manager.cpp), and
// nothing under cs_main takes the stage lock. The claim "nothing under cs_main
// takes the stage lock" was established by a census (design 1.3); this harness
// is the machine check of the same fact, with a control that proves the
// sanitizer can see this exact pair.
//
// ARMS (one PROCESS each, selected by argv: TSan's lock graph is process-global,
// so the control must never share a process with the clean arm):
//
//   forward           Thread A holds the stage lock and runs the REAL
//                     ForkManager::PassesWorkGate (stage -> cs_main edge, taken
//                     inside the function), thread B runs fork->IsTimedOut() (stage
//                     lock only), thread C takes cs_main alone. EXPECT: 0
//                     lock-order-inversion reports, 0 data races.
//   deadlock-control  (fold R6, item 13) two threads take two std::mutex in opposite orders behind a
//                     barrier, so they DEADLOCK. The watchdog must end the process with rc 97 and the line
//                     "DEADLOCK-WATCHDOG". It proves the watchdog bites; without it a clean-arm hang (e.g.
//                     mutant M-R5r, SetHeaderForkPending taking the stage lock) would be caught only by the
//                     runner's timeout kill (rc 137) or by TSan's report, which appeared in 1 run of 5.
//   inverted-control  Phase 1 reproduces the forward edge (stage -> cs_main).
//                     Phase 2, on a thread that runs only after phase 1 has
//                     finished (so the process cannot deadlock), takes cs_main
//                     and THEN the stage lock: the REVERSE edge, created in this
//                     binary only. EXPECT: one lock-order-inversion report that
//                     names a CChainState mutex and a ForkManager mutex. Without
//                     this arm a clean forward arm is vacuous.
//
// Run each under:  setarch $(uname -m) -R   (ASLR, else TSan aborts before main)
// Driver:          scripts/run_fork_stage_lock_order_tsan.sh
//
// HONESTY NOTE. PassesWorkGate on a block whose parent is not in the index
// returns false AFTER it has taken and released cs_main; the edge exists the
// moment the lock is taken, so a no-parent block exercises the same
// stage -> cs_main acquisition as a full gate. The forward arm asserts, before
// it starts, that ValidatePoW's legacy check passes for the block (so the call
// reaches the cs_main section), and prints the gate-call count as a reach
// counter. TSan results are NOT claimed by whoever builds this on Windows.

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <node/fork_manager.h>
#include <primitives/block.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <mutex>
#include <thread>

extern CChainState g_chainstate;

namespace {

const int kRounds = 300;

std::atomic<int> g_gate_calls{0};      // thread A: PassesWorkGate invocations completed
std::atomic<int> g_timeout_calls{0};   // thread B: IsTimedOut invocations completed
std::atomic<int> g_main_only{0};       // thread C: cs_main-only acquisitions
std::atomic<int> g_inverted{0};        // thread X (control): cs_main -> stage acquisitions
std::atomic<int> g_hdr_signal{0};      // C-19: SetHeaderForkPending calls completed (under the cs_headers stand-in)
std::atomic<int> g_stage_hdr{0};       // C-19: stage -> cs_headers acquisitions
std::atomic<int> g_hdr_inverted{0};    // C-19 control: cs_headers -> stage acquisitions
std::atomic<int> g_tip_calls{0};       // A-1: OnTipAdvanced calls completed
std::atomic<int> g_transitions{0};     // A-1: Create/Cancel/Reset rounds completed
std::mutex g_headers_standin;          // stands for HeadersManager::cs_headers (a plain std::mutex in production)
std::atomic<bool> g_go{false};
std::atomic<int> g_ready{0};

void WaitForGo()
{
    g_ready.fetch_add(1);
    while (!g_go.load()) std::this_thread::yield();
}

// Fold R6 (item 13). Every arm runs under a deadlock watchdog: if the arm has not finished within `secs`, the
// process names the arm and exits with kDeadlockRc. A genuine deadlock is then a deterministic, attributable
// failure (rc 97) and does not depend on whether TSan happened to print its report before the threads blocked.
constexpr int kDeadlockRc = 97;

void StartWatchdog(const std::string& arm, int secs)
{
    std::thread([arm, secs] {
        std::this_thread::sleep_for(std::chrono::seconds(secs));
        std::cerr << "[fork-stage-tsan] DEADLOCK-WATCHDOG: arm '" << arm << "' did not finish within " << secs
                  << "s; exiting with rc " << kDeadlockRc << std::endl;
        std::cerr.flush();
        std::_Exit(kDeadlockRc);
    }).detach();
}

uint256 TinyHash()
{
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = 1;
    return h;
}

CBlock WorkBlock(uint32_t nBits)
{
    CBlock b;
    b.nVersion = 1;                       // legacy (non-VDF): ValidatePoW is CheckProofOfWork
    std::memset(b.hashPrevBlock.data, 0x5a, 32);   // a parent that is not in the index
    b.nTime = 1700000000;
    b.nBits = nBits;
    b.nNonce = 7;
    return b;
}

// The stage -> cs_main edge, exactly as PHASE 1.5 takes it: stage lock held,
// the real PassesWorkGate called inside.
void ForwardOnce(ForkManager& fm, const CBlock& blk, const uint256& h)
{
    StageGuard stage(fm.StageMutex());
    (void)fm.PassesWorkGate(blk, h, 1);
}

}  // namespace

int main(int argc, char* argv[])
{
    const std::string arm = (argc > 1) ? argv[1] : "forward";
    if (arm != "forward" && arm != "inverted-control" && arm != "header-signal" &&
        arm != "header-signal-inverted" && arm != "a1-tip-advance" && arm != "deadlock-control") {
        std::cerr << "usage: " << argv[0]
                  << " forward|inverted-control|header-signal|header-signal-inverted|a1-tip-advance|deadlock-control\n";
        return 2;
    }
    std::cout << "[fork-stage-tsan] arm=" << arm << std::endl;
    StartWatchdog(arm, arm == "deadlock-control" ? 10 : 60);

    if (arm == "deadlock-control") {
        // Two plain mutexes, opposite order, a barrier so both threads hold their first lock before either
        // takes its second: a certain deadlock. The watchdog ends the process; reaching the join is a defect.
        static std::mutex ma, mb;
        std::atomic<int> held{0};
        std::thread t1([&] {
            std::lock_guard<std::mutex> a(ma);
            held.fetch_add(1);
            while (held.load() < 2) std::this_thread::yield();
            std::lock_guard<std::mutex> b(mb);
        });
        std::thread t2([&] {
            std::lock_guard<std::mutex> b(mb);
            held.fetch_add(1);
            while (held.load() < 2) std::this_thread::yield();
            std::lock_guard<std::mutex> a(ma);
        });
        t1.join();
        t2.join();
        std::cerr << "[fork-stage-tsan] HARNESS DEFECT: the deadlock-control arm did not deadlock\n";
        return 3;
    }

    // A NON-fixed-nBits network, so PassesWorkGate's cs_main section is on the
    // path (DilV / regtest return before it). Testnet is the DIL shape.
    static Dilithion::ChainParams params = Dilithion::ChainParams::Testnet();
    Dilithion::g_chainParams = &params;
    if (params.IsDilV() || params.IsRegtest()) {
        std::cerr << "[fork-stage-tsan] HARNESS DEFECT: chain params are fixed-nBits\n";
        return 3;
    }

    ForkManager& fm = ForkManager::GetInstance();
    auto fork = fm.CreateForkCandidate(g_node_context, TinyHash(), 0, 0, 3, {}).fork;
    if (!fork) {
        std::cerr << "[fork-stage-tsan] HARNESS DEFECT: CreateForkCandidate failed\n";
        return 3;
    }

    const uint256 h = TinyHash();
    const CBlock blk = WorkBlock(params.genesisNBits);
    if (!CheckProofOfWork(h, blk.nBits)) {
        std::cerr << "[fork-stage-tsan] HARNESS DEFECT: the block's work check fails, so "
                     "PassesWorkGate would return before cs_main\n";
        return 3;
    }

    if (arm == "header-signal") {
        // C-19. The header-chain signal is raised from inside cs_headers; the
        // fork-cancel path takes stage -> cs_headers. SetHeaderForkPending must
        // therefore take ONLY the leaf publish mutex (no stage lock), or
        // cs_headers -> stage closes a cycle with stage -> cs_headers.
        std::thread a([&] {
            WaitForGo();
            for (int i = 0; i < kRounds; ++i) {
                std::lock_guard<std::mutex> hl(g_headers_standin);
                fm.SetHeaderForkPending((i & 1) == 0);
                g_hdr_signal.fetch_add(1);
            }
        });
        std::thread b([&] {
            WaitForGo();
            for (int i = 0; i < kRounds; ++i) {
                StageGuard stage(fm.StageMutex());
                std::lock_guard<std::mutex> hl(g_headers_standin);   // stage -> cs_headers
                g_stage_hdr.fetch_add(1);
            }
        });
        std::thread c([&] {
            WaitForGo();
            for (int i = 0; i < kRounds; ++i) {
                (void)fm.CreateForkCandidate(g_node_context, TinyHash(), 0, 0, 3, {});
                fm.CancelActive(g_node_context, CancelReason::Operator, "tsan header-signal");
                fm.OperatorReset(g_node_context, "tsan");
            }
        });
        while (g_ready.load() < 3) std::this_thread::yield();
        g_go.store(true);
        a.join();
        b.join();
        c.join();
        fm.SetHeaderForkPending(false);
        std::cout << "[fork-stage-tsan] REACH header_signal=" << g_hdr_signal.load()
                  << " stage_headers=" << g_stage_hdr.load() << std::endl;
        return (g_hdr_signal.load() == kRounds && g_stage_hdr.load() == kRounds) ? 0 : 3;
    }

    if (arm == "header-signal-inverted") {
        // Control: the reverse edge (cs_headers -> stage) must be REPORTED.
        for (int i = 0; i < kRounds; ++i) {
            StageGuard stage(fm.StageMutex());
            std::lock_guard<std::mutex> hl(g_headers_standin);
            g_stage_hdr.fetch_add(1);
        }
        std::thread x([&] {
            for (int i = 0; i < kRounds; ++i) {
                std::lock_guard<std::mutex> hl(g_headers_standin);
                StageGuard stage(fm.StageMutex());   // the REVERSE edge
                g_hdr_inverted.fetch_add(1);
            }
        });
        x.join();
        std::cout << "[fork-stage-tsan] REACH stage_headers=" << g_stage_hdr.load()
                  << " inversions=" << g_hdr_inverted.load() << std::endl;
        return (g_stage_hdr.load() == kRounds && g_hdr_inverted.load() == kRounds) ? 0 : 3;
    }

    if (arm == "a1-tip-advance") {
        // A-1. OnTipAdvanced (the tip-work publish) runs on the connect path
        // concurrently with Create/Cancel transitions; it takes only the leaf
        // publish mutex and must not race the transitions' publish.
        std::thread a([&] {
            WaitForGo();
            for (int i = 0; i < kRounds; ++i) {
                uint256 w;
                std::memset(w.data, 0, 32);
                w.data[0] = static_cast<uint8_t>(i & 0xff);
                fm.OnTipAdvanced(w, i);
                g_tip_calls.fetch_add(1);
            }
        });
        std::thread b([&] {
            WaitForGo();
            for (int i = 0; i < kRounds; ++i) {
                (void)fm.CreateForkCandidate(g_node_context, TinyHash(), 0, 0, 3, {});
                fm.CancelActive(g_node_context, CancelReason::Operator, "tsan a1");
                fm.OperatorReset(g_node_context, "tsan");
                g_transitions.fetch_add(1);
            }
        });
        while (g_ready.load() < 2) std::this_thread::yield();
        g_go.store(true);
        a.join();
        b.join();
        std::cout << "[fork-stage-tsan] REACH tip_calls=" << g_tip_calls.load()
                  << " transitions=" << g_transitions.load() << std::endl;
        return (g_tip_calls.load() == kRounds && g_transitions.load() == kRounds) ? 0 : 3;
    }

    if (arm == "forward") {
        std::thread a([&] {
            WaitForGo();
            for (int i = 0; i < kRounds; ++i) {
                ForwardOnce(fm, blk, h);
                g_gate_calls.fetch_add(1);
            }
        });
        std::thread b([&] {
            WaitForGo();
            for (int i = 0; i < kRounds; ++i) {
                (void)fork->IsTimedOut();
                g_timeout_calls.fetch_add(1);
            }
        });
        std::thread c([&] {
            WaitForGo();
            for (int i = 0; i < kRounds; ++i) {
                CChainState::MainLockGuard main_lock(g_chainstate);
                g_main_only.fetch_add(1);
            }
        });
        while (g_ready.load() < 3) std::this_thread::yield();
        g_go.store(true);
        a.join();
        b.join();
        c.join();
        std::cout << "[fork-stage-tsan] REACH gate_calls=" << g_gate_calls.load()
                  << " timeout_calls=" << g_timeout_calls.load()
                  << " main_only=" << g_main_only.load() << std::endl;
        return (g_gate_calls.load() == kRounds && g_timeout_calls.load() == kRounds &&
                g_main_only.load() == kRounds) ? 0 : 3;
    }

    // inverted-control. Phase 1: the forward edge, joined before phase 2 starts,
    // so the reverse edge below can never overlap it into a real deadlock; TSan
    // reports the CYCLE in the lock-order graph, not a timing coincidence.
    for (int i = 0; i < kRounds; ++i) {
        ForwardOnce(fm, blk, h);
        g_gate_calls.fetch_add(1);
    }
    std::thread x([&] {
        for (int i = 0; i < kRounds; ++i) {
            CChainState::MainLockGuard main_lock(g_chainstate);
            StageGuard stage(fm.StageMutex());   // the REVERSE edge: cs_main -> stage
            g_inverted.fetch_add(1);
        }
    });
    x.join();
    std::cout << "[fork-stage-tsan] REACH gate_calls=" << g_gate_calls.load()
              << " inversions=" << g_inverted.load() << std::endl;
    return (g_gate_calls.load() == kRounds && g_inverted.load() == kRounds) ? 0 : 3;
}
