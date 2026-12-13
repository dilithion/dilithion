// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// TSan harness for the tx-index pnext race (register rows
// TX-INDEX-UNLOCKED-PNEXT-READ / TX-INDEX-REORG-DURING-REINDEX-MAPS-TXID-TO-ORPHAN).
// TSAN=1-ONLY, NOT ROSTERED (contract tx-index-pnext-race AC-4, grill Q-12):
//   make TSAN=1 tx_index_pnext_race_tsan && scripts/run_tx_index_pnext_race_tsan.sh
// A non-TSan build of it exits 0 while proving nothing; the observable is the
// sanitiser report, so it is exempt from the roster (check_roster_completeness).
//
// THE SCENARIO, NAMED:
//   thread W (writer)  CChainState::DisconnectTip(pindex, force_skip_utxo)
//                      -> clears pprev->pnext and pnext UNDER cs_main
//                         -- the real production writer
//   thread R (reader)  CTxIndex sync thread. Before the BaseIndex port it
//                      resolved a block (GetBlockIndex takes cs_main, RELEASES
//                      it) and then read pnext with NO lock (WalkBlockRange ->
//                      IsOnMainChain). Since the port it reads pnext only under
//                      cs_main (NextSyncStep inside a MainLockGuard).
//
// WHY THIS IS HARD FOR TSan, AND WHY THE WRITER HAMMERS THE LOCK: both threads
// take cs_main, and a lock acquisition is a happens-before edge. TSan can only
// see the race when W acquires cs_main AFTER a release by R and writes BEFORE
// the next acquisition by R. So W loops DisconnectTip over every block
// continuously while R walks, to keep cs_main contended at the moment R
// releases it. Each pass of W tears the chain down to genesis and then
// RESTORES it (pnext relinked, tip reset) under ONE cs_main hold, so the
// chain R observes at any lock boundary is a consistent chain of some length.
//
// W IS PRODUCTION-SHAPED: DisconnectTip clears pnext but does not move the
// tip -- its caller (ActivateBestChain) does that inside the SAME cs_main
// hold -- so each disconnect here is DisconnectTip + SetTip(parent) under one
// MainLockGuard. Without that the chain has a tip whose ancestors are not
// linked, a state production never exposes and the ported walker refuses
// (R6 Bail). The TSan pairing under test is unchanged: the pnext write is
// DisconnectTip's own, under cs_main.
//
// ROUND SHAPE (40 rounds, each on a fresh CTxIndex):
//   1. chain restored (tip = kN-1, every pnext linked);
//   2. R starts;
//   3. W hammers for kHammerMs, then finishes its pass (restore) and idles;
//   4. wait for R to reach the restored tip: the ported walker may latch
//      "synced" wherever the descending tip met its best block, so the round
//      restarts the sync (StartBackgroundSync resumes from the best block)
//      until LastIndexedHeight() == kN-1 with the writer idle.
// On the pre-port tree R snapshots the tip at start and walks every height;
// on the ported tree R follows pnext one block per step, rewinding while W
// tears the chain down and re-walking once W restores it. Both shapes drive
// the pairing on every round and both reach the tip once W idles, so the
// REACH guard (below) is meaningful on both.
//
// ARMS:
//   production-writer  W calls the real DisconnectTip (the writer under test).
//   lock-only          W takes cs_main just as often (GetTip) but writes no
//                      pnext. Negative control: an IsOnMainChain report here
//                      would mean the harness, not the production pairing.
//
// VERIFYING THE VERIFIER (contract AC-4): the same source built against the
// PRE-PORT tree must stay RED. It uses only API both trees share.
//
// REACHABILITY GUARD: exit 3 unless every round ended synced at the tip, R
// walked >= 40 x kN heights in total, and W ran >= 1000 disconnects. Exit 3 is distinct from
// the TSan report exit (66). The chain DB holds real (tiny) blocks so R
// really writes; no RandomX, no validation, no UTXO set.

#include <consensus/chain.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <index/tx_index.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <primitives/transaction.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

extern CChainState g_chainstate;

namespace tx_index_test_hooks {
extern std::atomic<uint64_t> g_walk_iteration_count;
}

namespace {

constexpr int kN = 64;          // chain length
constexpr int kRounds = 40;     // full walks, each on a fresh CTxIndex
constexpr int kHammerMs = 250;  // writer hammer window per round

uint256 HashForHeight(int height)
{
    uint256 h;
    std::memset(h.data, 0, 32);
    uint32_t height_u = static_cast<uint32_t>(height);
    std::memcpy(h.data, &height_u, 4);
    h.data[31] = 0xCC;
    return h;
}

void WriteCompactSize(std::vector<uint8_t>& data, uint64_t size)
{
    if (size < 253) {
        data.push_back(static_cast<uint8_t>(size));
    } else {
        data.push_back(253);
        data.push_back(static_cast<uint8_t>(size & 0xFF));
        data.push_back(static_cast<uint8_t>((size >> 8) & 0xFF));
    }
}

CBlock MakeBlockAt(int height)
{
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    // Coinbase-form input (null prevout): the shared block decoder refuses a
    // block whose first transaction is not coinbase-form. The height stays in
    // the scriptSig and the output, so every block's txid remains unique.
    std::vector<uint8_t> sig{static_cast<uint8_t>(height & 0xFF), 0x01, 0xAA};
    CTxIn in;
    in.prevout.SetNull();
    in.scriptSig = sig;
    in.nSequence = CTxIn::SEQUENCE_FINAL;
    tx.vin.push_back(in);
    std::vector<uint8_t> spk{0x76, 0xa9, 0x14, static_cast<uint8_t>(height & 0xFF), 0x01};
    tx.vout.push_back(CTxOut(1000ULL + height, spk));
    CTransactionRef ref = MakeTransactionRef(tx);

    CBlock block;
    block.nVersion = 1;
    block.nTime = 1700000000;
    block.nBits = 0x1d00ffff;
    block.nNonce = 0;
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    auto data = ref->Serialize();
    vtx.insert(vtx.end(), data.begin(), data.end());
    block.vtx = std::move(vtx);
    block.hashPrevBlock = (height == 0) ? uint256() : HashForHeight(height - 1);
    return block;
}

// Relink the whole chain and reset the tip, under ONE cs_main hold.
void RestoreChain(const std::vector<CBlockIndex*>& ptrs)
{
    CChainState::MainLockGuard cs(g_chainstate);
    for (size_t k = 1; k < ptrs.size(); ++k) {
        ptrs[k - 1]->pnext = ptrs[k];
    }
    ptrs.back()->pnext = nullptr;
    g_chainstate.SetTip(ptrs.back());
}

}  // namespace

int main(int argc, char* argv[])
{
    const std::string arm = (argc > 1) ? argv[1] : "";
    const bool production = (arm == "production-writer");
    if (!production && arm != "lock-only") {
        std::cerr << "usage: " << argv[0] << " production-writer|lock-only\n";
        return 2;
    }
    std::cout << "[pnext-tsan] arm=" << arm << std::endl;

    Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::Regtest());

    const auto base = std::filesystem::temp_directory_path() /
        ("pnext_race_tsan_" + arm + "_" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(base / "chain");
    CBlockchainDB chain_db;
    if (!chain_db.Open((base / "chain").string(), true)) {
        std::cerr << "SETUP FAILED: chain_db.Open\n";
        return 4;
    }

    // ---- chain, built single-threaded before any other thread exists --------
    g_chainstate.Cleanup();
    std::vector<CBlockIndex*> ptrs;
    ptrs.reserve(kN);
    CBlockIndex* prev = nullptr;
    for (int h = 0; h < kN; ++h) {
        const uint256 hash = HashForHeight(h);
        if (!chain_db.WriteBlock(hash, MakeBlockAt(h))) {
            std::cerr << "SETUP FAILED: chain_db.WriteBlock at height " << h << "\n";
            return 4;
        }
        auto pidx = std::make_unique<CBlockIndex>();
        pidx->nHeight = h;
        pidx->phashBlock = hash;
        pidx->pprev = prev;
        pidx->nStatus = CBlockIndex::BLOCK_VALID_HEADER | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = pidx.get();
        if (!g_chainstate.AddBlockIndex(hash, std::move(pidx))) {
            std::cerr << "SETUP FAILED: AddBlockIndex at height " << h << "\n";
            return 4;
        }
        if (prev != nullptr) prev->pnext = raw;
        ptrs.push_back(raw);
        prev = raw;
    }
    g_chainstate.SetTip(prev);

    // ---- writer -------------------------------------------------------------
    // phase: 0 idle, 1 hammer. in_pass is set together with reading phase==1
    // under `hs`, so once the main thread sets phase=0 under `hs` no new pass
    // can begin, and "in_pass==false" means the chain is restored.
    std::mutex hs;
    bool phase_hammer = false;
    bool in_pass = false;
    std::atomic<bool> stop{false};
    std::atomic<long long> writer_calls{0};
    std::thread writer([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            {
                std::lock_guard<std::mutex> g(hs);
                if (!phase_hammer) {
                    in_pass = false;
                } else {
                    in_pass = true;
                }
            }
            bool run = false;
            {
                std::lock_guard<std::mutex> g(hs);
                run = in_pass;
            }
            if (!run) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
            for (int k = kN - 1; k >= 1; --k) {
                if (production) {
                    // The caller's shape: disconnect and move the tip under
                    // ONE hold (cs_main is recursive; DisconnectTip takes it
                    // again inside).
                    CChainState::MainLockGuard cs(g_chainstate);
                    g_chainstate.DisconnectTip(ptrs[k], /*force_skip_utxo=*/true);
                    g_chainstate.SetTip(ptrs[k - 1]);
                } else {
                    (void)g_chainstate.GetTip();
                }
                writer_calls.fetch_add(1, std::memory_order_relaxed);
            }
            if (production) RestoreChain(ptrs);
            {
                std::lock_guard<std::mutex> g(hs);
                in_pass = false;
            }
        }
    });

    auto set_phase = [&](bool hammer) {
        std::lock_guard<std::mutex> g(hs);
        phase_hammer = hammer;
    };
    auto wait_idle = [&]() {
        while (true) {
            {
                std::lock_guard<std::mutex> g(hs);
                if (!phase_hammer && !in_pass) return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };

    // ---- reader: kRounds full walks through the real sync thread ------------
    int synced_rounds = 0;
    uint64_t walked = 0;
    for (int r = 0; r < kRounds; ++r) {
        wait_idle();
        const auto dir = base / ("idx_" + std::to_string(r));
        std::filesystem::create_directories(dir);
        CTxIndex idx;
        if (!idx.Init(dir.string(), &chain_db)) {
            std::cerr << "SETUP FAILED: CTxIndex::Init round " << r << "\n";
            stop.store(true);
            writer.join();
            return 4;
        }
        const uint64_t pre = tx_index_test_hooks::g_walk_iteration_count.load();
        idx.StartBackgroundSync();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        set_phase(true);
        std::this_thread::sleep_for(std::chrono::milliseconds(kHammerMs));
        set_phase(false);
        wait_idle();

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        bool synced = false;
        while (std::chrono::steady_clock::now() < deadline) {
            if (idx.IsSynced()) {
                if (idx.LastIndexedHeight() == kN - 1) { synced = true; break; }
                // Latched below the restored tip (the tip met the walker while
                // W was tearing the chain down): resume from the best block.
                idx.Stop();
                idx.StartBackgroundSync();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        idx.Stop();
        walked += tx_index_test_hooks::g_walk_iteration_count.load() - pre;
        if (synced) ++synced_rounds;
    }

    stop.store(true);
    writer.join();

    std::error_code ec;
    std::filesystem::remove_all(base, ec);

    std::cout << "[pnext-tsan] REACH writer_calls=" << writer_calls.load()
              << " synced_rounds=" << synced_rounds << "/" << kRounds
              << " walked_heights=" << walked << " (need >= " << (kRounds * kN) << ")"
              << std::endl;
    if (writer_calls.load() < 1000 || synced_rounds < kRounds ||
        walked < static_cast<uint64_t>(kRounds) * kN) {
        std::cerr << "[pnext-tsan] UNREACHED: the pairing was not fully driven. "
                     "Any report count from this run is meaningless.\n";
        return 3;
    }
    std::cout << "[pnext-tsan] edges driven; the TSan verdict is the report "
                 "on stderr (grep IsOnMainChain / DisconnectTip)" << std::endl;
    return 0;
}
