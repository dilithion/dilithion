// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <miner/vdf_miner.h>
#include <vdf/coinbase_vdf.h>
#include <consensus/pow.h>  // HashLessThan for VDF distribution comparison
#include <crypto/sha3.h>
#include <core/chainparams.h>
#include <util/logging.h>
#include <util/time.h>        // GetTime() for grace period timestamp
#include <node/utxo_set.h>     // IsUndoRangeTxid (the finalised coinbase id stays out of the reserved range)
#include <dfmp/mik.h>         // kMIKVerifyBackwardWindowSeconds (re-sign when the stamp leaves it)

#include <cstring>
#include <iostream>

// Deferred reclamation: this thread resolves CBlockIndex* through its injected
// callbacks, so it checkpoints. g_chainstate is defined in src/core/globals.cpp
// and declared per-TU (the idiom used by headers_manager.cpp / tx_index.cpp).
#include <consensus/chain.h>
#include <consensus/vdf_window_rules.h>  // DilV production policy (miner = validator)
extern CChainState g_chainstate;

CVDFMiner::CVDFMiner() = default;

CVDFMiner::~CVDFMiner()
{
    Stop();
}

void CVDFMiner::Start()
{
    if (m_running.exchange(true))
        return;  // Already running

    m_abort = false;
    m_lastHeightChangeTime = std::chrono::steady_clock::now();
    g_chainstate.DeclareEpochParticipant("vdf-miner");
    m_thread = std::thread(&CVDFMiner::MiningLoop, this);
}

void CVDFMiner::Stop()
{
    if (!m_running.exchange(false))
        return;  // Already stopped

    m_abort = true;
    m_epochCV.notify_all();

    if (m_thread.joinable())
        m_thread.join();

    m_currentHeight = 0;
}

void CVDFMiner::OnNewBlock(int newTipHeight)
{
    // Record when we learned about this height change (for minimum block time)
    m_lastHeightChangeTime = std::chrono::steady_clock::now();

    // VDF Distribution: If the new block is at the SAME height we're computing for,
    // don't abort. Our VDF output may be lower and win the distribution.
    if (newTipHeight > 0 && newTipHeight == static_cast<int>(m_currentHeight.load())) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[VDF Miner] Competing block at height " << newTipHeight
                      << " -- continuing computation (distribution)" << std::endl;
        return;
    }

    // Different height: standard epoch change (abort current work)
    {
        std::lock_guard<std::mutex> lock(m_epochMutex);
        m_epochChanged = true;
    }
    m_abort = true;
    m_epochCV.notify_all();
}

void CVDFMiner::SetBlockFoundCallback(BlockFoundCallback cb)
{
    std::lock_guard<std::mutex> lock(m_callbackMutex);
    m_blockFoundCallback = std::move(cb);
}

void CVDFMiner::SetTemplateProvider(TemplateProvider provider)
{
    m_templateProvider = std::move(provider);
}

void CVDFMiner::SetMinerAddress(const Address& addr)
{
    m_minerAddress = addr;
}

void CVDFMiner::SetMIKIdentity(const Address& mikId)
{
    m_mikIdentity = mikId;
}

void CVDFMiner::SetIterations(uint64_t iterations)
{
    m_iterations = iterations;
}

void CVDFMiner::SetCooldownTracker(CCooldownTracker* tracker)
{
    m_cooldownTracker = tracker;
}

void CVDFMiner::SetTipOutputProvider(TipOutputProvider provider)
{
    m_tipOutputProvider = std::move(provider);
}

void CVDFMiner::SetMinBlockTime(int seconds)
{
    m_minBlockTimeSec = seconds;
}

// ---------------------------------------------------------------------------
// Main mining loop
// ---------------------------------------------------------------------------

void CVDFMiner::MiningLoop()
{
    std::cout << "[VDF Miner] Started (iterations=" << m_iterations << ")" << std::endl;

    while (m_running) {
        // DEFERRED-RECLAMATION CHECKPOINT — loop top, before any wait in this
        // round. Three injected callbacks on this thread resolve index pointers
        // (m_templateProvider, m_tipOutputProvider, m_blockFoundCallback); all
        // three have returned by the time control is back here. vdf_miner.cpp
        // contains no CBlockIndex token at all — every resolve arrives through a
        // callback, so only a call-graph census finds it, never a grep of this file.
        //
        // ⚠️ THIS COMMENT USED TO SAY "Pin bound: one VDF round", AND THAT WAS
        // FALSE (round-8 F46). The bound is one VDF round PLUS EVERY WAIT IN THAT
        // ROUND, and this loop then contained EIGHT of them — two at 120 SECONDS. A DilV
        // miner in cooldown after winning a block is a normal operating state, and
        // it sat here ONLINE for up to two minutes at a time, freezing
        // DrainGraveyard's minimum at this thread's last checkpoint for the whole
        // cooldown. Same class as the idle headers processor (F45) at a hundred
        // times the duration, on the chain's miners.
        //
        // ⚠️ AND THE FALSE BOUND IS WHY NOBODY LOOKED: the comment answered the
        // question. That is the third time in this PR that a wrong bound in a
        // comment concealed the thing it described — see the project's lessons-learned log, "THE
        // POPULATION ERROR" and "A LEAK WHOSE BOUND IS STATED WRONGLY".
        //
        // MEASURED BOUND, now that every wait below is bracketed by an
        // EpochOfflineScope: **one VDF round of actual computation**, with no wait
        // included, because a waiting miner has left the quiescent-state
        // calculation entirely. Each scope is braced to its own wait — not to the
        // enclosing block — so the thread is back online before anything resolves.
        // Every wait predicate in this loop reads only `m_epochChanged` and
        // `m_running`; none resolves a CBlockIndex*, so the plain offline scope is
        // correct here and no EpochOnlineWindow is needed.
        g_chainstate.EpochCheckpoint("vdf-miner");

        // ---------------------------------------------------------------
        // 0. Start VDF immediately (no pre-computation wait)
        // ---------------------------------------------------------------
        // VDF computation begins as soon as the height changes.  The grace
        // period (45s) collects all miners' outputs — fast and slow miners
        // compete within the same window.  The consensus-enforced minimum
        // timestamp gap (minBlockTimestampGap=45s) prevents blocks from
        // being accepted before the grace period expires, regardless of
        // miner behavior.
        //
        // Legacy minBlockTime wait is skipped (vdfMinBlockTime=0).  The
        // post-computation grace wait (Step 7d) handles pacing.
        if (m_minBlockTimeSec > 0 && !m_firstRound) {
            auto now = std::chrono::steady_clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                now - m_lastHeightChangeTime).count();
            int remaining = m_minBlockTimeSec - static_cast<int>(elapsed);

            if (remaining > 0) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[VDF Miner] Waiting " << remaining
                              << "s (min block time " << m_minBlockTimeSec << "s)"
                              << std::endl;
                std::unique_lock<std::mutex> lock(m_epochMutex);
                {
                    // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lock, std::chrono::seconds(remaining),
                        [this] { return m_epochChanged || !m_running; });
                }

                // If epoch changed during wait, restart loop (re-check wait)
                if (m_epochChanged) {
                    m_epochChanged = false;
                    continue;
                }
                if (!m_running) break;
            }
        }
        m_firstRound = false;

        // ---------------------------------------------------------------
        // 1. Get a fresh block template
        // ---------------------------------------------------------------
        std::optional<CBlockTemplate> templateOpt;
        if (m_templateProvider) {
            templateOpt = m_templateProvider();
        }

        if (!templateOpt) {
            // No template available — wait and retry
            std::unique_lock<std::mutex> lock(m_epochMutex);
            {
                // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                EpochOfflineScope offline(&g_chainstate);
                m_epochCV.wait_for(lock, std::chrono::seconds(5),
                    [this] { return m_epochChanged || !m_running; });
            }
            m_epochChanged = false;
            continue;
        }

        uint32_t height = templateOpt->nHeight;
        uint256 prevHash = templateOpt->block.hashPrevBlock;
        m_currentHeight = height;

        // Extract miner address from the template's coinbase (authoritative source).
        // This ensures the VDF challenge matches the coinbase payout address.
        Address minerAddr = m_minerAddress;  // fallback
        {
            std::array<uint8_t, 20> extracted{};
            if (ExtractCoinbaseAddress(templateOpt->block, extracted)) {
                minerAddr = extracted;
            }
        }

        // ---------------------------------------------------------------
        // 2. Check cooldown (uses MIK identity, not payout address)
        // ---------------------------------------------------------------
        // Cooldown tracks by MIK identity to prevent address rotation bypass.
        // MIK is set from the wallet's MIK key; falls back to payout address.
        Address cooldownId = (m_mikIdentity != Address{}) ? m_mikIdentity : minerAddr;
        bool stallBypassed = false;

        // Use candidate block's nTime for time-based cooldown expiry (consensus-consistent)
        int64_t candidateTimestamp = static_cast<int64_t>(templateOpt->block.nTime);

        // DilV / regtest: the chain-derived rules decide, through the SAME
        // function the validator runs (CChainState::EvaluateVDFProductionPolicy
        // -> EvaluateVDFWindowRules), in PRODUCTION mode — today's direct view,
        // so every not-yet-upgraded node accepts what this miner produces —
        // and in CONSENSUS mode. Judged on the template's OWN parent
        // (hashPrevBlock) with the template's coinbase MIK. This early check
        // uses the current time: the rules only loosen as time passes, so a
        // pass now is a pass at the final nTime; the authoritative check runs
        // again at the final nTime just before submission (step 7e).
        const bool windowRules = VDFWindowRulesEnabled(Dilithion::g_chainParams);
        if (windowRules) {
            CBlock probe = templateOpt->block;
            const int64_t nowTs = GetTime();
            if (nowTs > static_cast<int64_t>(probe.nTime)) {
                probe.nTime = static_cast<uint32_t>(nowTs);
                probe.InvalidateCache();
            }
            std::string policyWhy;
            const VDFWindowVerdict pv = g_chainstate.EvaluateVDFProductionPolicy(probe, policyWhy);
            if (pv != VDFWindowVerdict::PASS) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[VDF Miner] Not producing at height " << height << " yet ("
                              << VDFWindowVerdictName(pv) << ": " << policyWhy << ")" << std::endl;
                // Re-check soon: cooldown decays and the escape opens with time.
                std::unique_lock<std::mutex> lock(m_epochMutex);
                {
                    // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lock, std::chrono::seconds(10),
                                       [this] { return m_epochChanged || !m_running; });
                }
                m_epochChanged = false;
                continue;
            }
        }

        if (!windowRules && m_cooldownTracker && m_cooldownTracker->IsInCooldown(cooldownId, height, candidateTimestamp)) {
            // Chain stall detection: if no block has been produced for a long
            // time, bypass cooldown so the chain can recover.  Without this,
            // a stall is permanent — height never advances so cooldowns never
            // expire.
            //
            // Post-stabilization: stall bypass is disabled.  Dual-window cooldown
            // + time-based expiry handle stalls naturally (IsInCooldown already
            // accounts for elapsed time via candidateTimestamp).
            int stabilizationHeight = Dilithion::g_chainParams ?
                Dilithion::g_chainParams->stabilizationForkHeight : 999999999;

            if (static_cast<int>(height) >= stabilizationHeight) {
                // No stall bypass — time-based expiry in IsInCooldown handles this
                int cd = m_cooldownTracker->GetCooldownBlocks();
                int lastWin = m_cooldownTracker->GetLastWinHeight(cooldownId);
                int resumeAt = lastWin + cd + 1;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[VDF Miner] In cooldown until block " << resumeAt
                              << " (current: " << height << ", cooldown: " << cd
                              << " blocks, time-based expiry active)" << std::endl;

                std::unique_lock<std::mutex> lock(m_epochMutex);
                {
                    // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lock, std::chrono::seconds(120),
                                       [this] { return m_epochChanged || !m_running; });
                }
                m_epochChanged = false;
                continue;
            }

            // Pre-stabilization: legacy stall bypass
            static constexpr int STALL_THRESHOLD_SEC = 600;
            auto now = std::chrono::steady_clock::now();
            auto sinceLastBlock = std::chrono::duration_cast<std::chrono::seconds>(
                now - m_lastHeightChangeTime).count();

            if (sinceLastBlock >= STALL_THRESHOLD_SEC) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[VDF Miner] Chain stall detected (" << sinceLastBlock
                              << "s since last block) -- bypassing cooldown" << std::endl;
                stallBypassed = true;
                // Fall through to VDF computation
            } else {
                int cd = m_cooldownTracker->GetCooldownBlocks();
                int lastWin = m_cooldownTracker->GetLastWinHeight(cooldownId);
                int resumeAt = lastWin + cd + 1;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[VDF Miner] In cooldown until block " << resumeAt
                              << " (current: " << height << ", cooldown: " << cd << " blocks)"
                              << std::endl;

                // Wait for new block, or timeout after 2 minutes so a solo miner
                // (cooldown=0 with MIN_COOLDOWN=0) never deadlocks if it somehow
                // enters this branch due to a stale cached miner count.
                std::unique_lock<std::mutex> lock(m_epochMutex);
                {
                    // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lock, std::chrono::seconds(120),
                                       [this] { return m_epochChanged || !m_running; });
                }
                m_epochChanged = false;
                continue;
            }
        }

        // ---------------------------------------------------------------
        // 3. Compute VDF challenge
        // ---------------------------------------------------------------
        auto challenge = ComputeVDFChallenge(prevHash, height, minerAddr);

        // ---------------------------------------------------------------
        // 4. Run VDF computation (blocking, ~200s mainnet / ~10s testnet)
        // ---------------------------------------------------------------
        m_abort = false;
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[VDF Miner] Computing VDF for block " << height
                      << " (" << m_iterations << " iterations)..." << std::endl;

        auto startTime = std::chrono::steady_clock::now();

        vdf::VDFConfig cfg;
        cfg.target_iterations = m_iterations;
        cfg.progress_interval = 1'000'000;  // Progress every ~1M iterations

        vdf::VDFResult result = vdf::compute(challenge, m_iterations, cfg,
            [this](uint64_t current, uint64_t total) {
                // Progress reporting (can't truly abort chiavdf mid-computation,
                // but we'll check the flag after compute() returns)
                if (current > 0 && current % 10'000'000 == 0) {
                    if (g_verbose.load(std::memory_order_relaxed)) {
                        double pct = 100.0 * current / total;
                        std::cout << "[VDF Miner] Progress: " << pct << "%" << std::endl;
                    }
                }
            });

        auto elapsed = std::chrono::steady_clock::now() - startTime;
        double elapsedSec = std::chrono::duration<double>(elapsed).count();

        // ---------------------------------------------------------------
        // 5. Check if epoch changed during computation
        // ---------------------------------------------------------------
        if (m_abort.load() || !m_running) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[VDF Miner] Computation for block " << height
                          << " discarded (new block arrived after "
                          << static_cast<int>(elapsedSec) << "s)" << std::endl;
            std::lock_guard<std::mutex> lock(m_epochMutex);
            m_epochChanged = false;
            continue;
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[VDF Miner] VDF computed in " << elapsedSec << "s"
                      << " (proof: " << result.proof.size() << " bytes)" << std::endl;

        // ---------------------------------------------------------------
        // 6. Finalize VDF block
        // ---------------------------------------------------------------
        CBlock block = templateOpt->block;
        if (!FinalizeVDFBlock(block, result, minerAddr, height)) {
            std::cerr << "[VDF Miner] ERROR: Failed to finalize VDF block" << std::endl;
            continue;
        }
        // The proof changed the coinbase scriptSig, so the id that is mined is not the id the
        // template builder tested: test it here, and take a fresh template while it is in the range.
        {
            std::optional<CBlock> kept = VDFMinerKeepCoinbaseOutOfRange(
                block, m_templateProvider, prevHash, height, minerAddr,
                [&](CBlock& b) { return FinalizeVDFBlock(b, result, minerAddr, height); },
                VDFMinerCoinbaseIdInRange);
            if (!kept) {
                std::cerr << "[VDF Miner] Block " << height
                          << ": coinbase id is in the reserved range -- dropping this round" << std::endl;
                continue;
            }
            block = *kept;
        }

        // ---------------------------------------------------------------
        // 7. Final epoch check (block may have arrived during finalization)
        // ---------------------------------------------------------------
        if (m_abort.load() || !m_running) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[VDF Miner] Block discarded after finalization (epoch changed)"
                          << std::endl;
            std::lock_guard<std::mutex> lock(m_epochMutex);
            m_epochChanged = false;
            continue;
        }

        // ---------------------------------------------------------------
        // 7b. VDF Distribution: Pre-submission output comparison
        // ---------------------------------------------------------------
        // If a competing block arrived at the same height during our computation,
        // only submit if our VDF output is lower (we'd win the distribution).
        // NOTE: There's an inherent race between this check and actual submission —
        // the tip could change between here and ActivateBestChain. That's fine:
        // ActivateBestChain does the authoritative comparison. This is just an
        // optimization to avoid unnecessary block construction + relay.
        if (m_tipOutputProvider) {
            auto [tipHeight, tipVdfOutput] = m_tipOutputProvider();
            if (tipHeight == static_cast<int>(height) && !tipVdfOutput.IsNull()) {
                uint256 ourOutput;
                std::memcpy(ourOutput.data, result.output.data(), 32);
                if (!HashLessThan(ourOutput, tipVdfOutput)) {
                    if (g_verbose.load(std::memory_order_relaxed)) {
                        std::cout << "[VDF Miner] Our output is NOT lower than tip -- skipping"
                                  << std::endl;
                        std::cout << "  Our output: " << ourOutput.GetHex().substr(0, 16) << "..." << std::endl;
                        std::cout << "  Tip output: " << tipVdfOutput.GetHex().substr(0, 16) << "..." << std::endl;
                    }
                    std::unique_lock<std::mutex> lk(m_epochMutex);
                    {
                        // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                        EpochOfflineScope offline(&g_chainstate);
                        m_epochCV.wait_for(lk, std::chrono::seconds(10),
                            [this] { return m_epochChanged || !m_running; });
                    }
                    m_epochChanged = false;
                    continue;
                }
                if (g_verbose.load(std::memory_order_relaxed)) {
                    std::cout << "[VDF Miner] Our output is LOWER than tip -- submitting!" << std::endl;
                    std::cout << "  Our output: " << ourOutput.GetHex().substr(0, 16) << "..." << std::endl;
                    std::cout << "  Tip output: " << tipVdfOutput.GetHex().substr(0, 16) << "..." << std::endl;
                }
            }
        }

        // ---------------------------------------------------------------
        // 7c. Pre-submission cooldown recheck
        // ---------------------------------------------------------------
        // The cooldown parameters (active miner count) may have changed
        // during VDF computation (~45s) as new blocks arrived.  Re-check
        // now so we don't submit a block that consensus will reject.
        // Exception: if we bypassed cooldown due to a chain stall, honour
        // that decision — otherwise we create a deadlock where the stall
        // bypass computes the VDF but the re-check always blocks submission.
        if (!windowRules && !stallBypassed && m_cooldownTracker && m_cooldownTracker->IsInCooldown(cooldownId, height, candidateTimestamp)) {
            int cd = m_cooldownTracker->GetCooldownBlocks();
            int lastWin = m_cooldownTracker->GetLastWinHeight(cooldownId);
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[VDF Miner] Cooldown changed during computation -- skipping submission"
                          << " (last win: " << lastWin << ", cooldown: " << cd
                          << ", height: " << height << ")" << std::endl;
            std::unique_lock<std::mutex> lk(m_epochMutex);
            {
                // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                EpochOfflineScope offline(&g_chainstate);
                m_epochCV.wait_for(lk, std::chrono::seconds(10),
                                   [this] { return m_epochChanged || !m_running; });
            }
            m_epochChanged = false;
            continue;
        }

        // ---------------------------------------------------------------
        // 7d. Grace period wait — ensure block timestamp is valid
        // ---------------------------------------------------------------
        // The consensus rule requires block.nTime >= prevBlock.nTime + minBlockTimestampGap.
        // Wait until enough wall-clock time has passed since the last height change
        // so we can set a valid timestamp.  This is the grace period during which
        // slower miners submit competing (potentially lower) VDF outputs.
        if (Dilithion::g_chainParams && Dilithion::g_chainParams->minBlockTimestampGap > 0) {
            int minGap = Dilithion::g_chainParams->minBlockTimestampGap;
            auto now = std::chrono::steady_clock::now();
            auto sinceHeight = std::chrono::duration_cast<std::chrono::seconds>(
                now - m_lastHeightChangeTime).count();
            // Time the block from the PARENT's timestamp, not only from local
            // receipt (activation proposal section 3.6): a miner whose clock
            // lags, or whose parent arrived late, otherwise stamps a block every
            // synced peer rejects. VDFMinerGraceSeconds / VDFMinerStampTime.
            uint32_t prevTime = 0;
            bool havePrevTime = false;
            {
                // The index entry is only guaranteed alive while cs_main is
                // held (chain.h, GetBlockIndex): read nTime inside the guard
                // and copy it out.
                CChainState::MainLockGuard lock(g_chainstate);
                if (const CBlockIndex* pprevIdx = g_chainstate.GetBlockIndex(block.hashPrevBlock)) {
                    prevTime = pprevIdx->nTime;
                    havePrevTime = true;
                }
            }
            // Fold round 3 (P6): no parent in the index = no gap to time the
            // block from. The validator judges nTime >= prev.nTime + minGap, so
            // a stamp guessed from the local clock can be a block every synced
            // peer rejects. Drop the round (VDFMinerStampTime refuses too).
            if (!havePrevTime) {
                std::cerr << "[VDF Miner] Block " << height << ": parent "
                          << block.hashPrevBlock.GetHex().substr(0, 16)
                          << "... is not in the block index -- not mining without its timestamp"
                          << std::endl;
                std::unique_lock<std::mutex> lk(m_epochMutex);
                {
                    // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lk, std::chrono::seconds(10),
                                       [this] { return m_epochChanged || !m_running; });
                }
                m_epochChanged = false;
                continue;
            }
            int graceRemaining = VDFMinerGraceSeconds(static_cast<int64_t>(sinceHeight), GetTime(),
                                                      havePrevTime, prevTime, minGap);

            std::cout << std::endl;
            std::cout << "======================================" << std::endl;
            std::cout << "  BLOCK PRODUCED" << std::endl;
            if (graceRemaining > 0) {
                std::cout << "  Waiting for other miners (" << graceRemaining << "s)..." << std::endl;
            }
            std::cout << "======================================" << std::endl;
            std::cout << "  Height: " << height << std::endl;
            std::cout << "  VDF time: " << elapsedSec << "s" << std::endl;
            std::cout << "======================================" << std::endl;
            std::cout << std::endl;

            if (graceRemaining > 0) {
                std::unique_lock<std::mutex> lock(m_epochMutex);
                {
                    // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lock, std::chrono::seconds(graceRemaining),
                        [this] { return m_epochChanged || !m_running; });
                }

                if (m_epochChanged || !m_running) {
                    m_epochChanged = false;
                    continue;
                }
            }

            // Stamp max(now, prevBlock.nTime + minGap): never below the gap the
            // consensus rule demands, even on a lagging clock. No stamp (no
            // parent time, or out of the uint32 range): drop the round, and
            // wait for a new tip as the no-parent drop does (fold round 4): the
            // same parent and clock give no stamp next round either, so an
            // immediate `continue` re-ran a VDF only to drop it again.
            const std::optional<uint32_t> stampTime = VDFMinerStampTime(GetTime(), havePrevTime, prevTime, minGap);
            if (!stampTime) {
                std::cerr << "[VDF Miner] Block " << height << ": no valid timestamp (parent time "
                          << prevTime << ", gap " << minGap << ") -- dropping this round" << std::endl;
                std::unique_lock<std::mutex> lk(m_epochMutex);
                {
                    // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lk, std::chrono::seconds(10),
                                       [this] { return m_epochChanged || !m_running; });
                }
                m_epochChanged = false;
                continue;
            }
            uint32_t stamp = *stampTime;

            // The coinbase's MIK signature was made over the TEMPLATE's nTime
            // and verifies only when 0 <= stamp - templateTime <=
            // kMIKVerifyBackwardWindowSeconds (DFMP::VerifyMIKSignature). The
            // wait above (a parent stamped ahead of our clock) can push the
            // stamp past that window. Re-sign instead of producing a block
            // fork staging refuses: take a fresh template (signed now) for the
            // SAME parent, height and payout address, and finalise it with the
            // SAME VDF result (the challenge binds only prevHash, height and
            // miner address). Anything else changed: drop this round.
            const uint32_t firstStamp = stamp;
            std::optional<CBlock> stamped = VDFMinerBlockForStamp(
                block, stamp, DFMP::kMIKVerifyBackwardWindowSeconds, m_templateProvider,
                prevHash, height, minerAddr,
                [&](CBlock& b) {
                    if (!FinalizeVDFBlock(b, result, minerAddr, height)) return false;
                    std::optional<CBlock> kept = VDFMinerKeepCoinbaseOutOfRange(
                        b, m_templateProvider, prevHash, height, minerAddr,
                        [&](CBlock& r) { return FinalizeVDFBlock(r, result, minerAddr, height); },
                        VDFMinerCoinbaseIdInRange);
                    if (!kept) return false;
                    b = *kept;
                    return true;
                });
            if (!stamped) {
                std::cerr << "[VDF Miner] Block " << height << ": stamp " << firstStamp
                          << " is outside the MIK signature window of template time "
                          << block.nTime << " and no same-work template could re-sign it"
                          << " -- dropping this round" << std::endl;
                continue;
            }
            block = *stamped;
            block.nTime = stamp;
            // CON-19: nTime is part of the hashed header and this block was
            // finalised (and may have been hashed) above - drop the memo.
            block.InvalidateCache();
        }

        // ---------------------------------------------------------------
        // 7e. DilV / regtest: the authoritative production check, on the
        //     FINAL block — its own parent, its final nTime, its coinbase MIK.
        // ---------------------------------------------------------------
        if (windowRules) {
            std::string policyWhy;
            const VDFWindowVerdict fv = g_chainstate.EvaluateVDFProductionPolicy(block, policyWhy);
            if (fv != VDFWindowVerdict::PASS) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[VDF Miner] Block " << height << " withheld at its final nTime ("
                              << VDFWindowVerdictName(fv) << ": " << policyWhy << ")" << std::endl;
                std::unique_lock<std::mutex> lk(m_epochMutex);
                {
                    // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
                    EpochOfflineScope offline(&g_chainstate);
                    m_epochCV.wait_for(lk, std::chrono::seconds(10),
                                       [this] { return m_epochChanged || !m_running; });
                }
                m_epochChanged = false;
                continue;
            }
        }

        // ---------------------------------------------------------------
        // 8. Submit block via callback
        // ---------------------------------------------------------------
        {
            std::lock_guard<std::mutex> lock(m_callbackMutex);
            if (m_blockFoundCallback) {
                std::cout << "[VDF Miner] Submitting block " << height
                          << " to network..." << std::endl;

                m_blockFoundCallback(block);
                m_blocksFound++;

                // Record submission time as height change (our own block advances chain)
                m_lastHeightChangeTime = std::chrono::steady_clock::now();
            }
        }

        // Wait for epoch change. Step 0 at the top of the loop handles
        // the minimum block time delay, so we just need to wait for
        // notification here.
        std::unique_lock<std::mutex> lock(m_epochMutex);
        {
            // OFFLINE ACROSS THE WAIT (round-8 F46) -- see the loop-top note.
            EpochOfflineScope offline(&g_chainstate);
            m_epochCV.wait_for(lock, std::chrono::seconds(5),
                [this] { return m_epochChanged || !m_running; });
        }
        m_epochChanged = false;
    }

    std::cout << "[VDF Miner] Stopped" << std::endl;
    m_currentHeight = 0;
}

// ---------------------------------------------------------------------------
// VDFMinerBlockForStamp (see vdf_miner.h)
// ---------------------------------------------------------------------------
std::optional<CBlock> VDFMinerBlockForStamp(
    const CBlock& finalized, uint32_t& stamp, uint32_t window,
    const std::function<std::optional<CBlockTemplate>()>& provider,
    const uint256& prevHash, uint32_t height, const std::array<uint8_t, 20>& minerAddr,
    const std::function<bool(CBlock&)>& finalize)
{
    if (VDFMinerSignatureCovers(finalized.nTime, stamp, window)) {
        return finalized;
    }
    if (!provider) {
        return std::nullopt;
    }
    std::optional<CBlockTemplate> fresh = provider();
    if (!fresh || fresh->block.hashPrevBlock != prevHash || fresh->nHeight != height) {
        return std::nullopt;
    }
    std::array<uint8_t, 20> freshAddr{};
    if (!ExtractCoinbaseAddress(fresh->block, freshAddr) || freshAddr != minerAddr) {
        return std::nullopt;
    }
    CBlock resigned = fresh->block;
    if (!finalize || !finalize(resigned)) {
        return std::nullopt;
    }
    const uint32_t raised = std::max(stamp, resigned.nTime);
    if (!VDFMinerSignatureCovers(resigned.nTime, raised, window)) {
        return std::nullopt;
    }
    stamp = raised;
    return resigned;
}

// ---------------------------------------------------------------------------
// VDFMinerCoinbaseIdInRange / VDFMinerKeepCoinbaseOutOfRange (see vdf_miner.h)
// ---------------------------------------------------------------------------
bool VDFMinerCoinbaseIdInRange(const CBlock& block)
{
    // Fail closed: a block whose coinbase cannot be read is treated as in the range, so the
    // caller takes a fresh template or drops the round and never submits an unread block.
    const uint8_t* data = block.vtx.data();
    const size_t dataSize = block.vtx.size();
    if (dataSize == 0) return true;
    // The transaction count is decoded as the block validator decodes it (the shared decoder):
    // a truncated or non-minimal count, or a count of 0 (no coinbase to read), reads as in the range.
    const uint8_t* p = data;
    uint64_t txCount = 0;
    std::string countError;
    if (!DeserializeCompactSize(p, data + dataSize, txCount, &countError)) return true;
    if (txCount == 0) return true;
    const size_t txCountSize = static_cast<size_t>(p - data);
    CTransaction coinbase;
    size_t consumed = 0;   // the coinbase is followed by the block's other transactions
    if (!coinbase.Deserialize(data + txCountSize, dataSize - txCountSize, nullptr, &consumed)) return true;
    return IsUndoRangeTxid(coinbase.ComputeHash());
}

std::optional<CBlock> VDFMinerKeepCoinbaseOutOfRange(
    const CBlock& finalized,
    const std::function<std::optional<CBlockTemplate>()>& provider,
    const uint256& prevHash, uint32_t height, const std::array<uint8_t, 20>& minerAddr,
    const std::function<bool(CBlock&)>& finalize,
    const std::function<bool(const CBlock&)>& inRange)
{
    if (!inRange) {
        return std::nullopt;
    }
    if (!inRange(finalized)) {
        return finalized;
    }
    for (int turn = 0; turn < 3; ++turn) {
        if (!provider || !finalize) {
            return std::nullopt;
        }
        std::optional<CBlockTemplate> fresh = provider();
        if (!fresh || fresh->block.hashPrevBlock != prevHash || fresh->nHeight != height) {
            return std::nullopt;
        }
        std::array<uint8_t, 20> freshAddr{};
        if (!ExtractCoinbaseAddress(fresh->block, freshAddr) || freshAddr != minerAddr) {
            return std::nullopt;
        }
        CBlock again = fresh->block;
        if (!finalize(again)) {
            return std::nullopt;
        }
        if (!inRange(again)) {
            return again;
        }
    }
    return std::nullopt;
}

// ---------------------------------------------------------------------------
// FinalizeVDFBlock
// ---------------------------------------------------------------------------

bool CVDFMiner::FinalizeVDFBlock(CBlock& block, const vdf::VDFResult& result,
                                  const Address& /* minerAddr */, uint32_t /* height */)
{
    // --- Set header VDF fields ---
    block.nVersion = CBlockHeader::VDF_VERSION;
    std::memcpy(block.vdfOutput.data, result.output.data(), 32);
    block.vdfProofHash = CoinbaseVDF::ComputeProofHash(result.proof);

    // --- Modify coinbase to embed VDF proof ---
    if (block.vtx.empty()) {
        std::cerr << "[VDF] FinalizeVDFBlock: empty vtx" << std::endl;
        return false;
    }

    const uint8_t* data = block.vtx.data();
    size_t dataSize = block.vtx.size();

    // Parse tx count varint
    uint64_t txCount = 0;
    size_t txCountSize = 0;
    if (data[0] < 253) {
        txCount = data[0];
        txCountSize = 1;
    } else if (data[0] == 253 && dataSize >= 3) {
        txCount = static_cast<uint64_t>(data[1]) | (static_cast<uint64_t>(data[2]) << 8);
        txCountSize = 3;
    } else {
        std::cerr << "[VDF] FinalizeVDFBlock: unsupported tx count encoding" << std::endl;
        return false;
    }

    if (txCount == 0) {
        std::cerr << "[VDF] FinalizeVDFBlock: zero transactions" << std::endl;
        return false;
    }

    // Deserialize the coinbase transaction (first tx after count)
    CTransaction coinbase;
    size_t coinbaseBytes = 0;
    std::string deserErr;
    if (!coinbase.Deserialize(data + txCountSize, dataSize - txCountSize,
                              &deserErr, &coinbaseBytes)) {
        std::cerr << "[VDF] FinalizeVDFBlock: failed to deserialize coinbase: "
                  << deserErr << std::endl;
        return false;
    }
    size_t coinbaseEnd = txCountSize + coinbaseBytes;

    // Embed VDF proof in coinbase scriptSig
    if (coinbase.vin.empty()) {
        std::cerr << "[VDF] FinalizeVDFBlock: coinbase has no inputs" << std::endl;
        return false;
    }
    CoinbaseVDF::EmbedProof(coinbase.vin[0], result.proof);

    // Re-serialize the modified coinbase
    std::vector<uint8_t> newCoinbaseBytes = coinbase.Serialize();

    // Rebuild vtx: [tx_count] [modified coinbase] [remaining txs unchanged]
    std::vector<uint8_t> newVtx;
    newVtx.reserve(txCountSize + newCoinbaseBytes.size() + (dataSize - coinbaseEnd));

    // tx count (unchanged)
    newVtx.insert(newVtx.end(), data, data + txCountSize);
    // Modified coinbase
    newVtx.insert(newVtx.end(), newCoinbaseBytes.begin(), newCoinbaseBytes.end());
    // Remaining transactions (unchanged bytes)
    if (coinbaseEnd < dataSize) {
        newVtx.insert(newVtx.end(), data + coinbaseEnd, data + dataSize);
    }

    block.vtx = std::move(newVtx);

    // --- Recompute merkle root ---
    // Deserialize all transactions to get their hashes
    std::vector<uint256> txHashes;
    txHashes.reserve(txCount);

    const uint8_t* newData = block.vtx.data();
    size_t newSize = block.vtx.size();
    size_t offset = txCountSize;

    for (uint64_t i = 0; i < txCount; i++) {
        CTransaction tx;
        size_t consumed = 0;
        if (!tx.Deserialize(newData + offset, newSize - offset, nullptr, &consumed)) {
            std::cerr << "[VDF] FinalizeVDFBlock: failed to deserialize tx " << i
                      << " for merkle root" << std::endl;
            return false;
        }
        txHashes.push_back(tx.GetHash());
        offset += consumed;
    }

    // Build merkle tree (same algorithm as CMiningController::BuildMerkleRoot)
    if (txHashes.empty()) return false;

    std::vector<uint256> tree = txHashes;
    while (tree.size() > 1) {
        std::vector<uint256> nextLevel;
        nextLevel.reserve((tree.size() + 1) / 2);

        for (size_t i = 0; i < tree.size(); i += 2) {
            size_t j = std::min(i + 1, tree.size() - 1);

            std::vector<uint8_t> combined;
            combined.reserve(64);
            combined.insert(combined.end(), tree[i].begin(), tree[i].end());
            combined.insert(combined.end(), tree[j].begin(), tree[j].end());

            uint256 hash;
            SHA3_256(combined.data(), combined.size(), hash.data);
            nextLevel.push_back(hash);
        }
        tree = std::move(nextLevel);
    }

    block.hashMerkleRoot = tree[0];

    // Invalidate hash cache since header changed
    block.InvalidateCache();

    return true;
}
