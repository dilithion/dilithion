#include "cooldown_tracker.h"
#include <algorithm>
#include <iostream>
#include <set>

int CCooldownTracker::CalculateCooldown(int activeMiners)
{
    // Formula: cooldown = floor(activeMiners * 0.67)
    // At 22 miners → 14 blocks cooldown (8 miners eligible per round)
    // At 10 miners →  6 blocks cooldown (4 miners eligible per round)
    // At 50 miners → 33 blocks cooldown (17 miners eligible per round)
    // Keeps ~33% of miners eligible at any given height, providing
    // randomness from the VDF distribution while still rate-limiting.
    int cooldown = static_cast<int>(activeMiners * 67 / 100);
    return std::clamp(cooldown, MIN_COOLDOWN, MAX_COOLDOWN);
}

int CCooldownTracker::ComputeEffectiveCooldownUnlocked(int height) const
{
    // Caller must hold m_mutex.
    //
    // v4.2.0 MED-E note: above m_timeDecayActivationHeight, this function is
    // called by the time-decay path in IsInCooldown. The dual-window blend
    // below (long ∩ short) is preserved AS-IS — under v4.2 it composes with
    // the time-decay rule rather than replacing it. On DilV mainnet
    // m_shortWindow=0 (chainparams `vdfCooldownShortWindow=0`), so the blend
    // is a no-op and the spec's "single self-correcting rule" property
    // holds. **INVARIANT for v4.2 deployments: vdfCooldownShortWindow MUST
    // remain 0 above the time-decay activation height.** A non-zero value
    // would compose the short-window-min cooldown with time-decay in a way
    // the spec never analyzed and which the v4.2 unit tests do not cover.
    RecalcActiveMiners(height);
    int longCooldown = CalculateCooldown(m_cachedActiveMinersMut);

    if (height >= m_stabilizationHeight && m_shortWindow > 0) {
        RecalcShortActiveMiners(height);
        int shortMiners = m_cachedShortActiveMinersMut;
        int shortCooldown = CalculateCooldown(shortMiners);
        return std::min(longCooldown, shortCooldown);
    }

    return longCooldown;
}

bool CCooldownTracker::IsInCooldown(const Address& addr, int height, int64_t currentTimestamp) const
{
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_lastWinHeight.find(addr);
    if (it == m_lastWinHeight.end())
        return false;

    // ----------------------------------------------------------------------
    // v4.2.0 — TIME-DECAY COOLDOWN PATH
    // ----------------------------------------------------------------------
    // At and above m_timeDecayActivationHeight, the legacy block-only +
    // stall-exemption logic is REPLACED by a single self-correcting rule:
    //
    //   effective_cooldown = max(0, cooldown_blocks - max(0, time_since)/decay)
    //   in_cooldown        = blocks_since < effective_cooldown
    //
    // This subsumes the V1/V2 stall exemption tiers, the time-based expiry,
    // and the post-stabilization branching at chain.cpp:1339-1500. See
    // the v4.2 time-decay cooldown spec (internal).
    //
    // CheckConsecutiveMiner and CheckMIKWindowCap remain ACTIVE alongside
    // this path — they enforce orthogonal invariants (no same MIK twice in a
    // row; aggregate window cap) that time-decay does NOT subsume.
    if (height >= m_timeDecayActivationHeight) {
        int blocksSince = height - it->second;
        int cooldownBlocks = ComputeEffectiveCooldownUnlocked(height);

        // HIGH-3: clamp time_since to non-negative. Block timestamps may
        // legally regress (only median-of-11 must monotonically increase).
        // Without the clamp, negative time_since with integer division
        // produces a negative time_decrement, and the subtraction below
        // would EXTEND cooldown beyond the block-count baseline (more
        // restrictive than v4.1) — wrong direction. The clamp guarantees
        // the time-decay path can only soften cooldown, never extend it.
        int64_t timeSince = 0;
        auto tsIt = m_lastWinTimestamp.find(addr);
        if (tsIt != m_lastWinTimestamp.end() && tsIt->second > 0
                                             && currentTimestamp > 0) {
            timeSince = currentTimestamp - tsIt->second;
            if (timeSince < 0) timeSince = 0;
        }

        // LOW-1: int64_t to avoid overflow at absurd offline durations.
        const int decay = (m_timeDecaySeconds > 0) ? m_timeDecaySeconds : 60;
        int64_t timeDecrement = timeSince / decay;
        int64_t effective = std::max<int64_t>(0,
            static_cast<int64_t>(cooldownBlocks) - timeDecrement);

        return static_cast<int64_t>(blocksSince) < effective;
    }

    // ----------------------------------------------------------------------
    // LEGACY PATH (height < m_timeDecayActivationHeight) — UNCHANGED
    // ----------------------------------------------------------------------
    int cooldown = ComputeEffectiveCooldownUnlocked(height);
    int blockGap = height - it->second;

    // Block-gap expiry: not in cooldown if enough blocks have passed
    if (blockGap >= cooldown)
        return false;

    // Time-based expiry (post-stabilization, when timestamp provided).
    // v4.0.22: above m_timeBasedExpiryRetiredHeight, time-based expiry is
    // RETIRED. Pure block-based cooldown applies. Fixes same-miner
    // concentration observed during 2026-04-25 incident: time-based expiry
    // (cooldown_blocks * target_block_time) let one miner win 3 consecutive
    // blocks because each block was >360s after the previous.
    if (height >= m_stabilizationHeight && currentTimestamp > 0
                                        && height < m_timeBasedExpiryRetiredHeight) {
        auto tsIt = m_lastWinTimestamp.find(addr);
        if (tsIt != m_lastWinTimestamp.end() && tsIt->second > 0) {
            int64_t timeGap = currentTimestamp - tsIt->second;
            int64_t timeCooldown = static_cast<int64_t>(cooldown) * m_targetBlockTime;
            if (timeGap >= timeCooldown)
                return false;  // time-based expiry
        }
    }

    return true;  // still in cooldown
}

bool CCooldownTracker::IsInCooldownExcludingHeight(const Address& addr, int height, int64_t currentTimestamp, int excludeHeight) const
{
    std::lock_guard<std::mutex> lock(m_mutex);

    // Fast path: nothing to exclude.
    if (excludeHeight < 0 || m_heightToWinner.find(excludeHeight) == m_heightToWinner.end()) {
        auto it = m_lastWinHeight.find(addr);
        if (it == m_lastWinHeight.end()) return false;

        // v4.2.0: time-decay path (mirror of IsInCooldown above-activation branch)
        if (height >= m_timeDecayActivationHeight) {
            int blocksSince = height - it->second;
            int cooldownBlocks = ComputeEffectiveCooldownUnlocked(height);
            int64_t timeSince = 0;
            auto tsIt = m_lastWinTimestamp.find(addr);
            if (tsIt != m_lastWinTimestamp.end() && tsIt->second > 0
                                                 && currentTimestamp > 0) {
                timeSince = currentTimestamp - tsIt->second;
                if (timeSince < 0) timeSince = 0;
            }
            const int decay = (m_timeDecaySeconds > 0) ? m_timeDecaySeconds : 60;
            int64_t timeDecrement = timeSince / decay;
            int64_t effective = std::max<int64_t>(0,
                static_cast<int64_t>(cooldownBlocks) - timeDecrement);
            return static_cast<int64_t>(blocksSince) < effective;
        }

        int cooldown = ComputeEffectiveCooldownUnlocked(height);
        int blockGap = height - it->second;
        if (blockGap >= cooldown) return false;
        // v4.0.22: gated time-based expiry (see IsInCooldown for rationale)
        if (height >= m_stabilizationHeight && currentTimestamp > 0
                                            && height < m_timeBasedExpiryRetiredHeight) {
            auto tsIt = m_lastWinTimestamp.find(addr);
            if (tsIt != m_lastWinTimestamp.end() && tsIt->second > 0) {
                int64_t timeGap = currentTimestamp - tsIt->second;
                int64_t timeCooldown = static_cast<int64_t>(cooldown) * m_targetBlockTime;
                if (timeGap >= timeCooldown) return false;
            }
        }
        return true;
    }

    // Simulate state with excludeHeight removed.
    std::map<Address, int> simLastWin = m_lastWinHeight;
    std::map<int, Address> simHeightToWinner = m_heightToWinner;
    std::map<Address, int64_t> simLastWinTs = m_lastWinTimestamp;
    std::map<int, int64_t> simHeightToTs = m_heightToTimestamp;

    Address excludedWinner = simHeightToWinner[excludeHeight];
    simHeightToWinner.erase(excludeHeight);
    simHeightToTs.erase(excludeHeight);

    int lastWin = -1;
    for (auto rit = simHeightToWinner.rbegin(); rit != simHeightToWinner.rend(); ++rit) {
        if (rit->second == excludedWinner) {
            lastWin = rit->first;
            break;
        }
    }
    if (lastWin >= 0) {
        simLastWin[excludedWinner] = lastWin;
        auto tsIt = simHeightToTs.find(lastWin);
        if (tsIt != simHeightToTs.end()) simLastWinTs[excludedWinner] = tsIt->second;
        else simLastWinTs.erase(excludedWinner);
    } else {
        simLastWin.erase(excludedWinner);
        simLastWinTs.erase(excludedWinner);
    }

    auto it = simLastWin.find(addr);
    if (it == simLastWin.end()) return false;

    // Recompute active miners at target height from simulated winner map.
    int cutoff = height - m_activeWindow + 1;
    std::set<Address> uniqueLong;
    for (auto iter = simHeightToWinner.lower_bound(cutoff);
         iter != simHeightToWinner.end() && iter->first <= height; ++iter) {
        uniqueLong.insert(iter->second);
    }
    int longCooldown = CalculateCooldown(static_cast<int>(uniqueLong.size()));
    int cooldown = longCooldown;

    if (height >= m_stabilizationHeight && m_shortWindow > 0) {
        int shortCutoff = height - m_shortWindow + 1;
        std::set<Address> uniqueShort;
        for (auto iter = simHeightToWinner.lower_bound(shortCutoff);
             iter != simHeightToWinner.end() && iter->first <= height; ++iter) {
            uniqueShort.insert(iter->second);
        }
        int shortCooldown = CalculateCooldown(static_cast<int>(uniqueShort.size()));
        cooldown = std::min(longCooldown, shortCooldown);
    }

    int blockGap = height - it->second;

    // v4.2.0: time-decay path on simulated state (mirror of IsInCooldown
    // above-activation branch, but using simLastWinTs for the timestamp
    // lookup so the excluded height is reflected correctly)
    if (height >= m_timeDecayActivationHeight) {
        int64_t timeSince = 0;
        auto tsIt = simLastWinTs.find(addr);
        if (tsIt != simLastWinTs.end() && tsIt->second > 0
                                       && currentTimestamp > 0) {
            timeSince = currentTimestamp - tsIt->second;
            if (timeSince < 0) timeSince = 0;
        }
        const int decay = (m_timeDecaySeconds > 0) ? m_timeDecaySeconds : 60;
        int64_t timeDecrement = timeSince / decay;
        int64_t effective = std::max<int64_t>(0,
            static_cast<int64_t>(cooldown) - timeDecrement);
        return static_cast<int64_t>(blockGap) < effective;
    }

    if (blockGap >= cooldown) return false;

    // v4.0.22: gated time-based expiry (see IsInCooldown for rationale)
    if (height >= m_stabilizationHeight && currentTimestamp > 0
                                        && height < m_timeBasedExpiryRetiredHeight) {
        auto tsIt = simLastWinTs.find(addr);
        if (tsIt != simLastWinTs.end() && tsIt->second > 0) {
            int64_t timeGap = currentTimestamp - tsIt->second;
            int64_t timeCooldown = static_cast<int64_t>(cooldown) * m_targetBlockTime;
            if (timeGap >= timeCooldown) return false;
        }
    }

    return true;
}

int CCooldownTracker::GetActiveMinersExcludingHeight(int height, int excludeHeight) const
{
    std::lock_guard<std::mutex> lock(m_mutex);

    // Fast path.
    if (excludeHeight < 0 || m_heightToWinner.find(excludeHeight) == m_heightToWinner.end()) {
        int cutoff = height - m_activeWindow + 1;
        std::set<Address> unique;
        for (auto it = m_heightToWinner.lower_bound(cutoff);
             it != m_heightToWinner.end() && it->first <= height; ++it) {
            unique.insert(it->second);
        }
        return static_cast<int>(unique.size());
    }

    std::map<int, Address> simHeightToWinner = m_heightToWinner;
    simHeightToWinner.erase(excludeHeight);

    int cutoff = height - m_activeWindow + 1;
    std::set<Address> unique;
    for (auto it = simHeightToWinner.lower_bound(cutoff);
         it != simHeightToWinner.end() && it->first <= height; ++it) {
        unique.insert(it->second);
    }
    return static_cast<int>(unique.size());
}

int CCooldownTracker::GetCooldownBlocks() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    // Use the most recent cached count; caller should have triggered
    // a RecalcActiveMiners via IsInCooldown or OnBlockConnected first.
    return CalculateCooldown(m_cachedActiveMinersMut);
}

int CCooldownTracker::GetActiveMiners() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_cachedActiveMinersMut;
}

int CCooldownTracker::GetShortActiveMiners() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_cachedShortActiveMinersMut;
}

int CCooldownTracker::GetBlockCountInWindow(const Address& addr, int height, int window) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    int count = 0;
    int fromHeight = std::max(0, height - window + 1);
    // Iterate over the height→winner map in the window range
    auto it = m_heightToWinner.lower_bound(fromHeight);
    auto end = m_heightToWinner.upper_bound(height);
    for (; it != end; ++it) {
        if (it->second == addr)
            ++count;
    }
    return count;
}

std::vector<CCooldownTracker::Address> CCooldownTracker::GetKnownAddresses() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<Address> result;
    result.reserve(m_lastWinHeight.size());
    for (const auto& [addr, _] : m_lastWinHeight) {
        result.push_back(addr);
    }
    return result;
}

int CCooldownTracker::GetLastWinHeight(const Address& addr) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_lastWinHeight.find(addr);
    return (it != m_lastWinHeight.end()) ? it->second : -1;
}

int CCooldownTracker::GetEffectiveCooldown(int height) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return ComputeEffectiveCooldownUnlocked(height);
}

void CCooldownTracker::OnBlockConnected(int height, const Address& winner, int64_t blockTimestamp)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    m_lastWinHeight[winner] = height;
    m_heightToWinner[height] = winner;

    // v4.0.21 — Patch C: increment lifetime block count for this winner.
    // Deterministic: pure function of canonical chain state.
    m_lifetimeBlockCount[winner]++;

    // v4.1.2 — record this height in the per-MIK lifetime multiset for
    // height-bounded lifetime queries (GetLifetimeMinerCountAtHeight).
    // NOT evicted by the sliding-window logic below.
    m_mikHeights[winner].insert(height);

    // Store timestamp for time-based expiry
    if (blockTimestamp > 0) {
        m_lastWinTimestamp[winner] = blockTimestamp;
        m_heightToTimestamp[height] = blockTimestamp;
    }

    // Evict entries outside the active window [height - m_activeWindow + 1, height].
    int cutoff = height - m_activeWindow + 1;
    auto it = m_heightToWinner.begin();
    while (it != m_heightToWinner.end() && it->first < cutoff) {
        // Only remove from m_lastWinHeight if this was their most recent win.
        auto lwh = m_lastWinHeight.find(it->second);
        if (lwh != m_lastWinHeight.end() && lwh->second == it->first) {
            m_lastWinHeight.erase(lwh);
            m_lastWinTimestamp.erase(it->second);
        }
        m_heightToTimestamp.erase(it->first);
        it = m_heightToWinner.erase(it);
    }

    // Recalc active miners at this height.
    RecalcActiveMiners(height);
    // Invalidate short cache (will be recomputed on next query)
    m_cachedShortAtHeightMut = -1;
}

void CCooldownTracker::OnBlockDisconnected(int height)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    // Identify the winner. Fast path: m_heightToWinner (sliding window;
    // covers normal disconnects within m_activeWindow of tip).
    // Fallback: scan m_mikHeights for the height — supports deep-reorg
    // disconnects of evicted heights (rare; reorg-completeness per
    // v4.1.2 design). O(distinct_MIKs) but only walked on the rare path.
    Address winner{};
    bool foundWinner = false;
    bool foundInSlidingWindow = false;

    auto it = m_heightToWinner.find(height);
    if (it != m_heightToWinner.end()) {
        winner = it->second;
        foundWinner = true;
        foundInSlidingWindow = true;
    } else {
        for (const auto& [mik, heights] : m_mikHeights) {
            if (heights.count(height) > 0) {
                winner = mik;
                foundWinner = true;
                break;
            }
        }
        if (!foundWinner) {
            // Height was never tracked. No-op (consistent with prior behavior).
            return;
        }
    }

    // Sliding-window-keyed cleanup. m_heightToWinner is sliding-window only,
    // so it's only erased on the fast path. But m_heightToTimestamp and
    // m_heightToRegistration are keyed by height and may carry entries from
    // disconnect paths regardless of whether m_heightToWinner had this height
    // (Layer 3 registration tracking in particular is consensus-relevant
    // metadata that must never go stale under reorg). Erase unconditionally
    // for the disconnected height; erase() of a missing key is a safe no-op.
    if (foundInSlidingWindow) {
        m_heightToWinner.erase(it);
    }
    m_heightToTimestamp.erase(height);
    m_heightToRegistration.erase(height);  // Layer 3: undo registration tracking

    // v4.0.21 — Patch C: decrement lifetime block count. Remove the entry
    // entirely if it reaches zero so GetLifetimeMinerCount() returns the
    // accurate count of MIKs with at least one block on the active chain.
    auto lifeIt = m_lifetimeBlockCount.find(winner);
    if (lifeIt != m_lifetimeBlockCount.end()) {
        if (--lifeIt->second <= 0) {
            m_lifetimeBlockCount.erase(lifeIt);
        }
    }

    // v4.1.2 — erase ONE matching height entry from the lifetime multiset.
    // If the multiset becomes empty, remove the MIK entry entirely so
    // GetLifetimeMinerCountAtHeight returns the accurate count.
    auto mhIt = m_mikHeights.find(winner);
    if (mhIt != m_mikHeights.end()) {
        auto found = mhIt->second.find(height);
        if (found != mhIt->second.end()) {
            mhIt->second.erase(found);  // erase ONE entry, not all matches
        }
        if (mhIt->second.empty()) {
            m_mikHeights.erase(mhIt);
        }
    }

    // Sliding-window-relative bookkeeping (m_lastWinHeight / m_lastWinTimestamp)
    // is only valid when the disconnected height was in the window. For
    // evicted-height disconnects, m_lastWinHeight already lost any reference
    // to this height at eviction time (or has a more-recent entry that the
    // disconnect doesn't invalidate). No fixup needed in that case.
    if (foundInSlidingWindow) {
        int lastWin = -1;
        for (auto rit = m_heightToWinner.rbegin(); rit != m_heightToWinner.rend(); ++rit) {
            if (rit->second == winner) {
                lastWin = rit->first;
                break;
            }
        }

        if (lastWin >= 0) {
            m_lastWinHeight[winner] = lastWin;
            auto tsIt = m_heightToTimestamp.find(lastWin);
            if (tsIt != m_heightToTimestamp.end()) {
                m_lastWinTimestamp[winner] = tsIt->second;
            } else {
                m_lastWinTimestamp.erase(winner);
            }
        } else {
            m_lastWinHeight.erase(winner);
            m_lastWinTimestamp.erase(winner);
        }
    }

    // Invalidate caches so next query recalculates.
    m_cachedAtHeightMut = -1;
    m_cachedShortAtHeightMut = -1;
}

void CCooldownTracker::Clear()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_lastWinHeight.clear();
    m_heightToWinner.clear();
    m_lastWinTimestamp.clear();
    m_heightToTimestamp.clear();
    m_heightToRegistration.clear();
    m_lifetimeBlockCount.clear();  // v4.0.21 — Patch C
    m_mikHeights.clear();          // v4.1.2 — lifetime multiset per MIK
    m_cachedActiveMinersMut = 0;
    m_cachedAtHeightMut = -1;
    m_cachedShortActiveMinersMut = 0;
    m_cachedShortAtHeightMut = -1;
}

// v4.0.21 — Patch C: lifetime distinct-miner count. Deterministic across nodes
// with the same canonical chain because populated only via connect/disconnect
// callbacks, which fire deterministically per-block. On startup, the populator
// at dilithion-node.cpp:~4515 calls OnBlockConnected for every block from
// genesis to tip in order, rebuilding this map identically on every node.
int CCooldownTracker::GetLifetimeMinerCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return static_cast<int>(m_lifetimeBlockCount.size());
}

int CCooldownTracker::GetLifetimeMinerCountAtHeight(int atHeight) const
{
    // v4.1.2 — read m_mikHeights (lifetime, never evicted). For each MIK
    // with a non-empty multiset, count it iff its earliest-recorded
    // mining height is <= atHeight (*multiset.begin() <= atHeight).
    //
    // Pre-v4.1.2 this walked m_heightToWinner, which is a sliding window
    // of size m_activeWindow. As tip advanced past atHeight by activeWindow
    // blocks, entries with key <= atHeight were evicted, and the count
    // drifted. Three of four DilV mainnet seeds crashed-looped on
    // 2026-05-02 because of this. The HIGH-2 audit's test only covered
    // the increment direction (count doesn't go up); the failing
    // direction (count goes down as window slides) was untested. See
    // the v4.1 lifetime-validator bug post-mortem (internal), and
    // the project's storage-of-record invariant rule, which was
    // derived from this incident.
    std::lock_guard<std::mutex> lock(m_mutex);
    int count = 0;
    for (const auto& [mik, heights] : m_mikHeights) {
        if (!heights.empty() && *heights.begin() <= atHeight) {
            ++count;
        }
    }
    return count;
}

void CCooldownTracker::RecalcActiveMiners(int height) const
{
    // Caller must hold m_mutex.
    if (m_cachedAtHeightMut == height)
        return;

    int cutoff = height - m_activeWindow + 1;
    std::set<Address> unique;
    for (auto it = m_heightToWinner.lower_bound(cutoff);
         it != m_heightToWinner.end() && it->first <= height; ++it) {
        unique.insert(it->second);
    }

    m_cachedActiveMinersMut = static_cast<int>(unique.size());
    m_cachedAtHeightMut = height;
}

void CCooldownTracker::RecalcShortActiveMiners(int height) const
{
    // Caller must hold m_mutex.
    if (m_cachedShortAtHeightMut == height)
        return;

    if (m_shortWindow <= 0) {
        m_cachedShortActiveMinersMut = 0;
        m_cachedShortAtHeightMut = height;
        return;
    }

    int cutoff = height - m_shortWindow + 1;
    std::set<Address> unique;
    for (auto it = m_heightToWinner.lower_bound(cutoff);
         it != m_heightToWinner.end() && it->first <= height; ++it) {
        unique.insert(it->second);
    }

    m_cachedShortActiveMinersMut = static_cast<int>(unique.size());
    m_cachedShortAtHeightMut = height;
}

// ============================================================================
// Sybil Defense Phase 4: Correlated Availability Detection
// ============================================================================

std::vector<CCooldownTracker::CorrelatedGroup> CCooldownTracker::DetectCorrelatedGroups(
    int currentHeight,
    int lookbackBlocks,
    int proximityBlocks,
    int minGroupSize) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<CorrelatedGroup> result;

    int startHeight = std::max(1, currentHeight - lookbackBlocks);

    // Build per-MIK activity ranges: first and last block mined in the lookback window
    struct MIKActivity {
        Address addr;
        int firstSeen;  // first block mined in window
        int lastSeen;   // last block mined in window
    };

    std::map<Address, MIKActivity> activity;
    for (auto it = m_heightToWinner.lower_bound(startHeight);
         it != m_heightToWinner.end() && it->first <= currentHeight; ++it) {
        auto& a = activity[it->second];
        a.addr = it->second;
        if (a.firstSeen == 0) a.firstSeen = it->first;
        a.lastSeen = it->first;
    }

    // Detect "appearing" groups: MIKs whose firstSeen is within proximityBlocks of each other
    // (and whose firstSeen is well after the window start, indicating they weren't mining before)
    std::vector<MIKActivity> miners;
    for (auto& [addr, a] : activity) {
        if (a.firstSeen > startHeight + proximityBlocks) {  // appeared after window started
            miners.push_back(a);
        }
    }

    // Sort by firstSeen and group
    std::sort(miners.begin(), miners.end(),
              [](const MIKActivity& a, const MIKActivity& b) { return a.firstSeen < b.firstSeen; });

    std::vector<MIKActivity> currentGroup;
    for (size_t i = 0; i < miners.size(); ++i) {
        if (currentGroup.empty() ||
            miners[i].firstSeen - currentGroup.back().firstSeen <= proximityBlocks) {
            currentGroup.push_back(miners[i]);
        } else {
            if (static_cast<int>(currentGroup.size()) >= minGroupSize) {
                CorrelatedGroup g;
                g.transitionHeight = currentGroup[0].firstSeen;
                g.appearing = true;
                for (auto& m : currentGroup) g.miks.push_back(m.addr);
                result.push_back(std::move(g));
            }
            currentGroup.clear();
            currentGroup.push_back(miners[i]);
        }
    }
    if (static_cast<int>(currentGroup.size()) >= minGroupSize) {
        CorrelatedGroup g;
        g.transitionHeight = currentGroup[0].firstSeen;
        g.appearing = true;
        for (auto& m : currentGroup) g.miks.push_back(m.addr);
        result.push_back(std::move(g));
    }

    // Detect "disappearing" groups: MIKs whose lastSeen is within proximityBlocks
    // of each other AND well before the current tip (stopped mining together)
    std::vector<MIKActivity> stoppers;
    for (auto& [addr, a] : activity) {
        if (a.lastSeen < currentHeight - 20) {  // stopped mining at least 20 blocks ago
            stoppers.push_back(a);
        }
    }

    std::sort(stoppers.begin(), stoppers.end(),
              [](const MIKActivity& a, const MIKActivity& b) { return a.lastSeen < b.lastSeen; });

    currentGroup.clear();
    for (size_t i = 0; i < stoppers.size(); ++i) {
        if (currentGroup.empty() ||
            stoppers[i].lastSeen - currentGroup.back().lastSeen <= proximityBlocks) {
            currentGroup.push_back(stoppers[i]);
        } else {
            if (static_cast<int>(currentGroup.size()) >= minGroupSize) {
                CorrelatedGroup g;
                g.transitionHeight = currentGroup[0].lastSeen;
                g.appearing = false;
                for (auto& m : currentGroup) g.miks.push_back(m.addr);
                result.push_back(std::move(g));
            }
            currentGroup.clear();
            currentGroup.push_back(stoppers[i]);
        }
    }
    if (static_cast<int>(currentGroup.size()) >= minGroupSize) {
        CorrelatedGroup g;
        g.transitionHeight = currentGroup[0].lastSeen;
        g.appearing = false;
        for (auto& m : currentGroup) g.miks.push_back(m.addr);
        result.push_back(std::move(g));
    }

    return result;
}

// ---------------------------------------------------------------------------
// Layer 3 Sybil Defense: Registration Rate Tracking
// ---------------------------------------------------------------------------

void CCooldownTracker::OnRegistrationConnected(int height, const Address& mikId)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_heightToRegistration[height] = mikId;
}

int CCooldownTracker::GetRegistrationCount(int height, int window) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    int fromHeight = std::max(0, height - window + 1);
    int count = 0;
    auto it = m_heightToRegistration.lower_bound(fromHeight);
    auto end = m_heightToRegistration.upper_bound(height);
    for (; it != end; ++it) {
        ++count;
    }
    return count;
}
