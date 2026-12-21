// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <node/fork_manager.h>
#include <node/fork_candidate.h>
#include <node/blockchain_storage.h>
#include <node/block_index.h>
#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <consensus/vdf_validation.h>
#include <core/node_context.h>
#include <core/chainparams.h>
#include <net/block_fetcher.h>
#include <net/headers_manager.h>
#include <api/metrics.h>
#include <node/block_processing.h>
#include <dfmp/mik.h>
#include <dfmp/identity_db.h>

#include <cassert>
#include <cstdint>
#include <chrono>
#include <mutex>
#include <optional>
#include <cstdio>
#include <ctime>
#include <iostream>
#include <sstream>
#include <string>

// Format a 32-bit value as lower-case hex into a LOCAL buffer. Streaming the
// hex / dec manipulators into the shared std::cerr changes the stream's global
// format state, which races with every other thread writing to it; these
// refusal lines are reachable from several threads at once. "%x" with no
// padding prints exactly what the manipulator printed, so the text is unchanged.
static std::string HexU32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%x", static_cast<unsigned int>(v));
    return buf;
}

// External chainstate reference
extern CChainState g_chainstate;

// COORD A-2: the invalid-reason of a rejection that may clear later.
static const char* const kReasonFutureTimestamp = "Block timestamp too far in future";

// ============================================================================
// ForkCandidate Implementation
// ============================================================================

ForkCandidate::ForkCandidate(ForkStageMutex& stageLock, const uint256& forkTipHash, int32_t forkPointHeight,
                             int32_t expectedTipHeight,
                             const std::map<int32_t, uint256>& expectedHashes)
    : m_forkId(forkTipHash)
    , m_forkPointHeight(forkPointHeight)
    , m_expectedTipHeight(expectedTipHeight)
    , m_lock(stageLock)
    , m_expectedHashes(expectedHashes)
    , m_lastBlockTime(std::chrono::steady_clock::now())
{
    // NETH-4 fold R3 (mixed-fork invariant): a fork is either fully hash-mapped
    // over its WHOLE range (forkPoint, expectedTip] or hash-less; never mixed.
    // A partial map (a gap in the ancestry walk) is normalised to empty here,
    // where the state is born, so no reader has to handle the third case. A
    // normalisation, not an assert: the input is peer-influenced header state.
    if (!m_expectedHashes.empty()) {
        const int64_t range = static_cast<int64_t>(expectedTipHeight) - forkPointHeight;
        const bool complete =
            static_cast<int64_t>(m_expectedHashes.size()) == range &&
            m_expectedHashes.begin()->first == forkPointHeight + 1 &&
            m_expectedHashes.rbegin()->first == expectedTipHeight;
        if (!complete) {
            std::cerr << "[ForkCandidate] expected-hash map is partial ("
                      << m_expectedHashes.size() << " of " << range
                      << ") - dropping to height-only" << std::endl;
            m_expectedHashes.clear();
        }
    }
    std::cout << "[ForkCandidate] Created: fork_point=" << forkPointHeight
              << " expected_tip=" << expectedTipHeight
              << " blocks_needed=" << (expectedTipHeight - forkPointHeight)
              << " expected_hashes=" << expectedHashes.size()
              << " id=" << forkTipHash.GetHex().substr(0, 16) << "..." << std::endl;
}

bool ForkCandidate::IsExpectedBlock(const uint256& hash, int32_t height) const
{
    // First check height range
    if (height <= m_forkPointHeight || height > m_expectedTipHeight) {
        return false;
    }

    StageGuard lock(m_lock);

    // If no expected hashes, fall back to height-only check
    if (m_expectedHashes.empty()) {
        return true;  // Height is in range, can't verify hash
    }

    // Check if hash matches expected
    auto it = m_expectedHashes.find(height);
    if (it == m_expectedHashes.end()) {
        // No expected hash at this height. NETH-4 fold R3: the constructor
        // guarantees a non-empty map covers the whole range, so this is
        // unreachable; a mapped fork accepts only mapped hashes, so the
        // unreachable path fails CLOSED.
        std::cerr << "[ForkCandidate] No expected hash for height " << height << std::endl;
        return false;
    }

    if (it->second != hash) {
        std::cerr << "[ForkCandidate] Hash mismatch at height " << height
                  << " expected=" << it->second.GetHex().substr(0, 16)
                  << " got=" << hash.GetHex().substr(0, 16) << std::endl;
        return false;
    }

    return true;
}

bool ForkCandidate::HasExpectedHashes() const
{
    StageGuard lock(m_lock);
    return !m_expectedHashes.empty();
}

uint256 ForkCandidate::GetExpectedHashAtHeight(int32_t height) const
{
    StageGuard lock(m_lock);
    auto it = m_expectedHashes.find(height);
    return (it != m_expectedHashes.end()) ? it->second : uint256();
}

bool ForkCandidate::AddBlock(const CBlock& block, const uint256& hash, int32_t height)
{
    StageGuard lock(m_lock);

    // Check height is in valid range
    if (height <= m_forkPointHeight || height > m_expectedTipHeight) {
        std::cerr << "[ForkCandidate] Block height " << height << " out of range ["
                  << (m_forkPointHeight + 1) << ", " << m_expectedTipHeight << "]" << std::endl;
        return false;
    }

    // Check for duplicate
    if (m_blocks.find(height) != m_blocks.end()) {
        std::cout << "[ForkCandidate] Duplicate block at height " << height << ", ignoring" << std::endl;
        return true;  // Not an error, just a duplicate
    }

#ifndef NDEBUG
    // Fold R7 (A1 residual): every staging entry must hand over a body bound to its header (the P2P
    // path through the ProcessNewBlock gate, the IBD re-feed through its own gate). Debug builds log a
    // violation; it does not refuse (tests stage synthetic bodies under fabricated hashes).
    {
        std::string bindErr;
        if (!BlockBodyCommitsToItsHeader(block, bindErr)) {
            std::cerr << "[ForkCandidate] DEBUG: staged body at height " << height
                      << " does not commit to its header (" << bindErr << ")" << std::endl;
        }
    }
#endif

    // Add the block
    m_blocks.emplace(height, ForkBlock(block, hash, height));
    // NETH-4 fold R1 (F-3): staging a block does NOT refresh the activity stamp
    // (m_lastBlockTime). Only a block that passes pre-validation does
    // (SetBlockVerdict(PREVALIDATED) -> stamp), so junk that is staged and then
    // dropped can never postpone the fork timeout, with nothing to undo.

    std::cout << "[ForkCandidate] Added block at height " << height
              << " (" << m_blocks.size() << "/" << GetBlockCount() << " received)"
              << " hash=" << hash.GetHex().substr(0, 16) << "..." << std::endl;

    return true;
}

bool ForkCandidate::HashMatchesExpected(const uint256& hash, int32_t height) const
{
    StageGuard lock(m_lock);
    auto it = m_expectedHashes.find(height);
    return it != m_expectedHashes.end() && !it->second.IsNull() && it->second == hash;
}

std::map<int32_t, uint256> ForkCandidate::GetExpectedHashesSnapshot() const
{
    StageGuard lock(m_lock);
    return m_expectedHashes;
}

bool ForkCandidate::RemoveBlockIfHash(int32_t height, const uint256& hash)
{
    StageGuard lock(m_lock);
    auto it = m_blocks.find(height);
    if (it == m_blocks.end() || it->second.hash != hash) return false;
    m_blocks.erase(it);
    return true;
}

std::vector<uint256> ForkCandidate::GetRequestedHashesSnapshot() const
{
    StageGuard lock(m_lock);
    std::vector<uint256> out;
    out.reserve(m_expectedHashes.size() + m_retiredHashes.size());
    for (const auto& kv : m_expectedHashes) out.push_back(kv.second);
    out.insert(out.end(), m_retiredHashes.begin(), m_retiredHashes.end());
    return out;
}

bool ForkCandidate::GetBlockHashAtHeight(int32_t height, uint256& hashOut) const
{
    StageGuard lock(m_lock);
    auto it = m_blocks.find(height);
    if (it == m_blocks.end()) return false;
    hashOut = it->second.hash;
    return true;
}

bool ForkCandidate::CopyBlockAtHeight(int32_t height, CBlock& blockOut, uint256& hashOut) const
{
    StageGuard lock(m_lock);
    auto it = m_blocks.find(height);
    if (it == m_blocks.end()) return false;
    blockOut = it->second.block;
    hashOut = it->second.hash;
    return true;
}

bool ForkCandidate::HasBlockAtHeight(int32_t height) const
{
    StageGuard lock(m_lock);
    return m_blocks.find(height) != m_blocks.end();
}

std::optional<ForkBlockStatus> ForkCandidate::GetBlockStatus(int32_t height) const
{
    StageGuard lock(m_lock);
    auto it = m_blocks.find(height);
    if (it == m_blocks.end()) return std::nullopt;
    return it->second.status;
}

std::optional<ForkBlock> ForkCandidate::CopyForkBlockAtHeight(int32_t height) const
{
    StageGuard lock(m_lock);
    auto it = m_blocks.find(height);
    if (it == m_blocks.end()) return std::nullopt;
    return it->second;
}

bool ForkCandidate::SetBlockVerdict(int32_t height, const uint256& hash, ForkBlockStatus status,
                                    const std::string& reason)
{
    StageGuard lock(m_lock);
    auto it = m_blocks.find(height);
    if (it == m_blocks.end() || it->second.hash != hash) {
        std::cerr << "[ForkCandidate] SetBlockVerdict: no staged block " << hash.GetHex().substr(0, 16)
                  << " at height " << height << " - verdict not committed" << std::endl;
        return false;
    }
    it->second.status = status;
    it->second.invalidReason = reason;
    // NETH-4 fold R1 (F-3) + R3: the activity stamp advances only on a block that
    // passed the full pre-validation, and it lands on the candidate that HOLDS
    // the block.
    if (status == ForkBlockStatus::PREVALIDATED) {
        m_lastBlockTime = std::chrono::steady_clock::now();
    }
    return true;
}

bool ForkCandidate::HasAllBlocks() const
{
    StageGuard lock(m_lock);
    int expected = m_expectedTipHeight - m_forkPointHeight;
    return static_cast<int>(m_blocks.size()) >= expected;
}

bool ForkCandidate::AllBlocksPrevalidated() const
{
    StageGuard lock(m_lock);

    if (!HasAllBlocks()) {
        return false;
    }

    for (const auto& [height, forkBlock] : m_blocks) {
        if (forkBlock.status != ForkBlockStatus::PREVALIDATED) {
            return false;
        }
    }
    return true;
}

bool ForkCandidate::AllReceivedBlocksPrevalidated() const
{
    StageGuard lock(m_lock);

    if (m_blocks.empty()) {
        return false;  // No blocks received yet
    }

    for (const auto& [height, forkBlock] : m_blocks) {
        if (forkBlock.status != ForkBlockStatus::PREVALIDATED) {
            return false;
        }
    }
    return true;
}

int32_t ForkCandidate::GetHighestPrevalidatedHeight() const
{
    StageGuard lock(m_lock);

    int32_t highest = -1;
    for (const auto& [height, forkBlock] : m_blocks) {
        if (forkBlock.status == ForkBlockStatus::PREVALIDATED && height > highest) {
            highest = height;
        }
    }
    return highest;
}

bool ForkCandidate::CopyHighestIndexedPrevalidated(const std::function<bool(const uint256&)>& indexed,
                                                   CBlock& blockOut, uint256& hashOut, int32_t& heightOut) const
{
    StageGuard lock(m_lock);
    for (auto it = m_blocks.rbegin(); it != m_blocks.rend(); ++it) {
        if (it->second.status != ForkBlockStatus::PREVALIDATED) continue;
        if (!indexed(it->second.hash)) continue;
        blockOut = it->second.block;
        hashOut = it->second.hash;
        heightOut = it->first;
        return true;
    }
    return false;
}

int32_t ForkCandidate::GetReceivedBlockCount() const
{
    StageGuard lock(m_lock);
    return static_cast<int32_t>(m_blocks.size());
}

bool ForkCandidate::IsTimedOut() const
{
    StageGuard lock(m_lock);
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_lastBlockTime);
    return elapsed.count() >= GetTimeoutSeconds();
}

int ForkCandidate::GetTimeoutSeconds() const
{
    int blocks_needed = m_expectedTipHeight - m_forkPointHeight;
    return std::min(600, 60 + (blocks_needed / 10) * 5);
}

void ForkCandidate::UpdateExpectedHash(int32_t height, const uint256& newHash)
{
    StageGuard lock(m_lock);
    auto it = m_expectedHashes.find(height);
    if (it != m_expectedHashes.end()) {
        // NETH-4 fold R1 (F-5): remember the superseded hash -- the fork may have
        // an in-flight request for it, and the cancel's hash-keyed clear must
        // release that too.
        if (it->second != newHash && !it->second.IsNull()) {
            m_retiredHashes.push_back(it->second);
        }
        it->second = newHash;
    }
}

void ForkCandidate::SetLastBlockTimeForTest(std::chrono::steady_clock::time_point t)
{
    StageGuard lock(m_lock);
    m_lastBlockTime = t;
}

void ForkCandidate::TouchLastBlockTime()
{
    StageGuard lock(m_lock);
    m_lastBlockTime = std::chrono::steady_clock::now();
}

int ForkCandidate::RecordHashMismatch(const uint256& hash)
{
    StageGuard lock(m_lock);
    if (!m_countedMismatchHashes.insert(hash).second) return 0;  // already counted
    return ++m_hashMismatchCount;
}

bool ForkCandidate::IsMismatchCounted(const uint256& hash) const
{
    StageGuard lock(m_lock);
    return m_countedMismatchHashes.count(hash) > 0;
}

bool ForkCandidate::HasExcessiveHashMismatches() const
{
    StageGuard lock(m_lock);
    return m_hashMismatchCount >= MAX_HASH_MISMATCHES;
}

int ForkCandidate::GetHashMismatchCount() const
{
    StageGuard lock(m_lock);
    return m_hashMismatchCount;
}

void ForkCandidate::AddForkIdentity(const std::vector<uint8_t>& identity, const std::vector<uint8_t>& pubkey)
{
    StageGuard lock(m_lock);
    m_forkIdentities[identity] = pubkey;
    std::cout << "[ForkCandidate] Cached fork identity: "
              << (identity.size() >= 8 ?
                  (std::to_string(identity[0]) + std::to_string(identity[1]) + "...") : "?")
              << std::endl;
}

bool ForkCandidate::GetForkIdentity(const std::vector<uint8_t>& identity, std::vector<uint8_t>& pubkey) const
{
    StageGuard lock(m_lock);
    auto it = m_forkIdentities.find(identity);
    if (it != m_forkIdentities.end()) {
        pubkey = it->second;
        return true;
    }
    return false;
}

std::string ForkCandidate::GetStats() const
{
    StageGuard lock(m_lock);
    std::ostringstream ss;

    int pending = 0, powValid = 0, prevalidated = 0, invalid = 0;
    for (const auto& [height, forkBlock] : m_blocks) {
        switch (forkBlock.status) {
            case ForkBlockStatus::PENDING: pending++; break;
            case ForkBlockStatus::POW_VALID: powValid++; break;
            case ForkBlockStatus::PREVALIDATED: prevalidated++; break;
            case ForkBlockStatus::INVALID: invalid++; break;
        }
    }

    ss << "ForkCandidate[id=" << m_forkId.GetHex().substr(0, 16) << "..."
       << " fork_point=" << m_forkPointHeight
       << " tip=" << m_expectedTipHeight
       << " blocks=" << m_blocks.size() << "/" << GetBlockCount()
       << " (pending=" << pending
       << " pow_valid=" << powValid
       << " prevalidated=" << prevalidated
       << " invalid=" << invalid << ")]";

    return ss.str();
}

// ============================================================================
// ForkManager Implementation
// ============================================================================

ForkManager& ForkManager::GetInstance()
{
    static ForkManager instance;
    return instance;
}

// ----------------------------------------------------------------------------
// NETH-4 fold R5/R6: publication (the ONLY writer of the published fork flags).
// m_publishMutex is a LEAF: nothing is taken inside it. PublishLocked calls only
// g_metrics.SetForkDetected / ClearForkDetected, which are lock-free atomic
// stores (api/metrics.h), so the edge PublishLocked -> metrics adds no lock
// (fold R6, seat B LOW). Callers hold the stage lock, cs_main or cs_headers
// above it; none of those is ever taken inside.
//
// Fold R6 (Q11 policy a): TWO outputs, computed together under the same mutex:
//
//   MINING-PAUSE bit  (g_node_context.fork_detected; read by the node main
//   loops). Set iff ALL of:
//     * a candidate is active;
//     * at least one of its blocks at a height ABOVE our tip height is
//       PREVALIDATED (m_prevalidatedHeight > m_tipHeight; an unknown tip
//       height never pauses: fold R7, fail OPEN);
//     * its claimed tip work beats our tip's work (an unknown claim or an
//       unknown tip work never pauses: fold R7, fail OPEN).
//   Policy (a) is a positive-evidence rule: unknown is not "more". Headers and
//   claims alone NEVER pause mining.
//
//   metrics gauge (g_metrics fork_detected): keeps OR semantics for
//   observability: (staged AND claim ahead of our tip) OR the header-level
//   "unknown parent while synced" signal (m_headerSignal). m_headerSignal feeds
//   ONLY this gauge.
// ----------------------------------------------------------------------------

void ForkManager::PublishLocked()
{
    // Fold R7 (A5): the PAUSE bit fails OPEN on unknown (policy (a) by the letter).
    const bool claimAhead = m_stagedActive &&
        (m_claimedKnown && m_tipKnown && ChainWorkGreaterThan(m_claimedWork, m_tipWork));
    const bool prevalidatedAboveTip = m_stagedActive && m_prevalidatedHeight >= 0 &&
        (m_tipKnown && m_prevalidatedHeight > m_tipHeight);
    const bool pauseBit = claimAhead && prevalidatedAboveTip;
    g_node_context.fork_detected.store(pauseBit);

    // The metrics gauge is observability only and keeps its fail-closed reading of unknown.
    const bool aheadByWork = m_stagedActive &&
        (!m_claimedKnown || !m_tipKnown || ChainWorkGreaterThan(m_claimedWork, m_tipWork));
    const bool gauge = aheadByWork || m_headerSignal;
    if (gauge) {
        g_metrics.SetForkDetected(true, aheadByWork ? m_publishedDepth : 0, aheadByWork ? m_publishedPoint : 0);
    } else {
        g_metrics.ClearForkDetected();
    }
}

void ForkManager::SetStagedActive(bool on, int32_t depth, int32_t point,
                                  bool claimedKnown, const uint256& claimed)
{
    // Fold R6 (F2): this NEVER touches m_tipKnown / m_tipWork / m_tipHeight (OnTipAdvanced owns them).
    std::lock_guard<std::mutex> g(m_publishMutex);
    m_stagedActive = on;
    m_publishedDepth = on ? depth : 0;
    m_publishedPoint = on ? point : 0;
    m_claimedKnown = on && claimedKnown;
    m_claimedWork = on ? claimed : uint256();
    m_prevalidatedHeight = -1;   // a new / ended candidate has no prevalidated block yet
    PublishLocked();
}

void ForkManager::RefreshPrevalidatedLocked()
{
    // Caller holds the stage lock: the candidate cannot change under us. The leaf mutex is taken
    // inside it (the established stage -> publish edge).
    AssertStageHeld();
    const int32_t h = m_activeFork ? m_activeFork->GetHighestPrevalidatedHeight() : -1;
    std::lock_guard<std::mutex> g(m_publishMutex);
    m_prevalidatedHeight = m_stagedActive ? h : -1;
    PublishLocked();
}

void ForkManager::SetHeaderForkPending(bool pending)
{
    std::lock_guard<std::mutex> g(m_publishMutex);
    m_headerSignal = pending;
    PublishLocked();
}

void ForkManager::OnTipAdvanced(const uint256& tipWork, int32_t tipHeight)
{
    std::lock_guard<std::mutex> g(m_publishMutex);
    // Fold R6 (F2): never move our tip knowledge BACKWARDS. A caller that read the tip before a
    // concurrent advance (the IBD tick racing the connect path) must not roll the pause bit back.
    // Equal work is accepted (same tip, or a tie whose height is whatever the latest caller saw).
    if (m_tipKnown && ChainWorkGreaterThan(m_tipWork, tipWork)) return;
    m_tipKnown = true;
    m_tipWork = tipWork;
    m_tipHeight = tipHeight;
    PublishLocked();
}

void ForkManager::PublishTipFromChainstate()
{
    // Fold R7 (A4): the tip is read and published under cs_main, the lock that defines it. The
    // publish mutex is a leaf under cs_main (the established edge). A rollback republishes under the
    // same lock (OnDeepRollback), so the two are totally ordered.
    CChainState::MainLockGuard main_lock(g_chainstate);
    if (const CBlockIndex* tip = g_chainstate.GetTip()) {
        OnTipAdvanced(tip->nChainWork, tip->nHeight);
    }
}

void ForkManager::ForgetTipKnowledge()
{
    // A deliberate rollback lowered our tip: forget it so the next OnTipAdvanced can re-establish
    // a LOWER value. This clears knowledge; it writes no tip value.
    std::lock_guard<std::mutex> g(m_publishMutex);
    m_tipKnown = false;
    PublishLocked();
}

// ----------------------------------------------------------------------------
// Fold R6 (F5): hash-keyed records
// ----------------------------------------------------------------------------

uint256 ForkManager::OurHashAt(int32_t height)
{
    if (height < 0) return uint256();
    CChainState::MainLockGuard main_lock(g_chainstate);
    CBlockIndex* tip = g_chainstate.GetTip();
    if (!tip || tip->nHeight < height) return uint256();
    const CBlockIndex* at = tip->GetAncestor(height);
    return at ? at->GetBlockHash() : uint256();
}

ForkManager::ForkRecord ForkManager::MakeRecord(int32_t point, const uint256& candTip)
{
    // Fold R7 (A3): ONE cs_main hold reads the fork-point block AND our tip. The record measures OUR
    // chain's movement from this tip; creating it moves nothing.
    ForkRecord rec;
    rec.set = true;
    rec.point = point;
    rec.candTip = candTip;
    CChainState::MainLockGuard main_lock(g_chainstate);
    CBlockIndex* tip = g_chainstate.GetTip();
    if (tip) {
        rec.tipHeight = tip->nHeight;
        rec.tipHash = tip->GetBlockHash();
        if (point >= 0 && tip->nHeight >= point) {
            if (const CBlockIndex* at = tip->GetAncestor(point)) rec.pointHash = at->GetBlockHash();
        }
    }
    return rec;
}

bool ForkManager::RecordRelevant(const ForkRecord& rec)
{
    // Fold R7: no null-hash fallback. The record applies while OUR block at the point is the one it
    // recorded (a point that was beyond our tip records null, and stays relevant only until our
    // chain has a block there).
    if (!rec.set) return false;
    return OurHashAt(rec.point) == rec.pointHash;
}

bool ForkManager::RecordProgressed(const ForkRecord& rec)
{
    // Fold R7 (A3): progress means OUR chain EXTENDED from the tip recorded with the record: our tip
    // is above that height AND our chain still contains the recorded tip. The point's presence in
    // our chain is NOT progress (it is below our tip at creation, which cleared every record on the
    // first tick). A record taken with no tip (tipHash null) has nothing to extend from.
    if (!rec.set || rec.tipHash.IsNull()) return false;
    CChainState::MainLockGuard main_lock(g_chainstate);
    CBlockIndex* tip = g_chainstate.GetTip();
    if (!tip || tip->nHeight <= rec.tipHeight) return false;
    const CBlockIndex* at = tip->GetAncestor(rec.tipHeight);
    return at && at->GetBlockHash() == rec.tipHash;
}

// ----------------------------------------------------------------------------
// Ledger reads and tick hooks
// ----------------------------------------------------------------------------

std::optional<ForkManager::ActiveSnapshot> ForkManager::ActiveForkSnapshot()
{
    StageGuard lock(m_stageMutex);
    if (!m_activeFork) return std::nullopt;
    ActiveSnapshot s;
    s.fork = m_activeFork;
    s.forkId = m_activeFork->GetForkId();
    s.forkPoint = m_activeFork->GetForkPointHeight();
    s.expectedTip = m_activeFork->GetExpectedTipHeight();
    return s;
}

bool ForkManager::ForkPointSuppressed(int32_t forkPoint, std::string* why, const uint256& candidateTip) const
{
    StageGuard lock(m_stageMutex);
    // BUG #278: a fork point whose chain switch already failed. Fold R6 (F5): the record is keyed
    // by the hash of the fork-point block of OUR chain, so it applies only while that block is
    // still our chain's block at that point.
    // Fold R7 (A3): a DIFFERENT candidate tip at the same point is new evidence (not suppressed);
    // an unknown tip (null) is the conservative reading.
    const bool sameCandidate = candidateTip.IsNull() || m_failed.candTip.IsNull() || candidateTip == m_failed.candTip;
    if (forkPoint > 0 && m_failed.set && forkPoint == m_failed.point && sameCandidate && RecordRelevant(m_failed)) {
        if (why) *why = "chain switch already failed at fork point " + std::to_string(forkPoint) + " (BUG #278)";
        return true;
    }
    // BUG #261: cooldown after a cancel at this fork point (same hash keying).
    if (forkPoint >= 0 && m_cooldown.set && forkPoint == m_cooldown.point) {
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - m_cooldownSince);
        if (elapsed.count() < FORK_COOLDOWN_SECS && RecordRelevant(m_cooldown)) {
            if (why) *why = "fork point " + std::to_string(forkPoint) + " cancelled " +
                            std::to_string(elapsed.count()) + "s ago (cooldown " +
                            std::to_string(FORK_COOLDOWN_SECS) + "s, BUG #261)";
            return true;
        }
    }
    return false;
}

void ForkManager::OnChainAdvanced(NodeContext& /*ctx*/, int32_t /*chainHeight*/)
{
    // Fold R7 (A3): progress of OUR chain from the recorded tip clears; nothing else does.
    StageGuard lock(m_stageMutex);
    if (m_cooldown.set && RecordProgressed(m_cooldown)) {
        m_cooldown = ForkRecord();
    }
    if (m_failed.set && RecordProgressed(m_failed)) {
        std::cout << "[FORK-RECOVERY] Our chain extended from the tip recorded at failed fork point " << m_failed.point
                  << " - clearing" << std::endl;
        m_failed = ForkRecord();
    }
}

void ForkManager::ClearCooldown()
{
    StageGuard lock(m_stageMutex);
    m_cooldown = ForkRecord();
}

void ForkManager::ClearFailedForkPoint()
{
    StageGuard lock(m_stageMutex);
    m_failed = ForkRecord();
}

void ForkManager::OnDeepRollback(NodeContext& ctx, int32_t forkPoint, const uint256& forkPointHash)
{
    {
        // Fold R7 (B): only a cooldown ABOVE the rollback target is moot; one at a lower point is
        // still about a fork our chain keeps.
        StageGuard lock(m_stageMutex);
        if (m_cooldown.set && m_cooldown.point >= forkPoint) m_cooldown = ForkRecord();
    }
    // Our tip just went DOWN: forget the old (higher) tip knowledge so the republish can lower it.
    // Fold R7 (A4): the forget and the republish are ONE cs_main hold, so they are totally ordered
    // against PublishTipFromChainstate on the other threads and no "tip unknown" window remains.
    {
        CChainState::MainLockGuard main_lock(g_chainstate);
        ForgetTipKnowledge();
        PublishTipFromChainstate();   // nests its own MainLockGuard: relies on cs_main being recursive
    }
    // Chain-state side of the rollback (the former caller-side clears). No fork lock is held here.
    if (ctx.headers_manager) ctx.headers_manager->ClearAboveHeight(forkPoint, forkPointHash);
    if (ctx.block_fetcher) ctx.block_fetcher->ClearAboveHeight(forkPoint);
    if (ctx.block_tracker) ctx.block_tracker->ClearAboveHeight(forkPoint);
}

void ForkManager::OperatorReset(NodeContext& ctx, const std::string& detail)
{
    {
        StageGuard lock(m_stageMutex);
        if (m_activeFork) {
            CancelLocked(ctx, m_activeFork, CancelReason::Operator, detail);
        }
        m_cooldown = ForkRecord();
        m_failed = ForkRecord();
    }
    // invalidateblock may have lowered our tip: forget the old tip knowledge.
    ForgetTipKnowledge();
    SetHeaderForkPending(false);
}

// ----------------------------------------------------------------------------
// Transitions
// ----------------------------------------------------------------------------

ForkTransition ForkManager::CreateForkCandidate(
    NodeContext& ctx,
    const uint256& forkTipHash,
    int32_t currentChainHeight,
    int32_t forkPointHeight,
    int32_t expectedTipHeight,
    const std::map<int32_t, uint256>& expectedHashes,
    const uint256& claimedWork)
{
    (void)ctx;
    ForkTransition r;
    StageGuard lock(m_stageMutex);

    // Only one active fork at a time
    if (m_activeFork) {
        r.detail = "already have active fork " + m_activeFork->GetForkId().GetHex().substr(0, 16);
        std::cerr << "[ForkManager] Cannot create fork - " << r.detail << std::endl;
        return r;   // Refused
    }

    // Validate parameters
    if (forkPointHeight < 0 || expectedTipHeight <= forkPointHeight) {
        r.detail = "invalid fork parameters";
        std::cerr << "[ForkManager] Invalid fork parameters: fork_point=" << forkPointHeight
                  << " expected_tip=" << expectedTipHeight << std::endl;
        return r;
    }

    // BUG #278 / BUG #261 live INSIDE the transition, so a creator cannot skip them.
    std::string why;
    if (ForkPointSuppressed(forkPointHeight, &why, forkTipHash)) {
        r.detail = why;
        std::cerr << "[ForkManager] Refusing fork at point " << forkPointHeight << ": " << why << std::endl;
        return r;
    }

    // Deep forks (> MAX_AUTO_REORG_DEPTH) are handled by DisconnectToHeight()
    // in AttemptForkRecovery() before reaching this point.
    // ActivateBestChain() enforces Consensus::MAX_REORG_DEPTH for shallow forks.

    m_activeFork = std::make_shared<ForkCandidate>(m_stageMutex, forkTipHash, forkPointHeight, expectedTipHeight, expectedHashes);
    std::cout << "[ForkManager] Created fork candidate: " << m_activeFork->GetStats() << std::endl;

    // Today's height-keyed clear (formerly ibd AttemptForkRecovery).
    ClearInFlightState(ctx, forkPointHeight, nullptr);

    // Fold R6 (F2): creation reads NO tip state and publishes none. Our tip work / height are
    // written ONLY by OnTipAdvanced (a snapshot taken here, after the cs_main release, could roll
    // back a concurrent OnTipAdvanced and leave the pause bit stale). Under policy (a) the new
    // candidate pauses nothing until one of its blocks is PREVALIDATED above our tip.
    SetStagedActive(true, currentChainHeight - forkPointHeight, forkPointHeight,
                    !claimedWork.IsNull(), claimedWork);

    r.outcome = ForkOutcome::Created;
    r.fork = m_activeFork;
    r.forkPoint = forkPointHeight;
    r.expectedTip = expectedTipHeight;
    return r;
}

void ForkManager::AssertStageHeld() const
{
    assert(m_stageMutex.HeldByThisThread());
}

ForkTransition ForkManager::CancelLocked(NodeContext& ctx, std::shared_ptr<ForkCandidate> fork,
                                         CancelReason why, const std::string& detail)
{
    // Caller holds the stage lock and has verified identity (m_activeFork == fork).
    ForkTransition r;
    r.fork = fork;
    r.forkPoint = fork->GetForkPointHeight();
    r.expectedTip = fork->GetExpectedTipHeight();
    r.receivedCount = fork->GetReceivedBlockCount();
    r.timeoutSecs = fork->GetTimeoutSeconds();

    std::cout << "[ForkManager] Canceling fork: " << detail << std::endl;
    std::cout << "[ForkManager] Fork stats: " << fork->GetStats() << std::endl;

    m_activeFork.reset();
    ClearInFlightState(ctx, r.forkPoint, fork.get());

    // Cooldown policy, applied on EVERY thread, keyed on the CANCELLED fork's own point.
    const bool cooldown = (why == CancelReason::ExcessiveMismatches) ||
                          (why == CancelReason::Timeout && r.receivedCount == 0);
    if (cooldown) {
        m_cooldown = MakeRecord(r.forkPoint);   // fold R7 (A3): keyed by the fork-point block and our tip
        m_cooldownSince = std::chrono::steady_clock::now();
    }
    // Fold R6 (F1): the BUG#273 escalation rolls the chain back to the fork point and resyncs, so
    // the cooldown must not outlive it. The policy is committed HERE, in the identity-checked
    // transition, not by the caller. (Applied after the cooldown start: an Escalation never starts one.)
    if (why == CancelReason::Escalation) {
        m_cooldown = ForkRecord();
    }
    r.cooldownStarted = cooldown;
    SetStagedActive(false, 0, 0, false, uint256());

    r.outcome = ForkOutcome::Cancelled;
    return r;
}

ForkTransition ForkManager::CancelFork(NodeContext& ctx, const std::shared_ptr<ForkCandidate>& expected,
                                       CancelReason why, const std::string& detail)
{
    StageGuard lock(m_stageMutex);

    // NETH-4 fold R3: the transition names its target. A stale snapshot (the
    // fork it saw was already cancelled, or replaced by a new candidate) must
    // not cancel whatever is active now.
    if (!expected || m_activeFork != expected) {
        std::cout << "[ForkManager] Stale cancel ignored (" << detail << ")" << std::endl;
        ForkTransition r;
        r.outcome = ForkOutcome::Stale;
        return r;
    }
    return CancelLocked(ctx, expected, why, detail);
}

ForkTransition ForkManager::CancelActive(NodeContext& ctx, CancelReason why, const std::string& detail)
{
    StageGuard lock(m_stageMutex);
    if (!m_activeFork) {
        ForkTransition r;
        r.outcome = ForkOutcome::Stale;
        return r;
    }
    return CancelLocked(ctx, m_activeFork, why, detail);
}

ForkTransition ForkManager::CancelIfTimedOut(NodeContext& ctx)
{
    // NETH-4 fold R4: check + cancel are ONE hold, so a P2P thread that
    // refreshes or cancels the fork between the two cannot leave the caller
    // running side effects for a fork that was not timed out / not cancelled.
    StageGuard lock(m_stageMutex);
    if (!m_activeFork || !m_activeFork->IsTimedOut()) {
        ForkTransition r;
        r.outcome = ForkOutcome::Stale;
        return r;
    }
    std::shared_ptr<ForkCandidate> fork = m_activeFork;
    std::cout << "[ForkManager] Fork timed out (" << fork->GetTimeoutSeconds()
              << "s since last block)" << std::endl;
    return CancelLocked(ctx, fork, CancelReason::Timeout,
                        "Timeout - no blocks delivered in " + std::to_string(fork->GetTimeoutSeconds()) + "s");
}

std::shared_ptr<ForkCandidate> ForkManager::GetActiveFork()
{
    StageGuard lock(m_stageMutex);
    return m_activeFork;
}

bool ForkManager::HasActiveFork() const
{
    StageGuard lock(m_stageMutex);
    return m_activeFork != nullptr;
}

bool ForkManager::IsBlockForActiveFork(const uint256& blockHash, int32_t height) const
{
    StageGuard lock(m_stageMutex);

    if (!m_activeFork) {
        return false;
    }

    // Check if height is in fork range
    int32_t forkPoint = m_activeFork->GetForkPointHeight();
    int32_t expectedTip = m_activeFork->GetExpectedTipHeight();

    return (height > forkPoint && height <= expectedTip);
}

bool ForkManager::CheckFixedNBitsWorkRule(const CBlock& block, int32_t height)
{
    // Step 2a body (v4.5.3 parity), shared by PreValidateBlock and
    // PassesWorkGate. Returns false when the block violates the fixed-nBits
    // work rule; true when it passes or the rule does not apply.
    const Dilithion::ChainParams* workParams = Dilithion::g_chainParams;
    const bool fixedNBitsChain = workParams && (workParams->IsDilV() || workParams->IsRegtest());
    if (fixedNBitsChain && workParams->NBitsConnectEqualityInForce(height)) {
        uint256 target;
        const uint32_t requiredNBits =
            GetNextWorkRequired(nullptr, static_cast<int64_t>(block.nTime));
        if (!IsValidPoWTarget(block.nBits, target) || block.nBits != requiredNBits) {
            std::cerr << "[ForkManager] Block " << height
                      << " fails the fixed-nBits work rule: block=0x" << HexU32(block.nBits)
                      << " required=0x" << HexU32(requiredNBits) << std::endl;
            return false;
        }
    }
    return true;
}

bool ForkManager::OwnWorkVerdict(const CBlock& block, const uint256& hash, int32_t height)
{
    // Fold R6 (F6): WHY a VDF verdict computed here binds to the block hash it is keyed on.
    //   header hash  ⊃ vdfOutput, vdfProofHash   (primitives/block.cpp SerializeHeader: the VDF
    //                                             extension is part of the hashed 144-byte header;
    //                                             CBlockHeader::ComputeHash = SHA3-256 of it)
    //   vdfProofHash ⊃ proof bytes               (consensus/vdf_validation.cpp CheckVDFProof, step 5:
    //                                             SHA3-256(proof extracted from the coinbase
    //                                             scriptSig) == block.vdfProofHash, else rejected;
    //                                             ValidatePoW below calls it for every VDF block
    //                                             above vdfAssumeValidHeight)
    //   merkle root  ⊃ coinbase ⊃ proof bytes    (the proof lives in the coinbase scriptSig)
    // So equal hash => equal header => equal vdfProofHash => the SAME proof bytes: a verdict keyed
    // by (hash) cannot be replayed onto a body carrying a different proof (the staged-hash binding
    // in PreValidateBlock rests on this chain). The fixed-nBits rule is a pure function of the
    // header, which the hash also commits to.
    if (!ValidatePoW(block, hash, height)) return false;
    return CheckFixedNBitsWorkRule(block, height);
}

bool ForkManager::PassesWorkGate(const CBlock& block, const uint256& hash, int32_t height,
                                 std::optional<bool> ownWork)
{
    // NETH-4: the full work section of PreValidateBlock (Step 2 + Step 2a),
    // with no side effects. Legacy: CheckProofOfWork(ownHash, nBits). VDF:
    // ValidatePoW (proof) + the fixed-nBits rule, because the proof does not
    // bind nBits (a replayed honest proof with altered nBits passes Step 2).
    // NETH-4 fold R4: the pure part may arrive precomputed (computed by the
    // caller BEFORE it took the stage lock); otherwise it is computed here.
    // The verdict is the same either way.
    if (!(ownWork.has_value() ? *ownWork : OwnWorkVerdict(block, hash, height))) return false;

    // NETH-4 fold R2 (Core ContextualCheckBlockHeader "bad-diffbits"): on a
    // NON-fixed-nBits chain (DIL mainnet / testnet) the work above only proves
    // work against the block's OWN claimed nBits, so an attacker can mine real
    // RandomX work at powLimit and count it. Price the count at the REQUIRED
    // difficulty: the parent must be known and block.nBits must equal
    // GetNextWorkRequired(parent), the very function the G7 connect check
    // (chain.cpp ConnectTip, nBitsConnectInvariantHeight) calls. Counting
    // only: a false here refuses, bans and invalidates nothing, so it needs no
    // activation gating. Fixed-nBits chains (DilV, regtest) are handled by the
    // rule above (required nBits == genesisNBits whatever the parent).
    const Dilithion::ChainParams* wp = Dilithion::g_chainParams;
    if (wp && !(wp->IsDilV() || wp->IsRegtest())) {
        // GetNextWorkRequired WALKS the index via pprev, so the parent lookup
        // and the whole computation run under cs_main (the idiom of
        // block_validation_queue.cpp). The parent must be in the block index:
        // the computation needs a CBlockIndex, and a header known only to the
        // headers manager carries none (that case is not counted).
        // LOCK ORDER: cs_main is already a leaf under the stage lock (R1
        // argument; GetBlockIndex/ValidateMIK take it inside the stage
        // region). It is taken here with no other lock held except the stage
        // lock, and nothing under cs_main takes the stage lock.
        CChainState::MainLockGuard main_lock(g_chainstate);
        CBlockIndex* pParent = g_chainstate.GetBlockIndex(block.hashPrevBlock);
        if (!pParent) return false;
        bool anchorMissing = false;
        const uint32_t requiredNBits =
            GetNextWorkRequired(pParent, static_cast<int64_t>(block.nTime), &anchorMissing);
        if (anchorMissing) return false;   // state unavailable is not a verdict: not counted
        if (block.nBits != requiredNBits) return false;
    }
    return true;
}

bool ForkManager::PreValidateBlock(ForkBlock& forkBlock, CBlockchainDB& db, ForkCandidate& fork,
                                   std::optional<std::pair<uint256, bool>> ownWorkForHash)
{
    // NETH-4 fold R3: the pure kernel. It takes the (recursive) stage lock
    // itself, so m_activeFork (read below for the fork point and the MIK
    // identity cache) is the same candidate the caller holds when called from a
    // stage region. It writes the verdict into the ForkBlock it was GIVEN and
    // does not stamp any candidate's timeout (SetBlockVerdict does).
    (void)db;
    StageGuard stageGuard(m_stageMutex);
    std::cout << "[ForkManager] Pre-validating block at height " << forkBlock.height
              << " hash=" << forkBlock.hash.GetHex().substr(0, 16) << "..." << std::endl;

    // NETH-4 fold R7e (Q4c): bind the body to the header BEFORE any verdict is written. A real header
    // carrying a junk body would otherwise be committed PREVALIDATED (refreshing the active-fork timeout
    // stamp) and only dropped later at the non-intrinsic merkle / parse sites. A mismatch is a TRANSIENT
    // refusal: the caller drops the slot without a commit, so nothing is stamped.
    {
        std::string bindErr;
        if (!BlockBodyCommitsToItsHeader(forkBlock.block, bindErr)) {
            forkBlock.status = ForkBlockStatus::INVALID;
            forkBlock.invalidReason = "Body does not commit to its header";
            forkBlock.rejectKind = ForkRejectKind::Transient;
            std::cerr << "[ForkManager] Block " << forkBlock.height << " body does not commit to its header ("
                      << bindErr << ")" << std::endl;
            return false;
        }
    }

    // The reward transaction's shape (CBlockValidator::CheckRewardShape), judged from the block alone, so a block
    // that breaks it is refused here, before any fork is activated and before the tip comes off. A body that cannot
    // be read is not a verdict: Step 1 below refuses it.
    {
        CBlockValidator shapeValidator;
        std::vector<CTransactionRef> shapeTxs;
        std::string shapeErr;
        if (shapeValidator.DeserializeBlockTransactions(forkBlock.block, shapeTxs, shapeErr) && !shapeTxs.empty() &&
            !CBlockValidator::CheckRewardShape(*shapeTxs[0], static_cast<uint32_t>(forkBlock.height), shapeErr)) {
            forkBlock.status = ForkBlockStatus::INVALID;
            forkBlock.invalidReason = shapeErr;
            forkBlock.rejectKind = ForkRejectKind::Definitive;
            std::cerr << "[ForkManager] Block " << forkBlock.height << " failed the reward shape check: " << shapeErr << std::endl;
            return false;
        }
    }

    // Step 1: Validate block structure
    bool structureTransient = false;
    if (!ValidateBlockStructure(forkBlock.block, &structureTransient)) {
        forkBlock.status = ForkBlockStatus::INVALID;
        forkBlock.invalidReason = structureTransient ? kReasonFutureTimestamp : "Invalid block structure";
        forkBlock.rejectKind = structureTransient ? ForkRejectKind::Transient : ForkRejectKind::Definitive;
        std::cerr << "[ForkManager] Block " << forkBlock.height << " failed structure check" << std::endl;
        return false;
    }

    // NETH-4 fold R5 (F5): a verdict precomputed OUTSIDE the hold is used only
    // when it is bound to THIS staged block's hash (a duplicate AddBlock keeps
    // the first block at a height, so the incoming hash can differ; then the
    // verdict is recomputed). The verdict is a pure function of
    // (block, hash, height), and the hash commits to the header whose merkle
    // root commits to the body, so hash equality implies the same block.
    // It covers Step 2 and Step 2a ONLY; Step 2b (contextual nBits) is always
    // computed here.
    const bool boundOwnWork = ownWorkForHash.has_value() && ownWorkForHash->first == forkBlock.hash;
    if (boundOwnWork && !ownWorkForHash->second) {
        forkBlock.status = ForkBlockStatus::INVALID;
        forkBlock.invalidReason = "Invalid proof of work";
        forkBlock.rejectKind = ForkRejectKind::Definitive;
        std::cerr << "[ForkManager] Block " << forkBlock.height << " failed the work check (precomputed verdict)" << std::endl;
        return false;
    }

    // Step 2: Validate PoW
    if (!boundOwnWork && !ValidatePoW(forkBlock.block, forkBlock.hash, forkBlock.height)) {
        forkBlock.status = ForkBlockStatus::INVALID;
        forkBlock.invalidReason = "Invalid proof of work";
        forkBlock.rejectKind = ForkRejectKind::Definitive;
        std::cerr << "[ForkManager] Block " << forkBlock.height << " failed PoW check" << std::endl;
        return false;
    }

    // Step 2a (v4.5.3 parity): the work rule on a fixed-nBits chain.
    // ValidatePoW checks that a VDF block's nBits is a valid target and
    // verifies its proof (above vdfAssumeValidHeight), but the proof's
    // challenge does not bind nBits to genesisNBits, and Step 2b judges nBits
    // only for the first fork block above the checkpoint, so without this a later fork
    // block with a wrong nBits was pre-validated and skipped Phase 2 of
    // ProcessNewBlock. On DilV / regtest the required nBits is genesisNBits
    // whatever the parent (GetNextWorkRequired's fixed branch), so the connect
    // gate's predicate is judged here for every fork block at or above the
    // knob, with no parent lookup (a later fork block's parent is not in our
    // index; see Step 2b). Same knob as the connect gate. DIL mainnet and
    // testnet are not fixed-nBits chains: untouched. (ProcessNewBlock PHASE 1.4
    // refuses such a block before it gets here; this keeps the fork path's own
    // verdict honest.)
    // (The knob is read through ChainParams::NBitsConnectEqualityInForce, the
    // one predicate of the connect gate: gate > 0 && height >= gate.)
    if (!boundOwnWork && !CheckFixedNBitsWorkRule(forkBlock.block, forkBlock.height)) {
        forkBlock.status = ForkBlockStatus::INVALID;
        forkBlock.invalidReason = "Wrong difficulty (nBits != fixed genesisNBits)";
        forkBlock.rejectKind = ForkRejectKind::Definitive;
        return false;
    }

    // Step 2b: Validate nBits matches expected ASERT difficulty
    // Without this check, blocks with wrong difficulty (easier nBits) pass PoW
    // validation but diverge from consensus.
    // Skip for blocks at or below checkpoint height (those blocks are trusted).
    //
    // BUG FIX: Only validate nBits for the first fork block (fork_point + 1).
    // For subsequent fork blocks, the parent is another fork block that isn't in
    // our chain index, so GetAncestor returns OUR block at that height (wrong chain).
    // This produces incorrect expected nBits because the parent has different
    // timestamps/difficulty. Full nBits validation runs during ConnectTip on
    // DilV and regtest from height 1, and on DIL from its v4.6.0 activation
    // height (nBitsConnectInvariantHeight, tier G7). Below that DIL height, and
    // on testnet (whose knob is 0), ConnectTip does not judge nBits; as in
    // v4.5.2 it is judged only at arrival, and only when the parent is on the
    // active chain.
    {
        int highestCheckpoint = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->GetHighestCheckpointHeight() : 0;

        // Determine fork point to limit nBits check to first fork block only
        const int forkPointHeight = fork.GetForkPointHeight();   // the PASSED candidate, never m_activeFork

        // Staged heights are derived, never trusted for parent selection (the parent is found by hashPrevBlock).
        // First fork block = the height just above the fork point (its parent may since have left our chain).
        bool isFirstForkBlock = (forkPointHeight < 0) || (forkBlock.height <= forkPointHeight + 1);

        if (forkBlock.height > highestCheckpoint && isFirstForkBlock) {
            // Fold R7 (A2b): the tip is read under cs_main (a leaf under the stage lock; the idiom of
            // PassesWorkGate), and the 3-arg GetNextWorkRequired can report anchorMissing, which is
            // node state and NOT a verdict on the block (PassesWorkGate's rule).
            CChainState::MainLockGuard main_lock(g_chainstate);
            // Fold R7b (H1): judge against the block's OWN parent (Core: pindexPrev), found by
            // hashPrevBlock, never GetTip()->GetAncestor(height-1) -- if our fork-point block was
            // replaced before prevalidation the ancestor is a different block and an honest
            // hash-matched fork would be rated Definitive. A parent absent from the index is not
            // a verdict (same rule as anchorMissing). Fold R7c (M-1): but it is NOT a pass either --
            // in the no-expected-hashes mode a block waved through here is never re-prevalidated once
            // its parent arrives. Refuse TRANSIENTLY (slot dropped, fork kept, no InvalidateHeader, no
            // peer penalty) so the block is re-fetched and judged then. Unreachable in expected-hash
            // mode (FindForkPoint + header-store linkage put the parent in the index).
            CBlockIndex* pindexParent = g_chainstate.GetBlockIndex(forkBlock.block.hashPrevBlock);
            if (!pindexParent) {
                forkBlock.status = ForkBlockStatus::INVALID;
                forkBlock.invalidReason = "parent not in block index (not judged)";
                forkBlock.rejectKind = ForkRejectKind::Transient;
                std::cout << "[ForkManager] Block " << forkBlock.height
                          << " nBits not judged (parent not in block index) - transient refusal" << std::endl;
                return false;
            } else {
                bool anchorMissing = false;
                uint32_t expectedNBits = GetNextWorkRequired(pindexParent, forkBlock.block.nTime, &anchorMissing);
                if (anchorMissing) {
                    std::cout << "[ForkManager] Block " << forkBlock.height
                              << " nBits check not judged (difficulty anchor unavailable)" << std::endl;
                } else if (forkBlock.block.nBits != expectedNBits) {
                    forkBlock.status = ForkBlockStatus::INVALID;
                    forkBlock.invalidReason = "Wrong difficulty (nBits mismatch)";
                    forkBlock.rejectKind = ForkRejectKind::Definitive;
                    std::cerr << "[ForkManager] Block " << forkBlock.height
                              << " nBits mismatch: block=0x" << HexU32(forkBlock.block.nBits)
                              << " expected=0x" << HexU32(expectedNBits) << std::endl;
                    return false;
                }
            }
        } else if (forkBlock.height > highestCheckpoint && !isFirstForkBlock) {
            std::cout << "[ForkManager] Block " << forkBlock.height
                      << " nBits check skipped (parent is fork block, not on our chain)" << std::endl;
        }
    }

    forkBlock.status = ForkBlockStatus::POW_VALID;

    // Step 3: Validate MIK using fork identity cache
    // =========================================================================
    // The fork cache allows MIK validation during staging:
    // 1. Registration blocks: validate embedded pubkey, add to fork cache
    // 2. Reference blocks: check fork cache first, then main DB
    // 3. Unknown identities not in cache or DB: REJECT
    //
    // This ensures MIK is enforced before blocks are accepted into the fork.
    // =========================================================================
    bool mikTransient = false;
    if (!ValidateMIK(forkBlock.block, forkBlock.height, &fork, &mikTransient)) {
        forkBlock.status = ForkBlockStatus::INVALID;
        forkBlock.invalidReason = mikTransient ? "Identity database not initialized" : "Invalid MIK signature";
        // Fold R7 (A2a): an identity DB that is not up is node state, not a verdict on the block.
        forkBlock.rejectKind = mikTransient ? ForkRejectKind::Transient : ForkRejectKind::Definitive;
        std::cerr << "[ForkManager] Block " << forkBlock.height << " failed MIK validation" << std::endl;
        return false;
    }

    forkBlock.status = ForkBlockStatus::PREVALIDATED;
    std::cout << "[ForkManager] Block " << forkBlock.height << " pre-validated successfully (PoW + MIK)" << std::endl;

    return true;
}

StagedVerdict ForkManager::PreValidateStagedBlock(const std::shared_ptr<ForkCandidate>& fork, int32_t height,
                                                  CBlockchainDB& db, uint256& stagedHashOut,
                                                  std::string& reasonOut,
                                                  std::optional<std::pair<uint256, bool>> ownWorkForHash)
{
    StageGuard lock(m_stageMutex);
    if (!fork) return StagedVerdict::Skipped;

    std::optional<ForkBlock> staged = fork->CopyForkBlockAtHeight(height);
    if (!staged || staged->status != ForkBlockStatus::PENDING) {
        return StagedVerdict::Skipped;  // nothing to do
    }

    const bool ok = PreValidateBlock(*staged, db, *fork, ownWorkForHash);   // kernel, writes into the copy
    stagedHashOut = staged->hash;
    reasonOut = staged->invalidReason;

    // COORD A-2: a rejection that may clear later (future timestamp) is not
    // definitive. Drop the block so it can be re-fetched; do NOT commit INVALID
    // and let the caller know it must not cancel the fork.
    if (!ok && staged->rejectKind == ForkRejectKind::Transient) {   // fold R7: the class, not a string compare
        fork->RemoveBlockIfHash(height, staged->hash);
        return StagedVerdict::RejectedTransient;
    }

    fork->SetBlockVerdict(height, staged->hash, staged->status, staged->invalidReason);
    // Fold R6 (Q11 policy a): the "prevalidated block above our tip" condition is re-evaluated in
    // the SAME stage hold as the prevalidation transition.
    if (m_activeFork == fork) RefreshPrevalidatedLocked();
    return ok ? StagedVerdict::Passed : StagedVerdict::Rejected;
}

RejectionClass ForkManager::ClassifyBlockResult(BlockProcessResult r, bool blockIntrinsic)
{
    // ORPHAN, ALREADY_HAVE, DB_ERROR, CHAINSTATE_ERROR, ACCEPTED*, REJECTED_TRANSIENT: not a
    // rejection of the staged block by the rest of block processing.
    if (r != BlockProcessResult::INVALID_POW && r != BlockProcessResult::VALIDATION_ERROR) {
        return RejectionClass::NoOp;
    }
    // Fold R6 (seat C): only a rejection the rejecting site marked BLOCK-INTRINSIC is definitive.
    return blockIntrinsic ? RejectionClass::Definitive : RejectionClass::Transient;
}

RejectionClass ForkManager::ClassifyStagedVerdict(StagedVerdict v)
{
    switch (v) {
        case StagedVerdict::Rejected:          return RejectionClass::Definitive;
        case StagedVerdict::RejectedTransient: return RejectionClass::Transient;
        case StagedVerdict::Passed:
        case StagedVerdict::Skipped:           return RejectionClass::NoOp;
    }
    return RejectionClass::NoOp;
}

ForkTransition ForkManager::ApplyStagedRejection(NodeContext& ctx, const std::shared_ptr<ForkCandidate>& fork,
                                                 int32_t height, const uint256& hash, RejectionClass cls,
                                                 const std::string& detail)
{
    ForkTransition r;   // Refused unless a branch below says otherwise
    if (!fork || cls == RejectionClass::NoOp) { r.detail = "no-op"; return r; }

    StageGuard lock(m_stageMutex);
    if (m_activeFork != fork) {   // already cancelled / switched / replaced: not ours to touch
        r.outcome = ForkOutcome::Stale;
        return r;
    }
    uint256 stagedHash;
    if (!fork->GetBlockHashAtHeight(height, stagedHash) || stagedHash != hash) {
        r.detail = "the staged block at that height is not the rejected one";
        return r;
    }

    if (cls == RejectionClass::Transient) {
        // "May be valid later" / depends on this node's state: drop the slot (so it is
        // re-fetched); the fork lives on and nothing is invalidated.
        std::cout << "[ForkManager] Staged block " << height << " rejected for a transient reason - dropped, fork kept" << std::endl;
        fork->RemoveBlockIfHash(height, hash);
        RefreshPrevalidatedLocked();
        r.detail = "transient: block dropped, fork kept";
        return r;
    }

    // Definitive.
    fork->SetBlockVerdict(height, hash, ForkBlockStatus::INVALID, detail);
    if (fork->HashMatchesExpected(hash, height)) {
        return CancelLocked(ctx, fork, CancelReason::PrevalidationFailure,
                            "Staged block " + std::to_string(height) + " rejected: " + detail);
    }
    // Seat B: a rejection of a block that is not the EXPECTED hash at that height is junk, not
    // evidence against the fork: drop the slot and keep the fork.
    fork->RemoveBlockIfHash(height, hash);
    RefreshPrevalidatedLocked();
    r.detail = "definitive but not hash-matched: block dropped, fork kept";
    return r;
}

void ForkManager::OnStagedBlockProcessed(NodeContext& ctx, const std::shared_ptr<ForkCandidate>& fork,
                                         int32_t height, const uint256& hash, BlockProcessResult r,
                                         bool blockIntrinsic)
{
    // Only rejections reach the candidate; the ONE shared classifier decides how.
    const RejectionClass cls = ClassifyBlockResult(r, blockIntrinsic);
    if (cls == RejectionClass::NoOp) return;
    ApplyStagedRejection(ctx, fork, height, hash, cls, "rejected by block processing");
}

bool ForkManager::ValidatePoW(const CBlock& block, const uint256& hash, int32_t height)
{
    // VDF blocks (nVersion >= 4) carry no RandomX proof-of-work: the block
    // hash is not a work commitment, so hash < target is meaningless for them.
    // The staged-fork gate must therefore verify the block's Wesolowski VDF
    // proof HERE, at staging.
    // Invariant: no staged fork block reaches TriggerChainSwitch without a verified
    // proof (PREVALIDATED is written only by PreValidateBlock, after this).
    if (block.IsVDFBlock()) {
        // Historical skip — the DEDICATED knob the connect path uses
        // (ConnectPathVerifyVDF / vdfAssumeValidHeight, checkpoint-pinned by
        // RequireVDFAVHInvariant), NOT dfmpAssumeValidHeight: pre-boundary DilV
        // blocks were never proof-verified on a fresh sync (TS-2; block 72,660
        // has no extractable proof), so verifying them here would exile a
        // canonical block if a deep fork ever staged one. Default 0 / null
        // params => verify every VDF block from height 1.
        const int vdfAssumeValidHeight = Dilithion::g_chainParams
            ? Dilithion::g_chainParams->vdfAssumeValidHeight : 0;
        if (vdfAssumeValidHeight > 0 && height <= vdfAssumeValidHeight) {
            return true;
        }

        // 1. nBits must be an acceptable target (non-zero, not easier than
        //    powLimit). A VDF block's nBits still feeds chainwork, so a zero or
        //    over-easy encoding is rejected exactly as CheckProofOfWork rejects
        //    it for a RandomX block. (nBits == GetNextWorkRequired for the first
        //    fork block is enforced separately by PreValidateBlock step 2b.)
        uint256 target;
        if (!IsValidPoWTarget(block.nBits, target)) {
            std::cerr << "[ForkManager] VDF block " << height
                      << " rejected: invalid nBits target 0x"
                      << HexU32(block.nBits) << std::endl;
            return false;
        }

        // 2. Wesolowski proof: the coinbase commitment (vdfProofHash ==
        //    SHA3(proof)) AND the class-group verify, at the chain's iteration
        //    count. Challenge derives from (hashPrevBlock, height, miner addr).
        const uint64_t iters = Dilithion::g_chainParams
            ? Dilithion::g_chainParams->vdfIterations : 0;
        std::string err;
        if (!CheckVDFProof(block, height, block.hashPrevBlock, iters, err)) {
            std::cerr << "[ForkManager] VDF block " << height
                      << " rejected: " << err << std::endl;
            return false;
        }
        // Fold R6 (F6): CheckVDFProof returned true, so its steps 2, 3 and 5 held: vdfOutput and
        // vdfProofHash are non-null and vdfProofHash == SHA3-256(the coinbase proof). The header
        // hash commits to both fields (see OwnWorkVerdict). A pass with a null commitment would
        // break the binding, so fail closed in EVERY build (NDEBUG is never defined here, and an
        // assert would abort the node on a peer-controlled block). Unreachable today.
        if (block.vdfOutput.IsNull() || block.vdfProofHash.IsNull()) {
            std::cerr << "[ForkManager] VDF block " << height
                      << " rejected: null vdf commitment after a passing CheckVDFProof" << std::endl;
            return false;
        }
        return true;
    }
    // Basic PoW check (hash < target)
    return CheckProofOfWork(hash, block.nBits);
}

bool ForkManager::ValidateMIK(const CBlock& block, int32_t height, ForkCandidate* fork, bool* transientOut)
{
    // Get DFMP activation height
    int dfmpActivationHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpActivationHeight : 0;

    // Pre-DFMP blocks don't need MIK validation
    if (height < dfmpActivationHeight) {
        return true;
    }

    // Assume-valid blocks: skip MIK validation for historical blocks
    // During IBD, pre-MIK blocks don't have MIK data in coinbase.
    // Strict MIK validation is only needed for NEW fork blocks above assume-valid.
    int dfmpAssumeValidHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->dfmpAssumeValidHeight : 0;
    if (dfmpAssumeValidHeight > 0 && height <= dfmpAssumeValidHeight) {
        return true;
    }

    // CRITICAL: For fork pre-validation, we do NOT use CheckProofOfWorkDFMP
    // because it honors dfmpAssumeValidHeight and can skip MIK validation.
    // We must ALWAYS validate MIK for fork blocks to catch invalid miners.
    //
    // This implements the "Hybrid Approach" from the plan:
    // 1. Check fork's temporary identity cache first (for registrations from earlier fork blocks)
    // 2. Then try main identity database lookup
    // 3. If found -> validate signature using found pubkey
    // 4. If NOT found anywhere:
    //    - If block has embedded pubkey (registration) -> validate using embedded pubkey
    //    - If block does NOT have embedded pubkey -> REJECT as invalid

    // Deserialize transactions to get coinbase
    CBlockValidator validator;
    std::vector<CTransactionRef> transactions;
    std::string deserializeError;
    if (!validator.DeserializeBlockTransactions(block, transactions, deserializeError)) {
        std::cerr << "[ForkManager] Failed to deserialize transactions: " << deserializeError << std::endl;
        return false;
    }

    if (transactions.empty()) {
        std::cerr << "[ForkManager] No transactions in block" << std::endl;
        return false;
    }

    // Get coinbase transaction (first transaction)
    const CTransaction& coinbaseTx = *transactions[0];

    // v4.5.3 parity: the first transaction must be coinbase-form before its
    // first input is read below. The shared decoder above already refuses any
    // other form; this guard keeps the function safe on its own. Every
    // network, no height condition.
    if (!coinbaseTx.IsCoinBase()) {
        std::cerr << "[ForkManager] Block " << height
                  << ": first transaction is not coinbase-form (vin.size()="
                  << coinbaseTx.vin.size() << ")" << std::endl;
        return false;
    }

    // Parse MIK from coinbase scriptSig
    DFMP::CMIKScriptData mikData;
    const std::vector<uint8_t>& scriptSig = coinbaseTx.vin[0].scriptSig;

    if (!DFMP::ParseMIKFromScriptSig(scriptSig, mikData)) {
        std::cerr << "[ForkManager] Block " << height << ": Missing or malformed MIK data in coinbase" << std::endl;
        return false;
    }

    // Get the MIK public key for signature verification
    std::vector<uint8_t> pubkey;
    DFMP::Identity identity;

    if (mikData.isRegistration) {
        // Registration: pubkey is embedded in coinbase
        pubkey = mikData.pubkey;

        // Verify identity = SHA3-256(pubkey)[:20]
        DFMP::Identity derivedIdentity = DFMP::DeriveIdentityFromMIK(pubkey);
        if (derivedIdentity != mikData.identity) {
            std::cerr << "[ForkManager] Block " << height << ": MIK identity mismatch "
                      << "(derived: " << derivedIdentity.GetHex().substr(0, 16)
                      << ", claimed: " << mikData.identity.GetHex().substr(0, 16) << ")" << std::endl;
            return false;
        }

        identity = mikData.identity;
        std::cout << "[ForkManager] Block " << height << ": MIK registration - validating embedded pubkey" << std::endl;

        // Add this registration to the fork's temporary identity cache
        // so later fork blocks can reference this identity
        if (fork) {
            std::vector<uint8_t> identityBytes(identity.data, identity.data + 20);
            fork->AddForkIdentity(identityBytes, pubkey);
        }
    } else {
        // Reference: look up stored pubkey
        identity = mikData.identity;
        std::vector<uint8_t> identityBytes(identity.data, identity.data + 20);
        bool foundInForkCache = false;

        // Step 1: Check fork's temporary identity cache first
        // (for registrations from earlier fork blocks that aren't in the main DB yet)
        if (fork && fork->GetForkIdentity(identityBytes, pubkey)) {
            foundInForkCache = true;
            std::cout << "[ForkManager] Block " << height << ": MIK reference - found pubkey in fork cache" << std::endl;
        }

        // Step 2: If not in fork cache, check main identity database
        if (!foundInForkCache) {
            if (DFMP::g_identityDb == nullptr) {
                std::cerr << "[ForkManager] Block " << height << ": Identity database not initialized" << std::endl;
                if (transientOut) *transientOut = true;   // fold R7 (A2a): transient, not a verdict
                return false;
            }

            if (!DFMP::g_identityDb->GetMIKPubKey(identity, pubkey)) {
                // Unknown identity — can't verify signature, but this doesn't mean
                // the block is invalid.  The miner may have registered on fork blocks
                // we haven't processed, or our identity DB may be incomplete.
                // Defer to ConnectTip for authoritative MIK validation.
                std::cout << "[ForkManager] Block " << height << ": Unknown MIK identity "
                          << identity.GetHex().substr(0, 16) << "... — deferring to ConnectTip" << std::endl;
                return true;
            }

            std::cout << "[ForkManager] Block " << height << ": MIK reference - found pubkey in main DB" << std::endl;
        }
    }

    // Verify MIK signature (only if we have the pubkey)
    // Message = SHA3-256(prevBlockHash || height || timestamp || identity)
    if (!pubkey.empty()) {
        if (!DFMP::VerifyMIKSignature(pubkey, mikData.signature,
                                       block.hashPrevBlock, height, block.nTime,
                                       identity)) {
            std::cerr << "[ForkManager] Block " << height << ": Invalid MIK signature for identity "
                      << identity.GetHex().substr(0, 16) << "..." << std::endl;
            return false;
        }

        std::cout << "[ForkManager] Block " << height << ": MIK signature verified for identity "
                  << identity.GetHex().substr(0, 16) << "..." << std::endl;
    }
    return true;
}

bool ForkManager::ValidateBlockStructure(const CBlock& block, bool* transientOut)
{
    // Basic structure checks for pre-validation
    // Full merkle root and transaction validation is done by ActivateBestChain

    // Must have transaction data
    if (block.vtx.empty()) {
        std::cerr << "[ForkManager] Block has no transaction data" << std::endl;
        return false;
    }

    // Check prevBlock is not null (except for genesis, but we don't expect genesis in forks)
    if (block.hashPrevBlock.IsNull()) {
        std::cerr << "[ForkManager] Block has null prevBlock hash" << std::endl;
        return false;
    }

    // Check timestamp is reasonable (not more than 2 hours in future)
    int64_t now = std::time(nullptr);
    if (block.nTime > now + 7200) {
        std::cerr << "[ForkManager] Block timestamp too far in future" << std::endl;
        if (transientOut) *transientOut = true;   // may be valid later (COORD A-2)
        return false;
    }

    // Note: Full merkle root validation requires deserializing transactions,
    // which is expensive. ActivateBestChain will do full validation including
    // merkle root, coinbase rules, and UTXO checks when connecting blocks.

    return true;
}

ForkTransition ForkManager::TriggerChainSwitch(NodeContext& ctx, CBlockchainDB& db,
                                               const std::shared_ptr<ForkCandidate>& expected)
{
    (void)db;
    ForkTransition r;

    // NETH-4 fold R5: release-mode refusal. A reorg is seconds of UTXO work and
    // the P2P threads must not queue behind it. The stage lock is recursive, so
    // a held outer guard would silently keep it across ActivateBestChain.
    if (m_stageMutex.HeldByThisThread()) {
        r.detail = "stage lock held by the calling thread";
        std::cerr << "[ForkManager] ERROR: TriggerChainSwitch refused - the caller holds the stage lock" << std::endl;
        return r;   // Refused
    }

    std::shared_ptr<ForkCandidate> fork;
    CBlock tipBlockCopy;
    uint256 tipHash;
    int32_t tipHeight = -1;
    CBlockIndex* pindexNew = nullptr;
    {
        // Identity check, readiness check and tip copy are ONE hold. The hold
        // is RELEASED before ActivateBestChain.
        StageGuard lock(m_stageMutex);
        fork = m_activeFork;

        if (!fork || !expected || fork != expected) {
            std::cerr << "[ForkManager] Stale chain switch ignored (no fork, or a different fork is active)" << std::endl;
            r.outcome = ForkOutcome::Stale;
            return r;
        }

        // Verify all RECEIVED blocks are pre-validated (not all expected blocks)
        // This enables early switching when fork has more work
        if (!fork->AllReceivedBlocksPrevalidated()) {
            // Fold R6: quiet (the IBD tick asks every tick); the reason travels in `detail`.
            r.outcome = ForkOutcome::NotReady;
            r.detail = "not all received blocks pre-validated";
            return r;
        }

        // F2: the tip is the highest PREVALIDATED height whose block has a block
        // index (one method scans and copies, so there is no copy-failure
        // branch). A prevalidated-but-not-yet-indexed block is a transient
        // state, never a validation failure.
        {
            // cs_main is a leaf under the stage lock (established edge).
            CChainState::MainLockGuard main_lock(g_chainstate);
            if (!fork->CopyHighestIndexedPrevalidated(
                    [](const uint256& h) { return g_chainstate.GetBlockIndex(h) != nullptr; },
                    tipBlockCopy, tipHash, tipHeight)) {
                r.outcome = ForkOutcome::NotReady;
                r.detail = "no indexed prevalidated block in the fork yet";
                return r;
            }
            pindexNew = g_chainstate.GetBlockIndex(tipHash);
            // Fold R6 (F3): the chainwork go/no-go lives HERE, in the same cs_main hold as the
            // selection (the callers' gates are deleted). ChainWorkGreaterThan is the ONLY valid
            // chainwork comparison (uint256 operator< is little-endian memcmp). Quiet: this runs on
            // every staged block.
            const CBlockIndex* curTip = g_chainstate.GetTip();
            if (pindexNew && (!curTip || !ChainWorkGreaterThan(pindexNew->nChainWork, curTip->nChainWork))) {
                r.outcome = ForkOutcome::NotReady;
                r.detail = "the fork's indexed prevalidated tip does not beat our tip's chainwork";
                return r;
            }
        }
        if (!pindexNew) {   // cannot happen: found under the same cs_main hold
            r.outcome = ForkOutcome::NotReady;
            return r;
        }
        r.fork = fork;
        r.forkPoint = fork->GetForkPointHeight();
        r.expectedTip = fork->GetExpectedTipHeight();
        r.receivedCount = fork->GetReceivedBlockCount();
        r.tipHeight = tipHeight;
        std::cout << "[ForkManager] Triggering chain switch via ActivateBestChain (tip height " << tipHeight << ")" << std::endl;
    }

    // Fold R6 (seat B LOW): recheck the chainwork with the stage lock RELEASED and cs_main only,
    // immediately before ActivateBestChain: our tip may have advanced since the hold above.
    {
        CChainState::MainLockGuard main_lock(g_chainstate);
        const CBlockIndex* curTip = g_chainstate.GetTip();
        if (!curTip || !ChainWorkGreaterThan(pindexNew->nChainWork, curTip->nChainWork)) {
            r.outcome = ForkOutcome::NotReady;
            r.detail = "our tip overtook the fork before activation";
            return r;
        }
    }

    // Call ActivateBestChain - it handles WAL crash safety, UTXO
    // disconnect/connect, reorg depth limits, checkpoint validation, rollback.
    // NEVER called under the stage lock (released above).
    bool reorgOccurred = false;
    const bool success = g_chainstate.ActivateBestChain(pindexNew, tipBlockCopy, reorgOccurred);
    r.activated = success;
    if (success) {
        // Our tip moved: tell the publication (leaf mutex only) so a REPLACEMENT candidate's pause
        // bit is judged against the new tip even if this fork was superseded (F2: OnTipAdvanced is
        // the only writer of the tip knowledge).
        PublishTipFromChainstate();   // fold R7 (A4): read + publish under one cs_main hold
    }

    if (success) {
        std::cout << "[ForkManager] Chain switch successful! New tip at height " << tipHeight
                  << " reorg=" << (reorgOccurred ? "yes" : "no") << std::endl;
    } else {
        std::cerr << "[ForkManager] Chain switch failed! ActivateBestChain returned false" << std::endl;
    }

    // Commit the outcome -- but only for OUR fork (NETH-4 fold R3/R5): another
    // thread may have cancelled it and a new candidate been created while
    // ActivateBestChain ran unlocked. In that case the ledger and the flags are
    // somebody else's and are NOT touched.
    StageGuard lock(m_stageMutex);
    if (m_activeFork != expected) {
        r.outcome = ForkOutcome::Superseded;
        return r;
    }
    m_activeFork.reset();
    if (success) {
        SetStagedActive(false, 0, 0, false, uint256());
        r.outcome = ForkOutcome::Switched;
    } else {
        m_failed = MakeRecord(r.forkPoint, fork->GetForkId());   // BUG #278, fold R7 (A3): keyed by the fork-point block, our tip and the candidate's tip
        ClearInFlightState(ctx, r.forkPoint, fork.get());
        SetStagedActive(false, 0, 0, false, uint256());
        r.outcome = ForkOutcome::Failed;
    }
    return r;
}

void ForkManager::ClearInFlightState(NodeContext& ctx, int32_t forkPointHeight, const ForkCandidate* fork)
{
    // NETH-4 (c): hash-keyed when the fork has expected hashes (Core's
    // RemoveBlockRequest(hash) shape: only the fork's own blocks' requests go);
    // height-keyed only when it has none and nothing identifies its blocks.
    if (fork && fork->HasExpectedHashes()) {
        std::cout << "[ForkManager] Clearing in-flight state for the fork's expected hashes" << std::endl;
        if (ctx.block_fetcher) {
            // F-5: current expected hashes AND the ones a refresh superseded.
            const std::vector<uint256> hashes = fork->GetRequestedHashesSnapshot();
            int cleared = ctx.block_fetcher->ClearByHashes(hashes);
            // D5's hash-keyed memo does not block another hash at a height; a received fork
            // hash keeps its memo for at most COMPLETED_TTL, as after an E17 reorg.
            std::cout << "[ForkManager] Cleared " << cleared << " in-flight blocks" << std::endl;
        }
        return;
    }

    std::cout << "[ForkManager] Clearing in-flight state above height " << forkPointHeight << std::endl;

    // Clear block fetcher state
    if (ctx.block_fetcher) {
        int cleared = ctx.block_fetcher->ClearAboveHeight(forkPointHeight);
        std::cout << "[ForkManager] Cleared " << cleared << " in-flight blocks" << std::endl;
    }

    // Optionally clear headers manager state (fork headers)
    // Note: This may not be needed if we invalidate headers separately
}

std::string ForkManager::GetStats() const
{
    StageGuard lock(m_stageMutex);

    if (!m_activeFork) {
        return "ForkManager[no active fork]";
    }

    return m_activeFork->GetStats();
}
