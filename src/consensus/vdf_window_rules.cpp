// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#include <consensus/vdf_window_rules.h>

#include <consensus/validation.h>      // CBlockValidator (deserialize, merkle)
#include <consensus/vdf_validation.h>  // ExtractCoinbaseMIKIdentity
#include <core/chainparams.h>
#include <node/block_index.h>

#include <algorithm>
#include <set>
#include <sstream>
#include <vector>

namespace {

// Solo-exemption lifetime gate (v4.0.21 Patch C): the exemption survives only
// while the chain has had at most this many distinct MIKs.
constexpr int kBootstrapMinerThreshold = 5;
// The lifetime snapshot chainparams carries is "distinct MIKs by height
// 44,232", anchored by the 44,233 checkpoint. Any block whose parent is at or
// above that height descends from it, so its lifetime count is at least the
// snapshot.
constexpr int kLifetimeSnapshotHeight = 44232;
constexpr int kMaxConsecutiveSameMiner = 3;
constexpr int64_t kConsecutiveStallThresholdSecs = 3600;
// CCooldownTracker::MIN_COOLDOWN / MAX_COOLDOWN and CalculateCooldown's 0.67.
constexpr int kMinCooldown = 2;
constexpr int kMaxCooldown = 100;

int CooldownFromActive(int active) {
    return std::clamp(active * 67 / 100, kMinCooldown, kMaxCooldown);
}

std::string Hex4(const std::array<uint8_t, 20>& a) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 4; ++i) { s += d[a[i] >> 4]; s += d[a[i] & 15]; }
    return s;
}

} // namespace

const char* VDFWindowVerdictName(VDFWindowVerdict v) {
    switch (v) {
        case VDFWindowVerdict::PASS: return "PASS";
        case VDFWindowVerdict::REJECT_CAP: return "REJECT_CAP";
        case VDFWindowVerdict::REJECT_COOLDOWN: return "REJECT_COOLDOWN";
        case VDFWindowVerdict::REJECT_CONSECUTIVE: return "REJECT_CONSECUTIVE";
        case VDFWindowVerdict::REJECT_IDENTITY: return "REJECT_IDENTITY";
        case VDFWindowVerdict::STATE_UNAVAILABLE: return "STATE_UNAVAILABLE";
    }
    return "UNKNOWN";
}

const char* VDFFactStatusName(VDFFactStatus s) {
    switch (s) {
        case VDFFactStatus::OK: return "OK";
        case VDFFactStatus::MISSING: return "MISSING";
        case VDFFactStatus::MISMATCH: return "MISMATCH";
        case VDFFactStatus::UNVERIFIABLE: return "UNVERIFIABLE";
    }
    return "UNKNOWN";
}

// ---------------------------------------------------------------------------
// Fact derivation — the only way a fact comes into existence.
// ---------------------------------------------------------------------------
VDFFactStatus DeriveVDFBlockFact(const CBlock& bytes, const uint256& key,
                                 VDFBlockFact& out, std::string* why)
{
    // A legacy header hashes with RandomX; nothing on a network running these
    // rules has one above genesis, and genesis never contributes. Refuse to
    // guess rather than pay for (or skip) the check.
    if (!bytes.IsVDFBlock()) {
        if (why) *why = "stored bytes carry a non-VDF header (cannot re-hash cheaply)";
        return VDFFactStatus::UNVERIFIABLE;
    }
    // ComputeHash, never GetHash: a memo copied in with the header would be
    // trusted, not checked.
    if (bytes.ComputeHash() != key) {
        if (why) *why = "header re-hash does not equal the index key";
        return VDFFactStatus::MISMATCH;
    }
    CBlockValidator validator;
    std::vector<CTransactionRef> txs;
    std::string err;
    if (!validator.DeserializeBlockTransactions(bytes, txs, err) || txs.empty()) {
        if (why) *why = "body does not deserialize under a matching header: " + err;
        return VDFFactStatus::MISMATCH;
    }
    if (validator.BuildMerkleRoot(txs) != bytes.hashMerkleRoot) {
        if (why) *why = "merkle root of the body does not match the header";
        return VDFFactStatus::MISMATCH;
    }
    VDFBlockFact f;
    f.nTime = static_cast<int64_t>(bytes.nTime);
    // From txs[0]: the coinbase whose merkle commitment was checked just above,
    // so the MIK is bound to the key by that check and nothing else (A2).
    f.hasMik = ExtractMIKIdentityFromCoinbase(*txs[0], f.mik);
    out = f;
    return VDFFactStatus::OK;
}

// ---------------------------------------------------------------------------
// Params
// ---------------------------------------------------------------------------
VDFWindowRuleParams VDFWindowRuleParams::From(const Dilithion::ChainParams& cp,
                                              VDFWindowMode mode)
{
    VDFWindowRuleParams p;
    p.enabled = VDFWindowRulesEnabled(&cp);
    if (mode == VDFWindowMode::PRODUCTION) {
        p.capLookback = cp.vdfProductionCapLookback;
        p.activeLookback = cp.vdfProductionActiveLookback;
    } else {
        p.capLookback = cp.vdfWindowCapLookback;
        p.activeLookback = cp.vdfWindowCapLookback;
    }
    p.cap = cp.mikWindowCapFloor;
    p.livenessTimeoutSec = cp.livenessTimeoutSec;
    p.escapeStrictlyGreater = false;
    p.lastWinLookback = kMaxCooldown;
    p.cooldownConsensusHeight = cp.dfmpCooldownConsensusHeight;
    p.timeDecayActivationHeight = cp.timeDecayCooldownActivationHeight;
    p.decaySeconds = cp.cooldownTimeDecaySeconds > 0 ? cp.cooldownTimeDecaySeconds : 60;
    p.timeBasedExpiryRetiredHeight = cp.timeBasedCooldownExpiryRetiredHeight;
    p.stabilizationHeight = cp.stabilizationForkHeight;
    p.targetBlockTime = cp.blockTime;
    p.consecutiveCheckHeight = cp.consecutiveMinerCheckHeight;
    p.consecutiveStallRetiredHeight = cp.consecutiveMinerStallExemptionRetiredHeight;
    p.soloLifetimeGateHeight = cp.soloExemptionLifetimeGateHeight;
    p.lifetimeMinerCountAt44232 = cp.lifetimeMinerCountAt44232;
    return p;
}

bool VDFWindowRulesEnabled(const Dilithion::ChainParams* cp)
{
    return cp != nullptr && cp->vdfWindowCapLookback > 0 && cp->mikWindowCapFloor > 0;
}

// ---------------------------------------------------------------------------
// The rule
// ---------------------------------------------------------------------------
VDFWindowVerdict EvaluateVDFWindowRules(const CBlockIndex* pprev,
                                        const VDFBlockFact& candidate,
                                        const Dilithion::ChainParams& cp,
                                        VDFWindowMode mode,
                                        IVDFFactSource& facts,
                                        VDFWindowTrace* trace)
{
    return EvaluateVDFWindowRules(pprev, candidate, VDFWindowRuleParams::From(cp, mode),
                                  facts, trace);
}

VDFWindowVerdict EvaluateVDFWindowRules(const CBlockIndex* pprev,
                                        const VDFBlockFact& candidate,
                                        const VDFWindowRuleParams& rp,
                                        IVDFFactSource& facts,
                                        VDFWindowTrace* trace)
{
    VDFWindowTrace localTrace;
    VDFWindowTrace& tr = trace ? *trace : localTrace;
    tr = VDFWindowTrace{};

    if (!rp.enabled || rp.capLookback <= 0 || rp.activeLookback <= 0 || rp.cap <= 0) {
        tr.detail = "rules not enabled for these params";
        return VDFWindowVerdict::PASS;
    }
    if (pprev == nullptr) {
        // Every block above genesis has a parent; not having its index is a
        // statement about this node.
        tr.detail = "parent index unavailable";
        return VDFWindowVerdict::STATE_UNAVAILABLE;
    }
    const int H = pprev->nHeight + 1;
    tr.height = H;
    if (H <= 0) return VDFWindowVerdict::PASS;

    // ---- Collect the ancestry's facts, nearest first: anc[i] is height H-1-i.
    // Genesis never contributes. Every fact in the span is required: a missing
    // one is STATE_UNAVAILABLE even if the rule that needs it would not have
    // fired, because "would not have fired" cannot be known without it.
    const int need = std::max({rp.capLookback, rp.activeLookback, rp.lastWinLookback,
                               kMaxConsecutiveSameMiner});
    const int lo = std::max(1, H - need);
    std::vector<VDFBlockFact> anc;
    anc.reserve(static_cast<size_t>(H - lo));
    {
        const CBlockIndex* p = pprev;
        int expect = H - 1;
        while (expect >= lo) {
            if (p == nullptr || p->nHeight != expect) {
                std::ostringstream oss;
                oss << "ancestry of height " << H << " is not linked at height " << expect;
                tr.detail = oss.str();
                return VDFWindowVerdict::STATE_UNAVAILABLE;
            }
            VDFBlockFact f;
            const VDFFactStatus st = facts.GetFact(p, f);
            if (st != VDFFactStatus::OK) {
                std::ostringstream oss;
                oss << "fact for ancestor at height " << p->nHeight << " is "
                    << VDFFactStatusName(st);
                tr.detail = oss.str();
                return VDFWindowVerdict::STATE_UNAVAILABLE;
            }
            // Only genesis may carry no identity (the legacy invariant), and
            // genesis is never in the span (lo >= 1). A verified non-genesis
            // ancestor with no extractable MIK is NOT "a different miner":
            // skipping it would under-count C(L, m), A(L) and the consecutive
            // run, i.e. fail open. Refuse without a verdict (W fold round 4, A1).
            //
            // WHY THIS REFUSAL CANNOT BECOME PERMANENT ON THE DilV CHAIN (would a no-MIK ancestor
            // wedge the node forever, since a re-fetch returns the same bytes):
            //   - ABOVE enforcement no such block can be on a chain this rule
            //     accepted: the candidate arm below rejects a no-MIK candidate
            //     with REJECT_IDENTITY, a verdict, at every judged height;
            //   - AT AND BELOW enforcement (the DFMP assume-valid band, never
            //     judged) the history is MEASURED: no_mik = 0 over every block
            //     1..255,027 of a verified datadir replay (header re-hash and
            //     merkle checked, W fold round 4, dilv_windowcap_replay), and 0
            //     over the cross-seeded jsonl to 265,371.
            // So on DilV this arm fires only for bytes that are not the block,
            // which the repair replaces. A future network whose history holds a
            // no-MIK block would stall here, retryably and loudly; it must
            // re-measure before enabling these rules.
            if (!f.hasMik) {
                std::ostringstream oss;
                oss << "verified fact for ancestor at height " << p->nHeight
                    << " carries no MIK (only genesis may)";
                tr.detail = oss.str();
                return VDFWindowVerdict::STATE_UNAVAILABLE;
            }
            anc.push_back(f);
            p = p->pprev;
            --expect;
        }
    }
    const int nAnc = static_cast<int>(anc.size());

    // ---- The candidate's own identity. A block that claims none is rejected
    // (it is a fact about the block: its verified bytes carry no identity).
    if (!candidate.hasMik) {
        tr.detail = "candidate carries no extractable MIK";
        return VDFWindowVerdict::REJECT_IDENTITY;
    }
    const std::array<uint8_t, 20>& m = candidate.mik;

    // ---- Window inputs.
    const int capSpan = std::min(rp.capLookback, nAnc);
    const int activeSpan = std::min(rp.activeLookback, nAnc);
    const int lastWinSpan = std::min(rp.lastWinLookback, nAnc);

    int capCount = 0;
    for (int i = 0; i < capSpan; ++i) {
        if (anc[i].hasMik && anc[i].mik == m) ++capCount;
    }
    std::set<std::array<uint8_t, 20>> distinct;
    for (int i = 0; i < activeSpan; ++i) {
        if (anc[i].hasMik) distinct.insert(anc[i].mik);
    }
    const int active = static_cast<int>(distinct.size());
    int lastWin = -1;
    int64_t lastWinTime = 0;
    for (int i = 0; i < lastWinSpan; ++i) {
        if (anc[i].hasMik && anc[i].mik == m) {
            lastWin = H - 1 - i;
            lastWinTime = anc[i].nTime;
            break;
        }
    }
    const int64_t parentTime = anc.empty() ? 0 : anc[0].nTime;
    const int64_t gap = candidate.nTime - parentTime;

    tr.active = active;
    tr.capCount = capCount;
    tr.lastWin = lastWin;
    tr.gap = gap;

    // ---- 1. Cooldown.
    if (H >= rp.cooldownConsensusHeight && lastWin >= 0) {
        const int cd = CooldownFromActive(active);
        const int blocksSince = H - lastWin;
        bool inCooldown = false;
        if (H >= rp.timeDecayActivationHeight) {
            int64_t timeSince = 0;
            if (lastWinTime > 0 && candidate.nTime > 0) {
                timeSince = candidate.nTime - lastWinTime;
                if (timeSince < 0) timeSince = 0;
            }
            const int decay = rp.decaySeconds > 0 ? rp.decaySeconds : 60;
            const int64_t effective = std::max<int64_t>(0, static_cast<int64_t>(cd) - timeSince / decay);
            tr.effectiveCooldown = effective;
            inCooldown = static_cast<int64_t>(blocksSince) < effective;
        } else {
            tr.effectiveCooldown = cd;
            if (blocksSince < cd) {
                inCooldown = true;
                if (H >= rp.stabilizationHeight && candidate.nTime > 0 &&
                    H < rp.timeBasedExpiryRetiredHeight && lastWinTime > 0) {
                    const int64_t timeGap = candidate.nTime - lastWinTime;
                    if (timeGap >= static_cast<int64_t>(cd) * rp.targetBlockTime) inCooldown = false;
                }
            }
        }
        if (inCooldown) {
            std::ostringstream oss;
            oss << "MIK " << Hex4(m) << "... in cooldown at height " << H << " (last win "
                << lastWin << ", effective cooldown " << tr.effectiveCooldown
                << ", active miners " << active << ")";
            tr.detail = oss.str();
            return VDFWindowVerdict::REJECT_COOLDOWN;
        }
    }

    // ---- 2. Consecutive miner.
    if (H >= rp.consecutiveCheckHeight) {
        bool soloExempt = false;
        if (active <= 1) {
            if (H < rp.soloLifetimeGateHeight) {
                soloExempt = true;
            } else if (rp.lifetimeMinerCountAt44232 > kBootstrapMinerThreshold &&
                       H - 1 >= kLifetimeSnapshotHeight) {
                soloExempt = false;  // the lifetime count is at least the snapshot
            } else {
                // Lifetime distinct MIKs over ancestors [1, H-1], early exit as
                // soon as the gate is known to be closed.
                //
                // Reach and bound (W fold round 4, A3): on DilV this walk is
                // unreachable. Its gate height is 44,233 and its snapshot (255)
                // exceeds the threshold, so every H >= 44,233 takes the branch
                // above. It runs only on a network without a snapshot (regtest),
                // is bounded by the chain height, and stops at the 6th identity.
                //
                // Like the lookback walk, it tracks the height it expects next:
                // incomplete ancestry is STATE_UNAVAILABLE, never "fewer
                // identities than there are", unless more than the threshold
                // are already seen (the gate is then closed whatever the rest
                // of the ancestry holds). The same no-MIK invariant as above.
                std::set<std::array<uint8_t, 20>> lifetime;
                for (int i = 0; i < nAnc; ++i) {
                    if (anc[i].hasMik) lifetime.insert(anc[i].mik);
                }
                const CBlockIndex* p = pprev;
                for (int i = 0; i < nAnc && p != nullptr; ++i) p = p->pprev;
                int expect = H - 1 - nAnc;
                while (expect >= 1 &&
                       static_cast<int>(lifetime.size()) <= kBootstrapMinerThreshold) {
                    if (p == nullptr || p->nHeight != expect) {
                        std::ostringstream oss;
                        oss << "ancestry of height " << H << " is not linked at height " << expect
                            << " (lifetime gate)";
                        tr.detail = oss.str();
                        return VDFWindowVerdict::STATE_UNAVAILABLE;
                    }
                    VDFBlockFact f;
                    const VDFFactStatus st = facts.GetFact(p, f);
                    if (st != VDFFactStatus::OK) {
                        std::ostringstream oss;
                        oss << "fact for ancestor at height " << p->nHeight << " (lifetime gate) is "
                            << VDFFactStatusName(st);
                        tr.detail = oss.str();
                        return VDFWindowVerdict::STATE_UNAVAILABLE;
                    }
                    if (!f.hasMik) {
                        std::ostringstream oss;
                        oss << "verified fact for ancestor at height " << p->nHeight
                            << " (lifetime gate) carries no MIK (only genesis may)";
                        tr.detail = oss.str();
                        return VDFWindowVerdict::STATE_UNAVAILABLE;
                    }
                    lifetime.insert(f.mik);
                    p = p->pprev;
                    --expect;
                }
                soloExempt = static_cast<int>(lifetime.size()) <= kBootstrapMinerThreshold;
            }
        }
        if (!soloExempt) {
            int run = 0;
            for (int i = 0; i < nAnc && run < kMaxConsecutiveSameMiner; ++i) {
                if (!(anc[i].hasMik && anc[i].mik == m)) break;
                ++run;
            }
            tr.consecutiveRun = run;
            if (run >= kMaxConsecutiveSameMiner) {
                const bool stallExempt = H < rp.consecutiveStallRetiredHeight &&
                                         gap >= kConsecutiveStallThresholdSecs;
                if (!stallExempt) {
                    std::ostringstream oss;
                    oss << "MIK " << Hex4(m) << "... would mine " << (run + 1)
                        << " consecutive blocks at height " << H << " (max "
                        << kMaxConsecutiveSameMiner << ")";
                    tr.detail = oss.str();
                    return VDFWindowVerdict::REJECT_CONSECUTIVE;
                }
            }
        }
    }

    // ---- 3. Per-MIK window cap.
    if (active > 1) {
        bool escape = false;
        if (rp.livenessTimeoutSec > 0 && parentTime > 0 && candidate.nTime > 0) {
            escape = rp.escapeStrictlyGreater ? (gap > rp.livenessTimeoutSec)
                                              : (gap >= rp.livenessTimeoutSec);
        }
        tr.escape = escape;
        if (!escape && capCount >= rp.cap) {
            std::ostringstream oss;
            oss << "MIK " << Hex4(m) << "... has " << capCount << " of the " << capSpan
                << " ancestors before height " << H << " (cap " << rp.cap << ", gap " << gap
                << "s, active miners " << active << ")";
            tr.detail = oss.str();
            return VDFWindowVerdict::REJECT_CAP;
        }
    }

    tr.detail = "pass";
    return VDFWindowVerdict::PASS;
}

// ---------------------------------------------------------------------------
// Facts store
// ---------------------------------------------------------------------------
void CVDFFactStore::SetReader(BlockReader reader) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_reader = std::move(reader);
}

void CVDFFactStore::SetFaultHook(FaultHook hook) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_faultHook = std::move(hook);
}

void CVDFFactStore::SetActiveHeightSource(ActiveHeightSource source) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_activeHeightSource = std::move(source);
}

void CVDFFactStore::InsertLocked(const uint256& hash, int height, const VDFBlockFact& fact) {
    m_facts[hash] = Entry{fact, height};
    if (height > m_maxInsertedHeight) m_maxInsertedHeight = height;
    if (m_facts.size() <= kPruneAbove) return;

    // Hard cap (A4). The reference is the ACTIVE chain's height: a fact
    // inserted for a tall side fork must not move it.
    const int ref = m_activeHeightSource ? m_activeHeightSource() : m_maxInsertedHeight;
    const int floor = ref - kKeepBelowMax;
    for (auto it = m_facts.begin(); it != m_facts.end();) {
        if (it->second.height < floor) it = m_facts.erase(it);
        else ++it;
    }
    if (m_facts.size() <= kPruneTo) return;
    // Still over the low-water mark (e.g. many competing hashes near the
    // tip): drop the entries farthest from the reference until at kPruneTo.
    // Cutting to the low-water mark, not to the cap, bounds the work: the
    // next prune is at least kPruneAbove - kPruneTo insertions away.
    std::vector<std::pair<int64_t, uint256>> byDistance;
    byDistance.reserve(m_facts.size());
    for (const auto& e : m_facts) {
        const int64_t d = static_cast<int64_t>(e.second.height) - ref;
        byDistance.emplace_back(d < 0 ? -d : d, e.first);
    }
    const size_t drop = m_facts.size() - kPruneTo;
    std::nth_element(byDistance.begin(), byDistance.begin() + static_cast<std::ptrdiff_t>(drop),
                     byDistance.end(),
                     [](const auto& a, const auto& b) { return a.first > b.first; });
    for (size_t i = 0; i < drop; ++i) m_facts.erase(byDistance[i].second);
}

void CVDFFactStore::ReportFault(const CBlockIndex* pindex, VDFFactStatus st, const std::string& why) {
    // The hook runs with m_mutex RELEASED, always (N8, W fold round 5). It is
    // the chainstate's repair step, which calls Forget() on this store (taking
    // m_mutex: a non-recursive mutex held across the call would self-deadlock)
    // and takes cs_main and the re-fetch mutex (holding m_mutex across it
    // would add a store -> cs_main edge against cs_main -> store everywhere
    // else). The only call sites are GetFact's two failure arms, both outside
    // every m_mutex scope. m_mutex is a LEAF lock: nothing is acquired, and no
    // callback runs, while it is held (the reader is copied out and called
    // unlocked; the active-height source reads an atomic). Pinned by
    // fact_store_fault_hook_runs_without_the_store_mutex.
    FaultHook hook;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        hook = m_faultHook;
    }
    if (hook) hook(pindex, st, why);
}

VDFFactStatus CVDFFactStore::GetFact(const CBlockIndex* pindex, VDFBlockFact& out) {
    if (pindex == nullptr) return VDFFactStatus::MISSING;
    const uint256 hash = pindex->GetBlockHash();
    BlockReader reader;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_facts.find(hash);
        if (it != m_facts.end()) {
            out = it->second.fact;
            return VDFFactStatus::OK;
        }
        reader = m_reader;
    }
    CBlock bytes;
    if (!reader || !reader(hash, bytes)) {
        ReportFault(pindex, VDFFactStatus::MISSING, "no stored bytes for this hash");
        return VDFFactStatus::MISSING;
    }
    std::string why;
    VDFBlockFact f;
    const VDFFactStatus st = DeriveVDFBlockFact(bytes, hash, f, &why);
    if (st != VDFFactStatus::OK) {
        ReportFault(pindex, st, why);
        return st;
    }
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        InsertLocked(hash, pindex->nHeight, f);
    }
    out = f;
    return VDFFactStatus::OK;
}

VDFFactStatus CVDFFactStore::RecordFromBlock(const CBlockIndex* pindex, const CBlock& bytes,
                                             VDFBlockFact* out, std::string* why) {
    if (pindex == nullptr) return VDFFactStatus::MISSING;
    const uint256 hash = pindex->GetBlockHash();
    VDFBlockFact f;
    const VDFFactStatus st = DeriveVDFBlockFact(bytes, hash, f, why);
    if (st != VDFFactStatus::OK) return st;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        InsertLocked(hash, pindex->nHeight, f);
    }
    if (out) *out = f;
    return VDFFactStatus::OK;
}

void CVDFFactStore::Forget(const uint256& hash) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_facts.erase(hash);
}

void CVDFFactStore::Clear() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_facts.clear();
    m_maxInsertedHeight = 0;
}

size_t CVDFFactStore::Size() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_facts.size();
}

bool CVDFFactStore::Contains(const uint256& hash) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_facts.count(hash) != 0;
}
