// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_CONSENSUS_VDF_WINDOW_RULES_H
#define DILITHION_CONSENSUS_VDF_WINDOW_RULES_H

// ===========================================================================
// DilV per-MIK window cap, cooldown and consecutive-miner rules, computed from
// the block and its own hash-verified ancestry (D-DIL-2026-09-24-4, design F1-R).
//
// WHY THIS EXISTS. The three rules used to read CCooldownTracker, a node-local
// map keyed by HEIGHT and maintained by connect/disconnect callbacks. Its
// connect trims it to 200 heights and its disconnect never restores a trimmed
// height, so the window a block was judged over depended on the order in which
// THIS node had seen blocks: a direct extension counted [H-200, H-1], a
// same-height replacement [H-199, H-1], a reorg even fewer. 38 canonical blocks
// pass one view and fail the other, and fresh / catching-up nodes stall on the
// first of them (257,619). Consensus that depends on arrival order is the
// BIP50 class; the remedy is the same: one deterministic rule, a pure function
// of (block, ancestry).
//
// THE RULE (candidate B at height H, parent P; every input read from verified
// per-block facts while walking P, P->pprev, ... — never from the tip's chain,
// the tracker, or CBlockIndex::nTime):
//   * cap:         reject iff A(L) > 1 and gap < 300 and C(L, m) >= 24,
//                  L = the consensus lookback (140 on DilV): at most 24 of the
//                  141 blocks [H-L, H] per MIK for a non-escape block.
//   * cooldown:    as the tracker computed it, with the active count A(L) and
//                  lastWin taken from the nearest of the 100 ancestors mined
//                  by m (time decay at/after timeDecayCooldownActivationHeight).
//   * consecutive: the 3 nearest ancestors all mined by m rejects; the solo
//                  exemption and its lifetime gate as before, computed from
//                  the ancestry.
//   * a missing or mismatched fact is STATE_UNAVAILABLE: the block is refused,
//     stays retryable, and is NEVER marked BLOCK_FAILED_VALID.
//
// WHY THE CONSENSUS LOOKBACK IS 140 (= 200 - MAX_REORG_DEPTH). An old node
// (v4.5.1+ and the seed build) judges the first block of a depth-d reorg over
// 200 - d heights and refuses in-band reorgs deeper than 60, so 140 is the
// loosest view such a node ever uses: nothing an in-bound old node accepts is
// rejected here. The guarantee is scoped to those versions: v4.3.4..v4.5.0
// follow reorgs to depth 100.
//
// PRODUCTION mode is a MINER POLICY, not consensus: the lookbacks of today's
// direct-extension view (cap over 200 ancestors, active count over 199), so a
// block this node produces is accepted by every not-yet-upgraded node. Since
// C(200) >= C(140) and A(199) >= A(140), PRODUCTION implies CONSENSUS.
//
// The cap keys on the CLAIMED coinbase MIK, which is not authenticated on the
// connect path (see vdfMIKSigEnforcementHeight / CON-17 / CON-24), so it bounds
// how often one claimed identity may appear. It is not a Sybil defence.
// ===========================================================================

#include <primitives/block.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>

class CBlockIndex;
namespace Dilithion { class ChainParams; }

/** What the rule concluded. STATE_UNAVAILABLE is a statement about THIS NODE
 *  (a fact it could not read or verify), never about the block. */
enum class VDFWindowVerdict {
    PASS,
    REJECT_CAP,
    REJECT_COOLDOWN,
    REJECT_CONSECUTIVE,
    REJECT_IDENTITY,      ///< the candidate carries no extractable MIK
    STATE_UNAVAILABLE,
};

const char* VDFWindowVerdictName(VDFWindowVerdict v);
inline bool IsVDFWindowReject(VDFWindowVerdict v) {
    return v != VDFWindowVerdict::PASS && v != VDFWindowVerdict::STATE_UNAVAILABLE;
}

/** CONSENSUS = the rule every node enforces. PRODUCTION = the local miner's
 *  policy (today's direct-extension view). */
enum class VDFWindowMode { CONSENSUS, PRODUCTION };

/** One block's facts: its coinbase MIK (or none) and its HEADER nTime. A fact
 *  exists only for bytes whose header re-hashes to the index key and whose
 *  merkle root matches the header (DeriveVDFBlockFact). */
struct VDFBlockFact {
    bool hasMik{false};
    std::array<uint8_t, 20> mik{};
    int64_t nTime{0};
};

enum class VDFFactStatus {
    OK,
    MISSING,       ///< no bytes could be read for this hash
    MISMATCH,      ///< bytes were read and are NOT the block behind the key
    UNVERIFIABLE,  ///< bytes cannot be verified cheaply (non-VDF header)
};
const char* VDFFactStatusName(VDFFactStatus s);

/**
 * Verify `bytes` against `key` and extract the facts.
 *   - bytes.ComputeHash() (the pure recompute, never the memo) == key;
 *   - the merkle root of the deserialized transactions == bytes.hashMerkleRoot
 *     (the coinbase, and so the MIK, is bound to the hash only through it);
 *   - MIK via ExtractCoinbaseMIKIdentity (payout-address fallback included).
 * A non-VDF header is UNVERIFIABLE (its hash is a RandomX computation).
 */
VDFFactStatus DeriveVDFBlockFact(const CBlock& bytes, const uint256& key,
                                 VDFBlockFact& out, std::string* why = nullptr);

/** Where the rule reads ancestor facts from. */
class IVDFFactSource {
public:
    virtual ~IVDFFactSource() = default;
    virtual VDFFactStatus GetFact(const CBlockIndex* pindex, VDFBlockFact& out) = 0;
};

/** The rule's inputs from chain params, for one mode. Plain data so a history
 *  replay can run the same function with a control variant. */
struct VDFWindowRuleParams {
    bool enabled{false};
    int capLookback{0};             ///< ancestors counted for C(L, m)
    int activeLookback{0};          ///< ancestors counted for A(L)
    int cap{0};                     ///< reject when C >= cap
    int livenessTimeoutSec{0};      ///< escape when gap >= this (0 = never)
    bool escapeStrictlyGreater{false};  ///< CONTROL ONLY: '>' instead of '>='
    int lastWinLookback{100};       ///< cooldown lastWin search depth
    int cooldownConsensusHeight{999999999};
    int timeDecayActivationHeight{999999999};
    int decaySeconds{60};
    int timeBasedExpiryRetiredHeight{999999999};
    int stabilizationHeight{999999999};
    int targetBlockTime{45};
    int consecutiveCheckHeight{999999999};
    int consecutiveStallRetiredHeight{999999999};
    int soloLifetimeGateHeight{999999999};
    int lifetimeMinerCountAt44232{0};

    static VDFWindowRuleParams From(const Dilithion::ChainParams& cp, VDFWindowMode mode);
};

/** True iff `cp` runs the chain-derived rules (DilV, regtest). False for DIL
 *  mainnet and Testnet(), which keep their previous behaviour. */
bool VDFWindowRulesEnabled(const Dilithion::ChainParams* cp);

/** Diagnostic detail of one evaluation (logging and the replay tool). */
struct VDFWindowTrace {
    int height{-1};
    int active{0};
    int capCount{0};
    int lastWin{-1};
    int64_t gap{0};
    int64_t effectiveCooldown{0};
    int consecutiveRun{0};
    bool escape{false};
    std::string detail;
};

/**
 * THE ONE FUNCTION. Judges a candidate block with facts `candidate`, whose
 * parent is `pprev`, on pprev's own ancestry. Pure function of its arguments
 * and the facts it reads: no IBD flag, no anchor state, no tracker, no clock.
 * Callers hold cs_main (the walk follows pprev pointers).
 */
VDFWindowVerdict EvaluateVDFWindowRules(const CBlockIndex* pprev,
                                        const VDFBlockFact& candidate,
                                        const VDFWindowRuleParams& params,
                                        IVDFFactSource& facts,
                                        VDFWindowTrace* trace = nullptr);

/** Convenience overload: params from chain params for `mode`. */
VDFWindowVerdict EvaluateVDFWindowRules(const CBlockIndex* pprev,
                                        const VDFBlockFact& candidate,
                                        const Dilithion::ChainParams& cp,
                                        VDFWindowMode mode,
                                        IVDFFactSource& facts,
                                        VDFWindowTrace* trace = nullptr);

/**
 * Per-block facts store, keyed by block hash. A fact is written only from
 * verified bytes (DeriveVDFBlockFact); a reader that finds none derives it from
 * the stored bytes under the same verification, so a side-branch block that was
 * never connected still has a fact. Facts are never unwound (a fact about a
 * hash does not change when the chain does) and never taken from the tracker.
 * A cache miss that cannot be verified is reported, never skipped, and is not
 * cached, so the next read retries.
 *
 * Thread-safe (own mutex). Bounded by a HARD entry cap (W fold round 4, A4):
 * when the store exceeds kPruneAbove entries it is cut to kPruneTo, dropping
 * first the entries more than kKeepBelowMax below the ACTIVE chain's height,
 * then the entries farthest from it. The reference height is the active
 * chain's (SetActiveHeightSource), never the highest hash ever inserted, so a
 * tall side fork cannot evict the active lookback. Pruning to a low-water mark
 * makes its cost amortised O(1) per insertion. Evicted facts are re-derived on
 * demand from verified bytes.
 */
class CVDFFactStore : public IVDFFactSource {
public:
    using BlockReader = std::function<bool(const uint256& hash, CBlock& out)>;
    /** Called (outside the store's mutex) when a fact cannot be produced for a
     *  hash: MISSING, MISMATCH or UNVERIFIABLE. The owner runs the repair. */
    using FaultHook = std::function<void(const CBlockIndex* pindex, VDFFactStatus status,
                                         const std::string& why)>;
    /** The active chain's height (read at prune time, under the store's
     *  mutex: it must not take a lock that is held while calling the store). */
    using ActiveHeightSource = std::function<int()>;

    void SetReader(BlockReader reader);
    void SetFaultHook(FaultHook hook);
    /** Without a source (a standalone store: tests, tools) the reference is
     *  the highest height inserted. */
    void SetActiveHeightSource(ActiveHeightSource source);

    VDFFactStatus GetFact(const CBlockIndex* pindex, VDFBlockFact& out) override;

    /** Verify in-hand bytes for `pindex` and record the fact on success. */
    VDFFactStatus RecordFromBlock(const CBlockIndex* pindex, const CBlock& bytes,
                                  VDFBlockFact* out = nullptr, std::string* why = nullptr);

    void Forget(const uint256& hash);
    void Clear();
    size_t Size() const;
    bool Contains(const uint256& hash) const;

    /** Eviction policy, exposed for tests. kPruneAbove is the hard cap. */
    static constexpr size_t kPruneAbove = 20000;
    static constexpr size_t kPruneTo = 15000;
    static constexpr int kKeepBelowMax = 5000;

    struct HashHasher {
        size_t operator()(const uint256& h) const {
            size_t v = 0;
            for (size_t i = 0; i < sizeof(size_t); ++i) v = (v << 8) | h.data[i];
            return v;
        }
    };

private:
    struct Entry { VDFBlockFact fact; int height; };
    void InsertLocked(const uint256& hash, int height, const VDFBlockFact& fact);
    void ReportFault(const CBlockIndex* pindex, VDFFactStatus st, const std::string& why);

    mutable std::mutex m_mutex;
    std::unordered_map<uint256, Entry, HashHasher> m_facts;
    int m_maxInsertedHeight{0};   ///< the reference only when no source is set
    BlockReader m_reader;
    FaultHook m_faultHook;
    ActiveHeightSource m_activeHeightSource;
};

#endif // DILITHION_CONSENSUS_VDF_WINDOW_RULES_H
