// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_TOOLS_DILV_WINDOWCAP_EXPECT_H
#define DILITHION_TOOLS_DILV_WINDOWCAP_EXPECT_H

// The --expect-38 control of dilv_windowcap_replay (contract AC-2), as a pure
// function so its checks have arms of their own (vdf_window_reorg_repair_tests,
// m3_expect38_* and packc_*); and its --ac11 / --ac10a models (RunAC11 /
// RunAC10a, at the end of this file; arms packc_f5_*).
//
// WHY A SHAPE CHECK. The control used to compare only HEIGHTS inside
// 44,234..265,371 and printed any production reject above 265,371 without
// looking at it, so a replay whose production view rejected a DIFFERENT block
// at a known height, or rejected a non-X block above the covered range, still
// printed "EXPECT-38 PASS" (W fold, MEDIUM 3). Every production reject is now
// checked for:
//   HEIGHT  inside the covered range it must be one of the 38; every one of
//           the 38 inside the replayed range must be rejected;
//   HASH    inside the covered range the rejected block must be the pinned
//           canonical block at that height;
//   RULE    it must be X-SHAPED, in or above the covered range, relative to
//           the production view actually evaluated (cap lookback L, active
//           lookback at most L-1; the measured view is 200/199):
//             - the production view's verdict is REJECT_CAP (not cooldown,
//               consecutive or identity);
//             - the replacement view (the same with the cap counted over L-1
//               ancestors) PASSES;
//             - the ancestor at H-L is mined by the same MIK (the one block
//               the two views disagree on);
//             - the consensus rule PASSES.
// A production reject that is not X-shaped is a block every old node's
// replacement view also rejects: the rollout monitor's non-X trigger (contract
// section 7 R4), never a pass.
//
// WHAT A PASS CERTIFIES (W fold round 4, pack C). "EXPECT-38 PASS" is printed
// only when the run MEASURED the whole claim:
//   COVERAGE  the replayed range starts at or below 44,234 and reaches
//             265,371, so every one of the 38 pins is inside it;
//   FACTS     no fact the run needed was unverified;
//   VIEW      the production view evaluated is the 200/199 view the 38 were
//             measured under.
// Anything short of that is UNMEASURED, never PASS. A problem found on
// verified facts under the measured view is a FAIL even over a partial range
// (a real mismatch); with unverified facts or another view a problem may be an
// artifact of what was not measured, so the outcome is UNMEASURED.

#include <consensus/vdf_window_rules.h>
#include <core/chainparams.h>
#include <node/block_index.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace dilv_windowcap {

struct KnownX {
    int height;
    const char* hash;
};

// The 38 canonical heights the old direct view (200 ancestors) rejects and the
// replacement view (199) accepts, MEASURED over 44,234..265,371 by five
// readers, three verifiers and the adjudicator; hashes pinned from the
// cross-seeded record dilv_mik_by_height_2026-09-24.jsonl.
inline const KnownX kKnownX38[] = {
    {257619, "84f231d951555869aff0334adb88fbdd84871509d0865052198515dc878a7e16"},
    {257640, "82bc352dc7e35c8183aa63ba463bdf7e8b7b2be8fe69b14d206f13d43df080b9"},
    {257996, "cd32e78671a845fe3b724545bd275c89166e6e3d0364ba28f10fac4126f09f9e"},
    {258463, "c164116a4c3d9273cba9e33a3749918a9545271d4e03b662aebcdac5084d948b"},
    {258481, "642e6c54ede3c310f5d6a2974ae9bc653b7ea3e43f5d242f6cd94db72b2045d0"},
    {258493, "4df8a3a53230dcfcb09675aad3bbe891bda7cf736ae232fa15ec220a8e4453ed"},
    {258709, "49ef2c438ee93f3dcaa9b7173e0ff55497986f0fed29a6281f94845146ac4fb0"},
    {259145, "ce5205f077a24500d526725e07352e31a4016ea838c8469d272affcbfb5ef1f0"},
    {259485, "de138cc309934ea39e82b08b9479f716b7d7151b3a1f53ea591514b0e4117853"},
    {259857, "931335485261cb5ef6344ef52a604c167807f52924e5ba1cff1974583d7c3e52"},
    {260030, "b862e397f2c9a17e49fb01492cc5ab1662335daf78daa3770c1eab535aeedf58"},
    {260381, "2bc2f9da9032866178323494a43d0a30760d5722c86440afca8b79565270d2bd"},
    {260399, "1f5602a8481ccf6b1b46a5b066bf5be1922f05cf7ea35a7fb99a6a24a9ce1238"},
    {260409, "da19b9a1ef96337d42a3aea2e04e13ebbd89ee1981a7a3700a037cd809a96ec1"},
    {260453, "d196028bffd39b58e68048271ece304e7f240ad04d976d5fb0182a20080b0499"},
    {260469, "97ac9d0013fcfc7071961b390c718212c71044db488fb101f5641bd54cc4b10f"},
    {260475, "88391e115429cd046b83165d6fba672bbe0964272a4df764788f92cf76976f80"},
    {260847, "1cad5ad1d49543db96916c7fc55abd19b905d1db175875ea9873742c2c025079"},
    {260849, "179d1bd94cff1c879bf0d71842e6f68e3e7229e98686aa1062ee0bd3dc089538"},
    {260864, "0e47b318c72726fad0a330f8c3edb6aac310f6e92dc2ee23a4eaf9947e33b8ef"},
    {260902, "56f687be86799d6c9be2832e0b38d160667ca37c2c4fa6df965c52924118aac0"},
    {260939, "de406c4f85e5fd49fc4e4148d3813f46b4a4e2f76fe895ee0cdde2e6792721dd"},
    {260957, "2d731d4622e1e68f6ac63c5bd7645b5dd596da39fa58e8a3640d176420d8cbcc"},
    {260991, "5e20060f132342fc98e2f54eb8fe6a6df45dcedaead3de601359fa286559a09a"},
    {260995, "a44e95b602672b826c3dfbeb8122277a38471b735ee190bf4a14d5fac4176975"},
    {261163, "ec095adffe158926a8471ec4e84c16e124f921e4a1abf397dcba16a032669af2"},
    {261164, "8aa65741d970a902c801d531cc9f9ed12b70e8aadefb6334f1718ad96675ff3b"},
    {261193, "0031afd6f3d9504cbc037d26a40683e72101cee7f1561bc8db4d65a6037aebd0"},
    {261198, "46a413024bb26c583c05e1473f15ed70db9d0f7f0544068c634168f94f4f239a"},
    {263893, "eef3781bcbcf2c9024ff06fecea5c88ec7806bd5c56f5000ce33f3527441ae83"},
    {263902, "5ffd8e352fd44b8623c49797bf857abd5751da6d45e2743e932fccfdfef6b801"},
    {263909, "a0ddf9c6c251cc958b1a2f42a1e8a5c63628750cecb3af1e58531e16e666669d"},
    {263911, "17bc9c6568247be77030edfeb72837a1933bd0df1024505cbc64ad417cd610ad"},
    {263941, "5b16de9c591f69203584497d4fb51a7ce14613fcefca67341581b6c27ddb12cd"},
    {263968, "cf86214722f7cd1139b52fa91ce78eaf1601695c9e9f29dfd7e236a97082c083"},
    {263982, "e7c756042a671c1551c175a0ddcc8cc572990bff4a436d951af66ddd16021703"},
    {264106, "82960169a17bc8f971e54e260ab3fe28eedae5e08f0d0bc396efaa225d887025"},
    {264845, "04bda690e6bc14f77ba71a6be849674ed3f3630c29434c5e6881ea71aa66f184"},
};
/** The measured range: the 38 are ALL the production rejects in it. */
constexpr int kKnownXFirstHeightCovered = 44234;   // dfmpAssumeValidHeight + 1
constexpr int kKnownXLastHeightCovered = 265371;
/** The production view the 38 were measured under (cap / active lookback). */
constexpr int kKnownXProductionCapLookback = 200;
constexpr int kKnownXProductionActiveLookback = 199;

/** One production-view reject the replay saw: the rejected block's index (its
 *  pprev is the parent it was judged on) and its verified facts. */
struct ProductionReject {
    const CBlockIndex* pindex{nullptr};
    VDFBlockFact fact;
};

/** The replacement view an old node applies (Case 2.5 / Case 3b depth 1):
 *  the production view with the cap counted over one ancestor fewer (L-1) and
 *  the active count over at most L-1. For the measured 200/199 view: 199/199. */
inline VDFWindowRuleParams ReplacementView(const VDFWindowRuleParams& production) {
    VDFWindowRuleParams v = production;
    v.capLookback = production.capLookback - 1;
    v.activeLookback = std::min(production.activeLookback, production.capLookback - 1);
    return v;
}

/** Is this production reject X-shaped (see the header comment)? The offsets
 *  come from `production` (L = its cap lookback), never from literals. */
inline bool IsXShapedProductionReject(const ProductionReject& r,
                                      const VDFWindowRuleParams& production,
                                      const VDFWindowRuleParams& consensus,
                                      IVDFFactSource& facts, std::string& why)
{
    if (r.pindex == nullptr || r.pindex->pprev == nullptr) { why = "no parent index"; return false; }
    // The argument below needs the replacement view to differ from the
    // production view in exactly one counted ancestor (H-L): a cap lookback of
    // at least 2 and an active lookback the replacement does not shorten.
    const int L = production.capLookback;
    if (L < 2 || production.activeLookback > L - 1) {
        why = "production view " + std::to_string(L) + "/" + std::to_string(production.activeLookback) +
              " has no replacement view that differs from it in one ancestor";
        return false;
    }
    const CBlockIndex* parent = r.pindex->pprev;
    const int H = r.pindex->nHeight;
    const VDFWindowVerdict prod = EvaluateVDFWindowRules(parent, r.fact, production, facts);
    if (prod != VDFWindowVerdict::REJECT_CAP) {
        why = std::string("production verdict is ") + VDFWindowVerdictName(prod) + ", not REJECT_CAP";
        return false;
    }
    // (Exactly `cap` of its MIK in the L ancestors follows from the three
    // checks below: REJECT_CAP needs C(L) >= cap, a replacement-view PASS
    // needs C(L-1) < cap, and its own MIK at H-L makes C(L) = C(L-1) + 1.
    // A separate count check was measured redundant: its removal killed no arm.)
    const VDFWindowRuleParams replacement = ReplacementView(production);
    const VDFWindowVerdict repl = EvaluateVDFWindowRules(parent, r.fact, replacement, facts);
    if (repl != VDFWindowVerdict::PASS) {
        why = std::string("replacement view (") + std::to_string(replacement.capLookback) + ") verdict is " +
              VDFWindowVerdictName(repl) + ", not PASS";
        return false;
    }
    const CBlockIndex* atL = parent;
    while (atL != nullptr && atL->nHeight > H - L) atL = atL->pprev;
    VDFBlockFact fL;
    if (atL == nullptr || atL->nHeight != H - L ||
        facts.GetFact(atL, fL) != VDFFactStatus::OK) {
        why = "no verified fact at H-" + std::to_string(L);
        return false;
    }
    if (!(fL.hasMik && r.fact.hasMik && fL.mik == r.fact.mik)) {
        why = "the ancestor at H-" + std::to_string(L) + " is not mined by the same MIK";
        return false;
    }
    const VDFWindowVerdict cons = EvaluateVDFWindowRules(parent, r.fact, consensus, facts);
    if (cons != VDFWindowVerdict::PASS) {
        why = std::string("consensus verdict is ") + VDFWindowVerdictName(cons) + ", not PASS";
        return false;
    }
    why = "X-shaped";
    return true;
}

enum class Expect38Outcome { PASS, FAIL, UNMEASURED };

inline const char* Expect38OutcomeName(Expect38Outcome o) {
    switch (o) {
    case Expect38Outcome::PASS: return "PASS";
    case Expect38Outcome::FAIL: return "FAIL";
    case Expect38Outcome::UNMEASURED: return "UNMEASURED";
    }
    return "UNMEASURED";
}

struct Expect38Result {
    bool ok{false};                                        ///< outcome == PASS
    Expect38Outcome outcome{Expect38Outcome::UNMEASURED};
    size_t pinsInRange{0};                                 ///< pins of `known` inside [from, to]
    std::vector<std::string> lines;                        ///< the report, one line each
};

/**
 * The control. `known` = the pinned (height, hash hex) X blocks, all inside
 * [firstCovered, lastCovered], the range they were measured over; [from, to] =
 * the replayed range; `prodRejects` = every production-view reject in the
 * range; `consensusRejects` = how many the rule rejected (must be 0);
 * `unverifiedFacts` = how many facts the run needed and could not verify
 * (candidates or ancestors in the range, blocks below it); `production` must
 * be the measured 200/199 view.
 */
inline Expect38Result CheckExpect38(const std::vector<std::pair<int, std::string>>& known,
                                    int firstCovered, int lastCovered, int from, int to,
                                    const std::vector<ProductionReject>& prodRejects,
                                    size_t consensusRejects,
                                    long long unverifiedFacts,
                                    const VDFWindowRuleParams& production,
                                    const VDFWindowRuleParams& consensus,
                                    IVDFFactSource& facts)
{
    Expect38Result res;
    std::map<int, std::string> expected;
    for (const auto& k : known) {
        if (k.first >= from && k.first <= to) expected[k.first] = k.second;
    }
    res.pinsInRange = expected.size();
    std::set<int> seen;
    size_t inRange = 0, above = 0, problems = 0;
    auto problem = [&](const std::string& s) { res.lines.push_back("  " + s); ++problems; };
    for (const auto& r : prodRejects) {
        if (r.pindex == nullptr) { problem("reject with no index"); continue; }
        const int h = r.pindex->nHeight;
        const std::string hash = r.pindex->GetBlockHash().GetHex();
        std::string why;
        const bool shape = IsXShapedProductionReject(r, production, consensus, facts, why);
        if (h <= lastCovered) {
            ++inRange;
            auto it = expected.find(h);
            if (it == expected.end()) {
                problem("unexpected production reject at " + std::to_string(h) + " " + hash);
            } else {
                seen.insert(h);
                if (it->second != hash) {
                    problem("production reject at " + std::to_string(h) + " is block " + hash +
                            ", not the pinned X block " + it->second);
                }
            }
            if (!shape) problem("production reject at " + std::to_string(h) + " is not X-shaped: " + why);
        } else {
            ++above;
            if (shape) {
                res.lines.push_back("  later X-shaped reject at " + std::to_string(h) + " " + hash);
            } else {
                problem("production reject at " + std::to_string(h) + " " + hash +
                        " (above " + std::to_string(lastCovered) + ") is not X-shaped: " + why);
            }
        }
    }
    for (const auto& e : expected) {
        if (!seen.count(e.first)) problem("missing X reject at " + std::to_string(e.first) + " " + e.second);
    }
    if (consensusRejects != 0) problem("consensus rejects " + std::to_string(consensusRejects) + " (expected 0)");

    // What this run did NOT measure. `inputs` = the facts or the view, under
    // which a problem may itself be an artifact; the rest = coverage.
    std::vector<std::string> unmeasured;
    bool inputsUnmeasured = false;
    if (production.capLookback != kKnownXProductionCapLookback ||
        production.activeLookback != kKnownXProductionActiveLookback) {
        inputsUnmeasured = true;
        unmeasured.push_back("the production view evaluated is " + std::to_string(production.capLookback) + "/" +
                             std::to_string(production.activeLookback) + ", not the " +
                             std::to_string(kKnownXProductionCapLookback) + "/" +
                             std::to_string(kKnownXProductionActiveLookback) +
                             " view the pinned X blocks were measured under");
    }
    if (unverifiedFacts > 0) {
        inputsUnmeasured = true;
        unmeasured.push_back(std::to_string(unverifiedFacts) + " fact(s) the run needed were not verified");
    }
    if (from > firstCovered) {
        unmeasured.push_back("the range starts at " + std::to_string(from) + ", above " +
                             std::to_string(firstCovered));
    }
    if (to < lastCovered) {
        unmeasured.push_back("the range ends at " + std::to_string(to) + ", below " + std::to_string(lastCovered));
    }
    if (known.empty() || expected.size() != known.size()) {
        unmeasured.push_back("the range holds " + std::to_string(expected.size()) + " of the " +
                             std::to_string(known.size()) + " pinned X blocks");
    }

    std::ostringstream head;
    head << "EXPECT-38: production rejects in range<=" << lastCovered << ": " << inRange
         << " (expected " << expected.size() << " of " << known.size() << " pinned, matched " << seen.size() << ")"
         << "; above " << lastCovered << ": " << above
         << "; consensus rejects " << consensusRejects
         << "; unverified facts " << unverifiedFacts
         << "; problems " << problems;
    res.lines.insert(res.lines.begin(), head.str());
    for (const auto& u : unmeasured) res.lines.push_back("EXPECT-38: UNMEASURED: " + u);

    if (inputsUnmeasured) res.outcome = Expect38Outcome::UNMEASURED;
    else if (problems != 0) res.outcome = Expect38Outcome::FAIL;
    else if (!unmeasured.empty()) res.outcome = Expect38Outcome::UNMEASURED;
    else res.outcome = Expect38Outcome::PASS;
    res.ok = (res.outcome == Expect38Outcome::PASS);

    std::ostringstream tail;
    tail << "EXPECT-38 " << Expect38OutcomeName(res.outcome);
    if (res.ok) {
        tail << " (" << expected.size() << " of " << known.size() << " pinned X blocks in range "
             << from << ".." << to << ", all matched)";
    }
    res.lines.push_back(tail.str());
    return res;
}

inline std::vector<std::pair<int, std::string>> KnownX38() {
    std::vector<std::pair<int, std::string>> v;
    for (const auto& k : kKnownX38) v.emplace_back(k.height, k.hash);
    return v;
}

/**
 * The datadir loader's anchor (W fold round 4, C5). `hashes` = the chain read
 * back from the stored best block, root first; `storedHeights[i]` = the height
 * the stored index of hashes[i] records. The root must be `genesis` (the DilV
 * genesis hash) and every stored height must equal its offset from the root:
 * a truncated or re-rooted index would otherwise be replayed at shifted
 * heights, enforcement boundary included.
 */
inline bool CheckChainAnchor(const std::vector<uint256>& hashes, const std::vector<int>& storedHeights,
                             const uint256& genesis, std::string& why)
{
    if (hashes.empty()) { why = "no blocks"; return false; }
    if (hashes.size() != storedHeights.size()) { why = "one stored height per block required"; return false; }
    if (genesis.IsNull()) { why = "no genesis hash to anchor to"; return false; }
    if (hashes[0] != genesis) {
        why = "the chain's root " + hashes[0].GetHex() + " is not the genesis " + genesis.GetHex();
        return false;
    }
    for (size_t i = 0; i < storedHeights.size(); ++i) {
        if (storedHeights[i] != static_cast<int>(i)) {
            why = "the stored index of " + hashes[i].GetHex() + " records height " +
                  std::to_string(storedHeights[i]) + ", but it is " + std::to_string(i) + " blocks above genesis";
            return false;
        }
    }
    return true;
}

// ===========================================================================
// The --ac11 and --ac10a models (contract AC-11 / AC-10a), as functions over
// a chain the tool or a test supplies, so each of their gates has an arm of
// its own (vdf_window_reorg_repair_tests, packc_f5_*). W fold round 5 moved
// them out of main() unchanged, then folded the review tool items:
//   1. input that is not hash-verified (jsonl) is never a pass: the run is
//      UNMEASURED, with the reason printed; a finding still stands beside it;
//   2. a verified non-genesis fact with no MIK inside a model's span leaves
//      the height UNMEASURED (the rule refuses such an ancestor, round-4 A1;
//      the producer sets used to skip it);
//   3. AC-10a's depth-d comparisons and both controls rely on the honest
//      continuation [h, h+d-1], possibly above --to: present but unverified
//      makes the combination UNMEASURED; absent (above the loaded tip) is a
//      break, as before;
//   4. the input check spans what the evaluations read: the largest lookback
//      of the params evaluated (200 on DilV: the production / old direct view
//      counts the cap over 200 ancestors), not 199;
//   5. AC-11's offsets are the chain's livenessTimeoutSec and
//      minBlockTimestampGap (300 / 45 on DilV), printed in its line;
//   6. an AC-10a combination with any unavailable verdict is UNMEASURED and
//      is never also a counterexample or a control hit.
//
// W fold round 6 replaced the path-by-path checks with ONE DENOMINATOR: a
// model certifies only if it JUDGED, on verified inputs, every requested
// height in [from, to] and every (height x combination x view) it defines.
// It counts what it expected and what it judged; any shortfall is UNMEASURED
// (exit 5), whatever the reason (below the first judgeable height Base() +
// span, above the tip, unverified inputs, no verified producer, an
// unavailable verdict, a continuation absent or unverified). Nothing is
// skipped silently. The producers come from verified facts only, inside a
// verified span of at least 199; AC-10a's non-escape window comes from the
// chain params; AC-10a needs the loaded tip at or above to + 60.
// ===========================================================================

/** The canonical chain a model reads ITSELF (the producers, the parent's
 *  time, x's last win, the continuation), by height, with each fact's load
 *  status. The rule reads its ancestors through the IVDFFactSource it is
 *  given. */
class IModelChain {
public:
    virtual ~IModelChain() = default;
    virtual int Base() const = 0;   ///< the lowest loaded height
    virtual int Tip() const = 0;    ///< the highest loaded height
    /** The index at height h; nullptr outside [Base(), Tip()]. */
    virtual const CBlockIndex* IndexAt(int h) const = 0;
    /** The fact at height h as loaded (`out` is set whatever the status);
     *  MISSING outside [Base(), Tip()]. */
    virtual VDFFactStatus FactAt(int h, VDFBlockFact& out) const = 0;
};

/** True iff the fact at every height in [lo, hi] is loaded, verified and,
 *  above genesis, carries a MIK (the rule refuses a non-genesis ancestor
 *  without one, so a model that reads it cannot judge the height; item 2). */
inline bool ModelInputsVerified(const IModelChain& chain, int lo, int hi) {
    for (int j = lo; j <= hi; ++j) {
        VDFBlockFact f;
        if (chain.FactAt(j, f) != VDFFactStatus::OK) return false;
        if (j >= 1 && !f.hasMik) return false;
    }
    return true;
}

/** How far below h the evaluations of these params read: the largest of their
 *  cap, active and lastWin lookbacks (item 4). (The rule's consecutive run,
 *  3 ancestors, is inside every one of these.) */
inline int ModelSpan(const std::vector<VDFWindowRuleParams>& views) {
    int span = 0;
    for (const auto& v : views) span = std::max({span, v.capLookback, v.activeLookback, v.lastWinLookback});
    return span;
}

/** The producer window the models read themselves: [h-199, h-1]. Their
 *  verified span below h is never shorter (fold 6), so every producer is a
 *  verified fact. */
constexpr int kProducerWindow = 199;

/** The verified span below h a model checks: what its evaluations read, and at
 *  least the producer window. The first height it can judge is Base() + span
 *  (its whole span [Base(), h-1] loaded). */
inline int ModelCheckedSpan(const std::vector<VDFWindowRuleParams>& views) {
    return std::max(ModelSpan(views), kProducerWindow);
}

/** The requested heights [from, to] split by what the data allows (fold 6):
 *  [lo, hi] can be judged; the rest are UNJUDGED and counted. */
struct ModelRange {
    long long expected{0};      ///< to - from + 1 (0 if to < from)
    long long belowFirst{0};    ///< below the first judgeable height
    long long aboveTip{0};      ///< above the loaded tip (and not below the first)
    int lo{0}, hi{-1};          ///< the heights the loop visits
};

inline ModelRange SplitModelRange(int from, int to, int firstJudgeable, int tip) {
    ModelRange m;
    if (to < from) return m;
    m.expected = static_cast<long long>(to) - from + 1;
    const long long belowTop = std::min<long long>(to, static_cast<long long>(firstJudgeable) - 1);
    m.belowFirst = std::max<long long>(0, belowTop - from + 1);
    const long long aboveBottom = std::max<long long>({static_cast<long long>(from), static_cast<long long>(tip) + 1,
                                                       static_cast<long long>(firstJudgeable)});
    m.aboveTip = std::max<long long>(0, static_cast<long long>(to) - aboveBottom + 1);
    m.lo = std::max(from, firstJudgeable);
    m.hi = std::min(to, tip);
    return m;
}

/** The distinct MIKs of the VERIFIED facts in [h - kProducerWindow, h - 1]. */
inline std::set<std::array<uint8_t, 20>> ModelProducers(const IModelChain& chain, int h) {
    std::set<std::array<uint8_t, 20>> producers;
    for (int j = h - kProducerWindow; j <= h - 1; ++j) {
        VDFBlockFact f;
        if (chain.FactAt(j, f) != VDFFactStatus::OK) continue;
        if (f.hasMik) producers.insert(f.mik);
    }
    return producers;
}

struct AC11Result {
    long long heights{0};                ///< heights JUDGED
    long long deadEscapeCons{0}, deadEscapeProd{0};     ///< no eligible producer at parent + escapeDt
    long long deadControlCons{0}, deadControlProd{0};   ///< the same at parent + controlDt
    long long unmeasuredHeights{0};      ///< expectedHeights - heights (every unjudged height)
    long long unmeasuredQuestions{0};    ///< at judged heights, left open by an unavailable verdict
    // The denominator (fold 6).
    long long expectedHeights{0};        ///< to - from + 1
    long long expectedQuestions{0};      ///< 4 per requested height
    long long judgedQuestions{0};
    long long belowFirstJudgeable{0}, aboveTip{0}, unverifiedHeights{0}, noProducerHeights{0};
    int firstJudgeable{0};               ///< Base() + span
    int firstDead{-1};
    int span{0};                         ///< the verified span below h (at least 199)
    int64_t escapeDt{0}, controlDt{0};
    bool finding{false};      ///< a dead height (exit 7)
    bool unmeasured{false};   ///< exit 5
    std::vector<std::string> lines;
};

/**
 * AC-11, liveness: for every height h in [from, to], is there a producer of
 * [h-199, h-1] whose block at nTime = parent + livenessTimeoutSec passes, in
 * CONSENSUS and in PRODUCTION mode? The same count at parent +
 * minBlockTimestampGap is the non-vacuity control (the escape-paced chain
 * has many such heights).
 * THE DENOMINATOR (fold 6): 4 questions per requested height. A height is
 * judged only if it lies in [Base() + span, Tip()], every fact of
 * [h-span, h-1] is verified (span = the largest lookback evaluated, at least
 * the producer window 199) and it has a verified producer; a question is
 * judged iff some producer PASSES or every producer's verdict is a MEASURED
 * refusal ("none", a dead height). Anything short of every question judged is
 * UNMEASURED, with each reason counted.
 * `unverifiedInputs` non-empty = the input as a whole is not hash-verified
 * (the reason, printed): never a pass (item 1).
 */
inline AC11Result RunAC11(const IModelChain& chain, IVDFFactSource& ruleFacts,
                          const Dilithion::ChainParams& cp, int from, int to,
                          const std::string& unverifiedInputs)
{
    AC11Result r;
    const VDFWindowRuleParams cons = VDFWindowRuleParams::From(cp, VDFWindowMode::CONSENSUS);
    const VDFWindowRuleParams prod = VDFWindowRuleParams::From(cp, VDFWindowMode::PRODUCTION);
    // The escape time and the minimum gap, from the chain (item 5).
    r.escapeDt = cp.livenessTimeoutSec;
    r.controlDt = cp.minBlockTimestampGap;
    r.span = ModelCheckedSpan({cons, prod});
    r.firstJudgeable = chain.Base() + r.span;
    const int tip = chain.Tip();
    const ModelRange range = SplitModelRange(from, to, r.firstJudgeable, tip);
    r.expectedHeights = range.expected;
    r.expectedQuestions = 4 * range.expected;
    r.belowFirstJudgeable = range.belowFirst;
    r.aboveTip = range.aboveTip;
    for (int h = range.lo; h <= range.hi; ++h) {
        // The model reads the parent's time and the producers itself, and
        // the evaluations read [h-span, h-1]: every one must be verified, or
        // the height is not judged (C4; items 2 and 4).
        if (!ModelInputsVerified(chain, h - r.span, h - 1)) { ++r.unverifiedHeights; continue; }
        const CBlockIndex* parent = chain.IndexAt(h - 1);
        VDFBlockFact pf;
        chain.FactAt(h - 1, pf);
        const int64_t tParent = pf.nTime;
        const std::set<std::array<uint8_t, 20>> producers = ModelProducers(chain, h);
        if (producers.empty()) { ++r.noProducerHeights; continue; }
        ++r.heights;
        // One question per (view, nTime): does some producer PASS? "None"
        // needs every producer's verdict to be a MEASURED refusal; an
        // unavailable verdict leaves the question unmeasured, not dead.
        struct Question { const VDFWindowRuleParams* params; int64_t dt; bool pass; bool unavailable; };
        Question q[4] = {{&cons, r.escapeDt, false, false}, {&prod, r.escapeDt, false, false},
                         {&cons, r.controlDt, false, false}, {&prod, r.controlDt, false, false}};
        for (const auto& x : producers) {
            for (Question& e : q) {
                if (e.pass) continue;
                VDFBlockFact c;
                c.hasMik = true;
                c.mik = x;
                c.nTime = tParent + e.dt;
                const VDFWindowVerdict v = EvaluateVDFWindowRules(parent, c, *e.params, ruleFacts);
                if (v == VDFWindowVerdict::PASS) e.pass = true;
                else if (v == VDFWindowVerdict::STATE_UNAVAILABLE) e.unavailable = true;
            }
        }
        bool none[4];
        for (int k = 0; k < 4; ++k) {
            none[k] = !q[k].pass && !q[k].unavailable;
            if (!q[k].pass && q[k].unavailable) ++r.unmeasuredQuestions;
            else ++r.judgedQuestions;
        }
        if (none[0]) { ++r.deadEscapeCons; if (r.firstDead < 0) r.firstDead = h; }
        if (none[1]) { ++r.deadEscapeProd; if (r.firstDead < 0) r.firstDead = h; }
        if (none[2]) ++r.deadControlCons;
        if (none[3]) ++r.deadControlProd;
    }
    r.unmeasuredHeights = r.expectedHeights - r.heights;
    std::ostringstream line;
    line << "AC11 heights=" << r.heights
         << " no_eligible_at_" << r.escapeDt << "s consensus=" << r.deadEscapeCons
         << " production=" << r.deadEscapeProd
         << (r.firstDead >= 0 ? " first=" + std::to_string(r.firstDead) : std::string())
         << " | control no_eligible_at_" << r.controlDt << "s consensus=" << r.deadControlCons
         << " production=" << r.deadControlProd
         << " | unmeasured_heights=" << r.unmeasuredHeights
         << " unmeasured_questions=" << r.unmeasuredQuestions
         << " expected_heights=" << r.expectedHeights << " judged_heights=" << r.heights
         << " expected_questions=" << r.expectedQuestions << " judged_questions=" << r.judgedQuestions
         << " span=" << r.span << " first_judgeable=" << r.firstJudgeable;
    r.lines.push_back(line.str());
    if (r.deadEscapeCons > 0 || r.deadEscapeProd > 0) r.finding = true;
    if (r.deadControlProd == 0) {
        r.lines.push_back("AC11 UNMEASURED: the +" + std::to_string(r.controlDt) + " s control did not fire");
        r.unmeasured = true;
    }
    // THE DENOMINATOR: every requested height and every one of its questions
    // judged, or the run is UNMEASURED.
    if (r.heights < r.expectedHeights || r.judgedQuestions < r.expectedQuestions) {
        std::ostringstream u;
        u << "AC11 UNMEASURED: judged " << r.heights << " of " << r.expectedHeights << " height(s) in ["
          << from << ", " << to << "] (" << r.belowFirstJudgeable << " below the first judgeable height "
          << r.firstJudgeable << " = base + span " << r.span << ", " << r.aboveTip << " above the tip " << tip
          << ", " << r.unverifiedHeights << " with unverified model inputs, " << r.noProducerHeights
          << " with no verified producer) and " << r.judgedQuestions << " of " << r.expectedQuestions
          << " question(s) (" << r.unmeasuredQuestions << " left open by an unavailable verdict)";
        r.lines.push_back(u.str());
        r.unmeasured = true;
    }
    if (!unverifiedInputs.empty()) {
        r.lines.push_back("AC11 UNMEASURED: " + unverifiedInputs);
        r.unmeasured = true;
    }
    return r;
}

struct AC10aResult {
    long long heights{0}, combos{0}, counterexamples{0};   ///< heights JUDGED; combinations enumerated
    long long ctl61{0};                    ///< control 1: old d = 61 view accepts, the rule rejects
    long long forkPointsF1d2{0};           ///< control 2: fork points where lookback 199 opens at d = 2
    long long forkPointsRuled2{0};         ///< the same for the rule (expect 0)
    long long unmeasuredHeights{0};        ///< expectedHeights - heights (every unjudged height)
    long long unmeasuredCombos{0};         ///< combos - judgedCombos
    long long unverifiedContinuationCombos{0};   ///< of unmeasuredCombos
    // The denominator (fold 6).
    long long expectedHeights{0};          ///< to - from + 1
    long long expectedViews{0}, judgedViews{0};  ///< kAC10aViews per combination
    long long judgedCombos{0};
    long long belowFirstJudgeable{0}, aboveTip{0}, unverifiedHeights{0}, noProducerHeights{0};
    long long unavailableViews{0}, absentContinuationViews{0}, unverifiedContinuationViews{0};
    bool tipShortfall{false};              ///< Tip() < to + 60
    int firstJudgeable{0};                 ///< Base() + span
    int firstCounter{-1};
    int span{0};                           ///< the verified span below h (at least 199)
    int64_t quantum{0};
    int64_t windowLoDt{0}, windowHiDt{0};  ///< the non-escape window [parent + lo, parent + hi]
    bool finding{false};      ///< a counterexample (exit 6)
    bool unmeasured{false};   ///< exit 5
    std::vector<std::string> lines;
};

/** The views AC-10a defines per combination: the rule, the old direct view,
 *  the old same-height replacement and the old depth-d views, d = 2..60. */
constexpr int kAC10aViews = 3 + 59;

/**
 * AC-10a, differential: for every height h in [from, to], every MIK x among
 * the producers of [h-199, h-1] and every non-escape nTime t in
 * [parent + minBlockTimestampGap, parent + livenessTimeoutSec - 1] at which
 * the cooldown decay can change, judge x's block at h on the canonical parent
 * with the rule and with every OLD view an old node uses (direct 200/199,
 * replacement 199/199, the first reconnected block of a depth-d reorg
 * 200-d / min(199, 200-d), d = 2..60). A COUNTEREXAMPLE is an old accept the
 * rule rejects (a MEASURED refusal). Controls that must fire: the same model
 * at d = 61, and lookback 199 as the rule at d = 2.
 * THE DENOMINATOR (fold 6): kAC10aViews views per combination, every one
 * evaluated (no short-circuit). A height is judged as for RunAC11; a view is
 * judged iff its verdict is not STATE_UNAVAILABLE and the continuation it
 * relies on ([h, h+d-1] for depth d; none for the rule, direct and
 * replacement) is in the data AND verified. A combination counts only if all
 * its views are judged and neither control relied on an unavailable verdict
 * or an unverified continuation. Anything short of every requested height and
 * every view judged is UNMEASURED, with each reason counted; so is a loaded
 * tip below to + 60.
 * `unverifiedInputs` as for RunAC11.
 */
inline AC10aResult RunAC10a(const IModelChain& chain, IVDFFactSource& ruleFacts,
                            const Dilithion::ChainParams& cp, int from, int to,
                            const std::string& unverifiedInputs)
{
    AC10aResult r;
    const int tip = chain.Tip();
    const VDFWindowRuleParams rule = VDFWindowRuleParams::From(cp, VDFWindowMode::CONSENSUS);
    VDFWindowRuleParams f1 = rule;
    f1.capLookback = 199;
    f1.activeLookback = 199;
    auto oldView = [&](int capL, int actL) {
        VDFWindowRuleParams v = rule;
        v.capLookback = capL;
        v.activeLookback = actL;
        return v;
    };
    const VDFWindowRuleParams direct = oldView(200, 199);
    const VDFWindowRuleParams replacement = oldView(199, 199);
    const VDFWindowRuleParams depth61 = oldView(139, 139);
    const VDFWindowRuleParams depth2 = oldView(198, 198);
    std::vector<VDFWindowRuleParams> depthViews(61);   // [d] for d = 2..60
    for (int d = 2; d <= 60; ++d) depthViews[d] = oldView(200 - d, std::min(199, 200 - d));
    // The verified span: every view this model evaluates (item 4), and at
    // least the producer window (fold 6).
    {
        std::vector<VDFWindowRuleParams> all = {rule, f1, direct, replacement, depth61, depth2};
        for (int d = 2; d <= 60; ++d) all.push_back(depthViews[d]);
        r.span = ModelCheckedSpan(all);
    }
    r.firstJudgeable = chain.Base() + r.span;
    // The cooldown decay steps fall at lastWin time + k * this quantum:
    // the rule's own param, with the rule's own fallback (C7).
    r.quantum = rule.decaySeconds > 0 ? rule.decaySeconds : 60;
    // The non-escape window, from the chain (fold 6; +45 / +299 on DilV).
    r.windowLoDt = cp.minBlockTimestampGap;
    r.windowHiDt = static_cast<int64_t>(cp.livenessTimeoutSec) - 1;
    const ModelRange range = SplitModelRange(from, to, r.firstJudgeable, tip);
    r.expectedHeights = range.expected;
    r.belowFirstJudgeable = range.belowFirst;
    r.aboveTip = range.aboveTip;
    r.tipShortfall = static_cast<long long>(tip) < static_cast<long long>(to) + 60;
    for (int h = range.lo; h <= range.hi; ++h) {
        // Every model input verified, or the height is not judged (C4;
        // items 2 and 4).
        if (!ModelInputsVerified(chain, h - r.span, h - 1)) { ++r.unverifiedHeights; continue; }
        const CBlockIndex* parent = chain.IndexAt(h - 1);
        VDFBlockFact pf;
        chain.FactAt(h - 1, pf);
        const int64_t tParent = pf.nTime;
        const std::set<std::array<uint8_t, 20>> producers = ModelProducers(chain, h);
        if (producers.empty()) { ++r.noProducerHeights; continue; }
        // The continuation: [h, e] is verified iff e < firstUnverified. A
        // height above the tip is absent, not unverified (item 3).
        int firstUnverified = INT_MAX;
        for (int j = h; j <= std::min(tip, h + 60); ++j) {
            if (!ModelInputsVerified(chain, j, j)) { firstUnverified = j; break; }
        }
        bool f1Opening = false, ruleOpening = false;
        ++r.heights;
        for (const auto& x : producers) {
            // x's lastWin within the rule's lastWin depth, for the decay
            // boundaries (inside the verified span).
            int64_t tLast = -1;
            for (int j = h - 1; j >= h - rule.lastWinLookback; --j) {
                VDFBlockFact f;
                if (chain.FactAt(j, f) != VDFFactStatus::OK) continue;
                if (f.hasMik && f.mik == x) { tLast = f.nTime; break; }
            }
            const int64_t tLo = tParent + r.windowLoDt, tHi = tParent + r.windowHiDt;
            std::set<int64_t> times = {tLo, tHi};
            if (tLast >= 0) {
                // Every boundary tLast + k * quantum inside (tLo, tHi].
                // (k <= 200 suffices: the cooldown is at most 100 blocks,
                // so no step past k = 100 changes a verdict.)
                for (int64_t k = 0; k <= 200; ++k) {
                    const int64_t t = tLast + r.quantum * k;
                    if (t > tLo && t <= tHi) times.insert(t);
                    if (t > tHi) break;
                }
            }
            for (int64_t t : times) {
                VDFBlockFact cand;
                cand.hasMik = true;
                cand.mik = x;
                cand.nTime = t;
                ++r.combos;
                r.expectedViews += kAC10aViews;
                // EVERY view, then the controls; the combination counts only
                // if every view was judged and no control relied on an
                // unavailable verdict or an unverified continuation (item 6).
                bool controlUnavailable = false;
                bool continuationUnverified = false;
                int judgedHere = 0;
                // A view relying on the continuation [h, h + cont - 1]
                // (cont = 0: none). Judged iff that continuation is in the
                // data and verified and its verdict is not unavailable.
                auto view = [&](const VDFWindowRuleParams& p, int cont, VDFWindowVerdict& v) {
                    if (cont > 0) {
                        const int top = h + cont - 1;
                        if (top > tip) { ++r.absentContinuationViews; return false; }
                        if (top >= firstUnverified) {
                            ++r.unverifiedContinuationViews;
                            continuationUnverified = true;
                            return false;
                        }
                    }
                    v = EvaluateVDFWindowRules(parent, cand, p, ruleFacts);
                    if (v == VDFWindowVerdict::STATE_UNAVAILABLE) { ++r.unavailableViews; return false; }
                    ++judgedHere;
                    return true;
                };
                auto control = [&](const VDFWindowRuleParams& p) {
                    const VDFWindowVerdict v = EvaluateVDFWindowRules(parent, cand, p, ruleFacts);
                    if (v == VDFWindowVerdict::STATE_UNAVAILABLE) controlUnavailable = true;
                    return v;
                };
                VDFWindowVerdict v = VDFWindowVerdict::STATE_UNAVAILABLE;
                const bool ruleRejects = view(rule, 0, v) && IsVDFWindowReject(v);
                bool anyOldOk = false;
                // direct, replacement, depth 2..60: every one judged.
                if (view(direct, 0, v) && v == VDFWindowVerdict::PASS) anyOldOk = true;
                if (view(replacement, 0, v) && v == VDFWindowVerdict::PASS) anyOldOk = true;
                for (int d = 2; d <= 60; ++d) {
                    if (view(depthViews[d], d, v) && v == VDFWindowVerdict::PASS) anyOldOk = true;
                }
                r.judgedViews += judgedHere;
                // Control 1: an old node reorging at d = 61 (139/139 view).
                bool ctl61Hit = false;
                if (h + 60 <= tip && ruleRejects) {
                    if (h + 60 >= firstUnverified) continuationUnverified = true;
                    else if (control(depth61) == VDFWindowVerdict::PASS) ctl61Hit = true;
                }
                // Control 2: the lever the 140 lookback removes: the old
                // depth-2 view (198/198) accepts, the candidate rule rejects.
                bool f1Hit = false, ruleHit = false;
                if (h + 1 <= tip) {
                    if (h + 1 >= firstUnverified) {
                        continuationUnverified = true;
                    } else if (control(depth2) == VDFWindowVerdict::PASS) {
                        if (IsVDFWindowReject(control(f1))) f1Hit = true;
                        if (ruleRejects) ruleHit = true;
                    }
                }
                if (judgedHere < kAC10aViews || controlUnavailable || continuationUnverified) {
                    ++r.unmeasuredCombos;
                    if (continuationUnverified) ++r.unverifiedContinuationCombos;
                    continue;
                }
                ++r.judgedCombos;
                if (anyOldOk && ruleRejects) {
                    ++r.counterexamples;
                    if (r.firstCounter < 0) r.firstCounter = h;
                }
                if (ctl61Hit) ++r.ctl61;
                if (f1Hit) f1Opening = true;
                if (ruleHit) ruleOpening = true;
            }
        }
        if (f1Opening) ++r.forkPointsF1d2;
        if (ruleOpening) ++r.forkPointsRuled2;
    }
    r.unmeasuredHeights = r.expectedHeights - r.heights;
    std::ostringstream line;
    line << "AC10A heights=" << r.heights << " combos=" << r.combos
         << " counterexamples=" << r.counterexamples
         << (r.firstCounter >= 0 ? " first=" + std::to_string(r.firstCounter) : std::string())
         << " control_d61_old_accepts_rule_rejects=" << r.ctl61
         << " control_lookback199_depth2_forkpoints=" << r.forkPointsF1d2
         << " rule_depth2_forkpoints=" << r.forkPointsRuled2
         << " decay_quantum=" << r.quantum
         << " | unmeasured_heights=" << r.unmeasuredHeights
         << " unmeasured_combos=" << r.unmeasuredCombos
         << " unverified_continuation_combos=" << r.unverifiedContinuationCombos
         << " expected_heights=" << r.expectedHeights << " judged_heights=" << r.heights
         << " expected_views=" << r.expectedViews << " judged_views=" << r.judgedViews
         << " judged_combos=" << r.judgedCombos
         << " span=" << r.span << " first_judgeable=" << r.firstJudgeable
         << " window=+" << r.windowLoDt << "..+" << r.windowHiDt;
    r.lines.push_back(line.str());
    if (r.counterexamples > 0) r.finding = true;
    if (r.ctl61 == 0 || r.forkPointsF1d2 == 0) {
        r.lines.push_back("AC10A UNMEASURED: a control did not fire");
        r.unmeasured = true;
    }
    if (r.tipShortfall) {
        r.lines.push_back("AC10A UNMEASURED: the loaded tip " + std::to_string(tip) + " is below to + 60 = " +
                          std::to_string(static_cast<long long>(to) + 60) +
                          ": the depth-d continuations and the d = 61 control of the top heights are not in the data");
        r.unmeasured = true;
    }
    // THE DENOMINATOR: every requested height and every view of every
    // combination judged, or the run is UNMEASURED.
    if (r.heights < r.expectedHeights || r.judgedViews < r.expectedViews || r.judgedCombos < r.combos) {
        std::ostringstream u;
        u << "AC10A UNMEASURED: judged " << r.heights << " of " << r.expectedHeights << " height(s) in ["
          << from << ", " << to << "] (" << r.belowFirstJudgeable << " below the first judgeable height "
          << r.firstJudgeable << " = base + span " << r.span << ", " << r.aboveTip << " above the tip " << tip
          << ", " << r.unverifiedHeights << " with unverified model inputs, " << r.noProducerHeights
          << " with no verified producer); " << r.judgedViews << " of " << r.expectedViews << " view(s) ("
          << r.unavailableViews << " unavailable, " << r.absentContinuationViews
          << " on a continuation above the tip, " << r.unverifiedContinuationViews
          << " on an unverified continuation); " << r.judgedCombos << " of " << r.combos
          << " combination(s) (" << r.unverifiedContinuationCombos << " with an unverified continuation)";
        r.lines.push_back(u.str());
        r.unmeasured = true;
    }
    if (!unverifiedInputs.empty()) {
        r.lines.push_back("AC10A UNMEASURED: " + unverifiedInputs);
        r.unmeasured = true;
    }
    return r;
}

}  // namespace dilv_windowcap

#endif // DILITHION_TOOLS_DILV_WINDOWCAP_EXPECT_H
