// dilv_windowcap_replay -- history replay of the DilV window-cap / cooldown /
// consecutive rules (D-DIL-2026-09-24-4, contract AC-1 and AC-2).
//
// Runs THE CANDIDATE'S OWN FUNCTION, EvaluateVDFWindowRules (linked from the
// candidate tree's objects), and a set of control variants of its params, over
// either
//   (a) a DilV datadir COPY's block bytes: every block from height 1 to the
//       stored tip is read, its header re-hashed against its index key and its
//       merkle root recomputed (DeriveVDFBlockFact, the production verifier),
//       before any fact is used; or
//   (b) the cross-seeded jsonl (one row per height: h, hash, prev, time, mik),
//       which is hash-LINKED but not hash-VERIFIED (the RPC echoes the key), so
//       a jsonl run is a control-validation and differential run, never AC-1.
//
// Every height from --from (default dfmpAssumeValidHeight + 1 = 44,234) to the
// tip is judged as a candidate on its own parent, with its own verified facts:
// "would a node running this rule accept THIS canonical block given the
// canonical history before it". The verdict of one height never feeds the next
// (a replay of history, not a sync).
//
// VARIANTS (each a VDFWindowRuleParams edit; only `consensus` is the rule):
//   consensus    the rule: cap and active count over 140 ancestors
//   production   the miner policy = today's direct view (200 / 199)
//   f1_199       lookback 199 / active 199 (the rejected alternative)
//   cap23        cap 23                                  (control)
//   cap25        cap 25                                  (control)
//   escape_gt    escape needs gap > 300 instead of >= 300 (control)
//   active200    active count over 200 ancestors         (control)
//   active139    active count over 139 ancestors         (control)
//   active199    active count over 199 ancestors         (control)
//   lookback139  cap count over 139 ancestors            (control)
//   lookback141  cap count over 141 ancestors            (control)
//   nodecay      cooldown time decay removed             (control)
//   decay100000  decay unit 100,000 s (the adjudicator's "no decay" model)
//   noescape     liveness escape removed                 (control)
//
// OUTPUT: one RESULT line per variant: counts by verdict and the first height
// of each; the fact counters (read_fail, hash_mismatch, merkle_mismatch,
// unverifiable, no_mik); the tip height and hash. --rejects <variant> <file>
// writes that variant's rejected heights, one per line.
//
// --expect-38 (DATADIR ONLY; the tool's own positive and negative control,
// src/tools/dilv_windowcap_expect.h) prints "EXPECT-38 PASS (38 of 38 ...)"
// and leaves the exit code alone only if ALL of:
//   - the range covers 44,234..265,371 (so every one of the 38 is in it);
//   - no fact the run needed was unverified (in the range, or below it, where
//     the chain's link to genesis runs);
//   - the production view evaluated is the measured 200/199 view;
//   - `production` rejects exactly the 38 known X blocks inside the covered
//     range (each at its height AND with its pinned hash), every production
//     reject in or above it is X-SHAPED (REJECT_CAP, the replacement view with
//     the cap over L-1 ancestors passing, its own MIK at H-L, the rule
//     passing; L = the production cap lookback), and `consensus` rejects
//     nothing.
//   Otherwise it prints EXPECT-38 FAIL (exit 4: a measured mismatch) or
//   EXPECT-38 UNMEASURED (exit 5), never PASS.
//
// USAGE
//   dilv_windowcap_replay datadir <copy-of-datadir> [--from H] [--to H]
//        [--variants a,b,...] [--rejects VARIANT FILE] [--csv FILE] [--expect-38]
//        [--ac10a] [--ac11]
//   dilv_windowcap_replay jsonl <file.jsonl> [same options, never --expect-38]
//
//   The datadir form opens <copy>/blocks with LevelDB, which WRITES LOG /
//   MANIFEST files into it: run it on a COPY of a wallet-free datadir, never on
//   a live node's. The chain it reads back must be rooted at the DilV genesis
//   hash, every stored index height must equal its offset from genesis, and
//   every stored block's bytes must name its parent.
//
// EXIT CODES
//   0  ran, and every requested check passed;
//   2  usage;
//   3  input unreadable, unlinked, or not anchored at the DilV genesis (root
//      hash, stored heights);
//   4  --expect-38 FAIL: a mismatch measured on verified facts;
//   5  UNMEASURED, never a pass: a fact the run needed could not be verified;
//      an --ac10a / --ac11 control did not fire or one of their heights or
//      comparisons was unmeasured; --ac10a / --ac11 ran on jsonl input (hash-
//      LINKED, not hash-VERIFIED: a control / differential run, never a
//      certification; "AC10A / AC11 UNMEASURED: jsonl input is ..."); or
//      --expect-38 could not certify (coverage, facts, view);
//   6  --ac10a found a counterexample;
//   7  --ac11 found a height with no eligible producer at +livenessTimeoutSec;
//   8  --expect-38 refused: jsonl input is hash-LINKED, not hash-VERIFIED, and
//      never certifies AC-2.
//   Precedence: a finding (4, 6, 7) is never overwritten by a 5 and replaces a
//   5 latched before it; the first finding latched stays. So --ac10a / --ac11
//   on jsonl exit 5, 6 or 7, never 0.
//
// THE MODELS' DENOMINATOR (W fold round 6): --ac10a / --ac11 exit 0 only if
//   they JUDGED, on verified inputs, every requested height in [--from, --to]
//   and every (height x combination x view) they define; each prints what it
//   expected and what it judged at the end of its summary line, and an
//   "AC10A / AC11 UNMEASURED: judged N of M ..." line naming every reason for
//   a shortfall (exit 5). Nothing is skipped silently: heights below the first
//   judgeable height (base + span, span = the largest lookback evaluated and
//   at least 199) and, with an explicit --to, heights above the loaded tip are
//   counted (the models receive the requested --to; the replay above still
//   stops at the tip). --ac10a also needs the loaded tip >= --to + 60.
//
// --ac10a (contract AC-10a, differential model): for every height h in the
//   range, every MIK x among the producers of [h-199, h-1] and every
//   non-escape nTime t in [parent+45, parent+299] at which the cooldown decay
//   can change (both ends and x's lastWin + k * the decay quantum,
//   cooldownTimeDecaySeconds), judge x's block at h on the canonical parent
//   with the rule, and with every OLD view an old node uses: direct extension
//   (200/199), same-height replacement (199/199) and the first reconnected
//   block of a depth-d reorg (200-d / min(199,200-d)), d = 2..60, EVERY view
//   evaluated (fold 6). The non-escape window is [parent +
//   minBlockTimestampGap, parent + livenessTimeoutSec - 1] (45 / 299 on DilV).
//   A COUNTEREXAMPLE is an old accept the rule rejects (a MEASURED refusal).
//   Expect 0. Controls that must fire: the same model at d = 61, and the
//   rejected lookback 199 as the rule at d = 2 (fork points h with an opening;
//   h+d-1 inside the data). A height whose model inputs (the facts of
//   [h-span, h-1], span = the largest lookback evaluated, 200; each verified
//   and, above genesis, carrying a MIK) are not all verified is UNMEASURED; so
//   is a combination with any STATE_UNAVAILABLE verdict (never also counted
//   as a counterexample or a control hit), and one whose depth-d comparison or
//   control relies on a continuation [h, h+d-1] that is in the data (possibly
//   above --to) but not verified. Counted, never a pass.
//
// --ac11 (contract AC-11, liveness): for every height in the range, is there a
//   producer of [h-199, h-1] whose block at nTime = parent + livenessTimeoutSec
//   (300 on DilV) passes, in CONSENSUS and in PRODUCTION mode? Prints the
//   heights where none does (expect 0), and the same count at parent +
//   minBlockTimestampGap (45) as the non-vacuity control (the escape-paced
//   chain has many such heights). A height is "none" only when every
//   producer's verdict is a MEASURED refusal; unverified inputs (as for
//   --ac10a) or an unavailable verdict make it UNMEASURED and counted.
//
// The two models are RunAC11 / RunAC10a in src/tools/dilv_windowcap_expect.h.
//
// BUILD: make dilv_windowcap_replay   (links CORE_OBJECTS of this tree)

#include <consensus/vdf_window_rules.h>
#include <consensus/vdf_validation.h>
#include <tools/dilv_windowcap_expect.h>
#include <core/chainparams.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <primitives/block.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

std::string Hex20(const std::array<uint8_t, 20>& a) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t b : a) { s += d[b >> 4]; s += d[b & 15]; }
    return s;
}

bool ParseHex20(const std::string& s, std::array<uint8_t, 20>& out) {
    if (s.size() != 40) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < 20; ++i) {
        const int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>(hi * 16 + lo);
    }
    return true;
}

// Minimal field extraction for the jsonl rows this tool reads.
bool JsonString(const std::string& line, const char* key, std::string& out) {
    const std::string k = std::string("\"") + key + "\"";
    size_t p = line.find(k);
    if (p == std::string::npos) return false;
    p = line.find(':', p + k.size());
    if (p == std::string::npos) return false;
    p = line.find('"', p);
    if (p == std::string::npos) return false;
    const size_t q = line.find('"', p + 1);
    if (q == std::string::npos) return false;
    out = line.substr(p + 1, q - p - 1);
    return true;
}
bool JsonInt(const std::string& line, const char* key, long long& out) {
    const std::string k = std::string("\"") + key + "\"";
    size_t p = line.find(k);
    if (p == std::string::npos) return false;
    p = line.find(':', p + k.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
    char* end = nullptr;
    out = std::strtoll(line.c_str() + p, &end, 10);
    return end != line.c_str() + p;
}

// Facts by height for the loaded chain, served to the rule after a hash check
// against the index it is asked about (a fact is only ever used for the block
// it was derived from).
class HeightFacts : public IVDFFactSource {
public:
    std::vector<VDFBlockFact> facts;
    std::vector<VDFFactStatus> status;
    std::vector<uint256> hashes;
    int base{0};
    VDFFactStatus GetFact(const CBlockIndex* p, VDFBlockFact& out) override {
        if (p == nullptr) return VDFFactStatus::MISSING;
        const int i = p->nHeight - base;
        if (i < 0 || i >= static_cast<int>(facts.size())) return VDFFactStatus::MISSING;
        if (hashes[i] != p->GetBlockHash()) return VDFFactStatus::MISMATCH;
        if (status[i] != VDFFactStatus::OK) return status[i];
        out = facts[i];
        return VDFFactStatus::OK;
    }
};

// The chain the --ac10a / --ac11 models read themselves (by height, with each
// fact's load status), over the loaded indices and facts.
class ToolModelChain : public dilv_windowcap::IModelChain {
public:
    ToolModelChain(const std::vector<std::unique_ptr<CBlockIndex>>& chain, const HeightFacts& hf)
        : m_chain(chain), m_hf(hf) {}
    int Base() const override { return m_hf.base; }
    int Tip() const override { return m_hf.base + static_cast<int>(m_chain.size()) - 1; }
    const CBlockIndex* IndexAt(int h) const override {
        const int i = h - m_hf.base;
        if (i < 0 || i >= static_cast<int>(m_chain.size())) return nullptr;
        return m_chain[i].get();
    }
    VDFFactStatus FactAt(int h, VDFBlockFact& out) const override {
        const int i = h - m_hf.base;
        if (i < 0 || i >= static_cast<int>(m_hf.status.size())) {
            out = VDFBlockFact();   // `out` is set whatever the status (IModelChain)
            return VDFFactStatus::MISSING;
        }
        out = m_hf.facts[i];
        return m_hf.status[i];
    }
private:
    const std::vector<std::unique_ptr<CBlockIndex>>& m_chain;
    const HeightFacts& m_hf;
};

struct Variant {
    std::string name;
    VDFWindowRuleParams params;
    std::map<VDFWindowVerdict, long long> count;
    std::map<VDFWindowVerdict, int> first;
    std::vector<int> rejected;
};

std::vector<Variant> MakeVariants(const Dilithion::ChainParams& cp, const std::set<std::string>& want) {
    const VDFWindowRuleParams cons = VDFWindowRuleParams::From(cp, VDFWindowMode::CONSENSUS);
    const VDFWindowRuleParams prod = VDFWindowRuleParams::From(cp, VDFWindowMode::PRODUCTION);
    std::vector<Variant> all;
    auto add = [&](const std::string& n, VDFWindowRuleParams p) {
        if (want.empty() || want.count(n)) all.push_back(Variant{n, p, {}, {}, {}});
    };
    add("consensus", cons);
    add("production", prod);
    { auto p = cons; p.capLookback = 199; p.activeLookback = 199; add("f1_199", p); }
    { auto p = cons; p.cap = 23; add("cap23", p); }
    { auto p = cons; p.cap = 25; add("cap25", p); }
    { auto p = cons; p.escapeStrictlyGreater = true; add("escape_gt", p); }
    { auto p = cons; p.activeLookback = 200; add("active200", p); }
    { auto p = cons; p.activeLookback = 139; add("active139", p); }
    { auto p = cons; p.activeLookback = 199; add("active199", p); }
    { auto p = cons; p.capLookback = 139; add("lookback139", p); }
    { auto p = cons; p.capLookback = 141; add("lookback141", p); }
    { auto p = cons; p.decaySeconds = INT_MAX; add("nodecay", p); }
    // The adjudicator's recount modelled "no decay" as a 100,000 s decay unit;
    // this variant reproduces that model exactly (it differs from nodecay only
    // where a MIK's previous win is over 27.7 h old but inside its cooldown).
    { auto p = cons; p.decaySeconds = 100000; add("decay100000", p); }
    { auto p = cons; p.livenessTimeoutSec = 0; add("noescape", p); }
    return all;
}

int Usage(const char* argv0) {
    std::cerr << "usage: " << argv0 << " datadir <copy-of-datadir> | jsonl <file>\n"
              << "       [--from H] [--to H] [--variants a,b,..] [--rejects VARIANT FILE]\n"
              << "       [--csv FILE] [--expect-38 (datadir only)] [--ac10a] [--ac11]\n";
    return 2;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 3) return Usage(argv[0]);
    const std::string mode = argv[1];
    const std::string input = argv[2];
    if (mode != "datadir" && mode != "jsonl") return Usage(argv[0]);

    Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
    const Dilithion::ChainParams& cp = *Dilithion::g_chainParams;

    int from = cp.dfmpAssumeValidHeight + 1;
    int to = INT_MAX;
    bool toGiven = false;
    std::set<std::string> want;
    std::string rejectsVariant, rejectsFile, csvFile;
    bool expect38 = false;
    bool ac10a = false;
    bool ac11 = false;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--from" && i + 1 < argc) from = std::atoi(argv[++i]);
        else if (a == "--to" && i + 1 < argc) { to = std::atoi(argv[++i]); toGiven = true; }
        else if (a == "--variants" && i + 1 < argc) {
            std::stringstream ss(argv[++i]);
            std::string v;
            while (std::getline(ss, v, ',')) if (!v.empty()) want.insert(v);
        } else if (a == "--rejects" && i + 2 < argc) { rejectsVariant = argv[++i]; rejectsFile = argv[++i]; }
        else if (a == "--csv" && i + 1 < argc) csvFile = argv[++i];
        else if (a == "--expect-38") expect38 = true;
        else if (a == "--ac10a") ac10a = true;
        else if (a == "--ac11") ac11 = true;
        else return Usage(argv[0]);
    }
    // jsonl rows are hash-LINKED, not hash-VERIFIED (the RPC echoes the key;
    // mik and time are not bound to it), so they never certify AC-2: refused,
    // with its own exit code, before anything is read (W fold round 4, C2).
    if (expect38 && mode == "jsonl") {
        std::cout << "EXPECT-38 REFUSED (jsonl input is hash-linked, not hash-verified)" << std::endl;
        std::cerr << "--expect-38 is refused in jsonl mode: it certifies AC-2 only on verified block bytes; "
                     "run it on a datadir copy\n";
        delete Dilithion::g_chainParams;
        Dilithion::g_chainParams = nullptr;
        return 8;
    }
    // --expect-38 needs both; an empty selection already means "all variants".
    if (expect38 && !want.empty()) { want.insert("consensus"); want.insert("production"); }

    std::cout << "dilv_windowcap_replay mode=" << mode << " input=" << input << std::endl;
    std::cout << "params: vdfWindowCapLookback=" << cp.vdfWindowCapLookback
              << " vdfProductionCapLookback=" << cp.vdfProductionCapLookback
              << " vdfProductionActiveLookback=" << cp.vdfProductionActiveLookback
              << " mikWindowCapFloor=" << cp.mikWindowCapFloor
              << " livenessTimeoutSec=" << cp.livenessTimeoutSec
              << " timeDecayCooldownActivationHeight=" << cp.timeDecayCooldownActivationHeight
              << " cooldownTimeDecaySeconds=" << cp.cooldownTimeDecaySeconds
              << " timeBasedCooldownExpiryRetiredHeight=" << cp.timeBasedCooldownExpiryRetiredHeight
              << " soloExemptionLifetimeGateHeight=" << cp.soloExemptionLifetimeGateHeight
              << " consecutiveMinerStallExemptionRetiredHeight=" << cp.consecutiveMinerStallExemptionRetiredHeight
              << " dfmpAssumeValidHeight=" << cp.dfmpAssumeValidHeight << std::endl;

    // ------------------------------------------------------------------
    // Load the chain: owned CBlockIndex objects linked by pprev, and facts.
    // ------------------------------------------------------------------
    std::vector<std::unique_ptr<CBlockIndex>> chain;   // chain[i] -> height base + i
    HeightFacts hf;
    long long readFail = 0, hashMismatch = 0, merkleMismatch = 0, unverifiable = 0, noMik = 0, bodyParse = 0;
    std::vector<int> faultHeights;

    if (mode == "datadir") {
        CBlockchainDB db;
        if (!db.Open(input + "/blocks", false)) { std::cerr << "cannot open " << input << "/blocks\n"; return 3; }
        uint256 best;
        if (!db.ReadBestBlock(best)) { std::cerr << "no best block\n"; return 3; }
        std::vector<uint256> hashes;
        std::vector<int> storedHeights;
        for (uint256 cur = best;;) {
            CBlockIndex idx;
            if (!db.ReadBlockIndex(cur, idx)) { std::cerr << "index read failed at " << cur.GetHex() << "\n"; return 3; }
            // Each step down must be one height lower (this also bounds the
            // walk: a cycle in the stored links cannot loop forever).
            if (idx.nHeight < 0 || (!storedHeights.empty() && idx.nHeight != storedHeights.back() - 1)) {
                std::cerr << "stored index of " << cur.GetHex() << " records height " << idx.nHeight
                          << ", not one below its child\n";
                return 3;
            }
            hashes.push_back(cur);
            storedHeights.push_back(idx.nHeight);
            if (idx.header.hashPrevBlock.IsNull()) break;
            cur = idx.header.hashPrevBlock;
        }
        std::reverse(hashes.begin(), hashes.end());
        std::reverse(storedHeights.begin(), storedHeights.end());
        // Anchor: the root is the DilV genesis and every stored height is its
        // offset from it, or the replay would judge blocks at shifted heights
        // (W fold round 4, C5).
        {
            std::string why;
            if (cp.genesisHash.empty() ||
                !dilv_windowcap::CheckChainAnchor(hashes, storedHeights, uint256S(cp.genesisHash), why)) {
                std::cerr << "the datadir's chain is not anchored at the DilV genesis: "
                          << (cp.genesisHash.empty() ? std::string("no pinned genesis hash") : why) << "\n";
                return 3;
            }
        }
        hf.base = 0;
        for (size_t i = 0; i < hashes.size(); ++i) {
            CBlockIndex stored;
            if (!db.ReadBlockIndex(hashes[i], stored)) return 3;
            auto p = std::make_unique<CBlockIndex>(stored);
            p->phashBlock = hashes[i];
            p->pprev = i ? chain.back().get() : nullptr;
            p->nHeight = static_cast<int>(i);
            chain.push_back(std::move(p));
            hf.hashes.push_back(hashes[i]);
            VDFBlockFact f;
            VDFFactStatus st = VDFFactStatus::OK;
            if (i == 0) {
                // Genesis: anchored above by its hash (and by block 1's
                // verified header naming it); never contributes, never read.
                st = VDFFactStatus::OK;
            } else {
                CBlock blk;
                if (!db.ReadBlock(hashes[i], blk)) {
                    st = VDFFactStatus::MISSING; ++readFail;
                } else {
                    // Link check, whatever the fact derivation concludes:
                    // stored bytes that name another parent are an unlinked
                    // chain, a refusal (W fold round 4, C5).
                    if (blk.hashPrevBlock != hashes[i - 1]) {
                        std::cerr << "bytes at height " << i << " do not link to height " << (i - 1) << "\n";
                        return 3;
                    }
                    std::string why;
                    st = DeriveVDFBlockFact(blk, hashes[i], f, &why);
                    if (st == VDFFactStatus::MISMATCH) {
                        if (why.find("re-hash") != std::string::npos) ++hashMismatch;
                        else if (why.find("merkle") != std::string::npos) ++merkleMismatch;
                        else ++bodyParse;
                    } else if (st == VDFFactStatus::UNVERIFIABLE) {
                        ++unverifiable;
                    }
                    if (st == VDFFactStatus::OK && !f.hasMik) ++noMik;
                }
                if (st != VDFFactStatus::OK) faultHeights.push_back(static_cast<int>(i));
            }
            hf.facts.push_back(f);
            hf.status.push_back(st);
            if (i % 25000 == 0 && i) std::cout << "  loaded " << i << std::endl;
        }
        db.Close();
    } else {
        std::ifstream in(input);
        if (!in) { std::cerr << "cannot open " << input << "\n"; return 3; }
        struct Row { uint256 hash, prev; int64_t time; std::array<uint8_t, 20> mik; bool ok; };
        std::map<int, Row> rows;
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty()) continue;
            long long h = 0, t = 0;
            std::string hash, prev, mik;
            if (!JsonInt(line, "h", h) || !JsonInt(line, "time", t) || !JsonString(line, "hash", hash) ||
                !JsonString(line, "prev", prev) || !JsonString(line, "mik", mik)) {
                std::cerr << "unparsable row: " << line.substr(0, 120) << "\n";
                return 3;
            }
            Row r;
            r.hash = uint256S(hash);
            r.prev = uint256S(prev);
            r.time = t;
            r.ok = ParseHex20(mik, r.mik);
            if (!rows.emplace(static_cast<int>(h), r).second) { std::cerr << "duplicate height " << h << "\n"; return 3; }
        }
        if (rows.empty()) { std::cerr << "no rows\n"; return 3; }
        const int h0 = rows.begin()->first, h1 = rows.rbegin()->first;
        if (static_cast<int>(rows.size()) != h1 - h0 + 1) { std::cerr << "height gap in jsonl\n"; return 3; }
        hf.base = h0;
        for (int h = h0; h <= h1; ++h) {
            const Row& r = rows[h];
            if (h > h0 && r.prev != rows[h - 1].hash) { std::cerr << "link break at " << h << "\n"; return 3; }
            CBlockHeader hdr;
            hdr.nVersion = CBlockHeader::VDF_VERSION;
            hdr.nTime = static_cast<uint32_t>(r.time);
            hdr.hashPrevBlock = r.prev;
            auto p = std::make_unique<CBlockIndex>(hdr);
            p->phashBlock = r.hash;
            p->pprev = chain.empty() ? nullptr : chain.back().get();
            p->nHeight = h;
            chain.push_back(std::move(p));
            hf.hashes.push_back(r.hash);
            VDFBlockFact f;
            f.hasMik = r.ok;
            f.mik = r.mik;
            f.nTime = r.time;
            if (!r.ok) ++noMik;
            hf.facts.push_back(f);
            hf.status.push_back(VDFFactStatus::OK);
        }
        std::cout << "jsonl rows " << rows.size() << " heights " << h0 << ".." << h1
                  << " (hash-LINKED, not hash-VERIFIED: a control run, not AC-1)" << std::endl;
    }

    const int tip = hf.base + static_cast<int>(chain.size()) - 1;
    // The models judge the REQUESTED range: an explicit --to above the tip is
    // counted there as unjudged heights, never clamped away (W fold round 6).
    const int modelTo = toGiven ? to : tip;
    if (to > tip) to = tip;
    std::cout << "tip=" << tip << " tiphash=" << chain.back()->GetBlockHash().GetHex() << std::endl;
    std::cout << "facts: read_fail=" << readFail << " hash_mismatch=" << hashMismatch
              << " merkle_mismatch=" << merkleMismatch << " body_parse=" << bodyParse
              << " unverifiable=" << unverifiable << " no_mik=" << noMik << std::endl;
    for (size_t i = 0; i < faultHeights.size() && i < 20; ++i)
        std::cout << "  fact fault at height " << faultHeights[i] << std::endl;

    // The first height judged, and the faults below it: the chain's link to
    // genesis runs through those blocks, so an unverified one there leaves the
    // replayed range's anchor unverified (UNMEASURED, below).
    const int start = std::max(from, hf.base + 1);
    long long faultsBelowRange = 0;
    for (int fh : faultHeights) if (fh < start) ++faultsBelowRange;

    // ------------------------------------------------------------------
    // Replay.
    // ------------------------------------------------------------------
    std::vector<Variant> variants = MakeVariants(cp, want);
    if (variants.empty()) { std::cerr << "no variants selected\n"; return 2; }
    std::ofstream csv;
    if (!csvFile.empty()) {
        csv.open(csvFile);
        csv << "h,hash,time,mik,gap";
        for (auto& v : variants) csv << "," << v.name;
        csv << "\n";
    }
    long long evaluated = 0, unavailableInRange = 0, escapes = 0;
    for (int h = start; h <= to; ++h) {
        const CBlockIndex* pi = chain[h - hf.base].get();
        const VDFBlockFact& cand = hf.facts[h - hf.base];
        if (hf.status[h - hf.base] != VDFFactStatus::OK) { ++unavailableInRange; continue; }
        // (Display only: the escape count reads the parent's fact, so only a
        // verified one; the evaluations below report an unverified parent.)
        const bool parentVerified = hf.status[h - 1 - hf.base] == VDFFactStatus::OK;
        const int64_t gap = cand.nTime - hf.facts[h - 1 - hf.base].nTime;
        if (parentVerified && gap >= cp.livenessTimeoutSec) ++escapes;
        ++evaluated;
        if (csv.is_open()) csv << h << "," << pi->GetBlockHash().GetHex() << "," << cand.nTime << ","
                               << Hex20(cand.mik) << "," << gap;
        for (auto& v : variants) {
            const VDFWindowVerdict r = EvaluateVDFWindowRules(pi->pprev, cand, v.params, hf);
            v.count[r]++;
            if (!v.first.count(r)) v.first[r] = h;
            if (r == VDFWindowVerdict::STATE_UNAVAILABLE) ++unavailableInRange;
            if (IsVDFWindowReject(r)) v.rejected.push_back(h);
            if (csv.is_open()) csv << "," << VDFWindowVerdictName(r);
        }
        if (csv.is_open()) csv << "\n";
        if (h % 25000 == 0) std::cout << "  h=" << h << std::endl;
    }

    std::cout << "range " << start << ".." << to << " evaluated=" << evaluated
              << " escape_blocks=" << escapes << " non_escape=" << (evaluated - escapes) << std::endl;
    for (auto& v : variants) {
        std::cout << "RESULT " << v.name;
        long long rej = 0;
        for (auto& [k, n] : v.count) {
            if (k == VDFWindowVerdict::PASS) continue;
            std::cout << " " << VDFWindowVerdictName(k) << "=" << n << "(first " << v.first[k] << ")";
            if (IsVDFWindowReject(k)) rej += n;
        }
        std::cout << " rejects=" << rej << std::endl;
        if (v.name == rejectsVariant) {
            std::ofstream rf(rejectsFile);
            for (int h : v.rejected) rf << h << "\n";
        }
    }

    // Exit-code precedence (W fold round 4, C7): a finding (4, 6, 7) is never
    // overwritten by an UNMEASURED (5) and replaces a 5 latched before it; the
    // first finding latched stays.
    int rc = 0;
    auto latch = [&rc](int code) {
        if (rc == 0 || (rc == 5 && code != 5)) rc = code;
    };

    // ------------------------------------------------------------------
    // AC-11 liveness model and AC-10a differential model
    // (src/tools/dilv_windowcap_expect.h, RunAC11 / RunAC10a).
    // ------------------------------------------------------------------
    const ToolModelChain modelChain(chain, hf);
    // jsonl rows are hash-LINKED, not hash-VERIFIED: the models still run on
    // them (a control / differential run) but never pass; a finding still
    // latches over the 5 (W fold round 5, item 1).
    const std::string unverifiedInputs =
        mode == "jsonl" ? std::string("jsonl input is hash-linked, not hash-verified") : std::string();
    if (ac11) {
        const dilv_windowcap::AC11Result r = dilv_windowcap::RunAC11(modelChain, hf, cp, from, modelTo, unverifiedInputs);
        for (const auto& line : r.lines) std::cout << line << std::endl;
        if (r.finding) latch(7);
        if (r.unmeasured) latch(5);
    }
    if (ac10a) {
        const dilv_windowcap::AC10aResult r = dilv_windowcap::RunAC10a(modelChain, hf, cp, from, modelTo, unverifiedInputs);
        for (const auto& line : r.lines) std::cout << line << std::endl;
        if (r.finding) latch(6);
        if (r.unmeasured) latch(5);
    }
    if (unavailableInRange > 0) {
        std::cout << "UNMEASURED: " << unavailableInRange << " candidate(s) or ancestor(s) inside the range "
                  << "had no verified fact" << std::endl;
        latch(5);
    }
    if (faultsBelowRange > 0) {
        std::cout << "UNMEASURED: " << faultsBelowRange << " block(s) below the range have no verified fact: "
                  << "the range's link to genesis is not verified" << std::endl;
        latch(5);
    }
    if (expect38) {
        const Variant* prod = nullptr;
        const Variant* cons = nullptr;
        for (auto& v : variants) {
            if (v.name == "production") prod = &v;
            if (v.name == "consensus") cons = &v;
        }
        if (prod == nullptr || cons == nullptr) {
            std::cout << "EXPECT-38 UNMEASURED (the production and consensus variants did not both run)" << std::endl;
            latch(5);
        } else {
            // Every production reject, with its index and verified facts, so
            // the control can check HEIGHT, HASH and RULE shape (W fold,
            // MEDIUM 3), over the range actually judged (C1), with every fact
            // the run could not verify (C3).
            std::vector<dilv_windowcap::ProductionReject> rejects;
            for (int h : prod->rejected) {
                dilv_windowcap::ProductionReject r;
                r.pindex = chain[h - hf.base].get();
                r.fact = hf.facts[h - hf.base];
                rejects.push_back(r);
            }
            const dilv_windowcap::Expect38Result res = dilv_windowcap::CheckExpect38(
                dilv_windowcap::KnownX38(), dilv_windowcap::kKnownXFirstHeightCovered,
                dilv_windowcap::kKnownXLastHeightCovered, start, to,
                rejects, cons->rejected.size(), unavailableInRange + faultsBelowRange,
                prod->params, cons->params, hf);
            for (const auto& line : res.lines) std::cout << line << std::endl;
            if (res.outcome == dilv_windowcap::Expect38Outcome::FAIL) latch(4);
            else if (res.outcome == dilv_windowcap::Expect38Outcome::UNMEASURED) latch(5);
        }
    }
    delete Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;
    return rc;
}
