// check_tsgap_history -- history-replay tool for the Rule-3 minimum-timestamp-gap
// predicate. Sibling of
// tool/nbits-history-check's check_nbits_history (c44ccc47): same loader, a
// different rule.
//
// Machine-checks the connect-site belt's global invariant over 100% of a stored
// chain BEFORE the reject is wired at ConnectTip:
//   for every block at height h >= 1 on the active chain,
//     violation := !CheckMinTimestampGap(block.nTime, parent.nTime, h,
//                                        P.minBlockTimestampGap,
//                                        P.minBlockTimestampGapHeight)
// using the REAL shipped predicate (consensus/pow.cpp), not a re-derivation.
// Expect 0 violations at/above minBlockTimestampGapHeight on both chains; a
// non-zero count means the belt would exile canonical history on a from-genesis
// sync and the reject must NOT ship.
//
// Loads the block index exactly the way dilithion-node.cpp does at startup
// (walk best->genesis via hashPrevBlock, then forward: copy index, phashBlock,
// pprev link), into local containers so nothing touches g_chainstate.
//
// Usage: check_tsgap_history <mainnet|dilv> <datadir> [--full-blocks] [--mutate H]
//   --full-blocks : also ReadBlock() every block and (a) cross-check block.nTime
//                   against the index copy, (b) replay ExtractCoinbaseMIKIdentity
//                   over every stored v4 block at height>0 (the DC-U1 arm that
//                   now refuses on an unreadable / unparseable parent must find
//                   ZERO such parents in canonical history).
//   --mutate H    : perturb the in-memory nTime at height H to
//                   parent.nTime + minGap - 1 before the comparison (scanner
//                   non-vacuity check: must yield exactly 1 extra violation at H
//                   when H >= activation; the unmutated run must show 0).

#include <core/chainparams.h>
#include <node/blockchain_storage.h>
#include <node/block_index.h>
#include <consensus/pow.h>
#include <consensus/vdf_validation.h>
#include <primitives/block.h>

#include <array>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace {
struct Violation { int h; int64_t nTime; int64_t prevTime; int64_t gap; };
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cerr << "Usage: " << argv[0] << " <mainnet|dilv> <datadir> [--full-blocks] [--mutate H]" << std::endl;
        return 2;
    }
    const std::string net = argv[1];
    const std::string datadir = argv[2];
    bool fullBlocks = false;
    int mutateH = -1;
    for (int i = 3; i < argc; ++i) {
        if (std::strcmp(argv[i], "--full-blocks") == 0) fullBlocks = true;
        else if (std::strcmp(argv[i], "--mutate") == 0 && i + 1 < argc) mutateH = std::atoi(argv[++i]);
        else { std::cerr << "unknown arg " << argv[i] << std::endl; return 2; }
    }

    if (net == "mainnet") {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
    } else if (net == "dilv") {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
    } else {
        std::cerr << "network must be mainnet|dilv" << std::endl; return 2;
    }
    const Dilithion::ChainParams& P = *Dilithion::g_chainParams;
    const int minGap = P.minBlockTimestampGap;
    const int gapActivation = P.minBlockTimestampGapHeight;

    std::cout << "network=" << net
              << " minBlockTimestampGap=" << minGap
              << " minBlockTimestampGapHeight=" << gapActivation
              << " timestampValidationHeight=" << P.timestampValidationHeight
              << " dfmpAssumeValidHeight=" << P.dfmpAssumeValidHeight
              << " consecutiveMinerCheckHeight=" << P.consecutiveMinerCheckHeight
              << " highestCheckpoint=" << P.GetHighestCheckpointHeight()
              << " IsDilV=" << (P.IsDilV() ? 1 : 0)
              << std::endl;

    auto t0 = std::chrono::steady_clock::now();

    CBlockchainDB db;
    if (!db.Open(datadir + "/blocks", /*create_if_missing=*/false)) {
        std::cerr << "FATAL: cannot open " << datadir << "/blocks" << std::endl; return 3;
    }
    uint256 best;
    if (!db.ReadBestBlock(best)) { std::cerr << "FATAL: no bestblock" << std::endl; return 3; }
    std::cout << "bestblock=" << best.GetHex() << std::endl;

    // Phase 1: walk tip -> genesis by hashPrevBlock.
    std::vector<uint256> chainHashes;
    {
        uint256 cur = best;
        while (true) {
            CBlockIndex idx;
            if (!db.ReadBlockIndex(cur, idx)) {
                std::cerr << "FATAL: cannot read index " << cur.GetHex() << std::endl; return 3;
            }
            chainHashes.push_back(cur);
            if (idx.header.hashPrevBlock.IsNull()) break;   // genesis
            cur = idx.header.hashPrevBlock;
        }
    }
    std::cout << "walked back " << chainHashes.size() << " index entries (genesis..tip)" << std::endl;

    // Phase 2: forward load with pprev links.
    std::vector<std::unique_ptr<CBlockIndex>> owned;
    owned.reserve(chainHashes.size());
    std::unordered_map<std::string, CBlockIndex*> byHash;
    byHash.reserve(chainHashes.size() * 2);
    std::vector<CBlockIndex*> chain;   // chain[h] = index at height h
    chain.reserve(chainHashes.size());

    for (auto it = chainHashes.rbegin(); it != chainHashes.rend(); ++it) {
        const uint256& hash = *it;
        CBlockIndex fromDb;
        if (!db.ReadBlockIndex(hash, fromDb)) {
            std::cerr << "FATAL: cannot re-read index " << hash.GetHex() << std::endl; return 3;
        }
        auto p = std::make_unique<CBlockIndex>(fromDb);
        p->phashBlock = hash;
        auto pit = byHash.find(p->header.hashPrevBlock.GetHex());
        p->pprev = (pit == byHash.end()) ? nullptr : pit->second;
        if (p->pprev == nullptr && !p->header.hashPrevBlock.IsNull()) {
            std::cerr << "FATAL: missing parent for " << hash.GetHex() << std::endl; return 3;
        }
        if (p->pprev != nullptr) p->pprev->pnext = p.get();
        const int expectedHeight = p->pprev ? p->pprev->nHeight + 1 : 0;
        if (p->nHeight != expectedHeight) {
            std::cerr << "FATAL: stored nHeight " << p->nHeight << " != derived " << expectedHeight
                      << " at " << hash.GetHex() << std::endl; return 3;
        }
        chain.push_back(p.get());
        byHash.emplace(hash.GetHex(), p.get());
        owned.push_back(std::move(p));
    }
    const int tip = static_cast<int>(chain.size()) - 1;
    auto t1 = std::chrono::steady_clock::now();
    std::cout << "loaded active chain: tip height=" << tip
              << " load_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count()
              << std::endl;

    if (mutateH >= 1 && mutateH <= tip) {
        const int64_t forced = static_cast<int64_t>(chain[mutateH - 1]->header.nTime) + minGap - 1;
        chain[mutateH]->header.nTime = static_cast<uint32_t>(forced);
        chain[mutateH]->nTime = static_cast<uint32_t>(forced);
        std::cout << "MUTATION: nTime at height " << mutateH << " forced to parent.nTime+minGap-1 ("
                  << forced << ") in memory" << std::endl;
    }

    // Phase 3: the belt's predicate over every height 1..tip.
    std::vector<Violation> violations;          // rule in force AND gap short
    long long shortGapsBelowActivation = 0;     // informational: gap < minGap where the rule is NOT in force
    long long shortGapsAnyHeight = 0;           // informational: gap < minGap anywhere (minGap>0 only)
    long long nonMonotonic = 0;                 // nTime < parent.nTime anywhere (informational)
    long long evaluated = 0, evaluatedAtOrAboveActivation = 0;
    long long headerFieldInconsistent = 0;      // index scalar nTime != index.header.nTime
    long long fullBlockNTimeDrift = 0;          // --full-blocks: block.nTime != index.header.nTime
    long long fullBlockReadFail = 0;            // --full-blocks: ReadBlock failed
    long long fullBlockMikExtractFail = 0;      // --full-blocks: v4 block at h>0 whose coinbase yields no identity
    long long fullBlockVdfSeen = 0;
    std::vector<int> mikExtractFailHeights;
    int64_t minGapSeenAtOrAboveActivation = LLONG_MAX;
    int minGapSeenHeight = -1;

    for (int h = 1; h <= tip; ++h) {
        CBlockIndex* pindex = chain[h];
        CBlockIndex* pprev = pindex->pprev;
        if (pindex->header.nTime != pindex->nTime) ++headerFieldInconsistent;

        const int64_t nTime = static_cast<int64_t>(pindex->header.nTime);
        const int64_t prevTime = static_cast<int64_t>(pprev->header.nTime);
        const int64_t gap = nTime - prevTime;
        ++evaluated;
        const bool inForce = (minGap > 0 && h >= gapActivation);
        if (inForce) {
            ++evaluatedAtOrAboveActivation;
            if (gap < minGapSeenAtOrAboveActivation) { minGapSeenAtOrAboveActivation = gap; minGapSeenHeight = h; }
        }
        if (gap < 0) ++nonMonotonic;
        if (minGap > 0 && gap < minGap) {
            ++shortGapsAnyHeight;
            if (!inForce) ++shortGapsBelowActivation;
        }

        // EXACT belt expression (the shipped predicate, consensus/pow.cpp):
        if (!CheckMinTimestampGap(nTime, prevTime, h, minGap, gapActivation)) {
            violations.push_back({h, nTime, prevTime, gap});
        }

        if (fullBlocks) {
            CBlock blk;
            if (!db.ReadBlock(pindex->GetBlockHash(), blk)) {
                ++fullBlockReadFail;
            } else {
                if (blk.nTime != pindex->header.nTime) ++fullBlockNTimeDrift;
                if (blk.IsVDFBlock()) {
                    ++fullBlockVdfSeen;
                    std::array<uint8_t, 20> mik{};
                    if (!ExtractCoinbaseMIKIdentity(blk, mik)) {
                        ++fullBlockMikExtractFail;
                        if (mikExtractFailHeights.size() < 50) mikExtractFailHeights.push_back(h);
                    }
                }
            }
        }
        if ((h % 25000) == 0) {
            std::cout << "  progress h=" << h << " violations=" << violations.size() << std::endl;
        }
    }
    auto t2 = std::chrono::steady_clock::now();

    int highestViolation = -1;
    for (const auto& v : violations) if (v.h > highestViolation) highestViolation = v.h;

    std::cout << "\n===== RESULT (" << net << ") =====" << std::endl;
    std::cout << "tip_height=" << tip << " heights_evaluated=" << evaluated
              << " (h=1.." << tip << ")" << std::endl;
    std::cout << "rule: minGap=" << minGap << " activation=" << gapActivation
              << " heights_with_rule_in_force=" << evaluatedAtOrAboveActivation << std::endl;
    std::cout << "TSGAP_VIOLATION_COUNT_RULE_IN_FORCE=" << violations.size()
              << " HIGHEST_VIOLATION_HEIGHT=" << highestViolation << std::endl;
    std::cout << "short_gaps_below_activation(informational)=" << shortGapsBelowActivation
              << " short_gaps_any_height(informational)=" << shortGapsAnyHeight
              << " non_monotonic_any_height(informational)=" << nonMonotonic << std::endl;
    if (minGapSeenHeight >= 0) {
        std::cout << "min_gap_seen_with_rule_in_force=" << minGapSeenAtOrAboveActivation
                  << "s at h=" << minGapSeenHeight << std::endl;
    }
    std::cout << "HEADER_FIELD_INCONSISTENCIES(index.nTime vs index.header.nTime)=" << headerFieldInconsistent << std::endl;
    if (fullBlocks) {
        std::cout << "FULL_BLOCKS: read_fail=" << fullBlockReadFail
                  << " nTime_drift(block vs index)=" << fullBlockNTimeDrift
                  << " vdf_blocks_seen=" << fullBlockVdfSeen
                  << " MIK_IDENTITY_EXTRACT_FAIL(v4,h>0)=" << fullBlockMikExtractFail << std::endl;
        for (int h : mikExtractFailHeights) std::cout << "  MIKFAIL h=" << h << std::endl;
    }
    std::cout << "scan_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t1).count()
              << " total_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t0).count()
              << std::endl;
    std::cout << "first violations (up to 200): h nTime prevTime gap" << std::endl;
    for (size_t i = 0; i < violations.size() && i < 200; ++i) {
        const auto& v = violations[i];
        std::cout << "  VIOLATION h=" << v.h << " nTime=" << v.nTime << " prevTime=" << v.prevTime
                  << " gap=" << v.gap << "s (required " << minGap << "s)" << std::endl;
    }

    db.Close();
    delete Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;
    const bool clean = violations.empty() && headerFieldInconsistent == 0 &&
                       (!fullBlocks || (fullBlockReadFail == 0 && fullBlockNTimeDrift == 0 && fullBlockMikExtractFail == 0));
    return clean ? 0 : 1;
}
