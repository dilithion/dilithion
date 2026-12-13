// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * DilV window cap / cooldown / consecutive rules, chain-derived
 * (consensus/vdf_window_rules.h, D-DIL-2026-09-24-4, design F1-R).
 *
 * What these arms pin, and why history cannot:
 *   The full-history replay (src/tools/dilv_windowcap_replay.cpp) only reaches
 *   the mutants canonical history happens to exercise (cap 23, escape '>',
 *   active window 200, no decay, no escape). Every other boundary of the rule
 *   — lookback 139/141, active window 139/141/199, cap 25, comparator '>',
 *   escape at 299/301, the solo exemption, the candidate counted in its own
 *   window, the lastWin bound, the cooldown clamp, the decay rounding, the
 *   44,250 switch, facts taken from anywhere but verified bytes, a missing
 *   fact treated as a pass or as a verdict — is killed only by a synthetic arm
 *   here. Each TEST_CASE names the mutant(s) it kills.
 *
 * Fixture blocks are real VDF-version blocks whose coinbase carries a
 * REFERENCE MIK (the parse path real DilV blocks take); their hashes are real
 * header hashes and their merkle roots real, so fact derivation runs exactly
 * as in production.
 */

#include <boost/test/unit_test.hpp>

#include <consensus/vdf_window_rules.h>
#include <consensus/chain.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <consensus/vdf_validation.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <dfmp/mik.h>
#include <net/port/sync_coordinator.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <vdf/cooldown_tracker.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <vector>

BOOST_AUTO_TEST_SUITE(vdf_window_rules_tests)

namespace {

using Mik = std::array<uint8_t, 20>;

Mik MikN(int n) {
    Mik m{};
    m[0] = 0xA7;
    m[1] = static_cast<uint8_t>(n & 0xff);
    m[2] = static_cast<uint8_t>((n >> 8) & 0xff);
    m[3] = static_cast<uint8_t>((n >> 16) & 0xff);
    m[19] = 0x5A;
    return m;
}
const Mik kM = MikN(7);       // the candidate's identity in most arms

void WriteCompactSize(std::vector<uint8_t>& d, uint64_t s) {
    if (s < 253) { d.push_back(static_cast<uint8_t>(s)); }
    else { d.push_back(253); d.push_back(s & 0xFF); d.push_back((s >> 8) & 0xFF); }
}

std::vector<uint8_t> P2PKH(const Mik& a) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), a.begin(), a.end());
    spk.push_back(0x88); spk.push_back(0xac);
    return spk;
}

// A VDF-version block at `height` on `prev` whose coinbase carries `mik` as a
// REFERENCE MIK and pays to P2PKH(payout). `salt` varies the signature bytes
// and vdfOutput so siblings with equal (height, mik, nTime) still differ.
CBlock MakeBlock(const uint256& prev, int height, const Mik& mik, uint32_t nTime,
                 uint8_t salt = 0, const Mik* payout = nullptr, bool withMik = true) {
    CTransaction cb;
    cb.nVersion = 1;
    cb.nLockTime = 0;
    std::vector<uint8_t> ss;
    ss.push_back(0x03);
    ss.push_back(static_cast<uint8_t>(height & 0xff));
    ss.push_back(static_cast<uint8_t>((height >> 8) & 0xff));
    ss.push_back(static_cast<uint8_t>((height >> 16) & 0xff));
    if (withMik) {
        ss.push_back(DFMP::MIK_MARKER);
        ss.push_back(DFMP::MIK_TYPE_REFERENCE);
        ss.insert(ss.end(), mik.begin(), mik.end());
        ss.insert(ss.end(), DFMP::MIK_SIGNATURE_SIZE, salt);
    } else {
        ss.push_back(salt);
    }
    cb.vin.push_back(CTxIn(COutPoint(), ss));
    cb.vout.push_back(CTxOut(100ULL * 100000000ULL, payout ? P2PKH(*payout) : std::vector<uint8_t>{0x6a}));
    CTransactionRef cbRef = MakeTransactionRef(cb);

    CBlock b;
    b.nVersion = CBlockHeader::VDF_VERSION;
    b.hashPrevBlock = prev;
    b.nTime = nTime;
    b.nBits = 0x1d00ffff;
    b.nNonce = 0;
    b.vdfOutput.data[0] = 0x11;
    b.vdfOutput.data[1] = salt;
    b.vdfOutput.data[2] = static_cast<uint8_t>(height & 0xff);
    b.vdfProofHash.data[0] = 0x22;
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    std::vector<uint8_t> td = cbRef->Serialize();
    vtx.insert(vtx.end(), td.begin(), td.end());
    b.vtx = vtx;
    CBlockValidator v;
    b.hashMerkleRoot = v.BuildMerkleRoot(std::vector<CTransactionRef>{cbRef});
    return b;
}

// In-memory chain + "disk" + a facts store reading that disk.
struct Harness {
    std::vector<std::unique_ptr<CBlockIndex>> owned;
    std::map<uint256, CBlock> disk;
    CVDFFactStore store;
    int reads = 0;
    std::vector<std::pair<uint256, VDFFactStatus>> faults;

    Harness() {
        store.SetReader([this](const uint256& h, CBlock& out) {
            ++reads;
            auto it = disk.find(h);
            if (it == disk.end()) return false;
            out = it->second;
            return true;
        });
        store.SetFaultHook([this](const CBlockIndex* p, VDFFactStatus st, const std::string&) {
            faults.emplace_back(p->GetBlockHash(), st);
        });
    }

    CBlockIndex* Index(const CBlock& b, CBlockIndex* prev, int height) {
        auto p = std::make_unique<CBlockIndex>(b);
        p->phashBlock = b.GetHash();
        p->pprev = prev;
        p->nHeight = height;
        CBlockIndex* raw = p.get();
        owned.push_back(std::move(p));
        disk[raw->GetBlockHash()] = b;
        return raw;
    }

    CBlockIndex* Append(CBlockIndex* parent, int height, const Mik& m, uint32_t nTime, uint8_t salt = 0) {
        CBlock b = MakeBlock(parent ? parent->GetBlockHash() : uint256(), height, m, nTime, salt);
        return Index(b, parent, height);
    }

    // Blocks for heights [H-span, H-1] on a parentless base at H-span-1.
    // Returns the index at H-1. who(h)/when(h) give each block's MIK and nTime.
    CBlockIndex* Window(int H, int span, const std::function<Mik(int)>& who,
                        const std::function<uint32_t(int)>& when) {
        const int b = H - span - 1;
        CBlockIndex* p = Append(nullptr, b, MikN(99999), when(b), 0xEE);
        for (int h = b + 1; h <= H - 1; ++h) p = Append(p, h, who(h), when(h));
        return p;
    }

    VDFWindowVerdict Eval(const CBlockIndex* parent, const Mik& m, uint32_t nTime,
                          const VDFWindowRuleParams& rp, VDFWindowTrace* tr = nullptr) {
        VDFBlockFact f;
        f.hasMik = true;
        f.mik = m;
        f.nTime = nTime;
        return EvaluateVDFWindowRules(parent, f, rp, store, tr);
    }
};

VDFWindowRuleParams DilVConsensus() {
    return VDFWindowRuleParams::From(Dilithion::ChainParams::DilV(), VDFWindowMode::CONSENSUS);
}
VDFWindowRuleParams DilVProduction() {
    return VDFWindowRuleParams::From(Dilithion::ChainParams::DilV(), VDFWindowMode::PRODUCTION);
}

// Enforced-range height well above every DilV switch (44,233 / 44,250).
constexpr int kH = 100000;
constexpr uint32_t kT0 = 1790000000u;
uint32_t Spaced45(int h) { return kT0 + static_cast<uint32_t>(h - (kH - 400)) * 45u; }
uint32_t Spaced1(int h) { return kT0 + static_cast<uint32_t>(h - (kH - 400)); }

// Filler miners rotating over six identities (never the candidate).
Mik Filler6(int h) { return MikN(100 + (h % 6)); }

// A window where kM has exactly the heights in `mHeights`; fillers elsewhere;
// 45 s spacing (so kM's cooldown has long decayed for every arm that uses it).
CBlockIndex* CapWindow(Harness& hs, int H, const std::vector<int>& mHeights) {
    return hs.Window(H, 260,
        [&](int h) {
            for (int x : mHeights) if (x == h) return kM;
            return Filler6(h);
        },
        Spaced45);
}

std::vector<int> Every5From(int first, int count) {
    std::vector<int> v;
    for (int i = 0; i < count; ++i) v.push_back(first + 5 * i);
    return v;
}

}  // namespace

// ===========================================================================
// Fact derivation — the only way a fact exists.
// Kills: re-hash skipped, merkle check skipped (derivation level).
// ===========================================================================
BOOST_AUTO_TEST_CASE(fact_derivation_verifies_rehash_and_merkle) {
    CBlock honest = MakeBlock(uint256(), 5000, kM, kT0);
    const uint256 key = honest.GetHash();
    VDFBlockFact f;
    std::string why;
    BOOST_REQUIRE(DeriveVDFBlockFact(honest, key, f, &why) == VDFFactStatus::OK);
    BOOST_CHECK(f.hasMik);
    BOOST_CHECK(f.mik == kM);
    BOOST_CHECK_EQUAL(f.nTime, static_cast<int64_t>(kT0));

    // A sibling body (different nTime and MIK, self-consistent) under the key.
    CBlock sibling = MakeBlock(uint256(), 5000, MikN(8), kT0 + 2, 0x33);
    BOOST_CHECK(DeriveVDFBlockFact(sibling, key, f, &why) == VDFFactStatus::MISMATCH);

    // Same header, a different body (the coinbase and so the MIK swapped,
    // merkle root left as the header says).
    CBlock swapped = MakeBlock(uint256(), 5000, MikN(8), kT0);
    swapped.hashMerkleRoot = honest.hashMerkleRoot;
    swapped.nTime = honest.nTime;
    swapped.vdfOutput = honest.vdfOutput;
    swapped.InvalidateCache();
    BOOST_REQUIRE(swapped.ComputeHash() == key);  // header is the honest header
    BOOST_CHECK(DeriveVDFBlockFact(swapped, key, f, &why) == VDFFactStatus::MISMATCH);

    // A non-VDF header cannot be re-hashed cheaply: never guessed.
    CBlock legacy = honest;
    legacy.nVersion = 1;
    legacy.InvalidateCache();
    BOOST_CHECK(DeriveVDFBlockFact(legacy, key, f, &why) == VDFFactStatus::UNVERIFIABLE);

    // A memo carried in with a copied header is not trusted.
    CBlock memoCopy = sibling;
    memoCopy.SetCachedHashForTest(key);
    BOOST_CHECK(memoCopy.GetHash() == key);
    BOOST_CHECK(DeriveVDFBlockFact(memoCopy, key, f, &why) == VDFFactStatus::MISMATCH);
}

// ===========================================================================
// CAP boundaries (CONSENSUS, lookback 140, cap 24, escape >= 300).
// ===========================================================================

// Kills: cap 25, comparator '>=' -> '>', escape removed-at-299 threshold.
BOOST_AUTO_TEST_CASE(cap_24_of_140_non_escape_rejects) {
    Harness hs;
    // 24 occurrences of kM in [H-140, H-25].
    CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 140, 24));
    VDFWindowTrace tr;
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 299, DilVConsensus(), &tr) == VDFWindowVerdict::REJECT_CAP);
    BOOST_CHECK_EQUAL(tr.capCount, 24);
    BOOST_CHECK_EQUAL(tr.active, 7);
}

// Kills: cap 23; candidate counted in its own window.
BOOST_AUTO_TEST_CASE(cap_23_of_140_passes) {
    Harness hs;
    CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 135, 23));
    VDFWindowTrace tr;
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVConsensus(), &tr) == VDFWindowVerdict::PASS);
    BOOST_CHECK_EQUAL(tr.capCount, 23);
}

// Kills: escape '>=' -> '>' (300 must escape), escape at 301, escape at 299
// (299 must NOT escape), escape removed.
BOOST_AUTO_TEST_CASE(escape_is_gap_ge_300_on_verified_parent_time) {
    Harness hs;
    CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 140, 24));
    const uint32_t t = p->header.nTime;
    BOOST_CHECK(hs.Eval(p, kM, t + 300, DilVConsensus()) == VDFWindowVerdict::PASS);
    BOOST_CHECK(hs.Eval(p, kM, t + 299, DilVConsensus()) == VDFWindowVerdict::REJECT_CAP);
    BOOST_CHECK(hs.Eval(p, kM, t + 301, DilVConsensus()) == VDFWindowVerdict::PASS);
    BOOST_CHECK(hs.Eval(p, kM, t + 5000, DilVConsensus()) == VDFWindowVerdict::PASS);
    // The CONTROL knob the replay tool uses really is the '>' variant.
    VDFWindowRuleParams strict = DilVConsensus();
    strict.escapeStrictlyGreater = true;
    BOOST_CHECK(hs.Eval(p, kM, t + 300, strict) == VDFWindowVerdict::REJECT_CAP);
    BOOST_CHECK(hs.Eval(p, kM, t + 301, strict) == VDFWindowVerdict::PASS);
}

// Kills: lookback 139 (an occurrence at H-140 must count) and lookback 141 (an
// occurrence at H-141 must not).
BOOST_AUTO_TEST_CASE(cap_window_edge_H140_counted_H141_not) {
    {
        Harness hs;
        CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 140, 24));   // first at H-140
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVConsensus()) == VDFWindowVerdict::REJECT_CAP);
    }
    {
        Harness hs;
        CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 141, 24));   // first at H-141
        VDFWindowTrace tr;
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVConsensus(), &tr) == VDFWindowVerdict::PASS);
        BOOST_CHECK_EQUAL(tr.capCount, 23);
    }
}

// PRODUCTION mode counts today's direct view: 200 ancestors.
// Kills: production cap lookback 199 / 201.
BOOST_AUTO_TEST_CASE(production_cap_window_is_200) {
    {
        Harness hs;
        CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 200, 24));   // first at H-200
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVProduction()) == VDFWindowVerdict::REJECT_CAP);
        // ...and the CONSENSUS rule (140) accepts the same block: the 38-X shape.
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVConsensus()) == VDFWindowVerdict::PASS);
    }
    {
        Harness hs;
        CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 201, 24));   // first at H-201
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVProduction()) == VDFWindowVerdict::PASS);
    }
}

// Solo exemption. Below the 44,233 solo gate (the only place a lone miner can
// keep going): A <= 1 exempts the cap. Kills: solo exemption dropped.
// A == 2 is enforced. Kills: '<= 1' -> '<= 2'.
BOOST_AUTO_TEST_CASE(cap_solo_exemption_is_active_le_1) {
    const int H = 1000;
    {
        Harness hs;
        CBlockIndex* p = hs.Window(H, 300, [](int) { return kM; },
                                   [](int h) { return kT0 + static_cast<uint32_t>(h) * 120u; });
        VDFWindowTrace tr;
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 120, DilVConsensus(), &tr) == VDFWindowVerdict::PASS);
        BOOST_CHECK_EQUAL(tr.active, 1);
        BOOST_CHECK_GE(tr.capCount, 24);
    }
    {
        Harness hs;
        CBlockIndex* p = hs.Window(H, 300, [](int h) { return (h % 2) ? kM : MikN(8); },
                                   [](int h) { return kT0 + static_cast<uint32_t>(h) * 120u; });
        VDFWindowTrace tr;
        // parent (H-1) is odd -> kM; make the candidate follow MikN(8)'s block:
        // use H-1 even parent instead by evaluating at a parent mined by MikN(8).
        const CBlockIndex* parent = p->nHeight % 2 ? p->pprev : p;
        const VDFWindowVerdict v = hs.Eval(parent, kM, parent->header.nTime + 120, DilVConsensus(), &tr);
        BOOST_CHECK_EQUAL(tr.active, 2);
        BOOST_CHECK(v == VDFWindowVerdict::REJECT_CAP);
    }
}

// Kills: a candidate with no identity accepted.
BOOST_AUTO_TEST_CASE(candidate_without_mik_rejects) {
    Harness hs;
    CBlockIndex* p = CapWindow(hs, kH, {});
    VDFBlockFact f;
    f.hasMik = false;
    f.nTime = p->header.nTime + 60;
    BOOST_CHECK(EvaluateVDFWindowRules(p, f, DilVConsensus(), hs.store) == VDFWindowVerdict::REJECT_IDENTITY);
}

// ===========================================================================
// ACTIVE-MINER COUNT (drives the cooldown length and the cap's solo gate).
// Shape: fillers X1..X3, kM last at H-2, one extra identity Y placed at an
// edge; 1 s spacing so time decay is nil. A=5 -> cooldown 3 -> REJECT at
// blocksSince 2; A=4 -> cooldown 2 -> PASS.
// ===========================================================================
namespace {
CBlockIndex* ActiveEdgeWindow(Harness& hs, int H, int yAt) {
    return hs.Window(H, 260,
        [H, yAt](int h) {
            if (h == H - 2) return kM;
            if (h == yAt) return MikN(55);
            return MikN(200 + (h % 3));
        },
        Spaced1);
}
}  // namespace

// Kills: consensus active window 139.
BOOST_AUTO_TEST_CASE(consensus_active_counts_H140) {
    Harness hs;
    CBlockIndex* p = ActiveEdgeWindow(hs, kH, kH - 140);
    VDFWindowTrace tr;
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 1, DilVConsensus(), &tr) == VDFWindowVerdict::REJECT_COOLDOWN);
    BOOST_CHECK_EQUAL(tr.active, 5);
}

// Kills: consensus active window 141, 199 and 200 (the tracker's window).
BOOST_AUTO_TEST_CASE(consensus_active_excludes_H141_and_beyond) {
    for (int yAt : {kH - 141, kH - 170, kH - 199, kH - 200}) {
        Harness hs;
        CBlockIndex* p = ActiveEdgeWindow(hs, kH, yAt);
        VDFWindowTrace tr;
        BOOST_CHECK_MESSAGE(hs.Eval(p, kM, p->header.nTime + 1, DilVConsensus(), &tr) == VDFWindowVerdict::PASS,
                            "Y at H-" << (kH - yAt));
        BOOST_CHECK_EQUAL(tr.active, 4);
    }
}

// PRODUCTION: active over 199 ancestors. Kills: production active 198 and 200.
BOOST_AUTO_TEST_CASE(production_active_counts_H199_not_H200) {
    {
        Harness hs;
        CBlockIndex* p = ActiveEdgeWindow(hs, kH, kH - 199);
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 1, DilVProduction()) == VDFWindowVerdict::REJECT_COOLDOWN);
    }
    {
        Harness hs;
        CBlockIndex* p = ActiveEdgeWindow(hs, kH, kH - 200);
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 1, DilVProduction()) == VDFWindowVerdict::PASS);
    }
}

// ===========================================================================
// COOLDOWN
// ===========================================================================

// A=2 -> floor(1.34)=1 -> clamped to 2. Kills: clamp minimum dropped / 1.
BOOST_AUTO_TEST_CASE(cooldown_clamp_min_2) {
    Harness hs;
    CBlockIndex* p = hs.Window(kH, 260, [](int h) { return h == kH - 1 ? kM : MikN(8); }, Spaced1);
    VDFWindowTrace tr;
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 1, DilVConsensus(), &tr) == VDFWindowVerdict::REJECT_COOLDOWN);
    BOOST_CHECK_EQUAL(tr.active, 2);
    BOOST_CHECK_EQUAL(tr.effectiveCooldown, 2);
}

// PRODUCTION with 199 distinct identities: floor(199*0.67)=133 -> clamped 100.
// kM at H-100: blocksSince 100 -> PASS. Kills: clamp maximum dropped.
// kM at H-99: blocksSince 99 < 100 -> REJECT. Kills: lastWin search bound 98.
BOOST_AUTO_TEST_CASE(cooldown_clamp_max_100_and_lastwin_bound_100) {
    for (int back : {100, 99}) {
        Harness hs;
        CBlockIndex* p = hs.Window(kH, 260,
            [back](int h) { return h == kH - back ? kM : MikN(1000 + h - (kH - 260)); },
            [](int) { return kT0; });
        VDFWindowTrace tr;
        const VDFWindowVerdict v = hs.Eval(p, kM, kT0, DilVProduction(), &tr);
        BOOST_CHECK_EQUAL(tr.active, 199);
        BOOST_CHECK_EQUAL(tr.lastWin, kH - back);
        if (back == 100) BOOST_CHECK(v == VDFWindowVerdict::PASS);
        else BOOST_CHECK(v == VDFWindowVerdict::REJECT_COOLDOWN);
        // CONSENSUS: 140 distinct -> cooldown 93, so both pass (the lastWin
        // bound is not observable at lookback 140 — measured, not assumed).
        BOOST_CHECK(hs.Eval(p, kM, kT0, DilVConsensus()) == VDFWindowVerdict::PASS);
    }
}

// Decay: 1 block per 60 s since lastWin. A=5 (cooldown 3), blocksSince 2.
// 60 s -> effective 2 -> PASS; 59 s -> effective 3 -> REJECT.
// Kills: decay off-by-one (59/61 divisor, rounding up), decay removed.
BOOST_AUTO_TEST_CASE(cooldown_decay_boundary_60s) {
    Harness hs;
    CBlockIndex* p = ActiveEdgeWindow(hs, kH, kH - 50);
    const uint32_t tLast = p->pprev->header.nTime;   // kM at H-2
    VDFWindowTrace tr;
    BOOST_CHECK(hs.Eval(p, kM, tLast + 60, DilVConsensus(), &tr) == VDFWindowVerdict::PASS);
    BOOST_CHECK_EQUAL(tr.effectiveCooldown, 2);
    BOOST_CHECK(hs.Eval(p, kM, tLast + 59, DilVConsensus(), &tr) == VDFWindowVerdict::REJECT_COOLDOWN);
    BOOST_CHECK_EQUAL(tr.effectiveCooldown, 3);
    BOOST_CHECK(hs.Eval(p, kM, tLast + 180, DilVConsensus()) == VDFWindowVerdict::PASS);
}

// The 44,250 switch (timeDecayCooldownActivationHeight): at 44,249 the count
// alone decides (time-based expiry retired at 44,233); at 44,250 decay applies.
// Kills: the switch moved by +-1.
BOOST_AUTO_TEST_CASE(cooldown_time_decay_switch_at_44250) {
    for (int H : {44249, 44250}) {
        Harness hs;
        CBlockIndex* p = hs.Window(H, 260,
            [H](int h) {
                if (h == H - 2) return kM;
                if (h == H - 50) return MikN(55);
                return MikN(200 + (h % 3));
            },
            [H](int h) { return kT0 + static_cast<uint32_t>(h - (H - 300)); });
        const uint32_t tLast = p->pprev->header.nTime;
        const VDFWindowVerdict v = hs.Eval(p, kM, tLast + 600, DilVConsensus());
        if (H == 44249) BOOST_CHECK(v == VDFWindowVerdict::REJECT_COOLDOWN);
        else BOOST_CHECK(v == VDFWindowVerdict::PASS);
    }
}

// ===========================================================================
// CONSECUTIVE MINER
// ===========================================================================
namespace {
CBlockIndex* RunWindow(Harness& hs, int H, int run) {
    // kM mines the last `run` ancestors; fillers before; 1000 s spacing so the
    // cooldown has fully decayed and every candidate below escapes the cap.
    return hs.Window(H, 260,
        [H, run](int h) { return h >= H - run ? kM : MikN(200 + (h % 4)); },
        [H](int h) { return kT0 + static_cast<uint32_t>(h - (H - 300)) * 1000u; });
}
}  // namespace

// Kills: max-consecutive 3 -> 4 (3 prior must reject) and 3 -> 2 (2 prior pass).
BOOST_AUTO_TEST_CASE(consecutive_three_prior_by_same_mik_rejects) {
    {
        Harness hs;
        CBlockIndex* p = RunWindow(hs, kH, 3);
        VDFWindowTrace tr;
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 1000, DilVConsensus(), &tr) == VDFWindowVerdict::REJECT_CONSECUTIVE);
        BOOST_CHECK_EQUAL(tr.consecutiveRun, 3);
    }
    {
        Harness hs;
        CBlockIndex* p = RunWindow(hs, kH, 2);
        BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 1000, DilVConsensus()) == VDFWindowVerdict::PASS);
    }
}

// Above 44,233 the solo/lifetime gate is closed (lifetime >= 255 snapshot):
// a lone miner's 4th in a row is rejected. Below it the solo exemption holds.
// Kills: lifetime gate treated as open above 44,233; solo exemption dropped
// below it.
BOOST_AUTO_TEST_CASE(consecutive_solo_gate_closed_above_44233) {
    for (int H : {44300, 40000}) {
        Harness hs;
        CBlockIndex* p = hs.Window(H, 260, [](int) { return kM; },
                                   [H](int h) { return kT0 + static_cast<uint32_t>(h - (H - 300)) * 1000u; });
        const VDFWindowVerdict v = hs.Eval(p, kM, p->header.nTime + 1000, DilVConsensus());
        if (H == 44300) BOOST_CHECK(v == VDFWindowVerdict::REJECT_CONSECUTIVE);
        else BOOST_CHECK(v == VDFWindowVerdict::PASS);
    }
}

// Stall exemption (gap >= 3600) retired at 44,233 on DilV.
BOOST_AUTO_TEST_CASE(consecutive_stall_exemption_retired_at_44233) {
    for (int H : {44300, 44000}) {
        Harness hs;
        CBlockIndex* p = RunWindow(hs, H, 3);
        const VDFWindowVerdict v = hs.Eval(p, kM, p->header.nTime + 4000, DilVConsensus());
        if (H == 44300) BOOST_CHECK(v == VDFWindowVerdict::REJECT_CONSECUTIVE);
        else BOOST_CHECK(v == VDFWindowVerdict::PASS);
    }
}

// ===========================================================================
// FACTS: missing, mismatched, side branch, nTime source.
// ===========================================================================

// Kills: missing fact -> PASS.
BOOST_AUTO_TEST_CASE(missing_fact_is_state_unavailable) {
    Harness hs;
    CBlockIndex* p = CapWindow(hs, kH, {});
    BOOST_REQUIRE(hs.Eval(p, kM, p->header.nTime + 60, DilVConsensus()) == VDFWindowVerdict::PASS);
    // A fresh store (nothing cached) and one ancestor's bytes gone.
    Harness hs2;
    hs2.disk = hs.disk;
    const CBlockIndex* victim = p;
    for (int i = 0; i < 50; ++i) victim = victim->pprev;
    hs2.disk.erase(victim->GetBlockHash());
    VDFWindowTrace tr;
    BOOST_CHECK(hs2.Eval(p, kM, p->header.nTime + 60, DilVConsensus(), &tr) == VDFWindowVerdict::STATE_UNAVAILABLE);
    BOOST_REQUIRE_EQUAL(hs2.faults.size(), 1u);
    BOOST_CHECK(hs2.faults[0].first == victim->GetBlockHash());
    BOOST_CHECK(hs2.faults[0].second == VDFFactStatus::MISSING);
    // Retryable: the bytes come back and the same call passes.
    hs2.disk[victim->GetBlockHash()] = hs.disk[victim->GetBlockHash()];
    BOOST_CHECK(hs2.Eval(p, kM, p->header.nTime + 60, DilVConsensus()) == VDFWindowVerdict::PASS);
}

// A valid SIBLING body (own nTime, own MIK) stored under a canonical key:
// never used. With it, kM would have 24 in the window (REJECT_CAP) — the
// verdict must instead be STATE_UNAVAILABLE and nothing recorded.
// Kills: re-hash skipped (store level).
BOOST_AUTO_TEST_CASE(sibling_body_under_canonical_key_is_refused_not_used) {
    Harness hs;
    CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 135, 23));
    const CBlockIndex* victim = p;
    for (int i = 0; i < 30; ++i) victim = victim->pprev;           // H-31, a filler
    const uint256 key = victim->GetBlockHash();
    CBlock sib = MakeBlock(victim->header.hashPrevBlock, victim->nHeight, kM, victim->header.nTime + 2, 0x44);
    BOOST_REQUIRE(sib.GetHash() != key);
    hs.disk[key] = sib;
    VDFWindowTrace tr;
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVConsensus(), &tr) == VDFWindowVerdict::STATE_UNAVAILABLE);
    BOOST_CHECK(!hs.store.Contains(key));
    BOOST_REQUIRE(!hs.faults.empty());
    BOOST_CHECK(hs.faults.back().second == VDFFactStatus::MISMATCH);
}

// Header intact, body swapped (the coinbase MIK changed, merkle root stale).
// Kills: merkle check skipped (store level).
BOOST_AUTO_TEST_CASE(swapped_body_merkle_mismatch_is_refused) {
    Harness hs;
    CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 135, 23));
    const CBlockIndex* victim = p;
    for (int i = 0; i < 31; ++i) victim = victim->pprev;           // H-32, a filler
    CBlock body = MakeBlock(victim->header.hashPrevBlock, victim->nHeight, kM, victim->header.nTime);
    CBlock swapped = hs.disk[victim->GetBlockHash()];
    swapped.vtx = body.vtx;                                         // header untouched
    hs.disk[victim->GetBlockHash()] = swapped;
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVConsensus()) == VDFWindowVerdict::STATE_UNAVAILABLE);
    BOOST_REQUIRE(!hs.faults.empty());
    BOOST_CHECK(hs.faults.back().second == VDFFactStatus::MISMATCH);
}

// The escape and the cooldown read nTime from VERIFIED header bytes, never
// from CBlockIndex (a corrupted index can carry another block's nTime).
// Kills: nTime read from CBlockIndex::nTime or CBlockIndex::header.nTime.
BOOST_AUTO_TEST_CASE(ntime_comes_from_verified_bytes_not_the_index) {
    Harness hs;
    CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 140, 24));
    const uint32_t trueParentTime = hs.disk[p->GetBlockHash()].nTime;
    // Poison the parent's index copies by +2 s (612 vs 610).
    p->nTime = trueParentTime + 2;
    p->header.nTime = trueParentTime + 2;
    // True gap 300 -> escape -> PASS. The poisoned index would say 298.
    BOOST_CHECK(hs.Eval(p, kM, trueParentTime + 300, DilVConsensus()) == VDFWindowVerdict::PASS);
    BOOST_CHECK(hs.Eval(p, kM, trueParentTime + 299, DilVConsensus()) == VDFWindowVerdict::REJECT_CAP);
}

// A never-connected side branch: its facts derive from its stored bytes, and
// the candidate is judged on ITS OWN ancestry, not the main chain's.
// (Case 3b at depth >= 2.)
BOOST_AUTO_TEST_CASE(side_branch_ancestry_is_the_one_judged) {
    Harness hs;
    // Main chain to H-1 with kM holding 23 in the window.
    CBlockIndex* mainTip = CapWindow(hs, kH, Every5From(kH - 135, 23));
    // Side branch forking at H-4: H-3, H-2 by kM on the branch -> 25 there,
    // but H-2 by kM followed by candidate kM... keep cooldown out: space 1000s.
    CBlockIndex* fork = mainTip->pprev->pprev->pprev;                  // H-4
    CBlockIndex* s1 = hs.Append(fork, kH - 3, kM, fork->header.nTime + 1000, 0x61);
    CBlockIndex* s2 = hs.Append(s1, kH - 2, MikN(301), s1->header.nTime + 1000, 0x62);
    CBlockIndex* s3 = hs.Append(s2, kH - 1, MikN(302), s2->header.nTime + 60, 0x63);
    // Main-chain view: 23 -> PASS. Side-branch view: 24 -> REJECT_CAP.
    BOOST_CHECK(hs.Eval(mainTip, kM, mainTip->header.nTime + 60, DilVConsensus()) == VDFWindowVerdict::PASS);
    BOOST_CHECK(hs.Eval(s3, kM, s3->header.nTime + 60, DilVConsensus()) == VDFWindowVerdict::REJECT_CAP);
    // Facts for the side-branch blocks now exist (derived, verified).
    BOOST_CHECK(hs.store.Contains(s1->GetBlockHash()));
    BOOST_CHECK(hs.store.Contains(s3->GetBlockHash()));
}

// Early chain (H below the lookback): the walk stops at height 1, genesis
// never contributes.
BOOST_AUTO_TEST_CASE(early_chain_walk_stops_above_genesis) {
    Harness hs;
    // Genesis (height 0) by kM: must not count.
    CBlockIndex* g = hs.Append(nullptr, 0, kM, kT0, 0x70);
    CBlockIndex* p = g;
    for (int h = 1; h <= 60; ++h) p = hs.Append(p, h, (h % 2) ? MikN(8) : MikN(9), kT0 + h * 100u);
    VDFWindowTrace tr;
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 100, DilVConsensus(), &tr) == VDFWindowVerdict::PASS);
    BOOST_CHECK_EQUAL(tr.capCount, 0);
    BOOST_CHECK_EQUAL(tr.lastWin, -1);
    BOOST_CHECK_EQUAL(tr.active, 2);
    // Genesis bytes gone: still PASS (genesis is never read).
    hs.disk.erase(g->GetBlockHash());
    Harness hs2;
    hs2.disk = hs.disk;
    BOOST_CHECK(hs2.Eval(p, kM, p->header.nTime + 100, DilVConsensus()) == VDFWindowVerdict::PASS);
}

// A parentless index above genesis, or a broken ancestry link: unavailable.
BOOST_AUTO_TEST_CASE(unlinked_ancestry_is_state_unavailable) {
    Harness hs;
    CBlockIndex* p = hs.Window(kH, 100, Filler6, Spaced45);   // only 100 ancestors indexed
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60, DilVConsensus()) == VDFWindowVerdict::STATE_UNAVAILABLE);
    BOOST_CHECK(EvaluateVDFWindowRules(nullptr, VDFBlockFact{true, kM, kT0}, DilVConsensus(), hs.store)
                == VDFWindowVerdict::STATE_UNAVAILABLE);
}

// ===========================================================================
// PRODUCTION implies CONSENSUS, and PRODUCTION equals the tracker's direct
// view, over random histories. The oracle for the second property is the
// OLD code (CCooldownTracker + the legacy tracker verdicts), which shares no
// code with EvaluateVDFWindowRules.
// ===========================================================================
BOOST_AUTO_TEST_CASE(production_implies_consensus_and_equals_old_direct_view) {
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    auto* cp = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
    cp->mikWindowCapWindow = 480;   // the legacy verdict's own (tracker-bounded) query
    Dilithion::g_chainParams = cp;

    std::mt19937 rng(20260924);
    int compared = 0, prodRejects = 0, capRejects = 0, cooldownRejects = 0;
    for (int trial = 0; trial < 4; ++trial) {
        Harness hs;
        const int base = 60000 + trial * 5000;
        const int N = 700;
        std::uniform_int_distribution<int> pick(0, 7 + trial);   // 8..11 identities
        std::uniform_int_distribution<int> gapDist(45, 420);
        CCooldownTracker tracker(cp->vdfCooldownActiveWindow, cp->vdfCooldownShortWindow,
                                 cp->stabilizationForkHeight, cp->blockTime,
                                 cp->timeBasedCooldownExpiryRetiredHeight,
                                 cp->timeDecayCooldownActivationHeight, cp->cooldownTimeDecaySeconds);
        CBlockIndex* p = hs.Append(nullptr, base, MikN(99999), kT0, 0xEE);
        uint32_t t = kT0;
        VDFWindowRuleParams prod = VDFWindowRuleParams::From(*cp, VDFWindowMode::PRODUCTION);
        VDFWindowRuleParams cons = VDFWindowRuleParams::From(*cp, VDFWindowMode::CONSENSUS);
        // The legacy consecutive rule reads block bytes through a DB; keep it
        // out of this differential (it has its own arms above).
        prod.consecutiveCheckHeight = INT_MAX;
        cons.consecutiveCheckHeight = INT_MAX;
        for (int h = base + 1; h <= base + N; ++h) {
            const Mik cand = MikN(pick(rng));
            const uint32_t nTime = t + static_cast<uint32_t>(gapDist(rng));
            if (h > base + 260) {
                VDFBlockFact f{true, cand, static_cast<int64_t>(nTime)};
                const VDFWindowVerdict vp = EvaluateVDFWindowRules(p, f, prod, hs.store);
                const VDFWindowVerdict vc = EvaluateVDFWindowRules(p, f, cons, hs.store);
                BOOST_REQUIRE(vp != VDFWindowVerdict::STATE_UNAVAILABLE);
                if (vp == VDFWindowVerdict::PASS) {
                    BOOST_CHECK_MESSAGE(vc == VDFWindowVerdict::PASS, "PRODUCTION pass but CONSENSUS "
                                        << VDFWindowVerdictName(vc) << " at " << h);
                }
                // Old direct path: cooldown first (it also primes the active
                // count the cap reads), then the cap.
                CBlock blk = MakeBlock(p->GetBlockHash(), h, cand, nTime);
                std::string e1, e2;
                const bool oldCool = LegacyTrackerCheckVDFCooldown(blk, h, tracker, e1, nTime);
                const bool oldCap = LegacyTrackerCheckMIKWindowCap(blk, h, tracker, p->header.nTime, nTime, e2);
                VDFWindowVerdict vOld = VDFWindowVerdict::PASS;
                if (!oldCool) vOld = VDFWindowVerdict::REJECT_COOLDOWN;
                else if (!oldCap) vOld = VDFWindowVerdict::REJECT_CAP;
                BOOST_CHECK_MESSAGE(vp == vOld, "height " << h << ": new PRODUCTION "
                                    << VDFWindowVerdictName(vp) << " vs old direct "
                                    << VDFWindowVerdictName(vOld));
                ++compared;
                if (vp != VDFWindowVerdict::PASS) ++prodRejects;
                if (vp == VDFWindowVerdict::REJECT_CAP) ++capRejects;
                if (vp == VDFWindowVerdict::REJECT_COOLDOWN) ++cooldownRejects;
            }
            // Extend the chain with the candidate either way (a history, not a
            // sync: every verdict is "given this history").
            p = hs.Append(p, h, cand, nTime);
            tracker.OnBlockConnected(h, cand, nTime);
            t = nTime;
        }
    }
    // The differential must have exercised both rules (non-vacuity).
    BOOST_TEST_MESSAGE("compared=" << compared << " prodRejects=" << prodRejects
                       << " cap=" << capRejects << " cooldown=" << cooldownRejects);
    BOOST_CHECK_GT(compared, 1500);
    BOOST_CHECK_GT(capRejects, 10);
    BOOST_CHECK_GT(cooldownRejects, 10);

    Dilithion::g_chainParams = saved;
    delete cp;
}

// ===========================================================================
// PARAMS and NETWORK GATING
// ===========================================================================

// AC-5c / AC-12 / G.5: the pinned values, and which networks run the rules.
BOOST_AUTO_TEST_CASE(network_gating_and_pinned_params) {
    const auto dilv = Dilithion::ChainParams::DilV();
    const auto reg = Dilithion::ChainParams::Regtest();
    const auto tn = Dilithion::ChainParams::Testnet();
    const auto dil = Dilithion::ChainParams::Mainnet();

    BOOST_CHECK(VDFWindowRulesEnabled(&dilv));
    BOOST_CHECK(VDFWindowRulesEnabled(&reg));
    BOOST_CHECK(!VDFWindowRulesEnabled(&tn));    // legacy tracker path, unchanged
    BOOST_CHECK(!VDFWindowRulesEnabled(&dil));
    BOOST_CHECK(!VDFWindowRulesEnabled(nullptr));

    BOOST_CHECK_EQUAL(dilv.vdfWindowCapLookback, 140);
    BOOST_CHECK_EQUAL(dilv.vdfWindowCapLookback, 200 - Consensus::MAX_REORG_DEPTH);
    BOOST_CHECK_EQUAL(dilv.vdfProductionCapLookback, 200);
    BOOST_CHECK_EQUAL(dilv.vdfProductionActiveLookback, 199);
    BOOST_CHECK_EQUAL(dilv.mikWindowCapFloor, 24);
    BOOST_CHECK_EQUAL(dilv.livenessTimeoutSec, 300);
    BOOST_CHECK_EQUAL(dilv.mikWindowCapWindow, 0);          // legacy field retired on DilV
    BOOST_CHECK_EQUAL(dilv.dfmpAssumeValidHeight, 44233);   // no new activation height
    BOOST_CHECK_EQUAL(dilv.lifetimeMinerCountAt44232, 255);
    // The rule has no dual-window or legacy-stall branch: both must stay off.
    BOOST_CHECK_EQUAL(dilv.vdfCooldownShortWindow, 0);
    BOOST_CHECK_EQUAL(reg.vdfCooldownShortWindow, 0);
    // HC8 / G.9 (AC-12): none of the three may be set on DilV.
    BOOST_CHECK_EQUAL(dilv.stallExemptionV2Height, 0);
    BOOST_CHECK_EQUAL(dilv.consecutiveMinerCheckHeight, 0);
    BOOST_CHECK_EQUAL(dilv.stabilizationForkHeight, 0);
    BOOST_CHECK_EQUAL(reg.stabilizationForkHeight, 0);

    BOOST_CHECK_EQUAL(reg.vdfWindowCapLookback, 140);
    BOOST_CHECK_EQUAL(reg.vdfProductionCapLookback, 200);
    BOOST_CHECK_EQUAL(reg.vdfProductionActiveLookback, 199);

    // DIL mainnet and Testnet: the new fields stay 0; their old values unchanged.
    BOOST_CHECK_EQUAL(dil.vdfWindowCapLookback, 0);
    BOOST_CHECK_EQUAL(dil.vdfProductionCapLookback, 0);
    BOOST_CHECK_EQUAL(dil.vdfProductionActiveLookback, 0);
    BOOST_CHECK_EQUAL(dil.mikWindowCapWindow, 0);
    BOOST_CHECK_EQUAL(dil.mikWindowCapFloor, 0);
    BOOST_CHECK_EQUAL(tn.vdfWindowCapLookback, 0);
    BOOST_CHECK_EQUAL(tn.mikWindowCapWindow, 480);
    BOOST_CHECK_EQUAL(tn.mikWindowCapFloor, 24);

    // Disabled params never judge.
    Harness hs;
    CBlockIndex* p = CapWindow(hs, kH, Every5From(kH - 140, 24));
    const int readsBefore = hs.reads;
    BOOST_CHECK(hs.Eval(p, kM, p->header.nTime + 60,
                        VDFWindowRuleParams::From(tn, VDFWindowMode::CONSENSUS)) == VDFWindowVerdict::PASS);
    BOOST_CHECK_EQUAL(hs.reads, readsBefore);
}

// ===========================================================================
// CHAINSTATE LEVEL: ConnectTip, the replacement preflight and the miner's
// policy all run the one function.
// ===========================================================================
namespace {

class FixedIBD : public dilithion::net::port::ISyncCoordinator {
public:
    explicit FixedIBD(bool ibd) : m_ibd(ibd) {}
    bool IsInitialBlockDownload() const override { return m_ibd; }
    bool IsSynced() const override { return !m_ibd; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
private:
    bool m_ibd;
};

// DilV params with the assume-valid band and checkpoints removed (so a short
// synthetic chain from genesis is judged exactly like the enforced range) and a
// VDF assume-valid height that lets a window-PASS block through the (separate)
// VDF-proof gate during IBD. Node context neutralised and restored.
struct ChainScope {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    CCooldownTracker* savedTracker{nullptr};
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> savedSync;
    std::unique_ptr<digital_dna::DNARegistryDB> savedDna;
    explicit ChainScope(bool ibd = false) {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
        owned->dfmpAssumeValidHeight = 0;
        owned->checkpoints.clear();
        owned->vdfAssumeValidHeight = 1000000;
        Dilithion::g_chainParams = owned;
        savedTracker = g_node_context.cooldown_tracker;
        g_node_context.cooldown_tracker = nullptr;
        savedSync = std::move(g_node_context.sync_coordinator);
        g_node_context.sync_coordinator = std::make_unique<FixedIBD>(ibd);
        savedDna = std::move(g_node_context.dna_registry);
    }
    void SetIBD(bool ibd) { g_node_context.sync_coordinator = std::make_unique<FixedIBD>(ibd); }
    ~ChainScope() {
        g_node_context.dna_registry = std::move(savedDna);
        g_node_context.sync_coordinator = std::move(savedSync);
        g_node_context.cooldown_tracker = savedTracker;
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// A chainstate that owns a synthetic chain from genesis; its facts come from
// `disk` through the test ReadBlock override.
struct ChainFixture {
    CChainState cs;
    std::map<uint256, CBlock> disk;
    std::vector<CBlockIndex*> byHeight;   // main chain

    ChainFixture() {
        // Placeholder proofs: these tests exercise the window rules, not the VDF proof gate.
        cs.SetTestSkipReplacementProofGate(true);
        cs.SetTestReadBlockOverride([this](const uint256& h, CBlock& out) {
            auto it = disk.find(h);
            if (it == disk.end()) return false;
            out = it->second;
            return true;
        });
    }
    CBlockIndex* Add(const CBlock& b, CBlockIndex* prev) {
        auto p = std::make_unique<CBlockIndex>(b);
        p->phashBlock = b.GetHash();
        p->pprev = prev;
        p->nHeight = prev ? prev->nHeight + 1 : 0;
        p->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = p.get();
        BOOST_REQUIRE(cs.AddBlockIndex(raw->GetBlockHash(), std::move(p)));
        disk[raw->GetBlockHash()] = b;
        return raw;
    }
    // Main chain of `n` blocks after genesis; who(h), 45 s spacing.
    void Build(int n, const std::function<Mik(int)>& who) {
        CBlockIndex* g = Add(MakeBlock(uint256(), 0, MikN(99999), kT0, 0xEE), nullptr);
        byHeight.push_back(g);
        for (int h = 1; h <= n; ++h) {
            CBlockIndex* prev = byHeight.back();
            byHeight.push_back(Add(MakeBlock(prev->GetBlockHash(), h, who(h), kT0 + h * 45u), prev));
        }
    }
    CBlock Candidate(const CBlockIndex* parent, const Mik& m, uint32_t nTime, uint8_t salt = 0) {
        return MakeBlock(parent->GetBlockHash(), parent->nHeight + 1, m, nTime, salt);
    }
};

}  // namespace

// ConnectTip: REJECT brands; STATE_UNAVAILABLE refuses WITHOUT branding and
// stays retryable; PASS connects. Kills: missing fact -> BLOCK_FAILED_VALID;
// the ConnectTip call site removed (the REJECT arm connects).
BOOST_AUTO_TEST_CASE(connecttip_maps_verdicts_reject_unavailable_pass) {
    ChainScope scope(/*ibd=*/true);   // IBD only lets a PASS block by the VDF-proof gate
    // 24 of the last 140 by kM, every 5 blocks, the last at H-26.
    const int n = 400;
    ChainFixture fx;
    fx.Build(n, [n](int h) {
        const int H = n + 1;
        if (h >= H - 140 && h <= H - 25 && (h - (H - 140)) % 5 == 0) return kM;
        return Filler6(h);
    });
    CBlockIndex* parent = fx.byHeight.back();

    // (1) REJECT_CAP: non-escape candidate by kM -> false, BLOCK_FAILED_VALID.
    {
        CBlock c = fx.Candidate(parent, kM, parent->header.nTime + 60, 0x01);
        CBlockIndex* idx = fx.Add(c, parent);
        BOOST_CHECK(!fx.cs.ConnectTip(idx, c));
        BOOST_CHECK(idx->nStatus & CBlockIndex::BLOCK_FAILED_VALID);
    }
    // (2) STATE_UNAVAILABLE: an ancestor's bytes missing -> false, NOT branded.
    {
        CBlock c = fx.Candidate(parent, kM, parent->header.nTime + 60, 0x02);
        CBlockIndex* idx = fx.Add(c, parent);
        const uint256 victim = fx.byHeight[n - 70]->GetBlockHash();
        CBlock keep = fx.disk[victim];
        fx.disk.erase(victim);
        fx.cs.VDFFactStoreForTest().Clear();
        BOOST_CHECK(!fx.cs.ConnectTip(idx, c));
        BOOST_CHECK(!(idx->nStatus & CBlockIndex::BLOCK_FAILED_VALID));
        auto refetch = fx.cs.TakeVDFFactRefetchRequests();
        BOOST_REQUIRE_EQUAL(refetch.size(), 1u);
        BOOST_CHECK(refetch[0].first == victim);
        // Retryable: bytes back -> the rule now reaches its verdict (REJECT).
        fx.disk[victim] = keep;
        BOOST_CHECK(!fx.cs.ConnectTip(idx, c));
        BOOST_CHECK(idx->nStatus & CBlockIndex::BLOCK_FAILED_VALID);
    }
    // (3) PASS: an escape block by kM connects (positive control).
    {
        CBlock c = fx.Candidate(parent, kM, parent->header.nTime + 300, 0x03);
        CBlockIndex* idx = fx.Add(c, parent);
        BOOST_CHECK(fx.cs.ConnectTip(idx, c));
        BOOST_CHECK(!(idx->nStatus & CBlockIndex::BLOCK_FAILED_VALID));
    }
}

// The candidate's OWN bytes not matching its key: refuse, never brand.
BOOST_AUTO_TEST_CASE(connecttip_candidate_bytes_not_the_block_is_unavailable) {
    ChainScope scope(/*ibd=*/true);
    ChainFixture fx;
    fx.Build(300, Filler6);
    CBlockIndex* parent = fx.byHeight.back();
    CBlock c = fx.Candidate(parent, kM, parent->header.nTime + 60, 0x05);
    CBlockIndex* idx = fx.Add(c, parent);
    CBlock poisoned = fx.Candidate(parent, MikN(9), parent->header.nTime + 60, 0x06);
    BOOST_CHECK(!fx.cs.ConnectTip(idx, poisoned));
    BOOST_CHECK(!(idx->nStatus & CBlockIndex::BLOCK_FAILED_VALID));
}

// AC-8(b): no verdict reads the tracker. A tracker with phantoms (kM "mined"
// every recent height), holes, or cleared between connects changes nothing.
// Kills: facts read from the tracker (any verdict input taken from it).
BOOST_AUTO_TEST_CASE(tracker_holes_phantoms_and_clear_change_no_verdict) {
    ChainScope scope(/*ibd=*/true);
    ChainFixture fx;
    const int n = 400;
    fx.Build(n, [n](int h) {
        const int H = n + 1;
        if (h >= H - 135 && h <= H - 25 && (h - (H - 135)) % 5 == 0) return kM;   // 23
        return Filler6(h);
    });
    CBlockIndex* parent = fx.byHeight.back();
    CBlock pass = fx.Candidate(parent, kM, parent->header.nTime + 60, 0x11);
    CBlock cons = fx.Candidate(parent, Filler6(n), parent->header.nTime + 60, 0x12);
    CBlockIndex* ip = fx.Add(pass, parent);
    CBlockIndex* ic = fx.Add(cons, parent);

    auto verdicts = [&]() {
        std::string w;
        std::vector<int> out;
        out.push_back(static_cast<int>(fx.cs.EvaluateVDFWindowRulesForBlock(ip, pass, VDFWindowMode::CONSENSUS, w)));
        out.push_back(static_cast<int>(fx.cs.EvaluateVDFWindowRulesForBlock(ic, cons, VDFWindowMode::CONSENSUS, w)));
        out.push_back(fx.cs.VDFReplacementPreflight(ip, pass, w) ? 1 : 0);
        out.push_back(fx.cs.VDFReplacementPreflight(ic, cons, w) ? 1 : 0);
        out.push_back(static_cast<int>(fx.cs.EvaluateVDFProductionPolicy(pass, w)));
        return out;
    };
    const auto baseline = verdicts();
    BOOST_CHECK_EQUAL(baseline[0], static_cast<int>(VDFWindowVerdict::PASS));

    CCooldownTracker tracker(200, 0, 0, 45, 44233, 44250, 60);
    g_node_context.cooldown_tracker = &tracker;
    // Phantoms: kM on every one of the last 199 heights (the legacy cap and
    // cooldown would both reject).
    for (int h = n - 198; h <= n; ++h) tracker.OnBlockConnected(h, kM, kT0 + h * 45);
    BOOST_CHECK(verdicts() == baseline);
    // Holes: everything erased.
    for (int h = n - 198; h <= n; ++h) tracker.OnBlockDisconnected(h);
    BOOST_CHECK(verdicts() == baseline);
    // Clear between connects.
    tracker.Clear();
    BOOST_CHECK(verdicts() == baseline);
    g_node_context.cooldown_tracker = nullptr;
}

// AC-7(b): ConnectTip's function, the preflight (Case 2.5, Case 3b depth 1
// and depth >= 2) and the miner agree on a generated corpus.
BOOST_AUTO_TEST_CASE(connecttip_preflight_and_miner_agree) {
    ChainScope scope(/*ibd=*/false);
    std::mt19937 rng(424242);
    int agreeCount = 0, rejects = 0, passes = 0;
    for (int trial = 0; trial < 3; ++trial) {
        ChainFixture fx;
        std::uniform_int_distribution<int> who(0, 6);
        const int n = 320;
        fx.Build(n, [&](int) { return MikN(400 + who(rng)); });
        // A side branch forking 3 below the tip, 3 blocks long (Case 3b depth 3).
        CBlockIndex* fork = fx.byHeight[n - 3];
        CBlockIndex* s = fork;
        for (int i = 1; i <= 3; ++i) {
            CBlock b = MakeBlock(s->GetBlockHash(), s->nHeight + 1, MikN(400 + who(rng)),
                                 s->header.nTime + 45, static_cast<uint8_t>(0x80 + i));
            s = fx.Add(b, s);
        }
        std::uniform_int_distribution<int> gapDist(45, 400);
        for (int k = 0; k < 60; ++k) {
            // Parent: the main tip (a direct extension), the tip's parent (a
            // sibling of the tip: Case 2.5 and Case 3b at depth 1), or the side
            // branch's second block (a sibling of the side-branch tip, at the
            // main tip's height with a different parent: Case 3b at depth 3).
            CBlockIndex* parent = (k % 3 == 0) ? fx.byHeight.back()
                                : (k % 3 == 1) ? fx.byHeight[n - 1]
                                               : s->pprev;
            const Mik m = MikN(400 + who(rng));
            CBlock c = MakeBlock(parent->GetBlockHash(), parent->nHeight + 1, m,
                                 parent->header.nTime + static_cast<uint32_t>(gapDist(rng)),
                                 static_cast<uint8_t>(k));
            CBlockIndex* idx = fx.Add(c, parent);
            std::string w;
            const VDFWindowVerdict connect = fx.cs.EvaluateVDFWindowRulesForBlock(idx, c, VDFWindowMode::CONSENSUS, w);
            const bool preflight = fx.cs.VDFReplacementPreflight(idx, c, w);
            // The miner's view of the same block: PRODUCTION and CONSENSUS.
            const VDFWindowVerdict miner = fx.cs.EvaluateVDFProductionPolicy(c, w);
            BOOST_REQUIRE(connect != VDFWindowVerdict::STATE_UNAVAILABLE);
            BOOST_CHECK_EQUAL(preflight, connect == VDFWindowVerdict::PASS);
            if (miner == VDFWindowVerdict::PASS) BOOST_CHECK(connect == VDFWindowVerdict::PASS);
            // The pure function on the block's own parent gives the same answer.
            VDFBlockFact f{true, m, static_cast<int64_t>(c.nTime)};
            BOOST_CHECK(EvaluateVDFWindowRules(parent, f, *Dilithion::g_chainParams,
                                               VDFWindowMode::CONSENSUS, fx.cs.VDFFactStoreForTest()) == connect);
            ++agreeCount;
            if (connect == VDFWindowVerdict::PASS) ++passes; else ++rejects;
        }
    }
    BOOST_TEST_MESSAGE("agree=" << agreeCount << " pass=" << passes << " reject=" << rejects);
    BOOST_CHECK_GT(passes, 10);
    BOOST_CHECK_GT(rejects, 10);
}

// The Case 2.5 CALL SITE (ShouldReplaceVDFTip) runs the rule: a lower-output
// sibling inside the grace window replaces the tip only if the rule passes it.
// Kills: the preflight call removed from Case 2.5.
BOOST_AUTO_TEST_CASE(case25_call_site_runs_the_rule) {
    ChainScope scope(/*ibd=*/false);
    ChainFixture fx;
    const int n = 400;
    fx.Build(n - 1, [n](int h) {
        const int H = n;   // the replacement height
        if (h >= H - 140 && h <= H - 25 && (h - (H - 140)) % 5 == 0) return kM;
        return Filler6(h);
    });
    CBlockIndex* parent = fx.byHeight.back();                       // n-1
    CBlock tipBlock = fx.Candidate(parent, Filler6(n), parent->header.nTime + 60, 0x90);
    CBlockIndex* tip = fx.Add(tipBlock, parent);
    fx.cs.SetTip(tip);
    fx.cs.m_vdfTipAcceptHeight = tip->nHeight;
    fx.cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();
    // Both siblings carry a LOWER vdfOutput than the tip (salt 0x10/0x11 < 0x90).
    CBlock reject = fx.Candidate(parent, kM, parent->header.nTime + 60, 0x10);    // 24 of 140
    CBlock accept = fx.Candidate(parent, kM, parent->header.nTime + 300, 0x11);   // escape
    CBlockIndex* ir = fx.Add(reject, parent);
    CBlockIndex* ia = fx.Add(accept, parent);
    BOOST_CHECK(!fx.cs.ShouldReplaceVDFTip(ir, &reject));
    BOOST_CHECK(fx.cs.ShouldReplaceVDFTip(ia, &accept));
}

// The Case 3b CALL SITE (equal work, same height, different parent) runs the
// rule on the NEW block's own ancestry. Observable: a rule REJECT declines the
// tiebreak (ActivateBestChain returns true, "valid but not best"); a PASS takes
// it and reaches the reorg, which fails for want of a block database (false).
// Kills: the preflight call removed from Case 3b.
BOOST_AUTO_TEST_CASE(case3b_call_site_runs_the_rule_on_the_side_branch) {
    ChainScope scope(/*ibd=*/false);
    ChainFixture fx;
    const int n = 400;   // tip height; the candidates are at n on a side branch
    fx.Build(n - 1, [n](int h) {
        if (h >= n - 140 && h <= n - 30 && (h - (n - 140)) % 5 == 0) return kM;   // 23
        return Filler6(h);
    });
    CBlockIndex* mainParent = fx.byHeight.back();                                  // n-1
    CBlockIndex* tip = fx.Add(fx.Candidate(mainParent, Filler6(n), mainParent->header.nTime + 60, 0x90),
                              mainParent);
    fx.cs.SetTip(tip);
    // Side branch forking at n-2: kM mines n-1 on it (its 24th in the window).
    CBlockIndex* fork = fx.byHeight[n - 2];
    CBlockIndex* side = fx.Add(MakeBlock(fork->GetBlockHash(), n - 1, kM, fork->header.nTime + 60, 0x05), fork);
    // At n on the side branch, both with LOWER output than the tip (salt < 0x90):
    //   kM 60 s later  -> in cooldown (and 24 of 140, non-escape)  -> REJECT
    //   kM 300 s later -> cooldown decayed, cap escaped            -> PASS
    CBlock rejectBlk = MakeBlock(side->GetBlockHash(), n, kM, side->header.nTime + 60, 0x10);
    CBlock passBlk = MakeBlock(side->GetBlockHash(), n, kM, side->header.nTime + 300, 0x11);
    CBlockIndex* iRej = fx.Add(rejectBlk, side);
    CBlockIndex* iPass = fx.Add(passBlk, side);
    std::string w;
    BOOST_REQUIRE(IsVDFWindowReject(fx.cs.EvaluateVDFWindowRulesForBlock(iRej, rejectBlk, VDFWindowMode::CONSENSUS, w)));
    BOOST_REQUIRE(fx.cs.EvaluateVDFWindowRulesForBlock(iPass, passBlk, VDFWindowMode::CONSENSUS, w)
                  == VDFWindowVerdict::PASS);
    // On the MAIN chain's ancestry the same rejecting block would pass the cap
    // (23) and have no cooldown: the verdict above is the side branch's own.
    VDFBlockFact f{true, kM, static_cast<int64_t>(rejectBlk.nTime)};
    BOOST_REQUIRE(EvaluateVDFWindowRules(mainParent, f, *Dilithion::g_chainParams,
                                         VDFWindowMode::CONSENSUS, fx.cs.VDFFactStoreForTest())
                  == VDFWindowVerdict::PASS);
    bool reorg = false;
    // Equal work (nChainWork 0 everywhere), same height, different parent,
    // lower output: Case 3b.
    BOOST_CHECK(fx.cs.ActivateBestChain(iRej, rejectBlk, reorg));     // declined: "valid, not best"
    BOOST_CHECK(!fx.cs.ActivateBestChain(iPass, passBlk, reorg));     // taken: reorg needs a DB here
    BOOST_CHECK(fx.cs.GetTip() == tip);
}

// AC-7(c)(d): the miner's check uses the TEMPLATE's own parent (a same-height
// tip change does not move it) and the candidate's final nTime and coinbase MIK.
BOOST_AUTO_TEST_CASE(production_policy_template_parent_and_final_ntime) {
    ChainScope scope(/*ibd=*/false);
    ChainFixture fx;
    const int n = 400;
    // kM: 23 in the last 140 AND 24 in the last 200 (its block at H-200 is the
    // 24th): the X shape — CONSENSUS accepts, PRODUCTION withholds.
    fx.Build(n, [n](int h) {
        const int H = n + 1;
        if (h == H - 200) return kM;
        if (h >= H - 135 && h <= H - 25 && (h - (H - 135)) % 5 == 0) return kM;
        return Filler6(h);
    });
    CBlockIndex* parent = fx.byHeight.back();
    // A competing block at the template's height becomes the tip meanwhile (a
    // same-height tip change does not abort the miner). Had the policy judged
    // on the current tip's chain, the rival (by kM) would sit inside the
    // window and move every count below.
    CBlock rival = fx.Candidate(parent, kM, parent->header.nTime + 50, 0x21);
    fx.cs.SetTip(fx.Add(rival, parent));

    std::string w;
    CBlock tmpl = fx.Candidate(parent, kM, parent->header.nTime + 60, 0x22);
    BOOST_CHECK(fx.cs.EvaluateVDFProductionPolicy(tmpl, w) == VDFWindowVerdict::REJECT_CAP);
    // Final nTime at the escape: produced.
    CBlock final300 = fx.Candidate(parent, kM, parent->header.nTime + 300, 0x22);
    BOOST_CHECK(fx.cs.EvaluateVDFProductionPolicy(final300, w) == VDFWindowVerdict::PASS);
    // The validator accepts the non-escape X block (consensus 23 of 140).
    CBlockIndex* ix = fx.Add(tmpl, parent);
    BOOST_CHECK(fx.cs.EvaluateVDFWindowRulesForBlock(ix, tmpl, VDFWindowMode::CONSENSUS, w) == VDFWindowVerdict::PASS);
    // ...connects, and the rollout monitor records it as a PRODUCTION failure
    // (IBD on only so the separate VDF-proof gate skips this proof-less block).
    uint64_t judged0 = 0, fail0 = 0, judged1 = 0, fail1 = 0;
    fx.cs.GetVDFWindowShadowCounts(judged0, fail0);
    scope.SetIBD(true);
    BOOST_CHECK(fx.cs.ConnectTip(ix, tmpl));
    fx.cs.GetVDFWindowShadowCounts(judged1, fail1);
    BOOST_CHECK_EQUAL(judged1, judged0 + 1);
    BOOST_CHECK_EQUAL(fail1, fail0 + 1);
    scope.SetIBD(false);
    // The identity judged is the template's coinbase MIK: another identity passes.
    CBlock other = fx.Candidate(parent, MikN(31), parent->header.nTime + 60, 0x23);
    BOOST_CHECK(fx.cs.EvaluateVDFProductionPolicy(other, w) == VDFWindowVerdict::PASS);
    // Unknown parent: the miner cannot judge -> unavailable, never PASS.
    CBlock orphan = MakeBlock(MakeBlock(uint256(), 1, kM, kT0, 0x99).GetHash(), 2, kM, kT0 + 60);
    BOOST_CHECK(fx.cs.EvaluateVDFProductionPolicy(orphan, w) == VDFWindowVerdict::STATE_UNAVAILABLE);
}

// AC-13: no IBD / anchor input above the assume-valid height: toggling IBD
// gives identical verdicts at every site.
BOOST_AUTO_TEST_CASE(ibd_toggle_gives_identical_verdicts) {
    ChainScope scope(/*ibd=*/false);
    ChainFixture fx;
    const int n = 400;
    fx.Build(n, [n](int h) {
        const int H = n + 1;
        if (h >= H - 140 && h <= H - 25 && (h - (H - 140)) % 5 == 0) return kM;
        return Filler6(h);
    });
    CBlockIndex* parent = fx.byHeight.back();
    std::vector<std::pair<CBlock, CBlockIndex*>> cands;
    for (uint32_t gap : {60u, 299u, 300u}) {
        CBlock c = fx.Candidate(parent, kM, parent->header.nTime + gap, static_cast<uint8_t>(gap & 0xff));
        cands.emplace_back(c, fx.Add(c, parent));
    }
    auto run = [&]() {
        std::vector<int> v;
        std::string w;
        for (auto& [c, idx] : cands) {
            v.push_back(static_cast<int>(fx.cs.EvaluateVDFWindowRulesForBlock(idx, c, VDFWindowMode::CONSENSUS, w)));
            v.push_back(fx.cs.VDFReplacementPreflight(idx, c, w) ? 1 : 0);
        }
        return v;
    };
    const auto notIbd = run();
    scope.SetIBD(true);
    const auto inIbd = run();
    BOOST_CHECK(notIbd == inIbd);
    BOOST_CHECK_EQUAL(notIbd[0], static_cast<int>(VDFWindowVerdict::REJECT_CAP));
    BOOST_CHECK_EQUAL(notIbd[4], static_cast<int>(VDFWindowVerdict::PASS));
}

// AC-5(d)(e): a non-VDF block is PASS without a fact read; Testnet() never
// reaches the new rule (legacy path).
BOOST_AUTO_TEST_CASE(non_vdf_and_testnet_do_not_run_the_rule) {
    ChainScope scope(/*ibd=*/false);
    ChainFixture fx;
    int reads = 0;
    fx.cs.SetTestReadBlockOverride([&](const uint256& h, CBlock& out) {
        ++reads;
        auto it = fx.disk.find(h);
        if (it == fx.disk.end()) return false;
        out = it->second;
        return true;
    });
    fx.Build(300, Filler6);
    CBlockIndex* parent = fx.byHeight.back();
    fx.cs.VDFFactStoreForTest().Clear();
    CBlock legacy = fx.Candidate(parent, kM, parent->header.nTime + 60);
    legacy.nVersion = 1;
    std::string w;
    reads = 0;
    BOOST_CHECK(fx.cs.EvaluateVDFWindowRulesForBlock(parent, legacy, VDFWindowMode::CONSENSUS, w) == VDFWindowVerdict::PASS);
    BOOST_CHECK_EQUAL(reads, 0);

    // Testnet(): the window rules are off; the same VDF block is PASS with no read.
    Dilithion::ChainParams* dilv = Dilithion::g_chainParams;
    Dilithion::ChainParams tn = Dilithion::ChainParams::Testnet();
    Dilithion::g_chainParams = &tn;
    CBlock c = fx.Candidate(parent, kM, parent->header.nTime + 60, 0x31);
    BOOST_CHECK(fx.cs.EvaluateVDFWindowRulesForBlock(parent, c, VDFWindowMode::CONSENSUS, w) == VDFWindowVerdict::PASS);
    BOOST_CHECK(fx.cs.EvaluateVDFProductionPolicy(c, w) == VDFWindowVerdict::PASS);
    BOOST_CHECK_EQUAL(reads, 0);
    Dilithion::g_chainParams = dilv;
}

// AC-9: the repair RUNS against real storage. A valid sibling body stored under
// a canonical hash (CON-10 residual): refused (unavailable), the bad bytes
// erased, the hash queued for re-fetch; the honest bytes taken by the repair
// ingestion -> the verdict returns. Nothing is branded. BLOCK_HAVE_DATA stays
// set (clearing it re-opens the arrival VDF
// preflight, whose REJECT arm stamps the existing index, for this hash).
BOOST_AUTO_TEST_CASE(poisoned_body_repair_runs_on_real_storage) {
    ChainScope scope(/*ibd=*/false);
    const std::filesystem::path dir = std::filesystem::temp_directory_path() /
        ("dilithion-vdfwr-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(dir);
    {
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(dir.string(), true));
        CChainState cs;                         // no ReadBlock override: real pdb path
        cs.SetDatabase(&db);
        std::vector<CBlockIndex*> chain;
        auto add = [&](const CBlock& b, CBlockIndex* prev) {
            auto p = std::make_unique<CBlockIndex>(b);
            p->phashBlock = b.GetHash();
            p->pprev = prev;
            p->nHeight = prev ? prev->nHeight + 1 : 0;
            p->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
            CBlockIndex* raw = p.get();
            BOOST_REQUIRE(cs.AddBlockIndex(raw->GetBlockHash(), std::move(p)));
            BOOST_REQUIRE(db.WriteBlock(raw->GetBlockHash(), b));
            return raw;
        };
        CBlockIndex* p = add(MakeBlock(uint256(), 0, MikN(99999), kT0, 0xEE), nullptr);
        chain.push_back(p);
        for (int h = 1; h <= 200; ++h) {
            p = add(MakeBlock(p->GetBlockHash(), h, Filler6(h), kT0 + h * 45u), p);
            chain.push_back(p);
        }
        CBlockIndex* victim = chain[180];
        const uint256 key = victim->GetBlockHash();
        CBlock honest;
        BOOST_REQUIRE(db.ReadBlock(key, honest));
        CBlock sibling = MakeBlock(victim->header.hashPrevBlock, victim->nHeight, kM, victim->header.nTime + 2, 0x51);
        BOOST_REQUIRE(db.WriteBlock(key, sibling));   // the poisoned store

        CBlock cand = MakeBlock(p->GetBlockHash(), 201, kM, p->header.nTime + 60, 0x52);
        CBlockIndex* ic = add(cand, p);
        std::string w;
        BOOST_CHECK(cs.EvaluateVDFWindowRulesForBlock(ic, cand, VDFWindowMode::CONSENSUS, w)
                    == VDFWindowVerdict::STATE_UNAVAILABLE);
        BOOST_CHECK(!db.BlockExists(key));                                   // bad bytes gone
        BOOST_CHECK(victim->HaveData());                                     // flag kept
        BOOST_CHECK(!(ic->nStatus & CBlockIndex::BLOCK_FAILED_VALID));
        BOOST_CHECK(!cs.VDFFactStoreForTest().Contains(key));               // no sibling fact
        auto refetch = cs.TakeVDFFactRefetchRequests();
        BOOST_REQUIRE_EQUAL(refetch.size(), 1u);
        BOOST_CHECK(refetch[0].first == key);
        BOOST_CHECK_EQUAL(refetch[0].second, 180);
        // The honest block arrives again, through the repair ingestion.
        uint256 took;
        BOOST_REQUIRE(cs.AcceptVDFFactRepairBlock(honest, took));
        BOOST_CHECK(took == key);
        BOOST_CHECK(cs.EvaluateVDFWindowRulesForBlock(ic, cand, VDFWindowMode::CONSENSUS, w)
                    == VDFWindowVerdict::PASS);
        cs.SetDatabase(nullptr);
        db.Close();
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// ===========================================================================
// W fold round 4 (external panel pack A, D-DIL-2026-09-24-4).
// ===========================================================================
namespace {

// Heights [b, H-1] on a parentless base at b; who(h) mines h at Spaced45(h).
// The block at `noMikHeight` carries NO extractable identity (no MIK in its
// coinbase, an OP_RETURN payout) unless `payoutFallback` is set, in which case
// it pays P2PKH to who(h) (the pre-MIK fallback identity).
CBlockIndex* WindowWithNoMik(Harness& hs, int b, int H, const std::function<Mik(int)>& who,
                             int noMikHeight, bool payoutFallback = false) {
    CBlockIndex* p = hs.Append(nullptr, b, MikN(99999), Spaced45(b), 0xEE);
    for (int h = b + 1; h <= H - 1; ++h) {
        const Mik m = who(h);
        if (h == noMikHeight) {
            CBlock blk = MakeBlock(p->GetBlockHash(), h, m, Spaced45(h), 0x3C,
                                   payoutFallback ? &m : nullptr, /*withMik=*/false);
            p = hs.Index(blk, p, h);
        } else {
            p = hs.Append(p, h, m, Spaced45(h));
        }
    }
    return p;
}

// Rule params for the lifetime-gate arms: the regtest shape (no lifetime
// snapshot, gate from height 0), cooldown off so only the consecutive rule and
// its solo exemption decide.
VDFWindowRuleParams LifetimeGateParams() {
    VDFWindowRuleParams rp = DilVConsensus();
    rp.soloLifetimeGateHeight = 0;
    rp.lifetimeMinerCountAt44232 = 0;
    rp.cooldownConsensusHeight = 999999999;
    rp.consecutiveCheckHeight = 0;
    rp.consecutiveStallRetiredHeight = 0;
    return rp;
}

}  // namespace

// A1 (HIGH, pack A): a verified NON-genesis ancestor with no extractable MIK
// is STATE_UNAVAILABLE, never skipped. kM has 24 of the 140 (a REJECT_CAP);
// when one of those blocks carries no identity, skipping it under-counts to 23
// and PASSES (fail-open).
// Fails on e4cc1b58: the no-MIK arm returns PASS. Kills: the A1 check removed.
BOOST_AUTO_TEST_CASE(a1_verified_ancestor_without_mik_is_state_unavailable_not_skipped) {
    const int H = kH;
    const std::vector<int> mh = Every5From(H - 140, 24);   // last at H-25
    auto who = [&](int h) {
        for (int x : mh) if (x == h) return kM;
        return Filler6(h);
    };
    {   // Control: every block carries its MIK -> REJECT_CAP (24 of 140).
        Harness hs;
        CBlockIndex* parent = WindowWithNoMik(hs, H - 261, H, who, /*noMikHeight=*/-1);
        BOOST_REQUIRE(hs.Eval(parent, kM, Spaced45(H), DilVConsensus()) == VDFWindowVerdict::REJECT_CAP);
    }
    {   // kM's last block (H-25) carries no identity at all.
        Harness hs;
        CBlockIndex* parent = WindowWithNoMik(hs, H - 261, H, who, H - 25);
        VDFWindowTrace tr;
        const VDFWindowVerdict v = hs.Eval(parent, kM, Spaced45(H), DilVConsensus(), &tr);
        BOOST_CHECK_MESSAGE(v == VDFWindowVerdict::STATE_UNAVAILABLE,
                            "a verified no-MIK ancestor must refuse without a verdict, got "
                            << VDFWindowVerdictName(v) << " (" << tr.detail << ")");
        BOOST_CHECK(tr.detail.find("carries no MIK") != std::string::npos);
        BOOST_CHECK(hs.faults.empty());   // not a fault in the bytes: nothing to re-fetch
    }
    {   // The pre-MIK payout fallback IS an identity: counted, so REJECT_CAP.
        Harness hs;
        CBlockIndex* parent = WindowWithNoMik(hs, H - 261, H, who, H - 25, /*payoutFallback=*/true);
        BOOST_CHECK(hs.Eval(parent, kM, Spaced45(H), DilVConsensus()) == VDFWindowVerdict::REJECT_CAP);
    }
}

// A3 (pack A): the lifetime fallback walk tracks the height it expects next.
// Solo stretch: kM mined every one of the 140 (active 1), and the ancestry
// below holds 5 identities. The index is NOT linked below height 600.
// Fails on e4cc1b58: the walk stopped at the null pprev, counted 5 <= 5 and
// granted the solo exemption (PASS). Kills: the expected-height check removed.
BOOST_AUTO_TEST_CASE(a3_lifetime_walk_refuses_incomplete_ancestry) {
    const int H = 1000;
    const VDFWindowRuleParams rp = LifetimeGateParams();
    auto who3 = [&](int h) { return h >= H - 140 ? kM : MikN(500 + (h % 3)); };
    Harness hs;
    // Base at 600 (MikN(99999)) with no parent: kM, 99999 and 3 fillers = 5.
    CBlockIndex* parent = WindowWithNoMik(hs, 600, H, who3, -1);
    VDFWindowTrace tr;
    const VDFWindowVerdict v = hs.Eval(parent, kM, Spaced45(H), rp, &tr);
    BOOST_CHECK_MESSAGE(v == VDFWindowVerdict::STATE_UNAVAILABLE,
                        "incomplete ancestry must not grant the solo exemption, got "
                        << VDFWindowVerdictName(v) << " (" << tr.detail << ")");
    BOOST_CHECK(tr.detail.find("not linked at height 599 (lifetime gate)") != std::string::npos);
}

// ... unless more than five identities are already seen: the gate is then
// closed whatever the rest holds, and the verdict is REJECT_CONSECUTIVE.
BOOST_AUTO_TEST_CASE(a3_lifetime_walk_six_identities_close_the_gate_despite_the_gap) {
    const int H = 1000;
    const VDFWindowRuleParams rp = LifetimeGateParams();
    auto who4 = [&](int h) { return h >= H - 140 ? kM : MikN(500 + (h % 4)); };
    Harness hs;
    CBlockIndex* parent = WindowWithNoMik(hs, 600, H, who4, -1);   // kM, 99999 + 4 = 6
    VDFWindowTrace tr;
    BOOST_CHECK(hs.Eval(parent, kM, Spaced45(H), rp, &tr) == VDFWindowVerdict::REJECT_CONSECUTIVE);
    BOOST_CHECK_EQUAL(tr.consecutiveRun, 3);
}

// A1 inside the lifetime walk, on complete ancestry from genesis: a no-MIK
// block at height 100 refuses (base: skipped, 4 identities, exemption granted,
// PASS). Control: the same chain without it completes the walk and PASSES
// (complete ancestry with <= 5 identities keeps the exemption).
BOOST_AUTO_TEST_CASE(a1_a3_lifetime_walk_complete_ancestry_and_no_mik_block) {
    const int H = 400;
    const VDFWindowRuleParams rp = LifetimeGateParams();
    auto who = [&](int h) { return h >= H - 140 ? kM : MikN(500 + (h % 3)); };
    {
        Harness hs;
        CBlockIndex* parent = WindowWithNoMik(hs, 0, H, who, -1);      // genesis at 0
        VDFWindowTrace tr;
        BOOST_CHECK_MESSAGE(hs.Eval(parent, kM, Spaced45(H), rp, &tr) == VDFWindowVerdict::PASS,
                            "complete ancestry, 4 identities: the solo exemption holds (" << tr.detail << ")");
    }
    {
        Harness hs;
        CBlockIndex* parent = WindowWithNoMik(hs, 0, H, who, 100);
        VDFWindowTrace tr;
        const VDFWindowVerdict v = hs.Eval(parent, kM, Spaced45(H), rp, &tr);
        BOOST_CHECK_MESSAGE(v == VDFWindowVerdict::STATE_UNAVAILABLE,
                            "no-MIK block in the lifetime walk, got " << VDFWindowVerdictName(v));
        BOOST_CHECK(tr.detail.find("(lifetime gate) carries no MIK") != std::string::npos);
    }
}

// A3 reach: on DilV the fallback walk is unreachable. The snapshot (255) is
// above the threshold and the gate height is 44,233, so every height the gate
// applies to has H-1 >= 44,232 and takes the snapshot branch.
BOOST_AUTO_TEST_CASE(a3_dilv_never_reaches_the_lifetime_walk) {
    const Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    BOOST_CHECK_GT(dilv.lifetimeMinerCountAt44232, 5);
    BOOST_CHECK_GE(dilv.soloExemptionLifetimeGateHeight - 1, 44232);
}

// A4 (pack A): the facts store is HARD-capped. 25,000 facts, every one inside
// the keep band of the active height (many competing hashes near the tip).
// Fails on e4cc1b58: the floor sweep removed nothing and the store held all
// 25,000 (and rescanned the whole map on every insertion past 20,000).
// Kills: the second (distance) stage removed.
BOOST_AUTO_TEST_CASE(a4_fact_store_is_hard_capped) {
    CVDFFactStore store;
    store.SetActiveHeightSource([]() { return 1000; });
    std::vector<std::unique_ptr<CBlockIndex>> owned;
    size_t peak = 0;
    for (int i = 0; i < 25000; ++i) {
        const int h = 995 + (i % 6);
        CBlock b = MakeBlock(uint256(), h, MikN(1000 + i), kT0 + static_cast<uint32_t>(i), static_cast<uint8_t>(i));
        auto p = std::make_unique<CBlockIndex>(b);
        p->phashBlock = b.GetHash();
        p->nHeight = h;
        BOOST_REQUIRE(store.RecordFromBlock(p.get(), b) == VDFFactStatus::OK);
        peak = std::max(peak, store.Size());
        owned.push_back(std::move(p));
    }
    BOOST_CHECK_LE(peak, CVDFFactStore::kPruneAbove);
    BOOST_CHECK_LE(store.Size(), CVDFFactStore::kPruneAbove);
    BOOST_CHECK_GE(store.Size(), CVDFFactStore::kPruneTo);   // cut to the low-water mark, not emptied
}

// A4: the eviction reference is the ACTIVE chain's height. One fact for a
// block at height 1,000,000 (a tall side fork) must not evict the active
// lookback at 861..1000.
// Fails on e4cc1b58 (reference = the highest height inserted): the floor
// becomes 995,000 and the whole active lookback is evicted. Kills: the
// reference taken from the inserted heights instead of the source.
BOOST_AUTO_TEST_CASE(a4_side_fork_height_does_not_evict_the_active_lookback) {
    CVDFFactStore store;
    store.SetActiveHeightSource([]() { return 1000; });
    std::vector<std::unique_ptr<CBlockIndex>> owned;
    uint32_t t = kT0;
    auto add = [&](int h, int who) {
        CBlock b = MakeBlock(uint256(), h, MikN(who), ++t, 0);
        auto p = std::make_unique<CBlockIndex>(b);
        p->phashBlock = b.GetHash();
        p->nHeight = h;
        BOOST_REQUIRE(store.RecordFromBlock(p.get(), b) == VDFFactStatus::OK);
        owned.push_back(std::move(p));
        return owned.back()->GetBlockHash();
    };
    std::vector<uint256> lookback;
    for (int h = 861; h <= 1000; ++h) lookback.push_back(add(h, h));
    const uint256 tall = add(1000000, 7);
    // Fill past the cap with facts farther from the active height than the
    // lookback (heights 1..700).
    int i = 0;
    while (store.Size() <= CVDFFactStore::kPruneAbove - 1) { add(1 + (i % 700), 20000 + i); ++i; }
    add(1 + (i % 700), 20000 + i);   // the insertion that crosses the cap
    BOOST_REQUIRE_LE(store.Size(), CVDFFactStore::kPruneAbove);
    int kept = 0;
    for (const uint256& h : lookback) kept += store.Contains(h) ? 1 : 0;
    BOOST_CHECK_EQUAL(kept, 140);
    BOOST_CHECK_MESSAGE(!store.Contains(tall), "the farthest entry (the tall fork) goes first");
}

// B7 (pack B): ConnectTip resets the "fact unavailable" flag on entry, so
// after any call it describes that call only.
// Kills: the reset at ConnectTip's entry removed (the flag stays true across
// a later failure that is not a missing fact).
BOOST_AUTO_TEST_CASE(b7_connecttip_resets_the_fact_unavailable_flag_on_entry) {
    ChainScope scope(/*ibd=*/true);
    ChainFixture fx;
    fx.Build(300, Filler6);
    CBlockIndex* parent = fx.byHeight.back();
    CBlock c = fx.Candidate(parent, kM, parent->header.nTime + 60, 0x61);
    CBlockIndex* idx = fx.Add(c, parent);
    const uint256 victim = fx.byHeight[250]->GetBlockHash();
    CBlock keep = fx.disk[victim];
    fx.disk.erase(victim);
    fx.cs.VDFFactStoreForTest().Clear();
    BOOST_CHECK(!fx.cs.ConnectTip(idx, c));
    BOOST_REQUIRE(fx.cs.LastConnectWasVDFFactUnavailable());
    BOOST_CHECK(!fx.cs.ConnectTip(nullptr, c));            // fails for another reason
    BOOST_CHECK_MESSAGE(!fx.cs.LastConnectWasVDFFactUnavailable(),
                        "the flag must describe the last call, not an earlier one");
    fx.disk[victim] = keep;
}

// B6 (pack B): the startup revalidation scan deleted from dilv-node was dead
// on every network, Testnet included. Its predicate (base e18dd399,
// dilv-node.cpp:5658/5677) needed min(stallExemptionV2Height,
// consecutiveMinerCheckHeight, stabilizationForkHeight) strictly inside
// (0, 999999999). And dilv-node refuses --testnet outright (it loads only
// DilV() or Regtest()); Testnet() is run by dilithion-node, which never had
// the scan.
BOOST_AUTO_TEST_CASE(b6_deleted_startup_scan_predicate_was_false_on_every_network) {
    for (const Dilithion::ChainParams& cp : {Dilithion::ChainParams::Mainnet(), Dilithion::ChainParams::Testnet(),
                                             Dilithion::ChainParams::DilV(), Dilithion::ChainParams::Regtest()}) {
        const int activation = std::min({cp.stallExemptionV2Height, cp.consecutiveMinerCheckHeight,
                                         cp.stabilizationForkHeight});
        BOOST_CHECK_MESSAGE(!(activation > 0 && activation < 999999999),
                            "network " << static_cast<int>(cp.network) << ": the scan would have run (activation "
                            << activation << ")");
    }
}

BOOST_AUTO_TEST_SUITE_END()
