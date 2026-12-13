// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// vdf-history-check — replay the LP-10 VDF consensus checks over stored blocks.
//
// WHY THIS EXISTS. Two connect-path gates decide which DilV blocks must carry a
// verifying Wesolowski proof and a valid coinbase MIK signature:
//   * PROOF gate: vdfAssumeValidHeight (connect_checks.cpp
//     ConnectPathMaySkipVDFVerify). It skips only buried history during IBD;
//     post-IBD every VDF block is verified at every height.
//   * MIK-SIGNATURE gate: vdfMIKSigEnforcementHeight (vdf_validation.cpp
//     ConnectPathCheckVDFMIKSig). Present but OFF (999999999 on every network)
//     pending a history replay. THIS is the knob that could halt DilV.
// (This header used to name LP-10's single vdfProofEnforcementHeight. That
// field had no reader after D-DIL-2026-09-10-1 and has been removed; see
// `git log -S vdfProofEnforcementHeight`.)
// Every DilV block is a VDF block, so if blocks being mined today would NOT
// pass, turning the MIK-signature gate on at any height HALTS the chain there.
// This tool is built only by its explicit `make vdf_history_check` target
// (not part of `all`). RPC
// cannot answer it — `getblock` exposes no vdfOutput, no vdfProofHash, no raw
// hex and no coinbase scriptSig, and the proof lives in the scriptSig. It must
// be replayed against stored blocks on a binary containing the checkers.
//
// ⚠️ THIS IS A DECISION INSTRUMENT FOR A HARD FORK. A wrong answer either halts
// a live chain or waves through a broken activation. It is therefore built to
// refuse rather than to guess, and every claim it prints is gated on evidence
// produced in the same run. Each of the following exists because the FIRST
// version of this tool got it wrong:
//
//   * TWO INDEPENDENT MUTATION CONTROLS, one per checker. Two checkers with a
//     single control is how v1 reported the MIK arm "passing" when that arm had
//     silently fail-opened on every reference-MIK block.
//   * THE PROBE IS A BLOCK THAT PASSED CLEAN. A control firing on a block that
//     was already failing proves nothing — v1 sampled genesis, which fails for
//     an unrelated reason, so its control would have fired with the verifier
//     stubbed out.
//   * WALK COMPLETENESS IS ASSERTED, not eyeballed. v1 printed the chain length
//     and the tip height adjacently and compared them nowhere, so a silent
//     mid-walk break could still print ALL PASS and exit 0.
//   * THE NETWORK IS BOUND TO THE DATA by genesis hash: a wrong `--network`
//     changes vdfIterations, fails every block, and looks exactly like a
//     genuine consensus break.
//
// Genesis is EXEMPT by construction, not a failure: its coinbase output is a
// bare OP_RETURN, so no miner address can be extracted and no VDF challenge can
// be reconstructed. v1 reported it as a consensus failure — a cry-wolf on the
// one instrument whose alarm has to be believed.

#include <consensus/validation.h>
#include <consensus/vdf_validation.h>
#include <core/chainparams.h>
#include <crypto/sha3.h>
#include <dfmp/dfmp.h>
#include <dfmp/mik.h>
#include <node/blockchain_storage.h>
#include <node/block_index.h>
#include <node/genesis.h>
#include <primitives/block.h>
#include <vdf/coinbase_vdf.h>
#include <vdf/vdf.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Tri-state adapters (2026-09-13 reconciliation).
//
// This tool was written against LP-10's bool API. main's CheckVDFProofConnect /
// CheckVDFBlockMIKSignature were superseded by the tri-state connect seam
// (D-DIL-2026-09-10-1; the MIK half ported 2026-09-13). The adapters keep the
// tool compiling AND make it strictly more informative: what used to be a single
// "fail-open" bucket now separates
//     PASS on a FORGED input      -> genuinely fail-open (the defect)
//     STATE_UNAVAILABLE           -> could not evaluate (identity DB gap)
// which were indistinguishable before, and the second was the dominant cause.
// [[lesson_could_not_measure_must_never_read_as_passed]]
enum class ReplayOutcome { Pass, Reject, Unavailable };

static ReplayOutcome ReplayProof(const CBlock& b, int h, const uint256& prev, std::string& e) {
    switch (ConnectPathCheckVDF(b, h, prev, /*fInitialBlockDownload=*/false, e)) {
        case ConnectGateVerdict::PASS:              return ReplayOutcome::Pass;
        case ConnectGateVerdict::REJECT:            return ReplayOutcome::Reject;
        default:                                    return ReplayOutcome::Unavailable;
    }
}
static ReplayOutcome ReplayMik(const CBlock& b, int h, std::string& e) {
    switch (ConnectPathCheckVDFMIKSig(b, h, e)) {
        case ConnectGateVerdict::PASS:              return ReplayOutcome::Pass;
        case ConnectGateVerdict::REJECT:            return ReplayOutcome::Reject;
        default:                                    return ReplayOutcome::Unavailable;
    }
}

namespace {

void Usage()
{
    std::cout <<
        "vdf-history-check — replay LP-10 VDF checks over stored blocks\n\n"
        "  --datadir <path>     NODE datadir (contains blocks/ and dfmp_identity/)\n"
        "  --blocksdir <path>   block DB directly, when only blocks/ is available\n"
        "  --identitydb <path>  datadir holding dfmp_identity/ (default: --datadir)\n"
        "  --network <n>        dilv | mainnet | testnet | regtest   (default dilv)\n"
        "  --from <height>      first height to check (default 1; genesis is exempt)\n"
        "  --to <height>        last height to check (default: chain tip)\n"
        "  --verbose            print every failing height\n"
        "  --selftest           prove this binary detects forgeries, then exit\n"
        "  --find <hex40>       ask whether one identity has an on-chain registration\n"
        "                       (exactly 40 lowercase hex chars; repeatable). A NEGATIVE\n"
        "                       is refused unless the census covered the whole chain.\n"
        "  --census-only        classify MIK blobs + derive registration identities,\n"
        "                       running NO consensus verification (fast; never\n"
        "                       reports pass/fail)\n\n"
        "WITHOUT an identity DB the MIK-signature checker FAILS OPEN on every\n"
        "reference-MIK block, so that half is reported UNMEASURED rather than as\n"
        "passing. Point --datadir at a real node datadir to measure it.\n\n"
        "The node using the datadir must be STOPPED: leveldb holds an exclusive\n"
        "lock, and a copy taken from a running node is torn.\n\n"
        "Exit: 0 every checked block passed AND both controls fired AND the walk\n"
        "        was complete; 1 failures found; 2 the run cannot be trusted.\n";
}

struct Ctx {
    std::string network = "dilv";
    bool identityDbOpen = false;
    bool checkGenesis   = true;   // false for the synthetic self-test fixture
    // Census-only: classify MIK blobs and derive registration identities, and
    // run NO consensus verification. The Wesolowski verify is ~500,000
    // iterations per block and dominates a full run; the registration question
    // needs none of it. This mode NEVER reports pass/fail and never claims a
    // block is valid — it answers "which identities registered on-chain".
    bool censusOnly     = false;
};

bool InstallParams(const std::string& network)
{
    using Dilithion::ChainParams;
    ChainParams p;
    if      (network == "dilv")    p = ChainParams::DilV();
    else if (network == "mainnet") p = ChainParams::Mainnet();
    else if (network == "testnet") p = ChainParams::Testnet();
    else if (network == "regtest") p = ChainParams::Regtest();
    else return false;

    if (Dilithion::g_chainParams == nullptr) Dilithion::g_chainParams = new ChainParams(p);
    else                                     *Dilithion::g_chainParams = p;

    // FORCE THE ACTIVATION GATE OPEN so every block is truly checked. With the
    // shipped 999999999 sentinel this tool would report a flawless chain while
    // verifying nothing — the vacuous green it exists to prevent.
    Dilithion::g_chainParams->vdfMIKSigEnforcementHeight = 0;
    // The VDF proof seam is gated by vdfAssumeValidHeight (skip at/below,
    // and only during IBD). Replaying history means judging every block, so
    // the tool passes fInitialBlockDownload=false at every call site below
    // rather than moving the knob.
    Dilithion::g_chainParams->vdfAssumeValidHeight = 0;
    return true;
}

struct Failure {
    int         height;
    std::string what;
    std::string detail;
};

struct ScanResult {
    bool      opened       = false;
    bool      walkComplete = false;   // contiguous genesis..tip, ASSERTED
    bool      genesisMatch = false;   // the data really is this --network
    bool      proofControl = false;   // corrupting vdfOutput was rejected
    bool      mikControl   = false;   // corrupting the MIK signature was rejected
    // A control that cannot fire is not the same as a checker that is not live.
    // Conflating them is how a probe "passes vacuously": assert the mutation was
    // APPLIED as well as REACHED.
    bool      mikMutApplied = false;  // the signature byte was actually flipped
    int       probeMikType  = -1;     // 0x01 registration, 0x02 reference, -1 none found
    bool      haveProbe    = false;
    int       probeHeight  = -1;
    // PER-MIK-TYPE controls. One probe proves only the branch its own type
    // takes: a registration block verifies a signature, a reference block can
    // fail open. A single control that happened to sample a registration block
    // would therefore certify a run in which every reference block silently
    // fail-opened — the v1 defect returning in a subtler form.
    long long regBlocks    = 0;   // blocks whose MIK blob is registration-type
    long long refBlocks    = 0;   // ... reference-type
    long long noMikBlocks  = 0;   // ... no MIK blob located
    // PER-BLOCK enforcement census. Sampling proved liveness varies BLOCK BY
    // BLOCK, not by height: h83,000 fails open while h83,500 verifies, same
    // binary, same identity DB. So the only honest answer to "would the MIK
    // signature actually be enforced" is measured for every block: corrupt its
    // signature and re-check. If the corrupted block is still ACCEPTED, that
    // block's signature was never examined and enforcement would be a no-op
    // for it.
    long long mikEnforced  = 0;   // corrupting the signature flipped the verdict
    long long mikFailOpen  = 0;   // corrupted signature STILL accepted
    long long mikProbeUnapplied = 0;  // probe could not be applied -> UNMEASURED
    long long coinbaseUnparsed  = 0;  // coinbase would not deserialize at all
    // WHICH identities fail open, and how many blocks each accounts for. The
    // shape of this distribution decides whether the fail-open is a small
    // population problem with a targeted fix or a systemic one.
    std::map<std::string, long long> failOpenByIdentity;
    std::map<std::string, long long> verifiedByIdentity;
    // SEEN inline as a reference identity, regardless of whether its signature
    // was ever verified. Kept SEPARATE from verifiedByIdentity: conflating them
    // made two identities that never verified once report "(+82 verified -
    // MIXED)", because the census pass incremented the same map the enforcement
    // pass owns. Caught by re-running a prior measurement on a new base and
    // diffing the output rather than only reading the headline number.
    std::map<std::string, long long> seenByIdentity;
    // Identities DERIVED from on-chain REGISTRATION blocks, height of first
    // registration. A registration blob carries a PUBKEY, not an identity, so
    // the identity must be derived exactly as the node does — via the
    // production DFMP::DeriveIdentityFromMIK, not a reimplementation.
    std::map<std::string, int> registeredIdentities;
    // CONTROL for that derivation, and it costs nothing: a reference blob
    // carries its identity INLINE. If a derived registration identity also
    // appears as an inline reference identity, the derivation is confirmed
    // against an independent source in the same data. Without at least one
    // such match, a "not registered" answer is unpublishable — it would be
    // indistinguishable from a derivation that is simply wrong.
    long long derivationCrossChecks = 0;
    bool      regControl   = false;
    bool      refControl   = false;
    bool      regProbe     = false;
    bool      refProbe     = false;
    int       regProbeH    = -1;
    int       refProbeH    = -1;
    // ...and the LAST passing block of each type. A control on one sample
    // certifies that sample's height, not the range: measured 2026-09-05, the
    // reference-MIK arm verifies signatures at low heights and FAILS OPEN at
    // h83,000 on the same data with the same identity DB. Sampling only the
    // first passing block would print "reference arm PROVEN LIVE" for a range
    // in which most reference blocks were never actually checked.
    bool      regControlHi = false;
    bool      refControlHi = false;
    int       regProbeHiH  = -1;
    int       refProbeHiH  = -1;
    long long scanned      = 0;
    long long vdfBlocks    = 0;
    long long unreadable   = 0;
    int       tipHeight    = -1;
    int       walkedLow    = -1;
    std::vector<Failure> failures;
};

// Flip one byte INSIDE the Dilithium signature of the coinbase MIK blob,
// leaving every length and structure field intact.
//
// Deliberate and load-bearing. Corrupting arbitrary coinbase bytes would make
// the checker reject at PARSE time, and a control that fires on a parse failure
// proves only that the parser ran. The entire purpose of this control is to
// detect the fail-open branch that returns true BEFORE any signature is
// examined, so the mutation must reach the signature and nothing else.
//
//   registration: [0xDF][0x01][pubkey 1952][signature 3309]
//   reference:    [0xDF][0x02][identity  20][signature 3309]
// ===========================================================================
// THE ONLY MIK LOCATOR. It deserializes the coinbase and calls the PRODUCTION
// parser, DFMP::ParseMIKFromScriptSig — the same function every consensus
// consumer and both identity-DB population sites use.
//
// ⚠️ WHY THIS REPLACED THREE HAND-ROLLED SCANNERS. They raw-scanned block.vtx
// from byte 0 for [0xDF][0x01|0x02]. Production does NOT: mik.cpp:365-373 skips
// the BIP34 height push first. That push is LITTLE-ENDIAN, so at heights whose
// encoding contains DF 01 / DF 02 the scan matched HEIGHT BYTES instead of the
// MIK blob. MEASURED: heights 122,624..122,879 reported registration 256 /
// reference 0 — all 256 phantom — against a control band's 0 / 256. Worse than
// noise: the phantom made the scanner early-out and MISS the real blob, so the
// census UNDER-reported real registrations at up to 514 heights, on the run
// that answered a release-critical question.
//
// The derivation control could not catch it: it validates the HASH against an
// independent source, and the defect was in the LOCATOR upstream of the hash.
// Two locators for one logical fact is the whole bug; there is now one.
// ===========================================================================
struct MikView {
    bool        ok        = false;
    // A coinbase that could not be deserialized is NOT the same fact as a
    // coinbase carrying no MIK blob, and binning both as "none" hides a
    // false-negative path for the one sentence this tool exists to produce.
    bool        deserializeFailed = false;
    int         type      = -1;     // MIK_TYPE_REGISTRATION / _REFERENCE
    std::string identity;           // production-derived, for BOTH types
    bool        haveSigOffset = false;
    size_t      sigOffsetInVtx = 0; // first byte of the Dilithium signature
};

MikView ParseMik(const CBlock& block)
{
    MikView v;
    CBlockValidator validator;
    std::vector<CTransactionRef> txs;
    std::string err;
    if (!validator.DeserializeBlockTransactions(block, txs, err)) { v.deserializeFailed = true; return v; }
    if (txs.empty() || txs[0]->vin.empty()) { v.deserializeFailed = true; return v; }
    const std::vector<uint8_t>& ss = txs[0]->vin[0].scriptSig;

    DFMP::CMIKScriptData d;
    if (!DFMP::ParseMIKFromScriptSig(ss, d)) return v;
    if (d.identity.IsNull()) return v;

    v.ok       = true;
    v.type     = d.isRegistration ? DFMP::MIK_TYPE_REGISTRATION : DFMP::MIK_TYPE_REFERENCE;
    v.identity = d.identity.GetHex();

    // Offset of the signature, for the mutation control only. Re-derived with
    // production's OWN rule (skip the height push, then find the marker), then
    // mapped into block.vtx by locating the scriptSig itself.
    size_t pos = 0;
    if (!ss.empty()) {
        const uint8_t heightLen = ss[0];
        if (heightLen >= 1 && heightLen <= 4 && ss.size() > heightLen) pos = 1 + heightLen;
    }
    for (size_t i = pos; i + 1 < ss.size(); ++i) {
        if (ss[i] != DFMP::MIK_MARKER) continue;
        const uint8_t t = ss[i + 1];
        if (t != DFMP::MIK_TYPE_REGISTRATION && t != DFMP::MIK_TYPE_REFERENCE) continue;
        const size_t body     = (t == DFMP::MIK_TYPE_REGISTRATION) ? DFMP::MIK_PUBKEY_SIZE : 20;
        const size_t sigInSs  = i + 2 + body;
        if (sigInSs + DFMP::MIK_SIGNATURE_SIZE > ss.size()) break;
        auto it = std::search(block.vtx.begin(), block.vtx.end(), ss.begin(), ss.end());
        if (it == block.vtx.end()) break;
        v.sigOffsetInVtx = static_cast<size_t>(it - block.vtx.begin()) + sigInSs;
        v.haveSigOffset  = (v.sigOffsetInVtx + DFMP::MIK_SIGNATURE_SIZE <= block.vtx.size());
        break;
    }
    return v;
}

// Read-only: the 20-byte identity of a REFERENCE MIK blob, as hex. Registration
// blobs carry a pubkey rather than a stored identity, and they verify inline,
// so the fail-open population is reference-type by construction.

// Read-only: the identity of a REGISTRATION MIK blob, derived from its pubkey
// by the production function the node itself uses. Empty if not a registration.

// Read-only: which MIK blob, if any, does this coinbase carry?

bool ForgeMIKSignatureBytes(CBlock& block, int* outType)
{
    {
        const MikView v = ParseMik(block);
        if (v.ok && v.haveSigOffset) {
            block.vtx[v.sigOffsetInVtx + 100] ^= 0xFF;
            if (outType) *outType = v.type;
            return true;
        }
        if (v.ok) return false;   // parsed, but the signature could not be located
    }
    return false;
}


// The one scan path. --selftest drives THIS function, not a copy, so a passing
// self-test is evidence about real runs.
ScanResult ScanChain(const std::string& blocksDir, int fromHeight, int toHeight,
                     bool verbose, const Ctx& ctx)
{
    ScanResult res;

    CBlockchainDB db;
    if (!db.Open(blocksDir, /*create_if_missing=*/false)) {
        std::cerr << "ERROR: could not open the block database at " << blocksDir << "\n"
                  << "       (never created here — point this at an existing blocks/ dir,\n"
                  << "        and stop any node using it: leveldb holds an exclusive lock)\n";
        return res;
    }
    res.opened = true;

    uint256 tipHash;
    if (!db.ReadBestBlock(tipHash)) {
        std::cerr << "ERROR: no best-block record; this database has no chain to replay\n";
        return res;
    }

    // Walk the CANONICAL chain back from the tip. The database also holds
    // orphans and stale branch blocks whose heights are not chain positions.
    std::vector<std::pair<int, uint256>> chain;
    bool brokeEarly = false;
    {
        uint256 cursor = tipHash;
        while (!cursor.IsNull()) {
            CBlockIndex idx;
            if (!db.ReadBlockIndex(cursor, idx)) { brokeEarly = true; break; }
            chain.emplace_back(idx.nHeight, cursor);
            if (idx.nHeight == 0) break;
            cursor = idx.header.hashPrevBlock;
        }
    }
    if (chain.empty()) { std::cerr << "ERROR: could not read a single block index\n"; return res; }
    std::reverse(chain.begin(), chain.end());

    res.tipHeight = chain.back().first;
    res.walkedLow = chain.front().first;

    // ASSERT completeness rather than printing two numbers and hoping a human
    // compares them. A silent mid-chain break loses the OLDEST blocks, so a
    // truncated walk can otherwise still look clean.
    res.walkComplete = (!brokeEarly && res.walkedLow == 0 &&
                        static_cast<long long>(chain.size()) ==
                        static_cast<long long>(res.tipHeight) + 1);

    // Bind the network to the data.
    res.genesisMatch = ctx.checkGenesis ? (chain.front().second == Genesis::GetGenesisHash())
                                        : true;

    if (toHeight < 0 || toHeight > res.tipHeight) toHeight = res.tipHeight;

    std::cout << "chain walked       heights " << res.walkedLow << ".." << res.tipHeight
              << " (" << chain.size() << " blocks)"
              << (res.walkComplete ? "  COMPLETE" : "  INCOMPLETE") << "\n";
    if (ctx.checkGenesis)
        std::cout << "genesis matches    "
                  << (res.genesisMatch ? "YES" : "NO — wrong --network or wrong data") << "\n";
    std::cout << "vdfIterations      " << Dilithion::g_chainParams->vdfIterations
              << "   (from --network " << ctx.network << ")\n"
              << "identity DB        " << (ctx.identityDbOpen
                    ? "OPEN — MIK signatures really verified"
                    : "ABSENT — MIK checker FAILS OPEN on reference blocks") << "\n";

    if (fromHeight > toHeight) {
        std::cout << "\nEMPTY RANGE: --from " << fromHeight << " is above the last height "
                  << toHeight << ". Nothing was checked.\n";
        return res;
    }
    std::cout << "range checked      " << fromHeight << ".." << toHeight
              << "   (gate FORCED OPEN: 'would this pass', not 'does it today')\n\n";

    uint256 probeHash, regProbeHash, refProbeHash, regProbeHiHash, refProbeHiHash;

    for (const auto& entry : chain) {
        const int h = entry.first;
        if (h < fromHeight || h > toHeight) continue;
        if (h == 0) continue;   // genesis exempt by construction (see header)

        CBlock block;
        if (!db.ReadBlock(entry.second, block)) {
            ++res.unreadable;
            // NOT a consensus failure — a local storage fault. Deliberately
            // kept out of `failures` so it can never drive the fork-height
            // number: attributing a disk fault to consensus is the wrong
            // answer on the one sentence this tool exists to produce.
            if (verbose) std::cout << "  UNREADABLE h=" << h << "\n";
            continue;
        }
        ++res.scanned;
        if (!block.IsVDFBlock()) continue;
        ++res.vdfBlocks;

        {
            const MikView v = ParseMik(block);
            if (!v.ok) {
                ++res.noMikBlocks;
                if (v.deserializeFailed) ++res.coinbaseUnparsed;
            } else if (v.type == DFMP::MIK_TYPE_REGISTRATION) {
                ++res.regBlocks;
                if (res.registeredIdentities.find(v.identity) == res.registeredIdentities.end())
                    res.registeredIdentities[v.identity] = h;
            } else {
                ++res.refBlocks;
                ++res.seenByIdentity[v.identity];
            }
        }
        if (ctx.censusOnly) {
            if (res.scanned % 25000 == 0) std::cout << "  ... " << res.scanned << " blocks\n";
            continue;
        }

        std::string e1;
        const ReplayOutcome rProof = ReplayProof(block, h, block.hashPrevBlock, e1);
        const bool okProof = (rProof == ReplayOutcome::Pass);
        if (rProof == ReplayOutcome::Unavailable)
            res.failures.push_back({h, "vdf-proof-UNEVALUATED", e1});
        if (!okProof) {
            res.failures.push_back({h, "vdf-proof", e1});
            if (verbose) std::cout << "  FAIL h=" << h << " vdf-proof: " << e1 << "\n";
        }
        std::string e2;
        const ReplayOutcome rMik = ReplayMik(block, h, e2);
        const bool okMik = (rMik == ReplayOutcome::Pass);
        if (rMik == ReplayOutcome::Unavailable)
            res.failures.push_back({h, "mik-signature-UNEVALUATED", e2});
        if (!okMik) {
            res.failures.push_back({h, "mik-signature", e2});
            if (verbose) std::cout << "  FAIL h=" << h << " mik-signature: " << e2 << "\n";
        }

        // Per-block enforcement probe, on blocks that passed the MIK check.
        //
        // Identity attribution here goes through ParseMik (the PRODUCTION
        // parser) like everything else. It previously used the raw-scanning
        // ReferenceIdentityHex, so while --census-only runs were clean after
        // the locator fix, VERIFYING runs still attributed fail-open counts to
        // identities read at a possibly wrong offset — and that is the map the
        // "two identities" finding is built from. Registration recording was
        // also duplicated in here; the census pass above is the single writer.
        if (okMik) {
            CBlock probe = block;
            int pt = -1;
            if (ForgeMIKSignatureBytes(probe, &pt)) {
                std::string ep;
                const bool failOpen = (ReplayMik(probe, h, ep) == ReplayOutcome::Pass);
                if (failOpen) ++res.mikFailOpen; else ++res.mikEnforced;
                const MikView mv = ParseMik(block);
                if (mv.ok && mv.type == DFMP::MIK_TYPE_REFERENCE) {
                    if (failOpen) ++res.failOpenByIdentity[mv.identity];
                    else          ++res.verifiedByIdentity[mv.identity];
                }
            } else {
                // MEDIUM-4: the probe could not be APPLIED to this block, so
                // its enforcement status is UNMEASURED. Counted separately so
                // "measured per block, not sampled" stays true of the numbers
                // that are reported, rather than silently covering blocks the
                // probe never reached.
                ++res.mikProbeUnapplied;
            }
        }

        // Blob classification happens ONCE, in the census pass above. It used to
        // be repeated here, double-counting every category on a verifying run.
        const int mt = ParseMik(block).type;

        // THE PROBE MUST BE A BLOCK THAT PASSED BOTH CHECKS — and we keep one
        // per MIK type, because the two types take different branches.
        if (okProof && okMik) {
            if (!res.haveProbe) {
                res.haveProbe = true; probeHash = entry.second; res.probeHeight = h;
            }
            if (mt == DFMP::MIK_TYPE_REGISTRATION) {
                if (!res.regProbe) { res.regProbe = true; regProbeHash = entry.second; res.regProbeH = h; }
                regProbeHiHash = entry.second; res.regProbeHiH = h;   // keep overwriting: ends up last
            }
            if (mt == DFMP::MIK_TYPE_REFERENCE) {
                if (!res.refProbe) { res.refProbe = true; refProbeHash = entry.second; res.refProbeH = h; }
                refProbeHiHash = entry.second; res.refProbeHiH = h;
            }
        }

        if (res.scanned % 10000 == 0) std::cout << "  ... " << res.scanned << " blocks\n";
    }

    // TWO INDEPENDENT MUTATION CONTROLS, one per checker, both on a block known
    // to pass clean. Each proves its own checker was live on this data.
    if (res.haveProbe) {
        CBlock clean;
        if (db.ReadBlock(probeHash, clean)) {
            std::string e;
            const bool cleanProof = ReplayProof(clean, res.probeHeight, clean.hashPrevBlock, e) == ReplayOutcome::Pass;
            std::string e2;
            const bool cleanMik   = ReplayMik(clean, res.probeHeight, e2) == ReplayOutcome::Pass;

            CBlock mp = clean;
            mp.vdfOutput.data[0] ^= 0x01;
            std::string e3;
            res.proofControl = cleanProof &&
                               ReplayProof(mp, res.probeHeight, mp.hashPrevBlock, e3) != ReplayOutcome::Pass;

            CBlock mm = clean;
            if (cleanMik && ForgeMIKSignatureBytes(mm, &res.probeMikType)) {
                res.mikMutApplied = true;
                std::string e4;
                res.mikControl = ReplayMik(mm, res.probeHeight, e4) != ReplayOutcome::Pass;
            }
        }
        // One control per MIK type actually present in the range.
        auto runTypeControl = [&](const uint256& hash, int height, bool& out) {
            CBlock c;
            if (!db.ReadBlock(hash, c)) return;
            std::string ea;
            if (ReplayMik(c, height, ea) != ReplayOutcome::Pass) return;   // must pass clean
            int t = -1;
            CBlock m = c;
            if (!ForgeMIKSignatureBytes(m, &t)) return;
            std::string eb;
            // Only a genuine REJECT means the control FIRED. STATE_UNAVAILABLE is
            // 'could not evaluate' and must never be scored as enforcement.
            out = (ReplayMik(m, height, eb) == ReplayOutcome::Reject);
        };
        if (res.regProbe) runTypeControl(regProbeHash, res.regProbeH, res.regControl);
        if (res.refProbe) runTypeControl(refProbeHash, res.refProbeH, res.refControl);
        if (res.regProbeHiH >= 0) runTypeControl(regProbeHiHash, res.regProbeHiH, res.regControlHi);
        if (res.refProbeHiH >= 0) runTypeControl(refProbeHiHash, res.refProbeHiH, res.refControlHi);
        {
        }
    }
    // Computed HERE, inside ScanChain, because this is where the data lives.
    // It used to be computed in main() -- so every other consumer of a
    // ScanResult, the self-test included, received an unpopulated field and the
    // coverage gate then refused on a fixture that was actually fine. Same
    // class as the toHeight clamp: a value normalised in one caller is not
    // normalised for anyone else. The self-test found this the moment the gate
    // became reachable from it.
    for (const auto& kv : res.registeredIdentities)
        if (res.seenByIdentity.count(kv.first) || res.verifiedByIdentity.count(kv.first)
            || res.failOpenByIdentity.count(kv.first))
            ++res.derivationCrossChecks;

    return res;
}

// The coverage gate, as a FUNCTION so it is reachable from the self-test.
//
// It previously existed only inline in main(), which meant the one piece of
// logic standing between a partial run and a published consensus claim was the
// single piece the binary's own self-check could not execute -- the
// "verify the verifier" hole in its purest form. Not theoretical: a regression
// in exactly this gate (an input read above where it was computed, making every
// full run refuse) was caught by eye in a transcript, not by a test.
std::vector<std::string> ComputeCensusBlockers(const ScanResult& r, const Ctx& ctx,
                                               int fromHeight, int toHeight)
{
    std::vector<std::string> b;
    if (!r.walkComplete)  b.push_back("the chain walk was INCOMPLETE");
    if (r.unreadable > 0) b.push_back(std::to_string(r.unreadable)
                              + " block bodies were unreadable, so some blobs were never parsed");
    if (fromHeight > 1)   b.push_back("--from " + std::to_string(fromHeight)
                              + " skipped heights 1.." + std::to_string(fromHeight - 1));
    if (toHeight >= 0 && toHeight < r.tipHeight)
                          b.push_back("--to " + std::to_string(toHeight)
                              + " stopped short of the tip " + std::to_string(r.tipHeight));
    if (r.derivationCrossChecks == 0)
                          b.push_back("the derivation control did not confirm");
    if (r.scanned != r.vdfBlocks)
                          b.push_back("only " + std::to_string(r.vdfBlocks) + " of "
                              + std::to_string(r.scanned) + " blocks read were VDF blocks, and the census "
                                "skips non-VDF blocks while the node's identity-DB writers do not");
    if (!r.genesisMatch)  b.push_back("genesis does NOT match --network " + ctx.network
                              + " -- this datadir is a different chain than the one named");
    if (r.coinbaseUnparsed > 0)
                          b.push_back(std::to_string(r.coinbaseUnparsed)
                              + " coinbases could not be deserialized, so any blob in them was never seen");
    return b;
}

// Is a lookup key one this census could ever have stored? Identity::GetHex()
// emits exactly 40 lowercase hex characters.
bool IsWellFormedIdentity(const std::string& want)
{
    if (want.size() != 40) return false;
    for (char c : want)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

enum class LookupVerdict { Registered, NotRegistered, NotAnswerable };

LookupVerdict EvaluateLookup(const ScanResult& r, const Ctx& ctx, const std::string& want,
                             int fromHeight, int toHeight)
{
    if (r.registeredIdentities.count(want)) return LookupVerdict::Registered;
    std::vector<std::string> b = ComputeCensusBlockers(r, ctx, fromHeight, toHeight);
    if (!IsWellFormedIdentity(want)) b.push_back("malformed key");
    return b.empty() ? LookupVerdict::NotRegistered : LookupVerdict::NotAnswerable;
}

// ---------------------------------------------------------------------------
// SELF-TEST
// ---------------------------------------------------------------------------

// registration = true emits [0xDF][0x01][pubkey][sig]; false emits the
// REFERENCE form [0xDF][0x02][identity][sig].
//
// The fixture used to build every block as a registration, which made it
// unrepresentative in the one dimension that matters: a real chain is
// overwhelmingly reference blocks (measured 464 registration to 254,562
// reference on DilV). Worse, with no reference blob the derivation
// cross-check can never confirm, so the coverage gate always refused and the
// full-coverage negative -- the exact path the published conclusion travels --
// was untestable. The self-test caught this on its first run after the gate
// became reachable.
CBlock BuildSignedVDFBlock(const uint256& prevHash, int height,
                           DFMP::CMiningIdentityKey& mik, uint64_t iterations,
                           bool registration = true)
{
    CBlock block;
    block.nVersion      = CBlockHeader::VDF_VERSION;
    block.hashPrevBlock = prevHash;
    block.nBits         = 0x1d00ffff;
    block.nTime         = 1700000000u + static_cast<uint32_t>(height);
    block.nNonce        = 0;

    std::array<uint8_t, 20> minerAddr{};
    std::memcpy(minerAddr.data(), mik.identity.data, 20);

    auto challenge = ComputeVDFChallenge(prevHash, height, minerAddr);
    vdf::VDFConfig cfg;
    cfg.target_iterations = iterations;
    vdf::VDFResult result = vdf::compute(challenge, iterations, cfg);

    std::memcpy(block.vdfOutput.data, result.output.data(), 32);
    block.vdfProofHash = CoinbaseVDF::ComputeProofHash(result.proof);

    std::vector<uint8_t> mikSig;
    if (!mik.Sign(prevHash, height, block.nTime, mikSig)) { block.vtx.clear(); return block; }
    std::vector<uint8_t> mikScriptData;
    if (registration) DFMP::BuildMIKScriptSigRegistration(mik.pubkey, mikSig, mikScriptData);
    else              DFMP::BuildMIKScriptSigReference(mik.identity, mikSig, mikScriptData);

    std::vector<uint8_t> vtx;
    vtx.push_back(1);
    int32_t txVersion = 1;
    vtx.insert(vtx.end(), reinterpret_cast<uint8_t*>(&txVersion), reinterpret_cast<uint8_t*>(&txVersion) + 4);
    vtx.push_back(1);
    for (int i = 0; i < 32; ++i) vtx.push_back(0);
    uint32_t coinbaseIndex = 0xFFFFFFFF;
    vtx.insert(vtx.end(), reinterpret_cast<uint8_t*>(&coinbaseIndex), reinterpret_cast<uint8_t*>(&coinbaseIndex) + 4);

    std::vector<uint8_t> scriptSig;
    scriptSig.push_back(0x03);
    uint32_t h = static_cast<uint32_t>(height);
    scriptSig.push_back(static_cast<uint8_t>(h & 0xFF));
    scriptSig.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    scriptSig.push_back(static_cast<uint8_t>((h >> 16) & 0xFF));
    scriptSig.insert(scriptSig.end(), mikScriptData.begin(), mikScriptData.end());
    CTxIn tempIn;
    tempIn.scriptSig = scriptSig;
    CoinbaseVDF::EmbedProof(tempIn, result.proof);
    scriptSig = tempIn.scriptSig;

    if (scriptSig.size() < 253) {
        vtx.push_back(static_cast<uint8_t>(scriptSig.size()));
    } else {
        vtx.push_back(253);
        uint16_t len16 = static_cast<uint16_t>(scriptSig.size());
        vtx.push_back(static_cast<uint8_t>(len16 & 0xFF));
        vtx.push_back(static_cast<uint8_t>((len16 >> 8) & 0xFF));
    }
    vtx.insert(vtx.end(), scriptSig.begin(), scriptSig.end());

    uint32_t seq = 0xFFFFFFFF;
    vtx.insert(vtx.end(), reinterpret_cast<uint8_t*>(&seq), reinterpret_cast<uint8_t*>(&seq) + 4);
    vtx.push_back(1);
    uint64_t value = 50ULL * 100000000ULL;
    vtx.insert(vtx.end(), reinterpret_cast<uint8_t*>(&value), reinterpret_cast<uint8_t*>(&value) + 8);
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), minerAddr.begin(), minerAddr.end());
    spk.push_back(0x88); spk.push_back(0xac);
    vtx.push_back(static_cast<uint8_t>(spk.size()));
    vtx.insert(vtx.end(), spk.begin(), spk.end());
    uint32_t locktime = 0;
    vtx.insert(vtx.end(), reinterpret_cast<uint8_t*>(&locktime), reinterpret_cast<uint8_t*>(&locktime) + 4);

    block.vtx = vtx;
    SHA3_256(vtx.data() + 1, vtx.size() - 1, block.hashMerkleRoot.data);
    return block;
}

int RunSelfTest()
{
    const uint64_t iters     = 1000;
    const int      kChainLen = 8;
    const int      kForgedAt = 5;

    std::cout << "vdf-history-check SELF-TEST\n===========================\n"
              << "Building a " << kChainLen << "-block VDF chain with real proofs and real MIK\n"
              << "signatures, planting ONE forged proof at height " << kForgedAt << ", then scanning it\n"
              << "with the SAME ScanChain() a real run uses.\n\n";

    // The fixture must be built at the iteration count the checker verifies
    // against. A REAL run must NOT do this: there the shipped count is the
    // authority, being what the chain was mined against. The first version of
    // this self-test omitted it and reported 6 failures instead of 1 — the
    // self-test catching its own fixture rather than the code.
    Dilithion::g_chainParams->vdfIterations = iters;

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cerr << "SELF-TEST ERROR: MIK generate failed\n"; return 2; }

    std::ostringstream oss;
    oss << "dilithion-vdf-history-selftest-"
        << static_cast<unsigned long long>(std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::path dir = std::filesystem::temp_directory_path() / oss.str();
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    bool built = true;
    {
        CBlockchainDB db;
        if (!db.Open(dir.string(), true)) {
            std::cerr << "SELF-TEST ERROR: could not create a temp database\n";
            std::filesystem::remove_all(dir, ec); return 2;
        }
        uint256 prev, tip;
        for (int h = 0; h < kChainLen && built; ++h) {
            // h==1 registers the identity; every later block REFERENCES it, so
            // the derivation cross-check has an independent inline source to
            // confirm against -- mirroring a real chain's shape.
            CBlock b = BuildSignedVDFBlock(prev, h, mik, iters, /*registration=*/(h <= 1));
            if (b.vtx.empty()) { built = false; break; }
            if (h == kForgedAt) b.vdfOutput.data[0] ^= 0x01;
            uint256 hash = b.GetHash();
            CBlockIndex idx;
            idx.header = b; idx.nHeight = h; idx.nTime = b.nTime;
            idx.nBits = b.nBits; idx.nVersion = b.nVersion; idx.phashBlock = hash;
            if (!db.WriteBlock(hash, b) || !db.WriteBlockIndex(hash, idx)) { built = false; break; }
            prev = hash; tip = hash;
        }
        if (built) db.WriteBestBlock(tip);
        db.Close();
    }
    if (!built) { std::cerr << "SELF-TEST ERROR: fixture build failed\n";
                  std::filesystem::remove_all(dir, ec); return 2; }

    Ctx ctx;
    ctx.network        = "selftest-fixture";
    ctx.identityDbOpen = false;
    ctx.checkGenesis   = false;   // synthetic fixture has its own genesis

    ScanResult r = ScanChain(dir.string(), 1, -1, /*verbose=*/false, ctx);

    std::cout << "\n--- SELF-TEST VERDICT ---\n";
    bool ok = true;
    auto require = [&](bool cond, const std::string& what) {
        std::cout << (cond ? "  PASS  " : "  FAIL  ") << what << "\n";
        if (!cond) ok = false;
    };

    require(r.opened,       "the fixture database opened and a chain was walked");
    require(r.walkComplete, "the walk was ASSERTED complete (contiguous genesis..tip)");
    require(r.vdfBlocks == kChainLen - 1,
            "every non-genesis block was recognised as a VDF block");
    require(r.proofControl, "the PROOF control fired on a block that passed CLEAN");
    require(r.mikControl,   "the MIK control fired on a block that passed CLEAN");
    require(r.failures.size() == 1, "exactly ONE failure was reported");
    require(!r.failures.empty() && r.failures[0].height == kForgedAt,
            "the failure is at the planted height " + std::to_string(kForgedAt));

    // ---- THE COVERAGE GATE, which nothing used to exercise ----------------
    //
    // Every assertion above is about DETECTION. None of them touches the gate
    // that decides whether a registration verdict may be published at all --
    // the single piece of logic standing between a partial run and a consensus
    // claim, and until now the one piece the self-test could not reach. A
    // regression inside it was caught by a human noticing two contradictory
    // lines in a transcript; that is not a control.
    //
    // The fixture builds every block as a REGISTRATION under one identity, so
    // the census must see exactly one, and it is a known-present key.
    require(r.registeredIdentities.size() == 1,
            "the census derived exactly ONE registration identity from the fixture");
    require(r.derivationCrossChecks > 0,
            "the derivation control CONFIRMS on the fixture (registration + reference present)");
    require(r.refBlocks > 0 && r.regBlocks > 0,
            "the fixture contains BOTH registration and reference blobs, like a real chain");

    const std::string presentKey = r.registeredIdentities.empty()
                                     ? std::string() : r.registeredIdentities.begin()->first;
    const std::string absentKey  = "ffffffffffffffffffffffffffffffffffffffff";  // valid shape, not present
    const std::string shortKey   = "0bd43004";                                   // the abbreviated form

    // Full coverage (from=1, to=tip): a present key RESOLVES, an absent
    // well-formed key answers NEGATIVE, a malformed key is REFUSED.
    require(!presentKey.empty() &&
            EvaluateLookup(r, ctx, presentKey, 1, -1) == LookupVerdict::Registered,
            "a REGISTERED identity resolves under full coverage");
    require(EvaluateLookup(r, ctx, absentKey, 1, -1) == LookupVerdict::NotRegistered,
            "an absent well-formed key answers NOT REGISTERED under full coverage");
    require(EvaluateLookup(r, ctx, shortKey, 1, -1) == LookupVerdict::NotAnswerable,
            "a truncated key is REFUSED, not answered absent");

    // Partial coverage must REFUSE the negative -- this is the whole point of
    // the gate, and it is the assertion that would have failed when the gate
    // was reading an input computed below it.
    require(EvaluateLookup(r, ctx, absentKey, 2, -1) == LookupVerdict::NotAnswerable,
            "a negative is REFUSED when --from skipped part of the chain");

    // ...but a POSITIVE stays answerable under partial coverage: finding a
    // registration is evidence regardless of what else was skipped.
    require(!presentKey.empty() &&
            EvaluateLookup(r, ctx, presentKey, 2, -1) == LookupVerdict::Registered,
            "a POSITIVE still resolves under partial coverage");

    if (r.failures.size() != 1) {
        std::cout << "\n  reported failures:\n";
        for (const auto& f : r.failures)
            std::cout << "    h=" << f.height << "  " << f.what << "  " << f.detail << "\n";
    }

    std::cout << (ok
        ? "\nSELF-TEST PASSED — forged proofs are detected, BOTH checkers are proven\n"
          "live by independent controls on a clean-passing block, and the tool\n"
          "asserts its own chain walk was complete.\n"
        : "\n⛔ SELF-TEST FAILED — do NOT trust this binary's output.\n");

    std::filesystem::remove_all(dir, ec);
    return ok ? 0 : 1;
}

}  // namespace

int main(int argc, char* argv[])
{
    std::string datadir, blocksdir, identitydb;
    std::vector<std::string> findIds;   // identities to look up in the registration census
    Ctx  ctx;
    int  fromHeight = 1, toHeight = -1;   // genesis exempt by default
    bool verbose = false, selftest = false;

    try {
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            auto next = [&](const char* what) -> std::string {
                if (i + 1 >= argc) { std::cerr << "ERROR: " << what << " needs a value\n"; std::exit(2); }
                return argv[++i];
            };
                    if      (a == "--datadir")    datadir     = next("--datadir");
            else if (a == "--blocksdir")  blocksdir   = next("--blocksdir");
            else if (a == "--identitydb") identitydb  = next("--identitydb");
            else if (a == "--network")    ctx.network = next("--network");
            else if (a == "--from")       fromHeight  = std::stoi(next("--from"));
            else if (a == "--to")         toHeight    = std::stoi(next("--to"));
            else if (a == "--verbose")    verbose     = true;
            else if (a == "--selftest")   selftest    = true;
            else if (a == "--census-only") ctx.censusOnly = true;
            else if (a == "--find")       findIds.push_back(next("--find"));
            else if (a == "--help" || a == "-h") { Usage(); return 0; }
            else { std::cerr << "ERROR: unknown argument " << a << "\n\n"; Usage(); return 2; }
        }
    } catch (const std::exception& e) {
        std::cerr << "ERROR: bad numeric argument (" << e.what() << ")\n";
        return 2;
    }

    if (selftest && (!datadir.empty() || !blocksdir.empty())) {
        std::cerr << "ERROR: --selftest exercises a synthetic fixture and ignores your data.\n"
                     "       Refusing to run it alongside --datadir/--blocksdir, because exit 0\n"
                     "       would then mean 'the binary self-checked', not 'the chain is clean'.\n";
        return 2;
    }
    if (!selftest && datadir.empty() && blocksdir.empty()) { Usage(); return 2; }
    if (!InstallParams(ctx.network)) {
        if (!selftest) { std::cerr << "ERROR: unknown --network " << ctx.network << "\n"; return 2; }
        InstallParams("dilv");
    }
    if (!vdf::init()) { std::cerr << "ERROR: failed to initialise the VDF library\n"; return 2; }

    if (selftest) { const int rc = RunSelfTest(); vdf::shutdown(); return rc; }

    if (blocksdir.empty()) blocksdir = datadir + "/blocks";

    // Open the identity DB if we can. Without it CheckVDFBlockMIKSignature
    // fail-opens on every reference-MIK block, and that half of the answer is
    // worthless — so the tool reports it UNMEASURED rather than passing.
    const std::string idPath = !identitydb.empty() ? identitydb : datadir;
    if (!idPath.empty()) {
        ctx.identityDbOpen = DFMP::InitializeDFMP(idPath) && DFMP::g_identityDb != nullptr;
    }

    std::cout << "network            " << ctx.network << "\n"
              << "blocks             " << blocksdir << "\n";

    ScanResult r = ScanChain(blocksdir, fromHeight, toHeight, verbose, ctx);
    if (!r.opened) { vdf::shutdown(); return 2; }

    // ⚠️ ScanChain clamps toHeight on its OWN BY-VALUE PARAMETER, so main's copy
    // never saw it. Every later read here used the raw argument. With
    // `--to 999999` on a 255k chain, scanTop became 999999, `recent` went false,
    // and the tool took the OLD-REGIME branch — handing an operator a fork-height
    // FLOOR in precisely the case where it is supposed to refuse to offer one.
    // That is the inversion the no-bare-floor rule exists to prevent, re-entering
    // through a different door.
    //
    // Rule this cost us: when a callee normalises a by-value parameter, the
    // caller's copy stays un-normalised, and the clamp is invisible across the
    // call boundary.
    if (toHeight < 0 || toHeight > r.tipHeight) toHeight = r.tipHeight;

    std::cout << "\n---------------------------------------------------------------\n"
              << "blocks read        " << r.scanned << "\n"
              << "VDF blocks checked " << r.vdfBlocks << "\n"
              << "unreadable bodies  " << r.unreadable << "   (storage faults, NOT consensus failures)\n"
              << "failure entries    " << r.failures.size()
              << "   (a block failing both checks contributes two)\n"
              << "proof control      " << (r.proofControl ? "FIRED" : "DID NOT FIRE") << "\n"
              << "probe UNAPPLIED     " << r.mikProbeUnapplied
              << "   (blocks whose signature probe could not be applied -> enforcement UNMEASURED for them)\n"
              << "coinbase unparsed  " << r.coinbaseUnparsed << "\n"
              << "MIK control        " << (r.mikControl ? "FIRED"
                    : (r.mikMutApplied ? "DID NOT FIRE (mutation WAS applied)"
                                       : "NOT APPLIED (no MIK blob located in the probe)")) << "\n"
              << "probe block        height " << r.probeHeight << ", MIK type "
              << (r.probeMikType == 0x01 ? "REGISTRATION"
                 : r.probeMikType == 0x02 ? "REFERENCE" : "none located") << "\n"
              << "MIK ENFORCEMENT    " << r.mikEnforced << " blocks really verified | "
              << r.mikFailOpen << " FAIL OPEN (signature never examined)";
    if (r.mikEnforced + r.mikFailOpen > 0)
        std::cout << "  = " << (100.0 * r.mikFailOpen / (r.mikEnforced + r.mikFailOpen))
                  << "% unenforced";
    std::cout << "\n"
              << "MIK blob census    registration " << r.regBlocks
              << " | reference " << r.refBlocks
              << " | none " << r.noMikBlocks << "\n"
              << "  registration arm low h" << r.regProbeH << " "
                    << (r.regBlocks == 0 ? "n/a" : r.regControl ? "LIVE" : "NOT LIVE")
                    << "   high h" << r.regProbeHiH << " "
                    << (r.regBlocks == 0 ? "n/a" : r.regControlHi ? "LIVE" : "NOT LIVE") << "\n"
              << "  reference arm    low h" << r.refProbeH << " "
                    << (r.refBlocks == 0 ? "n/a" : r.refControl ? "LIVE" : "NOT LIVE")
                    << "   high h" << r.refProbeHiH << " "
                    << (r.refBlocks == 0 ? "n/a" : r.refControlHi ? "LIVE" : "NOT LIVE") << "\n";

    // Every reason the run cannot be trusted, reported together rather than one
    // at a time, so an operator sees the whole picture in a single pass.
    std::vector<std::string> untrusted;
    if (!r.walkComplete)
        untrusted.push_back("the chain walk was INCOMPLETE — heights " + std::to_string(r.walkedLow)
            + ".." + std::to_string(r.tipHeight) + " is not a contiguous genesis..tip span, so blocks exist that were never scanned");
    if (!r.genesisMatch)
        untrusted.push_back("genesis does NOT match --network " + ctx.network
            + " — wrong network or wrong data; every block would fail for that reason alone");
    if (r.vdfBlocks == 0)
        untrusted.push_back("no VDF block was checked, so nothing was verified");
    if (!r.haveProbe)
        untrusted.push_back("no block passed both checks, so neither control could run");
    if (!r.proofControl)
        untrusted.push_back("the PROOF control did not fire — the proof checker was not live on this data");
    if (r.regBlocks > 0 && !r.regControl)
        untrusted.push_back("REGISTRATION-MIK blocks were present (" + std::to_string(r.regBlocks)
            + ") but no control proved that branch live — their signatures may be unverified");
    if (r.mikFailOpen > 0)
        untrusted.push_back(std::to_string(r.mikFailOpen) + " of "
            + std::to_string(r.mikEnforced + r.mikFailOpen)
            + " blocks FAIL OPEN on the MIK signature — their signatures were never examined, so "
              "activating enforcement would NOT enforce the MIK half for them. This is measured "
              "per block, not sampled.");
    if (r.regBlocks > 0 && r.regControl && !r.regControlHi)
        untrusted.push_back("the REGISTRATION-MIK arm is live at the BOTTOM of the range (h"
            + std::to_string(r.regProbeH) + ") but NOT at the top (h" + std::to_string(r.regProbeHiH)
            + ") — signature checking stops somewhere inside this range, so an absence of failures "
              "above that point is not evidence");
    if (r.refBlocks > 0 && r.refControl && !r.refControlHi)
        untrusted.push_back("the REFERENCE-MIK arm is live at the BOTTOM of the range (h"
            + std::to_string(r.refProbeH) + ") but FAILS OPEN at the top (h" + std::to_string(r.refProbeHiH)
            + ") — signatures stop being examined somewhere inside this range, so an absence of "
              "MIK failures above that point proves NOTHING. Bisect to find where.");
    if (r.refBlocks > 0 && !r.refControl)
        untrusted.push_back("REFERENCE-MIK blocks were present (" + std::to_string(r.refBlocks)
            + ") and the control on that branch DID NOT FIRE — CheckVDFBlockMIKSignature FAILS OPEN "
              "for them (identity not resolvable from the identity DB), so their signatures were "
              "never examined. Any 'pass' for those blocks is worthless.");
    if (!r.mikControl && r.mikMutApplied)
        untrusted.push_back("the MIK signature WAS corrupted and the checker STILL ACCEPTED the block — "
            "so CheckVDFBlockMIKSignature is not verifying signatures on this data. With the identity DB "
            "open this means the probe's MIK identity is not resolvable from it, so the checker takes its "
            "fail-open branch. The MIK half of any 'pass' here is worth nothing.");
    if (!r.mikControl && !r.mikMutApplied)
        untrusted.push_back("no MIK blob could be located in the probe block, so the MIK control was never "
            "applied — this is a TOOL limitation, not evidence about the chain. Do not read it either way.");

    // ⚠️ ONE GATE, TWO EMITTERS. The "NO on-chain registration -> UNREGISTERED
    // MINER" verdict is printed from two places: the fail-open table below and
    // the --find lookup further down. Gating only the second one left an
    // UNGATED TWIN that printed the identical sentence on every verifying run
    // with no flag at all — and that twin is the likelier source of a quoted
    // conclusion. Same defect shape as the locator: the fix reached one
    // emitter, not all of them. The list is computed ONCE here so a third
    // emitter cannot silently be born ungated.
    std::vector<std::string> censusBlockers = ComputeCensusBlockers(r, ctx, fromHeight, toHeight);

    if (!r.failOpenByIdentity.empty() || !r.verifiedByIdentity.empty() || !r.seenByIdentity.empty()) {
        std::vector<std::pair<long long, std::string>> top;
        for (const auto& kv : r.failOpenByIdentity) top.push_back({kv.second, kv.first});
        std::sort(top.rbegin(), top.rend());
        std::cout << "\nREGISTRATION CENSUS   " << r.registeredIdentities.size()
                  << " distinct identities derived from on-chain registration blocks\n"
                  << "  derivation control  " << r.derivationCrossChecks
                  << " of them ALSO appear as inline reference identities"
                  << (r.derivationCrossChecks > 0
                        ? "  -> DERIVATION CONFIRMED"
                        : "  -> ⛔ UNCONFIRMED: a 'not registered' answer is NOT publishable")
                  << "\n";

        std::cout << "\nFAIL-OPEN IDENTITIES  " << r.failOpenByIdentity.size()
                  << " distinct, out of " << r.verifiedByIdentity.size()
                  << " that verified at least once\n";
        for (size_t i = 0; i < top.size() && i < 12; ++i) {
            auto it = r.verifiedByIdentity.find(top[i].second);
            const long long ver = (it == r.verifiedByIdentity.end() ? 0 : it->second);
            auto rit = r.registeredIdentities.find(top[i].second);
            const bool registered = (rit != r.registeredIdentities.end());
            std::cout << "   " << top[i].second << "  " << top[i].first
                      << " fail-open" << (ver ? "  (+" + std::to_string(ver) + " verified — MIXED)"
                                              : "  (never verified)")
                      << (registered
                            ? "  REGISTERED on-chain at h" + std::to_string(rit->second)
                              + "  -> identity-DB POPULATION BUG"
                            : (censusBlockers.empty()
                                 ? "  NO on-chain registration block  -> UNREGISTERED MINER"
                                 : "  registration status NOT ANSWERABLE from this run"))
                      << "\n";
        }
        if (top.size() > 12) std::cout << "   ... and " << (top.size() - 12) << " more\n";
        if (!censusBlockers.empty()) {
            std::cout << "   (registration status withheld above -- this run does not cover the chain:\n";
            for (const auto& b : censusBlockers) std::cout << "      * " << b << "\n";
            std::cout << "    re-run over the full chain before reading a registration verdict.)\n";
        }
    }

    // Failure DETAIL is printed even on an untrusted run. Suppressing it meant a
    // 4-hour census reported "3 failure entries" and no heights, which made the
    // failures undiagnosable without re-running.
    if (!r.failures.empty()) {
        std::cout << "\nconsensus failures (" << r.failures.size() << "):\n";
        for (const auto& f : r.failures)
            std::cout << "   h=" << f.height << "  " << f.what << "  " << f.detail << "\n";
    }

    for (const auto& want : findIds) {
        auto it = r.registeredIdentities.find(want);
        const bool found = (it != r.registeredIdentities.end());
        // A NEGATIVE here is the sentence a consensus decision gets read off,
        // so it is gated on the census having actually covered the chain --
        // not only on the derivation control. Previously the control was the
        // sole gate, which meant a truncated walk, an unreadable block, or a
        // partial --from/--to range could all produce a confident "not
        // registered" about a range that was never fully looked at.
        std::vector<std::string> blockers = censusBlockers;
        // MEDIUM-4: a lookup key that could never have been stored must be
        // refused, not answered "absent". Identity::GetHex() emits exactly 40
        // lowercase hex characters, so anything else -- a truncated form, an
        // 0x prefix, uppercase -- misses the map and would otherwise fall
        // straight through to a confident UNREGISTERED MINER.
        bool wellFormed = (want.size() == 40);
        for (char c : want)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { wellFormed = false; break; }
        if (!wellFormed)
            blockers.push_back("the lookup key is not a well-formed identity (expected exactly 40 "
                               "lowercase hex characters, got " + std::to_string(want.size()) + ")");
        if (!found && !blockers.empty()) {
            std::cout << "\nLOOKUP " << want << "\n   NOT ANSWERABLE from this run:\n";
            for (const auto& b : blockers) std::cout << "      * " << b << "\n";
            std::cout << "      A negative needs a COMPLETE census; re-run over the full chain.\n";
            continue;
        }
        std::cout << "\nLOOKUP " << want << "\n   "
                  << (found ? "REGISTERED on-chain, first registration block at height "
                              + std::to_string(it->second)
                              + "  -> identity-DB POPULATION BUG (node-side)"
                            : "NO on-chain registration among "
                              + std::to_string(r.registeredIdentities.size())
                              + " derived registration identities  -> UNREGISTERED MINER (consensus question)")
                  << "\n   derivation control: " << r.derivationCrossChecks
                  << " cross-checks - "
                  << (r.derivationCrossChecks > 0 ? "CONFIRMED" : "UNCONFIRMED, answer NOT publishable")
                  << "\n";
    }

    // A --census-only run verifies NOTHING by design, so the control-based
    // diagnoses below would otherwise assert things about the DATA that were
    // never tested ("the proof checker was not live on this data",
    // "CheckVDFBlockMIKSignature FAILS OPEN for them"). Say what the run is
    // instead of diagnosing what it did not measure.
    if (ctx.censusOnly) {
        std::cout << "\nCENSUS-ONLY RUN: no consensus check was executed. The blob census and the\n"
                     "registration verdict above are the only findings; nothing here says whether\n"
                     "any block is valid, and the control lines below are omitted for that reason.\n";
        if (!r.failures.empty()) {
            std::cout << "consensus failures seen anyway: " << r.failures.size() << "\n";
        }
        vdf::shutdown();
        return censusBlockers.empty() ? 0 : 2;
    }
    if (!untrusted.empty()) {
        std::cout << "\n⛔ RESULT: UNTRUSTWORTHY. This run cannot support a fork-height decision:\n";
        for (const auto& u : untrusted) std::cout << "   * " << u << "\n";
        if (!ctx.identityDbOpen)
            std::cout << "\n   The MIK half is UNMEASURED. Re-run with --datadir pointing at a node\n"
                         "   datadir that contains dfmp_identity/ to measure it.\n";
        if (!r.failures.empty())
            std::cout << "\n   " << r.failures.size() << " failure entries were also seen. Do not act on\n"
                         "   them until the above is resolved.\n";
        vdf::shutdown();
        return 2;
    }

    if (r.failures.empty()) {
        std::cout << "\nRESULT: all " << r.vdfBlocks << " VDF blocks in " << fromHeight << ".."
                  << (toHeight < 0 ? r.tipHeight : toHeight) << " PASS.\n"
                  << "Both checkers proven live by independent controls, walk proven complete,\n"
                  << "network bound to the data by genesis hash.\n"
                  << "A fork height inside this range would not have halted the chain.\n"
                  << "This says NOTHING about heights above " << r.tipHeight << ".\n";
        vdf::shutdown();
        return 0;
    }

    int worst = 0, lowest = INT32_MAX;
    std::map<std::string, int> byKind;
    for (const auto& f : r.failures) {
        worst  = std::max(worst, f.height);
        lowest = std::min(lowest, f.height);
        byKind[f.what]++;
    }
    const int scanTop      = (toHeight < 0 ? r.tipHeight : toHeight);
    const int recentWindow = 1000;
    const bool recent      = (worst > scanTop - recentWindow);

    std::cout << "\nfailures by kind:\n";
    for (const auto& kv : byKind) std::cout << "  " << kv.first << ": " << kv.second << "\n";
    std::cout << "failing heights: ";
    for (size_t i = 0; i < r.failures.size() && (verbose || i < 10); ++i)
        std::cout << r.failures[i].height << " ";
    if (!verbose && r.failures.size() > 10) std::cout << "... (--verbose for all)";
    std::cout << "\nspan " << lowest << ".." << worst << ", in a scan ending at " << scanTop << "\n";

    if (recent) {
        // The case that actually decides the fork, and where handing over a
        // floor is dangerous: blocks near the tip failing means miners running
        // NOW emit blocks that would be rejected. There is no safe height.
        std::cout << "\n⛔ RESULT: FAILURES REACH THE TOP OF THE SCANNED RANGE (highest " << worst
                  << ", within " << recentWindow << " of " << scanTop << ").\n"
                  << "DO NOT PIN ANY HEIGHT. This is the signature of blocks being produced right now\n"
                  << "that would be REJECTED under enforcement — activating at any height would halt\n"
                  << "the chain almost immediately. Find the cause first. No floor is offered here\n"
                  << "because there is not a safe one.\n";
    } else {
        std::cout << "\n⛔ RESULT: " << r.failures.size() << " failure entries, all at or below height "
                  << worst << ",\nwhich is more than " << recentWindow << " blocks below the top of the scanned range.\n"
                  << "That is consistent with an OLD regime that later changed, not with a live fault.\n"
                  << "A fork height must be above " << worst << ". That is a FLOOR from THIS data only:\n"
                  << "it says nothing about heights above " << r.tipHeight << ", and margin for miner\n"
                  << "upgrade is a separate question this tool does not answer.\n";
    }

    vdf::shutdown();
    return 1;
}
