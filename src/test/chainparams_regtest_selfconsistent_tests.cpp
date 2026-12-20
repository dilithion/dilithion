// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Regtest chain-params self-consistency (v4.6.0 REGTEST-MINE lane).
 *
 * Regtest is derived from Testnet() and sets dfmpAssumeValidHeight = 0
 * (08e4fe32: "enforce every DFMP/MIK rule from height 1"). A regtest chain
 * whose enabled DFMP/MIK activation heights sit ABOVE that is
 * self-contradictory: the inherited dfmpV3ActivationHeight=87000 made
 * EnsureMIKRegistered() return early below 87000 (no registration manager, no
 * MIK) while the template builder still demanded MIK data, so a regtest node
 * could not mine block 1 ("no MIK data for height 1").
 *
 * Invariant: dfmpAssumeValidHeight = 0 removes an assume-valid SHORTCUT; it does
 * not by itself switch any rule on. So EVERY non-static data member of
 * ChainParams is classified once, in CHAINPARAMS_MEMBERS below, as one of:
 *   - Active:   enabled on Regtest, asserted 0 <= value <= dfmpAssumeValidHeight + 1;
 *   - Disabled: asserted == kActivationDisabledHeight, with a one-line reason;
 *   - Ref:      a height the lists cannot assert here (reference point, or
 *               single-sourced elsewhere), with a reason;
 *   - Other:    not an activation height, with a reason; a member whose name
 *               ends in "Height" or contains "ActivationHeight" may NOT be Other.
 * There is no ">= sentinel -> skip" path: an Active field that is accidentally
 * disabled fails.
 *
 * COMPLETENESS IS PROVED BY THE COMPILER, not by reading source text (R5).
 * Rounds 1-5 of review each found a declaration form that a text scanner
 * silently skipped (comma declarators, splices after comments, macro-declared
 * names, class heads, ...). A scanner cannot be made sound against the
 * preprocessor and the translation phases, so it was deleted. Instead the one
 * member list generates:
 *   1. a C++17 structured binding `auto& [m1, m2, ...] = cp;`, which is
 *      ill-formed unless the list has EXACTLY as many names as ChainParams has
 *      non-static data members, all declared in ChainParams itself (a base with
 *      members, a member hidden in padding, an added or removed member all
 *      change the count);
 *   2. static_assert(std::is_aggregate_v<ChainParams>) (no user constructors,
 *      virtuals or private members);
 *   3. for every entry, a compile-time `&ChainParams::<name>` member-object
 *      pointer check and a runtime `&binding_i == &cp.<name_i>` identity check,
 *      so each name is a real member, distinct, in declaration order, and each
 *      binding position is that name's own storage (a swap of two members
 *      fails either to compile or at runtime).
 *   4. static_assert that std::tuple_size<ChainParams> and <const ChainParams> are
 *      INCOMPLETE (sizeof-based detector), written as the statements immediately
 *      before the binding inside the (non-template) function that performs it.
 *      Under C++17 [dcl.struct.bind] a structured binding uses the tuple-like
 *      protocol exactly when std::tuple_size<E> is a complete type; otherwise it
 *      MUST decompose the non-static data members. Same-function adjacency is what
 *      closes the class (see CheckMemberListIdentity): a specialisation cannot be
 *      declared in a function body, so nothing can be defined between the check
 *      and the decomposition. With it ruled out, proof 1 is exact.
 *
 * GUARANTEE (precise): direct NON-STATIC data-member coverage. Static data members
 * are OUT OF SCOPE of the proof and are NOT covered; nothing here detects one.
 * RULE (review-enforced, no compile-time check is feasible because statics cannot
 * be enumerated): per-network parameters must NEVER be static members of
 * ChainParams. A static has one value for every network, so per-network
 * self-consistency cannot see it. The three current statics (the only others are
 * static member functions), each pinned by type with a static_assert so a change
 * of shape forces a re-read of this rule:
 *   - kActivationDisabledHeight: the shared "never activates" sentinel (999999999);
 *     the same on every network by definition;
 *   - kDilMainnetV460DesignTipHeight, kDilVV460DesignTipHeight: fixed historical
 *     tips of the two production chains, read only by ValidateActivationHeights
 *     inside its Mainnet and DilV branches, never as a Regtest value.
 * None is used as a per-network value. Adding a fourth static requires adding it
 * here with its reason.
 *
 * The overflow-fix height is single-sourced by dfmp_heat_overflow_tests (G3
 * forbids naming that field outside its single source), so this file builds its
 * identifier by token pasting (CP_OVF_NAME) and never reads its value; its own
 * test pins it.
 *
 * TRUST BOUNDARY: the proof assumes the included headers do not rewrite its tokens;
 * the tripwire after the includes catches the two names it relies on that no header may define, but that
 * assumption is enforced by diff review, not by the compiler.
 *
 * Mutations (each must turn this suite RED; a compile failure is a kill; restore
 * chainparams.h by sha256 after each):
 *   m1  Regtest dfmpV3ActivationHeight back to the inherited 87000
 *   m2  one required-active field set to kActivationDisabledHeight
 *   m3  an unlisted member added to chainparams.h
 *   m4  an unlisted bool placed in existing padding
 *   m5  a member declared through an external macro
 *   m6  a member behind a spliced line comment
 *   m7  `int a, GetFoo();` (data member plus function in one declaration)
 *   m8  a base class with a member
 *   m9  a listed member removed
 *   m10 two members swapped
 *   m11 tuple_size<ChainParams> specialised, get<I>() added, a member appended
 *   m13 tuple_size<ChainParams> specialised with a PRIVATE constexpr value, a friend
 *       declaration of the binding function, and a tuple_element/get adapter (the
 *       old `::value` access probe let this pass; the completeness probe must not)
 *   m12 Regtest scriptAssumeValidHeight 0 -> 1 (empty checkpoints)
 *   m14 both tuple_size specialisations FORWARD-DECLARED before any check, then DEFINED
 *       (with tuple_element and get adapters) after the old remote check's location
 *       but before the binding function: compiled under the R7 placement, fails to
 *       compile under R8 with the in-function static_assert as the error
 *   m15 `#define tuple_size decoy_ts` placed after the last #include (a header rewriting
 *       a token the proof relies on): must hit the #error tripwire below
 */

#include <boost/test/unit_test.hpp>

#include <core/chainparams.h>

#include <set>
#include <string>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

// Tripwire: a header that #defines one of the tokens this proof relies on would
// silently change what it proves. (BOOST_CHECK_MESSAGE is itself a Boost macro, so it
// cannot be tripwired; tuple_element and get are not named by this file.)
#if defined(tuple_size) || defined(static_assert)
#error "a header redefined a token the regtest self-consistency proof relies on"
#endif

BOOST_AUTO_TEST_SUITE(chainparams_regtest_selfconsistent_tests)

namespace {

using Dilithion::ChainParams;

constexpr int kDisabled = ChainParams::kActivationDisabledHeight;

#define CP_STR_(x) #x
#define CP_STR(x) CP_STR_(x)
#define CP_CAT_(a, b) a##b
#define CP_CAT(a, b) CP_CAT_(a, b)
#define CP_COMMA ,
#define CP_NONE
// See the file comment: the overflow-fix height may not be spelled out here.
#define CP_OVF_NAME dfmpOverflowFix##ActivationHeight

enum class Cov { Active, Disabled, Ref, Other };

// The one member list. X(name, coverage, reason); SEP goes between entries so a
// caller can build a comma-separated binding or an initializer list. Entries
// MUST be in ChainParams declaration order and complete (the compiler checks).
#define CHAINPARAMS_MEMBERS(X, SEP) \
    X(network, Other, "enum identifying the network; asserted by IsRegtest() in the first case") SEP \
    X(networkMagic, Other, "wire/replay identity constant, not an activation height") SEP \
    X(chainID, Other, "wire/replay identity constant, not an activation height") SEP \
    X(genesisTime, Other, "genesis block definition, not an activation height") SEP \
    X(genesisNonce, Other, "genesis block definition, not an activation height") SEP \
    X(genesisNBits, Other, "genesis block definition, not an activation height") SEP \
    X(genesisHash, Other, "genesis block definition, not an activation height") SEP \
    X(genesisCoinbaseMsg, Other, "genesis block definition, not an activation height") SEP \
    X(p2pPort, Other, "network endpoint / data directory name, not an activation height") SEP \
    X(rpcPort, Other, "network endpoint / data directory name, not an activation height") SEP \
    X(dataDir, Other, "network endpoint / data directory name, not an activation height") SEP \
    X(blockTime, Other, "consensus scalar, not an activation height") SEP \
    X(halvingInterval, Other, "consensus scalar, not an activation height") SEP \
    X(difficultyAdjustment, Other, "consensus scalar, not an activation height") SEP \
    X(difficultyAdjustmentV2, Other, "consensus scalar, not an activation height") SEP \
    X(difficultyForkHeight, Active, "") SEP \
    X(difficultyMaxChange, Other, "consensus scalar, not an activation height") SEP \
    X(difficultyV3ForkHeight, Active, "") SEP \
    X(maxBlockSize, Other, "consensus scalar, not an activation height") SEP \
    X(initialReward, Other, "consensus scalar, not an activation height") SEP \
    X(fPowAllowMinDifficultyBlocks, Other, "testnet-only min-difficulty switch, not an activation height") SEP \
    X(edaActivationHeight, Active, "") SEP \
    X(dfmpActivationHeight, Active, "") SEP \
    X(dfmpAssumeValidHeight, Ref, "the reference point itself; asserted == 0 explicitly in the first case") SEP \
    X(nBitsConnectInvariantHeight, Active, "") SEP \
    X(v460ActivationHeight, Active, "") SEP \
    X(scriptAssumeValidHeight, Active, "") SEP \
    X(vdfAssumeValidHeight, Active, "") SEP \
    X(vdfMIKSigEnforcementHeight, Disabled, "LP-10 MIK-signature gate is OFF on every network pending a history replay") SEP \
    X(dfmpV3ActivationHeight, Active, "") SEP \
    X(registrationPowBits, Other, "registration proof-of-work difficulty scalar, not an activation height") SEP \
    X(dfmpDynamicScalingHeight, Active, "") SEP \
    X(dfmpV31ActivationHeight, Active, "") SEP \
    X(dfmpV32ActivationHeight, Active, "") SEP \
    X(dfmpV33ActivationHeight, Active, "") SEP \
    X(dfmpV34ActivationHeight, Disabled, "v3.4 verification-aware free tier is off on every network until DNA verification matures") SEP \
    X(CP_OVF_NAME, Ref, "single-sourced by dfmp_heat_overflow_tests (G3 forbids naming it elsewhere); its value is pinned there, not here") SEP \
    X(nMinimumChainWork, Other, "IBD chain-work floor, not an activation height") SEP \
    X(nOutboundFullRelayTarget, Other, "P2P resource policy scalar, not an activation height") SEP \
    X(nOutboundBlockRelayTarget, Other, "P2P resource policy scalar, not an activation height") SEP \
    X(nMapBlockIndexCap, Other, "P2P resource policy scalar, not an activation height") SEP \
    X(nHeaderRateWindowSec, Other, "P2P resource policy scalar, not an activation height") SEP \
    X(nHeaderRateLimitPerWindow, Other, "P2P resource policy scalar, not an activation height") SEP \
    X(vdfActivationHeight, Active, "") SEP \
    X(vdfExclusiveHeight, Active, "") SEP \
    X(vdfIterations, Other, "VDF/cooldown timing scalar, not an activation height") SEP \
    X(vdfLotteryActivationHeight, Active, "") SEP \
    X(vdfLotteryGracePeriod, Other, "VDF/cooldown timing scalar, not an activation height") SEP \
    X(rewardShapeHeight, Active, "") SEP \
    X(vdfMinBlockTime, Other, "VDF/cooldown timing scalar, not an activation height") SEP \
    X(vdfCooldownActiveWindow, Other, "VDF/cooldown timing scalar, not an activation height") SEP \
    X(dfmpCooldownConsensusHeight, Active, "") SEP \
    X(stallExemptionV2Height, Active, "") SEP \
    X(consecutiveMinerCheckHeight, Active, "") SEP \
    X(consecutiveMinerStallExemptionRetiredHeight, Active, "") SEP \
    X(soloExemptionLifetimeGateHeight, Active, "") SEP \
    X(timeBasedCooldownExpiryRetiredHeight, Disabled, "Regtest() explicit: the legacy time-based cooldown expiry is never retired") SEP \
    X(timeDecayCooldownActivationHeight, Disabled, "single-miner harnesses need the legacy time-based cooldown expiry (Regtest() explicit)") SEP \
    X(cooldownTimeDecaySeconds, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(lifetimeMinerCountAt44232, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(vdfCooldownShortWindow, Other, "VDF/cooldown timing scalar, not an activation height") SEP \
    X(stabilizationForkHeight, Active, "") SEP \
    X(mikWindowCapWindow, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(mikWindowCapFloor, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(vdfWindowCapLookback, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(vdfProductionCapLookback, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(vdfProductionActiveLookback, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(livenessTimeoutSec, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(minBlockTimestampGap, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(minBlockTimestampGapHeight, Active, "") SEP \
    X(coinbaseMaturity, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(coinbaseMaturityV460, Other, "consensus window/threshold scalar, not an activation height") SEP \
    X(scriptV2ActivationHeight, Active, "") SEP \
    X(digitalDnaActivationHeight, Active, "") SEP \
    X(dnaCommitmentActivationHeight, Disabled, "DNA commitment fork is not scheduled on any network (inherited from Testnet)") SEP \
    X(dnaHashEnforcementHeight, Disabled, "DNA hash enforcement waits on calibration (inherited from Testnet)") SEP \
    X(trustWeightedNetworkHeight, Disabled, "trust-weighted P2P policy is disabled on every network (no consensus impact)") SEP \
    X(dnaRotationActivationHeight, Disabled, "DNA rotation penalties are not scheduled (inherited from Testnet)") SEP \
    X(mikExpirationActivationHeight, Disabled, "MIK expiry is a Sybil-defence fork not scheduled on any network (inherited from Testnet)") SEP \
    X(mikExpirationThreshold, Other, "MIK policy scalar, not an activation height") SEP \
    X(mikRegistrationRateLimitHeight, Disabled, "MIK registration rate limit is not scheduled on any network (inherited from Testnet)") SEP \
    X(mikRegistrationRateWindow, Other, "MIK policy scalar, not an activation height") SEP \
    X(mikRegistrationMaxPerWindow, Other, "MIK policy scalar, not an activation height") SEP \
    X(seedAttestationActivationHeight, Disabled, "regtest has no attestation seeds (seedAttestationIPs is empty)") SEP \
    X(attestationDatacenterBan, Other, "seed-attestation data, not an activation height") SEP \
    X(seedAttestationPubkeys, Other, "seed-attestation data, not an activation height") SEP \
    X(seedAttestationIPs, Other, "seed-attestation data, not an activation height") SEP \
    X(seedAttestationRPCPort, Other, "seed-attestation data, not an activation height") SEP \
    X(preFundAddresses, Other, "per-network data/scalar, not an activation height") SEP \
    X(compactEncodingFixHeight, Active, "") SEP \
    X(asertActivationHeight, Disabled, "regtest is a VDF chain with a fixed nBits; no ASERT retarget") SEP \
    X(asertHalflife, Other, "per-network data/scalar, not an activation height") SEP \
    X(timestampValidationHeight, Active, "") SEP \
    X(checkpoints, Other, "per-network data/scalar, not an activation height") SEP \
    X(defaultAssumeValid, Other, "per-network data/scalar, not an activation height") \

// (1)+(2) count and aggregate proofs, (3a) every name is a member object.
static_assert(std::is_aggregate_v<ChainParams>,
              "ChainParams must stay a plain aggregate (the member-list proof relies on it)");
// IsComplete<T, Tag>: true iff T is a complete type at the point of instantiation
// (sizeof-based). Tag exists so that EACH use is a distinct specialisation: a class
// template specialisation is instantiated once and memoised, so two uses with the
// same arguments would silently share the first answer, defeating a later check.
template <class T, int Tag, class = void>
struct IsComplete : std::false_type {};
template <class T, int Tag>
struct IsComplete<T, Tag, std::void_t<decltype(sizeof(T))>> : std::true_type {};
// Pin the three known static data members' shape (see the file comment rule).
static_assert(std::is_same_v<decltype(ChainParams::kActivationDisabledHeight), const int> &&
                  std::is_same_v<decltype(ChainParams::kDilMainnetV460DesignTipHeight), const int> &&
                  std::is_same_v<decltype(ChainParams::kDilVV460DesignTipHeight), const int>,
              "a known static member changed shape: re-read the static-member rule in the file comment");
#define CP_PTR_CHECK(name, cov, reason)                                              \
    static_assert(std::is_member_object_pointer_v<decltype(&ChainParams::name)>,     \
                  "not a ChainParams data member: " CP_STR(name));
CHAINPARAMS_MEMBERS(CP_PTR_CHECK, CP_NONE)
#undef CP_PTR_CHECK

struct Entry {
    const char* name;
    Cov cov;
    const char* reason;
    bool hasInt;  // member type is exactly int
    int value;
};

template <class T>
Entry MakeEntry(const char* n, Cov c, const char* r, const T& m) {
    Entry e{n, c, r, false, 0};
    if constexpr (std::is_same_v<T, int>) {
        e.hasInt = true;
        e.value = m;
    }
    return e;
}

#define CP_ENTRY(name, cov, reason) MakeEntry(CP_STR(name), Cov::cov, reason, cp.name)
std::vector<Entry> Entries(const ChainParams& cp) {
    return {CHAINPARAMS_MEMBERS(CP_ENTRY, CP_COMMA)};
}
#undef CP_ENTRY

// (1) count proof: ill-formed unless the list matches the member count exactly.
// (3b) identity/order proof: each binding is the storage of its own named member.
#define CP_BIND_NAME(name, cov, reason) CP_CAT(cp_b_, name)
#define CP_IDENT(name, cov, reason)                                                  \
    BOOST_CHECK_MESSAGE(&CP_CAT(cp_b_, name) == &cp.name,                            \
                        "member list out of declaration order at " CP_STR(name));
//
// (4) EXACTNESS, closed by construction (R8). C++17 [dcl.struct.bind]: the binding
// uses the tuple-like protocol exactly when std::tuple_size<E> is a COMPLETE type,
// and otherwise MUST decompose the non-static data members. So the two
// static_asserts below (the plain and the const E; `cp` is const, so E is
// `const ChainParams`) are the statements IMMEDIATELY before the binding, in the
// same NON-template function. Why adjacency closes the whole class, not one mutant:
//   * an explicit specialisation of std::tuple_size can only be declared at
//     NAMESPACE scope, never inside a function body, so no definition can appear
//     between these asserts and the binding;
//   * both are evaluated at one point (a class template's point of instantiation
//     for a use inside a function precedes that function's namespace-scope
//     declaration), so whatever is complete for the check is what the binding sees;
//   * the function is not a template, so nothing is deferred to a later
//     instantiation point;
//   * IsComplete's Tag makes this use a fresh instantiation, never a memoised
//     answer from an earlier probe elsewhere in the TU.
// This subsumes the plain specialisation (R5), the private value + friend form
// (R6, m13) and the forward declaration completed after a remote check (R7, m14).
void CheckMemberListIdentity(const ChainParams& cp) {
    static_assert(!IsComplete<std::tuple_size<ChainParams>, 1>::value,
                  "std::tuple_size<ChainParams> is complete: the structured binding below "
                  "would use the tuple protocol instead of the data members "
                  "([dcl.struct.bind]) and the completeness proof would be void");
    static_assert(!IsComplete<std::tuple_size<const ChainParams>, 2>::value,
                  "std::tuple_size<const ChainParams> is complete: the structured binding below "
                  "would use the tuple protocol instead of the data members "
                  "([dcl.struct.bind]) and the completeness proof would be void");
    const auto& [CHAINPARAMS_MEMBERS(CP_BIND_NAME, CP_COMMA)] = cp;
    CHAINPARAMS_MEMBERS(CP_IDENT, CP_NONE)
}
#undef CP_BIND_NAME
#undef CP_IDENT

// A name that looks like an activation height must be classified as one.
bool InScope(const std::string& name) {
    const std::string suffix = "Height";
    const bool endsHeight = name.size() >= suffix.size() &&
        name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0;
    return endsHeight || name.find("ActivationHeight") != std::string::npos;
}

// Structural rules over a table; returns one message per violation.
std::vector<std::string> CoverageViolations(const std::vector<Entry>& entries) {
    std::vector<std::string> v;
    std::set<std::string> seen;
    for (const auto& e : entries) {
        const std::string n = e.name;
        if (!seen.insert(n).second) v.push_back(n + ": listed twice");
        if (e.cov != Cov::Active && (e.reason == nullptr || e.reason[0] == '\0'))
            v.push_back(n + ": needs a stated reason");
        if ((e.cov == Cov::Active || e.cov == Cov::Disabled) && !e.hasInt)
            v.push_back(n + ": Active/Disabled member must be of type int");
        if (e.cov == Cov::Other && InScope(n))
            v.push_back(n + ": a height-named member may not be classified Other");
    }
    return v;
}

}  // namespace

BOOST_AUTO_TEST_CASE(regtest_required_active_and_disabled_exceptions_are_explicit)
{
    const ChainParams p = ChainParams::Regtest();
    BOOST_REQUIRE(p.IsRegtest());
    BOOST_CHECK_EQUAL(p.dfmpAssumeValidHeight, 0);
    BOOST_CHECK_EQUAL(p.checkpoints.size(), 0u);
    BOOST_CHECK_EQUAL(p.nBitsConnectInvariantHeight, 1);  // ValidateActivationHeights: regtest must be exactly 1
    // Assume-valid heights are exactly 0 (checkpoints are empty, so any positive
    // value would be rejected by ValidateAssumeValidCheckpoints), and the
    // validator itself accepts the Regtest params.
    BOOST_CHECK_EQUAL(p.scriptAssumeValidHeight, 0);
    BOOST_CHECK_EQUAL(p.vdfAssumeValidHeight, 0);
    std::string avError;
    BOOST_CHECK_MESSAGE(p.ValidateAssumeValidCheckpoints(avError),
                        "Regtest ValidateAssumeValidCheckpoints: " << avError);

    size_t active = 0, disabled = 0;
    for (const auto& f : Entries(p)) {
        if (f.cov == Cov::Active) {
            ++active;
            BOOST_CHECK_MESSAGE(f.hasInt && f.value >= 0 && f.value <= p.dfmpAssumeValidHeight + 1,
                                "Regtest required-active " << f.name << "=" << f.value
                                << " must be in [0, dfmpAssumeValidHeight+1="
                                << (p.dfmpAssumeValidHeight + 1) << "]");
        } else if (f.cov == Cov::Disabled) {
            ++disabled;
            BOOST_CHECK_MESSAGE(f.hasInt && f.value == kDisabled,
                                "Regtest disabled-exception " << f.name << "=" << f.value
                                << " must equal the disabled sentinel " << kDisabled
                                << " (reason on file: " << f.reason << ")");
            BOOST_CHECK_MESSAGE(f.reason[0] != '\0', f.name << " needs a stated reason");
        }
    }
    // Vacuity guard: the classified population must stay healthy.
    BOOST_CHECK_GE(active, 20u);
    BOOST_CHECK_GE(disabled, 10u);
}

BOOST_AUTO_TEST_CASE(regtest_every_chainparams_member_is_classified)
{
    const ChainParams p = ChainParams::Regtest();
    // Count + identity + order proof (compile-time count, runtime identity).
    CheckMemberListIdentity(p);
    const auto entries = Entries(p);
    BOOST_CHECK_GE(entries.size(), 40u);
    for (const auto& m : CoverageViolations(entries)) BOOST_ERROR("ChainParams member list: " << m);
    // The reference-point and single-sourced heights are explicit Ref entries.
    size_t refs = 0;
    for (const auto& e : entries)
        if (e.cov == Cov::Ref) ++refs;
    BOOST_CHECK_EQUAL(refs, 2u);
}

// The structural rules themselves must be able to fail.
BOOST_AUTO_TEST_CASE(regtest_coverage_rules_negative_fixtures)
{
    const std::vector<Entry> good = {
        {"aActivationHeight", Cov::Active, "", true, 0},
        {"bHeight", Cov::Disabled, "off", true, kDisabled},
        {"cCount", Cov::Other, "scalar", false, 0},
        {"dRefHeight", Cov::Ref, "pinned elsewhere", true, 0},
    };
    BOOST_CHECK(CoverageViolations(good).empty());

    auto with = [&](Entry e) {
        auto v = good;
        v.push_back(e);
        return CoverageViolations(v);
    };
    BOOST_CHECK_EQUAL(with({"aActivationHeight", Cov::Active, "", true, 0}).size(), 1u);      // duplicate
    BOOST_CHECK_EQUAL(with({"eHeight", Cov::Other, "oops", false, 0}).size(), 1u);            // height as Other
    BOOST_CHECK_EQUAL(with({"fNewActivationHeight", Cov::Other, "oops", true, 1}).size(), 1u);
    BOOST_CHECK_EQUAL(with({"gHeight", Cov::Disabled, "", true, kDisabled}).size(), 1u);      // no reason
    BOOST_CHECK_EQUAL(with({"hHeight", Cov::Ref, nullptr, true, 0}).size(), 1u);              // null reason
    BOOST_CHECK_EQUAL(with({"iHeight", Cov::Active, "", false, 0}).size(), 1u);               // non-int Active
    BOOST_CHECK_EQUAL(with({"jHeight", Cov::Disabled, "r", false, 0}).size(), 1u);            // non-int Disabled
    BOOST_CHECK(with({"kOther", Cov::Other, "ok", false, 0}).empty());
}

BOOST_AUTO_TEST_SUITE_END()
