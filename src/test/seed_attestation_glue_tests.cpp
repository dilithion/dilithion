// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Fix 3 (extreview PR#121): the seed-attestation glue tests previously lived ONLY
// in the standalone seed_attestation_key_tests.cpp (its own main()), wired only
// into the Makefile `tests` target. CI runs ONLY the Boost test_dilithion binary,
// so those load-bearing decision/gate assertions never gated CI. This file folds
// the security-critical cases into the Boost suite so CI actually enforces them:
//   - ResolveSeedIdentity REGISTER / SKIP / FATAL / DEGRADED dispositions
//   - the Fix 1 datacenter-over-attestation gate (ban chain + empty datacenter
//     list -> DEGRADED_NO_DATACENTER_LIST; DIL/non-ban never demoted)
//   - the consensus-equivalence assertion the FATAL_MISMATCH design rests on
//   - the distinct degraded getmikattestation error strings (Fix 1/Fix 2)
//
// The standalone binary is kept too (it carries the at-rest key-format tests).

#include <boost/test/unit_test.hpp>

#include <attestation/seed_attestation.h>
#include <attestation/seed_pubkeys_mainnet.h>
#include <dfmp/dfmp.h>
#include <rpc/server.h>
#include <test/source_scan_helpers.h>

#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <random>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace Attestation;

namespace {

// Build a 4-seed mainnet-shaped configuration with REAL Dilithium3 keys per slot
// so the byte-compare mirrors production.
struct SeedFixture {
    std::vector<std::string> seedIPs{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"};
    std::vector<CSeedAttestationKey> keys{4};
    std::vector<std::vector<uint8_t>> seedPubkeys;
    SeedFixture() {
        for (int i = 0; i < 4; i++) {
            BOOST_REQUIRE(keys[i].Generate());
            seedPubkeys.push_back(keys[i].GetPubKey());
        }
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(seed_attestation_glue_tests)

// --- Core dispositions: REGISTER / FATAL_MISMATCH / SKIP / testnet -----------
BOOST_AUTO_TEST_CASE(resolve_core_dispositions)
{
    SeedFixture f;

    // REGISTER: resolved slot + matching key + ASN ok + inert datacenter inputs.
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "10.0.0.3", f.keys[2].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/false, /*datacenterListLoaded=*/true);
        BOOST_CHECK(r.decision == SeedIdentityDecision::REGISTER);
        BOOST_CHECK_EQUAL(r.seedId, 2);
        BOOST_CHECK(!r.usedTestnetDefault);
    }

    // FATAL_MISMATCH: resolved slot, WRONG key.
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "10.0.0.1", f.keys[3].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/false, /*datacenterListLoaded=*/true);
        BOOST_CHECK(r.decision == SeedIdentityDecision::FATAL_MISMATCH);
        BOOST_CHECK_EQUAL(r.seedId, 0);
    }

    // SKIP_NOT_A_SEED: externalip matches no slot, usable key, operator opted out
    // with --attestation-seed=0 (RPCH L288: without the opt-out this is FATAL).
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "203.0.113.7", f.keys[0].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/false, /*datacenterListLoaded=*/true,
            SeedIntent::DECLARED_NOT_SEED);
        BOOST_CHECK(r.decision == SeedIdentityDecision::SKIP_NOT_A_SEED);
        BOOST_CHECK_EQUAL(r.seedId, -1);
    }

    // Testnet (empty pubkey set): lenient default-0 register.
    {
        std::vector<std::vector<uint8_t>> emptyPubkeys;
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, emptyPubkeys, "203.0.113.7", f.keys[0].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/false, /*datacenterListLoaded=*/true);
        BOOST_CHECK(r.decision == SeedIdentityDecision::REGISTER);
        BOOST_CHECK_EQUAL(r.seedId, 0);
        BOOST_CHECK(r.usedTestnetDefault);
    }
}

// --- RPCH L288 / AC-12, AC-13: intent x key x IP-resolution table -------------
namespace {

SeedIdentityDecision Expected(bool keyPresent, bool ipResolved, SeedIntent intent) {
    // An explicit --attestation-seed=0 wins in every cell (contract rule 2).
    if (intent == SeedIntent::DECLARED_NOT_SEED) return SeedIdentityDecision::SKIP_NOT_A_SEED;
    if (!keyPresent) {
        return intent == SeedIntent::DECLARED_SEED
                   ? SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED
                   : SeedIdentityDecision::SKIP_NOT_A_SEED;
    }
    if (ipResolved) return SeedIdentityDecision::REGISTER;  // key matches its slot
    return SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED;
}

} // namespace

BOOST_AUTO_TEST_CASE(l288_intent_table_every_cell)
{
    SeedFixture f;
    const SeedIntent intents[] = {SeedIntent::UNDECLARED, SeedIntent::DECLARED_SEED,
                                  SeedIntent::DECLARED_NOT_SEED};
    for (bool keyPresent : {true, false}) {
        for (bool ipResolved : {true, false}) {
            for (SeedIntent intent : intents) {
                const std::string ip = ipResolved ? "10.0.0.2" : "203.0.113.7";
                const std::vector<uint8_t> pub =
                    keyPresent ? f.keys[1].GetPubKey() : std::vector<uint8_t>();
                SeedIdentityResult r = ResolveSeedIdentity(
                    f.seedIPs, f.seedPubkeys, ip, pub, /*asnLoaded=*/true,
                    /*datacenterBanChain=*/false, /*datacenterListLoaded=*/true,
                    intent, keyPresent);
                BOOST_CHECK_MESSAGE(
                    r.decision == Expected(keyPresent, ipResolved, intent),
                    "cell key=" << keyPresent << " ipResolved=" << ipResolved
                                << " intent=" << static_cast<int>(intent)
                                << " got decision " << static_cast<int>(r.decision));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(l288_unresolved_present_undeclared_is_fatal_and_optout_skips)
{
    SeedFixture f;
    // The unresolved + key present + undeclared cell is FATAL (D4 default).
    SeedIdentityResult fatal = ResolveSeedIdentity(
        f.seedIPs, f.seedPubkeys, "203.0.113.7", f.keys[0].GetPubKey(),
        true, false, true);
    BOOST_CHECK(fatal.decision == SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED);
    BOOST_CHECK_EQUAL(fatal.seedId, -1);
    // AC-13: --attestation-seed=0 with a present key -> SKIP.
    SeedIdentityResult skip = ResolveSeedIdentity(
        f.seedIPs, f.seedPubkeys, "203.0.113.7", f.keys[0].GetPubKey(),
        true, false, true, SeedIntent::DECLARED_NOT_SEED);
    BOOST_CHECK(skip.decision == SeedIdentityDecision::SKIP_NOT_A_SEED);
    // AC-13 (explicit =0 wins): key present AND externalip resolves to a slot
    // (key matches it) -> still SKIP, and the resolved slot is reported.
    SeedIdentityResult resolvedSkip = ResolveSeedIdentity(
        f.seedIPs, f.seedPubkeys, "10.0.0.1", f.keys[0].GetPubKey(),
        true, false, true, SeedIntent::DECLARED_NOT_SEED);
    BOOST_CHECK(resolvedSkip.decision == SeedIdentityDecision::SKIP_NOT_A_SEED);
    BOOST_CHECK_EQUAL(resolvedSkip.seedId, 0);
    // ... and the same with the wrong key for the resolved slot (no FATAL_MISMATCH).
    SeedIdentityResult resolvedWrongKeySkip = ResolveSeedIdentity(
        f.seedIPs, f.seedPubkeys, "10.0.0.1", f.keys[3].GetPubKey(),
        true, false, true, SeedIntent::DECLARED_NOT_SEED);
    BOOST_CHECK(resolvedWrongKeySkip.decision == SeedIdentityDecision::SKIP_NOT_A_SEED);
    // AC-13: --attestation-seed=1 with no key -> FATAL.
    SeedIdentityResult noKey = ResolveSeedIdentity(
        f.seedIPs, f.seedPubkeys, "10.0.0.1", {}, true, false, true,
        SeedIntent::DECLARED_SEED, /*keyPresent=*/false);
    BOOST_CHECK(noKey.decision == SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED);
    // Empty --externalip on a mainnet seed set is "unresolved" too.
    SeedIdentityResult emptyIp = ResolveSeedIdentity(
        f.seedIPs, f.seedPubkeys, "", f.keys[0].GetPubKey(), true, false, true);
    BOOST_CHECK(emptyIp.decision == SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED);
}

BOOST_AUTO_TEST_CASE(l288_testnet_and_other_arms_unchanged)
{
    SeedFixture f;
    // Testnet (empty pubkey set): unresolved IP + key stays the lenient REGISTER.
    std::vector<std::vector<uint8_t>> emptyPubkeys;
    SeedIdentityResult t = ResolveSeedIdentity(
        f.seedIPs, emptyPubkeys, "203.0.113.7", f.keys[0].GetPubKey(), true, false, true);
    BOOST_CHECK(t.decision == SeedIdentityDecision::REGISTER);
    BOOST_CHECK(t.usedTestnetDefault);
    // FATAL_MISMATCH still wins for a resolved slot with the wrong key, unless the
    // operator declared not-a-seed (covered in the table above: =0 wins).
    for (SeedIntent intent : {SeedIntent::UNDECLARED, SeedIntent::DECLARED_SEED}) {
        SeedIdentityResult m = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "10.0.0.1", f.keys[3].GetPubKey(), true, false, true, intent);
        BOOST_CHECK(m.decision == SeedIdentityDecision::FATAL_MISMATCH);
    }
}

// --- AC-14: the absent-key path says INFO, not FATAL --------------------------
namespace {

struct CerrCapture {
    std::ostringstream buf;
    std::streambuf* old;
    CerrCapture() : old(std::cerr.rdbuf(buf.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(old); }
    std::string str() const { return buf.str(); }
};

struct TempKeyDir {
    std::filesystem::path path;
    TempKeyDir() {
        static int n = 0;
        path = std::filesystem::temp_directory_path() /
               ("l288_keydir_" + std::to_string(std::random_device{}()) + "_" + std::to_string(n++));
        std::filesystem::create_directories(path);
    }
    ~TempKeyDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(l288_absent_key_logs_info_not_fatal)
{
    TempKeyDir d;
    CSeedAttestationKey k;
    std::string out;
    bool ok;
    {
        CerrCapture cap;
        ok = k.LoadOrGenerate(d.path.string(), /*allowGenerate=*/false);
        out = cap.str();
    }
    BOOST_CHECK(!ok);
    BOOST_CHECK_MESSAGE(out.find("FATAL") == std::string::npos, "absent-key output: " << out);
    // The loader is silent on the absent path; the caller prints the single INFO line
    // (only when it is not about to abort on --attestation-seed=1).
    BOOST_CHECK_MESSAGE(out.find("serving as relay only") == std::string::npos, "absent-key output: " << out);
}

BOOST_AUTO_TEST_CASE(l288_present_but_unreadable_key_still_fatal)
{
    TempKeyDir d;
    {
        std::ofstream bad(d.path / SEED_KEY_FILENAME, std::ios::binary);
        bad << "not a key";
    }
    CSeedAttestationKey k;
    std::string out;
    bool ok;
    {
        CerrCapture cap;
        ok = k.LoadOrGenerate(d.path.string(), /*allowGenerate=*/false);
        out = cap.str();
    }
    BOOST_CHECK(!ok);
    BOOST_CHECK_MESSAGE(out.find("FATAL") != std::string::npos, "present-unreadable output: " << out);
}

// --- AC-16: both binaries dispatch on the same arms; one classifier -----------
namespace {

std::set<std::string> DecisionArms(const std::string& code) {
    std::set<std::string> arms;
    std::regex re("case\\s+Attestation::SeedIdentityDecision::(\\w+)\\s*:");
    for (auto it = std::sregex_iterator(code.begin(), code.end(), re);
         it != std::sregex_iterator(); ++it) {
        arms.insert((*it)[1]);
    }
    return arms;
}

} // namespace

BOOST_AUTO_TEST_CASE(l288_both_binaries_dispatch_same_arm_set)
{
    const std::string dil = SourceScan::NodeCode("dilithion-node.cpp");
    const std::string dilv = SourceScan::NodeCode("dilv-node.cpp");
    const std::set<std::string> a = DecisionArms(dil);
    const std::set<std::string> b = DecisionArms(dilv);
    BOOST_CHECK(a == b);
    BOOST_CHECK(a.count("FATAL_DECLARED_UNRESOLVED") == 1);
    BOOST_CHECK(b.count("FATAL_DECLARED_UNRESOLVED") == 1);
    BOOST_CHECK_EQUAL(a.size(), 6u);  // REGISTER SKIP FATAL_MISMATCH FATAL_DECLARED_UNRESOLVED DEGRADED x2
    for (const std::string* code : {&dil, &dilv}) {
        // Exactly the two ResolveSeedIdentity dispatches (key loaded / key absent),
        // each passing the operator intent; no second classifier of externalip.
        BOOST_CHECK_EQUAL(SourceScan::CountOf(*code, "Attestation::ResolveSeedIdentity("), 2u);
        BOOST_CHECK_EQUAL(SourceScan::CountOf(*code, "config.attestation_seed, "), 2u);
        BOOST_CHECK_EQUAL(SourceScan::CountOf(*code, "NormalizeExternalIpForSeedMatch"), 0u);
        BOOST_CHECK_EQUAL(SourceScan::CountOf(*code, "arg.find(\"--attestation-seed=\") == 0"), 1u);
    }
}

// --- invalid attestation_seed in the config file must exit non-zero -----------
// main() returns int; `return false;` there is exit status 0, which would let a
// service manager believe an invalid config started cleanly.
BOOST_AUTO_TEST_CASE(l288_invalid_config_value_exits_nonzero_in_both_binaries)
{
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        const std::string marker = "attestation_seed in config must be 0 or 1";
        BOOST_REQUIRE_MESSAGE(SourceScan::CountOf(code, marker) == 1u, file << ": marker count");
        const size_t at = code.find(marker);
        const size_t ret = code.find("return", at);
        BOOST_REQUIRE_MESSAGE(ret != std::string::npos && ret - at < 120, file << ": no return after marker");
        const size_t semi = code.find(';', ret);
        std::string stmt = code.substr(ret, semi - ret + 1);
        BOOST_CHECK_MESSAGE(stmt == "return 1;", file << ": invalid attestation_seed config returns [" << stmt << "]");
        // The command-line path: a failed ParseArgs is mapped to exit 1.
        const size_t pa = code.find("!config.ParseArgs(argc, argv)");
        BOOST_REQUIRE_MESSAGE(pa != std::string::npos, file << ": ParseArgs call");
        const size_t r2 = code.find("return", pa);
        BOOST_CHECK_MESSAGE(r2 != std::string::npos && code.compare(r2, 9, "return 1;") == 0,
                            file << ": ParseArgs failure must return 1");
    }
}

// --- DEGRADED_NO_ASN: valid identity, ASN DB down ----------------------------
BOOST_AUTO_TEST_CASE(resolve_degraded_no_asn)
{
    SeedFixture f;
    SeedIdentityResult r = ResolveSeedIdentity(
        f.seedIPs, f.seedPubkeys, "10.0.0.3", f.keys[2].GetPubKey(),
        /*asnLoaded=*/false, /*datacenterBanChain=*/true, /*datacenterListLoaded=*/true);
    BOOST_CHECK(r.decision == SeedIdentityDecision::DEGRADED_NO_ASN);
    BOOST_CHECK(r.decision != SeedIdentityDecision::REGISTER);
    BOOST_CHECK(r.decision != SeedIdentityDecision::FATAL_MISMATCH);
    BOOST_CHECK_EQUAL(r.seedId, 2);
}

// --- Fix 1: datacenter-over-attestation gate ---------------------------------
// Mutation self-check: disabling the gate (registerOrDegrade always REGISTER on
// the ban+no-list case) makes case (a) FAIL.
BOOST_AUTO_TEST_CASE(resolve_datacenter_gate)
{
    SeedFixture f;

    // (a) ban chain + datacenter list NOT loaded + valid id + ASN loaded
    //     -> DEGRADED_NO_DATACENTER_LIST (NOT register, NOT fatal).
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "10.0.0.3", f.keys[2].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/true, /*datacenterListLoaded=*/false);
        BOOST_CHECK(r.decision == SeedIdentityDecision::DEGRADED_NO_DATACENTER_LIST);
        BOOST_CHECK(r.decision != SeedIdentityDecision::REGISTER);
        BOOST_CHECK(r.decision != SeedIdentityDecision::FATAL_MISMATCH);
        BOOST_CHECK_EQUAL(r.seedId, 2);
    }

    // (b) ban chain + datacenter list LOADED -> REGISTER (provisioned DilV seed
    //     not demoted).
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "10.0.0.3", f.keys[2].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/true, /*datacenterListLoaded=*/true);
        BOOST_CHECK(r.decision == SeedIdentityDecision::REGISTER);
        BOOST_CHECK_EQUAL(r.seedId, 2);
    }

    // (c) NON-ban chain (DIL) + datacenter list NOT loaded -> REGISTER. DIL is
    //     never demoted by a missing datacenter list.
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "10.0.0.3", f.keys[2].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/false, /*datacenterListLoaded=*/false);
        BOOST_CHECK(r.decision == SeedIdentityDecision::REGISTER);
        BOOST_CHECK_EQUAL(r.seedId, 2);
    }

    // (d) FATAL_MISMATCH on ban chain + empty list is STILL fatal (trust > datacenter).
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "10.0.0.1", f.keys[3].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/true, /*datacenterListLoaded=*/false);
        BOOST_CHECK(r.decision == SeedIdentityDecision::FATAL_MISMATCH);
    }

    // Fold order: ASN-down reported before datacenter-list.
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "10.0.0.3", f.keys[2].GetPubKey(),
            /*asnLoaded=*/false, /*datacenterBanChain=*/true, /*datacenterListLoaded=*/false);
        BOOST_CHECK(r.decision == SeedIdentityDecision::DEGRADED_NO_ASN);
    }

    // A declared non-seed stays SKIP even on a ban chain with empty list.
    {
        SeedIdentityResult r = ResolveSeedIdentity(
            f.seedIPs, f.seedPubkeys, "203.0.113.7", f.keys[0].GetPubKey(),
            /*asnLoaded=*/true, /*datacenterBanChain=*/true, /*datacenterListLoaded=*/false,
            SeedIntent::DECLARED_NOT_SEED);
        BOOST_CHECK(r.decision == SeedIdentityDecision::SKIP_NOT_A_SEED);
    }
}

// --- Fix 3: consensus-equivalence of the baked-in mainnet seed pubkeys --------
BOOST_AUTO_TEST_CASE(mainnet_seed_pubkey_consensus_equivalence)
{
    std::vector<std::vector<uint8_t>> pubs = GetMainnetSeedPubkeys();
    BOOST_REQUIRE_EQUAL(pubs.size(), (size_t)NUM_SEEDS);
    for (size_t i = 0; i < pubs.size(); i++) {
        BOOST_CHECK_EQUAL(pubs[i].size(), (size_t)DFMP::MIK_PUBKEY_SIZE);
        // The exact comparison the node's FATAL_MISMATCH gate performs
        // (loadedPubkey != seedPubkeys[seedId]); pin the accessor's stability.
        BOOST_CHECK(GetMainnetSeedPubkeys()[i] == pubs[i]);
    }
    // Pairwise-distinct: a duplicate would collapse the 3-of-4 Byzantine model.
    for (size_t i = 0; i < pubs.size(); i++)
        for (size_t j = i + 1; j < pubs.size(); j++)
            BOOST_CHECK(pubs[i] != pubs[j]);
}

// --- Fix 1/Fix 2: distinct degraded getmikattestation error strings ----------
BOOST_AUTO_TEST_CASE(degraded_getmikattestation_error_strings)
{
    // Plain (un-registered) server -> generic non-seed error.
    {
        CRPCServer rpc;
        std::string err;
        try { rpc.InvokeRPCForTest("getmikattestation", "{}"); err = "<no throw>"; }
        catch (const std::exception& e) { err = e.what(); }
        BOOST_CHECK(err.find("only available on seed nodes") != std::string::npos);
        BOOST_CHECK(err.find("ASN database not loaded") == std::string::npos);
    }

    // NO_ASN degraded -> distinct ASN-DB string + seed_id surfaced (Fix 2).
    {
        CRPCServer rpc;
        rpc.RegisterSeedAttestationDegraded(/*seedId=*/2,
            CRPCServer::SeedDegradedReason::NO_ASN);
        std::string err;
        try { rpc.InvokeRPCForTest("getmikattestation", "{}"); err = "<no throw>"; }
        catch (const std::exception& e) { err = e.what(); }
        BOOST_CHECK(err.find("ASN database not loaded") != std::string::npos);
        BOOST_CHECK(err.find("only available on seed nodes") == std::string::npos);
        BOOST_CHECK(err.find("seed_id=2") != std::string::npos);
    }

    // NO_DATACENTER_LIST degraded -> distinct datacenter string (NOT the ASN one).
    {
        CRPCServer rpc;
        rpc.RegisterSeedAttestationDegraded(/*seedId=*/1,
            CRPCServer::SeedDegradedReason::NO_DATACENTER_LIST);
        std::string err;
        try { rpc.InvokeRPCForTest("getmikattestation", "{}"); err = "<no throw>"; }
        catch (const std::exception& e) { err = e.what(); }
        BOOST_CHECK(err.find("datacenter ASN list not loaded") != std::string::npos);
        BOOST_CHECK(err.find("ASN database not loaded") == std::string::npos);
        BOOST_CHECK(err.find("seed_id=1") != std::string::npos);
    }
}

// --- Attestation-response parsing cannot throw --------------
// A malformed getmikattestation response must not reach
// std::stoi/std::stoul unguarded. ParseUint and
// ParseAttestationResponse (seed_attestation.h) replace the throwing
// conversions with a bounded, non-throwing parse. Every case below is
// wrapped in BOOST_CHECK_NO_THROW so a regression back to std::stoi/
// std::stoul (which throws std::invalid_argument / std::out_of_range on
// these exact inputs) fails LOUD instead of aborting the test binary.

BOOST_AUTO_TEST_CASE(a07_parse_uint_bounded_no_throw)
{
    uint64_t out = 0;

    // Malformed inputs: every one must return false, none may throw.
    const std::vector<std::string> malformed = {
        "abc",               // non-numeric
        "99999999999999",    // 14 digits: too long AND would overflow stoull range checks
        "-1",                // sign not accepted
        "",                  // empty
        "1e3",               // exponent notation
        " 1",                // leading whitespace
        "+1",                // leading plus
        "1 ",                // trailing whitespace
        "1.0",               // decimal point
        "0x10",              // hex prefix
        "18446744073709551616", // 2^64, well past any 64-bit range, also >10 chars
    };
    for (const auto& s : malformed) {
        bool result = true;
        BOOST_CHECK_NO_THROW(result = ParseUint(s, 3, out));
        BOOST_CHECK_MESSAGE(!result, "ParseUint(\"" << s << "\") should reject");
    }

    // Positive controls: valid digit strings within bounds parse exactly.
    BOOST_CHECK(ParseUint("0", 3, out));
    BOOST_CHECK_EQUAL(out, 0u);
    BOOST_CHECK(ParseUint("3", 3, out));
    BOOST_CHECK_EQUAL(out, 3u);
    BOOST_CHECK(ParseUint("4294967295", std::numeric_limits<uint32_t>::max(), out));
    BOOST_CHECK_EQUAL(out, 4294967295u);

    // Range check distinct from the length check: a 10-digit, well-formed
    // number that simply exceeds maxValue must still be rejected (not just
    // long/malformed strings).
    BOOST_CHECK(!ParseUint("9999999999", std::numeric_limits<uint32_t>::max(), out));
    BOOST_CHECK(!ParseUint("4", 3, out));   // one past the seed_id bound
}

BOOST_AUTO_TEST_CASE(a07_parse_attestation_response_no_throw)
{
    CAttestation att;
    std::string error;

    // 3309-byte signature, valid hex, so only seed_id/timestamp are under
    // test in the cases below.
    std::string validSigHex(DFMP::MIK_SIGNATURE_SIZE * 2, 'a');

    auto buildResponse = [&](const std::string& seedIdField,
                              const std::string& timestampField) {
        return std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{"
                            "\"seed_id\":") + seedIdField + ",\"timestamp\":" +
               timestampField + ",\"signature\":\"" + validSigHex + "\"},"
               "\"error\":null}";
    };

    // Malformed seed_id: non-numeric or a quoted string both cause
    // ExtractJsonNumber to come back empty (JSON: numbers are bare, not
    // quoted) -> "Missing fields", never a throw.
    {
        std::string resp = buildResponse("\"abc\"", "1700000000");
        bool ok = true;
        BOOST_CHECK_NO_THROW(ok = ParseAttestationResponse("10.0.0.1", resp, att, error));
        BOOST_CHECK(!ok);
    }

    // Malformed seed_id: a bare, absurdly long digit run IS extracted by
    // ExtractJsonNumber (digits-only scan) and is exactly the case that used
    // to throw std::out_of_range out of std::stoi. Must now cleanly reject.
    {
        std::string resp = buildResponse("99999999999999", "1700000000");
        bool ok = true;
        BOOST_CHECK_NO_THROW(ok = ParseAttestationResponse("10.0.0.1", resp, att, error));
        BOOST_CHECK(!ok);
        BOOST_CHECK(error.find("Malformed field") != std::string::npos);
    }

    // Malformed timestamp: same shape, other field.
    {
        std::string resp = buildResponse("2", "99999999999999");
        bool ok = true;
        BOOST_CHECK_NO_THROW(ok = ParseAttestationResponse("10.0.0.1", resp, att, error));
        BOOST_CHECK(!ok);
        BOOST_CHECK(error.find("Malformed field") != std::string::npos);
    }

    // seed_id out of range for NUM_SEEDS (valid digits, still rejected).
    {
        std::string resp = buildResponse("99", "1700000000");
        bool ok = true;
        BOOST_CHECK_NO_THROW(ok = ParseAttestationResponse("10.0.0.1", resp, att, error));
        BOOST_CHECK(!ok);
        BOOST_CHECK(error.find("Malformed field") != std::string::npos);
    }

    // Empty response body.
    {
        bool ok = true;
        BOOST_CHECK_NO_THROW(ok = ParseAttestationResponse("10.0.0.1", "", att, error));
        BOOST_CHECK(!ok);
    }

    // Garbage / non-JSON byte string — must still not throw.
    {
        bool ok = true;
        BOOST_CHECK_NO_THROW(ok = ParseAttestationResponse("10.0.0.1", "\x01\x02not json\xff", att, error));
        BOOST_CHECK(!ok);
    }

    // Positive control: a well-formed response parses identically to the
    // pre-fix std::stoi/std::stoul behavior.
    {
        std::string resp = buildResponse("2", "1700000000");
        CAttestation good;
        bool ok = false;
        BOOST_CHECK_NO_THROW(ok = ParseAttestationResponse("10.0.0.1", resp, good, error));
        BOOST_CHECK(ok);
        BOOST_CHECK_EQUAL(static_cast<int>(good.seedId), 2);
        BOOST_CHECK_EQUAL(good.timestamp, 1700000000u);
        BOOST_CHECK_EQUAL(good.signature.size(), (size_t)DFMP::MIK_SIGNATURE_SIZE);
    }
}

// One hostile/malformed seed among four must not prevent the miner from
// reaching the 3-of-4 minimum — it mirrors CollectAttestations' loop
// (push on success, count on failure) directly against
// ParseAttestationResponse so the assertion exercises the exact function the
// fix changed, without requiring four live TCP listeners.
BOOST_AUTO_TEST_CASE(a07_hostile_seed_among_four_still_reaches_quorum)
{
    std::string validSigHex(DFMP::MIK_SIGNATURE_SIZE * 2, 'b');
    auto buildResponse = [&](int seedId) {
        return std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{"
                            "\"seed_id\":") + std::to_string(seedId) +
               ",\"timestamp\":1700000000,\"signature\":\"" + validSigHex +
               "\"},\"error\":null}";
    };

    // Seed 1 (index 1 of 4) returns a hostile/malformed response.
    std::vector<std::string> responses = {
        buildResponse(0),
        "{\"result\":{\"seed_id\":\"abc\",\"timestamp\":1700000000,"
            "\"signature\":\"" + validSigHex + "\"},\"error\":null}",
        buildResponse(2),
        buildResponse(3),
    };

    CAttestationSet set;
    int failures = 0;
    for (size_t i = 0; i < responses.size(); i++) {
        CAttestation att;
        std::string err;
        bool ok = true;
        BOOST_CHECK_NO_THROW(
            ok = ParseAttestationResponse("10.0.0." + std::to_string(i + 1),
                                           responses[i], att, err));
        if (ok) {
            set.attestations.push_back(std::move(att));
        } else {
            failures++;
        }
    }

    BOOST_CHECK_EQUAL(failures, 1);
    BOOST_CHECK(set.HasMinimum());
    BOOST_CHECK_EQUAL(set.Count(), 3u);
}

// --- M-1: a declared seed that is not seed-capable must exit at config validation; H-1: FATAL names cause
BOOST_AUTO_TEST_CASE(l288_declared_seed_requires_seed_capable_mode_and_fatal_names_cause)
{
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        const std::string gate =
            "config.attestation_seed == Attestation::SeedIntent::DECLARED_SEED && !(config.relay_only || config.public_api))";
        BOOST_REQUIRE_MESSAGE(SourceScan::CountOf(code, gate) == 1u, file << ": declared-seed gate (exactly one)");
        // The old in-block copy (tested against the seedCapable local) must be gone.
        BOOST_CHECK_MESSAGE(
            SourceScan::CountOf(code, "DECLARED_SEED && !seedCapable") == 0u,
            file << ": no duplicate declared-seed gate in the attestation block");
        const size_t at = code.find(gate);
        const size_t ret = code.find("return", at);
        const size_t closeBrace = code.find("}", at);
        BOOST_CHECK_MESSAGE(ret != std::string::npos && ret < closeBrace &&
                                code.substr(ret, 9) == "return 1;",
                            file << ": the declared-seed gate must return 1");
        // Config validation: it sits right after the attestation_seed config parse, before any
        // network or wallet start (the wallet path and the seedCapable definition come later).
        const size_t confParse = code.find("attestation_seed in config must be 0 or 1");
        BOOST_REQUIRE(confParse != std::string::npos);
        BOOST_CHECK_MESSAGE(confParse < at && at - confParse < 400,
                            file << ": gate must sit next to the attestation_seed config parse");
        const size_t seedCapableDef = code.find("const bool seedCapable =");
        BOOST_REQUIRE(seedCapableDef != std::string::npos);
        BOOST_CHECK_MESSAGE(at < seedCapableDef, file << ": gate must precede the seedCapable definition");
        const size_t walletInit = code.find("std::string wallet_path = config.datadir");
        BOOST_REQUIRE(walletInit != std::string::npos);
        BOOST_CHECK_MESSAGE(at < walletInit, file << ": gate must precede wallet start");
        // H-1: the unresolved-identity FATAL names the auto-minted-key cause and the remedy.
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "running v4.4.x minted this key automatically"), 1u);
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "--attestation-seed=0 or remove that file"), 1u);
    }
}

// --- T7: the declared-seed gate (config validation) reads relay_only / public_api, so they must be
// written only by ParseArgs; a later write (e.g. from the config file) would leave the gate stale.
// Pins direct textual writes (= and every compound assignment; ++/-- on a bool do not compile in C++17);
// a write through a reference or pointer alias is out of scope.
BOOST_AUTO_TEST_CASE(relay_only_and_public_api_are_written_only_in_parseargs)
{
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        // ParseArgs body: from its signature to the matching close brace (string/char literals skipped).
        const size_t sig = code.find("bool ParseArgs(int argc, char* argv[]) {");
        BOOST_REQUIRE_MESSAGE(sig != std::string::npos && code.find("bool ParseArgs(", sig + 1) == std::string::npos,
                              file << ": ParseArgs definition (exactly one)");
        const size_t open = code.find('{', sig);
        size_t end = std::string::npos;
        int depth = 0;
        for (size_t i = open; i < code.size(); ++i) {
            const char c = code[i];
            if (c == '"' || c == '\'') {
                for (++i; i < code.size() && code[i] != c; ++i) if (code[i] == '\\') ++i;
            } else if (c == '{') {
                ++depth;
            } else if (c == '}' && --depth == 0) {
                end = i;
                break;
            }
        }
        BOOST_REQUIRE_MESSAGE(end != std::string::npos, file << ": ParseArgs body end");

        for (const std::string field : {std::string("relay_only"), std::string("public_api")}) {
            size_t decls = 0, writesInParse = 0, writesElsewhere = 0, trueWrites = 0;
            for (size_t p = code.find(field); p != std::string::npos; p = code.find(field, p + field.size())) {
                if (p > 0 && (std::isalnum(static_cast<unsigned char>(code[p - 1])) || code[p - 1] == '_')) continue;
                size_t q = p + field.size();
                if (q < code.size() && (std::isalnum(static_cast<unsigned char>(code[q])) || code[q] == '_')) continue;
                while (q < code.size() && std::isspace(static_cast<unsigned char>(code[q]))) ++q;
                const bool compound =
                    (q + 1 < code.size() && code[q + 1] == '=' &&
                     std::string("|&^+-*/%").find(code[q]) != std::string::npos) ||
                    (q + 2 < code.size() && (code[q] == '<' || code[q] == '>') && code[q + 1] == code[q] &&
                     code[q + 2] == '=');
                if (!compound && (q >= code.size() || code[q] != '=' || (q + 1 < code.size() && code[q + 1] == '=')))
                    continue;  // not a write
                if (p >= 5 && code.compare(p - 5, 5, "bool ") == 0 && code.compare(q, 8, "= false;") == 0) {
                    ++decls;
                    continue;
                }
                if (p > sig && p < end) {
                    ++writesInParse;
                    if (code.compare(q, 7, "= true;") == 0) ++trueWrites;
                } else {
                    ++writesElsewhere;
                }
            }
            BOOST_CHECK_MESSAGE(decls == 1u, file << ": " << field << " declaration count " << decls);
            BOOST_CHECK_MESSAGE(writesInParse == 1u && trueWrites == 1u,
                                file << ": " << field << " must have exactly one '= true' write in ParseArgs (got "
                                     << writesInParse << ", true " << trueWrites << ")");
            BOOST_CHECK_MESSAGE(writesElsewhere == 0u,
                                file << ": " << field << " is written outside ParseArgs (" << writesElsewhere << ")");
        }
    }
}

// --- operator messages: slot list on the unresolved FATAL; one INFO on the absent path
BOOST_AUTO_TEST_CASE(l288_messages_slot_list_and_single_info_line)
{
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        BOOST_CHECK_MESSAGE(
            SourceScan::CountOf(code, "Configured seed slots (seedAttestationIPs): ") == 1u,
            file << ": unresolved-identity FATAL must list the configured slots");
        BOOST_CHECK_MESSAGE(
            SourceScan::CountOf(code, "this node will not serve attestations") == 1u,
            file << ": exactly one absent-key INFO line");
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "serving as relay only"), 0u);
    }
    const std::string key = SourceScan::StripComments(
        SourceScan::ReadFile(SourceScan::FindSrcDir() + "/attestation/seed_attestation.cpp"));
    BOOST_CHECK_EQUAL(SourceScan::CountOf(key, "serving as relay only"), 0u);
}

// --- L-1: --restore-mnemonic over an existing, loadable wallet exits non-zero in both binaries
BOOST_AUTO_TEST_CASE(wallet_restore_mnemonic_over_existing_wallet_exits_nonzero)
{
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        const std::string cond = "if (!config.restore_mnemonic.empty() && !wallet.GetAddresses().empty())";
        BOOST_REQUIRE_MESSAGE(SourceScan::CountOf(code, cond) == 1u, file << ": restore-over-existing gate");
        const size_t at = code.find(cond);
        const size_t ret = code.find("return", at);
        const size_t closeBrace = code.find("}", at);
        BOOST_CHECK_MESSAGE(ret != std::string::npos && ret < closeBrace &&
                                code.substr(ret, 9) == "return 1;",
                            file << ": restore over an existing wallet must return 1");
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "--restore-mnemonic was given but wallet.dat already exists"), 1u);
    }
}

// --- T5: --restore-mnemonic on the relay-only branch exits non-zero in both binaries
BOOST_AUTO_TEST_CASE(wallet_restore_mnemonic_with_relay_only_exits_nonzero)
{
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        const std::string branch = "if (config.relay_only) {";
        const std::string cond = "if (!config.restore_mnemonic.empty()) {";
        const std::string msg = "--restore-mnemonic was given but --relay-only never";
        BOOST_REQUIRE_MESSAGE(SourceScan::CountOf(code, msg) == 1u, file << ": relay-only restore message");
        const size_t m = code.find(msg);
        // the gate is the first restore_mnemonic test after the relay-only wallet branch opens
        const size_t wal = code.rfind(branch, m);
        BOOST_REQUIRE_MESSAGE(wal != std::string::npos, file << ": relay-only wallet branch");
        const size_t c = code.find(cond, wal);
        BOOST_CHECK_MESSAGE(c != std::string::npos && c < m && m - c < 200,
                            file << ": restore check must open the relay-only branch");
        BOOST_CHECK_MESSAGE(m - wal < 400, file << ": restore check must be first in the relay-only branch");
        const size_t ret = code.find("return", m);
        const size_t closeBrace = code.find("}", m);
        BOOST_CHECK_MESSAGE(ret != std::string::npos && ret < closeBrace &&
                                code.substr(ret, 9) == "return 1;",
                            file << ": --restore-mnemonic with --relay-only must return 1");
    }
}

// --- D-DIL-2026-10-27-2: a v4.4-era v1 key on a non-seed relay WARNs and runs ------
BOOST_AUTO_TEST_CASE(legacy_v1_key_on_non_seed_relay_warns_and_runs)
{
    SeedFixture f;
    CSeedAttestationKey other;  // a key that is NOT any configured seed's
    BOOST_REQUIRE(other.Generate());
    const std::string unresolved = "203.0.113.7";
    auto resolve = [&](const std::string& ip, const std::vector<uint8_t>& pk, SeedIntent intent, bool v1) {
        return ResolveSeedIdentity(f.seedIPs, f.seedPubkeys, ip, pk, true, false, true, intent, true, v1);
    };
    // all four conditions: SKIP + flag
    {
        auto r = resolve(unresolved, other.GetPubKey(), SeedIntent::UNDECLARED, true);
        BOOST_CHECK(r.decision == SeedIdentityDecision::SKIP_NOT_A_SEED);
        BOOST_CHECK(r.legacyKeyNotSeed);
        BOOST_CHECK_EQUAL(r.seedId, -1);
    }
    // (d) violated: the pubkey IS a configured seed's (slot 2) -> FATAL
    {
        auto r = resolve(unresolved, f.keys[2].GetPubKey(), SeedIntent::UNDECLARED, true);
        BOOST_CHECK(r.decision == SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED);
        BOOST_CHECK(!r.legacyKeyNotSeed);
    }
    // (b) violated: a v2 key -> FATAL
    {
        auto r = resolve(unresolved, other.GetPubKey(), SeedIntent::UNDECLARED, false);
        BOOST_CHECK(r.decision == SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED);
        BOOST_CHECK(!r.legacyKeyNotSeed);
    }
    // (a) violated: DECLARED_SEED -> FATAL
    {
        auto r = resolve(unresolved, other.GetPubKey(), SeedIntent::DECLARED_SEED, true);
        BOOST_CHECK(r.decision == SeedIdentityDecision::FATAL_DECLARED_UNRESOLVED);
        BOOST_CHECK(!r.legacyKeyNotSeed);
    }
    // explicit opt-out: SKIP without the legacy flag
    {
        auto r = resolve(unresolved, other.GetPubKey(), SeedIntent::DECLARED_NOT_SEED, true);
        BOOST_CHECK(r.decision == SeedIdentityDecision::SKIP_NOT_A_SEED);
        BOOST_CHECK(!r.legacyKeyNotSeed);
    }
    // unchanged cells, v1 true and false: resolved slot (REGISTER / FATAL_MISMATCH), testnet
    for (bool v1 : {true, false}) {
        auto reg = resolve("10.0.0.2", f.keys[1].GetPubKey(), SeedIntent::UNDECLARED, v1);
        BOOST_CHECK(reg.decision == SeedIdentityDecision::REGISTER);
        BOOST_CHECK(!reg.legacyKeyNotSeed);
        auto mis = resolve("10.0.0.2", other.GetPubKey(), SeedIntent::UNDECLARED, v1);
        BOOST_CHECK(mis.decision == SeedIdentityDecision::FATAL_MISMATCH);
        BOOST_CHECK(!mis.legacyKeyNotSeed);
        auto tn = ResolveSeedIdentity(f.seedIPs, {}, unresolved, other.GetPubKey(), true, false, true,
                                      SeedIntent::UNDECLARED, true, v1);
        BOOST_CHECK(tn.decision == SeedIdentityDecision::REGISTER);
        BOOST_CHECK(tn.usedTestnetDefault);
        BOOST_CHECK(!tn.legacyKeyNotSeed);
    }
}

BOOST_AUTO_TEST_CASE(legacy_v1_key_glue_passes_loaded_plaintext_and_warns)
{
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        BOOST_CHECK_MESSAGE(SourceScan::CountOf(code, "seedAttestKey.LoadedPlaintext());") == 1u,
                            file << ": the resolver call passes LoadedPlaintext()");
        BOOST_CHECK_MESSAGE(SourceScan::CountOf(code, "an old seed attestation key (created ") == 1u,
                            file << ": legacy-key WARNING text present");
        BOOST_CHECK_MESSAGE(SourceScan::CountOf(code, "if (ident.legacyKeyNotSeed)") == 1u,
                            file << ": legacy-key branch present");
    }
}

BOOST_AUTO_TEST_SUITE_END()
