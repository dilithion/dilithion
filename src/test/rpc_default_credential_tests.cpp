// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

// ============================================================================
// C-15 (2026-08-17) — a PUBLISHED-DEFAULT credential must never hold admin
// ============================================================================
//
// `rpc:rpc` is published in our PUBLIC repository — src/api/miner_html.h,
// src/attestation/seed_attestation.cpp, the explorer PHP, package-bootstrap.sh
// and several docs, one of which prints it beside a seed's SSH address. It was
// SIMULTANEOUSLY the live credential in <datadir>/dilithion.conf on production
// seeds, where CRPCPermissions::InitializeLegacyMode granted it
// ROLE_ADMIN == 0xFFFFFFFF — including ADMIN_WALLET (dumpprivkey,
// exportmnemonic) and ADMIN_SERVER (stop) — on a socket that --public-api
// binds to ALL interfaces. Anyone who read GitHub could stop a seed node.
// Exposure ran roughly six months.
//
// The root enabler was subtler than the default itself: `getmikattestation`
// was never present in m_methodPermissions, so the fail-closed default in
// GetMethodPermissionsUnlocked handed it ROLE_ADMIN. Miner MIK registration
// calls it on the seeds, so the only credential that could satisfy it was an
// admin one. Mapping it to READ_MINING is what makes a least-privilege
// attestation identity possible at all.
//
// These tests pin BOTH directions, because each is a distinct way to get this
// wrong:
//   (1) the credential must LOSE admin, or the hole stays open;
//   (2) it must KEEP authenticating and keep attestation working, or MIK
//       registration breaks network-wide on BOTH chains — the credential is
//       compiled into already-shipped miner binaries and the attestation
//       quorum is 3-of-4, so a "fix" that rejects it could not be repaired by
//       any config change on our side.
//
// NOTE ON WHY THIS FILE EXISTS AT ALL: src/test/rpc_permissions_tests.cpp
// contains ~890 lines of RBAC tests written against googletest. gtest is not
// vendored in this project and that file appears in NO build target, so it has
// never compiled and never run. The RPC permission system — the subsystem this
// vulnerability lived in — had zero executing tests. This file is Boost.Test
// and IS wired into test_dilithion, so it actually runs.

#include <boost/test/unit_test.hpp>

#include <rpc/permissions.h>

#include <cstdint>
#include <string>

BOOST_AUTO_TEST_SUITE(rpc_default_credential_tests)

namespace {
// A credential with real entropy — stands in for what an operator should set
// (openssl rand -hex 32).
const std::string kRealUser = "dilithion-ops";
const std::string kRealPass =
    "9f3c1d7a4e8b2056c1ff9a3e7d40b8125e6a0c93d21f4b87ae5c60d3f1928b4a";
}  // namespace

// The published default still AUTHENTICATES (shipped miners depend on it) but
// is demoted to ROLE_PUBLIC_SERVICE rather than ROLE_ADMIN.
// Mutation: make IsKnownDefaultCredential always return false => RED.
BOOST_AUTO_TEST_CASE(c15_published_default_is_demoted_not_admin) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode("rpc", "rpc"));

    uint32_t got = 0;
    BOOST_REQUIRE_MESSAGE(perms.AuthenticateUser("rpc", "rpc", got),
        "the published default MUST still authenticate — shipped miner "
        "binaries depend on it for MIK attestation and cannot be updated by "
        "any config change we control");

    BOOST_CHECK_EQUAL(got, static_cast<uint32_t>(RPCPermission::ROLE_PUBLIC_SERVICE));
    BOOST_CHECK_MESSAGE(got != static_cast<uint32_t>(RPCPermission::ROLE_ADMIN),
        "a credential published in a public repository must never hold admin");
}

// A known-default credential must not hold these four administrative capabilities.
// Mutation: restore ROLE_ADMIN for defaults => RED.
BOOST_AUTO_TEST_CASE(c15_demoted_credential_cannot_do_admin_things) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode("rpc", "rpc"));
    uint32_t got = 0;
    BOOST_REQUIRE(perms.AuthenticateUser("rpc", "rpc", got));

    BOOST_CHECK_MESSAGE(!perms.CheckMethodPermission(got, "stop"),
        "a publicly-known credential must not be able to shut the node down");
    BOOST_CHECK(!perms.CheckMethodPermission(got, "forcerebuild"));
    BOOST_CHECK(!perms.CheckMethodPermission(got, "dumpprivkey"));
    BOOST_CHECK(!perms.CheckMethodPermission(got, "exportmnemonic"));
    BOOST_CHECK(!perms.CheckMethodPermission(got, "walletpassphrase"));
    BOOST_CHECK_MESSAGE(!perms.CheckMethodPermission(got, "addnode"),
        "peer control must not be available to a published credential");
    BOOST_CHECK(!perms.CheckMethodPermission(got, "sendtoaddress"));
    BOOST_CHECK(!perms.CheckMethodPermission(got, "startmining"));
}

// ROLE_PUBLIC_SERVICE is deliberately NARROWER than ROLE_READONLY: it excludes
// READ_WALLET, because a published identity has no business enumerating
// balances. Mutation: widen the mask to ROLE_READONLY => RED.
BOOST_AUTO_TEST_CASE(c15_demoted_credential_cannot_read_wallet) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode("rpc", "rpc"));
    uint32_t got = 0;
    BOOST_REQUIRE(perms.AuthenticateUser("rpc", "rpc", got));

    BOOST_CHECK_EQUAL(got & static_cast<uint32_t>(RPCPermission::READ_WALLET), 0u);
    BOOST_CHECK(!perms.CheckMethodPermission(got, "getbalance"));
    BOOST_CHECK(!perms.CheckMethodPermission(got, "listunspent"));
}

// THE load-bearing compatibility assertion. If this fails, deploying the fix
// breaks miner MIK registration on both live chains.
// Mutation: delete the getmikattestation entry from m_methodPermissions and it
// falls back to the fail-closed ROLE_ADMIN default => RED.
BOOST_AUTO_TEST_CASE(c15_attestation_and_public_reads_still_work) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode("rpc", "rpc"));
    uint32_t got = 0;
    BOOST_REQUIRE(perms.AuthenticateUser("rpc", "rpc", got));

    BOOST_CHECK_MESSAGE(perms.CheckMethodPermission(got, "getmikattestation"),
        "demoting the credential must NOT break miner MIK registration — the "
        "attestation quorum is 3-of-4 and the credential ships inside miner "
        "binaries");

    // Explorer and miner-dashboard reads must survive too.
    BOOST_CHECK(perms.CheckMethodPermission(got, "getblockcount"));
    BOOST_CHECK(perms.CheckMethodPermission(got, "getblockchaininfo"));
    BOOST_CHECK(perms.CheckMethodPermission(got, "getmininginfo"));
}

// The fix must not cost operators their admin access — otherwise the cure
// takes admin access away from operators instead of from the default credential.
BOOST_AUTO_TEST_CASE(c15_real_credential_still_gets_admin) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode(kRealUser, kRealPass));
    uint32_t got = 0;
    BOOST_REQUIRE(perms.AuthenticateUser(kRealUser, kRealPass, got));

    BOOST_CHECK_EQUAL(got, static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
    BOOST_CHECK(perms.CheckMethodPermission(got, "stop"));
    BOOST_CHECK(perms.CheckMethodPermission(got, "dumpprivkey"));
}

// The detector exists to catch a credential that is ALREADY PUBLICLY KNOWN, so
// trivial spelling changes must not buy admin back.
// Mutation: drop the normalisation (case/trim) => the RPC/" rpc " arms go RED.
BOOST_AUTO_TEST_CASE(c15_trivial_bypasses_do_not_restore_admin) {
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential("rpc", "rpc"));
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential("RPC", "RPC"));
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential("Rpc", "rPc"));
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential(" rpc ", "\trpc\n"));

    // Published in a shipped testnet release README, directly above the seed
    // IP list, and still present on four public branches.
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential("dilithion", "dilithion123"));

    // Shape backstop — not a secret whether or not we published it.
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential("alice", "alice"));
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential("ops", "password"));
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential("ops", "changeme"));
    BOOST_CHECK(CRPCPermissions::IsKnownDefaultCredential("ops", "default"));

    // A genuine secret must NOT be flagged: a false positive here silently
    // strips an operator's admin for no reason.
    BOOST_CHECK(!CRPCPermissions::IsKnownDefaultCredential(kRealUser, kRealPass));
    BOOST_CHECK(!CRPCPermissions::IsKnownDefaultCredential("rpc", "s3cret-not-a-default"));
    BOOST_CHECK(!CRPCPermissions::IsKnownDefaultCredential("rpc", ""));
}

// getmikattestation must be EXPLICITLY mapped. Before C-15 its absence meant
// the fail-closed getter returned ROLE_ADMIN, which is precisely why the
// published credential had to be admin in production.
BOOST_AUTO_TEST_CASE(c15_attestation_is_explicitly_mapped_not_admin_by_default) {
    CRPCPermissions perms;
    const uint32_t required = perms.GetMethodPermissions("getmikattestation");

    BOOST_CHECK_EQUAL(required, static_cast<uint32_t>(RPCPermission::READ_MINING));
    BOOST_CHECK_MESSAGE(required != static_cast<uint32_t>(RPCPermission::ROLE_ADMIN),
        "getmikattestation must be explicitly mapped; inheriting the "
        "fail-closed ROLE_ADMIN default is what forced the admin credential");

    // Sanity: the fail-closed default itself is intact for genuinely unknown
    // methods. This guards against 'fixing' the above by weakening the getter.
    BOOST_CHECK_EQUAL(perms.GetMethodPermissions("nosuchmethod_zzz"),
                      static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
}

// ============================================================================
// C-15 part 2 — rotation must not kill miner attestation
// ============================================================================
//
// Legacy mode registers exactly ONE user. So setting a real rpcpassword (the
// whole point of Phase B) would delete the only user `rpc:rpc` maps to, and
// every shipped miner's attestation request would 401 — MIK registration dies
// network-wide on both chains, unrepairable by config because we do not
// control those binaries. RegisterPublicServiceIdentity() lets the admin
// credential and the attestation identity COEXIST.
//
// This is the assertion that makes the rotation safe. Mutation: skip the
// RegisterPublicServiceIdentity call => RED.

BOOST_AUTO_TEST_CASE(c15b_admin_and_attestation_identity_coexist) {
    CRPCPermissions perms;

    // Operator sets a REAL admin credential (the Phase-B end state).
    BOOST_REQUIRE(perms.InitializeLegacyMode(kRealUser, kRealPass));
    // Seed also registers the least-privilege attestation identity.
    BOOST_REQUIRE(perms.RegisterPublicServiceIdentity("rpc", "rpc"));

    // Admin still admin.
    uint32_t admin = 0;
    BOOST_REQUIRE(perms.AuthenticateUser(kRealUser, kRealPass, admin));
    BOOST_CHECK_EQUAL(admin, static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
    BOOST_CHECK(perms.CheckMethodPermission(admin, "stop"));

    // AND miners still get attestation through the published identity.
    uint32_t pub = 0;
    BOOST_REQUIRE_MESSAGE(perms.AuthenticateUser("rpc", "rpc", pub),
        "after rotation the attestation identity MUST still authenticate, or "
        "MIK registration dies network-wide on both chains");
    BOOST_CHECK_EQUAL(pub, static_cast<uint32_t>(RPCPermission::ROLE_PUBLIC_SERVICE));
    BOOST_CHECK(perms.CheckMethodPermission(pub, "getmikattestation"));
    BOOST_CHECK(!perms.CheckMethodPermission(pub, "stop"));
    BOOST_CHECK(!perms.CheckMethodPermission(pub, "dumpprivkey"));
}

// The helper must never clobber or downgrade a configured account — otherwise
// it becomes a privilege-DOWNGRADE vector against the admin user.
BOOST_AUTO_TEST_CASE(c15b_never_clobbers_an_existing_user) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode("rpc", "supersecret-not-a-default"));

    uint32_t before = 0;
    BOOST_REQUIRE(perms.AuthenticateUser("rpc", "supersecret-not-a-default", before));
    BOOST_CHECK_EQUAL(before, static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));

    // Same username, already present => must refuse.
    BOOST_CHECK(!perms.RegisterPublicServiceIdentity("rpc", "rpc"));

    // And the admin account is untouched: still admin, still its own password.
    uint32_t after = 0;
    BOOST_REQUIRE(perms.AuthenticateUser("rpc", "supersecret-not-a-default", after));
    BOOST_CHECK_EQUAL(after, static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));

    uint32_t weak = 0;
    BOOST_CHECK_MESSAGE(!perms.AuthenticateUser("rpc", "rpc", weak),
        "the weak password must NOT have been grafted onto the admin account");
}

// The identity is least-privilege by construction, not by caller courtesy.
BOOST_AUTO_TEST_CASE(c15b_identity_is_least_privilege_regardless_of_caller) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode(kRealUser, kRealPass));
    BOOST_REQUIRE(perms.RegisterPublicServiceIdentity("someservice", "somepass"));

    uint32_t got = 0;
    BOOST_REQUIRE(perms.AuthenticateUser("someservice", "somepass", got));
    BOOST_CHECK_EQUAL(got, static_cast<uint32_t>(RPCPermission::ROLE_PUBLIC_SERVICE));
    BOOST_CHECK(!perms.CheckMethodPermission(got, "stop"));
    BOOST_CHECK_EQUAL(got & static_cast<uint32_t>(RPCPermission::READ_WALLET), 0u);
}

// ============================================================================
// C-16 — CONSUMER CONTRACT: every method a consumer calls must be reachable
// by the credential that consumer actually uses.
// ============================================================================
//
// This is the test whose ABSENCE caused a production outage. C-15 was audited
// by walking the permission MAP and checking what the demoted credential could
// reach. That was the wrong direction: the break was in a method that was
// never in the map at all, which the fail-closed default silently made
// admin-only. 91 handlers exist; only 48 were mapped.
//
// So this test walks the CALLERS instead. The explorer authenticates to seed
// nodes as the published `rpc` identity; if any method it batches is not
// reachable by ROLE_PUBLIC_SERVICE, the explorer goes dark.
// Mutation: drop any one of the four C-16 map entries => RED.
BOOST_AUTO_TEST_CASE(c16_public_explorer_methods_reachable_by_published_identity) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode("rpc", "rpc"));
    uint32_t got = 0;
    BOOST_REQUIRE(perms.AuthenticateUser("rpc", "rpc", got));

    // Exactly what explorer/api/{nodes,stats,supply,holders,search}.php call.
    const char* kExplorerReads[] = {
        "getblockchaininfo", "getnetworkinfo", "getconnectioncount",
        "getholdercount", "gettopholders", "getmikdistribution",
        "getblockcount", "getblock", "getblockhash", "getrawtransaction",
    };
    for (const char* m : kExplorerReads) {
        BOOST_CHECK_MESSAGE(perms.CheckMethodPermission(got, m),
            "explorer method '" << m << "' is NOT reachable by the published "
            "identity — the explorer authenticates to seed nodes as rpc:rpc, "
            "so this blanks a public page");
    }
}

// The widening must not have re-opened anything dangerous. This is the
// guard against fixing the outage by over-granting.
BOOST_AUTO_TEST_CASE(c16_widening_did_not_reopen_dangerous_methods) {
    CRPCPermissions perms;
    BOOST_REQUIRE(perms.InitializeLegacyMode("rpc", "rpc"));
    uint32_t got = 0;
    BOOST_REQUIRE(perms.AuthenticateUser("rpc", "rpc", got));

    const char* kMustStayDenied[] = {
        "stop", "forcerebuild", "dumpprivkey", "exportmnemonic", "importprivkey",
        "encryptwallet", "walletpassphrase", "walletpassphrasechange", "walletlock",
        "addnode", "sendtoaddress", "sendrawtransaction", "startmining", "stopmining",
        "generatetoaddress", "setminingaddress", "setminingthreads", "consolidateutxos",
        "getwalletinfo", "getminingaddress", "getbalance", "listunspent",
    };
    for (const char* m : kMustStayDenied) {
        BOOST_CHECK_MESSAGE(!perms.CheckMethodPermission(got, m),
            "method '" << m << "' became reachable by the PUBLISHED credential — "
            "the C-16 widening over-granted");
    }
}

BOOST_AUTO_TEST_SUITE_END()
