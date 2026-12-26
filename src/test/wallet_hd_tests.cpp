// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <boost/test/unit_test.hpp>
#include <wallet/wallet.h>
#include <wallet/mnemonic.h>
#include <wallet/hd_derivation.h>
#include <node/utxo_set.h>
#include <node/blockchain_storage.h>
#include <node/block_index.h>
#include <consensus/chain.h>
#include <node/wallet_rescan_policy.h>
#include <test/source_scan_helpers.h>
#include <filesystem>
#include <random>
#include <cstring>
#include <fstream>
#include <thread>
#include <chrono>

// BUG #115: the pre-generation base is read FROM THE WALLET at each site
// (hd_base), never pinned to a literal. a8 measured why: a deliberate
// HD_GAP_LIMIT change SURVIVES the relational assertion while breaking the
// relation KILLS it. The relation tests the invariant that must hold; a
// literal would test a policy value that is allowed to move -- and a suite
// that reddens on a legitimate change is one that gets excluded from CI,
// which is exactly the history these files are recovering from.
#include <test/hd_pregen.h>

extern CChainState g_chainstate;

BOOST_AUTO_TEST_SUITE(wallet_hd_tests)

// ============================================================================
// HD Wallet Generation Tests
// ============================================================================

BOOST_AUTO_TEST_CASE(generate_hd_wallet_test) {
    CWallet wallet;
    std::string mnemonic;

    // Generate new HD wallet
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Verify mnemonic is valid
    BOOST_CHECK(CMnemonic::Validate(mnemonic));

    // Verify wallet is marked as HD
    BOOST_CHECK(wallet.IsHDWallet());

    // Verify HD wallet info
    uint32_t account, external_idx, internal_idx;
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, external_idx, internal_idx));
    BOOST_CHECK_EQUAL(account, 0);
    BOOST_CHECK_EQUAL(external_idx, hd_base);  // nothing derived yet: the index sits at the pre-generated count
    BOOST_CHECK_EQUAL(internal_idx, 0);
}

BOOST_AUTO_TEST_CASE(initialize_hd_wallet_from_mnemonic_test) {
    CWallet wallet;

    // Known mnemonic for reproducibility
    std::string mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absorb";

    // Initialize HD wallet
    BOOST_REQUIRE(wallet.InitializeHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Verify wallet is HD
    BOOST_CHECK(wallet.IsHDWallet());

    // Verify initial state
    uint32_t account, external_idx, internal_idx;
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, external_idx, internal_idx));
    BOOST_CHECK_EQUAL(account, 0);
    BOOST_CHECK_EQUAL(external_idx, hd_base);
    BOOST_CHECK_EQUAL(internal_idx, 0);
}

BOOST_AUTO_TEST_CASE(hd_wallet_reject_invalid_mnemonic_test) {
    CWallet wallet;

    // Invalid mnemonic (wrong checksum)
    std::string bad_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";

    // Should fail
    BOOST_CHECK(!wallet.InitializeHDWallet(bad_mnemonic));
    BOOST_CHECK(!wallet.IsHDWallet());
}

BOOST_AUTO_TEST_CASE(hd_wallet_reject_duplicate_initialization_test) {
    CWallet wallet;
    std::string mnemonic;

    // First initialization should succeed
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Second initialization should fail (wallet already has keys)
    std::string mnemonic2;
    BOOST_CHECK(!wallet.GenerateHDWallet(mnemonic2));
}

// ============================================================================
// Address Derivation Tests
// ============================================================================

BOOST_AUTO_TEST_CASE(derive_receive_addresses_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Derive multiple receive addresses
    CDilithiumAddress addr1 = wallet.GetNewHDAddress();
    CDilithiumAddress addr2 = wallet.GetNewHDAddress();
    CDilithiumAddress addr3 = wallet.GetNewHDAddress();

    // All should be valid and unique
    BOOST_CHECK(addr1.IsValid());
    BOOST_CHECK(addr2.IsValid());
    BOOST_CHECK(addr3.IsValid());
    BOOST_CHECK(!(addr1 == addr2));
    BOOST_CHECK(!(addr2 == addr3));
    BOOST_CHECK(!(addr1 == addr3));

    // Verify chain index updated
    uint32_t account, external_idx, internal_idx;
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, external_idx, internal_idx));
    BOOST_CHECK_EQUAL(external_idx, hd_base + 3);  // pre-generated, then 3 derived here
}

BOOST_AUTO_TEST_CASE(derive_change_addresses_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Derive multiple change addresses
    CDilithiumAddress change1 = wallet.GetChangeAddress();
    CDilithiumAddress change2 = wallet.GetChangeAddress();

    // All should be valid and unique
    BOOST_CHECK(change1.IsValid());
    BOOST_CHECK(change2.IsValid());
    BOOST_CHECK(!(change1 == change2));

    // Verify chain index updated
    uint32_t account, external_idx, internal_idx;
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, external_idx, internal_idx));
    BOOST_CHECK_EQUAL(internal_idx, 2);
}

BOOST_AUTO_TEST_CASE(derive_custom_path_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Derive address at custom path
    CDilithiumAddress addr = wallet.DeriveAddress("m/44'/573'/0'/0'/5'");
    BOOST_CHECK(addr.IsValid());

    // Verify path lookup
    CHDKeyPath path;
    BOOST_REQUIRE(wallet.GetAddressPath(addr, path));
    BOOST_CHECK_EQUAL(path.ToString(), "m/44'/573'/0'/0'/5'");
}

BOOST_AUTO_TEST_CASE(derive_invalid_path_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Invalid paths should return empty address
    CDilithiumAddress addr1 = wallet.DeriveAddress("m/44/573/0/0/0");  // Not hardened
    CDilithiumAddress addr2 = wallet.DeriveAddress("m/44'/999'/0'/0'/0'");  // Wrong coin type
    CDilithiumAddress addr3 = wallet.DeriveAddress("invalid");

    BOOST_CHECK(!addr1.IsValid());
    BOOST_CHECK(!addr2.IsValid());
    BOOST_CHECK(!addr3.IsValid());
}

BOOST_AUTO_TEST_CASE(address_path_lookup_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Generate some addresses
    CDilithiumAddress receive1 = wallet.GetNewHDAddress();
    CDilithiumAddress receive2 = wallet.GetNewHDAddress();
    CDilithiumAddress change1 = wallet.GetChangeAddress();

    // Verify path lookups
    CHDKeyPath path1, path2, path3;
    BOOST_REQUIRE(wallet.GetAddressPath(receive1, path1));
    BOOST_REQUIRE(wallet.GetAddressPath(receive2, path2));
    BOOST_REQUIRE(wallet.GetAddressPath(change1, path3));

    BOOST_CHECK_EQUAL(path1.ToString(), hdtest::ExternalPath(hd_base + 0));  // the FIRST address derived after the pre-generated block
    BOOST_CHECK_EQUAL(path2.ToString(), hdtest::ExternalPath(hd_base + 1));
    BOOST_CHECK_EQUAL(path3.ToString(), "m/44'/573'/0'/1'/0'");
}

// ============================================================================
// Mnemonic Export Tests
// ============================================================================

BOOST_AUTO_TEST_CASE(export_mnemonic_test) {
    CWallet wallet;
    std::string original_mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(original_mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Export mnemonic (wallet not encrypted, should work)
    std::string exported_mnemonic;
    BOOST_REQUIRE(wallet.ExportMnemonic(exported_mnemonic));

    // Should match original
    BOOST_CHECK_EQUAL(exported_mnemonic, original_mnemonic);
}

BOOST_AUTO_TEST_CASE(export_mnemonic_from_initialized_wallet_test) {
    CWallet wallet;
    std::string mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absorb";

    BOOST_REQUIRE(wallet.InitializeHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Export should return same mnemonic
    std::string exported;
    BOOST_REQUIRE(wallet.ExportMnemonic(exported));
    BOOST_CHECK_EQUAL(exported, mnemonic);
}

BOOST_AUTO_TEST_CASE(export_mnemonic_non_hd_wallet_test) {
    CWallet wallet;

    // Non-HD wallet should fail to export mnemonic
    std::string mnemonic;
    BOOST_CHECK(!wallet.ExportMnemonic(mnemonic));
}

// R5-2.1: ExportMnemonic's two early refusals (not an HD wallet; locked) used to
// return before touching the caller's buffer, so a caller that reused a
// non-empty string kept its previous contents and could read the refusal as
// data. The buffer must be empty AND its bytes cleansed (not merely cleared).
namespace {
std::string StaleSecret() { return std::string(200, 'S'); }  // > SSO, lives on the heap
// Reads the bytes of the (already cleared) string's retained allocation.
bool AllocationIsZero(const char* p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i] != 0) return false;
    return true;
}
}

BOOST_AUTO_TEST_CASE(export_mnemonic_refusal_not_hd_empties_caller_buffer_test) {
    CWallet wallet;  // not an HD wallet: first early refusal
    std::string buf = StaleSecret();
    const char* p = buf.data();
    const size_t n = buf.size();
    BOOST_CHECK(!wallet.ExportMnemonic(buf));
    BOOST_CHECK(buf.empty());
    if (buf.capacity() >= n && buf.data() == p) {
        BOOST_CHECK(AllocationIsZero(p, n));
    }
}

BOOST_AUTO_TEST_CASE(export_mnemonic_refusal_locked_empties_caller_buffer_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    BOOST_REQUIRE(wallet.EncryptWallet("R5TwoOneRefusal99!##"));
    wallet.Lock();  // second early refusal
    std::string buf = StaleSecret();
    const char* p = buf.data();
    const size_t n = buf.size();
    BOOST_CHECK(!wallet.ExportMnemonic(buf));
    BOOST_CHECK(buf.empty());
    if (buf.capacity() >= n && buf.data() == p) {
        BOOST_CHECK(AllocationIsZero(p, n));
    }
}

// ============================================================================
// Wallet Persistence Tests
// ============================================================================

BOOST_AUTO_TEST_CASE(save_and_load_hd_wallet_test) {
    std::string filename = "test_hd_wallet.dat";
    std::string original_mnemonic;

    // Create and save HD wallet
    uint32_t hd_base = 0;  // BUG #115 relational base; set in the save scope
    {
        CWallet wallet;
        BOOST_REQUIRE(wallet.GenerateHDWallet(original_mnemonic));
        // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
        // Declared ABOVE both scopes: the assertion lives in the LOAD block while
        // the wallet that pre-generated these lives in the SAVE block.
        hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());

        // Generate some addresses
        CDilithiumAddress addr1 = wallet.GetNewHDAddress();
        CDilithiumAddress addr2 = wallet.GetNewHDAddress();
        CDilithiumAddress change1 = wallet.GetChangeAddress();

        // Save wallet
        BOOST_REQUIRE(wallet.Save(filename));
    }

    // Load wallet and verify
    {
        CWallet loaded_wallet;
        BOOST_REQUIRE(loaded_wallet.Load(filename));

        // Verify it's an HD wallet
        BOOST_CHECK(loaded_wallet.IsHDWallet());

        // Verify HD state
        uint32_t account, external_idx, internal_idx;
        BOOST_REQUIRE(loaded_wallet.GetHDWalletInfo(account, external_idx, internal_idx));
        BOOST_CHECK_EQUAL(account, 0);
        BOOST_CHECK_EQUAL(external_idx, hd_base + 2);  // pre-generated, then 2 derived before the save
        BOOST_CHECK_EQUAL(internal_idx, 1);

        // Verify mnemonic
        std::string loaded_mnemonic;
        BOOST_REQUIRE(loaded_wallet.ExportMnemonic(loaded_mnemonic));
        BOOST_CHECK_EQUAL(loaded_mnemonic, original_mnemonic);

        // Verify can derive more addresses
        CDilithiumAddress new_addr = loaded_wallet.GetNewHDAddress();
        BOOST_CHECK(new_addr.IsValid());
    }

    // Cleanup
    std::remove(filename.c_str());
}

BOOST_AUTO_TEST_CASE(load_v1_wallet_as_non_hd_test) {
    // This test verifies backward compatibility
    // A v1 wallet file should load as non-HD wallet
    // (We'd need to create a v1 wallet file for this test)
    // For now, just verify that a newly created non-HD wallet saves as v1

    std::string filename = "test_v1_wallet.dat";

    // Create non-HD wallet (legacy mode)
    {
        CWallet wallet;
        // Don't initialize as HD
        wallet.GenerateNewKey();  // Generate regular key
        BOOST_REQUIRE(wallet.Save(filename));
    }

    // Load and verify it's not HD
    {
        CWallet loaded;
        BOOST_REQUIRE(loaded.Load(filename));
        BOOST_CHECK(!loaded.IsHDWallet());
    }

    std::remove(filename.c_str());
}

BOOST_AUTO_TEST_CASE(hd_wallet_deterministic_addresses_test) {
    std::string mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absorb";

    // Create first wallet
    CWallet wallet1;
    BOOST_REQUIRE(wallet1.InitializeHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet1.GetAddresses().size());
    (void)hd_base;
    CDilithiumAddress addr1_1 = wallet1.GetNewHDAddress();
    CDilithiumAddress addr1_2 = wallet1.GetNewHDAddress();

    // Create second wallet with same mnemonic
    CWallet wallet2;
    BOOST_REQUIRE(wallet2.InitializeHDWallet(mnemonic));
    CDilithiumAddress addr2_1 = wallet2.GetNewHDAddress();
    CDilithiumAddress addr2_2 = wallet2.GetNewHDAddress();

    // Addresses should be identical
    BOOST_CHECK(addr1_1 == addr2_1);
    BOOST_CHECK(addr1_2 == addr2_2);
}

// ============================================================================
// Wallet Encryption with HD Tests
// ============================================================================

BOOST_AUTO_TEST_CASE(encrypt_hd_wallet_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Generate an address before encryption
    CDilithiumAddress addr_before = wallet.GetNewHDAddress();
    BOOST_CHECK(addr_before.IsValid());

    // Encrypt wallet - avoid common password substrings
    std::string passphrase = "MyUniqueKey472!##";
    BOOST_REQUIRE(wallet.EncryptWallet(passphrase));

    // Verify wallet is encrypted
    BOOST_CHECK(wallet.IsCrypted());

    // Lock wallet to test locked behavior
    // (wallet stays unlocked for 60 seconds after encryption for user convenience)
    wallet.Lock();
    BOOST_CHECK(wallet.IsLocked());

    // Cannot generate addresses while locked
    CDilithiumAddress addr_locked = wallet.GetNewHDAddress();
    BOOST_CHECK(!addr_locked.IsValid());

    // Cannot export mnemonic while locked
    std::string exported;
    BOOST_CHECK(!wallet.ExportMnemonic(exported));

    // Unlock wallet
    BOOST_REQUIRE(wallet.Unlock(passphrase));
    BOOST_CHECK(!wallet.IsLocked());

    // Now can generate addresses
    CDilithiumAddress addr_after = wallet.GetNewHDAddress();
    BOOST_CHECK(addr_after.IsValid());

    // Can export mnemonic
    BOOST_REQUIRE(wallet.ExportMnemonic(exported));
    BOOST_CHECK_EQUAL(exported, mnemonic);
}

// WAL-3: `walletpassphrase <timeout>` must re-lock the export paths (dumpprivkey /
// exportmnemonic) the same way it already re-locks spending. Before the fix,
// GetKeyUnlocked() and ExportMnemonic() gated on the raw fWalletUnlocked bool, which
// CheckUnlockTimeout() never flipped for anyone in production (zero callers), so a
// timed-out unlock never expired the export paths. They must now consult
// _IsUnlockValidNoLock() -- the same time-aware predicate SignTransaction already
// uses for spends (wallet.cpp ~L5039) -- so a short `walletpassphrase` timeout
// re-locks exports exactly like it re-locks a spend.
BOOST_AUTO_TEST_CASE(export_paths_honour_unlock_timeout_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));

    CDilithiumAddress addr = wallet.GetNewHDAddress();
    BOOST_REQUIRE(addr.IsValid());

    std::string passphrase = "WalThreeTimeout99!##";
    BOOST_REQUIRE(wallet.EncryptWallet(passphrase));
    wallet.Lock();
    BOOST_CHECK(wallet.IsLocked());

    // Unlock with a short (2s) timeout -- mirrors the existing Test_TimeoutLock
    // pattern in wallet_encryption_integration_tests.cpp for the spend path.
    BOOST_REQUIRE(wallet.Unlock(passphrase, 2));
    BOOST_CHECK(!wallet.IsLocked());

    // Positive control: before expiry, both export paths succeed unchanged.
    std::string exportedBefore;
    BOOST_CHECK(wallet.ExportMnemonic(exportedBefore));
    BOOST_CHECK_EQUAL(exportedBefore, mnemonic);

    CKey keyBefore;
    BOOST_CHECK(wallet.GetKey(addr, keyBefore));
    BOOST_CHECK(keyBefore.IsValid());

    // Let the unlock timeout expire.
    std::this_thread::sleep_for(std::chrono::seconds(3));

    // Both export paths (the ones dumpprivkey/exportmnemonic call in production)
    // must now fail, exactly as a spend would past the same timeout.
    std::string exportedAfter;
    BOOST_CHECK(!wallet.ExportMnemonic(exportedAfter));

    CKey keyAfter;
    BOOST_CHECK(!wallet.GetKey(addr, keyAfter));
}

BOOST_AUTO_TEST_CASE(save_load_encrypted_hd_wallet_test) {
    std::string filename = "test_encrypted_hd.dat";
    std::string mnemonic;
    std::string passphrase = "SecurePass456!##";

    // Create, encrypt, and save
    {
        CWallet wallet;
        BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
        // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
        const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
        (void)hd_base;

        CDilithiumAddress addr1 = wallet.GetNewHDAddress();
        CDilithiumAddress addr2 = wallet.GetNewHDAddress();

        BOOST_REQUIRE(wallet.EncryptWallet(passphrase));
        BOOST_REQUIRE(wallet.Save(filename));
    }

    // Load encrypted wallet
    {
        CWallet loaded;
        BOOST_REQUIRE(loaded.Load(filename));

        // Should be encrypted and locked
        BOOST_CHECK(loaded.IsCrypted());
        BOOST_CHECK(loaded.IsLocked());
        BOOST_CHECK(loaded.IsHDWallet());

        // Cannot access HD features while locked
        CDilithiumAddress addr = loaded.GetNewHDAddress();
        BOOST_CHECK(!addr.IsValid());

        // Unlock
        BOOST_REQUIRE(loaded.Unlock(passphrase));

        // Now can access
        CDilithiumAddress new_addr = loaded.GetNewHDAddress();
        BOOST_CHECK(new_addr.IsValid());

        // Verify mnemonic
        std::string loaded_mnemonic;
        BOOST_REQUIRE(loaded.ExportMnemonic(loaded_mnemonic));
        BOOST_CHECK_EQUAL(loaded_mnemonic, mnemonic);
    }

    std::remove(filename.c_str());
}

BOOST_AUTO_TEST_CASE(encrypted_hd_wallet_wrong_passphrase_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    std::string passphrase = "MyFreshKey8472!##";  // No common password substrings
    BOOST_REQUIRE(wallet.EncryptWallet(passphrase));

    // Lock wallet
    wallet.Lock();
    BOOST_CHECK(wallet.IsLocked());

    // Try wrong passphrase (must be 16+ chars with digit+special to test actual wrong password)
    BOOST_CHECK(!wallet.Unlock("NotThisString99!#"));
    BOOST_CHECK(wallet.IsLocked());

    // Wait 1.1 seconds to bypass rate limiting (exponential backoff after failed attempt)
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));

    // Try correct passphrase
    BOOST_REQUIRE(wallet.Unlock(passphrase));
    BOOST_CHECK(!wallet.IsLocked());
}

// ============================================================================
// Restore Workflow Tests
// ============================================================================

BOOST_AUTO_TEST_CASE(restore_hd_wallet_test) {
    std::string mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absorb";

    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(mnemonic));

    // Verify wallet is HD
    BOOST_CHECK(wallet.IsHDWallet());

    // Verify can generate addresses
    CDilithiumAddress addr1 = wallet.GetNewHDAddress();
    CDilithiumAddress addr2 = wallet.GetNewHDAddress();
    BOOST_CHECK(addr1.IsValid());
    BOOST_CHECK(addr2.IsValid());
}

// ============================================================================
// Edge Cases and Error Handling
// ============================================================================

BOOST_AUTO_TEST_CASE(hd_wallet_empty_passphrase_test) {
    CWallet wallet;
    std::string mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absorb";

    // Empty passphrase should work (BIP39 allows it)
    BOOST_REQUIRE(wallet.InitializeHDWallet(mnemonic, ""));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;
    BOOST_CHECK(wallet.IsHDWallet());
}

BOOST_AUTO_TEST_CASE(hd_wallet_with_passphrase_test) {
    std::string mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absorb";

    // Same mnemonic, different passphrases = different wallets
    CWallet wallet1, wallet2;
    BOOST_REQUIRE(wallet1.InitializeHDWallet(mnemonic, ""));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet1.GetAddresses().size());
    (void)hd_base;
    BOOST_REQUIRE(wallet2.InitializeHDWallet(mnemonic, "passphrase"));

    CDilithiumAddress addr1 = wallet1.GetNewHDAddress();
    CDilithiumAddress addr2 = wallet2.GetNewHDAddress();

    // Addresses should be different (different seeds)
    BOOST_CHECK(!(addr1 == addr2));
}

BOOST_AUTO_TEST_CASE(hd_wallet_many_addresses_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Generate addresses to verify no issues
    // Note: Reduced from 100 to 10 for CI - Dilithium3 key generation is slow
    std::vector<CDilithiumAddress> addresses;
    for (int i = 0; i < 10; i++) {
        CDilithiumAddress addr = wallet.GetNewHDAddress();
        BOOST_REQUIRE(addr.IsValid());
        addresses.push_back(addr);
    }

    // Verify all unique
    for (size_t i = 0; i < addresses.size(); i++) {
        for (size_t j = i + 1; j < addresses.size(); j++) {
            BOOST_CHECK(!(addresses[i] == addresses[j]));
        }
    }

    // Verify chain index
    uint32_t account, external_idx, internal_idx;
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, external_idx, internal_idx));
    BOOST_CHECK_EQUAL(external_idx, hd_base + 10);  // pre-generated, then 10 derived here
}

BOOST_AUTO_TEST_CASE(hd_wallet_path_validation_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Test various invalid paths
    BOOST_CHECK(!wallet.DeriveAddress("m/44'/573'/0'/2'/0'").IsValid());  // change must be 0 or 1
    BOOST_CHECK(!wallet.DeriveAddress("m/44'/573'/0'").IsValid());  // Too short
    BOOST_CHECK(!wallet.DeriveAddress("m/44'/999'/0'/0'/0'").IsValid());  // Wrong coin type
    BOOST_CHECK(!wallet.DeriveAddress("m/43'/573'/0'/0'/0'").IsValid());  // Wrong purpose
}

BOOST_AUTO_TEST_CASE(concurrent_address_generation_test) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));
    // RELATIONAL BASE: what this wallet actually pre-generated (BUG #115).
    const uint32_t hd_base = static_cast<uint32_t>(wallet.GetAddresses().size());
    (void)hd_base;

    // Sequential generation should maintain state correctly
    CDilithiumAddress addr1 = wallet.GetNewHDAddress();
    CDilithiumAddress change1 = wallet.GetChangeAddress();
    CDilithiumAddress addr2 = wallet.GetNewHDAddress();
    CDilithiumAddress change2 = wallet.GetChangeAddress();
    CDilithiumAddress addr3 = wallet.GetNewHDAddress();

    // Verify all unique
    BOOST_CHECK(!(addr1 == addr2));
    BOOST_CHECK(!(addr2 == addr3));
    BOOST_CHECK(!(change1 == change2));
    BOOST_CHECK(!(addr1 == change1));

    // Verify paths
    CHDKeyPath path1, path2, path3, pathc1, pathc2;
    BOOST_REQUIRE(wallet.GetAddressPath(addr1, path1));
    BOOST_REQUIRE(wallet.GetAddressPath(addr2, path2));
    BOOST_REQUIRE(wallet.GetAddressPath(addr3, path3));
    BOOST_REQUIRE(wallet.GetAddressPath(change1, pathc1));
    BOOST_REQUIRE(wallet.GetAddressPath(change2, pathc2));

    BOOST_CHECK_EQUAL(path1.ToString(), hdtest::ExternalPath(hd_base + 0));
    BOOST_CHECK_EQUAL(path2.ToString(), hdtest::ExternalPath(hd_base + 1));
    BOOST_CHECK_EQUAL(path3.ToString(), hdtest::ExternalPath(hd_base + 2));
    BOOST_CHECK_EQUAL(pathc1.ToString(), "m/44'/573'/0'/1'/0'");
    BOOST_CHECK_EQUAL(pathc2.ToString(), "m/44'/573'/0'/1'/1'");
}

// ============================================================================
// WAL-1: restore discovers used addresses; --rescan is honoured
// ============================================================================
//
// The node glue (dilithion-node.cpp and dilv-node.cpp) decides with
// WalletRescan::ShouldFullRescan and discovers with WalletRescan::DiscoverBeforeScan
// (node/wallet_rescan_policy.h). These tests drive those same functions with a real
// CWallet and CUTXOSet, and scan both binaries' source so neither can drift.

namespace {

const char* kWal1Mnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absorb";

struct Wal1Fixture {
    CUTXOSet utxo;
    std::string path;
    CDilithiumAddress recvFar;    // external index well past the pre-derived window
    CDilithiumAddress changeLow;  // internal index 3 (restore pre-derives no change addresses)
    CBlock block;                 // block 1: one transaction paying both addresses
    uint256 blockHash;

    Wal1Fixture() {
        static int n = 0;
        path = (std::filesystem::temp_directory_path() /
                ("wal1_utxo_" + std::to_string(std::random_device{}()) + "_" + std::to_string(n++)))
                   .string();
        std::filesystem::create_directories(path);
        BOOST_REQUIRE(utxo.Open(path, true));

        // Derive the two "used in the past" addresses from the same phrase in a
        // separate wallet, then pay each of them in one block that is also in the
        // UTXO set.
        CWallet source;
        BOOST_REQUIRE(source.RestoreHDWallet(kWal1Mnemonic));
        recvFar = source.DeriveAddress("m/44'/573'/0'/0'/25'");
        changeLow = source.DeriveAddress("m/44'/573'/0'/1'/3'");
        BOOST_REQUIRE(recvFar.IsValid());
        BOOST_REQUIRE(changeLow.IsValid());

        CTransaction tx;
        tx.nVersion = 1;
        tx.nLockTime = 0;
        std::vector<uint8_t> scriptSig = {0x04, 0x01, 0x00, 0x00, 0x00};
        tx.vin.push_back(CTxIn(COutPoint(), scriptSig));  // coinbase-form input
        tx.vout.push_back(CTxOut(7 * COIN, ScriptFor(recvFar)));
        tx.vout.push_back(CTxOut(5 * COIN, ScriptFor(changeLow)));
        CTransactionRef txRef = MakeTransactionRef(tx);

        std::vector<uint8_t> vtx = {0x01};  // compact-size count = 1
        const std::vector<uint8_t> txBytes = txRef->Serialize();
        vtx.insert(vtx.end(), txBytes.begin(), txBytes.end());
        block.nVersion = 1;
        block.vtx = vtx;
        memset(blockHash.data, 0x77, 32);

        // Present in the (on-disk) UTXO set as ordinary outputs (no maturity wait).
        for (uint32_t i = 0; i < 2; ++i) {
            BOOST_REQUIRE(utxo.AddUTXO(COutPoint(txRef->GetHash(), i), tx.vout[i], 1, false));
        }
        BOOST_REQUIRE(utxo.Flush());  // ForEach iterates the on-disk set
    }
    ~Wal1Fixture() {
        utxo.Close();
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }

    static std::vector<uint8_t> ScriptFor(const CDilithiumAddress& addr) {
        const std::vector<uint8_t> pkh = CWallet::GetPubKeyHashFromAddress(addr);
        BOOST_REQUIRE(!pkh.empty());
        const std::vector<uint8_t> script = WalletCrypto::CreateScriptPubKey(pkh);
        BOOST_REQUIRE(WalletCrypto::ExtractPubKeyHash(script) == pkh);
        return script;
    }
};

bool WalletHas(const CWallet& w, const CDilithiumAddress& a) {
    for (const auto& have : w.GetAddresses()) {
        if (have == a) return true;
    }
    return false;
}

} // namespace

// AC-17: a restored wallet whose phrase was used at external index 25 and internal
// index 3 finds both through the shared discovery step, and the balance includes both.
BOOST_AUTO_TEST_CASE(wal1_restore_discovers_used_external_and_change_addresses) {
    Wal1Fixture f;
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));

    BOOST_REQUIRE(!WalletHas(wallet, f.recvFar));   // beyond the pre-derived window
    BOOST_REQUIRE(!WalletHas(wallet, f.changeLow)); // no change addresses pre-derived
    BOOST_CHECK_EQUAL(wallet.GetAvailableBalance(f.utxo, 1000), 0);

    const size_t discovered = WalletRescan::DiscoverBeforeScan(
        wallet, f.utxo, /*restoredThisBoot=*/true, /*configRescan=*/false);

    BOOST_CHECK_EQUAL(discovered, 2u);
    BOOST_CHECK(WalletHas(wallet, f.recvFar));
    BOOST_CHECK(WalletHas(wallet, f.changeLow));

    // The scan that follows discovery (here: block 1 connecting) now sees the
    // payments to both addresses, so the balance includes both (AC-17, AC-19).
    wallet.blockConnected(f.block, 1, f.blockHash);
    BOOST_CHECK_EQUAL(wallet.GetAvailableBalance(f.utxo, 1000), 12 * COIN);
}

// AC-19 (why the order matters): the same block seen BEFORE discovery finds nothing,
// because the wallet does not yet own the two addresses it pays.
BOOST_AUTO_TEST_CASE(wal1_scan_before_discovery_misses_the_payments) {
    Wal1Fixture f;
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    wallet.blockConnected(f.block, 1, f.blockHash);
    BOOST_CHECK_EQUAL(wallet.GetAvailableBalance(f.utxo, 1000), 0);
}

// AC-18: --rescan on an existing, fully synced wallet takes the full-scan branch
// AND runs discovery; without either trigger an in-sync wallet does neither.
BOOST_AUTO_TEST_CASE(wal1_rescan_flag_forces_full_scan_and_discovery) {
    using WalletRescan::ShouldFullRescan;
    using WalletRescan::ShouldDiscoverHDChains;

    // In sync, no trigger: neither.
    BOOST_CHECK(!ShouldFullRescan(false, false, 100, 100));
    BOOST_CHECK(!ShouldDiscoverHDChains(false, false));
    // Behind the tip: incremental, not full.
    BOOST_CHECK(!ShouldFullRescan(false, false, 90, 100));
    // --rescan on a synced wallet: full scan + discovery.
    BOOST_CHECK(ShouldFullRescan(false, true, 100, 100));
    BOOST_CHECK(ShouldDiscoverHDChains(false, true));
    // Restored this boot: full scan + discovery regardless of heights.
    BOOST_CHECK(ShouldFullRescan(true, false, 100, 100));
    BOOST_CHECK(ShouldDiscoverHDChains(true, false));
    // Long-standing full-scan cases are kept (no discovery for them).
    BOOST_CHECK(ShouldFullRescan(false, false, -1, 100));
    BOOST_CHECK(ShouldFullRescan(false, false, 101, 100));
    BOOST_CHECK(!ShouldDiscoverHDChains(false, false));

    // Existing wallet + --rescan: discovery picks up used addresses it missed.
    Wal1Fixture f;
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    BOOST_CHECK_EQUAL(
        WalletRescan::DiscoverBeforeScan(wallet, f.utxo, false, false), 0u);  // no trigger: no-op
    BOOST_CHECK(!WalletHas(wallet, f.recvFar));
    BOOST_CHECK_EQUAL(
        WalletRescan::DiscoverBeforeScan(wallet, f.utxo, false, true), 2u);
    BOOST_CHECK(WalletHas(wallet, f.recvFar));
}

// AC-20: a restore with no history discovers nothing and leaves the wallet as it was.
BOOST_AUTO_TEST_CASE(wal1_restore_without_history_discovers_zero) {
    CUTXOSet empty;
    const std::string path = (std::filesystem::temp_directory_path() /
                              ("wal1_empty_" + std::to_string(std::random_device{}()))).string();
    std::filesystem::create_directories(path);
    BOOST_REQUIRE(empty.Open(path, true));

    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    uint32_t account = 0, extBefore = 0, intBefore = 0, extAfter = 0, intAfter = 0;
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, extBefore, intBefore));
    BOOST_CHECK_EQUAL(WalletRescan::DiscoverBeforeScan(wallet, empty, true, false), 0u);
    // Nothing used: the chain indexes do not move (the scan only caches look-ahead).
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, extAfter, intAfter));
    BOOST_CHECK_EQUAL(extAfter, extBefore);
    BOOST_CHECK_EQUAL(intAfter, intBefore);

    empty.Close();
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
}

namespace {

// A two-block chain on the REAL chain state and block store: block 0 pays nobody
// the wallet owns, block 1 pays the index-25 receive address and the index-3 change
// address. The wallet is driven by the production load-time sync function, which
// calls the real CWallet::RescanFromHeight over this chain.
struct Wal1Chain {
    Wal1Fixture f;
    CBlockchainDB db;
    std::string dbPath;
    std::string walletPath;

    static std::vector<uint8_t> OneTxVtx(const CTransactionRef& tx) {
        std::vector<uint8_t> vtx = {0x01};
        const std::vector<uint8_t> b = tx->Serialize();
        vtx.insert(vtx.end(), b.begin(), b.end());
        return vtx;
    }

    Wal1Chain() {
        static int n = 0;
        const std::string tag = std::to_string(std::random_device{}()) + "_" + std::to_string(n++);
        dbPath = (std::filesystem::temp_directory_path() / ("wal1_chain_" + tag)).string();
        walletPath = (std::filesystem::temp_directory_path() / ("wal1_wallet_" + tag + ".dat")).string();
        std::filesystem::create_directories(dbPath);
        BOOST_REQUIRE(db.Open(dbPath, true));
        g_chainstate.Cleanup();

        CTransaction cb;
        cb.nVersion = 1;
        cb.nLockTime = 0;
        cb.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, 0x00, 0x00, 0x00, 0x00}));
        cb.vout.push_back(CTxOut(1 * COIN, std::vector<uint8_t>(25, 0x11)));
        CBlock genesis;
        genesis.nVersion = 1;
        genesis.vtx = OneTxVtx(MakeTransactionRef(cb));
        uint256 hash0;
        memset(hash0.data, 0x66, 32);

        f.block.hashPrevBlock = hash0;
        BOOST_REQUIRE(db.WriteBlock(hash0, genesis));
        BOOST_REQUIRE(db.WriteBlock(f.blockHash, f.block));

        CBlockIndex* prev = nullptr;
        const uint256 hashes[2] = {hash0, f.blockHash};
        for (int h = 0; h < 2; ++h) {
            auto idx = std::make_unique<CBlockIndex>();
            idx->nHeight = h;
            idx->phashBlock = hashes[h];
            idx->pprev = prev;
            idx->nStatus = CBlockIndex::BLOCK_VALID_HEADER | CBlockIndex::BLOCK_HAVE_DATA;
            CBlockIndex* raw = idx.get();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hashes[h], std::move(idx)));
            if (prev) prev->pnext = raw;
            prev = raw;
        }
        g_chainstate.SetTip(prev);
    }
    ~Wal1Chain() {
        g_chainstate.Cleanup();
        db.Close();
        std::error_code ec;
        std::filesystem::remove_all(dbPath, ec);
        std::filesystem::remove(walletPath, ec);
    }
    int ChainHeight() const { return g_chainstate.GetHeight(); }
};

bool HasEntry(const std::vector<CWalletTx>& outs, const CDilithiumAddress& a, int64_t value) {
    for (const auto& o : outs) {
        if (o.address == a && o.nValue == value) return true;
    }
    return false;
}

} // namespace

// AC-17/19 through the production sequence: the shared load-time sync runs the real
// RescanFromHeight over a real chain. A phrase-restored wallet gets BOTH payments (the
// index-25 receive and the index-3 change) into its balance AND its transaction
// history, and the entries survive a save and reopen.
BOOST_AUTO_TEST_CASE(wal1_sync_restore_finds_history_and_persists) {
    Wal1Chain c;
    BOOST_REQUIRE_EQUAL(c.ChainHeight(), 1);
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    wallet.SetWalletFile(c.walletPath);

    const WalletRescan::SyncResult r = WalletRescan::SyncWalletAtLoad(
        wallet, c.f.utxo, g_chainstate, c.db, /*restoredThisBoot=*/true, /*configRescan=*/false,
        wallet.GetBestBlockHeight(), c.ChainHeight());
    BOOST_CHECK_EQUAL(r.discovered, 2u);
    BOOST_CHECK(r.mode == WalletRescan::SyncMode::FULL);
    BOOST_CHECK(r.scanOk);
    BOOST_CHECK_EQUAL(wallet.GetBestBlockHeight(), 1);
    BOOST_CHECK_EQUAL(wallet.GetAvailableBalance(c.f.utxo, 1000), 12 * COIN);
    BOOST_CHECK(HasEntry(wallet.ListAllOutputs(1000), c.f.recvFar, 7 * COIN));
    BOOST_CHECK(HasEntry(wallet.ListAllOutputs(1000), c.f.changeLow, 5 * COIN));

    BOOST_REQUIRE(wallet.Save(c.walletPath));
    CWallet reopened;
    BOOST_REQUIRE(reopened.Load(c.walletPath));
    BOOST_CHECK_EQUAL(reopened.GetBestBlockHeight(), 1);
    BOOST_CHECK(HasEntry(reopened.ListAllOutputs(1000), c.f.recvFar, 7 * COIN));
    BOOST_CHECK(HasEntry(reopened.ListAllOutputs(1000), c.f.changeLow, 5 * COIN));
    BOOST_CHECK_EQUAL(reopened.GetAvailableBalance(c.f.utxo, 1000), 12 * COIN);
}

// The wrong order loses the history: a scan with no discovery first finds nothing,
// and discovering AFTER the scan adds the addresses but the history stays missing.
BOOST_AUTO_TEST_CASE(wal1_sync_discovery_after_rescan_misses_history) {
    Wal1Chain c;
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));

    // Scan first (no discovery trigger; wallet_height -1 forces the full scan).
    const WalletRescan::SyncResult r = WalletRescan::SyncWalletAtLoad(
        wallet, c.f.utxo, g_chainstate, c.db, false, false, -1, c.ChainHeight());
    BOOST_CHECK_EQUAL(r.discovered, 0u);
    BOOST_CHECK(r.mode == WalletRescan::SyncMode::FULL);
    // Discovery afterwards: the addresses are now owned, but nothing re-scans.
    BOOST_CHECK_EQUAL(wallet.ScanHDChains(c.f.utxo), 2u);
    BOOST_CHECK(WalletHas(wallet, c.f.recvFar));
    BOOST_CHECK(wallet.ListAllOutputs(1000).empty());
    BOOST_CHECK(!HasEntry(wallet.ListAllOutputs(1000), c.f.recvFar, 7 * COIN));
    BOOST_CHECK_EQUAL(wallet.GetAvailableBalance(c.f.utxo, 1000), 0);
}

// The relay-only load path (an existing wallet.dat that is HD, already at the tip):
// --rescan discovers and then fully rescans through the same function; with no
// trigger an in-sync wallet does nothing.
BOOST_AUTO_TEST_CASE(wal1_sync_existing_hd_wallet_with_rescan_flag) {
    Wal1Chain c;
    {
        CWallet seed;
        BOOST_REQUIRE(seed.RestoreHDWallet(kWal1Mnemonic));
        BOOST_REQUIRE(seed.Save(c.walletPath));
    }
    CWallet wallet;
    BOOST_REQUIRE(wallet.Load(c.walletPath));
    wallet.SetWalletFile(c.walletPath);
    BOOST_REQUIRE(!WalletHas(wallet, c.f.recvFar));

    // In sync, no trigger: no discovery, no scan.
    const WalletRescan::SyncResult idle = WalletRescan::SyncWalletAtLoad(
        wallet, c.f.utxo, g_chainstate, c.db, false, false, c.ChainHeight(), c.ChainHeight());
    BOOST_CHECK_EQUAL(idle.discovered, 0u);
    BOOST_CHECK(idle.mode == WalletRescan::SyncMode::NONE);
    BOOST_CHECK(wallet.ListAllOutputs(1000).empty());

    // --rescan on the same wallet at the tip: discovery, then the full scan.
    const WalletRescan::SyncResult r = WalletRescan::SyncWalletAtLoad(
        wallet, c.f.utxo, g_chainstate, c.db, false, true, c.ChainHeight(), c.ChainHeight());
    BOOST_CHECK_EQUAL(r.discovered, 2u);
    BOOST_CHECK(r.mode == WalletRescan::SyncMode::FULL);
    BOOST_CHECK(r.scanOk);
    BOOST_CHECK(HasEntry(wallet.ListAllOutputs(1000), c.f.recvFar, 7 * COIN));
    BOOST_CHECK(HasEntry(wallet.ListAllOutputs(1000), c.f.changeLow, 5 * COIN));
    BOOST_CHECK_EQUAL(wallet.GetAvailableBalance(c.f.utxo, 1000), 12 * COIN);
}

// A wallet that is behind the tip (no trigger) gets the INCREMENTAL scan, from the
// block after its best block: here block 1 (the payments) is the only block scanned.
BOOST_AUTO_TEST_CASE(wal1_sync_behind_tip_scans_incrementally) {
    Wal1Chain c;
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    BOOST_REQUIRE_EQUAL(wallet.ScanHDChains(c.f.utxo), 2u);  // addresses owned beforehand
    const WalletRescan::SyncResult r = WalletRescan::SyncWalletAtLoad(
        wallet, c.f.utxo, g_chainstate, c.db, false, false, /*walletHeight=*/0, c.ChainHeight());
    BOOST_CHECK(r.mode == WalletRescan::SyncMode::INCREMENTAL);
    BOOST_CHECK(r.scanOk);
    BOOST_CHECK_EQUAL(r.discovered, 0u);
    BOOST_CHECK_EQUAL(wallet.GetBestBlockHeight(), 1);
    BOOST_CHECK(HasEntry(wallet.ListAllOutputs(1000), c.f.recvFar, 7 * COIN));
    BOOST_CHECK_EQUAL(wallet.GetAvailableBalance(c.f.utxo, 1000), 12 * COIN);
}

namespace {

// Sweep-then-restore chain (red-team M-2). One block pays external indexes 0..44 of the
// phrase, one transaction each, then ONE sweep transaction spends all 45 outputs into
// external index 45. Only the sweep output is in the UTXO set: every address in the
// UTXO-only discovery window (20..39) is fully spent, so UTXO discovery finds nothing and
// only the look-ahead top-up during the rescan can reach index 45.
struct Wal1SweepChain {
    static constexpr uint32_t kUsed = 45;  // indexes 0..44 received, 45 holds the swept funds
    CUTXOSet utxo;
    CBlockchainDB db;
    std::string utxoPath, dbPath;
    std::vector<CDilithiumAddress> addrs;  // external 0..45
    std::vector<uint256> receiveTxids;     // one per index 0..44
    uint256 sweepTxid;
    uint256 blockHash;
    uint32_t first = 0;  // first received index
    uint32_t last = 0;   // sweep destination index (one past the last received)

    // Receives at chain indexes [first, first + count), swept in one transaction to
    // index first + count. chainNo 0 = external, 1 = change.
    explicit Wal1SweepChain(uint32_t firstIdx = 0, uint32_t count = kUsed, uint32_t chainNo = 0)
        : first(firstIdx), last(firstIdx + count) {
        static int n = 0;
        const std::string tag = std::to_string(std::random_device{}()) + "_" + std::to_string(n++);
        utxoPath = (std::filesystem::temp_directory_path() / ("wal1_sweep_utxo_" + tag)).string();
        dbPath = (std::filesystem::temp_directory_path() / ("wal1_sweep_db_" + tag)).string();
        std::filesystem::create_directories(utxoPath);
        std::filesystem::create_directories(dbPath);
        BOOST_REQUIRE(utxo.Open(utxoPath, true));
        BOOST_REQUIRE(db.Open(dbPath, true));
        g_chainstate.Cleanup();

        CWallet source;
        BOOST_REQUIRE(source.RestoreHDWallet(kWal1Mnemonic));
        for (uint32_t i = 0; i <= last; ++i) {
            addrs.push_back(source.DeriveAddress("m/44'/573'/0'/" + std::to_string(chainNo) + "'/" + std::to_string(i) + "'"));
            BOOST_REQUIRE(addrs.back().IsValid());
        }

        std::vector<CTransactionRef> txs;
        for (uint32_t i = first; i < last; ++i) {
            CTransaction tx;
            tx.nVersion = 1;
            tx.nLockTime = 0;
            tx.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, static_cast<uint8_t>(i), 0x00, 0x00, 0x00}));
            tx.vout.push_back(CTxOut(1 * COIN, Wal1Fixture::ScriptFor(addrs[i])));
            txs.push_back(MakeTransactionRef(tx));
            receiveTxids.push_back(txs.back()->GetHash());
        }
        CTransaction sweep;
        sweep.nVersion = 1;
        sweep.nLockTime = 0;
        for (uint32_t i = 0; i < last - first; ++i) {
            sweep.vin.push_back(CTxIn(COutPoint(receiveTxids[i], 0), std::vector<uint8_t>{0x01, 0x01}));
        }
        sweep.vout.push_back(CTxOut(static_cast<int64_t>(last - first) * COIN, Wal1Fixture::ScriptFor(addrs[last])));
        txs.push_back(MakeTransactionRef(sweep));
        sweepTxid = txs.back()->GetHash();

        std::vector<uint8_t> vtx = {static_cast<uint8_t>(txs.size())};  // 46 < 253: one byte
        for (const auto& t : txs) {
            const std::vector<uint8_t> b = t->Serialize();
            vtx.insert(vtx.end(), b.begin(), b.end());
        }
        CBlock block;
        block.nVersion = 1;
        block.vtx = vtx;
        memset(blockHash.data, 0x55, 32);

        CTransaction cb;
        cb.nVersion = 1;
        cb.nLockTime = 0;
        cb.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, 0x00, 0x00, 0x00, 0x00}));
        cb.vout.push_back(CTxOut(1 * COIN, std::vector<uint8_t>(25, 0x11)));
        CBlock genesis;
        genesis.nVersion = 1;
        genesis.vtx = Wal1Chain::OneTxVtx(MakeTransactionRef(cb));
        uint256 hash0;
        memset(hash0.data, 0x44, 32);
        block.hashPrevBlock = hash0;
        BOOST_REQUIRE(db.WriteBlock(hash0, genesis));
        BOOST_REQUIRE(db.WriteBlock(blockHash, block));

        BOOST_REQUIRE(utxo.AddUTXO(COutPoint(sweepTxid, 0), sweep.vout[0], 1, false));
        BOOST_REQUIRE(utxo.Flush());

        CBlockIndex* prev = nullptr;
        const uint256 hashes[2] = {hash0, blockHash};
        for (int h = 0; h < 2; ++h) {
            auto idx = std::make_unique<CBlockIndex>();
            idx->nHeight = h;
            idx->phashBlock = hashes[h];
            idx->pprev = prev;
            idx->nStatus = CBlockIndex::BLOCK_VALID_HEADER | CBlockIndex::BLOCK_HAVE_DATA;
            CBlockIndex* raw = idx.get();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hashes[h], std::move(idx)));
            if (prev) prev->pnext = raw;
            prev = raw;
        }
        g_chainstate.SetTip(prev);
    }
    ~Wal1SweepChain() {
        g_chainstate.Cleanup();
        db.Close();
        utxo.Close();
        std::error_code ec;
        std::filesystem::remove_all(utxoPath, ec);
        std::filesystem::remove_all(dbPath, ec);
    }
};

} // namespace

// M-2: Core-equivalent look-ahead. A restore of a phrase whose early addresses were all
// swept finds the funds past the UTXO-only window AND a complete history: all 45
// receives, every one marked spent by the sweep, and the swept output at index 45.
BOOST_AUTO_TEST_CASE(wal1_sync_sweep_then_restore_finds_funds_and_full_history) {
    Wal1SweepChain c;
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 1);
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));

    // Control: UTXO-only discovery on this wallet finds nothing (20..39 are all spent).
    {
        CWallet probe;
        BOOST_REQUIRE(probe.RestoreHDWallet(kWal1Mnemonic));
        BOOST_CHECK_EQUAL(probe.ScanHDChains(c.utxo), 0u);
        BOOST_CHECK(!WalletHas(probe, c.addrs[Wal1SweepChain::kUsed]));
    }

    const WalletRescan::SyncResult r = WalletRescan::SyncWalletAtLoad(
        wallet, c.utxo, g_chainstate, c.db, /*restoredThisBoot=*/true, /*configRescan=*/false,
        wallet.GetBestBlockHeight(), g_chainstate.GetHeight());
    BOOST_CHECK(r.scanOk);
    BOOST_CHECK(r.mode == WalletRescan::SyncMode::FULL);

    const std::vector<CWalletTx> outs = wallet.ListAllOutputs(1000);
    size_t spent = 0;
    for (uint32_t i = 0; i < Wal1SweepChain::kUsed; ++i) {
        BOOST_CHECK_MESSAGE(HasEntry(outs, c.addrs[i], 1 * COIN), "receive at external index " << i);
    }
    for (const auto& o : outs) {
        if (o.fSpent) ++spent;
    }
    BOOST_CHECK_EQUAL(spent, static_cast<size_t>(Wal1SweepChain::kUsed));  // every input recognised
    BOOST_CHECK(HasEntry(outs, c.addrs[Wal1SweepChain::kUsed],
                         static_cast<int64_t>(Wal1SweepChain::kUsed) * COIN));
    BOOST_CHECK_EQUAL(wallet.GetAvailableBalance(c.utxo, 1000),
                      static_cast<int64_t>(Wal1SweepChain::kUsed) * COIN);

    // The chain index moved past the highest used address.
    uint32_t account = 0, ext = 0, internal = 0;
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, ext, internal));
    BOOST_CHECK_EQUAL(ext, Wal1SweepChain::kUsed + 1);
}

namespace {
// A block whose transactions each pay `value` to one address (distinct coinbase-style inputs).
CBlock Wal1PayBlock(const std::vector<CDilithiumAddress>& payees, int64_t value, uint8_t tag) {
    std::vector<uint8_t> vtx = {static_cast<uint8_t>(payees.size())};
    uint8_t n = 0;
    for (const auto& a : payees) {
        CTransaction tx;
        tx.nVersion = 1;
        tx.nLockTime = 0;
        tx.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, tag, n++, 0x77, 0x00}));
        tx.vout.push_back(CTxOut(value, Wal1Fixture::ScriptFor(a)));
        const std::vector<uint8_t> b = MakeTransactionRef(tx)->Serialize();
        vtx.insert(vtx.end(), b.begin(), b.end());
    }
    CBlock block;
    block.nVersion = 1;
    block.vtx = vtx;
    return block;
}

// Shared body of the M-2 sweep tests for one chain: receives at [first, first + count) swept in
// one transaction; after restore + full sync every input is recognised, and a LATER payment to a
// swept-over index is seen on the live (blockConnected) path.
void Wal1SweepRestoreAndLaterPayment(uint32_t first, uint32_t count, uint32_t chainNo, uint32_t laterIdx) {
    Wal1SweepChain c(first, count, chainNo);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 1);
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    const WalletRescan::SyncResult r = WalletRescan::SyncWalletAtLoad(
        wallet, c.utxo, g_chainstate, c.db, /*restoredThisBoot=*/true, /*configRescan=*/false,
        wallet.GetBestBlockHeight(), g_chainstate.GetHeight());
    BOOST_CHECK(r.scanOk);
    const std::vector<CWalletTx> outs = wallet.ListAllOutputs(1000);
    size_t spent = 0;
    for (uint32_t i = first; i < c.last; ++i) {
        BOOST_CHECK_MESSAGE(HasEntry(outs, c.addrs[i], 1 * COIN), "chain " << chainNo << " receive at index " << i);
    }
    for (const auto& o : outs) {
        if (o.fSpent) ++spent;
    }
    BOOST_CHECK_EQUAL(spent, static_cast<size_t>(count));  // every input of the sweep recognised
    BOOST_CHECK(HasEntry(outs, c.addrs[c.last], static_cast<int64_t>(count) * COIN));

    // A later payment (a sender re-using an old address) is seen.
    BOOST_REQUIRE(laterIdx >= first && laterIdx < c.last);
    wallet.blockConnected(Wal1PayBlock({c.addrs[laterIdx]}, 3 * COIN, 0x31), 2, uint256());
    BOOST_CHECK_MESSAGE(HasEntry(wallet.ListAllOutputs(1000), c.addrs[laterIdx], 3 * COIN),
                        "later payment to chain " << chainNo << " index " << laterIdx);
}
} // namespace

// M-2 (external): payments at external 20..24, all swept in one transaction.
BOOST_AUTO_TEST_CASE(wal1_sync_sweep_external_20_to_24_then_later_payment_seen) {
    Wal1SweepRestoreAndLaterPayment(20, 5, 0, 22);
}

// M-2 (change): change addresses 15..24 swept in one transaction. 20..24 lie past the
// discovery window of the change chain, so only the top-up from the used 15..19 reaches them.
BOOST_AUTO_TEST_CASE(wal1_sync_sweep_change_15_to_24_then_later_payment_seen) {
    Wal1SweepRestoreAndLaterPayment(15, 10, 1, 22);
}

// M-2, live block processing: a payment to an address inside the window moves the window, so a
// payment to the newly reachable address in the same block, and then the next one, are seen.
BOOST_AUTO_TEST_CASE(wal1_live_block_topup_extends_window_in_order) {
    CWallet source;
    BOOST_REQUIRE(source.RestoreHDWallet(kWal1Mnemonic));
    std::vector<CDilithiumAddress> a;
    for (uint32_t i : {19u, 39u, 59u}) {
        a.push_back(source.DeriveAddress("m/44'/573'/0'/0'/" + std::to_string(i) + "'"));
        BOOST_REQUIRE(a.back().IsValid());
    }
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    BOOST_REQUIRE(WalletHas(wallet, a[0]));     // 19: inside the pre-derived window
    BOOST_REQUIRE(!WalletHas(wallet, a[1]));    // 39: not yet derived
    wallet.blockConnected(Wal1PayBlock(a, 1 * COIN, 0x41), 1, uint256());
    const std::vector<CWalletTx> outs = wallet.ListAllOutputs(1000);
    BOOST_CHECK(HasEntry(outs, a[0], 1 * COIN));
    BOOST_CHECK_MESSAGE(HasEntry(outs, a[1], 1 * COIN), "payment to 39 reachable only via top-up from 19");
    BOOST_CHECK_MESSAGE(HasEntry(outs, a[2], 1 * COIN), "payment to 59 reachable only via top-up from 39");
}

// T4: the locked-top-up flag is set only when a derivation was actually needed. A locked
// wallet whose look-ahead window is already full must not raise it (no false "could not look
// ahead" warning); one whose window is short must.
BOOST_AUTO_TEST_CASE(wal1_locked_topup_flag_only_when_derivation_needed) {
    CWallet source;
    BOOST_REQUIRE(source.RestoreHDWallet(kWal1Mnemonic));
    std::vector<CDilithiumAddress> a;
    for (uint32_t i : {19u, 39u}) {
        a.push_back(source.DeriveAddress("m/44'/573'/0'/0'/" + std::to_string(i) + "'"));
        BOOST_REQUIRE(a.back().IsValid());
    }
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    // Unlocked: a payment at 19 tops the window up to 39, so 20..39 are now cached.
    wallet.blockConnected(Wal1PayBlock({a[0]}, 1 * COIN, 0x41), 1, uint256());
    BOOST_REQUIRE(WalletHas(wallet, a[1]));
    BOOST_CHECK(!wallet.HDTopUpSkippedLocked());

    const std::string passphrase = "MyUniqueKey472!##";
    BOOST_REQUIRE(wallet.EncryptWallet(passphrase));
    wallet.Lock();
    BOOST_REQUIRE(wallet.IsLocked());

    // Locked, window already full (20..39 cached): nothing to derive, so no flag.
    wallet.blockConnected(Wal1PayBlock({a[0]}, 1 * COIN, 0x42), 2, uint256());
    BOOST_CHECK_MESSAGE(!wallet.HDTopUpSkippedLocked(),
                        "locked wallet with a full look-ahead must not report a skipped top-up");

    // Locked, payment at 39: 40..59 are not cached and cannot be derived, so the flag is set.
    wallet.blockConnected(Wal1PayBlock({a[1]}, 1 * COIN, 0x43), 3, uint256());
    BOOST_CHECK_MESSAGE(wallet.HDTopUpSkippedLocked(),
                        "locked wallet that needed a derivation must report the skipped top-up");
    wallet.ClearHDTopUpSkipped();
    BOOST_CHECK(!wallet.HDTopUpSkippedLocked());
}

// M-3: a locked (encrypted) wallet cannot derive. Discovery must be reported as SKIPPED
// with the remedy, never as "discovered 0", and no address is derived.
BOOST_AUTO_TEST_CASE(wal1_sync_locked_wallet_reports_discovery_skipped) {
    Wal1Chain c;
    CWallet wallet;
    BOOST_REQUIRE(wallet.RestoreHDWallet(kWal1Mnemonic));
    const std::string passphrase = "MyUniqueKey472!##";
    BOOST_REQUIRE(wallet.EncryptWallet(passphrase));
    wallet.Lock();
    BOOST_REQUIRE(wallet.IsLocked());
    const size_t before = wallet.GetAddresses().size();

    const WalletRescan::SyncResult r = WalletRescan::SyncWalletAtLoad(
        wallet, c.f.utxo, g_chainstate, c.db, /*restoredThisBoot=*/false, /*configRescan=*/true,
        c.ChainHeight(), c.ChainHeight());
    BOOST_CHECK(r.discoverySkippedLocked);
    BOOST_CHECK_EQUAL(r.discovered, 0u);
    BOOST_CHECK_EQUAL(wallet.GetAddresses().size(), before);
    BOOST_CHECK(!WalletHas(wallet, c.f.recvFar));

    // The stated remedy works: unlock, then the same sync discovers both addresses.
    BOOST_REQUIRE(wallet.Unlock(passphrase));
    const WalletRescan::SyncResult again = WalletRescan::SyncWalletAtLoad(
        wallet, c.f.utxo, g_chainstate, c.db, false, true, c.ChainHeight(), c.ChainHeight());
    BOOST_CHECK(!again.discoverySkippedLocked);
    BOOST_CHECK_EQUAL(again.discovered, 2u);
    BOOST_CHECK(HasEntry(wallet.ListAllOutputs(1000), c.f.recvFar, 7 * COIN));
}

// AC-19 + mirror: all four load sites (both binaries, full-wallet branch and
// relay-only branch) go through the ONE shared function, with the full argument list
// pinned; no site calls the pieces itself.
BOOST_AUTO_TEST_CASE(wal1_both_binaries_discover_then_rescan_in_order) {
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        BOOST_TEST_MESSAGE("scanning " << file);
        // Restore sites: command-line phrase and interactive phrase.
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "restored_this_boot = true;"), 2u);
        BOOST_CHECK_EQUAL(
            SourceScan::CountOf(code,
                "WalletRescan::SyncWalletAtLoad(wallet, utxo_set, g_chainstate, blockchain, "
                "restored_this_boot, config.rescan, wallet_height, chain_height)"),
            1u);
        BOOST_CHECK_EQUAL(
            SourceScan::CountOf(code,
                "WalletRescan::SyncWalletAtLoad(wallet, utxo_set, g_chainstate, blockchain, "
                "false, config.rescan, wallet_height, chain_height)"),
            1u);
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "SyncWalletAtLoad("), 2u);
        // No site decides, discovers or scans on its own any more. (The rescanwallet
        // RPC lives in rpc/server.cpp, not here.)
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "ShouldFullRescan("), 0u);
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "DiscoverBeforeScan("), 0u);
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, ".RescanFromHeight("), 0u);
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "wallet_height < 0 || wallet_height > chain_height"), 0u);
        // The `rescan` config-file key still feeds config.rescan.
        BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "config_parser.GetBool(\"rescan\", false)"), 1u);
    }
}

// The shared function itself: discovery strictly precedes either scan (source-position
// pin on the header, backing the behavioural order test above).
BOOST_AUTO_TEST_CASE(wal1_sync_function_orders_discovery_before_rescan) {
    const std::string code = SourceScan::StripComments(
        SourceScan::ReadFile(SourceScan::FindSrcDir() + "/node/wallet_rescan_policy.h"));
    const size_t discover = code.find("DiscoverBeforeScan(wallet, utxoSet");
    const size_t full = code.find("wallet.RescanFromHeight(chainstate, blockchain, 0, chainHeight)");
    const size_t incr = code.find("wallet.RescanFromHeight(chainstate, blockchain, walletHeight + 1, chainHeight)");
    BOOST_REQUIRE(discover != std::string::npos);
    BOOST_REQUIRE(full != std::string::npos);
    BOOST_REQUIRE(incr != std::string::npos);
    BOOST_CHECK(discover < full);
    BOOST_CHECK(discover < incr);
}

// ============================================================================
// --rotate-mining-address: one address per block won, not per template built
// ============================================================================

BOOST_AUTO_TEST_CASE(rotating_mining_address_changes_only_after_a_reward) {
    CWallet wallet;
    std::string mnemonic;
    BOOST_REQUIRE(wallet.GenerateHDWallet(mnemonic));

    uint32_t account, before, after, internal_idx;
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, before, internal_idx));

    const CDilithiumAddress first = wallet.GetRotatingMiningAddress();
    BOOST_REQUIRE(first.IsValid());

    // Rebuilding the template must not use up addresses
    for (int i = 0; i < 50; ++i) {
        BOOST_CHECK(wallet.GetRotatingMiningAddress() == first);
    }
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, after, internal_idx));
    BOOST_CHECK_EQUAL(after, before + 1);

    // An output to another address of the wallet changes nothing
    uint256 other_txid;
    other_txid.data[0] = 1;
    BOOST_REQUIRE(wallet.AddTxOut(other_txid, 0, 1000, wallet.GetAddresses().front(), 10));
    BOOST_CHECK(wallet.GetRotatingMiningAddress() == first);

    // A reward to it moves on to the next address, once
    uint256 reward_txid;
    reward_txid.data[0] = 2;
    BOOST_REQUIRE(wallet.AddTxOut(reward_txid, 0, 1000, first, 11));
    const CDilithiumAddress second = wallet.GetRotatingMiningAddress();
    BOOST_REQUIRE(second.IsValid());
    BOOST_CHECK(!(second == first));
    BOOST_CHECK(wallet.GetRotatingMiningAddress() == second);
    BOOST_REQUIRE(wallet.GetHDWalletInfo(account, after, internal_idx));
    BOOST_CHECK_EQUAL(after, before + 2);
}

BOOST_AUTO_TEST_CASE(rotating_mining_address_needs_an_hd_wallet) {
    CWallet wallet;
    BOOST_REQUIRE(wallet.GenerateNewKey());
    BOOST_CHECK(!wallet.GetRotatingMiningAddress().IsValid());
}

BOOST_AUTO_TEST_SUITE_END()
