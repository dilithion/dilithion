// Test program for passphrase validator
// Copyright (c) 2025 The Dilithion Core developers

#include <wallet/passphrase_validator.h>
#include <iostream>
#include <vector>
#include <string>

struct TestCase {
    std::string passphrase;
    bool should_pass;
    std::string description;
    std::string expect_tip;  // if non-empty: result.warnings must contain a tip with this substring
};

static bool HasTip(const std::vector<std::string>& warnings, const std::string& needle) {
    for (const auto& w : warnings) {
        if (w.find(needle) != std::string::npos) return true;
    }
    return false;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "Passphrase Validator Test Suite" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << std::endl;

    PassphraseValidator validator;

    // Test cases
    std::vector<TestCase> test_cases = {
        // Weak passphrases (should fail)
        {"short", false, "Too short (< 12 characters)"},
        {"password", false, "Common password"},
        {"password123", false, "Common password variant"},
        {"123456789012", false, "Common-password list (contains \"123456789\" as a substring)"},
        // Character-class complexity is ADVISORY, not enforced: commit ac09642a (Will,
        // 2026-04-03) "Lower minimum from 16 to 8 characters (complexity now advisory).
        // Show tips like '[TIP] For stronger security, add: special character'. Common
        // passwords still rejected as a hard requirement." These two were expected-REJECT
        // since ec117d98/f954b0fd (2025-10-30) and were never updated. They are now
        // ACCEPTED, and must carry the advisory tip naming the missing classes.
        {"abcdefghijkl", true, "Advisory-only (ac09642a): no uppercase, digits, special",
         "add: uppercase letter, number and special character"},
        {"ABCDEFGHIJKL", true, "Advisory-only (ac09642a): no lowercase, digits, special",
         "add: lowercase letter, number and special character"},
        {"Welcome123", false, "Common password"},
        {"P@ssw0rd", false, "Too short and common"},

        // Borderline passphrases (correctly rejected as too common)
        {"MyP@ssw0rd12", false, "Contains common password pattern (P@ssw0rd)"},
        {"Weak1234567!", false, "Contains weak password indicator"},
        {"Aaaa1234567!", false, "Obvious repeating pattern (Aaaa)"},

        // Strong passphrases (should pass)
        {"MyStr0ng!P@ss", true, "Good mix of characters"},
        {"C0mpl3x!Passphr@se", true, "Long and complex"},
        {"Qw3rty!Secure#2024", true, "Very strong passphrase"},
        {"!Ungu3ss@ble#P4ss$", true, "Excellent passphrase"},
        {"My$up3r!Secur3#Wallet2024", true, "Very long and strong"}
    };

    int passed = 0;
    int failed = 0;

    for (const auto& test : test_cases) {
        std::cout << "Testing: \"" << test.passphrase << "\"" << std::endl;
        std::cout << "  Expected: " << (test.should_pass ? "PASS" : "FAIL") << std::endl;
        std::cout << "  Description: " << test.description << std::endl;

        PassphraseValidationResult result = validator.Validate(test.passphrase);

        std::cout << "  Result: " << (result.is_valid ? "PASS" : "FAIL") << std::endl;
        std::cout << "  Strength: " << PassphraseValidator::GetStrengthDescription(result.strength_score)
                  << " (" << result.strength_score << "/100)" << std::endl;

        if (!result.is_valid) {
            std::cout << "  Error: " << result.error_message << std::endl;
        }

        if (!result.warnings.empty()) {
            std::cout << "  Warnings:" << std::endl;
            for (const auto& warning : result.warnings) {
                std::cout << "    - " << warning << std::endl;
            }
        }

        // Check if result matches expectation
        bool test_passed = (result.is_valid == test.should_pass);
        if (!test.expect_tip.empty() && !HasTip(result.warnings, test.expect_tip)) {
            std::cout << "  Missing advisory tip containing: " << test.expect_tip << std::endl;
            test_passed = false;
        }

        if (test_passed) {
            std::cout << "  Status: ✓ TEST PASSED" << std::endl;
            passed++;
        } else {
            std::cout << "  Status: ✗ TEST FAILED (Expected "
                      << (test.should_pass ? "PASS" : "FAIL")
                      << ", got " << (result.is_valid ? "PASS" : "FAIL") << ")" << std::endl;
            failed++;
        }

        std::cout << std::endl;
    }

    // CONTROLS for the advisory-tip assertion (must be able to fail):
    {
        // (a) a fully-mixed passphrase carries no missing-class tip, so the tip is
        //     discriminating rather than always present.
        PassphraseValidationResult strong = validator.Validate("MyStr0ng!P@ss");
        bool c1 = strong.is_valid && !HasTip(strong.warnings, "For stronger security, add:");
        // (b) the same check run on the abcdefghijkl result with the tip removed
        //     must report the tip missing (mutant: tip vanishes -> check fails).
        PassphraseValidationResult weak = validator.Validate("abcdefghijkl");
        std::vector<std::string> stripped;
        for (const auto& w : weak.warnings) {
            if (w.find("For stronger security, add:") == std::string::npos) stripped.push_back(w);
        }
        bool c2 = HasTip(weak.warnings, "add: uppercase letter, number and special character") &&
                  !HasTip(stripped, "add: uppercase letter, number and special character");
        // (c) common-password rejection stays a hard requirement.
        bool c3 = !validator.Validate("password").is_valid;
        std::cout << "Control (no tip on strong pass): " << (c1 ? "OK" : "FAILED") << std::endl;
        std::cout << "Control (HasTip helper discriminates (tip present vs stripped)): " << (c2 ? "OK" : "FAILED") << std::endl;
        std::cout << "Control (common password rejected): " << (c3 ? "OK" : "FAILED") << std::endl;
        if (c1) passed++; else failed++;
        if (c2) passed++; else failed++;
        if (c3) passed++; else failed++;
    }

    std::cout << "========================================" << std::endl;
    std::cout << "Test Summary" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "Total tests: " << (passed + failed) << std::endl;
    std::cout << "Passed: " << passed << std::endl;
    std::cout << "Failed: " << failed << std::endl;
    std::cout << std::endl;

    if (failed == 0) {
        std::cout << "✓ All tests passed!" << std::endl;
        return 0;
    } else {
        std::cout << "✗ Some tests failed!" << std::endl;
        return 1;
    }
}
