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
    bool require_warnings;
    int max_score;
};

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "Passphrase Validator Test Suite" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << std::endl;

    PassphraseValidator validator;

    // Test cases aligned with current policy (commit ac09642a):
    // - Hard requirements: >= 8 chars, not in COMMON_PASSWORDS (case-insensitive exact/substring)
    // - Advisory only: character classes, patterns, and 16+ char length (reported as warnings)
    std::vector<TestCase> test_cases = {
        // Length boundary & short inputs
        {"", false, "Empty string (< 8 characters, exercises short-length guards)", false, 0},
        {"ab", false, "2 characters (< 3 guard boundary)", false, 0},
        {"short", false, "Too short (< 8 characters)", false, 0},
        {"Ab3$xYz", false, "7 characters (just below MIN_LENGTH=8)", false, 0},
        {"Ab3$xYz9", true, "8 characters (exact MIN_LENGTH=8, advisory < 16 warning)", true, 100},

        // Common passwords (hard rejection, case-insensitive)
        {"password", false, "Common password", false, 0},
        {"password123", false, "Common password variant", false, 0},
        {"123456789012", false, "Contains common password (1234567890)", false, 0},
        {"Welcome123", false, "Common password", false, 0},
        {"P@ssw0rd", false, "Common password (8 chars, exact match)", false, 0},
        {"MyP@ssw0rd12", false, "Contains common password pattern (P@ssw0rd)", false, 0},
        {"Weak1234567!", false, "Contains weak password indicator", false, 0},
        {"Aaaa1234567!", false, "Obvious repeating pattern (Aaaa)", false, 0},

        // Regression tests for previously dead capitalized COMMON_PASSWORDS entries
        {"P@ssword", false, "Previously dead capitalized common password (exact match)", false, 0},
        {"MyP@ssword99!", false, "Previously dead capitalized common password (substring)", false, 0},
        {"Security", false, "Previously dead capitalized common password (exact match)", false, 0},
        {"MySecurity99!", false, "Previously dead capitalized common password (substring)", false, 0},
        {"Pass1234!", false, "Previously dead common password substring (pass123)", false, 0},
        {"MySecret99!", false, "Previously dead capitalized common password (substring secret)", false, 0},
        {"MyAccess99!", false, "Previously dead capitalized common password (substring access)", false, 0},
        {"Password1!", false, "Capitalized common password (exact match)", false, 0},

        // Advisory-complexity inputs (accepted since commit ac09642a, with warnings & bounded score)
        {"abcdefghijkl", true, "Single character class (accepted with advisory warnings)", true, 59},
        {"ABCDEFGHIJKL", true, "Single character class uppercase (accepted with advisory warnings)", true, 59},
        {"        ", true, "8 spaces (zero charset_size: must not trigger log2(0) UB)", true, 39},

        // Strong passphrases (should pass)
        {"MyStr0ng!P@ss", true, "Good mix of characters", true, 100},
        {"C0mpl3x!Passphr@se", true, "Long and complex", false, 100},
        {"Qw3rty!Secure#2024", true, "Very strong passphrase", false, 100},
        {"!Ungu3ss@ble#P4ss$", true, "Excellent passphrase", false, 100},
        {"My$up3r!Secur3#Wallet2024", true, "Very long and strong", false, 100}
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

        // Check if result matches expectation and invariants
        bool score_in_bounds = (result.strength_score >= 0 && result.strength_score <= 100);
        bool score_within_cap = (result.strength_score <= test.max_score);
        bool warnings_ok = (!test.require_warnings || !result.warnings.empty());
        bool error_msg_ok = (result.is_valid || !result.error_message.empty());
        bool test_passed = (result.is_valid == test.should_pass) &&
                           score_in_bounds && score_within_cap && warnings_ok && error_msg_ok;

        if (test_passed) {
            std::cout << "  Status: ✓ TEST PASSED" << std::endl;
            passed++;
        } else {
            std::cout << "  Status: ✗ TEST FAILED (Expected "
                      << (test.should_pass ? "PASS" : "FAIL")
                      << ", got " << (result.is_valid ? "PASS" : "FAIL")
                      << ", score=" << result.strength_score
                      << " [cap=" << test.max_score << "]"
                      << ", warnings=" << result.warnings.size() << ")" << std::endl;
            failed++;
        }

        std::cout << std::endl;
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
