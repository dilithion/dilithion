// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include "base58.h"
#include "../crypto/sha3.h"
#include <cstring>

// Base58 alphabet (Bitcoin-style, no confusing characters: 0, O, I, l)
static const char* pszBase58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Decode table: byte value -> digit, or -1 for a byte outside the alphabet.
// Ported from Bitcoin Core v28.0 src/base58.cpp (mapBase58, commit 11018374).
//
// This replaces a strchr(pszBase58, c) lookup. strchr also matches the
// string's terminating NUL, so an embedded '\0' decoded as "digit 58" -- a
// value no alphabet character has, which the arithmetic accepted anyway: digit
// 58 at one position equals digit 0 there plus a carry into the position above,
// so "..X\0.." decoded to the payload of the canonical "..Y1.." (Y the
// character after X), checksum included. A 256-entry table has no terminator
// to match; NUL is -1 here like every other non-alphabet byte.
static const int8_t mapBase58[256] = {
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6,  7, 8,-1,-1,-1,-1,-1,-1,
    -1, 9,10,11,12,13,14,15, 16,-1,17,18,19,20,21,-1,
    22,23,24,25,26,27,28,29, 30,31,32,-1,-1,-1,-1,-1,
    -1,33,34,35,36,37,38,39, 40,41,42,43,-1,44,45,46,
    47,48,49,50,51,52,53,54, 55,56,57,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,
};
static_assert(sizeof(mapBase58) == 256, "mapBase58 must cover every byte value");

// VULN-006 FIX: Prevent DoS via excessively long Base58 strings
static const size_t MAX_BASE58_LEN = 1024;  // Reasonable limit for addresses

std::string EncodeBase58(const std::vector<uint8_t>& data) {
    // Skip leading zeroes
    size_t zeroes = 0;
    while (zeroes < data.size() && data[zeroes] == 0) {
        zeroes++;
    }

    // Allocate enough space in base58
    std::vector<uint8_t> b58((data.size() - zeroes) * 138 / 100 + 1);
    size_t length = 0;

    // Process the bytes
    for (size_t i = zeroes; i < data.size(); ++i) {
        int carry = data[i];
        for (size_t j = 0; j < length; ++j) {
            carry += 256 * b58[j];
            b58[j] = carry % 58;
            carry /= 58;
        }
        while (carry > 0) {
            b58[length++] = carry % 58;
            carry /= 58;
        }
    }

    // Convert to string
    std::string str;
    str.reserve(zeroes + length);

    // Add leading '1's for leading zero bytes
    for (size_t i = 0; i < zeroes; ++i) {
        str += pszBase58[0];
    }

    // Add base58-encoded data (reversed)
    for (size_t i = 0; i < length; ++i) {
        str += pszBase58[b58[length - 1 - i]];
    }

    return str;
}

bool DecodeBase58(const std::string& str, std::vector<uint8_t>& data) {
    // VULN-006 FIX: Prevent DoS via excessively long Base58 strings
    if (str.size() > MAX_BASE58_LEN) {
        return false;  // Reject maliciously long input
    }

    // Simple implementation - convert from base58
    std::vector<uint8_t> vch;
    vch.reserve(str.size() * 138 / 100 + 1);

    // A NUL is never part of an encoding (Bitcoin Core's ContainsNoNUL check,
    // ported with the table below; the table alone also rejects it).
    if (str.find('\0') != std::string::npos) {
        return false;
    }

    // Skip leading '1's
    size_t zeroes = 0;
    while (zeroes < str.size() && str[zeroes] == pszBase58[0]) {
        zeroes++;
    }

    // Decode base58
    for (size_t i = zeroes; i < str.size(); ++i) {
        int carry = mapBase58[static_cast<uint8_t>(str[i])];
        if (carry < 0) {
            return false;  // Invalid character
        }
        for (size_t j = 0; j < vch.size(); ++j) {
            carry += 58 * vch[j];
            vch[j] = carry % 256;
            carry /= 256;
        }
        while (carry > 0) {
            vch.push_back(carry % 256);
            carry /= 256;
        }
    }

    // Add leading zeros
    data.assign(zeroes, 0);
    data.insert(data.end(), vch.rbegin(), vch.rend());

    return true;
}

std::string EncodeBase58Check(const std::vector<uint8_t>& data) {
    // Add checksum (double SHA3-256 of data, first 4 bytes)
    std::vector<uint8_t> vchChecksum(32);
    SHA3_256(data.data(), data.size(), vchChecksum.data());
    SHA3_256(vchChecksum.data(), 32, vchChecksum.data());

    // Combine data + checksum
    std::vector<uint8_t> vch = data;
    vch.insert(vch.end(), vchChecksum.begin(), vchChecksum.begin() + 4);

    // Convert to base58
    return EncodeBase58(vch);
}

bool DecodeBase58Check(const std::string& str, std::vector<uint8_t>& data) {
    // VULN-006 FIX: Prevent DoS via excessively long Base58 strings
    if (str.size() > MAX_BASE58_LEN) {
        return false;  // Reject maliciously long input
    }

    // Decode base58
    std::vector<uint8_t> vch;
    if (!DecodeBase58(str, vch)) {
        return false;
    }

    if (vch.size() < 4) {
        return false;  // Too short for checksum
    }

    // Verify checksum
    std::vector<uint8_t> payload(vch.begin(), vch.end() - 4);
    std::vector<uint8_t> checksum(vch.end() - 4, vch.end());

    uint8_t hash[32];
    SHA3_256(payload.data(), payload.size(), hash);
    SHA3_256(hash, 32, hash);

    if (memcmp(checksum.data(), hash, 4) != 0) {
        return false;  // Checksum mismatch
    }

    data = payload;
    return true;
}
