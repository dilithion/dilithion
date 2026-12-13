// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Base58 decoding: an embedded NUL is not a digit.
//
// DecodeBase58 used to look each character up with
// strchr(pszBase58, c). strchr also matches the alphabet's terminating NUL, so
// a '\0' in the input decoded as digit 58 -- a value outside the alphabet that
// the arithmetic accepts anyway. Digit 58 at one position is digit 0 there
// plus a carry of 1 into the position above, so
//
//     "...X\0..."  ==  "...Y1..."      where Y is the character after X,
//     "\0<rest>"   ==  "21<rest>"
//
// i.e. a string carrying a NUL decoded -- checksum included -- to exactly the
// payload of a DIFFERENT, canonical string. An address with an embedded NUL
// was accepted as the real address it aliases, while comparing unequal to it
// as a string, and a handler that echoed the "validated" string wrote a raw NUL
// into its JSON.
//
// The lookup is now a 256-entry table, Bitcoin Core v28.0's mapBase58
// (src/base58.cpp), in which NUL -- like every byte outside the alphabet --
// maps to -1. Core additionally refuses any string containing a NUL before
// decoding (ContainsNoNUL); the table alone already does, and both are ported.
// Core's whitespace skipping is NOT ported: Dilithion's decoder has always
// rejected whitespace, and accepting it now would be a new, unrequested input
// form.

#include <boost/test/unit_test.hpp>

#include <core/chainparams.h>
#include <util/base58.h>
#include <util/strencodings.h>
#include <wallet/wallet.h>

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace std::string_literals;

namespace {

const std::string kAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

std::string Printable(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c >= 0x20 && c < 0x7F) {
            o += static_cast<char>(c);
        } else {
            static const char* hx = "0123456789abcdef";
            o += "\\x";
            o += hx[c >> 4];
            o += hx[c & 15];
        }
    }
    return o;
}

// Bitcoin Core v28.0 src/test/data/base58_encode_decode.json (commit
// 110183746150428e6385880c79f8c5733b1361ba), verbatim. Plain base58 carries no
// checksum, so these vectors apply unchanged: Dilithion differs from Bitcoin
// only in the Base58CHECK hash (SHA3-256 twice instead of SHA-256 twice).
const std::vector<std::pair<std::string, std::string>>& CoreVectors() {
    static const std::vector<std::pair<std::string, std::string>> v = {
        {"", ""},
        {"61", "2g"},
        {"626262", "a3gV"},
        {"636363", "aPEr"},
        {"73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"},
        {"00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"},
        {"516b6fcd0f", "ABnLTmg"},
        {"bf4f89001e670274dd", "3SEo3LWLoPntC"},
        {"572e4794", "3EFU7m"},
        {"ecac89cad93923c02321", "EJDM8drfXA6uyA"},
        {"10c8511e", "Rt5zm"},
        {"00000000000000000000", "1111111111"},
        {"000111d38e5fc9071ffcd20b4a763cc9ae4f252bb4e48fd66a835e252ada93ff480d6dd43dc62a641155a5",
         "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"},
        {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
         "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
         "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"
         "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
         "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
         "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
         "1cWB5HCBdLjAuqGGReWE3R3CguuwSjw6RHn39s2yuDRTS5NsBgNiFpWgAnEx6VQi8csexkgYw3mdYrMHr8x9i7aEwP8kZ7vcc"
         "XWqKDvGv3u1GxFKPuAkn8JCPPGDMf3vMMnbzm6Nh9zh1gcNsMvH3ZNLmP5fSG6DGbbi2tuwMWPthr4boWwCxf7ewSgNQeacy"
         "ozhKDDQQ1qL5fQFUW52QKUZDZ5fw3KXNQJMcNTcaB723LchjeKun7MuGW5qyCBZYzA1KjofN1gYBV3NqyhQJ3Ns746GNuf9N"
         "2pQPmHz4xpnSrrfCvy6TVVz5d4PdrjeshsWQwpZsZGzvbdAdN8MKV5QsBDY"},
    };
    return v;
}

// The aliasing rewrite: at position k holding '1' (digit 0) whose predecessor
// is not '1', lower the predecessor by one and write '\0' (the old decoder's
// digit 58) at k. The value -- and so the decoded payload -- is unchanged under
// the old lookup. Returns "" if `s` has no such position at or after `from`.
std::string NulAlias(const std::string& s, size_t from) {
    for (size_t k = std::max<size_t>(from, 1); k < s.size(); ++k) {
        if (s[k] != '1' || s[k - 1] == '1') continue;
        // Only a '1' AFTER the leading-zero run can carry: leading '1's are
        // zero bytes, not digits.
        size_t lead = 0;
        while (lead < s.size() && s[lead] == '1') ++lead;
        if (k - 1 < lead) continue;
        const size_t prev = kAlphabet.find(s[k - 1]);
        if (prev == std::string::npos || prev == 0) continue;
        std::string out = s;
        out[k - 1] = kAlphabet[prev - 1];
        out[k] = '\0';
        return out;
    }
    return "";
}

// A deterministic stream of distinct 20-byte hashes.
std::vector<uint8_t> Hash20(uint32_t n) {
    std::vector<uint8_t> h(20);
    uint32_t x = n * 2654435761u + 0x9E3779B9u;
    for (auto& b : h) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b = static_cast<uint8_t>(x);
    }
    return h;
}

// Find a real (version 0x1E, 20-byte hash) address whose NUL alias puts the
// NUL at the requested place: interior (`at_end` false) or last (`at_end` true).
bool FindAliasedAddress(bool at_end, std::string& canonical, std::string& alias) {
    for (uint32_t n = 0; n < 200000; ++n) {
        std::vector<uint8_t> payload{0x1E};
        const auto h = Hash20(n);
        payload.insert(payload.end(), h.begin(), h.end());
        const std::string addr = EncodeBase58Check(payload);
        const std::string a = NulAlias(addr, at_end ? addr.size() - 1 : 1);
        if (a.empty()) continue;
        const size_t nul = a.find('\0');
        if (at_end != (nul == a.size() - 1)) continue;
        canonical = addr;
        alias = a;
        return true;
    }
    return false;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(base58_tests)

// Core's vectors, both directions.
BOOST_AUTO_TEST_CASE(core_vectors_encode_and_decode) {
    for (const auto& [hex, b58] : CoreVectors()) {
        const std::vector<uint8_t> bytes = ParseHex(hex);
        BOOST_REQUIRE_MESSAGE(HexStr(bytes) == hex, "bad vector hex " << hex);
        BOOST_CHECK_MESSAGE(EncodeBase58(bytes) == b58, "encode " << hex);
        std::vector<uint8_t> out{0xAA};
        BOOST_CHECK_MESSAGE(DecodeBase58(b58, out), "decode " << b58);
        BOOST_CHECK_MESSAGE(out == bytes, "decode " << b58 << " gave " << HexStr(out));
    }
}

// Core's invalid-input cases that apply (the whitespace ones do not -- see the
// file header).
BOOST_AUTO_TEST_CASE(core_invalid_inputs) {
    std::vector<uint8_t> out;
    BOOST_CHECK(!DecodeBase58("invalid"s, out));
    BOOST_CHECK(!DecodeBase58("invalid\0"s, out));
    BOOST_CHECK(!DecodeBase58("\0invalid"s, out));
    BOOST_CHECK(DecodeBase58("good"s, out));
    BOOST_CHECK(!DecodeBase58("bad0IOl"s, out));
    BOOST_CHECK(!DecodeBase58("goodbad0IOl"s, out));
    BOOST_CHECK(!DecodeBase58("good\0bad0IOl"s, out));
    BOOST_CHECK(!DecodeBase58(" good"s, out));
}

// Every byte value on its own: accepted iff it is in the alphabet, and then it
// decodes to its alphabet index. This is the whole lookup table, pinned.
BOOST_AUTO_TEST_CASE(every_byte_value_decodes_to_its_alphabet_index_or_fails) {
    for (int b = 0; b < 256; ++b) {
        const std::string s(1, static_cast<char>(b));
        const size_t idx = kAlphabet.find(static_cast<char>(b));
        const bool in_alphabet = b != 0 && idx != std::string::npos;
        std::vector<uint8_t> out;
        const bool ok = DecodeBase58(s, out);
        BOOST_CHECK_MESSAGE(ok == in_alphabet,
                            "byte 0x" << std::hex << b << " accepted=" << ok << " in-alphabet=" << in_alphabet);
        if (ok && in_alphabet) {
            const std::vector<uint8_t> want{static_cast<uint8_t>(idx)};
            BOOST_CHECK_MESSAGE(out == want, "byte '" << static_cast<char>(b) << "' decoded to " << HexStr(out));
        }
    }
}

// The NUL arms. Each one is a string the OLD decoder accepted.
BOOST_AUTO_TEST_CASE(nul_first_character_is_rejected) {
    // "\0" + t aliases "21" + t under the old lookup.
    std::vector<uint8_t> canonical, out;
    BOOST_REQUIRE(DecodeBase58("21a3gV"s, canonical));
    BOOST_CHECK_MESSAGE(!DecodeBase58("\0a3gV"s, out),
                        "leading NUL decoded (to " << HexStr(out) << "; its alias \"21a3gV\" is "
                                                   << HexStr(canonical) << ")");
    BOOST_CHECK(!DecodeBase58Check("\0a3gV"s, out));
}

BOOST_AUTO_TEST_CASE(nul_inside_an_address_is_rejected) {
    std::string canonical, alias;
    BOOST_REQUIRE_MESSAGE(FindAliasedAddress(/*at_end=*/false, canonical, alias),
                          "no address with an interior aliasing position in the search range");
    BOOST_TEST_MESSAGE("canonical " << canonical << " alias " << Printable(alias));

    CDilithiumAddress real;
    BOOST_REQUIRE(real.SetString(canonical));

    std::vector<uint8_t> out;
    BOOST_CHECK_MESSAGE(!DecodeBase58Check(alias, out),
                        "\"" << Printable(alias) << "\" decoded to " << HexStr(out)
                             << ", the payload of " << canonical);
    CDilithiumAddress forged;
    BOOST_CHECK_MESSAGE(!forged.SetString(alias),
                        "the address parser accepted \"" << Printable(alias) << "\" as " << canonical);
}

BOOST_AUTO_TEST_CASE(nul_at_the_end_of_an_address_is_rejected) {
    std::string canonical, alias;
    BOOST_REQUIRE_MESSAGE(FindAliasedAddress(/*at_end=*/true, canonical, alias),
                          "no address ending in an aliasing '1' in the search range");
    BOOST_TEST_MESSAGE("canonical " << canonical << " alias " << Printable(alias));

    std::vector<uint8_t> out;
    BOOST_CHECK_MESSAGE(!DecodeBase58Check(alias, out),
                        "\"" << Printable(alias) << "\" decoded to " << HexStr(out)
                             << ", the payload of " << canonical);
    CDilithiumAddress forged;
    BOOST_CHECK(!forged.SetString(alias));
}

// The only chain data decoded from base58 is the genesis pre-fund list in the
// chain params (genesis.cpp). The old and new lookups differ ONLY on a NUL
// byte, so they agree on every string below if none carries one. This pins
// that for every network, and that each entry is a canonical address (it
// re-encodes to itself), so the genesis outputs built from them are unchanged.
BOOST_AUTO_TEST_CASE(genesis_prefund_addresses_are_unaffected) {
    using Dilithion::ChainParams;
    const std::vector<std::pair<const char*, ChainParams>> nets = {
        {"mainnet", ChainParams::Mainnet()},
        {"testnet", ChainParams::Testnet()},
        {"dilv", ChainParams::DilV()},
        {"regtest", ChainParams::Regtest()},
    };
    size_t total = 0;
    for (const auto& [name, params] : nets) {
        for (const auto& entry : params.preFundAddresses) {
            const std::string& addr = entry.first;
            ++total;
            BOOST_CHECK_MESSAGE(addr.find('\0') == std::string::npos, name << ": NUL in " << Printable(addr));
            BOOST_CHECK_MESSAGE(addr.find_first_not_of(kAlphabet) == std::string::npos,
                                name << ": non-alphabet byte in " << Printable(addr));
            std::vector<uint8_t> data;
            BOOST_REQUIRE_MESSAGE(DecodeBase58Check(addr, data), name << ": does not decode: " << addr);
            BOOST_CHECK_MESSAGE(data.size() == 21 && data[0] == 0x1E, name << ": not a 0x1E address: " << addr);
            BOOST_CHECK_MESSAGE(EncodeBase58Check(data) == addr, name << ": not canonical: " << addr);
        }
    }
    BOOST_TEST_MESSAGE("pre-fund addresses checked: " << total);
    BOOST_CHECK_MESSAGE(total > 0, "no pre-fund addresses found -- the census is vacuous");
}

BOOST_AUTO_TEST_SUITE_END()
