// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_TEST_RESERVED_RANGE_FIXTURES_H
#define DILITHION_TEST_RESERVED_RANGE_FIXTURES_H

// TEST-ONLY. Fixtures shared by the tier G11 rows (reserved transaction-id
// range): transactions and coinbases whose ids fall in the range, found once
// offline and embedded as constants. Every builder asserts nothing itself; the
// rows assert the prefix in their set-up.

#include <amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstdint>
#include <cstring>
#include <vector>

namespace g11_fixtures {

constexpr int kActHeight = 200;   // the rows' activation height (N)

// Counters found offline: the smallest counter, counting up from 0, whose
// transaction id has stored bytes 0..3 equal to 6E 64 6F 5F. Each counter
// fills 8 bytes of one field, little-endian.
constexpr uint64_t kFtCounter   = 105632630ULL;    // FT: T1, version 1
constexpr uint64_t kFtV0Counter = 3244009478ULL;   // S22(a): T1 with version 0
constexpr uint64_t kFcCounter   = 7022250468ULL;   // FC: a coinbase at height 200
constexpr uint64_t kO4Counter   = 309690702ULL;    // O4(a): the controller's coinbase at height 200 (see O4Addr)

// An independent test-side compare on the stored bytes (the rows that test the
// production predicate compare against this one).
inline bool StoredPrefixIsReserved(const uint256& h) {
    return h.data[0] == 0x6E && h.data[1] == 0x64 && h.data[2] == 0x6F && h.data[3] == 0x5F;
}

inline uint256 FillHash(uint8_t seed) {
    uint256 h; std::memset(h.data, seed, 32); return h;
}

inline void PutLE64(uint8_t* p, uint64_t v) { for (int k = 0; k < 8; ++k) p[k] = (uint8_t)(v >> (8 * k)); }

inline std::vector<uint8_t> P2PKHScript(const uint8_t h20[20]) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), h20, h20 + 20);
    spk.push_back(0x88); spk.push_back(0xac);
    return spk;
}
inline std::vector<uint8_t> FillP2PKH(uint8_t fill) {
    uint8_t h[20]; std::memset(h, fill, 20);
    return P2PKHScript(h);
}

inline const std::vector<uint8_t>& OpTrue() {
    static const std::vector<uint8_t> s = {0x51};   // a script that needs no signature to spend
    return s;
}

// The seeded coin C that FT's T1 spends (an OP_TRUE output).
inline COutPoint CoinC() { return COutPoint(FillHash(0xC1), 0); }

inline uint64_t SubsidyAt(uint32_t h) { return CBlockValidator::CalculateBlockSubsidy(h); }
inline uint64_t DevFundAt(uint32_t h) {
    const uint64_t tax = (SubsidyAt(h) * Consensus::MINING_TAX_PERCENT) / 100;
    return (tax * Consensus::DEV_FUND_SHARE) / 100;
}
inline uint64_t DevRewardAt(uint32_t h) {
    const uint64_t tax = (SubsidyAt(h) * Consensus::MINING_TAX_PERCENT) / 100;
    return tax - DevFundAt(h);
}

// FT's T1 (version 1), or S22(a)'s (version 0): spends C; T1:0 is an OP_TRUE
// output, T1:1 pays a script whose hash field holds the counter. The spent
// script needs no signature, so the scriptSig is empty and the id depends only
// on the fields varied here.
inline CTransaction BuildT1(int32_t version, uint64_t counter) {
    CTransaction tx;
    tx.nVersion = version; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(CoinC(), std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(50 * COIN, OpTrue()));
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), 12, 0x77);
    uint8_t cb[8]; PutLE64(cb, counter);
    spk.insert(spk.end(), cb, cb + 8);
    spk.push_back(0x88); spk.push_back(0xac);
    tx.vout.push_back(CTxOut(49 * COIN, spk));
    return tx;
}

// FQ's T2: spends T1:0 (an OP_TRUE output) with an empty scriptSig.
inline CTransactionRef BuildT2(const uint256& t1id) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(COutPoint(t1id, 0), std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(49 * COIN, FillP2PKH(0x03)));
    return MakeTransactionRef(tx);
}

// A mainnet-valid coinbase paying the full subsidy: miner, Dev Fund, Dev Reward.
inline CTransaction BuildCoinbaseWith(uint32_t h, const std::vector<uint8_t>& scriptSig) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(COutPoint(), scriptSig));
    const uint64_t sub = SubsidyAt(h);
    tx.vout.push_back(CTxOut(sub - DevFundAt(h) - DevRewardAt(h), FillP2PKH(0x01)));
    tx.vout.push_back(CTxOut(DevFundAt(h), P2PKHScript(Consensus::DEV_FUND_PUBKEY_HASH)));
    tx.vout.push_back(CTxOut(DevRewardAt(h), P2PKHScript(Consensus::DEV_REWARD_PUBKEY_HASH)));
    return tx;
}
inline CTransactionRef BuildHonestCoinbase(uint32_t h) {
    std::vector<uint8_t> ss = {0x04, (uint8_t)(h & 0xFF), (uint8_t)((h >> 8) & 0xFF),
                               (uint8_t)((h >> 16) & 0xFF), (uint8_t)((h >> 24) & 0xFF)};
    return MakeTransactionRef(BuildCoinbaseWith(h, ss));
}

// FC: a coinbase at height 200 whose message text holds the counter (after
// 100 filler bytes).
inline CTransactionRef BuildFC(uint64_t counter) {
    std::vector<uint8_t> ss = {0x04, (uint8_t)(kActHeight & 0xFF), (uint8_t)((kActHeight >> 8) & 0xFF), 0, 0};
    for (int i = 0; i < 100; ++i) ss.push_back((uint8_t)(0x20 + (i % 90)));
    uint8_t cb[8]; PutLE64(cb, counter);
    ss.insert(ss.end(), cb, cb + 8);
    return MakeTransactionRef(BuildCoinbaseWith(kActHeight, ss));
}

// Shared vectors (the light wallet and the relayer pin the same two answers):
// a displayed transaction id in the range (it ends 5f6f646e) and a near miss.
constexpr const char* kVectorInRangeDisplayedHex  = "00112233445566778899aabbccddeeff00112233445566778899aabb5f6f646e";
constexpr const char* kVectorNearMissDisplayedHex = "00112233445566778899aabbccddeeff00112233445566778899aabb5f6f646f";

}  // namespace g11_fixtures

#endif  // DILITHION_TEST_RESERVED_RANGE_FIXTURES_H
