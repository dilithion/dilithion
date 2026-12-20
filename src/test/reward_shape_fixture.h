// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// One place for the reward transaction the block fixtures build on regtest, where the reward rule is on from height 0:
// three outputs, the miner's first (a plain address payment), then the Dev Fund and Dev Reward outputs at the amounts the
// height requires.
#ifndef DILITHION_TEST_REWARD_SHAPE_FIXTURE_H
#define DILITHION_TEST_REWARD_SHAPE_FIXTURE_H

#include <consensus/validation.h>
#include <primitives/transaction.h>

#include <cstdint>
#include <vector>

// Adds the three reward outputs for a block at `height`. The miner's output pays the 20-byte address `minerHash20`.
inline void AddRewardOutputs(CTransaction& tx, int height, const std::vector<uint8_t>& minerHash20) {
    uint64_t fund = 0, reward = 0;
    CBlockValidator::RequiredDevTax(static_cast<uint32_t>(height), fund, reward);
    const uint64_t subsidy = CBlockValidator::CalculateBlockSubsidy(static_cast<uint32_t>(height));
    std::vector<uint8_t> plain = {0x76, 0xa9, 0x14};
    plain.insert(plain.end(), minerHash20.begin(), minerHash20.end());
    plain.push_back(0x88);
    plain.push_back(0xac);
    tx.vout.push_back(CTxOut(subsidy - fund - reward, plain));
    tx.vout.push_back(CTxOut(fund, CBlockValidator::PinnedDevFundScript()));
    tx.vout.push_back(CTxOut(reward, CBlockValidator::PinnedDevRewardScript()));
}

#endif  // DILITHION_TEST_REWARD_SHAPE_FIXTURE_H
