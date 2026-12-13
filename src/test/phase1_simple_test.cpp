// Copyright (c) 2025 The Dilithion Core developers
// Simple Phase 1 Component Test

#include <consensus/fees.h>
#include <node/block_index.h>
#include <node/mempool.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <crypto/randomx_hash.h>
#include <iostream>
#include <cassert>
#include <cstring>

// Fee-model properties that hold for ANY pure per-byte schedule and do NOT restate
// the implementation formula (CalculateMinFee == MIN_TX_FEE + size*FEE_PER_BYTE).
// The schedule under test is passed in so the SAME checker can be pointed at
// deliberately wrong schedules: a checker that cannot fail proves nothing. The
// per-byte rate is read from the live constant in consensus/fees.h, never
// re-hard-coded here, so a deliberate rate change needs no edit to this file
// and an accidental drift cannot hide.
static bool FeeModelHolds(CAmount (*min_fee)(size_t), CAmount per_byte) {
    const size_t s1 = Consensus::EstimateDilithiumTxSize(1, 1, 0);
    const size_t s2 = Consensus::EstimateDilithiumTxSize(2, 1, 0);
    const size_t s3 = Consensus::EstimateDilithiumTxSize(2, 2, 0);
    if (!(s1 < s2 && s2 < s3)) return false;           // size estimator is monotone
    const CAmount f1 = min_fee(s1), f2 = min_fee(s2), f3 = min_fee(s3);
    if (!(f1 < f2 && f2 < f3)) return false;           // fee strictly increases with size
    // Marginal rate is exactly the per-byte rate (independent of any flat base).
    if (f2 - f1 != static_cast<CAmount>(s2 - s1) * per_byte) return false;
    if (f3 - f2 != static_cast<CAmount>(s3 - s2) * per_byte) return false;
    // Average rate is exactly the per-byte rate: catches a flat base being reintroduced.
    if (Consensus::CalculateFeeRate(f1, s1) != static_cast<double>(per_byte)) return false;
    if (Consensus::CalculateFeeRate(f3, s3) != static_cast<double>(per_byte)) return false;
    return true;
}

static CAmount MutantFlatBase(size_t n)  { return 50000 + static_cast<CAmount>(n) * Consensus::FEE_PER_BYTE; }
static CAmount MutantRateDrift(size_t n) { return static_cast<CAmount>(n) * (Consensus::FEE_PER_BYTE + 1); }
static CAmount MutantFlat(size_t)        { return Consensus::FEE_PER_BYTE * 200; }

void test_fee_calculation() {
    std::cout << "Testing fee calculations..." << std::endl;

    size_t size_1in_1out = Consensus::EstimateDilithiumTxSize(1, 1, 0);
    CAmount fee_1in_1out = Consensus::CalculateMinFee(size_1in_1out);
    std::cout << "  1-in, 1-out: " << size_1in_1out << " bytes, fee: " << fee_1in_1out << " ions" << std::endl;
    double rate = Consensus::CalculateFeeRate(fee_1in_1out, size_1in_1out);
    std::cout << "  Fee rate: " << rate << " ions/byte" << std::endl;

    size_t size_2in_1out = Consensus::EstimateDilithiumTxSize(2, 1, 0);
    CAmount fee_2in_1out = Consensus::CalculateMinFee(size_2in_1out);
    std::cout << "  2-in, 1-out: " << size_2in_1out << " bytes, fee: " << fee_2in_1out << " ions" << std::endl;

    // Live schedule must satisfy the model.
    assert(FeeModelHolds(&Consensus::CalculateMinFee, Consensus::FEE_PER_BYTE));
    // Current policy (fees.h): no flat base, pure per-byte.
    assert(Consensus::MIN_TX_FEE == 0);

    // CONTROLS: the checker must REJECT wrong schedules, else the asserts above are vacuous.
    assert(!FeeModelHolds(&MutantFlatBase, Consensus::FEE_PER_BYTE));   // flat base reintroduced
    assert(!FeeModelHolds(&MutantRateDrift, Consensus::FEE_PER_BYTE));  // per-byte rate drifted
    assert(!FeeModelHolds(&MutantFlat, Consensus::FEE_PER_BYTE));       // size-independent fee
    // And the live schedule must be rejected against a drifted expected rate.
    assert(!FeeModelHolds(&Consensus::CalculateMinFee, Consensus::FEE_PER_BYTE + 1));

    std::cout << "  ✓ Fee calculations correct (live schedule accepted, 4 mutants rejected)" << std::endl;
}

void test_block_index() {
    std::cout << "Testing block index..." << std::endl;
    
    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1735689600;
    header.nBits = 0x1d00ffff;
    header.nNonce = 12345;
    
    CBlockIndex index(header);
    index.nHeight = 0;
    index.nTx = 1;
    index.nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
    
    assert(index.IsValid());
    assert(index.HaveData());
    assert(index.nHeight == 0);
    
    std::string str = index.ToString();
    std::cout << "  " << str << std::endl;
    assert(str.find("CBlockIndex") != std::string::npos);
    
    std::cout << "  ✓ Block index working" << std::endl;
}

void test_mempool_basic() {
    std::cout << "Testing mempool basic operations..." << std::endl;
    
    CTxMemPool mempool;
    assert(mempool.Size() == 0);
    std::cout << "  ✓ Mempool starts empty" << std::endl;
    
    size_t size, bytes;
    double min_rate, max_rate;
    mempool.GetStats(size, bytes, min_rate, max_rate);
    
    assert(size == 0);
    assert(bytes == 0);
    std::cout << "  ✓ Mempool stats work" << std::endl;
}

void test_uint256_operators() {
    std::cout << "Testing uint256 operators..." << std::endl;
    
    uint256 a, b, c;
    a.data[0] = 1;
    b.data[0] = 2;
    c.data[0] = 1;
    
    assert(a < b);
    assert(!(b < a));
    assert(a == a);
    assert(a == c);
    assert(!(a == b));
    
    std::cout << "  ✓ uint256 operators work" << std::endl;
}

void test_transaction_basics() {
    std::cout << "Testing transaction basics..." << std::endl;
    
    CTransaction tx;
    tx.nVersion = 1;
    
    uint256 hash1 = tx.GetHash();
    uint256 hash2 = tx.GetHash();

    assert(hash1 == hash2);  // Hash caching works
    assert(!hash1.IsNull());  // Hash was actually calculated

    size_t size = tx.GetSerializedSize();
    std::cout << "  Empty tx size: " << size << " bytes" << std::endl;
    assert(size > 0);  // Transaction has some size
    
    std::cout << "  ✓ Transaction basics work" << std::endl;
}

int main() {
    std::cout << "======================================" << std::endl;
    std::cout << "Phase 1 Simple Component Tests" << std::endl;
    std::cout << "======================================" << std::endl;
    std::cout << std::endl;

    // Initialize RandomX VM for hashing tests
    const char* key = "dilithion_test_key";
    randomx_init_for_hashing(key, strlen(key), 1);  // light_mode=1 for tests

    try {
        test_fee_calculation();
        std::cout << std::endl;
        
        test_uint256_operators();
        std::cout << std::endl;
        
        test_transaction_basics();
        std::cout << std::endl;
        
        test_block_index();
        std::cout << std::endl;
        
        test_mempool_basic();
        std::cout << std::endl;
        
        std::cout << "======================================" << std::endl;
        std::cout << "✅ All basic tests passed!" << std::endl;
        std::cout << "======================================" << std::endl;
        std::cout << std::endl;
        std::cout << "Phase 1 Core Components Validated:" << std::endl;
        std::cout << "  ✓ Fee validation (Hybrid Model)" << std::endl;
        std::cout << "  ✓ uint256 operators" << std::endl;
        std::cout << "  ✓ Transaction basics" << std::endl;
        std::cout << "  ✓ Block index" << std::endl;
        std::cout << "  ✓ Mempool structure" << std::endl;
        std::cout << std::endl;
        
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "❌ Test failed: " << e.what() << std::endl;
        return 1;
    }
}
