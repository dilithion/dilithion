// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

// RPCH PR-1 (RPC-2 / RPC-3): resource bounds on the public REST surface.
//
//   AC-7   one UTXO scan in flight; a second concurrent scan gets 503 + Retry-After
//   AC-8   (address, UTXO view generation) cache: repeat within 15 s is served
//          with 0 scans, a new block / an expired TTL / an evicted entry rescans
//   AC-9   /api/v1/tx is mempool -> txindex -> 404, never a block walk
//   AC-10  per-IP limits: balance / utxos 30 per minute (burst 10), tx 60 per minute
//   AC-11  measured scan wall time and cs_utxo writer delay, gated vs the base numbers
//
// One-process run: ./test_dilithion --run_test=rest_api_tests

#include <boost/test/unit_test.hpp>

#include <rpc/rest_api.h>
#include <rpc/ratelimiter.h>
#include <rpc/server.h>

#include <consensus/chain.h>
#include <core/chainparams.h>
#include <consensus/validation.h>
#include <index/tx_index.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/mempool.h>
#include <node/utxo_set.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <wallet/wallet.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

extern CChainState g_chainstate;
namespace tx_index_test_hooks { extern std::atomic<bool> g_force_findtx_read_failure; }

BOOST_AUTO_TEST_SUITE(rest_api_tests)

namespace {

std::string MakeTempDir(const std::string& tag) {
    auto path = std::filesystem::temp_directory_path() /
        ("rest_api_tests_" + tag + "_" +
         std::to_string(static_cast<long long>(
             std::chrono::steady_clock::now().time_since_epoch().count())));
    std::filesystem::create_directories(path);
    return path.string();
}

class TempDir {
public:
    explicit TempDir(const std::string& tag) : m_path(MakeTempDir(tag)) {}
    ~TempDir() { std::error_code ec; std::filesystem::remove_all(m_path, ec); }
    const std::string& path() const { return m_path; }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
private:
    std::string m_path;
};

// Status code of an HTTP response string ("HTTP/1.1 200 OK ...").
std::string StatusOf(const std::string& http) { return http.substr(9, 3); }

bool Contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

uint256 HashForHeight(int height) {
    uint256 h;
    std::memset(h.data, 0, 32);
    uint32_t hu = static_cast<uint32_t>(height);
    std::memcpy(h.data, &hu, 4);
    h.data[31] = 0xDD;
    return h;
}

// 21-byte address payload: version 0x1E + 20-byte hash.
CDilithiumAddress AddressFor(uint32_t n) {
    std::vector<uint8_t> data(21, 0);
    data[0] = 0x1E;
    for (int k = 0; k < 20; ++k) data[1 + k] = static_cast<uint8_t>((n >> ((k % 4) * 8)) + k * 3);
    data[17] = static_cast<uint8_t>(n & 0xFF);
    data[18] = static_cast<uint8_t>((n >> 8) & 0xFF);
    data[19] = static_cast<uint8_t>((n >> 16) & 0xFF);
    data[20] = static_cast<uint8_t>((n >> 24) & 0xFF);
    return CDilithiumAddress::FromData(data);
}

std::vector<uint8_t> P2PKH(const CDilithiumAddress& a) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    const auto& d = a.GetData();
    spk.insert(spk.end(), d.begin() + 1, d.begin() + 21);
    spk.push_back(0x88);
    spk.push_back(0xac);
    return spk;
}

// UTXO set holding `filler` unrelated entries plus `mine` entries paying `target`.
struct UtxoFixture {
    TempDir dir;
    CUTXOSet utxo;
    explicit UtxoFixture(const std::string& tag, int filler, const CDilithiumAddress& target, int mine = 3)
        : dir(tag) {
        BOOST_REQUIRE(utxo.Open(dir.path(), true));
        for (int i = 0; i < filler; ++i) {
            COutPoint op;
            op.hash.data[0] = static_cast<uint8_t>(i & 0xFF);
            op.hash.data[1] = static_cast<uint8_t>((i >> 8) & 0xFF);
            op.hash.data[2] = static_cast<uint8_t>((i >> 16) & 0xFF);
            op.hash.data[31] = 0x01;
            op.n = 0;
            std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
            for (int k = 0; k < 20; ++k) spk.push_back(static_cast<uint8_t>((i * 31 + k * 7 + 5) & 0xFF));
            spk.push_back(0x88);
            spk.push_back(0xac);
            CTxOut out;
            out.nValue = 1000 + i;
            out.scriptPubKey = spk;
            BOOST_REQUIRE(utxo.AddUTXO(op, out, 10, false));
        }
        AddMine(target, mine);
        BOOST_REQUIRE(utxo.Flush());
    }
    void AddMine(const CDilithiumAddress& target, int mine) {
        for (int i = 0; i < mine; ++i) {
            COutPoint op;
            op.hash.data[0] = static_cast<uint8_t>(0xE0 + i);
            op.hash.data[1] = target.GetData()[17];
            op.hash.data[2] = target.GetData()[18];
            op.hash.data[3] = target.GetData()[19];
            op.hash.data[4] = target.GetData()[20];
            op.hash.data[31] = 0x02;
            op.n = static_cast<uint32_t>(i);
            CTxOut out;
            out.nValue = 100000 * (i + 1);
            out.scriptPubKey = P2PKH(target);
            BOOST_REQUIRE(utxo.AddUTXO(op, out, 5, false));
        }
    }
};

// Active chain of `n` index entries (no block bodies); tip = height n-1.
struct TipChain {
    std::vector<CBlockIndex*> idx;
    TipChain() { g_chainstate.Cleanup(); }
    ~TipChain() { g_chainstate.Cleanup(); }
    void Push() {
        const int h = static_cast<int>(idx.size());
        const uint256 hash = HashForHeight(h);
        auto p = std::make_unique<CBlockIndex>();
        p->nHeight = h;
        p->phashBlock = hash;
        p->pprev = idx.empty() ? nullptr : idx.back();
        p->nStatus = CBlockIndex::BLOCK_VALID_HEADER | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = p.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(p)));
        if (!idx.empty()) idx.back()->pnext = raw;
        idx.push_back(raw);
        g_chainstate.SetTip(raw);
    }
};

void WriteCompactSize(std::vector<uint8_t>& data, uint64_t size) {
    BOOST_REQUIRE(size < 253);
    data.push_back(static_cast<uint8_t>(size));
}

CTransactionRef UniqueTx(uint8_t a, uint8_t b) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 prev;
    std::memset(prev.data, a, 32);
    std::vector<uint8_t> sig{a, b, 0xAA};
    tx.vin.push_back(CTxIn(prev, b, sig, CTxIn::SEQUENCE_FINAL));
    std::vector<uint8_t> spk{0x76, 0xa9, 0x14, a, b};
    tx.vout.push_back(CTxOut(1000ULL + a, spk));
    return MakeTransactionRef(tx);
}

CTransactionRef CoinbaseTx(uint8_t seed) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 prev;
    std::vector<uint8_t> sig{0xCB, seed};
    tx.vin.push_back(CTxIn(prev, 0xFFFFFFFFu, sig, CTxIn::SEQUENCE_FINAL));
    std::vector<uint8_t> spk{0x76, 0xa9, 0x14, seed, 0xCB};
    tx.vout.push_back(CTxOut(5000000000ULL, spk));
    return MakeTransactionRef(tx);
}

CBlock MakeBlock(const std::vector<CTransactionRef>& txs) {
    CBlock block;
    block.nVersion = 1;
    block.nTime = 1700000000;
    block.nBits = 0x1d00ffff;
    block.nNonce = 0;
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, txs.size());
    for (const auto& tx : txs) {
        auto d = tx->Serialize();
        vtx.insert(vtx.end(), d.begin(), d.end());
    }
    block.vtx = std::move(vtx);
    CBlockValidator validator;
    block.hashMerkleRoot = validator.BuildMerkleRoot(txs);
    return block;
}

// The UTXO set's view identity moves only at ApplyBlock / UndoBlock commits.
// These apply and undo a real, minimal (coinbase-only) block so the tests move
// it through the production path.
struct ViewBlock
{
    CBlock block;
    uint256 hash;
};
ViewBlock MakeViewBlock(uint8_t seed)
{
    ViewBlock vb;
    vb.block = MakeBlock({CoinbaseTx(seed)});
    vb.hash = HashForHeight(5000 + seed);
    return vb;
}
bool ApplyView(CUTXOSet& utxo, uint8_t seed, uint32_t height)
{
    const ViewBlock vb = MakeViewBlock(seed);
    return utxo.ApplyBlock(vb.block, height, vb.hash);
}
bool UndoView(CUTXOSet& utxo, uint8_t seed)
{
    const ViewBlock vb = MakeViewBlock(seed);
    return utxo.UndoBlock(vb.block, vb.hash);
}

// Chain of blocks on disk + block index; one unique tx per height at vtx[1].
struct DiskChain {
    TempDir chain_dir;
    TempDir idx_dir;
    CBlockchainDB db;
    std::vector<CTransactionRef> txs;
    std::vector<uint256> hashes;
    DiskChain(const std::string& tag, int n) : chain_dir(tag + "_c"), idx_dir(tag + "_i") {
        BOOST_REQUIRE(db.Open(chain_dir.path(), true));
        g_chainstate.Cleanup();
        CBlockIndex* prev = nullptr;
        for (int h = 0; h < n; ++h) {
            const uint256 hash = HashForHeight(h);
            hashes.push_back(hash);
            auto cb = CoinbaseTx(static_cast<uint8_t>(h));
            auto tx = UniqueTx(static_cast<uint8_t>(0x10 + h), static_cast<uint8_t>(h));
            txs.push_back(tx);
            CBlock block = MakeBlock({cb, tx});
            block.hashPrevBlock = h == 0 ? uint256() : hashes[h - 1];
            BOOST_REQUIRE(db.WriteBlock(hash, block));
            auto p = std::make_unique<CBlockIndex>();
            p->header.hashMerkleRoot = block.hashMerkleRoot;
            p->nHeight = h;
            p->phashBlock = hash;
            p->pprev = prev;
            p->nStatus = CBlockIndex::BLOCK_VALID_HEADER | CBlockIndex::BLOCK_HAVE_DATA;
            CBlockIndex* raw = p.get();
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(p)));
            if (prev) prev->pnext = raw;
            prev = raw;
        }
        if (prev) g_chainstate.SetTip(prev);
    }
    ~DiskChain() {
        g_tx_index.reset();
        g_chainstate.Cleanup();
    }
};

}  // namespace

// ---------------------------------------------------------------------------
// AC-7: single-flight gate.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ac7_second_concurrent_scan_gets_503_with_retry_after) {
    const CDilithiumAddress a = AddressFor(1);
    const CDilithiumAddress b = AddressFor(2);
    UtxoFixture fx("ac7", 200000, a);
    fx.AddMine(b, 2);
    BOOST_REQUIRE(fx.utxo.Flush());
    TipChain tip; tip.Push();

    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);

    std::mutex m;
    std::condition_variable cv;
    bool inScan = false, release = false;
    rest.SetScanEntryHookForTest([&] {
        std::unique_lock<std::mutex> lk(m);
        inScan = true;
        cv.notify_all();
        cv.wait(lk, [&] { return release; });
    });

    std::string first;
    std::thread t([&] { first = rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1"); });
    {
        std::unique_lock<std::mutex> lk(m);
        BOOST_REQUIRE(cv.wait_for(lk, std::chrono::seconds(30), [&] { return inScan; }));
    }
    // The first scan is parked INSIDE ForEach (cs_utxo held). Everything that
    // would need a second scan is refused immediately, whichever endpoint or address.
    const auto t0 = std::chrono::steady_clock::now();
    // Run them on a helper thread with a bounded wait: with no gate they would
    // queue behind cs_utxo for as long as the first scan is parked, and the test
    // must FAIL in that case, not hang.
    std::string second, third, fourth;
    std::atomic<bool> refusedDone{false};
    std::thread t2([&] {
        second = rest.HandleRequest("GET", "/api/v1/balance/" + b.ToString(), "", "127.0.0.1");
        third = rest.HandleRequest("GET", "/api/v1/utxos/" + b.ToString(), "", "127.0.0.1");
        fourth = rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
        refusedDone = true;
    });
    while (!refusedDone.load() &&
           std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    BOOST_CHECK_MESSAGE(refusedDone.load(),
                        "requests arriving while a scan is in flight were not refused within 5 s (no single-flight gate)");
    const double refusedMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    if (!refusedDone.load()) {
        {
            std::lock_guard<std::mutex> lk(m);
            release = true;
        }
        cv.notify_all();
    }
    t2.join();
    BOOST_CHECK_EQUAL(StatusOf(second), "503");
    BOOST_CHECK_EQUAL(StatusOf(third), "503");
    BOOST_CHECK_EQUAL(StatusOf(fourth), "503");
    BOOST_CHECK_MESSAGE(Contains(second, "Retry-After: 2\r\n"), "no Retry-After header: " << second);
    BOOST_CHECK_MESSAGE(Contains(third, "Retry-After: 2\r\n"), third);
    BOOST_TEST_MESSAGE("MEASURE three refused requests while a scan holds cs_utxo: " << refusedMs << " ms");
    {
        std::lock_guard<std::mutex> lk(m);
        release = true;
    }
    cv.notify_all();
    t.join();
    BOOST_CHECK_EQUAL(StatusOf(first), "200");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);
    BOOST_CHECK_EQUAL(rest.MaxConcurrentScansForTest(), 1);

    // After the scan finished the gate is free again.
    rest.SetScanEntryHookForTest(nullptr);
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/balance/" + b.ToString(), "", "127.0.0.1")), "200");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 2u);
}

BOOST_AUTO_TEST_CASE(ac7_gate_holds_under_racing_threads) {
    const CDilithiumAddress a = AddressFor(11);
    UtxoFixture fx("ac7race", 30000, a);
    TipChain tip; tip.Push();
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);

    std::atomic<int> ok{0}, busy{0}, other{0};
    std::vector<std::thread> th;
    for (int i = 0; i < 8; ++i) {
        th.emplace_back([&, i] {
            // distinct addresses: nothing can be answered from the cache
            for (int rep = 0; rep < 5; ++rep) {
                const CDilithiumAddress x = AddressFor(100 + i * 5 + rep);
                const std::string r = rest.HandleRequest("GET", "/api/v1/balance/" + x.ToString(), "", "127.0.0.1");
                const std::string st = StatusOf(r);
                if (st == "200") ok++; else if (st == "503") busy++; else other++;
            }
        });
    }
    for (auto& t : th) t.join();
    BOOST_CHECK_EQUAL(other.load(), 0);
    BOOST_CHECK_GE(ok.load(), 1);
    BOOST_CHECK_EQUAL(rest.MaxConcurrentScansForTest(), 1);
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), static_cast<uint64_t>(ok.load()));
}

// ---------------------------------------------------------------------------
// AC-8: (address, UTXO view generation) cache.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ac8_cache_serves_repeat_with_zero_scans_and_new_tip_rescans) {
    const CDilithiumAddress a = AddressFor(21);
    const CDilithiumAddress b = AddressFor(22);
    UtxoFixture fx("ac8", 5000, a);
    fx.AddMine(b, 1);
    BOOST_REQUIRE(fx.utxo.Flush());
    TipChain tip; tip.Push();
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);

    auto now = std::chrono::steady_clock::time_point{} + std::chrono::hours(1);
    rest.SetClockForTest([&] { return now; });

    const std::string balPath = "/api/v1/balance/" + a.ToString();
    const std::string r1 = rest.HandleRequest("GET", balPath, "", "127.0.0.1");
    BOOST_REQUIRE_EQUAL(StatusOf(r1), "200");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);
    BOOST_CHECK(Contains(r1, "\"confirmed\":600000"));   // 100000 + 200000 + 300000

    // Same address again, same tip, 14 s later: served from the cache, 0 scans.
    now += std::chrono::seconds(14);
    const std::string r2 = rest.HandleRequest("GET", balPath, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);
    BOOST_CHECK_EQUAL(r2, r1);
    // /utxos for the same address shares the cached scan.
    const std::string u1 = rest.HandleRequest("GET", "/api/v1/utxos/" + a.ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(u1), "200");
    BOOST_CHECK(Contains(u1, "\"count\":3"));
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);

    // A different address is a different key.
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/balance/" + b.ToString(), "", "127.0.0.1")), "200");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 2u);

    // TTL: 15 s after the entry was stored it is stale.
    now += std::chrono::seconds(2);   // 16 s after the first store
    rest.HandleRequest("GET", balPath, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 3u);

    // A block applied to the UTXO set moves the view generation, so it is a new
    // key: the cached answer must not be served across it.
    rest.HandleRequest("GET", balPath, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 3u);
    tip.Push();
    BOOST_REQUIRE(ApplyView(fx.utxo, 1, 1));  // the block the new tip stands for
    rest.HandleRequest("GET", balPath, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 4u);
}

BOOST_AUTO_TEST_CASE(ac8_cached_confirmed_answer_is_stable_within_ttl_and_unconfirmed_is_per_request) {
    const CDilithiumAddress a = AddressFor(31);
    UtxoFixture fx("ac8mp", 100, a);
    TipChain tip; tip.Push();
    CTxMemPool mempool;
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);
    rest.RegisterMempool(&mempool);

    const std::string balPath = "/api/v1/balance/" + a.ToString();
    const std::string r1 = rest.HandleRequest("GET", balPath, "", "127.0.0.1");
    BOOST_CHECK(Contains(r1, "\"confirmed\":600000"));
    BOOST_CHECK(Contains(r1, "\"unconfirmed\":0"));
    // Mutate the confirmed set underneath the cache: the cached answer for this
    // (address, tip) must be returned unchanged (that is the point of the cache),
    // and the unconfirmed part is recomputed from the (empty) mempool each time.
    fx.AddMine(a, 5);
    BOOST_REQUIRE(fx.utxo.Flush());
    const std::string r2 = rest.HandleRequest("GET", balPath, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);
    BOOST_CHECK(Contains(r2, "\"confirmed\":600000"));
}

BOOST_AUTO_TEST_CASE(ac8_lru_is_bounded_to_1024_entries) {
    const CDilithiumAddress a = AddressFor(41);
    UtxoFixture fx("ac8lru", 200, a);
    TipChain tip; tip.Push();
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);
    auto now = std::chrono::steady_clock::time_point{} + std::chrono::hours(1);
    rest.SetClockForTest([&] { return now; });

    rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);
    // 1024 other addresses push `a` (the least recently used) out.
    for (uint32_t i = 0; i < CRestAPI::kScanCacheMaxEntries; ++i) {
        rest.HandleRequest("GET", "/api/v1/balance/" + AddressFor(1000 + i).ToString(), "", "127.0.0.1");
    }
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u + CRestAPI::kScanCacheMaxEntries);
    rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 2u + CRestAPI::kScanCacheMaxEntries);
    // The most recent one is still cached.
    rest.HandleRequest("GET", "/api/v1/balance/" + AddressFor(1000 + CRestAPI::kScanCacheMaxEntries - 1).ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 2u + CRestAPI::kScanCacheMaxEntries);
}

// ---------------------------------------------------------------------------
// AC-9: /tx is mempool -> txindex -> 404.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ac9_tx_without_txindex_is_404_and_reads_no_block) {
    DiskChain chain("ac9a", 40);
    g_tx_index.reset();
    CTxMemPool mempool;
    CRestAPI rest;
    rest.RegisterMempool(&mempool);
    rest.RegisterBlockchain(&chain.db);
    rest.RegisterChainState(&g_chainstate);

    // deepest confirmed tx: a walk from the tip would read every block above it
    const std::string txid = chain.txs[0]->GetHash().GetHex();
    const uint64_t r0 = CBlockchainDB::BlockReadCount();
    const auto t0 = std::chrono::steady_clock::now();
    const std::string r = rest.HandleRequest("GET", "/api/v1/tx/" + txid, "", "127.0.0.1");
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK_EQUAL(StatusOf(r), "404");
    BOOST_CHECK_EQUAL(CBlockchainDB::BlockReadCount() - r0, 0u);
    BOOST_TEST_MESSAGE(
        "MEASURE ac9 /tx without txindex answered in " << ms << " ms, block reads=0");
}

BOOST_AUTO_TEST_CASE(ac9_tx_with_txindex_is_200_with_one_block_read) {
    DiskChain chain("ac9b", 40);
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(chain.idx_dir.path(), &chain.db));
    g_tx_index->StartBackgroundSync();
    for (int i = 0; i < 500 && !g_tx_index->IsSynced(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    BOOST_REQUIRE(g_tx_index->IsSynced());
    g_tx_index->Stop();  // no background reader while the counter is sampled

    CTxMemPool mempool;
    CRestAPI rest;
    rest.RegisterMempool(&mempool);
    rest.RegisterBlockchain(&chain.db);
    rest.RegisterChainState(&g_chainstate);

    const std::string txid = chain.txs[3]->GetHash().GetHex();
    const uint64_t r0 = CBlockchainDB::BlockReadCount();
    const std::string r = rest.HandleRequest("GET", "/api/v1/tx/" + txid, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(r), "200");
    BOOST_CHECK(Contains(r, chain.hashes[3].GetHex()));
    BOOST_CHECK(Contains(r, "\"blockheight\":3"));
    BOOST_CHECK(Contains(r, "\"in_active_chain\":true"));
    BOOST_CHECK(Contains(r, "\"confirmations\":37"));   // tip 39
    BOOST_CHECK_EQUAL(CBlockchainDB::BlockReadCount() - r0, 1u);

    // A healthy-index miss is definitive: 404 with no further reads.
    uint256 absent;
    std::memset(absent.data, 0x5A, 32);
    const std::string miss = rest.HandleRequest("GET", "/api/v1/tx/" + absent.GetHex(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(miss), "404");
    BOOST_CHECK_EQUAL(CBlockchainDB::BlockReadCount() - r0, 1u);
}

// ---------------------------------------------------------------------------
// AC-10: per-IP limits.
// ---------------------------------------------------------------------------
namespace {
std::chrono::steady_clock::time_point FixedTime() {
    return std::chrono::steady_clock::time_point{} + std::chrono::hours(1);
}
int FirstRefusal(CRestAPI& rest, const std::string& path, const std::string& ip, int attempts) {
    for (int i = 1; i <= attempts; ++i) {
        if (StatusOf(rest.HandleRequest("GET", path, "", ip)) == "429") return i;
    }
    return 0;
}
}

BOOST_AUTO_TEST_CASE(ac10_balance_utxos_tx_limits_refuse_the_eleventh_request) {
    const CDilithiumAddress a = AddressFor(51);
    const std::string ip = "203.0.113.51";   // TEST-NET-3: not a seed, not loopback
    uint256 id;
    std::memset(id.data, 0x77, 32);

    {
        CRateLimiter limiter;
        limiter.SetClockForTest([] { return FixedTime(); });
        CRestAPI rest;
        rest.RegisterRateLimiter(&limiter);
        BOOST_CHECK_EQUAL(FirstRefusal(rest, "/api/v1/balance/" + a.ToString(), ip, 12), 11);
    }
    {
        CRateLimiter limiter;
        limiter.SetClockForTest([] { return FixedTime(); });
        CRestAPI rest;
        rest.RegisterRateLimiter(&limiter);
        BOOST_CHECK_EQUAL(FirstRefusal(rest, "/api/v1/utxos/" + a.ToString(), ip, 12), 11);
    }
    {
        CRateLimiter limiter;
        limiter.SetClockForTest([] { return FixedTime(); });
        CRestAPI rest;
        rest.RegisterRateLimiter(&limiter);
        BOOST_CHECK_EQUAL(FirstRefusal(rest, "/api/v1/tx/" + id.GetHex(), ip, 12), 11);
    }
    // Loopback (the explorer on the same host) stays exempt.
    {
        CRateLimiter limiter;
        limiter.SetClockForTest([] { return FixedTime(); });
        CRestAPI rest;
        rest.RegisterRateLimiter(&limiter);
        BOOST_CHECK_EQUAL(FirstRefusal(rest, "/api/v1/balance/" + a.ToString(), "127.0.0.1", 60), 0);
    }
}

BOOST_AUTO_TEST_CASE(ac10_sustained_rates_are_30_and_60_per_minute) {
    // Exact, on an injected clock: after the burst is spent, 2 s of refill hands
    // back exactly 1 request on balance / utxos (0.5 token/s) and exactly 2 on
    // tx (1.0 token/s). No wall-clock bounds.
    const CDilithiumAddress a = AddressFor(52);
    const std::string ip = "203.0.113.52";
    uint256 id;
    std::memset(id.data, 0x78, 32);
    CRateLimiter limiter;
    auto now = FixedTime();
    limiter.SetClockForTest([&] { return now; });
    CRestAPI rest;
    rest.RegisterRateLimiter(&limiter);
    int balBurst = 0, utxBurst = 0, txBurst = 0;
    for (int i = 0; i < 12; ++i) {
        if (StatusOf(rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", ip)) != "429") balBurst++;
        if (StatusOf(rest.HandleRequest("GET", "/api/v1/utxos/" + a.ToString(), "", ip)) != "429") utxBurst++;
        if (StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + id.GetHex(), "", ip)) != "429") txBurst++;
    }
    BOOST_CHECK_EQUAL(balBurst, 10);
    BOOST_CHECK_EQUAL(utxBurst, 10);
    BOOST_CHECK_EQUAL(txBurst, 10);
    now += std::chrono::seconds(2);
    int balOk = 0, utxOk = 0, txOk = 0;
    for (int i = 0; i < 12; ++i) {
        if (StatusOf(rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", ip)) != "429") balOk++;
        if (StatusOf(rest.HandleRequest("GET", "/api/v1/utxos/" + a.ToString(), "", ip)) != "429") utxOk++;
        if (StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + id.GetHex(), "", ip)) != "429") txOk++;
    }
    BOOST_CHECK_EQUAL(balOk, 1);
    BOOST_CHECK_EQUAL(utxOk, 1);
    BOOST_CHECK_EQUAL(txOk, 2);
}

// ---------------------------------------------------------------------------
// AC-11: measured numbers for the PR body (same harness as the base control).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ac11_scan_wall_time_and_cs_utxo_writer_delay_on_200k_entries) {
    const CDilithiumAddress a = AddressFor(61);
    UtxoFixture fx("ac11", 200000, a);
    TipChain tip; tip.Push();
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);
    auto ms = [](std::chrono::steady_clock::time_point x, std::chrono::steady_clock::time_point y) {
        return std::chrono::duration<double, std::milli>(y - x).count();
    };
    // Bounded spin: true once pred() holds, false at the deadline, so a
    // regression fails this case instead of hanging the suite.
    auto waitUntil = [](auto pred, std::chrono::seconds limit) {
        const auto dl = std::chrono::steady_clock::now() + limit;
        while (!pred()) {
            if (std::chrono::steady_clock::now() >= dl) return false;
            std::this_thread::yield();
        }
        return true;
    };

    const auto t0 = std::chrono::steady_clock::now();
    const std::string cold = rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    const auto t1 = std::chrono::steady_clock::now();
    const std::string warm = rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    const auto t2 = std::chrono::steady_clock::now();
    BOOST_CHECK_EQUAL(StatusOf(cold), "200");
    BOOST_CHECK_EQUAL(warm, cold);
    BOOST_TEST_MESSAGE("MEASURE entries=200000 scan(cache miss) wall=" << ms(t0, t1) << " ms; repeat(cache hit) wall=" << ms(t1, t2) << " ms");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);

    // 4 concurrent distinct-address requests with a real start barrier (addresses
    // are built beforehand so no thread is delayed before the gate), plus one
    // writer standing in for block connection (AddUTXO takes cs_utxo).
    // Overlap is verified, not assumed: the scan entry hook of the first scan to
    // get through holds it until the other requests have returned, so every
    // other request provably arrived while a scan was in flight.
    auto s0 = std::chrono::steady_clock::now();
    std::vector<std::string> addrs;
    for (int i = 0; i < 4; ++i) addrs.push_back(AddressFor(500 + i).ToString());
    std::atomic<bool> go{false};
    std::atomic<int> ready{0}, returned{0}, entered{0};
    std::vector<std::string> res(4);
    std::vector<double> done(4, 0.0);
    rest.SetScanEntryHookForTest([&] {
        entered++;
        // wait (bounded) until the three other requests have all returned; the
        // bound is generous so a loaded host cannot release the scan early
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (returned.load() < 3 && std::chrono::steady_clock::now() < dl) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });
    std::vector<std::thread> th;
    for (int i = 0; i < 4; ++i) {
        th.emplace_back([&, i] {
            ready++;
            while (!go.load()) std::this_thread::yield();
            res[i] = rest.HandleRequest("GET", "/api/v1/balance/" + addrs[i], "", "127.0.0.1");
            done[i] = ms(s0, std::chrono::steady_clock::now());
            returned++;
        });
    }
    if (!waitUntil([&] { return ready.load() == 4; }, std::chrono::seconds(30))) {
        go = true;
        for (auto& t : th) t.join();
        rest.SetScanEntryHookForTest(nullptr);
        BOOST_FAIL("the 4 request threads did not all start within 30 s");
    }
    s0 = std::chrono::steady_clock::now();
    go = true;
    for (auto& t : th) t.join();
    rest.SetScanEntryHookForTest(nullptr);
    int ok = 0, busy = 0;
    for (const auto& r : res) { if (StatusOf(r) == "200") ok++; else if (StatusOf(r) == "503") busy++; }
    BOOST_TEST_MESSAGE("MEASURE 4 overlapping scans (gate on): ok=" << ok << " busy=" << busy
                       << " scans_entered=" << entered.load() << " max_concurrent=" << rest.MaxConcurrentScansForTest()
                       << "; per-request done ms=" << done[0] << "," << done[1] << "," << done[2] << "," << done[3]);
    BOOST_CHECK_EQUAL(ok, 1);
    BOOST_CHECK_EQUAL(busy, 3);
    BOOST_CHECK_EQUAL(rest.MaxConcurrentScansForTest(), 1);

    // cs_utxo writer delay. Deterministic: the scan entry hook (cs_utxo held by
    // the scan) parks until the writer has announced it is about to call
    // AddUTXO, then lets the scan finish, so the writer provably waits behind a
    // scan that is in flight. The lock-entry and lock-exit times of the writer
    // are recorded separately from the request wall time.
    {
        std::vector<std::string> fresh;
        for (int i = 0; i < 4; ++i) fresh.push_back(AddressFor(700 + i).ToString());
        std::atomic<bool> go2{false}, scanInside{false}, writerAttempting{false};
        std::atomic<int> ready2{0};
        std::chrono::steady_clock::time_point hookRelease{};
        rest.SetScanEntryHookForTest([&] {
            scanInside = true;
            const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(30);
            while (!writerAttempting.load() && std::chrono::steady_clock::now() < dl) {
                std::this_thread::yield();
            }
            hookRelease = std::chrono::steady_clock::now();
        });
        std::vector<std::string> r2(4);
        std::vector<std::chrono::steady_clock::time_point> end2(4);
        std::vector<std::thread> th2;
        for (int i = 0; i < 4; ++i) {
            th2.emplace_back([&, i] {
                ready2++;
                while (!go2.load()) std::this_thread::yield();
                r2[i] = rest.HandleRequest("GET", "/api/v1/balance/" + fresh[i], "", "127.0.0.1");
                end2[i] = std::chrono::steady_clock::now();
            });
        }
        // On a failed wait, release every waiter (the request threads and a scan
        // parked in the hook) and join before failing, so nothing hangs.
        auto failJoined = [&](const char* why) {
            go2 = true;
            writerAttempting = true;
            for (auto& t : th2) t.join();
            rest.SetScanEntryHookForTest(nullptr);
            BOOST_FAIL(why);
        };
        if (!waitUntil([&] { return ready2.load() == 4; }, std::chrono::seconds(30)))
            failJoined("the 4 request threads did not all start within 30 s");
        const auto t0 = std::chrono::steady_clock::now();
        go2 = true;
        if (!waitUntil([&] { return scanInside.load(); }, std::chrono::seconds(30)))
            failJoined("no scan entered the scan entry hook within 30 s");  // else a scan holds cs_utxo
        COutPoint op; op.hash.data[5] = 0x99; op.n = 7;
        CTxOut out; out.nValue = 5; out.scriptPubKey = std::vector<uint8_t>(25, 0x01);
        const auto lockEntry = std::chrono::steady_clock::now();
        writerAttempting = true;
        fx.utxo.AddUTXO(op, out, 11, false);  // needs cs_utxo
        const auto lockExit = std::chrono::steady_clock::now();
        for (auto& t : th2) t.join();
        rest.SetScanEntryHookForTest(nullptr);
        const double total = ms(t0, std::chrono::steady_clock::now());
        int ok2 = 0, busy2 = 0;
        for (const auto& r : r2) { if (StatusOf(r) == "200") ok2++; else if (StatusOf(r) == "503") busy2++; }
        BOOST_TEST_MESSAGE("MEASURE 4 overlapping scans + writer: ok="
            << ok2 << " busy=" << busy2
            << " writer lock-entry->lock-exit=" << ms(lockEntry, lockExit)
            << " ms; scan hook release->writer lock-exit=" << ms(hookRelease, lockExit)
            << " ms; request wall total=" << total << " ms");
        BOOST_CHECK_EQUAL(ok2 + busy2, 4);
        BOOST_CHECK_EQUAL(ok2, 1);
        // The writer announced itself while the scan was parked, so its lock
        // wait began before the scan was released.
        BOOST_CHECK(lockEntry <= hookRelease);
        BOOST_CHECK(lockExit >= lockEntry);
    }
}

// ---------------------------------------------------------------------------
// Round-1 folds (panel R1).
// ---------------------------------------------------------------------------

// P2: the working set of a scan is bounded WHILE it runs. An address with far
// more outputs than the response cap gets a correct (complete) balance, a
// capped /utxos list flagged truncated, and the retained-match counter never
// exceeds the bound. Such a result is not cached.
// Mutation: drop the retention check => the counter reaches the full match
// count => RED.
BOOST_AUTO_TEST_CASE(p2_scan_retention_is_bounded_and_balance_is_complete) {
    const CDilithiumAddress a = AddressFor(71);
    constexpr int kMine = 2500;
    UtxoFixture fx("p2", 100, a, kMine);
    TipChain tip; tip.Push();
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);

    const std::string bal = rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(bal), "200");
    // sum_{i=1..2500} 100000*i
    const long long expected = 100000LL * kMine * (kMine + 1) / 2;
    BOOST_CHECK_MESSAGE(Contains(bal, "\"confirmed\":" + std::to_string(expected)), bal);
    BOOST_CHECK_LE(rest.MaxRetainedForTest(), CRestAPI::kScanRetainMax);

    const std::string ut = rest.HandleRequest("GET", "/api/v1/utxos/" + a.ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(ut), "200");
    BOOST_CHECK(Contains(ut, "\"count\":1000"));
    BOOST_CHECK(Contains(ut, "\"truncated\":true"));
    BOOST_CHECK_EQUAL(rest.MaxRetainedForTest(), CRestAPI::kScanRetainMax);
    BOOST_CHECK_EQUAL(rest.CachedMatchesForTest(), 0u);   // incomplete: not cached
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 2u);       // so the second request scanned again
}

// P2: total cache memory is bounded by the sum of cached matches across ALL
// entries, not just the entry count. (Caps lowered through the test seam; the
// production bound is kScanCacheMaxTotalMatches.)
// Mutation: drop the total-matches clause from the eviction loop => RED.
BOOST_AUTO_TEST_CASE(p2_cache_total_matches_are_bounded_across_entries) {
    const CDilithiumAddress a = AddressFor(72);
    const CDilithiumAddress b = AddressFor(73);
    UtxoFixture fx("p2tot", 50, a, 6);
    fx.AddMine(b, 6);
    BOOST_REQUIRE(fx.utxo.Flush());
    TipChain tip; tip.Push();
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);
    rest.SetCacheTotalMatchesCapForTest(10);

    rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.CachedMatchesForTest(), 6u);
    rest.HandleRequest("GET", "/api/v1/balance/" + b.ToString(), "", "127.0.0.1");
    BOOST_CHECK_LE(rest.CachedMatchesForTest(), 10u);
    BOOST_CHECK_EQUAL(rest.CachedMatchesForTest(), 6u);   // a was evicted for b
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 2u);
    rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 3u);       // a really left the cache
}

// P4 / Q1: a scan is bound to an identity the UTXO set owns. CUTXOSet keeps a
// generation (raised at every ApplyBlock / UndoBlock commit) and the height of
// its view; the scan reads both while it holds cs_utxo. The cache key and the
// publication check use the generation, and confirmations and maturity use the
// view height. The chain state's tip is not consulted for either.
//
// Window test: ApplyBlock commits to the UTXO set before the tip moves. A scan
// in that window must report confirmations against the VIEW height, and the
// cached view must stay valid when the tip then catches up (same generation).
// Mutation A: key the cache by the tip hash => the tip move forces a second
//             scan (count 2 != 1) => RED.
// Mutation B: count confirmations from the chain height => 5, not 6 => RED.
BOOST_AUTO_TEST_CASE(q1_view_height_and_cache_key_come_from_the_utxo_set_not_the_tip)
{
    const CDilithiumAddress a = AddressFor(74);
    UtxoFixture fx("q1a", 50, a, 3);  // entries are at height 5
    TipChain tip;
    for (int i = 0; i < 10; ++i)
        tip.Push();  // chain tip height 9
    BOOST_REQUIRE(ApplyView(fx.utxo, 1, 9));
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);

    // The window: block 10 is committed to the UTXO set, the tip is still 9.
    BOOST_REQUIRE(ApplyView(fx.utxo, 2, 10));
    BOOST_REQUIRE_EQUAL(fx.utxo.GetViewIdentity().height, 10);
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 9);

    const std::string path = "/api/v1/utxos/" + a.ToString();
    const std::string first = rest.HandleRequest("GET", path, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(first), "200");
    BOOST_CHECK_MESSAGE(Contains(first, "\"confirmations\":6"),
        "confirmations must count from the view height (10), not the tip (9): " << first);
    BOOST_CHECK_EQUAL(rest.CachedMatchesForTest(), 3u);  // published under the view generation
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);

    // The tip catches up to the view: the same generation, so the cached view
    // is served with no new scan and the same confirmations.
    tip.Push();
    const std::string second = rest.HandleRequest("GET", path, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);
    BOOST_CHECK_EQUAL(second, first);

    // A new commit is a new generation: the next request scans again.
    BOOST_REQUIRE(ApplyView(fx.utxo, 3, 11));
    const std::string third = rest.HandleRequest("GET", path, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 2u);
    BOOST_CHECK_MESSAGE(Contains(third, "\"confirmations\":7"), third);
}

// Q1: a view that changed while the scan ran is answered but never published,
// whether it moved on (B -> A inside the scan), or went A -> B -> A (the
// generation moves twice and the height comes back).
// Mutation: UndoBlock does not raise the generation => the B -> A case reads
//           the same generation before and after, is published => RED.
BOOST_AUTO_TEST_CASE(q1_view_that_changed_during_the_scan_is_never_published)
{
    const CDilithiumAddress a = AddressFor(78);
    UtxoFixture fx("q1b", 50, a, 3);
    TipChain tip;
    for (int i = 0; i < 10; ++i)
        tip.Push();
    BOOST_REQUIRE(ApplyView(fx.utxo, 1, 9));
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);
    const std::string path = "/api/v1/utxos/" + a.ToString();

    // (1) The set is at B (block 10) when the scan starts; the block is undone
    //     inside the scan.
    BOOST_REQUIRE(ApplyView(fx.utxo, 2, 10));
    int fired = 0;
    rest.SetScanEntryHookForTest([&] {
        if (fired++ == 0)
            BOOST_CHECK(UndoView(fx.utxo, 2));
    });
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", path, "", "127.0.0.1")), "200");
    BOOST_CHECK_EQUAL(fired, 1);
    BOOST_CHECK_EQUAL(rest.CachedMatchesForTest(), 0u);

    // (2) A -> B -> A inside one scan: same height before and after, but two
    //     commits in between.
    BOOST_REQUIRE_EQUAL(fx.utxo.GetViewIdentity().height, 9);
    const uint64_t genBefore = fx.utxo.GetViewIdentity().generation;
    fired = 0;
    rest.SetScanEntryHookForTest([&] {
        if (fired++ == 0) {
            BOOST_CHECK(ApplyView(fx.utxo, 3, 10));
            BOOST_CHECK(UndoView(fx.utxo, 3));
        }
    });
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", path, "", "127.0.0.1")), "200");
    BOOST_CHECK_EQUAL(fired, 1);
    BOOST_CHECK_EQUAL(fx.utxo.GetViewIdentity().height, 9);
    BOOST_CHECK_EQUAL(fx.utxo.GetViewIdentity().generation, genBefore + 2);
    BOOST_CHECK_EQUAL(rest.CachedMatchesForTest(), 0u);

    // Control: with nothing moving, the same request is published.
    rest.SetScanEntryHookForTest(nullptr);
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", path, "", "127.0.0.1")), "200");
    BOOST_CHECK_EQUAL(rest.CachedMatchesForTest(), 3u);
}

// P5: the cache is checked again after the single-flight gate is won. A request
// that missed the cache, then waited while another request scanned and
// published the same key, must serve the published entry, not scan again.
// Mutation: remove the recheck => the second request scans (count 2) => RED.
BOOST_AUTO_TEST_CASE(p5_cache_is_rechecked_after_the_gate) {
    const CDilithiumAddress a = AddressFor(75);
    UtxoFixture fx("p5", 50, a, 3);
    TipChain tip; tip.Push();
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);

    std::mutex m;
    std::condition_variable cv;
    bool parked = false, release = false;
    std::atomic<int> calls{0};
    rest.SetPreGateHookForTest([&] {
        if (calls.fetch_add(1) != 0) return;   // only the first request parks
        std::unique_lock<std::mutex> lk(m);
        parked = true;
        cv.notify_all();
        cv.wait(lk, [&] { return release; });
    });

    std::string slow;
    std::thread t([&] { slow = rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1"); });
    {
        std::unique_lock<std::mutex> lk(m);
        BOOST_REQUIRE(cv.wait_for(lk, std::chrono::seconds(30), [&] { return parked; }));
    }
    // The parked request has missed the cache and not yet reached the gate.
    const std::string fast = rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(fast), "200");
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);
    {
        std::lock_guard<std::mutex> lk(m);
        release = true;
    }
    cv.notify_all();
    t.join();
    BOOST_CHECK_EQUAL(StatusOf(slow), "200");
    BOOST_CHECK_EQUAL(slow, fast);
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);   // the parked request did not scan
}

// P13: the "scans active" gauge and the gate are released by RAII on every
// exit path, including an exception out of the scan callback.
// Mutation: decrement by hand after ForEach => the gauge stays at 1 => RED.
BOOST_AUTO_TEST_CASE(p13_scan_gauge_and_gate_are_released_when_the_scan_throws) {
    const CDilithiumAddress a = AddressFor(76);
    UtxoFixture fx("p13", 50, a, 3);
    TipChain tip; tip.Push();
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);
    rest.SetScanEntryHookForTest([] { throw std::runtime_error("injected scan failure"); });
    try {
        rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
    } catch (const std::exception&) {
    }
    rest.SetScanEntryHookForTest(nullptr);
    BOOST_CHECK_EQUAL(rest.ScansActiveForTest(), 0);
    // The gate is free again: the next request scans normally.
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1")), "200");
}

// P10: /tx answers 404 only for a definitive miss. An index that is still
// syncing, or corrupted, is the node's state: 503 with the reason, never a 404
// that tells an explorer the transaction does not exist.
// Mutation: map every failure to 404 => RED.
BOOST_AUTO_TEST_CASE(p10_tx_maps_node_state_errors_to_503_and_keeps_404_for_a_miss) {
    DiskChain chain("p10", 20);
    CTxMemPool mempool;
    CRestAPI rest;
    rest.RegisterMempool(&mempool);
    rest.RegisterBlockchain(&chain.db);
    rest.RegisterChainState(&g_chainstate);
    const std::string known = chain.txs[3]->GetHash().GetHex();
    uint256 absent;
    std::memset(absent.data, 0x5A, 32);

    // Index present but not synced (never started).
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(chain.idx_dir.path(), &chain.db));
    BOOST_REQUIRE(!g_tx_index->IsSynced());
    const std::string unsynced = rest.HandleRequest("GET", "/api/v1/tx/" + known, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(unsynced), "503");
    BOOST_CHECK_MESSAGE(Contains(unsynced, "still in the process of being indexed"), unsynced);

    // Synced: a present txid is 200, an absent one is a definitive 404.
    g_tx_index->StartBackgroundSync();
    for (int i = 0; i < 500 && !g_tx_index->IsSynced(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    BOOST_REQUIRE(g_tx_index->IsSynced());
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + known, "", "127.0.0.1")), "200");
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + absent.GetHex(), "", "127.0.0.1")), "404");

    // Corrupted index: 503 naming --reindex.
    CBlock other = MakeBlock({CoinbaseTx(0xEE)});
    uint256 otherHash;
    std::memset(otherHash.data, 0xEE, 32);
    g_tx_index->Stop();
    BOOST_CHECK(!g_tx_index->EraseBlock(other, 19, otherHash));
    BOOST_REQUIRE(g_tx_index->IsCorrupted());
    const std::string corrupt = rest.HandleRequest("GET", "/api/v1/tx/" + known, "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(corrupt), "503");
    BOOST_CHECK_MESSAGE(Contains(corrupt, "--reindex"), corrupt);

    // Chain state not registered: 503 (as in the base release).
    CRestAPI bare;
    bare.RegisterMempool(&mempool);
    BOOST_CHECK_EQUAL(StatusOf(bare.HandleRequest("GET", "/api/v1/tx/" + known, "", "127.0.0.1")), "503");
}

// A transaction-index read error on a synced index is the node's state, not a missing transaction: /tx answers 503 with
// the reason, never the 404 of a definitive miss. Controls: a real miss is still 404, a hit still 200.
// Mutation: the lookup passes no read_error => the forced failure answers 404 => RED.
BOOST_AUTO_TEST_CASE(tx_read_error_on_a_synced_index_is_503_not_404) {
    DiskChain chain("txreaderr", 20);
    CTxMemPool mempool;
    CRestAPI rest;
    rest.RegisterMempool(&mempool);
    rest.RegisterBlockchain(&chain.db);
    rest.RegisterChainState(&g_chainstate);
    const std::string known = chain.txs[3]->GetHash().GetHex();
    uint256 absent;
    std::memset(absent.data, 0x5A, 32);
    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(chain.idx_dir.path(), &chain.db));
    g_tx_index->StartBackgroundSync();
    for (int i = 0; i < 500 && !g_tx_index->IsSynced(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    BOOST_REQUIRE(g_tx_index->IsSynced());
    g_tx_index->Stop();
    struct HookReset {
        ~HookReset() { tx_index_test_hooks::g_force_findtx_read_failure.store(false); }
    } hook_reset;
    tx_index_test_hooks::g_force_findtx_read_failure.store(true);
    const std::string forced = rest.HandleRequest("GET", "/api/v1/tx/" + known, "", "127.0.0.1");
    tx_index_test_hooks::g_force_findtx_read_failure.store(false);
    BOOST_CHECK_EQUAL(StatusOf(forced), "503");
    BOOST_CHECK_MESSAGE(Contains(forced, "could not be read"), forced);
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + absent.GetHex(), "", "127.0.0.1")), "404");
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + known, "", "127.0.0.1")), "200");
}

// P8: REST /tx twin of the RPC read-count test, on the shared counter at the
// lookup boundary (no injected reader).
// Mutation: re-add a block walk in the lookup => RED.
BOOST_AUTO_TEST_CASE(p8_rest_tx_reads_blocks_only_at_the_counted_boundary) {
    DiskChain chain("p8r", 40);
    CTxMemPool mempool;
    CRestAPI rest;
    rest.RegisterMempool(&mempool);
    rest.RegisterBlockchain(&chain.db);
    rest.RegisterChainState(&g_chainstate);
    // The counter sits in CBlockchainDB::ReadBlock, which every caller uses.
    auto reads = [] { return CBlockchainDB::BlockReadCount(); };
    const std::string txid = chain.txs[3]->GetHash().GetHex();

    g_tx_index.reset();
    const uint64_t b0 = reads();
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + txid, "", "127.0.0.1")), "404");
    BOOST_CHECK_EQUAL(reads() - b0, 0u);

    g_tx_index = std::make_unique<CTxIndex>();
    BOOST_REQUIRE(g_tx_index->Init(chain.idx_dir.path(), &chain.db));
    g_tx_index->StartBackgroundSync();
    for (int i = 0; i < 500 && !g_tx_index->IsSynced(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    BOOST_REQUIRE(g_tx_index->IsSynced());
    g_tx_index->Stop();  // no background reader while the counter is sampled
    const uint64_t b1 = reads();
    BOOST_CHECK_EQUAL(StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + txid, "", "127.0.0.1")), "200");
    BOOST_CHECK_EQUAL(reads() - b1, 1u);
    uint256 absent;
    std::memset(absent.data, 0x5A, 32);
    const uint64_t b2 = reads();
    BOOST_CHECK_EQUAL(
        StatusOf(rest.HandleRequest("GET", "/api/v1/tx/" + absent.GetHex(), "", "127.0.0.1")),
        "404");
    BOOST_CHECK_EQUAL(reads() - b2, 0u);
}

// P8: the cached confirmed part is stable but the mempool part is recomputed on
// EVERY hit: a mempool transaction that spends one of the address's outputs, or
// pays it, changes the cached-hit answer with no new scan.
// Mutation: bake the mempool filter into the cached entry => RED.
BOOST_AUTO_TEST_CASE(p8_cache_hits_follow_the_mempool_between_requests) {
    const CDilithiumAddress a = AddressFor(77);
    UtxoFixture fx("p8mp", 100, a);   // 3 outputs: 100000, 200000, 300000
    TipChain tip; tip.Push();
    CTxMemPool mempool;
    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);
    rest.RegisterMempool(&mempool);

    const std::string balPath = "/api/v1/balance/" + a.ToString();
    const std::string utxPath = "/api/v1/utxos/" + a.ToString();
    BOOST_CHECK(Contains(rest.HandleRequest("GET", balPath, "", "127.0.0.1"), "\"confirmed\":600000"));
    BOOST_CHECK(Contains(rest.HandleRequest("GET", utxPath, "", "127.0.0.1"), "\"count\":3"));
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);

    // Mempool: spend output 0 (100000) of `a`, and pay `a` 4242 unconfirmed.
    COutPoint spent;
    spent.hash.data[0] = 0xE0;
    spent.hash.data[1] = a.GetData()[17];
    spent.hash.data[2] = a.GetData()[18];
    spent.hash.data[3] = a.GetData()[19];
    spent.hash.data[4] = a.GetData()[20];
    spent.hash.data[31] = 0x02;
    spent.n = 0;
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(spent, std::vector<uint8_t>{1, 2, 3}, CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(4242, P2PKH(a)));
    std::string err;
    BOOST_REQUIRE(mempool.AddTx(MakeTransactionRef(tx), 1000, 1700000000, 1, &err, true));

    const std::string bal2 = rest.HandleRequest("GET", balPath, "", "127.0.0.1");
    BOOST_CHECK_MESSAGE(Contains(bal2, "\"confirmed\":500000"), bal2);      // 200000 + 300000
    BOOST_CHECK_MESSAGE(Contains(bal2, "\"unconfirmed\":4242"), bal2);
    const std::string utx2 = rest.HandleRequest("GET", utxPath, "", "127.0.0.1");
    BOOST_CHECK_MESSAGE(Contains(utx2, "\"count\":2"), utx2);
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 1u);   // both answers came from the cache
}

// Q3: a registered chain state that has no tip is "not initialised": /tx
// answers 503 with the message after the mempool step (a mempool transaction is
// still served), and /balance and /utxos answer 503 before any keying.
// Q10: the scan handlers are null-safe: with nothing registered they answer 503
// at the init guard (HandleBalance / HandleUTXOs check m_utxo_set and
// m_chainstate first; m_mempool is only used behind a null test).
// Mutation: drop the no-tip condition from the lookup gate => /tx 404 => RED.
BOOST_AUTO_TEST_CASE(q3_uninitialised_chain_answers_503_and_a_mempool_tx_is_still_served)
{
    TempDir dir("q3");
    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(dir.path(), true));
    TipChain noTip;  // clears the chain state and leaves it without a tip
    g_tx_index.reset();
    BOOST_REQUIRE(g_chainstate.GetTip() == nullptr);
    const CDilithiumAddress a = AddressFor(79);
    UtxoFixture fx("q3u", 10, a, 1);
    CTxMemPool mempool;
    auto mtx = UniqueTx(0x31, 0x32);
    std::string err;
    BOOST_REQUIRE(mempool.AddTx(mtx, 1000, 1700000000, 1, &err, true));

    CRestAPI rest;
    rest.RegisterMempool(&mempool);
    rest.RegisterBlockchain(&db);
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);

    uint256 absent;
    std::memset(absent.data, 0x5A, 32);
    const std::string miss =
        rest.HandleRequest("GET", "/api/v1/tx/" + absent.GetHex(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(miss), "503");
    BOOST_CHECK_MESSAGE(Contains(miss, "not initialized"), miss);
    const std::string inMempool =
        rest.HandleRequest("GET", "/api/v1/tx/" + mtx->GetHash().GetHex(), "", "127.0.0.1");
    BOOST_CHECK_EQUAL(StatusOf(inMempool), "200");
    BOOST_CHECK(Contains(inMempool, "\"in_mempool\":true"));
    for (const char* ep : {"/api/v1/balance/", "/api/v1/utxos/"}) {
        const std::string r = rest.HandleRequest("GET", ep + a.ToString(), "", "127.0.0.1");
        BOOST_CHECK_EQUAL(StatusOf(r), "503");
        BOOST_CHECK_MESSAGE(Contains(r, "not initialized"), r);
    }
    BOOST_CHECK_EQUAL(rest.ScanCountForTest(), 0u);

    // Q10: nothing registered at all.
    CRestAPI bare;
    for (const char* ep : {"/api/v1/balance/", "/api/v1/utxos/"}) {
        BOOST_CHECK_EQUAL(
            StatusOf(bare.HandleRequest("GET", ep + a.ToString(), "", "127.0.0.1")), "503");
    }
    BOOST_CHECK_EQUAL(
        StatusOf(bare.HandleRequest("GET", "/api/v1/tx/" + absent.GetHex(), "", "127.0.0.1")),
        "503");
}


// ---------------------------------------------------------------------------
// Light-wallet maturity verdict: /utxos says per coin whether it can be spent.
//
// A block reward is spendable once the view height reaches the height it was
// created at plus the maturity for THAT creation height (legacy 6 below the
// activation height, 100 at and above it). /balance has always applied that
// rule; /utxos listed the coin with confirmations and coinbase only, so a
// browser wallet could not tell and kept selecting a reward the node refuses.
// Here: params with legacy maturity 6, v4.6.0 maturity 100, activation 50.
// ---------------------------------------------------------------------------
namespace {
struct MaturityParamsGuard {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    MaturityParamsGuard() {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        owned->coinbaseMaturity = 6;
        owned->coinbaseMaturityV460 = 100;
        owned->v460ActivationHeight = 50;
        Dilithion::g_chainParams = owned;
    }
    ~MaturityParamsGuard() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// The JSON object of the coin whose txid is `txid` in a /utxos response.
std::string CoinObject(const std::string& resp, const uint256& txid) {
    const size_t at = resp.find("{\"txid\":\"" + txid.GetHex() + "\"");
    if (at == std::string::npos) return std::string();
    return resp.substr(at, resp.find('}', at) - at + 1);
}
}  // namespace

BOOST_AUTO_TEST_CASE(utxos_reports_mature_per_coin_by_creation_height_maturity) {
    MaturityParamsGuard params;
    const CDilithiumAddress a = AddressFor(91);
    UtxoFixture fx("maturity", 0, a, 0);
    TipChain tip; tip.Push();

    auto addCoin = [&](uint8_t tag, uint32_t height, bool coinbase) {
        COutPoint op;
        op.hash.data[0] = tag;
        op.hash.data[31] = 0x07;
        op.n = 0;
        CTxOut out;
        out.nValue = 5000 + tag;
        out.scriptPubKey = P2PKH(a);
        BOOST_REQUIRE(fx.utxo.AddUTXO(op, out, height, coinbase));
        return op.hash;
    };
    const uint256 legacyReward = addCoin(0xA1, 10, true);   // created below 50: maturity 6
    const uint256 newReward = addCoin(0xA2, 60, true);      // created at/above 50: maturity 100
    const uint256 plain = addCoin(0xA3, 60, false);         // not a block reward
    BOOST_REQUIRE(fx.utxo.Flush());

    CRestAPI rest;
    rest.RegisterUTXOSet(&fx.utxo);
    rest.RegisterChainState(&g_chainstate);
    const std::string path = "/api/v1/utxos/" + a.ToString();

    struct Step { uint32_t view; uint8_t seed; bool legacyMature; bool newMature; };
    // legacy reward: matures at 10 + 6 = 16. New reward: at 60 + 100 = 160.
    const Step steps[] = {
        {15, 1, false, false},
        {16, 2, true, false},
        // View inside [activation 50, legacy coin 10 + 100): maturity follows the coin's
        // CREATION height (6), not the view height (which would give 100 and call the
        // legacy reward immature here).
        {60, 6, true, false},
        {159, 3, true, false},
        {160, 4, true, true},
        {400, 5, true, true},
    };
    for (const Step& s : steps) {
        BOOST_REQUIRE(ApplyView(fx.utxo, s.seed, s.view));
        const std::string r = rest.HandleRequest("GET", path, "", "127.0.0.1");
        BOOST_REQUIRE_EQUAL(StatusOf(r), "200");
        const std::string l = CoinObject(r, legacyReward);
        const std::string n = CoinObject(r, newReward);
        const std::string p = CoinObject(r, plain);
        BOOST_REQUIRE_MESSAGE(!l.empty() && !n.empty() && !p.empty(), r);
        BOOST_CHECK_MESSAGE(Contains(l, s.legacyMature ? "\"mature\":true" : "\"mature\":false"),
            "legacy reward at view " << s.view << ": " << l);
        BOOST_CHECK_MESSAGE(Contains(n, s.newMature ? "\"mature\":true" : "\"mature\":false"),
            "new reward at view " << s.view << ": " << n);
        BOOST_CHECK_MESSAGE(Contains(p, "\"mature\":true"),
            "a non-coinbase coin is always mature, view " << s.view << ": " << p);
        // Existing fields stay.
        BOOST_CHECK(Contains(n, "\"coinbase\":true"));
        BOOST_CHECK(Contains(n, "\"confirmations\":"));
    }
}

// ---------------------------------------------------------------------------
// /info "network": the one field that tells DIL from DilV.
//
// "chain" is only main or test, so DIL and DilV both answer "main". The light
// wallet's bridge deposit reads "network" to be sure which coin it is paying; a
// node that dropped or renamed the field would leave every light deposit
// refused with no red check anywhere. This calls the handler, once per chain.
// ---------------------------------------------------------------------------
namespace {
struct InfoParamsGuard {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    explicit InfoParamsGuard(const Dilithion::ChainParams* params) {
        saved = Dilithion::g_chainParams;
        if (params) owned = new Dilithion::ChainParams(*params);
        Dilithion::g_chainParams = owned;
    }
    ~InfoParamsGuard() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(info_reports_the_network_name_of_the_chain_the_node_runs_on) {
    DiskChain chain("info", 3);
    BOOST_REQUIRE(chain.db.WriteBestBlock(chain.hashes.back()));
    CRestAPI rest;
    rest.RegisterBlockchain(&chain.db);
    rest.RegisterChainState(&g_chainstate);

    const Dilithion::ChainParams mainnet = Dilithion::ChainParams::Mainnet();
    const Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    struct Case { const Dilithion::ChainParams* params; const char* network; };
    const Case cases[] = {
        {&mainnet, "mainnet"},
        {&dilv, "dilv"},
        {nullptr, "unknown"},       // no chain params yet: a name no page accepts, never a guess
    };
    for (const Case& c : cases) {
        InfoParamsGuard guard(c.params);
        const std::string r = rest.HandleRequest("GET", "/api/v1/info", "", "127.0.0.1");
        BOOST_REQUIRE_EQUAL(StatusOf(r), "200");
        BOOST_CHECK_MESSAGE(Contains(r, std::string("\"network\":\"") + c.network + "\""), r);
        // "chain" cannot tell the two coins apart: both say main.
        BOOST_CHECK_MESSAGE(Contains(r, "\"chain\":\"main\""), r);
    }
    // The two answers differ, which is the whole point of the field.
    BOOST_CHECK(std::string(mainnet.GetNetworkName()) != std::string(dilv.GetNetworkName()));
}

BOOST_AUTO_TEST_CASE(info_computes_difficulty_from_dilithion_max_target_and_guards_zero_mantissa) {
    DiskChain chain("info_diff", 2);
    const uint256 tipHash = chain.hashes.back();
    BOOST_REQUIRE(chain.db.WriteBestBlock(tipHash));

    CRestAPI rest;
    rest.RegisterBlockchain(&chain.db);
    rest.RegisterChainState(&g_chainstate);

    CBlock tipBlock;
    BOOST_REQUIRE(chain.db.ReadBlock(tipHash, tipBlock));

    // Max target (0x1f060000) -> difficulty 1.00000000
    tipBlock.nBits = 0x1f060000;
    BOOST_REQUIRE(chain.db.WriteBlock(tipHash, tipBlock));
    {
        const std::string r = rest.HandleRequest("GET", "/api/v1/info", "", "127.0.0.1");
        BOOST_REQUIRE_EQUAL(StatusOf(r), "200");
        BOOST_CHECK_MESSAGE(Contains(r, "\"difficulty\":1.00000000"), r);
    }

    // One byte tighter exponent (0x1e060000) -> difficulty 256.00000000
    tipBlock.nBits = 0x1e060000;
    BOOST_REQUIRE(chain.db.WriteBlock(tipHash, tipBlock));
    {
        const std::string r = rest.HandleRequest("GET", "/api/v1/info", "", "127.0.0.2");
        BOOST_REQUIRE_EQUAL(StatusOf(r), "200");
        BOOST_CHECK_MESSAGE(Contains(r, "\"difficulty\":256.00000000"), r);
    }

    // Zero mantissa / negative compact target -> 0.00000000 (never inf or nan)
    for (uint32_t badBits : {0x1f000000u, 0x1f800001u, 0x00000000u}) {
        tipBlock.nBits = badBits;
        BOOST_REQUIRE(chain.db.WriteBlock(tipHash, tipBlock));
        const std::string r = rest.HandleRequest("GET", "/api/v1/info", "", "127.0.0.3");
        BOOST_REQUIRE_EQUAL(StatusOf(r), "200");
        BOOST_CHECK_MESSAGE(Contains(r, "\"difficulty\":0.00000000"), r);
        BOOST_CHECK_MESSAGE(!Contains(r, "inf") && !Contains(r, "nan"), r);
    }
}

BOOST_AUTO_TEST_SUITE_END()
