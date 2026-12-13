// dilv_utxo_dump.cpp -- read-only decoder for a COPY of a Dilithion / DilV
// chainstate (the UTXO LevelDB), feeding scripts/dilv_csv_census.py (proposal
// Q3, D-DIL-2026-09-24-7).
//
// Point it at a COPY. Opening a LevelDB takes its LOCK and may rewrite the log
// and MANIFEST, so never run this on a live node's directory.
//
// Formats decoded (src/node/utxo_set.cpp and src/node/blockchain_storage.cpp):
//   chainstate  key 'u' + txid(32 raw bytes) + n(uint32 LE)  = 37 bytes
//               value height(u32) coinbase(u8) nValue(i64) spk_size(u32) spk
//               "utxo_stats" = nUTXOs(u64) nTotalAmount(u64) nHeight(u32)
//               "undo_" + blockhash(32 raw bytes): an undo record.
//               Excluded by its "undo_" prefix.
//   blocks      "bestblock" = 64-char hex; "i" + hex = [ver u32 = 1][len u32]
//               [nHeight i32, nStatus, nTime, nBits, nNonce, nVersion, nTx,
//               hashHex(64), prevHex(64), ...][checksum u32]
//
// Usage:
//   dilv_utxo_dump dump <chainstate_copy> [<blocks_copy>] [--all] [--list-undo] [--list-path]
//       prints "R\t<txid>\t<n>\t<height>\t<coinbase>\t<value>\t<spk hex>" for
//       every UTXO whose scriptPubKey contains the byte 0xb2 (OP_CSV; with
//       --all, for every UTXO), then one "S\t{json}" summary line. The 0xb2
//       byte filter is sound: an OP_CSV opcode is that byte, so a script
//       without it cannot contain OP_CSV. --list-undo adds "U\t<block hash>"
//       per undo record (the blocks the chainstate applied); --list-path adds
//       "P\t<height>\t<hash>" for the undo-proven path from the tip to genesis.
//       With <blocks_copy>, the summary names the block the chainstate applied
//       at its height (the index entry at that height holding an undo record)
//       and checks every block from it back to genesis has an undo record.
//   dilv_utxo_dump mkdb <new_dir> <height> <spk hex>...
//       TEST FIXTURE: writes a NEW LevelDB holding one UTXO per spk in the
//       exact utxo_set.cpp format, a matching utxo_stats record, and one
//       "undo_" record whose spent
//       coin carries a time-type CSV script: a decoder that admitted undo
//       records would fail to decode it or count it. Refuses to touch an
//       existing directory.
//
// Build (nothing is written in the repo). A chainstate written by a leveldb
// built WITH snappy (Linux builds; some copied datadirs) needs a reader with
// snappy: MSYS2's mingw64 libleveldb has none and reports "corrupted
// compressed block contents". Either build works on the fixture.
//   MSYS2:  g++ -std=c++17 -O2 -I <repo>/depends/leveldb/include -o <scratch>/dilv_utxo_dump.exe
//               scripts/dilv_utxo_dump.cpp -L /mingw64/lib -static -lleveldb
//   WSL:    g++ -std=c++17 -O2 -o <scratch>/dilv_utxo_dump.linux scripts/dilv_utxo_dump.cpp
//               -lleveldb -lsnappy -lpthread
//
// Exit: 0 ok; 2 on any open / iteration / decode failure (never a partial
// result that could read as "0 found").

#include <leveldb/db.h>
#include <leveldb/write_batch.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

static std::string Hex(const unsigned char* p, size_t n, bool reverse) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(2 * n);
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = reverse ? p[n - 1 - i] : p[i];
        s.push_back(d[c >> 4]);
        s.push_back(d[c & 15]);
    }
    return s;
}

static bool Unhex(const std::string& h, std::string& out) {
    if (h.size() % 2) return false;
    out.clear();
    for (size_t i = 0; i < h.size(); i += 2) {
        auto v = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int a = v(h[i]), b = v(h[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back(static_cast<char>((a << 4) | b));
    }
    return true;
}

template <typename T> static T Get(const std::string& s, size_t off) {
    T v;
    std::memcpy(&v, s.data() + off, sizeof(T));
    return v;
}

struct Entry {
    uint32_t height;
    uint8_t coinbase;
    int64_t value;
    std::string spk;
};

// Mirror of CUTXOSet::DeserializeUTXOEntry: >= 17 bytes and an EXACT size match.
static bool DecodeEntry(const std::string& v, Entry& e) {
    if (v.size() < 17) return false;
    e.height = Get<uint32_t>(v, 0);
    e.coinbase = Get<uint8_t>(v, 4);
    e.value = Get<int64_t>(v, 5);
    uint32_t n = Get<uint32_t>(v, 13);
    if (17 + static_cast<size_t>(n) != v.size()) return false;
    e.spk = v.substr(17, n);
    return true;
}

static std::string EncodeEntry(uint32_t height, uint8_t coinbase, int64_t value, const std::string& spk) {
    std::string v;
    v.append(reinterpret_cast<const char*>(&height), 4);
    v.append(reinterpret_cast<const char*>(&coinbase), 1);
    v.append(reinterpret_cast<const char*>(&value), 8);
    uint32_t n = static_cast<uint32_t>(spk.size());
    v.append(reinterpret_cast<const char*>(&n), 4);
    v.append(spk);
    return v;
}

static leveldb::DB* OpenExisting(const std::string& path) {
    leveldb::Options o;
    o.create_if_missing = false;
    o.paranoid_checks = true;
    leveldb::DB* db = nullptr;
    leveldb::Status st = leveldb::DB::Open(o, path, &db);
    if (!st.ok()) {
        std::fprintf(stderr, "open %s failed: %s\n", path.c_str(), st.ToString().c_str());
        return nullptr;
    }
    return db;
}

struct IndexRec {
    int32_t height;
    uint32_t time;
    std::string prevHex;
};

static bool ReadIndex(leveldb::DB* db, const std::string& hashHex, IndexRec& r) {
    std::string v;
    leveldb::ReadOptions ro;
    ro.verify_checksums = true;
    if (!db->Get(ro, "i" + hashHex, &v).ok()) return false;
    if (v.size() < 12) return false;
    if (Get<uint32_t>(v, 0) != 1) return false;
    uint32_t len = Get<uint32_t>(v, 4);
    if (8 + static_cast<size_t>(len) + 4 != v.size() || len < 28 + 128) return false;
    r.height = Get<int32_t>(v, 8);
    r.time = Get<uint32_t>(v, 8 + 8);
    r.prevHex = v.substr(8 + 28 + 64, 64);
    return true;
}

static int Dump(const std::string& cs, const std::string& blocks, bool all, bool list_undo, bool list_path) {
    std::unique_ptr<leveldb::DB> db(OpenExisting(cs));
    if (!db) return 2;
    leveldb::ReadOptions ro;
    ro.verify_checksums = true;
    ro.fill_cache = false;

    uint64_t utxos = 0, b2 = 0, undo = 0, bad = 0, ambiguous = 0, nonu = 0;
    int64_t value_sum_i = 0;
    bool overflow = false;
    std::map<char, uint64_t> other;
    std::unordered_set<std::string> undo_hashes;  // display hex of every "undo_" block hash
    uint32_t min_h = UINT32_MAX, max_h = 0;

    std::unique_ptr<leveldb::Iterator> it(db->NewIterator(ro));
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        std::string k = it->key().ToString();
        if (k.empty() || k[0] != 'u') {
            ++nonu;
            other[k.empty() ? '?' : k[0]]++;
            continue;
        }
        if (k == "utxo_stats") continue;
        std::string v = it->value().ToString();
        if (k.size() == 37 && k.compare(0, 5, "undo_") == 0) {
            // A key in the undo key range. Every one is counted as an undo
            // record; a value that also decodes as an entry is reported as "A"
            // (ambiguous) so the census never drops it silently.
            ++undo;
            undo_hashes.insert(Hex(reinterpret_cast<const unsigned char*>(k.data()) + 5, 32, true));
            if (list_undo)
                std::printf("U\t%s\n", Hex(reinterpret_cast<const unsigned char*>(k.data()) + 5, 32, true).c_str());
            Entry e;
            if (DecodeEntry(v, e)) {
                ++ambiguous;
                std::printf("A\t%s\t%u\t%u\t%u\t%lld\t%s\n",
                            Hex(reinterpret_cast<const unsigned char*>(k.data()) + 1, 32, true).c_str(),
                            Get<uint32_t>(k, 33), e.height, e.coinbase,
                            static_cast<long long>(e.value),
                            Hex(reinterpret_cast<const unsigned char*>(e.spk.data()), e.spk.size(), false).c_str());
            }
            continue;
        }
        if (k.size() != 37) {
            ++bad;
            std::fprintf(stderr, "unexpected 'u' key of size %zu\n", k.size());
            continue;
        }
        Entry e;
        if (!DecodeEntry(v, e)) {
            ++bad;
            std::fprintf(stderr, "undecodable UTXO value (%zu bytes)\n", v.size());
            continue;
        }
        ++utxos;
        if (__builtin_add_overflow(value_sum_i, e.value, &value_sum_i)) overflow = true;
        if (e.height < min_h) min_h = e.height;
        if (e.height > max_h) max_h = e.height;
        bool has_b2 = std::memchr(e.spk.data(), 0xb2, e.spk.size()) != nullptr;
        if (has_b2) ++b2;
        if (has_b2 || all) {
            std::printf("R\t%s\t%u\t%u\t%u\t%lld\t%s\n",
                        Hex(reinterpret_cast<const unsigned char*>(k.data()) + 1, 32, true).c_str(),
                        Get<uint32_t>(k, 33), e.height, e.coinbase, static_cast<long long>(e.value),
                        Hex(reinterpret_cast<const unsigned char*>(e.spk.data()), e.spk.size(), false).c_str());
        }
    }
    if (!it->status().ok()) {
        std::fprintf(stderr, "iterator error: %s\n", it->status().ToString().c_str());
        return 2;
    }
    it.reset();

    std::string sv;
    bool stats = db->Get(ro, "utxo_stats", &sv).ok() && sv.size() >= 20;
    uint64_t s_n = stats ? Get<uint64_t>(sv, 0) : 0;
    uint64_t s_amt = stats ? Get<uint64_t>(sv, 8) : 0;
    uint32_t s_h = stats ? Get<uint32_t>(sv, 16) : 0;
    db.reset();

    std::string other_json;
    for (auto& kv : other) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "%s\"0x%02x\":%llu", other_json.empty() ? "" : ",",
                      static_cast<unsigned>(static_cast<unsigned char>(kv.first)),
                      static_cast<unsigned long long>(kv.second));
        other_json += buf;
    }

    std::string bj = "null";
    if (!blocks.empty()) {
        std::unique_ptr<leveldb::DB> bdb(OpenExisting(blocks));
        if (!bdb) return 2;
        std::string best;
        IndexRec bi{};
        bool have_best = bdb->Get(ro, "bestblock", &best).ok() && best.size() == 64;
        bool have_bi = have_best && ReadIndex(bdb.get(), best, bi);
        // The chainstate stores only a height. WHICH block it applied at that
        // height is proven by its undo records ("undo_" + block hash, written
        // in the same batch as the UTXO changes and deleted on disconnect):
        // find the block-index entries at the chainstate's height, keep the
        // one(s) with an undo record, then walk prev pointers to genesis and
        // require an undo record for every block on the path.
        std::vector<std::string> at_h, at_h_undo;
        uint64_t index_entries = 0;
        {
            std::unique_ptr<leveldb::Iterator> bit(bdb->NewIterator(ro));
            for (bit->Seek("i"); bit->Valid(); bit->Next()) {
                leveldb::Slice k = bit->key();
                if (k.size() == 0 || k[0] != 'i') break;
                if (k.size() != 65) continue;
                std::string v = bit->value().ToString();
                if (v.size() < 12 + 28 || Get<uint32_t>(v, 0) != 1) continue;
                ++index_entries;
                if (stats && Get<int32_t>(v, 8) == static_cast<int32_t>(s_h)) {
                    std::string h = k.ToString().substr(1);
                    at_h.push_back(h);
                    if (undo_hashes.count(h)) at_h_undo.push_back(h);
                }
            }
            if (!bit->status().ok()) {
                std::fprintf(stderr, "blocks iterator error: %s\n", bit->status().ToString().c_str());
                return 2;
            }
        }
        std::string tip_hash;
        uint32_t tip_time = 0;
        long path_len = 0, path_missing_undo = 0;
        bool path_ok = false;
        if (at_h_undo.size() == 1) {
            tip_hash = at_h_undo[0];
            std::string h = tip_hash;
            IndexRec r{};
            int32_t expect = static_cast<int32_t>(s_h);
            bool first = true;
            while (true) {
                if (!ReadIndex(bdb.get(), h, r) || r.height != expect) break;
                if (first) { tip_time = r.time; first = false; }
                ++path_len;
                if (list_path) std::printf("P\t%d\t%s\n", r.height, h.c_str());
                if (!undo_hashes.count(h)) ++path_missing_undo;
                if (r.height == 0) { path_ok = true; break; }
                h = r.prevHex;
                --expect;
            }
        }
        std::string ah, ahu;
        for (auto& x : at_h) ah += (ah.empty() ? "\"" : ",\"") + x + "\"";
        for (auto& x : at_h_undo) ahu += (ahu.empty() ? "\"" : ",\"") + x + "\"";
        char buf[4096];
        std::snprintf(buf, sizeof buf,
                      "{\"bestblock\":\"%s\",\"bestblock_height\":%d,\"bestblock_time\":%u,"
                      "\"index_entries\":%llu,\"index_at_stats_height\":[%s],\"index_at_stats_height_with_undo\":[%s],"
                      "\"tip_hash\":\"%s\",\"tip_time\":%u,\"path_to_genesis_ok\":%s,\"path_len\":%ld,"
                      "\"path_missing_undo\":%ld,\"undo_off_path\":%lld}",
                      have_best ? best.c_str() : "", have_bi ? bi.height : -1, have_bi ? bi.time : 0,
                      static_cast<unsigned long long>(index_entries), ah.c_str(), ahu.c_str(),
                      tip_hash.c_str(), tip_time, path_ok ? "true" : "false", path_len, path_missing_undo,
                      static_cast<long long>(undo) - static_cast<long long>(path_len - path_missing_undo));
        bj = buf;
    }

    std::printf("S\t{\"utxos\":%llu,\"value_sum\":%lld,\"value_sum_overflow\":%s,\"b2_records\":%llu,"
                "\"undo_records\":%llu,\"ambiguous\":%llu,\"bad_records\":%llu,\"non_u_keys\":%llu,"
                "\"non_u_by_prefix\":{%s},\"min_height\":%u,\"max_height\":%u,"
                "\"stats_present\":%s,\"stats_nUTXOs\":%llu,\"stats_total\":%llu,\"stats_height\":%u,"
                "\"blocks\":%s}\n",
                static_cast<unsigned long long>(utxos), static_cast<long long>(value_sum_i),
                overflow ? "true" : "false", static_cast<unsigned long long>(b2),
                static_cast<unsigned long long>(undo), static_cast<unsigned long long>(ambiguous),
                static_cast<unsigned long long>(bad), static_cast<unsigned long long>(nonu),
                other_json.c_str(), utxos ? min_h : 0, max_h, stats ? "true" : "false",
                static_cast<unsigned long long>(s_n), static_cast<unsigned long long>(s_amt), s_h,
                bj.c_str());
    return bad ? 2 : 0;
}

static int MkDb(const std::string& dir, uint32_t height, const std::vector<std::string>& spkhex) {
    leveldb::Options o;
    o.create_if_missing = true;
    o.error_if_exists = true;
    leveldb::DB* raw = nullptr;
    leveldb::Status st = leveldb::DB::Open(o, dir, &raw);
    if (!st.ok()) {
        std::fprintf(stderr, "mkdb %s: %s\n", dir.c_str(), st.ToString().c_str());
        return 2;
    }
    std::unique_ptr<leveldb::DB> db(raw);
    leveldb::WriteBatch b;
    uint64_t n = 0, total = 0;
    for (size_t i = 0; i < spkhex.size(); ++i) {
        std::string spk;
        if (!Unhex(spkhex[i], spk)) {
            std::fprintf(stderr, "bad hex: %s\n", spkhex[i].c_str());
            return 2;
        }
        std::string key(1, 'u');
        for (int j = 0; j < 32; ++j) key.push_back(static_cast<char>(0x10 + i + j));
        uint32_t vout = static_cast<uint32_t>(i);
        key.append(reinterpret_cast<const char*>(&vout), 4);
        int64_t value = 1000 + static_cast<int64_t>(i);
        b.Put(key, EncodeEntry(height - static_cast<uint32_t>(i), 0, value, spk));
        ++n;
        total += static_cast<uint64_t>(value);
    }
    // The trap: an undo record
    // in ApplyBlock's undo layout -- count, then per spent coin txid(32) n(4)
    // nValue(8) spk_len(4) spk height(4) coinbase(1) -- whose spent coin
    // carries a TIME-type CSV script. It is not a UTXO: a decoder that admits
    // it either fails to decode it (bad record, exit 2) or, if it scans raw
    // bytes, counts a second time-type output. Either way the control sees it.
    std::string trap_spk;
    Unhex("0301004000b275" "76a914" "0000000000000000000000000000000000000000" "88ac", trap_spk);
    std::string ukey = "undo_";
    for (int j = 0; j < 32; ++j) ukey.push_back(static_cast<char>(0xa0 + j));
    std::string undo;
    uint32_t cnt = 1, un = 0, uh = height - 5, ul = static_cast<uint32_t>(trap_spk.size());
    int64_t uv = 777;
    undo.append(reinterpret_cast<const char*>(&cnt), 4);
    for (int j = 0; j < 32; ++j) undo.push_back(static_cast<char>(0xc0 + j));
    undo.append(reinterpret_cast<const char*>(&un), 4);
    undo.append(reinterpret_cast<const char*>(&uv), 8);
    undo.append(reinterpret_cast<const char*>(&ul), 4);
    undo.append(trap_spk);
    undo.append(reinterpret_cast<const char*>(&uh), 4);
    undo.push_back('\0');
    b.Put(ukey, undo);
    std::string stats(20, '\0');
    std::memcpy(&stats[0], &n, 8);
    std::memcpy(&stats[8], &total, 8);
    std::memcpy(&stats[16], &height, 4);
    b.Put("utxo_stats", stats);
    leveldb::WriteOptions wo;
    wo.sync = true;
    st = db->Write(wo, &b);
    if (!st.ok()) {
        std::fprintf(stderr, "mkdb write: %s\n", st.ToString().c_str());
        return 2;
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc >= 3 && std::strcmp(argv[1], "dump") == 0) {
        std::string cs = argv[2], blocks;
        bool all = false, list_undo = false, list_path = false;
        for (int i = 3; i < argc; ++i) {
            if (std::strcmp(argv[i], "--all") == 0) all = true;
            else if (std::strcmp(argv[i], "--list-undo") == 0) list_undo = true;
            else if (std::strcmp(argv[i], "--list-path") == 0) list_path = true;
            else blocks = argv[i];
        }
        return Dump(cs, blocks, all, list_undo, list_path);
    }
    if (argc >= 4 && std::strcmp(argv[1], "mkdb") == 0) {
        std::vector<std::string> spks(argv + 4, argv + argc);
        return MkDb(argv[2], static_cast<uint32_t>(std::strtoul(argv[3], nullptr, 10)), spks);
    }
    std::fprintf(stderr, "usage: %s dump <chainstate_copy> [<blocks_copy>] [--all] [--list-undo] [--list-path]\n"
                         "       %s mkdb <new_dir> <height> <spk hex>...\n", argv[0], argv[0]);
    return 2;
}
