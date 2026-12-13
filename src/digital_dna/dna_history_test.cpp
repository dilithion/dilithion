#include "dna_registry_db.h"
#include <leveldb/db.h>
#include <cinttypes>
#include <cstdio>
#include <iostream>
#include <filesystem>
#include <thread>
#include <chrono>

using namespace digital_dna;

static int passed = 0, failed = 0;

#define CHECK(cond, msg) do { \
    if (cond) { std::cout << "  [PASS] " << msg << std::endl; passed++; } \
    else { std::cout << "  [FAIL] " << msg << std::endl; failed++; } \
} while(0)

static std::string hex_of(const std::array<uint8_t, 20>& mik) {
    std::string h;
    for (auto b : mik) { char c[3]; snprintf(c, sizeof(c), "%02x", b); h += c; }
    return h;
}

// Seed `n` history keys for `mik` straight into the store: timestamps 1..n
// (history keys carry a SECOND-resolution timestamp, so n real updates would
// need n seconds), each entry holding IPS base+i so survivors are identifiable.
static bool seed_history(const std::string& path, const std::array<uint8_t, 20>& mik,
                         const DigitalDNA& proto, size_t n, uint64_t base) {
    leveldb::DB* raw = nullptr;
    leveldb::Options opts;
    auto st = leveldb::DB::Open(opts, path, &raw);
    if (!st.ok()) return false;
    for (size_t i = 1; i <= n; ++i) {
        DigitalDNA d = proto;
        d.timing.iterations_per_second = base + i;
        auto ser = d.serialize();
        char ts[17];
        snprintf(ts, sizeof(ts), "%016" PRIx64, static_cast<uint64_t>(i));
        raw->Put(leveldb::WriteOptions(), "dna_hist:" + hex_of(mik) + ":" + ts,
                 std::string(ser.begin(), ser.end()));
    }
    delete raw;
    return true;
}

// Register MIK A, seed n history keys for it and 30 for a second MIK B, drive
// ONE update_identity on A, and require: A's history is EXACTLY the cap (or
// n+1 when below it), holds the newest survivors in order, ends with the
// archived superseded DNA; and B's 30 entries are byte-for-byte unchanged.
static void run_cap_scenario(const char* label, const std::string& path, size_t n) {
    std::cout << "  -- " << label << std::endl;
    const size_t kAll = 100000;
    const size_t cap = IDNARegistry::MAX_HISTORY_PER_MIK;
    std::filesystem::remove_all(path);

    DigitalDNA a;
    a.address.fill(0x21);
    a.mik_identity.fill(0xA1);
    a.registration_height = 100;
    a.registration_time = 1000;
    a.is_valid = true;
    a.timing.iterations_per_second = 1000000;
    std::array<uint8_t, 20> mikB{};
    mikB.fill(0xB2);

    {
        DNARegistryDB db;
        CHECK(db.Open(path), "Open scenario DB");
        CHECK(db.register_identity(a) == IDNARegistry::RegisterResult::SUCCESS, "Register A");
        db.Close();
    }
    CHECK(seed_history(path, a.mik_identity, a, n, 2000000), "Seed A history");
    CHECK(seed_history(path, mikB, a, 30, 9000000), "Seed B history");

    DNARegistryDB db;
    CHECK(db.Open(path), "Reopen over seeded history");
    CHECK(db.get_dna_history(a.mik_identity, kAll).size() == n, "A seeded with exactly n entries");
    const auto bBefore = db.get_dna_history(mikB, kAll);
    CHECK(bBefore.size() == 30, "B seeded with 30 entries");

    DigitalDNA upd = a;
    upd.timing.iterations_per_second = 1050000;  // sub-10%: UPDATED
    upd.registration_height = 500;
    CHECK(db.update_identity(upd) == IDNARegistry::RegisterResult::UPDATED, "Update succeeds");

    const auto hist = db.get_dna_history(a.mik_identity, kAll);
    const size_t keep = (n < cap) ? n : cap - 1;  // survivors of the seeded set
    CHECK(hist.size() == keep + 1, "A history count is exactly " << (keep + 1) << " (got " << hist.size() << ")");
    const size_t expectCount = (n + 1 < cap) ? n + 1 : cap;  // min(n + 1, cap)
    CHECK(hist.size() == expectCount, "A history count is exactly min(n + 1, MAX_HISTORY_PER_MIK) = " << expectCount << " (got " << hist.size() << ")");
    bool suffixOk = hist.size() == keep + 1;
    for (size_t k = 0; suffixOk && k < keep; ++k) {
        const uint64_t want_ts = n - keep + 1 + k;
        suffixOk = hist[k].first == want_ts &&
                   hist[k].second.timing.iterations_per_second == 2000000 + want_ts;
    }
    CHECK(suffixOk, "Survivors are the newest seeded entries, oldest evicted, in order");
    CHECK(!hist.empty() && hist.back().first > n &&
          hist.back().second.timing.iterations_per_second == 1000000,
          "Newest entry is the archived superseded DNA (IPS 1000000)");

    const auto bAfter = db.get_dna_history(mikB, kAll);
    bool bSame = bAfter.size() == bBefore.size();
    for (size_t k = 0; bSame && k < bAfter.size(); ++k) {
        bSame = bAfter[k].first == bBefore[k].first &&
                bAfter[k].second.serialize() == bBefore[k].second.serialize();
    }
    CHECK(bSame, "Second MIK's history is untouched");
    db.Close();
}

int main() {
    std::string dbPath = "./test_dna_hist_db";
    std::filesystem::remove_all(dbPath);

    DNARegistryDB db;
    CHECK(db.Open(dbPath), "Open DB");

    // Create a DNA identity
    DigitalDNA dna1;
    dna1.address.fill(0x01);
    dna1.mik_identity.fill(0xAA);
    dna1.registration_height = 100;
    dna1.registration_time = 1000;
    dna1.is_valid = true;
    dna1.timing.iterations_per_second = 500000;

    // Register
    auto r = db.register_identity(dna1);
    CHECK(r == IDNARegistry::RegisterResult::SUCCESS, "Register identity");

    // History should be empty after initial registration
    auto hist = db.get_dna_history(dna1.mik_identity);
    CHECK(hist.size() == 0, "History empty after register");

    // Update with new DNA (different speed = new hardware)
    std::this_thread::sleep_for(std::chrono::seconds(1));
    DigitalDNA dna2 = dna1;
    dna2.timing.iterations_per_second = 750000;
    dna2.registration_height = 200;
    r = db.update_identity(dna2);
    CHECK(r == IDNARegistry::RegisterResult::DNA_CHANGED,
          "Update 1 succeeds (IPS 500000->750000 is >10% => core dimension changed => DNA_CHANGED)");

    hist = db.get_dna_history(dna1.mik_identity);
    CHECK(hist.size() == 1, "History has 1 entry after first update");
    if (!hist.empty()) {
        CHECK(hist[0].second.timing.iterations_per_second == 500000,
              "Archived DNA has original IPS (500000)");
        CHECK(hist[0].first > 0, "Archived timestamp is nonzero");
    }

    // Update again (another hardware change)
    std::this_thread::sleep_for(std::chrono::seconds(1));
    DigitalDNA dna3 = dna1;
    dna3.timing.iterations_per_second = 1000000;
    dna3.registration_height = 300;
    r = db.update_identity(dna3);
    CHECK(r == IDNARegistry::RegisterResult::DNA_CHANGED,
          "Update 2 succeeds (IPS 750000->1000000 is >10% => DNA_CHANGED)");

    hist = db.get_dna_history(dna1.mik_identity);
    CHECK(hist.size() == 2, "History has 2 entries after second update");
    if (hist.size() >= 2) {
        CHECK(hist[0].second.timing.iterations_per_second == 500000,
              "Archived[0] has IPS 500000 (first version)");
        CHECK(hist[1].second.timing.iterations_per_second == 750000,
              "Archived[1] has IPS 750000 (second version)");
        CHECK(hist[0].first < hist[1].first,
              "History is chronologically ordered");
    }

    // Verify current identity is the latest
    auto current = db.get_identity_by_mik(dna1.mik_identity);
    CHECK(current.has_value(), "Current identity exists");
    if (current) {
        CHECK(current->timing.iterations_per_second == 1000000,
              "Current DNA has latest IPS (1000000)");
    }

    // Check that a different MIK has no history
    std::array<uint8_t, 20> otherMik{};
    otherMik.fill(0xBB);
    auto otherHist = db.get_dna_history(otherMik);
    CHECK(otherHist.empty(), "Unknown MIK has empty history");

    // Test persistence: close and reopen
    db.Close();
    DNARegistryDB db2;
    CHECK(db2.Open(dbPath), "Reopen DB");

    hist = db2.get_dna_history(dna1.mik_identity);
    CHECK(hist.size() == 2, "History survives DB reopen");
    if (hist.size() >= 2) {
        CHECK(hist[0].second.timing.iterations_per_second == 500000,
              "Persisted history[0] correct after reopen");
        CHECK(hist[1].second.timing.iterations_per_second == 750000,
              "Persisted history[1] correct after reopen");
    }

    // CONTROL for the two DNA_CHANGED asserts above: update_identity returns
    // DNA_CHANGED only when core_dimensions_changed() (IPS moves >10%, digital_dna.h).
    // Contract provenance: DNA_CHANGED, core_dimensions_changed() and the 0.9/1.1 IPS
    // ratio were all introduced together in e5ed5acb (2026-03-15, "DNA rotation
    // detection + trust penalties (Phase 5 Sybil Defense)"); the header agrees.
    // UPDATED and DNA_CHANGED have the SAME side effects: both archive the superseded DNA
    // and store the new one; only the return code differs. Archive-on-every-update is
    // DESIGNED (dna_registry_db.cpp update_identity "Archive the previous DNA as history",
    // digital_dna.h doc, introduced 14b779e1), so history.size()==3 below is intended.
    // A sub-10% IPS move (1000000 -> 1050000) must come back UPDATED, so the suite
    // distinguishes the two outcomes rather than accepting either.
    std::this_thread::sleep_for(std::chrono::seconds(1));
    DigitalDNA dna4 = dna1;
    dna4.timing.iterations_per_second = 1050000;
    dna4.registration_height = 400;
    r = db2.update_identity(dna4);
    CHECK(r == IDNARegistry::RegisterResult::UPDATED,
          "Sub-10% IPS update returns UPDATED, not DNA_CHANGED (control)");
    hist = db2.get_dna_history(dna1.mik_identity);
    CHECK(hist.size() == 3, "UPDATED also archives the superseded DNA (history 3)");
    if (hist.size() >= 3) {
        CHECK(hist[2].second.timing.iterations_per_second == 1000000,
              "UPDATED archived entry holds the superseded IPS (1000000)");
    }
    current = db2.get_identity_by_mik(dna1.mik_identity);
    CHECK(current.has_value() && current->timing.iterations_per_second == 1050000,
          "UPDATED stores the new IPS (1050000)");

    // update_identity must honour MAX_HISTORY_PER_MIK like register_identity's
    // overwrite path does (see run_cap_scenario for the method). The count must
    // land EXACTLY on the cap, the survivors must be the newest, and a
    // neighbouring MIK must be untouched, so neither a missing eviction nor an
    // over-eager one (cap-1, delete-all) can pass.
    db2.Close();
    const size_t kCap = IDNARegistry::MAX_HISTORY_PER_MIK;
    run_cap_scenario("below cap by one (99 pre-existing)", dbPath + "_c99", kCap - 1);
    run_cap_scenario("exactly at cap (100 pre-existing)", dbPath + "_c100", kCap);
    run_cap_scenario("over cap (150 pre-existing)", dbPath + "_c150", kCap + 50);
    std::filesystem::remove_all(dbPath + "_c99");
    std::filesystem::remove_all(dbPath + "_c100");
    std::filesystem::remove_all(dbPath + "_c150");

    // Cleanup
    std::filesystem::remove_all(dbPath);

    std::cout << "\n=============================================" << std::endl;
    std::cout << "Results: " << passed << " passed, " << failed << " failed" << std::endl;
    return failed > 0 ? 1 : 0;
}
