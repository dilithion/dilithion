// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * LOG SIZE ACCOUNTING LOCK.
 *
 * CLogger::WriteToFile() keeps a running byte count (m_currentLogSize) that
 * decides when debug.log rotates at 10 MB. A record that ends in '\n' is
 * written with that newline stripped and std::endl appended, so it occupies
 * exactly line.size() + 1 bytes. The count used message.size() + 1, one byte
 * more than was written for every newline-terminated record, so rotation
 * fired early.
 *
 * OBSERVABLE. The count is private, so this drives the public Log() and
 * watches WHEN rotation happens. The file is pre-sized to leave room for
 * exactly N records (the per-record size is measured, not assumed), then N
 * records are logged. Exact accounting: no rotation after N records, rotation
 * on record N+1. Over-counting: rotation before record N.
 */

#include <boost/test/unit_test.hpp>
#include <util/logging.h>

#include <filesystem>
#include <fstream>
#include <string>

namespace fs = std::filesystem;

namespace {

constexpr uintmax_t LOG_ROTATE_AT = 10 * 1024 * 1024;  // mirrors RotateLogIfNeeded

struct LogRig {
    fs::path dir;
    fs::path logfile;
    LogRig() {
        dir = fs::current_path() / "logging_size_tests_dir";
        std::error_code ec;
        fs::remove_all(dir, ec);
        fs::create_directories(dir);
        logfile = dir / "debug.log";
        CLogger::GetInstance().Shutdown();
        CLoggingConfig::GetInstance().SetConsoleLogging(false);
    }
    ~LogRig() {
        CLogger::GetInstance().Shutdown();
        CLoggingConfig::GetInstance().SetLogFile("");
        CLoggingConfig::GetInstance().SetConsoleLogging(true);
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    void Open(uintmax_t presize) {
        std::error_code ec;
        fs::remove(logfile, ec);
        fs::remove(fs::path(logfile.string() + ".1"), ec);
        if (presize > 0) {
            std::ofstream pad(logfile, std::ios::binary);
            std::string chunk(1024 * 1024, 'p');
            uintmax_t left = presize;
            while (left > 0) {
                size_t n = left > chunk.size() ? chunk.size() : static_cast<size_t>(left);
                pad.write(chunk.data(), static_cast<std::streamsize>(n));
                left -= n;
            }
        }
        CLoggingConfig::GetInstance().SetLogFile(logfile.string());
        BOOST_REQUIRE(CLogger::GetInstance().Initialize(dir.string()));
    }
    void Close() { CLogger::GetInstance().Shutdown(); }
    bool Rotated() const { return fs::exists(fs::path(logfile.string() + ".1")); }
};

void LogRecord(const std::string& msg) {
    CLogger::GetInstance().Log(LogCategory::NET, LogLevel::LVL_INFO, msg);
}

// Bytes one record of `msg` adds to the file, measured over several records.
uintmax_t MeasureRecord(LogRig& rig, const std::string& msg) {
    rig.Open(0);
    LogRecord(msg);
    rig.Close();
    uintmax_t one = fs::file_size(rig.logfile);
    rig.Open(0);
    for (int i = 0; i < 4; i++) LogRecord(msg);
    rig.Close();
    uintmax_t four = fs::file_size(rig.logfile);
    BOOST_REQUIRE_EQUAL(four, one * 4);  // fixed-width records, or the calibration is void
    return one;
}

}  // namespace

// Drives one message shape through the boundary: N records fit exactly without
// rotating (and leave the file at the limit), the next record rotates. N must
// exceed the record size, or N bytes of count error cannot reach a record boundary.
void CheckBoundary(const std::string& msg) {
    LogRig rig;
    const uintmax_t rec = MeasureRecord(rig, msg);
    BOOST_REQUIRE(rec > 8);
    const int N = 500;
    BOOST_REQUIRE(static_cast<uintmax_t>(N) > rec);
    rig.Open(LOG_ROTATE_AT - static_cast<uintmax_t>(N) * rec);
    for (int i = 0; i < N; i++) LogRecord(msg);
    BOOST_CHECK_MESSAGE(!rig.Rotated(),
        "rotation fired before the file reached its limit: the byte count over-counts");
    LogRecord(msg);  // the file is now exactly full: this record must rotate first
    rig.Close();
    BOOST_CHECK_MESSAGE(rig.Rotated(),
        "no rotation once the file reached its limit: the byte count under-counts");
}

BOOST_AUTO_TEST_SUITE(logging_size_tests)

// The writer strips one trailing '\n' and appends its own end-of-line, so both
// shapes occupy line.size() + EOL bytes (EOL is 2 on Windows, where the text-mode
// stream writes CRLF, and 1 elsewhere). The count must match that on every
// platform: on Linux the old count over-counted newline-terminated records; on
// Windows it under-counted unterminated ones.
BOOST_AUTO_TEST_CASE(newline_terminated_records_are_counted_exactly) {
    CheckBoundary("size accounting probe\n");
}

BOOST_AUTO_TEST_CASE(unterminated_records_are_counted_exactly) {
    CheckBoundary("size accounting probe");
}

BOOST_AUTO_TEST_SUITE_END()
