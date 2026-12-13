// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license
//
// P1-4 FIX: Write-Ahead Logging for Atomic Chain Reorganizations

#include <consensus/reorg_wal.h>
#include <crypto/sha3.h>
#include <cerrno>
#include <cstdio>
#include <iostream>
#include <cstring>
#include <sys/stat.h>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
    #define NOMINMAX
    #endif
    #include <windows.h>
    #include <direct.h>
    #include <io.h>
    #define mkdir(path, mode) _mkdir(path)
#else
    #include <fcntl.h>
    #include <unistd.h>
#endif

// Static member initialization
constexpr char CReorgWAL::MAGIC[16];
constexpr const char* CReorgWAL::RECORD_FILE_NAME;
constexpr const char* CReorgWAL::TMP_SUFFIX;

namespace {

// The three helpers below are ported from Bitcoin Core v28.0
// (src/util/fs_helpers.cpp): FileCommit (:108-136), DirectoryCommit (:139-147)
// and RenameOver (:249-254), used in the order Core uses them to write a file
// that must survive a crash whole (src/addrdb.cpp SerializeFileDB :51-91):
// write a temp file, FileCommit it, close it, RenameOver the live file.
// Differences, all deliberate: fsync is used where Core prefers fdatasync (the
// record is small and fsync is the stronger call); a failed directory fsync is
// ignored, as in Core; on Windows the rename is MoveFileEx with
// MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH instead of
// std::filesystem::rename, because libstdc++ implements that with _wrename,
// which fails when the destination exists.

// Core FileCommit: flush the stdio buffer, then force the file's bytes to
// stable storage. fflush alone only reaches the OS cache.
bool FileCommit(FILE* file)
{
    if (std::fflush(file) != 0) {
        std::cerr << "[WAL] ERROR: fflush failed: " << std::strerror(errno) << std::endl;
        return false;
    }
#ifdef _WIN32
    const intptr_t h = _get_osfhandle(_fileno(file));
    if (h == -1 || FlushFileBuffers(reinterpret_cast<HANDLE>(h)) == 0) {
        std::cerr << "[WAL] ERROR: FlushFileBuffers failed (GetLastError " << GetLastError() << ")"
                  << std::endl;
        return false;
    }
#elif defined(__APPLE__) && defined(F_FULLFSYNC)
    if (fcntl(fileno(file), F_FULLFSYNC, 0) == -1) {
        std::cerr << "[WAL] ERROR: fcntl F_FULLFSYNC failed: " << std::strerror(errno) << std::endl;
        return false;
    }
#else
    if (fsync(fileno(file)) != 0 && errno != EINVAL) {   // EINVAL: a filesystem without fsync
        std::cerr << "[WAL] ERROR: fsync failed: " << std::strerror(errno) << std::endl;
        return false;
    }
#endif
    return true;
}

// Core DirectoryCommit: make the rename itself durable. A no-op on Windows,
// where MOVEFILE_WRITE_THROUGH does it.
void DirectoryCommit(const std::string& dir)
{
#ifndef _WIN32
    const int fd = ::open(dir.c_str(), O_RDONLY);
    if (fd >= 0) {
        (void)::fsync(fd);
        (void)::close(fd);
    }
#else
    (void)dir;
#endif
}

// Core RenameOver: replace `dest` with `src` in one step.
bool RenameOver(const std::string& src, const std::string& dest)
{
#ifdef _WIN32
    return MoveFileExA(src.c_str(), dest.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
    return std::rename(src.c_str(), dest.c_str()) == 0;
#endif
}

bool PathExists(const std::string& path)
{
    struct stat st;
    return stat(path.c_str(), &st) == 0;
}

}  // namespace

CReorgWAL::CReorgWAL(const std::string& dataDir)
    : m_active(false)
    , m_phase(ReorgPhase::INITIALIZED)
    , m_disconnectedCount(0)
    , m_connectedCount(0)
{
    // MAINNET FIX: Create WAL directory with proper permission handling
    std::string walDir = dataDir + "/wal";

#ifdef _WIN32
    // Windows: Create directory and check return value (CWE-252 fix)
    // Note: Windows mkdir doesn't support mode parameter, but we still check for errors
    if (mkdir(walDir.c_str(), 0) != 0 && errno != EEXIST) {
        std::cerr << "[WAL] WARNING: Failed to create WAL directory: "
                  << walDir << " (" << strerror(errno) << ")" << std::endl;
    }
#else
    // Unix: Try mkdir directly to avoid TOCTOU race (CWE-367 fix)
    // mkdir() is atomic - either creates or fails with EEXIST
    int mkdirResult = mkdir(walDir.c_str(), 0700);
    if (mkdirResult != 0 && errno != EEXIST) {
        std::cerr << "[WAL] WARNING: Failed to create WAL directory: "
                  << walDir << " (" << strerror(errno) << ")" << std::endl;
    } else {
        // Directory created or already exists - check permissions (informational only)
        struct stat dirStat;
        if (stat(walDir.c_str(), &dirStat) == 0) {
            if (!S_ISDIR(dirStat.st_mode)) {
                std::cerr << "[WAL] ERROR: " << walDir << " exists but is not a directory" << std::endl;
            } else if ((dirStat.st_mode & 077) != 0) {
                // Warn if group/others have any permissions
                std::cerr << "[WAL] WARNING: WAL directory has insecure permissions (mode "
                          << std::oct << (dirStat.st_mode & 0777) << std::dec << ")" << std::endl;
                std::cerr << "[WAL] Consider: chmod 700 " << walDir << std::endl;
            }
        }
    }
#endif

    m_walPath = walDir + "/" + RECORD_FILE_NAME;
    m_tmpPath = m_walPath + TMP_SUFFIX;

    // A leftover temp file is the debris of a write that did not finish (WriteWAL
    // stages every write there and replaces the record only after the temp is on
    // stable storage). It is never the record: remove it, and do not refuse
    // because of it. The record, if any, is the file next to it.
    if (PathExists(m_tmpPath)) {
        if (std::remove(m_tmpPath.c_str()) == 0) {
            std::cerr << "[WAL] Removed a leftover temp file from an interrupted record write: "
                      << m_tmpPath << std::endl;
        } else {
            std::cerr << "[WAL] WARNING: Could not remove the leftover temp file " << m_tmpPath
                      << " (" << std::strerror(errno) << "); it is ignored" << std::endl;
        }
    }

    // Check if WAL exists (incomplete reorg from crash)
    if (PathExists(m_walPath)) {
        // WAL exists - read it
        if (ReadWAL()) {
            // Successfully read WAL - incomplete reorg detected
            if (m_phase != ReorgPhase::COMPLETED) {
                std::cerr << "[WAL] *** INCOMPLETE REORG DETECTED ***" << std::endl;
                std::cerr << "[WAL] " << GetIncompleteReorgInfo() << std::endl;
            } else {
                // Reorg was completed but WAL not deleted (crash after reorg, before delete)
                // Safe to delete WAL and continue
                std::cout << "[WAL] Found completed reorg WAL - cleaning up" << std::endl;
                CompleteReorg();
            }
        } else {
            // The file is there but cannot be read. It is KEPT: a record that
            // cannot be read is evidence of an interrupted record write, and a
            // node that deleted it would adopt a best-block pointer a reorg may
            // have left behind the UTXO set, silently. It counts as an incomplete
            // reorg, so startup refuses and asks for -reindex.
            m_unreadableOnDisk = true;
            m_active = true;
            std::cerr << "[WAL] ERROR: The reorg WAL file " << m_walPath << " could not be read "
                      << "(corrupt or truncated). It is KEPT, not deleted. This node refuses to "
                      << "start on it: restart with -reindex to rebuild the database." << std::endl;
        }
    }
}

bool CReorgWAL::DiscardRecordFiles(const std::string& dataDir)
{
    const std::string record = dataDir + "/wal/" + RECORD_FILE_NAME;
    const std::string tmp = record + TMP_SUFFIX;
    bool ok = true;
    for (const std::string* path : {&record, &tmp}) {
        if (PathExists(*path) && std::remove(path->c_str()) != 0 && PathExists(*path)) {
            std::cerr << "[WAL] ERROR: Could not delete " << *path << " ("
                      << std::strerror(errno) << ")" << std::endl;
            ok = false;
        }
    }
    return ok;
}

CReorgWAL::~CReorgWAL() {
    // If active and not completed, this is bad - but we can't do much in destructor
    if (m_active && m_phase != ReorgPhase::COMPLETED) {
        std::cerr << "[WAL] WARNING: Destructor called with active incomplete reorg!" << std::endl;
    }
}

bool CReorgWAL::HasIncompleteReorg() const {
    if (!PathExists(m_walPath)) {
        return false;  // No WAL file
    }

    // A record file that could not be read is an interrupted record write.
    if (m_unreadableOnDisk) {
        return true;
    }

    // WAL exists - check if it's incomplete
    return m_phase != ReorgPhase::COMPLETED && m_phase != ReorgPhase::INITIALIZED;
}

std::string CReorgWAL::GetIncompleteReorgInfo() const {
    if (m_unreadableOnDisk) {
        return "Incomplete reorg record could not be read:\n"
               "  File: " + m_walPath + " (corrupt or truncated; kept, not deleted)\n"
               "\nRECOVERY: Restart with -reindex to rebuild the database.";
    }
    std::string info = "Incomplete reorg detected:\n";
    info += "  Fork point: " + m_forkPointHash.GetHex().substr(0, 16) + "...\n";
    info += "  Current tip: " + m_currentTipHash.GetHex().substr(0, 16) + "...\n";
    info += "  Target tip: " + m_targetTipHash.GetHex().substr(0, 16) + "...\n";
    info += "  Phase: ";

    switch (m_phase) {
        case ReorgPhase::INITIALIZED:
            info += "INITIALIZED (reorg not started)";
            break;
        case ReorgPhase::DISCONNECTING:
            info += "DISCONNECTING (" + std::to_string(m_disconnectedCount) + "/" +
                    std::to_string(m_disconnectHashes.size()) + " blocks)";
            break;
        case ReorgPhase::CONNECTING:
            info += "CONNECTING (" + std::to_string(m_connectedCount) + "/" +
                    std::to_string(m_connectHashes.size()) + " blocks)";
            break;
        case ReorgPhase::COMPLETED:
            info += "COMPLETED";
            break;
    }

    info += "\n\nRECOVERY: Restart with -reindex to rebuild the database.";
    return info;
}

void CReorgWAL::ComputeChecksum(uint8_t* checksum) const {
    // Serialize WAL state for checksum
    std::vector<uint8_t> data;

    // Add phase
    data.push_back(static_cast<uint8_t>(m_phase));

    // Add hashes
    data.insert(data.end(), m_forkPointHash.begin(), m_forkPointHash.end());
    data.insert(data.end(), m_currentTipHash.begin(), m_currentTipHash.end());
    data.insert(data.end(), m_targetTipHash.begin(), m_targetTipHash.end());

    // Add disconnect hashes
    uint32_t disconnectCount = static_cast<uint32_t>(m_disconnectHashes.size());
    data.push_back(disconnectCount & 0xFF);
    data.push_back((disconnectCount >> 8) & 0xFF);
    data.push_back((disconnectCount >> 16) & 0xFF);
    data.push_back((disconnectCount >> 24) & 0xFF);

    for (const auto& hash : m_disconnectHashes) {
        data.insert(data.end(), hash.begin(), hash.end());
    }

    // Add connect hashes
    uint32_t connectCount = static_cast<uint32_t>(m_connectHashes.size());
    data.push_back(connectCount & 0xFF);
    data.push_back((connectCount >> 8) & 0xFF);
    data.push_back((connectCount >> 16) & 0xFF);
    data.push_back((connectCount >> 24) & 0xFF);

    for (const auto& hash : m_connectHashes) {
        data.insert(data.end(), hash.begin(), hash.end());
    }

    // Add progress counters
    data.push_back(m_disconnectedCount & 0xFF);
    data.push_back((m_disconnectedCount >> 8) & 0xFF);
    data.push_back((m_disconnectedCount >> 16) & 0xFF);
    data.push_back((m_disconnectedCount >> 24) & 0xFF);

    data.push_back(m_connectedCount & 0xFF);
    data.push_back((m_connectedCount >> 8) & 0xFF);
    data.push_back((m_connectedCount >> 16) & 0xFF);
    data.push_back((m_connectedCount >> 24) & 0xFF);

    // Compute SHA3-256
    SHA3_256(data.data(), data.size(), checksum);
}

bool CReorgWAL::WriteWAL() {
    // Serialize the whole record first, so a failure to serialize touches
    // nothing, and the file is written in one piece.
    std::vector<uint8_t> buf;
    buf.reserve(16 + 4 + 1 + 3 * 32 + 4 + 4 + 4 + 4 + 32 +
                32 * (m_disconnectHashes.size() + m_connectHashes.size()));
    auto put = [&buf](const void* p, size_t n) {
        const uint8_t* b = static_cast<const uint8_t*>(p);
        buf.insert(buf.end(), b, b + n);
    };
    put(MAGIC, 16);
    put(&VERSION, 4);
    const uint8_t phase = static_cast<uint8_t>(m_phase);
    put(&phase, 1);
    put(m_forkPointHash.begin(), 32);
    put(m_currentTipHash.begin(), 32);
    put(m_targetTipHash.begin(), 32);
    const uint32_t disconnectCount = static_cast<uint32_t>(m_disconnectHashes.size());
    put(&disconnectCount, 4);
    for (const auto& hash : m_disconnectHashes) put(hash.begin(), 32);
    const uint32_t connectCount = static_cast<uint32_t>(m_connectHashes.size());
    put(&connectCount, 4);
    for (const auto& hash : m_connectHashes) put(hash.begin(), 32);
    put(&m_disconnectedCount, 4);
    put(&m_connectedCount, 4);
    uint8_t checksum[32];
    ComputeChecksum(checksum);
    put(checksum, 32);

    // ATOMIC REPLACE (Bitcoin Core's SerializeFileDB order). The live record is
    // never opened for writing: the bytes go to a temp file next to it, are
    // committed to stable storage, and then replace the record in one step. A
    // crash at any point leaves the previous record or the new one, whole,
    // plus at worst a temp file that the next start removes. (This used to
    // truncate the record and rewrite it in place; a crash in that window left
    // a file the constructor then deleted, and the node adopted a torn disk.)
    FILE* f = std::fopen(m_tmpPath.c_str(), "wb");
    if (f == nullptr) {
        std::cerr << "[WAL] ERROR: Cannot create the temp WAL file " << m_tmpPath << " ("
                  << std::strerror(errno) << "); the previous record, if any, is unchanged"
                  << std::endl;
        return false;
    }
    const bool written = std::fwrite(buf.data(), 1, buf.size(), f) == buf.size();
    const bool committed = written && FileCommit(f);
    const bool closed = std::fclose(f) == 0;
    if (!written || !committed || !closed) {
        std::cerr << "[WAL] ERROR: Failed to write the temp WAL file " << m_tmpPath
                  << "; the previous record, if any, is unchanged" << std::endl;
        std::remove(m_tmpPath.c_str());
        return false;
    }
    if (!RenameOver(m_tmpPath, m_walPath)) {
        std::cerr << "[WAL] ERROR: Cannot move the temp WAL file over " << m_walPath
                  << "; the previous record, if any, is unchanged" << std::endl;
        std::remove(m_tmpPath.c_str());
        return false;
    }
    const size_t slash = m_walPath.find_last_of("/\\");
    DirectoryCommit(slash == std::string::npos ? std::string(".") : m_walPath.substr(0, slash));
    return true;
}

bool CReorgWAL::ReadWAL() {
    std::ifstream file(m_walPath, std::ios::binary);
    if (!file.is_open()) {
        return false;
    }

    // The file's size bounds every count in it: a corrupt count must not ask for
    // gigabytes at startup, and a short file must not be read past its end.
    file.seekg(0, std::ios::end);
    const std::streamoff fileSize = file.tellg();
    file.seekg(0, std::ios::beg);
    constexpr std::streamoff HEADER = 16 + 4 + 1 + 3 * 32 + 4;        // magic .. disconnect count
    constexpr std::streamoff MIN_SIZE = HEADER + 4 + 4 + 4 + 32;      // + connect count, counters, checksum
    if (!file || fileSize < MIN_SIZE) {
        std::cerr << "[WAL] ERROR: WAL file is too short (" << fileSize << " bytes)" << std::endl;
        return false;
    }

    // Read and verify magic
    char magic[16] = {0};
    file.read(magic, 16);
    if (std::memcmp(magic, MAGIC, 16) != 0) {
        std::cerr << "[WAL] ERROR: Invalid WAL magic" << std::endl;
        return false;
    }

    // Read and verify version
    uint32_t version = 0;
    file.read(reinterpret_cast<char*>(&version), 4);
    if (version != VERSION) {
        std::cerr << "[WAL] ERROR: Unsupported WAL version: " << version << std::endl;
        return false;
    }

    // Read phase
    uint8_t phase = 0;
    file.read(reinterpret_cast<char*>(&phase), 1);
    if (phase > static_cast<uint8_t>(ReorgPhase::COMPLETED)) {
        std::cerr << "[WAL] ERROR: Invalid WAL phase: " << static_cast<unsigned>(phase) << std::endl;
        return false;
    }
    m_phase = static_cast<ReorgPhase>(phase);

    // Read hashes
    file.read(reinterpret_cast<char*>(m_forkPointHash.begin()), 32);
    file.read(reinterpret_cast<char*>(m_currentTipHash.begin()), 32);
    file.read(reinterpret_cast<char*>(m_targetTipHash.begin()), 32);

    // Read disconnect hashes. The remaining bytes must hold the hashes, the
    // connect count, the counters and the checksum.
    uint32_t disconnectCount = 0;
    file.read(reinterpret_cast<char*>(&disconnectCount), 4);
    if (!file || static_cast<std::streamoff>(disconnectCount) * 32 > fileSize - HEADER - (4 + 4 + 4 + 32)) {
        std::cerr << "[WAL] ERROR: WAL disconnect count " << disconnectCount
                  << " does not fit the file" << std::endl;
        return false;
    }
    m_disconnectHashes.clear();
    m_disconnectHashes.resize(disconnectCount);
    for (uint32_t i = 0; i < disconnectCount; i++) {
        file.read(reinterpret_cast<char*>(m_disconnectHashes[i].begin()), 32);
    }

    // Read connect hashes
    uint32_t connectCount = 0;
    file.read(reinterpret_cast<char*>(&connectCount), 4);
    const std::streamoff consumed = HEADER + static_cast<std::streamoff>(disconnectCount) * 32 + 4;
    if (!file || static_cast<std::streamoff>(connectCount) * 32 > fileSize - consumed - (4 + 4 + 32)) {
        std::cerr << "[WAL] ERROR: WAL connect count " << connectCount
                  << " does not fit the file" << std::endl;
        return false;
    }
    m_connectHashes.clear();
    m_connectHashes.resize(connectCount);
    for (uint32_t i = 0; i < connectCount; i++) {
        file.read(reinterpret_cast<char*>(m_connectHashes[i].begin()), 32);
    }

    // Read progress counters
    file.read(reinterpret_cast<char*>(&m_disconnectedCount), 4);
    file.read(reinterpret_cast<char*>(&m_connectedCount), 4);

    // Read and verify checksum
    uint8_t storedChecksum[32];
    file.read(reinterpret_cast<char*>(storedChecksum), 32);
    if (!file) {
        std::cerr << "[WAL] ERROR: WAL file ends early" << std::endl;
        return false;
    }

    uint8_t computedChecksum[32];
    ComputeChecksum(computedChecksum);

    if (std::memcmp(storedChecksum, computedChecksum, 32) != 0) {
        std::cerr << "[WAL] ERROR: WAL checksum mismatch - file corrupted" << std::endl;
        return false;
    }

    file.close();

    // Mark as active if not completed
    m_active = (m_phase != ReorgPhase::COMPLETED);

    return true;
}

bool CReorgWAL::BeginReorg(const uint256& forkPoint,
                           const uint256& currentTip,
                           const uint256& targetTip,
                           const std::vector<uint256>& disconnectBlocks,
                           const std::vector<uint256>& connectBlocks) {
    if (m_active) {
        std::cerr << "[WAL] ERROR: Cannot begin reorg - another reorg is already in progress" << std::endl;
        return false;
    }

    // Initialize state
    m_forkPointHash = forkPoint;
    m_currentTipHash = currentTip;
    m_targetTipHash = targetTip;
    m_disconnectHashes = disconnectBlocks;
    m_connectHashes = connectBlocks;
    m_phase = ReorgPhase::INITIALIZED;
    m_disconnectedCount = 0;
    m_connectedCount = 0;
    m_active = true;

    std::cout << "[WAL] Beginning reorg: disconnect " << disconnectBlocks.size()
              << " blocks, connect " << connectBlocks.size() << " blocks" << std::endl;

    return WriteWAL();
}

bool CReorgWAL::EnterDisconnectPhase() {
    if (!m_active) {
        std::cerr << "[WAL] ERROR: Cannot enter disconnect phase - no active reorg" << std::endl;
        return false;
    }

    // A write that fails leaves the previous record on disk (WriteWAL replaces
    // the record atomically), so the in-memory state goes back to match it: the
    // phase the object reports is always the phase a restart would read.
    const ReorgPhase prevPhase = m_phase;
    const uint32_t prevCount = m_disconnectedCount;
    m_phase = ReorgPhase::DISCONNECTING;
    m_disconnectedCount = 0;

    if (WriteWAL()) return true;
    m_phase = prevPhase;
    m_disconnectedCount = prevCount;
    return false;
}

bool CReorgWAL::UpdateDisconnectProgress(uint32_t count) {
    if (!m_active || m_phase != ReorgPhase::DISCONNECTING) {
        return false;
    }

    const uint32_t prevCount = m_disconnectedCount;
    m_disconnectedCount = count;
    if (WriteWAL()) return true;
    m_disconnectedCount = prevCount;
    return false;
}

bool CReorgWAL::Retarget(const uint256& targetTip, const std::vector<uint256>& connectBlocks) {
    if (!m_active) {
        std::cerr << "[WAL] ERROR: Cannot retarget - no active reorg" << std::endl;
        return false;
    }

    // A failed write leaves the previous record on disk; the in-memory plan
    // goes back to it (see EnterDisconnectPhase).
    const uint256 prevCurrent = m_currentTipHash;
    const uint256 prevTarget = m_targetTipHash;
    const std::vector<uint256> prevDisconnect = m_disconnectHashes;
    const std::vector<uint256> prevConnect = m_connectHashes;
    const ReorgPhase prevPhase = m_phase;
    const uint32_t prevDisconnected = m_disconnectedCount;
    const uint32_t prevConnected = m_connectedCount;

    // The chain is at the fork point, so nothing is left to disconnect.
    m_currentTipHash = m_forkPointHash;
    m_targetTipHash = targetTip;
    m_disconnectHashes.clear();
    m_connectHashes = connectBlocks;
    m_phase = ReorgPhase::DISCONNECTING;
    m_disconnectedCount = 0;
    m_connectedCount = 0;

    if (WriteWAL()) return true;
    m_currentTipHash = prevCurrent;
    m_targetTipHash = prevTarget;
    m_disconnectHashes = prevDisconnect;
    m_connectHashes = prevConnect;
    m_phase = prevPhase;
    m_disconnectedCount = prevDisconnected;
    m_connectedCount = prevConnected;
    return false;
}

bool CReorgWAL::EnterConnectPhase() {
    if (!m_active) {
        std::cerr << "[WAL] ERROR: Cannot enter connect phase - no active reorg" << std::endl;
        return false;
    }

    const ReorgPhase prevPhase = m_phase;
    const uint32_t prevConnected = m_connectedCount;
    m_phase = ReorgPhase::CONNECTING;
    m_connectedCount = 0;

    if (WriteWAL()) return true;
    m_phase = prevPhase;
    m_connectedCount = prevConnected;
    return false;
}

bool CReorgWAL::UpdateConnectProgress(uint32_t count) {
    if (!m_active || m_phase != ReorgPhase::CONNECTING) {
        return false;
    }

    const uint32_t prevConnected = m_connectedCount;
    m_connectedCount = count;
    if (WriteWAL()) return true;
    m_connectedCount = prevConnected;
    return false;
}

bool CReorgWAL::CompleteReorg() {
    // Delete WAL file
    if (std::remove(m_walPath.c_str()) != 0) {
        // File might not exist - that's OK
        struct stat buffer;
        if (stat(m_walPath.c_str(), &buffer) == 0) {
            std::cerr << "[WAL] WARNING: Failed to delete WAL file: " << m_walPath << std::endl;
        }
    }

    m_active = false;
    m_phase = ReorgPhase::COMPLETED;
    m_disconnectHashes.clear();
    m_connectHashes.clear();
    m_disconnectedCount = 0;
    m_connectedCount = 0;

    std::cout << "[WAL] Reorg completed successfully - WAL deleted" << std::endl;
    return true;
}

bool CReorgWAL::AbortReorg() {
    // Same as CompleteReorg - delete WAL
    // The in-memory rollback should have restored the original state
    std::cout << "[WAL] Reorg aborted - deleting WAL" << std::endl;
    return CompleteReorg();
}
