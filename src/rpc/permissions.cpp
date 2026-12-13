// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <rpc/permissions.h>
#include <rpc/auth.h>  // CVE-2026-RPC-KDF: PBKDF2-HMAC-SHA3-256 (100k iters)
#include <crypto/hmac_sha3.h>
#include <fstream>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <cstring>
#include <random>
#include <cctype>   // C-15: std::tolower in IsKnownDefaultCredential
#include <utility>  // C-15: std::pair in the published-default table

// ============================================================================
// Constructor & Initialization
// ============================================================================

CRPCPermissions::CRPCPermissions()
    : m_legacyMode(false)
{
    InitializeMethodPermissions();
}

void CRPCPermissions::InitializeMethodPermissions() {
    // ========================================================================
    // Blockchain Read Methods (READ_BLOCKCHAIN = 0x0001)
    // ========================================================================

    uint32_t readBlockchain = static_cast<uint32_t>(RPCPermission::READ_BLOCKCHAIN);

    m_methodPermissions["getblockcount"]      = readBlockchain;
    m_methodPermissions["getblock"]           = readBlockchain;
    m_methodPermissions["getblockhash"]       = readBlockchain;
    m_methodPermissions["getbestblockhash"]   = readBlockchain;
    m_methodPermissions["getblockchaininfo"]  = readBlockchain;
    m_methodPermissions["getchaintips"]       = readBlockchain;
    m_methodPermissions["gettxout"]           = readBlockchain;
    m_methodPermissions["getrawtransaction"]  = readBlockchain;
    m_methodPermissions["decoderawtransaction"] = readBlockchain;
    m_methodPermissions["getnetworkinfo"]     = readBlockchain;
    // RPC-server health counters (read-only; no wallet/admin data).
    m_methodPermissions["getrpcinfo"]         = readBlockchain;
    m_methodPermissions["getpeerinfo"]        = readBlockchain;
    // T1.B-2 (testmempoolaccept BC v28.0 port): read-only-equivalent. Does NOT
    // mutate mempool (CTxMemPool::TestAccept is const + lock-protected). PR #39
    // lesson: missing a permission entry is a HIGH-severity DoS surface --
    // explicitly admit testmempoolaccept here so unknown-method fallback never
    // applies.
    m_methodPermissions["testmempoolaccept"]  = readBlockchain;
    // Phase 9 PR9.3: --usenewpeerman burn-in telemetry (read-only).
    m_methodPermissions["getsyncstatus"]      = readBlockchain;
    m_methodPermissions["getblockdownloadstats"] = readBlockchain;

    // ========================================================================
    // Wallet Read Methods (READ_WALLET = 0x0002)
    // ========================================================================

    uint32_t readWallet = static_cast<uint32_t>(RPCPermission::READ_WALLET);

    m_methodPermissions["getbalance"]         = readWallet;
    m_methodPermissions["getaddresses"]       = readWallet;
    m_methodPermissions["listunspent"]        = readWallet;
    m_methodPermissions["gettransaction"]     = readWallet;
    m_methodPermissions["listtransactions"]   = readWallet;
    m_methodPermissions["gethdwalletinfo"]    = readWallet;
    m_methodPermissions["listhdaddresses"]    = readWallet;
    m_methodPermissions["rescanwallet"]       = readWallet;

    // ========================================================================
    // Mempool Read Methods (READ_MEMPOOL = 0x0004)
    // ========================================================================

    uint32_t readMempool = static_cast<uint32_t>(RPCPermission::READ_MEMPOOL);

    m_methodPermissions["getmempoolinfo"]     = readMempool;
    m_methodPermissions["getrawmempool"]      = readMempool;

    // ========================================================================
    // Mining Read Methods (READ_MINING = 0x0008)
    // ========================================================================

    uint32_t readMining = static_cast<uint32_t>(RPCPermission::READ_MINING);

    m_methodPermissions["getmininginfo"]      = readMining;

    // C-15 (2026-08-17): getmikattestation was NEVER in this map, so the
    // fail-closed default at GetMethodPermissionsUnlocked handed it
    // ROLE_ADMIN. Miner MIK registration calls it on the seeds, so the ONLY
    // credential that could satisfy it was a full-admin one. The known-default
    // credential is mapped to a least-privilege role; mapping this method to
    // READ_MINING makes a least-privilege attestation identity possible. It
    // stays AUTHENTICATED (not required=0) so the endpoint keeps a
    // per-credential handle on its traffic.
    m_methodPermissions["getmikattestation"]  = readMining;

    // C-16 (2026-08-19): PUBLIC-EXPLORER READS.
    //
    // The C-15 demotion affected the block explorer. These four methods were
    // never in this map, so GetMethodPermissionsUnlocked's fail-closed
    // default made them ROLE_ADMIN — correct as a default, wrong for harmless
    // public reads. The explorer batches getconnectioncount alongside
    // getblockchaininfo/getnetworkinfo (explorer/api/nodes.php), so the
    // node-status, holders, supply and stats surface needs these mapped.
    //
    // Every one of these returns data the explorer PUBLISHES ON A PUBLIC
    // WEBSITE (connection count, holder totals, miner distribution, the rich
    // list), so granting them to a public-service credential discloses
    // nothing new. Verified against live responses before mapping.
    //
    // The state-changing and wallet-scoped unmapped methods
    // (setminingaddress, setminingthreads, consolidateutxos, getwalletinfo,
    // getminingaddress, estimatesendfee) are DELIBERATELY left unmapped and
    // therefore admin-only.
    m_methodPermissions["getconnectioncount"] = readBlockchain;
    m_methodPermissions["getholdercount"]     = readBlockchain;
    m_methodPermissions["gettopholders"]      = readBlockchain;
    m_methodPermissions["getmikdistribution"] = readMining;

    // ========================================================================
    // Wallet Write Methods (WRITE_WALLET = 0x0010)
    // ========================================================================

    uint32_t writeWallet = static_cast<uint32_t>(RPCPermission::WRITE_WALLET);

    m_methodPermissions["getnewaddress"]      = writeWallet;
    m_methodPermissions["sendtoaddress"]      = writeWallet;
    m_methodPermissions["signrawtransaction"] = writeWallet;
    m_methodPermissions["createhdwallet"]     = writeWallet;
    m_methodPermissions["clearwallettxs"]     = writeWallet;
    m_methodPermissions["restorehdwallet"]    = writeWallet;

    // ========================================================================
    // Mempool Write Methods (WRITE_MEMPOOL = 0x0020)
    // ========================================================================

    uint32_t writeMempool = static_cast<uint32_t>(RPCPermission::WRITE_MEMPOOL);

    m_methodPermissions["sendrawtransaction"] = writeMempool;

    // ========================================================================
    // Mining Control Methods (CONTROL_MINING = 0x0040)
    // ========================================================================

    uint32_t controlMining = static_cast<uint32_t>(RPCPermission::CONTROL_MINING);

    m_methodPermissions["startmining"]        = controlMining;
    m_methodPermissions["stopmining"]         = controlMining;
    m_methodPermissions["generatetoaddress"]  = controlMining;

    // ========================================================================
    // Network Control Methods (CONTROL_NETWORK = 0x0080)
    // ========================================================================

    uint32_t controlNetwork = static_cast<uint32_t>(RPCPermission::CONTROL_NETWORK);

    m_methodPermissions["addnode"]            = controlNetwork;

    // ========================================================================
    // Admin Wallet Methods (ADMIN_WALLET = 0x0100)
    // ========================================================================

    uint32_t adminWallet = static_cast<uint32_t>(RPCPermission::ADMIN_WALLET);

    m_methodPermissions["encryptwallet"]      = adminWallet;
    m_methodPermissions["walletpassphrase"]   = adminWallet;
    m_methodPermissions["walletlock"]         = adminWallet;
    m_methodPermissions["walletpassphrasechange"] = adminWallet;
    m_methodPermissions["exportmnemonic"]     = adminWallet;
    m_methodPermissions["dumpprivkey"]        = adminWallet;
    m_methodPermissions["importprivkey"]      = adminWallet;

    // ========================================================================
    // Admin Server Methods (ADMIN_SERVER = 0x0200)
    // ========================================================================

    uint32_t adminServer = static_cast<uint32_t>(RPCPermission::ADMIN_SERVER);

    m_methodPermissions["stop"]               = adminServer;
    // v4.0.19: forcerebuild writes auto_rebuild marker and shuts down. Treated
    // as an admin-server operation alongside `stop` because it triggers shutdown.
    m_methodPermissions["forcerebuild"]       = adminServer;
    // PR-MP-FIX (red-team Finding #3): savemempool triggers a synchronous
    // mempool snapshot + disk write while serializing all other RPC traffic
    // on m_handlersMutex. On --public-api seed nodes (NYC binds 0.0.0.0) a
    // remote read-only client could otherwise spam this RPC and DoS the
    // node. Authentication is not authorization -- restrict to admin tier
    // explicitly. Matches Bitcoin Core v28.0's permission requirement for
    // savemempool.
    m_methodPermissions["savemempool"]        = adminServer;

    // ========================================================================
    // Public Methods (no permission required) — must be EXPLICITLY mapped
    // ========================================================================
    // CVE-2026-RPC-PERMDEFAULT (H-A1): unknown methods now default to
    // ROLE_ADMIN at the getter level (not just in CheckMethodPermission).
    // Any method that should remain genuinely public MUST be added here
    // with required=0. Previously "help" relied on the unknown-method
    // sentinel; that sentinel is now fail-closed.
    m_methodPermissions["help"] = 0;

    std::cout << "[RPC-PERMISSIONS] Initialized method permission map: "
              << m_methodPermissions.size() << " methods configured" << std::endl;
}

// ============================================================================
// Configuration Loading
// ============================================================================

bool CRPCPermissions::LoadFromFile(const std::string& configPath) {
    std::lock_guard<std::mutex> lock(m_mutex);

    m_configPath = configPath;

    // Check if file exists
    std::ifstream file(configPath);
    if (!file.good()) {
        std::cout << "[RPC-PERMISSIONS] Config file not found: " << configPath
                  << " - falling back to legacy mode" << std::endl;
        return false;  // Caller will initialize legacy mode
    }

    // Read entire file
    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string json = buffer.str();
    file.close();

    // Parse JSON configuration
    if (!ParseJSONConfig(json)) {
        std::cerr << "[RPC-PERMISSIONS] ERROR: Failed to parse config file: "
                  << configPath << std::endl;
        return false;
    }

    m_legacyMode = false;
    std::cout << "[RPC-PERMISSIONS] Loaded " << m_users.size()
              << " users from " << configPath << std::endl;

    return true;
}

bool CRPCPermissions::ParseJSONConfig(const std::string& json) {
    // SIMPLIFIED JSON PARSER
    //
    // For production: Use jsoncpp or nlohmann::json library
    // This implementation handles basic parsing for demonstration
    //
    // Expected format:
    // {
    //   "version": 1,
    //   "users": {
    //     "username": {
    //       "password_hash": "hex_string",
    //       "salt": "hex_string",
    //       "role": "admin|wallet|readonly"
    //     }
    //   }
    // }

    // Find "users" section
    size_t usersPos = json.find("\"users\"");
    if (usersPos == std::string::npos) {
        std::cerr << "[RPC-PERMISSIONS] ERROR: Missing 'users' section in config" << std::endl;
        return false;
    }

    // Find opening brace of users object
    size_t usersObjStart = json.find('{', usersPos);
    if (usersObjStart == std::string::npos) {
        std::cerr << "[RPC-PERMISSIONS] ERROR: Malformed 'users' section" << std::endl;
        return false;
    }

    // Find matching closing brace (simplified - doesn't handle nested objects)
    size_t usersObjEnd = json.find('}', usersObjStart + 1);
    if (usersObjEnd == std::string::npos) {
        std::cerr << "[RPC-PERMISSIONS] ERROR: Malformed 'users' section (missing closing brace)" << std::endl;
        return false;
    }

    // Extract users section
    std::string usersSection = json.substr(usersObjStart + 1, usersObjEnd - usersObjStart - 1);

    // Parse each user entry (simplified parser)
    // For production: Use proper JSON library

    // Helper lambda to parse hex string
    auto hexToBytes = [](const std::string& hex) -> std::vector<uint8_t> {
        std::vector<uint8_t> bytes;
        bytes.reserve(hex.length() / 2);

        for (size_t i = 0; i + 1 < hex.length(); i += 2) {
            std::string byteStr = hex.substr(i, 2);
            uint8_t byte = static_cast<uint8_t>(std::strtol(byteStr.c_str(), nullptr, 16));  // amount-guard: not-an-amount: one hex byte of a stored key hash, never a coin amount
            bytes.push_back(byte);
        }

        return bytes;
    };

    // Helper lambda to extract JSON string value
    auto extractStringValue = [](const std::string& json, const std::string& key) -> std::string {
        std::string keyPattern = "\"" + key + "\"";
        size_t keyPos = json.find(keyPattern);
        if (keyPos == std::string::npos) return "";

        size_t colonPos = json.find(':', keyPos);
        if (colonPos == std::string::npos) return "";

        size_t valueStart = json.find('"', colonPos);
        if (valueStart == std::string::npos) return "";

        size_t valueEnd = json.find('"', valueStart + 1);
        if (valueEnd == std::string::npos) return "";

        return json.substr(valueStart + 1, valueEnd - valueStart - 1);
    };

    // Simplified parsing: Extract username entries
    // For production implementation, use jsoncpp

    // JSON permissions file parsing is not yet implemented.
    // Return false so callers know the file was NOT loaded and will
    // fall back to legacy single-user authentication mode.
    std::cerr << "[RPC-PERMISSIONS] WARNING: JSON permissions file parsing not implemented. "
              << "Using legacy single-user authentication mode." << std::endl;

    return false;
}

// C-15 (2026-08-17): published-default credential detector. See the header for
// why matching is loose rather than exact.
bool CRPCPermissions::IsKnownDefaultCredential(const std::string& username,
                                               const std::string& password) {
    auto normalise = [](const std::string& s) {
        const char* kWs = " \t\r\n";
        const size_t b = s.find_first_not_of(kWs);
        if (b == std::string::npos) return std::string();
        const size_t e = s.find_last_not_of(kWs);
        std::string out = s.substr(b, e - b + 1);
        for (char& c : out) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return out;
    };

    const std::string u = normalise(username);
    const std::string p = normalise(password);

    // Every pair here is one we have PUBLISHED ourselves, in the public repo
    // or in a shipped release archive. Add to this list, never remove:
    //   rpc/rpc                  — public repo (miner dashboard, attestation
    //                              client, explorer PHP, bootstrap scripts,
    //                              docs).
    //   dilithion/dilithion123   — shipped testnet release README, printed
    //                              directly above the seed IP list.
    static const std::vector<std::pair<std::string, std::string>> kPublished = {
        {"rpc", "rpc"},
        {"dilithion", "dilithion123"},
    };

    for (const auto& kv : kPublished) {
        if (u == kv.first && p == kv.second) {
            return true;
        }
    }

    // Shape-based backstop, independent of the list above. A password that IS
    // the username, or one of these throwaways, is not a secret regardless of
    // whether we happened to publish it. Keyed on the PASSWORD only, so a
    // sensible username with a junk password is still caught.
    if (!p.empty() && (p == u || p == "password" || p == "changeme" ||
                       p == "admin" || p == "test" || p == "default")) {
        return true;
    }

    return false;
}

// C-15 part 2: see the header. Registers a permanently least-privileged
// identity ALONGSIDE the configured admin user, so credential rotation cannot
// kill miner attestation.
bool CRPCPermissions::RegisterPublicServiceIdentity(const std::string& username,
                                                    const std::string& password) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (username.empty() || password.empty()) {
        return false;
    }

    // NEVER clobber or downgrade an existing account — in particular, never
    // overwrite the configured admin user if it happens to share this name.
    if (m_users.find(username) != m_users.end()) {
        std::cerr << "[RPC-PERMISSIONS] Not registering public-service identity '"
                  << username << "': a user with that name already exists"
                  << std::endl;
        return false;
    }

    std::vector<uint8_t> salt;
    if (!RPCAuth::GenerateSalt(salt)) {
        return false;
    }
    std::vector<uint8_t> passwordHash;
    if (!RPCAuth::HashPassword(password, salt, passwordHash)) {
        return false;
    }

    RPCUser user;
    user.username = username;
    user.passwordSalt = salt;
    user.passwordHash = passwordHash;
    // Hardcoded, NOT caller-supplied: this identity can never be anything but
    // least-privilege, whatever a future caller passes.
    user.permissions = static_cast<uint32_t>(RPCPermission::ROLE_PUBLIC_SERVICE);

    m_users[username] = user;
    return true;
}

bool CRPCPermissions::InitializeLegacyMode(const std::string& username,
                                           const std::string& password) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (username.empty() || password.empty()) {
        std::cerr << "[RPC-PERMISSIONS] ERROR: Empty username or password for legacy mode" << std::endl;
        return false;
    }

    // CVE-2026-RPC-KDF: generate salt with a cryptographic RNG (not mt19937)
    // and hash with PBKDF2-HMAC-SHA3-256 (100k iterations). Previously this
    // used mt19937 + single-round HMAC, which made a leaked rpc_permissions.json
    // GPU-crackable in seconds.
    std::vector<uint8_t> salt;
    if (!RPCAuth::GenerateSalt(salt)) {
        std::cerr << "[RPC-PERMISSIONS] ERROR: Failed to generate cryptographic salt" << std::endl;
        return false;
    }

    std::vector<uint8_t> passwordHash;
    if (!RPCAuth::HashPassword(password, salt, passwordHash)) {
        std::cerr << "[RPC-PERMISSIONS] ERROR: Failed to hash password (PBKDF2)" << std::endl;
        return false;
    }

    // C-15 (2026-08-17): a KNOWN-DEFAULT credential is NEVER granted admin.
    //
    // `rpc:rpc` is published in our PUBLIC repository (src/api/miner_html.h,
    // src/attestation/seed_attestation.cpp, the explorer PHP, bootstrap
    // scripts and several docs — one runbook prints it beside a seed's SSH
    // address). The known-default credential is mapped to a least-privilege
    // role, never ROLE_ADMIN.
    //
    // This is deliberately NOT "reject the credential": miner MIK
    // registration is COMPILED INTO already-shipped binaries and dials the
    // seeds with exactly this credential, with a 3-of-4 attestation quorum.
    // Refusing it — or refusing to boot — would break registration
    // network-wide on both chains, and no config change could repair it
    // because the credential lives in binaries we do not control. So the
    // credential keeps AUTHENTICATING and loses its POWER: it is demoted to
    // the public-service mask (chain/mempool/mining reads + attestation).
    // Wallet reads are excluded too — a published identity has no business
    // enumerating balances.
    //
    // Consequence, intended: a host still configured with a default has NO
    // admin credential until an operator sets a real one, and gets a visible,
    // actionable startup warning.
    const bool fDefaultCredential = IsKnownDefaultCredential(username, password);

    RPCUser user;
    user.username = username;
    user.passwordSalt = salt;
    user.passwordHash = passwordHash;
    user.permissions = fDefaultCredential
        ? static_cast<uint32_t>(RPCPermission::ROLE_PUBLIC_SERVICE)
        : static_cast<uint32_t>(RPCPermission::ROLE_ADMIN);

    m_users[username] = user;
    m_legacyMode = true;

    if (fDefaultCredential) {
        std::cerr << "\n"
                  << "[RPC-PERMISSIONS] ****************************************************\n"
                  << "[RPC-PERMISSIONS] CRITICAL: rpcuser/rpcpassword in your config is a\n"
                  << "[RPC-PERMISSIONS] PUBLISHED DEFAULT ('" << username << "'). It is readable by\n"
                  << "[RPC-PERMISSIONS] anyone and has been DEMOTED to read-only + attestation.\n"
                  << "[RPC-PERMISSIONS] This node currently has NO administrative RPC credential.\n"
                  << "[RPC-PERMISSIONS] Set a unique rpcpassword (openssl rand -hex 32) and\n"
                  << "[RPC-PERMISSIONS] restart to restore admin access.\n"
                  << "[RPC-PERMISSIONS] ****************************************************\n"
                  << std::endl;
    } else {
        std::cout << "[RPC-PERMISSIONS] Initialized legacy mode (single user '"
                  << username << "' with admin permissions)" << std::endl;
    }

    return true;
}

// ============================================================================
// Authentication
// ============================================================================

bool CRPCPermissions::AuthenticateUser(const std::string& username,
                                      const std::string& password,
                                      uint32_t& permissionsOut) const {
    std::lock_guard<std::mutex> lock(m_mutex);

    // Find user
    auto it = m_users.find(username);
    if (it == m_users.end()) {
        return false;  // User not found
    }

    const RPCUser& user = it->second;

    // CVE-2026-RPC-KDF: PBKDF2-HMAC-SHA3-256 (100k iters), matching how
    // legacy-mode credentials are now generated. Old rpc_permissions.json
    // files written with the single-round HMAC will fail auth (by design)
    // and must be regenerated — delete the file and restart, or configure
    // rpcuser/rpcpassword in dilithion.conf.
    std::vector<uint8_t> computedHash;
    if (!RPCAuth::HashPassword(password, user.passwordSalt, computedHash)) {
        return false;
    }

    // Constant-time comparison to prevent timing attacks (length-mismatch safe)
    if (user.passwordHash.size() != computedHash.size()) {
        return false;
    }
    bool match = RPCAuth::SecureCompare(user.passwordHash.data(),
                                        computedHash.data(),
                                        computedHash.size());

    if (!match) {
        return false;  // Invalid password
    }

    // Return permissions
    permissionsOut = user.permissions;
    return true;
}

// ============================================================================
// Authorization
// ============================================================================

bool CRPCPermissions::CheckMethodPermission(const std::string& username,
                                           const std::string& method) const {
    std::lock_guard<std::mutex> lock(m_mutex);

    // Find user
    auto it = m_users.find(username);
    if (it == m_users.end()) {
        return false;  // User not found
    }

    const RPCUser& user = it->second;

    // Check permission (no lock needed for GetMethodPermissions - read-only after init)
    return CheckMethodPermission(user.permissions, method);
}

bool CRPCPermissions::CheckMethodPermission(uint32_t userPermissions,
                                           const std::string& method) const {
    // CID 1675190 FIX: Use unlocked version since m_methodPermissions is read-only after init
    // This avoids double lock when called from CheckMethodPermission(username, method)
    uint32_t required = GetMethodPermissionsUnlocked(method);

    // CVE-2026-RPC-PERMDEFAULT: bitwise AND. `required == 0` means
    // explicitly-public (in-map with required=0, e.g. "help"); the bitwise
    // check returns true for any user. Unknown methods get ROLE_ADMIN from
    // the getter itself (H-A1: single source of truth — see
    // GetMethodPermissionsUnlocked below).
    return (userPermissions & required) == required;
}

// CID 1675190 FIX: Internal unlocked version - safe because m_methodPermissions
// is only written in constructor and read-only afterwards.
// CVE-2026-RPC-PERMDEFAULT (H-A1): fail-closed at the getter so EVERY caller
// (including future external callers, RPC introspection endpoints, WebSocket
// dispatch when B3 is fixed) inherits the safe default. Methods that must
// remain public must be EXPLICITLY mapped with required=0 in the constructor.
uint32_t CRPCPermissions::GetMethodPermissionsUnlocked(const std::string& method) const {
    auto it = m_methodPermissions.find(method);
    if (it == m_methodPermissions.end()) {
        return static_cast<uint32_t>(RPCPermission::ROLE_ADMIN);
    }

    return it->second;
}

uint32_t CRPCPermissions::GetMethodPermissions(const std::string& method) const {
    // Public API acquires lock for thread safety
    std::lock_guard<std::mutex> lock(m_mutex);
    return GetMethodPermissionsUnlocked(method);
}

// ============================================================================
// Utility Methods
// ============================================================================

std::string CRPCPermissions::GetRoleName(uint32_t permissions) {
    if (permissions == static_cast<uint32_t>(RPCPermission::ROLE_ADMIN)) {
        return "admin";
    } else if (permissions == static_cast<uint32_t>(RPCPermission::ROLE_WALLET)) {
        return "wallet";
    } else if (permissions == static_cast<uint32_t>(RPCPermission::ROLE_READONLY)) {
        return "readonly";
    } else {
        return "custom";
    }
}
