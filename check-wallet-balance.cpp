// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Wallet Balance Checker Utility
 *
 * Simple command-line tool to check wallet balances across one or more datadirs
 * or direct wallet.dat paths.
 *
 * Usage: ./check-wallet-balance [--dil|--dilv] [--no-pause] [datadir_or_wallet ...]
 *
 * If no paths are specified, auto-detects default DIL (.dilithion) and DilV (.dilv)
 * datadirs in the user's home/AppData directory.
 */

#include <wallet/wallet.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
    #include <windows.h>
    #include <shlobj.h>
    #include <io.h>
    #include <cstdio>
#else
    #include <unistd.h>
#endif

// Get the home/appdata directory (Unicode-safe on Windows)
std::string GetHomeDir() {
#ifdef _WIN32
    // Use wide API to handle non-ASCII usernames (Cyrillic, CJK, etc.)
    wchar_t widePath[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, SHGFP_TYPE_CURRENT, widePath))) {
        // Convert to 8.3 short path (always ASCII-safe)
        DWORD shortLen = GetShortPathNameW(widePath, NULL, 0);
        if (shortLen > 0) {
            std::wstring shortPath(shortLen, L'\0');
            DWORD result = GetShortPathNameW(widePath, &shortPath[0], shortLen);
            if (result > 0 && result < shortLen) {
                shortPath.resize(result);
                return std::string(shortPath.begin(), shortPath.end());
            }
        }
    }
    // Fallback to narrow API (works for ASCII usernames)
    char path[MAX_PATH];
    if (SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, SHGFP_TYPE_CURRENT, path) == S_OK) {
        return std::string(path);
    }
    const char* userprofile = std::getenv("USERPROFILE");
    if (userprofile) {
        return std::string(userprofile);
    }
    return ".";
#else
    const char* home = std::getenv("HOME");
    if (home) {
        return std::string(home);
    }
    return ".";
#endif
}

// Get full path to datadir
std::string GetFullDataDir(const std::string& name) {
    std::string home = GetHomeDir();
#ifdef _WIN32
    return home + "\\" + name;
#else
    return home + "/" + name;
#endif
}

// Coinbase maturity constant (must match consensus/params.h)
static const unsigned int COINBASE_MATURITY = 100;

static std::string ToLowerASCII(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

static bool IsInteractiveStdin() {
#ifdef _WIN32
    return _isatty(_fileno(stdin)) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

// Resolve a user-supplied path that may be either a datadir or a direct wallet.dat file.
static std::string ResolveWalletFile(const std::string& input) {
    std::string cleaned = input;
    while (cleaned.size() > 1 && (cleaned.back() == '/' || cleaned.back() == '\\')) {
        cleaned.pop_back();
    }

    std::error_code ec;
    const std::filesystem::path p(cleaned);
    if (std::filesystem::is_regular_file(p, ec)) {
        return cleaned;
    }

    const std::string lowerName = ToLowerASCII(p.filename().string());
    if (lowerName == "wallet.dat" ||
        (lowerName.size() > 4 && lowerName.compare(lowerName.size() - 4, 4, ".dat") == 0)) {
        return cleaned;
    }

#ifdef _WIN32
    return cleaned + "\\wallet.dat";
#else
    return cleaned + "/wallet.dat";
#endif
}

// Detect chain unit from path segments (innermost directory first), unless overridden.
// Handles custom/Docker paths like ~/dilithion-data/dilv as well as ~/.dilv.
std::string DetectUnit(const std::string& path, const std::string& forcedUnit = "") {
    if (!forcedUnit.empty()) {
        return forcedUnit;
    }

    std::vector<std::string> segments;
    std::string current;
    for (char ch : path) {
        if (ch == '/' || ch == '\\') {
            if (!current.empty()) {
                segments.push_back(ToLowerASCII(current));
                current.clear();
            }
        } else {
            current.push_back(ch);
        }
    }
    if (!current.empty()) {
        segments.push_back(ToLowerASCII(current));
    }

    // Ignore trailing wallet filename when inspecting directory components
    if (!segments.empty() && segments.back().size() > 4 &&
        segments.back().compare(segments.back().size() - 4, 4, ".dat") == 0) {
        segments.pop_back();
    }

    for (auto it = segments.rbegin(); it != segments.rend(); ++it) {
        const std::string& seg = *it;
        if (seg == "dilv" || seg == ".dilv" ||
            seg.rfind("dilv-", 0) == 0 || seg.rfind(".dilv-", 0) == 0 ||
            seg.rfind("dilv_", 0) == 0 || seg.rfind(".dilv_", 0) == 0) {
            return "DilV";
        }
        if (seg == "dilithion" || seg == ".dilithion" ||
            seg.rfind("dilithion-", 0) == 0 || seg.rfind(".dilithion-", 0) == 0 ||
            seg.rfind("dilithion_", 0) == 0 || seg.rfind(".dilithion_", 0) == 0) {
            return "DIL";
        }
    }
    return "DIL";
}

void print_wallet_info(const std::string& targetPath, const std::string& forcedUnit = "") {
    std::string wallet_file = ResolveWalletFile(targetPath);
    std::string unit = DetectUnit(targetPath, forcedUnit);

    CWallet wallet;

    // Try to load wallet
    if (!wallet.Load(wallet_file)) {
        std::cout << "  Status: Wallet file not found or could not be loaded (" << wallet_file << ")" << std::endl;
        return;
    }

    // Get wallet addresses
    auto addresses = wallet.GetAddresses();
    if (addresses.empty()) {
        std::cout << "  Status: Empty wallet (no addresses)" << std::endl;
        return;
    }

    // Get best block height from wallet (for maturity calculation)
    int32_t bestHeight = wallet.GetBestBlockHeight();

    // Get unspent transaction outputs and calculate mature/immature balance
    auto utxos = wallet.GetUnspentTxOuts();

    int64_t matureBalance = 0;
    int64_t immatureBalance = 0;
    int64_t totalBalance = 0;

    for (const auto& utxo : utxos) {
        totalBalance += utxo.nValue;

        // Only coinbase outputs require coinbase maturity (matches CWallet::GetImmatureBalance
        // and TxRules::CoinbaseMatured). Use signed height delta to prevent unsigned underflow
        // when bestHeight < utxo.nHeight. If bestHeight is uninitialized (-1) or genesis
        // height (0), treat as mature for display.
        if (utxo.fCoinbase && bestHeight >= 0 && utxo.nHeight > 0) {
            int64_t heightDelta = static_cast<int64_t>(bestHeight) - static_cast<int64_t>(utxo.nHeight);
            if (heightDelta >= static_cast<int64_t>(COINBASE_MATURITY)) {
                matureBalance += utxo.nValue;
            } else {
                immatureBalance += utxo.nValue;
            }
        } else {
            matureBalance += utxo.nValue;
        }
    }

    double totalCoins = static_cast<double>(totalBalance) / 100000000.0;
    double matureCoins = static_cast<double>(matureBalance) / 100000000.0;
    double immatureCoins = static_cast<double>(immatureBalance) / 100000000.0;

    std::cout << "  Chain: " << unit << std::endl;
    std::cout << "  Addresses: " << addresses.size() << std::endl;
    std::cout << "  UTXOs: " << utxos.size() << std::endl;
    if (bestHeight >= 0) {
        std::cout << "  Synced Height: " << bestHeight << std::endl;
    }
    std::cout << std::endl;
    std::cout << "  Balance Breakdown:" << std::endl;
    std::cout << "    Total:    " << std::fixed << std::setprecision(8)
              << totalCoins << " " << unit << std::endl;
    std::cout << "    Mature:   " << std::fixed << std::setprecision(8)
              << matureCoins << " " << unit << " (spendable)" << std::endl;
    std::cout << "    Immature: " << std::fixed << std::setprecision(8)
              << immatureCoins << " " << unit << " (needs " << COINBASE_MATURITY << " confirmations)" << std::endl;

    // Show first address
    std::cout << std::endl;
    if (!addresses.empty()) {
        std::cout << "  Primary Address: " << addresses[0].ToString() << std::endl;
    }
}

static void print_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [--dil|--dilv] [--no-pause] [datadir_or_wallet ...]" << std::endl;
    std::cout << std::endl;
    std::cout << "Options:" << std::endl;
    std::cout << "  --dil       Force unit display as DIL" << std::endl;
    std::cout << "  --dilv      Force unit display as DilV" << std::endl;
    std::cout << "  --no-pause  Exit immediately without waiting for Enter" << std::endl;
    std::cout << "  -h, --help  Show this help message" << std::endl;
}

int main(int argc, char* argv[]) {
    std::string forcedUnit;
    bool noPause = false;
    std::vector<std::string> datadirs;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--dilv") {
            forcedUnit = "DilV";
        } else if (arg == "--dil") {
            forcedUnit = "DIL";
        } else if (arg == "--no-pause") {
            noPause = true;
        } else {
            datadirs.push_back(arg);
        }
    }

    std::cout << "=========================================" << std::endl;
    std::cout << "Dilithion Wallet Balance Checker" << std::endl;
    std::cout << "=========================================" << std::endl;
    std::cout << std::endl;

    if (datadirs.empty()) {
        // Auto-detect: check both DIL and DilV default datadirs
        std::string dilDir = GetFullDataDir(".dilithion");
        std::string dilvDir = GetFullDataDir(".dilv");

#ifdef _WIN32
        std::string dilWallet = dilDir + "\\wallet.dat";
        std::string dilvWallet = dilvDir + "\\wallet.dat";
#else
        std::string dilWallet = dilDir + "/wallet.dat";
        std::string dilvWallet = dilvDir + "/wallet.dat";
#endif

        // Check which wallets exist
        bool hasDil = false, hasDilv = false;
        {
            std::ifstream f(dilWallet);
            hasDil = f.good();
        }
        {
            std::ifstream f(dilvWallet);
            hasDilv = f.good();
        }

        if (hasDil) datadirs.push_back(dilDir);
        if (hasDilv) datadirs.push_back(dilvDir);

        if (datadirs.empty()) {
            // Fallback to DIL default even if not found (will show error message)
            datadirs.push_back(dilDir);
        }
    }

    // Check each wallet
    for (size_t i = 0; i < datadirs.size(); ++i) {
        std::cout << "Node " << (i + 1) << " (" << datadirs[i] << "):" << std::endl;
        print_wallet_info(datadirs[i], forcedUnit);
        std::cout << std::endl;
    }

    std::cout << "=========================================" << std::endl;
    if (!noPause && IsInteractiveStdin()) {
        std::cout << std::endl;
        std::cout << "Press Enter to exit...";
        std::cin.get();
    }

    return 0;
}
