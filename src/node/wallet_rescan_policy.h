// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_WALLET_RESCAN_POLICY_H
#define DILITHION_NODE_WALLET_RESCAN_POLICY_H

#include <cstddef>
#include <cstdint>
#include <iostream>

namespace WalletRescan {

/**
 * Startup decision: scan the whole chain from genesis for wallet transactions?
 * Shared by dilithion-node and dilv-node so the two binaries cannot drift.
 *
 * True when:
 *  - the wallet was restored from a recovery phrase on this boot (WAL-1): the
 *    restored wallet must discover every address the phrase ever used, then see
 *    all of their history;
 *  - the operator asked for it with --rescan / the `rescan` config key (WAL-1:
 *    the flag used to be parsed and never read);
 *  - the wallet has no best-block record (new wallet), or records a height above
 *    the chain tip (possible reorg): the long-standing full-scan cases.
 * Otherwise the caller does its incremental scan (or nothing when in sync).
 *
 * Whenever the first two reasons apply the caller also runs
 * CWallet::ScanHDChains BEFORE the scan, so addresses beyond the pre-derived
 * window are in the wallet when the scan looks for their transactions.
 */
inline bool ShouldFullRescan(bool restoredThisBoot, bool configRescan,
                             int32_t walletHeight, int chainHeight) {
    return restoredThisBoot || configRescan ||
           walletHeight < 0 || walletHeight > chainHeight;
}

/** True when HD gap-limit discovery must run before the scan. */
inline bool ShouldDiscoverHDChains(bool restoredThisBoot, bool configRescan) {
    return restoredThisBoot || configRescan;
}

/**
 * HD gap-limit discovery step of the startup rescan (WAL-1). Both node binaries
 * call this BEFORE the scan so addresses beyond the pre-derived window (used
 * receive indexes past the pre-generated block, any change index) are already in
 * the wallet when the scan looks for their transactions. Templated so the unit
 * tests drive the same code with a real CWallet/CUTXOSet.
 * @return number of addresses discovered (0 when discovery is not required).
 */
template <class WalletT, class UtxoSetT>
size_t DiscoverBeforeScan(WalletT& wallet, UtxoSetT& utxoSet,
                          bool restoredThisBoot, bool configRescan) {
    if (!ShouldDiscoverHDChains(restoredThisBoot, configRescan)) return 0;
    return wallet.ScanHDChains(utxoSet);
}

/** Which scan SyncWalletAtLoad performed. */
enum class SyncMode { NONE, FULL, INCREMENTAL };

/** Outcome of SyncWalletAtLoad. scanOk is meaningful only when mode != NONE. */
struct SyncResult {
    size_t discovered = 0;
    SyncMode mode = SyncMode::NONE;
    bool scanOk = true;
    bool discoverySkippedLocked = false;  // discovery was due but the wallet is locked
    bool topUpSkippedLocked = false;      // the rescan met used HD addresses it could not top up behind
};

/**
 * The ONE load-time wallet sync (WAL-1): decide, discover, then scan. Called at
 * all four load sites (dilithion-node and dilv-node, full-wallet branch and
 * relay-only branch) so the sequence cannot drift between them.
 *
 *  1. If restoredThisBoot or configRescan: HD gap-limit discovery runs FIRST,
 *     so addresses past the pre-derived window are in the wallet when the scan
 *     looks for their transactions. (A non-HD or locked wallet discovers 0.)
 *  2. Then, if ShouldFullRescan: a full scan from genesis; otherwise, if the
 *     wallet is behind the tip: an incremental scan from walletHeight + 1.
 *
 * Templated on the chain state / block store so the unit tests drive it with the
 * real CWallet::RescanFromHeight, CChainState, CBlockchainDB and CUTXOSet.
 */
template <class WalletT, class UtxoSetT, class ChainT, class BlockDbT>
SyncResult SyncWalletAtLoad(WalletT& wallet, UtxoSetT& utxoSet, ChainT& chainstate,
                            BlockDbT& blockchain, bool restoredThisBoot,
                            bool configRescan, int32_t walletHeight, int chainHeight) {
    SyncResult result;
    wallet.ClearHDTopUpSkipped();
    if (ShouldDiscoverHDChains(restoredThisBoot, configRescan)) {
        if (wallet.IsLocked()) {
            // A locked wallet cannot derive addresses: say so instead of reporting "0 found".
            result.discoverySkippedLocked = true;
            std::cout << "  HD address discovery SKIPPED: the wallet is locked. Addresses past the"
                         " pre-derived window will not be found. Unlock the wallet, then run the"
                         " `rescanwallet` RPC." << std::endl;
        } else {
            result.discovered = DiscoverBeforeScan(wallet, utxoSet, restoredThisBoot, configRescan);
            std::cout << "  HD address discovery: discovered " << result.discovered
                      << " addresses" << std::endl;
        }
    }
    if (ShouldFullRescan(restoredThisBoot, configRescan, walletHeight, chainHeight)) {
        std::cout << "  Rescanning blockchain (full scan from genesis)..." << std::endl;
        result.mode = SyncMode::FULL;
        result.scanOk = wallet.RescanFromHeight(chainstate, blockchain, 0, chainHeight);
    } else if (walletHeight < chainHeight) {
        std::cout << "  Rescanning blocks " << (walletHeight + 1) << " to " << chainHeight
                  << " (incremental)..." << std::endl;
        result.mode = SyncMode::INCREMENTAL;
        result.scanOk = wallet.RescanFromHeight(chainstate, blockchain, walletHeight + 1, chainHeight);
    }
    if (wallet.HDTopUpSkippedLocked()) {
        result.topUpSkippedLocked = true;
        std::cout << "  WARNING: the rescan met HD addresses it could not look ahead from because the"
                     " wallet is locked; payments to addresses past the pre-derived window may be"
                     " missing. Unlock the wallet, then run the `rescanwallet` RPC." << std::endl;
    }
    return result;
}

} // namespace WalletRescan

#endif // DILITHION_NODE_WALLET_RESCAN_POLICY_H
