// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_PARENT_WALK_LOG_H
#define DILITHION_NODE_PARENT_WALK_LOG_H

// HOSTLOOP C6: names the place that asks a peer for a block's parent by hash.
//
// Three places do that, for a block that replaces one near the tip. When the parent they ask for sits far above this
// node's chain, or its height is not known, the node says so once a minute per place, with the place's name and the
// numbers, so the next host that sits in a sync loop shows which place it was. The lines change nothing: no request,
// condition or return depends on them.

#include <consensus/params.h>
#include <uint256.h>

#include <chrono>
#include <iostream>
#include <mutex>
#include <string>

enum class ParentWalkSite {
    ORPHAN_NOT_IN_CHAINSTATE = 0,   // ProcessNewBlock: the stored block's parent is not in the chainstate
    ORPHAN_PARENT_IN_HEADERS,       // ProcessNewBlock: the parent is known in the headers but not in the chainstate
    FETCH_PARENT_BY_HASH,           // the block fetch loop: a stored block's parent is not on the active chain
    COUNT
};

inline const char* ParentWalkSiteName(ParentWalkSite site) {
    switch (site) {
    case ParentWalkSite::ORPHAN_NOT_IN_CHAINSTATE: return "orphan-parent-not-in-chainstate";
    case ParentWalkSite::ORPHAN_PARENT_IN_HEADERS: return "orphan-parent-in-headers";
    case ParentWalkSite::FETCH_PARENT_BY_HASH:     return "fetch-parent-by-hash";
    default:                                       return "unknown-site";
    }
}

// One limiter per process (the production one is ParentWalkLogger()); a test builds its own.
class ParentWalkLog {
public:
    static constexpr int INTERVAL_SECONDS = 60;

    // parent_height <= 0 means the parent's height is not known. Returns true when a line was printed.
    bool Note(ParentWalkSite site, int parent_height, const uint256& parent_hash, int chain_height,
              std::chrono::steady_clock::time_point now) {
        const bool unknown = (parent_height <= 0);
        if (!unknown && parent_height <= chain_height + Consensus::MAX_REORG_DEPTH) return false;   // within the bound
        const int idx = static_cast<int>(site);
        if (idx < 0 || idx >= static_cast<int>(ParentWalkSite::COUNT)) return false;
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_logged[idx] && std::chrono::duration_cast<std::chrono::seconds>(now - m_last[idx]).count() < INTERVAL_SECONDS) {
            return false;
        }
        m_logged[idx] = true;
        m_last[idx] = now;
        if (unknown) {
            // HOSTLOOP-LOG
            std::cout << "[Sync] asking a peer for a parent block by hash (" << ParentWalkSiteName(site)
                      << "): parent height not known, parent " << parent_hash.GetHex().substr(0, 16)
                      << ", chain height " << chain_height << std::endl;
        } else {
            // HOSTLOOP-LOG
            std::cout << "[Sync] asking a peer for a parent block by hash (" << ParentWalkSiteName(site)
                      << "): parent height " << parent_height << " is more than " << Consensus::MAX_REORG_DEPTH
                      << " above chain height " << chain_height << ", parent "
                      << parent_hash.GetHex().substr(0, 16) << std::endl;
        }
        return true;
    }

    bool Note(ParentWalkSite site, int parent_height, const uint256& parent_hash, int chain_height) {
        return Note(site, parent_height, parent_hash, chain_height, std::chrono::steady_clock::now());
    }

private:
    std::mutex m_mutex;
    std::chrono::steady_clock::time_point m_last[static_cast<int>(ParentWalkSite::COUNT)]{};
    bool m_logged[static_cast<int>(ParentWalkSite::COUNT)]{};
};

inline ParentWalkLog& ParentWalkLogger() {
    static ParentWalkLog s_log;
    return s_log;
}

#endif // DILITHION_NODE_PARENT_WALK_LOG_H
