// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// HOSTLOOP C4: the stall governor's report, as the RPC reads it.
//
// The governor runs on the main loop and publishes one SyncStallSnapshot per evaluation; getblockchaininfo reads it
// on an RPC thread. The store is a LEAF: its mutex is held only for the copy in or out, never while calling out and
// never together with cs_main or cs_headers, so the RPC read takes neither of them and cannot join a lock cycle.
#ifndef DILITHION_NODE_SYNC_STALL_SNAPSHOT_H
#define DILITHION_NODE_SYNC_STALL_SNAPSHOT_H

#include <cstdint>
#include <mutex>
#include <string>

struct SyncStallSnapshot {
    bool stalled{false};
    int since_height{-1};        // the chain height the stall began at (the tip has not moved since)
    int64_t seconds{0};          // how long the tip has not moved, on the download clock
    std::string reason{"NONE"};  // the SyncStallReason name, upper case
    std::string detail;          // plain words and the numbers
};

class SyncStallStore {
public:
    void Publish(const SyncStallSnapshot& s) {
        std::lock_guard<std::mutex> l(m_mutex);
        m_snap = s;
    }
    SyncStallSnapshot Read() const {
        std::lock_guard<std::mutex> l(m_mutex);
        return m_snap;
    }

private:
    mutable std::mutex m_mutex;   // leaf: nothing else is locked or called while it is held
    SyncStallSnapshot m_snap;
};

// One per process; the node has one coordinator. Function-local, so it outlives every reader.
inline SyncStallStore& GlobalSyncStallStore() {
    static SyncStallStore store;
    return store;
}

#endif // DILITHION_NODE_SYNC_STALL_SNAPSHOT_H
