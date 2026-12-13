// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// POLLGAP test support (header-only, test TUs only): the GETHEADERS send recorder, the QueueForTest wrapper and
// PollGapTestAccess, the friend of CHeadersManager and CIbdCoordinator that the pollgap tests use.
//
// On the base commit only the coordinator half and the base adapters exist: the per-peer request entry arrives
// with the limiter, so "a request to P is outstanding and N seconds old" is seeded through the node-wide state
// that exists today (the request hash and the request time). The limiter commit replaces those adapter bodies.
#ifndef DILITHION_TEST_POLLGAP_TEST_ACCESS_H
#define DILITHION_TEST_POLLGAP_TEST_ACCESS_H

#include <net/headers_manager.h>
#include <node/ibd_coordinator.h>

#include <chrono>
#include <functional>
#include <mutex>
#include <utility>
#include <vector>

// The one rig wrapper. Every test that queues a header batch calls this and states `from_headers`.
inline bool QueueForTest(CHeadersManager& hm, int peer, const std::vector<CBlockHeader>& batch,
                         HeadersMessageFacts* facts, bool from_headers) {
    return hm.QueueHeadersForValidation(peer, batch, /*budget_charged=*/false, facts, from_headers);
}

// Records every GETHEADERS the headers manager pushes through the send seam: (peer, first locator hash).
// `refuse` names peers whose push is refused (the hook returns false for them).
struct GetHeadersRecorder {
    std::mutex m;
    std::vector<std::pair<int, uint256>> sent;
    std::vector<int> refuse;
    GetHeadersRecorder() {
        CHeadersManager::SetGetHeadersSendHookForTest([this](NodeId peer, const std::vector<uint256>& loc) {
            std::lock_guard<std::mutex> l(m);
            for (int r : refuse) if (r == peer) return false;
            sent.emplace_back(peer, loc.empty() ? uint256() : loc.front());
            return true;
        });
    }
    ~GetHeadersRecorder() { CHeadersManager::SetGetHeadersSendHookForTest(nullptr); }
    size_t Count() { std::lock_guard<std::mutex> l(m); return sent.size(); }
    size_t CountTo(int peer) {
        std::lock_guard<std::mutex> l(m);
        size_t k = 0;
        for (const auto& s : sent) if (s.first == peer) ++k;
        return k;
    }
};

struct PollGapTestAccess {
    // ---- headers-manager half (the per-peer GETHEADERS entries) --------------------------------------------------
    // A request to `peer` is outstanding and `age_secs` old (the entry is written as a reservation would).
    static void SeedOutstandingRequest(CHeadersManager& hm, int peer, int age_secs) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        hm.m_getHeadersOutstanding[peer] = CHeadersManager::GetHeadersEntry{
            std::chrono::steady_clock::now() - std::chrono::seconds(age_secs), ++hm.m_getHeadersTokenNext};
    }
    // Every outstanding request is `age_secs` old now (the clock moved on).
    static void AgeRequests(CHeadersManager& hm, int age_secs) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        for (auto& kv : hm.m_getHeadersOutstanding)
            kv.second.when = std::chrono::steady_clock::now() - std::chrono::seconds(age_secs);
    }
    // One peer's entry is exactly `age_millis` old (the age boundary, U-2(f)).
    static void SetEntryAgeMillis(CHeadersManager& hm, int peer, int age_millis) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        auto it = hm.m_getHeadersOutstanding.find(peer);
        if (it != hm.m_getHeadersOutstanding.end())
            it->second.when = std::chrono::steady_clock::now() - std::chrono::milliseconds(age_millis);
    }
    // The peer's entry is gone (its reply arrived, or a sweep ran).
    static void SetBestHeaderHashUnknown(CHeadersManager& hm) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        hm.hashBestHeader = uint256();
        hm.hashBestHeader.data[0] = 0x5a;   // a hash with no mapHeaders entry
    }
    static void ClearEntry(CHeadersManager& hm, int peer) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        hm.m_getHeadersOutstanding.erase(peer);
    }
    static bool HasEntry(CHeadersManager& hm, int peer) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        return hm.m_getHeadersOutstanding.count(peer) != 0;
    }
    static size_t EntryCount(CHeadersManager& hm) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        return hm.m_getHeadersOutstanding.size();
    }
    // The entry's token, or 0 when there is none.
    static uint64_t EntryToken(CHeadersManager& hm, int peer) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        auto it = hm.m_getHeadersOutstanding.find(peer);
        return it == hm.m_getHeadersOutstanding.end() ? 0 : it->second.token;
    }

    static bool IsParentPending(CHeadersManager& hm, const uint256& parent) {
        std::lock_guard<std::mutex> lock(hm.cs_headers);
        return hm.m_pendingParentRequests.count(parent) != 0;
    }

    // ---- coordinator half ---------------------------------------------------------------------------------------
    static void SetHeadersSyncPeer(CIbdCoordinator& c, int peer) { c.m_headers_sync_peer = peer; }
    static void SetBlocksSyncPeer(CIbdCoordinator& c, int peer) { c.m_blocks_sync_peer = peer; }
    static void ResetIbdAttemptClock(CIbdCoordinator& c) { c.m_last_ibd_attempt = std::chrono::steady_clock::time_point(); }
    static int BlocksSyncPeer(CIbdCoordinator& c) { return c.m_blocks_sync_peer; }
    static void UpdateState(CIbdCoordinator& c) { c.UpdateState(); }
    static void SetSynced(CIbdCoordinator& c, bool v) { c.m_synced.store(v, std::memory_order_release); }
    static void StrikePeer(CIbdCoordinator& c, int peer, int cooldown_secs) {
        c.m_timed_out_peer = peer;
        c.m_timed_out_peer_time = std::chrono::steady_clock::now();
        c.m_timed_out_peer_cooldown_sec = cooldown_secs;
    }
    // P5 state (main loop only).
    static int StaleCursor(CIbdCoordinator& c) { return c.m_stale_rotation_cursor; }
    static bool StaleCursorInbound(CIbdCoordinator& c) { return c.m_stale_cursor_inbound; }
    static bool HasStaleRequest(CIbdCoordinator& c) { return c.m_has_stale_request; }
    static bool NothingUsefullyInFlight(CIbdCoordinator& c, int blocks_behind) { return c.NothingUsefullyInFlight(blocks_behind); }
    static void SetConsecutiveCapacityStalls(CIbdCoordinator& c, int n) { c.m_consecutive_capacity_stalls = n; }
    static int ConsecutiveCapacityStalls(CIbdCoordinator& c) { return c.m_consecutive_capacity_stalls; }
    // P6 state.
    static int AssumedHeight(CIbdCoordinator& c) { return c.m_blocks_sync_peer_assumed_height; }
    static void SetAssumedHeight(CIbdCoordinator& c, int h) { c.m_blocks_sync_peer_assumed_height = h; }
    static int FallbackCursor(CIbdCoordinator& c) { return c.m_fallback_cursor; }
    static void SetFallbackCursor(CIbdCoordinator& c, int id) { c.m_fallback_cursor = id; }
    static bool FetchBlocks(CIbdCoordinator& c) { return c.FetchBlocks(); }
};

#endif  // DILITHION_TEST_POLLGAP_TEST_ACCESS_H
