// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <net/tx_relay.h>
#include <iostream>
#include <iterator>
#include <utility>

CTxRelayManager::CTxRelayManager(Clock clock)
    : m_time_source(clock ? std::move(clock) : Clock([] { return std::chrono::steady_clock::now(); }))
{
}

CTxRelayManager::~CTxRelayManager() {
    std::lock_guard<std::mutex> lock(cs);
    // Cleanup all tracking structures
    tx_inv_sent.clear();
    disconnected_ids.clear();
    disconnected_order.clear();
    tx_in_flight.clear();
    tx_request_time.clear();
    in_flight_per_peer.clear();
    recently_announced.clear();
    recently_rejected.clear();
    reject_order.clear();
}

bool CTxRelayManager::EraseInFlightLocked(const uint256& txid) {
    auto it = tx_in_flight.find(txid);
    if (it == tx_in_flight.end()) {
        tx_request_time.erase(txid);
        return false;
    }

    // The counter moves with the entry, here and nowhere else.
    auto peer_it = in_flight_per_peer.find(it->second);
    if (peer_it != in_flight_per_peer.end()) {
        if (peer_it->second <= 1) {
            in_flight_per_peer.erase(peer_it);
        } else {
            --peer_it->second;
        }
    }
    tx_in_flight.erase(it);
    tx_request_time.erase(txid);
    return true;
}

bool CTxRelayManager::ShouldAnnounce(int64_t peer_id, const uint256& txid) {
    std::lock_guard<std::mutex> lock(cs);

    // Check if we've already announced to this peer
    auto it = tx_inv_sent.find(peer_id);
    if (it != tx_inv_sent.end()) {
        if (it->second.hashes.count(txid) > 0) {
            return false;  // Already announced to this peer
        }
    }

    // Allow announcements to different peers
    // The recently_announced map is used for cleanup only, not for blocking announcements
    // This allows proper peer distribution while still preventing immediate re-announcements
    // to the same peer (handled by tx_inv_sent check above)

    return true;
}

void CTxRelayManager::MarkAnnounced(int64_t peer_id, const uint256& txid) {
    std::lock_guard<std::mutex> lock(cs);

    // The peer has gone (PeerDisconnected ran): a set made now would never be removed,
    // because node ids are not reused. Create nothing.
    if (disconnected_ids.count(peer_id) > 0) {
        return;
    }

    // Add to peer's announced set. The set is bounded like Core's rolling filter
    // (m_tx_inventory_known_filter, 50,000): at the cap it is dropped, and the only
    // effect is that a hash already sent to this peer may be offered once more, which
    // the peer answers with "already have".
    auto set_it = tx_inv_sent.find(peer_id);
    if (set_it == tx_inv_sent.end()) {
        // A new set. The number of sets never passes MAX_ANNOUNCED_PEER_SETS, whatever the
        // handler timing: at the cap the set with the smallest touch goes first, and only that
        // one. Connected peers alone (at most 125 sets) cannot reach the cap, so this runs only
        // when sets for ids that are no longer connected exist. Then the set touched longest ago
        // can be a connected peer's (one not announced to since those sets were made), because a
        // set made or touched by a delayed pass is newer. Erasing any set only lets its hashes be
        // offered once more to that peer, which answers "already have". The scan is O(cap) and
        // runs only here, at the cap; no line is printed.
        if (tx_inv_sent.size() >= MAX_ANNOUNCED_PEER_SETS) {
            auto victim = tx_inv_sent.begin();
            for (auto cur = std::next(victim); cur != tx_inv_sent.end(); ++cur) {
                if (cur->second.touch < victim->second.touch) {
                    victim = cur;
                }
            }
            tx_inv_sent.erase(victim);
            ++announced_set_evictions;
        }
        set_it = tx_inv_sent.emplace(peer_id, AnnouncedSet()).first;
    }
    AnnouncedSet& announced = set_it->second;
    announced.touch = ++announced_touch_seq;
    if (announced.hashes.size() >= MAX_KNOWN_INV_PER_PEER) {
        announced.hashes.clear();
    }
    announced.hashes.insert(txid);

    // Mark as recently announced
    recently_announced[txid] = Now();
}

bool CTxRelayManager::AlreadyHave(const uint256& txid, CTxMemPool& mempool) {
    std::lock_guard<std::mutex> lock(cs);
    // The time is read after cs is held, so it is never older than a stamp another
    // thread wrote under the lock before this call got in.
    return AlreadyHaveLocked(txid, mempool, Now());
}

bool CTxRelayManager::AlreadyHave(const uint256& txid, CTxMemPool& mempool, TimePoint now) {
    std::lock_guard<std::mutex> lock(cs);
    return AlreadyHaveLocked(txid, mempool, now);
}

bool CTxRelayManager::AlreadyHaveLocked(const uint256& txid, CTxMemPool& mempool, TimePoint now) {
    // Check if we already have it in mempool
    if (mempool.Exists(txid)) {
        return true;
    }

    // Check if we've already requested it. A mark that has outlived the request
    // timeout is absent: it is erased on this read (Core's SetTimePoint idiom), so
    // it stops blocking a re-request at exactly TX_REQUEST_TIMEOUT whenever the
    // periodic sweep happens to run.
    auto req_it = tx_request_time.find(txid);
    if (req_it != tx_request_time.end()) {
        if (!Expired(now, req_it->second, TX_REQUEST_TIMEOUT)) {
            return true;
        }
        EraseInFlightLocked(txid);
    }

    // Check if we recently rejected it (prevents relay loops)
    if (recently_rejected.count(txid) > 0) {
        return true;
    }

    return false;
}

bool CTxRelayManager::MarkRequested(const uint256& txid, int64_t peer_id) {
    std::lock_guard<std::mutex> lock(cs);

    // The peer has gone (PeerDisconnected ran) while a handler was still working for it.
    // A mark made now would block this hash for every other peer for TX_REQUEST_TIMEOUT
    // and no disconnect would ever release it. Create nothing; the caller sends no getdata.
    if (disconnected_ids.count(peer_id) > 0) {
        return false;
    }

    const TimePoint now = Now();

    // An unexpired mark already exists: the hash is already being fetched, so this
    // announcement is not tracked. (ProcessInvMessage asks AlreadyHave first, so this
    // is reached only if two announcements race.) An expired one is replaced.
    // tx_in_flight and tx_request_time always hold the same keys.
    auto existing = tx_request_time.find(txid);
    if (existing != tx_request_time.end()) {
        if (!Expired(now, existing->second, TX_REQUEST_TIMEOUT)) {
            return false;
        }
        EraseInFlightLocked(txid);
    }

    // Per-peer bound (Core net_processing.cpp:1686): at the cap the announcement is
    // dropped and not remembered, so another peer's announcement of it is still requested.
    auto count_it = in_flight_per_peer.find(peer_id);
    const size_t outstanding = (count_it == in_flight_per_peer.end()) ? 0 : count_it->second;
    if (outstanding >= MAX_PEER_TX_ANNOUNCEMENTS) {
        return false;
    }

    // Track in-flight request
    tx_in_flight[txid] = peer_id;
    tx_request_time[txid] = now;
    ++in_flight_per_peer[peer_id];
    return true;
}

size_t CTxRelayManager::CountInFlight(int64_t peer_id) const {
    std::lock_guard<std::mutex> lock(cs);
    auto it = in_flight_per_peer.find(peer_id);
    return it == in_flight_per_peer.end() ? 0 : it->second;
}

void CTxRelayManager::MarkRejected(const uint256& txid) {
    std::lock_guard<std::mutex> lock(cs);
    const TimePoint now = Now();

    auto it = recently_rejected.find(txid);
    if (it != recently_rejected.end()) {
        // Rejected again: refresh the stamp and move it to the newest position.
        it->second.when = now;
        reject_order.splice(reject_order.end(), reject_order, it->second.pos);
        return;
    }

    // Bounded like Core's m_recent_rejects (120,000): the oldest entry makes room.
    while (recently_rejected.size() >= MAX_RECENT_REJECTS && !reject_order.empty()) {
        recently_rejected.erase(reject_order.front());
        reject_order.pop_front();
    }

    reject_order.push_back(txid);
    recently_rejected.emplace(txid, RejectEntry{now, std::prev(reject_order.end())});
}

void CTxRelayManager::ClearRecentlyRejected() {
    std::lock_guard<std::mutex> lock(cs);
    recently_rejected.clear();
    reject_order.clear();
}

void CTxRelayManager::RemoveInFlight(const uint256& txid) {
    std::lock_guard<std::mutex> lock(cs);

    // Remove from in-flight tracking
    EraseInFlightLocked(txid);
}

void CTxRelayManager::CleanupExpired() {
    std::lock_guard<std::mutex> lock(cs);
    // As in AlreadyHave: the time is read after cs is held.
    CleanupExpiredLocked(Now());
}

void CTxRelayManager::CleanupExpired(TimePoint now) {
    std::lock_guard<std::mutex> lock(cs);
    CleanupExpiredLocked(now);
}

void CTxRelayManager::CleanupExpiredLocked(TimePoint now) {
    // Cleanup timed-out in-flight requests
    size_t expired_requests = 0;
    auto req_it = tx_request_time.begin();
    while (req_it != tx_request_time.end()) {
        if (Expired(now, req_it->second, TX_REQUEST_TIMEOUT)) {
            // Remove from both maps and release the owner's count.
            const uint256 txid = req_it->first;
            req_it = std::next(req_it);
            EraseInFlightLocked(txid);
            ++expired_requests;
        } else {
            ++req_it;
        }
    }

    // Cleanup expired recently_announced entries
    auto recent_it = recently_announced.begin();
    while (recent_it != recently_announced.end()) {
        if (Expired(now, recent_it->second, TX_ANNOUNCE_TTL)) {
            recent_it = recently_announced.erase(recent_it);
        } else {
            ++recent_it;
        }
    }

    // Cleanup expired recently_rejected entries (allow retry after TX_REJECT_TTL).
    // reject_order is ordered by stamp, so the expired ones are a prefix.
    while (!reject_order.empty()) {
        auto reject_it = recently_rejected.find(reject_order.front());
        if (reject_it != recently_rejected.end() && !Expired(now, reject_it->second.when, TX_REJECT_TTL)) {
            break;
        }
        if (reject_it != recently_rejected.end()) {
            recently_rejected.erase(reject_it);
        }
        reject_order.pop_front();
    }

    // One line per sweep, however many marks expired.
    if (expired_requests > 0) {
        std::cout << "[TX-RELAY] Cleaned up " << expired_requests
                  << " timed-out request(s)" << std::endl;
    }
}

void CTxRelayManager::PeerDisconnected(int64_t peer_id) {
    std::lock_guard<std::mutex> lock(cs);

    // Remember the id first, so that nothing made after this point can recreate state for
    // it (see MAX_RECENTLY_DISCONNECTED). An id already recorded keeps its place.
    if (disconnected_ids.insert(peer_id).second) {
        disconnected_order.push_back(peer_id);
        while (disconnected_order.size() > MAX_RECENTLY_DISCONNECTED) {
            disconnected_ids.erase(disconnected_order.front());
            disconnected_order.pop_front();
        }
    }

    // Remove all announcements for this peer
    size_t announcements_removed = 0;
    auto it = tx_inv_sent.find(peer_id);
    if (it != tx_inv_sent.end()) {
        announcements_removed = it->second.hashes.size();
        tx_inv_sent.erase(it);
    }

    // Remove any in-flight requests from this peer, each through EraseInFlightLocked so the
    // per-peer counter moves with the entry on every path. The counter says whether there is
    // anything to find, so a peer with no marks costs no scan.
    size_t in_flight_removed = 0;
    if (in_flight_per_peer.count(peer_id) > 0) {
        auto req_it = tx_in_flight.begin();
        while (req_it != tx_in_flight.end()) {
            if (req_it->second == peer_id) {
                const uint256 txid = req_it->first;
                ++req_it;   // step off the entry before it is erased
                if (EraseInFlightLocked(txid)) {
                    ++in_flight_removed;
                }
            } else {
                ++req_it;
            }
        }
    }
    // Every mark P owned was erased in the loop above, so P's counter entry is already gone or
    // zero; erasing it here is exact, and keeps the counter honest should an invariant ever break.
    in_flight_per_peer.erase(peer_id);

    // One line, after both erasures, carrying both counts; none when nothing was held.
    if (announcements_removed > 0 || in_flight_removed > 0) {
        std::cout << "[TX-RELAY] Peer " << peer_id << " disconnected, "
                  << "removed " << announcements_removed << " announcement entries and "
                  << in_flight_removed << " in-flight request(s)" << std::endl;
    }
}

void CTxRelayManager::GetStats(size_t& announced_count,
                                 size_t& in_flight_count,
                                 size_t& recent_count) const {
    size_t per_peer_total = 0;
    size_t rejected_count = 0;
    GetStats(announced_count, in_flight_count, recent_count, per_peer_total, rejected_count);
}

void CTxRelayManager::GetStats(size_t& announced_count,
                                 size_t& in_flight_count,
                                 size_t& recent_count,
                                 size_t& per_peer_in_flight_total,
                                 size_t& rejected_count) const {
    size_t announced_peer_sets = 0;
    uint64_t announced_set_evictions_total = 0;
    size_t in_flight_peer_entries = 0;
    GetStats(announced_count, in_flight_count, recent_count, per_peer_in_flight_total, rejected_count,
             announced_peer_sets, announced_set_evictions_total, in_flight_peer_entries);
}

void CTxRelayManager::GetStats(size_t& announced_count,
                                 size_t& in_flight_count,
                                 size_t& recent_count,
                                 size_t& per_peer_in_flight_total,
                                 size_t& rejected_count,
                                 size_t& announced_peer_sets,
                                 uint64_t& announced_set_evictions_total,
                                 size_t& in_flight_peer_entries) const {
    std::lock_guard<std::mutex> lock(cs);

    // Count total announcements across all peers
    announced_count = 0;
    for (const auto& pair : tx_inv_sent) {
        announced_count += pair.second.hashes.size();
    }
    announced_peer_sets = tx_inv_sent.size();
    announced_set_evictions_total = announced_set_evictions;
    in_flight_peer_entries = in_flight_per_peer.size();

    in_flight_count = tx_in_flight.size();
    recent_count = recently_announced.size();

    per_peer_in_flight_total = 0;
    for (const auto& pair : in_flight_per_peer) {
        per_peer_in_flight_total += pair.second;
    }
    rejected_count = recently_rejected.size();
}
