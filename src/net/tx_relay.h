// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NET_TX_RELAY_H
#define DILITHION_NET_TX_RELAY_H

#include <uint256.h>
#include <node/mempool.h>
#include <consensus/tx_validation.h>   // TxRejectClass (R4-2)
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <set>

/**
 * CTxRelayManager
 *
 * Manages transaction relay state and flood prevention for the P2P network.
 *
 * This class tracks which transactions have been announced to which peers,
 * manages in-flight transaction requests, and prevents flooding/duplicate
 * announcements.
 *
 * Thread Safety: All methods are thread-safe via internal mutex. The mutex is a
 * LEAF: nothing that takes another lock is called while it is held, with one
 * exception: AlreadyHave() calls CTxMemPool::Exists() (relay cs -> mempool cs).
 * No path holds the mempool lock and then calls into this class.
 *
 * Resource bounds (every structure that peer input can grow has a count or a
 * time bound; the numbers are Bitcoin Core v28.0's, see net_processing.cpp):
 * - in-flight requests: at most MAX_PEER_TX_ANNOUNCEMENTS (5000) per peer
 *   (Core :96, refused in AddTxAnnouncement :1686), and a request mark lives
 *   TX_REQUEST_TIMEOUT (60 s, Core GETDATA_TX_INTERVAL :104). A mark older than
 *   that is treated as absent when it is looked up (the idiom of Core's
 *   TxRequestTracker::SetTimePoint, txrequest.cpp:493-506), so a stale mark never
 *   blocks a re-request however late the periodic sweep runs.
 * - recently rejected: MAX_RECENT_REJECTS (120000, Core m_recent_rejects), the
 *   oldest entry is evicted first; TX_REJECT_TTL (900 s) and a clear on every tip
 *   change as before.
 * - known inventory per peer: MAX_KNOWN_INV_PER_PEER (50000, Core
 *   m_tx_inventory_known_filter); the set is dropped when it reaches the cap.
 * - recently announced: TX_ANNOUNCE_TTL (15 s).
 * - all per-peer state is released by PeerDisconnected(), and the ids of the last
 *   MAX_RECENTLY_DISCONNECTED disconnected peers are refused by MarkRequested and
 *   MarkAnnounced, so a handler still working for a peer that has just been
 *   disconnected cannot create state for it again (node ids are never reused, so
 *   nothing would ever remove it). That record closes the race for any pass that
 *   outlives fewer than MAX_RECENTLY_DISCONNECTED later disconnects; it is not the
 *   hard bound, because nothing limits how long a pass can be delayed.
 * - the hard bounds on state for a peer id that is no longer connected are these two:
 *   MAX_ANNOUNCED_PEER_SETS for announced sets (the cap holds whatever the handler
 *   timing: a new set at the cap first erases the set with the smallest touch, and only
 *   that one; each set holds at most MAX_KNOWN_INV_PER_PEER hashes), and for request
 *   marks the expiry plus the sweep: a mark stops blocking at TX_REQUEST_TIMEOUT
 *   (AlreadyHave reads its age), and the periodic sweep (PeriodicRateLimitCleanup, every
 *   60 s, calling CleanupExpired) erases it and its per-peer counter entry
 *   (CleanupExpiredLocked -> EraseInFlightLocked), so a stale mark is held for at most
 *   about TX_REQUEST_TIMEOUT + 60 s.
 * Core holds the rejects and the known inventory in rolling bloom filters; here
 * they are exact sets bounded by count at the same capacities.
 */
class CTxRelayManager {
public:
    using TimePoint = std::chrono::steady_clock::time_point;
    using Clock = std::function<TimePoint()>;

    // Configuration constants
    static constexpr int TX_REQUEST_TIMEOUT = 60;   // seconds
    static constexpr int TX_ANNOUNCE_TTL = 15;      // seconds
    static constexpr int TX_REJECT_TTL = 900;       // 15 minutes - allow retry after reorgs

    // Core v28.0 net_processing.cpp:96 MAX_PEER_TX_ANNOUNCEMENTS.
    static constexpr size_t MAX_PEER_TX_ANNOUNCEMENTS = 5000;
    // Core v28.0 net_processing.cpp:106 MAX_GETDATA_SZ: items per getdata message.
    static constexpr size_t MAX_GETDATA_SZ = 1000;
    // Core v28.0 m_recent_rejects capacity (net_processing.cpp, 120,000 @ 1e-6).
    static constexpr size_t MAX_RECENT_REJECTS = 120000;
    // Core v28.0 m_tx_inventory_known_filter capacity (50,000).
    static constexpr size_t MAX_KNOWN_INV_PER_PEER = 50000;
    // How many disconnected peer ids are remembered, oldest out first. The record exists
    // for one race: DisconnectNodes detaches a node and CPeerManager::OnPeerDisconnected
    // runs PeerDisconnected(P) while a handler (ProcessInvMessage, or the announce loop in
    // AnnounceTransactionToPeers) is still inside its single pass for P, and that pass then
    // calls MarkRequested / MarkAnnounced for the dead id. A pass lasts milliseconds and
    // touches one id; the ids that can be disconnected while it runs are those of the peer
    // table (MAX_OUTBOUND 8 + MAX_INBOUND 117 = 125 slots) and its refills. 1024 is eight
    // full turnovers of the table inside one pass, far past any real pass, and costs at
    // most 1024 ids (well under 100 KB with the containers' node overhead). The record
    // closes the race for any pass that outlives fewer than 1024 later disconnects. A pass
    // that outlives more can create state for a forgotten id; MAX_ANNOUNCED_PEER_SETS and
    // TX_REQUEST_TIMEOUT bound that state (see the class comment).
    static constexpr size_t MAX_RECENTLY_DISCONNECTED = 1024;
    // Hard bound on the number of per-peer announced sets; it holds whatever the handler
    // timing. At least twice the peer table (CPeerManager::MAX_OUTBOUND_CONNECTIONS 8 +
    // MAX_INBOUND_CONNECTIONS 117 = 125), so connected peers alone (at most 125 sets) can
    // never reach the cap; peers.cpp checks that at compile time (this header does not
    // include peers.h). Eviction therefore happens only when sets exist for ids that are no
    // longer connected. When MarkAnnounced would create a set at the cap it first erases the
    // set with the smallest touch, and only that one; every MarkAnnounced for a peer stamps
    // that peer's set. Once sets for ids that are no longer connected exist, the least
    // recently touched set can be a connected peer's (one not announced to since those sets
    // were made), because a stale set made or touched by a delayed pass is newer than that:
    // the manager holds no connection state, so the policy does not tell the two apart.
    // Erasing any set only lets its hashes be offered once more to that peer, which answers
    // "already have", the same as the per-set clear at MAX_KNOWN_INV_PER_PEER.
    static constexpr size_t MAX_ANNOUNCED_PEER_SETS = 250;

private:
    mutable std::mutex cs;

    // Time source. Defaults to steady_clock::now; a unit rig substitutes a frozen one.
    Clock m_time_source;

    // Track which transactions we've announced to which peers
    // Maps NodeId -> announced set   (at most MAX_ANNOUNCED_PEER_SETS peers; each set holds
    // at most MAX_KNOWN_INV_PER_PEER hashes)
    struct AnnouncedSet {
        std::set<uint256> hashes;
        // Value of announced_touch_seq at the last MarkAnnounced for this peer. A sequence
        // number, not a time: it needs no clock and cannot tie.
        uint64_t touch = 0;
    };
    std::map<int64_t, AnnouncedSet> tx_inv_sent;
    uint64_t announced_touch_seq = 0;       // under cs; incremented by every MarkAnnounced
    uint64_t announced_set_evictions = 0;   // under cs; sets erased to make room at the cap

    // Track transactions we've requested (prevent duplicate requests)
    // Maps txid -> NodeId (the peer we requested from)
    std::map<uint256, int64_t> tx_in_flight;

    // Track when we requested each transaction (for timeout detection)
    std::map<uint256, TimePoint> tx_request_time;

    // Number of tx_in_flight entries per peer. DERIVED state: it is changed only in
    // EraseInFlightLocked / the insert in MarkRequested, and must always equal the
    // recount of tx_in_flight by owner (tested). A peer with no marks has no entry.
    std::map<int64_t, size_t> in_flight_per_peer;

    // Ids of the most recently disconnected peers (see MAX_RECENTLY_DISCONNECTED):
    // `disconnected_ids` is the lookup, `disconnected_order` holds the same ids oldest
    // first so the oldest is dropped when the record is full.
    std::set<int64_t> disconnected_ids;
    std::deque<int64_t> disconnected_order;

    // Recently announced transactions (prevent flooding)
    // Maps txid -> announcement time
    std::map<uint256, TimePoint> recently_announced;

    // Recently rejected transactions - prevents re-requesting invalid txs
    // (at most MAX_RECENT_REJECTS entries; auto-expires after TX_REJECT_TTL)
    struct RejectEntry {
        TimePoint when;
        std::list<uint256>::iterator pos;   // position in reject_order
    };
    std::map<uint256, RejectEntry> recently_rejected;
    // Oldest rejection first. Entries are appended (or moved to the back when the
    // same hash is rejected again), so the list is ordered by `when`.
    std::list<uint256> reject_order;

    TimePoint Now() const { return m_time_source(); }

    // True when something stamped at `stamp` has outlived `ttl_seconds` at `now`.
    static bool Expired(TimePoint now, TimePoint stamp, int ttl_seconds) {
        return now - stamp >= std::chrono::seconds(ttl_seconds);
    }

    // Remove one in-flight mark and keep the per-peer counter in step. cs held.
    bool EraseInFlightLocked(const uint256& txid);

    // The bodies of AlreadyHave and CleanupExpired with `now` supplied. cs held. The
    // overloads that take no time lock cs first and sample Now() second.
    bool AlreadyHaveLocked(const uint256& txid, CTxMemPool& mempool, TimePoint now);
    void CleanupExpiredLocked(TimePoint now);

    CTxRelayManager(const CTxRelayManager&) = delete;
    CTxRelayManager& operator=(const CTxRelayManager&) = delete;

public:
    // `clock` is for unit rigs (a frozen clock, no sleeps); production uses the default
    // (steady_clock::now).
    explicit CTxRelayManager(Clock clock = Clock());
    ~CTxRelayManager();

    /**
     * ShouldAnnounce
     *
     * Check if we should announce this transaction to this peer.
     * Returns false if we've already announced it to this peer. The global
     * recently_announced map does not block an announcement; the sweep only ages it.
     *
     * Reads no clock: the answer depends only on the peer's announced set, so it does
     * not change as time passes or when the TTL sweep runs (pinned by a13).
     *
     * @param peer_id The peer node ID
     * @param txid Transaction hash
     * @return true if we should announce, false if already announced
     */
    bool ShouldAnnounce(int64_t peer_id, const uint256& txid);

    /**
     * MarkAnnounced
     *
     * Mark that we've announced this transaction to this peer.
     * This prevents re-announcing the same transaction.
     *
     * Creates nothing for a peer id that PeerDisconnected recorded (the peer has
     * gone; see MAX_RECENTLY_DISCONNECTED). A new set at MAX_ANNOUNCED_PEER_SETS first
     * erases the least recently touched set (counted in GetStats, not logged); every call
     * for a peer updates that peer's touch sequence number.
     *
     * @param peer_id The peer node ID
     * @param txid Transaction hash
     */
    void MarkAnnounced(int64_t peer_id, const uint256& txid);

    /**
     * AlreadyHave
     *
     * Check if we already have this transaction (in mempool)
     * or if we've already requested it from another peer.
     *
     * A request mark older than TX_REQUEST_TIMEOUT is treated as absent and is
     * erased here (see the class comment), so a hash that one peer announced and
     * never delivered stops blocking requests to every other peer at 60 s.
     *
     * @param txid Transaction hash
     * @param mempool Reference to transaction mempool
     * @return true if we have it or already requested it
     */
    bool AlreadyHave(const uint256& txid, CTxMemPool& mempool);
    bool AlreadyHave(const uint256& txid, CTxMemPool& mempool, TimePoint now);

    /**
     * MarkRequested
     *
     * Mark that we've requested this transaction from a peer.
     * This prevents duplicate requests and tracks the source.
     *
     * Returns false, and records nothing, when the peer already has
     * MAX_PEER_TX_ANNOUNCEMENTS marks outstanding (Core AddTxAnnouncement,
     * net_processing.cpp:1686-1689: the announcement is dropped), when the
     * hash already has an unexpired mark, or when the peer id was recorded by
     * PeerDisconnected (a handler that outlived the disconnect must not mark a
     * hash for a peer that will never answer). The caller must send a getdata
     * only for a hash this call accepted.
     *
     * @param txid Transaction hash
     * @param peer_id The peer node ID we're requesting from
     * @return true if the mark was recorded and the caller should request the tx
     */
    bool MarkRequested(const uint256& txid, int64_t peer_id);

    /** Number of request marks outstanding for this peer (0 for an unknown peer). */
    size_t CountInFlight(int64_t peer_id) const;

    /**
     * MarkRejected
     *
     * Mark a transaction as recently rejected (invalid).
     * Prevents re-requesting the same invalid tx from other peers.
     * Entries expire after TX_REJECT_TTL to allow retry after reorgs.
     *
     * @param txid Transaction hash
     */
    void MarkRejected(const uint256& txid);

    /**
     * R4-2 (Core v28.0 PeerManagerImpl::ProcessInvalidTx / m_recent_rejects):
     * does a refusal of this class belong in recently_rejected? Core never adds
     * a TX_MISSING_INPUTS result to m_recent_rejects (it goes to orphan
     * handling): the verdict is about THIS node's view, and an honest tx whose
     * parent arrives a moment later must not be refused for the TTL. Every other
     * class (consensus, policy-only, premature-spend) keeps its mark, and the
     * set is cleared on every tip change (ClearRecentlyRejected).
     */
    static bool ShouldMarkRejected(TxRejectClass cls) { return cls != TxRejectClass::MISSING_INPUTS; }

    /**
     * R4-2 (Core v28.0 net_processing.cpp UpdatedBlockTip: "m_recent_rejects.reset()"
     * on a tip change): the recently_rejected verdicts were taken against the
     * old tip's UTXO/height view. Takes only this class's own mutex (a leaf: no
     * call out while it is held), so it is safe to call from a tip callback.
     */
    void ClearRecentlyRejected();

    /**
     * RemoveInFlight
     *
     * Remove transaction from in-flight tracking.
     * Called when transaction is received or request times out.
     *
     * @param txid Transaction hash
     */
    void RemoveInFlight(const uint256& txid);

    /**
     * CleanupExpired
     *
     * Clean up expired entries to prevent memory growth.
     * Should be called periodically (e.g., every 60 seconds).
     *
     * Removes:
     * - Timed-out in-flight requests (>=TX_REQUEST_TIMEOUT seconds old)
     * - Expired recently_announced entries (>=TX_ANNOUNCE_TTL seconds old)
     * - Expired recently_rejected entries (>=TX_REJECT_TTL seconds old)
     *
     * Production caller: PeriodicRateLimitCleanup() (net.cpp), every 60 s on the
     * socket thread with no net lock held. Prints at most one line per sweep.
     */
    void CleanupExpired();
    void CleanupExpired(TimePoint now);

    /**
     * PeerDisconnected
     *
     * Clear all state for a disconnected peer: its announced set and every request
     * mark it owns (with its counter), and remember the id (MAX_RECENTLY_DISCONNECTED,
     * oldest out first) so that MarkRequested and MarkAnnounced create nothing for it
     * afterwards. Called from CPeerManager::OnPeerDisconnected, the single point every
     * disconnect funnels through. Node ids are never reused.
     *
     * Logs one line, only when it released something, after both erasures, with both
     * counts: "[TX-RELAY] Peer <id> disconnected, removed <A> announcement entries and
     * <B> in-flight request(s)". The mesh harness (p2p_txrelay_disconnect.py) matches
     * the text up to "announcement entries" and reads the second count.
     *
     * @param peer_id The disconnected peer node ID
     */
    void PeerDisconnected(int64_t peer_id);

    /**
     * GetStats
     *
     * Get relay manager statistics for monitoring.
     *
     * @param announced_count Output: Number of peer->tx announcement mappings
     * @param in_flight_count Output: Number of in-flight requests
     * @param recent_count Output: Number of recently announced transactions
     */
    void GetStats(size_t& announced_count, size_t& in_flight_count, size_t& recent_count) const;

    /**
     * As above, plus the sum of the per-peer in-flight counters (equals
     * in_flight_count whenever the counters are in step with tx_in_flight) and the
     * number of recently_rejected entries.
     */
    void GetStats(size_t& announced_count, size_t& in_flight_count, size_t& recent_count,
                  size_t& per_peer_in_flight_total, size_t& rejected_count) const;

    /**
     * As above, plus the number of per-peer announced sets (never more than
     * MAX_ANNOUNCED_PEER_SETS), the number of sets erased so far to make room for a
     * new one at that cap (a counter only; nothing is logged per eviction), and the
     * number of peers that have an entry in the per-peer in-flight counter (a peer with
     * no marks has none).
     */
    void GetStats(size_t& announced_count, size_t& in_flight_count, size_t& recent_count,
                  size_t& per_peer_in_flight_total, size_t& rejected_count,
                  size_t& announced_peer_sets, uint64_t& announced_set_evictions_total,
                  size_t& in_flight_peer_entries) const;
};

#endif // DILITHION_NET_TX_RELAY_H
