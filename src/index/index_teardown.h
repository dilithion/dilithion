// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_INDEX_INDEX_TEARDOWN_H
#define DILITHION_INDEX_INDEX_TEARDOWN_H

// Scope-exit teardown for the node's optional indexes.
//
// Each index runs a sync thread that reads the main-local chain database
// (CBlockchainDB) and, for coinstats, the main-local UTXO set. The normal
// shutdown releases both indexes BEFORE blockchain.Close() (PR-3 N4), but
// `main` had many EARLY exits after the first index was started -- a
// coinstats Init failure, the reindex-acknowledgement refusal, a wallet
// refusal, a failed RPC/P2P start, an escaping exception -- and on every one
// of them main's locals unwound while the sync thread was still running.
// The index globals are only destroyed by the static destructors, AFTER
// main's locals are gone: a use-after-free window on exit.
//
// The fix is structural, not per-site: both node mains declare ONE
// NodeIndexTeardownGuard in main's try-scope, AFTER `blockchain` and
// `utxo_set` and BEFORE the first index is created. Locals are destroyed in
// reverse declaration order, so on ANY exit from that scope -- a return
// that exists today, one added tomorrow, or an exception -- the guard
// stops and releases both indexes before `utxo_set` and `blockchain` are
// destroyed. On the normal path the explicit resets already ran and the
// guard's resets are no-ops. `scripts/check_index_teardown_guard.sh` pins
// the declaration's position in both mains.
//
// ReleaseNodeIndexes() is also callable directly: an early exit that tears
// down a GLOBAL the sync thread reads (Dilithion::g_chainParams) before it
// returns must release the indexes FIRST -- the guard runs only at scope
// exit, after that delete.
//
// Order: txindex, then coinstats (the normal teardown's order). Each release
// DETACHES the index from its global while holding cs_main, then destroys it
// -- the destructor Stop()s (joins) the sync thread -- with cs_main released
// (v4.6.0 lane A, A2: ReleaseTxIndexGlobal / ReleaseCoinStatsIndexGlobal).
// A bare `g_tx_index.reset()` wrote the global with no synchronisation
// against the chain callbacks that read it under cs_main, and the destructor
// joins only the sync thread, not a callback already inside the index: a
// use-after-free window at every release. The caller must NOT hold cs_main
// (the join inside would deadlock); no node main does. Both calls are
// noexcept, so the guard is safe to run during stack unwinding.
//
// QUIESCENCE, stated per caller class (so a PASS does not imply more):
//   * chain callbacks -- excluded BY THE LOCK: in flight -> the detach waits
//     it out; later -> it reads null.
//   * the index's own sync thread -- joined by the destructor.
//   * RPC handlers -- NOT excluded by the lock (they read the global without
//     cs_main). Excluded by ORDERING: every release in the mains runs after
//     the RPC server is stopped or before it exists. The residual is named in
//     CRPCServer::RPC_GetIndexInfo's race-safety note.
// scripts/check_index_teardown_guard.sh rejects a bare reset / release /
// reassignment of either global in a node main (rule 6).

#include <index/coinstatsindex.h>
#include <index/tx_index.h>

inline void ReleaseNodeIndexes() noexcept {
    ReleaseTxIndexGlobal();
    ReleaseCoinStatsIndexGlobal();
}

class NodeIndexTeardownGuard {
public:
    NodeIndexTeardownGuard() = default;
    ~NodeIndexTeardownGuard() { ReleaseNodeIndexes(); }
    NodeIndexTeardownGuard(const NodeIndexTeardownGuard&) = delete;
    NodeIndexTeardownGuard& operator=(const NodeIndexTeardownGuard&) = delete;
};

#endif // DILITHION_INDEX_INDEX_TEARDOWN_H
