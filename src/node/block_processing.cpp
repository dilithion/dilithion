// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <node/block_processing.h>
#include <node/parent_walk_log.h>
#include <node/blockchain_storage.h>
#include <node/peer_mik_tracker.h>
#include <consensus/vdf_validation.h>
#include <consensus/connect_checks.h>  // ShouldRunVDFArrivalPreflight (MEDIUM-2 dedup gate)
#include <node/block_index.h>
#include <node/block_validation_queue.h>
#include <node/fork_manager.h>
#include <net/port/sync_coordinator.h>  // Phase 6 PR6.5a: routes via ISyncCoordinator
#include <node/utxo_set.h>
#include <node/mempool.h>  // HandleCmpctBlock: GetOrderedTxs
#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <consensus/tx_validation.h>
#include <core/node_context.h>
#include <core/chainparams.h>
#include <util/time.h>
#include <net/peers.h>
#include <net/banman.h>
#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/orphan_manager.h>
#include <net/headers_manager.h>
#include <net/async_broadcaster.h>
#include <net/net.h>
#include <net/protocol.h>
#include <net/connman.h>
#include <api/metrics.h>
#include <miner/controller.h>
#include <wallet/wallet.h>

#include <util/logging.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <functional>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

// Format a 32-bit value as lower-case hex into a LOCAL buffer. Streaming the
// hex / dec manipulators into the shared std::cerr changes the stream's global
// format state, which races with every other thread writing to it; these
// refusal lines are reachable from several threads at once. "%x" with no
// padding prints exactly what the manipulator printed, so the text is unchanged.
static std::string HexU32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%x", static_cast<unsigned int>(v));
    return buf;
}

// NodeState struct (defined in globals.cpp, duplicated here for extern declaration)
struct NodeState {
    std::atomic<bool> running{false};
    std::atomic<bool> new_block_found{false};
    std::atomic<bool> mining_enabled{false};
    CMiningController* miner{nullptr};
    CWallet* wallet{nullptr};
};

// External globals (used throughout codebase, thread-safe via internal mutexes)
extern CChainState g_chainstate;
extern NodeState g_node_state;

// ---------------------------------------------------------------------------
// Per-peer fork block tracking (P2P policy, NOT consensus)
// ---------------------------------------------------------------------------
// Tracks how many competing-chain blocks each peer relays. If a peer relays
// too many fork blocks (>10 in a 5-minute window), it receives a misbehavior
// penalty.  This deters private fork mining and broadcasting.
static struct PeerForkTracker {
    std::mutex mutex;
    std::map<int, int> counts;  // peer_id -> fork block count
    std::chrono::steady_clock::time_point lastDecay;

    static constexpr int THRESHOLD = 10;           // Fork blocks before penalty
    static constexpr int DECAY_INTERVAL_SEC = 300;  // Decay every 5 minutes

    void RecordForkBlock(int peerId, NodeContext& ctx) {
        bool shouldPenalize = false;
        {
            std::lock_guard<std::mutex> lock(mutex);

            // Periodic decay: halve all counters every 5 minutes
            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration_cast<std::chrono::seconds>(now - lastDecay).count() >= DECAY_INTERVAL_SEC) {
                for (auto& [id, count] : counts) {
                    count /= 2;
                }
                lastDecay = now;
            }

            counts[peerId]++;
            if (counts[peerId] >= THRESHOLD) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ForkTracker] Peer " << peerId
                              << " relayed " << counts[peerId]
                              << " fork blocks — applying misbehavior penalty" << std::endl;
                counts[peerId] = 0;  // Reset after penalty
                shouldPenalize = true;
            }
        }
        // Call Misbehaving outside the mutex to avoid lock-order risks
        if (shouldPenalize && ctx.peer_manager) {
            ctx.peer_manager->Misbehaving(peerId, 0, MisbehaviorType::EXCESSIVE_FORK_BLOCKS);
        }
    }
} s_forkTracker;

// ---------------------------------------------------------------------------
// Hardcoded Sybil ban list: DilV March 30, 2026 attack (97 MIKs)
// One operator created 97 identities and mined 698 blocks (12.4% of supply)
// in a single 13-hour window. All confirmed via forensic analysis:
// - Identical 1:1 address-to-block ratio (new address every block)
// - All active only in blocks 1543-2631 (March 30 09:22-23:14 UTC)
// - 70.2% consecutive blocks (gap=1)
// ---------------------------------------------------------------------------
static const char* HARDCODED_BANNED_MIKS[] = {
    "07a15b1fda57bde1528053af9179259b7ffdf618",
    "1382eb69cc2ba25be09df59386afbdcfdca33c39",
    "143658c6e84262883b976d50d80e17271c8c797b",
    "15753ce782c421fbcaa35e6ef25e7a9efd8b6798",
    "16cdcd49af1fbaca4ef74c04e6ce8ba6ab2631a7",
    "211e948c67cb7c921b3d83401f0654bd852b97a4",
    "22d9929ad567ceaa04c05252f1141e6facc66d41",
    "2f70042cd51b05dbb53fd8e216a1a6625adbb1a3",
    "32462815e1f2b6d465fddf86432920a9f24d4fc8",
    "392ffb18cdfd0d656d38e2ad6c01d0483c316a5b",
    "3a3123d8cd40e54da9961ad46fca3295ad2b0612",
    "3b88a1416e3da53e10b2ec084f07dea96b3caec4",
    "3fcac01ad86e7783d4acca31a7ce5eae02d5a737",
    "40342ee387029399d2766e56e74e31e49548126c",
    "43f011daa32194cd863bfe8eb544d1b1b6a9c778",
    "4588be4d68cd77e67c83e315b60c8e3dbd4bc207",
    "4937fabc53031b0063b1810eff87a24ccf63e07e",
    "4bbc43dc118d7bc27c7fb62051afc3359315427a",
    "4d1b9e435e972fce96f518ccda84835106f267fd",
    "56aed37350a69f174b052257d4afb163cc569dd9",
    "589cabca22ba9d9d5fdd76a492dd891d23291e37",
    "5aacfdad89569709ea67db85f7450923bcfed875",
    "5b1830676b592574d3b091c75a75a2ee5a8b8972",
    "5cbfadccd8620dfa686137537038eabf880acf8c",
    "6121bb3600623c0dd86daff64238207db8c5201e",
    "6332541d823aceecf45f82cd7b1d011dd8e392bf",
    "666028abb676a4a5574ab358db106a62e504ee6f",
    "6833f81601a7ef3807b1dcbba4edfb2b469e9fa7",
    "68c6629cc458ca8642c611da8825bd11b608868a",
    "6a80a261591c3fe9150c51c2da31b529637160f7",
    "6f91ff9260d3b1e0633287066dc92b75a32f7d64",
    "6fbb2212684cd11b481eef39c2a2a91f287b73c6",
    "71530bf0bf3cd11d9e7ee4d840e58a2297691433",
    "72df1a7ed049ae851f5c9537a913a47d939b44dc",
    "7899dd8a1e57f1c4afb16e38eaa7213c0dc64a83",
    "7d892d4ab74e5575188b6badab9676cc64aae320",
    "81b009b01c73862f941282b717402cf6377e6c63",
    "83dd12cb97a30fd1e5085f77b830d0fb4f2a1dfe",
    "855b2ab535f4deb72e49a4087e60925ba808dc21",
    "85d52d5e6f0f58c145066df9ecc5b25e919c833f",
    "8a8c5c4ed3df83f2942597fa4a2c04898354673f",
    "8bb67d74f95193168c900ce225e90952ea50798c",
    "8eedb27daf1585410962ca02f8a2faaef0790119",
    "915b2fa8c55f97554085482329ec41daf2b24257",
    "958ef4879b8ed61003d565046e23c945e177a84d",
    "96a7af8b36f55002aff8ed4bb8a64f00505d4e20",
    "96e65340959b6577bb84f9680721597772f3b00a",
    "9a9fc953323c8a594d19298bdfa5ae259dd797c5",
    "9d9eecf0ab8307a39744d775629fcfc20363619c",
    "9f92f3696abb60d4ea3c2acd3987118684be2b34",
    "a04247f80fc02613c6b93e5658225b842338e494",
    "a0d0b05c224846e5482efbe4d6f9857cb95fcb1b",
    "a3219c068d1890ff23eb1ec230bf5de460dd54ce",
    "a5f43e95e988136e2a6b88167641e8affefecd64",
    "a7aeef53c0e3e7851def7c50c3e75df8c4981017",
    "a8d752238f8576c1148ed5a61a54607864606ce2",
    "ab690eba0a2f56faf59c0c130913ae946e4ba1fa",
    "abb98db15179ded901648bc20eb6d9741b59c971",
    "b7d30cfed74c1555bf1160e2256b6cf87c973b9d",
    "b85248a1e6d1dc1e49a882ba3e7cd5d61d383e08",
    "b8e544ac2ce9098eead7a1e37f473b9a09e51b6b",
    "b9516a2e4bbbadb57a24d1ad2f8c4645c7418041",
    "b999bd9444ecbe0eedd5e35c219ceab77298599c",
    "be7c3f02caf635d3d2db5251ec35bbe23bceb3b6",
    "bf4f0a11b757afa8f125a7a9d3d75598f3ba2bad",
    "c116dc13321f14e6ca367c029951738956d9e987",
    "c3015b97997c86127920254f98509926f267962e",
    "c4282edfa14bfe3d3f43321661d58abc259a3304",
    "c81581bb2cbc322ae27f869e180d9cc295af7b39",
    "c9027dad7595025517ea3b00a3cfef6cf0ed1426",
    "ce6d413f3ff0e4b145de437bf460d0804a737adb",
    "d01dce74783e6b1903361bedccfad754daa30066",
    "d13a3777266c814ee9310dfe4fce5f161dfc824c",
    "d2db717b17a914abca3aaf66ef064aa0f2b3ef2b",
    "d468861db4492b691e510091c877e9a1c9ad55b4",
    "dcfc5f9d4b35c19193a8cbb6b7d20e1d26327249",
    "dd2b01eeefb3f09b7dba699f432fe5212098e263",
    "dd46ccfa2a237bbac42f24c679a075a481cf98b8",
    "de3d7cadf1ee96b3a0eb22b4dc2f90e03a37d15a",
    "e3768997759f6a3b9e3dd639791f9b04c0681cc4",
    "e3c478423c5e0b0cc16f2dd0dfff13b31da00246",
    "e7be40b85ba4061a810205f7fb850be95c524b0f",
    "ea687388c2f0a2de07c39b3043db0fa4d43f6e39",
    "eb2ae41318016d4969d087fbc93c6ffd804e1d3a",
    "eca8acae259c44446c86c5d57b105e9fa9ac0be4",
    "edce6b7f9d8748a37ede0cc83c2aec520f1dd273",
    "edf05cea505d408a2f075c640ef1aec882e19beb",
    "ee17ce2a0d2c7a13455f5b660ea46cc0fed060ba",
    "ee499856ab7cc466469f3f10211126499044f7be",
    "ee5a8dfc72208003ec208267c82927c79afa6f5a",
    "eeb5e8fe894a5be3faffde1ae7d67b5492aade6d",
    "f085ee4769ea03400fd17bc305ea679c90808e63",
    "f77241bbbe1ed12d58d3c597c3d19447133e6126",
    "f9dc7ed21d764c9e0e75f1a03fe42a645752b784",
    "fc57d1ba6e08b2743b96bf5e5c0ab10fbcb11061",
    "fd12ef5effe930387c89aff09f2e24c9180f8935",
    "fe4fa16cf2229555b64a7068b58db7e877927bfb",
    nullptr  // sentinel
};

// ---------------------------------------------------------------------------
// Banned MIK identities (node policy, NOT consensus)
// ---------------------------------------------------------------------------
// Blocks from banned MIKs are rejected locally and not relayed.
// Managed via RPC: banmik / unbanmik / listbannedmiks
static struct BannedMIKSet {
    std::mutex mutex;
    std::set<std::string> banned;  // MIK hex strings (40 chars)

    BannedMIKSet() {
        // Load hardcoded Sybil bans at startup
        for (int i = 0; HARDCODED_BANNED_MIKS[i] != nullptr; i++) {
            banned.insert(HARDCODED_BANNED_MIKS[i]);
        }
    }

    bool IsBanned(const std::string& mikHex) {
        std::lock_guard<std::mutex> lock(mutex);
        return banned.count(mikHex) > 0;
    }

    void Add(const std::string& mikHex) {
        std::lock_guard<std::mutex> lock(mutex);
        banned.insert(mikHex);
    }

    void Remove(const std::string& mikHex) {
        std::lock_guard<std::mutex> lock(mutex);
        banned.erase(mikHex);
    }

    std::vector<std::string> List() {
        std::lock_guard<std::mutex> lock(mutex);
        return std::vector<std::string>(banned.begin(), banned.end());
    }
} g_bannedMIKs;

// Public accessors for RPC
void BanMIK(const std::string& mikHex) { g_bannedMIKs.Add(mikHex); }
void UnbanMIK(const std::string& mikHex) { g_bannedMIKs.Remove(mikHex); }
std::vector<std::string> ListBannedMIKs() { return g_bannedMIKs.List(); }
bool IsMIKBanned(const std::string& mikHex) { return g_bannedMIKs.IsBanned(mikHex); }

// Chain tip update callback (set by main node at startup)
static ChainTipUpdateCallback g_chain_tip_callback = nullptr;

void SetChainTipUpdateCallback(ChainTipUpdateCallback callback) {
    g_chain_tip_callback = callback;
}

/**
 * @brief Resolve orphan children whose parent now has a CBlockIndex.
 *
 * When a block is added to mapBlockIndex (via fork staging or normal activation),
 * any orphan blocks waiting for it as their parent can now be processed.
 * This function extracts each orphan child from the pool and recursively calls
 * ProcessNewBlock, which cascades to grandchildren automatically.
 *
 * Called from:
 *   - Fork staging path (out-of-order arrivals during fork recovery)
 *   - Fork switch success path (intermediate blocks connected during reorg)
 *   - Normal path (existing Phase 7 orphan resolution)
 */
static void ResolveOrphanChildren(
    const uint256& parentHash,
    NodeContext& ctx,
    CBlockchainDB& db)
{
    if (!ctx.orphan_manager) return;

    std::vector<uint256> children = ctx.orphan_manager->GetOrphanChildren(parentHash);
    if (children.empty()) return;

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[ForkOrphan] Resolving " << children.size()
                  << " orphan children of " << parentHash.GetHex().substr(0, 16)
                  << "..." << std::endl;

    for (const uint256& orphanHash : children) {
        CBlock orphanBlock;
        if (ctx.orphan_manager->GetOrphanBlock(orphanHash, orphanBlock)) {
            // Erase from orphan pool BEFORE processing to avoid re-entry
            ctx.orphan_manager->EraseOrphanBlock(orphanHash);
            uint256 orphanBlockHash = orphanBlock.GetHash();
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ForkOrphan] Processing orphan child "
                          << orphanBlockHash.GetHex().substr(0, 16) << "..." << std::endl;
            ProcessNewBlock(ctx, db, -1, orphanBlock, &orphanBlockHash);
        }
    }
}

// Is `stored` (a header the headers manager holds under some hash) THIS
// block's header? The one identity predicate for every hash this function
// adopts from outside the block's own bytes: the by-height borrow (audit
// CON-10) and a caller's precomputed hash. Every field of the header,
// including the two VDF fields, must match; field-equal headers hash equal.
static bool StoredHeaderIsThisBlock(const CBlockHeader& stored, const CBlockHeader& block)
{
    return stored.nVersion      == block.nVersion
        && stored.hashPrevBlock  == block.hashPrevBlock
        && stored.hashMerkleRoot == block.hashMerkleRoot
        && stored.nTime          == block.nTime
        && stored.nBits          == block.nBits
        && stored.nNonce         == block.nNonce
        && stored.vdfOutput      == block.vdfOutput
        && stored.vdfProofHash   == block.vdfProofHash;
}

// Does the block's BODY commit to its HEADER? The predicates ConnectTip itself
// applies (ConnectBlockChecks), in its order: the shared decoder (which also
// enforces the coinbase form and refuses a zero tx count), BuildMerkleRoot ==
// the header's hashMerkleRoot, no duplicate txid (a duplicated merkle subtree
// means a duplicated txid). Each is a pure function of the block bytes. The
// in-block double-spend check is deliberately NOT here: a committing body that
// double-spends is judged by ConnectTip (CHECK 4). On failure: the reason, and
// the reject code for it.
static bool BlockBodyCommitsToHeader(const CBlock& block, std::string& error, uint8_t& rejectCode)
{
    CBlockValidator validator;
    std::vector<CTransactionRef> transactions;
    if (!validator.DeserializeBlockTransactions(block, transactions, error)) {
        rejectCode = REJECT_INVALID;
        return false;
    }
    if (!validator.VerifyMerkleRoot(block, transactions, error)) {
        rejectCode = REJECT_INVALID;
        return false;
    }
    if (!validator.CheckNoDuplicateTransactions(transactions, error)) {
        rejectCode = REJECT_DUPLICATE;
        return false;
    }
    return true;
}

// ============================================================================
// THE STORED-BYTES PROTOCOL (contract Amendment L1-D)
// ============================================================================
// Bitcoin Core stores a block's data and changes its block index under cs_main
// (AcceptBlock -> SaveBlockToDisk -> ReceivedBlockTransactions;
// ResetBlockFailureFlags), so no connect, disconnect or other index change
// can see a half-done store. This file follows that discipline for every
// judgement of the bytes stored under a hash that is followed by an act on
// those bytes AND on the hash's index: EVICT (a local re-feed whose bytes fail
// the gate), REPAIR and the repairblocks RPC (StoreCommittingBlockBytes). Each
// runs as ONE critical section, in this lock order:
//
//     cs_main (CChainState::MainLockGuard)  ->  block-bytes mutex  ->  cs_db
//
// Inside it the index is resolved, the connected-key exclusion is tested, the
// stored bytes are read and judged, the bytes are written or erased, and the
// index changes (HAVE_DATA, the validity level, the failure stamp through
// MarkBlockAsValid) are made and persisted. Nothing is judged under one hold
// and acted on under another, so every act is on the state that was judged:
// ActivateBestChain, ConnectTip, DisconnectTip and every chain-state method
// that changes an index take cs_main, and every writer or eraser of bytes
// either takes the block-bytes mutex or holds cs_main, so none of them can
// land inside the section. Two writers hold ONLY cs_main: the VDF-fact repair
// (CChainState::OnVDFFactFault's EraseBlock and AcceptVDFFactRepairBlock's
// WriteBlock, chain.cpp). They are excluded from every section because each
// section holds cs_main for its whole duration. They are NOT mutually
// excluded from the bytes-only writers (the bytes lock does not stop a
// cs_main-only writer, and holding cs_main does not stop a bytes-only one), and
// they need not be, because a race between them is harmless: every store under
// a key writes a body that already passed the commitment gate for that key's
// header (BlockBodyCommitsToHeader: merkle root and no duplicate txid; the
// repair adds the double-spend check), so two stores that overlap write the
// same block and whichever lands last leaves the same bytes. That holds because
// the gate plus the key bind EVERY serialized byte of the stored value
// (CBlockchainDB::WriteBlock, blockchain_storage.cpp:227-330): the header
// fields it writes (version, prev, merkle root, time, bits, nonce, and for VDF
// blocks vdfOutput and vdfProofHash, never the proof itself) are the bytes the
// key hashes (CBlockHeader::GetHash, block.cpp:92: the 80 or 144 header
// bytes); the rest is vtx, which DeserializeBlockTransactions
// (validation.cpp:175-290) must consume exactly (an extra-bytes tail is
// refused) through minimal-encoding-only CompactSize decoding
// (transaction.cpp:341-380), and CTransaction::Serialize
// (transaction.cpp:52-95) covers every field including scriptSig, so a tx's
// txid, and through the merkle root the header, fixes its bytes. Nothing in the
// value is outside that commitment (no extra body field, no signature blob, no
// checksum-only slack: the checksum is a pure function of the data). The one
// act that removes bytes, the repair's EraseBlock, runs under cs_main and only
// on bytes that fail the identity re-check, and a bytes-only writer stores only
// when the key is absent (check and store share one bytes-lock hold), so it
// cannot be writing over the bytes being erased. Ordering: the repair's
// re-check read and its EraseBlock are one cs_main hold; a bytes-only store that
// lands after that read must have found the key absent, but the read found it
// present and only the repair erases, so no bytes-only store can fall between
// the read and the erase; a store after the erase lands whole on an absent key. The repair writers deliberately do NOT
// take the non-recursive bytes mutex: a fault hook reached from inside a
// section would self-deadlock, and it would add an edge to the lock order.
//
// The block-bytes mutex stays a LEAF for the writers that run OUTSIDE cs_main
// (PHASE 3's missing-bytes save, PHASE 4, the validation queue's two stores):
// they take it alone, and nothing but cs_db is acquired while it is held. So
// the only edge it adds is cs_main -> bytes, and nothing takes cs_main while
// holding it: no cycle.
//
// Inside the section NOTHING may take cs_headers or call the headers manager
// (cs_headers -> cs_main exists on the header path, so the reverse edge would
// close the P2P-14/15 cycle), call ActivateBestChain or any method that
// queues a tip notification, re-enter ProcessNewBlock or
// ResolveOrphanChildren, or touch the network. cs_main is a recursive mutex
// (chain.h, BUG #200), so the chain-state calls made inside the section
// (GetBlockIndex, ReconsiderBlockImpl -> MarkBlockAsValid, and
// InvalidateChainTipsCache, which take only cs_main) re-acquire it safely.
// No caller of ProcessNewBlock holds cs_main (thread census,
// the lane L1 fold-2 thread census). The repairblocks handler runs under the
// RPC server's handler mutex (CRPCServer::ExecuteRPC, m_handlersMutex), which
// adds the edge m_handlersMutex -> cs_main; nothing under cs_main takes that
// mutex, so it closes no cycle. Each section ends with cs_main free: the
// activation that follows it runs unlocked, as TipNotifyDrain requires.
static std::mutex g_block_bytes_mutex;
std::mutex& StoredBlockBytesMutex()
{
    return g_block_bytes_mutex;
}

// Stamp clears that are owed but could not be persisted. A failure stamp on a
// hash whose stored bytes EVICT erased or REPAIR replaced was earned by bytes
// that are gone, so it must be cleared; MarkBlockAsValid keeps the stamp, in
// memory and on disk, when its write fails. The obligation is recorded here
// and retried, under cs_main: by the next committing arrival of the hash
// (SettleOwedClearForHash), and by a rate-limited tick (RetryOwedStampClears)
// that a committing arrival of any block runs at most once per
// kOwedStampClearsTickInterval, for at most kOwedStampClearsPerTick entries,
// EXCEPT that the first obligation recorded after none were owed makes the next
// arrival run the tick at once (ClearStampOfRemovedBytes resets last_tick when
// it records into an empty set). So a tick that drains the set, followed by a
// clear failure that refills it, can be followed by a second tick inside one
// interval: the interval is a bound per non-empty stretch, not a global one.
// Same-hash settlement (SettleOwedClearForHash) is outside the tick budget. In memory only: after a restart the loader does not
// load an off-chain index (the lane L1 startup-loader off-chain finding), so
// the next arrival indexes the block afresh. GUARDED BY cs_main (all three:
// g_owed_stamp_clears, g_owed_stamp_clears_cursor, g_owed_stamp_clears_last_tick).
//
// Worst-case cs_main hold the tick adds: kOwedStampClearsPerTick x (one read
// of a stored value of at most MAX_BLOCK_SIZE + header, its SHA3 checksum, a
// header compare, and a decode + merkle + duplicate-txid judge of the stored
// body), at most once per kOwedStampClearsTickInterval (see the exception
// above: one extra tick per drain-and-refill). MEASURED on a 3.68 MB
// body: the read and compare about 17 ms, a decode-and-judge pass about 60 ms
// (l1d_1g_*), so about 2 x 80 ms per 10 s.
static std::set<uint256> g_owed_stamp_clears;
static constexpr size_t kOwedStampClearsPerTick = 2;
static constexpr std::chrono::seconds kOwedStampClearsTickInterval{10};
// Where the next tick starts: each tick resumes after the last entry it
// visited (wrapping), so entries that cannot be cleared yet (e.g. over an
// unreadable value) never starve the rest.
static uint256 g_owed_stamp_clears_cursor;
// When the tick last ran; the zero time point means "run at the next arrival".
static std::chrono::steady_clock::time_point g_owed_stamp_clears_last_tick{};

#ifdef DILITHION_TEST_HOOKS
static std::function<void(const char*)> g_test_stored_bytes_pause;
void SetTestStoredBytesPause(std::function<void(const char* point)> pause)
{
    g_test_stored_bytes_pause = std::move(pause);
}
#define STORED_BYTES_TEST_PAUSE(point)                          \
    do {                                                        \
        if (g_test_stored_bytes_pause) g_test_stored_bytes_pause(point); \
    } while (0)
void TestOnlyResetOwedStampClears()
{
    CChainState::MainLockGuard mainLock(g_chainstate);
    g_owed_stamp_clears.clear();
    g_owed_stamp_clears_cursor = uint256();
    g_owed_stamp_clears_last_tick = std::chrono::steady_clock::time_point{};
}
void TestOnlyExpireOwedStampClearsTick()
{
    CChainState::MainLockGuard mainLock(g_chainstate);
    g_owed_stamp_clears_last_tick = std::chrono::steady_clock::time_point{};
}
static std::function<void()> g_test_identity_verdict_pause;
void SetTestIdentityVerdictPause(std::function<void()> pause)
{
    g_test_identity_verdict_pause = std::move(pause);
}
#define IDENTITY_VERDICT_TEST_PAUSE()                                      \
    do {                                                                   \
        if (g_test_identity_verdict_pause) g_test_identity_verdict_pause(); \
    } while (0)
static std::function<void()> g_test_identity_action_pause;
void SetTestIdentityActionPause(std::function<void()> pause)
{
    g_test_identity_action_pause = std::move(pause);
}
#define IDENTITY_ACTION_TEST_PAUSE()                                       \
    do {                                                                   \
        if (g_test_identity_action_pause) g_test_identity_action_pause();  \
    } while (0)
#else
#define STORED_BYTES_TEST_PAUSE(point) do {} while (0)
#define IDENTITY_VERDICT_TEST_PAUSE() do {} while (0)
#define IDENTITY_ACTION_TEST_PAUSE() do {} while (0)
#endif

// v4.6.0 activation discipline (D-15), panel LF-1 / LF-2 (2026-10-07) and R2-1
// (2026-10-08). The ONE arrival identity verdict both arrival sites act on
// (ProcessNewBlock PHASE 2 and CBlockValidationQueue::QueueBlock). True only
// when the block's identity verdict is FAIL against an identity DB that holds
// its parent's ancestry, and the block is not already connected; when it is
// true and `headers` is non-null, the block's header HAS BEEN invalidated in
// memory, atomically with that premise and verdict.
//
// The verdict reads g_identityDb, which ConnectTip (its connect callbacks) and
// DisconnectTip mutate under cs_main. So the FAIL that is acted on is computed
// under the SAME cs_main hold as the premise (LF-1), and the invalidation runs
// INSIDE that hold too (R2-1): a reorg between the verdict and the action could
// otherwise connect the block, or reconnect its MIK registration, and a stale
// verdict would be acted on. The first, unlocked call is a pre-filter only, so
// an honest block never pays a lock hold for the signature work; only a block
// that fails it is judged again under the locks.
//
// LOCK ORDER (verified against source, not carried over): cs_headers FIRST,
// then cs_main. chain.h MainLockGuard "LOCK ORDER" (the one rule)
// records the live forward edge cs_headers -> cs_main (ProcessHeaders
// holds cs_headers at headers_manager.cpp:565 and reaches cs_main through
// ProcessNewHeader) and the removal of the only reverse edge (P2P-14/15).
// (FORWARD = cs_headers -> cs_main; rule: chain.h MainLockGuard LOCK ORDER.)
// cs_main has no position in net.h:459-462's cs_headers -> cs_vNodes ->
// cs_peers -> cs_nodes chain (net.h, "cs_main has no position WITHIN this four-mutex order"); nothing here
// takes a lock from that chain. CHeadersManager::InvalidateHeaderIf takes
// cs_headers and calls `judge`, which takes cs_main and, only while holding it,
// commits the invalidation. Under both locks the verdict takes only
// CIdentityDB::m_mutex (GetMIKPubKey, identity_db.cpp), a leaf: identity_db.cpp
// calls nothing that locks.
//
// Active-chain membership is an ancestry check from the tip (LF-2), not the
// BLOCK_VALID_CHAIN bit: in Core that is a validity LEVEL, and here the bit is
// also OR-merged from another index entry (chain.cpp, AddBlockIndex merge), so
// it is not a membership test by construction.
//
// Caller of this helper holds cs_main.
static bool IdentityFailHoldsUnderMain(CChainState& chainstate, const CBlock& block, const uint256& blockHash,
                                       int blockHeight, int dfmpActivationHeight, bool fIBD, bool fAnchored)
{
    const CBlockIndex* pTip = chainstate.GetTip();
    const CBlockIndex* pPrev = chainstate.GetBlockIndex(block.hashPrevBlock);
    if (pTip == nullptr || pPrev == nullptr || pPrev->nHeight > pTip->nHeight ||
        pTip->GetAncestor(pPrev->nHeight) != pPrev) {
        return false;   // the parent is not on the active chain: advisory
    }
    const CBlockIndex* pSelf = chainstate.GetBlockIndex(blockHash);
    if (pSelf != nullptr && pSelf->nHeight <= pTip->nHeight && pTip->GetAncestor(pSelf->nHeight) == pSelf) {
        return false;   // already connected: not judged again
    }
    return CheckDFMPIdentity(block, blockHash, block.nBits, blockHeight, dfmpActivationHeight, fIBD, fAnchored)
           == DFMPIdentityVerdict::FAIL;
}

bool DFMPIdentityFailIsActionable(CChainState& chainstate, CHeadersManager* headers, const CBlock& block,
                                  const uint256& blockHash, int blockHeight, int dfmpActivationHeight, bool fIBD,
                                  bool fAnchored)
{
    if (block.IsVDFBlock()) return false;
    if (CheckDFMPIdentity(block, blockHash, block.nBits, blockHeight, dfmpActivationHeight, fIBD, fAnchored)
        != DFMPIdentityVerdict::FAIL) {
        return false;
    }
    IDENTITY_VERDICT_TEST_PAUSE();
    auto judge = [&](const std::function<void()>& commit) {
        CChainState::MainLockGuard mainLock(chainstate);
        if (!IdentityFailHoldsUnderMain(chainstate, block, blockHash, blockHeight, dfmpActivationHeight, fIBD,
                                        fAnchored)) {
            return;
        }
        IDENTITY_ACTION_TEST_PAUSE();
        commit();   // still under cs_main (and cs_headers): atomic with the premise
    };
    if (headers == nullptr) {   // nothing to invalidate; the verdict alone
        bool fail = false;
        judge([&] { fail = true; });
        return fail;
    }
    return headers->InvalidateHeaderIf(blockHash, judge);
}

// Is H's index connected (chain-level validity)? An arrival never changes the
// bytes stored under a connected hash: EVICT would leave the active chain with
// a block it cannot read back (DisconnectTip, getdata), and whether the
// connected state was built from the stored body cannot be told from an
// arrival. This relies on the startup loader indexing every block of the best
// chain with chain-level validity (both node mains; the loader boundary is
// pinned by the A-27 [control] arms): a connected block with no index in
// memory would not be recognised here. (BLOCK_VALID_* is a LEVEL in the low 3
// bits, not a flag, so it is compared through BLOCK_VALID_MASK.)
static bool IndexIsConnected(const CBlockIndex* pidx)
{
    return pidx != nullptr
        && (pidx->nStatus & CBlockIndex::BLOCK_VALID_MASK) >= CBlockIndex::BLOCK_VALID_CHAIN;
}

// What the bytes stored under `hash` are, relative to the arriving `block`
// whose hash `hash` is.
enum class StoredBytes {
    NONE,              // nothing is stored under the hash
    UNREADABLE,        // a read or database error: cannot be judged, so nothing may change
    SAME,              // byte-identical to the arriving block (header and body)
    OTHER_HEADER,      // another header (field-equal headers hash equal): not this block
    FAILS_COMMITMENT,  // this block's header, and a body that fails the commitment predicate
    COMMITS,           // this block's header, and a different body that commits to it
};

// Reads and judges the bytes stored under `hash`. The stored body is decoded
// only when the header matches and the bytes differ from the arriving block's,
// the twin shape left by an older binary; every other case costs one read and
// a comparison. A failed read is UNREADABLE, never "not this block": it says
// nothing about what the stored bytes are (a transient error, a corrupted
// value, or a value the reader refuses), so no stamp is ever attributed to
// them (see StoreCommittingBlockBytes). Caller holds cs_main and then the
// block-bytes lock, and has established that `block` commits to its header.
static StoredBytes JudgeStoredBytes(CBlockchainDB& db, const uint256& hash, const CBlock& block)
{
    if (!db.BlockExists(hash)) {
        return StoredBytes::NONE;
    }
    CBlock stored;
    if (!db.ReadBlock(hash, stored)) {
        return StoredBytes::UNREADABLE;
    }
    if (!StoredHeaderIsThisBlock(stored, block)) {
        return StoredBytes::OTHER_HEADER;
    }
    if (stored.vtx == block.vtx) {
        return StoredBytes::SAME;
    }
    std::string storedErr;
    uint8_t storedCode = REJECT_INVALID;
    return BlockBodyCommitsToHeader(stored, storedErr, storedCode) ? StoredBytes::COMMITS
                                                                   : StoredBytes::FAILS_COMMITMENT;
}

// Are the bytes stored under `hash` byte-identical to the arriving `block`?
// Used by EVICT, whose arriving block has just FAILED the gate: identical
// stored bytes fail the same pure predicate, so they are never a valid body
// for this header, and no stored body is decoded. A failed read is "no".
// Caller holds the block-bytes lock.
static bool StoredBytesAreThisArrival(CBlockchainDB& db, const uint256& hash, const CBlock& block)
{
    if (!db.BlockExists(hash)) {
        return false;
    }
    CBlock stored;
    if (!db.ReadBlock(hash, stored)) {
        return false;
    }
    return StoredHeaderIsThisBlock(stored, block) && stored.vtx == block.vtx;
}

// Clears the failure stamp on `pidx`, which was earned by bytes that are no
// longer stored under `hash` (EVICT erased them, or REPAIR replaced them).
// Caller holds cs_main. MarkBlockAsValid clears the target and its descendants
// and persists them as ONE atomic batch, or keeps every flag (in memory and on
// disk) when that write fails; in that case the clear is recorded as owed and
// retried (g_owed_stamp_clears). The clear counts only when it persisted
// (ReconsiderBlockImpl's result) AND the target is no longer invalid. Returns
// true when the stamp is gone. ReconsiderBlockImpl clears BLOCK_FAILED_CHILD as
// well; that is safe because an invalid ANCESTOR still blocks the block: the
// legacy reorg refuses a connect path that holds any invalid block
// (ActivateBestChain's "Skipping reorg" check), and the opt-in selector's
// FindMostWorkChainImpl re-marks a leaf with an invalid ancestor
// BLOCK_FAILED_CHILD.
// Provenance (an assumption, stated): a stamp is attributed to the removed
// bytes. A HEADER-earned stamp (the VDF preflight) cannot reach REPAIR, whose
// arrival fails the same preflight first; EVICT can clear one, but EVICT also
// drops BLOCK_HAVE_DATA, so the index cannot be activated before the next
// arrival of that header, which fails the preflight and is stamped again.
// The callers hold the block-bytes mutex: everything this calls takes only the
// recursive cs_main (and CBlockchainDB's leaf cs_db), CHECKED by
// vdf_connect_tests l1d_stamp_clear_call_graph_takes_only_cs_main.
static bool ClearStampOfRemovedBytes(const uint256& hash, CBlockIndex* pidx)
{
    const bool persisted = g_chainstate.ReconsiderBlockImpl(hash);
    g_chainstate.InvalidateChainTipsCache();
    if (persisted && !pidx->IsInvalid()) {
        g_owed_stamp_clears.erase(hash);
        return true;
    }
    if (g_owed_stamp_clears.empty()) {
        g_owed_stamp_clears_last_tick = std::chrono::steady_clock::time_point{};
    }
    g_owed_stamp_clears.insert(hash);
    std::cerr << "[ProcessNewBlock] CRITICAL: the failure stamp of block " << hash.GetHex()
              << " was earned by bytes that are no longer stored and could not be cleared;"
              << " the clear is retried" << std::endl;
    return false;
}

// Is the value stored under `hash` (if any) a committing body for `pidx`'s
// header? Absent counts as yes: nothing that could have earned a stamp is
// stored. Caller holds cs_main and then the block-bytes lock.
static bool StoredBytesNoneOrCommitting(CBlockchainDB& db, const uint256& hash, const CBlockIndex* pidx)
{
    if (!db.BlockExists(hash)) {
        return true;
    }
    CBlock stored;
    if (!db.ReadBlock(hash, stored)) {
        return false;
    }
    if (!StoredHeaderIsThisBlock(stored, pidx->header)) {
        return false;
    }
    std::string err;
    uint8_t code = REJECT_INVALID;
    return BlockBodyCommitsToHeader(stored, err, code);
}

// The tick for owed stamp clears: retries at most kOwedStampClearsPerTick of
// them, skipping `skip` (the arriving hash, handled by its own judgement).
// Caller holds cs_main and NOT the block-bytes lock. An entry whose index is
// gone or no longer stamped is dropped: nothing is owed. An entry is cleared
// only while the bytes stored under its hash are absent or a committing body
// for its header: a stamped index is never activated, so bytes stored since
// the removal have earned nothing, and the stamp is still the removed bytes'.
// The judgement and the clear are ONE hold of the block-bytes lock, as in
// REPAIR: no bytes-only writer (PHASE 3/4, the validation queue) can change the
// bytes between them.
static void RetryOwedStampClears(CBlockchainDB& db, const uint256& skip)
{
    std::vector<uint256> batch;
    auto it = g_owed_stamp_clears.upper_bound(g_owed_stamp_clears_cursor);
    for (size_t visited = 0; visited < g_owed_stamp_clears.size() && batch.size() < kOwedStampClearsPerTick;
         ++visited) {
        if (it == g_owed_stamp_clears.end()) it = g_owed_stamp_clears.begin();
        if (!(*it == skip)) batch.push_back(*it);
        ++it;
    }
    if (!batch.empty()) g_owed_stamp_clears_cursor = batch.back();
    for (const uint256& h : batch) {
        CBlockIndex* p = g_chainstate.GetBlockIndex(h);
        if (p == nullptr || !p->IsInvalid()) {
            g_owed_stamp_clears.erase(h);
            continue;
        }
        std::lock_guard<std::mutex> bytesLock(g_block_bytes_mutex);
        if (!StoredBytesNoneOrCommitting(db, h, p)) {
            continue;
        }
        STORED_BYTES_TEST_PAUSE("owed-tick-before-clear");
        (void)ClearStampOfRemovedBytes(h, p);
    }
}

// Runs the owed-clear tick when anything is owed and the last run is at least
// kOwedStampClearsTickInterval old (or none ran since the first obligation).
// Caller holds cs_main and NOT the block-bytes lock.
static void MaybeRunOwedStampClearsTick(CBlockchainDB& db, const uint256& skip)
{
    if (g_owed_stamp_clears.empty()) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    if (g_owed_stamp_clears_last_tick != std::chrono::steady_clock::time_point{} &&
        now - g_owed_stamp_clears_last_tick < kOwedStampClearsTickInterval) {
        return;
    }
    g_owed_stamp_clears_last_tick = now;
    RetryOwedStampClears(db, skip);
}

bool BlockBodyCommitsToItsHeader(const CBlock& block, std::string& error)
{
    uint8_t code = REJECT_INVALID;
    return BlockBodyCommitsToHeader(block, error, code);
}

const char* StoredBytesActionToString(StoredBytesAction action) {
    switch (action) {
        case StoredBytesAction::NOTHING_STORED: return "NOTHING_STORED";
        case StoredBytesAction::WRITTEN: return "WRITTEN";
        case StoredBytesAction::UNCHANGED: return "UNCHANGED";
        case StoredBytesAction::REPLACED: return "REPLACED";
        case StoredBytesAction::REFUSED_CONNECTED: return "REFUSED_CONNECTED";
        case StoredBytesAction::REFUSED_NOT_COMMITTING: return "REFUSED_NOT_COMMITTING";
        case StoredBytesAction::WRITE_FAILED: return "WRITE_FAILED";
        case StoredBytesAction::STAMP_CLEAR_OWED: return "STAMP_CLEAR_OWED";
        case StoredBytesAction::KEPT_UNREADABLE: return "KEPT_UNREADABLE";
        case StoredBytesAction::REFUSED_STAMPED: return "REFUSED_STAMPED";
        case StoredBytesAction::REFUSED_NOT_THIS_HASH: return "REFUSED_NOT_THIS_HASH";
        default: return "UNKNOWN";
    }
}

// A clear owed for `hash` itself (an earlier clear of its stamp failed) is
// settled when the value stored under it is absent or a committing body: a
// stamped index is never activated, so bytes stored since the removal have
// earned nothing, and the stamp is still the one the removed bytes earned.
// Caller holds cs_main and then the block-bytes lock. Returns false while the
// clear is still owed.
static bool SettleOwedClearForHash(const uint256& hash, CBlockIndex* pidx)
{
    if (pidx == nullptr || g_owed_stamp_clears.count(hash) == 0) {
        return true;
    }
    if (!pidx->IsInvalid()) {
        g_owed_stamp_clears.erase(hash);
        return true;
    }
    return ClearStampOfRemovedBytes(hash, pidx);
}

// REPAIR, and the repairblocks RPC's store (see block_processing.h). One
// critical section under cs_main and then the block-bytes lock: the verdict,
// the write and the stamp handling all act on the state that was judged.
// Exactly one byte change (the WriteBlock below), and the stamp clear, when
// there is one, comes after it (the A-27 write order: a durable clear only
// ever describes bytes already on disk).
StoredBytesAction StoreCommittingBlockBytes(CBlockchainDB& db, const uint256& hash, const CBlock& block,
                                            bool storeIfAbsent, StoredBytesCaller caller)
{
    const bool arrival = caller == StoredBytesCaller::ARRIVAL;
    if (!arrival) {
        // Nothing is established for a maintenance caller: the identity and the
        // commitment are checked here (pure functions of the block, so outside
        // the locks; the hash is memoized when the caller already computed it).
        if (!(block.GetHash() == hash)) {
            return StoredBytesAction::REFUSED_NOT_THIS_HASH;
        }
        std::string err;
        uint8_t code = REJECT_INVALID;
        if (!BlockBodyCommitsToHeader(block, err, code)) {
            return StoredBytesAction::REFUSED_NOT_COMMITTING;
        }
    }
    CChainState::MainLockGuard mainLock(g_chainstate);
    if (arrival) {
        MaybeRunOwedStampClearsTick(db, hash);
    }
    CBlockIndex* pidx = g_chainstate.GetBlockIndex(hash);
    // A maintenance caller also leaves alone an index under `hash` that names
    // another header: that record (foreign bytes indexed under the key by an
    // older binary) is the arrival path's to repair. NOT for an arrival: its
    // hash IS its identity (A-17 / A-18, or its own hash), so an index naming
    // another header is the corrupt side, and REPAIR replaces the foreign
    // bytes under it (f1_foreign_committing_bytes_under_key_replaced_by_
    // honest_arrival).
    if (!arrival && pidx != nullptr && !StoredHeaderIsThisBlock(pidx->header, block)) {
        return StoredBytesAction::REFUSED_NOT_THIS_HASH;
    }
    if (IndexIsConnected(pidx)) {
        return StoredBytesAction::REFUSED_CONNECTED;
    }
    // A caller that has not run the arrival checks (repairblocks) never
    // changes the bytes under a stamped index: a stamp may be cleared only by
    // an arrival that every arrival check accepted (REPAIR's position).
    if (!arrival && pidx != nullptr && pidx->IsInvalid()) {
        return StoredBytesAction::REFUSED_STAMPED;
    }
    std::lock_guard<std::mutex> bytesLock(g_block_bytes_mutex);
    const StoredBytes verdict = JudgeStoredBytes(db, hash, block);
    if (verdict == StoredBytes::NONE || verdict == StoredBytes::SAME || verdict == StoredBytes::COMMITS) {
        if (!SettleOwedClearForHash(hash, pidx)) {
            return StoredBytesAction::STAMP_CLEAR_OWED;
        }
        if (verdict != StoredBytes::NONE) {
            return StoredBytesAction::UNCHANGED;
        }
        if (!storeIfAbsent) {
            return StoredBytesAction::NOTHING_STORED;
        }
    }
    // An unreadable value under a STAMPED index is left alone: it says nothing
    // about what earned the stamp, so the stamp would have to stay, and a later
    // arrival would then judge its own bytes SAME and never clear it (a strand).
    // DB_ERROR instead (fail-closed): once the value reads, the next arrival
    // judges it. A value that NEVER reads again (corruption, a value the reader
    // refuses) keeps the block refused for the session. OPERATOR RECOVERY:
    // restart the node (the startup loader does not reload an off-chain index,
    // so the next arrival finds no stamp and replaces the value), or reindex.
    if (verdict == StoredBytes::UNREADABLE && pidx != nullptr && pidx->IsInvalid()) {
        std::cerr << "[ProcessNewBlock] the bytes stored under hash " << hash.GetHex().substr(0, 16)
                  << "... cannot be read and its index is stamped: nothing changed; retried" << std::endl;
        return StoredBytesAction::KEPT_UNREADABLE;
    }
    // Nothing is stored (and a store was asked for), or the stored value is
    // not a committing body for this hash (another header, a body that fails
    // the commitment predicate, or a value that cannot be read): write the
    // committing block (nothing valid is lost: it commits to the header the
    // hash names). Whether a stamp on the index was earned by the replaced
    // bytes is decided HERE, before the write and under the same locks, so a
    // stamp is never re-attributed: no connect can run between this judgement
    // and the clear below. An UNREADABLE value says nothing about what earned
    // a stamp; it is replaced only under an unstamped (or absent) index.
    const bool replacing = verdict != StoredBytes::NONE;
    const bool stampOfReplacedBytes =
        replacing && verdict != StoredBytes::UNREADABLE && pidx != nullptr && pidx->IsInvalid();
    if (replacing) {
        std::cerr << "[ProcessNewBlock] REPAIR: the bytes stored under hash " << hash.GetHex().substr(0, 16) << "... "
                  << (verdict == StoredBytes::OTHER_HEADER       ? "carry another header"
                      : verdict == StoredBytes::FAILS_COMMITMENT ? "fail the commitment check"
                                                                 : "cannot be read")
                  << " while the arriving block commits — replacing them" << std::endl;
    }
    if (!db.WriteBlock(hash, block)) {
        std::cerr << "[ProcessNewBlock] ERROR: could not write block bytes under " << hash.GetHex().substr(0, 16)
                  << "..." << std::endl;
        return StoredBytesAction::WRITE_FAILED;
    }
    STORED_BYTES_TEST_PAUSE("repair-after-write");
    if (stampOfReplacedBytes) {
        STORED_BYTES_TEST_PAUSE("repair-clears-stamp");
        std::cerr << "[ProcessNewBlock] REPAIR: clearing the failure stamp the replaced bytes earned" << std::endl;
        if (!ClearStampOfRemovedBytes(hash, pidx)) {
            return StoredBytesAction::STAMP_CLEAR_OWED;
        }
    }
    return replacing ? StoredBytesAction::REPLACED : StoredBytesAction::WRITTEN;
}

// EVICT (the gate in ProcessNewBlock): a LOCAL re-feed that failed the gate,
// over stored bytes byte-identical to it. One critical section under cs_main
// and then the block-bytes lock: the connected-key exclusion, the compare, the
// index record, the erase and the stamp clear all act on the state judged.
// Exactly one byte change (the EraseBlock below). For an indexed hash:
//   1. the index transition (no BLOCK_HAVE_DATA, validity back to HEADER, so
//      no candidate selection picks a leaf it cannot read) is made in memory
//      and persisted FIRST. If that write fails it is rolled back in memory
//      and nothing is erased: memory, the index record and the bytes all stay
//      as they were (no record can claim data the store lacks), and the next
//      local re-feed retries;
//   2. the bytes are erased. If the erase fails, the index is restored (in
//      memory, and a write) to describe the bytes still stored;
//   3. a failure stamp, earned by the bytes just erased, is cleared
//      (ClearStampOfRemovedBytes; a failed clear is owed and retried), so a
//      durable clear only ever describes bytes already gone. The index merge
//      ORs status, so a stamp left here would be inherited by the honest
//      arrival.
void EvictFailingReFeed(CBlockchainDB& db, const uint256& hash, const CBlock& block)
{
    CChainState::MainLockGuard mainLock(g_chainstate);
    CBlockIndex* pidx = g_chainstate.GetBlockIndex(hash);
    if (IndexIsConnected(pidx)) {
        return;
    }
    std::lock_guard<std::mutex> bytesLock(g_block_bytes_mutex);
    if (!StoredBytesAreThisArrival(db, hash, block)) {
        return;
    }
    std::cerr << "[ProcessNewBlock] EVICT: the bytes stored under hash " << hash.GetHex().substr(0, 16)
              << "... are this failing re-feed — erasing them so the block is "
              << "re-requested (bytes left by an older binary)" << std::endl;
    const uint32_t statusBefore = pidx != nullptr ? pidx->nStatus : 0;
    if (pidx != nullptr) {
        pidx->nStatus = (pidx->nStatus & ~(CBlockIndex::BLOCK_HAVE_DATA | CBlockIndex::BLOCK_VALID_MASK))
                      | CBlockIndex::BLOCK_VALID_HEADER;
        STORED_BYTES_TEST_PAUSE("evict-before-index-write");
        const bool indexWritten = db.WriteBlockIndex(hash, *pidx);
        STORED_BYTES_TEST_PAUSE("evict-after-index-write");
        if (!indexWritten) {
            pidx->nStatus = statusBefore;
            std::cerr << "[ProcessNewBlock] CRITICAL: EVICT could not persist the index of block " << hash.GetHex()
                      << "; nothing was erased (memory, the index record and the bytes are unchanged);"
                      << " the next local re-feed retries" << std::endl;
            return;
        }
        g_chainstate.InvalidateChainTipsCache();
    }
    if (!db.EraseBlock(hash)) {
        bool restored = true;
        if (pidx != nullptr) {
            pidx->nStatus = statusBefore;
            restored = db.WriteBlockIndex(hash, *pidx);
        }
        std::cerr << "[ProcessNewBlock] ERROR: could not erase stored bytes that fail the commitment check"
                  << (pidx == nullptr ? std::string()
                                      : "; the index of block " + hash.GetHex() + " is restored" +
                                            (restored ? "" : " in memory only (CRITICAL: its record says it has no data)"))
                  << std::endl;
        return;
    }
    STORED_BYTES_TEST_PAUSE("evict-after-erase");
    if (pidx != nullptr && pidx->IsInvalid()) {
        (void)ClearStampOfRemovedBytes(hash, pidx);
    }
}

const char* BlockProcessResultToString(BlockProcessResult result) {
    switch (result) {
        case BlockProcessResult::ACCEPTED: return "ACCEPTED";
        case BlockProcessResult::ACCEPTED_ASYNC: return "ACCEPTED_ASYNC";
        case BlockProcessResult::ALREADY_HAVE: return "ALREADY_HAVE";
        case BlockProcessResult::INVALID_POW: return "INVALID_POW";
        case BlockProcessResult::ORPHAN: return "ORPHAN";
        case BlockProcessResult::DB_ERROR: return "DB_ERROR";
        case BlockProcessResult::CHAINSTATE_ERROR: return "CHAINSTATE_ERROR";
        case BlockProcessResult::VALIDATION_ERROR: return "VALIDATION_ERROR";
        case BlockProcessResult::REJECTED_TRANSIENT: return "REJECTED_TRANSIENT";
        default: return "UNKNOWN";
    }
}

// NETH-4 fold R5 (F2b): PHASE 1.5 fills this when it staged the block, so the
// wrapper can tell the candidate how the REST of block processing judged it.
struct StagedForkRef {
    std::shared_ptr<ForkCandidate> fork;
    int32_t height{-1};
    uint256 hash;
    // NETH-4 fold R6 (seat C): the rejection is BLOCK-INTRINSIC (the block itself can never be valid:
    // PoW, version-at-height, a definitive timestamp, merkle/coinbase form). Default false: a rejection
    // that depends on this node's state (identity DB, activation, a future timestamp) is TRANSIENT and
    // never cancels a staged fork. Only the sites that set this true may cancel.
    bool blockIntrinsic{false};
};

// Whether the block's reward shape is refused at `height` (CBlockValidator::CheckRewardShape). A body that cannot be
// read is not judged here, so it is not refused. Pure: reads the block, the height and the chain parameters only.
static bool RewardShapeRefused(const CBlock& block, uint32_t height)
{
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    std::string err;
    if (!v.DeserializeBlockTransactions(block, txs, err) || txs.empty()) return false;
    return !CBlockValidator::CheckRewardShape(*txs[0], height, err);
}

// Remember a block refused for its reward shape at a CERTAIN height (its parent is in the block index) as "refused, not
// scored", with its stored descendants: it is not asked for again, and nobody who sends the header or a block on it later
// is scored for it. One exception: a block that is already part of the active chain (a node that connected it before it
// updated). That chain is what the node stands on, so nothing about it is changed here: its header and the ones above it
// stay, and the answer is false, which tells the caller not to mark it failed either. A refused block is never connected,
// so a block that is not in the active chain here cannot join it before the caller acts.
// Locks: cs_main alone, released, then cs_headers alone (the declared order is cs_headers, then cs_main).
static bool RememberShapeRefusal(NodeContext& ctx, const uint256& hash)
{
    bool inActiveChain = false;
    {
        CChainState::MainLockGuard mainLock(g_chainstate);
        CBlockIndex* pindex = g_chainstate.GetBlockIndex(hash);
        CBlockIndex* tip = g_chainstate.GetTip();
        inActiveChain = pindex != nullptr && tip != nullptr && tip->GetAncestor(pindex->nHeight) == pindex;
    }
    if (inActiveChain) {
        std::cerr << "[ProcessNewBlock] WARNING: block " << hash.GetHex().substr(0, 16)
                  << "... breaks the reward rule but is already part of the active chain (connected before this node was "
                  << "updated); the chain and its headers are left as they are" << std::endl;
        return false;
    }
    if (ctx.headers_manager) ctx.headers_manager->InvalidateHeaderUnscored(hash);
    return true;
}

bool RememberStoredShapeRefusal(NodeContext& ctx, CBlockchainDB& db, const uint256& hash)
{
    uint256 rootHash;
    int rootHeight = -1;
    {
        CChainState::MainLockGuard mainLock(g_chainstate);
        const CBlockIndex* root = g_chainstate.GetBlockIndex(hash);
        while (root != nullptr && root->pprev != nullptr && root->pprev->IsInvalid()) root = root->pprev;
        if (root == nullptr || !root->IsInvalid() || root->pprev == nullptr) return false;
        rootHash = root->GetBlockHash();
        rootHeight = root->nHeight;
    }
    if (!CBlockValidator::RewardShapeInForce(static_cast<uint32_t>(rootHeight))) return false;
    CBlock block;
    std::string err;
    // Only the block's own bytes are judged: damaged ones say nothing about it.
    if (!db.ReadBlock(rootHash, block) || block.GetHash() != rootHash || !BlockBodyCommitsToItsHeader(block, err)) return false;
    return RewardShapeRefused(block, static_cast<uint32_t>(rootHeight)) && RememberShapeRefusal(ctx, rootHash);
}

static BlockProcessResult ProcessNewBlockImpl(
    NodeContext& ctx,
    CBlockchainDB& db,
    int peer_id,
    const CBlock& block,
    const uint256* precomputed_hash,
    StagedForkRef& staged)
{
    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[ProcessNewBlock] ENTRY peer=" << peer_id << std::endl;
        std::cout.flush();
    }
    auto handler_start = std::chrono::steady_clock::now();

    // =========================================================================
    // PHASE 1: HASH COMPUTATION/LOOKUP
    // BUG #152 FIX: ALWAYS use canonical (RandomX) hash for block identity
    // =========================================================================
    int currentChainHeight = g_chainstate.GetHeight();
    int checkpointHeight = Dilithion::g_chainParams ?
        Dilithion::g_chainParams->GetHighestCheckpointHeight() : 0;

    // Skip PoW validation (target check) for blocks below checkpoint
    bool skipPoWCheck = (checkpointHeight > 0 && currentChainHeight < checkpointHeight);

    uint256 blockHash;

    // Use a precomputed hash if provided (e.g., from compact block
    // reconstruction), but ONLY when the header stored under it IS this block's
    // header (the same identity predicate as the by-height borrow below,
    // StoredHeaderIsThisBlock). Otherwise ignore it, and the fallback computes
    // the block's OWN hash. Callers pass the block's own header hash (compact
    // paths, orphan re-feeds) or a DB key with the bytes read under it (IBD
    // re-feeds); with this check no caller can attribute a verdict to another
    // block. A refused caller hash costs one GetHash(), which every full-block
    // arrival already pays.
    if (precomputed_hash && !precomputed_hash->IsNull()) {
        CBlockHeader storedHeader;
        if (ctx.headers_manager && ctx.headers_manager->GetHeader(*precomputed_hash, storedHeader) &&
            StoredHeaderIsThisBlock(storedHeader, block)) {
            blockHash = *precomputed_hash;
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Using precomputed hash: " << blockHash.GetHex().substr(0, 16) << "..." << std::endl;
        } else if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[ProcessNewBlock] Precomputed hash " << precomputed_hash->GetHex().substr(0, 16)
                      << "... does not name this block's header - using the block's own hash" << std::endl;
        }
    } else if (ctx.headers_manager) {
        // ALWAYS look up hash from headers first (both above and below checkpoint)
        int expectedHeight = -1;

        // 1a. Try chainstate for parent
        CBlockIndex* pParent = g_chainstate.GetBlockIndex(block.hashPrevBlock);
        if (pParent) {
            expectedHeight = pParent->nHeight + 1;
        } else {
            // 1b. Try headers manager for parent height
            expectedHeight = ctx.headers_manager->GetHeightForHash(block.hashPrevBlock);
            if (expectedHeight >= 0) {
                expectedHeight += 1;  // Our height is parent + 1
            }
        }

        // 2. Look up the best header chain's hash at this height, and
        // 3. adopt it only if this block's header IS the header behind that
        //    hash (audit CON-10, 2026-09-02).
        //
        // The lookup answers "which header does the best header chain hold at
        // parent+1" — it never looks at the arriving bytes. Without the check,
        // any bytes whose header names the same parent and copies the expected
        // nBits would be keyed under the HONEST block's hash: every later
        // verdict and write keyed on blockHash would land on the honest block's
        // index. The content checks cannot see that, because the bytes are
        // self-consistent.
        //
        // A header that differs from the best chain's header at this height is
        // not an error — it is a competing block at that height — so on
        // mismatch the borrowed key is simply not adopted and the fallback
        // computes the block's real hash; every later phase then keys on an
        // identity the bytes actually have. Field-equal headers hash equal, so
        // the happy path keeps the IBD optimisation and still never trusts the
        // borrow.
        if (expectedHeight > 0) {
            const uint256 byHeightHash = ctx.headers_manager->GetRandomXHashAtHeight(expectedHeight);
            if (!byHeightHash.IsNull()) {
                CBlockHeader storedHeader;
                bool sameHeader = false;
                if (ctx.headers_manager->GetHeader(byHeightHash, storedHeader)) {
                    sameHeader = StoredHeaderIsThisBlock(storedHeader, block);
                }
                if (sameHeader) {
                    blockHash = byHeightHash;
                    if (g_verbose.load(std::memory_order_relaxed)) {
                        std::cout << "[ProcessNewBlock] Hash from headers (height " << expectedHeight << "): "
                                  << blockHash.GetHex().substr(0, 16) << "..." << std::endl;
                    }
                } else {
                    std::cerr << "[ProcessNewBlock] Arriving header at height " << expectedHeight
                              << " is not the header behind best-chain hash "
                              << byHeightHash.GetHex().substr(0, 16)
                              << "... — not borrowing that identity; computing the block's own hash"
                              << std::endl;
                }
            }
        }
    }

    // Fallback: compute hash if not found in headers
    if (blockHash.IsNull()) {
        if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[ProcessNewBlock] Computing block hash (RandomX)..." << std::endl;
            std::cout.flush();
        }
        auto hash_start = std::chrono::steady_clock::now();
        blockHash = block.GetHash();
        auto hash_end = std::chrono::steady_clock::now();
        auto hash_ms = std::chrono::duration_cast<std::chrono::milliseconds>(hash_end - hash_start).count();
        if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[ProcessNewBlock] Hash computed in " << hash_ms << "ms: " << blockHash.GetHex().substr(0, 16) << "..." << std::endl;
            std::cout.flush();
        }
    }

    // =========================================================================
    // BODY-COMMITMENT GATE (v4.5.3 parity): the body must commit to its header
    // before any effect that persists or touches the download tracker.
    // =========================================================================
    // blockHash is a function of the HEADER alone. An arrival that keeps a
    // block's header but carries a body that does not decode, whose merkle root
    // is not the header's, or that repeats a txid, says nothing about the block
    // the header names. It is refused HERE, before the MIK ban check, the
    // download-tracker guard, fork staging, every InvalidateHeader, every
    // BLOCK_FAILED_VALID write and every WriteBlock / WriteBlockIndex below,
    // with nothing recorded under the hash (Bitcoin Core's BLOCK_MUTATED idiom:
    // a mutated block is never marked invalid). The predicate is ConnectTip's
    // own (BlockBodyCommitsToHeader), a pure function of the bytes, so running
    // it here changes no verdict, only its position.
    //
    // Peer: NO penalty, and a reject message only to a real peer (peer_id >= 0).
    // An honest, not-yet-upgraded node can hold and serve such a body: older
    // binaries stored an arriving body before any merkle check and serve stored
    // bytes on getdata unchecked. A penalty here could make upgraded nodes ban
    // honest older peers; refusing with nothing recorded is the protection. The
    // compact-block routes check the same merkle root before calling here and
    // request the full block on a mismatch; local re-feeds pass peer_id -1.
    //
    // Download tracker: NO delivery. This return precedes BlockTrackerGuard, so
    // nothing is released and the sender is not credited: an in-flight request
    // for this hash, whichever peer holds it, stays tracked, and the normal
    // timeout path re-assigns it if that peer does not deliver.
    //
    // EVICT: when this failing arrival is a LOCAL re-feed (peer_id < 0: the
    // fetcher re-feeding the bytes it stored) and the bytes stored under this
    // hash are byte-identical to it, erase them and, when an index exists,
    // drop BLOCK_HAVE_DATA so the fetcher, which never re-requests a hash it
    // believes it holds, asks a peer for this block again. Identical bytes
    // fail the same pure predicate, so nothing valid is discarded; stored
    // bytes that differ from the failing arrival are never touched by it.
    // No index is required: after a restart an off-chain hash has bytes and
    // no index, and with the bytes gone the next arrival is stored as new.
    // A PEER's failing arrival does no stored-bytes work at all: its cost
    // must not scale with bytes a peer supplies (a peer's
    // own orphan is stored at PHASE 4), and it says nothing about the stored
    // bytes. Stale bytes under a hash are replaced by REPAIR when the honest
    // body arrives, from any peer.
    // The judgement and every act (the erase and the index changes) run as one
    // critical section under cs_main and then the block-bytes lock
    // (EvictFailingReFeed; the stored-bytes protocol above).
    {
        std::string bodyError;
        uint8_t bodyRejectCode = REJECT_INVALID;
        if (!BlockBodyCommitsToHeader(block, bodyError, bodyRejectCode)) {
            std::cerr << "[ProcessNewBlock] REJECTED: block body does not commit to its header ("
                      << bodyError << ") - nothing recorded for "
                      << blockHash.GetHex().substr(0, 16) << "..." << std::endl;
            g_metrics.RecordInvalidBlock();
            if (peer_id >= 0) {
                SendRejectMessage(peer_id, "block", "Block body does not match its header: " + bodyError,
                                  bodyRejectCode);
            }

            if (peer_id < 0) {
                EvictFailingReFeed(db, blockHash, block);
            }

            // No tracker release and no success credit (see above): nothing
            // was delivered.
            return BlockProcessResult::VALIDATION_ERROR;
        }
    }

    // =========================================================================
    // MIK BAN CHECK (node policy, NOT consensus)
    // Reject blocks from banned MIK identities before any expensive processing.
    // Also extract MIK hex for Sybil relay tracking (Phase 1).
    //
    // BUG #284 FIX: Skip ban check during IBD when below checkpoint height.
    // The Sybil ban list includes MIKs that mined blocks 1543-2631, which are
    // part of the checkpointed chain. Rejecting them during IBD prevents sync.
    // =========================================================================
    std::string blockMikHex;  // Persisted for Sybil relay tracking
    {
        std::array<uint8_t, 20> blockMik{};
        if (ExtractCoinbaseMIKIdentity(block, blockMik)) {
            // Convert to hex for lookup
            blockMikHex.reserve(40);
            for (int i = 0; i < 20; i++) {
                char hex[3];
                snprintf(hex, sizeof(hex), "%02x", blockMik[i]);
                blockMikHex += hex;
            }
            // Only enforce ban for new blocks at chain tip (post-IBD).
            // During IBD, skip ban check — these blocks were already accepted by
            // the network. The ban list includes DilV Sybil MIKs that may overlap
            // with legitimate DIL miners (shared ban list, separate chains).
            // Bans are node policy (NOT consensus) per line 206.
            bool is_ibd = g_node_context.sync_coordinator &&
                          !g_node_context.sync_coordinator->IsSynced();
            if (!skipPoWCheck && !is_ibd && g_bannedMIKs.IsBanned(blockMikHex)) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ProcessNewBlock] REJECTED: banned MIK " << blockMikHex.substr(0, 12) << "..." << std::endl;
                if (peer_id >= 0 && ctx.block_fetcher) {
                    ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
                }
                return BlockProcessResult::VALIDATION_ERROR;
            }
        }
    }

    // RAII guard: ensures block tracker is cleaned on ALL exit paths.
    // 16 of 28 return paths were missing tracker cleanup, causing "all peers at capacity"
    // stalls during IBD. Uses hash-only cleanup (safe, authoritative).
    // Paths with existing explicit cleanup set released=true to avoid double stats.
    struct BlockTrackerGuard {
        NodeContext& ctx;
        int peer_id;
        uint256 hash;
        bool released = false;
        ~BlockTrackerGuard() {
            if (!released && peer_id >= 0 && ctx.block_fetcher) {
                ctx.block_fetcher->MarkBlockReceived(peer_id, hash);
            }
        }
    };
    BlockTrackerGuard tracker_guard{ctx, peer_id, blockHash};

    // A block whose parent is "refused, not scored" (a wrong reward shape, or a block on one) is refused with it: not kept,
    // not scored, and nothing is asked of the peer. A node that has not updated follows that chain honestly. On the
    // unknown-parent path below, every block of it would ask the peer for headers and count towards the fork-block score.
    if (ctx.headers_manager && ctx.headers_manager->RefuseChildOfUnscored(block.hashPrevBlock, blockHash)) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[ProcessNewBlock] Block " << blockHash.GetHex().substr(0, 16)
                      << "... stands on a refused block; refused with it (not scored)" << std::endl;
        staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
        return BlockProcessResult::VALIDATION_ERROR;
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[ProcessNewBlock] Processing block: " << blockHash.GetHex().substr(0, 16) << "..."
                  << " (chainHeight=" << currentChainHeight << ", checkpoint=" << checkpointHeight
                  << ", skipPoWCheck=" << (skipPoWCheck ? "yes" : "no") << ")" << std::endl;

    // =========================================================================
    // PHASE 1.4 (v4.5.3 parity, DilV / regtest): THE WORK RULE, BEFORE EVERY
    // SKIP FLAG
    // =========================================================================
    // Phase 2 is skipped for a block that passed fork pre-validation
    // (forkPreValidated; ForkManager's Step 2b judges nBits only for the first
    // fork block) and for every block while the chain is below the highest
    // checkpoint (skipPoWCheck). By either route a block with a wrong nBits was
    // staged with the work its own nBits claims, and only the ConnectTip work
    // gate refused it, after a reorg and rollback under cs_main.
    // On a fixed-nBits chain (DilV, regtest) the required nBits is genesisNBits
    // whatever the parent (GetNextWorkRequired's `IsDilV() || IsRegtest()`
    // branch, which returns before any ASERT anchor lookup), so the connect
    // gate's predicate is judged here for EVERY block, before Phase 1.5 and
    // both flags. Same knob as the connect gate. DIL mainnet and testnet are
    // not fixed-nBits chains: untouched.
    // The height is the parent's + 1 (chainstate index, else headers manager,
    // else tip + 1); a height claimed inside the block is never read.
    // Nothing is recorded: no InvalidateHeader, no index write, and no peer
    // penalty (as for the header rule, FixedNBitsHeaderCheck in
    // headers_manager.cpp: a not-yet-upgraded honest node can store such a
    // block and serve it, so a penalty could make upgraded nodes ban honest
    // older peers). `blockHash` is this block's OWN hash: Phase 1 adopts a
    // stored or caller-supplied hash only when the header stored under it is
    // this block's header, so the refusal never lands on another block. The
    // download-tracker guard releases by that hash.
    // Without chain parameters this rule is skipped, exactly as its
    // connect-time twin, ConnectTip's work gate (chain.cpp, the same knob read
    // the same way), skips: the arrival copy must not judge differently from
    // the gate it mirrors. The header-store rule (FixedNBitsHeaderCheck) fails
    // closed instead, matching the header-sync checker it sits beside. Both
    // node mains set g_chainParams before any block or header can arrive.
    // The knob is read through ChainParams::NBitsConnectEqualityInForce, the
    // ONE predicate ConnectTip's work gate and the fork-recovery verifier use
    // (v4.6.0 activation discipline, P2): gate > 0 && height >= gate.
    {
        const Dilithion::ChainParams* workParams = Dilithion::g_chainParams;
        const bool fixedNBitsChain = workParams && (workParams->IsDilV() || workParams->IsRegtest());
        if (fixedNBitsChain) {
            CBlockIndex* pParentWork = g_chainstate.GetBlockIndex(block.hashPrevBlock);
            int workHeight = currentChainHeight + 1;
            if (pParentWork) {
                workHeight = pParentWork->nHeight + 1;
            } else if (ctx.headers_manager) {
                int parentHeight = ctx.headers_manager->GetHeightForHash(block.hashPrevBlock);
                if (parentHeight >= 0) {
                    workHeight = parentHeight + 1;
                }
            }
            if (workParams->NBitsConnectEqualityInForce(workHeight)) {
                uint256 workTarget;
                const bool validTarget = IsValidPoWTarget(block.nBits, workTarget);
                const uint32_t requiredNBits =
                    GetNextWorkRequired(pParentWork, static_cast<int64_t>(block.nTime));
                if (!validTarget || block.nBits != requiredNBits) {
                    std::cerr << "[ProcessNewBlock] ERROR: Block fails the work rule at arrival"
                              << " (fixed-nBits chain, before fork staging / checkpoint skip): nBits 0x"
                              << HexU32(block.nBits) << ", required 0x" << HexU32(requiredNBits)
                              << (validTarget ? "" : " (invalid PoW target encoding)")
                              << ", height " << workHeight
                              << (skipPoWCheck ? " [below checkpoint]" : "") << std::endl;
                    g_metrics.RecordInvalidBlock();
                    return BlockProcessResult::INVALID_POW;
                }
            }
        }
    }

    // =========================================================================
    // PHASE 1.5: FORK BLOCK PRE-VALIDATION (Validate-Before-Disconnect)
    // If a fork is being validated, pre-validate blocks before normal processing.
    // Blocks still go through normal processing to create CBlockIndex entries,
    // but we skip ActivateBestChain until all fork blocks are ready.
    // =========================================================================
    bool isForkBlock = false;
    bool forkPreValidated = false;  // Track if fork block actually passed pre-validation
    int blockHeight = -1;  // Will be calculated if needed
    {
        ForkManager& forkMgr = ForkManager::GetInstance();

        if (forkMgr.HasActiveFork()) {
            // Calculate block height
            blockHeight = currentChainHeight + 1;
            // NETH-4 fold R6 (seat B LOW): the lookup AND the read of the returned index entry share
            // ONE cs_main hold (a bare GetBlockIndex hands out a pointer after releasing it). The
            // headers-manager fallback runs AFTER the guard: cs_headers -> cs_main is the only
            // declared order, so cs_headers must never be taken inside this cs_main scope. No fork
            // lock is held here (the stage lock is taken below).
            bool parentKnown = false;
            {
                CChainState::MainLockGuard main_lock(g_chainstate);
                if (CBlockIndex* pParent = g_chainstate.GetBlockIndex(block.hashPrevBlock)) {
                    blockHeight = pParent->nHeight + 1;
                    parentKnown = true;
                }
            }
            if (!parentKnown && ctx.headers_manager) {
                int parentHeight = ctx.headers_manager->GetHeightForHash(block.hashPrevBlock);
                if (parentHeight >= 0) {
                    blockHeight = parentHeight + 1;
                }
            }

            // NETH-4 fold R3: LOCK FIRST, THEN read the active fork. Every writer
            // of m_activeFork (create / cancel / switch-reset) needs this same
            // lock, so the candidate read here cannot be cancelled or replaced
            // for the whole stage -> pre-validate -> drop/cancel hold. See
            // ForkManager::StageMutex for the rule and the lock order.
            // Arrival seam (tests): fires with NO lock held, immediately before
            // the stage guard, i.e. before the active fork is read. A snapshot
            // taken ABOVE this point would be stale by the time the guard is won.
            // NETH-4 fold R4: the pure own-PoW/VDF verdict is computed BEFORE the
            // stage lock (only when a fork is active, and only for a block whose
            // height lies in the fork snapshot's range), so the expensive
            // verification never serialises fork staging. PassesWorkGate computes
            // it itself if this snapshot did not (a replaced fork); same verdict.
            // The reward shape is judged first, as staging does (it is a cheap check from the block alone): a block that
            // breaks it gets no own-work verdict here, so the proof is not paid for.
            std::optional<bool> ownWorkVerdict;
            if (auto preFork = forkMgr.GetActiveFork()) {
                if (blockHeight > preFork->GetForkPointHeight() && blockHeight <= preFork->GetExpectedTipHeight() &&
                    !RewardShapeRefused(block, static_cast<uint32_t>(blockHeight))) {
                    ownWorkVerdict = ForkManager::OwnWorkVerdict(block, blockHash, blockHeight);
                }
            }
            STORED_BYTES_TEST_PAUSE("fork-stage-enter");
            StageGuard stageLock(forkMgr.StageMutex());
            auto fork = forkMgr.GetActiveFork();
            if (fork) {
                STORED_BYTES_TEST_PAUSE("fork-stage-held");   // probe: the stage lock IS held here
                // Probe: fires on EVERY exit from the section (early returns included)
                // while the stage lock (declared above) is still held.
                struct StageEndProbe { ~StageEndProbe() { STORED_BYTES_TEST_PAUSE("fork-stage-end"); } } stageEndProbe;
                int32_t forkPoint = fork->GetForkPointHeight();
                int32_t forkTip = fork->GetExpectedTipHeight();

                // Check if this block belongs to the fork using hash verification
                // IsExpectedBlock checks both height range AND hash match (if expected hashes available)
                bool inForkRange = (blockHeight > forkPoint && blockHeight <= forkTip);
                if (fork->IsExpectedBlock(blockHash, blockHeight)) {
                    isForkBlock = true;

                    if (g_verbose.load(std::memory_order_relaxed)) {
                        if (fork->HasExpectedHashes()) {
                            std::cout << "[ProcessNewBlock] Block VERIFIED as fork member (height "
                                      << blockHeight << ", hash matches expected)" << std::endl;
                        } else {
                            std::cout << "[ProcessNewBlock] Block in fork range (height "
                                      << blockHeight << " in " << (forkPoint + 1) << "-" << forkTip
                                      << ", no hash verification available)" << std::endl;
                        }
                    }

                    // Add block to fork tracking. NETH-4 fold R5: the result is CHECKED --
                    // a false (fork vanished or height out of range under the hold) means
                    // the block is not staged, so it proceeds as a normal block.
                    if (!fork->AddBlock(block, blockHash, blockHeight)) {
                        std::cerr << "[ProcessNewBlock] Fork AddBlock refused at height " << blockHeight
                                  << " - not staged, processing as a normal block" << std::endl;
                        isForkBlock = false;
                    } else {
                    staged.fork = fork;
                    staged.height = blockHeight;
                    staged.hash = blockHash;

                    // Pre-validate this fork block (PoW + MIK) BEFORE normal processing
                    // MIK validation uses fork identity cache + main DB.
                    // NETH-4 fold R3: PreValidateStagedBlock works on a VALUE COPY of
                    // the staged block and commits the verdict under the lock; no
                    // pointer into the staging map is ever held. F-1/E: it acts on the
                    // STAGED block (a duplicate AddBlock keeps the first block at this
                    // height, so the staged hash can differ from the incoming blockHash).
                    // NETH-4 fold R5 (F5): the own-work verdict computed above is passed
                    // BOUND to this block hash; the kernel uses it only if the staged
                    // hash is the same.
                    const auto stagedStatus = fork->GetBlockStatus(blockHeight);
                    if (stagedStatus && *stagedStatus == ForkBlockStatus::PENDING) {
                        uint256 stagedHash;
                        std::string stagedReason;
                        std::optional<std::pair<uint256, bool>> boundVerdict;
                        if (ownWorkVerdict.has_value()) boundVerdict = std::make_pair(blockHash, *ownWorkVerdict);
                        const StagedVerdict sv = forkMgr.PreValidateStagedBlock(fork, blockHeight, db, stagedHash,
                                                                                stagedReason, boundVerdict);
                        if (sv == StagedVerdict::RejectedTransient) {
                            // COORD A-2: "may be valid later" (future timestamp). The staged
                            // block was dropped so it can be re-fetched; the fork is KEPT and
                            // the header is NOT invalidated.
                            std::cerr << "[ProcessNewBlock] Fork block rejected for a non-cacheable reason ("
                                      << stagedReason << ") - dropped, fork kept" << std::endl;
                            staged.fork.reset();
                            // Fold R6 (seat B LOW): a transient rejection is NOT INVALID_POW and
                            // never reaches a peer penalty.
                            return BlockProcessResult::REJECTED_TRANSIENT;
                        }
                        if (sv == StagedVerdict::Rejected) {
                            std::cerr << "[ProcessNewBlock] Fork block FAILED pre-validation: "
                                      << stagedReason << std::endl;

                            // NETH-4 (FORK-CANCEL-CLEARS-IN-FLIGHT-PRE-POW): cancel the
                            // fork ONLY when the failing block is hash-matched to an
                            // expected hash -- the expected block itself is invalid, which
                            // an honest chain cannot produce. A block accepted by height
                            // alone (no expected hashes) that fails is merely junk: drop
                            // it (and its slot) and keep the fork; the fork timeout
                            // (min(600, 60 + blocks/10 * 5) s) is the liveness backstop.
                            // Fold R6: the SAME classifier and transition as the adapter and the
                            // later-phase hook (ApplyStagedRejection): it cancels only on a
                            // hash-matched definitive rejection and otherwise drops the slot.
                            const ForkTransition rejection = forkMgr.ApplyStagedRejection(
                                ctx, fork, blockHeight, stagedHash, ForkManager::ClassifyStagedVerdict(sv),
                                "Block failed pre-validation: " + stagedReason);
                            const bool hashMatchedFailure = rejection.Cancelled();
                            if (!hashMatchedFailure && g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[ProcessNewBlock] Pre-validation failure is not hash-matched: "
                                          << "block dropped, fork kept" << std::endl;
                            staged.fork.reset();   // already judged here

                            // Invalidate the header. A refusal for the reward shape alone is remembered as "refused, not
                            // scored" (the descendants too): a node that has not updated passes such a block on honestly,
                            // so nobody who sends it afterwards is scored; and a block that is part of the active chain
                            // is left alone (RememberShapeRefusal). Any other refusal is scored as before.
                            // The shape depends on the height, so it is remembered only when the height is certain: the
                            // staged block is the one that arrived, and its parent is in the block index. A height from
                            // the header store can still be corrected, and one counted from our tip is a guess; then the
                            // block is dropped and, at worst, asked for again.
                            if (CBlockValidator::IsRewardShapeError(stagedReason)) {
                                if (parentKnown && stagedHash == blockHash) (void)RememberShapeRefusal(ctx, stagedHash);
                            } else if (ctx.headers_manager) {
                                ctx.headers_manager->InvalidateHeader(stagedHash);
                            }

                            // FORK FIX: Do NOT ban peer on fork pre-validation failure
                            // Fork blocks may appear invalid due to our incorrect chain state.
                            // Banning prevents the peer from helping us recover.
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[ProcessNewBlock] "
                                          << (hashMatchedFailure ? "Fork cancelled" : "Fork kept (block dropped)")
                                          << ", NOT banning peer (fork recovery mode)" << std::endl;

                            return BlockProcessResult::INVALID_POW;
                        }
                        if (sv == StagedVerdict::Passed) {
                            forkPreValidated = true;  // Track successful pre-validation
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[ProcessNewBlock] Fork block pre-validated successfully (PoW + MIK)" << std::endl;
                        }
                        // Skipped: nothing was pre-validated; do not treat it as passed.
                    }
                    }   // AddBlock accepted
                } else if (inForkRange) {
                    // BUG #256 FIX: Block is in fork height range but hash doesn't match expected
                    // This could be:
                    // 1. A block from a DIFFERENT chain (e.g., valid chain from NYC)
                    // 2. Peer sent wrong block
                    // Log for debugging and try to validate it through normal path
                    uint256 expectedHash = fork->GetExpectedHashAtHeight(blockHeight);
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[ProcessNewBlock] Block in fork range but HASH MISMATCH at height " << blockHeight
                                  << "\n  Expected: " << expectedHash.GetHex().substr(0, 16) << "..."
                                  << "\n  Got:      " << blockHash.GetHex().substr(0, 16) << "..."
                                  << "\n  prevBlock: " << block.hashPrevBlock.GetHex().substr(0, 16) << "..." << std::endl;

                    // BUG #261 FIX: Track hash mismatches. If we keep getting blocks
                    // at expected heights but with wrong hashes, the fork candidate's
                    // expected hash set is stale. Refresh the hash if possible.
                    //
                    // NETH-4: refresh FIRST, re-compare, and count only a block that
                    // still mismatches AND passed the full work section (PassesWorkGate:
                    // PoW/VDF proof + the fixed-nBits rule). A zero-work block prices
                    // nothing and must not walk the fork toward MAX_HASH_MISMATCHES.
                    if (ctx.headers_manager) {
                        uint256 currentExpected = ctx.headers_manager->GetRandomXHashAtHeight(blockHeight);
                        if (!currentExpected.IsNull()) {
                            fork->UpdateExpectedHash(blockHeight, currentExpected);
                        }
                    }

                    // NETH-4 fold R1 (F-2): a mismatch is counted only if it is, after the
                    // refresh, still a mismatch AND not a block we already hold (an indexed
                    // block is priced into chain selection; re-sending our own chain is not
                    // evidence of stale expected hashes) AND this hash was not already
                    // counted for this fork AND it passes the full work section. The
                    // cheap tests run first; the dedupe is re-checked atomically inside
                    // RecordHashMismatch(hash).
                    int mismatchCount = 0;
                    if (!fork->HashMatchesExpected(blockHash, blockHeight) &&
                        g_chainstate.GetBlockIndex(blockHash) == nullptr &&
                        !fork->IsMismatchCounted(blockHash) &&
                        forkMgr.PassesWorkGate(block, blockHash, blockHeight, ownWorkVerdict)) {
                        mismatchCount = fork->RecordHashMismatch(blockHash);
                    }

                    if (mismatchCount > 0 && fork->HasExcessiveHashMismatches()) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[ProcessNewBlock] Fork has " << mismatchCount
                                      << " hash mismatches - expected hashes are STALE, cancelling fork" << std::endl;
                        // NETH-4 fold R5: the transition commits everything, incl. the
                        // BUG #261 cooldown that every thread now applies.
                        forkMgr.CancelFork(ctx, fork, CancelReason::ExcessiveMismatches,
                                           "Excessive hash mismatches (" + std::to_string(mismatchCount) + ") - stale expected hashes");
                    }
                    // Let block go through normal orphan handling regardless
                }
            }
        }
    }
    // Note: Fork blocks continue through normal processing below to create CBlockIndex.
    // We will skip ActivateBestChain in Phase 7 if isForkBlock is true.

    // =========================================================================
    // PHASE 2: PROOF-OF-WORK VALIDATION (with DFMP enforcement)
    // =========================================================================
    // FORK FIX: Skip DFMP check for fork blocks that passed pre-validation
    // Fork blocks are MIK-validated during PreValidateBlock using the fork
    // identity cache. Only skip DFMP if pre-validation actually succeeded.
    // If pre-validation wasn't run (race condition), fall through to DFMP check.
    if (!skipPoWCheck && !forkPreValidated) {
        // Get block height for DFMP calculation
        // BUG FIX: Use headers_manager for correct height when blocks arrive out of order
        int blockHeight = currentChainHeight + 1;  // Default: next block
        std::string heightSource = "default";
        CBlockIndex* pParent = g_chainstate.GetBlockIndex(block.hashPrevBlock);
        if (pParent) {
            blockHeight = pParent->nHeight + 1;
            heightSource = "pParent";
        } else if (ctx.headers_manager) {
            // Parent not in chain yet - get height from headers manager
            int parentHeight = ctx.headers_manager->GetHeightForHash(block.hashPrevBlock);
            if (parentHeight >= 0) {
                blockHeight = parentHeight + 1;
                heightSource = "headers_manager";
            }
        }

        // Debug: Show height derivation
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[ProcessNewBlock] DFMP height=" << blockHeight
                      << " (source=" << heightSource << ", chainHeight=" << currentChainHeight << ")" << std::endl;

        // BUG #246c/248 FIX: Skip DFMP validation when parent not connected
        // MIK validation requires registration blocks to be processed first.
        // If parent isn't in chainstate, we can't trust that the identity database
        // has all necessary MIK registrations. Defer MIK validation until the
        // parent connects and this block is reprocessed.
        // Basic PoW check still runs; full MIK validation happens on reconnect.
        //
        // CRITICAL: The old condition was:
        //   isOrphanBlock = (!pParent && blockHeight > currentChainHeight + 1)
        // This failed for blocks exactly 1 ahead (e.g., block 1001 when chain at 1000).
        // Those blocks would run MIK validation before their parent connected,
        // causing signature failure if the height was derived wrong or identity
        // wasn't registered yet.
        //
        // BUG #250 FIX: Only run DFMP when parent is on ACTIVE chain.
        // The identity DB only contains identities from the active chain (connect-only writes).
        // If parent exists but is on a competing chain, identity lookups will fail incorrectly.
        // Treat such blocks like orphans: basic PoW only, defer MIK until parent is on active chain.
        //
        // BLOCK_VALID_CHAIN is set in ConnectTip and cleared in DisconnectTip,
        // so it reliably indicates "block is part of current active chain."
        bool parentOnActiveChain = (pParent != nullptr) && (pParent->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
        bool shouldSkipDFMP = !parentOnActiveChain;

        // =========================================================================
        // CRITICAL FIX: Validate nBits matches expected difficulty
        // =========================================================================
        // Without this check, miners can use ANY difficulty (including genesis difficulty)
        // forever, bypassing the difficulty adjustment algorithm entirely.
        // This was causing blocks to be accepted with easy difficulty after block 2016.
        //
        // Only validate when parent is on active chain (we need full chain history
        // to calculate expected difficulty). For orphan blocks, nBits validation
        // is deferred until the parent connects (same as DFMP validation).
        // (On DilV / regtest every block was already judged in PHASE 1.4,
        // whatever its parent.)
        if (parentOnActiveChain) {
            uint32_t expectedNBits = GetNextWorkRequired(pParent, static_cast<int64_t>(block.nTime));
            if (block.nBits != expectedNBits) {
                std::cerr << "[ProcessNewBlock] ERROR: Block has wrong difficulty" << std::endl;
                std::cerr << "  Block nBits:    0x" << HexU32(block.nBits) << std::endl;
                std::cerr << "  Expected nBits: 0x" << HexU32(expectedNBits) << std::endl;
                std::cerr << "  Parent height:  " << pParent->nHeight << std::endl;
                g_metrics.RecordInvalidBlock();
                staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
                return BlockProcessResult::INVALID_POW;
            }
        }

        if (shouldSkipDFMP) {
            // Parent missing OR parent on competing chain - do basic PoW check only (no MIK/DFMP)
            // VDF blocks skip hash-under-target check (proof validated in CheckVDFProof)
            if (!block.IsVDFBlock() && !CheckProofOfWork(blockHash, block.nBits)) {
                std::cerr << "[ProcessNewBlock] ERROR: Block has invalid basic PoW (parent not on active chain)" << std::endl;
                staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
                return BlockProcessResult::INVALID_POW;
            }
            if (g_verbose.load(std::memory_order_relaxed)) {
                if (pParent == nullptr) {
                    std::cout << "[ProcessNewBlock] Orphan block at height " << blockHeight
                              << " (chainHeight=" << currentChainHeight << ") - deferring MIK validation until parent connects" << std::endl;
                } else {
                    std::cout << "[ProcessNewBlock] Block at height " << blockHeight
                              << " has parent on competing chain - deferring MIK validation" << std::endl;
                }
            }
            // Skip DFMP check - will run when block is reprocessed after parent is on active chain
        }

        // =====================================================================
        // Reward shape, the cheap check first (CBlockValidator::CheckRewardShape).
        // =====================================================================
        // Judged from the block and its height alone, so it runs before the delay proof check below, which costs far
        // more. It runs only when the parent is in the block index: then the height is the parent's plus one and
        // certain. With no parent the height is a guess, and a guess is never remembered: such a block is not judged
        // here. The second check further down (after the fee sums) judges it at once, at a guessed height; that
        // refusal is not remembered and scores nothing, so the worst it costs is a re-request. A refusal here is
        // remembered (the header is invalidated, so the block is not asked for again) and scores nothing: a node that
        // has not updated passes such a block on honestly.
        // A body that cannot be read is not judged here; the checks after this one refuse it.
        if (pParent != nullptr) {
            CBlockValidator shapeValidator;
            std::vector<CTransactionRef> shapeTxs;
            std::string shapeErr;
            if (shapeValidator.DeserializeBlockTransactions(block, shapeTxs, shapeErr) && !shapeTxs.empty() &&
                !CBlockValidator::CheckRewardShape(*shapeTxs[0], static_cast<uint32_t>(pParent->nHeight + 1), shapeErr)) {
                std::cerr << "[ProcessNewBlock] ERROR: Coinbase validation failed: " << shapeErr << std::endl;
                SendRejectMessage(peer_id, "block", "Invalid coinbase: " + shapeErr);
                g_metrics.RecordInvalidBlock();
                // "Refused, not scored" (headers route and compact route). No lock is held here; the function takes
                // cs_main and cs_headers one at a time. False: the block is part of the active chain, left alone.
                if (RememberShapeRefusal(ctx, blockHash)) {
                    // A block that is already indexed (stored before this node updated, or sent again) is marked failed
                    // and saved, as the delay proof refusal below does, so it is never judged again and a block built on
                    // it is refused at once; the start-up re-judge then reads a verdict instead of stopping early. An
                    // index change, so it is made under cs_main (the stored-bytes protocol above). cs_headers was
                    // released above; nothing else is held.
                    CChainState::MainLockGuard mainLock(g_chainstate);
                    CBlockIndex* pindexShape = g_chainstate.GetBlockIndex(blockHash);
                    // Marked and saved once: the save waits for the disk, and the block can be sent again for nothing.
                    if (pindexShape && !(pindexShape->nStatus & CBlockIndex::BLOCK_FAILED_VALID)) {
                        pindexShape->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
                        g_chainstate.InvalidateChainTipsCache();
                        if (ctx.blockchain_db) {
                            ctx.blockchain_db->WriteBlockIndex(blockHash, *pindexShape);
                        }
                    }
                }
                tracker_guard.released = true;
                if (ctx.block_fetcher) {
                    ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
                }
                staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
                return BlockProcessResult::VALIDATION_ERROR;
            }
        }

        // Get DFMP activation height
        int dfmpActivationHeight = Dilithion::g_chainParams ?
            Dilithion::g_chainParams->dfmpActivationHeight : 0;

        // =====================================================================
        // 2026-09-02 audit CON-1: the arrival-time DFMP verdict is ADVISORY.
        // =====================================================================
        // The gate above admits any block whose PARENT is on the active chain.
        // But CheckProofOfWorkDFMP reads TIP-relative state — the rolling heat
        // window and GetLastMined — which is only correct for a block whose
        // parent IS the tip. A block whose parent sits at 89,416 while the tip is
        // 89,445 passed the gate and was judged against the wrong heat state, and
        // the verdict was PERSISTED as BLOCK_FAILED_VALID. If that block was the
        // canonical tip, candidate selection then refused every descendant and
        // the node froze. Observed 43 times in one from-genesis sync (the comment
        // "Parent is on active chain, so chain state is correct" was the false
        // premise). The net worker and the IBD coordinator also both call this
        // function with no lock across the check, so tip state can move under it.
        //
        // The authoritative DFMP check already runs at ConnectTip (chain.cpp),
        // single-threaded, under cs_main, against the correct tip, and it is the
        // one that persists BLOCK_FAILED_VALID for a block that truly fails. So:
        //
        //   * the STATELESS proof-of-work check (hash < nBits target) is now run
        //     here unconditionally for non-VDF blocks and stays authoritative — a
        //     block with no work is rejected before it costs anything. Previously
        //     this only ran on the shouldSkipDFMP path; on the other path the
        //     DFMP check was the only PoW gate, so making DFMP advisory without
        //     this would have opened a no-work admission path.
        //   * the STATE-DEPENDENT DFMP check runs for telemetry only. On failure
        //     it logs (with height and hash — the old line had neither) and falls
        //     through: no header invalidation, no headers_chain_invalid, no
        //     BLOCK_FAILED_VALID, no early return. ConnectTip judges it with the
        //     right state; a genuinely bad block is still rejected and persisted
        //     THERE, a canonical one connects.
        //
        // DoS exposure is unchanged in kind: a block reaching the advisory branch
        // has already paid real proof-of-work, exactly as a shouldSkipDFMP block
        // does today. VDF blocks never reach the advisory branch
        // (CheckProofOfWorkDFMP short-circuits true for them); their arrival
        // filter is the separate, correctly-guarded VDF preflight below.
        if (!shouldSkipDFMP && !block.IsVDFBlock() && !CheckProofOfWork(blockHash, block.nBits)) {
            std::cerr << "[ProcessNewBlock] ERROR: Block has invalid basic PoW at height "
                      << blockHeight << " hash=" << blockHash.GetHex().substr(0, 16) << "..."
                      << std::endl;
            g_metrics.RecordInvalidBlock();
            // No work at all is honest-impossible: keep the header out of the
            // request path so it is not re-fetched.
            if (ctx.headers_manager) {
                ctx.headers_manager->InvalidateHeader(blockHash);
            }
            tracker_guard.released = true;
            if (ctx.block_fetcher) {
                ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
            }
            staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
            return BlockProcessResult::INVALID_POW;
        }

        // The STATELESS version/height rule that used to ride inside the DFMP
        // verdict stays authoritative (review G-2): a v4 block before VDF
        // activation, or a legacy block after the exclusive height, is
        // honest-impossible regardless of tip state.
        if (!shouldSkipDFMP && !IsBlockVersionValidAtHeight(block, blockHeight)) {
            std::cerr << "[ProcessNewBlock] ERROR: block version is invalid at height "
                      << blockHeight << " hash=" << blockHash.GetHex().substr(0, 16) << "..."
                      << std::endl;
            g_metrics.RecordInvalidBlock();
            if (ctx.headers_manager) {
                ctx.headers_manager->InvalidateHeader(blockHash);
            }
            tracker_guard.released = true;
            if (ctx.block_fetcher) {
                ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
            }
            staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
            return BlockProcessResult::INVALID_POW;
        }

        // CheckProofOfWorkDFMP's assume-valid skip
        // needs the same (IBD || checkpoint-anchored) evidence ConnectTip uses,
        // so the ADVISORY verdict below is computed with the same predicate the
        // authoritative ConnectTip verdict will use. Resolved here (cheap; the
        // anchor proof only runs when NOT in IBD and the block is at/below a
        // positive AVH). Unknown => false => full check.
        bool fIBD_dfmp = false;
        bool fAnchored_dfmp = false;
        {
            const int dfmpAVH = Dilithion::g_chainParams ?
                Dilithion::g_chainParams->dfmpAssumeValidHeight : 0;
            if (!shouldSkipDFMP && dfmpAVH > 0 && blockHeight <= dfmpAVH) {
                fIBD_dfmp = g_node_context.sync_coordinator &&
                            g_node_context.sync_coordinator->IsInitialBlockDownload();
                if (!fIBD_dfmp) {
                    fAnchored_dfmp = g_chainstate.IsCheckpointAnchored(blockHeight, blockHash);
                }
            }
        }

        // =====================================================================
        // v4.6.0 activation discipline (D-DIL-2026-09-24-7, D-15): v4.5.2's
        // UNIFORM arrival verdict for the DFMP IDENTITY checks is restored.
        // =====================================================================
        // CON-1 (above) made the whole arrival DFMP verdict advisory. For the
        // heat / maturity half that is right: it reads tip-relative state, and
        // v4.5.2 nodes already disagree about it by arrival order. The
        // IDENTITY half (coinbase form, MIK parse, registration / reference
        // public key, MIK signature, registration proof-of-work) does not:
        // every v4.5.2 node rejects a block that fails it whatever the order it
        // arrived in, and the reorg connect never runs it in either version.
        // Leaving it advisory let a fork root with an invalid MIK signature on
        // the tip's parent, plus one child, reorg a v4.6.0 node onto a branch
        // every v4.5.2 node refuses. Ungated, because it restores parity.
        //   * Same condition v4.5.2 used (!shouldSkipDFMP); VDF blocks get PASS
        //     (no identity verdict for them in either version).
        //   * Same assume-valid evidence as the connect verdict (fIBD_dfmp,
        //     fAnchored_dfmp), so canonical history under dfmpAssumeValidHeight
        //     is judged here exactly as ConnectTip judges it.
        //   * The identity DB is the active chain's: a registration the
        //     parent's ancestry made is present while the parent stays on the
        //     active chain (DisconnectTip removes only an identity first seen
        //     at the disconnected block's height), so tip state is at least as
        //     lenient as the parent's; the premise is re-checked under cs_main
        //     before acting.
        //   * It runs AFTER the body-commitment gate (top of this function): a
        //     body that does not commit to its header never reaches it, so it
        //     cannot invalidate the honest header.
        // FAIL              -> reject; header invalidated IN MEMORY; no
        //                      BLOCK_FAILED_VALID persisted (the CON-1 frozen-node
        //                      class stays closed); no peer score; the request
        //                      is released by hash (OnBlockReceived is
        //                      hash-matched).
        // STATE_UNAVAILABLE -> advisory: a statement about this node's
        //                      identity DB, not about the block. ConnectTip
        //                      refuses without a verdict while it lasts.
        if (!shouldSkipDFMP && !block.IsVDFBlock()) {
            // The premise (the parent on the active chain, the block not already
            // connected: a connected block re-sent by a peer is not judged again,
            // it may have connected through a reorg, which runs no DFMP check in
            // this version or in v4.5.2) and the FAIL acted on are taken under
            // ONE cs_main hold (DFMPIdentityFailIsActionable, LF-1). Otherwise
            // the verdict is advisory, as for a block whose parent is not on the
            // active chain.
            // The header is invalidated INSIDE that hold (R2-1), not after it.
            if (DFMPIdentityFailIsActionable(g_chainstate, ctx.headers_manager.get(), block, blockHash, blockHeight,
                                             dfmpActivationHeight, fIBD_dfmp, fAnchored_dfmp)) {
                std::cerr << "[ProcessNewBlock] ERROR: DFMP identity check failed at height " << blockHeight
                          << " hash=" << blockHash.GetHex().substr(0, 16) << "..."
                          << " (MIK / registration; judged as v4.5.2 judges it at arrival)" << std::endl;
                g_metrics.RecordInvalidBlock();
                tracker_guard.released = true;
                if (ctx.block_fetcher) {
                    ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
                }
                return BlockProcessResult::INVALID_POW;
            }
        }

        if (!shouldSkipDFMP && !CheckProofOfWorkDFMP(block, blockHash, block.nBits, blockHeight, dfmpActivationHeight,
                                                     fIBD_dfmp, fAnchored_dfmp)) {
            // ADVISORY ONLY — see the block comment above. Deliberately no
            // RecordInvalidBlock (nothing has been judged), no InvalidateHeader,
            // no headers_chain_invalid, no BLOCK_FAILED_VALID, no return.
            std::cerr << "[ProcessNewBlock] DFMP arrival check failed at height " << blockHeight
                      << " hash=" << blockHash.GetHex().substr(0, 16) << "..."
                      << " (ADVISORY: judged against tip-relative state; deferred to ConnectTip,"
                      << " which is authoritative)" << std::endl;
        }

        // =====================================================================
        // MEDIUM-1 (VDF connect-path re-review): ARRIVAL-TIME VDF PREFLIGHT +
        // PEER-MISBEHAVIOR SCORING (defense-in-depth cost filter).
        // =====================================================================
        // A DilV v4 block has NO cheap proof-of-work gate at arrival — the
        // hash-under-target check is skipped for VDF blocks and
        // CheckProofOfWorkDFMP short-circuits to `true` for them. The
        // proof preflight therefore runs before storage/relay: the ~44 ms
        // class-group Wesolowski verify at ConnectTip scores NO peer (it has no
        // peer context). This preflight runs the SAME
        // CheckVDFProof at acceptance (the VDF verification design,
        // §DoS-2/3) so a forged block is rejected BEFORE storage/relay and its
        // sending peer is scored. Authoritative enforcement STILL lives at
        // ConnectTip; this is a filter in front of it, never a replacement.
        //
        // Guarded so it can never false-ban an honest peer or slow IBD:
        //  - only when the parent is on the active chain (!shouldSkipDFMP), so
        //    blockHeight is authoritative and the VDF challenge is derived
        //    correctly — an orphan/fork block whose height we guessed must NOT
        //    be scored (mirrors the BUG #246 "no misbehavior for chain-mismatch"
        //    discipline);
        //  - only OUTSIDE IBD, so it does not double the from-genesis IBD VDF
        //    cost and does not score peers while our own sync state is behind.
        //    During IBD the authoritative ConnectTip verify still rejects it.
        // A failing proof under those conditions is honest-impossible (a real
        // miner cannot emit one) => genuine forgery => immediate-ban score
        // (INVALID_BLOCK_POW == 100), the ban-only-on-honest-impossible signal.
        if (!shouldSkipDFMP && block.IsVDFBlock()) {
            // Hoist the CHEAP duplicate/
            // already-have dedup AHEAD of the ~tens-of-ms Wesolowski verify. The
            // same dedup runs downstream in Phase 3 (GetBlockIndex+HaveData at
            // block_processing.cpp:977, db.BlockExists at :1054); consulting it
            // here first skips the preflight for blocks whose data is already
            // held. A block we already hold is authoritatively verified at
            // ConnectTip (or on activation), and a known-invalid one is culled by
            // the Phase-3 IsInvalid() gate, so the preflight buys nothing for it.
            // A block with neither stored data nor a data-bearing index is NOT
            // short-circuited here — it still runs the preflight and its peer is
            // still scored on failure.
            CBlockIndex* pindexKnown = g_chainstate.GetBlockIndex(blockHash);
            const bool alreadyHaveBlockData =
                db.BlockExists(blockHash) ||
                (pindexKnown != nullptr && pindexKnown->HaveData());
            const bool fInitialBlockDownloadVDF =
                g_node_context.sync_coordinator &&
                g_node_context.sync_coordinator->IsInitialBlockDownload();
            if (ShouldRunVDFArrivalPreflight(/*isVDFBlock=*/block.IsVDFBlock(),
                                             /*parentOnActiveChain=*/!shouldSkipDFMP,
                                             alreadyHaveBlockData,
                                             fInitialBlockDownloadVDF)) {
                std::string vdfPreflightErr;
                // CON-23 tri-state at the ARRIVAL preflight. THIS IS THE
                // PRIMARY SITE: unlike the connect path, nothing null-guards
                // g_chainParams before here, so this arm is genuinely reachable. Only REJECT — a
                // verdict about the block — may punish. STATE_UNAVAILABLE means
                // OUR node could not evaluate the rule (chainparams absent); it
                // must NOT ban the peer, invalidate the header, or count an
                // invalid block, because the sender did nothing wrong. The
                // connect path refuses such a block separately, without
                // stamping it.
                const ConnectGateVerdict vdfPreflightVerdict = ConnectPathCheckVDF(
                    block, blockHeight, block.hashPrevBlock,
                    /*fInitialBlockDownload=*/false, vdfPreflightErr);
                // CON-23: the routing decision is NOT made inline here. It is a
                // pure total function so it can be exhaustively unit-tested over
                // every verdict — see ClassifyVDFPreflightVerdict. Inline
                // comparisons here would be untestable without standing up the
                // peer manager, headers manager, metrics and block fetcher.
                const VDFPreflightAction vdfPreflightAction =
                    ClassifyVDFPreflightVerdict(vdfPreflightVerdict);
                if (vdfPreflightAction == VDFPreflightAction::REPORT_ONLY) {
                    std::cerr << "[ProcessNewBlock] VDF preflight INCONCLUSIVE at height "
                              << blockHeight << ": " << vdfPreflightErr
                              << " — not penalising the peer." << std::endl;
                } else if (vdfPreflightAction == VDFPreflightAction::PUNISH) {
                    std::cerr << "[ProcessNewBlock] ERROR: VDF proof preflight failed at height "
                              << blockHeight << ": " << vdfPreflightErr << std::endl;
                    g_metrics.RecordInvalidBlock();

                    SendRejectMessage(peer_id, "block", "Invalid VDF proof: " + vdfPreflightErr);

                    // Prevent re-requesting this block from any peer.
                    if (ctx.headers_manager) {
                        ctx.headers_manager->InvalidateHeader(blockHash);
                    }

                    // Height is authoritative and we are synced, so a failing VDF
                    // proof is a genuine forgery, never a chain-mismatch artefact —
                    // score the sender for immediate ban.
                    if (ctx.peer_manager && peer_id >= 0) {
                        ctx.peer_manager->Misbehaving(peer_id, 100,
                                                      MisbehaviorType::INVALID_BLOCK_POW);
                    }

                    // Mark permanently failed if already indexed so it is never
                    // retried. (The DFMP arrival check above is advisory and stamps
                    // nothing, so this arm has no DFMP twin.) An index
                    // change, so it is made under cs_main (the stored-bytes
                    // protocol above): no REPAIR or EVICT section can interleave.
                    {
                        CChainState::MainLockGuard mainLock(g_chainstate);
                        CBlockIndex* pindexVdf = g_chainstate.GetBlockIndex(blockHash);
                        if (pindexVdf) {
                            pindexVdf->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
                            g_chainstate.InvalidateChainTipsCache();
                            if (ctx.blockchain_db) {
                                ctx.blockchain_db->WriteBlockIndex(blockHash, *pindexVdf);
                            }
                        }
                    }

                    // Release in-flight tracking so new blocks can be requested.
                    tracker_guard.released = true;
                    if (ctx.block_fetcher) {
                        ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
                    }

                    staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
                    return BlockProcessResult::INVALID_POW;
                }
            }
        }
    } else if (forkPreValidated) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[ProcessNewBlock] Fork block - skipping DFMP check (MIK validated in PreValidateBlock)" << std::endl;
    }

    // =========================================================================
    // PHASE 2.25: TIMESTAMP VALIDATION (consensus fork at timestampValidationHeight)
    // Validates block timestamp against future-time limit and median-time-past.
    // Pre-fork (< timestampValidationHeight): skipped (historical blocks not affected).
    // Post-fork (>= timestampValidationHeight): rejects blocks with timestamp > now + 600s or <= MTP.
    // Block at timestampValidationHeight (24500 mainnet) is the first to use the 600s limit.
    // Orphan blocks (no parent) skip validation — re-validated when parent connects.
    //
    // v4.0.22 (2026-04-25 incident): also skip if block is at or below
    // dfmpAssumeValidHeight. The historical chain in the incident range
    // contains blocks whose timestamps are inconsistent with current MTP
    // computation (likely due to clock skew or bug in the originating
    // miners). They were accepted by the network at the time. Above
    // dfmpAssumeValidHeight, strict validation applies.
    // =========================================================================
    {
        int tsValHeight = (Dilithion::g_chainParams)
            ? Dilithion::g_chainParams->timestampValidationHeight : 999999999;
        int tsAssumeValidHeight = (Dilithion::g_chainParams)
            ? Dilithion::g_chainParams->dfmpAssumeValidHeight : 0;

        CBlockIndex* pParentTS = g_chainstate.GetBlockIndex(block.hashPrevBlock);
        int tsBlockHeight = (pParentTS != nullptr) ? pParentTS->nHeight + 1 : currentChainHeight + 1;

        if (pParentTS != nullptr && tsBlockHeight >= tsValHeight
                                  && tsBlockHeight > tsAssumeValidHeight) {
            if (!CheckBlockTimestamp(block, pParentTS, tsBlockHeight)) {
                std::cerr << "[ProcessNewBlock] REJECTED: Block at height " << tsBlockHeight
                          << " failed timestamp validation" << std::endl;
                g_metrics.RecordInvalidBlock();
                // Penalize the peer — 20 points per offense (ban after 5).
                // Clock skew is usually misconfiguration, not malice, so we
                // give them a chance to fix it before banning.
                if (peer_id >= 0 && ctx.peer_manager) {
                    ctx.peer_manager->Misbehaving(peer_id, 0,
                        MisbehaviorType::FUTURE_BLOCK_TIMESTAMP);
                }
                // COORD A-2: ONLY the "too far in the future" class may be valid later and must not
                // cancel a staged fork; a zero / not-after-median-time-past / too-close-to-parent
                // timestamp is fixed by the block and its parent: definitive, so it cancels.
                // (Fold R6: block-intrinsic == NOT the future class.)
                staged.blockIntrinsic = !(static_cast<int64_t>(block.nTime) > GetTime() + Consensus::MAX_FUTURE_BLOCK_TIME_V2);
                return BlockProcessResult::VALIDATION_ERROR;
            }
        }
    }

    // =========================================================================
    // PHASE 2.5: COINBASE TAX VALIDATION (MAINNET ONLY)
    // Validates that coinbase includes required Dev Fund & Dev Reward outputs
    // =========================================================================
    bool isTestnet = Dilithion::g_chainParams && Dilithion::g_chainParams->IsTestnet();
    // BUG FIX: Skip coinbase validation for fork pre-validated blocks.
    // Fork blocks use our local UTXO set which reflects a different chain,
    // so fee calculation is wrong. Full coinbase validation runs in ConnectTip
    // when the fork chain is actually activated and the UTXO set is correct.
    if (!isTestnet && !skipPoWCheck && !forkPreValidated) {
        // Get block height
        int blockHeight = currentChainHeight + 1;
        CBlockIndex* pParent = g_chainstate.GetBlockIndex(block.hashPrevBlock);
        if (pParent) {
            blockHeight = pParent->nHeight + 1;
        }

        // Deserialize transactions to get coinbase
        CBlockValidator validator;
        std::vector<CTransactionRef> transactions;
        std::string validationError;

        if (!validator.DeserializeBlockTransactions(block, transactions, validationError)) {
            std::cerr << "[ProcessNewBlock] ERROR: Failed to deserialize transactions for coinbase check: "
                      << validationError << std::endl;
            g_metrics.RecordInvalidBlock();
            staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
            return BlockProcessResult::VALIDATION_ERROR;
        }

        if (transactions.empty()) {
            std::cerr << "[ProcessNewBlock] ERROR: Block has no transactions" << std::endl;
            g_metrics.RecordInvalidBlock();
            staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
            return BlockProcessResult::VALIDATION_ERROR;
        }

        // BUG #260 FIX: Calculate transaction fees before validating coinbase
        // Previously passed fees=0, which rejected blocks with any transaction fees
        // BUG #276 FIX: When fee calculation fails (e.g., UTXO set corruption after crash,
        // or inputs not yet in UTXO set for blocks received out-of-order), skip the
        // coinbase value check here. Full validation happens in ConnectTip where the
        // UTXO set is guaranteed correct. This prevents rejecting valid blocks from peers.
        uint64_t totalFees = 0;
        CUTXOSet* utxoSet = g_utxo_set.load();
        bool feeCalcReliable = true;

        if (utxoSet && transactions.size() > 1) {
            // Calculate fees from non-coinbase transactions
            CTransactionValidator txValidator;
            for (size_t i = 1; i < transactions.size(); i++) {
                CAmount txFee = 0;
                std::string txError;
                if (txValidator.CheckTransactionInputs(*transactions[i], *utxoSet, blockHeight, txFee, txError)) {
                    if (txFee > 0) {
                        totalFees += static_cast<uint64_t>(txFee);
                    }
                } else {
                    // BUG #276: If any tx fee calc fails, we can't trust totalFees
                    feeCalcReliable = false;
                    std::cerr << "[ProcessNewBlock] Fee calc failed for tx " << i
                              << " at height " << blockHeight << ": " << txError << std::endl;
                }
            }
        } else if (!utxoSet && transactions.size() > 1) {
            // No UTXO set available — can't calculate fees
            feeCalcReliable = false;
        }

        // CheckCoinbase validates:
        // - Coinbase value doesn't exceed subsidy + fees
        // - Required Dev Fund and Dev Reward outputs are present with correct amounts
        // BUG #276: Only check coinbase value if fee calculation was reliable.
        // If fees couldn't be determined, defer full validation to ConnectTip.
        // Still check coinbase structure (format, MIK, dev tax) regardless.
        if (feeCalcReliable) {
            if (!validator.CheckCoinbase(*transactions[0], static_cast<uint32_t>(blockHeight), totalFees, validationError)) {
                std::cerr << "[ProcessNewBlock] ERROR: Coinbase validation failed: " << validationError << std::endl;
                SendRejectMessage(peer_id, "block", "Invalid coinbase: " + validationError);
                if (ctx.peer_manager && !CBlockValidator::IsRewardShapeError(validationError)) {
                    ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::INVALID_COINBASE);  // Ban peer for invalid coinbase
                }
                g_metrics.RecordInvalidBlock();
                staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
                return BlockProcessResult::VALIDATION_ERROR;
            }
        } else {
            // BUG #276: Fee calc unreliable — still validate coinbase structure
            // Pass totalFees=UINT64_MAX/2 to skip value check but still validate format/tax
            std::string structError;
            uint64_t maxFees = std::numeric_limits<uint64_t>::max() / 2;
            if (!validator.CheckCoinbase(*transactions[0], static_cast<uint32_t>(blockHeight), maxFees, structError)) {
                // Only reject if it's a structural error (not value-based)
                if (structError.find("exceeds subsidy") == std::string::npos) {
                    std::cerr << "[ProcessNewBlock] ERROR: Coinbase structure invalid: " << structError << std::endl;
                    SendRejectMessage(peer_id, "block", "Invalid coinbase: " + structError);
                    if (ctx.peer_manager && !CBlockValidator::IsRewardShapeError(structError)) {
                        ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::INVALID_COINBASE);
                    }
                    g_metrics.RecordInvalidBlock();
                    staged.blockIntrinsic = true;   // fold R6: block-intrinsic rejection (may cancel a staged fork)
                    return BlockProcessResult::VALIDATION_ERROR;
                }
            }
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Fee calc unreliable at height " << blockHeight
                          << " (txs=" << transactions.size() << ", utxo=" << (utxoSet ? "yes" : "no")
                          << ") — deferring coinbase value check to ConnectTip" << std::endl;
        }
    }

    // =========================================================================
    // REPAIR (before PHASE 3): stored bytes under this hash that are not a
    // committing body for it, while the arriving body passes the gate
    // =========================================================================
    // The arriving body passed the body-commitment gate and every arrival check
    // above, so its bytes are authoritative for its hash. If the bytes already
    // stored under the hash carry another header or fail the commitment
    // predicate — bytes left by an older binary — overwrite them (WriteBlock
    // is a LevelDB Put). No in-memory index is required: after a restart an
    // off-chain hash has bytes and no index, and PHASE 4 skips its write when
    // bytes exist, so without this the stale bytes would stay under the hash
    // and be read by a later connect. When an index exists, clear any failure
    // stamp those bytes earned and let PHASE 3's "in chainstate, not connected
    // -> activate" branch run on the arriving bytes; with none, PHASE 3/5
    // index the block afresh. Stored bytes that carry this header and PASS the
    // predicate are left alone: any stamp on them was earned by the bytes
    // themselves (e.g. ConnectTip's CHECK 4 on a committing double spend).
    // Stored bytes that cannot be READ (a transient error, a corrupted value,
    // a value the reader refuses) are overwritten too when the index is not
    // stamped (or absent): the arrival commits to the header the hash names,
    // so nothing valid is lost, and a value that stays unreadable cannot
    // strand the block. Under a STAMPED index the value is left alone and the
    // arrival is DB_ERROR: the value says nothing about what earned the stamp,
    // so the stamp would have to stay over the arrival's own bytes, and no
    // later arrival could clear it; once the value reads, the next arrival
    // judges it.
    // This stays AFTER every arrival check, so a block those checks refuse
    // never has a stamp cleared here. The index lookup, the judgement, the
    // overwrite and the stamp handling are ONE critical section under cs_main
    // and then the block-bytes lock (StoreCommittingBlockBytes; the stored-bytes
    // protocol above): whether a stamp belongs to the replaced bytes is decided
    // before the write, and no connect can run before the clear. Write order:
    // the bytes change on disk BEFORE any durable flag clear. A clear that
    // cannot be persisted is owed and retried (DB_ERROR here: the arrival is
    // not refused as invalid).
    {
        const StoredBytesAction act =
            StoreCommittingBlockBytes(db, blockHash, block, /*storeIfAbsent=*/false, StoredBytesCaller::ARRIVAL);
        if (act == StoredBytesAction::REFUSED_NOT_THIS_HASH) {
            // Cannot happen: the arrival's identity was established above
            // (A-17 / A-18, or the block's own hash). Refused, never stored.
            std::cerr << "[ProcessNewBlock] ERROR: the index under " << blockHash.GetHex().substr(0, 16)
                      << "... names another header; nothing stored" << std::endl;
            return BlockProcessResult::VALIDATION_ERROR;
        }
        if (act == StoredBytesAction::WRITE_FAILED || act == StoredBytesAction::STAMP_CLEAR_OWED ||
            act == StoredBytesAction::KEPT_UNREADABLE) {
            std::cerr << "[ProcessNewBlock] ERROR: the stored bytes of " << blockHash.GetHex().substr(0, 16)
                      << "... could not be brought in line with this block (" << StoredBytesActionToString(act)
                      << "); the block will be processed again" << std::endl;
            return BlockProcessResult::DB_ERROR;
        }
    }

    // =========================================================================
    // PHASE 3: DUPLICATE/EXISTING BLOCK CHECKS
    // BUG #114, #150 fixes
    // =========================================================================
    CBlockIndex* pindex = g_chainstate.GetBlockIndex(blockHash);
    if (pindex && pindex->HaveData()) {
        // If this block was previously marked invalid by authoritative validation,
        // never retry activation. Retrying here can starve fresh block processing.
        if (pindex->IsInvalid()) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Block is permanently invalid, skipping activation"
                          << " height=" << pindex->nHeight
                          << " hash=" << blockHash.GetHex().substr(0, 16) << std::endl;
            tracker_guard.released = true;
            if (ctx.block_fetcher) {
                ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
            }
            return BlockProcessResult::VALIDATION_ERROR;
        }

        // Check if block is actually on main chain (BLOCK_VALID_CHAIN flag)
        if (pindex->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Block already in chain and connected, skipping"
                          << " height=" << pindex->nHeight << " hash=" << blockHash.GetHex().substr(0, 16)
                          << std::endl;
            // BUG #167 FIX: Use per-block tracking
            tracker_guard.released = true;
            if (ctx.block_fetcher) {
                ctx.block_fetcher->OnBlockReceived(peer_id, pindex->nHeight, blockHash);
            }
            // Fold R6: the release above is by height; a request for this hash at another
            // height would keep its clock seq live although the peer delivered. Clock receipt for
            // the delivering peer (Core RemoveBlockRequest(hash, from_peer)), entries untouched.
            return BlockProcessResult::ALREADY_HAVE;
        }

        // BUG #150 FIX: Block has data but is NOT connected - try to activate it
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[ProcessNewBlock] Block in chainstate but not connected, trying to activate"
                      << " height=" << pindex->nHeight << " hash=" << blockHash.GetHex().substr(0, 16)
                      << std::endl;

        // BUG #243 FIX: Ensure block data is saved to database before activation
        // HaveData() flag may be stale if block was deleted during fork recovery
        // (the check and the store run under the block-bytes lock).
        {
            std::lock_guard<std::mutex> bytesLock(g_block_bytes_mutex);
            if (!db.BlockExists(blockHash)) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ProcessNewBlock] Block not in database - saving before activation" << std::endl;
                if (!db.WriteBlock(blockHash, block)) {
                    std::cerr << "[ProcessNewBlock] ERROR: Failed to save block to database" << std::endl;
                    return BlockProcessResult::DB_ERROR;
                }
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ProcessNewBlock] Block saved to database" << std::endl;
            }
        }

        bool reorgOccurred = false;
        if (g_chainstate.ActivateBestChain(pindex, block, reorgOccurred)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Successfully activated previously stuck block at height "
                          << pindex->nHeight << std::endl;
            tracker_guard.released = true;
            if (ctx.block_fetcher) {
                ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
            }
            // Sybil defense Phase 1: record which peer relayed this MIK's block
            if (ctx.peer_mik_tracker && peer_id >= 0 && !blockMikHex.empty()) {
                ctx.peer_mik_tracker->RecordMIKRelay(peer_id, blockMikHex);
            }
            return BlockProcessResult::ACCEPTED;
        } else {
            std::cerr << "[ProcessNewBlock] Failed to activate stuck block at height " << pindex->nHeight << std::endl;
            tracker_guard.released = true;
            if (ctx.block_fetcher) {
                ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
            }
            return BlockProcessResult::VALIDATION_ERROR;
        }
    }

    // Check if we already have this block in database
    bool blockInDb = db.BlockExists(blockHash);
    STORED_BYTES_TEST_PAUSE("phase3-after-snapshot");
    if (blockInDb) {
        // BUG #86 FIX: Mark block as received even when skipping
        tracker_guard.released = true;
        if (ctx.block_fetcher) {
            ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
        }

        // BUG #88 FIX: If block is in DB but NOT in chainstate, try to connect it
        if (!g_chainstate.HasBlockIndex(blockHash)) {
            CBlockIndex* pParent = g_chainstate.GetBlockIndex(block.hashPrevBlock);
            if (pParent != nullptr) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[BUG88-FIX] Block in DB but not chainstate, parent now available - connecting" << std::endl;
                // Don't return - fall through to create block index and connect
            } else {
                // BUG #149 FIX: Check if parent is on a competing fork
                int parent_height = -1;
                if (ctx.headers_manager) {
                    parent_height = ctx.headers_manager->GetHeightForHash(block.hashPrevBlock);
                }

                // Rate-limited parent block request tracking (shared between fork paths)
                struct Uint256Hasher {
                    size_t operator()(const uint256& h) const {
                        return *reinterpret_cast<const size_t*>(h.data);
                    }
                };
                static std::unordered_map<uint256, std::chrono::steady_clock::time_point, Uint256Hasher> s_requested_parents;
                static std::mutex s_requested_mutex;

                // Request parent if missing from chainstate, regardless of whether
                // it's in the headers chain or not. Handles both:
                //   - parent_height <= 0: parent on a completely unknown fork
                //   - parent_height > 0 but not in chainstate: VDF divergence (#279)
                CBlockIndex* pParentCheck = g_chainstate.GetBlockIndex(block.hashPrevBlock);
                if (!pParentCheck && ctx.connman && ctx.message_processor) {
                    std::lock_guard<std::mutex> lock(s_requested_mutex);
                    auto now = std::chrono::steady_clock::now();
                    auto it = s_requested_parents.find(block.hashPrevBlock);

                    if (it == s_requested_parents.end() ||
                        std::chrono::duration_cast<std::chrono::seconds>(now - it->second).count() > 30) {
                        s_requested_parents[block.hashPrevBlock] = now;

                        // HOSTLOOP C6: name this place when the parent is far above the chain or its height is unknown.
                        ParentWalkLogger().Note(ParentWalkSite::ORPHAN_NOT_IN_CHAINSTATE, parent_height, block.hashPrevBlock, g_chainstate.GetHeight());

                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[ProcessNewBlock] Parent " << block.hashPrevBlock.GetHex().substr(0, 16)
                                      << "... (height " << parent_height << ") NOT in chainstate"
                                      << " — requesting by hash from peer " << peer_id << std::endl;

                        std::vector<NetProtocol::CInv> getdata_inv;
                        getdata_inv.emplace_back(NetProtocol::MSG_BLOCK_INV, block.hashPrevBlock);
                        CNetMessage getdata_msg = ctx.message_processor->CreateGetDataMessage(getdata_inv);
                        // The map is shared by all peers and holds a request for 30 s, so a
                        // push that queued nothing (peer gone, or its queue is full) must not
                        // leave the parent marked as requested.
                        if (!ctx.connman->PushMessage(peer_id, getdata_msg)) {
                            s_requested_parents.erase(block.hashPrevBlock);
                        }
                    }
                }

                // Diagnostic: why can't we find the parent?
                if (g_verbose.load(std::memory_order_relaxed)) {
                    std::cout << "[ProcessNewBlock] Block in DB but parent still missing"
                              << " prevBlock=" << block.hashPrevBlock.GetHex().substr(0, 16) << "..."
                              << " parentHeight=" << parent_height
                              << " chainTip=" << currentChainHeight << std::endl;
                    // Check what hash we actually have at the expected parent height
                    if (ctx.headers_manager && parent_height > 0) {
                        uint256 expected_parent = ctx.headers_manager->GetRandomXHashAtHeight(parent_height);
                        if (!expected_parent.IsNull() && expected_parent != block.hashPrevBlock) {
                            std::cout << "[ProcessNewBlock] FORK: prevBlock doesn't match header chain at height " << parent_height
                                      << " header=" << expected_parent.GetHex().substr(0, 16) << "..."
                                      << " block.prev=" << block.hashPrevBlock.GetHex().substr(0, 16) << "..." << std::endl;
                        }
                    }
                }
                // Notify IBD coordinator of orphan block for Layer 2 fork detection
                if (g_node_context.sync_coordinator) {
                    g_node_context.sync_coordinator->OnOrphanBlockReceived();
                }
                // ROOT CAUSE FIX: Mark height completed to prevent re-request loop.
                // Without this, MarkBlockReceived (line 559) clears the tracker entry,
                // and the next IBD tick re-requests the same orphan block every second.
                // MarkCompleted prevents GetNextBlocksToRequest from returning this
                // height. If a reorg makes the parent connectable, ClearAboveHeight
                // resets completed heights during fork recovery.
                if (g_node_context.block_tracker && parent_height > 0) {
                    g_node_context.block_tracker->MarkCompleted(blockHash, parent_height + 1);
                }
                return BlockProcessResult::ORPHAN;
            }
        } else {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Block already in chainstate, skipping" << std::endl;
            return BlockProcessResult::ALREADY_HAVE;
        }
    }

    // =========================================================================
    // PHASE 4: DATABASE PERSISTENCE
    // =========================================================================
    // The store runs under the block-bytes lock, and existence is RE-TESTED
    // under it rather than taken from PHASE 3's unlocked blockInDb snapshot, so
    // bytes that vanished after the snapshot are written now. Bytes present
    // under the lock are left alone: REPAIR ran first, so they are this
    // block's committing body, and after REPAIR no failing bytes are stored
    // under the hash, so EVICT (which erases only bytes identical to an
    // arrival that failed the gate) cannot erase them.
    bool savedNow = false;
    {
        std::lock_guard<std::mutex> bytesLock(g_block_bytes_mutex);
        if (!db.BlockExists(blockHash)) {
            if (!db.WriteBlock(blockHash, block)) {
                std::cerr << "[ProcessNewBlock] ERROR: Failed to save block to database" << std::endl;
                return BlockProcessResult::DB_ERROR;
            }
            savedNow = true;
        }
    }
    if (savedNow && g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[ProcessNewBlock] Block saved to database" << std::endl;
    }

    // =========================================================================
    // PHASE 5: BLOCK INDEX CREATION / ORPHAN HANDLING
    // HIGH-C001 FIX: Use smart pointer for automatic RAII cleanup
    // =========================================================================
    auto pblockIndex = std::make_unique<CBlockIndex>(block);
    pblockIndex->phashBlock = blockHash;
    // v4.3.3 F14 (Layer-3 round 2 LOW-2): canonical block-receipt
    // flag-setter. Combines the F1 BLOCK_HAVE_DATA OR-merge with the F7
    // BLOCK_VALID_TRANSACTIONS validity-raise into ONE op. Mirrors
    // upstream Bitcoin Core's ReceivedBlockTransactions invariant
    // (validation.cpp:3774,3778). DO NOT split this back into open-coded
    // F1+F7 — the helper is the canonical contract.
    pblockIndex->MarkBlockReceived();



    // Link to parent block
    pblockIndex->pprev = g_chainstate.GetBlockIndex(block.hashPrevBlock);
    if (pblockIndex->pprev == nullptr) {
        // BUG #12 FIX (Phase 4.3): Orphan block handling
        if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[ProcessNewBlock] Parent block not found: " << block.hashPrevBlock.GetHex().substr(0, 16) << "..." << std::endl;
            std::cout << "[ProcessNewBlock] Storing block as orphan and requesting parent" << std::endl;
        }

        // CRITICAL-3 FIX: Validate orphan block before storing
        CBlockValidator validator;
        std::vector<CTransactionRef> transactions;
        std::string validationError;

        // Deserialize and verify merkle root
        if (!validator.DeserializeBlockTransactions(block, transactions, validationError)) {
            std::cerr << "[Orphan] ERROR: Failed to deserialize orphan block transactions" << std::endl;
            std::cerr << "  Error: " << validationError << std::endl;
            SendRejectMessage(peer_id, "block", "Failed to deserialize block transactions");
            if (ctx.peer_manager) {
                ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::PARSE_FAILURE);
            }
            g_metrics.RecordInvalidBlock();
            return BlockProcessResult::VALIDATION_ERROR;
        }

        if (!validator.VerifyMerkleRoot(block, transactions, validationError)) {
            std::cerr << "[Orphan] ERROR: Orphan block has invalid merkle root" << std::endl;
            std::cerr << "  Error: " << validationError << std::endl;
            SendRejectMessage(peer_id, "block", "Invalid merkle root");
            if (ctx.peer_manager) {
                ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::INVALID_MERKLE_ROOT);
            }
            g_metrics.RecordInvalidBlock();
            return BlockProcessResult::VALIDATION_ERROR;
        }

        // Check for duplicate transactions
        if (!validator.CheckNoDuplicateTransactions(transactions, validationError)) {
            std::cerr << "[Orphan] ERROR: Orphan block contains duplicate transactions" << std::endl;
            SendRejectMessage(peer_id, "block", "Block contains duplicate transactions", REJECT_DUPLICATE);
            if (ctx.peer_manager) {
                ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::DUPLICATE_TRANSACTIONS);
            }
            g_metrics.RecordInvalidBlock();
            return BlockProcessResult::VALIDATION_ERROR;
        }

        // Check for double-spends within block
        if (!validator.CheckNoDoubleSpends(transactions, validationError)) {
            std::cerr << "[Orphan] ERROR: Orphan block contains double-spend" << std::endl;
            SendRejectMessage(peer_id, "block", "Block contains double-spend");
            if (ctx.peer_manager) {
                ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::DOUBLE_SPEND_IN_BLOCK);
            }
            g_metrics.RecordInvalidBlock();
            return BlockProcessResult::VALIDATION_ERROR;
        }

        // Add block to orphan manager (now validated)
        if (ctx.orphan_manager->AddOrphanBlock(peer_id, block)) {
            // BUG #262 FIX: Do NOT free CBlockTracker entry for orphan blocks.
            // Keep them tracked as "in-flight" to prevent re-request loops.
            // When parent arrives and orphan resolves via recursive ProcessNewBlock,
            // MarkBlockReceived is called in the acceptance path, clearing the tracker.
            tracker_guard.released = true;  // Prevent RAII guard from clearing
            // Fold R6: the peer DELIVERED this block, so its download clock is relieved now
            // (Core: delivery is a receipt, whatever the block's later fate). Only the clock
            // half: the tracker ENTRY stays (BUG #262), so no re-request loop. The later
            // MarkBlockReceived finds the seq already absent (a no-op for the clock).

            // IBD OPTIMIZATION: Check if parent is already in-flight
            bool parent_in_flight = false;
            int parent_height = -1;
            if (ctx.headers_manager && ctx.block_tracker) {
                parent_height = ctx.headers_manager->GetHeightForHash(block.hashPrevBlock);
                if (parent_height > 0) {
                    parent_in_flight = ctx.block_tracker->IsTracked(parent_height);
                }
            }

            if (parent_in_flight) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ProcessNewBlock] Orphan block stored - parent height " << parent_height
                              << " already in-flight" << std::endl;
            } else if (parent_height <= 0) {
                // BUG #149 FIX: Parent is not in our header chain (competing fork)
                // Instead of requesting one block at a time (inefficient for deep forks),
                // request HEADERS to find common ancestor efficiently
                //
                // BUG #186 FIX: Only request headers if we're not already syncing.
                // During fork sync, every compact block triggers this code, but FAST PATH
                // is already requesting headers efficiently. Avoid redundant requests.
                //
                // BUG FIX: During IBD below checkpoints, orphan blocks with unknown
                // parents are EXPECTED (tip blocks arriving via compact relay while
                // we're catching up). Don't trigger fork detection below checkpoints.
                bool below_checkpoint = (currentChainHeight < checkpointHeight && blockHeight > checkpointHeight);
                if (below_checkpoint) {
                    // Normal IBD - parent unknown because we haven't synced past checkpoints yet
                } else if (ctx.headers_manager && (!ctx.sync_coordinator || ctx.sync_coordinator->IsSynced())) {
                    // Use pure locator from our tip to find common ancestor
                    const bool request_queued =
                        ctx.headers_manager->MaybeSendGetHeaders(peer_id, uint256());  // null = use our tip's locator

                    if (request_queued) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[ProcessNewBlock] Competing fork detected (parent "
                                      << block.hashPrevBlock.GetHex().substr(0, 16) << " unknown) - requested headers" << std::endl;

                        // POLLGAP P2: the per-peer fork score is taken once per QUEUED request (at most one per
                        // limiter window per peer), not once per announcement while that peer's request is outstanding.
                        if (peer_id >= 0) {
                            s_forkTracker.RecordForkBlock(peer_id, ctx);
                        }
                    } else if (g_verbose.load(std::memory_order_relaxed)) {
                        std::cout << "[ProcessNewBlock] Header request to peer " << peer_id
                                  << " not queued (a request to this peer is outstanding, or the push was refused)" << std::endl;
                    }

                    // BUG #261 FIX: Only signal fork if node is synced
                    // During startup, blocks can arrive with "unknown" parents due to timing.
                    // This is normal startup behavior, not a real fork.
                    bool is_synced = g_node_context.sync_coordinator &&
                                     g_node_context.sync_coordinator->IsSynced();
                    // Fold R7 (A6): the unknown parent is recorded (timestamped, capped) in the
                    // headers manager BEFORE the gauge is set, so its expiry clears the signal.
                    // cs_headers, then the leaf publish: the ProcessHeaders order.
                    // The parent is recorded only when the GETHEADERS was queued (the push can be
                    // refused: the peer is gone, or its send queue is at the hard cap). A parent
                    // recorded with no request in flight would raise the header fork signal and make
                    // ProcessHeaders skip its own request for that parent from every peer until the
                    // entry expires, FORK_PARENT_REQUEST_TIMEOUT_SECS later.
                    if (request_queued && is_synced) {
                        ctx.headers_manager->RecordUnknownParentRequest(block.hashPrevBlock);
                    }
                } else {
                    // Not synced (or no headers manager): the header pipeline owns discovery; this is not a P1 refusal.
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[ProcessNewBlock] Unknown parent while not synced - no header request from the orphan path" << std::endl;
                }
            } else {
                // BUG #279 FIX: Parent hash is known in headers but NOT in chainstate.
                // This happens after VDF distribution tiebreak: the header chain references
                // a replacement block at the same height that we don't have. The IBD
                // coordinator tracks by height and already has a different block at that
                // height, so it will never request this specific hash. Fetch it directly.
                bool parent_in_chainstate = (g_chainstate.GetBlockIndex(block.hashPrevBlock) != nullptr);
                if (!parent_in_chainstate && peer_id >= 0 && ctx.block_fetcher && ctx.connman) {
                    // HOSTLOOP C6: name this place when the parent is far above the chain or its height is unknown.
                    ParentWalkLogger().Note(ParentWalkSite::ORPHAN_PARENT_IN_HEADERS, parent_height, block.hashPrevBlock, g_chainstate.GetHeight());
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[ProcessNewBlock] Parent " << block.hashPrevBlock.GetHex().substr(0, 16)
                                  << "... (height " << parent_height << ") not in chainstate — requesting by hash from peer "
                                  << peer_id << std::endl;
                    if (ctx.block_fetcher->RequestBlockFromPeer(peer_id, parent_height, block.hashPrevBlock)) {
                        CNetMessage parent_msg = ctx.message_processor->CreateGetDataMessage(
                            {{NetProtocol::MSG_BLOCK_INV, block.hashPrevBlock}});
                        ctx.connman->PushMessage(peer_id, parent_msg);
                    }
                } else {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[ProcessNewBlock] Orphan block stored - IBD coordinator will handle block request" << std::endl;
                }
            }
        } else {
            std::cerr << "[Orphan] ERROR: Failed to add block to orphan pool" << std::endl;
            // Fold R6: delivered all the same (the pool refused it): clock receipt, entry kept.
        }

        // BUG #262 FIX: Do NOT clear orphan blocks from the tracker.
        // Previously (BUG #148), we called MarkBlockReceived here which cleared
        // the block from CBlockTracker. This caused a re-request loop:
        //   1. Blocks arrive out of order → stored as orphans → cleared from tracker
        //   2. GetNextBlocksToRequest sees untracked heights → re-requests them
        //   3. FetchBlocks "succeeds" (sends GETDATA) → stall counter never increments
        //   4. Peer may not re-send (already sent) → permanent stall
        // Fix: Keep orphan blocks tracked as "in-flight". They won't be re-requested.
        // When parent arrives and orphan resolves via recursive ProcessNewBlock,
        // MarkBlockReceived is called in the acceptance path, clearing the tracker.
        tracker_guard.released = true;  // Prevent RAII guard from clearing tracker

        // Also mark height as completed to survive the 15s in-flight timeout.
        // Without this, RetryTimeoutsAndStalls clears the entry after 15s and
        // the block gets re-requested, entering a 1/second loop via the blockInDb
        // path which unconditionally calls MarkBlockReceived.
        if (g_node_context.block_tracker && ctx.headers_manager) {
            int orphan_parent_h = ctx.headers_manager->GetHeightForHash(block.hashPrevBlock);
            if (orphan_parent_h > 0) {
                g_node_context.block_tracker->MarkCompleted(block.GetHash(), orphan_parent_h + 1);
            }
        }

        // Notify IBD coordinator of orphan block for Layer 2 fork detection
        if (g_node_context.sync_coordinator) {
            g_node_context.sync_coordinator->OnOrphanBlockReceived();
        }

        return BlockProcessResult::ORPHAN;
    }

    // Calculate height and chain work
    pblockIndex->nHeight = pblockIndex->pprev->nHeight + 1;
    pblockIndex->BuildChainWork();

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[ProcessNewBlock] Block index created (height " << pblockIndex->nHeight << ")" << std::endl;

    // Save block index to database
    if (!db.WriteBlockIndex(blockHash, *pblockIndex)) {
        std::cerr << "[ProcessNewBlock] ERROR: Failed to save block index" << std::endl;
        return BlockProcessResult::DB_ERROR;
    }

    // Seam (tests): a staged fork block is PREVALIDATED here but not yet indexed.
    STORED_BYTES_TEST_PAUSE("fork-indexing-pending");

    // Add to chain state memory map (transfer ownership with std::move)
    if (!g_chainstate.AddBlockIndex(blockHash, std::move(pblockIndex))) {
        std::cerr << "[ProcessNewBlock] ERROR: Failed to add block to chain state" << std::endl;
        return BlockProcessResult::CHAINSTATE_ERROR;
    }

    // HIGH-C001 FIX: After move, retrieve pointer from chain state
    CBlockIndex* pblockIndexPtr = g_chainstate.GetBlockIndex(blockHash);
    if (pblockIndexPtr == nullptr) {
        std::cerr << "[ProcessNewBlock] CRITICAL ERROR: Block index not found after adding!" << std::endl;
        return BlockProcessResult::CHAINSTATE_ERROR;
    }

    // =========================================================================
    // PHASE 6: VALIDATION ROUTING (ASYNC VS SYNC)
    // =========================================================================
    bool useAsyncValidation = false;
    if (ctx.validation_queue && ctx.validation_queue->IsRunning()) {
        int header_height = ctx.headers_manager ?
            ctx.headers_manager->GetBestHeight() : currentChainHeight;
        int blocks_behind = header_height - currentChainHeight;

        // Use async validation if we're more than 10 blocks behind (active IBD)
        // FORK BLOCK FIX: Never use async validation for fork blocks
        // Fork blocks must go through Phase 7 for proper staging/activation
        useAsyncValidation = (blocks_behind > 10) && !isForkBlock;
    }

    if (useAsyncValidation) {
        // Queue for async validation - returns immediately
        int expected_height = pblockIndexPtr->nHeight;
        if (ctx.validation_queue->QueueBlock(peer_id, block, expected_height, blockHash, pblockIndexPtr)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Block queued for async validation (height " << expected_height
                          << ", queue depth: " << ctx.validation_queue->GetQueueDepth() << ")" << std::endl;
            // IBD HANG FIX: Mark block as received IMMEDIATELY
            tracker_guard.released = true;
            ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
            if (g_verbose.load(std::memory_order_relaxed)) {
                auto handler_end = std::chrono::steady_clock::now();
                auto handler_ms = std::chrono::duration_cast<std::chrono::milliseconds>(handler_end - handler_start).count();
                std::cout << "[ProcessNewBlock] EXIT (async) total=" << handler_ms << "ms" << std::endl;
            }
            return BlockProcessResult::ACCEPTED_ASYNC;
        } else {
            std::cerr << "[ProcessNewBlock] WARNING: Failed to queue block for async validation, falling back to sync" << std::endl;
            // Fall through to synchronous validation
        }
    }

    // =========================================================================
    // PHASE 7: SYNCHRONOUS BLOCK ACTIVATION + MINING UPDATE + RELAY
    // =========================================================================

    // FORK BLOCK HANDLING: Skip normal ActivateBestChain for fork blocks
    // Fork blocks are staged and only activated via TriggerChainSwitch when all are ready
    if (isForkBlock) {
        ForkManager& forkMgr = ForkManager::GetInstance();
        auto fork = forkMgr.GetActiveFork();

        if (fork) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Fork block stored with index, checking if ready to switch..." << std::endl;

            // NETH-4 fold R6 (F3): NO caller-side gate. The index-ready tip selection and the
            // chainwork go/no-go (fork tip beats our tip) are decided inside TriggerChainSwitch,
            // in one hold, and re-checked right before ActivateBestChain; NotReady covers "not all
            // received blocks prevalidated", "no indexed prevalidated block yet" and "not ahead".
            // No StageGuard is held here (the staging region above has ended).
            const ForkTransition switchResult = forkMgr.TriggerChainSwitch(ctx, db, fork);
            // NETH-4 fold R6 (F4): "accepted" means ActivateBestChain SUCCEEDED. A Superseded switch
            // (the fork was replaced while it ran unlocked) is a success only if it activated.
            if (switchResult.outcome == ForkOutcome::Switched ||
                (switchResult.outcome == ForkOutcome::Superseded && switchResult.activated)) {
                // Switched: the transition already cleared the ledger and the flags.
                // Superseded: the fork was replaced meanwhile; the ledger and flags are the
                // replacement and are NOT touched here.
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ProcessNewBlock] Fork chain switch "
                              << (switchResult.outcome == ForkOutcome::Switched ? "SUCCESSFUL" : "ran, fork superseded")
                              << "!" << std::endl;

                // FORK ORPHAN FIX: Sweep all blocks in the activated fork range, bounded
                // by the RESULT fork point, whenever a real activation happened.
                if (switchResult.activated && ctx.orphan_manager) {
                    int32_t forkPoint = switchResult.forkPoint;
                    CBlockIndex* pSweep = g_chainstate.GetTip();
                    while (pSweep && pSweep->nHeight > forkPoint) {
                        ResolveOrphanChildren(pSweep->GetBlockHash(), ctx, db);
                        pSweep = pSweep->pprev;
                    }
                }

                // Mark block as received
                tracker_guard.released = true;
                if (ctx.block_fetcher) {
                    ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
                }

                // Sybil defense Phase 1: record which peer relayed this MIK block
                if (ctx.peer_mik_tracker && peer_id >= 0 && !blockMikHex.empty()) {
                    ctx.peer_mik_tracker->RecordMIKRelay(peer_id, blockMikHex);
                }

                if (g_verbose.load(std::memory_order_relaxed)) {
                    auto handler_end = std::chrono::steady_clock::now();
                    auto handler_ms = std::chrono::duration_cast<std::chrono::milliseconds>(handler_end - handler_start).count();
                    std::cout << "[ProcessNewBlock] EXIT (fork switch) total=" << handler_ms << "ms" << std::endl;
                }
                return BlockProcessResult::ACCEPTED;
            } else if (switchResult.outcome == ForkOutcome::Failed ||
                       switchResult.outcome == ForkOutcome::Superseded) {
                // Failed: the transition recorded the failed fork point and cleared state.
                // Superseded with activated == false (F4): ActivateBestChain FAILED while the fork
                // was replaced; the replacement's state is untouched, but this is NOT an accept.
                std::cerr << "[ProcessNewBlock] Fork chain switch FAILED"
                          << (switchResult.outcome == ForkOutcome::Superseded ? " (fork superseded)" : "") << "!" << std::endl;
                return BlockProcessResult::VALIDATION_ERROR;
            } else {
                // NotReady / Stale / Refused: the fork is not (yet) ahead, or is gone. Not a
                // validation failure; the staged state is untouched.
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ProcessNewBlock] Fork block staged, waiting for more work..."
                              << " (stats: " << fork->GetStats() << ")"
                              << " switch=" << (switchResult.outcome == ForkOutcome::Stale ? "stale"
                                  : switchResult.outcome == ForkOutcome::Refused ? "refused" : "not ready")
                              << (switchResult.detail.empty() ? "" : " (" + switchResult.detail + ")") << std::endl;

                // FORK ORPHAN FIX: Resolve orphan children of this newly-indexed fork block.
                // Without this, out-of-order arrivals during fork recovery leave orphans
                // permanently stuck — no CBlockIndex, no chainwork, no switch.
                // Each resolved child cascades through ProcessNewBlock → fork staging →
                // its own ResolveOrphanChildren, building the full fork chain.
                ResolveOrphanChildren(blockHash, ctx, db);

                // Mark block as received
                tracker_guard.released = true;
                if (ctx.block_fetcher) {
                    ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
                }

                if (g_verbose.load(std::memory_order_relaxed)) {
                    auto handler_end = std::chrono::steady_clock::now();
                    auto handler_ms = std::chrono::duration_cast<std::chrono::milliseconds>(handler_end - handler_start).count();
                    std::cout << "[ProcessNewBlock] EXIT (fork staging) total=" << handler_ms << "ms" << std::endl;
                }
                return BlockProcessResult::ACCEPTED_ASYNC;
            }
        }
    }

    // Normal block processing (non-fork blocks)
    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[ProcessNewBlock] Calling ActivateBestChain synchronously..." << std::endl;
        std::cout.flush();
    }
    auto activate_start = std::chrono::steady_clock::now();
    int heightBeforeActivate = g_chainstate.GetHeight();
    bool reorgOccurred = false;
    if (g_chainstate.ActivateBestChain(pblockIndexPtr, block, reorgOccurred)) {
        if (g_verbose.load(std::memory_order_relaxed)) {
            auto activate_end = std::chrono::steady_clock::now();
            auto activate_ms = std::chrono::duration_cast<std::chrono::milliseconds>(activate_end - activate_start).count();
            std::cout << "[ProcessNewBlock] ActivateBestChain succeeded in " << activate_ms << "ms" << std::endl;
        }

        // A1 FIX: Notify IBD coordinator that a block connected successfully
        // Resets orphan streak counter (Layer 2 fork detection) and updates block-flow timestamp
        if (g_node_context.sync_coordinator) {
            g_node_context.sync_coordinator->OnBlockConnected();
        }

        if (reorgOccurred) {
            int heightAfterActivate = g_chainstate.GetHeight();
            bool isVdfTipSwap = (heightAfterActivate == heightBeforeActivate);

            if (isVdfTipSwap) {
                // VDF tip replacement (same height, lower VDF output won) — routine on VDF chains.
                // Only log at verbose level to avoid flooding the console.
                if (g_verbose.load(std::memory_order_relaxed)) {
                    std::cout << "[ProcessNewBlock] VDF tip replacement at height "
                              << heightAfterActivate << " -> "
                              << g_chainstate.GetTip()->GetBlockHash().GetHex().substr(0, 16)
                              << std::endl;
                }
            } else {
                std::cout << "[ProcessNewBlock] CHAIN REORGANIZATION occurred!" << std::endl;
                std::cout << "  New tip: " << g_chainstate.GetTip()->GetBlockHash().GetHex().substr(0, 16)
                          << " (height " << heightAfterActivate << ")" << std::endl;
            }
            g_metrics.RecordReorg();

            g_node_state.new_block_found = true;

            // BUG #32 FIX: Notify callback to update mining template when reorg occurs
            if (g_chain_tip_callback) {
                g_chain_tip_callback(db, g_chainstate.GetHeight(), true /* is_reorg */);
            }

            // VDF DISTRIBUTION RELAY FIX: Relay the block that just became tip via reorg.
            // Without this, VDF distribution winners are never propagated to peers.
            // Only relay when the arriving block IS the new tip (not deep reorgs
            // where the tip may be different from the submitted block).
            if (g_chainstate.GetTip() == pblockIndexPtr) {
                if (ctx.peer_manager && ctx.async_broadcaster) {
                    auto connected_peers = ctx.peer_manager->GetConnectedPeers();
                    std::vector<int> relay_peer_ids;
                    for (const auto& peer : connected_peers) {
                        if (peer && peer->IsHandshakeComplete() && peer->id != peer_id) {
                            relay_peer_ids.push_back(peer->id);
                        }
                    }
                    // Phase 4: Sort relay peers by trust score (highest first)
                    if (!relay_peer_ids.empty() && g_node_context.GetPeerTrustScore) {
                        int chainHeight = g_chainstate.GetHeight();
                        bool trustActive = Dilithion::g_chainParams &&
                            chainHeight >= Dilithion::g_chainParams->trustWeightedNetworkHeight;
                        if (trustActive) {
                            std::sort(relay_peer_ids.begin(), relay_peer_ids.end(),
                                [](int a, int b) {
                                    double ta = g_node_context.GetPeerTrustScore(a);
                                    double tb = g_node_context.GetPeerTrustScore(b);
                                    // Unknown (-1) treated as neutral (50.0)
                                    if (ta < 0) ta = 50.0;
                                    if (tb < 0) tb = 50.0;
                                    return ta > tb;  // Higher trust first
                                });
                        }
                    }

                    if (!relay_peer_ids.empty()) {
                        if (ctx.async_broadcaster->BroadcastBlock(blockHash, block, relay_peer_ids)) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[ProcessNewBlock] Relaying distribution-winning block to "
                                          << relay_peer_ids.size() << " peer(s)" << std::endl;
                        }
                    }
                }
            }
        } else {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[ProcessNewBlock] Block activated successfully" << std::endl;
            g_metrics.blocks_accepted_total++;

            // Clear the stale HEADER-level fork signal when the active chain advances
            // normally, and (COORD A-1) re-evaluate the staged candidate pause: it
            // lasts only while the candidate claimed work beats our tip. Neither
            // call can wipe the other producer bit.
            ForkManager::GetInstance().SetHeaderForkPending(false);
            ForkManager::GetInstance().PublishTipFromChainstate();   // fold R7 (A4): read + publish under cs_main

            // Phase 2.2: Mark this block as received if it was a pending parent request
            if (ctx.orphan_manager) {
                ctx.orphan_manager->MarkParentReceived(blockHash);
            }

            // Check if this became the new tip
            if (g_chainstate.GetTip() == pblockIndexPtr) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ProcessNewBlock] Updated best block to height " << pblockIndexPtr->nHeight << std::endl;
                g_node_state.new_block_found = true;

                // BUG #32 FIX: Notify callback to update mining template
                if (g_chain_tip_callback) {
                    g_chain_tip_callback(db, pblockIndexPtr->nHeight, false /* is_reorg */);
                }

                // BUG #43 FIX: Relay received blocks to other peers (Bitcoin Core standard)
                if (ctx.peer_manager && ctx.async_broadcaster) {
                    auto connected_peers = ctx.peer_manager->GetConnectedPeers();
                    std::vector<int> relay_peer_ids;

                    for (const auto& peer : connected_peers) {
                        if (peer && peer->IsHandshakeComplete() && peer->id != peer_id) {
                            relay_peer_ids.push_back(peer->id);
                        }
                    }

                    // Phase 4: Sort relay peers by trust score (highest first)
                    if (!relay_peer_ids.empty() && g_node_context.GetPeerTrustScore) {
                        int chainHeight = g_chainstate.GetHeight();
                        bool trustActive = Dilithion::g_chainParams &&
                            chainHeight >= Dilithion::g_chainParams->trustWeightedNetworkHeight;
                        if (trustActive) {
                            std::sort(relay_peer_ids.begin(), relay_peer_ids.end(),
                                [](int a, int b) {
                                    double ta = g_node_context.GetPeerTrustScore(a);
                                    double tb = g_node_context.GetPeerTrustScore(b);
                                    // Unknown (-1) treated as neutral (50.0)
                                    if (ta < 0) ta = 50.0;
                                    if (tb < 0) tb = 50.0;
                                    return ta > tb;  // Higher trust first
                                });
                        }
                    }

                    if (!relay_peer_ids.empty()) {
                        if (ctx.async_broadcaster->BroadcastBlock(blockHash, block, relay_peer_ids)) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[ProcessNewBlock] Relaying block to " << relay_peer_ids.size()
                                          << " peer(s) (excluding sender peer " << peer_id << ")" << std::endl;
                        } else {
                            std::cerr << "[ProcessNewBlock] ERROR: Failed to queue block relay" << std::endl;
                        }
                    }
                }
            } else {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[ProcessNewBlock] Block is valid but not on best chain" << std::endl;
            }
        }

        // Process orphan children after successful block activation.
        // Unified via ResolveOrphanChildren helper (same logic used in fork path).
        ResolveOrphanChildren(blockHash, ctx, db);

        // Notify BlockFetcher
        tracker_guard.released = true;
        if (ctx.block_fetcher) {
            ctx.block_fetcher->MarkBlockReceived(peer_id, blockHash);
        }

        // Sybil defense Phase 1: record which peer relayed this MIK's block
        if (ctx.peer_mik_tracker && peer_id >= 0 && !blockMikHex.empty()) {
            ctx.peer_mik_tracker->RecordMIKRelay(peer_id, blockMikHex);
        }

        return BlockProcessResult::ACCEPTED;
    } else {
        std::cerr << "[ProcessNewBlock] ERROR: Failed to activate block in chain" << std::endl;
        return BlockProcessResult::VALIDATION_ERROR;
    }
}

// NETH-4 fold R5 (F2b): the public entry point. The body lives in ProcessNewBlockImpl
// (above); this wrapper reports the final result to the staged candidate, if any.
BlockProcessResult ProcessNewBlock(
    NodeContext& ctx,
    CBlockchainDB& db,
    int peer_id,
    const CBlock& block,
    const uint256* precomputed_hash)
{
    StagedForkRef staged;
    const BlockProcessResult r = ProcessNewBlockImpl(ctx, db, peer_id, block, precomputed_hash, staged);
    if (staged.fork) {
        ForkManager::GetInstance().OnStagedBlockProcessed(ctx, staged.fork, staged.height, staged.hash, r,
                                                          staged.blockIntrinsic);
    }
    return r;
}

// BIP 152 cmpctblock handler, shared by dilithion-node and dilv-node.
// In-flight bounds (Core MAX_BLOCKS_IN_TRANSIT_PER_PEER 16, MAX_CMPCTBLOCKS_INFLIGHT_PER_BLOCK 3)
// live on NodeContext beside the set they bound.

// DIVERGENCE D6 (from Core): the BLOCK handler releases the in-flight marks only
// if the block is HELD (indexed or bytes stored). Core's net_processing.cpp:5064
// removes the block request unconditionally. Here a block rejected before it was
// stored does NOT release the marks: ReleaseCmpctInFlightOrReject (the BLOCK
// handler's call, both node binaries) turns THIS peer's mark into a REJECTED
// tombstone, which is erased by age (120 s) or the peer drop and is not in
// flight, so a rejected arrival cannot re-open a decode AND cannot leave a live
// mark that the D5 in-flight timeout would later cut the peer for. (Lane D5 fold
// R1 A-2: before it, the BLOCK handler left a LIVE mark on a non-held result.)
bool ReleaseCmpctInFlightIfHeld(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash,
                                const CPeerDownloadClock::AdmissionToken* tok, const CPeerDownloadClock::Stamp* stamp,
                                CPeerDownloadClock::Outcome outcome)
{
    // "Held" is exactly the predicate the cmpctblock pre-gate uses to drop (steps
    // 5 and 8): indexed, or the bytes are stored. Three locks, taken one at a
    // time and released before the next; the set's leaf lock last.
    if (g_chainstate.GetBlockIndex(hash) || db.BlockExists(hash)) {
        ctx.ReleaseCmpctInFlight(hash, peer_id, tok, stamp, outcome);
        return true;
    }
    return false;
}

DeliveryEnd EndMarkAtDelivery(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash, BlockProcessResult result,
                              const CPeerDownloadClock::AdmissionToken* tok, const CPeerDownloadClock::Stamp* stamp)
{
    // E8 / E12c: a block we already had ends the slot as IGNORED (the slot ends, nothing new was delivered: no memo,
    // no relief). Only the stamped (real handler) form takes it; the unstamped legacy callers keep ACCEPTED.
    const CPeerDownloadClock::Outcome oc = (stamp && result == BlockProcessResult::ALREADY_HAVE)
        ? CPeerDownloadClock::Outcome::IGNORED : CPeerDownloadClock::Outcome::ACCEPTED;
    if (ReleaseCmpctInFlightIfHeld(ctx, db, peer_id, hash, tok, stamp, oc)) return DeliveryEnd::GOOD;
    switch (result) {
    case BlockProcessResult::ACCEPTED:
    case BlockProcessResult::ACCEPTED_ASYNC:
    case BlockProcessResult::ALREADY_HAVE:
    case BlockProcessResult::ORPHAN:
        // A good delivery that is not (yet) indexed or stored: the slot ends by hash (memo, relief), never a reject.
        ctx.ReleaseCmpctInFlight(hash, peer_id, tok, stamp, oc);
        return DeliveryEnd::GOOD;
    case BlockProcessResult::DB_ERROR:
    case BlockProcessResult::CHAINSTATE_ERROR:
    case BlockProcessResult::REJECTED_TRANSIENT:
        // Our side failed, not the peer's block (every transient reason is about this node's state: clock, block
        // index, identity DB): a withdrawal (no memo, no tombstone) for a caller that still holds the slot. The BLOCK
        // handler's delivery receipt has normally ended the slot by hash before this runs, so there it finds none.
        ctx.UnmarkCmpctInFlight(hash, peer_id, tok);
        return DeliveryEnd::OUR_SIDE;
    case BlockProcessResult::INVALID_POW:
    case BlockProcessResult::VALIDATION_ERROR:
        break;
    }
    return DeliveryEnd::REJECTED;
}

bool ReleaseCmpctInFlightOrReject(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash,
                                  BlockProcessResult result)
{
    switch (EndMarkAtDelivery(ctx, db, peer_id, hash, result)) {
    case DeliveryEnd::GOOD: return true;
    case DeliveryEnd::OUR_SIDE: return false;
    case DeliveryEnd::REJECTED: break;
    }
    // Rejected by validation: the slot is judged by its state (S11 -> E11 tombstone, S1-S8 -> E11, S9/S10 -> E12a
    // no slot effect, no slot -> noop).
    ctx.MarkCmpctRejected(hash, peer_id);
    return false;
}

bool ReleaseCmpctInFlightOrReject(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash,
                                  BlockProcessResult result, const CPeerDownloadClock::Stamp& stamp)
{
    switch (EndMarkAtDelivery(ctx, db, peer_id, hash, result, nullptr, &stamp)) {
    case DeliveryEnd::GOOD: return true;
    case DeliveryEnd::OUR_SIDE: return false;
    case DeliveryEnd::REJECTED: break;
    }
    // Rejected by validation, by the REAL stamp: matched_now -> E11 (tombstone); not matched_now -> E12a (no slot
    // effect; the punishment was already applied by ProcessNewBlock).
    ctx.MarkCmpctRejected(hash, peer_id, stamp);
    return false;
}

void ReleaseInFlightAfterVDFRepairDelivery(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash)
{
    if (ctx.block_fetcher) ctx.block_fetcher->MarkBlockReceived(peer_id, hash);
    ReleaseCmpctInFlightOrReject(ctx, db, peer_id, hash, BlockProcessResult::ACCEPTED);
}

void ReleaseInFlightAfterVDFRepairDelivery(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash,
                                           const CPeerDownloadClock::Stamp& stamp)
{
    if (ctx.block_fetcher) ctx.block_fetcher->MarkBlockReceived(peer_id, hash);
    ReleaseCmpctInFlightOrReject(ctx, db, peer_id, hash, BlockProcessResult::ACCEPTED, stamp);
}

#ifdef DILITHION_TEST_HOOKS
static std::atomic<uint64_t> g_test_cmpct_decode_count{0};
static std::atomic<uint64_t> g_test_cmpct_getheaders_count{0};
uint64_t TestOnlyCmpctDecodeCount() { return g_test_cmpct_decode_count.load(); }
uint64_t TestOnlyCmpctGetHeadersCount() { return g_test_cmpct_getheaders_count.load(); }
static std::atomic<uint64_t> g_test_cmpct_getdata_count{0};
static std::atomic<uint64_t> g_test_cmpct_register_count{0};
uint64_t TestOnlyCmpctRegisterCount() { return g_test_cmpct_register_count.load(); }
static std::atomic<int> g_test_cmpct_force_status{-1};
uint64_t TestOnlyCmpctGetDataCount() { return g_test_cmpct_getdata_count.load(); }
void TestOnlyForceCmpctInitStatus(int status) { g_test_cmpct_force_status.store(status); }
// R4-1 seam: the peer id the liveness check treats as already gone (-1: none).
// The test rig has no connman, so this stands in for "reaper phase 1 has removed
// the node from m_nodes".
static std::atomic<uint64_t> g_test_cmpct_getblocktxn_count{0};
uint64_t TestOnlyCmpctGetBlockTxnCount() { return g_test_cmpct_getblocktxn_count.load(); }
static std::atomic<int> g_test_cmpct_gone_peer{-1};
static std::function<void()> g_test_cmpct_between_hook;
static std::function<void()> g_test_cmpct_after_fallback_hook;
void TestOnlyCmpctSetAfterFallbackHook(std::function<void()> hook) { g_test_cmpct_after_fallback_hook = std::move(hook); }
void TestOnlyCmpctSetBetweenAcquisitionsHook(std::function<void()> hook) { g_test_cmpct_between_hook = std::move(hook); }
void TestOnlyCmpctSetGonePeer(int peer_id) { g_test_cmpct_gone_peer.store(peer_id); }
// D5 fold R1 seam: make every post-mark send (GETBLOCKTXN, full-block GETDATA) report failure.
static std::atomic<bool> g_test_cmpct_force_send_failure{false};
void TestOnlyCmpctForceSendFailure(bool fail) { g_test_cmpct_force_send_failure.store(fail); }
#endif

// The full-block getdata fallback, shared by HandleCmpctBlock and HandleBlockTxn
// (one body, so the two arms cannot drift). No lock is held when this runs.
// Returns false iff a send was attempted and FAILED (the peer is gone, or its send queue is at the hard cap): the caller
// then unmarks, so no live mark outlives the request it stands for (D5 fold R1).
// No network layer (unit rigs): nothing can fail, true.
static bool RequestFullBlockFromPeer(NodeContext& ctx, int peer_id, const uint256& hash)
{
#ifdef DILITHION_TEST_HOOKS
    ++g_test_cmpct_getdata_count;
    if (g_test_cmpct_force_send_failure.load()) return false;
#endif
    if (ctx.connman && ctx.message_processor) {
        NetProtocol::CInv block_inv(NetProtocol::MSG_BLOCK_INV, hash);
        std::vector<NetProtocol::CInv> inv_vec = {block_inv};
        CNetMessage getdata_msg = ctx.message_processor->CreateGetDataMessage(inv_vec);
        return ctx.connman->PushMessage(peer_id, getdata_msg);
    }
    return true;
}

// The gap between the two acquisitions of an E2.c / E2.d: the admission (MarkCmpctInFlight) and the end of the mark.
static void BetweenAcquisitions()
{
#ifdef DILITHION_TEST_HOOKS
    if (g_test_cmpct_between_hook) g_test_cmpct_between_hook();
#endif
}

// The gap between the acquisition that leaves the mark provisional (E2.b fallback, E10 fallback, E2.a attach) and its
// publication, whose token check gates the enqueue (F6-R8 item 1).
static void AfterFallbackAcquisition()
{
#ifdef DILITHION_TEST_HOOKS
    if (g_test_cmpct_after_fallback_hook) g_test_cmpct_after_fallback_hook();
#endif
}

// E2.b: the admitted S9 mark whose decode failed is born S11 (generation 2) and the full block is requested.
// No GETBLOCKTXN was or will be sent. If the own admission is gone (an E17 / E18 / expiry between the admission
// and now) nothing is owed and nothing is sent. A failed send revokes the admission (D5 fold R1 item 3).
static void FullBlockForAdmittedMark(NodeContext& ctx, int peer_id, const uint256& hash,
                                     CPeerDownloadClock::AdmissionToken& admission)
{
    BetweenAcquisitions();
    if (!ctx.FallbackAdmittedMark(hash, peer_id, &admission)) return;   // R4-3: token-checked; a stale end sends nothing
    AfterFallbackAcquisition();
    // F6-R8 (1): publication is ONE token-checked step that gates the enqueue: a stale admission queues nothing; a failed
    // enqueue withdraws the token-checked mark; a queued request activates it (fresh seq, anchor = now).
    (void)ctx.PublishCmpctRequest(hash, peer_id, admission, [&] { return RequestFullBlockFromPeer(ctx, peer_id, hash); });
}

// R4-1: is the connection still live? (present in connman's m_nodes and
// !fDisconnect; CConnman::IsNodeLive takes cs_vNodes alone.) Called with NO lock
// held, strictly AFTER MarkCmpctInFlight has released cs_cmpct_in_flight, so the
// two locks are taken alone, in sequence, and never nested. No connman (unit
// rigs): no reaper exists either, so the connection counts as live.
static bool CmpctPeerStillConnected(NodeContext& ctx, int peer_id)
{
#ifdef DILITHION_TEST_HOOKS
    if (g_test_cmpct_gone_peer.load() == peer_id) return false;
#endif
    return !ctx.connman || ctx.connman->IsNodeLive(peer_id);
}

bool RequestHeadersOnHandshake(NodeContext& ctx, int peer_id)
{
    // Port of the initial-sync GETHEADERS in Core net_processing.cpp:5942-5966, with the synced condition below.
    // While the node is not synced the coordinator's single headers sync peer keeps the pipeline; the peers
    // that complete the handshake first after a start always see IsSynced() false here, and are asked once
    // by CIbdCoordinator::UpdateState when the node becomes synced. One message; its reply goes through the
    // existing queue; the per-peer limiter (MaybeSendGetHeaders) bounds it.
    if (!ctx.headers_manager || !ctx.sync_coordinator || !ctx.sync_coordinator->IsSynced()) return false;
    const bool sent = ctx.headers_manager->MaybeSendGetHeadersFromBestParent(peer_id);
#ifdef DILITHION_TEST_HOOKS
    if (sent) ++g_test_cmpct_getheaders_count;
#endif
    return sent;
}

void HandleCmpctBlock(NodeContext& ctx, CBlockchainDB& db, int peer_id,
                      const CBlockHeaderAndShortTxIDs& cmpctblock)
{
    // Core CMPCTBLOCK pre-gate (net_processing.cpp:4745-4841): parent known ->
    // header accepted -> already-have -> window -> reconstruct. Every check that
    // needs no hash runs before GetHash() (RandomX on DIL); every check that
    // needs the hash runs before the mempool copy. Locks are taken one at a
    // time inside each call and released; nothing is nested (live order is
    // cs_headers -> cs_main, consensus/chain.h).
    if (!ctx.headers_manager) return;  // production always has one; fail closed
    const uint256 prev = cmpctblock.header.hashPrevBlock;

    // 0. PARENT "REFUSED, NOT SCORED" (a wrong reward shape, or a block on one): so is this block. Remembered, no score, no
    //    getheaders, whether or not the parent is in the block index. Charged like any header, before the hash (a fast one:
    //    a block of the older kind is not hashed here).
    if (ctx.headers_manager->IsHashRejectedUnscored(prev)) {
        if (cmpctblock.header.IsVDFBlock() && ctx.headers_manager->ChargeHeaderBudget(peer_id, 1))
            (void)ctx.headers_manager->RefuseChildOfUnscored(prev, cmpctblock.header.GetHash());
        return;
    }

    // 1. PARENT KNOWN (chainstate index or headers manager). Unknown parent:
    //    getheaders (Core 4747-4753), no hash, no decode.
    CBlockHeader parentHeader;
    int parentHeight = -1;
    if (CBlockIndex* pparent = g_chainstate.GetBlockIndex(prev)) {
        parentHeader = pparent->header;
        parentHeight = pparent->nHeight;
    } else if (ctx.headers_manager->GetHeader(prev, parentHeader)) {
        parentHeight = ctx.headers_manager->GetHeightForHash(prev);
    }
    if (parentHeight < 0) {
        // POLLGAP P1: the per-peer limiter (Core net_processing.cpp:4750-4751), not the node-wide flag.
        if (!ctx.sync_coordinator || ctx.sync_coordinator->IsSynced()) {
            const bool sent = ctx.headers_manager->MaybeSendGetHeaders(peer_id, uint256());
#ifdef DILITHION_TEST_HOOKS
            if (sent) ++g_test_cmpct_getheaders_count;
#else
            (void)sent;
#endif
        }
        return;
    }
    const int height = parentHeight + 1;

    // 2. BUDGET: the HEADERS path's per-peer bound, charged before any hash.
    if (!ctx.headers_manager->ChargeHeaderBudget(peer_id, 1)) return;

    // 3. STRUCTURE (no hash; unscored, as the HEADERS worker).
    if (!ctx.headers_manager->QuickValidateHeader(cmpctblock.header, &parentHeader, height)) return;
    // 3b. The HEADERS path's fixed-nBits admission rule (AdmitHeader; DilV /
    //     regtest, any version). No hash, unscored: an honest older node can relay
    //     such a header (R2-7).
    if (!ctx.headers_manager->HeaderMeetsFixedNBitsRule(cmpctblock.header)) return;

    // 4. HASH: the one RandomX hash (memoised on the header).
    uint256 blockHash = cmpctblock.header.GetHash();
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[BIP152] Received CMPCTBLOCK from peer " << peer_id
                  << " (hash=" << blockHash.GetHex().substr(0, 16) << "..."
                  << ", prefilled=" << cmpctblock.prefilledtxn.size()
                  << ", shorttxids=" << cmpctblock.shorttxids.size() << ")" << std::endl;

    // 4b. D5 E2 step 1-2: the announcement is evidence BEFORE and independently of admission (every refusal below
    //     still records and promotes). `known` is read under the headers manager's lock, released before the Txn.
    ctx.RecordAnnouncement(peer_id, blockHash, ctx.headers_manager->HaveHeader(blockHash));

    // 5. ALREADY HAVE (indexed).
    CBlockIndex* pindex = g_chainstate.GetBlockIndex(blockHash);
    if (pindex) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Already have block " << blockHash.GetHex().substr(0, 16)
                      << "... at height " << pindex->nHeight << std::endl;
        return;
    }

    // 5b. The HEADERS path's remaining admission checks (R2-7): a hash this node
    //     already rejected, and the header-time checkpoint; both scored 20 as the
    //     HEADERS path scores them (QueueHeadersForValidation m_rejectedHashes /
    //     CheckpointCheckHeader sites, headers_manager.cpp ~3929-3955).
    //     Equivalence: the HEADERS path's acceptance = QuickValidateHeader +
    //     FullValidateHeader (async worker, ValidationWorkerThread) + these two +
    //     AdmitHeader's fixed-nBits rule (3b). The MTP check lives only in
    //     ValidateHeader, which the queue path does not call.
    //     A hash refused only as "refused, not scored" (a wrong reward shape) is dropped with no score: a node that
    //     has not updated relays such a block honestly. Any other refused hash, and the checkpoint, score 20.
    if (ctx.headers_manager->IsHashRejectedScored(blockHash) ||
        !ctx.headers_manager->HeaderMeetsCheckpoint(height, blockHash)) {
        if (ctx.peer_manager) {
            ctx.peer_manager->Misbehaving(peer_id, 20, MisbehaviorType::INVALID_BLOCK_HEADER);
        }
        return;
    }
    if (ctx.headers_manager->IsHashRejectedUnscored(blockHash)) return;

    // 6. PROOF (a compare; hash memoised). Same scores as the HEADERS worker.
    if (!ctx.headers_manager->FullValidateHeader(cmpctblock.header, height)) {
        if (ctx.peer_manager) {
            ctx.peer_manager->Misbehaving(
                peer_id, cmpctblock.header.IsVDFBlock() ? 20 : 100,
                MisbehaviorType::INVALID_BLOCK_HEADER);
        }
        return;
    }

    // 6b. REGISTER the validated header through the HEADERS path's acceptance
    //     entry (R2-3; Core ProcessNewBlockHeaders, net_processing.cpp:4760-4762),
    //     so even a dropped (out-of-window / unsynced) announcement leaves an
    //     accepted header that ordinary header-driven download fetches. Already
    //     charged (step 2), so the budget is not charged twice. Called with no
    //     lock held, on the same message-handler thread that calls
    //     ProcessNewBlock, so it adds no lock nesting (the live order is
    //     cs_headers -> cs_main, consensus/chain.h). A failure here is harmless:
    //     the announcement is simply not backed by a stored header.
    //     R3-2: the RESULT is checked, as Core returns on a refused
    //     ProcessNewBlockHeaders (4767-4772): every refusal (orphan header,
    //     rejected hash, checkpoint, the sync fallback's MTP verdict) stops the
    //     decode. The HaveHeader guard bounds the registration tail to once per
    //     NEW hash node-wide.
    //     POLLGAP P6(c): the accepted header then raises THIS announcer's record through the one evidence writer,
    //     for every announcer of a block not yet indexed (a known header builds the same facts a stored one reports). The
    //     acceptance point is the one the HEADERS path commits at: the header is stored in mapHeaders.
    HeadersMessageFacts cmpct_facts;
    if (!ctx.headers_manager->HaveHeader(blockHash)) {
#ifdef DILITHION_TEST_HOOKS
        ++g_test_cmpct_register_count;
#endif
        if (!ctx.headers_manager->QueueHeadersForValidation(
                peer_id, std::vector<CBlockHeader>{cmpctblock.header}, /*budget_charged=*/true,
                &cmpct_facts, /*from_headers_message=*/false)) {
            return;
        }
    } else {
        cmpct_facts.kind = HeadersMessageFacts::Kind::CONNECTED;
        cmpct_facts.hashes = {blockHash};
    }
    ctx.headers_manager->CommitHeadersEvidence(ctx.block_tracker.get(), peer_id, {cmpctblock.header}, cmpct_facts);

    // 7. WINDOW (Core 4822, 4835, 4841).
    const int tip = g_chainstate.GetHeight();
    if (height <= tip) return;
    if (height > tip + 2) return;
    if (ctx.sync_coordinator && !ctx.sync_coordinator->IsSynced()) return;

    // 8. SECONDARY dedup. Pooled orphans drain via ResolveOrphanChildren. A
    //    block held as stored bytes with no index (e.g. an evicted orphan) is
    //    re-fed through ProcessNewBlock PHASE 3 when its parent is now indexed:
    //    no decode, no network.
    if (ctx.orphan_manager && ctx.orphan_manager->HaveOrphanBlock(blockHash)) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Already have block " << blockHash.GetHex().substr(0, 16)
                      << "... as an orphan" << std::endl;
        return;
    }
    //    R2-4: no lock is held across BlockExists / ReadBlock / ProcessNewBlock
    //    (the block-bytes mutex is non-recursive and ProcessNewBlock takes it). An
    //    erase between those calls is harmless: ProcessNewBlock judges the bytes it
    //    is handed as an ARRIVAL, not as trusted storage. PHASE 1 trusts the
    //    precomputed hash only when the header registered under it IS this block's
    //    header (block_processing.cpp ~914-920, StoredHeaderIsThisBlock), the
    //    body-commitment gate runs on these bytes before anything is persisted or
    //    recorded (~1050, BlockBodyCommitsToHeader), and PHASE 2+ re-judge proof,
    //    timestamp and coinbase. Bytes erased -> ReadBlock fails -> no call;
    //    bytes replaced -> judged as the replaced bytes.
    if (db.BlockExists(blockHash)) {
        if (g_chainstate.GetBlockIndex(prev)) {
            CBlock stored;
            if (db.ReadBlock(blockHash, stored)) {
                ProcessNewBlock(ctx, db, peer_id, stored, &blockHash);
            }
        }
        return;
    }

    // 8b. MARK BEFORE DECODE (R3-1; Core BlockRequested 1347-1380 + the bound at
    //     4842, which precede InitData at 4855). The in-flight entry exists from
    //     here until the block is held, the peer disconnects, or the in-flight
    //     timeout disconnects the announcer (lane D5: a live mark is never aged
    //     out; only a REJECTED tombstone expires, at age > 120 s on the Tick cadence). InitData runs only on MARKED, so one valid
    //     in-window header cannot be replayed to re-run the decode. A refusal does no work. Over the bound
    //     Core decodes optimistically (4900-4917); we do not (divergence D1).
    CPeerDownloadClock::AdmissionToken admission;   // R3-1: the second acquisition ends only this incarnation
    //     F6-R8 (5): ONLY MARKED continues. ALREADY_THIS_PEER (Core 4851-4853), PER_BLOCK_FULL, PER_PEER_FULL and ALREADY_HAVE
    //     (the block was accepted between the pre-gate and the admission) all return: no decode, no attach, no request.
    const NodeContext::MarkResult admitted = ctx.MarkCmpctInFlight(blockHash, peer_id, height, &admission, /*provisional=*/true);
    if (admitted != NodeContext::MarkResult::MARKED) return;

    // 8c. LIVENESS AFTER MARK (R4-1; Core: FinalizeNode cannot run while
    //     ProcessMessages holds the node). The reaper removes the node from
    //     m_nodes (phase 1) BEFORE DispatchPeerDisconnected ->
    //     DropCmpctInFlightOnDisconnect (phase 2), and the drop only erases what is
    //     there when it runs. Linearisation:
    //       reaper : remove from m_nodes [cs_vNodes]   -> drop [leaf lock]
    //       handler: mark [leaf lock]                  -> lookup [cs_vNodes]
    //     If our mark is ordered after the drop, the removal happened-before our
    //     lookup, so we see "gone" and erase our own entry; if it is ordered
    //     before the drop, the drop erases it. Either way no entry for a gone
    //     peer survives. No lock is held across the two calls.
    if (!CmpctPeerStillConnected(ctx, peer_id)) {
        ctx.UnmarkCmpctInFlight(blockHash, peer_id, &admission);
        return;
    }

    // 8d. NETH-1 R2d: an over-domain cmpctblock (flagged by the parser; lists empty)
    //     is READ_STATUS_FAILED by construction, so it takes the full-block fallback
    //     here, BEFORE any mempool work (no snapshot copy, no decode count). The mark
    //     stays (PENDING = getdata sent), exactly as the 3d arm: it is mark-bounded
    //     (one in-flight entry per block/peer, 120 s ttl) and re-armable once the
    //     entry expires, at parity with Core's failed-reconstruction path.
    if (cmpctblock.index_domain_exceeded) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Compact block exceeds the index domain - requesting full block" << std::endl;
        FullBlockForAdmittedMark(ctx, peer_id, blockHash, admission);
        return;
    }

    // POST-MARK EXITS (D5 fold R1 item 3): from here every path out of this function
    // either leaves a request OUTSTANDING (a getdata / getblocktxn that was sent, or a
    // block being processed to completion), or removes the live mark. A live mark with
    // no outstanding request would end in a D5 cut of an honest peer. The exits:
    //   E2.c success + held / ORPHAN -> the mark ends by hash (memo, relief), EndMarkAtDelivery
    //   E2.d success + rejected      -> RejectAdmittedMark (tombstone, E20), punished by ProcessNewBlock
    //   E2.d INVALID                 -> RejectAdmittedMark (tombstone, E20), Misbehaving 100
    //   E2.a EXTRA_TXN, send ok      -> PARKED, GETBLOCKTXN outstanding
    //   EXTRA_TXN, attach fails      -> mark already gone (disconnect / expiry): nothing live
    //   EXTRA_TXN, send FAILS        -> UnmarkCmpctInFlight
    //   E2.b merkle / FAILED         -> born S11, full-block GETDATA outstanding, or UnmarkCmpctInFlight if the send fails
    // 9. RECONSTRUCT (below).
#ifdef DILITHION_TEST_HOOKS
    ++g_test_cmpct_decode_count;
#endif
    // Phase 4: Full mempool reconstruction
    // 1. Get mempool transactions
    CTxMemPool* mempool = g_mempool.load();
    std::vector<CTransaction> mempool_txs;
    if (mempool) {
        auto tx_refs = mempool->GetOrderedTxs();
        mempool_txs.reserve(tx_refs.size());
        for (const auto& tx_ref : tx_refs) {
            if (tx_ref) {
                mempool_txs.push_back(*tx_ref);
            }
        }
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Attempting reconstruction with " << mempool_txs.size() << " mempool txns" << std::endl;
    }

    // 2. Create PartiallyDownloadedBlock and fill from mempool
    auto partial_block = std::make_unique<PartiallyDownloadedBlock>();
    // (The over-domain flag was routed at 8d, before the mempool snapshot.)
    ReadStatus status = partial_block->InitData(cmpctblock, mempool_txs);
#ifdef DILITHION_TEST_HOOKS
    if (g_test_cmpct_force_status.load() >= 0)
        status = static_cast<ReadStatus>(g_test_cmpct_force_status.load());
#endif
    // Full-block fallback (shared helper). The mark stays (PENDING = getdata
    // sent): Core 4863-4866 keeps the entry on this arm. If the getdata could not
    // be sent there is no outstanding request: the mark goes (D5 fold R1 item 3).
    auto requestFullBlock = [&]() { FullBlockForAdmittedMark(ctx, peer_id, blockHash, admission); };

    if (status == ReadStatus::OK) {
        // 3a. Fully reconstructed - extract and validate block
        CBlock block;
        if (!partial_block->GetBlock(block)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] Block reconstruction failed (merkle mismatch) - requesting full block" << std::endl;
            // Merkle root mismatch - request full block as fallback; mark kept.
            requestFullBlock();
            return;
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Block fully reconstructed from mempool!" << std::endl;

        // Process the reconstructed block using ProcessNewBlock with precomputed hash
        auto result = ProcessNewBlock(ctx, db, peer_id, block, &blockHash);
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] ProcessNewBlock result: " << BlockProcessResultToString(result) << std::endl;
        // E2.c: held (or pooled as an ORPHAN) -> the mark ends by hash, every peer's mark goes (Core 4971 / 3622).
        // E2.d: rejected by validation -> this peer's mark becomes a tombstone (no request was sent), so the same
        // announcement cannot be decoded again. ProcessNewBlock has already scored the peer.
        // If an E17 / E18 erased the own mark since the admission, or a newer incarnation of the same key now stands
        // there (not-found, R3-1), E2.c still writes the memo and relieves every other peer and leaves the newer slot
        // alone; E2.d writes no tombstone and runs no E20 (the score above does not depend on the slot).
        BetweenAcquisitions();
        if (EndMarkAtDelivery(ctx, db, peer_id, blockHash, result, &admission) == DeliveryEnd::REJECTED) {
            // F6-R9 (3): a false here is the NOT-FOUND end (the own admission is gone: an E17 / E18, or a newer incarnation of
            // the key); the peer was already scored above and nothing depends on the slot. The SAME incarnation in a moved
            // state is a counted Violation inside the clock (a frame can no longer move an unpublished mark), not a false.
            ctx.RejectAdmittedMark(blockHash, peer_id, &admission);
        }

    } else if (status == ReadStatus::EXTRA_TXN) {
        // 3b. Need missing transactions - send GETBLOCKTXN
        auto missing_indices = partial_block->GetMissingTxIndices();
        size_t missing_count = missing_indices.size();
        size_t total_txns = cmpctblock.prefilledtxn.size() + cmpctblock.shorttxids.size();

        // NETH-1 R2c: the request indexes are uint16 positions. The cmpctblock parser
        // flags (and never decodes) anything over BIP152_INDEX_DOMAIN, so
        // total_txns, and with it missing_count, cannot exceed the domain here. This
        // is the defensive pin: if that ever breaks, fetch the full block rather than
        // emit wrapped (wrong) indexes.
        if (total_txns > NetProtocol::BIP152_INDEX_DOMAIN || missing_count > NetProtocol::GETBLOCKTXN_MAX_INDEXES) {
            requestFullBlock();
            return;
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Need " << missing_count << "/" << total_txns
                      << " missing transactions - sending GETBLOCKTXN" << std::endl;

        BetweenAcquisitions();   // F6-R7: the gap between the admission and the token-checked attach
        // Park the partial on this peer's mark (PENDING -> PARKED). Refused if the
        // mark vanished mid-decode (disconnect or expiry): drop, send nothing. F6-R7: token-checked, a stale admission
        // (an E17 / E18 landed, a newer incarnation of the same key may stand there) attaches nothing and sends nothing.
        if (!ctx.AttachCmpctPartial(blockHash, peer_id, partial_block, &admission)) return;
        AfterFallbackAcquisition();   // F6-R8: the gap between the attach and the publication

        // F6-R8 (1): publication is ONE token-checked step that gates the enqueue. A stale admission (an E17 / E18 / replacement
        // landed since) queues NO GETBLOCKTXN and counts none; a failed enqueue leaves no outstanding request, so the PARKED mark
        // (and its partial) is withdrawn (D5 fold R1 item 3); a queued request starts the clock (fresh seq, anchor = now).
        (void)ctx.PublishCmpctRequest(blockHash, peer_id, admission, [&]() -> bool {
#ifdef DILITHION_TEST_HOOKS
            ++g_test_cmpct_getblocktxn_count;
#endif
            bool sent = true;
            if (ctx.connman && ctx.message_processor) {
                BlockTransactionsRequest req;
                req.blockhash = blockHash;
                req.indexes = missing_indices;
                CNetMessage getblocktxn_msg = ctx.message_processor->CreateGetBlockTxnMessage(req);
                sent = ctx.connman->PushMessage(peer_id, getblocktxn_msg);
            }
#ifdef DILITHION_TEST_HOOKS
            if (g_test_cmpct_force_send_failure.load()) sent = false;
#endif
            return sent;
        });

    } else if (status == ReadStatus::INVALID) {
        // 3c. READ_STATUS_INVALID (Core 4857-4860): the structure is malformed
        // for a header that passed the pre-gate. Misbehaving 100, as Core. The
        // mark is kept as a REJECTED tombstone (divergence D2: Core erases it
        // and relies on the disconnect; seed IPs are ban-exempt here).
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Compact block invalid - scoring peer " << peer_id << std::endl;
        if (ctx.peer_manager) {
            ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::INVALID_BLOCK_HEADER);
        }
        BetweenAcquisitions();
        // F6-R9 (3): as above, a false is the not-found end; a moved admitted mark is a counted Violation in the clock.
        ctx.RejectAdmittedMark(blockHash, peer_id, &admission);
    } else {
        // 3d. READ_STATUS_FAILED (Core 4861-4872): fetch the full block; mark kept
        // (divergence D3: never Core's 4869 "give up" arm).
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Compact block failed (status=" << static_cast<int>(status)
                      << ") - requesting full block" << std::endl;
        requestFullBlock();
    }
}

// getdata serving handler, shared by both node binaries (NETH-1 R2i; moved verbatim out of
// the two SetGetDataHandler lambdas, which differed only in brace placement; behaviour
// unchanged, `g_node_context` became `ctx`, the node mains pass g_node_context).
void HandleGetData(NodeContext& ctx, CBlockchainDB& db, int peer_id,
                   const std::vector<NetProtocol::CInv>& requested_items)
{
    // NETH-1 R2k: tell the processor which requested blocks were NOT served (read failed or block
    // unknown, no connman/processor, enqueue refused) so they are not recorded as served.
    auto unserved = [&](const uint256& h) {
        if (ctx.message_processor) ctx.message_processor->ReportGetDataUnserved(h);
    };
    for (const auto& item : requested_items) {
        if (item.type == NetProtocol::MSG_BLOCK_INV) {
            // Look up block in database by RandomX hash
            // SIMPLIFICATION: We now use RandomX hash everywhere, so direct lookup should work
            CBlock block;
            bool found = db.ReadBlock(item.hash, block);

            if (found) {
                // Send block to requesting peer
                if (ctx.connman && ctx.message_processor) {
                    CNetMessage blockMsg = ctx.message_processor->CreateBlockMessage(block);
                    // NETH-1 R2j: the full serialization exists only to print its size, so it is
                    // taken only when the log line is (PushMessage serializes once for the wire).
                    if (g_verbose.load(std::memory_order_relaxed)) {
                        const auto serialized = blockMsg.Serialize();
                        std::cout << "[BLOCK-SERVE] Sending block " << item.hash.GetHex().substr(0, 16)
                                  << "... to peer " << peer_id
                                  << " (vtx=" << block.vtx.size() << " bytes, msg=" << serialized.size() << " bytes)" << std::endl;
                    }
                    if (!ctx.connman->PushMessage(peer_id, blockMsg)) {
                        unserved(item.hash);
                    } else if (g_verbose.load(std::memory_order_relaxed)) {
                        std::cout << "[BLOCK-SERVE] PushMessage SUCCEEDED for block to peer " << peer_id << std::endl;
                    }
                } else {
                    unserved(item.hash);
                }
            } else {
                unserved(item.hash);
                std::cout << "[P2P] Peer " << peer_id << " requested unknown block: "
                          << item.hash.GetHex().substr(0, 16) << "..." << std::endl;
                // DEBUG: Check if block exists in chainstate under this hash
                if (g_verbose.load(std::memory_order_relaxed)) {
                    CBlockIndex* pindex = g_chainstate.GetBlockIndex(item.hash);
                    if (pindex) {
                        std::cout << "[DEBUG] Block IS in chainstate at height " << pindex->nHeight
                                  << " but NOT in block database!" << std::endl;
                    } else {
                        std::cout << "[DEBUG] Block NOT in chainstate either - hash doesn't exist" << std::endl;
                    }
                }
            }
        }
        // Phase 5: Transaction relay - implement MSG_TX_INV handling after testnet stabilizes
    }
}

// BIP 152 getblocktxn serving handler, shared by both node binaries (moved verbatim
// from the two main files by NETH-1 R2d; behaviour unchanged).
bool BlockTxnWithinServeDepth(int blockHeight, int tipHeight)
{
    return blockHeight >= tipHeight - NetProtocol::MAX_BLOCKTXN_DEPTH;
}

void HandleGetBlockTxn(NodeContext& ctx, CBlockchainDB& db, int peer_id,
                       const BlockTransactionsRequest& req)
{
    // NETH-1 R2j: every exit of this serving path (refusal, failed read or deserialize, out-of-range
    // index, refused enqueue, exception, success) releases served state if the peer was reaped
    // meanwhile. Teardown runs on another thread and can land after the caller's liveness check.
    // NETH-1 R2k: live-node admission first: a disconnect-marked or detached peer is refused
    // unscored, before any limiter / dedup state is created and before any disk read.
    if (!PeerAdmittedForServing(peer_id, ctx.connman.get())) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] getblocktxn from peer " << peer_id << " not admitted (peer not live)" << std::endl;
        return;
    }
    ServedStateReleaseScope release_scope(peer_id, ctx.connman.get());
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[BIP152] Received GETBLOCKTXN from peer " << peer_id
                  << " (block=" << req.blockhash.GetHex().substr(0, 16)
                  << "..., " << req.indexes.size() << " txns requested)" << std::endl;

    // NETH-1 R2e: Core's depth rule (net_processing.cpp:4417-4457), decided BEFORE any
    // disk read so a deep request costs no read or deserialize. No index entry: we do not
    // have the block (Core 4424-4428), nothing is sent. Deeper than MAX_BLOCKTXN_DEPTH
    // (or no tip to measure from): Core queues the FULL block through the getdata path
    // instead of a blocktxn (4446-4457), so the requester must actually receive the bytes.
    // Not ported: Core's m_most_recent_block memory cache (4408-4416), which only avoids
    // a disk read for the newest block; this node reads from the block database.
    {
        bool have_index = false, have_data = false, within_depth = false;
        {
            CChainState::MainLockGuard mainLock(g_chainstate);
            CBlockIndex* pindex = g_chainstate.GetBlockIndex(req.blockhash);
            if (pindex != nullptr) {
                have_index = true;
                have_data = (pindex->nStatus & CBlockIndex::BLOCK_HAVE_DATA) != 0;
                const CBlockIndex* tip = g_chainstate.GetTip();
                within_depth = tip != nullptr && BlockTxnWithinServeDepth(pindex->nHeight, tip->nHeight);
            }
        }
        if (!have_index) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] Don't have requested block " << req.blockhash.GetHex().substr(0, 16) << "..." << std::endl;
            return;
        }
        if (!within_depth) {
            // NETH-1 R2f (L-3): Core checks HAVE_DATA before queueing the full block (4446-4457).
            // The getdata handler would answer a missing block silently, but only after the
            // hash was recorded in the peer's served-block dedup set; a header-only entry is
            // therefore refused here, before any state is touched.
            if (!have_data) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[BIP152] Don't have block data for " << req.blockhash.GetHex().substr(0, 16) << "..." << std::endl;
                return;
            }
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] getblocktxn for a block > " << NetProtocol::MAX_BLOCKTXN_DEPTH
                          << " deep from peer " << peer_id << " - serving the full block" << std::endl;
            if (ctx.message_processor) ctx.message_processor->ServeBlockViaGetData(peer_id, req.blockhash);
            return;
        }
        // NETH-1 R2g: as on the deep arm, a header-only entry is refused BEFORE the limiter
        // is charged or the dedup is consulted, so it costs the peer nothing and records nothing.
        if (!have_data) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] Don't have block data for " << req.blockhash.GetHex().substr(0, 16) << "..." << std::endl;
            return;
        }
        // NETH-1 R2h: fail closed without a processor (no limiter, no dedup, nothing to serve with).
        if (!ctx.message_processor) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] getblocktxn from peer " << peer_id << " not admitted (no message processor)" << std::endl;
            return;
        }
        // NETH-1 R2h: a repeat getblocktxn for a block already served to this peer on this
        // connection (as a block or as a blocktxn) gets the FULL block through the getdata path,
        // the same shape as the deep arm above (Core answers a getblocktxn it will not serve as a
        // blocktxn with the full block, net_processing.cpp 4446-4457). This is checked BEFORE the
        // rate charge so the request is charged exactly once, by getdata itself; the getdata path's
        // per-hash cooldown, byte budget and strikes bound the repeats.
        if (ctx.message_processor->IsBlockServedToPeer(peer_id, req.blockhash)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] repeat getblocktxn from peer " << peer_id << " - serving the full block" << std::endl;
            ctx.message_processor->ServeBlockViaGetData(peer_id, req.blockhash);
            return;
        }
        // NETH-1 R2f (M-1): a first-time within-depth request costs a block-database read plus a
        // full deserialize, so it is charged to the same per-peer getdata rate limiter the
        // getdata path uses. Over the limit it is REFUSED BEFORE ANY READ AND NOT SCORED (R2i):
        // the refusal costs us nothing, Core does not rate-limit getblocktxn at all, and an honest
        // peer must not be penalized for it.
        // DECLARED (shared limiter): the limiter is shared with getdata, so an honest peer that
        // has just sent 50 getdata in the same 1-2 s window and then asks for a getblocktxn has
        // that one request dropped (no score); the compact-block path then recovers through the
        // full-block fallback. Pinned by r2h_mixed_traffic_*.
        if (!ctx.message_processor->AdmitBlockTxnServe(peer_id)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] getblocktxn from peer " << peer_id << " not admitted (rate limit)" << std::endl;
            return;
        }
    }

    // Load the requested block
    CBlock block;
    if (!db.ReadBlock(req.blockhash, block)) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Don't have requested block " << req.blockhash.GetHex().substr(0, 16) << "..." << std::endl;
        return;
    }

    // Deserialize transactions from block
    std::vector<CTransaction> transactions;
    if (!DeserializeTransactionsFromVtx(block.vtx, transactions)) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Failed to deserialize transactions from block" << std::endl;
        return;
    }

    // Build response with requested transactions
    BlockTransactions resp;
    resp.blockhash = req.blockhash;

    for (uint16_t idx : req.indexes) {
        if (idx >= transactions.size()) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] Peer requested invalid tx index " << idx
                          << " (block has " << transactions.size() << " txns)" << std::endl;
            // Core v28 net_processing.cpp:2707-2711 (SendBlockTransactions): Misbehaving()
            // marks the peer for discouragement at once. Score 100 is the ban threshold,
            // the nearest equivalent here. An honest peer indexes into the block it was
            // sent for this very hash, so this cannot fire for one.
            // (Score asymmetry, both unreachable from an honest sender: the cmpctblock
            // prefilled-index throw in the parser scores 10; this one scores 100, as Core's.)
            // NETH-1 R2h: nothing was sent, so no served-block record is written.
            if (ctx.peer_manager) {
                ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::PARSE_FAILURE);
            }
            return;
        }
        resp.txn.push_back(transactions[idx]);
    }

    // Send blocktxn response. NETH-1 R2h: the served-block record means "a blocktxn was
    // queued to this peer": it is written only after the response is fully built and the
    // connection manager has accepted it. A failed read, an out-of-range index, an exception
    // or a refused enqueue leaves no record, so an honest retry is served as a blocktxn. The rate
    // charge taken before the read is not refunded, so repeated failures stay bounded.
    if (ctx.connman) {
        CNetMessage blocktxn_msg = ctx.message_processor->CreateBlockTxnMessage(resp);
        if (ctx.connman->PushMessage(peer_id, blocktxn_msg)) {
            // R2i: the connman lets the record undo itself if the peer was reaped between the
            // enqueue above and this write (teardown runs on another thread).
            ctx.message_processor->RecordBlockTxnServed(peer_id, req.blockhash, ctx.connman.get());
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[BIP152] Sent BLOCKTXN with " << resp.txn.size() << " transactions to peer " << peer_id << std::endl;
        } else if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[BIP152] BLOCKTXN to peer " << peer_id << " was not queued; nothing recorded" << std::endl;
        }
    }
}

// E10: a matched blocktxn that does not yield an acceptable block re-phases the same mark (S10 -> S11) and the
// full block is requested after the clock transaction has released. Absent slot: nothing is owed, nothing sent.
static void FallbackToFullBlock(NodeContext& ctx, int peer_id, const uint256& hash, const CPeerDownloadClock::Stamp* stamp)
{
    // E10: by the real stamp when the handler has one (the slot must still be that incarnation), else the legacy
    // emulation.
    // F6-R8 (4): the fallback leaves the mark PROVISIONAL and hands back the new incarnation's token; the same token-checked
    // publication that gates the GETDATA enqueue activates it.
    CPeerDownloadClock::AdmissionToken tok;
    if (!(stamp ? ctx.FallbackMarkOnBlockTxn(hash, peer_id, *stamp, &tok) : ctx.FallbackMarkOnBlockTxn(hash, peer_id, &tok))) return;
    AfterFallbackAcquisition();
    (void)ctx.PublishCmpctRequest(hash, peer_id, tok, [&] { return RequestFullBlockFromPeer(ctx, peer_id, hash); });
}

// BIP 152 blocktxn handler (R3-4), shared by both node binaries. Core
// net_processing.cpp:3630-3710.
static void HandleBlockTxnImpl(NodeContext& ctx, CBlockchainDB& db, int peer_id, const BlockTransactions& resp,
                               const CPeerDownloadClock::Stamp* stamp);

void HandleBlockTxn(NodeContext& ctx, CBlockchainDB& db, int peer_id, const BlockTransactions& resp)
{
    HandleBlockTxnImpl(ctx, db, peer_id, resp, nullptr);
}

void HandleBlockTxn(NodeContext& ctx, CBlockchainDB& db, int peer_id, const BlockTransactions& resp,
                    const CPeerDownloadClock::Stamp& stamp)
{
    HandleBlockTxnImpl(ctx, db, peer_id, resp, &stamp);
}

static void HandleBlockTxnImpl(NodeContext& ctx, CBlockchainDB& db, int peer_id, const BlockTransactions& resp,
                               const CPeerDownloadClock::Stamp* stamp)
{
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[BIP152] Received BLOCKTXN from peer " << peer_id
                  << " (block=" << resp.blockhash.GetHex().substr(0, 16)
                  << "..., " << resp.txn.size() << " txns)" << std::endl;

    // E12a / E12d: a frame whose stamp is not matched_now (no mark, stale generation, wrong kind, duplicate) changes no
    // slot and is not punished; the PARKED partial is left to its owner (the mark's end or expiry).
    if (stamp && !stamp->matched) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] BLOCKTXN from peer " << peer_id << " is not matched: no slot effect" << std::endl;
        return;
    }

    // THIS peer's PARKED entry only (PARKED -> PENDING). Another peer's BLOCKTXN,
    // a replay, an expired or already-consumed entry: not expected, drop (Core
    // 3648-3651). Nothing of another peer's is touched.
    std::unique_ptr<PartiallyDownloadedBlock> partial_block =
        ctx.TakeCmpctPartial(resp.blockhash, peer_id);
    if (!partial_block) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] BLOCKTXN not expected from peer " << peer_id << std::endl;
        return;
    }

    // No lock is held across FillMissingTxs / GetBlock / ProcessNewBlock.
    ReadStatus status = partial_block->FillMissingTxs(resp.txn);
    if (status != ReadStatus::OK) {
        // Core 3656-3660: INVALID -> Misbehaving. E10: the mark re-phases S10 -> S11 and the full block is
        // requested; a re-announce is refused at the slot (slot_exists) and a replayed BLOCKTXN finds no partial.
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Failed to fill missing transactions (status=" << static_cast<int>(status)
                      << ") - scoring peer " << peer_id << std::endl;
        if (ctx.peer_manager) {
            ctx.peer_manager->Misbehaving(peer_id, 100, MisbehaviorType::INVALID_BLOCK_HEADER);
        }
        FallbackToFullBlock(ctx, peer_id, resp.blockhash, stamp);
        return;
    }

    CBlock block;
    if (!partial_block->GetBlock(block)) {
        // Merkle mismatch (Core FillBlock FAILED, 3661-3667): E10, the full block is requested.
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Block reconstruction failed (merkle mismatch) - requesting full block" << std::endl;
        FallbackToFullBlock(ctx, peer_id, resp.blockhash, stamp);
        return;
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[BIP152] Block fully reconstructed with " << resp.txn.size() << " received transactions!" << std::endl;

    auto result = ProcessNewBlock(ctx, db, peer_id, block, &resp.blockhash);
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[BIP152] ProcessNewBlock result: " << BlockProcessResultToString(result) << std::endl;
    // Held / ORPHAN: E9, the mark ends by hash. Rejected by validation: E10 (S10 -> S11), one full-block GETDATA;
    // the tombstone comes only if that full block is then garbage (E11 at S12).
    if (EndMarkAtDelivery(ctx, db, peer_id, resp.blockhash, result, nullptr, stamp) == DeliveryEnd::REJECTED) {
        FallbackToFullBlock(ctx, peer_id, resp.blockhash, stamp);
    }
}
