// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <net/net.h>
#include <set>
#include <util/error_format.h>  // UX: Better error messages
#include <net/connection_quality.h>  // Network: Connection quality metrics
#include <net/partition_detector.h>  // Network: Partition detection
#include <consensus/params.h>
#include <consensus/chain.h>  // For CChainState
#include <net/tx_relay.h>
#include <net/banman.h>  // For MisbehaviorType
#include <net/features.h>  // Feature flags system
#include <core/node_context.h>  // Phase 1.2: NodeContext for global state
#include <net/connman.h>  // Phase 5: For CConnman::PushMessage
#include <net/node.h>     // For CNode (genesis mismatch IP tracking)
#include <net/headers_manager.h>  // For CHeadersManager (IBD check)
#include <util/strencodings.h>
#include <util/time.h>
#include <util/logging.h>  // Bitcoin Core-style logging
#include <wallet/crypter.h>  // GetStrongRandBytes (OS entropy for the VERSION nonce)
#include <core/chainparams.h>
#include <node/mempool.h>
#include <node/utxo_set.h>
#include <consensus/tx_validation.h>
#include <consensus/chain.h>  // BUG #50 FIX: For g_chainstate.GetHeight()
#include <node/genesis.h>     // P2-3: For GetGenesisHash() validation
#include <net/block_fetcher.h>  // BUG #68 FIX: For BlockFetcher peer disconnect notification
// REMOVED: #include <net/node_state.h> - CNodeStateManager replaced by CPeerManager
// REMOVED: #include <net/message_queue.h> - CMessageProcessorQueue was unused
#include <random>
#include <stdexcept>
#include <thread>   // BUG #91: For std::this_thread::sleep_for
#include <chrono>   // BUG #91: For std::chrono::milliseconds
#include <cstring>
#include <cstdio>    // std::snprintf (reject ccode formatting)
#include <algorithm>
#include <iostream>
#include <sstream>

// Platform-specific socket headers for error codes (WSAETIMEDOUT, EAGAIN, etc.)
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
// Undefine Windows macros that conflict with our method names
#undef SendMessage
#else
#include <errno.h>
#include <netdb.h>      // For gethostname, getaddrinfo
#include <unistd.h>     // For gethostname
#include <arpa/inet.h>  // For inet_ntop
#endif

// NET-003 FIX: Define consensus limits to prevent integer overflow in vector resize
// These prevent DoS attacks via malicious size values causing heap corruption
// Note: vtx is a byte vector (serialized tx data), so this limits BYTES not tx count.
// BUG-003 follow-up: references Consensus::MAX_BLOCK_SIZE directly so the P2P
// receive cap can never drift from the consensus block-size limit.
static const uint64_t MAX_BLOCK_VTX_BYTES = static_cast<uint64_t>(Consensus::MAX_BLOCK_SIZE);
static const uint64_t MAX_TX_INPUTS = 10000;            // Max inputs per transaction
static const uint64_t MAX_TX_OUTPUTS = 10000;           // Max outputs per transaction
static const uint64_t MAX_SCRIPT_SIZE = 20000;          // Max script size (raised for Dilithium sigs)

// P2-1 FIX: Rate limiting for GETDATA messages (DoS protection)
// Limits: 50 GETDATA messages per second per peer (increased from 10 for IBD sync)
static std::map<int, std::vector<int64_t>> g_peer_getdata_timestamps;
static std::mutex cs_getdata_rate;
static const size_t MAX_GETDATA_PER_SECOND = 50;
// Score for a malformed getblocktxn request (count or index outside the uint16 domain, or a
// non-ascending index list): unreachable from the honest sender, so deliberate (NETH-1 R2f).
static const int GETBLOCKTXN_MALFORMED_SCORE = 100;

// P3-N2 FIX: Rate limiting for HEADERS messages (DoS protection)
// BUG #178 FIX: Increased from 3 to 10 per second
// During IBD/sync, peers legitimately send many header batches in response to
// GETHEADERS. 3/sec was too aggressive and caused peers to be banned mid-sync.
// 10/sec allows for fast sync while still protecting against DoS floods.
static std::map<int, std::vector<int64_t>> g_peer_headers_timestamps;
static std::mutex cs_headers_rate;
static const size_t MAX_HEADERS_PER_SECOND = 10;

// P2-2 FIX: Per-IP connection cooldown to prevent rapid reconnection DoS
// Prevents attackers from exhausting connection slots via reconnection churn
static std::map<std::string, int64_t> g_last_connection_attempt;
static std::mutex cs_connection_cooldown;
static const int64_t CONNECTION_COOLDOWN_SECONDS = 30;

// Per-connection GETDATA deduplication: track recently-served block hashes per peer
// If a peer re-requests blocks we already served ON THIS CONNECTION, increment misbehavior.
// Legitimate reconnecting peers get a fresh slate (new peer_id = new connection).
static std::map<int, std::set<uint256>> g_peer_served_blocks;
static std::mutex cs_served_blocks;
static const size_t MAX_SERVED_BLOCKS_TRACK = 500;  // Track last N served blocks per peer
static const int DUPLICATE_GETDATA_PENALTY = 5;     // Penalize re-requesting already-served blocks
static const int MAX_DEDUP_BATCH_PENALTY = 20;      // Cap per-batch penalty so one IBD retry can't trigger ban
static const int MAX_DEDUP_STRIKES = 3;             // Disconnect after this many duplicate GETDATA batches
static std::map<int, int> g_peer_dedup_strikes;      // Per-peer strike counter

// dilv-dedup-livelock-fix Part B (seed-side defense-in-depth).
// The old behavior at the "Skip already-served blocks" continue was PERMANENT STARVATION:
// a peer that re-requested an already-served block was never re-served and, after
// MAX_DEDUP_STRIKES *monotonic* strikes, force-disconnected. That bit honest IBD clients
// whose async validation lagged the wire by ~1s (the livelock this mission fixes) and the
// legitimate VDF-divergence parent re-requests (ibd_coordinator.cpp:2057/1657). Part A fixes
// the client root cause; Part B softens the seed so any residual re-request degrades to
// BOUNDED wasted bandwidth, not a forced disconnect + IBD stall — while still bounding a
// hostile peer that deliberately rotates hashes to amplify re-send bandwidth (red-team MED-2).
static const int64_t RESEND_COOLDOWN_SECONDS = 2;    // <=1 re-send per (peer,blockhash) per this window
static const int64_t RESEND_BUDGET_WINDOW_SECONDS = 60;
// L-b: this is the NUMBER OF WORST-CASE BLOCKS that fit in the per-window byte budget,
// i.e. a budget-derivation input — NOT a re-send COUNT cap (more smaller real blocks may
// re-send before the byte budget binds). Named accordingly.
// L-a: lowered 16 -> 8, halving the aggregate re-send ceiling (64 -> 32 MiB/60s).
static const int RESEND_BUDGET_BLOCK_EQUIV = 8;
// MED-2: bound AGGREGATE re-send BYTES, not count — a hash-rotating attacker keeps every
// per-hash cooldown at 1 while extracting re-send bandwidth under a plain count bucket.
// Debit the WORST-CASE block size (Consensus::MAX_BLOCK_SIZE = 4*1024*1024 = 4 MiB) per
// re-send so the token bucket caps aggregate re-send bandwidth regardless of how many
// distinct hashes rotate. Over-counting (real DilV blocks are far smaller) only throttles
// SOONER — the safe direction. Aggregate ceiling: 8 * 4 MiB = 32 MiB/60s (~4.3 Mbit/s).
static const int64_t RESEND_COST_BYTES = static_cast<int64_t>(MAX_BLOCK_VTX_BYTES);
static const int64_t RESEND_BYTE_BUDGET_PER_WINDOW =
    static_cast<int64_t>(RESEND_BUDGET_BLOCK_EQUIV) * RESEND_COST_BYTES;  // 32 MiB / 60s aggregate cap
// MED-3: this budget governs ONLY re-requests of already-served hashes. First-time block sends
// never enter this branch, so honest deep-IBD (32 in-transit, first-time delivery) never touches
// it; the only honest re-requests are the rare parent-recovery path — orders of magnitude under
// 8 worst-case-block re-sends/60s. No honest-client throttle.
// MED-4: the decaying strike counter alone lets a slow-drip attacker grief forever just under the
// disconnect threshold, so retain an INDEPENDENT non-decaying "you've cost me too much total
// re-send bandwidth on this connection" backstop that sustained abuse eventually trips regardless
// of decay. Sized far above any honest re-send total over a full IBD.
static const int64_t RESEND_BACKSTOP_TOTAL_BYTES = 512LL * RESEND_COST_BYTES;  // 2 GiB / connection
static const int64_t STRIKE_DECAY_SECONDS = 60;     // MED-4: strikes decay -1 per 60s without duplicates

// Per-(peer,blockhash) last re-send time — enforces RESEND_COOLDOWN_SECONDS.
static std::map<int, std::map<uint256, int64_t>> g_peer_resend_times;
// Per-peer byte token bucket (tokens in BYTES, refilled at RESEND_BYTE_BUDGET_PER_WINDOW/window).
struct ResendBucket { int64_t tokens = 0; int64_t last_refill = 0; bool init = false; };
static std::map<int, ResendBucket> g_peer_resend_bucket;
// Per-peer last strike-affecting activity time — drives strike decay.
static std::map<int, int64_t> g_peer_dedup_last_strike;
// Per-peer MONOTONIC total re-sent bytes this connection — non-decaying disconnect backstop.
static std::map<int, int64_t> g_peer_resend_total_bytes;
// ALL of the above maps (plus g_peer_served_blocks / g_peer_dedup_strikes) are guarded by the
// single cs_served_blocks mutex — one lock for all per-peer dedup/re-send state, no lock-ordering.

// NET-013 FIX: Maximum size for rate limit maps to prevent memory exhaustion
static const size_t MAX_RATE_LIMIT_MAP_SIZE = 1000;

/**
 * A4/A5: Send a reject message to a peer before banning/disconnecting.
 * Best-effort delivery - peer may disconnect before receiving.
 * This helps legitimate miners understand WHY they were banned.
 *
 * @param peer_id  The peer to notify
 * @param command  The command that caused the rejection (e.g., "version", "block")
 * @param reason   Human-readable reason string
 */
void SendRejectMessage(int peer_id, const std::string& command, const std::string& reason,
                       uint8_t code) {
    if (peer_id < 0) return;  // Guard against synthetic/invalid peer IDs
    if (!g_node_context.connman) return;

    // BIP 61 reject format: var_str(command) + uint8(code) + var_str(reason)
    std::vector<uint8_t> payload = NetProtocol::SerializeRejectPayload(command, code, reason);

    CNetMessage reject_msg("reject", payload);
    g_node_context.connman->PushMessage(peer_id, reject_msg);
}

// ---------------------------------------------------------------------------
// A5 RECEIVE SIDE — incoming `reject` notice.
//
// SendRejectMessage() (above) has always sent a reason string telling an
// outdated miner exactly what to do, and net.cpp's size-limit table has always
// accepted "reject" on the wire — but NOTHING ever parsed an incoming reject,
// so ProcessMessage fell through to "unknown message type" and dropped it.
// The operator of the outdated node saw its peers vanish and no explanation.
// Everything below exists to surface that text.
//
// THREAT MODEL. The reject payload is UNTRUSTED REMOTE INPUT: any peer, at any
// time, can send a `reject` carrying arbitrary bytes. Therefore:
//   * every parsed field is DISPLAY-ONLY — nothing here feeds peer scoring,
//     banning, connection choice, chain selection or any other control flow;
//   * a malformed payload is dropped silently and is NOT scored as
//     misbehaviour (an honest peer racing its own disconnect can truncate the
//     write, so a ban here would be a ban on an honest-emittable signal);
//   * every byte passes through SanitizeRejectText() before reaching a
//     terminal, so a peer cannot emit ANSI/CSI escapes, CR, backspace or other
//     control bytes into an operator's console;
//   * output is throttled (below) so a peer cannot make it a scrolling wall;
//   * the peer-supplied text may itself contain a URL, so we ALWAYS print our
//     own canonical download URL next to it and label the peer text untrusted.
// ---------------------------------------------------------------------------

// Hard DISPLAY bounds. SendRejectMessage caps the reason it WRITES at 200
// bytes; these bound what we are willing to RENDER from anybody.
static constexpr size_t REJECT_REASON_DISPLAY_MAX  = 200;
static constexpr size_t REJECT_COMMAND_DISPLAY_MAX = 12;   // COMMAND_SIZE - 1

// Display cap for a peer's self-reported user agent. NET-002 already bounds the
// wire field at 256 bytes; this bounds what reaches a console line.
static constexpr size_t PEER_AGENT_DISPLAY_MAX = 64;

// Throttle window, shared by the remote notice and the two local upgrade
// blocks. 10 minutes matches the outdated-peer ban duration, so a node stuck
// in a reconnect loop against four seeds prints roughly one banner per ban
// cycle rather than one per reconnect.
static constexpr int64_t REJECT_NOTICE_WINDOW_SECONDS = 600;

// Console budget for PEER-SUPPLIED notices inside one window. Distinct-reason
// dedup alone is NOT enough: peer-supplied reasons are unbounded in number, so
// dedup-only would still allow an unbounded scrolling wall.
// REJECT_NOTICE_REMOTE_BUDGET now lives in net.h so the regression suite can
// assert the EXACT budget rather than an upper bound with slack in it.

// Budget for the reject WARN *log*, independent of and much larger than the
// console budget. The log must not be gated by the console budget -- but
// "not gated" is not the same as "unbounded". ProcessMessage rate-limits
// addr, inv and the dna messages, and nothing else, so `reject` WARN records
// need their own budget.
//
// Independent domains mean console exhaustion cannot silence the log and log
// exhaustion cannot silence the console, while both are bounded.
// (moved to net/net.h so the suite can assert it)

// Console budget reserved for REJECT_OBSOLETE, in its OWN domain. The obsolete
// code is the one that carries an action the operator must take, so a flood of
// unrelated reasons must not be able to crowd it out -- and its key must
// not collide with other traffic, which is why every key below includes the
// code and the rejected command, not just the reason text.
// (moved to net/net.h so the suite can assert it)

namespace {
std::mutex cs_reject_notice;
// FIVE independent maps across four notice domains, deliberately (the log
// domain carries a primary map and an obsolete reserve). Peer-supplied text can never consume
// the budget the locally-generated upgrade banners draw on, so a peer spamming
// junk rejects cannot hide our own genesis-mismatch / outdated-protocol block;
// and within the peer-supplied side, ordinary rejects, obsolete rejects and the
// log each have their own budget so none can starve another.
std::map<std::string, int64_t> g_reject_notice_remote;   // guarded by cs_reject_notice
std::map<std::string, int64_t> g_reject_notice_local;    // guarded by cs_reject_notice
std::map<std::string, int64_t> g_reject_notice_obsolete; // guarded by cs_reject_notice
std::map<std::string, int64_t> g_reject_log_seen;        // guarded by cs_reject_notice
bool g_reject_notice_budget_hit = false;                 // guarded by cs_reject_notice
int64_t g_reject_notice_budget_hit_at = 0;               // guarded by cs_reject_notice
// Reserved LOG slots for REJECT_OBSOLETE. A headless miner tails the log and
// never sees the console, so the one message telling that operator to upgrade
// gets its own reserve.
//
// NOT A TRUST BOUNDARY: `ccode` is peer-supplied, so this reserve is a
// FAIRNESS measure against unrelated traffic, nothing more. The guarantee that
// matters is the always-surfaced line in ProcessRejectMessage, emitted from the
// LOCAL domain whose keys are fixed — see the block there.
std::map<std::string, int64_t> g_reject_log_obsolete;    // guarded by cs_reject_notice

// Caller must hold cs_reject_notice.
void PruneRejectNoticeMap(std::map<std::string, int64_t>& m, int64_t now) {
    for (auto it = m.begin(); it != m.end(); ) {
        if (now - it->second >= REJECT_NOTICE_WINDOW_SECONDS) it = m.erase(it);
        else ++it;
    }
}
} // namespace

/**
 * Claim a console slot for one notice.
 *
 * @param key               dedup key (the sanitized reason, or a fixed local key)
 * @param remote            true = peer-supplied domain (budgeted), false = local
 * @param budget_first_hit  set true exactly once per window when the remote
 *                          budget is first exhausted, so the caller can print a
 *                          single "suppressed" line instead of going silent.
 * @return true iff this notice should be printed now.
 */
// Why a slot was refused. The caller must be able to tell "you already showed
// this exact notice" from "the global budget is full", because the second depends
// on peer traffic and the first does not: REJECT_OBSOLETE is shown past a full
// budget, but must still collapse when it repeats.
enum class RejectNoticeSlot { Granted, AlreadyShown, BudgetFull };

/**
 * The dedup identity of a peer-supplied reject notice.
 *
 * It is (code, rejected-command, reason) -- NOT the reason text alone. Keying
 * on the reason alone would let notices with different codes collide, so the
 * code and rejected command are part of the key.
 */
static std::string RejectNoticeKey(uint8_t ccode, const std::string& safe_command,
                                   const std::string& safe_reason) {
    char code_buf[8];
    std::snprintf(code_buf, sizeof(code_buf), "%02x", static_cast<unsigned>(ccode));
    return std::string(code_buf) + "|" + safe_command + "|" + safe_reason;
}

static RejectNoticeSlot ClaimRejectNoticeSlotEx(const std::string& key, bool remote,
                                                bool* budget_first_hit) {
    if (budget_first_hit) *budget_first_hit = false;
    const int64_t now = GetTime();
    std::lock_guard<std::mutex> lock(cs_reject_notice);
    auto& m = remote ? g_reject_notice_remote : g_reject_notice_local;
    PruneRejectNoticeMap(m, now);
    // Re-arm the one-shot "suppressed" line ONCE PER WINDOW, which is what its
    // contract says. The map is pruned per entry on a rolling window, so
    // "the map is empty" is not the re-arm condition.
    if (remote && g_reject_notice_budget_hit &&
        now - g_reject_notice_budget_hit_at >= REJECT_NOTICE_WINDOW_SECONDS) {
        g_reject_notice_budget_hit = false;
    }
    if (remote && m.empty()) g_reject_notice_budget_hit = false;

    if (m.find(key) != m.end()) return RejectNoticeSlot::AlreadyShown;
    if (remote && m.size() >= REJECT_NOTICE_REMOTE_BUDGET) {
        if (!g_reject_notice_budget_hit) {
            g_reject_notice_budget_hit = true;
            g_reject_notice_budget_hit_at = now;
            if (budget_first_hit) *budget_first_hit = true;
        }
        return RejectNoticeSlot::BudgetFull;
    }
    // The map can never exceed the budget in the remote domain, and the local
    // domain has a small fixed set of keys, so neither map can grow unboundedly.
    m.emplace(key, now);
    return RejectNoticeSlot::Granted;
}

/**
 * Claim a slot in one of the auxiliary bounded domains (the obsolete console
 * reserve, or the WARN log). Same window and prune as the others, its own map
 * and its own budget, so exhausting one cannot silence another.
 *
 * Returns the SAME three-way result as ClaimRejectNoticeSlotEx, and for the
 * same reason. A bare bool here conflated "already emitted this window" with
 * "budget full", so callers must be able to tell a plain repeat from an
 * exhausted budget.
 */
static RejectNoticeSlot ClaimBoundedRejectSlotEx(std::map<std::string, int64_t>& m,
                                                 size_t budget, const std::string& key) {
    const int64_t now = GetTime();
    std::lock_guard<std::mutex> lock(cs_reject_notice);
    PruneRejectNoticeMap(m, now);
    if (m.find(key) != m.end()) return RejectNoticeSlot::AlreadyShown;
    if (m.size() >= budget) return RejectNoticeSlot::BudgetFull;
    m.emplace(key, now);
    return RejectNoticeSlot::Granted;
}

/**
 * The log claim, taken as ONE atomic decision under a SINGLE lock.
 *
 * Splitting it into "has the primary already seen this?" followed by "claim the
 * reserve" left a check-then-act window across two lock acquisitions: at a
 * window-boundary prune, thread A could observe the key absent, be preempted
 * while thread B pruned, inserted and logged it, and then claim the reserve and
 * log the same key a second time — a rare instance of the exact duplicate the
 * guard exists to prevent. One lock, one decision.
 */
static bool ClaimRejectLogSlot(const std::string& key, bool is_obsolete) {
    const int64_t now = GetTime();
    std::lock_guard<std::mutex> lock(cs_reject_notice);

    PruneRejectNoticeMap(g_reject_log_seen, now);
    PruneRejectNoticeMap(g_reject_log_obsolete, now);

    // ALREADY LOGGED IN *EITHER* MAP MEANS ALREADY LOGGED. Checking only the
    // primary left a hole: a key logged from the RESERVE while the primary was
    // full stayed invisible to the primary, so once older primary entries
    // pruned away, a repeat of that key found room there and was logged a
    // second time inside the same window. Two maps, one question — "have we
    // said this yet?" — and asking it of one map is the same
    // one-place-not-the-other shape as every other defect in this fold.
    if (g_reject_log_seen.find(key) != g_reject_log_seen.end()) return false;
    if (g_reject_log_obsolete.find(key) != g_reject_log_obsolete.end()) return false;

    if (g_reject_log_seen.size() < REJECT_LOG_BUDGET) {
        g_reject_log_seen.emplace(key, now);
        return true;
    }
    // Primary budget full. Obsolete notices may draw on the reserve — and only
    // ones the primary genuinely REFUSED, which the checks above ensure.
    if (!is_obsolete) return false;
    if (g_reject_log_obsolete.size() >= REJECT_OBSOLETE_CONSOLE_BUDGET) return false;
    g_reject_log_obsolete.emplace(key, now);
    return true;
}

// The boolean shim ClaimBoundedRejectSlot() was REMOVED, not kept "just in
// case". It collapsed AlreadyShown and BudgetFull into one false, which is the
// conflation that produced two separate defects in this file; leaving it
// available is leaving the next editor the exact footgun. Callers take the
// three-way ClaimBoundedRejectSlotEx().

/** Boolean shim for the call sites that only care whether they may print. */
static bool ClaimRejectNoticeSlot(const std::string& key, bool remote,
                                  bool* budget_first_hit) {
    return ClaimRejectNoticeSlotEx(key, remote, budget_first_hit) == RejectNoticeSlot::Granted;
}

void ResetRejectNoticeThrottleForTest() {
    std::lock_guard<std::mutex> lock(cs_reject_notice);
    // ALL FOUR domains. A reset that clears some of them leaves a suite
    // inheriting state from the previous case, which is how a throttle test
    // starts passing for reasons that have nothing to do with the throttle.
    g_reject_notice_remote.clear();
    g_reject_notice_local.clear();
    g_reject_notice_obsolete.clear();
    g_reject_log_seen.clear();
    g_reject_log_obsolete.clear();
    g_reject_notice_budget_hit = false;
    g_reject_notice_budget_hit_at = 0;
}

std::string SanitizeRejectText(const std::string& in, size_t max_len, bool* truncated) {
    if (truncated) *truncated = in.size() > max_len;
    const size_t n = std::min(in.size(), max_len);
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        // Printable 7-bit ASCII ONLY; every other byte becomes '?'.
        //  - 0x00-0x1F  C0 controls: 0x1B ESC (the ANSI/CSI introducer),
        //               0x0D CR (line overwrite), 0x08 BS, 0x0A LF, NUL, ...
        //  - 0x7F       DEL
        //  - 0x80-0xFF  high-bit bytes. Not passed through either: 0x9B is a
        //               single-byte C1 CSI on terminals that decode C1, and
        //               partial UTF-8 can be reinterpreted downstream.
        // Substituting (rather than deleting) keeps the scrub VISIBLE to the
        // operator instead of silently reflowing hostile text into clean text.
        out.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '?');
    }
    return out;
}

/**
 * Scrub a peer's self-reported user agent before it reaches a console line or
 * a log file.
 *
 * F7 (2026-08 review). `msg.user_agent` is up to 256 bytes of ARBITRARY
 * peer-supplied data -- ESC, CSI, CR, and high-bit bytes included. Two VERSION
 * banners printed it raw, and the same change that hardened the reject path
 * against terminal injection ALSO un-gated those two banners from `g_verbose`
 * to default-on, so hardening one path newly exposed two others.
 *
 * Routed through the same SanitizeRejectText the reject path uses: printable
 * 7-bit ASCII survives, everything else becomes '?'. Non-static so the
 * regression suite can assert the exact function the banners call.
 * (Declared in net/net.h. This comment previously said net.h was out of scope
 * and that callers outside this TU should `extern`-declare it -- the follow-up
 * it described was DONE in this same change, and following the stale advice
 * would reintroduce a duplicate declaration that hides signature drift, which
 * is how a regression test stops testing the function it names.)
 */
std::string SanitizePeerAgentForDisplay(const std::string& agent) {
    return SanitizeRejectText(agent, PEER_AGENT_DISPLAY_MAX, nullptr);
}

/**
 * Handle an INCOMING `reject` message.
 *
 * Wire format — written by SendRejectMessage() above, BIP 61:
 *     var_str(command) || uint8(ccode) || var_str(reason)
 * SendRejectMessage writes each length as a single raw byte, which is exactly
 * the CompactSize encoding for values < 253, so ReadString() decodes both.
 *
 * Always returns true: a reject is informational. We never penalise the sender
 * for it, and we never let it change what this node does.
 */
bool CNetMessageProcessor::ProcessRejectMessage(int peer_id, CDataStream& stream) {
    std::string rejected_command;
    uint8_t ccode = 0;
    std::string reason;
    try {
        // Generous READ limits — ProcessMessage's size table already caps the
        // whole reject payload at 1 KB. DISPLAY limits are applied separately
        // below, so a long-but-well-formed reason is bounded rather than
        // thrown away.
        rejected_command = stream.ReadString(1024);
        ccode            = stream.ReadUint8();
        reason           = stream.ReadString(1024);
    } catch (const std::exception&) {
        // Truncated / malformed / non-canonical length. Dropped, and
        // deliberately NOT scored as misbehaviour: a peer disconnecting us can
        // legitimately race its own write, and banning on an honest-emittable
        // signal is a misport of the reject idea, not a hardening of it.
        // Throttled on the same window as the notices. Unthrottled this would be one
        // log record per message. One line per window is enough to tell an operator it is
        // happening, which is all this record was ever for.
        if (ClaimRejectNoticeSlot("local:malformed-reject", /*remote=*/false, nullptr)) {
            LogPrintf(NET, DEBUG,
                      "Ignoring malformed reject message from peer %d "
                      "(further malformed rejects suppressed for up to %d seconds)",
                      peer_id, static_cast<int>(REJECT_NOTICE_WINDOW_SECONDS));
        }
        return true;
    }

    bool reason_truncated = false;
    const std::string safe_reason =
        SanitizeRejectText(reason, REJECT_REASON_DISPLAY_MAX, &reason_truncated);
    const std::string safe_command =
        SanitizeRejectText(rejected_command, REJECT_COMMAND_DISPLAY_MAX, nullptr);

    // Format the ccode without touching std::cout's shared format state.
    char code_buf[8];
    std::snprintf(code_buf, sizeof(code_buf), "0x%02x", static_cast<unsigned>(ccode));

    // The dedup identity for every domain below. NOT the reason alone -- see
    // RejectNoticeKey for why the code is part of the key.
    const std::string notice_key = RejectNoticeKey(ccode, safe_command, safe_reason);

    // THE LOG HAS ITS OWN BUDGET, INDEPENDENT OF THE CONSOLE'S.
    //
    // Ordering is load-bearing. The console budget is a single GLOBAL map, so
    // the WARN log must not sit BEHIND that gate: "every peer rejected me and
    // nothing said why" is exactly the failure this handler exists to make
    // visible.
    //
    // But not-gated-by-the-console is not the same as unbounded: `reject` has
    // no per-peer limiter (ProcessMessage rate-limits addr, inv and the dna
    // messages only), hence a separate, larger budget: the console cannot
    // silence the log, the log cannot silence the console, and both are bounded.
    // ONE claim, not two ORed together: ClaimBoundedRejectSlot returns false for
    // "already shown" as well as for "budget full", so an OR of two claims would
    // log a repeated obsolete notice a second time.
    if (ClaimRejectLogSlot(notice_key, ccode == REJECT_OBSOLETE)) {
        LogPrintf(NET, WARN, "Peer %d rejected our '%s' message (code %s): %s",
                  peer_id, safe_command.c_str(), code_buf, safe_reason.c_str());
    }

    // Throttle the CONSOLE banner. Four seeds disconnecting us at once send
    // four byte-identical rejects, and they collapse to one banner.
    //
    // REJECT_OBSOLETE draws on its OWN reserved console domain rather than
    // bypassing the shared one, so ordinary reasons cannot crowd it
    // out.
    //
    // WHAT THAT RESERVE IS AND IS NOT. `ccode` is peer-supplied, so the
    // reserve is NOT a trust boundary; there is no trust signal available at
    // this layer to build one from (CPeer does not record whether a
    // connection is inbound).
    //
    // So the reserve is a fairness measure, and the ACTIONABLE signal is made
    // unconditional instead — see the always-surfaced upgrade line below. What
    // an operator must learn is "a peer says this node is obsolete, here is OUR
    // canonical URL", and neither half of that is peer-controlled. Losing one
    // specific peer's reason TEXT is survivable; losing the fact is
    // not.
    bool budget_first_hit = false;
    const RejectNoticeSlot slot =
        ClaimRejectNoticeSlotEx(notice_key, /*remote=*/true, &budget_first_hit);

    // Already shown this window: collapse, whatever the code.
    if (slot == RejectNoticeSlot::AlreadyShown) return true;

    if (slot == RejectNoticeSlot::BudgetFull) {
        // The one-shot "further notices suppressed" line fires on the FIRST
        // budget hit whatever the code, including REJECT_OBSOLETE, so the
        // operator is always told when notices are being dropped.
        if (budget_first_hit) {
            LogPrintf(NET, WARN,
                      "Peer reject messages are being flooded - further console notices "
                      "suppressed for up to %d seconds (rejects are still logged "
                      "until the separate log budget is also exhausted)",
                      static_cast<int>(REJECT_NOTICE_WINDOW_SECONDS));
            std::cout << "[P2P] (peer reject messages flooding - further notices suppressed)"
                      << std::endl;
        }
        if (ccode != REJECT_OBSOLETE) return true;
        // An obsolete-software notice arriving with the shared budget full.
        // Shown from the RESERVED obsolete domain, bounded by
        // REJECT_OBSOLETE_CONSOLE_BUDGET and keyed on (code, command, reason).
        const RejectNoticeSlot reserve =
            ClaimBoundedRejectSlotEx(g_reject_notice_obsolete,
                                     REJECT_OBSOLETE_CONSOLE_BUDGET, notice_key);

        // A plain REPEAT is not an exhausted budget. Collapsing it here —
        // rather than falling through to the "budget exhausted, details
        // suppressed" fallback below — keeps that fallback from stating
        // something false and from using up the once-per-window local slot.
        if (reserve == RejectNoticeSlot::AlreadyShown) return true;

        if (reserve == RejectNoticeSlot::BudgetFull) {
            // THE RESERVE IS FULL. ccode is peer-supplied. The peer's reason
            // TEXT is lost here, and that is survivable. The FACT is not, so
            // it is emitted from the LOCAL domain, which has fixed keys no
            // peer can enter.
            //
            // Everything in this line is ours: the conclusion is attributed to
            // "a peer", and the URL is the one this binary was compiled with.
            // Nothing peer-supplied is printed.
            if (ClaimRejectNoticeSlot("local:obsolete-claimed-past-budget",
                                      /*remote=*/false, nullptr)) {
                // The URL belongs in the LOG as much as the console: a
                // headless miner reads the log and never sees a console.
                LogPrintf(NET, WARN,
                          "At least one peer reports this node is running obsolete "
                          "software; notice budget exhausted, further detail suppressed. "
                          "Check your version against "
                          "https://github.com/dilithion/dilithion/releases");
                std::cout << "[P2P] " << std::endl;
                std::cout << "[P2P] AT LEAST ONE PEER REPORTS THIS NODE IS OBSOLETE."
                          << std::endl;
                std::cout << "[P2P] Peer reject notices are being flooded, so the details"
                          << std::endl;
                std::cout << "[P2P] are suppressed and cannot be trusted to be from a peer"
                          << std::endl;
                std::cout << "[P2P] you chose. Check your version against:" << std::endl;
                std::cout << "[P2P]   https://github.com/dilithion/dilithion/releases"
                          << std::endl;
            }
            return true;
        }
        LogPrintf(NET, WARN,
                  "Peer %d sent an obsolete-software reject while the notice budget was "
                  "exhausted; showing it from the reserved obsolete budget", peer_id);
    }

    // NOT verbose-gated, and not quiet-gated: losing every peer with no
    // explanation is precisely the case a default-configured miner must see.
    std::cout << "\n[P2P] ================================================" << std::endl;
    std::cout << "[P2P] A PEER REJECTED THIS NODE" << std::endl;
    std::cout << "[P2P] ================================================" << std::endl;
    std::cout << "[P2P] Peer " << peer_id << " rejected our '" << safe_command
              << "' message (code " << code_buf << ")." << std::endl;
    std::cout << "[P2P] Reason given by that peer:" << std::endl;
    std::cout << "[P2P]   " << safe_reason
              << (reason_truncated ? " [truncated]" : "") << std::endl;
    if (ccode == REJECT_OBSOLETE) {
        // Attributed to the peer, not asserted as a local fact. `ccode` is
        // peer-supplied, so stating "THIS NODE IS RUNNING OUTDATED SOFTWARE"
        // in this node's own voice would assert an unverified claim. The advice that follows is still worth printing -- it is
        // what to do IF the claim is true -- but the claim stays the peer's.
        std::cout << "[P2P] " << std::endl;
        std::cout << "[P2P] THAT PEER SAYS THIS NODE IS RUNNING OUTDATED SOFTWARE." << std::endl;
        std::cout << "[P2P] This node has not verified that claim, and any peer can" << std::endl;
        std::cout << "[P2P] make it. But if it is true, this node will keep losing" << std::endl;
        std::cout << "[P2P] peers and stop following the chain until it is upgraded," << std::endl;
        std::cout << "[P2P] so it is worth checking against a source you trust." << std::endl;
    }
    std::cout << "[P2P] " << std::endl;
    std::cout << "[P2P] The reason line above came from a REMOTE PEER and is" << std::endl;
    std::cout << "[P2P] untrusted. Only download releases from:" << std::endl;
    std::cout << "[P2P]   https://github.com/dilithion/dilithion/releases" << std::endl;
    std::cout << "[P2P] ================================================\n" << std::endl;
    return true;
}

/**
 * NET-011/NET-013 FIX: Cleanup rate limit state for a disconnected peer
 * Prevents memory leaks from stale peer entries
 */
void CleanupPeerRateLimitState(int peer_id) {
    {
        std::lock_guard<std::mutex> lock(cs_getdata_rate);
        g_peer_getdata_timestamps.erase(peer_id);
    }
    {
        std::lock_guard<std::mutex> lock(cs_headers_rate);
        g_peer_headers_timestamps.erase(peer_id);
    }
    {
        std::lock_guard<std::mutex> lock(cs_served_blocks);
        g_peer_served_blocks.erase(peer_id);
        g_peer_dedup_strikes.erase(peer_id);
        // dilv-dedup-livelock-fix Part B (LOW-2): release the per-peer re-send state on
        // disconnect so it can't leak across connection churn.
        g_peer_resend_times.erase(peer_id);
        g_peer_resend_bucket.erase(peer_id);
        g_peer_dedup_last_strike.erase(peer_id);
        g_peer_resend_total_bytes.erase(peer_id);
    }
}

/**
 * NET-013 FIX: Helper to clean stale entries from a timestamp map
 * CWE-662 FIX: Extracted to separate function to make synchronization explicit for static analysis
 */
static void CleanupTimestampMap(std::map<int, std::vector<int64_t>>& map,
                                 std::mutex& mutex,
                                 int64_t now,
                                 int64_t max_age_seconds) {
    std::lock_guard<std::mutex> lock(mutex);
    for (auto it = map.begin(); it != map.end(); ) {
        auto& timestamps = it->second;
        timestamps.erase(
            std::remove_if(timestamps.begin(), timestamps.end(),
                [now, max_age_seconds](int64_t ts) { return now - ts > max_age_seconds; }),
            timestamps.end());

        if (timestamps.empty()) {
            it = map.erase(it);
        } else {
            ++it;
        }
    }

    // If map is still too large, remove oldest entries (LRU eviction)
    while (map.size() > MAX_RATE_LIMIT_MAP_SIZE) {
        map.erase(map.begin());
    }
}

/**
 * NET-013 FIX: Periodic cleanup of stale rate limit entries
 * Call this periodically (e.g., every 60 seconds) to prevent memory growth
 */
void PeriodicRateLimitCleanup() {
    const int64_t now = GetTime();

    // Clean up GETDATA rate limit entries (stale after 60 seconds)
    CleanupTimestampMap(g_peer_getdata_timestamps, cs_getdata_rate, now, 60);

    // Clean up HEADERS rate limit entries (stale after 60 seconds)
    CleanupTimestampMap(g_peer_headers_timestamps, cs_headers_rate, now, 60);

    // Clean up connection cooldown entries (stale after 5 minutes)
    {
        std::lock_guard<std::mutex> lock(cs_connection_cooldown);
        for (auto it = g_last_connection_attempt.begin(); it != g_last_connection_attempt.end(); ) {
            if (now - it->second > 300) {  // 5 minutes
                it = g_last_connection_attempt.erase(it);
            } else {
                ++it;
            }
        }
    }

    // Expire the tx-relay request marks (60 s), the recent-announce stamps (15 s) and the
    // recent-reject entries (900 s). Takes only the relay manager's own mutex (a leaf), so it
    // is safe on this thread with no net lock held. A stale request mark also stops blocking
    // on read (AlreadyHave), so the sweep is the memory bound, not the correctness one.
    if (auto* relay = g_tx_relay_manager.load()) {
        relay->CleanupExpired();
    }

    // Clean up the per-peer dedup / re-send state.
    {
        std::lock_guard<std::mutex> lock(cs_served_blocks);

        // dilv-dedup-livelock-fix Part B (LOW-2): age out per-(peer,hash) re-send cooldown
        // entries once the cooldown has elapsed (they carry no further meaning) and drop
        // emptied peers. This is pure staleness reclamation, not capping.
        for (auto pit = g_peer_resend_times.begin(); pit != g_peer_resend_times.end(); ) {
            auto& hashes = pit->second;
            for (auto hit = hashes.begin(); hit != hashes.end(); ) {
                if (now - hit->second > RESEND_COOLDOWN_SECONDS) {
                    hit = hashes.erase(hit);
                } else {
                    ++hit;
                }
            }
            if (hashes.empty()) {
                pit = g_peer_resend_times.erase(pit);
            } else {
                ++pit;
            }
        }

        // MED-2 / C-2: ATOMIC-UNIT capping. The six per-peer maps
        // (g_peer_served_blocks, g_peer_dedup_strikes, g_peer_resend_times,
        // g_peer_resend_bucket, g_peer_dedup_last_strike, g_peer_resend_total_bytes)
        // describe ONE logical per-peer record. Capping them independently
        // (the old `while(map.size()>cap) erase(begin())` per map) could half-evict a
        // peer — e.g. drop its strikes/served set while keeping its
        // resend_total_bytes — which would reset the non-decaying backstop or the
        // dedup view for a still-live abuser. Instead, pick ONE victim set of
        // peer_ids and erase those SAME peers from ALL six maps so no peer is ever
        // half-present.
        //
        // The cap is keyed off g_peer_served_blocks (the largest / canonical
        // per-peer record); after NEW-1 wires per-disconnect cleanup, this only
        // fires under pathological churn beyond MAX_RATE_LIMIT_MAP_SIZE live peers.
        //
        // Eviction order: lowest peer_id first (std::map key order). Node IDs are
        // monotonic and never reused (connman m_next_node_id), so lowest peer_id ==
        // oldest connection. This is NOT attacker-gameable toward evicting a victim:
        // an attacker cannot lower their own peer_id (IDs are server-assigned on
        // connect), and evicting the oldest connections first is the desired LRU-ish
        // behavior. Tradeoff (documented): we evict by connection age, not last
        // activity — a cheap, monotonic, non-gameable proxy. A true last-activity
        // timestamp isn't maintained for all peers (g_peer_dedup_last_strike only
        // tracks strike events), so introducing one for ordering would add state for
        // a path that is already a rare backstop behind NEW-1.
        if (g_peer_served_blocks.size() > MAX_RATE_LIMIT_MAP_SIZE) {
            size_t to_evict = g_peer_served_blocks.size() - MAX_RATE_LIMIT_MAP_SIZE;
            std::vector<int> victims;
            victims.reserve(to_evict);
            for (auto it = g_peer_served_blocks.begin();
                 it != g_peer_served_blocks.end() && victims.size() < to_evict; ++it) {
                victims.push_back(it->first);
            }
            for (int victim : victims) {
                g_peer_served_blocks.erase(victim);
                g_peer_dedup_strikes.erase(victim);
                g_peer_resend_times.erase(victim);
                g_peer_resend_bucket.erase(victim);
                g_peer_dedup_last_strike.erase(victim);
                g_peer_resend_total_bytes.erase(victim);
            }
        }
    }
}

// NET-016 FIX: Error message sanitization notes
// Production deployment should implement proper logging framework with:
// - Log levels (DEBUG, INFO, WARN, ERROR)
// - Sanitized production messages (no peer IDs, internal state in ERROR level)
// - Detailed messages only in DEBUG level
// Current implementation uses std::cout for development convenience
// Replace with spdlog or similar for production

// Global network statistics
CNetworkStats g_network_stats;

// P0-5 FIX: Use std::atomic for global pointers to prevent initialization race conditions
// These pointers may be accessed from multiple threads during startup/shutdown

// Global transaction relay manager (Phase 5.3)
std::atomic<CTxRelayManager*> g_tx_relay_manager{nullptr};

// Global pointers for transaction relay (Phase 5.3)
std::atomic<CTxMemPool*> g_mempool{nullptr};
std::atomic<CTransactionValidator*> g_tx_validator{nullptr};
std::atomic<CUTXOSet*> g_utxo_set{nullptr};
// Issue #83: g_chain_height removed — was only written at startup, causing
// stale-height peer penalties post-IBD. Consumers now read g_chainstate.GetHeight().

// Global pointers for P2P networking (NW-005)
// Phase 5: Removed g_connection_manager - use CConnman via NodeContext instead
std::atomic<CNetMessageProcessor*> g_message_processor{nullptr};

// Phase 1.2: Block fetcher now accessed via NodeContext
// REMOVED: g_block_fetcher extern - use NodeContext::block_fetcher instead

std::string CNetworkStats::ToString() const {
    // CID 1675175/1675189/1675204/1675227/1675242/1675243/1675259 FIX: Use std::ostringstream for explicit type-safe conversion
    // This completely eliminates any printf format specifier issues and ensures portability
    // across all platforms where size_t may vary in size (32-bit vs 64-bit)
    // 
    // IMPORTANT: This function does NOT use printf format specifiers. It uses std::ostringstream
    // with stream insertion operators (<<), which are type-safe and do not require format specifiers.
    // There are NO printf, sprintf, snprintf, strprintf, or any other printf-style function calls
    // in this function. All string formatting is done via std::ostringstream stream operators.
    // 
    // Note: std::ostringstream::operator<< has overloads for unsigned long long, which safely
    // handles all size_t values regardless of platform. The explicit cast ensures type safety
    // and eliminates any potential format specifier mismatches that static analysis tools
    // might detect with printf-style formatting.
    std::ostringstream oss;
    oss << "CNetworkStats(peers=" << static_cast<unsigned long long>(connected_peers) 
        << "/" << static_cast<unsigned long long>(total_peers)
        << ", handshake=" << static_cast<unsigned long long>(handshake_complete)
        << ", bytes=" << static_cast<unsigned long long>(bytes_recv) 
        << "/" << static_cast<unsigned long long>(bytes_sent)
        << ", msgs=" << static_cast<unsigned long long>(messages_recv) 
        << "/" << static_cast<unsigned long long>(messages_sent) << ")";
    return oss.str();
}

// CNetMessageProcessor implementation

CNetMessageProcessor::CNetMessageProcessor(CPeerManager& peer_mgr)
    : peer_manager(peer_mgr)
{
    // Default handlers do nothing
    on_version = [](int, const NetProtocol::CVersionMessage&) {};
    on_verack = [](int) {};  // BUG #132 FIX: Initialize on_verack to prevent race condition
    on_ping = [](int, uint64_t) {};
    on_pong = [](int, uint64_t) {};
    on_addr = [](int, const std::vector<NetProtocol::CAddress>&) {};
    on_inv = [](int, const std::vector<NetProtocol::CInv>&) {};
    on_getdata = [](int, const std::vector<NetProtocol::CInv>&) {};
    on_block = [](int, const CBlock&, const FrameStamp&) {};
    on_tx = [](int, const CTransaction&) {};
    on_getheaders = [](int, const NetProtocol::CGetHeadersMessage&) {};
    on_headers = [](int, const std::vector<CBlockHeader>&) {};
    on_sendheaders = [](int) {};  // BIP 130
    // BIP 152: Compact block handlers
    on_sendcmpct = [](int, bool, uint64_t) {};
    on_cmpctblock = [](int, const CBlockHeaderAndShortTxIDs&) {};
    on_getblocktxn = [](int, const BlockTransactionsRequest&) {};
    on_blocktxn = [](int, const BlockTransactions&, const FrameStamp&) {};
    // Digital DNA handlers (no-op until wired by node)
    on_dna_latency_ping = [](int, uint64_t) {};
    on_dna_latency_pong = [](int, uint64_t, uint64_t) {};
    on_dna_time_sync = [](int, uint64_t, uint64_t, uint64_t, bool, uint64_t) {};
    on_dna_bw_test = [](int, uint32_t, uint64_t, uint64_t) {};
    on_dna_bw_result = [](int, uint64_t, double, double) {};
}

namespace NetProtocol {

// NET-003 / NETH-1 (P2P-5): per-command payload-size table. constexpr so a row
// above the global cap fails the build (A-1.4). Consulted at header parse in
// CConnman::ExtractMessages BEFORE the payload is buffered, and again in
// ProcessMessage (defense in depth).
namespace {
struct MessageSizeLimit {
    const char* command;
    uint32_t min_size;
    uint32_t max_size;
};

// NETH-1 honest envelope: a list message is CompactSize(count) + count * item.
// The count prefix is budgeted at its widest encoding (MAX_COMPACTSIZE_BYTES)
// so a full list is never one byte over its row.
constexpr uint32_t ListRow(uint32_t max_count, uint32_t item_size) {
    return max_count * item_size + NetProtocol::MAX_COMPACTSIZE_BYTES;
}
constexpr uint32_t ADDR_ITEM_SIZE = 4 + 8 + 16 + 2;   // time + services + ip + port (SerializeAddrMessage)
constexpr uint32_t INV_ITEM_SIZE  = 4 + 32;           // type + hash (SerializeInvMessage)
constexpr uint32_t HEADER_ITEM_SIZE = 144 + 1;        // VDF header + tx count 0 (CreateHeadersMessage)
// getheaders: CompactSize(locator count) + locator hashes + stop hash.
// Parser bound: locator count <= NetProtocol::MAX_LOCATOR_HASHES (ProcessGetHeadersMessage).
constexpr uint32_t LOCATOR_MAX_HASHES = NetProtocol::MAX_LOCATOR_HASHES;
constexpr uint32_t HASH_SIZE = 32;
// getblocktxn: block hash + CompactSize(count) + count * CompactSize(uint16 index).
// A uint16 index encodes in <= 3 bytes. The sender (block_processing.cpp,
// CreateGetBlockTxnMessage) is bounded by the uint16 index domain, 65536 distinct
// indexes. The parser (ProcessGetBlockTxnMessage) enforces the SAME bound (count
// <= 65536, each index <= 0xFFFF), and the cmpctblock parser caps
// shorttxids + prefilledtxn at the same domain, so a getblocktxn built from a
// cmpctblock's missing indexes always fits. Sender, parser and this row share
// the one constant. Core: blockencodings.h (BlockTransactionsRequest /
// DifferenceFormatter and PrefilledTransaction deserialization throw
// "indexes overflowed 16 bits"), which the getblocktxn parser matches. The
// cmpctblock count is NOT identical: Core rejects BlockTxCount() > 65535
// (blockencodings.h:121-128); Dilithion's domain is 65,536 (see
// ProcessCmpctBlockMessage). Indexes must also be strictly increasing (R2e).
// BIP152_INDEX_DOMAIN / GETBLOCKTXN_MAX_INDEXES: protocol.h (NetProtocol).
constexpr uint32_t GETBLOCKTXN_INDEX_MAX_BYTES = 3;

constexpr MessageSizeLimit kMessageSizeLimits[] = {
    {"ping",         8, 8},  // Exactly 8 bytes (uint64_t nonce)
    {"pong",         8, 8},  // Exactly 8 bytes (uint64_t nonce)
    {"verack",       0, 0},  // Empty message
    {"version",      85, 400},  // honest max 376 = 80 fixed + (3 + 256 user agent, ReadString default bound) + 4 height + 1 relay + 32 genesis
    {"getaddr",      0, 0},  // Empty message
    {"addr",         1, ListRow(NetProtocol::MAX_INV_SIZE, ADDR_ITEM_SIZE)},  // parser bound count <= 50000 (ProcessAddrMessage) * 30 + 9
    {"inv",          1, ListRow(NetProtocol::MAX_INV_SIZE, INV_ITEM_SIZE)},  // 50k items * 36 + 9
    {"getdata",      1, ListRow(NetProtocol::MAX_INV_SIZE, INV_ITEM_SIZE)},  // 50k items * 36 + 9
    {"block",        80, NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH},  // honest max 144 + 5 + MAX_BLOCK_SIZE (parser bound MAX_BLOCK_VTX_BYTES); min 80 = non-VDF header; row = the global cap
    {"tx",           60, 1 * 1024 * 1024},  // Min 60 bytes, max 1MB transactions
    {"getheaders",   33, ListRow(LOCATOR_MAX_HASHES, HASH_SIZE) + HASH_SIZE},  // min 1 + 32 (empty locator + stop hash); max MAX_LOCATOR_HASHES (33) hashes * 32 + 9 + stop 32 (honest max 1 + 33 * 32 + 32 = 1089)
    {"headers",      1, ListRow(NetProtocol::MAX_HEADERS_SIZE, HEADER_ITEM_SIZE)},  // 2000 headers * 145 (144 VDF + 1 tx count) + 9
    {"mempool",      0, 0},  // Empty message
    {"reject",       1, 1024},  // honest max 1 + 12 + 1 + 1 + 200 = 215 (SerializeRejectPayload); smallest honest 3; the 1 KB row is the parser read bound (ProcessRejectMessage ReadString(1024))
    {"sendheaders",  0, 0},  // BIP 130: Empty message (signal only)
    {"sendcmpct",    9, 9},  // BIP 152: bool (1) + uint64_t (8) = 9 bytes
    {"cmpctblock",   80, NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH},  // cap = MAX_BLOCK_SIZE + 144 + CMPCTBLOCK_FRAMING_MAX (protocol.h) covers the worst serializer output within the parser bounds; smallest honest 90
    {"getblocktxn",  33, HASH_SIZE + ListRow(GETBLOCKTXN_MAX_INDEXES, GETBLOCKTXN_INDEX_MAX_BYTES)},  // BIP 152: hash 32 + CompactSize + indexes; min 33 = zero indexes; honest max 32 + 5 + 65536 * 3
    {"blocktxn",     33, NetProtocol::MAX_PROTOCOL_MESSAGE_LENGTH},  // honest max 32 + 5 + MAX_BLOCK_SIZE (txs are a subset of the block vtx); min 33 = zero txs
    {"dnalping",     8, 8},  // uint64_t nonce only
    {"dnalpong",     8, 8},  // uint64_t nonce only
    {"dnatsync",     25, 25},  // ts_us(8) + wall_ms(8) + nonce(8) + is_response(1)
    {"dnabwtest",    20, 1048596},  // nonce(8) + size(4) + send_wall_ms(8) + payload(0..1MB)
    {"dnabwres",     24, 24},  // nonce(8) + upload(8) + download(8)
    {"dnaireq",      20, 20},  // mik_identity(20)
    {"dnaires",      21, 8192},  // mik(20) + found(1) [+ data_len(2) + data(max 4096)] [+ SMP1 trailer: magic(4)+ts(8)+nonce(8)+sig_len(2)+sig(3309)=3331]
    {"dnavchall",    92, 8192},  // honest size is exactly 92 (VerificationChallenge::serialize, WIRE_SIZE); max is forward-compat headroom, the parser has no upper bound
    {"dnavresp",     70, 8192},  // honest 70 + 200 proof = 270 (VerificationResponse::serialize; vdf::verify requires a 200-byte proof); min 70 = parser floor
    {"dnavatts",     112, 8192},  // honest 112 + 2 + 3309 sig + 2 + 1952 pubkey = 5377 (DNAAttestation::serialize; verify_signature requires those sizes); min 112 = parser floor
};

constexpr bool AllRowsWithinProtocolCap() {
    for (const auto& row : kMessageSizeLimits) {
        if (row.max_size > MAX_PROTOCOL_MESSAGE_LENGTH || row.min_size > row.max_size) return false;
    }
    return true;
}
static_assert(AllRowsWithinProtocolCap(),
              "every per-command size row must satisfy min <= max <= MAX_PROTOCOL_MESSAGE_LENGTH");
} // namespace

bool IsPayloadSizeAllowedForCommand(const std::string& command, uint32_t payload_size) {
    for (const auto& row : kMessageSizeLimits) {
        if (command == row.command) {
            return payload_size >= row.min_size && payload_size <= row.max_size;
        }
    }
    return true;  // unknown command: global cap only, ignored after buffering (Core)
}

bool MinPayloadSizeForCommand(const std::string& command, uint32_t& min_size) {
    for (const auto& row : kMessageSizeLimits) {
        if (command == row.command) { min_size = row.min_size; return true; }
    }
    return false;
}

} // namespace NetProtocol

bool CNetMessageProcessor::ProcessMessage(int peer_id, const CNetMessage& message, const CPeerDownloadClock::Stamp* stamp_in) {
    static const FrameStamp kNoStamp;   // matched == false
    const FrameStamp& stamp = stamp_in ? *stamp_in : kNoStamp;
    if (!message.IsValid()) {
        return false;
    }

    // PML F-1 (Bitcoin Core net_processing.cpp:3723-3724): a message for a peer that is
    // not in the map is dropped here, before any handler can re-populate per-id state
    // after the reaper ran. Ignored, not misbehaviour: return true.
    if (!peer_manager.GetPeer(peer_id)) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] Dropping message from unknown/reaped peer " << peer_id << std::endl;
        return true;
    }

    std::string command = message.header.GetCommand();
    uint32_t payload_size = message.header.payload_size;

    // NET-003 / NETH-1: per-command payload-size check (the same table the
    // header-parse site consults before buffering).
    if (!NetProtocol::IsPayloadSizeAllowedForCommand(command, payload_size)) {
        ErrorMessage error = CErrorFormatter::NetworkError("process message",
            "Invalid payload size for '" + std::string(command) + "'");
        std::cerr << CErrorFormatter::FormatForUser(error) << std::endl;
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: Invalid payload size for '" << command
                      << "' from peer " << peer_id << " (got " << payload_size << " bytes)"
                      << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::INVALID_MESSAGE_SIZE);
        return false;
    }

    CDataStream stream(message.payload);

    g_network_stats.messages_recv++;
    g_network_stats.bytes_recv += message.GetTotalSize();

    // BUG #132 DEBUG: Log all incoming messages to trace handshake
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[MSG-RECV] peer=" << peer_id << " cmd=" << command << std::endl;

    // Dispatch based on command
    if (command == "version") {
        return ProcessVersionMessage(peer_id, stream);
    } else if (command == "verack") {
        return ProcessVerackMessage(peer_id);
    } else if (command == "ping") {
        return ProcessPingMessage(peer_id, stream);
    } else if (command == "pong") {
        return ProcessPongMessage(peer_id, stream);
    } else if (command == "getaddr") {
        return ProcessGetAddrMessage(peer_id);
    } else if (command == "addr") {
        return ProcessAddrMessage(peer_id, stream);
    } else if (command == "inv") {
        return ProcessInvMessage(peer_id, stream);
    } else if (command == "getdata") {
        return ProcessGetDataMessage(peer_id, stream);
    } else if (command == "block") {
        return ProcessBlockMessage(peer_id, stream, stamp);
    } else if (command == "tx") {
        return ProcessTxMessage(peer_id, stream);
    } else if (command == "getheaders") {
        return ProcessGetHeadersMessage(peer_id, stream);
    } else if (command == "headers") {
        return ProcessHeadersMessage(peer_id, stream);
    } else if (command == "sendheaders") {
        return ProcessSendHeadersMessage(peer_id);  // BIP 130
    } else if (command == "sendcmpct") {
        return ProcessSendCmpctMessage(peer_id, stream);  // BIP 152
    } else if (command == "cmpctblock") {
        return ProcessCmpctBlockMessage(peer_id, stream);  // BIP 152
    } else if (command == "getblocktxn") {
        return ProcessGetBlockTxnMessage(peer_id, stream);  // BIP 152
    } else if (command == "blocktxn") {
        return ProcessBlockTxnMessage(peer_id, stream, stamp);  // BIP 152
    } else if (command == "mempool") {
        return ProcessMempoolMessage(peer_id);
    } else if (command == "reject") {
        // BIP 61. Previously MISSING: "reject" had a size limit in the table
        // above but no dispatch arm, so every reject fell through to the
        // "unknown message type" return and the upgrade instruction a seed
        // sent us was silently discarded.
        return ProcessRejectMessage(peer_id, stream);
    // Digital DNA protocol messages
    } else if (command == "dnalping") {
        return ProcessDNALatencyPingMessage(peer_id, stream);
    } else if (command == "dnalpong") {
        return ProcessDNALatencyPongMessage(peer_id, stream);
    } else if (command == "dnatsync") {
        return ProcessDNATimeSyncMessage(peer_id, stream);
    } else if (command == "dnabwtest") {
        return ProcessDNABWTestMessage(peer_id, stream);
    } else if (command == "dnabwres") {
        return ProcessDNABWResultMessage(peer_id, stream);
    } else if (command == "dnaireq") {
        return ProcessDNAIdentReqMessage(peer_id, stream);
    } else if (command == "dnaires") {
        return ProcessDNAIdentResMessage(peer_id, stream);
    }
    // Phase 2: DNA Verification messages
    else if (command == "dnavchall") {
        return ProcessDNAVerifyChallengeMessage(peer_id, stream);
    }
    else if (command == "dnavresp") {
        return ProcessDNAVerifyResponseMessage(peer_id, stream);
    }
    else if (command == "dnavatts") {
        return ProcessDNAVerifyAttestMessage(peer_id, stream);
    }

    // Unknown message type
    return true;  // Don't penalize for unknown messages
}

bool CNetMessageProcessor::ProcessVersionMessage(int peer_id, CDataStream& stream) {
    try {
        NetProtocol::CVersionMessage msg;

        // Basic fields
        msg.version = stream.ReadInt32();
        msg.services = stream.ReadUint64();
        msg.timestamp = stream.ReadInt64();

        // addr_recv - receiver's network address (26 bytes)
        msg.addr_recv.services = stream.ReadUint64();
        stream.read(msg.addr_recv.ip, 16);
        msg.addr_recv.port = stream.ReadUint16();

        // addr_from - sender's network address (26 bytes)
        msg.addr_from.services = stream.ReadUint64();
        stream.read(msg.addr_from.ip, 16);
        msg.addr_from.port = stream.ReadUint16();

        // Remaining fields
        msg.nonce = stream.ReadUint64();
        msg.user_agent = stream.ReadString();
        msg.start_height = stream.ReadInt32();
        msg.relay = stream.ReadUint8() != 0;

        // v1.4.2+: Genesis hash validation to prevent cross-chain connections
        // Peers on different genesis chains (e.g., old testnet binary) cause chain sync issues
        uint256 our_genesis = Genesis::GetGenesisHash();
        bool has_genesis_hash = stream.size() >= 32;  // Check if there's more data

        if (has_genesis_hash) {
            stream.read(msg.genesis_hash.data, 32);

            if (msg.genesis_hash != our_genesis) {
                // Peer is on a different blockchain - likely hasn't updated their binary
                // Use IP-based rate limiting to detect and ban probing attacks
                // Get actual connection IP from CNode (not self-reported addr_from which may be 0.0.0.0)
                std::string peer_ip = "0.0.0.0";  // Fallback
                CNodeRef node = peer_manager.GetNode(peer_id);
                if (node) {
                    peer_ip = node->addr.ToStringIP();
                }
                std::string their_genesis_hex = msg.genesis_hash.GetHex().substr(0, 16);

                // Record failure and check if IP should be banned
                bool should_ban = peer_manager.GetBanManager().RecordGenesisFailure(peer_ip, their_genesis_hex);

                if (should_ban && !peer_manager.IsSeedNode(peer_ip)) {
                    // Ban this IP for 24 hours (repeated genesis probing)
                    // Seed nodes are exempt - genesis mismatch from a seed indicates
                    // a temporary chain fork, not an attack
                    peer_manager.GetBanManager().Ban(peer_ip, CBanManager::DEFAULT_BAN_TIME,
                                                      BanReason::NodeMisbehaving,
                                                      MisbehaviorType::INVALID_GENESIS, 100);

                    std::cout << "[SECURITY] Banned IP " << peer_ip
                              << " for repeated genesis mismatch (probing detected)" << std::endl;
                } else {
                    // First/second failure from this IP - show helpful message
                    LogPrintf(NET, WARN, "Peer %d is on a DIFFERENT BLOCKCHAIN (genesis mismatch)", peer_id);
                    // NOT verbose-gated. A default-configured operator whose node is on
                    // the wrong chain must see the FIX, not just the one-line WARN above.
                    // Throttled on a fixed LOCAL key -- deliberately NOT the peer-supplied
                    // domain, so a peer flooding reject messages can never crowd this out.
                    // The WARN above still fires on EVERY occurrence and is the complete
                    // record; this banner prints at most once per throttle window so a node
                    // meeting many mismatched peers does not scroll.
                    if (ClaimRejectNoticeSlot("local:genesis-mismatch", /*remote=*/false, nullptr)) {
                        std::cout << "\n[P2P] ================================================" << std::endl;
                        std::cout << "[P2P] CONNECTION REJECTED - DIFFERENT BLOCKCHAIN" << std::endl;
                        std::cout << "[P2P] ================================================" << std::endl;
                        std::cout << "[P2P] Peer " << peer_id << " (" << SanitizePeerAgentForDisplay(msg.user_agent) << ") from " << peer_ip << std::endl;
                        std::cout << "[P2P] Their genesis: " << their_genesis_hex << "..." << std::endl;
                        std::cout << "[P2P] Our genesis:   " << our_genesis.GetHex().substr(0, 16) << "..." << std::endl;
                        std::cout << "[P2P] " << std::endl;
                        std::cout << "[P2P] HOW TO FIX (for the connecting peer):" << std::endl;
                        std::cout << "[P2P] 1. Download the latest binary: https://github.com/dilithion/dilithion/releases" << std::endl;
                        std::cout << "[P2P] 2. Stop your node" << std::endl;
                        std::cout << "[P2P] 3. Reset chain state: run with --reset-chain (preserves wallet.dat)" << std::endl;
                        std::cout << "[P2P] 4. Restart with the new binary" << std::endl;
                        std::cout << "[P2P] ================================================\n" << std::endl;
                    }
                }

                // A5: Send reject message so the peer knows why they were disconnected
                SendRejectMessage(peer_id, "version",
                    "Genesis hash mismatch - wrong network or outdated binary. "
                    "Download latest from https://github.com/dilithion/dilithion/releases");
                return false;
            }
        } else {
            // Old client (pre-v1.4.2) - no genesis hash in VERSION message
            // Allow connection but log warning - they might be on wrong chain
            LogPrintf(NET, WARN, "Peer %d (%s) is running old protocol (no genesis hash)",
                      peer_id, SanitizePeerAgentForDisplay(msg.user_agent).c_str());
            if (g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[P2P] WARNING: Peer " << peer_id << " (" << SanitizePeerAgentForDisplay(msg.user_agent)
                          << ") is running old protocol without genesis validation." << std::endl;
                std::cout << "[P2P] Please update to latest version: https://github.com/dilithion/dilithion/releases" << std::endl;
            }
        }

        // NET-001 FIX: Explicit user agent length validation (defense-in-depth)
        // Note: NET-002 already limits ReadString() to 256 bytes, but we validate explicitly
        if (msg.user_agent.length() > 256) {
            ErrorMessage error = CErrorFormatter::NetworkError("process version message", 
                "User agent too long from peer");
            error.severity = ErrorSeverity::WARNING;
            LogPrintf(ALL, WARN, "%s", CErrorFormatter::FormatForLog(error).c_str());
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: User agent too long from peer " << peer_id
                          << " (" << msg.user_agent.length() << " bytes, max 256)" << std::endl;
            peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::INVALID_HANDSHAKE);
            return false;
        }

        // Protocol version negotiation (Bitcoin Core pattern)
        // Reject peers with incompatible protocol versions
        // DilV requires v3.8.3+ (70007) due to fork defense consensus changes
        int minProtoVersion = (NetProtocol::g_network_magic == NetProtocol::DILV_MAGIC)
            ? NetProtocol::DILV_MIN_PEER_PROTO_VERSION
            : NetProtocol::MIN_PEER_PROTO_VERSION;
        if (msg.version < minProtoVersion) {
            LogPrintf(NET, WARN, "Peer %d has incompatible protocol version %d (minimum: %d)",
                      peer_id, msg.version, minProtoVersion);
            ErrorMessage error = CErrorFormatter::NetworkError("process version message", 
                "Peer has incompatible protocol version");
            error.severity = ErrorSeverity::WARNING;
            LogPrintf(ALL, WARN, "%s", CErrorFormatter::FormatForLog(error).c_str());
            // NOT verbose-gated, same reasoning as the genesis-mismatch banner above,
            // throttled on its own fixed LOCAL key.
            if (ClaimRejectNoticeSlot("local:outdated-protocol", /*remote=*/false, nullptr)) {
                std::cout << "\n[P2P] ================================================" << std::endl;
                std::cout << "[P2P] CONNECTION REJECTED - OUTDATED SOFTWARE" << std::endl;
                std::cout << "[P2P] ================================================" << std::endl;
                std::cout << "[P2P] Peer " << peer_id << " (" << SanitizePeerAgentForDisplay(msg.user_agent) << ") protocol v"
                          << msg.version << " (minimum required: " << minProtoVersion << ")" << std::endl;
                std::cout << "[P2P] " << std::endl;
                std::cout << "[P2P] This peer is running outdated software with incompatible" << std::endl;
                std::cout << "[P2P] consensus rules, which causes fork creation on the network." << std::endl;
                std::cout << "[P2P] " << std::endl;
                std::cout << "[P2P] Your IP will be temporarily banned for 10 minutes." << std::endl;
                std::cout << "[P2P] " << std::endl;
                std::cout << "[P2P] HOW TO FIX:" << std::endl;
                std::cout << "[P2P] 1. Download the latest version from https://github.com/dilithion/dilithion" << std::endl;
                std::cout << "[P2P] 2. Stop your node" << std::endl;
                std::cout << "[P2P] 3. Delete blocks/ and chainstate/ (keep wallet.dat!)" << std::endl;
                std::cout << "[P2P] 4. Download the bootstrap from the releases page" << std::endl;
                std::cout << "[P2P] 5. Extract bootstrap and restart with the new binary" << std::endl;
                std::cout << "[P2P] ================================================\n" << std::endl;
            }
            // Send reject message so the peer knows WHY they were banned
            SendRejectMessage(peer_id, "version",
                "Outdated protocol version " + std::to_string(msg.version) +
                " (minimum: " + std::to_string(minProtoVersion) +
                "). Banned for 10 minutes. Upgrade at https://github.com/dilithion/dilithion",
                REJECT_OBSOLETE);
            // Ban for 10 minutes (not 1 hour) - these are miners who need to update, not attackers
            peer_manager.Misbehaving(peer_id, 100, MisbehaviorType::INVALID_PROTOCOL_VERSION);
            return false;
        }

        // Feature flags validation (Bitcoin Core pattern)
        // Ensure peer supports basic network functionality
        if ((msg.services & NetProtocol::NODE_NETWORK) == 0) {
            LogPrintf(NET, WARN, "Peer %d does not support NODE_NETWORK service flag", peer_id);
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] WARNING: Peer " << peer_id << " does not support NODE_NETWORK" << std::endl;
            // Don't reject, but log for monitoring
        }

        // Update peer info. PML F-2: the handler never creates a peer. Every CNode is
        // registered (CPeerManager::RegisterNode, address included) before it enters
        // m_nodes on all three paths (ConnectNode, AcceptConnection, SocketHandler
        // inbound), so a missing entry here means the reaper already ran (BUG #124/#125
        // fallback removed; Bitcoin Core never creates a Peer in a handler).
        auto peer = peer_manager.GetPeer(peer_id);

        if (peer) {
            LogPrintf(NET, INFO, "Received VERSION from peer %d (version=%d, agent=%s, height=%d, services=0x%016llx)",
                      peer_id, msg.version, SanitizePeerAgentForDisplay(msg.user_agent).c_str(), msg.start_height, msg.services);

            // BUG #125 FIX: Ensure peer has valid address (may be null for existing peers)
            if (peer->addr.IsNull()) {
                CNodeRef node = peer_manager.GetNode(peer_id);
                if (node) {
                    peer->addr = node->addr;
                }
            }

            // Store peer data (but DON'T update state yet - handler needs to check state)
            peer->version = msg.version;
            peer->user_agent = msg.user_agent;
            peer->start_height = msg.start_height;
            peer->relay = msg.relay;
        } else {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] WARNING: No peer entry for " << peer_id << " (already reaped)" << std::endl;
            // PML: Core parity - no handler runs for a peer that is not in the map.
            return true;
        }

        // Call handler BEFORE updating state - handler checks state to decide if
        // we need to send VERSION back to inbound peers
        on_version(peer_id, msg);

        // BUG #148 FIX: Update state AFTER handler has had chance to respond
        // This fixes the bug where inbound peers never got our VERSION because
        // we bumped state before the handler could check it
        if (peer) {
            // SSOT FIX #1: Update CNode::state (single source of truth) first
            CNodeRef node = peer_manager.GetNode(peer_id);
            if (node && node->state.load() < CNode::STATE_VERSION_SENT) {
                node->state.store(CNode::STATE_VERSION_SENT);
                node->fVersionSent.store(true);
            }
            // Update deprecated CPeer::state for backward compatibility
            if (peer->state < CPeer::STATE_VERSION_SENT) {
                peer->state = CPeer::STATE_VERSION_SENT;
            }
        }

        return true;
    } catch (const std::out_of_range& e) {
        // NET-004 FIX: Specific error handling for truncated messages
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: VERSION message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        // NET-004 FIX: Detailed error logging with misbehavior penalty
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: VERSION message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessVerackMessage(int peer_id) {
    auto peer = peer_manager.GetPeer(peer_id);
    if (!peer) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ProcessVerackMessage: peer " << peer_id << " not found" << std::endl;
        return true;
    }

    // BUG #148 FIX: More robust VERACK handling - complete handshake if:
    // 1. We're in VERSION_SENT state (normal case), OR
    // 2. We're in CONNECTED state and have received VERSION (race condition case)
    // This prevents stuck handshakes due to race conditions
    bool should_complete = (peer->state == CPeer::STATE_VERSION_SENT) ||
                           (peer->state == CPeer::STATE_CONNECTED && peer->version > 0);

    if (should_complete && peer->state != CPeer::STATE_HANDSHAKE_COMPLETE) {
        peer->state = CPeer::STATE_HANDSHAKE_COMPLETE;
        g_network_stats.handshake_complete++;

        // FIX Issue 2: Also update CNode::state to keep in sync with CPeer::state
        // CNode is owned by CConnman but tracked in CPeerManager::nodes map
        CNodeRef node = peer_manager.GetNode(peer_id);
        if (node) {
            node->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
            node->fSuccessfullyConnected.store(true);
            node->nVersion = peer->version;
            node->strSubVer = peer->user_agent;
            node->nStartingHeight = peer->start_height;
            node->fRelay = peer->relay;
        } else {
            // BUG #148 DEBUG: Log when GetNode fails - this causes "no suitable peers"
            // because GetValidPeersForDownload checks CNode::state, not CPeer::state
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] WARNING: ProcessVerackMessage - GetNode(" << peer_id
                          << ") returned nullptr! CNode state NOT updated to HANDSHAKE_COMPLETE. "
                          << "This peer will be excluded from block downloads." << std::endl;
        }

        // Phase 3.2: Notify CPeerManager for unified peer tracking
        // This initializes block sync state in the CPeer object
        // NOTE: CNodeStateManager removed - CPeerManager is now single source of truth
        peer_manager.OnPeerHandshakeComplete(peer_id, peer->start_height, true);

        // Trigger VERACK handler (for IBD initialization)
        if (on_verack) {
            on_verack(peer_id);
        }

        // Mark address as good in AddrMan NOW that handshake is verified.
        // This is the correct place (not at ConnectNode time) because we've
        // confirmed the peer is a real Dilithion node via VERSION+VERACK exchange.
        //
        // OUTBOUND only (same test as the node-level handler in
        // dilithion-node.cpp): an inbound peer's addr is its ephemeral source
        // port, and the remote side chose it, so promoting it would let an
        // inbound peer place its own endpoint in the tried table.
        if (node && !node->fInbound) {
            peer_manager.MarkAddressGood(node->addr);
        }

        LogPrintf(NET, INFO, "Handshake complete with peer %d (version=%d, height=%d)",
                  peer_id, peer->version, peer->start_height);
    }
    return true;
}

bool CNetMessageProcessor::ProcessPingMessage(int peer_id, CDataStream& stream) {
    try {
        uint64_t nonce = stream.ReadUint64();
        on_ping(peer_id, nonce);
        return true;
    } catch (const std::out_of_range& e) {
        // NET-004 FIX: Specific error handling for truncated messages
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: PING message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        // NET-004 FIX: Detailed error logging with misbehavior penalty
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: PING message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessPongMessage(int peer_id, CDataStream& stream) {
    try {
        uint64_t nonce = stream.ReadUint64();
        on_pong(peer_id, nonce);
        return true;
    } catch (const std::out_of_range& e) {
        // NET-004 FIX: Specific error handling for truncated messages
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: PONG message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        // NET-004 FIX: Detailed error logging with misbehavior penalty
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: PONG message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessGetAddrMessage(int peer_id) {
    // Peer is requesting addresses - respond with known addresses
    // Bitcoin Core pattern: return up to 1000 addresses (23% of AddrMan, capped)

    std::vector<NetProtocol::CAddress> addrs;

    // Get addresses from connected peers (up to 10)
    auto connected_addrs = peer_manager.GetPeerAddresses(10);
    addrs.insert(addrs.end(), connected_addrs.begin(), connected_addrs.end());

    // Get addresses from AddrMan (up to 990 more to reach 1000 total)
    auto addrman_addrs = peer_manager.SelectAddressesToConnect(990);
    for (const auto& addr : addrman_addrs) {
        if (addr.IsRoutable()) {
            addrs.push_back(addr);
        }
    }

    if (addrs.empty()) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] GETADDR from peer " << peer_id << " - no addresses to share" << std::endl;
        return true;
    }

    // Create and send ADDR message
    CNetMessage addr_msg = CreateAddrMessage(addrs);

    // Phase 5: Use CConnman instead of deprecated CConnectionManager
    extern NodeContext g_node_context;
    if (g_node_context.connman) {
        g_node_context.connman->PushMessage(peer_id, addr_msg);
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] Sent " << addrs.size() << " addresses to peer "
                      << peer_id << " in response to GETADDR" << std::endl;
    }

    return true;
}

bool CNetMessageProcessor::ProcessAddrMessage(int peer_id, CDataStream& stream) {
    try {
        // NET-007 FIX: Rate limiting for ADDR messages
        // Allow max 1 ADDR message per 10 seconds per peer (addresses change slowly)
        const int64_t MAX_ADDR_PER_WINDOW = 1;
        const int64_t RATE_LIMIT_WINDOW = 10;  // 10 seconds

        int64_t now = GetTime();
        // A-13: decide under cs_addr_rate_limit, penalize AFTER releasing it (same
        // invariant as ProcessGetDataMessage's F-009 fix). Misbehaving() takes
        // cs_peers (via GetPeer / on ban), and A-13 wires CleanupPeerState — which
        // takes cs_addr_rate_limit — into the disconnect path that can run WHILE
        // cs_peers is already held (CPeerManager::EvictPeersIfNeeded's orphan
        // fallback holds cs_peers for its whole body). Calling Misbehaving here
        // while still holding cs_addr_rate_limit would invert that order into a
        // reachable {cs_addr_rate_limit, cs_peers} AB-BA deadlock.
        bool addr_rate_breached = false;
        {
            std::lock_guard<std::mutex> lock(cs_addr_rate_limit);
            auto& timestamps = peer_addr_timestamps[peer_id];

            // Remove timestamps older than window
            timestamps.erase(
                std::remove_if(timestamps.begin(), timestamps.end(),
                    [now, RATE_LIMIT_WINDOW](int64_t ts) { return now - ts > RATE_LIMIT_WINDOW; }),
                timestamps.end());

            // Check if peer exceeds rate limit
            if (timestamps.size() >= static_cast<size_t>(MAX_ADDR_PER_WINDOW)) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] ERROR: Peer " << peer_id << " exceeded ADDR rate limit ("
                              << timestamps.size() << " messages in last " << RATE_LIMIT_WINDOW << " seconds)" << std::endl;
                addr_rate_breached = true;  // NET-011: penalize after releasing cs_addr_rate_limit
            } else {
                // Record this ADDR message
                timestamps.push_back(now);
            }
        }
        if (addr_rate_breached) {
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::ADDR_RATE_EXCEEDED);
            return false;
        }

        uint64_t count = stream.ReadCompactSize();
        if (count > Consensus::MAX_INV_SIZE) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: ADDR message too large from peer " << peer_id
                          << " (count=" << count << ")" << std::endl;
            peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }

        std::vector<NetProtocol::CAddress> addrs;
        for (uint64_t i = 0; i < count; i++) {
            NetProtocol::CAddress addr;
            addr.time = stream.ReadUint32();
            addr.services = stream.ReadUint64();
            stream.read(addr.ip, 16);
            addr.port = stream.ReadUint16();

            // NET-015 FIX: Validate IP address before accepting
            if (addr.IsRoutable()) {
                addrs.push_back(addr);
            }
            // Silently drop non-routable addresses (loopback, private, multicast)
        }

        on_addr(peer_id, addrs);
        return true;
    } catch (const std::out_of_range& e) {
        // NET-004 FIX: Specific error handling for truncated messages
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: ADDR message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        // NET-004 FIX: Detailed error logging with misbehavior penalty
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: ADDR message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessInvMessage(int peer_id, CDataStream& stream) {
    try {
        // NET-006 FIX: Rate limiting for INV messages
        // Raised to 200 to tolerate old-code nodes with large mempools rebroadcasting.
        // New code (v3.6.9+) batches INVs so this limit is rarely hit.
        const int64_t MAX_INV_PER_SECOND = 200;
        const int64_t RATE_LIMIT_WINDOW = 1;  // 1 second

        int64_t now = GetTime();
        // A-13: decide under cs_inv_rate_limit, penalize AFTER releasing it — same
        // {rate-limit-mutex, cs_peers} AB-BA hazard and fix as ProcessAddrMessage
        // above (A-13's CleanupPeerState now takes cs_inv_rate_limit from a path
        // that can run while cs_peers is already held).
        bool inv_rate_breached = false;
        {
            std::lock_guard<std::mutex> lock(cs_inv_rate_limit);
            auto& timestamps = peer_inv_timestamps[peer_id];

            // Remove timestamps older than 1 second
            timestamps.erase(
                std::remove_if(timestamps.begin(), timestamps.end(),
                    [now, RATE_LIMIT_WINDOW](int64_t ts) { return now - ts > RATE_LIMIT_WINDOW; }),
                timestamps.end());

            // Check if peer exceeds rate limit
            if (timestamps.size() >= static_cast<size_t>(MAX_INV_PER_SECOND)) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] ERROR: Peer " << peer_id << " exceeded INV rate limit ("
                              << timestamps.size() << " messages in last second)" << std::endl;
                inv_rate_breached = true;  // NET-011: penalize after releasing cs_inv_rate_limit
            } else {
                // Record this INV message
                timestamps.push_back(now);
            }
        }
        if (inv_rate_breached) {
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::INV_RATE_EXCEEDED);
            return false;
        }

        uint64_t count = stream.ReadCompactSize();
        if (count > Consensus::MAX_INV_SIZE) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: INV message too large from peer " << peer_id
                          << " (count=" << count << ")" << std::endl;
            // NET-011 FIX: Penalize peer for sending oversized message
            peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }

        std::vector<NetProtocol::CInv> inv;
        for (uint64_t i = 0; i < count; i++) {
            NetProtocol::CInv item;
            item.type = stream.ReadUint32();
            item.hash = stream.ReadUint256();
            inv.push_back(item);
        }

        // Phase 5.3: Handle transaction inventory announcements
        std::vector<NetProtocol::CInv> vToFetch;

        // P0-5 FIX: Load atomic pointers once for this block
        auto* tx_relay = g_tx_relay_manager.load();
        auto* mempool = g_mempool.load();

        for (const NetProtocol::CInv& inv_item : inv) {
            // NET-014/NET-018 FIX: Validate inventory type before processing
            // Only MSG_TX_INV(1), MSG_BLOCK_INV(2), MSG_FILTERED_BLOCK(3), MSG_CMPCT_BLOCK(4) are valid
            if (inv_item.type < 1 || inv_item.type > 4) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] WARNING: Invalid INV type " << inv_item.type
                              << " from peer " << peer_id << " - penalizing" << std::endl;
                peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
                continue;  // Skip invalid items but continue processing valid ones
            }

            if (inv_item.type == NetProtocol::MSG_TX_INV) {
                // Check if we need this transaction
                if (tx_relay && mempool) {
                    if (!tx_relay->AlreadyHave(inv_item.hash, *mempool)) {
                        // Request only what the relay manager accepted to track: a peer
                        // already holding MAX_PEER_TX_ANNOUNCEMENTS marks gets no further
                        // getdata items (Core net_processing.cpp:1686-1689).
                        if (tx_relay->MarkRequested(inv_item.hash, peer_id)) {
                            vToFetch.push_back(inv_item);

                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[P2P] Requesting transaction "
                                          << inv_item.hash.GetHex().substr(0, 16)
                                          << "... from peer " << peer_id << std::endl;
                        }
                    }
                }
            }
            else if (inv_item.type == NetProtocol::MSG_BLOCK_INV) {
                // DISABLED: Block requests must go through headers-first IBD system
                // The high-level SetInvHandler callback will trigger RequestHeaders(),
                // which feeds blocks through the IBD coordinator with proper tracking.
                // Direct GETDATA for blocks bypasses CBlockFetcher, breaking the
                // chunk-based sliding window download system.
                // vToFetch.push_back(inv_item);  // LEGACY - DO NOT USE

                // D5 E3: the announcement is evidence whatever we do with it. `known` (is the block in our header tree)
                // is read under the headers manager's lock, which is released before the tracker's Txn is opened.
                extern NodeContext g_node_context;
                if (g_node_context.headers_manager) {
                    const bool known = g_node_context.headers_manager->HaveHeader(inv_item.hash);
                    g_node_context.RecordAnnouncement(peer_id, inv_item.hash, known);
                }
            }
            // MSG_FILTERED_BLOCK(3) and MSG_CMPCT_BLOCK(4) are valid but not processed here
        }

        // Request transactions/blocks we don't have
        if (!vToFetch.empty()) {
            // BUG #106 FIX: Actually send the GETDATA request to the peer!
            // Phase 5: Use CConnman instead of deprecated CConnectionManager
            extern NodeContext g_node_context;
            if (g_node_context.connman) {
                // At most MAX_GETDATA_SZ items per message, in announcement order
                // (Core net_processing.cpp:6359-6362).
                size_t queued_items = 0;   // items in chunks whose push was queued; read only by the verbose line below
                for (size_t offset = 0; offset < vToFetch.size(); offset += CTxRelayManager::MAX_GETDATA_SZ) {
                    const size_t end = std::min(vToFetch.size(), offset + CTxRelayManager::MAX_GETDATA_SZ);
                    const std::vector<NetProtocol::CInv> chunk(vToFetch.begin() + offset, vToFetch.begin() + end);
                    CNetMessage getdata_msg = CreateGetDataMessage(chunk);
                    if (g_node_context.connman->PushMessage(peer_id, getdata_msg)) {
                        queued_items += chunk.size();
                    }
                }
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] Queued GETDATA for " << queued_items << " of " << vToFetch.size()
                              << " item(s) to peer " << peer_id << std::endl;
            } else {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] Cannot send GETDATA - connman not initialized" << std::endl;
            }
        }

        // Call handler for any additional processing
        on_inv(peer_id, inv);
        return true;
    } catch (const std::out_of_range& e) {
        // NET-004 FIX: Specific error handling for truncated messages
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: INV message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        // NET-004 FIX: Detailed error logging with misbehavior penalty
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: INV message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

#ifdef DILITHION_CONNMAN_FDSET_TEST_ACCESS
// NETH-1 R2k TEST-ONLY (same guard as PeerServingStateExistsForTest; test_dilithion's net object
// only, never in a node binary): throw std::bad_alloc at one named site of the getdata serving
// path so each exception boundary can be driven.
static std::atomic<int> g_getdata_fault_site{0};
static std::function<void()> g_getdata_site_callback;   // single-threaded test use only
static int g_getdata_site_callback_site = 0;
void SetTestGetDataFaultSite(int site) { g_getdata_fault_site.store(site, std::memory_order_relaxed); }
void SetTestGetDataSiteCallback(int site, std::function<void()> fn)
{
    g_getdata_site_callback_site = site;
    g_getdata_site_callback = std::move(fn);
}
static inline void MaybeInjectGetDataFault(int site)
{
    if (g_getdata_fault_site.load(std::memory_order_relaxed) == site) throw std::bad_alloc();
    if (g_getdata_site_callback_site == site && g_getdata_site_callback) {
        std::function<void()> cb;
        cb.swap(g_getdata_site_callback);   // fires once
        g_getdata_site_callback_site = 0;
        cb();
    }
}
#else
static inline void MaybeInjectGetDataFault(int) {}
#endif

// Charge one request to the peer's getdata rate limiter (shared by getdata and by getblocktxn
// served within depth, NETH-1 R2f). Returns true when the peer is OVER the limit (the request
// is not counted). The caller penalizes AFTER this returns: the rate-limit mutexes sit last in
// the lock order (net.h), so Misbehaving is never called under cs_getdata_rate.
static bool ChargeGetDataRate(int peer_id) {
    MaybeInjectGetDataFault(kGetDataFaultRateCharge);
    std::lock_guard<std::mutex> lock(cs_getdata_rate);
    int64_t now = GetTime();
    auto& timestamps = g_peer_getdata_timestamps[peer_id];

    // Remove timestamps older than 1 second
    timestamps.erase(
        std::remove_if(timestamps.begin(), timestamps.end(),
            [now](int64_t ts) { return now - ts > 1; }),
        timestamps.end());

    if (timestamps.size() >= MAX_GETDATA_PER_SECOND) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] RATE LIMIT: Too many GETDATA from peer " << peer_id
                      << " (" << timestamps.size() << "/" << MAX_GETDATA_PER_SECOND << " per second)" << std::endl;
        return true;
    }
    timestamps.push_back(now);
    return false;
}

bool CNetMessageProcessor::ProcessGetDataMessage(int peer_id, CDataStream& stream, bool from_getblocktxn) {
    // NETH-1 R2k: live-node admission, before ANY serving state is created or any disk is read. A
    // peer that is disconnect-marked or already detached is refused here, unscored: nothing is
    // created for it, so already-dequeued requests cannot rebuild the limiter / dedup state the
    // teardown is erasing (that would lose the cross-request bound).
    if (!PeerAdmittedForServing(peer_id, g_node_context.connman.get())) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] GETDATA from peer " << peer_id << " not admitted (peer not live)" << std::endl;
        return false;
    }
    // NETH-1 R2j: every exit of this path (rate refusal, parse failure, serve failure, exception,
    // success, the strike disconnect) releases served state if the peer was reaped meanwhile.
    // (R2k: the guard comes AFTER admission; a refused peer created nothing to release.)
    ServedStateReleaseScope release_scope(peer_id, g_node_context.connman.get());
    // P2-1 FIX: Rate limiting for GETDATA messages
    // Prevents CPU exhaustion DoS via unlimited GETDATA requests
    // NETH-1 R2k: the charge allocates (per-peer timestamp vector); an exception here is a local
    // fault, never evidence about the peer: logged, unscored, request dropped.
    bool getdata_rate_breached = false;
    try {
        getdata_rate_breached = ChargeGetDataRate(peer_id);
    } catch (const std::exception& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETDATA rate charge failed for peer " << peer_id
                      << ": " << e.what() << std::endl;
        return false;
    }
    // dilv-dedup-livelock-fix (F-009 BLOCKER-1). INVARIANT, and it is ORDER-BASED so that it
    // cannot expire: the rate-limit mutexes sit LAST in the global lock order (see net.h), so
    // never call Misbehaving — or anything else that acquires cs_peers — while holding one.
    // Decide under the lock, penalize after releasing it (the Part B dedup branch does the same).
    //
    // ⚠️ RESTATED BY P2P-14/15 (port-review MEDIUM-3). This used to justify the invariant with a
    // SCENARIO: "the eviction/disconnect path takes cs_peers and then, via OnPeerDisconnected →
    // CleanupPeerRateLimitState, the rate-limit mutexes". **That scenario no longer occurs** —
    // DisconnectNodes now dispatches after releasing cs_vNodes, and EvictPeersIfNeeded releases
    // cs_peers before dispatching. The invariant is UNCHANGED and still required; only its
    // stated reason was tied to a construction that has since been removed.
    //
    // This matters more than a stale comment usually would: a reader who checks the cited AB-BA,
    // finds it gone, and concludes the invariant is obsolete would have a documented licence to
    // move Misbehaving back inside cs_getdata_rate — re-creating a real inversion. An order-based
    // statement does not rot when a call path changes; a scenario-based one does.
    if (getdata_rate_breached) {
        // NETH-1 R2j: a request that came from OUR OWN getblocktxn fallback (ServeBlockViaGetData:
        // the deep, null-tip and repeat arms) is refused UNSCORED on every arm. The peer asked for a
        // blocktxn, not for a getdata; Core does not rate-limit getblocktxn at all, and the fallback
        // is charged here exactly once. A peer's own getdata keeps its score of 2.
        if (!from_getblocktxn)
            peer_manager.Misbehaving(peer_id, 2, MisbehaviorType::GETDATA_RATE_EXCEEDED);  // Reduced from 10 - IBD sync is legitimate
        return false;
    }

    // NETH-1 R2j: PARSE and SERVE are separate phases. Only a failure to PARSE the peer's bytes is
    // evidence about the peer and is scored; an exception while SERVING (database, serialization,
    // allocation) is a local fault and is never scored (below).
    std::vector<NetProtocol::CInv> getdata;
    try {
        // BUG #87 DEBUG: Log GETDATA processing
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] Processing GETDATA from peer " << peer_id << std::endl;
        // Read number of inv items
        uint64_t count = stream.ReadCompactSize();

        if (count > NetProtocol::MAX_INV_SIZE) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: GETDATA message too large from peer " << peer_id
                          << " (count=" << count << ")" << std::endl;
            return false;
        }

        MaybeInjectGetDataFault(kGetDataFaultParseReserve);
        getdata.reserve(count);

        // Read each inv item
        for (uint64_t i = 0; i < count; i++) {
            NetProtocol::CInv inv;
            inv.type = stream.ReadUint32();
            inv.hash = stream.ReadUint256();

            // NET-020 FIX: Validate inventory type before adding
            if (inv.type < 1 || inv.type > 4) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] WARNING: Invalid GETDATA type " << inv.type
                              << " from peer " << peer_id << " - penalizing" << std::endl;
                peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
                continue;  // Skip invalid items
            }
            getdata.push_back(inv);
        }
    } catch (const std::out_of_range& e) {
        // NET-004 FIX: Specific error handling for truncated messages
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETDATA message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::bad_alloc& e) {
        // NETH-1 R2k: our own allocation failed (reserve / push_back); that says nothing about the
        // peer's bytes. Logged, unscored. Truncation and genuine parse failures keep their scores.
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETDATA parse allocation failed for peer " << peer_id << std::endl;
        return false;
    } catch (const std::exception& e) {
        // NET-004 FIX: Detailed error logging with misbehavior penalty
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETDATA message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }

    // SERVE phase. An exception here is a local fault: logged, never scored.
    try {
        // NETH-1 R2j: one read and one send per DISTINCT item per request. Bitcoin Core bounds the
        // per-request work by stopping at the send-buffer pause (ProcessGetData, net_processing.cpp);
        // this node has no such pause yet (NETH-2 ports it), so a request repeating one hash 50,000
        // times would otherwise cost 50,000 reads and sends. Collapse repeats of the same (type, hash)
        // here, before the dedup budget below and before serving, for the getdata path and the
        // getblocktxn fallback alike. First occurrence wins; order is preserved.
        {
            MaybeInjectGetDataFault(kGetDataFaultCollapse);
            std::set<std::pair<uint32_t, uint256>> seen;
            std::vector<NetProtocol::CInv> distinct;
            distinct.reserve(getdata.size());
            for (const auto& inv : getdata) {
                if (seen.insert(std::make_pair(static_cast<uint32_t>(inv.type), inv.hash)).second)
                    distinct.push_back(inv);
            }
            getdata.swap(distinct);
        }

        // NETH-1 R2k: items the handler reports as not served (see ReportGetDataUnserved) are
        // collected for this request only and are not recorded below.
        TakeGetDataUnserved();
        // NETH-2: transaction items are served with the rest, in request order, by the backlog
        // below (ServeGetDataItem), so the send-buffer pause applies to them too (Core
        // net_processing.cpp:2635-2665 serves tx items from the same getdata queue).

        // Per-connection GETDATA deduplication: check for re-requested blocks
        // A legitimate node never re-requests blocks already received on the same connection.
        // Penalize with soft misbehavior scoring (not an instant ban).
        int duplicate_count = 0;
        {
            std::lock_guard<std::mutex> lock(cs_served_blocks);
            auto& served = g_peer_served_blocks[peer_id];
            for (const auto& inv : getdata) {
                if (inv.type == NetProtocol::MSG_BLOCK_INV) {
                    if (served.count(inv.hash)) {
                        ++duplicate_count;
                    }
                }
            }
        }

        if (duplicate_count > 0) {
            // dilv-dedup-livelock-fix Part B: rate-limited re-send instead of permanent starvation.
            // Decide everything under ONE cs_served_blocks lock, then do all I/O (Misbehaving,
            // DisconnectNode, on_getdata, logging) AFTER releasing it.
            // LOCK-ORDER INVARIANT (F-009 LOW-1): Misbehaving must stay OUTSIDE the cs_served_blocks
            // scope below. Misbehaving→GetPeer takes cs_peers, and the disconnect path takes
            // cs_peers then (via OnPeerDisconnected→CleanupPeerRateLimitState) cs_served_blocks;
            // a Misbehaving call inside this lock would create a {cs_served_blocks, cs_peers} AB-BA
            // deadlock (the same class F-009 BLOCKER-1 found+fixed for cs_getdata_rate). Do not move
            // any Misbehaving/cs_peers-acquiring call into the locked region.
            // L-c (TOCTOU): the decide→release→serve split is safe because GETDATA for a given
            // peer is processed by the SINGLE threadMessageHandler thread (connman.cpp:186), so no
            // concurrent GETDATA from the same peer can interleave between the decision lock release
            // and the serve. The lock guards only against unrelated threads touching the shared maps
            // (e.g. the periodic sweep / disconnect cleanup), not against same-peer re-entrancy.
            const int64_t now = GetTime();
            std::set<uint256> resend_set;   // duplicate hashes approved for re-send this batch
            int resend_count = 0;
            int cooldown_skipped = 0;
            bool budget_breached = false;
            int strikes = 0;
            int64_t total_resent_bytes = 0;
            {
                std::lock_guard<std::mutex> lock(cs_served_blocks);

                // --- MED-4: decay the strike counter (-1 per STRIKE_DECAY_SECONDS since last
                //     strike-affecting activity) so honest long-lived connections don't strike out.
                auto strike_it = g_peer_dedup_strikes.find(peer_id);
                if (strike_it != g_peer_dedup_strikes.end() && strike_it->second > 0) {
                    auto last_it = g_peer_dedup_last_strike.find(peer_id);
                    if (last_it != g_peer_dedup_last_strike.end()) {
                        int64_t elapsed = now - last_it->second;
                        if (elapsed > 0) {
                            int decay = static_cast<int>(elapsed / STRIKE_DECAY_SECONDS);
                            if (decay > 0) {
                                strike_it->second = std::max(0, strike_it->second - decay);
                            }
                        }
                    }
                }

                // --- refill this peer's byte token bucket up to the per-window cap.
                ResendBucket& bucket = g_peer_resend_bucket[peer_id];
                if (!bucket.init) {
                    bucket.tokens = RESEND_BYTE_BUDGET_PER_WINDOW;  // start full
                    bucket.last_refill = now;
                    bucket.init = true;
                } else {
                    int64_t elapsed = now - bucket.last_refill;
                    if (elapsed > 0) {
                        int64_t refill = elapsed * RESEND_BYTE_BUDGET_PER_WINDOW / RESEND_BUDGET_WINDOW_SECONDS;
                        bucket.tokens = std::min(RESEND_BYTE_BUDGET_PER_WINDOW, bucket.tokens + refill);
                        bucket.last_refill = now;
                    }
                }

                // --- per duplicate hash: approve a re-send iff the per-(peer,hash) cooldown has
                //     elapsed AND the byte budget has room. Cooldown-blocked dups are skipped
                //     silently (could be honest impatience). Budget exhaustion is a breach.
                auto& served = g_peer_served_blocks[peer_id];
                auto& resend_times = g_peer_resend_times[peer_id];
                for (const auto& inv : getdata) {
                    if (inv.type != NetProtocol::MSG_BLOCK_INV) continue;
                    if (!served.count(inv.hash)) continue;  // not a duplicate
                    if (resend_set.count(inv.hash)) continue;  // already decided this hash in-batch
                    auto rt = resend_times.find(inv.hash);
                    if (rt != resend_times.end() && now - rt->second < RESEND_COOLDOWN_SECONDS) {
                        ++cooldown_skipped;  // within cooldown — do not re-send, do not penalize
                        continue;
                    }
                    if (bucket.tokens >= RESEND_COST_BYTES) {
                        bucket.tokens -= RESEND_COST_BYTES;             // MED-2: debit worst-case bytes
                        resend_times[inv.hash] = now;
                        resend_set.insert(inv.hash);
                        ++resend_count;
                        total_resent_bytes = (g_peer_resend_total_bytes[peer_id] += RESEND_COST_BYTES);
                    } else {
                        budget_breached = true;  // out of budget — refuse re-send, penalize below
                    }
                }
                // bound the per-(peer,hash) cooldown map (belt-and-suspenders; also swept periodically)
                if (resend_times.size() > MAX_SERVED_BLOCKS_TRACK) {
                    auto it = resend_times.begin();
                    size_t to_remove = resend_times.size() - MAX_SERVED_BLOCKS_TRACK;
                    for (size_t i = 0; i < to_remove; ++i) it = resend_times.erase(it);
                }

                // --- a budget BREACH (not a mere re-request) counts as one strike (post-decay).
                //     Within-budget / cooldown-skipped re-requests are served (or quietly ignored)
                //     FREE — no strike, no penalty — so honest low-rate parent-recovery re-requests
                //     (ibd_coordinator.cpp:2057/1657; F-001 §3) are never disconnected. This keeps the
                //     disconnect lever (strikes) gated identically to the penalty lever (Misbehaving),
                //     which also fires only on breach below. re-send NEVER clears strikes.
                if (budget_breached) {
                    strikes = ++g_peer_dedup_strikes[peer_id];
                    g_peer_dedup_last_strike[peer_id] = now;
                } else {
                    auto sit = g_peer_dedup_strikes.find(peer_id);
                    strikes = (sit != g_peer_dedup_strikes.end()) ? sit->second : 0;  // report decayed value
                }
                if (total_resent_bytes == 0) {
                    total_resent_bytes = g_peer_resend_total_bytes[peer_id];  // no re-send this batch
                }
            }

            // --- MED-2/contract: Misbehaving penalty ONLY on budget breach (honest within-budget
            //     re-requests are served free). Penalty scales with the batch, capped as before.
            if (budget_breached) {
                int penalty = std::min(duplicate_count * DUPLICATE_GETDATA_PENALTY, MAX_DEDUP_BATCH_PENALTY);
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] DEDUP: Peer " << peer_id << " exceeded re-send byte budget (+"
                              << penalty << " misbehavior, strike " << strikes << "/" << MAX_DEDUP_STRIKES
                              << ")" << std::endl;
                peer_manager.Misbehaving(peer_id, penalty, MisbehaviorType::GETDATA_RATE_EXCEEDED);
            }
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] DEDUP: Peer " << peer_id << " re-requested " << duplicate_count
                          << " already-served blocks (re-send " << resend_count << ", cooldown-skip "
                          << cooldown_skipped << ", strike " << strikes << "/" << MAX_DEDUP_STRIKES
                          << ", total re-sent " << total_resent_bytes << "B)" << std::endl;

            // --- disconnect levers: (1) decaying strike counter for fast abuse; (2) MED-4
            //     non-decaying total-re-sent-bytes backstop for slow-drip abuse under the strike
            //     threshold. Honest clients trip neither (Part A removes the storm; residual
            //     parent-recovery re-requests are orders of magnitude below both).
            const bool backstop_tripped = (total_resent_bytes >= RESEND_BACKSTOP_TOTAL_BYTES);
            bool disconnect = (strikes >= MAX_DEDUP_STRIKES) || backstop_tripped;
            if (disconnect) {
                // MED-1/C-1: a backstop trip means this connection has cost us
                // RESEND_BACKSTOP_TOTAL_BYTES (2 GiB) of re-sent block bandwidth — far
                // above anything an honest IBD client (or rare parent-recovery re-request)
                // could ever incur. That is PROVEN sustained abuse, so it is ban-worthy,
                // not merely disconnect-worthy: a bare DisconnectNode lets the attacker
                // reconnect with a fresh peer_id (node IDs are monotonic) and a reset
                // budget, resuming the ~32 MiB/window drip indefinitely (this also closes
                // C-3 slow-drip). Cross the misbehavior ban threshold (BAN_THRESHOLD = 100,
                // peers.cpp:280 / peer_scorer m_ban_threshold) in ONE shot so banman.Ban
                // records the IP persistently (checked at connect — survives reconnect).
                // The strike-path disconnect (fast abuse) already routes through Misbehaving
                // on each breach above, so it accumulates toward the same threshold; here we
                // guarantee the slow-drip backstop also bans rather than just dropping.
                if (backstop_tripped) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[P2P] DEDUP: Peer " << peer_id << " tripped re-send byte"
                                  << " backstop (" << total_resent_bytes << "B/"
                                  << RESEND_BACKSTOP_TOTAL_BYTES << "B) — banning (proven"
                                  << " sustained abuse)" << std::endl;
                    peer_manager.Misbehaving(peer_id, CPeerManager::BAN_THRESHOLD,
                                             MisbehaviorType::GETDATA_RATE_EXCEEDED);
                }
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] DEDUP: Disconnecting peer " << peer_id
                              << " (strikes " << strikes << "/" << MAX_DEDUP_STRIKES
                              << ", total re-sent " << total_resent_bytes << "B/"
                              << RESEND_BACKSTOP_TOTAL_BYTES << "B)" << std::endl;
                g_node_context.connman->DisconnectNode(peer_id);
                CleanupPeerRateLimitState(peer_id);
                return true;
            }

            // --- serve: all non-duplicate items PLUS the duplicate items approved for re-send.
            std::vector<NetProtocol::CInv> items_to_serve;
            {
                std::lock_guard<std::mutex> lock(cs_served_blocks);
                auto& served = g_peer_served_blocks[peer_id];
                for (const auto& inv : getdata) {
                    bool is_dup = (inv.type == NetProtocol::MSG_BLOCK_INV) && served.count(inv.hash);
                    if (!is_dup || resend_set.count(inv.hash)) {
                        items_to_serve.push_back(inv);  // new item, or an approved re-send
                    }
                }
            }
            if (!items_to_serve.empty()) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] Invoking GETDATA handler for " << items_to_serve.size()
                              << " items from peer " << peer_id << " (" << resend_count
                              << " rate-limited re-sends, " << cooldown_skipped << " cooldown-skipped)" << std::endl;
                if (!ServeGetData(peer_id, std::move(items_to_serve))) return false;
            } else {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] Skipping GETDATA for peer " << peer_id
                              << " - all " << getdata.size() << " items already served, none re-sendable yet"
                              << std::endl;
            }
        } else {
            // No duplicates - serve normally
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] Invoking GETDATA handler for " << getdata.size() << " items from peer " << peer_id << std::endl;
            if (!ServeGetData(peer_id, std::move(getdata))) return false;
        }

        // NETH-1 R2i/R2j: the served record (RecordGetDataServed, run per item by ServeGetData) can
        // land after teardown erased this peer's state. release_scope (top of the function)
        // runs ReleaseServedStateIfPeerGone on this and every other exit.
        // (ReleaseServedStateIfPeerGone runs from release_scope on every exit, this one included.)

        return true;

    } catch (const std::exception& e) {
        // NETH-1 R2j: a serving exception (the handler's database read or serialization, an
        // allocation) says nothing about the requester: logged, not scored. Returning false does
        // not disconnect an unscored peer (CConnman::ProcessQueuedMessage disconnects only when
        // the misbehavior score is over the ban threshold).
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETDATA serving failed for peer " << peer_id
                      << ": " << e.what() << std::endl;
        return false;
    }
}

// NETH-2: record one served block for future dedup detection.
// NETH-1 R2k: record only what was actually served. A block the handler could not read or could
// not enqueue is not "served"; recording it would put an honest peer's retry in the per-hash
// cooldown for a block it never received (the R2h rule, as for blocktxn).
void CNetMessageProcessor::RecordGetDataServed(int peer_id, const uint256& hash) {
    std::lock_guard<std::mutex> lock(cs_served_blocks);
    auto& served = g_peer_served_blocks[peer_id];
    served.insert(hash);
    // Cap tracking set size per peer to prevent memory growth
    if (served.size() > MAX_SERVED_BLOCKS_TRACK) {
        // Evict entries from beginning of set to stay within limit
        auto it = served.begin();
        size_t to_remove = served.size() - MAX_SERVED_BLOCKS_TRACK;
        for (size_t i = 0; i < to_remove; ++i) {
            it = served.erase(it);
        }
    }
}

// NETH-2: serve ONE getdata item (the former per-item body of the transaction loop in
// ProcessGetDataMessage, and one HandleGetData call per block). Never throws: an item whose
// serving throws is a local fault, logged and not recorded as served, and the function returns
// false, which makes the CALLER abandon the rest of that request (backlog cleared, unscored; the
// pre-NETH-2 policy, R2j). Abandoned items are not recorded as served, so an honest retry of them
// is admissible; disconnect releases whatever backlog remains.
bool CNetMessageProcessor::ServeGetDataItem(int peer_id, const NetProtocol::CInv& inv) {
    try {
        if (inv.type == NetProtocol::MSG_TX_INV) {
            // P0-5 FIX: Load atomic pointer for mempool
            auto* mempool_ptr = g_mempool.load();
            if (!mempool_ptr) return true;
            // Create dummy transaction for mempool lookup
            CTransactionRef tx_ref = MakeTransactionRef();
            CTxMemPoolEntry entry(tx_ref, 0, 0, 0);
            if (mempool_ptr->GetTx(inv.hash, entry)) {
                CTransactionRef tx = entry.GetSharedTx();
                CNetMessage tx_msg = CreateTxMessage(*tx);
                // BUG #106 FIX: Actually send the transaction to the requesting peer!
                // Phase 5: Use CConnman instead of deprecated CConnectionManager
                extern NodeContext g_node_context;
                if (g_node_context.connman) {
                    g_node_context.connman->PushMessage(peer_id, tx_msg);
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[P2P] Sent transaction " << inv.hash.GetHex().substr(0, 16)
                                  << "... to peer " << peer_id << std::endl;
                } else if (g_verbose.load(std::memory_order_relaxed)) {
                    std::cout << "[P2P] Cannot send transaction - connman not initialized" << std::endl;
                }
            } else if (g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[P2P] Transaction " << inv.hash.GetHex().substr(0, 16)
                          << "... not found in mempool for peer " << peer_id << std::endl;
                // Could send "notfound" message here
            }
            return true;
        }
        TakeGetDataUnserved();
        std::vector<NetProtocol::CInv> one(1, inv);
        on_getdata(peer_id, one);
        const std::set<uint256> unserved = TakeGetDataUnserved();
        if (inv.type == NetProtocol::MSG_BLOCK_INV && !unserved.count(inv.hash)) {
            RecordGetDataServed(peer_id, inv.hash);
        }
        return true;
    } catch (const std::exception& e) {
        // NETH-1 R2j: a serving exception (the handler's database read or serialization, an
        // allocation) says nothing about the requester: logged, not scored.
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETDATA serving failed for peer " << peer_id << ": " << e.what() << std::endl;
        return false;
    }
}

// NETH-2: serve a peer's getdata backlog from the front until it is empty or the peer's send
// buffer is full (Core ProcessGetData, net_processing.cpp:2642, 2665: the pause is checked before
// every item). Items not served stay on the peer's backlog, in order, for the message handler to
// resume once the peer has read (ProcessPendingGetData).
// @return false if serving failed (the rest of the request is abandoned, unscored, as before).
bool CNetMessageProcessor::ServeGetData(int peer_id, std::vector<NetProtocol::CInv>&& items) {
    CConnman* connman = g_node_context.connman.get();
    if (connman == nullptr) {
        // Unit rigs with no connection manager have no send buffer to protect: serve every item.
        for (const auto& inv : items) {
            if (!ServeGetDataItem(peer_id, inv)) return false;
        }
        return true;
    }
    if (!connman->QueueGetData(peer_id, std::move(items))) return true;   // peer gone: nothing to serve to
    return connman->ServeGetDataBacklog(peer_id, [this, peer_id](const NetProtocol::CInv& inv) {
        return ServeGetDataItem(peer_id, inv);
    });
}

void CNetMessageProcessor::ProcessPendingGetData(int peer_id) {
    CConnman* connman = g_node_context.connman.get();
    if (connman == nullptr) return;
    // NETH-1 R2k admission and R2j release, as for a getdata message: this is the same serving path
    // resumed, and the peer may have been reaped since the items were queued.
    if (!PeerAdmittedForServing(peer_id, connman)) return;
    ServedStateReleaseScope release_scope(peer_id, connman);
    connman->ServeGetDataBacklog(peer_id, [this, peer_id](const NetProtocol::CInv& inv) {
        return ServeGetDataItem(peer_id, inv);
    });
}

bool CNetMessageProcessor::ProcessBlockMessage(int peer_id, CDataStream& stream, const FrameStamp& stamp) {
    try {
        CBlock block;
        // Deserialize block header
        block.nVersion = stream.ReadInt32();
        block.hashPrevBlock = stream.ReadUint256();
        block.hashMerkleRoot = stream.ReadUint256();
        block.nTime = stream.ReadUint32();
        block.nBits = stream.ReadUint32();
        block.nNonce = stream.ReadUint32();

        // VDF extension fields (version >= 4)
        if (block.IsVDFBlock()) {
            block.vdfOutput = stream.ReadUint256();
            block.vdfProofHash = stream.ReadUint256();
        }

        // Deserialize transaction data
        uint64_t vtx_size = stream.ReadCompactSize();

        // NET-003 FIX: Validate size before resize to prevent integer overflow
        if (vtx_size > MAX_BLOCK_VTX_BYTES) {
            // NET-011 FIX: Penalize peer for sending invalid block
            SendRejectMessage(peer_id, "block", "Block vtx data exceeds maximum size (" + std::to_string(vtx_size) + " bytes)");
            peer_manager.Misbehaving(peer_id, 100, MisbehaviorType::BLOCK_TOO_LARGE);  // Severe penalty - likely attack
            throw std::runtime_error("Block vtx data exceeds maximum size");
        }

        block.vtx.resize(vtx_size);
        if (vtx_size > 0) {
            stream.read(block.vtx.data(), vtx_size);
        }

        if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[BLOCK-PROCESS] Deserialized block, calling on_block handler..." << std::endl;
            std::cout.flush();
        }
        on_block(peer_id, block, stamp);
        if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[BLOCK-PROCESS] on_block handler returned" << std::endl;
            std::cout.flush();
        }
        return true;
    } catch (const std::out_of_range& e) {
        // NET-004 FIX: Specific error handling for truncated messages
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: BLOCK message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        // NET-004 FIX: Detailed error logging with misbehavior penalty
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: BLOCK message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

// ============================================================================
// LF-7 (2026-10-07): a per-peer budget for POLICY_ONLY classification.
// A tx carrying a v4.6.0 policy-only part (TxCarriesPolicyOnlyPart) is always
// refused; it is validated only to decide whether its sender is scored (an
// honest v4.5.x relayer is not; one riding a consensus failure is, red-team
// M-1). That decision runs the classifier's waived evaluation, every script
// included, and it is unscored when the tx is honest, so
// policy-only classification is budgeted per peer. The budget
// is in INPUTS (the script work), a token bucket per peer: burst
// kPolicyOnlyBurstInputs, refilled at kPolicyOnlyInputsPerMinute. With the
// bucket empty the tx is refused UNEVALUATED and unscored: nothing honest is
// lost (it was refused either way), only the scoring decision, and only for a
// peer that already sent a full bucket of policy-only inputs.
//   Sizing: the burst covers the largest tx the handler accepts (a 1 MB tx
//   holds about 188 ML-DSA-signed P2PKH inputs at ~5.3 KB each), so any single
//   policy-only tx from a fresh peer is classified.
//   BOUND (stated in INPUTS, not tokens; the token bound is
//   separate from the CPU bound): the bucket is charged per
//   tx.vin.size() (TryCharge, at the policy-only gate in the tx handler), and
//   each charged input UNIT stands for one Dilithium verification in the
//   classifier's waived pass.
//   (1) TOKEN-UNIT BOUND. Over any window of T minutes one peer is charged at
//   most kPolicyOnlyBurstInputs + kPolicyOnlyInputsPerMinute * T
//   (= 200 + 100 T) input units. That bounds CHARGED UNITS only; charged units
//   are not a count of signatures verified.
//   (2) CPU BOUND. The signature work per charged unit is at most
//   R = 302 / 200 = 1.51 (the worst case is a tx larger than the burst: it is
//   debited min(inputs, 200) = 200 units while verifying up to its full input
//   count, and the 1 MB cap bounds that at ~302; a tx at or under the burst
//   has R = 1). Such a tx needs a FULL bucket and empties it, and the bucket
//   refills at 100 units/min, so the oversized tx RECURS once per refill: the
//   ratio applies to the steady-state refill too, not only to the first
//   burst. Hence verifications <= R * (200 + 100 T) = 302 + 151 T. MEASURED
//   once (this tree, the sequential script path, 80-input policy-only tx,
//   ag_lf7_policy_only_budget_bounds_unscored_script_work): 13.57 ms for 80
//   inputs = 0.17 ms per verified input. So one peer costs at most
//   302 x 0.17 ~= 51 ms for its burst plus 151 x 0.17 ~= 26 ms per minute
//   thereafter (about 0.04% of one core; the earlier ~34 ms / ~17 ms-per-minute
//   figures charged one verify per unit and understated the oversized-tx case
//   by R), and the whole table (kPolicyOnlyBudgetMaxPeers buckets + one
//   overflow bucket) bounds the one-off aggregate burst at ~4097 x 51 ms. The
//   per-input debit is pinned by lf7_budget_debits_per_input.
//   A tx with MORE inputs than the burst is charged min(inputs, burst), so it
//   needs a FULL bucket and empties it, instead of never being classifiable
//   (which let a >200-input policy-only tx riding a consensus failure escape
//   scoring forever). Its script work is still bounded: each verified
//   signature needs its 3,309-byte ML-DSA signature in the tx, and
//   CheckTransactionBasic refuses a tx above 1 MB before any script runs, so
//   one tx verifies at most ~302 signatures (<= 1.5x burst), once per refill.
//   PEER-TABLE CAP: at kPolicyOnlyBudgetMaxPeers the full buckets (no state
//   worth keeping) are dropped; buckets with spent budget are NEVER reset (a
//   reset would hand an exhausted peer a fresh burst). A new peer that still
//   finds the table full is charged against ONE shared overflow bucket, so the
//   aggregate stays bounded by (cap + 1) buckets however many peer ids churn.
// ============================================================================
namespace {
constexpr double kPolicyOnlyBurstInputs = 200.0;
constexpr double kPolicyOnlyInputsPerMinute = 100.0;
constexpr size_t kPolicyOnlyBudgetMaxPeers = 4096;

class PolicyOnlyBudget {
public:
    bool TryCharge(int peer_id, size_t inputs) {
        const auto now = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_buckets.find(peer_id);
        if (it == m_buckets.end()) {
            if (m_buckets.size() >= kPolicyOnlyBudgetMaxPeers) Prune(now);
            if (m_buckets.size() >= kPolicyOnlyBudgetMaxPeers) {
                return Charge(m_overflow, now, inputs);   // table full of spent buckets: shared
            }
            it = m_buckets.emplace(peer_id, Bucket{kPolicyOnlyBurstInputs, now}).first;
        }
        return Charge(it->second, now, inputs);
    }
    void Reset() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_buckets.clear();
        m_overflow = Bucket{kPolicyOnlyBurstInputs, std::chrono::steady_clock::now()};
    }
private:
    struct Bucket { double tokens; std::chrono::steady_clock::time_point last; };
    static bool Charge(Bucket& b, std::chrono::steady_clock::time_point now, size_t inputs) {
        b.tokens = Refilled(b, now);
        b.last = now;
        const double cost = std::min(static_cast<double>(inputs), kPolicyOnlyBurstInputs);
        if (b.tokens < cost) return false;
        b.tokens -= cost;
        return true;
    }
    static double Refilled(const Bucket& b, std::chrono::steady_clock::time_point now) {
        const double minutes = std::chrono::duration<double>(now - b.last).count() / 60.0;
        return std::min(kPolicyOnlyBurstInputs, b.tokens + minutes * kPolicyOnlyInputsPerMinute);
    }
    // A full bucket carries no state worth keeping: drop those. A bucket with
    // spent budget is kept, whatever the table size (see the PEER-TABLE CAP note).
    void Prune(std::chrono::steady_clock::time_point now) {
        for (auto it = m_buckets.begin(); it != m_buckets.end();) {
            if (Refilled(it->second, now) >= kPolicyOnlyBurstInputs) it = m_buckets.erase(it);
            else ++it;
        }
    }
    std::mutex m_mutex;
    std::map<int, Bucket> m_buckets;
    Bucket m_overflow{kPolicyOnlyBurstInputs, std::chrono::steady_clock::now()};
};
PolicyOnlyBudget g_policy_only_budget;
}  // namespace

void ResetPolicyOnlyBudgetForTest() { g_policy_only_budget.Reset(); }

#ifdef DILITHION_CONNMAN_FDSET_TEST_ACCESS
bool PeerServingStateExistsForTest(int peer_id)
{
    {
        std::lock_guard<std::mutex> lock(cs_getdata_rate);
        if (g_peer_getdata_timestamps.count(peer_id)) return true;
    }
    std::lock_guard<std::mutex> lock(cs_served_blocks);
    return g_peer_served_blocks.count(peer_id) || g_peer_dedup_strikes.count(peer_id) ||
           g_peer_resend_times.count(peer_id) || g_peer_resend_bucket.count(peer_id) ||
           g_peer_dedup_last_strike.count(peer_id) || g_peer_resend_total_bytes.count(peer_id);
}
// L5 FR2: test-only (defined only in test_dilithion's net_fdsettest.o).
bool TestOnlyChargePolicyOnlyBudget(int peer_id, size_t inputs)
{
    return g_policy_only_budget.TryCharge(peer_id, inputs);
}
#endif

bool CNetMessageProcessor::ProcessTxMessage(int peer_id, CDataStream& stream) {
    try {
        // Deserialize transaction
        CTransaction tx;
        tx.nVersion = stream.ReadInt32();

        // Read inputs
        const uint64_t vin_size_raw = stream.ReadCompactSize();

        // NET-003 FIX: Validate size before resize to prevent integer overflow
        if (vin_size_raw > MAX_TX_INPUTS) {
            // NET-011 FIX: Penalize peer for sending invalid transaction
            SendRejectMessage(peer_id, "tx", "Transaction input count exceeds limit");
            peer_manager.Misbehaving(peer_id, 100, MisbehaviorType::INVALID_TRANSACTION);  // Severe penalty - likely attack
            throw std::runtime_error("Transaction input count exceeds limit");
        }

        // Create validated const bound for loop (CWE-606 fix: explicit trusted bound)
        const size_t vin_size = static_cast<size_t>(vin_size_raw);
        tx.vin.resize(vin_size);
        for (size_t i = 0; i < vin_size; i++) {
            tx.vin[i].prevout.hash = stream.ReadUint256();
            tx.vin[i].prevout.n = stream.ReadUint32();

            uint64_t script_size = stream.ReadCompactSize();

            // NET-003 FIX: Validate script size before resize
            if (script_size > MAX_SCRIPT_SIZE) {
                throw std::runtime_error("Script size exceeds limit");
            }

            tx.vin[i].scriptSig.resize(script_size);
            if (script_size > 0) {
                stream.read(tx.vin[i].scriptSig.data(), script_size);
            }

            tx.vin[i].nSequence = stream.ReadUint32();
        }

        // Read outputs
        const uint64_t vout_size_raw = stream.ReadCompactSize();

        // NET-003 FIX: Validate size before resize to prevent integer overflow
        if (vout_size_raw > MAX_TX_OUTPUTS) {
            throw std::runtime_error("Transaction output count exceeds limit");
        }

        // Create validated const bound for loop (CWE-606 fix: explicit trusted bound)
        const size_t vout_size = static_cast<size_t>(vout_size_raw);
        tx.vout.resize(vout_size);
        for (size_t i = 0; i < vout_size; i++) {
            tx.vout[i].nValue = stream.ReadUint64();

            uint64_t script_size = stream.ReadCompactSize();

            // NET-003 FIX: Validate script size before resize
            if (script_size > MAX_SCRIPT_SIZE) {
                throw std::runtime_error("Script size exceeds limit");
            }

            tx.vout[i].scriptPubKey.resize(script_size);
            if (script_size > 0) {
                stream.read(tx.vout[i].scriptPubKey.data(), script_size);
            }
        }

        // Read locktime
        tx.nLockTime = stream.ReadUint32();

        // Get transaction hash
        const uint256 txid = tx.GetHash();

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] Received transaction " << txid.GetHex().substr(0, 16)
                      << "... from peer " << peer_id << std::endl;

        // P0-5 FIX: Load atomic pointers for transaction processing
        auto* tx_relay = g_tx_relay_manager.load();
        auto* mempool = g_mempool.load();
        auto* tx_validator = g_tx_validator.load();
        auto* utxo_set = g_utxo_set.load();
        // Issue #83: read live chain tip, not a stale startup-only global.
        extern CChainState g_chainstate;
        int chain_height_signed = g_chainstate.GetHeight();
        if (chain_height_signed < 0) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] Dropping tx " << txid.GetHex().substr(0, 16)
                          << "... from peer " << peer_id << ": no chain tip" << std::endl;
            return true;  // No tip yet — not the peer's fault, don't penalise.
        }
        unsigned int chain_height = static_cast<unsigned int>(chain_height_signed);

        // Phase 5.3: Transaction relay processing
        if (tx_relay) {
            // Remove from in-flight
            tx_relay->RemoveInFlight(txid);
        }

        // Check if we already have it
        if (mempool && mempool->Exists(txid)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] Transaction " << txid.GetHex().substr(0, 16)
                          << "... already in mempool" << std::endl;
            on_tx(peer_id, tx);
            return true;
        }

        // Mempool conflict BEFORE scripts: a port of Bitcoin Core v28.0
        // MemPoolAccept::PreChecks ordering (validation.cpp): the context-free
        // CheckTransaction runs first, then an input already spent by a mempool
        // tx is refused ("txn-mempool-conflict", TX_MEMPOOL_POLICY, which
        // MaybePunishNodeForTx never punishes), and only then are coins looked
        // up and scripts run (PolicyScriptChecks is last). This P2P path has no
        // replacement (AddTx refuses every conflict), so a conflicting tx was
        // refused anyway, but only after every signature was verified for
        // nothing (the LF-7 family). A tx that FAILS the context-free checks
        // falls through to full validation, so its class and score are exactly
        // as before (an in-tx duplicate input, the AC-6 control, still scores).
        // "Context-free" is judged with the v4.6.0 policy-only parts WAIVED
        // (CheckTransactionConsensusBasic): a policy-only tx (negative version,
        // time-type lock, OP_RETURN above MAX_MONEY) has no consensus defect, so
        // with the strict check it skipped this pre-check and was budgeted and
        // script-verified before AddTx refused the conflict (R3-3).
        // As at AddTx's conflict refusal below: unscored and not MarkRejected,
        // since it can become valid once the mempool spender leaves. A conflict
        // that appears after this check is still refused by AddTx.
        //
        // The predicate is AddTx's own: IsSpent (mempool.cpp:1038) and the conflict
        // loop in ValidateLocked (mempool.cpp:481-487) both read mapSpentOutpoints
        // under the same cs, so for any tx reaching this point "some input IsSpent"
        // holds exactly when AddTx would refuse it as a double-spend at that instant
        // (R3-4; pinned by testmempoolaccept_tests/mempool_isspent_is_addtx_conflict_predicate).
        // COST (deliberate): a non-conflicting tx runs the context-free
        // checks here AND again inside the classifier / AddTx, a second pass over
        // the same tx. It is one context-free pass with NO script work (no
        // signature verification), linear in the tx size, and the tx has already
        // been size-bounded by the message parser, so it is left unplumbed rather
        // than threading a cached result through ValidateLocked.
        if (tx_validator && utxo_set && mempool) {
            std::string basicError;
            if (tx_validator->CheckTransactionConsensusBasic(tx, basicError)) {
                for (const auto& txin : tx.vin) {
                    if (mempool->IsSpent(txin.prevout)) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[P2P] Tx " << txid.GetHex().substr(0, 16) << "... from peer " << peer_id
                                      << " conflicts with the mempool (txn-mempool-conflict); scripts not run"
                                      << std::endl;
                        return true;
                    }
                }
            }
        }

        // Panel LF-7: a tx carrying a policy-only part is always refused; its
        // (script-verifying) classification is budgeted per peer. Over budget:
        // refused unevaluated, unscored. See PolicyOnlyBudget above.
        if (tx_validator && utxo_set && mempool && TxCarriesPolicyOnlyPart(tx) &&
            !g_policy_only_budget.TryCharge(peer_id, tx.vin.size())) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] Policy-only tx " << txid.GetHex().substr(0, 16) << "... from peer "
                          << peer_id << " refused unevaluated (policy-only budget exhausted)" << std::endl;
            if (tx_relay) tx_relay->MarkRejected(txid);
            return true;
        }

        // Validate transaction
        if (tx_validator && utxo_set && mempool) {
            std::string error;
            CAmount fee = 0;

            TxRejectClass reject_class = TxRejectClass::CONSENSUS;
            if (!tx_validator->CheckTransaction(tx, *utxo_set, chain_height, fee, error, &reject_class)) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] Invalid transaction " << txid.GetHex().substr(0, 16)
                              << "... from peer " << peer_id << ": " << error << std::endl;
                // Mark as rejected to prevent relay loops (re-requesting same invalid tx).
                // R4-2: NOT a MISSING_INPUTS result (Core v28.0 never adds one to
                // m_recent_rejects): an honest tx whose parent arrives a moment
                // later would otherwise be refused for the whole TTL.
                if (tx_relay && CTxRelayManager::ShouldMarkRejected(reject_class)) {
                    tx_relay->MarkRejected(txid);
                }
                // P2 (v4.6.0 activation discipline, D-DIL-2026-09-24-7): a tx that
                // fails ONLY a v4.6.0 policy-only part (a negative version, a BIP-68
                // time-type lock, OP_RETURN values above MAX_MONEY) is one a v4.5.x
                // mempool admits and relays. Refuse it, never score it: scoring
                // honest v4.5.x relayers would ban them and partition the network.
                // Mirrors Bitcoin Core v28.0 PeerManagerImpl::MaybePunishNodeForTx
                // (net_processing.cpp:2001-2026), which calls Misbehaving only for
                // TX_CONSENSUS and never for TX_NOT_STANDARD or
                // TX_RECENT_CONSENSUS_CHANGE. The validator classifies the failure
                // (TxRejectClass); everything else keeps its score below.
                if (reject_class == TxRejectClass::POLICY_ONLY) {
                    return true;
                }
                // Panel LF-3 (2026-10-07): an input this node does not have, or a
                // spend not yet final / mature / past its BIP-68 lock AT THIS
                // NODE'S HEIGHT, is a statement about our view, which an honest
                // peer one block or one parent tx ahead of us does not share.
                // Core v28.0 MaybePunishNodeForTx never punishes
                // TX_MISSING_INPUTS or TX_PREMATURE_SPEND. A context-free defect
                // (duplicate inputs, a bad value range) is CONSENSUS and scores.
                if (reject_class == TxRejectClass::MISSING_INPUTS ||
                    reject_class == TxRejectClass::PREMATURE_SPEND) {
                    return true;
                }
                // DoS hardening: Penalize peer for sending invalid transactions
                // Distinguish between different failure types for appropriate penalties
                bool is_severe = (error.find("double-spend") != std::string::npos ||
                                  error.find("invalid signature") != std::string::npos ||
                                  error.find("malformed") != std::string::npos);
                int penalty = is_severe ? 50 : 10;  // Severe violations get higher penalty
                peer_manager.Misbehaving(peer_id, penalty, MisbehaviorType::INVALID_TRANSACTION);
                return false;
            }

            // Add to mempool
            std::string mempool_error;
            int64_t current_time = GetTime();
            CTransactionRef tx_ref = MakeTransactionRef(std::move(tx));

            if (!mempool->AddTx(tx_ref, fee, current_time, chain_height, &mempool_error)) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] Failed to add tx " << txid.GetHex().substr(0, 16)
                              << "... to mempool: " << mempool_error << std::endl;
                return true;  // Not necessarily peer's fault
            }

            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] Accepted transaction " << txid.GetHex().substr(0, 16)
                          << "... from peer " << peer_id << " (fee: " << fee << " ions)" << std::endl;

            // Relay to other peers
            AnnounceTransactionToPeers(txid, peer_id);

            // Call handler
            on_tx(peer_id, *tx_ref);
            return true;
        }

        // If global pointers not set, log warning and drop
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] WARNING: Cannot validate tx " << txid.GetHex().substr(0, 16)
                      << "... - missing subsystems (validator=" << (tx_validator ? "yes" : "NO")
                      << " utxo=" << (utxo_set ? "yes" : "NO")
                      << " mempool=" << (mempool ? "yes" : "NO") << ")" << std::endl;
        on_tx(peer_id, tx);
        return true;
    } catch (const std::out_of_range& e) {
        // NET-004 FIX: Specific error handling for truncated messages
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: TX message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        // NET-004 FIX: Detailed error logging with misbehavior penalty
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: TX message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessGetHeadersMessage(int peer_id, CDataStream& stream) {
    try {
        NetProtocol::CGetHeadersMessage msg;

        // Read locator size
        uint64_t locator_size = stream.ReadCompactSize();

        // Validate locator size (NetProtocol::MAX_LOCATOR_HASHES: the one constant shared
        // with the builder and the getheaders size row)
        if (locator_size > NetProtocol::MAX_LOCATOR_HASHES) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: GETHEADERS locator size too large: " << locator_size << std::endl;
            peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }

        // Read locator hashes
        msg.locator.resize(locator_size);
        for (uint64_t i = 0; i < locator_size; i++) {
            msg.locator[i] = stream.ReadUint256();
        }

        // BUG #149 FIX: Removed overly strict locator validation
        // Bitcoin Core doesn't reject GETHEADERS for unknown locator hashes - it simply
        // iterates through them to find the first common block. The handler will skip
        // unknown hashes and find the first one we know about. This allows peers that
        // are ahead of us (with more headers) to still request more headers from us.
        // The on_getheaders handler in dilithion-node.cpp correctly handles unknown hashes.

        // Read stop hash
        msg.hashStop = stream.ReadUint256();

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] Received GETHEADERS from peer " << peer_id
                      << " (locator size: " << locator_size << ")" << std::endl;

        // Call handler
        if (on_getheaders) {
            on_getheaders(peer_id, msg);
        }

        return true;
    } catch (const std::out_of_range& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETHEADERS message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETHEADERS message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessHeadersMessage(int peer_id, CDataStream& stream) {
    try {
        // P3-N2 FIX: Rate limiting for HEADERS messages (disabled during IBD)
        // During IBD, we actively request headers and need them rapidly
        // Rate limiting only applies post-IBD to prevent unsolicited flooding
        extern NodeContext g_node_context;
        bool is_ibd = false;
        if (g_node_context.headers_manager) {
            int header_height = g_node_context.headers_manager->GetBestHeight();
            extern CChainState g_chainstate;
            int chain_height = g_chainstate.GetHeight();
            is_ibd = (header_height > chain_height + 10);  // IBD if >10 blocks behind
        }

        if (!is_ibd) {
            std::lock_guard<std::mutex> lock(cs_headers_rate);
            int64_t now = GetTime();
            auto& timestamps = g_peer_headers_timestamps[peer_id];

            // Remove timestamps older than 1 second
            timestamps.erase(
                std::remove_if(timestamps.begin(), timestamps.end(),
                    [now](int64_t ts) { return now - ts > 1; }),
                timestamps.end());

            if (timestamps.size() >= MAX_HEADERS_PER_SECOND) {
                // Note: We no longer penalize peers for sending many HEADERS.
                // HEADERS are responses to our GETHEADERS requests, so high volume
                // during fork sync is expected and not malicious behavior.
                // We still skip processing to avoid memory pressure, but don't ban.
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] RATE LIMIT: Skipping HEADERS from peer " << peer_id
                              << " (" << timestamps.size() << "/" << MAX_HEADERS_PER_SECOND << " per second)" << std::endl;
                return false;
            }
            timestamps.push_back(now);
        }

        // Read header count
        uint64_t header_count = stream.ReadCompactSize();

        // Validate count (Bitcoin Core max is 2000, wired via Consensus::MAX_HEADERS_RESULTS)
        if (header_count > Consensus::MAX_HEADERS_RESULTS) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: HEADERS count too large: " << header_count << std::endl;
            // Phase 3: route through MaybePunishNodeForHeaders via the
            // CPeerManager::MisbehaveHeaders forwarder. Same end weight (20)
            // and same banlist.dat diagnostic code as pre-cutover; the
            // wrapper is now on a production path.
            peer_manager.MisbehaveHeaders(peer_id,
                ::dilithion::net::port::HeaderRejectReason::MemoryBoundExceeded);
            return false;
        }

        std::vector<CBlockHeader> headers;
        headers.reserve(header_count);

        // Read each header
        for (uint64_t i = 0; i < header_count; i++) {
            CBlockHeader header;
            header.nVersion = stream.ReadInt32();
            header.hashPrevBlock = stream.ReadUint256();
            header.hashMerkleRoot = stream.ReadUint256();
            header.nTime = stream.ReadUint32();
            header.nBits = stream.ReadUint32();
            header.nNonce = stream.ReadUint32();

            // VDF extension fields (version >= 4)
            if (header.IsVDFBlock()) {
                header.vdfOutput = stream.ReadUint256();
                header.vdfProofHash = stream.ReadUint256();
            }

            // Skip transaction count (headers message has 0 txs per header)
            uint64_t tx_count = stream.ReadCompactSize();
            if (tx_count != 0) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[P2P] ERROR: HEADERS message with tx_count != 0" << std::endl;
                peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::INVALID_BLOCK_HEADER);
                return false;
            }

            headers.push_back(header);
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] Received " << header_count << " headers from peer " << peer_id << std::endl;

        // Call handler
        if (on_headers) {
            on_headers(peer_id, headers);
        }

        return true;
    } catch (const std::out_of_range& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: HEADERS message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: HEADERS message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

// BIP 130: sendheaders message
bool CNetMessageProcessor::ProcessSendHeadersMessage(int peer_id) {
    // sendheaders is a signal message with no payload
    // When received, the peer is requesting that we send HEADERS instead of INV
    // for new block announcements

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[P2P] Peer " << peer_id << " sent sendheaders (prefers HEADERS over INV)" << std::endl;

    // Call handler to update peer preference
    if (on_sendheaders) {
        on_sendheaders(peer_id);
    }

    return true;
}

// BIP 152: sendcmpct message
bool CNetMessageProcessor::ProcessSendCmpctMessage(int peer_id, CDataStream& stream) {
    try {
        // sendcmpct payload: bool high_bandwidth + uint64_t version
        uint8_t high_bandwidth_byte = stream.ReadUint8();
        bool high_bandwidth = (high_bandwidth_byte != 0);
        uint64_t version = stream.ReadUint64();

        // BIP 152 only supports version 1 (version 2 is for segwit, not applicable to Dilithion)
        if (version != 1) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] Peer " << peer_id << " sent sendcmpct with unsupported version "
                          << version << " (expected 1)" << std::endl;
            return true;  // Ignore but don't disconnect
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Peer " << peer_id << " sent sendcmpct (high_bandwidth="
                      << (high_bandwidth ? "true" : "false") << ", version=" << version << ")" << std::endl;

        // Call handler to update peer preference
        if (on_sendcmpct) {
            on_sendcmpct(peer_id, high_bandwidth, version);
        }

        return true;
    } catch (const std::out_of_range& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: SENDCMPCT message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: SENDCMPCT message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

// BIP 152: cmpctblock message
bool CNetMessageProcessor::ProcessCmpctBlockMessage(int peer_id, CDataStream& stream) {
    try {
        CBlockHeaderAndShortTxIDs cmpctblock;

        // Deserialize header
        cmpctblock.header.nVersion = stream.ReadInt32();
        cmpctblock.header.hashPrevBlock = stream.ReadUint256();
        cmpctblock.header.hashMerkleRoot = stream.ReadUint256();
        cmpctblock.header.nTime = stream.ReadUint32();
        cmpctblock.header.nBits = stream.ReadUint32();
        cmpctblock.header.nNonce = stream.ReadUint32();

        // VDF extension fields (version >= 4)
        if (cmpctblock.header.IsVDFBlock()) {
            cmpctblock.header.vdfOutput = stream.ReadUint256();
            cmpctblock.header.vdfProofHash = stream.ReadUint256();
        }

        // Nonce for short ID calculation
        cmpctblock.nonce = stream.ReadUint64();
        // Note: Short ID keys are lazily initialized by GetShortID() when needed

        // Read prefilled transactions
        uint64_t prefilled_count = stream.ReadCompactSize();
        if (prefilled_count > 10000) {  // Sanity limit
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: CMPCTBLOCK with too many prefilled txs from peer "
                          << peer_id << std::endl;
            peer_manager.Misbehaving(peer_id, 100, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }

        cmpctblock.prefilledtxn.reserve(prefilled_count);
        for (uint64_t i = 0; i < prefilled_count; i++) {
            PrefilledTransaction ptx;
            // Core parity (blockencodings.h, PrefilledTransaction deserialization):
            // an index beyond 16 bits is malformed, never truncated.
            const uint64_t prefilled_index = stream.ReadCompactSize();
            if (prefilled_index >= NetProtocol::BIP152_INDEX_DOMAIN)
                throw std::runtime_error("indexes overflowed 16 bits");
            ptx.index = static_cast<uint16_t>(prefilled_index);

            // Deserialize transaction
            ptx.tx.nVersion = stream.ReadInt32();

            // Read inputs
            uint64_t vin_size = stream.ReadCompactSize();
            if (vin_size > 10000) {
                throw std::runtime_error("Too many tx inputs");
            }
            ptx.tx.vin.resize(vin_size);
            for (uint64_t j = 0; j < vin_size; j++) {
                ptx.tx.vin[j].prevout.hash = stream.ReadUint256();
                ptx.tx.vin[j].prevout.n = stream.ReadUint32();
                uint64_t script_size = stream.ReadCompactSize();
                if (script_size > MAX_SCRIPT_SIZE) throw std::runtime_error("Script too large");
                ptx.tx.vin[j].scriptSig.resize(script_size);
                if (script_size > 0) {
                    stream.read(ptx.tx.vin[j].scriptSig.data(), script_size);
                }
                ptx.tx.vin[j].nSequence = stream.ReadUint32();
            }

            // Read outputs
            uint64_t vout_size = stream.ReadCompactSize();
            if (vout_size > 10000) {
                throw std::runtime_error("Too many tx outputs");
            }
            ptx.tx.vout.resize(vout_size);
            for (uint64_t j = 0; j < vout_size; j++) {
                ptx.tx.vout[j].nValue = stream.ReadUint64();
                uint64_t script_size = stream.ReadCompactSize();
                if (script_size > MAX_SCRIPT_SIZE) throw std::runtime_error("Script too large");
                ptx.tx.vout[j].scriptPubKey.resize(script_size);
                if (script_size > 0) {
                    stream.read(ptx.tx.vout[j].scriptPubKey.data(), script_size);
                }
            }

            ptx.tx.nLockTime = stream.ReadUint32();
            cmpctblock.prefilledtxn.push_back(std::move(ptx));
        }

        // Read short IDs (6 bytes each)
        uint64_t shortid_count = stream.ReadCompactSize();
        if (shortid_count > 100000) {  // Sanity limit
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: CMPCTBLOCK with too many short IDs from peer "
                          << peer_id << std::endl;
            peer_manager.Misbehaving(peer_id, 100, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }

        // DECLARED DIVERGENCE FROM CORE (NETH-1 R2c). Every short id and prefilled tx
        // owns one index in the uint16 domain, so a compact block cannot describe more
        // than BIP152_INDEX_DOMAIN transactions. The domain is 65,536 (indexes 0..65535,
        // each cast to uint16 without wrap, blockencodings.cpp). Core's limit is ONE
        // LOWER: blockencodings.h:121-128 throws when BlockTxCount() > 65535, so Core
        // rejects a 65,536-tx cmpctblock where Dilithion accepts it (audit B-1; a
        // declared, safe divergence: no interop exists and the extra position is a
        // legal index). For getblocktxn the 65,536 count matches Core exactly (its
        // differential decoder admits indexes 0..65535). Core's WEIGHT limit keeps every valid block
        // under that domain; Dilithion bounds a block by BYTES (4 MiB), so a valid
        // block of small txs (60 B: about 69,904) can exceed it. The sender therefore
        // never builds such a cmpctblock (async_broadcaster.cpp falls back to HEADERS),
        // and an over-domain cmpctblock (an older sender) is NOT misbehaviour: no
        // score, no disconnect. It is handed to HandleCmpctBlock flagged
        // index_domain_exceeded, which runs the normal header pre-gate and then takes
        // the existing READ_STATUS_FAILED arm (full-block getdata, as Core does on a
        // failed reconstruction), before any mempool work. Wire order here is the
        // prefilled list, THEN shortid_count, THEN the short ids: the prefilled list
        // has already been deserialized (bounded by the message cap, the 10000 count
        // limit and the 16-bit index check) before the domain can be judged, so
        // nothing can be refused earlier. The short-id bytes are not parsed, but
        // their exact length is checked first (below), so only a structurally valid
        // message reaches the no-penalty path.
        if (shortid_count + prefilled_count > NetProtocol::BIP152_INDEX_DOMAIN) {
            // NETH-1 R2d: exact remaining length == shortid_count x 6, no trailing
            // bytes. Anything else is malformed and keeps the existing malformed
            // handling and score (truncated: out_of_range -> 20; trailing bytes:
            // runtime_error -> 10).
            const uint64_t need = shortid_count * 6;
            if (stream.remaining() < need)
                throw std::out_of_range("CMPCTBLOCK short ids truncated");
            if (stream.remaining() > need)
                throw std::runtime_error("CMPCTBLOCK trailing bytes");
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] CMPCTBLOCK exceeds the 16-bit index domain from peer "
                          << peer_id << " - falling back to the full block (no score)" << std::endl;
            cmpctblock.prefilledtxn.clear();
            cmpctblock.shorttxids.clear();
            cmpctblock.index_domain_exceeded = true;
            if (on_cmpctblock) {
                on_cmpctblock(peer_id, cmpctblock);
            }
            return true;
        }

        cmpctblock.shorttxids.reserve(shortid_count);
        for (uint64_t i = 0; i < shortid_count; i++) {
            // Short IDs are 6 bytes, stored as uint64_t with upper 2 bytes zeroed
            uint8_t shortid_bytes[6];
            stream.read(shortid_bytes, 6);
            uint64_t shortid = 0;
            for (int j = 0; j < 6; j++) {
                shortid |= (static_cast<uint64_t>(shortid_bytes[j]) << (j * 8));
            }
            cmpctblock.shorttxids.push_back(shortid);
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Received CMPCTBLOCK from peer " << peer_id
                      << " (hash=" << cmpctblock.header.GetHash().GetHex().substr(0, 16)
                      << "..., prefilled=" << cmpctblock.prefilledtxn.size()
                      << ", shorttxids=" << cmpctblock.shorttxids.size() << ")" << std::endl;

        // Call handler for block reconstruction
        if (on_cmpctblock) {
            on_cmpctblock(peer_id, cmpctblock);
        }

        return true;
    } catch (const std::out_of_range& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: CMPCTBLOCK message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: CMPCTBLOCK message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        // Score asymmetry (NETH-1 R2h): this cmpctblock parse failure, including a prefilled
        // index over the domain, scores 10; the getblocktxn malformed class scores 100. Both are
        // unreachable from an honest sender (the sender never emits either), so the difference
        // never costs an honest peer anything.
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

void CNetMessageProcessor::ReportGetDataUnserved(const uint256& hash) {
    std::lock_guard<std::mutex> lock(m_unserved_mutex);
    m_getdata_unserved.insert(hash);
}

std::set<uint256> CNetMessageProcessor::TakeGetDataUnserved() {
    std::lock_guard<std::mutex> lock(m_unserved_mutex);
    std::set<uint256> out;
    out.swap(m_getdata_unserved);
    return out;
}

bool PeerAdmittedForServing(int peer_id, const CConnman* connman) {
    // No connman (unit rigs): no reaper exists either, so the peer counts as live.
    return connman == nullptr || connman->IsNodeLive(peer_id);
}

bool CNetMessageProcessor::ServeBlockViaGetData(int peer_id, const uint256& hash) {
    // Same bytes a peer's one-item getdata would carry, through the same processing.
    std::vector<NetProtocol::CInv> inv;
    inv.push_back(NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, hash));
    CDataStream stream(SerializeInvMessage(inv));
    // NETH-1 R2j: from_getblocktxn, so an over-limit refusal is unscored on every fallback arm.
    return ProcessGetDataMessage(peer_id, stream, /*from_getblocktxn=*/true);
}

bool CNetMessageProcessor::AdmitBlockTxnServe(int peer_id) {
    // Same limiter as getdata (shared window). The charge is taken
    // BEFORE the read and is never refunded: it is what bounds the peer's block-database reads,
    // whether or not a given read succeeds. The caller checks IsBlockServedToPeer FIRST, so a
    // repeat is never charged here (it is charged once, by the getdata path it is routed to).
    // NETH-1 R2i: over the limit the request is REFUSED AND NOT SCORED. It is refused before any
    // read, so it costs us nothing, and Core does not rate-limit getblocktxn at all; an honest
    // peer that sent 50 getdata in the same window must not be penalized for a getblocktxn. The
    // bound on block-database reads is the refusal itself (at most MAX_GETDATA_PER_SECOND admitted
    // per sliding second). getdata's own over-limit scoring (2) is unchanged and pre-existing.
    return !ChargeGetDataRate(peer_id);
}

bool CNetMessageProcessor::IsBlockServedToPeer(int peer_id, const uint256& hash) {
    // The same per-peer served-block set getdata uses; written by getdata and by
    // RecordBlockTxnServed (after a blocktxn was queued).
    std::lock_guard<std::mutex> lock(cs_served_blocks);
    auto it = g_peer_served_blocks.find(peer_id);
    return it != g_peer_served_blocks.end() && it->second.count(hash) != 0;
}

void ReleaseServedStateIfPeerGone(int peer_id, const CConnman* connman) {
    // NETH-1 R2i, peer-lifetime window. Teardown (ThreadSocketHandler -> DisconnectNodes: node
    // detached from m_nodes under cs_vNodes FIRST, then DispatchPeerDisconnected ->
    // CPeerManager::OnPeerDisconnected -> CleanupPeerRateLimitState) runs on a different thread
    // from the message handler that runs the serving code, so a record can land AFTER teardown's
    // erase and re-create `g_peer_served_blocks[peer_id]` for a reaped peer (node ids are
    // monotonic, so nothing would ever clean it). This runs AFTER the record, outside
    // cs_served_blocks (cs_vNodes is above the rate-limit mutexes in the lock order, so it must
    // not be taken under it):
    //   - record before teardown's erase -> the erase removes it;
    //   - record after teardown's erase  -> the node was detached before that erase, so
    //     IsNodeLive is false here and we erase again (idempotent, takes only the rate-limit
    //     mutexes);
    //   - peer still live -> nothing to do;
    //   - peer marked fDisconnect but not yet reaped -> IsNodeLive is false for it (it reads
    //     !fDisconnect), so its state IS erased here. Harmless: the reaper erases it next anyway,
    //     and a disconnecting peer is no longer served.
    // Nothing is kept for a dead peer and no lock is held across the call.
    if (connman != nullptr && !connman->IsNodeLive(peer_id)) {
        CleanupPeerRateLimitState(peer_id);
    }
}

void CNetMessageProcessor::RecordBlockTxnServed(int peer_id, const uint256& hash, const CConnman* connman) {
    {
        // Same size cap and eviction as getdata.
        std::lock_guard<std::mutex> lock(cs_served_blocks);
        auto& served = g_peer_served_blocks[peer_id];
        served.insert(hash);
        if (served.size() > MAX_SERVED_BLOCKS_TRACK) {
            auto it = served.begin();
            size_t to_remove = served.size() - MAX_SERVED_BLOCKS_TRACK;
            for (size_t i = 0; i < to_remove; ++i) {
                it = served.erase(it);
            }
        }
    }
    ReleaseServedStateIfPeerGone(peer_id, connman);
}

// BIP 152: getblocktxn message
bool CNetMessageProcessor::ProcessGetBlockTxnMessage(int peer_id, CDataStream& stream) {
    BlockTransactionsRequest req;
    // The try covers PARSING ONLY (NETH-1 R2f): an exception thrown by the serving handler
    // is a local fault, never evidence against the requester, so it is not scored below.
    try {
        // Read block hash
        req.blockhash = stream.ReadUint256();

        // Read requested indices
        uint64_t index_count = stream.ReadCompactSize();

        // One score for the whole malformed-request class (NETH-1 R2f): a count over the
        // uint16 index domain, an index over the domain, and a repeated or descending index
        // are all unreachable from the honest sender (CreateGetBlockTxnMessage / GetMissingTxIndices
        // emit at most 65536 strictly ascending in-domain indexes), so each is deliberate. Core
        // scores none of them: its message loop catches a deserialize exception and only logs
        // (net_processing.cpp ProcessMessages), so any value here is a declared divergence;
        // 100 matches the serving handler's own out-of-range-index score (Core SendBlockTransactions
        // Misbehaving). A stream error keeps the ordinary parse-failure score (10), as for every message.
        auto refuse_malformed = [&](const char* why, MisbehaviorType type) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: GETBLOCKTXN " << why << " from peer " << peer_id << std::endl;
            peer_manager.Misbehaving(peer_id, GETBLOCKTXN_MALFORMED_SCORE, type);
            return false;
        };

        if (index_count > NetProtocol::GETBLOCKTXN_MAX_INDEXES) {  // uint16 index domain; same constant as the sender and the size row
            return refuse_malformed("with too many indices", MisbehaviorType::INVALID_MESSAGE_SIZE);
        }

        MaybeInjectGetDataFault(kGetDataFaultBlockTxnReserve);
        req.indexes.reserve(index_count);
        for (uint64_t i = 0; i < index_count; i++) {
            // Core parity (blockencodings.h, BlockTransactionsRequest / DifferenceFormatter):
            // an index beyond 16 bits is malformed ("indexes overflowed 16 bits"), never truncated.
            const uint64_t index = stream.ReadCompactSize();
            if (index >= NetProtocol::BIP152_INDEX_DOMAIN)
                return refuse_malformed("index overflowed 16 bits", MisbehaviorType::PARSE_FAILURE);
            // NETH-1 R2e: indexes must be strictly increasing. Core's differential
            // decoding (blockencodings.h DifferenceFormatter) makes every index
            // greater than the previous one by construction; this wire carries
            // absolute indexes, so the same invariant is checked here. The honest
            // sender (GetMissingTxIndices) emits ascending indexes, so nothing honest changes.
            if (i > 0 && index <= req.indexes.back())
                return refuse_malformed("indexes not strictly increasing", MisbehaviorType::PARSE_FAILURE);
            req.indexes.push_back(static_cast<uint16_t>(index));
        }
    } catch (const std::out_of_range& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETBLOCKTXN message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::bad_alloc&) {
        // NETH-1 R2k: our own allocation failed (index reserve); not evidence about the peer.
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETBLOCKTXN parse allocation failed for peer " << peer_id << std::endl;
        return false;
    } catch (const std::exception& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: GETBLOCKTXN message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[BIP152] Received GETBLOCKTXN from peer " << peer_id
                  << " (block=" << req.blockhash.GetHex().substr(0, 16)
                  << "..., " << req.indexes.size() << " txns requested)" << std::endl;

    // Call handler to serve requested transactions. A handler exception (database read,
    // allocation) is logged and the message dropped; the requester is not scored for it.
    // NETH-1 R2h: returning false does NOT disconnect an unscored peer: the caller
    // (CConnman::ProcessQueuedMessage) disconnects only when the peer's misbehavior score is
    // over the ban threshold, and no score is added here. A local fault therefore keeps an honest
    // peer; pinned by r2h_handler_exception_keeps_the_peer.
    if (on_getblocktxn) {
        try {
            on_getblocktxn(peer_id, req);
        } catch (const std::exception& e) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: GETBLOCKTXN handler failed for peer " << peer_id
                          << ": " << e.what() << std::endl;
            return false;
        }
    }

    return true;
}

// BIP 152: blocktxn message
bool CNetMessageProcessor::ProcessBlockTxnMessage(int peer_id, CDataStream& stream, const FrameStamp& stamp) {
    try {
        BlockTransactions resp;

        // Read block hash
        resp.blockhash = stream.ReadUint256();

        // Read transactions
        uint64_t tx_count = stream.ReadCompactSize();
        if (tx_count > 100000) {  // Sanity limit
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[P2P] ERROR: BLOCKTXN with too many transactions from peer "
                          << peer_id << std::endl;
            peer_manager.Misbehaving(peer_id, 100, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }

        resp.txn.reserve(tx_count);
        for (uint64_t i = 0; i < tx_count; i++) {
            CTransaction tx;
            tx.nVersion = stream.ReadInt32();

            // Read inputs
            uint64_t vin_size = stream.ReadCompactSize();
            if (vin_size > 10000) {
                throw std::runtime_error("Too many tx inputs");
            }
            tx.vin.resize(vin_size);
            for (uint64_t j = 0; j < vin_size; j++) {
                tx.vin[j].prevout.hash = stream.ReadUint256();
                tx.vin[j].prevout.n = stream.ReadUint32();
                uint64_t script_size = stream.ReadCompactSize();
                if (script_size > MAX_SCRIPT_SIZE) throw std::runtime_error("Script too large");
                tx.vin[j].scriptSig.resize(script_size);
                if (script_size > 0) {
                    stream.read(tx.vin[j].scriptSig.data(), script_size);
                }
                tx.vin[j].nSequence = stream.ReadUint32();
            }

            // Read outputs
            uint64_t vout_size = stream.ReadCompactSize();
            if (vout_size > 10000) {
                throw std::runtime_error("Too many tx outputs");
            }
            tx.vout.resize(vout_size);
            for (uint64_t j = 0; j < vout_size; j++) {
                tx.vout[j].nValue = stream.ReadUint64();
                uint64_t script_size = stream.ReadCompactSize();
                if (script_size > MAX_SCRIPT_SIZE) throw std::runtime_error("Script too large");
                tx.vout[j].scriptPubKey.resize(script_size);
                if (script_size > 0) {
                    stream.read(tx.vout[j].scriptPubKey.data(), script_size);
                }
            }

            tx.nLockTime = stream.ReadUint32();
            resp.txn.push_back(std::move(tx));
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[BIP152] Received BLOCKTXN from peer " << peer_id
                      << " (block=" << resp.blockhash.GetHex().substr(0, 16)
                      << "..., " << resp.txn.size() << " txns)" << std::endl;

        // Call handler to complete block reconstruction
        if (on_blocktxn) {
            on_blocktxn(peer_id, resp, stamp);
        }

        return true;
    } catch (const std::out_of_range& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: BLOCKTXN message truncated from peer " << peer_id << std::endl;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[P2P] ERROR: BLOCKTXN message parsing failed from peer " << peer_id
                      << ": " << e.what() << std::endl;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

// Create messages

#ifdef DILITHION_TEST_HOOKS
// TEST-ONLY (DILITHION_TEST_HOOKS, compiled into test_dilithion's net object
// only; `make check-no-test-hooks` proves the node binary has no such symbol):
// make OS entropy unavailable, both GetStrongRandBytes (treated as failed) and
// std::random_device (throws), so the fallback's policy can be driven.
static std::atomic<bool> g_test_nonce_entropy_failure{false};
// Count of calls that entered the fallback path (the OS path did not return).
// A positive control: with the hook OFF it must not move.
static std::atomic<uint64_t> g_test_nonce_fallback_entries{0};
void SetTestVersionNonceEntropyFailure(bool fail)
{
    g_test_nonce_entropy_failure.store(fail, std::memory_order_relaxed);
}
uint64_t TestOnlyVersionNonceFallbackEntries()
{
    return g_test_nonce_fallback_entries.load(std::memory_order_relaxed);
}
#endif

// splitmix64 finalizer step (Steele/Lea/Flood): a bijection on uint64_t, no
// allocation, cannot throw.
static inline uint64_t SplitMix64Mix(uint64_t x) noexcept
{
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

uint64_t GenerateVersionNonce() noexcept {
    // Called concurrently (connect, feeler, both nodes' on_version handlers).
    // The previous function-static std::mt19937_64 was shared by all of them
    // with no lock: a data race on the engine state (TSan, lane M), which can
    // hand two threads the same nonce and so weaken self-connection detection.
    // OS entropy per call (Core's GetRand) shares nothing.
    uint64_t nonce = 0;
    bool os_ok = false;
#ifdef DILITHION_TEST_HOOKS
    if (!g_test_nonce_entropy_failure.load(std::memory_order_relaxed))
#endif
    {
        os_ok = GetStrongRandBytes(reinterpret_cast<uint8_t*>(&nonce), sizeof(nonce));
    }
    if (os_ok) {
        return nonce;
    }
#ifdef DILITHION_TEST_HOOKS
    g_test_nonce_fallback_entries.fetch_add(1, std::memory_order_relaxed);
#endif
    // OS entropy unavailable. Policy: a VERSION nonce only has to differ from
    // the nonces this node and its peers draw (self-connection detection), so
    // degrade rather than throw out of GenerateVersionNonce into the connect
    // path. std::random_device may itself throw when the OS source is gone:
    // catch it and fall back to the clock, the thread id and a process-wide
    // counter alone. The four words are folded through a chain of splitmix64
    // finalizers: no allocation, no shared engine, nothing that can throw.
    //
    // What holds, exactly: with rd_bits, t and tid fixed, n -> nonce is a
    // bijection (each mix is a bijection and n enters innermost, XORed with
    // fixed values), so two calls on one thread within one clock tick are
    // GUARANTEED distinct (n is unique per call). Distinctness across threads
    // or processes is probabilistic, about 2^-64 per pair, the same contract
    // as Core's random 64-bit nonce. The result is only as unpredictable as
    // its inputs; self-connection detection needs distinct values, not secrecy.
    static std::atomic<uint64_t> s_fallback_calls{0};
    uint64_t rd_bits = 0;
    try {
#ifdef DILITHION_TEST_HOOKS
        if (g_test_nonce_entropy_failure.load(std::memory_order_relaxed)) {
            throw std::runtime_error("test: forced random_device failure");
        }
#endif
        std::random_device rd;
        rd_bits = (static_cast<uint64_t>(rd()) << 32) ^ rd();
    } catch (...) {
        rd_bits = 0;
    }
    const uint64_t t = static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const uint64_t tid = static_cast<uint64_t>(
        std::hash<std::thread::id>{}(std::this_thread::get_id()));
    const uint64_t n = s_fallback_calls.fetch_add(1, std::memory_order_relaxed);
    return SplitMix64Mix(rd_bits ^ SplitMix64Mix(t ^ SplitMix64Mix(tid ^ SplitMix64Mix(n))));
}

CNetMessage CNetMessageProcessor::CreateVersionMessage(const NetProtocol::CAddress& addr_recv, const NetProtocol::CAddress& addr_from) {
    // BUG #50 FIX: Get actual blockchain height for VERSION message
    // This allows remote peers to determine if they need to sync from us
    extern CChainState g_chainstate;
    int32_t blockchain_height = g_chainstate.GetHeight();

    // Initialize message with actual blockchain height (Bitcoin Core pattern)
    NetProtocol::CVersionMessage msg(blockchain_height);

    // Populate address fields (Bitcoin Core standard)
    msg.addr_recv = addr_recv;  // Peer's address (where we're sending to)
    msg.addr_from = addr_from;  // Our address (what we believe our external IP to be)

    // Advertise our service flags (Bitcoin Core pattern)
    msg.services = NetFeatures::GetOurServices();

    // Generate random nonce to prevent self-connections (Bitcoin Core standard:
    // GetRand(UINT64_MAX), fresh OS entropy per call, no shared state).
    msg.nonce = GenerateVersionNonce();

    // v1.4.2+: Include our genesis hash to prevent cross-chain connections
    msg.genesis_hash = Genesis::GetGenesisHash();

    std::vector<uint8_t> payload = SerializeVersionMessage(msg);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + payload.size();

    return CNetMessage("version", payload);
}

CNetMessage CNetMessageProcessor::CreateVerackMessage() {
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24;

    return CNetMessage("verack", {});
}

CNetMessage CNetMessageProcessor::CreatePingMessage(uint64_t nonce) {
    std::vector<uint8_t> payload = SerializePingPong(nonce);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + payload.size();

    return CNetMessage("ping", payload);
}

CNetMessage CNetMessageProcessor::CreatePongMessage(uint64_t nonce) {
    std::vector<uint8_t> payload = SerializePingPong(nonce);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + payload.size();

    return CNetMessage("pong", payload);
}

CNetMessage CNetMessageProcessor::CreateGetAddrMessage() {
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24;

    return CNetMessage("getaddr", {});
}

CNetMessage CNetMessageProcessor::CreateAddrMessage(
    const std::vector<NetProtocol::CAddress>& addrs)
{
    std::vector<uint8_t> payload = SerializeAddrMessage(addrs);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + payload.size();

    return CNetMessage("addr", payload);
}

CNetMessage CNetMessageProcessor::CreateInvMessage(
    const std::vector<NetProtocol::CInv>& inv)
{
    std::vector<uint8_t> payload = SerializeInvMessage(inv);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + payload.size();

    return CNetMessage("inv", payload);
}

CNetMessage CNetMessageProcessor::CreateGetDataMessage(
    const std::vector<NetProtocol::CInv>& inv)
{
    std::vector<uint8_t> payload = SerializeInvMessage(inv);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + payload.size();

    return CNetMessage("getdata", payload);
}

CNetMessage CNetMessageProcessor::CreateBlockMessage(const CBlock& block) {
    CDataStream stream;

    stream.WriteInt32(block.nVersion);
    stream.WriteUint256(block.hashPrevBlock);
    stream.WriteUint256(block.hashMerkleRoot);
    stream.WriteUint32(block.nTime);
    stream.WriteUint32(block.nBits);
    stream.WriteUint32(block.nNonce);

    // VDF extension fields (version >= 4)
    if (block.IsVDFBlock()) {
        stream.WriteUint256(block.vdfOutput);
        stream.WriteUint256(block.vdfProofHash);
    }

    // Serialize transaction data
    stream.WriteCompactSize(block.vtx.size());
    if (!block.vtx.empty()) {
        stream.write(block.vtx.data(), block.vtx.size());
    }

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();

    return CNetMessage("block", stream.GetData());
}

CNetMessage CNetMessageProcessor::CreateTxMessage(const CTransaction& tx) {
    CDataStream stream;

    // Serialize version
    stream.WriteInt32(tx.nVersion);

    // Serialize inputs
    stream.WriteCompactSize(tx.vin.size());
    for (const CTxIn& txin : tx.vin) {
        stream.WriteUint256(txin.prevout.hash);
        stream.WriteUint32(txin.prevout.n);

        stream.WriteCompactSize(txin.scriptSig.size());
        if (!txin.scriptSig.empty()) {
            stream.write(txin.scriptSig.data(), txin.scriptSig.size());
        }

        stream.WriteUint32(txin.nSequence);
    }

    // Serialize outputs
    stream.WriteCompactSize(tx.vout.size());
    for (const CTxOut& txout : tx.vout) {
        stream.WriteUint64(txout.nValue);

        stream.WriteCompactSize(txout.scriptPubKey.size());
        if (!txout.scriptPubKey.empty()) {
            stream.write(txout.scriptPubKey.data(), txout.scriptPubKey.size());
        }
    }

    // Serialize locktime
    stream.WriteUint32(tx.nLockTime);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();

    return CNetMessage("tx", stream.GetData());
}

CNetMessage CNetMessageProcessor::CreateGetHeadersMessage(const NetProtocol::CGetHeadersMessage& msg) {
    CDataStream stream;

    // Serialize locator size and hashes
    stream.WriteCompactSize(msg.locator.size());
    for (const uint256& hash : msg.locator) {
        stream.WriteUint256(hash);
    }

    // Serialize stop hash
    stream.WriteUint256(msg.hashStop);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();

    return CNetMessage("getheaders", stream.GetData());
}

CNetMessage CNetMessageProcessor::CreateHeadersMessage(const std::vector<CBlockHeader>& headers) {
    CDataStream stream;

    // Serialize header count
    stream.WriteCompactSize(headers.size());

    // Serialize each header
    for (const CBlockHeader& header : headers) {
        stream.WriteInt32(header.nVersion);
        stream.WriteUint256(header.hashPrevBlock);
        stream.WriteUint256(header.hashMerkleRoot);
        stream.WriteUint32(header.nTime);
        stream.WriteUint32(header.nBits);
        stream.WriteUint32(header.nNonce);

        // VDF extension fields (version >= 4)
        if (header.IsVDFBlock()) {
            stream.WriteUint256(header.vdfOutput);
            stream.WriteUint256(header.vdfProofHash);
        }

        // Transaction count (always 0 for headers message)
        stream.WriteCompactSize(0);
    }

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();

    return CNetMessage("headers", stream.GetData());
}

// BIP 130: sendheaders message (empty payload - just a signal)
CNetMessage CNetMessageProcessor::CreateSendHeadersMessage() {
    // sendheaders has no payload - it's just a signal that we prefer HEADERS over INV

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24;  // Just the header, no payload

    return CNetMessage("sendheaders", std::vector<uint8_t>());
}

// BIP 152: sendcmpct message
CNetMessage CNetMessageProcessor::CreateSendCmpctMessage(bool high_bandwidth, uint64_t version) {
    CDataStream stream;

    // Payload: bool (1 byte) + uint64_t version (8 bytes)
    stream.WriteUint8(high_bandwidth ? 1 : 0);
    stream.WriteUint64(version);

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();

    return CNetMessage("sendcmpct", stream.GetData());
}

// BIP 152: cmpctblock message
CNetMessage CNetMessageProcessor::CreateCmpctBlockMessage(const CBlockHeaderAndShortTxIDs& cmpctblock) {
    CDataStream stream;

    // Serialize header
    stream.WriteInt32(cmpctblock.header.nVersion);
    stream.WriteUint256(cmpctblock.header.hashPrevBlock);
    stream.WriteUint256(cmpctblock.header.hashMerkleRoot);
    stream.WriteUint32(cmpctblock.header.nTime);
    stream.WriteUint32(cmpctblock.header.nBits);
    stream.WriteUint32(cmpctblock.header.nNonce);

    // VDF extension fields (version >= 4)
    if (cmpctblock.header.IsVDFBlock()) {
        stream.WriteUint256(cmpctblock.header.vdfOutput);
        stream.WriteUint256(cmpctblock.header.vdfProofHash);
    }

    // Nonce for short ID calculation
    stream.WriteUint64(cmpctblock.nonce);

    // Prefilled transactions
    stream.WriteCompactSize(cmpctblock.prefilledtxn.size());
    for (const auto& ptx : cmpctblock.prefilledtxn) {
        stream.WriteCompactSize(ptx.index);

        // Serialize transaction
        stream.WriteInt32(ptx.tx.nVersion);

        // Inputs
        stream.WriteCompactSize(ptx.tx.vin.size());
        for (const auto& txin : ptx.tx.vin) {
            stream.WriteUint256(txin.prevout.hash);
            stream.WriteUint32(txin.prevout.n);
            stream.WriteCompactSize(txin.scriptSig.size());
            if (!txin.scriptSig.empty()) {
                stream.write(txin.scriptSig.data(), txin.scriptSig.size());
            }
            stream.WriteUint32(txin.nSequence);
        }

        // Outputs
        stream.WriteCompactSize(ptx.tx.vout.size());
        for (const auto& txout : ptx.tx.vout) {
            stream.WriteUint64(txout.nValue);
            stream.WriteCompactSize(txout.scriptPubKey.size());
            if (!txout.scriptPubKey.empty()) {
                stream.write(txout.scriptPubKey.data(), txout.scriptPubKey.size());
            }
        }

        stream.WriteUint32(ptx.tx.nLockTime);
    }

    // Short IDs (6 bytes each)
    stream.WriteCompactSize(cmpctblock.shorttxids.size());
    for (uint64_t shortid : cmpctblock.shorttxids) {
        // Write lower 6 bytes of the short ID
        for (int i = 0; i < 6; i++) {
            stream.WriteUint8((shortid >> (i * 8)) & 0xFF);
        }
    }

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();

    return CNetMessage("cmpctblock", stream.GetData());
}

// BIP 152: getblocktxn message
CNetMessage CNetMessageProcessor::CreateGetBlockTxnMessage(const BlockTransactionsRequest& req) {
    CDataStream stream;

    // Block hash
    stream.WriteUint256(req.blockhash);

    // Indices (field name is 'indexes' per BIP 152)
    stream.WriteCompactSize(req.indexes.size());
    for (uint16_t idx : req.indexes) {
        stream.WriteCompactSize(idx);
    }

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();

    return CNetMessage("getblocktxn", stream.GetData());
}

// BIP 152: blocktxn message
CNetMessage CNetMessageProcessor::CreateBlockTxnMessage(const BlockTransactions& resp) {
    CDataStream stream;

    // Block hash
    stream.WriteUint256(resp.blockhash);

    // Transactions
    stream.WriteCompactSize(resp.txn.size());
    for (const auto& tx : resp.txn) {
        stream.WriteInt32(tx.nVersion);

        // Inputs
        stream.WriteCompactSize(tx.vin.size());
        for (const auto& txin : tx.vin) {
            stream.WriteUint256(txin.prevout.hash);
            stream.WriteUint32(txin.prevout.n);
            stream.WriteCompactSize(txin.scriptSig.size());
            if (!txin.scriptSig.empty()) {
                stream.write(txin.scriptSig.data(), txin.scriptSig.size());
            }
            stream.WriteUint32(txin.nSequence);
        }

        // Outputs
        stream.WriteCompactSize(tx.vout.size());
        for (const auto& txout : tx.vout) {
            stream.WriteUint64(txout.nValue);
            stream.WriteCompactSize(txout.scriptPubKey.size());
            if (!txout.scriptPubKey.empty()) {
                stream.write(txout.scriptPubKey.data(), txout.scriptPubKey.size());
            }
        }

        stream.WriteUint32(tx.nLockTime);
    }

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();

    return CNetMessage("blocktxn", stream.GetData());
}

// ============================================================
// Digital DNA P2P Protocol Implementation
// ============================================================

// DNA rate limit constants
static const int64_t DNA_PING_COOLDOWN_SEC = 10;    // 1 dnalping per peer per 10s
static const int64_t DNA_TSYNC_COOLDOWN_SEC = 30;   // 1 dnatsync per peer per 30s
static const int64_t DNA_BWTEST_COOLDOWN_SEC = 600;  // 1 dnabwtest per peer per 10min
static const int DNA_BWTEST_GLOBAL_MAX = 3;           // Max 3 concurrent BW tests globally
static const int64_t DNA_IDENT_COOLDOWN_SEC = 10;    // 1 dnaireq per peer per 10s
static const int64_t DNA_NONCE_TIMEOUT_SEC = 60;      // Nonces expire after 60s

void CNetMessageProcessor::RegisterDNANonce(uint64_t nonce, int peer_id, uint64_t send_timestamp_us) {
    std::lock_guard<std::mutex> lock(cs_dna_nonces);
    int64_t now = GetTime();
    dna_pending_nonces_[nonce] = {peer_id, now, send_timestamp_us};
}

bool CNetMessageProcessor::ValidateDNANonce(uint64_t nonce, int peer_id) {
    std::lock_guard<std::mutex> lock(cs_dna_nonces);
    auto it = dna_pending_nonces_.find(nonce);
    if (it == dna_pending_nonces_.end()) return false;
    if (it->second.peer_id != peer_id) return false;
    int64_t now = GetTime();
    if (now - it->second.send_time_sec > DNA_NONCE_TIMEOUT_SEC) {
        dna_pending_nonces_.erase(it);
        return false;
    }
    dna_pending_nonces_.erase(it);
    return true;
}

uint64_t CNetMessageProcessor::GetDNANonceSendTimestamp(uint64_t nonce) const {
    std::lock_guard<std::mutex> lock(cs_dna_nonces);
    auto it = dna_pending_nonces_.find(nonce);
    if (it == dna_pending_nonces_.end()) return 0;
    return it->second.send_timestamp_us;
}

void CNetMessageProcessor::CleanupDNANonces() {
    std::lock_guard<std::mutex> lock(cs_dna_nonces);
    int64_t now = GetTime();
    for (auto it = dna_pending_nonces_.begin(); it != dna_pending_nonces_.end();) {
        if (now - it->second.send_time_sec > DNA_NONCE_TIMEOUT_SEC) {
            it = dna_pending_nonces_.erase(it);
        } else {
            ++it;
        }
    }
}

// FIX (residual leak): erase every entry keyed on `peer_id` in the
// eight per-peer maps that are private members of this class. Each map is
// erased under the SAME mutex its own read/write sites already use (see the
// declarations at net.h ~161-183), so this adds no new lock and changes no
// lock order versus the existing per-message code paths. Called once, from
// CPeerManager::OnPeerDisconnected, at the one point every disconnect path
// (CConnman::DisconnectNodes and CPeerManager::EvictPeersIfNeeded's orphan
// fallback) already funnels through.
void CNetMessageProcessor::CleanupPeerState(int peer_id) {
    {
        std::lock_guard<std::mutex> lock(cs_inv_rate_limit);
        peer_inv_timestamps.erase(peer_id);
    }
    {
        std::lock_guard<std::mutex> lock(cs_addr_rate_limit);
        peer_addr_timestamps.erase(peer_id);
    }
    {
        std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
        peer_dna_ping_timestamps.erase(peer_id);
        peer_dna_tsync_timestamps.erase(peer_id);
        peer_dna_bwtest_timestamps.erase(peer_id);
        peer_dna_ident_timestamps.erase(peer_id);
        // A-13: peer_dna_verify_timestamps / peer_dna_attest_timestamps used to be
        // read/written with NO lock at all (ProcessDNAVerifyChallengeMessage /
        // ProcessDNAVerifyAttestMessage, below) — erasing them here under
        // cs_dna_rate_limit would race with those unlocked accesses on another
        // thread. Both handlers now take cs_dna_rate_limit too (see their diffs),
        // so this erase is safe under the same invariant as the other four maps.
        peer_dna_verify_timestamps.erase(peer_id);
        peer_dna_attest_timestamps.erase(peer_id);
    }
    {
        // dna_pending_nonces_ is keyed by nonce, not peer_id, so a peer's entries
        // must be found by scanning DNANonceInfo::peer_id. Nonces already expire
        // after DNA_NONCE_TIMEOUT_SEC (60s) via CleanupDNANonces(), but that is a
        // periodic sweep, not a disconnect-time guarantee — a peer that sends a
        // ping/time-sync/bw-test request and disconnects before the sweep runs
        // leaves its nonce(s) live for up to 60s per entry, same unbounded-growth
        // shape as the timestamp maps on a fast-churning seed.
        std::lock_guard<std::mutex> lock(cs_dna_nonces);
        for (auto it = dna_pending_nonces_.begin(); it != dna_pending_nonces_.end();) {
            if (it->second.peer_id == peer_id) {
                it = dna_pending_nonces_.erase(it);
            } else {
                ++it;
            }
        }
    }
    {
        // P2P-13 FIX: last_mempool_response used to be a function-local static
        // inside ProcessMempoolMessage, never pruned on disconnect (or at all) —
        // now a member erased at the same chokepoint as its siblings above.
        std::lock_guard<std::mutex> lock(cs_mempool_rate_limit);
        last_mempool_response.erase(peer_id);
    }
}

// A-13 test-only seam: see the declaration in net.h.
CNetMessageProcessor::PeerStateMapSizes CNetMessageProcessor::GetPeerStateMapSizesForTest() const {
    PeerStateMapSizes sizes;
    {
        std::lock_guard<std::mutex> lock(cs_inv_rate_limit);
        sizes.inv_timestamps = peer_inv_timestamps.size();
    }
    {
        std::lock_guard<std::mutex> lock(cs_addr_rate_limit);
        sizes.addr_timestamps = peer_addr_timestamps.size();
    }
    {
        std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
        sizes.dna_ping_timestamps = peer_dna_ping_timestamps.size();
        sizes.dna_tsync_timestamps = peer_dna_tsync_timestamps.size();
        sizes.dna_bwtest_timestamps = peer_dna_bwtest_timestamps.size();
        sizes.dna_ident_timestamps = peer_dna_ident_timestamps.size();
        sizes.dna_verify_timestamps = peer_dna_verify_timestamps.size();
        sizes.dna_attest_timestamps = peer_dna_attest_timestamps.size();
    }
    {
        std::lock_guard<std::mutex> lock(cs_dna_nonces);
        sizes.dna_pending_nonces = dna_pending_nonces_.size();
    }
    {
        std::lock_guard<std::mutex> lock(cs_mempool_rate_limit);
        sizes.mempool_response_timestamps = last_mempool_response.size();
    }
    return sizes;
}

// A-13 test-only seam: populate exactly one entry for `peer_id` in every map
// CleanupPeerState is responsible for, so a churn test can prove each map
// grows then shrinks without needing to construct valid wire bytes for eight
// different P2P message types (ADDR/INV/four DNA-timestamp messages/two
// DNA-verify messages) just to reach the private map insert.
void CNetMessageProcessor::SeedPeerStateForTest(int peer_id) {
    const int64_t now = GetTime();
    {
        std::lock_guard<std::mutex> lock(cs_inv_rate_limit);
        peer_inv_timestamps[peer_id].push_back(now);
    }
    {
        std::lock_guard<std::mutex> lock(cs_addr_rate_limit);
        peer_addr_timestamps[peer_id].push_back(now);
    }
    {
        std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
        peer_dna_ping_timestamps[peer_id] = now;
        peer_dna_tsync_timestamps[peer_id] = now;
        peer_dna_bwtest_timestamps[peer_id] = now;
        peer_dna_ident_timestamps[peer_id] = now;
        peer_dna_verify_timestamps[peer_id] = now;
        peer_dna_attest_timestamps[peer_id] = now;
    }
    // Offset well clear of any nonce a real handshake could have issued in the
    // same test process, and unique per peer_id so 500 synthetic peers never
    // collide with each other.
    RegisterDNANonce(1000000000ULL + static_cast<uint64_t>(peer_id), peer_id, 0);
    {
        std::lock_guard<std::mutex> lock(cs_mempool_rate_limit);
        last_mempool_response[peer_id] = std::chrono::steady_clock::now();
    }
}

bool CNetMessageProcessor::ProcessDNALatencyPingMessage(int peer_id, CDataStream& stream) {
    try {
        // Rate limit: 1 per peer per 10s
        // A-13: decide under cs_dna_rate_limit, penalize AFTER releasing it — same
        // {rate-limit-mutex, cs_peers} AB-BA hazard as ProcessAddrMessage/
        // ProcessInvMessage (A-13's CleanupPeerState now takes cs_dna_rate_limit
        // from a path that can run while cs_peers is already held).
        bool ping_rate_breached = false;
        {
            std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
            int64_t now = GetTime();
            auto& last = peer_dna_ping_timestamps[peer_id];
            if (now - last < DNA_PING_COOLDOWN_SEC) {
                ping_rate_breached = true;
            } else {
                last = now;
            }
        }
        if (ping_rate_breached) {
            peer_manager.Misbehaving(peer_id, 5, MisbehaviorType::PING_RATE_EXCEEDED);
            return false;
        }

        uint64_t nonce = stream.ReadUint64();
        on_dna_latency_ping(peer_id, nonce);
        return true;
    } catch (const std::out_of_range&) {
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessDNALatencyPongMessage(int peer_id, CDataStream& stream) {
    try {
        uint64_t nonce = stream.ReadUint64();

        // Pong must match a pending nonce we sent
        if (!ValidateDNANonce(nonce, peer_id)) {
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::INVALID_HANDSHAKE);
            return false;
        }

        // Get receive timestamp for RTT calculation
        auto now_us = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        on_dna_latency_pong(peer_id, nonce, static_cast<uint64_t>(now_us));
        return true;
    } catch (const std::out_of_range&) {
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessDNATimeSyncMessage(int peer_id, CDataStream& stream) {
    try {
        uint64_t sender_ts_us = stream.ReadUint64();
        uint64_t sender_wall_ms = stream.ReadUint64();
        uint64_t nonce = stream.ReadUint64();
        uint8_t is_response_byte = 0;
        stream.read(&is_response_byte, 1);
        bool is_response = (is_response_byte != 0);

        uint64_t local_send_ts_us = 0;
        if (is_response) {
            // Retrieve stored send timestamp BEFORE validation erases the nonce
            local_send_ts_us = GetDNANonceSendTimestamp(nonce);
            // Response: must match a pending nonce
            if (!ValidateDNANonce(nonce, peer_id)) {
                peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::INVALID_HANDSHAKE);
                return false;
            }
        } else {
            // Request: rate limit. A-13: decide under cs_dna_rate_limit, penalize
            // after releasing it (same AB-BA hazard as the other rate limiters —
            // see ProcessAddrMessage).
            bool tsync_rate_breached = false;
            {
                std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
                int64_t now = GetTime();
                auto& last = peer_dna_tsync_timestamps[peer_id];
                if (now - last < DNA_TSYNC_COOLDOWN_SEC) {
                    tsync_rate_breached = true;
                } else {
                    last = now;
                }
            }
            if (tsync_rate_breached) {
                peer_manager.Misbehaving(peer_id, 5, MisbehaviorType::PING_RATE_EXCEEDED);
                return false;
            }
        }

        on_dna_time_sync(peer_id, sender_ts_us, sender_wall_ms, nonce, is_response, local_send_ts_us);
        return true;
    } catch (const std::out_of_range&) {
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessDNABWTestMessage(int peer_id, CDataStream& stream) {
    bool counter_incremented = false;
    try {
        uint64_t nonce = stream.ReadUint64();
        uint32_t payload_size = stream.ReadUint32();
        uint64_t send_wall_ms = stream.ReadUint64();  // Sender's wall clock at send time

        // Validate: claimed payload_size must match actual remaining bytes
        size_t actual_remaining = stream.remaining();
        if (actual_remaining != payload_size) {
            peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }

        // Rate limit: 1 per peer per 10min, max 3 global. A-13: decide under
        // cs_dna_rate_limit, penalize after releasing it (same AB-BA hazard as
        // the other rate limiters — see ProcessAddrMessage). The global-max
        // "silently drop" branch is not misbehavior, so it can still return
        // straight out of the lock scope.
        bool bwtest_rate_breached = false;
        {
            std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
            int64_t now = GetTime();
            auto& last = peer_dna_bwtest_timestamps[peer_id];
            if (now - last < DNA_BWTEST_COOLDOWN_SEC) {
                bwtest_rate_breached = true;
            } else if (dna_bwtest_global_count_.load() >= DNA_BWTEST_GLOBAL_MAX) {
                // Too many concurrent tests, silently drop
                return true;
            } else {
                last = now;
                dna_bwtest_global_count_++;
                counter_incremented = true;
            }
        }
        if (bwtest_rate_breached) {
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PING_RATE_EXCEEDED);
            return false;
        }

        on_dna_bw_test(peer_id, payload_size, nonce, send_wall_ms);
        dna_bwtest_global_count_--;
        return true;
    } catch (const std::out_of_range&) {
        if (counter_incremented) dna_bwtest_global_count_--;
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        if (counter_incremented) dna_bwtest_global_count_--;
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessDNABWResultMessage(int peer_id, CDataStream& stream) {
    try {
        uint64_t nonce = stream.ReadUint64();

        // Must match a pending nonce
        if (!ValidateDNANonce(nonce, peer_id)) {
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::INVALID_HANDSHAKE);
            return false;
        }

        uint64_t upload_bits = stream.ReadUint64();
        uint64_t download_bits = stream.ReadUint64();
        double upload_mbps, download_mbps;
        std::memcpy(&upload_mbps, &upload_bits, 8);
        std::memcpy(&download_mbps, &download_bits, 8);

        // Sanity check values
        if (upload_mbps < 0.0 || upload_mbps > 100000.0 ||
            download_mbps < 0.0 || download_mbps > 100000.0) {
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
            return false;
        }

        on_dna_bw_result(peer_id, nonce, upload_mbps, download_mbps);
        return true;
    } catch (const std::out_of_range&) {
        peer_manager.Misbehaving(peer_id, 20, MisbehaviorType::TRUNCATED_MESSAGE);
        return false;
    } catch (const std::exception& e) {
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

// DNA message creation

CNetMessage CNetMessageProcessor::CreateDNALatencyPingMessage(uint64_t nonce) {
    CDataStream stream;
    stream.WriteUint64(nonce);
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();
    return CNetMessage("dnalping", stream.GetData());
}

CNetMessage CNetMessageProcessor::CreateDNALatencyPongMessage(uint64_t nonce) {
    CDataStream stream;
    stream.WriteUint64(nonce);
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();
    return CNetMessage("dnalpong", stream.GetData());
}

CNetMessage CNetMessageProcessor::CreateDNATimeSyncMessage(uint64_t sender_ts_us,
    uint64_t sender_wall_ms, uint64_t nonce, bool is_response)
{
    CDataStream stream;
    stream.WriteUint64(sender_ts_us);
    stream.WriteUint64(sender_wall_ms);
    stream.WriteUint64(nonce);
    uint8_t resp_byte = is_response ? 1 : 0;
    stream.write(&resp_byte, 1);
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();
    return CNetMessage("dnatsync", stream.GetData());
}

CNetMessage CNetMessageProcessor::CreateDNABWTestMessage(uint64_t nonce, uint32_t payload_size) {
    CDataStream stream;
    stream.WriteUint64(nonce);
    stream.WriteUint32(payload_size);
    // Send wall clock timestamp for bandwidth elapsed calculation
    auto send_wall_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    stream.WriteUint64(send_wall_ms);
    // Append random payload
    std::vector<uint8_t> payload(payload_size);
    std::mt19937 rng(static_cast<uint32_t>(nonce & 0xFFFFFFFF));
    for (auto& b : payload) b = static_cast<uint8_t>(rng() & 0xFF);
    stream.write(payload.data(), payload.size());
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();
    return CNetMessage("dnabwtest", stream.GetData());
}

CNetMessage CNetMessageProcessor::CreateDNABWResultMessage(uint64_t nonce,
    double upload_mbps, double download_mbps)
{
    CDataStream stream;
    stream.WriteUint64(nonce);
    uint64_t upload_bits, download_bits;
    std::memcpy(&upload_bits, &upload_mbps, 8);
    std::memcpy(&download_bits, &download_mbps, 8);
    stream.WriteUint64(upload_bits);
    stream.WriteUint64(download_bits);
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();
    return CNetMessage("dnabwres", stream.GetData());
}

// ---------------------------------------------------------------------------
// DNA Identity Request/Response (Phase 3b)
// ---------------------------------------------------------------------------

bool CNetMessageProcessor::ProcessDNAIdentReqMessage(int peer_id, CDataStream& stream) {
    try {
        if (stream.size() < 20) {
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::TRUNCATED_MESSAGE);
            return false;
        }

        // Rate limit: 1 per peer per 10s (silently drop excess — no misbehavior penalty)
        {
            std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
            auto now = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            auto& last = peer_dna_ident_timestamps[peer_id];
            if (now - last < DNA_IDENT_COOLDOWN_SEC) {
                return true;  // Silently accept — rate-limited DNA requests are not misbehavior
            }
            last = now;
        }

        std::array<uint8_t, 20> mik{};
        stream.read(mik.data(), 20);

        if (on_dna_ident_req) {
            on_dna_ident_req(peer_id, mik);
        }
        return true;
    } catch (...) {
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

bool CNetMessageProcessor::ProcessDNAIdentResMessage(int peer_id, CDataStream& stream) {
    try {
        if (stream.remaining() < 21) {
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::TRUNCATED_MESSAGE);
            return false;
        }

        std::array<uint8_t, 20> mik{};
        stream.read(mik.data(), 20);

        uint8_t found = stream.ReadUint8();

        std::vector<uint8_t> dna_data;
        if (found == 0x01 && stream.remaining() >= 2) {
            uint16_t data_len = stream.ReadUint16();
            if (data_len > 4096 || stream.remaining() < data_len) {
                peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::INVALID_MESSAGE_SIZE);
                return false;
            }
            dna_data.resize(data_len);
            stream.read(dna_data.data(), data_len);
        }

        // Phase 1.5: parse optional SMP1 trailer. The trailer starts at the
        // byte immediately after dna_data (or after the `found` byte if
        // found==0). Trailer parse MUST NOT inspect bytes inside dna_data —
        // the offset rule prevents dual-interpretation of DNA bytes. Use
        // `remaining()` not `size()`: `size()` is the buffer total, which
        // includes already-read bytes; `remaining()` is the unread tail.
        std::vector<uint8_t> trailer_bytes;
        size_t tail = stream.remaining();
        if (tail > 0) {
            trailer_bytes.resize(tail);
            stream.read(trailer_bytes.data(), tail);
        }

        digital_dna::SampleEnvelope envelope;
        auto parse_result = digital_dna::SampleEnvelope::TryParse(trailer_bytes, envelope);

        // found=0 + SMP1 trailer is spec-violating (a sig without data is
        // meaningless) — reject with misbehaviour.
        if (parse_result == digital_dna::SampleEnvelope::ParseResult::SIGNED &&
            found != 0x01) {
            std::cout << "[DNA] Malformed SMP1 trailer from peer " << peer_id
                      << " (signed trailer with found=0)" << std::endl;
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }
        // MALFORMED SMP1 trailer — attacker or buggy sender. Penalise.
        // The "[DNA] Malformed SMP1 trailer" log line is the rollout-gate
        // observable referenced in the DNA Phase 1.5 contract
        // (NYC 24h gate: zero of these expected).
        if (parse_result == digital_dna::SampleEnvelope::ParseResult::MALFORMED) {
            std::cout << "[DNA] Malformed SMP1 trailer from peer " << peer_id << std::endl;
            peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::INVALID_MESSAGE_SIZE);
            return false;
        }
        // UNKNOWN_MAGIC or NONE — envelope stays empty/unsigned, no penalty.
        // The handler routes unsigned messages through the merge-fill path.

        if (on_dna_ident_res) {
            on_dna_ident_res(peer_id, mik, found == 0x01, dna_data, envelope);
        }
        return true;
    } catch (...) {
        peer_manager.Misbehaving(peer_id, 10, MisbehaviorType::PARSE_FAILURE);
        return false;
    }
}

CNetMessage CNetMessageProcessor::CreateDNAIdentReqMessage(const std::array<uint8_t, 20>& mik) {
    CDataStream stream;
    stream.write(mik.data(), 20);
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();
    return CNetMessage("dnaireq", stream.GetData());
}

CNetMessage CNetMessageProcessor::CreateDNAIdentResMessage(
    const std::array<uint8_t, 20>& mik, bool found,
    const std::vector<uint8_t>& dna_data,
    const digital_dna::SampleEnvelope* envelope,
    int peer_version)
{
    CDataStream stream;
    stream.write(mik.data(), 20);
    stream.WriteUint8(found ? 0x01 : 0x00);
    if (found && !dna_data.empty()) {
        uint16_t data_len = static_cast<uint16_t>(std::min(dna_data.size(), size_t(4096)));
        stream.WriteUint16(data_len);
        stream.write(dna_data.data(), data_len);
    }

    // Phase 1.5: append SMP1 trailer iff (a) caller supplied a signed
    // envelope AND (b) peer version meets the minimum. Sending a trailer to
    // an older peer would trip the old {21, 4117} payload cap and trigger
    // misbehaviour scoring on that peer. Silent fallback to unsigned keeps
    // a single sender call-site safe across a mixed-version network.
    if (envelope != nullptr &&
        !envelope->signature.empty() &&
        peer_version >= NetProtocol::DNA_SMP1_MIN_PROTOCOL_VERSION) {
        auto trailer = envelope->ToWireBytes();
        if (!trailer.empty()) {
            stream.write(trailer.data(), trailer.size());
        }
    }

    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + stream.size();
    return CNetMessage("dnaires", stream.GetData());
}

// Phase 2: DNA Verification message processing

static constexpr int64_t DNA_VERIFY_COOLDOWN_SEC = 30;
static constexpr int DNA_VERIFY_GLOBAL_MAX = 3;
static constexpr int DNA_ATTEST_PER_HOUR_MAX = 10;

bool CNetMessageProcessor::ProcessDNAVerifyChallengeMessage(int peer_id, CDataStream& stream) {
    std::vector<uint8_t> payload = stream.GetData();
    if (payload.size() < 92) return false;  // Minimum challenge size

    // Rate limit: 1 per peer per 30 seconds.
    // A-13: this map had NO lock at all before (unlike every sibling
    // peer_dna_*_timestamps map, all guarded by cs_dna_rate_limit) — a data
    // race with any concurrent reader/writer of the same map, and specifically
    // with CleanupPeerState's disconnect-time erase, which now takes
    // cs_dna_rate_limit for exactly this map.
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    {
        std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
        auto it = peer_dna_verify_timestamps.find(peer_id);
        if (it != peer_dna_verify_timestamps.end() && (now - it->second) < DNA_VERIFY_COOLDOWN_SEC) {
            return true;  // Silently drop
        }
        peer_dna_verify_timestamps[peer_id] = now;
    }

    if (on_dna_verify_challenge) {
        on_dna_verify_challenge(peer_id, payload);
    }
    return true;
}

bool CNetMessageProcessor::ProcessDNAVerifyResponseMessage(int peer_id, CDataStream& stream) {
    std::vector<uint8_t> payload = stream.GetData();
    if (payload.size() < 70) return false;  // Minimum response size

    if (on_dna_verify_response) {
        on_dna_verify_response(peer_id, payload);
    }
    return true;
}

bool CNetMessageProcessor::ProcessDNAVerifyAttestMessage(int peer_id, CDataStream& stream) {
    std::vector<uint8_t> payload = stream.GetData();
    if (payload.size() < 112 || payload.size() > 8192) return false;  // Size bounds

    // Rate limit: max 10 per peer per hour.
    // A-13: this map had NO lock at all before — see the identical note on
    // ProcessDNAVerifyChallengeMessage's peer_dna_verify_timestamps above.
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    {
        std::lock_guard<std::mutex> lock(cs_dna_rate_limit);
        auto it = peer_dna_attest_timestamps.find(peer_id);
        if (it != peer_dna_attest_timestamps.end() && (now - it->second) < 360) {
            return true;  // Silently drop (allow ~10/hour)
        }
        peer_dna_attest_timestamps[peer_id] = now;
    }

    if (on_dna_verify_attest) {
        on_dna_verify_attest(peer_id, payload);
    }
    return true;
}

CNetMessage CNetMessageProcessor::CreateDNAVerifyChallengeMessage(const std::vector<uint8_t>& data) {
    CDataStream ss;
    ss.write(data.data(), data.size());
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + ss.size();
    return CNetMessage("dnavchall", ss.GetData());
}

CNetMessage CNetMessageProcessor::CreateDNAVerifyResponseMessage(const std::vector<uint8_t>& data) {
    CDataStream ss;
    ss.write(data.data(), data.size());
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + ss.size();
    return CNetMessage("dnavresp", ss.GetData());
}

CNetMessage CNetMessageProcessor::CreateDNAVerifyAttestMessage(const std::vector<uint8_t>& data) {
    CDataStream ss;
    ss.write(data.data(), data.size());
    g_network_stats.messages_sent++;
    g_network_stats.bytes_sent += 24 + ss.size();
    return CNetMessage("dnavatts", ss.GetData());
}

// Serialization helpers

std::vector<uint8_t> CNetMessageProcessor::SerializeVersionMessage(
    const NetProtocol::CVersionMessage& msg)
{
    return NetProtocol::SerializeVersionPayload(msg);
}

std::vector<uint8_t> NetProtocol::SerializeRejectPayload(const std::string& command, uint8_t code,
                                                         const std::string& reason)
{
    std::vector<uint8_t> payload;

    // Write command string (length byte + bytes)
    uint8_t cmd_len = static_cast<uint8_t>(std::min(command.size(), REJECT_COMMAND_MAX));
    payload.push_back(cmd_len);
    payload.insert(payload.end(), command.begin(), command.begin() + cmd_len);

    // Reject code byte (BIP 61)
    payload.push_back(code);

    // Write reason string (length byte + bytes)
    uint8_t reason_len = static_cast<uint8_t>(std::min(reason.size(), REJECT_REASON_MAX));
    payload.push_back(reason_len);
    payload.insert(payload.end(), reason.begin(), reason.begin() + reason_len);
    return payload;
}

std::vector<uint8_t> NetProtocol::SerializeVersionPayload(
    const NetProtocol::CVersionMessage& msg)
{
    CDataStream stream;

    // Basic fields
    stream.WriteInt32(msg.version);
    stream.WriteUint64(msg.services);
    stream.WriteInt64(msg.timestamp);

    // addr_recv - receiver's network address (26 bytes)
    // Note: CAddress has time field, but version message format doesn't include it
    stream.WriteUint64(msg.addr_recv.services);
    stream.write(msg.addr_recv.ip, 16);
    stream.WriteUint16(msg.addr_recv.port);

    // addr_from - sender's network address (26 bytes)
    stream.WriteUint64(msg.addr_from.services);
    stream.write(msg.addr_from.ip, 16);
    stream.WriteUint16(msg.addr_from.port);

    // Remaining fields
    stream.WriteUint64(msg.nonce);
    stream.WriteString(msg.user_agent);
    stream.WriteInt32(msg.start_height);
    stream.WriteUint8(msg.relay ? 1 : 0);

    // v1.4.2+: Genesis hash to prevent cross-chain connections
    // Old clients will ignore extra bytes, new clients validate genesis match
    stream.write(msg.genesis_hash.data, 32);

    return stream.GetData();
}

std::vector<uint8_t> CNetMessageProcessor::SerializePingPong(uint64_t nonce) {
    CDataStream stream;
    stream.WriteUint64(nonce);
    return stream.GetData();
}

std::vector<uint8_t> CNetMessageProcessor::SerializeAddrMessage(
    const std::vector<NetProtocol::CAddress>& addrs)
{
    CDataStream stream;
    stream.WriteCompactSize(addrs.size());
    for (const auto& addr : addrs) {
        stream.WriteUint32(addr.time);
        stream.WriteUint64(addr.services);
        stream.write(addr.ip, 16);
        stream.WriteUint16(addr.port);
    }
    return stream.GetData();
}

std::vector<uint8_t> CNetMessageProcessor::SerializeInvMessage(
    const std::vector<NetProtocol::CInv>& inv)
{
    CDataStream stream;
    stream.WriteCompactSize(inv.size());
    for (const auto& item : inv) {
        stream.WriteUint32(item.type);
        stream.WriteUint256(item.hash);
    }
    return stream.GetData();
}

// REMOVED: CConnectionManager implementation - replaced by CConnman
// All methods removed - see CConnman class for equivalent functionality


// ============================================================================
// Phase 5.3: Transaction Relay Functions
// ============================================================================

/**
 * ProcessMempoolMessage
 *
 * Handle "mempool" P2P message from a peer requesting our mempool contents.
 * Responds with INV messages for all transactions in our mempool.
 * Rate-limited to prevent DoS.
 */
bool CNetMessageProcessor::ProcessMempoolMessage(int peer_id) {
    // Rate limit: track last mempool response per peer.
    // P2P-13 FIX: this used to be a function-local `static` map/mutex, which
    // meant no disconnect-time erase was even possible from CleanupPeerState
    // (it couldn't reach into another function's statics). Now a class member
    // (net.h), released on disconnect at the same chokepoint as every other
    // peer_* map in this class — see CleanupPeerState below.
    {
        std::lock_guard<std::mutex> lock(cs_mempool_rate_limit);
        auto now = std::chrono::steady_clock::now();
        auto it = last_mempool_response.find(peer_id);
        if (it != last_mempool_response.end()) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - it->second).count();
            if (elapsed < 60) {
                return true;  // Rate limited - ignore
            }
        }
        last_mempool_response[peer_id] = now;
    }

    auto* mempool = g_mempool.load();
    if (!mempool) return true;

    extern NodeContext g_node_context;
    if (!g_node_context.connman || !g_node_context.message_processor) return true;

    auto txs = mempool->GetOrderedTxs();
    if (txs.empty()) return true;

    // Send INV for all mempool transactions (batched, max 1000 per message)
    std::vector<NetProtocol::CInv> inv_vec;
    inv_vec.reserve(std::min(txs.size(), (size_t)1000));

    for (const auto& tx : txs) {
        inv_vec.push_back(NetProtocol::CInv(NetProtocol::MSG_TX_INV, tx->GetHash()));
        if (inv_vec.size() >= 1000) {
            CNetMessage inv_msg = g_node_context.message_processor->CreateInvMessage(inv_vec);
            g_node_context.connman->PushMessage(peer_id, inv_msg);
            inv_vec.clear();
        }
    }

    // Send remaining
    if (!inv_vec.empty()) {
        CNetMessage inv_msg = g_node_context.message_processor->CreateInvMessage(inv_vec);
        g_node_context.connman->PushMessage(peer_id, inv_msg);
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[P2P] Sent " << txs.size() << " mempool tx INV(s) to peer "
                  << peer_id << " (mempool request)" << std::endl;

    return true;
}

/**
 * AnnounceTransactionToPeers
 *
 * Announce a transaction to all connected peers via INV message.
 * This is called when:
 * 1. Wallet sends a new transaction
 * 2. Node receives and validates a transaction from a peer (relay)
 *
 * @param txid Transaction hash to announce
 * @param exclude_peer Peer ID to exclude (e.g., originating peer), -1 for none
 */
namespace net_test_hooks {
std::atomic<void (*)(const uint256&, int64_t)> g_announce_observer{nullptr};   // see net.h
std::atomic<int64_t (*)()> g_local_announce_clock{nullptr};                         // see net.h
}

void AnnounceTransactionToPeers(const uint256& txid, int64_t exclude_peer, bool force_reannounce) {
    if (auto observer = net_test_hooks::g_announce_observer.load(std::memory_order_relaxed)) {
        observer(txid, exclude_peer);
    }
    // Check if networking infrastructure is initialized
    // Phase 1.2: Use NodeContext for peer manager
    // P0-5 FIX: Load atomic pointer
    auto* tx_relay = g_tx_relay_manager.load();
    extern NodeContext g_node_context;
    // Phase 5: Use CConnman instead of deprecated CConnectionManager
    if (!g_node_context.peer_manager || !g_node_context.connman || !g_node_context.message_processor || !tx_relay) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[TX-RELAY] Cannot announce transaction " << txid.GetHex().substr(0, 16)
                      << "... (networking not initialized)" << std::endl;
        return;
    }

    // Get list of connected peers
    std::vector<std::shared_ptr<CPeer>> peers = g_node_context.peer_manager->GetConnectedPeers();

    if (peers.empty()) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[TX-RELAY] No connected peers to announce transaction "
                      << txid.GetHex().substr(0, 16) << "..." << std::endl;
        return;
    }

    int announced_count = 0;
    int skipped_count = 0;

    // Announce to each peer
    for (const auto& peer : peers) {
        // Skip excluded peer
        if (peer->id == exclude_peer) {
            continue;
        }

        // Skip if not handshake complete
        if (!peer->IsHandshakeComplete()) {
            continue;
        }

        // Skip if peer doesn't relay transactions
        if (!peer->relay) {
            continue;
        }

        // Check if we should announce to this peer (skip for rebroadcast)
        if (!force_reannounce && !tx_relay->ShouldAnnounce(peer->id, txid)) {
            skipped_count++;
            continue;
        }

        // Create INV message
        std::vector<NetProtocol::CInv> inv_vec;
        inv_vec.push_back(NetProtocol::CInv(NetProtocol::MSG_TX_INV, txid));

        CNetMessage inv_message = g_node_context.message_processor->CreateInvMessage(inv_vec);

        // Send INV message to peer
        // Phase 5: Use CConnman instead of deprecated CConnectionManager
        // A push can be refused (node gone, or its send queue is at the hard cap and the peer is
        // being disconnected), so mark as announced only when the message was queued.
        if (!g_node_context.connman->PushMessage(peer->id, inv_message)) {
            continue;
        }
        // Mark as announced to prevent duplicates
        tx_relay->MarkAnnounced(peer->id, txid);
        announced_count++;
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[TX-RELAY] Announced transaction " << txid.GetHex().substr(0, 16)
                  << "... to " << announced_count << " peer(s) "
                  << "(skipped " << skipped_count << " already announced, "
                  << "excluded peer " << exclude_peer << ")" << std::endl;
}

namespace {
std::mutex g_local_announce_mutex;
int64_t g_local_announce_window = 0;   // the one-second window (a GetTime() value) the count belongs to
int g_local_announce_count = 0;        // announcements made in that window
}

bool AnnounceLocalTransaction(const uint256& txid) {
    auto clock = net_test_hooks::g_local_announce_clock.load(std::memory_order_relaxed);
    const int64_t now = clock ? clock() : GetTime();
    {
        std::lock_guard<std::mutex> lock(g_local_announce_mutex);
        if (now != g_local_announce_window) {
            g_local_announce_window = now;
            g_local_announce_count = 0;
        }
        if (g_local_announce_count >= kMaxLocalAnnouncesPerSecond) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[TX-RELAY] Not announcing " << txid.GetHex().substr(0, 16)
                          << "... now (over " << kMaxLocalAnnouncesPerSecond
                          << " local announcements this second); the rebroadcast loop carries it" << std::endl;
            return false;
        }
        ++g_local_announce_count;
    }
    AnnounceTransactionToPeers(txid, -1);
    return true;
}
