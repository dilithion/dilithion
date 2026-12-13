// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_VERIFICATION_MANAGER_H
#define DILITHION_VERIFICATION_MANAGER_H

#include <digital_dna/dna_verification.h>
#include <vdf/vdf.h>
#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

// Forward declarations
namespace digital_dna {
    class DNARegistryDB;
    class TrustScoreManager;
}

namespace digital_dna {
namespace verification {

/**
 * VerificationManager — Phase 2 DNA Verification & Attestation
 *
 * Manages the lifecycle of DNA verifications:
 * 1. Detects new DNA registrations and determines if this node is a selected verifier
 * 2. Sends VDF challenges to targets (as verifier)
 * 3. Responds to VDF challenges (as target)
 * 4. Creates and signs attestations from measurement results
 * 5. Validates and stores attestations from other verifiers
 * 6. Updates verification status when quorum is reached
 */
class VerificationManager {
public:
    // Callback types for sending P2P messages
    using SendMessageFn = std::function<void(int peer_id, const std::vector<uint8_t>& data)>;
    using BroadcastMessageFn = std::function<void(const std::vector<uint8_t>& data)>;
    using FindPeerByMikFn = std::function<int(const std::array<uint8_t, 20>& mik)>;

    VerificationManager(DNARegistryDB* registry, TrustScoreManager* trust);

    // --- Configuration ---

    /** Set this node's MIK identity (required for signing attestations) */
    void SetMyMIK(const std::array<uint8_t, 20>& mik,
                  const std::vector<uint8_t>& pubkey,
                  const void* privkey_ptr);  // CMiningIdentityKey* (avoid header dep)

    /** Set message sending callbacks */
    void SetSendChallenge(SendMessageFn fn) { send_challenge_ = std::move(fn); }
    void SetSendResponse(SendMessageFn fn) { send_response_ = std::move(fn); }
    void SetBroadcastAttestation(BroadcastMessageFn fn) { broadcast_attestation_ = std::move(fn); }
    void SetFindPeerByMik(FindPeerByMikFn fn) { find_peer_by_mik_ = std::move(fn); }

    // --- Event handlers (called from P2P layer) ---

    /**
     * Called when a new DNA registration is confirmed in a block.
     * Checks if this node is a selected verifier and initiates verification if so.
     */
    void OnNewRegistration(const std::array<uint8_t, 20>& target_mik,
                           uint32_t reg_height,
                           const std::array<uint8_t, 32>& block_hash);

    /** Handle incoming verification challenge (we are the target) */
    void OnChallengeReceived(int peer_id, const std::vector<uint8_t>& data);

    /** Handle incoming verification response (we are the verifier) */
    void OnResponseReceived(int peer_id, const std::vector<uint8_t>& data);

    /** Handle incoming attestation broadcast */
    void OnAttestationReceived(int peer_id, const std::vector<uint8_t>& data);

    // --- Periodic maintenance ---

    /** Called periodically to handle timeouts and queued verifications */
    void Tick(uint32_t current_height);

    // --- Queries ---

    /** Get verification status for a MIK */
    VerificationStatus GetStatus(const std::array<uint8_t, 20>& mik) const;

    /** Get all attestations for a MIK */
    std::vector<DNAAttestation> GetAttestations(const std::array<uint8_t, 20>& mik) const;

    /** Check if this node is a selected verifier for a target */
    bool IsVerifierFor(const std::array<uint8_t, 20>& target_mik,
                       const std::array<uint8_t, 32>& block_hash) const;

    /** Test seams for the per-peer challenge limit. */
    void SetMaxChallengePeersForTest(size_t n) {
        std::lock_guard<std::mutex> lock(mutex_);
        max_challenge_peers_ = n;
    }
    size_t ChallengePeerCountForTest() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return last_challenge_answered_.size();
    }
    /** Test seams: the node-wide answer budget and the iteration count a challenge must carry
     *  (tests use a small count so each answer is cheap; production always uses the defaults). */
    void SetNodeChallengeBudgetForTest(size_t n) {
        std::lock_guard<std::mutex> lock(mutex_);
        node_challenge_budget_ = n;
    }
    void SetChallengeItersForTest(uint64_t n) {
        std::lock_guard<std::mutex> lock(mutex_);
        challenge_iters_ = n;
    }
    static constexpr size_t DefaultNodeChallengeBudgetForTest() { return NODE_CHALLENGE_BUDGET; }
    static constexpr size_t DefaultNodeChallengeBurstForTest() { return NODE_CHALLENGE_BURST; }
    static constexpr int64_t AnswerWindowSecForTest() { return CHALLENGE_ANSWER_WINDOW_SEC; }
    /** Test seams: the burst limit, a hook run just before each delay-function computation (tests
     *  count the calls with it, or throw from it), and a sink that receives the refusal log lines. */
    void SetNodeChallengeBurstForTest(size_t n) {
        std::lock_guard<std::mutex> lock(mutex_);
        node_challenge_burst_ = n;
    }
    void SetBeforeComputeHookForTest(std::function<void()> fn) {
        std::lock_guard<std::mutex> lock(mutex_);
        before_compute_hook_ = std::move(fn);
    }
    void SetRefusalLogSinkForTest(std::function<void(const std::string&)> fn) {
        std::lock_guard<std::mutex> lock(log_mutex_);
        refusal_sink_ = std::move(fn);
    }
    /** Test seams: replace the delay-function computation itself (a test makes it throw or return no
     *  proof), and the clock the slot windows are read from (seconds; empty = steady_clock). */
    using ComputeFn = std::function<vdf::VDFResult(const std::array<uint8_t, 32>&, uint64_t, const vdf::VDFConfig&)>;
    void SetComputeFnForTest(ComputeFn fn) {
        std::lock_guard<std::mutex> lock(mutex_);
        compute_fn_ = std::move(fn);
    }
    void SetSlotClockForTest(std::function<int64_t()> fn) {
        std::lock_guard<std::mutex> lock(mutex_);
        slot_clock_ = std::move(fn);
    }
    static constexpr int64_t BurstWindowSecForTest() { return CHALLENGE_BURST_WINDOW_SEC; }

    /** Get count of pending verifications */
    size_t PendingCount() const;

private:
    DNARegistryDB* registry_;
    TrustScoreManager* trust_;

    // This node's MIK identity
    std::array<uint8_t, 20> my_mik_{};
    std::vector<uint8_t> my_pubkey_;
    const void* my_mik_key_{nullptr};  // CMiningIdentityKey* for signing
    bool has_mik_{false};

    // P2P callbacks
    SendMessageFn send_challenge_;
    SendMessageFn send_response_;
    BroadcastMessageFn broadcast_attestation_;
    FindPeerByMikFn find_peer_by_mik_;

    // State machine for pending verifications (as verifier)
    struct PendingVerification {
        std::array<uint8_t, 20> target_mik;
        uint32_t registration_height;
        std::array<uint8_t, 32> block_hash;
        std::array<uint8_t, 32> vdf_seed;
        uint64_t nonce;
        int peer_id;
        int64_t challenge_sent_time;

        enum State { WAITING_VDF, COMPLETE };
        State state = WAITING_VDF;

        // Collected measurements
        double measured_vdf_iters_per_sec = 0.0;
        bool vdf_proof_valid = false;
        double claimed_vdf_iters_per_sec = 0.0;
    };
    mutable std::mutex mutex_;
    std::map<uint64_t, PendingVerification> pending_;  // nonce → state

    // Rate limiting: (my_mik, target_mik) → last verification time
    std::map<std::pair<std::array<uint8_t,20>, std::array<uint8_t,20>>, int64_t> last_verification_time_;
    // Target side: peer id -> time we last answered a challenge from it.
    // At most one per CHALLENGE_ANSWER_WINDOW_SEC. The window is a little SHORTER than the verifier's
    // own per-target limit (VERIFICATION_RATE_LIMIT_SEC), so clock jitter and network delay cannot make
    // an honest verifier's next challenge arrive inside our window. Bounded by MAX_CHALLENGE_PEERS.
    static constexpr int64_t CHALLENGE_WINDOW_MARGIN_SEC = 300;
    static constexpr int64_t CHALLENGE_ANSWER_WINDOW_SEC = VERIFICATION_RATE_LIMIT_SEC - CHALLENGE_WINDOW_MARGIN_SEC;
    static_assert(CHALLENGE_WINDOW_MARGIN_SEC > 0 && CHALLENGE_ANSWER_WINDOW_SEC > 0 &&
                  CHALLENGE_ANSWER_WINDOW_SEC < VERIFICATION_RATE_LIMIT_SEC,
                  "the target's window must be shorter than the verifier's per-target limit");
    static constexpr size_t MAX_CHALLENGE_PEERS = 1024;
    size_t max_challenge_peers_{MAX_CHALLENGE_PEERS};
    std::map<int, int64_t> last_challenge_answered_;

    // Target side, node-wide: answer times of the last challenges, whatever peer id sent them. At most
    // NODE_CHALLENGE_BUDGET answers per CHALLENGE_ANSWER_WINDOW_SEC; the rest are refused without
    // computing. The per-peer limit above is keyed by connection id, so one host that reconnects gets a
    // fresh slot each time; this budget does not depend on the id.
    // Honest load: a target is challenged by at most VERIFIER_COUNT (7) verifiers per registration, each
    // at most once per VERIFICATION_RATE_LIMIT_SEC (the verifier's own per-target limit). Budget = 4 x
    // that, headroom for a repeated registration or a verifier that restarts with a new peer id. The
    // worst case for an outside party is then NODE_CHALLENGE_BUDGET x ~1.3 s of message-thread time per
    // CHALLENGE_ANSWER_WINDOW_SEC (VERIFICATION_RATE_LIMIT_SEC - 300 s, a little under a day).
    // Note a spent budget also refuses honest verifiers, whose challenge then times out on their side.
    static constexpr size_t NODE_CHALLENGE_BUDGET = 4 * VERIFIER_COUNT;
    size_t node_challenge_budget_{NODE_CHALLENGE_BUDGET};
    std::deque<int64_t> node_challenge_times_;   // oldest first; never longer than node_challenge_budget_
    // The per-peer map must be able to hold every answer the budget allows, or an eviction would
    // forget a peer that is still inside its window.
    static_assert(MAX_CHALLENGE_PEERS >= NODE_CHALLENGE_BUDGET,
                  "the per-peer map must hold at least one entry per budgeted answer");

    // Burst limit. Each answer is ~1.3 s of delay-function work on the message thread, so the budget
    // alone (28 answers) could be spent as one ~36 s stall. At most NODE_CHALLENGE_BURST answers in any
    // CHALLENGE_BURST_WINDOW_SEC bounds one stall to VERIFIER_COUNT runs (~9 s); a longer stall delays
    // block relay to every peer, so the stall bound matters more than covering an overlap.
    // Rounds CAN overlap: a verifier challenges a target at most once per VERIFICATION_RATE_LIMIT_SEC
    // (IsRateLimited, checked at verification_manager.cpp:114), but the verifier SET is chosen from the
    // registration block's hash (:105), and a MIK may register again in a later block (consensus accepts
    // it: vdf_validation.cpp:1057-1059; the only limit is network-wide, :1163-1171). Two registration
    // blocks for one target inside CHALLENGE_BURST_WINDOW_SEC give two different sets. The burst is still
    // VERIFIER_COUNT: the extra challenges of an overlapping round are refused, their verifiers time out
    // and the target shows FAILED. That is display-only today and is the deferred item 10g residual (a
    // "busy" reply so an honest verifier retries). The budget stays the outer cap over the answer window.
    static constexpr size_t NODE_CHALLENGE_BURST = VERIFIER_COUNT;
    static constexpr int64_t CHALLENGE_BURST_WINDOW_SEC = 600;
    static_assert(NODE_CHALLENGE_BURST >= VERIFIER_COUNT && NODE_CHALLENGE_BURST <= NODE_CHALLENGE_BUDGET,
                  "the burst limit must admit the whole honest verifier set and not exceed the answer-window budget");
    size_t node_challenge_burst_{NODE_CHALLENGE_BURST};
    std::deque<int64_t> node_burst_times_;       // oldest first

    // Test hook run before each computation (empty in production).
    std::function<void()> before_compute_hook_;
    // Test seams (empty in production): the computation itself, and the clock for the slot windows.
    ComputeFn compute_fn_;
    std::function<int64_t()> slot_clock_;

    // Throttled refusal log: one line per reason per minute, with a count of the lines suppressed.
    // The reasons are attacker-triggerable, so an unthrottled log is a disk/IO lever.
    enum RefusalReason { R_INVALID, R_NO_IDENTITY, R_NOT_FOR_US, R_BAD_ITERS, R_PEER_WINDOW,
                         R_NODE_BUDGET, R_NODE_BURST, R_PREWORK_THREW, R_PREWORK_THREW_UNKNOWN,
                         R_WORK_THREW, R_WORK_THREW_UNKNOWN, R_EMPTY_PROOF, R_REASON_COUNT };
    static constexpr int64_t REFUSAL_LOG_INTERVAL_SEC = 60;
    struct RefusalLogState { bool seen = false; int64_t last_emit = 0; uint64_t suppressed = 0; };
    mutable std::mutex log_mutex_;               // leaf lock: never held while taking mutex_
    RefusalLogState refusal_log_[R_REASON_COUNT];
    std::function<void(const std::string&)> refusal_sink_;
    void LogRefusal(RefusalReason reason, const std::string& text);

    enum class SlotResult { TAKEN, PEER_WINDOW, NODE_BUDGET, NODE_BURST };
    /** Undo a slot taken at time `taken_at`. Only for a failure BEFORE the delay-function work starts;
     *  once vdf::compute has been entered the slot stays charged, whatever happens. */
    void ReleaseChallengeSlot(int peer_id, int64_t taken_at);

    // The only iteration count a challenge may carry: what an honest verifier sends.
    uint64_t challenge_iters_{VDF_CHALLENGE_ITERS};

    std::atomic<int> active_verifications_{0};
    std::atomic<uint32_t> current_height_{0};  // Updated by Tick() for attestation age checks

    // Queue for verifications waiting for a free slot
    struct QueuedVerification {
        std::array<uint8_t, 20> target_mik;
        uint32_t registration_height;
        std::array<uint8_t, 32> block_hash;
    };
    std::vector<QueuedVerification> queued_;

    // --- Internal helpers ---

    /** Start a verification for a target (caller must hold mutex_) */
    bool StartVerificationLocked(
        const std::array<uint8_t, 20>& target_mik,
        uint32_t reg_height,
        const std::array<uint8_t, 32>& block_hash);

    /** Take this peer's one challenge slot for the window, subject to the burst limit and the
     *  node-wide budget (window VERIFICATION_RATE_LIMIT_SEC - 300 s). The clock is read under mutex_; `taken_at` is the time recorded.
     *  Takes mutex_ itself, so the caller must NOT hold it. */
    SlotResult TryTakeChallengeSlot(int peer_id, int64_t& taken_at);

    /** Generate a random nonce */
    static uint64_t RandomNonce();

    /** Compute VDF seed for a challenge */
    static std::array<uint8_t, 32> ComputeVDFSeed(
        const std::array<uint8_t, 32>& block_hash,
        const std::array<uint8_t, 20>& verifier_mik,
        const std::array<uint8_t, 20>& target_mik);

    /** Check if rate-limited for this (verifier, target) pair */
    bool IsRateLimited(const std::array<uint8_t, 20>& target_mik) const;

    /** Send a VDF challenge to the target */
    void SendVDFChallenge(const PendingVerification& pv);

    /** Create and broadcast attestation from completed verification */
    void FinalizeAttestation(PendingVerification& pv);

    /** Update verification status after receiving a new attestation */
    void UpdateVerificationStatus(const std::array<uint8_t, 20>& target_mik);
};

} // namespace verification
} // namespace digital_dna

#endif // DILITHION_VERIFICATION_MANAGER_H
