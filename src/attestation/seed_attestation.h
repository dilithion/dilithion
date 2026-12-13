// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_ATTESTATION_SEED_ATTESTATION_H
#define DILITHION_ATTESTATION_SEED_ATTESTATION_H

/**
 * Seed Node Attestation for MIK Registration (Phase 2+3)
 *
 * Prevents datacenter Sybil attacks by requiring miners to obtain
 * attestations from seed nodes at MIK registration time. Seeds verify
 * the miner's TCP source IP against an ASN database and refuse to sign
 * attestations for datacenter IPs.
 *
 * Flow:
 *   1. Miner connects to 4 seed nodes, calls getmikattestation RPC
 *   2. Each seed checks IP against ASN database
 *   3. If residential: seed signs attestation with its Dilithium3 key
 *   4. Miner collects 3+ attestations
 *   5. Attestations embedded in coinbase alongside MIK registration data
 *   6. Consensus validates 3+ valid attestations from known seed keys
 *
 * Attestation message (signed by seed):
 *   SHA3-256("DILV_ATTEST" || mik_pubkey || dna_hash || timestamp_le32 || seed_id)
 *
 * On-chain format per attestation:
 *   [seed_id: 1 byte] [timestamp: 4 bytes LE] [signature: 3309 bytes]
 *   Total: 3314 bytes per attestation
 *
 * Coinbase marker: 0xDA (ATTESTATION_MARKER), followed by count byte,
 * then count × attestation entries.
 */

#include <dfmp/dfmp.h>
#include <dfmp/mik.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace Attestation {

// ============================================================================
// CONSTANTS
// ============================================================================

/** Number of seed nodes (3 for testnet, 4 for mainnet) */
constexpr int NUM_SEEDS = 4;

/** Minimum attestations required (Byzantine: 3-of-4) */
constexpr int MIN_ATTESTATIONS = 3;

/** Coinbase marker byte for attestation data */
constexpr uint8_t ATTESTATION_MARKER = 0xDA;

/** Domain separator for attestation messages */
constexpr const char* ATTESTATION_DOMAIN = "DILV_ATTEST";
constexpr size_t ATTESTATION_DOMAIN_LEN = 11;  // strlen("DILV_ATTEST")

/** Attestation validity window (seconds): attestation must be within this
 *  many seconds of the block timestamp to be accepted */
constexpr int64_t ATTESTATION_VALIDITY_WINDOW = 3600;  // 1 hour

/** Size of one on-chain attestation entry: seed_id(1) + timestamp(4) + signature(3309) */
constexpr size_t ATTESTATION_ENTRY_SIZE = 1 + 4 + DFMP::MIK_SIGNATURE_SIZE;

/** Seed attestation key file name (stored in data directory) */
constexpr const char* SEED_KEY_FILENAME = "seed_attestation_key.dat";

/** LP-13: Env var supplying the operator passphrase used to encrypt the seed
 *  attestation private key at rest. When set, Save() writes the v2 encrypted
 *  format and Load() requires it to decrypt v2 files. When unset, the legacy
 *  v1 plaintext format is used (backward compatible). NEVER hardcode a value. */
constexpr const char* SEED_KEY_PASSPHRASE_ENV = "DILITHION_SEED_KEY_PASSPHRASE";

// ============================================================================
// SEED ATTESTATION KEY
// ============================================================================

/** LP-13: securely zero a transient buffer that may hold plaintext key bytes
 *  (used by CSeedAttestationKey::Save on every exit path). Declared here so the
 *  test suite can verify the wipe; not intended for general use. */
void CleanseSeedKeyBuffer(std::vector<uint8_t>& buf);

/** LP-13 (extreview HIGH): true if the seed attestation key FILE is present in
 *  dataDir, testing PRESENCE (stat) — NOT readability. The earlier node glue
 *  used std::ifstream::good(), which returns false for a present-but-UNREADABLE
 *  key, misclassifying a genuine key as absent and letting the node run WITHOUT
 *  attestation (defeating the M-1 fail-loud guarantee). std::filesystem::exists()
 *  stats the path, so a present-but-unreadable file still reports present.
 *  Fail-closed: an indeterminate stat (e.g. EACCES traversing dataDir) also
 *  reports present, so an unstattable-but-genuine key still drives fail-loud
 *  startup. Both node binaries call this to classify a LoadOrGenerate failure. */
bool SeedKeyFilePresent(const std::string& dataDir);

// ============================================================================
// LP-13 M-1/M-2 SEED-IDENTITY RESOLUTION (fail-loud, pure helper)
// ============================================================================

/**
 * Disposition of the startup seed-identity check. The node glue (both
 * dilithion-node and dilv-node) factors its resolve+validate decision into
 * ResolveSeedIdentity() so the load-bearing FATAL/SKIP/REGISTER glue is unit
 * testable independently of process startup (the prior test exercised only the
 * pubkey-equality PRIMITIVE, not this decision).
 */
enum class SeedIdentityDecision {
    // Proceed: register as an attestation seed under .seedId.
    //  - mainnet: externalip resolved to a configured seed AND the loaded key's
    //    pubkey matches seedAttestationPubkeys[seedId].
    //  - testnet (empty pubkey set): no consensus pubkey to enforce; seedId is
    //    the resolved index, or the lenient default 0 when unresolved
    //    (.usedTestnetDefault is set so the caller can emit the legacy WARN).
    REGISTER,
    // HIGH-1 fix: a configured seed set IS present but this node's externalip
    // matches NO configured seed slot. This is NOT a seed (e.g. a third-party
    // --public-api explorer/exchange/former-seed that merely carries a key
    // file). Do NOT abort and do NOT register: a non-seed's attestations are
    // rejected by consensus anyway, so skipping is the correct, available
    // behavior (zero security loss). Caller logs a clear WARN and continues.
    // Also the result for a v4.4-era key on a non-seed relay: UNDECLARED intent, the
    // key is v1 plaintext, --externalip matches no slot, and the key's pubkey equals
    // NO configured seed pubkey (SeedIdentityResult::legacyKeyNotSeed is set; the
    // caller prints one WARNING and runs on). D-DIL-2026-10-27-2.
    SKIP_NOT_A_SEED,
    // Genuine misconfiguration: a configured seed set is present AND externalip
    // resolved to a real seed slot, but the loaded/minted key's pubkey does NOT
    // match seedAttestationPubkeys[seedId] (or the index is out of range). This
    // key cannot produce consensus-accepted attestations for this seed_id —
    // fail loud (caller returns 1). The one bypass: an explicit
    // --attestation-seed=0 (DECLARED_NOT_SEED) returns SKIP_NOT_A_SEED even when
    // the key does not match the resolved slot (operator's explicit decision).
    FATAL_MISMATCH,
    // H-3 (consolidated): this node WOULD register (identity is valid — either a
    // mainnet seed whose key matches its slot, or a testnet seed), but the ASN
    // database failed to load, so RegisterSeedAttestation cannot run and the seed
    // has ZERO attestation capacity. This is NEITHER fatal NOR a silent skip:
    //  - NOT fatal (the rejected H-3 over-correction): an ASN failure only
    //    disables ATTESTATION; aborting would also take relay/P2P/--public-api
    //    offline. On the known ASN-file-lost-on-rotation incident, with a
    //    3-of-4 zero-spare quorum, that bricks a live seed for an attestation-only
    //    fault. So the node stays ONLINE.
    //  - NOT a silent skip (the original H-3 target bug): the seed would start
    //    "healthy" with a loaded key yet serve zero attestation capacity, and
    //    getmikattestation would return only the generic "only available on seed
    //    nodes". So the caller logs a LOUD persistent ERROR and registers a
    //    DEGRADED marker that makes getmikattestation return a DISTINCT,
    //    diagnosable "ASN database not loaded" error.
    // Net: relay stays up, attestation stays UNregistered, the degraded state is
    // loud at startup AND queryable at the RPC.
    DEGRADED_NO_ASN,
    // Datacenter-over-attestation gate (extreview PR#121 Fix 1): on a chain whose
    // consensus BANS datacenter miners (DilV: attestationDatacenterBan==true), the
    // datacenter-IP refusal is enforced by IsDatacenterIP(), which consults the
    // datacenter-ASN set. If that set is EMPTY (DatacenterASNCount()==0) — e.g. a
    // missing/unparseable datacenter-asns.txt after a data-dir rotation —
    // IsDatacenterIP() fails OPEN (always false), so the seed would REGISTER and
    // then sign attestations for datacenter miners it is required to reject. That
    // silently defeats the datacenter Sybil ban while the seed looks healthy.
    // Like DEGRADED_NO_ASN, this is NEITHER fatal NOR a silent skip: the node
    // stays ONLINE for relay/P2P but does NOT register attestation (so it never
    // hands out an under-defended attestation), and the state is loud at startup
    // and queryable at getmikattestation. Folded LAST, exactly where asnLoaded is:
    // it can only soften a would-be REGISTER, never override FATAL_MISMATCH (trust
    // failure stays fatal) or SKIP_NOT_A_SEED (a non-seed has nothing to register).
    // INERT on a non-ban chain (DIL: attestationDatacenterBan==false) — there the
    // datacenter list is not a consensus input, so a missing list never demotes a
    // would-be REGISTER.
    DEGRADED_NO_DATACENTER_LIST,
    // RPCH L288: this node IS a seed (it holds an attestation key on a chain with
    // a configured seed set, or the operator declared --attestation-seed=1) but
    // its identity cannot be established: --externalip matches no configured seed
    // slot, or --attestation-seed=1 was given with no usable key. Running on would
    // silently drop a real seed out of the attestation quorum, so the caller fails
    // loud (returns 1). --attestation-seed=0 is the explicit opt-out and routes to
    // SKIP_NOT_A_SEED. Folded in BEFORE the SKIP_NOT_A_SEED arm; FATAL_MISMATCH,
    // DEGRADED_* and the datacenter gate are unchanged.
    FATAL_DECLARED_UNRESOLVED,
};

/** Operator declaration of whether this node is an attestation seed
 *  (--attestation-seed=<0|1>, or the config-file key attestation_seed). */
enum class SeedIntent {
    UNDECLARED,         // flag absent: infer from key presence (default)
    DECLARED_SEED,      // --attestation-seed=1
    DECLARED_NOT_SEED,  // --attestation-seed=0 (explicit opt-out)
};

struct SeedIdentityResult {
    SeedIdentityDecision decision;
    int seedId = -1;            // resolved index (REGISTER), or -1 (SKIP)
    bool usedTestnetDefault = false;  // testnet, unresolved -> defaulted to 0
    bool legacyKeyNotSeed = false;    // SKIP for an old v1 plaintext key on a non-seed relay
};

/**
 * Normalize a user-supplied --externalip value for comparison against the bare
 * dotted-quad strings in chainparams (HIGH-2 fix). Strips surrounding
 * whitespace and a trailing ":port" suffix for IPv4 / hostnames. IPv6 literals
 * (which legitimately contain colons) are left intact: a bracketed "[..]:port"
 * form keeps the address inside the brackets, and a bare "::"-containing value
 * is returned trimmed-only (port stripping on raw IPv6 is ambiguous and the
 * configured seed set is IPv4-only, so an IPv6 externalip simply won't match —
 * which correctly routes to SKIP_NOT_A_SEED, never a false FATAL).
 */
std::string NormalizeExternalIpForSeedMatch(const std::string& externalIp);

/**
 * Pure resolve+validate decision for the seed-attestation startup glue.
 *
 * The decision is the FINAL 4-way disposition the node-startup glue dispatches
 * on (REGISTER / SKIP_NOT_A_SEED / FATAL_MISMATCH / DEGRADED_NO_ASN), so the
 * whole decision — including the ASN-DB-failure degradation — is unit-testable
 * in one place. asnLoaded folds in last: it can only turn a would-be REGISTER
 * into DEGRADED_NO_ASN; it never overrides FATAL_MISMATCH (a trust failure
 * stays fatal regardless of ASN state; only the operator's explicit
 * --attestation-seed=0 bypasses FATAL_MISMATCH) or SKIP_NOT_A_SEED (a non-seed has
 * nothing to register, ASN-loaded or not).
 *
 * @param seedIPs       chainparams seedAttestationIPs (index-aligned w/ pubkeys)
 * @param seedPubkeys   chainparams seedAttestationPubkeys (empty => testnet)
 * @param externalIp    raw --externalip value (normalized internally)
 * @param loadedPubkey  the loaded/minted key's GetPubKey()
 * @param asnLoaded     whether the ASN database loaded (asnDatabase.IsLoaded())
 * @param datacenterBanChain   this chain bans datacenter miners
 *        (g_chainParams->attestationDatacenterBan; DilV true, DIL false)
 * @param datacenterListLoaded the datacenter-ASN set is non-empty
 *        (asnDatabase.DatacenterASNCount() > 0)
 * @param intent  operator declaration (--attestation-seed); see SeedIntent.
 *        DECLARED_NOT_SEED yields SKIP_NOT_A_SEED in every cell (it wins even
 *        when externalIp resolves to a configured slot; seedId then carries
 *        the resolved slot, or -1, for logging).
 * @param keyPresent whether a usable attestation key is loaded. false is the
 *        absent-key path (loadedPubkey ignored): the result is
 *        FATAL_DECLARED_UNRESOLVED only for DECLARED_SEED, else SKIP_NOT_A_SEED.
 * @param keyIsV1Plaintext the loaded key is a v1 plaintext file (CSeedAttestationKey::
 *        LoadedPlaintext()). Mainnet, UNDECLARED intent, externalip matching no slot:
 *        the result is SKIP_NOT_A_SEED with legacyKeyNotSeed set ONLY when this is true
 *        AND the loaded pubkey equals none of seedPubkeys; every other unresolved case
 *        (v2 key, DECLARED_SEED, a pubkey that IS a seed's) stays FATAL_DECLARED_UNRESOLVED.
 * @return decision + resolved seedId; see SeedIdentityDecision.
 *
 * Fold order for a would-be REGISTER (each can only SOFTEN, never override a
 * FATAL_MISMATCH or SKIP_NOT_A_SEED): asnLoaded first (DEGRADED_NO_ASN), then
 * datacenterBanChain && !datacenterListLoaded (DEGRADED_NO_DATACENTER_LIST). A
 * down ASN DB is reported before a missing datacenter list because the ASN DB is
 * the harder dependency (no attestation at all without it), but either alone is
 * enough to withhold registration on a ban chain.
 */
SeedIdentityResult ResolveSeedIdentity(
    const std::vector<std::string>& seedIPs,
    const std::vector<std::vector<uint8_t>>& seedPubkeys,
    const std::string& externalIp,
    const std::vector<uint8_t>& loadedPubkey,
    bool asnLoaded,
    bool datacenterBanChain,
    bool datacenterListLoaded,
    SeedIntent intent = SeedIntent::UNDECLARED,
    bool keyPresent = true,
    bool keyIsV1Plaintext = false);

/** LP-13 H-2 (atomic-save) TEST SEAM. When set to a non-null function, Save()
 *  invokes it immediately after the temp file has been fully written + fsynced
 *  but BEFORE the atomic rename over the target. If the hook returns true, Save
 *  aborts as if the rename leg failed (returns false, removes the temp file) so
 *  the test can assert the ORIGINAL key file survived byte-intact. nullptr in
 *  production (no overhead, no behavior change). Not for general use. */
extern bool (*g_seedKeySaveFailpoint)();

/** LP-13 B-1 (fail-closed durability) TEST SEAM. When set to a non-null
 *  function, Save() invokes it right after the temp file's fsync (POSIX) /
 *  FlushFileBuffers (Windows) reports success. If the hook returns true, Save
 *  treats it as a FATAL fsync/flush failure: it removes the temp and returns
 *  false WITHOUT renaming, leaving the canonical key byte-intact — exactly the
 *  power-loss-before-durable case. Lets the load-bearing B-1 test exercise that
 *  branch without a real disk fault. nullptr in production (no overhead, no
 *  behavior change). Not for general use. */
extern bool (*g_seedKeyFsyncFailpoint)();

/**
 * Seed node's Dilithium3 keypair for signing attestations.
 *
 * Generated on first run (if --relay-only seed node), stored in data dir.
 * Public keys are hardcoded in chainparams for consensus verification.
 */
class CSeedAttestationKey {
public:
    CSeedAttestationKey() = default;
    ~CSeedAttestationKey();

    // Non-copyable (contains secret key)
    CSeedAttestationKey(const CSeedAttestationKey&) = delete;
    CSeedAttestationKey& operator=(const CSeedAttestationKey&) = delete;

    /**
     * Generate a new Dilithium3 keypair for this seed node.
     * @return true on success
     */
    bool Generate();

    /**
     * Load keypair from file in data directory.
     * @param dataDir Path to data directory (e.g., ~/.dilv)
     * @return true if loaded successfully, false if file doesn't exist or is corrupt
     */
    bool Load(const std::string& dataDir);

    /**
     * Save keypair to file in data directory.
     *
     * LP-13: The file is written with owner-only permissions (POSIX 0600;
     * Windows best-effort — NTFS already confines the user profile dir).
     * If the env var DILITHION_SEED_KEY_PASSPHRASE is set, the private key is
     * encrypted at rest (AES-256-CBC, PBKDF2-SHA3, encrypt-then-MAC) in the v2
     * file format.
     *
     * LP-13 CL-1 (DEFAULT-ON ENCRYPTION): encryption-at-rest is mandatory by
     * default. If the passphrase env is UNSET, Save writes a plaintext (v1) key
     * ONLY when the caller explicitly opts out via allowPlaintext=true
     * (--allow-plaintext-seed-key); otherwise it FAILS LOUD (returns false)
     * rather than silently persisting an unencrypted consensus signing key.
     *
     * LP-13 H-2 / B-1 / CL-2: the write is ATOMIC and fail-closed-durable — the
     * blob is written to "<file>.tmp", then atomically renamed over the target.
     * LP-13 CL-2: there is NO plaintext "<file>.bak" staging copy (it was a second,
     * possibly plaintext, copy of the consensus key at rest); the atomic rename
     * alone preserves the live key. The guarantee that a crash / partial write /
     * power loss cannot destroy the only copy of the consensus signing key rests on TWO
     * fail-closed properties: (1) the temp's fsync (POSIX) / FlushFileBuffers
     * (Windows) is FATAL — on failure Save removes the temp and returns false
     * WITHOUT renaming, so un-flushed data is never published over the live key;
     * (2) the publish is an atomic rename(2) / MoveFileExW(MOVEFILE_WRITE_THROUGH)
     * replace, so an observer (and a post-crash reader) sees either the old key or
     * the fully-flushed new key, never a partial/absent file. After the rename the
     * POSIX path also fsync's the parent directory to make the rename metadata
     * durable sooner; that step is best-effort (its failure is logged, not fatal)
     * and is NOT load-bearing for the no-key-loss guarantee — rename atomicity
     * already bounds the worst case to "old key still on disk." (Windows relies on
     * MOVEFILE_WRITE_THROUGH for the same metadata durability; there is no
     * directory-fsync on that path.)
     *
     * LP-13 M-4: if BOTH the create-time mode and the post-write chmod fail to
     * set 0600 (POSIX), Save REFUSES to publish a possibly group/other-readable
     * consensus key (fail-closed) and returns false.
     *
     * @param dataDir Path to data directory
     * @param allowPlaintext If true, permit writing a plaintext (v1) key when no
     *        passphrase is configured (explicit opt-out of default-on encryption).
     *        Default false => encryption is mandatory: with no passphrase Save
     *        fails loud instead of writing plaintext.
     * @return true on success
     */
    bool Save(const std::string& dataDir, bool allowPlaintext = false) const;

    /**
     * Load or generate: tries Load first, generates + saves if not found.
     *
     * LP-13: Auto-minting a fresh consensus key is gated behind allowGenerate.
     * On a production seed a missing key file with allowGenerate=false FAILS
     * LOUD (returns false) instead of silently minting an unrecognized key.
     *
     * LP-13 M-2: if a fresh key is generated but cannot be PERSISTED, this
     * returns false. The node must never run on an in-memory-only key that
     * would not match chainparams after a restart.
     *
     * LP-13 CL-1 (DEFAULT-ON ENCRYPTION + MIGRATION): encryption-at-rest is the
     * default. An existing v1 (plaintext) key still LOADS (no rolling-upgrade
     * brick) and is MIGRATED in place: if a passphrase is available the loaded
     * key is re-saved as v2 encrypted (atomic; the original v1 stays byte-intact
     * until the encrypted write is confirmed; a failed migration is non-fatal and
     * keeps running on the loaded key). If a v1 key is loaded with NO passphrase
     * and allowPlaintext=false (default), LoadOrGenerate REFUSES (fail loud). Pass
     * allowPlaintext=true (--allow-plaintext-seed-key) to run on a plaintext key
     * without a passphrase. A freshly generated key is saved under the same
     * default-on policy.
     *
     * @param dataDir Path to data directory
     * @param allowGenerate If false and no key file exists, fail loudly instead
     *        of generating a new keypair. Set true via the --generate-seed-key
     *        operator flag for first-time key provisioning.
     * @param allowPlaintext If true, permit loading/saving a plaintext (v1) key
     *        with no passphrase (explicit opt-out of default-on encryption).
     *        Default false => encryption mandatory.
     * @return true on success
     */
    bool LoadOrGenerate(const std::string& dataDir, bool allowGenerate = false,
                        bool allowPlaintext = false);

    /**
     * Sign an attestation message.
     * @param message The raw message bytes to sign
     * @param[out] signature Output signature (3309 bytes)
     * @return true on success
     */
    bool Sign(const std::vector<uint8_t>& message,
              std::vector<uint8_t>& signature) const;

    /** Check if key is loaded and valid */
    bool IsValid() const;

    /** Get the public key (1952 bytes) */
    const std::vector<uint8_t>& GetPubKey() const { return m_pubkey; }

    /** Get public key as hex string (for display/logging) */
    std::string GetPubKeyHex() const;

    /** LP-13 H-1: true if the key currently in memory was loaded from a v1
     *  (plaintext) on-disk file. Lets the node enforce
     *  --require-seed-key-encryption end to end. */
    bool LoadedPlaintext() const { return m_loadedV1Plaintext; }

private:
    std::vector<uint8_t> m_pubkey;   // 1952 bytes
    std::vector<uint8_t> m_privkey;  // 4032 bytes (should use SecureAllocator in production)
    bool m_loadedV1Plaintext = false;  // LP-13 H-1: provenance of the in-memory key

    void Clear();
};

// ============================================================================
// ATTESTATION DATA STRUCTURES
// ============================================================================

/**
 * A single seed attestation (on-chain format).
 */
struct CAttestation {
    uint8_t seedId;                              // 0-3, index into seed pubkey array
    uint32_t timestamp;                          // Unix timestamp when attestation was issued
    std::vector<uint8_t> signature;              // 3309 bytes, Dilithium3 signature

    CAttestation() : seedId(0), timestamp(0) {}

    bool IsValid() const {
        return seedId < NUM_SEEDS && signature.size() == DFMP::MIK_SIGNATURE_SIZE;
    }
};

/**
 * Collection of attestations for a MIK registration block.
 */
struct CAttestationSet {
    std::vector<CAttestation> attestations;

    /** Check if we have enough valid attestations */
    bool HasMinimum() const { return attestations.size() >= MIN_ATTESTATIONS; }

    /** Number of attestations */
    size_t Count() const { return attestations.size(); }
};

// ============================================================================
// MESSAGE BUILDING
// ============================================================================

/**
 * Build the attestation message that seeds sign.
 *
 * Message = SHA3-256("DILV_ATTEST" || mik_pubkey || dna_hash || timestamp_le32 || seed_id)
 *
 * @param mikPubkey MIK public key (1952 bytes)
 * @param dnaHash DNA fingerprint hash (32 bytes)
 * @param timestamp Unix timestamp
 * @param seedId Seed node index (0-3)
 * @return 32-byte message hash
 */
std::vector<uint8_t> BuildAttestationMessage(
    const std::vector<uint8_t>& mikPubkey,
    const std::array<uint8_t, 32>& dnaHash,
    uint32_t timestamp,
    uint8_t seedId);

// ============================================================================
// SIGNATURE VERIFICATION
// ============================================================================

/**
 * Verify a single attestation signature against a known seed public key.
 *
 * @param attestation The attestation to verify
 * @param mikPubkey MIK public key (1952 bytes) — used to reconstruct message
 * @param dnaHash DNA hash (32 bytes) — used to reconstruct message
 * @param seedPubkey The seed node's public key (1952 bytes, from chainparams)
 * @return true if signature is valid
 */
bool VerifyAttestation(
    const CAttestation& attestation,
    const std::vector<uint8_t>& mikPubkey,
    const std::array<uint8_t, 32>& dnaHash,
    const std::vector<uint8_t>& seedPubkey);

/**
 * Verify a set of attestations against known seed public keys.
 *
 * @param attestations The attestation set
 * @param mikPubkey MIK public key
 * @param dnaHash DNA hash
 * @param seedPubkeys Array of 4 seed public keys (from chainparams)
 * @param blockTimestamp Block timestamp (for freshness check)
 * @param[out] error Error message if validation fails
 * @return true if >= MIN_ATTESTATIONS are valid
 */
bool VerifyAttestationSet(
    const CAttestationSet& attestations,
    const std::vector<uint8_t>& mikPubkey,
    const std::array<uint8_t, 32>& dnaHash,
    const std::vector<std::vector<uint8_t>>& seedPubkeys,
    int64_t blockTimestamp,
    std::string& error);

// ============================================================================
// SERIALIZATION (on-chain format)
// ============================================================================

/**
 * Build attestation bytes for coinbase scriptSig.
 *
 * Format: [ATTESTATION_MARKER: 0xDA] [count: 1] [entry]...
 * Each entry: [seed_id: 1] [timestamp: 4 LE] [signature: 3309]
 *
 * @param attestations The attestation set
 * @param[out] data Output buffer (appended to)
 * @return true on success
 */
bool BuildAttestationScriptData(
    const CAttestationSet& attestations,
    std::vector<uint8_t>& data);

/**
 * Parse attestation data from coinbase scriptSig bytes.
 *
 * Looks for ATTESTATION_MARKER (0xDA) and extracts attestations.
 *
 * @param data Raw bytes starting at the 0xDA marker
 * @param dataLen Available bytes
 * @param[out] attestations Parsed attestation set
 * @param[out] consumed Number of bytes consumed
 * @return true if parsed successfully
 */
bool ParseAttestationScriptData(
    const uint8_t* data,
    size_t dataLen,
    CAttestationSet& attestations,
    size_t& consumed);

// ============================================================================
// RPC HELPERS
// ============================================================================

/**
 * Parse a digits-only unsigned integer without std::stoi's /
 * std::stoul's throwing behavior. A `seed_id`/`timestamp` field may be
 * empty, non-numeric, or an out-of-range digit run; std::stoi/std::stoul
 * throw std::invalid_argument or std::out_of_range on those inputs, so a
 * non-throwing parse is required here.
 *
 * Rejects (returns false, never throws): an empty string; any non-digit
 * character anywhere in the string (a leading '+'/'-', a decimal point, an
 * exponent letter, interior or leading/trailing whitespace all reject —
 * this is NOT a tolerant parse); a string longer than 10 characters (10
 * digits covers any uint32_t with room to spare, while bounding the
 * accumulation loop); and a syntactically valid unsigned integer that
 * exceeds `maxValue`.
 *
 * @param str input string (untrusted; may be any byte sequence)
 * @param maxValue inclusive upper bound accepted
 * @param[out] out parsed value on success; untouched on failure
 * @return true iff str is exactly one or more ASCII digits, at most 10 of
 *         them, encoding a value <= maxValue
 *
 * Declared here (rather than kept file-static) so the test suite can drive
 * it directly with adversarial byte strings; not intended for general use
 * outside seed_attestation.cpp.
 */
bool ParseUint(const std::string& str, uint64_t maxValue, uint64_t& out);

/**
 * Parse the JSON body of a getmikattestation response (with
 * HTTP headers already stripped) into a CAttestation. Pure string
 * processing — no socket I/O — so the test suite can drive it with
 * hostile/malformed response bodies directly, without a live seed.
 *
 * Uses ParseUint (never throws) for `seed_id` (bounded to NUM_SEEDS-1) and
 * `timestamp` (bounded to UINT32_MAX) instead of the std::stoi/std::stoul
 * this replaces, which could throw on a malformed response.
 *
 * Invariant: never throws for any byte string in `response`. On any
 * malformed, missing, or out-of-range field it sets `error` and returns
 * false instead.
 *
 * @param seedIP the seed's IP, used only to attribute the error message
 * @param response the JSON response body (headers already stripped)
 * @param[out] attestation parsed attestation on success
 * @param[out] error human-readable failure reason
 * @return true on success
 *
 * Declared here for the test suite; not intended for general use outside
 * seed_attestation.cpp.
 */
bool ParseAttestationResponse(
    const std::string& seedIP,
    const std::string& response,
    CAttestation& attestation,
    std::string& error);

/**
 * Request attestation from a single seed node via HTTP RPC.
 *
 * Calls getmikattestation on the seed's RPC port, passing the miner's
 * MIK pubkey and DNA hash. Returns the signed attestation on success.
 *
 * @param seedIP Seed node IP address
 * @param rpcPort Seed node RPC port
 * @param mikPubkey Miner's MIK public key (hex)
 * @param dnaHashHex DNA hash (hex)
 * @param[out] attestation Returned attestation
 * @param[out] error Error message on failure
 * @return true on success
 */
bool RequestAttestation(
    const std::string& seedIP,
    uint16_t rpcPort,
    const std::string& mikPubkeyHex,
    const std::string& dnaHashHex,
    CAttestation& attestation,
    std::string& error);

/**
 * Collect attestations from all seed nodes.
 *
 * Contacts each seed in sequence, collecting attestations.
 * Returns when MIN_ATTESTATIONS are collected or all seeds contacted.
 *
 * @param seedIPs Array of seed node IPs
 * @param rpcPort RPC port for seeds
 * @param mikPubkeyHex Miner's MIK pubkey (hex)
 * @param dnaHashHex DNA hash (hex)
 * @param[out] attestations Collected attestations
 * @param[out] error Error message if insufficient attestations
 * @return true if >= MIN_ATTESTATIONS collected
 */
bool CollectAttestations(
    const std::vector<std::string>& seedIPs,
    uint16_t rpcPort,
    const std::string& mikPubkeyHex,
    const std::string& dnaHashHex,
    CAttestationSet& attestations,
    std::string& error);

} // namespace Attestation

#endif // DILITHION_ATTESTATION_SEED_ATTESTATION_H
