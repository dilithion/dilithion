// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_PRIMITIVES_BLOCK_H
#define DILITHION_PRIMITIVES_BLOCK_H

#include <cstring>
#include <cstdint>
#include <vector>
#include <string>
#include <iosfwd>
#include <primitives/hash_memo.h>

/** 256-bit hash */
class uint256 {
public:
    uint8_t data[32];
    
    uint256() { memset(data, 0, 32); }
    
    bool IsNull() const {
        for (int i = 0; i < 32; i++)
            if (data[i] != 0) return false;
        return true;
    }
    
    // CRITICAL-6 FIX: Document operator< byte order to prevent PoW misuse
    // WARNING: This operator uses LITTLE-ENDIAN byte order (memcmp)
    // ONLY use for STL containers (std::map, std::set, etc.)
    // NEVER use for PoW validation - use HashLessThan() instead
    // PoW requires BIG-ENDIAN comparison (MSB first)
    bool operator<(const uint256& other) const {
        return memcmp(data, other.data, 32) < 0;
    }
    
    bool operator==(const uint256& other) const {
        return memcmp(data, other.data, 32) == 0;
    }

    bool operator!=(const uint256& other) const {
        return memcmp(data, other.data, 32) != 0;
    }

    uint8_t* begin() { return data; }
    const uint8_t* begin() const { return data; }
    uint8_t* end() { return data + 32; }
    const uint8_t* end() const { return data + 32; }
    
    std::string GetHex() const;
    void SetHex(const std::string& str);
};

// Stream output operator for Boost.Test (defined in block.cpp)
std::ostream& operator<<(std::ostream& os, const uint256& h);

// ---------------------------------------------------------------------------
// Canonical little-endian 32-bit serialization primitives (WF-1).
//
// The block-header hash preimage MUST be byte-identical on every architecture.
// These helpers write a uint32_t in explicit little-endian byte order (LSB
// first) regardless of host endianness — matching the house idiom already used
// by transaction.cpp (SerializeUint32) and digital_dna.cpp (write_u32).
//
// ALL header-serialization sites (primitives/block.cpp canonical serializer,
// node/genesis.cpp mining helper, net/blockencodings.cpp compact-block wire,
// miner/controller.cpp hot-loop buffer) MUST route their nVersion/nTime/nBits/
// nNonce bytes through these so they agree byte-for-byte. On little-endian
// hosts the emitted bytes are identical to the previous host-endian copy, so
// the frozen genesis hash and every existing block hash are unchanged.
// ---------------------------------------------------------------------------

/** Write a uint32_t in little-endian order into a raw 4-byte buffer. */
inline void WriteLE32(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>(v);
    dst[1] = static_cast<uint8_t>(v >> 8);
    dst[2] = static_cast<uint8_t>(v >> 16);
    dst[3] = static_cast<uint8_t>(v >> 24);
}

/** Append a uint32_t in little-endian order to a byte vector. */
inline void AppendLE32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 24));
}

/** Write a uint64_t in little-endian order into a raw 8-byte buffer. */
inline void WriteLE64(uint8_t* dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = static_cast<uint8_t>(v >> (i * 8));
}

/** Append a uint64_t in little-endian order to a byte vector. */
inline void AppendLE64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; i++) out.push_back(static_cast<uint8_t>(v >> (i * 8)));
}

/** Read a uint32_t stored little-endian from a raw 4-byte buffer. */
inline uint32_t ReadLE32(const uint8_t* src) {
    return static_cast<uint32_t>(src[0])
         | (static_cast<uint32_t>(src[1]) << 8)
         | (static_cast<uint32_t>(src[2]) << 16)
         | (static_cast<uint32_t>(src[3]) << 24);
}

/** Read a uint64_t stored little-endian from a raw 8-byte buffer. */
inline uint64_t ReadLE64(const uint8_t* src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= static_cast<uint64_t>(src[i]) << (i * 8);
    return v;
}

/** Helper function to construct uint256 from hex string (like Bitcoin Core's uint256S) */
inline uint256 uint256S(const std::string& str) {
    uint256 result;
    result.SetHex(str);
    return result;
}

class CBlockHeader {
public:
    // --- Legacy fields (80 bytes, all versions) ---
    int32_t nVersion;
    uint256 hashPrevBlock;
    uint256 hashMerkleRoot;
    uint32_t nTime;
    uint32_t nBits;
    uint32_t nNonce;

    // --- VDF fields (64 bytes, version >= 4 only) ---
    uint256 vdfOutput;       // 32 bytes - VDF computation result
    uint256 vdfProofHash;    // 32 bytes - SHA3-256(full VDF proof)

    // VDF block version threshold.
    static constexpr int32_t VDF_VERSION = 4;

    CBlockHeader() { SetNull(); }

    void SetNull() {
        nVersion = 0;
        hashPrevBlock = uint256();
        hashMerkleRoot = uint256();
        nTime = 0;
        nBits = 0;
        nNonce = 0;
        vdfOutput = uint256();
        vdfProofHash = uint256();
        InvalidateCache();
    }

    bool IsNull() const { return (nBits == 0); }

    /** True if this block uses VDF consensus (version >= 4). */
    bool IsVDFBlock() const { return nVersion >= VDF_VERSION; }

    /** Serialized header size: 80 bytes (legacy) or 144 bytes (VDF). */
    size_t GetHeaderSize() const { return IsVDFBlock() ? 144 : 80; }

    /** Serialize the header into a byte vector (version-aware). */
    std::vector<uint8_t> SerializeHeader() const;

    /** Return the block hash (RandomX of the 80-byte header for legacy
     *  blocks, SHA3-256 of the 144-byte header for VDF blocks), memoised.
     *
     *  CON-19 (sibling of BKL-01): the memo used to be a `mutable uint256` +
     *  plain `mutable bool fHashCached`, so N threads sharing one header
     *  (CBlockIndex::header, HeaderWithChainWork, a CBlock held by shared_ptr
     *  in the validation queue) raced on the flag and on the 32 hash bytes.
     *  It is now a CHashMemo (primitives/hash_memo.h): any number of threads
     *  may call GetHash() concurrently on one shared header; exactly one fills
     *  the cache and publishes it with release semantics; the rest return
     *  their own identical recompute. First call is slow for legacy headers
     *  (RandomX), subsequent calls are instant.
     *
     *  The memo is NOT invalidated by direct writes to the public fields. A
     *  site that writes any field after this header may have been hashed MUST
     *  call InvalidateCache() before the next GetHash() (the miner's nonce
     *  write, the VDF miner's timestamp rewrite and genesis mining do; every
     *  other production writer builds a fresh, never-hashed object). Copies
     *  (copy-constructor, assignment, CBlock(const CBlockHeader&),
     *  CBlockIndex::header) carry a published memo across, so a stale memo on
     *  the source would be inherited — which is why the rule above is on the
     *  WRITE, not on the copy. */
    uint256 GetHash() const;

    /** Compute the block hash from the current fields without touching the
     *  memo. Pure: safe from any thread on a const object. GetHash() returns
     *  exactly this value. */
    uint256 ComputeHash() const;

    // GetFastHash() - SHA3-256 hash for header identification (FAST: <0.01ms)
    // Use for map lookups when you don't need the canonical RandomX hash
    uint256 GetFastHash() const;

    /** Drop the memo. Call after modifying any header field on an object that
     *  may already have been hashed. Exclusive access required (it is a
     *  mutation, like the field write it follows). */
    void InvalidateCache() { m_hashMemo.Invalidate(); }

    /** True iff GetHash() would return a published memo without computing. */
    bool HasCachedHash() const { return m_hashMemo.IsValid(); }

    /** TEST SEAM. Install `h` as the memoised hash without computing it, so a
     *  unit-test binary that never initialised the RandomX VM can drive code
     *  that calls GetHash() on legacy headers. Exclusive access required.
     *  Production code must never call this: a primed hash is not checked
     *  against the fields. */
    void SetCachedHashForTest(const uint256& h) { m_hashMemo.Prime(h); }

private:
    /** CON-19: the block-hash memo. Private so nothing can read the bytes
     *  without the acquire-load, or write them without the CAS. */
    mutable CHashMemo<uint256> m_hashMemo;
};

// ---------------------------------------------------------------------------
// Miner hot-loop header assembly (WF-1).
//
// The mining controller builds the 80-byte legacy PoW preimage directly into a
// raw buffer at fixed offsets (it cannot allocate a std::vector per nonce). This
// helper is the single canonical assembler for that buffer, routing the four
// 32-bit scalars through WriteLE32 so the miner's PoW input is byte-identical to
// the validator's CBlockHeader::SerializeHeader() for a legacy (80-byte) header.
// Both miner/controller.cpp AND the WF-1 differential test call THIS function, so
// the test drives the real production assembly (no hand-copied mirror).
//
// `dst` MUST point to at least MINING_HEADER_SIZE (80) writable bytes. `nonce32` is
// written at MINING_HEADER_NONCE_OFFSET (76) — the field the hot loop mutates each
// iteration; h.nNonce is ignored.
//
// K1: every offset below is a named constant because the bare literals were hand-copied
// into several unrelated files and only some of them got unified. Any new site that needs
// the legacy 80-byte layout MUST call WriteMiningHeaderLE() / WriteMiningNonceLE() (or use
// these constants), never re-type the numbers.

/**
 * Byte offset of the nonce field inside the 80-byte legacy PoW preimage.
 *
 * SINGLE SOURCE OF TRUTH. This constant used to be duplicated as a bare `76`
 * literal in miner/controller.cpp's hot loop, which is written on EVERY nonce
 * iteration while WriteMiningHeaderLE below only runs on a template change. A
 * mutation run proved that duplicate was completely untested: changing the hot
 * loop's `header + 76` to `header + 72` left the whole WF-1 suite green, and
 * the real-world consequence is total — the miner would hash a buffer that
 * disagrees with the header it submits, so every block it finds is rejected.
 * Both writers now go through the offset below, so there is one place to get
 * wrong and it is covered by miner_nonce_write_tests.
 */
static constexpr size_t MINING_HEADER_NONCE_OFFSET = 76;

/**
 * The remaining offsets of the legacy 80-byte PoW preimage, named for the same
 * reason as MINING_HEADER_NONCE_OFFSET above: the bare literals were hand-copied
 * into several unrelated files (net/blockencodings.cpp among them) and only some
 * of the copies were ever unified. Any new site needing this layout MUST call
 * WriteMiningHeaderLE() or use these constants — never re-type the numbers.
 */
static constexpr size_t MINING_HEADER_VERSION_OFFSET  = 0;
static constexpr size_t MINING_HEADER_PREVHASH_OFFSET = 4;
static constexpr size_t MINING_HEADER_MERKLE_OFFSET   = 36;
static constexpr size_t MINING_HEADER_TIME_OFFSET     = 68;
static constexpr size_t MINING_HEADER_BITS_OFFSET     = 72;
static constexpr size_t MINING_HEADER_SIZE            = 80;

/**
 * Rewrite ONLY the nonce field of an already-assembled 80-byte mining header.
 * This is the per-iteration write in the miner hot loop.
 */
inline void WriteMiningNonceLE(uint8_t* dst, uint32_t nonce32) {
    WriteLE32(dst + MINING_HEADER_NONCE_OFFSET, nonce32);
}

inline void WriteMiningHeaderLE(uint8_t* dst, const CBlockHeader& h, uint32_t nonce32) {
    WriteLE32(dst + MINING_HEADER_VERSION_OFFSET, static_cast<uint32_t>(h.nVersion));
    memcpy(dst + MINING_HEADER_PREVHASH_OFFSET, h.hashPrevBlock.begin(), 32);
    memcpy(dst + MINING_HEADER_MERKLE_OFFSET, h.hashMerkleRoot.begin(), 32);
    WriteLE32(dst + MINING_HEADER_TIME_OFFSET, h.nTime);
    WriteLE32(dst + MINING_HEADER_BITS_OFFSET, h.nBits);
    WriteMiningNonceLE(dst, nonce32);
}

class CBlock : public CBlockHeader {
public:
    std::vector<uint8_t> vtx;

    CBlock() { SetNull(); }
    CBlock(const CBlockHeader &header) {
        SetNull();
        *(static_cast<CBlockHeader*>(this)) = header;
    }

    void SetNull() {
        CBlockHeader::SetNull();
        vtx.clear();
    }
};

#endif
