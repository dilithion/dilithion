// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NET_PROTOCOL_H
#define DILITHION_NET_PROTOCOL_H

#include <primitives/block.h>
#include <consensus/params.h>  // Consensus::MAX_BLOCK_SIZE (P2P-5 global message cap)
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace NetProtocol {

/** Network magic bytes - identifies Dilithion network */
static const uint32_t MAINNET_MAGIC = 0xD1714102;  // "DIL" + version
static const uint32_t TESTNET_MAGIC = 0xDAB5BFFA;
static const uint32_t REGTEST_MAGIC = 0xFABFB5DA;
static const uint32_t DILV_MAGIC    = 0xD17FD100;  // DilV chain

/** Protocol version */
static const int PROTOCOL_VERSION = 70011;          // v4.0.18: DNA Phase 1.5 signed sample envelope
static const int MIN_PEER_PROTO_VERSION = 70005;    // DIL: Allow old nodes until attestation activates at 40,000
static const int DILV_MIN_PEER_PROTO_VERSION = 70010; // DilV: Require v4.0.0 (new genesis)

/** DNA Phase 1.5 (v4.0.18): minimum peer version that understands the SMP1
 *  trailer on dnaires. Senders MUST NOT emit the trailer to peers reporting
 *  a negotiated nVersion below this number — older receivers have a payload
 *  cap that would treat the oversized message as misbehaviour. */
static const int DNA_SMP1_MIN_PROTOCOL_VERSION = 70011;

/** Default network port */
static const uint16_t DEFAULT_PORT = 8444;
static const uint16_t TESTNET_PORT = 18444;
static const uint16_t DILV_PORT    = 9444;

/** Message size limits */
static const unsigned int MAX_MESSAGE_SIZE = 32 * 1024 * 1024;  // 32 MB

/**
 * NETH-1 (P2P-5) honest-envelope constants. Every size cap below is derived
 * from what the PRODUCTION serializers (net.cpp Create*Message) can emit, with
 * the widest legal encoding for every CompactSize, so a cap is never narrower
 * than the largest message an honest peer sends (a narrower cap disconnects the
 * honest peer and scores it Misbehaving(20): a network-split bug).
 */
/** Widest CompactSize encoding (0xff marker + uint64). */
static const unsigned int MAX_COMPACTSIZE_BYTES = 9;
/** Block header on the wire: 80-byte core + 64-byte VDF extension (CreateBlockMessage). */
static const unsigned int BLOCK_HEADER_WIRE_MAX = 144;
/**
 * cmpctblock framing beyond the header, for the WORST message the production
 * serializer (CreateCmpctBlockMessage, net.cpp) can emit within the parser's own
 * bounds (ProcessCmpctBlockMessage, net.cpp: prefilled count <= 10000, shortid
 * count <= 100000). Wire order: header, nonce (8), CompactSize(prefilled count),
 * per prefilled { CompactSize(uint16 index), tx }, CompactSize(shortid count),
 * 6 bytes per shortid.
 *  - nonce 8
 *  - prefilled count <= 10000: CompactSize 3 bytes
 *  - each prefilled index is a uint16_t: CompactSize <= 3 bytes, so the indexes
 *    add at most 10000 * 3 beyond the tx bytes (which sit inside the vtx budget)
 *  - shortid count <= 100000: CompactSize 5 bytes
 *  - the shortids themselves (6 bytes each) displace txs of at least 60 bytes
 *    (a tx has >= 1 input and >= 1 output: tx_validation.cpp:210,225), so they
 *    never add bytes beyond the vtx budget.
 * The production constructor prefills only the coinbase (blockencodings.cpp:227),
 * which is far inside this bound; the bound also covers an all-prefilled message.
 * It exceeds every other block-carrying message (block: header + 1 CompactSize
 * of 5; blocktxn: hash 32 + CompactSize 5).
 */
static const unsigned int CMPCTBLOCK_MAX_PREFILLED = 10000;
static const unsigned int CMPCTBLOCK_FRAMING_MAX =
    8 + 3 + CMPCTBLOCK_MAX_PREFILLED * 3 + 5;

/**
 * NETH-1 (P2P-5): the global cap on any inbound protocol message payload,
 * enforced at header parse, BEFORE the payload is accumulated. Buffering
 * invariant (stated precisely): at the first examination of a newly arrived
 * header, at most 24 + one recv chunk is buffered. The chunk is <= 4096 bytes
 * (CConnman::ReceiveMsgBytes does one recv() into a 4096-byte buffer, appends
 * it, then calls ExtractMessages once; connman.cpp, pinned by the source test
 * p2p_size_cap_tests/r2c_receive_loop_appends_one_chunk_per_extract). The rest
 * of an oversized message is never accumulated because the peer is
 * disconnected and the buffer cleared. Port of
 * Bitcoin Core net.h:63 MAX_PROTOCOL_MESSAGE_LENGTH, but derived from
 * consensus instead of Core's literal 4,000,000: the block payload is the vtx
 * byte blob (bounded to <= MAX_BLOCK_SIZE by the P2P parser, net.cpp
 * MAX_BLOCK_VTX_BYTES) plus the largest framing of any block-carrying message.
 * A max "block" is 144 + 5 + 4,194,304 = 4,194,453; the cap is
 * MAX_BLOCK_SIZE + 144 + CMPCTBLOCK_FRAMING_MAX (the widest framing; the cap
 * may be wider than the largest message, never narrower).
 */
static const unsigned int MAX_PROTOCOL_MESSAGE_LENGTH =
    static_cast<unsigned int>(Consensus::MAX_BLOCK_SIZE) + BLOCK_HEADER_WIRE_MAX + CMPCTBLOCK_FRAMING_MAX;
static_assert(MAX_PROTOCOL_MESSAGE_LENGTH <= MAX_MESSAGE_SIZE,
              "the protocol message cap must not exceed the hard MAX_MESSAGE_SIZE ceiling");
static_assert(MAX_PROTOCOL_MESSAGE_LENGTH >=
                  static_cast<unsigned int>(Consensus::MAX_BLOCK_SIZE) + BLOCK_HEADER_WIRE_MAX + MAX_COMPACTSIZE_BYTES,
              "the cap must admit a max-size block with the widest vtx-length CompactSize");

/**
 * NETH-1: per-command payload-size table (defined in net.cpp, consulted at
 * header parse in CConnman::ExtractMessages and again by ProcessMessage).
 * Returns true if `command` is unknown (unknown commands are governed by
 * MAX_PROTOCOL_MESSAGE_LENGTH alone, then ignored after buffering, as in Core)
 * or `payload_size` lies within the command's [min, max] row.
 */
bool IsPayloadSizeAllowedForCommand(const std::string& command, uint32_t payload_size);
/// The `min_size` of the same per-command row IsPayloadSizeAllowedForCommand consults (false: no row). The frame hook in
/// CConnman::ExtractMessages reads the block / blocktxn minimum from here so the two cannot drift.
bool MinPayloadSizeForCommand(const std::string& command, uint32_t& min_size);
static const unsigned int MAX_HEADERS_SIZE = 2000;
// BIP 152 index domain (NETH-1 R2b). getblocktxn indexes and cmpctblock
// shorttxids + prefilledtxn are uint16 positions: 0..0xFFFF, 65536 distinct.
// Core's cmpctblock limit is 65,535 txs (blockencodings.h:121-128 throws above it);
// Dilithion accepts 65,536 because every position 0..65535 is a legal uint16 index.
// For getblocktxn the 65,536 count matches Core's differential decoder exactly.
// One constant for the sender, both parsers and the getblocktxn size row.
static const unsigned int BIP152_INDEX_DOMAIN = 65536;
static const unsigned int GETBLOCKTXN_MAX_INDEXES = BIP152_INDEX_DOMAIN;
// getblocktxn serving depth (NETH-1 R2e). Core net_processing.cpp:121 MAX_BLOCKTXN_DEPTH = 10:
// a requested block at most this many blocks below the tip is answered with a blocktxn;
// anything deeper is answered with the full block through the getdata path.
static const int MAX_BLOCKTXN_DEPTH = 10;
// getheaders/getblocks locator bound (NETH-1 R2e). ONE constant for the parser bound,
// the getheaders/getblocks size row and the locator builder, so they cannot drift.
// The exponential builder (CHeadersManager::GetLocatorImpl) stops at
// MAX_LOCATOR_HASHES - 1 entries, leaving the one slot RequestHeaders uses when it
// prepends hashStart, so the largest honest locator is exactly MAX_LOCATOR_HASHES.
// Core's MAX_LOCATOR_SZ is 101; 33 is well inside it and no honest sender approaches it.
static const unsigned int MAX_LOCATOR_HASHES = 33;
static const unsigned int LOCATOR_BUILDER_MAX_HASHES = MAX_LOCATOR_HASHES - 1;

static const unsigned int MAX_INV_SIZE = 50000;

/** Network services */
enum ServiceFlags : uint64_t {
    NODE_NONE = 0,
    NODE_NETWORK = (1 << 0),      // Can serve full blocks
    NODE_BLOOM = (1 << 2),        // Supports bloom filtering
    NODE_WITNESS = (1 << 3),      // Supports witness data
    NODE_NETWORK_LIMITED = (1 << 10),  // Limited history
};

/** Message types */
enum MessageType {
    MSG_VERSION,
    MSG_VERACK,
    MSG_PING,
    MSG_PONG,
    MSG_GETADDR,
    MSG_ADDR,
    MSG_INV,
    MSG_GETDATA,
    MSG_BLOCK,
    MSG_TX,
    MSG_GETHEADERS,
    MSG_HEADERS,
    MSG_GETBLOCKS,
    MSG_MEMPOOL,
    MSG_REJECT,
    MSG_SENDHEADERS,  // BIP 130: Request headers-first block announcements
    MSG_SENDCMPCT,    // BIP 152: Request compact block relay
    MSG_CMPCTBLOCK,   // BIP 152: Compact block message
    MSG_GETBLOCKTXN,  // BIP 152: Request missing transactions
    MSG_BLOCKTXN,     // BIP 152: Missing transactions response

    // Digital DNA protocol extensions
    MSG_DNA_LATENCY_PING,   // Latency measurement request (decentralized)
    MSG_DNA_LATENCY_PONG,   // Latency measurement response
    MSG_DNA_TIME_SYNC,      // Clock drift measurement exchange
    MSG_DNA_BW_TEST,        // Bandwidth measurement payload
    MSG_DNA_BW_RESULT,      // Bandwidth measurement result (signed)
    MSG_DNA_IDENT_REQ,      // Request DNA identity by MIK (20 bytes)
    MSG_DNA_IDENT_RES,      // Response with serialized DNA identity

    // Phase 2: DNA Verification & Attestation protocol
    MSG_DNA_VERIFY_CHALL,   // Verification challenge (verifier → target)
    MSG_DNA_VERIFY_RESP,    // Verification response (target → verifier)
    MSG_DNA_VERIFY_ATTEST,  // Signed attestation broadcast (verifier → network)
};

/** Inventory vector types */
enum InvType {
    MSG_TX_INV = 1,
    MSG_BLOCK_INV = 2,
    MSG_FILTERED_BLOCK = 3,
    MSG_CMPCT_BLOCK = 4,
};

/** Network message header (24 bytes) */
struct CMessageHeader {
    uint32_t magic;           // Network identifier
    char command[12];         // Command string (null-padded)
    uint32_t payload_size;    // Payload size in bytes
    uint32_t checksum;        // First 4 bytes of SHA256(SHA256(payload))

    CMessageHeader() : magic(0), payload_size(0), checksum(0) {
        memset(command, 0, sizeof(command));
    }

    bool IsValid(uint32_t expected_magic) const {
        // NET-017 FIX: Validate no embedded null bytes in command
        // Commands like "version\0xxxx" should be rejected

        // Check magic and payload size
        if (magic != expected_magic) return false;
        if (payload_size > MAX_MESSAGE_SIZE) return false;

        // Ensure last byte is null-terminated
        if (command[11] != 0) return false;

        // Check for embedded null bytes before the end
        // Find the actual string length
        size_t cmd_len = strnlen(command, 12);

        // If there are any non-null bytes after the first null, reject
        for (size_t i = cmd_len; i < 11; i++) {
            if (command[i] != 0) {
                return false;  // Embedded null followed by non-null data
            }
        }

        return true;
    }

    std::string GetCommand() const {
        return std::string(command, strnlen(command, 12));
    }

    void SetCommand(const std::string& cmd) {
        memset(command, 0, sizeof(command));
        strncpy(command, cmd.c_str(), sizeof(command) - 1);
    }
};

/** Inventory vector */
struct CInv {
    uint32_t type;
    uint256 hash;

    CInv() : type(0) {}
    CInv(uint32_t type_in, const uint256& hash_in) : type(type_in), hash(hash_in) {}

    bool operator==(const CInv& other) const {
        return type == other.type && hash == other.hash;
    }

    bool operator<(const CInv& other) const {
        if (type != other.type) return type < other.type;
        return hash < other.hash;
    }

    std::string ToString() const;
};

/** Network address with timestamp */
struct CAddress {
    uint32_t time;            // Last seen time
    uint64_t services;        // Service flags
    uint8_t ip[16];          // IPv6 address (IPv4 mapped)
    uint16_t port;           // Port number

    CAddress() : time(0), services(NODE_NONE), port(0) {
        memset(ip, 0, sizeof(ip));
    }

    void SetIPv4(uint32_t ipv4) {
        // IPv4-mapped IPv6 address (::ffff:x.x.x.x)
        memset(ip, 0, 10);
        ip[10] = 0xff;
        ip[11] = 0xff;
        // Store in network byte order (big-endian)
        ip[12] = (ipv4 >> 24) & 0xFF;
        ip[13] = (ipv4 >> 16) & 0xFF;
        ip[14] = (ipv4 >> 8) & 0xFF;
        ip[15] = ipv4 & 0xFF;
    }

    void SetIPv6(const uint8_t ipv6[16]) {
        memcpy(ip, ipv6, 16);
    }

    bool IsIPv4() const {
        return memcmp(ip, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0;
    }

    // Set address from IPv4 or IPv6 string (implementation in protocol.cpp)
    bool SetFromString(const std::string& ipStr);

    // BUG #125 FIX: Check if address is null/unset
    bool IsNull() const {
        static const uint8_t zeros[16] = {0};
        return memcmp(ip, zeros, 16) == 0 && port == 0;
    }

    // NET-015 FIX: Validate IP address for P2P networking
    bool IsRoutable() const {
        // Check if IPv4-mapped address
        if (memcmp(ip, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0) {
            // Extract IPv4 address
            uint32_t ipv4 = (ip[12] << 24) | (ip[13] << 16) | (ip[14] << 8) | ip[15];

            // Reject loopback (127.0.0.0/8)
            if ((ipv4 & 0xFF000000) == 0x7F000000) return false;

            // Reject private networks
            if ((ipv4 & 0xFF000000) == 0x0A000000) return false;  // 10.0.0.0/8
            if ((ipv4 & 0xFFF00000) == 0xAC100000) return false;  // 172.16.0.0/12
            if ((ipv4 & 0xFFFF0000) == 0xC0A80000) return false;  // 192.168.0.0/16

            // Reject multicast (224.0.0.0/4)
            if ((ipv4 & 0xF0000000) == 0xE0000000) return false;

            // Reject broadcast
            if (ipv4 == 0xFFFFFFFF) return false;

            // Reject 0.0.0.0
            if (ipv4 == 0) return false;

            return true;
        }

        // For pure IPv6, reject loopback (::1)
        static const uint8_t ipv6_loopback[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        if (memcmp(ip, ipv6_loopback, 16) == 0) return false;

        // Reject all-zeros
        static const uint8_t ipv6_zero[16] = {0};
        if (memcmp(ip, ipv6_zero, 16) == 0) return false;

        // Reject link-local (fe80::/10)
        if (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) return false;

        // Reject unique-local (fc00::/7)
        if ((ip[0] & 0xfe) == 0xfc) return false;

        // Reject documentation (2001:db8::/32)
        if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8) return false;

        // Reject IPv6 multicast (ff00::/8)
        if (ip[0] == 0xff) return false;

        return true;  // Accept other IPv6 addresses
    }

    std::string ToStringIP() const;
    std::string ToString() const;
};

/** Version message data */
struct CVersionMessage {
    int32_t version;          // Protocol version
    uint64_t services;        // Service flags
    int64_t timestamp;        // Current time
    CAddress addr_recv;       // Receiving node's address
    CAddress addr_from;       // Sending node's address
    uint64_t nonce;          // Random nonce
    std::string user_agent;   // Client version string
    int32_t start_height;     // Last block height
    bool relay;              // Relay transactions
    uint256 genesis_hash;     // Genesis block hash (v1.4.2+) - prevents cross-chain connections

    // BUG #50 FIX: Accept blockchain height parameter (Bitcoin Core pattern)
    // Defaults to 0 for backward compatibility, but should be set to actual height
    explicit CVersionMessage(int32_t blockchain_height = 0);
    std::string ToString() const;
};

/** Ping/Pong message */
struct CPingPong {
    uint64_t nonce;

    CPingPong() : nonce(0) {}
    CPingPong(uint64_t nonce_in) : nonce(nonce_in) {}
};

/** GETHEADERS message - request block headers */
struct CGetHeadersMessage {
    std::vector<uint256> locator;  // Block locator hashes (exponential backoff)
    uint256 hashStop;              // Stop hash (0 = get all)

    CGetHeadersMessage() {}
    CGetHeadersMessage(const std::vector<uint256>& locator_in, const uint256& hashStop_in = uint256())
        : locator(locator_in), hashStop(hashStop_in) {}
};

/** HEADERS message - block headers response */
struct CHeadersMessage {
    std::vector<CBlockHeader> headers;  // Block headers (max 2000)

    CHeadersMessage() {}
    explicit CHeadersMessage(const std::vector<CBlockHeader>& headers_in)
        : headers(headers_in) {}
};

/** Message command strings */
inline const char* GetMessageCommand(MessageType type) {
    switch (type) {
        case MSG_VERSION: return "version";
        case MSG_VERACK: return "verack";
        case MSG_PING: return "ping";
        case MSG_PONG: return "pong";
        case MSG_GETADDR: return "getaddr";
        case MSG_ADDR: return "addr";
        case MSG_INV: return "inv";
        case MSG_GETDATA: return "getdata";
        case MSG_BLOCK: return "block";
        case MSG_TX: return "tx";
        case MSG_GETHEADERS: return "getheaders";
        case MSG_HEADERS: return "headers";
        case MSG_GETBLOCKS: return "getblocks";
        case MSG_MEMPOOL: return "mempool";
        case MSG_REJECT: return "reject";
        case MSG_SENDHEADERS: return "sendheaders";
        case MSG_SENDCMPCT: return "sendcmpct";
        case MSG_CMPCTBLOCK: return "cmpctblock";
        case MSG_GETBLOCKTXN: return "getblocktxn";
        case MSG_BLOCKTXN: return "blocktxn";
        case MSG_DNA_LATENCY_PING: return "dnalping";
        case MSG_DNA_LATENCY_PONG: return "dnalpong";
        case MSG_DNA_TIME_SYNC: return "dnatsync";
        case MSG_DNA_BW_TEST: return "dnabwtest";
        case MSG_DNA_BW_RESULT: return "dnabwres";
        case MSG_DNA_IDENT_REQ: return "dnaireq";
        case MSG_DNA_IDENT_RES: return "dnaires";
        case MSG_DNA_VERIFY_CHALL: return "dnavchall";
        case MSG_DNA_VERIFY_RESP: return "dnavresp";
        case MSG_DNA_VERIFY_ATTEST: return "dnavatts";
        default: return "unknown";
    }
}

/** Get current network magic (mainnet by default) */
extern uint32_t g_network_magic;

/**
 * NETH-1: the production "version" payload serializer (CNetMessageProcessor::
 * SerializeVersionMessage forwards here). Exposed so the honest-envelope tests
 * can build the largest legal version message with the PRODUCTION serializer.
 */
std::vector<uint8_t> SerializeVersionPayload(const CVersionMessage& msg);

/** reject payload (BIP 61): var_str(command) || uint8(code) || var_str(reason).
 *  The serializer used by SendRejectMessage; command is written at most
 *  REJECT_COMMAND_MAX bytes and reason at most REJECT_REASON_MAX bytes. */
static const size_t REJECT_COMMAND_MAX = 12;
static const size_t REJECT_REASON_MAX = 200;
std::vector<uint8_t> SerializeRejectPayload(const std::string& command, uint8_t code,
                                            const std::string& reason);

} // namespace NetProtocol

#endif // DILITHION_NET_PROTOCOL_H
