// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_RPC_WEBSOCKET_H
#define DILITHION_RPC_WEBSOCKET_H

#include <string>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <map>
#include <mutex>
#include <set>
#include <utility>
#include <vector>
#include <atomic>
#include <thread>

// Forward declarations for OpenSSL types (same pattern as ssl_wrapper.h)
struct ssl_st;
typedef struct ssl_st SSL;

/**
 * Phase 4: WebSocket Server for Real-Time Updates
 * 
 * Implements WebSocket protocol (RFC 6455) for bidirectional communication.
 * Supports:
 * - WebSocket handshake
 * - Frame encoding/decoding
 * - Text and binary messages
 * - Ping/pong for keepalive
 * - Close handshake
 *
 * THREADING: ONE thread, serving ONE client at a time. ServerThread accepts a
 * connection and runs HandleClient for it inline, for the whole life of that
 * connection; the next client waits in the listen backlog until it ends. So
 * one connected client -- handshaking, idle, or mid-frame -- holds the
 * transport for everyone else. The bounds below keep an UNFINISHED handshake
 * or frame from holding it for long; an authenticated client that simply
 * stays connected and idle still holds it until it disconnects.
 *
 * Bounds: the opening handshake must complete within HANDSHAKE_DEADLINE and
 * MAX_HANDSHAKE_BYTES; once a frame's first byte has arrived, the rest of
 * that frame must arrive within FRAME_DEADLINE. Stop() interrupts every
 * client read, handshaking or not.
 *
 * Frames are refused, with a 1002 close, unless they are FIN, masked, carry
 * no RSV bits and a known opcode, and (for control frames) at most 125
 * payload bytes. Fragmented messages are not reassembled.
 */
class CWebSocketServer {
public:
    /**
     * WebSocket frame opcodes
     */
    enum class Opcode {
        CONTINUATION = 0x0,
        TEXT = 0x1,
        BINARY = 0x2,
        CLOSE = 0x8,
        PING = 0x9,
        PONG = 0xA
    };

    /**
     * Who a connection authenticated as. Fixed by the handshake callback when
     * the connection is accepted and handed back, unchanged, with every message
     * the connection sends. The transport stores it and decides nothing on it;
     * the policy (credentials, permissions, rate limits) is the callbacks'.
     */
    struct ClientSession {
        std::string client_ip;
        std::string username;
        uint32_t permissions{0};
        // Non-empty when the client authenticated with a same-origin session
        // token. A token expires; the message callback re-validates it.
        std::string session_token;
    };

    /**
     * WebSocket connection state.
     *
     * OWNERSHIP: shared. The thread serving the connection (HandleClient)
     * holds a reference for as long as it runs and is the ONLY code that
     * closes the socket and frees the SSL object, under m_connections_mutex.
     * m_connections holds a second reference while the connection is open;
     * CloseConnection() and Stop() only shut the socket down and flag it, so
     * the serving thread never reads through a destroyed object or a closed
     * (and possibly reused) descriptor.
     */
    struct WebSocketConnection {
        int socket_fd;
        SSL* ssl;  // Phase 3: SSL connection if TLS enabled
        bool is_ssl;
        bool handshake_complete;
        std::string client_ip;
        std::string subprotocol;
        ClientSession session;
        // Set once a close frame has been sent (under m_connections_mutex):
        // CloseConnection is idempotent and never sends a second one.
        bool close_sent{false};
        // Set by CloseConnection / a failed write: the serving thread's next
        // read returns at once and the connection ends.
        std::atomic<bool> closing{false};

        WebSocketConnection() : socket_fd(-1), ssl(nullptr), is_ssl(false),
                               handshake_complete(false) {}
    };

    /**
     * An opening handshake, parsed. Header names are lower-cased; values have
     * surrounding blanks trimmed. Repeated headers are kept, in order, so a
     * policy can refuse a duplicate instead of silently taking one of them.
     */
    struct HandshakeRequest {
        std::string method;
        std::string target;
        std::string version;
        std::vector<std::pair<std::string, std::string>> headers;

        /** Every value of header `lower_name` (lower-case), in request order. */
        std::vector<std::string> Values(const std::string& lower_name) const;
    };

    /**
     * Parse an opening handshake strictly: CRLF line endings, a request line of
     * exactly three parts, "name: value" header lines with a token name, no
     * obsolete line folding, and nothing after the blank line that ends the
     * header block. Returns false on anything else.
     */
    static bool ParseHandshakeRequest(const std::string& raw, HandshakeRequest& out);

    /**
     * Handshake policy, run on a well-formed opening handshake BEFORE any 101
     * is sent. Return true to accept, after filling `session`; return false to
     * refuse, with `reject_response` holding the complete HTTP response to send
     * back (the connection is then closed). With NO handshake callback set,
     * every handshake is refused: the transport is closed by default.
     */
    using HandshakeCallback = std::function<bool(const std::string& raw_request,
                                                 const HandshakeRequest& request,
                                                 const std::string& client_ip,
                                                 ClientSession& session,
                                                 std::string& reject_response)>;

    /**
     * Message callback type
     * Called when a message is received from a WebSocket client, with the
     * session its connection's handshake established.
     */
    using MessageCallback = std::function<void(int connection_id, const ClientSession& session,
                                               const std::string& message, bool is_text)>;

    /**
     * Largest opening handshake accepted, in bytes (request line + headers +
     * the terminating blank line). Enforced on the COMPLETED block: no read
     * asks for more than the bytes still allowed.
     */
    static constexpr size_t MAX_HANDSHAKE_BYTES = 8192;

    /**
     * The whole opening handshake must arrive within this time of the
     * connection being accepted: an absolute deadline, not a per-read
     * inactivity timeout (the HTTP transport's 10 s, RPC-017).
     */
    static constexpr std::chrono::seconds HANDSHAKE_DEADLINE{10};

    /**
     * Once the first byte of a frame has arrived, the rest of that frame
     * (header, extended length, mask, payload) must arrive within this time.
     * Waiting for a frame to START is not bounded: an idle connection is legal.
     */
    static constexpr std::chrono::seconds FRAME_DEADLINE{30};

    /** RFC 6455 section 7.4.1 close status codes this server sends. */
    static constexpr uint16_t CLOSE_PROTOCOL_ERROR = 1002;
    static constexpr uint16_t CLOSE_MESSAGE_TOO_BIG = 1009;

    /**
     * Largest frame payload accepted, in bytes. The same 2 MiB bound the HTTP
     * transport puts on a JSON-RPC body (MAX_JSONRPC_BODY_SIZE in
     * CRPCServer::HandleClient). A larger declared length closes the connection
     * before anything is allocated for it.
     */
    static constexpr uint64_t MAX_FRAME_PAYLOAD = 2 * 1024 * 1024;

    /**
     * Constructor
     * @param port WebSocket server port (default: same as RPC port + 1)
     */
    explicit CWebSocketServer(uint16_t port);

    /**
     * Destructor
     */
    ~CWebSocketServer();

    /**
     * Start WebSocket server
     * @return true if started successfully, false on error
     */
    bool Start();

    /**
     * Stop WebSocket server
     */
    void Stop();

    /**
     * Check if server is running
     */
    bool IsRunning() const { return m_running; }

    /**
     * Set message callback
     * @param callback Function called when message is received
     */
    void SetMessageCallback(MessageCallback callback) { m_message_callback = callback; }

    /**
     * Set the handshake policy. Must be set before Start(); until it is, every
     * handshake is refused.
     */
    void SetHandshakeCallback(HandshakeCallback callback) { m_handshake_callback = callback; }

    /**
     * Send message to WebSocket client
     * Note: Named SendToClient instead of SendMessage to avoid Windows API macro conflict
     * @param connection_id Connection ID
     * @param message Message to send
     * @param is_text true for text message, false for binary
     * @return true if sent successfully, false on error
     */
    bool SendToClient(int connection_id, const std::string& message, bool is_text = true);

    /**
     * Broadcast message to all connected clients
     * @param message Message to broadcast
     * @param is_text true for text message, false for binary
     * @return Number of clients message was sent to
     */
    size_t BroadcastMessage(const std::string& message, bool is_text = true);

    /**
     * Close WebSocket connection. Idempotent: a connection already closed (or
     * never opened) is left alone, and at most one close frame is ever sent.
     * Sends a close frame (with `status` when nonzero), shuts the socket's
     * sending side and ends the connection; the thread serving it closes the
     * socket.
     * @param connection_id Connection ID
     * @param status RFC 6455 close status code, 0 for none
     */
    void CloseConnection(int connection_id, uint16_t status = 0);

    /**
     * Get number of connected clients
     */
    size_t GetConnectionCount() const;

    /**
     * Phase 3: Initialize SSL/TLS for WebSocket
     * @param cert_file Path to certificate file
     * @param key_file Path to private key file
     * @return true if initialized successfully
     */
    bool InitializeSSL(const std::string& cert_file, const std::string& key_file);

private:
    uint16_t m_port;
    std::atomic<bool> m_running{false};
    // Atomic: Stop() retires it while ServerThread reads it for accept().
    std::atomic<int> m_server_socket;
    std::thread m_server_thread;

    // Open (upgraded) connections, by id. Guarded by m_connections_mutex.
    std::map<int, std::shared_ptr<WebSocketConnection>> m_connections;
    // EVERY accepted client socket not yet closed -- handshaking or upgraded
    // -- so Stop() can shut each one down. A socket enters when HandleClient
    // starts and leaves when HandleClient closes it, both under
    // m_connections_mutex, which is also held while Stop() shuts sockets
    // down: Stop() never touches a descriptor after it has been closed.
    std::set<int> m_live_sockets;
    mutable std::mutex m_connections_mutex;
    int m_next_connection_id;
    
    // Message callback
    MessageCallback m_message_callback;

    // Handshake policy (unset = refuse every handshake)
    HandshakeCallback m_handshake_callback;

    // Phase 3: SSL support
    std::unique_ptr<class CSSLWrapper> m_ssl_wrapper;
    bool m_ssl_enabled;

    /**
     * Server thread function
     */
    void ServerThread();

    /**
     * Handle new client connection
     * @param client_socket Client socket file descriptor
     */
    void HandleClient(int client_socket);

    /**
     * Perform WebSocket handshake
     * @param request HTTP request string
     * @param connection Connection to complete handshake for
     * @return true if handshake successful, false on error
     */
    bool PerformHandshake(const std::string& request, WebSocketConnection& connection);

    /** What ReadFrame got. */
    enum class FrameResult {
        OK,              // a complete, well-formed frame
        CLOSED,          // the connection ended, a deadline passed, or Stop()
        PROTOCOL_ERROR,  // refused frame: answer with a 1002 close
        TOO_BIG,         // declared payload over MAX_FRAME_PAYLOAD: 1009 close
    };

    /**
     * Read one client frame. Waits as long as it takes for the frame's first
     * byte; the rest must arrive within FRAME_DEADLINE. Checks the header
     * (FIN, RSV, mask, opcode, control-frame length, size cap) before reading
     * or allocating anything for the payload.
     */
    FrameResult ReadFrame(WebSocketConnection& connection, std::string& frame_data, Opcode& opcode);

    /**
     * Read up to `size` bytes, giving up at `deadline` (nullptr: no
     * deadline). Waits in slices of at most IO_SLICE and re-checks between
     * them whether the server is stopping or the connection is closing, so
     * Stop() is seen promptly whether or not shutdown() wakes a blocked read
     * on this platform. Returns the bytes read, or <= 0 (closed, error,
     * deadline passed, stopping). The wait is CSock::Wait (select), which
     * enforces the select() descriptor range: a descriptor outside it ends
     * the connection.
     */
    int ReadWithin(WebSocketConnection& connection, void* buffer, int size,
                   const std::chrono::steady_clock::time_point* deadline);

    /**
     * Read exactly `len` bytes by `deadline` (a read may return fewer; this loops).
     * @return false if the connection ends, errors, or the deadline passes first
     */
    bool ReadExact(WebSocketConnection& connection, void* buffer, size_t len,
                   const std::chrono::steady_clock::time_point& deadline);

    /** Longest single wait inside ReadWithin. */
    static constexpr std::chrono::milliseconds IO_SLICE{200};

    /**
     * Write one frame to an OPEN connection, under m_connections_mutex (every
     * write is, so frames from different threads never interleave and no
     * write races the socket's close). False if the connection is not open
     * or the write fails; a failed write ends the connection.
     */
    bool SendFrame(int connection_id, const std::string& data, Opcode opcode);

    /**
     * End of a connection, from the thread that served it: forget it
     * (m_connections, m_live_sockets), stop sending, discard what the client
     * is still sending for a moment (a close with unread input becomes a
     * reset that can destroy the reply just sent), then close the socket and
     * free the SSL object. The only place a client socket is closed.
     */
    void ReleaseConnection(const std::shared_ptr<WebSocketConnection>& connection, int connection_id);

    /** Send a complete HTTP response during the handshake (best effort). */
    void SendHandshakeResponse(WebSocketConnection& connection, const std::string& response);

    /**
     * Write WebSocket frame
     * @param connection WebSocket connection
     * @param data Frame data
     * @param opcode Frame opcode
     * @return true if frame written successfully, false on error
     */
    bool WriteFrame(WebSocketConnection& connection, const std::string& data, Opcode opcode);

    /**
     * Generate WebSocket accept key
     * @param client_key Client's Sec-WebSocket-Key
     * @return Accept key
     */
    std::string GenerateAcceptKey(const std::string& client_key);

    /**
     * Read from socket (works with both plain and SSL)
     */
    int SocketRead(WebSocketConnection& connection, void* buffer, int size);

    /**
     * Write to socket (works with both plain and SSL)
     */
    int SocketWrite(WebSocketConnection& connection, const void* buffer, int size);
};

#endif // DILITHION_RPC_WEBSOCKET_H

