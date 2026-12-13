// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <rpc/websocket.h>
#include <rpc/ssl_wrapper.h>
#include <net/sock.h>
#include <util/strencodings.h>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <algorithm>
#ifndef _WIN32
#include <errno.h>
#endif

// OpenSSL for SHA-1 (required for WebSocket accept key)
#include <openssl/sha.h>

// Deferred reclamation: this thread resolves CBlockIndex*, so it checkpoints.
// g_chainstate is defined in src/core/globals.cpp and declared per-TU (the idiom
// used by headers_manager.cpp / block_processing.cpp / tx_index.cpp).
#include <consensus/chain.h>
extern CChainState g_chainstate;

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <intrin.h>  // For _byteswap_uint64
    // Windows already has closesocket - no need to redefine
    // Undef Windows API macros that conflict with our code
    #undef SendMessage
    #define WS_SHUT_RDWR SD_BOTH
    #define WS_SHUT_WR SD_SEND
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #include <unistd.h>
    #define INVALID_SOCKET -1
    #define SOCKET_ERROR -1
    #define closesocket close
    #define WS_SHUT_RDWR SHUT_RDWR
    #define WS_SHUT_WR SHUT_WR
#endif

// This file keeps descriptors in an int (as it always has); -1 is "none"
// (Winsock's INVALID_SOCKET, ~0, truncates to -1 in an int).
static constexpr int kNoSocket = -1;

// Base64 encoding (simplified - for WebSocket accept key)
static std::string Base64Encode(const std::string& input) {
    static const char base64_chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    std::string encoded;
    int val = 0, valb = -6;
    for (unsigned char c : input) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            encoded.push_back(base64_chars[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) encoded.push_back(base64_chars[((val << 8) >> (valb + 8)) & 0x3F]);
    while (encoded.size() % 4) encoded.push_back('=');
    return encoded;
}

CWebSocketServer::CWebSocketServer(uint16_t port)
    : m_port(port), m_server_socket(kNoSocket), m_next_connection_id(1),
      m_ssl_wrapper(nullptr), m_ssl_enabled(false) {
}

CWebSocketServer::~CWebSocketServer() {
    Stop();
}

bool CWebSocketServer::Start() {
    if (m_running) {
        return false;
    }

#ifdef _WIN32
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return false;
    }
#endif

    // Create dual-stack listen socket (localhost only for WebSocket)
    socket_t ws_sock;
    bool is_ipv6;
    if (!CSock::CreateListenSocket(m_port, "127.0.0.1", ws_sock, is_ipv6)) {
        std::cerr << "[WebSocket] Failed to create listen socket on port " << m_port << std::endl;
        return false;
    }
    const int listen_fd = static_cast<int>(ws_sock);

    // Listen for connections
    if (listen(listen_fd, 10) == SOCKET_ERROR) {
        std::cerr << "[WebSocket] Failed to listen on port " << m_port << std::endl;
        closesocket(listen_fd);
        return false;
    }
    m_server_socket = listen_fd;

    m_running = true;
    g_chainstate.DeclareEpochParticipant("websocket-server");
    m_server_thread = std::thread(&CWebSocketServer::ServerThread, this);

    return true;
}

void CWebSocketServer::Stop() {
    // Every client read re-checks m_running between waits (ReadWithin), so
    // each one returns within IO_SLICE even where shutdown() below does not
    // wake a blocked read. One exchange, so two callers never both reach the
    // join below.
    if (!m_running.exchange(false)) {
        return;
    }

    // Close server socket (this is what unblocks accept(), on Windows).
    const int listen_fd = m_server_socket.exchange(kNoSocket);
    if (listen_fd != kNoSocket) {
        shutdown(listen_fd, WS_SHUT_RDWR);
        closesocket(listen_fd);
    }

    // Wake every client socket -- a connection still HANDSHAKING included
    // (it is in m_live_sockets from the moment HandleClient takes it, not only
    // once it is upgraded). shutdown() only: the thread serving a socket is
    // the one that closes it, so nothing here can touch a descriptor after
    // its close, and nothing is freed under that thread.
    {
        std::lock_guard<std::mutex> lock(m_connections_mutex);
        for (int fd : m_live_sockets) {
            shutdown(fd, WS_SHUT_RDWR);
        }
        for (auto& pair : m_connections) {
            pair.second->closing = true;
        }
    }

    // Wait for server thread (it releases the connection it is serving).
    if (m_server_thread.joinable()) {
        m_server_thread.join();
    }

    std::lock_guard<std::mutex> lock(m_connections_mutex);
    m_connections.clear();
}

void CWebSocketServer::ServerThread() {
    // REGISTER AT ENTRY, THEN GO OFFLINE WHILE BLOCKED.
    //
    // ⚠️ THE OFFLINE SCOPE ALONE DOES NOT REGISTER THIS THREAD. A name reaches
    // the registry on its first NAMED checkpoint, and the scope's checkpoint is in
    // its DESTRUCTOR — which runs only when the wait RETURNS. On an idle node no
    // request ever arrives, so this thread would never register and the startup
    // census would refuse to start the node. Registering here, once, before the
    // first block, is what makes the census a statement about threads that EXIST
    // rather than threads that have been handed work.
    g_chainstate.EpochCheckpoint("websocket-server");

    while (m_running) {
        // DEFERRED-RECLAMATION CHECKPOINT — before accept(), which can wait
        // indefinitely. This thread handles the client inline and reaches
        // ExecuteRPC, i.e. the entire RPC handler table, so it resolves index
        // pointers. Checkpointing here means an idle websocket listener pins
        // nothing for the hours it may sit in accept(); pin bound is one request.
        struct sockaddr_storage clientAddr;
        socklen_t clientLen = sizeof(clientAddr);
        int clientSocket;
        {
        // OFFLINE WHILE BLOCKED. accept() can wait indefinitely; an epoch
        // published just before it FREEZES for the whole wait and pins every
        // entry unlinked meanwhile. The scope re-enters before the request is
        // handled, which is the first thing that can resolve a pointer.
            EpochOfflineScope offline(&g_chainstate);
            clientSocket = accept(m_server_socket.load(), (struct sockaddr*)&clientAddr, &clientLen);
        }

        if (clientSocket == kNoSocket) {
            if (m_running) {
                continue;
            } else {
                break;
            }
        }

        // Handle the client in this thread: ONE client at a time (see the
        // THREADING note in websocket.h).
        HandleClient(clientSocket);
    }
}

void CWebSocketServer::HandleClient(int clientSocket) {
    // Track the socket FIRST, so Stop() can shut it down from here on -- the
    // handshake included. If Stop() has already run, it will never look at
    // this socket again: close it and leave.
    {
        std::lock_guard<std::mutex> lock(m_connections_mutex);
        if (!m_running) {
            closesocket(clientSocket);
            return;
        }
        m_live_sockets.insert(clientSocket);
    }

    auto connection = std::make_shared<WebSocketConnection>();
    connection->socket_fd = clientSocket;
    int connection_id = 0;
    // Whatever path leaves this function, the connection is released (and its
    // socket closed) exactly once, by this thread.
    struct Release {
        CWebSocketServer& server;
        const std::shared_ptr<WebSocketConnection>& conn;
        const int& id;
        ~Release() { server.ReleaseConnection(conn, id); }
    } release{*this, connection, connection_id};

    const auto handshake_deadline = std::chrono::steady_clock::now() + HANDSHAKE_DEADLINE;

    // A write that cannot complete (a client that stops reading) fails after
    // this long instead of blocking forever -- the HTTP transport's value.
    (void)CSock::SetSendTimeout(clientSocket, std::chrono::seconds(10));

    // Phase 3: Perform SSL handshake if SSL enabled. (No node main enables
    // TLS on this transport; AcceptSSL blocks, so bound it by the handshake
    // deadline through the socket's receive timeout.)
    if (m_ssl_enabled && m_ssl_wrapper) {
        (void)CSock::SetRecvTimeout(clientSocket, HANDSHAKE_DEADLINE);
        connection->ssl = m_ssl_wrapper->AcceptSSL(clientSocket);
        if (!connection->ssl) {
            return;
        }
        connection->is_ssl = true;
    }

    // Get client IP (supports both IPv4 and IPv6)
    struct sockaddr_storage clientAddr;
    socklen_t addrLen = sizeof(clientAddr);
    if (getpeername(clientSocket, (struct sockaddr*)&clientAddr, &addrLen) == 0) {
        std::string ip_str;
        uint16_t client_port;
        if (CSock::ExtractAddress(clientAddr, ip_str, client_port)) {
            connection->client_ip = ip_str;
        } else {
            connection->client_ip = "unknown";
        }
    } else {
        connection->client_ip = "unknown";
    }

    // Read the opening handshake: the WHOLE header block, up to its blank line.
    //
    // Bounded three ways. (1) An ABSOLUTE deadline, HANDSHAKE_DEADLINE after
    // the accept: every read waits only for the time that is left, so a client
    // that trickles a byte at a time cannot hold this thread -- which serves
    // one client at a time -- for longer than that. (2) MAX_HANDSHAKE_BYTES on the completed block: no read asks
    // for more than the bytes still allowed. (3) Stop(): ReadWithin returns as
    // soon as the server is stopping, and Stop() shuts this socket down.
    std::string request;
    size_t scan_from = 0;
    while (request.find("\r\n\r\n", scan_from) == std::string::npos) {
        if (request.size() >= MAX_HANDSHAKE_BYTES) {
            SendHandshakeResponse(*connection,
                "HTTP/1.1 431 Request Header Fields Too Large\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }
        char chunk[1024];
        const size_t want = std::min(sizeof(chunk), MAX_HANDSHAKE_BYTES - request.size());
        const int n = ReadWithin(*connection, chunk, static_cast<int>(want), &handshake_deadline);
        if (n <= 0) {
            return;  // closed, deadline passed, or stopping
        }
        scan_from = request.size() >= 3 ? request.size() - 3 : 0;
        request.append(chunk, static_cast<size_t>(n));
    }

    // Perform WebSocket handshake
    if (!PerformHandshake(request, *connection)) {
        return;
    }

    // Add connection to map
    connection_id = m_next_connection_id++;
    {
        std::lock_guard<std::mutex> lock(m_connections_mutex);
        if (!m_running) {
            return;
        }
        m_connections[connection_id] = connection;
    }

    // Message loop. `connection` is this thread's own reference: it stays
    // valid whatever CloseConnection() or Stop() do to the map.
    const ClientSession session = connection->session;
    while (m_running && !connection->closing) {
        std::string frame_data;
        Opcode opcode;

        const FrameResult got = ReadFrame(*connection, frame_data, opcode);
        if (got == FrameResult::PROTOCOL_ERROR) {
            CloseConnection(connection_id, CLOSE_PROTOCOL_ERROR);
            return;
        }
        if (got == FrameResult::TOO_BIG) {
            CloseConnection(connection_id, CLOSE_MESSAGE_TOO_BIG);
            return;
        }
        if (got != FrameResult::OK) {
            break;  // Connection closed, deadline passed, or stopping
        }

        switch (opcode) {
            case Opcode::TEXT:
            case Opcode::BINARY:
                if (m_message_callback) {
                    m_message_callback(connection_id, session, frame_data, opcode == Opcode::TEXT);
                }
                break;

            case Opcode::PING:
                // Respond with pong
                SendFrame(connection_id, frame_data, Opcode::PONG);
                break;

            case Opcode::PONG:
                // Unsolicited pongs are allowed (RFC 6455 section 5.5.3).
                break;

            case Opcode::CLOSE:
                // Close connection
                CloseConnection(connection_id);
                return;

            default:
                // ReadFrame refuses every other opcode.
                CloseConnection(connection_id, CLOSE_PROTOCOL_ERROR);
                return;
        }
    }

    // Cleanup
    CloseConnection(connection_id);
}

void CWebSocketServer::ReleaseConnection(const std::shared_ptr<WebSocketConnection>& connection,
                                         int connection_id) {
    const int fd = connection->socket_fd;
    {
        std::lock_guard<std::mutex> lock(m_connections_mutex);
        if (connection_id != 0) {
            auto it = m_connections.find(connection_id);
            if (it != m_connections.end() && it->second == connection) {
                m_connections.erase(it);
            }
        }
        connection->closing = true;
    }

    // Graceful end: stop sending, then discard what the client still sends
    // for a short, bounded while. Closing a socket that has unread input
    // turns the close into a reset, and a reset can destroy the reply just
    // sent (a 431, a close frame) before the client reads it. Skipped when
    // the server is stopping.
    shutdown(fd, WS_SHUT_WR);
    if (m_running && !connection->is_ssl) {
        const auto drain_until = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        size_t drained = 0;
        char sink[1024];
        while (drained < 64 * 1024 && std::chrono::steady_clock::now() < drain_until && m_running) {
            int ready;
            {
                EpochOfflineScope offline(&g_chainstate);
                ready = CSock::Wait(fd, static_cast<int>(SocketEvent::RECV), IO_SLICE);
            }
            if (ready < 0) break;
            if (ready == 0) continue;
            int n;
            {
                // Offline across the read, as SocketRead is (the wait said
                // readable, but a read is a read).
                EpochOfflineScope offline(&g_chainstate);
                n = recv(fd, sink, sizeof(sink), 0);
            }
            if (n <= 0) break;
            drained += static_cast<size_t>(n);
        }
    }

    // The ONE place a client socket is closed: under the lock that Stop()
    // holds while it shuts sockets down, so Stop() never sees this descriptor
    // after the close (and never a reused one).
    std::lock_guard<std::mutex> lock(m_connections_mutex);
    m_live_sockets.erase(fd);
    if (connection->ssl && m_ssl_wrapper) {
        m_ssl_wrapper->SSLFree(connection->ssl);
    }
    connection->ssl = nullptr;
    closesocket(fd);
}

std::vector<std::string> CWebSocketServer::HandshakeRequest::Values(const std::string& lower_name) const {
    std::vector<std::string> out;
    for (const auto& h : headers) {
        if (h.first == lower_name) out.push_back(h.second);
    }
    return out;
}

bool CWebSocketServer::ParseHandshakeRequest(const std::string& raw, HandshakeRequest& out) {
    out = HandshakeRequest{};
    const size_t block_end = raw.find("\r\n\r\n");
    // Exactly one header block and nothing after it: a client sends no frame
    // before it has the 101 (RFC 6455 section 4.1), so trailing bytes are not
    // a handshake this server understands.
    if (block_end == std::string::npos || block_end + 4 != raw.size()) return false;

    auto is_tchar = [](unsigned char c) {
        // RFC 9110 section 5.6.2 token characters.
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
        switch (c) {
            case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
            case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
                return true;
            default:
                return false;
        }
    };

    size_t pos = 0;
    bool first = true;
    while (pos < block_end) {
        const size_t eol = raw.find("\r\n", pos);
        const std::string line = raw.substr(pos, eol - pos);
        pos = eol + 2;
        // A bare CR or LF, or any other control byte (NUL included), inside a
        // line is refused: the line structure is the only framing there is.
        for (unsigned char c : line) {
            if ((c < 0x20 && c != '\t') || c == 0x7F) return false;
        }
        if (first) {
            first = false;
            const size_t sp1 = line.find(' ');
            const size_t sp2 = (sp1 == std::string::npos) ? sp1 : line.find(' ', sp1 + 1);
            if (sp1 == std::string::npos || sp2 == std::string::npos ||
                line.find(' ', sp2 + 1) != std::string::npos) {
                return false;
            }
            out.method = line.substr(0, sp1);
            out.target = line.substr(sp1 + 1, sp2 - sp1 - 1);
            out.version = line.substr(sp2 + 1);
            if (out.method.empty() || out.target.empty() || out.version.empty()) return false;
            continue;
        }
        // Obsolete line folding is refused (the HTTP transport refuses it too).
        if (line.empty() || line[0] == ' ' || line[0] == '\t') return false;
        const size_t colon = line.find(':');
        if (colon == std::string::npos || colon == 0) return false;
        std::string name = line.substr(0, colon);
        for (char& c : name) {
            if (!is_tchar(static_cast<unsigned char>(c))) return false;
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        size_t vb = colon + 1;
        size_t ve = line.size();
        while (vb < ve && (line[vb] == ' ' || line[vb] == '\t')) ++vb;
        while (ve > vb && (line[ve - 1] == ' ' || line[ve - 1] == '\t')) --ve;
        out.headers.emplace_back(std::move(name), line.substr(vb, ve - vb));
    }
    return !first;
}

void CWebSocketServer::SendHandshakeResponse(WebSocketConnection& connection, const std::string& response) {
    (void)SocketWrite(connection, response.data(), static_cast<int>(response.size()));
}

namespace {

std::string AsciiLower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

// True when a comma-separated header list (all of `values`, each possibly a
// list) contains `token`, compared ASCII case-insensitively (RFC 9110 5.6.1).
bool ListHasToken(const std::vector<std::string>& values, const std::string& token) {
    for (const std::string& v : values) {
        size_t b = 0;
        while (b <= v.size()) {
            size_t e = v.find(',', b);
            if (e == std::string::npos) e = v.size();
            size_t tb = b, te = e;
            while (tb < te && (v[tb] == ' ' || v[tb] == '\t')) ++tb;
            while (te > tb && (v[te - 1] == ' ' || v[te - 1] == '\t')) --te;
            if (AsciiLower(v.substr(tb, te - tb)) == token) return true;
            b = e + 1;
        }
    }
    return false;
}

// RFC 6455 section 4.1: the key is the base64 encoding of 16 bytes -- exactly
// 22 base64 digits and "==".
bool IsSixteenByteBase64(const std::string& key) {
    if (key.size() != 24 || key[22] != '=' || key[23] != '=') return false;
    for (size_t i = 0; i < 22; ++i) {
        const char c = key[i];
        const bool digit = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                           c == '+' || c == '/';
        if (!digit) return false;
    }
    return true;
}

}  // namespace

bool CWebSocketServer::PerformHandshake(const std::string& request, WebSocketConnection& connection) {
    static const char* const kBadRequest =
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    HandshakeRequest parsed;
    if (!ParseHandshakeRequest(request, parsed) || parsed.method != "GET" || parsed.version != "HTTP/1.1") {
        SendHandshakeResponse(connection, kBadRequest);
        return false;
    }

    // An opening handshake is what RFC 6455 section 4.1 says it is, checked
    // before any credential is looked at: "Upgrade: websocket" (exactly one
    // Upgrade header), "upgrade" among the Connection tokens, exactly one
    // "Sec-WebSocket-Version: 13", and exactly one Sec-WebSocket-Key that is
    // 16 base64-encoded bytes. (Before this, any authenticated GET carrying a
    // key -- a plain HTTP request included -- was answered with a 101.)
    const std::vector<std::string> upgrades = parsed.Values("upgrade");
    if (upgrades.size() != 1 || !ListHasToken(upgrades, "websocket") ||
        !ListHasToken(parsed.Values("connection"), "upgrade")) {
        SendHandshakeResponse(connection, kBadRequest);
        return false;
    }
    const std::vector<std::string> versions = parsed.Values("sec-websocket-version");
    if (versions.size() != 1 || versions[0] != "13") {
        // Section 4.4: name the version this server speaks.
        SendHandshakeResponse(connection,
            "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\n"
            "Content-Length: 0\r\nConnection: close\r\n\r\n");
        return false;
    }
    // Exactly one Sec-WebSocket-Key. (The old lookup was a case-sensitive
    // substring search over the whole request.)
    const std::vector<std::string> keys = parsed.Values("sec-websocket-key");
    if (keys.size() != 1 || !IsSixteenByteBase64(keys[0])) {
        SendHandshakeResponse(connection, kBadRequest);
        return false;
    }
    const std::string& client_key = keys[0];

    // THE POLICY GATE. Credentials, permissions, Origin, Host and rate limits
    // are decided here, before the upgrade, by the callback CRPCServer
    // installs. No callback, no upgrade.
    ClientSession session;
    session.client_ip = connection.client_ip;
    std::string reject;
    if (!m_handshake_callback ||
        !m_handshake_callback(request, parsed, connection.client_ip, session, reject)) {
        if (reject.empty()) {
            reject = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        }
        SendHandshakeResponse(connection, reject);
        return false;
    }
    session.client_ip = connection.client_ip;  // the socket's, whatever the callback wrote
    connection.session = session;

    // Generate accept key
    std::string accept_key = GenerateAcceptKey(client_key);

    // Send handshake response
    std::ostringstream response;
    response << "HTTP/1.1 101 Switching Protocols\r\n";
    response << "Upgrade: websocket\r\n";
    response << "Connection: Upgrade\r\n";
    response << "Sec-WebSocket-Accept: " << accept_key << "\r\n";
    response << "\r\n";

    std::string response_str = response.str();
    if (SocketWrite(connection, response_str.c_str(), response_str.size()) != static_cast<int>(response_str.size())) {
        return false;
    }

    connection.handshake_complete = true;
    return true;
}

std::string CWebSocketServer::GenerateAcceptKey(const std::string& client_key) {
    // WebSocket magic string (RFC 6455)
    const std::string magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    // Concatenate client key + magic
    std::string combined = client_key + magic;

    // SHA-1 hash (WebSocket spec requires SHA-1)
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char*>(combined.data()), combined.size(), hash);

    // Base64 encode
    std::string hash_str(reinterpret_cast<const char*>(hash), SHA_DIGEST_LENGTH);
    return Base64Encode(hash_str);
}

int CWebSocketServer::ReadWithin(WebSocketConnection& connection, void* buffer, int size,
                                 const std::chrono::steady_clock::time_point* deadline) {
    using namespace std::chrono;
    for (;;) {
        if (!m_running || connection.closing) return -1;
        milliseconds wait = IO_SLICE;
        if (deadline) {
            const auto now = steady_clock::now();
            if (now >= *deadline) return -1;
            wait = std::min(wait, duration_cast<milliseconds>(*deadline - now) + milliseconds(1));
        }
        if (connection.is_ssl && connection.ssl && m_ssl_wrapper) {
            // TLS (InitializeSSL; no node main enables it on this transport):
            // decrypted bytes can be buffered inside the TLS layer where a
            // socket wait cannot see them, so read directly, bounded by the
            // socket's receive timeout (the time left, or none), and rely on
            // Stop()'s shutdown() to end an unbounded wait.
            (void)CSock::SetRecvTimeout(connection.socket_fd,
                deadline ? duration_cast<milliseconds>(*deadline - steady_clock::now()) + milliseconds(1)
                         : milliseconds(0));
            return SocketRead(connection, buffer, size);
        }
        int ready;
        {
            // Offline across the wait, as SocketRead is across the read.
            EpochOfflineScope offline(&g_chainstate);
            ready = CSock::Wait(connection.socket_fd, static_cast<int>(SocketEvent::RECV), wait);
        }
        if (ready < 0) return -1;
        if (ready == 0) continue;
        return SocketRead(connection, buffer, size);
    }
}

bool CWebSocketServer::ReadExact(WebSocketConnection& connection, void* buffer, size_t len,
                                 const std::chrono::steady_clock::time_point& deadline) {
    char* out = static_cast<char*>(buffer);
    size_t got = 0;
    while (got < len) {
        const size_t want = std::min<size_t>(len - got, 64 * 1024);
        const int n = ReadWithin(connection, out + got, static_cast<int>(want), &deadline);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

CWebSocketServer::FrameResult CWebSocketServer::ReadFrame(WebSocketConnection& connection,
                                                          std::string& frame_data, Opcode& opcode) {
    // Every read below is ReadExact: a single recv may return fewer bytes than
    // asked for, and the old one-read-per-field code treated that as a dead
    // connection (any payload larger than one segment dropped the client).

    // The frame's first byte may take as long as the client likes (an idle
    // connection is legal). From then on the rest of the frame is due within
    // FRAME_DEADLINE: a client that starts a frame and stops would otherwise
    // hold this thread -- and so every other client -- indefinitely.
    uint8_t header[2];
    if (ReadWithin(connection, header, 1, nullptr) != 1) {
        return FrameResult::CLOSED;
    }
    const auto deadline = std::chrono::steady_clock::now() + FRAME_DEADLINE;
    if (!ReadExact(connection, header + 1, 1, deadline)) {
        return FrameResult::CLOSED;
    }

    const bool fin = (header[0] & 0x80) != 0;
    const uint8_t rsv = header[0] & 0x70;
    opcode = static_cast<Opcode>(header[0] & 0x0F);
    bool masked = (header[1] & 0x80) != 0;
    uint64_t payload_len = header[1] & 0x7F;

    // FAIL CLOSED on anything this server does not implement, before reading
    // or allocating anything for the payload (RFC 6455 section 5):
    //   - RSV bits: no extension is ever negotiated (5.2);
    //   - an unmasked client frame (5.1);
    //   - an opcode other than text, binary, close, ping, pong -- which
    //     includes continuation (0x0): fragmented messages are not
    //     reassembled, so their pieces are refused, never run one at a time;
    //   - FIN=0 on any frame, for the same reason (and a control frame must
    //     never be fragmented, 5.5);
    //   - a control frame over 125 payload bytes (5.5).
    // Frames are validated on FIN, mask and RSV bits before dispatch.
    if (rsv != 0 || !masked) {
        return FrameResult::PROTOCOL_ERROR;
    }
    switch (opcode) {
        case Opcode::TEXT:
        case Opcode::BINARY:
        case Opcode::CLOSE:
        case Opcode::PING:
        case Opcode::PONG:
            break;
        default:
            return FrameResult::PROTOCOL_ERROR;
    }
    if (!fin) {
        return FrameResult::PROTOCOL_ERROR;
    }
    const bool control = (static_cast<uint8_t>(opcode) & 0x08) != 0;
    if (control && payload_len > 125) {
        return FrameResult::PROTOCOL_ERROR;
    }

    // Read extended payload length if needed
    if (payload_len == 126) {
        uint16_t len;
        if (!ReadExact(connection, &len, 2, deadline)) {
            return FrameResult::CLOSED;
        }
        payload_len = ntohs(len);
    } else if (payload_len == 127) {
        uint64_t len;
        if (!ReadExact(connection, &len, 8, deadline)) {
            return FrameResult::CLOSED;
        }
        // Network byte order conversion for 64-bit
        #ifdef _WIN32
            payload_len = _byteswap_uint64(len);
        #else
            payload_len = __builtin_bswap64(len);
        #endif
    }

    // The declared length is the CLIENT's number. Refuse anything over the
    // HTTP transport's body bound before allocating.
    if (payload_len > MAX_FRAME_PAYLOAD) {
        return FrameResult::TOO_BIG;
    }

    // Read masking key (every accepted client frame is masked)
    uint8_t masking_key[4] = {0};
    if (!ReadExact(connection, masking_key, 4, deadline)) {
        return FrameResult::CLOSED;
    }

    // Read payload
    frame_data.resize(static_cast<size_t>(payload_len));
    if (payload_len > 0 && !ReadExact(connection, &frame_data[0], static_cast<size_t>(payload_len), deadline)) {
        return FrameResult::CLOSED;
    }

    // Unmask payload
    for (size_t i = 0; i < payload_len; ++i) {
        frame_data[i] ^= masking_key[i % 4];
    }

    return FrameResult::OK;
}

bool CWebSocketServer::WriteFrame(WebSocketConnection& connection, const std::string& data, Opcode opcode) {
    std::vector<uint8_t> frame;

    // Frame header
    uint8_t byte1 = 0x80 | static_cast<uint8_t>(opcode);  // FIN=1
    frame.push_back(byte1);

    // Payload length
    size_t payload_len = data.size();
    if (payload_len < 126) {
        frame.push_back(static_cast<uint8_t>(payload_len));
    } else if (payload_len < 65536) {
        frame.push_back(126);
        uint16_t len = htons(static_cast<uint16_t>(payload_len));
        frame.insert(frame.end(), reinterpret_cast<uint8_t*>(&len),
                    reinterpret_cast<uint8_t*>(&len) + 2);
    } else {
        frame.push_back(127);
        uint64_t len = payload_len;
        // Network byte order conversion for 64-bit
        #ifdef _WIN32
            len = _byteswap_uint64(len);
        #else
            len = __builtin_bswap64(len);
        #endif
        frame.insert(frame.end(), reinterpret_cast<uint8_t*>(&len),
                    reinterpret_cast<uint8_t*>(&len) + 8);
    }

    // Payload
    frame.insert(frame.end(), data.begin(), data.end());

    // Send frame
    return SocketWrite(connection, frame.data(), frame.size()) == static_cast<int>(frame.size());
}

int CWebSocketServer::SocketRead(WebSocketConnection& connection, void* buffer, int size) {
    // OFFLINE ACROSS THE READ, symmetric with SocketWrite. HandleClient blocks here
    // for the whole life of a client connection waiting for the next frame, and an
    // online thread pins every eviction for that entire time -- unbounded, since a
    // client may simply never send. Reads hold no CBlockIndex* by construction: they
    // fill a byte buffer. (Round-4 panel, a seat: the read side was wired nowhere.)
    EpochOfflineScope offline(&g_chainstate);
    if (connection.is_ssl && connection.ssl && m_ssl_wrapper) {
        return m_ssl_wrapper->SSLRead(connection.ssl, buffer, size);
    } else {
        return recv(connection.socket_fd, (char*)buffer, size, 0);
    }
}

int CWebSocketServer::SocketWrite(WebSocketConnection& connection, const void* buffer, int size) {
    // OFFLINE ACROSS THE WRITE, the same rule as the RPC server's socket_write: a
    // slow client stalls the send and an online thread pins every eviction for the
    // duration. Every websocket response leaves through here, which is why this one
    // helper covers the write side. Same CONTRACT as the RPC site and with the same
    // limit: it rests on no caller holding a resolved CBlockIndex* across the
    // write, which is a census of today's callers, not an enforced property.
    EpochOfflineScope offline(&g_chainstate);
    if (connection.is_ssl && connection.ssl && m_ssl_wrapper) {
        return m_ssl_wrapper->SSLWrite(connection.ssl, buffer, size);
    } else {
        return send(connection.socket_fd, (const char*)buffer, size, 0);
    }
}

bool CWebSocketServer::SendFrame(int connection_id, const std::string& data, Opcode opcode) {
    std::lock_guard<std::mutex> lock(m_connections_mutex);
    auto it = m_connections.find(connection_id);
    if (it == m_connections.end() || it->second->close_sent || it->second->closing) {
        return false;
    }
    if (!WriteFrame(*it->second, data, opcode)) {
        // A write that fails (or times out) ends the connection: its serving
        // thread sees `closing` on its next read.
        it->second->closing = true;
        shutdown(it->second->socket_fd, WS_SHUT_RDWR);
        return false;
    }
    return true;
}

bool CWebSocketServer::SendToClient(int connection_id, const std::string& message, bool is_text) {
    return SendFrame(connection_id, message, is_text ? Opcode::TEXT : Opcode::BINARY);
}

size_t CWebSocketServer::BroadcastMessage(const std::string& message, bool is_text) {
    std::vector<int> ids;
    {
        std::lock_guard<std::mutex> lock(m_connections_mutex);
        for (const auto& pair : m_connections) ids.push_back(pair.first);
    }
    size_t count = 0;
    for (int id : ids) {
        if (SendToClient(id, message, is_text)) {
            count++;
        }
    }
    return count;
}

void CWebSocketServer::CloseConnection(int connection_id, uint16_t status) {
    std::lock_guard<std::mutex> lock(m_connections_mutex);
    auto it = m_connections.find(connection_id);
    if (it == m_connections.end()) {
        return;  // already closed (or never opened): idempotent
    }
    WebSocketConnection& connection = *it->second;

    // At most one close frame per connection.
    if (!connection.close_sent && !connection.closing) {
        connection.close_sent = true;
        std::string payload;
        if (status != 0) {
            payload.push_back(static_cast<char>((status >> 8) & 0xFF));
            payload.push_back(static_cast<char>(status & 0xFF));
        }
        (void)WriteFrame(connection, payload, Opcode::CLOSE);
    }

    // End the connection. The socket is NOT closed here: the thread serving
    // it does that (ReleaseConnection) once it sees `closing`, so it never
    // reads through a closed or reused descriptor. Shutting the sending side
    // sends FIN after the close frame.
    connection.closing = true;
    shutdown(connection.socket_fd, WS_SHUT_WR);
    m_connections.erase(it);
}

size_t CWebSocketServer::GetConnectionCount() const {
    std::lock_guard<std::mutex> lock(m_connections_mutex);
    return m_connections.size();
}

bool CWebSocketServer::InitializeSSL(const std::string& cert_file, const std::string& key_file) {
    m_ssl_wrapper = std::make_unique<CSSLWrapper>();
    if (!m_ssl_wrapper->InitializeServer(cert_file, key_file)) {
        m_ssl_wrapper.reset();
        m_ssl_enabled = false;
        return false;
    }

    m_ssl_enabled = true;
    return true;
}

