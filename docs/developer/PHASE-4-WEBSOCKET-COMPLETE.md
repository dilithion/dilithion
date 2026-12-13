# Phase 4: WebSocket Support - Complete

## Overview

Phase 4 implements WebSocket protocol (RFC 6455) support for the RPC server, enabling real-time bidirectional communication. This allows clients to receive live updates (new blocks, transactions, peer status) without polling.

## Implementation Details

### Features

1. **WebSocket Protocol**: Full RFC 6455 implementation
   - WebSocket handshake (HTTP upgrade)
   - Frame encoding/decoding (text and binary)
   - Ping/pong keepalive
   - Close handshake

2. **Real-Time Updates**: Bidirectional communication for:
   - New block notifications
   - Transaction mempool updates
   - Peer connection status changes
   - Mining status updates

3. **SSL/TLS Support**: WebSocket over WSS (secure WebSocket) when SSL is enabled

4. **RPC Integration**: WebSocket connections can send JSON-RPC requests and receive responses

5. **Broadcast Support**: Server can broadcast messages to all connected clients

### Code Architecture

**New Files:**
- `src/rpc/websocket.h` - WebSocket server interface
- `src/rpc/websocket.cpp` - WebSocket server implementation

**Modified Files:**
- `src/rpc/server.h` - Added WebSocket server member and InitializeWebSocket()
- `src/rpc/server.cpp` - Integrated WebSocket server with RPC
- `src/node/dilithion-node.cpp` - Added WebSocket initialization from config
- `Makefile` - Added websocket.cpp to build

### WebSocket Protocol Implementation

**Handshake:**
- Extracts `Sec-WebSocket-Key` from HTTP request
- Generates `Sec-WebSocket-Accept` using SHA-1 + Base64
- Sends HTTP 101 Switching Protocols response

**Frame Format:**
- Supports all opcodes: TEXT, BINARY, CLOSE, PING, PONG
- Handles masked/unmasked frames
- Supports payload lengths: 7-bit, 16-bit, 64-bit
- Proper network byte order conversion

**Message Handling:**
- Text messages: JSON-RPC requests/responses
- Binary messages: Future use (e.g., binary protocol)
- Ping/Pong: Automatic keepalive
- Close: Graceful connection termination

## Configuration

### Configuration File (`dilithion.conf`)

```ini
# Enable WebSocket server (127.0.0.1 only)
rpcwebsocketport=8333

# Optional, repeatable: a browser origin allowed to open the transport.
# Exact scheme://host[:port]; "null" and "*" are refused.
rpcwebsocketorigin=https://dashboard.example:8443
```

**Note:** WebSocket port should be different from RPC port to avoid conflicts.

### TLS

The WebSocket listener does not use the RPC TLS settings
(`rpcsslcertificatechainfile` / `rpcsslprivatekeyfile`): it serves plain
`ws://` on 127.0.0.1. For remote access, tunnel it (e.g. SSH port forwarding).

## Authentication, permissions, rate limits and Origin (v4.6.0)

Before v4.6.0 this transport authenticated nothing: any process on the machine
-- and, because browsers let any web page open a WebSocket to a loopback port,
any web page the operator visited -- could call every RPC method, wallet
methods included. It now applies the HTTP RPC server's checks:

- **Credentials at the handshake.** The opening handshake must carry exactly
  one `Authorization: Basic base64(user:password)` header -- the same
  credentials as the HTTP RPC (rpcuser/rpcpassword or the cookie), checked by
  the same code. Without them the server answers `401` and does not upgrade.
  (It sends no `WWW-Authenticate` challenge, so a browser never caches a
  credential for this port.)
- **Per-method permissions** on every message, exactly as HTTP: a denied method
  returns a JSON-RPC error with `error_code` `RPC-PERMISSION-DENIED`. The check
  reads the user's CURRENT role, so a role change applies to the next message
  on an open connection. The password is checked once, at the handshake: a
  password change does not end a connection that is already open.
- **Rate limits**: the lockout after repeated failed authentications and the
  per-IP limit at the handshake; the per-IP and per-method limits on every
  message. (The shared limiter exempts loopback clients from the per-IP and
  per-method buckets and from the lockout, as it does for HTTP; the listener is
  loopback-only.)
- **Host allowlist** (anti-DNS-rebinding), as HTTP: loopback names plus
  `rpcallowhost=` entries.
- **Origin**: a handshake carrying an `Origin` (or legacy
  `Sec-WebSocket-Origin`) header is refused with `403` unless the origin is
  allowed. Allowed are this listener's own loopback origins
  (`http[s]://127.0.0.1:<port>`, `http[s]://localhost:<port>`,
  `http[s]://[::1]:<port>` -- no page can have one, since the listener serves no
  pages, and some clients send it by default) and each `rpcwebsocketorigin=`
  entry. A client that sends no Origin is not a browser page, and still has to
  authenticate.
- **Handshake bounds.** The opening handshake must be a real WebSocket upgrade
  (`GET`, `HTTP/1.1`, `Upgrade: websocket`, `upgrade` among the `Connection`
  tokens, `Sec-WebSocket-Version: 13`, one `Sec-WebSocket-Key` of 16 base64
  bytes), at most 8 KiB, and complete within 10 s of the connection (an
  absolute deadline, not a per-read timeout).
- **Frames.** A frame declaring more than 2 MiB of payload (the HTTP body
  bound) closes the connection (status 1009). Fragmented messages are not
  supported: a frame with FIN=0, a continuation frame, an unmasked frame, a
  frame with RSV bits set, an unknown opcode, or a control frame over 125 bytes
  closes the connection with status 1002 and is never run. Once a frame has
  started, the rest of it must arrive within 30 s.
- **One client at a time.** The listener serves one connection at a time on
  one thread; the others wait until it disconnects. A connected client that
  stays idle holds the transport for as long as it stays connected.

Browser script cannot attach an `Authorization` header to a WebSocket
handshake, so the supported clients are scripts and services, as below.

## Usage

### Python Client Example (`websocket-client`)

```python
import base64
import json
import websocket

auth = base64.b64encode(b"rpcuser:rpcpassword").decode()
ws = websocket.create_connection("ws://127.0.0.1:8333",
                                 header=["Authorization: Basic " + auth])
ws.send(json.dumps({"jsonrpc": "2.0", "method": "getblockcount",
                    "params": [], "id": 1}))
print(json.loads(ws.recv()))
ws.close()
```

### Node.js Client Example (`ws`)

```javascript
const WebSocket = require('ws');
const auth = Buffer.from('rpcuser:rpcpassword').toString('base64');
const ws = new WebSocket('ws://127.0.0.1:8333',
                         { headers: { Authorization: 'Basic ' + auth } });
ws.on('open', () => ws.send(JSON.stringify(
    { jsonrpc: '2.0', method: 'getblockcount', params: [], id: 1 })));
ws.on('message', (data) => console.log(JSON.parse(data)));
```

## Files Modified

### New Files
- `src/rpc/websocket.h` - WebSocket server header
- `src/rpc/websocket.cpp` - WebSocket server implementation

### Modified Files
- `src/rpc/server.h` - Added WebSocket server member
- `src/rpc/server.cpp` - Integrated WebSocket with RPC message handling
- `src/node/dilithion-node.cpp` - Added WebSocket initialization
- `Makefile` - Added websocket.cpp

## Testing

**Manual Testing:**
1. Start node with WebSocket port configured
2. Connect via WebSocket client (browser or tool)
3. Send JSON-RPC request via WebSocket
4. Verify response received
5. Test ping/pong keepalive
6. Test close handshake
7. Test with SSL enabled (WSS)

**Automated tests:** `src/test/rpc_websocket_tests.cpp` (Boost suite
`rpc_websocket_tests`) drives the real transport: refused unauthenticated and
wrong-credential handshakes, a permitted and a denied method, cross-origin and
DNS-rebinding refusals, session-token expiry, rate limits and oversized frames,
the handshake deadline and size cap, upgrade-header validation, refused frame
shapes, the frame deadline, Stop() during a handshake, and per-message role
checks. `src/test/rpc_client_ip_tests.cpp` checks that `getmikattestation`
judges the caller's own address over HTTP, HTTP batch and WebSocket.

## Security Notes

See "Authentication, permissions, rate limits and Origin (v4.6.0)" above. The
listener binds 127.0.0.1 only and serves one client at a time.

## Performance Impact

- **Memory**: ~1-2KB per WebSocket connection
- **CPU**: Minimal overhead for frame encoding/decoding
- **Network**: Reduced overhead compared to HTTP polling

## Future Enhancements

1. **Subscription System**: Allow clients to subscribe to specific events (blocks, transactions, peers)
2. **Message Queuing**: Queue messages for disconnected clients
3. **Thread Pool**: Use thread pool for handling multiple WebSocket connections
4. **Compression**: WebSocket per-message compression (RFC 7692)
5. **Subprotocols**: Support WebSocket subprotocols for different message formats

## Integration with RPC

WebSocket connections can send JSON-RPC requests just like HTTP connections:
- Same credential check (at the handshake)
- Same per-method permission and rate-limit checks (per message)
- Same method execution
- Responses sent back via WebSocket

**Example:**
```javascript
// WebSocket RPC request
ws.send(JSON.stringify({
    jsonrpc: "2.0",
    method: "getblockcount",
    params: [],
    id: 1
}));

// Response received via WebSocket
// {"jsonrpc":"2.0","result":"12345","id":"1"}
```

## Documentation

- WebSocket RFC 6455: https://tools.ietf.org/html/rfc6455
- See `docs/developer/API-DOCUMENTATION.md` for RPC API reference

