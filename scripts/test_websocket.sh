#!/bin/bash
# Test script for WebSocket functionality
# Copyright (c) 2025 The Dilithion Core developers

set -e

echo "=== Testing WebSocket Support ==="
echo ""

# Check if node is running
if ! pgrep -f "dilithion-node" > /dev/null; then
    echo "WARNING: dilithion-node is not running"
    echo "Please start the node with WebSocket enabled:"
    echo "  ./dilithion-node"
    echo ""
    echo "Make sure dilithion.conf has:"
    echo "  rpcwebsocketport=8333"
    echo ""
    read -p "Press Enter to continue with connection test anyway..."
fi

echo "1. Testing WebSocket connection..."
echo ""

# Test WebSocket handshake using curl (if available) or provide instructions
if command -v curl &> /dev/null; then
    echo "Attempting WebSocket handshake (this will fail as curl doesn't support WebSocket)..."
    echo "   Use a WebSocket client instead (see instructions below)"
else
    echo "curl not found - skipping connection test"
fi

echo ""
echo "2. Manual Testing Instructions:"
echo ""
echo "   Since v4.6.0 the WebSocket transport requires the RPC credentials on the"
echo "   handshake (Authorization: Basic base64(rpcuser:rpcpassword)), applies the"
echo "   RPC per-method permissions and rate limits, and refuses browser pages whose"
echo "   Origin is not allowed (rpcwebsocketorigin=). Browser script cannot send an"
echo "   Authorization header on a WebSocket, so test with a script client."
echo ""
echo "   Option 1: Python (websocket-client)"
echo "   -------------------------------------"
echo "   pip install websocket-client"
echo "   python -c \""
echo "   import base64, json, websocket"
echo "   auth = base64.b64encode(b'rpcuser:rpcpassword').decode()"
echo "   ws = websocket.create_connection('ws://127.0.0.1:8333',"
echo "                                    header=['Authorization: Basic ' + auth])"
echo "   ws.send(json.dumps({'jsonrpc': '2.0', 'method': 'getblockcount', 'params': [], 'id': 1}))"
echo "   print(json.loads(ws.recv()))"
echo "   \""
echo ""
echo "   Option 2: wscat (Node.js tool)"
echo "   ------------------------------"
echo "   npm install -g wscat"
echo "   wscat -c ws://127.0.0.1:8333 -H \"Authorization: Basic \$(printf 'rpcuser:rpcpassword' | base64)\""
echo "   > {\"jsonrpc\":\"2.0\",\"method\":\"getblockcount\",\"params\":[],\"id\":1}"
echo ""
echo "   Expected refusals: no credentials -> HTTP 401; a foreign Origin -> HTTP 403."
echo ""

echo "3. TLS: the WebSocket listener does not use the RPC TLS settings; it serves"
echo "   plain ws:// on 127.0.0.1. Tunnel it for remote access."
echo ""

echo "=== WebSocket Test Instructions Complete ==="
