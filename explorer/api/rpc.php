<?php

if (!function_exists('dil_rpc_pw')) {
  function dil_rpc_pw($port) {
    static $cache = array();
    if (isset($cache[$port])) return $cache[$port];
    // Optional php-readable creds file (rpc passwords only). Format: <port>=<password>.
    $conf = '/etc/dilithion/explorer-rpc-creds';
    $pw = 'rpc';
    if (is_readable($conf)) {
      foreach (file($conf) as $line) {
        $line = trim($line); if ($line === '' || $line[0] === '#') continue;
        $kv = explode('=', $line, 2); if (count($kv) === 2 && (int)$kv[0] === (int)$port && $kv[1] !== '') { $pw = $kv[1]; break; }
      }
    }
    return $cache[$port] = $pw;
  }
}

/**
 * Shared RPC helper for Dilithion Block Explorer API
 * Proxies JSON-RPC calls to DIL (127.0.0.1:8332) or DilV (127.0.0.1:9332)
 */

// Chain configuration: ports, units, rewards
function getChainConfig() {
    $chain = strtolower($_GET['chain'] ?? 'dil');
    if ($chain !== 'dilv') $chain = 'dil';  // sanitize: anything non-dilv → dil

    $configs = [
        'dil'  => ['rpc_port' => 8332, 'rest_port' => 8334, 'unit' => 'DIL', 'reward' => 50, 'name' => 'Dilithion'],
        'dilv' => ['rpc_port' => 9332, 'rest_port' => 9334, 'unit' => 'DilV', 'reward' => 100, 'name' => 'DilV'],
    ];

    return array_merge(['chain' => $chain], $configs[$chain]);
}

// Persistent curl handle for connection reuse (keep-alive)
$_rpcCurlHandle = null;
$_rpcPort = null;

function dilithionRPC($method, $params = []) {
    global $_rpcCurlHandle, $_rpcPort;

    $config = getChainConfig();
    $port = $config['rpc_port'];

    // Re-create handle if port changed
    if ($_rpcCurlHandle === null || $_rpcPort !== $port) {
        if ($_rpcCurlHandle !== null) curl_close($_rpcCurlHandle);
        $_rpcPort = $port;
        $_rpcCurlHandle = curl_init();
        curl_setopt($_rpcCurlHandle, CURLOPT_URL, "http://127.0.0.1:{$port}/");
        curl_setopt($_rpcCurlHandle, CURLOPT_RETURNTRANSFER, true);
        // 15s read timeout: long enough to catch a 7s getrawtransaction
        // chain-scan when txindex isn't enabled. Drop back to 5s once
        // txindex=1 is on the node and scans are O(1).
        curl_setopt($_rpcCurlHandle, CURLOPT_TIMEOUT, 15);
        curl_setopt($_rpcCurlHandle, CURLOPT_CONNECTTIMEOUT, 5);
        curl_setopt($_rpcCurlHandle, CURLOPT_POST, true);
        curl_setopt($_rpcCurlHandle, CURLOPT_HTTPHEADER, [
            'Content-Type: application/json',
            'X-Dilithion-RPC: 1',
            'Authorization: Basic ' . base64_encode('rpc:' . dil_rpc_pw($port)),  // chain-aware credential lookup
            'Connection: keep-alive'
        ]);
    }

    $payload = json_encode([
        'jsonrpc' => '2.0',
        'id' => 1,
        'method' => $method,
        'params' => $params
    ]);

    curl_setopt($_rpcCurlHandle, CURLOPT_POSTFIELDS, $payload);
    $response = curl_exec($_rpcCurlHandle);
    $httpCode = curl_getinfo($_rpcCurlHandle, CURLINFO_HTTP_CODE);

    if ($httpCode !== 200 || !$response) {
        return null;
    }

    $data = json_decode($response, true);
    if (isset($data['error']) && $data['error'] !== null) {
        return null;
    }

    return $data['result'] ?? null;
}

function sendJSON($data) {
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: GET, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type');
    header('Content-Type: application/json');
    header('Cache-Control: no-cache, no-store, must-revalidate');

    if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
        http_response_code(200);
        exit;
    }

    echo json_encode($data, JSON_PRETTY_PRINT);
    exit;
}

function sendError($message, $code = 400) {
    http_response_code($code);
    sendJSON(['error' => $message]);
}
