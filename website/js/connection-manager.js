/**
 * Connection Manager for Dilithion Light Wallet
 *
 * Handles switching between:
 * - Full Node mode: JSON-RPC to local node (uses node's wallet)
 * - Light Wallet mode: REST API to seed nodes (uses browser keys)
 *
 * Copyright (c) 2025 The Dilithion Core developers
 * Distributed under the MIT software license
 */

// Connection modes
const CONNECTION_MODE = {
    FULL: 'full',
    LIGHT: 'light'
};

// HTTPS API endpoint (proxied via explorer nginx to local node REST API)
// DIL: /api/v1/...  DilV: /dilv/api/v1/...
const HTTPS_API_BASE = 'https://explorer.dilithion.org';

// API path prefix per chain (DilV uses a separate nginx proxy route)
const CHAIN_API_PREFIX = {
    dil: '/api/v1',
    dilv: '/dilv/api/v1'
};

// Default seed nodes (mainnet) - HTTPS only (HTTP blocked by mixed-content on HTTPS pages)
const DEFAULT_SEED_NODES = [
    { host: 'explorer.dilithion.org', port: 443, region: 'US', https: true }  // HTTPS proxy (NYC)
];

// Testnet seed nodes - REST API on port 18334
const TESTNET_SEED_NODES = [
    { host: '134.122.4.164', port: 18334, region: 'US' },
    { host: '188.166.255.63', port: 18334, region: 'APAC' },
    { host: '209.97.177.197', port: 18334, region: 'EU' }
];

/**
 * Connection Manager class
 */
class ConnectionManager {
    constructor() {
        // Current mode
        this.mode = CONNECTION_MODE.FULL;

        // Full node settings (auto-detect host/port from page URL for same-origin)
        this.rpcConfig = {
            host: window.location.hostname || '127.0.0.1',
            port: parseInt(window.location.port) || 8332,
            user: '',
            pass: ''
        };

        // Light wallet settings
        this.lightConfig = {
            seedNodes: DEFAULT_SEED_NODES,
            currentNode: null,
            testnet: false
        };

        // Active chain ('dil' or 'dilv')
        this.activeChain = 'dil';

        // Connection state
        this.connected = false;
        this.chainInfo = null;
        this.lastError = null;

        // Event listeners
        this.listeners = {
            'connectionChange': [],
            'modeChange': [],
            'error': []
        };

        // Request timeout (ms)
        this.timeout = 10000;
    }

    /**
     * Initialize connection manager
     * Loads saved settings from localStorage
     */
    init() {
        this.loadSettings();
        console.log('[ConnectionManager] Initialized. Mode:', this.mode);
    }

    /**
     * Get current connection mode
     * @returns {string} 'full' or 'light'
     */
    getMode() {
        return this.mode;
    }

    /**
     * Check if connected
     * @returns {boolean}
     */
    isConnected() {
        return this.connected;
    }

    /**
     * Get chain info (from last successful connection)
     * @returns {Object|null}
     */
    getChainInfo() {
        return this.chainInfo;
    }

    /**
     * Set connection mode
     * @param {string} mode - 'full' or 'light'
     */
    async setMode(mode) {
        if (mode !== CONNECTION_MODE.FULL && mode !== CONNECTION_MODE.LIGHT) {
            throw new Error('Invalid mode: ' + mode);
        }

        const oldMode = this.mode;
        this.mode = mode;

        // Save setting
        this.saveSettings();

        // Find best seed node if switching to light mode
        if (mode === CONNECTION_MODE.LIGHT && !this.lightConfig.currentNode) {
            await this.findBestSeedNode();
        }

        // Emit event
        this.emit('modeChange', { oldMode, newMode: mode });

        console.log('[ConnectionManager] Mode changed from', oldMode, 'to', mode);
    }

    /**
     * Set RPC configuration for full node mode
     * @param {Object} config - {host, port, user, pass}
     */
    setRPCConfig(config) {
        this.rpcConfig = { ...this.rpcConfig, ...config };
        this.saveSettings();
    }

    /**
     * Set active chain ('dil' or 'dilv')
     * @param {string} chain
     */
    setChain(chain) {
        this.activeChain = chain;
        this.lightConfig.currentNode = null;  // Reset to re-probe
        this.connected = false;
    }

    /**
     * Get the API path prefix for the current chain
     * @returns {string} e.g., '/api/v1' or '/dilv/api/v1'
     */
    getApiPrefix() {
        return CHAIN_API_PREFIX[this.activeChain] || CHAIN_API_PREFIX.dil;
    }

    /**
     * Set testnet mode
     * @param {boolean} testnet
     */
    setTestnet(testnet) {
        this.lightConfig.testnet = testnet;
        this.lightConfig.seedNodes = testnet ? TESTNET_SEED_NODES : DEFAULT_SEED_NODES;
        this.lightConfig.currentNode = null;  // Reset current node
        this.saveSettings();
    }

    /**
     * Find the best (fastest responding) seed node
     * @returns {Promise<Object>} Selected node
     */
    async findBestSeedNode() {
        const nodes = this.lightConfig.seedNodes;
        let bestNode = null;
        let bestLatency = Infinity;

        console.log('[ConnectionManager] Finding best seed node...');

        // Test each node in parallel
        const tests = nodes.map(async (node) => {
            const start = Date.now();
            try {
                const baseUrl = node.https
                    ? `https://${node.host}`
                    : `http://${node.host}:${node.port}`;
                const apiPrefix = node.https ? this.getApiPrefix() : '/api/v1';
                const response = await this.fetchWithTimeout(
                    `${baseUrl}${apiPrefix}/info`,
                    { method: 'GET' },
                    5000  // 5 second timeout for probe
                );

                if (response.ok) {
                    const latency = Date.now() - start;
                    console.log(`[ConnectionManager] ${node.host}: ${latency}ms`);
                    return { node, latency };
                }
            } catch (e) {
                console.log(`[ConnectionManager] ${node.host}: failed (${e.message})`);
            }
            return null;
        });

        const results = await Promise.all(tests);

        // Find best
        for (const result of results) {
            if (result && result.latency < bestLatency) {
                bestLatency = result.latency;
                bestNode = result.node;
            }
        }

        if (bestNode) {
            this.lightConfig.currentNode = bestNode;
            console.log('[ConnectionManager] Selected node:', bestNode.host, '(' + bestLatency + 'ms)');
        } else {
            console.error('[ConnectionManager] No seed nodes available');
            this.emit('error', new Error('No seed nodes available'));
        }

        return bestNode;
    }

    /**
     * Connect to node (test connection)
     * @returns {Promise<Object>} Chain info
     */
    async connect() {
        this.connected = false;
        this.lastError = null;

        try {
            if (this.mode === CONNECTION_MODE.FULL) {
                // Full node: use JSON-RPC
                this.chainInfo = await this.rpcCall('getblockchaininfo');
            } else {
                // Light wallet: use REST API
                if (!this.lightConfig.currentNode) {
                    await this.findBestSeedNode();
                }
                if (!this.lightConfig.currentNode) {
                    throw new Error('No seed node available');
                }
                this.chainInfo = await this.restCall('/api/v1/info');
            }

            this.connected = true;
            this.emit('connectionChange', { connected: true, chainInfo: this.chainInfo });

            console.log('[ConnectionManager] Connected. Chain:', this.chainInfo.chain);
            return this.chainInfo;

        } catch (e) {
            this.lastError = e;
            this.connected = false;
            this.emit('connectionChange', { connected: false, error: e });
            throw e;
        }
    }

    /**
     * Disconnect
     */
    disconnect() {
        this.connected = false;
        this.emit('connectionChange', { connected: false });
    }

    // ========================================================================
    // API Methods (unified interface)
    // ========================================================================

    /**
     * Get balance for a specific address
     * @param {string} address - Dilithion address
     * @returns {Promise<Object>} Balance info {confirmed, unconfirmed}
     */
    async getBalance(address) {
        if (this.mode === CONNECTION_MODE.FULL) {
            // Full node: sum UTXOs for address using listunspent
            try {
                const utxos = await this.rpcCall('listunspent', [0, 9999999, [address]]);
                let confirmed = 0;
                let unconfirmed = 0;
                if (Array.isArray(utxos)) {
                    for (const utxo of utxos) {
                        const amount = Math.round((utxo.amount || 0) * 100000000);  // Convert to ions
                        if (utxo.confirmations > 0) {
                            confirmed += amount;
                        } else {
                            unconfirmed += amount;
                        }
                    }
                }
                return { confirmed, unconfirmed };
            } catch (e) {
                console.warn('[ConnectionManager] listunspent failed:', e.message);
                return { confirmed: 0, unconfirmed: 0 };
            }
        } else {
            // Light wallet: use REST API
            return await this.restCall(`/api/v1/balance/${address}`);
        }
    }

    /**
     * Get UTXOs for address
     * @param {string} address - Dilithion address
     * @returns {Promise<Object>} UTXOs
     */
    async getUTXOs(address) {
        if (this.mode === CONNECTION_MODE.FULL) {
            // Full node: use RPC
            return await this.rpcCall('listunspent', [0, 9999999, [address]]);
        } else {
            // Light wallet: use REST API
            return await this.restCall(`/api/v1/utxos/${address}`);
        }
    }

    /**
     * Get transaction details
     * @param {string} txid - Transaction ID
     * @returns {Promise<Object>} Transaction details
     */
    async getTransaction(txid) {
        if (this.mode === CONNECTION_MODE.FULL) {
            return await this.rpcCall('gettransaction', [txid]);
        } else {
            return await this.restCall(`/api/v1/tx/${txid}`);
        }
    }

    /**
     * Get blockchain info
     * @returns {Promise<Object>} Blockchain info
     */
    async getBlockchainInfo() {
        if (this.mode === CONNECTION_MODE.FULL) {
            return await this.rpcCall('getblockchaininfo');
        } else {
            // No cache of any kind: the bridge deposit asks this twice, and the second answer (just before broadcast)
            // must come from the server, not from a stored copy of the first. This class keeps no copy of its own;
            // `cache: 'no-store'` stops the browser's HTTP cache from serving one either.
            return await this.restCall('/api/v1/info', 'GET', null, { cache: 'no-store' });
        }
    }

    /**
     * Get recommended fee rate
     * @returns {Promise<Object>} Fee rate info
     */
    async getFeeRate() {
        if (this.mode === CONNECTION_MODE.FULL) {
            // Full node: estimate fee
            try {
                const result = await this.rpcCall('estimatefee', [6]);
                return { recommended: result, minimum: result * 0.5 };
            } catch (e) {
                // Default fee if estimation fails (consensus: FEE_PER_BYTE=5 → 5000 ions/KB)
                return { recommended: 5000, minimum: 5000 };
            }
        } else {
            return await this.restCall('/api/v1/fee');
        }
    }

    /**
     * Broadcast signed transaction
     * @param {string} rawTx - Hex-encoded signed transaction
     * @returns {Promise<Object>} {txid, accepted}
     */
    async broadcast(rawTx) {
        if (this.mode === CONNECTION_MODE.FULL) {
            const txid = await this.rpcCall('sendrawtransaction', [rawTx]);
            return { txid, accepted: true };
        } else {
            return await this.restCall('/api/v1/broadcast', 'POST', { rawtx: rawTx });
        }
    }

    /**
     * Get new address (full node only)
     * @returns {Promise<string>} New address
     */
    async getNewAddress() {
        if (this.mode === CONNECTION_MODE.LIGHT) {
            throw new Error('getNewAddress not available in light wallet mode. Use local key generation.');
        }
        return await this.rpcCall('getnewaddress');
    }

    /**
     * Send to address (full node only)
     * In light mode, use TransactionBuilder instead
     */
    async sendToAddress(address, amount) {
        if (this.mode === CONNECTION_MODE.LIGHT) {
            throw new Error('sendToAddress not available in light wallet mode. Use TransactionBuilder.');
        }
        return await this.rpcCall('sendtoaddress', [address, amount]);
    }

    // ========================================================================
    // Low-level call methods
    // ========================================================================

    /**
     * Make JSON-RPC call to full node
     * @param {string} method - RPC method
     * @param {Array} params - Parameters
     * @returns {Promise<any>} Result
     */
    async rpcCall(method, params = []) {
        const url = `http://${this.rpcConfig.host}:${this.rpcConfig.port}/`;
        const headers = {
            'Content-Type': 'application/json',
            'X-Dilithion-RPC': '1'  // CSRF protection
        };

        if (this.rpcConfig.user && this.rpcConfig.pass) {
            headers['Authorization'] = 'Basic ' + btoa(this.rpcConfig.user + ':' + this.rpcConfig.pass);
        }

        const response = await this.fetchWithTimeout(url, {
            method: 'POST',
            headers,
            body: JSON.stringify({
                jsonrpc: '2.0',
                id: Date.now(),
                method,
                params
            })
        }, this.timeout);

        const data = await response.json();

        if (data.error) {
            const err = new Error(data.error.message || 'RPC Error');
            err.code = data.error.code;
            throw err;
        }

        return data.result;
    }

    /**
     * Make REST API call to seed node
     * @param {string} path - API path (e.g., '/api/v1/info')
     * @param {string} method - HTTP method
     * @param {Object} body - Request body (for POST)
     * @param {Object} fetchOptions - Extra fetch options (for example { cache: 'no-store' })
     * @returns {Promise<Object>} Response data
     */
    async restCall(path, method = 'GET', body = null, fetchOptions = null) {
        if (!this.lightConfig.currentNode) {
            throw new Error('No seed node selected');
        }

        const node = this.lightConfig.currentNode;
        // Rewrite /api/v1 prefix for chain-aware routing (e.g., /dilv/api/v1 for DilV)
        const chainPath = node.https ? path.replace('/api/v1', this.getApiPrefix()) : path;
        const url = node.https
            ? `https://${node.host}${chainPath}`
            : `http://${node.host}:${node.port}${path}`;

        const options = {
            method,
            headers: {
                'Accept': 'application/json'
            }
        };
        if (fetchOptions) Object.assign(options, fetchOptions);

        if (body) {
            options.headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify(body);
        }

        const response = await this.fetchWithTimeout(url, options, this.timeout);

        if (!response.ok) {
            // Handle error responses
            let errorMessage = `HTTP ${response.status}`;
            try {
                const errorData = await response.json();
                const errField = errorData.error || errorData.message;
                if (typeof errField === 'object') {
                    errorMessage = errField.message || JSON.stringify(errField);
                } else if (errField) {
                    errorMessage = errField;
                }
            } catch (e) {}

            const err = new Error(errorMessage);
            err.status = response.status;
            throw err;
        }

        return await response.json();
    }

    /**
     * Fetch with timeout
     * @param {string} url - URL to fetch
     * @param {Object} options - Fetch options
     * @param {number} timeout - Timeout in ms
     * @returns {Promise<Response>}
     */
    async fetchWithTimeout(url, options, timeout) {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), timeout);

        try {
            const response = await fetch(url, {
                ...options,
                signal: controller.signal
            });
            clearTimeout(timeoutId);
            return response;
        } catch (e) {
            clearTimeout(timeoutId);
            if (e.name === 'AbortError') {
                throw new Error('Request timed out');
            }
            throw e;
        }
    }

    // ========================================================================
    // Settings persistence
    // ========================================================================

    /**
     * Load settings from localStorage
     */
    loadSettings() {
        try {
            // Load mode
            const savedMode = localStorage.getItem('dilithionWalletMode');
            if (savedMode === CONNECTION_MODE.LIGHT) {
                this.mode = CONNECTION_MODE.LIGHT;
            }

            // Load RPC config
            const savedRpc = localStorage.getItem('dilithionWalletConfig');
            if (savedRpc) {
                this.rpcConfig = JSON.parse(savedRpc);
            }

            // Load light config
            const savedLight = localStorage.getItem('dilithionLightConfig');
            if (savedLight) {
                const config = JSON.parse(savedLight);
                this.lightConfig.testnet = config.testnet || false;
                if (config.testnet) {
                    this.lightConfig.seedNodes = TESTNET_SEED_NODES;
                }
            }
        } catch (e) {
            console.error('[ConnectionManager] Failed to load settings:', e);
        }
    }

    /**
     * Save settings to localStorage
     */
    saveSettings() {
        try {
            localStorage.setItem('dilithionWalletMode', this.mode);
            localStorage.setItem('dilithionWalletConfig', JSON.stringify(this.rpcConfig));
            localStorage.setItem('dilithionLightConfig', JSON.stringify({
                testnet: this.lightConfig.testnet
            }));
        } catch (e) {
            console.error('[ConnectionManager] Failed to save settings:', e);
        }
    }

    // ========================================================================
    // Event handling
    // ========================================================================

    /**
     * Add event listener
     * @param {string} event - Event name
     * @param {Function} callback - Callback function
     */
    on(event, callback) {
        if (this.listeners[event]) {
            this.listeners[event].push(callback);
        }
    }

    /**
     * Remove event listener
     * @param {string} event - Event name
     * @param {Function} callback - Callback to remove
     */
    off(event, callback) {
        if (this.listeners[event]) {
            this.listeners[event] = this.listeners[event].filter(cb => cb !== callback);
        }
    }

    /**
     * Emit event
     * @param {string} event - Event name
     * @param {any} data - Event data
     */
    emit(event, data) {
        if (this.listeners[event]) {
            for (const callback of this.listeners[event]) {
                try {
                    callback(data);
                } catch (e) {
                    console.error('[ConnectionManager] Event handler error:', e);
                }
            }
        }
    }
}

// Export for both module and browser use
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { ConnectionManager, CONNECTION_MODE };
} else if (typeof window !== 'undefined') {
    window.ConnectionManager = ConnectionManager;
    window.CONNECTION_MODE = CONNECTION_MODE;
}
