/**
 * Transaction Builder for Dilithion Light Wallet
 *
 * Builds and signs transactions locally without exposing private keys to any server.
 * Uses the REST API to fetch UTXOs and broadcast signed transactions.
 *
 * Copyright (c) 2025 The Dilithion Core developers
 * Distributed under the MIT software license
 */

// Transaction constants
const TX_VERSION = 1;
const SEQUENCE_FINAL = 0xFFFFFFFF;

// Dilithium3 sizes
const DILITHIUM3_SIG_SIZE = 3309;
const DILITHIUM3_PK_SIZE = 1952;
const SCRIPTSIG_SIZE = 2 + DILITHIUM3_SIG_SIZE + 2 + DILITHIUM3_PK_SIZE;  // 5265 bytes

// The node refuses a transaction larger than this many bytes: TxValidation::MAX_TRANSACTION_SIZE
// (src/consensus/tx_validation.h), checked at src/consensus/tx_validation.cpp:317 against the whole
// serialised size. One input is 5,308 bytes once signed, and a payment has at most 3 outputs (recipient,
// bridge marker, change; the marker's script is 26 bytes), so the node itself would take 188 inputs.
//
// The binding limit is lower, and is the proxy in front of the public API, not the node. The light wallet
// reaches the node through nginx (explorer.dilithion.org, /api/v1/ and /dilv/api/v1/), which has no
// client_max_body_size and so applies nginx's default of 1 MiB (1,048,576 bytes) to the request body, and
// answers HTTP 413 above it. The broadcast body is {"rawtx":"<hex>"}: 12 bytes of JSON plus 2 hex characters
// per transaction byte. One signed input is 5,308 bytes = 10,616 hex characters, and the 3 outputs plus
// the 10-byte header are 115 bytes = 230 hex characters, so
//     body(n) = 12 + 230 + 10,616 * n = 242 + 10,616 * n bytes.
// The body is held to at most 95% of 1,048,576 (996,147 bytes), a 5% margin for a header or JSON change:
//     n <= (996,147 - 242) / 10,616 = 93.8, so 93 inputs (body 987,530 bytes; 94 would be 998,146, over).
// selectUTXOs stops there, and so do maxSendable and the bridge deposit that are built on it. Raising the
// proxy limit is a server change; this constant must then be raised with it, not before.
const MAX_TRANSACTION_SIZE = 1000000;
const MAX_TX_OUTPUTS = 3;
const NODE_MAX_TX_INPUTS = Math.floor(
    (MAX_TRANSACTION_SIZE - (4 + 1 + 1 + 4) - MAX_TX_OUTPUTS * (8 + 1 + 26)) / (36 + 3 + SCRIPTSIG_SIZE + 4));
const PROXY_BODY_LIMIT = 1048576;                       // nginx default client_max_body_size (1m)
const PROXY_BODY_BUDGET = Math.floor(PROXY_BODY_LIMIT * 0.95);
const BROADCAST_BODY_OVERHEAD = 12 + 2 * (4 + 1 + 1 + 4 + MAX_TX_OUTPUTS * (8 + 1 + 26));
const BROADCAST_BODY_PER_INPUT = 2 * (36 + 3 + SCRIPTSIG_SIZE + 4);
const MAX_TX_INPUTS = Math.min(
    NODE_MAX_TX_INPUTS,
    Math.floor((PROXY_BODY_BUDGET - BROADCAST_BODY_OVERHEAD) / BROADCAST_BODY_PER_INPUT));

// Script opcodes
const OP_DUP = 0x76;
const OP_HASH160 = 0xA9;
const OP_EQUALVERIFY = 0x88;
const OP_CHECKSIG = 0xAC;

// Fee calculation constants (must match consensus: FEE_PER_BYTE = 5 ions/byte = 5000 ions/KB)
const MIN_FEE_RATE = 5000;      // ions per KB (consensus minimum)
const DEFAULT_FEE_RATE = 5000;  // ions per KB (matches FEE_PER_BYTE * 1000)
const DUST_THRESHOLD = 546;     // Coins below this are skipped as inputs (ions)
// Smallest money output the node accepts (consensus: src/consensus/tx_validation.cpp, 50,000 ions
// = 0.0005). The node's own wallet makes a change output only when change >= this amount and adds
// smaller change to the fee (src/wallet/wallet.cpp, "if (change >= DUST_THRESHOLD)"). Same here.
const MIN_OUTPUT_VALUE = 50000;

// Backstop against a fee that is far above anything a payment needs (M-3 mitigation). In Light mode the coin
// amounts and the fee rate both come from the API node, and the signature does not cover input values, so before
// signing the page refuses when the fee implied by the figures it was given (inputs less outputs) is above
//     max(MAX_FEE_CEILING, MAX_FEE_MULTIPLE * the fee for this size at the consensus minimum rate).
// MAX_FEE_CEILING = 10,000,000 ions (0.1 coin): the largest transaction one payment may be (MAX_TX_INPUTS = 93
// inputs, about 2,500,000 ions at the minimum rate; the node itself would allow 188, about 5,000,000) is
// well under it, so the ceiling is at least twice the node-level maximum and never refuses a legitimate payment.
// MAX_FEE_MULTIPLE = 4: a fee rate four times the consensus minimum is still accepted, which covers real congestion.
// The reference is the CONSENSUS minimum rate, not the node-reported rate, so a node that reports an inflated
// fee rate cannot raise its own cap. This does NOT detect a node that under-reports a coin consistently (the
// change is computed from the same figures); verifying input amounts against a second source is v4.6.1 work.
const MAX_FEE_CEILING = 10000000;
const MAX_FEE_MULTIPLE = 4;

/**
 * Transaction Builder class
 */
class TransactionBuilder {
    constructor(connectionManager, cryptoModule, localWallet) {
        this.conn = connectionManager || window.ConnectionManager && new window.ConnectionManager();
        this.crypto = cryptoModule || window.DilithiumCrypto;
        this.wallet = localWallet || window.LocalWallet && new window.LocalWallet();

        // Default fee rate (can be updated from network)
        this.feeRate = DEFAULT_FEE_RATE;
    }

    /** The most inputs one transaction may carry (the node's size limit, see MAX_TX_INPUTS). */
    get maxInputs() {
        return MAX_TX_INPUTS;
    }

    /**
     * Update fee rate from network
     */
    async updateFeeRate() {
        try {
            const feeInfo = await this.conn.getFeeRate();
            const reported = feeInfo.recommended || DEFAULT_FEE_RATE;
            this.feeRate = Math.max(reported, MIN_FEE_RATE);
            console.log('[TxBuilder] Fee rate updated:', this.feeRate, 'ions/KB (reported:', reported + ')');
        } catch (e) {
            console.warn('[TxBuilder] Failed to fetch fee rate, using default:', this.feeRate);
        }
    }

    /**
     * Estimate transaction size
     * @param {number} numInputs - Number of inputs
     * @param {number} numOutputs - Number of outputs
     * @returns {number} Estimated size in bytes
     */
    estimateSize(numInputs, numOutputs) {
        // Base transaction overhead
        // Version (4) + input count varint (1-3) + output count varint (1-3) + locktime (4)
        let size = 4 + 1 + 1 + 4;  // ~10 bytes

        // Each input: prevout (36) + scriptSig size varint (3) + scriptSig (5265) + sequence (4)
        size += numInputs * (36 + 3 + SCRIPTSIG_SIZE + 4);  // ~5308 bytes per input

        // Each output: value (8) + scriptPubKey size varint (1) + scriptPubKey (25)
        size += numOutputs * (8 + 1 + 25);  // 34 bytes per output

        return size;
    }

    /**
     * Calculate fee for transaction
     * @param {number} numInputs - Number of inputs
     * @param {number} numOutputs - Number of outputs
     * @returns {number} Fee in ions
     */
    calculateFee(numInputs, numOutputs) {
        const size = this.estimateSize(numInputs, numOutputs);
        // Fee rate is per KB (1000 bytes)
        return Math.ceil(size * this.feeRate / 1000);
    }

    /**
     * Select UTXOs for transaction (simple greedy algorithm)
     * @param {Array} utxos - Available UTXOs
     * @param {number} targetAmount - Amount to send (ions)
     * @param {number} estimatedFee - Estimated fee (ions)
     * @returns {Object} {selected: [], total: number, fee: number}
     */
    selectUTXOs(utxos, targetAmount, estimatedFee, truncated) {
        const selected = [];
        let total = 0;
        let immatureCount = 0;
        let capped = false;   // the input cap, not a lack of coins, stopped the selection

        // Only the coins this payment could actually spend are read: a block reward still maturing (the node
        // refuses to spend it; a missing "mature" field, an older node, counts as mature) and a dust output are
        // never used, so a bad figure on one of those cannot stop a payment the other coins can fund.
        // A coin that could be spent, and whose amount is not a positive whole number of ions, is not read as a
        // coin: the payment stops (the figure would feed the change, and so the fee).
        const candidates = [];
        for (const utxo of utxos) {
            if (!utxo || typeof utxo !== 'object') continue;
            if (utxo.mature === false) {
                immatureCount++;
                continue;
            }
            // Skipped here: a coin still maturing (above) and a coin for which `amount < DUST_THRESHOLD` is true.
            // That comparison coerces null, "", false and [] to 0, so those are skipped as dust too. Only undefined,
            // NaN and non-numeric strings reach the check below, which stops the payment (fail closed).
            if (utxo.amount < DUST_THRESHOLD) continue;
            if (!Number.isSafeInteger(utxo.amount)) {
                throw new Error('The node returned a coin amount this page cannot read exactly, so the payment was stopped. Nothing was sent.');
            }
            candidates.push(utxo);
        }
        // Sort by amount descending (prefer larger UTXOs to minimize inputs)
        const sorted = candidates.sort((a, b) => b.amount - a.amount);

        for (const utxo of sorted) {
            // One transaction carries at most MAX_TX_INPUTS inputs: the node refuses a larger one.
            if (selected.length >= MAX_TX_INPUTS) {
                capped = true;
                break;
            }

            // One transaction carries at most MAX_TX_INPUTS inputs: the node refuses a larger one.
            if (selected.length >= MAX_TX_INPUTS) {
                capped = true;
                break;
            }

            selected.push(utxo);
            total += utxo.amount;

            // Recalculate fee with current input count
            const fee = this.calculateFee(selected.length, 2);  // 2 outputs (recipient + change)

            if (total >= targetAmount + fee) {
                return { selected, total, fee };
            }
        }

        if (capped) {
            // The coins would cover it, but not within the size one transaction may have. Say so, and give the
            // largest amount that fits (the largest coins, at most MAX_TX_INPUTS of them, less the fee).
            const unit = this.chainId === 2 ? 'DilV' : 'DIL';
            const most = total - this.calculateFee(selected.length, 2);
            const head = `A payment from the browser wallet uses at most ${MAX_TX_INPUTS} coins, and this one needs more.`;
            const advice = 'Send the coins to your own address in smaller steps first to consolidate them into fewer, larger coins, then try again.';
            if (most >= MIN_OUTPUT_VALUE) {
                throw new Error(`${head} The most this address can send in one payment is ${(most / 100000000).toFixed(8)} ${unit}. ${advice} Nothing was sent.`);
            }
            throw new Error(`${head} The ${MAX_TX_INPUTS} largest coins of this address are too small to pay the fee for one payment. ${advice} Nothing was sent.`);
        }

        // Not enough funds
        const needed = targetAmount + this.calculateFee(selected.length || 1, 2);
        const maturing = immatureCount > 0
            ? ` ${immatureCount} coin${immatureCount === 1 ? ' is a block reward' : 's are block rewards'} still maturing and cannot be spent yet.`
            : '';
        if (truncated === true) {
            // The node lists at most 1,000 coins per address. The shortfall is on the listed
            // subset, so say that first; the missing amount is not (only) maturing rewards.
            throw new Error(`Insufficient funds. This address holds more than 1,000 coins, and the browser wallet can see only the first 1,000 of them. ` +
                `Available from those: ${total} ions, needed: ${needed} ions. ` +
                `Send a smaller amount.${maturing}`);
        }
        throw new Error(`Insufficient funds. Available: ${total} ions, needed: ${needed} ions.${maturing}`);
    }

    /**
     * The largest amount (ions) that selectUTXOs can fund from these coins right now, fee included
     * (the same selection rule as a real send, so the answer is the exact boundary). Returns 0 when
     * that is below the smallest payment the network accepts. Uses the builder's current fee rate.
     * @param {Array} utxos - the coins of ONE address
     * @returns {number} ions
     */
    maxSendable(utxos) {
        let lo = 0;
        let hi = 0;
        for (const u of utxos) {
            if (u && u.mature !== false && Number.isSafeInteger(u.amount) && u.amount >= DUST_THRESHOLD) hi += u.amount;
        }
        const fundable = (target) => {
            try { this.selectUTXOs(utxos, target, 0, false); return true; } catch (e) { return false; }
        };
        // Funding is monotone in the amount (a larger amount needs more coins and more fee), so the
        // greatest fundable amount is found by bisection.
        while (lo < hi) {
            const mid = Math.floor((lo + hi + 1) / 2);
            if (fundable(mid)) lo = mid; else hi = mid - 1;
        }
        return lo >= MIN_OUTPUT_VALUE ? lo : 0;
    }

    /**
     * Refuse a transaction whose fee, as implied by the input amounts the node reported, is above the cap
     * (see MAX_FEE_CEILING). Call after the outputs are final and before anything is signed.
     * @param {number} totalInputIons - the node-reported amounts of the inputs, summed
     * @param {Object} tx - the unsigned transaction (outputs include any OP_RETURN output)
     */
    assertFeeIsSane(totalInputIons, tx) {
        const outputsTotal = tx.outputs.reduce((s, o) => s + o.value, 0);
        const implied = totalInputIons - outputsTotal;
        const reference = Math.ceil(this.estimateSize(tx.inputs.length, tx.outputs.length) * MIN_FEE_RATE / 1000);
        const cap = Math.max(MAX_FEE_CEILING, MAX_FEE_MULTIPLE * reference);
        if (!Number.isSafeInteger(implied) || implied < 0 || implied > cap) {
            const unit = this.chainId === 2 ? 'DilV' : 'DIL';
            const shown = Number.isSafeInteger(implied) ? (implied / 100000000).toFixed(8) + ' ' + unit : 'an amount that cannot be read';
            throw new Error(`The fee for this payment would be ${shown}, far more than a payment needs, so it was stopped before signing. ` +
                `The figures from the network node do not add up. Try again later or use another node. Nothing was sent.`);
        }
    }

    /**
     * Build a transaction
     * @param {Array} inputs - Selected UTXOs
     * @param {string} toAddress - Recipient address
     * @param {number} amount - Amount to send (ions)
     * @param {string} changeAddress - Change address
     * @param {number} changeAmount - Change amount (ions)
     * @returns {Object} Unsigned transaction object
     */
    buildTransaction(inputs, toAddress, amount, changeAddress, changeAmount) {
        // Validate addresses
        if (!this.crypto.validateAddress(toAddress)) {
            throw new Error('Invalid recipient address');
        }
        if (amount < MIN_OUTPUT_VALUE) {
            // The node refuses any payment output below this, after the customer has signed.
            throw new Error('Amount is below the network minimum of 0.0005 per payment. Nothing was sent.');
        }
        // Change below the minimum is not made into an output (the node would refuse the
        // transaction); it goes to the fee, as in the node's own wallet.
        const hasChange = changeAmount >= MIN_OUTPUT_VALUE;
        if (hasChange && !this.crypto.validateAddress(changeAddress)) {
            throw new Error('Invalid change address');
        }

        // Build transaction object
        const tx = {
            version: TX_VERSION,
            inputs: [],
            outputs: [],
            lockTime: 0
        };

        // Add inputs
        for (const utxo of inputs) {
            tx.inputs.push({
                txid: utxo.txid,
                vout: utxo.vout,
                scriptSig: [],  // Empty, will be filled after signing
                sequence: SEQUENCE_FINAL
            });
        }

        // Add recipient output
        tx.outputs.push({
            value: amount,
            scriptPubKey: this.createScriptPubKey(toAddress)
        });

        // Add change output (only when it is at least the node's minimum output)
        if (hasChange) {
            tx.outputs.push({
                value: changeAmount,
                scriptPubKey: this.createScriptPubKey(changeAddress)
            });
        }

        return tx;
    }

    /**
     * Create P2PKH scriptPubKey from address
     * @param {string} address - Dilithion address
     * @returns {Uint8Array} scriptPubKey
     */
    createScriptPubKey(address) {
        // Decode address to get pubkey hash
        const decoded = this.crypto.base58check_decode(address);
        const pubkeyHash = decoded.payload;

        // P2PKH: OP_DUP OP_HASH160 <hash_size> <pubkey_hash> OP_EQUALVERIFY OP_CHECKSIG
        const script = new Uint8Array(25);
        script[0] = OP_DUP;
        script[1] = OP_HASH160;
        script[2] = 20;  // 0x14 = 20 bytes
        script.set(pubkeyHash, 3);
        script[23] = OP_EQUALVERIFY;
        script[24] = OP_CHECKSIG;

        return script;
    }

    /**
     * Serialize transaction for signing (empty scriptSig)
     * @param {Object} tx - Transaction object
     * @returns {Uint8Array} Serialized transaction
     */
    serializeForSigning(tx) {
        const data = [];

        // Version (4 bytes, little-endian)
        this.pushUint32LE(data, tx.version);

        // Input count (varint)
        this.pushVarint(data, tx.inputs.length);

        // Inputs (with empty scriptSig)
        for (const input of tx.inputs) {
            // Prevout txid (32 bytes, reversed)
            const txidBytes = this.hexToBytes(input.txid);
            for (let i = 31; i >= 0; i--) {
                data.push(txidBytes[i]);
            }

            // Prevout vout (4 bytes, little-endian)
            this.pushUint32LE(data, input.vout);

            // Empty scriptSig
            this.pushVarint(data, 0);

            // Sequence (4 bytes, little-endian)
            this.pushUint32LE(data, input.sequence);
        }

        // Output count (varint)
        this.pushVarint(data, tx.outputs.length);

        // Outputs
        for (const output of tx.outputs) {
            // Value (8 bytes, little-endian)
            this.pushUint64LE(data, output.value);

            // scriptPubKey
            this.pushVarint(data, output.scriptPubKey.length);
            for (const b of output.scriptPubKey) {
                data.push(b);
            }
        }

        // Locktime (4 bytes, little-endian)
        this.pushUint32LE(data, tx.lockTime);

        return new Uint8Array(data);
    }

    /**
     * Sign transaction
     * @param {Object} tx - Transaction object
     * @param {Uint8Array} privateKey - Private key for signing
     * @param {Uint8Array} publicKey - Public key for scriptSig
     * @returns {Promise<Object>} Signed transaction
     */
    async signTransaction(tx, privateKey, publicKey) {
        // Compute the base signing hash (tx serialized with empty scriptSigs)
        const serialized = this.serializeForSigning(tx);
        const txSigningHash = this.crypto.sha3_256(serialized);

        if (publicKey.length !== DILITHIUM3_PK_SIZE) {
            throw new Error(`Invalid public key size: ${publicKey.length}`);
        }

        // Chain ID for cross-chain replay protection (DIL=1, DilV=2)
        const chainId = this.chainId || 1;

        // Sign EACH input with its own sighash (input_idx differs per input)
        // Sighash = SHA3-256(tx_signing_hash(32) || input_idx(4 LE) || version(4 LE) || chain_id(4 LE))
        const signedInputs = [];
        for (let i = 0; i < tx.inputs.length; i++) {
            const sigMessage = new Uint8Array(44);
            sigMessage.set(txSigningHash, 0);

            // Input index (4 bytes LE)
            sigMessage[32] = i & 0xFF;
            sigMessage[33] = (i >> 8) & 0xFF;
            sigMessage[34] = (i >> 16) & 0xFF;
            sigMessage[35] = (i >> 24) & 0xFF;

            // Transaction version (4 bytes LE)
            sigMessage[36] = tx.version & 0xFF;
            sigMessage[37] = (tx.version >> 8) & 0xFF;
            sigMessage[38] = (tx.version >> 16) & 0xFF;
            sigMessage[39] = (tx.version >> 24) & 0xFF;

            // Chain ID (4 bytes LE)
            sigMessage[40] = chainId & 0xFF;
            sigMessage[41] = (chainId >> 8) & 0xFF;
            sigMessage[42] = (chainId >> 16) & 0xFF;
            sigMessage[43] = (chainId >> 24) & 0xFF;

            // Hash the 44-byte message
            const sigHash = this.crypto.sha3_256(sigMessage);

            // Sign with Dilithium
            const signature = await this.crypto.sign(sigHash, privateKey);
            if (signature.length !== DILITHIUM3_SIG_SIZE) {
                throw new Error(`Invalid signature size: ${signature.length}`);
            }

            const scriptSig = this.buildScriptSig(signature, publicKey);
            signedInputs.push({
                txid: tx.inputs[i].txid,
                vout: tx.inputs[i].vout,
                scriptSig: Array.from(scriptSig),
                sequence: tx.inputs[i].sequence
            });
        }

        return {
            version: tx.version,
            lockTime: tx.lockTime,
            inputs: signedInputs,
            outputs: tx.outputs.map(out => ({
                value: out.value,
                scriptPubKey: Array.from(out.scriptPubKey)
            }))
        };
    }

    /**
     * Build scriptSig from signature and public key
     * Format: [sig_size(2)] [signature] [pubkey_size(2)] [pubkey]
     * @param {Uint8Array} signature - Dilithium signature
     * @param {Uint8Array} publicKey - Public key
     * @returns {Uint8Array} scriptSig
     */
    buildScriptSig(signature, publicKey) {
        const scriptSig = new Uint8Array(2 + signature.length + 2 + publicKey.length);
        let pos = 0;

        // Signature size (2 bytes, little-endian)
        scriptSig[pos++] = signature.length & 0xFF;
        scriptSig[pos++] = (signature.length >> 8) & 0xFF;

        // Signature
        scriptSig.set(signature, pos);
        pos += signature.length;

        // Public key size (2 bytes, little-endian)
        scriptSig[pos++] = publicKey.length & 0xFF;
        scriptSig[pos++] = (publicKey.length >> 8) & 0xFF;

        // Public key
        scriptSig.set(publicKey, pos);

        return scriptSig;
    }

    /**
     * Serialize signed transaction to hex
     * @param {Object} tx - Signed transaction object
     * @returns {string} Hex-encoded transaction
     */
    serializeTransaction(tx) {
        const data = [];

        // Version (4 bytes, little-endian)
        this.pushUint32LE(data, tx.version);

        // Input count (varint)
        this.pushVarint(data, tx.inputs.length);

        // Inputs
        for (const input of tx.inputs) {
            // Prevout txid (32 bytes, reversed)
            const txidBytes = this.hexToBytes(input.txid);
            for (let i = 31; i >= 0; i--) {
                data.push(txidBytes[i]);
            }

            // Prevout vout (4 bytes, little-endian)
            this.pushUint32LE(data, input.vout);

            // scriptSig
            this.pushVarint(data, input.scriptSig.length);
            for (const b of input.scriptSig) {
                data.push(b);
            }

            // Sequence (4 bytes, little-endian)
            this.pushUint32LE(data, input.sequence);
        }

        // Output count (varint)
        this.pushVarint(data, tx.outputs.length);

        // Outputs
        for (const output of tx.outputs) {
            // Value (8 bytes, little-endian)
            this.pushUint64LE(data, output.value);

            // scriptPubKey
            this.pushVarint(data, output.scriptPubKey.length);
            for (const b of output.scriptPubKey) {
                data.push(b);
            }
        }

        // Locktime (4 bytes, little-endian)
        this.pushUint32LE(data, tx.lockTime);

        return this.bytesToHex(new Uint8Array(data));
    }

    /**
     * Send transaction (high-level API)
     * @param {string} fromAddress - Sender address (must be in wallet)
     * @param {string} toAddress - Recipient address
     * @param {number} amount - Amount to send (in DIL, not ions)
     * @param {Function} [stopReason] - called after every await; returns a non-empty message when the
     *        payment must not go on (the page uses it to stop when the wallet's network changed)
     * @returns {Promise<Object>} {txid, hex, fee}
     */
    async send(fromAddress, toAddress, amount, stopReason) {
        const check = () => { const why = stopReason ? stopReason() : ''; if (why) throw new Error(why); };
        // Convert to ions (1 DIL = 100,000,000 ions)
        const amountIons = Math.round(amount * 100000000);

        if (amountIons <= 0) {
            throw new Error('Amount must be greater than 0');
        }

        // Update fee rate
        await this.updateFeeRate();
        check();

        // Get UTXOs for address
        console.log('[TxBuilder] Fetching UTXOs for', fromAddress);
        const utxoResponse = await this.conn.getUTXOs(fromAddress);
        check();
        const utxos = utxoResponse.utxos || utxoResponse;

        if (!utxos || utxos.length === 0) {
            throw new Error('No UTXOs available for address');
        }

        // Select UTXOs
        const { selected, total, fee } = this.selectUTXOs(utxos, amountIons, 0, utxoResponse.truncated === true);
        console.log('[TxBuilder] Selected', selected.length, 'UTXOs, total:', total, 'fee:', fee);

        // Calculate change
        const changeAmount = total - amountIons - fee;

        // Build transaction
        const tx = this.buildTransaction(selected, toAddress, amountIons, fromAddress, changeAmount);

        // The fee actually paid: everything the inputs hold that the outputs do not carry. It is
        // larger than the estimate when small change was added to it.
        const paidFee = total - tx.outputs.reduce((s, o) => s + o.value, 0);
        this.assertFeeIsSane(total, tx);   // before the wallet is touched, let alone signing

        // Get private key and public key from wallet
        if (!this.wallet.isWalletUnlocked()) {
            throw new Error('Wallet is locked. Please unlock first.');
        }

        const privateKey = await this.wallet.getPrivateKey(fromAddress);
        check();

        // Derive public key from private key path
        const addresses = await this.wallet.getAddresses();
        check();
        const addrRecord = addresses.find(a => a.address === fromAddress);
        if (!addrRecord) {
            throw new Error('Address not found in wallet');
        }

        // Re-derive keys to get public key
        const keyData = await this.crypto.deriveChildKey(
            this.wallet.decryptedSeed,
            addrRecord.path
        );
        check();

        // Sign transaction
        console.log('[TxBuilder] Signing transaction...');
        const signedTx = await this.signTransaction(tx, privateKey, keyData.publicKey);
        check();

        // Serialize to hex
        const rawTx = this.serializeTransaction(signedTx);
        console.log('[TxBuilder] Transaction size:', rawTx.length / 2, 'bytes');

        // Broadcast
        console.log('[TxBuilder] Broadcasting transaction...');
        const result = await this.conn.broadcast(rawTx);

        console.log('[TxBuilder] Transaction broadcast:', result.txid);

        return {
            txid: result.txid,
            hex: rawTx,
            fee: paidFee / 100000000,  // Convert back to DIL
            feeIons: paidFee
        };
    }

    // ========================================================================
    // Helper functions
    // ========================================================================

    pushUint32LE(arr, value) {
        arr.push(value & 0xFF);
        arr.push((value >> 8) & 0xFF);
        arr.push((value >> 16) & 0xFF);
        arr.push((value >> 24) & 0xFF);
    }

    pushUint64LE(arr, value) {
        // JavaScript safe integer limit means we need to handle this carefully
        const low = value >>> 0;
        const high = Math.floor(value / 0x100000000) >>> 0;

        arr.push(low & 0xFF);
        arr.push((low >> 8) & 0xFF);
        arr.push((low >> 16) & 0xFF);
        arr.push((low >> 24) & 0xFF);
        arr.push(high & 0xFF);
        arr.push((high >> 8) & 0xFF);
        arr.push((high >> 16) & 0xFF);
        arr.push((high >> 24) & 0xFF);
    }

    pushVarint(arr, value) {
        if (value < 253) {
            arr.push(value);
        } else if (value <= 0xFFFF) {
            arr.push(253);
            arr.push(value & 0xFF);
            arr.push((value >> 8) & 0xFF);
        } else if (value <= 0xFFFFFFFF) {
            arr.push(254);
            this.pushUint32LE(arr, value);
        } else {
            arr.push(255);
            this.pushUint64LE(arr, value);
        }
    }

    hexToBytes(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < hex.length; i += 2) {
            bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
        }
        return bytes;
    }

    bytesToHex(bytes) {
        return Array.from(bytes)
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }
}

// The smallest money output the node accepts, for the pages that build a transaction another way (the bridge
// deposit in Full Node mode): one constant, not a second copy.
TransactionBuilder.MIN_OUTPUT_VALUE = MIN_OUTPUT_VALUE;

/**
 * Read the outputs of a serialised transaction: [{ value (ions), scriptHex }]. Used on a transaction a node
 * has signed, to check what it pays before it is broadcast (the page decides what it will accept; this only
 * reads). Strict: anything that is not a well-formed transaction, including bytes left over, throws.
 * Layout: version(4) | inputs: n, [txid(32) vout(4) scriptSig(len) sequence(4)] | outputs: n, [value(8) script(len)] | locktime(4).
 * @param {string} hex
 * @returns {Array<{value:number, scriptHex:string}>}
 */
TransactionBuilder.decodeOutputs = function decodeOutputs(hex) {
    if (typeof hex !== 'string' || hex.length < 20 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
        throw new Error('not a transaction');
    }
    const n = hex.length / 2;
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
    let o = 0;
    const need = (k) => { if (o + k > n) throw new Error('truncated transaction'); };
    const varint = () => {
        need(1);
        const f = b[o++];
        if (f < 253) return f;
        if (f === 253) { need(2); const v = b[o] | (b[o + 1] << 8); o += 2; return v; }
        if (f === 254) { need(4); const v = (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000; o += 4; return v; }
        throw new Error('count too large');
    };
    need(4); o += 4;                                  // version
    const nIn = varint();
    for (let i = 0; i < nIn; i++) {
        need(36); o += 36;                            // prevout
        const sl = varint(); need(sl); o += sl;       // scriptSig
        need(4); o += 4;                              // sequence
    }
    const nOut = varint();
    const outputs = [];
    for (let i = 0; i < nOut; i++) {
        need(8);
        const lo = (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000;
        const hi = (b[o + 4] | (b[o + 5] << 8) | (b[o + 6] << 16)) + b[o + 7] * 0x1000000;
        o += 8;
        if (hi >= 0x200000) throw new Error('output amount too large');   // above 2^53: not a number this page can hold
        const sl = varint(); need(sl);
        let scriptHex = '';
        for (let k = 0; k < sl; k++) scriptHex += b[o + k].toString(16).padStart(2, '0');
        o += sl;
        outputs.push({ value: hi * 0x100000000 + lo, scriptHex });
    }
    need(4); o += 4;                                  // locktime
    if (o !== n) throw new Error('bytes left over after the transaction');
    return outputs;
};

/**
 * Read the inputs of a serialised transaction: [{ txid, vout }], txid as the node writes it (the prevout hash is
 * stored reversed, so it is reversed back here). Used with decodeOutputs on a transaction a node has signed:
 * the page refuses to broadcast unless the inputs are exactly the coins that were selected and confirmed, so
 * a node cannot add inputs and let the surplus go to the fee. This reads the input section only; the bytes
 * left over after the transaction are refused by decodeOutputs, which is always called as well.
 * @param {string} hex
 * @returns {Array<{txid:string, vout:number}>}
 */
TransactionBuilder.decodeInputs = function decodeInputs(hex) {
    if (typeof hex !== 'string' || hex.length < 20 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
        throw new Error('not a transaction');
    }
    const n = hex.length / 2;
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
    let o = 0;
    const need = (k) => { if (o + k > n) throw new Error('truncated transaction'); };
    const varint = () => {
        need(1);
        const f = b[o++];
        if (f < 253) return f;
        if (f === 253) { need(2); const v = b[o] | (b[o + 1] << 8); o += 2; return v; }
        if (f === 254) { need(4); const v = (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000; o += 4; return v; }
        throw new Error('count too large');
    };
    need(4); o += 4;                                  // version
    const nIn = varint();
    const inputs = [];
    for (let i = 0; i < nIn; i++) {
        need(36);
        let txid = '';
        for (let k = 31; k >= 0; k--) txid += b[o + k].toString(16).padStart(2, '0');
        const vout = (b[o + 32] | (b[o + 33] << 8) | (b[o + 34] << 16)) + b[o + 35] * 0x1000000;
        o += 36;                                      // prevout
        const sl = varint(); need(sl); o += sl;       // scriptSig
        need(4); o += 4;                              // sequence
        inputs.push({ txid, vout });
    }
    return inputs;
};

TransactionBuilder.MAX_FEE_CEILING = MAX_FEE_CEILING;
TransactionBuilder.MAX_FEE_MULTIPLE = MAX_FEE_MULTIPLE;

// Export for both module and browser use
if (typeof module !== 'undefined' && module.exports) {
    module.exports = TransactionBuilder;
} else if (typeof window !== 'undefined') {
    window.TransactionBuilder = TransactionBuilder;
}
