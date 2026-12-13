#!/usr/bin/env node
// Light-wallet bridge deposit: ONE address spends, signs and receives the change.
//
// A browser wallet can hold coins on several addresses, but a transaction is signed with one
// key. The node checks every input against the public key hash of the coin it spends, so a
// deposit that mixed coins from two addresses would be refused at broadcast. The deposit must
// therefore pick a single address that covers the amount by itself, or say so plainly.
//
// This test loads the SHIPPED sources, not copies:
//   * TransactionBuilder, DilithiumCrypto (real Dilithium3 WASM) and ConnectionManager are
//     required from website/js.
//   * bridgeExecuteDeposit and the ordinary-send message are cut out of website/wallet.html
//     and evaluated against stubs for the page, the wallet store and the network.
//     If a marker is missing the test FAILS (it never skips).
//
// Run:  node website/tests/bridge/bridge-deposit.test.js      (no packages needed, no network)
// Make: make check-wallet-bridge-deposit-js

'use strict';
const fs = require('fs');
const path = require('path');
const assert = require('assert');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const JS = path.join(ROOT, 'website', 'js');
const WALLET_PATH = path.join(ROOT, 'website', 'wallet.html');

// Quiet the shipped modules' own console chatter; test lines use process.stdout.
const realLog = console.log;
function say(s) { process.stdout.write(s + '\n'); }

// ---- real shipped modules ---------------------------------------------------------------
Object.assign(global, require(path.join(JS, 'vendor', 'sha3.min.js')));   // sha3_256 / sha3_512 globals
global.DilithiumModule = require(path.join(JS, 'dilithium.js'));
const RealCrypto = require(path.join(JS, 'dilithium-crypto.js'));
const TransactionBuilder = require(path.join(JS, 'transaction-builder.js'));
global.window = global.window || { location: { hostname: '127.0.0.1', port: '8332' } };
const { ConnectionManager } = require(path.join(JS, 'connection-manager.js'));

// the real ethers 5.7.2 the page loads (website/js/vendor), for the address checksum
const ETHERS = require(path.join(JS, 'vendor', 'ethers.umd.min.js'));
const HELPERS = ['function bridgeHexToBytes(', 'function bridgeConcatBytes(', 'function bridgeSignedOutputsProblem(', 'function bridgeSignedInputsProblem('];
// the destination-address check (T12 asserts it exists in the page, so a missing one fails there)
if (fs.readFileSync(path.join(__dirname, '..', '..', 'wallet.html'), 'utf8').includes('function bridgeValidateBaseAddress(')) {
    HELPERS.push('function bridgeValidateBaseAddress(');
}

// ---- page cut-outs ----------------------------------------------------------------------
const page = fs.readFileSync(WALLET_PATH, 'utf8');
// The deposit is two functions: the entry (takes the payment lock, releases it on every exit) and the body.
const DEPOSIT_FNS = ['async function bridgeExecuteDeposit('];
if (page.includes('async function bridgeRunDeposit(')) DEPOSIT_FNS.push('async function bridgeRunDeposit(');

function mustIndex(hay, needle, from) {
    const i = hay.indexOf(needle, from || 0);
    if (i < 0) throw new Error('marker not found in website/wallet.html: ' + needle);
    return i;
}
function extractFunction(src, header) {
    const start = mustIndex(src, header);
    const open = mustIndex(src, '{', start);
    let depth = 0;
    for (let i = open; i < src.length; i++) {
        if (src[i] === '{') depth++;
        else if (src[i] === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
    }
    throw new Error('unbalanced braces after: ' + header);
}

// ---- test runner (async) ----------------------------------------------------------------
const tests = [];
function test(name, fn) { tests.push({ name, fn }); }

// ---- fixtures ---------------------------------------------------------------------------
const COIN = 100000000;
const SEED = new Uint8Array(64).fill(7);
const keys = [];            // { path, address, privateKey, publicKey }
let nextTxid = 1;
function txid() { return (nextTxid++).toString(16).padStart(64, '0'); }

async function setupKeys() {
    await RealCrypto.init();
    for (let i = 0; i < 5; i++) {
        const p = `m/44'/573'/0'/0'/${i}'`;
        const k = await RealCrypto.deriveChildKey(SEED, p);
        keys.push({ path: p, address: RealCrypto.deriveAddress(k.publicKey), privateKey: k.privateKey, publicKey: k.publicKey });
    }
}
const BRIDGE_ADDR_KEY = 3;   // keys[3] plays the DIL bridge's own address (a valid recipient)
const DILV_BRIDGE_ADDR_KEY = 4;   // keys[4] plays the DilV bridge address
const BASE_ADDR = '0x' + 'ab'.repeat(20);

// coins: array indexed by key number -> array of amounts in DIL (or {amt, mature, truncated})
function buildEnv(layout, opts) {
    opts = opts || {};
    const byAddr = {};
    const owner = {};        // 'txid:vout' -> address
    layout.forEach((list, idx) => {
        const addr = keys[idx].address;
        byAddr[addr] = { utxos: [], truncated: false };
        list.forEach(c => {
            const o = typeof c === 'number' ? { amt: c } : c;
            const t = txid();
            const coin = { txid: t, vout: 0, value: Math.round(o.amt * COIN), amount: Math.round(o.amt * COIN) };
            if (o.mature === false) coin.mature = false;
            if (o.mature === true) coin.mature = true;
            byAddr[addr].utxos.push(coin);
            owner[t + ':0'] = addr;
        });
        if (list.truncated) byAddr[addr].truncated = true;
    });
    const order = opts.order || layout.map((_, i) => i);
    const records = order.map(i => ({ address: keys[i].address, path: keys[i].path }));

    const rec = { signKeys: [], signedTxs: [], unsignedTxs: [], broadcasts: [], privateKeyReqs: [], built: 0, utxoCalls: 0 };

    const localWallet = {
        decryptedSeed: SEED,
        isWalletUnlocked: () => true,
        getAddresses: async () => records,
        getPrivateKey: async (addr) => {
            rec.privateKeyReqs.push(addr);
            const i = keys.findIndex(k => k.address === addr);
            if (i < 0) throw new Error('Address not found in wallet');
            return keys[i].privateKey;
        }
    };
    const crypto = Object.assign({}, RealCrypto, {
        sign: async (h, k) => { rec.signKeys.push(k); return RealCrypto.sign(h, k); }
    });
    const connectionManager = {
        getMode: () => 'light',
        getUTXOs: async (addr) => {
            rec.utxoCalls++;
            const e = byAddr[addr];
            if (!e) return { utxos: [] };
            const r = { utxos: e.utxos.map(u => Object.assign({}, u)) };
            if (e.truncated) r.truncated = true;
            return r;
        },
        broadcast: async (hex) => {
            rec.broadcasts.push(hex);
            if (opts.broadcastError) throw opts.broadcastError;
            return { txid: opts.broadcastTxid !== undefined ? opts.broadcastTxid : 'f'.repeat(64) };
        },
        // GET /api/v1/info: "chain" is main or test only; "network" is the node's own name (src/rpc/rest_api.cpp HandleInfo).
        // apiNetwork defaults to the deposit's own coin when the deposit is run (runDeposit, makeLive); a test sets it to differ.
        apiNetwork: undefined,
        infoCalls: 0,
        getBlockchainInfo: async () => {
            connectionManager.infoCalls++;
            if (opts.infoSeq) return opts.infoSeq(connectionManager.infoCalls);
            return { chain: 'main', network: connectionManager.apiNetwork, height: 100 };
        }
    };
    const txBuilder = new TransactionBuilder(connectionManager, crypto, localWallet);
    const origBuild = txBuilder.buildTransaction.bind(txBuilder);
    txBuilder.buildTransaction = (...a) => { rec.built++; return origBuild(...a); };
    const origSign = txBuilder.signTransaction.bind(txBuilder);
    txBuilder.signTransaction = async (tx, priv, pub) => {
        rec.unsignedTxs.push(structuredClone(tx));
        const s = await origSign(tx, priv, pub);
        rec.signedTxs.push(s);
        return s;
    };
    return { rec, owner, localWallet, crypto, connectionManager, txBuilder };
}

// A stub DOM element: records every innerHTML write; supports appendChild and textContent.
function makeEl() {
    const el = { style: {}, children: [], htmlWrites: [], _html: '', _text: '', value: '', className: '', scrollTop: 0, scrollHeight: 0,
        appendChild(c) { this.children.push(c); return c; }, setAttribute() {} };
    Object.defineProperty(el, 'innerHTML', {
        get() { return this._html; },
        set(v) { this.htmlWrites.push(String(v)); this._html = String(v); if (v === '') this.children.length = 0; }
    });
    Object.defineProperty(el, 'textContent', {
        get() { return this._text; },
        set(v) { this._text = String(v); if (v === '') { this.children.length = 0; this._html = ''; } }
    });
    return el;
}
function textLinesOf(el) {
    const lines = el._html.replace(/<[^>]+>/g, '\n').split('\n').map(s => s.trim()).filter(Boolean);
    const walk = (node) => {
        const t = String(node.textContent || '').trim();
        if (t) lines.push(t);
        for (const c of (node.children || [])) walk(c);
    };
    for (const c of el.children) walk(c);
    return lines;
}

// Evaluate the SHIPPED bridgeExecuteDeposit against the stubs; returns the status text.
// opts: chain (the bridge tab's toggle, default 'dil'), active (the wallet's active chain, default = chain),
//       baseAddr (the 0x address typed, default BASE_ADDR)
async function runDeposit(env, amountDil, opts) {
    opts = opts || {};
    const chain = opts.chain || 'dil';
    const active = opts.active || chain;
    const src = DEPOSIT_FNS.map(h => extractFunction(page, h)).join('\n');
    const helpers = HELPERS.map(h => extractFunction(page, h)).join('\n');
    const status = makeEl();
    const btn = { disabled: false };
    if (env.connectionManager.apiNetwork === undefined) env.connectionManager.apiNetwork = chain === 'dilv' ? 'dilv' : 'mainnet';
    const els = {
        bridgeDepositBaseAddr: { value: opts.baseAddr !== undefined ? opts.baseAddr : BASE_ADDR },
        bridgeDepositAmount: { value: String(amountDil) },
        bridgeDepositStatus: status,
        bridgeDepositBtn: btn
    };
    const document = { getElementById: id => els[id] || { value: '', style: {} }, createElement: () => makeEl() };
    const confirms = [];
    const confirmFn = (m) => { confirms.push(m); return true; };
    const BRIDGE_LIMITS = {
        dil: { maxPerDeposit: 500, dailyCap: 1000, coin: 'DIL', wrapped: 'wDIL' },
        dilv: { maxPerDeposit: 5000, dailyCap: 10000, coin: 'DilV', wrapped: 'wDILV' }
    };
    const BRIDGE_CONFIG = { dilBridgeAddress: keys[BRIDGE_ADDR_KEY].address, dilvBridgeAddress: keys[DILV_BRIDGE_ADDR_KEY].address };
    const fn = new Function('document', 'bridgeDepositChain', 'activeChain', 'ethers', 'BRIDGE_LIMITS', 'BRIDGE_CONFIG', 'localWallet',
        'connectionManager', 'txBuilder', 'DilithiumCrypto', 'confirm', 'bridgeValidateDeposit', 'rpcCall', 'showNotification',
        'let chainSwitchGen = 0; let paymentLock = null;\n' + helpers + '\n' + src + '\nreturn bridgeExecuteDeposit;')(
        document, chain, active, ETHERS, BRIDGE_LIMITS, BRIDGE_CONFIG, env.localWallet, env.connectionManager, env.txBuilder,
        env.crypto, confirmFn, () => {}, async () => { throw new Error('rpcCall must not be used in light mode'); }, () => {});
    const savedLog = console.log; console.log = () => {};
    try { await fn(); } finally { console.log = savedLog; }
    const text = textLinesOf(status);
    return { text, joined: text.join(' | '), confirms, status, btn };
}

function keyIndexOfPrivate(priv) { return keys.findIndex(k => Buffer.from(k.privateKey).equals(Buffer.from(priv))); }

// The node-side per-input rule, in JS: the public key in the input's scriptSig must hash to
// the address of the coin the input spends ("Public key hash does not match scriptPubKey"),
// and the signature must verify over that input's sighash. Returns a list of problems.
async function verifyPerInput(env, unsigned, signed) {
    const problems = [];
    const builder = env.txBuilder;
    const txSigningHash = RealCrypto.sha3_256(builder.serializeForSigning(unsigned));
    for (let i = 0; i < signed.inputs.length; i++) {
        const inp = signed.inputs[i];
        const ss = Uint8Array.from(inp.scriptSig);
        const sigLen = ss[0] | (ss[1] << 8);
        const sig = ss.slice(2, 2 + sigLen);
        const pkLen = ss[2 + sigLen] | (ss[3 + sigLen] << 8);
        const pk = ss.slice(4 + sigLen, 4 + sigLen + pkLen);
        const spentOwner = env.owner[inp.txid + ':' + inp.vout];
        if (RealCrypto.deriveAddress(pk) !== spentOwner) {
            problems.push('input ' + i + ': public key hash does not match scriptPubKey of the coin it spends');
            continue;
        }
        const m = new Uint8Array(44);
        m.set(txSigningHash, 0);
        m[32] = i & 0xFF; m[33] = (i >> 8) & 0xFF;
        m[36] = unsigned.version & 0xFF;
        m[40] = (builder.chainId || 1) & 0xFF;
        const ok = await RealCrypto.verify(sig, RealCrypto.sha3_256(m), pk);
        if (!ok) problems.push('input ' + i + ': signature does not verify');
    }
    return problems;
}

// Independent copy of the OLD (pre-change) greedy, used only by T4 to prove "unchanged".
function oldSelection(coinsSats, depositSats) {
    const FEE_RATE = 6, MAX_INPUTS = 50, OPV = 50000;
    const sorted = coinsSats.slice().sort((a, b) => b - a);
    const needed = depositSats + MAX_INPUTS * 5400 * FEE_RATE + OPV + 1000;
    let n = 0, total = 0;
    for (const c of sorted) { if (n >= MAX_INPUTS) break; n++; total += c; if (total >= needed) break; }
    const fee = (n * 5400 + 200) * FEE_RATE;
    return { n, total, fee, ok: total >= depositSats + fee + OPV };
}

function outputsOf(unsigned) { return unsigned.outputs; }
function p2pkhHashHex(script) { return Buffer.from(script.slice(3, 23)).toString('hex'); }
function hashHexOf(address) { return Buffer.from(RealCrypto.base58check_decode(address).payload).toString('hex'); }

// ---- T1 ---------------------------------------------------------------------------------
test('T1 coins on two addresses, neither covers alone, total covers: nothing is built or signed, new message shown', async () => {
    const env = buildEnv([[6], [6]]);                  // 6 + 6 = 12 DIL, deposit 10
    const r = await runDeposit(env, 10);
    assert.strictEqual(env.rec.built, 0, 'a transaction was built: ' + r.joined);
    assert.strictEqual(env.rec.signKeys.length, 0, 'something was signed');
    assert.strictEqual(env.rec.broadcasts.length, 0, 'something was broadcast');
    assert.strictEqual(r.confirms.length, 0, 'the user was asked to confirm a deposit that cannot be sent');
    assert.ok(/no single address/i.test(r.joined), 'missing "no single address" wording: ' + r.joined);
    // the most one address can deposit: its 6 DIL less the 1-input fee and the 0.0005 marker
    assert.ok(r.joined.includes('5.99916400 DIL'), 'largest one-address deposit missing: ' + r.joined);
    const a0 = keys[0].address, a1 = keys[1].address;
    const best = a0 < a1 ? a0 : a1;                    // equal amounts: the lower address string is "best"
    const short = best.substring(0, 12) + '...' + best.substring(best.length - 6);
    assert.ok(r.joined.includes(short), 'shortened best address missing (' + short + '): ' + r.joined);
    assert.ok(/deposit up to 5\.99916400 DIL/i.test(r.joined), 'action "deposit up to <max>" missing: ' + r.joined);
    // an instruction the page cannot carry out reliably is not given
    assert.ok(!/send your coins/i.test(r.joined) && !/first send/i.test(r.joined) && !/then deposit again/i.test(r.joined),
        'the "move your coins first" advice must be gone: ' + r.joined);
});

test('T1b same, and the best address has maturing rewards and a cut listing: both sentences appear', async () => {
    const l0 = [6, { amt: 40, mature: false }]; l0.truncated = true;
    const env = buildEnv([l0, [5]]);
    const r = await runDeposit(env, 10);
    assert.strictEqual(env.rec.built, 0);
    assert.ok(/more than 1,000 coins/.test(r.joined), 'truncated wording missing: ' + r.joined);
    assert.ok(/can see only the first 1,000/.test(r.joined) && !/can be used in one transaction/.test(r.joined), 'listing wording: ' + r.joined);
    assert.ok(/1 coin is a block reward still maturing/.test(r.joined), 'maturing wording missing: ' + r.joined);
});

// ---- T2 ---------------------------------------------------------------------------------
test('T2 two addresses, one covers alone: every input, the signing key and the change belong to that address', async () => {
    // Largest-first across addresses would take B7 then A6: the defect. B alone covers (7 + 5).
    const env = buildEnv([[6], [7, 5]]);
    const r = await runDeposit(env, 10);
    assert.strictEqual(env.rec.signedTxs.length, 1, 'no signed transaction: ' + r.joined);
    const B = keys[1].address;
    const signed = env.rec.signedTxs[0], unsigned = env.rec.unsignedTxs[0];
    const owners = signed.inputs.map(i => env.owner[i.txid + ':' + i.vout]);
    assert.deepStrictEqual(Array.from(new Set(owners)), [B], 'inputs come from more than one address: ' + JSON.stringify(owners.map(o => keys.findIndex(k => k.address === o))));
    const signers = Array.from(new Set(env.rec.signKeys.map(keyIndexOfPrivate)));
    assert.deepStrictEqual(signers, [1], 'signer key indexes used: ' + JSON.stringify(signers));
    assert.deepStrictEqual(Array.from(new Set(env.rec.privateKeyReqs)), [B], 'private key asked for: ' + env.rec.privateKeyReqs);
    const out = outputsOf(unsigned);
    const change = out[out.length - 1];
    assert.strictEqual(p2pkhHashHex(change.scriptPubKey), hashHexOf(B), 'change does not go to the spending address');
    assert.strictEqual(env.rec.broadcasts.length, 1);
});

// ---- T3 ---------------------------------------------------------------------------------
test('T3a both cover: fewest inputs wins', async () => {
    const env = buildEnv([[6, 5], [12]]);               // A needs 2 inputs, B needs 1
    await runDeposit(env, 10);
    const owners = env.rec.signedTxs[0].inputs.map(i => env.owner[i.txid + ':' + i.vout]);
    assert.deepStrictEqual(Array.from(new Set(owners)), [keys[1].address]);
    assert.strictEqual(owners.length, 1);
});
test('T3b both cover with the same input count: larger spendable total wins', async () => {
    const env = buildEnv([[12], [13]]);
    await runDeposit(env, 10);
    const owners = env.rec.signedTxs[0].inputs.map(i => env.owner[i.txid + ':' + i.vout]);
    assert.deepStrictEqual(Array.from(new Set(owners)), [keys[1].address]);
});
test('T3c a tie on inputs and total: the lower address string wins, whatever order the wallet lists them', async () => {
    const lower = keys[0].address < keys[1].address ? 0 : 1;
    for (const order of [[0, 1], [1, 0]]) {
        const env = buildEnv([[12], [12]], { order });
        await runDeposit(env, 10);
        const owners = env.rec.signedTxs[0].inputs.map(i => env.owner[i.txid + ':' + i.vout]);
        assert.deepStrictEqual(Array.from(new Set(owners)), [keys[lower].address], 'order ' + order);
    }
});
test('T3d the total counts only the address\'s own mature coins', async () => {
    // B has a bigger total only because of a maturing reward, which does not count.
    const env = buildEnv([[12], [{ amt: 12 }, { amt: 90, mature: false }]]);
    // equal mature totals and inputs -> lower string; the 90 DIL immature coin must not tip it
    const lower = keys[0].address < keys[1].address ? 0 : 1;
    await runDeposit(env, 10);
    const owners = env.rec.signedTxs[0].inputs.map(i => env.owner[i.txid + ':' + i.vout]);
    assert.deepStrictEqual(Array.from(new Set(owners)), [keys[lower].address]);
});

// ---- T4 ---------------------------------------------------------------------------------
test('T4 one address only: same selection, same change, same messages as before', async () => {
    const coins = [3, 4, 2, 6];
    const env = buildEnv([coins]);
    await runDeposit(env, 10);
    const exp = oldSelection(coins.map(c => c * COIN), 10 * COIN);
    assert.ok(exp.ok);
    const signed = env.rec.signedTxs[0], unsigned = env.rec.unsignedTxs[0];
    assert.strictEqual(signed.inputs.length, exp.n);
    const out = unsigned.outputs;
    assert.strictEqual(out[0].value, 10 * COIN);
    assert.strictEqual(out[1].value, 50000);
    assert.strictEqual(out[2].value, exp.total - 10 * COIN - 50000 - exp.fee);
    assert.strictEqual(p2pkhHashHex(out[2].scriptPubKey), hashHexOf(keys[0].address));
    assert.deepStrictEqual(Array.from(new Set(env.rec.signKeys.map(keyIndexOfPrivate))), [0]);
    // short wallet: the old plain shortfall text
    const env2 = buildEnv([[3, 2]]);
    const r2 = await runDeposit(env2, 10);
    assert.strictEqual(env2.rec.built, 0);
    assert.ok(/Insufficient funds\. Have 5\.0000 DIL, need 10\.\d{4}\./.test(r2.joined), r2.joined);
    assert.ok(!/no single address/i.test(r2.joined), 'one address must not get the split-funds text');
});

test('T4b two addresses whose total cannot cover: the old shortfall text, not the split-funds text', async () => {
    const env = buildEnv([[3], [2]]);
    const r = await runDeposit(env, 10);
    assert.strictEqual(env.rec.built, 0);
    assert.ok(/Insufficient funds\. Have 5\.0000 DIL/.test(r.joined), r.joined);
    assert.ok(!/no single address/i.test(r.joined), r.joined);
});

// ---- T5 ---------------------------------------------------------------------------------
test('T5 a deposit built with coins on two addresses verifies per input (real signer, real verifier)', async () => {
    const env = buildEnv([[6], [7, 5]]);
    await runDeposit(env, 10);
    assert.strictEqual(env.rec.signedTxs.length, 1);
    const problems = await verifyPerInput(env, env.rec.unsignedTxs[0], env.rec.signedTxs[0]);
    assert.deepStrictEqual(problems, [], problems.join('; '));
});

// ---- T6 ---------------------------------------------------------------------------------
const SERVER_REASON = 'Transaction validation failed: Public key hash does not match scriptPubKey';
test('T6a the real connection manager passes the server\'s reason through (HTTP 400 / code 1008)', async () => {
    const cm = Object.create(ConnectionManager.prototype);
    cm.mode = 'light';
    cm.timeout = 1000;
    cm.lightConfig = { currentNode: { host: 'x.invalid', port: 1, https: false } };
    cm.fetchWithTimeout = async () => ({
        ok: false, status: 400,
        json: async () => ({ error: { code: 1008, message: SERVER_REASON } })
    });
    let err = null;
    try { await cm.broadcast('00'); } catch (e) { err = e; }
    assert.ok(err, 'broadcast did not throw');
    assert.strictEqual(err.message, SERVER_REASON);
});
test('T6b a refused broadcast: the deposit shows the server\'s reason', async () => {
    const env = buildEnv([[12]], { broadcastError: new Error(SERVER_REASON) });
    const r = await runDeposit(env, 10);
    assert.strictEqual(env.rec.broadcasts.length, 1);
    assert.ok(r.joined.includes('Public key hash does not match scriptPubKey'), r.joined);
});
test('T6c a refused broadcast: the ordinary send throws the server\'s reason (the page prints e.message)', async () => {
    const env = buildEnv([[12]]);
    env.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    env.connectionManager.broadcast = async () => { throw new Error(SERVER_REASON); };
    let err = null;
    try { await env.txBuilder.send(keys[0].address, keys[3].address, 1); } catch (e) { err = e; }
    assert.ok(err && err.message === SERVER_REASON, String(err && err.message));
});

// ---- T7 ---------------------------------------------------------------------------------
test('T7 ordinary send, funds split over addresses: says so, gives the wallet total and the most one address can send', () => {
    const src = extractFunction(page, 'function lightSendInsufficientMessage(');
    const fn = new Function(src + '\nreturn lightSendInsufficientMessage;')();
    const best = { address: keys[1].address, maxIons: 599973070 };
    const split = fn(12, 10, 'DIL', best);
    assert.ok(/no single address/i.test(split), split);
    assert.ok(split.includes('12.00000000 DIL'), 'wallet total missing: ' + split);
    assert.ok(split.includes('5.99973070 DIL'), 'the most one address can send is missing: ' + split);
    assert.ok(/enter 5\.99973070 DIL/i.test(split), 'action missing: ' + split);
    assert.ok(!/move your coins/i.test(split) && !/send from the address that holds enough/i.test(split), 'old self-contradicting advice is still there: ' + split);
    const none = fn(12, 10, 'DIL', null);
    assert.ok(/no single address/i.test(none) && !/enter /i.test(none), none);
    const real = fn(5, 10, 'DIL');
    assert.ok(/^Insufficient balance\. You have 5\.00000000 DIL but need 10 DIL$/.test(real), 'plain shortfall changed: ' + real);
    // wired in: the send handler uses it where it used to throw the bare message
    const handler = extractFunction(page, 'async function handleSend(');
    assert.ok(handler.includes('lightSendInsufficientMessage('), 'handleSend does not call lightSendInsufficientMessage');
});

// ---- H1: the deposit chain must be the wallet's active chain ------------------------------
// Coins are listed and broadcast on the wallet's ACTIVE chain; the bridge address is chosen from
// the bridge tab's toggle. A mismatch would pay one chain's coins to the other chain's bridge
// address, where the relayer never looks. Refuse it before anything is listed or built.
function assertNothingHappened(env, r, why) {
    assert.strictEqual(env.rec.utxoCalls, 0, why + ': coins were listed: ' + r.joined);
    assert.strictEqual(env.rec.built, 0, why + ': a transaction was built: ' + r.joined);
    assert.strictEqual(env.rec.signKeys.length, 0, why + ': something was signed');
    assert.strictEqual(env.rec.broadcasts.length, 0, why + ': something was broadcast');
    assert.strictEqual(r.confirms.length, 0, why + ': the user was asked to confirm');
}

test('T8a wallet on DilV, deposit toggle on DIL: refused before listing, names both chains, nothing built', async () => {
    const env = buildEnv([[12]]);
    const r = await runDeposit(env, 10, { chain: 'dil', active: 'dilv' });
    assertNothingHappened(env, r, 'dil toggle on a dilv wallet');
    assert.ok(/DIL/.test(r.joined) && /DilV/.test(r.joined), 'message must name both chains: ' + r.joined);
    assert.ok(/switch/i.test(r.joined) && /network|wallet/i.test(r.joined), 'must tell the customer to switch the wallet network: ' + r.joined);
    assert.ok(/nothing was sent/i.test(r.joined), 'must say nothing was sent: ' + r.joined);
});

test('T8b wallet on DIL, deposit toggle on DilV: refused before listing, names both chains, nothing built', async () => {
    const env = buildEnv([[12]]);
    const r = await runDeposit(env, 10, { chain: 'dilv', active: 'dil' });
    assertNothingHappened(env, r, 'dilv toggle on a dil wallet');
    assert.ok(/DIL/.test(r.joined) && /DilV/.test(r.joined), 'message must name both chains: ' + r.joined);
    assert.ok(/switch/i.test(r.joined), r.joined);
});

test('T8c toggle and wallet on the same chain: proceeds, and pays that chain\'s own bridge address', async () => {
    for (const [chain, bridgeKey] of [['dil', BRIDGE_ADDR_KEY], ['dilv', DILV_BRIDGE_ADDR_KEY]]) {
        const env = buildEnv([[12]]);
        const r = await runDeposit(env, 10, { chain, active: chain });
        assert.strictEqual(env.rec.broadcasts.length, 1, chain + ': ' + r.joined);
        const out0 = env.rec.unsignedTxs[0].outputs[0];
        assert.strictEqual(p2pkhHashHex(out0.scriptPubKey), hashHexOf(keys[bridgeKey].address), chain + ': paid the wrong bridge address');
    }
});

// bridgeInitTab and switchChain, cut from the page and run against stubs.
function runBridgeInitTab(activeChainValue) {
    const src = extractFunction(page, 'function bridgeInitTab(');
    const calls = [];
    const document = { getElementById: () => makeEl() };
    const fn = new Function('connectionManager', 'switchBridgeTab', 'bridgeSelectDepositChain', 'bridgeSelectWithdrawChain',
        'document', 'window', 'activeChain', 'bridgeConnectWallet',
        src + '\nreturn bridgeInitTab;')(
        { getMode: () => 'light' }, () => {}, c => calls.push(['deposit', c]), c => calls.push(['withdraw', c]),
        document, { location: { protocol: 'http:' } }, activeChainValue, () => {});
    fn();
    return calls;
}
function runSwitchChain(target) {
    const src = extractFunction(page, 'function switchChain(');
    const depositCalls = [];
    const els = {};
    const document = {
        getElementById: id => els[id] || (els[id] = makeEl()),
        querySelectorAll: () => [],
        title: ''
    };
    const noop = () => {};
    const body = 'let activeChain = "dil"; let chainSwitchGen = 0; let paymentLock = null; let pendingSend = null;\n' +
        extractFunction(page, 'function paymentInProgress(') + '\n' + src + '\nreturn { switchChain, active: () => activeChain };';
    const api = new Function('servedOrigin', 'chainPorts', 'localStorage', 'rpcConfig', 'document', 'window', 'txBuilder', 'connectionManager',
        'chainUnits', 'showChainSwitchOverlay', 'hideChainSwitchOverlay', 'connect', 'refreshAll', 'setConnectionStatus',
        'bridgeSelectDepositChain', 'showNotification', body)(
        null, { dil: 8332, dilv: 9332 }, { setItem: noop }, { host: 'x', port: 8332 }, document, { location: {} }, { chainId: 1 }, null,
        { dil: 'DIL', dilv: 'DilV' }, noop, noop, async () => {}, async () => {}, noop,
        c => depositCalls.push(c), () => {});
    api.switchChain(target);
    return { depositCalls, active: api.active() };
}

test('T9a opening the bridge tab sets the deposit toggle to the wallet\'s active chain', () => {
    assert.deepStrictEqual(runBridgeInitTab('dilv').filter(c => c[0] === 'deposit'), [['deposit', 'dilv']]);
    assert.deepStrictEqual(runBridgeInitTab('dil').filter(c => c[0] === 'deposit'), [['deposit', 'dil']]);
});

test('T9b switching the wallet\'s chain sets the deposit toggle to that chain', () => {
    const a = runSwitchChain('dilv');
    assert.strictEqual(a.active, 'dilv');
    assert.deepStrictEqual(a.depositCalls, ['dilv']);
    const b = runSwitchChain('dil');       // already on dil: switchChain returns early, nothing changes
    assert.deepStrictEqual(b.depositCalls, []);
});

// handleModeChange (the Light / Full Node select) cut from the page and run against stubs.
async function runModeChange(opts) {
    const src = 'async ' + extractFunction(page, 'function handleModeChange(');
    const els = {};
    const get = id => els[id] || (els[id] = makeEl());
    els.connectionMode = { value: opts.selected };
    const store = { dilithionWalletMode: opts.stored };
    const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = v; } };
    const notes = [];
    const setModeCalls = [];
    const connectionManager = {
        getMode: () => opts.inEffect,
        setMode: async m => { setModeCalls.push(m); },
        connect: async () => {}
    };
    const noopAsync = async () => {};
    const body = 'let paymentLock = ' + (opts.paying ? '{}' : 'null') + '; let pendingSend = null;\n' +
        extractFunction(page, 'function paymentInProgress(') + '\n' + src + '\nreturn handleModeChange;';
    const fn = new Function('document', 'localStorage', 'connectionManager', 'showNotification', 'setConnectionStatus',
        'connect', 'checkNodeWalletEncryption', 'updateDashboardEncryptionBanner', 'updateLightWalletUI', 'refreshAll', body)(
        { getElementById: get }, localStorage, connectionManager, (m, t) => notes.push([m, t]), () => {},
        () => {}, noopAsync, noopAsync, noopAsync, noopAsync);
    await fn();
    return { select: els.connectionMode.value, store, notes, setModeCalls };
}

test('W1 the Light / Full Node switch is refused while a payment is running', async () => {
    const r = await runModeChange({ paying: true, selected: 'full', stored: 'light', inEffect: 'light' });
    assert.strictEqual(r.select, 'light', 'select restored to the mode in effect');
    assert.strictEqual(r.store.dilithionWalletMode, 'light', 'stored mode unchanged');
    assert.deepStrictEqual(r.setModeCalls, [], 'connection manager setMode not called');
    assert.strictEqual(r.notes.length, 1);
    assert.match(r.notes[0][0], /Finish or cancel the current payment before switching mode/);
});

test('W1b with no payment the mode switch works as before', async () => {
    const r = await runModeChange({ paying: false, selected: 'light', stored: 'full', inEffect: 'full' });
    assert.strictEqual(r.select, 'light');
    assert.strictEqual(r.store.dilithionWalletMode, 'light');
    assert.deepStrictEqual(r.setModeCalls, ['light']);
    assert.deepStrictEqual(r.notes, []);
});

// ---- M1: change below the node's minimum output goes to the fee --------------------------------
// The node refuses every non-OP_RETURN output below 50,000 ions (consensus, tx_validation.cpp
// CONSENSUS_DUST_THRESHOLD) after the customer has signed. The node's own wallet adds change
// below that minimum to the fee (src/wallet/wallet.cpp: `if (change >= DUST_THRESHOLD)` makes a change
// output, otherwise the change is left to the miner). The light wallet must do the same, on both
// paths, and the fee shown must be the fee paid.
const MIN_OUT = 50000;
function isOpReturn(o) { return o.scriptPubKey[0] === 0x6a; }
function paidMoneyOutputs(tx) { return tx.outputs.filter(o => !isOpReturn(o)); }
function sumOutputs(tx) { return tx.outputs.reduce((s, o) => s + o.value, 0); }
function ionsToDil8(ions) { return (ions / 1e8).toFixed(8); }
async function quiet(fn) {
    const l = console.log, w = console.warn; console.log = () => {}; console.warn = () => {};
    try { return await fn(); } finally { console.log = l; console.warn = w; }
}
async function runSend(env, amountIons, fromIdx) {
    env.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    return quiet(() => env.txBuilder.send(keys[fromIdx || 0].address, keys[3].address, amountIons / 1e8));
}
const SEND_FEE_1IN = 26930;       // 5,386 bytes (1 input, 2 outputs) at 5,000 ions/KB
const BRIDGE_FEE_1IN = 33600;     // (5,400 + 200) bytes at 6 ions/byte, as the page estimates

test('T10 send, one 10 DIL coin: change of 0, 49,999 and 50,000 ions', async () => {
    const coin = 10 * COIN;
    const cases = [
        { change: 0, outputs: 1 },
        { change: 49999, outputs: 1 },
        { change: 50000, outputs: 2 }
    ];
    for (const c of cases) {
        const env = buildEnv([[10]]);
        const amount = coin - SEND_FEE_1IN - c.change;
        const res = await runSend(env, amount);
        const tx = env.rec.unsignedTxs[0];
        assert.strictEqual(tx.outputs.length, c.outputs, 'change ' + c.change + ': outputs ' + tx.outputs.length);
        for (const o of tx.outputs) assert.ok(o.value >= MIN_OUT, 'change ' + c.change + ': an output of ' + o.value + ' ions would be refused by the node');
        if (c.outputs === 2) assert.strictEqual(tx.outputs[1].value, c.change);
        const paid = coin - sumOutputs(tx);
        assert.strictEqual(res.feeIons, paid, 'change ' + c.change + ': the reported fee ' + res.feeIons + ' is not the fee paid ' + paid);
        assert.strictEqual(env.rec.broadcasts.length, 1);
    }
});

test('T10b send, the review example: one 10 DIL coin, 9.9997 DIL leaves 3,070 ions: no change output, fee paid is reported', async () => {
    const env = buildEnv([[10]]);
    const res = await runSend(env, 999970000);
    const tx = env.rec.unsignedTxs[0];
    assert.strictEqual(tx.outputs.length, 1);
    assert.strictEqual(res.feeIons, SEND_FEE_1IN + 3070);
    assert.strictEqual(env.rec.broadcasts.length, 1);
});

test('T10c send below the node\'s minimum output (0.0005 DIL) is refused before anything is signed', async () => {
    const env = buildEnv([[10]]);
    env.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    let err = null;
    try { await quiet(() => env.txBuilder.send(keys[0].address, keys[3].address, 0.00049999)); } catch (e) { err = e; }
    assert.ok(err && /0\.0005/.test(err.message) && /minimum/i.test(err.message), String(err && err.message));
    assert.strictEqual(env.rec.signKeys.length, 0);
    assert.strictEqual(env.rec.broadcasts.length, 0);
    const env2 = buildEnv([[10]]);
    await runSend(env2, MIN_OUT);                 // exactly the minimum is accepted
    assert.strictEqual(env2.rec.broadcasts.length, 1);
});

// The fee in the confirm text, in ions.
function confirmFeeIons(r) {
    assert.strictEqual(r.confirms.length, 1, 'expected one confirm: ' + r.joined);
    const m = /Fee: ([0-9.]+) /.exec(r.confirms[0]);
    assert.ok(m, 'no fee in the confirm: ' + r.confirms[0]);
    return Math.round(parseFloat(m[1]) * 1e8);
}

test('T11 bridge deposit, one 6 DIL coin: change of 0, 49,999 and 50,000 ions', async () => {
    const coin = 6 * COIN;
    const cases = [
        { change: 0, outputs: 2 },        // bridge payment + OP_RETURN
        { change: 49999, outputs: 2 },
        { change: 50000, outputs: 3 }
    ];
    for (const c of cases) {
        const env = buildEnv([[6]]);
        const deposit = coin - 50000 - BRIDGE_FEE_1IN - c.change;
        const r = await runDeposit(env, ionsToDil8(deposit));
        assert.strictEqual(env.rec.broadcasts.length, 1, 'change ' + c.change + ': ' + r.joined);
        const tx = env.rec.unsignedTxs[0];
        assert.strictEqual(tx.outputs.length, c.outputs, 'change ' + c.change + ': outputs ' + tx.outputs.length);
        for (const o of paidMoneyOutputs(tx)) assert.ok(o.value >= MIN_OUT, 'change ' + c.change + ': money output of ' + o.value + ' ions would be refused by the node');
        assert.strictEqual(tx.outputs[0].value, deposit);
        const paid = coin - sumOutputs(tx);
        assert.strictEqual(confirmFeeIons(r), paid, 'change ' + c.change + ': the confirm shows a fee other than the fee paid');
    }
});

test('T11b bridge deposit, the review example: one 6 DIL coin, deposit 5.9991 leaves 6,400 ions of change', async () => {
    const env = buildEnv([[6], [6]]);                  // two addresses, as in the review
    const r = await runDeposit(env, '5.9991');
    assert.strictEqual(env.rec.broadcasts.length, 1, r.joined);
    const tx = env.rec.unsignedTxs[0];
    for (const o of paidMoneyOutputs(tx)) assert.ok(o.value >= MIN_OUT, 'money output of ' + o.value + ' ions');
    assert.strictEqual(tx.outputs.length, 2);
    assert.strictEqual(confirmFeeIons(r), BRIDGE_FEE_1IN + 6400);
});

test('T11c bridge deposit below the node\'s minimum output (0.0005 DIL) is refused before anything is signed', async () => {
    const env = buildEnv([[6]]);
    const r = await runDeposit(env, '0.0004');
    assert.strictEqual(env.rec.broadcasts.length, 0, r.joined);
    assert.strictEqual(env.rec.signKeys.length, 0);
    assert.ok(/0\.0005/.test(r.joined) && /minimum/i.test(r.joined), r.joined);
});

// ---- M3: the address on the other network must be 0x + 40 hex, not all zero, checksum-correct if mixed case ----
// The OP_RETURN carries the 20 bytes parsed from this text. A mistyped character used to be turned into a
// different byte (parseInt of a non-hex pair), and the wrapped coins went to an address nobody holds.
async function assertAddressRefused(addr, why) {
    const env = buildEnv([[12]]);
    const r = await runDeposit(env, 10, { baseAddr: addr });
    assertNothingHappened(env, r, why);
    assert.ok(/0x/.test(r.joined) || /address/i.test(r.joined), why + ': no reason shown: ' + r.joined);
    return r;
}
async function assertAddressAccepted(addr, why) {
    const env = buildEnv([[12]]);
    const r = await runDeposit(env, 10, { baseAddr: addr });
    assert.strictEqual(env.rec.broadcasts.length, 1, why + ': ' + r.joined);
    const op = env.rec.unsignedTxs[0].outputs[1].scriptPubKey;
    assert.strictEqual(Buffer.from(op).toString('hex'), '6a18' + '44425247' + addr.slice(2).toLowerCase(), why + ': OP_RETURN payload');
}
const EIP55_OK = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';      // EIP-55 specification test vector
const EIP55_BAD = '0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed';     // same with one letter's case flipped

test('T12a the page has the destination-address check', () => {
    assert.ok(page.includes('function bridgeValidateBaseAddress('), 'bridgeValidateBaseAddress missing');
});
test('T12b a non-hex character is refused before anything is built (the letter O for a zero)', async () => {
    const r = await assertAddressRefused('0x' + 'ab'.repeat(19) + 'aO', 'letter O');
    assert.ok(/40 hex/i.test(r.joined), r.joined);
    await assertAddressRefused('0x' + 'ab'.repeat(19) + 'a ', 'space');
    await assertAddressRefused('0x' + 'ab'.repeat(19) + 'ag', 'letter g');
});
test('T12c wrong length, missing or wrong prefix are refused', async () => {
    await assertAddressRefused('0x' + 'ab'.repeat(20) + 'a', '41 hex characters');
    await assertAddressRefused('0x' + 'ab'.repeat(19) + 'a', '39 hex characters');
    await assertAddressRefused('ab'.repeat(20), 'no 0x');
    await assertAddressRefused('0X' + 'ab'.repeat(20), 'upper-case 0X');
    await assertAddressRefused('', 'empty');
});
test('T12d the all-zero address is refused', async () => {
    const r = await assertAddressRefused('0x' + '0'.repeat(40), 'zero address');
    assert.ok(/zero/i.test(r.joined), r.joined);
});
test('T12e valid all-lower-case, all-upper-case and correctly checksummed mixed-case addresses are accepted', async () => {
    await assertAddressAccepted('0x' + 'ab'.repeat(20), 'lower-case');
    await assertAddressAccepted('0x' + 'AB'.repeat(20), 'upper-case');
    await assertAddressAccepted(EIP55_OK, 'mixed-case with a correct checksum');
});
test('T12f a mixed-case address with a wrong checksum is refused; its lower-case form is accepted', async () => {
    const r = await assertAddressRefused(EIP55_BAD, 'wrong checksum');
    assert.ok(/checksum/i.test(r.joined), r.joined);
    await assertAddressAccepted(EIP55_BAD.toLowerCase(), 'same address in lower case');
});
test('T12g the deposit button follows the same rule', () => {
    const src = extractFunction(page, 'function bridgeValidateDeposit(');
    const helper = HELPERS.includes('function bridgeValidateBaseAddress(') ? extractFunction(page, 'function bridgeValidateBaseAddress(') : '';
    function run(addr) {
        const els = { bridgeDepositBaseAddr: { value: addr }, bridgeDepositAmount: { value: '10' }, bridgeDepositBtn: { disabled: false, textContent: '' } };
        const document = { getElementById: id => els[id] };
        new Function('document', 'bridgeDepositChain', 'BRIDGE_LIMITS', 'ethers',
            'let paymentLock = null;\n' + helper + '\n' + src + '\nbridgeValidateDeposit();')(
            document, 'dil', { dil: { maxPerDeposit: 500, coin: 'DIL', wrapped: 'wDIL' } }, ETHERS);
        return els.bridgeDepositBtn;
    }
    assert.strictEqual(run('0x' + 'ab'.repeat(19) + 'aO').disabled, true, 'non-hex address must disable the button');
    assert.strictEqual(run('0x' + '0'.repeat(40)).disabled, true, 'zero address must disable the button');
    assert.strictEqual(run(EIP55_BAD).disabled, true, 'wrong checksum must disable the button');
    assert.strictEqual(run('0x' + 'ab'.repeat(20)).disabled, false);
    assert.strictEqual(run(EIP55_OK).disabled, false);
});

// ---- M4: text that comes from the node is written as text, never as HTML ----------------------
// A node (a seed, or a custom node the customer picked) decides the error text and the transaction id.
// Both used to be put into innerHTML while the wallet is unlocked.
const HOSTILE = '<img src=x onerror=alert(1)>boom';
const HOSTILE_TXID = '"><script>alert(1)</script>';
function writesOf(el) { return el.htmlWrites.concat(el.children.map(c => (c.htmlWrites || []).join(''))); }
function assertNoMarkupFrom(el, needle, why) {
    const walk = (node, where) => {
        for (const w of (node.htmlWrites || [])) assert.ok(!w.includes(needle), why + ': node text was written as HTML' + where + ': ' + w.slice(0, 120));
        for (const c of (node.children || [])) walk(c, ' in a child');
    };
    walk(el, '');
}

test('T13a deposit: a refused broadcast shows the node\'s text as text, not as HTML', async () => {
    const env = buildEnv([[12]], { broadcastError: new Error(HOSTILE) });
    const r = await runDeposit(env, 10);
    assertNoMarkupFrom(r.status, '<img', 'error text');
    assert.ok(r.joined.includes(HOSTILE), 'the node\'s text must still be shown (as text): ' + r.joined);
});

test('T13b deposit: a transaction id that is not 64 lower-case hex is shown as plain text only', async () => {
    const env = buildEnv([[12]], { broadcastTxid: HOSTILE_TXID });
    const r = await runDeposit(env, 10);
    assertNoMarkupFrom(r.status, '<script', 'txid');
    assert.ok(r.joined.includes(HOSTILE_TXID), 'the id must still be shown (as text): ' + r.joined);
});

test('T13c deposit: a valid transaction id is shown in full', async () => {
    const env = buildEnv([[12]]);
    const r = await runDeposit(env, 10);
    assert.ok(r.joined.includes('f'.repeat(64)), r.joined);
});

// The send handlers, cut from the page and run against a stub page.
const SEND_FNS = ['function sendConfirmCard(', 'async function handleSend(','async function confirmSend(', 'async function unlockAndSend(',
    'function showSendSuccess(', 'function lightSendInsufficientMessage('];
if (page.includes('function setAlertText(')) SEND_FNS.push('function setAlertText(');
if (page.includes('function lightSendBestAddress(')) SEND_FNS.push('function lightSendBestAddress(');
function sendPage(opts) {
    opts = opts || {};
    const els = { sendAlert: makeEl(), sendBtn: makeEl(), sendAddress: makeEl(), sendAmount: makeEl(), sendUnlockPassword: makeEl() };
    els.sendAddress.value = keys[3].address; els.sendAmount.value = '1'; els.sendUnlockPassword.value = 'pw';
    const document = { getElementById: id => els[id] || (els[id] = makeEl()), createElement: () => makeEl() };
    const stubs = {
        document,
        connectionManager: { getMode: () => 'light', getBalance: async () => ({ confirmed: 12 * COIN }) },
        localWallet: { isWalletUnlocked: () => true, getAddresses: async () => [{ address: keys[0].address, path: 'x' }] },
        txBuilder: { send: opts.send || (async () => { throw new Error(HOSTILE); }) },
        chainUnits: { dil: 'DIL', dilv: 'DilV' }, activeChain: 'dil', connected: false,
        rpcCall: opts.rpcCall || (async () => { throw new Error(HOSTILE); }),
        resetSendButton: () => {}, refreshBalance: () => {}, refreshTransactions: () => {},
        showNotification: () => {}, walletLocked: true, updateLockUI: () => {}
    };
    const srcs = SEND_FNS.map(h => extractFunction(page, h)).join('\n');
    const api = new Function(...Object.keys(stubs),
        'let pendingSend = null; let paymentLock = null; let chainSwitchGen = 0;\n' + srcs + '\nreturn { handleSend, confirmSend, unlockAndSend, showSendSuccess, setPending(v) { pendingSend = v; } };')(
        ...Object.values(stubs));
    return { api, els };
}
const FAKE_EVENT = { preventDefault() {} };

test('T14a send: the light-wallet error text from the node is shown as text, not as HTML', async () => {
    const p = sendPage();
    await p.api.handleSend(FAKE_EVENT);
    assertNoMarkupFrom(p.els.sendAlert, '<img', 'handleSend');
    assert.ok(textLinesOf(p.els.sendAlert).join(' ').includes(HOSTILE), 'text must still be shown: ' + textLinesOf(p.els.sendAlert).join(' '));
});
test('T14b send: the confirm-send error text from the node is shown as text, not as HTML', async () => {
    const p = sendPage();
    p.api.setPending({ address: keys[3].address, amount: 1 });
    await p.api.confirmSend();
    assertNoMarkupFrom(p.els.sendAlert, '<img', 'confirmSend');
    assert.ok(textLinesOf(p.els.sendAlert).join(' ').includes(HOSTILE));
});
test('T14c send: the unlock-and-send error text from the node is shown as text, not as HTML', async () => {
    const p = sendPage();
    p.api.setPending({ address: keys[3].address, amount: 1 });
    await p.api.unlockAndSend();
    assertNoMarkupFrom(p.els.sendAlert, '<img', 'unlockAndSend');
    assert.ok(textLinesOf(p.els.sendAlert).join(' ').includes(HOSTILE));
});
test('T14d send: an id that is not 64 lower-case hex is never written as HTML; a valid one is shown in full', () => {
    const p = sendPage();
    p.api.showSendSuccess(HOSTILE_TXID);
    assertNoMarkupFrom(p.els.sendAlert, '<script', 'showSendSuccess (hostile id)');
    assert.ok(textLinesOf(p.els.sendAlert).join(' ').includes(HOSTILE_TXID));
    const q = sendPage();
    q.api.showSendSuccess('ab'.repeat(32));
    assert.ok(textLinesOf(q.els.sendAlert).join(' ').includes('ab'.repeat(32)));
    assert.ok(/sent successfully/i.test(textLinesOf(q.els.sendAlert).join(' ')));
});
test('T14e the page has the text-alert helper', () => {
    assert.ok(page.includes('function setAlertText('), 'setAlertText missing');
});

// ---- M2 / L2: the "coins are split across addresses" messages -----------------------------------
// Every sentence must be true and doable: the message gives the largest amount that can be sent or
// deposited from one address right now (same rule as the builder, fee included), and offers that as the
// action. "Move your coins first" is not offered: the light send picks its own source address and may pick
// the destination itself, and the node lists only confirmed coins, so a retry right after sees less.
function depositMax(r) {
    const m = /deposit up to ([0-9]+\.[0-9]{8}) /i.exec(r.joined);
    assert.ok(m, 'no "deposit up to X" in: ' + r.joined);
    return Math.round(parseFloat(m[1]) * 1e8);
}
async function assertDepositBoundary(layout, ask, why) {
    const env = buildEnv(layout);
    const r = await runDeposit(env, ask);
    assert.strictEqual(env.rec.built, 0, why + ': expected the split message: ' + r.joined);
    const max = depositMax(r);
    assert.ok(max < Math.round(ask * 1e8), why + ': the offered amount is not smaller than the one asked for: ' + r.joined);
    const ok = buildEnv(layout);
    const rOk = await runDeposit(ok, ionsToDil8(max));
    assert.strictEqual(ok.rec.broadcasts.length, 1, why + ': the offered amount ' + max + ' does not go through: ' + rOk.joined);
    const over = buildEnv(layout);
    const rOver = await runDeposit(over, ionsToDil8(max + 1));
    assert.strictEqual(over.rec.broadcasts.length, 0, why + ': one ion more than the offered amount went through, so it is not the most: ' + rOver.joined);
    return { max, r };
}

test('T15a deposit split message: the offered amount is exactly the most that goes through (two 6 DIL addresses)', async () => {
    const { max } = await assertDepositBoundary([[6], [6]], 10, 'two addresses');
    assert.strictEqual(max, 600000000 - BRIDGE_FEE_1IN - 50000);
});

test('T15b deposit split message: an address with 200 coins of 0.1 DIL and one with 6 DIL (the review\'s worst case)', async () => {
    const many = []; for (let i = 0; i < 200; i++) many.push(0.1);
    const { max, r } = await assertDepositBoundary([many, [6]], 10, '200 small coins');
    assert.strictEqual(max, 600000000 - BRIDGE_FEE_1IN - 50000);     // the 6 DIL address, not the 50 small coins
    const b = keys[1].address;
    assert.ok(r.joined.includes(b.substring(0, 12) + '...' + b.substring(b.length - 6)), 'names the wrong address: ' + r.joined);
    assert.ok(/at most 50 coins/.test(r.joined), 'the 50-coin cap must be named, taken from the code: ' + r.joined);
});

test('T15c deposit split message: tiny coins that cost more in fee than they add do not inflate the offer', async () => {
    const tiny = [6]; for (let i = 0; i < 60; i++) tiny.push(0.0003);      // 30,000 ions each, below the 32,400 fee per input
    await assertDepositBoundary([tiny, [5]], 10, 'tiny coins');
});

test('T15d deposit split message: the figures do not contradict (asked 5.9992 with two 6 DIL addresses)', async () => {
    const env = buildEnv([[6], [6]]);
    const r = await runDeposit(env, '5.9992');
    assert.strictEqual(env.rec.built, 0, r.joined);
    assert.ok(depositMax(r) < 599920000, r.joined);
});

// The light send: the largest amount one address can send, by the builder's own rule.
function withBalances(env) {
    env.connectionManager.getBalance = async (addr) => {
        const r = await env.connectionManager.getUTXOs(addr);
        return { confirmed: r.utxos.reduce((s, u) => s + u.amount, 0) };     // confirmed includes maturing rewards
    };
    env.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    return env;
}
function sendPageWith(env) {
    const els = { sendAlert: makeEl(), sendBtn: makeEl(), sendAddress: makeEl(), sendAmount: makeEl() };
    els.sendAddress.value = keys[3].address;
    const document = { getElementById: id => els[id] || (els[id] = makeEl()), createElement: () => makeEl() };
    const stubs = {
        document, connectionManager: env.connectionManager, localWallet: env.localWallet, txBuilder: env.txBuilder,
        chainUnits: { dil: 'DIL', dilv: 'DilV' }, activeChain: 'dil', connected: false,
        rpcCall: async () => { throw new Error('rpcCall must not be used in light mode'); },
        resetSendButton: () => {}, refreshBalance: () => {}, refreshTransactions: () => {}, showNotification: () => {}
    };
    const srcs = SEND_FNS.map(h => extractFunction(page, h)).join('\n');
    const api = new Function(...Object.keys(stubs), 'let pendingSend = null; let paymentLock = null; let chainSwitchGen = 0;\n' + srcs + '\nreturn { handleSend };')(...Object.values(stubs));
    return { api, els };
}
async function sendAmount(p, amountText) {
    p.els.sendAmount.value = amountText;
    await quiet(() => p.api.handleSend(FAKE_EVENT));
    return textLinesOf(p.els.sendAlert).join(' | ');
}
function sendMax(text) {
    const m = /enter ([0-9]+\.[0-9]{8}) DIL/i.exec(text);
    assert.ok(m, 'no "enter X DIL" in: ' + text);
    return m[1];
}

test('T16a send split message: names the most one address can send, and sending exactly that goes through', async () => {
    const env = withBalances(buildEnv([[6], [6]]));
    const p = sendPageWith(env);
    const text = await sendAmount(p, '10');
    assert.strictEqual(env.rec.broadcasts.length, 0, text);
    assert.ok(/no single address/i.test(text), text);
    assert.ok(/12\.00000000 DIL/.test(text), 'wallet total: ' + text);
    const max = sendMax(text);
    assert.strictEqual(max, ionsToDil8(600000000 - SEND_FEE_1IN));
    assert.ok(!/move your coins|send from the address that holds enough/i.test(text), text);
    const after = await sendAmount(p, max);
    assert.strictEqual(env.rec.broadcasts.length, 1, 'the offered amount did not go through: ' + after);
    assert.ok(/sent successfully/i.test(after), after);
});

test('T16b send split message: an earlier address whose balance is mostly maturing rewards is not offered wrongly', async () => {
    // A (listed first): 6 DIL confirmed, of which only 1 DIL is mature. B: 5.5 DIL, all mature.
    // The page picks the first address whose balance >= the amount, so any amount up to 6 is taken from A:
    // the amount offered must be what A can send (about 1 DIL), not what B can.
    const env = withBalances(buildEnv([[1, { amt: 5, mature: false }], [5.5]]));
    const p = sendPageWith(env);
    const text = await sendAmount(p, '10');
    assert.strictEqual(env.rec.broadcasts.length, 0, text);
    const max = sendMax(text);
    assert.strictEqual(max, ionsToDil8(100000000 - SEND_FEE_1IN), text);
    const after = await sendAmount(p, max);
    assert.strictEqual(env.rec.broadcasts.length, 1, 'the offered amount did not go through: ' + after);
    const owners = env.rec.signedTxs[0].inputs.map(i => env.owner[i.txid + ':' + i.vout]);
    assert.deepStrictEqual(Array.from(new Set(owners)), [keys[0].address]);
});

test('T16c a wallet whose total is too small keeps the plain shortfall text', async () => {
    const env = withBalances(buildEnv([[3], [2]]));
    const p = sendPageWith(env);
    const text = await sendAmount(p, '10');
    assert.ok(/^Error: Insufficient balance\. You have 5\.00000000 DIL but need 10 DIL$/.test(text), text);
});

test('T17 builder.maxSendable is exactly the boundary of selectUTXOs, fee included', () => {
    const b = new TransactionBuilder({}, {}, {});
    assert.strictEqual(typeof b.maxSendable, 'function', 'maxSendable is missing');
    const coins = a => a.map((v, i) => (typeof v === 'number' ? { txid: String(i), vout: 0, amount: v } : v));
    assert.strictEqual(b.maxSendable(coins([6 * COIN])), 6 * COIN - SEND_FEE_1IN);
    assert.strictEqual(b.maxSendable(coins([{ amount: 6 * COIN, mature: false }])), 0, 'maturing coins do not count');
    assert.strictEqual(b.maxSendable(coins([60000])), 0, 'below the minimum output plus the fee: nothing can be sent');
    let seed = 12345; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    for (let k = 0; k < 25; k++) {
        const n = 1 + Math.floor(rnd() * 12);
        const set = []; for (let i = 0; i < n; i++) set.push(Math.floor(rnd() * 3 * COIN) + (rnd() < 0.3 ? 100 : 0));
        const max = b.maxSendable(coins(set));
        if (max === 0) continue;
        assert.doesNotThrow(() => b.selectUTXOs(coins(set), max, 0), 'set ' + k + ': max ' + max + ' is not fundable');
        assert.throws(() => b.selectUTXOs(coins(set), max + 1, 0), 'set ' + k + ': max + 1 ' + (max + 1) + ' is fundable, so max is not the most');
    }
});

// ---- Pins for three wrong edits that every earlier test let through -----------------------------
// (1) the OP_RETURN payload, (2) parsing the amount with parseInt, (3) dropping the change-threshold check.
test('T18a the deposit\'s OP_RETURN output is exactly 0x6a 0x18 "DBRG" + the 20 address bytes, at output index 1, worth 50,000 ions', async () => {
    const addr = '0x0123456789abcdef0123456789abcdef01234567';       // not symmetric: a byte-order or offset slip shows
    const env = buildEnv([[12]]);
    const r = await runDeposit(env, 10, { baseAddr: addr });
    assert.strictEqual(env.rec.broadcasts.length, 1, r.joined);
    const out = env.rec.unsignedTxs[0].outputs[1];
    assert.strictEqual(out.value, 50000);
    const hex = Buffer.from(out.scriptPubKey).toString('hex');
    assert.strictEqual(hex.length, 2 * 26, 'OP_RETURN script must be 26 bytes: ' + hex);
    assert.strictEqual(hex, '6a18' + '44425247' + '0123456789abcdef0123456789abcdef01234567');
    // and the relayer's reading of it: push of 24 bytes, tag DBRG, then 20 bytes
    const b = Buffer.from(out.scriptPubKey);
    assert.strictEqual(b[0], 0x6a); assert.strictEqual(b[1], 24); assert.strictEqual(b.slice(2, 6).toString('ascii'), 'DBRG');
    assert.strictEqual(b.slice(6).length, 20);
});

test('T18b the amount is parsed as a decimal: a deposit of 10.5 pays 10.5, not 10, and the confirm says 10.5', async () => {
    for (const [text, ions] of [['10.5', 1050000000], ['0.00123456', 123456], ['7.00000001', 700000001]]) {
        const env = buildEnv([[12]]);
        const r = await runDeposit(env, text);
        assert.strictEqual(env.rec.broadcasts.length, 1, text + ': ' + r.joined);
        assert.strictEqual(env.rec.unsignedTxs[0].outputs[0].value, ions, text + ': deposit output');
        assert.ok(r.confirms[0].includes('Bridge ' + text + ' DIL'), r.confirms[0]);
    }
});

test('T18c the amount is parsed as a decimal on the ordinary send too: 10.5 pays 10.5', async () => {
    const env = buildEnv([[12]]);
    env.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    await quiet(() => env.txBuilder.send(keys[0].address, keys[3].address, 10.5));
    assert.strictEqual(env.rec.unsignedTxs[0].outputs[0].value, 1050000000);
});

test('T18d the change threshold is enforced: no zero-value or sub-minimum money output on either path, change of 50,000 is kept', async () => {
    // send: change of exactly 0 (everything goes), 1, and the smallest kept change
    for (const change of [0, 1, 546, 49999]) {
        const env = buildEnv([[10]]);
        await runSend(env, 10 * COIN - SEND_FEE_1IN - change);
        const tx = env.rec.unsignedTxs[0];
        assert.strictEqual(tx.outputs.length, 1, 'send, change ' + change + ': got ' + tx.outputs.length + ' outputs');
        assert.ok(tx.outputs.every(o => o.value >= MIN_OUT));
    }
    const kept = buildEnv([[10]]);
    await runSend(kept, 10 * COIN - SEND_FEE_1IN - 50000);
    assert.strictEqual(kept.rec.unsignedTxs[0].outputs.length, 2);
    assert.strictEqual(kept.rec.unsignedTxs[0].outputs[1].value, 50000);
    // a large change is kept whole (a threshold set far too high would swallow it)
    const big = buildEnv([[10]]);
    await runSend(big, 5 * COIN);
    assert.strictEqual(big.rec.unsignedTxs[0].outputs[1].value, 5 * COIN - SEND_FEE_1IN);
    // deposit: same rule
    for (const change of [0, 1, 49999]) {
        const env = buildEnv([[6]]);
        await runDeposit(env, ionsToDil8(6 * COIN - 50000 - BRIDGE_FEE_1IN - change));
        const tx = env.rec.unsignedTxs[0];
        assert.ok(paidMoneyOutputs(tx).every(o => o.value >= MIN_OUT), 'deposit, change ' + change);
        assert.strictEqual(tx.outputs.length, 2);
    }
    const dep = buildEnv([[12]]);
    await runDeposit(dep, 10);
    assert.ok(dep.rec.unsignedTxs[0].outputs.length === 3 && dep.rec.unsignedTxs[0].outputs[2].value > 1 * COIN, 'large deposit change must be kept');
});

// ---- R3-M1: the chain can change AFTER the entry check -------------------------------------------
// The wallet's active chain is read once at the start of a deposit. A deposit or a send is a string of
// awaits (listing, signing, broadcast); a network switch in the middle would sign with one chain's rules
// and broadcast to the other chain's node. Guards, each tested: (a) the switch is refused while a
// payment is in progress, and the lock is released on every exit; (b) the payment records the chain and the
// switch counter at its start and stops when either moved, after every await and before signing and
// broadcast; (c) the Deposit button is not re-enabled while a deposit runs; (d) in Full Node mode the node
// says which chain it is on (getblockchaininfo "chain") and the deposit refuses when it is not the deposit's.
const FN_HELPERS = ['function bridgeBase58Decode(', 'function bridgeGetPubKeyHash(', 'function bridgeBuildP2PKHScript(',
    'function bridgeBuildOpReturnScript(', 'function bridgeCompactSize(', 'function bridgeUint32LE(', 'function bridgeUint64LE(',
    'function bridgeReverseBytes(', 'function bridgeBytesToHex(', 'function bridgeBuildRawTx('];
const LIVE_FNS = ['function switchChain(', 'function bridgeSelectDepositChain(', 'function bridgeValidateDeposit(',
    'function bridgeValidateBaseAddress(', 'function cancelSend(', 'function paymentInProgress('].concat(DEPOSIT_FNS, SEND_FNS, HELPERS, FN_HELPERS);

// One page scope in which the real switchChain, deposit and send run together against stubs, so that the
// lock, the chain and the switch counter are shared state exactly as on the page.
function makeLive(env, o) {
    o = o || {};
    const chain = o.chain || 'dil';
    if (env.connectionManager.apiNetwork === undefined) env.connectionManager.apiNetwork = chain === 'dilv' ? 'dilv' : 'mainnet';
    const els = {};
    const get = id => els[id] || (els[id] = makeEl());
    els.bridgeDepositBaseAddr = Object.assign(makeEl(), { value: o.baseAddr !== undefined ? o.baseAddr : BASE_ADDR });
    els.bridgeDepositAmount = Object.assign(makeEl(), { value: String(o.amount !== undefined ? o.amount : 10) });
    els.bridgeDepositBtn = { disabled: false, textContent: '', style: {} };
    els.bridgeDepositStatus = makeEl();
    els.sendAddress = Object.assign(makeEl(), { value: keys[3].address });
    els.sendAmount = Object.assign(makeEl(), { value: String(o.sendAmount !== undefined ? o.sendAmount : 1) });
    els.sendAlert = makeEl(); els.sendBtn = makeEl();
    const opt = () => ({ classList: { add() {}, remove() {} }, style: {} });
    const document = { getElementById: get, createElement: () => makeEl(), querySelectorAll: () => [opt(), opt()], title: '' };
    const notes = [], confirms = [], rpcLog = [];
    const noop = () => {};
    const BRIDGE_LIMITS = {
        dil: { maxPerDeposit: 500, dailyCap: 1000, coin: 'DIL', wrapped: 'wDIL' },
        dilv: { maxPerDeposit: 5000, dailyCap: 10000, coin: 'DilV', wrapped: 'wDILV' }
    };
    const BRIDGE_CONFIG = { dilBridgeAddress: keys[BRIDGE_ADDR_KEY].address, dilvBridgeAddress: keys[DILV_BRIDGE_ADDR_KEY].address };
    env.connectionManager.setChain = env.connectionManager.setChain || noop;
    const rpcImpl = o.rpc || (async () => { throw new Error('rpcCall must not be used here'); });
    const stubs = {
        document, ethers: ETHERS, BRIDGE_LIMITS, BRIDGE_CONFIG, localWallet: env.localWallet, connectionManager: env.connectionManager,
        txBuilder: env.txBuilder, DilithiumCrypto: env.crypto,
        confirm: m => { confirms.push(m); return o.confirmFn ? o.confirmFn(m) : o.confirmAnswer !== false; },
        rpcCall: async (method, params) => { rpcLog.push(method); return rpcImpl(method, params); },
        showNotification: m => notes.push(String(m)),
        servedOrigin: null, chainPorts: { dil: 8332, dilv: 9332 }, localStorage: { setItem: noop }, rpcConfig: { host: 'x', port: 8332 },
        window: { location: {}, TransactionBuilder }, chainUnits: { dil: 'DIL', dilv: 'DilV' }, showChainSwitchOverlay: noop, hideChainSwitchOverlay: noop,
        connect: async () => {}, refreshAll: async () => {}, setConnectionStatus: noop, resetSendButton: noop,
        refreshBalance: noop, refreshTransactions: noop, walletLocked: true, updateLockUI: noop
    };
    const srcs = LIVE_FNS.map(h => extractFunction(page, h)).join('\n');
    const prelude = 'let activeChain = ' + JSON.stringify(o.active || chain) + '; let chainSwitchGen = 0; let bridgeDepositChain = ' +
        JSON.stringify(chain) + '; let paymentLock = null; let pendingSend = null; let connected = ' + (o.connected ? 'true' : 'false') +
        '; const BRIDGE_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";\n';
    const api = new Function(...Object.keys(stubs), prelude + srcs + `
        return { deposit: bridgeExecuteDeposit, switchChain, validate: bridgeValidateDeposit, send: handleSend, confirmSend, cancelSend,
            lock: () => paymentLock, active: () => activeChain, gen: () => chainSwitchGen, pending: () => pendingSend,
            bypass: (c) => { activeChain = c; chainSwitchGen++; } };`)(...Object.values(stubs));
    const text = () => textLinesOf(els.bridgeDepositStatus).join(' | ');
    return Object.assign(api, { els, notes, confirms, rpcLog, text, btn: els.bridgeDepositBtn });
}
function nth(obj, name, n, fn) {   // run fn (may be async) on the n-th call of obj[name], before it returns
    const orig = obj[name]; let c = 0;
    obj[name] = async function (...a) { c++; if (c === n) await fn(); return orig.apply(this, a); };
}
const SWITCH_REFUSAL = /finish or cancel the current payment before switching network/i;

test('T19a a deposit in progress locks the network switch: it is refused, the chain and counter stay, the deposit finishes on its own chain', async () => {
    const env = buildEnv([[12]]);
    const live = makeLive(env, { chain: 'dil' });
    const seen = {};
    nth(env.connectionManager, 'getUTXOs', 1, async () => { seen.lock = live.lock(); live.switchChain('dilv'); seen.active = live.active(); seen.gen = live.gen(); });
    await quiet(() => live.deposit());
    assert.strictEqual(seen.lock, 'deposit', 'the deposit did not take the lock');
    assert.strictEqual(seen.active, 'dil', 'the switch went through in the middle of the deposit');
    assert.strictEqual(seen.gen, 0, 'the switch counter moved');
    assert.ok(live.notes.some(n => SWITCH_REFUSAL.test(n)), 'no plain refusal message: ' + JSON.stringify(live.notes));
    assert.strictEqual(env.rec.broadcasts.length, 1, live.text());
    assert.strictEqual(p2pkhHashHex(env.rec.unsignedTxs[0].outputs[0].scriptPubKey), hashHexOf(keys[BRIDGE_ADDR_KEY].address), 'paid the wrong bridge address');
});

test('T19b the lock is released on every exit of the deposit: success, refusals, a cancel and a thrown error', async () => {
    const scenarios = [
        ['success', {}, env => {}, true],
        ['bad destination address', { baseAddr: 'zz' }, env => {}, false],
        ['toggle on the other chain', { chain: 'dil', active: 'dilv' }, env => {}, false],
        ['cancelled at the confirm', { confirmAnswer: false }, env => {}, true],
        ['broadcast refused', {}, env => {}, true, { broadcastError: new Error('refused') }],
        ['not enough funds', { amount: 400 }, env => {}, true],
        ['wallet locked', {}, env => { env.localWallet.isWalletUnlocked = () => false; }, false],
        ['signing key lookup throws', {}, env => { env.localWallet.getPrivateKey = async () => { throw new Error('no key'); }; }, true]
    ];
    for (const [name, lo, prep, reachesAwait, eo] of scenarios) {
        const env = buildEnv([[12]], eo);
        prep(env);
        const live = makeLive(env, lo);
        let during = null;
        nth(env.localWallet, 'getAddresses', 1, async () => { during = live.lock(); });
        await quiet(() => live.deposit());
        if (reachesAwait) assert.strictEqual(during, 'deposit', name + ': the lock was not held during the deposit');
        assert.strictEqual(live.lock(), null, name + ': the lock was not released');
        const before = live.active();
        live.switchChain(before === 'dilv' ? 'dil' : 'dilv');
        assert.ok(!live.notes.some(n => SWITCH_REFUSAL.test(n)), name + ': the switch is still refused after the deposit ended');
        assert.notStrictEqual(live.active(), before, name + ': the switch did not happen after the deposit ended');
    }
});

test('T19b2 an unexpected throw out of the deposit still releases the lock', async () => {
    const env = buildEnv([[12]]);
    const live = makeLive(env, { chain: 'dil' });
    env.connectionManager.getMode = () => { throw new Error('unexpected'); };   // thrown outside the deposit's own handler
    await assert.rejects(() => quiet(() => live.deposit()), /unexpected/);
    assert.strictEqual(live.lock(), null, 'lock left held after a thrown error');
    live.switchChain('dilv');
    assert.strictEqual(live.active(), 'dilv', 'switch still refused after a thrown error');
    assert.strictEqual(live.btn.disabled, false, 'the button stayed disabled');
});

test('T19c a second Deposit click while one runs is refused and does not list or send anything', async () => {
    const env = buildEnv([[12]]);
    const live = makeLive(env, { chain: 'dil' });
    let second = null;
    nth(env.connectionManager, 'getUTXOs', 1, async () => { await live.deposit(); second = live.text(); });
    await quiet(() => live.deposit());
    assert.strictEqual(env.rec.broadcasts.length, 1, 'two deposits were broadcast: ' + live.text());
    assert.strictEqual(env.rec.signedTxs.length, 1);
    assert.ok(/already|in progress/i.test(second || ''), 'no plain refusal of the second click: ' + second);
});

test('T19d a send in progress locks the network switch, and the lock is released after success and after an error', async () => {
    for (const fail of [false, true]) {
        const env = withBalances(buildEnv([[12]]));
        const live = makeLive(env, { chain: 'dil', sendAmount: 1 });
        const seen = {};
        nth(env.connectionManager, 'getBalance', 1, async () => { seen.lock = live.lock(); live.switchChain('dilv'); seen.active = live.active(); });
        if (fail) env.txBuilder.send = async () => { throw new Error('boom'); };
        await quiet(() => live.send(FAKE_EVENT));
        assert.strictEqual(seen.lock, 'send', 'the send did not take the lock');
        assert.strictEqual(seen.active, 'dil', 'the chain was switched in the middle of a send');
        assert.ok(live.notes.some(n => SWITCH_REFUSAL.test(n)), JSON.stringify(live.notes));
        assert.strictEqual(live.lock(), null, 'lock not released (fail=' + fail + ')');
        live.switchChain('dilv');
        assert.strictEqual(live.active(), 'dilv', 'switch still refused after the send (fail=' + fail + ')');
    }
});

test('T19e Full Node send: the switch stays locked while a confirm waits and while the send runs; Cancel releases it', async () => {
    const env = buildEnv([[12]]);
    env.connectionManager.getMode = () => 'full';
    const seen = {};
    let live;
    live = makeLive(env, {
        chain: 'dil', connected: true,
        rpc: async (m) => {
            if (m === 'estimatesendfee') return { fee: 0.0001, total: 1.0001 };
            if (m === 'sendtoaddress') { live.switchChain('dilv'); seen.during = live.active(); return 'a'.repeat(64); }
            throw new Error('unexpected ' + m);
        }
    });
    await quiet(() => live.send(FAKE_EVENT));
    assert.ok(live.pending(), 'no pending send after the estimate');
    live.switchChain('dilv');
    assert.strictEqual(live.active(), 'dil', 'switched while the confirm is waiting');
    assert.ok(live.notes.some(n => SWITCH_REFUSAL.test(n)), JSON.stringify(live.notes));
    await quiet(() => live.confirmSend());
    assert.strictEqual(seen.during, 'dil', 'switched while sendtoaddress was running');
    assert.strictEqual(live.pending(), null);
    live.switchChain('dilv');
    assert.strictEqual(live.active(), 'dilv', 'still locked after the send finished');
    // cancel path
    const env2 = buildEnv([[12]]);
    env2.connectionManager.getMode = () => 'full';
    const live2 = makeLive(env2, { chain: 'dil', connected: true, rpc: async () => ({ fee: 0.0001, total: 1.0001 }) });
    await quiet(() => live2.send(FAKE_EVENT));
    live2.cancelSend();
    live2.switchChain('dilv');
    assert.strictEqual(live2.active(), 'dilv', 'still locked after Cancel');
});

test('T19f belt and braces: if the chain or the counter moves by any other route, the deposit stops, after every await and before signing and before broadcast', async () => {
    const stages = [
        ['after the first address list', (env, live) => nth(env.localWallet, 'getAddresses', 1, async () => live.bypass('dilv'))],
        ['after a coin listing', (env, live) => nth(env.connectionManager, 'getUTXOs', 2, async () => live.bypass('dilv'))],
        ['after the signing address lookup', (env, live) => nth(env.localWallet, 'getAddresses', 2, async () => live.bypass('dilv'))],
        ['after the private key', (env, live) => nth(env.localWallet, 'getPrivateKey', 1, async () => live.bypass('dilv'))],
        ['after signing', (env, live) => { const orig = env.txBuilder.signTransaction; env.txBuilder.signTransaction = async (...a) => { const s = await orig(...a); live.bypass('dilv'); return s; }; }]
    ];
    for (const [name, install] of stages) {
        const env = buildEnv([[6], [12]]);
        const live = makeLive(env, { chain: 'dil' });
        install(env, live);
        await quiet(() => live.deposit());
        assert.strictEqual(env.rec.broadcasts.length, 0, name + ': a transaction was broadcast');
        assert.ok(/nothing was sent/i.test(live.text()), name + ': no "Nothing was sent": ' + live.text());
        assert.ok(/switched network/i.test(live.text()), name + ': no reason given: ' + live.text());
        assert.strictEqual(live.lock(), null, name + ': lock left held');
        if (/first address list|coin listing/.test(name)) {
            // the user must not be asked to confirm, and nothing is built, from a listing taken across a switch
            assert.strictEqual(live.confirms.length, 0, name + ': asked to confirm');
            assert.strictEqual(env.rec.built, 0, name + ': a transaction was built');
        }
    }
    // the chain moved and came back (A to B to A): the counter alone must stop it
    const env = buildEnv([[12]]);
    const live = makeLive(env, { chain: 'dil' });
    nth(env.connectionManager, 'getUTXOs', 1, async () => { live.bypass('dilv'); live.bypass('dil'); });
    await quiet(() => live.deposit());
    assert.strictEqual(env.rec.broadcasts.length, 0, 'there and back again: a transaction was broadcast');
    assert.ok(/nothing was sent/i.test(live.text()), live.text());
    // nothing is confirmed or signed once the chain has moved before the confirm
    const e2 = buildEnv([[12]]);
    const l2 = makeLive(e2, { chain: 'dil' });
    nth(e2.localWallet, 'getAddresses', 1, async () => l2.bypass('dilv'));
    await quiet(() => l2.deposit());
    assert.strictEqual(e2.rec.signKeys.length, 0, 'signed after the chain moved');
    assert.strictEqual(l2.confirms.length, 0, 'asked to confirm after the chain moved');
    // the chain moves while the confirm dialog is open: nothing is signed or sent
    const e3 = buildEnv([[12]]);
    let l3;
    l3 = makeLive(e3, { chain: 'dil', confirmFn: () => { l3.bypass('dilv'); return true; } });
    await quiet(() => l3.deposit());
    assert.strictEqual(e3.rec.signKeys.length, 0, 'signed after the chain moved during the confirm');
    assert.strictEqual(e3.rec.broadcasts.length, 0);
});

test('T19g the Deposit button is not re-enabled while a deposit runs, and is after it ends', async () => {
    const env = buildEnv([[12]]);
    const live = makeLive(env, { chain: 'dil' });
    const seen = {};
    nth(env.connectionManager, 'getUTXOs', 1, async () => { live.validate(); seen.disabled = live.btn.disabled; });
    await quiet(() => live.deposit());
    assert.strictEqual(seen.disabled, true, 'bridgeValidateDeposit re-enabled the button during the deposit');
    live.validate();
    assert.strictEqual(live.btn.disabled, false, 'the button stays disabled after the deposit ended');
});

test('T19h the light send also stops when the chain moves by any other route: after every await, before signing and before broadcast', async () => {
    const stages = [
        ['after the balance check', (env, live) => nth(env.connectionManager, 'getBalance', 1, async () => live.bypass('dilv'))],
        ['after the fee rate', (env, live) => nth(env.connectionManager, 'getFeeRate', 1, async () => live.bypass('dilv'))],
        ['after the coin listing', (env, live) => nth(env.connectionManager, 'getUTXOs', 2, async () => live.bypass('dilv'))],
        ['after the private key', (env, live) => nth(env.localWallet, 'getPrivateKey', 1, async () => live.bypass('dilv'))],
        ['after the key derivation', (env, live) => { const orig = env.crypto.deriveChildKey; env.crypto.deriveChildKey = async (...a) => { const r = await orig(...a); live.bypass('dilv'); return r; }; }],
        ['after signing', (env, live) => { const orig = env.txBuilder.signTransaction; env.txBuilder.signTransaction = async (...a) => { const s = await orig(...a); live.bypass('dilv'); return s; }; }]
    ];
    for (const [name, install] of stages) {
        const env = withBalances(buildEnv([[12]]));
        const live = makeLive(env, { chain: 'dil', sendAmount: 1 });
        install(env, live);
        await quiet(() => live.send(FAKE_EVENT));
        const text = textLinesOf(live.els.sendAlert).join(' | ');
        assert.strictEqual(env.rec.broadcasts.length, 0, name + ': a transaction was broadcast: ' + text);
        assert.ok(/nothing was sent/i.test(text) && /switched network/i.test(text), name + ': ' + text);
        assert.strictEqual(live.lock(), null, name + ': lock left held');
    }
    // no move: the send goes through (the check does not refuse a quiet wallet)
    const env = withBalances(buildEnv([[12]]));
    const live = makeLive(env, { chain: 'dil', sendAmount: 1 });
    await quiet(() => live.send(FAKE_EVENT));
    assert.strictEqual(env.rec.broadcasts.length, 1);
});

// Full Node mode: the node itself says which chain it is on.
function fullNodeRpc(nodeChain, opts) {
    opts = opts || {};
    const log = [];
    const fn = async (method, params) => {
        log.push(method);
        if (method === 'getblockchaininfo') {
            if (opts.infoError) throw new Error('node down');
            return opts.info !== undefined ? opts.info : { chain: nodeChain, blocks: 100 };
        }
        if (method === 'listunspent') return opts.utxos || [{ txid: 'a'.repeat(64), vout: 0, address: keys[0].address, amount: 12, confirmations: 10 }];
        // the node's signature does not change the outputs: the signed bytes are the page's own transaction unless a test tampers
        if (method === 'signrawtransaction') { fn.signed.push(params.hex); return { complete: true, hex: opts.signedHex ? opts.signedHex(params.hex) : params.hex }; }
        if (method === 'sendrawtransaction') return 'f'.repeat(64);
        throw new Error('unexpected ' + method);
    };
    fn.log = log;
    fn.signed = [];
    return fn;
}
async function fullNodeDeposit(chain, nodeChain, opts) {
    const env = buildEnv([[12]]);
    env.connectionManager.getMode = () => 'full';
    const rpc = fullNodeRpc(nodeChain, opts);
    const live = makeLive(env, { chain, rpc, connected: true, amount: opts && opts.amount });
    await quiet(() => live.deposit());
    return { live, rpc, env };
}

test('T20a Full Node deposit: the node reports its own chain and the deposit refuses when it is not the deposit\'s chain', async () => {
    // getblockchaininfo "chain" is the node's network name: "mainnet" for DIL, "dilv" for DilV (src/core/chainparams.h GetNetworkName)
    for (const [chain, nodeChain, ok] of [['dil', 'mainnet', true], ['dilv', 'dilv', true], ['dil', 'dilv', false], ['dilv', 'mainnet', false],
        ['dil', 'testnet', false], ['dil', 'regtest', false], ['dilv', 'testnet', false]]) {
        const { live, rpc } = await fullNodeDeposit(chain, nodeChain);
        if (ok) {
            assert.ok(rpc.log.includes('sendrawtransaction'), chain + ' on a ' + nodeChain + ' node: expected to proceed: ' + live.text());
        } else {
            assert.ok(!rpc.log.includes('listunspent'), chain + ' on a ' + nodeChain + ' node: coins were listed: ' + live.text());
            assert.ok(!rpc.log.includes('signrawtransaction') && !rpc.log.includes('sendrawtransaction'), chain + ' on a ' + nodeChain + ' node: signed or sent');
            assert.ok(/nothing was sent/i.test(live.text()), 'no "Nothing was sent": ' + live.text());
            assert.ok(live.text().includes(nodeChain), 'the message does not name what the node reported (' + nodeChain + '): ' + live.text());
        }
        assert.strictEqual(live.lock(), null);
    }
});

test('T20b Full Node deposit: the chain is asked before the coins are listed; an unreadable or unrecognised answer refuses', async () => {
    const ok = await fullNodeDeposit('dil', 'mainnet');
    assert.ok(ok.rpc.log.indexOf('getblockchaininfo') >= 0 && ok.rpc.log.indexOf('getblockchaininfo') < ok.rpc.log.indexOf('listunspent'), JSON.stringify(ok.rpc.log));
    for (const [name, opts] of [['node call fails', { infoError: true }], ['no chain field', { info: { blocks: 5 } }],
        ['empty chain', { info: { chain: '' } }], ['chain not a string', { info: { chain: 7 } }], ['null answer', { info: null }]]) {
        const { live, rpc } = await fullNodeDeposit('dil', 'mainnet', opts);
        assert.ok(!rpc.log.includes('listunspent'), name + ': coins were listed');
        assert.ok(!rpc.log.includes('sendrawtransaction'), name + ': sent');
        assert.ok(/nothing was sent/i.test(live.text()), name + ': ' + live.text());
    }
});

test('T20c Full Node deposit: the chain moving between the chain question and the coin listing stops it', async () => {
    const env = buildEnv([[12]]);
    env.connectionManager.getMode = () => 'full';
    const inner = fullNodeRpc('mainnet');
    let live;
    live = makeLive(env, { chain: 'dil', connected: true, rpc: async (m) => { const r = await inner(m); if (m === 'getblockchaininfo') live.bypass('dilv'); return r; } });
    await quiet(() => live.deposit());
    assert.ok(!inner.log.includes('signrawtransaction') && !inner.log.includes('sendrawtransaction'), JSON.stringify(inner.log));
    assert.ok(/nothing was sent/i.test(live.text()), live.text());
});

// ---- R3-M2: no payment may need more inputs than one transaction can carry ----------------------------
// The node refuses a transaction over 1,000,000 bytes (src/consensus/tx_validation.h MAX_TRANSACTION_SIZE,
// checked at src/consensus/tx_validation.cpp:317 against the whole serialised size). One signed input is 5,308
// bytes and a payment has at most 3 outputs (recipient, bridge marker, change): floor((1,000,000 - 115) / 5,308)
// = 188 inputs. selectUTXOs holds that one cap, so a send, maxSendable and the deposit all honour it.
const NODE_MAX_TX_BYTES = 1000000;
// LW-F6: the binding limit is the 1 MiB request-body default of the nginx proxy in front of the public API
// (no client_max_body_size is set there), held to 95% of it: 93 inputs, not the node's own 188.
const NODE_CAP = 188;
const CAP = 93;
function manyCoins(n, amount) {
    return Array.from({ length: n }, (_, i) => ({ txid: (i + 1).toString(16).padStart(64, '0'), vout: 0, amount: amount === undefined ? COIN : amount }));
}

test('T21a the node takes 188 inputs in 1,000,000 bytes and 189 do not; the builder cap is lower (proxy limit, T31)', () => {
    const b = new TransactionBuilder({}, {}, {});
    assert.ok(b.estimateSize(NODE_CAP, 3) + 1 <= NODE_MAX_TX_BYTES, 'node cap inputs do not fit');
    assert.ok(b.estimateSize(NODE_CAP + 1, 3) > NODE_MAX_TX_BYTES, 'node cap + 1 inputs fit, so the node cap is too low');
    assert.ok(b.maxInputs <= NODE_CAP, 'the builder cap exceeds what the node accepts');
});

// LW-F6: nginx (no client_max_body_size) refuses a request body over 1,048,576 bytes with HTTP 413. The cap is
// pinned to exactly 93: the largest broadcast body stays within 95% of that limit, and one more input does not.
test('T31 the input cap is 93: its broadcast body fits 95% of nginx\'s 1 MiB default and 94 inputs do not', () => {
    const b = new TransactionBuilder({}, {}, {});
    const NGINX_DEFAULT = 1048576, BUDGET = Math.floor(NGINX_DEFAULT * 0.95);
    const bodyFor = n => 12 + 2 * b.estimateSize(n, 3);       // {"rawtx":"<hex>"}
    assert.strictEqual(b.maxInputs, 93, 'the input cap is not 93');
    assert.ok(bodyFor(b.maxInputs) <= BUDGET, 'the cap\'s broadcast body is over 95% of the proxy limit: ' + bodyFor(b.maxInputs));
    assert.ok(bodyFor(b.maxInputs + 1) > BUDGET, 'one more input still fits, so the cap is lower than it need be');
});

test('T21b selectUTXOs at cap-1, cap and cap+1 inputs: the first two are selected, the last is refused naming the cap and the largest amount that fits', () => {
    const b = new TransactionBuilder({}, {}, {});
    const need = k => k * COIN - b.calculateFee(k, 2);       // exactly k one-DIL coins are needed
    for (const k of [CAP - 1, CAP]) {
        const r = b.selectUTXOs(manyCoins(300), need(k), 0);
        assert.strictEqual(r.selected.length, k, k + ' inputs expected');
    }
    let msg = '';
    try { b.selectUTXOs(manyCoins(300), need(CAP + 1), 0); } catch (e) { msg = e.message; }
    assert.ok(msg, 'cap + 1 inputs were selected (no cap)');
    assert.ok(new RegExp('at most ' + CAP + ' coins').test(msg), 'the cap is not named: ' + msg);
    assert.ok(msg.includes(ionsToDil8(need(CAP)) + ' DIL'), 'the largest amount that fits is not given (' + ionsToDil8(need(CAP)) + '): ' + msg);
    assert.ok(/nothing was sent/i.test(msg), msg);
    // a real shortfall (not the cap) keeps its own text
    assert.throws(() => b.selectUTXOs(manyCoins(3), 10 * COIN, 0), /Insufficient funds/);
    assert.ok(!/at most/.test((() => { try { b.selectUTXOs(manyCoins(3), 10 * COIN, 0); } catch (e) { return e.message; } return ''; })()), 'the cap was named for a plain shortfall');
});

test('T21c maxSendable at cap-1, cap and cap+1 coins: the extra coin is not counted, and the figure is the exact boundary', () => {
    const b = new TransactionBuilder({}, {}, {});
    const need = k => k * COIN - b.calculateFee(k, 2);
    assert.strictEqual(b.maxSendable(manyCoins(CAP - 1)), need(CAP - 1));
    assert.strictEqual(b.maxSendable(manyCoins(CAP)), need(CAP));
    assert.strictEqual(b.maxSendable(manyCoins(CAP + 1)), need(CAP));
    assert.strictEqual(b.maxSendable(manyCoins(300)), need(CAP));
    const max = b.maxSendable(manyCoins(300));
    assert.doesNotThrow(() => b.selectUTXOs(manyCoins(300), max, 0));
    assert.throws(() => b.selectUTXOs(manyCoins(300), max + 1, 0));
    // the largest coins are the ones used: one big coin among many small ones
    const mixed = manyCoins(300, 10000000).concat([{ txid: 'f'.repeat(64), vout: 0, amount: 50 * COIN }]);
    assert.strictEqual(b.maxSendable(mixed), 50 * COIN + (CAP - 1) * 10000000 - b.calculateFee(CAP, 2));
});

test('T21d a send of the largest amount that fits signs exactly the cap and the signed transaction is under the node\'s limit; one ion more signs nothing', async () => {
    const env = buildEnv([manyCoins(250).map(() => 1)]);
    env.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    const max = env.txBuilder.maxSendable(env.connectionManager.getUTXOs ? (await env.connectionManager.getUTXOs(keys[0].address)).utxos : []);
    assert.ok(max > 0);
    await quiet(() => env.txBuilder.send(keys[0].address, keys[3].address, max / 1e8));
    assert.strictEqual(env.rec.broadcasts.length, 1);
    assert.strictEqual(env.rec.signedTxs[0].inputs.length, CAP, 'inputs');
    assert.ok(env.rec.broadcasts[0].length / 2 <= NODE_MAX_TX_BYTES, 'signed transaction is ' + env.rec.broadcasts[0].length / 2 + ' bytes');
    const over = buildEnv([manyCoins(250).map(() => 1)]);
    over.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    await assert.rejects(() => quiet(() => over.txBuilder.send(keys[0].address, keys[3].address, (max + 1) / 1e8)), /at most 93 coins.*consolidate/);
    assert.strictEqual(over.rec.signKeys.length, 0, 'something was signed for a payment the node would refuse');
    assert.strictEqual(over.rec.broadcasts.length, 0);
});

test('T21e the review example: A holds 50 DIL, B holds 300 coins of 1 DIL, send 320: the offered amount goes through and the transaction is under the limit', async () => {
    const env = withBalances(buildEnv([[50], manyCoins(300).map(() => 1)]));
    const p = sendPageWith(env);
    const text = await sendAmount(p, '320');
    assert.strictEqual(env.rec.broadcasts.length, 0, text);
    const offered = sendMax(text);
    const b = new TransactionBuilder({}, {}, {});
    assert.strictEqual(offered, ionsToDil8(CAP * COIN - b.calculateFee(CAP, 2)), 'the offer is not the cap-limited maximum: ' + text);
    const after = await sendAmount(p, offered);
    assert.strictEqual(env.rec.broadcasts.length, 1, 'the offered amount did not go through: ' + after);
    assert.ok(env.rec.broadcasts[0].length / 2 <= NODE_MAX_TX_BYTES, 'signed transaction is ' + env.rec.broadcasts[0].length / 2 + ' bytes');
});

test('T21f the deposit takes its cap from the same builder constant: a builder that allows 10 inputs gives a deposit of at most 10', async () => {
    const env = buildEnv([manyCoins(30).map(() => 1)]);
    Object.defineProperty(env.txBuilder, 'maxInputs', { value: 10 });
    const r = await runDeposit(env, 15);          // 30 coins hold 30 DIL, but 10 inputs hold 10
    assert.strictEqual(env.rec.broadcasts.length, 0, r.joined);
    const max = depositMax(r);
    assert.ok(max < 10 * COIN, 'the offer uses more than 10 coins: ' + r.joined);
    const ok = buildEnv([manyCoins(30).map(() => 1)]);
    Object.defineProperty(ok.txBuilder, 'maxInputs', { value: 10 });
    const rOk = await runDeposit(ok, ionsToDil8(max));
    assert.strictEqual(ok.rec.broadcasts.length, 1, rOk.joined);
    assert.ok(ok.rec.signedTxs[0].inputs.length <= 10, 'inputs: ' + ok.rec.signedTxs[0].inputs.length);
});

// ---- R3-M3: a Full Node coin amount is converted to ions exactly, never guessed ----------------------
// The node's listunspent reports "amount" in COINS as a JSON number with 8 decimals (src/rpc/server.cpp:3334
// writes FormatAmount(), :3127-3140: whole part, ".", eight digits). The pages used to read a number under
// 10,000 as coins and anything else as ions, so a 12,000 DIL coin was read as 12,000 ions.
const BRIDGE_HTML_PATH = path.join(ROOT, 'website', 'bridge.html');
const bridgeHtml = fs.readFileSync(BRIDGE_HTML_PATH, 'utf8');
if (page.includes('function bridgeAmountToIons(')) LIVE_FNS.push('function bridgeAmountToIons(');
if (page.includes('function bridgeHasChangeOutput(')) LIVE_FNS.push('function bridgeHasChangeOutput(');
function amountConverters() {
    const mk = src => new Function(extractFunction(src, 'function bridgeAmountToIons(') + '\nreturn bridgeAmountToIons;')();
    return { 'wallet.html': mk(page), 'bridge.html': mk(bridgeHtml) };
}
const AMOUNT_OK = [
    [9999.99999999, 999999999999], [10000, 1000000000000], [10000.00000001, 1000000000001], [21000000, 2100000000000000], [67108863.99999999, 6710886399999999],
    [0.00000001, 1], [12000, 1200000000000], [0.5, 50000000], [1, 100000000], [123456.78901234, 12345678901234],
    ['9999.99999999', 999999999999], ['10000', 1000000000000], ['10000.00000001', 1000000000001], ['21000000.00000000', 2100000000000000],
    ['0.00000001', 1], ['12000.00000000', 1200000000000], ['5', 500000000]
];
const AMOUNT_BAD = ['abc', '', ' ', '1e5', '1,5', '1.123456789', '-1', '0x10', '1.', '.5', '12k', '0', '0.00000000', -1, 0, NaN, Infinity, -Infinity,
    1.123456789, 1e-9, 67108864, 134217728, 100000000, 1e21, 9007199254740993, null, undefined, {}, [], [5], true, false, { amount: 5 }];

test('T22a the amount converter is exact on both pages: 9,999.99999999, 10,000, 10,000.00000001, 21,000,000, 0.00000001, strings and numbers', () => {
    for (const [page_, conv] of Object.entries(amountConverters())) {
        for (const [input, ions] of AMOUNT_OK) assert.strictEqual(conv(input), ions, page_ + ': ' + JSON.stringify(input));
    }
});

test('T22b the amount converter refuses anything that is not an exact amount (never guesses)', () => {
    for (const [page_, conv] of Object.entries(amountConverters())) {
        for (const input of AMOUNT_BAD) assert.strictEqual(conv(input), null, page_ + ': ' + String(typeof input === 'object' ? JSON.stringify(input) : input) + ' was accepted');
    }
});

// A minimal reader for a raw transaction (no signatures): inputs and outputs.
function parseRawTx(hex) {
    const b = Buffer.from(hex, 'hex'); let o = 0;
    const u32 = () => { const v = b.readUInt32LE(o); o += 4; return v; };
    const cs = () => { const f = b[o++]; if (f < 253) return f; if (f === 253) { const v = b.readUInt16LE(o); o += 2; return v; } const v = b.readUInt32LE(o); o += 4; return v; };
    u32();
    const inputs = [];
    for (let n = cs(); n > 0; n--) { const txid = Buffer.from(b.subarray(o, o + 32)).reverse().toString('hex'); o += 32; const vout = u32(); const sl = cs(); o += sl; u32(); inputs.push({ txid, vout }); }
    const outputs = [];
    for (let n = cs(); n > 0; n--) { const value = Number(b.readBigUInt64LE(o)); o += 8; const len = cs(); outputs.push({ value, script: b.subarray(o, o + len).toString('hex') }); o += len; }
    u32();
    return { inputs, outputs, trailing: b.length - o };
}
const BIG_TXID = 'b'.repeat(64);
function reviewCoins() {      // the review's wallet: one 12,000 DIL coin and three 2 DIL coins, as the node reports them
    return [
        { txid: '1'.repeat(64), vout: 0, address: keys[0].address, amount: 2, confirmations: 9 },
        { txid: BIG_TXID, vout: 1, address: keys[0].address, amount: 12000, confirmations: 9 },
        { txid: '2'.repeat(64), vout: 0, address: keys[0].address, amount: 2, confirmations: 9 },
        { txid: '3'.repeat(64), vout: 0, address: keys[0].address, amount: 2, confirmations: 9 }
    ];
}
const FEE_1IN = 33600;      // (5,400 + 200) bytes at 6 ions/byte, as the page estimates

test('T23a wallet.html Full Node deposit: a 12,000 DIL coin is spent as 12,000 DIL (deposit 5.99, 6 and 100 all go through on that coin)', async () => {
    for (const [amount, depositIons] of [['5.99', 599000000], ['6', 600000000], ['100', 10000000000]]) {
        const { live, rpc } = await fullNodeDeposit('dil', 'mainnet', { utxos: reviewCoins(), amount });
        assert.strictEqual(rpc.signed.length, 1, amount + ': nothing was signed: ' + live.text());
        const tx = parseRawTx(rpc.signed[0]);
        assert.deepStrictEqual(tx.inputs, [{ txid: BIG_TXID, vout: 1 }], amount + ': the 12,000 DIL coin was not the (only) input');
        assert.strictEqual(tx.outputs[0].value, depositIons, amount + ': deposit output');
        assert.strictEqual(tx.outputs[1].value, 50000);
        assert.strictEqual(tx.outputs[2].value, 1200000000000 - depositIons - 50000 - FEE_1IN, amount + ': change');
        assert.ok(live.confirms[0].includes('Fee: 0.0003'), amount + ': ' + live.confirms[0]);
    }
});

// bridge.html's deposit, cut from the page and run against stubs.
const BRIDGE_HTML_FNS = ['function base58Decode(', 'function getPubKeyHash(', 'function buildP2PKHScript(', 'function buildOpReturnScript(',
    'function compactSize(', 'function uint32LE(', 'function uint64LE(', 'function hexToBytes(', 'function bytesToHex(', 'function reverseBytes(',
    'function concatBytes(', 'function buildRawTransaction(', 'async function executeBridgeDeposit(', 'async function runBridgeDeposit(',
    'function decodeTxOutputs(', 'function signedOutputsProblem(', 'function decodeTxInputs(', 'function signedInputsProblem(',
    'function bridgeValidateBaseAddress('];
if (bridgeHtml.includes('function bridgeAmountToIons(')) BRIDGE_HTML_FNS.push('function bridgeAmountToIons(');
// opts: chain (the page's deposit toggle, default 'dil'), nodeChain (what getblockchaininfo answers; default the
// chain's own network name), info (an explicit getblockchaininfo answer), infoError, sendError.
if (bridgeHtml.includes('function bridgeHasChangeOutput(')) BRIDGE_HTML_FNS.push('function bridgeHasChangeOutput(');
async function bridgeHtmlDeposit(utxos, amountText, opts) {
    opts = opts || {};
    const chain = opts.chain || 'dil';
    const status = makeEl();
    const box = { value: opts.rpcUrl || 'http://127.0.0.1:8332', disabled: false };
    const toggle = () => ({ style: {} });
    const toggles = [toggle(), toggle()];
    const els = { depositBaseAddr: { value: opts.baseAddr !== undefined ? opts.baseAddr : BASE_ADDR }, depositAmount: { value: String(amountText) }, depositStatus: status, bridgeBtn: { disabled: false }, nodeRpcUrl: box };
    const document = { getElementById: id => els[id] || makeEl(), createElement: () => makeEl(),
        querySelectorAll: () => { if (opts.toggleError) throw new Error('no toggles'); return toggles; } };
    const signed = [], calls = [], confirms = [], urls = [], infoAnswers = [], boxStates = [];
    // opts.nodeAt(n, url): the chain name the node at `url` gives for its n-th getblockchaininfo answer (default: opts.nodeChain, or the chain's own name)
    // opts.onCall(method, n): runs when the node is asked (a test uses it to edit the page mid-deposit); opts.tamper(hex): the node's "signed" bytes
    const nodeRPC = async (method, params, timeout, url) => {
        calls.push(method);
        urls.push(url);
        boxStates.push(box.disabled);
        if (opts.onCall) opts.onCall(method, calls.length, box);
        if (method === 'getblockchaininfo') {
            infoAnswers.push(url);
            if (opts.infoError) throw new Error('node down');
            if (opts.info !== undefined) return opts.info;
            if (opts.nodeAt) return { chain: opts.nodeAt(infoAnswers.length, url), blocks: 100 };
            return { chain: opts.nodeChain || (chain === 'dilv' ? 'dilv' : 'mainnet'), blocks: 100 };
        }
        if (method === 'listunspent') return utxos;
        if (method === 'signrawtransaction') { signed.push(params.hex); return { complete: true, hex: opts.tamper ? opts.tamper(params.hex) : params.hex }; }
        if (method === 'sendrawtransaction') { if (opts.sendError) throw opts.sendError; return 'f'.repeat(64); }
        throw new Error('unexpected ' + method);
    };
    const BRIDGE_CONFIG = { dilBridgeAddress: keys[BRIDGE_ADDR_KEY].address, dilvBridgeAddress: keys[DILV_BRIDGE_ADDR_KEY].address };
    const BRIDGE_LIMITS = { dil: { maxPerDeposit: 500, coin: 'DIL' }, dilv: { maxPerDeposit: 5000, coin: 'DilV' } };
    const srcs = BRIDGE_HTML_FNS.map(h => extractFunction(bridgeHtml, h)).join('\n');
    // the page's own minimum-output constant is read from the page (a page without it fails here, never skips)
    const minConst = /const BRIDGE_MIN_OUTPUT_IONS = (\d+);/.exec(bridgeHtml);
    const minDecl = minConst ? 'const BRIDGE_MIN_OUTPUT_IONS = ' + minConst[1] + ';\n' : '';
    const validates = [];
    const fn = new Function('document', 'nodeRPC', 'selectedDepositChain', 'BRIDGE_CONFIG', 'BRIDGE_LIMITS', 'confirm', 'validateDepositForm', 'ethers',
        "const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';\nlet bridgeDepositRunning = false;\n" + minDecl + srcs +
        '\nreturn { run: executeBridgeDeposit, running: () => bridgeDepositRunning };')(
        document, nodeRPC, chain, BRIDGE_CONFIG, BRIDGE_LIMITS, m => { confirms.push(m); if (opts.onConfirm) opts.onConfirm(); return opts.confirmAnswer !== false; }, () => validates.push(1), opts.noEthers ? undefined : ETHERS);
    const promise = fn.run();
    if (opts.duringRun) opts.duringRun({ fn, box, toggles, els });
    let thrown = null;
    try { await promise; } catch (e) { if (!opts.toggleError) throw e; thrown = e; }
    const text = textLinesOf(status).join(' | ');
    return { thrown, text, signed, calls, confirms, status, urls, box, toggles, boxStates, running: fn.running(), validates: validates.length, btn: els.bridgeBtn };
}

test('T23b bridge.html deposit: the same wallet, the same result (12,000 DIL coin spent as 12,000 DIL)', async () => {
    for (const [amount, depositIons] of [['5.99', 599000000], ['6', 600000000], ['100', 10000000000]]) {
        const r = await bridgeHtmlDeposit(reviewCoins(), amount);
        assert.strictEqual(r.signed.length, 1, amount + ': nothing was signed: ' + r.text);
        const tx = parseRawTx(r.signed[0]);
        assert.deepStrictEqual(tx.inputs, [{ txid: BIG_TXID, vout: 1 }], amount + ': the 12,000 DIL coin was not the (only) input');
        assert.strictEqual(tx.outputs[0].value, depositIons);
        assert.strictEqual(tx.outputs[2].value, 1200000000000 - depositIons - 50000 - FEE_1IN, amount + ': change');
    }
});

test('T23c a coin amount the node reports in a form the page cannot read exactly stops the deposit before anything is built, signed or sent, on both pages', async () => {
    for (const bad of ['12k', '1.123456789', 1.123456789, null, -5, '', { v: 1 }]) {
        const coins = reviewCoins(); coins[1].amount = bad;
        const { live, rpc } = await fullNodeDeposit('dil', 'mainnet', { utxos: coins, amount: '5.99' });
        assert.strictEqual(rpc.signed.length, 0, 'wallet.html signed with an amount of ' + JSON.stringify(bad));
        assert.ok(!rpc.log.includes('sendrawtransaction'));
        assert.ok(/nothing was sent/i.test(live.text()), 'wallet.html: ' + live.text());
        assert.strictEqual(live.lock(), null);
        const r = await bridgeHtmlDeposit(coins.map(c => Object.assign({}, c)), '5.99');
        assert.strictEqual(r.signed.length, 0, 'bridge.html signed with an amount of ' + JSON.stringify(bad));
        assert.ok(!r.calls.includes('sendrawtransaction'));
        assert.ok(/nothing was sent/i.test(r.text), 'bridge.html: ' + r.text);
    }
});

test('T23d neither page still contains the guess', () => {
    assert.ok(!/amt < 10000/.test(page) && !/amt < 10000/.test(bridgeHtml), 'the 10,000 guess is still in a page');
    assert.ok(/bridgeAmountToIons\(/.test(page) && /bridgeAmountToIons\(/.test(bridgeHtml));
});

// ---- R3-M4: the Full Node deposit follows the same two rules as the light path ----------------------
// The node refuses any money output below 50,000 ions after signing (src/consensus/tx_validation.cpp:294-298).
// Change below that goes to the fee (the fee shown is the fee paid); a deposit below it is refused before
// anything is built; the serialised transaction has an output count that follows from whether change exists.
// The constant is the builder's own (TransactionBuilder.MIN_OUTPUT_VALUE), not a second copy.
function fullNodeCoin(amountDil) { return [{ txid: 'c'.repeat(64), vout: 0, address: keys[0].address, amount: amountDil, confirmations: 9 }]; }
async function fullNodeDepositOf(coinDil, amountText) {
    return fullNodeDeposit('dil', 'mainnet', { utxos: fullNodeCoin(coinDil), amount: amountText });
}
function feeShownIn(confirmText) {
    const m = /Fee: ([0-9]+\.[0-9]+) DIL/.exec(confirmText);
    assert.ok(m, 'no fee in the confirm: ' + confirmText);
    return Math.round(parseFloat(m[1]) * 1e8);
}

test('T24a the minimum output is the builder\'s constant, shared', () => {
    assert.strictEqual(TransactionBuilder.MIN_OUTPUT_VALUE, 50000);
    assert.ok(page.includes('function bridgeHasChangeOutput('), 'the page has no single change rule');
});

test('T24b Full Node deposit, one 6 DIL coin: change of 0, 49,999 and 50,000 ions', async () => {
    for (const change of [0, 1, 49999, 50000, 50001, 1000000]) {
        const deposit = 6 * COIN - 50000 - FEE_1IN - change;
        const { live, rpc } = await fullNodeDepositOf(6, ionsToDil8(deposit));
        assert.strictEqual(rpc.signed.length, 1, 'change ' + change + ': nothing was signed: ' + live.text());
        const tx = parseRawTx(rpc.signed[0]);
        const hasChange = change >= 50000;
        assert.strictEqual(tx.outputs.length, hasChange ? 3 : 2, 'change ' + change + ': output count');
        assert.strictEqual(tx.trailing, 0, 'change ' + change + ': the serialised transaction has bytes left over');
        const money = tx.outputs.filter(o => !o.script.startsWith('6a'));
        assert.ok(money.every(o => o.value >= 50000), 'change ' + change + ': an output below the minimum: ' + JSON.stringify(tx.outputs.map(o => o.value)));
        assert.strictEqual(tx.outputs[0].value, deposit);
        assert.strictEqual(tx.outputs[1].value, 50000);
        if (hasChange) assert.strictEqual(tx.outputs[2].value, change);
        // the fee shown is the fee paid: inputs less every output
        const paid = 6 * COIN - tx.outputs.reduce((s, o) => s + o.value, 0);
        assert.strictEqual(paid, FEE_1IN + (hasChange ? 0 : change), 'change ' + change + ': fee paid');
        assert.strictEqual(feeShownIn(live.confirms[0]), paid, 'change ' + change + ': the confirm shows ' + live.confirms[0]);
        assert.ok(live.text().includes('Fee: ' + ionsToDil8(paid)), 'change ' + change + ': the log line does not show the fee paid: ' + live.text());
    }
});

test('T24c Full Node deposit below the minimum output (0.0005) is refused before anything is built, signed or sent; 0.0005 itself is accepted', async () => {
    for (const amount of ['0.0004', '0.00049999', '0.00000001', '0.0001']) {
        const { live, rpc } = await fullNodeDepositOf(6, amount);
        assert.strictEqual(rpc.signed.length, 0, amount + ': signed');
        assert.ok(!rpc.log.includes('sendrawtransaction') && !rpc.log.includes('signrawtransaction'), amount + ': ' + JSON.stringify(rpc.log));
        assert.strictEqual(live.confirms.length, 0, amount + ': asked to confirm');
        assert.ok(/below the network minimum of 0\.0005/.test(live.text()) && /nothing was sent/i.test(live.text()), amount + ': ' + live.text());
        assert.strictEqual(live.lock(), null);
    }
    const ok = await fullNodeDepositOf(6, '0.0005');
    assert.strictEqual(ok.rpc.signed.length, 1, ok.live.text());
    assert.strictEqual(parseRawTx(ok.rpc.signed[0]).outputs[0].value, 50000);
});

test('T24d Full Node deposit with 49 and 50 inputs: the slack left over is change only when it is at least the minimum, and every output is valid', async () => {
    for (const n of [49, 50]) {
        const coins = Array.from({ length: n }, (_, i) => ({ txid: (i + 1).toString(16).padStart(64, 'd'), vout: 0, address: keys[0].address, amount: 1, confirmations: 9 }));
        // deposit so that the n coins are all needed: just under n DIL less the n-input fee and the marker, leaving 'slack' ions over
        const fee = (n * 5400 + 200) * 6;
        for (const slack of [0, 32200, 49999, 50000]) {
            const deposit = n * COIN - 50000 - fee - slack;
            const { live, rpc } = await fullNodeDeposit('dil', 'mainnet', { utxos: coins, amount: ionsToDil8(deposit) });
            assert.strictEqual(rpc.signed.length, 1, n + ' inputs, slack ' + slack + ': ' + live.text());
            const tx = parseRawTx(rpc.signed[0]);
            assert.strictEqual(tx.inputs.length, n);
            const money = tx.outputs.filter(o => !o.script.startsWith('6a'));
            assert.ok(money.every(o => o.value >= 50000), n + ' inputs, slack ' + slack + ': ' + JSON.stringify(tx.outputs.map(o => o.value)));
            assert.strictEqual(tx.outputs.length, slack >= 50000 ? 3 : 2);
            assert.strictEqual(feeShownIn(live.confirms[0]), n * COIN - tx.outputs.reduce((s, o) => s + o.value, 0));
        }
    }
});

// ---- R3-L3: an address that could not be read is not reported as empty --------------------------------
const UNREADABLE = /could not be read just now/i;
test('T25a send: when the addresses could not be listed, the page says so instead of "no single address can make a payment"', async () => {
    const env = buildEnv([[6], [6]]);
    env.connectionManager.getBalance = async () => ({ confirmed: 6 * COIN });
    env.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    env.connectionManager.getUTXOs = async () => { throw new Error('HTTP 429'); };
    const live = makeLive(env, { chain: 'dil', sendAmount: 10 });
    await quiet(() => live.send(FAKE_EVENT));
    const text = textLinesOf(live.els.sendAlert).join(' | ');
    assert.ok(UNREADABLE.test(text) && /wait a minute|try again/i.test(text), text);
    assert.ok(!/no single address can make a payment/i.test(text), 'still claims no address can pay: ' + text);
    assert.strictEqual(env.rec.broadcasts.length, 0);
});

test('T25b deposit: an address that could not be listed is named as such, not as "no coins" or a shortfall', async () => {
    for (const [layout, amount] of [[[[12]], 10], [[[6], [12]], 10]]) {
        const env = buildEnv(layout);
        const orig = env.connectionManager.getUTXOs;
        const failing = keys[layout.length - 1].address;       // the last address cannot be read
        env.connectionManager.getUTXOs = async (a) => { if (a === failing) throw new Error('HTTP 429'); return orig(a); };
        const live = makeLive(env, { chain: 'dil', amount });
        await quiet(() => live.deposit());
        assert.ok(UNREADABLE.test(live.text()) && /nothing was sent/i.test(live.text()), JSON.stringify(layout) + ': ' + live.text());
        assert.ok(!/no utxos available|insufficient|no single address/i.test(live.text()), JSON.stringify(layout) + ': ' + live.text());
        assert.strictEqual(env.rec.broadcasts.length, 0);
    }
    // all readable: the old messages are unchanged
    const env = buildEnv([[6]]);
    const live = makeLive(env, { chain: 'dil', amount: 10 });
    await quiet(() => live.deposit());
    assert.ok(!UNREADABLE.test(live.text()), live.text());
});

// ---- LW-F5 H-1: bridge.html asks the node its network before paying -------------------------------------
// The Node RPC box on bridge.html can hold any host and port, so the DIL / DilV toggle says nothing about the node
// that lists, signs and broadcasts. Same rule as wallet.html (T20a/T20b).
test('T26a bridge.html Full Node deposit: refused when the node\'s chain is not the toggle\'s chain; nothing listed, signed or sent', async () => {
    for (const [chain, nodeChain] of [['dil', 'dilv'], ['dilv', 'mainnet'], ['dil', 'testnet'], ['dil', 'regtest'], ['dilv', 'testnet']]) {
        const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { chain, nodeChain });
        assert.ok(!r.calls.includes('listunspent'), chain + ' toggle on a ' + nodeChain + ' node: coins were listed: ' + r.text);
        assert.ok(!r.calls.includes('signrawtransaction') && !r.calls.includes('sendrawtransaction'), chain + ' on ' + nodeChain + ': signed or sent');
        assert.strictEqual(r.signed.length, 0);
        assert.strictEqual(r.confirms.length, 0, 'the user was asked to confirm');
        assert.ok(/nothing was sent/i.test(r.text), 'no "Nothing was sent": ' + r.text);
        assert.ok(r.text.includes(nodeChain), 'the message does not name what the node reported (' + nodeChain + '): ' + r.text);
    }
});

test('T26b bridge.html Full Node deposit: the right chain goes through, the network is asked before the coins are listed, an unreadable answer refuses', async () => {
    for (const [chain, nodeChain] of [['dil', 'mainnet'], ['dilv', 'dilv']]) {
        const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { chain, nodeChain });
        assert.strictEqual(r.signed.length, 1, chain + ' on ' + nodeChain + ': expected to proceed: ' + r.text);
        assert.ok(r.calls.indexOf('getblockchaininfo') >= 0 && r.calls.indexOf('getblockchaininfo') < r.calls.indexOf('listunspent'), JSON.stringify(r.calls));
    }
    for (const [name, opts] of [['node call fails', { infoError: true }], ['no chain field', { info: { blocks: 5 } }],
        ['empty chain', { info: { chain: '' } }], ['chain not a string', { info: { chain: 7 } }], ['null answer', { info: null }]]) {
        const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', opts);
        assert.ok(!r.calls.includes('listunspent') && !r.calls.includes('sendrawtransaction'), name + ': went on: ' + JSON.stringify(r.calls));
        assert.ok(/nothing was sent/i.test(r.text), name + ': ' + r.text);
    }
});

// ---- LW-F5 M-1: bridge.html follows the same three rules as wallet.html ------------------------------------
test('T26c bridge.html deposit, one 6 DIL coin: change of 0, 49,999 and 50,000 ions (no output under the minimum; the fee shown is the fee paid)', async () => {
    for (const change of [0, 1, 49999, 50000, 50001, 1000000]) {
        const deposit = 6 * COIN - 50000 - FEE_1IN - change;
        const r = await bridgeHtmlDeposit(fullNodeCoin(6), ionsToDil8(deposit));
        assert.strictEqual(r.signed.length, 1, 'change ' + change + ': nothing was signed: ' + r.text);
        const tx = parseRawTx(r.signed[0]);
        const hasChange = change >= 50000;
        assert.strictEqual(tx.outputs.length, hasChange ? 3 : 2, 'change ' + change + ': output count');
        assert.strictEqual(tx.trailing, 0, 'change ' + change + ': bytes left over');
        const money = tx.outputs.filter(o => !o.script.startsWith('6a'));
        assert.ok(money.every(o => o.value >= 50000), 'change ' + change + ': an output below the minimum: ' + JSON.stringify(tx.outputs.map(o => o.value)));
        const paid = 6 * COIN - tx.outputs.reduce((s, o) => s + o.value, 0);
        assert.strictEqual(paid, FEE_1IN + (hasChange ? 0 : change), 'change ' + change + ': fee paid');
        assert.ok(r.confirms[0].includes('Fee: ' + (paid / 1e8).toFixed(4) + ' DIL'), 'change ' + change + ': the confirm does not show the fee paid (' + paid + '): ' + r.confirms[0]);
    }
});

test('T26d bridge.html deposit below the minimum output (0.0005) is refused before the node is asked anything; 0.0005 itself is accepted', async () => {
    for (const amount of ['0.0004', '0.00049999', '0.00000001', '0.0001']) {
        const r = await bridgeHtmlDeposit(fullNodeCoin(6), amount);
        assert.deepStrictEqual(r.calls, [], amount + ': the node was called: ' + JSON.stringify(r.calls));
        assert.ok(/below the network minimum of 0\.0005/.test(r.text) && /nothing was sent/i.test(r.text), amount + ': ' + r.text);
    }
    const ok = await bridgeHtmlDeposit(fullNodeCoin(6), '0.0005');
    assert.strictEqual(ok.signed.length, 1, ok.text);
    assert.strictEqual(parseRawTx(ok.signed[0]).outputs[0].value, 50000);
});

test('T26e bridge.html writes node text as text, never as HTML', async () => {
    const r = await bridgeHtmlDeposit(fullNodeCoin(6), '1', { sendError: new Error(HOSTILE) });
    assertNoMarkupFrom(r.status, '<img', 'a refused broadcast');
    assert.ok(r.text.includes(HOSTILE), 'the node\'s text must still be shown (as text): ' + r.text);
    const r2 = await bridgeHtmlDeposit(fullNodeCoin(6), '1', { info: { chain: HOSTILE } });
    assertNoMarkupFrom(r2.status, '<img', 'the reported network name');
    // the page has no HTML write into the status area at all
    const deposit = extractFunction(bridgeHtml, 'async function executeBridgeDeposit(') + extractFunction(bridgeHtml, 'async function runBridgeDeposit(');
    assert.ok(!/statusDiv\.innerHTML/.test(deposit), 'the bridge.html deposit still writes the status area as HTML');
});

// ---- LW-F5 M-2: Settings Save is a second route to another node; the payment lock covers it ----------------
function runSaveSettings(state) {
    const src = extractFunction(page, 'function saveSettings(');
    const pip = extractFunction(page, 'function paymentInProgress(');
    const fields = { rpcHost: { value: 'other.example' }, rpcPort: { value: '9999' }, rpcUser: { value: 'u' }, rpcPass: { value: 'p' } };
    const document = { getElementById: id => fields[id] };
    const rpcConfig = { host: '127.0.0.1', port: 8332, user: '', pass: '' };
    const stored = [], notes = [], conn = [];
    new Function('document', 'rpcConfig', 'chainPorts', 'activeChain', 'localStorage', 'showNotification', 'connect',
        'let paymentLock = ' + JSON.stringify(state.paymentLock || null) + '; let pendingSend = ' + JSON.stringify(state.pendingSend || null) + ';\n' +
        pip + '\n' + src + '\nsaveSettings();')(
        document, rpcConfig, {}, 'dil', { setItem: (k, v) => stored.push(k) }, (m, t) => notes.push([m, t]), () => conn.push(1));
    return { rpcConfig, stored, notes, connected: conn.length };
}
test('T27 Save settings is refused while a payment is running or a Full Node send waits for Confirm; it works otherwise', () => {
    for (const state of [{ paymentLock: 'send' }, { paymentLock: 'deposit' }, { pendingSend: { address: 'x', amount: 1 } }]) {
        const r = runSaveSettings(state);
        assert.strictEqual(r.rpcConfig.host, '127.0.0.1', JSON.stringify(state) + ': the node was repointed');
        assert.strictEqual(r.rpcConfig.port, 8332);
        assert.strictEqual(r.stored.length, 0, JSON.stringify(state) + ': settings were stored');
        assert.strictEqual(r.connected, 0, JSON.stringify(state) + ': it reconnected');
        assert.ok(r.notes.some(n => n[1] === 'error' && /payment/i.test(n[0])), 'no plain message: ' + JSON.stringify(r.notes));
    }
    const ok = runSaveSettings({});
    assert.strictEqual(ok.rpcConfig.host, 'other.example');
    assert.strictEqual(ok.rpcConfig.port, 9999);
    assert.strictEqual(ok.connected, 1);
});

// ---- LW-F5 M-3 (mitigation): amounts and fee from the API node are checked before anything is signed ------
// In Light mode the signature does not cover input values and the amounts, and the fee rate, are the node's word.
// Two refusals: a coin amount that is not a positive whole number of ions, and a fee (inputs less outputs) above
// max(0.1 coin, 4 x the fee at the consensus minimum rate). A node that under-reports a coin CONSISTENTLY (change is
// computed from the same figure) is not caught here: that needs the input amounts checked against a second source
// (v4.6.1).
const FEE_CEILING = 10000000;
test('T28a light send: a node that reports a coin amount that is not a whole number of ions stops the payment before anything is signed', async () => {
    // an amount on a coin that could be spent, and that is not a positive whole number of ions, stops the payment
    for (const bad of [1199999999.5, NaN, '1200000000', undefined, Infinity, 2 ** 60]) {
        const env = buildEnv([[12]]);
        const orig = env.connectionManager.getUTXOs;
        env.connectionManager.getUTXOs = async (a) => { const r = await orig(a); r.utxos.forEach(u => { u.amount = bad; u.value = bad; }); return r; };
        let err = null;
        try { await runSend(env, 100 * 1000 * 1000); } catch (e) { err = e; }
        assert.ok(err && /cannot read exactly/.test(err.message) && /nothing was sent/i.test(err.message), JSON.stringify(bad) + ': ' + String(err && err.message));
        assert.strictEqual(env.rec.signKeys.length, 0, JSON.stringify(bad) + ': signed');
        assert.strictEqual(env.rec.broadcasts.length, 0, JSON.stringify(bad) + ': broadcast');
    }
    // zero, negative, fractional-and-small and null are below the dust line: never spent, so never the payment's problem (LW-F7 L-6a);
    // with no other coin the payment is simply unfunded, and still nothing is signed or sent
    for (const dust of [0.5, -1, 0, null]) {
        const env = buildEnv([[12]]);
        const orig = env.connectionManager.getUTXOs;
        env.connectionManager.getUTXOs = async (a) => { const r = await orig(a); r.utxos.forEach(u => { u.amount = dust; u.value = dust; }); return r; };
        let err = null;
        try { await runSend(env, 100 * 1000 * 1000); } catch (e) { err = e; }
        assert.ok(err && /insufficient funds/i.test(err.message), JSON.stringify(dust) + ': ' + String(err && err.message));
        assert.strictEqual(env.rec.signKeys.length, 0, JSON.stringify(dust) + ': signed');
        assert.strictEqual(env.rec.broadcasts.length, 0, JSON.stringify(dust) + ': broadcast');
    }
});

test('T28b light send: a node that reports an inflated fee rate cannot make the customer pay it (fee over the cap is refused before signing)', async () => {
    const env = buildEnv([[500]]);
    env.connectionManager.getFeeRate = async () => ({ recommended: 2000000000 });   // 2,000,000 ions per byte
    let err = null;
    try { await quiet(() => env.txBuilder.send(keys[0].address, keys[3].address, 10)); } catch (e) { err = e; }
    assert.ok(err && /far more than a payment needs/.test(err.message) && /nothing was sent/i.test(err.message), String(err && err.message));
    assert.strictEqual(env.rec.signKeys.length, 0, 'signed');
    assert.strictEqual(env.rec.broadcasts.length, 0, 'broadcast');
    assert.strictEqual(env.rec.privateKeyReqs.length, 0, 'the wallet key was touched');
    // ordinary congestion (four times the consensus minimum rate) still goes through
    const ok = buildEnv([[12]]);
    ok.connectionManager.getFeeRate = async () => ({ recommended: 20000 });
    await quiet(() => ok.txBuilder.send(keys[0].address, keys[3].address, 1));
    assert.strictEqual(ok.rec.broadcasts.length, 1);
});

test('T28c assertFeeIsSane: the cap is max(0.1 coin, 4 x the minimum-rate fee) and is not raised by the node-reported fee rate', () => {
    const b = new TransactionBuilder({}, {}, {});
    b.feeRate = 5000000000;           // a node-reported rate: must not move the cap
    const tx = n => ({ inputs: Array.from({ length: n }, () => ({})), outputs: [{ value: 1000000 }, { value: 1000000 }] });
    const out = 2000000;
    assert.doesNotThrow(() => b.assertFeeIsSane(out + FEE_CEILING, tx(1)), 'exactly the ceiling must pass');
    assert.throws(() => b.assertFeeIsSane(out + FEE_CEILING + 1, tx(1)), /far more than a payment needs/);
    // the largest legal payment (188 inputs) at twice the minimum rate is far below the cap
    const ref188 = Math.ceil(b.estimateSize(188, 2) * 5000 / 1000);
    assert.ok(2 * ref188 < FEE_CEILING, 'the ceiling must cover a 188-input payment at twice the minimum rate: ' + ref188);
    assert.doesNotThrow(() => b.assertFeeIsSane(out + 2 * ref188, tx(188)));
    // a negative or unreadable implied fee is refused
    assert.throws(() => b.assertFeeIsSane(out - 1, tx(1)), /cannot be read|far more/);
    assert.throws(() => b.assertFeeIsSane(NaN, tx(1)), /cannot be read/);
    assert.strictEqual(TransactionBuilder.MAX_FEE_CEILING, FEE_CEILING);
});

test('T28d light deposit: a coin amount that is not a whole number of ions stops the deposit before anything is built or signed', async () => {
    for (const bad of [1199999999.5, -1, 0, NaN, '1200000000', null]) {
        const env = buildEnv([[12]]);
        const orig = env.connectionManager.getUTXOs;
        env.connectionManager.getUTXOs = async (a) => { const r = await orig(a); r.utxos.forEach(u => { u.amount = bad; u.value = bad; }); return r; };
        const r = await runDeposit(env, 10);
        assert.strictEqual(env.rec.built, 0, JSON.stringify(bad) + ': a transaction was built: ' + r.joined);
        assert.strictEqual(env.rec.signKeys.length, 0, JSON.stringify(bad) + ': signed');
        assert.strictEqual(env.rec.broadcasts.length, 0, JSON.stringify(bad) + ': broadcast');
        assert.ok(/cannot read exactly/.test(r.joined) && /nothing was sent/i.test(r.joined), JSON.stringify(bad) + ': ' + r.joined);
    }
});

// ---- LW-F5 M-4: node text on the other wallet-page paths is written as text -------------------------------
function recoverPage(mode, opts) {
    opts = opts || {};
    const els = { backupAlert: makeEl(), recoveryMnemonic: makeEl(), recoveryPassphrase: makeEl() };
    els.recoveryMnemonic.value = Array.from({ length: 24 }, () => 'abandon').join(' ');
    els.recoveryPassphrase.value = 'password1';
    const document = { getElementById: id => els[id] || (els[id] = makeEl()), createElement: () => makeEl() };
    const stubs = {
        document,
        connectionManager: { getMode: () => mode, isConnected: () => false },
        localWallet: { importWallet: async () => { throw new Error(HOSTILE); } },
        rpcCall: async () => opts.result || (() => { throw new Error(HOSTILE); })(),
        updateLightWalletUI: () => {}, refreshBalance: async () => {}, refreshReceiveAddress: async () => {}, refreshTransactions: async () => {}
    };
    const srcs = extractFunction(page, 'function setAlertText(') + '\n' + extractFunction(page, 'async function recoverWallet(');
    const api = new Function(...Object.keys(stubs), srcs + '\nreturn recoverWallet;')(...Object.values(stubs));
    return { run: api, els };
}
test('T29a recovery: the node\'s error text is shown as text, not as HTML (full node and light wallet)', async () => {
    for (const mode of ['full', 'light']) {
        const p = recoverPage(mode);
        await p.run();
        assertNoMarkupFrom(p.els.backupAlert, '<img', 'recoverWallet ' + mode);
        assert.ok(textLinesOf(p.els.backupAlert).join(' ').includes(HOSTILE), mode + ': the text must still be shown: ' + textLinesOf(p.els.backupAlert).join(' '));
    }
});
test('T29b recovery: an address the node returns is shown as text, not as HTML', async () => {
    const p = recoverPage('full', { result: { address: HOSTILE } });
    await p.run();
    assertNoMarkupFrom(p.els.backupAlert, '<img', 'recoverWallet result');
    assert.ok(textLinesOf(p.els.backupAlert).join(' ').includes(HOSTILE), textLinesOf(p.els.backupAlert).join(' '));
});
test('T29c the five other places that wrote node text as HTML now write text (address list, recovery phrase export, import, recovery, bridge burn)', () => {
    // no template or concatenation puts e.message / e.reason / errorMsg / result.address into an innerHTML write
    const bad = /innerHTML\s*=[^;\n]*(e\.message|e\.reason|errorMsg|result\.address)/;
    const offenders = page.split('\n').map((l, i) => [i + 1, l]).filter(([, l]) => bad.test(l));
    assert.deepStrictEqual(offenders.map(([n, l]) => n + ': ' + l.trim().slice(0, 100)), [], 'node text is still written as HTML');
    for (const fn of ['async function loadAddressBalances(', 'async function showMnemonic(', 'async function recoverWallet(', 'async function bridgeExecuteBurn(']) {
        const src = extractFunction(page, fn);
        assert.ok(!/\$\{e\.(message|reason)\}/.test(src.split('\n').filter(l => /innerHTML/.test(l)).join('\n')), fn + ' writes an error as HTML');
    }
});

// ---- LW-F5 M-5: the largest payment's broadcast body fits the node's request limit with margin -------------
// The light wallet posts {"rawtx":"<hex>"} to /api/v1/broadcast. The node's request limit is MAX_REQUEST_SIZE
// (src/rpc/server.cpp:1290, headers plus body). 188 inputs sign to 998,019 bytes, which is 1,996,038 hex characters.
// Any proxy in front of the public API has its own limit that this test cannot see (a deployment check).
test('T30 the largest payment\'s broadcast body is under the node\'s 2 MiB request limit with at least 64 KiB to spare', async () => {
    const m = /const size_t MAX_REQUEST_SIZE = (\d+) \* 1024 \* 1024;/.exec(fs.readFileSync(path.join(ROOT, 'src', 'rpc', 'server.cpp'), 'utf8'));
    assert.ok(m, 'MAX_REQUEST_SIZE not found in src/rpc/server.cpp');
    const limit = parseInt(m[1], 10) * 1024 * 1024;
    const env = buildEnv([manyCoins(250).map(() => 1)]);
    env.connectionManager.getFeeRate = async () => ({ recommended: 5000 });
    const max = env.txBuilder.maxSendable((await env.connectionManager.getUTXOs(keys[0].address)).utxos);
    await quiet(() => env.txBuilder.send(keys[0].address, keys[3].address, max / 1e8));
    assert.strictEqual(env.rec.signedTxs[0].inputs.length, CAP, 'not the largest payment');
    const body = JSON.stringify({ rawtx: env.rec.broadcasts[0] });
    const HEADERS = 2048;      // generous allowance for the request line and headers
    assert.ok(Buffer.byteLength(body) + HEADERS + 65536 <= limit, 'broadcast body ' + Buffer.byteLength(body) + ' bytes leaves less than 64 KiB under the ' + limit + '-byte limit');
    // LW-F6: the proxy in front of the public API (nginx default, no client_max_body_size) binds first: 1 MiB, 5% margin.
    assert.ok(Buffer.byteLength(body) <= Math.floor(1048576 * 0.95), 'broadcast body ' + Buffer.byteLength(body) + ' bytes is over 95% of the proxy\'s 1 MiB limit');
});

// ======================================================================================================
// LW-F7: the outside panel's round-1 rulings (L-1 to L-6), PR 12
// ======================================================================================================
const RPC_A = 'http://127.0.0.1:8332';
const RPC_B = 'http://evil.example:9332';

// ---- L-1: the Node RPC address is read once, locked, and the network is asked again -------------------------
test('T32a bridge.html: the Node RPC address is read once; every call of the deposit goes to it even if the box is edited mid-deposit', async () => {
    // the box is edited (to another node) at three points: while the coins are listed, at the confirm, and while signing
    const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { onCall: (m, n, box) => { if (m === 'listunspent' || m === 'signrawtransaction') box.value = RPC_B; },
        onConfirm: null });
    assert.strictEqual(r.signed.length, 1, r.text);
    assert.deepStrictEqual(r.calls, ['getblockchaininfo', 'listunspent', 'getblockchaininfo', 'signrawtransaction', 'getblockchaininfo', 'sendrawtransaction']);
    assert.ok(r.urls.every(u => u === RPC_A), 'a call went to another address: ' + JSON.stringify(r.urls));
});

test('T32a2 bridge.html: editing the box after the start changes nothing; editing it BEFORE the start is the one address used', async () => {
    let boxRef = null;
    const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { duringRun: ({ box }) => { boxRef = box; box.value = RPC_B; } });
    assert.ok(boxRef);
    assert.strictEqual(r.signed.length, 1, r.text);
    assert.ok(r.urls.every(u => u === RPC_A), 'a call went to the edited address: ' + JSON.stringify(r.urls));
    const r2 = await bridgeHtmlDeposit(reviewCoins(), '5.99', { rpcUrl: RPC_B });
    assert.ok(r2.urls.length === 6 && r2.urls.every(u => u === RPC_B), JSON.stringify(r2.urls));
});

test('T32b bridge.html: the box, the chain toggle and the button are locked while a deposit runs, a second click does nothing, and everything is released on every exit', async () => {
    const seen = {};
    let second = null;
    const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { duringRun: ({ fn, box, toggles }) => {
        seen.boxDisabled = box.disabled; seen.toggleLocked = toggles.every(t => t.style.pointerEvents === 'none'); seen.running = fn.running();
        second = fn.run();
    } });
    await second;
    assert.strictEqual(seen.boxDisabled, true, 'the Node RPC box was not disabled while the deposit ran');
    assert.strictEqual(seen.toggleLocked, true, 'the chain toggle was not locked');
    assert.strictEqual(seen.running, true);
    assert.strictEqual(r.calls.length, 6, 'the second click started a second deposit: ' + JSON.stringify(r.calls));
    assert.strictEqual(r.signed.length, 1);
    for (const [name, opts] of [['success', {}], ['wrong node chain', { nodeChain: 'dilv' }], ['unreadable chain', { infoError: true }],
        ['user cancels', { confirmAnswer: false }], ['node throws at signing', { tamper: () => { throw new Error('boom'); } }]]) {
        const x = await bridgeHtmlDeposit(reviewCoins(), '5.99', opts);
        assert.strictEqual(x.running, false, name + ': still marked as running');
        assert.strictEqual(x.box.disabled, false, name + ': the Node RPC box stayed disabled');
        assert.ok(x.toggles.every(t => t.style.pointerEvents === ''), name + ': the chain toggle stayed locked');
        assert.ok(x.validates >= 1, name + ': the button was not re-evaluated');
    }
});

test('T32b2 bridge.html: the page guards the toggle and the button while a deposit runs (selectDepositChain, validateDepositForm)', () => {
    const sel = extractFunction(bridgeHtml, 'function selectDepositChain(');
    const calls = [];
    const doc = { querySelectorAll: () => { calls.push('toggles'); return []; }, getElementById: () => { calls.push('el'); return { style: {}, setAttribute() {}, classList: { remove() {}, add() {} } }; } };
    const run = new Function('document', 'validateDepositForm', 'BRIDGE_LIMITS', 'BRIDGE_CONFIG',
        'let selectedDepositChain = "dil"; let bridgeDepositRunning = true;\n' + sel + '\nselectDepositChain("dilv"); return selectedDepositChain;')(
        doc, () => {}, { dil: {}, dilv: {} }, {});
    assert.strictEqual(run, 'dil', 'the chain toggle moved while a deposit was running');
    assert.deepStrictEqual(calls, [], 'the page was touched');
    const val = extractFunction(bridgeHtml, 'function validateDepositForm(');
    const els = { depositBaseAddr: { value: '0x' + 'ab'.repeat(20) }, depositAmount: { value: '1' }, bridgeBtn: { disabled: true, textContent: '' } };
    const addrFn = extractFunction(bridgeHtml, 'function bridgeValidateBaseAddress(');
    new Function('document', 'selectedDepositChain', 'BRIDGE_LIMITS', 'let bridgeDepositRunning = true;\n' + addrFn + '\n' + val + '\nvalidateDepositForm();')(
        { getElementById: id => els[id] }, 'dil', { dil: { maxPerDeposit: 500, coin: 'DIL', wrapped: 'wDIL' } });
    assert.strictEqual(els.bridgeBtn.disabled, true, 'the button was re-enabled while a deposit was running');
    new Function('document', 'selectedDepositChain', 'BRIDGE_LIMITS', 'let bridgeDepositRunning = false;\n' + addrFn + '\n' + val + '\nvalidateDepositForm();')(
        { getElementById: id => els[id] }, 'dil', { dil: { maxPerDeposit: 500, coin: 'DIL', wrapped: 'wDIL' } });
    assert.strictEqual(els.bridgeBtn.disabled, false, 'the button is never enabled once the deposit ended');
});

test('T32c bridge.html: the node is asked its network again just before signing and just before broadcast; a changed or missing answer refuses with nothing sent', async () => {
    // the answers, in order: 1 the first check, 2 before signing, 3 before broadcast
    const ok = await bridgeHtmlDeposit(reviewCoins(), '5.99');
    assert.strictEqual(ok.calls.filter(m => m === 'getblockchaininfo').length, 3, JSON.stringify(ok.calls));
    const iSign = ok.calls.indexOf('signrawtransaction'), iSend = ok.calls.indexOf('sendrawtransaction');
    assert.strictEqual(ok.calls[iSign - 1], 'getblockchaininfo', 'not asked just before signing');
    assert.strictEqual(ok.calls[iSend - 1], 'getblockchaininfo', 'not asked just before broadcast');
    for (const bad of ['dilv', 'testnet', '']) {
        const before = await bridgeHtmlDeposit(reviewCoins(), '5.99', { nodeAt: (n) => n >= 2 ? bad : 'mainnet' });
        assert.strictEqual(before.signed.length, 0, 'signed after the answer changed to ' + JSON.stringify(bad));
        assert.ok(!before.calls.includes('sendrawtransaction'));
        assert.ok(/nothing was sent/i.test(before.text) && /network changed|could not be confirmed/i.test(before.text), before.text);
        const after = await bridgeHtmlDeposit(reviewCoins(), '5.99', { nodeAt: (n) => n >= 3 ? bad : 'mainnet' });
        assert.strictEqual(after.signed.length, 1);
        assert.ok(!after.calls.includes('sendrawtransaction'), 'broadcast after the answer changed to ' + JSON.stringify(bad));
        assert.ok(/nothing was sent/i.test(after.text), after.text);
    }
    // an error from the node on the second or third question refuses too
    const failAt = (k) => bridgeHtmlDeposit(reviewCoins(), '5.99', { onCall: (m, n) => { if (m === 'getblockchaininfo' && n === k) throw new Error('down'); } });
    const e2 = await failAt(3);   // call #3 overall is the second getblockchaininfo
    assert.ok(!e2.calls.includes('signrawtransaction') && /nothing was sent|error/i.test(e2.text), e2.text);
});

// ---- L-5: what the node signed must pay what was confirmed ----------------------------------------------
function replaceOutputs(hex, newOuts) {
    const b = Buffer.from(hex, 'hex');
    let o = 4;
    const cs = () => { const f = b[o++]; if (f < 253) return f; if (f === 253) { const v = b.readUInt16LE(o); o += 2; return v; } const v = b.readUInt32LE(o); o += 4; return v; };
    for (let n = cs(); n > 0; n--) { o += 36; const sl = cs(); o += sl; o += 4; }
    const parts = [b.subarray(0, o), Buffer.from([newOuts.length])];
    for (const out of newOuts) {
        const v = Buffer.alloc(8); v.writeBigUInt64LE(BigInt(out.value));
        parts.push(v, Buffer.from([out.script.length / 2]), Buffer.from(out.script, 'hex'));
    }
    parts.push(b.subarray(b.length - 4));
    return Buffer.concat(parts).toString('hex');
}
function p2pkhHex(address) { return '76a914' + hashHexOf(address) + '88ac'; }
// what the node could do to the transaction it was handed (each returns the bytes it "signs"; outs = [bridge, marker, change])
const TAMPERS = {
    'pays another address': (hex, outs) => replaceOutputs(hex, [{ value: outs[0].value, script: p2pkhHex(keys[1].address) }, outs[1], outs[2]]),
    'pays less to the bridge': (hex, outs) => replaceOutputs(hex, [{ value: outs[0].value - 1, script: outs[0].script }, outs[1], outs[2]]),
    'pays more to the bridge': (hex, outs) => replaceOutputs(hex, [{ value: outs[0].value + 1, script: outs[0].script }, outs[1], outs[2]]),
    'changes the bridge marker data': (hex, outs) => replaceOutputs(hex, [outs[0], { value: outs[1].value, script: outs[1].script.slice(0, -2) + '00' }, outs[2]]),
    'changes the marker value': (hex, outs) => replaceOutputs(hex, [outs[0], { value: outs[1].value + 1, script: outs[1].script }, outs[2]]),
    'sends the change to a stranger': (hex, outs) => replaceOutputs(hex, [outs[0], outs[1], { value: outs[2].value, script: p2pkhHex(keys[1].address) }]),
    'shrinks the change': (hex, outs) => replaceOutputs(hex, [outs[0], outs[1], { value: outs[2].value - 1, script: outs[2].script }]),
    'drops the change': (hex, outs) => replaceOutputs(hex, [outs[0], outs[1]]),
    'adds an output': (hex, outs) => replaceOutputs(hex, outs.concat([{ value: 60000, script: p2pkhHex(keys[1].address) }])),
    'returns bytes that are not a transaction': () => 'ab'.repeat(100),
    'returns a transaction with bytes left over': (hex) => hex + '00',
    'returns nothing readable': () => 12345
};
const MOVED_FROM = /does not match what you confirmed/i;

test('T33a bridge.html: a node that changes the outputs it signs is refused before broadcast; the untouched transaction goes through', async () => {
    const ok = await bridgeHtmlDeposit(reviewCoins(), '5.99');
    assert.strictEqual(ok.signed.length, 1, ok.text);
    assert.ok(ok.calls.includes('sendrawtransaction'), ok.text);
    for (const [name, tamper] of Object.entries(TAMPERS)) {
        const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { tamper: (hex) => tamper(hex, parseRawTx(hex).outputs) });
        assert.strictEqual(r.signed.length, 1, name + ': not signed');
        assert.ok(!r.calls.includes('sendrawtransaction'), name + ': BROADCAST: ' + r.text);
        assert.ok(MOVED_FROM.test(r.text) && /nothing was sent/i.test(r.text), name + ': ' + r.text);
    }
});

test('T33b wallet.html Full Node deposit: the same refusals, and the untouched transaction goes through (no change case too)', async () => {
    const ok = await fullNodeDeposit('dil', 'mainnet', { utxos: reviewCoins(), amount: '5.99' });
    assert.ok(ok.rpc.log.includes('sendrawtransaction'), ok.live.text());
    for (const [name, tamper] of Object.entries(TAMPERS)) {
        const { live, rpc } = await fullNodeDeposit('dil', 'mainnet', { utxos: reviewCoins(), amount: '5.99', signedHex: (hex) => tamper(hex, parseRawTx(hex).outputs) });
        assert.strictEqual(rpc.signed.length, 1, name + ': not signed');
        assert.ok(!rpc.log.includes('sendrawtransaction'), name + ': BROADCAST: ' + live.text());
        assert.ok(MOVED_FROM.test(live.text()) && /nothing was sent/i.test(live.text()), name + ': ' + live.text());
        assert.strictEqual(live.lock(), null, name + ': the lock was not released');
    }
    // a deposit with no change output: two outputs are what was confirmed, and a third one is refused
    const noChange = 6 * COIN - 50000 - FEE_1IN;
    const two = await fullNodeDeposit('dil', 'mainnet', { utxos: fullNodeCoin(6), amount: ionsToDil8(noChange) });
    assert.ok(two.rpc.log.includes('sendrawtransaction'), two.live.text());
    const three = await fullNodeDeposit('dil', 'mainnet', { utxos: fullNodeCoin(6), amount: ionsToDil8(noChange),
        signedHex: (hex) => replaceOutputs(hex, parseRawTx(hex).outputs.concat([{ value: 60000, script: p2pkhHex(keys[1].address) }])) });
    assert.ok(!three.rpc.log.includes('sendrawtransaction'), three.live.text());
});

test('T33c both pages: change must be one of the selected inputs\' own addresses (the check itself, with an expected change that is NOT one of them)', () => {
    const outs = [{ value: 600000000, scriptHex: p2pkhHex(keys[3].address) }, { value: 50000, scriptHex: '6a18' + '44425247' + 'ab'.repeat(20) },
        { value: 1000000, scriptHex: p2pkhHex(keys[1].address) }];
    const rawFor = (list) => replaceOutputs(parseRawTx0(), list.map(o => ({ value: o.value, script: o.scriptHex })));
    function parseRawTx0() { // any well-formed one-input transaction
        const b = Buffer.alloc(0); return Buffer.concat([Buffer.from('01000000', 'hex'), Buffer.from([1]), Buffer.alloc(32, 7), Buffer.alloc(4), Buffer.from([0]), Buffer.from('ffffffff', 'hex'), Buffer.from([0]), Buffer.alloc(4)]).toString('hex');
    }
    const signed = rawFor(outs);
    const pageFn = new Function('window', extractFunction(page, 'function bridgeSignedOutputsProblem(') + '\nreturn bridgeSignedOutputsProblem;')({ TransactionBuilder });
    const htmlFn = new Function(extractFunction(bridgeHtml, 'function decodeTxOutputs(') + '\n' + extractFunction(bridgeHtml, 'function signedOutputsProblem(') + '\nreturn signedOutputsProblem;')();
    for (const [name, fn] of [['wallet.html', pageFn], ['bridge.html', htmlFn]]) {
        assert.strictEqual(fn(signed, outs, [outs[2].scriptHex]), '', name + ': a correct transaction was refused');
        assert.ok(/own addresses/.test(fn(signed, outs, [p2pkhHex(keys[0].address)])), name + ': change to an address that is not an input\'s was accepted');
        assert.ok(/own addresses/.test(fn(signed, outs, [])), name + ': empty allowed set accepted');
        assert.ok(fn(signed, outs.slice(0, 2), []) !== '', name + ': an extra output was accepted');
        assert.strictEqual(fn(replaceOutputs(parseRawTx0(), outs.slice(0, 2).map(o => ({ value: o.value, script: o.scriptHex }))), outs.slice(0, 2), []), '', name + ': two outputs, no change, was refused');
    }
});

test('T33d the output reader: exact on real signed transactions (light deposit, 1 and 10 inputs), identical on both pages, strict on malformed bytes', async () => {
    const htmlDecode = new Function(extractFunction(bridgeHtml, 'function decodeTxOutputs(') + '\nreturn decodeTxOutputs;')();
    const reads = [];
    for (const layout of [[[12]], [[1, 1, 1, 1, 1, 1, 1, 1, 1, 1]]]) {
        const env = buildEnv(layout);
        const r = await runDeposit(env, layout[0].length === 1 ? 10 : 5);
        assert.strictEqual(env.rec.broadcasts.length, 1, r.joined);
        const signed = env.rec.signedTxs[0];
        const hex = env.txBuilder.serializeTransaction(signed);
        assert.strictEqual(hex, env.rec.broadcasts[0]);
        const want = signed.outputs.map(o => ({ value: o.value, scriptHex: Buffer.from(o.scriptPubKey).toString('hex') }));
        assert.deepStrictEqual(TransactionBuilder.decodeOutputs(hex), want, 'TransactionBuilder.decodeOutputs');
        assert.deepStrictEqual(htmlDecode(hex), want, 'bridge.html decodeTxOutputs');
        reads.push(hex);
    }
    // an ordinary send: the recipient and the change
    const env = buildEnv([[12]]);
    await quiet(() => env.txBuilder.send(keys[0].address, keys[3].address, 1));
    const sendHex = env.txBuilder.serializeTransaction(env.rec.signedTxs[0]);
    assert.strictEqual(TransactionBuilder.decodeOutputs(sendHex)[0].scriptHex, p2pkhHex(keys[3].address));
    const hex = reads[0];
    for (const [name, bad] of [['empty', ''], ['odd length', hex.slice(0, -1)], ['not hex', hex.slice(0, -2) + 'zz'], ['truncated', hex.slice(0, hex.length - 20)],
        ['trailing byte', hex + '00'], ['null', null], ['a number', 5], ['too short', 'abcd']]) {
        assert.throws(() => TransactionBuilder.decodeOutputs(bad), undefined, name + ': TransactionBuilder accepted it');
        assert.throws(() => htmlDecode(bad), undefined, name + ': bridge.html accepted it');
    }
    // an output amount above 2^53 is not read as a number
    const huge = replaceOutputs(hex, [{ value: 1, script: '6a00' }]);
    const b = Buffer.from(huge, 'hex');
    const at = b.length - 4 - 2 - 1 - 8;                 // the amount of the only output
    b.writeBigUInt64LE(2n ** 60n, at);
    assert.throws(() => TransactionBuilder.decodeOutputs(b.toString('hex')), /too large/);
    assert.throws(() => htmlDecode(b.toString('hex')), /too large/);
});

// ---- M-1: what the node signed must spend exactly the coins that were selected --------------------------------
function replaceInputs(hex, newIns) {
    const b = Buffer.from(hex, 'hex');
    let o = 4;
    const cs = () => { const f = b[o++]; if (f < 253) return f; if (f === 253) { const v = b.readUInt16LE(o); o += 2; return v; } const v = b.readUInt32LE(o); o += 4; return v; };
    for (let n = cs(); n > 0; n--) { o += 36; const sl = cs(); o += sl; o += 4; }
    const parts = [b.subarray(0, 4), Buffer.from([newIns.length])];
    for (const i of newIns) {
        const v = Buffer.alloc(4); v.writeUInt32LE(i.vout);
        parts.push(Buffer.from(i.txid, 'hex').reverse(), v, Buffer.from([0]), Buffer.from('ffffffff', 'hex'));
    }
    parts.push(b.subarray(o));
    return Buffer.concat(parts).toString('hex');
}
function twoCoins() {
    return [{ txid: 'a'.repeat(64), vout: 0, address: keys[0].address, amount: 3, confirmations: 9 },
            { txid: 'b'.repeat(64), vout: 2, address: keys[0].address, amount: 3, confirmations: 9 }];
}
const STRANGER = { txid: 'e'.repeat(64), vout: 0 };
// what the node could do to the inputs of the transaction it was handed (outputs untouched)
const INPUT_TAMPERS = {
    'adds an input': (hex, ins) => replaceInputs(hex, ins.concat([STRANGER])),
    'swaps an input for another coin': (hex, ins) => replaceInputs(hex, [ins[0], STRANGER]),
    'keeps the coin but changes its output number': (hex, ins) => replaceInputs(hex, [ins[0], { txid: ins[1].txid, vout: ins[1].vout + 1 }]),
    'drops an input': (hex, ins) => replaceInputs(hex, [ins[0]]),
    'spends one coin twice': (hex, ins) => replaceInputs(hex, [ins[0], ins[0]]),
    'drops every input': (hex) => replaceInputs(hex, [])
};

test('T33e both pages: a node that adds, swaps or drops an input is refused before broadcast; the same coins in another order go through', async () => {
    const ok = await bridgeHtmlDeposit(twoCoins(), '5');
    assert.ok(ok.calls.includes('sendrawtransaction'), ok.text);
    assert.strictEqual(parseRawTx(ok.signed[0]).inputs.length, 2, 'the fixture must spend two coins');
    const okFull = await fullNodeDeposit('dil', 'mainnet', { utxos: twoCoins(), amount: '5' });
    assert.ok(okFull.rpc.log.includes('sendrawtransaction'), okFull.live.text());
    for (const [name, tamper] of Object.entries(INPUT_TAMPERS)) {
        const r = await bridgeHtmlDeposit(twoCoins(), '5', { tamper: (hex) => tamper(hex, parseRawTx(hex).inputs) });
        assert.strictEqual(r.signed.length, 1, 'bridge.html ' + name + ': not signed');
        assert.ok(!r.calls.includes('sendrawtransaction'), 'bridge.html ' + name + ': BROADCAST: ' + r.text);
        assert.ok(MOVED_FROM.test(r.text) && /nothing was sent/i.test(r.text), 'bridge.html ' + name + ': ' + r.text);
        const f = await fullNodeDeposit('dil', 'mainnet', { utxos: twoCoins(), amount: '5', signedHex: (hex) => tamper(hex, parseRawTx(hex).inputs) });
        assert.strictEqual(f.rpc.signed.length, 1, 'wallet.html ' + name + ': not signed');
        assert.ok(!f.rpc.log.includes('sendrawtransaction'), 'wallet.html ' + name + ': BROADCAST: ' + f.live.text());
        assert.ok(MOVED_FROM.test(f.live.text()) && /nothing was sent/i.test(f.live.text()), 'wallet.html ' + name + ': ' + f.live.text());
        assert.strictEqual(f.live.lock(), null, name + ': the lock was not released');
    }
    const reorder = (hex) => replaceInputs(hex, parseRawTx(hex).inputs.slice().reverse());
    const r2 = await bridgeHtmlDeposit(twoCoins(), '5', { tamper: reorder });
    assert.ok(r2.calls.includes('sendrawtransaction'), 'bridge.html refused the same coins in another order: ' + r2.text);
    const f2 = await fullNodeDeposit('dil', 'mainnet', { utxos: twoCoins(), amount: '5', signedHex: reorder });
    assert.ok(f2.rpc.log.includes('sendrawtransaction'), 'wallet.html refused the same coins in another order: ' + f2.live.text());
});

test('T33f the input check itself, on both pages: exact set, in any order; an extra, a missing, a swapped or a repeated coin is a reason', () => {
    const sel = [{ txid: 'a'.repeat(64), vout: 0 }, { txid: 'B'.repeat(64), vout: 2 }];
    const hexOf = (ins) => replaceInputs(replaceOutputs(Buffer.concat([Buffer.from('01000000', 'hex'), Buffer.from([1]), Buffer.alloc(32, 7), Buffer.alloc(4), Buffer.from([0]), Buffer.from('ffffffff', 'hex'), Buffer.from([0]), Buffer.alloc(4)]).toString('hex'),
        [{ value: 1, script: '6a00' }]), ins);
    const pageFn = new Function('window', extractFunction(page, 'function bridgeSignedInputsProblem(') + '\nreturn bridgeSignedInputsProblem;')({ TransactionBuilder });
    const htmlFn = new Function(extractFunction(bridgeHtml, 'function decodeTxInputs(') + '\n' + extractFunction(bridgeHtml, 'function signedInputsProblem(') + '\nreturn signedInputsProblem;')();
    const A = { txid: 'a'.repeat(64), vout: 0 }, B = { txid: 'b'.repeat(64), vout: 2 };
    for (const [name, fn] of [['wallet.html', pageFn], ['bridge.html', htmlFn]]) {
        assert.strictEqual(fn(hexOf([A, B]), sel), '', name + ': the exact set was refused');
        assert.strictEqual(fn(hexOf([B, A]), sel), '', name + ': the exact set in another order was refused');
        for (const [why, ins] of [['extra', [A, B, STRANGER]], ['missing', [A]], ['none', []], ['swapped', [A, STRANGER]], ['other vout', [A, { txid: B.txid, vout: 3 }]], ['repeated', [A, A]]]) {
            assert.ok(fn(hexOf(ins), sel) !== '', name + ': ' + why + ' was accepted');
        }
        assert.ok(fn('ab'.repeat(100), sel) !== '', name + ': bytes that are not a transaction were accepted');
        assert.ok(fn(12345, sel) !== '', name + ': a non-string was accepted');
    }
});

test('T33g the two copies of each reader are identical, and agree on real transactions', () => {
    const tb = fs.readFileSync(path.join(JS, 'transaction-builder.js'), 'utf8');
    const body = (src, header) => { const f = extractFunction(src, header); return f.slice(f.indexOf('{')).split('\n').map(l => l.trim()).filter(Boolean).join('\n'); };
    for (const [tbHeader, htmlHeader] of [['TransactionBuilder.decodeOutputs = function decodeOutputs(', 'function decodeTxOutputs('],
                                          ['TransactionBuilder.decodeInputs = function decodeInputs(', 'function decodeTxInputs(']]) {
        const a = body(tb, tbHeader), b = body(bridgeHtml, htmlHeader);
        assert.ok(a.length > 600, htmlHeader + ': the copy is suspiciously short');
        assert.strictEqual(a, b, htmlHeader + ' differs from ' + tbHeader);
    }
    const htmlIn = new Function(extractFunction(bridgeHtml, 'function decodeTxInputs(') + '\nreturn decodeTxInputs;')();
    const hex = replaceInputs(replaceOutputs(Buffer.concat([Buffer.from('01000000', 'hex'), Buffer.from([1]), Buffer.alloc(32, 7), Buffer.alloc(4), Buffer.from([0]), Buffer.from('ffffffff', 'hex'), Buffer.from([0]), Buffer.alloc(4)]).toString('hex'),
        [{ value: 1, script: '6a00' }]), [{ txid: '0123456789abcdef'.repeat(4), vout: 70000 }, { txid: 'f'.repeat(64), vout: 1 }]);
    const want = [{ txid: '0123456789abcdef'.repeat(4), vout: 70000 }, { txid: 'f'.repeat(64), vout: 1 }];
    assert.deepStrictEqual(TransactionBuilder.decodeInputs(hex), want);
    assert.deepStrictEqual(htmlIn(hex), want);
    for (const bad of ['', 'zz'.repeat(20), hex.slice(0, 30), null, 5]) {
        assert.throws(() => TransactionBuilder.decodeInputs(bad));
        assert.throws(() => htmlIn(bad));
    }
});

// ---- LW-F9 F-1: bridge.html checks the 0x address exactly as wallet.html does -------------------------------------
// bridge.html used to check only "starts with 0x and 42 long"; a non-hex pair became a different byte (parseInt gives NaN,
// stored as 0) and the wrapped coins went to an address nobody holds.
const F1_BAD_NONHEX = ['0x' + 'ab'.repeat(19) + 'aO', '0x' + 'ab'.repeat(19) + 'a ', '0x' + 'ab'.repeat(19) + 'ag', '0x' + 'ab'.repeat(19) + '1g'];
const F1_BAD_LENGTH = ['0x' + 'ab'.repeat(20) + 'a', '0x' + 'ab'.repeat(19) + 'a', '0x', 'ab'.repeat(20), '0X' + 'ab'.repeat(20)];

test('T37a the two copies of bridgeValidateBaseAddress are text-identical', () => {
    const body = (src) => { const f = extractFunction(src, 'function bridgeValidateBaseAddress('); return f.split('\n').map(l => l.trim()).filter(Boolean).join('\n'); };
    const a = body(page), b = body(bridgeHtml);
    assert.ok(a.length > 400, 'the copy is suspiciously short');
    assert.strictEqual(b, a, 'bridge.html bridgeValidateBaseAddress differs from wallet.html');
});

test('T37b bridge.html deposit: a non-hex character or a wrong length is refused before any call to the node; nothing signed or sent', async () => {
    for (const addr of F1_BAD_NONHEX.concat(F1_BAD_LENGTH)) {
        const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { baseAddr: addr });
        assert.strictEqual(r.signed.length, 0, JSON.stringify(addr) + ': signed');
        assert.deepStrictEqual(r.calls, [], JSON.stringify(addr) + ': the node was asked: ' + r.calls.join(','));
        assert.strictEqual(r.confirms.length, 0, JSON.stringify(addr) + ': a confirm box was shown');
        assert.ok(/40 hex/i.test(r.text) && /nothing was sent/i.test(r.text), JSON.stringify(addr) + ': ' + r.text);
    }
});

test('T37c bridge.html deposit: the all-zero address and a bad mixed-case checksum are refused; nothing asked of the node', async () => {
    const z = await bridgeHtmlDeposit(reviewCoins(), '5.99', { baseAddr: '0x' + '0'.repeat(40) });
    assert.deepStrictEqual(z.calls, []); assert.strictEqual(z.signed.length, 0); assert.ok(/zero/i.test(z.text), z.text);
    const c = await bridgeHtmlDeposit(reviewCoins(), '5.99', { baseAddr: EIP55_BAD });
    assert.deepStrictEqual(c.calls, []); assert.strictEqual(c.signed.length, 0); assert.ok(/checksum/i.test(c.text), c.text);
});

test('T37d bridge.html deposit: lower-case, upper-case and correctly checksummed addresses go through, and the OP_RETURN carries exactly those 20 bytes', async () => {
    for (const addr of ['0x' + 'ab'.repeat(20), '0x' + 'AB'.repeat(20), EIP55_OK, EIP55_BAD.toLowerCase()]) {
        const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { baseAddr: addr });
        assert.strictEqual(r.signed.length, 1, addr + ': ' + r.text);
        const tx = parseRawTx(r.signed[0]);
        assert.ok(tx.outputs.some(o => o.script === '6a18' + '44425247' + addr.slice(2).toLowerCase()), addr + ': OP_RETURN payload');
    }
});

// ---- LW-F10: the checksum check fails closed when ethers is not there ------------------------------------------------
test('T37g bridge.html deposit, ethers ABSENT: a mixed-case address is refused (cannot be checked); zero node calls, nothing signed, no confirm', async () => {
    for (const addr of [EIP55_OK, EIP55_BAD]) {
        const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { baseAddr: addr, noEthers: true });
        assert.deepStrictEqual(r.calls, [], addr + ': the node was asked: ' + r.calls.join(','));
        assert.strictEqual(r.signed.length, 0, addr + ': signed');
        assert.strictEqual(r.confirms.length, 0, addr + ': a confirm box was shown');
        assert.ok(/checksum/i.test(r.text) && /reload the page/i.test(r.text), addr + ': ' + r.text);
    }
});

test('T37h bridge.html deposit, ethers ABSENT: an all-lower-case or all-upper-case address is accepted (no checksum to check)', async () => {
    for (const addr of ['0x' + 'ab'.repeat(20), '0x' + 'AB'.repeat(20), EIP55_BAD.toLowerCase()]) {
        const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { baseAddr: addr, noEthers: true });
        assert.strictEqual(r.signed.length, 1, addr + ': ' + r.text);
    }
});

test('T37i bridge.html loads its ethers script (pinned 5.7.2 from jsdelivr), so the checksum can be checked', () => {
    assert.ok(/<script[^>]*src="[^"]*cdn\.jsdelivr\.net\/npm\/ethers@5\.7\.2[^"]*"/.test(bridgeHtml), 'bridge.html has no ethers@5.7.2 script tag');
});

test('T37e bridge.html form: the button stays off for every address the deposit would refuse, and is on for good ones', () => {
    const src = extractFunction(bridgeHtml, 'function validateDepositForm(');
    const helper = extractFunction(bridgeHtml, 'function bridgeValidateBaseAddress(');
    function run(addr) {
        const els = { depositBaseAddr: { value: addr }, depositAmount: { value: '10' }, bridgeBtn: { disabled: false, textContent: '' } };
        const document = { getElementById: id => els[id] };
        new Function('document', 'selectedDepositChain', 'BRIDGE_LIMITS', 'ethers',
            'let bridgeDepositRunning = false;\n' + helper + '\n' + src + '\nvalidateDepositForm();')(
            document, 'dil', { dil: { maxPerDeposit: 500, coin: 'DIL', wrapped: 'wDIL' } }, ETHERS);
        return els.bridgeBtn;
    }
    for (const bad of F1_BAD_NONHEX.concat(F1_BAD_LENGTH, ['0x' + '0'.repeat(40), EIP55_BAD])) assert.strictEqual(run(bad).disabled, true, JSON.stringify(bad) + ' enabled the button');
    for (const good of ['0x' + 'ab'.repeat(20), '0x' + 'AB'.repeat(20), EIP55_OK]) assert.strictEqual(run(good).disabled, false, good + ' left the button off');
});

test('T37f bridge.html hexToBytes throws on a non-hex pair, an odd length or a non-string; exact on good input', () => {
    const h = new Function(extractFunction(bridgeHtml, 'function hexToBytes(') + '\nreturn hexToBytes;')();
    assert.deepStrictEqual(Array.from(h('00ff10Ab')), [0, 255, 16, 171]);
    assert.deepStrictEqual(Array.from(h('')), []);
    for (const bad of ['0g', 'zz', '1 ', 'abc', 'a', '0x12', null, undefined, 12, ['ab']]) assert.throws(() => h(bad), /hexToBytes/, JSON.stringify(bad) + ' was accepted');
});

// ---- M-5: the lock is taken inside the try; an empty captured address is used as it is -------------------------
test('T33h bridge.html: whatever throws while the lock is being taken still releases it; an empty captured address is not replaced by the live box', async () => {
    const r = await bridgeHtmlDeposit(reviewCoins(), '5.99', { toggleError: true });
    assert.ok(r.thrown, 'the stub did not throw');
    assert.strictEqual(r.running, false, 'the running flag stayed set');
    assert.strictEqual(r.box.disabled, false, 'the box stayed locked');
    assert.ok(r.validates >= 1, 'the button was not re-evaluated');
    const fetched = [];
    const nodeRPC = new Function('document', 'fetch', 'AbortController', 'setTimeout', 'clearTimeout',
        extractFunction(bridgeHtml, 'async function nodeRPC(') + '\nreturn nodeRPC;')(
        { getElementById: () => ({ value: ' http://live-box:1 ' }) },
        async (url) => { fetched.push(url); return { json: async () => ({ result: 1 }) }; },
        function () { this.signal = {}; this.abort = () => {}; }, () => 0, () => {});
    await nodeRPC('x', [], 1000, '');
    await nodeRPC('x', [], 1000);
    await nodeRPC('x', [], 1000, 'http://captured:2');
    assert.deepStrictEqual(fetched, ['/', 'http://live-box:1/', 'http://captured:2/']);
});

// ---- M-4: the network check before broadcast is never answered from a stored copy ------------------------------
test('T33i light mode: getBlockchainInfo asks the server every time and tells the browser not to store the answer', async () => {
    const cm = Object.create(ConnectionManager.prototype);
    cm.mode = 'light';
    cm.timeout = 1000;
    cm.lightConfig = { currentNode: { host: 'x.invalid', port: 1, https: false } };
    const seen = [];
    cm.fetchWithTimeout = async (url, options) => { seen.push({ url, cache: options.cache, method: options.method }); return { ok: true, json: async () => ({ chain: 'main', network: 'mainnet', n: seen.length }) }; };
    const one = await cm.getBlockchainInfo();
    const two = await cm.getBlockchainInfo();
    assert.strictEqual(one.n, 1); assert.strictEqual(two.n, 2, 'the second answer was not a new request');
    assert.ok(seen.every(s => s.cache === 'no-store' && s.method === 'GET' && /\/api\/v1\/info$/.test(s.url)), JSON.stringify(seen));
    // the ordinary calls are unchanged
    await cm.restCall('/api/v1/fee');
    assert.strictEqual(seen[2].cache, undefined);
});

// ---- L-2: the light-mode deposit asks the API which network it serves -----------------------------------------
test('T34a light deposit: refused when the API\'s network is not the deposit\'s coin; nothing listed, built, signed or sent', async () => {
    for (const [chain, net] of [['dil', 'dilv'], ['dilv', 'mainnet'], ['dil', 'testnet'], ['dil', 'regtest'], ['dilv', 'testnet'], ['dil', ''], ['dil', 'unknown']]) {
        const env = buildEnv([[12]]);
        env.connectionManager.apiNetwork = net;
        const r = await runDeposit(env, 10, { chain });
        assert.strictEqual(env.rec.utxoCalls, 0, chain + ' on ' + JSON.stringify(net) + ': coins were listed');
        assert.strictEqual(env.rec.built, 0, chain + ' on ' + JSON.stringify(net) + ': built');
        assert.strictEqual(env.rec.signKeys.length, 0);
        assert.strictEqual(env.rec.broadcasts.length, 0);
        assert.ok(/nothing was sent/i.test(r.joined) && /needs "/.test(r.joined), chain + ' on ' + JSON.stringify(net) + ': ' + r.joined);
    }
    for (const info of [{ chain: 'test', network: 'mainnet' }, { network: 'mainnet' }, { chain: 'main' }, { chain: 7, network: 7 }, null, 'main']) {
        const env = buildEnv([[12]], { infoSeq: () => info });
        const r = await runDeposit(env, 10);
        assert.strictEqual(env.rec.utxoCalls, 0, JSON.stringify(info) + ': coins were listed');
        assert.strictEqual(env.rec.broadcasts.length, 0, JSON.stringify(info) + ': broadcast');
        assert.ok(/nothing was sent/i.test(r.joined), JSON.stringify(info) + ': ' + r.joined);
    }
    const down = buildEnv([[12]], { infoSeq: () => { throw new Error('down'); } });
    const rd = await runDeposit(down, 10);
    assert.strictEqual(down.rec.utxoCalls, 0);
    assert.ok(/nothing was sent/i.test(rd.joined), rd.joined);
    // the right network goes through, and is asked before the coins and again before broadcast
    for (const chain of ['dil', 'dilv']) {
        const order = [];
        const env = buildEnv([[12]], { infoSeq: () => { order.push('info@utxo=' + env.rec.utxoCalls + ',broadcasts=' + env.rec.broadcasts.length); return { chain: 'main', network: chain === 'dilv' ? 'dilv' : 'mainnet' }; } });
        const r = await runDeposit(env, 10, { chain });
        assert.strictEqual(env.rec.broadcasts.length, 1, chain + ': ' + r.joined);
        assert.deepStrictEqual(order, ['info@utxo=0,broadcasts=0', 'info@utxo=1,broadcasts=0'], chain + ': ' + JSON.stringify(order));
    }
});

test('T34b light deposit: the network is asked again just before broadcast; an answer that changed refuses after signing, before broadcast', async () => {
    const env = buildEnv([[12]], { infoSeq: (n) => ({ chain: 'main', network: n === 1 ? 'mainnet' : 'dilv' }) });
    const r = await runDeposit(env, 10);
    assert.strictEqual(env.rec.signKeys.length > 0, true, 'it should have got as far as signing: ' + r.joined);
    assert.strictEqual(env.rec.broadcasts.length, 0, 'broadcast although the network changed: ' + r.joined);
    assert.ok(/nothing was sent/i.test(r.joined), r.joined);
});

test('T34c REST /info: "chain" is only main or test (DIL and DilV both say main), so the page reads "network"; the node emits it from its own chain params', () => {
    const src = fs.readFileSync(path.join(ROOT, 'src', 'rpc', 'rest_api.cpp'), 'utf8');
    const info = src.slice(src.indexOf('std::string CRestAPI::HandleInfo('), src.indexOf('std::string CRestAPI::HandleFee('));
    assert.ok(/m_testnet \? "test" : "main"/.test(info), 'the "chain" field is no longer main/test');
    assert.ok(/"\\"network\\":\\""/.test(info) && /g_chainParams->GetNetworkName\(\)/.test(info), 'HandleInfo does not emit the node\'s network name');
    const cp = fs.readFileSync(path.join(ROOT, 'src', 'core', 'chainparams.h'), 'utf8');
    assert.ok(/case MAINNET: return "mainnet";/.test(cp) && /case DILV:\s+return "dilv";/.test(cp), 'GetNetworkName no longer returns mainnet / dilv');
});

// ---- L-3: no value from outside the page is parsed as HTML -----------------------------------------------------
function allText(el) {
    const out = [];
    const walk = (n) => { if (n._text) out.push(n._text); for (const c of (n.children || [])) walk(c); };
    walk(el);
    return out.join(' | ');
}
function anyHtmlWrite(el) {
    const w = [];
    const walk = (n) => { for (const x of (n.htmlWrites || [])) w.push(x); for (const c of (n.children || [])) walk(c); };
    walk(el);
    return w.filter(x => x !== '');
}
function findAll(el, pred, acc) { acc = acc || []; if (pred(el)) acc.push(el); for (const c of (el.children || [])) findAll(c, pred, acc); return acc; }

test('T35a Full Node send confirmation: built from text nodes; the address and the node\'s fee are never parsed as HTML; the buttons work', async () => {
    const env = buildEnv([[12]]);
    env.connectionManager.getMode = () => 'full';
    const live = makeLive(env, { chain: 'dil', connected: true, rpc: async (m) => {
        if (m === 'estimatesendfee') return { fee: 0.0001, total: 1.0001 };
        if (m === 'sendtoaddress') return 'a'.repeat(64);
        throw new Error('unexpected ' + m);
    } });
    live.els.sendAddress.value = HOSTILE + 'xxxxxxxxxxxxxxxxxxxxxxxxxxxx';
    await quiet(() => live.send(FAKE_EVENT));
    assert.ok(live.pending(), 'no pending send after the estimate');
    assert.deepStrictEqual(anyHtmlWrite(live.els.sendAlert), [], 'the confirmation wrote HTML: ' + JSON.stringify(anyHtmlWrite(live.els.sendAlert)));
    const text = allText(live.els.sendAlert);
    assert.ok(text.includes('<img src=x o'), 'the address must still be shown, as text: ' + text);
    assert.ok(text.includes('0.00010000 DIL') && text.includes('1.00010000 DIL') && text.includes('Confirm Transaction'), text);
    const buttons = findAll(live.els.sendAlert, n => typeof n.onclick === 'function');
    assert.strictEqual(buttons.length, 2, 'Confirm and Cancel are not both wired');
    await quiet(async () => { buttons[0].onclick(); await new Promise(r => setTimeout(r, 20)); });
    assert.ok(live.rpcLog.includes('sendtoaddress'), 'Confirm & Send did nothing: ' + JSON.stringify(live.rpcLog));
});

test('T35b Full Node send confirmation: a fee or total that is not a finite number is refused, not shown, and nothing is pending', async () => {
    for (const est of [{ fee: HOSTILE, total: 1 }, { fee: 0.1, total: HOSTILE }, { fee: NaN, total: 1 }, { fee: 1, total: Infinity }, { fee: null, total: 1 }, {}, null]) {
        const env = buildEnv([[12]]);
        env.connectionManager.getMode = () => 'full';
        const live = makeLive(env, { chain: 'dil', connected: true, rpc: async (m) => { if (m === 'estimatesendfee') return est; throw new Error('unexpected ' + m); } });
        await quiet(() => live.send(FAKE_EVENT));
        assert.strictEqual(live.pending(), null, JSON.stringify(est) + ': a send is pending');
        assert.deepStrictEqual(anyHtmlWrite(live.els.sendAlert), [], JSON.stringify(est) + ': HTML written');
        assert.ok(/cannot read/.test(allText(live.els.sendAlert)) && /nothing was sent/i.test(allText(live.els.sendAlert)), JSON.stringify(est) + ': ' + allText(live.els.sendAlert));
        assert.strictEqual(live.lock(), null);
    }
});

// The burn paths, cut from each page and run against a wallet extension that returns hostile text.
async function runBurn(file, fnHeader, names, setup) {
    const src = fs.readFileSync(file, 'utf8');
    const fn = extractFunction(src, fnHeader);
    const els = {};
    const get = id => els[id] || (els[id] = makeEl());
    els[names.amount] = Object.assign(makeEl(), { value: setup.amount });
    els[names.addr] = Object.assign(makeEl(), { value: setup.addr });
    const result = get(names.result);
    const ethers = {
        Contract: class { constructor() {} async decimals() { return 18; } async balanceOf() { return { lt: () => !!setup.insufficient }; }
            async burn() { if (setup.burnError) { const e = new Error(HOSTILE); e.reason = HOSTILE; throw e; } return { hash: HOSTILE, wait: async () => ({ transactionHash: HOSTILE }) }; } },
        utils: { parseUnits: () => 1, formatUnits: () => HOSTILE }
    };
    const stubs = { document: { getElementById: get, createElement: () => makeEl() }, ethers, BRIDGE_CONFIG: { wdilContract: 'x', wdilvContract: 'y', burnAbi: [] },
        alert: () => {}, showNotification: () => {}, console: { error() {}, log() {} } };
    const state = names.state;
    const api = new Function(...Object.keys(stubs), 'let ' + state.signer + ' = {}; let ' + state.connected + ' = "0x1"; let ' + state.chain + ' = "dil";\n' + fn + '\nreturn ' + fnHeader.replace(/^async function /, '').replace(/\($/, '') + ';')(...Object.values(stubs));
    await api();
    return result;
}
const BURN_PAGES = [
    ['wallet.html', WALLET_PATH, 'async function bridgeExecuteBurn(', { amount: 'bridgeWithdrawAmount', addr: 'bridgeWithdrawNativeAddr', result: 'bridgeWithdrawResult',
        state: { signer: 'bridgeSigner', connected: 'bridgeConnectedAddress', chain: 'bridgeWithdrawChain' } }],
    ['bridge.html', path.join(ROOT, 'website', 'bridge.html'), 'async function executeBurn(', { amount: 'withdrawAmount', addr: 'withdrawNativeAddr', result: 'withdrawResult',
        state: { signer: 'signer', connected: 'connectedAddress', chain: 'selectedWithdrawChain' } }]
];
test('T35c burn: the amount and address typed, the balance, the transaction hash, the receipt and the error are written as text on both pages', async () => {
    for (const [name, file, header, names] of BURN_PAGES) {
        for (const [what, setup] of [['success', { amount: '1' + HOSTILE, addr: 'D' + HOSTILE }], ['insufficient', { amount: '1', addr: 'D' + HOSTILE, insufficient: true }],
            ['failure', { amount: '1', addr: 'D' + HOSTILE, burnError: true }]]) {
            const result = await runBurn(file, header, names, setup);
            assert.deepStrictEqual(anyHtmlWrite(result), [], name + ' ' + what + ': HTML written: ' + JSON.stringify(anyHtmlWrite(result)));
            assert.ok(allText(result).includes('<img src=x onerror=alert(1)>boom'), name + ' ' + what + ': the text must still be shown as text: ' + allText(result));
        }
        const ok = await runBurn(file, header, names, { amount: '2.5', addr: 'Dabc' });
        assert.ok(/burn/i.test(allText(ok)) && allText(ok).includes('2.5') && allText(ok).includes('Dabc'), name + ': ' + allText(ok));
    }
});

test('T35d the other places that took outside text into innerHTML now use text nodes (mnemonic words, mining counts, burn, confirm card)', () => {
    const bridgeSrc = fs.readFileSync(path.join(ROOT, 'website', 'bridge.html'), 'utf8');
    const bad = /innerHTML\s*[+]?=[^;\n]*(estimate\.|tx\.hash|receipt\.|formatUnits|\bword\b|nativeAddr|toAddress|\baccepted\b|\bsubmitted\b|e\.reason|e\.message)/;
    for (const [name, src] of [['wallet.html', page], ['bridge.html', bridgeSrc]]) {
        const offenders = src.split('\n').map((l, i) => [i + 1, l]).filter(([, l]) => bad.test(l));
        assert.deepStrictEqual(offenders.map(([n, l]) => name + ':' + n + ': ' + l.trim().slice(0, 90)), [], 'outside text is written as HTML');
    }
    // the multi-line templates are gone too: no innerHTML template literal in the burn and send functions
    for (const [src, fns] of [[page, ['async function bridgeExecuteBurn(', 'function sendConfirmCard(']], [bridgeSrc, ['async function executeBurn(']]]) {
        for (const h of fns) assert.ok(!/innerHTML/.test(extractFunction(src, h).replace(/\/\/.*$/gm, '')), h + ' still writes innerHTML');
    }
});

// ---- L-6(a): only the coins a payment could spend are read -----------------------------------------------------
test('T36 selectUTXOs reads only the coins it could spend: a bad figure on dust or a maturing reward does not stop a payment; one on a spendable coin does', () => {
    const b = new TransactionBuilder({}, {}, {});
    const good = { txid: 'a'.repeat(64), vout: 0, amount: 12 * COIN };
    const junk = [
        { txid: 'b'.repeat(64), vout: 0, amount: 0 }, { txid: 'c'.repeat(64), vout: 0, amount: -1 }, { txid: 'd'.repeat(64), vout: 0, amount: 0.5 },
        { txid: 'e'.repeat(64), vout: 0, amount: null }, { txid: 'f'.repeat(64), vout: 0, amount: '5' },
        { txid: '1'.repeat(64), vout: 0, amount: NaN, mature: false }, { txid: '2'.repeat(64), vout: 0, amount: 'garbage', mature: false },
        { txid: '3'.repeat(64), vout: 0, amount: undefined, mature: false }, null, 'x', 7
    ];
    const pick = b.selectUTXOs([...junk, good], 1 * COIN, 0, false);
    assert.deepStrictEqual(pick.selected.map(u => u.txid), [good.txid]);
    // a maturing reward with a bad figure is counted as maturing, not as unreadable
    assert.throws(() => b.selectUTXOs([...junk], 1 * COIN, 0, false), /Insufficient funds.*3 coins are block rewards still maturing/s);
    // a coin that could be spent and has a figure that is not a positive whole number of ions stops the payment, whatever else is listed
    for (const bad of [1199999999.5, NaN, '1200000000', undefined, Infinity, 2 ** 60]) {
        assert.throws(() => b.selectUTXOs([good, { txid: '9'.repeat(64), vout: 0, amount: bad }], 1 * COIN, 0, false), /cannot read exactly.*Nothing was sent/s, JSON.stringify(bad));
    }
    // the largest amount a set of coins can fund ignores the same junk
    assert.ok(b.maxSendable([good]) > 0);
    assert.strictEqual(b.maxSendable([...junk, good]), b.maxSendable([good]));
    // ...but a spendable coin it cannot read stops the payment, so nothing is offered
    assert.strictEqual(b.maxSendable([good, { txid: '8'.repeat(64), vout: 0, amount: '99999999999999999999' }]), 0);
});

// ---- run --------------------------------------------------------------------------------
(async () => {
    await setupKeys();
    let passed = 0, failed = 0;
    for (const t of tests) {
        try { await t.fn(); passed++; say('  PASS  ' + t.name); }
        catch (e) { failed++; say('  FAIL  ' + t.name + '\n        ' + String(e.message).split('\n').join('\n        ')); }
    }
    say('\n' + passed + ' passed, ' + failed + ' failed');
    process.exit(failed === 0 ? 0 : 1);
})();
