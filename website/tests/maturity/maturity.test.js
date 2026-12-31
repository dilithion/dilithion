#!/usr/bin/env node
// Light-wallet maturity rule, executed where it runs.
//
// The node's /utxos listing carries a per-coin "mature" flag. The browser wallet must
// leave coins with mature === false out of coin selection (website/js/transaction-builder.js,
// selectUTXOs) and out of the bridge deposit pool (website/wallet.html). A missing flag
// (older node) counts as mature.
//
// This test loads the SHIPPED sources, not copies:
//   * selectUTXOs: required straight from website/js/transaction-builder.js.
//   * the bridge filter and bridgeShortfallMessage: cut out of website/wallet.html between
//     fixed markers and evaluated. If a marker is missing the test FAILS (it never skips).
//
// Run:  node website/tests/maturity/maturity.test.js        (no packages needed)
// Make: make check-wallet-maturity-js

'use strict';
const fs = require('fs');
const path = require('path');
const assert = require('assert');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const TB_PATH = path.join(ROOT, 'website', 'js', 'transaction-builder.js');
const WALLET_PATH = path.join(ROOT, 'website', 'wallet.html');

let passed = 0, failed = 0;
function test(name, fn) {
    try { fn(); passed++; console.log('  PASS  ' + name); }
    catch (e) { failed++; console.log('  FAIL  ' + name + '\n        ' + String(e.message).split('\n').join('\n        ')); }
}

// ---- load the real coin selector -------------------------------------------------------
const TransactionBuilder = require(TB_PATH);
const builder = new TransactionBuilder({}, {}, {});   // connection manager, crypto and wallet are unused by selectUTXOs

// ---- cut the real bridge pieces out of the page ----------------------------------------
const page = fs.readFileSync(WALLET_PATH, 'utf8');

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

// Everything from the bridge-address filter up to the sort: the maturity filter lives here.
function extractBridgeFilter(src) {
    const a = mustIndex(src, 'allUtxos = allUtxos.filter(u => u.address !== bridgeAddr);');
    const b = mustIndex(src, 'allUtxos.sort(', a);
    return src.slice(a, b);
}

const shortfallSrc = extractFunction(page, 'function bridgeShortfallMessage(');
const filterSrc = extractBridgeFilter(page);

// The shortfall message closes over MAX_INPUTS, limits, isLightMode in the page.
const bridgeShortfallMessage = new Function('MAX_INPUTS', 'limits', 'isLightMode',
    shortfallSrc + '\nreturn bridgeShortfallMessage;')(50, { coin: 'DIL' }, true);

function runBridgeFilter(coins, bridgeAddr) {
    const fn = new Function('allUtxos', 'bridgeAddr',
        filterSrc + '\nreturn { allUtxos, immatureCount };');
    return fn(coins.map(c => Object.assign({}, c)), bridgeAddr);
}

// ---- fixtures ---------------------------------------------------------------------------
const COIN = 100000000;
const mature = { amount: 5 * COIN, mature: true, id: 'mature' };
const immature = { amount: 50 * COIN, mature: false, id: 'immature' };   // larger, sorts first
const legacy = { amount: 3 * COIN, id: 'legacy' };                       // no field: older node

// ---- selectUTXOs ------------------------------------------------------------------------
test('selectUTXOs: an immature coin is never selected, even when it is the largest', () => {
    const r = builder.selectUTXOs([immature, mature], 1 * COIN, 1000);
    assert.deepStrictEqual(r.selected.map(u => u.id), ['mature']);
});

test('selectUTXOs: a mature coin is selected', () => {
    const r = builder.selectUTXOs([mature], 1 * COIN, 1000);
    assert.strictEqual(r.selected.length, 1);
    assert.strictEqual(r.selected[0].id, 'mature');
});

test('selectUTXOs: a coin with no "mature" field counts as mature (older node)', () => {
    const r = builder.selectUTXOs([legacy], 1 * COIN, 1000);
    assert.deepStrictEqual(r.selected.map(u => u.id), ['legacy']);
});

test('selectUTXOs: mixed list selects only the spendable coins, in size order', () => {
    const r = builder.selectUTXOs([immature, legacy, mature], 7 * COIN, 1000);
    assert.deepStrictEqual(r.selected.map(u => u.id), ['mature', 'legacy']);
});

test('selectUTXOs: only immature coins -> insufficient funds, names the maturing coins', () => {
    assert.throws(() => builder.selectUTXOs([immature], 1 * COIN, 1000),
        e => /Insufficient funds/.test(e.message)
            && /1 coin is a block reward still maturing/.test(e.message));
});

test('selectUTXOs: plural wording for several immature coins', () => {
    const two = [immature, Object.assign({}, immature, { id: 'immature2' })];
    assert.throws(() => builder.selectUTXOs(two, 1 * COIN, 1000),
        e => /2 coins are block rewards still maturing/.test(e.message));
});

test('selectUTXOs: no maturing text when no coin is immature', () => {
    assert.throws(() => builder.selectUTXOs([mature], 100 * COIN, 1000),
        e => /Insufficient funds/.test(e.message) && !/maturing/.test(e.message));
});

// ---- bridge deposit filter (website/wallet.html) ----------------------------------------
test('bridge filter: drops immature coins and counts them', () => {
    const r = runBridgeFilter([immature, mature, legacy], 'bridge');
    assert.deepStrictEqual(r.allUtxos.map(u => u.id).sort(), ['legacy', 'mature']);
    assert.strictEqual(r.immatureCount, 1);
});

test('bridge filter: keeps mature and missing-field coins', () => {
    const r = runBridgeFilter([mature, legacy], 'bridge');
    assert.strictEqual(r.allUtxos.length, 2);
    assert.strictEqual(r.immatureCount, 0);
});

test('bridge filter: a non-boolean "mature" value is not treated as immature', () => {
    const r = runBridgeFilter([Object.assign({}, mature, { mature: 'false' })], 'bridge');
    assert.strictEqual(r.allUtxos.length, 1);
});

test('bridge filter: still removes coins held by the bridge address', () => {
    const r = runBridgeFilter([Object.assign({}, mature, { address: 'bridge' }), mature], 'bridge');
    assert.strictEqual(r.allUtxos.length, 1);
});

test('bridge shortfall message: names maturing coins when some are immature', () => {
    const m = bridgeShortfallMessage(1 * COIN, 5 * COIN, 2);
    assert.ok(/Insufficient funds/.test(m) && /2 coins are block rewards still maturing/.test(m), m);
});

test('bridge shortfall message: no maturing text when none are immature', () => {
    const m = bridgeShortfallMessage(1 * COIN, 5 * COIN, 0);
    assert.ok(/Insufficient funds/.test(m) && !/maturing/.test(m), m);
});

// ---- truncated listing (the node returns at most 1,000 coins and sets "truncated": true) -----
const TRUNC_ADDR = /holds more than 1,000 coins/;
const TRUNC_LIMIT = /can see only the first 1,000/;          // what the browser wallet sees (the node cuts the listing)
const TRUNC_ADVICE = /smaller (deposit )?amount/;
const TRUNC_CONSOLIDATE = /consolidateutxos/;                // node-wallet advice a browser-wallet customer cannot follow: must be gone
const TRUNC_OVERSTATED = /can be used in one transaction/;   // "the first 1,000 can be used" overstated what one transaction takes

test('selectUTXOs: truncated listing + shortfall -> truncation wording, never "maturing"', () => {
    assert.throws(() => builder.selectUTXOs([mature], 100 * COIN, 1000, true),
        e => TRUNC_ADDR.test(e.message) && TRUNC_LIMIT.test(e.message)
            && TRUNC_ADVICE.test(e.message) && !TRUNC_CONSOLIDATE.test(e.message) && !TRUNC_OVERSTATED.test(e.message)
            && /Available from those: 500000000 ions/.test(e.message)
            && !/maturing/.test(e.message));
});

test('selectUTXOs: truncated + shortfall + immature coins -> truncation named first, then maturing', () => {
    assert.throws(() => builder.selectUTXOs([immature, mature], 100 * COIN, 1000, true),
        e => {
            const t = e.message.search(TRUNC_ADDR), m = e.message.search(/maturing/);
            return t >= 0 && m >= 0 && t < m;
        });
});

test('selectUTXOs: NOT truncated + immature coins -> maturing wording, no truncation wording', () => {
    assert.throws(() => builder.selectUTXOs([immature, mature], 100 * COIN, 1000, false),
        e => /1 coin is a block reward still maturing/.test(e.message) && !TRUNC_ADDR.test(e.message));
});

test('selectUTXOs: truncated but enough coins -> selects, no message', () => {
    const r = builder.selectUTXOs([mature], 1 * COIN, 1000, true);
    assert.strictEqual(r.selected.length, 1);
});

test('bridge shortfall message: truncated + shortfall -> truncation wording, never "maturing"', () => {
    const m = bridgeShortfallMessage(1 * COIN, 5 * COIN, 0, true);
    assert.ok(TRUNC_ADDR.test(m) && TRUNC_LIMIT.test(m) && TRUNC_ADVICE.test(m)
        && !TRUNC_CONSOLIDATE.test(m) && !TRUNC_OVERSTATED.test(m) && /at most 50 coins/.test(m) && /1\.0000 DIL/.test(m) && !/maturing/.test(m), m);
});

test('bridge shortfall message: truncated + immature -> truncation first, then maturing', () => {
    const m = bridgeShortfallMessage(1 * COIN, 5 * COIN, 2, true);
    const t = m.search(TRUNC_ADDR), x = m.search(/maturing/);
    assert.ok(t >= 0 && x >= 0 && t < x, m);
});

test('bridge shortfall message: NOT truncated + immature -> maturing wording, no truncation wording', () => {
    const m = bridgeShortfallMessage(1 * COIN, 5 * COIN, 2, false);
    assert.ok(/2 coins are block rewards still maturing/.test(m) && !TRUNC_ADDR.test(m), m);
});

test('bridge shortfall message: truncated but the listed coins cover the deposit -> no truncation wording', () => {
    const m = bridgeShortfallMessage(9 * COIN, 5 * COIN, 0, true);
    assert.ok(!TRUNC_ADDR.test(m) && !/maturing/.test(m), m);
});

// send() must hand the listing's "truncated" flag to the selector.
const asyncChecks = [];
function testAsync(name, fn) {
    asyncChecks.push(fn().then(() => { passed++; console.log('  PASS  ' + name); },
        e => { failed++; console.log('  FAIL  ' + name + '\n        ' + String(e.message).split('\n').join('\n        ')); }));
}
function sendWith(response) {
    const b = new TransactionBuilder({ getUTXOs: async () => response }, {}, {});
    b.updateFeeRate = async () => {};
    return b.send('addr', 'to', 100);
}
testAsync('send(): a truncated listing that falls short reports the truncation first, not maturing rewards', async () => {
    await assert.rejects(sendWith({ utxos: [mature, immature], truncated: true }),
        e => e.message.search(TRUNC_ADDR) >= 0 && e.message.search(TRUNC_ADDR) < e.message.search(/maturing/));
});
testAsync('send(): a listing that is not truncated keeps the maturing wording only', async () => {
    await assert.rejects(sendWith({ utxos: [mature, immature], truncated: false }),
        e => /maturing/.test(e.message) && !TRUNC_ADDR.test(e.message));
});

// Light-wallet dashboard balance must surface immature coinbase rewards and include
// them in Total Balance while keeping Available-for-Send restricted to mature coins.
const refreshBalanceSrc = extractFunction(page, 'async function refreshBalance(');
function runLightRefreshBalance(balancesByAddr) {
    const els = {};
    const makeEl = () => ({ textContent: '', style: {} });
    ['totalBalance', 'matureBalance', 'immatureBalance', 'availableForSend',
        'dashboardUnlockPrompt', 'lockWalletBtn'].forEach(id => { els[id] = makeEl(); });
    const doc = { getElementById: id => els[id] || null };
    const addrs = Object.keys(balancesByAddr).map(address => ({ address }));
    const localWallet = {
        isWalletUnlocked: () => true,
        getAddresses: async () => addrs,
    };
    const connectionManager = {
        getMode: () => 'light',
        getBalance: async addr => balancesByAddr[addr],
    };
    const fn = new Function(
        'chainSwitchGen', 'connected', 'connectionManager', 'localWallet', 'document', 'fitBalanceText',
        refreshBalanceSrc + '\nreturn refreshBalance();'
    );
    return fn(1, true, connectionManager, localWallet, doc, () => {}).then(() => els);
}

testAsync('refreshBalance() light mode: displays immature rewards and includes them in total only', async () => {
    const els = await runLightRefreshBalance({
        DAddr1: { confirmed: 10 * COIN, immature: 98 * COIN, unconfirmed: 2 * COIN },
        DAddr2: { confirmed: 5 * COIN, immature: 98 * COIN, unconfirmed: 0 },
    });
    assert.strictEqual(els.matureBalance.textContent, '15.00000000');
    assert.strictEqual(els.immatureBalance.textContent, '196.00000000');
    assert.strictEqual(els.totalBalance.textContent, '213.00000000');
    assert.strictEqual(els.availableForSend.textContent, '15.00000000');
});

testAsync('refreshBalance() light mode: older API omitting immature defaults to 0.00000000', async () => {
    const els = await runLightRefreshBalance({
        DAddr1: { confirmed: 7 * COIN, unconfirmed: 1 * COIN },
    });
    assert.strictEqual(els.matureBalance.textContent, '7.00000000');
    assert.strictEqual(els.immatureBalance.textContent, '0.00000000');
    assert.strictEqual(els.totalBalance.textContent, '8.00000000');
    assert.strictEqual(els.availableForSend.textContent, '7.00000000');
});

// Hosted HTTPS origin mode resolution (Issue #104).
const effectiveModeSrc = extractFunction(page, 'function getEffectiveWalletMode(');
function runEffectiveMode(servedOrigin, protocol, saved) {
    const storage = { getItem: k => (k === 'dilithionWalletMode' ? saved : null) };
    const win = { location: { protocol } };
    return new Function('servedOrigin', 'window', 'localStorage',
        effectiveModeSrc + '\nreturn getEffectiveWalletMode();')(servedOrigin, win, storage);
}

test('getEffectiveWalletMode(): hosted HTTPS defaults to light mode when unset', () => {
    assert.strictEqual(runEffectiveMode(null, 'https:', null), 'light');
});

test('getEffectiveWalletMode(): node-served loopback and file:// stay full mode by default', () => {
    assert.strictEqual(runEffectiveMode({ host: '127.0.0.1', port: 8332, chain: 'dil' }, 'http:', null), 'full');
    assert.strictEqual(runEffectiveMode(null, 'file:', null), 'full');
});

test('getEffectiveWalletMode(): explicit saved mode is respected', () => {
    assert.strictEqual(runEffectiveMode(null, 'https:', 'full'), 'full');
    assert.strictEqual(runEffectiveMode(null, 'file:', 'light'), 'light');
});

Promise.all(asyncChecks).then(() => {
    console.log('\n===== wallet maturity (JavaScript): ' + passed + ' passed, ' + failed + ' failed =====');
    process.exit(failed === 0 ? 0 : 1);
});
