#!/usr/bin/env python3
# Copyright (c) 2026 The Dilithion Core developers
# Distributed under the MIT software license

"""v4.6.0 lane NETH-2: byte-based send/receive backpressure, full-node arm.

The C++ suite send_buffer_backpressure_tests proves each mechanism on real CNode/CConnman
objects. This test runs real dilithion-node processes and checks the same contract end to end:

B-1  Invalid --maxsendbuffer / --maxreceivebuffer values refuse to start, with the argument
     named on stderr. Each invalid class (zero, non-numeric, empty, above 1048576 KB, more
     than seven digits) is tried against BOTH options.
B-2  IBD under the tightest legal bounds (--maxsendbuffer=1 on the serving seed and
     --maxreceivebuffer=1 on the client, KB): the client still reaches the seed's tip, the
     peers stay connected, and neither log carries the removed BUG #275 count-drop lines
     ("dropped oldest entry"). The arm asserts its own precondition: every transferred
     block (read back from the client's chain over RPC) is larger than the 1 KB bound, and
     the link carried at least those bytes in both directions' counters. The node exposes no
     counter or log line for a pause or resume (the pause flags are internal to CNode), so
     the pause / backlog / resume path is entailed by the sizes (a queue past the bound sets
     the flag in CNode::PushSendMsg / PushProcessMsg) and observed directly by the C++ suite.
B-3  Control: the same IBD under the default bounds also completes (the arm above is not
     passing merely because the chain is small).

Needs real processes and a built dilithion-node. It SKIPS, loudly, without --real-nodes.
Every node gets an explicit --datadir under the test tmpdir, a non-default port pair, and HOME,
APPDATA, USERPROFILE and LOCALAPPDATA under its own datadir. Nodes are started hidden on Windows
and are stopped by PID (never by name).

Run:  python3 p2p_backpressure.py --real-nodes
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

from test_framework.test_framework import DilithionTestFramework

DROP_NEEDLES = ("dropped oldest entry", "queue full (")
TARGET_HEIGHT = 20
TIGHT_BOUND_BYTES = 1 * 1000   # --maxsendbuffer=1 / --maxreceivebuffer=1: KB of 1000 bytes
PORT_BASE = 28600   # clear of 8444 / 8332 / 18444 / 18332 and of the D5 test's 28400 range


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _fresh_address():
    """A valid payout address for the scratch regtest chain (same encoding as regtest_mine_smoke.sh)."""
    def chk(d):
        return hashlib.sha3_256(hashlib.sha3_256(d).digest()).digest()[:4]
    payload = b"\x1e" + os.urandom(20)
    raw = payload + chk(payload)
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return _B58[0] * (len(raw) - len(raw.lstrip(b"\0"))) + out


def _decode(value):
    """An RPC handler returns JSON text; the reply may carry it parsed or as a string."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def _find_binary():
    here = os.path.dirname(os.path.abspath(__file__))
    for rel in ("../../dilithion-node", "../../dilithion-node.exe"):
        cand = os.path.abspath(os.path.join(here, rel))
        if os.path.exists(cand):
            return cand
    return "dilithion-node"


class _RealNode:
    """One dilithion-node process, stdout/stderr to a file (never a pipe: a pipe fills)."""

    def __init__(self, tf, name, index, args):
        self.name = name
        self.datadir = os.path.join(tf.tmpdir, f"node_{name}")
        self.home = os.path.join(tf.tmpdir, f"home_{name}")
        os.makedirs(self.datadir, exist_ok=True)
        os.makedirs(self.home, exist_ok=True)
        self.p2p_port = PORT_BASE + index * 10
        self.rpc_port = PORT_BASE + index * 10 + 1
        self.host = "127.0.0.1"
        self.log_path = os.path.join(self.datadir, "stdout.log")
        self.cmd = [_find_binary(), "--regtest", f"--datadir={self.datadir}", "--no-upnp", "--yes",
                    f"--port={self.p2p_port}", f"--rpcport={self.rpc_port}", *args]
        self.proc = None

    def start(self):
        env = dict(os.environ, HOME=self.home, USERPROFILE=self.home, APPDATA=self.home,
                   LOCALAPPDATA=self.home)
        kwargs = {}
        if sys.platform == "win32":
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0   # SW_HIDE
            kwargs = dict(startupinfo=si, creationflags=subprocess.CREATE_NEW_CONSOLE)
        self.proc = subprocess.Popen(self.cmd, stdout=open(self.log_path, "wb"),
                                     stderr=subprocess.STDOUT, env=env, **kwargs)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.rpc("stop")
            except Exception:
                pass
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    self.proc.kill()

    def rpc(self, method, params=None):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
        with open(os.path.join(self.datadir, ".cookie"), "rb") as f:   # the node's own RPC cookie
            auth = base64.b64encode(f.read().strip()).decode()
        req = urllib.request.Request(f"http://{self.host}:{self.rpc_port}/", body,
                                     {"Content-Type": "application/json", "X-Dilithion-RPC": "1",
                                      "Authorization": "Basic " + auth})
        return json.loads(urllib.request.urlopen(req, timeout=10).read())["result"]

    def height(self):
        try:
            return int(self.rpc("getblockcount"))
        except Exception:
            return -1

    def peers(self):
        try:
            return int(self.rpc("getconnectioncount"))
        except Exception:
            return -1

    def log_text(self):
        with open(self.log_path, "rb") as f:
            return f.read().decode("utf-8", "replace")


class BackpressureTest(DilithionTestFramework):
    def set_test_params(self):
        self.num_nodes = 0
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        if "--real-nodes" not in sys.argv:
            self.skip_test("NETH-2 functional test needs real nodes (--real-nodes)")

    def _wait_height(self, node, target, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if node.height() >= target:
                return True
            if node.proc.poll() is not None:
                return False
            time.sleep(2)
        return False

    def run_test(self):
        nodes = []
        try:
            self._b1(nodes)
            self._b2_b3(nodes)
        finally:
            for n in nodes:
                n.stop()

    def _b1(self, nodes):
        self.log.info("B-1: invalid buffer values refuse to start")
        # Every invalid class against BOTH options (the parser has one branch per option for
        # the stored limit, so a class tried on one option proves nothing about the other).
        classes = ("0", "abc", "", "1048577", "99999999")   # zero, non-numeric, empty, just over
        #                                                      the range, more than seven digits
        args = [f"{opt}={val}" for opt in ("--maxsendbuffer", "--maxreceivebuffer") for val in classes]
        for i, arg in enumerate(args):
            n = _RealNode(self, f"inv{i}", 8 + i, [arg])
            n.start()
            nodes.append(n)
            try:
                rc = n.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                raise AssertionError(f"{arg}: node kept running instead of refusing to start")
            assert rc != 0, f"{arg}: exited with status 0"
            assert "Invalid buffer size" in n.log_text() and arg in n.log_text(), \
                f"{arg}: refusal does not name the argument"

    def _b2_precondition(self, label, relay, client):
        """B-2 must exercise the byte-pause path, not merely finish. The node exposes no pause or
        resume counter or log line, so the precondition is asserted from what it does expose:
        every block the client downloaded (heights 1..TARGET_HEIGHT, by its own getblock "size")
        is larger than the 1 KB bound on both the serving and the receiving side, so each one
        pushes the seed's send queue and the client's receive queue past the bound, and the
        relay-to-client link carried at least the sum of those bytes."""
        sizes = []
        for height in range(1, TARGET_HEIGHT + 1):
            block_hash = str(_decode(client.rpc("getblockhash", {"height": height}))["blockhash"])
            assert len(block_hash) == 64, f"{label}: no block hash at height {height}: {block_hash!r}"
            block = _decode(client.rpc("getblock", {"hash": block_hash}))
            sizes.append(int(block["size"]))
        self.log.info(f"{label}: block sizes (bytes) min={min(sizes)} max={max(sizes)} "
                      f"total={sum(sizes)}; bounds {TIGHT_BOUND_BYTES} B")
        assert min(sizes) > TIGHT_BOUND_BYTES,             f"{label}: block of {min(sizes)} B does not exceed the {TIGHT_BOUND_BYTES} B bound, "             "so the pause path was not exercised for every block"
        sent = sum(int(p["bytes_sent"]) for p in _decode(relay.rpc("getpeerinfo")))
        recv = sum(int(p["bytes_recv"]) for p in _decode(client.rpc("getpeerinfo")))
        assert sent >= sum(sizes), f"{label}: seed sent {sent} B, less than the {sum(sizes)} B of blocks"
        assert recv >= sum(sizes), f"{label}: client received {recv} B, less than the {sum(sizes)} B of blocks"

    def _b2_b3(self, nodes):
        self.log.info("mining the shared chain on a seed")
        seed = _RealNode(self, "seed_mine", 0, ["--relay-only", "--mine", f"--mining-address={_fresh_address()}",
                                                "--connect=127.0.0.1:0"])
        seed.start()
        nodes.append(seed)
        # A lone regtest miner stays in its initial-sync state until it has a peer (the regtest
        # mining smoke does the same): an idle relay-only peer connects to it.
        idle = _RealNode(self, "idle", 3, ["--relay-only", f"--connect={seed.host}:{seed.p2p_port}"])
        idle.start()
        nodes.append(idle)
        assert self._wait_height(seed, TARGET_HEIGHT, 1800), "seed did not mine to the target height"
        idle.stop()
        seed.stop()

        for label, seed_args, client_args in (
                ("B-2 tight bounds", ["--maxsendbuffer=1"], ["--maxreceivebuffer=1"]),
                ("B-3 default bounds", [], [])):
            self.log.info(f"{label}: IBD of {TARGET_HEIGHT} blocks")
            tag = "tight" if seed_args else "default"
            # relay-only restart of the SAME datadir (no datadir is ever copied)
            relay = _RealNode(self, "seed_mine", 0, ["--relay-only", *seed_args])
            client = _RealNode(self, f"client_{tag}", 1 if seed_args else 2,
                               ["--relay-only", f"--connect={relay.host}:{relay.p2p_port}", *client_args])
            relay.log_path = os.path.join(relay.datadir, f"stdout_{tag}.log")
            relay.start()
            nodes.append(relay)
            assert self._wait_height(relay, TARGET_HEIGHT, 600), f"{label}: relay seed did not reload the chain"
            client.start()
            nodes.append(client)
            assert self._wait_height(client, TARGET_HEIGHT, 1200), f"{label}: client did not complete IBD"
            assert client.peers() >= 1, f"{label}: the client lost its only peer"
            assert relay.peers() >= 1, f"{label}: the seed lost its only peer"
            if seed_args:
                self._b2_precondition(label, relay, client)
            for node in (relay, client):
                text = node.log_text()
                for needle in DROP_NEEDLES:
                    assert needle not in text, f"{label}: {node.name} log carries '{needle}'"
            client.stop()
            relay.stop()
            self.log.info(f"{label}: PASS")


if __name__ == "__main__":
    BackpressureTest().main()
