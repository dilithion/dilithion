#!/usr/bin/env python3
# Copyright (c) 2026 The Dilithion Core developers
# Distributed under the MIT software license

"""v4.6.0 lane TXRELAY: real-process mesh arms for per-peer transaction-relay state.

M-0  control      A-B-C line (A dials B, C dials B). A originates a tx; it must reach C's
                  mempool through B (B's mempool is polled, not read once). B and C each log one
                  "Accepted transaction" and at least one request for it; the request count is recorded.
M-1  release      Two phases, one stop mode per run (graceful in one run, hard in a second).
                  Phase 1 (announced set): A dials B and C. A originates a tx, B is removed. A's log
                  must carry "[TX-RELAY] Peer <B id> disconnected, removed N announcement entries
                  and M in-flight request(s)" within the window, which opens after the stop RPC (or
                  the kill) has returned; a release line for C fails the arm; A must keep serving C.
                  Phase 2 (in-flight mark, proved by behaviour): a fresh relay-only node D dials the
                  scripted wire peer P, which announces the tx A holds and never answers the getdata,
                  so D holds an unanswered mark owned by P. P then disconnects (clean close for
                  graceful, reset for hard). D's log must carry the release line for P with an
                  in-flight count of at least 1, and when A then connects to D, D must fetch the SAME
                  tx from A within --m1-fetch-window (at most 30 s, enforced) of P's disconnect. That is
                  far inside TX_REQUEST_TIMEOUT (60 s), so only the release can explain it, not the
                  expiry: the fetch must land at least 5 s before the time P received D's getdata + 60 s.
                  Immediately before the drop P must be connected and drop() must succeed (ERROR if not);
                  D's log is searched only after an offset taken just before the drop, and a release line
                  for P before it fails the arm.
M-2  recovery     (observational) a scripted wire peer P leaves an unanswered request mark on
                  node B for a tx held by real node A, then A connects to B. P STAYS CONNECTED the
                  whole time (asserted as a premise: ERROR if P drops, if it saw more than one
                  connection, or if B prints a release line for P), so the mark is released only by
                  expiry plus A's next rebroadcast: this arm measures recovery by expiry, not by
                  disconnect.
                  Seconds from the scripted inv until B's mempool holds the tx are written as
                  M2_SECONDS=<n>. On base the mark never expires, so the tx must NOT be reached.
M-3  dilv         M-0 and M-1 repeated on dilv-node regtest. The binary kind is a parameter, so
                  the same functions run for both.

Real processes only. SKIPS unless --real-nodes is on the command line. Runs on Windows and
Linux: no root, no tc, no iptables. Nothing here is a unit test; it needs built binaries.

Funding: there is no usable generatetoaddress (RPC_GenerateToAddress throws). A tx needs a
mature coinbase, so a one-time "fund" phase mines a short regtest chain on node A (wallet +
miner) with two idle relay-only peers, then stops all three.
  - Node A runs IN PLACE: its data dir is <scratch-root>/golden/<kind>/A (home and env dirs
    next to it, in golden/<kind>/A-home). The fund phase runs A there, and every later arm that
    needs A starts A on that same directory, one arm at a time. A is never copied; its scratch
    wallet stays where the harness created it.
  - The idle peers B and C (and the M-2 receiving node B) start from a copy of the golden B/C
    chain data (golden/<kind>/{B,C}) with every wallet file excluded. They are relay-only; a
    scratch wallet a node makes for itself on start is its own.
  - No arm re-mines and base/fix binaries run on the same chain. All of it stays in scratch.
  - A is reused, so each arm waits for a spendable balance before it originates, checks that
    its tx is in A's own mempool, and keys every check on the txid it originated (an older
    transaction that A re-announces to a new peer is a different txid and is neutral). Use
    --fund-extra to give the whole run enough mature coinbases.

Safety (enforced in code, not by convention):
  - wallet files are never copied: every copy goes through copy_tree_no_wallet, which applies
    NO_WALLET_IGNORE and then asserts the destination holds no wallet-named entry. Wallet files
    are never deleted or opened by the harness; a stale golden dir is renamed aside, not removed.
  - every node gets HOME, USERPROFILE, APPDATA, LOCALAPPDATA and DILITHION_DATADIR (plus TMP,
    TEMP, TMPDIR) pointing into a per-node dir under <scratch-root>/<run-id>/, and an explicit
    --datadir. DILITHION_DATADIR differs from --datadir on purpose (the node refuses to start
    when they are equal on regtest).
  - ports 29400 and up only, distinct per node and per binary kind; never the default ports.
  - --connect only (a node that dials nobody gets --connect=127.0.0.1:0), so no seed lookups.
  - on Windows nodes start with a hidden console; stdout/stderr go to a log FILE, never a pipe.
  - only Popen objects this harness started are ever signalled (terminate then kill); nothing
    is killed by image name and no other process is touched. Process listings (tasklist on
    Windows) are recorded before and after into the result file.
  - paths are checked: inside the scratch root, no ".dilithion*" component, never C:/tmp.

Run (from the worktree root, plain python, NOT -I):
  python test/functional/p2p_txrelay_disconnect.py --real-nodes --expect fix --label fix
Options are listed in parse_cfg(); each also reads an environment variable TXRELAY_<NAME>.
"""

import argparse
import base64
import fnmatch
import hashlib
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request

from test_framework.test_framework import DilithionTestFramework

IS_WIN = os.name == "nt"
HERE = os.path.dirname(os.path.abspath(__file__))
WORKTREE_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))

DEFAULT_SCRATCH_ROOT = "C:/dev/scratch/txrelay"
MIN_PORT = 29400
FORBIDDEN_PORTS = frozenset({8444, 8332, 18444, 18332})
# Scratch RPC credential. NOT rpc:rpc: that pair is a published default which the node demotes to a
# public-service role (no wallet or stop methods; src/rpc/permissions.cpp IsKnownDefaultCredential).
RPC_USER = "txmesh"
RPC_PASS = "txmesh-scratch-7c41e9b2"
RPC_AUTH = "Basic " + base64.b64encode(("%s:%s" % (RPC_USER, RPC_PASS)).encode("ascii")).decode("ascii")
# Public all-zero-entropy test phrase (scratch wallets only). The node's mnemonic checksum is
# SHA3-256 (src/wallet/mnemonic.cpp ComputeChecksum), not the standard BIP39 SHA-256, so the
# usual 23 x "abandon" + "art" vector is rejected; the last word for zero entropy is wordlist[0x9e].
TEST_MNEMONIC_DEFAULT = " ".join(["abandon"] * 23 + ["because"])

PROTOCOL_VERSION = 70011
NODE_NETWORK = 1
MSG_TX_INV = 1

# kind -> binary names, wire magic (documentation and cross-check only: the scripted peer
# echoes the magic it sees in the node's own header), port offset from --port-base.
KINDS = {
    "dil": {"names": ("dilithion-node.exe", "dilithion-node"), "image": "dilithion-node.exe",
            "magic": 0xD1714102, "port_off": 0, "env_bin": "TXRELAY_DIL_BIN"},
    "dilv": {"names": ("dilv-node.exe", "dilv-node"), "image": "dilv-node.exe",
             "magic": 0xD17FD100, "port_off": 100, "env_bin": "TXRELAY_DILV_BIN"},
}
SLOT = {"A": 0, "B": 1, "C": 2, "D": 3}
P_SLOT = 10
# The scripted peer listens on its OWN loopback address. B rejects an inbound connection from any IP it
# already holds an OUTBOUND connection to (src/net/connman.cpp "already have outbound connection"), so if
# P shared 127.0.0.1 with A, A could never connect to B while B is dialing P.
P_HOST = "127.0.0.2"
DEFAULT_ARMS = {"dil": ["m0", "m1g", "m1h", "m2"], "dilv": ["m0", "m1g", "m1h"]}
ARM_ORDER = ["fund", "m0", "m1g", "m1h", "m2"]

# CTxRelayManager::TX_REQUEST_TIMEOUT: a request mark expires this many seconds after it is made.
TX_REQUEST_TIMEOUT_S = 60
# M-1 phase 2 must fetch the tx from another peer well inside the mark's lifetime, so the expiry cannot explain
# it: the window after P's disconnect is at most this long, and the fetch must land at least M1_MARGIN_S before
# the mark would expire on its own.
M1_FETCH_WINDOW_MAX_S = 30
M1_MARGIN_S = 5
# How often phase 2 looks at D's mempool for the fetch. The wait ends at the window (see wait_until_by), so the
# interval only decides how soon inside the window a fetch is noticed.
M1_FETCH_POLL_S = 0.5

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class HarnessSafetyError(Exception):
    pass


class RpcError(Exception):
    pass


# --------------------------------------------------------------------------------------
# Options
# --------------------------------------------------------------------------------------

def _env(name, default):
    return os.environ.get("TXRELAY_" + name, default)


def parse_cfg(argv):
    """Parse harness options out of argv. Returns (namespace, remaining_argv)."""
    p = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    p.add_argument("--kind", default=_env("KIND", "both"), choices=["dil", "dilv", "both"])
    p.add_argument("--arms", default=_env("ARMS", "auto"),
                   help="auto, or comma list of fund,m0,m1g,m1h,m2")
    p.add_argument("--expect", default=_env("EXPECT", "fix"), choices=["fix", "base"],
                   help="fix: every arm must pass. base: M-1 must be RED (no release, no fetch) and M-2 NOT_REACHED")
    p.add_argument("--label", default=_env("LABEL", ""), help="result file label (default: --expect)")
    p.add_argument("--bin-dir", default=_env("BIN_DIR", ""), help="dir holding the node binaries")
    p.add_argument("--scratch-root", default=_env("SCRATCH_ROOT", DEFAULT_SCRATCH_ROOT),
                   help="all node state lives here; golden/<kind>/A is node A's own data dir "
                        "(run in place, never copied)")
    p.add_argument("--out-dir", default=_env("OUT_DIR", ""), help="result file and node logs go here")
    p.add_argument("--run-id", default=_env("RUN_ID", ""))
    p.add_argument("--port-base", type=int, default=int(_env("PORT_BASE", str(MIN_PORT))))
    p.add_argument("--rebuild-golden", action="store_true", default=_env("REBUILD_GOLDEN", "") == "1",
                   help="mine a new golden chain; the old golden dir (it holds node A's scratch wallet) "
                        "is renamed aside to golden/<kind>.superseded-*, never deleted")
    p.add_argument("--fund-timeout", type=int, default=int(_env("FUND_TIMEOUT", "3600")))
    p.add_argument("--fund-extra", type=int, default=int(_env("FUND_EXTRA", "14")),
                   help="blocks to keep mining after the first coinbase matures. Node A is reused "
                        "by every arm of a kind, so this must cover every send of those arms "
                        "(at most 6 for dil, 5 for dilv, one coinbase each in the worst case)")
    p.add_argument("--m1-window", type=int, default=int(_env("M1_WINDOW", "15")))
    p.add_argument("--m1-fetch-window", type=int, default=int(_env("M1_FETCH_WINDOW", "30")),
                   help="M-1 phase 2: seconds after P's disconnect within which D must have fetched the tx "
                        "from another peer (must stay well under TX_REQUEST_TIMEOUT, 60 s)")
    p.add_argument("--m2-timeout", type=int, default=int(_env("M2_TIMEOUT", "420")))
    p.add_argument("--send-amount", default=_env("SEND_AMOUNT", "0.1"))
    p.add_argument("--p-no-genesis", action="store_true", default=_env("P_NO_GENESIS", "") == "1",
                   help="scripted peer omits the genesis hash from its VERSION (old-client path)")
    ns, rest = p.parse_known_args(argv)
    if not (0 < ns.m1_fetch_window <= M1_FETCH_WINDOW_MAX_S):
        p.error("--m1-fetch-window must be between 1 and %d seconds (the mark lives %d s, and the fetch must land "
                "%d s before it would expire), got %d"
                % (M1_FETCH_WINDOW_MAX_S, TX_REQUEST_TIMEOUT_S, M1_MARGIN_S, ns.m1_fetch_window))
    if not ns.run_id:
        ns.run_id = time.strftime("%Y%m%d-%H%M%S")
    if not ns.label:
        ns.label = ns.expect
    return ns, rest


_CFG = None


def get_cfg():
    global _CFG
    if _CFG is None:
        _CFG = parse_cfg([])[0]
    return _CFG


# --------------------------------------------------------------------------------------
# Safety helpers
# --------------------------------------------------------------------------------------

def _norm(path):
    return os.path.normcase(os.path.realpath(os.path.abspath(path)))


def _has_forbidden_component(path):
    return any(part.lower().startswith(".dilithion") for part in re.split(r"[\\/]+", path))


def _in_forbidden_tmp(path):
    n = _norm(path).replace("\\", "/").lower()
    return n == "c:/tmp" or n.startswith("c:/tmp/")


def assert_safe_path(path, what):
    if _has_forbidden_component(path):
        raise HarnessSafetyError("%s has a .dilithion* component: %s" % (what, path))
    if _in_forbidden_tmp(path):
        raise HarnessSafetyError("%s is under C:/tmp, which this harness never uses: %s" % (what, path))


def assert_in_scratch(path, scratch_root, what="path"):
    assert_safe_path(path, what)
    root = _norm(scratch_root)
    p = _norm(path)
    if os.path.dirname(root) == root:
        raise HarnessSafetyError("scratch root is a filesystem root: %s" % scratch_root)
    if p != root and not p.startswith(root + os.sep):
        raise HarnessSafetyError("%s is outside the scratch root %s: %s" % (what, scratch_root, path))


# Wallet files are never copied by this harness. One list of name patterns (matched case-insensitively
# against a single path component) used by every copy site. "wallets" is a directory name, and
# because copytree skips a matching directory whole, nothing under any "wallets" dir is copied.
WALLET_NAME_GLOBS = ("wallet.dat*", "wallet.json*", "*.wallet", "wallet*.bak", "wallets")


def is_wallet_name(name):
    n = name.lower()
    return any(fnmatch.fnmatchcase(n, g) for g in WALLET_NAME_GLOBS)


def NO_WALLET_IGNORE(directory, names):
    """shutil.copytree ignore callable: skips every wallet-named entry (file or directory)."""
    return set(n for n in names if is_wallet_name(n))


def assert_no_wallet_files(dst):
    """Raise if dst holds a wallet-named entry. Called right after a copy into a destination that did
    not exist before (copytree refuses an existing one), so anything found there came from the copy.
    Nothing is deleted: the harness stops and reports."""
    for dirpath, dirnames, filenames in os.walk(dst):
        for name in dirnames + filenames:
            if is_wallet_name(name):
                raise HarnessSafetyError("wallet-named entry in a copy destination: %s"
                                         % os.path.join(dirpath, name))


def copy_tree_no_wallet(src, dst, scratch_root, extra_ignore=()):
    """The only way this harness copies a directory tree: scratch to scratch, wallet files excluded
    (NO_WALLET_IGNORE), then verified. extra_ignore: further exact names to skip (.cookie, conf)."""
    assert_in_scratch(src, scratch_root, "copy source")
    assert_in_scratch(dst, scratch_root, "copy destination")
    extra = frozenset(extra_ignore)
    shutil.copytree(src, dst, ignore=lambda d, names: NO_WALLET_IGNORE(d, names) | set(n for n in names if n in extra))
    assert_no_wallet_files(dst)


def set_aside(path, scratch_root):
    """Rename a stale scratch dir next to itself instead of deleting it (it can hold the scratch wallet)."""
    assert_in_scratch(path, scratch_root, "set-aside path")
    dest = "%s.superseded-%s-%d" % (path, time.strftime("%Y%m%d-%H%M%S"), os.getpid())
    os.rename(path, dest)
    return dest


def assert_port_allowed(port):
    if port in FORBIDDEN_PORTS or port < MIN_PORT or port > 65535:
        raise HarnessSafetyError("port %d is not allowed (need %d..65535, never a default port)"
                                 % (port, MIN_PORT))


def port_is_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if not IS_WIN:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def wait_until(fn, timeout, interval=1.0):
    """Poll fn() until truthy. Returns (ok, elapsed_seconds). Exceptions count as not yet."""
    t0 = time.time()
    while True:
        try:
            if fn():
                return True, time.time() - t0
        except Exception:
            pass
        if time.time() - t0 >= timeout:
            return False, time.time() - t0
        time.sleep(interval)


def wait_until_by(fn, deadline, interval=0.5):
    """Poll fn() until it is truthy or the absolute time `deadline` (a time.time() value) is reached. Unlike
    wait_until, nothing here can run on past the deadline: no poll starts at or after it, and each sleep is cut to
    what is left of the time, so the only thing that can finish after the deadline is the one poll already
    in progress. Returns (ok, t_done): t_done is when the last poll finished, so the caller can tell a result seen
    inside the window from one seen after it. Exceptions count as not yet."""
    while True:
        if time.time() >= deadline:
            return False, time.time()
        try:
            seen = bool(fn())
        except Exception:
            seen = False
        t_done = time.time()
        if seen:
            return True, t_done
        left = deadline - t_done
        if left <= 0:
            return False, t_done
        time.sleep(min(interval, left))


def wait_port_free(port, timeout=30):
    return wait_until(lambda: port_is_free(port), timeout, 0.5)[0]


def sha256_prefix(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _quiet_run(cmd):
    kw = {}
    if IS_WIN:
        kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                       timeout=60, **kw)
    return r.stdout.decode("utf-8", "replace").strip()


def process_snapshot():
    """Read-only listing of node processes (tasklist on Windows). Never used to signal anything."""
    parts = []
    for kind in ("dil", "dilv"):
        image = KINDS[kind]["image"]
        try:
            if IS_WIN:
                text = _quiet_run(["tasklist", "/FI", "IMAGENAME eq %s" % image])
                parts.append('$ tasklist /FI "IMAGENAME eq %s"\n%s' % (image, text))
            else:
                base = image[:-4]
                text = _quiet_run(["ps", "-eo", "pid,etime,comm"])
                rows = [ln for ln in text.splitlines() if base in ln]
                parts.append("$ ps -eo pid,etime,comm | grep %s\n%s" % (base, "\n".join(rows) or "(none)"))
        except Exception as e:  # listing is informational only
            parts.append("snapshot for %s failed: %r" % (image, e))
    return "\n".join(parts)


# --------------------------------------------------------------------------------------
# Wire helpers for the scripted peer (M-2)
# --------------------------------------------------------------------------------------

def sha3_double_checksum(payload):
    h1 = hashlib.sha3_256(payload).digest()
    h2 = hashlib.sha3_256(h1).digest()
    return h2[:4]


def ser_compact(n):
    if n < 253:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def read_compact(buf, off):
    first = buf[off]
    if first < 253:
        return first, off + 1
    if first == 253:
        return struct.unpack_from("<H", buf, off + 1)[0], off + 3
    if first == 254:
        return struct.unpack_from("<I", buf, off + 1)[0], off + 5
    return struct.unpack_from("<Q", buf, off + 1)[0], off + 9


def parse_version_payload(p):
    """Mirror of SerializeVersionPayload (net.cpp): returns a dict of the fields P needs."""
    o = 0
    ver = struct.unpack_from("<i", p, o)[0]
    o += 4
    o += 8 + 8              # services, timestamp
    o += 26 + 26            # addr_recv, addr_from
    nonce = struct.unpack_from("<Q", p, o)[0]
    o += 8
    ua_len, o = read_compact(p, o)
    o += ua_len
    height = struct.unpack_from("<i", p, o)[0]
    o += 4
    o += 1                  # relay
    genesis = bytes(p[o:o + 32]) if len(p) - o >= 32 else None
    return {"version": ver, "nonce": nonce, "height": height, "genesis": genesis}


class ScriptedPeer:
    """A minimal raw-socket wire peer. It listens, completes the VERSION/VERACK handshake with the
    node that dials it, answers ping, and can send one inv. It never answers getdata, so the
    node keeps an unanswered request mark for the announced tx."""

    def __init__(self, port, fallback_magic, no_genesis=False):
        self.port = port
        self.fallback_magic = fallback_magic
        self.no_genesis = no_genesis
        self.srv = None
        self.conn = None
        self.lock = threading.Lock()
        self.stop_evt = threading.Event()
        self.handshake = threading.Event()
        self.counts = {}
        self.first_seen = {}      # message name -> time.time() when the first one arrived
        self.magic = None
        self.their = {}
        self.connections = 0
        self.live = 0
        self.t_handshake = None
        self._t_start = time.time()

    def start(self):
        assert_port_allowed(self.port)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if not IS_WIN:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((P_HOST, self.port))
        s.listen(4)
        s.settimeout(1.0)
        self.srv = s
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def drop(self, hard=False):
        """Disconnect from the node from this side and stop listening, so the node cannot redial. hard=False
        is a clean close (FIN); hard=True resets the connection (RST). Returns False if nothing was connected."""
        with self.lock:
            c = self.conn
        if c is None:
            return False
        try:
            if hard:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            else:
                c.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.close()
        return True

    def close(self):
        self.stop_evt.set()
        for s in (self.conn, self.srv):
            try:
                if s is not None:
                    s.close()
            except OSError:
                pass

    def _accept_loop(self):
        while not self.stop_evt.is_set():
            try:
                c, _addr = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            c.settimeout(1.0)
            with self.lock:
                self.conn = c
                self.connections += 1
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _recv_exact(self, c, n):
        buf = b""
        while len(buf) < n:
            if self.stop_evt.is_set():
                return None
            try:
                chunk = c.recv(n - len(buf))
            except socket.timeout:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            buf += chunk
        return buf

    def _serve(self, c):
        self.live += 1
        try:
            while not self.stop_evt.is_set():
                hdr = self._recv_exact(c, 24)
                if hdr is None:
                    break
                magic, cmd, size, _csum = struct.unpack("<I12sII", hdr)
                if size > 4000000:
                    break
                payload = self._recv_exact(c, size) if size else b""
                if payload is None:
                    break
                name = cmd.split(b"\0", 1)[0].decode("ascii", "replace")
                if self.magic is None:
                    self.magic = magic
                self.counts[name] = self.counts.get(name, 0) + 1
                self.first_seen.setdefault(name, time.time())
                self._on_message(c, name, payload)
        finally:
            self.live -= 1
            try:
                c.close()
            except OSError:
                pass

    def _on_message(self, c, name, payload):
        if name == "version":
            try:
                self.their = parse_version_payload(payload)
            except Exception:
                self.their = {}
            genesis = None if self.no_genesis else self.their.get("genesis")
            body = struct.pack("<iQq", PROTOCOL_VERSION, NODE_NETWORK, int(time.time()))
            body += b"\0" * 26 + b"\0" * 26
            body += struct.pack("<Q", random.getrandbits(64))
            ua = b"/txrelay-script:0.1/"
            body += ser_compact(len(ua)) + ua
            body += struct.pack("<i", int(self.their.get("height", 0)))
            body += b"\x01"
            if genesis:
                body += genesis
            self.send("version", body, c)
            self.send("verack", b"", c)
        elif name == "verack":
            if not self.handshake.is_set():
                self.t_handshake = time.time() - self._t_start
            self.handshake.set()
        elif name == "ping":
            self.send("pong", payload[:8], c)

    def send(self, cmd, payload=b"", c=None):
        magic = self.magic if self.magic is not None else self.fallback_magic
        hdr = struct.pack("<I12sI", magic, cmd.encode("ascii").ljust(12, b"\0"), len(payload))
        hdr += sha3_double_checksum(payload)
        with self.lock:
            target = c if c is not None else self.conn
            target.sendall(hdr + payload)

    def announce_tx(self, txid_hex):
        """inv with one MSG_TX_INV item. Wire bytes are the reverse of GetHex() (uint256 raw data)."""
        item = struct.pack("<I", MSG_TX_INV) + bytes.fromhex(txid_hex)[::-1]
        self.send("inv", ser_compact(1) + item)


# --------------------------------------------------------------------------------------
# Run context, results
# --------------------------------------------------------------------------------------

class Arm:
    def __init__(self, name, kind):
        self.name = name
        self.kind = kind
        self.verdict = "ERROR"
        self.fields = []
        self.notes = []
        self.flags = {}

    def add(self, key, value):
        self.fields.append((key, str(value)))

    def note(self, text):
        self.notes.append(text)


class Ctx:
    def __init__(self, cfg, log):
        self.cfg = cfg
        self.log = log
        self.scratch_root = os.path.abspath(cfg.scratch_root)
        self.run_dir = os.path.join(self.scratch_root, cfg.run_id)
        self.out_dir = os.path.abspath(cfg.out_dir) if cfg.out_dir else os.path.join(self.run_dir, "out")
        assert_in_scratch(self.run_dir, self.scratch_root, "run dir")
        assert_safe_path(self.out_dir, "out dir")
        self.result_path = os.path.join(self.out_dir, "RESULT_%s.txt" % cfg.label)
        self.nodes = []
        self.arms = []
        self.t_begin = time.time()

    def ports(self, kind, slot):
        base = self.cfg.port_base + KINDS[kind]["port_off"]
        p2p = base + 2 * slot
        return p2p, p2p + 1

    def golden_dir(self, kind):
        return os.path.join(self.scratch_root, "golden", kind)

    def binary(self, kind):
        spec = KINDS[kind]
        explicit = os.environ.get(spec["env_bin"], "")
        if explicit:
            if not os.path.isfile(explicit):
                raise RuntimeError("%s=%s is not a file" % (spec["env_bin"], explicit))
            return os.path.abspath(explicit)
        base = self.cfg.bin_dir or WORKTREE_ROOT
        for name in spec["names"]:
            cand = os.path.join(base, name)
            if os.path.isfile(cand):
                return os.path.abspath(cand)
        raise RuntimeError("no %s binary found in %s (set --bin-dir or %s)"
                           % (kind, base, spec["env_bin"]))

    def write(self, text):
        with open(self.result_path, "a", encoding="utf-8") as f:
            f.write(text.rstrip("\n") + "\n")

    def begin(self, kinds, plan):
        os.makedirs(self.run_dir, exist_ok=True)
        os.makedirs(self.out_dir, exist_ok=True)
        c = self.cfg
        self.write("HARNESS=p2p_txrelay_disconnect.py")
        self.write("START=%s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        self.write("LABEL=%s EXPECT=%s RUN_ID=%s" % (c.label, c.expect, c.run_id))
        self.write("PYTHON=%s PLATFORM=%s" % (sys.version.split()[0], sys.platform))
        self.write("SCRATCH_ROOT=%s" % self.scratch_root)
        self.write("OUT_DIR=%s" % self.out_dir)
        self.write("PORT_BASE=%d (dilv +100)" % c.port_base)
        for kind in kinds:
            path = self.binary(kind)
            st = os.stat(path)
            self.write("BINARY_%s=%s size=%d mtime=%s sha256_16=%s" % (
                kind, path, st.st_size, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                sha256_prefix(path)))
        self.write("PLAN=%s" % json.dumps(plan))
        self.write("--- process listing BEFORE ---")
        self.write(process_snapshot())
        self.write("--- end BEFORE ---")

    def record(self, arm):
        self.arms.append(arm)
        self.write("")
        self.write("==== ARM %s kind=%s label=%s ====" % (arm.name, arm.kind, self.cfg.label))
        self.write("VERDICT=%s" % arm.verdict)
        for k, v in arm.fields:
            self.write("%s=%s" % (k, v))
        for n in arm.notes:
            self.write("NOTE: " + n.replace("\n", "\n      "))

    def stop_all_nodes(self):
        for n in list(self.nodes):
            try:
                n.stop()
            except Exception as e:
                self.log.warning("stop %s: %r" % (n.name, e))
            if n.alive():
                n.terminate_then_kill()
        self.nodes = []

    def finish(self):
        self.write("")
        self.write("--- process listing AFTER ---")
        self.write(process_snapshot())
        self.write("--- end AFTER ---")
        self.write("(any node process present in both listings that this harness did not start is not ours "
                   "and was not touched)")
        self.write("ELAPSED_SECONDS=%.0f" % (time.time() - self.t_begin))


# --------------------------------------------------------------------------------------
# One node process
# --------------------------------------------------------------------------------------

class Node:
    """One node process. inplace=True is for node A (the only node with a wallet): its data dir is
    <scratch-root>/golden/<kind>/<name> and its home/env dirs are golden/<kind>/<name>-home, so the
    original scratch wallet is used where it was created and nothing is copied. Every other node
    gets fresh dirs under <scratch-root>/<run-id>/<arm-dir>/<name>. Logs are always per arm."""

    def __init__(self, ctx, kind, name, slot, arm_dir, relay_only, connect, extra=None, inplace=False):
        self.ctx = ctx
        self.kind = kind
        self.name = name
        self.relay_only = relay_only
        self.inplace = inplace
        self.connect = list(connect) if connect else []
        self.extra = list(extra) if extra else []
        self.p2p, self.rpc_port = ctx.ports(kind, slot)
        if inplace:
            self.data = os.path.join(ctx.golden_dir(kind), name)
            self.home = os.path.join(ctx.golden_dir(kind), name + "-home")
        else:
            self.home = os.path.join(ctx.run_dir, arm_dir, name)
            self.data = os.path.join(self.home, "data")
        self.envdd = os.path.join(self.home, "envdd")
        self.log_path = os.path.join(ctx.out_dir, "logs", arm_dir, name + ".log")
        self.log_base = 0  # log bytes written before this process started: never read as this node's
        self.proc = None
        self.logf = None
        self.stop_mode = ""
        self.cmd = []

    def addr(self):
        return "127.0.0.1:%d" % self.p2p

    # -- preparation -------------------------------------------------------------------
    def prepare(self, src_data=None):
        """Create the node dirs. src_data: golden chain data to copy into a fresh data dir, wallet files
        excluded. An in-place node (A) is never copied into or from: its data dir is used as it is."""
        root = self.ctx.scratch_root
        for p in (self.home, self.data, self.envdd):
            assert_in_scratch(p, root, "node dir")
        os.makedirs(self.envdd, exist_ok=True)
        for sub in ("AppData/Roaming", "AppData/Local", "tmp"):
            os.makedirs(os.path.join(self.home, *sub.split("/")), exist_ok=True)
        if self.inplace:
            if src_data:
                raise HarnessSafetyError("node %s runs in place; its data dir is never a copy target" % self.name)
            os.makedirs(self.data, exist_ok=True)
        elif src_data:
            copy_tree_no_wallet(src_data, self.data, root, (".cookie",))
        else:
            os.makedirs(self.data, exist_ok=True)
        for conf in ("dilithion.conf", "dilv.conf"):
            with open(os.path.join(self.data, conf), "w", encoding="utf-8") as f:
                f.write("rpcuser=%s\nrpcpassword=%s\n" % (RPC_USER, RPC_PASS))

    def build_env(self):
        root = self.ctx.scratch_root
        home = self.home
        appdata = os.path.join(home, "AppData", "Roaming")
        local = os.path.join(home, "AppData", "Local")
        tmp = os.path.join(home, "tmp")
        env = dict(os.environ)
        env.update({
            "HOME": home, "USERPROFILE": home, "APPDATA": appdata, "LOCALAPPDATA": local,
            "DILITHION_DATADIR": self.envdd, "TMP": tmp, "TEMP": tmp, "TMPDIR": tmp,
            "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
            "XDG_CONFIG_HOME": os.path.join(home, ".config"),
        })
        if IS_WIN:
            drive, rest = os.path.splitdrive(home)
            env["HOMEDRIVE"] = drive
            env["HOMEPATH"] = rest
        for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "DILITHION_DATADIR"):
            assert_in_scratch(env[key], root, "env " + key)
        if _norm(env["DILITHION_DATADIR"]) == _norm(self.data):
            raise HarnessSafetyError("DILITHION_DATADIR must differ from --datadir")
        return env

    def build_cmd(self):
        exe = self.ctx.binary(self.kind)
        cmd = [exe, "--regtest", "--datadir=%s" % self.data, "--no-upnp", "--yes",
               "--port=%d" % self.p2p, "--rpcport=%d" % self.rpc_port,
               "-v", "--persistmempool=0", "--max-connections-per-ip=8"]
        if self.relay_only:
            cmd.append("--relay-only")
        for c in (self.connect or ["127.0.0.1:0"]):
            cmd.append("--connect=%s" % c)
        cmd += self.extra
        return cmd

    def cmd_redacted(self):
        return " ".join("--restore-mnemonic=<redacted>" if a.startswith("--restore-mnemonic=") else a
                        for a in self.cmd)

    # -- process control -----------------------------------------------------------------
    def start(self):
        if self.inplace and any(n.inplace and n.data == self.data and n.alive() for n in self.ctx.nodes):
            raise HarnessSafetyError("%s data dir %s is already in use by a running node (one arm at a time)"
                                     % (self.name, self.data))
        for port in (self.p2p, self.rpc_port):
            assert_port_allowed(port)
            if not wait_port_free(port, 20):
                raise RuntimeError("port %d is already in use; refusing to start %s" % (port, self.name))
        env = self.build_env()
        self.cmd = self.build_cmd()
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        assert_safe_path(self.log_path, "log path")
        self.log_base = os.path.getsize(self.log_path) if os.path.isfile(self.log_path) else 0
        self.logf = open(self.log_path, "ab")
        self.logf.write(("# CMD: %s\n" % self.cmd_redacted()).encode("utf-8"))
        self.logf.flush()
        kw = {}
        if IS_WIN:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = subprocess.SW_HIDE
            kw = {"creationflags": subprocess.CREATE_NEW_CONSOLE, "startupinfo": si}
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.DEVNULL, stdout=self.logf,
                                     stderr=subprocess.STDOUT, env=env, cwd=self.home, **kw)
        self.ctx.nodes.append(self)

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def _close_log(self):
        if self.logf is not None:
            try:
                self.logf.close()
            except OSError:
                pass
            self.logf = None

    def request_stop(self):
        """Ask for a graceful shutdown (authenticated stop RPC) without waiting for the exit."""
        if self.alive() and not self.stop_mode:
            self.stop_mode = "graceful"
            try:
                self.rpc("stop", {"confirm": True}, timeout=10)
            except Exception:
                pass

    def stop(self, timeout=60):
        """Graceful: stop RPC, wait, and only then terminate/kill our own Popen."""
        if self.proc is None:
            return
        if self.alive():
            self.request_stop()
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.terminate_then_kill()
        self._close_log()

    def kill_hard(self):
        """Hard kill of the Popen this harness started (no shutdown path runs)."""
        self.stop_mode = "hard"
        if self.alive():
            self.proc.kill()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
        self._close_log()

    def terminate_then_kill(self):
        if self.alive():
            self.proc.terminate()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass
        self._close_log()

    # -- RPC -----------------------------------------------------------------------------
    def rpc(self, method, params=None, timeout=20):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                           "params": [] if params is None else params}).encode("utf-8")
        req = urllib.request.Request(
            "http://127.0.0.1:%d/" % self.rpc_port, body,
            {"Content-Type": "application/json", "X-Dilithion-RPC": "1", "Authorization": RPC_AUTH})
        try:
            raw = _NO_PROXY.open(req, timeout=timeout).read()
        except urllib.error.HTTPError as e:
            raw = e.read()
        try:
            resp = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            raise RpcError("%s: non-JSON reply %r" % (method, raw[:200]))
        if isinstance(resp, dict) and resp.get("error"):
            raise RpcError("%s: %s" % (method, resp["error"]))
        result = resp.get("result") if isinstance(resp, dict) else resp
        if isinstance(result, str) and result[:1] in ("{", "["):
            try:
                return json.loads(result)
            except ValueError:
                pass
        return result

    def wait_rpc(self, timeout=120):
        t0 = time.time()
        while time.time() - t0 < timeout:
            if not self.alive():
                raise RuntimeError("%s exited before RPC came up (code %s); log tail:\n%s"
                                   % (self.name, self.proc.poll(), self.log_tail()))
            try:
                self.rpc("getblockcount", timeout=5)
                return
            except Exception:
                time.sleep(1.0)
        raise RuntimeError("%s RPC not ready after %ds; log tail:\n%s" % (self.name, timeout, self.log_tail()))

    def height(self):
        try:
            return int(self.rpc("getblockcount", timeout=10))
        except Exception:
            return -1

    def balance(self):
        try:
            res = self.rpc("getbalance", timeout=10)
            val = res.get("balance") if isinstance(res, dict) else res
            return float(str(val).strip('"'))
        except Exception:
            return -1.0

    def mempool(self):
        try:
            res = self.rpc("getrawmempool", timeout=10)
            return set(res) if isinstance(res, list) else set()
        except Exception:
            return set()

    def peers(self):
        try:
            res = self.rpc("getpeerinfo", timeout=10)
            return [p for p in res if isinstance(p, dict)] if isinstance(res, list) else []
        except Exception:
            return []

    def ready_peer_count(self):
        return sum(1 for p in self.peers() if int(p.get("version", 0) or 0) > 0)

    def log_bytes(self):
        """This process's log only (lines from an earlier run appended to the same file are skipped), as bytes.
        len() of this is an exact offset: a later read of the same log starts at that offset with the next byte."""
        try:
            with open(self.log_path, "rb") as f:
                f.seek(self.log_base)
                return f.read()
        except OSError:
            return b""

    def log_text(self):
        return self.log_bytes().decode("utf-8", "replace")

    def log_tail(self, n=25):
        return "\n".join(self.log_text().splitlines()[-n:])


# --------------------------------------------------------------------------------------
# Shared arm helpers
# --------------------------------------------------------------------------------------

def wait_spendable(node, amount, timeout=60):
    """Node A is reused by every arm of a kind, so its wallet may hold fewer coins than the golden
    snapshot had. Wait until it reports a spendable balance for `amount`, else stop the arm as an
    ERROR (a fixture problem), never as a FAIL of the behaviour under test."""
    ok, _dt = wait_until(lambda: node.balance() >= float(amount), timeout, 1.0)
    if not ok:
        raise RuntimeError("node %s has no spendable balance for %s (getbalance=%s); earlier arms spent the "
                           "funded coins: use a larger --fund-extra and --rebuild-golden"
                           % (node.name, amount, node.balance()))


def send_tx(node, address, amount, attempts=4):
    """Originate a tx on a funded scratch wallet: sendtoaddress. The wallet announces it to peers
    (CWallet::SendTransaction -> AnnounceTransactionToPeers). Retries cover coin-selection races.
    Waits for a spendable balance first, and confirms the new txid is in the wallet node's own mempool
    (otherwise the arm is a fixture ERROR). The returned txid is the only one an arm keys on."""
    wait_spendable(node, amount)
    last = ""
    for _ in range(attempts):
        try:
            res = node.rpc("sendtoaddress", [address, float(amount)], timeout=60)
            txid = res.get("txid") if isinstance(res, dict) else res
            if isinstance(txid, str) and re.fullmatch(r"[0-9a-f]{64}", txid):
                if not wait_until(lambda: txid in node.mempool(), 15, 1.0)[0]:
                    raise RuntimeError("premise broken: %s is not in %s's own mempool after sendtoaddress"
                                       % (txid, node.name))
                return txid
            last = "unexpected result %r" % (res,)
        except RpcError as e:
            last = str(e)
        time.sleep(3)
    raise RuntimeError("sendtoaddress failed on %s: %s" % (node.name, last))


def peer_id_for(node, port):
    """Peer id (as the node's logs print it) of the outbound peer listening on `port`.
    getpeerinfo prints addr as "ip:port (services=..., time=...)"; the startup log line
    "Initiated connection to 127.0.0.1:<port> (peer_id=N" is the fallback."""
    for p in node.peers():
        m = re.match(r"^\S+:(\d+)\b", str(p.get("addr", "")))
        if m and int(m.group(1)) == port and not p.get("inbound", False):
            return int(p["id"])
    m = re.search(r"Initiated connection to 127\.0\.0\.1:%d \(peer_id=(\d+)" % port, node.log_text())
    return int(m.group(1)) if m else None


def connected_peer_id(node, port):
    """Like peer_id_for, but from getpeerinfo ONLY: the id of the outbound peer listening on `port` that the node
    lists as connected right now, else None. No log fallback, because the log still names a peer after it left."""
    for p in node.peers():
        m = re.match(r"^\S+:(\d+)\b", str(p.get("addr", "")))
        if m and int(m.group(1)) == port and not p.get("inbound", False):
            return int(p["id"])
    return None


def fmt_peers(node):
    return ",".join("%s:%s:%s" % (p.get("id"), p.get("addr"), "in" if p.get("inbound") else "out")
                    for p in node.peers()) or "(none)"


def ensure_golden(ctx, kind, arm=None):
    """One-time fund phase: mine a short regtest chain on A (wallet+miner) with idle peers B and C.
    A runs IN PLACE in <scratch-root>/golden/<kind>/A (home/env in A-home): its scratch wallet is created
    there and never copied; every later arm starts A on that same directory. Only B's and C's chain data
    are copied to golden/<kind>/{B,C}, with all wallet files excluded. A stale or superseded golden dir
    is renamed aside (it can hold the scratch wallet), never deleted."""
    gdir = ctx.golden_dir(kind)
    marker = os.path.join(gdir, "READY.txt")
    if (os.path.isfile(marker) and not ctx.cfg.rebuild_golden
            and all(os.path.isdir(os.path.join(gdir, n)) for n in "ABC")):
        info = open(marker, encoding="utf-8").read().strip()
        ctx.log.info("golden[%s] reused: %s" % (kind, info.replace("\n", " ")))
        if arm is not None:
            arm.add("GOLDEN", "reused " + info.replace("\n", " "))
        return
    assert_in_scratch(gdir, ctx.scratch_root, "golden dir")
    if os.path.exists(gdir):
        ctx.log.info("golden[%s] set aside as %s" % (kind, set_aside(gdir, ctx.scratch_root)))
    armdir = "fund-" + kind
    a_extra = ["--mine", "--threads=1"]  # regtest difficulty is trivial; one thread keeps a shared host quiet
    if kind == "dil":
        a_extra.append("--restore-mnemonic=%s" % os.environ.get("TXRELAY_TEST_MNEMONIC", TEST_MNEMONIC_DEFAULT))
    A = Node(ctx, kind, "A", SLOT["A"], armdir, False, [], a_extra, inplace=True)
    B = Node(ctx, kind, "B", SLOT["B"], armdir, True, [A.addr()])
    C = Node(ctx, kind, "C", SLOT["C"], armdir, True, [A.addr()])
    nodes = [A, B, C]
    for n in nodes:
        n.prepare()
    A.start()
    A.wait_rpc()
    B.start()
    C.start()
    B.wait_rpc()
    C.wait_rpc()
    t0 = time.time()
    h0 = None
    last_note = 0.0
    while True:
        if time.time() - t0 > ctx.cfg.fund_timeout:
            raise RuntimeError("fund phase timed out after %ds at height %d" % (ctx.cfg.fund_timeout, A.height()))
        for n in nodes:
            if not n.alive():
                raise RuntimeError("%s exited during funding; log tail:\n%s" % (n.name, n.log_tail()))
        h = A.height()
        if h0 is None and A.balance() > 0:
            h0 = h
            ctx.log.info("golden[%s]: first spendable balance at height %d" % (kind, h0))
        if h0 is not None and h >= h0 + ctx.cfg.fund_extra:
            break
        if time.time() - last_note > 30:
            ctx.log.info("golden[%s]: height=%d first_spendable=%s elapsed=%.0fs" % (kind, h, h0, time.time() - t0))
            last_note = time.time()
        time.sleep(5)
    try:
        A.rpc("stopmining", timeout=20)
    except Exception:
        pass
    time.sleep(5)
    final_h = A.height()
    ok, _dt = wait_until(lambda: B.height() >= final_h and C.height() >= final_h, 240, 2.0)
    if not ok:
        raise RuntimeError("idle peers did not reach height %d (B=%d C=%d)" % (final_h, B.height(), C.height()))
    bal = A.balance()
    for n in (B, C, A):
        n.stop()
    for n in nodes:
        if n.alive():
            raise RuntimeError("%s did not exit" % n.name)
    time.sleep(2)
    for n in (B, C):  # A is not copied: golden/<kind>/A is A's own data dir
        copy_tree_no_wallet(n.data, os.path.join(gdir, n.name), ctx.scratch_root,
                            (".cookie", "dilithion.conf", "dilv.conf"))
    info = "height=%d first_spendable=%s balance=%s built=%s binary=%s" % (
        final_h, h0, bal, time.strftime("%Y-%m-%d %H:%M:%S"), ctx.binary(kind))
    with open(marker, "w", encoding="utf-8") as f:
        f.write(info + "\n")
    ctx.nodes = [n for n in ctx.nodes if n not in nodes]
    if arm is not None:
        arm.add("GOLDEN", "built " + info)


def start_mesh(ctx, kind, armdir, edges, arm):
    """Start A/B/C. A runs in place on golden/<kind>/A (never copied); B and C start from copies of the
    golden B/C chain data with wallet files excluded. edges: name -> list of names it dials."""
    ensure_golden(ctx, kind, arm)
    gdir = ctx.golden_dir(kind)
    expected = dict((n, 0) for n in edges)
    for src, dsts in edges.items():
        for dst in dsts:
            expected[src] += 1
            expected[dst] += 1
    nodes = {}
    for name in sorted(edges, key=lambda n: len(edges[n])):
        connect = ["127.0.0.1:%d" % ctx.ports(kind, SLOT[d])[0] for d in edges[name]]
        node = Node(ctx, kind, name, SLOT[name], armdir, name != "A", connect, inplace=(name == "A"))
        node.prepare(None if node.inplace else os.path.join(gdir, name))
        nodes[name] = node
        node.start()
        node.wait_rpc()
        arm.add("CMD_" + name, node.cmd_redacted())
    ok, _dt = wait_until(lambda: all(nodes[n].ready_peer_count() >= expected[n] for n in nodes), 90, 1.0)
    if not ok:
        raise RuntimeError("mesh did not connect; peers: %s" % {n: fmt_peers(nodes[n]) for n in nodes})
    ok, _dt = wait_until(lambda: len(set(nodes[n].height() for n in nodes)) == 1, 120, 2.0)
    if not ok:
        raise RuntimeError("mesh heights differ: %s" % {n: nodes[n].height() for n in nodes})
    wait_spendable(nodes["A"], ctx.cfg.send_amount)
    time.sleep(3)
    arm.add("HEIGHT", nodes["A"].height())
    arm.add("A_BALANCE_AT_START", nodes["A"].balance())
    arm.add("A_PEERS_AT_START", fmt_peers(nodes["A"]))
    return nodes


# --------------------------------------------------------------------------------------
# Arms
# --------------------------------------------------------------------------------------

def arm_m0(ctx, kind, arm):
    """M-0 control: A -> B <- C. A originates; the tx must reach C through B.
    Pass keys on this tx's txid16 only: one "Accepted" and at least one "Requesting" line per node for
    THAT txid (the request count is recorded). Other txids in the logs (A may re-announce an older unconfirmed tx to a new peer) are
    counted for information and neither fail nor satisfy the arm."""
    nodes = start_mesh(ctx, kind, "m0-" + kind, {"A": ["B"], "B": [], "C": ["B"]}, arm)
    A, B, C = nodes["A"], nodes["B"], nodes["C"]
    txid = send_tx(A, A.rpc("getnewaddress"), ctx.cfg.send_amount)
    arm.add("TXID", txid)
    ok_c, dt_c = wait_until(lambda: txid in C.mempool(), 90, 1.0)
    # B is polled too: C can only have it through B, but a read taken at one instant can race B's own
    # acceptance, so B gets the same bounded wait.
    ok_b, dt_b = wait_until(lambda: txid in B.mempool(), 90, 1.0)
    arm.add("B_MEMPOOL_HAS_TX", ok_b)
    arm.add("B_MEMPOOL_SECONDS", "%.1f" % dt_b if ok_b else "NOT_REACHED")
    arm.add("C_MEMPOOL_SECONDS", "%.1f" % dt_c if ok_c else "NOT_REACHED")
    short = txid[:16]
    clean = ok_b and ok_c
    for n in (B, C):
        text = n.log_text()
        accepted = len(re.findall(r"Accepted transaction " + short, text))
        requested = len(re.findall(r"Requesting transaction " + short, text))
        arm.add(n.name + "_ACCEPTED_LINES", accepted)
        arm.add(n.name + "_REQUEST_LINES", requested)
        arm.add(n.name + "_OTHER_ACCEPTED_TXIDS",
                len(set(re.findall(r"Accepted transaction ([0-9a-f]{16})", text)) - set([short])))
        arm.add(n.name + "_SENT_GETDATA_LINES_ALL_TXIDS", text.count("Queued GETDATA for"))
        # Exactly one acceptance; at least one request. A second request is legitimate (the mark can be
        # replaced after TX_REQUEST_TIMEOUT, or two peers announce at once), so the count is recorded above
        # and only "never requested" fails.
        clean = clean and accepted == 1 and requested >= 1
    arm.verdict = "PASS" if clean else "FAIL"


def arm_m1(ctx, kind, arm, mode):
    """M-1 release (mode graceful|hard). Two phases in one arm.
    Phase 1, announced set: A dials B and C. B leaves; A must log the release line for B within the window,
    which opens only after the stop RPC (graceful) or the kill (hard) has returned. The line is keyed on A's
    peer id for B, not on any txid, and a release line for C fails the arm. A may also hold older announcements
    for B (it can re-announce an older unconfirmed tx to a new peer), so the removed count can exceed 1: it is
    recorded, not a condition. A must keep serving C (tx2 reaches C).
    Phase 2, in-flight mark, proved by behaviour: a fresh relay-only node D dials the scripted peer P, which
    announces tx2 (held by A and C, unknown to D) and never answers the getdata, so D holds an unanswered mark
    for tx2 owned by P. P disconnects; D's log must show the release with an in-flight count of at least 1;
    then A connects to D and D must fetch tx2 from A within --m1-fetch-window seconds of P's disconnect, which
    is far inside TX_REQUEST_TIMEOUT, so the expiry cannot explain it. Premises (ERROR when broken): the fetch
    window is at most M1_FETCH_WINDOW_MAX_S (30 s); P is connected, and the drop is accepted, immediately before the
    drop; P received D's getdata, and the fetch lands at least M1_MARGIN_S (5 s) before that time + 60 s. D's log is
    searched only after the offset taken just before the drop, and a release line for P before it FAILS the arm."""
    if not (0 < ctx.cfg.m1_fetch_window <= M1_FETCH_WINDOW_MAX_S):
        raise RuntimeError("premise broken: the M-1 fetch window is %d s; it must be at most %d s so the fetch lands "
                           "well inside the %d s life of the mark"
                           % (ctx.cfg.m1_fetch_window, M1_FETCH_WINDOW_MAX_S, TX_REQUEST_TIMEOUT_S))
    armdir = "m1%s-%s" % (mode[0], kind)
    nodes = start_mesh(ctx, kind, armdir, {"A": ["B", "C"], "B": [], "C": []}, arm)
    A, B, C = nodes["A"], nodes["B"], nodes["C"]
    id_b = peer_id_for(A, B.p2p)
    id_c = peer_id_for(A, C.p2p)
    arm.add("A_PEER_ID_B", id_b)
    arm.add("A_PEER_ID_C", id_c)
    if id_b is None:
        raise RuntimeError("could not find B among A's outbound peers: %s" % fmt_peers(A))
    txid1 = send_tx(A, A.rpc("getnewaddress"), ctx.cfg.send_amount)
    arm.add("TXID1", txid1)
    ok1, _dt = wait_until(lambda: txid1 in B.mempool() and txid1 in C.mempool(), 90, 1.0)
    arm.add("TX1_REACHED_B_AND_C", ok1)
    if not ok1:
        raise RuntimeError("premise broken: tx1 did not reach both B and C before B was removed")
    if mode == "graceful":
        B.request_stop()   # returns once the stop RPC has been answered (or has failed after its timeout)
    else:
        B.kill_hard()      # returns once the process is dead
    t_stop = time.time()   # the window opens HERE, after the stop RPC / kill has returned, not before it
    arm.add("B_STOP_MODE", B.stop_mode)
    pat = re.compile(r"\[TX-RELAY\] Peer %d disconnected, removed (\d+) announcement entries" % id_b)

    def seen():
        return pat.search(A.log_text())

    found, dt = wait_until(seen, ctx.cfg.m1_window, 0.5)
    m = seen()
    arm.flags["release_missing"] = not (found and m)
    if found and m:
        arm.add("RELEASE_LINE", "seen %.1fs after the stop RPC returned, removed=%s" % (time.time() - t_stop, m.group(1)))
        arm.add("RELEASE_REMOVED_COUNT", m.group(1))
        arm.add("RELEASE_REMOVED_COUNT_IS_1", m.group(1) == "1")
    else:
        arm.add("RELEASE_LINE", "ABSENT within %ds" % ctx.cfg.m1_window)
    B.stop()
    arm.add("B_ALIVE_AFTER_STOP", B.alive())
    # C never left: a release line for C is a defect (a leak of the wrong peer's state), and fails the arm.
    line_for_c = False
    if id_c is not None:
        line_for_c = bool(re.search(r"\[TX-RELAY\] Peer %d disconnected" % id_c, A.log_text()))
        arm.add("LINE_FOR_C_UNEXPECTED", line_for_c)
    arm.flags["line_for_c"] = line_for_c
    txid2 = send_tx(A, A.rpc("getnewaddress"), ctx.cfg.send_amount)
    arm.add("TXID2", txid2)
    ok2, dt2 = wait_until(lambda: txid2 in C.mempool(), 60, 1.0)
    arm.add("TX2_REACHED_C_SECONDS", "%.1f" % dt2 if ok2 else "NOT_REACHED")
    arm.flags["serves_c"] = ok2
    arm.add("A_PEERS_AFTER", fmt_peers(A))

    # ---- Phase 2: the in-flight mark is released, shown by what D does next -------------------------
    gdir = ctx.golden_dir(kind)
    p_port = ctx.ports(kind, P_SLOT)[0]
    D = Node(ctx, kind, "D", SLOT["D"], armdir, True, ["%s:%d" % (P_HOST, p_port)])
    peer = ScriptedPeer(p_port, KINDS[kind]["magic"], ctx.cfg.p_no_genesis)
    arm.flags["inflight_released"] = False
    arm.flags["fetched_other"] = False
    arm.flags["release_before_drop"] = False
    try:
        peer.start()
        D.prepare(os.path.join(gdir, "B"))
        D.start()
        D.wait_rpc()
        arm.add("CMD_D", D.cmd_redacted())
        if not peer.handshake.wait(60):
            raise RuntimeError("scripted peer handshake with D did not complete; counts=%s; D log tail:\n%s"
                               % (peer.counts, D.log_tail()))
        id_p = peer_id_for(D, p_port)
        arm.add("D_PEER_ID_P", id_p)
        if id_p is None:
            raise RuntimeError("could not find P among D's outbound peers: %s" % fmt_peers(D))
        if txid2 in D.mempool():
            raise RuntimeError("premise broken: D already holds tx2 before P announced it")
        short2 = txid2[:16]
        peer.announce_tx(txid2)
        marked, _dt = wait_until(lambda: ("Requesting transaction " + short2) in D.log_text(), 20, 0.5)
        arm.add("D_REQUEST_MARK_LOGGED", marked)
        if not marked:
            raise RuntimeError("premise broken: D never logged a request for P's inv; P counts=%s" % peer.counts)
        # The mark was made when D asked P for tx2, so the moment P received that getdata is when the mark's own
        # TX_REQUEST_TIMEOUT clock started (to within the time the getdata took to arrive). The fetch from A below
        # must land well before that time plus the lifetime, or the expiry could explain it.
        got_gd, _dt = wait_until(lambda: "getdata" in peer.first_seen, 20, 0.5)
        if not got_gd:
            raise RuntimeError("premise broken: P never received D's getdata for tx2; P counts=%s" % peer.counts)
        t_getdata = peer.first_seen["getdata"]
        pat_p = re.compile(r"\[TX-RELAY\] Peer %d disconnected, removed (\d+) announcement entries and (\d+) in-flight request"
                           % id_p)
        # Premises, checked immediately before the drop: P is connected (the scripted side has a live connection AND
        # D lists P as a connected peer right now), and no release line for P exists yet. D's log is read once here;
        # its length is the offset after which a release line counts as the effect of the drop.
        if peer.live < 1 or connected_peer_id(D, p_port) != id_p:
            raise RuntimeError("premise broken: P is not connected to D immediately before the drop "
                               "(scripted live=%d, D's peers: %s)" % (peer.live, fmt_peers(D)))
        raw_before_drop = D.log_bytes()
        offset_at_drop = len(raw_before_drop)
        early_line = pat_p.search(raw_before_drop.decode("utf-8", "replace"))
        arm.add("D_RELEASE_LINE_BEFORE_DROP", bool(early_line))
        arm.flags["release_before_drop"] = bool(early_line)
        dropped = peer.drop(hard=(mode == "hard"))
        t_drop = time.time()
        arm.add("P_DROP_RETURNED", dropped)
        arm.add("P_DROP_MODE", "reset" if mode == "hard" else "clean close")
        if not dropped:
            raise RuntimeError("premise broken: drop() returned False, P had no connection to drop")

        def seen_p():
            # Only D's log after the drop counts.
            return pat_p.search(D.log_bytes()[offset_at_drop:].decode("utf-8", "replace"))

        found_p, _dt = wait_until(seen_p, ctx.cfg.m1_window, 0.5)
        mp = seen_p()
        if found_p and mp:
            arm.add("D_RELEASE_LINE", "seen %.1fs after P's disconnect, announcements=%s in_flight=%s"
                    % (time.time() - t_drop, mp.group(1), mp.group(2)))
            arm.add("D_RELEASE_INFLIGHT_COUNT", mp.group(2))
            arm.flags["inflight_released"] = int(mp.group(2)) >= 1
        else:
            arm.add("D_RELEASE_LINE", "ABSENT within %ds" % ctx.cfg.m1_window)
        arm.add("D_RELEASE_INFLIGHT_AT_LEAST_1", arm.flags["inflight_released"])
        # A now connects to D and offers tx2 (it sends its mempool inv to a new peer). If P's mark was released,
        # D asks A at once; if it was not, D ignores the offer until the mark expires, which is later than the window.
        A.rpc("addnode", {"node": D.addr(), "command": "onetry"}, timeout=30)
        # The named window runs from the drop. The wait ends at its end (not a second later, and not stretched to a
        # minimum), so the check on dt_fetch below is the window as named.
        fetch_deadline = t_drop + ctx.cfg.m1_fetch_window
        got, t_fetch = wait_until_by(lambda: txid2 in D.mempool(), fetch_deadline, M1_FETCH_POLL_S)
        dt_fetch = t_fetch - t_drop
        arm.add("TX2_FETCHED_BY_D_SECONDS_AFTER_P_DROP", "%.1f" % dt_fetch if got else "NOT_REACHED")
        arm.add("FETCH_WINDOW_SECONDS", ctx.cfg.m1_fetch_window)
        # The fetch must have landed at least M1_MARGIN_S before the mark would have expired on its own.
        margin = (t_getdata + TX_REQUEST_TIMEOUT_S - M1_MARGIN_S) - t_fetch
        arm.add("P_GETDATA_TO_FETCH_SECONDS", "%.1f" % (t_fetch - t_getdata) if got else "NOT_REACHED")
        arm.add("FETCH_MARGIN_BEFORE_EXPIRY_SECONDS", "%.1f" % margin if got else "n/a")
        if got and margin <= 0:
            raise RuntimeError("premise broken: tx2 reached D %.1f s after P's getdata, within %d s of the mark's own "
                               "%d s expiry, so the release cannot be told from the expiry"
                               % (t_fetch - t_getdata, M1_MARGIN_S, TX_REQUEST_TIMEOUT_S))
        arm.flags["fetched_other"] = bool(got) and dt_fetch <= ctx.cfg.m1_fetch_window
        arm.add("D_REQUEST_LINES_FOR_TX2", len(re.findall(r"Requesting transaction " + short2, D.log_text())))
        arm.add("D_PEERS_AFTER", fmt_peers(D))
    finally:
        peer.close()

    released = (not arm.flags["release_missing"])
    ok = (released and ok2 and not line_for_c and not arm.flags["release_before_drop"]
          and arm.flags["inflight_released"] and arm.flags["fetched_other"])
    arm.verdict = "PASS" if ok else "FAIL"


def arm_m2(ctx, kind, arm):
    """M-2 recovery by EXPIRY (observational). P leaves an unanswered request mark on B for tx X held by A, and
    P STAYS CONNECTED for the whole observation (P_STILL_CONNECTED is a premise: if P drops, the arm is an
    ERROR, since a disconnect would release the mark and the arm would then measure M-1, not expiry). So the
    mark can only be released by its own expiry (TX_REQUEST_TIMEOUT) and A's next rebroadcast. On the fix
    binary X is reached (M2_SECONDS); on base the mark never expires and X must NOT be reached.
    A runs in place on golden/<kind>/A; C and B start from wallet-free copies of the golden C/B chain
    data. Everything keys on X's txid (the one originated here), so an older tx A re-announces is neutral."""
    ensure_golden(ctx, kind, arm)
    gdir = ctx.golden_dir(kind)
    armdir = "m2-" + kind
    C = Node(ctx, kind, "C", SLOT["C"], armdir, True, [])
    A = Node(ctx, kind, "A", SLOT["A"], armdir, False, [C.addr()], inplace=True)
    B = Node(ctx, kind, "B", SLOT["B"], armdir, True, ["%s:%d" % (P_HOST, ctx.ports(kind, P_SLOT)[0])])
    peer = ScriptedPeer(ctx.ports(kind, P_SLOT)[0], KINDS[kind]["magic"], ctx.cfg.p_no_genesis)
    try:
        for n in (C, A):
            n.prepare(None if n.inplace else os.path.join(gdir, n.name))
            n.start()
            n.wait_rpc()
        ok, _dt = wait_until(lambda: A.ready_peer_count() >= 1 and C.ready_peer_count() >= 1, 60, 1.0)
        if not ok:
            raise RuntimeError("A-C link did not come up: %s" % fmt_peers(A))
        ok, _dt = wait_until(lambda: A.height() == C.height() and A.height() > 0, 90, 2.0)
        if not ok:
            raise RuntimeError("A and C heights differ")
        wait_spendable(A, ctx.cfg.send_amount)
        txid = send_tx(A, A.rpc("getnewaddress"), ctx.cfg.send_amount)
        t_tx = time.time()
        arm.add("TXID", txid)
        peer.start()
        B.prepare(os.path.join(gdir, "B"))
        B.start()
        B.wait_rpc()
        arm.add("CMD_B", B.cmd_redacted())
        arm.add("CMD_A", A.cmd_redacted())
        if not peer.handshake.wait(60):
            raise RuntimeError("scripted peer handshake with B did not complete; counts=%s their=%s; B log tail:\n%s"
                               % (peer.counts, {k: v for k, v in peer.their.items() if k != "genesis"},
                                  B.log_tail()))
        p_port = ctx.ports(kind, P_SLOT)[0]
        id_p = connected_peer_id(B, p_port)
        arm.add("B_PEER_ID_P", id_p)
        if id_p is None:
            raise RuntimeError("premise broken: B does not list P as a connected outbound peer: %s" % fmt_peers(B))
        pat_bp = re.compile(r"\[TX-RELAY\] Peer %d disconnected" % id_p)   # a release line for P on B
        arm.add("P_HANDSHAKE_SECONDS", "%.1f" % peer.t_handshake)
        arm.add("P_MAGIC_SEEN", "0x%08X (expected 0x%08X)" % (peer.magic or 0, KINDS[kind]["magic"]))
        arm.add("P_GENESIS_ECHOED", bool(peer.their.get("genesis")) and not ctx.cfg.p_no_genesis)
        t0 = time.time()
        peer.announce_tx(txid)
        arm.add("X_AGE_AT_INV_SECONDS", "%.0f" % (t0 - t_tx))
        short = txid[:16]
        marked, _dt = wait_until(lambda: ("Requesting transaction " + short) in B.log_text(), 20, 0.5)
        arm.add("B_REQUEST_MARK_LOGGED", marked)
        if not marked:
            raise RuntimeError("premise broken: B never logged a request for the scripted inv; P counts=%s"
                               % peer.counts)
        time.sleep(2)
        A.rpc("addnode", {"node": B.addr(), "command": "onetry"}, timeout=30)
        arm.add("A_CONNECT_OFFSET_SECONDS", "%.1f" % (time.time() - t0))
        # Stop waiting early if P drops: the premise is gone and the result would mean nothing.
        reached, _dt = wait_until(lambda: txid in B.mempool() or peer.live == 0 or peer.connections != 1
                                  or bool(pat_bp.search(B.log_text())), ctx.cfg.m2_timeout, 1.0)
        secs = time.time() - t0
        still_connected = peer.live > 0
        arm.add("P_STILL_CONNECTED", still_connected)
        arm.add("P_CONNECTIONS_SEEN", peer.connections)
        release_for_p = bool(pat_bp.search(B.log_text()))
        arm.add("B_RELEASE_LINE_FOR_P", release_for_p)
        if not still_connected:
            raise RuntimeError("premise broken: P disconnected during the observation (P counts=%s); a disconnect "
                               "releases the mark, so this run does not measure recovery by expiry" % peer.counts)
        if peer.connections != 1:
            raise RuntimeError("premise broken: P accepted %d connections, not 1: B reconnected between polls, and a "
                               "disconnect releases the mark, so this run does not measure recovery by expiry"
                               % peer.connections)
        if release_for_p:
            raise RuntimeError("premise broken: B printed a release line for P during the arm, so the mark was "
                               "released by a disconnect, not by expiry")
        reached = txid in B.mempool()
        arm.flags["m2_reached"] = reached
        if reached:
            arm.add("M2_SECONDS", "%.0f" % secs)
            arm.verdict = "OBSERVED"
        else:
            arm.add("M2_SECONDS", "NOT_REACHED_AFTER_%d" % ctx.cfg.m2_timeout)
            arm.verdict = "NOT_REACHED"
        arm.add("P_COUNTS", json.dumps(peer.counts, sort_keys=True))
        arm.add("B_TIMEOUT_SWEEP_LINES", B.log_text().count("timed-out request"))
        arm.add("A_REBROADCAST_LINES", A.log_text().count("[TX-RELAY] Rebroadcast"))
    finally:
        peer.close()


def judge(arm, expect):
    """(ok, why) for one arm under --expect."""
    v = arm.verdict
    if v == "ERROR":
        return False, "arm raised an error"
    if arm.name == "FUND":
        return v == "PASS", "golden snapshot"
    if arm.name == "M0":
        return v == "PASS", "control must pass on every binary"
    if arm.name.startswith("M1"):
        if expect == "base":
            red = (v == "FAIL" and arm.flags.get("release_missing") and arm.flags.get("serves_c")
                   and not arm.flags.get("inflight_released") and not arm.flags.get("fetched_other"))
            return bool(red), ("RED expected on base: no release line for the announced set or the in-flight mark, "
                               "the tx is not fetched from another peer in the window, and A still serves C")
        return v == "PASS", ("release line present, no line for C, in-flight count >= 1, the tx fetched from "
                             "another peer inside the window, and A serves C")
    if arm.name == "M2":
        if expect == "base":
            return v == "NOT_REACHED", "base: the mark never expires, so the tx must not be reached"
        return v == "OBSERVED", "recovery by expiry must happen within the timeout"
    return False, "unknown arm"


def run_arm(ctx, fn, name, kind, *extra):
    arm = Arm(name, kind)
    t0 = time.time()
    try:
        fn(ctx, kind, arm, *extra)
    except Exception as e:  # recorded, then the next arm still runs
        arm.verdict = "ERROR"
        arm.note("%s: %s\n%s" % (type(e).__name__, e, traceback.format_exc()))
    finally:
        arm.add("ARM_ELAPSED_SECONDS", "%.0f" % (time.time() - t0))
        try:
            for n in ctx.nodes:
                arm.add("LOG_" + n.name, n.log_path)
        except Exception:
            pass
        ctx.stop_all_nodes()
        ctx.record(arm)
    return arm


def arm_fund(ctx, kind, arm):
    ensure_golden(ctx, kind, arm)
    arm.verdict = "PASS"


# --------------------------------------------------------------------------------------
# Framework test
# --------------------------------------------------------------------------------------

class TxRelayMeshTest(DilithionTestFramework):
    def set_test_params(self):
        self.num_nodes = 0
        self.setup_clean_chain = True
        self.ctx = None

    def skip_test_if_missing_module(self):
        if "--real-nodes" not in sys.argv:
            self.skip_test("TXRELAY mesh arms need real node processes (--real-nodes)")

    def setup(self):
        # No framework tmpdir: all state lives under the scratch root and is kept for inspection.
        self.tmpdir = None

    def shutdown(self):
        ctx = getattr(self, "ctx", None)
        if ctx is not None:
            ctx.stop_all_nodes()

    def run_test(self):
        cfg = get_cfg()
        kinds = ["dil", "dilv"] if cfg.kind == "both" else [cfg.kind]
        plan = {}
        for kind in kinds:
            if cfg.arms == "auto":
                plan[kind] = list(DEFAULT_ARMS[kind])
            else:
                wanted = [a.strip() for a in cfg.arms.split(",") if a.strip()]
                bad = [a for a in wanted if a not in ARM_ORDER]
                if bad:
                    raise RuntimeError("unknown arm(s) %s; choose from %s" % (bad, ARM_ORDER))
                plan[kind] = [a for a in ARM_ORDER if a in wanted]
        self.ctx = Ctx(cfg, self.log)
        ctx = self.ctx
        ctx.begin(kinds, plan)
        try:
            for kind in kinds:
                for a in plan[kind]:
                    self.log.info("arm %s on %s" % (a, kind))
                    if a == "fund":
                        run_arm(ctx, arm_fund, "FUND", kind)
                    elif a == "m0":
                        run_arm(ctx, arm_m0, "M0", kind)
                    elif a == "m1g":
                        run_arm(ctx, arm_m1, "M1_graceful", kind, "graceful")
                    elif a == "m1h":
                        run_arm(ctx, arm_m1, "M1_hard", kind, "hard")
                    elif a == "m2":
                        run_arm(ctx, arm_m2, "M2", kind)
        finally:
            ctx.stop_all_nodes()
            ctx.finish()
        bad = []
        ctx.write("")
        ctx.write("==== SUMMARY expect=%s label=%s ====" % (cfg.expect, cfg.label))
        for arm in ctx.arms:
            ok, why = judge(arm, cfg.expect)
            ctx.write("SUMMARY %s %s verdict=%s judged=%s (%s)" % (arm.name, arm.kind, arm.verdict,
                                                                   "OK" if ok else "NOT_OK", why))
            if not ok:
                bad.append("%s/%s=%s" % (arm.name, arm.kind, arm.verdict))
        if bad:
            raise RuntimeError("arms not as expected under --expect %s: %s (see %s)"
                               % (cfg.expect, ", ".join(bad), ctx.result_path))


if __name__ == "__main__":
    _CFG, _rest = parse_cfg(sys.argv[1:])
    sys.argv = [sys.argv[0]] + _rest
    TxRelayMeshTest().main()
