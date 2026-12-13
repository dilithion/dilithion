#!/usr/bin/env python3
# Copyright (c) 2026 The Dilithion Core developers
# Distributed under the MIT software license

"""v4.6.0 lane D5, Phase 3 segment 3b: GATE-OFF behavioural arms through the REAL wire (Linux).

Real dilithion-node processes (regtest, loopback, relay-only seed + client) with a message-aware TCP proxy between
them. Nothing here flips kD5EnforceCut: with the gate OFF the in-flight timeout pass LOGS an overdue peer
("D5: peer N due (...); enforcement off") and cuts nobody.

  makechain   mine a short regtest chain on a scratch producer (pty), snapshot the datadir
  cmpct       ARM live_frame_cmpct_partial_then_silent: the proxy forges a cmpctblock (one extra shortid), the client
              answers getblocktxn, the proxy injects a LIVE PARTIAL blocktxn frame (valid 24-byte header with a large
              length, the 32-byte block hash prefix that matches the mark, a few growth bytes, nothing more) and then
              goes silent on the seed->client stream; the arm observes the client for --obs seconds
  cmpct-neg   NEGATIVE CONTROL of the same arm: the proxy drops the injected frame entirely; the
              'partial frame consumed' assertion must FAIL
  a10         ARM a10_control_gate_off: honest seed, goodput >= 8 KiB/s while a frame is being sent, a 2 s pause
              between frames and one batch of block frames in reverse order; the client completes with ZERO
              'Timeout downloading block' lines and no disconnect
  all         makechain (if absent) + a10 + cmpct + cmpct-neg

Environment (all scratch paths OUTSIDE the repo):
  D5W_BIN   path of a plain Linux dilithion-node          (default ~/d5_p3e_py/tree/dilithion-node)
  D5W_ROOT  scratch root for datadirs/HOMEs/logs          (default ~/d5_p3e_py/run)
Every node: HOME / XDG_* / TMPDIR under its own dir, explicit --datadir, --regtest, ports 31000-33999, loopback only.
Only processes this script started are ever signalled (recorded Popen objects, never by name).
"""

import argparse
import base64
import hashlib
import json
import os
import pty
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request

BIN = os.environ.get('D5W_BIN', os.path.expanduser('~/d5_p3e_py/tree/dilithion-node'))
ROOT = os.environ.get('D5W_ROOT', os.path.expanduser('~/d5_p3e_py/run'))
CHAIN_H = 40
TIMEOUT_NEEDLE = 'Timeout downloading block'
OVERDUE_NEEDLE = 'enforcement off'          # "D5: peer %d due (%s, T=%lld ms, nOther=%zu); enforcement off"
SKIP = {'wallet.dat', '.cookie', 'dilithion.pid', 'rpc.log', 'rpc_audit.log', 'peers.dat'}

OWN = []   # Popen objects this script started: the ONLY things it ever signals


def say(m):
    print(f'[{time.strftime("%H:%M:%S")}] {m}', flush=True)


def sha3d4(b):
    return hashlib.sha3_256(hashlib.sha3_256(b).digest()).digest()[:4]


def count(text, needle):
    return sum(1 for ln in text.splitlines() if needle in ln)


class Node:
    """One regtest node. dir = <root>/<name>; datadir = dir/dd; HOME = dir/home. Never any other path."""

    def __init__(self, root, name, p2p, rpc):
        self.root, self.name, self.p2p, self.rpc_port = root, name, p2p, rpc
        self.nd = os.path.join(root, name)
        self.dd = os.path.join(self.nd, 'dd')
        self.home = os.path.join(self.nd, 'home')
        os.makedirs(self.dd, exist_ok=True)
        os.makedirs(os.path.join(self.home, 'tmp'), exist_ok=True)
        assert os.path.abspath(self.dd).startswith(os.path.abspath(root) + os.sep)
        self.proc = None
        self.logf = os.path.join(self.nd, 'stdout.out')

    def env(self):
        h = self.home
        return dict(os.environ, HOME=h, XDG_DATA_HOME=h + '/.local/share', XDG_CONFIG_HOME=h + '/.config',
                    XDG_CACHE_HOME=h + '/.cache', TMPDIR=h + '/tmp')

    def start(self, args, use_pty=False):
        assert '--testnet' not in args
        assert '--mine' not in args or use_pty, 'only the scratch producer may mine'
        for p in (self.p2p, self.rpc_port):
            assert 31000 <= p <= 33999 and p not in (8444, 8332, 18444, 18332)
        cmd = [BIN, '--regtest', '--no-upnp', f'--datadir={self.dd}', f'--port={self.p2p}',
               f'--rpcport={self.rpc_port}'] + args
        if use_pty:
            m, s = pty.openpty()
            self.proc = subprocess.Popen(cmd, stdin=s, stdout=s, stderr=s, env=self.env(), start_new_session=True,
                                         close_fds=True)
            os.close(s)
            threading.Thread(target=self._pty_reader, args=(m,), daemon=True).start()
        else:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=open(self.logf, 'wb'),
                                         stderr=subprocess.STDOUT, env=self.env(), start_new_session=True)
        OWN.append(self.proc)
        return self.proc.pid

    def _pty_reader(self, m):
        log = open(self.logf, 'w', errors='replace', buffering=1)
        tail = ''
        answered = set()
        while True:
            try:
                s = os.read(m, 4096).decode('utf-8', 'replace')
            except OSError:
                break
            if not s:
                break
            s = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', s)
            log.write(s)
            tail = (tail + s)[-600:]
            for key, pat, ans in (('c', 'Enter choice', '1\n'), ('y', "Type 'Y' to confirm", 'Y\n'),
                                  ('e', 'Encrypt wallet with password', 'n\n')):
                if key not in answered and pat in tail:
                    os.write(m, ans.encode())
                    answered.add(key)
                    tail = ''

    @property
    def pid(self):
        return self.proc.pid if self.proc else None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def kill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.wait(10)
            except Exception:
                pass

    def rpc(self, method, params=None, timeout=10):
        ck = open(os.path.join(self.dd, '.cookie')).read().strip()
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or []}).encode()
        req = urllib.request.Request(f'http://127.0.0.1:{self.rpc_port}/', body,
                                     {'Content-Type': 'application/json', 'X-Dilithion-RPC': '1',
                                      'Authorization': 'Basic ' + base64.b64encode(ck.encode()).decode()})
        r = json.loads(urllib.request.urlopen(req, timeout=timeout).read())
        if r.get('error'):
            raise RuntimeError(r['error'])
        return r['result']

    def height(self):
        try:
            return int(self.rpc('getblockcount'))
        except Exception:
            return -1

    def wait_rpc(self, t=120):
        d = time.time() + t
        while time.time() < d:
            if not self.alive():
                return False
            if self.height() >= 0:
                return True
            time.sleep(1)
        return False

    def stop_graceful(self, t=120):
        try:
            self.rpc('stop')
        except Exception:
            pass
        try:
            self.proc.wait(t)
        except Exception:
            pass
        self.kill()
        time.sleep(3)

    def log(self):
        try:
            return open(self.logf, 'rb').read().decode('utf-8', 'replace')
        except Exception:
            return ''


class Proxy:
    """Loopback message-aware TCP proxy listen -> 127.0.0.1:target (one client connection at a time is the norm).
    s2c side features: drop_s2c, forge_cmpct (one extra shortid), pacing (rate B/s while a frame is being sent,
    pause between frames), reverse batch of 'block' frames, and a live-partial-frame injector. After a partial frame
    is injected the s2c stream is mid-frame: every later byte would be PAYLOAD of that frame (growth), so the proxy
    swallows the rest of the s2c stream ('stuck')."""

    def __init__(self, lip, lport, tport, name):
        self.lip, self.lp, self.tp, self.name = lip, lport, tport, name
        self.events = []          # (time, kind): accept, client_closed, server_closed
        self.msglog = []          # (time, dir, cmd, len, note)
        self.drop_s2c = set()
        self.forge_cmpct = False
        self.rate = 0             # bytes/s while a frame is being sent (0 = unpaced)
        self.pause = 0.0          # seconds between frames
        self.reverse_n = 0        # reverse the first N 'block' frames of the stream (one batch)
        self.on_c2s = None        # fn(cmd, payload) -> True to forward, False to swallow
        self.stuck = False
        self.magic = None
        self.cli = None
        self.s2c_bytes = 0
        self.c2s_bytes = 0
        self.inj_built = 0        # bytes the injector intended to write
        self.inj_sent = 0         # bytes sendall() accepted
        self.send_s = 0.0         # wall seconds inside frame sends (includes client-side TCP backpressure)
        self.sleep_s = 0.0        # seconds the pacer itself slept (the link's own pace)
        self.send_b = 0
        self.reversed_frames = 0
        self.drips = 0
        self.cmdstat = {}         # cmd -> [frames, bytes, seconds spent sending]
        self.swallowed = 0
        self.lock = threading.Lock()   # serialises writes to the client socket (frame boundaries)
        self._rev = []
        self._rev_last = 0.0
        self._rev_done = False
        self.stopped = False
        self.conns = []
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((lip, lport))
        self.srv.listen(8)
        threading.Thread(target=self._accept, daemon=True).start()

    def n_events(self, kind):
        return sum(1 for e in self.events if e[1] == kind)

    def _accept(self):
        while not self.stopped:
            try:
                c, _ = self.srv.accept()
            except Exception:
                return
            self.events.append((time.time(), 'accept'))
            try:
                s = socket.create_connection(('127.0.0.1', self.tp), timeout=5)
            except Exception:
                c.close()
                continue
            c.settimeout(None)
            s.settimeout(None)
            self.cli = c
            self.stuck = False
            self.conns += [c, s]
            threading.Thread(target=self._c2s, args=(c, s), daemon=True).start()
            threading.Thread(target=self._s2c, args=(s, c), daemon=True).start()

    @staticmethod
    def _frames(buf):
        out = []
        while len(buf) >= 24:
            ln = int.from_bytes(buf[16:20], 'little')
            if len(buf) < 24 + ln:
                break
            out.append((bytes(buf[4:16]).split(b'\0')[0].decode('latin1'), bytes(buf[:24 + ln])))
            del buf[:24 + ln]
        return out

    def _c2s(self, src, dst):
        buf = bytearray()
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                buf += data
                for cmd, msg in self._frames(buf):
                    if cmd not in ('ping', 'pong'):
                        self.msglog.append((time.time(), 'c2s', cmd, len(msg) - 24, ''))
                    fwd = True
                    if self.on_c2s:
                        fwd = self.on_c2s(cmd, msg[24:])
                    if fwd:
                        dst.sendall(msg)
                        self.c2s_bytes += len(msg)
        except Exception:
            pass
        self.events.append((time.time(), 'client_closed'))
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass

    def _send_paced(self, dst, msg):
        """Send one frame; with self.rate set, in 512 B chunks at rate B/s. Caller holds self.lock."""
        t0 = time.time()
        if not self.rate:
            dst.sendall(msg)
        else:
            for i in range(0, len(msg), 512):
                ch = msg[i:i + 512]
                dst.sendall(ch)
                d = len(ch) / float(self.rate)
                time.sleep(d)
                self.sleep_s += d
        self.send_s += time.time() - t0
        self.send_b += len(msg)
        self.s2c_bytes += len(msg)

    def _emit(self, dst, cmd, msg):
        with self.lock:
            if self.stuck:
                self.swallowed += 1
                return
            t0, b0 = self.send_s, self.send_b
            self._send_paced(dst, msg)
            st = self.cmdstat.setdefault(cmd, [0, 0, 0.0])
            st[0] += 1
            st[1] += self.send_b - b0
            st[2] = round(st[2] + self.send_s - t0, 2)
        if self.pause:
            time.sleep(self.pause)

    def _flush_rev(self, dst):
        batch, self._rev = self._rev, []
        self._rev_done = True
        for msg in reversed(batch):
            self.reversed_frames += 1
            self._emit(dst, 'block', msg)

    def _s2c(self, src, dst):
        buf = bytearray()
        src.settimeout(1.0)
        try:
            while True:
                try:
                    data = src.recv(65536)
                except socket.timeout:
                    if self._rev and time.time() - self._rev_last > 4.0:
                        self._flush_rev(dst)
                    continue
                if not data:
                    break
                buf += data
                for cmd, msg in self._frames(buf):
                    if self.magic is None:
                        self.magic = msg[:4]
                    drop = cmd in self.drop_s2c
                    if cmd not in ('ping', 'pong') or drop:
                        self.msglog.append((time.time(), 's2c', cmd, len(msg) - 24, 'DROPPED' if drop else ''))
                    if drop:
                        continue
                    if self.forge_cmpct and cmd == 'cmpctblock' and msg[-1] == 0:
                        pl = msg[24:-1] + bytes([1]) + bytes([0xA5, 0x5A, 0xA5, 0x5A, 0xA5, 0x5A])
                        msg = msg[:16] + len(pl).to_bytes(4, 'little') + sha3d4(pl) + pl
                        self.msglog.append((time.time(), 's2c', 'cmpctblock(FORGED +1 shortid)', len(pl), ''))
                    if self.reverse_n and not self._rev_done and cmd == 'block':
                        self._rev.append(msg)
                        self._rev_last = time.time()
                        if len(self._rev) >= self.reverse_n:
                            self._flush_rev(dst)
                        continue
                    self._emit(dst, cmd, msg)
        except Exception as e:
            self.pump_err = repr(e)
        self.events.append((time.time(), 'server_closed'))

    def inject_partial(self, block_hash32, declared_len=4000, growth=64):
        """Inject a live PARTIAL blocktxn frame on the s2c stream (header + hash prefix + growth, never completes),
        then go silent on s2c. Returns (built, sent). Writes happen at a frame boundary (self.lock)."""
        with self.lock:
            hdr = self.magic + b'blocktxn'.ljust(12, b'\0') + declared_len.to_bytes(4, 'little') + b'\0\0\0\0'
            part1 = hdr + block_hash32                # header + the prefix the mark matches
            part2 = bytes((i * 7 + 1) & 0xFF for i in range(growth))   # growth bytes
            self.inj_built = len(part1) + len(part2)
            self.cli.sendall(part1)
            self.inj_sent += len(part1)
            time.sleep(0.5)                            # separate recv so the prefix and the growth are separate observations
            self.cli.sendall(part2)
            self.inj_sent += len(part2)
            self.stuck = True
        return self.inj_built, self.inj_sent

    def drip(self, n=1):
        """One more growth byte INSIDE the stuck partial frame (the stream is mid-frame, so any byte is payload). It
        refreshes the client's last-receive time (keepalive) and, being growth, the download clock's last-message credit."""
        with self.lock:
            self.cli.sendall(bytes([0xEE]) * n)
            self.inj_sent += n
            self.inj_built += n
            self.drips += n

    def stop(self):
        self.stopped = True
        for s in [self.srv] + self.conns:
            try:
                s.close()
            except Exception:
                pass


def cleanup():
    for p in OWN:
        try:
            if p.poll() is None:
                p.kill()
                p.wait(10)
        except Exception:
            pass


def snapshot(src, dst):
    os.makedirs(dst, exist_ok=True)
    for e in os.listdir(src):
        if e in SKIP or e.endswith('.pid') or e.startswith('wallet') or e.startswith('mik_reg'):
            continue
        s, d = os.path.join(src, e), os.path.join(dst, e)
        if os.path.isdir(s):
            shutil.copytree(s, d)
        else:
            shutil.copy2(s, d)


def chain_dir():
    return os.path.join(ROOT, 'chain')


def makechain():
    cd = chain_dir()
    if os.path.isdir(os.path.join(cd, 'snap')):
        say('chain already present')
        return
    shutil.rmtree(cd, ignore_errors=True)
    os.makedirs(cd)
    buddy = Node(cd, 'buddy', 31010, 31011)
    prod = Node(cd, 'prod', 31020, 31021)
    try:
        buddy.start(['--relay-only', '--connect=127.0.0.9:29199'])
        assert buddy.wait_rpc(120), 'buddy rpc'
        prod.start(['--mine', '--threads=8', '--yes', f'--connect=127.0.0.1:{buddy.p2p}'], use_pty=True)
        assert prod.wait_rpc(120), 'producer rpc'
        t0 = time.time()
        while prod.height() < CHAIN_H and time.time() - t0 < 1800:
            time.sleep(3)
        try:
            prod.rpc('stopmining')
        except Exception:
            pass
        time.sleep(2)
        h = prod.height()
        say(f'producer at {h} after {time.time() - t0:.0f}s')
        assert h >= CHAIN_H, 'chain not produced'
        prod.stop_graceful()
        time.sleep(5)
        snapshot(prod.dd, os.path.join(cd, 'snap'))
        open(os.path.join(cd, 'height'), 'w').write(str(h))
        say(f'SNAPSHOT at height {h}')
    finally:
        buddy.stop_graceful(30)
        cleanup()


def snap_height():
    return int(open(os.path.join(chain_dir(), 'height')).read())


def fresh_run(name):
    root = os.path.join(ROOT, name)
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    return root


def verdict(res, checks):
    res['checks'] = {k: bool(v) for k, v in checks.items()}
    res['PASS'] = all(checks.values())
    return res


def arm_cmpct(tag, obs, neg=False, base=32000, drip_at=85):
    """live_frame_cmpct_partial_then_silent (neg=True: the injected frame is dropped entirely)."""
    root = fresh_run(f'cmpct{"_neg" if neg else ""}_{tag}')
    H = None
    res = dict(arm='live_frame_cmpct_partial_then_silent' + ('_NEGATIVE_CONTROL' if neg else ''), tag=tag, H=H, obs_s=obs, drip_at_s=(0 if neg else drip_at))
    seed = Node(root, 'seed', base + 10, base + 11)
    client = Node(root, 'client', base + 20, base + 21)
    prod = Node(root, 'prod', base + 30, base + 31)
    px = None
    try:
        for n in (seed, client):
            snapshot(os.path.join(chain_dir(), 'snap'), n.dd)
        seed.start(['--relay-only', '--connect=127.0.0.9:29199'])
        assert seed.wait_rpc(120), 'seed rpc'
        H = res['H'] = seed.height()
        px = Proxy('127.0.0.11', base + 100, seed.p2p, 'p')
        px.forge_cmpct = True
        px.drop_s2c = {'block', 'blocktxn'}      # the seed's honest answers never reach the client
        trig = {}

        def on_c2s(cmd, payload):
            if cmd == 'getblocktxn' and 't' not in trig:
                trig['t'] = time.time()
                trig['hash'] = bytes(payload[:32])
                if neg:
                    with px.lock:
                        px.stuck = True            # drop the would-be frame (and the rest of s2c): nothing injected
                    trig['neg'] = True
                else:
                    trig['built'], trig['sent'] = px.inject_partial(trig['hash'])
                return False                        # never forward the forged getblocktxn to the seed
            return True
        px.on_c2s = on_c2s
        client.start(['--relay-only', f'--connect=127.0.0.11:{base + 100}'])
        assert client.wait_rpc(120), 'client rpc'
        t = time.time()
        while client.height() < H and time.time() - t < 120:
            time.sleep(1)
        assert client.height() == H, f'client height {client.height()} != {H}'
        time.sleep(20)
        pi = client.rpc('getpeerinfo')
        res['client_peers_before'] = len(pi)
        assert len(pi) >= 1 and px.n_events('accept') >= 1, 'client not connected via proxy'
        shutil.copytree(os.path.join(chain_dir(), 'prod', 'dd'), prod.dd, dirs_exist_ok=True)
        for junk in ('dilithion.pid', 'peers.dat', '.cookie'):
            try:
                os.remove(os.path.join(prod.dd, junk))
            except OSError:
                pass
        res['bytes_recv_before_block'] = [p.get('bytes_recv') for p in pi]
        prod.start(['--mine', '--threads=2', '--yes', f'--connect=127.0.0.1:{seed.p2p}'], use_pty=True)
        assert prod.wait_rpc(120), 'producer rpc'
        t = time.time()
        while seed.height() < H + 1 and time.time() - t < 600:
            if prod.height() >= H + 1:
                try:
                    prod.rpc('stopmining')
                except Exception:
                    pass
            time.sleep(0.2)
        assert seed.height() >= H + 1, 'seed did not receive the next block'
        prod.kill()
        say(f'seed at {seed.height()}; producer killed (pid recorded)')
        t = time.time()
        while 't' not in trig and time.time() - t < 90:
            time.sleep(0.2)
        assert 't' in trig, 'the client never sent getblocktxn (no cmpct partial opportunity)'
        t0 = trig['t']
        res['getblocktxn_hash_hex'] = trig['hash'].hex()
        pi = client.rpc('getpeerinfo')
        res['peerinfo_keys'] = sorted(pi[0].keys()) if pi else []
        res['bytes_recv_just_after_inject'] = [p.get('bytes_recv') for p in pi]
        time.sleep(1.5)
        say(f'trigger: getblocktxn seen; injected built/sent = {px.inj_built}/{px.inj_sent}; observing {obs}s')
        first = {}
        closed0 = px.n_events('client_closed')
        end = t0 + obs
        while time.time() < end:
            el = time.time() - t0
            if not client.alive():
                first.setdefault('client_process_exited', round(el, 1))
                break
            if drip_at and not neg and el >= drip_at and 'drip' not in first:
                px.drip(1)
                first['drip'] = round(el, 1)
                say(f'+{el:.1f}s one growth byte inside the stuck frame (keepalive + lm credit)')
            txt = client.log()
            if OVERDUE_NEEDLE in txt and 'overdue_line' not in first:
                first['overdue_line'] = round(el, 1)
                say(f'+{el:.1f}s gate-off overdue line seen')
            if px.n_events('client_closed') > closed0 and 'proxy_client_closed' not in first:
                first['proxy_client_closed'] = round(el, 1)
                say(f'+{el:.1f}s proxy saw the client close the connection')
            try:
                if not client.rpc('getpeerinfo', timeout=5) and 'peer_gone_in_getpeerinfo' not in first:
                    first['peer_gone_in_getpeerinfo'] = round(el, 1)
            except Exception:
                pass
            time.sleep(1)
        txt = client.log()
        res['first_events_s_after_getblocktxn'] = first
        res['overdue_lines'] = [l[:300] for l in txt.splitlines() if OVERDUE_NEEDLE in l][:3]
        res['timeout_lines'] = [l[:300] for l in txt.splitlines() if TIMEOUT_NEEDLE in l][:3]
        res['disconnect_lines'] = [l[:300] for l in txt.splitlines()
                                   if re.search(r'unresponsive|[Dd]isconnect|[Bb]an', l)][:8]
        try:
            res['listbanned'] = client.rpc('listbanned')
        except Exception as e:
            res['listbanned'] = f'ERR {e}'
        try:
            res['bytes_recv_end'] = [p.get('bytes_recv') for p in client.rpc('getpeerinfo')]
        except Exception:
            res['bytes_recv_end'] = None
        res['proxy'] = dict(inj_built=px.inj_built, inj_sent=px.inj_sent, drip_bytes=px.drips, s2c_swallowed_frames=px.swallowed,
                            client_closed_events=px.n_events('client_closed') - closed0)
        res['proxy_msglog'] = [(round(m[0] - t0, 1), m[1], m[2], m[3], m[4]) for m in px.msglog if m[0] >= t0 - 3][:25]
        closes = [k for k in ('proxy_client_closed', 'client_process_exited', 'peer_gone_in_getpeerinfo') if k in first]
        res['closed_by_inactivity_not_D5'] = (not closes) or (
            any('inactivity timeout' in l for l in res['disconnect_lines']) and not res['timeout_lines'])
        banned = res['listbanned'] not in ([], {}, None) and not str(res['listbanned']).startswith('ERR')
        consumed = px.inj_built > 0 and px.inj_sent == px.inj_built
        checks = {
            'partial_frame_consumed(proxy_wrote_all_injected_bytes)': consumed,
            'alive_>=150s_after_partial_and_through_the_overdue_line': (
                'overdue_line' in first and first['overdue_line'] >= 150 and
                all(first[k] > first['overdue_line'] for k in closes)),
            'no_ban': not banned,
            'gate_off_overdue_line_in_client_log': bool(res['overdue_lines']),
            'no_D5_timeout_disconnect(any_close_is_the_gate-independent_inactivity_keepalive)': res['closed_by_inactivity_not_D5'],
        }
        return verdict(res, checks)
    finally:
        if px:
            px.stop()
        cleanup()
        json.dump(res, open(os.path.join(root, 'result.json'), 'w'), indent=1, default=str)


def arm_a10(tag, base=31500):
    """a10_control_gate_off: honest slow-but-steady seed link; the client must complete with zero timeout lines."""
    root = fresh_run(f'a10_{tag}')
    H = None
    res = dict(arm='a10_control_gate_off', tag=tag)
    seed = Node(root, 'seed', base + 10, base + 11)
    client = Node(root, 'client', base + 20, base + 21)
    px = None
    try:
        snapshot(os.path.join(chain_dir(), 'snap'), seed.dd)
        seed.start(['--relay-only', '--connect=127.0.0.9:29199'])
        assert seed.wait_rpc(120), 'seed rpc'
        H = res['H'] = seed.height()
        assert H >= 30, H
        px = Proxy('127.0.0.12', base + 100, seed.p2p, 'p')
        px.rate = 16 * 1024        # >= 8 KiB/s while a frame is being sent
        px.pause = 2.0             # 2 s between frames
        px.reverse_n = 8           # one batch of 8 block frames delivered in reverse order
        client.start(['--relay-only', f'--connect=127.0.0.12:{base + 100}'])
        assert client.wait_rpc(120), 'client rpc'
        t0 = time.time()
        first = {}
        while time.time() - t0 < 900:
            if not client.alive():
                first['client_process_exited'] = round(time.time() - t0, 1)
                break
            if client.height() >= H:
                first['complete'] = round(time.time() - t0, 1)
                break
            if px.n_events('client_closed') and 'proxy_client_closed' not in first:
                first['proxy_client_closed'] = round(time.time() - t0, 1)
            time.sleep(1)
        time.sleep(5)
        txt = client.log()
        res['first_events_s'] = first
        res['client_height'] = client.height()
        res['timeout_lines'] = count(txt, TIMEOUT_NEEDLE)
        res['overdue_lines'] = count(txt, OVERDUE_NEEDLE)
        res['stall_lines'] = count(txt, 'block delivery stall')
        res['proxy'] = dict(reversed_frames=px.reversed_frames,
                            link_goodput_Bps=round(px.send_b / px.sleep_s) if px.sleep_s else 0,
                            wall_goodput_Bps=round(px.send_b / px.send_s) if px.send_s else 0,
                            frames_bytes=px.send_b, rate_Bps=px.rate, per_cmd=px.cmdstat, send_seconds=round(px.send_s, 1), pause_s=px.pause,
                            client_closed_events=px.n_events('client_closed'), accepts=px.n_events('accept'))
        res['block_frames_s2c'] = sum(1 for m in px.msglog if m[1] == 's2c' and m[2] == 'block')
        checks = {
            'client_completed_chain': res['client_height'] >= H,
            'zero_Timeout_downloading_block_lines': res['timeout_lines'] == 0,
            'zero_gate_off_overdue_lines': res['overdue_lines'] == 0,
            'no_disconnect(proxy_saw_no_client_close, one accept)':
                px.n_events('client_closed') == 0 and px.n_events('accept') == 1,
            'goodput_>=_8KiB/s': res['proxy']['link_goodput_Bps'] >= 8 * 1024,
            'reverse_batch_delivered(>=2_frames)': px.reversed_frames >= 2,
        }
        return verdict(res, checks)
    finally:
        if px:
            px.stop()
        cleanup()
        json.dump(res, open(os.path.join(root, 'result.json'), 'w'), indent=1, default=str)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('arm', choices=['makechain', 'cmpct', 'cmpct-neg', 'a10', 'all'])
    ap.add_argument('--drip-at', type=int, default=85, help='second (after the partial) of the single keepalive growth byte; 0 = pure silence')
    ap.add_argument('--obs', type=int, default=235,
                    help='observation window after the partial frame (s); must exceed T=120 s')
    ap.add_argument('--tag', default='r1')
    a = ap.parse_args()
    os.makedirs(ROOT, exist_ok=True)
    out = []
    try:
        if a.arm in ('makechain', 'all'):
            makechain()
        if a.arm in ('a10', 'all'):
            out.append(arm_a10(a.tag))
        if a.arm in ('cmpct', 'all'):
            out.append(arm_cmpct(a.tag, a.obs, drip_at=a.drip_at))
        if a.arm in ('cmpct-neg', 'all'):
            out.append(arm_cmpct(a.tag, min(a.obs, 150), neg=True, base=33000))
    finally:
        cleanup()
    for r in out:
        print(json.dumps(r, indent=1, default=str))
        print(f"RESULT {r['arm']} {'PASS' if r['PASS'] else 'FAIL'} {r['checks']}")
    return 0 if all(r['PASS'] for r in out) else 1


if __name__ == '__main__':
    sys.exit(main())
