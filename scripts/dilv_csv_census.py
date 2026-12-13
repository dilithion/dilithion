#!/usr/bin/env python3
"""
dilv_csv_census.py -- LOCAL census of BIP-68 time-type OP_CHECKSEQUENCEVERIFY
outputs in the DilV UTXO set (activation proposal Q3, D-DIL-2026-09-24-7).

Q3 keeps v4.6.0's rejection of time-type relative locks at H_act only if no
unspent DilV output needs one: no scriptPubKey that pushes a number with bit 22
set (and bit 31 clear) before OP_CSV (0xb2). A non-zero count is a funds
question for the release owner. This script reports it; it never decides it.

--chain dil runs the same census on a copy of a DIL mainnet chainstate (same
utxo_set.cpp layout): it only relabels the result ("census":
"dil-time-type-csv") and, with --rpc-port, expects chain "mainnet". The
default (--chain dilv) output is unchanged.

LOCAL ONLY. It never contacts a seed. Two inputs:

  --dump FILE     the output of scripts/dilv_utxo_dump.cpp `dump`, run on a
                  COPY of a DilV chainstate (never a live node's directory).
                  Lines: R (UTXO whose script holds a 0xb2 byte, or every UTXO
                  with --all), A (undo-prefixed key that also decodes as a
                  UTXO), U / P (applied blocks / undo-proven path), S (summary).
  --rpc-port N    a node on 127.0.0.1 only (cookie file or --rpc-user/--rpc-pass):
                  walks getblockhash + getblock(verbosity 2) over 0..tip, then
                  gettxout for each CSV output. For a local node you started on
                  a copy, with networking and the wallet off.

OUTPUT: one JSON line on stdout: datadir label, snapshot height/hash, UTXOs
scanned, CSV outputs by class, the time-type outpoints, and what the snapshot
does NOT cover (heights above it are UNMEASURED, never "zero").

EXIT CODES
  0  census ran; 0 time-type and 0 unclassifiable CSV outputs
  1  census ran; time-type (or unclassifiable) CSV outputs exist: a funds
     question for the release owner, listed in the JSON
  2  self-test failed, or the input could not be measured (inconsistent dump,
     non-canonical snapshot, RPC failure). NEVER a pass.

SELF-TEST (runs before every census; a failure exits 2):
  classifier arms (time / block / small-int / disabled / negative / data 0xb2 /
  non-push / truncated), the dump-file pipeline with a synthetic time-type
  record (must count exactly 1) and without it (must count 0), summary
  consistency arms (count mismatch, bad records, missing summary, truncated
  record list, seed hash absent: all UNMEASURABLE), and with --tool the same
  two arms end to end through the decoder on a real LevelDB fixture (mkdb)
  that also carries an undo record hiding a time-type script, which must NOT
  be counted.
"""

import argparse
import base64
import http.client
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

OP_CSV = 0xb2
OP_CLTV = 0xb1


class Unmeasurable(Exception):
    pass


# --------------------------------------------------------------------------
# classifier
# --------------------------------------------------------------------------
def parse(script):
    """List of (opcode, pushdata_or_None[, small_int]). None on a malformed push."""
    out = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 0x4b:
            if i + op > n:
                return None
            out.append((op, script[i:i + op]))
            i += op
        elif op == 0x4c:
            if i + 1 > n:
                return None
            ln = script[i]
            i += 1
            if i + ln > n:
                return None
            out.append((op, script[i:i + ln]))
            i += ln
        elif op == 0x4d:
            if i + 2 > n:
                return None
            ln = script[i] | (script[i + 1] << 8)
            i += 2
            if i + ln > n:
                return None
            out.append((op, script[i:i + ln]))
            i += ln
        elif op == 0x4e:
            if i + 4 > n:
                return None
            ln = int.from_bytes(script[i:i + 4], "little")
            i += 4
            if i + ln > n:
                return None
            out.append((op, script[i:i + ln]))
            i += ln
        elif op == 0x00:
            out.append((op, b""))
        elif op == 0x4f:
            out.append((op, None, -1))
        elif 0x51 <= op <= 0x60:
            out.append((op, None, op - 0x50))
        else:
            out.append((op, None))
    return out


def scriptnum(b):
    if len(b) == 0:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        v &= ~(0x80 << (8 * (len(b) - 1)))
        v = -v
    return v


def classify(script):
    """CSV classes in a script: 'time','block','disabled','negative','indeterminate','malformed'."""
    ops = parse(script)
    res = []
    if ops is None:
        return ["malformed"] if OP_CSV in script else []
    for k, e in enumerate(ops):
        if e[0] != OP_CSV:
            continue
        if k == 0:
            res.append("indeterminate")
            continue
        prev = ops[k - 1]
        if len(prev) == 3:
            val = prev[2]
        elif prev[1] is not None:
            if len(prev[1]) > 5:
                res.append("indeterminate")
                continue
            val = scriptnum(prev[1])
        else:
            res.append("indeterminate")
            continue
        if val < 0:
            res.append("negative")
        elif val & (1 << 31):
            res.append("disabled")
        elif val & (1 << 22):
            res.append("time")
        else:
            res.append("block")
    return res


CLASSES = ("time", "block", "disabled", "negative", "indeterminate", "malformed")
# Classes that leave the Q3 condition unproven: a time lock, or a lock whose
# type the script does not pin (the spender could supply a time-type value).
BLOCKING = ("time", "indeterminate", "malformed")


def template(spk_hex):
    if len(spk_hex) == 50 and spk_hex.startswith("76a914") and spk_hex.endswith("88ac"):
        return "p2pkh"
    if len(spk_hex) == 46 and spk_hex.startswith("a914") and spk_hex.endswith("87"):
        return "p2sh"
    if spk_hex.startswith("6a"):
        return "op_return"
    return "other"


# --------------------------------------------------------------------------
# census over a decoder dump
# --------------------------------------------------------------------------
def census_dump(lines, seed_hash=None):
    recs, amb, undo, summ = [], [], set(), None
    for ln in lines:
        x = ln.rstrip("\r\n").split("\t")
        if x[0] in ("R", "A"):
            if len(x) != 7:
                raise Unmeasurable("malformed %s line: %r" % (x[0], ln[:120]))
            rec = (x[1], int(x[2]), int(x[3]), int(x[4]), int(x[5]), x[6])
            (recs if x[0] == "R" else amb).append(rec)
        elif x[0] == "U":
            undo.add(x[1])
        elif x[0] == "S":
            if summ is not None:
                raise Unmeasurable("two summary lines")
            summ = json.loads(x[1])
    if summ is None:
        raise Unmeasurable("no summary line: the decoder did not finish")
    if summ.get("bad_records", 1) != 0:
        raise Unmeasurable("decoder reported %s undecodable records" % summ.get("bad_records"))
    if not summ.get("stats_present"):
        raise Unmeasurable("chainstate has no utxo_stats record")
    if summ["utxos"] != summ["stats_nUTXOs"] or summ["value_sum"] != summ["stats_total"]:
        raise Unmeasurable("decoded %d UTXOs / %d value but utxo_stats says %d / %d"
                           % (summ["utxos"], summ["value_sum"], summ["stats_nUTXOs"], summ["stats_total"]))
    if len(recs) not in (summ["utxos"], summ["b2_records"]):
        raise Unmeasurable("record list truncated: %d R lines, summary says b2=%d utxos=%d"
                           % (len(recs), summ["b2_records"], summ["utxos"]))
    all_mode = len(recs) == summ["utxos"] and len(recs) != summ["b2_records"]
    if not all_mode and any(OP_CSV not in bytes.fromhex(r[5]) for r in recs):
        raise Unmeasurable("a b2-only dump holds a record without the 0xb2 byte")
    if all_mode:
        b2 = sum(1 for r in recs if OP_CSV in bytes.fromhex(r[5]))
        if b2 != summ["b2_records"]:
            raise Unmeasurable("summary b2_records=%d but %d records hold 0xb2" % (summ["b2_records"], b2))

    by = {c: 0 for c in CLASSES}
    listed = {c: [] for c in BLOCKING}
    csv_outputs = 0
    templates = {}
    for r in recs:
        if all_mode:
            t = template(r[5])
            templates[t] = templates.get(t, 0) + 1
        cl = classify(bytes.fromhex(r[5]))
        if cl:
            csv_outputs += 1
        for c in cl:
            by[c] += 1
            if c in listed:
                listed[c].append({"txid": r[0], "n": r[1], "height": r[2], "value": r[4], "spk": r[5]})
    amb_blocking = []
    for r in amb:
        cl = classify(bytes.fromhex(r[5]))
        if any(c in BLOCKING for c in cl):
            amb_blocking.append({"key_txid": r[0], "n": r[1], "height": r[2], "spk": r[5], "classes": cl})

    blocks = summ.get("blocks") or {}
    height = summ["stats_height"]
    tip_hash = blocks.get("tip_hash") or None
    canonical = None
    if seed_hash:
        if tip_hash:
            ok = seed_hash == tip_hash
            how = "seed hash at the snapshot height == the undo-proven tip in the snapshot's block index"
        elif undo:
            ok = seed_hash in undo
            how = "seed hash at the snapshot height is among the blocks the chainstate applied (its undo records)"
            if ok:
                tip_hash = seed_hash
        else:
            raise Unmeasurable("--seed-hash given but the dump has neither a tip hash nor undo records")
        canonical = {"seed_hash": seed_hash, "match": ok, "method": how}
        if not ok:
            raise Unmeasurable("snapshot is NOT on the seed's chain at height %d (%s)" % (height, how))
    blocking = by["time"] + by["indeterminate"] + by["malformed"] + len(amb_blocking)
    return {
        "snapshot": {"height": height, "tip_hash": tip_hash,
                     "tip_time": blocks.get("tip_time"), "applied_blocks": summ.get("undo_records"),
                     "path_to_genesis_ok": blocks.get("path_to_genesis_ok"),
                     "path_missing_undo": blocks.get("path_missing_undo")},
        "canonical_check": canonical,
        "utxos_scanned": summ["utxos"],
        "value_sum": summ["value_sum"],
        "records_with_b2_byte": summ["b2_records"],
        "dump_mode": "all" if all_mode else "b2-only",
        "script_templates": templates if all_mode else None,
        "csv_outputs": csv_outputs,
        "csv_by_class": by,
        "time_type_outpoints": listed["time"],
        "unclassifiable_outpoints": listed["indeterminate"] + listed["malformed"],
        "ambiguous_undo_prefixed": {"count": summ.get("ambiguous", 0), "blocking": amb_blocking},
        "blocking_count": blocking,
    }


# --------------------------------------------------------------------------
# census over a LOCAL node (127.0.0.1 only)
# --------------------------------------------------------------------------
class LocalRPC:
    READ_ONLY = {"getblockchaininfo", "getblockhash", "getblock", "gettxout"}

    def __init__(self, port, auth):
        self.port = port
        self.auth = "Basic " + base64.b64encode(auth.encode()).decode()
        self.conn = None

    def call(self, m, p):
        if m not in self.READ_ONLY:
            raise RuntimeError("refusing non-read-only RPC " + m)
        last = None
        for attempt in range(5):
            try:
                if self.conn is None:
                    self.conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p})
                self.conn.request("POST", "/", body, {"Authorization": self.auth, "X-Dilithion-RPC": "1",
                                                      "Content-Type": "application/json"})
                r = self.conn.getresponse()
                j = json.loads(r.read())
                if j.get("error"):
                    raise RuntimeError(str(j["error"]))
                return j["result"]
            except Exception as e:
                last = e
                try:
                    self.conn.close()
                except Exception:
                    pass
                self.conn = None
                time.sleep(0.5 * (attempt + 1))
        raise Unmeasurable("local RPC %s failed: %s" % (m, last))


RPC_CHAIN_NAME = {"dilv": "dilv", "dil": "mainnet"}  # getblockchaininfo "chain" (ChainParams::GetNetworkName)


def census_rpc(rpc, seed_hash=None, chain="dilv"):
    info = rpc.call("getblockchaininfo", {})
    if info.get("chain") != RPC_CHAIN_NAME[chain]:
        raise Unmeasurable("local node reports chain %r, not %s" % (info.get("chain"), RPC_CHAIN_NAME[chain]))
    tip, tiphash = info["blocks"], info["bestblockhash"]
    if seed_hash and seed_hash != tiphash:
        raise Unmeasurable("local node tip %s != seed hash %s at height %d" % (tiphash, seed_hash, tip))
    by = {c: 0 for c in CLASSES}
    listed = {c: [] for c in BLOCKING}
    outputs = csv_outputs = 0
    for h in range(0, tip + 1):
        b = rpc.call("getblock", {"hash": rpc.call("getblockhash", {"height": h})["blockhash"], "verbosity": 2})
        for tx in b.get("tx", []):
            for o in tx.get("vout", []):
                outputs += 1
                spk = o.get("scriptPubKey", "")
                spk = spk.get("hex", "") if isinstance(spk, dict) else spk
                cl = classify(bytes.fromhex(spk))
                if cl:
                    csv_outputs += 1
                for c in cl:
                    if c in listed:
                        ref = {"txid": tx["txid"], "n": o.get("n"), "height": h, "spk": spk}
                        ref["unspent"] = rpc.call("gettxout", {"txid": tx["txid"], "n": o.get("n")}) not in (None, {})
                        listed[c].append(ref)
                    else:
                        by[c] += 1
    live = {c: [r for r in listed[c] if r["unspent"]] for c in BLOCKING}
    for c in BLOCKING:
        by[c] = len(live[c])
    return {
        "snapshot": {"height": tip, "tip_hash": tiphash},
        "canonical_check": {"seed_hash": seed_hash, "match": True} if seed_hash else None,
        "utxos_scanned": None, "outputs_walked": outputs, "csv_outputs": csv_outputs,
        "csv_by_class": by, "time_type_outpoints": live["time"],
        "unclassifiable_outpoints": live["indeterminate"] + live["malformed"],
        "spent_blocking_outputs": sum(len(listed[c]) - len(live[c]) for c in BLOCKING),
        "blocking_count": sum(len(v) for v in live.values()),
    }


# --------------------------------------------------------------------------
# self-test (controls that can fail, in both directions)
# --------------------------------------------------------------------------
P2PKH = bytes([0x76, 0xa9, 0x14]) + bytes(20) + bytes([0x88, 0xac])
P2PKH_B2 = bytes([0x76, 0xa9, 0x14]) + bytes([0xb2] * 20) + bytes([0x88, 0xac])  # 0xb2 as DATA


def push_num(v):
    b = v.to_bytes((v.bit_length() + 8) // 8, "little")
    return bytes([len(b)]) + b


T_TIME = push_num(0x00400001) + bytes([OP_CSV, 0x75]) + P2PKH
T_BLOCK = push_num(10) + bytes([OP_CSV, 0x75]) + P2PKH
T_SMALL = bytes([0x5a, OP_CSV, 0x75]) + P2PKH                      # OP_10 CSV
T_DISABLED = bytes([5]) + (0x80400000).to_bytes(5, "little") + bytes([OP_CSV, 0x75]) + P2PKH
T_NEG = bytes([0x4f, OP_CSV, 0x75]) + P2PKH                        # OP_1NEGATE CSV
T_NONPUSH = bytes([0x76, OP_CSV, 0x75]) + P2PKH                    # OP_DUP CSV
T_TRUNC = bytes([0x4c, 0x30, OP_CSV])                              # PUSHDATA1 past the end


def fake_dump(spks, stats_n=None, bad=0, drop_summary=False, drop_record=False, mode="b2"):
    lines = []
    total = 0
    b2 = 0
    for i, s in enumerate(spks):
        total += 1000 + i
        has = OP_CSV in s
        b2 += has
        if has or mode == "all":
            lines.append("R\t%064x\t%d\t%d\t0\t%d\t%s" % (i + 1, i, 5000 - i, 1000 + i, s.hex()))
    if drop_record and lines:
        lines.pop()
    summ = {"utxos": len(spks), "value_sum": total, "b2_records": b2, "undo_records": 1, "ambiguous": 0,
            "bad_records": bad, "stats_present": True,
            "stats_nUTXOs": len(spks) if stats_n is None else stats_n, "stats_total": total,
            "stats_height": 5000, "blocks": None}
    if not drop_summary:
        lines.append("S\t" + json.dumps(summ))
    return lines


def expect_unmeasurable(fn):
    try:
        fn()
        return False
    except Unmeasurable:
        return True


def tool_arm(tool, wsl, spks):
    """mkdb a real LevelDB fixture with the decoder, dump it, census it."""
    cmd = shlex.split(tool, posix=(os.name != "nt"))
    d = tempfile.mkdtemp(prefix="csv_census_fx_")
    try:
        db = os.path.join(d, "fx")

        def tp(p):
            if not wsl:
                return p
            p = os.path.abspath(p).replace("\\", "/")
            return "/mnt/%s%s" % (p[0].lower(), p[2:])
        r = subprocess.run(cmd + ["mkdb", tp(db), "5000"] + [s.hex() for s in spks],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Unmeasurable("mkdb failed (rc %d): %s" % (r.returncode, r.stderr.strip()[:200]))
        r = subprocess.run(cmd + ["dump", tp(db)], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Unmeasurable("dump failed (rc %d): %s" % (r.returncode, r.stderr.strip()[:200]))
        return census_dump(r.stdout.splitlines())
    finally:
        shutil.rmtree(d, ignore_errors=True)


def self_test(tool=None, wsl=False):
    res = []

    def arm(name, ok):
        res.append((name, bool(ok)))

    arm("time-type push before CSV is 'time'", classify(T_TIME) == ["time"])
    arm("height push before CSV is 'block'", classify(T_BLOCK) == ["block"])
    arm("OP_10 before CSV is 'block'", classify(T_SMALL) == ["block"])
    arm("bit-31 push before CSV is 'disabled'", classify(T_DISABLED) == ["disabled"])
    arm("OP_1NEGATE before CSV is 'negative'", classify(T_NEG) == ["negative"])
    arm("non-push before CSV is 'indeterminate'", classify(T_NONPUSH) == ["indeterminate"])
    arm("truncated push with 0xb2 is 'malformed'", classify(T_TRUNC) == ["malformed"])
    arm("plain P2PKH has no CSV", classify(P2PKH) == [])
    arm("0xb2 bytes inside a pushed hash are NOT CSV", classify(P2PKH_B2) == [])

    pos = [T_TIME, T_BLOCK, P2PKH_B2, P2PKH]
    neg = [T_BLOCK, P2PKH_B2, P2PKH]
    for mode in ("b2", "all"):
        try:
            r = census_dump(fake_dump(pos, mode=mode))
            arm("[%s dump] synthetic time-type record counted as exactly 1" % mode,
                r["csv_by_class"]["time"] == 1 and len(r["time_type_outpoints"]) == 1
                and r["blocking_count"] == 1 and r["utxos_scanned"] == 4)
        except Unmeasurable as e:
            arm("[%s dump] synthetic time-type record counted as exactly 1 (%s)" % (mode, e), False)
        try:
            r = census_dump(fake_dump(neg, mode=mode))
            arm("[%s dump] without it: 0 time-type, block-type still seen" % mode,
                r["csv_by_class"]["time"] == 0 and r["csv_by_class"]["block"] == 1 and r["blocking_count"] == 0)
        except Unmeasurable as e:
            arm("[%s dump] without it: 0 time-type (%s)" % (mode, e), False)
    arm("UTXO count != utxo_stats is UNMEASURABLE", expect_unmeasurable(lambda: census_dump(fake_dump(pos, stats_n=5))))
    arm("undecodable records are UNMEASURABLE", expect_unmeasurable(lambda: census_dump(fake_dump(pos, bad=1))))
    arm("missing summary is UNMEASURABLE", expect_unmeasurable(lambda: census_dump(fake_dump(pos, drop_summary=True))))
    arm("truncated record list is UNMEASURABLE",
        expect_unmeasurable(lambda: census_dump(fake_dump(pos, drop_record=True))))
    arm("seed hash not in the snapshot is UNMEASURABLE",
        expect_unmeasurable(lambda: census_dump(fake_dump(neg) + ["U\t" + "ab" * 32], seed_hash="cd" * 32)))
    try:
        r = census_dump(fake_dump(neg) + ["U\t" + "ab" * 32], seed_hash="ab" * 32)
        arm("seed hash among the applied blocks is accepted", r["canonical_check"]["match"] is True)
    except Unmeasurable as e:
        arm("seed hash among the applied blocks is accepted (%s)" % e, False)

    if tool:
        try:
            r = tool_arm(tool, wsl, pos)
            arm("[decoder+LevelDB fixture] time-type counted as exactly 1 (undo trap ignored)",
                r["csv_by_class"]["time"] == 1 and r["utxos_scanned"] == 4 and r["blocking_count"] == 1)
        except Unmeasurable as e:
            arm("[decoder+LevelDB fixture] time-type counted as exactly 1 (%s)" % e, False)
        try:
            r = tool_arm(tool, wsl, neg)
            arm("[decoder+LevelDB fixture] without it: 0 time-type (undo trap ignored)",
                r["csv_by_class"]["time"] == 0 and r["utxos_scanned"] == 3 and r["blocking_count"] == 0)
        except Unmeasurable as e:
            arm("[decoder+LevelDB fixture] without it: 0 time-type (%s)" % e, False)
    ok = all(g for _, g in res)
    for name, g in res:
        sys.stderr.write("  SELF-TEST %-76s %s\n" % (name, "ok" if g else "WRONG"))
    sys.stderr.write("SELFTEST %s (%d arms%s)\n" % ("PASS" if ok else "FAIL", len(res),
                                                   "" if tool else "; decoder arms NOT run: no --tool"))
    return ok, len(res), bool(tool)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--dump", metavar="FILE", help="decoder output for a COPY of a DilV chainstate")
    src.add_argument("--rpc-port", type=int, help="a LOCAL node on 127.0.0.1")
    ap.add_argument("--rpc-cookie", help="cookie file for --rpc-port")
    ap.add_argument("--rpc-user", default="rpc")
    ap.add_argument("--rpc-pass", default="rpc")
    ap.add_argument("--chain", choices=("dilv", "dil"), default="dilv",
                    help="which chain the chainstate copy / local node belongs to (default dilv)")
    ap.add_argument("--datadir", default="", help="label: which datadir the snapshot was copied from")
    ap.add_argument("--seed-hash", help="the seed's block hash at the snapshot height (canonical check)")
    ap.add_argument("--live-tip", type=int, help="the live tip, to state the heights NOT covered")
    ap.add_argument("--tool", help="decoder command (e.g. 'path/dilv_utxo_dump.exe') for the end-to-end control")
    ap.add_argument("--wsl", action="store_true", help="--tool is a WSL command: translate fixture paths")
    ap.add_argument("--self-test", action="store_true", help="run the self-test only")
    a = ap.parse_args()

    ok, arms, e2e = self_test(a.tool, a.wsl)
    if not ok:
        print(json.dumps({"selftest": "FAIL"}))
        return 2
    if a.self_test:
        print(json.dumps({"selftest": "PASS", "arms": arms, "decoder_arms_run": e2e}))
        return 0
    try:
        if a.dump:
            with open(a.dump, encoding="utf-8") as f:
                out = census_dump(f, a.seed_hash)
            source = {"kind": "decoder-dump", "file": os.path.abspath(a.dump)}
        elif a.rpc_port:
            auth = open(a.rpc_cookie).read().strip() if a.rpc_cookie else "%s:%s" % (a.rpc_user, a.rpc_pass)
            out = census_rpc(LocalRPC(a.rpc_port, auth), a.seed_hash, a.chain)
            source = {"kind": "local-rpc", "port": a.rpc_port}
        else:
            ap.error("one of --dump / --rpc-port / --self-test is required")
    except (Unmeasurable, OSError, ValueError) as e:
        print(json.dumps({"selftest": "PASS", "verdict": "UNMEASURABLE", "reason": str(e)}))
        return 2
    h = out["snapshot"]["height"]
    out = dict({"census": "%s-time-type-csv" % a.chain, "selftest": "PASS", "decoder_arms_run": e2e,
                "datadir": a.datadir, "source": source}, **out)
    out["not_covered"] = ("heights %d..%d (live tip) are UNMEASURED: %d blocks" % (h + 1, a.live_tip, a.live_tip - h)
                          if a.live_tip and a.live_tip > h else "heights above %d are UNMEASURED" % h)
    out["verdict"] = ("ZERO time-type and ZERO unclassifiable CSV outputs at height %d" % h
                      if out["blocking_count"] == 0 else
                      "%d time-type or unclassifiable CSV output(s): a funds question for the release owner" % out["blocking_count"])
    print(json.dumps(out))
    return 0 if out["blocking_count"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
