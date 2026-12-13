#!/usr/bin/env python3
"""
adoption_census.py -- deduplicated peer-version census across the Dilithion seed fleet.

WHY THIS EXISTS
    A chain-relaunch governance rule needs to know what fraction of the network runs
    a fixed release. Reading `getpeerinfo` from ONE seed answers a different, weaker
    question: "what does one capped, non-random peer sample look like right now."
    This tool polls every reachable seed on both chains, deduplicates peers that are
    connected to more than one seed, and reports the fleet-wide version distribution
    together with an explicit statement of what it cannot measure.

    Read the CAVEATS below and printed in every run. They are not boilerplate.
    This produces NODE COUNTS. The risk actually being managed by a relaunch gate is
    the new chain being out-mined by unpatched holdouts, which is a HASHPOWER
    property. Node counts are a weak, sybil-inflatable proxy for hashpower.

USAGE
    python3 adoption_census.py
    python3 adoption_census.py --json
    python3 adoption_census.py --threshold 80 --min-version v4.5.2
    python3 adoption_census.py --threshold 80 --min-version v4.5.2 --json

EXIT CODES (threshold mode only; without --threshold the tool always exits 0)
    0   threshold met on every chain that returned data
    1   threshold NOT met on at least one chain
    2   cannot evaluate -- no seed answered for at least one chain
        (deliberately distinct from 1: "we measured and it failed" and "we failed to
        measure" must never look alike to a governance gate. Any non-zero blocks.)

Python 3, standard library only. Read-only: issues getpeerinfo and nothing else.
"""

import argparse
import base64
import http.client
import json
import re
import socket
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

# --------------------------------------------------------------------------------------
# Fleet definition
# --------------------------------------------------------------------------------------

SEEDS = [
    # name,  host,             DIL rpc, DilV rpc
    ("SYD", "134.199.159.83", 8332, 9332),
    ("LDN", "167.172.56.119", 8332, 9332),
    ("SGP", "165.22.103.114", 8332, 9332),
    ("NYC", "138.197.68.128", 8332, 9332),  # expected to be unreachable from some vantage points
]

CHAINS = ("DIL", "DilV")

RPC_USER = "rpc"
RPC_PASS = "rpc"
RPC_HEADER = ("X-Dilithion-RPC", "1")

SEED_IPS = {host for _, host, _, _ in SEEDS}

CAVEATS = [
    "NODE COUNTS, NOT HASHPOWER. The risk a relaunch gate manages is the new chain being "
    "out-mined by unpatched holdouts -- that is a hashpower property. A node running the "
    "fixed release may contribute no hashpower; one holdout may contribute a great deal. "
    "Do not read these percentages as a share of mining power.",

    "PEERS NOT CONNECTED TO ANY SEED ARE INVISIBLE. This censuses the seeds' peer sets, "
    "not the network. Nodes peered only with each other are absent from these numbers "
    "entirely, and nothing here bounds how many there are.",

    "NON-LISTENING / NAT'd NODES ARE UNDERCOUNTED. Inbound-only miners appear only while "
    "they hold a live connection to a seed we polled; nodes behind NAT that dial out "
    "intermittently can be missed completely.",

    "SYBIL-INFLATABLE. Peer counts are cheap to fake -- one operator can present many IPs, "
    "each advertising any version string it likes. subver is self-reported and "
    "unauthenticated. A party wanting to show high adoption can manufacture it for the "
    "price of some IP addresses.",

    "A SEED'S PEER SET IS CAPPED AND NOT A RANDOM SAMPLE. Connection slots are finite and "
    "filled by arrival order, topology and uptime, so long-lived and well-connected nodes "
    "are over-represented relative to the network. This is a convenience sample, not a "
    "census frame, and no confidence interval can honestly be put on it.",

    "DEDUPLICATION IS BY IP. Distinct IPs belonging to one operator (multiple egress "
    "addresses, VPN/CDN exit ranges, a subnet of rented hosts) still count separately, so "
    "the unique-peer total is an UPPER bound on the number of distinct operators.",
]

# --------------------------------------------------------------------------------------
# Version handling -- semantic, never lexical
# --------------------------------------------------------------------------------------

# Accepts 4, 4.5, 4.5.2, v4.5.2, v4.3.4-pre-cut-baseline, v4.5.2+build
_VERSION_RE = re.compile(r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+](.+))?$")


def parse_subver(subver):
    """Extract the version token from a subver string like '/Dilithion:v4.5.2/'.

    Returns the raw token ('v4.5.2', 'dev', 'v4.3.4-pre-cut-baseline') or None.
    """
    if not isinstance(subver, str):
        return None
    core = subver.strip().strip("/").strip()
    if not core:
        return None
    if ":" in core:
        core = core.split(":", 1)[1].strip()
    return core or None


def version_key(token):
    """Sortable key for semantic comparison, or None if the token is not a version.

    Key shape: ((major, minor, patch), suffix_rank)
      suffix_rank is (1,) for a plain release and (0, prerelease) for a pre-release, so
      4.3.4-pre-cut-baseline < 4.3.4, per semver. Position 0 of the suffix tuple is always
      an int, so tuple comparison never mixes types.

    This is a NUMERIC compare, deliberately not a string compare. Lexically:
      'v4.0.18' < 'v4.0.9'  (wrong: 18 > 9)
      'v4.4.5'  > 'v4.5.2'  is False lexically but the ordering '4.10' vs '4.9' fails too.
    Numeric field-wise comparison is the only correct one.
    """
    if not token:
        return None
    m = _VERSION_RE.match(token.strip())
    if not m:
        return None
    nums = tuple(int(m.group(i)) if m.group(i) is not None else 0 for i in (1, 2, 3))
    pre = m.group(4)
    return (nums, (1,) if pre is None else (0, pre))


def version_ge(token, floor_token):
    """True iff token >= floor_token semantically.

    An unparseable token (e.g. 'dev') yields False -- conservative, because a governance
    gate must never be satisfied by a version string it could not actually understand.
    """
    a, b = version_key(token), version_key(floor_token)
    if a is None or b is None:
        return False
    return a >= b


def _lowest_token(tokens):
    """Lowest of a set of version tokens; unparseable tokens sort lowest of all."""
    return min(tokens, key=lambda t: (version_key(t) is not None, version_key(t) or ((0, 0, 0), (0,)), t))


# --------------------------------------------------------------------------------------
# Peer identity
# --------------------------------------------------------------------------------------


def peer_ip(addr):
    """Dedup key: the bare IP from a getpeerinfo `addr` field.

    `addr` looks like '203.0.113.10:46858 (services=0x.., time=0)' or
    '[2001:db8::1]:8444 (..)'.

    We key on IP ONLY, never ip:port. Example: host 203.0.113.10 appears on all
    three reachable seeds as :46858, :40740 and :52144 -- an inbound peer's source port is
    an ephemeral per-connection port, so ip:port would count one miner three times, which
    is precisely the overcount this tool exists to remove. The same host can also hold two
    simultaneous connections to a SINGLE seed (e.g. 203.0.113.11, 203.0.113.12),
    which ip:port would likewise double-count. Only outbound seed-to-seed links carry the
    canonical listen port 8444.
    """
    if not isinstance(addr, str):
        return None
    tok = addr.split(" ", 1)[0].strip()
    if not tok:
        return None
    if tok.startswith("["):  # [v6]:port
        end = tok.find("]")
        if end != -1:
            return tok[1:end].lower()
        return tok.lower()
    if tok.count(":") > 1:  # bare IPv6, no port
        return tok.lower()
    if ":" in tok:
        return tok.rsplit(":", 1)[0].lower()
    return tok.lower()


# Addresses that identify nothing. A peer carrying one of these cannot be deduplicated:
# we cannot tell whether ten such records are ten distinct nodes or one node ten times.
UNIDENTIFIABLE_IPS = {"::", "0.0.0.0", "0:0:0:0:0:0:0:0", ""}


def is_identifiable(ip):
    """False for peers whose address field identifies no host.

    Observed live on LDN's DilV node: ten peer records with addr '[::]:0
    (services=0x0, time=0)' -- the IPv6 unspecified address, port zero, no services.
    The node is reporting connections for which it holds no valid address record.

    Such records are EXCLUDED from the deduplicated census and reported separately,
    rather than being collapsed to one peer (which would undercount by up to 10x) or
    counted individually (which would let one seed's bookkeeping bug inflate a
    governance percentage). Both alternatives are guesses; exclusion is a measurement.
    """
    return ip is not None and ip not in UNIDENTIFIABLE_IPS


# --------------------------------------------------------------------------------------
# RPC
# --------------------------------------------------------------------------------------


def rpc_call(host, port, method, timeout):
    """Read-only JSON-RPC call.

    Returns (result, None) on success or (None, error_string) on any failure.
    Never raises -- every seed failure must degrade into a reported unreachable, not a
    crash, because a partial census is still useful and a crashed census is not.

    Uses http.client rather than urllib.request DELIBERATELY: urllib.request's
    Request.add_header() normalises names with str.capitalize(), turning
    'X-Dilithion-RPC' into 'X-dilithion-rpc'. HTTP header names are
    case-insensitive per RFC 7230 s3.2, but http.client transmits names verbatim
    and is the reliable transport across node versions.
    """
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": []})
    cred = base64.b64encode(("%s:%s" % (RPC_USER, RPC_PASS)).encode()).decode()
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Basic " + cred,
        RPC_HEADER[0]: RPC_HEADER[1],
    }
    conn = None
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("POST", "/", body, headers)
        resp = conn.getresponse()
        status = resp.status
        raw = resp.read()
    except socket.timeout:
        return None, "timeout after %gs" % timeout
    except (socket.gaierror, ConnectionRefusedError, OSError) as e:
        return None, "unreachable (%s)" % e
    except Exception as e:  # never crash the census on one seed
        return None, "%s: %s" % (type(e).__name__, e)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    if status in (401, 403):
        return None, "auth/CSRF rejected (HTTP %d)" % status
    if status != 200:
        return None, "HTTP %d" % status

    try:
        doc = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return None, "malformed response (not JSON, %d bytes)" % len(raw)
    if not isinstance(doc, dict):
        return None, "malformed response (JSON is %s, not an object)" % type(doc).__name__
    if doc.get("error"):
        err = doc["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        return None, "RPC error: %s" % msg
    if "result" not in doc:
        return None, "malformed response (no result field)"
    return doc["result"], None


# --------------------------------------------------------------------------------------
# Census
# --------------------------------------------------------------------------------------


def census_chain(chain, timeout):
    """Poll every seed for one chain; return per-seed and deduplicated fleet results."""
    port_index = 0 if chain == "DIL" else 1
    per_seed = []
    # ip -> {"versions": Counter(token or None), "seen_on": set(seed names)}
    fleet = defaultdict(lambda: {"versions": Counter(), "seen_on": set()})

    for name, host, dil_port, dilv_port in SEEDS:
        port = (dil_port, dilv_port)[port_index]
        result, err = rpc_call(host, port, "getpeerinfo", timeout)
        entry = {
            "seed": name, "host": host, "port": port,
            "ok": False, "error": err,
            "records": 0, "versioned_records": 0, "unversioned_records": 0,
            "unidentifiable_records": 0, "unique_ips": 0, "versions": {},
        }
        if err is not None:
            per_seed.append(entry)
            continue
        if not isinstance(result, list):
            entry["error"] = ("malformed getpeerinfo (expected list, got %s)"
                              % type(result).__name__)
            per_seed.append(entry)
            continue

        entry["ok"] = True
        seen_here = set()
        vc = Counter()
        for rec in result:
            if not isinstance(rec, dict):
                continue  # malformed element -- skip it, do not crash
            entry["records"] += 1
            ip = peer_ip(rec.get("addr"))
            token = parse_subver(rec.get("subver"))
            if token:
                entry["versioned_records"] += 1
                vc[token] += 1
            else:
                entry["unversioned_records"] += 1
            if not is_identifiable(ip):
                # Cannot be attributed to a host; excluded from dedup, reported separately.
                entry["unidentifiable_records"] += 1
                continue
            seen_here.add(ip)
            fleet[ip]["seen_on"].add(name)
            fleet[ip]["versions"][token] += 1

        entry["unique_ips"] = len(seen_here)
        entry["versions"] = dict(vc)
        per_seed.append(entry)

    answered = [e for e in per_seed if e["ok"]]

    # Resolve exactly one version per unique IP.
    # If a host reported different versions to different seeds (an upgrade in flight, or a
    # spoofed subver), take the LOWEST: a governance gate must not be talked upward by a
    # disagreeing sample.
    resolved = {}
    conflicts = []
    unversioned_ips = []
    for ip, info in fleet.items():
        tokens = [t for t in info["versions"] if t]
        if not tokens:
            unversioned_ips.append(ip)
            continue
        distinct = sorted(set(tokens))
        if len(distinct) > 1:
            conflicts.append({"ip": ip, "reported": distinct,
                              "seen_on": sorted(info["seen_on"])})
        resolved[ip] = _lowest_token(distinct)

    dist = Counter(resolved.values())
    total_unique_versioned = len(resolved)

    def prevalence(item):
        token, count = item
        k = version_key(token)
        # most prevalent first; ties broken by descending version, unparseable last
        return (-count, k is None, [-n for n in (k[0] if k else (0, 0, 0))], token)

    version_rows = []
    for token, count in sorted(dist.items(), key=prevalence):
        version_rows.append({
            "version": token,
            "count": count,
            "pct": (100.0 * count / total_unique_versioned) if total_unique_versioned else 0.0,
            "parseable": version_key(token) is not None,
        })

    multi_seed = sum(1 for i in fleet.values() if len(i["seen_on"]) > 1)

    return {
        "chain": chain,
        "seeds_total": len(SEEDS),
        "seeds_answered": len(answered),
        "seeds_answered_names": [e["seed"] for e in answered],
        "seeds_failed": [{"seed": e["seed"], "error": e["error"]}
                         for e in per_seed if not e["ok"]],
        "per_seed": per_seed,
        "naive_sum_records": sum(e["records"] for e in answered),
        "naive_sum_versioned_records": sum(e["versioned_records"] for e in answered),
        "naive_sum_unique_ips_per_seed": sum(e["unique_ips"] for e in answered),
        "unidentifiable_records": sum(e["unidentifiable_records"] for e in answered),
        "unique_peers": len(fleet),
        "unique_versioned_peers": total_unique_versioned,
        "unique_unversioned_peers": len(unversioned_ips),
        "peers_seen_on_multiple_seeds": multi_seed,
        "seed_ips_counted": sorted(ip for ip in fleet if ip in SEED_IPS),
        "version_conflicts": sorted(conflicts, key=lambda c: c["ip"]),
        "distribution": version_rows,
        "_resolved": resolved,  # stripped before JSON emit
    }


def evaluate_threshold(chain_result, min_version, threshold):
    resolved = chain_result["_resolved"]
    total = len(resolved)
    meeting = [ip for ip, tok in resolved.items() if version_ge(tok, min_version)]
    pct = (100.0 * len(meeting) / total) if total else 0.0
    evaluable = chain_result["seeds_answered"] > 0 and total > 0
    return {
        "min_version": min_version,
        "threshold_pct": threshold,
        "unique_versioned_peers": total,
        "peers_at_or_above": len(meeting),
        "peers_below_or_unparseable": total - len(meeting),
        "pct_at_or_above": pct,
        "evaluable": evaluable,
        "met": bool(evaluable and pct >= threshold),
    }


# --------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------


def strip_private(obj):
    if isinstance(obj, dict):
        return {k: strip_private(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [strip_private(v) for v in obj]
    return obj


def wrap(text, width, indent):
    words, lines, cur = text.split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w) if cur else w
    if cur:
        lines.append(cur)
    return ("\n" + indent).join(lines)


def print_human(report, out=None):
    out = out or sys.stdout.write
    out("=" * 78 + "\n")
    out("DILITHION ADOPTION CENSUS   %s\n" % report["generated_utc"])
    out("measures: unique peer NODE COUNTS by self-reported version,\n")
    out("          deduplicated by IP across all reachable seeds\n")
    out("=" * 78 + "\n")

    for chain, c in report["chains"].items():
        out("\n" + "-" * 78 + "\n")
        out("CHAIN: %s\n" % chain)
        out("-" * 78 + "\n")
        out("Seeds answered: %d of %d" % (c["seeds_answered"], c["seeds_total"]))
        if c["seeds_answered_names"]:
            out("  [%s]" % ", ".join(c["seeds_answered_names"]))
        out("\n")
        for f in c["seeds_failed"]:
            out("  NOT REACHED: %-4s %s\n" % (f["seed"], f["error"]))

        if c["seeds_answered"] == 0:
            out("\n  NO DATA -- every seed failed for this chain. Nothing is measurable.\n")
            continue

        out("\nPer-seed sample (shows the sampling spread):\n")
        out("  %-5s %-18s %8s %10s %10s %9s\n"
            % ("SEED", "HOST", "RECORDS", "VERSIONED", "UNIQUE IP", "NO-ADDR"))
        for e in c["per_seed"]:
            if not e["ok"]:
                out("  %-5s %-18s %8s %10s %10s %9s\n"
                    % (e["seed"], e["host"], "-", "-", "-", "-"))
            else:
                out("  %-5s %-18s %8d %10d %10d %9d\n"
                    % (e["seed"], e["host"], e["records"], e["versioned_records"],
                       e["unique_ips"], e["unidentifiable_records"]))
        if c["unidentifiable_records"]:
            out("  NO-ADDR = peer records whose addr identifies no host (e.g. '[::]:0').\n")
            out("            %d such record(s) EXCLUDED from the census below: they cannot\n"
                % c["unidentifiable_records"])
            out("            be told apart, so they are neither merged nor counted.\n")

        out("\nDeduplication (naive summing double-counts peers shared between seeds):\n")
        out("  naive sum of per-seed records .............. %d\n" % c["naive_sum_records"])
        out("  naive sum of per-seed unique IPs ........... %d\n"
            % c["naive_sum_unique_ips_per_seed"])
        out("  DEDUPLICATED unique peers (by IP) .......... %d\n" % c["unique_peers"])
        out("  ... of which carry a version string ........ %d\n"
            % c["unique_versioned_peers"])
        if c["unique_unversioned_peers"]:
            out("  ... with NO version string (excluded) ...... %d\n"
                % c["unique_unversioned_peers"])
        out("  peers seen on more than one seed ........... %d\n"
            % c["peers_seen_on_multiple_seeds"])
        if c["naive_sum_records"]:
            infl = 100.0 * (c["naive_sum_records"] - c["unique_peers"]) / c["naive_sum_records"]
            out("  naive counting would have overstated by ... %.1f%%\n" % infl)
        if c["seed_ips_counted"]:
            out("  (includes %d of our own seed node(s): %s)\n"
                % (len(c["seed_ips_counted"]), ", ".join(c["seed_ips_counted"])))

        out("\nVersion distribution across %d unique versioned peers:\n"
            % c["unique_versioned_peers"])
        out("  %-34s %7s %8s\n" % ("VERSION", "COUNT", "SHARE"))
        for r in c["distribution"]:
            flag = "" if r["parseable"] else "   <- not a parseable version"
            out("  %-34s %7d %7.1f%%%s\n" % (r["version"], r["count"], r["pct"], flag))

        if c["version_conflicts"]:
            out("\n  WARNING -- %d peer(s) reported DIFFERENT versions to different seeds\n"
                % len(c["version_conflicts"]))
            out("  (mid-upgrade, or a spoofed subver). Lowest reported version was used:\n")
            for k in c["version_conflicts"][:10]:
                out("    %-18s %s  (seen on %s)\n"
                    % (k["ip"], " / ".join(k["reported"]), ", ".join(k["seen_on"])))

        if "threshold" in c:
            t = c["threshold"]
            out("\nGOVERNANCE CHECK  >= %s\n" % t["min_version"])
            out("  peers at or above .......... %d of %d\n"
                % (t["peers_at_or_above"], t["unique_versioned_peers"]))
            out("  measured share ............. %.1f%%\n" % t["pct_at_or_above"])
            out("  required threshold ......... %.1f%%\n" % t["threshold_pct"])
            if not t["evaluable"]:
                out("  VERDICT .................... CANNOT EVALUATE (no data)\n")
            else:
                out("  VERDICT .................... %s\n" % ("MET" if t["met"] else "NOT MET"))

    if "threshold_summary" in report:
        s = report["threshold_summary"]
        out("\n" + "=" * 78 + "\n")
        out("OVERALL GATE: %s   (exit %d)\n" % (s["verdict"], s["exit_code"]))
        out("=" * 78 + "\n")

    out("\n" + "!" * 78 + "\n")
    out("CAVEATS -- READ BEFORE QUOTING ANY NUMBER ABOVE IN A GOVERNANCE DECISION\n")
    out("!" * 78 + "\n")
    for i, cav in enumerate(CAVEATS, 1):
        out("  %d. %s\n" % (i, wrap(cav, 72, "     ")))
    out("\n  Confidence in this run rests on how many seeds answered. A census from 1 of 4\n")
    out("  seeds is a materially weaker claim than 4 of 4; the per-chain header states\n")
    out("  which, and that figure should be quoted alongside any percentage above.\n")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Deduplicated peer-version census across the Dilithion seed fleet.",
        epilog="Read-only. Issues only getpeerinfo. Changes nothing on any node.",
    )
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--threshold", type=float, metavar="X",
                    help="required percentage of unique peers at or above --min-version")
    ap.add_argument("--min-version", metavar="V",
                    help="version floor, e.g. v4.5.2 (semantic compare, not lexical)")
    ap.add_argument("--timeout", type=float, default=15.0,
                    help="per-RPC timeout in seconds (default 15)")
    ap.add_argument("--chain", choices=list(CHAINS), action="append",
                    help="limit to one chain (repeatable); default is both")
    ap.add_argument("--self-test", action="store_true",
                    help="run built-in version-comparison and dedup unit checks and exit")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    if (args.threshold is None) != (args.min_version is None):
        ap.error("--threshold and --min-version must be given together")
    if args.min_version is not None and version_key(args.min_version) is None:
        ap.error("--min-version %r is not a parseable version" % args.min_version)

    chains = args.chain or list(CHAINS)

    report = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "adoption_census.py",
        "measures": "unique peer NODE COUNTS by self-reported version, deduplicated by IP "
                    "across all reachable seeds",
        "dedup_key": "peer IP address (NOT ip:port -- inbound source ports are ephemeral "
                     "and differ per seed for the same host)",
        "caveats": CAVEATS,
        "chains": {},
    }

    exit_code = 0
    for chain in chains:
        c = census_chain(chain, args.timeout)
        if args.threshold is not None:
            c["threshold"] = evaluate_threshold(c, args.min_version, args.threshold)
        report["chains"][chain] = c

    if args.threshold is not None:
        results = [report["chains"][ch]["threshold"] for ch in chains]
        if any(not r["evaluable"] for r in results):
            exit_code, verdict = 2, "CANNOT EVALUATE -- a chain returned no usable data"
        elif all(r["met"] for r in results):
            exit_code, verdict = 0, "MET on all measured chains"
        else:
            exit_code, verdict = 1, "NOT MET"
        report["threshold_summary"] = {
            "verdict": verdict,
            "exit_code": exit_code,
            "chains": {ch: report["chains"][ch]["threshold"]["met"] for ch in chains},
        }

    if args.json:
        print(json.dumps(strip_private(report), indent=2, sort_keys=False))
    else:
        print_human(report)

    return exit_code


# --------------------------------------------------------------------------------------
# Built-in checks (offline; no network)
# --------------------------------------------------------------------------------------


def self_test():
    fails = []

    def check(name, cond):
        print("  %-58s %s" % (name, "PASS" if cond else "FAIL"))
        if not cond:
            fails.append(name)

    print("version ordering (a lexical compare gets these wrong):")
    check("v4.5.2 > v4.5.0", version_key("v4.5.2") > version_key("v4.5.0"))
    check("v4.5.0 > v4.4.5", version_key("v4.5.0") > version_key("v4.4.5"))
    check("v4.4.5 > v4.0.18", version_key("v4.4.5") > version_key("v4.0.18"))
    check("v4.0.18 > v4.0.9   (LEXICAL SAYS FALSE)",
          version_key("v4.0.18") > version_key("v4.0.9"))
    check("v4.10.0 > v4.9.0   (LEXICAL SAYS FALSE)",
          version_key("v4.10.0") > version_key("v4.9.0"))
    check("v4.0.18 < v4.4.5   (LEXICAL SAYS '4.0.18'<'4.4.5' -- right by luck)",
          version_key("v4.0.18") < version_key("v4.4.5"))
    check("v4.3.4-pre-cut-baseline < v4.3.4 (semver pre-release)",
          version_key("v4.3.4-pre-cut-baseline") < version_key("v4.3.4"))
    check("v4.3.4-pre-cut-baseline > v4.3.3",
          version_key("v4.3.4-pre-cut-baseline") > version_key("v4.3.3"))
    check("v4.5 == v4.5.0 (missing fields default to 0)",
          version_key("v4.5") == version_key("v4.5.0"))
    check("'dev' is unparseable", version_key("dev") is None)

    print("\nfull observed fleet ordering, ascending:")
    observed = ["v4.5.2", "v4.0.18", "v4.4.5", "v4.2.0", "v4.5.0",
                "v4.4.4", "v4.3.4-pre-cut-baseline", "v4.4.0"]
    ordered = sorted(observed, key=version_key)
    print("   semantic: %s" % " < ".join(ordered))
    print("   lexical : %s" % " < ".join(sorted(observed)))
    expect = ["v4.0.18", "v4.2.0", "v4.3.4-pre-cut-baseline", "v4.4.0",
              "v4.4.4", "v4.4.5", "v4.5.0", "v4.5.2"]
    check("semantic ordering of all 8 observed versions is correct", ordered == expect)

    # IMPORTANT, and a trap for anyone validating against production data only:
    # on the exact set of versions currently live on the network, a LEXICAL sort happens
    # to produce the SAME order. Every numeric field in use is a single digit except the
    # 18 in v4.0.18, and that only appears where an earlier field has already decided the
    # comparison. So today's data cannot distinguish a correct implementation from a
    # broken one -- a lexical compare would "pass" against the live fleet and then be
    # silently wrong the day a v4.5.10 or v4.10.x ships. The discriminating cases below
    # are therefore the actual proof, and they must stay in the suite.
    print("\n   NOTE: on today's live version set, lexical order coincides with semantic")
    print("         (%s), so live data alone proves nothing. The discriminating cases:"
          % ("it does" if sorted(observed) == expect else "it does not"))
    disc = ["v4.5.2", "v4.5.10", "v4.0.9", "v4.0.18", "v4.9.0", "v4.10.0"]
    disc_sem = sorted(disc, key=version_key)
    disc_lex = sorted(disc)
    print("         semantic: %s" % " < ".join(disc_sem))
    print("         lexical : %s" % " < ".join(disc_lex))
    check("semantic order of discriminating set is correct",
          disc_sem == ["v4.0.9", "v4.0.18", "v4.5.2", "v4.5.10", "v4.9.0", "v4.10.0"])
    check("lexical order of discriminating set is WRONG (so ours is not lexical)",
          disc_lex != disc_sem)

    print("\nthreshold semantics:")
    check("v4.5.2 >= v4.5.2", version_ge("v4.5.2", "v4.5.2"))
    check("v4.5.0 NOT >= v4.5.2", not version_ge("v4.5.0", "v4.5.2"))
    check("v4.0.18 NOT >= v4.5.2", not version_ge("v4.0.18", "v4.5.2"))
    check("unparseable 'dev' NOT >= v4.5.2 (conservative)",
          not version_ge("dev", "v4.5.2"))

    print("\nsubver parsing:")
    check("/Dilithion:v4.5.2/ -> v4.5.2", parse_subver("/Dilithion:v4.5.2/") == "v4.5.2")
    check("/Dilithion:dev/ -> dev", parse_subver("/Dilithion:dev/") == "dev")
    check("empty -> None", parse_subver("") is None)
    check("missing (None) -> None", parse_subver(None) is None)
    check("garbage type -> None", parse_subver(12345) is None)

    print("\ndedup key extraction:")
    check("ipv4:port + services blob -> bare ip",
          peer_ip("203.0.113.10:46858 (services=0x1, time=0)") == "203.0.113.10")
    check("same host, different ephemeral port -> same key",
          peer_ip("203.0.113.10:40740 (services=0x1, time=0)")
          == peer_ip("203.0.113.10:52144 (services=0x1, time=0)"))
    check("outbound canonical 8444 -> same key as inbound ephemeral",
          peer_ip("165.22.103.114:8444 (x)") == peer_ip("165.22.103.114:60058 (x)"))
    check("bracketed ipv6 -> bare v6", peer_ip("[2001:db8::1]:8444 (x)") == "2001:db8::1")
    check("bare ipv6, no port -> itself", peer_ip("2001:db8::1") == "2001:db8::1")
    check("malformed addr -> None", peer_ip(None) is None)
    check("empty addr -> None", peer_ip("") is None)

    print("\ndedup arithmetic on a synthetic three-seed sample:")
    recs = [("A", "1.1.1.1:100"), ("A", "1.1.1.1:200"), ("A", "2.2.2.2:300"),
            ("B", "1.1.1.1:400"), ("B", "2.2.2.2:500"), ("B", "3.3.3.3:600"),
            ("C", "1.1.1.1:700")]
    naive = len(recs)
    uniq = len({peer_ip(a) for _, a in recs})
    check("naive sum is 7", naive == 7)
    check("deduplicated is 3", uniq == 3)
    check("dedup strictly reduces the count", uniq < naive)

    print("\n%s" % ("ALL SELF-TESTS PASSED" if not fails
                    else "FAILURES: %s" % ", ".join(fails)))
    return 0 if not fails else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write("\ninterrupted\n")
        sys.exit(130)
