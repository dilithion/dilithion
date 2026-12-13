#!/usr/bin/env python3
"""
check_activation_runway.py -- AC-10 tag-time gate for the v4.6.0 activation
heights (D-DIL-2026-09-24-7; closes ACTIVATION-HEIGHT-REPIN-HAS-NO-MACHINE for
ChainParams::v460ActivationHeight).

WHAT IT CHECKS. For DIL mainnet and DilV, with H_act read from
src/core/chainparams.cpp (the value the tag would ship):

    H_act - tip  >=  ceil(28 * max(rate_7d, rate_14d))

rate_Nd is the measured blocks per day over the N days ending at the agreed
tip (block header timestamps; the window starts at a height h0 with
time(h0) <= tip_time - N days < time(h0 + 1)). The ceiling is computed in
exact integer arithmetic. A height with fewer than 28 days of runway fails the
tag and must be re-pinned (proposal section 3.1: tip_at_cut + ceil(28 * max
rate), rounded up to the next 1,000).

THE SEEDS. Every seed is asked once (getblockchaininfo). A seed ANSWERS only
if the reply carries `chain` (a string naming this chain), `blocks` (a
non-negative integer) and `bestblockhash` (64 hex digits). A missing, null or
mistyped field EXCLUDES the seed; it is never counted. Every failed or
excluded seed is printed with the reason, and at least MIN_ANSWERING_SEEDS = 3
of the 4 must answer or the run is UNMEASURABLE. (NYC's RPC rejects the
script's rpc:rpc credential today, so 3 of 4 is the most the gate can ask for;
one more failure is a refusal, never a skip.)

THE TIP. The agreed height T is the second-highest tip among answering seeds.
At least two seeds must hold the same block hash at T, and that group must be
strictly the largest: a tie (2-2) is UNMEASURABLE, and a seed whose hash at T
cannot be read is UNMEASURABLE (never skipped). A lagging seed cannot drag T
down. The runway is measured from the HIGHEST tip any seed reported (>= T, so
never more lenient than T), and that highest tip must be within 12 blocks of T.

FRESHNESS (wall clock). The agreed tip's header time must be no more than
MAX_TIP_AGE_S = 3 h older than this machine's clock and no more than
MAX_TIP_FUTURE_S = 2 h ahead of it (the consensus MAX_FUTURE_BLOCK_TIME).
Seeds that all agree on a stale chain are refused. A chain that has really
stalled for 3 h is refused too: its rate is no forecast. The check trusts this
machine's clock; a wrong local clock is outside what it can see.

HOW IT MEASURES. Read-only JSON-RPC on the seeds (getblockchaininfo,
getblockhash, getblock ONLY; anything else is refused before it is sent),
reached over ssh because the seeds bind RPC to 127.0.0.1. Nothing is written
anywhere. Seeds: NYC, LDN, SGP, SYD (DIL RPC 8332, DilV RPC 9332).
  - The windows are searched on one agreeing seed (the primary). Every getblock
    reply must echo the requested hash AND height; a missing or different
    field is UNMEASURABLE.
  - CROSS-CHECK: the hash and header time at every height that enters the rate
    (T, and h0 and h0 + 1 of each window, so the crossing itself is confirmed)
    must be reported identically by a SECOND agreeing seed. Any difference is
    UNMEASURABLE. A second seed that fails (RPC) is printed and the next
    agreeing seed is tried; none left is UNMEASURABLE.
  - One global rate limiter spans every call: consecutive calls start at least
    2.0 s apart (<= 0.5 calls/s). --min-interval may raise it, never lower it.
  - A hard cap on calls per run (--max-calls, default 300). Reaching it makes
    the run UNMEASURABLE, never a pass.
  - Every block time and hash is cached per seed, and the window starts are
    found by interpolation with a bisection fallback, so a run costs a few
    dozen calls per chain (the cross-check adds 9).

THE HEIGHTS (chainparams.cpp, read lexically, fail-closed). Comments and the
contents of string / character / raw-string literals are stripped first (line
splices in // comments included). Then, in live code: ChainParams::<Factory>()
must be defined exactly once; it must not sit inside an open preprocessor
conditional; its body must hold no #if/#ifdef/#ifndef/#else/#elif/#endif and
no directive other than a quoted #include, whose file is read and must not
name the field, reassign or return `params`, or hold any directive; the field
must appear exactly once in the body, as `params.v460ActivationHeight = N;` at
the top level of the body, N a plain decimal literal (no named constant,
expression, suffix, digit separator or octal); the body's only return is
`return params;`; `params` is never reassigned; and no #define/#undef in the
file names the field, `params` or ChainParams. Anything else is UNMEASURABLE.
NOT COMPLETE: a lexical read cannot see a macro from a header or a helper that
writes the field through a reference. The complete read is a compiled helper
that links chainparams and prints the values; it is not built in this round.

CSV CENSUS (--census-json [CHAIN=]FILE, repeatable, CHAIN dil or dilv; a bare
FILE means dilv). The time-type CSV census is not measured here: it runs
locally with scripts/dilv_csv_census.py [--chain dil] on a copy of that chain's
chainstate. Each census given GATES its own chain (exit 2 unless all hold): the
file reads and its last non-empty line parses as a JSON object; selftest ==
"PASS"; the verdict is a MEASURED zero ("ZERO time-type ..."); census ==
"<CHAIN>-time-type-csv" (a label for the other chain is refused); utxos_scanned
> 0; csv_by_class time, indeterminate and malformed == 0; blocking_count == 0;
no time-type or unclassifiable outpoints listed; canonical_check.match is
true; the snapshot height is at or below THAT chain's agreed tip and at most
CENSUS_MAX_LAG_DAYS = 28 days of blocks (at that chain's measured max rate)
behind it; and the snapshot hash equals the hash BOTH that chain's primary and
confirming seed report at that height. A census for a chain this run did not
measure is refused; one chain named twice is bad arguments (exit 2). It prints
each snapshot height against that chain's H_act and agreed tip. NEVER
COMPLETE: outputs created after the snapshot (and every block up to H_act, not
yet mined) are not covered by any census; the gap is printed. A --rpc-port
census (utxos_scanned null) cannot pass this gate.
A CENSUS IS MANDATORY FOR EXIT 0 (D-DIL-2026-09-24-7's
Q3 condition, applied at the tag). A chain this run measured but gave no
census is printed CENSUS MISSING, and a run that would otherwise exit 0 exits
2. A SHORT run keeps exit 1 and a NON-CERTIFYING run keeps exit 3; neither is
a tag pass.

EXIT CODES.
    0  every chain has >= 28 days of runway, the heights were read from this
       repo's chainparams.cpp, both chains were measured, each chain's census
       (--census-json dil=FILE and dilv=FILE, both REQUIRED) was GATED OK, and
       (with --control) every control came out as required
    1  at least one chain is short: RE-PIN before tagging
    2  could not measure: fewer than 3 answering seeds, no strict majority of
       >= 2 agreeing seeds, a stale or future tip, a cross-check difference,
       an unbound getblock reply, RPC failure, the call cap, a height not
       readable from chainparams.cpp, a refused census, a census MISSING for
       a measured chain (when the run would otherwise exit 0), a --control
       that did not come out as required, bad arguments, or any uncaught
       error. NEVER a pass.
    3  NON-CERTIFYING: the measurement passed but the run judged
       caller-supplied inputs (--height CHAIN=H, --chainparams naming another
       file, or --chain measuring only one chain). Not a tag pass.

CONTROLS.
    --self-test   synthetic seeds through the SAME seed / transport / limiter /
                  verdict / census / CLI code with a fake clock (monotonic and
                  wall): runway verdict, exact boundary, max(7d, 14d) in both
                  orders, fractional ceiling; seeds (3-of-4 minimum, fresh seeds
                  unreachable leaving a stale pair, missing / null / mistyped
                  chain, missing blocks / bestblockhash, 2-2 split, lagging and
                  ahead seeds); freshness (all seeds stale, age and future
                  bounds on both sides); cross-check (primary or confirming
                  seed lies about a timestamp, reply omits height, reply for
                  another hash); the chainparams reader (the live file, and
                  fixtures with a commented / string / #if 0 copy of a factory,
                  a commented assignment, conditionals inside and around the
                  factory, a named constant, octal, a second return, a
                  reassigned params, #includes); the census gate (missing,
                  corrupt, UNMEASURABLE, empty, time > 0, unclassifiable, stale,
                  off-chain, above-tip, and a good one); the mandatory census at
                  exit 0 (none, one chain only, stale, vacuous, both good); the
                  CLI (overrides exit
                  3, bad --height / --min-interval / --max-calls exit 2, an
                  uncaught error exits 2); the limiter, the call cap, the
                  read-only whitelist, the window search on jittered timestamps,
                  and --control against broken verdicts.
    --control     in the SAME live run, at no extra RPC cost, judge
                  H = agreed tip + 1000 (must FAIL) and the exact boundary
                  (tip + need must PASS, tip + need - 1 must FAIL) per chain.
    --height CHAIN=H   judge H instead of the chainparams value: NON-CERTIFYING,
                  never exit 0 (3 when it would have passed).
"""

import argparse
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import traceback

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CHAINPARAMS = os.path.join(REPO, "src", "core", "chainparams.cpp")
SEEDS = {
    "NYC": "138.197.68.128",
    "LDN": "167.172.56.119",
    "SGP": "165.22.103.114",
    "SYD": "134.199.159.83",
}
CHAINS = {
    # name: (ChainParams factory in chainparams.cpp, RPC port, accepted "chain" names, rough blocks/day)
    "dil": ("Mainnet", 8332, ("mainnet", "main"), 360),
    "dilv": ("DilV", 9332, ("dilv",), 290),
}
RUNWAY_DAYS = 28
DAY = 86400
MIN_INTERVAL_S = 2.0          # <= 0.5 calls/s, across every call in the run
DEFAULT_MAX_CALLS = 300
MAX_TIP_LAG = 12              # blocks between the agreed height and the highest reported tip
CONTROL_OFFSET = 1000
READ_ONLY = frozenset({"getblockchaininfo", "getblockhash", "getblock"})
MIN_ANSWERING_SEEDS = 3       # of the 4 seeds; a failed or excluded seed never counts
MAX_TIP_AGE_S = 3 * 3600      # the agreed tip's header time may be at most 3 h behind this machine's clock
MAX_TIP_FUTURE_S = 2 * 3600   # ... and at most 2 h ahead of it (consensus MAX_FUTURE_BLOCK_TIME)
CENSUS_DEFAULT_CHAIN = "dilv"  # a bare --census-json FILE is the DilV census (compatibility)
CENSUS_MAX_LAG_DAYS = 28      # a census snapshot more than 28 days of blocks behind the agreed tip is stale
CENSUS_CLASSES = ("time", "block", "disabled", "negative", "indeterminate", "malformed")
CENSUS_BLOCKING = ("time", "indeterminate", "malformed")
FIELD = "v460ActivationHeight"
HEX64 = re.compile(r"[0-9a-fA-F]{64}")
EXIT_TEXT = {0: "RUNWAY OK", 1: "RUNWAY SHORT: re-pin before tagging", 2: "COULD NOT MEASURE: not a pass",
             3: "NON-CERTIFYING: the measurement passed for caller-supplied inputs; NOT a tag pass"}


class Unmeasurable(Exception):
    pass


class CrossCheckMismatch(Unmeasurable):
    pass


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def norm_hash(v, who):
    if not isinstance(v, str) or not HEX64.fullmatch(v):
        raise Unmeasurable("%s is not a 64-hex-digit block hash (%r)" % (who, v))
    return v.lower()


# --------------------------------------------------------------------------
# chainparams.cpp (lexical, fail-closed; see THE HEIGHTS in the header)
# --------------------------------------------------------------------------
COND_DIRECTIVES = frozenset({"if", "ifdef", "ifndef", "else", "elif", "elifdef", "elifndef", "endif"})
RAW_PREFIXES = ("R", "u8R", "uR", "UR", "LR")


def _line_of(src, i):
    return src.count("\n", 0, i) + 1


def _scan_quoted(src, i, q):
    j = i + 1
    while j < len(src):
        ch = src[j]
        if ch == "\\":
            j += 2
            continue
        if ch == q:
            return j
        if ch == "\n":
            break
        j += 1
    raise Unmeasurable("unterminated %s literal at line %d" % ("string" if q == '"' else "character",
                                                               _line_of(src, i)))


def code_only(src):
    """`src` with every comment and the contents of every string / char / raw
    string literal replaced by spaces. Newlines are kept, so offsets and line
    numbers are unchanged. Unterminated comments or literals are UNMEASURABLE."""
    out = list(src)
    n = len(src)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = src[i]
        if c == "/" and src.startswith("//", i):
            j = i
            while True:
                e = src.find("\n", j)
                if e < 0:
                    e = n
                    break
                k = e - 1
                if k >= 0 and src[k] == "\r":
                    k -= 1
                if k >= i + 2 and src[k] == "\\":      # a line splice carries the comment onto the next line
                    j = e + 1
                    continue
                break
            blank(i, e)
            i = e
            continue
        if c == "/" and src.startswith("/*", i):
            e = src.find("*/", i + 2)
            if e < 0:
                raise Unmeasurable("unterminated /* comment at line %d" % _line_of(src, i))
            blank(i, e + 2)
            i = e + 2
            continue
        if c == '"':
            k = i - 1
            while k >= 0 and (src[k].isalnum() or src[k] == "_"):
                k -= 1
            if src[k + 1:i] in RAW_PREFIXES:
                m = re.compile(r'"([^()\\\s"]{0,16})\(').match(src, i)
                if not m:
                    raise Unmeasurable("malformed raw string literal at line %d" % _line_of(src, i))
                close = ")" + m.group(1) + '"'
                e = src.find(close, m.end())
                if e < 0:
                    raise Unmeasurable("unterminated raw string literal at line %d" % _line_of(src, i))
                blank(m.end(), e)
                i = e + len(close)
                continue
            e = _scan_quoted(src, i, '"')
            blank(i + 1, e)
            i = e + 1
            continue
        if c == "'":
            k = i - 1
            while k >= 0 and (src[k].isalnum() or src[k] in "_'."):
                k -= 1
            tok = src[k + 1:i]
            if tok and tok[0].isdigit():                   # a digit separator (114'000), not a literal
                i += 1
                continue
            e = _scan_quoted(src, i, "'")
            blank(i + 1, e)
            i = e + 1
            continue
        i += 1
    return "".join(out)


def _directive(line):
    m = re.match(r"\s*(?:#|%:)\s*([A-Za-z_]*)", line)
    return m.group(1) if m else None


def _match_brace(code, i, what):
    depth = 0
    for j in range(i, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return j
    raise Unmeasurable("unbalanced braces in %s" % what)


def _read_source(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise Unmeasurable("cannot read %s: %s" % (path, e))


def _check_included(inc, where):
    code = code_only(_read_source(inc))
    for k, ln in enumerate(code.split("\n"), 1):
        if _directive(ln) is not None:
            raise Unmeasurable("%s (included %s) line %d holds a preprocessor directive" % (inc, where, k))
    for pat, why in ((r"\b%s\b" % FIELD, "names " + FIELD), (r"\bparams\s*=(?!=)", "reassigns params"),
                     (r"\breturn\b", "holds a return")):
        mm = re.search(pat, code)
        if mm:
            raise Unmeasurable("%s (included %s) line %d %s" % (inc, where, _line_of(code, mm.start()), why))
    depth = 0
    for ch in code:
        depth += (ch == "{") - (ch == "}")
        if depth < 0:
            break
    if depth != 0:
        raise Unmeasurable("%s (included %s) has unbalanced braces" % (inc, where))


def locate_activation_height(factory, path=None):
    """(value, line) of `params.v460ActivationHeight = N;` in ChainParams::<factory>()."""
    path = path or DEFAULT_CHAINPARAMS
    src = _read_source(path)
    code = code_only(src)
    lines, srclines = code.split("\n"), src.split("\n")
    name = os.path.basename(path)
    for k, ln in enumerate(lines, 1):
        if _directive(ln) in ("define", "undef") and re.search(r"\b(%s|params|ChainParams)\b" % FIELD, ln):
            raise Unmeasurable("%s:%d: a #define/#undef names %s, params or ChainParams" % (name, k, FIELD))
    sig = re.compile(r"\bChainParams\s+ChainParams\s*::\s*%s\s*\(\s*\)" % re.escape(factory))
    found = list(sig.finditer(code))
    if len(found) != 1:
        raise Unmeasurable("ChainParams::%s() is found %d times in the live code of %s (comments and literals "
                           "stripped); need exactly 1" % (factory, len(found), path))
    start, sig_end = found[0].start(), found[0].end()
    depth = 0
    for k, ln in enumerate(lines[:_line_of(code, start) - 1], 1):
        d = _directive(ln)
        if d in ("if", "ifdef", "ifndef"):
            depth += 1
        elif d == "endif":
            depth -= 1
            if depth < 0:
                raise Unmeasurable("%s:%d: #endif without #if" % (name, k))
    if depth:
        raise Unmeasurable("%s:%d: ChainParams::%s() sits inside %d open preprocessor conditional(s)"
                           % (name, _line_of(code, start), factory, depth))
    mb = re.match(r"\s*\{", code[sig_end:])
    if not mb:
        raise Unmeasurable("%s:%d: ChainParams::%s() is not followed by its body" % (name, _line_of(code, start), factory))
    open_i = sig_end + mb.end() - 1
    close_i = _match_brace(code, open_i, "%s()" % factory)
    body = code[open_i:close_i + 1]
    first = _line_of(code, open_i)
    for k, ln in enumerate(body.split("\n")):
        d = _directive(ln)
        if d is None:
            continue
        at = first + k
        if d in COND_DIRECTIVES:
            raise Unmeasurable("%s:%d: preprocessor conditional #%s inside %s(): the shipped value would depend "
                               "on the build" % (name, at, d, factory))
        if d == "include":
            mi = re.match(r'\s*(?:#|%:)\s*include\s*"([^"]+)"', srclines[at - 1])
            if not mi:
                raise Unmeasurable("%s:%d: #include inside %s() is not a quoted local file" % (name, at, factory))
            _check_included(os.path.join(os.path.dirname(os.path.abspath(path)), mi.group(1)),
                            "at %s:%d in %s()" % (name, at, factory))
            continue
        raise Unmeasurable("%s:%d: directive #%s inside %s()" % (name, at, d, factory))
    occ = [mm.start() for mm in re.finditer(r"\b%s\b" % FIELD, body)]
    if len(occ) != 1:
        raise Unmeasurable("%s appears %d times in the live code of %s() in %s; need exactly one assignment"
                           % (FIELD, len(occ), factory, name))
    at = first + body.count("\n", 0, occ[0])
    ma = re.compile(r"\bparams\s*\.\s*%s\s*=(?!=)\s*([^;{}]*);" % FIELD).search(body)
    if not ma:
        raise Unmeasurable("%s:%d: the only %s reference in %s() is not `params.%s = <literal>;`"
                           % (name, at, FIELD, factory, FIELD))
    if body.count("{", 0, ma.start()) - body.count("}", 0, ma.start()) != 1:
        raise Unmeasurable("%s:%d: the %s assignment is inside a nested block of %s()" % (name, at, FIELD, factory))
    value = ma.group(1).strip()
    if not re.fullmatch(r"0|[1-9][0-9]*", value):
        raise Unmeasurable("%s:%d: %s() assigns %s = %r: not a plain decimal integer literal (a named constant, "
                           "expression, suffix, digit separator or octal is not read lexically)"
                           % (name, at, factory, FIELD, value))
    rets = [(mm.start(), mm.group(1).strip()) for mm in re.finditer(r"\breturn\b([^;]*);", body)]
    if (len(rets) != 1 or rets[0][1] != "params"
            or body.count("{", 0, rets[0][0]) - body.count("}", 0, rets[0][0]) != 1):
        raise Unmeasurable("%s: %s() must have exactly one return, `return params;`, at the top of its body "
                           "(found %s)" % (name, factory, [r for _, r in rets]))
    mr = re.search(r"\bparams\s*=(?!=)", body)
    if mr:
        raise Unmeasurable("%s:%d: %s() reassigns params" % (name, first + body.count("\n", 0, mr.start()), factory))
    return int(value), at


def read_activation_height(factory, path=None):
    return locate_activation_height(factory, path)[0]


# --------------------------------------------------------------------------
# rate limiter + call cap + read-only transport (one per run, shared by all seeds)
# --------------------------------------------------------------------------
class RateLimiter:
    def __init__(self, min_interval=MIN_INTERVAL_S, max_calls=DEFAULT_MAX_CALLS,
                 clock=time.monotonic, sleep=time.sleep):
        if min_interval < MIN_INTERVAL_S:
            raise ValueError("min interval %.2f s is below the %.1f s floor" % (min_interval, MIN_INTERVAL_S))
        self.min_interval, self.max_calls = min_interval, max_calls
        self.clock, self.sleep = clock, sleep
        self.last = None
        self.calls = 0
        self.starts = []

    def acquire(self):
        if self.calls >= self.max_calls:
            raise Unmeasurable("RPC call cap reached (%d calls): not a pass" % self.max_calls)
        now = self.clock()
        if self.last is not None and now - self.last < self.min_interval:
            self.sleep(self.min_interval - (now - self.last))
            now = self.clock()
        self.last = now
        self.calls += 1
        self.starts.append(now)


class Transport:
    def __init__(self, limiter, backend):
        self.limiter, self.backend = limiter, backend

    def call(self, seed, method, params):
        if method not in READ_ONLY:
            raise RuntimeError("refusing non-read-only RPC " + method)
        self.limiter.acquire()
        return self.backend(seed, method, params)


def ssh_backend(seed, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    remote = ("curl -s --max-time 10 --user rpc:rpc -H 'X-Dilithion-RPC: 1' "
              "-H 'content-type:application/json' --data-binary @- http://127.0.0.1:%d/" % seed.port)
    try:
        out = subprocess.run(["ssh", "-o", "ConnectTimeout=8", "-o", "BatchMode=yes",
                              "root@" + seed.ip, remote],
                             input=body.encode(), capture_output=True, timeout=40)
    except Exception as e:
        raise Unmeasurable("%s: ssh failed: %s" % (seed.name, e))
    if out.returncode != 0:
        raise Unmeasurable("%s: ssh/curl exit %d: %s" % (seed.name, out.returncode,
                                                         out.stderr.decode(errors="replace").strip()[:300]))
    try:
        j = json.loads(out.stdout)
    except Exception:
        raise Unmeasurable("%s: unparsable RPC reply: %r" % (seed.name, out.stdout[:200]))
    if not isinstance(j, dict):
        raise Unmeasurable("%s: RPC reply is not an object: %r" % (seed.name, out.stdout[:200]))
    if j.get("error"):
        raise Unmeasurable("%s: RPC %s error: %s" % (seed.name, method, j["error"]))
    if "result" not in j:
        raise Unmeasurable("%s: RPC %s reply has no result" % (seed.name, method))
    return j["result"]


class Seed:
    """One seed on one chain. Every hash and time is cached: no height is asked twice."""

    def __init__(self, name, ip, port, transport):
        self.name, self.ip, self.port, self.t = name, ip, port, transport
        self.hashes, self.times = {}, {}

    def _obj(self, r, what):
        if not isinstance(r, dict):
            raise Unmeasurable("%s: %s reply is not an object (%r)" % (self.name, what, r))
        return r

    def info(self, chain_names):
        r = self._obj(self.t.call(self, "getblockchaininfo", {}), "getblockchaininfo")
        chain = r.get("chain")
        if not isinstance(chain, str):
            raise Unmeasurable("%s: `chain` is missing, null or not a string (%r): excluded" % (self.name, chain))
        if chain not in chain_names:
            raise Unmeasurable("%s: reports chain %r, expected %s: excluded" % (self.name, chain, "/".join(chain_names)))
        tip = r.get("blocks")
        if not is_int(tip) or tip < 0:
            raise Unmeasurable("%s: `blocks` is missing or not a non-negative integer (%r): excluded" % (self.name, tip))
        best = norm_hash(r.get("bestblockhash"), "%s: `bestblockhash`" % self.name)
        self.hashes[tip] = best
        return tip, best

    def hash_at(self, h):
        if h not in self.hashes:
            r = self._obj(self.t.call(self, "getblockhash", {"height": h}), "getblockhash(%d)" % h)
            self.hashes[h] = norm_hash(r.get("blockhash"), "%s: getblockhash(%d)" % (self.name, h))
        return self.hashes[h]

    def time_at(self, h):
        if h not in self.times:
            want = self.hash_at(h)
            b = self._obj(self.t.call(self, "getblock", {"hash": want}), "getblock(%d)" % h)
            got = b.get("hash")
            if not isinstance(got, str) or got.lower() != want:
                raise Unmeasurable("%s: getblock(%s) for height %d replied for hash %r" % (self.name, want, h, got))
            if not is_int(b.get("height")) or b["height"] != h:
                raise Unmeasurable("%s: getblock for height %d replied height %r" % (self.name, h, b.get("height")))
            if not is_int(b.get("time")) or b["time"] <= 0:
                raise Unmeasurable("%s: getblock for height %d replied time %r" % (self.name, h, b.get("time")))
            self.times[h] = b["time"]
        return self.times[h]


# --------------------------------------------------------------------------
# the measurement
# --------------------------------------------------------------------------
def agreed_tip(seeds, chain_names, log=print):
    answering, failed = [], []
    for s in seeds:
        try:
            tip, _ = s.info(chain_names)
        except Unmeasurable as e:
            failed.append((s.name, str(e)))
            log("    seed %s FAILED, not counted: %s" % (s.name, e))
            continue
        answering.append((tip, s))
    log("    seeds answering: %d of %d (minimum %d)%s" % (
        len(answering), len(seeds), MIN_ANSWERING_SEEDS,
        "; failed: " + ", ".join(n for n, _ in failed) if failed else ""))
    if len(answering) < MIN_ANSWERING_SEEDS:
        raise Unmeasurable("%d of %d seeds answered (minimum %d); failed: %s" % (
            len(answering), len(seeds), MIN_ANSWERING_SEEDS, "; ".join(why for _, why in failed) or "none"))
    answering.sort(key=lambda x: -x[0])
    max_tip, T = answering[0][0], answering[1][0]
    if max_tip - T > MAX_TIP_LAG:
        raise Unmeasurable("highest reported tip %d is %d blocks above the agreed height %d (limit %d)"
                           % (max_tip, max_tip - T, T, MAX_TIP_LAG))
    groups = {}
    for tip, s in answering:
        if tip >= T:
            try:
                groups.setdefault(s.hash_at(T), []).append(s)
            except Unmeasurable as e:
                raise Unmeasurable("seed %s answered getblockchaininfo but its hash at %d failed (never skipped): %s"
                                   % (s.name, T, e))
    ranked = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    shape = {k[:16]: [s.name for s in v] for k, v in ranked}
    if len(ranked[0][1]) < 2:
        raise Unmeasurable("no two seeds agree on the block at height %d (%s)" % (T, shape))
    if len(ranked) > 1 and len(ranked[1][1]) == len(ranked[0][1]):
        raise Unmeasurable("hash split at height %d with no strict majority (%s)" % (T, shape))
    thash, agreeing = ranked[0]
    return T, thash, agreeing, max_tip, {s.name: tip for tip, s in answering}, failed


def crossing(seed, target, hi, rate_guess):
    """h with time(h) <= target < time(h+1), searching below hi (time(hi) > target)."""
    t_hi = seed.time_at(hi)
    if t_hi <= target:
        raise Unmeasurable("window search: time(%d)=%d is not after the target %d" % (hi, t_hi, target))
    lo, t_lo = hi, t_hi
    # bracket from above: step down by the expected distance until time(lo) <= target
    while t_lo > target:
        if lo == 0:
            raise Unmeasurable("chain is younger than the window (genesis time %d > target %d)" % (t_lo, target))
        hi, t_hi = lo, t_lo
        step = int((t_hi - target) * rate_guess / DAY * 1.1) + 4
        lo = max(0, hi - step)
        t_lo = seed.time_at(lo)
    # interpolation with a bisection fallback (never slower than about 2 x log2)
    bisect_next = False
    while hi - lo > 1:
        width = hi - lo
        if bisect_next or t_hi <= t_lo:
            g = (lo + hi) // 2
        else:
            g = lo + int((target - t_lo) * (hi - lo) / (t_hi - t_lo))
        g = min(max(g, lo + 1), hi - 1)
        t_g = seed.time_at(g)
        if t_g <= target:
            lo, t_lo = g, t_g
        else:
            hi, t_hi = g, t_g
        bisect_next = (hi - lo) * 2 > width
    return lo


def confirm(primary, others, heights, log=print):
    """A second agreeing seed must report the same hash and time at every height.
    A seed that FAILS (RPC) is printed and the next is tried; a DIFFERENCE is UNMEASURABLE."""
    for c in others:
        try:
            for h in heights:
                if c.hash_at(h) != primary.hash_at(h):
                    raise CrossCheckMismatch("cross-check: at height %d %s reports hash %s, %s reports %s"
                                             % (h, primary.name, primary.hash_at(h), c.name, c.hash_at(h)))
                if c.time_at(h) != primary.time_at(h):
                    raise CrossCheckMismatch("cross-check: at height %d %s reports time %d, %s reports %d"
                                             % (h, primary.name, primary.time_at(h), c.name, c.time_at(h)))
            return c
        except CrossCheckMismatch:
            raise
        except Unmeasurable as e:
            log("    cross-check seed %s FAILED, trying the next agreeing seed: %s" % (c.name, e))
    raise Unmeasurable("cross-check: no second agreeing seed confirmed heights %s" % heights)


def ceil_div(a, b):
    return -(-a // b)


class Measurement:
    pass


def measure(chain, seeds, rate_guess, chain_names, log=print, wall=time.time):
    T, thash, agreeing, max_tip, all_tips, failed = agreed_tip(seeds, chain_names, log)
    p = agreeing[0]
    t_tip = p.time_at(T)
    now = wall()
    age = now - t_tip
    if age > MAX_TIP_AGE_S:
        raise Unmeasurable("agreed tip %d is STALE: its header time %s UTC is %.2f h behind this machine's clock "
                           "(limit %.0f h)" % (T, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t_tip)),
                                               age / 3600, MAX_TIP_AGE_S / 3600))
    if -age > MAX_TIP_FUTURE_S:
        raise Unmeasurable("agreed tip %d has a header time %.2f h AHEAD of this machine's clock (limit %.0f h)"
                           % (T, -age / 3600, MAX_TIP_FUTURE_S / 3600))
    m = Measurement()
    m.chain, m.tip, m.tiphash, m.agreeing, m.max_tip, m.all_tips, m.t_tip = \
        chain, T, thash, agreeing, max_tip, all_tips, t_tip
    m.failed, m.age, m.primary = failed, age, p
    m.rates, m.windows, m.need_by_window = {}, {}, {}
    hi, guess = T, rate_guess
    for days in (7, 14):
        target = t_tip - days * DAY
        h0 = crossing(p, target, hi, guess)
        t0, t1 = p.time_at(h0), p.time_at(h0 + 1)
        if not t0 <= target < t1:
            raise Unmeasurable("%d-day window: time(%d)=%d, time(%d)=%d is not a crossing of %d"
                               % (days, h0, t0, h0 + 1, t1, target))
        dh, span = T - h0, t_tip - t0
        if span <= 0 or dh <= 0:
            raise Unmeasurable("degenerate %d-day window (heights %d..%d, span %d s)" % (days, h0, T, span))
        m.windows[days] = (h0, t0)
        m.rates[days] = dh * DAY / span
        m.need_by_window[days] = ceil_div(RUNWAY_DAYS * dh * DAY, span)   # exact ceil(28 * rate)
        hi, guess = h0 + 1, m.rates[days]
    m.checked = sorted({T} | {h for d in (7, 14) for h in (m.windows[d][0], m.windows[d][0] + 1)})
    m.confirmer = confirm(p, agreeing[1:], m.checked, log)
    m.need = max(m.need_by_window.values())
    m.max_rate = max(m.rates.values())
    return m


def verdict(m, h):
    """True iff H - tip >= need, the tip being the highest reported (never below the agreed T)."""
    return h - max(m.tip, m.max_tip) >= m.need


def report(m, h_act, src, ok, log=print):
    runway = h_act - max(m.tip, m.max_tip)
    log("  %-5s H_act=%d (%s)  agreed tip=%d (%s) by %s; highest reported %d; tips %s" % (
        m.chain.upper(), h_act, src, m.tip, m.tiphash, ",".join(x.name for x in m.agreeing), m.max_tip,
        ",".join("%s=%d" % kv for kv in sorted(m.all_tips.items()))))
    if m.failed:
        log("        seeds NOT counted: %s" % "; ".join(why for _, why in m.failed))
    log("        tip time %s UTC, %.2f h %s this machine's clock (limits: %.0f h behind, %.0f h ahead)" % (
        time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(m.t_tip)), abs(m.age) / 3600,
        "behind" if m.age >= 0 else "AHEAD of", MAX_TIP_AGE_S / 3600, MAX_TIP_FUTURE_S / 3600))
    for d in (7, 14):
        h0, t0 = m.windows[d]
        log("        %2d-day window: heights %d..%d over %.3f days -> %.1f blocks/day (28 d = %d blocks)"
            % (d, h0, m.tip, (m.t_tip - t0) / DAY, m.rates[d], m.need_by_window[d]))
    log("        cross-check: hash and time at heights %s read from %s, confirmed identical by %s"
        % (",".join(map(str, m.checked)), m.primary.name, m.confirmer.name))
    log("        required >= %d blocks; runway = %d blocks (~%.1f days at the faster rate)  ->  %s"
        % (m.need, runway, runway / m.max_rate, "OK" if ok else "SHORT: RE-PIN"))
    if not ok:
        repin = ceil_div(max(m.tip, m.max_tip) + m.need, 1000) * 1000
        log("        re-pin formula: tip + ceil(28 * max rate), rounded up to 1,000 = %d" % repin)


# --------------------------------------------------------------------------
# Q3 census gate (see Q3 CENSUS in the header)
# --------------------------------------------------------------------------
def check_census(path, meas, chain=CENSUS_DEFAULT_CHAIN):
    """Returns the lines to print; raises Unmeasurable on any refusal. `meas` is
    (Measurement, H_act) of `chain` in this run, or None."""
    C = chain.upper()
    if meas is None:
        raise Unmeasurable("%s was not measured in this run (not selected, or COULD NOT MEASURE), so the "
                           "snapshot cannot be placed against an agreed %s tip" % (C, C))
    m, h_act = meas
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise Unmeasurable("cannot read %s: %s" % (path, e))
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise Unmeasurable("%s is empty" % path)
    try:
        r = json.loads(lines[-1])
    except ValueError as e:
        raise Unmeasurable("the last line of %s is not JSON: %s" % (path, e))
    if not isinstance(r, dict):
        raise Unmeasurable("the census result is not a JSON object")
    if r.get("selftest") != "PASS":
        raise Unmeasurable("census selftest is %r, not PASS" % r.get("selftest"))
    v = r.get("verdict")
    if not isinstance(v, str) or not v.startswith("ZERO time-type"):
        raise Unmeasurable("census verdict is %r (reason %r): not a MEASURED zero" % (v, r.get("reason")))
    if r.get("census") != "%s-time-type-csv" % chain:
        raise Unmeasurable("census label is %r, but it was given for %s (need %r)"
                           % (r.get("census"), C, "%s-time-type-csv" % chain))
    n = r.get("utxos_scanned")
    if not is_int(n) or n <= 0:
        raise Unmeasurable("utxos_scanned is %r: a census that scanned no UTXO proves nothing" % (n,))
    by = r.get("csv_by_class")
    if not isinstance(by, dict) or any(not is_int(by.get(c)) or by.get(c) < 0 for c in CENSUS_CLASSES):
        raise Unmeasurable("csv_by_class is %r: need a non-negative integer for each of %s" % (by, CENSUS_CLASSES))
    bad = {c: by[c] for c in CENSUS_BLOCKING if by[c] != 0}
    if bad:
        raise Unmeasurable("census counts %s: time-type or unclassifiable CSV outputs exist (Q3: a funds question "
                           "for the release owner)" % bad)
    if not is_int(r.get("blocking_count")) or r["blocking_count"] != 0:
        raise Unmeasurable("blocking_count is %r, not 0" % (r.get("blocking_count"),))
    for k in ("time_type_outpoints", "unclassifiable_outpoints"):
        if r.get(k) != []:
            raise Unmeasurable("%s is %r, not an empty list" % (k, r.get(k)))
    snap = r.get("snapshot")
    if not isinstance(snap, dict) or not is_int(snap.get("height")) or snap["height"] < 0:
        raise Unmeasurable("snapshot height missing or not an integer (%r)" % (snap,))
    sh = snap["height"]
    shash = norm_hash(snap.get("tip_hash"), "census snapshot.tip_hash (re-run the census with --seed-hash)")
    cc = r.get("canonical_check")
    if not isinstance(cc, dict) or cc.get("match") is not True:
        raise Unmeasurable("census canonical_check is %r: not bound to the seeds' chain (run it with --seed-hash)" % (cc,))
    if sh > m.tip:
        raise Unmeasurable("census snapshot height %d is ABOVE the agreed %s tip %d" % (sh, C, m.tip))
    lag = m.tip - sh
    limit = max(ceil_div(CENSUS_MAX_LAG_DAYS * (m.tip - h0) * DAY, m.t_tip - t0) for h0, t0 in m.windows.values())
    if lag > limit:
        raise Unmeasurable("census snapshot %d is %d blocks behind the agreed %s tip %d, more than %d (%d days at "
                           "the measured max rate): STALE, re-run the census" % (sh, lag, C, m.tip, limit,
                                                                                CENSUS_MAX_LAG_DAYS))
    for s in (m.primary, m.confirmer):
        got = s.hash_at(sh)
        if got != shash:
            raise Unmeasurable("census snapshot hash at %d is %s but %s seed %s reports %s: not on the agreed chain"
                               % (sh, shash, C, s.name, got))
    return ["%s CENSUS GATED OK (%s): 0 time-type, 0 unclassifiable CSV outputs among %d UTXOs at %s height %d (%s),"
            " hash confirmed by %s and %s" % (C, path, n, C, sh, shash, m.primary.name, m.confirmer.name),
            "        snapshot is %d blocks behind the agreed tip %d (limit %d = %d days at the max rate); "
            "H_act %d - snapshot = %d blocks" % (lag, m.tip, limit, CENSUS_MAX_LAG_DAYS, h_act, h_act - sh),
            "        NOT COVERED: heights %d..%d (%d mined, %d not yet mined); no census can cover them"
            % (sh + 1, h_act - 1, lag, max(0, h_act - 1 - m.tip))]


def run(chains, heights, make_seeds, control=False, chainparams=None, log=print, judge=verdict,
        wall=time.time, census=None):
    """Shared by main() and the self-test. Returns 0/1/2 (the non-certifying 3
    and the mandatory-census 2 are applied by execute()). `judge` is the
    verdict function; only the self-test passes another (to prove --control
    catches a broken one)."""
    rc = 0
    measured = {}
    for chain in chains:
        factory, _, names, guess = CHAINS[chain]
        try:
            if chain in heights:
                h_act, src = heights[chain], "--height override: NON-CERTIFYING"
            else:
                h_act, line = locate_activation_height(factory, chainparams)
                src = "%s:%d %s()" % (os.path.basename(chainparams or DEFAULT_CHAINPARAMS), line, factory)
            m = measure(chain, make_seeds(chain), guess, names, log, wall)
            ok = judge(m, h_act)
            report(m, h_act, src, ok, log)
            measured[chain] = (m, h_act)
            if not ok:
                rc = max(rc, 1)
            if control:
                top = max(m.tip, m.max_tip)
                arms = [("H = agreed tip + %d = %d must FAIL" % (CONTROL_OFFSET, m.tip + CONTROL_OFFSET),
                         m.tip + CONTROL_OFFSET, False),
                        ("H = tip + need = %d must PASS" % (top + m.need), top + m.need, True),
                        ("H = tip + need - 1 = %d must FAIL" % (top + m.need - 1), top + m.need - 1, False)]
                for name, h, want in arms:
                    got = judge(m, h)
                    log("        CONTROL %-44s %s" % (name, "ok" if got == want else "WRONG (instrument broken)"))
                    if got != want:
                        rc = 2
        except Unmeasurable as e:
            log("  %-5s COULD NOT MEASURE: %s" % (chain.upper(), e))
            rc = 2
    if isinstance(census, str):                       # a bare path means the DilV census
        census = {CENSUS_DEFAULT_CHAIN: census}
    for chain, path in sorted((census or {}).items()):
        try:
            if chain not in CHAINS:
                raise Unmeasurable("unknown chain %r" % chain)
            for ln in check_census(path, measured.get(chain), chain):
                log("  " + ln)
        except Unmeasurable as e:
            log("  %s CENSUS REFUSED (%s): %s" % (chain.upper(), path, e))
            rc = 2
    for chain in census_missing(chains, census):
        log("  %s CENSUS MISSING (no --census-json %s=FILE): a census is mandatory for exit 0"
            % (chain.upper(), chain))
    return rc


def census_missing(chains, census):
    """The measured chains with no --census-json (a bare path is the DilV census)."""
    if isinstance(census, str):
        census = {CENSUS_DEFAULT_CHAIN: census}
    return [c for c in chains if c not in (census or {})]


# --------------------------------------------------------------------------
# command line (execute() is what main() runs; the self-test drives it too)
# --------------------------------------------------------------------------
def build_parser():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--control", action="store_true", help="also judge tip+1000 (must FAIL) and the exact boundary")
    ap.add_argument("--height", action="append", default=[], metavar="CHAIN=H",
                    help="judge H instead of chainparams.cpp: NON-CERTIFYING (never exit 0)")
    ap.add_argument("--chain", choices=sorted(CHAINS), action="append",
                    help="measure only this chain: NON-CERTIFYING (never exit 0)")
    ap.add_argument("--chainparams", help="path to chainparams.cpp (another file than this repo's is NON-CERTIFYING)")
    ap.add_argument("--max-calls", default=str(DEFAULT_MAX_CALLS))
    ap.add_argument("--min-interval", default=str(MIN_INTERVAL_S), help="seconds between calls (>= 2.0)")
    ap.add_argument("--census-json", action="append", default=[], metavar="[CHAIN=]FILE",
                    help="GATE CHAIN (dil or dilv; bare FILE = dilv) on a scripts/dilv_csv_census.py result "
                         "(see CSV CENSUS); repeat for both chains")
    return ap


def parse_census_args(values):
    """[CHAIN=]FILE list -> {chain: file}. A bare FILE is dilv. ValueError on an
    unknown chain, an empty file or a chain named twice."""
    out = {}
    for v in values:
        k, sep, f = v.partition("=")
        if sep and k.strip().lower() in CHAINS:
            chain, path = k.strip().lower(), f
        elif sep and re.fullmatch(r"\s*[A-Za-z0-9_]+\s*", k):
            raise ValueError("--census-json %r: unknown chain %r (dil or dilv; a bare FILE means dilv)" % (v, k))
        else:
            chain, path = CENSUS_DEFAULT_CHAIN, v
        if not path.strip():
            raise ValueError("--census-json %r: no file" % v)
        if chain in out:
            raise ValueError("--census-json names %s twice (%s, %s)" % (chain, out[chain], path))
        out[chain] = path
    return out


def _same_file(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def execute(argv, backend, clock=time.monotonic, sleep=time.sleep, wall=time.time, log=print):
    a = build_parser().parse_args(argv)
    if a.self_test:
        return self_test()
    chains = sorted(set(a.chain)) if a.chain else sorted(CHAINS)
    try:
        heights = {}
        for kv in a.height:
            k, sep, v = kv.partition("=")
            k = k.strip().lower()
            if not sep or k not in CHAINS:
                raise ValueError("--height %r: need CHAIN=H with CHAIN one of %s" % (kv, sorted(CHAINS)))
            if k not in chains:
                raise ValueError("--height %r names a chain this run does not measure" % kv)
            if not re.fullmatch(r"\s*[0-9]+\s*", v):
                raise ValueError("--height %r: H is not a non-negative integer" % kv)
            heights[k] = int(v)
        try:
            min_interval = float(a.min_interval)
        except ValueError:
            raise ValueError("--min-interval %r is not a number" % a.min_interval)
        if not min_interval >= MIN_INTERVAL_S:
            raise ValueError("--min-interval %s is below the %.1f s floor" % (a.min_interval, MIN_INTERVAL_S))
        if not re.fullmatch(r"[0-9]+", a.max_calls.strip()) or int(a.max_calls) < 1:
            raise ValueError("--max-calls %r is not a positive integer" % a.max_calls)
        max_calls = int(a.max_calls)
        census = parse_census_args(a.census_json)
    except ValueError as e:
        log("  BAD ARGUMENTS: %s" % e)
        log("")
        log(EXIT_TEXT[2])
        return 2
    noncert = []
    if heights:
        noncert.append("--height %s judges caller-supplied heights, not what chainparams.cpp ships"
                       % ",".join("%s=%d" % kv for kv in sorted(heights.items())))
    if a.chainparams and not _same_file(a.chainparams, DEFAULT_CHAINPARAMS):
        noncert.append("--chainparams %s is not this repo's src/core/chainparams.cpp" % a.chainparams)
    if chains != sorted(CHAINS):
        noncert.append("--chain measures %s only; the tag ships %s" % (",".join(chains), ",".join(sorted(CHAINS))))
    lim = RateLimiter(min_interval, max_calls, clock, sleep)
    tr = Transport(lim, backend)
    t0 = clock()
    log("  seeds must answer: %d of %d; tip must be <= %.0f h old and <= %.0f h ahead of this clock"
        % (MIN_ANSWERING_SEEDS, len(SEEDS), MAX_TIP_AGE_S / 3600, MAX_TIP_FUTURE_S / 3600))
    rc = run(chains, heights,
             lambda c: [Seed(n, ip, CHAINS[c][1], tr) for n, ip in sorted(SEEDS.items())],
             a.control, a.chainparams, log, wall=wall, census=census)
    gaps = [b - x for x, b in zip(lim.starts, lim.starts[1:])]
    log("  RPC calls: %d (cap %d), min spacing %.2f s, wall %.0f s"
        % (lim.calls, lim.max_calls, min(gaps) if gaps else 0.0, clock() - t0))
    for why in noncert:
        log("  NON-CERTIFYING: " + why)
    if noncert and rc == 0:
        rc = 3
    missing = census_missing(chains, census)
    if missing and rc == 0:
        # D-DIL-2026-09-24-7 Q3 at the tag: no exit 0 without
        # a GATED OK census for every measured chain.
        log("  CENSUS MISSING for %s: a certifying run needs --census-json CHAIN=FILE for every chain"
            % ",".join(c.upper() for c in missing))
        rc = 2
    log("")
    log(EXIT_TEXT[rc])
    return rc


def main(argv=None, backend=ssh_backend, **kw):
    """Every uncaught error is exit 2, never 1 (which means SHORT) and never 0."""
    try:
        return execute(argv, backend, **kw)
    except SystemExit:
        raise
    except BaseException as e:
        traceback.print_exc()
        (kw.get("log") or print)("INSTRUMENT ERROR (%s: %s): %s" % (type(e).__name__, e, EXIT_TEXT[2]))
        return 2


# --------------------------------------------------------------------------
# self-test: fake seeds through the SAME Seed / Transport / RateLimiter / run() / execute()
# --------------------------------------------------------------------------
class FakeClock:
    def __init__(self, call_cost=0.3, wall0=0.0):
        self.now, self.call_cost, self.wall0 = 1000.0, call_cost, wall0

    def clock(self):
        return self.now

    def sleep(self, s):
        assert s >= 0
        self.now += s

    def wall(self):
        return self.wall0 + (self.now - 1000.0)


BASE = 1_700_000_000


def linear(per_day):
    return lambda h: BASE + h * DAY // per_day


def two_rate(tip, early, late):
    """`early` blocks/day up to tip - 7*late, then `late` blocks/day to the tip."""
    knee = tip - 7 * late
    return lambda h: (BASE + h * DAY // early if h <= knee
                      else BASE + knee * DAY // early + (h - knee) * DAY // late)


def noisy(h):   # 300/day with +-300 s jitter: timestamps are NOT monotonic
    return BASE + h * 288 + ((h * 7919) % 601) - 300


class FakeView:
    """One seed's view. Hashes are 64 hex digits: a tag letter then the height."""

    def __init__(self, tip, tfn, fork_at=None, chain="dilv", fork_tag="f", hook=None):
        self.tip, self.tfn, self.fork_at, self.chain, self.fork_tag, self.hook = \
            tip, tfn, fork_at, chain, fork_tag, hook

    def h(self, height):
        tag = self.fork_tag if (self.fork_at is not None and height >= self.fork_at) else "a"
        return "%s%063d" % (tag, height)


def fake_backend(views, clock):
    def backend(seed, method, params):
        clock.now += clock.call_cost
        v = views[(seed.name, seed.port)] if (seed.name, seed.port) in views else views[seed.name]
        if v is None:
            raise Unmeasurable("%s: ssh failed: fake unreachable" % seed.name)
        if isinstance(v, Exception):
            raise v
        if method == "getblockchaininfo":
            r = {"chain": v.chain, "blocks": v.tip, "bestblockhash": v.h(v.tip)}
        elif method == "getblockhash":
            if params["height"] > v.tip:
                raise Unmeasurable("height above tip")
            r = {"blockhash": v.h(params["height"])}
        elif method == "getblock":
            hh = int(params["hash"][1:])
            r = {"hash": params["hash"], "height": hh, "time": v.tfn(hh)}
        else:
            raise AssertionError("unexpected method " + method)
        return v.hook(method, params, r) if v.hook else r
    return backend


def _fresh_wall(views, age=120):
    live = [v for v in views.values() if isinstance(v, FakeView)]
    return max(v.tfn(v.tip) for v in live) + age if live else BASE


def fake_run(views, heights, chains=("dilv",), control=False, max_calls=DEFAULT_MAX_CALLS, chainparams=None,
             judge=verdict, wall0=None, census=None):
    clock = FakeClock(wall0=_fresh_wall(views) if wall0 is None else wall0)
    lim = RateLimiter(MIN_INTERVAL_S, max_calls, clock.clock, clock.sleep)
    tr = Transport(lim, fake_backend(views, clock))
    lines = []
    rc = run(list(chains), heights, lambda c: [Seed(n, "fake", 0, tr) for n in sorted(views)],
             control, chainparams, log=lines.append, judge=judge, wall=clock.wall, census=census)
    return rc, lim, lines


def cli_run(argv, views, backend=None):
    clock = FakeClock(wall0=_fresh_wall(views))
    lines = []
    rc = main(argv, backend or fake_backend(views, clock), clock=clock.clock, sleep=clock.sleep, wall=clock.wall,
              log=lines.append)
    return rc, lines


def _drop(key, method_name):
    def hook(method, params, r):
        if method == method_name:
            r = dict(r)
            r.pop(key, None)
        return r
    return hook


def _set(key, value, method_name):
    def hook(method, params, r):
        if method == method_name:
            r = dict(r)
            r[key] = value
        return r
    return hook


def self_test():
    res = []

    def arm(name, ok, detail=""):
        res.append((name, bool(ok), detail))

    tip = 100000
    L300 = linear(300)

    def trio(**kw):
        return {n: FakeView(tip, L300, **kw) for n in "ABC"}

    lin = trio()
    # 300/day exactly: need = ceil(28 * 300) = 8400
    rc, lim, _ = fake_run(lin, {"dilv": tip + 20000})
    arm("height outside the runway is ACCEPTED (rc 0)", rc == 0, "rc=%d" % rc)
    rc, _, _ = fake_run(lin, {"dilv": tip + 5000})
    arm("height inside the runway is REFUSED (rc 1)", rc == 1, "rc=%d" % rc)
    rc, _, _ = fake_run(lin, {"dilv": tip + 8400})
    arm("boundary: runway == need (8400) PASSES", rc == 0, "rc=%d" % rc)
    rc, _, _ = fake_run(lin, {"dilv": tip + 8399})
    arm("boundary: runway == need - 1 (8399) FAILS", rc == 1, "rc=%d" % rc)
    # max(7d, 14d): 7-day faster (200 early, 400 late) -> r7 = 400 -> need 11200
    fast7 = {n: FakeView(tip, two_rate(tip, 200, 400)) for n in "ABC"}
    rc1, _, _ = fake_run(fast7, {"dilv": tip + 11200})
    rc2, _, _ = fake_run(fast7, {"dilv": tip + 11199})
    arm("7-day rate faster: need follows it (11200 passes, 11199 fails)", (rc1, rc2) == (0, 1), "rc=%d,%d" % (rc1, rc2))
    # 14-day faster (400 early, 200 late): r7 = 200, r14 = 300 -> need 8400
    fast14 = {n: FakeView(tip, two_rate(tip, 400, 200)) for n in "ABC"}
    rc1, _, _ = fake_run(fast14, {"dilv": tip + 8400})
    rc2, _, _ = fake_run(fast14, {"dilv": tip + 8399})
    arm("14-day rate faster: need follows it (8400 passes, 8399 fails)", (rc1, rc2) == (0, 1), "rc=%d,%d" % (rc1, rc2))
    # fractional rate: 287 s/block. By hand: the 7-day window is 2108 blocks over
    # 604,996 s, 28 * 2108 * 86400 / 604996 = 8429.27 -> need 8430 (a floor gives 8429)
    frac = {n: FakeView(tip, lambda h: BASE + h * 287) for n in "ABC"}
    rc1, _, _ = fake_run(frac, {"dilv": tip + 8430})
    rc2, _, _ = fake_run(frac, {"dilv": tip + 8429})
    arm("fractional rate: need is the CEILING (8430 passes, 8429 fails)", (rc1, rc2) == (0, 1),
        "rc=%d,%d" % (rc1, rc2))
    rc, _, _ = fake_run({"A": FakeView(tip, L300), "B": FakeView(tip, L300, fork_at=tip - 10),
                         "C": FakeView(tip, L300, fork_at=tip - 10, fork_tag="e")}, {"dilv": tip + 20000})
    arm("three seeds on three forks are UNMEASURABLE (rc 2)", rc == 2, "rc=%d" % rc)
    rc, _, _ = fake_run({"A": FakeView(tip, L300), "B": None, "C": None}, {"dilv": tip + 20000})
    arm("one reachable seed is UNMEASURABLE (rc 2)", rc == 2, "rc=%d" % rc)
    rc, _, _ = fake_run({"A": FakeView(tip, L300), "B": FakeView(tip, L300), "C": FakeView(tip, L300, chain="mainnet")},
                        {"dilv": tip + 20000})
    arm("a seed on the wrong chain is excluded (rc 2 with two left)", rc == 2, "rc=%d" % rc)
    stale = dict(lin, D=FakeView(tip - 10000, L300))
    rc, _, _ = fake_run(stale, {"dilv": tip + 8399})
    arm("a lagging seed cannot lower the tip (tip+8399 still FAILS)", rc == 1, "rc=%d" % rc)
    ahead = dict(lin, D=FakeView(tip + 50, L300))
    rc, _, _ = fake_run(ahead, {"dilv": tip + 20000})
    arm("highest tip > 12 blocks above the agreed height is UNMEASURABLE", rc == 2, "rc=%d" % rc)
    near = dict(lin, D=FakeView(tip + 5, L300))
    rc1, _, _ = fake_run(near, {"dilv": tip + 8405})
    rc2, _, _ = fake_run(near, {"dilv": tip + 8404})
    arm("runway counts from the highest reported tip (tip+5): +8405 passes, +8404 fails",
        (rc1, rc2) == (0, 1), "rc=%d,%d" % (rc1, rc2))

    # ---- S2: seed failures are never skipped silently ------------------------------------
    rc, _, lines = fake_run(dict(lin, D=None), {"dilv": tip + 20000})
    arm("S2 3 of 4 answering (one fails, like NYC) still measures (rc 0) and the failure is printed",
        rc == 0 and any("seed D FAILED" in x for x in lines), "rc=%d" % rc)
    staleview = {"A": FakeView(tip - 10000, L300), "B": FakeView(tip - 10000, L300), "C": None, "D": None}
    rc, _, _ = fake_run(staleview, {"dilv": tip + 5000})
    arm("S2 fresh seeds unreachable leaving a stale agreeing pair: UNMEASURABLE (rc 2)", rc == 2, "rc=%d" % rc)
    for label, hook in (("missing", _drop("chain", "getblockchaininfo")),
                        ("null", _set("chain", None, "getblockchaininfo")),
                        ("non-string", _set("chain", 7, "getblockchaininfo"))):
        v = {"A": FakeView(tip, L300), "B": FakeView(tip, L300, hook=hook), "C": FakeView(tip, L300, hook=hook),
             "D": FakeView(tip, L300, hook=hook)}
        rc, _, _ = fake_run(v, {"dilv": tip + 20000})
        arm("S2 three seeds with a %s `chain` field are EXCLUDED, never counted (rc 2)" % label, rc == 2, "rc=%d" % rc)
    for key in ("blocks", "bestblockhash"):
        v = dict(lin, C=FakeView(tip, L300, hook=_drop(key, "getblockchaininfo")))
        rc, _, _ = fake_run(v, {"dilv": tip + 20000})
        arm("S2 a seed missing `%s` is excluded (two left: rc 2)" % key, rc == 2, "rc=%d" % rc)
    rc, _, _ = fake_run(dict(lin, C=FakeView(tip, L300, hook=_set("blocks", "100000", "getblockchaininfo"))),
                        {"dilv": tip + 20000})
    arm("S2 a seed whose `blocks` is a string is excluded (rc 2)", rc == 2, "rc=%d" % rc)
    split = {"A": FakeView(tip, L300), "B": FakeView(tip, L300),
             "C": FakeView(tip, L300, fork_at=tip - 10), "D": FakeView(tip, L300, fork_at=tip - 10)}
    rc, _, _ = fake_run(split, {"dilv": tip + 20000})
    arm("S2 a 2-2 hash split at the agreed height is UNMEASURABLE (rc 2)", rc == 2, "rc=%d" % rc)
    rc, _, _ = fake_run(dict(split, E=FakeView(tip, L300)), {"dilv": tip + 20000})
    arm("S2 a 3-2 split measures on the strict majority (rc 0)", rc == 0, "rc=%d" % rc)

    # ---- S1: wall-clock freshness ---------------------------------------------------------
    t_tip = L300(tip)
    rc, _, _ = fake_run(lin, {"dilv": tip + 20000}, wall0=t_tip + 10 * DAY)
    arm("S1 all seeds agree on a tip 10 days old: UNMEASURABLE (rc 2)", rc == 2, "rc=%d" % rc)
    rc1, _, _ = fake_run(lin, {"dilv": tip + 20000}, wall0=t_tip + MAX_TIP_AGE_S - 600)
    rc2, _, _ = fake_run(lin, {"dilv": tip + 20000}, wall0=t_tip + MAX_TIP_AGE_S + 600)
    arm("S1 tip age 2h50m measures (rc 0), 3h10m is UNMEASURABLE (rc 2)", (rc1, rc2) == (0, 2), "rc=%d,%d" % (rc1, rc2))
    rc1, _, _ = fake_run(lin, {"dilv": tip + 20000}, wall0=t_tip - MAX_TIP_FUTURE_S + 600)
    rc2, _, _ = fake_run(lin, {"dilv": tip + 20000}, wall0=t_tip - MAX_TIP_FUTURE_S - 600)
    arm("S1 tip 1h50m in the future measures (rc 0), 2h10m is UNMEASURABLE (rc 2)", (rc1, rc2) == (0, 2),
        "rc=%d,%d" % (rc1, rc2))

    # ---- S3: cross-check and getblock binding ---------------------------------------------
    # The liar reports every block below tip-50 two days OLDER: its 7-day window then spans
    # only ~5 days of blocks (rate ~214/day, need ~7200), so tip+8000 would PASS on its word;
    # the honest need is 8400 (rc 1). The cross-check must refuse (rc 2).
    def liar(h):
        return L300(h) - (2 * DAY if h < tip - 50 else 0)
    for who in ("A", "B"):
        v = dict(lin)
        v[who] = FakeView(tip, liar)
        rc, _, _ = fake_run(v, {"dilv": tip + 8000})
        arm("S3 the %s seed lies about timestamps: cross-check refuses (rc 2, honest rc 1)"
            % ("primary" if who == "A" else "confirming"), rc == 2, "rc=%d" % rc)
    rc2, _, lines = fake_run({"A": FakeView(tip, L300), "B": FakeView(tip, L300, hook=_set("time", 1, "getblock")),
                              "C": FakeView(tip, L300), "D": None}, {"dilv": tip + 20000})
    arm("S3 a confirming seed that lies about time is refused, never skipped for the next (rc 2)", rc2 == 2,
        "rc=%d" % rc2)
    rc, _, _ = fake_run({n: FakeView(tip, L300, hook=_drop("height", "getblock")) for n in "ABC"},
                        {"dilv": tip + 20000})
    arm("S3 getblock reply that omits `height` is UNMEASURABLE (rc 2)", rc == 2, "rc=%d" % rc)

    def other_hash(method, params, r):
        if method == "getblock":
            r = dict(r, hash="b" + r["hash"][1:])
        return r
    rc, _, _ = fake_run(dict(lin, A=FakeView(tip, L300, hook=other_hash)), {"dilv": tip + 20000})
    arm("S3 getblock reply for a different hash (same height) is UNMEASURABLE (rc 2)", rc == 2, "rc=%d" % rc)
    rc, _, _ = fake_run(dict(lin, A=FakeView(tip, L300, hook=_drop("hash", "getblock"))), {"dilv": tip + 20000})
    arm("S3 getblock reply that omits `hash` is UNMEASURABLE (rc 2)", rc == 2, "rc=%d" % rc)

    def flaky_confirmer(method, params, r):
        if method == "getblock":
            raise Unmeasurable("B: ssh failed: fake transient")
        return r
    rc, _, lines = fake_run(dict(lin, B=FakeView(tip, L300, hook=flaky_confirmer)), {"dilv": tip + 20000})
    arm("S3 a confirming seed that FAILS is printed and the next agreeing seed confirms (rc 0)",
        rc == 0 and any("cross-check seed B FAILED" in x for x in lines)
        and any("confirmed identical by C" in x for x in lines), "rc=%d" % rc)

    # ---- S4: chainparams.cpp, the live file, then fail-closed copies -----------------------
    real = DEFAULT_CHAINPARAMS
    try:
        got = (read_activation_height("Mainnet", real), read_activation_height("DilV", real))
        arm("chainparams.cpp (this worktree): Mainnet()=145000, DilV()=297000 (DilV through its #include)",
            got == (145000, 297000), "read %s" % (got,))
    except Unmeasurable as e:
        arm("chainparams.cpp (this worktree): Mainnet()=145000, DilV()=297000 (DilV through its #include)", False, str(e))
    try:
        with open(real, encoding="utf-8") as f:
            src = f.read()
    except OSError:
        src = ""
    tmpd = tempfile.mkdtemp(prefix="runway_st_")
    variants = {
        "line removed": re.sub(r"\n[^\n]*params\.v460ActivationHeight\s*=\s*145000[^\n]*", "\n", src, count=1),
        "line garbled": re.sub(r"(params\.v460ActivationHeight\s*=\s*)145000", r"\g<1>145O00", src, count=1),
        "line duplicated": re.sub(r"(\n[^\n]*params\.v460ActivationHeight\s*=\s*145000;[^\n]*)", r"\1\1", src, count=1),
    }
    # DIL-chain seeds (they must report "mainnet", or every arm below would be
    # rc 2 for the wrong reason). The unmodified file through the same path must
    # give a real verdict (145000 - 100000 = 45000 >= 8400: rc 0), so each
    # variant's rc 2 can only come from the parser.
    dil = trio(chain="mainnet")
    rc, _, _ = fake_run(dil, {}, chains=("dil",), chainparams=real)
    arm("control: the unmodified chainparams.cpp through the same path gives a verdict (rc 0)", rc == 0,
        "rc=%d" % rc)
    for name, text in variants.items():
        p = os.path.join(tmpd, "chainparams_%s.cpp" % name.replace(" ", "_"))
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        changed = bool(src) and text != src
        rc, _, _ = fake_run(dil, {}, chains=("dil",), chainparams=p)
        arm("chainparams copy with the Mainnet() %s is UNMEASURABLE (rc 2)" % name, changed and rc == 2,
            "changed=%s rc=%d" % (changed, rc))

    # synthetic fixtures: the live Mainnet() value is 114000; every trap holds 999999
    live = ('ChainParams ChainParams::Mainnet() {\n'
            '    ChainParams params;\n'
            '    params.label = "ChainParams ChainParams::Mainnet() { // not code";\n'
            '    char q = \'"\';\n'
            '    params.v460ActivationHeight = %s;  // PROPOSED\n'
            '    return params;\n'
            '}\n')
    dilv_fn = ('ChainParams ChainParams::DilV() {\n'
               '    ChainParams params;\n'
               '    params.v460ActivationHeight = 277000;\n'
               '    #include "prefund.inc"\n'
               '    return params;\n'
               '}\n')
    with open(os.path.join(tmpd, "prefund.inc"), "w", encoding="utf-8") as f:
        f.write('params.preFundAddresses = {\n    {"DQw", 1ULL},  // it\'s data\n};\n')
    with open(os.path.join(tmpd, "setsfield.inc"), "w", encoding="utf-8") as f:
        f.write("params.v460ActivationHeight = 999999;\n")
    head = '#include "chainparams.h"\n'
    good = head + live % "114000" + dilv_fn
    trap_copy = live % "999999"
    fixtures = [
        ("unmodified synthetic file reads Mainnet 114000 and DilV 277000 (through a clean #include)",
         good, (114000, 277000)),
        ("a /* commented-out */ copy of Mainnet() BEFORE the live one: reads the live 114000",
         head + "/*\n" + trap_copy + "*/\n" + live % "114000" + dilv_fn, 114000),
        ("a //-commented copy of Mainnet() BEFORE the live one: reads the live 114000",
         head + "".join("// " + ln + "\n" for ln in trap_copy.splitlines()) + live % "114000" + dilv_fn, 114000),
        ("a copy of Mainnet() inside a string literal BEFORE the live one: reads the live 114000",
         head + 'const char* k = "ChainParams ChainParams::Mainnet() { params.v460ActivationHeight = 999999; }";\n'
         + live % "114000" + dilv_fn, 114000),
        ("a // comment continued by a line splice hides a second assignment: reads the live 114000",
         head + (live % "114000").replace("    return params;",
                                          "    // old value \\\n    params.v460ActivationHeight = 999999;\n"
                                          "    return params;") + dilv_fn, 114000),
        ("a commented assignment inside the factory: reads the live 114000",
         head + (live % "114000").replace("    return params;",
                                          "    // params.v460ActivationHeight = 999999;\n    return params;") + dilv_fn,
         114000),
        ("a named constant (a literal only in a comment) is REFUSED",
         head + (live % "kV460Height").replace("    return params;",
                                               "    // params.v460ActivationHeight = 114000;\n    return params;")
         + dilv_fn, None),
        ("an octal literal 0114000 (= 38912) is REFUSED", head + live % "0114000" + dilv_fn, None),
        ("a digit separator 114'000 is REFUSED", head + live % "114'000" + dilv_fn, None),
        ("an #if 0 branch inside Mainnet() holding 999999 is REFUSED",
         head + (live % "114000").replace("    return params;",
                                          "#if 0\n    params.v460ActivationHeight = 999999;\n#endif\n"
                                          "    return params;") + dilv_fn, None),
        ("an #ifndef around the only assignment is REFUSED",
         head + (live % "114000").replace("    params.v460ActivationHeight = 114000;",
                                          "#ifndef V460_OFF\n    params.v460ActivationHeight = 114000;\n#endif")
         + dilv_fn, None),
        ("an #if 0 copy of the whole factory BEFORE the live one is REFUSED (defined twice)",
         head + "#if 0\n" + trap_copy + "#endif\n" + live % "114000" + dilv_fn, None),
        ("the live factory inside #if 1 ... #endif is REFUSED (enclosing conditional)",
         head + "#if 1\n" + live % "114000" + "#endif\n" + dilv_fn, None),
        ("the factory defined twice in live code is REFUSED", head + trap_copy + live % "114000" + dilv_fn, None),
        ("a second return (`return other;`) is REFUSED",
         head + (live % "114000").replace("    return params;",
                                          "    if (x) return other;\n    return params;") + dilv_fn, None),
        ("params reassigned after the assignment is REFUSED",
         head + (live % "114000").replace("    return params;",
                                          "    params = Testnet();\n    return params;") + dilv_fn, None),
        ("the assignment inside a nested block is REFUSED",
         head + (live % "114000").replace("    params.v460ActivationHeight = 114000;",
                                          "    { ChainParams params; params.v460ActivationHeight = 114000; }")
         + dilv_fn, None),
        ("a #define naming the field is REFUSED",
         head + "#define v460ActivationHeight v460Other\n" + live % "114000" + dilv_fn, None),
    ]
    for i, (name, text, want) in enumerate(fixtures):
        p = os.path.join(tmpd, "fx%02d_chainparams.cpp" % i)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        try:
            got = read_activation_height("Mainnet", p)
            if isinstance(want, tuple):
                got = (got, read_activation_height("DilV", p))
        except Unmeasurable as e:
            got = "REFUSED: %s" % e
        ok = (got == want) if want is not None else (isinstance(got, str) and got.startswith("REFUSED"))
        arm("S4 " + name, ok, "got %s" % (got,))
    for name, inc in (("a DilV() #include whose file assigns the field is REFUSED", "setsfield.inc"),
                      ("a DilV() #include whose file is missing is REFUSED", "missing.inc")):
        p = os.path.join(tmpd, "inc_%s" % inc.replace(".", "_") + ".cpp")
        with open(p, "w", encoding="utf-8") as f:
            f.write(head + live % "114000" + dilv_fn.replace("prefund.inc", inc))
        try:
            got = read_activation_height("DilV", p)
        except Unmeasurable as e:
            got = "REFUSED: %s" % e
        arm("S4 " + name, isinstance(got, str), "got %s" % (got,))

    # ---- S5: the census gate --------------------------------------------------------------
    good_census = {
        "census": "dilv-time-type-csv", "selftest": "PASS", "decoder_arms_run": True,
        "snapshot": {"height": tip - 5000, "tip_hash": FakeView(0, L300).h(tip - 5000)},
        "canonical_check": {"seed_hash": FakeView(0, L300).h(tip - 5000), "match": True},
        "utxos_scanned": 699364, "csv_outputs": 0,
        "csv_by_class": {c: 0 for c in CENSUS_CLASSES}, "time_type_outpoints": [], "unclassifiable_outpoints": [],
        "ambiguous_undo_prefixed": {"count": 0, "blocking": []}, "blocking_count": 0,
        "verdict": "ZERO time-type and ZERO unclassifiable CSV outputs at height %d" % (tip - 5000)}

    def census_file(tag, obj=None, raw=None):
        p = os.path.join(tmpd, "census_%s.json" % tag)
        with open(p, "w", encoding="utf-8") as f:
            f.write(raw if raw is not None else "SELFTEST PASS (21 arms)\n" + json.dumps(obj) + "\n")
        return p

    def with_(**kw):
        c = json.loads(json.dumps(good_census))
        for k, v in kw.items():
            if "." in k:
                a, b = k.split(".")
                c[a][b] = v
            else:
                c[k] = v
        return c
    rc, _, lines = fake_run(lin, {"dilv": tip + 20000}, census=census_file("good", good_census))
    arm("S5 a good census (5000 blocks behind the tip, hash on the agreed chain) PASSES (rc 0) and prints the gap",
        rc == 0 and any("5000 blocks behind the agreed tip" in x for x in lines), "rc=%d" % rc)
    s5 = [("missing file", os.path.join(tmpd, "census_absent.json")),
          ("corrupt JSON", census_file("corrupt", raw='{"selftest": "PASS", "verdict": ')),
          ("census self-test FAIL", census_file("stfail", with_(selftest="FAIL"))),
          ("verdict UNMEASURABLE", census_file("unm", with_(verdict="UNMEASURABLE", reason="decoder failed"))),
          ("the census script's own UNMEASURABLE line",
           census_file("unm2", {"selftest": "PASS", "verdict": "UNMEASURABLE", "reason": "x"})),
          ("utxos_scanned 0", census_file("zero", with_(utxos_scanned=0))),
          ("utxos_scanned null (an --rpc-port census)", census_file("null", with_(utxos_scanned=None))),
          ("csv_by_class time = 1", census_file("time", with_(**{"csv_by_class.time": 1}))),
          ("csv_by_class indeterminate = 1", census_file("indet", with_(**{"csv_by_class.indeterminate": 1}))),
          ("a stale snapshot (10000 blocks behind; limit 8400)",
           census_file("stale", with_(snapshot={"height": tip - 10000, "tip_hash": FakeView(0, L300).h(tip - 10000)}))),
          ("a snapshot hash the seeds do not report",
           census_file("fork", with_(snapshot={"height": tip - 5000, "tip_hash": "b%063d" % (tip - 5000)}))),
          ("a snapshot above the agreed tip",
           census_file("above", with_(snapshot={"height": tip + 1, "tip_hash": FakeView(0, L300).h(tip + 1)}))),
          ("canonical_check not matched", census_file("nocanon", with_(canonical_check=None))),
          ("a DIL census (dilv_csv_census.py --chain dil) offered as the DilV one",
           census_file("dil", with_(census="dil-time-type-csv")))]
    for name, p in s5:
        rc, _, lines = fake_run(lin, {"dilv": tip + 20000}, census=p)
        arm("S5 census gate refuses: %s (rc 2)" % name, rc == 2 and any("CENSUS REFUSED" in x for x in lines),
            "rc=%d" % rc)
    rc, _, _ = fake_run(dil, {"dil": tip + 20000}, chains=("dil",), census=census_file("good2", good_census))
    arm("S5 a census with no DilV measurement in the run is refused (rc 2)", rc == 2, "rc=%d" % rc)
    # DIL census (dilv_csv_census.py --chain dil): every S5 condition, against the DIL tip and H_act
    dil_good = census_file("dil_good", with_(census="dil-time-type-csv"))
    rc, _, lines = fake_run(dil, {"dil": tip + 20000}, chains=("dil",), census={"dil": dil_good})
    arm("S5-DIL a good DIL census (dil-time-type-csv, 5000 behind the DIL tip) PASSES (rc 0)",
        rc == 0 and any("DIL CENSUS GATED OK" in x for x in lines)
        and any("5000 blocks behind the agreed tip" in x for x in lines), "rc=%d" % rc)
    rc, _, lines = fake_run(dil, {"dil": tip + 20000}, chains=("dil",), census={"dil": census_file("good3", good_census)})
    arm("S5-DIL a DilV-labelled census given as dil=FILE is refused (label/chain mismatch, rc 2)",
        rc == 2 and any("DIL CENSUS REFUSED" in x and "label" in x for x in lines), "rc=%d" % rc)
    rc, _, lines = fake_run(dil, {"dil": tip + 20000}, chains=("dil",), census={"dil": census_file(
        "dil_stale", with_(census="dil-time-type-csv",
                           snapshot={"height": tip - 10000, "tip_hash": FakeView(0, L300).h(tip - 10000)}))})
    arm("S5-DIL a stale DIL census (10000 behind the DIL tip; limit 8400) is refused (rc 2)",
        rc == 2 and any("DIL CENSUS REFUSED" in x and "STALE" in x for x in lines), "rc=%d" % rc)
    rc, _, lines = fake_run(dil, {"dil": tip + 20000}, chains=("dil",), census={"dil": census_file(
        "dil_time", with_(census="dil-time-type-csv", **{"csv_by_class.time": 1}))})
    arm("S5-DIL a DIL census with time = 1 is refused (rc 2)", rc == 2, "rc=%d" % rc)
    rc, _, lines = fake_run(lin, {"dilv": tip + 20000}, census={"dil": dil_good})
    arm("S5-DIL a DIL census in a run that measured only DilV is refused (rc 2)",
        rc == 2 and any("DIL was not measured" in x for x in lines), "rc=%d" % rc)

    # ---- CLI: overrides are NON-CERTIFYING, bad arguments and crashes are exit 2 -----------
    cv = {}
    for n in SEEDS:
        cv[(n, CHAINS["dil"][1])] = FakeView(tip, L300, chain="mainnet")
        cv[(n, CHAINS["dilv"][1])] = FakeView(tip, L300, chain="dilv")
    cv[("NYC", CHAINS["dil"][1])] = cv[("NYC", CHAINS["dilv"][1])] = None     # like the live credential failure
    # Fold round 4: a census is MANDATORY for exit 0. A certifying run
    # whose runway passes on both chains but that names no census exits 2, not 0.
    rc, lines = cli_run([], cv)
    arm("F4 CLI a certifying run (both chains pass, NYC failing) with NO census exits 2: CENSUS MISSING for both",
        rc == 2 and lines[-1] == EXIT_TEXT[2] and any("DIL CENSUS MISSING" in x for x in lines)
        and any("DILV CENSUS MISSING" in x for x in lines)
        and sum(x.rstrip().endswith("->  OK") for x in lines) == 2
        and not any("COULD NOT MEASURE" in x or "REFUSED" in x for x in lines[:-1]), "rc=%d" % rc)
    rc, lines = cli_run(["--height", "dilv=277000"], cv)
    arm("S4 CLI --height override that passes exits 3 and prints NON-CERTIFYING",
        rc == 3 and any("NON-CERTIFYING" in x for x in lines), "rc=%d" % rc)
    rc, lines = cli_run(["--height", "dilv=%d" % (tip + 100)], cv)
    arm("S4 CLI --height override that is short still exits 1", rc == 1, "rc=%d" % rc)
    rc, _ = cli_run(["--chain", "dil"], cv)
    arm("S4 CLI --chain dil alone exits 3 (the tag ships both)", rc == 3, "rc=%d" % rc)
    p_other = os.path.join(tmpd, "fx00_chainparams.cpp")
    rc, _ = cli_run(["--chainparams", p_other], cv)
    arm("S4 CLI --chainparams naming another file exits 3", rc == 3, "rc=%d" % rc)
    for argv, what in ((["--height", "dilv=abc"], "non-integer --height"),
                       (["--height", "dilv"], "--height without =H"),
                       (["--height", "dilV2=5"], "--height naming an unknown chain"),
                       (["--chain", "dil", "--height", "dilv=300000"], "--height for a chain not measured"),
                       (["--min-interval", "1.0"], "--min-interval 1.0"),
                       (["--min-interval", "nan"], "--min-interval nan"),
                       (["--max-calls", "0"], "--max-calls 0")):
        rc, _ = cli_run(argv, cv)
        arm("CLI %s exits 2 (not a traceback)" % what, rc == 2, "rc=%d" % rc)
    rc, _ = cli_run(["--census-json", os.path.join(tmpd, "census_absent.json")], cv)
    arm("S5 CLI --census-json with a missing file exits 2", rc == 2, "rc=%d" % rc)
    dv_good, dv_stale = os.path.join(tmpd, "census_good.json"), os.path.join(tmpd, "census_stale.json")
    rc, lines = cli_run(["--census-json", "dil=" + dil_good, "--census-json", "dilv=" + dv_good], cv)
    arm("S5-DIL/F4 CLI a certifying run with dil=FILE + dilv=FILE, both good: exit 0, both chains GATED OK",
        rc == 0 and lines[-1] == EXIT_TEXT[0] and any("DIL CENSUS GATED OK" in x for x in lines)
        and any("DILV CENSUS GATED OK" in x for x in lines)
        and not any("CENSUS MISSING" in x for x in lines), "rc=%d" % rc)
    rc, lines = cli_run(["--census-json", dv_good], cv)
    arm("S5-DIL/F4 CLI a bare FILE still means dilv (GATED OK); with no DIL census the run exits 2 (DIL CENSUS MISSING)",
        rc == 2 and any("DILV CENSUS GATED OK" in x for x in lines)
        and any("DIL CENSUS MISSING" in x for x in lines)
        and not any("DILV CENSUS MISSING" in x for x in lines), "rc=%d" % rc)
    rc, lines = cli_run(["--census-json", "dil=" + dil_good], cv)
    arm("F4 CLI a good DIL census alone exits 2 (DILV CENSUS MISSING)",
        rc == 2 and any("DIL CENSUS GATED OK" in x for x in lines)
        and any("DILV CENSUS MISSING" in x for x in lines), "rc=%d" % rc)
    rc, _ = cli_run(["--census-json", "dil=" + dil_good, "--census-json", "dilv=" + dv_stale], cv)
    arm("S5-DIL CLI a good DIL census does not rescue a stale DilV one (exit 2)", rc == 2, "rc=%d" % rc)
    dil_stale = os.path.join(tmpd, "census_dil_stale.json")
    rc, lines = cli_run(["--census-json", "dil=" + dil_stale, "--census-json", "dilv=" + dv_good], cv)
    arm("F4 CLI a STALE DIL census with a good DilV one exits 2 (DIL CENSUS REFUSED: STALE)",
        rc == 2 and any("DIL CENSUS REFUSED" in x and "STALE" in x for x in lines), "rc=%d" % rc)
    dil_vacuous = census_file("dil_vacuous", with_(census="dil-time-type-csv", utxos_scanned=0))
    dv_vacuous = os.path.join(tmpd, "census_zero.json")
    for argv, who in ((["--census-json", "dil=" + dil_vacuous, "--census-json", "dilv=" + dv_good], "DIL"),
                      (["--census-json", "dil=" + dil_good, "--census-json", "dilv=" + dv_vacuous], "DILV")):
        rc, lines = cli_run(argv, cv)
        arm("F4 CLI a VACUOUS %s census (utxos_scanned 0) with the other chain good exits 2 (%s CENSUS REFUSED)"
            % (who, who), rc == 2 and any(x.lstrip().startswith(who + " CENSUS REFUSED") and "utxos_scanned" in x
                                          for x in lines), "rc=%d" % rc)
    rc, _ = cli_run(["--census-json", "dilv=" + dil_good], cv)
    arm("S5-DIL CLI a DIL-labelled census given as dilv=FILE exits 2", rc == 2, "rc=%d" % rc)
    for argv, what, why in ((["--census-json", "doge=" + dv_good], "an unknown census chain", "unknown chain"),
                            (["--census-json", "dil=" + dil_good, "--census-json", "dil=" + dil_good],
                             "a chain named twice", "twice"),
                            (["--census-json", "dil="], "dil= with no file", "no file")):
        rc, lines = cli_run(argv, cv)
        arm("S5-DIL CLI %s exits 2 as BAD ARGUMENTS (%s), not for another reason" % (what, why),
            rc == 2 and any("BAD ARGUMENTS" in x and why in x for x in lines), "rc=%d" % rc)

    def crash(seed, method, params):
        raise KeyError("result")
    with contextlib.redirect_stderr(io.StringIO()):
        rc, lines = cli_run([], cv, backend=crash)
    arm("CLI an uncaught error inside the run exits 2 (never 1 = SHORT)",
        rc == 2 and any("INSTRUMENT ERROR" in x for x in lines), "rc=%d" % rc)

    for fn in os.listdir(tmpd):
        os.remove(os.path.join(tmpd, fn))
    os.rmdir(tmpd)

    # ---- rate limiter / call cap / read-only / window search --------------------------------
    rc, lim, _ = fake_run(lin, {"dilv": tip + 20000})
    gaps = [b - a for a, b in zip(lim.starts, lim.starts[1:])]
    arm("limiter: every consecutive call >= 2.0 s apart over a full run (%d calls)" % lim.calls,
        bool(gaps) and min(gaps) >= MIN_INTERVAL_S - 1e-9, "min gap %.3f" % (min(gaps) if gaps else -1))
    arm("a full one-chain run stays small (<= 60 calls, cross-check included)", lim.calls <= 60,
        "%d calls" % lim.calls)
    c = FakeClock(call_cost=0.0)
    l2 = RateLimiter(MIN_INTERVAL_S, 10, c.clock, c.sleep)
    for _ in range(5):
        l2.acquire()
    g2 = [b - a for a, b in zip(l2.starts, l2.starts[1:])]
    arm("limiter: zero-cost calls are still spaced exactly 2.0 s", g2 == [2.0] * 4, "gaps %s" % g2)
    try:
        RateLimiter(1.0)
        arm("limiter refuses an interval below 2.0 s", False)
    except ValueError:
        arm("limiter refuses an interval below 2.0 s", True)
    rc, lim, _ = fake_run(lin, {"dilv": tip + 20000}, max_calls=10)
    arm("call cap: a run needing more than 10 calls is UNMEASURABLE and makes exactly 10",
        rc == 2 and lim.calls == 10, "rc=%d calls=%d" % (rc, lim.calls))
    sent = []
    c3 = FakeClock()
    tr = Transport(RateLimiter(MIN_INTERVAL_S, 5, c3.clock, c3.sleep), lambda s, m, p: sent.append(m))
    try:
        tr.call(Seed("A", "fake", 0, tr), "stop", {})
        arm("non-read-only method is refused before the wire", False)
    except RuntimeError:
        arm("non-read-only method is refused before the wire", not sent and tr.limiter.calls == 0)

    c4 = FakeClock()
    tr4 = Transport(RateLimiter(MIN_INTERVAL_S, 1000, c4.clock, c4.sleep),
                    fake_backend({"A": FakeView(tip, noisy)}, c4))
    sd = Seed("A", "fake", 0, tr4)
    ok_all = True
    for days in (7, 14):
        target = noisy(tip) - days * DAY
        h0 = crossing(sd, target, tip, 250)
        ok_all = ok_all and noisy(h0) <= target < noisy(h0 + 1)
    arm("window search returns time(h0) <= target < time(h0+1) on jittered timestamps", ok_all)

    # --control on a normal chain: all three arms come out as required, rc unchanged
    rc, _, lines = fake_run(lin, {"dilv": tip + 20000}, control=True)
    arm("--control: tip+1000 FAILS, tip+need PASSES, tip+need-1 FAILS (rc 0 kept)",
        rc == 0 and sum("CONTROL" in x and x.endswith("ok") for x in lines) == 3, "rc=%d" % rc)
    # ...and a broken verdict is caught by --control (rc 2), in both directions
    rc1, _, _ = fake_run(lin, {"dilv": tip + 20000}, control=True, judge=lambda m, h: True)
    rc2, _, _ = fake_run(lin, {"dilv": tip + 5000}, control=True, judge=lambda m, h: False)
    rc3, _, _ = fake_run(lin, {"dilv": tip + 20000}, control=True, judge=lambda m, h: h - m.tip > m.need)
    arm("--control catches a verdict that passes all / fails all / uses > (rc 2 each)", (rc1, rc2, rc3) == (2, 2, 2),
        "rc=%d,%d,%d" % (rc1, rc2, rc3))

    allok = True
    for name, good, detail in res:
        print("  SELF-TEST %-100s %s%s" % (name, "ok" if good else "WRONG",
                                           "" if good or not detail else "  (" + detail + ")"))
        allok = allok and good
    print("SELFTEST %s (%d arms)" % ("PASS" if allok else "FAIL", len(res)))
    return 0 if allok else 2


if __name__ == "__main__":
    sys.exit(main())
