# adoption_census.py

A deduplicated peer-version census across the Dilithion seed fleet, built to replace
"read `getpeerinfo` on one seed and quote the percentage" as the input to the
chain-relaunch governance gate.

Standard-library Python 3, no third-party imports. Strictly read-only: it issues
`getpeerinfo` and nothing else, and changes nothing on any node.

```
python3 scripts/adoption_census.py                                          # human report
python3 scripts/adoption_census.py --json                                   # machine-readable
python3 scripts/adoption_census.py --threshold 80 --min-version v4.5.2      # governance gate
python3 scripts/adoption_census.py --self-test                              # offline unit checks
```

---

## What it measures

**The number of distinct IP addresses currently connected to at least one reachable
seed, grouped by the version string each one self-reports**, on both DIL and DilV.

It polls all four seeds on both chains, takes the union of their peer sets, removes
duplicates, and reports the version distribution over the deduplicated set. It shows
per-seed counts alongside the fleet total so the sampling spread stays visible, and it
states how many seeds actually answered, because a census from 1 of 4 seeds is a much
weaker claim than one from 4 of 4.

### Deduplication, and why the key is the bare IP

The dedup key is the **IP address only, never `ip:port`.**

An inbound peer's source port is an ephemeral per-connection port. The same miner
connected to three seeds appears with three different ports, and a `ip:port` key would
count it three times — exactly the overcount the tool exists to remove. Example:
host `203.0.113.10` appears on all three reachable seeds as `:46858`, `:40740` and
`:52144`. A single host can also hold two simultaneous connections to one seed
(`203.0.113.11`, `203.0.113.12` both do), which `ip:port` would also double-count.
Only outbound seed-to-seed links carry the canonical listen port `8444`.

The effect is large, not cosmetic: on a live run the naive sum of per-seed records was
**77 for DIL against 29 unique peers**, and **122 for DilV against 33**. Naive counting
overstates by roughly 62% and 73% respectively.

### Version comparison is semantic, never lexical

Versions are parsed into numeric `(major, minor, patch)` tuples with semver
pre-release handling, so `v4.3.4-pre-cut-baseline < v4.3.4`. A string compare would get
`v4.0.18 > v4.0.9` and `v4.10.0 > v4.9.0` wrong.

There is a trap here worth knowing about: **on the exact set of versions currently live
on the network, a lexical sort happens to produce the same order as a semantic one.**
Every numeric field in use is a single digit except the `18` in `v4.0.18`, and that only
appears where an earlier field has already decided the comparison. Validating a version
compare against production data alone therefore proves nothing — a broken lexical
implementation would pass today and be silently wrong the day a `v4.5.10` ships.
`--self-test` covers the discriminating cases for this reason; keep them.

Unparseable version strings (the live fleet currently carries a `/Dilithion:dev/` peer)
are counted in the distribution but treated as **not** meeting any threshold, since a
gate must never be satisfied by a version string it could not understand.

### Records that identify no host are excluded

Some peer records carry `addr` = `[::]:0` — the IPv6 unspecified address, port zero,
`services=0`. The node is reporting a connection for which it holds no valid address.
On a live run LDN's DilV node returned **nine** such records and SGP one; that was 21%
of LDN's DilV sample.

These are excluded from the census and reported in a separate `NO-ADDR` column, because
they cannot be attributed to a host: there is no way to tell whether ten such records
are ten nodes or one node ten times. Collapsing them to one would undercount by up to
10x; counting them individually would let one seed's bookkeeping bug inflate a
governance percentage. Both are guesses. Exclusion is a measurement.

### Disagreeing peers resolve downward

If one host reports different versions to different seeds — an upgrade in flight, or a
spoofed `subver` — the **lowest** reported version is used, and the disagreement is
printed. A governance gate must not be talked upward by a sample that contradicts
itself.

---

## What it cannot measure

These are printed with every run and included as a `caveats` field in `--json`. They
are load-bearing, not boilerplate.

1. **Node counts, not hashpower.** The risk a relaunch gate manages is the new chain
   being out-mined by unpatched holdouts. That is a hashpower property. A node running
   the fixed release may contribute no hashpower at all; one holdout may contribute a
   great deal. Do not read these percentages as a share of mining power.
2. **Peers not connected to any seed are invisible.** This censuses the seeds' peer
   sets, not the network. Nodes peered only with each other are absent entirely, and
   nothing here bounds how many there are.
3. **Non-listening / NAT'd nodes are undercounted.** An inbound-only miner appears only
   while it holds a live connection to a seed at the moment of polling.
4. **Sybil-inflatable.** `subver` is self-reported and unauthenticated. One operator can
   present many IPs advertising any version they like. High adoption can be manufactured
   for the price of some IP addresses.
5. **A seed's peer set is capped and is not a random sample.** Connection slots are
   finite and filled by arrival order, topology and uptime, so long-lived, well-connected
   nodes are over-represented. This is a convenience sample, not a census frame; no
   honest confidence interval can be put on it.
6. **Dedup is by IP, so the unique-peer total is an upper bound on distinct operators.**
   Multiple egress addresses, VPN/CDN exit ranges and rented subnets all count
   separately.

A seventh, practical one: **the measurement is not stable between runs.** Consecutive
polls minutes apart returned 29 then 30 unique DIL peers, and 33 then 31 on DilV. Peer
churn moves the figure by several percent on its own, which is the main reason any
threshold needs a sustain duration rather than a single passing reading.

---

## The governance threshold check

```
python3 scripts/adoption_census.py --threshold 80 --min-version v4.5.2
```

Answers one question: *what percentage of unique peers are on >= version V, per chain?*
Both flags must be given together.

**Exit codes:**

| code | meaning |
|---|---|
| `0` | threshold met on every chain that returned data |
| `1` | threshold **not** met on at least one chain |
| `2` | **cannot evaluate** — no seed answered for at least one chain |

`2` is deliberately distinct from `1`. "We measured and it failed" and "we failed to
measure" must never look alike to an automated gate. Any non-zero code blocks.

Without `--threshold` the tool is a pure report and always exits `0`.

### Other flags

- `--json` — machine-readable output, including per-seed detail, the caveat list, the
  dedup key rationale, version conflicts and the threshold verdict.
- `--chain DIL` / `--chain DilV` — limit to one chain; repeatable. Default is both.
- `--timeout SECONDS` — per-RPC timeout, default 15.
- `--self-test` — runs the offline version-ordering, subver-parsing, dedup-key and
  dedup-arithmetic checks. No network. Exits non-zero on any failure. Run this after
  touching version or dedup logic.

---

## Operational notes

**A seed that is unreachable from the vantage point is reported as unreachable and the
census proceeds on the remaining seeds**, with the header stating e.g. 3 of 4. Running
this from inside the fleet would improve coverage.

**The tool uses `http.client`, not `urllib.request`, deliberately.**
`urllib.request.Request.add_header()` normalises header names with `str.capitalize()`,
turning `X-Dilithion-RPC` into `X-dilithion-rpc`. HTTP header names are
case-insensitive per RFC 7230 §3.2, but `http.client` transmits names verbatim and is
the reliable transport across node versions.

**Every failure mode degrades rather than crashes:** unreachable seed, timeout, auth or
CSRF rejection, non-JSON body, JSON that is not an object, an RPC error field, a missing
`result`, a `getpeerinfo` that is not a list, a non-dict element inside it, a peer with
no `addr`, and a peer with no `subver` are each handled and reported. A partial census is
useful; a crashed one is not.

**The four seeds appear in their own census** as peers of each other. They are real
nodes running a real version, so they are counted, but the human output names them and
gives the count so a reader can subtract them if the question is "how many *external*
adopters".
