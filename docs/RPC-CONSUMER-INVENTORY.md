# RPC Consumer Inventory

## What this is

Two files:

- `scripts/rpc_consumer_inventory.json` — a machine-readable record of every known
  consumer of the Dilithion JSON-RPC API: what it is, where it lives, **which
  credential identity it authenticates with**, which node it targets, and the
  exact list of RPC methods it calls.
- `scripts/check_rpc_consumer_coverage.py` — a checker that reads the node's own
  permission map straight out of `src/rpc/permissions.cpp`, cross-references the
  inventory, and **fails when a method a real consumer calls is unreachable by
  the credential that consumer actually uses**.

## Why it exists

`CRPCPermissions::InitializeMethodPermissions` is the authorization map. Any
method **not** in `m_methodPermissions` fails closed to `ROLE_ADMIN` — the right
default, and a silent one.

The known-default `rpc:rpc` credential maps to `ROLE_PUBLIC_SERVICE`
(`0x000D` = `READ_BLOCKCHAIN|READ_MEMPOOL|READ_MINING`). Four block-explorer
methods — `getconnectioncount`, `getholdercount`, `gettopholders`,
`getmikdistribution` — must be in the map for the public pages to work; a method
missing from it is admin-only. Nothing in the node's own tests exercises that
dependency.

That is the pattern this artifact exists to break:

> **A change validated only against the thing being changed is not verified.**
> It has to be validated against the things that *depend* on it.

The node cannot see its dependants. The explorer, the bridge relayer, the
bundled miner dashboard and the shipped launchers all authenticate with a
credential whose power the node can change unilaterally. The inventory makes
that dependency edge explicit and machine-checkable.

## Running it

```
python scripts/check_rpc_consumer_coverage.py
```

Exit `0` = clean, exit `1` = at least one consumer calls a method it cannot
reach. Accepted breakages print as `WARN` and do not fail the run.

Options:

- `--repo-root PATH` — defaults to the parent of the script's directory, so the
  command works from any working directory.
- `--inventory PATH` — defaults to `rpc_consumer_inventory.json` next to the
  script.
- `--quiet` — suppress the per-consumer `OK`/`SKIP` lines.

The summary reports: handlers registered, methods mapped, registered-but-unmapped
(i.e. admin-only by fail-closed default), consumers checked, failures, and
accepted warnings. It also lists any permission entry with no registered
handler, and any allowlist entry that matched nothing this run (a stale entry
usually means a consumer was renamed or a call site removed).

Only consumers whose `credential` is `published-default` are gated. A
`rotated-admin` or `session-token` consumer reaches everything by construction;
`none` and `configurable` consumers are inventoried but cannot be checked
mechanically. They are still listed, because a permission change should be read
against the whole surface.

### CI invocation

`.github/workflows/rpc-consumer-coverage.yml` already runs this check on changes
to the permission map, the handler list, or the inventory. To run it from any
other job, the whole invocation is one step:

```yaml
      - name: RPC consumer coverage
        run: python scripts/check_rpc_consumer_coverage.py
```

It is pure standard-library Python 3 and does not build or run the node, so it
costs seconds and can sit in the fastest job you have.

## This guard is itself verified

A guard that cannot go red is not a guard. Each of these was run against a
throwaway copy of `src/rpc/` and confirmed by execution:

| mutation | result |
|---|---|
| delete the four `getconnectioncount` / `getholdercount` / `gettopholders` / `getmikdistribution` mappings — i.e. re-create the exact outage | **10 failures across 8 consumers, exit 1** |
| demote `getrawtransaction` from `READ_BLOCKCHAIN` to `READ_WALLET` — the mask-mismatch path rather than the unmapped path | **3 failures, exit 1** |
| empty the `accepted_breakages` list | **37 failures, exit 1** (the allowlist is load-bearing, not decorative) |
| blank out one `reason` string | **exit 1 before any checking** |
| rename a constant so `permissions.h` no longer parses | falls back to the hardcoded bit table and **says so loudly** in the header line |

Re-run the first of these if you ever substantially change the parser. Do it
against a copy — never by mutating `src/` in place:

```bash
mkdir -p /tmp/mutroot/src/rpc
cp src/rpc/permissions.h src/rpc/server.cpp /tmp/mutroot/src/rpc/
grep -v 'm_methodPermissions\["getconnectioncount"\]' src/rpc/permissions.cpp \
  > /tmp/mutroot/src/rpc/permissions.cpp
python scripts/check_rpc_consumer_coverage.py --repo-root /tmp/mutroot   # must FAIL
```

The checker also refuses to report a green result if it parses zero methods or
zero handlers, so a silently-broken parser cannot pass the build.

## Adding a consumer

Append an object to `consumers` in `scripts/rpc_consumer_inventory.json`:

```json
{
  "id": "short-stable-id",
  "label": "Human-readable name",
  "paths": ["path/to/source.php"],
  "credential": "published-default",
  "target": "local",
  "dynamic_methods": false,
  "methods": ["getblockcount", "getblock"],
  "notes": "Anything a reader needs: fallbacks, hardcoded creds, silent-failure modes."
}
```

- `credential` is one of `published-default` (`rpc:rpc`), `rotated-admin`,
  `session-token`, `none`, `configurable`. Get this right — it is what decides
  whether the consumer is gated.
- `target` is `local`, `remote-seeds`, `both`, or `configurable`.
- `dynamic_methods: true` when the method name is built from a variable; still
  list every literal value you can determine, and say in `notes` where they came
  from.
- **Derive `methods` by grep, never from memory.** `_meta.how_to_regenerate` in
  the JSON carries the exact commands.
- `notes` is where the operationally important detail lives: does the call site
  have a fallback, or is it a hard break? Is the credential hardcoded? Is the
  failure silent?

## Adding an accepted breakage

An accepted breakage is a real, known gap that is tracked rather than fixed, so
the check can be green today without pretending the gap is not there. Append to
`accepted_breakages`:

```json
{
  "consumer": "explorer-search",
  "method": "gettransaction",
  "reason": "REAL AND CURRENTLY BROKEN. gettransaction is READ_WALLET ... the fix is on the consumer side, not widening the mask."
}
```

`reason` is mandatory and must be non-empty — the checker exits `1` on a blank
one. Two kinds of reason are legitimate:

1. **Deliberately admin-only.** The method is meant to be out of reach and the
   consumer needs a better credential (see `_meta.intentionally_admin_only`).
2. **A real gap with a named owner.** Say plainly that it is broken, what
   breaks, and what the correct fix is.

**Do not** widen a permission to clear a warning. Wallet reads, wallet writes,
mining control and server control are excluded from `ROLE_PUBLIC_SERVICE` on
purpose: the credential is published, so anything it can reach is public. The
right fix for a blocked consumer is almost always to give that consumer a real
credential, or to route it through a method that is genuinely public.

## The two rules this encodes

1. **Node-only checks are not verification.** Verifying a change to the RPC
   surface means verifying its *consumers*. A permission-map audit
   walks the map; a method missing from the map is not visible there.
2. **Widen only what is provably already public.** The four tracked methods
   return exactly what the explorer publishes on a public website.
   Everything wallet-scoped, key-touching or state-changing stays admin-only,
   and the consumer gets a real credential instead.
