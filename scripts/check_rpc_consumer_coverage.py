#!/usr/bin/env python3
"""Fail CI when a real RPC consumer calls a method its credential cannot reach.

WHY THIS EXISTS
---------------
`CRPCPermissions::InitializeMethodPermissions` (src/rpc/permissions.cpp) is the
authorization map. Any method NOT in that map fails closed to ROLE_ADMIN. A
permission change must be validated against the things that DEPEND on the node
(the explorer, the bridge, the shipped launchers), not only against the node.
Four block-explorer methods must be in the map for the public pages to work.

This checker closes that loop. It reads the node's own permission map out of the
C++ source, reads a hand-maintained inventory of who calls what with which
credential, and fails when the two disagree.

Standard library only. Python 3.7+.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

# ---------------------------------------------------------------------------
# Fallback permission bit values. Used ONLY if parsing src/rpc/permissions.h
# fails; the header is the source of truth.
# ---------------------------------------------------------------------------
FALLBACK_PERMISSION_BITS = {
    "READ_BLOCKCHAIN": 0x0001,
    "READ_WALLET":     0x0002,
    "READ_MEMPOOL":    0x0004,
    "READ_MINING":     0x0008,
    "WRITE_WALLET":    0x0010,
    "WRITE_MEMPOOL":   0x0020,
    "CONTROL_MINING":  0x0040,
    "CONTROL_NETWORK": 0x0080,
    "ADMIN_WALLET":    0x0100,
    "ADMIN_SERVER":    0x0200,
}
FALLBACK_ROLES = {
    "ROLE_READONLY":       0x000F,
    "ROLE_PUBLIC_SERVICE": 0x000D,
    "ROLE_WALLET":         0x003F,
    "ROLE_ADMIN":          0xFFFFFFFF,
}

# The credential identity this check enforces. Consumers authenticating with
# anything else are inventoried but not gated (an operator-held rotated admin
# credential can reach everything by construction).
GATED_CREDENTIAL = "published-default"


# ---------------------------------------------------------------------------
# Source parsing
# ---------------------------------------------------------------------------

def strip_comments(text):
    """Remove /* */ and // comments. String literals in these files never
    contain comment markers, so a naive strip is safe here."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def read_file(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _fallback_constants(reason):
    merged = dict(FALLBACK_PERMISSION_BITS)
    merged.update(FALLBACK_ROLES)
    return merged, "FALLBACK TABLE (%s)" % reason


def parse_permission_constants(header_path):
    """Extract permission bits + role masks from src/rpc/permissions.h.

    Returns (constants_dict, source_label). Falls back to the hardcoded table
    if the header cannot be read or yields an incomplete parse."""
    try:
        raw = read_file(header_path)
    except OSError as exc:
        return _fallback_constants("could not read %s (%s)" % (header_path, exc))

    body = strip_comments(raw)
    found = {}
    for name, value in re.findall(
        r"\b([A-Z][A-Z0-9_]*)\s*=\s*(0[xX][0-9A-Fa-f]+|\d+)\s*[,}]", body
    ):
        found[name] = int(value, 0)

    # Sanity: every documented permission bit and role must be present,
    # otherwise the header layout changed and a partial parse must not be
    # silently trusted.
    missing = [k for k in FALLBACK_PERMISSION_BITS if k not in found]
    missing += [k for k in FALLBACK_ROLES if k not in found]
    if missing:
        return _fallback_constants(
            "permissions.h parse missing %s" % ", ".join(sorted(missing)))

    return found, "parsed from %s" % header_path


def _eval_mask(expr, aliases, constants):
    """Evaluate a mask expression built from `|` of local aliases,
    RPCPermission::X names, and integer literals. None if any term is
    unknown."""
    expr = expr.replace("static_cast<uint32_t>", "")
    total = 0
    for term in expr.split("|"):
        term = term.strip().strip("()").strip()
        if not term:
            return None
        term = re.sub(r"^RPCPermission::", "", term)
        if re.match(r"^(0[xX][0-9A-Fa-f]+|\d+)$", term):
            total |= int(term, 0)
        elif term in aliases:
            total |= aliases[term]
        elif term in constants:
            total |= constants[term]
        else:
            return None
    return total


def parse_method_permissions(cpp_path, constants):
    """Extract m_methodPermissions["name"] = <mask expr>; from permissions.cpp.

    Returns (mapping, unresolved, aliases)."""
    body = strip_comments(read_file(cpp_path))

    # Local aliases, e.g.
    #   uint32_t readBlockchain = static_cast<uint32_t>(RPCPermission::READ_BLOCKCHAIN);
    aliases = {}
    for var, const in re.findall(
        r"\buint32_t\s+(\w+)\s*=\s*static_cast<\s*uint32_t\s*>\s*\(\s*RPCPermission::(\w+)\s*\)",
        body,
    ):
        if const in constants:
            aliases[var] = constants[const]

    mapping = {}
    unresolved = []
    for method, expr in re.findall(
        r"m_methodPermissions\s*\[\s*\"([^\"]+)\"\s*\]\s*=\s*([^;]+);", body
    ):
        value = _eval_mask(expr, aliases, constants)
        if value is None:
            unresolved.append((method, expr.strip()))
        else:
            mapping[method] = value
    return mapping, unresolved, aliases


def parse_registered_handlers(server_path):
    """Extract m_handlers["name"] from src/rpc/server.cpp.

    Returns (names_set, dynamic_site_count). Dynamic registrations such as
    m_handlers[cmd] (the DNA RPC bridge) are counted but not enumerable
    statically."""
    body = strip_comments(read_file(server_path))
    names = set(re.findall(r"m_handlers\s*\[\s*\"([^\"]+)\"\s*\]", body))
    dynamic = len(re.findall(r"m_handlers\s*\[\s*(?!\")[A-Za-z_]\w*\s*\]", body))
    return names, dynamic


# ---------------------------------------------------------------------------
# Reporting helpers
# ---------------------------------------------------------------------------

def mask_names(mask, constants):
    if mask == 0:
        return "<none / public>"
    ordered = sorted(FALLBACK_PERMISSION_BITS, key=lambda k: FALLBACK_PERMISSION_BITS[k])
    bits = []
    leftover = mask
    for name in ordered:
        value = constants.get(name, FALLBACK_PERMISSION_BITS[name])
        if mask & value:
            bits.append(name)
            leftover &= ~value
    if leftover:
        bits.append("0x%04X" % leftover)
    return "|".join(bits) if bits else "0x%X" % mask


# ---------------------------------------------------------------------------
# Main check
# ---------------------------------------------------------------------------

def main(argv=None):
    default_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parser = argparse.ArgumentParser(
        description="Verify every published-default RPC consumer can reach the "
                    "methods it calls.")
    parser.add_argument("--repo-root", default=default_root,
                        help="repository root (default: parent of this script's dir)")
    parser.add_argument("--inventory", default=None,
                        help="path to rpc_consumer_inventory.json "
                             "(default: alongside this script)")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress per-consumer OK/SKIP lines")
    args = parser.parse_args(argv)

    root = os.path.abspath(args.repo_root)
    header_path = os.path.join(root, "src", "rpc", "permissions.h")
    cpp_path = os.path.join(root, "src", "rpc", "permissions.cpp")
    server_path = os.path.join(root, "src", "rpc", "server.cpp")
    inventory_path = args.inventory or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "rpc_consumer_inventory.json")

    for path in (cpp_path, server_path, inventory_path):
        if not os.path.isfile(path):
            print("ERROR: required file not found: %s" % path, file=sys.stderr)
            return 1

    constants, const_source = parse_permission_constants(header_path)
    mapping, unresolved, _aliases = parse_method_permissions(cpp_path, constants)
    handlers, dynamic_handlers = parse_registered_handlers(server_path)

    if not mapping:
        print("ERROR: parsed ZERO method permissions from %s -- the parser is "
              "broken or the file moved. Refusing to report a green check."
              % cpp_path, file=sys.stderr)
        return 1
    if not handlers:
        print("ERROR: parsed ZERO handlers from %s -- refusing to report a "
              "green check." % server_path, file=sys.stderr)
        return 1

    with open(inventory_path, "r", encoding="utf-8") as fh:
        inventory = json.load(fh)

    public_mask = constants["ROLE_PUBLIC_SERVICE"]

    accepted_index = {}
    for entry in inventory.get("accepted_breakages", []):
        reason = (entry.get("reason") or "").strip()
        if not reason:
            print("ERROR: accepted_breakages entry %r has no reason" % entry,
                  file=sys.stderr)
            return 1
        accepted_index[(entry["consumer"], entry["method"])] = reason

    print("=" * 78)
    print("RPC CONSUMER COVERAGE CHECK")
    print("=" * 78)
    print("repo root          : %s" % root)
    print("permission bits    : %s" % const_source)
    print("ROLE_PUBLIC_SERVICE: 0x%04X (%s)"
          % (public_mask, mask_names(public_mask, constants)))
    print("inventory          : %s" % inventory_path)
    print("inventory generated: %s" % inventory.get("_meta", {}).get("generated", "?"))
    if unresolved:
        print("WARNING: %d permission-map entries could not be evaluated:"
              % len(unresolved))
        for method, expr in unresolved:
            print("   %s = %s" % (method, expr))
    print()

    failures = []
    accepted_hits = []
    consumers_checked = 0
    consumers_total = 0
    used_accepted = set()

    for consumer in inventory.get("consumers", []):
        consumers_total += 1
        cid = consumer["id"]
        cred = consumer.get("credential")
        methods = consumer.get("methods", [])
        if cred != GATED_CREDENTIAL:
            if not args.quiet:
                print("SKIP  %-36s credential=%s" % (cid, cred))
            continue
        consumers_checked += 1
        problems = []
        for method in methods:
            key = (cid, method)
            if key in accepted_index:
                used_accepted.add(key)
                accepted_hits.append((cid, method, accepted_index[key]))
                continue
            if method not in mapping:
                registered = ("registered handler" if method in handlers
                              else "NOT a registered handler")
                problems.append(
                    (method, "UNMAPPED in m_methodPermissions -> fails closed to "
                             "ROLE_ADMIN (%s)" % registered))
                continue
            required = mapping[method]
            if required & ~public_mask:
                problems.append(
                    (method,
                     "requires %s (0x%04X); ROLE_PUBLIC_SERVICE grants %s (0x%04X)"
                     % (mask_names(required, constants), required,
                        mask_names(public_mask, constants), public_mask)))
        if problems:
            for method, reason in problems:
                failures.append((cid, method, reason))
            print("FAIL  %-36s %d unreachable method(s)" % (cid, len(problems)))
        elif not args.quiet:
            print("OK    %-36s %d method(s)" % (cid, len(methods)))

    print()
    registered_unmapped = sorted(handlers - set(mapping))
    print("-" * 78)
    print("Registered handlers with NO permission entry")
    print("(admin-only via the fail-closed default -- informational, not a failure):")
    if registered_unmapped:
        for name in registered_unmapped:
            print("   %s" % name)
    else:
        print("   (none)")

    mapped_unregistered = sorted(set(mapping) - handlers)
    if mapped_unregistered:
        print()
        print("-" * 78)
        print("Permission entries with NO registered handler (dead map entries):")
        for name in mapped_unregistered:
            print("   %s" % name)

    stale = sorted(set(accepted_index) - used_accepted)
    if stale:
        print()
        print("-" * 78)
        print("NOTE: %d accepted_breakages entries matched nothing this run "
              "(stale? consumer renamed? method removed?):" % len(stale))
        for cid, method in stale:
            print("   %s -> %s" % (cid, method))

    if accepted_hits:
        print()
        print("-" * 78)
        print("ACCEPTED BREAKAGES (warnings, tracked -- not failures):")
        for cid, method, reason in accepted_hits:
            print("   WARN %s -> %s" % (cid, method))
            print("        %s" % reason)

    if failures:
        print()
        print("-" * 78)
        print("FAILURES:")
        for cid, method, reason in failures:
            print("   %s -> %s -> %s" % (cid, method, reason))

    print()
    print("=" * 78)
    print("SUMMARY")
    print("  handlers registered (static) : %d" % len(handlers))
    print("  handlers registered (dynamic): %d site(s) (DNA RPC bridge; names "
          "not statically knowable)" % dynamic_handlers)
    print("  methods mapped               : %d" % len(mapping))
    print("  registered but unmapped      : %d" % len(registered_unmapped))
    print("  consumers in inventory       : %d" % consumers_total)
    print("  consumers checked (%s): %d" % (GATED_CREDENTIAL, consumers_checked))
    print("  failures                     : %d" % len(failures))
    print("  accepted (warnings)          : %d" % len(accepted_hits))
    print("=" * 78)

    if failures:
        print()
        print("RESULT: FAIL -- a real consumer calls a method its credential "
              "cannot reach.")
        print("Fix the consumer, map the method (only if the data is genuinely "
              "public), or")
        print("add an honest entry to \"accepted_breakages\" in the inventory.")
        return 1

    print()
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
