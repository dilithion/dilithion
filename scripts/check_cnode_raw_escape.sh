#!/usr/bin/env bash
# ==============================================================================
# check_cnode_raw_escape.sh -- no raw CNode pointer or reference may be taken from a
# pin handle (CNodeRef) outside the known borrow sites.
# ==============================================================================
#
# WHY. CNodeRef (src/net/node.h) keeps a node alive while the handle exists, but the
# type cannot stop a raw CNode* or CNode& taken from a handle being kept after the
# handle is gone. There are no such uses today; this text guard keeps it that way.
#
# SCOPE. C++ sources (.cpp .cc .cxx .h .hpp) under src/, excluding src/test/ and
# src/3rdparty/. Whole-line // comments and trailing // comments are ignored, and so
# are block-comment bodies: a line is skipped when it starts with "/*", or when its first
# non-blank character is "*" followed by a space, a tab, a "/" or the end of the line
# (" * text", " *", " */"), such as the class comment in src/net/node.h. A line that
# starts with "*" followed by anything else (an identifier character, "(", "*", "&") is
# code and is scanned. Known limits: a block comment that starts mid-line, #if 0 and
# string literals are NOT recognised, and code after a closing "*/" on the same line
# (" */ int v = ...;") is not scanned.
#
# RULES (each violation prints file:line: <rule>: <line>; exit status 1)
#   R1  GetNodes() directly followed by [  .front(  .back(  .at(  .begin(  .data(
#       The pin dies with the temporary vector, so the element is unpinned.
#   R2  .operator->() or .operator*() anywhere outside src/net/node.h. It hands out the
#       raw pointer or reference of a handle.
#   R3  Every code occurrence of &* in src/net, src/node, src/core, src/digital_dna must
#       be a known borrow site, pinned by FILE and COUNT (not line number):
#           src/net/peers.cpp            exactly 2
#           src/node/ibd_coordinator.cpp exactly 1
#           every other file             0
#       More than the allowance fails with the list of lines. Fewer also fails: lower the
#       allowance in this script in the same change. src/rpc is not scanned for R3
#       (it uses &* on JSON iterators).
#
# The scan root is the repository root, or $CNODE_GUARD_ROOT if set (the self-test uses
# it so it runs the same code path on a fixture tree).
#
# Self-test:  scripts/check_cnode_raw_escape.sh --self-test

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${CNODE_GUARD_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"

if ! command -v awk >/dev/null 2>&1; then
    echo "===== cnode raw-escape guard: FAIL (no awk on PATH) ====="
    exit 2
fi

# Known borrow sites for R3: "<file> <count>".
ALLOWANCES="src/net/peers.cpp 2
src/node/ibd_coordinator.cpp 1"

# code_lines: prints "file:line:code" for every code line of every scanned source.
code_lines() {
    ( cd "$ROOT" && find src -type f \( -name '*.cpp' -o -name '*.cc' -o -name '*.cxx' -o -name '*.h' -o -name '*.hpp' \) \
        -not -path 'src/test/*' -not -path 'src/3rdparty/*' | LC_ALL=C sort | while IFS= read -r f; do
        awk -v file="$f" '
            {
                line = $0
                if (line ~ /^[ \t]*\/\//) next
                if (line ~ /^[ \t]*\*([ \t\/]|$)/ || line ~ /^[ \t]*\/\*/) next
                sub(/\/\/.*$/, "", line)
                printf("%s:%d:%s\n", file, FNR, line)
            }' "$f"
    done )
}

run_guard() {
    local rc=0 all hits files f want have lines
    all="$(code_lines)"

    # R1
    hits="$(printf '%s\n' "$all" | grep -E 'GetNodes\(\)[[:space:]]*(\[|\.[[:space:]]*(front|back|at|begin|data)\()' || true)"
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" | sed 's/^\([^:]*:[0-9]*\):/\1: R1 element of a temporary lookup result (the pin dies with the temporary vector): /'
        rc=1
    fi

    # R2
    hits="$(printf '%s\n' "$all" | grep -E '\.operator(->|\*)\(\)' | grep -v '^src/net/node\.h:' || true)"
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" | sed 's/^\([^:]*:[0-9]*\):/\1: R2 explicit operator call hands out the raw pointer or reference of a handle: /'
        rc=1
    fi

    # R3
    files="$(printf '%s\n' "$all" | grep -E '^src/(net|node|core|digital_dna)/' | grep -F '&*' | cut -d: -f1 | sort -u || true)"
    for f in $(printf '%s\n%s\n' "$files" "$(printf '%s\n' "$ALLOWANCES" | cut -d' ' -f1)" | sort -u); do
        [ -z "$f" ] && continue
        want="$(printf '%s\n' "$ALLOWANCES" | awk -v f="$f" '$1 == f { print $2 }')"
        want="${want:-0}"
        lines="$(printf '%s\n' "$all" | grep -F "$f:" | grep -E "^$f:[0-9]+:" | grep -F '&*' || true)"
        if [ -z "$lines" ]; then have=0; else have="$(printf '%s\n' "$lines" | wc -l | tr -d ' ')"; fi
        if [ "$have" -gt "$want" ]; then
            echo "$f: R3 address of a dereferenced handle: $have uses of &*, allowance $want"
            printf '%s\n' "$lines" | sed 's/^/    /'
            rc=1
        elif [ "$have" -lt "$want" ]; then
            echo "$f: R3 allowance too high: $have uses of &*, allowance $want (lower the allowance in scripts/check_cnode_raw_escape.sh in the same change)"
            rc=1
        fi
    done
    return $rc
}

if [ "${1:-}" = "--self-test" ]; then
    T="$(mktemp -d)"
    trap 'rm -rf "$T"' EXIT
    fail=0
    pass=0
    mk() {  # mk <name>: fresh clean tree at $T/<name>
        mkdir -p "$T/$1/src/net" "$T/$1/src/node" "$T/$1/src/rpc" "$T/$1/src/test"
        printf 'void F() { auto v = GetNodes(); }\n' > "$T/$1/src/net/net.cpp"
        printf '%s\n' 'x ? &*n : nullptr;' 'y ? &*n : nullptr;' > "$T/$1/src/net/peers.cpp"
        printf '%s\n' 'IsHandshakeComplete(&*p);' > "$T/$1/src/node/ibd_coordinator.cpp"
    }
    expect() {  # expect <ok|bad> <label> <tree>
        local want=$1 label=$2 tree=$3 got
        if CNODE_GUARD_ROOT="$T/$tree" bash "${BASH_SOURCE[0]}" >/dev/null 2>&1; then got=ok; else got=bad; fi
        if [ "$got" = "$want" ]; then echo "  self-test PASS: $label ($got)"; pass=$((pass+1)); else echo "  self-test FAIL: $label wanted $want got $got"; fail=1; fi
    }
    mk clean; expect ok "clean tree (accepted)" clean
    i=0
    for form in 'GetNodes()[0]->id;' 'GetNodes() [1];' 'GetNodes().front();' 'GetNodes().back();' 'GetNodes().at(2);' 'GetNodes().begin();' 'GetNodes().data();'; do
        i=$((i+1)); n="r1_$i"
        mk "$n"; printf 'int v = c->%s\n' "$form" >> "$T/$n/src/net/net.cpp"
        expect bad "R1 $form (rejected)" "$n"
    done
    mk r2a; echo 'CNode* p = h.operator->();' > "$T/r2a/src/node/other.cpp"; expect bad "R2 h.operator->() (rejected)" r2a
    mk r2b; echo 'CNode& r = h.operator*();' > "$T/r2b/src/node/other.cpp"; expect bad "R2 h.operator*() (rejected)" r2b
    mk ok_nodeh; echo 'h.operator->(); h.operator*();' > "$T/ok_nodeh/src/net/node.h"; expect ok "R2 text inside src/net/node.h (accepted)" ok_nodeh
    mk ok_test; echo 'h.operator->(); GetNodes()[0]; a = &*h;' > "$T/ok_test/src/test/t.cpp"; expect ok "all rules' text inside src/test/ (accepted)" ok_test
    mk ok_cmt; printf '%s\n' '// h.operator->(); GetNodes()[0]; &*h' 'int a; // h.operator*() GetNodes().front() &*h' > "$T/ok_cmt/src/net/c.cpp"; expect ok "text behind // (accepted)" ok_cmt
    mk r1d; echo '        *c.GetNodes()[0];' > "$T/r1d/src/net/other.cpp"; expect bad "R1 on a code line that begins with a dereference (rejected)" r1d
    mk r2c; echo '    *other = h.operator*();' > "$T/r2c/src/net/other.cpp"; expect bad "R2 on a code line that begins with a dereference (rejected)" r2c
    mk ok_bc1; echo ' * (*c.GetNodes()[0]) must not be bound, &*named_handle' > "$T/ok_bc1/src/net/node.h"; expect ok "block-comment body line in src/net/node.h (accepted)" ok_bc1
    mk ok_bc2; echo ' * (*c.GetNodes()[0]) must not be bound, &*named_handle' > "$T/ok_bc2/src/net/other.h"; expect ok "block-comment body line in src/net/other.h (accepted)" ok_bc2
    mk r3over; echo 'z = &*h;' >> "$T/r3over/src/net/peers.cpp"; expect bad "R3 over the allowance in peers.cpp (rejected)" r3over
    mk r3new; echo 'z = &*h;' > "$T/r3new/src/net/other.cpp"; expect bad "R3 new file with &* (rejected)" r3new
    mk r3under; echo 'x ? &*n : nullptr;' > "$T/r3under/src/net/peers.cpp"; expect bad "R3 under the allowance in peers.cpp (rejected)" r3under
    mk r3gone; rm "$T/r3gone/src/node/ibd_coordinator.cpp"; expect bad "R3 ibd_coordinator.cpp has none left (rejected)" r3gone
    mk ok_rpc; echo 'auto& x = &*it;' > "$T/ok_rpc/src/rpc/r.cpp"; expect ok "&* in src/rpc (accepted)" ok_rpc
    if [ $fail -ne 0 ]; then echo "===== cnode raw-escape guard self-test: FAIL ====="; exit 1; fi
    echo "===== cnode raw-escape guard self-test: OK ($pass checks) ====="
    exit 0
fi

if run_guard; then
    echo "===== cnode raw-escape guard: OK ====="
else
    echo "===== cnode raw-escape guard: FAIL ====="
    exit 1
fi
