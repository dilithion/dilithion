#!/bin/bash
# Twin-parity guard: the tip-update callback in BOTH node files must clear the
# tx relay's recently-rejected set (Core v28.0 UpdatedBlockTip m_recent_rejects
# reset). R4-2 added it to dilithion-node.cpp only; dilv-node.cpp drifted.
# Usage: check_tip_callback_twin_parity.sh [--self-test]
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

check_file() {  # $1 = file ; prints FAIL and returns 1 if lambda lacks the call
    # Comments are stripped BEFORE matching (R5 fold): a comment-only
    # `// ClearRecentlyRejected();` or /* ... */ must not satisfy the guard.
    awk '
        {
            line = $0; out = ""
            while (length(line) > 0) {
                if (inblk) {
                    i = index(line, "*/")
                    if (i == 0) { line = ""; break }
                    line = substr(line, i + 2); inblk = 0; continue
                }
                a = index(line, "//"); b = index(line, "/*")
                if (a == 0 && b == 0) { out = out line; line = ""; break }
                if (a != 0 && (b == 0 || a < b)) { out = out substr(line, 1, a - 1); line = ""; break }
                out = out substr(line, 1, b - 1); line = substr(line, b + 2); inblk = 1
            }
            $0 = out
        }
        /RegisterTipUpdateCallback\(/ { inb=1; n++ }
        inb && /ClearRecentlyRejected\(\)/ { ok[n]=1 }
        inb && /^[[:space:]]*\}\);/ { inb=0 }
        END { if (n==0) exit 2; for (i=1;i<=n;i++) if (!ok[i]) exit 1; exit 0 }
    ' "$1"
}

run() {
    local rc=0 f
    for f in "$@"; do
        check_file "$f"; r=$?
        if [ $r -ne 0 ]; then echo "FAIL: $f: RegisterTipUpdateCallback lambda lacks ClearRecentlyRejected() (rc=$r)"; rc=1; fi
    done
    return $rc
}

FILES="src/node/dilithion-node.cpp src/node/dilv-node.cpp"

if [ "${1:-}" = "--self-test" ]; then
    d=$(mktemp -d) || exit 2
    trap 'rm -rf "$d"' EXIT
    for f in $FILES; do grep -v 'ClearRecentlyRejected() *;' "$f" > "$d/$(basename "$f")"; done
    if run "$d"/*.cpp >/dev/null; then echo "SELF-TEST FAIL: mutant passed"; exit 1; fi
    # Mutant 2 (R5): the call survives only as a line comment / block comment.
    for f in $FILES; do sed 's|ClearRecentlyRejected() *;|// ClearRecentlyRejected();|' "$f" > "$d/$(basename "$f")"; done
    if run "$d"/*.cpp >/dev/null; then echo "SELF-TEST FAIL: line-comment mutant passed"; exit 1; fi
    for f in $FILES; do sed 's|ClearRecentlyRejected() *;|/* ClearRecentlyRejected(); */|' "$f" > "$d/$(basename "$f")"; done
    if run "$d"/*.cpp >/dev/null; then echo "SELF-TEST FAIL: block-comment mutant passed"; exit 1; fi
    echo "SELF-TEST PASS: mutants rejected"; exit 0
fi

if run $FILES; then echo "PASS: tip-update callback twin parity (ClearRecentlyRejected in both nodes)"; exit 0; fi
exit 1
