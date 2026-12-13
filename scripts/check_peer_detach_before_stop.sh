#!/usr/bin/env bash
# ==============================================================================
# check_peer_detach_before_stop.sh -- the owner of the connection manager and the
# peer manager must call CPeerManager::DetachAllNodes() BEFORE the nodes are freed.
# ==============================================================================
#
# WHY. CConnman::StopNodes frees the nodes but cannot touch CPeerManager::node_refs
# (CConnman holds the peer manager by a non-owning pointer, and the peer manager can
# be destroyed first). Until DetachAllNodes() runs, CPeerManager::GetNode can still
# pin a node StopNodes is about to free (port-review F-1). The arms in
# src/test/cnode_uaf_arms.cpp do not go through NodeContext or the node mains, so
# nothing there fails if a call site is deleted: this guard does.
#
# THE RULE, per site (only // comments are ignored, so a // comment cannot satisfy it;
# a block comment, #if 0 or a string literal is NOT recognised and could satisfy it;
# in the two node programs the scope is the whole file, so the guard catches deletion
# and reordering of the call, not relocation within the file):
#   src/core/node_context.cpp  NodeContext::Shutdown  ->DetachAllNodes() before connman->Stop()
#   src/node/dilithion-node.cpp                       ->DetachAllNodes() before ->StopNodes() or connman->Stop()
#   src/node/dilv-node.cpp                            ->DetachAllNodes() before ->StopNodes() or connman->Stop()
# Every code occurrence of either stop form must have a code occurrence of the detach
# call earlier in the same scope, and there must be at least one stop call.
#
# Self-test:  scripts/check_peer_detach_before_stop.sh --self-test

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if ! command -v awk >/dev/null 2>&1; then
    echo "===== peer-detach guard: FAIL (no awk on PATH) ====="
    exit 2
fi

# check_site <file> <scope-start-regex or ""> <stop-regex>
# Prints a reason and returns 1 on failure.
check_site() {
    local file=$1 scope=$2 stop=$3
    if [ ! -f "$file" ]; then echo "  MISSING FILE $file"; return 1; fi
    SCOPE_RE="$scope" STOP_RE="$stop" awk -v file="$file" '
        BEGIN { scope = ENVIRON["SCOPE_RE"]; stop = ENVIRON["STOP_RE"]; inscope = (scope == ""); detached = 0; stops = 0; bad = 0 }
        {
            line = $0
            if (line ~ /^[ \t]*\/\//) next          # whole-line comment
            sub(/\/\/.*$/, "", line)                # trailing comment
            if (scope != "") {
                if (!inscope && line ~ scope) { inscope = 1; next }
                if (inscope && line ~ /^}/) { inscope = 0 }
            }
            if (!inscope) next
            if (line ~ /->DetachAllNodes\(\);/) detached = 1
            if (line ~ stop) {
                stops++
                if (!detached) { printf("  %s:%d: stop call with no DetachAllNodes() before it\n", file, NR); bad = 1 }
            }
        }
        END {
            if (stops == 0) { printf("  %s: no stop call found in scope (guard cannot see the site)\n", file); bad = 1 }
            exit bad
        }' "$file"
}

if [ "${1:-}" = "--self-test" ]; then
    T="$(mktemp -d)"
    trap 'rm -rf "$T"' EXIT
    fail=0
    expect() {  # expect <ok|bad> <label> <file> <scope> <stop>
        local want=$1 label=$2; shift 2
        if check_site "$@" >/dev/null 2>&1; then got=ok; else got=bad; fi
        if [ "$got" = "$want" ]; then echo "  self-test PASS: $label ($got)"; else echo "  self-test FAIL: $label wanted $want got $got"; fail=1; fi
    }
    cat > "$T/good.cpp" <<'EOF'
void NodeContext::Shutdown() {
    if (peer_manager) {
        peer_manager->DetachAllNodes();
    }
    if (connman) {
        connman->Stop();
    }
}
EOF
    sed '/DetachAllNodes/d' "$T/good.cpp" > "$T/removed.cpp"
    cat > "$T/after.cpp" <<'EOF'
void NodeContext::Shutdown() {
    if (connman) {
        connman->Stop();
    }
    peer_manager->DetachAllNodes();
}
EOF
    cat > "$T/comment.cpp" <<'EOF'
void NodeContext::Shutdown() {
    // peer_manager->DetachAllNodes();
    if (connman) {
        connman->Stop();
    }
}
EOF
    cat > "$T/otherfn.cpp" <<'EOF'
void NodeContext::Other() {
    peer_manager->DetachAllNodes();
}
void NodeContext::Shutdown() {
    if (connman) {
        connman->Stop();
    }
}
EOF
    cat > "$T/nostop.cpp" <<'EOF'
void NodeContext::Shutdown() {
    peer_manager->DetachAllNodes();
}
EOF
    cat > "$T/main_good.cpp" <<'EOF'
    g_node_context.peer_manager->DetachAllNodes();
    g_node_context.connman->StopNodes();
EOF
    sed '/DetachAllNodes/d' "$T/main_good.cpp" > "$T/main_removed.cpp"
    SC='^void NodeContext::Shutdown\(\)'; ST='connman->Stop\(\);'; MT='->StopNodes\(\);|connman->Stop\(\);'
    expect ok  "call before Stop (accepted)"        "$T/good.cpp" "$SC" "$ST"
    expect bad "call removed (rejected)"            "$T/removed.cpp" "$SC" "$ST"
    expect bad "call after Stop (rejected)"         "$T/after.cpp" "$SC" "$ST"
    expect bad "call only in a comment (rejected)"  "$T/comment.cpp" "$SC" "$ST"
    expect bad "call in another function (rejected)" "$T/otherfn.cpp" "$SC" "$ST"
    expect bad "no stop call in scope (rejected)"   "$T/nostop.cpp" "$SC" "$ST"
    expect ok  "node main, call before StopNodes (accepted)" "$T/main_good.cpp" "" "$MT"
    expect bad "node main, call removed (rejected)" "$T/main_removed.cpp" "" "$MT"
    cat > "$T/main_stop_good.cpp" <<'EOF'
    g_node_context.peer_manager->DetachAllNodes();
    g_node_context.connman->Stop();
EOF
    sed '/DetachAllNodes/d' "$T/main_stop_good.cpp" > "$T/main_stop_removed.cpp"
    expect ok  "node main, call before connman->Stop() (accepted)" "$T/main_stop_good.cpp" "" "$MT"
    expect bad "node main, connman->Stop() with no detach (rejected)" "$T/main_stop_removed.cpp" "" "$MT"
    if [ $fail -ne 0 ]; then echo "===== peer-detach guard self-test: FAIL ====="; exit 1; fi
    echo "===== peer-detach guard self-test: OK ====="
    exit 0
fi

rc=0
check_site "$ROOT/src/core/node_context.cpp" '^void NodeContext::Shutdown\(\)' 'connman->Stop\(\);' || rc=1
check_site "$ROOT/src/node/dilithion-node.cpp" '' '->StopNodes\(\);|connman->Stop\(\);' || rc=1
check_site "$ROOT/src/node/dilv-node.cpp" '' '->StopNodes\(\);|connman->Stop\(\);' || rc=1
if [ $rc -ne 0 ]; then echo "===== peer-detach guard: FAIL ====="; exit 1; fi
echo "===== peer-detach guard: OK (3 sites) ====="
